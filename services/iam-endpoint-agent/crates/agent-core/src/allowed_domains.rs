//! The email domains Chrome and Edge accept for sign-in on this laptop, kept to the administrator's signed choice
//! (docs/specs/console-allowed-domains-SPEC.md). Pure decisions plus a small state file; the actual writing is behind
//! [`crate::browser_policy::BrowserPolicyApplier`], so everything here is tested without a registry.
//!
//! Where the list comes from, in order:
//! 1. The tenant manages it from the Admin Console: the signed policy carries it, it replaces the installer's list, and an empty
//!    managed list switches the restriction OFF.
//! 2. Otherwise the list in this laptop's installer (`allowed_identity_domains` in the config), exactly as before.
//!
//! Nothing in this module ever deletes a browser policy value it did not write: switching off removes a value only while it still
//! holds exactly what this agent wrote, so a company's own group policy on the same keys is left alone.

use crate::browser_policy::{chromium_entries, normalize_domain, BrowserPolicyApplier};
use crate::policy_verifier::AllowedDomainsVerdict;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Arc;

/// Who chose the list this agent last wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    Console,
    Installer,
}

impl Source {
    pub fn label(self) -> &'static str {
        match self {
            Source::Console => "Admin Console",
            Source::Installer => "installer",
        }
    }
}

/// What this agent last wrote (and so may take away again), remembered across restarts. An empty list from the console means "the
/// administrator switched the restriction off", which must survive a restart too, or the installer list would come back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Written {
    pub source: Source,
    pub domains: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Nothing needed doing.
    Nothing,
    /// The browsers now carry this list.
    Applied { source: Source, domains: usize },
    /// What this agent wrote was taken away (the restriction is off).
    Cleared,
    /// Could not do it; the state is left as it was so the next tick tries again.
    Failed(String),
}

#[derive(Clone)]
pub struct AllowedDomainsManager {
    applier: Arc<dyn BrowserPolicyApplier + Send + Sync>,
    installer_domains: Vec<String>,
    state_path: PathBuf,
    written: Option<Written>,
    /// Whether this run has written the browser values yet: the first write after a start always happens, so a changed or tampered
    /// value is put right; after that an unchanged list is not written again.
    applied_this_run: bool,
}

fn clean(domains: &[String]) -> Vec<String> {
    let mut out: Vec<String> = domains.iter().filter_map(|d| normalize_domain(d).ok()).collect();
    out.sort();
    out.dedup();
    out
}

impl AllowedDomainsManager {
    /// `installer_domains` is the list from this laptop's config. A missing or unreadable state file means "nothing remembered".
    pub fn new(applier: Arc<dyn BrowserPolicyApplier + Send + Sync>, installer_domains: Vec<String>, state_path: PathBuf) -> Self {
        let written = std::fs::read_to_string(&state_path).ok().and_then(|t| serde_json::from_str::<Written>(&t).ok());
        Self { applier, installer_domains: clean(&installer_domains), state_path, written, applied_this_run: false }
    }

    /// At every start, so a changed or tampered value is put back. A list the console set last time stays until the next signed policy
    /// says otherwise (no flicker back to the installer list); a console "off" stays off; otherwise the installer list, as always.
    pub fn apply_at_start(&mut self) -> Outcome {
        match self.written.clone() {
            Some(Written { source: Source::Console, domains }) if domains.is_empty() => Outcome::Nothing,
            Some(Written { source: Source::Console, domains }) => self.apply(Source::Console, domains),
            _ if self.installer_domains.is_empty() => Outcome::Nothing,
            _ => {
                let list = self.installer_domains.clone();
                self.apply(Source::Installer, list)
            }
        }
    }

    /// Makes the browsers match what the signed policy says. Absent and invalid blocks change nothing (the caller reports an invalid
    /// one). A failure is returned and retried on the next tick.
    pub fn reconcile(&mut self, verdict: &AllowedDomainsVerdict) -> Outcome {
        match verdict {
            // A block that does not verify is never acted on.
            AllowedDomainsVerdict::Invalid(_) => Outcome::Nothing,
            // No block at all: the organization does not (or no longer) manage the list. If THIS agent last wrote a console list, that
            // list must not stay forever (and must not be re-applied at every start): "Stop managing from the console" is exactly this
            // answer, and it means "go back to the installer's list". Where nothing from the console was ever written, nothing changes.
            AllowedDomainsVerdict::Absent => match self.written.as_ref().map(|w| w.source) {
                Some(Source::Console) => self.hand_back_to_installer(),
                _ => Outcome::Nothing,
            },
            AllowedDomainsVerdict::Verified { managed: true, domains } => {
                let list = clean(domains);
                if list.is_empty() {
                    self.clear(Source::Console)
                } else {
                    self.apply(Source::Console, list)
                }
            }
            AllowedDomainsVerdict::Verified { managed: false, .. } => self.hand_back_to_installer(),
        }
    }

    /// The installer's list again (or no restriction when the installer had none), taking away only what this agent wrote.
    fn hand_back_to_installer(&mut self) -> Outcome {
        if self.installer_domains.is_empty() {
            self.clear(Source::Installer)
        } else {
            let list = self.installer_domains.clone();
            self.apply(Source::Installer, list)
        }
    }

    fn apply(&mut self, source: Source, domains: Vec<String>) -> Outcome {
        let target = Written { source, domains };
        // Already carrying exactly this? Then the registry is not touched again (the start-up call is what puts a tampered value back).
        if self.written.as_ref() == Some(&target) && self.applied_this_run {
            return Outcome::Nothing;
        }
        let entries = match chromium_entries(&target.domains) {
            Ok(e) => e,
            Err(e) => return Outcome::Failed(e.to_string()),
        };
        if let Err(e) = self.applier.apply(&entries) {
            return Outcome::Failed(e.to_string());
        }
        let count = target.domains.len();
        self.written = Some(target);
        self.applied_this_run = true;
        self.save();
        Outcome::Applied { source, domains: count }
    }

    fn clear(&mut self, source: Source) -> Outcome {
        let target = Written { source, domains: Vec::new() };
        if self.written.as_ref() == Some(&target) {
            return Outcome::Nothing;
        }
        // Only what this agent wrote, and only while it still holds exactly that.
        let had_ours = self.written.as_ref().is_some_and(|w| !w.domains.is_empty());
        if let Some(w) = self.written.as_ref().filter(|w| !w.domains.is_empty()) {
            let entries = match chromium_entries(&w.domains) {
                Ok(e) => e,
                Err(e) => return Outcome::Failed(e.to_string()),
            };
            if let Err(e) = self.applier.remove_if_unchanged(&entries) {
                return Outcome::Failed(e.to_string());
            }
        }
        self.written = Some(target);
        self.save();
        if had_ours {
            Outcome::Cleared
        } else {
            Outcome::Nothing
        }
    }

    fn save(&self) {
        let Some(written) = &self.written else { return };
        let text = match serde_json::to_string_pretty(written) {
            Ok(t) => t,
            Err(e) => {
                tracing::warn!(error = %e, "could not encode the allowed-domains state");
                return;
            }
        };
        if let Err(e) = std::fs::write(&self.state_path, text) {
            tracing::warn!(error = %e, path = %self.state_path.display(), "could not save the allowed-domains state");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::browser_policy::{BrowserPolicyError, PolicyEntry, PolicyValue, UrlBlockList};
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    /// A registry in memory: (browser, value name) -> value.
    #[derive(Default)]
    struct FakeRegistry {
        values: Mutex<BTreeMap<(String, String), String>>,
        writes: Mutex<u32>,
        fail_apply: Mutex<bool>,
    }

    impl BrowserPolicyApplier for FakeRegistry {
        fn apply(&self, entries: &[PolicyEntry]) -> Result<(), BrowserPolicyError> {
            if *self.fail_apply.lock().unwrap() {
                return Err(BrowserPolicyError::Apply("registry is locked".into()));
            }
            for e in entries {
                let PolicyValue::String(v) = &e.value;
                self.values.lock().unwrap().insert((e.browser.to_string(), e.name.to_string()), v.clone());
            }
            *self.writes.lock().unwrap() += 1;
            Ok(())
        }
        fn remove_if_unchanged(&self, entries: &[PolicyEntry]) -> Result<(), BrowserPolicyError> {
            for e in entries {
                let PolicyValue::String(v) = &e.value;
                let key = (e.browser.to_string(), e.name.to_string());
                let mut values = self.values.lock().unwrap();
                if values.get(&key) == Some(v) {
                    values.remove(&key);
                }
            }
            Ok(())
        }
        fn merge_url_blocklist(&self, _: &UrlBlockList) -> Result<(), BrowserPolicyError> {
            Ok(())
        }
        fn remove_url_blocklist(&self, _: &UrlBlockList) -> Result<(), BrowserPolicyError> {
            Ok(())
        }
    }

    impl FakeRegistry {
        fn pattern(&self, browser: &str) -> Option<String> {
            self.values.lock().unwrap().get(&(browser.to_string(), "RestrictSigninToPattern".to_string())).cloned()
        }
        fn apps(&self) -> Option<String> {
            self.values.lock().unwrap().get(&("Chrome".to_string(), "AllowedDomainsForApps".to_string())).cloned()
        }
        fn writes(&self) -> u32 {
            *self.writes.lock().unwrap()
        }
    }

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("iam-allowed-domains-{name}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn manager(reg: &Arc<FakeRegistry>, installer: &[&str], d: &PathBuf) -> AllowedDomainsManager {
        AllowedDomainsManager::new(reg.clone(), installer.iter().map(|s| s.to_string()).collect(), d.join("allowed-domains.json"))
    }

    fn verified(managed: bool, domains: &[&str]) -> AllowedDomainsVerdict {
        AllowedDomainsVerdict::Verified { managed, domains: domains.iter().map(|s| s.to_string()).collect() }
    }

    #[test]
    fn at_start_with_nothing_remembered_the_installer_list_is_applied_as_always() {
        let (reg, d) = (Arc::new(FakeRegistry::default()), dir("a"));
        let mut m = manager(&reg, &["econz.net", "demo.econz.net"], &d);
        assert_eq!(m.apply_at_start(), Outcome::Applied { source: Source::Installer, domains: 2 });
        assert_eq!(reg.apps().as_deref(), Some("demo.econz.net,econz.net"));
    }

    #[test]
    fn at_start_with_no_installer_list_and_nothing_remembered_nothing_is_written() {
        let (reg, d) = (Arc::new(FakeRegistry::default()), dir("b"));
        let mut m = manager(&reg, &[], &d);
        assert_eq!(m.apply_at_start(), Outcome::Nothing);
        assert_eq!(reg.writes(), 0);
    }

    #[test]
    fn a_console_list_replaces_the_installer_list_and_survives_a_restart() {
        let (reg, d) = (Arc::new(FakeRegistry::default()), dir("c"));
        let mut m = manager(&reg, &["old.com"], &d);
        m.apply_at_start();
        assert_eq!(m.reconcile(&verified(true, &["new.com", "other.org"])), Outcome::Applied { source: Source::Console, domains: 2 });
        assert_eq!(reg.apps().as_deref(), Some("new.com,other.org"));

        // restart: the installer list must NOT come back
        let reg2 = Arc::new(FakeRegistry::default());
        let mut again = manager(&reg2, &["old.com"], &d);
        assert_eq!(again.apply_at_start(), Outcome::Applied { source: Source::Console, domains: 2 });
        assert_eq!(reg2.apps().as_deref(), Some("new.com,other.org"));
    }

    #[test]
    fn the_same_signed_list_again_does_not_touch_the_registry() {
        let (reg, d) = (Arc::new(FakeRegistry::default()), dir("d"));
        let mut m = manager(&reg, &[], &d);
        m.apply_at_start();
        m.reconcile(&verified(true, &["new.com"]));
        let after_first = reg.writes();
        assert_eq!(m.reconcile(&verified(true, &["new.com"])), Outcome::Nothing);
        assert_eq!(m.reconcile(&verified(true, &["NEW.com"])), Outcome::Nothing, "same list, different spelling");
        assert_eq!(reg.writes(), after_first);
    }

    #[test]
    fn a_missing_or_untrusted_block_changes_nothing() {
        let (reg, d) = (Arc::new(FakeRegistry::default()), dir("e"));
        let mut m = manager(&reg, &["old.com"], &d);
        m.apply_at_start();
        let before = reg.writes();
        assert_eq!(m.reconcile(&AllowedDomainsVerdict::Absent), Outcome::Nothing, "nothing from the console was ever written");
        assert_eq!(m.reconcile(&AllowedDomainsVerdict::Invalid("bad signature".into())), Outcome::Nothing);
        assert_eq!(reg.writes(), before);
        assert_eq!(reg.apps().as_deref(), Some("old.com"), "still the installer list: never fails open");
    }

    #[test]
    fn an_empty_managed_list_switches_the_restriction_off_removing_only_what_this_agent_wrote() {
        let (reg, d) = (Arc::new(FakeRegistry::default()), dir("f"));
        let mut m = manager(&reg, &["old.com"], &d);
        m.apply_at_start();
        assert_eq!(m.reconcile(&verified(true, &[])), Outcome::Cleared);
        assert_eq!(reg.pattern("Chrome"), None);
        assert_eq!(reg.pattern("Edge"), None);
        assert_eq!(reg.apps(), None);
    }

    #[test]
    fn a_value_somebody_else_changed_is_left_alone_when_switching_off() {
        let (reg, d) = (Arc::new(FakeRegistry::default()), dir("g"));
        let mut m = manager(&reg, &["old.com"], &d);
        m.apply_at_start();
        // the company's own group policy now holds a different pattern for Edge
        reg.values.lock().unwrap().insert(("Edge".into(), "RestrictSigninToPattern".into()), r".*@corp\.example$".into());
        assert_eq!(m.reconcile(&verified(true, &[])), Outcome::Cleared);
        assert_eq!(reg.pattern("Edge").as_deref(), Some(r".*@corp\.example$"));
        assert_eq!(reg.pattern("Chrome"), None, "what this agent wrote and nobody changed is removed");
    }

    #[test]
    fn console_off_stays_off_across_a_restart_instead_of_the_installer_list_coming_back() {
        let (reg, d) = (Arc::new(FakeRegistry::default()), dir("h"));
        let mut m = manager(&reg, &["old.com"], &d);
        m.apply_at_start();
        m.reconcile(&verified(true, &[]));

        let reg2 = Arc::new(FakeRegistry::default());
        let mut again = manager(&reg2, &["old.com"], &d);
        assert_eq!(again.apply_at_start(), Outcome::Nothing);
        assert_eq!(reg2.writes(), 0);
    }

    #[test]
    fn handing_back_to_the_installer_list_applies_it_again() {
        let (reg, d) = (Arc::new(FakeRegistry::default()), dir("i"));
        let mut m = manager(&reg, &["old.com"], &d);
        m.apply_at_start();
        m.reconcile(&verified(true, &["new.com"]));
        assert_eq!(m.reconcile(&verified(false, &[])), Outcome::Applied { source: Source::Installer, domains: 1 });
        assert_eq!(reg.apps().as_deref(), Some("old.com"));
    }

    #[test]
    fn handing_back_to_an_empty_installer_list_removes_what_the_console_list_wrote() {
        let (reg, d) = (Arc::new(FakeRegistry::default()), dir("j"));
        let mut m = manager(&reg, &[], &d);
        m.apply_at_start();
        m.reconcile(&verified(true, &["new.com"]));
        assert_eq!(m.reconcile(&verified(false, &[])), Outcome::Cleared);
        assert_eq!(reg.apps(), None);
    }

    #[test]
    fn a_failed_write_is_reported_and_retried_next_time_without_remembering_it() {
        let (reg, d) = (Arc::new(FakeRegistry::default()), dir("k"));
        let mut m = manager(&reg, &[], &d);
        m.apply_at_start();
        *reg.fail_apply.lock().unwrap() = true;
        assert!(matches!(m.reconcile(&verified(true, &["new.com"])), Outcome::Failed(_)));
        *reg.fail_apply.lock().unwrap() = false;
        assert_eq!(m.reconcile(&verified(true, &["new.com"])), Outcome::Applied { source: Source::Console, domains: 1 });
    }

    #[test]
    fn a_damaged_state_file_is_treated_as_nothing_remembered() {
        let (reg, d) = (Arc::new(FakeRegistry::default()), dir("l"));
        std::fs::write(d.join("allowed-domains.json"), "{ not json").unwrap();
        let mut m = manager(&reg, &["old.com"], &d);
        assert_eq!(m.apply_at_start(), Outcome::Applied { source: Source::Installer, domains: 1 });
    }

    #[test]
    fn domains_that_are_not_well_formed_are_dropped_before_anything_is_written() {
        let (reg, d) = (Arc::new(FakeRegistry::default()), dir("m"));
        let mut m = manager(&reg, &["good.com", "a.com|evil.com"], &d);
        assert_eq!(m.apply_at_start(), Outcome::Applied { source: Source::Installer, domains: 1 });
        assert_eq!(reg.apps().as_deref(), Some("good.com"));
    }

    #[test]
    fn when_the_console_stops_managing_the_list_goes_back_to_the_installer_list() {
        let (reg, d) = (Arc::new(FakeRegistry::default()), dir("n"));
        let mut m = manager(&reg, &["old.com", "other.org"], &d);
        m.apply_at_start();
        m.reconcile(&verified(true, &["only.com"]));
        assert_eq!(reg.apps().as_deref(), Some("only.com"));
        // "Stop managing from the console": the platform now sends no block at all
        assert_eq!(m.reconcile(&AllowedDomainsVerdict::Absent), Outcome::Applied { source: Source::Installer, domains: 2 });
        assert_eq!(reg.apps().as_deref(), Some("old.com,other.org"));
        // and it stays that way: another tick without a block changes nothing
        assert_eq!(m.reconcile(&AllowedDomainsVerdict::Absent), Outcome::Nothing);
    }

    #[test]
    fn when_the_console_stops_managing_and_the_installer_had_no_list_what_the_console_wrote_is_removed() {
        let (reg, d) = (Arc::new(FakeRegistry::default()), dir("o"));
        let mut m = manager(&reg, &[], &d);
        m.apply_at_start();
        m.reconcile(&verified(true, &["only.com"]));
        assert_eq!(m.reconcile(&AllowedDomainsVerdict::Absent), Outcome::Cleared);
        assert_eq!(reg.apps(), None);
    }

    #[test]
    fn the_console_list_is_not_brought_back_at_the_next_start_once_the_console_stopped_managing() {
        let (reg, d) = (Arc::new(FakeRegistry::default()), dir("p"));
        let mut m = manager(&reg, &["old.com"], &d);
        m.apply_at_start();
        m.reconcile(&verified(true, &["only.com"]));
        m.reconcile(&AllowedDomainsVerdict::Absent);

        let reg2 = Arc::new(FakeRegistry::default());
        let mut again = manager(&reg2, &["old.com"], &d);
        assert_eq!(again.apply_at_start(), Outcome::Applied { source: Source::Installer, domains: 1 });
        assert_eq!(reg2.apps().as_deref(), Some("old.com"));
    }

    #[test]
    fn a_console_off_is_also_handed_back_when_the_console_stops_managing() {
        let (reg, d) = (Arc::new(FakeRegistry::default()), dir("q"));
        let mut m = manager(&reg, &["old.com"], &d);
        m.apply_at_start();
        m.reconcile(&verified(true, &[]));
        assert_eq!(reg.apps(), None);
        assert_eq!(m.reconcile(&AllowedDomainsVerdict::Absent), Outcome::Applied { source: Source::Installer, domains: 1 });
        assert_eq!(reg.apps().as_deref(), Some("old.com"));
    }
}
