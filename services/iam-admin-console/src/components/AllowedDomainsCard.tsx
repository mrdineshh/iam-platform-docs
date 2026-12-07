import { useEffect, useState } from "react";
import { ALLOWED_DOMAINS_MIN_AGENT, getBrowserControlsFull, resetAllowedDomains, setAllowedDomains } from "@/lib/devices";
import { parseDomains, sameDomains } from "@/lib/domains";
import { loadSession } from "@/lib/session";
import { UpstreamError } from "@/lib/http";
import { PendingLabel, StatusBadge } from "@/components/ui";
import { useConfirmReason, useToast } from "@/components/feedback";

/**
 * The email domains enrolled laptops let people sign in to Chrome and Edge with (docs/specs/console-allowed-domains-SPEC.md).
 * Managed here, per organization, instead of being fixed in each laptop's installer. Laptops pick the list up from their signed
 * policy within a few minutes. While no list is set here, each laptop keeps the list from its installer.
 * Spec 13.2: every change asks for confirmation and a reason, kept in the audit log.
 */
export function AllowedDomainsCard({ olderAgents }: { olderAgents: number }) {
  const session = loadSession()!;
  const confirm = useConfirmReason();
  const toast = useToast();
  const [saved, setSaved] = useState<string[] | null | undefined>(undefined); // undefined = loading, null = not managed
  const [draft, setDraft] = useState<string[]>([]);
  const [text, setText] = useState("");
  const [note, setNote] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    (async () => {
      try {
        const c = await getBrowserControlsFull(session.tenantId, session.token);
        setSaved(c.allowedIdentityDomains);
        setDraft(c.allowedIdentityDomains ?? []);
      } catch {
        setSaved(undefined);
      }
    })();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  if (saved === undefined) return null;

  const managed = saved !== null;
  const changed = !managed || !sameDomains(saved ?? [], draft);

  function addTyped() {
    const { valid, invalid } = parseDomains(text);
    if (valid.length > 0) setDraft((d) => Array.from(new Set([...d, ...valid])).sort());
    setNote(invalid.length > 0 ? `Not added (not a valid domain): ${invalid.join(", ")}` : null);
    setText(invalid.join(" "));
  }

  function errorText(err: unknown): string {
    if (err instanceof UpstreamError) {
      if (err.status === 401) return "Your session expired. Please sign in again.";
      return `Not saved (HTTP ${err.status})${err.message.trim() ? `: ${err.message.trim()}` : ""}.`;
    }
    return "Not saved. Please try again.";
  }

  async function save() {
    const off = draft.length === 0;
    const reason = await confirm({
      title: off ? "Turn the browser sign-in restriction off?" : "Save the allowed email domains?",
      message: off ? (
        <>
          With an empty list, <strong>Chrome and Edge on enrolled laptops will accept sign-in with any account</strong>, including personal ones. Laptops
          pick this up within a few minutes.
        </>
      ) : (
        <>
          Enrolled laptops will let people sign in to Chrome and Edge only with an email on: <strong>{draft.join(", ")}</strong>. Anyone with another
          account will be refused in the browser. Laptops pick it up within a few minutes
          {olderAgents > 0 ? (
            <>
              ; <strong>{olderAgents} laptop{olderAgents === 1 ? " runs" : "s run"} an agent older than {ALLOWED_DOMAINS_MIN_AGENT} and will keep its installer list until updated</strong>
            </>
          ) : null}
          .
        </>
      ),
      confirmLabel: off ? "Turn restriction off" : "Save",
      danger: off,
    });
    if (reason === null) return;
    setBusy(true);
    try {
      const c = await setAllowedDomains(session.tenantId, draft, reason, session.token);
      setSaved(c.allowedIdentityDomains);
      setDraft(c.allowedIdentityDomains ?? []);
      toast.success(off ? "The browser sign-in restriction is off." : "Allowed email domains saved.");
    } catch (err) {
      toast.error(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  async function stopManaging() {
    const reason = await confirm({
      title: "Stop managing the domains from the console?",
      message: "Each laptop goes back to the list that was set in its installer. The list kept here is removed.",
      confirmLabel: "Stop managing",
    });
    if (reason === null) return;
    setBusy(true);
    try {
      const c = await resetAllowedDomains(session.tenantId, reason, session.token);
      setSaved(c.allowedIdentityDomains);
      setDraft(c.allowedIdentityDomains ?? []);
      toast.success("Laptops use the list from their installer again.");
    } catch (err) {
      toast.error(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="table-card" style={{ padding: "14px 18px", marginBottom: 14 }}>
      <strong>Allowed email domains for browser sign-in (Chrome and Edge)</strong>{" "}
      {managed ? <StatusBadge tone="info">Managed here</StatusBadge> : <StatusBadge tone="neutral">Using each laptop's installer list</StatusBadge>}
      <p className="posture-panel__muted" style={{ margin: "6px 0 10px" }}>
        People can sign in to the browser on an enrolled laptop only with an email on one of these domains. Applies from the laptop's next
        policy refresh (a few minutes). Needs agent {ALLOWED_DOMAINS_MIN_AGENT} or newer
        {olderAgents > 0 ? ` (${olderAgents} laptop${olderAgents === 1 ? "" : "s"} still older and keeping the installer list)` : ""}.
        The browser itself applies the new list only after it is restarted (or its policies are reloaded at chrome://policy), so a change
        can take a little longer than that to show on a laptop that has the browser open.
      </p>

      <div style={{ display: "flex", flexWrap: "wrap", gap: 8, marginBottom: 10 }}>
        {draft.length === 0 ? (
          <span className="hint">{managed ? "No domains: the restriction is off." : "No list set here yet."}</span>
        ) : (
          draft.map((d) => (
            <span key={d} className="status-badge" style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
              {d}
              <button
                type="button"
                aria-label={`Remove ${d}`}
                disabled={busy}
                onClick={() => setDraft((cur) => cur.filter((x) => x !== d))}
                style={{ background: "none", border: "none", cursor: "pointer", color: "inherit", padding: 0 }}
              >
                ×
              </button>
            </span>
          ))
        )}
      </div>

      <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
        <input
          value={text}
          onChange={(e) => setText(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") {
              e.preventDefault();
              addTyped();
            }
          }}
          placeholder="company.com (add several, separated by commas)"
          aria-label="Domain to add"
          style={{ flex: 1, minWidth: 220 }}
        />
        <button type="button" className="btn-secondary" disabled={busy || !text.trim()} onClick={addTyped}>
          Add
        </button>
        <button type="button" disabled={busy || !changed} onClick={() => void save()}>
          <PendingLabel pending={busy} idle={managed ? "Save list" : "Start managing here"} busy="Saving…" />
        </button>
        {managed && (
          <button type="button" className="btn-secondary" disabled={busy} onClick={() => void stopManaging()}>
            Stop managing here
          </button>
        )}
      </div>
      {note && <p className="hint" style={{ margin: "8px 0 0" }}>{note}</p>}
      {managed && !sameDomains(saved ?? [], draft) && <p className="hint" style={{ margin: "8px 0 0" }}>Not saved yet: press Save list.</p>}
    </div>
  );
}
