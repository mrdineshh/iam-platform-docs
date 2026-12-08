import { useEffect, useState, type ReactNode } from "react";
import { useNavigate, useParams } from "react-router-dom";
import { deleteUser, reactivateUser, resetUserTwoFactor, suspendUser, unlockUser } from "@/lib/identity";
import { listTenantUsers, type AdminUserListEntry } from "@/lib/impersonate";
import { assignUserToGroup, isIpOnly, listGroups, type Group } from "@/lib/groups";
import { getPolicy, putPolicy, type Policy } from "@/lib/policy";
import { listClients, type OidcClient } from "@/lib/oidcClients";
import { listSamlSps, type SamlSp } from "@/lib/samlSps";
import { getAppGroups } from "@/lib/appGroups";
import { parseRanges } from "@/lib/bulkParse";
import { summarizeTargets } from "@/lib/provisioning";
import { fullName, getUserAppGrants, setUserAppGrants, updateUserName, updateUserRole, type UserAppGrants } from "@/lib/userProfile";
import { isSuperAdmin, loadSession, ROLE_LABELS, type Role } from "@/lib/session";
import { UpstreamError } from "@/lib/http";
import { Alert, AppIcon, Avatar, BackLink, PendingLabel, SkeletonRows, StatusBadge } from "@/components/ui";
import { useConfirm, useConfirmReason, useToast } from "@/components/feedback";
import { ResetPasswordDialog } from "@/components/ResetPasswordDialog";
import { UserSessionsDialog } from "@/components/UserSessionsDialog";
import { UserProvisioningDialog } from "@/components/UserProvisioningDialog";

type TriState = "" | "true" | "false";
const ALLOW_ANY_IP = "0.0.0.0/0";

interface AppRow {
  kind: "oidc" | "saml";
  id: string;
  name: string;
  fromOu: boolean;
}

/**
 * One person, top to bottom (docs/specs/user-profile-and-access-SPEC.md): profile, OU, sign-in rules, apps, security, danger zone.
 * Everything extra a person gets beyond their OU (more IP locations, more apps) is given here and nowhere else.
 */
export function UserProfilePage() {
  const { id = "" } = useParams();
  const navigate = useNavigate();
  const session = loadSession()!;
  const toast = useToast();
  const confirm = useConfirm();
  const confirmReason = useConfirmReason();

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [user, setUser] = useState<AdminUserListEntry | null>(null);
  const [groups, setGroups] = useState<Group[]>([]);
  const [userPolicy, setUserPolicy] = useState<Policy | null>(null);
  const [ouPolicy, setOuPolicy] = useState<Policy | null>(null);
  const [orgPolicy, setOrgPolicy] = useState<Policy | null>(null);
  const [apps, setApps] = useState<AppRow[]>([]);
  const [grants, setGrants] = useState<UserAppGrants>({ oidcClientIds: [], samlSpIds: [] });

  // edit state
  const [firstName, setFirstName] = useState("");
  const [lastName, setLastName] = useState("");
  const [savingName, setSavingName] = useState(false);
  const [savingOu, setSavingOu] = useState(false);
  const [extraIpsText, setExtraIpsText] = useState("");
  const [savingRules, setSavingRules] = useState(false);
  const [grantDraft, setGrantDraft] = useState<Set<string>>(new Set());
  const [savingApps, setSavingApps] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);
  const [dialog, setDialog] = useState<"password" | "sessions" | "provisioning" | null>(null);

  async function load() {
    setLoading(true);
    setError(null);
    try {
      const [users, groupList, org, oidc, saml, userGrants, policy] = await Promise.all([
        listTenantUsers(session.tenantId, session.token),
        listGroups(session.tenantId, session.token),
        getPolicy(session.tenantId, "TENANT", undefined, session.token),
        listClients(session.tenantId, session.token).catch(() => [] as OidcClient[]),
        listSamlSps(session.tenantId, session.token).catch(() => [] as SamlSp[]),
        getUserAppGrants(session.tenantId, id, session.token).catch(() => ({ oidcClientIds: [], samlSpIds: [] })),
        getPolicy(session.tenantId, "USER", id, session.token),
      ]);
      const u = users.find((x) => x.id === id) ?? null;
      setUser(u);
      setGroups(groupList.filter((g) => !isIpOnly(g)));
      setOrgPolicy(org);
      setUserPolicy(policy);
      setGrants(userGrants);
      setGrantDraft(new Set([...userGrants.oidcClientIds.map((x) => `oidc:${x}`), ...userGrants.samlSpIds.map((x) => `saml:${x}`)]));
      setExtraIpsText((policy?.extraAllowedCidrs ?? []).join("\n"));
      if (u) {
        setFirstName(u.firstName ?? u.displayName);
        setLastName(u.lastName ?? "");
        setOuPolicy(u.groupId ? await getPolicy(session.tenantId, "OU", u.groupId, session.token) : null);
        // Which apps the person's OU gives them (read-only here; OUs page manages those).
        const rows: AppRow[] = await Promise.all([
          ...oidc.map(async (c) => ({
            kind: "oidc" as const,
            id: c.clientId,
            name: c.name,
            fromOu: u.groupId ? (await getAppGroups("oidc-clients", c.clientId, session.tenantId, session.token).catch(() => [] as string[])).includes(u.groupId) : false,
          })),
          ...saml.map(async (s) => ({
            kind: "saml" as const,
            id: s.id,
            name: s.name,
            fromOu: u.groupId ? (await getAppGroups("saml-sps", s.id, session.tenantId, session.token).catch(() => [] as string[])).includes(u.groupId) : false,
          })),
        ]);
        setApps(rows.sort((a, b) => a.name.localeCompare(b.name)));
      }
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id]);

  if (loading) {
    return (
      <main className="page page--narrow">
        <SkeletonRows rows={6} />
      </main>
    );
  }
  if (!user) {
    return (
      <main className="page page--narrow">
        <BackLink to="/users">All users</BackLink>
        <Alert kind="error">{error ?? "This user was not found in your organization."}</Alert>
      </main>
    );
  }

  const label = `${user.displayName} (${user.email})`;
  const ou = groups.find((g) => g.id === user.groupId) ?? null;
  const mfaValue: TriState = userPolicy?.mfaRequired == null ? "" : userPolicy.mfaRequired ? "true" : "false";
  const anyIp = userPolicy?.allowedCidrs?.includes(ALLOW_ANY_IP) ?? false;

  // ---- Profile
  async function saveName() {
    if (!firstName.trim()) {
      toast.error("Enter a first name.");
      return;
    }
    setSavingName(true);
    try {
      const r = await updateUserName(session.tenantId, id, firstName.trim(), lastName.trim(), session.token);
      if (r.google === "FAILED") toast.error(`Name saved here, but not in Google Workspace: ${r.googleDetail ?? "unknown error"}`);
      else toast.success(r.google === "UPDATED" ? "Name saved, also in Google Workspace." : "Name saved.");
      setUser({ ...user!, displayName: fullName(firstName, lastName), firstName: firstName.trim(), lastName: lastName.trim() });
    } catch (err) {
      toast.error(errorMessage(err));
    } finally {
      setSavingName(false);
    }
  }

  // ---- Role (super admin only; the server also refuses changing your own role and removing the last super admin)
  const superAdmin = isSuperAdmin(session);
  const targetIsAdmin = user.role !== "USER";
  async function changeRole(next: Role) {
    if (next === user!.role) return;
    const reason = await confirmReason({
      title: `Make ${user!.displayName} ${ROLE_LABELS[next].toLowerCase()}?`,
      message:
        next === "SUPER_ADMIN"
          ? "A super admin can manage admins, the organization-wide policy, integrations and endpoint security."
          : next === "ADMIN"
            ? "An admin manages users, OUs, app access and devices, but not admins or organization-wide settings."
            : "They will lose all administrator rights.",
      confirmLabel: "Change role",
      danger: next === "USER",
    });
    if (!reason) return;
    await run("role", async () => {
      try {
        await updateUserRole(session.tenantId, id, next, reason, session.token);
        toast.success(`${user!.displayName} is now ${ROLE_LABELS[next].toLowerCase()}.`);
        await load();
      } catch (err) {
        toast.error(err instanceof UpstreamError && (err.status === 400 || err.status === 403) && err.message ? err.message : errorMessage(err));
      }
    });
  }

  // ---- OU
  async function changeOu(groupId: string) {
    if (!groupId || groupId === user!.groupId) return;
    setSavingOu(true);
    try {
      await assignUserToGroup(session.tenantId, id, groupId, session.token);
      toast.success("OU changed.");
      await load();
    } catch (err) {
      toast.error(errorMessage(err));
    } finally {
      setSavingOu(false);
    }
  }

  // ---- Sign-in rules: one USER policy row carries 2FA, "allow any IP" and the extra IPs, so every save carries the others forward.
  async function saveUserPolicy(changes: { mfa?: TriState; anyIp?: boolean; extras?: string[] }, done: string) {
    setSavingRules(true);
    try {
      const mfa = changes.mfa ?? mfaValue;
      const allowAny = changes.anyIp ?? anyIp;
      const updated = await putPolicy(
        {
          tenantId: session.tenantId,
          scope: "USER",
          scopeId: id,
          allowedCidrs: allowAny ? [ALLOW_ANY_IP] : null,
          blockedCidrs: userPolicy?.blockedCidrs ?? null,
          allowedCountries: userPolicy?.allowedCountries ?? null,
          blockedCountries: userPolicy?.blockedCountries ?? null,
          mfaRequired: mfa === "" ? null : mfa === "true",
          extraAllowedCidrs: changes.extras,
        },
        session.token,
      );
      setUserPolicy(updated);
      setExtraIpsText((updated.extraAllowedCidrs ?? []).join("\n"));
      toast.success(done);
    } catch (err) {
      toast.error(err instanceof UpstreamError && err.status === 400 ? err.message : errorMessage(err));
    } finally {
      setSavingRules(false);
    }
  }

  async function saveExtraIps() {
    const parsed = parseRanges(extraIpsText);
    if (parsed.invalid.length > 0) {
      toast.error(`Not a valid IP address or range: ${parsed.invalid.slice(0, 3).join(", ")}`);
      return;
    }
    const ok = await confirm({
      title: parsed.valid.length ? "Save extra IP locations?" : "Remove all extra IP locations?",
      message: parsed.valid.length
        ? `${user!.displayName} will be able to sign in from these ${parsed.valid.length} location(s) as well as from their OU's networks. Blocks and organization hard caps still apply.`
        : `${user!.displayName} will only be able to sign in from their OU's networks.`,
      confirmLabel: "Save",
    });
    if (!ok) return;
    await saveUserPolicy({ extras: parsed.valid }, "Extra IP locations saved.");
  }

  // ---- Apps
  async function saveApps() {
    const reason = await confirmReason({
      title: "Save extra apps?",
      message: `${user!.displayName} will be able to open the apps you ticked, in addition to their OU's apps.`,
      confirmLabel: "Save",
    });
    if (!reason) return;
    setSavingApps(true);
    try {
      const next: UserAppGrants = {
        oidcClientIds: [...grantDraft].filter((k) => k.startsWith("oidc:")).map((k) => k.slice(5)),
        samlSpIds: [...grantDraft].filter((k) => k.startsWith("saml:")).map((k) => k.slice(5)),
      };
      setGrants(await setUserAppGrants(session.tenantId, id, next, reason, session.token));
      toast.success("Extra apps saved.");
    } catch (err) {
      toast.error(err instanceof UpstreamError && err.status === 400 ? err.message : errorMessage(err));
    } finally {
      setSavingApps(false);
    }
  }

  // ---- Security and danger zone
  async function run(key: string, action: () => Promise<void>) {
    setBusy(key);
    try {
      await action();
    } catch (err) {
      toast.error(errorMessage(err));
    } finally {
      setBusy(null);
    }
  }

  const resetTwoFactor = () =>
    run("2fa", async () => {
      const ok = await confirm({
        title: "Reset two-factor authentication?",
        message: `${label} will set up a new authenticator at their next sign-in. Use this if they lost their phone.`,
        confirmLabel: "Reset 2FA",
        danger: true,
      });
      if (!ok) return;
      await resetUserTwoFactor(session.tenantId, id, session.token);
      toast.success("Two-factor authentication reset.");
    });

  const unlock = () =>
    run("unlock", async () => {
      await unlockUser(session.tenantId, id, session.token);
      toast.success(`${user.displayName} can sign in again.`);
      await load();
    });

  const setSuspended = (suspend: boolean) =>
    run("status", async () => {
      if (suspend) {
        const ok = await confirm({
          title: "Suspend user?",
          message: `${label} will be signed out right away and cannot sign in until reactivated. Also suspended in Google Workspace and connected apps.`,
          confirmLabel: "Suspend user",
          danger: true,
        });
        if (!ok) return;
      }
      const result = await (suspend ? suspendUser : reactivateUser)(session.tenantId, id, session.token);
      const { problems } = summarizeTargets(result.targets);
      if (problems.length > 0) toast.error(`${suspend ? "Suspended" : "Reactivated"}, but: ${problems.join(" | ")}`);
      else toast.success(suspend ? "User suspended." : "User reactivated.");
      await load();
    });

  const remove = () =>
    run("delete", async () => {
      const ok = await confirm({
        title: "Delete user?",
        message: `${label} will be removed from this platform and, if configured, from Google Workspace. This cannot be undone.`,
        confirmLabel: "Delete user",
        danger: true,
      });
      if (!ok) return;
      const result = await deleteUser(session.tenantId, id, session.token);
      if (result.googleWorkspaceError) toast.error(`Deleted here, but Google Workspace said: ${result.googleWorkspaceError}`);
      else toast.success("User deleted.");
      navigate("/users");
    });

  const ouAllowed = ouPolicy?.allowedCidrs ?? null;
  const orgAllowed = orgPolicy?.allowedCidrs ?? null;
  const baseAllowed = ouAllowed ?? orgAllowed;
  const baseFrom = ouAllowed ? `OU ${ou?.name ?? ""}` : orgAllowed ? "organization" : null;

  return (
    <main className="page page--narrow">
      <BackLink to="/users">All users</BackLink>
      {error && <Alert kind="error">{error}</Alert>}

      {/* 1. Profile */}
      <Section title="Profile">
        <div style={{ display: "flex", alignItems: "center", gap: 14, marginBottom: 16 }}>
          <Avatar name={user.displayName} />
          <div>
            <div style={{ fontWeight: 600, fontSize: "1.1rem" }}>{user.displayName}</div>
            <div className="field-hint">{user.email}</div>
          </div>
          <div style={{ marginLeft: "auto", display: "flex", gap: 6 }}>
            <StatusBadge tone={user.role === "USER" ? "neutral" : "info"}>{ROLE_LABELS[user.role]}</StatusBadge>
            {user.locked ? (
              <StatusBadge tone="danger">Locked</StatusBadge>
            ) : (
              <StatusBadge tone={user.status === "ACTIVE" ? "success" : "warning"}>{user.status === "ACTIVE" ? "Active" : "Suspended"}</StatusBadge>
            )}
          </div>
        </div>
        <div className="form-grid">
          <label className="login-form__field">
            First name
            <input value={firstName} onChange={(e) => setFirstName(e.target.value)} maxLength={127} />
          </label>
          <label className="login-form__field">
            Last name
            <input value={lastName} onChange={(e) => setLastName(e.target.value)} maxLength={127} />
          </label>
        </div>
        <p className="field-hint">The email address is the sign-in ID and cannot be changed here.</p>
        <div className="form-actions" style={{ justifyContent: "flex-start" }}>
          <button type="button" disabled={savingName} onClick={() => void saveName()}>
            <PendingLabel pending={savingName} idle="Save name" busy="Saving…" />
          </button>
        </div>
      </Section>

      {/* Role */}
      <Section title="Role" description="User, admin, or super admin. Only a super admin can change roles.">
        <Row label="Role" value={ROLE_LABELS[user.role]}>
          {superAdmin && user.email !== session.email && (
            <select value={user.role} disabled={busy === "role"} onChange={(e) => void changeRole(e.target.value as Role)}>
              <option value="USER">User</option>
              <option value="ADMIN">Admin</option>
              <option value="SUPER_ADMIN">Super admin</option>
            </select>
          )}
        </Row>
        {!superAdmin && targetIsAdmin && (
          <p className="field-hint">This person is an administrator: only a super admin can change their account, password, 2FA or status.</p>
        )}
      </Section>

      {/* 2. OU */}
      <Section title="OU" description="Every user is in exactly one OU. The OU decides their apps, IP networks and 2FA unless this page adds something for them.">
        {!user.groupId && <Alert kind="error">This user is not in an OU yet. Choose one.</Alert>}
        <label className="login-form__field" style={{ maxWidth: 360 }}>
          OU
          <select value={user.groupId ?? ""} disabled={savingOu} onChange={(e) => void changeOu(e.target.value)}>
            {!user.groupId && <option value="">Choose an OU…</option>}
            {groups.map((g) => (
              <option key={g.id} value={g.id}>
                {g.name}
              </option>
            ))}
          </select>
        </label>
      </Section>

      {/* 3. Sign-in rules */}
      <Section title="Sign-in rules" description="Where this person may sign in from. Their own extra locations are added to the OU's; a block anywhere still wins.">
        <Row label="Networks from" value={baseAllowed ? `${baseAllowed.join(", ")} (from the ${baseFrom})` : "Any network (no IP list applies)"} />
        <Row label="Allow any IP" value={anyIp ? "Yes: exempt from every IP list" : "No"}>
          <label className="checkbox-field">
            <input type="checkbox" checked={anyIp} disabled={savingRules} onChange={(e) => void saveUserPolicy({ anyIp: e.target.checked }, e.target.checked ? "Any IP allowed for this user." : "IP lists apply again.")} />
            Allow any IP
          </label>
        </Row>
        <Row label="Two-factor" value={mfaValue === "" ? "As the OU / organization says" : mfaValue === "true" ? "Required" : "Not required"}>
          <select value={mfaValue} disabled={savingRules} onChange={(e) => void saveUserPolicy({ mfa: e.target.value as TriState }, "2FA setting saved.")}>
            <option value="">Inherit</option>
            <option value="true">Required</option>
            <option value="false">Not required</option>
          </select>
        </Row>
        <label className="login-form__field" style={{ marginTop: 12 }}>
          Extra IP locations for this user
          <textarea
            rows={4}
            value={extraIpsText}
            onChange={(e) => setExtraIpsText(e.target.value)}
            placeholder={"One per line, for example\n182.72.215.2\n110.235.228.0/24"}
          />
          <span className="field-hint">Added to the OU's networks. IPv4 addresses or ranges, one per line or separated by commas.</span>
        </label>
        <div className="form-actions" style={{ justifyContent: "flex-start" }}>
          <button type="button" disabled={savingRules} onClick={() => void saveExtraIps()}>
            <PendingLabel pending={savingRules} idle="Save extra locations" busy="Saving…" />
          </button>
        </div>
      </Section>

      {/* 4. Apps */}
      <Section title="Apps" description="Apps from the OU are shown for reference. Tick an app to give it to this person as well.">
        {apps.length === 0 && <p className="field-hint">No connected apps yet.</p>}
        {apps.map((a) => {
          const key = `${a.kind}:${a.id}`;
          const extra = grantDraft.has(key);
          return (
            <div key={key} className="profile-row">
              <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                <AppIcon name={a.name} size={28} />
                <span>{a.name}</span>
              </div>
              {a.fromOu ? (
                <StatusBadge tone="success">From OU</StatusBadge>
              ) : (
                <label className="checkbox-field">
                  <input
                    type="checkbox"
                    checked={extra}
                    onChange={(e) =>
                      setGrantDraft((prev) => {
                        const next = new Set(prev);
                        if (e.target.checked) next.add(key);
                        else next.delete(key);
                        return next;
                      })
                    }
                  />
                  Extra for this user
                </label>
              )}
            </div>
          );
        })}
        {apps.some((a) => !a.fromOu) && (
          <div className="form-actions" style={{ justifyContent: "flex-start" }}>
            <button type="button" disabled={savingApps || sameGrants(grants, grantDraft)} onClick={() => void saveApps()}>
              <PendingLabel pending={savingApps} idle="Save extra apps" busy="Saving…" />
            </button>
          </div>
        )}
        <div className="form-actions" style={{ justifyContent: "flex-start" }}>
          <button type="button" className="btn-secondary" onClick={() => setDialog("provisioning")}>
            Accounts in connected apps
          </button>
        </div>
      </Section>

      {/* 5. Security */}
      <Section title="Security">
        <ActionRow title="Reset password" description="Set a new password for this person. They must change it at next sign-in if your policy says so.">
          <button type="button" className="btn-secondary" onClick={() => setDialog("password")}>
            Reset password
          </button>
        </ActionRow>
        <ActionRow title="Reset two-factor (MFA)" description="Use this if they lost their phone. They set up a new authenticator at next sign-in.">
          <button type="button" className="btn-secondary" disabled={busy === "2fa"} onClick={() => void resetTwoFactor()}>
            <PendingLabel pending={busy === "2fa"} idle="Reset 2FA" busy="Resetting…" />
          </button>
        </ActionRow>
        {user.locked && (
          <ActionRow title="Unlock account" description="Locked after too many failed sign-ins.">
            <button type="button" disabled={busy === "unlock"} onClick={() => void unlock()}>
              <PendingLabel pending={busy === "unlock"} idle="Unlock" busy="Unlocking…" />
            </button>
          </ActionRow>
        )}
        <ActionRow title="Active sessions" description="See where they are signed in, and sign them out everywhere.">
          <button type="button" className="btn-secondary" onClick={() => setDialog("sessions")}>
            Sessions
          </button>
        </ActionRow>
      </Section>

      {/* 6. Danger zone */}
      <Section title="Danger zone">
        <ActionRow
          title={user.status === "ACTIVE" ? "Suspend user" : "Reactivate user"}
          description={user.status === "ACTIVE" ? "Signs them out now and blocks sign-in, here and in Google Workspace." : "Lets them sign in again."}
        >
          <button type="button" className={user.status === "ACTIVE" ? "btn-secondary" : ""} disabled={busy === "status"} onClick={() => void setSuspended(user.status === "ACTIVE")}>
            <PendingLabel pending={busy === "status"} idle={user.status === "ACTIVE" ? "Suspend" : "Reactivate"} busy="Saving…" />
          </button>
        </ActionRow>
        <ActionRow title="Delete user" description="Removes the account here and, if configured, in Google Workspace. Cannot be undone.">
          <button type="button" className="btn-danger" disabled={busy === "delete"} onClick={() => void remove()}>
            <PendingLabel pending={busy === "delete"} idle="Delete" busy="Deleting…" />
          </button>
        </ActionRow>
      </Section>

      {dialog === "password" && <ResetPasswordDialog userId={id} userLabel={user.displayName} onClose={() => setDialog(null)} />}
      {dialog === "sessions" && <UserSessionsDialog userId={id} userLabel={label} onClose={() => setDialog(null)} />}
      {dialog === "provisioning" && <UserProvisioningDialog userId={id} userLabel={label} onClose={() => setDialog(null)} />}
    </main>
  );
}

function Section({ title, description, children }: { title: string; description?: string; children: ReactNode }) {
  return (
    <section className="card card--padded" style={{ marginBottom: 18 }}>
      <h3 className="card__title">{title}</h3>
      {description && <p className="card__desc">{description}</p>}
      {children}
    </section>
  );
}

function Row({ label, value, children }: { label: string; value: string; children?: ReactNode }) {
  return (
    <div className="profile-row">
      <div>
        <strong>{label}</strong>
        <div className="field-hint" style={{ wordBreak: "break-word" }}>
          {value}
        </div>
      </div>
      {children}
    </div>
  );
}

function ActionRow({ title, description, children }: { title: string; description: string; children: ReactNode }) {
  return (
    <div className="profile-row">
      <div>
        <strong>{title}</strong>
        <div className="field-hint">{description}</div>
      </div>
      {children}
    </div>
  );
}

function sameGrants(saved: UserAppGrants, draft: Set<string>): boolean {
  const savedKeys = new Set([...saved.oidcClientIds.map((x) => `oidc:${x}`), ...saved.samlSpIds.map((x) => `saml:${x}`)]);
  return savedKeys.size === draft.size && [...draft].every((k) => savedKeys.has(k));
}

function errorMessage(err: unknown): string {
  if (err instanceof UpstreamError) {
    if (err.status === 401) return "Your session expired. Please sign in again.";
    if (err.status === 403) return "You don't have permission to do this.";
    if (err.status === 400 && err.message) return err.message;
    return "This is temporarily unavailable. Please try again.";
  }
  return "This is temporarily unavailable. Please try again.";
}
