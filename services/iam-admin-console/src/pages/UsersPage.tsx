import { useEffect, useState } from "react";
import QRCode from "qrcode";
import {
  createUser,
  deleteUser,
  reactivateUser,
  resetUserTwoFactor,
  suspendUser,
  unlockUser,
  DEFAULT_GOOGLE_WORKSPACE_LICENSE_SKU_ID,
  GOOGLE_WORKSPACE_LICENSE_PLANS,
  type CreatedUser,
} from "@/lib/identity";
import { summarizeTargets } from "@/lib/provisioning";
import { listTenantUsers, type AdminUserListEntry } from "@/lib/impersonate";
import { getPolicy, putPolicy, type Policy } from "@/lib/policy";
import { listGroups, assignUserToGroup, isIpOnly, type Group } from "@/lib/groups";
import { getGoogleWorkspaceConfig } from "@/lib/googleWorkspace";
import { loadSession } from "@/lib/session";
import { getTenant } from "@/lib/tenant";
import { userSignInLink } from "@/lib/signInLink";
import { config } from "@/lib/config";
import { UpstreamError } from "@/lib/http";
import {
  Alert,
  Avatar,
  EmptyState,
  PageHeader,
  Pagination,
  PendingLabel,
  SkeletonRows,
  SortableTh,
  StatusBadge,
  TableToolbar,
} from "@/components/ui";
import { useConfirm, useToast } from "@/components/feedback";
import { useTable } from "@/lib/useTable";
import { UserSessionsDialog } from "@/components/UserSessionsDialog";
import { UserProvisioningDialog } from "@/components/UserProvisioningDialog";
import { ResetPasswordDialog } from "@/components/ResetPasswordDialog";
import { UserIpGroupsDialog } from "@/components/UserIpGroupsDialog";

// "" / "true" / "false" rather than boolean | null directly -- an HTML
// <select> only ever carries a string value, and this third state
// ("" = inherit from group/tenant policy, AP-4's merge) is a real,
// meaningfully different choice from an explicit true or false, not an
// unset default to collapse away.
type TriState = "" | "true" | "false";

// A real CIDR that matches every IPv4 address -- not "no opinion" (which
// a null/absent value already means and would just inherit the tenant's
// restriction), but an explicit, resolvable override: USER scope beats
// TENANT scope in the merge (AP-4) unless the tenant marks the attribute
// as a hard cap, in which case nothing, not even this, can unblock them --
// see docs/DECISIONS.md: that's intentional, a hard cap is meant to be
// absolute.
const ALLOW_ANY_IP = "0.0.0.0/0";

// What the tenant's policy currently demands of a new password (FR-3.1).
interface PasswordRules {
  minLength: number;
  upper: boolean;
  lower: boolean;
  digit: boolean;
  symbol: boolean;
}

const DEFAULT_RULES: PasswordRules = { minLength: 8, upper: false, lower: false, digit: false, symbol: false };

function describeRules(r: PasswordRules): string {
  const extras = [r.upper && "an uppercase letter", r.lower && "a lowercase letter", r.digit && "a number", r.symbol && "a symbol"].filter(
    Boolean,
  ) as string[];
  const base = `At least ${r.minLength} characters`;
  return extras.length === 0 ? `${base}.` : `${base}, including ${extras.join(", ")}.`;
}

// Client-side mirror of iam-identity-svc's PasswordRules, only so the admin
// gets instant feedback; the server is what actually enforces it.
function firstViolation(password: string, r: PasswordRules): string | null {
  if (password.length < r.minLength) return `The password must be at least ${r.minLength} characters.`;
  if (r.upper && !/\p{Lu}/u.test(password)) return "The password needs an uppercase letter.";
  if (r.lower && !/\p{Ll}/u.test(password)) return "The password needs a lowercase letter.";
  if (r.digit && !/\p{Nd}/u.test(password)) return "The password needs a number.";
  if (r.symbol && !/[^\p{L}\p{Nd}\s]/u.test(password)) return "The password needs a symbol.";
  return null;
}

export function UsersPage() {
  const session = loadSession()!;
  const toast = useToast();
  const confirm = useConfirm();
  const [email, setEmail] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState<"ADMIN" | "USER">("USER");
  const [createInGoogleWorkspace, setCreateInGoogleWorkspace] = useState(true);
  const [googleWorkspaceConfigured, setGoogleWorkspaceConfigured] = useState(false);
  const [googleWorkspaceLicenseSkuId, setGoogleWorkspaceLicenseSkuId] = useState(
    DEFAULT_GOOGLE_WORKSPACE_LICENSE_SKU_ID,
  );
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const [showCreate, setShowCreate] = useState(false);
  const [rules, setRules] = useState<PasswordRules>(DEFAULT_RULES);
  const [unlockingUserId, setUnlockingUserId] = useState<string | null>(null);
  const [sessionsFor, setSessionsFor] = useState<{ id: string; label: string } | null>(null);
  const [provisioningFor, setProvisioningFor] = useState<{ id: string; label: string } | null>(null);
  const [changingStatusId, setChangingStatusId] = useState<string | null>(null);
  const [resettingTwoFactorId, setResettingTwoFactorId] = useState<string | null>(null);
  const [resetPasswordFor, setResetPasswordFor] = useState<{ id: string; label: string } | null>(null);
  const [ipGroupsFor, setIpGroupsFor] = useState<{ id: string; label: string; current: string[] } | null>(null);
  const [justCreated, setJustCreated] = useState<CreatedUser | null>(null);
  const [qrDataUrl, setQrDataUrl] = useState<string | null>(null);
  // What the admin hands to the new user. The password is kept only until this card is closed.
  const [handover, setHandover] = useState<{ link: string; email: string; password: string } | null>(null);

  const [users, setUsers] = useState<AdminUserListEntry[]>([]);
  const [groups, setGroups] = useState<Group[]>([]);
  // The full policy per user, not just derived flags -- putPolicy fully
  // overwrites a policy row rather than merging (confirmed in
  // iam-policy-svc's PolicyService.putPolicy: every field is assigned
  // unconditionally from the request). Two independent controls on this
  // page (2FA, "allow any IP") both write to the same USER-scope row, so
  // each write has to carry the other's current value forward or it
  // silently wipes it -- keeping the whole object here is what makes
  // that possible.
  const [userPolicies, setUserPolicies] = useState<Map<string, Policy | null>>(new Map());
  const [loadingUsers, setLoadingUsers] = useState(true);
  const [togglingUserId, setTogglingUserId] = useState<string | null>(null);
  const [deletingUserId, setDeletingUserId] = useState<string | null>(null);
  const [savingGroupUserId, setSavingGroupUserId] = useState<string | null>(null);
  const [savingMfaUserId, setSavingMfaUserId] = useState<string | null>(null);

  async function refreshUsers() {
    setLoadingUsers(true);
    try {
      const [list, groupList] = await Promise.all([
        listTenantUsers(session.tenantId, session.token),
        listGroups(session.tenantId, session.token),
      ]);
      setUsers(list);
      setGroups(groupList);
      const policies = await Promise.all(
        list.map((u) => getPolicy(session.tenantId, "USER", u.id, session.token)),
      );
      const policyMap = new Map<string, Policy | null>();
      list.forEach((u, i) => policyMap.set(u.id, policies[i]));
      setUserPolicies(policyMap);
    } catch {
      // Non-fatal -- the create-user form above still works even if this
      // management list can't load.
    } finally {
      setLoadingUsers(false);
    }
  }

  useEffect(() => {
    void refreshUsers();
    // Only offer the checkbox at all if this tenant actually has Google
    // Workspace configured -- otherwise it's a confusing option that can
    // never do anything (see Settings -> Google Workspace).
    void getPolicy(session.tenantId, "TENANT", undefined, session.token)
      .then((p) => {
        if (p) {
          setRules({
            minLength: p.passwordMinLength ?? 8,
            upper: p.passwordRequireUppercase ?? false,
            lower: p.passwordRequireLowercase ?? false,
            digit: p.passwordRequireDigit ?? false,
            symbol: p.passwordRequireSymbol ?? false,
          });
        }
      })
      .catch(() => undefined);
    void getGoogleWorkspaceConfig(session.tenantId, session.token)
      .then((config) => setGoogleWorkspaceConfigured(config !== null))
      .catch(() => setGoogleWorkspaceConfigured(false));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Suspending signs the user out at once and suspends them in Google Workspace and
  // every connected app; reactivating reverses it. Problems downstream never undo it.
  async function handleSuspend(userId: string, label: string) {
    const ok = await confirm({
      title: "Suspend user?",
      message: `${label} will be signed out right away and cannot sign in until you reactivate them. They are also suspended in Google Workspace and in connected apps.`,
      confirmLabel: "Suspend user",
      danger: true,
    });
    if (!ok) return;
    await changeStatus(userId, true);
  }

  async function changeStatus(userId: string, suspend: boolean) {
    setChangingStatusId(userId);
    try {
      const result = await (suspend ? suspendUser : reactivateUser)(session.tenantId, userId, session.token);
      const { done, problems } = summarizeTargets(result.targets);
      const lead = suspend
        ? `User suspended${result.sessionsEnded > 0 ? ` and signed out of ${result.sessionsEnded} session${result.sessionsEnded === 1 ? "" : "s"}` : ""}.`
        : "User reactivated.";
      if (problems.length > 0) toast.error(`${lead} But: ${problems.join(" | ")}`);
      else toast.success(done ? `${lead} ${done}.` : lead);
      await refreshUsers();
    } catch (err) {
      toast.error(errorMessage(err));
    } finally {
      setChangingStatusId(null);
    }
  }

  // Lost-phone recovery: deletes the user's enrolled authenticator. Nobody -- not this admin, not
  // anyone -- ever sees the old secret or a new one here; the user gets a fresh QR themselves the
  // next time they sign in needing a code. Doesn't suspend them or touch their sessions.
  async function handleResetTwoFactor(userId: string, label: string) {
    const ok = await confirm({
      title: "Reset two-factor authentication?",
      message: `${label} will be asked to set up a new authenticator the next time they sign in with a code. Use this if they lost their phone. This does not sign them out or suspend their account.`,
      confirmLabel: "Reset 2FA",
      danger: true,
    });
    if (!ok) return;
    setResettingTwoFactorId(userId);
    try {
      await resetUserTwoFactor(session.tenantId, userId, session.token);
      toast.success(`${label}'s two-factor authentication was reset. They'll set up a new one at their next sign-in.`);
    } catch (err) {
      toast.error(errorMessage(err));
    } finally {
      setResettingTwoFactorId(null);
    }
  }

  async function handleUnlock(userId: string, label: string) {
    setUnlockingUserId(userId);
    try {
      await unlockUser(session.tenantId, userId, session.token);
      toast.success(`${label} can sign in again.`);
      await refreshUsers();
    } catch (err) {
      toast.error(errorMessage(err));
    } finally {
      setUnlockingUserId(null);
    }
  }

  async function handleDelete(userId: string, label: string) {
    const ok = await confirm({
      title: "Delete user?",
      message: `${label} will be removed from this platform and, if configured, from Google Workspace too. This cannot be undone.`,
      confirmLabel: "Delete user",
      danger: true,
    });
    if (!ok) return;
    setDeletingUserId(userId);
    try {
      const result = await deleteUser(session.tenantId, userId, session.token);
      const { problems } = summarizeTargets(result.appProvisioning);
      if (result.googleWorkspaceError) problems.unshift(`Google Workspace: ${result.googleWorkspaceError}`);
      if (problems.length > 0) {
        toast.error(`User deleted here, but not everywhere: ${problems.join(" | ")}`);
      } else {
        toast.success("User deleted.");
      }
      await refreshUsers();
    } catch (err) {
      toast.error(errorMessage(err));
    } finally {
      setDeletingUserId(null);
    }
  }

  // Consolidated per-user management (2026-10-26): group, 2FA override,
  // and "allow any IP" all settable right here on the user they apply to,
  // instead of needing a separate trip to the Groups page to set a group,
  // which previously had no per-user 2FA control of its own at all --
  // only the group-level one existed. Both routes (here, and the Groups
  // page's own assignUserToGroup) write to the exact same backend field,
  // so either one keeps the other in sync.
  async function handleGroupChange(userId: string, groupId: string) {
    setSavingGroupUserId(userId);
    try {
      await assignUserToGroup(session.tenantId, userId, groupId || null, session.token);
      setUsers((prev) => prev.map((u) => (u.id === userId ? { ...u, groupId: groupId || null } : u)));
      toast.success("OU updated.");
    } catch (err) {
      toast.error(errorMessage(err));
    } finally {
      setSavingGroupUserId(null);
    }
  }

  async function handleMfaChange(userId: string, value: TriState) {
    setSavingMfaUserId(userId);
    try {
      const existing = userPolicies.get(userId);
      const updated = await putPolicy(
        {
          tenantId: session.tenantId,
          scope: "USER",
          scopeId: userId,
          allowedCidrs: existing?.allowedCidrs ?? null,
          blockedCidrs: existing?.blockedCidrs ?? null,
          allowedCountries: existing?.allowedCountries ?? null,
          blockedCountries: existing?.blockedCountries ?? null,
          mfaRequired: value === "" ? null : value === "true",
        },
        session.token,
      );
      setUserPolicies((prev) => new Map(prev).set(userId, updated));
      toast.success("2FA setting updated.");
    } catch (err) {
      toast.error(errorMessage(err));
    } finally {
      setSavingMfaUserId(null);
    }
  }

  async function toggleAllowAnyIp(userId: string, allow: boolean) {
    setTogglingUserId(userId);
    try {
      const existing = userPolicies.get(userId);
      const updated = await putPolicy(
        {
          tenantId: session.tenantId,
          scope: "USER",
          scopeId: userId,
          // Turning it off clears the override entirely (null), not "set
          // to empty" -- that's what lets this user fall back to
          // inheriting whatever the tenant/group policy says next, rather
          // than permanently pinning an empty allow-list (which would
          // mean "allow nothing" and lock them out completely).
          allowedCidrs: allow ? [ALLOW_ANY_IP] : null,
          blockedCidrs: existing?.blockedCidrs ?? null,
          allowedCountries: existing?.allowedCountries ?? null,
          blockedCountries: existing?.blockedCountries ?? null,
          mfaRequired: existing?.mfaRequired ?? null,
        },
        session.token,
      );
      setUserPolicies((prev) => new Map(prev).set(userId, updated));
      toast.success(allow ? "User can now sign in from any IP." : "IP restriction restored.");
    } catch (err) {
      toast.error(errorMessage(err));
    } finally {
      setTogglingUserId(null);
    }
  }

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (!email || !displayName || !password) {
      setError("Enter an email, display name and a temporary password.");
      return;
    }
    const violation = firstViolation(password, rules);
    if (violation) {
      setError(violation);
      return;
    }
    setPending(true);
    try {
      const created = await createUser(
        session.tenantId, email, displayName, password, role, session.token,
        googleWorkspaceConfigured && createInGoogleWorkspace,
        googleWorkspaceLicenseSkuId,
      );
      const subdomain = await getTenant(session.tenantId).then((t) => t.subdomain).catch(() => null);
      setHandover({ link: userSignInLink(config.loginPortalUrl, subdomain), email: created.email, password });
      setJustCreated(created);
      setQrDataUrl(await QRCode.toDataURL(created.provisioningUri));
      setEmail("");
      setDisplayName("");
      setPassword("");
      setRole("USER");
      setCreateInGoogleWorkspace(true);
      setGoogleWorkspaceLicenseSkuId(DEFAULT_GOOGLE_WORKSPACE_LICENSE_SKU_ID);
      setShowCreate(false);
      await refreshUsers();
    } catch (err) {
      if (err instanceof UpstreamError && err.status === 409) {
        setError("A user with that email already exists.");
      } else if (err instanceof UpstreamError && err.status === 400 && err.message) {
        // e.g. the tenant's password rules, worded by the server.
        setError(err.message);
      } else {
        setError(errorMessage(err));
      }
    } finally {
      setPending(false);
    }
  }

  const groupName = (id: string | null) => groups.find((g) => g.id === id)?.name ?? "";
  const table = useTable(users, {
    searchText: (u) => `${u.displayName} ${u.email} ${u.role} ${u.status} ${groupName(u.groupId)}`,
    sorters: {
      name: (a, b) => a.displayName.localeCompare(b.displayName),
      role: (a, b) => a.role.localeCompare(b.role),
      status: (a, b) => a.status.localeCompare(b.status),
      group: (a, b) => groupName(a.groupId).localeCompare(groupName(b.groupId)),
    },
    initialSort: { key: "name", dir: "asc" },
  });

  return (
    <main className="page">
      <PageHeader
        title="Users"
        subtitle="Create accounts and manage each person's OU, two-factor requirement, and IP access in one place."
        actions={
          <button type="button" onClick={() => setShowCreate((v) => !v)}>
            {showCreate ? "Cancel" : "+ Add user"}
          </button>
        }
      />

      {error && <Alert kind="error">{error}</Alert>}

      {justCreated && qrDataUrl && (
        <div className="card card--padded" style={{ marginBottom: 24 }}>
          <h3 className="card__title">
            {justCreated.displayName} <StatusBadge tone="success">Created</StatusBadge>
          </h3>
          <p className="card__desc">
            {justCreated.email} was created as {justCreated.role}. Share the password with them directly (shown once,
            not stored for retrieval). They also need this authenticator QR code to sign in, since every login
            requires a second factor. Scan it now, before this screen is closed.
          </p>
          {handover && (
            <div className="card card--padded" style={{ marginBottom: 16 }}>
              <h4 className="card__title">Sign-in details for {justCreated.displayName}</h4>
              <p className="card__desc">Send these to the user. The password is shown only now and is not stored for retrieval.</p>
              {([["Sign-in link", handover.link], ["Email", handover.email], ["Temporary password", handover.password]] as const).map(
                ([label, value]) => (
                  <div key={label} style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 6, flexWrap: "wrap" }}>
                    <strong style={{ minWidth: 150 }}>{label}</strong>
                    <code style={{ wordBreak: "break-all" }}>{value}</code>
                    <button type="button" className="btn-secondary" onClick={() => void navigator.clipboard.writeText(value).then(() => toast.success(`${label} copied`))}>
                      Copy
                    </button>
                  </div>
                ),
              )}
              <button
                type="button"
                className="btn-secondary"
                onClick={() =>
                  void navigator.clipboard
                    .writeText(`Sign in: ${handover.link}
Email: ${handover.email}
Temporary password: ${handover.password}`)
                    .then(() => toast.success("Sign-in details copied"))
                }
              >
                Copy all
              </button>
            </div>
          )}
          <div className="qr-wrap">
            <img src={qrDataUrl} alt="TOTP QR code" width={180} height={180} />
          </div>
          <p className="hint">
            Can't scan right now? Manual key (time-based): <code>{justCreated.totpSecret}</code>
          </p>
          <p className="hint">They can enroll additional or replacement devices later on the "My Security" page.</p>
          {justCreated.googleWorkspaceProvisioned && (
            <Alert kind="success">Also created in Google Workspace. No separate Google password is needed to sign in.</Alert>
          )}
          {justCreated.googleWorkspaceError && (
            <Alert kind="error">Google Workspace account creation failed: {justCreated.googleWorkspaceError}</Alert>
          )}
          {justCreated.googleWorkspaceProvisioned && justCreated.googleWorkspaceLicenseAssigned && (
            <Alert kind="success">Google Workspace plan assigned.</Alert>
          )}
          {justCreated.googleWorkspaceProvisioned && justCreated.googleWorkspaceLicenseError && (
            <Alert kind="error">Google Workspace plan assignment failed: {justCreated.googleWorkspaceLicenseError}</Alert>
          )}
          {summarizeTargets(justCreated.appProvisioning).done && (
            <Alert kind="success">{summarizeTargets(justCreated.appProvisioning).done}.</Alert>
          )}
          {summarizeTargets(justCreated.appProvisioning).problems.length > 0 && (
            <Alert kind="error">
              Could not create the user in: {summarizeTargets(justCreated.appProvisioning).problems.join(" | ")}. Open the
              user's Apps to retry.
            </Alert>
          )}
          <div className="form-actions">
            <button type="button" className="btn-secondary" onClick={() => { setJustCreated(null); setHandover(null); }}>
              Done
            </button>
          </div>
        </div>
      )}

      {showCreate && (
        <form className="card card--padded" style={{ marginBottom: 24 }} onSubmit={(e) => void handleCreate(e)}>
          <h3 className="card__title">New user</h3>
          <p className="card__desc">They'll sign in with these credentials plus an authenticator app.</p>

          <div className="form-grid">
            <label className="login-form__field">
              Email
              <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} required />
            </label>

            <label className="login-form__field">
              Display name
              <input type="text" value={displayName} onChange={(e) => setDisplayName(e.target.value)} required />
            </label>

            <label className="login-form__field">
              Temporary password
              <input
                type="text"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
                minLength={rules.minLength}
                placeholder={`At least ${rules.minLength} characters`}
              />
              <span className="field-hint">{describeRules(rules)}</span>
            </label>

            <label className="login-form__field">
              Role
              <select value={role} onChange={(e) => setRole(e.target.value as "ADMIN" | "USER")}>
                <option value="USER">User</option>
                <option value="ADMIN">Admin</option>
              </select>
            </label>
          </div>

          {googleWorkspaceConfigured && (
            <>
              <label className="checkbox-field" style={{ marginTop: 16 }}>
                <input
                  type="checkbox"
                  checked={createInGoogleWorkspace}
                  onChange={(e) => setCreateInGoogleWorkspace(e.target.checked)}
                />
                Also create this user in Google Workspace
              </label>

              {createInGoogleWorkspace && (
                <label className="login-form__field" style={{ marginTop: 12, maxWidth: 320 }}>
                  Google Workspace plan
                  <select
                    value={googleWorkspaceLicenseSkuId}
                    onChange={(e) => setGoogleWorkspaceLicenseSkuId(e.target.value)}
                  >
                    {GOOGLE_WORKSPACE_LICENSE_PLANS.map((plan) => (
                      <option key={plan.skuId} value={plan.skuId}>
                        {plan.label}
                      </option>
                    ))}
                  </select>
                  <span className="field-hint">Defaults to Business Starter. Only plans your Workspace account is entitled to will succeed.</span>
                </label>
              )}
            </>
          )}

          <div className="form-actions">
            <button type="button" className="btn-secondary" onClick={() => setShowCreate(false)} disabled={pending}>
              Cancel
            </button>
            <button type="submit" disabled={pending}>
              <PendingLabel pending={pending} idle="Create user" busy="Creating…" />
            </button>
          </div>
        </form>
      )}

      <div className="section-title">
        <h2>All users</h2>
      </div>

      {loadingUsers ? (
        <SkeletonRows rows={5} />
      ) : users.length === 0 ? (
        <EmptyState
          title="No users yet"
          description="Add your first user to get started."
          action={
            <button type="button" onClick={() => setShowCreate(true)}>
              + Add user
            </button>
          }
        />
      ) : (
        <>
        <TableToolbar
          query={table.query}
          onQuery={table.setQuery}
          placeholder="Search by name, email, role or OU"
          summary={`${table.filteredCount} of ${table.total} users`}
        />
        <div className="card table-card">
          <table>
            <thead>
              <tr>
                <SortableTh label="User" sortKey="name" sort={table.sort} onSort={table.toggleSort} />
                <SortableTh label="Role" sortKey="role" sort={table.sort} onSort={table.toggleSort} />
                <SortableTh label="Status" sortKey="status" sort={table.sort} onSort={table.toggleSort} />
                <SortableTh label="OU" sortKey="group" sort={table.sort} onSort={table.toggleSort} />
                <th>2FA</th>
                <th title="Exempt from every IP restriction">Any IP</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {table.filteredCount === 0 && (
                <tr className="table-empty-row">
                  <td colSpan={7}>No users match "{table.query}".</td>
                </tr>
              )}
              {table.pageRows.map((u) => {
                const mfaValue: TriState =
                  userPolicies.get(u.id)?.mfaRequired === null || userPolicies.get(u.id)?.mfaRequired === undefined
                    ? ""
                    : userPolicies.get(u.id)!.mfaRequired
                      ? "true"
                      : "false";
                const anyIpAllowed = userPolicies.get(u.id)?.allowedCidrs?.includes(ALLOW_ANY_IP) ?? false;
                return (
                  <tr key={u.id}>
                    <td>
                      <div className="cell-user">
                        <Avatar name={u.displayName} />
                        <div>
                          <div className="cell-user__name">{u.displayName}</div>
                          <div className="cell-user__sub">{u.email}</div>
                        </div>
                      </div>
                    </td>
                    <td>
                      <StatusBadge tone={u.role === "ADMIN" ? "info" : "neutral"}>{u.role}</StatusBadge>
                    </td>
                    <td>
                      {u.locked ? (
                        <StatusBadge tone="danger">{u.permanentlyLocked ? "Locked until unlocked" : "Locked"}</StatusBadge>
                      ) : (
                        <StatusBadge tone={u.status === "ACTIVE" ? "success" : "warning"}>
                          {u.status === "ACTIVE" ? "Active" : "Suspended"}
                        </StatusBadge>
                      )}
                    </td>
                    <td>
                      <select
                        value={u.groupId ?? ""}
                        disabled={savingGroupUserId === u.id}
                        onChange={(e) => void handleGroupChange(u.id, e.target.value)}
                      >
                        <option value="">No OU</option>
                        {groups.filter((g) => !isIpOnly(g)).map((g) => (
                          <option key={g.id} value={g.id}>
                            {g.name}
                          </option>
                        ))}
                      </select>
                    </td>
                    <td>
                      <select
                        value={mfaValue}
                        disabled={savingMfaUserId === u.id}
                        onChange={(e) => void handleMfaChange(u.id, e.target.value as TriState)}
                      >
                        <option value="">Inherit</option>
                        <option value="true">Required</option>
                        <option value="false">Not required</option>
                      </select>
                    </td>
                    <td>
                      <label className="checkbox-field">
                        <input
                          type="checkbox"
                          checked={anyIpAllowed}
                          disabled={togglingUserId === u.id}
                          onChange={(e) => void toggleAllowAnyIp(u.id, e.target.checked)}
                        />
                        {anyIpAllowed ? "Allowed" : "Restricted"}
                      </label>
                    </td>
                    <td>
                      <div className="row-actions">
                        {u.locked && (
                          <button
                            type="button"
                            className="btn-sm"
                            disabled={unlockingUserId === u.id}
                            onClick={() => void handleUnlock(u.id, `${u.displayName}`)}
                          >
                            <PendingLabel pending={unlockingUserId === u.id} idle="Unlock" busy="Unlocking…" />
                          </button>
                        )}
                        <button
                          type="button"
                          className="btn-secondary btn-sm"
                          onClick={() => setSessionsFor({ id: u.id, label: `${u.displayName} (${u.email})` })}
                        >
                          Sessions
                        </button>
                        <button
                          type="button"
                          className="btn-secondary btn-sm"
                          onClick={() => setProvisioningFor({ id: u.id, label: `${u.displayName} (${u.email})` })}
                        >
                          Apps
                        </button>
                        {groups.some(isIpOnly) && (
                          <button
                            type="button"
                            className="btn-secondary btn-sm"
                            title="The IP-only OUs (for example one per branch) this user belongs to"
                            onClick={() => setIpGroupsFor({ id: u.id, label: u.displayName, current: u.ipGroupIds ?? [] })}
                          >
                            IP groups{(u.ipGroupIds ?? []).length > 0 ? ` (${(u.ipGroupIds ?? []).length})` : ""}
                          </button>
                        )}
                        <button
                          type="button"
                          className="btn-secondary btn-sm"
                          title="Set a new password for this user"
                          onClick={() => setResetPasswordFor({ id: u.id, label: u.displayName })}
                        >
                          Reset password
                        </button>
                        <button
                          type="button"
                          className="btn-secondary btn-sm"
                          disabled={resettingTwoFactorId === u.id}
                          title="Use this if they lost their phone"
                          onClick={() => void handleResetTwoFactor(u.id, `${u.displayName} (${u.email})`)}
                        >
                          <PendingLabel pending={resettingTwoFactorId === u.id} idle="Reset 2FA" busy="Resetting…" />
                        </button>
                        {u.status === "ACTIVE" ? (
                          <button
                            type="button"
                            className="btn-secondary btn-sm"
                            disabled={changingStatusId === u.id}
                            onClick={() => void handleSuspend(u.id, `${u.displayName} (${u.email})`)}
                          >
                            <PendingLabel pending={changingStatusId === u.id} idle="Suspend" busy="Suspending…" />
                          </button>
                        ) : (
                          <button
                            type="button"
                            className="btn-sm"
                            disabled={changingStatusId === u.id}
                            onClick={() => void changeStatus(u.id, false)}
                          >
                            <PendingLabel pending={changingStatusId === u.id} idle="Reactivate" busy="Reactivating…" />
                          </button>
                        )}
                        <button
                          type="button"
                          className="btn-danger btn-sm"
                          disabled={deletingUserId === u.id}
                          onClick={() => void handleDelete(u.id, `${u.displayName} (${u.email})`)}
                        >
                          <PendingLabel pending={deletingUserId === u.id} idle="Delete" busy="Deleting…" />
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          <Pagination
            page={table.page}
            pageCount={table.pageCount}
            pageSize={table.pageSize}
            filteredCount={table.filteredCount}
            onPage={table.setPage}
            onPageSize={table.setPageSize}
          />
        </div>
        </>
      )}
      {ipGroupsFor && (
        <UserIpGroupsDialog
          userId={ipGroupsFor.id}
          userLabel={ipGroupsFor.label}
          ipGroups={groups.filter(isIpOnly)}
          current={ipGroupsFor.current}
          onClose={() => setIpGroupsFor(null)}
          onSaved={() => void refreshUsers()}
        />
      )}
      {resetPasswordFor && (
        <ResetPasswordDialog
          userId={resetPasswordFor.id}
          userLabel={resetPasswordFor.label}
          onClose={() => setResetPasswordFor(null)}
        />
      )}
      {provisioningFor && (
        <UserProvisioningDialog
          userId={provisioningFor.id}
          userLabel={provisioningFor.label}
          onClose={() => setProvisioningFor(null)}
        />
      )}
      {sessionsFor && (
        <UserSessionsDialog
          userId={sessionsFor.id}
          userLabel={sessionsFor.label}
          onClose={() => setSessionsFor(null)}
        />
      )}
    </main>
  );
}

function errorMessage(err: unknown): string {
  if (err instanceof UpstreamError) {
    if (err.status === 401) return "Your session expired. Please sign in again.";
    if (err.status === 403) return "You don't have permission to do this.";
    return "This is temporarily unavailable. Please try again.";
  }
  return "This is temporarily unavailable. Please try again.";
}
