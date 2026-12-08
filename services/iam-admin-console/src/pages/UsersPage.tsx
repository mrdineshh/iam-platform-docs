import { useEffect, useState } from "react";
import QRCode from "qrcode";
import { useNavigate } from "react-router-dom";
import {
  createUser,
  DEFAULT_GOOGLE_WORKSPACE_LICENSE_SKU_ID,
  GOOGLE_WORKSPACE_LICENSE_PLANS,
  type CreatedUser,
} from "@/lib/identity";
import { summarizeTargets } from "@/lib/provisioning";
import { listTenantUsers, type AdminUserListEntry } from "@/lib/impersonate";
import { getPolicy } from "@/lib/policy";
import { listGroups, isIpOnly, type Group } from "@/lib/groups";
import { fullName } from "@/lib/userProfile";
import { isSuperAdmin, ROLE_LABELS } from "@/lib/session";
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
import { useToast } from "@/components/feedback";
import { useTable } from "@/lib/useTable";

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
  const navigate = useNavigate();
  const [email, setEmail] = useState("");
  const [firstName, setFirstName] = useState("");
  const [lastName, setLastName] = useState("");
  const [groupId, setGroupId] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState<"ADMIN" | "USER" | "SUPER_ADMIN">("USER");
  const [createInGoogleWorkspace, setCreateInGoogleWorkspace] = useState(true);
  const [googleWorkspaceConfigured, setGoogleWorkspaceConfigured] = useState(false);
  const [googleWorkspaceLicenseSkuId, setGoogleWorkspaceLicenseSkuId] = useState(
    DEFAULT_GOOGLE_WORKSPACE_LICENSE_SKU_ID,
  );
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const [showCreate, setShowCreate] = useState(false);
  const [rules, setRules] = useState<PasswordRules>(DEFAULT_RULES);
  const [justCreated, setJustCreated] = useState<CreatedUser | null>(null);
  const [qrDataUrl, setQrDataUrl] = useState<string | null>(null);
  // What the admin hands to the new user. The password is kept only until this card is closed.
  const [handover, setHandover] = useState<{ link: string; email: string; password: string } | null>(null);

  const [users, setUsers] = useState<AdminUserListEntry[]>([]);
  const [groups, setGroups] = useState<Group[]>([]);
  const [loadingUsers, setLoadingUsers] = useState(true);
  async function refreshUsers() {
    setLoadingUsers(true);
    try {
      const [list, groupList] = await Promise.all([
        listTenantUsers(session.tenantId, session.token),
        listGroups(session.tenantId, session.token),
      ]);
      setUsers(list);
      setGroups(groupList.filter((g) => !isIpOnly(g)));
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

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (!email || !firstName.trim() || !password) {
      setError("Enter an email, a first name and a temporary password.");
      return;
    }
    if (!groupId) {
      setError("Choose an OU. Every user must be in one.");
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
        session.tenantId, email, fullName(firstName, lastName), password, role, session.token,
        googleWorkspaceConfigured && createInGoogleWorkspace,
        googleWorkspaceLicenseSkuId,
        { groupId, firstName: firstName.trim(), lastName: lastName.trim() },
      );
      const subdomain = await getTenant(session.tenantId).then((t) => t.subdomain).catch(() => null);
      setHandover({ link: userSignInLink(config.loginPortalUrl, subdomain), email: created.email, password });
      setJustCreated(created);
      setQrDataUrl(await QRCode.toDataURL(created.provisioningUri));
      setEmail("");
      setFirstName("");
      setLastName("");
      setGroupId("");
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
        subtitle="Click a person to open their profile: name, OU, sign-in rules, apps, password and 2FA."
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
              First name
              <input type="text" value={firstName} onChange={(e) => setFirstName(e.target.value)} required maxLength={127} />
            </label>

            <label className="login-form__field">
              Last name
              <input type="text" value={lastName} onChange={(e) => setLastName(e.target.value)} maxLength={127} />
            </label>

            <label className="login-form__field">
              OU
              <select value={groupId} onChange={(e) => setGroupId(e.target.value)} required>
                <option value="">Choose an OU…</option>
                {groups.map((g) => (
                  <option key={g.id} value={g.id}>
                    {g.name}
                  </option>
                ))}
              </select>
              <span className="field-hint">Every user is in exactly one OU.</span>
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
              <select value={role} onChange={(e) => setRole(e.target.value as "ADMIN" | "USER" | "SUPER_ADMIN")}>
                <option value="USER">User</option>
                {/* Creating an administrator is super-only (docs/specs/super-admin-SPEC.md). */}
                {isSuperAdmin(session) && <option value="ADMIN">Admin</option>}
                {isSuperAdmin(session) && <option value="SUPER_ADMIN">Super admin</option>}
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
        {users.some((u) => !u.groupId) && (
          <Alert kind="error">
            {users.filter((u) => !u.groupId).length} user(s) are not in an OU yet. Open each one and choose an OU; they can still sign in meanwhile.
          </Alert>
        )}
        <div className="card table-card">
          <table>
            <thead>
              <tr>
                <SortableTh label="User" sortKey="name" sort={table.sort} onSort={table.toggleSort} />
                <SortableTh label="OU" sortKey="group" sort={table.sort} onSort={table.toggleSort} />
                <SortableTh label="Role" sortKey="role" sort={table.sort} onSort={table.toggleSort} />
                <SortableTh label="Status" sortKey="status" sort={table.sort} onSort={table.toggleSort} />
                <th></th>
              </tr>
            </thead>
            <tbody>
              {table.filteredCount === 0 && (
                <tr className="table-empty-row">
                  <td colSpan={5}>No users match "{table.query}".</td>
                </tr>
              )}
              {table.pageRows.map((u) => (
                <tr key={u.id} className="table-row--link" onClick={() => navigate(`/users/${u.id}`)}>
                  <td>
                    <div className="cell-user">
                      <Avatar name={u.displayName} />
                      <div>
                        <div className="cell-user__name">{u.displayName}</div>
                        <div className="cell-user__sub">{u.email}</div>
                      </div>
                    </div>
                  </td>
                  <td>{u.groupId ? groupName(u.groupId) : <StatusBadge tone="warning">No OU</StatusBadge>}</td>
                  <td>
                    <StatusBadge tone={u.role === "USER" ? "neutral" : "info"}>{ROLE_LABELS[u.role]}</StatusBadge>
                  </td>
                  <td>
                    {u.locked ? (
                      <StatusBadge tone="danger">{u.permanentlyLocked ? "Locked until unlocked" : "Locked"}</StatusBadge>
                    ) : (
                      <StatusBadge tone={u.status === "ACTIVE" ? "success" : "warning"}>{u.status === "ACTIVE" ? "Active" : "Suspended"}</StatusBadge>
                    )}
                  </td>
                  <td style={{ textAlign: "right" }}>
                    <button
                      type="button"
                      className="btn-secondary btn-sm"
                      onClick={(e) => {
                        e.stopPropagation();
                        navigate(`/users/${u.id}`);
                      }}
                    >
                      Open
                    </button>
                  </td>
                </tr>
              ))}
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
