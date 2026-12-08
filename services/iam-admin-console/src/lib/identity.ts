import { config } from "./config";
import { http } from "./http";
import type { TargetResult } from "./provisioning";

export interface CreatedUser {
  id: string;
  tenantId: string;
  email: string;
  displayName: string;
  role: "ADMIN" | "USER" | "SUPER_ADMIN";
  totpSecret: string;
  provisioningUri: string;
  googleWorkspaceProvisioned: boolean;
  googleWorkspaceError: string | null;
  googleWorkspaceLicenseAssigned: boolean;
  googleWorkspaceLicenseError: string | null;
  // One entry per SCIM-connected app the new user was pushed to.
  appProvisioning: TargetResult[];
}

// Mirrors GoogleWorkspaceLicensePlan in iam-tenant-svc -- keep in sync if a plan is added there.
export const GOOGLE_WORKSPACE_LICENSE_PLANS = [
  { skuId: "1010020027", label: "Business Starter" },
  { skuId: "1010020028", label: "Business Standard" },
  { skuId: "1010020025", label: "Business Plus" },
  { skuId: "1010020029", label: "Enterprise Starter" },
  { skuId: "1010020026", label: "Enterprise Standard" },
  { skuId: "1010020020", label: "Enterprise Plus" },
  { skuId: "1010060003", label: "Enterprise Essentials" },
  { skuId: "1010060005", label: "Enterprise Essentials Plus" },
  { skuId: "1010020030", label: "Frontline Starter" },
  { skuId: "1010020031", label: "Frontline Standard" },
] as const;

export const DEFAULT_GOOGLE_WORKSPACE_LICENSE_SKU_ID = "1010020027"; // Business Starter

/**
 * Proxies through iam-tenant-svc's new admin-gated /api/v1/admin/users
 * (iam-identity-svc itself is mTLS-only inbound, unreachable from a
 * browser SPA).
 */
export async function createUser(
  tenantId: string,
  email: string,
  displayName: string,
  password: string,
  role: "ADMIN" | "USER" | "SUPER_ADMIN",
  sessionToken: string,
  createInGoogleWorkspace: boolean = true,
  googleWorkspaceLicenseSkuId: string = DEFAULT_GOOGLE_WORKSPACE_LICENSE_SKU_ID,
  // Every user is in exactly one OU (required by the server); first/last name build the display name.
  person: { groupId?: string; firstName?: string; lastName?: string } = {},
): Promise<CreatedUser> {
  return http.post<CreatedUser>(
    `${config.tenantSvcUrl}/api/v1/admin/users`,
    { tenantId, email, displayName, password, role, createInGoogleWorkspace, googleWorkspaceLicenseSkuId, ...person },
    // Longer than the default: creating a user also contacts Google and each connected app.
    { sessionToken, timeoutMs: 60_000 },
  );
}

// FR-3.5: clears a lockout (temporary or permanent) so the user can sign in again.
export async function unlockUser(tenantId: string, userId: string, sessionToken: string): Promise<void> {
  await http.post<void>(
    `${config.tenantSvcUrl}/api/v1/admin/users/${userId}/unlock?tenantId=${encodeURIComponent(tenantId)}`,
    {},
    { sessionToken },
  );
}

export interface DeletedUser {
  id: string;
  googleWorkspaceDeleted: boolean;
  googleWorkspaceError: string | null;
  appProvisioning: TargetResult[];
}

export interface LifecycleResult {
  userId: string;
  status: "ACTIVE" | "SUSPENDED";
  sessionsEnded: number;
  // Google Workspace and each SCIM-connected app.
  targets: TargetResult[];
}

// Suspends the user here (signed out immediately, cannot sign in) and in Google
// Workspace and every SCIM-connected app. Downstream failures come back per
// target; they never undo the suspension.
export function suspendUser(tenantId: string, userId: string, sessionToken: string): Promise<LifecycleResult> {
  return http.post<LifecycleResult>(
    `${config.tenantSvcUrl}/api/v1/admin/users/${userId}/suspend?tenantId=${encodeURIComponent(tenantId)}`,
    {},
    { sessionToken, timeoutMs: 60_000 },
  );
}

export function reactivateUser(tenantId: string, userId: string, sessionToken: string): Promise<LifecycleResult> {
  return http.post<LifecycleResult>(
    `${config.tenantSvcUrl}/api/v1/admin/users/${userId}/reactivate?tenantId=${encodeURIComponent(tenantId)}`,
    {},
    { sessionToken, timeoutMs: 60_000 },
  );
}

// "Lost phone" recovery: deletes this user's enrolled authenticator. Nobody -- not this admin, not
// anyone -- ever sees the old secret; the user gets a brand-new QR, unseen by us, the next time they
// sign in needing a code. Doesn't suspend them or end their sessions.
export async function resetUserTwoFactor(tenantId: string, userId: string, sessionToken: string): Promise<void> {
  await http.post<void>(
    `${config.tenantSvcUrl}/api/v1/admin/users/${userId}/reset-2fa?tenantId=${encodeURIComponent(tenantId)}`,
    {},
    { sessionToken },
  );
}

// What happened on the Google side of a password reset: RESET (changed there too), NOT_REQUESTED (a synced Google user, left
// alone), NOT_CONFIGURED / NOT_ON_DOMAIN / NOT_FOUND (not a synced Google user, so only the platform password changed), FAILED.
export interface ResetPasswordResult {
  google: "RESET" | "NOT_REQUESTED" | "NOT_CONFIGURED" | "NOT_ON_DOMAIN" | "NOT_FOUND" | "FAILED";
  googleDetail: string | null;
}

// Admin sets a new platform password for one user (and, if asked and the user is a synced Google user, the Google one too).
// The user's live sessions are ended. The reason is required and goes to the audit log.
export async function resetUserPassword(
  tenantId: string, userId: string, password: string, reason: string, alsoResetGoogle: boolean, sessionToken: string,
): Promise<ResetPasswordResult> {
  return http.post<ResetPasswordResult>(
    `${config.tenantSvcUrl}/api/v1/admin/users/${userId}/reset-password?tenantId=${encodeURIComponent(tenantId)}`,
    { password, reason, alsoResetGoogle },
    { sessionToken, timeoutMs: 60_000 },
  );
}

// "Deleted from everywhere" (2026-10-26) -- also deletes the matching
// Google Workspace account if one exists; connected-app access is cut off
// separately by iam-enforcement-svc's own identity check.
export async function deleteUser(tenantId: string, userId: string, sessionToken: string): Promise<DeletedUser> {
  return http.delete<DeletedUser>(
    `${config.tenantSvcUrl}/api/v1/admin/users/${userId}?tenantId=${encodeURIComponent(tenantId)}`,
    { sessionToken, timeoutMs: 60_000 },
  );
}
