import { config } from "./config";
import { http } from "./http";

/** What happened to the name in Google Workspace when it was changed here. */
export interface UpdateNameResult {
  google: "UPDATED" | "NOT_CONFIGURED" | "NOT_ON_DOMAIN" | "NOT_FOUND" | "FAILED";
  googleDetail?: string | null;
}

/** The person's first and last name (docs/specs/user-profile-and-access-SPEC.md). Email is never changed here. */
export async function updateUserName(
  tenantId: string,
  userId: string,
  firstName: string,
  lastName: string,
  sessionToken: string,
): Promise<UpdateNameResult> {
  return http.patch<UpdateNameResult>(
    `${config.tenantSvcUrl}/api/v1/admin/users/${userId}/name?tenantId=${encodeURIComponent(tenantId)}`,
    { firstName, lastName },
    { sessionToken, timeoutMs: 30_000 },
  );
}

export interface UserAppGrants {
  oidcClientIds: string[];
  samlSpIds: string[];
}

/** Apps given to this person on top of their OU's. */
export async function getUserAppGrants(tenantId: string, userId: string, sessionToken: string): Promise<UserAppGrants> {
  return http.get<UserAppGrants>(`${config.tenantSvcUrl}/api/v1/admin/users/${userId}/app-grants?tenantId=${encodeURIComponent(tenantId)}`, {
    sessionToken,
  });
}

export async function setUserAppGrants(
  tenantId: string,
  userId: string,
  grants: UserAppGrants,
  reason: string,
  sessionToken: string,
): Promise<UserAppGrants> {
  return http.put<UserAppGrants>(
    `${config.tenantSvcUrl}/api/v1/admin/users/${userId}/app-grants?tenantId=${encodeURIComponent(tenantId)}`,
    { ...grants, reason },
    { sessionToken },
  );
}

/** "First Last" from the two parts, the same way the server builds the display name. */
export function fullName(first: string, last: string): string {
  return [first.trim(), last.trim()].filter((p) => p.length > 0).join(" ");
}
