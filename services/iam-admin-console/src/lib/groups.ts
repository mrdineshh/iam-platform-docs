import { config } from "./config";
import { http } from "./http";

export interface Group {
  id: string;
  tenantId: string;
  name: string;
  createdAt: string;
  /** IP_ONLY groups decide sign-in networks only and give no app access. Absent on older servers = STANDARD. */
  kind?: "STANDARD" | "IP_ONLY";
}

export const isIpOnly = (g: Group): boolean => g.kind === "IP_ONLY";

export async function listGroups(tenantId: string, sessionToken: string): Promise<Group[]> {
  return http.get<Group[]>(`${config.tenantSvcUrl}/api/v1/admin/groups?tenantId=${encodeURIComponent(tenantId)}`, {
    sessionToken,
  });
}

export async function createGroup(tenantId: string, name: string, sessionToken: string): Promise<Group> {
  return http.post<Group>(`${config.tenantSvcUrl}/api/v1/admin/groups`, { tenantId, name }, { sessionToken });
}

export async function assignUserToGroup(
  tenantId: string,
  userId: string,
  groupId: string | null,
  sessionToken: string,
): Promise<void> {
  await http.patch(
    `${config.tenantSvcUrl}/api/v1/admin/groups/members/${userId}?tenantId=${encodeURIComponent(tenantId)}`,
    { groupId },
    { sessionToken },
  );
}

// Unassigns any members and clears the group's app access first (see
// iam-tenant-svc's GroupController.deleteGroup), then removes the group.
export async function deleteGroup(tenantId: string, groupId: string, sessionToken: string): Promise<void> {
  await http.delete(
    `${config.tenantSvcUrl}/api/v1/admin/groups/${groupId}?tenantId=${encodeURIComponent(tenantId)}`,
    { sessionToken },
  );
}

// Separate from deleteGroup above -- deleting the IAM group never touches Google on its own. This is
// the explicit cleanup step for the matching Google OU (see GroupController.deleteGroupOrgUnit).
// Google refuses to delete a non-empty OU -- that comes back as a normal error from this call.
export async function deleteGroupOrgUnit(tenantId: string, groupId: string, sessionToken: string): Promise<void> {
  await http.delete(
    `${config.tenantSvcUrl}/api/v1/admin/groups/${groupId}/org-unit?tenantId=${encodeURIComponent(tenantId)}`,
    { sessionToken },
  );
}

/** Spec 13.2: every one of these admin actions carries a reason, kept in the audit log. */
export async function setGroupKind(
  tenantId: string, groupId: string, kind: "STANDARD" | "IP_ONLY", reason: string, sessionToken: string,
): Promise<Group> {
  return http.patch<Group>(
    `${config.tenantSvcUrl}/api/v1/admin/groups/${groupId}/kind?tenantId=${encodeURIComponent(tenantId)}`,
    { kind, reason },
    { sessionToken },
  );
}

export interface BulkMembersResult {
  added: string[];
  alreadyMember: string[];
  notFound: string[];
  rejected: { email: string; why: string }[];
}

/** Adds many people (by email) to an IP-only group. Every address lands in exactly one list of the answer. */
export async function bulkAddGroupMembers(
  tenantId: string, groupId: string, emails: string[], reason: string, sessionToken: string,
): Promise<BulkMembersResult> {
  return http.post<BulkMembersResult>(
    `${config.tenantSvcUrl}/api/v1/admin/groups/${groupId}/members/bulk?tenantId=${encodeURIComponent(tenantId)}`,
    { emails, reason },
    { sessionToken, timeoutMs: 60_000 },
  );
}

/** Replaces the set of IP-only groups a user belongs to. */
export async function setUserIpGroups(
  tenantId: string, userId: string, groupIds: string[], reason: string, sessionToken: string,
): Promise<string[]> {
  const r = await http.put<{ groupIds: string[] }>(
    `${config.tenantSvcUrl}/api/v1/admin/users/${userId}/ip-groups?tenantId=${encodeURIComponent(tenantId)}`,
    { groupIds, reason },
    { sessionToken },
  );
  return r.groupIds;
}
