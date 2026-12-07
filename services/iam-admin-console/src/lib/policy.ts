import { config } from "./config";
import { http, UpstreamError } from "./http";

export type PolicyScope = "TENANT" | "OU" | "USER";

export interface Policy {
  id: string;
  tenantId: string;
  scope: PolicyScope;
  scopeId: string;
  allowedCountries: string[] | null;
  allowedCountriesHardCap: boolean;
  blockedCountries: string[] | null;
  blockedCountriesHardCap: boolean;
  allowedCidrs: string[] | null;
  allowedCidrsHardCap: boolean;
  blockedCidrs: string[] | null;
  blockedCidrsHardCap: boolean;
  mfaRequired: boolean | null;
  mfaRequiredHardCap: boolean;
  totpReenrollEveryLogin: boolean | null;
  totpReenrollEveryLoginHardCap: boolean;
  // Tenant scope only (FR-3.1 password rules, FR-3.5 lockout). null = platform default.
  passwordMinLength: number | null;
  passwordRequireUppercase: boolean | null;
  passwordRequireLowercase: boolean | null;
  passwordRequireDigit: boolean | null;
  passwordRequireSymbol: boolean | null;
  lockoutThreshold: number | null;
  lockoutDurationMinutes: number | null;
  lockoutPermanent: boolean | null;
  /** Tenant scope only: combine a user's IP-only groups in the sign-in IP check. Off by default. */
  multiGroupIpEnabled?: boolean;
  /** Tenant scope only: a user whose password an administrator set must choose a new one at first sign-in. Off by default. */
  forcePasswordChangeEnabled?: boolean;
  /** Tenant scope only: after how many days a password must be replaced (FR-3.3). null or 0 = off. */
  passwordExpiryDays?: number | null;
  /** USER scope only: extra IP locations for this person, ADDED to the OU's/organization's list. */
  extraAllowedCidrs?: string[] | null;
  updatedAt: string;
}

export interface PutPolicyRequest {
  tenantId: string;
  scope: PolicyScope;
  scopeId?: string;
  allowedCountries?: string[] | null;
  allowedCountriesHardCap?: boolean;
  blockedCountries?: string[] | null;
  blockedCountriesHardCap?: boolean;
  allowedCidrs?: string[] | null;
  allowedCidrsHardCap?: boolean;
  blockedCidrs?: string[] | null;
  blockedCidrsHardCap?: boolean;
  mfaRequired?: boolean | null;
  mfaRequiredHardCap?: boolean;
  totpReenrollEveryLogin?: boolean | null;
  totpReenrollEveryLoginHardCap?: boolean;
  passwordMinLength?: number | null;
  passwordRequireUppercase?: boolean | null;
  passwordRequireLowercase?: boolean | null;
  passwordRequireDigit?: boolean | null;
  passwordRequireSymbol?: boolean | null;
  lockoutThreshold?: number | null;
  lockoutDurationMinutes?: number | null;
  lockoutPermanent?: boolean | null;
  /** Leave out to keep the stored value; a change needs multiGroupIpReason. */
  multiGroupIpEnabled?: boolean;
  multiGroupIpReason?: string;
  /** Leave out to keep the stored value; a change needs forcePasswordChangeReason. */
  forcePasswordChangeEnabled?: boolean;
  forcePasswordChangeReason?: string;
  /** Leave out to keep the stored value; 0 = off; a change needs passwordExpiryReason. */
  passwordExpiryDays?: number;
  passwordExpiryReason?: string;
  /** USER scope only. Leave out to keep the stored list; an empty list clears it. */
  extraAllowedCidrs?: string[];
}

/** Platform defaults, mirroring iam-policy-svc's SecuritySettingsResponse. */
export const DEFAULT_MIN_PASSWORD_LENGTH = 8;
export const DEFAULT_LOCKOUT_MINUTES = 15;

/** Returns null if nothing is stored yet at this exact scope (404) -- a normal, expected state, not an error. */
export async function getPolicy(
  tenantId: string,
  scope: PolicyScope,
  scopeId: string | undefined,
  sessionToken: string,
): Promise<Policy | null> {
  const params = new URLSearchParams({ tenantId, scope });
  if (scopeId) params.set("scopeId", scopeId);
  try {
    return await http.get<Policy>(`${config.policySvcUrl}/api/v1/policies?${params}`, { sessionToken });
  } catch (err) {
    if (err instanceof UpstreamError && err.status === 404) return null;
    throw err;
  }
}

export async function putPolicy(request: PutPolicyRequest, sessionToken: string): Promise<Policy> {
  return http.put<Policy>(`${config.policySvcUrl}/api/v1/policies`, request, { sessionToken });
}

/**
 * Turns the multi-group IP switch on or off. The policy endpoint replaces the whole tenant policy, so this re-sends what is stored
 * (fetched just now, not from a stale form) with only the switch changed.
 */
export async function setMultiGroupIp(tenantId: string, enabled: boolean, reason: string, sessionToken: string): Promise<Policy> {
  return putPolicy({ ...(await storedTenantPolicy(tenantId, sessionToken)), multiGroupIpEnabled: enabled, multiGroupIpReason: reason }, sessionToken);
}

/** Turns "choose a new password at first sign-in" on or off. Same whole-policy re-send as above, with only this switch changed. */
export async function setForcePasswordChange(tenantId: string, enabled: boolean, reason: string, sessionToken: string): Promise<Policy> {
  return putPolicy(
    { ...(await storedTenantPolicy(tenantId, sessionToken)), forcePasswordChangeEnabled: enabled, forcePasswordChangeReason: reason },
    sessionToken,
  );
}

/** Sets after how many days passwords expire (0 = off). Same whole-policy re-send as above, with only this setting changed. */
export async function setPasswordExpiry(tenantId: string, days: number, reason: string, sessionToken: string): Promise<Policy> {
  return putPolicy(
    { ...(await storedTenantPolicy(tenantId, sessionToken)), passwordExpiryDays: days, passwordExpiryReason: reason },
    sessionToken,
  );
}

/** The stored tenant policy as a request (fetched just now, not from a stale form), so a switch change re-sends everything unchanged. */
async function storedTenantPolicy(tenantId: string, sessionToken: string): Promise<PutPolicyRequest> {
  const p = await getPolicy(tenantId, "TENANT", undefined, sessionToken);
  return {
    tenantId,
    scope: "TENANT",
    allowedCountries: p?.allowedCountries ?? null,
    allowedCountriesHardCap: p?.allowedCountriesHardCap ?? false,
    blockedCountries: p?.blockedCountries ?? null,
    blockedCountriesHardCap: p?.blockedCountriesHardCap ?? false,
    allowedCidrs: p?.allowedCidrs ?? null,
    allowedCidrsHardCap: p?.allowedCidrsHardCap ?? false,
    blockedCidrs: p?.blockedCidrs ?? null,
    blockedCidrsHardCap: p?.blockedCidrsHardCap ?? false,
    mfaRequired: p?.mfaRequired ?? null,
    mfaRequiredHardCap: p?.mfaRequiredHardCap ?? false,
    totpReenrollEveryLogin: p?.totpReenrollEveryLogin ?? null,
    totpReenrollEveryLoginHardCap: p?.totpReenrollEveryLoginHardCap ?? false,
    passwordMinLength: p?.passwordMinLength ?? null,
    passwordRequireUppercase: p?.passwordRequireUppercase ?? null,
    passwordRequireLowercase: p?.passwordRequireLowercase ?? null,
    passwordRequireDigit: p?.passwordRequireDigit ?? null,
    passwordRequireSymbol: p?.passwordRequireSymbol ?? null,
    lockoutThreshold: p?.lockoutThreshold ?? null,
    lockoutDurationMinutes: p?.lockoutDurationMinutes ?? null,
    lockoutPermanent: p?.lockoutPermanent ?? null,
  };
}
