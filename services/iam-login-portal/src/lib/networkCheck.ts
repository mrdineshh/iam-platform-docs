import { config } from "./config";
import { postJson } from "./http";

/** The internal header server.js sets to the visitor's real IP (overwriting any client-supplied value). */
export const REAL_IP_HEADER = "x-iam-internal-real-ip";

/**
 * Whether an existing sign-in may still be used from where this request comes from
 * (docs/specs/continuous-network-check-SPEC.md). Asks iam-enforcement-svc, which applies the same session, user, device, location and
 * network rules as at sign-in and ends the session when the rules refuse it. Anything but a clear "yes" -- refused, ended, the check
 * unreachable, no IP -- counts as "no": the caller then treats the visitor as not signed in, so they see the sign-in form, where the same
 * rules decide again. Never fails open.
 */
export async function sessionUsableHere(sessionToken: string, sourceIp: string, correlationId: string): Promise<boolean> {
  if (!config.networkCheckEnabled) return true;
  if (!sourceIp) return false;
  try {
    await postJson<unknown>(
      `${config.enforcementSvcUrl}/api/v1/enforce`,
      { sourceIp, checkDevice: false },
      { correlationId, timeoutMs: config.defaultTimeoutMs, headers: { "X-Session-Token": sessionToken } },
    );
    return true;
  } catch {
    return false;
  }
}
