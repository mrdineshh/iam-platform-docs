"use server";

import { cookies, headers } from "next/headers";
import { redirect } from "next/navigation";
import { randomUUID } from "node:crypto";
import { config } from "@/lib/config";
import { changePassword, login, loginForEnrollment, precheck, precheckForEnrollment, previewIp, type LoginResponse } from "@/lib/authClient";
import { earlyIpNotice } from "@/lib/earlyIpCheck";
import { completeAuthorization } from "@/lib/oidcClient";
import { ACCESS_DENIAL_MESSAGES, accessDenialReason, denialMessage, isAppAccessDenied } from "@/lib/errorCodes";
import { UpstreamError } from "@/lib/http";
import { findTenantBySubdomain, resolveTenantSubdomain, type Tenant } from "@/lib/tenant";
import { str } from "@/lib/formData";
import { TENANT_COOKIE, TENANT_COOKIE_MAX_AGE_SECONDS, rememberedTenant } from "@/lib/rememberedTenant";
import { POST_LOGIN_NEXT_COOKIE, loopbackCallbackUrl, parseEnrollmentHandoff, safePostLoginNext, startDeviceEnrollment } from "@/lib/deviceEnroll";
import { deviceSignInRequired, issueDeviceChallenge, previewLoginDevice } from "@/lib/deviceChallenge";
import { earlyDeviceNotice } from "@/lib/earlyDeviceCheck";
import { parseDeviceProofField, type DeviceChallenge } from "@/lib/deviceProof";
import type { ChangePasswordActionInput, ChangePasswordActionResult, LoginFormState, PrecheckActionInput, PrecheckActionResult } from "./types";

/** Shared by loginAction, precheckAction, and saml/actions.ts -- resolves which tenant this subdomain belongs to. */
export async function resolveTenant(tenantOverride: string | null, correlationId: string): Promise<Tenant | { error: string }> {
  const host = (await headers()).get("host");
  const subdomain = resolveTenantSubdomain(host, tenantOverride);
  if (!subdomain) {
    return { error: "Could not determine which organization to sign in to." };
  }
  try {
    const tenant = await findTenantBySubdomain(subdomain, correlationId);
    if (!tenant) {
      return { error: "No organization was found for this sign-in link." };
    }
    return tenant;
  } catch (err) {
    console.error("[resolveTenant] tenant lookup failed", err);
    return { error: "Sign-in is temporarily unavailable. Please try again." };
  }
}

/**
 * Called directly (not via a <form action>) from the password step, before
 * the code screen ever renders -- finds out whether a code is needed at all
 * (mfaRequired=false lets the wizard skip straight to signing in) and, if
 * so, whether this is a first-time device enrollment (so the wizard can
 * show the QR). Deliberately never calls /login's push path -- see
 * authClient.precheck.
 */
export async function precheckAction(input: PrecheckActionInput): Promise<PrecheckActionResult> {
  const correlationId = randomUUID();
  const requestHeaders = await headers();
  const sourceIp = requestHeaders.get("x-iam-internal-real-ip") ?? "";
  const userAgent = requestHeaders.get("user-agent") ?? undefined;

  const tenant = await resolveTenant(input.tenantOverride, correlationId);
  if ("error" in tenant) {
    return { ok: false, error: tenant.error };
  }

  // Same exemption as the final sign-in: the password step of the agent's laptop-registration sign-in is not held to the
  // "authorised laptop" rule (the laptop does not exist yet). Any other sign-in asks the rule right here, so a person on an
  // unauthorised laptop hears so after the password instead of after typing a code or approving a push.
  const enrollmentNext = safePostLoginNext((await cookies()).get(POST_LOGIN_NEXT_COOKIE)?.value);
  const deviceProof = parseDeviceProofField(input.deviceProof);

  try {
    const result = await (enrollmentNext ? precheckForEnrollment : precheck)(
      { tenantId: tenant.id, email: input.email, password: input.password, sourceIp, userAgent, deviceProof },
      correlationId,
    );
    if (!result.mfaRequired) {
      return { ok: true, mfaRequired: false };
    }
    if (result.enrollmentRequired) {
      return {
        ok: true,
        mfaRequired: true,
        enrollmentRequired: true,
        totpSecret: result.totpSecret,
        provisioningUri: result.provisioningUri,
      };
    }
    return { ok: true, mfaRequired: true, enrollmentRequired: false };
  } catch (err) {
    console.error("[precheckAction] precheck failed", err);
    if (err instanceof UpstreamError) {
      if (err.status === 401) {
        return { ok: false, error: "Incorrect email or password." };
      }
      if (err.status === 403) {
        return { ok: false, error: denialMessage(err.errorCode, err.message), errorCode: err.errorCode };
      }
    }
    return { ok: false, error: "Sign-in is temporarily unavailable. Please try again." };
  }
}

/**
 * The person replaces the temporary password an administrator set. Called from the "choose a new password" step. Issues no session and no
 * cookie: on success the wizard runs the normal password step again with the new password. A refusal about the new password itself
 * (a rule it breaks, the same as the old one) is shown as the backend worded it, because that wording names the exact rule.
 */
export async function changePasswordAction(input: ChangePasswordActionInput): Promise<ChangePasswordActionResult> {
  const correlationId = randomUUID();
  const requestHeaders = await headers();
  const sourceIp = requestHeaders.get("x-iam-internal-real-ip") ?? "";
  const userAgent = requestHeaders.get("user-agent") ?? undefined;

  const tenant = await resolveTenant(input.tenantOverride, correlationId);
  if ("error" in tenant) {
    return { ok: false, error: tenant.error };
  }
  try {
    await changePassword(
      { tenantId: tenant.id, email: input.email, password: input.currentPassword, newPassword: input.newPassword, sourceIp, userAgent },
      correlationId,
    );
    return { ok: true };
  } catch (err) {
    console.error("[changePasswordAction] change failed", err);
    if (err instanceof UpstreamError) {
      if (err.status === 401) return { ok: false, error: "Incorrect email or password." };
      if (err.status === 403) return { ok: false, error: denialMessage(err.errorCode, err.message), errorCode: err.errorCode };
      if (err.status === 400) return { ok: false, error: err.message, errorCode: err.errorCode };
    }
    return { ok: false, error: "Changing the password is temporarily unavailable. Please try again." };
  }
}

/**
 * Called when the email is entered, before any password: would the tenant's location and network rules (country and IP lists) let
 * this person in from here? Returns the sentence to show, or null for "say nothing", and any failure also returns null: the real
 * check after the password is the one that counts. The rule applies to everyone, so unlike the laptop heads-up this one stops the
 * person on the email screen.
 */
export async function earlyIpCheckAction(tenantOverride: string | null, email: string): Promise<{ notice: string | null }> {
  const correlationId = randomUUID();
  try {
    const requestHeaders = await headers();
    const sourceIp = requestHeaders.get("x-iam-internal-real-ip") ?? "";
    const userAgent = requestHeaders.get("user-agent") ?? undefined;
    const tenant = await resolveTenant(tenantOverride, correlationId);
    if ("error" in tenant) return { notice: null };
    return { notice: earlyIpNotice(await previewIp({ tenantId: tenant.id, email, sourceIp, userAgent }, correlationId)) };
  } catch {
    return { notice: null };
  }
}

/**
 * Called when the email is entered, before any password: would this organization let THIS laptop sign in? Returns the sentence to
 * show, or null for "say nothing". It is only a heads-up -- it never blocks: an administrator is exempt from the rule and that is
 * only known after the password, so the real refusal still happens there. The email is not sent anywhere by this call, so it cannot
 * be used to find out whether an address belongs to a user or an administrator. Any failure returns null.
 */
export async function earlyDeviceCheckAction(tenantOverride: string | null, deviceProof?: string): Promise<{ notice: string | null }> {
  const correlationId = randomUUID();
  try {
    const tenant = await resolveTenant(tenantOverride, correlationId);
    if ("error" in tenant) return { notice: null };
    const proof = parseDeviceProofField(deviceProof);
    return { notice: earlyDeviceNotice(await previewLoginDevice(tenant.id, proof, correlationId)) };
  } catch {
    return { notice: null };
  }
}

/**
 * A one-time challenge for the endpoint agent to sign (device-bound sign-in). Null -- never an error -- when this tenant
 * has no app that needs a trusted device or anything goes wrong, so the login page just carries on without a proof.
 */
export async function issueDeviceChallengeAction(tenantOverride: string | null): Promise<DeviceChallenge | null> {
  const correlationId = randomUUID();
  try {
    const tenant = await resolveTenant(tenantOverride, correlationId);
    if ("error" in tenant) return null;
    if (!(await deviceSignInRequired(tenant.id, correlationId))) return null;
    return await issueDeviceChallenge(tenant.id, correlationId);
  } catch {
    return null;
  }
}

/**
 * The single form-submission handler for both the TOTP path and the push
 * path (docs/specs/iam-login-portal-SPEC.md Section 2) -- iam-auth-svc has
 * one /login endpoint that takes password + an optional totpCode in the
 * same call, so there's no separate "check password first" step; which
 * button was clicked (`intent`) only decides whether totpCode is forwarded
 * or dropped, not two different backend calls.
 */
export async function loginAction(_prevState: LoginFormState, formData: FormData): Promise<LoginFormState> {
  const correlationId = randomUUID();
  const requestHeaders = await headers();
  // Never a client-supplied field -- overwritten unconditionally by
  // server.js off the raw TCP socket before Next ever sees the request.
  const sourceIp = requestHeaders.get("x-iam-internal-real-ip") ?? "";
  const userAgent = requestHeaders.get("user-agent") ?? undefined;

  const clientId = str(formData.get("clientId"));
  const redirectUri = str(formData.get("redirectUri"));
  const scope = str(formData.get("scope")) || "openid";
  const state = str(formData.get("state"));
  const tenantOverride = str(formData.get("tenantOverride")) || null;
  const email = str(formData.get("email")).trim();
  const password = str(formData.get("password"));
  const intent = str(formData.get("intent")) || "totp";
  const totpCode = str(formData.get("totpCode")).trim();
  // Optional, validated down to exactly four well-formed fields or dropped; never a reason to refuse the sign-in.
  const deviceProof = parseDeviceProofField(str(formData.get("deviceProof")));

  // /portal submits with all three blank (no specific app requested yet --
  // see portal/page.tsx); /login always supplies all three together. A
  // request with only some of them set is malformed either way.
  const portalMode = !clientId && !redirectUri && !state;
  if (!portalMode && (!clientId || !redirectUri || !state)) {
    return { error: "This sign-in request is missing required information. Please restart from the application you were signing in to." };
  }
  if (!email || !password) {
    return { error: "Enter your email and password." };
  }
  if (intent === "totp" && !/^\d{6}$/.test(totpCode)) {
    return { error: "Enter the 6-digit code from your authenticator app." };
  }

  const tenant = await resolveTenant(tenantOverride, correlationId);
  if ("error" in tenant) {
    return { error: tenant.error };
  }

  // The sign-in the agent started to register a new laptop (the /device-enroll link is parked in a cookie). The tenant's
  // "authorised laptop to sign in" rule cannot apply to it -- the laptop does not exist yet -- so it goes through the
  // service-to-service enrollment route, and its session is NEVER handed to the browser (see finishEnrollmentSignIn).
  const enrollmentNext = portalMode ? safePostLoginNext((await cookies()).get(POST_LOGIN_NEXT_COOKIE)?.value) : null;

  let loginResult: LoginResponse;
  try {
    loginResult = await (enrollmentNext ? loginForEnrollment : login)(
      {
        tenantId: tenant.id,
        email,
        password,
        sourceIp,
        userAgent,
        totpCode: intent === "totp" ? totpCode : undefined,
        deviceProof,
      },
      correlationId,
    );
  } catch (err) {
    console.error("[loginAction] login failed", err);
    if (err instanceof UpstreamError) {
      if (err.status === 401) {
        return { error: "Incorrect email or password." };
      }
      if (err.status === 403) {
        return { error: denialMessage(err.errorCode, err.message), errorCode: err.errorCode };
      }
    }
    return { error: "Sign-in is temporarily unavailable. Please try again." };
  }

  // A device change between the precheck and this submit (e.g. enrollment
  // offered elsewhere in the meantime) could in theory return
  // enrollmentRequired here instead of a token -- never fail open by
  // treating that as signed-in.
  if (!loginResult.token) {
    return { error: "Sign-in could not be completed. Please start again." };
  }

  if (enrollmentNext) {
    return finishEnrollmentSignIn(loginResult.token, enrollmentNext, correlationId);
  }

  // Single sign-on: remember this session in the browser so the *next*
  // app's /authorize redirect can reuse it without prompting again (see
  // page.tsx). Must be set before redirect() below -- redirect() signals
  // by throwing, so nothing after it ever runs.
  (await cookies()).set(config.ssoCookieName, loginResult.token, {
    httpOnly: true,
    secure: config.ssoCookieSecure,
    sameSite: "lax",
    path: "/",
    maxAge: config.ssoCookieMaxAgeSeconds,
  });
  // Remember which organization this browser signed in to, so a page opened later without ?tenant= (after a sign-out, a bookmark) stays on it.
  (await cookies()).set(TENANT_COOKIE, tenant.subdomain, {
    httpOnly: true,
    secure: config.ssoCookieSecure,
    sameSite: "lax",
    path: "/",
    maxAge: TENANT_COOKIE_MAX_AGE_SECONDS,
  });

  if (portalMode) {
    // Signed in on behalf of the endpoint agent's /device-enroll handoff -- go back there instead
    // of the launchpad. safePostLoginNext only ever allows a same-origin /device-enroll URL.
    const cookieStore = await cookies();
    const next = safePostLoginNext(cookieStore.get(POST_LOGIN_NEXT_COOKIE)?.value);
    cookieStore.delete(POST_LOGIN_NEXT_COOKIE);
    if (next) {
      redirect(next);
    }
    redirect(tenantOverride ? `/apps?tenant=${encodeURIComponent(tenantOverride)}` : "/apps");
  }

  let redirectTarget: string;
  try {
    const completion = await completeAuthorization(
      { sessionToken: loginResult.token, clientId, redirectUri, scope, state },
      correlationId,
    );
    redirectTarget = completion.redirectUri;
  } catch (err) {
    if (isAppAccessDenied(err)) {
      return { error: ACCESS_DENIAL_MESSAGES[accessDenialReason(err)], errorCode: "APP_ACCESS_DENIED" };
    }
    console.error("[loginAction] authorize/complete failed", err);
    // Never fail open: the session exists at this point, but if we can't
    // mint an OIDC code the caller must not be silently treated as signed
    // in to the third-party app.
    return { error: "Sign-in succeeded, but the request could not be completed. Please try again." };
  }

  redirect(redirectTarget);
}

/**
 * Finishes the sign-in that exists only to register a laptop: start the enrollment with the session, end the session, and send
 * the browser back to the agent's loopback listener with just the single-use, key-bound transaction. No SSO cookie is ever set,
 * so a person who reaches this path (anyone can open /device-enroll) cannot use it to get a working sign-in around the
 * tenant's "authorised laptop to sign in" rule: the only thing they can do is enrol a laptop of their own, which then waits
 * for an administrator's approval like any other.
 */
async function finishEnrollmentSignIn(token: string, next: string, correlationId: string): Promise<never> {
  const handoff = parseEnrollmentHandoff(next);
  let target: string | null = null;
  if (handoff) {
    try {
      const authorization = await startDeviceEnrollment(token, handoff.keyThumbprint, correlationId);
      target = loopbackCallbackUrl(handoff.redirectUri, {
        enrollment_transaction_id: authorization.enrollmentTransactionId,
        nonce: authorization.nonce,
        state: handoff.state,
      });
    } catch (err) {
      console.error("[loginAction] enrollment/start failed", err);
      // redirect_uri was validated as loopback, so telling the agent lets it stop waiting instead of hanging.
      target = loopbackCallbackUrl(handoff.redirectUri, { error: "temporarily_unavailable", state: handoff.state });
    }
  }
  try {
    await fetch(`${config.authSvcUrl}/api/v1/logout`, {
      method: "POST",
      headers: { "X-Session-Token": token },
      signal: AbortSignal.timeout(config.defaultTimeoutMs),
    });
  } catch {
    // Best effort: the session was never given to the browser, and expires on its own.
  }
  (await cookies()).delete(POST_LOGIN_NEXT_COOKIE);
  redirect(target ?? "/login/error?reason=device_enroll_invalid");
}
