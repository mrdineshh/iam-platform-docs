/**
 * The address a launchpad tile opens. An administrator may put `{email}` in an app's launch URL (docs/specs/launch-url-SPEC.md); it is
 * replaced here with the signed-in person's own email, encoded, so an app that routes by email (Google Workspace picks the sign-in system
 * from it) knows who is coming. The rest of the address is used exactly as the administrator saved it (validated server-side).
 */
export const EMAIL_PLACEHOLDER = "{email}";

export function launchHref(launchUrl: string, email: string | null | undefined): string {
  if (!launchUrl.includes(EMAIL_PLACEHOLDER)) return launchUrl;
  return launchUrl.split(EMAIL_PLACEHOLDER).join(email ? encodeURIComponent(email) : "");
}
