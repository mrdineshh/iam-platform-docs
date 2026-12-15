import { useState } from "react";
import { setAppLogoutUrl, type AppKind } from "@/lib/appGroups";
import { isSuperAdmin, loadSession } from "@/lib/session";
import { UpstreamError } from "@/lib/http";
import { PendingLabel } from "@/components/ui";
import { useConfirmReason, useToast } from "@/components/feedback";

/**
 * Shows and edits where the app accepts a logout when an admin signs someone out everywhere (docs/specs/sign-out-everywhere-SPEC.md):
 * an OpenID Connect back-channel logout URL or a SAML single logout (SOAP) URL. Without one the app is reported as "not supported" and
 * keeps its own session until it expires. Super admin only; the change needs a reason and is audited.
 */
export function LogoutUrlEditor({ kind, appId, initial }: { kind: AppKind; appId: string; initial: string | null | undefined }) {
  const session = loadSession()!;
  const confirmReason = useConfirmReason();
  const toast = useToast();
  const [saved, setSaved] = useState<string | null>(initial ?? null);
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState(initial ?? "");
  const [pending, setPending] = useState(false);
  const saml = kind === "saml-sps";
  const label = saml ? "Single logout URL (SAML, SOAP binding)" : "Back-channel logout URL (OIDC)";

  async function save() {
    const next = draft.trim();
    if (next === (saved ?? "")) {
      setEditing(false);
      return;
    }
    const reason = await confirmReason({
      title: next ? "Change the logout URL?" : "Remove the logout URL?",
      message: next
        ? "When an admin signs someone out everywhere, this app will be told to end their session at this address."
        : "This app will no longer be told when someone is signed out everywhere.",
      confirmLabel: next ? "Save" : "Remove",
      danger: !next,
    });
    if (!reason) return;
    setPending(true);
    try {
      const result = await setAppLogoutUrl(kind, session.tenantId, appId, next || null, reason, session.token);
      setSaved(result.logoutUrl);
      setDraft(result.logoutUrl ?? "");
      setEditing(false);
      toast.success(result.logoutUrl ? "Logout URL saved." : "Logout URL removed.");
    } catch (err) {
      toast.error(err instanceof UpstreamError && (err.status === 400 || err.status === 403) ? err.message : "Could not save the logout URL. Please try again.");
    } finally {
      setPending(false);
    }
  }

  if (!editing) {
    return (
      <div>
        <strong>{label}</strong>
        <p style={{ wordBreak: "break-all" }}>{saved ?? <em>none: this app keeps its own session until it expires</em>}</p>
        {isSuperAdmin(session) && (
          <button type="button" className="btn-secondary" onClick={() => setEditing(true)}>
            Edit logout URL
          </button>
        )}
      </div>
    );
  }

  return (
    <div style={{ gridColumn: "1 / -1" }}>
      <label className="login-form__field" style={{ maxWidth: "none" }}>
        {label}
        <input value={draft} onChange={(e) => setDraft(e.target.value)} placeholder="https://..." autoFocus />
        <span className="field-hint">
          {saml
            ? "The app's SAML Single Logout service URL that accepts the SOAP binding. Find it in the app's SAML settings or metadata."
            : "The app's OpenID Connect back-channel logout URL (backchannel_logout_uri). Find it in the app's SSO settings."}{" "}
          Must start with https://.
        </span>
      </label>
      <div style={{ display: "flex", gap: 8, marginTop: 8 }}>
        <button type="button" disabled={pending} onClick={() => void save()}>
          <PendingLabel pending={pending} idle="Save" busy="Saving…" />
        </button>
        <button
          type="button"
          className="btn-secondary"
          disabled={pending}
          onClick={() => {
            setDraft(saved ?? "");
            setEditing(false);
          }}
        >
          Cancel
        </button>
      </div>
    </div>
  );
}
