import { useState } from "react";
import { setAppLaunchUrl, type AppKind } from "@/lib/appGroups";
import { loadSession } from "@/lib/session";
import { UpstreamError } from "@/lib/http";
import { PendingLabel } from "@/components/ui";
import { useConfirmReason, useToast } from "@/components/feedback";

/**
 * Shows and edits where an app's launchpad tile goes (docs/specs/launch-url-SPEC.md). `{email}` in the address is replaced with the
 * signed-in person's email when they open the tile -- for Google Workspace that lets Google route the sign-in by the person's OU instead
 * of the domain-wide default. The change needs a reason and is audited.
 */
export function LaunchUrlEditor({ kind, appId, initial }: { kind: AppKind; appId: string; initial: string | null }) {
  const session = loadSession()!;
  const confirmReason = useConfirmReason();
  const toast = useToast();
  const [saved, setSaved] = useState<string | null>(initial);
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState(initial ?? "");
  const [pending, setPending] = useState(false);

  async function save() {
    const next = draft.trim();
    if (next === (saved ?? "")) {
      setEditing(false);
      return;
    }
    const reason = await confirmReason({
      title: next ? "Change the launch URL?" : "Remove the launch URL?",
      message: next
        ? "People's launchpad tile for this app will open the new address."
        : "This app will no longer appear as a tile on people's launchpad.",
      confirmLabel: next ? "Save" : "Remove",
      danger: !next,
    });
    if (!reason) return;
    setPending(true);
    try {
      const result = await setAppLaunchUrl(kind, session.tenantId, appId, next || null, reason, session.token);
      setSaved(result.launchUrl);
      setDraft(result.launchUrl ?? "");
      setEditing(false);
      toast.success(result.launchUrl ? "Launch URL saved." : "Launch URL removed.");
    } catch (err) {
      // A refused address comes back as 400 with a message naming exactly what is wrong with it.
      toast.error(err instanceof UpstreamError && err.status === 400 ? err.message : "Could not save the launch URL. Please try again.");
    } finally {
      setPending(false);
    }
  }

  if (!editing) {
    return (
      <div>
        <strong>Launch URL</strong>
        <p style={{ wordBreak: "break-all" }}>{saved ?? <em>none</em>}</p>
        <button type="button" className="btn-secondary" onClick={() => setEditing(true)}>
          Edit launch URL
        </button>
      </div>
    );
  }

  return (
    <div style={{ gridColumn: "1 / -1" }}>
      <label className="login-form__field" style={{ maxWidth: "none" }}>
        Launch URL
        <input value={draft} onChange={(e) => setDraft(e.target.value)} placeholder="https://..." autoFocus />
        <span className="field-hint">
          Must start with https://. You may write {"{email}"}: it is replaced with the signed-in person's email when they open the tile.
          For Google Workspace, for example: https://accounts.google.com/AccountChooser?Email={"{email}"}&amp;continue=https://mail.google.com/a/your-domain.com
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
