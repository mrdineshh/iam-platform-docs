import { useEffect, useState } from "react";
import { setUserIpGroups, type Group } from "@/lib/groups";
import { loadSession } from "@/lib/session";
import { UpstreamError } from "@/lib/http";
import { Alert, PendingLabel } from "@/components/ui";
import { useToast } from "@/components/feedback";

/**
 * Which IP-only groups one user belongs to (docs/specs/multi-group-ip-SPEC.md). A user can be in several, for example one per branch
 * they work at: the sign-in is allowed from any of those branches' networks, and refused if any of them blocks the address.
 * Spec 13.2: a required reason, kept in the audit log.
 */
export function UserIpGroupsDialog({
  userId,
  userLabel,
  ipGroups,
  current,
  onClose,
  onSaved,
}: {
  userId: string;
  userLabel: string;
  /** Every IP-only group of the organization. */
  ipGroups: Group[];
  /** The ids this user is in now. */
  current: string[];
  onClose: () => void;
  onSaved: () => void;
}) {
  const session = loadSession()!;
  const toast = useToast();
  const [selected, setSelected] = useState<Set<string>>(new Set(current));
  const [reason, setReason] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      if (e.key === "Escape") onClose();
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  function toggle(id: string) {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  async function save() {
    setError(null);
    if (!reason.trim()) {
      setError("Enter a reason. It is required and kept in the audit log.");
      return;
    }
    setPending(true);
    try {
      await setUserIpGroups(session.tenantId, userId, Array.from(selected), reason.trim(), session.token);
      toast.success(`IP groups updated for ${userLabel}.`);
      onSaved();
      onClose();
    } catch (err) {
      const why = err instanceof UpstreamError ? err.message.trim() : "";
      setError(err instanceof UpstreamError && err.status === 401 ? "Your session expired. Please sign in again." : `Not saved${why ? `: ${why}` : ". Please try again."}`);
    } finally {
      setPending(false);
    }
  }

  return (
    <div className="modal-backdrop" onMouseDown={() => onClose()}>
      <div className="modal" role="dialog" aria-modal="true" aria-labelledby="ip-groups-title" onMouseDown={(e) => e.stopPropagation()}>
        <h3 id="ip-groups-title" className="modal__title">
          IP groups
        </h3>
        <div className="modal__body">
          <p>
            Choose the IP-only groups <strong>{userLabel}</strong> belongs to. They can sign in from any of their groups' networks, and
            are refused from an address that any of their groups blocks.
          </p>
          {error && <Alert kind="error">{error}</Alert>}
          {ipGroups.length === 0 ? (
            <p className="hint">There are no IP-only groups yet. Create one on the OUs page and tick "IP only".</p>
          ) : (
            <div className="checkbox-list" style={{ maxHeight: 240, overflowY: "auto" }}>
              {ipGroups.map((g) => (
                <label key={g.id} className="checkbox-list__item">
                  <input type="checkbox" checked={selected.has(g.id)} onChange={() => toggle(g.id)} />
                  {g.name}
                </label>
              ))}
            </div>
          )}
          <label className="login-form__field" style={{ marginTop: 12 }}>
            <span>Reason (required, kept in the audit log)</span>
            <textarea value={reason} maxLength={500} rows={2} onChange={(e) => setReason(e.target.value)} placeholder="For example: now also works at Bangalore" />
          </label>
        </div>
        <div className="modal__actions">
          <button type="button" className="btn-secondary" onClick={() => onClose()}>
            Cancel
          </button>
          <button type="button" disabled={pending || ipGroups.length === 0} onClick={() => void save()}>
            <PendingLabel pending={pending} idle="Save" busy="Saving…" />
          </button>
        </div>
      </div>
    </div>
  );
}
