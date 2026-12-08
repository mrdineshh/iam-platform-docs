import { useEffect, useState } from "react";
import { listAdminActivity, type AdminActivityRow } from "@/lib/userProfile";
import { isSuperAdmin, loadSession } from "@/lib/session";
import { UpstreamError } from "@/lib/http";
import { Alert, EmptyState, PageHeader, SkeletonRows, StatusBadge, TableToolbar } from "@/components/ui";
import { useTable } from "@/lib/useTable";

/** What administrators did in this organization, newest first (docs/specs/super-admin-SPEC.md section 5). Super admin only, read only. */
export function AdminActivityPage() {
  const session = loadSession()!;
  const [rows, setRows] = useState<AdminActivityRow[]>([]);
  const [page, setPage] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!isSuperAdmin(session)) {
      setLoading(false);
      return;
    }
    setLoading(true);
    listAdminActivity(session.tenantId, page, session.token)
      .then(setRows)
      .catch((err) => setError(err instanceof UpstreamError && err.status === 403 ? "Only a super admin can view admin activity." : "Admin activity is temporarily unavailable."))
      .finally(() => setLoading(false));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [page]);

  const table = useTable(rows, {
    searchText: (r) => `${r.actorName ?? ""} ${r.actorEmail ?? ""} ${r.action} ${r.reason ?? ""}`,
    sorters: { when: (a, b) => a.occurredAt.localeCompare(b.occurredAt) },
    initialSort: { key: "when", dir: "desc" },
  });

  if (!isSuperAdmin(session)) {
    return (
      <main className="page">
        <PageHeader title="Admin activity" />
        <Alert kind="error">Only a super admin can view admin activity.</Alert>
      </main>
    );
  }

  return (
    <main className="page">
      <PageHeader title="Admin activity" subtitle="What administrators did in this organization, newest first. Read only." />
      {error && <Alert kind="error">{error}</Alert>}
      {loading ? (
        <SkeletonRows rows={6} />
      ) : rows.length === 0 ? (
        <EmptyState title="No admin activity" description="Nothing recorded on this page." />
      ) : (
        <>
          <TableToolbar query={table.query} onQuery={table.setQuery} placeholder="Search by person, action or reason" summary={`${table.filteredCount} of ${table.total}`} />
          <div className="card table-card">
            <table>
              <thead>
                <tr>
                  <th>When</th>
                  <th>Administrator</th>
                  <th>Action</th>
                  <th>Result</th>
                  <th>Details</th>
                </tr>
              </thead>
              <tbody>
                {table.pageRows.map((r, i) => (
                  <tr key={`${r.occurredAt}-${i}`}>
                    <td style={{ whiteSpace: "nowrap" }}>{new Date(r.occurredAt).toLocaleString()}</td>
                    <td>
                      <div>{r.actorName ?? r.actorId}</div>
                      <div className="field-hint">{r.actorEmail ?? ""}</div>
                    </td>
                    <td>
                      <code>{r.action}</code>
                    </td>
                    <td>
                      <StatusBadge tone={r.result === "SUCCESS" ? "success" : "warning"}>{r.result}</StatusBadge>
                    </td>
                    <td style={{ wordBreak: "break-word", maxWidth: 420 }}>{r.reason ?? ""}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="form-actions" style={{ justifyContent: "space-between" }}>
            <button type="button" className="btn-secondary" disabled={page === 0} onClick={() => setPage((p) => Math.max(0, p - 1))}>
              Newer
            </button>
            <button type="button" className="btn-secondary" disabled={rows.length < 200} onClick={() => setPage((p) => p + 1)}>
              Older
            </button>
          </div>
        </>
      )}
    </main>
  );
}
