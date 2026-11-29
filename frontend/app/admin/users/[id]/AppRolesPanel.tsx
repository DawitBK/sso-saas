"use client";

import { useEffect, useState } from "react";
import toast from "react-hot-toast";
import { adminFetch, ApiError, errorMessage, fetchCsrf } from "@shared/lib/adminApi";

/**
 * "Application roles" on the user page: the roles that product clients (PRODUCT_CLIENTS_JSON, e.g. `dcc`) declare, granted to one person.
 * Backed by api/v1/app-roles.router.ts. The platform administrator can never be granted one (the API answers "user not found" for that
 * address), so that answer is shown as an explanation, never as checkboxes. Saving replaces the person's explicit grants and ends all
 * of their sessions; the router audits the change.
 */

interface ProductClientRoles {
  clientId: string;
  name: string;
  roles: Array<{ name: string; label: string }>;
}
interface PersonRoles {
  granted: string[];
  effective: string[];
}
type Person = { kind: "ok"; data: PersonRoles } | { kind: "refused" } | { kind: "error"; message: string };
type Notice = { ok: boolean; text: string };

const sameSet = (a: Set<string>, b: Set<string>) => a.size === b.size && [...a].every((x) => b.has(x));
const userPath = (clientId: string, email: string) => `/api/v1/admin/app-roles/${clientId}/users/${encodeURIComponent(email)}`;

export default function AppRolesPanel({ email }: { email: string }) {
  const [clients, setClients] = useState<ProductClientRoles[] | null>(null);
  const [listError, setListError] = useState<string | null>(null);
  const [people, setPeople] = useState<Record<string, Person>>({});
  // null = "as saved on the server"; a Set while the administrator is editing that application's checkboxes.
  const [sel, setSel] = useState<Record<string, Set<string> | null>>({});
  const [notice, setNotice] = useState<Record<string, Notice | undefined>>({});
  const [savingId, setSavingId] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    adminFetch<ProductClientRoles[]>("/api/v1/admin/app-roles")
      .then(async (list) => {
        const entries = await Promise.all(
          list.map(async (c): Promise<[string, Person]> => {
            try {
              return [c.clientId, { kind: "ok", data: await adminFetch<PersonRoles>(userPath(c.clientId, email)) }];
            } catch (err) {
              // The platform administrator reads as "user not found" here, by design.
              if (err instanceof ApiError && err.status === 404) return [c.clientId, { kind: "refused" }];
              return [c.clientId, { kind: "error", message: errorMessage(err) }];
            }
          }),
        );
        if (cancelled) return;
        setPeople(Object.fromEntries(entries));
        setClients(list);
      })
      .catch((err) => {
        if (!cancelled) setListError(errorMessage(err));
      });
    return () => {
      cancelled = true;
    };
  }, [email]);

  async function save(clientId: string, roles: string[]) {
    setSavingId(clientId);
    setNotice((n) => ({ ...n, [clientId]: undefined }));
    try {
      // Fetched right before the write: a token that arrived with an earlier read can be one the cookie no longer holds.
      const csrf = await fetchCsrf();
      const data = await adminFetch<PersonRoles>(userPath(clientId, email), { method: "PUT", body: { roles, csrf } });
      setPeople((p) => ({ ...p, [clientId]: { kind: "ok", data } }));
      setSel((s) => ({ ...s, [clientId]: null }));
      setNotice((n) => ({ ...n, [clientId]: { ok: true, text: "Application roles saved. This person was signed out of everything." } }));
      toast.success("Application roles saved");
    } catch (err) {
      const text = errorMessage(err);
      setNotice((n) => ({ ...n, [clientId]: { ok: false, text } }));
      toast.error(text);
    } finally {
      setSavingId(null);
    }
  }

  if (listError) {
    return (
      <>
        <h2 className="admin-section-title">Application roles</h2>
        <div className="admin-card">
          <p className="sub" role="alert" style={{ margin: 0, color: "var(--danger)" }}>
            Could not load the application roles: {listError}
          </p>
        </div>
      </>
    );
  }
  if (!clients || clients.length === 0) return null;

  return (
    <>
      <h2 className="admin-section-title">Application roles</h2>
      {clients.map((c) => {
        const person = people[c.clientId];
        const busy = savingId !== null;
        return (
          <div className="admin-card" key={c.clientId}>
            <p style={{ margin: "0 0 4px" }}>
              <strong>{c.name}</strong> <span className="sub">({c.clientId})</span>
            </p>
            {!person || person.kind === "error" ? (
              <p className="sub" role="alert" style={{ margin: 0, color: "var(--danger)" }}>
                Could not load this person&apos;s roles{person?.kind === "error" ? `: ${person.message}` : "."}
              </p>
            ) : person.kind === "refused" ? (
              <p className="sub" style={{ margin: 0 }}>
                Application roles cannot be granted to this account. The platform administrator is never given an application
                role, so there is nothing to set here.
              </p>
            ) : (
              (() => {
                const saved = new Set(person.data.granted);
                const current = sel[c.clientId] ?? saved;
                const changed = !sameSet(current, saved);
                const fromGroups = person.data.effective.filter((r) => !saved.has(r));
                return (
                  <>
                    <p className="sub" style={{ margin: "0 0 4px" }}>
                      A role ticked here is granted to this person directly in {c.name} and replaces any earlier direct grant. Saving <strong>signs the person out of everything</strong>, so the change
                      applies at their next sign-in.
                    </p>
                    {c.roles.length === 0 ? (
                      <p className="sub" style={{ margin: "0 0 8px" }}>
                        This application declares no roles.
                      </p>
                    ) : (
                      <div className="admin-checks" style={{ flexWrap: "wrap" }}>
                        {c.roles.map((r) => (
                          <label key={r.name}>
                            <input
                              type="checkbox"
                              checked={current.has(r.name)}
                              disabled={busy}
                              onChange={(e) => {
                                const next = new Set(current);
                                if (e.target.checked) next.add(r.name);
                                else next.delete(r.name);
                                setSel((s) => ({ ...s, [c.clientId]: next }));
                              }}
                            />
                            {r.label} <span className="sub">({r.name})</span>
                          </label>
                        ))}
                      </div>
                    )}
                    {fromGroups.length > 0 && (
                      <p className="admin-hint">Also reaches {c.name} through directory groups: {fromGroups.join(", ")}.</p>
                    )}
                    <button
                      type="button"
                      className="admin-btn"
                      disabled={busy || !changed}
                      onClick={() => save(c.clientId, [...current])}
                    >
                      {changed ? "Save application roles" : "No changes to save"}
                    </button>
                    {notice[c.clientId] && (
                      <p
                        className="admin-hint"
                        role={notice[c.clientId]!.ok ? "status" : "alert"}
                        style={{ color: notice[c.clientId]!.ok ? "var(--success-text)" : "var(--danger)" }}
                      >
                        {notice[c.clientId]!.text}
                      </p>
                    )}
                  </>
                );
              })()
            )}
          </div>
        );
      })}
    </>
  );
}
