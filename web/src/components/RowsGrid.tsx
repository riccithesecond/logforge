import { useEffect, useState } from "react";
import { api } from "../api/client";
import type { IRowsPage, TRowKind } from "../api/types";
import { cellText, fmtNum } from "../lib/format";

export interface IRowsGridProps {
  sessionId: string;
  tables: string[];
  table: string;
  onTable: (t: string) => void;
  /** Changes whenever rows may have changed, to trigger a re-fetch. */
  refreshKey: string;
}

const PAGE = 100;

/**
 * Preview grid. Cells are rendered as React text nodes, so a generated
 * "<script>" command line displays literally and never executes.
 */
export function RowsGrid({ sessionId, tables, table, onTable, refreshKey }: IRowsGridProps) {
  const [kind, setKind] = useState<TRowKind | "">("");
  const [offset, setOffset] = useState(0);
  const [page, setPage] = useState<IRowsPage | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [selected, setSelected] = useState<number | null>(null);

  useEffect(() => {
    setOffset(0);
    setSelected(null);
  }, [table, kind]);

  useEffect(() => {
    if (!table) return;
    let alive = true;
    api
      .rows(sessionId, table, { kind, offset, limit: PAGE })
      .then((p) => {
        if (alive) {
          setPage(p);
          setErr(null);
        }
      })
      .catch((e: unknown) => alive && setErr(e instanceof Error ? e.message : "could not load rows"));
    return () => {
      alive = false;
    };
  }, [sessionId, table, kind, offset, refreshKey]);

  if (tables.length === 0) return <p className="muted pad">No rows generated yet.</p>;

  const sel = page?.rows.find((r) => r.index === selected) ?? null;
  return (
    <div className="rows">
      <div className="rows-bar">
        <select aria-label="Table" value={table} onChange={(e) => onTable(e.target.value)}>
          {tables.map((t) => (
            <option key={t}>{t}</option>
          ))}
        </select>
        <div className="seg" role="group" aria-label="Row kind">
          {(["", "bau", "malicious"] as const).map((k) => (
            <button key={k || "all"} type="button" className={kind === k ? "on" : ""} onClick={() => setKind(k)}>
              {k === "" ? "all" : k}
            </button>
          ))}
        </div>
        {page && (
          <span className="rows-count">
            {fmtNum(page.total === 0 ? 0 : offset + 1)}–{fmtNum(Math.min(offset + PAGE, page.total))} of {fmtNum(page.total)}
          </span>
        )}
        <button type="button" className="btn btn-ghost sm" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>
          ‹
        </button>
        <button type="button" className="btn btn-ghost sm" disabled={!page || offset + PAGE >= page.total} onClick={() => setOffset(offset + PAGE)}>
          ›
        </button>
      </div>
      {err && <p className="msg error">{err}</p>}
      {page && (
        <div className="grid-wrap">
          <table className="grid">
            <thead>
              <tr>
                <th className="kind-col" aria-label="kind" />
                {page.columns.map((c) => (
                  <th key={c} className={c === page.time_column ? "time-col" : undefined}>
                    {c}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {page.rows.map((r) => (
                <tr key={r.index} className={`${r.kind}${r.index === selected ? " sel" : ""}`} onClick={() => setSelected(r.index === selected ? null : r.index)}>
                  <td className="kind-col">
                    <span className={`kind-tag ${r.kind}`} title={r.step ? `step ${r.step}` : r.kind}>
                      {r.kind === "malicious" ? r.step ?? "!" : ""}
                    </span>
                  </td>
                  {page.columns.map((c) => {
                    const t = cellText(r.data[c]);
                    return (
                      <td key={c} title={t.length > 60 ? t : undefined}>
                        {t}
                      </td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {sel && (
        <aside className="row-detail" aria-label="Row detail">
          <header>
            row {sel.index} · {sel.kind}
            {sel.step ? ` · step ${sel.step}` : ""}
            <button type="button" className="btn btn-ghost sm" onClick={() => setSelected(null)}>
              close
            </button>
          </header>
          <pre>{JSON.stringify(sel.data, null, 2)}</pre>
        </aside>
      )}
    </div>
  );
}
