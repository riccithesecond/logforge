import { useState } from "react";
import { ApiError, api } from "../api/client";
import type { IDetectionResult, IFinding, IShipRecord, IShipResult, ITableCount } from "../api/types";
import type { IShipProgress } from "../state/live";
import { fmtNum, fmtRelative } from "../lib/format";
import { DetectionResults } from "./DetectionResults";

export interface IShipPanelProps {
  sessionId: string;
  counts: ITableCount[];
  history: IShipRecord[];
  detections: IDetectionResult[];
  progress: Record<string, IShipProgress>;
  fpConfigured: boolean;
  fpBaseUrl: string;
  running: boolean;
  onChanged: () => void;
}

interface IFlagged {
  table: string;
  findings: IFinding[];
}

function isFlaggedPayload(p: unknown): p is { results: IShipResult[] } {
  return typeof p === "object" && p !== null && Array.isArray((p as { results?: unknown }).results);
}

export function ShipPanel({ sessionId, counts, history, detections, progress, fpConfigured, fpBaseUrl, running, onChanged }: IShipPanelProps) {
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const [flagged, setFlagged] = useState<IFlagged[]>([]);
  const [overrideOk, setOverrideOk] = useState(false);
  const [minutesAgo, setMinutesAgo] = useState(5);

  const ship = async (tables: string[]) => {
    setBusy(true);
    setMsg(null);
    try {
      const res = await api.ship(sessionId, { tables, skip_injection_scan: overrideOk });
      const bad = res.results.filter((r) => !r.ok);
      setFlagged([]);
      setMsg(
        bad.length === 0
          ? `Shipped ${res.results.map((r) => `${r.table} (${fmtNum(r.written)})`).join(", ")}`
          : `Partial: ${bad.map((b) => `${b.table}: ${b.error ?? "failed"}`).join("; ")}`,
      );
      setOverrideOk(false);
    } catch (e) {
      if (e instanceof ApiError && e.status === 422 && isFlaggedPayload(e.payload)) {
        setFlagged(e.payload.results.map((r) => ({ table: r.table, findings: r.findings ?? [] })));
        setMsg(e.message);
      } else if (e instanceof ApiError && typeof e.payload === "object" && e.payload !== null && "problems" in e.payload) {
        setMsg(`${e.message}: ${(e.payload as { problems: string[] }).problems.join(", ")}`);
      } else {
        setMsg(e instanceof Error ? e.message : "ship failed");
      }
    } finally {
      setBusy(false);
      onChanged();
    }
  };

  const retest = async () => {
    setBusy(true);
    setMsg(null);
    try {
      await api.verify(sessionId);
    } catch (e) {
      setMsg(e instanceof Error ? e.message : "detection test failed");
    } finally {
      setBusy(false);
      onChanged();
    }
  };

  const reanchor = async () => {
    setBusy(true);
    try {
      await api.reanchor(sessionId, minutesAgo);
      setMsg(`Timeline shifted: last attack event now ${minutesAgo} min ago.`);
    } catch (e) {
      setMsg(e instanceof Error ? e.message : "re-anchor failed");
    } finally {
      setBusy(false);
      onChanged();
    }
  };

  const disabled = busy || running || !fpConfigured;
  return (
    <div className="ship">
      <section className="card">
        <header className="card-head">
          <h3>Ship to fried-plantains</h3>
          <span className={`count-pill ${fpConfigured ? "ok" : "warn"}`}>{fpConfigured ? fpBaseUrl : "not configured"}</span>
        </header>
        {!fpConfigured && <p className="muted">Set FP_USERNAME and FP_PASSWORD in .env to enable shipping.</p>}
        <ul className="ship-list">
          {counts.map((c) => {
            const p = progress[c.table];
            const last = [...history].reverse().find((h) => h.table === c.table);
            return (
              <li key={c.table} className="ship-row">
                <span className="ship-name">{c.table}</span>
                <span className="ship-n">{fmtNum(c.bau + c.malicious)}</span>
                <span className={`ship-state ${p?.state ?? (last ? (last.ok ? "done" : "failed") : "")}`}>
                  {p?.state === "uploading"
                    ? "uploading…"
                    : p?.state === "failed"
                      ? p.error ?? "failed"
                      : last
                        ? `${last.ok ? "shipped" : "failed"} ${fmtRelative(last.at)}`
                        : c.validated
                          ? "ready"
                          : "needs validation"}
                </span>
                <a className="btn btn-ghost sm" href={api.downloadTableUrl(sessionId, c.table)} download>
                  .ndjson.gz
                </a>
                <button type="button" className="btn btn-ghost sm" disabled={disabled || !c.validated} onClick={() => void ship([c.table])}>
                  ship
                </button>
              </li>
            );
          })}
        </ul>
        <div className="ship-actions">
          <button type="button" className="btn btn-gold" disabled={disabled || counts.length === 0} onClick={() => void ship([])}>
            Ship all tables
          </button>
          <a className="btn btn-ghost" href={api.downloadManifestUrl(sessionId)} download>
            manifest.json
          </a>
          <label className="override">
            <input type="checkbox" checked={overrideOk} onChange={(e) => setOverrideOk(e.target.checked)} />
            skip injection scan (scenario intentionally contains exploit strings)
          </label>
        </div>
        {msg && <p className="ship-msg">{msg}</p>}
        {flagged.length > 0 && (
          <div className="findings">
            {flagged.map((f) => (
              <div key={f.table}>
                <strong>{f.table}</strong>
                <ul>
                  {f.findings.map((x) => (
                    <li key={`${x.row}-${x.column}`}>
                      row {x.row} · {x.column} · <code>{x.pattern}</code> · <span className="excerpt">{x.excerpt}</span>
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
        )}
      </section>
      <DetectionResults results={detections} busy={busy} canTest={!disabled && history.some((h) => h.ok)} onTest={() => void retest()} />
      <section className="card">
        <header className="card-head">
          <h3>Re-anchor timeline</h3>
        </header>
        <p className="muted">
          Shift every timestamp by the same amount so the last attack event lands N minutes ago. Dwell times and BAU interleaving are preserved —
          use it to re-ship an older session inside the ago(1h) rule window.
        </p>
        <div className="reanchor">
          <label>
            last attack event
            <input type="number" min={0} max={1440} value={minutesAgo} onChange={(e) => setMinutesAgo(Math.max(0, Number(e.target.value)))} />
            min ago
          </label>
          <button type="button" className="btn btn-ghost" disabled={busy || running || counts.length === 0} onClick={() => void reanchor()}>
            Re-anchor
          </button>
        </div>
      </section>
    </div>
  );
}
