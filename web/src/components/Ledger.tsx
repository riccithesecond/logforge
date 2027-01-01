import { useEffect, useState } from "react";
import { api } from "../api/client";
import type { IDetectionResult, IFinalization, IGap, IManifest, IPlan, IShipRecord, ITableCount, ITimelineEvent } from "../api/types";
import type { IShipProgress } from "../state/live";
import { fmtTime } from "../lib/format";
import { Overview } from "./Overview";
import { RowsGrid } from "./RowsGrid";
import { ShipPanel } from "./ShipPanel";

export type TLedgerTab = "overview" | "rows" | "timeline" | "manifest" | "ship";

export interface ILedgerProps {
  sessionId: string;
  counts: ITableCount[];
  plan: IPlan | null;
  gaps: IGap[];
  finalized: IFinalization | null;
  ships: IShipRecord[];
  detections: IDetectionResult[];
  shipProgress: Record<string, IShipProgress>;
  fpConfigured: boolean;
  fpBaseUrl: string;
  running: boolean;
  refreshKey: string;
  onChanged: () => void;
}

const tabs: { id: TLedgerTab; label: string }[] = [
  { id: "overview", label: "Crucible" },
  { id: "rows", label: "Rows" },
  { id: "timeline", label: "Timeline" },
  { id: "manifest", label: "Manifest" },
  { id: "ship", label: "Ship" },
];

function TimelineView({ sessionId, refreshKey }: { sessionId: string; refreshKey: string }) {
  const [events, setEvents] = useState<ITimelineEvent[] | null>(null);
  useEffect(() => {
    let alive = true;
    api
      .timeline(sessionId)
      .then((t) => alive && setEvents(t))
      .catch(() => alive && setEvents([]));
    return () => {
      alive = false;
    };
  }, [sessionId, refreshKey]);
  if (!events) return <p className="muted pad">Loading…</p>;
  if (events.length === 0) return <p className="muted pad">No malicious rows yet.</p>;
  return (
    <ol className="timeline">
      {events.map((e, i) => (
        <li key={`${e.time}-${i}`}>
          <time>{fmtTime(e.time)}</time>
          <span className="tl-dot" aria-hidden="true" />
          <div className="tl-body">
            <div className="tl-head">
              {e.step && <span className="step-id">{e.step}</span>}
              <span className="tbl">{e.table}</span>
              {e.action_type && <span className="tl-action">{e.action_type}</span>}
            </div>
            <div className="tl-summary">{e.summary}</div>
          </div>
        </li>
      ))}
    </ol>
  );
}

function ManifestView({ sessionId, refreshKey }: { sessionId: string; refreshKey: string }) {
  const [m, setM] = useState<IManifest | null>(null);
  useEffect(() => {
    let alive = true;
    api
      .manifest(sessionId)
      .then((x) => alive && setM(x))
      .catch(() => alive && setM(null));
    return () => {
      alive = false;
    };
  }, [sessionId, refreshKey]);
  if (!m) return <p className="muted pad">Loading…</p>;
  return (
    <div className="manifest">
      <div className="manifest-head">
        <div>
          <span className="k">run</span> {m.run_id}
        </div>
        <div>
          <span className="k">techniques</span> {(m.mitre_techniques ?? []).join(", ") || "—"}
        </div>
        <div>
          <span className="k">expected detections</span> {(m.expected_detections ?? []).join("; ") || "—"}
        </div>
        <a className="btn btn-ghost sm" href={api.downloadManifestUrl(sessionId)} download>
          download
        </a>
      </div>
      <pre className="json">{JSON.stringify(m, null, 2)}</pre>
    </div>
  );
}

export function Ledger(props: ILedgerProps) {
  const [tab, setTab] = useState<TLedgerTab>("overview");
  const tables = props.counts.map((c) => c.table);
  const [table, setTable] = useState<string>("");
  useEffect(() => {
    if (!tables.includes(table) && tables[0]) setTable(tables[0]);
  }, [tables, table]);

  return (
    <aside className="ledger" aria-label="Generated output">
      <div className="tabs" role="tablist">
        {tabs.map((t) => (
          <button key={t.id} type="button" role="tab" aria-selected={tab === t.id} className={tab === t.id ? "on" : ""} onClick={() => setTab(t.id)}>
            {t.label}
            {t.id === "overview" && props.gaps.length > 0 && <span className="tab-badge">{props.gaps.length}</span>}
          </button>
        ))}
      </div>
      <div className="ledger-body">
        {tab === "overview" && (
          <Overview
            counts={props.counts}
            plan={props.plan}
            gaps={props.gaps}
            finalized={props.finalized}
            onOpenTable={(t) => {
              setTable(t);
              setTab("rows");
            }}
          />
        )}
        {tab === "rows" && <RowsGrid sessionId={props.sessionId} tables={tables} table={table} onTable={setTable} refreshKey={props.refreshKey} />}
        {tab === "timeline" && <TimelineView sessionId={props.sessionId} refreshKey={props.refreshKey} />}
        {tab === "manifest" && <ManifestView sessionId={props.sessionId} refreshKey={props.refreshKey} />}
        {tab === "ship" && (
          <ShipPanel
            sessionId={props.sessionId}
            counts={props.counts}
            history={props.ships}
            detections={props.detections}
            progress={props.shipProgress}
            fpConfigured={props.fpConfigured}
            fpBaseUrl={props.fpBaseUrl}
            running={props.running}
            onChanged={props.onChanged}
          />
        )}
      </div>
    </aside>
  );
}
