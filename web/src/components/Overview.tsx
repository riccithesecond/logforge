import type { IFinalization, IGap, IPlan, ITableCount } from "../api/types";
import { fmtNum } from "../lib/format";
import { totals } from "../state/live";

export interface IOverviewProps {
  counts: ITableCount[];
  plan: IPlan | null;
  gaps: IGap[];
  finalized: IFinalization | null;
  onOpenTable: (table: string) => void;
}

export function CountBars({ counts, onOpenTable }: { counts: ITableCount[]; onOpenTable: (t: string) => void }) {
  const max = Math.max(1, ...counts.map((c) => c.bau + c.malicious));
  const t = totals(counts);
  return (
    <section className="card">
      <header className="card-head">
        <h3>Rows by table</h3>
        <span className="legend">
          <i className="sw bau" /> BAU {fmtNum(t.bau)} <i className="sw mal" /> malicious {fmtNum(t.malicious)}
        </span>
      </header>
      {counts.length === 0 ? (
        <p className="muted">No rows yet.</p>
      ) : (
        <ul className="bars">
          {counts.map((c) => {
            const total = c.bau + c.malicious;
            const v = c.last_validation;
            return (
              <li key={c.table}>
                <button type="button" className="bar-row" onClick={() => onOpenTable(c.table)} title="Open rows">
                  <span className="bar-name">{c.table}</span>
                  <span className="bar-track" aria-hidden="true">
                    <span className="bar-bau" style={{ width: `${(c.bau / max) * 100}%` }} />
                    <span className="bar-mal" style={{ width: `${(c.malicious / max) * 100}%` }} />
                  </span>
                  <span className="bar-num">
                    {fmtNum(total)}
                    <span className="mal"> · {fmtNum(c.malicious)}</span>
                  </span>
                  <span
                    className={`valid-badge ${c.validated ? "ok" : v && v.error_count > 0 ? "bad" : "pending"}`}
                    title={v?.sample?.join("\n") ?? (c.validated ? "validated" : "not validated since last change")}
                  >
                    {c.validated ? "valid" : v && v.error_count > 0 ? `${v.error_count} err` : "unchecked"}
                  </span>
                </button>
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}

export function PlanView({ plan }: { plan: IPlan | null }) {
  if (!plan) {
    return (
      <section className="card">
        <header className="card-head">
          <h3>Attack plan</h3>
        </header>
        <p className="muted">Claude records the kill chain here before generating rows.</p>
      </section>
    );
  }
  return (
    <section className="card">
      <header className="card-head">
        <h3>{plan.name}</h3>
        <span className="techs">
          {plan.mitre_techniques.map((t) => (
            <span key={t} className="tech">
              {t}
            </span>
          ))}
        </span>
      </header>
      <p className="plan-summary">{plan.summary}</p>
      <ol className="steps">
        {plan.steps.map((s) => (
          <li key={s.step_id} className="step">
            <span className="step-offset">+{s.offset_minutes}m</span>
            <div className="step-body">
              <div className="step-desc">
                <span className="step-id">{s.step_id}</span> {s.description}
              </div>
              <div className="step-meta">
                {s.mitre_technique && <span className="tech">{s.mitre_technique}</span>}
                {s.tables.map((t) => (
                  <span key={t} className="tbl">
                    {t}
                  </span>
                ))}
                {s.tables.length === 0 && <span className="tbl none">no table</span>}
              </div>
              {s.expected_detections.length > 0 && (
                <div className="step-det">
                  {s.expected_detections.map((d) => (
                    <span key={d}>⚑ {d}</span>
                  ))}
                </div>
              )}
            </div>
          </li>
        ))}
      </ol>
    </section>
  );
}

export function GapsView({ gaps }: { gaps: IGap[] }) {
  return (
    <section className="card">
      <header className="card-head">
        <h3>Coverage gaps</h3>
        <span className="count-pill">{gaps.length}</span>
      </header>
      {gaps.length === 0 ? (
        <p className="muted">None reported yet. Steps no registered table can observe show up here.</p>
      ) : (
        <ul className="gaps">
          {gaps.map((g) => (
            <li key={`${g.scenario_step}-${g.missing_table}`} className="gap">
              <div className="gap-step">
                {g.mitre_technique && <span className="tech">{g.mitre_technique}</span>} {g.scenario_step}
              </div>
              <div className="gap-missing">
                missing <strong>{g.missing_table}</strong> from {g.missing_source}
              </div>
              <div className="gap-impact">{g.impact}</div>
              {g.suggested_tools.length > 0 && <div className="gap-tools">coverage: {g.suggested_tools.join(", ")}</div>}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

export function Overview({ counts, plan, gaps, finalized, onOpenTable }: IOverviewProps) {
  return (
    <div className="overview">
      {finalized && (
        <section className="card final">
          <header className="card-head">
            <h3>Run {finalized.run_id}</h3>
            <span className="count-pill ok">finalized</span>
          </header>
          <p>{finalized.summary}</p>
        </section>
      )}
      <CountBars counts={counts} onOpenTable={onOpenTable} />
      <PlanView plan={plan} />
      <GapsView gaps={gaps} />
    </div>
  );
}
