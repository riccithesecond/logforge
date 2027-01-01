import type { IDetectionResult, TDetectionStatus } from "../api/types";
import { fmtNum, fmtRelative } from "../lib/format";

export interface IDetectionResultsProps {
  results: IDetectionResult[];
  busy: boolean;
  canTest: boolean;
  onTest: () => void;
}

const labels: Record<TDetectionStatus, string> = {
  fired: "fired",
  missed: "missed",
  inconclusive: "inconclusive",
  untested: "not tested",
  error: "error",
  no_rule: "no rule",
};

function meta(r: IDetectionResult): string {
  const parts = [`step ${r.steps.join(", ")}`];
  if (r.status === "fired") {
    parts.push(`${fmtNum(r.matches)} match${r.matches === 1 ? "" : "es"}, ${fmtNum(r.baseline ?? 0)} before shipping`);
  }
  if (r.detail) parts.push(r.detail);
  if (r.disabled) parts.push("rule is disabled, so it will not raise alerts");
  if (r.tested_at) parts.push(`tested ${fmtRelative(r.tested_at)}`);
  return parts.join(" · ");
}

export function DetectionResults({ results, busy, canTest, onTest }: IDetectionResultsProps) {
  const rules = results.filter((r) => r.status !== "no_rule");
  const fired = rules.filter((r) => r.status === "fired").length;
  return (
    <section className="card">
      <header className="card-head">
        <h3>Expected detections</h3>
        {rules.length > 0 && <span className={`count-pill ${fired === rules.length ? "ok" : "warn"}`}>{`${fired} of ${rules.length} fired`}</span>}
      </header>
      {results.length === 0 ? (
        <p className="muted">After you ship, the rules named in the plan are run in fried-plantains and the results appear here.</p>
      ) : (
        <ul className="det-list">
          {results.map((r) => (
            <li key={r.rule_id ?? `text:${r.name}`} className="det-row">
              <span className={`det-status ${r.status}`}>{labels[r.status]}</span>
              <div>
                <div className="det-name">
                  {r.rule_id && <span className="det-id">{r.rule_id}</span>} <span>{r.name}</span>
                </div>
                <div className="det-meta">{meta(r)}</div>
              </div>
            </li>
          ))}
        </ul>
      )}
      <button type="button" className="btn btn-ghost sm" disabled={busy || !canTest} onClick={onTest}>
        {busy ? "Working…" : "Re-test rules"}
      </button>
    </section>
  );
}
