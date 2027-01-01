import { useState, type FormEvent, type KeyboardEvent } from "react";
import type { IScenarioExample, ISettings, TEffort } from "../api/types";

export interface IComposerSend {
  text: string;
  scenario_file?: string;
  threat_intel?: string;
}

export interface IComposerProps {
  settings: ISettings;
  scenarios: IScenarioExample[];
  running: boolean;
  disabled: boolean;
  draft: string;
  onDraft: (s: string) => void;
  onSend: (m: IComposerSend) => void;
  onCancel: () => void;
  onSettings: (patch: Partial<ISettings>) => void;
}

const efforts: TEffort[] = ["", "low", "medium", "high", "xhigh", "max"];

/** Detection rules in fried-plantains look back ago(1h); this keeps margin. */
export const FIRE_WINDOW_MAX = 55;

export function Composer({ settings, scenarios, running, disabled, draft, onDraft, onSend, onCancel, onSettings }: IComposerProps) {
  const [scenario, setScenario] = useState<string>("");
  const [intelOpen, setIntelOpen] = useState(false);
  const [intel, setIntel] = useState("");

  const canSend = !running && !disabled && (draft.trim() !== "" || scenario !== "");

  const submit = (e?: FormEvent) => {
    e?.preventDefault();
    if (!canSend) return;
    const m: IComposerSend = { text: draft.trim() };
    if (scenario) m.scenario_file = scenario;
    if (intel.trim()) m.threat_intel = intel;
    onSend(m);
    setScenario("");
    setIntel("");
    setIntelOpen(false);
  };

  const onKey = (e: KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) {
      e.preventDefault();
      submit();
    }
  };

  const windowOn = settings.attack_window_minutes > 0;
  const fires = windowOn && settings.attack_window_minutes <= FIRE_WINDOW_MAX;

  return (
    <form className="composer" onSubmit={submit}>
      <div className="dials" role="group" aria-label="Generation settings">
        <label className="dial">
          <span>BAU</span>
          <select value={settings.bau_days} onChange={(e) => onSettings({ bau_days: Number(e.target.value) })} disabled={running}>
            {[1, 2, 3, 5, 7, 14, 30].map((d) => (
              <option key={d} value={d}>
                {d} day{d > 1 ? "s" : ""}
              </option>
            ))}
          </select>
        </label>
        <label className="dial">
          <span>attack in last</span>
          <select
            value={settings.attack_window_minutes}
            onChange={(e) => onSettings({ attack_window_minutes: Number(e.target.value) })}
            disabled={running}
          >
            <option value={0}>anywhere</option>
            {[15, 30, 45, 55, 120, 240, 720].map((m) => (
              <option key={m} value={m}>
                {m < 60 ? `${m} min` : `${m / 60} h`}
              </option>
            ))}
          </select>
        </label>
        <label className="dial">
          <span>benign</span>
          <select value={settings.bau_ratio} onChange={(e) => onSettings({ bau_ratio: Number(e.target.value) })} disabled={running}>
            {[0.5, 0.75, 0.85, 0.9, 0.95, 0.98].map((r) => (
              <option key={r} value={r}>
                {Math.round(r * 100)}%
              </option>
            ))}
          </select>
        </label>
        <label className="dial">
          <span>effort</span>
          <select value={settings.effort} onChange={(e) => onSettings({ effort: e.target.value as TEffort })} disabled={running}>
            {efforts.map((x) => (
              <option key={x} value={x}>
                {x === "" ? "default" : x}
              </option>
            ))}
          </select>
        </label>
        <span className={`fire-hint${fires ? " on" : ""}`} title="fried-plantains detections query ago(1h)">
          {fires ? "rules will fire on ship" : windowOn ? "outside ago(1h) rule window" : "attack placed anywhere"}
        </span>
      </div>

      {(scenario || intelOpen) && (
        <div className="attachments">
          {scenario && (
            <span className="chip">
              scenario: {scenario}
              <button type="button" aria-label="Remove scenario" onClick={() => setScenario("")}>
                ×
              </button>
            </span>
          )}
          {intelOpen && (
            <textarea
              className="intel"
              placeholder="Paste a threat-intel excerpt. It is scanned for prompt-injection phrases and passed to Claude as data."
              value={intel}
              onChange={(e) => setIntel(e.target.value)}
              rows={4}
            />
          )}
        </div>
      )}

      <div className="compose-row">
        <textarea
          className="prompt"
          aria-label="Describe the scenario"
          placeholder={
            running
              ? "Forging… draft your follow-up; it sends when this turn ends."
              : "BEC against the CFO, then AWS privilege escalation, 3 days of BAU…"
          }
          value={draft}
          onChange={(e) => onDraft(e.target.value)}
          onKeyDown={onKey}
          rows={2}
          disabled={disabled}
        />
        <div className="compose-actions">
          <select className="scenario-pick" aria-label="Load YAML scenario" value={scenario} onChange={(e) => setScenario(e.target.value)} disabled={running}>
            <option value="">Load scenario…</option>
            {scenarios.map((s) => (
              <option key={s.file} value={s.file}>
                {s.name}
              </option>
            ))}
          </select>
          <button type="button" className="btn btn-ghost" onClick={() => setIntelOpen((o) => !o)} disabled={running} aria-pressed={intelOpen}>
            intel
          </button>
          {running ? (
            <button type="button" className="btn btn-ember" onClick={onCancel}>
              Stop
            </button>
          ) : (
            <button type="submit" className="btn btn-gold" disabled={!canSend}>
              Forge
            </button>
          )}
        </div>
      </div>
    </form>
  );
}
