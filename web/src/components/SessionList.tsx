import type { ISessionSummary } from "../api/types";
import { fmtNum, fmtRelative } from "../lib/format";

export interface ISessionListProps {
  sessions: ISessionSummary[];
  activeId: string | null;
  onSelect: (id: string) => void;
  onNew: () => void;
  onDelete: (id: string) => void;
}

export function SessionList({ sessions, activeId, onSelect, onNew, onDelete }: ISessionListProps) {
  return (
    <nav className="rail" aria-label="Sessions">
      <div className="brand">
        <span className="brand-mark" aria-hidden="true">
          <svg viewBox="0 0 32 32" width="26" height="26">
            <path d="M5 20h22l-3.5 4.5h-15z" fill="currentColor" />
            <path d="M10 20l2.4-7h7.2l2.4 7" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinejoin="round" />
            <circle className="spark s1" cx="23" cy="8" r="1.7" />
            <circle className="spark s2" cx="26.5" cy="11.5" r="1.1" />
            <circle className="spark s3" cx="20" cy="5" r="0.9" />
          </svg>
        </span>
        <span className="brand-word">
          log<em>forge</em>
        </span>
      </div>
      <button type="button" className="btn btn-gold new-session" onClick={onNew}>
        <span aria-hidden="true">＋</span> New session
      </button>
      <div className="rail-label">Sessions</div>
      <ul className="session-list">
        {sessions.length === 0 && <li className="session-empty">No sessions yet. Start one and describe a scenario.</li>}
        {sessions.map((s) => (
          <li key={s.id}>
            <div
              role="button"
              tabIndex={0}
              className={`session-item${s.id === activeId ? " active" : ""}`}
              onClick={() => onSelect(s.id)}
              onKeyDown={(e) => {
                if (e.key === "Enter" || e.key === " ") onSelect(s.id);
              }}
              aria-current={s.id === activeId ? "true" : undefined}
            >
              <span className={`status-dot ${s.status}`} title={s.status} />
              <span className="session-title">{s.title}</span>
              <span className="session-meta">
                {s.rows > 0 ? (
                  <>
                    {fmtNum(s.rows)} rows · <span className="mal">{fmtNum(s.malicious)}</span>
                  </>
                ) : (
                  "empty"
                )}
                {s.gaps > 0 && <> · {s.gaps} gap{s.gaps > 1 ? "s" : ""}</>}
                <span className="session-when">{fmtRelative(s.updated_at)}</span>
              </span>
              <button
                type="button"
                className="session-delete"
                aria-label={`Delete session ${s.title}`}
                onClick={(e) => {
                  e.stopPropagation();
                  onDelete(s.id);
                }}
              >
                ×
              </button>
            </div>
          </li>
        ))}
      </ul>
    </nav>
  );
}
