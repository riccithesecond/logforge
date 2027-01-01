import { useCallback, useEffect, useMemo, useReducer, useState } from "react";
import { api } from "./api/client";
import type { IAppConfig, IScenarioExample, ISchemaView, ISessionSummary, ISessionView, ISettings } from "./api/types";
import { Chat } from "./components/Chat";
import { Composer, type IComposerSend } from "./components/Composer";
import { Ledger } from "./components/Ledger";
import { SessionList } from "./components/SessionList";
import { fmtNum, fmtRelative } from "./lib/format";
import { initialLive, liveReducer, totals } from "./state/live";

const EXAMPLES = [
  "BEC against the CFO, then AWS privilege escalation, 3 days of BAU",
  "Stolen GitHub token used to tamper with a release workflow",
  "Okta MFA factor reset followed by Entra sign-ins from a VPS",
  "Ransomware via phishing on a Finance workstation, lateral to FS01",
];

interface IHeaderProps {
  config: IAppConfig | null;
  schema: ISchemaView | null;
  onRefreshSchema: () => void;
  refreshing: boolean;
}

function Header({ config, schema, onRefreshSchema, refreshing }: IHeaderProps) {
  const schemaLabel = schema?.loaded ? `${schema.tables.length} tables · ${schema.rules} rules · ${schema.source}` : "no schema";
  return (
    <header className="topbar">
      <div className="pills">
        <span className={`pill ${schema?.loaded ? (schema.source === "live" ? "ok" : "warn") : "bad"}`} title={schema?.fetched_at ? `fetched ${fmtRelative(schema.fetched_at)}` : undefined}>
          <span className="pill-k">schema</span> {schemaLabel}
          <button type="button" className="pill-btn" onClick={onRefreshSchema} disabled={refreshing || !config?.fp_configured} aria-label="Refresh schema">
            {refreshing ? "…" : "↻"}
          </button>
        </span>
        <span className={`pill ${config?.cmdb.loaded ? (config.cmdb.example ? "warn" : "ok") : "bad"}`}>
          <span className="pill-k">cmdb</span>{" "}
          {config?.cmdb.summary
            ? `${config.cmdb.summary.organization} · ${config.cmdb.summary.users} users${config.cmdb.example ? " · example" : ""}`
            : "not loaded"}
        </span>
        <span className={`pill ${config?.fp_configured ? "ok" : "warn"}`}>
          <span className="pill-k">fried-plantains</span> {config?.fp_configured ? config.fp_base_url : "no credentials"}
        </span>
        <span className="pill">
          <span className="pill-k">model</span> {config ? `${config.model} · ${config.effort}` : "…"}
        </span>
      </div>
    </header>
  );
}

export function App() {
  const [config, setConfig] = useState<IAppConfig | null>(null);
  const [schema, setSchema] = useState<ISchemaView | null>(null);
  const [scenarios, setScenarios] = useState<IScenarioExample[]>([]);
  const [sessions, setSessions] = useState<ISessionSummary[]>([]);
  const [activeId, setActiveId] = useState<string | null>(null);
  const [view, setView] = useState<ISessionView | null>(null);
  const [live, dispatch] = useReducer(liveReducer, initialLive);
  const [draft, setDraft] = useState("");
  const [banner, setBanner] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [rev, setRev] = useState(0);

  const loadSessions = useCallback(() => {
    api.listSessions().then(setSessions).catch(() => undefined);
  }, []);

  const loadView = useCallback((id: string) => {
    api
      .getSession(id)
      .then((v) => {
        setView(v);
        setRev((r) => r + 1);
      })
      .catch(() => setBanner("Could not load that session."));
  }, []);

  useEffect(() => {
    api.config().then(setConfig).catch(() => setBanner("logforge API is unreachable."));
    api.schema().then(setSchema).catch(() => undefined);
    api.scenarios().then(setScenarios).catch(() => undefined);
    api
      .listSessions()
      .then((s) => {
        setSessions(s);
        if (s[0]) setActiveId(s[0].id);
      })
      .catch(() => undefined);
  }, []);

  // One SSE subscription per active session.
  useEffect(() => {
    if (!activeId) return;
    dispatch({ kind: "reset" });
    loadView(activeId);
    return api.subscribe(
      activeId,
      (ev) => dispatch({ kind: "event", event: ev }),
      () => loadView(activeId),
    );
  }, [activeId, loadView]);

  // A finished turn: re-read the persisted snapshot and the list.
  useEffect(() => {
    if (live.completedTurns === 0 || !activeId) return;
    loadView(activeId);
    loadSessions();
    dispatch({ kind: "reset" });
  }, [live.completedTurns, activeId, loadView, loadSessions]);

  const newSession = async () => {
    try {
      const v = await api.createSession("", config?.defaults);
      setSessions((s) => [{ id: v.id, title: v.title, status: v.status, updated_at: v.updated_at, created_at: v.created_at, rows: 0, malicious: 0, tables: 0, gaps: 0, finalized: false }, ...s]);
      setActiveId(v.id);
      return v.id;
    } catch {
      setBanner("Could not create a session.");
      return null;
    }
  };

  const send = async (m: IComposerSend) => {
    let id = activeId;
    if (!id) id = await newSession();
    if (!id) return;
    dispatch({ kind: "optimistic_start" });
    // Show the user's message immediately; the snapshot replaces it on turn end.
    setView((v) =>
      v && v.id === id ? { ...v, transcript: [...v.transcript, { id: `pending-${Date.now()}`, kind: "user", text: m.text || `[scenario: ${m.scenario_file ?? ""}]`, at: new Date().toISOString() }] } : v,
    );
    try {
      await api.sendMessage(id, m);
      setDraft("");
      loadSessions();
    } catch (e) {
      dispatch({ kind: "reset" });
      setBanner(e instanceof Error ? e.message : "Message failed.");
      loadView(id);
    }
  };

  const patchSettings = async (patch: Partial<ISettings>) => {
    if (!view) return;
    setView({ ...view, settings: { ...view.settings, ...patch } });
    try {
      setView(await api.patchSession(view.id, { settings: patch }));
    } catch (e) {
      setBanner(e instanceof Error ? e.message : "Could not save settings.");
    }
  };

  const removeSession = async (id: string) => {
    try {
      await api.deleteSession(id);
      setSessions((s) => s.filter((x) => x.id !== id));
      if (id === activeId) {
        setActiveId(null);
        setView(null);
      }
    } catch (e) {
      setBanner(e instanceof Error ? e.message : "Delete failed.");
    }
  };

  const refreshSchema = async () => {
    setRefreshing(true);
    try {
      setSchema(await api.refreshSchema());
    } catch (e) {
      setBanner(e instanceof Error ? e.message : "Schema refresh failed.");
    } finally {
      setRefreshing(false);
    }
  };

  const counts = live.counts ?? view?.counts ?? [];
  const plan = live.plan !== undefined ? live.plan : view?.plan ?? null;
  const gaps = live.gaps ?? view?.gaps ?? [];
  const finalized = live.finalized ?? view?.finalized ?? null;
  const running = live.running || view?.status === "running";
  const t = totals(counts);
  const settings: ISettings = view?.settings ?? config?.defaults ?? { bau_days: 1, attack_window_minutes: 45, bau_ratio: 0.9, effort: "" };
  const refreshKey = useMemo(() => `${rev}:${t.bau}:${t.malicious}`, [rev, t.bau, t.malicious]);
  const ctx = live.usage ?? null;

  return (
    <div className="app">
      <SessionList sessions={sessions} activeId={activeId} onSelect={setActiveId} onNew={() => void newSession()} onDelete={(id) => void removeSession(id)} />
      <main className="main">
        <Header config={config} schema={schema} onRefreshSchema={() => void refreshSchema()} refreshing={refreshing} />
        {(banner || (config?.warnings.length ?? 0) > 0) && (
          <div className="banners">
            {banner && (
              <div className="banner bad">
                {banner}
                <button type="button" onClick={() => setBanner(null)} aria-label="Dismiss">
                  ×
                </button>
              </div>
            )}
            {config?.warnings.map((w) => (
              <div key={w} className="banner warn">
                {w}
              </div>
            ))}
          </div>
        )}
        <div className="workspace">
          <div className="conversation">
            <div className="conv-head">
              <h2 className="session-name">{view?.title ?? "New session"}</h2>
              <div className="ticker" aria-label="Row totals">
                <span className="tick bau">
                  <b>{fmtNum(t.bau)}</b> bau
                </span>
                <span className="tick mal">
                  <b>{fmtNum(t.malicious)}</b> malicious
                </span>
                <span className="tick">
                  <b>{t.tables}</b> tables
                </span>
                <span className="tick">
                  <b>{gaps.length}</b> gap{gaps.length === 1 ? "" : "s"}
                </span>
                {ctx && (
                  <span className={`tick ctx${ctx.warn ? " warn" : ""}`} title="Context window use">
                    <b>{Math.round((ctx.context_tokens / ctx.context_limit) * 100)}%</b> ctx
                  </span>
                )}
              </div>
            </div>
            <Chat transcript={view?.transcript ?? []} live={live} examples={EXAMPLES} onExample={setDraft} />
            <Composer
              settings={settings}
              scenarios={scenarios}
              running={running}
              disabled={false}
              draft={draft}
              onDraft={setDraft}
              onSend={(m) => void send(m)}
              onCancel={() => activeId && void api.cancel(activeId)}
              onSettings={(p) => void patchSettings(p)}
            />
          </div>
          {view ? (
            <Ledger
              sessionId={view.id}
              counts={counts}
              plan={plan}
              gaps={gaps}
              finalized={finalized}
              ships={view.ships}
              detections={view.detections}
              shipProgress={live.ship}
              fpConfigured={config?.fp_configured ?? false}
              fpBaseUrl={config?.fp_base_url ?? ""}
              running={running}
              refreshKey={refreshKey}
              onChanged={() => loadView(view.id)}
            />
          ) : (
            <aside className="ledger empty-ledger">
              <p>Generated rows, the attack plan, gaps and the manifest appear here.</p>
            </aside>
          )}
        </div>
      </main>
    </div>
  );
}
