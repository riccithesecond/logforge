import { useEffect, useRef, useState } from "react";
import type { IEntry } from "../api/types";
import type { ILiveItem, ILiveState } from "../state/live";
import { fmtBytes, toolLabel } from "../lib/format";

export interface IChatProps {
  transcript: IEntry[];
  live: ILiveState;
  examples: string[];
  onExample: (text: string) => void;
}

interface IThinkingProps {
  text: string;
  live?: boolean;
}

/** Reasoning summaries are collapsed by default: useful, but secondary. */
function Thinking({ text, live = false }: IThinkingProps) {
  const [open, setOpen] = useState(false);
  const first = text.split("\n").find((l) => l.trim() !== "") ?? "";
  return (
    <div className={`thinking${live ? " live" : ""}`}>
      <button type="button" className="thinking-toggle" onClick={() => setOpen((o) => !o)} aria-expanded={open}>
        <span className="glyph" aria-hidden="true">
          {open ? "▾" : "▸"}
        </span>
        <span className="thinking-label">{live ? "reasoning" : "reasoned"}</span>
        {!open && <span className="thinking-peek">{first}</span>}
      </button>
      {open && <div className="thinking-body">{text}</div>}
    </div>
  );
}

interface IToolLineProps {
  name: string;
  status: string;
  summary?: string;
  bytes?: number;
  input?: string;
}

function ToolLine({ name, status, summary, bytes, input }: IToolLineProps) {
  const [open, setOpen] = useState(false);
  return (
    <div className={`tool-line ${status}`}>
      <button type="button" className="tool-head" onClick={() => setOpen((o) => !o)} aria-expanded={open} disabled={!input}>
        <span className="tool-stamp">{toolLabel(name)}</span>
        <span className="tool-summary">
          {status === "streaming" && bytes !== undefined && <>composing · {fmtBytes(bytes)}</>}
          {status === "queued" && <>queued</>}
          {status === "running" && <>running…</>}
          {(status === "ok" || status === "error") && summary}
        </span>
        <span className="tool-state" aria-label={status} />
      </button>
      {open && input && <pre className="tool-input">{input}</pre>}
    </div>
  );
}

function LiveItem({ item }: { item: ILiveItem }) {
  if (item.kind === "thinking") return <Thinking text={item.text || "…"} live={item.status === "streaming"} />;
  if (item.kind === "text") return <div className="msg assistant">{item.text}</div>;
  return <ToolLine name={item.toolName ?? "tool"} status={item.status} bytes={item.bytes} {...(item.summary ? { summary: item.summary } : {})} />;
}

function Entry({ e }: { e: IEntry }) {
  switch (e.kind) {
    case "user":
      return (
        <div className="msg user">
          <span className="order-label">work order</span>
          {e.text}
        </div>
      );
    case "assistant":
      return <div className="msg assistant">{e.text}</div>;
    case "thinking":
      return <Thinking text={e.text ?? ""} />;
    case "tool":
      return e.tool ? <ToolLine name={e.tool.name} status={e.tool.is_error ? "error" : "ok"} summary={e.tool.summary} input={e.tool.input} /> : null;
    case "notice":
      return <div className="msg notice">{e.text}</div>;
    case "error":
      return <div className="msg error">{e.text}</div>;
    default:
      return null;
  }
}

export function Chat({ transcript, live, examples, onExample }: IChatProps) {
  const end = useRef<HTMLDivElement>(null);
  const liveLen = live.items.reduce((n, i) => n + i.text.length + i.bytes, 0);
  useEffect(() => {
    end.current?.scrollIntoView?.({ block: "end" });
  }, [transcript.length, live.items.length, liveLen]);

  const empty = transcript.length === 0 && !live.running;
  return (
    <section className="chat" aria-label="Session chat" aria-live="polite">
      {empty && (
        <div className="chat-empty">
          <h1>
            What should the <em>logs</em> remember?
          </h1>
          <p>
            Describe an attack and the noise around it. logforge plans the kill chain, grounds every identity in your CMDB, writes schema-exact
            rows for each fried-plantains table, and tells you what your telemetry can't see.
          </p>
          <div className="examples">
            {examples.map((x) => (
              <button key={x} type="button" className="example" onClick={() => onExample(x)}>
                {x}
              </button>
            ))}
          </div>
        </div>
      )}
      {transcript.map((e) => (
        <Entry key={e.id} e={e} />
      ))}
      {live.running && live.items.length === 0 && <div className="forging">heating the forge…</div>}
      {live.items.map((i) => (
        <LiveItem key={i.key} item={i} />
      ))}
      {live.warnings.map((w) => (
        <div key={w} className="msg notice">
          {w}
        </div>
      ))}
      {live.refusal && (
        <div className="msg error">
          Declined{live.refusal.category ? ` (${live.refusal.category})` : ""}: {live.refusal.explanation || "no explanation given"}
        </div>
      )}
      <div ref={end} />
    </section>
  );
}
