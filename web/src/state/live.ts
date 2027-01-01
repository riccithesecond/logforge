// Live-turn state: folds the SSE event stream into what the chat shows while
// Claude is working (streaming reasoning, text, tool calls with progress) and
// patches the session snapshot (counts, plan, gaps) as tools change it. When a
// turn ends the app re-fetches the persisted session and clears this state.

import type { IFinalization, IGap, IPlan, ITableCount, ITurnError, IUsageEvent, TAgentEvent } from "../api/types";

export type TLiveItemKind = "thinking" | "text" | "tool";
export type TToolStatus = "streaming" | "queued" | "running" | "ok" | "error";

export interface ILiveItem {
  key: string;
  kind: TLiveItemKind;
  text: string;
  toolId?: string;
  toolName?: string;
  bytes: number;
  status: TToolStatus | "streaming" | "done";
  summary?: string;
}

export interface IShipProgress {
  state: "uploading" | "done" | "failed";
  rows?: number;
  written?: number;
  error?: string;
}

export interface ILiveState {
  running: boolean;
  iteration: number;
  items: ILiveItem[];
  warnings: string[];
  error: ITurnError | null;
  refusal: { category: string; explanation: string } | null;
  usage: IUsageEvent | null;
  counts: ITableCount[] | null;
  plan: IPlan | null | undefined; // undefined = no live update
  gaps: IGap[] | null;
  finalized: IFinalization | null;
  ship: Record<string, IShipProgress>;
  /** Incremented on turn_end so the app knows to re-fetch the snapshot. */
  completedTurns: number;
}

export const initialLive: ILiveState = {
  running: false,
  iteration: 0,
  items: [],
  warnings: [],
  error: null,
  refusal: null,
  usage: null,
  counts: null,
  plan: undefined,
  gaps: null,
  finalized: null,
  ship: {},
  completedTurns: 0,
};

export type TLiveAction = { kind: "event"; event: TAgentEvent } | { kind: "reset" } | { kind: "optimistic_start" };

const itemKey = (iteration: number, index: number): string => `${iteration}:${index}`;

function patchItem(items: ILiveItem[], key: string, f: (i: ILiveItem) => ILiveItem): ILiveItem[] {
  const idx = items.findIndex((i) => i.key === key);
  if (idx < 0) return items;
  const next = items.slice();
  const cur = next[idx];
  if (cur) next[idx] = f(cur);
  return next;
}

export function liveReducer(state: ILiveState, action: TLiveAction): ILiveState {
  if (action.kind === "reset") {
    return { ...initialLive, completedTurns: state.completedTurns, ship: state.ship };
  }
  if (action.kind === "optimistic_start") {
    return { ...initialLive, completedTurns: state.completedTurns, ship: state.ship, running: true };
  }
  const ev = action.event;
  switch (ev.type) {
    case "hello":
      return ev.data.running ? { ...state, running: true } : state;
    case "turn_start":
      return { ...initialLive, completedTurns: state.completedTurns, ship: state.ship, running: true };
    case "message_start":
      return { ...state, running: true, iteration: ev.data.iteration };
    case "block_start": {
      const b = ev.data.block;
      if (b === "fallback") {
        // The server switched models mid-response: everything streamed so far
        // in this iteration is superseded, exactly as the loop discards it.
        const prefix = `${state.iteration}:`;
        const msg = "Primary model unavailable; the response continued on the fallback model.";
        return {
          ...state,
          items: state.items.filter((i) => !i.key.startsWith(prefix)),
          warnings: state.warnings.includes(msg) ? state.warnings : [...state.warnings, msg],
        };
      }
      if (b !== "thinking" && b !== "text" && b !== "tool_use") return state;
      const item: ILiveItem = {
        key: itemKey(state.iteration, ev.data.index),
        kind: b === "tool_use" ? "tool" : b,
        text: "",
        bytes: 0,
        status: "streaming",
        ...(ev.data.id ? { toolId: ev.data.id } : {}),
        ...(ev.data.name ? { toolName: ev.data.name } : {}),
      };
      return { ...state, items: [...state.items, item] };
    }
    case "thinking_delta":
    case "text_delta": {
      const key = itemKey(state.iteration, ev.data.index);
      return { ...state, items: patchItem(state.items, key, (i) => ({ ...i, text: i.text + ev.data.text })) };
    }
    case "tool_input_delta": {
      const key = itemKey(state.iteration, ev.data.index);
      return { ...state, items: patchItem(state.items, key, (i) => ({ ...i, bytes: i.bytes + ev.data.bytes })) };
    }
    case "block_stop": {
      const key = itemKey(state.iteration, ev.data.index);
      return { ...state, items: patchItem(state.items, key, (i) => ({ ...i, status: i.kind === "tool" ? "queued" : "done" })) };
    }
    case "tool_call": {
      const items = state.items.map((i) => (i.toolId === ev.data.id ? { ...i, status: "running" as const } : i));
      return { ...state, items };
    }
    case "tool_result": {
      const items = state.items.map((i) =>
        i.toolId === ev.data.id ? { ...i, status: ev.data.is_error ? ("error" as const) : ("ok" as const), summary: ev.data.summary } : i,
      );
      return { ...state, items };
    }
    case "counts":
      return { ...state, counts: ev.data ?? [] };
    case "plan":
      return { ...state, plan: ev.data };
    case "gaps":
      return { ...state, gaps: ev.data ?? [] };
    case "finalized":
      return { ...state, finalized: ev.data };
    case "usage":
      return { ...state, usage: ev.data };
    case "warning":
      return state.warnings.includes(ev.data.message) ? state : { ...state, warnings: [...state.warnings, ev.data.message] };
    case "refusal":
      return { ...state, refusal: ev.data };
    case "error":
      return { ...state, error: ev.data };
    case "ship_progress": {
      const { table, ...rest } = ev.data;
      return { ...state, ship: { ...state.ship, [table]: rest } };
    }
    case "turn_end":
      return { ...state, running: false, completedTurns: state.completedTurns + 1 };
    default:
      return state;
  }
}

/** Running BAU/malicious totals for the header ticker. */
export function totals(counts: ITableCount[]): { bau: number; malicious: number; tables: number } {
  return counts.reduce((acc, c) => ({ bau: acc.bau + c.bau, malicious: acc.malicious + c.malicious, tables: acc.tables + 1 }), {
    bau: 0,
    malicious: 0,
    tables: 0,
  });
}
