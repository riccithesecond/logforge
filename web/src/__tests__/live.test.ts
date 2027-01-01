import { describe, expect, it } from "vitest";
import type { TAgentEvent } from "../api/types";
import { initialLive, liveReducer, totals, type ILiveState } from "../state/live";

const run = (events: TAgentEvent[], from: ILiveState = initialLive): ILiveState =>
  events.reduce((s, event) => liveReducer(s, { kind: "event", event }), from);

describe("liveReducer", () => {
  it("streams thinking, text and a tool call through its lifecycle", () => {
    const s = run([
      { type: "turn_start", data: { at: "2026-12-31T10:00:00Z" } },
      { type: "message_start", data: { iteration: 1, model: "claude-opus-5-6" } },
      { type: "block_start", data: { index: 0, block: "thinking" } },
      { type: "thinking_delta", data: { index: 0, text: "Plan the " } },
      { type: "thinking_delta", data: { index: 0, text: "kill chain" } },
      { type: "block_stop", data: { index: 0 } },
      { type: "block_start", data: { index: 1, block: "tool_use", id: "tu_1", name: "add_log_rows" } },
      { type: "tool_input_delta", data: { index: 1, bytes: 100 } },
      { type: "tool_input_delta", data: { index: 1, bytes: 50 } },
    ]);
    expect(s.running).toBe(true);
    expect(s.items).toHaveLength(2);
    expect(s.items[0]).toMatchObject({ kind: "thinking", text: "Plan the kill chain", status: "done" });
    expect(s.items[1]).toMatchObject({ kind: "tool", toolName: "add_log_rows", bytes: 150, status: "streaming" });

    const after = run(
      [
        { type: "block_stop", data: { index: 1 } },
        { type: "tool_call", data: { id: "tu_1", name: "add_log_rows", input: "{}" } },
      ],
      s,
    );
    expect(after.items[1]?.status).toBe("running");
    const done = run([{ type: "tool_result", data: { id: "tu_1", name: "add_log_rows", is_error: true, summary: "unknown column" } }], after);
    expect(done.items[1]).toMatchObject({ status: "error", summary: "unknown column" });
  });

  it("keys items by iteration so block indexes can repeat", () => {
    const s = run([
      { type: "message_start", data: { iteration: 1, model: "m" } },
      { type: "block_start", data: { index: 0, block: "text" } },
      { type: "text_delta", data: { index: 0, text: "first" } },
      { type: "message_start", data: { iteration: 2, model: "m" } },
      { type: "block_start", data: { index: 0, block: "text" } },
      { type: "text_delta", data: { index: 0, text: "second" } },
    ]);
    expect(s.items.map((i) => i.text)).toEqual(["first", "second"]);
  });

  it("drops the iteration's partial output on a fallback block", () => {
    const s = run([
      { type: "message_start", data: { iteration: 3, model: "m" } },
      { type: "block_start", data: { index: 0, block: "thinking" } },
      { type: "block_start", data: { index: 1, block: "fallback" } },
    ]);
    expect(s.items).toHaveLength(0);
    expect(s.warnings[0]).toMatch(/fallback/);
  });

  it("tracks counts, plan, gaps, errors and turn completion", () => {
    const s = run([
      { type: "turn_start" },
      { type: "counts", data: [{ table: "SigninLogs", bau: 90, malicious: 10, validated: false }] },
      { type: "gaps", data: null },
      { type: "plan", data: null },
      { type: "warning", data: { message: "ctx high" } },
      { type: "warning", data: { message: "ctx high" } },
      { type: "error", data: { Kind: "rate_limited", Status: 429, Message: "slow down" } },
      { type: "turn_end", data: { status: "error" } },
    ]);
    expect(s.counts?.[0]?.bau).toBe(90);
    expect(s.gaps).toEqual([]);
    expect(s.plan).toBeNull();
    expect(s.warnings).toEqual(["ctx high"]);
    expect(s.error?.Kind).toBe("rate_limited");
    expect(s.running).toBe(false);
    expect(s.completedTurns).toBe(1);
  });

  it("reset keeps the completed-turn counter and ship progress", () => {
    const s = run([
      { type: "ship_progress", data: { table: "AWSCloudTrail", state: "uploading", rows: 5 } },
      { type: "turn_end", data: { status: "ok" } },
    ]);
    const r = liveReducer(s, { kind: "reset" });
    expect(r.completedTurns).toBe(1);
    expect(r.ship["AWSCloudTrail"]?.state).toBe("uploading");
    expect(r.items).toEqual([]);
  });

  it("hello only marks running when the server says so", () => {
    expect(run([{ type: "hello", data: { running: false } }]).running).toBe(false);
    expect(run([{ type: "hello", data: { running: true } }]).running).toBe(true);
  });
});

describe("totals", () => {
  it("sums across tables", () => {
    expect(
      totals([
        { table: "A", bau: 3, malicious: 1, validated: true },
        { table: "B", bau: 7, malicious: 2, validated: false },
      ]),
    ).toEqual({ bau: 10, malicious: 3, tables: 2 });
  });
});
