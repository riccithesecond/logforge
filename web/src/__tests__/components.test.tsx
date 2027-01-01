import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { IEntry, IRowsPage, ISettings } from "../api/types";
import { Chat } from "../components/Chat";
import { Composer } from "../components/Composer";
import { RowsGrid } from "../components/RowsGrid";
import { ShipPanel } from "../components/ShipPanel";
import { cellText, fmtTime } from "../lib/format";
import { initialLive } from "../state/live";

const settings: ISettings = { bau_days: 1, attack_window_minutes: 45, bau_ratio: 0.9, effort: "" };

function mockFetch(handler: (url: string, init?: RequestInit) => { status: number; body: unknown }) {
  const fn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const { status, body } = handler(String(input), init);
    return new Response(body === undefined ? null : JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
  });
  vi.stubGlobal("fetch", fn);
  return fn;
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("Composer", () => {
  it("sends on Enter with the chosen scenario and clears attachments", async () => {
    const onSend = vi.fn();
    const user = userEvent.setup();
    const { rerender } = render(
      <Composer
        settings={settings}
        scenarios={[{ file: "bec.yaml", name: "BEC", description: "", steps: 4 }]}
        running={false}
        disabled={false}
        draft=""
        onDraft={() => undefined}
        onSend={onSend}
        onCancel={() => undefined}
        onSettings={() => undefined}
      />,
    );
    expect(screen.getByRole("button", { name: "Forge" })).toBeDisabled();
    await user.selectOptions(screen.getByLabelText("Load YAML scenario"), "bec.yaml");
    rerender(
      <Composer
        settings={settings}
        scenarios={[{ file: "bec.yaml", name: "BEC", description: "", steps: 4 }]}
        running={false}
        disabled={false}
        draft="make it noisy"
        onDraft={() => undefined}
        onSend={onSend}
        onCancel={() => undefined}
        onSettings={() => undefined}
      />,
    );
    await user.type(screen.getByLabelText("Describe the scenario"), "{Enter}");
    expect(onSend).toHaveBeenCalledWith({ text: "make it noisy", scenario_file: "bec.yaml" });
  });

  it("flags whether attacks fall inside the ago(1h) rule window", () => {
    const props = {
      scenarios: [],
      running: false,
      disabled: false,
      draft: "",
      onDraft: () => undefined,
      onSend: () => undefined,
      onCancel: () => undefined,
      onSettings: () => undefined,
    };
    const { rerender } = render(<Composer {...props} settings={settings} />);
    expect(screen.getByText("rules will fire on ship")).toBeInTheDocument();
    rerender(<Composer {...props} settings={{ ...settings, attack_window_minutes: 120 }} />);
    expect(screen.getByText("outside ago(1h) rule window")).toBeInTheDocument();
  });

  it("shows Stop while running", async () => {
    const onCancel = vi.fn();
    render(
      <Composer
        settings={settings}
        scenarios={[]}
        running={true}
        disabled={false}
        draft=""
        onDraft={() => undefined}
        onSend={() => undefined}
        onCancel={onCancel}
        onSettings={() => undefined}
      />,
    );
    await userEvent.click(screen.getByRole("button", { name: "Stop" }));
    expect(onCancel).toHaveBeenCalled();
  });
});

describe("Chat", () => {
  it("renders log-like content as text, never as markup", () => {
    const transcript: IEntry[] = [
      { id: "1", kind: "user", text: "<img src=x onerror=alert(1)>", at: "2026-12-31T10:00:00Z" },
      { id: "2", kind: "assistant", text: "<script>alert(1)</script> done", at: "2026-12-31T10:00:01Z" },
    ];
    const { container } = render(<Chat transcript={transcript} live={initialLive} examples={[]} onExample={() => undefined} />);
    expect(container.querySelector("img")).toBeNull();
    expect(container.querySelector("script")).toBeNull();
    expect(screen.getByText("<script>alert(1)</script> done")).toBeInTheDocument();
  });

  it("shows live tool progress", () => {
    const live = {
      ...initialLive,
      running: true,
      items: [{ key: "1:0", kind: "tool" as const, text: "", toolName: "validate_rows", bytes: 2048, status: "streaming" as const }],
    };
    render(<Chat transcript={[]} live={live} examples={[]} onExample={() => undefined} />);
    expect(screen.getByText("validate rows")).toBeInTheDocument();
    expect(screen.getByText(/composing · 2.0 KB/)).toBeInTheDocument();
  });
});

describe("RowsGrid", () => {
  it("fetches a page and renders hostile cell values literally", async () => {
    const page: IRowsPage = {
      table: "DeviceProcessEvents",
      time_column: "Timestamp",
      columns: ["Timestamp", "ProcessCommandLine", "AdditionalFields"],
      total: 1,
      offset: 0,
      rows: [
        {
          index: 0,
          kind: "malicious",
          step: "S1",
          data: { Timestamp: "2026-12-31T10:00:00Z", ProcessCommandLine: "<b>cmd</b> /c whoami", AdditionalFields: { a: 1 } },
        },
      ],
    };
    const fetchFn = mockFetch(() => ({ status: 200, body: page }));
    const { container } = render(<RowsGrid sessionId="abc" tables={["DeviceProcessEvents"]} table="DeviceProcessEvents" onTable={() => undefined} refreshKey="1" />);
    await screen.findByText("<b>cmd</b> /c whoami");
    expect(container.querySelector("td b")).toBeNull();
    expect(screen.getByText('{"a":1}')).toBeInTheDocument();
    expect(String(fetchFn.mock.calls[0]?.[0])).toContain("/api/sessions/abc/rows?table=DeviceProcessEvents");
  });
});

describe("ShipPanel", () => {
  const counts = [{ table: "AWSCloudTrail", bau: 9, malicious: 1, validated: true }];

  it("lists injection findings when the scan blocks a ship", async () => {
    mockFetch(() => ({
      status: 422,
      body: {
        error: "rows contain injection-like patterns",
        results: [{ table: "AWSCloudTrail", rows: 10, written: 0, ok: false, findings: [{ row: 3, column: "RequestParameters", pattern: "${", excerpt: "${jndi:ldap://x}" }] }],
      },
    }));
    const onChanged = vi.fn();
    render(<ShipPanel sessionId="abc" counts={counts} history={[]} detections={[]} progress={{}} fpConfigured={true} fpBaseUrl="http://127.0.0.1:8000" running={false} onChanged={onChanged} />);
    await userEvent.click(screen.getByRole("button", { name: "Ship all tables" }));
    await screen.findByText("${jndi:ldap://x}");
    expect(screen.getByText(/injection-like/)).toBeInTheDocument();
    expect(onChanged).toHaveBeenCalled();
  });

  it("sends the override flag and reports success", async () => {
    const fetchFn = mockFetch(() => ({ status: 200, body: { results: [{ table: "AWSCloudTrail", rows: 10, written: 10, ok: true }] } }));
    render(<ShipPanel sessionId="abc" counts={counts} history={[]} detections={[]} progress={{}} fpConfigured={true} fpBaseUrl="x" running={false} onChanged={() => undefined} />);
    await userEvent.click(screen.getByRole("checkbox"));
    await userEvent.click(screen.getByRole("button", { name: "ship" }));
    await waitFor(() => expect(screen.getByText(/Shipped AWSCloudTrail \(10\)/)).toBeInTheDocument());
    const init = fetchFn.mock.calls[0]?.[1];
    expect(JSON.parse(String(init?.body))).toEqual({ tables: ["AWSCloudTrail"], skip_injection_scan: true });
    expect(init?.credentials).toBe("omit");
  });

  it("disables shipping when fried-plantains is not configured", () => {
    render(<ShipPanel sessionId="abc" counts={counts} history={[]} detections={[]} progress={{}} fpConfigured={false} fpBaseUrl="" running={false} onChanged={() => undefined} />);
    expect(screen.getByRole("button", { name: "Ship all tables" })).toBeDisabled();
  });
});

describe("DetectionResults", () => {
  const shipped = [{ table: "AWSCloudTrail", rows: 10, written: 10, ok: true, at: "2026-12-31T10:00:00Z" }];

  it("shows each verdict with its reason and re-tests on request", async () => {
    const fetchFn = mockFetch(() => ({ status: 200, body: {} }));
    const onChanged = vi.fn();
    render(
      <ShipPanel
        sessionId="abc"
        counts={[]}
        history={shipped}
        detections={[
          { rule_id: "SYN-0001", name: "Encoded <b>PowerShell</b>", steps: ["1"], status: "fired", matches: 2, baseline: 0 },
          { rule_id: "SYN-0002", name: "IAM user", steps: ["2"], status: "missed", matches: 0, baseline: 0, detail: "the rows were stored but the rule did not match them" },
          { name: "odd consent grant", steps: ["3"], status: "no_rule", matches: 0 },
        ]}
        progress={{}}
        fpConfigured={true}
        fpBaseUrl="x"
        running={false}
        onChanged={onChanged}
      />,
    );
    expect(screen.getByText("1 of 2 fired")).toBeInTheDocument();
    expect(screen.getByText("Encoded <b>PowerShell</b>")).toBeInTheDocument();
    expect(screen.getByText(/did not match them/)).toBeInTheDocument();
    expect(screen.getByText("no rule")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Re-test rules" }));
    await waitFor(() => expect(onChanged).toHaveBeenCalled());
    expect(String(fetchFn.mock.calls[0]?.[0])).toBe("/api/sessions/abc/verify");
  });
});

describe("format", () => {
  it("formats UTC times compactly and cells safely", () => {
    expect(fmtTime("2026-12-31T14:05:09.123Z")).toBe("12-31 14:05:09Z");
    expect(cellText(null)).toBe("");
    expect(cellText([1, "a"])).toBe('[1,"a"]');
  });
});
