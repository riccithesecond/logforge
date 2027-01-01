package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"

	"github.com/riccithesecond/logforge/internal/cmdb"
	"github.com/riccithesecond/logforge/internal/schema"
	"github.com/riccithesecond/logforge/internal/session"
)

// These tests drive the real SDK against an httptest server that replays
// recorded-shape SSE streams. Nothing reaches the Claude API, but the SDK's
// own stream parsing and Accumulate run exactly as in production.

var fixedNow = time.Date(2026, 12, 31, 15, 0, 0, 0, time.UTC)

// blk describes one content block in a scripted response.
type blk struct {
	typ  string // thinking | text | tool_use | fallback
	text string // thinking/text content, or tool input JSON
	id   string
	name string
	sig  string
}

type scripted struct {
	blocks  []blk
	stop    string
	status  int // non-zero: return this HTTP error instead of a stream
	errBody string
}

func sseFor(t *testing.T, s scripted) string {
	t.Helper()
	var b strings.Builder
	ev := func(name string, v any) {
		j, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "event: %s\ndata: %s\n\n", name, j)
	}
	ev("message_start", map[string]any{"type": "message_start", "message": map[string]any{
		"id": "msg_test", "type": "message", "role": "assistant", "model": "claude-opus-5-6",
		"content": []any{}, "stop_reason": nil, "stop_sequence": nil,
		"usage": map[string]any{"input_tokens": 1200, "output_tokens": 1, "cache_read_input_tokens": 800, "cache_creation_input_tokens": 0},
	}})
	for i, bl := range s.blocks {
		switch bl.typ {
		case "thinking":
			ev("content_block_start", map[string]any{"type": "content_block_start", "index": i, "content_block": map[string]any{"type": "thinking", "thinking": "", "signature": ""}})
			ev("content_block_delta", map[string]any{"type": "content_block_delta", "index": i, "delta": map[string]any{"type": "thinking_delta", "thinking": bl.text}})
			ev("content_block_delta", map[string]any{"type": "content_block_delta", "index": i, "delta": map[string]any{"type": "signature_delta", "signature": bl.sig}})
		case "text":
			ev("content_block_start", map[string]any{"type": "content_block_start", "index": i, "content_block": map[string]any{"type": "text", "text": ""}})
			ev("content_block_delta", map[string]any{"type": "content_block_delta", "index": i, "delta": map[string]any{"type": "text_delta", "text": bl.text}})
		case "tool_use":
			ev("content_block_start", map[string]any{"type": "content_block_start", "index": i, "content_block": map[string]any{"type": "tool_use", "id": bl.id, "name": bl.name, "input": map[string]any{}}})
			// Split the JSON to exercise partial accumulation.
			half := len(bl.text) / 2
			for _, part := range []string{bl.text[:half], bl.text[half:]} {
				ev("content_block_delta", map[string]any{"type": "content_block_delta", "index": i, "delta": map[string]any{"type": "input_json_delta", "partial_json": part}})
			}
		case "fallback":
			ev("content_block_start", map[string]any{"type": "content_block_start", "index": i, "content_block": map[string]any{
				"type": "fallback", "from": map[string]any{"model": "claude-opus-5-6"}, "to": map[string]any{"model": "claude-opus-4-8"},
				"trigger": map[string]any{"type": "refusal", "category": "cyber"},
			}})
		}
		ev("content_block_stop", map[string]any{"type": "content_block_stop", "index": i})
	}
	delta := map[string]any{"stop_reason": s.stop, "stop_sequence": nil}
	if s.stop == "refusal" {
		delta["stop_details"] = map[string]any{"type": "refusal", "category": "cyber", "explanation": "test refusal"}
	}
	ev("message_delta", map[string]any{"type": "message_delta", "delta": delta, "usage": map[string]any{"output_tokens": 321}})
	ev("message_stop", map[string]any{"type": "message_stop"})
	return b.String()
}

type fakeAPI struct {
	t       *testing.T
	mu      sync.Mutex
	script  []scripted
	bodies  []map[string]any
	headers []http.Header
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var m map[string]any
	_ = json.Unmarshal(body, &m)
	f.mu.Lock()
	f.bodies = append(f.bodies, m)
	f.headers = append(f.headers, r.Header.Clone())
	n := len(f.bodies) - 1
	var s scripted
	if n < len(f.script) {
		s = f.script[n]
	} else {
		s = f.script[len(f.script)-1]
	}
	f.mu.Unlock()
	if s.status != 0 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(s.status)
		_, _ = io.WriteString(w, s.errBody)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	_, _ = io.WriteString(w, sseFor(f.t, s))
}

type harness struct {
	runner *Runner
	api    *fakeAPI
	sess   *session.Session
	events []Event
	outDir string
}

func loadCatalog(t *testing.T) *schema.Catalog {
	t.Helper()
	b, err := os.ReadFile("../schema/testdata/tables.json")
	if err != nil {
		t.Fatal(err)
	}
	tables, err := schema.ParseTables(b)
	if err != nil {
		t.Fatal(err)
	}
	return &schema.Catalog{Tables: tables, FetchedAt: fixedNow.Add(-time.Hour), Source: "live"}
}

func loadCMDB(t *testing.T) (*cmdb.Resolver, *cmdb.Summary) {
	t.Helper()
	c, err := cmdb.Load("../../cmdb/environment.example.json")
	if err != nil {
		t.Fatal(err)
	}
	sum := c.Summary()
	return cmdb.NewResolver(c), &sum
}

func newHarness(t *testing.T, script []scripted, maxIter int) *harness {
	t.Helper()
	api := &fakeAPI{t: t, script: script}
	srv := httptest.NewServer(api)
	t.Cleanup(srv.Close)
	client := anthropic.NewClient(option.WithBaseURL(srv.URL), option.WithAPIKey("test-key-not-real"), option.WithMaxRetries(0))
	cat := loadCatalog(t)
	res, sum := loadCMDB(t)
	h := &harness{api: api, outDir: t.TempDir()}
	h.sess = session.New("test", session.Settings{BAUDays: 1, AttackWindowMinutes: 60, BAURatio: 0.9}, fixedNow)
	h.runner = NewRunner(Config{Model: "claude-opus-5-6", Effort: "high", MaxIterations: maxIter, MaxContextTokens: 1_000_000, OutputDir: h.outDir}, Deps{
		Client:  client,
		Catalog: func() *schema.Catalog { return cat },
		CMDB:    func() (*cmdb.Resolver, *cmdb.Summary) { return res, sum },
		Save:    func(*session.Session) error { return nil },
		Now:     func() time.Time { return fixedNow },
	})
	return h
}

func (h *harness) run(t *testing.T, text string) error {
	t.Helper()
	var mu sync.Mutex
	return h.runner.RunTurn(context.Background(), h.sess, TurnInput{Text: text}, func(e Event) {
		mu.Lock()
		h.events = append(h.events, e)
		mu.Unlock()
	})
}

func rowJSON(t *testing.T, m map[string]any) string {
	t.Helper()
	b, _ := json.Marshal(m)
	return string(b)
}

func toolInput(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func goodProcRow(t *testing.T, ts string) string {
	return rowJSON(t, map[string]any{
		"Timestamp": ts, "DeviceId": "a3f9c2e1b7d84f6a9c0e1b2d3f4a5c6e7d8f9a01", "DeviceName": "fin-ws-042.corp.plantainholdings.com",
		"ActionType": "ProcessCreated", "FileName": "powershell.exe", "ProcessId": 4242, "AccountName": "jsmith",
		"ProcessCommandLine": "powershell.exe -enc SQBFAFgA",
	})
}

func plan(t *testing.T) string {
	return toolInput(t, map[string]any{
		"name": "Encoded PowerShell", "summary": "test", "mitre_techniques": []string{"T1059.001"}, "attack_start": nil,
		"steps": []any{map[string]any{
			"step_id": "1", "description": "encoded powershell", "mitre_technique": "T1059.001", "mitre_tactic": "execution",
			"actor": "attacker", "target": "jsmith", "tables": []string{"DeviceProcessEvents"}, "offset_minutes": 0,
			"expected_detections": []string{"FP-0001 Suspicious PowerShell encoded command"},
		}},
	})
}

func TestRunTurn_FullFlow(t *testing.T) {
	ts := fixedNow.Add(-10 * time.Minute).Format(time.RFC3339)
	bauTs := fixedNow.Add(-5 * time.Hour).Format(time.RFC3339)
	script := []scripted{
		{blocks: []blk{{typ: "thinking", text: "Planning the scenario.", sig: "sig-AAA"}, {typ: "tool_use", id: "toolu_1", name: "list_tables", text: "{}"}}, stop: "tool_use"},
		{blocks: []blk{
			{typ: "tool_use", id: "toolu_2", name: "plan_scenario", text: plan(t)},
			{typ: "tool_use", id: "toolu_3", name: "add_log_rows", text: toolInput(t, map[string]any{"table_name": "DeviceProcessEvents", "kind": "malicious", "scenario_step": "1", "rows": []string{goodProcRow(t, ts)}})},
			{typ: "tool_use", id: "toolu_4", name: "add_log_rows", text: toolInput(t, map[string]any{"table_name": "DeviceProcessEvents", "kind": "bau", "scenario_step": nil, "rows": []string{goodProcRow(t, bauTs)}})},
		}, stop: "tool_use"},
		{blocks: []blk{{typ: "tool_use", id: "toolu_5", name: "validate_rows", text: `{"table_name":"DeviceProcessEvents"}`}}, stop: "tool_use"},
		{blocks: []blk{{typ: "tool_use", id: "toolu_6", name: "finalize", text: `{"summary":"one encoded powershell"}`}}, stop: "tool_use"},
		{blocks: []blk{{typ: "text", text: "Done: 2 rows."}}, stop: "end_turn"},
	}
	h := newHarness(t, script, 10)
	if err := h.run(t, "encoded powershell on jsmith"); err != nil {
		t.Fatalf("RunTurn: %v", err)
	}
	if got := len(h.api.bodies); got != 5 {
		t.Fatalf("requests = %d, want 5", got)
	}

	// Request shape: the parameters this model requires, and none it rejects.
	req := h.api.bodies[0]
	if req["model"] != "claude-opus-5-6" || req["max_tokens"] != float64(64000) {
		t.Errorf("model/max_tokens wrong: %v %v", req["model"], req["max_tokens"])
	}
	if th, _ := req["thinking"].(map[string]any); th["type"] != "adaptive" || th["display"] != "summarized" {
		t.Errorf("thinking = %v", req["thinking"])
	}
	if oc, _ := req["output_config"].(map[string]any); oc["effort"] != "high" {
		t.Errorf("output_config = %v", req["output_config"])
	}
	if cc, _ := req["cache_control"].(map[string]any); cc["type"] != "ephemeral" {
		t.Errorf("top-level cache_control missing: %v", req["cache_control"])
	}
	if req["fallbacks"] != "default" {
		t.Errorf("fallbacks = %v", req["fallbacks"])
	}
	for _, banned := range []string{"temperature", "top_p", "top_k", "tool_choice"} {
		if _, ok := req[banned]; ok {
			t.Errorf("request must not send %s", banned)
		}
	}
	if th, _ := req["thinking"].(map[string]any); th["budget_tokens"] != nil {
		t.Error("budget_tokens must not be sent")
	}
	if !strings.Contains(strings.Join(h.api.headers[0].Values("anthropic-beta"), ","), "server-side-fallback-2026-07-01") {
		t.Errorf("missing fallback beta header: %v", h.api.headers[0].Values("anthropic-beta"))
	}
	sys, _ := req["system"].([]any)
	if len(sys) != 1 || sys[0].(map[string]any)["cache_control"] == nil {
		t.Errorf("system prompt must carry the cache breakpoint: %v", req["system"])
	}
	tools, _ := req["tools"].([]any)
	if len(tools) != len(Toolset()) {
		t.Fatalf("tools = %d", len(tools))
	}
	for _, tl := range tools {
		m := tl.(map[string]any)
		if m["strict"] != true || m["eager_input_streaming"] != true {
			t.Errorf("tool %v must be strict + eager", m["name"])
		}
		if is := m["input_schema"].(map[string]any); is["additionalProperties"] != false {
			t.Errorf("tool %v input_schema needs additionalProperties:false", m["name"])
		}
	}
	// The user turn carries volatile context, not the system prompt.
	if strings.Contains(fmt.Sprint(req["system"]), "2026-12-31") {
		t.Error("volatile timestamp leaked into the cached system prompt")
	}

	// Append-only: request 2 echoes the assistant turn verbatim (thinking text
	// and signature intact) followed by one user message of tool_results.
	msgs := h.api.bodies[1]["messages"].([]any)
	if len(msgs) != 3 {
		t.Fatalf("request 2 messages = %d, want 3", len(msgs))
	}
	asst := msgs[1].(map[string]any)["content"].([]any)
	th := asst[0].(map[string]any)
	if th["type"] != "thinking" || th["signature"] != "sig-AAA" || th["thinking"] != "Planning the scenario." {
		t.Errorf("thinking block not echoed unchanged: %v", th)
	}
	// Three tool calls in turn 2 → exactly one user message with three results.
	msgs3 := h.api.bodies[2]["messages"].([]any)
	last := msgs3[len(msgs3)-1].(map[string]any)
	results := last["content"].([]any)
	if last["role"] != "user" || len(results) != 3 {
		t.Fatalf("turn-2 results not batched into one user message: %v", last)
	}
	for _, r := range results {
		rm := r.(map[string]any)
		if rm["type"] != "tool_result" || rm["is_error"] == true {
			t.Errorf("unexpected tool_result: %v", rm)
		}
	}
	// Earlier messages are byte-identical in every later request.
	first1, _ := json.Marshal(h.api.bodies[1]["messages"].([]any)[1])
	first4, _ := json.Marshal(h.api.bodies[4]["messages"].([]any)[1])
	if string(first1) != string(first4) {
		t.Error("history was edited between requests")
	}

	h.sess.Lock()
	defer h.sess.Unlock()
	td := h.sess.Tables["DeviceProcessEvents"]
	if td == nil || len(td.Rows) != 2 || !td.Validated {
		t.Fatalf("rows/validation wrong: %+v", td)
	}
	if h.sess.Final == nil || len(h.sess.Final.Files) != 2 {
		t.Fatalf("finalize should write 1 ndjson + manifest: %+v", h.sess.Final)
	}
	if h.sess.Plan == nil || h.sess.Plan.Steps[0].ExpectedDetections[0] == "" {
		t.Error("plan not recorded")
	}
	if h.sess.Status != session.StatusIdle {
		t.Errorf("status = %s", h.sess.Status)
	}
	var sawThinking, sawToolDelta bool
	for _, e := range h.events {
		sawThinking = sawThinking || e.Type == "thinking_delta"
		sawToolDelta = sawToolDelta || e.Type == "tool_input_delta"
	}
	if !sawThinking || !sawToolDelta {
		t.Error("stream events were not forwarded to the UI")
	}
}

func TestRunTurn_InvalidToolInputIsErrorResult(t *testing.T) {
	script := []scripted{
		// rows must be strings; an object violates the schema.
		{blocks: []blk{{typ: "tool_use", id: "toolu_1", name: "add_log_rows", text: `{"table_name":"DeviceProcessEvents","kind":"bau","scenario_step":null,"rows":[{"Timestamp":"x"}]}`}}, stop: "tool_use"},
		{blocks: []blk{{typ: "tool_use", id: "toolu_2", name: "add_log_rows", text: `{"table_name":"DeviceProcessEvents","kind":"bau","scenario_step":null,"rows":["not json"],"extra":1}`}}, stop: "tool_use"},
		{blocks: []blk{{typ: "tool_use", id: "toolu_3", name: "no_such_tool", text: `{}`}}, stop: "tool_use"},
		{blocks: []blk{{typ: "text", text: "ok"}}, stop: "end_turn"},
	}
	h := newHarness(t, script, 10)
	if err := h.run(t, "x"); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 3; i++ {
		msgs := h.api.bodies[i]["messages"].([]any)
		res := msgs[len(msgs)-1].(map[string]any)["content"].([]any)[0].(map[string]any)
		if res["is_error"] != true {
			t.Errorf("request %d: expected is_error tool_result, got %v", i, res)
		}
	}
	if len(h.sess.Tables) != 0 {
		t.Error("invalid input must not add rows")
	}
}

func TestRunTurn_RefusalRunsNoTools(t *testing.T) {
	script := []scripted{{blocks: []blk{
		{typ: "tool_use", id: "toolu_1", name: "add_log_rows", text: toolInput(t, map[string]any{"table_name": "DeviceProcessEvents", "kind": "bau", "scenario_step": nil, "rows": []string{goodProcRow(t, fixedNow.Add(-time.Hour).Format(time.RFC3339))}})},
	}, stop: "refusal"}}
	h := newHarness(t, script, 10)
	err := h.run(t, "x")
	te, ok := err.(*TurnError)
	if !ok || te.Kind != "refusal" {
		t.Fatalf("want refusal TurnError, got %v", err)
	}
	if len(h.sess.Tables) != 0 {
		t.Error("tools from a refused response must not run")
	}
	if len(h.sess.History) != 1 {
		t.Errorf("refused response must not enter history; len=%d", len(h.sess.History))
	}
}

func TestRunTurn_SchemaEnforcementFailedRetriesOnce(t *testing.T) {
	bad := scripted{blocks: []blk{{typ: "tool_use", id: "toolu_1", name: "report_gap", text: `{"scenario_step":"s","mitre_technique":null,"missing_table":"TeamsMessageEvents","missing_source":"Purview","suggested_tools":[],"impact":"i"}`}}, stop: "schema_enforcement_failed"}
	t.Run("recovers", func(t *testing.T) {
		h := newHarness(t, []scripted{bad, {blocks: []blk{{typ: "text", text: "ok"}}, stop: "end_turn"}}, 10)
		if err := h.run(t, "x"); err != nil {
			t.Fatal(err)
		}
		if len(h.api.bodies) != 2 || len(h.sess.Gaps) != 0 {
			t.Errorf("expected one retry and no tool execution; requests=%d gaps=%d", len(h.api.bodies), len(h.sess.Gaps))
		}
		// The retry is the identical request (discarded output never entered history).
		a, _ := json.Marshal(h.api.bodies[0]["messages"])
		b, _ := json.Marshal(h.api.bodies[1]["messages"])
		if string(a) != string(b) {
			t.Error("retry must resend the same messages")
		}
	})
	t.Run("gives up", func(t *testing.T) {
		h := newHarness(t, []scripted{bad, bad}, 10)
		err := h.run(t, "x")
		if te, ok := err.(*TurnError); !ok || te.Kind != "schema" {
			t.Fatalf("want schema TurnError, got %v", err)
		}
		if len(h.sess.Gaps) != 0 {
			t.Error("no tools may run")
		}
	})
}

func TestRunTurn_MaxTokensWithToolUseIsDiscarded(t *testing.T) {
	h := newHarness(t, []scripted{{blocks: []blk{{typ: "tool_use", id: "toolu_1", name: "report_gap", text: `{"scenario_step":"s","mitre_technique":null,"missing_table":"X","missing_source":"Y","suggested_tools":[],"impact":"i"}`}}, stop: "max_tokens"}}, 10)
	err := h.run(t, "x")
	if te, ok := err.(*TurnError); !ok || te.Kind != "truncated" {
		t.Fatalf("want truncated, got %v", err)
	}
	if len(h.sess.Gaps) != 0 || len(h.sess.History) != 1 {
		t.Error("truncated tool call must not run or enter history")
	}
}

func TestRunTurn_APIErrorsAreClassified(t *testing.T) {
	cases := []struct {
		status int
		body   string
		kind   string
	}{
		{429, `{"type":"error","error":{"type":"rate_limit_error","message":"slow down"}}`, "rate_limited"},
		{529, `{"type":"error","error":{"type":"overloaded_error","message":"busy"}}`, "overloaded"},
		{401, `{"type":"error","error":{"type":"authentication_error","message":"bad key"}}`, "auth"},
		{400, `{"type":"error","error":{"type":"invalid_request_error","message":"nope"}}`, "bad_request"},
	}
	for _, c := range cases {
		t.Run(fmt.Sprint(c.status), func(t *testing.T) {
			h := newHarness(t, []scripted{{status: c.status, errBody: c.body}}, 10)
			err := h.run(t, "x")
			te, ok := err.(*TurnError)
			if !ok || te.Kind != c.kind {
				t.Fatalf("want %s, got %#v", c.kind, err)
			}
			if strings.Contains(te.Message, "test-key-not-real") {
				t.Error("API key leaked into error message")
			}
			if h.sess.Status != session.StatusError {
				t.Error("session should be marked error")
			}
		})
	}
}

func TestRunTurn_IterationCap(t *testing.T) {
	loop := scripted{blocks: []blk{{typ: "tool_use", id: "toolu_x", name: "list_tables", text: "{}"}}, stop: "tool_use"}
	h := newHarness(t, []scripted{loop}, 3)
	err := h.run(t, "x")
	if te, ok := err.(*TurnError); !ok || te.Kind != "iterations" {
		t.Fatalf("want iterations error, got %v", err)
	}
	if len(h.api.bodies) != 3 {
		t.Errorf("requests = %d, want 3", len(h.api.bodies))
	}
	if MaxIterations != 50 || MaxRowsPerCall != 10_000 || MaxRowsPerTable != 50_000 {
		t.Error("loop limits changed without updating tests")
	}
}

func TestRunTurn_FallbackBoundary(t *testing.T) {
	script := []scripted{
		{blocks: []blk{
			{typ: "thinking", text: "declined attempt", sig: "sig-old"},
			{typ: "tool_use", id: "toolu_old", name: "report_gap", text: `{"scenario_step":"old","mitre_technique":null,"missing_table":"A","missing_source":"B","suggested_tools":[],"impact":"i"}`},
			{typ: "fallback"},
			{typ: "tool_use", id: "toolu_new", name: "report_gap", text: `{"scenario_step":"new","mitre_technique":null,"missing_table":"TeamsMessageEvents","missing_source":"Purview","suggested_tools":["Purview"],"impact":"i"}`},
		}, stop: "tool_use"},
		{blocks: []blk{{typ: "text", text: "ok"}}, stop: "end_turn"},
	}
	h := newHarness(t, script, 10)
	if err := h.run(t, "x"); err != nil {
		t.Fatal(err)
	}
	if len(h.sess.Gaps) != 1 || h.sess.Gaps[0].ScenarioStep != "new" {
		t.Fatalf("only the post-fallback tool call may run: %+v", h.sess.Gaps)
	}
	msgs := h.api.bodies[1]["messages"].([]any)
	asst := msgs[1].(map[string]any)["content"].([]any)
	if len(asst) != 2 || asst[0].(map[string]any)["type"] != "fallback" {
		t.Errorf("echo must drop pre-fallback thinking/tool_use and keep the fallback block first: %v", asst)
	}
	res := msgs[2].(map[string]any)["content"].([]any)
	if len(res) != 1 || res[0].(map[string]any)["tool_use_id"] != "toolu_new" {
		t.Errorf("tool results must answer only echoed tool_use blocks: %v", res)
	}
}

func TestRunTurn_FollowUpAppends(t *testing.T) {
	script := []scripted{{blocks: []blk{{typ: "text", text: "first"}}, stop: "end_turn"}, {blocks: []blk{{typ: "text", text: "second"}}, stop: "end_turn"}}
	h := newHarness(t, script, 10)
	if err := h.run(t, "one"); err != nil {
		t.Fatal(err)
	}
	if err := h.run(t, "add more noise"); err != nil {
		t.Fatal(err)
	}
	msgs := h.api.bodies[1]["messages"].([]any)
	if len(msgs) != 3 {
		t.Fatalf("follow-up should send 3 messages, got %d", len(msgs))
	}
	content := fmt.Sprint(msgs[2])
	if !strings.Contains(content, "follow-up") || !strings.Contains(content, "add more noise") {
		t.Error("follow-up turn missing context or text")
	}
}
