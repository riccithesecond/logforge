// Package agent runs logforge's manual Claude agent loop: stream a turn, run
// the local tools Claude asked for, feed every result back in one user
// message, repeat until Claude stops asking for tools.
//
// A manual loop (rather than the SDK tool runner) is deliberate: tools mutate
// session state under a lock, input must be validated against the schema
// before anything runs (eager_input_streaming disables server-side
// validation), stop reasons like refusal and schema_enforcement_failed must
// suppress tool execution entirely, and every stream event is forwarded to the
// UI as it happens.
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/packages/param"
	"github.com/anthropics/anthropic-sdk-go/v2/shared/constant"

	"github.com/riccithesecond/logforge/internal/cmdb"
	"github.com/riccithesecond/logforge/internal/config"
	"github.com/riccithesecond/logforge/internal/detection"
	"github.com/riccithesecond/logforge/internal/schema"
	"github.com/riccithesecond/logforge/internal/session"
)

const (
	// DefaultMaxTokens leaves headroom for large add_log_rows batches. Output
	// that is not returned can still count toward the limit, so stay generous.
	DefaultMaxTokens int64 = 64000
	// WarnContextFraction triggers the context-size warning.
	WarnContextFraction = 0.80
	// maxSchemaRetries bounds automatic resends after schema_enforcement_failed.
	maxSchemaRetries = 1
)

// Event is pushed to the UI over SSE.
type Event struct {
	Type string `json:"type"`
	Data any    `json:"data,omitempty"`
}

// Emitter receives events; it must not block for long.
type Emitter func(Event)

// Config is the per-process model configuration.
type Config struct {
	Provider         string // config.ProviderAnthropic (default) or ProviderDeepSeek
	Model            string
	Effort           string
	MaxTokens        int64
	MaxIterations    int
	MaxContextTokens int64
	OutputDir        string
}

// Deps are the collaborators a turn needs. Catalog and CMDB are functions so
// a schema refresh mid-session is picked up on the next turn.
type Deps struct {
	Client  anthropic.Client
	Catalog func() *schema.Catalog
	Rules   func() *detection.Catalog // optional; nil skips rule id checks
	CMDB    func() (*cmdb.Resolver, *cmdb.Summary)
	Save    func(*session.Session) error // called with the session lock held
	Log     *slog.Logger
	Now     func() time.Time
}

type Runner struct {
	cfg  Config
	deps Deps
	// tools and system are built once: identical bytes on every request keep
	// the cached prefix valid.
	tools  []anthropic.BetaToolUnionParam
	system []anthropic.BetaTextBlockParam
}

func NewRunner(cfg Config, deps Deps) *Runner {
	if cfg.MaxTokens == 0 {
		cfg.MaxTokens = DefaultMaxTokens
	}
	if cfg.MaxIterations == 0 {
		cfg.MaxIterations = MaxIterations
	}
	if cfg.MaxContextTokens == 0 {
		cfg.MaxContextTokens = 1_000_000
	}
	if deps.Now == nil {
		deps.Now = time.Now
	}
	if deps.Log == nil {
		deps.Log = slog.Default()
	}
	if cfg.Provider == "" {
		cfg.Provider = config.ProviderAnthropic
	}
	return &Runner{cfg: cfg, deps: deps, tools: toolParams(cfg.Provider), system: []anthropic.BetaTextBlockParam{{
		Text: SystemPrompt,
		// Breakpoint on the last system block caches tools + system together.
		CacheControl: anthropic.NewBetaCacheControlEphemeralParam(),
	}}}
}

// BuildToolParams converts Toolset into API tool definitions: strict (inputs
// held to the schema), additionalProperties:false at the root (nested objects
// carry it in their own schema), and eager input streaming so long row
// batches stream to the UI instead of arriving in one lump.
func BuildToolParams() []anthropic.BetaToolUnionParam {
	var out []anthropic.BetaToolUnionParam
	for _, t := range Toolset() {
		req, _ := t.Schema["required"].([]string)
		tp := anthropic.BetaToolParam{
			Name:        t.Name,
			Description: anthropic.String(t.Description),
			InputSchema: anthropic.BetaToolInputSchemaParam{
				Properties:  t.Schema["properties"],
				Required:    req,
				ExtraFields: map[string]any{"additionalProperties": false},
			},
			Strict:              anthropic.Bool(true),
			EagerInputStreaming: anthropic.Bool(true),
		}
		out = append(out, anthropic.BetaToolUnionParam{OfTool: &tp})
	}
	return out
}

// TurnError is a user-presentable failure of a turn.
type TurnError struct {
	Kind    string // rate_limited | overloaded | auth | billing | bad_request | refusal | schema | truncated | context | iterations | canceled | network | api
	Status  int
	Message string
}

func (e *TurnError) Error() string { return e.Message }

// RunTurn appends the user's message and drives the loop until Claude ends its
// turn. The session must not be running another turn (the server enforces it).
func (r *Runner) RunTurn(ctx context.Context, s *session.Session, in TurnInput, emit Emitter) error {
	cat := r.deps.Catalog()
	res, sum := r.deps.CMDB()
	now := r.deps.Now()

	s.Lock()
	first := len(s.History) == 0
	prev := s.Provider
	if prev == "" {
		prev = config.ProviderAnthropic // sessions from before providers were recorded
	}
	if !first && prev != r.cfg.Provider {
		s.Unlock()
		// Thinking blocks are signed by the provider that wrote them, so the
		// history cannot be replayed to another one.
		te := &TurnError{Kind: "bad_request", Message: fmt.Sprintf("This session was started with %s and cannot continue on %s. Start a new session; its rows can still be shipped.", prev, r.cfg.Provider)}
		emit(Event{Type: "error", Data: te})
		emit(Event{Type: "turn_end", Data: map[string]any{"status": "error"}})
		return te
	}
	s.Provider = r.cfg.Provider
	text, err := BuildUserTurn(in, s.Settings, cat, sum, now, first)
	if err != nil {
		s.Unlock()
		return &TurnError{Kind: "bad_request", Message: err.Error()}
	}
	userMsg := anthropic.NewBetaUserMessage(anthropic.NewBetaTextBlock(text))
	raw, err := json.Marshal(userMsg)
	if err != nil {
		s.Unlock()
		return err
	}
	s.History = append(s.History, raw)
	display := strings.TrimSpace(in.Text)
	if in.ScenarioFile != "" {
		display = strings.TrimSpace(display + "\n\n[scenario: " + in.ScenarioFile + "]")
	}
	if strings.TrimSpace(in.ThreatIntel) != "" {
		display = strings.TrimSpace(display + "\n\n[threat intel attached]")
	}
	s.AddEntry(session.Entry{Kind: "user", Text: display, At: now.UTC()})
	s.Status = session.StatusRunning
	s.LastError = ""
	s.Touch(now)
	_ = r.deps.Save(s)
	s.Unlock()

	emit(Event{Type: "turn_start", Data: map[string]any{"at": now.UTC()}})

	terr := r.nameProvider(r.loop(ctx, s, cat, res, emit))

	s.Lock()
	if terr != nil {
		s.Status = session.StatusError
		s.LastError = terr.Error()
		s.AddEntry(session.Entry{Kind: "error", Text: terr.Error()})
	} else {
		s.Status = session.StatusIdle
	}
	s.Touch(r.deps.Now())
	_ = r.deps.Save(s)
	s.Unlock()

	status := "ok"
	if terr != nil {
		status = "error"
		var te *TurnError
		if errors.As(terr, &te) {
			emit(Event{Type: "error", Data: te})
		} else {
			emit(Event{Type: "error", Data: &TurnError{Kind: "api", Message: terr.Error()}})
		}
	}
	emit(Event{Type: "turn_end", Data: map[string]any{"status": status}})
	return terr
}

func (r *Runner) params(s *session.Session) anthropic.BetaMessageNewParams {
	s.Lock()
	msgs := make([]anthropic.BetaMessageParam, len(s.History))
	for i, raw := range s.History {
		// History is stored as the exact JSON we sent/received; Override sends
		// those bytes verbatim, which is what "append-only, never edited"
		// requires (no lossy re-encoding of thinking signatures).
		msgs[i] = param.Override[anthropic.BetaMessageParam](json.RawMessage(raw))
	}
	effort := s.Settings.Effort
	s.Unlock()
	if effort == "" {
		effort = r.cfg.Effort
	}
	p := anthropic.BetaMessageNewParams{
		Model:     anthropic.Model(r.cfg.Model),
		MaxTokens: r.cfg.MaxTokens,
		System:    r.system,
		Tools:     r.tools,
		Messages:  msgs,
		Thinking: anthropic.BetaThinkingConfigParamUnion{OfAdaptive: &anthropic.BetaThinkingConfigAdaptiveParam{
			Display: anthropic.BetaThinkingConfigAdaptiveDisplaySummarized,
		}},
		OutputConfig: anthropic.BetaOutputConfigParam{Effort: anthropic.BetaOutputConfigEffort(effort)},
		// Top-level cache_control auto-places a breakpoint on the last
		// cacheable block, so each turn re-reads the growing conversation
		// from cache instead of re-billing it.
		CacheControl: anthropic.NewBetaCacheControlEphemeralParam(),
		// A policy decline is re-served by Anthropic's recommended fallback
		// model inside the same call instead of ending the turn.
		Fallbacks: anthropic.BetaFallbacksParamUnion{OfDefault: constant.ValueOf[constant.Default]()},
		Betas:     []anthropic.AnthropicBeta{anthropic.AnthropicBetaServerSideFallback2026_07_01},
	}
	if r.cfg.Provider == config.ProviderDeepSeek {
		deepSeekParams(&p)
	}
	return p
}

func (r *Runner) loop(ctx context.Context, s *session.Session, cat *schema.Catalog, res *cmdb.Resolver, emit Emitter) error {
	schemaRetries := 0
	for iter := 1; iter <= r.cfg.MaxIterations; iter++ {
		if err := ctx.Err(); err != nil {
			return &TurnError{Kind: "canceled", Message: "turn cancelled"}
		}
		msg, err := r.stream(ctx, s, iter, emit)
		if err != nil {
			return err
		}
		r.recordUsage(s, msg, emit)

		switch msg.StopReason {
		case anthropic.BetaStopReasonSchemaEnforcementFailed:
			// Billed 200 whose content may be empty or cut short: discard it,
			// run none of its tools, and resend the identical request once.
			if schemaRetries < maxSchemaRetries {
				schemaRetries++
				emit(Event{Type: "warning", Data: map[string]any{"message": r.providerName() + "'s output did not match a tool schema; discarding it and retrying once."}})
				continue
			}
			return &TurnError{Kind: "schema", Message: "Claude's output repeatedly failed tool-schema enforcement; the response was discarded. Try rephrasing the request."}

		case anthropic.BetaStopReasonRefusal:
			// Discard the partial (a refusal can cut a tool_use off
			// mid-input) and never run its tools.
			d := msg.StopDetails
			emit(Event{Type: "refusal", Data: map[string]any{"category": string(d.Category), "explanation": d.Explanation}})
			m := "Claude declined this request"
			if d.Category != "" {
				m += " (" + string(d.Category) + ")"
			}
			if d.Explanation != "" {
				m += ": " + d.Explanation
			}
			return &TurnError{Kind: "refusal", Message: m + ". Nothing from this response was kept."}

		case anthropic.BetaStopReasonMaxTokens:
			if hasToolUse(msg) {
				// A truncated tool input usually still parses; running it would
				// add half a batch. Discard the response entirely.
				return &TurnError{Kind: "truncated", Message: "Claude's response hit max_tokens in the middle of a tool call and was discarded. Ask for smaller batches (e.g. \"generate one table at a time\")."}
			}
			r.appendAssistant(s, msg)
			return nil

		case anthropic.BetaStopReasonModelContextWindowExceeded:
			return &TurnError{Kind: "context", Message: "The session exceeded the model's context window. Start a new session (rows here are kept and can still be shipped)."}

		case anthropic.BetaStopReasonPauseTurn:
			// Server paused a long turn: send the response back as-is.
			r.appendAssistant(s, msg)
			continue

		case anthropic.BetaStopReasonToolUse:
			r.appendAssistant(s, msg)
			r.runTools(s, cat, res, msg, emit)
			continue

		default: // end_turn, stop_sequence
			r.appendAssistant(s, msg)
			return nil
		}
	}
	return &TurnError{Kind: "iterations", Message: fmt.Sprintf("Stopped after %d model calls without Claude finishing the turn. Send \"continue\" to resume.", r.cfg.MaxIterations)}
}

// stream runs one streaming request, forwarding events, and returns the
// accumulated final message.
func (r *Runner) stream(ctx context.Context, s *session.Session, iter int, emit Emitter) (*anthropic.BetaMessage, error) {
	params := r.params(s)
	st := r.deps.Client.Beta.Messages.NewStreaming(ctx, params)
	defer st.Close()
	var msg anthropic.BetaMessage
	for st.Next() {
		ev := st.Current()
		if err := msg.Accumulate(ev); err != nil {
			return nil, &TurnError{Kind: "api", Message: "could not assemble the streamed response"}
		}
		forward(ev, iter, emit)
	}
	if err := st.Err(); err != nil {
		return nil, classify(ctx, err)
	}
	return &msg, nil
}

func forward(ev anthropic.BetaRawMessageStreamEventUnion, iter int, emit Emitter) {
	switch e := ev.AsAny().(type) {
	case anthropic.BetaRawMessageStartEvent:
		emit(Event{Type: "message_start", Data: map[string]any{"iteration": iter, "model": string(e.Message.Model)}})
	case anthropic.BetaRawContentBlockStartEvent:
		cb := e.ContentBlock
		d := map[string]any{"index": e.Index, "block": cb.Type}
		switch cb.Type {
		case "tool_use":
			d["id"], d["name"] = cb.ID, cb.Name
		case "fallback":
			fb := ev.AsContentBlockStart().ContentBlock
			d["raw"] = fb.RawJSON()
		}
		emit(Event{Type: "block_start", Data: d})
	case anthropic.BetaRawContentBlockDeltaEvent:
		switch d := e.Delta.AsAny().(type) {
		case anthropic.BetaThinkingDelta:
			emit(Event{Type: "thinking_delta", Data: map[string]any{"index": e.Index, "text": d.Thinking}})
		case anthropic.BetaTextDelta:
			emit(Event{Type: "text_delta", Data: map[string]any{"index": e.Index, "text": d.Text}})
		case anthropic.BetaInputJSONDelta:
			// Only the size is sent: partial JSON of a row batch is noise in
			// the UI, but a growing byte count shows the call is alive.
			emit(Event{Type: "tool_input_delta", Data: map[string]any{"index": e.Index, "bytes": len(d.PartialJSON)}})
		}
	case anthropic.BetaRawContentBlockStopEvent:
		emit(Event{Type: "block_stop", Data: map[string]any{"index": e.Index}})
	}
}

func hasToolUse(m *anthropic.BetaMessage) bool {
	for _, b := range m.Content {
		if b.Type == "tool_use" {
			return true
		}
	}
	return false
}

// lastFallback returns the index of the final fallback block, or -1.
func lastFallback(m *anthropic.BetaMessage) int {
	idx := -1
	for i, b := range m.Content {
		if b.Type == "fallback" {
			idx = i
		}
	}
	return idx
}

// echoParam converts the response to history form. It is the response as
// returned, with one documented exception: after a mid-output server-side
// fallback, thinking/redacted_thinking/tool_use (and unpaired server tool use)
// blocks that precede the final fallback block belong to the declined attempt
// and must be omitted, while the fallback block itself stays in place.
func echoParam(m *anthropic.BetaMessage) anthropic.BetaMessageParam {
	p := m.ToParam()
	fb := lastFallback(m)
	if fb < 0 {
		return p
	}
	var kept []anthropic.BetaContentBlockParamUnion
	for i, b := range m.Content {
		if i < fb {
			switch b.Type {
			case "thinking", "redacted_thinking", "tool_use", "server_tool_use":
				continue
			}
		}
		kept = append(kept, p.OfAssistant.Content[i])
	}
	p.OfAssistant.Content = kept
	return p
}

// appendAssistant stores the assistant turn and its transcript entries.
func (r *Runner) appendAssistant(s *session.Session, m *anthropic.BetaMessage) {
	raw, err := json.Marshal(echoParam(m))
	s.Lock()
	defer s.Unlock()
	if err == nil {
		s.History = append(s.History, raw)
	}
	fb := lastFallback(m)
	for i, b := range m.Content {
		switch b.Type {
		case "thinking":
			if i > fb && strings.TrimSpace(b.Thinking) != "" {
				s.AddEntry(session.Entry{Kind: "thinking", Text: b.Thinking})
			}
		case "text":
			if strings.TrimSpace(b.Text) != "" {
				s.AddEntry(session.Entry{Kind: "assistant", Text: b.Text})
			}
		case "fallback":
			s.AddEntry(session.Entry{Kind: "notice", Text: "A safety classifier declined part of this response; Anthropic's fallback model continued it."})
		}
	}
	s.Touch(r.deps.Now())
	_ = r.deps.Save(s)
}

// runTools executes every tool_use block after the last fallback boundary and
// appends all results in ONE user message, as the API requires.
func (r *Runner) runTools(s *session.Session, cat *schema.Catalog, res *cmdb.Resolver, m *anthropic.BetaMessage, emit Emitter) {
	fb := lastFallback(m)
	var results []anthropic.BetaContentBlockParamUnion
	var eff Effect

	s.Lock()
	env := &Env{Catalog: cat, Resolver: res, Session: s, Now: r.deps.Now(), OutputDir: r.cfg.OutputDir}
	if r.deps.Rules != nil {
		env.Rules = r.deps.Rules()
	}
	for i, b := range m.Content {
		if b.Type != "tool_use" || i < fb {
			continue
		}
		tu := b.AsToolUse()
		rawIn := []byte(tu.JSON.Input.Raw())
		emit(Event{Type: "tool_call", Data: map[string]any{"id": tu.ID, "name": tu.Name, "input": truncate(string(rawIn), 600)}})
		out, isErr := Dispatch(env, tu.Name, rawIn)
		results = append(results, anthropic.NewBetaToolResultBlock(tu.ID, out, isErr))
		sum := summarizeResult(tu.Name, out, isErr)
		s.AddEntry(session.Entry{Kind: "tool", Tool: &session.ToolEntry{ID: tu.ID, Name: tu.Name, Input: truncate(string(rawIn), 600), Summary: sum, IsError: isErr}})
		emit(Event{Type: "tool_result", Data: map[string]any{"id": tu.ID, "name": tu.Name, "is_error": isErr, "summary": sum}})
		if !isErr {
			e := Effects[tu.Name]
			eff.Counts = eff.Counts || e.Counts
			eff.Plan = eff.Plan || e.Plan
			eff.Gap = eff.Gap || e.Gap
			eff.Validation = eff.Validation || e.Validation
			eff.Finalized = eff.Finalized || e.Finalized
		}
	}
	if len(results) == 0 {
		// stop_reason tool_use with nothing runnable (all calls were in a
		// declined partial): reply with a text nudge so the turn stays valid.
		results = append(results, anthropic.NewBetaTextBlock("No tool calls could be run from that response; continue."))
	}
	raw, err := json.Marshal(anthropic.NewBetaUserMessage(results...))
	if err == nil {
		s.History = append(s.History, raw)
	}
	counts := s.Counts()
	plan, gaps, final := s.Plan, append([]session.Gap(nil), s.Gaps...), s.Final
	s.Touch(r.deps.Now())
	_ = r.deps.Save(s)
	s.Unlock()

	if eff.Counts || eff.Validation {
		emit(Event{Type: "counts", Data: counts})
	}
	if eff.Plan {
		emit(Event{Type: "plan", Data: plan})
	}
	if eff.Gap {
		emit(Event{Type: "gaps", Data: gaps})
	}
	if eff.Finalized && final != nil {
		emit(Event{Type: "finalized", Data: final})
	}
}

func (r *Runner) recordUsage(s *session.Session, m *anthropic.BetaMessage, emit Emitter) {
	u := m.Usage
	ctxTokens := u.InputTokens + u.CacheReadInputTokens + u.CacheCreationInputTokens
	s.Lock()
	s.Usage.InputTokens += u.InputTokens
	s.Usage.OutputTokens += u.OutputTokens
	s.Usage.CacheReadTokens += u.CacheReadInputTokens
	s.Usage.CacheCreationTokens += u.CacheCreationInputTokens
	s.Usage.LastContextTokens = ctxTokens
	s.Usage.Requests++
	usage := s.Usage
	s.Unlock()
	warn := float64(ctxTokens) > float64(r.cfg.MaxContextTokens)*WarnContextFraction
	emit(Event{Type: "usage", Data: map[string]any{"usage": usage, "context_tokens": ctxTokens, "context_limit": r.cfg.MaxContextTokens, "warn": warn}})
	if warn {
		emit(Event{Type: "warning", Data: map[string]any{"message": fmt.Sprintf("Context is at %d of %d tokens (over 80%%). Consider finishing this session and starting a new one.", ctxTokens, r.cfg.MaxContextTokens)}})
		r.deps.Log.Warn("high context usage", "context_tokens", ctxTokens, "limit", r.cfg.MaxContextTokens)
	}
}

// summarizeResult produces the one-line transcript text for a tool call.
func summarizeResult(name, out string, isErr bool) string {
	var m map[string]any
	_ = json.Unmarshal([]byte(out), &m)
	if isErr {
		if e, ok := m["error"].(string); ok {
			return truncate(e, 240)
		}
		return "error"
	}
	num := func(k string) string { return fmt.Sprint(m[k]) }
	switch name {
	case "list_tables":
		if t, ok := m["tables"].([]any); ok {
			return fmt.Sprintf("%d tables available", len(t))
		}
	case "list_detections":
		if d, ok := m["detections"].([]any); ok {
			return fmt.Sprintf("%d detection rules", len(d))
		}
	case "get_table_schema":
		if c, ok := m["columns"].([]any); ok {
			return fmt.Sprintf("%s: %d columns, time column %s", m["name"], len(c), m["time_column"])
		}
	case "find_users":
		if u, ok := m["users"].([]any); ok {
			return fmt.Sprintf("%d matching users", len(u))
		}
	case "resolve_user":
		return fmt.Sprintf("%s → %s", m["AccountUpn"], m["DeviceName"])
	case "resolve_device":
		return fmt.Sprintf("%s (%s)", m["hostname"], m["ip_address"])
	case "get_environment":
		return fmt.Sprintf("%s environment loaded", m["organization"])
	case "plan_scenario":
		s := fmt.Sprintf("plan recorded: %s steps", num("steps"))
		if w, ok := m["warning"].(string); ok {
			s += " — " + w
		}
		return s
	case "add_log_rows":
		s := fmt.Sprintf("+%s %s rows → %s (%s total)", num("added"), m["kind"], m["table"], num("table_total"))
		if p, ok := m["validation_preview"].(string); ok {
			s += " — " + truncate(p, 160)
		}
		return s
	case "remove_log_rows":
		return fmt.Sprintf("removed %s rows (%s remain)", num("removed"), num("remaining"))
	case "validate_rows":
		if v, _ := m["valid"].(bool); v {
			return fmt.Sprintf("%s: %s rows valid", m["table"], num("row_count"))
		}
		return fmt.Sprintf("%s: %s errors in %s rows", m["table"], num("error_count"), num("row_count"))
	case "report_gap":
		return fmt.Sprintf("gap recorded (%s total)", num("total_gaps"))
	case "finalize":
		return fmt.Sprintf("finalized run %s", m["run_id"])
	}
	return "ok"
}

// classify maps SDK errors to user-presentable TurnErrors via errors.As on the
// SDK's single *anthropic.Error type and a status-code switch. Messages never
// include request headers (the SDK redacts keys; we never print them).
func classify(ctx context.Context, err error) error {
	if errors.Is(err, context.Canceled) || ctx.Err() != nil {
		return &TurnError{Kind: "canceled", Message: "turn cancelled"}
	}
	var apierr *anthropic.Error
	if errors.As(err, &apierr) {
		te := &TurnError{Status: apierr.StatusCode}
		typ := string(apierr.Type())
		switch {
		case apierr.StatusCode == 429 || typ == "rate_limit_error":
			te.Kind = "rate_limited"
			te.Message = "Claude API rate limit reached (after the SDK's automatic retries). Wait a minute and send \"continue\"."
			if apierr.ErrorCode() == anthropic.ErrorCodeEnforcedSpendLimitReached {
				te.Kind = "billing"
				te.Message = "The organization's monthly Claude API spend limit has been reached."
			}
		case apierr.StatusCode == 529 || typ == "overloaded_error":
			te.Kind = "overloaded"
			te.Message = "Claude is temporarily overloaded. Send \"continue\" in a moment to resume."
		case apierr.StatusCode >= 500:
			te.Kind = "overloaded"
			te.Message = fmt.Sprintf("Claude API server error (%d). Send \"continue\" to retry.", apierr.StatusCode)
		case apierr.StatusCode == 401 || typ == "authentication_error":
			te.Kind = "auth"
			te.Message = "Claude API authentication failed. Run `ant auth login` or set ANTHROPIC_API_KEY, then restart logforge."
		case apierr.StatusCode == 402 || typ == "billing_error":
			te.Kind = "billing"
			te.Message = "Claude API billing error: check the account's credit balance."
		case apierr.StatusCode == 403 || typ == "permission_error":
			te.Kind = "auth"
			te.Message = "The Claude API key lacks permission for this model or feature."
		case apierr.StatusCode == 404:
			te.Kind = "bad_request"
			te.Message = "Claude API returned 404: check CLAUDE_MODEL."
		case apierr.StatusCode == 400 || typ == "invalid_request_error":
			te.Kind = "bad_request"
			te.Message = "Claude API rejected the request: " + truncate(apierr.Message, 300)
		default:
			te.Kind = "api"
			te.Message = fmt.Sprintf("Claude API error (%d %s).", apierr.StatusCode, typ)
		}
		return te
	}
	return &TurnError{Kind: "network", Message: "Could not reach the Claude API: " + truncate(err.Error(), 200)}
}
