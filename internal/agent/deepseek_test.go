package agent

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/riccithesecond/logforge/internal/config"
)

func deepSeekHarness(t *testing.T, script []scripted) *harness {
	t.Helper()
	t.Setenv("ANTHROPIC_API_KEY", "claude-secret")
	t.Setenv("ANTHROPIC_AUTH_TOKEN", "claude-secret")
	t.Setenv("ANTHROPIC_CUSTOM_HEADERS", "X-Private: claude-secret")
	h := newHarness(t, script, 5)
	srv := httptest.NewServer(h.api)
	t.Cleanup(srv.Close)
	cfg, deps := h.runner.cfg, h.runner.deps
	cfg.Provider, cfg.Model = config.ProviderDeepSeek, "deepseek-v4-pro"
	deps.Client = NewDeepSeekClient(srv.URL, "ds-key")
	h.runner = NewRunner(cfg, deps)
	return h
}

func TestDeepSeekRequest(t *testing.T) {
	h := deepSeekHarness(t, []scripted{
		{blocks: []blk{{typ: "thinking", text: "hm", sig: "s"}, {typ: "tool_use", id: "t1", name: "list_tables", text: "{}"}}, stop: "tool_use"},
		{blocks: []blk{{typ: "text", text: "done"}}, stop: "end_turn"},
	})
	if err := h.run(t, "x"); err != nil {
		t.Fatal(err)
	}
	for i, hdr := range h.api.headers {
		if strings.Contains(fmt.Sprint(hdr), "claude-secret") {
			t.Fatal("Claude credentials were sent to DeepSeek")
		}
		if hdr.Get("Authorization") != "Bearer ds-key" || hdr.Get("Anthropic-Beta") != "" {
			t.Errorf("request %d: auth=%q beta=%q", i, hdr.Get("Authorization"), hdr.Values("Anthropic-Beta"))
		}
	}
	req := h.api.bodies[1]
	if req["model"] != "deepseek-v4-pro" || req["fallbacks"] != nil || req["cache_control"] != nil {
		t.Errorf("request: model=%v fallbacks=%v cache=%v", req["model"], req["fallbacks"], req["cache_control"])
	}
	for _, tl := range req["tools"].([]any) {
		m := tl.(map[string]any)
		if m["strict"] != nil || m["eager_input_streaming"] != nil || m["type"] != nil {
			t.Errorf("tool %v has undocumented fields", m["name"])
		}
	}
	// DeepSeek rejects tool turns whose thinking is not passed back.
	if c := req["messages"].([]any)[1].(map[string]any)["content"].([]any); c[0].(map[string]any)["type"] != "thinking" {
		t.Errorf("thinking not passed back: %v", c)
	}
}

func TestDeepSeekErrorsAndProviderSwitch(t *testing.T) {
	h := deepSeekHarness(t, []scripted{{status: 401, errBody: `{"type":"error","error":{"type":"authentication_error","message":"bad"}}`}})
	err := h.run(t, "x")
	if err == nil || !strings.Contains(err.Error(), "DEEPSEEK_API_KEY") || strings.Contains(err.Error(), "Claude") {
		t.Errorf("auth error: %v", err)
	}
	h.sess.Provider = config.ProviderAnthropic
	n, hist := len(h.api.bodies), len(h.sess.History)
	if err := h.run(t, "again"); err == nil || !strings.Contains(err.Error(), "Start a new session") {
		t.Errorf("provider switch: %v", err)
	}
	if len(h.api.bodies) != n || len(h.sess.History) != hist {
		t.Error("a refused switch must send and store nothing")
	}
}
