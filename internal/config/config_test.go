package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func clearEnv(t *testing.T) {
	for _, k := range []string{"LOGFORGE_PROVIDER", "DEEPSEEK_API_KEY", "DEEPSEEK_MODEL", "LOGFORGE_ADDR", "CLAUDE_MODEL", "LOGFORGE_EFFORT", "FP_BASE_URL", "FP_USERNAME", "FP_PASSWORD", "LOGFORGE_ALLOWED_ORIGINS", "FP_UPLOAD_SPACING_MS", "LOGFORGE_MAX_CONTEXT_TOKENS", "LOGFORGE_TEST_KEY"} {
		t.Setenv(k, "")
		os.Unsetenv(k)
	}
}

func TestDefaults(t *testing.T) {
	clearEnv(t)
	c, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if c.Addr != "127.0.0.1:8787" || c.Model != "claude-opus-5-6" || c.Effort != "high" || c.FPBaseURL.String() != "http://127.0.0.1:8000" {
		t.Errorf("defaults: %+v", c)
	}
	if len(c.Warnings) == 0 {
		t.Error("missing FP credentials should warn")
	}
}

func TestProvider(t *testing.T) {
	clearEnv(t)
	t.Setenv("DEEPSEEK_API_KEY", "k")
	if c, err := Load(""); err != nil || c.Provider != ProviderAnthropic || c.DeepSeekAPIKey != "" {
		t.Errorf("a key alone must not switch provider: %v", err)
	}
	t.Setenv("LOGFORGE_PROVIDER", "deepseek")
	if c, err := Load(""); err != nil || c.Model != "deepseek-v4-pro" || c.DeepSeekAPIKey != "k" {
		t.Errorf("deepseek: %v", err)
	}
	for k, v := range map[string]string{"DEEPSEEK_MODEL": "claude-opus-5-6", "DEEPSEEK_API_KEY": "", "LOGFORGE_PROVIDER": "other"} {
		t.Run(k, func(t *testing.T) {
			t.Setenv(k, v)
			if _, err := Load(""); err == nil {
				t.Error("expected an error")
			}
		})
	}
}

func TestLoopbackOnly(t *testing.T) {
	for addr, ok := range map[string]bool{"127.0.0.1:9000": true, "[::1]:9000": true, "0.0.0.0:9000": false, "192.168.1.5:80": false, "localhost:80": false, ":8080": false} {
		clearEnv(t)
		t.Setenv("LOGFORGE_ADDR", addr)
		_, err := Load("")
		if (err == nil) != ok {
			t.Errorf("%s: err=%v, want ok=%v", addr, err, ok)
		}
	}
}

func TestValidation(t *testing.T) {
	cases := map[string][2]string{
		"bad effort":      {"LOGFORGE_EFFORT", "turbo"},
		"bad scheme":      {"FP_BASE_URL", "ftp://x"},
		"creds in url":    {"FP_BASE_URL", "http://admin:admin@127.0.0.1:8000"},
		"remote origin":   {"LOGFORGE_ALLOWED_ORIGINS", "https://evil.example"},
		"origin w/ path":  {"LOGFORGE_ALLOWED_ORIGINS", "http://localhost:5173/x"},
		"negative pacing": {"FP_UPLOAD_SPACING_MS", "-1"},
	}
	for name, kv := range cases {
		clearEnv(t)
		t.Setenv(kv[0], kv[1])
		if _, err := Load(""); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestPlainHTTPRemoteWarns(t *testing.T) {
	_, warn, err := ParseFPBaseURL("http://nuc.lan:8000")
	if err != nil || !strings.Contains(warn, "unencrypted") {
		t.Errorf("warn=%q err=%v", warn, err)
	}
	if _, warn, _ := ParseFPBaseURL("https://nuc.lan"); warn != "" {
		t.Error("https should not warn")
	}
}

func TestDotEnvDoesNotOverrideProcessEnv(t *testing.T) {
	clearEnv(t)
	p := filepath.Join(t.TempDir(), ".env")
	_ = os.WriteFile(p, []byte("# comment\nLOGFORGE_EFFORT=low # inline\nLOGFORGE_TEST_KEY=\"quoted value\"\nFP_USERNAME=admin\n"), 0o600)
	t.Setenv("FP_USERNAME", "fromshell")
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.Effort != "low" || c.FPUsername != "fromshell" || os.Getenv("LOGFORGE_TEST_KEY") != "quoted value" {
		t.Errorf("effort=%s user=%s key=%q", c.Effort, c.FPUsername, os.Getenv("LOGFORGE_TEST_KEY"))
	}
}
