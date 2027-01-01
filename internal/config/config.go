// Package config loads logforge settings from the process environment and an
// optional .env file. It is the only package that reads environment variables
// (apart from the Anthropic SDK, which resolves its own credentials), so every
// tunable is visible in one place and validated before the server starts.
package config

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Effort levels accepted by the Messages API output_config.effort field.
var validEfforts = map[string]bool{"low": true, "medium": true, "high": true, "xhigh": true, "max": true}

// Model API providers. The choice is explicit: a key that happens to be in the
// environment must never decide which company receives prompts and CMDB data.
const (
	ProviderAnthropic = "anthropic"
	ProviderDeepSeek  = "deepseek"
)

// Config is the fully validated runtime configuration.
type Config struct {
	// Addr is the listen address. It must resolve to a loopback IP: logforge
	// holds fried-plantains credentials and can spend Claude API credits, so it
	// must never be reachable from the network.
	Addr string

	// AllowedOrigins are extra browser origins permitted to call the API, used
	// only by the Vite dev server. The server's own origin is always allowed.
	AllowedOrigins []string

	// Provider is the model API: ProviderAnthropic or ProviderDeepSeek.
	Provider string
	// DeepSeekAPIKey is set only for ProviderDeepSeek. Never logged or returned.
	DeepSeekAPIKey string
	Model          string
	Effort         string
	// MaxContextTokens is the context-window ceiling used for the usage
	// warning. Claude Opus 5.6 has a 1M window; the warning fires at 80%.
	MaxContextTokens int64

	FPBaseURL  *url.URL
	FPUsername string
	// FPPassword is never logged or returned by any API.
	FPPassword string
	// FPUploadSpacing is the minimum gap between consecutive ingest uploads.
	// fried-plantains rate-limits ingest; spacing uploads avoids burning the
	// budget on retries.
	FPUploadSpacing time.Duration

	DataDir     string // sessions + schema cache (gitignored)
	OutputDir   string // NDJSON.gz + manifests (gitignored)
	CMDBPath    string
	ScenarioDir string
	WebDir      string // built UI on disk, used when the binary has no embedded UI
	Warnings    []string
}

// Load reads .env (if present, without overriding variables already set in the
// process environment) and returns a validated Config.
func Load(envFile string) (*Config, error) {
	if envFile != "" {
		if err := loadDotEnv(envFile); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("reading %s: %w", envFile, err)
		}
	}

	c := &Config{
		Addr:     get("LOGFORGE_ADDR", "127.0.0.1:8787"),
		Provider: strings.ToLower(get("LOGFORGE_PROVIDER", ProviderAnthropic)),
		// LOGFORGE_EFFORT rather than CLAUDE_EFFORT: tools such as Claude Code
		// export CLAUDE_EFFORT into child shells, and it would silently
		// override this app's setting.
		Effort:      strings.ToLower(get("LOGFORGE_EFFORT", "high")),
		FPUsername:  get("FP_USERNAME", ""),
		FPPassword:  get("FP_PASSWORD", ""),
		DataDir:     get("LOGFORGE_DATA_DIR", "data"),
		OutputDir:   get("LOGFORGE_OUTPUT_DIR", "output"),
		CMDBPath:    get("LOGFORGE_CMDB", filepath.Join("cmdb", "environment.json")),
		ScenarioDir: get("LOGFORGE_SCENARIO_DIR", filepath.Join("scenarios", "examples")),
		WebDir:      get("LOGFORGE_WEB_DIR", filepath.Join("web", "dist")),
	}

	if err := validateLoopback(c.Addr); err != nil {
		return nil, err
	}
	if !validEfforts[c.Effort] {
		return nil, fmt.Errorf("LOGFORGE_EFFORT must be one of low|medium|high|xhigh|max, got %q", c.Effort)
	}
	switch c.Provider {
	case ProviderAnthropic:
		c.Model = get("CLAUDE_MODEL", "claude-opus-5-6")
	case ProviderDeepSeek:
		c.Model = get("DEEPSEEK_MODEL", "deepseek-v4-pro")
		if strings.HasPrefix(c.Model, "claude") {
			// DeepSeek silently serves its own model under claude-* names.
			return nil, errors.New("DEEPSEEK_MODEL must be a DeepSeek model such as deepseek-v4-pro or deepseek-flash")
		}
		if c.DeepSeekAPIKey = get("DEEPSEEK_API_KEY", ""); c.DeepSeekAPIKey == "" {
			return nil, errors.New("LOGFORGE_PROVIDER=deepseek needs DEEPSEEK_API_KEY")
		}
	default:
		return nil, fmt.Errorf("LOGFORGE_PROVIDER must be anthropic or deepseek, got %q", c.Provider)
	}

	maxCtx, err := strconv.ParseInt(get("LOGFORGE_MAX_CONTEXT_TOKENS", "1000000"), 10, 64)
	if err != nil || maxCtx < 10_000 {
		return nil, errors.New("LOGFORGE_MAX_CONTEXT_TOKENS must be an integer >= 10000")
	}
	c.MaxContextTokens = maxCtx

	spacingMs, err := strconv.Atoi(get("FP_UPLOAD_SPACING_MS", "1500"))
	if err != nil || spacingMs < 0 {
		return nil, errors.New("FP_UPLOAD_SPACING_MS must be a non-negative integer")
	}
	c.FPUploadSpacing = time.Duration(spacingMs) * time.Millisecond

	u, warn, err := ParseFPBaseURL(get("FP_BASE_URL", "http://127.0.0.1:8000"))
	if err != nil {
		return nil, err
	}
	c.FPBaseURL = u
	if warn != "" {
		c.Warnings = append(c.Warnings, warn)
	}

	for _, o := range strings.Split(get("LOGFORGE_ALLOWED_ORIGINS", ""), ",") {
		o = strings.TrimRight(strings.TrimSpace(o), "/")
		if o == "" {
			continue
		}
		ou, err := url.Parse(o)
		if err != nil || (ou.Scheme != "http" && ou.Scheme != "https") || ou.Host == "" || ou.Path != "" {
			return nil, fmt.Errorf("LOGFORGE_ALLOWED_ORIGINS entry %q is not an origin like http://localhost:5173", o)
		}
		if !isLoopbackHost(ou.Hostname()) {
			return nil, fmt.Errorf("LOGFORGE_ALLOWED_ORIGINS entry %q must be a loopback origin", o)
		}
		c.AllowedOrigins = append(c.AllowedOrigins, o)
	}

	if c.FPUsername == "" || c.FPPassword == "" {
		c.Warnings = append(c.Warnings, "FP_USERNAME/FP_PASSWORD not set: schema refresh and shipping to fried-plantains are disabled")
	}
	return c, nil
}

// ParseFPBaseURL validates the fried-plantains base URL. Plain http is allowed
// (the NUC is usually reached over the LAN) but warned about for non-loopback
// hosts because the bearer token and password then cross the wire unencrypted.
func ParseFPBaseURL(raw string) (*url.URL, string, error) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(raw), "/"))
	if err != nil {
		return nil, "", fmt.Errorf("FP_BASE_URL is not a valid URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, "", errors.New("FP_BASE_URL must use http or https")
	}
	if u.Host == "" {
		return nil, "", errors.New("FP_BASE_URL must include a host")
	}
	if u.User != nil {
		return nil, "", errors.New("FP_BASE_URL must not embed credentials; use FP_USERNAME/FP_PASSWORD")
	}
	warn := ""
	if u.Scheme == "http" && !isLoopbackHost(u.Hostname()) {
		warn = "FP_BASE_URL uses plain http to a non-loopback host: credentials travel unencrypted"
	}
	return u, warn, nil
}

func validateLoopback(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("LOGFORGE_ADDR %q must be host:port: %w", addr, err)
	}
	if _, err := strconv.Atoi(port); err != nil {
		return fmt.Errorf("LOGFORGE_ADDR port %q is not numeric", port)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("LOGFORGE_ADDR must bind a loopback IP literal such as 127.0.0.1 (got %q)", host)
	}
	return nil
}

func isLoopbackHost(h string) bool {
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func get(key, def string) string {
	if v, ok := os.LookupEnv(key); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return def
}

// loadDotEnv is a deliberately small KEY=VALUE parser. Pulling in a dotenv
// dependency for ~30 lines is not worth the supply-chain surface. Values from
// the real environment win so CI and shells can override the file.
// ANTHROPIC_API_KEY is exported into the process so the SDK's zero-argument
// client can resolve it.
func loadDotEnv(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		// Strip an inline comment only for unquoted values.
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		} else if i := strings.Index(v, " #"); i >= 0 {
			v = strings.TrimSpace(v[:i])
		}
		if _, exists := os.LookupEnv(k); exists || v == "" {
			continue
		}
		if err := os.Setenv(k, v); err != nil {
			return err
		}
	}
	return sc.Err()
}
