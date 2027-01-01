// Package fpclient talks to the fried-plantains REST API: password login,
// schema discovery and NDJSON ingest.
//
// Security posture, all enforced here and covered by tests:
//   - TLS verification is never disabled (the default transport is used).
//   - Redirects are never followed: Go's client would replay the Authorization
//     header to same-host redirects and a hostile redirect could still leak the
//     request body, so any 3xx is an error.
//   - The bearer token and password never appear in logs or error strings.
//   - A 401 triggers exactly one transparent re-login (tokens expire after 15
//     minutes), so a long chat session keeps working without user action.
package fpclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	apiPrefix       = "/api/v1"
	maxResponseBody = 16 << 20 // schema responses are ~100 KB; cap to stay safe
)

// ErrNotConfigured is returned when FP_USERNAME/FP_PASSWORD are missing.
var ErrNotConfigured = errors.New("fried-plantains credentials are not configured (set FP_USERNAME and FP_PASSWORD)")

// StatusError is a non-2xx response. Body text is truncated and never contains
// our credentials (fried-plantains does not echo them).
type StatusError struct {
	Op         string
	StatusCode int
	RetryAfter time.Duration
	Detail     string
}

func (e *StatusError) Error() string {
	msg := fmt.Sprintf("fried-plantains %s returned HTTP %d", e.Op, e.StatusCode)
	if e.StatusCode == http.StatusTooManyRequests {
		msg += " (rate limited"
		if e.RetryAfter > 0 {
			msg += fmt.Sprintf(", retry after %s", e.RetryAfter.Round(time.Second))
		}
		msg += ")"
	}
	if e.Detail != "" {
		msg += ": " + e.Detail
	}
	return msg
}

// Client is safe for concurrent use.
type Client struct {
	base     *url.URL
	username string
	password string
	http     *http.Client
	log      *slog.Logger

	mu    sync.Mutex
	token string

	// Ingest pacing: fried-plantains rate-limits uploads.
	uploadMu      sync.Mutex
	lastUpload    time.Time
	uploadSpacing time.Duration
	maxRetries429 int
	sleep         func(context.Context, time.Duration) error
}

// Options tune a Client; zero values pick safe defaults.
type Options struct {
	UploadSpacing time.Duration
	MaxRetries429 int
	HTTPClient    *http.Client // tests only; CheckRedirect is always overridden
	Logger        *slog.Logger
}

func New(base *url.URL, username, password string, o Options) *Client {
	hc := o.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 120 * time.Second}
	}
	// Copy so the caller's client is not mutated, then pin redirect refusal.
	cp := *hc
	cp.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if o.MaxRetries429 == 0 {
		o.MaxRetries429 = 3
	}
	lg := o.Logger
	if lg == nil {
		lg = slog.Default()
	}
	return &Client{
		base: base, username: username, password: password, http: &cp, log: lg,
		uploadSpacing: o.UploadSpacing, maxRetries429: o.MaxRetries429, sleep: sleepCtx,
	}
}

// Configured reports whether credentials are present.
func (c *Client) Configured() bool { return c.username != "" && c.password != "" }

// BaseURL is shown in the UI (no credentials are ever embedded in it).
func (c *Client) BaseURL() string { return c.base.String() }

func (c *Client) endpoint(path string, q url.Values) string {
	u := *c.base
	u.Path = strings.TrimRight(u.Path, "/") + apiPrefix + path
	if q != nil {
		u.RawQuery = q.Encode()
	}
	return u.String()
}

// Login exchanges username/password for an access token (OAuth2 password form).
func (c *Client) Login(ctx context.Context) error {
	if !c.Configured() {
		return ErrNotConfigured
	}
	form := url.Values{"username": {c.username}, "password": {c.password}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint("/auth/token", nil), strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("fried-plantains login: %w", redactURLError(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return statusError("login", resp)
	}
	var body struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body); err != nil || body.AccessToken == "" {
		return errors.New("fried-plantains login: response had no access_token")
	}
	if body.TokenType != "" && !strings.EqualFold(body.TokenType, "bearer") {
		return fmt.Errorf("fried-plantains login: unsupported token_type %q", body.TokenType)
	}
	c.mu.Lock()
	c.token = body.AccessToken
	c.mu.Unlock()
	c.log.Info("fried-plantains login ok", "base", c.base.Host)
	return nil
}

func (c *Client) currentToken(ctx context.Context) (string, error) {
	c.mu.Lock()
	t := c.token
	c.mu.Unlock()
	if t != "" {
		return t, nil
	}
	if err := c.Login(ctx); err != nil {
		return "", err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.token, nil
}

func (c *Client) clearToken(stale string) {
	c.mu.Lock()
	if c.token == stale {
		c.token = ""
	}
	c.mu.Unlock()
}

// doAuthed sends a request built by mk with a bearer token, re-logging in once
// on 401. mk is called per attempt because request bodies are single-use.
func (c *Client) doAuthed(ctx context.Context, op string, mk func() (*http.Request, error)) (*http.Response, error) {
	for attempt := 0; attempt < 2; attempt++ {
		tok, err := c.currentToken(ctx)
		if err != nil {
			return nil, err
		}
		req, err := mk()
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Accept", "application/json")
		c.log.Debug("fried-plantains request", "method", req.Method, "path", req.URL.Path, "op", op)
		resp, err := c.http.Do(req)
		if err != nil {
			return nil, fmt.Errorf("fried-plantains %s: %w", op, redactURLError(err))
		}
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 {
			drain(resp)
			c.clearToken(tok)
			c.log.Info("fried-plantains token rejected; re-authenticating", "op", op)
			continue
		}
		return resp, nil
	}
	return nil, &StatusError{Op: op, StatusCode: http.StatusUnauthorized, Detail: "re-login did not yield a usable token"}
}

// FetchSchema returns the raw schema JSON (an object keyed by table name).
func (c *Client) FetchSchema(ctx context.Context) ([]byte, error) {
	resp, err := c.doAuthed(ctx, "schema", func() (*http.Request, error) {
		return http.NewRequestWithContext(ctx, http.MethodGet, c.endpoint("/schema/tables", nil), nil)
	})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, statusError("schema", resp)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxResponseBody {
		return nil, errors.New("fried-plantains schema response too large")
	}
	return b, nil
}

// IngestResult mirrors the fried-plantains upload response.
type IngestResult struct {
	TablesWritten map[string]int `json:"tables_written"`
	TotalEvents   int            `json:"total_events"`
	DurationMs    float64        `json:"duration_ms"`
}

// Upload ships one table's NDJSON (optionally gzip-compressed) to
// /ingest/upload?source=mde_native&table=<table>. table and source are query
// parameters, not form fields, matching the FastAPI signature. Uploads are
// spaced by UploadSpacing and 429s are retried with Retry-After honoured.
func (c *Client) Upload(ctx context.Context, table, filename string, payload []byte) (*IngestResult, error) {
	q := url.Values{"source": {"mde_native"}, "table": {table}}
	var lastErr error
	for attempt := 0; attempt <= c.maxRetries429; attempt++ {
		if err := c.pace(ctx); err != nil {
			return nil, err
		}
		resp, err := c.doAuthed(ctx, "ingest", func() (*http.Request, error) {
			var buf bytes.Buffer
			mw := multipart.NewWriter(&buf)
			part, err := mw.CreateFormFile("file", filename)
			if err != nil {
				return nil, err
			}
			if _, err := part.Write(payload); err != nil {
				return nil, err
			}
			if err := mw.Close(); err != nil {
				return nil, err
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint("/ingest/upload", q), &buf)
			if err != nil {
				return nil, err
			}
			req.Header.Set("Content-Type", mw.FormDataContentType())
			return req, nil
		})
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == http.StatusTooManyRequests {
			se := statusError("ingest", resp)
			lastErr = se
			wait := se.RetryAfter
			if wait <= 0 {
				wait = time.Duration(2<<attempt) * time.Second
			}
			if wait > 60*time.Second {
				// Don't hold the UI hostage; surface it and let the user retry.
				return nil, se
			}
			c.log.Warn("fried-plantains ingest rate limited", "table", table, "wait", wait.String(), "attempt", attempt+1)
			if attempt == c.maxRetries429 {
				break
			}
			if err := c.sleep(ctx, wait); err != nil {
				return nil, err
			}
			continue
		}
		defer resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			return nil, statusError("ingest", resp)
		}
		var out IngestResult
		if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
			return nil, errors.New("fried-plantains ingest: unreadable response")
		}
		return &out, nil
	}
	return nil, lastErr
}

func (c *Client) pace(ctx context.Context) error {
	c.uploadMu.Lock()
	defer c.uploadMu.Unlock()
	if !c.lastUpload.IsZero() && c.uploadSpacing > 0 {
		if wait := c.uploadSpacing - time.Since(c.lastUpload); wait > 0 {
			if err := c.sleep(ctx, wait); err != nil {
				return err
			}
		}
	}
	c.lastUpload = time.Now()
	return nil
}

func statusError(op string, resp *http.Response) *StatusError {
	se := &StatusError{Op: op, StatusCode: resp.StatusCode}
	if ra := resp.Header.Get("Retry-After"); ra != "" {
		if secs, err := strconv.Atoi(ra); err == nil && secs >= 0 {
			se.RetryAfter = time.Duration(secs) * time.Second
		} else if t, err := http.ParseTime(ra); err == nil {
			se.RetryAfter = time.Until(t)
		}
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		se.Detail = "redirect refused (redirects could forward the bearer token)"
		drain(resp)
		return se
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	_ = resp.Body.Close()
	// FastAPI errors look like {"detail": "..."}; surface just that string.
	var fe struct {
		Detail any `json:"detail"`
	}
	if json.Unmarshal(b, &fe) == nil && fe.Detail != nil {
		switch d := fe.Detail.(type) {
		case string:
			se.Detail = truncate(d, 300)
		default:
			if j, err := json.Marshal(d); err == nil {
				se.Detail = truncate(string(j), 300)
			}
		}
	}
	return se
}

// redactURLError strips the URL from *url.Error so query strings never end up
// in messages (ours carry no secrets today; this keeps it that way).
func redactURLError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("%s request failed: %w", ue.Op, ue.Err)
	}
	return err
}

func drain(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
