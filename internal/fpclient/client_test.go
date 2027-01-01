package fpclient

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeFP emulates the fried-plantains endpoints logforge uses.
type fakeFP struct {
	mu             sync.Mutex
	logins         int
	validToken     string
	expireNext     bool // reject the next authed call with 401 (token expiry)
	rateLimitN     int  // return 429 for the next N uploads
	uploads        []upload
	redirectIngest bool
}

type upload struct {
	query    url.Values
	field    string
	filename string
	body     []byte
	auth     string
}

func (f *fakeFP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.URL.Path {
	case "/api/v1/auth/token":
		_ = r.ParseForm()
		if r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || r.PostForm.Get("username") != "admin" || r.PostForm.Get("password") != "admin" {
			w.WriteHeader(401)
			_, _ = io.WriteString(w, `{"detail":"Incorrect username or password"}`)
			return
		}
		f.logins++
		f.validToken = "tok-" + string(rune('A'+f.logins))
		_, _ = io.WriteString(w, `{"access_token":"`+f.validToken+`","token_type":"bearer","expires_in":900}`)
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+f.validToken || f.expireNext {
		f.expireNext = false
		w.WriteHeader(401)
		_, _ = io.WriteString(w, `{"detail":"Token expired"}`)
		return
	}
	switch r.URL.Path {
	case "/api/v1/schema/tables":
		_, _ = io.WriteString(w, `{"T":{"name":"T","columns":[{"name":"Timestamp","type":"TIMESTAMP","nullable":false,"description":""}],"time_column":"Timestamp","action_types":[],"row_count":0,"latest_partition":null}}`)
	case "/api/v1/ingest/upload":
		if f.redirectIngest {
			http.Redirect(w, r, "https://evil.example/steal", http.StatusTemporaryRedirect)
			return
		}
		if f.rateLimitN > 0 {
			f.rateLimitN--
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(429)
			_, _ = io.WriteString(w, `{"detail":"Rate limit exceeded"}`)
			return
		}
		file, hdr, err := r.FormFile("file")
		if err != nil {
			w.WriteHeader(400)
			return
		}
		b, _ := io.ReadAll(file)
		f.uploads = append(f.uploads, upload{query: r.URL.Query(), field: "file", filename: hdr.Filename, body: b, auth: r.Header.Get("Authorization")})
		n := bytes.Count(b, []byte("\n"))
		_, _ = io.WriteString(w, `{"tables_written":{"`+r.URL.Query().Get("table")+`":`+itoa(n)+`},"total_events":`+itoa(n)+`,"duration_ms":12.5}`)
	default:
		w.WriteHeader(404)
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

func newClient(t *testing.T, f *fakeFP, user, pass string) (*Client, *[]time.Duration) {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	var logBuf bytes.Buffer
	c := New(u, user, pass, Options{UploadSpacing: 500 * time.Millisecond, Logger: slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))})
	var sleeps []time.Duration
	c.sleep = func(_ context.Context, d time.Duration) error { sleeps = append(sleeps, d); return nil }
	t.Cleanup(func() {
		for _, secret := range []string{"tok-", "password"} {
			if strings.Contains(logBuf.String(), secret) {
				t.Errorf("logs contain secret material %q:\n%s", secret, logBuf.String())
			}
		}
	})
	return c, &sleeps
}

func TestLoginAndSchema(t *testing.T) {
	f := &fakeFP{}
	c, _ := newClient(t, f, "admin", "admin")
	b, err := c.FetchSchema(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"T"`) || f.logins != 1 {
		t.Errorf("schema=%s logins=%d", b, f.logins)
	}
}

func TestReloginOn401(t *testing.T) {
	f := &fakeFP{}
	c, _ := newClient(t, f, "admin", "admin")
	if _, err := c.FetchSchema(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.expireNext = true
	f.mu.Unlock()
	if _, err := c.FetchSchema(context.Background()); err != nil {
		t.Fatalf("expected transparent re-login, got %v", err)
	}
	if f.logins != 2 {
		t.Errorf("logins = %d, want 2", f.logins)
	}
}

func TestBadCredentials(t *testing.T) {
	c, _ := newClient(t, &fakeFP{}, "admin", "wrong")
	_, err := c.FetchSchema(context.Background())
	se, ok := err.(*StatusError)
	if !ok || se.StatusCode != 401 {
		t.Fatalf("want 401 StatusError, got %v", err)
	}
	if strings.Contains(err.Error(), "wrong") {
		t.Error("password leaked into error")
	}
}

func TestNotConfigured(t *testing.T) {
	c, _ := newClient(t, &fakeFP{}, "", "")
	if c.Configured() {
		t.Fatal("should be unconfigured")
	}
	if _, err := c.FetchSchema(context.Background()); err != ErrNotConfigured {
		t.Errorf("got %v", err)
	}
}

func TestUploadContract(t *testing.T) {
	f := &fakeFP{}
	c, sleeps := newClient(t, f, "admin", "admin")
	res, err := c.Upload(context.Background(), "GitHubAuditLogsV2_CL", "GitHubAuditLogsV2_CL_run.ndjson.gz", []byte("{\"a\":1}\n{\"a\":2}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if res.TablesWritten["GitHubAuditLogsV2_CL"] != 2 {
		t.Errorf("result: %+v", res)
	}
	up := f.uploads[0]
	// table and source are query parameters, not form fields.
	if up.query.Get("table") != "GitHubAuditLogsV2_CL" || up.query.Get("source") != "mde_native" {
		t.Errorf("query = %v", up.query)
	}
	if up.filename != "GitHubAuditLogsV2_CL_run.ndjson.gz" || !strings.HasPrefix(up.auth, "Bearer ") {
		t.Errorf("upload: %+v", up)
	}
	// Second upload is paced.
	if _, err := c.Upload(context.Background(), "T", "t.gz", []byte("{}\n")); err != nil {
		t.Fatal(err)
	}
	if len(*sleeps) != 1 || (*sleeps)[0] <= 0 {
		t.Errorf("expected one spacing sleep, got %v", *sleeps)
	}
}

func TestUpload429RetriesThenSucceeds(t *testing.T) {
	f := &fakeFP{rateLimitN: 2}
	c, sleeps := newClient(t, f, "admin", "admin")
	c.uploadSpacing = 0
	if _, err := c.Upload(context.Background(), "T", "t.gz", []byte("{}\n")); err != nil {
		t.Fatalf("expected success after retries: %v", err)
	}
	if len(*sleeps) != 2 || (*sleeps)[0] != time.Second {
		t.Errorf("Retry-After not honoured: %v", *sleeps)
	}
}

func TestUpload429Exhausted(t *testing.T) {
	f := &fakeFP{rateLimitN: 10}
	c, _ := newClient(t, f, "admin", "admin")
	c.uploadSpacing = 0
	_, err := c.Upload(context.Background(), "T", "t.gz", []byte("{}\n"))
	se, ok := err.(*StatusError)
	if !ok || se.StatusCode != 429 || !strings.Contains(se.Error(), "rate limited") {
		t.Fatalf("want 429 StatusError, got %v", err)
	}
}

func TestRedirectsAreNeverFollowed(t *testing.T) {
	f := &fakeFP{redirectIngest: true}
	c, _ := newClient(t, f, "admin", "admin")
	// Even if a caller supplies a permissive client, New pins redirect refusal.
	c2 := New(c.base, "admin", "admin", Options{HTTPClient: &http.Client{}})
	for _, cl := range []*Client{c, c2} {
		cl.sleep = func(context.Context, time.Duration) error { return nil }
		_, err := cl.Upload(context.Background(), "T", "t.gz", []byte("{}\n"))
		se, ok := err.(*StatusError)
		if !ok || se.StatusCode != http.StatusTemporaryRedirect || !strings.Contains(se.Detail, "redirect refused") {
			t.Fatalf("redirect must be refused, got %v", err)
		}
	}
}
