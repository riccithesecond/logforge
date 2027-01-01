package fpclient

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestDetections(t *testing.T) {
	const total = rulesPageSize + 1
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/auth/token" {
			_, _ = io.WriteString(w, `{"access_token":"t","token_type":"bearer"}`)
			return
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /api/v1/detections/":
			start, end := 0, rulesPageSize
			if r.URL.Query().Get("page") == "2" {
				start, end = rulesPageSize, total
			}
			var out []map[string]any
			for i := start; i < end; i++ {
				out = append(out, map[string]any{"id": fmt.Sprintf("FP-%04d", i), "enabled": true})
			}
			_ = json.NewEncoder(w).Encode(out)
		case "POST /api/v1/detections/FP-0001/test":
			_, _ = io.WriteString(w, `{"rule_id":"FP-0001","match_count":3,"sample_rows":[{"a":1}],"duration_ms":4}`)
		case "POST /api/v1/detections/FP-0002/test":
			_, _ = io.WriteString(w, `{}`)
		default:
			w.WriteHeader(404)
			_, _ = io.WriteString(w, `{"detail":"Rule not found."}`)
		}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	c := New(u, "a", "b", Options{})
	ctx := context.Background()

	rules, err := c.FetchDetections(ctx)
	if err != nil || len(rules) != total || !rules[0].Enabled {
		t.Fatalf("rules=%d err=%v", len(rules), err)
	}
	if n, err := c.TestDetection(ctx, "FP-0001"); err != nil || n != 3 {
		t.Errorf("test: %d %v", n, err)
	}
	if _, err := c.TestDetection(ctx, "FP-0002"); err == nil {
		t.Error("missing match_count must not read as zero matches")
	}
	if _, err := c.TestDetection(ctx, "FP-9999"); err == nil {
		t.Error("404 must be an error")
	}
	if _, err := c.TestDetection(ctx, "../users"); err == nil {
		t.Error("unsafe id accepted")
	}
}
