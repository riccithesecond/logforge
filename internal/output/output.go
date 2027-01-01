// Package output serialises generated rows (NDJSON, gzip) and scans them for
// strings that could be interpreted as injection payloads by fried-plantains
// before anything is shipped.
package output

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// SuspiciousPatterns are matched case-insensitively against every string value
// (recursively, including nested JSON columns). fried-plantains parameterises
// its queries, so these are defence in depth: a payload that is harmless in
// DuckDB can still be dangerous in a downstream tool that renders logs or
// templates them into alerts.
var SuspiciousPatterns = []string{
	"<script", "javascript:", "data:text/html",
	"../", `..\`,
	"'; drop", "1=1--", "or 1=1",
	"${", "#{", "{{",
}

// Finding describes one suspicious value. Value is truncated so a finding
// never becomes a vector for pushing a huge payload into the UI.
type Finding struct {
	Row     int    `json:"row"`
	Column  string `json:"column"`
	Pattern string `json:"pattern"`
	Excerpt string `json:"excerpt"`
}

// ErrSuspicious is returned (wrapped) when a scan finds anything.
var ErrSuspicious = errors.New("rows contain injection-like patterns")

// ScanRows returns every finding, capped at limit (limit <= 0 means 50).
func ScanRows(rows []map[string]any, limit int) []Finding {
	if limit <= 0 {
		limit = 50
	}
	var out []Finding
	for i, r := range rows {
		keys := make([]string, 0, len(r))
		for k := range r {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			scanValue(i, k, r[k], &out, limit)
			if len(out) >= limit {
				return out
			}
		}
	}
	return out
}

func scanValue(row int, col string, v any, out *[]Finding, limit int) {
	if len(*out) >= limit {
		return
	}
	switch x := v.(type) {
	case string:
		l := strings.ToLower(x)
		for _, p := range SuspiciousPatterns {
			if idx := strings.Index(l, p); idx >= 0 {
				*out = append(*out, Finding{Row: row, Column: col, Pattern: p, Excerpt: excerpt(x, idx)})
				return
			}
		}
	case []any:
		for _, e := range x {
			scanValue(row, col, e, out, limit)
		}
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			// Keys are scanned too: a nested JSON key is still rendered.
			scanValue(row, col+"."+k, k, out, limit)
			scanValue(row, col+"."+k, x[k], out, limit)
		}
	}
}

var ctrl = regexp.MustCompile(`[\x00-\x1f]`)

func excerpt(s string, idx int) string {
	start := idx - 20
	if start < 0 {
		start = 0
	}
	end := idx + 40
	if end > len(s) {
		end = len(s)
	}
	return ctrl.ReplaceAllString(s[start:end], " ")
}

// EncodeNDJSON writes one JSON object per line. Keys are emitted in sorted
// order by encoding/json, which keeps output byte-stable across runs.
func EncodeNDJSON(rows []map[string]any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	// Log content legitimately contains <, > and & (command lines, URLs);
	// HTML-escaping them would change the data fried-plantains stores.
	enc.SetEscapeHTML(false)
	for i, r := range rows {
		if err := enc.Encode(r); err != nil {
			return nil, fmt.Errorf("row %d: %w", i, err)
		}
	}
	return buf.Bytes(), nil
}

// Gzip compresses b.
func Gzip(b []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(b); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// NDJSONGzip is EncodeNDJSON + Gzip.
func NDJSONGzip(rows []map[string]any) ([]byte, error) {
	b, err := EncodeNDJSON(rows)
	if err != nil {
		return nil, err
	}
	return Gzip(b)
}

// WriteAtomic writes data to dir/name via a temp file and rename so readers
// never observe a partially written file. name must be a bare file name.
func WriteAtomic(dir, name string, data []byte) (string, error) {
	if name != filepath.Base(name) || strings.ContainsAny(name, `/\`) || name == "." || name == ".." {
		return "", fmt.Errorf("invalid output file name %q", name)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	p := filepath.Join(dir, name)
	tmp, err := os.CreateTemp(dir, name+".*.tmp")
	if err != nil {
		return "", err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return "", err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		return "", err
	}
	if err := os.Rename(tmp.Name(), p); err != nil {
		os.Remove(tmp.Name())
		return "", err
	}
	return p, nil
}
