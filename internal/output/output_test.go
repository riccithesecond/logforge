package output

import (
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanRows(t *testing.T) {
	cases := []struct {
		name    string
		row     map[string]any
		pattern string // "" = clean
	}{
		{"clean", map[string]any{"ProcessCommandLine": `powershell.exe -NoProfile -File C:\Scripts\backup.ps1`}, ""},
		{"script tag", map[string]any{"Url": "https://x/?q=<SCRIPT>alert(1)</script>"}, "<script"},
		{"javascript uri", map[string]any{"RemoteUrl": "JavaScript:alert(1)"}, "javascript:"},
		{"sql drop", map[string]any{"Q": "x'; DROP TABLE users"}, "'; drop"},
		{"or 1=1", map[string]any{"Q": "a' OR 1=1"}, "or 1=1"},
		{"path traversal unix", map[string]any{"FolderPath": "/var/www/../../etc/passwd"}, "../"},
		{"path traversal windows", map[string]any{"FolderPath": `C:\inetpub\..\..\Windows`}, `..\`},
		{"template", map[string]any{"UserAgent": "${jndi:ldap://x}"}, "${"},
		{"jinja", map[string]any{"Subject": "{{7*7}}"}, "{{"},
		{"nested json value", map[string]any{"AdditionalFields": map[string]any{"cmd": "<script>"}}, "<script"},
		{"nested json key", map[string]any{"AdditionalFields": map[string]any{"${x}": "v"}}, "${"},
		{"array element", map[string]any{"Tags": []any{"ok", "#{bad}"}}, "#{"},
		{"numbers ignored", map[string]any{"ProcessId": 1}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := ScanRows([]map[string]any{c.row}, 0)
			if c.pattern == "" {
				if len(f) != 0 {
					t.Fatalf("false positive: %+v", f)
				}
				return
			}
			if len(f) == 0 || f[0].Pattern != c.pattern {
				t.Fatalf("want %q, got %+v", c.pattern, f)
			}
		})
	}
}

func TestScanRowsLimitAndExcerpt(t *testing.T) {
	rows := make([]map[string]any, 100)
	for i := range rows {
		rows[i] = map[string]any{"x": strings.Repeat("a", 500) + "{{" + "\n" + strings.Repeat("b", 500)}
	}
	f := ScanRows(rows, 5)
	if len(f) != 5 {
		t.Fatalf("limit not applied: %d", len(f))
	}
	if len(f[0].Excerpt) > 70 || strings.Contains(f[0].Excerpt, "\n") {
		t.Errorf("excerpt not bounded/sanitised: %q", f[0].Excerpt)
	}
}

func TestNDJSONGzipRoundTrip(t *testing.T) {
	rows := []map[string]any{{"b": "<&>", "a": 1}, {"a": 2}}
	gz, err := NDJSONGzip(rows)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(zr)
	want := "{\"a\":1,\"b\":\"<&>\"}\n{\"a\":2}\n"
	if string(b) != want {
		t.Errorf("got %q want %q (keys sorted, HTML not escaped)", b, want)
	}
}

func TestWriteAtomicRejectsTraversal(t *testing.T) {
	dir := t.TempDir()
	for _, bad := range []string{"../x", `..\x`, "a/b", "..", ""} {
		if _, err := WriteAtomic(dir, bad, []byte("x")); err == nil {
			t.Errorf("%q should be rejected", bad)
		}
	}
	p, err := WriteAtomic(dir, "ok.json", []byte("x"))
	if err != nil || filepath.Dir(p) != dir {
		t.Fatalf("write failed: %v", err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Errorf("temp files left behind: %v", entries)
	}
}
