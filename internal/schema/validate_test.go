package schema

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

func catalog(t *testing.T) map[string]*Table {
	t.Helper()
	b, err := os.ReadFile("testdata/tables.json")
	if err != nil {
		t.Fatal(err)
	}
	tables, err := ParseTables(b)
	if err != nil {
		t.Fatal(err)
	}
	return tables
}

// decode mimics how rows arrive from the model: JSON with UseNumber.
func decode(t *testing.T, s string) map[string]any {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestValidateRows(t *testing.T) {
	tables := catalog(t)
	proc := `"DeviceId":"d1","DeviceName":"ws1","ActionType":"ProcessCreated"`
	cases := []struct {
		name  string
		table string
		row   string
		want  []string // substrings expected in problems; empty = valid
	}{
		{"valid defender row", "DeviceProcessEvents", `{"Timestamp":"2026-12-31T11:00:00Z",` + proc + `,"ProcessId":42}`, nil},
		{"ReportId auto-filled", "DeviceProcessEvents", `{"Timestamp":"2026-12-31T11:00:00.123Z",` + proc + `}`, nil},
		{"case-sensitive column", "DeviceProcessEvents", `{"Timestamp":"2026-12-31T11:00:00Z",` + proc + `,"devicename":"x"}`, []string{"unknown columns", "did you mean DeviceName"}},
		{"unknown column", "DeviceProcessEvents", `{"Timestamp":"2026-12-31T11:00:00Z",` + proc + `,"Bogus":1}`, []string{"unknown columns: Bogus"}},
		{"missing required", "DeviceProcessEvents", `{"Timestamp":"2026-12-31T11:00:00Z","DeviceName":"ws1","ActionType":"ProcessCreated"}`, []string{"missing required columns: DeviceId"}},
		{"null required", "DeviceProcessEvents", `{"Timestamp":"2026-12-31T11:00:00Z","DeviceId":null,"DeviceName":"ws1","ActionType":"ProcessCreated"}`, []string{"missing required columns: DeviceId"}},
		{"bad ActionType", "DeviceProcessEvents", `{"Timestamp":"2026-12-31T11:00:00Z","DeviceId":"d","DeviceName":"w","ActionType":"ProcessStarted"}`, []string{`ActionType "ProcessStarted" is not in this table's enum`}},
		{"non-UTC offset", "DeviceProcessEvents", `{"Timestamp":"2026-12-31T11:00:00+02:00",` + proc + `}`, []string{"not UTC"}},
		{"not ISO", "DeviceProcessEvents", `{"Timestamp":"12/31/2026 11:00",` + proc + `}`, []string{"not ISO-8601"}},
		{"future time", "DeviceProcessEvents", `{"Timestamp":"2027-01-01T00:00:00Z",` + proc + `}`, []string{"in the future"}},
		{"int as string", "DeviceProcessEvents", `{"Timestamp":"2026-12-31T11:00:00Z",` + proc + `,"ProcessId":"42"}`, []string{"ProcessId should be an integer"}},
		{"int as float", "DeviceProcessEvents", `{"Timestamp":"2026-12-31T11:00:00Z",` + proc + `,"ProcessId":4.5}`, []string{"ProcessId should be an integer"}},
		{"json column object ok", "DeviceProcessEvents", `{"Timestamp":"2026-12-31T11:00:00Z",` + proc + `,"AdditionalFields":{"a":1}}`, nil},
		{"json column bad string", "DeviceProcessEvents", `{"Timestamp":"2026-12-31T11:00:00Z",` + proc + `,"AdditionalFields":"{oops"}`, []string{"AdditionalFields should be a JSON object"}},
		{"sentinel table uses TimeGenerated", "AWSCloudTrail", `{"TimeGenerated":"2026-12-31T11:00:00Z","EventName":"CreateUser","EventSource":"iam.amazonaws.com"}`, nil},
		{"sentinel table missing time", "AWSCloudTrail", `{"EventName":"CreateUser","EventSource":"iam.amazonaws.com"}`, []string{"missing required columns: TimeGenerated"}},
		{"no ActionType enum on sentinel", "AWSCloudTrail", `{"TimeGenerated":"2026-12-31T11:00:00Z","EventName":"Anything","EventSource":"s3.amazonaws.com"}`, nil},
		{"numeric text column must be string", "AWSCloudTrail", `{"TimeGenerated":"2026-12-31T11:00:00Z","EventName":"x","EventSource":"y","SrcPort":443}`, []string{"SrcPort should be a string"}},
		{"numeric text column as string ok", "AWSCloudTrail", `{"TimeGenerated":"2026-12-31T11:00:00Z","EventName":"x","EventSource":"y","SrcPort":"443"}`, nil},
		{"object in STRING column is serialised server-side", "AWSCloudTrail", `{"TimeGenerated":"2026-12-31T11:00:00Z","EventName":"x","EventSource":"y","ErrorCode":{"a":1}}`, nil},
		{"bool in STRING column rejected", "AWSCloudTrail", `{"TimeGenerated":"2026-12-31T11:00:00Z","EventName":"x","EventSource":"y","ErrorCode":true}`, []string{"ErrorCode should be a string"}},
		{"double accepts int and float", "AWSCloudTrail", `{"TimeGenerated":"2026-12-31T11:00:00Z","EventName":"x","EventSource":"y","Score":7}`, nil},
		{"double rejects string", "AWSCloudTrail", `{"TimeGenerated":"2026-12-31T11:00:00Z","EventName":"x","EventSource":"y","Score":"7"}`, []string{"Score should be a number"}},
		{"boolean", "AWSCloudTrail", `{"TimeGenerated":"2026-12-31T11:00:00Z","EventName":"x","EventSource":"y","ReadOnly":"true"}`, []string{"ReadOnly should be a boolean"}},
		{"string array", "AWSCloudTrail", `{"TimeGenerated":"2026-12-31T11:00:00Z","EventName":"x","EventSource":"y","Tags":["a",1]}`, []string{"Tags should be an array of strings"}},
		{"custom _CL table", "GitHubAuditLogsV2_CL", `{"TimeGenerated":"2026-12-31T11:00:00Z","Action":"protected_branch.destroy","ActorId":123456}`, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			errs := ValidateRows(tables[c.table], []map[string]any{decode(t, c.row)}, now)
			if len(c.want) == 0 {
				if len(errs) != 0 {
					t.Fatalf("expected valid, got %v", errs)
				}
				return
			}
			if len(errs) != 1 {
				t.Fatalf("expected one row error, got %v", errs)
			}
			joined := errs[0].String()
			for _, w := range c.want {
				if !strings.Contains(joined, w) {
					t.Errorf("problems %q missing %q", joined, w)
				}
			}
		})
	}
}

func TestParseTablesRejectsBadShapes(t *testing.T) {
	for name, body := range map[string]string{
		"array":         `[{"name":"X"}]`,
		"empty":         `{}`,
		"name mismatch": `{"A":{"name":"B","columns":[{"name":"x","type":"STRING"}]}}`,
		"no columns":    `{"A":{"name":"A","columns":[]}}`,
		"null table":    `{"A":null}`,
	} {
		if _, err := ParseTables([]byte(body)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestEventFieldAndTimeColumn(t *testing.T) {
	tables := catalog(t)
	for table, want := range map[string]string{"DeviceProcessEvents": "ActionType", "AWSCloudTrail": "EventName", "GitHubAuditLogsV2_CL": "Action"} {
		if got := tables[table].EventField(); got != want {
			t.Errorf("%s event field = %s, want %s", table, got, want)
		}
	}
	legacy := &Table{Columns: []Column{{Name: "TimeGenerated"}}}
	if legacy.EffectiveTimeColumn() != "TimeGenerated" {
		t.Error("time column fallback failed")
	}
}

func TestStoreCacheRoundTrip(t *testing.T) {
	p := t.TempDir() + "/cache.json"
	s := NewStore(p)
	if s.Current() != nil {
		t.Fatal("empty store should have no catalogue")
	}
	if err := s.Replace(catalog(t), now); err != nil {
		t.Fatal(err)
	}
	s2 := NewStore(p)
	c := s2.Current()
	if c == nil || c.Source != "cache" || len(c.Tables) != 3 {
		t.Fatalf("cache not reloaded: %+v", c)
	}
}
