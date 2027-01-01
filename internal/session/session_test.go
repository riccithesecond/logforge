package session

import (
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/riccithesecond/logforge/internal/schema"
)

var now = time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

func cat(t *testing.T) *schema.Catalog {
	b, err := os.ReadFile("../schema/testdata/tables.json")
	if err != nil {
		t.Fatal(err)
	}
	tables, err := schema.ParseTables(b)
	if err != nil {
		t.Fatal(err)
	}
	return &schema.Catalog{Tables: tables}
}

func sample() *Session {
	s := New("t", DefaultSettings(), now)
	s.Tables["DeviceProcessEvents"] = &TableData{Rows: []Row{
		{Kind: KindBAU, Data: map[string]any{"Timestamp": "2026-12-30T09:00:00Z", "ActionType": "ProcessCreated", "DeviceName": "ws1", "ProcessId": json.Number("4242")}},
		{Kind: KindMalicious, Step: "1", Data: map[string]any{"Timestamp": "2026-12-30T10:00:00Z", "ActionType": "ProcessCreated", "DeviceName": "ws1", "ProcessCommandLine": "powershell -enc AAA"}},
	}}
	s.Tables["AWSCloudTrail"] = &TableData{Rows: []Row{
		{Kind: KindMalicious, Step: "2", Data: map[string]any{"TimeGenerated": "2026-12-30T10:30:00Z", "EventName": "CreateUser", "UserIdentityArn": "arn:aws:iam::1:user/x"}},
	}}
	s.Plan = &Plan{Name: "p", MitreTechniques: []string{"T1059.001"}, Steps: []PlanStep{{StepID: "1", MitreTechnique: "T1136.003", ExpectedDetections: []string{"FP-0001"}}}}
	return s
}

func TestStoreRoundTripPreservesIntegers(t *testing.T) {
	dir := t.TempDir()
	lg := slog.New(slog.NewTextHandler(io.Discard, nil))
	st, err := OpenStore(dir, lg)
	if err != nil {
		t.Fatal(err)
	}
	s := sample()
	s.Status = StatusRunning
	s.History = append(s.History, json.RawMessage(`{"role":"user","content":[{"type":"text","text":"hi"}]}`))
	if err := st.Put(s); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dir, "garbage.json"), []byte("{"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "0123456789abcdef.json"), []byte("{not json"), 0o600)
	st2, err := OpenStore(dir, lg)
	if err != nil {
		t.Fatal(err)
	}
	got, err := st2.Get(s.ID)
	if err != nil {
		t.Fatal(err)
	}
	if n, ok := got.Tables["DeviceProcessEvents"].Rows[0].Data["ProcessId"].(json.Number); !ok || n.String() != "4242" {
		t.Errorf("integer column not preserved: %#v", got.Tables["DeviceProcessEvents"].Rows[0].Data["ProcessId"])
	}
	if got.Status != StatusIdle {
		t.Error("a session running at shutdown must reload as idle")
	}
	if string(got.History[0]) != string(s.History[0]) {
		t.Error("history bytes changed on round trip")
	}
	if len(st2.List()) != 1 {
		t.Error("corrupt files should be skipped")
	}
	for _, bad := range []string{"../x", "ABCDEF0123456789", ""} {
		if _, err := st2.Get(bad); err == nil {
			t.Errorf("Get(%q) should fail", bad)
		}
	}
	if err := st2.Delete(s.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, s.ID+".json")); !os.IsNotExist(err) {
		t.Error("session file not deleted")
	}
}

func TestManifestAndTimeline(t *testing.T) {
	s := sample()
	m := s.BuildManifest(cat(t), now)
	if len(m.AttackTimeline) != 2 || m.AttackTimeline[0].Table != "DeviceProcessEvents" || m.AttackTimeline[1].ActionType != "CreateUser" {
		t.Errorf("timeline: %+v", m.AttackTimeline)
	}
	if mt := m.Tables["AWSCloudTrail"]; mt.TimeColumn != "TimeGenerated" || mt.Malicious != 1 {
		t.Errorf("manifest table: %+v", mt)
	}
	if len(m.MitreTechniques) != 2 || m.ExpectedDetections[0] != "FP-0001" {
		t.Errorf("techniques/detections: %v %v", m.MitreTechniques, m.ExpectedDetections)
	}
}

func TestReanchorPreservesSpacing(t *testing.T) {
	s := sample()
	c := cat(t)
	if _, err := s.Reanchor(c, 10, now); err != nil {
		t.Fatal(err)
	}
	tl := s.Timeline(c)
	last, _ := schema.ParseUTC(tl[len(tl)-1].Time)
	firstMal, _ := schema.ParseUTC(tl[0].Time)
	if !last.Equal(now.Add(-10 * time.Minute)) {
		t.Errorf("last malicious = %s", last)
	}
	if last.Sub(firstMal) != 30*time.Minute {
		t.Errorf("spacing changed: %s", last.Sub(firstMal))
	}
	bau, _ := schema.ParseUTC(s.Tables["DeviceProcessEvents"].Rows[0].Data["Timestamp"].(string))
	if firstMal.Sub(bau) != time.Hour {
		t.Error("BAU row not shifted with the attack")
	}
	if s.Tables["DeviceProcessEvents"].Validated {
		t.Error("reanchor must clear validation")
	}
	empty := New("e", DefaultSettings(), now)
	if _, err := empty.Reanchor(c, 0, now); err == nil {
		t.Error("reanchor without malicious rows should fail")
	}
}

func TestRowSummary(t *testing.T) {
	got := RowSummary("OktaSystemLogs", map[string]any{"EventOriginalType": "user.session.start", "ActorUsername": "jsmith"})
	if got != "OktaSystemLogs user.session.start by jsmith" {
		t.Errorf("got %q", got)
	}
}
