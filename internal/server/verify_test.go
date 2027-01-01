package server

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/riccithesecond/logforge/internal/detection"
	"github.com/riccithesecond/logforge/internal/fpclient"
	"github.com/riccithesecond/logforge/internal/session"
)

func detEnv(t *testing.T, expected ...string) (*env, string) {
	t.Helper()
	e := newEnv(t)
	id := createSession(t, e)
	e.do(t, "POST", "/api/sessions/"+id+"/messages", `{"text":"go"}`, nil)
	waitIdle(t, e, id)
	sess, err := e.srv.store.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	sess.Lock()
	sess.Plan = &session.Plan{Name: "p", Steps: []session.PlanStep{{StepID: "1", ExpectedDetections: expected}}}
	sess.Unlock()
	proc := "DeviceProcessEvents | where Timestamp > ago(1h)"
	for _, rid := range []string{"SYN-0001", "SYN-0002", "SYN-0003", "SYN-0004", "SYN-0005"} {
		e.fp.rules = append(e.fp.rules, detection.Rule{ID: rid, Name: rid, Query: proc, Enabled: true})
	}
	other := "AWSCloudTrail"
	if _, ok := e.srv.schemas.Current().Tables[other]; !ok {
		t.Fatalf("test schema lacks %s: %v", other, e.srv.schemas.Current().Names())
	}
	e.fp.rules = append(e.fp.rules, detection.Rule{ID: "SYN-0006", Name: "cloud", Query: other + " | take 1", Enabled: true})
	return e, id
}

func results(t *testing.T, e *env, id string) map[string]session.DetectionResult {
	t.Helper()
	out := map[string]session.DetectionResult{}
	for _, r := range decodeJSON[session.View](t, e.do(t, "GET", "/api/sessions/"+id, "", nil)).Detections {
		k := r.RuleID
		if k == "" {
			k = r.Name
		}
		out[k] = r
	}
	return out
}

func TestShipTestsExpectedDetections(t *testing.T) {
	e, id := detEnv(t, "SYN-0001 encoded powershell", "SYN-0002", "SYN-0003", "SYN-0004", "SYN-0005", "SYN-0006", "FP-9999", "odd parent process")
	badQuery := &fpclient.StatusError{StatusCode: 400, Detail: "Query execution failed. Check syntax and column names."}
	timeout := &fpclient.StatusError{StatusCode: 400, Detail: "Query timed out. Reduce the time range or add more filters."}
	e.fp.matches = func(rid string, up bool) (int, error) {
		switch rid {
		case "SYN-0001": // empty table: the view does not exist until data lands
			if !up {
				return 0, badQuery
			}
			return 1, nil
		case "SYN-0002": // already matching before the ship
			return 5, nil
		case "SYN-0003":
			return 0, nil
		case "SYN-0004": // a baseline timeout says nothing about matches
			if !up {
				return 0, timeout
			}
			return 2, nil
		case "SYN-0005":
			if up {
				return 0, errors.New("connection reset")
			}
			return 0, nil
		}
		t.Errorf("%s must not be tested", rid)
		return 0, nil
	}
	if w := e.do(t, "POST", "/api/sessions/"+id+"/ship", `{"tables":[]}`, nil); w.Code != 200 {
		t.Fatalf("a failing rule test must not fail the ship: %d %s", w.Code, w.Body)
	}
	got := results(t, e, id)
	for rid, want := range map[string]string{
		"SYN-0001": detection.Fired, "SYN-0002": detection.Inconclusive, "SYN-0003": detection.Missed,
		"SYN-0004": detection.Inconclusive, "SYN-0005": detection.Errored, "SYN-0006": detection.Untested,
		"FP-9999": detection.Errored, "odd parent process": detection.NoRule,
	} {
		if got[rid].Status != want {
			t.Errorf("%s: %+v, want %s", rid, got[rid], want)
		}
	}
	if d := got["SYN-0003"].Detail; d != "the rows were stored but the rule did not match them" {
		t.Errorf("miss reason: %q", d)
	}
}

func TestBrokenRuleIsNotBlamedOnEmptyTables(t *testing.T) {
	e, id := detEnv(t, "SYN-0001", "SYN-0007", "no rule here; SYN-0002 needs more steps")
	e.fp.rules = append(e.fp.rules, detection.Rule{ID: "SYN-0007", Name: "join", Query: "DeviceProcessEvents | join AWSCloudTrail on X"})
	e.fp.matches = func(rid string, _ bool) (int, error) {
		if rid == "SYN-0002" {
			t.Error("a rule mentioned in passing was tested")
		}
		return 0, &fpclient.StatusError{StatusCode: 400, Detail: "Query execution failed. Check syntax and column names."}
	}
	e.do(t, "POST", "/api/sessions/"+id+"/ship", `{}`, nil)
	got := results(t, e, id)
	if r := got["SYN-0001"]; r.Status != detection.Errored || !strings.Contains(r.Detail, "can never fire") {
		t.Errorf("broken rule: %+v", r)
	}
	if r := got["SYN-0007"]; !strings.HasSuffix(r.Detail, "no data yet in AWSCloudTrail") {
		t.Errorf("empty table: %+v", r)
	}
}

func TestVerifyReusesBaselineUntilRuleChanges(t *testing.T) {
	e, id := detEnv(t, "SYN-0001")
	path := "/api/sessions/" + id + "/verify"
	if w := e.do(t, "POST", path, `{}`, nil); w.Code != 409 {
		t.Errorf("verify before shipping: %d", w.Code)
	}
	n := 0
	e.fp.matches = func(string, bool) (int, error) { return n, nil }
	e.do(t, "POST", "/api/sessions/"+id+"/ship", `{}`, nil)
	if r := results(t, e, id)["SYN-0001"]; r.Status != detection.Missed {
		t.Fatalf("%+v", r)
	}
	n = 2
	if w := e.do(t, "POST", path, `{}`, nil); w.Code != 200 {
		t.Fatalf("verify: %d %s", w.Code, w.Body)
	}
	if r := results(t, e, id)["SYN-0001"]; r.Status != detection.Fired {
		t.Errorf("same query, new matches: %+v", r)
	}
	e.fp.rules[0].Query += " | where true"
	e.do(t, "POST", path, `{}`, nil)
	if r := results(t, e, id)["SYN-0001"]; r.Status != detection.Inconclusive || r.Baseline != nil {
		t.Errorf("an edited rule must not reuse the old baseline: %+v", r)
	}

	e.srv.beginFP(id)
	for _, p := range []string{path, "/api/sessions/" + id + "/ship"} {
		if w := e.do(t, "POST", p, `{}`, nil); w.Code != 409 {
			t.Errorf("%s while busy: %d", p, w.Code)
		}
	}
	e.srv.endFP(id)
}

func TestExplainMisses(t *testing.T) {
	e, id := detEnv(t, "SYN-0001")
	sess, _ := e.srv.store.Get(id)
	cat := e.srv.schemas.Current()
	base := session.DetectionResult{RuleID: "SYN-0001", Status: detection.Missed, Tables: []string{"DeviceProcessEvents"}}
	for _, c := range []struct {
		name  string
		ship  session.ShipRecord
		table string
		at    time.Time
		want  string
	}{
		{"never generated", session.ShipRecord{}, "AWSCloudTrail", now, "this session has no malicious rows in AWSCloudTrail"},
		{"never shipped", session.ShipRecord{}, "DeviceProcessEvents", now, "not shipped: DeviceProcessEvents"},
		{"dropped", session.ShipRecord{Table: "DeviceProcessEvents", Rows: 2, Written: 1, OK: true}, "DeviceProcessEvents", now, "rows were dropped at ingest: DeviceProcessEvents (1 of 2 rows stored)"},
		{"too old", session.ShipRecord{Table: "DeviceProcessEvents", Rows: 2, Written: 2, OK: true}, "DeviceProcessEvents", now.Add(3 * time.Hour), "the attack is more than an hour old, outside ago(1h); re-anchor and ship again"},
	} {
		r := base
		r.Tables = []string{c.table}
		rs := []session.DetectionResult{r}
		sess.Ships = []session.ShipRecord{c.ship}
		explainMisses(rs, sess, cat, c.at)
		if rs[0].Detail != c.want {
			t.Errorf("%s: %q", c.name, rs[0].Detail)
		}
	}
}

func TestMergeKeepsEarlierResults(t *testing.T) {
	at := now
	prev := []session.DetectionResult{{RuleID: "A", Status: detection.Fired, TestedAt: &at}, {RuleID: "gone", Status: detection.Fired, TestedAt: &at}}
	out := mergeDetections([]session.DetectionResult{{RuleID: "A", Status: detection.Untested}, {RuleID: "B", Status: detection.Missed, TestedAt: &at}}, prev)
	if len(out) != 2 || out[0].Status != detection.Fired || out[1].Status != detection.Missed {
		t.Errorf("%+v", out)
	}
}
