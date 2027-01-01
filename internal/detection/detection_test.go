package detection

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestJudge(t *testing.T) {
	n := func(i int) *int { return &i }
	for _, c := range []struct {
		name     string
		baseline *int
		matches  int
		want     string
	}{
		{"new matches", n(0), 2, Fired},
		{"more matches", n(3), 4, Fired},
		{"same matches prove nothing", n(3), 3, Inconclusive},
		{"fewer matches prove nothing", n(3), 1, Inconclusive},
		{"unknown baseline", nil, 5, Inconclusive},
		{"none", n(0), 0, Missed},
		{"none, unknown baseline", nil, 0, Missed},
	} {
		if got := Judge(c.baseline, c.matches); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

func TestMentionsAndTables(t *testing.T) {
	if got := Mentions("syn-0034 or FP-0001, FP-0001 again, FP-12"); !reflect.DeepEqual(got, []string{"SYN-0034", "FP-0001", "FP-12"}) {
		t.Errorf("mentions: %v", got)
	}
	if got := Mentions("encoded PowerShell"); got != nil {
		t.Errorf("free text: %v", got)
	}
	r := Rule{Query: "let p = DeviceProcessEvents | where x; p | join DeviceNetworkEvents on DeviceId"}
	known := []string{"DeviceProcessEvents", "DeviceNetworkEvents", "DeviceEvents", "Device"}
	if got := r.Tables(known); !reflect.DeepEqual(got, []string{"DeviceNetworkEvents", "DeviceProcessEvents"}) {
		t.Errorf("tables: %v", got)
	}
}

func TestExpected(t *testing.T) {
	for text, want := range map[string][]string{
		"SYN-0001":                          {"SYN-0001"},
		"SYN-0001 encoded PowerShell":       {"SYN-0001"},
		"SYN-0001, FP-0002 and FP-0003: x":  {"SYN-0001", "FP-0002", "FP-0003"},
		"SYN-0001 (unlike SYN-0002)":        {"SYN-0001"},
		"No rule exists; SYN-0010 only ...": nil,
		"":                                  nil,
	} {
		if got := Expected(text); !reflect.DeepEqual(got, want) {
			t.Errorf("%q: %v, want %v", text, got, want)
		}
	}
}

func TestIndexRejectsUnsafeIDs(t *testing.T) {
	for _, id := range []string{"", "../users", "FP-1", "FP-0001/x"} {
		if _, err := Index([]Rule{{ID: id}}); err == nil {
			t.Errorf("id %q accepted", id)
		}
	}
	if _, err := Index(nil); err == nil {
		t.Error("empty list accepted")
	}
}

func TestStoreCache(t *testing.T) {
	p := filepath.Join(t.TempDir(), "d", "rules.json")
	rules, err := Index([]Rule{{ID: "SYN-0001", Name: "n", Query: "T"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := NewStore(p).Replace(rules, time.Now()); err != nil {
		t.Fatal(err)
	}
	c := NewStore(p).Current()
	if c == nil || c.Source != "cache" || c.Rules["SYN-0001"].Query != "T" {
		t.Fatalf("cache: %+v", c)
	}
	if err := os.WriteFile(p, []byte(`{"rules":{"SYN-0001":{"id":"../x"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if NewStore(p).Current() != nil {
		t.Error("tampered cache accepted")
	}
}
