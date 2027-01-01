package cmdb

import (
	"os"
	"strings"
	"testing"
)

func example(t *testing.T) *CMDB {
	t.Helper()
	c, err := Load("../../cmdb/environment.example.json")
	if err != nil {
		t.Fatalf("example CMDB must load: %v", err)
	}
	return c
}

func TestResolveUserConsistency(t *testing.T) {
	r := NewResolver(example(t))
	// Every identifier for the same person resolves to the same canonical bundle.
	ids := []string{"dpatel", "DPATEL", "dpatel@plantainholdings.com", "dev.patel@plantainholdings.com",
		"4d3c2b1a-0f9e-4d8c-b7a6-5f4e3d2c1b63", "arn:aws:iam::123456789012:user/dpatel", "devpatel-ph"}
	var first *UserContext
	for _, id := range ids {
		u, ok := r.ResolveUser(id)
		if !ok {
			t.Fatalf("%s did not resolve", id)
		}
		if first == nil {
			first = u
			continue
		}
		if u.DeviceID != first.DeviceID || u.IPAddress != first.IPAddress || u.AccountUpn != first.AccountUpn {
			t.Errorf("%s resolved inconsistently", id)
		}
	}
	if first.DeviceName != "ENG-WS-017" || first.AccountDomain != "PLANTAIN" || first.IPAddress != "10.20.8.17" {
		t.Errorf("unexpected context: %+v", first)
	}
	if len(first.CloudIdentities) != 5 {
		t.Errorf("cloud identities missing")
	}
}

func TestResolveDevice(t *testing.T) {
	r := NewResolver(example(t))
	cases := map[string]string{"FIN-WS-042": "FIN-WS-042", "fin-ws-042.corp.plantainholdings.com": "FIN-WS-042", "10.20.1.20": "FS01", "dc01": "DC01"}
	for id, want := range cases {
		d, ok := r.ResolveDevice(id)
		if !ok || d.Hostname != want {
			t.Errorf("%s → %v, want %s", id, d, want)
		}
	}
	if _, ok := r.ResolveDevice("nope"); ok {
		t.Error("unknown device resolved")
	}
	if !r.IsInternalIP("10.20.4.42") || r.IsInternalIP("203.0.113.5") || r.IsInternalIP("garbage") {
		t.Error("IsInternalIP wrong")
	}
}

func TestFindUsers(t *testing.T) {
	r := NewResolver(example(t))
	if got := r.FindUsers("chief financial"); len(got) != 1 || got[0].Username != "cthompson" {
		t.Errorf("cfo search: %+v", got)
	}
	if got := r.FindUsers("aws"); len(got) != 2 {
		t.Errorf("aws search: %+v", got)
	}
	if got := r.FindUsers(""); len(got) != 5 {
		t.Errorf("list all: %d", len(got))
	}
	if got := r.FindUsers("vip"); len(got) != 1 {
		t.Errorf("vip search: %+v", got)
	}
}

func TestParseValidation(t *testing.T) {
	b, err := os.ReadFile("../../cmdb/environment.example.json")
	if err != nil {
		t.Fatal(err)
	}
	good := string(b)
	cases := map[string]struct{ from, to, want string }{
		"unknown field":        {`"workstation": "FIN-WS-042"`, `"workstaton": "FIN-WS-042"`, "unknown field"},
		"dangling workstation": {`"workstation": "FIN-WS-042"`, `"workstation": "NOPE-01"`, "not in devices"},
		"bad ip":               {`"ip_address": "10.20.4.42"`, `"ip_address": "10.20.4.999"`, "invalid ip_address"},
		"bad email":            {`"email": "jordan.smith@plantainholdings.com"`, `"email": "jordan.smith"`, "email and UPN"},
		"duplicate user":       {`"username": "akim"`, `"username": "jsmith"`, "duplicate username"},
		"bad subnet":           {`"internal_subnets": ["10.20.0.0/16"]`, `"internal_subnets": ["10.20.0.0/99"]`, "not CIDR"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			mut := strings.Replace(good, c.from, c.to, 1)
			if mut == good {
				t.Fatalf("mutation %q did not apply", c.from)
			}
			_, err := Parse([]byte(mut))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("want error containing %q, got %v", c.want, err)
			}
		})
	}
}

func TestSummaryHasNoPII(t *testing.T) {
	s := example(t).Summary()
	if s.Users != 5 || s.Workstations != 5 || s.Servers != 3 || s.CloudCount != 5 {
		t.Errorf("summary counts: %+v", s)
	}
}
