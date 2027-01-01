package scenario

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExamplesAllValid(t *testing.T) {
	lib := Library{Dir: "../../scenarios/examples"}
	entries, _ := os.ReadDir(lib.Dir)
	list := lib.List()
	if len(list) == 0 || len(list) != len(entries) {
		t.Fatalf("every example must parse: listed %d of %d", len(list), len(entries))
	}
}

func TestLibraryPathSafety(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "ok.yaml"), []byte("name: a\ndescription: b\nmitre_techniques: [T1078]\n"), 0o600)
	_ = os.WriteFile(filepath.Join(filepath.Dir(dir), "secret.yaml"), []byte("name: s\ndescription: s\nmitre_techniques: []\n"), 0o600)
	lib := Library{Dir: dir}
	if _, _, err := lib.Read("ok.yaml"); err != nil {
		t.Fatalf("ok.yaml: %v", err)
	}
	for _, bad := range []string{"../secret.yaml", `..\secret.yaml`, "/etc/passwd", "OK.yaml", ".env", "a/b.yaml", "x.yaml\x00"} {
		if _, _, err := lib.Read(bad); err == nil {
			t.Errorf("%q must be rejected", bad)
		}
	}
}

func TestParseValidation(t *testing.T) {
	cases := map[string]string{
		"unknown key":  "name: a\ndescription: b\nmitre_techniques: []\nbogus: 1\n",
		"bad ratio":    "name: a\ndescription: b\nmitre_techniques: []\nbau_ratio: 1.5\n",
		"bad actor":    "name: a\ndescription: b\nmitre_techniques: []\nactor_type: alien\n",
		"bad mitre":    "name: a\ndescription: b\nmitre_techniques: [X1234]\n",
		"dup steps":    "name: a\ndescription: b\nmitre_techniques: []\nsteps:\n  - {step_number: 1, description: x, actor: a}\n  - {step_number: 1, description: y, actor: a}\n",
		"missing name": "description: b\nmitre_techniques: []\n",
	}
	for name, y := range cases {
		if _, err := Parse([]byte(y)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	if _, err := Parse([]byte(strings.Repeat("#", MaxFileBytes+1))); err == nil {
		t.Error("oversized scenario accepted")
	}
}
