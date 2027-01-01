// Package scenario loads structured YAML attack scenarios. Scenarios are data
// handed to the agent inside an XML-tagged user message — never spliced into
// the system prompt — so a scenario file cannot change how the agent behaves,
// only what it generates.
package scenario

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

// MaxFileBytes bounds scenario files; real ones are a few KB.
const MaxFileBytes = 256 << 10

var (
	fileNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,80}\.ya?ml$`)
	mitreRe    = regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)
	actorTypes = map[string]bool{"external": true, "insider": true, "compromised_account": true}
)

type Step struct {
	StepNumber         int      `yaml:"step_number" json:"step_number"`
	Description        string   `yaml:"description" json:"description"`
	MitreTechnique     string   `yaml:"mitre_technique,omitempty" json:"mitre_technique,omitempty"`
	MitreTactic        string   `yaml:"mitre_tactic,omitempty" json:"mitre_tactic,omitempty"`
	Actor              string   `yaml:"actor" json:"actor"`
	Target             string   `yaml:"target,omitempty" json:"target,omitempty"`
	TablesAffected     []string `yaml:"tables_affected,omitempty" json:"tables_affected,omitempty"`
	TimeOffsetMinutes  int      `yaml:"time_offset_minutes" json:"time_offset_minutes"`
	RequiresCMDBEntity *bool    `yaml:"requires_cmdb_entity,omitempty" json:"requires_cmdb_entity,omitempty"`
}

type Scenario struct {
	Name                string   `yaml:"name" json:"name"`
	Description         string   `yaml:"description" json:"description"`
	MitreTechniques     []string `yaml:"mitre_techniques" json:"mitre_techniques"`
	ActorType           string   `yaml:"actor_type,omitempty" json:"actor_type,omitempty"`
	InitialAccessVector string   `yaml:"initial_access_vector,omitempty" json:"initial_access_vector,omitempty"`
	StartTime           string   `yaml:"start_time,omitempty" json:"start_time,omitempty"`
	DurationHours       int      `yaml:"duration_hours,omitempty" json:"duration_hours,omitempty"`
	BAURatio            *float64 `yaml:"bau_ratio,omitempty" json:"bau_ratio,omitempty"`
	TargetUsers         []string `yaml:"target_users,omitempty" json:"target_users,omitempty"`
	TargetDevices       []string `yaml:"target_devices,omitempty" json:"target_devices,omitempty"`
	Steps               []Step   `yaml:"steps,omitempty" json:"steps,omitempty"`
}

// Example is a scenario file listed in the UI.
type Example struct {
	File        string `json:"file"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Steps       int    `json:"steps"`
}

// Parse decodes YAML strictly (unknown keys are errors) and validates it.
func Parse(b []byte) (*Scenario, error) {
	if len(b) > MaxFileBytes {
		return nil, errors.New("scenario exceeds 256 KB")
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	var s Scenario
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("scenario YAML invalid: %w", err)
	}
	return &s, s.Validate()
}

func (s *Scenario) Validate() error {
	var errs []error
	if strings.TrimSpace(s.Name) == "" {
		errs = append(errs, errors.New("name is required"))
	}
	if strings.TrimSpace(s.Description) == "" {
		errs = append(errs, errors.New("description is required"))
	}
	if s.ActorType != "" && !actorTypes[s.ActorType] {
		errs = append(errs, fmt.Errorf("actor_type must be external|insider|compromised_account, got %q", s.ActorType))
	}
	if s.BAURatio != nil && (*s.BAURatio < 0 || *s.BAURatio > 1) {
		errs = append(errs, fmt.Errorf("bau_ratio must be within [0,1], got %v", *s.BAURatio))
	}
	if s.DurationHours < 0 || s.DurationHours > 24*30 {
		errs = append(errs, errors.New("duration_hours must be between 0 and 720"))
	}
	for _, t := range s.MitreTechniques {
		if !mitreRe.MatchString(t) {
			errs = append(errs, fmt.Errorf("mitre technique %q is not of the form T1234 or T1234.001", t))
		}
	}
	seen := map[int]bool{}
	for _, st := range s.Steps {
		if seen[st.StepNumber] {
			errs = append(errs, fmt.Errorf("duplicate step_number %d", st.StepNumber))
		}
		seen[st.StepNumber] = true
		if st.MitreTechnique != "" && !mitreRe.MatchString(st.MitreTechnique) {
			errs = append(errs, fmt.Errorf("step %d mitre_technique %q is malformed", st.StepNumber, st.MitreTechnique))
		}
		if st.TimeOffsetMinutes < 0 {
			errs = append(errs, fmt.Errorf("step %d time_offset_minutes must be >= 0", st.StepNumber))
		}
	}
	return errors.Join(errs...)
}

// Library serves example scenarios from one directory. File names are
// allowlisted by regex and resolved inside the directory, so a request for
// "../../.env" can never escape it.
type Library struct{ Dir string }

func (l Library) resolve(name string) (string, error) {
	if !fileNameRe.MatchString(name) {
		return "", errors.New("invalid scenario file name")
	}
	root, err := filepath.Abs(l.Dir)
	if err != nil {
		return "", err
	}
	p := filepath.Join(root, name)
	rel, err := filepath.Rel(root, p)
	if err != nil || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		return "", errors.New("invalid scenario path")
	}
	fi, err := os.Lstat(p)
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() {
		return "", errors.New("scenario is not a regular file")
	}
	if fi.Size() > MaxFileBytes {
		return "", errors.New("scenario exceeds 256 KB")
	}
	return p, nil
}

// Read returns the raw YAML and its parsed form.
func (l Library) Read(name string) (string, *Scenario, error) {
	p, err := l.resolve(name)
	if err != nil {
		return "", nil, err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return "", nil, err
	}
	s, err := Parse(b)
	if err != nil {
		return "", nil, err
	}
	return string(b), s, nil
}

// List returns every valid example, skipping (not failing on) broken files.
func (l Library) List() []Example {
	entries, err := os.ReadDir(l.Dir)
	if err != nil {
		return nil
	}
	var out []Example
	for _, e := range entries {
		if e.IsDir() || !fileNameRe.MatchString(e.Name()) {
			continue
		}
		_, s, err := l.Read(e.Name())
		if err != nil {
			continue
		}
		out = append(out, Example{File: e.Name(), Name: s.Name, Description: strings.TrimSpace(s.Description), Steps: len(s.Steps)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].File < out[j].File })
	return out
}
