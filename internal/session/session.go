// Package session holds the durable state of one chat-driven generation
// session: the exact Claude message history (append-only), the UI transcript,
// generated rows, the attack plan, coverage gaps and ship results.
//
// A Session is mutated by exactly one agent turn at a time (enforced by the
// server) and read concurrently by HTTP handlers, so every access goes through
// its mutex.
package session

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"sort"
	"sync"
	"time"
)

const (
	KindBAU       = "bau"
	KindMalicious = "malicious"

	StatusIdle    = "idle"
	StatusRunning = "running"
	StatusError   = "error"
)

var idRe = regexp.MustCompile(`^[a-f0-9]{16}$`)

// ValidID reports whether id has the shape NewID produces. Handlers check this
// before touching the filesystem so ids can never carry path segments.
func ValidID(id string) bool { return idRe.MatchString(id) }

// NewID returns 64 bits of crypto randomness, hex encoded.
func NewID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err) // crypto/rand failing means the OS is broken; nothing sane to do
	}
	return hex.EncodeToString(b[:])
}

// Settings are per-session generation knobs set from the UI.
type Settings struct {
	// BAUDays is how many days of benign baseline the timeline spans, ending now.
	BAUDays int `json:"bau_days"`
	// AttackWindowMinutes > 0 places every malicious event inside the last N
	// minutes so fried-plantains detections with ago(1h) windows fire right
	// after shipping. 0 lets the model place the attack anywhere in the span.
	AttackWindowMinutes int `json:"attack_window_minutes"`
	// BAURatio is the target fraction of benign rows.
	BAURatio float64 `json:"bau_ratio"`
	// Effort overrides LOGFORGE_EFFORT for this session ("" = server default).
	Effort string `json:"effort"`
}

func DefaultSettings() Settings {
	return Settings{BAUDays: 1, AttackWindowMinutes: 45, BAURatio: 0.9}
}

// Row is one generated log row with logforge-only metadata kept outside Data
// so it is never shipped.
type Row struct {
	Kind string         `json:"kind"`
	Step string         `json:"step,omitempty"`
	Data map[string]any `json:"data"`
}

type Validation struct {
	At         time.Time `json:"at"`
	RowCount   int       `json:"row_count"`
	ErrorCount int       `json:"error_count"`
	Sample     []string  `json:"sample,omitempty"`
}

type TableData struct {
	Rows []Row `json:"rows"`
	// Validated is cleared whenever rows change, so finalize can insist every
	// table was validated after its last edit.
	Validated      bool        `json:"validated"`
	LastValidation *Validation `json:"last_validation,omitempty"`
}

// Counts returns (bau, malicious).
func (t *TableData) Counts() (int, int) {
	b, m := 0, 0
	for _, r := range t.Rows {
		if r.Kind == KindMalicious {
			m++
		} else {
			b++
		}
	}
	return b, m
}

type PlanStep struct {
	StepID             string   `json:"step_id"`
	Description        string   `json:"description"`
	MitreTechnique     string   `json:"mitre_technique"`
	MitreTactic        string   `json:"mitre_tactic"`
	Actor              string   `json:"actor"`
	Target             string   `json:"target"`
	Tables             []string `json:"tables"`
	OffsetMinutes      int      `json:"offset_minutes"`
	ExpectedDetections []string `json:"expected_detections"`
}

type Plan struct {
	Name            string     `json:"name"`
	Summary         string     `json:"summary"`
	MitreTechniques []string   `json:"mitre_techniques"`
	AttackStart     string     `json:"attack_start"`
	Steps           []PlanStep `json:"steps"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

type Gap struct {
	ScenarioStep   string   `json:"scenario_step"`
	MitreTechnique string   `json:"mitre_technique"`
	MissingTable   string   `json:"missing_table"`
	MissingSource  string   `json:"missing_source"`
	SuggestedTools []string `json:"suggested_tools"`
	Impact         string   `json:"impact"`
}

type Finalization struct {
	Summary string    `json:"summary"`
	At      time.Time `json:"at"`
	RunID   string    `json:"run_id"`
	Files   []string  `json:"files"`
}

// ToolEntry is the transcript view of one tool call.
type ToolEntry struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Input   string `json:"input"` // truncated JSON for display
	Summary string `json:"summary"`
	IsError bool   `json:"is_error"`
}

// Entry is one item in the chat transcript shown by the UI. It is derived from
// the API history but stored separately so the UI never has to parse raw
// Claude message JSON (and so thinking signatures stay server-side).
type Entry struct {
	ID   string     `json:"id"`
	Kind string     `json:"kind"` // user | assistant | thinking | tool | notice | error
	Text string     `json:"text,omitempty"`
	Tool *ToolEntry `json:"tool,omitempty"`
	At   time.Time  `json:"at"`
}

type ShipRecord struct {
	Table   string    `json:"table"`
	Rows    int       `json:"rows"`
	Written int       `json:"written"`
	OK      bool      `json:"ok"`
	Error   string    `json:"error,omitempty"`
	At      time.Time `json:"at"`
}

// DetectionResult is the outcome of one detection the plan expects to fire.
type DetectionResult struct {
	RuleID   string   `json:"rule_id,omitempty"` // empty when the plan names no rule
	Name     string   `json:"name"`
	Severity string   `json:"severity,omitempty"`
	Disabled bool     `json:"disabled,omitempty"`
	Steps    []string `json:"steps"`
	Tables   []string `json:"tables,omitempty"`
	Status   string   `json:"status"` // see internal/detection
	Matches  int      `json:"matches"`
	// Baseline is the match count just before the last ship; nil if unknown.
	Baseline  *int       `json:"baseline,omitempty"`
	QueryHash string     `json:"query_hash,omitempty"`
	Detail    string     `json:"detail,omitempty"`
	TestedAt  *time.Time `json:"tested_at,omitempty"`
}

type Usage struct {
	InputTokens         int64 `json:"input_tokens"`
	OutputTokens        int64 `json:"output_tokens"`
	CacheReadTokens     int64 `json:"cache_read_tokens"`
	CacheCreationTokens int64 `json:"cache_creation_tokens"`
	LastContextTokens   int64 `json:"last_context_tokens"`
	Requests            int   `json:"requests"`
}

type Session struct {
	mu sync.Mutex

	ID        string    `json:"id"`
	Title     string    `json:"title"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	Status    string    `json:"status"`
	LastError string    `json:"last_error,omitempty"`
	Settings  Settings  `json:"settings"`
	// Provider is the model API that wrote History.
	Provider string `json:"provider,omitempty"`

	// History is the exact Messages API conversation, one raw JSON message per
	// element. It is append-only: assistant turns are stored as returned
	// (thinking blocks and signatures included) and never edited.
	History []json.RawMessage `json:"history"`

	Transcript []Entry               `json:"transcript"`
	Tables     map[string]*TableData `json:"tables"`
	Plan       *Plan                 `json:"plan,omitempty"`
	Gaps       []Gap                 `json:"gaps"`
	Final      *Finalization         `json:"finalized,omitempty"`
	// Dirty is set when rows change after a finalize, so a follow-up request
	// ("add more noise") can finalize again while a no-op re-finalize is refused.
	Dirty bool         `json:"dirty"`
	Ships []ShipRecord `json:"ships"`
	// Detections holds the latest result per expected detection.
	Detections []DetectionResult `json:"detections,omitempty"`
	Usage      Usage             `json:"usage"`
}

func New(title string, s Settings, now time.Time) *Session {
	return &Session{
		ID: NewID(), Title: title, CreatedAt: now.UTC(), UpdatedAt: now.UTC(),
		Status: StatusIdle, Settings: s, Tables: map[string]*TableData{},
	}
}

// Lock / Unlock expose the mutex to the agent, which performs multi-step
// updates (tool execution) that must be atomic with respect to readers.
func (s *Session) Lock()   { s.mu.Lock() }
func (s *Session) Unlock() { s.mu.Unlock() }

// Touch updates UpdatedAt; caller holds the lock.
func (s *Session) Touch(now time.Time) { s.UpdatedAt = now.UTC() }

// AddEntry appends a transcript entry; caller holds the lock.
func (s *Session) AddEntry(e Entry) {
	if e.ID == "" {
		e.ID = NewID()
	}
	if e.At.IsZero() {
		e.At = time.Now().UTC()
	}
	s.Transcript = append(s.Transcript, e)
}

// TableNames returns generated tables sorted; caller holds the lock.
func (s *Session) TableNames() []string {
	out := make([]string, 0, len(s.Tables))
	for n := range s.Tables {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// TableCount is the per-table BAU/malicious tally shown live in the UI.
type TableCount struct {
	Table      string      `json:"table"`
	BAU        int         `json:"bau"`
	Malicious  int         `json:"malicious"`
	Validated  bool        `json:"validated"`
	Validation *Validation `json:"last_validation,omitempty"`
}

// Counts returns per-table counts; caller holds the lock.
func (s *Session) Counts() []TableCount {
	var out []TableCount
	for _, n := range s.TableNames() {
		t := s.Tables[n]
		b, m := t.Counts()
		out = append(out, TableCount{Table: n, BAU: b, Malicious: m, Validated: t.Validated, Validation: t.LastValidation})
	}
	return out
}

// Summary is the session list item.
type Summary struct {
	ID        string    `json:"id"`
	Title     string    `json:"title"`
	Status    string    `json:"status"`
	UpdatedAt time.Time `json:"updated_at"`
	CreatedAt time.Time `json:"created_at"`
	Rows      int       `json:"rows"`
	Malicious int       `json:"malicious"`
	Tables    int       `json:"tables"`
	Gaps      int       `json:"gaps"`
	Finalized bool      `json:"finalized"`
}

// Summarize builds the list item; it takes the lock itself.
func (s *Session) Summarize() Summary {
	s.mu.Lock()
	defer s.mu.Unlock()
	sum := Summary{ID: s.ID, Title: s.Title, Status: s.Status, UpdatedAt: s.UpdatedAt, CreatedAt: s.CreatedAt,
		Tables: len(s.Tables), Gaps: len(s.Gaps), Finalized: s.Final != nil}
	for _, t := range s.Tables {
		b, m := t.Counts()
		sum.Rows += b + m
		sum.Malicious += m
	}
	return sum
}

// View is the JSON returned by GET /api/sessions/{id}: everything except the
// raw history (which holds thinking signatures and is large) and row data
// (paged separately).
type View struct {
	ID         string            `json:"id"`
	Title      string            `json:"title"`
	Status     string            `json:"status"`
	LastError  string            `json:"last_error,omitempty"`
	CreatedAt  time.Time         `json:"created_at"`
	UpdatedAt  time.Time         `json:"updated_at"`
	Settings   Settings          `json:"settings"`
	Transcript []Entry           `json:"transcript"`
	Counts     []TableCount      `json:"counts"`
	Plan       *Plan             `json:"plan"`
	Gaps       []Gap             `json:"gaps"`
	Final      *Finalization     `json:"finalized"`
	Ships      []ShipRecord      `json:"ships"`
	Detections []DetectionResult `json:"detections"`
	Usage      Usage             `json:"usage"`
	Turns      int               `json:"turns"`
}

func (s *Session) View() View {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := View{ID: s.ID, Title: s.Title, Status: s.Status, LastError: s.LastError, CreatedAt: s.CreatedAt,
		UpdatedAt: s.UpdatedAt, Settings: s.Settings, Transcript: append([]Entry(nil), s.Transcript...),
		Counts: s.Counts(), Plan: s.Plan, Gaps: append([]Gap(nil), s.Gaps...), Final: s.Final,
		Ships: append([]ShipRecord(nil), s.Ships...), Detections: append([]DetectionResult{}, s.Detections...), Usage: s.Usage, Turns: len(s.History)}
	if v.Transcript == nil {
		v.Transcript = []Entry{}
	}
	if v.Gaps == nil {
		v.Gaps = []Gap{}
	}
	if v.Ships == nil {
		v.Ships = []ShipRecord{}
	}
	if v.Counts == nil {
		v.Counts = []TableCount{}
	}
	return v
}
