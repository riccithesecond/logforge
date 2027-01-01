package session

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/riccithesecond/logforge/internal/schema"
)

// TimelineEvent is one malicious row on the attack timeline.
type TimelineEvent struct {
	Table      string `json:"table"`
	Time       string `json:"time"`
	ActionType string `json:"action_type,omitempty"`
	Step       string `json:"step,omitempty"`
	Summary    string `json:"summary"`
}

type ManifestTable struct {
	TimeColumn string `json:"time_column"`
	Total      int    `json:"total"`
	BAU        int    `json:"bau"`
	Malicious  int    `json:"malicious"`
	Earliest   string `json:"earliest,omitempty"`
	Latest     string `json:"latest,omitempty"`
	File       string `json:"file"`
}

// Manifest is the run's primary artifact: what was generated, when the attack
// happened, which techniques and detections it should exercise, and what the
// current telemetry cannot see.
type Manifest struct {
	RunID              string                   `json:"run_id"`
	SessionID          string                   `json:"session_id"`
	GeneratedAt        time.Time                `json:"generated_at"`
	Scenario           string                   `json:"scenario"`
	Settings           Settings                 `json:"settings"`
	Plan               *Plan                    `json:"plan"`
	MitreTechniques    []string                 `json:"mitre_techniques"`
	ExpectedDetections []string                 `json:"expected_detections"`
	Tables             map[string]ManifestTable `json:"tables"`
	AttackTimeline     []TimelineEvent          `json:"attack_timeline"`
	CoverageGaps       []Gap                    `json:"coverage_gaps"`
	AgentSummary       string                   `json:"agent_summary,omitempty"`
	ShipResults        []ShipRecord             `json:"ship_results"`
	DetectionResults   []DetectionResult        `json:"detection_results"`
}

// TimeColumnFor returns the table's time column, defaulting sensibly when the
// catalogue does not know the table.
func TimeColumnFor(cat *schema.Catalog, table string) string {
	if cat != nil {
		if t, ok := cat.Tables[table]; ok {
			return t.EffectiveTimeColumn()
		}
	}
	return "Timestamp"
}

func rowTime(r Row, col string) string {
	if v, ok := r.Data[col].(string); ok {
		return v
	}
	for _, c := range []string{"Timestamp", "TimeGenerated"} {
		if v, ok := r.Data[c].(string); ok {
			return v
		}
	}
	return ""
}

// Timeline builds the sorted attack timeline; caller holds the lock.
func (s *Session) Timeline(cat *schema.Catalog) []TimelineEvent {
	var out []TimelineEvent
	for _, name := range s.TableNames() {
		col := TimeColumnFor(cat, name)
		for _, r := range s.Tables[name].Rows {
			if r.Kind != KindMalicious {
				continue
			}
			ev := TimelineEvent{Table: name, Time: rowTime(r, col), Step: r.Step, Summary: RowSummary(name, r.Data)}
			ev.ActionType = first(r.Data, schema.EventFieldCandidates)
			out = append(out, ev)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time < out[j].Time })
	return out
}

// Key lists used to describe a row in one line. They span MDE and Sentinel
// connector vocabularies so the summary works for any table — including ones
// added to fried-plantains later — without per-table code.
var (
	actorKeys  = []string{"AccountName", "InitiatingProcessAccountName", "UserPrincipalName", "AccountUpn", "Caller", "UserIdentityUserName", "UserIdentityArn", "PrincipalEmail", "UserId", "Actor", "ActorUsername", "RecipientEmailAddress", "ServicePrincipalName"}
	hostKeys   = []string{"DeviceName", "Computer", "SourceIpAddress", "IPAddress", "CallerIpAddress", "ClientIP", "SrcIpAddr", "SrcAddr", "RemoteIP"}
	detailKeys = []string{"ProcessCommandLine", "FileName", "RequestUri", "RemoteUrl", "Url", "QueryName", "Subject", "Title", "RegistryKey", "ResourceId", "Repo", "ObjectId", "ResultType"}
)

// RowSummary renders a one-line human description of a row.
func RowSummary(table string, d map[string]any) string {
	parts := []string{table}
	if a := first(d, schema.EventFieldCandidates); a != "" {
		parts = append(parts, a)
	}
	if v := first(d, hostKeys); v != "" {
		parts = append(parts, "on "+v)
	}
	if v := first(d, actorKeys); v != "" {
		parts = append(parts, "by "+v)
	}
	if v := first(d, detailKeys); v != "" {
		if len(v) > 90 {
			v = v[:90] + "…"
		}
		parts = append(parts, "— "+v)
	}
	return strings.Join(parts, " ")
}

func first(d map[string]any, keys []string) string {
	for _, k := range keys {
		if v, ok := d[k].(string); ok && strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// SortedRows returns the table's row data sorted by its time column; caller
// holds the lock. Chronological order matters to anything that tails the file.
func (s *Session) SortedRows(cat *schema.Catalog, table string) []map[string]any {
	t, ok := s.Tables[table]
	if !ok {
		return nil
	}
	col := TimeColumnFor(cat, table)
	rows := append([]Row(nil), t.Rows...)
	sort.SliceStable(rows, func(i, j int) bool { return rowTime(rows[i], col) < rowTime(rows[j], col) })
	out := make([]map[string]any, len(rows))
	for i, r := range rows {
		out[i] = r.Data
	}
	return out
}

// RunID is derived from the finalization (or now) so file names are stable.
func (s *Session) RunID(now time.Time) string {
	if s.Final != nil && s.Final.RunID != "" {
		return s.Final.RunID
	}
	return now.UTC().Format("20060102_150405")
}

// OutputFileName follows the original convention {Table}_{run_id}.ndjson.gz.
func OutputFileName(table, runID string) string {
	return fmt.Sprintf("%s_%s.ndjson.gz", table, runID)
}

// BuildManifest assembles the manifest; caller holds the lock.
func (s *Session) BuildManifest(cat *schema.Catalog, now time.Time) Manifest {
	runID := s.RunID(now)
	m := Manifest{
		RunID: runID, SessionID: s.ID, GeneratedAt: now.UTC(), Scenario: s.Title, Settings: s.Settings,
		Plan: s.Plan, Tables: map[string]ManifestTable{}, AttackTimeline: s.Timeline(cat),
		CoverageGaps: append([]Gap{}, s.Gaps...), ShipResults: append([]ShipRecord{}, s.Ships...),
		DetectionResults: append([]DetectionResult{}, s.Detections...),
	}
	if m.AttackTimeline == nil {
		m.AttackTimeline = []TimelineEvent{}
	}
	if s.Final != nil {
		m.AgentSummary = s.Final.Summary
	}
	tech := map[string]bool{}
	det := map[string]bool{}
	if s.Plan != nil {
		if s.Plan.Name != "" {
			m.Scenario = s.Plan.Name
		}
		for _, t := range s.Plan.MitreTechniques {
			tech[t] = true
		}
		for _, st := range s.Plan.Steps {
			if st.MitreTechnique != "" {
				tech[st.MitreTechnique] = true
			}
			for _, d := range st.ExpectedDetections {
				det[d] = true
			}
		}
	}
	m.MitreTechniques = keys(tech)
	m.ExpectedDetections = keys(det)
	for _, name := range s.TableNames() {
		t := s.Tables[name]
		b, mal := t.Counts()
		col := TimeColumnFor(cat, name)
		mt := ManifestTable{TimeColumn: col, Total: b + mal, BAU: b, Malicious: mal, File: OutputFileName(name, runID)}
		for _, r := range t.Rows {
			ts := rowTime(r, col)
			if ts == "" {
				continue
			}
			if mt.Earliest == "" || ts < mt.Earliest {
				mt.Earliest = ts
			}
			if ts > mt.Latest {
				mt.Latest = ts
			}
		}
		m.Tables[name] = mt
	}
	return m
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Reanchor shifts every TIMESTAMP column of every row by the same delta so the
// latest malicious event lands minutesAgo before now. Relative spacing — the
// kill chain's dwell times and BAU interleaving — is preserved exactly. This
// lets a session generated yesterday be re-shipped and still fall inside
// detection windows like ago(1h). Caller holds the lock. Returns the delta.
func (s *Session) Reanchor(cat *schema.Catalog, minutesAgo int, now time.Time) (time.Duration, error) {
	var latest time.Time
	for _, name := range s.TableNames() {
		col := TimeColumnFor(cat, name)
		for _, r := range s.Tables[name].Rows {
			if r.Kind != KindMalicious {
				continue
			}
			if ts, err := schema.ParseUTC(rowTime(r, col)); err == nil && ts.After(latest) {
				latest = ts
			}
		}
	}
	if latest.IsZero() {
		return 0, fmt.Errorf("no malicious rows with a valid time to anchor on")
	}
	target := now.UTC().Add(-time.Duration(minutesAgo) * time.Minute)
	delta := target.Sub(latest).Truncate(time.Second)
	for _, name := range s.TableNames() {
		tsCols := timestampColumns(cat, name)
		for _, r := range s.Tables[name].Rows {
			for _, c := range tsCols {
				if v, ok := r.Data[c].(string); ok {
					if ts, err := schema.ParseUTC(v); err == nil {
						r.Data[c] = ts.Add(delta).Format("2006-01-02T15:04:05.000Z")
					}
				}
			}
		}
		s.Tables[name].Validated = false
	}
	return delta, nil
}

func timestampColumns(cat *schema.Catalog, table string) []string {
	if cat != nil {
		if t, ok := cat.Tables[table]; ok {
			var out []string
			for _, c := range t.Columns {
				if strings.EqualFold(c.Type, schema.TypeTimestamp) {
					out = append(out, c.Name)
				}
			}
			if len(out) > 0 {
				return out
			}
		}
	}
	return []string{TimeColumnFor(cat, table)}
}
