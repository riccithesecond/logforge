// Package schema models the fried-plantains table catalogue served by
// GET /api/v1/schema/tables and validates generated rows against it.
//
// Everything here is data-driven: logforge has no compiled-in table list, so a
// table added to fried-plantains (a new Sentinel connector, say) becomes
// generatable the next time the schema is refreshed, with zero code changes.
package schema

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// Column types emitted by fried-plantains.
const (
	TypeTimestamp = "TIMESTAMP"
	TypeString    = "STRING"
	TypeInt       = "INT"
	TypeBigInt    = "BIGINT"
	TypeDouble    = "DOUBLE"
	TypeBoolean   = "BOOLEAN"
	TypeJSON      = "JSON"
	TypeStringArr = "STRING[]"
)

// Column mirrors fried-plantains SchemaColumn.
type Column struct {
	Name        string `json:"name"`
	Type        string `json:"type"`
	Nullable    bool   `json:"nullable"`
	Description string `json:"description"`
}

// Table mirrors fried-plantains SchemaTable.
type Table struct {
	Name            string   `json:"name"`
	Description     string   `json:"description"`
	Columns         []Column `json:"columns"`
	TimeColumn      string   `json:"time_column"`
	ActionTypes     []string `json:"action_types"`
	RowCount        int64    `json:"row_count"`
	LatestPartition *string  `json:"latest_partition"`
}

// Column returns the named column (case-sensitive, as in KQL).
func (t *Table) Column(name string) (Column, bool) {
	for _, c := range t.Columns {
		if c.Name == name {
			return c, true
		}
	}
	return Column{}, false
}

// EffectiveTimeColumn falls back to Timestamp for older servers that did not
// send time_column.
func (t *Table) EffectiveTimeColumn() string {
	if t.TimeColumn != "" {
		return t.TimeColumn
	}
	if _, ok := t.Column("TimeGenerated"); ok {
		return "TimeGenerated"
	}
	return "Timestamp"
}

// EventFieldCandidates are the columns that say "what happened" across
// vendors. Defender XDR tables use ActionType; Sentinel connector tables each
// use their own (EventName for CloudTrail, OperationNameValue for
// AzureActivity, MethodName for GCP audit, Operation for OfficeActivity,
// Action for GitHub, EventOriginalType for Okta, Verb for AKS audit…). Order
// matters: the first column a table actually has wins.
var EventFieldCandidates = []string{
	"ActionType", "EventName", "OperationNameValue", "OperationName", "MethodName", "Operation",
	"Action", "EventOriginalType", "Verb", "EventType", "ActivityDisplayName", "Category",
}

// EventField returns the column a generator should fill to describe the event,
// or "" when the table has none of the known candidates.
func (t *Table) EventField() string {
	for _, c := range EventFieldCandidates {
		if _, ok := t.Column(c); ok {
			return c
		}
	}
	return ""
}

// Catalog is an immutable snapshot of all tables plus where it came from.
type Catalog struct {
	Tables    map[string]*Table `json:"tables"`
	FetchedAt time.Time         `json:"fetched_at"`
	Source    string            `json:"source"` // "live" | "cache"
}

// Names returns table names sorted for stable prompts and UI.
func (c *Catalog) Names() []string {
	if c == nil {
		return nil
	}
	out := make([]string, 0, len(c.Tables))
	for n := range c.Tables {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// ParseTables decodes the fried-plantains response body and rejects shapes
// that would make validation meaningless (tables without columns, keys that
// disagree with the embedded name).
func ParseTables(body []byte) (map[string]*Table, error) {
	var raw map[string]*Table
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("schema response is not an object keyed by table name: %w", err)
	}
	if len(raw) == 0 {
		return nil, errors.New("schema response contained no tables")
	}
	for k, t := range raw {
		if t == nil {
			return nil, fmt.Errorf("table %q has a null definition", k)
		}
		if t.Name == "" {
			t.Name = k
		}
		if t.Name != k {
			return nil, fmt.Errorf("table key %q does not match its name %q", k, t.Name)
		}
		if len(t.Columns) == 0 {
			return nil, fmt.Errorf("table %q has no columns", k)
		}
	}
	return raw, nil
}

// Store holds the current catalogue and persists it to disk so logforge works
// offline (or while fried-plantains is down) with the last known schema.
type Store struct {
	mu        sync.RWMutex
	cur       *Catalog
	cachePath string
}

// NewStore creates a store backed by cachePath and loads the cache if present.
func NewStore(cachePath string) *Store {
	s := &Store{cachePath: cachePath}
	if b, err := os.ReadFile(cachePath); err == nil {
		var c Catalog
		if json.Unmarshal(b, &c) == nil && len(c.Tables) > 0 {
			c.Source = "cache"
			s.cur = &c
		}
	}
	return s
}

// Current returns the active catalogue, or nil if none has ever been loaded.
func (s *Store) Current() *Catalog {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cur
}

// Replace installs a freshly fetched catalogue and writes the cache atomically
// (temp file + rename) so a crash never leaves a truncated cache behind.
func (s *Store) Replace(tables map[string]*Table, now time.Time) error {
	c := &Catalog{Tables: tables, FetchedAt: now.UTC(), Source: "live"}
	s.mu.Lock()
	s.cur = c
	s.mu.Unlock()
	if s.cachePath == "" {
		return nil
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.cachePath), 0o700); err != nil {
		return err
	}
	tmp := s.cachePath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.cachePath)
}
