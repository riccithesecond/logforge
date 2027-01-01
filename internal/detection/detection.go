// Package detection models the fried-plantains detection rule list and decides
// what a rule's match counts before and after a ship actually prove.
//
// Like the schema package it is data-driven: no rule ids are compiled in.
package detection

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

var (
	ruleIDRe     = regexp.MustCompile(`^(FP|SYN)-\d{4}$`)
	mentionRe    = regexp.MustCompile(`(?i)\b(FP|SYN)-\d+\b`)
	expectedRe   = regexp.MustCompile(`(?i)^\s*(FP|SYN)-\d+(\s*(,|/|&|\+|and|or)\s*(FP|SYN)-\d+)*\b`)
	identifierRe = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*`)
)

// ValidID reports whether id has the shape fried-plantains assigns. Checked
// before an id is placed in a URL path.
func ValidID(id string) bool { return ruleIDRe.MatchString(id) }

// Mentions returns the distinct rule ids named in free text, in order. Ids
// with the wrong number of digits are returned too, so callers can reject them.
func Mentions(text string) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range mentionRe.FindAllString(text, -1) {
		m = strings.ToUpper(m)
		if !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	return out
}

// Expected returns the rule ids an expectation is about: those it starts with.
// An id later in a sentence is commentary ("no rule; SYN-0010 needs a policy
// change too") and must not be counted as expected to fire.
func Expected(text string) []string { return Mentions(expectedRe.FindString(text)) }

// Rule mirrors the fields of fried-plantains DetectionRule logforge uses.
type Rule struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Severity    string   `json:"severity"`
	Query       string   `json:"query"`
	Tags        []string `json:"tags"`
	Enabled     bool     `json:"enabled"`
}

// QueryHash identifies the query text, so a baseline measured with one version
// of a rule is never compared with matches from another.
func (r *Rule) QueryHash() string {
	h := sha256.Sum256([]byte(r.Query))
	return hex.EncodeToString(h[:8])
}

// Tables returns which of the known tables the query names, sorted.
func (r *Rule) Tables(known []string) []string {
	words := map[string]bool{}
	for _, w := range identifierRe.FindAllString(r.Query, -1) {
		words[w] = true
	}
	out := []string{}
	for _, t := range known {
		if words[t] {
			out = append(out, t)
		}
	}
	sort.Strings(out)
	return out
}

// Catalog is an immutable snapshot of the rule list.
type Catalog struct {
	Rules     map[string]*Rule `json:"rules"`
	FetchedAt time.Time        `json:"fetched_at"`
	Source    string           `json:"source"` // "live" | "cache"
}

// IDs returns rule ids sorted for stable output.
func (c *Catalog) IDs() []string {
	if c == nil {
		return nil
	}
	out := make([]string, 0, len(c.Rules))
	for id := range c.Rules {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// Index keys rules by id and rejects ids that could not be used safely.
func Index(rules []Rule) (map[string]*Rule, error) {
	out := make(map[string]*Rule, len(rules))
	for i := range rules {
		r := rules[i]
		if !ValidID(r.ID) {
			return nil, fmt.Errorf("detection rule %d has an unexpected id", i)
		}
		out[r.ID] = &r
	}
	if len(out) == 0 {
		return nil, errors.New("fried-plantains returned no detection rules")
	}
	return out, nil
}

// Store holds the current rule list and caches it on disk, so planning still
// checks rule ids while fried-plantains is down.
type Store struct {
	mu        sync.RWMutex
	writeMu   sync.Mutex
	cur       *Catalog
	cachePath string
}

func NewStore(cachePath string) *Store {
	s := &Store{cachePath: cachePath}
	if cachePath == "" {
		return s
	}
	if b, err := os.ReadFile(cachePath); err == nil {
		var c Catalog
		if json.Unmarshal(b, &c) == nil && validCache(c.Rules) {
			c.Source = "cache"
			s.cur = &c
		}
	}
	return s
}

func validCache(rules map[string]*Rule) bool {
	for id, r := range rules {
		if r == nil || r.ID != id || !ValidID(id) {
			return false
		}
	}
	return len(rules) > 0
}

// Current returns the active catalogue, or nil if none has been loaded.
func (s *Store) Current() *Catalog {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cur
}

// Replace installs a fresh rule list and writes the cache atomically.
func (s *Store) Replace(rules map[string]*Rule, now time.Time) error {
	c := &Catalog{Rules: rules, FetchedAt: now.UTC(), Source: "live"}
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
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := os.MkdirAll(filepath.Dir(s.cachePath), 0o700); err != nil {
		return err
	}
	tmp := s.cachePath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.cachePath)
}

// Verdicts for one expected detection.
const (
	Fired        = "fired"        // matches rose after the ship
	Missed       = "missed"       // no matches after the ship
	Inconclusive = "inconclusive" // matches, but not provably from this ship
	Untested     = "untested"     // no table the rule reads has been shipped
	Errored      = "error"        // the rule is unknown or could not be run
	NoRule       = "no_rule"      // the plan describes logic without a rule id
)

// Judge compares matches with the count taken before the ship. The test
// endpoint counts over everything stored, not just this session's rows, so
// matches that were already there prove nothing. baseline is nil when unknown.
func Judge(baseline *int, matches int) string {
	switch {
	case matches == 0:
		return Missed
	case baseline != nil && matches > *baseline:
		return Fired
	default:
		return Inconclusive
	}
}
