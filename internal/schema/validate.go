package schema

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// MaxFutureSkew is how far past "now" a row timestamp may be before it is
// flagged. Real telemetry is never from the future; a few minutes of slack
// covers clock drift between logforge and fried-plantains.
const MaxFutureSkew = 5 * time.Minute

// AutoFilledColumns are filled server-side by fried-plantains when absent, so
// they are not treated as required even though they are non-nullable.
var AutoFilledColumns = map[string]bool{"ReportId": true}

// RowError lists every problem found on one row.
type RowError struct {
	Row      int      `json:"row"`
	Problems []string `json:"problems"`
}

func (e RowError) String() string {
	return fmt.Sprintf("row %d: %s", e.Row, strings.Join(e.Problems, "; "))
}

// ValidateRows checks rows against the table definition. It is pure (now is
// injected) so it can be table-tested exhaustively.
//
// Checks, in the order a detection engineer would care about them:
//   - unknown columns (case-sensitive: DeviceName is not devicename)
//   - missing / null required columns
//   - value types matching the column type
//   - ActionType within the table's enum when the enum is non-empty
//   - the time column is ISO-8601, explicitly UTC, and not in the future
func ValidateRows(t *Table, rows []map[string]any, now time.Time) []RowError {
	cols := make(map[string]Column, len(t.Columns))
	lower := make(map[string]string, len(t.Columns))
	for _, c := range t.Columns {
		cols[c.Name] = c
		lower[strings.ToLower(c.Name)] = c.Name
	}
	actions := make(map[string]bool, len(t.ActionTypes))
	for _, a := range t.ActionTypes {
		actions[a] = true
	}
	timeCol := t.EffectiveTimeColumn()

	var out []RowError
	for i, row := range rows {
		var p []string

		var unknown []string
		for k := range row {
			if _, ok := cols[k]; ok {
				continue
			}
			if canon, ok := lower[strings.ToLower(k)]; ok {
				unknown = append(unknown, fmt.Sprintf("%s (did you mean %s? names are case-sensitive)", k, canon))
			} else {
				unknown = append(unknown, k)
			}
		}
		if len(unknown) > 0 {
			sort.Strings(unknown)
			p = append(p, "unknown columns: "+strings.Join(unknown, ", "))
		}

		var missing []string
		for _, c := range t.Columns {
			if c.Nullable || AutoFilledColumns[c.Name] {
				continue
			}
			if v, ok := row[c.Name]; !ok || v == nil {
				missing = append(missing, c.Name)
			}
		}
		if _, ok := row[timeCol]; !ok && !contains(missing, timeCol) {
			missing = append(missing, timeCol)
		}
		if len(missing) > 0 {
			p = append(p, "missing required columns: "+strings.Join(missing, ", "))
		}

		// Iterate columns in schema order so error output is deterministic.
		for _, c := range t.Columns {
			v, ok := row[c.Name]
			if !ok || v == nil {
				continue
			}
			if msg := checkType(c, v); msg != "" {
				p = append(p, msg)
			}
		}

		if len(actions) > 0 {
			if v, ok := row["ActionType"]; ok && v != nil {
				s, _ := v.(string)
				if !actions[s] {
					p = append(p, fmt.Sprintf("ActionType %q is not in this table's enum (%s)", s, abbreviate(t.ActionTypes, 12)))
				}
			}
		}

		if v, ok := row[timeCol]; ok && v != nil {
			if s, isStr := v.(string); isStr {
				ts, err := ParseUTC(s)
				tc := cols[timeCol]
				if err != nil {
					// TIMESTAMP-typed columns already reported this in checkType.
					if !strings.EqualFold(tc.Type, TypeTimestamp) {
						p = append(p, fmt.Sprintf("%s: %v", timeCol, err))
					}
				} else if ts.After(now.Add(MaxFutureSkew)) {
					p = append(p, fmt.Sprintf("%s %s is in the future", timeCol, s))
				}
			}
		}

		if len(p) > 0 {
			out = append(out, RowError{Row: i, Problems: p})
		}
	}
	return out
}

// ParseUTC accepts RFC 3339 timestamps that are explicitly UTC ("Z" or a zero
// offset). Local offsets are rejected rather than silently converted: KQL
// detections assume UTC, and an offset in generated data usually means the
// model lost track of the timeline.
func ParseUTC(s string) (time.Time, error) {
	ts, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("%q is not ISO-8601 (want e.g. 2026-01-15T09:30:00Z)", s)
	}
	if _, off := ts.Zone(); off != 0 {
		return time.Time{}, fmt.Errorf("%q is not UTC (use a Z suffix)", s)
	}
	return ts.UTC(), nil
}

func checkType(c Column, v any) string {
	bad := func(want string) string {
		return fmt.Sprintf("%s should be %s, got %s", c.Name, want, describe(v))
	}
	switch strings.ToUpper(c.Type) {
	case TypeString:
		// fried-plantains JSON-serialises objects/arrays sent to STRING
		// columns (Sentinel's LocationDetails, Status, DeviceDetail…), so
		// those are fine. Numbers and booleans are not: a port or byte count
		// in a STRING column must be sent as text to match real exports.
		switch v.(type) {
		case string, map[string]any, []any:
		default:
			return bad("a string (or a JSON object/array, stored as JSON text)")
		}
	case TypeTimestamp:
		s, ok := v.(string)
		if !ok {
			return bad("an ISO-8601 UTC string")
		}
		if _, err := ParseUTC(s); err != nil {
			return fmt.Sprintf("%s: %v", c.Name, err)
		}
	case TypeInt, TypeBigInt:
		n, ok := v.(json.Number)
		if !ok {
			if f, isF := v.(float64); isF && f == float64(int64(f)) {
				return ""
			}
			return bad("an integer")
		}
		if _, err := n.Int64(); err != nil {
			return bad("an integer")
		}
	case TypeDouble:
		switch v.(type) {
		case json.Number, float64:
		default:
			return bad("a number")
		}
	case TypeBoolean:
		if _, ok := v.(bool); !ok {
			return bad("a boolean")
		}
	case TypeStringArr:
		arr, ok := v.([]any)
		if !ok {
			return bad("an array of strings")
		}
		for _, e := range arr {
			if _, ok := e.(string); !ok {
				return bad("an array of strings")
			}
		}
	case TypeJSON:
		// Objects and arrays are shipped as nested JSON; a string is accepted
		// only if it already holds JSON, to mirror fried-plantains parse_json.
		switch x := v.(type) {
		case map[string]any, []any:
		case string:
			if !json.Valid([]byte(x)) {
				return bad("a JSON object")
			}
		default:
			return bad("a JSON object")
		}
	}
	return ""
}

func describe(v any) string {
	switch v.(type) {
	case string:
		return "string"
	case json.Number, float64:
		return "number"
	case bool:
		return "boolean"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	default:
		return fmt.Sprintf("%T", v)
	}
}

func abbreviate(list []string, n int) string {
	if len(list) <= n {
		return strings.Join(list, ", ")
	}
	return strings.Join(list[:n], ", ") + fmt.Sprintf(", … %d more", len(list)-n)
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
