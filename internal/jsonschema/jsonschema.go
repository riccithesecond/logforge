// Package jsonschema validates decoded JSON against the small JSON Schema
// subset logforge uses for tool definitions: type (single or list),
// properties, required, additionalProperties:false, items, enum.
//
// Why hand-rolled: tools are declared with eager_input_streaming, which turns
// off the API's buffering and validation of tool input, so the client must
// check every input before running a tool. The subset is tiny and fully
// covered by tests; a general-purpose JSON Schema library would be a large
// dependency for ~120 lines of logic.
package jsonschema

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Validate returns a list of human-readable problems ("" path = root).
func Validate(schema map[string]any, v any) []string {
	var out []string
	walk(schema, v, "input", &out)
	return out
}

func walk(s map[string]any, v any, path string, out *[]string) {
	if len(*out) >= 20 {
		return
	}
	if types := typeList(s["type"]); len(types) > 0 {
		ok := false
		for _, t := range types {
			if matches(t, v) {
				ok = true
				break
			}
		}
		if !ok {
			*out = append(*out, fmt.Sprintf("%s: expected %s, got %s", path, strings.Join(types, " or "), kind(v)))
			return
		}
	}
	if enum, ok := s["enum"].([]any); ok {
		found := false
		for _, e := range enum {
			if e == v {
				found = true
				break
			}
		}
		if !found {
			*out = append(*out, fmt.Sprintf("%s: %v is not one of %v", path, v, enum))
		}
	}
	switch x := v.(type) {
	case map[string]any:
		props, _ := s["properties"].(map[string]any)
		for _, r := range strList(s["required"]) {
			if _, ok := x[r]; !ok {
				*out = append(*out, fmt.Sprintf("%s: missing required property %q", path, r))
			}
		}
		if ap, ok := s["additionalProperties"].(bool); ok && !ap {
			var extra []string
			for k := range x {
				if _, ok := props[k]; !ok {
					extra = append(extra, k)
				}
			}
			sort.Strings(extra)
			for _, k := range extra {
				*out = append(*out, fmt.Sprintf("%s: unexpected property %q", path, k))
			}
		}
		names := make([]string, 0, len(props))
		for k := range props {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			if child, ok := x[k]; ok {
				if ps, ok := props[k].(map[string]any); ok {
					walk(ps, child, path+"."+k, out)
				}
			}
		}
	case []any:
		if is, ok := s["items"].(map[string]any); ok {
			for i, e := range x {
				walk(is, e, fmt.Sprintf("%s[%d]", path, i), out)
			}
		}
	}
}

func matches(t string, v any) bool {
	switch t {
	case "object":
		_, ok := v.(map[string]any)
		return ok
	case "array":
		_, ok := v.([]any)
		return ok
	case "string":
		_, ok := v.(string)
		return ok
	case "boolean":
		_, ok := v.(bool)
		return ok
	case "null":
		return v == nil
	case "number":
		switch v.(type) {
		case float64, json.Number:
			return true
		}
	case "integer":
		switch n := v.(type) {
		case float64:
			return n == float64(int64(n))
		case json.Number:
			_, err := n.Int64()
			return err == nil
		}
	}
	return false
}

func kind(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case map[string]any:
		return "object"
	case []any:
		return "array"
	case string:
		return "string"
	case bool:
		return "boolean"
	case float64, json.Number:
		return "number"
	}
	return fmt.Sprintf("%T", v)
}

func typeList(t any) []string {
	switch x := t.(type) {
	case string:
		return []string{x}
	case []string:
		return x
	case []any:
		return strList(x)
	}
	return nil
}

func strList(v any) []string {
	switch x := v.(type) {
	case []string:
		return x
	case []any:
		out := make([]string, 0, len(x))
		for _, e := range x {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}
