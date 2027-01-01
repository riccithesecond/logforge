package jsonschema

import (
	"encoding/json"
	"strings"
	"testing"
)

var schema = map[string]any{
	"type": "object", "additionalProperties": false, "required": []string{"name", "kind", "rows", "step"},
	"properties": map[string]any{
		"name": map[string]any{"type": "string"},
		"kind": map[string]any{"type": "string", "enum": []any{"bau", "malicious"}},
		"step": map[string]any{"type": []any{"string", "null"}},
		"n":    map[string]any{"type": "integer"},
		"rows": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
		"obj":  map[string]any{"type": "object", "additionalProperties": false, "required": []string{"a"}, "properties": map[string]any{"a": map[string]any{"type": "boolean"}}},
	},
}

func parse(t *testing.T, s string) any {
	d := json.NewDecoder(strings.NewReader(s))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestValidate(t *testing.T) {
	cases := map[string]struct {
		in   string
		want string
	}{
		"valid":          {`{"name":"x","kind":"bau","rows":["a"],"step":null,"n":3,"obj":{"a":true}}`, ""},
		"missing":        {`{"name":"x","kind":"bau","step":null}`, `missing required property "rows"`},
		"extra":          {`{"name":"x","kind":"bau","rows":[],"step":null,"zzz":1}`, `unexpected property "zzz"`},
		"enum":           {`{"name":"x","kind":"evil","rows":[],"step":null}`, "is not one of"},
		"wrong type":     {`{"name":1,"kind":"bau","rows":[],"step":null}`, "input.name: expected string"},
		"item type":      {`{"name":"x","kind":"bau","rows":[{}],"step":null}`, "input.rows[0]: expected string"},
		"not integer":    {`{"name":"x","kind":"bau","rows":[],"step":null,"n":1.5}`, "expected integer"},
		"nested extra":   {`{"name":"x","kind":"bau","rows":[],"step":null,"obj":{"a":true,"b":1}}`, `input.obj: unexpected property "b"`},
		"root not obj":   {`[1]`, "expected object"},
		"nullable wrong": {`{"name":"x","kind":"bau","rows":[],"step":5}`, "expected string or null"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			p := Validate(schema, parse(t, c.in))
			if c.want == "" {
				if len(p) != 0 {
					t.Fatalf("unexpected problems: %v", p)
				}
				return
			}
			if !strings.Contains(strings.Join(p, "|"), c.want) {
				t.Fatalf("problems %v missing %q", p, c.want)
			}
		})
	}
}
