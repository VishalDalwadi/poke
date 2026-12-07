package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// compileSchema loads one of the published schemas from docs/schema.
func compileSchema(t *testing.T, name string) *jsonschema.Schema {
	t.Helper()
	dir, err := filepath.Abs("../../docs/schema")
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	for _, f := range []string{"report-v1.schema.json", "doctor-v1.schema.json"} {
		b, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil {
			t.Fatal(err)
		}
		doc, err := jsonschema.UnmarshalJSON(strings.NewReader(string(b)))
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		id := doc.(map[string]any)["$id"].(string)
		if err := c.AddResource(id, doc); err != nil {
			t.Fatal(err)
		}
	}
	s, err := c.Compile("https://raw.githubusercontent.com/VishalDalwadi/poke/main/docs/schema/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func validate(t *testing.T, s *jsonschema.Schema, args []string, out string) {
	t.Helper()
	inst, err := jsonschema.UnmarshalJSON(strings.NewReader(out))
	if err != nil {
		t.Fatalf("%v: invalid JSON: %v\n%s", args, err, out)
	}
	if err := s.Validate(inst); err != nil {
		t.Errorf("%v: output does not match the schema: %v\n%s", args, err, out)
	}
}

// TestJSONMatchesSchema runs poke the ways a script would and checks every
// JSON document against the published schema.
func TestJSONMatchesSchema(t *testing.T) {
	rs := compileSchema(t, "report-v1.schema.json")
	runs := [][]string{
		{"--json", "--dry-run", "db.internal:5432"},
		{"--json", "--dry-run", "-6", "https://api.internal/health"},
		{"--json", "--dry-run", "dns://1.1.1.1"},
		{"--json", "--timeout", "2s", "127.0.0.1:1"},
		{"--json", "--timeout", "2s", "127.0.0.1"},
		{"--json", "--timeout", "2s", "--proto", "udp", "127.0.0.1:9"},
		{"listen", "--json", "--proto", "tcp", "--port", "5999", "--from", "198.51.100.7", "--timeout", "300ms", "--no-trace"},
	}
	for _, args := range runs {
		out, errOut, _ := runCLI(args...)
		if out == "" {
			t.Errorf("%v: no output: %s", args, errOut)
			continue
		}
		validate(t, rs, args, out)
	}
	ds := compileSchema(t, "doctor-v1.schema.json")
	out, _, _ := runCLI("doctor", "--json")
	validate(t, ds, []string{"doctor", "--json"}, out)
}

// TestSchemaMatchesTypes keeps the schema and the Go types in step: every
// JSON field of the report types is in the schema, nothing else is, and a
// field is required exactly when it is never omitted.
func TestSchemaMatchesTypes(t *testing.T) {
	b, err := os.ReadFile("../../docs/schema/report-v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var s struct {
		Required   []string                   `json:"required"`
		Properties map[string]json.RawMessage `json:"properties"`
		Defs       map[string]struct {
			Required   []string                   `json:"required"`
			Properties map[string]json.RawMessage `json:"properties"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	check := func(name string, typ any, required []string, props map[string]json.RawMessage) {
		fields := jsonFields(typ)
		for f, omit := range fields {
			if _, ok := props[f]; !ok {
				t.Errorf("%s.%s is not in the schema", name, f)
			}
			if req := contains(required, f); req == omit {
				t.Errorf("%s.%s: required in schema = %v, but omitempty = %v", name, f, req, omit)
			}
		}
		for p := range props {
			if _, ok := fields[p]; !ok {
				t.Errorf("schema has %s.%s, which the Go type lacks", name, p)
			}
		}
	}
	check("report", reportType, s.Required, s.Properties)
	for name, typ := range defTypes {
		d := s.Defs[name]
		check(name, typ, d.Required, d.Properties)
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
