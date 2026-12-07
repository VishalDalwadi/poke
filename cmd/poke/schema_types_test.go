package main

import (
	"reflect"
	"strings"

	"github.com/VishalDalwadi/poke/internal/report"
)

var (
	reportType = report.Report{}
	defTypes   = map[string]any{
		"probe":       report.Probe{},
		"finding":     report.Finding{},
		"hop":         report.Hop{},
		"requirement": report.Requirement{},
	}
)

// jsonFields maps each JSON field name of a struct to whether it is omitempty.
func jsonFields(v any) map[string]bool {
	out := map[string]bool{}
	t := reflect.TypeOf(v)
	for i := range t.NumField() {
		tag := t.Field(i).Tag.Get("json")
		if tag == "" || tag == "-" {
			continue
		}
		name, opts, _ := strings.Cut(tag, ",")
		out[name] = strings.Contains(opts, "omitempty")
	}
	return out
}
