package report

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// Validate checks a JSON document against a JSON Schema. It knows the
// keywords schema/report-v1.schema.json uses: type, required, properties,
// enum, const, minLength, maxLength, maxItems, items, pattern, minimum,
// maximum and the formats uuid and date-time. It returns every problem found.
func Validate(schema, doc []byte) ([]string, error) {
	var s, d any
	if err := json.Unmarshal(schema, &s); err != nil {
		return nil, fmt.Errorf("schema: %w", err)
	}
	dec := json.NewDecoder(strings.NewReader(string(doc)))
	dec.UseNumber()
	if err := dec.Decode(&d); err != nil {
		return nil, fmt.Errorf("document: %w", err)
	}
	var errs []string
	validate(s, d, "$", &errs)
	return errs, nil
}

var uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func validate(schema, v any, at string, errs *[]string) {
	s, ok := schema.(map[string]any)
	if !ok {
		return
	}
	bad := func(format string, a ...any) { *errs = append(*errs, at+": "+fmt.Sprintf(format, a...)) }
	if c, ok := s["const"]; ok && fmt.Sprint(c) != fmt.Sprint(v) {
		bad("must be %v", c)
	}
	if en, ok := s["enum"].([]any); ok {
		found := false
		for _, e := range en {
			if fmt.Sprint(e) == fmt.Sprint(v) {
				found = true
			}
		}
		if !found {
			bad("%v is not one of %v", v, en)
		}
	}
	if t, ok := s["type"].(string); ok && !isType(t, v) {
		bad("must be of type %s", t)
		return
	}
	switch x := v.(type) {
	case string:
		n := utf8.RuneCountInString(x)
		if m, ok := num(s["maxLength"]); ok && float64(n) > m {
			bad("longer than %v characters (%d)", m, n)
		}
		if m, ok := num(s["minLength"]); ok && float64(n) < m {
			bad("shorter than %v characters", m)
		}
		if p, ok := s["pattern"].(string); ok && !regexp.MustCompile(p).MatchString(x) {
			bad("does not match %s", p)
		}
		switch s["format"] {
		case "uuid":
			if !uuidPattern.MatchString(x) {
				bad("not a UUID")
			}
		case "date-time":
			if _, err := time.Parse(time.RFC3339, x); err != nil {
				bad("not an RFC 3339 date-time")
			}
		}
	case json.Number:
		f, _ := x.Float64()
		if m, ok := num(s["minimum"]); ok && f < m {
			bad("below the minimum %v", m)
		}
		if m, ok := num(s["maximum"]); ok && f > m {
			bad("above the maximum %v", m)
		}
	case []any:
		if m, ok := num(s["maxItems"]); ok && float64(len(x)) > m {
			bad("more than %v items (%d)", m, len(x))
		}
		for i, it := range x {
			validate(s["items"], it, fmt.Sprintf("%s[%d]", at, i), errs)
		}
	case map[string]any:
		if req, ok := s["required"].([]any); ok {
			for _, r := range req {
				if _, ok := x[r.(string)]; !ok {
					bad("missing %s", r)
				}
			}
		}
		props, _ := s["properties"].(map[string]any)
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if ps, ok := props[k]; ok {
				validate(ps, x[k], at+"."+k, errs)
			}
		}
	}
}

func num(v any) (float64, bool) {
	f, ok := v.(float64)
	return f, ok
}

func isType(t string, v any) bool {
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
	case "integer":
		n, ok := v.(json.Number)
		if !ok {
			return false
		}
		_, err := n.Int64()
		return err == nil
	case "number":
		_, ok := v.(json.Number)
		return ok
	case "null":
		return v == nil
	}
	return true
}
