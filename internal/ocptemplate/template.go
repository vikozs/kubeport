// Package ocptemplate expands OpenShift Template objects, as `oc process` does.
package ocptemplate

import (
	"bytes"
	"encoding/json"
	"io"
	"regexp"
	"sort"

	"github.com/vikozs/kubeport/internal/model"
)

// Is reports whether the object is an OpenShift Template.
func Is(o *model.Object) bool {
	return o.Kind() == "Template" && o.Group() == "template.openshift.io"
}

// Expand returns the objects of a Template with parameter defaults filled in
// and the template's labels added, the number of parameters that had a value,
// and the names of those that did not. The Template itself is not changed.
func Expand(o *model.Object) (out []*model.Object, filled int, unresolved []string) {
	params := map[string]string{}
	list, _ := o.Data["parameters"].([]any)
	for _, pv := range list {
		pm, _ := pv.(map[string]any)
		name := model.Str(pm["name"])
		if v, ok := pm["value"]; ok {
			params[name] = model.Str(v)
		} else if model.Str(pm["generate"]) != "" {
			unresolved = append(unresolved, name+" (generated)")
		} else {
			unresolved = append(unresolved, name)
		}
	}
	sort.Strings(unresolved)
	labels, _ := substitute(o.Data["labels"], params).(map[string]any)
	objects, _ := o.Data["objects"].([]any)
	for _, ov := range objects {
		om, ok := substitute(ov, params).(map[string]any)
		if !ok || om == nil {
			continue
		}
		if len(labels) > 0 {
			md, ok := om["metadata"].(map[string]any)
			if !ok {
				md = map[string]any{}
				om["metadata"] = md
			}
			own, ok := md["labels"].(map[string]any)
			if !ok {
				own = map[string]any{}
				md["labels"] = own
			}
			for k, v := range labels {
				own[k] = v
			}
		}
		out = append(out, &model.Object{Data: om, Source: o.Source, Index: o.Index})
	}
	return out, len(params), unresolved
}

var (
	paramRe      = regexp.MustCompile(`\$\{\{?([A-Za-z_][A-Za-z0-9_]*)\}?\}`)
	wholeTypedRe = regexp.MustCompile(`^\$\{\{([A-Za-z_][A-Za-z0-9_]*)\}\}$`)
)

// substitute returns a copy of v with the parameters filled in.
func substitute(v any, params map[string]string) any {
	switch t := v.(type) {
	case string:
		// ${{NAME}} on its own means "substitute as a typed value".
		if m := wholeTypedRe.FindStringSubmatch(t); m != nil {
			if val, ok := params[m[1]]; ok {
				return typed(val)
			}
			return t
		}
		return text(t, params)
	case map[string]any:
		m := make(map[string]any, len(t))
		for k, vv := range t {
			m[text(k, params)] = substitute(vv, params)
		}
		return m
	case []any:
		l := make([]any, len(t))
		for i := range t {
			l[i] = substitute(t[i], params)
		}
		return l
	}
	return v
}

func text(s string, params map[string]string) string {
	return paramRe.ReplaceAllStringFunc(s, func(m string) string {
		if val, ok := params[paramRe.FindStringSubmatch(m)[1]]; ok {
			return val
		}
		return m
	})
}

// typed reads the value of ${{PARAM}} as JSON, like `oc process`; what is not
// JSON stays a string.
func typed(s string) any {
	dec := json.NewDecoder(bytes.NewReader([]byte(s)))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return s
	}
	if _, err := dec.Token(); err != io.EOF {
		return s // something follows the value, such as in "1 2"
	}
	return numbers(v)
}

func numbers(v any) any {
	switch t := v.(type) {
	case json.Number:
		if n, err := t.Int64(); err == nil {
			return n
		}
		f, _ := t.Float64()
		return f
	case map[string]any:
		for k := range t {
			t[k] = numbers(t[k])
		}
	case []any:
		for i := range t {
			t[i] = numbers(t[i])
		}
	}
	return v
}
