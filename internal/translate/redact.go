package translate

import (
	"strings"

	"github.com/goccy/go-yaml"

	"github.com/vikozs/kubeport/internal/loader"
	"github.com/vikozs/kubeport/internal/model"
)

const hidden = "<hidden>"

// Redact prepares the text of a file for a diff on the screen or in a CI log:
// documents that hold a Secret or the private key of a Route are written anew
// with those values hidden, everything else stays as it is. Both sides of a
// diff go through it, so an unchanged Secret does not show up as a change.
func Redact(text string) string {
	docs := loader.SplitDocuments(text)
	touched := false
	for i, d := range docs {
		if !strings.Contains(d, "Secret") && !strings.Contains(d, "Route") {
			continue
		}
		var v any
		if yaml.Unmarshal([]byte(d), &v) != nil {
			continue
		}
		m, ok := v.(map[string]any)
		if !ok || !redact(m) {
			continue
		}
		b, err := Marshal(&model.Object{Data: m})
		if err != nil {
			b = []byte(hidden + "\n")
		}
		docs[i], touched = string(b), true
	}
	if !touched {
		return text
	}
	return strings.Join(docs, "---\n")
}

// redact hides the secret values of an object and of the objects in a List or a
// Template, and reports whether there were any.
func redact(m map[string]any) bool {
	found := false
	switch model.Str(m["kind"]) {
	case "Secret":
		for _, k := range []string{"data", "stringData"} {
			if vals, ok := m[k].(map[string]any); ok {
				for name := range vals {
					vals[name] = hidden
					found = true
				}
			}
		}
		// kubectl apply keeps a copy of the whole object here.
		const last = "kubectl.kubernetes.io/last-applied-configuration"
		if a, ok := (&model.Object{Data: m}).Annotations()[last]; ok && a != nil {
			(&model.Object{Data: m}).Annotations()[last] = hidden
			found = true
		}
	case "Route":
		if key, _ := model.Get(m, "spec.tls.key"); model.Str(key) != "" {
			model.Set(m, "spec.tls.key", hidden)
			found = true
		}
	}
	for _, k := range []string{"items", "objects"} {
		for _, it := range asList(m[k]) {
			if im, ok := it.(map[string]any); ok && redact(im) {
				found = true
			}
		}
	}
	return found
}
