package translate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/goccy/go-yaml"

	"github.com/vikozs/kubeport/internal/model"
)

// key order used when re-serialising a modified object. Unlisted keys follow
// alphabetically. This keeps diffs readable and matches how people write YAML.
var topOrder = []string{"apiVersion", "kind", "metadata", "spec", "data", "stringData", "type", "rules", "subjects", "roleRef", "parameters", "objects", "status"}
var metaOrder = []string{"name", "namespace", "labels", "annotations"}
var specOrder = []string{"schedule", "concurrencyPolicy", "suspend", "replicas", "selector", "strategy", "serviceName", "template", "volumeClaimTemplates", "host", "path", "to", "port", "ingressClassName", "tls", "rules", "type", "ports", "accessModes", "storageClassName", "resources", "serviceAccountName", "securityContext", "initContainers", "containers", "volumes"}
var containerOrder = []string{"name", "image", "imagePullPolicy", "command", "args", "env", "envFrom", "ports", "resources", "volumeMounts", "livenessProbe", "readinessProbe", "startupProbe", "securityContext"}
var tlsOrder = []string{"termination", "insecureEdgeTerminationPolicy", "hosts", "secretName"}

// defaultOrder applies to any map without a specific order: name-like keys first.
var defaultOrder = []string{"name", "kind", "apiVersion", "namespace", "type", "path", "pathType", "mountPath", "backend"}

func ordered(v any, order []string) any {
	switch t := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		if order == nil {
			order = defaultOrder
		}
		rank := map[string]int{}
		for i, k := range order {
			rank[k] = i
		}
		sort.Slice(keys, func(i, j int) bool {
			ri, oki := rank[keys[i]]
			rj, okj := rank[keys[j]]
			switch {
			case oki && okj:
				return ri < rj
			case oki:
				return true
			case okj:
				return false
			}
			return keys[i] < keys[j]
		})
		ms := make(yaml.MapSlice, 0, len(keys))
		for _, k := range keys {
			var child []string
			switch k {
			case "metadata":
				child = metaOrder
			case "spec", "template", "jobTemplate":
				child = specOrder
			case "containers", "initContainers":
				child = containerOrder
			case "tls":
				child = tlsOrder
			}
			ms = append(ms, yaml.MapItem{Key: k, Value: ordered(t[k], child)})
		}
		return ms
	case []any:
		out := make([]any, len(t))
		for i := range t {
			out[i] = ordered(t[i], order) // list items inherit the list's order (containers[], tls[])
		}
		return out
	}
	return v
}

// Marshal serialises one object with canonical key ordering.
func Marshal(o *model.Object) ([]byte, error) {
	if md, ok := o.Data["metadata"].(map[string]any); ok {
		for _, k := range []string{"annotations", "labels"} {
			if m, ok := md[k].(map[string]any); ok && len(m) == 0 {
				delete(md, k)
			}
		}
	}
	return yaml.MarshalWithOptions(ordered(o.Data, topOrder), yaml.IndentSequence(true), yaml.UseLiteralStyleIfMultiline(true))
}

// renderJSON writes the objects of a .json file: one as it is, several as a List.
func renderJSON(objs []*model.Object) (string, error) {
	var v any
	if len(objs) == 1 {
		v = ordered(objs[0].Data, topOrder)
	} else {
		items := make([]any, len(objs))
		for i, o := range objs {
			items[i] = ordered(o.Data, topOrder)
		}
		v = yaml.MapSlice{{Key: "apiVersion", Value: "v1"}, {Key: "kind", Value: "List"}, {Key: "items", Value: items}}
	}
	var compact, out bytes.Buffer
	if err := writeJSON(&compact, v); err != nil {
		return "", err
	}
	if err := json.Indent(&out, compact.Bytes(), "", "  "); err != nil {
		return "", err
	}
	return out.String() + "\n", nil
}

// writeJSON is json.Marshal for the ordered maps made by `ordered`.
func writeJSON(w *bytes.Buffer, v any) error {
	switch t := v.(type) {
	case yaml.MapSlice:
		w.WriteByte('{')
		for i, it := range t {
			if i > 0 {
				w.WriteByte(',')
			}
			if err := writeJSON(w, model.Str(it.Key)); err != nil {
				return err
			}
			w.WriteByte(':')
			if err := writeJSON(w, it.Value); err != nil {
				return err
			}
		}
		w.WriteByte('}')
	case []any:
		w.WriteByte('[')
		for i, it := range t {
			if i > 0 {
				w.WriteByte(',')
			}
			if err := writeJSON(w, it); err != nil {
				return err
			}
		}
		w.WriteByte(']')
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		w.Write(b)
	}
	return nil
}

// Render produces the full text of a source file after translation: unchanged
// objects and documents that are not objects keep their original text, changed
// objects are re-serialised.
func Render(objs []*model.Object, other []model.Doc, modified map[*model.Object]bool) (string, error) {
	var parts []string
	verbatim := func(raw string) {
		if raw != "" {
			raw = strings.TrimRight(raw, "\r\n") + "\n"
		}
		parts = append(parts, raw)
	}
	for _, o := range objs {
		for len(other) > 0 && other[0].Index < o.Index {
			verbatim(other[0].Raw)
			other = other[1:]
		}
		if o.Raw != "" && !modified[o] {
			verbatim(o.Raw)
			continue
		}
		b, err := Marshal(o)
		if err != nil {
			return "", fmt.Errorf("%s: %w", o.Ref(), err)
		}
		parts = append(parts, leadingComments(o.Raw)+string(b))
	}
	for _, d := range other {
		verbatim(d.Raw)
	}
	return strings.Join(parts, "---\n"), nil
}

// FileOutput is the rendered result for one source.
type FileOutput struct {
	Source string
	Path   string // where it would be written
	Before string
	After  string
	Mode   os.FileMode // permissions for a new file
}

// RenderAll groups objects by source and renders each one that changed. With
// outDir the files keep their place below the directory they were found in.
// Sources that are not files (stdin, helm:, kustomize:) go to
// "<outDir>/<source>.yaml". Two results for one path are an error.
func RenderAll(b *model.Bundle, modified map[*model.Object]bool, outDir string) ([]FileOutput, error) {
	bySource := map[string][]*model.Object{}
	changed := map[string]bool{}
	var order []string
	for _, o := range b.Objects {
		if _, ok := bySource[o.Source]; !ok {
			order = append(order, o.Source)
		}
		bySource[o.Source] = append(bySource[o.Source], o)
		changed[o.Source] = changed[o.Source] || modified[o]
	}
	var out []FileOutput
	taken := map[string]string{}
	for _, src := range order {
		if !changed[src] {
			continue
		}
		fo := FileOutput{Source: src, Path: src, Mode: 0o600} // rendered input often holds Secrets
		text, isRendered := b.Rendered[src]
		if isRendered {
			fo.Before = text
			name := strings.NewReplacer(":", "-", "/", "-", "\\", "-", ".", "-").Replace(src)
			fo.Path = filepath.Join(outDir, strings.Trim(name, "-")+".yaml")
		} else {
			fi, err := os.Stat(src)
			if err != nil {
				return nil, err
			}
			data, err := os.ReadFile(src)
			if err != nil {
				return nil, err
			}
			fo.Before, fo.Mode = string(data), fi.Mode().Perm()
			if outDir != "" {
				rel := filepath.Base(src)
				if root := b.Roots[src]; root != "" {
					if r, err := filepath.Rel(root, src); err == nil {
						rel = r
					}
				}
				fo.Path = filepath.Join(outDir, rel)
			}
		}
		if first, ok := taken[fo.Path]; ok {
			return nil, fmt.Errorf("%s and %s would both be written to %s; translate them in separate runs", first, src, fo.Path)
		}
		taken[fo.Path] = src
		var err error
		if !isRendered && strings.EqualFold(filepath.Ext(src), ".json") {
			fo.After, err = renderJSON(bySource[src])
		} else {
			fo.After, err = Render(bySource[src], b.Other[src], modified)
		}
		if err != nil {
			return nil, err
		}
		out = append(out, fo)
	}
	return out, nil
}

// leadingComments returns the comment/blank lines at the top of a document so
// a re-serialised object keeps its header comment.
func leadingComments(raw string) string {
	var sb strings.Builder
	for _, line := range strings.SplitAfter(raw, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			sb.WriteString(line)
			continue
		}
		break
	}
	return strings.TrimLeft(sb.String(), "\n")
}

type op struct {
	kind byte // ' ', '-', '+'
	text string
}

// diffLines compares two texts line by line. The exact comparison needs memory
// for every pair of lines, so large blocks are first cut at lines that occur
// once on both sides.
func diffLines(a, b []string) []op {
	const maxCells = 4_000_000
	var head, tail []op
	for len(a) > 0 && len(b) > 0 && a[0] == b[0] {
		head = append(head, op{' ', a[0]})
		a, b = a[1:], b[1:]
	}
	n := 0
	for n < len(a) && n < len(b) && a[len(a)-1-n] == b[len(b)-1-n] {
		n++
	}
	for _, l := range a[len(a)-n:] {
		tail = append(tail, op{' ', l})
	}
	a, b = a[:len(a)-n], b[:len(b)-n]
	var mid []op
	if len(a)*len(b) <= maxCells {
		mid = diffExact(a, b)
	} else {
		i, j := 0, 0
		for _, p := range anchors(a, b) {
			mid = append(mid, diffLines(a[i:p[0]], b[j:p[1]])...)
			mid = append(mid, op{' ', a[p[0]]})
			i, j = p[0]+1, p[1]+1
		}
		if i == 0 && j == 0 { // nothing in common to hold on to
			for _, l := range a {
				mid = append(mid, op{'-', l})
			}
			for _, l := range b {
				mid = append(mid, op{'+', l})
			}
		} else {
			mid = append(mid, diffLines(a[i:], b[j:])...)
		}
	}
	return append(append(head, mid...), tail...)
}

// anchors returns the pairs of positions of lines that occur exactly once in a
// and once in b, keeping the longest run that has the same order in both.
func anchors(a, b []string) [][2]int {
	count := func(l []string) map[string][2]int { // times seen, last position
		m := make(map[string][2]int, len(l))
		for i, s := range l {
			m[s] = [2]int{m[s][0] + 1, i}
		}
		return m
	}
	ca, cb := count(a), count(b)
	var pairs [][2]int
	for i, s := range a {
		if ca[s][0] == 1 && cb[s][0] == 1 {
			pairs = append(pairs, [2]int{i, cb[s][1]})
		}
	}
	// Longest increasing run of the positions in b.
	prev := make([]int, len(pairs))
	var ends []int // ends[k]: index of the pair that ends the best run of length k+1
	for i, p := range pairs {
		k := sort.Search(len(ends), func(k int) bool { return pairs[ends[k]][1] >= p[1] })
		prev[i] = -1
		if k > 0 {
			prev[i] = ends[k-1]
		}
		if k == len(ends) {
			ends = append(ends, i)
		} else {
			ends[k] = i
		}
	}
	if len(ends) == 0 {
		return nil
	}
	out := make([][2]int, len(ends))
	for k, i := len(ends)-1, ends[len(ends)-1]; k >= 0; k, i = k-1, prev[i] {
		out[k] = pairs[i]
	}
	return out
}

// diffExact finds the longest common subsequence.
func diffExact(al, bl []string) []op {
	n, m := len(al), len(bl)
	dp := make([][]int32, n+1)
	for i := range dp {
		dp[i] = make([]int32, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if al[i] == bl[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else {
				dp[i][j] = max(dp[i+1][j], dp[i][j+1])
			}
		}
	}
	var ops []op
	i, j := 0, 0
	for i < n && j < m {
		switch {
		case al[i] == bl[j]:
			ops = append(ops, op{' ', al[i]})
			i++
			j++
		case dp[i+1][j] >= dp[i][j+1]:
			ops = append(ops, op{'-', al[i]})
			i++
		default:
			ops = append(ops, op{'+', bl[j]})
			j++
		}
	}
	for ; i < n; i++ {
		ops = append(ops, op{'-', al[i]})
	}
	for ; j < m; j++ {
		ops = append(ops, op{'+', bl[j]})
	}
	return ops
}

// UnifiedDiff returns a minimal unified diff of two texts.
func UnifiedDiff(name, a, b string) string {
	al := strings.Split(strings.TrimRight(a, "\n"), "\n")
	bl := strings.Split(strings.TrimRight(b, "\n"), "\n")
	if a == "" {
		al = nil
	}
	ops := diffLines(al, bl)
	// Group changed ops into hunks: consecutive changes closer than 2*ctx
	// lines share a hunk; each hunk gets ctx lines of context on both sides.
	const ctx = 3
	type hunk struct{ start, end int } // op index range [start,end)
	var hunks []hunk
	for k := 0; k < len(ops); k++ {
		if ops[k].kind == ' ' {
			continue
		}
		if len(hunks) > 0 && k-hunks[len(hunks)-1].end <= 2*ctx {
			hunks[len(hunks)-1].end = k + 1
		} else {
			hunks = append(hunks, hunk{k, k + 1})
		}
	}
	var sb strings.Builder
	name = strings.TrimPrefix(name, "/")
	fmt.Fprintf(&sb, "--- a/%s\n+++ b/%s\n", name, name)
	ai, bi := 1, 1 // 1-based line numbers in a and b at op index `pos`
	pos := 0
	advance := func(to int) {
		for ; pos < to; pos++ {
			switch ops[pos].kind {
			case ' ':
				ai++
				bi++
			case '-':
				ai++
			case '+':
				bi++
			}
		}
	}
	for _, h := range hunks {
		start := h.start - ctx
		if start < 0 {
			start = 0
		}
		end := h.end + ctx
		if end > len(ops) {
			end = len(ops)
		}
		advance(start)
		aCount, bCount := 0, 0
		for idx := start; idx < end; idx++ {
			switch ops[idx].kind {
			case ' ':
				aCount++
				bCount++
			case '-':
				aCount++
			case '+':
				bCount++
			}
		}
		fmt.Fprintf(&sb, "@@ -%d,%d +%d,%d @@\n", ai, aCount, bi, bCount)
		for idx := start; idx < end; idx++ {
			sb.WriteByte(ops[idx].kind)
			sb.WriteString(ops[idx].text)
			sb.WriteByte('\n')
		}
		advance(end)
	}
	return sb.String()
}
