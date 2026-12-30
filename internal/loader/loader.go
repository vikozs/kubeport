// Package loader turns paths into a model.Bundle. It understands plain YAML
// files and directories, Helm charts (rendered with `helm template`) and
// Kustomize overlays (rendered with `kubectl kustomize` or `kustomize build`).
package loader

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/goccy/go-yaml"

	"github.com/vikozs/kubeport/internal/model"
)

// Options tune how inputs are rendered.
type Options struct {
	HelmValues  []string // -f files passed to helm template
	HelmRelease string   // release name for helm template (default "kubeport")
	NoRender    bool     // treat charts/kustomizations as plain YAML dirs
	KubeVersion string   // Kubernetes version charts are rendered for
	APIVersions []string // extra API versions charts are rendered for
	Stdin       io.Reader
}

type loader struct {
	opt  Options
	b    *model.Bundle
	seen map[string]bool // files already read, by resolved path
}

// Load reads every path and returns one bundle. A file inside a directory that
// cannot be parsed is listed in Bundle.Skipped; everything else that cannot be
// read is an error.
func Load(paths []string, opt Options) (*model.Bundle, error) {
	l := &loader{opt: opt, seen: map[string]bool{}, b: &model.Bundle{
		Other: map[string][]model.Doc{}, Roots: map[string]string{}, Rendered: map[string]string{}}}
	for _, p := range paths {
		if err := l.path(p); err != nil {
			return nil, err
		}
	}
	return l.b, nil
}

func (l *loader) path(p string) error {
	if p == "-" {
		if _, done := l.b.Rendered["stdin"]; done {
			return nil
		}
		in := l.opt.Stdin
		if in == nil {
			in = os.Stdin
		}
		data, err := io.ReadAll(in)
		if err != nil {
			return err
		}
		return l.rendered(data, "stdin")
	}
	info, err := os.Stat(p)
	if err != nil {
		return err
	}
	if info.IsDir() {
		return l.dir(p)
	}
	return l.file(filepath.Clean(p), "")
}

// file reads one file once, however often it is named.
func (l *loader) file(path, root string) error {
	id := resolved(path)
	if l.seen[id] {
		return nil
	}
	l.seen[id] = true
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	objs, other, err := parseDocs(data, path)
	if err != nil {
		return err
	}
	l.b.Objects = append(l.b.Objects, objs...)
	l.b.Other[path] = other
	l.b.Roots[path] = root
	return nil
}

func (l *loader) rendered(data []byte, source string) error {
	if _, done := l.b.Rendered[source]; done {
		return nil
	}
	objs, other, err := parseDocs(data, source)
	if err != nil {
		return err
	}
	l.b.Objects = append(l.b.Objects, objs...)
	l.b.Other[source] = other
	l.b.Rendered[source] = string(data)
	return nil
}

func (l *loader) dir(dir string) error {
	if !l.opt.NoRender {
		if exists(filepath.Join(dir, "Chart.yaml")) {
			if _, err := exec.LookPath("helm"); err == nil {
				out, err := l.helm(dir)
				if err != nil {
					return err
				}
				return l.rendered(out, "helm:"+dir)
			}
			l.note("%s looks like a Helm chart but `helm` is not on PATH; scanning templates as plain YAML", dir)
		}
		if exists(filepath.Join(dir, "kustomization.yaml")) || exists(filepath.Join(dir, "kustomization.yml")) {
			// Reading the patches and bases as if they were whole objects would
			// give a wrong answer, so a failure here is final.
			out, err := renderKustomize(dir)
			if err != nil {
				return fmt.Errorf("could not render the kustomization in %s: %w (--no-render reads the files as they are)", dir, err)
			}
			return l.rendered(out, "kustomize:"+dir)
		}
	}
	top := resolved(dir)
	walk := dir
	if fi, err := os.Lstat(dir); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		walk += string(filepath.Separator) // WalkDir does not follow a link given as the root
	}
	var files []string
	err := filepath.WalkDir(walk, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			base := d.Name()
			if path == walk {
				return nil // the user asked for this one, whatever its name
			}
			if strings.HasPrefix(base, ".") || base == "node_modules" {
				return filepath.SkipDir
			}
			if base == "charts" {
				l.note("%s is not scanned; name it to check it", path)
				return filepath.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if ext != ".yaml" && ext != ".yml" && ext != ".json" {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			rel, err := filepath.Rel(top, resolved(path))
			if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				// translate --write would change a file the user did not name.
				l.b.Skipped = append(l.b.Skipped, path+": link to a file outside "+dir)
				return nil
			}
		}
		files = append(files, path)
		return nil
	})
	if err != nil {
		return err
	}
	sort.Strings(files)
	for _, f := range files {
		if err := l.file(f, dir); err != nil {
			// Helm templates with {{ }} are not valid YAML, for example.
			l.b.Skipped = append(l.b.Skipped, err.Error())
		}
	}
	return nil
}

func (l *loader) note(format string, a ...any) {
	l.b.Notes = append(l.b.Notes, fmt.Sprintf(format, a...))
}

func (l *loader) helm(dir string) ([]byte, error) {
	args := []string{"template", "--include-crds"}
	if l.opt.KubeVersion != "" {
		args = append(args, "--kube-version", l.opt.KubeVersion)
	}
	for _, v := range l.opt.APIVersions {
		args = append(args, "--api-versions", v)
	}
	for _, v := range l.opt.HelmValues {
		args = append(args, "-f", v)
	}
	rel := l.opt.HelmRelease
	if rel == "" {
		rel = "kubeport"
	}
	out, err := output("helm", append(args, "--", rel, dir)...)
	if err != nil {
		return nil, fmt.Errorf("helm template failed: %w", err)
	}
	return out, nil
}

func renderKustomize(dir string) ([]byte, error) {
	for _, c := range [][]string{{"kustomize", "build"}, {"kubectl", "kustomize"}, {"oc", "kustomize"}} {
		if _, err := exec.LookPath(c[0]); err == nil {
			return output(c[0], c[1], "--", dir)
		}
	}
	return nil, errors.New("none of kustomize, kubectl and oc is on PATH")
}

// output runs a command and puts what it printed to stderr in the error.
func output(name string, args ...string) ([]byte, error) {
	cmd := exec.Command(name, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

// parseDocs splits a multi-document YAML stream and returns objects that look
// like Kubernetes resources (have apiVersion and kind), and every other
// document as text. List kinds are expanded. Each object keeps the raw text of
// its document so unchanged objects can be written back verbatim by `translate`.
func parseDocs(data []byte, source string) ([]*model.Object, []model.Doc, error) {
	var out []*model.Object
	var other []model.Doc
	for idx, chunk := range SplitDocuments(string(data)) {
		if strings.TrimSpace(stripComments(chunk)) == "" {
			other = append(other, model.Doc{Index: idx, Raw: chunk})
			continue
		}
		var doc any
		if err := yaml.Unmarshal([]byte(chunk), &doc); err != nil {
			// Without the source text: it may be a Secret, and this is a log.
			return nil, nil, fmt.Errorf("%s: document %d: %s", source, idx+1, yaml.FormatError(err, false, false))
		}
		m, _ := normalise(doc).(map[string]any)
		if items, ok := m["items"].([]any); ok && strings.HasSuffix(model.Str(m["kind"]), "List") {
			for _, it := range items {
				if im, ok := it.(map[string]any); ok && im["kind"] != nil {
					out = append(out, &model.Object{Data: im, Source: source, Index: idx})
				}
			}
			continue
		}
		if m["apiVersion"] == nil || m["kind"] == nil {
			other = append(other, model.Doc{Index: idx, Raw: chunk})
			continue
		}
		out = append(out, &model.Object{Data: m, Source: source, Index: idx, Raw: chunk})
	}
	return out, other, nil
}

// SplitDocuments splits a YAML stream on `---` document separators. A document
// may start on the line of its separator. Document end markers (`...`) are
// dropped.
func SplitDocuments(text string) []string {
	var docs []string
	var cur strings.Builder
	for _, line := range strings.SplitAfter(text, "\n") {
		trim := strings.TrimRight(line, "\r\n")
		if trim == "---" || strings.HasPrefix(trim, "--- ") || strings.HasPrefix(trim, "---\t") || strings.HasPrefix(trim, "---#") {
			docs = append(docs, cur.String())
			cur.Reset()
			if rest := strings.TrimSpace(trim[3:]); rest != "" && !strings.HasPrefix(rest, "#") {
				cur.WriteString(strings.TrimLeft(line[3:], " \t"))
			}
			continue
		}
		if trim == "..." {
			continue
		}
		cur.WriteString(line)
	}
	docs = append(docs, cur.String())
	return docs
}

func stripComments(s string) string {
	var b strings.Builder
	for _, line := range strings.Split(s, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		b.WriteString(line)
		b.WriteString("\n")
	}
	return b.String()
}

// normalise converts map[any]any (which some decoders emit) into map[string]any.
func normalise(v any) any {
	switch t := v.(type) {
	case map[string]any:
		for k, vv := range t {
			t[k] = normalise(vv)
		}
		return t
	case map[any]any:
		m := make(map[string]any, len(t))
		for k, vv := range t {
			m[fmt.Sprint(k)] = normalise(vv)
		}
		return m
	case []any:
		for i := range t {
			t[i] = normalise(t[i])
		}
		return t
	}
	return v
}

func resolved(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		p = r
	}
	if a, err := filepath.Abs(p); err == nil {
		p = a
	}
	return p
}

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
