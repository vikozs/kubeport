package loader

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const cm = "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\n"

func tree(t *testing.T, m map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, text := range m {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestNamedDirectoryIsAlwaysScanned(t *testing.T) {
	dir := tree(t, map[string]string{"charts/a.yaml": cm, ".hidden/a.yaml": cm, "sub/a.yaml": cm})
	for _, p := range []string{"charts", ".hidden", "sub/.."} {
		if b, err := Load([]string{dir + "/" + p}, Options{}); err != nil || len(b.Objects) != 1 {
			t.Errorf("%s: %v %+v", p, err, b)
		}
	}
	b, _ := Load([]string{dir}, Options{})
	if len(b.Notes) != 1 {
		t.Errorf("a skipped charts directory should be mentioned: %v", b.Notes)
	}
}

func TestSkippedFilesAreListedWithoutTheirContent(t *testing.T) {
	dir := tree(t, map[string]string{"good.yaml": cm, "bad.yaml": "kind: Secret\nstringData:\n  password: hunter2\n user: {{ x }}\n"})
	b, err := Load([]string{dir}, Options{})
	if err != nil || len(b.Objects) != 1 || len(b.Skipped) != 1 {
		t.Fatalf("%v %+v", err, b)
	}
	if strings.Contains(b.Skipped[0], "hunter2") || !strings.Contains(b.Skipped[0], "bad.yaml: document 1: ") {
		t.Errorf("%q", b.Skipped[0])
	}
}

func TestLinksOutOfTheDirectoryAreNotFollowed(t *testing.T) {
	dir := tree(t, map[string]string{"other/o.yaml": cm, "deploy/real.yaml": cm})
	for link, target := range map[string]string{"out.yaml": "../other/o.yaml", "in.yaml": "real.yaml"} {
		if err := os.Symlink(target, filepath.Join(dir, "deploy", link)); err != nil {
			t.Skip(err)
		}
	}
	b, err := Load([]string{filepath.Join(dir, "deploy")}, Options{})
	if err != nil || len(b.Objects) != 1 || len(b.Skipped) != 1 || !strings.Contains(b.Skipped[0], "out.yaml: link") {
		t.Errorf("%v %+v", err, b)
	}
	if err := os.Symlink("deploy", filepath.Join(dir, "current")); err != nil {
		t.Skip(err)
	}
	if b, err = Load([]string{filepath.Join(dir, "current")}, Options{}); err != nil || len(b.Objects) != 1 {
		t.Errorf("a linked directory that was named: %v %+v", err, b)
	}
}

func TestDocumentOnTheSeparatorLine(t *testing.T) {
	objs, _, err := parseDocs([]byte("--- {apiVersion: v1, kind: Pod, metadata: {name: a}}\n--- # note\n"+cm), "x")
	if err != nil || len(objs) != 2 || objs[0].Name() != "a" {
		t.Errorf("%v %+v", err, objs)
	}
}

// tool puts a fake command on PATH that prints its arguments as a ConfigMap.
func tool(t *testing.T, name, script string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
}

func TestHelmIsAskedForTheTarget(t *testing.T) {
	tool(t, "helm", `echo "{apiVersion: v1, kind: ConfigMap, metadata: {name: a}, data: {args: '$*'}}"`)
	dir := tree(t, map[string]string{"Chart.yaml": "name: x"})
	b, err := Load([]string{dir}, Options{KubeVersion: "1.32.0", APIVersions: []string{"route.openshift.io/v1"}, HelmValues: []string{"v.yaml"}})
	if err != nil {
		t.Fatal(err)
	}
	got, _ := b.Objects[0].Get("data.args")
	want := "template --include-crds --kube-version 1.32.0 --api-versions route.openshift.io/v1 -f v.yaml -- kubeport " + dir
	if got != want {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}

func TestKustomizeFailureIsAnError(t *testing.T) {
	tool(t, "kustomize", "echo base is missing >&2; exit 1")
	dir := tree(t, map[string]string{"kustomization.yaml": "resources: [../base]", "patch.yaml": cm})
	if _, err := Load([]string{dir}, Options{}); err == nil || !strings.Contains(err.Error(), "base is missing") {
		t.Errorf("%v", err)
	}
	if b, err := Load([]string{dir}, Options{NoRender: true}); err != nil || len(b.Objects) != 1 {
		t.Errorf("--no-render: %v %+v", err, b)
	}
	t.Setenv("PATH", "")
	if _, err := Load([]string{dir}, Options{}); err == nil {
		t.Error("no tool on PATH: no error")
	}
}
