package main

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const pod = "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec: {securityContext: {runAsUser: 5}, containers: [{name: c, image: 'x:1'}]}\n"

// in runs a command in a fresh directory with these files.
func in(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, text := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })
	return dir
}

func call(t *testing.T, cmd func([]string) (int, error), args ...string) (code int, out, msg string) {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "out")
	if err != nil {
		t.Fatal(err)
	}
	stdout, stderr := os.Stdout, os.Stderr
	os.Stdout = f
	os.Stderr, _ = os.Open(os.DevNull)
	code, err = cmd(args)
	os.Stdout, os.Stderr = stdout, stderr
	if err != nil {
		msg = err.Error()
	}
	_, _ = f.Seek(0, 0)
	b, _ := io.ReadAll(f)
	return code, string(b), msg
}

func TestExitCodes(t *testing.T) {
	in(t, map[string]string{
		"bad/a.yaml": pod, "bad/b.yaml": "{{ template }}", "empty/values.yaml": "a: 1", "ok/a.yaml": pod,
		"clean/a.yaml":                        "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\n",
		"hook/--disable=sec/fixed-uid,x.yaml": pod,
	})
	for _, c := range []struct {
		args string
		want int
	}{
		{"--to openshift:4.19 ok", 1},
		{"--to openshift:4.19 ok --fail-on none", 0},
		{"--to openshift:4.19 clean", 0},
		{"--to openshift:4.19 bad", 2},
		{"--to openshift:4.19 bad --fail-on none", 2},
		{"--to openshift:4.19 bad --skip-invalid", 1},
		{"--to openshift:4.19 empty", 2},
		{"--to openshift:4.19 empty --allow-empty", 0},
		{"--to openshift:4.19 ok --rule sec/fixeduid", 2},
		{"--to openshift:4.19 ok --disable sec/fixeduid", 2},
		{"--to openshift:4.19 ok --fail-on never", 2},
		{"--to openshift:4.19 ok --nope", 2},
		{"--help", 0},
	} {
		if got, _, msg := call(t, cmdCheck, strings.Fields(c.args)...); got != c.want {
			t.Errorf("check %s: exit %d (%s), want %d", c.args, got, msg, c.want)
		}
	}
	if err := os.Chdir("hook"); err != nil {
		t.Fatal(err)
	}
	if got, out, _ := call(t, cmdCheck, "--to", "openshift:4.19", "--", "--disable=sec/fixed-uid,x.yaml"); got != 1 || !strings.Contains(out, "sec/fixed-uid") {
		t.Errorf("a file name was read as a flag: exit %d\n%s", got, out)
	}
}

func TestReportsAreValidWithoutFindings(t *testing.T) {
	in(t, map[string]string{"a.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\n"})
	for _, f := range []string{"json", "sarif"} {
		_, out, _ := call(t, cmdCheck, "--to", "openshift:4.19", "--format", f, ".")
		if !json.Valid([]byte(out)) || strings.Contains(out, "null") {
			t.Errorf("%s:\n%s", f, out)
		}
	}
}

func TestNamesCannotForgeWorkflowCommands(t *testing.T) {
	in(t, map[string]string{"a.yaml": strings.Replace(pod, "{name: p}", `{name: "x\n::error::fake \e[31m"}`, 1)})
	_, out, _ := call(t, cmdCheck, "--to", "openshift:4.19", ".")
	if strings.Contains(out, "::") || strings.Contains(out, "\x1b") || !strings.Contains(out, `x\n: :error`) {
		t.Errorf("%q", out)
	}
}

func TestHintNamesTheProfileFile(t *testing.T) {
	in(t, map[string]string{"a.yaml": pod, "prod.yaml": "extends: openshift:4.19\nprofile: prod\n"})
	if _, out, _ := call(t, cmdCheck, "--to", "prod.yaml", "a.yaml"); !strings.Contains(out, "translate --to prod.yaml --rule sec/fixed-uid") {
		t.Errorf("%s", out)
	}
}

func TestTranslate(t *testing.T) {
	secret := "---\napiVersion: v1\nkind: Secret\nmetadata: {name: s}\nstringData: {password: hunter2}\n"
	in(t, map[string]string{"d/a.yaml": pod + secret})
	code, out, msg := call(t, cmdTranslate, "--to", "openshift:4.19", "d", "--output", "out")
	if code != 0 || strings.Contains(out, "hunter2") || strings.Contains(out, "hidden") {
		t.Fatalf("exit %d %s\n%s", code, msg, out)
	}
	got, err := os.ReadFile("out/a.yaml")
	if err != nil || !strings.HasSuffix(string(got), secret) {
		t.Fatalf("%v\n%s", err, got)
	}
	if fi, _ := os.Stat("out/a.yaml"); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode())
	}
	if src, _ := os.ReadFile("d/a.yaml"); string(src) != pod+secret {
		t.Error("--output changed the source")
	}
}

func TestTranslateShowsNotesWithoutChanges(t *testing.T) {
	in(t, map[string]string{"a.yaml": "apiVersion: route.openshift.io/v1\nkind: Route\nmetadata: {name: r}\nspec: {}\n"})
	if _, out, _ := call(t, cmdTranslate, "--to", "k3s:1.31", "a.yaml"); !strings.Contains(out, "nothing to translate") || !strings.Contains(out, "no spec.to.name") {
		t.Errorf("%s", out)
	}
}

func TestProfileInit(t *testing.T) {
	in(t, map[string]string{})
	for _, base := range []string{"k3s:1.31", "k8s:1.32", "k8s:1.32/gke", "openshift:4.19/vsphere"} {
		if code, _, msg := call(t, cmdProfile, "init", "--extends", base, "--force"); code != 0 {
			t.Fatalf("%s: %s", base, msg)
		}
		if err := os.WriteFile("a.yaml", []byte(pod), 0o600); err != nil {
			t.Fatal(err)
		}
		_, a, _ := call(t, cmdCheck, "--to", base, "a.yaml", "--format", "json")
		_, b, msg := call(t, cmdCheck, "--to", "kubeport-profile.yaml", "a.yaml", "--format", "json")
		if strings.Count(a, `"rule"`) != strings.Count(b, `"rule"`) {
			t.Errorf("%s: a fresh profile gives another result than its base (%s)", base, msg)
		}
	}
	if code, _, _ := call(t, cmdProfile, "init"); code != 2 {
		t.Error("an existing profile was replaced")
	}
	if code, _, _ := call(t, cmdProfile, "init", "--extend", "k3s"); code != 2 {
		t.Error("a wrong flag must fail")
	}
}
