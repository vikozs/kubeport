package translate

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vikozs/kubeport/internal/loader"
	"github.com/vikozs/kubeport/internal/rules"
	"github.com/vikozs/kubeport/internal/targets"
)

// to translates YAML text and returns the result, with the notes at the end.
func to(t *testing.T, target, text string) string {
	t.Helper()
	b, err := loader.Load([]string{"-"}, loader.Options{Stdin: strings.NewReader(text)})
	if err != nil {
		t.Fatal(err)
	}
	tg, err := targets.Resolve(target)
	if err != nil {
		t.Fatal(err)
	}
	res := Apply(&rules.Context{To: tg, Bundle: b}, rules.Options{})
	out, err := Render(b.Objects, b.Other["stdin"], res.Modified)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range res.Notes {
		out += "NOTE " + n.Message + "\n"
	}
	return out
}

const svc = "---\napiVersion: v1\nkind: Service\nmetadata: {name: web}\nspec: {ports: [%s]}\n"

func route(ann, spec string) string {
	return "apiVersion: route.openshift.io/v1\nkind: Route\nmetadata: {name: web, annotations: {" + ann + "}}\nspec: {host: a.b, to: {name: web}" + spec + "}\n"
}

func ing(meta, port, spec string) string {
	return "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata: {name: web" + meta + "}\nspec: {" + spec + "rules: [{host: a.b, http: {paths: [{path: /, pathType: Prefix, backend: {service: {name: web, port: {" + port + "}}}}]}}]}\n"
}

func TestConversions(t *testing.T) {
	const nginx = "ingressClassName: nginx, "
	for _, c := range []struct {
		name, target, text string
		want, not          []string
	}{
		{"Route pod port to Service port", "k3s:1.31", route("", ", port: {targetPort: 8080}") + fmt.Sprintf(svc, "{port: 80, targetPort: 8080}"),
			[]string{"number: 80\n"}, []string{"NOTE"}},
		{"Route pod port, no Service", "k3s:1.31", route("", ", port: {targetPort: 8080}"), []string{"number: 8080\n", "NOTE Service web is not in the input"}, nil},
		{"Ingress port to a named port", "openshift:4.19", ing("", "number: 80", nginx) + fmt.Sprintf(svc, "{name: http, port: 80, targetPort: 8080}"),
			[]string{"targetPort: http\n"}, []string{"NOTE"}},
		{"Ingress port to a pod port", "openshift:4.19", ing("", "number: 80", nginx) + fmt.Sprintf(svc, "{port: 80, targetPort: 8080}"),
			[]string{"port:\n    targetPort: 8080\n"}, []string{"NOTE", "targetPort: 80\n"}},
		{"Ingress port, Service leads to a port name", "openshift:4.19", ing("", "number: 80", nginx) + fmt.Sprintf(svc, "{port: 80, targetPort: web}"),
			[]string{"kind: Route"}, []string{"NOTE", "  port:\n"}},
		{"address restriction, nginx", "k8s:1.32/aks", route("haproxy.router.openshift.io/ip_whitelist: 10.0.0.0/8 192.168.1.1", "") + fmt.Sprintf(svc, "{port: 80}"),
			[]string{"whitelist-source-range: 10.0.0.0/8,192.168.1.1\n"}, nil},
		{"address restriction, ALB", "k8s:1.32/eks", route("haproxy.router.openshift.io/ip_allowlist: 10.0.0.0/8", "") + fmt.Sprintf(svc, "{port: 80}"),
			[]string{"alb.ingress.kubernetes.io/inbound-cidrs: 10.0.0.0/8\n"}, nil},
		{"address restriction, traefik", "k3s:1.31", route("haproxy.router.openshift.io/ip_whitelist: 10.0.0.0/8", "") + fmt.Sprintf(svc, "{port: 80}"),
			[]string{"kind: Route"}, []string{"kind: Ingress"}},
		{"TLS without plain HTTP, traefik", "k3s:1.31", route("", ", tls: {termination: edge}") + fmt.Sprintf(svc, "{port: 80}"),
			[]string{"router.entrypoints: websecure\n"}, nil},
		{"TLS without plain HTTP, GKE", "k8s:1.32/gke", route("", ", tls: {termination: edge}") + fmt.Sprintf(svc, "{port: 80}"),
			[]string{"kubernetes.io/ingress.allow-http: \"false\"", "kubernetes.io/ingress.class: gce\n"}, []string{"ingressClassName"}},
		{"GKE class", "k8s:1.32/gke", ing("", "number: 80", nginx), []string{"kubernetes.io/ingress.class: gce\n"}, []string{"ingressClassName"}},
		{"GKE internal class", "k8s:1.32/gke", ing("", "number: 80", "ingressClassName: gce-internal, "), []string{"ingress.class: gce-internal\n"}, []string{"ingressClassName"}},
		{"HPA metrics", "k8s:1.32", "apiVersion: autoscaling/v2beta1\nkind: HorizontalPodAutoscaler\nmetadata: {name: x}\nspec: {metrics: [{type: Resource, resource: {name: cpu, targetAverageUtilization: 80}}]}\n",
			[]string{"apiVersion: autoscaling/v2\n", "averageUtilization: 80\n", "type: Utilization\n"}, []string{"targetAverageUtilization"}},
		{"CRD stays", "k8s:1.32", "apiVersion: apiextensions.k8s.io/v1beta1\nkind: CustomResourceDefinition\nmetadata: {name: x}\n", []string{"apiextensions.k8s.io/v1beta1"}, nil},
		{"old Ingress without spec", "k8s:1.32", "apiVersion: extensions/v1beta1\nkind: Ingress\nmetadata: {name: x}\n", []string{"networking.k8s.io/v1\n"}, nil},
		{"priority level", "k8s:1.32", "apiVersion: flowcontrol.apiserver.k8s.io/v1beta2\nkind: PriorityLevelConfiguration\nmetadata: {name: x}\nspec: {type: Limited, limited: {assuredConcurrencyShares: 5}}\n",
			[]string{"nominalConcurrencyShares: 5\n"}, []string{"assured"}},
		{"HPA follows DeploymentConfig", "k3s:1.31", "apiVersion: apps.openshift.io/v1\nkind: DeploymentConfig\nmetadata: {name: web}\nspec: {template: {spec: {containers: [{name: c, image: 'x:1'}]}}}\n---\napiVersion: autoscaling/v2\nkind: HorizontalPodAutoscaler\nmetadata: {name: x}\nspec: {scaleTargetRef: {apiVersion: apps.openshift.io/v1, kind: DeploymentConfig, name: web}}\n",
			[]string{"kind: Deployment\n"}, []string{"DeploymentConfig"}},
		{"RWX claim gets an RWX class", "k8s:1.32/gke", "apiVersion: v1\nkind: PersistentVolumeClaim\nmetadata: {name: c}\nspec: {accessModes: [ReadWriteMany], storageClassName: efs-sc}\n", []string{"standard-rwx"}, nil},
		{"fsGroup 0", "openshift:4.19", "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec: {securityContext: {fsGroup: 0}, containers: [{name: c, image: 'x:1'}]}\n", []string{"runAsNonRoot: true"}, []string{"fsGroup"}},
	} {
		got := to(t, c.target, c.text)
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: %q is missing in:\n%s", c.name, w, got)
			}
		}
		for _, w := range c.not {
			if strings.Contains(got, w) {
				t.Errorf("%s: %q should not be in:\n%s", c.name, w, got)
			}
		}
	}
}

func TestTemplateExpansion(t *testing.T) {
	got := to(t, "k8s:1.34/talos", `apiVersion: template.openshift.io/v1
kind: Template
metadata: {name: t}
labels: {app: "${NAME}"}
parameters:
  - {name: NAME, value: shop}
  - {name: ARGS, value: '["a","b"]'}
  - {name: FLAG, value: t}
objects:
  - apiVersion: apps.openshift.io/v1
    kind: DeploymentConfig
    metadata: {name: "${NAME}"}
    spec: {template: {spec: {containers: [{name: c, image: "x:1", args: "${{ARGS}}", workingDir: "${{FLAG}}"}]}}}
  - {apiVersion: v1, kind: ConfigMap, metadata: {name: c}, data: {"${NAME}.conf": x}}
`)
	for _, w := range []string{
		"kind: Deployment\n", "app: shop\n", "- a\n", "workingDir: t\n", "shop.conf: x\n",
		"runAsNonRoot: true\n", "- ALL\n", // the expanded objects are hardened in the same run
	} {
		if !strings.Contains(got, w) {
			t.Errorf("%q is missing in:\n%s", w, got)
		}
	}
}

func TestOtherDocumentsSurvive(t *testing.T) {
	head := "# Copyright\n---\n"
	values := "---\n# values\nsize: 3\n"
	tail := "---\n# the end\n"
	pod := "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec: {securityContext: {runAsUser: 5}, containers: [{name: c, image: 'x:1'}]}\n"
	got := to(t, "openshift:4.19", head+pod+values+"---\n"+pod+tail)
	if !strings.HasPrefix(got, head) || !strings.Contains(got, values+"---\n") || !strings.Contains(got, tail) || strings.Contains(got, "runAsUser") {
		t.Errorf("got:\n%s", got)
	}
}

func files(t *testing.T, m map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, text := range m {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func render(t *testing.T, out string, paths ...string) ([]FileOutput, error) {
	t.Helper()
	b, err := loader.Load(paths, loader.Options{Stdin: strings.NewReader(fixed)})
	if err != nil {
		t.Fatal(err)
	}
	tg, _ := targets.Resolve("openshift:4.19")
	res := Apply(&rules.Context{To: tg, Bundle: b}, rules.Options{})
	return RenderAll(b, res.Modified, out)
}

const fixed = "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec: {securityContext: {runAsUser: 5}, containers: [{name: c, image: 'x:1'}]}\n"

func TestOutputPaths(t *testing.T) {
	dir := files(t, map[string]string{"api/d.yaml": fixed, "web/d.yaml": fixed})
	fs, err := render(t, "out", dir)
	if err != nil || len(fs) != 2 || fs[0].Path != filepath.Join("out", "api", "d.yaml") || fs[1].Path != filepath.Join("out", "web", "d.yaml") || fs[0].Mode != 0o600 {
		t.Fatalf("%v %+v", err, fs)
	}
	if _, err = render(t, "out", filepath.Join(dir, "api/d.yaml"), filepath.Join(dir, "web/d.yaml")); err == nil {
		t.Error("two files with one name went to the same place")
	}
	// Input from stdin does not move the files after it.
	fs, err = render(t, "", "-", filepath.Join(dir, "api/d.yaml"))
	if err != nil || fs[0].Path != "stdin.yaml" || fs[1].Path != filepath.Join(dir, "api/d.yaml") {
		t.Fatalf("%v %+v", err, fs)
	}
	// A file named twice is one file.
	fs, err = render(t, "", dir, filepath.Join(dir, "api/d.yaml"))
	if err != nil || strings.Count(fs[0].After, "kind: Pod") != 1 {
		t.Fatalf("%v %+v", err, fs)
	}
}

func TestJSONStaysJSON(t *testing.T) {
	one := `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p"},"spec":{"securityContext":{"runAsUser":5},"containers":[{"name":"c","image":"x:1"}]}}`
	dir := files(t, map[string]string{"a.json": one, "b.json": `{"apiVersion":"v1","kind":"List","items":[` + one + "," + one + "]}"})
	fs, err := render(t, "", dir)
	if err != nil || len(fs) != 2 {
		t.Fatalf("%v %+v", err, fs)
	}
	if !strings.HasPrefix(fs[0].After, "{\n  \"apiVersion\": \"v1\",\n  \"kind\": \"Pod\",") || !strings.Contains(fs[1].After, "\"kind\": \"List\"") {
		t.Errorf("%s\n%s", fs[0].After, fs[1].After)
	}
	if again, err := loader.Load([]string{"-"}, loader.Options{Stdin: strings.NewReader(fs[1].After)}); err != nil || len(again.Objects) != 2 {
		t.Errorf("does not load again: %v", err)
	}
}

func TestRedact(t *testing.T) {
	text := "# a\nkind: ConfigMap\ndata: {a: seen}\n---\nkind: Secret\nmetadata:\n  annotations:\n    kubectl.kubernetes.io/last-applied-configuration: |\n      hunter2\nstringData:\n  a: |\n    hunter2\n    hunter2\n---\nkind: List\nitems: [{kind: Secret, data: {a: hunter2}}]\n---\nkind: Route\nspec: {tls: {key: hunter2, certificate: public}}\n"
	got := Redact(text)
	if strings.Contains(got, "hunter2") || !strings.Contains(got, "seen") || !strings.Contains(got, "public") || !strings.HasPrefix(got, "# a\nkind: ConfigMap") {
		t.Errorf("got:\n%s", got)
	}
}

func TestDiffOfLargeFiles(t *testing.T) {
	var a, b strings.Builder
	for i := 0; i < 30000; i++ {
		fmt.Fprintf(&a, "line %d\ncommon\n", i)
		if i == 10 || i == 29990 {
			b.WriteString("new\n")
		} else {
			fmt.Fprintf(&b, "line %d\ncommon\n", i)
		}
	}
	start := time.Now()
	d := UnifiedDiff("x", a.String(), b.String())
	if n := strings.Count(d, "\n"); n > 60 || !strings.Contains(d, "-line 29990\n") {
		t.Errorf("diff has %d lines", n)
	}
	if time.Since(start) > 10*time.Second {
		t.Errorf("took %s", time.Since(start))
	}
}
