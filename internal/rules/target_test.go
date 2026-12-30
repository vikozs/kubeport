package rules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vikozs/kubeport/internal/loader"
	"github.com/vikozs/kubeport/internal/targets"
)

// on checks YAML text against a target and returns "rule severity" (with "!"
// when fixable) for every finding of the rules named in only.
func on(t *testing.T, target, text string, only ...string) string {
	t.Helper()
	b, err := loader.Load([]string{"-"}, loader.Options{Stdin: strings.NewReader(text)})
	if err != nil {
		t.Fatal(err)
	}
	to, err := targets.Resolve(target)
	if err != nil {
		t.Fatal(err)
	}
	opt := Options{Only: map[string]bool{}}
	for _, id := range only {
		opt.Only[id] = true
	}
	var out []string
	for _, f := range Run(&Context{To: to, Bundle: b}, opt) {
		s := f.Rule + " " + f.Sev
		if f.Fixable {
			s += "!"
		}
		out = append(out, s)
	}
	return strings.Join(out, ", ")
}

func pod(podSC, ctrSC, rest string) string {
	return "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec:\n  securityContext: " + podSC +
		"\n  containers: [{name: c, image: 'x:1', securityContext: " + ctrSC + "}]\n" + rest
}

func profile(t *testing.T, text string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "prof.yaml")
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

const ing = "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata: {name: i, annotations: {%A}}\nspec: {%Crules: [{host: a.b, http: {paths: [%P]}}]}\n"

func ingress(ann, class, paths string) string {
	return strings.NewReplacer("%A", ann, "%C", class, "%P", paths).Replace(ing)
}

const one = "{path: /, pathType: Prefix, backend: {service: {name: s, port: {number: 80}}}}"

func pvc(class, mode string) string {
	return "apiVersion: v1\nkind: PersistentVolumeClaim\nmetadata: {name: c}\nspec: {accessModes: [" + mode + "], storageClassName: " + class + "}\n"
}

func TestPerTarget(t *testing.T) {
	restricted := profile(t, "extends: k8s:1.32\nadmission: psa\npsa_level: restricted\n")
	rwxThin := profile(t, "extends: openshift:4.19\nstorage: {classes: [thin-csi], rwx_classes: [thin-csi]}\n")
	netapp := profile(t, "extends: openshift:4.19/vsphere\nstorage: {classes: [netapp], default_class: netapp}\n")
	service := "---\napiVersion: v1\nkind: Service\nmetadata: {name: s}\nspec: {ports: [{port: 80}]}\n---\n"
	policy := "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata: {name: n}\nspec: "
	deploy := func(res string) string {
		return "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec: {containers: [{name: c, image: 'x:1', resources: " + res + "}]}"
	}
	for _, c := range []struct{ name, target, text, rule, want string }{
		// security
		{"uid without runAsNonRoot, PSA", "k8s:1.34/talos", pod("{runAsUser: 1000}", "{}", ""), "sec/run-as-root", "sec/run-as-root error!"},
		{"uid and runAsNonRoot, PSA", "k8s:1.34/talos", pod("{runAsUser: 1000, runAsNonRoot: true}", "{}", ""), "sec/run-as-root", ""},
		{"container turns it off", "k8s:1.34/talos", pod("{runAsNonRoot: true}", "{runAsNonRoot: false}", ""), "sec/run-as-root", "sec/run-as-root error!"},
		{"uid 0 where it is allowed", "k3s:1.31", pod("{}", "{runAsUser: 0}", ""), "sec/run-as-root", "sec/run-as-root info"},
		{"uid 0, SCC", "openshift:4.19", pod("{}", "{runAsUser: 0}", ""), "sec/run-as-root", "sec/run-as-root error"},
		{"capabilities, SCC", "openshift:4.19", pod("{}", "{}", ""), "sec/capabilities", "sec/capabilities info!"},
		{"capabilities, PSA", "k8s:1.34/talos", pod("{}", "{}", ""), "sec/capabilities", "sec/capabilities error!"},
		{"escalation unset, SCC", "openshift:4.19", pod("{}", "{}", ""), "sec/allow-privilege-escalation", "sec/allow-privilege-escalation info!"},
		{"escalation true, SCC", "openshift:4.19", pod("{}", "{allowPrivilegeEscalation: true}", ""), "sec/allow-privilege-escalation", "sec/allow-privilege-escalation error!"},
		{"fsGroup, SCC", "openshift:4.19", pod("{fsGroup: 1000}", "{}", ""), "sec/fixed-uid", "sec/fixed-uid error!"},
		{"fsGroup 0, SCC", "openshift:4.19", pod("{fsGroup: 0}", "{}", ""), "sec/fixed-uid", "sec/fixed-uid error!"},
		{"psa_level alone refuses privileged", restricted, pod("{}", "{privileged: true}", ""), "sec/privileged", "sec/privileged error"},
		{"psa_level alone refuses hostPath", restricted, pod("{}", "{}", "  volumes: [{name: v, hostPath: {path: /x}}]\n"), "sec/hostpath", "sec/hostpath error"},
		{"psa_level alone refuses hostNetwork", restricted, pod("{}", "{}", "  hostNetwork: true\n"), "sec/host-namespaces", "sec/host-namespaces error"},
		{"seccomp missing", "k8s:1.34/talos", pod("{}", "{}", ""), "sec/seccomp-profile", "sec/seccomp-profile error!"},
		{"seccomp missing, SCC", "openshift:4.19", pod("{}", "{}", ""), "sec/seccomp-profile", ""},
		{"seccomp container Unconfined", "k8s:1.34/talos", pod("{seccompProfile: {type: RuntimeDefault}}", "{seccompProfile: {type: Unconfined}}", ""), "sec/seccomp-profile", "sec/seccomp-profile error"},
		{"seccomp pod Unconfined", "openshift:4.19", pod("{seccompProfile: {type: Unconfined}}", "{}", ""), "sec/seccomp-profile", "sec/seccomp-profile error"},
		// ingress
		{"class nobody serves", "k8s:1.32", ingress("", "ingressClassName: traefik, ", one), "net/ingress-class-missing", "net/ingress-class-missing warn"},
		{"class in the bundle", "k8s:1.32", ingress("", "ingressClassName: mine, ", one) + "---\napiVersion: networking.k8s.io/v1\nkind: IngressClass\nmetadata: {name: mine}\n", "net/ingress-class-missing", ""},
		{"annotations left after the fix", "k8s:1.32/eks", ingress("nginx.ingress.kubernetes.io/x: y", "ingressClassName: alb, ", one), "net/foreign-ingress-annotations", "net/foreign-ingress-annotations warn"},
		{"--rule with an id of another rule", "k8s:1.32/eks", ingress("", "ingressClassName: nginx, ", one), "net/foreign-ingress-annotations", "net/foreign-ingress-annotations warn!"},
		{"two paths do not become a Route", "openshift:4.19", ingress("", "ingressClassName: nginx, ", one+", "+one), "net/ingress-on-openshift", "net/ingress-on-openshift warn"},
		{"exact path does not become a Route", "openshift:4.19", ingress("", "ingressClassName: nginx, ", strings.Replace(one, "Prefix", "Exact", 1)), "net/ingress-on-openshift", "net/ingress-on-openshift warn"},
		{"GKE reads only the annotation", "k8s:1.32/gke", ingress("", "ingressClassName: gce, ", one), "net/foreign-ingress-annotations", "net/foreign-ingress-annotations warn!"},
		{"GKE with the annotation", "k8s:1.32/gke", ingress("kubernetes.io/ingress.class: gce", "", one), "net/foreign-ingress-annotations", ""},
		{"Route open to some, traefik", "k3s:1.31", "apiVersion: route.openshift.io/v1\nkind: Route\nmetadata: {name: r, annotations: {haproxy.router.openshift.io/ip_whitelist: 10.0.0.0/8}}\nspec: {to: {name: s}}\n", "net/route-on-non-openshift", "net/route-on-non-openshift error"},
		// network policy
		{"policy without ingress", "openshift:4.19/regulated", service + policy + "{podSelector: {}, policyTypes: [Egress]}\n", "net/network-policy-default", "net/network-policy-default warn"},
		{"policy with ingress", "openshift:4.19/regulated", service + policy + "{podSelector: {}, ingress: [{}]}\n", "net/network-policy-default", ""},
		// storage
		{"class in the bundle", "k8s:1.32/eks", pvc("fast", "ReadWriteOnce") + "---\napiVersion: storage.k8s.io/v1\nkind: StorageClass\nmetadata: {name: fast}\n", "stor/storageclass-missing", ""},
		{"RWX by profile", rwxThin, pvc("thin-csi", "ReadWriteMany"), "stor/rwx-unsupported", ""},
		{"RWX without a class for it", "openshift:4.19/vsphere", pvc("efs-sc", "ReadWriteMany"), "stor/storageclass-missing", "stor/storageclass-missing error"},
		{"inherited mapping to a missing class", netapp, pvc("local-path", "ReadWriteOnce"), "stor/storageclass-missing", "stor/storageclass-missing error!"},
		// api
		{"CRD v1beta1", "k8s:1.32", "apiVersion: apiextensions.k8s.io/v1beta1\nkind: CustomResourceDefinition\nmetadata: {name: x}\n", "api/removed", "api/removed error"},
		{"ResourceClaim", "k8s:1.33", "apiVersion: resource.k8s.io/v1alpha3\nkind: ResourceClaim\nmetadata: {name: x}\n", "api/removed", "api/removed error"},
		{"HPA v2beta1, known", "k8s:1.32", "apiVersion: autoscaling/v2beta1\nkind: HorizontalPodAutoscaler\nmetadata: {name: x}\nspec: {metrics: [{type: Resource, resource: {name: cpu, targetAverageUtilization: 80}}]}\n", "api/removed", "api/removed error!"},
		{"HPA v2beta1, unknown", "k8s:1.32", "apiVersion: autoscaling/v2beta1\nkind: HorizontalPodAutoscaler\nmetadata: {name: x}\nspec: {metrics: [{type: Resource, resource: {name: cpu}}]}\n", "api/removed", "api/removed error"},
		{"deprecated alone", "openshift:4.19", "apiVersion: apps.openshift.io/v1\nkind: DeploymentConfig\nmetadata: {name: x}\n", "api/deprecated", "api/deprecated warn"},
		// quota
		{"limits stand in for requests", "openshift:4.19/regulated", deploy("{limits: {cpu: 1, memory: 1Gi}}"), "res/limits-missing", ""},
		{"no limits", "openshift:4.19/regulated", deploy("{requests: {cpu: 1, memory: 1Gi}}"), "res/limits-missing", "res/limits-missing error"},
	} {
		if got := on(t, c.target, c.text, c.rule); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestTemplateContentIsChecked(t *testing.T) {
	text := `apiVersion: template.openshift.io/v1
kind: Template
metadata: {name: t}
parameters: [{name: IMAGE}]
objects:
  - apiVersion: v1
    kind: Pod
    metadata: {name: p}
    spec:
      containers: [{name: c, image: "${IMAGE}", securityContext: {privileged: true}}]
`
	if got := on(t, "openshift:4.19", text, "sec/privileged", "img/latest-tag"); got != "sec/privileged error" {
		t.Errorf("got %q", got)
	}
}

func TestMessagesAreStable(t *testing.T) {
	text := ingress("nginx.org/d: a, nginx.org/c: a, nginx.org/b: a, nginx.org/a: a", "", one)
	b, _ := loader.Load([]string{"-"}, loader.Options{Stdin: strings.NewReader(text)})
	to, _ := targets.Resolve("k3s:1.31")
	for i := 0; i < 20; i++ {
		fs := Run(&Context{To: to, Bundle: b}, Options{Only: map[string]bool{"net/foreign-ingress-annotations": true}})
		if len(fs) != 1 || !strings.HasSuffix(fs[0].Message, "nginx.org/a, nginx.org/b, nginx.org/c, (+1 more)") {
			t.Fatalf("%+v", fs)
		}
	}
}
