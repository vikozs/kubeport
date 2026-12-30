// Package targets describes what a destination cluster accepts. Facts live in
// YAML files (embedded from /targets) so they can be updated without code.
package targets

import (
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/goccy/go-yaml"
)

//go:embed all:data
var data embed.FS

// Target is one distribution+version, optionally refined by a profile.
type Target struct {
	Name       string `yaml:"name"`       // k3s | k8s | openshift
	Version    string `yaml:"version"`    // distribution version, e.g. 4.19 or 1.32
	Kubernetes string `yaml:"kubernetes"` // bundled Kubernetes minor, e.g. 1.32
	Display    string `yaml:"display"`
	Profile    string `yaml:"profile"` // e.g. eks, hosted; "" for default
	Notes      string `yaml:"notes"`

	// Spec is how the user named the target; it works again after --to.
	Spec string `yaml:"-"`

	// Admission model: "scc" (OpenShift), "psa" (Pod Security Admission) or "none".
	Admission string `yaml:"admission"`
	// PSALevel is the enforced PSA level when Admission == psa: privileged|baseline|restricted.
	PSALevel string `yaml:"psa_level"`
	// DefaultSCC is the SCC an unprivileged service account gets on OpenShift.
	DefaultSCC        string `yaml:"default_scc"`
	ArbitraryUID      bool   `yaml:"arbitrary_uid"`
	HostPathAllowed   bool   `yaml:"hostpath_allowed"`
	PrivilegedAllowed bool   `yaml:"privileged_allowed"`

	Ingress struct {
		DefaultClass       string   `yaml:"default_class"`
		Controller         string   `yaml:"controller"`
		Routes             bool     `yaml:"routes"`
		AnnotationPrefixes []string `yaml:"annotation_prefixes"`
		// ClassAnnotation: the controller reads the class only from the
		// kubernetes.io/ingress.class annotation, not from ingressClassName.
		ClassAnnotation bool `yaml:"class_annotation"`
	} `yaml:"ingress"`

	LoadBalancer bool `yaml:"load_balancer"` // Service type=LoadBalancer gets an external address

	Storage struct {
		Classes      []string `yaml:"classes"`
		DefaultClass string   `yaml:"default_class"`
		RWXClasses   []string `yaml:"rwx_classes"`
		// Mapping suggests replacements for foreign classes when translating.
		Mapping map[string]string `yaml:"mapping"`
	} `yaml:"storage"`

	// APIGroups lists the CRD/aggregated API groups known to exist on the target.
	APIGroups []string `yaml:"api_groups"`

	// Quotas: when true, treat missing requests/limits as errors.
	QuotasEnforced bool `yaml:"quotas_enforced"`
	// NetworkPolicyDefaultDeny: workloads without a NetworkPolicy will be isolated.
	NetworkPolicyDefaultDeny bool `yaml:"network_policy_default_deny"`
}

// ID returns the canonical "name:version[/profile]" string.
func (t *Target) ID() string {
	id := t.Name + ":" + t.Version
	if t.Profile != "" {
		id += "/" + t.Profile
	}
	return id
}

// KubeMinor returns the bundled Kubernetes minor as an integer (e.g. 32).
func (t *Target) KubeMinor() int {
	parts := strings.Split(t.Kubernetes, ".")
	if len(parts) < 2 {
		return 0
	}
	n, _ := strconv.Atoi(parts[1])
	return n
}

func (t *Target) HasAPIGroup(group string) bool {
	for _, g := range t.APIGroups {
		if g == group {
			return true
		}
	}
	return false
}

func (t *Target) HasStorageClass(name string) bool {
	for _, c := range t.Storage.Classes {
		if c == name {
			return true
		}
	}
	return false
}

func (t *Target) SupportsRWX(class string) bool {
	if class == "" {
		class = t.Storage.DefaultClass
	}
	for _, c := range t.Storage.RWXClasses {
		if c == class {
			return true
		}
	}
	return false
}

// ReplacementClass suggests a StorageClass of the target for a foreign one, ""
// when there is none. A mapping inherited from a base target may name a class
// that the profile does not have, so every candidate is checked.
func (t *Target) ReplacementClass(class string, rwx bool) string {
	listed := len(t.Storage.Classes) > 0
	usable := func(c string) bool {
		if c == "" || listed && !t.HasStorageClass(c) {
			return false
		}
		return !rwx || t.SupportsRWX(c)
	}
	if c := t.Storage.Mapping[class]; usable(c) {
		return c
	}
	if !listed {
		return ""
	}
	if usable(t.Storage.DefaultClass) {
		return t.Storage.DefaultClass
	}
	if rwx {
		for _, c := range t.Storage.RWXClasses {
			if usable(c) {
				return c
			}
		}
	}
	return ""
}

// helmAPIs are the versions charts ask for with .Capabilities.APIVersions.Has.
var helmAPIs = map[string][]string{
	"route.openshift.io":      {"v1", "v1/Route"},
	"image.openshift.io":      {"v1", "v1/ImageStream"},
	"apps.openshift.io":       {"v1", "v1/DeploymentConfig"},
	"template.openshift.io":   {"v1", "v1/Template"},
	"build.openshift.io":      {"v1", "v1/BuildConfig"},
	"project.openshift.io":    {"v1", "v1/Project"},
	"config.openshift.io":     {"v1", "v1/ClusterVersion"},
	"console.openshift.io":    {"v1", "v1/ConsoleLink"},
	"security.openshift.io":   {"v1", "v1/SecurityContextConstraints"},
	"operators.coreos.com":    {"v1alpha1", "v1alpha1/Subscription", "v1alpha1/ClusterServiceVersion"},
	"monitoring.coreos.com":   {"v1", "v1/ServiceMonitor", "v1/PodMonitor", "v1/PrometheusRule"},
	"snapshot.storage.k8s.io": {"v1", "v1/VolumeSnapshot", "v1/VolumeSnapshotClass"},
	"traefik.io":              {"v1alpha1", "v1alpha1/IngressRoute", "v1alpha1/Middleware"},
	"helm.cattle.io":          {"v1", "v1/HelmChart", "v1/HelmChartConfig"},
	"metrics.k8s.io":          {"v1beta1"},
	"cert-manager.io":         {"v1", "v1/Certificate", "v1/Issuer", "v1/ClusterIssuer"},
	"external-secrets.io":     {"v1", "v1/ExternalSecret"},
	"networking.gke.io":       {"v1", "v1/ManagedCertificate"},
	"cloud.google.com":        {"v1", "v1/BackendConfig"},
	"elbv2.k8s.aws":           {"v1beta1", "v1beta1/TargetGroupBinding"},
}

// HelmAPIVersions lists the API versions to pass to `helm template`.
func (t *Target) HelmAPIVersions() []string {
	var out []string
	for _, g := range t.APIGroups {
		for _, v := range helmAPIs[g] {
			out = append(out, g+"/"+v)
		}
	}
	return out
}

// IsOpenShift is sugar used by rules.
func (t *Target) IsOpenShift() bool { return t.Name == "openshift" }
func (t *Target) IsK3s() bool       { return t.Name == "k3s" }

// Resolve parses "openshift:4.19", "k8s:1.32/eks", "k3s" (latest) or a path to
// a profile YAML and returns a fully populated target.
func Resolve(spec string) (*Target, error) {
	t, err := resolve(spec, map[string]bool{})
	if err != nil {
		return nil, err
	}
	t.Spec = spec
	return t, nil
}

// resolve carries the profile files already being read, to stop a cycle.
func resolve(spec string, reading map[string]bool) (*Target, error) {
	if strings.HasSuffix(spec, ".yaml") || strings.HasSuffix(spec, ".yml") {
		return loadProfileFile(spec, reading)
	}
	name, version, profile := split(spec)
	if version == "" {
		v, err := latestVersion(name)
		if err != nil {
			return nil, err
		}
		version = v
	}
	base, err := loadEmbedded(fmt.Sprintf("data/%s/%s.yaml", name, version))
	if err != nil {
		return nil, fmt.Errorf("unknown target %q (run `kubeport targets`)", spec)
	}
	if profile != "" {
		short := base.Display
		if err := overlayEmbedded(base, fmt.Sprintf("data/%s/profiles/%s.yaml", name, profile)); err != nil {
			return nil, fmt.Errorf("profile %q for %s:%s: %w", profile, name, version, err)
		}
		base.Profile = profile
		base.Display = short + " (" + base.Display + ")"
	}
	return base, nil
}

// ResolveAll parses a comma-separated list of target specs.
func ResolveAll(specs string) ([]*Target, error) {
	var out []*Target
	for _, s := range strings.Split(specs, ",") {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		t, err := Resolve(s)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no target given (use --to)")
	}
	return out, nil
}

func split(spec string) (name, version, profile string) {
	if i := strings.Index(spec, "/"); i >= 0 {
		profile = spec[i+1:]
		spec = spec[:i]
	}
	name = spec
	if i := strings.Index(spec, ":"); i >= 0 {
		name = spec[:i]
		version = spec[i+1:]
	}
	switch name {
	case "kubernetes", "vanilla", "upstream":
		name = "k8s"
	case "ocp", "okd":
		name = "openshift"
	}
	return
}

func loadEmbedded(path string) (*Target, error) {
	b, err := data.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var t Target
	if err := yaml.Unmarshal(b, &t); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &t, nil
}

// overlayEmbedded merges a profile file on top of a base target. Lists and
// scalars in the profile replace the base; maps (storage mapping) are merged.
func overlayEmbedded(base *Target, path string) error {
	b, err := data.ReadFile(path)
	if err != nil {
		return err
	}
	return overlayBytes(base, b)
}

func overlayBytes(base *Target, b []byte) error {
	// Marshal the base back to a generic map, unmarshal the overlay into a
	// generic map, merge, and decode into the struct. Keeps this free of
	// reflection over the Target fields.
	var bm, om map[string]any
	baseBytes, _ := yaml.Marshal(base)
	if err := yaml.Unmarshal(baseBytes, &bm); err != nil {
		return err
	}
	if err := yaml.Unmarshal(b, &om); err != nil {
		return err
	}
	merged := merge(bm, om)
	out, _ := yaml.Marshal(merged)
	return yaml.Unmarshal(out, base)
}

func merge(dst, src map[string]any) map[string]any {
	for k, v := range src {
		if sm, ok := v.(map[string]any); ok {
			if dm, ok := dst[k].(map[string]any); ok {
				dst[k] = merge(dm, sm)
				continue
			}
		}
		dst[k] = v
	}
	return dst
}

// loadProfileFile reads a user profile. It must declare `extends: k8s:1.32`
// (or similar); every other field overlays the base.
func loadProfileFile(path string, reading map[string]bool) (*Target, error) {
	id := path
	if abs, err := filepath.Abs(path); err == nil {
		id = abs
	}
	if reading[id] {
		return nil, fmt.Errorf("%s: profile extends itself", path)
	}
	reading[id] = true
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var head struct {
		Extends string `yaml:"extends"`
		Profile string `yaml:"profile"`
	}
	if err := yaml.Unmarshal(b, &head); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if head.Extends == "" {
		return nil, fmt.Errorf("%s: profile must set `extends: <name>:<version>`", path)
	}
	base, err := resolve(head.Extends, reading)
	if err != nil {
		return nil, err
	}
	short := base.Display
	if err := overlayBytes(base, b); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if base.Display != short {
		base.Display = short + " (" + base.Display + ")"
	}
	if head.Profile == "" {
		base.Profile = strings.TrimSuffix(strings.TrimSuffix(fileBase(path), ".yaml"), ".yml")
	}
	return base, nil
}

func fileBase(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		return p[i+1:]
	}
	return p
}

// Entry describes one shipped target or profile for `kubeport targets`.
type Entry struct {
	ID         string
	Display    string
	Kubernetes string
	Profiles   []string
}

// List enumerates every embedded target.
func List() ([]Entry, error) {
	var out []Entry
	names, err := fs.ReadDir(data, "data")
	if err != nil {
		return nil, err
	}
	for _, d := range names {
		if !d.IsDir() {
			continue
		}
		files, _ := fs.ReadDir(data, "data/"+d.Name())
		var profiles []string
		if pf, err := fs.ReadDir(data, "data/"+d.Name()+"/profiles"); err == nil {
			for _, p := range pf {
				profiles = append(profiles, strings.TrimSuffix(p.Name(), ".yaml"))
			}
		}
		for _, f := range files {
			if f.IsDir() || !strings.HasSuffix(f.Name(), ".yaml") {
				continue
			}
			t, err := loadEmbedded("data/" + d.Name() + "/" + f.Name())
			if err != nil {
				return nil, err
			}
			out = append(out, Entry{ID: t.ID(), Display: t.Display, Kubernetes: t.Kubernetes, Profiles: profiles})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func latestVersion(name string) (string, error) {
	files, err := fs.ReadDir(data, "data/"+name)
	if err != nil {
		return "", fmt.Errorf("unknown distribution %q (k3s, k8s, openshift)", name)
	}
	var versions []string
	for _, f := range files {
		if !f.IsDir() && strings.HasSuffix(f.Name(), ".yaml") {
			versions = append(versions, strings.TrimSuffix(f.Name(), ".yaml"))
		}
	}
	if len(versions) == 0 {
		return "", fmt.Errorf("no versions for %s", name)
	}
	sort.Slice(versions, func(i, j int) bool { return versionLess(versions[j], versions[i]) })
	return versions[0], nil
}

func versionLess(a, b string) bool {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) && i < len(pb); i++ {
		x, _ := strconv.Atoi(pa[i])
		y, _ := strconv.Atoi(pb[i])
		if x != y {
			return x < y
		}
	}
	return len(pa) < len(pb)
}

// ProfileTemplate returns a starter profile file for `kubeport profile init`,
// filled with the facts of the base target.
func ProfileTemplate(extends string, base *Target) string {
	list := func(l []string) string { return "[" + strings.Join(l, ", ") + "]" }
	var b strings.Builder
	fmt.Fprintf(&b, `# kubeport cluster profile
# Describe what YOUR cluster accepts. Anything omitted inherits from `+"`extends`"+`.
# The values below are those of %s: change what differs.
extends: %s
profile: my-cluster
display: My production cluster

# Admission: for OpenShift keep scc; for k8s/k3s choose psa + level
# (privileged, baseline or restricted).
admission: %s
`, extends, extends, base.Admission)
	if base.Admission == "psa" {
		fmt.Fprintf(&b, "psa_level: %s\n", base.PSALevel)
	}
	if len(base.Storage.Classes) > 0 {
		fmt.Fprintf(&b, "\nstorage:\n  classes: %s\n  default_class: %q\n  rwx_classes: %s\n",
			list(base.Storage.Classes), base.Storage.DefaultClass, list(base.Storage.RWXClasses))
	} else {
		b.WriteString(`
# StorageClasses of the cluster. When set, any other class is an error.
# storage:
#   classes: [fast, shared]
#   default_class: fast
#   rwx_classes: [shared]
#   mapping:            # foreign class: class of this cluster
#     local-path: fast
`)
	}
	if base.Ingress.DefaultClass != "" {
		fmt.Fprintf(&b, "\ningress:\n  default_class: %s\n", base.Ingress.DefaultClass)
	} else {
		b.WriteString("\n# ingress:\n#   default_class: nginx\n#   controller: nginx\n")
	}
	b.WriteString("\n# CRD API groups installed on the cluster (kubectl api-resources -o name | awk -F. 'NF>1{sub($1\".\",\"\");print}' | sort -u)\napi_groups:\n")
	for _, g := range base.APIGroups {
		b.WriteString("  - " + g + "\n")
	}
	fmt.Fprintf(&b, "\nload_balancer: %t\nquotas_enforced: %t\nnetwork_policy_default_deny: %t\n",
		base.LoadBalancer, base.QuotasEnforced, base.NetworkPolicyDefaultDeny)
	return b.String()
}
