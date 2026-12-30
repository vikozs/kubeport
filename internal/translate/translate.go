// Package translate applies deterministic, semantics-preserving rewrites for
// findings that rules marked as fixable. Anything ambiguous is recorded as a
// manual note instead of guessed.
package translate

import (
	"fmt"
	"sort"
	"strings"

	"github.com/vikozs/kubeport/internal/model"
	"github.com/vikozs/kubeport/internal/ocptemplate"
	"github.com/vikozs/kubeport/internal/rules"
	"github.com/vikozs/kubeport/internal/targets"
)

// Change is one applied rewrite.
type Change struct {
	Object      string `json:"object"`
	Source      string `json:"source"`
	Rule        string `json:"rule"`
	Description string `json:"description"`
}

// Note is something a human must finish.
type Note struct {
	Object  string `json:"object"`
	Source  string `json:"source"`
	Rule    string `json:"rule"`
	Message string `json:"message"`
}

// Result of a translation run.
type Result struct {
	Changes []Change `json:"changes"`
	Notes   []Note   `json:"notes"`
	// Modified marks objects whose Data changed and must be re-serialised.
	Modified map[*model.Object]bool `json:"-"`
	// Replaced maps an original object to the objects that replace it (Template
	// expansion, Route<->Ingress, DeploymentConfig->Deployment).
	Replaced map[*model.Object][]*model.Object `json:"-"`
}

func (r *Result) change(o *model.Object, rule, desc string) {
	r.Changes = append(r.Changes, Change{Object: o.Ref(), Source: o.Source, Rule: rule, Description: desc})
	r.Modified[o] = true
}

func (r *Result) note(o *model.Object, rule, msg string) {
	n := Note{Object: o.Ref(), Source: o.Source, Rule: rule, Message: msg}
	for _, have := range r.Notes {
		if have == n {
			return
		}
	}
	r.Notes = append(r.Notes, n)
}

type key struct {
	obj  *model.Object
	rule string
}

// Apply rewrites the bundle in place for one target and returns what it did.
// A rewrite can bring up new findings (the objects of an expanded Template, the
// pods of a converted DeploymentConfig), so it repeats until nothing changes.
func Apply(c *rules.Context, opt rules.Options) *Result {
	res := &Result{Modified: map[*model.Object]bool{}, Replaced: map[*model.Object][]*model.Object{}}
	done := map[key]bool{}
	for before := -1; len(res.Changes) != before; {
		before = len(res.Changes)
		res.pass(c, rules.Run(c, opt), done)
	}
	sort.SliceStable(res.Changes, func(i, j int) bool { return res.Changes[i].Source < res.Changes[j].Source })
	return res
}

func (res *Result) pass(c *rules.Context, findings []rules.Finding, done map[key]bool) {
	b, to := c.Bundle, c.To
	for _, f := range findings {
		if !f.Fixable || f.Obj() == nil {
			continue
		}
		k := key{f.Obj(), f.Rule}
		if done[k] {
			continue
		}
		done[k] = true
		obj := f.Obj()
		switch f.Rule {
		case "sec/run-as-root":
			fixRunAsRoot(res, obj)
		case "sec/fixed-uid":
			fixFixedUID(res, obj)
		case "sec/capabilities":
			fixCapabilities(res, obj)
		case "sec/allow-privilege-escalation":
			fixPrivEsc(res, obj)
		case "sec/seccomp-profile":
			fixSeccomp(res, obj)
		case "stor/storageclass-missing":
			fixStorageClass(res, obj, to, b)
		case "net/route-on-non-openshift":
			routeToIngress(res, obj, to, b)
		case "net/ingress-on-openshift":
			ingressToRoute(res, obj, b)
		case "net/foreign-ingress-annotations":
			fixIngressClass(res, obj, to)
		case "api/removed", "api/deprecated":
			fixAPIVersion(res, obj, f.Rule, to)
		case "ocp/template-object":
			expandTemplate(res, obj)
		case "ocp/deploymentconfig":
			dcToDeployment(res, obj, b)
		}
	}

	// Swap replaced objects into the bundle, preserving order.
	if len(res.Replaced) > 0 {
		var objs []*model.Object
		for _, o := range b.Objects {
			if repl, ok := res.Replaced[o]; ok {
				objs = append(objs, repl...)
				continue
			}
			objs = append(objs, o)
		}
		b.Objects = objs
	}
}

// ------------------------------------------------------------- security fixes

func podSC(ps model.PodSpec) map[string]any {
	sc, ok := ps.Spec["securityContext"].(map[string]any)
	if !ok {
		sc = map[string]any{}
		ps.Spec["securityContext"] = sc
	}
	return sc
}

func ctrSC(ct model.Container) map[string]any {
	sc, ok := ct.Spec["securityContext"].(map[string]any)
	if !ok {
		sc = map[string]any{}
		ct.Spec["securityContext"] = sc
	}
	return sc
}

func fixRunAsRoot(r *Result, o *model.Object) {
	for _, ps := range o.PodSpecs() {
		sc := podSC(ps)
		if n, ok := model.Int64(sc["runAsUser"]); ok && n == 0 {
			r.note(o, "sec/run-as-root", "pod explicitly runs as UID 0; not changed. Rebuild the image for a non-root user.")
			continue
		}
		sc["runAsNonRoot"] = true
		for _, ct := range ps.Containers() {
			csc := ct.SecurityContext()
			if csc == nil {
				continue
			}
			if b, ok := model.Bool(csc["runAsNonRoot"]); ok && !b {
				delete(csc, "runAsNonRoot")
			}
			if n, ok := model.Int64(csc["runAsUser"]); ok && n == 0 {
				r.note(o, "sec/run-as-root", fmt.Sprintf("container %q explicitly runs as UID 0; not changed", ct.Name))
			}
		}
		r.change(o, "sec/run-as-root", "set "+ps.Path+".securityContext.runAsNonRoot=true")
	}
}

func fixFixedUID(r *Result, o *model.Object) {
	for _, ps := range o.PodSpecs() {
		var removed []string
		sc := podSC(ps)
		for _, k := range []string{"runAsUser", "runAsGroup", "fsGroup"} {
			if n, ok := model.Int64(sc[k]); ok && (n != 0 || k == "fsGroup") {
				delete(sc, k)
				removed = append(removed, "pod."+k)
			}
		}
		sc["runAsNonRoot"] = true
		for _, ct := range ps.Containers() {
			csc := ct.SecurityContext()
			if csc == nil {
				continue
			}
			for _, k := range []string{"runAsUser", "runAsGroup"} {
				if n, ok := model.Int64(csc[k]); ok && n != 0 {
					delete(csc, k)
					removed = append(removed, ct.Name+"."+k)
				}
			}
		}
		if len(removed) > 0 {
			r.change(o, "sec/fixed-uid", "removed "+strings.Join(removed, ", ")+"; kept runAsNonRoot=true (OpenShift assigns the UID). Make sure the image's writable paths are group-writable by GID 0.")
		}
	}
}

func fixCapabilities(r *Result, o *model.Object) {
	for _, ps := range o.PodSpecs() {
		var names []string
		for _, ct := range ps.Containers() {
			sc := ctrSC(ct)
			caps, ok := sc["capabilities"].(map[string]any)
			if !ok {
				caps = map[string]any{}
				sc["capabilities"] = caps
			}
			has := false
			for _, d := range asList(caps["drop"]) {
				if strings.EqualFold(model.Str(d), "ALL") {
					has = true
				}
			}
			if !has {
				caps["drop"] = []any{"ALL"}
				names = append(names, ct.Name)
			}
		}
		if len(names) > 0 {
			r.change(o, "sec/capabilities", "added capabilities.drop [ALL] to "+strings.Join(names, ", "))
		}
	}
}

func fixPrivEsc(r *Result, o *model.Object) {
	for _, ps := range o.PodSpecs() {
		var names []string
		for _, ct := range ps.Containers() {
			sc := ctrSC(ct)
			if b, ok := model.Bool(sc["allowPrivilegeEscalation"]); ok && !b {
				continue
			}
			sc["allowPrivilegeEscalation"] = false
			names = append(names, ct.Name)
		}
		if len(names) > 0 {
			r.change(o, "sec/allow-privilege-escalation", "set allowPrivilegeEscalation=false on "+strings.Join(names, ", "))
		}
	}
}

func fixSeccomp(r *Result, o *model.Object) {
	for _, ps := range o.PodSpecs() {
		sc := podSC(ps)
		if _, ok := sc["seccompProfile"]; ok {
			continue
		}
		sc["seccompProfile"] = map[string]any{"type": "RuntimeDefault"}
		r.change(o, "sec/seccomp-profile", "set "+ps.Path+".securityContext.seccompProfile.type=RuntimeDefault")
	}
}

// -------------------------------------------------------------- storage fix

func fixStorageClass(r *Result, o *model.Object, to *targets.Target, b *model.Bundle) {
	apply := func(spec map[string]any, where string) {
		class := model.Str(spec["storageClassName"])
		if class == "" || to.HasStorageClass(class) || rules.BundledClass(b, class) != nil {
			return
		}
		repl := to.ReplacementClass(class, rules.WantsRWX(spec))
		if repl == "" {
			r.note(o, "stor/storageclass-missing", fmt.Sprintf("%s: no mapping for StorageClass %q on %s; add storage.mapping to a profile", where, class, to.ID()))
			return
		}
		spec["storageClassName"] = repl
		r.change(o, "stor/storageclass-missing", fmt.Sprintf("%s: storageClassName %s -> %s", where, class, repl))
	}
	if o.Kind() == "PersistentVolumeClaim" {
		if s, ok := o.Data["spec"].(map[string]any); ok {
			apply(s, "spec")
		}
	}
	if o.Kind() == "StatefulSet" {
		if l, ok := o.Get("spec.volumeClaimTemplates"); ok {
			for i, t := range asList(l) {
				if tm, ok := t.(map[string]any); ok {
					if s, ok := tm["spec"].(map[string]any); ok {
						apply(s, fmt.Sprintf("volumeClaimTemplates[%d]", i))
					}
				}
			}
		}
	}
}

// ------------------------------------------------------------ Route<->Ingress

func metaCopy(o *model.Object, dropPrefixes ...string) (map[string]any, []string) {
	md := map[string]any{}
	src, _ := o.Data["metadata"].(map[string]any)
	var dropped []string
	for _, k := range []string{"name", "namespace", "labels"} {
		if v, ok := src[k]; ok {
			md[k] = v
		}
	}
	if ann, ok := src["annotations"].(map[string]any); ok {
		keep := map[string]any{}
		for k, v := range ann {
			drop := false
			for _, p := range dropPrefixes {
				if strings.HasPrefix(k, p) {
					drop = true
				}
			}
			if drop {
				dropped = append(dropped, k)
			} else {
				keep[k] = v
			}
		}
		if len(keep) > 0 {
			md["annotations"] = keep
		}
	}
	sort.Strings(dropped)
	return md, dropped
}

// servicePort translates spec.port.targetPort of a Route, which is a port of
// the pods, to the port of the Service that an Ingress has to name.
func servicePort(r *Result, o, service *model.Object, svc string, spec map[string]any) map[string]any {
	const rule = "net/route-on-non-openshift"
	want, _ := model.Get(spec, "port.targetPort")
	if n, ok := model.Int64(want); ok {
		for _, p := range servicePorts(service) {
			if pn, ok := model.Int64(p["port"]); ok && podPort(p) == any(n) {
				return map[string]any{"number": pn}
			}
		}
		if service == nil {
			r.note(o, rule, fmt.Sprintf("Service %s is not in the input: the Ingress uses port %d, which is the port of the pods; set it to the port of the Service if they differ", svc, n))
		} else {
			r.note(o, rule, fmt.Sprintf("no port of Service %s leads to pod port %d; check the Ingress backend", svc, n))
		}
		return map[string]any{"number": n}
	}
	if s := model.Str(want); s != "" {
		return map[string]any{"name": s} // both name the port of the Service
	}
	if ports := servicePorts(service); len(ports) > 0 {
		if n, ok := model.Int64(ports[0]["port"]); ok {
			return map[string]any{"number": n}
		}
	}
	r.note(o, rule, fmt.Sprintf("could not determine the Service port for %s; Ingress backend set to port 80, verify", svc))
	return map[string]any{"number": int64(80)}
}

func servicePorts(service *model.Object) []map[string]any {
	if service == nil {
		return nil
	}
	v, _ := service.Get("spec.ports")
	var out []map[string]any
	for _, p := range asList(v) {
		if m, ok := p.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

// podPort is where a Service port leads: an int64, or the name of a container port.
func podPort(p map[string]any) any {
	v := p["targetPort"]
	if v == nil {
		v = p["port"]
	}
	if n, ok := model.Int64(v); ok {
		return n
	}
	return model.Str(v)
}

func routeToIngress(r *Result, o *model.Object, to *targets.Target, b *model.Bundle) {
	spec, _ := o.Data["spec"].(map[string]any)
	toRef, _ := spec["to"].(map[string]any)
	svc := model.Str(toRef["name"])
	if svc == "" {
		r.note(o, "net/route-on-non-openshift", "Route has no spec.to.name; not converted")
		return
	}
	port := servicePort(r, o, b.Service(o.Namespace(), svc), svc, spec)
	md, dropped := metaCopy(o, "haproxy.router.openshift.io/", "openshift.io/", "route.openshift.io/")
	ann, _ := md["annotations"].(map[string]any)
	if ann == nil {
		ann = map[string]any{}
	}
	if allow := rules.RouteAllowlist(o); allow != "" {
		key := rules.SourceRangeAnnotation(to)
		if key == "" {
			r.note(o, "net/route-on-non-openshift", "Route admits only "+allow+"; not converted, because the Ingress would be open to everyone")
			return
		}
		ann[key] = allow
	}
	if alt := asList(spec["alternateBackends"]); len(alt) > 0 {
		r.note(o, "net/route-on-non-openshift", fmt.Sprintf("Route splits traffic with %d alternate backend(s); the Ingress sends everything to %s", len(alt), svc))
	}
	path := model.Str(spec["path"])
	if path == "" {
		path = "/"
	}
	rule := map[string]any{
		"http": map[string]any{"paths": []any{map[string]any{
			"path": path, "pathType": "Prefix",
			"backend": map[string]any{"service": map[string]any{"name": svc, "port": port}},
		}}},
	}
	host := model.Str(spec["host"])
	if host != "" {
		rule["host"] = host
	} else {
		r.note(o, "net/route-on-non-openshift", "Route relied on an OpenShift-generated hostname; set a host on the Ingress")
	}
	ing := map[string]any{
		"apiVersion": "networking.k8s.io/v1",
		"kind":       "Ingress",
		"metadata":   md,
		"spec":       map[string]any{"rules": []any{rule}},
	}
	if to.Ingress.ClassAnnotation {
		ann["kubernetes.io/ingress.class"] = to.Ingress.DefaultClass
	} else if to.Ingress.DefaultClass != "" {
		ing["spec"].(map[string]any)["ingressClassName"] = to.Ingress.DefaultClass
	}
	traefik := to.IsK3s() || to.Ingress.DefaultClass == "traefik"
	if tls, ok := spec["tls"].(map[string]any); ok {
		term := model.Str(tls["termination"])
		secret := o.Name() + "-tls"
		tlsEntry := map[string]any{"secretName": secret}
		if host != "" {
			tlsEntry["hosts"] = []any{host}
		}
		ing["spec"].(map[string]any)["tls"] = []any{tlsEntry}
		switch term {
		case "passthrough":
			if rules.RunsNginx(to) {
				ann["nginx.ingress.kubernetes.io/ssl-passthrough"] = "true"
			} else {
				r.note(o, "net/route-on-non-openshift", "passthrough termination: the Ingress controller must be configured for TLS passthrough (Traefik needs an IngressRouteTCP); review")
			}
			delete(ing["spec"].(map[string]any), "tls")
		case "reencrypt":
			r.note(o, "net/route-on-non-openshift", "re-encrypt termination: add the controller's backend-TLS annotation (e.g. nginx.ingress.kubernetes.io/backend-protocol: HTTPS) and review destinationCACertificate")
		}
		if model.Str(tls["certificate"]) != "" || model.Str(tls["key"]) != "" {
			r.note(o, "net/route-on-non-openshift", fmt.Sprintf("Route carried an inline certificate; create a TLS Secret named %q from it (or use cert-manager)", secret))
		} else if term != "passthrough" {
			r.note(o, "net/route-on-non-openshift", fmt.Sprintf("Ingress expects a TLS Secret named %q; the Route used the router's default certificate", secret))
		}
		switch policy := model.Str(tls["insecureEdgeTerminationPolicy"]); {
		case policy == "Redirect":
			if rules.RunsNginx(to) {
				ann["nginx.ingress.kubernetes.io/ssl-redirect"] = "true"
			} else if traefik {
				ann["traefik.ingress.kubernetes.io/router.entrypoints"] = "web,websecure"
				r.note(o, "net/route-on-non-openshift", "HTTP->HTTPS redirect: add a Traefik redirectScheme middleware (not expressible as a plain Ingress annotation)")
			} else {
				r.note(o, "net/route-on-non-openshift", "HTTP->HTTPS redirect must be configured on the target's Ingress controller")
			}
		case policy == "Allow":
			if rules.RunsNginx(to) { // it redirects by default as soon as there is TLS
				ann["nginx.ingress.kubernetes.io/ssl-redirect"] = "false"
			}
		case term == "passthrough" || rules.RunsNginx(to):
			// No plain HTTP: passthrough has none, and ingress-nginx redirects it.
		case traefik:
			ann["traefik.ingress.kubernetes.io/router.entrypoints"] = "websecure"
		case to.Ingress.ClassAnnotation:
			ann["kubernetes.io/ingress.allow-http"] = "false"
		default:
			r.note(o, "net/route-on-non-openshift", "the Route served no plain HTTP; turn it off for this Ingress in the target's controller")
		}
	}
	if len(ann) > 0 {
		md["annotations"] = ann
	}
	if len(dropped) > 0 {
		r.note(o, "net/route-on-non-openshift", "dropped OpenShift router annotations: "+strings.Join(dropped, ", "))
	}
	n := &model.Object{Data: ing, Source: o.Source, Index: o.Index}
	r.Replaced[o] = []*model.Object{n}
	r.Changes = append(r.Changes, Change{Object: o.Ref(), Source: o.Source, Rule: "net/route-on-non-openshift", Description: "converted Route to networking.k8s.io/v1 Ingress " + n.Ref()})
	r.Modified[n] = true
}

// routePort translates the Service port an Ingress names to what a Route wants:
// the name of the Service port, or the number of the port on the pods. nil means
// that the Route needs none, because the Service has a single port.
func routePort(r *Result, o, service *model.Object, svc string, port any) any {
	n, numeric := model.Int64(port)
	if !numeric {
		return port // a name is a name in both
	}
	ports := servicePorts(service)
	for _, p := range ports {
		if pn, ok := model.Int64(p["port"]); !ok || pn != n {
			continue
		}
		if name := model.Str(p["name"]); name != "" {
			return name
		}
		if pod, ok := podPort(p).(int64); ok {
			return pod
		}
		return nil // an unnamed port is the only one
	}
	if service == nil {
		r.note(o, "net/ingress-on-openshift", fmt.Sprintf("Service %s is not in the input: the Route uses port %d, which is the port of the Service; set spec.port.targetPort to the port of the pods if they differ", svc, n))
	} else {
		r.note(o, "net/ingress-on-openshift", fmt.Sprintf("Service %s has no port %d; check spec.port of the Route", svc, n))
	}
	return n
}

func ingressToRoute(r *Result, o *model.Object, b *model.Bundle) {
	if why := rules.IngressToRouteBlocker(o); why != "" {
		r.note(o, "net/ingress-on-openshift", why+"; not converted")
		return
	}
	rulesV, _ := o.Get("spec.rules")
	rm, _ := asList(rulesV)[0].(map[string]any)
	http, _ := rm["http"].(map[string]any)
	paths := asList(http["paths"])
	var backend map[string]any
	path := ""
	if len(paths) == 1 {
		pm, _ := paths[0].(map[string]any)
		path = model.Str(pm["path"])
		backend, _ = pm["backend"].(map[string]any)
	} else if db, ok := o.Get("spec.defaultBackend"); ok {
		backend, _ = db.(map[string]any)
	}
	svcM, _ := backend["service"].(map[string]any)
	svc := model.Str(svcM["name"])
	if svc == "" { // extensions/v1beta1 shape
		svc = model.Str(backend["serviceName"])
	}
	if svc == "" {
		r.note(o, "net/ingress-on-openshift", "Ingress has no backend service; not converted")
		return
	}
	var targetPort any
	if pm, ok := svcM["port"].(map[string]any); ok {
		if n, ok := model.Int64(pm["number"]); ok {
			targetPort = n
		} else if s := model.Str(pm["name"]); s != "" {
			targetPort = s
		}
	} else if v, ok := backend["servicePort"]; ok {
		targetPort = v
	}
	if targetPort != nil {
		targetPort = routePort(r, o, b.Service(o.Namespace(), svc), svc, targetPort)
	}
	md, dropped := metaCopy(o, "traefik.", "nginx.", "alb.", "kubernetes.io/ingress.", "ingress.kubernetes.io/", "networking.gke.io/", "cloud.google.com/", "kong", "konghq.com/", "projectcontour.io/", "appgw.")
	spec := map[string]any{
		"to": map[string]any{"kind": "Service", "name": svc},
	}
	if host := model.Str(rm["host"]); host != "" {
		spec["host"] = host
	}
	if path != "" && path != "/" {
		spec["path"] = path
	}
	if targetPort != nil {
		spec["port"] = map[string]any{"targetPort": targetPort}
	}
	if tls, ok := o.Get("spec.tls"); ok && len(asList(tls)) > 0 {
		spec["tls"] = map[string]any{"termination": "edge", "insecureEdgeTerminationPolicy": "Redirect"}
		tm, _ := asList(tls)[0].(map[string]any)
		if s := model.Str(tm["secretName"]); s != "" {
			r.note(o, "net/ingress-on-openshift", fmt.Sprintf("Route uses the router's default certificate; to keep the certificate from Secret %q, paste it into spec.tls.certificate/key or use cert-manager's openshift-routes integration", s))
		}
	}
	route := map[string]any{"apiVersion": "route.openshift.io/v1", "kind": "Route", "metadata": md, "spec": spec}
	n := &model.Object{Data: route, Source: o.Source, Index: o.Index}
	r.Replaced[o] = []*model.Object{n}
	r.Changes = append(r.Changes, Change{Object: o.Ref(), Source: o.Source, Rule: "net/ingress-on-openshift", Description: "converted Ingress to route.openshift.io/v1 Route " + n.Ref()})
	r.Modified[n] = true
	if len(dropped) > 0 {
		r.note(o, "net/ingress-on-openshift", "dropped controller annotations with no Route equivalent: "+strings.Join(dropped, ", ")+". Re-express rewrites/timeouts with haproxy.router.openshift.io/* annotations")
	}
}

func fixIngressClass(r *Result, o *model.Object, to *targets.Target) {
	if to.Ingress.DefaultClass == "" {
		return
	}
	spec, _ := o.Data["spec"].(map[string]any)
	if spec == nil {
		return
	}
	class := to.Ingress.DefaultClass
	old := rules.IngressClass(o)
	ann := o.Annotations()
	delete(spec, "ingressClassName")
	delete(ann, "kubernetes.io/ingress.class")
	where := "spec.ingressClassName"
	if to.Ingress.ClassAnnotation {
		if old == "gce-internal" { // a load balancer inside the VPC must stay there
			class = old
		}
		where = "class annotation"
		if ann == nil {
			ann = map[string]any{}
			model.Set(o.Data, "metadata.annotations", ann)
		}
		ann["kubernetes.io/ingress.class"] = class
	} else {
		spec["ingressClassName"] = class
	}
	if old == "" {
		old = "(unset)"
	}
	r.change(o, "net/foreign-ingress-annotations", fmt.Sprintf("%s %s -> %s; controller-specific annotations left in place (ignored by the target)", where, old, class))
}

// --------------------------------------------------------------- API versions

func fixAPIVersion(r *Result, o *model.Object, rule string, to *targets.Target) {
	repl, ok := rules.APIRewrite(o)
	if !ok {
		return
	}
	old := o.APIVersion()
	o.Data["apiVersion"] = repl
	desc := fmt.Sprintf("apiVersion %s -> %s", old, repl)
	switch o.Kind() {
	case "Ingress":
		desc += convertIngressBackends(o, to)
	case "Deployment", "DaemonSet", "ReplicaSet", "StatefulSet":
		if _, ok := o.Get("spec.selector"); !ok {
			if labels, ok := o.Get("spec.template.metadata.labels"); ok {
				model.Set(o.Data, "spec.selector", map[string]any{"matchLabels": labels})
				desc += "; added required spec.selector from template labels"
			} else {
				r.note(o, rule, "apps/v1 requires spec.selector; the template has no labels to derive it from")
			}
		}
		onDelete := old == "extensions/v1beta1" && o.Kind() == "DaemonSet" || old == "apps/v1beta1" && o.Kind() == "StatefulSet"
		if _, set := o.Get("spec.updateStrategy.type"); onDelete && !set {
			model.Set(o.Data, "spec.updateStrategy.type", "OnDelete")
			desc += "; kept the old default updateStrategy OnDelete"
		}
	case "HorizontalPodAutoscaler":
		if v, has := o.Get("spec.metrics"); has && old == "autoscaling/v2beta1" {
			if m, ok := rules.HPAMetricsV2(v); ok {
				model.Set(o.Data, "spec.metrics", m)
				desc += "; converted spec.metrics to the v2 form"
			}
		}
	case "PodDisruptionBudget":
		if sel, ok := o.Get("spec.selector"); ok {
			if m, _ := sel.(map[string]any); len(m) == 0 {
				r.note(o, rule, "an empty spec.selector matched no pods in policy/v1beta1 and matches every pod of the namespace in policy/v1; review")
			}
		}
	case "PriorityLevelConfiguration":
		if l, _ := o.Get("spec.limited"); l != nil {
			if m, ok := l.(map[string]any); ok && m["assuredConcurrencyShares"] != nil {
				m["nominalConcurrencyShares"] = m["assuredConcurrencyShares"]
				delete(m, "assuredConcurrencyShares")
				desc += "; renamed assuredConcurrencyShares to nominalConcurrencyShares"
			}
		}
	}
	r.change(o, rule, desc)
}

// convertIngressBackends rewrites v1beta1 backend {serviceName, servicePort}
// into v1 backend {service: {name, port}} and adds pathType.
func convertIngressBackends(o *model.Object, to *targets.Target) string {
	conv := func(b map[string]any) {
		if b == nil || b["service"] != nil {
			return
		}
		name := model.Str(b["serviceName"])
		port := map[string]any{}
		if n, ok := model.Int64(b["servicePort"]); ok {
			port["number"] = n
		} else if s := model.Str(b["servicePort"]); s != "" {
			port["name"] = s
		}
		delete(b, "serviceName")
		delete(b, "servicePort")
		b["service"] = map[string]any{"name": name, "port": port}
	}
	n := 0
	if rl, ok := o.Get("spec.rules"); ok {
		for _, rv := range asList(rl) {
			rm, _ := rv.(map[string]any)
			http, _ := rm["http"].(map[string]any)
			for _, pv := range asList(http["paths"]) {
				pm, _ := pv.(map[string]any)
				if pm == nil {
					continue
				}
				if pm["pathType"] == nil {
					pm["pathType"] = "ImplementationSpecific"
				}
				if b, ok := pm["backend"].(map[string]any); ok {
					conv(b)
					n++
				}
			}
		}
	}
	spec, _ := o.Data["spec"].(map[string]any)
	if b, ok := spec["backend"].(map[string]any); ok {
		conv(b)
		spec["defaultBackend"] = b
		delete(spec, "backend")
		n++
	}
	if cls, ok := o.Annotations()["kubernetes.io/ingress.class"]; ok && spec != nil && !to.Ingress.ClassAnnotation {
		if spec["ingressClassName"] == nil {
			spec["ingressClassName"] = cls
		}
		delete(o.Annotations(), "kubernetes.io/ingress.class")
	}
	return fmt.Sprintf("; converted %d backend(s) to v1 shape and set pathType ImplementationSpecific", n)
}

// ------------------------------------------------------------- Template

func expandTemplate(r *Result, o *model.Object) {
	out, filled, unresolved := ocptemplate.Expand(o)
	if len(out) == 0 {
		r.note(o, "ocp/template-object", "Template has no objects; delete it")
		return
	}
	for _, n := range out {
		r.Modified[n] = true
	}
	r.Replaced[o] = out
	r.Changes = append(r.Changes, Change{Object: o.Ref(), Source: o.Source, Rule: "ocp/template-object",
		Description: fmt.Sprintf("expanded Template into %d object(s), substituting %d parameter default(s)", len(out), filled)})
	if len(unresolved) > 0 {
		r.note(o, "ocp/template-object", "parameters without a default were left as ${NAME} placeholders: "+strings.Join(unresolved, ", ")+". Provide values (a Helm values file or envsubst) before applying")
	}
}

// ------------------------------------------------------ DeploymentConfig

func dcToDeployment(r *Result, o *model.Object, b *model.Bundle) {
	spec, _ := o.Data["spec"].(map[string]any)
	md, _ := metaCopy(o, "openshift.io/", "image.openshift.io/")
	newSpec := map[string]any{}
	if v, ok := spec["replicas"]; ok {
		newSpec["replicas"] = v
	}
	if sel, ok := spec["selector"].(map[string]any); ok {
		if sel["matchLabels"] != nil || sel["matchExpressions"] != nil {
			newSpec["selector"] = sel
		} else {
			newSpec["selector"] = map[string]any{"matchLabels": sel}
		}
	} else if labels, ok := model.Get(spec, "template.metadata.labels"); ok {
		newSpec["selector"] = map[string]any{"matchLabels": labels}
	}
	if t, ok := spec["template"]; ok {
		newSpec["template"] = t
	}
	if v, ok := spec["minReadySeconds"]; ok {
		newSpec["minReadySeconds"] = v
	}
	if v, ok := spec["revisionHistoryLimit"]; ok {
		newSpec["revisionHistoryLimit"] = v
	}
	if v, ok := spec["paused"]; ok {
		newSpec["paused"] = v
	}
	if st, ok := spec["strategy"].(map[string]any); ok {
		typ := model.Str(st["type"])
		switch typ {
		case "Rolling", "":
			s := map[string]any{"type": "RollingUpdate"}
			if rp, ok := st["rollingParams"].(map[string]any); ok {
				ru := map[string]any{}
				if v, ok := rp["maxSurge"]; ok {
					ru["maxSurge"] = v
				}
				if v, ok := rp["maxUnavailable"]; ok {
					ru["maxUnavailable"] = v
				}
				if len(ru) > 0 {
					s["rollingUpdate"] = ru
				}
				if rp["pre"] != nil || rp["post"] != nil || rp["mid"] != nil {
					r.note(o, "ocp/deploymentconfig", "lifecycle hooks (rollingParams.pre/mid/post) have no Deployment equivalent; use init containers, Jobs or Argo Rollouts hooks")
				}
			}
			newSpec["strategy"] = s
		case "Recreate":
			newSpec["strategy"] = map[string]any{"type": "Recreate"}
			if rp, ok := st["recreateParams"].(map[string]any); ok && (rp["pre"] != nil || rp["post"] != nil || rp["mid"] != nil) {
				r.note(o, "ocp/deploymentconfig", "lifecycle hooks (recreateParams.pre/mid/post) have no Deployment equivalent")
			}
		case "Custom":
			r.note(o, "ocp/deploymentconfig", "Custom deployment strategy dropped; Deployment supports RollingUpdate and Recreate only")
		}
	}
	// Triggers.
	for _, tv := range asList(spec["triggers"]) {
		tm, _ := tv.(map[string]any)
		if model.Str(tm["type"]) == "ImageChange" {
			icp, _ := tm["imageChangeParams"].(map[string]any)
			from, _ := icp["from"].(map[string]any)
			r.note(o, "ocp/deploymentconfig", fmt.Sprintf("ImageChange trigger from %s %q dropped; set the container image to a fully qualified reference and drive rollouts from CI/GitOps", model.Str(from["kind"]), model.Str(from["name"])))
		}
	}
	// Empty images (filled in by ImageChange triggers) must be fixed by hand.
	dep := map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": md, "spec": newSpec}
	n := &model.Object{Data: dep, Source: o.Source, Index: o.Index}
	for _, ps := range n.PodSpecs() {
		for _, ct := range ps.Containers() {
			if strings.TrimSpace(model.Str(ct.Spec["image"])) == "" {
				r.note(o, "ocp/deploymentconfig", fmt.Sprintf("container %q has an empty image (was resolved by an ImageChange trigger); set it explicitly", ct.Name))
			}
		}
	}
	r.Replaced[o] = []*model.Object{n}
	r.Modified[n] = true
	r.Changes = append(r.Changes, Change{Object: o.Ref(), Source: o.Source, Rule: "ocp/deploymentconfig", Description: "converted DeploymentConfig to apps/v1 Deployment"})
	for _, h := range b.Objects {
		ref, _ := h.Get("spec.scaleTargetRef")
		m, _ := ref.(map[string]any)
		if h.Kind() == "HorizontalPodAutoscaler" && model.SameNamespace(h.Namespace(), o.Namespace()) &&
			model.Str(m["kind"]) == "DeploymentConfig" && model.Str(m["name"]) == o.Name() {
			m["kind"], m["apiVersion"] = "Deployment", "apps/v1"
			r.change(h, "ocp/deploymentconfig", "scaleTargetRef DeploymentConfig -> apps/v1 Deployment "+o.Name())
		}
	}
}

func asList(v any) []any {
	l, _ := v.([]any)
	return l
}
