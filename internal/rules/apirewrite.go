package rules

import (
	"strings"

	"github.com/vikozs/kubeport/internal/model"
)

// apiRewrites are the API versions `translate` can replace: the kinds whose
// fields are the same in the new version, or that it knows how to convert.
// CustomResourceDefinition, webhook configurations, CertificateSigningRequest
// and ResourceClaim need decisions that are not in the manifest.
var apiRewrites = map[string]string{
	"extensions/v1beta1 Ingress":                                      "networking.k8s.io/v1",
	"networking.k8s.io/v1beta1 Ingress":                               "networking.k8s.io/v1",
	"networking.k8s.io/v1beta1 IngressClass":                          "networking.k8s.io/v1",
	"extensions/v1beta1 Deployment":                                   "apps/v1",
	"extensions/v1beta1 DaemonSet":                                    "apps/v1",
	"extensions/v1beta1 ReplicaSet":                                   "apps/v1",
	"extensions/v1beta1 NetworkPolicy":                                "networking.k8s.io/v1",
	"apps/v1beta1 Deployment":                                         "apps/v1",
	"apps/v1beta2 Deployment":                                         "apps/v1",
	"apps/v1beta1 StatefulSet":                                        "apps/v1",
	"apps/v1beta2 StatefulSet":                                        "apps/v1",
	"apps/v1beta2 DaemonSet":                                          "apps/v1",
	"rbac.authorization.k8s.io/v1beta1 ClusterRole":                   "rbac.authorization.k8s.io/v1",
	"rbac.authorization.k8s.io/v1beta1 ClusterRoleBinding":            "rbac.authorization.k8s.io/v1",
	"rbac.authorization.k8s.io/v1beta1 Role":                          "rbac.authorization.k8s.io/v1",
	"rbac.authorization.k8s.io/v1beta1 RoleBinding":                   "rbac.authorization.k8s.io/v1",
	"batch/v1beta1 CronJob":                                           "batch/v1",
	"policy/v1beta1 PodDisruptionBudget":                              "policy/v1",
	"autoscaling/v2beta1 HorizontalPodAutoscaler":                     "autoscaling/v2",
	"autoscaling/v2beta2 HorizontalPodAutoscaler":                     "autoscaling/v2",
	"discovery.k8s.io/v1beta1 EndpointSlice":                          "discovery.k8s.io/v1",
	"node.k8s.io/v1beta1 RuntimeClass":                                "node.k8s.io/v1",
	"scheduling.k8s.io/v1beta1 PriorityClass":                         "scheduling.k8s.io/v1",
	"coordination.k8s.io/v1beta1 Lease":                               "coordination.k8s.io/v1",
	"storage.k8s.io/v1beta1 StorageClass":                             "storage.k8s.io/v1",
	"storage.k8s.io/v1beta1 CSIDriver":                                "storage.k8s.io/v1",
	"storage.k8s.io/v1beta1 CSINode":                                  "storage.k8s.io/v1",
	"storage.k8s.io/v1beta1 VolumeAttachment":                         "storage.k8s.io/v1",
	"storage.k8s.io/v1beta1 CSIStorageCapacity":                       "storage.k8s.io/v1",
	"flowcontrol.apiserver.k8s.io/v1beta1 FlowSchema":                 "flowcontrol.apiserver.k8s.io/v1",
	"flowcontrol.apiserver.k8s.io/v1beta2 FlowSchema":                 "flowcontrol.apiserver.k8s.io/v1",
	"flowcontrol.apiserver.k8s.io/v1beta3 FlowSchema":                 "flowcontrol.apiserver.k8s.io/v1",
	"flowcontrol.apiserver.k8s.io/v1beta1 PriorityLevelConfiguration": "flowcontrol.apiserver.k8s.io/v1",
	"flowcontrol.apiserver.k8s.io/v1beta2 PriorityLevelConfiguration": "flowcontrol.apiserver.k8s.io/v1",
	"flowcontrol.apiserver.k8s.io/v1beta3 PriorityLevelConfiguration": "flowcontrol.apiserver.k8s.io/v1",
}

// APIRewrite returns the version this object can be moved to automatically.
func APIRewrite(o *model.Object) (string, bool) {
	to, ok := apiRewrites[o.APIVersion()+" "+o.Kind()]
	if !ok {
		return "", false
	}
	switch o.APIVersion() + " " + o.Kind() {
	case "autoscaling/v2beta1 HorizontalPodAutoscaler":
		if v, has := o.Get("spec.metrics"); has && v != nil {
			if _, ok := HPAMetricsV2(v); !ok {
				return "", false
			}
		}
	case "discovery.k8s.io/v1beta1 EndpointSlice":
		eps, _ := o.Data["endpoints"].([]any)
		for _, e := range eps {
			if m, _ := e.(map[string]any); m["topology"] != nil {
				return "", false
			}
		}
	}
	return to, true
}

// HPAMetricsV2 converts the metrics of an autoscaling/v2beta1 autoscaler to the
// autoscaling/v2 form. ok is false when an entry has a shape it does not know.
func HPAMetricsV2(metrics any) (out []any, ok bool) {
	list, ok := metrics.([]any)
	if !ok {
		return nil, false
	}
	for _, mv := range list {
		m, _ := mv.(map[string]any)
		typ := model.Str(m["type"])
		if typ == "" {
			return nil, false
		}
		field := strings.ToLower(typ[:1]) + typ[1:]
		src, _ := m[field].(map[string]any)
		if src == nil {
			return nil, false
		}
		dst := map[string]any{}
		target := func(keys ...[3]string) bool { // old field, type, new field
			for _, k := range keys {
				if src[k[0]] != nil {
					dst["target"] = map[string]any{"type": k[1], k[2]: src[k[0]]}
					return true
				}
			}
			return false
		}
		metric := func(name, selector string) {
			mm := map[string]any{"name": src[name]}
			if src[selector] != nil {
				mm["selector"] = src[selector]
			}
			dst["metric"] = mm
		}
		done := false
		switch typ {
		case "Resource", "ContainerResource":
			dst["name"] = src["name"]
			if src["container"] != nil {
				dst["container"] = src["container"]
			}
			done = src["name"] != nil && target([3]string{"targetAverageUtilization", "Utilization", "averageUtilization"},
				[3]string{"targetAverageValue", "AverageValue", "averageValue"})
		case "Pods":
			metric("metricName", "selector")
			done = src["metricName"] != nil && target([3]string{"targetAverageValue", "AverageValue", "averageValue"})
		case "Object":
			metric("metricName", "selector")
			dst["describedObject"] = src["target"]
			done = src["metricName"] != nil && src["target"] != nil && target([3]string{"averageValue", "AverageValue", "averageValue"},
				[3]string{"targetValue", "Value", "value"})
		case "External":
			metric("metricName", "metricSelector")
			done = src["metricName"] != nil && target([3]string{"targetValue", "Value", "value"},
				[3]string{"targetAverageValue", "AverageValue", "averageValue"})
		}
		if !done {
			return nil, false
		}
		out = append(out, map[string]any{"type": typ, field: dst})
	}
	return out, true
}
