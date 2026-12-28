package control

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"sort"
	"strings"
)

// Helm runs each tenant as a release of Taisclann's Helm chart in a namespace
// of its own (taisclann-<id>), with the chart's tenant settings: a network
// policy that admits only the ingress controller and the control plane and
// lets the instance reach nothing else inside the cluster, its own
// service account (for the key service), and the wrapped key in a secret of
// its namespace. The control plane needs helm and kubectl, and rights to
// manage those namespaces.
type Helm struct {
	Run Runner
	// Chart is the chart: a folder (deploy/helm/taisclann in the image) or
	// oci://ghcr.io/... reference.
	Chart string
	// Values is a values file of the operator's added to every release
	// (ingress class, storage class, resources, the key service).
	Values string
	// IngressNamespace and ControlNamespace are the namespaces whose pods
	// may reach tenants.
	IngressNamespace string
	ControlNamespace string
	// ClusterCIDRs are the pod and service ranges tenants may not reach,
	// apart from DNS and the control plane's feed mirror.
	ClusterCIDRs []string
	// ServiceAccountAnnotations are given to each tenant's service account,
	// with {{id}} replaced by the tenant ID (for IAM roles per tenant).
	ServiceAccountAnnotations map[string]string
}

const release = "taisclann"

func (h *Helm) Name() string { return "helm" }

func namespace(id string) string { return "taisclann-" + id }

func (h *Helm) runner() Runner {
	if h.Run == nil {
		return ExecRunner
	}
	return h.Run
}

// values builds the release's values. Secrets go in a file only helm reads.
func (h *Helm) values(s Spec) map[string]any {
	extra := []map[string]string{}
	keys := make([]string, 0, len(s.Env))
	for k := range s.Env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		switch k {
		case "TAISCLANN_PUBLIC_URL", "TAISCLANN_TENANT_ID", "TAISCLANN_KEY_PROVIDER", "TAISCLANN_KEY_REF":
			continue // set through the chart's own values
		}
		extra = append(extra, map[string]string{"name": k, "value": s.Env[k]})
	}
	ann := map[string]string{}
	for k, v := range h.ServiceAccountAnnotations {
		ann[k] = strings.ReplaceAll(v, "{{id}}", s.ID)
	}
	return map[string]any{
		"publicUrl": s.PublicURL,
		"image":     map[string]any{"repository": s.Image, "tag": s.Version},
		"tenant":    map[string]any{"id": s.ID},
		"keyProvider": map[string]any{
			"name":       s.Env["TAISCLANN_KEY_PROVIDER"],
			"keyRef":     s.Env["TAISCLANN_KEY_REF"],
			"wrappedKey": s.Secrets["TAISCLANN_DB_KEY_WRAPPED"],
		},
		"setupToken":     map[string]any{"enabled": true, "value": s.Secrets["TAISCLANN_SETUP_TOKEN"]},
		"serviceAccount": map[string]any{"create": true, "annotations": ann},
		"networkPolicy": map[string]any{
			"enabled": true, "ingressNamespace": h.IngressNamespace, "controlNamespace": h.ControlNamespace,
			"egress": map[string]any{"enabled": true, "clusterCIDRs": h.ClusterCIDRs},
		},
		"extraEnv": extra,
	}
}

func (h *Helm) Apply(ctx context.Context, s Spec) error {
	if !validID(s.ID) {
		return errors.New("bad tenant ID")
	}
	f, err := os.CreateTemp("", "taisclann-values-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if err := json.NewEncoder(f).Encode(h.values(s)); err != nil {
		f.Close()
		return err
	}
	f.Close()
	ns := namespace(s.ID)
	args := []string{"upgrade", "--install", release, h.Chart, "--namespace", ns, "--create-namespace", "--wait", "--timeout", "10m"}
	if h.Values != "" {
		args = append(args, "-f", h.Values)
	}
	args = append(args, "-f", f.Name()) // last, so the tenant's own settings win
	if _, err := h.runner()(ctx, nil, "helm", args...); err != nil {
		return err
	}
	_, err = h.runner()(ctx, nil, "kubectl", "label", "namespace", ns, "taisclann.io/tenant="+s.ID, "--overwrite")
	return err
}

func (h *Helm) scale(ctx context.Context, id, n string) error {
	_, err := h.runner()(ctx, nil, "kubectl", "--namespace", namespace(id), "scale", "statefulset", release, "--replicas="+n)
	return err
}

func (h *Helm) Suspend(ctx context.Context, id string) error { return h.scale(ctx, id, "0") }
func (h *Helm) Resume(ctx context.Context, id string) error  { return h.scale(ctx, id, "1") }

// Remove uninstalls the release and deletes the namespace, which takes the
// data volume and the secrets the chart keeps on uninstall with it.
func (h *Helm) Remove(ctx context.Context, id string) error {
	if !validID(id) {
		return errors.New("bad tenant ID")
	}
	ns := namespace(id)
	if out, err := h.runner()(ctx, nil, "helm", "uninstall", release, "--namespace", ns, "--wait"); err != nil &&
		!strings.Contains(strings.ToLower(string(out)+err.Error()), "not found") {
		return err
	}
	if out, err := h.runner()(ctx, nil, "kubectl", "delete", "namespace", ns, "--wait=true", "--timeout=5m"); err != nil &&
		!strings.Contains(strings.ToLower(string(out)+err.Error()), "not found") {
		return err
	}
	return nil
}

func (h *Helm) Status(ctx context.Context, id string) (Status, error) {
	ns := namespace(id)
	url := "https://" + release + "." + ns + ".svc:8443"
	out, err := h.runner()(ctx, nil, "kubectl", "--namespace", ns, "get", "statefulset", release, "-o", "json")
	if err != nil {
		return Status{URL: url}, err
	}
	var st struct {
		Status struct {
			ReadyReplicas int `json:"readyReplicas"`
		} `json:"status"`
	}
	if err := json.Unmarshal(out, &st); err != nil {
		return Status{URL: url}, err
	}
	return Status{Running: st.Status.ReadyReplicas > 0, URL: url}, nil
}
