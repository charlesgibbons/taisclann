package adapters

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/adapter"
)

// On-premises and platform infrastructure: VMware vCenter and Kubernetes.

func init() {
	adapter.Register(vcenterAdapter{})
	adapter.Register(kubernetesAdapter{})
}

var caField = adapter.Field{Key: "caCert", Label: "CA certificate (PEM)", Type: "textarea", Group: "Advanced",
	Help: "If the server's certificate is signed by a private CA, paste that CA's certificate here. Certificate checks are never turned off."}

func httpsBase(raw, what string, allowHTTP bool) (string, error) {
	u, err := url.Parse(strings.TrimRight(raw, "/"))
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("the %s address should be like https://host", what)
	}
	if u.Scheme != "https" && !(allowHTTP && u.Scheme == "http") {
		return "", fmt.Errorf("the %s address must use https://", what)
	}
	return u.String(), nil
}

// ---- VMware vCenter -------------------------------------------------------

type vcenterAdapter struct{}

func (vcenterAdapter) Manifest() adapter.Manifest {
	return adapter.Manifest{
		Name: "vcenter", Title: "VMware vCenter", Category: "On-premises", Version: "1.0.0", Status: "core", Runs: "collector",
		Description: "Virtual machines, ESXi hosts and clusters from vCenter, with which host each machine runs on.",
		Types:       []string{"server", "cluster"},
		Fields: []adapter.Field{
			{Key: "url", Label: "vCenter address", Type: "url", Required: true, Group: "Connection", Placeholder: "https://vcenter.example.org"},
			{Key: "username", Label: "User name", Type: "text", Required: true, Group: "Connection", Placeholder: "taisclann@vsphere.local"},
			{Key: "password", Label: "Password", Type: "secret", Required: true, Group: "Connection"},
			{Key: "guestDetails", Label: "Guest details", Type: "bool", Default: true, Group: "Scope",
				Help: "Read each running machine's hostname, IP address and operating system from VMware Tools: one request per machine"},
			{Key: "poweredOff", Label: "Include powered-off machines", Type: "bool", Default: true, Group: "Scope"},
			caField,
			{Key: "allowHttp", Label: "Allow plain http://", Type: "bool", Default: false, Group: "Advanced", Help: "Only for test systems"},
		},
		Permissions: []adapter.Permission{{Name: "Read-only role", Detail: "A vCenter user with the built-in Read-only role, granted on the vCenter and propagated to its children. vCenter 7.0 Update 2 or later (the /api interface)."}},
		DocsURL:     "https://developer.broadcom.com/xapis/vsphere-automation-api/latest/",
	}
}

type vcenterClient struct {
	base, session string
	hc            *http.Client
}

func newVCenter(ctx context.Context, cfg adapter.Config) (*vcenterClient, error) {
	base, err := httpsBase(cfg.String("url"), "vCenter", cfg.Bool("allowHttp"))
	if err != nil {
		return nil, err
	}
	hc, err := clientWithCA(2*time.Minute, cfg.String("caCert"))
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/api/session", nil)
	if err != nil {
		return nil, err
	}
	req.SetBasicAuth(cfg.String("username"), cfg.Secret("password"))
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		return nil, errors.New("vCenter refused the user name or password")
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil, errors.New("vCenter has no /api/session: this needs vCenter 7.0 Update 2 or later")
	}
	var token string
	if resp.StatusCode/100 != 2 || json.NewDecoder(resp.Body).Decode(&token) != nil || token == "" {
		return nil, fmt.Errorf("vCenter did not open a session (%s)", resp.Status)
	}
	return &vcenterClient{base: base, session: token, hc: hc}, nil
}

func (v *vcenterClient) get(ctx context.Context, path string, out any) error {
	_, err := doJSON(ctx, v.hc, http.MethodGet, v.base+path, map[string]string{"vmware-api-session-id": v.session}, nil, out)
	return err
}

func (v *vcenterClient) close() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, _ = doJSON(ctx, v.hc, http.MethodDelete, v.base+"/api/session", map[string]string{"vmware-api-session-id": v.session}, nil, nil)
}

func (vcenterAdapter) Check(ctx context.Context, cfg adapter.Config) []adapter.Check {
	ctx, cancel := withTimeout(ctx, time.Minute)
	defer cancel()
	v, err := newVCenter(ctx, cfg)
	if err != nil {
		return []adapter.Check{{Name: "Sign in to vCenter", OK: false, Detail: err.Error()}}
	}
	defer v.close()
	out := []adapter.Check{{Name: "Sign in to vCenter", OK: true, Detail: "session opened"}}
	for _, p := range []struct{ name, path string }{{"Clusters", "/api/vcenter/cluster"}, {"Hosts", "/api/vcenter/host"}, {"Virtual machines", "/api/vcenter/vm"}} {
		var list []json.RawMessage
		err := v.get(ctx, p.path, &list)
		out = append(out, check(p.name, err, fmt.Sprintf("%d readable", len(list))))
	}
	return out
}

func (vcenterAdapter) Collect(ctx context.Context, cfg adapter.Config, out adapter.Emitter) (adapter.Result, error) {
	v, err := newVCenter(ctx, cfg)
	if err != nil {
		return adapter.Result{}, err
	}
	defer v.close()
	site := strings.ToLower(strings.TrimPrefix(strings.TrimPrefix(v.base, "https://"), "http://"))
	key := func(kind, id string) string { return "vcenter:" + site + ":" + kind + ":" + id }
	var clusters []struct {
		Cluster, Name string
		HAEnabled     bool `json:"ha_enabled"`
	}
	if err := v.get(ctx, "/api/vcenter/cluster", &clusters); err != nil {
		return adapter.Result{}, fmt.Errorf("clusters: %w", err)
	}
	var items []Item
	hostCluster := map[string]string{}
	for _, c := range clusters {
		var hosts []struct{ Host string }
		if err := v.get(ctx, "/api/vcenter/host?clusters="+url.QueryEscape(c.Cluster), &hosts); err != nil {
			return adapter.Result{}, fmt.Errorf("hosts of %s: %w", c.Name, err)
		}
		for _, h := range hosts {
			hostCluster[h.Host] = c.Cluster
		}
		items = append(items, Item{Type: "cluster", Key: key("cluster", c.Cluster), Match: []Match{{Field: "name", Value: c.Name}},
			Data: map[string]any{"name": c.Name, "kind": "vSphere", "hosts": float64(len(hosts)), "highAvailability": yesNo(c.HAEnabled)}})
	}
	var hosts []struct {
		Host, Name      string
		ConnectionState string `json:"connection_state"`
	}
	if err := v.get(ctx, "/api/vcenter/host", &hosts); err != nil {
		return adapter.Result{}, fmt.Errorf("hosts: %w", err)
	}
	vmHost := map[string]string{}
	for _, h := range hosts {
		data := map[string]any{"name": strings.ToLower(h.Name), "kind": "Physical", "role": "VMware ESXi host", "connectionState": h.ConnectionState}
		it := Item{Type: "server", Key: key("host", h.Host), Data: data, Match: []Match{{Field: "name", Value: strings.ToLower(h.Name)}}}
		if c := hostCluster[h.Host]; c != "" {
			it.Relations = []Relation{{Type: "member_of", ToType: "cluster", ToKey: key("cluster", c)}}
		}
		items = append(items, it)
		var vms []struct{ VM string }
		if err := v.get(ctx, "/api/vcenter/vm?hosts="+url.QueryEscape(h.Host), &vms); err != nil {
			return adapter.Result{}, fmt.Errorf("machines on %s: %w", h.Name, err)
		}
		for _, m := range vms {
			vmHost[m.VM] = h.Host
		}
	}
	var vms []struct {
		VM, Name   string
		PowerState string  `json:"power_state"`
		CPUCount   float64 `json:"cpu_count"`
		MemoryMiB  float64 `json:"memory_size_MiB"`
	}
	if err := v.get(ctx, "/api/vcenter/vm", &vms); err != nil {
		return adapter.Result{}, fmt.Errorf("machines: %w", err)
	}
	guest, poweredOff := true, true
	if x, set := cfg.Values["guestDetails"]; set {
		guest = x == true
	}
	if x, set := cfg.Values["poweredOff"]; set {
		poweredOff = x == true
	}
	for _, m := range vms {
		if !poweredOff && m.PowerState != "POWERED_ON" {
			continue
		}
		name := strings.ToLower(m.Name)
		data := map[string]any{"name": name, "kind": "Virtual machine", "cpu": m.CPUCount, "powerState": m.PowerState}
		if m.MemoryMiB > 0 {
			data["memoryGb"] = float64(int(m.MemoryMiB/1024*10+0.5)) / 10
		}
		if guest && m.PowerState == "POWERED_ON" {
			var id struct {
				HostName  string `json:"host_name"`
				IPAddress string `json:"ip_address"`
				FullName  struct {
					DefaultMessage string `json:"default_message"`
				} `json:"full_name"`
			}
			// 503 or 404 when VMware Tools is not running: keep what we have.
			if err := v.get(ctx, "/api/vcenter/vm/"+url.PathEscape(m.VM)+"/guest/identity", &id); err == nil {
				if id.HostName != "" {
					name = strings.ToLower(strings.SplitN(id.HostName, ".", 2)[0])
					data["name"] = name
				}
				data["ipAddress"] = id.IPAddress
				data["os"] = id.FullName.DefaultMessage
			} else if !isStatus(err, http.StatusNotFound) && !isStatus(err, http.StatusServiceUnavailable) {
				return adapter.Result{}, fmt.Errorf("guest details of %s: %w", m.Name, err)
			}
		}
		it := Item{Type: "server", Key: key("vm", m.VM), Data: compact(data), Match: []Match{{Field: "name", Value: name}}}
		if h := vmHost[m.VM]; h != "" {
			it.Relations = []Relation{{Type: "runs_on", ToType: "server", ToKey: key("host", h)}}
		}
		items = append(items, it)
	}
	return adapter.Result{Types: []string{"server", "cluster"}}, emitAll(out, items)
}

// ---- Kubernetes -----------------------------------------------------------

type kubernetesAdapter struct{}

func (kubernetesAdapter) Manifest() adapter.Manifest {
	return adapter.Manifest{
		Name: "kubernetes", Title: "Kubernetes", Category: "Platforms", Version: "1.0.0", Status: "core", Runs: "collector",
		Description: "A cluster, its nodes, and the applications running in it with their images, grouped by the standard app labels.",
		Types:       []string{"cluster", "server", "application"},
		Fields: []adapter.Field{
			{Key: "clusterName", Label: "Cluster name", Type: "text", Required: true, Group: "Connection", Placeholder: "prod-aks-uksouth",
				Help: "How the cluster is named in the register"},
			{Key: "apiServer", Label: "API server", Type: "url", Required: true, Group: "Connection", Placeholder: "https://k8s.example.org:6443"},
			{Key: "token", Label: "Service account token", Type: "secret", Required: true, Group: "Connection",
				Help: "A token for a service account bound to a read-only cluster role (see Permissions)"},
			caField,
			{Key: "appLabel", Label: "Application label", Type: "text", Default: "app.kubernetes.io/part-of", Group: "Scope",
				Help: "Pods are grouped into applications by this label, then app.kubernetes.io/name, then app"},
			{Key: "excludeNamespaces", Label: "Leave out namespaces", Type: "list", Default: []any{"kube-system", "kube-public", "kube-node-lease"}, Group: "Scope"},
			{Key: "nodes", Label: "Nodes as servers", Type: "bool", Default: true, Group: "Scope"},
			{Key: "allowHttp", Label: "Allow plain http://", Type: "bool", Default: false, Group: "Advanced", Help: "Only for test systems"},
		},
		Permissions: []adapter.Permission{{Name: "A read-only cluster role", Detail: "get and list on nodes, namespaces and pods, bound to the service account"}},
		Setup:       []adapter.Script{{Title: "Create the service account and its token (kubectl)", Language: "sh", Body: kubernetesSetup}},
	}
}

const kubernetesSetup = `kubectl create namespace taisclann
kubectl -n taisclann create serviceaccount taisclann-discovery
kubectl create clusterrole taisclann-discovery --verb=get,list --resource=nodes,namespaces,pods
kubectl create clusterrolebinding taisclann-discovery --clusterrole=taisclann-discovery \
  --serviceaccount=taisclann:taisclann-discovery
# A token valid for a year; paste it into Taisclann's wizard, then rotate it before then.
kubectl -n taisclann create token taisclann-discovery --duration=8760h
# The API server address, and its CA certificate for the Advanced settings:
kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}'; echo
kubectl config view --minify --raw -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d`

type kubeClient struct {
	base, token string
	hc          *http.Client
}

func newKube(cfg adapter.Config) (*kubeClient, error) {
	base, err := httpsBase(cfg.String("apiServer"), "API server", cfg.Bool("allowHttp"))
	if err != nil {
		return nil, err
	}
	if cfg.String("clusterName") == "" || cfg.Secret("token") == "" {
		return nil, errors.New("the cluster name and the service account token are required")
	}
	hc, err := clientWithCA(2*time.Minute, cfg.String("caCert"))
	if err != nil {
		return nil, err
	}
	return &kubeClient{base: base, token: cfg.Secret("token"), hc: hc}, nil
}

// list follows Kubernetes' continue tokens.
func (k *kubeClient) list(ctx context.Context, path string, max int, fn func(json.RawMessage)) error {
	cont, n := "", 0
	for {
		u := k.base + path + "?limit=500"
		if cont != "" {
			u += "&continue=" + url.QueryEscape(cont)
		}
		var page struct {
			Items    []json.RawMessage
			Metadata struct{ Continue string }
		}
		if _, err := doJSON(ctx, k.hc, http.MethodGet, u, map[string]string{"Authorization": "Bearer " + k.token}, nil, &page); err != nil {
			return err
		}
		for _, it := range page.Items {
			fn(it)
			if n++; max > 0 && n >= max {
				return nil
			}
		}
		if cont = page.Metadata.Continue; cont == "" {
			return nil
		}
	}
}

func (kubernetesAdapter) Check(ctx context.Context, cfg adapter.Config) []adapter.Check {
	ctx, cancel := withTimeout(ctx, time.Minute)
	defer cancel()
	k, err := newKube(cfg)
	if err != nil {
		return []adapter.Check{{Name: "Settings", OK: false, Detail: err.Error()}}
	}
	var ver struct{ GitVersion string }
	_, err = doJSON(ctx, k.hc, http.MethodGet, k.base+"/version", map[string]string{"Authorization": "Bearer " + k.token}, nil, &ver)
	out := []adapter.Check{check("API server", err, "Kubernetes "+ver.GitVersion)}
	if err != nil {
		return out
	}
	for _, p := range []struct{ name, path string }{{"Nodes", "/api/v1/nodes"}, {"Pods", "/api/v1/pods"}} {
		out = append(out, check(p.name, k.list(ctx, p.path, 1, func(json.RawMessage) {}), "readable"))
	}
	return out
}

func (kubernetesAdapter) Collect(ctx context.Context, cfg adapter.Config, out adapter.Emitter) (adapter.Result, error) {
	k, err := newKube(cfg)
	if err != nil {
		return adapter.Result{}, err
	}
	cluster := cfg.String("clusterName")
	ckey := "k8s:" + strings.ToLower(cluster)
	var ver struct{ GitVersion string }
	if _, err := doJSON(ctx, k.hc, http.MethodGet, k.base+"/version", map[string]string{"Authorization": "Bearer " + k.token}, nil, &ver); err != nil {
		return adapter.Result{}, err
	}
	var items []Item
	nodes := 0
	withNodes := true
	if x, set := cfg.Values["nodes"]; set {
		withNodes = x == true
	}
	err = k.list(ctx, "/api/v1/nodes", 0, func(raw json.RawMessage) {
		var n struct {
			Metadata struct{ Name string }
			Status   struct {
				NodeInfo struct {
					OSImage        string `json:"osImage"`
					KubeletVersion string `json:"kubeletVersion"`
				} `json:"nodeInfo"`
				Addresses []struct{ Type, Address string }
				Capacity  map[string]string
			}
		}
		if json.Unmarshal(raw, &n) != nil {
			return
		}
		nodes++
		if !withNodes {
			return
		}
		data := map[string]any{"name": strings.ToLower(n.Metadata.Name), "kind": "Container host", "role": "Kubernetes node",
			"os": n.Status.NodeInfo.OSImage, "kubeletVersion": n.Status.NodeInfo.KubeletVersion}
		for _, a := range n.Status.Addresses {
			if a.Type == "InternalIP" {
				data["ipAddress"] = a.Address
			}
		}
		if c, err := strconv.Atoi(n.Status.Capacity["cpu"]); err == nil {
			data["cpu"] = float64(c)
		}
		items = append(items, Item{Type: "server", Key: ckey + ":node:" + n.Metadata.Name, Data: compact(data),
			Match:     []Match{{Field: "name", Value: strings.ToLower(n.Metadata.Name)}},
			Relations: []Relation{{Type: "member_of", ToType: "cluster", ToKey: ckey}}})
	})
	if err != nil {
		return adapter.Result{}, fmt.Errorf("nodes: %w", err)
	}
	items = append(items, Item{Type: "cluster", Key: ckey, Match: []Match{{Field: "name", Value: cluster}},
		Data: map[string]any{"name": cluster, "kind": "Kubernetes", "version": strings.TrimPrefix(ver.GitVersion, "v"), "hosts": float64(nodes)}})
	exclude := map[string]bool{}
	ex := cfg.List("excludeNamespaces")
	if _, set := cfg.Values["excludeNamespaces"]; !set {
		ex = []string{"kube-system", "kube-public", "kube-node-lease"}
	}
	for _, ns := range ex {
		exclude[ns] = true
	}
	labels := []string{cfg.StringOr("appLabel", "app.kubernetes.io/part-of"), "app.kubernetes.io/name", "app"}
	type app struct {
		name, ns string
		images   map[string]bool
		pods     int
	}
	apps := map[string]*app{}
	err = k.list(ctx, "/api/v1/pods", 0, func(raw json.RawMessage) {
		var p struct {
			Metadata struct {
				Namespace string
				Labels    map[string]string
			}
			Spec struct {
				Containers []struct{ Image string }
			}
			Status struct{ Phase string }
		}
		if json.Unmarshal(raw, &p) != nil || exclude[p.Metadata.Namespace] || p.Status.Phase == "Succeeded" || p.Status.Phase == "Failed" {
			return
		}
		name := ""
		for _, l := range labels {
			if name = p.Metadata.Labels[l]; name != "" {
				break
			}
		}
		if name == "" {
			return // unlabelled: no way to tell which application it belongs to
		}
		id := p.Metadata.Namespace + "/" + name
		a := apps[id]
		if a == nil {
			a = &app{name: name, ns: p.Metadata.Namespace, images: map[string]bool{}}
			apps[id] = a
		}
		a.pods++
		for _, c := range p.Spec.Containers {
			a.images[c.Image] = true
		}
	})
	if err != nil {
		return adapter.Result{}, fmt.Errorf("pods: %w", err)
	}
	ids := make([]string, 0, len(apps))
	for id := range apps {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		a := apps[id]
		items = append(items, Item{Type: "application", Key: ckey + ":app:" + id, Match: []Match{{Field: "name", Value: a.name}},
			Data:      map[string]any{"name": a.name, "kubernetesNamespace": a.ns, "containerImages": strings.Join(sortedKeys(a.images), ", "), "runningPods": float64(a.pods)},
			Relations: []Relation{{Type: "runs_on", ToType: "cluster", ToKey: ckey}}})
	}
	return adapter.Result{Types: []string{"cluster", "server", "application"}}, emitAll(out, items)
}
