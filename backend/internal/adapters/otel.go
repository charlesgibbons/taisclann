package adapters

import (
	"context"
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

// OpenTelemetry: which services call which, as traces show it. Read from
// Jaeger's dependencies API, or from the service graph metrics that the
// OpenTelemetry Collector's servicegraph connector and Grafana Tempo write
// to Prometheus (traces_service_graph_request_total{client, server}). Each
// service becomes an application, and each call a "depends on" relation
// from the caller to the service it calls.

func init() { adapter.Register(otelAdapter{}) }

type otelAdapter struct{}

func (otelAdapter) Manifest() adapter.Manifest {
	return adapter.Manifest{
		Name: "opentelemetry", Title: "OpenTelemetry (traces)", Category: "Observability", Version: "1.0.0", Status: "core", Runs: "collector",
		Description: "Services seen in your traces, and which depends on which, from Jaeger or from service graph metrics in Prometheus (OpenTelemetry Collector, Grafana Tempo).",
		Types:       []string{"application"},
		Fields: []adapter.Field{
			{Key: "backend", Label: "Read from", Type: "select", Options: []string{"jaeger", "prometheus"}, Default: "jaeger", Group: "Connection",
				Help: "jaeger: Jaeger's query service. prometheus: the traces_service_graph_request_total metric"},
			{Key: "url", Label: "Address", Type: "url", Required: true, Group: "Connection", Placeholder: "https://jaeger.example.org:16686",
				Help: "Jaeger's query address, or Prometheus's (or Mimir's or Thanos's Prometheus API)"},
			{Key: "token", Label: "Bearer token", Type: "secret", Group: "Connection", Help: "If the address needs one"},
			{Key: "lookbackHours", Label: "Look back (hours)", Type: "number", Default: 24, Group: "Scope", Help: "Calls seen in this time count"},
			{Key: "minCalls", Label: "Leave out calls seen fewer times than", Type: "number", Default: 1, Group: "Scope"},
			{Key: "exclude", Label: "Leave out services containing", Type: "list", Group: "Scope", Placeholder: "loadgenerator"},
			{Key: "allowHttp", Label: "Allow plain http://", Type: "bool", Default: false, Group: "Advanced", Help: "Only for test systems"},
		},
		Permissions: []adapter.Permission{{Name: "Read traces or metrics", Detail: "Jaeger's query API, or read access to Prometheus's HTTP API"}},
		DocsURL:     "https://opentelemetry.io/docs/collector/",
	}
}

type otelEdge struct {
	from, to string
	calls    float64
}

func (otelAdapter) edges(ctx context.Context, cfg adapter.Config) ([]otelEdge, error) {
	base, err := httpsBase(cfg.String("url"), "address", cfg.Bool("allowHttp"))
	if err != nil {
		return nil, err
	}
	h := map[string]string{}
	if t := cfg.Secret("token"); t != "" {
		h["Authorization"] = "Bearer " + t
	}
	hours := cfg.Int("lookbackHours", 24)
	if hours < 1 || hours > 24*90 {
		return nil, errors.New("look back between 1 hour and 90 days")
	}
	var out []otelEdge
	switch cfg.StringOr("backend", "jaeger") {
	case "jaeger":
		end := time.Now().UnixMilli()
		q := url.Values{"endTs": {strconv.FormatInt(end, 10)}, "lookback": {strconv.FormatInt(int64(hours)*3600*1000, 10)}}
		var r struct {
			Data []struct {
				Parent    string  `json:"parent"`
				Child     string  `json:"child"`
				CallCount float64 `json:"callCount"`
			} `json:"data"`
		}
		if _, err := doJSON(ctx, client(time.Minute), http.MethodGet, base+"/api/dependencies?"+q.Encode(), h, nil, &r); err != nil {
			return nil, err
		}
		for _, d := range r.Data {
			out = append(out, otelEdge{d.Parent, d.Child, d.CallCount})
		}
	case "prometheus":
		query := fmt.Sprintf(`sum by (client, server) (increase(traces_service_graph_request_total[%dh]))`, hours)
		var r struct {
			Status string `json:"status"`
			Data   struct {
				Result []struct {
					Metric map[string]string `json:"metric"`
					Value  []any             `json:"value"`
				} `json:"result"`
			} `json:"data"`
		}
		if _, err := doJSON(ctx, client(time.Minute), http.MethodGet, base+"/api/v1/query?"+url.Values{"query": {query}}.Encode(), h, nil, &r); err != nil {
			return nil, err
		}
		for _, x := range r.Data.Result {
			calls := 0.0
			if len(x.Value) == 2 {
				calls, _ = strconv.ParseFloat(adapter.ToString(x.Value[1]), 64)
			}
			out = append(out, otelEdge{x.Metric["client"], x.Metric["server"], calls})
		}
	default:
		return nil, errors.New("choose jaeger or prometheus")
	}
	return out, nil
}

func (a otelAdapter) Check(ctx context.Context, cfg adapter.Config) []adapter.Check {
	ctx, cancel := withTimeout(ctx, time.Minute)
	defer cancel()
	e, err := a.edges(ctx, cfg)
	return []adapter.Check{check("Service graph", err, fmt.Sprintf("%d calls between services", len(e)))}
}

func (a otelAdapter) Collect(ctx context.Context, cfg adapter.Config, out adapter.Emitter) (adapter.Result, error) {
	edges, err := a.edges(ctx, cfg)
	if err != nil {
		return adapter.Result{}, err
	}
	minCalls := float64(cfg.Int("minCalls", 1))
	exclude := cfg.List("exclude")
	skip := func(name string) bool {
		if name == "" || name == "unknown_service" || strings.HasPrefix(name, "unknown_service:") {
			return true
		}
		for _, x := range exclude {
			if x != "" && strings.Contains(strings.ToLower(name), strings.ToLower(x)) {
				return true
			}
		}
		return false
	}
	services := map[string]*Item{}
	svc := func(name string) *Item {
		if services[name] == nil {
			services[name] = &Item{Type: "application", Key: "otel:" + name, Match: []Match{{Field: "name", Value: name}},
				Data: map[string]any{"name": name, "description": "Seen in traces (OpenTelemetry)"}}
		}
		return services[name]
	}
	for _, e := range edges {
		if skip(e.from) || skip(e.to) || e.from == e.to || e.calls < minCalls {
			continue
		}
		caller := svc(e.from)
		svc(e.to)
		caller.Relations = append(caller.Relations, Relation{Type: "depends_on", ToType: "application", ToKey: "otel:" + e.to})
	}
	names := make([]string, 0, len(services))
	for n := range services {
		names = append(names, n)
	}
	sort.Strings(names)
	items := make([]Item, 0, len(names))
	for _, n := range names {
		items = append(items, *services[n])
	}
	return adapter.Result{Types: []string{"application"}}, emitAll(out, items)
}
