// Package adapters holds Taisclann's built-in discovery adapters. Each one
// registers itself with the adapter SDK; see internal/adapter.
package adapters

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/adapter"
)

// Shorter names for the SDK's types.
type (
	Item     = adapter.Item
	Match    = adapter.Match
	Relation = adapter.Relation
)

// Batch is what the older collectors return in one run.
type Batch struct {
	Types []string
	Items []Item
}

func emitAll(out adapter.Emitter, items []Item) error {
	for _, it := range items {
		if err := out.Emit(it); err != nil {
			return err
		}
	}
	return nil
}

// str converts an arbitrary JSON value to a trimmed string.
func str(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(t)
	case []any, map[string]any:
		b, _ := json.Marshal(t)
		return string(b)
	default:
		return strings.TrimSpace(adapter.ToString(t))
	}
}

// compact removes empty values so they do not blank fields in Taisclann.
func compact(m map[string]any) map[string]any { return adapter.Compact(m) }

func httpClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout}
}

func check(name string, err error, okDetail string) adapter.Check {
	if err != nil {
		return adapter.Check{Name: name, OK: false, Detail: err.Error()}
	}
	return adapter.Check{Name: name, OK: true, Detail: okDetail}
}

func countByType(items []Item) string {
	n := map[string]int{}
	var order []string
	for _, it := range items {
		if n[it.Type] == 0 {
			order = append(order, it.Type)
		}
		n[it.Type]++
	}
	parts := make([]string, 0, len(order))
	for _, t := range order {
		parts = append(parts, fmt.Sprintf("%d %s", n[t], t))
	}
	if len(parts) == 0 {
		return "nothing found"
	}
	return strings.Join(parts, ", ")
}

// withTimeout bounds a check.
func withTimeout(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, d)
}
