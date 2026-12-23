package store

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// Memory is a non-persistent store used for tests and quick demos.
// It must never be used for real data: nothing is written to disk.
type Memory struct {
	mu   sync.RWMutex
	docs map[string]map[string]Doc
}

// NewMemory returns an empty in-memory store.
func NewMemory() *Memory { return &Memory{docs: map[string]map[string]Doc{}} }

func (m *Memory) Info() Info {
	return Info{Engine: "memory", EngineVersion: "n/a", EncryptedAtRest: false, PersistsToDisk: false}
}

func (m *Memory) Close() error { return nil }

func cloneData(d map[string]any) map[string]any {
	b, _ := json.Marshal(d)
	out := map[string]any{}
	_ = json.Unmarshal(b, &out)
	return out
}

func cloneDoc(d Doc) Doc {
	d.Data = cloneData(d.Data)
	return d
}

func (m *Memory) Get(_ context.Context, collection, id string) (Doc, error) {
	if !ValidCollection(collection) {
		return Doc{}, ErrBadCollection
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	d, ok := m.docs[collection][id]
	if !ok {
		return Doc{}, ErrNotFound
	}
	return cloneDoc(d), nil
}

// FieldString renders a top-level field value the way the DuckDB store's
// json_extract_string does, so filters behave the same in both stores.
func FieldString(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case bool:
		if t {
			return "true"
		}
		return "false"
	case float64:
		if t == float64(int64(t)) {
			return fmt.Sprintf("%d", int64(t))
		}
		return fmt.Sprintf("%g", t)
	default:
		b, _ := json.Marshal(t)
		return string(b)
	}
}

func (m *Memory) List(_ context.Context, collection string, opts ListOptions) ([]Doc, int, error) {
	if !ValidCollection(collection) {
		return nil, 0, ErrBadCollection
	}
	for f := range opts.Filter {
		if !ValidField(f) {
			return nil, 0, ErrBadField
		}
	}
	sortField := strings.TrimPrefix(opts.Sort, "-")
	if sortField != "" && !ValidField(sortField) {
		return nil, 0, ErrBadField
	}
	q := strings.ToLower(strings.TrimSpace(opts.Query))

	m.mu.RLock()
	var matched []Doc
	for _, d := range m.docs[collection] {
		ok := true
		for f, want := range opts.Filter {
			if FieldString(d.Data[f]) != want {
				ok = false
				break
			}
		}
		if ok && q != "" {
			b, _ := json.Marshal(d.Data)
			ok = strings.Contains(strings.ToLower(string(b)), q)
		}
		if ok {
			matched = append(matched, cloneDoc(d))
		}
	}
	m.mu.RUnlock()

	desc := strings.HasPrefix(opts.Sort, "-")
	sort.SliceStable(matched, func(i, j int) bool {
		if sortField == "" {
			return matched[i].UpdatedAt.After(matched[j].UpdatedAt)
		}
		a := strings.ToLower(FieldString(matched[i].Data[sortField]))
		b := strings.ToLower(FieldString(matched[j].Data[sortField]))
		if desc {
			return a > b
		}
		return a < b
	})

	total := len(matched)
	start := opts.Offset
	if start > total {
		start = total
	}
	end := total
	if opts.Limit > 0 && start+opts.Limit < end {
		end = start + opts.Limit
	}
	return matched[start:end], total, nil
}

func (m *Memory) Create(_ context.Context, collection, id string, data map[string]any, actor string) (Doc, error) {
	if !ValidCollection(collection) {
		return Doc{}, ErrBadCollection
	}
	if id == "" {
		id = NewID()
	}
	now := time.Now().UTC()
	d := Doc{ID: id, Collection: collection, Data: cloneData(data), Version: 1,
		CreatedAt: now, UpdatedAt: now, CreatedBy: actor, UpdatedBy: actor}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.docs[collection] == nil {
		m.docs[collection] = map[string]Doc{}
	}
	if _, exists := m.docs[collection][id]; exists {
		return Doc{}, ErrExists
	}
	m.docs[collection][id] = d
	return cloneDoc(d), nil
}

func (m *Memory) Update(_ context.Context, collection, id string, data map[string]any, expectedVersion int, actor string) (Doc, error) {
	if !ValidCollection(collection) {
		return Doc{}, ErrBadCollection
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.docs[collection][id]
	if !ok {
		return Doc{}, ErrNotFound
	}
	if expectedVersion > 0 && d.Version != expectedVersion {
		return Doc{}, ErrConflict
	}
	d.Data = cloneData(data)
	d.Version++
	d.UpdatedAt = time.Now().UTC()
	d.UpdatedBy = actor
	m.docs[collection][id] = d
	return cloneDoc(d), nil
}

func (m *Memory) Delete(_ context.Context, collection, id string) error {
	if !ValidCollection(collection) {
		return ErrBadCollection
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.docs[collection][id]; !ok {
		return ErrNotFound
	}
	delete(m.docs[collection], id)
	return nil
}

func (m *Memory) Collections(_ context.Context) (map[string]int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := map[string]int{}
	for c, docs := range m.docs {
		if len(docs) > 0 {
			out[c] = len(docs)
		}
	}
	return out, nil
}
