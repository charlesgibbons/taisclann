package analysis

import (
	"context"
	"testing"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

func TestOwnershipAndClinicalSafety(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemory()
	now := time.Date(2027, 1, 10, 9, 0, 0, 0, time.UTC)
	mk := func(id string, data map[string]any) {
		data["name"] = id
		if _, err := st.Create(ctx, "application", id, data, "test"); err != nil {
			t.Fatal(err)
		}
	}
	mk("portal", map[string]any{"criticality": "C2 Important", "businessOwner": "Head of Digital"})
	mk("owned", map[string]any{"criticality": "C2 Important", "businessOwner": "A", "technicalOwner": "B"})
	mk("minor", map[string]any{"criticality": "C3 Supporting"})
	mk("maternity", map[string]any{"clinicalSafetyCase": "Not started", "lifecycleActive": "2026-11-01"})
	mk("ed", map[string]any{"clinicalSafetyCase": "In progress", "lifecycle": "Active"})
	mk("planned", map[string]any{"clinicalSafetyCase": "Not started", "lifecycleActive": "2027-06-01"})
	mk("approved", map[string]any{"clinicalSafetyCase": "Approved", "lifecycle": "Active"})
	mk("retired", map[string]any{"clinicalSafetyCase": "Not started", "lifecycleActive": "2020-01-01", "lifecycleEndOfLife": "2026-01-01"})
	mk("nonclinical", map[string]any{"lifecycle": "Active"})

	fs, err := Hygiene{Now: func() time.Time { return now }}.Run(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Severity{}
	for _, f := range fs {
		if f.Rule == "app-important-no-owner" || f.Rule == "app-clinical-safety-case" {
			got[f.Rule+":"+f.DocID] = f.Severity
		}
	}
	want := map[string]Severity{
		"app-important-no-owner:portal":      Medium,
		"app-clinical-safety-case:maternity": High,
		"app-clinical-safety-case:ed":        Medium,
	}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("%s: got %v, want %v (all %v)", k, got[k], v, got)
		}
	}
}
