package reports

import (
	"testing"
	"time"
)

func TestPhaseAt(t *testing.T) {
	d := map[string]any{"lifecyclePhaseIn": "2024-01-01", "lifecycleActive": "2024-06-01", "lifecyclePhaseOut": "2027-01-01", "lifecycleEndOfLife": "2028-01-01", "lifecycle": "Plan"}
	at := func(s string) string {
		tm, _ := time.Parse("2006-01-02", s)
		return PhaseAt(d, tm, false)
	}
	for date, want := range map[string]string{
		"2023-12-31": "", "2024-01-01": "Phase in", "2025-05-05": "Active",
		"2027-06-01": "Phase out", "2030-01-01": "End of life",
	} {
		if got := at(date); got != want {
			t.Errorf("%s: got %q want %q", date, got, want)
		}
	}
	// Without dates, only today's recorded status is known.
	nd := map[string]any{"lifecycle": "Active"}
	if PhaseAt(nd, time.Now(), true) != "Active" || PhaseAt(nd, time.Now(), false) != "" {
		t.Fatal("undated handling")
	}
	// Support end stands in for end of life.
	srv := map[string]any{"lifecycleActive": "2020-01-01", "supportEnd": "2022-01-01"}
	if got := PhaseAt(srv, time.Date(2023, 1, 1, 0, 0, 0, 0, time.UTC), false); got != "End of life" {
		t.Fatalf("supportEnd fallback: %q", got)
	}
	// End of life is final, even if a later phase date was entered.
	odd := map[string]any{"lifecycleActive": "2020-01-01", "lifecycleEndOfLife": "2022-01-01", "lifecyclePhaseOut": "2023-01-01"}
	if got := PhaseAt(odd, time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC), false); got != "End of life" {
		t.Fatalf("end of life not final: %q", got)
	}
}
