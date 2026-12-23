package adapters

import (
	"testing"

	"github.com/charlesgibbons/taisclann/backend/internal/adapter"
)

// The example offered in the wizard is the built-in definition, so it must
// parse: people start from it.
func TestPresetExamplesParse(t *testing.T) {
	for _, name := range []string{"servicenow", "lansweeper"} {
		a, _ := adapter.Get(name)
		found := false
		for _, f := range a.Manifest().Fields {
			if f.Key == "definition" {
				found = true
				if _, err := parseRestDefinition(f.Placeholder); err != nil {
					t.Fatalf("%s: the example does not parse: %v", name, err)
				}
			}
		}
		if !found {
			t.Fatalf("%s: no definition field", name)
		}
	}
	// Every combination of ServiceNow classes gives a valid definition.
	for mask := 1; mask < 16; mask++ {
		var classes []string
		for i, c := range allServiceNowClasses {
			if mask&(1<<i) != 0 {
				classes = append(classes, c)
			}
		}
		if _, err := parseRestDefinition(serviceNowDefinition(classes, `name="x"`)); err != nil {
			t.Fatalf("%v: %v", classes, err)
		}
	}
}
