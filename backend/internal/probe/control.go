package probe

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

// DefaultEvery is how often a probe reports until its group says otherwise.
const DefaultEvery = 6 * time.Hour

// State is what a probe remembers between checks.
type State struct {
	LastReport      string `json:"lastReport,omitempty"` // when the last report was accepted
	Every           int    `json:"every,omitempty"`      // seconds, from the group
	ScheduleVersion int    `json:"scheduleVersion,omitempty"`
}

func statePath(dir string) string { return filepath.Join(dir, "state.json") }

// LoadState reads the probe's state; a missing file is an empty state.
func LoadState(dir string) State {
	var st State
	if b, err := os.ReadFile(statePath(dir)); err == nil {
		_ = json.Unmarshal(b, &st)
	}
	return st
}

func saveState(dir string, st State) {
	b, _ := json.MarshalIndent(st, "", "  ")
	_ = os.WriteFile(statePath(dir), b, 0o600)
}

// Outcome is what one check did.
type Outcome struct {
	Reported    bool
	Report      Report
	Result      map[string]any
	Updated     string // the version installed, if it updated itself
	Uninstalled bool
	Notes       []string
}

// Check signs in, takes the group's settings and any commands, updates the
// probe if its group keeps it up to date, and reports this host if it is
// due, if asked to, or if force is set. Installed is whether this copy is
// the installed one (so it may update itself and its schedule).
func Check(ctx context.Context, id Identity, dir string, force, installed bool) (Outcome, error) {
	var out Outcome
	note := func(f string, a ...any) { out.Notes = append(out.Notes, fmt.Sprintf(f, a...)) }
	s, err := SignIn(ctx, id)
	if err != nil {
		return out, err
	}
	cfg, err := s.Config(ctx)
	if err != nil {
		return out, err
	}
	st := LoadState(dir)
	if cfg.Every > 0 {
		st.Every = cfg.Every
	}
	if installed && st.ScheduleVersion < ScheduleVersion {
		if msg, err := schedule(dir); err == nil {
			st.ScheduleVersion = ScheduleVersion
			note("%s", msg)
		} else {
			note("could not update the schedule: %v", err)
		}
	}
	var runs []Command
	for _, c := range cfg.Commands {
		switch c.Kind {
		case "run":
			force = true
			runs = append(runs, c)
		case "uninstall":
			if err := s.Ack(ctx, c.ID, "done", "uninstalling"); err != nil {
				return out, err
			}
			saveState(dir, st)
			out.Uninstalled = true
			if err := Uninstall(true); err != nil {
				note("uninstall: %v", err)
			}
			return out, nil
		default:
			_ = s.Ack(ctx, c.ID, "failed", "this probe does not know the command "+c.Kind+": update it")
		}
	}
	if u := cfg.Update; u != nil && installed && Version != "dev" && u.Version != Version {
		b, err := s.Download(ctx, *u)
		if err == nil {
			err = InstallBuild(b)
		}
		if err != nil {
			note("update to %s not installed: %v", u.Version, err)
		} else {
			out.Updated = u.Version
			note("updated itself from %s to %s; the next check runs the new version", Version, u.Version)
		}
	}
	every := DefaultEvery
	if st.Every > 0 {
		every = time.Duration(st.Every) * time.Second
	}
	last, _ := time.Parse(time.RFC3339, st.LastReport)
	if force || time.Since(last) >= every-time.Minute {
		r := Gather(ctx, optionsOr(cfg.Collect))
		res, err := s.Report(ctx, r)
		out.Report = r
		for _, c := range runs {
			status, detail := "done", "reported"
			if err != nil {
				status, detail = "failed", err.Error()
			}
			_ = s.Ack(ctx, c.ID, status, detail)
		}
		if err != nil {
			saveState(dir, st)
			return out, err
		}
		out.Reported, out.Result = true, res
		st.LastReport = time.Now().UTC().Format(time.RFC3339)
	}
	saveState(dir, st)
	return out, nil
}

// optionsOr turns an empty set of options (a server older than 0.3.4) into
// everything.
func optionsOr(o Options) Options {
	if o == (Options{}) {
		return All
	}
	return o
}

// RunningInstalled says whether this process is the installed copy.
func RunningInstalled() bool {
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	if e, err := filepath.EvalSymlinks(exe); err == nil {
		exe = e
	}
	inst := InstallPath()
	if i, err := filepath.EvalSymlinks(inst); err == nil {
		inst = i
	}
	if runtime.GOOS == "windows" {
		return equalFold(exe, inst)
	}
	return exe == inst
}

func equalFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		x, y := a[i], b[i]
		if 'A' <= x && x <= 'Z' {
			x += 32
		}
		if 'A' <= y && y <= 'Z' {
			y += 32
		}
		if x != y {
			return false
		}
	}
	return true
}
