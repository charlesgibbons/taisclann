package probe

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// InstallPath is where install copies the probe.
func InstallPath() string {
	switch runtime.GOOS {
	case "windows":
		return filepath.Join(firstOr(os.Getenv("ProgramFiles"), `C:\Program Files`), "Taisclann", "Probe", "taisclann-probe.exe")
	}
	return "/usr/local/bin/taisclann-probe"
}

const (
	unitName   = "taisclann-probe"
	launchd    = "uk.taisclann.probe"
	launchdPl  = "/Library/LaunchDaemons/" + launchd + ".plist"
	taskName   = "Taisclann probe"
	cronFile   = "/etc/cron.d/taisclann-probe"
	systemdDir = "/etc/systemd/system"
)

// ServiceUnit and TimerUnit are the systemd units install writes.
func ServiceUnit(bin, args string) string {
	return `[Unit]
Description=Taisclann probe: report this server to Taisclann
Documentation=https://github.com/charlesgibbons/taisclann/blob/main/docs/PROBE.md
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=` + bin + ` check` + args + `
StateDirectory=taisclann-probe
StateDirectoryMode=0700
Nice=10
IOSchedulingClass=idle
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=read-only
ProtectSystem=full
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
TimeoutStartSec=30min
`
}

func TimerUnit(every time.Duration) string {
	return fmt.Sprintf(`[Unit]
Description=Check in with Taisclann every %s

[Timer]
OnBootSec=5min
OnUnitActiveSec=%ds
RandomizedDelaySec=2min
Persistent=true

[Install]
WantedBy=timers.target
`, every, int(every.Seconds()))
}

// LaunchdPlist is the macOS launch daemon install writes.
func LaunchdPlist(bin string, args []string, every time.Duration) string {
	extra := ""
	for _, a := range args {
		extra += "<string>" + a + "</string>"
	}
	return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>` + launchd + `</string>
  <key>ProgramArguments</key><array><string>` + bin + `</string><string>check</string>` + extra + `</array>
  <key>StartInterval</key><integer>` + fmt.Sprint(int(every.Seconds())) + `</integer>
  <key>RunAtLoad</key><true/>
  <key>LowPriorityIO</key><true/>
  <key>Nice</key><integer>10</integer>
  <key>StandardOutPath</key><string>/var/log/taisclann-probe.log</string>
  <key>StandardErrorPath</key><string>/var/log/taisclann-probe.log</string>
</dict>
</plist>
`
}

func copySelf(dst string) error {
	src, err := os.Executable()
	if err != nil {
		return err
	}
	if s, err := filepath.EvalSymlinks(src); err == nil {
		src = s
	}
	if d, err := filepath.Abs(dst); err == nil && strings.EqualFold(d, src) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".new"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	_ = os.Remove(dst + ".old")
	if runtime.GOOS == "windows" {
		_ = os.Rename(dst, dst+".old") // a running .exe can be renamed, not replaced
	}
	return os.Rename(tmp, dst)
}

func sh(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// CheckEvery is how often an installed probe checks in with Taisclann.
// Each check is a few small requests; it gathers and reports only when its
// group's interval has passed or an administrator asks it to.
const CheckEvery = 15 * time.Minute

// ScheduleVersion changes when the schedule install writes changes, so an
// updated probe rewrites an older one.
const ScheduleVersion = 2

// Install copies the probe into place and schedules its checks. A state
// folder other than the usual one is passed to each check.
func Install(dir string) (string, error) {
	bin := InstallPath()
	if err := copySelf(bin); err != nil {
		return "", fmt.Errorf("copying the probe to %s: %w", bin, err)
	}
	return Schedule(dir)
}

// Schedule writes the systemd timer, cron file, launch daemon or scheduled
// task that runs `taisclann-probe check` every 15 minutes.
func Schedule(dir string) (string, error) {
	msg, err := schedule(dir)
	if err == nil {
		st := LoadState(firstOr(dir, StateDir()))
		st.ScheduleVersion = ScheduleVersion
		saveState(firstOr(dir, StateDir()), st)
	}
	return msg, err
}

func schedule(dir string) (string, error) {
	every := CheckEvery
	bin := InstallPath()
	var args []string
	if dir != "" && dir != defaultStateDir() {
		args = []string{"--dir", dir}
	}
	shArgs := ""
	for _, a := range args {
		shArgs += " '" + strings.ReplaceAll(a, "'", `'\''`) + "'"
	}
	switch runtime.GOOS {
	case "linux":
		if _, err := os.Stat("/run/systemd/system"); err == nil {
			if err := os.WriteFile(filepath.Join(systemdDir, unitName+".service"), []byte(ServiceUnit(bin, shArgs)), 0o644); err != nil {
				return "", err
			}
			if err := os.WriteFile(filepath.Join(systemdDir, unitName+".timer"), []byte(TimerUnit(every)), 0o644); err != nil {
				return "", err
			}
			if err := sh("systemctl", "daemon-reload"); err != nil {
				return "", err
			}
			if err := sh("systemctl", "enable", "--now", unitName+".timer"); err != nil {
				return "", err
			}
			_ = os.Remove(cronFile)
			return fmt.Sprintf("Installed %s and the systemd timer %s.timer, which checks in every %s.", bin, unitName, every), nil
		}
		line := fmt.Sprintf("*/15 * * * * root %s check%s >/var/log/taisclann-probe.log 2>&1\n", bin, shArgs)
		if err := os.WriteFile(cronFile, []byte("# Taisclann probe: check in every 15 minutes\n"+line), 0o644); err != nil {
			return "", err
		}
		return fmt.Sprintf("Installed %s and %s (no systemd found), which checks in every %s.", bin, cronFile, every), nil
	case "darwin":
		_ = sh("launchctl", "bootout", "system/"+launchd)
		if err := os.WriteFile(launchdPl, []byte(LaunchdPlist(bin, args, every)), 0o644); err != nil {
			return "", err
		}
		if err := sh("launchctl", "bootstrap", "system", launchdPl); err != nil {
			return "", err
		}
		return fmt.Sprintf("Installed %s and the launch daemon %s, which checks in every %s.", bin, launchd, every), nil
	case "windows":
		args := []string{"/Create", "/F", "/TN", taskName, "/TR", `"` + bin + `" check` + winArgs(args), "/RU", "SYSTEM", "/RL", "HIGHEST",
			"/SC", "MINUTE", "/MO", "15"}
		if err := sh("schtasks", args...); err != nil {
			return "", err
		}
		return fmt.Sprintf("Installed %s and the scheduled task %q, which checks in every %s.", bin, taskName, every), nil
	}
	return "", errors.New("install does not support " + runtime.GOOS + ": schedule `taisclann-probe check` every 15 minutes yourself")
}

// InstallBuild replaces the installed probe with a new build, keeping the
// old one beside it until the next update.
func InstallBuild(b []byte) error {
	dst := InstallPath()
	tmp := dst + ".new"
	if err := os.WriteFile(tmp, b, 0o755); err != nil {
		return err
	}
	_ = os.Remove(dst + ".old")
	if err := os.Rename(dst, dst+".old"); err != nil && !errors.Is(err, os.ErrNotExist) {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Rename(dst+".old", dst)
		return err
	}
	return nil
}

// Uninstall removes the schedule and the installed copy. The identity stays
// unless forget is set.
func Uninstall(forget bool) error {
	var errs []error
	switch runtime.GOOS {
	case "linux":
		_ = sh("systemctl", "disable", "--now", unitName+".timer")
		for _, f := range []string{filepath.Join(systemdDir, unitName+".service"), filepath.Join(systemdDir, unitName+".timer"), cronFile} {
			if err := os.Remove(f); err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, err)
			}
		}
		_ = sh("systemctl", "daemon-reload")
	case "darwin":
		_ = sh("launchctl", "bootout", "system/"+launchd)
		if err := os.Remove(launchdPl); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	case "windows":
		_ = sh("schtasks", "/Delete", "/F", "/TN", taskName)
		// A running program cannot delete itself on Windows: leave a short-lived
		// command to remove its folder once it has exited.
		dir := filepath.Dir(InstallPath())
		_ = exec.Command("cmd.exe", "/c", "ping -n 6 127.0.0.1 >nul & rmdir /s /q \""+dir+"\"").Start()
	}
	if err := os.Remove(InstallPath()); err != nil && !errors.Is(err, os.ErrNotExist) && runtime.GOOS != "windows" {
		errs = append(errs, err)
	}
	_ = os.Remove(InstallPath() + ".old")
	_ = os.Remove(InstallPath() + ".new")
	if forget {
		if err := os.RemoveAll(StateDir()); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func winArgs(args []string) string {
	out := ""
	for _, a := range args {
		out += ` "` + a + `"`
	}
	return out
}
