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
ExecStart=` + bin + ` run` + args + `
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
Description=Run the Taisclann probe every %s

[Timer]
OnBootSec=10min
OnUnitActiveSec=%ds
RandomizedDelaySec=15min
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
  <key>ProgramArguments</key><array><string>` + bin + `</string><string>run</string>` + extra + `</array>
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

// Install copies the probe into place and schedules it. A state folder
// other than the usual one is passed to each run.
func Install(every time.Duration, dir string) (string, error) {
	if every < time.Hour {
		return "", errors.New("run it at most once an hour")
	}
	bin := InstallPath()
	var args []string
	if dir != "" && dir != defaultStateDir() {
		args = []string{"--dir", dir}
	}
	shArgs := ""
	for _, a := range args {
		shArgs += " '" + strings.ReplaceAll(a, "'", `'\''`) + "'"
	}
	if err := copySelf(bin); err != nil {
		return "", fmt.Errorf("copying the probe to %s: %w", bin, err)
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
			return fmt.Sprintf("Installed %s and the systemd timer %s.timer, every %s.", bin, unitName, every), nil
		}
		hours := int(every.Hours())
		line := fmt.Sprintf("%d */%d * * * root %s run%s >/var/log/taisclann-probe.log 2>&1\n", time.Now().Minute(), hours, bin, shArgs)
		if hours >= 24 {
			line = fmt.Sprintf("%d %d * * * root %s run%s >/var/log/taisclann-probe.log 2>&1\n", time.Now().Minute(), time.Now().Hour(), bin, shArgs)
		}
		if err := os.WriteFile(cronFile, []byte("# Taisclann probe\n"+line), 0o644); err != nil {
			return "", err
		}
		return fmt.Sprintf("Installed %s and %s (no systemd found).", bin, cronFile), nil
	case "darwin":
		_ = sh("launchctl", "bootout", "system/"+launchd)
		if err := os.WriteFile(launchdPl, []byte(LaunchdPlist(bin, args, every)), 0o644); err != nil {
			return "", err
		}
		if err := sh("launchctl", "bootstrap", "system", launchdPl); err != nil {
			return "", err
		}
		return fmt.Sprintf("Installed %s and the launch daemon %s, every %s.", bin, launchd, every), nil
	case "windows":
		hours := int(every.Hours())
		args := []string{"/Create", "/F", "/TN", taskName, "/TR", `"` + bin + `" run` + winArgs(args), "/RU", "SYSTEM", "/RL", "HIGHEST"}
		if hours >= 24 {
			args = append(args, "/SC", "DAILY", "/MO", fmt.Sprint(hours/24))
		} else {
			args = append(args, "/SC", "HOURLY", "/MO", fmt.Sprint(hours))
		}
		if err := sh("schtasks", args...); err != nil {
			return "", err
		}
		return fmt.Sprintf("Installed %s and the scheduled task %q, every %s.", bin, taskName, every), nil
	}
	return "", errors.New("install does not support " + runtime.GOOS + ": schedule `taisclann-probe run` yourself")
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
	}
	if err := os.Remove(InstallPath()); err != nil && !errors.Is(err, os.ErrNotExist) && runtime.GOOS != "windows" {
		errs = append(errs, err)
	}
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
