//go:build windows

package probe

import "os/exec"

// restrictToAdmins limits a file to SYSTEM and Administrators.
func restrictToAdmins(path string) {
	_ = exec.Command("icacls", path, "/inheritance:r", "/grant:r", "*S-1-5-18:F", "*S-1-5-32-544:F").Run()
}
