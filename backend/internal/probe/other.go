//go:build !linux && !windows && !darwin

package probe

import "context"

func gatherOS(_ context.Context, r *Report) {
	r.OS = "Unknown"
	r.warn("this operating system is not supported yet; only the hostname and addresses are reported")
}
