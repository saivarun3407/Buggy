//go:build windows

package cmd

import "os/exec"

// detach leaves cmd as it is on Windows: a console child is not stopped by
// the parent exiting.
func detach(cmd *exec.Cmd) {}
