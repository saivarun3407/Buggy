//go:build !windows

package cmd

import (
	"os/exec"
	"syscall"
)

// detach starts cmd in its own process group, so closing the terminal or the
// console does not stop it.
func detach(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}
