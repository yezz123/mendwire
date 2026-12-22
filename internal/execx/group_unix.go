//go:build unix

package execx

import (
	"os/exec"
	"syscall"
)

// stopWholeGroup makes a timeout stop the tool's children too, so a hung test
// runner cannot outlive the command that started it.
func stopWholeGroup(process *exec.Cmd) {
	process.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	process.Cancel = func() error { return syscall.Kill(-process.Process.Pid, syscall.SIGKILL) }
}
