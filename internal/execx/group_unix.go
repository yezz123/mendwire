//go:build unix

package execx

import (
	"os/exec"
	"syscall"
)

// ownGroup gives a tool its own process group, so that a timeout stops its
// children too. Stop ends what is left after the tool, such as a server that the
// tests started: it could still change the checkout. This helps with honest
// projects. Hostile code can leave the group.
func ownGroup(process *exec.Cmd) (stop func()) {
	process.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	process.Cancel = func() error { return syscall.Kill(-process.Process.Pid, syscall.SIGKILL) }
	return func() {
		if process.Process != nil { // the tool did start
			_ = process.Cancel() // usually nothing is left
		}
	}
}
