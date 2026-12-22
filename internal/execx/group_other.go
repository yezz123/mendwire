//go:build !unix

package execx

import "os/exec"

func stopWholeGroup(*exec.Cmd) {}
