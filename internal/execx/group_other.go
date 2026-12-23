//go:build !unix

package execx

import "os/exec"

func ownGroup(*exec.Cmd) (stop func()) { return func() {} }
