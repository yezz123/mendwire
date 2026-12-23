package cli

import (
	"cmp"
	"fmt"
	"regexp"
	"runtime"
	"runtime/debug"

	"github.com/spf13/cobra"
)

// version is set by release builds with -ldflags.
var version string

// tag is the start of a tag such as v0.2.0. A branch can start with a v too.
var tag = regexp.MustCompile(`^v(\d)`)

// Version returns the version of this build, such as 0.2.0. It comes from a
// release, from the name after the @ of the action, or from go install.
func Version() string {
	name := version
	if info, ok := debug.ReadBuildInfo(); ok && name == "" && info.Main.Version != "(devel)" {
		name = info.Main.Version
	}
	return cmp.Or(tag.ReplaceAllString(name, "$1"), "dev")
}

func versionText() string {
	return fmt.Sprintf("mendwire %s (%s, %s/%s)\n", Version(), runtime.Version(), runtime.GOOS, runtime.GOARCH)
}

func (a *App) versionCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the version",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			_, err := fmt.Fprint(a.Stdout, versionText())
			return err
		},
	}
}
