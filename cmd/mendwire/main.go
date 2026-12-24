// Command mendwire finds dependencies, runtimes and image packages with known
// vulnerabilities, and prepares the updates that fix them.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	// Certificate authorities, for images that have none of their own.
	_ "golang.org/x/crypto/x509roots/fallback"

	"github.com/yezz123/mendwire/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	// The first signal lets a command clean up. A second one ends it at once.
	context.AfterFunc(ctx, stop)
	os.Exit(cli.New().Run(ctx, os.Args[1:]))
}
