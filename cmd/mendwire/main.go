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
	code := cli.New().Run(ctx, os.Args[1:])
	stop()
	os.Exit(code)
}
