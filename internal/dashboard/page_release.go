//go:build withpage

package dashboard

import (
	"embed"
	"io/fs"
)

// `make dashboard-release` builds the page into this folder.
//
//go:embed all:page
var page embed.FS

func init() {
	files, err := fs.Sub(page, "page")
	if err != nil {
		panic(err) // the name above is wrong
	}
	builtIn = files
}
