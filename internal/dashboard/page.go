package dashboard

import "io/fs"

// builtIn is the page inside this program. Only a release has one, because it takes
// Bun to build it: `go install` and `make build` leave it out.
var builtIn fs.FS

// BuiltIn tells whether this program holds the page itself.
func BuiltIn() bool { return builtIn != nil }
