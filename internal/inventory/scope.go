package inventory

import (
	"path"
	"slices"

	"github.com/yezz123/mendwire/internal/model"
)

// developmentGroups name the development packages of the lockfiles that have
// only one group of them. The others, such as uv.lock, name their groups.
var developmentGroups = map[string]string{
	"package-lock.json":   "devDependencies",
	"npm-shrinkwrap.json": "devDependencies",
	"pnpm-lock.yaml":      "devDependencies",
	"yarn.lock":           "devDependencies",
	"bun.lock":            "devDependencies",
	"Pipfile.lock":        "dev-packages",
	"composer.lock":       "require-dev",
}

// deploy makes development packages part of what runs with the project when
// their group is one that runs in production.
func (r *Result) deploy(production []string) {
	for i, component := range r.Components {
		group, known := developmentGroups[path.Base(component.Path)]
		if known && component.Scope == model.ScopeDevelopment && slices.Contains(production, group) {
			r.Components[i].Scope = model.ScopeRuntime
		}
	}
}

// scopeOf returns the scope of a package when its lockfile says whether only
// development needs it.
func scopeOf(development bool) model.Scope {
	if development {
		return model.ScopeDevelopment
	}
	return model.ScopeRuntime
}

// graph follows the dependencies in a lockfile, to find out which packages run
// with the project and which only help to develop it. K is what the lockfile
// calls a package.
type graph[K comparable] struct {
	// next returns the packages that one needs. The second result is false when
	// the lockfile does not have one of them.
	next func(key K) ([]K, bool)
}

// reach returns everything the keys lead to, and whether nothing was missing.
func (g graph[K]) reach(start []K) (map[K]bool, bool) {
	reached, complete := map[K]bool{}, true
	var queue []K
	add := func(keys []K) { // each one waits only once, although many packages can need it
		for _, key := range keys {
			if !reached[key] {
				reached[key] = true
				queue = append(queue, key)
			}
		}
	}
	add(start)
	for len(queue) > 0 {
		key := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		found, all := g.next(key)
		complete = complete && all
		add(found)
	}
	return reached, complete
}

// scopes returns the scope of each key that the project reaches. Without a
// clear answer it returns none, and then everything counts as in production.
func (g graph[K]) scopes(runtime, development []K) map[K]model.Scope {
	scopes := map[K]model.Scope{}
	inUse, complete := g.reach(runtime)
	if !complete {
		return scopes
	}
	tools, _ := g.reach(development)
	for key := range tools {
		scopes[key] = model.ScopeDevelopment
	}
	for key := range inUse {
		scopes[key] = model.ScopeRuntime // a package reached both ways runs with the project
	}
	return scopes
}

// wider joins the scopes of two entries for the same component. Development
// only holds when both agree.
func wider(a, b model.Scope) model.Scope {
	switch {
	case a == b:
		return a
	case a == model.ScopeRuntime || b == model.ScopeRuntime:
		return model.ScopeRuntime
	}
	return ""
}
