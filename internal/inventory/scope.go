package inventory

import (
	"slices"

	"github.com/yezz123/mendwire/internal/model"
)

// npmDevelopment is what package.json calls the group of development packages.
const npmDevelopment = "devDependencies"

// scopeOf returns the scope of a package when its lockfile says whether only
// development needs it. The group of those packages can run in production all
// the same.
func scopeOf(development bool, group string, production []string) model.Scope {
	if development && !slices.Contains(production, group) {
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
	queue := slices.Clone(start)
	for len(queue) > 0 {
		key := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		if reached[key] {
			continue
		}
		reached[key] = true
		found, all := g.next(key)
		complete = complete && all
		queue = append(queue, found...)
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
