package inventory

import (
	"net/url"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/model"
)

// yarnScopes returns the scope of each entry by its index. It follows the
// entries from the package.json of every member: what their dependencies
// reach runs with the project, and what only their development dependencies
// reach does not.
func yarnScopes(entries []yarnEntry, members []packageJSON) map[int]model.Scope {
	index := newYarnIndex(entries, members)
	complete := true
	var runtime, development []*yarnNode
	for _, member := range members {
		found, all := index.find(yarnRequests(member.Dependencies))
		optional, _ := index.find(yarnRequests(member.OptionalDependencies)) // Yarn may leave these out
		tools, allTools := index.find(yarnRequests(member.DevDependencies))
		complete = complete && all && allTools
		runtime = append(append(runtime, found...), optional...)
		development = append(development, tools...)
	}
	if !complete {
		return nil
	}
	found := graph[*yarnNode]{index.next}.scopes(runtime, development)
	scopes := map[int]model.Scope{}
	for i, node := range index.entries {
		scopes[i] = found[node]
	}
	return scopes
}

// yarnRequests writes a group of dependencies as "name@range".
func yarnRequests(group map[string]string) []string {
	var requests []string
	for name, value := range group {
		requests = append(requests, name+"@"+value)
	}
	slices.Sort(requests)
	return requests
}

// yarnNode is an entry of a yarn.lock, or the group of all entries with the same
// name or specifier. Thousands of entries can need the same group, and it is
// followed only once.
type yarnNode struct {
	entry *yarnEntry
	group []*yarnNode
}

// yarnIndex finds the entries of a yarn.lock that answer a request.
type yarnIndex struct {
	entries     []*yarnNode
	bySpecifier map[string]*yarnNode
	byName      map[string]*yarnNode
	own         map[string]bool // names of the project's own packages
	resolved    map[string]bool // names of packages that a resolution could replace
}

func newYarnIndex(entries []yarnEntry, members []packageJSON) yarnIndex {
	index := yarnIndex{
		bySpecifier: map[string]*yarnNode{},
		byName:      map[string]*yarnNode{},
		own:         map[string]bool{},
		resolved:    yarnResolved(members),
	}
	add := func(groups map[string]*yarnNode, key string, node *yarnNode) {
		if groups[key] == nil {
			groups[key] = &yarnNode{}
		}
		groups[key].group = append(groups[key].group, node)
	}
	for i := range entries {
		node := &yarnNode{entry: &entries[i]}
		index.entries = append(index.entries, node)
		for _, specifier := range entries[i].specifiers {
			add(index.bySpecifier, specifier, node)
			name, value, _ := cutSpecifier(specifier)
			add(index.byName, name, node)
			// A patched package answers the requests for the package it patches.
			if patched, ok := strings.CutPrefix(value, "patch:"); ok {
				patched, _, _ = strings.Cut(patched, "#")
				if patched, err := url.PathUnescape(patched); err == nil {
					add(index.bySpecifier, patched, node)
				}
			}
		}
	}
	for _, member := range members {
		index.own[member.Name] = true
	}
	return index
}

// find returns the nodes that answer the requests, and whether the lockfile has
// each of them.
func (x yarnIndex) find(requests []string) ([]*yarnNode, bool) {
	var found []*yarnNode
	all := true
	for _, request := range requests {
		name, value, _ := cutSpecifier(request)
		switch {
		case x.resolved[name] && x.byName[name] != nil:
			// A resolution can replace the request of one package only, and
			// the lockfile does not say whose. Any version could be meant.
			found = append(found, x.byName[name])
		case x.bySpecifier[request] != nil:
			found = append(found, x.bySpecifier[request])
		case x.bySpecifier[name+"@npm:"+value] != nil:
			found = append(found, x.bySpecifier[name+"@npm:"+value])
		case x.byName[name] != nil:
			// The project's resolutions replace requests, so the range does
			// not lead anywhere. Any version could be meant.
			found = append(found, x.byName[name])
		case !x.own[name]: // members are followed from their own package.json
			all = false
		}
	}
	return found, all
}

// next returns what a node leads to: the entries of a group, or what an entry
// depends on. It reports whether the lockfile has each of them.
func (x yarnIndex) next(node *yarnNode) ([]*yarnNode, bool) {
	entry := node.entry
	if entry == nil {
		return node.group, true
	}
	if entry.workspace != "" {
		return nil, true // lists development dependencies too; its package.json tells them apart
	}
	found, all := x.find(entry.dependencies)
	optional, _ := x.find(entry.optional)
	found = append(found, optional...)
	for _, peer := range entry.peers { // whichever version the user of the entry brings
		if group := x.byName[peer]; group != nil {
			found = append(found, group)
		}
	}
	return found, all
}

// yarnResolved returns the names of the packages that the "resolutions" of the
// members could replace. A key such as "**/a/pad" or "pad@npm:^1.0.0" names
// its package at the start or after a "/", so every name found there counts.
func yarnResolved(members []packageJSON) map[string]bool {
	resolved := map[string]bool{}
	for _, member := range members {
		for key := range member.Resolutions {
			parts := strings.Split(key, "/")
			for i, part := range parts {
				name, _, _ := cutSpecifier(part)
				resolved[name] = true
				if strings.HasPrefix(part, "@") && i+1 < len(parts) {
					name, _, _ = cutSpecifier(parts[i+1])
					resolved[part+"/"+name] = true
				}
			}
		}
	}
	return resolved
}
