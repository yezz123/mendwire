package inventory

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"slices"

	"github.com/goccy/go-yaml"
	"github.com/goccy/go-yaml/ast"

	"github.com/yezz123/mendwire/internal/model"
)

func parseCompose(file string, data []byte) ([]model.Component, error) {
	services, err := composeImages(data)
	if err != nil {
		return nil, err
	}
	var components []model.Component
	for _, image := range services {
		if component, ok := imageComponent(image.expand().text, file, image.line); ok {
			components = append(components, component)
		}
	}
	return components, nil
}

// composeImages returns the images of the services in a Compose file. Docker
// joins all YAML documents of the file.
func composeImages(data []byte) ([]composeImage, error) {
	data = bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n")) // the YAML package counts a comment before \r\n as two lines
	file, err := parseYAML(data)
	if err != nil {
		return nil, err
	}
	documents := slices.DeleteFunc(file.Docs, func(document *ast.DocumentNode) bool {
		return document.Body == nil || document.Body.Type() == ast.DirectiveType // such as %YAML
	})
	if len(documents) < len(yamlDocuments(data)) { // the YAML package stops there
		return nil, errors.New("invalid YAML: an empty document hides what follows it")
	}
	var images []composeImage
	for _, document := range documents {
		found, err := serviceImages(document.Body)
		if err != nil {
			return nil, fmt.Errorf("invalid YAML: %w", err)
		}
		images = append(images, found...)
	}
	return images, nil
}

// composeImage is the image of a service, and the line that names it.
type composeImage struct {
	reference string
	line      int
}

func (i *composeImage) expand() expanded { return expand(i.reference, i.line, nil) }

func serviceImages(document ast.Node) ([]composeImage, error) {
	tree := yamlTree{anchors: map[string]ast.Node{}, aliases: map[*ast.AliasNode]ast.Node{}}
	ast.Walk(tree, document)
	project, err := tree.fields(document)
	if err != nil {
		return nil, err
	}
	services, err := tree.fields(project["services"])
	if err != nil {
		return nil, err
	}
	var images []composeImage
	for _, service := range services {
		settings, err := tree.fields(service)
		if err != nil {
			return nil, err
		}
		if settings["image"] == nil {
			continue
		}
		node := tree.resolve(settings["image"])
		image := composeImage{line: node.GetToken().Position.Line}
		if err := yaml.NodeToValue(node, &image.reference); err != nil {
			return nil, err
		}
		if settings["build"] != nil && image.expand().open {
			continue // the image that the service builds, under a name of its own
		}
		images = append(images, image)
	}
	return images, nil
}

// yamlTree looks up the values in a YAML document. The YAML package cannot
// decode a table that sets a key itself and also merges it in with "<<", as the
// services of Airflow do.
type yamlTree struct {
	anchors map[string]ast.Node
	aliases map[*ast.AliasNode]ast.Node // what each of them stands for
}

// Visit implements ast.Visitor. An alias stands for the last anchor of its name
// that ends before it, so nothing contains itself.
func (t yamlTree) Visit(node ast.Node) ast.Visitor {
	switch node := node.(type) {
	case *ast.AnchorNode:
		ast.Walk(t, node.Value)
		t.anchors[node.Name.GetToken().Value] = node.Value
		return nil
	case *ast.AliasNode:
		if anchor := t.anchors[node.Value.GetToken().Value]; anchor != nil {
			t.aliases[node] = t.resolve(anchor)
		}
	}
	return t
}

// resolve returns the value behind anchors, tags and aliases. An alias without
// an anchor stays.
func (t yamlTree) resolve(node ast.Node) ast.Node {
	for {
		switch wrapper := node.(type) {
		case *ast.AnchorNode:
			node = wrapper.Value
		case *ast.TagNode:
			node = wrapper.Value
		case *ast.AliasNode:
			return cmp.Or(t.aliases[wrapper], node)
		default:
			return node
		}
	}
}

// fields returns what is in a table. Its own keys count more than what it merges
// in with "<<", and there the first one counts.
func (t yamlTree) fields(node ast.Node) (map[string]ast.Node, error) {
	fields := map[string]ast.Node{}
	seen := map[ast.Node]bool{}
	for waiting := []ast.Node{node}; len(waiting) > 0; {
		last := len(waiting) - 1
		node := t.resolve(waiting[last])
		waiting = waiting[:last]
		if node == nil || node.Type() == ast.NullType || seen[node] {
			continue
		}
		seen[node] = true
		table, ok := node.(*ast.MappingNode)
		if !ok {
			place := node.GetToken().Position
			return nil, fmt.Errorf("[%d:%d] %s was used where mapping is expected", place.Line, place.Column, node.Type().YAMLName())
		}
		var merged []ast.Node
		for _, field := range table.Values {
			key := field.Key.GetToken().Value
			list, several := t.resolve(field.Value).(*ast.SequenceNode)
			switch {
			case field.Key.IsMergeKey() && several:
				merged = append(merged, list.Values...)
			case field.Key.IsMergeKey():
				merged = append(merged, field.Value)
			case fields[key] == nil:
				fields[key] = field.Value
			}
		}
		slices.Reverse(merged) // the first one is next
		waiting = append(waiting, merged...)
	}
	return fields, nil
}
