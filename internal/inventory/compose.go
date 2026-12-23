package inventory

import (
	"bytes"
	"fmt"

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

// composeImages returns the images of the services in a Compose file.
func composeImages(data []byte) ([]composeImage, error) {
	data = bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n")) // the YAML package counts a comment before \r\n as two lines
	var compose struct {
		Services map[string]struct {
			Image composeImage `yaml:"image"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(data, &compose); err != nil {
		return nil, fmt.Errorf("invalid YAML: %w", err)
	}
	var images []composeImage
	for _, service := range compose.Services {
		images = append(images, service.Image)
	}
	return images, nil
}

// composeImage is the image of a service, and the line that names it.
type composeImage struct {
	reference string
	line      int
}

// UnmarshalYAML implements yaml.NodeUnmarshaler.
func (i *composeImage) UnmarshalYAML(node ast.Node) error {
	i.line = node.GetToken().Position.Line
	return yaml.NodeToValue(node, &i.reference)
}

func (i *composeImage) expand() expanded { return expand(i.reference, i.line, nil) }
