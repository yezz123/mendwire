package fix

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"regexp"
	"strings"

	"github.com/yezz123/mendwire/internal/inventory"
	"github.com/yezz123/mendwire/internal/model"
)

// Images answers whether an image tag exists.
type Images interface {
	Digest(ctx context.Context, image, tag string) (digest string, exists bool, err error)
}

// maxContinuation is how far below the reported line a version may be, for
// instructions that continue over several lines.
const maxContinuation = 20

// imageReference matches name:tag with an optional digest.
var imageReference = regexp.MustCompile(`([A-Za-z0-9][\w./-]*(?::\d+/[\w./-]+)?):([\w][\w.-]*)(@sha256:[0-9a-f]{64})?`)

var fileNamesHoldingVersions = regexp.MustCompile(`^(\.(nvmrc|(node|python|ruby|php|java|go)-version|tool-versions))$`)

// editable reports whether a file is changed by replacing the version in it.
func editable(file string) bool {
	name := path.Base(file)
	return fileNamesHoldingVersions.MatchString(name) || strings.HasSuffix(name, ".txt") || isContainerFile(name)
}

func isContainerFile(name string) bool {
	lower := strings.ToLower(name)
	return strings.Contains(lower, "dockerfile") || strings.Contains(lower, "containerfile") ||
		strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".yaml")
}

// edit replaces the vulnerable versions in a file. It goes through os.Root so
// that a link in the project cannot lead the write outside of it.
func (f *Fixer) edit(ctx context.Context, dir string, target Target) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	data, err := root.ReadFile(target.Path)
	if err != nil {
		return err
	}
	lines := strings.SplitAfter(string(data), "\n")
	for _, place := range target.Places {
		if err := f.editPlace(ctx, lines, target, place); err != nil {
			return fmt.Errorf("%s:%d: %w", target.Path, place.Line, err)
		}
	}
	info, err := root.Stat(target.Path)
	if err != nil {
		return err
	}
	return root.WriteFile(target.Path, []byte(strings.Join(lines, "")), info.Mode().Perm())
}

func (f *Fixer) editPlace(ctx context.Context, lines []string, target Target, place model.Component) error {
	index := -1
	for i := max(place.Line-1, 0); i < min(place.Line+maxContinuation, len(lines)); i++ {
		if _, ok := replaceVersion(lines[i], place.Version, target.To); ok {
			index = i
			break
		}
	}
	if index < 0 {
		return fmt.Errorf("version %s was not found there", place.Version)
	}
	line := lines[index]
	switch {
	case strings.HasSuffix(target.Path, ".txt"):
		if strings.Contains(line, "--hash") || strings.HasSuffix(strings.TrimSpace(line), `\`) {
			return errors.New("the requirement is pinned by hash, so the file must be generated again")
		}
	case isContainerFile(path.Base(target.Path)):
		return f.editImage(ctx, lines, index, place, target.To)
	}
	lines[index], _ = replaceVersion(line, place.Version, target.To)
	return nil
}

// editImage updates an image tag, or the variable a tag is built from, after
// checking that the new image exists.
func (f *Fixer) editImage(ctx context.Context, lines []string, index int, place model.Component, to string) error {
	line := lines[index]
	for _, match := range imageReference.FindAllStringSubmatchIndex(line, -1) {
		repository, tag := line[match[2]:match[3]], line[match[4]:match[5]]
		newTag, ok := replaceVersion(tag, place.Version, to)
		if !ok {
			continue
		}
		digest, err := f.requireImage(ctx, inventory.ImageName(repository), newTag)
		if err != nil {
			return err
		}
		reference := repository + ":" + newTag
		if match[6] >= 0 {
			if digest == "" {
				return fmt.Errorf("the registry gave no digest for %s", reference)
			}
			reference += "@" + digest
		}
		lines[index] = line[:match[0]] + reference + line[match[1]:]
		return nil
	}

	for _, other := range lines {
		if strings.Contains(other, "$") && strings.Contains(other, "@sha256:") {
			return errors.New("an image tag built from a variable is pinned by digest, so changing the variable has no effect")
		}
	}
	if image := inventory.OfficialImage(place.Name); image != "" {
		if _, err := f.requireImage(ctx, image, to); err != nil {
			return err
		}
	}
	lines[index], _ = replaceVersion(line, place.Version, to)
	return nil
}

func (f *Fixer) requireImage(ctx context.Context, image, tag string) (string, error) {
	digest, exists, err := f.Images.Digest(ctx, image, tag)
	if err != nil {
		return "", fmt.Errorf("look up %s:%s: %w", image, tag, err)
	}
	if !exists {
		return "", fmt.Errorf("the image %s:%s does not exist yet", image, tag)
	}
	return digest, nil
}

// replaceVersion replaces the first occurrence of a version that is not part
// of a longer one, so 1.2 does not match inside 1.2.3 or 11.2.
func replaceVersion(text, from, to string) (string, bool) {
	for offset := 0; ; {
		i := strings.Index(text[offset:], from)
		if i < 0 || from == "" {
			return text, false
		}
		start, end := offset+i, offset+i+len(from)
		if !continues(text[:start], true) && !continues(text[end:], false) {
			return text[:start] + to + text[end:], true
		}
		offset = start + 1
	}
}

// continues reports whether a version goes on into the neighbouring text.
func continues(text string, before bool) bool {
	digit := func(i int) bool { return i >= 0 && i < len(text) && text[i] >= '0' && text[i] <= '9' }
	if before {
		last := len(text) - 1
		return digit(last) || last >= 0 && text[last] == '.' && digit(last-1)
	}
	return digit(0) || strings.HasPrefix(text, ".") && digit(1)
}
