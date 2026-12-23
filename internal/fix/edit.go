package fix

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/inventory"
)

// Images answers whether an image tag exists.
type Images interface {
	Digest(ctx context.Context, image, tag string) (digest string, exists bool, err error)
}

// maxContinuation is how far below the reported line a version may be, for
// instructions that continue over several lines.
const maxContinuation = 20

// maxExpansion is how much text the variables of a file may add up to. A few
// lines can ask for more than fits into memory, when each repeats the last one.
const maxExpansion = 1 << 20

var (
	// imageReference matches name:tag with an optional digest.
	imageReference = regexp.MustCompile(`([A-Za-z0-9][\w./-]*(?::\d+/[\w./-]+)?):([\w][\w.-]*)(@sha256:[0-9a-f]{64})?`)
	// namedImage matches where the name of an image can have variables: FROM in
	// a Dockerfile, and image in a Compose file.
	namedImage = regexp.MustCompile(`(?i)(?:^\s*FROM\s+(?:--\S+\s+)*|\bimage["']?:\s*)["']?((?:\$\{[^}]*\}|[^\s"',}])+)`)
	// variable matches $NAME, ${NAME} and ${NAME:-default}.
	variable     = regexp.MustCompile(`\$(?:\{(\w+)(?::?-([^}]*))?\}|(\w+))`)
	continuation = regexp.MustCompile(`\\\r?\n`)
	// buildNumber matches a tag such as 21.0.5_11-jre.
	buildNumber = regexp.MustCompile(`^[\d.]+_\d`)
)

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
func (f *Fixer) edit(ctx context.Context, wanted request) error {
	root, err := os.OpenRoot(wanted.root)
	if err != nil {
		return err
	}
	defer root.Close()
	data, err := root.ReadFile(wanted.file)
	if err != nil {
		return err
	}
	if bytes.HasPrefix(data, []byte{0xff, 0xfe}) || bytes.HasPrefix(data, []byte{0xfe, 0xff}) {
		return fmt.Errorf("%s is in UTF-16, so save it as UTF-8 first", wanted.file)
	}
	lines := strings.SplitAfter(string(data), "\n")
	for _, place := range wanted.changes {
		if err := f.editPlace(ctx, lines, place); err != nil {
			return fmt.Errorf("%s:%d: %w", wanted.file, place.Line, err)
		}
	}
	info, err := root.Stat(wanted.file)
	if err != nil {
		return err
	}
	return root.WriteFile(wanted.file, []byte(strings.Join(lines, "")), info.Mode().Perm())
}

func (f *Fixer) editPlace(ctx context.Context, lines []string, place change) error {
	index := -1
	for i := max(place.Line-1, 0); i < min(place.Line+maxContinuation, len(lines)); i++ {
		if _, ok := replaceVersion(lines[i], place.Version, place.to); ok {
			index = i
			break
		}
	}
	if index < 0 {
		return fmt.Errorf("version %s was not found there", place.Version)
	}
	line := lines[index]
	switch {
	case strings.HasSuffix(place.Path, ".txt"):
		if strings.Contains(line, "--hash") || strings.HasSuffix(strings.TrimSpace(line), `\`) {
			return errors.New("the requirement is pinned by hash, so the file must be generated again")
		}
	case isContainerFile(path.Base(place.Path)):
		return f.editImage(ctx, lines, index, place)
	}
	lines[index], _ = replaceVersion(line, place.Version, place.to)
	return nil
}

// editImage updates an image tag, or the variable a tag is built from, after
// checking that the new images exist.
func (f *Fixer) editImage(ctx context.Context, lines []string, index int, place change) error {
	before := references(lines)
	checked, err := f.editReference(ctx, lines, index, place)
	if err != nil {
		return err
	}
	if !checked {
		lines[index], _ = replaceVersion(lines[index], place.Version, place.to)
	}
	for _, reference := range references(lines) {
		repository, tag, digest := inventory.SplitImage(reference)
		switch {
		case slices.Contains(before, reference), strings.Contains(lines[index], strings.TrimPrefix(reference, repository)):
			// It did not change, or editReference checked it.
		case digest != "":
			return errors.New("an image tag built from a variable is pinned by digest, so changing the variable has no effect")
		case inventory.Runtime(repository) == place.Name: // nobody else should learn the names of private images
			if _, err := f.requireImage(ctx, inventory.ImageName(repository), tag); err != nil {
				return err
			}
			checked = true
		}
	}
	image := inventory.OfficialImage(place.Name)
	if checked || image == "" {
		return nil
	}
	_, err = f.requireImage(ctx, image, place.to)
	return err
}

// references lists the images that a file names, with the values of variables.
func references(lines []string) []string {
	var images []string
	values, left := map[string]string{}, maxExpansion
	expand := func(text string) string {
		return variable.ReplaceAllStringFunc(text, func(use string) string {
			parts := variable.FindStringSubmatch(use)
			value := cmp.Or(values[parts[1]+parts[3]], parts[2])
			if left -= len(value); left < 0 {
				return ""
			}
			return value
		})
	}
	for line := range strings.Lines(continuation.ReplaceAllString(strings.Join(lines, ""), " ")) {
		fields := strings.Fields(line)
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		if strings.EqualFold(fields[0], "ARG") && len(images) == 0 { // later ones are for one stage only
			for _, field := range fields[1:] {
				name, value, _ := strings.Cut(field, "=")
				values[name] = expand(strings.Trim(value, `"'`))
			}
		}
		for _, match := range namedImage.FindAllStringSubmatch(line, -1) {
			images = append(images, expand(match[1]))
		}
	}
	return images
}

// editReference updates a tag that stands in a line together with its image. It
// reports false when there is none.
func (f *Fixer) editReference(ctx context.Context, lines []string, index int, place change) (bool, error) {
	line := lines[index]
	for _, match := range imageReference.FindAllStringSubmatchIndex(line, -1) {
		repository, tag := line[match[2]:match[3]], line[match[4]:match[5]]
		newTag, ok := replaceVersion(tag, place.Version, place.to)
		if !ok {
			continue
		}
		digest, err := f.requireImage(ctx, inventory.ImageName(repository), newTag)
		if err != nil {
			return false, err
		}
		reference := repository + ":" + newTag
		if match[6] >= 0 {
			if digest == "" {
				return false, fmt.Errorf("the registry gave no digest for %s", reference)
			}
			reference += "@" + digest
		}
		lines[index] = line[:match[0]] + reference + line[match[1]:]
		return true, nil
	}
	return false, nil
}

func (f *Fixer) requireImage(ctx context.Context, image, tag string) (string, error) {
	digest, exists, err := f.Images.Digest(ctx, image, tag)
	if err != nil {
		return "", fmt.Errorf("look up %s:%s: %w", image, tag, err)
	}
	switch {
	case !exists && buildNumber.MatchString(tag):
		return "", fmt.Errorf("the tag %s:%s has the build number of the old version, so it must be chosen by hand", image, tag)
	case !exists:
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
