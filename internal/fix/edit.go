package fix

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"regexp"
	"slices"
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

var (
	// imageReference matches name:tag with an optional digest. A variable in front
	// of it is no part of the name.
	imageReference = regexp.MustCompile(`(?:\$\w+/)?([A-Za-z0-9][\w./-]*(?::\d+/[\w./-]+)?):([\w][\w.-]*)(@sha256:[0-9a-f]{64})?`)
	// buildNumber matches a tag such as 21.0.5_11-jre.
	buildNumber = regexp.MustCompile(`^[\d.]+_\d`)
	// pythonName matches the name that a requirement begins with.
	pythonName = regexp.MustCompile(`[A-Za-z0-9][\w.-]*`)
	// note matches a comment, also one behind a requirement or an image.
	note = regexp.MustCompile(`(^|\s)#.*`)
	// continued joins the lines of a requirement, as pip does.
	continued = strings.NewReplacer("\\\n", "", "\\\r\n", "")
)

var errAddress = errors.New("the requirement names a file, so a person has to find that of the new version")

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
	container := isContainerFile(path.Base(wanted.file))
	lines := strings.SplitAfter(string(data), "\n")
	var byHand error
	for i, place := range wanted.changes {
		if place.Line < 1 || place.Line > len(lines) { // Trivy can find a package without its line
			return fmt.Errorf("%s: nothing says where version %s stands", wanted.file, place.Version)
		}
		if container { // a tag cannot have a "+", so the image of 12.0.2+security-01 is 12.0.2-security-01
			place.to = strings.ReplaceAll(place.to, "+", "-")
			wanted.changes[i] = place
		}
		err := f.editPlace(ctx, lines, place)
		if err != nil {
			err = fmt.Errorf("%s:%d: %w", wanted.file, place.Line, err)
		}
		if err != nil && !errors.Is(err, errAddress) {
			return err
		}
		byHand = errors.Join(byHand, err) // the other places can still get the update
	}
	edited := []byte(strings.Join(lines, ""))
	if container {
		if err := f.checkImages(ctx, wanted, inventory.ImagesIn(wanted.file, data), inventory.ImagesIn(wanted.file, edited)); err != nil {
			return fmt.Errorf("%s: %w", wanted.file, err)
		}
	}
	info, err := root.Stat(wanted.file)
	if err != nil {
		return err
	}
	return errors.Join(root.WriteFile(wanted.file, edited, info.Mode().Perm()), byHand)
}

func (f *Fixer) editPlace(ctx context.Context, lines []string, place change) error {
	if strings.HasSuffix(place.Path, ".txt") {
		return editRequirement(lines, place)
	}
	first := place.Line - 1
	index := slices.IndexFunc(lines[first:min(place.Line+maxContinuation, len(lines))], func(line string) bool {
		_, ok := replaceVersion(line, place.Version, place.to)
		return ok && !isComment(line)
	})
	if index < 0 {
		return fmt.Errorf("version %s was not found there", place.Version)
	}
	index += first
	if isContainerFile(path.Base(place.Path)) {
		rest := instruction(lines[index:])
		images, err := f.editReferences(ctx, rest, place)
		if err != nil {
			return err
		}
		named, others := editVariable(rest, place)
		switch {
		case images || named:
			return nil
		case others > 1:
			return fmt.Errorf("several variables there have version %s, so the right one must be changed by hand", place.Version)
		}
	}
	lines[index], _ = replaceVersion(lines[index], place.Version, place.to)
	return nil
}

// editRequirement replaces the version of one requirement, and no number in its
// name. It goes on after a line that ends in "\". What comes after it is about
// another package, which can have the same version.
func editRequirement(lines []string, place change) error {
	first, end := place.Line-1, place.Line
	for end < len(lines) && strings.HasSuffix(strings.TrimRight(lines[end-1], "\r\n"), `\`) {
		end++
	}
	whole := strings.Join(lines[first:end], "")
	name, version, _ := strings.Cut(whole, "==")
	version, found := replaceVersion(version, place.Version, place.to)
	line := note.ReplaceAllString(continued.Replace(strings.TrimPrefix(whole, "\ufeff")), "")
	switch {
	case inventory.RequirementIsAddress(line):
		return errAddress
	case strings.Contains(line, "--hash"):
		return errors.New("the requirement is pinned by hash, so the file must be generated again")
	case !found || model.PackageName(model.EcosystemPyPI, pythonName.FindString(name)) != place.Name:
		return fmt.Errorf("version %s was not found there", place.Version)
	}
	lines[first] = name + "==" + version
	clear(lines[place.Line:end])
	return nil
}

// isComment reports whether a line of a Dockerfile is a comment. One can stand
// inside an instruction too.
func isComment(line string) bool { return strings.HasPrefix(strings.TrimSpace(line), "#") }

// instruction returns the lines up to the end of an instruction, without comments.
// All before the last one end in "\".
func instruction(lines []string) []*string {
	var found []*string
	for i := range lines {
		text := strings.TrimSpace(lines[i])
		if text == "" || isComment(text) {
			continue
		}
		found = append(found, &lines[i])
		if !strings.HasSuffix(text, `\`) {
			break
		}
	}
	return found
}

// editReferences updates the tags that stand in an instruction together with the
// image of the runtime, and the digests behind them. It reports false when there
// are none.
func (f *Fixer) editReferences(ctx context.Context, instruction []*string, place change) (bool, error) {
	done := false
	for _, line := range instruction {
		matches := imageReference.FindAllStringSubmatchIndex(note.ReplaceAllString(*line, ""), -1)
		for _, match := range slices.Backward(matches) {
			repository, tag := (*line)[match[2]:match[3]], (*line)[match[4]:match[5]]
			newTag, ok := replaceVersion(tag, place.Version, place.to)
			if !ok || inventory.ImageRuntime(repository) != place.Name {
				continue
			}
			reference := repository + ":" + newTag
			if match[6] >= 0 {
				digest, err := f.requireImage(ctx, inventory.ImageName(repository), newTag)
				if err != nil {
					return false, err
				}
				if digest == "" {
					return false, fmt.Errorf("the registry gave no digest for %s", reference)
				}
				reference += "@" + digest
			}
			*line = (*line)[:match[2]] + reference + (*line)[match[1]:]
			done = true
		}
	}
	return done, nil
}

// editVariable updates the variable that is named like the runtime. It reports
// false when there is none, or more than one, and how many others have the version.
func editVariable(instruction []*string, place change) (done bool, others int) {
	variable := regexp.MustCompile(`(\w+)=["']?v?` + regexp.QuoteMeta(place.Version) + `(?:["'\s]|$)`)
	var named *string
	value := 0
	for _, line := range instruction {
		for _, match := range variable.FindAllStringSubmatchIndex(*line, -1) {
			others++
			if name := strings.ToLower((*line)[match[2]:match[3]]); strings.HasPrefix(name, place.Name) {
				done = named == nil
				named, value = line, match[3]
			}
		}
	}
	if done {
		updated, _ := replaceVersion((*named)[value:], place.Version, place.to)
		*named = (*named)[:value] + updated
		others--
	}
	return done, others
}

// checkImages looks up the images that a file only names since its edit, because
// a version can be out before its image is.
func (f *Fixer) checkImages(ctx context.Context, wanted request, before, after []string) error {
	known := map[string]bool{}
	for _, reference := range before {
		known[reference] = true
	}
	var tags []string
	for _, reference := range after {
		repository, tag, digest := inventory.SplitImage(reference)
		if known[reference] || inventory.ImageRuntime(repository) != wanted.name { // nobody else should learn the names of private images
			continue
		}
		known[reference] = true
		found, err := f.requireImage(ctx, inventory.ImageName(repository), tag)
		if err != nil {
			return err
		}
		if digest != "" && digest != found {
			return errors.New("an image tag built from a variable is pinned by digest, so changing only the tag has no effect")
		}
		tags = append(tags, tag)
	}

	// A version can also stand where no image shows it, as in ENV NODE_VERSION.
	image := inventory.OfficialImage(wanted.name)
	for _, place := range wanted.changes {
		isChecked := func(tag string) bool {
			_, ok := replaceVersion(tag, place.to, "")
			return ok
		}
		if slices.ContainsFunc(tags, isChecked) {
			continue
		}
		if _, err := f.requireImage(ctx, image, place.to); err != nil {
			return err
		}
		tags = append(tags, place.to)
	}
	return nil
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
