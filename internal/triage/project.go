package triage

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/yezz123/mendwire/internal/inventory"
)

// MaxFile is the size up to which a file counts as code. Larger ones are data or
// generated: the agent does not see them, and no proof can be in them.
const MaxFile = 2 << 20

const maxCode = 128 << 20 // for all files of a project together

// Texts about the code have one of these types, or one of these names with no
// type or .txt.
var (
	textTypes = map[string]bool{".md": true, ".mdx": true, ".markdown": true, ".rst": true, ".adoc": true, ".asciidoc": true, ".svg": true}
	textNames = map[string]bool{"readme": true, "changelog": true, "changes": true, "license": true}
)

// describes reports whether a file is a text about the code. Such a text often
// names features that the code does not use.
func describes(name string) bool {
	base := strings.ToLower(path.Base(name))
	return textTypes[path.Ext(base)] || textNames[strings.TrimSuffix(base, ".txt")]
}

// Dependency files, in lower case.
var (
	lockfiles = map[string]bool{
		"package-lock.json": true, "npm-shrinkwrap.json": true, "pnpm-lock.yaml": true, "bun.lockb": true, "go.sum": true, "go.work.sum": true,
	}
	manifests = map[string]bool{
		"package.json": true, "pnpm-workspace.yaml": true, "pyproject.toml": true, "setup.cfg": true, "pipfile": true,
		"go.mod": true, "go.work": true, "cargo.toml": true, "gemfile": true, "composer.json": true,
	}
)

// Lockfile reports whether a file lists the exact versions of all packages.
func Lockfile(name string) bool {
	base := strings.ToLower(path.Base(name))
	return lockfiles[base] || path.Ext(base) == ".lock"
}

// Declares reports whether a file only shows that a package is installed, not
// how the project uses it.
func Declares(name string) bool {
	name = strings.ToLower(name)
	if list, found := strings.CutSuffix(name, ".in"); found { // pip-compile makes a .txt file of it
		name = list + ".txt"
	}
	return Lockfile(name) || manifests[path.Base(name)] || inventory.RequirementsFile(name)
}

// Project is a checkout that a model looks at or changes. Mendwire looks up the
// proofs in it. Links cannot lead out of it.
type Project struct {
	root   *os.Root
	closed map[string]closedFile

	once  sync.Once
	code  []codeFile
	large []string // files that are too large to look at
	err   error
}

type codeFile struct {
	name string
	text []byte // squeezed
	sum  string // of the text as it is
}

// Open returns the project in dir. The files with secrets stay closed for models
// until Close, so open it once for all models that work on it.
func Open(dir string, secrets []string) (*Project, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	project := &Project{root: root, closed: map[string]closedFile{}}
	for _, name := range secrets {
		if err := project.closeFile(name); err != nil {
			return nil, errors.Join(fmt.Errorf("%s holds a secret and could not be closed: %w", name, err), project.Close())
		}
	}
	return project, nil
}

// Close puts the files with secrets back and releases the folder.
func (p *Project) Close() error { return errors.Join(p.reopenFiles(), p.root.Close()) }

// line finds the line a proof quotes, and corrects its number: the text is what
// counts, and it may have moved since.
func (p *Project) line(proof Proof) (Proof, error) {
	name := path.Clean(filepath.ToSlash(proof.File))
	if !filepath.IsLocal(name) {
		return proof, fmt.Errorf("%s is not inside the project", proof.File)
	}
	wanted, _, _ := strings.Cut(strings.TrimSpace(proof.Text), "\n")
	if wanted = tidy(wanted); len(wanted) < 3 {
		return proof, fmt.Errorf("the proof in %s does not quote the line", name)
	}
	data, err := p.text(name)
	if err != nil {
		return proof, fmt.Errorf("%s cannot be read", name)
	}
	best := 0
	for i, line := range strings.Split(string(data), "\n") {
		if number := i + 1; strings.Contains(tidy(line), wanted) && (best == 0 || distance(number, proof.Line) < distance(best, proof.Line)) {
			best = number
		}
	}
	if best == 0 {
		return proof, fmt.Errorf("%s does not contain %q", name, wanted)
	}
	return Proof{File: name, Line: best, Text: wanted}, nil
}

// text returns what a file of the usual size holds.
func (p *Project) text(name string) ([]byte, error) {
	info, err := p.root.Stat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() > MaxFile {
		return nil, errors.New("the file cannot be read")
	}
	return p.load(name)
}

func distance(a, b int) int { return max(a-b, b-a) }

// squeeze leaves out what can differ between two ways to write the same code:
// quotation marks, upper or lower case, and all spaces but one between two words.
// Letters that nobody can see go too, because a text that was copied from a
// website may hold some.
func squeeze(text []byte) []byte {
	out := make([]byte, 0, len(text))
	space, last := false, rune(0)
	for _, letter := range string(text) {
		switch {
		case unicode.IsSpace(letter):
			space = true
			continue
		case strings.ContainsRune("\"'`", letter), !unicode.IsPrint(letter):
			continue
		case space && inWord(last) && inWord(letter):
			out = append(out, ' ')
		}
		space, last = false, letter
		out = utf8.AppendRune(out, unicode.ToLower(letter))
	}
	return out
}

func inWord(letter rune) bool {
	return letter == '_' || unicode.IsLetter(letter) || unicode.IsDigit(letter)
}

// names reports whether a squeezed text holds what somebody searches for. Two
// words of a search can be one name in the text. The other way round, they are
// something else: "static files" in a comment is not a use of StaticFiles.
func names(text, wanted []byte) bool {
	return bytes.Contains(text, wanted) || bytes.Contains(text, bytes.ReplaceAll(wanted, []byte(" "), nil))
}

// absent confirms that no code contains a text, however it is written.
func (p *Project) absent(text string) error {
	wanted := squeeze([]byte(text))
	if len(wanted) < 4 {
		return fmt.Errorf("the search text %q is too short to mean anything", text)
	}
	code, err := p.own()
	if err != nil {
		return err
	}
	if len(code) == 0 {
		return errors.New("the project has no code to search")
	}
	for _, file := range code {
		if names(file.text, wanted) {
			return fmt.Errorf("the search for %q does find something, in %s", text, file.name)
		}
	}
	return nil
}

// own returns the project's own code, which is read once.
func (p *Project) own() ([]codeFile, error) {
	p.once.Do(func() { p.code, p.err = p.read() })
	return p.code, p.err
}

// sums returns a checksum of each file with code that is open for models.
func (p *Project) sums() (map[string]string, error) {
	code, err := p.own()
	if err != nil {
		return nil, err
	}
	sums := make(map[string]string, len(code))
	for _, file := range code {
		if _, closed := p.closed[file.name]; !closed {
			sums[file.name] = file.sum
		}
	}
	return sums, nil
}

// checksum is short, because the memory keeps one for each file. It is still too long
// for somebody who wants to make a file that has the one of another.
func checksum(text []byte) string {
	sum := sha256.Sum256(text)
	return base64.RawStdEncoding.EncodeToString(sum[:16])
}

// read loads the project's own code.
func (p *Project) read() ([]codeFile, error) {
	var code []codeFile
	size := 0
	err := fs.WalkDir(p.root.FS(), ".", func(name string, entry fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case entry.IsDir():
			if inventory.Installed(p.root.FS(), name) {
				return fs.SkipDir
			}
			return nil
		case !entry.Type().IsRegular() || describes(name) || Lockfile(name):
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.Size() > MaxFile {
			p.large = append(p.large, name)
			return nil
		}
		data, err := p.load(name)
		if err != nil {
			return err
		}
		if len(data) > MaxFile || bytes.IndexByte(data, 0) >= 0 { // large behind its notice, or not a text
			return nil
		}
		if size += len(data); size > maxCode {
			return errors.New("the project is too large to search")
		}
		code = append(code, codeFile{name, squeeze(data), checksum(data)})
		return nil
	})
	return code, err
}

// look looks up one proof, and corrects the number of its line.
func (p *Project) look(proof Proof) (Proof, error) {
	if proof.Search != "" {
		return Proof{Search: strings.TrimSpace(proof.Search)}, p.absent(proof.Search)
	}
	return p.line(proof)
}

// relevant reports whether a proof that holds says anything about a
// vulnerability, given its advisory and the files that declare the package.
func (p *Project) relevant(proof Proof, advisory string, declaredIn []string) bool {
	if proof.Search != "" {
		return names(squeeze([]byte(advisory)), squeeze([]byte(proof.Search)))
	}
	return p.shows(proof.File) && !slices.Contains(declaredIn, proof.File)
}

// shows reports whether a line of a file can show how the project uses a package.
func (p *Project) shows(name string) bool {
	for folder := path.Dir(name); folder != "."; folder = path.Dir(folder) {
		if inventory.Installed(p.root.FS(), folder) {
			return false
		}
	}
	return !describes(name) && !Declares(name)
}

// holding returns the proofs that hold, of as many as an answer may have.
func (p *Project) holding(proofs []Proof) []Proof {
	var held []Proof
	for _, proof := range proofs[:min(len(proofs), maxProof)] {
		if found, err := p.look(proof); err == nil {
			held = append(held, found)
		}
	}
	return held
}

// verify looks up every proof of an answer and returns the answer with the
// lines corrected. At least one proof has to be relevant.
func (p *Project) verify(answer Answer, advisory string, declaredIn []string) (Answer, error) {
	if answer.Verdict == NotSure {
		answer.Proof = p.holding(answer.Proof) // it needs none, so a wrong one changes nothing
		return answer, answer.Validate()
	}
	if err := answer.Validate(); err != nil {
		return answer, err
	}
	proofs := make([]Proof, len(answer.Proof))
	for i, proof := range answer.Proof {
		found, err := p.look(proof)
		if err != nil {
			return answer, err
		}
		proofs[i] = found
	}
	answer.Proof = proofs
	switch {
	case slices.ContainsFunc(proofs, func(proof Proof) bool { return p.relevant(proof, advisory, declaredIn) }):
		return answer, nil
	case slices.ContainsFunc(proofs, func(proof Proof) bool { return proof.Search != "" }):
		return answer, errors.New("none of the texts searched for is named in the advisory, so finding nothing proves nothing")
	default:
		return answer, errors.New("documentation, installed packages and files that list the package do not show how the code uses it")
	}
}
