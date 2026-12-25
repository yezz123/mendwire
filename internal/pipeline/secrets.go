package pipeline

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/gitx"
	"github.com/yezz123/mendwire/internal/glob"
	"github.com/yezz123/mendwire/internal/leak"
	"github.com/yezz123/mendwire/internal/scanner"
)

// secrets finds out which secrets that a person has revoked the code can read from
// the environment. It tries the change in the checkout and asks Gitleaks again,
// and then takes everything back. No code of the project has run yet, and no part
// of the code leaves this function.
func (p *Pipeline) secrets(ctx context.Context, repository config.Repository, repo *gitx.Repo) (bundle.Secrets, error) {
	entries := p.Config.RevokedIn(repository.Name)
	if len(entries) == 0 {
		return bundle.Secrets{}, nil
	}
	token, err := p.token(ctx, repository.Name)
	if err != nil {
		return bundle.Secrets{}, err
	}
	known, left, err := leak.Load(ctx, p.Runner, p.CloneURL(repository.Name), token, entries)
	if err = cmp.Or(err, ctx.Err()); err != nil {
		return bundle.Secrets{}, err
	}
	byFile := map[string][]leak.Revoked{}
	for _, entry := range known {
		switch {
		case len(bundle.Protected([]string{entry.Path})) > 0:
			left = append(left, leak.Leave([]leak.Revoked{entry}, "Mendwire never changes this file")...)
		case glob.MatchAny(p.Config.Reading(repository).Exclude, entry.Path):
			left = append(left, leak.Leave([]leak.Revoked{entry}, "exclude_paths leaves this file out")...)
		default:
			byFile[entry.Path] = append(byFile[entry.Path], entry)
		}
	}
	files := slices.Collect(maps.Keys(byFile))
	for _, item := range left {
		files = append(files, item.File)
	}
	slices.Sort(files)
	files = slices.Compact(files)
	before, err := p.Scanner.Leaks(ctx, repo.Dir, files)
	if err != nil {
		for _, file := range files {
			left = append(left, leak.Leave(byFile[file], err.Error())...)
		}
		return bundle.Secrets{Left: left}, ctx.Err()
	}
	// An entry can stay in the configuration when all is done.
	result := bundle.Secrets{Left: slices.DeleteFunc(left, func(l leak.Left) bool { return len(in(before, l.File)) == 0 })}

	solved := map[string][]scanner.Leak{}
	for _, file := range slices.Sorted(maps.Keys(byFile)) {
		tried := tryFile(repo.Dir, file, byFile[file], in(before, file))
		result.Left = append(result.Left, tried.left...)
		if len(tried.change.Places) > 0 {
			result.Changes = append(result.Changes, tried.change)
			solved[file], byFile[file] = tried.solved, tried.entries
		}
	}
	var after []scanner.Leak
	if len(result.Changes) > 0 {
		after, err = p.Scanner.Leaks(ctx, repo.Dir, files)
	}
	if failed := repo.Reset(ctx); failed != nil {
		return bundle.Secrets{}, fmt.Errorf("the changes of the secrets could not be taken back: %w", failed)
	}
	result.Changes = slices.DeleteFunc(result.Changes, func(change bundle.SecretChange) bool {
		reason := compareLeaks(in(before, change.File), solved[change.File], in(after, change.File))
		if err != nil {
			reason = "the change could not be checked: " + err.Error()
		}
		if reason != "" {
			result.Left = append(result.Left, leak.Leave(byFile[change.File], reason)...)
		}
		return reason != ""
	})
	return result, ctx.Err()
}

func in(leaks []scanner.Leak, file string) []scanner.Leak {
	return slices.DeleteFunc(slices.Clone(leaks), func(l scanner.Leak) bool { return l.File != file })
}

// tried is what became of the revoked secrets in one file.
type tried struct {
	change bundle.SecretChange
	// entries are those that the change is about, and solved what Gitleaks should
	// no longer find.
	entries []leak.Revoked
	solved  []scanner.Leak
	left    []leak.Left
}

// tryFile changes one file in the checkout, as far as that is possible.
func tryFile(dir, file string, known []leak.Revoked, leaks []scanner.Leak) tried {
	content, err := leak.Read(dir, file)
	if errors.Is(err, fs.ErrNotExist) {
		return tried{} // so the secret is gone too
	}
	if err != nil {
		return tried{left: leak.Leave(known, err.Error())}
	}
	var result tried
	settled := make([]bool, len(known))
	leave := func(index int, reason string) {
		if !settled[index] {
			result.left = append(result.left, leak.Leave(known[index:index+1], reason)...)
			settled[index] = true
		}
	}
	places, solved := make([][]leak.Place, len(known)), make([][]scanner.Leak, len(known)) // of each entry
	others := false                                                                        // there are secrets that nobody has revoked
	for _, found := range leaks {
		place, err := leak.Place{}, errors.New("the secret has more than one line")
		if found.Line == found.End {
			place, err = leak.Find(file, content, found.Line, found.From, found.To)
		}
		if err != nil {
			index := slices.IndexFunc(known, func(r leak.Revoked) bool { return r.Is(leak.Line(content, found.Line)) })
			if index >= 0 {
				leave(index, err.Error())
			}
			others = others || index < 0
			continue
		}
		text, err := leak.Text(file, content, place)
		index := leak.Names(known, file, text)
		if err != nil || index < 0 {
			others = true
			continue
		}
		if !slices.Contains(places[index], place) {
			places[index] = append(places[index], place)
		}
		solved[index] = append(solved[index], found)
	}
	for i, entry := range known {
		if len(places[i]) == 0 || settled[i] {
			continue
		}
		if _, err := leak.Changes(known, file, content, places[i]); err != nil {
			leave(i, err.Error())
			continue
		}
		settled[i] = true
		result.entries = append(result.entries, entry)
		result.change.Places = append(result.change.Places, places[i]...)
		result.solved = append(result.solved, solved[i]...)
	}
	for i, entry := range known {
		switch {
		case settled[i]:
		case holds(content, entry):
			leave(i, "Gitleaks does not find a secret in this line")
		case others:
			leave(i, leak.Another)
		}
	}
	if len(result.entries) == 0 {
		return result
	}
	changes, err := leak.Changes(known, file, content, result.change.Places)
	var changed []byte
	if err == nil {
		changed, err = leak.Replace(file, content, changes)
	}
	if err == nil {
		err = leak.Write(dir, file, changed)
	}
	if err != nil {
		return tried{left: append(result.left, leak.Leave(result.entries, err.Error())...)}
	}
	result.change.File, result.change.After = file, leak.Sum(changed)
	return result
}

// holds reports whether the file still has the line that a person named.
func holds(content []byte, entry leak.Revoked) bool {
	for line := range strings.Lines(string(content)) {
		if entry.Is(line) {
			return true
		}
	}
	return false
}

// compareLeaks says what is wrong with a change, from what Gitleaks finds before
// and after it. Lines move, so it counts the secrets of each kind.
func compareLeaks(before, solved, after []scanner.Leak) string {
	allowed, found := map[string]int{}, map[string]int{}
	for _, l := range before {
		allowed[l.Rule]++
	}
	for _, l := range solved {
		allowed[l.Rule]--
	}
	for _, l := range after {
		found[l.Rule]++
	}
	for _, rule := range slices.Sorted(maps.Keys(found)) {
		if found[rule] > allowed[rule] {
			return "Gitleaks still finds a secret there after the change"
		}
	}
	return ""
}
