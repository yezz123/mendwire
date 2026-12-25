package pipeline

import (
	"context"
	"slices"
	"time"

	"github.com/yezz123/mendwire/internal/bundle"
	"github.com/yezz123/mendwire/internal/config"
	"github.com/yezz123/mendwire/internal/gitx"
	"github.com/yezz123/mendwire/internal/model"
	"github.com/yezz123/mendwire/internal/scanner"
)

// historyAge is after how long all commits are read again, in case the memory is
// wrong.
const historyAge = 30 * 24 * time.Hour

// history is what a run knows about the older commits of a project, so that the
// next run only has to read the new ones.
type history struct {
	// Image is the Gitleaks that read them, and Settings changes with what the
	// project tells it.
	Image    string `json:"image"`
	Settings string `json:"settings,omitempty"`
	// References changes with the branches and tags, and Commit is the one whose
	// files were compared with the older ones.
	References string `json:"references"`
	Commit     string `json:"commit"`
	// Tips are the commits up to which everything was read, and Read is when the
	// first of these runs was.
	Tips  []string    `json:"tips"`
	Read  time.Time   `json:"read"`
	Found []oldSecret `json:"found,omitempty"`
}

// oldSecret is a secret in a commit.
type oldSecret struct {
	model.Weakness
	// Current is set if the current files still have the line.
	Current bool `json:"current,omitempty"`
}

// addOldSecrets looks for secrets in the older commits, if the configuration asks
// for it. It leaves out those that the current files still have, because the
// check of these files names them. The clone for this goes to dir, and is gone
// before any of the project's code or an agent starts.
func (p *Pipeline) addOldSecrets(ctx context.Context, repository config.Repository, found *bundle.Repository, dir string) {
	if p.Scanner == nil || !p.Config.Scanners.GitleaksHistory || !slices.Contains(found.Weaknesses.Checked, scanner.Gitleaks) {
		return // without the check of the current files, nobody knows what is old
	}
	defer p.remove(dir)
	known, err := p.readHistory(ctx, repository, found, dir)
	if err != nil {
		found.Weaknesses.Problems = append(found.Weaknesses.Problems, "could not look for secrets in older commits: "+err.Error())
		return
	}
	p.Memory.keepHistory(repository.Name, known)
	old := scanner.Weaknesses{}
	for _, secret := range known.Found {
		if !secret.Current {
			old.Found = append(old.Found, secret.Weakness)
		}
	}
	old.Accept(p.Config.IgnoredIn(repository.Name), time.Now())
	old.Exclude(p.Config.Reading(repository).Exclude)
	all := &found.Weaknesses
	all.Checked = append(all.Checked, scanner.GitleaksHistory)
	all.Accepted = append(all.Accepted, old.Accepted...)
	all.Found = append(all.Found, old.Found...)
	slices.SortStableFunc(all.Found, model.CompareWeaknesses)
}

// readHistory reads the commits that no earlier run has read.
func (p *Pipeline) readHistory(ctx context.Context, repository config.Repository, found *bundle.Repository, dir string) (history, error) {
	token, err := p.token(ctx, repository.Name)
	if err != nil {
		return history{}, err
	}
	url, known := p.CloneURL(repository.Name), p.Memory.history(repository.Name)
	next := history{Image: scanner.Image(scanner.Gitleaks), Commit: found.Commit, Read: time.Now().UTC()}
	if next.References, err = gitx.References(ctx, p.Runner, url, token); err != nil {
		return history{}, err
	}
	if known.Image == next.Image && known.References == next.References && known.Commit == next.Commit {
		return known, nil
	}

	clone, err := gitx.CloneHistory(ctx, p.Runner, url, token, dir)
	if err != nil {
		return history{}, err
	}
	if next.Settings, err = clone.CheckOut(ctx, next.Commit, scanner.GitleaksSettings...); err != nil {
		return history{}, err
	}
	if next.Tips, err = clone.Tips(ctx); err != nil {
		return history{}, err
	}
	if known.Image == next.Image && known.Settings == next.Settings {
		if err := next.continues(ctx, clone, known); err != nil {
			return history{}, err
		}
	}
	secrets, err := p.Scanner.SecretsInHistory(ctx, dir, gitx.ReadRefs)
	if err != nil {
		return history{}, err
	}
	for _, secret := range secrets {
		if !slices.ContainsFunc(next.Found, func(earlier oldSecret) bool { return earlier.Weakness == secret }) {
			next.Found = append(next.Found, oldSecret{Weakness: secret})
		}
	}
	return next, next.markCurrent(ctx, clone, found.Weaknesses)
}

// continues takes over what an earlier run found, and tells the clone what that
// run has read. Commits that are gone, because somebody deleted or rewrote their
// branch, count for neither.
func (h *history) continues(ctx context.Context, clone *gitx.Repo, known history) error {
	read, err := clone.Existing(ctx, known.Tips)
	if err != nil {
		return err
	}
	commits := make([]string, len(known.Found))
	for i, secret := range known.Found {
		commits[i] = secret.Commit
	}
	left, err := clone.Existing(ctx, commits)
	if err != nil {
		return err
	}
	for _, secret := range known.Found {
		if left[secret.Commit] {
			h.Found = append(h.Found, oldSecret{Weakness: secret.Weakness})
		}
	}
	h.Read = known.Read
	return clone.MarkRead(ctx, read)
}

// markCurrent marks the secrets in lines that the current files still have.
func (h *history) markCurrent(ctx context.Context, clone *gitx.Repo, current scanner.Weaknesses) error {
	lines := map[string][]int{}
	add := func(found model.Weakness) {
		same := func(old oldSecret) bool { return old.Rule == found.Rule }
		if scanner.CheckOf(found) == scanner.Gitleaks && found.Line > 0 && slices.ContainsFunc(h.Found, same) {
			lines[found.File] = append(lines[found.File], found.Line)
		}
	}
	for _, found := range current.Found {
		add(found)
	}
	for _, accepted := range current.Accepted {
		add(accepted.Weakness)
	}
	for file, numbers := range lines {
		origins, err := clone.Origins(ctx, h.Commit, file, numbers)
		if err != nil {
			return err
		}
		for i, old := range h.Found {
			if slices.Contains(origins, gitx.Origin{Commit: old.Commit, File: old.File, Line: old.Line}) {
				h.Found[i].Current = true
			}
		}
	}
	return nil
}
