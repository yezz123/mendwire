package memory

import (
	"os"
	"path/filepath"
	"slices"
	"time"
)

// Put writes the facts about a repository that come from a database, in place of
// those in the folder. They keep the days on which they were learned: with the
// day of today, a wrong fact would never end. It returns how many were of use.
// Without any, it writes no file.
func Put(folder, repository string, facts []Fact, now time.Time) (int, error) {
	using.Lock()
	defer using.Unlock()
	if facts = usable(facts, repository, now); len(facts) == 0 {
		return 0, nil
	}
	return len(facts), write(path(folder, repository), file{Version: version, Repository: repository, Facts: facts})
}

// Others counts what a folder holds besides the files of these repositories.
func Others(folder string, repositories []string) (int, error) {
	entries, err := os.ReadDir(folder)
	if err != nil {
		return 0, err
	}
	others := slices.DeleteFunc(entries, func(entry os.DirEntry) bool {
		return slices.ContainsFunc(repositories, func(name string) bool {
			return filepath.Base(path(folder, name)) == entry.Name()
		})
	})
	return len(others), nil
}
