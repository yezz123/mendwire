package inventory

import (
	"slices"
	"strings"
	"testing"
)

// pip installs what is at an address, so its release counts like a pinned one.
func TestRequirementsWithAnAddress(t *testing.T) {
	t.Parallel()
	const (
		folder = "https://files.pythonhosted.org/packages/a2/38/0a1b/"
		wheel  = folder + "idna-2.10-py2.py3-none-any.whl"
	)
	tests := []struct{ name, line, want string }{
		{"a name and a wheel", "idna @ " + wheel, "idna@2.10:01"},
		{"without spaces", "idna@" + wheel, "idna@2.10:01"},
		{"an extra and a hash", "idna[all] @ " + wheel + "#sha256=0a1b", "idna@2.10:01"},
		{"a marker", "idna @ " + wheel + " ; python_version > '3'", "idna@2.10:01"},
		{"an option", "idna @ " + wheel + " --hash=sha256:0a1b", "idna@2.10:01"},
		{"only a wheel", wheel, "idna@2.10:01"},
		{"only a source archive", folder + "idna-2.10.tar.gz", "idna@2.10:01"},
		{"a source archive in quotes", "--editable '" + folder + "idna-2.10.tar.gz'", "idna@2.10:01"},
		{"a source archive with its name again", folder + "idna-2.10.tar.gz#egg=idna-2.10", "idna@2.10:01"},
		{"a source archive with another name behind it", "idna @ " + folder + "idna-2.10.tar.gz#egg=other", "idna@2.10:01"},
		{"a tag with the name of the package", "https://github.com/kjd/idna/archive/idna-2.10.zip#egg=idna", "idna@2.10:01"},
		{"a build of its own", "torch @ https://download.pytorch.org/whl/cu118/torch-2.0.0%2Bcu118-cp310-cp310-linux_x86_64.whl", "torch@2.0.0+cu118:01"},
		{"a version of zeros", "idna @ " + folder + "idna-0.0.0-py2.py3-none-any.whl", "idna@0.0.0:01"},
		{"a token that the environment gives", "idna @ https://${TOKEN}@example.com/idna-2.10-py2.py3-none-any.whl", "idna@2.10:01"},
		{"a password that the environment gives", "https://${USER}:${PASSWORD}@example.com/idna-2.10.tar.gz", "idna@2.10:01"},
		{"a wheel with a query", wheel + "?download=1", "idna@2.10:01"},
		// The file can also be in a folder.
		{"a wheel on this computer", "idna @ file:///tmp/idna-2.10-py2.py3-none-any.whl", "idna@2.10:01"},
		{"a wheel of the project", "./wheels/idna-2.10-py2.py3-none-any.whl", "idna@2.10:01"},
		{"without a dot", "wheels/idna-2.10-py2.py3-none-any.whl", "idna@2.10:01"},
		{"with an extra and a marker", "./idna-2.10-py2.py3-none-any.whl[all] ; python_version > '3'", "idna@2.10:01"},
		{"with a hash", "file:./wheels/idna-2.10-py2.py3-none-any.whl#sha256=0a1b", "idna@2.10:01"},
		{"with a name", "idna[all] @ file:./wheels/idna-2.10-py2.py3-none-any.whl", "idna@2.10:01"},
		{"with a scheme and no folder", "file:idna-2.10-py2.py3-none-any.whl", "idna@2.10:01"},
		{"with a name and only a path", "idna @ ./wheels/idna-2.10.zip", "idna@2.10:01"},
		{"in a folder that the environment names", "${WHEELS}/idna-2.10-py2.py3-none-any.whl", "idna@2.10:01"},
		{"on Windows", `C:\wheels\torch-2.0.0%2Bcu118-cp310-cp310-win_amd64.whl`, "torch@2.0.0+cu118:01"},
		{"a source archive in a folder", "./python3-openid-3.2.0.tar.gz", "python3-openid@3.2.0:01"},
		{"a source archive with a short ending", "file:///srv/idna-2.10.tgz", "idna@2.10:01"},
		{"a source archive with a rare ending", "./idna-2.10.TXZ", "idna@2.10:01"},
		{"in a folder with a space", "./my wheels/idna-2.10-py2.py3-none-any.whl", "idna@2.10:01"},
		{"in the folder above, with an option", "../my wheels/idna-2.10.zip --hash=sha256:0a1b", "idna@2.10:01"},
		{"in a folder with a space on Windows", `C:\my wheels\idna-2.10.zip ; python_version > '3'`, "idna@2.10:01"},
		// These do not say which release they are.
		{"a Git repository", "idna @ git+https://github.com/kjd/idna.git@v2.10", "~idna:01"},
		{"a Git repository without a name", "git+ssh://git@github.com/kjd/idna.git", "~:01"},
		{"a Git repository to work on", "-e git+https://github.com/kjd/idna.git#egg=idna", "~idna:01"},
		{"the same in quotes", `-e "git+https://github.com/kjd/idna.git@v2.10#subdirectory=src&egg=idna-2.10"`, "~idna:01"},
		{"the same without a space", "-egit+https://github.com/kjd/idna.git", "~:01"},
		{"the same with the long option", "  --editable=git+https://github.com/kjd/idna.git", "~:01"},
		{"in the form of SSH", "idna @ git+git@github.com:kjd/idna.git", "~idna:01"},
		{"in the form of SSH, to work on", "-e git+git@github.com:kjd/idna.git@0a1b2c#egg=idna", "~idna:01"},
		{"an address that the environment gives", "idna @ ${IDNA_URL}", "~idna:01"},
		{"a wheel whose version the environment gives", "idna @ " + folder + "idna-2.${MINOR}-py3-none-any.whl", "~idna:01"},
		{"a wheel whose name the environment gives", folder + "${NAME}-2.10-py3-none-any.whl", "~:01"},
		{"an archive whose version the environment gives", folder + "idna-2.10${SUFFIX}.tar.gz", "~:01"},
		{"an archive whose name the environment gives", folder + "${NAME}-2.10.tar.gz", "~:01"},
		{"an archive with two numbers", folder + "idna-2.10-1.tar.gz", "~:01"},
		{"a wheel that only a query names", "https://example.com/files?name=idna-2.10-py2.py3-none-any.whl", "~:01"},
		{"an address that nobody can read", "https://example.com/%zz/idna-2.10-py2.py3-none-any.whl", "~:01"},
		{"an archive without a number", "./vendor/idna.zip", "~:01"},
		{"an archive with a space in its name", "./vendor/my idna-2.10.zip", "~:01"},
		{"a wheel with a space in its name", "./vendor/my idna-2.10-py2.py3-none-any.whl", "~:01"},
		{"the same with a scheme", "file:./vendor/idna.zip#sha256=0a1b", "~:01"},
		{"an archive of something else", "idna @ https://example.com/tool-2.10.zip", "~idna:01"},
		{"an archive that names something else", "https://example.com/release-2.10.zip#egg=my-idna-2.10", "~my-idna:01"},
		{"a tag on GitHub", "https://github.com/kjd/idna/archive/release-2.10.tar.gz", "~:01"},
		{"a tag on GitLab", "https://gitlab.com/kjd/idna/-/archive/release-2.10/idna-release-2.10.zip", "~:01"},
		{"a tag on Bitbucket", "https://bitbucket.org/kjd/idna/get/release-2.10.zip", "~:01"},
		{"a folder of Conda", "idna @ file:///tmp/build/80754af9/idna_1622654382723/work", "~idna:01"},
		{"a folder with a name", "own @ file:.", "~own:01"},
		// These are no packages, or part of the project.
		{"a folder", "-e file:///src/own", ""},
		{"a folder with a name behind it", "-e file:///src/own#egg=own", ""},
		{"a folder of the project", "./own", ""},
		{"an index", "--index-url https://pypi.org/simple", ""},
		{"an index without a space", "-ihttps://pypi.org/simple", ""},
		{"more packages", "-f https://example.com/wheels/idna-2.10-py3-none-any.whl", ""},
		{"more packages without a space", "-fhttps://example.com/wheels/idna-2.10-py3-none-any.whl", ""},
		{"more packages in a folder", "--find-links=./wheels/idna-2.10-py3-none-any.whl", ""},
		{"a comment", "# " + wheel, ""},
		{"prose", "See https://example.com/idna-2.10.tar.gz", ""},
		{"prose with a path", "Put it into ./wheels/idna-2.10.tar.gz", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			components, err := parseRequirements("requirements.txt", []byte(tt.line+"\n"))
			if got := strings.Join(describe(components), " "); err != nil || got != tt.want {
				t.Errorf("got %q, want %q, error = %v", got, tt.want, err)
			}
		})
	}
}

func TestRequirementsWithAnUnclearAddressAreReported(t *testing.T) {
	t.Parallel()
	result := readOne(t, "requirements.txt", "idna==3.10\ngit+https://github.com/kjd/idna.git\ntool @ git+https://github.com/acme/tool.git\n")
	const want = "requirements.txt leaves 2 without an exact version, so they were not checked."
	if len(result.Notices) != 1 || result.Notices[0].Detail != want || !slices.Equal(describe(result.Components), []string{"idna@3.10:01", "~:02", "~tool:03"}) {
		t.Errorf("components = %v, notices = %+v", describe(result.Components), result.Notices)
	}
}
