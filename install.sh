#!/bin/sh
# Installs mendwire on macOS and Linux:
#
#   curl -fsSL https://mendwire.dev/install.sh | sh
#
# It downloads a release from GitHub, compares the SHA-256 checksum, and copies
# one file, or two with a team of agents. It needs no root and changes nothing else.
#
# MENDWIRE_VERSION      a version such as 0.2.0; default: the newest
# MENDWIRE_INSTALL_DIR  default: ~/.local/bin
# MENDWIRE_TEAM         1 also installs mendwire-team, for a team of agents
# MENDWIRE_BASE_URL     a mirror with the files of the release
set -eu

fail() {
  echo "mendwire: $1" >&2
  exit 1
}

download() { # URL FILE
  curl --fail --silent --show-error --location --retry 3 --output "$2" "$1" || fail "could not download $1"
}

checksum() { # FILE
  if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d ' ' -f 1
}

# Everything is in a function, so that a script that arrives only in part does
# nothing.
main() {
  releases=https://github.com/yezz123/mendwire/releases
  command -v curl >/dev/null || fail "this script needs curl"
  command -v sha256sum >/dev/null || command -v shasum >/dev/null || fail "this script needs sha256sum or shasum"

  case $(uname -s) in
    Darwin) system=darwin ;;
    Linux) system=linux ;;
    *) fail "there is no release for $(uname -s); on Windows use install.ps1" ;;
  esac
  case $(uname -m) in
    x86_64 | amd64) machine=amd64 ;;
    arm64 | aarch64) machine=arm64 ;;
    *) fail "there is no release for $(uname -m)" ;;
  esac

  version=${MENDWIRE_VERSION:-}
  if [ -z "$version" ]; then
    # This address leads to the newest release, and its last part is the tag.
    newest=$(curl --fail --silent --show-error --location --head --output /dev/null --write-out '%{url_effective}' "$releases/latest") ||
      fail "could not find the newest release"
    version=${newest##*/}
  fi
  version=${version#v}
  case $version in
    [0-9]*.[0-9]*.[0-9]*) ;;
    *) fail "\"$version\" is not a version" ;;
  esac

  base=${MENDWIRE_BASE_URL:-$releases/download/v$version}
  directory=${MENDWIRE_INSTALL_DIR:-$HOME/.local/bin}
  case ${MENDWIRE_TEAM:-} in
    1 | true) programs="mendwire mendwire-team" ;;
    "" | 0 | false)
      programs=mendwire
      # One that is there would not understand the new mendwire.
      if [ -e "$directory/mendwire-team" ]; then programs="mendwire mendwire-team"; fi
      ;;
    *) fail "MENDWIRE_TEAM can be 1 or 0, and not \"$MENDWIRE_TEAM\"" ;;
  esac

  work=$(mktemp -d)
  trap 'rm -rf "$work" "$directory/.mendwire.new" "$directory/.mendwire-team.new"' EXIT
  download "$base/checksums.txt" "$work/checksums.txt"
  for program in $programs; do
    echo "Downloading $program $version for $system/$machine"
    archive=${program}_${version}_${system}_${machine}.tar.gz
    want=$(awk -v name="$archive" '$2 == name { print $1 }' "$work/checksums.txt")
    [ -n "$want" ] || fail "checksums.txt does not list $archive; nothing was installed"
    download "$base/$archive" "$work/$archive"
    [ "$(checksum "$work/$archive")" = "$want" ] || fail "the checksum of $archive is wrong; nothing was installed"
    tar -xzf "$work/$archive" -C "$work" "$program"

    mkdir -p "$directory"
    # A running program can be replaced this way, but not overwritten. One that
    # works stays when a new one does not start.
    cp "$work/$program" "$directory/.$program.new"
    chmod 755 "$directory/.$program.new"
    "$directory/.$program.new" --version >"$work/$program.version" || fail "$program $version does not start on this computer; nothing was installed"
  done
  for program in $programs; do
    mv -f "$directory/.$program.new" "$directory/$program"
    echo "Installed $(cat "$work/$program.version") in $directory"
  done
  case ":$PATH:" in
    *":$directory:"*) ;;
    *) echo "Add $directory to your PATH to run it as \"mendwire\"." ;;
  esac
}

main
