#!/bin/sh
# Installs mendwire on macOS and Linux:
#
#   curl -fsSL https://raw.githubusercontent.com/yezz123/mendwire/main/install.sh | sh
#
# It downloads a release from GitHub, compares the SHA-256 checksum, and copies
# one file. It needs no root and changes nothing else.
#
# MENDWIRE_VERSION      a version such as 0.2.0; default: the newest
# MENDWIRE_INSTALL_DIR  default: ~/.local/bin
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
  archive=mendwire_${version}_${system}_${machine}.tar.gz
  directory=${MENDWIRE_INSTALL_DIR:-$HOME/.local/bin}
  work=$(mktemp -d)
  trap 'rm -rf "$work" "$directory/.mendwire.new"' EXIT
  echo "Downloading mendwire $version for $system/$machine"
  download "$base/checksums.txt" "$work/checksums.txt"
  download "$base/$archive" "$work/$archive"
  want=$(awk -v name="$archive" '$2 == name { print $1 }' "$work/checksums.txt")
  [ -n "$want" ] || fail "checksums.txt does not list $archive"
  [ "$(checksum "$work/$archive")" = "$want" ] || fail "the checksum of $archive is wrong; nothing was installed"
  tar -xzf "$work/$archive" -C "$work" mendwire

  mkdir -p "$directory"
  # A running mendwire can be replaced this way, but not overwritten. One that
  # works stays when the new one does not start.
  cp "$work/mendwire" "$directory/.mendwire.new"
  chmod 755 "$directory/.mendwire.new"
  installed=$("$directory/.mendwire.new" --version) || fail "mendwire $version does not start on this computer; nothing was installed"
  mv -f "$directory/.mendwire.new" "$directory/mendwire"
  echo "Installed $installed in $directory"
  case ":$PATH:" in
    *":$directory:"*) ;;
    *) echo "Add $directory to your PATH to run it as \"mendwire\"." ;;
  esac
}

main
