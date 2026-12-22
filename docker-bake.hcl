// docker buildx bake                 build both images for this machine
// docker buildx bake check           run the linter and the tests
// VERSION=1.2.3 docker buildx bake release --push

variable "VERSION" { default = "dev" }
variable "REGISTRY" { default = "ghcr.io/yezz123/mendwire" }

// tags returns the tags of an image: only the version for a development or
// pre-release build, and also the moving tags for a release.
function "tags" {
  params = [suffix, latest]
  result = concat(
    ["${REGISTRY}:${VERSION}${suffix}"],
    length(regexall("^[0-9]+[.][0-9]+[.][0-9]+$", VERSION)) == 0 ? [] : [
      "${REGISTRY}:${split(".", VERSION)[0]}${suffix}",
      "${REGISTRY}:${latest}",
    ],
  )
}

group "default" { targets = ["mendwire", "runner"] }
group "check" { targets = ["lint", "test"] }
group "release" { targets = ["mendwire-release", "runner-release"] }

target "lint" {
  target = "lint"
  output = ["type=cacheonly"]
}

target "test" {
  target = "test"
  output = ["type=cacheonly"]
}

target "mendwire" {
  target = "mendwire"
  args   = { VERSION = VERSION }
  tags   = tags("", "latest")
  labels = {
    "org.opencontainers.image.title"       = "Mendwire"
    "org.opencontainers.image.description" = "Finds vulnerable dependencies, runtimes and images, and fixes them."
    "org.opencontainers.image.source"      = "https://github.com/yezz123/mendwire"
    "org.opencontainers.image.version"     = VERSION
  }
}

target "runner" {
  inherits = ["mendwire"]
  target   = "runner"
  tags     = tags("-runner", "runner")
}

target "published" {
  platforms = ["linux/amd64", "linux/arm64"]
  attest    = ["type=provenance,mode=max", "type=sbom"]
}

target "mendwire-release" { inherits = ["mendwire", "published"] }
target "runner-release" { inherits = ["runner", "published"] }
