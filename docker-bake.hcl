// Builds every image: docker buildx bake
// Runs the checks:    docker buildx bake check

variable "VERSION" { default = "dev" }
variable "REGISTRY" { default = "ghcr.io/yezz123/mendwire" }

group "default" { targets = ["mendwire", "runner"] }
group "check" { targets = ["lint", "test"] }

target "lint" {
  target = "lint"
  output = ["type=cacheonly"]
}

target "test" {
  target = "test"
  output = ["type=cacheonly"]
}

// CI replaces the tags and labels of these two through docker/metadata-action.
target "docker-metadata-action" {
  tags = ["${REGISTRY}:${VERSION}"]
}

target "docker-metadata-action-runner" {
  tags = ["${REGISTRY}:${VERSION}-runner"]
}

target "mendwire" {
  inherits = ["docker-metadata-action"]
  target   = "mendwire"
  args     = { VERSION = VERSION }
}

target "runner" {
  inherits = ["docker-metadata-action-runner"]
  target   = "runner"
  args     = { VERSION = VERSION }
}

target "release" {
  name      = "${image}-release"
  matrix    = { image = ["mendwire", "runner"] }
  inherits  = [image]
  platforms = ["linux/amd64", "linux/arm64"]
  attest    = ["type=provenance,mode=max", "type=sbom"]
}
