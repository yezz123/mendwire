package inventory

import (
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/yezz123/mendwire/internal/model"
)

// image describes an official image whose tag names a release.
type image struct {
	runtime string
	// parts is how many numbers a full release has. PostgreSQL uses two.
	parts int
}

var images = map[string]image{
	"node":                        {"node", 3},
	"python":                      {"python", 3},
	"php":                         {"php", 3},
	"ruby":                        {"ruby", 3},
	"golang":                      {"go", 3},
	"eclipse-temurin":             {"java", 3},
	"nginx":                       {"nginx", 3},
	"nginxinc/nginx-unprivileged": {"nginx", 3},
	"httpd":                       {"apache", 3},
	"haproxy":                     {"haproxy", 3},
	"wordpress":                   {"wordpress", 3},
	"postgres":                    {"postgresql", 2},
	"mariadb":                     {"mariadb", 3},
	"mongo":                       {"mongodb", 3},
	"redis":                       {"redis", 3},
	"valkey/valkey":               {"valkey", 3},
	"memcached":                   {"memcached", 3},
	"rabbitmq":                    {"rabbitmq", 3},
	"grafana/grafana":             {"grafana", 3},
}

// versionVariables maps the variables that images and Dockerfiles use to pin a
// runtime. The official images also set them in the environment.
var versionVariables = map[string]string{
	"NODE_VERSION": "node", "PYTHON_VERSION": "python", "PHP_VERSION": "php", "RUBY_VERSION": "ruby",
	"GOLANG_VERSION": "go", "GO_VERSION": "go", "NGINX_VERSION": "nginx", "HTTPD_VERSION": "apache",
	"HAPROXY_VERSION": "haproxy", "REDIS_VERSION": "redis", "MONGO_VERSION": "mongodb",
}

// tagVersion matches a tag that starts with a version, which can be one before a
// release, such as 8.4.0RC4, 3.15.0a3 or 8.2.0-rc0.
var tagVersion = regexp.MustCompile(`(?i)^v?(\d+(?:\.\d+)*(?:-?(?:rc|preview|beta|alpha)\.?\d+|[ab]\d+)?)(?:[-_].*)?$`)

// hubs are the names of Docker Hub and its mirrors.
var hubs = []string{
	"docker.io/", "index.docker.io/", "registry-1.docker.io/", "registry.docker.com/", "registry.hub.docker.com/",
	"public.ecr.aws/docker/", "mirror.gcr.io/",
}

// ImageName strips the registry from references to Docker Hub and its mirrors,
// so docker.io/library/node and node are the same image.
func ImageName(repository string) string {
	for _, hub := range hubs {
		if name, ok := strings.CutPrefix(repository, hub); ok {
			repository = name
			break
		}
	}
	return strings.TrimPrefix(repository, "library/")
}

// OfficialImage returns the Docker Hub image a runtime is published in, or ""
// when Mendwire does not know one.
func OfficialImage(runtime string) string {
	for _, name := range slices.Sorted(maps.Keys(images)) {
		if images[name].runtime == runtime {
			return name
		}
	}
	return ""
}

// ImageRuntime returns the runtime that an image has a release of, or "" when
// Mendwire does not know the image.
func ImageRuntime(repository string) string { return images[ImageName(repository)].runtime }

// SplitImage separates a reference such as node:26-alpine@sha256:… into its
// repository, tag and digest.
func SplitImage(reference string) (repository, tag, digest string) {
	reference, digest, _ = strings.Cut(reference, "@")
	if i := strings.LastIndex(reference, ":"); i > strings.LastIndex(reference, "/") {
		return reference[:i], reference[i+1:], digest
	}
	return reference, "", digest
}

// imageComponent reads the runtime release out of an image reference. A "/" at
// its start stands behind a registry that only the build knows, most often a
// mirror of Docker Hub.
func imageComponent(reference, file string, line int) (model.Component, bool) {
	repository, tag, _ := SplitImage(strings.TrimPrefix(reference, "/"))
	known, ok := images[ImageName(repository)]
	if !ok {
		return model.Component{}, false
	}
	value := ""
	if match := tagVersion.FindStringSubmatch(tag); match != nil {
		value = match[1]
	}
	return runtime(known.runtime, value, file, line, known.parts), true
}

// ImagesIn lists the images that a Dockerfile or a Compose file names, with the
// values of variables. An image is left out when only the build knows more of it
// than its registry.
func ImagesIn(file string, data []byte) []string {
	data = plainText(data)
	var images []expanded
	switch name := path.Base(file); {
	case dockerfileName.MatchString(name):
		d, _ := readDockerfile(file, data) // the scan reports what is wrong
		images = d.images
	case composeName.MatchString(name):
		services, _ := composeImages(data)
		for _, image := range services {
			images = append(images, image.expand())
		}
	}
	var names []string
	for _, image := range images {
		if name := strings.TrimPrefix(image.text, "/"); name != "" && image.known == 0 {
			names = append(names, name)
		}
	}
	return names
}
