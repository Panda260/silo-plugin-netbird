package netbird

import (
	"regexp"
	"runtime/debug"
	"strings"
	_ "unsafe" // go:linkname

	nbversion "github.com/netbirdio/netbird/version"
)

// nbVersionVar aliases NetBird's unexported version variable. Its default is
// "development" and only NetBird's own goreleaser build overrides it. We embed
// the client as a library and the shared release workflow cannot pass
// -X github.com/netbirdio/netbird/version.version, so without this the
// management server and dashboard would list the peer as "development".
//
//go:linkname nbVersionVar github.com/netbirdio/netbird/version.version
var nbVersionVar string

const netbirdModulePath = "github.com/netbirdio/netbird"

// releaseVersionRe accepts plain and pre-release semver. Pseudo-versions
// (v0.0.0-<timestamp>-<sha>) also match it, so they are excluded separately.
var (
	releaseVersionRe = regexp.MustCompile(`^v\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$`)
	pseudoVersionRe  = regexp.MustCompile(`-(?:[0-9A-Za-z]+\.)*\d{14}-[0-9a-f]{12}$`)
)

func init() {
	info, ok := debug.ReadBuildInfo()
	nbVersionVar = selectNetbirdVersion(nbVersionVar, info, ok)
}

// selectNetbirdVersion returns the version NetBird should report. A value that
// is no longer the development default (set via ldflags) always wins; otherwise
// the linked module version is used, but only if it is a real release, so
// pseudo-versions and "(devel)" builds stay "development" like upstream.
func selectNetbirdVersion(current string, info *debug.BuildInfo, ok bool) string {
	if current != nbversion.DevelopmentVersion || !ok {
		return current
	}
	for _, dep := range info.Deps {
		if dep.Path != netbirdModulePath {
			continue
		}
		if releaseVersionRe.MatchString(dep.Version) && !pseudoVersionRe.MatchString(dep.Version) {
			return strings.TrimPrefix(dep.Version, "v")
		}
		break
	}
	return current
}
