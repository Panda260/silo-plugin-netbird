package netbird

import (
	"runtime/debug"
	"testing"

	nbversion "github.com/netbirdio/netbird/version"
)

func TestNetbirdVersionIsSetFromBuildInfo(t *testing.T) {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		t.Skip("no build info embedded")
	}
	want := selectNetbirdVersion(nbversion.DevelopmentVersion, info, ok)
	if want == nbversion.DevelopmentVersion {
		t.Skip("netbird dependency is not a released version in this build")
	}
	if got := nbversion.NetbirdVersion(); got != want {
		t.Fatalf("NetbirdVersion() = %q, want %q", got, want)
	}
}

func TestSelectNetbirdVersion(t *testing.T) {
	dev := nbversion.DevelopmentVersion
	buildInfo := func(version string) *debug.BuildInfo {
		return &debug.BuildInfo{Deps: []*debug.Module{
			{Path: "example.com/other", Version: "v9.9.9"},
			{Path: netbirdModulePath, Version: version},
		}}
	}
	tests := []struct {
		name    string
		current string
		info    *debug.BuildInfo
		ok      bool
		want    string
	}{
		{"semver", dev, buildInfo("v0.85.1"), true, "0.85.1"},
		{"prerelease", dev, buildInfo("v0.86.0-rc.1"), true, "0.86.0-rc.1"},
		{"pseudo-version", dev, buildInfo("v0.0.0-20261201123456-0123456789ab"), true, dev},
		{"pseudo-version after tag", dev, buildInfo("v0.85.2-0.20261201123456-0123456789ab"), true, dev},
		{"devel", dev, buildInfo("(devel)"), true, dev},
		{"empty version", dev, buildInfo(""), true, dev},
		{"dependency missing", dev, &debug.BuildInfo{Deps: []*debug.Module{{Path: "example.com/other", Version: "v1.0.0"}}}, true, dev},
		{"no build info", dev, nil, false, dev},
		{"ldflags value wins", "1.2.3", buildInfo("v0.85.1"), true, "1.2.3"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := selectNetbirdVersion(tt.current, tt.info, tt.ok); got != tt.want {
				t.Fatalf("selectNetbirdVersion() = %q, want %q", got, tt.want)
			}
		})
	}
}
