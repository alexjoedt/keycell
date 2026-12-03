package buildinfo

import (
	"runtime/debug"
	"testing"
)

func TestInfoString(t *testing.T) {
	tests := []struct {
		name string
		info Info
		want string
	}{
		{"tagged", Info{"v0.1.0", "40450be", "2026-12-03T07:00:00Z"}, "version:  v0.1.0\nrevision: 40450be\nbuilt:    2026-12-03T07:00:00Z\n"},
		{"untagged", Info{"dev", "40450be", "2026-12-03T07:00:00Z"}, "version:  dev\nrevision: 40450be\nbuilt:    2026-12-03T07:00:00Z\n"},
		{"unstamped", Info{Version: "dev"}, "version:  dev\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.info.String(); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestVCSRevision(t *testing.T) {
	const full = "40450be1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7"
	tests := []struct {
		name     string
		settings []debug.BuildSetting
		want     string
	}{
		{"none", nil, ""},
		{"clean", []debug.BuildSetting{{Key: "vcs.revision", Value: full}, {Key: "vcs.modified", Value: "false"}}, "40450be"},
		{"dirty", []debug.BuildSetting{{Key: "vcs.revision", Value: full}, {Key: "vcs.modified", Value: "true"}}, "40450be-dirty"},
		{"modified without revision", []debug.BuildSetting{{Key: "vcs.modified", Value: "true"}}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := vcsRevision(tt.settings); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}
