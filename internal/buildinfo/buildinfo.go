// Package buildinfo reports what the build stamped into the binary.
// The Makefile sets the three variables with -ldflags -X; a plain
// go build or go install leaves them alone and the revision comes from
// the VCS data the go tool embeds.
package buildinfo

import (
	"runtime/debug"
	"strings"
)

var (
	version  = "dev"
	revision = ""
	date     = ""
)

// Info is the build identity of the running binary. Revision and Date
// are empty when the build did not record them.
type Info struct {
	Version  string
	Revision string
	Date     string
}

// Get returns the stamped values, with the revision taken from the
// embedded VCS data when the build set none. A go install of a module
// version carries neither, so its module version is reported instead.
func Get() Info {
	info := Info{Version: version, Revision: revision, Date: date}
	if info.Revision == "" {
		if bi, ok := debug.ReadBuildInfo(); ok {
			info.Revision = vcsRevision(bi.Settings)
			if info.Revision == "" && info.Version == "dev" {
				info.Version = moduleVersion(bi.Main.Version)
			}
		}
	}
	return info
}

func moduleVersion(v string) string {
	if v == "" || v == "(devel)" {
		return "dev"
	}
	return v
}

func vcsRevision(settings []debug.BuildSetting) string {
	var rev string
	var dirty bool
	for _, s := range settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			dirty = s.Value == "true"
		}
	}
	if rev == "" {
		return ""
	}
	if len(rev) > 7 {
		rev = rev[:7]
	}
	if dirty {
		rev += "-dirty"
	}
	return rev
}

// String renders one "key: value" line per known field, in the layout
// of keycell status.
func (i Info) String() string {
	var b strings.Builder
	b.WriteString("version:  " + i.Version + "\n")
	if i.Revision != "" {
		b.WriteString("revision: " + i.Revision + "\n")
	}
	if i.Date != "" {
		b.WriteString("built:    " + i.Date + "\n")
	}
	return b.String()
}
