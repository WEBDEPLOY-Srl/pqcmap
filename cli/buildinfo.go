// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"runtime/debug"
	"strings"
)

// buildSetting names the runtime/debug build settings the resolver reads.
type buildSetting string

const (
	buildSettingRevision buildSetting = "vcs.revision"
	buildSettingModified buildSetting = "vcs.modified"
)

// buildModifiedTrue is the value the Go toolchain records for a dirty working tree.
const buildModifiedTrue = "true"

// commitPlaceholder names the commit values reported when no revision is known.
type commitPlaceholder string

const (
	commitDevelopment commitPlaceholder = "development"
	commitUnknown     commitPlaceholder = "unknown"
)

// develModuleVersion is the main module version of a build that has none.
const develModuleVersion = "(devel)"

const (
	fallbackVersion = "0.2.0"
	fallbackCommit  = string(commitDevelopment)
	unknownCommit   = string(commitUnknown)
	revisionLength  = 12
	dirtySuffix     = "-dirty"
)

var (
	version = fallbackVersion
	commit  = fallbackCommit
)

func init() {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		info = nil
	}
	version, commit = resolveBuild(version, commit, info)
}

// resolveBuild fills build metadata that -ldflags left at its fallback from the
// module build information. Values set with -ldflags always win.
func resolveBuild(version, commit string, info *debug.BuildInfo) (string, string) {
	if info == nil {
		return version, commit
	}
	versionFromBuild := false
	if version == fallbackVersion {
		if v := strings.TrimPrefix(info.Main.Version, "v"); v != "" && info.Main.Version != develModuleVersion {
			version, versionFromBuild = v, true
		}
	}
	if commit == fallbackCommit {
		var revision string
		var modified bool
		for _, s := range info.Settings {
			switch buildSetting(s.Key) {
			case buildSettingRevision:
				revision = s.Value
			case buildSettingModified:
				modified = s.Value == buildModifiedTrue
			}
		}
		if revision != "" {
			if len(revision) > revisionLength {
				revision = revision[:revisionLength]
			}
			commit = revision
			if modified {
				commit += dirtySuffix
			}
		}
		// A module-version build such as go install @vX.Y.Z carries no revision.
		if commit == fallbackCommit && versionFromBuild {
			commit = unknownCommit
		}
	}
	return version, commit
}

// versionLine renders the text form of the version command.
func versionLine(prog, version, commit string) string {
	if commit == unknownCommit {
		return prog + " " + version
	}
	return prog + " " + version + " (" + commit + ")"
}
