// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"runtime/debug"
	"testing"
)

func TestResolveBuild(t *testing.T) {
	const ldVersion, ldCommit = "9.9.9", "feedface"
	settings := func(revision, modified string) []debug.BuildSetting {
		return []debug.BuildSetting{
			{Key: string(buildSettingRevision), Value: revision},
			{Key: string(buildSettingModified), Value: modified},
		}
	}
	const full = "0123456789abcdef0123456789abcdef01234567"
	for _, tc := range []struct {
		name                    string
		version, commit         string
		info                    *debug.BuildInfo
		wantVersion, wantCommit string
	}{
		{"no build info", fallbackVersion, fallbackCommit, nil, fallbackVersion, fallbackCommit},
		{"development build", fallbackVersion, fallbackCommit, &debug.BuildInfo{Main: debug.Module{Version: develModuleVersion}}, fallbackVersion, fallbackCommit},
		{"empty module version", fallbackVersion, fallbackCommit, &debug.BuildInfo{}, fallbackVersion, fallbackCommit},
		{"tagged module without vcs", fallbackVersion, fallbackCommit, &debug.BuildInfo{Main: debug.Module{Version: "v0.3.0"}}, "0.3.0", unknownCommit},
		{"vcs clean", fallbackVersion, fallbackCommit, &debug.BuildInfo{Main: debug.Module{Version: develModuleVersion}, Settings: settings(full, "false")}, fallbackVersion, full[:revisionLength]},
		{"vcs dirty", fallbackVersion, fallbackCommit, &debug.BuildInfo{Main: debug.Module{Version: develModuleVersion}, Settings: settings(full, "true")}, fallbackVersion, full[:revisionLength] + dirtySuffix},
		{"short revision", fallbackVersion, fallbackCommit, &debug.BuildInfo{Settings: settings("abc123", "false")}, fallbackVersion, "abc123"},
		{"tagged and clean", fallbackVersion, fallbackCommit, &debug.BuildInfo{Main: debug.Module{Version: "v0.3.0"}, Settings: settings(full, "false")}, "0.3.0", full[:revisionLength]},
		{"ldflags win", ldVersion, ldCommit, &debug.BuildInfo{Main: debug.Module{Version: "v0.3.0"}, Settings: settings(full, "true")}, ldVersion, ldCommit},
		{"ldflags version only", ldVersion, fallbackCommit, &debug.BuildInfo{Main: debug.Module{Version: "v0.3.0"}, Settings: settings(full, "false")}, ldVersion, full[:revisionLength]},
		{"ldflags version without vcs", ldVersion, fallbackCommit, &debug.BuildInfo{Main: debug.Module{Version: "v0.3.0"}}, ldVersion, fallbackCommit},
		{"ldflags commit on tagged module", fallbackVersion, ldCommit, &debug.BuildInfo{Main: debug.Module{Version: "v0.3.0"}}, "0.3.0", ldCommit},
		{"missing revision", fallbackVersion, fallbackCommit, &debug.BuildInfo{Settings: settings("", "true")}, fallbackVersion, fallbackCommit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gotVersion, gotCommit := resolveBuild(tc.version, tc.commit, tc.info)
			if gotVersion != tc.wantVersion || gotCommit != tc.wantCommit {
				t.Fatalf("resolveBuild() = (%q, %q), want (%q, %q)", gotVersion, gotCommit, tc.wantVersion, tc.wantCommit)
			}
		})
	}
}

func TestVersionLine(t *testing.T) {
	for _, tc := range []struct{ version, commit, want string }{
		{"0.3.0", unknownCommit, string(ProgramPQCMap) + " 0.3.0"},
		{"0.3.0", "0123456789ab", string(ProgramPQCMap) + " 0.3.0 (0123456789ab)"},
		{"0.3.0", "0123456789ab" + dirtySuffix, string(ProgramPQCMap) + " 0.3.0 (0123456789ab-dirty)"},
		{"0.3.0", fallbackCommit, string(ProgramPQCMap) + " 0.3.0 (development)"},
	} {
		if got := versionLine(string(ProgramPQCMap), tc.version, tc.commit); got != tc.want {
			t.Errorf("versionLine(%q, %q) = %q, want %q", tc.version, tc.commit, got, tc.want)
		}
	}
}
