// SPDX-License-Identifier: Apache-2.0
package software

import (
	"strings"

	"github.com/WEBDEPLOY-Srl/pqgrade/report"
)

// pacman database location and approved root.
var (
	PacmanLocal   = "/var/lib/pacman/local"
	PacmanVersion = "/var/lib/pacman/local/ALPM_DB_VERSION"
	PacmanRoots   = []string{"/var/lib/pacman"}
)

// pacmanKey names the desc sections that are read.
type pacmanKey string

const (
	pacmanName    pacmanKey = "%NAME%"
	pacmanVersion pacmanKey = "%VERSION%"
)

// Pacman reads <local>/<name>-<version>/desc for the wanted packages.
// present is false when the local database does not exist.
func Pacman(op Opener, wanted []string) (out []report.Software, present bool) {
	if op.ReadFile(PacmanVersion, PacmanRoots) == nil {
		return nil, false
	}
	for _, pkg := range wanted {
		if strings.ContainsAny(pkg, `*?[\/`) {
			continue
		}
		for _, desc := range op.Glob(PacmanLocal+"/"+pkg+"-*/desc", PacmanRoots) {
			name, version := parseDesc(op.ReadFile(desc, PacmanRoots))
			if name == pkg && len(out) < MaxPackages {
				out = append(out, newSoftware(name, version, report.SoftwareSourcePacman))
				break
			}
		}
	}
	return out, true
}

func parseDesc(data []byte) (name, version string) {
	lines := strings.Split(string(data), "\n")
	for i := 0; i+1 < len(lines); i++ {
		switch pacmanKey(strings.TrimSpace(lines[i])) {
		case pacmanName:
			name = strings.TrimSpace(lines[i+1])
		case pacmanVersion:
			version = strings.TrimSpace(lines[i+1])
		}
	}
	return name, version
}
