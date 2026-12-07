// SPDX-License-Identifier: Apache-2.0

// Command pqcmap grades TLS, SSH, and STARTTLS endpoints and local
// configuration for post-quantum readiness.
package main

import (
	"os"

	"github.com/WEBDEPLOY-Srl/pqcmap/cli"
)

func main() {
	os.Exit(cli.Main(string(cli.ProgramPQCMap), os.Args[1:], os.Stdout, os.Stderr))
}
