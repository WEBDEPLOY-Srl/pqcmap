// SPDX-License-Identifier: Apache-2.0
package main

import (
	"os"

	"github.com/WEBDEPLOY-Srl/pqgrade/cli"
)

func main() {
	os.Exit(cli.Main(string(cli.ProgramPQGrade), os.Args[1:], os.Stdout, os.Stderr))
}
