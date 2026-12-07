// SPDX-License-Identifier: Apache-2.0

package local

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"time"

	"github.com/WEBDEPLOY-Srl/pqcmap/discover"
)

// Program is the closed set of external programs an audit may run. Each has
// exactly one literal call site in SystemExec.Run; no program name is ever
// built from a variable.
type Program int

const (
	ProgramUnset Program = iota
	ProgramGPG
	ProgramGPGLocal
	ProgramSSHD
)

// String is the absolute path of the program.
func (p Program) String() string {
	switch p {
	case ProgramGPG:
		return "/usr/bin/gpg"
	case ProgramGPGLocal:
		return "/usr/local/bin/gpg"
	case ProgramSSHD:
		return "/usr/sbin/sshd"
	}
	return ""
}

// MaxOutputBytes bounds the output read from an external program.
const MaxOutputBytes = 1 << 20

// ExecTimeout bounds one external program run.
const ExecTimeout = 20 * time.Second

// ErrOutputTooLarge is returned when a program writes more than
// MaxOutputBytes; the program is killed.
var ErrOutputTooLarge = errors.New("output larger than 1 MiB")

// ErrUnknownProgram is returned for a Program without a call site.
var ErrUnknownProgram = errors.New("unknown program")

// ExitError reports a non-zero exit status; Output holds what was read.
type ExitError struct {
	Program Program
	Status  int
	Output  []byte
}

func (e *ExitError) Error() string {
	return fmt.Sprintf("%s exited with status %d", e.Program, e.Status)
}

// readOutput reads at most MaxOutputBytes into one buffer; byte
// MaxOutputBytes+1 is ErrOutputTooLarge and the bytes read are cleared.
func readOutput(r io.Reader) ([]byte, error) {
	data, err := readOnce(r, MaxOutputBytes)
	var tooLarge *discover.ErrTooLarge
	if errors.As(err, &tooLarge) {
		return nil, ErrOutputTooLarge
	}
	return data, err
}

// checkOutput enforces the output bound on any Exec implementation.
func checkOutput(out []byte, err error) ([]byte, error) {
	if err == nil && len(out) > MaxOutputBytes {
		clear(out)
		return nil, ErrOutputTooLarge
	}
	return out, err
}

// Exec runs the audit programs. Tests inject a recording implementation.
type Exec interface {
	// Available reports whether the program exists as an executable file.
	Available(p Program) bool
	// Trusted returns nil when the program and every directory above it are
	// owned by root and not group- or other-writable.
	Trusted(p Program) error
	// Run executes the program with args and returns its standard output,
	// read up to MaxOutputBytes.
	Run(ctx context.Context, p Program, args []string) ([]byte, error)
}

// SystemExec is the production Exec.
type SystemExec struct{}

// Available stats the program's absolute path.
func (SystemExec) Available(p Program) bool {
	name := p.String()
	if name == "" {
		return false
	}
	st, err := os.Stat(name)
	return err == nil && st.Mode().IsRegular() && st.Mode()&0o111 != 0
}

// programRoot is the approved root of the program walk. Every literal
// program path is under /usr, so usrmerge links inside it (/usr/sbin -> bin)
// are followed and checked, while a link leaving /usr is refused.
const programRoot = "/usr"

// Trusted checks the program file and every directory the walk opened on
// the way, from "/", on the walk's own descriptors (OpenFileChainUnderRoots
// with /usr as the root): each must be owned by root and not group- or
// other-writable.
func (SystemExec) Trusted(p Program) error {
	name := p.String()
	if name == "" {
		return ErrUnknownProgram
	}
	f, chain, _, err := discover.OpenFileChainUnderRoots(name, []string{programRoot})
	if err != nil {
		return fmt.Errorf("%s cannot be verified", name)
	}
	_ = f.Close()
	return trustedChain(chain)
}

// trustedChain requires every component to be owned by root and not group-
// or other-writable.
func trustedChain(chain []discover.ChainStat) error {
	if len(chain) == 0 {
		return errors.New("no component stats")
	}
	for _, c := range chain {
		if c.Uid != 0 {
			return fmt.Errorf("%s is not owned by root", c.Path)
		}
		if c.Mode&0o022 != 0 {
			return fmt.Errorf("%s is group- or other-writable", c.Path)
		}
	}
	return nil
}

// Run starts the program with a fixed minimal environment, no standard
// input, standard error discarded, a 20 s timeout and bounded output.
func (SystemExec) Run(ctx context.Context, p Program, args []string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, ExecTimeout)
	defer cancel()
	var cmd *exec.Cmd
	switch p {
	case ProgramGPG:
		cmd = exec.CommandContext(ctx, "/usr/bin/gpg", args...)
	case ProgramGPGLocal:
		cmd = exec.CommandContext(ctx, "/usr/local/bin/gpg", args...)
	case ProgramSSHD:
		cmd = exec.CommandContext(ctx, "/usr/sbin/sshd", args...)
	default:
		return nil, ErrUnknownProgram
	}
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C"}
	cmd.Dir = "/"
	cmd.WaitDelay = time.Second
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	data, readErr := readOutput(stdout)
	if readErr != nil {
		cancel()
		_ = cmd.Wait()
		return nil, readErr
	}
	if err := cmd.Wait(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return nil, &ExitError{Program: p, Status: exitErr.ExitCode(), Output: data}
		}
		return nil, err
	}
	return data, nil
}
