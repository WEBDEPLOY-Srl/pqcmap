// SPDX-License-Identifier: Apache-2.0

package sshdconfig

import (
	"errors"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/internal/fuzzcheck"
)

type fuzzSource []byte

func (source fuzzSource) ReadFile(string) ([]byte, error) { return source, nil }
func (fuzzSource) Glob(string) ([]string, error)          { return nil, nil }

func FuzzSSHDConfig(f *testing.F) {
	f.Add([]byte("KexAlgorithms mlkem768x25519-sha256\nHostKeyAlgorithms ssh-ed25519\n"))
	f.Add([]byte("Include *.conf\nMatch all\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			t.Skip()
		}
		var cfg Config
		fuzzcheck.CheckAllocations(t, data, 512, 1<<20, func() {
			cfg = Parse(fuzzSource(data), MainConfig)
		})
		if len(cfg.Unparsed) > maxUnparsed || len(cfg.Files) > maxFiles {
			t.Fatal("parser exceeded declared output caps")
		}
	})
}

func FuzzParseSSHDT(f *testing.F) {
	f.Add([]byte("kexalgorithms mlkem768x25519-sha256\nhostkeyalgorithms ssh-ed25519\n"))
	f.Add([]byte("hostkey /etc/ssh/ssh_host_ed25519_key\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			t.Skip()
		}
		var observation SSHDT
		var err error
		fuzzcheck.CheckAllocations(t, data, 32, 1<<20, func() {
			observation, err = parseSSHDT(data)
		})
		if err != nil && !errors.Is(err, ErrMalformedSSHDT) {
			t.Fatalf("rejection lacks ErrMalformedSSHDT: %T %v", err, err)
		}
		if len(observation.KexAlgorithms) > maxListLength || len(observation.HostKeyAlgorithms) > maxListLength || len(observation.HostKeys) > maxListLength {
			t.Fatalf("sshd -T output exceeds list cap: %+v", observation)
		}
	})
}
