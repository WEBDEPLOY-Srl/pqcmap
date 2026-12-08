// SPDX-License-Identifier: Apache-2.0

package sshclientconfig

import (
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/internal/fuzzcheck"
)

// fuzzSource answers every Include with the fuzz input itself, the worst case
// for recursion, and lets every glob match a bounded number of names.
type fuzzSource struct{ data []byte }

func (s fuzzSource) ReadFile(_ string, limit int64) ([]byte, error) {
	if int64(len(s.data)) > limit {
		return nil, ErrBudget
	}
	return s.data, nil
}

func (s fuzzSource) Glob(string) ([]string, error) {
	return []string{"/etc/ssh/a.conf", "/etc/ssh/b.conf", "/etc/ssh/c.conf"}, nil
}

func FuzzSSHClientConfig(f *testing.F) {
	f.Add([]byte("KexAlgorithms mlkem768x25519-sha256\nHostKeyAlgorithms ssh-ed25519\n"))
	f.Add([]byte("Include ssh_config.d/*.conf\nHost *\n SendEnv LANG\nMatch final all\n Include /etc/crypto-policies/back-ends/openssh.config\n"))
	f.Add([]byte("Host a b !c\n KexAlgorithms \"x\"\nMatch exec \"true\" all\n"))
	f.Add([]byte("Include \"/etc/ssh/a.conf\" ~/x ${H} %d [a] {b}\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > MaxBytes {
			t.Skip()
		}
		var cfg Config
		fuzzcheck.CheckAllocations(t, data, 512, 1<<20, func() {
			cfg = Parse(fuzzSource{data: data}, MainConfig, data)
		})
		if len(cfg.Unparsed) > maxUnparsed || len(cfg.Unresolved) > maxUnparsed || len(cfg.Files) > MaxFiles {
			t.Fatal("parser exceeded declared output caps")
		}
		for _, u := range cfg.Unparsed {
			if u.Problem == "" || u.Directive == "" {
				t.Fatalf("untyped rejection: %+v", u)
			}
		}
		for _, u := range cfg.Unresolved {
			if _, err := ParseProblem(string(u.Problem)); err != nil {
				t.Fatalf("untyped value rejection: %+v", u)
			}
		}
	})
}
