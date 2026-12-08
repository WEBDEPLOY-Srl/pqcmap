// SPDX-License-Identifier: Apache-2.0

package sshclientconfig

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/local/sshdconfig"
)

// mapSource serves files from memory and counts what the parser asks for.
type mapSource struct {
	files map[string]string
	reads int
}

func (m *mapSource) ReadFile(p string, limit int64) ([]byte, error) {
	m.reads++
	data, ok := m.files[p]
	switch {
	case !ok:
		return nil, fs.ErrNotExist
	case int64(len(data)) > limit:
		return nil, ErrBudget
	}
	return []byte(data), nil
}

func (m *mapSource) Glob(pattern string) ([]string, error) {
	var out []string
	for name := range m.files {
		if ok, _ := path.Match(pattern, name); ok {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out, nil
}

func parseText(t *testing.T, main string, extra map[string]string) (Config, *mapSource) {
	t.Helper()
	src := &mapSource{files: extra}
	return Parse(src, MainConfig, []byte(main)), src
}

func value(s *Setting) string {
	if s == nil {
		return "<nil>"
	}
	return s.Value
}

func TestFirstValueWinsAndFinalPassComesLast(t *testing.T) {
	for _, tc := range []struct {
		name, config, kex, hka string
	}{
		{"first global wins", "KexAlgorithms a\nKexAlgorithms b\nHostKeyAlgorithms c\nHostKeyAlgorithms d\n", "a", "c"},
		{"unset", "# nothing\n", "<nil>", "<nil>"},
		{"keywords are case-insensitive, arguments are not", "kexalgorithms=Curve25519-sha256\nHOSTKEYALGORITHMS\tSsh-Ed25519\n", "Curve25519-sha256", "Ssh-Ed25519"},
		{"Host star is global", "Host *\n KexAlgorithms a\n", "a", "<nil>"},
		{"Match all is global", "Match all\n KexAlgorithms a\n", "a", "<nil>"},
		{"match final all loses to a later global value", "Match final all\n KexAlgorithms a\nMatch all\n KexAlgorithms b\n", "b", "<nil>"},
		{"match final all is used when nothing is global", "Match final all\n KexAlgorithms a\n HostKeyAlgorithms c\n", "a", "c"},
		{"first final value wins among final values", "Match final all\n KexAlgorithms a\n KexAlgorithms b\n", "a", "<nil>"},
		{"conditional Host never counts", "Host *.example.org\n KexAlgorithms a\nHost !x *\n KexAlgorithms b\n", "<nil>", "<nil>"},
		{"Match with criteria never counts", "Match host x\n KexAlgorithms a\nMatch final\n KexAlgorithms b\nMatch canonical all\n KexAlgorithms c\nMatch final exec true\n KexAlgorithms d\n", "<nil>", "<nil>"},
		{"a block ends at the next Host", "Host a\n KexAlgorithms a\nHost *\n KexAlgorithms b\n", "b", "<nil>"},
		{"trailing comment", "KexAlgorithms a,b # note\n", "a,b", "<nil>"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, _ := parseText(t, tc.config, nil)
			if value(cfg.KexAlgorithms) != tc.kex || value(cfg.HostKeyAlgorithms) != tc.hka || cfg.Incomplete {
				t.Fatalf("kex %s hka %s incomplete %v; want %s %s", value(cfg.KexAlgorithms), value(cfg.HostKeyAlgorithms), cfg.Incomplete, tc.kex, tc.hka)
			}
		})
	}
}

func TestConditionalBlocksAreCounted(t *testing.T) {
	cfg, _ := parseText(t, "Host a\n KexAlgorithms x\n HostKeyAlgorithms y\nMatch user z\nHost *\n KexAlgorithms k\nHost\n", nil)
	if cfg.BlocksIgnored != 3 || cfg.SettingsIgnored != 2 || value(cfg.KexAlgorithms) != "k" {
		t.Fatalf("blocks %d settings %d kex %s", cfg.BlocksIgnored, cfg.SettingsIgnored, value(cfg.KexAlgorithms))
	}
}

func TestNonPlainGradeValuesAreUnresolved(t *testing.T) {
	for _, line := range []string{
		`KexAlgorithms "a,b"`, `KexAlgorithms 'a'`, `KexAlgorithms a\,b`, `KexAlgorithms ${A}`, `KexAlgorithms $A`,
		`KexAlgorithms %h`, `KexAlgorithms ~a`, "KexAlgorithms a\x01b", "KexAlgorithms a`b`",
	} {
		// The non-plain value is the first one, so it is the effective one.
		cfg, _ := parseText(t, "# c\n"+line+"\nKexAlgorithms first\n", nil)
		if !cfg.KexUnresolved || cfg.KexAlgorithms != nil || len(cfg.Unresolved) != 1 || cfg.Unresolved[0].Problem != ProblemUnresolvedValue || cfg.Unresolved[0].Line != 2 {
			t.Errorf("%q: unresolved=%v %+v", line, cfg.KexUnresolved, cfg.Unresolved)
		}
		if cfg.HostKeyUnresolved || cfg.Incomplete {
			t.Errorf("%q: other dimension or completeness affected", line)
		}
		// A plain first value wins; the later non-plain line changes nothing.
		cfg, _ = parseText(t, "KexAlgorithms first\n"+line+"\n", nil)
		if cfg.KexUnresolved || value(cfg.KexAlgorithms) != "first" || len(cfg.Unresolved) != 0 {
			t.Errorf("%q after a plain value: unresolved=%v kex=%s %+v", line, cfg.KexUnresolved, value(cfg.KexAlgorithms), cfg.Unresolved)
		}
	}
	cfg, _ := parseText(t, "Host h\n KexAlgorithms \"a\"\n", nil)
	if cfg.KexUnresolved {
		t.Error("a non-plain value in a conditional block must not withhold the global grade")
	}
}

func TestNonPlainValuesFollowFirstValuePrecedence(t *testing.T) {
	for _, tc := range []struct {
		name, config string
		kex          string
		unresolved   bool
	}{
		{"plain first, quoted later", "KexAlgorithms a\nKexAlgorithms \"b\"\n", "a", false},
		{"quoted first, plain later", "KexAlgorithms \"b\"\nKexAlgorithms a\n", "<nil>", true},
		{"final: plain first, quoted later", "Match final all\n KexAlgorithms a\n KexAlgorithms \"b\"\n", "a", false},
		{"final: quoted first, plain later", "Match final all\n KexAlgorithms \"b\"\n KexAlgorithms a\n", "<nil>", true},
		{"global plain beats an earlier quoted final value", "Match final all\n KexAlgorithms \"b\"\nMatch all\n KexAlgorithms a\n", "a", false},
		{"quoted global is not rescued by a plain final value", "KexAlgorithms \"b\"\nMatch final all\n KexAlgorithms a\n", "<nil>", true},
		{"quoted final value used when nothing is global", "Match final all\n KexAlgorithms \"b\"\n", "<nil>", true},
		{"quoted global then plain global in a Host * block", "KexAlgorithms \"b\"\nHost *\n KexAlgorithms a\n", "<nil>", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, _ := parseText(t, tc.config, nil)
			if value(cfg.KexAlgorithms) != tc.kex || cfg.KexUnresolved != tc.unresolved || (len(cfg.Unresolved) == 1) != tc.unresolved || cfg.HostKeyUnresolved {
				t.Fatalf("kex %s unresolved %v rows %+v", value(cfg.KexAlgorithms), cfg.KexUnresolved, cfg.Unresolved)
			}
		})
	}
	cfg, _ := parseText(t, "HostKeyAlgorithms c\nHostKeyAlgorithms 'd'\nKexAlgorithms 'e'\nKexAlgorithms f\n", nil)
	if value(cfg.HostKeyAlgorithms) != "c" || cfg.HostKeyUnresolved || !cfg.KexUnresolved {
		t.Fatalf("dimensions mixed: hka %s hkaUnresolved %v kexUnresolved %v", value(cfg.HostKeyAlgorithms), cfg.HostKeyUnresolved, cfg.KexUnresolved)
	}
}

func TestMalformedValuesAreEvidence(t *testing.T) {
	cfg, _ := parseText(t, "KexAlgorithms\nKexAlgorithms a b\nKexAlgorithms a,,b\nKexAlgorithms +\nHostKeyAlgorithms a/b\nKexAlgorithms good\n", nil)
	var got []Problem
	for _, u := range cfg.Unparsed {
		got = append(got, u.Problem)
	}
	want := []Problem{ProblemMissingValue, ProblemExtraArgs, ProblemBadValue, ProblemBadValue, ProblemBadValue}
	if fmt.Sprint(got) != fmt.Sprint(want) || value(cfg.KexAlgorithms) != "good" || cfg.Incomplete {
		t.Fatalf("problems %v kex %s", got, value(cfg.KexAlgorithms))
	}
}

func TestIncludeResolution(t *testing.T) {
	cfg, src := parseText(t, "Include ssh_config.d/*.conf extra.conf\nKexAlgorithms late\n", map[string]string{
		"/etc/ssh/ssh_config.d/20-b.conf": "KexAlgorithms b\n",
		"/etc/ssh/ssh_config.d/10-a.conf": "HostKeyAlgorithms a\n",
		"/etc/ssh/extra.conf":             "KexAlgorithms extra\n",
	})
	if value(cfg.KexAlgorithms) != "b" || value(cfg.HostKeyAlgorithms) != "a" || cfg.Incomplete {
		t.Fatalf("kex %s hka %s", value(cfg.KexAlgorithms), value(cfg.HostKeyAlgorithms))
	}
	if strings.Join(cfg.Files, " ") != "/etc/ssh/ssh_config /etc/ssh/ssh_config.d/10-a.conf /etc/ssh/ssh_config.d/20-b.conf /etc/ssh/extra.conf" || src.reads != 3 {
		t.Fatalf("files %v reads %d", cfg.Files, src.reads)
	}
	cfg, _ = parseText(t, "Include /etc/ssh/absent.conf\nInclude /nowhere/*.conf\nInclude\nKexAlgorithms a\n", nil)
	if cfg.Incomplete || len(cfg.Unparsed) != 1 || cfg.Unparsed[0].Problem != ProblemMissingValue {
		t.Fatalf("missing includes: %+v incomplete %v", cfg.Unparsed, cfg.Incomplete)
	}
}

type failingSource struct{ read, glob error }

func (f failingSource) ReadFile(string, int64) ([]byte, error) { return nil, f.read }
func (f failingSource) Glob(string) ([]string, error)          { return nil, f.glob }

func TestIncludeFailuresAreIncomplete(t *testing.T) {
	for _, tc := range []struct {
		name    string
		src     Source
		line    string
		problem Problem
	}{
		{"unreadable file", failingSource{read: ErrUnreadable}, "Include /etc/ssh/a.conf", ProblemIncludeUnreadable},
		{"unreadable glob", failingSource{glob: ErrUnreadable}, "Include /etc/ssh/*.conf", ProblemIncludeUnreadable},
		{"byte budget", failingSource{read: ErrBudget}, "Include /etc/ssh/a.conf", ProblemWorkBudget},
		{"glob budget", failingSource{glob: ErrBudget}, "Include /etc/ssh/*.conf", ProblemWorkBudget},
		{"home reference", failingSource{}, "Include ~/.ssh/config", ProblemIncludeUnresolved},
		{"brace glob", failingSource{}, "Include /etc/ssh/{a,b}.conf", ProblemIncludeUnresolved},
		{"bracket glob", failingSource{}, "Include /etc/ssh/[ab].conf", ProblemIncludeUnresolved},
		{"escape", failingSource{}, `Include /etc/ssh/a\ b.conf`, ProblemIncludeUnresolved},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Parse(tc.src, MainConfig, []byte(tc.line+"\nKexAlgorithms a\n"))
			if !cfg.Incomplete || len(cfg.Unparsed) == 0 || cfg.Unparsed[0].Problem != tc.problem {
				t.Fatalf("incomplete %v unparsed %+v", cfg.Incomplete, cfg.Unparsed)
			}
		})
	}
}

func chain(n int) map[string]string {
	files := map[string]string{}
	for i := 1; i <= n; i++ {
		files[fmt.Sprintf("/etc/ssh/%d.conf", i)] = fmt.Sprintf("Include %d.conf\n", i+1)
	}
	files[fmt.Sprintf("/etc/ssh/%d.conf", n)] = "KexAlgorithms deep\n"
	return files
}

func TestIncludeDepthCap(t *testing.T) {
	cfg, _ := parseText(t, "Include 1.conf\n", chain(MaxDepth))
	if cfg.Incomplete || value(cfg.KexAlgorithms) != "deep" {
		t.Fatalf("depth %d: incomplete %v kex %s", MaxDepth, cfg.Incomplete, value(cfg.KexAlgorithms))
	}
	cfg, _ = parseText(t, "Include 1.conf\n", chain(MaxDepth+1))
	if !cfg.Incomplete || cfg.Unparsed[0].Problem != ProblemIncludeDepth || cfg.KexAlgorithms != nil {
		t.Fatalf("depth %d: %+v kex %s", MaxDepth+1, cfg.Unparsed, value(cfg.KexAlgorithms))
	}
	cfg, src := parseText(t, "Include /etc/ssh/ssh_config\n", map[string]string{MainConfig: "Include /etc/ssh/ssh_config\n"})
	if !cfg.Incomplete || src.reads > MaxDepth {
		t.Fatalf("self include: incomplete %v reads %d", cfg.Incomplete, src.reads)
	}
}

func TestFileCountCap(t *testing.T) {
	files := map[string]string{}
	for i := 0; i < MaxFiles+10; i++ {
		files[fmt.Sprintf("/etc/ssh/d/%04d.conf", i)] = "# empty\n"
	}
	cfg, _ := parseText(t, "Include d/*.conf\nKexAlgorithms a\n", files)
	if !cfg.Incomplete || cfg.Unparsed[0].Problem != ProblemIncludeLimit || len(cfg.Files) > MaxFiles {
		t.Fatalf("incomplete %v unparsed %+v files %d", cfg.Incomplete, cfg.Unparsed, len(cfg.Files))
	}
}

func TestAggregateByteBudget(t *testing.T) {
	big := "# " + strings.Repeat("x", 300<<10) + "\n"
	files := map[string]string{}
	var main strings.Builder
	for i := 0; i < 5; i++ {
		name := fmt.Sprintf("/etc/ssh/%d.conf", i)
		files[name] = big
		main.WriteString("Include " + name + "\n")
	}
	cfg, src := parseText(t, main.String()+"KexAlgorithms a\n", files)
	if !cfg.Incomplete || cfg.Unparsed[0].Problem != ProblemWorkBudget || src.reads > 4 {
		t.Fatalf("incomplete %v unparsed %+v reads %d", cfg.Incomplete, cfg.Unparsed, src.reads)
	}
	cfg = Parse(&mapSource{}, MainConfig, []byte(strings.Repeat("#", MaxBytes+1)))
	if !cfg.Incomplete || cfg.Unparsed[0].Problem != ProblemWorkBudget {
		t.Fatalf("oversized entry: %+v", cfg.Unparsed)
	}
}

func TestLineAndDirectiveCaps(t *testing.T) {
	for _, tc := range []struct{ name, data string }{
		{"lines", strings.Repeat("#\n", MaxLines+1)},
		{"directive count", strings.Repeat("SendEnv X\n", MaxDirectives+1)},
		{"line length", "SendEnv " + strings.Repeat("x", MaxLineBytes) + "\nKexAlgorithms a\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Parse(&mapSource{}, MainConfig, []byte(tc.data))
			if !cfg.Incomplete || cfg.Unparsed[0].Problem != ProblemWorkBudget || cfg.KexAlgorithms != nil {
				t.Fatalf("incomplete %v unparsed %+v", cfg.Incomplete, cfg.Unparsed)
			}
		})
	}
}

func TestInvalidEncodingIsIncomplete(t *testing.T) {
	for _, data := range []string{"KexAlgorithms a\x00\n", "# \xff\xfe\nKexAlgorithms a\n"} {
		cfg := Parse(&mapSource{}, MainConfig, []byte(data))
		if !cfg.Incomplete || cfg.Unparsed[0].Problem != ProblemInvalidEncoding || cfg.Unparsed[0].Directive != DirectiveConfiguration {
			t.Errorf("%q: %+v", data, cfg.Unparsed)
		}
	}
	// Valid UTF-8 outside ASCII in a comment is fine.
	cfg := Parse(&mapSource{}, MainConfig, []byte("# configurazione di prova: perché\nKexAlgorithms a\n"))
	if cfg.Incomplete || value(cfg.KexAlgorithms) != "a" {
		t.Fatalf("%+v", cfg)
	}
}

func TestUnparsedListIsCapped(t *testing.T) {
	cfg, _ := parseText(t, strings.Repeat("KexAlgorithms\n", maxUnparsed+5), nil)
	if len(cfg.Unparsed) != maxUnparsed || cfg.UnparsedOmitted != 5 {
		t.Fatalf("unparsed %d omitted %d", len(cfg.Unparsed), cfg.UnparsedOmitted)
	}
}

func TestEnumsParse(t *testing.T) {
	if d, err := ParseDirective("KexAlgorithms"); err != nil || d != DirectiveKexAlgorithms {
		t.Fatalf("%v %v", d, err)
	}
	if _, err := ParseDirective("Ciphers"); !errors.Is(err, ErrUninterpreted) {
		t.Fatalf("%v", err)
	}
	if _, err := ParseDirective(string(DirectiveConfiguration)); err == nil {
		t.Fatal("pseudo directive parsed as a keyword")
	}
	for _, p := range problems {
		var got Problem
		if err := got.UnmarshalText([]byte(p)); err != nil || got != p {
			t.Fatalf("problem %s: %v", p, err)
		}
	}
	for _, s := range scopes {
		var got Scope
		if err := got.UnmarshalText([]byte(s)); err != nil || got != s {
			t.Fatalf("scope %s: %v", s, err)
		}
	}
	var bad Problem
	if bad.UnmarshalText([]byte("nope")) == nil {
		t.Fatal("unknown problem accepted")
	}
	for _, d := range directives {
		if d.Name() == "" {
			t.Fatalf("directive %s has no name", d)
		}
	}
}

func TestClientDefaultsFollowMyproposal(t *testing.T) {
	join := func(l []string) string { return strings.Join(l, ",") }
	const dh = "diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group14-sha256"
	for _, tc := range []struct {
		release sshdconfig.Version
		kex     string
	}{
		{sshdconfig.Version{Major: 9, Minor: 2}, "sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521," + dh},
		{sshdconfig.Version{Major: 9, Minor: 9}, "sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,mlkem768x25519-sha256,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521," + dh},
		{sshdconfig.Version{Major: 10, Minor: 0}, "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521," + dh},
		{sshdconfig.Version{Major: 10, Minor: 6}, "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521," + dh},
	} {
		server, _, _ := sshdconfig.DefaultsFor(tc.release, true)
		client := ClientDefaults(server)
		if join(client.KEX) != tc.kex {
			t.Errorf("%s client kex\n got %s\nwant %s", tc.release, join(client.KEX), tc.kex)
		}
		if join(client.HostKeyAlgorithms) != join(server.HostKeyAlgorithms) {
			t.Errorf("%s client host key defaults differ from the shared KEX_DEFAULT_PK_ALG", tc.release)
		}
	}
	// The server table must stay untouched.
	server, _, _ := sshdconfig.DefaultsFor(sshdconfig.Version{Major: 10, Minor: 0}, true)
	before := join(server.KEX)
	ClientDefaults(server)
	if join(server.KEX) != before || strings.Contains(before, "diffie-hellman") {
		t.Fatalf("server defaults modified: %s", before)
	}
}
