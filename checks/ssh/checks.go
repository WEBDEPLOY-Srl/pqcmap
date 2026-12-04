// SPDX-License-Identifier: Apache-2.0
package ssh

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/WEBDEPLOY-Srl/pqgrade/catalog"
	"github.com/WEBDEPLOY-Srl/pqgrade/probe/sshprobe"
)

func f(check, reason string, observed map[string]any) catalog.Finding {
	return catalog.Finding{Check: catalog.CheckID(check), Reason: catalog.Reason(reason), Observed: observed}
}
func has(xs []string, w string) bool {
	for _, s := range xs {
		if s == w {
			return true
		}
	}
	return false
}
func anyMatch(xs []string, match func(string) bool) bool {
	for _, s := range xs {
		if match(s) {
			return true
		}
	}
	return false
}

var mlkem = map[string]bool{"mlkem768x25519-sha256": true, "mlkem768nistp256-sha256": true}
var sntrup = map[string]bool{"sntrup761x25519-sha512": true, "sntrup761x25519-sha512@openssh.com": true}

const mlkem1024P384 = "mlkem1024nistp384-sha384"

func KEX(o sshprobe.Observation) []catalog.Finding {
	if o.ErrorCode != "" {
		return nil
	}
	xs := o.KEXOffered
	var out []catalog.Finding
	if anyMatch(xs, func(s string) bool { return mlkem[s] }) {
		out = append(out, f("ssh.kex", "ssh.kex.mlkem_hybrid_offered", map[string]any{"kexOffered": xs, "serverOrder": xs, "selectionNote": "server order; selection follows the client's list (RFC 4253 section 7.1)"}))
	}
	if has(xs, mlkem1024P384) {
		out = append(out, f("ssh.kex", "ssh.kex.mlkem1024_p384_offered", map[string]any{"kexOffered": xs, "serverOrder": xs, "selectionNote": "server order; selection follows the client's list (RFC 4253 section 7.1)"}))
	}
	pq := anyMatch(xs, func(s string) bool { return mlkem[s] || sntrup[s] || s == mlkem1024P384 })
	if !pq {
		out = append(out, f("ssh.kex", "ssh.kex.no_pq_kex_offered", map[string]any{"kexOffered": xs}))
	} else if !anyMatch(xs, func(s string) bool { return mlkem[s] || s == mlkem1024P384 }) {
		out = append(out, f("ssh.kex", "ssh.kex.sntrup_only_pq_offered", map[string]any{"kexOffered": xs}))
	}
	weakCurve := anyMatch(xs, func(s string) bool {
		return s == "curve25519-sha256" || s == "curve25519-sha256@libssh.org" || s == "ecdh-sha2-nistp256"
	})
	if weakCurve {
		out = append(out, f("ssh.kex", "ssh.kex.weak_curve_kex_offered", map[string]any{"kexOffered": xs}))
	}
	if has(xs, "ecdh-sha2-nistp384") {
		out = append(out, f("ssh.kex", "ssh.kex.ecdh_p384_offered", map[string]any{"kexOffered": xs}))
	}
	if has(xs, "ecdh-sha2-nistp521") {
		out = append(out, f("ssh.kex", "ssh.kex.ecdh_p521_offered", map[string]any{"kexOffered": xs}))
	}
	if anyMatch(xs, func(s string) bool {
		return s == "diffie-hellman-group15-sha512" || s == "diffie-hellman-group16-sha512" || s == "diffie-hellman-group17-sha512" || s == "diffie-hellman-group18-sha512"
	}) {
		out = append(out, f("ssh.kex", "ssh.kex.ffdh_3072_or_more_offered", map[string]any{"kexOffered": xs, "modulusObserved": false}))
	}
	if has(xs, "diffie-hellman-group-exchange-sha256") {
		out = append(out, f("ssh.kex", "ssh.kex.dh_gex_offered", map[string]any{"kexOffered": xs, "modulusObserved": false}))
	}
	if anyMatch(xs, func(s string) bool { return strings.Contains(s, "-sha1") || s == "diffie-hellman-group14-sha256" }) {
		out = append(out, f("ssh.kex", "ssh.kex.weak_kex_offered", map[string]any{"kexOffered": xs}))
	}
	return out
}
func HostKeys(o sshprobe.Observation) []catalog.Finding {
	if o.ErrorCode != "" {
		return nil
	}
	xs := make([]string, len(o.HostKeysOffered))
	for i, name := range o.HostKeysOffered {
		xs[i] = hostKeyBase(name)
	}
	var out []catalog.Finding
	if has(xs, "ssh-mldsa44-ed25519") {
		out = append(out, f("ssh.hostkeys", "ssh.hostkeys.mldsa_hybrid_offered", map[string]any{"hostKeysOffered": o.HostKeysOffered}))
	} else {
		out = append(out, f("ssh.hostkeys", "ssh.hostkeys.no_pq_hostkey_offered", map[string]any{"hostKeysOffered": o.HostKeysOffered}))
	}
	for _, row := range []struct{ name, code string }{
		{"ecdsa-sha2-nistp256", "ssh.hostkeys.ecdsa_p256_offered"},
		{"ecdsa-sha2-nistp384", "ssh.hostkeys.ecdsa_p384_offered"},
		{"ecdsa-sha2-nistp521", "ssh.hostkeys.ecdsa_p521_offered"},
		{"ssh-ed25519", "ssh.hostkeys.ed25519_offered"},
		{"ssh-dss", "ssh.hostkeys.dsa_offered"},
	} {
		if has(xs, row.name) {
			out = append(out, f("ssh.hostkeys", row.code, map[string]any{"hostKeysOffered": o.HostKeysOffered}))
		}
	}
	if has(xs, "ssh-rsa") || has(xs, "rsa-sha2-256") || has(xs, "rsa-sha2-512") {
		out = append(out, f("ssh.hostkeys", "ssh.hostkeys.rsa_offered", map[string]any{"hostKeysOffered": o.HostKeysOffered, "rsaSizeObserved": false}))
	}
	return out
}
func hostKeyBase(name string) string {
	base := strings.TrimSuffix(name, "-cert-v01@openssh.com")
	switch base {
	case "sk-ecdsa-sha2-nistp256", "sk-ecdsa-sha2-nistp256@openssh.com":
		return "ecdsa-sha2-nistp256"
	case "sk-ssh-ed25519", "sk-ssh-ed25519@openssh.com":
		return "ssh-ed25519"
	default:
		return base
	}
}

var versionRE = regexp.MustCompile(`OpenSSH_([0-9]+)\.([0-9]+)`)

func Version(o sshprobe.Observation) []catalog.Finding {
	if o.ErrorCode != "" {
		return nil
	}
	m := versionRE.FindStringSubmatch(o.Banner)
	code := "ssh.version.not_openssh_or_hidden"
	if len(m) == 3 {
		major, _ := strconv.Atoi(m[1])
		minor, _ := strconv.Atoi(m[2])
		if major > 10 || (major == 10 && minor >= 6) {
			code = "ssh.version.openssh_10_6_or_later"
		} else if major > 9 || (major == 9 && minor >= 9) {
			code = "ssh.version.openssh_9_9_to_10_5"
		} else {
			code = "ssh.version.openssh_below_9_9"
		}
	}
	return []catalog.Finding{f("ssh.version", code, map[string]any{"banner": o.Banner, "informational": true})}
}
