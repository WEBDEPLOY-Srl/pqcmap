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

func isPQKEX(name string) bool { return mlkem[name] || sntrup[name] || name == mlkem1024P384 }

func KEXMatches(reason catalog.Reason, name string) bool {
	switch reason {
	case "ssh.kex.mlkem_hybrid_offered":
		return mlkem[name]
	case "ssh.kex.mlkem1024_p384_offered":
		return name == mlkem1024P384
	case "ssh.kex.sntrup_only_pq_offered":
		return sntrup[name]
	case "ssh.kex.no_pq_kex_offered":
		return !isPQKEX(name)
	case "ssh.kex.weak_curve_kex_offered":
		return name == "curve25519-sha256" || name == "curve25519-sha256@libssh.org" || name == "ecdh-sha2-nistp256"
	case "ssh.kex.ecdh_p384_offered":
		return name == "ecdh-sha2-nistp384"
	case "ssh.kex.ecdh_p521_offered":
		return name == "ecdh-sha2-nistp521"
	case "ssh.kex.ffdh_3072_or_more_offered":
		return name == "diffie-hellman-group15-sha512" || name == "diffie-hellman-group16-sha512" || name == "diffie-hellman-group17-sha512" || name == "diffie-hellman-group18-sha512"
	case "ssh.kex.dh_gex_offered":
		return name == "diffie-hellman-group-exchange-sha256"
	case "ssh.kex.weak_kex_offered":
		return strings.Contains(name, "-sha1") || name == "diffie-hellman-group14-sha256"
	default:
		return false
	}
}

func HostKeyMatches(reason catalog.Reason, name string) bool {
	base := HostKeyBase(name)
	switch reason {
	case "ssh.hostkeys.mldsa_hybrid_offered":
		return base == "ssh-mldsa44-ed25519"
	case "ssh.hostkeys.no_pq_hostkey_offered":
		return true
	case "ssh.hostkeys.ecdsa_p256_offered":
		return base == "ecdsa-sha2-nistp256"
	case "ssh.hostkeys.ecdsa_p384_offered":
		return base == "ecdsa-sha2-nistp384"
	case "ssh.hostkeys.ecdsa_p521_offered":
		return base == "ecdsa-sha2-nistp521"
	case "ssh.hostkeys.ed25519_offered":
		return base == "ssh-ed25519"
	case "ssh.hostkeys.rsa_offered":
		return base == "ssh-rsa" || base == "rsa-sha2-256" || base == "rsa-sha2-512"
	case "ssh.hostkeys.dsa_offered":
		return base == "ssh-dss"
	default:
		return false
	}
}

func KEX(o sshprobe.Observation) []catalog.Finding {
	if o.ErrorCode != "" {
		return nil
	}
	xs := o.KEXOffered
	var out []catalog.Finding
	if anyMatch(xs, func(s string) bool { return KEXMatches("ssh.kex.mlkem_hybrid_offered", s) }) {
		out = append(out, f("ssh.kex", "ssh.kex.mlkem_hybrid_offered", map[string]any{"kexOffered": xs, "serverOrder": xs, "selectionNote": "server order; selection follows the client's list (RFC 4253 section 7.1)"}))
	}
	if anyMatch(xs, func(s string) bool { return KEXMatches("ssh.kex.mlkem1024_p384_offered", s) }) {
		out = append(out, f("ssh.kex", "ssh.kex.mlkem1024_p384_offered", map[string]any{"kexOffered": xs, "serverOrder": xs, "selectionNote": "server order; selection follows the client's list (RFC 4253 section 7.1)"}))
	}
	pq := anyMatch(xs, isPQKEX)
	if !pq {
		out = append(out, f("ssh.kex", "ssh.kex.no_pq_kex_offered", map[string]any{"kexOffered": xs}))
	} else if !anyMatch(xs, func(s string) bool {
		return KEXMatches("ssh.kex.mlkem_hybrid_offered", s) || KEXMatches("ssh.kex.mlkem1024_p384_offered", s)
	}) {
		out = append(out, f("ssh.kex", "ssh.kex.sntrup_only_pq_offered", map[string]any{"kexOffered": xs}))
	}
	if anyMatch(xs, func(s string) bool { return KEXMatches("ssh.kex.weak_curve_kex_offered", s) }) {
		out = append(out, f("ssh.kex", "ssh.kex.weak_curve_kex_offered", map[string]any{"kexOffered": xs}))
	}
	if anyMatch(xs, func(s string) bool { return KEXMatches("ssh.kex.ecdh_p384_offered", s) }) {
		out = append(out, f("ssh.kex", "ssh.kex.ecdh_p384_offered", map[string]any{"kexOffered": xs}))
	}
	if anyMatch(xs, func(s string) bool { return KEXMatches("ssh.kex.ecdh_p521_offered", s) }) {
		out = append(out, f("ssh.kex", "ssh.kex.ecdh_p521_offered", map[string]any{"kexOffered": xs}))
	}
	if anyMatch(xs, func(s string) bool { return KEXMatches("ssh.kex.ffdh_3072_or_more_offered", s) }) {
		out = append(out, f("ssh.kex", "ssh.kex.ffdh_3072_or_more_offered", map[string]any{"kexOffered": xs, "modulusObserved": false}))
	}
	if anyMatch(xs, func(s string) bool { return KEXMatches("ssh.kex.dh_gex_offered", s) }) {
		out = append(out, f("ssh.kex", "ssh.kex.dh_gex_offered", map[string]any{"kexOffered": xs, "modulusObserved": false}))
	}
	if anyMatch(xs, func(s string) bool { return KEXMatches("ssh.kex.weak_kex_offered", s) }) {
		out = append(out, f("ssh.kex", "ssh.kex.weak_kex_offered", map[string]any{"kexOffered": xs}))
	}
	return out
}
func HostKeys(o sshprobe.Observation) []catalog.Finding {
	if o.ErrorCode != "" {
		return nil
	}
	var out []catalog.Finding
	if anyMatch(o.HostKeysOffered, func(s string) bool { return HostKeyMatches("ssh.hostkeys.mldsa_hybrid_offered", s) }) {
		out = append(out, f("ssh.hostkeys", "ssh.hostkeys.mldsa_hybrid_offered", map[string]any{"hostKeysOffered": o.HostKeysOffered}))
	} else {
		out = append(out, f("ssh.hostkeys", "ssh.hostkeys.no_pq_hostkey_offered", map[string]any{"hostKeysOffered": o.HostKeysOffered}))
	}
	for _, reason := range []catalog.Reason{
		"ssh.hostkeys.ecdsa_p256_offered", "ssh.hostkeys.ecdsa_p384_offered",
		"ssh.hostkeys.ecdsa_p521_offered", "ssh.hostkeys.ed25519_offered", "ssh.hostkeys.dsa_offered",
	} {
		if anyMatch(o.HostKeysOffered, func(s string) bool { return HostKeyMatches(reason, s) }) {
			out = append(out, f("ssh.hostkeys", string(reason), map[string]any{"hostKeysOffered": o.HostKeysOffered}))
		}
	}
	if anyMatch(o.HostKeysOffered, func(s string) bool { return HostKeyMatches("ssh.hostkeys.rsa_offered", s) }) {
		out = append(out, f("ssh.hostkeys", "ssh.hostkeys.rsa_offered", map[string]any{"hostKeysOffered": o.HostKeysOffered, "rsaSizeObserved": false}))
	}
	return out
}
func HostKeyBase(name string) string {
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
