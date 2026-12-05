// SPDX-License-Identifier: Apache-2.0
package ssh

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/WEBDEPLOY-Srl/pqgrade/catalog"
	"github.com/WEBDEPLOY-Srl/pqgrade/internal/codes"
	"github.com/WEBDEPLOY-Srl/pqgrade/probe/sshprobe"
)

func f(check catalog.CheckID, reason catalog.Reason, observed map[string]any) catalog.Finding {
	return catalog.Finding{Check: check, Reason: reason, Observed: observed}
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
	case catalog.ReasonSSHKEXMlkemHybridOffered:
		return mlkem[name]
	case catalog.ReasonSSHKEXMlkem1024P384Offered:
		return name == mlkem1024P384
	case catalog.ReasonSSHKEXSntrupOnlyPQOffered:
		return sntrup[name]
	case catalog.ReasonSSHKEXNoPQKEXOffered:
		return !isPQKEX(name)
	case catalog.ReasonSSHKEXWeakCurveKEXOffered:
		return name == "curve25519-sha256" || name == "curve25519-sha256@libssh.org" || name == "ecdh-sha2-nistp256"
	case catalog.ReasonSSHKEXECDHP384Offered:
		return name == "ecdh-sha2-nistp384"
	case catalog.ReasonSSHKEXECDHP521Offered:
		return name == "ecdh-sha2-nistp521"
	case catalog.ReasonSSHKEXFFDH3072OrMoreOffered:
		return name == "diffie-hellman-group15-sha512" || name == "diffie-hellman-group16-sha512" || name == "diffie-hellman-group17-sha512" || name == "diffie-hellman-group18-sha512"
	case catalog.ReasonSSHKEXDHGexOffered:
		return name == "diffie-hellman-group-exchange-sha256"
	case catalog.ReasonSSHKEXWeakKEXOffered:
		return strings.Contains(name, "-sha1") || name == "diffie-hellman-group14-sha256"
	default:
		return false
	}
}

func HostKeyMatches(reason catalog.Reason, name string) bool {
	base := HostKeyBase(name)
	switch reason {
	case catalog.ReasonSSHHostkeysMLDSAHybridOffered:
		return base == "ssh-mldsa44-ed25519"
	case catalog.ReasonSSHHostkeysNoPQHostkeyOffered:
		return true
	case catalog.ReasonSSHHostkeysEcdsaP256Offered:
		return base == "ecdsa-sha2-nistp256"
	case catalog.ReasonSSHHostkeysEcdsaP384Offered:
		return base == "ecdsa-sha2-nistp384"
	case catalog.ReasonSSHHostkeysEcdsaP521Offered:
		return base == "ecdsa-sha2-nistp521"
	case catalog.ReasonSSHHostkeysEd25519Offered:
		return base == "ssh-ed25519"
	case catalog.ReasonSSHHostkeysRSAOffered:
		return base == "ssh-rsa" || base == "rsa-sha2-256" || base == "rsa-sha2-512"
	case catalog.ReasonSSHHostkeysDsaOffered:
		return base == "ssh-dss"
	default:
		return false
	}
}

func KEX(o sshprobe.Observation) []catalog.Finding {
	if o.ErrorCode != codes.CodeUnset {
		return nil
	}
	xs := o.KEXOffered
	var out []catalog.Finding
	if anyMatch(xs, func(s string) bool { return KEXMatches(catalog.ReasonSSHKEXMlkemHybridOffered, s) }) {
		out = append(out, f(catalog.CheckSSHKEX, catalog.ReasonSSHKEXMlkemHybridOffered, map[string]any{string(catalog.EvidenceKEXOffered): xs, string(catalog.EvidenceServerOrder): xs, string(catalog.EvidenceSelectionNote): "server order; selection follows the client's list (RFC 4253 section 7.1)"}))
	}
	if anyMatch(xs, func(s string) bool { return KEXMatches(catalog.ReasonSSHKEXMlkem1024P384Offered, s) }) {
		out = append(out, f(catalog.CheckSSHKEX, catalog.ReasonSSHKEXMlkem1024P384Offered, map[string]any{string(catalog.EvidenceKEXOffered): xs, string(catalog.EvidenceServerOrder): xs, string(catalog.EvidenceSelectionNote): "server order; selection follows the client's list (RFC 4253 section 7.1)"}))
	}
	pq := anyMatch(xs, isPQKEX)
	if !pq {
		out = append(out, f(catalog.CheckSSHKEX, catalog.ReasonSSHKEXNoPQKEXOffered, map[string]any{string(catalog.EvidenceKEXOffered): xs}))
	} else if !anyMatch(xs, func(s string) bool {
		return KEXMatches(catalog.ReasonSSHKEXMlkemHybridOffered, s) || KEXMatches(catalog.ReasonSSHKEXMlkem1024P384Offered, s)
	}) {
		out = append(out, f(catalog.CheckSSHKEX, catalog.ReasonSSHKEXSntrupOnlyPQOffered, map[string]any{string(catalog.EvidenceKEXOffered): xs}))
	}
	if anyMatch(xs, func(s string) bool { return KEXMatches(catalog.ReasonSSHKEXWeakCurveKEXOffered, s) }) {
		out = append(out, f(catalog.CheckSSHKEX, catalog.ReasonSSHKEXWeakCurveKEXOffered, map[string]any{string(catalog.EvidenceKEXOffered): xs}))
	}
	if anyMatch(xs, func(s string) bool { return KEXMatches(catalog.ReasonSSHKEXECDHP384Offered, s) }) {
		out = append(out, f(catalog.CheckSSHKEX, catalog.ReasonSSHKEXECDHP384Offered, map[string]any{string(catalog.EvidenceKEXOffered): xs}))
	}
	if anyMatch(xs, func(s string) bool { return KEXMatches(catalog.ReasonSSHKEXECDHP521Offered, s) }) {
		out = append(out, f(catalog.CheckSSHKEX, catalog.ReasonSSHKEXECDHP521Offered, map[string]any{string(catalog.EvidenceKEXOffered): xs}))
	}
	if anyMatch(xs, func(s string) bool { return KEXMatches(catalog.ReasonSSHKEXFFDH3072OrMoreOffered, s) }) {
		out = append(out, f(catalog.CheckSSHKEX, catalog.ReasonSSHKEXFFDH3072OrMoreOffered, map[string]any{string(catalog.EvidenceKEXOffered): xs, string(catalog.EvidenceModulusObserved): false}))
	}
	if anyMatch(xs, func(s string) bool { return KEXMatches(catalog.ReasonSSHKEXDHGexOffered, s) }) {
		out = append(out, f(catalog.CheckSSHKEX, catalog.ReasonSSHKEXDHGexOffered, map[string]any{string(catalog.EvidenceKEXOffered): xs, string(catalog.EvidenceModulusObserved): false}))
	}
	if anyMatch(xs, func(s string) bool { return KEXMatches(catalog.ReasonSSHKEXWeakKEXOffered, s) }) {
		out = append(out, f(catalog.CheckSSHKEX, catalog.ReasonSSHKEXWeakKEXOffered, map[string]any{string(catalog.EvidenceKEXOffered): xs}))
	}
	return out
}
func HostKeys(o sshprobe.Observation) []catalog.Finding {
	if o.ErrorCode != codes.CodeUnset {
		return nil
	}
	var out []catalog.Finding
	if anyMatch(o.HostKeysOffered, func(s string) bool { return HostKeyMatches(catalog.ReasonSSHHostkeysMLDSAHybridOffered, s) }) {
		out = append(out, f(catalog.CheckSSHHostkeys, catalog.ReasonSSHHostkeysMLDSAHybridOffered, map[string]any{string(catalog.EvidenceHostKeysOffered): o.HostKeysOffered}))
	} else {
		out = append(out, f(catalog.CheckSSHHostkeys, catalog.ReasonSSHHostkeysNoPQHostkeyOffered, map[string]any{string(catalog.EvidenceHostKeysOffered): o.HostKeysOffered}))
	}
	for _, reason := range []catalog.Reason{
		catalog.ReasonSSHHostkeysEcdsaP256Offered, catalog.ReasonSSHHostkeysEcdsaP384Offered,
		catalog.ReasonSSHHostkeysEcdsaP521Offered, catalog.ReasonSSHHostkeysEd25519Offered, catalog.ReasonSSHHostkeysDsaOffered,
	} {
		if anyMatch(o.HostKeysOffered, func(s string) bool { return HostKeyMatches(reason, s) }) {
			out = append(out, f(catalog.CheckSSHHostkeys, reason, map[string]any{string(catalog.EvidenceHostKeysOffered): o.HostKeysOffered}))
		}
	}
	if anyMatch(o.HostKeysOffered, func(s string) bool { return HostKeyMatches(catalog.ReasonSSHHostkeysRSAOffered, s) }) {
		out = append(out, f(catalog.CheckSSHHostkeys, catalog.ReasonSSHHostkeysRSAOffered, map[string]any{string(catalog.EvidenceHostKeysOffered): o.HostKeysOffered, string(catalog.EvidenceRSASizeObserved): false}))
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
	if o.ErrorCode != codes.CodeUnset {
		return nil
	}
	m := versionRE.FindStringSubmatch(o.Banner)
	code := catalog.ReasonSSHVersionNotOpenSSHOrHidden
	if len(m) == 3 {
		major, _ := strconv.Atoi(m[1])
		minor, _ := strconv.Atoi(m[2])
		if major > 10 || (major == 10 && minor >= 6) {
			code = catalog.ReasonSSHVersionOpenSSH106OrLater
		} else if major > 9 || (major == 9 && minor >= 9) {
			code = catalog.ReasonSSHVersionOpenSSH99To105
		} else {
			code = catalog.ReasonSSHVersionOpenSSHBelow99
		}
	}
	return []catalog.Finding{f(catalog.CheckSSHVersion, code, map[string]any{string(catalog.EvidenceBanner): o.Banner, string(catalog.EvidenceInformational): true})}
}
