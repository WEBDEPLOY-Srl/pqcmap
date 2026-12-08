// SPDX-License-Identifier: Apache-2.0

package catalog

import "strings"

type Group string
type TLSVersion string
type TLSServiceTunnel string

const (
	GroupX25519MLKEM768     Group            = "X25519MLKEM768"
	GroupSecP256r1MLKEM768  Group            = "SecP256r1MLKEM768"
	GroupSecP384r1MLKEM1024 Group            = "SecP384r1MLKEM1024"
	GroupMLKEM1024          Group            = "MLKEM1024"
	GroupMLKEM512           Group            = "MLKEM512"
	GroupMLKEM768           Group            = "MLKEM768"
	GroupSecP256r1MLKEM512  Group            = "SecP256r1MLKEM512"
	GroupX448MLKEM1024      Group            = "X448MLKEM1024"
	GroupMLKEM512X25519     Group            = "MLKEM512X25519"
	GroupCurveSM2           Group            = "curveSM2"
	GroupCurveSM2MLKEM768   Group            = "curveSM2MLKEM768"
	GroupX25519             Group            = "X25519"
	GroupX448               Group            = "X448"
	GroupFFDHE2048          Group            = "ffdhe2048"
	GroupFFDHE3072          Group            = "ffdhe3072"
	GroupFFDHE4096          Group            = "ffdhe4096"
	GroupFFDHE6144          Group            = "ffdhe6144"
	GroupFFDHE8192          Group            = "ffdhe8192"
	GroupP256               Group            = "P-256"
	GroupP384               Group            = "P-384"
	GroupP521               Group            = "P-521"
	GroupBrainpoolP256TLS13 Group            = "brainpoolP256r1tls13"
	GroupBrainpoolP384TLS13 Group            = "brainpoolP384r1tls13"
	GroupBrainpoolP512TLS13 Group            = "brainpoolP512r1tls13"
	VersionTLS10            TLSVersion       = "TLSv1.0"
	VersionTLS11            TLSVersion       = "TLSv1.1"
	VersionTLS12            TLSVersion       = "TLSv1.2"
	VersionTLS13            TLSVersion       = "TLSv1.3"
	TLSServiceTunnelSSL     TLSServiceTunnel = "ssl"
	TLSServiceTunnelQUIC    TLSServiceTunnel = "quic"
)

func ConfigRootApacheDebian() string   { return "/etc/apache2" }
func ConfigRootApacheRHEL() string     { return "/etc/httpd" }
func ConfigRootDovecot() string        { return "/etc/dovecot" }
func ConfigRootDovecotShare() string   { return "/usr/share/dovecot" }
func ConfigRootOpenSSLBackend() string { return "/etc/crypto-policies/back-ends/opensslcnf.config" }
func CertificateExtCRT() string        { return ".crt" }
func CertificateExtPEM() string        { return ".pem" }
func CertificateExtCER() string        { return ".cer" }
func CertificateExtDER() string        { return ".der" }

var groupAliases = map[string]Group{
	"x25519mlkem768": GroupX25519MLKEM768, "x25519_mlkem768": GroupX25519MLKEM768,
	"secp256r1mlkem768": GroupSecP256r1MLKEM768, "secp256r1_mlkem768": GroupSecP256r1MLKEM768,
	"secp384r1mlkem1024": GroupSecP384r1MLKEM1024, "secp384r1_mlkem1024": GroupSecP384r1MLKEM1024,
	"mlkem512": GroupMLKEM512, "mlkem768": GroupMLKEM768, "mlkem1024": GroupMLKEM1024,
	"x25519": GroupX25519, "x448": GroupX448,
	"ffdhe2048": GroupFFDHE2048, "ffdhe-2048": GroupFFDHE2048, "ffdhe3072": GroupFFDHE3072, "ffdhe-3072": GroupFFDHE3072, "ffdhe4096": GroupFFDHE4096, "ffdhe-4096": GroupFFDHE4096,
	"ffdhe6144": GroupFFDHE6144, "ffdhe-6144": GroupFFDHE6144, "ffdhe8192": GroupFFDHE8192, "ffdhe-8192": GroupFFDHE8192,
	"prime256v1": GroupP256, "secp256r1": GroupP256, "p-256": GroupP256,
	"secp384r1": GroupP384, "p-384": GroupP384,
	"secp521r1": GroupP521, "p-521": GroupP521,
	"brainpoolp256r1tls13": GroupBrainpoolP256TLS13,
	"brainpoolp384r1tls13": GroupBrainpoolP384TLS13,
	"brainpoolp512r1tls13": GroupBrainpoolP512TLS13,
	"secp256r1mlkem512":    GroupSecP256r1MLKEM512,
	"p256-mlkem768":        GroupSecP256r1MLKEM768, "p384-mlkem1024": GroupSecP384r1MLKEM1024,
	"mlkem768-x25519": GroupX25519MLKEM768, "mlkem1024-x448": GroupX448MLKEM1024, "x448mlkem1024": GroupX448MLKEM1024,
	"mlkem512x25519": GroupMLKEM512X25519,
	"curvesm2":       GroupCurveSM2, "curvesm2mlkem768": GroupCurveSM2MLKEM768,
}

func ParseGroup(raw string) (Group, error) {
	if value, ok := groupAliases[strings.ToLower(raw)]; ok {
		return value, nil
	}
	return "", ErrUnknownCatalogValue
}

func ParseTLSVersion(raw string) (TLSVersion, error) {
	switch strings.ToLower(raw) {
	case "tlsv1", "tlsv1.0", "tls1", "tls1.0":
		return VersionTLS10, nil
	case "tlsv1.1", "tls1.1":
		return VersionTLS11, nil
	case "tlsv1.2", "tls1.2":
		return VersionTLS12, nil
	case "tlsv1.3", "tls1.3":
		return VersionTLS13, nil
	default:
		return "", ErrUnknownCatalogValue
	}
}

type catalogValueError string

const ErrUnknownCatalogValue catalogValueError = "unknown catalog value"

func (e catalogValueError) Error() string { return string(e) }

func (v *Group) UnmarshalText(data []byte) error {
	parsed, err := ParseGroup(string(data))
	if err == nil {
		*v = parsed
	}
	return err
}
func (v *TLSVersion) UnmarshalText(data []byte) error {
	parsed, err := ParseTLSVersion(string(data))
	if err == nil {
		*v = parsed
	}
	return err
}
