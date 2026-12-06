// SPDX-License-Identifier: Apache-2.0

// Package wireguard reads a WireGuard configuration (wg(8) and wg-quick(8)
// format) and records, per peer, only whether a well-formed PresharedKey is
// configured. Key values are never stored: the PresharedKey and PrivateKey
// lines are recognised by their key name, their values are inspected in place
// for shape and then dropped, and nothing about them is compared, hashed,
// logged or returned.
package wireguard

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
)

// Section is the closed set of configuration sections.
type Section string

const (
	SectionInterface Section = "interface"
	SectionPeer      Section = "peer"
)

// Key is the closed set of configuration keys the parser recognises.
type Key string

const (
	KeyPrivateKey          Key = "privatekey"
	KeyListenPort          Key = "listenport"
	KeyFwMark              Key = "fwmark"
	KeyAddress             Key = "address"
	KeyDNS                 Key = "dns"
	KeyMTU                 Key = "mtu"
	KeyTable               Key = "table"
	KeyPreUp               Key = "preup"
	KeyPostUp              Key = "postup"
	KeyPreDown             Key = "predown"
	KeyPostDown            Key = "postdown"
	KeySaveConfig          Key = "saveconfig"
	KeyPublicKey           Key = "publickey"
	KeyPresharedKey        Key = "presharedkey"
	KeyAllowedIPs          Key = "allowedips"
	KeyEndpoint            Key = "endpoint"
	KeyPersistentKeepalive Key = "persistentkeepalive"
)

var keys = []Key{
	KeyPrivateKey, KeyListenPort, KeyFwMark, KeyAddress, KeyDNS, KeyMTU, KeyTable, KeyPreUp, KeyPostUp, KeyPreDown,
	KeyPostDown, KeySaveConfig, KeyPublicKey, KeyPresharedKey, KeyAllowedIPs, KeyEndpoint, KeyPersistentKeepalive,
}

var errUnknown = errors.New("unknown name")

// ParseSection maps a "[Name]" header body, in any case, to a Section.
func ParseSection(raw string) (Section, error) {
	switch Section(strings.ToLower(strings.TrimSpace(raw))) {
	case SectionInterface:
		return SectionInterface, nil
	case SectionPeer:
		return SectionPeer, nil
	}
	return "", errUnknown
}

// ParseKey maps a key name, in any case, to a Key.
func ParseKey(raw string) (Key, error) {
	lower := Key(strings.ToLower(strings.TrimSpace(raw)))
	for _, k := range keys {
		if lower == k {
			return k, nil
		}
	}
	return "", errUnknown
}

// ProblemKind says why a line could not be parsed.
type ProblemKind string

const (
	ProblemNoSection       ProblemKind = "key_outside_section"
	ProblemNotKeyValue     ProblemKind = "not_key_value"
	ProblemMalformedHeader ProblemKind = "malformed_section_header"
	ProblemMalformedPSK    ProblemKind = "malformed_preshared_key"
	ProblemDuplicatePSK    ProblemKind = "duplicate_preshared_key"
	ProblemTooManyPeers    ProblemKind = "too_many_peers"
)

// Problem locates a parse failure by line number only; the line itself is
// never kept.
type Problem struct {
	Line int
	Kind ProblemKind
}

func (p Problem) Error() string { return fmt.Sprintf("line %d: %s", p.Line, p.Kind) }

// Peer is one [Peer] section, identified by its index.
type Peer struct {
	Index int
	// PSK is true only for exactly one well-formed PresharedKey line. A
	// malformed or repeated assignment marks the peer Invalid, which counts
	// as no preshared key.
	PSK     bool
	Invalid bool
}

// Config is the parse result.
type Config struct {
	Interfaces int
	Peers      []Peer
	// PeersOmitted counts [Peer] sections past the cap; the peer list is
	// then incomplete.
	PeersOmitted int
	Problems     []Problem
}

const (
	maxPeers    = 4096
	maxProblems = 32
)

// Parse reads a configuration. Unknown sections and keys are skipped, as
// wg-quick extensions vary; structural errors are reported by line. It works
// on the caller's buffer and makes no copy of any value, so clearing the
// buffer afterwards removes every key from memory.
func Parse(data []byte) Config {
	var cfg Config
	var current Section
	// omitting is set inside a [Peer] section past the cap; its lines are
	// skipped without further problems.
	omitting := false
	problem := func(line int, kind ProblemKind) {
		if len(cfg.Problems) < maxProblems {
			cfg.Problems = append(cfg.Problems, Problem{Line: line, Kind: kind})
		}
	}
	number := 0
	for rest := data; len(rest) > 0 || number == 0; {
		number++
		var raw []byte
		if i := bytes.IndexByte(rest, '\n'); i >= 0 {
			raw, rest = rest[:i], rest[i+1:]
		} else {
			raw, rest = rest, nil
		}
		line := bytes.TrimSpace(raw)
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		if line[0] == '[' {
			omitting = false
			if line[len(line)-1] != ']' {
				problem(number, ProblemMalformedHeader)
				current = ""
				continue
			}
			section, err := ParseSection(string(line[1 : len(line)-1]))
			current = section
			if err != nil {
				continue
			}
			switch section {
			case SectionInterface:
				cfg.Interfaces++
			case SectionPeer:
				if len(cfg.Peers) >= maxPeers {
					if cfg.PeersOmitted == 0 {
						problem(number, ProblemTooManyPeers)
					}
					cfg.PeersOmitted++
					current, omitting = "", true
					continue
				}
				cfg.Peers = append(cfg.Peers, Peer{Index: len(cfg.Peers)})
			}
			continue
		}
		if omitting {
			continue
		}
		eq := bytes.IndexByte(line, '=')
		if eq < 0 {
			problem(number, ProblemNotKeyValue)
			continue
		}
		key, err := ParseKey(string(line[:eq]))
		if err != nil {
			continue
		}
		if current == "" {
			problem(number, ProblemNoSection)
			continue
		}
		if key == KeyPresharedKey && current == SectionPeer {
			peer := &cfg.Peers[len(cfg.Peers)-1]
			switch {
			case !wellFormedKey(bytes.TrimSpace(line[eq+1:])):
				problem(number, ProblemMalformedPSK)
				peer.PSK, peer.Invalid = false, true
			case peer.PSK || peer.Invalid:
				problem(number, ProblemDuplicatePSK)
				peer.PSK, peer.Invalid = false, true
			default:
				peer.PSK = true
			}
		}
	}
	return cfg
}

// wellFormedKey reports whether v has the shape of a base64-encoded 32-byte
// WireGuard key: 43 base64 characters, the last of which leaves the final
// 4 bits zero, followed by "=". It inspects characters only.
func wellFormedKey(v []byte) bool {
	if len(v) != 44 || v[43] != '=' {
		return false
	}
	for i := 0; i < 43; i++ {
		c := v[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/') {
			return false
		}
	}
	return strings.IndexByte("AEIMQUYcgkosw048", v[42]) >= 0
}

// Summary is what the wireguard.psk check grades. PeersOmitted > 0 means
// the peer list is incomplete, so "every peer has a PSK" cannot be stated.
type Summary struct {
	Peers          int
	WithoutPSK     int
	IndexesNoPSK   []int
	IndexesOmitted int
	PeersOmitted   int
}

const maxIndexes = 64

// Summarize counts the peers without a valid PresharedKey (missing,
// malformed or repeated).
func Summarize(cfg Config) Summary {
	s := Summary{Peers: len(cfg.Peers), PeersOmitted: cfg.PeersOmitted}
	for _, p := range cfg.Peers {
		if p.PSK {
			continue
		}
		s.WithoutPSK++
		if len(s.IndexesNoPSK) < maxIndexes {
			s.IndexesNoPSK = append(s.IndexesNoPSK, p.Index)
		} else {
			s.IndexesOmitted++
		}
	}
	return s
}
