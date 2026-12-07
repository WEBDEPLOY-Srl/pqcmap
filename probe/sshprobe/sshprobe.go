// SPDX-License-Identifier: Apache-2.0

package sshprobe

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/codes"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/sanitize"
)

type Observation struct {
	Banner             string                  `json:"banner"`
	KEXOffered         []string                `json:"kexOffered"`
	HostKeysOffered    []string                `json:"hostKeysOffered"`
	CiphersOffered     []string                `json:"ciphersOffered"`
	MACsOffered        []string                `json:"macsOffered"`
	ServerOrder        []string                `json:"serverOrder"`
	PredictedSelection map[SelectionKey]string `json:"predictedSelection,omitempty"`
	Unknown            []string                `json:"unknown,omitempty"`
	ErrorCode          codes.ErrorCode         `json:"errorCode,omitempty"`
}

type Options struct {
	Address       string
	Timeout       time.Duration
	ClientVersion string
	Resolver      *net.Resolver
}

var ErrMalformed = errors.New("malformed SSH input")

type malformedError struct{ cause error }

func (err malformedError) Error() string        { return err.cause.Error() }
func (err malformedError) Unwrap() error        { return err.cause }
func (err malformedError) Is(target error) bool { return target == ErrMalformed }

func malformed(err error) error {
	if err == nil || errors.Is(err, ErrMalformed) {
		return err
	}
	return malformedError{cause: err}
}

func Scan(ctx context.Context, address string, timeout time.Duration) (Observation, error) {
	return ScanWithOptions(ctx, Options{Address: address, Timeout: timeout})
}

func ScanWithOptions(ctx context.Context, opt Options) (Observation, error) {
	if opt.Timeout <= 0 {
		opt.Timeout = 10 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, opt.Timeout)
	defer cancel()
	d := net.Dialer{Resolver: opt.Resolver}
	c, err := d.DialContext(cctx, string(catalog.NetworkTCP), opt.Address)
	if err != nil {
		return Observation{ErrorCode: classify(err)}, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(opt.Timeout))
	clientVersion := opt.ClientVersion
	if clientVersion == "" {
		clientVersion = "dev"
	}
	if _, err = io.WriteString(c, "SSH-2.0-pqcmap_"+clientVersion+"\r\n"); err != nil {
		return Observation{ErrorCode: codes.CodeProtocol}, err
	}
	reader := bufio.NewReaderSize(c, 4096)
	var banner string
	for i := 0; i < 32; i++ {
		line, e := readIdentification(reader)
		if e != nil {
			return Observation{ErrorCode: classify(e)}, e
		}
		line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
		if strings.HasPrefix(line, "SSH-") {
			banner = sanitize.Remote([]byte(line), 255)
			break
		}
	}
	if banner == "" {
		return Observation{ErrorCode: codes.CodeBannerInvalid}, malformed(errors.New("SSH identification banner not found"))
	}
	packet, consumed, e := readPacketProgress(reader)
	if e != nil {
		var ne net.Error
		if errors.As(e, &ne) && ne.Timeout() && consumed == 0 {
			_ = c.SetDeadline(time.Now().Add(opt.Timeout))
			if _, we := c.Write(clientKEXINIT()); we != nil {
				return Observation{Banner: banner, ErrorCode: codes.CodeProtocol}, we
			}
			packet, _, e = readPacketProgress(reader)
		}
	}
	if e != nil {
		return Observation{Banner: banner, ErrorCode: packetErrorCode(e)}, e
	}
	fields, e := parseKEXINIT(packet)
	if e != nil {
		return Observation{Banner: banner, ErrorCode: codes.CodeKEXINITInvalid}, e
	}
	out := Observation{Banner: banner, KEXOffered: fields[0], HostKeysOffered: fields[1], CiphersOffered: mergeUnique(fields[2], fields[3]), MACsOffered: mergeUnique(fields[4], fields[5])}
	out.ServerOrder = append([]string(nil), out.KEXOffered...)
	out.Unknown = unknownNames(fields)
	if selected := predict(out.KEXOffered); selected != "" {
		out.PredictedSelection = map[SelectionKey]string{SelectionClientProfile: string(ClientProfileOpenSSH106Defaults), SelectionKEX: selected}
	}
	return out, nil
}
func unknownNames(fields [][]string) []string {
	var out []string
	used := 0
	seen := map[string]bool{}
	for _, list := range fields {
		for _, name := range list {
			if !knownAlgorithm(name) && !seen[name] && used+len(name) <= 4096 {
				out = append(out, name)
				seen[name] = true
				used += len(name)
			}
		}
	}
	return out
}

var knownAlgorithms = map[string]struct{}{
	"mlkem768x25519-sha256": {}, "mlkem768nistp256-sha256": {}, "mlkem1024nistp384-sha384": {},
	"sntrup761x25519-sha512": {}, "sntrup761x25519-sha512@openssh.com": {}, "curve25519-sha256": {}, "curve25519-sha256@libssh.org": {},
	"ecdh-sha2-nistp256": {}, "ecdh-sha2-nistp384": {}, "ecdh-sha2-nistp521": {}, "diffie-hellman-group1-sha1": {},
	"diffie-hellman-group14-sha1": {}, "diffie-hellman-group14-sha256": {}, "diffie-hellman-group15-sha512": {},
	"diffie-hellman-group16-sha512": {}, "diffie-hellman-group17-sha512": {}, "diffie-hellman-group18-sha512": {}, "diffie-hellman-group-exchange-sha256": {},
	"ext-info-s": {}, "ext-info-c": {}, "kex-strict-s-v00@openssh.com": {}, "kex-strict-c-v00@openssh.com": {},
	"ssh-mldsa44-ed25519": {}, "ssh-ed25519": {}, "ssh-rsa": {}, "rsa-sha2-256": {}, "rsa-sha2-512": {}, "ssh-dss": {},
	"ecdsa-sha2-nistp256": {}, "ecdsa-sha2-nistp384": {}, "ecdsa-sha2-nistp521": {},
	"sk-ecdsa-sha2-nistp256": {}, "sk-ecdsa-sha2-nistp256@openssh.com": {}, "sk-ssh-ed25519": {}, "sk-ssh-ed25519@openssh.com": {},
	"webauthn-sk-ecdsa-sha2-nistp256@openssh.com": {}, "webauthn-sk-ssh-ed25519@openssh.com": {},
	"aes128-ctr": {}, "aes192-ctr": {}, "aes256-ctr": {}, "aes128-cbc": {}, "aes192-cbc": {}, "aes256-cbc": {},
	"aes128-gcm@openssh.com": {}, "aes192-gcm@openssh.com": {}, "aes256-gcm@openssh.com": {}, "chacha20-poly1305@openssh.com": {},
	"3des-cbc": {}, "blowfish-cbc": {}, "cast128-cbc": {}, "arcfour": {}, "arcfour128": {}, "arcfour256": {},
	"hmac-sha1": {}, "hmac-sha1-96": {}, "hmac-sha1-etm@openssh.com": {}, "hmac-sha1-96-etm@openssh.com": {},
	"hmac-sha2-256": {}, "hmac-sha2-512": {}, "hmac-sha2-256-etm@openssh.com": {}, "hmac-sha2-512-etm@openssh.com": {},
	"umac-64@openssh.com": {}, "umac-128@openssh.com": {}, "umac-64-etm@openssh.com": {}, "umac-128-etm@openssh.com": {},
	"none": {}, "zlib": {}, "zlib@openssh.com": {},
}

func knownAlgorithm(name string) bool {
	if _, ok := knownAlgorithms[name]; ok {
		return true
	}
	const certSuffix = "-cert-v01@openssh.com"
	if strings.HasSuffix(name, certSuffix) {
		base := strings.TrimSuffix(name, certSuffix)
		if _, ok := knownAlgorithms[base]; ok {
			return true
		}
		if _, ok := knownAlgorithms[base+"@openssh.com"]; ok {
			return true
		}
	}
	return false
}

func mergeUnique(first, second []string) []string {
	seen := make(map[string]struct{}, len(first)+len(second))
	out := make([]string, 0, len(first)+len(second))
	for _, list := range [][]string{first, second} {
		for _, item := range list {
			if _, ok := seen[item]; !ok {
				seen[item] = struct{}{}
				out = append(out, item)
			}
		}
	}
	return out
}
func readIdentification(r *bufio.Reader) (string, error) {
	var b strings.Builder
	for i := 0; i < 4096; i++ {
		c, e := r.ReadByte()
		if e != nil {
			return "", malformed(e)
		}
		b.WriteByte(c)
		if c == '\n' {
			return b.String(), nil
		}
	}
	return "", malformed(errors.New("SSH identification line exceeds parser bound"))
}
func readPacket(r io.Reader) ([]byte, error) {
	packet, _, err := readPacketProgress(r)
	return packet, err
}

func readPacketProgress(r io.Reader) ([]byte, int, error) {
	var head [4]byte
	headRead, e := io.ReadFull(r, head[:])
	if e != nil {
		return nil, headRead, malformed(e)
	}
	n := binary.BigEndian.Uint32(head[:])
	if n < 6 || n > 256<<10 {
		return nil, 4, malformed(fmt.Errorf("invalid SSH packet length %d", n))
	}
	if (uint64(n)+4)%8 != 0 {
		return nil, 4, malformed(fmt.Errorf("SSH packet length %d is not block aligned", n))
	}
	b := make([]byte, int(n))
	bodyRead, e := io.ReadFull(r, b)
	if e != nil {
		return nil, 4 + bodyRead, malformed(e)
	}
	pad := int(b[0])
	if pad < 4 || pad+1 >= len(b) {
		return nil, 4 + bodyRead, malformed(errors.New("invalid SSH packet padding"))
	}
	return b[1 : len(b)-pad], 4 + bodyRead, nil
}

func packetErrorCode(err error) codes.ErrorCode {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return codes.CodeTimeout
	}
	return codes.CodeKEXINITInvalid
}
func parseKEXINIT(p []byte) ([][]string, error) {
	if len(p) < 17 || p[0] != 20 {
		return nil, malformed(errors.New("expected SSH_MSG_KEXINIT"))
	}
	off := 17
	out := make([][]string, 10)
	for i := range out {
		if off+4 > len(p) {
			return nil, malformed(errors.New("truncated SSH name-list"))
		}
		n := binary.BigEndian.Uint32(p[off:])
		off += 4
		remaining := len(p) - off
		if uint64(n) > uint64(remaining) {
			return nil, malformed(errors.New("invalid SSH name-list length"))
		}
		end := off + int(n)
		raw := p[off:end]
		off = end
		if n == 0 {
			out[i] = []string{}
			continue
		}
		parts := strings.Split(string(raw), ",")
		if len(parts) > 65536 {
			return nil, malformed(errors.New("too many SSH algorithms"))
		}
		used := 0
		for _, s := range parts {
			safe := sanitize.Remote([]byte(s), 64)
			if used+len(safe) > 4096 {
				break
			}
			out[i] = append(out[i], safe)
			used += len(safe)
		}
	}
	if off+5 > len(p) {
		return nil, malformed(errors.New("truncated SSH KEXINIT trailer"))
	}
	return out, nil
}
func clientKEXINIT() []byte {
	p := []byte{20}
	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce)
	p = append(p, nonce...)
	names := []string{
		"mlkem768x25519-sha256,mlkem768nistp256-sha256,mlkem1024nistp384-sha384,sntrup761x25519-sha512@openssh.com,curve25519-sha256",
		"ssh-mldsa44-ed25519,ssh-ed25519,rsa-sha2-512",
		"aes256-gcm@openssh.com,aes256-ctr", "aes256-gcm@openssh.com,aes256-ctr",
		"hmac-sha2-512-etm@openssh.com,hmac-sha2-512", "hmac-sha2-512-etm@openssh.com,hmac-sha2-512",
		"none", "none", "", "",
	}
	for _, s := range names {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(s)))
		p = append(p, n[:]...)
		p = append(p, s...)
	}
	p = append(p, 0, 0, 0, 0, 0)
	pad := 4
	for (5+len(p)+pad)%8 != 0 {
		pad++
	}
	length := len(p) + pad + 1
	var packet []byte
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(length))
	packet = append(packet, n[:]...)
	packet = append(packet, byte(pad))
	packet = append(packet, p...)
	padding := make([]byte, pad)
	_, _ = rand.Read(padding)
	packet = append(packet, padding...)
	return packet
}
func predict(server []string) string {
	defaults := []string{
		"mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
		"curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384",
		"ecdh-sha2-nistp521", "diffie-hellman-group-exchange-sha256", "diffie-hellman-group16-sha512",
		"diffie-hellman-group18-sha512", "diffie-hellman-group14-sha256",
	}
	have := map[string]bool{}
	for _, s := range server {
		have[s] = true
	}
	for _, s := range defaults {
		if have[s] {
			return s
		}
	}
	return ""
}
func classify(err error) codes.ErrorCode {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return codes.CodeTimeout
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return codes.CodeDNS
	}
	if strings.Contains(strings.ToLower(err.Error()), "refused") {
		return codes.CodeConnectRefused
	}
	return codes.CodeProtocol
}
