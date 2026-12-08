// SPDX-License-Identifier: Apache-2.0

package quic

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/WEBDEPLOY-Srl/pqcmap/internal/codes"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/tlsprobe"
)

const (
	MaxClientDatagrams = 5
	MaxRetryTokenBytes = 1_200
)

type TransportResult string

const (
	TransportV1Accepted         TransportResult = "v1_accepted"
	TransportVersionNegotiation TransportResult = "version_negotiation"
	TransportInconclusive       TransportResult = "inconclusive"
)

type TransportObservation struct {
	Result        TransportResult `json:"result"`
	Versions      []uint32        `json:"versions,omitempty"`
	RetryRequired bool            `json:"retryRequired,omitempty"`
}

type CapName string

const (
	CapReceivedDatagrams     CapName = "received_datagrams"
	CapReceivedBytes         CapName = "received_bytes"
	CapDatagramBytes         CapName = "datagram_bytes"
	CapInitialPackets        CapName = "initial_packets"
	CapFrames                CapName = "frames"
	CapAckRanges             CapName = "ack_ranges"
	CapCryptoBytes           CapName = "crypto_bytes"
	CapClientDatagrams       CapName = "client_datagrams"
	CapServerHelloExtensions CapName = "server_hello_extensions"
	CapCloseReasonBytes      CapName = "connection_close_reason_bytes"
	CapRetryTokenBytes       CapName = "retry_token_bytes"
)

type DroppedReason string

const (
	DropMalformedHeader           DroppedReason = "malformed_header"
	DropUnsupportedPacket         DroppedReason = "unsupported_packet"
	DropDestinationID             DroppedReason = "destination_connection_id"
	DropInitialDecrypt            DroppedReason = "initial_decrypt"
	DropInvalidVersionNegotiation DroppedReason = "invalid_version_negotiation"
	DropRetryFlightTooLarge       DroppedReason = "retry_flight_too_large"
)

type Observation struct {
	tlsprobe.Observation
	Unverified        bool                 `json:"unverified"`
	Transport         TransportObservation `json:"transport"`
	DroppedDatagrams  int                  `json:"droppedDatagrams"`
	ReceivedDatagrams int                  `json:"receivedDatagrams"`
	ReceivedBytes     int                  `json:"receivedBytes"`
	CapHits           []CapName            `json:"capHits,omitempty"`
	DroppedReasons    []DroppedReason      `json:"droppedReasons,omitempty"`
}

type Options struct {
	Address, SNI         string
	Timeout, MinInterval time.Duration
	Socket               Dialer
}

type attempt struct {
	selected                         string
	accepted, rejected, hrr          bool
	versions                         []uint32
	versionNegotiation               bool
	err                              error
	code                             codes.ErrorCode
	capName                          CapName
	dropReasons                      []DroppedReason
	clientDatagrams                  int
	retry                            bool
	dropped                          int
	receivedBytes, receivedDatagrams int
}

func Scan(ctx context.Context, opt Options) Observation {
	if opt.Timeout <= 0 {
		opt.Timeout = 5 * time.Second
	}
	if opt.SNI == "" {
		opt.SNI = defaultSNI(opt.Address)
	}
	out := Observation{Unverified: true, Transport: TransportObservation{Result: TransportInconclusive}}
	if opt.Socket == nil {
		out.Baseline = tlsprobe.Baseline{Result: tlsprobe.Inconclusive}
		out.ErrorCode = codes.CodeProtocol
		return out
	}
	groups := tlsprobe.Groups
	curveIDs := make([]tls.CurveID, 0, len(groups))
	for _, g := range groups {
		curveIDs = append(curveIDs, g.ID)
	}
	base := runProbe(ctx, opt, curveIDs)
	copyAttemptCounts(&out, base)
	if base.capName != "" {
		out.CapHits = append(out.CapHits, base.capName)
	}
	out.DroppedReasons = append(out.DroppedReasons, base.dropReasons...)
	if base.err != nil {
		out.Baseline = tlsprobe.Baseline{Result: tlsprobe.Inconclusive}
		out.ErrorCode = base.code
		out.Transport.Result = transportResult(base)
		out.Transport.Versions = base.versions
		out.Transport.RetryRequired = base.retry
		return out
	}
	if base.accepted {
		out.Baseline = tlsprobe.Baseline{Result: tlsprobe.Accepted, Version: tlsprobe.TLSVersion13, SelectedGroup: base.selected, HelloRetryRequest: base.hrr}
		out.Transport.Result = transportResult(base)
		out.Transport.RetryRequired = base.retry
	} else {
		out.Baseline = tlsprobe.Baseline{Result: tlsprobe.Inconclusive}
		out.ErrorCode = codes.CodeProtocol
		out.Transport.Result = transportResult(base)
		return out
	}
	for _, group := range groups {
		if ctx.Err() != nil {
			break
		}
		if opt.MinInterval > 0 {
			select {
			case <-time.After(opt.MinInterval):
			case <-ctx.Done():
				return out
			}
		}
		p := runProbe(ctx, opt, []tls.CurveID{group.ID})
		copyAttemptCounts(&out, p)
		if p.capName != "" {
			out.CapHits = append(out.CapHits, p.capName)
			out.ErrorCode = codes.CodeParseError
		}
		out.DroppedReasons = append(out.DroppedReasons, p.dropReasons...)
		probe := tlsprobe.Probe{Offered: group.Name}
		if p.accepted && p.selected == group.Name {
			probe.Result, probe.SelectedGroup = tlsprobe.Accepted, p.selected
			if group.Hybrid {
				out.HybridAccepted = append(out.HybridAccepted, group.Name)
			} else {
				out.ClassicalAccepted = append(out.ClassicalAccepted, group.Name)
			}
		} else if p.rejected {
			probe.Result = tlsprobe.Rejected
			out.Rejected = append(out.Rejected, group.Name)
		} else {
			probe.Result, probe.ErrorCode = tlsprobe.Inconclusive, p.code
			if probe.ErrorCode == codes.CodeUnset {
				probe.ErrorCode = codes.CodeProtocol
			}
			out.Inconclusive = append(out.Inconclusive, probe)
		}
		out.Probes = append(out.Probes, probe)
		if p.retry {
			out.Transport.RetryRequired = true
		}
		if p.versionNegotiation {
			out.Transport = TransportObservation{Result: TransportVersionNegotiation, Versions: p.versions}
			break
		}
		if p.capName != "" {
			break
		}
	}
	if len(out.Inconclusive) > 0 && out.ErrorCode == codes.CodeUnset {
		out.ErrorCode = codes.CodeProtocol
	}
	return out
}

func transportResult(a attempt) TransportResult {
	if a.versionNegotiation {
		return TransportVersionNegotiation
	}
	if a.accepted {
		return TransportV1Accepted
	}
	return TransportInconclusive
}

func copyAttemptCounts(out *Observation, a attempt) {
	out.DroppedDatagrams += a.dropped
	out.ReceivedDatagrams += a.receivedDatagrams
	out.ReceivedBytes += a.receivedBytes
}

func receiveCap(datagrams, totalBytes, datagramBytes int) CapName {
	if totalBytes > MaxReceivedBytes {
		return CapReceivedBytes
	}
	if datagrams > MaxDatagrams {
		return CapReceivedDatagrams
	}
	if datagramBytes > MaxDatagram {
		return CapDatagramBytes
	}
	return ""
}

func initialPacketCap(count int) bool { return count > MaxInitialPackets }

func runProbe(parent context.Context, opt Options, curves []tls.CurveID) attempt {
	ctx, cancel := context.WithTimeout(parent, opt.Timeout)
	defer cancel()
	if opt.Socket == nil {
		return attempt{err: errors.New("QUIC probe requires an injected UDP dialer"), code: codes.CodeProtocol}
	}
	var dcid, scid [8]byte
	if _, err := rand.Read(dcid[:]); err != nil {
		return attempt{err: err, code: codes.CodeProtocol}
	}
	if _, err := rand.Read(scid[:]); err != nil {
		return attempt{err: err, code: codes.CodeProtocol}
	}
	cfg := &tls.Config{ServerName: opt.SNI, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, CurvePreferences: curves, NextProtos: []string{"h3"}}
	conn := tls.QUICClient(&tls.QUICConfig{TLSConfig: cfg})
	defer conn.Close()
	conn.SetTransportParameters(clientTransportParameters(scid[:]))
	if err := conn.Start(ctx); err != nil {
		return attempt{err: err, code: codes.CodeProtocol}
	}
	var clientHello []byte
	for {
		e := conn.NextEvent()
		if e.Kind == tls.QUICNoEvent {
			break
		}
		if e.Kind == tls.QUICErrorEvent {
			return attempt{err: e.Err, code: codes.CodeProtocol}
		}
		if e.Kind == tls.QUICWriteData && e.Level == tls.QUICEncryptionLevelInitial {
			clientHello = append(clientHello, e.Data...)
		}
	}
	if len(clientHello) == 0 {
		return attempt{err: errors.New("QUIC TLS produced no Initial ClientHello"), code: codes.CodeProtocol}
	}
	clientHelloInfo, err := parseClientHello(clientHello)
	if err != nil {
		return attempt{err: err, code: codes.CodeParseError}
	}
	raw, err := dial(ctx, opt.Socket, opt.Address)
	if err != nil {
		return attempt{err: err, code: classifyQUICError(err)}
	}
	defer raw.Close()
	deadline := time.Now().Add(opt.Timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = raw.SetDeadline(deadline)
	clientKeys, serverKeys, err := initialSecrets(dcid[:])
	if err != nil {
		return attempt{err: err, code: codes.CodeProtocol}
	}
	initialFlight, nextPacketNumber, err := buildInitialFlight(clientKeys, dcid[:], scid[:], nil, clientHello, 0)
	if err != nil {
		return attempt{err: err, code: codes.CodeParseError, capName: CapClientDatagrams}
	}
	state := attempt{}
	drop := func(reason DroppedReason) { state.dropped++; state.dropReasons = append(state.dropReasons, reason) }
	for _, packet := range initialFlight {
		state.clientDatagrams++
		if _, err := raw.Write(packet); err != nil {
			state.err, state.code = err, classifyQUICError(err)
			return state
		}
	}
	buf := make([]byte, 2048)
	var retryAccepted bool
	var retryToken []byte
	var keyDCID []byte = append([]byte(nil), dcid[:]...)
	initialCount, frameCount := 0, 0
	largestServerInitialPN := uint64(0)
	cryptoAssembly := newCryptoAssembly()
	for {
		if state.receivedDatagrams >= MaxDatagrams {
			state.capName = CapReceivedDatagrams
			state.err = ErrCapExceeded
			state.code = codes.CodeParseError
			return state
		}
		n, readErr := raw.Read(buf)
		if readErr != nil {
			state.err, state.code = readErr, classifyQUICError(readErr)
			return state
		}
		state.receivedDatagrams++
		state.receivedBytes += n
		if capName := receiveCap(state.receivedDatagrams, state.receivedBytes, n); capName != "" {
			state.capName = capName
			state.err = ErrCapExceeded
			state.code = codes.CodeParseError
			return state
		}
		remaining := buf[:n]
		usedInitial := false
		for len(remaining) > 0 {
			h, parseErr := parseLongHeader(remaining)
			if parseErr != nil {
				drop(DropMalformedHeader)
				break
			}
			if h.Version == 0 {
				remaining = nil
				if !validVersionNegotiation(h, dcid[:], scid[:]) {
					drop(DropInvalidVersionNegotiation)
					break
				}
				state.versions = append([]uint32(nil), h.VersionNegotiation...)
				state.versionNegotiation = true
				state.err, state.code = errors.New("QUIC Version Negotiation received"), codes.CodeProtocol
				return state
			}
			if h.Type == PacketRetry {
				if err := verifyRetry(h, dcid[:], scid[:], retryAccepted); err != nil {
					state.err, state.code = err, codes.CodeParseError
					return state
				}
				retryAccepted, state.retry = true, true
				retryToken = append([]byte(nil), h.Token...)
				if len(retryToken) > MaxRetryTokenBytes {
					state.err, state.code, state.capName = ErrCapExceeded, codes.CodeParseError, CapRetryTokenBytes
					return state
				}
				keyDCID = append(keyDCID[:0], h.SCID...)
				largestServerInitialPN = 0
				clientKeys, serverKeys, err = initialSecrets(keyDCID)
				if err != nil {
					state.err, state.code = err, codes.CodeProtocol
					return state
				}
				retriedFlight, nextPN, buildErr := buildInitialFlight(clientKeys, keyDCID, scid[:], retryToken, clientHello, nextPacketNumber)
				if buildErr != nil {
					state.err, state.code = buildErr, codes.CodeProtocol
					state.dropReasons = append(state.dropReasons, DropRetryFlightTooLarge)
					return state
				}
				if state.clientDatagrams+len(retriedFlight) >= MaxClientDatagrams {
					state.capName = CapClientDatagrams
					state.err = ErrCapExceeded
					state.code = codes.CodeParseError
					return state
				}
				for _, packet := range retriedFlight {
					state.clientDatagrams++
					if _, err := raw.Write(packet); err != nil {
						state.err, state.code = err, classifyQUICError(err)
						return state
					}
				}
				nextPacketNumber = nextPN
				break
			}
			if h.Type != PacketInitial || h.Version != Version1 {
				if !usedInitial {
					drop(DropUnsupportedPacket)
				}
				break
			}
			if len(h.Packet) < len(remaining) {
				remaining = remaining[len(h.Packet):]
			} else {
				remaining = nil
			}
			if !equalBytes(h.DCID, scid[:]) {
				drop(DropDestinationID)
				continue
			}
			frames, packetNumber, decryptErr := parseServerInitialWithLargest(h.Packet, serverKeys, largestServerInitialPN)
			if decryptErr != nil {
				if errors.Is(decryptErr, ErrInitialDecrypt) {
					drop(DropInitialDecrypt)
					continue
				}
				if errors.Is(decryptErr, ErrFrameCap) || errors.Is(decryptErr, ErrAckRangesCap) || errors.Is(decryptErr, ErrCryptoCap) || errors.Is(decryptErr, ErrCloseReasonCap) {
					capName := CapFrames
					if errors.Is(decryptErr, ErrAckRangesCap) {
						capName = CapAckRanges
					} else if errors.Is(decryptErr, ErrCryptoCap) {
						capName = CapCryptoBytes
					}
					if errors.Is(decryptErr, ErrCloseReasonCap) {
						capName = CapCloseReasonBytes
					}
					state.err, state.code, state.capName = decryptErr, codes.CodeParseError, capName
					return state
				}
				state.err, state.code = decryptErr, codes.CodeParseError
				return state
			}
			usedInitial = true
			if packetNumber > largestServerInitialPN {
				largestServerInitialPN = packetNumber
			}
			initialCount++
			if initialPacketCap(initialCount) {
				state.capName = CapInitialPackets
				state.err = ErrCapExceeded
				state.code = codes.CodeParseError
				return state
			}
			frameCount += len(frames)
			if frameCount > MaxFrames {
				state.capName = CapFrames
				state.err = ErrCapExceeded
				state.code = codes.CodeParseError
				return state
			}
			var closeFrame *Frame
			for i := range frames {
				if frames[i].Type == FrameConnectionClose {
					closeFrame = &frames[i]
				}
			}
			if closeFrame != nil {
				if closeFrame.ErrorCode == 0x0128 || closeFrame.ErrorCode == 0x0147 {
					state.rejected = true
				} else {
					state.err, state.code = errors.New("peer closed QUIC Initial"), codes.CodeProtocol
				}
				if state.clientDatagrams >= MaxClientDatagrams {
					state.capName = CapClientDatagrams
					state.err, state.code = ErrCapExceeded, codes.CodeParseError
					return state
				}
				closeErr := sendInitialClose(raw, clientKeys, h.SCID, scid[:], retryToken, nextPacketNumber)
				state.clientDatagrams++
				if closeErr != nil {
					state.err, state.code = closeErr, codes.CodeProtocol
				}
				return state
			}
			cryptoData, joinErr := cryptoAssembly.add(frames)
			if joinErr != nil {
				state.err, state.code = joinErr, codes.CodeParseError
				if errors.Is(joinErr, ErrCryptoCap) {
					state.capName = CapCryptoBytes
				}
				return state
			}
			helloLength, complete, lengthErr := serverHelloLength(cryptoData)
			if lengthErr != nil {
				state.err, state.code = lengthErr, codes.CodeParseError
				if errors.Is(lengthErr, ErrCryptoCap) {
					state.capName = CapCryptoBytes
				}
				return state
			}
			if !complete {
				continue
			}
			serverHelloData := cryptoData[:helloLength]
			serverHello, helloErr := parseServerHello(serverHelloData)
			if helloErr != nil {
				state.err, state.code = helloErr, codes.CodeParseError
				if errors.Is(helloErr, ErrExtensionCap) {
					state.capName = CapServerHelloExtensions
				} else if errors.Is(helloErr, ErrCryptoCap) {
					state.capName = CapCryptoBytes
				}
				return state
			}
			if err := validateServerHello(clientHelloInfo, serverHello); err != nil {
				state.err, state.code = err, codes.CodeProtocol
				return state
			}
			if state.clientDatagrams >= MaxClientDatagrams {
				state.capName = CapClientDatagrams
				state.err, state.code = ErrCapExceeded, codes.CodeParseError
				return state
			}
			if err := sendInitialClose(raw, clientKeys, h.SCID, scid[:], retryToken, nextPacketNumber); err != nil {
				state.err, state.code = err, codes.CodeProtocol
				return state
			}
			state.clientDatagrams++
			if serverHello.HelloRetryRequest {
				state.hrr = true
				if len(curves) > 1 {
					state.selected, state.accepted = serverHello.GroupName, true
				} else {
					state.err, state.code = errors.New("single-group QUIC TLS HelloRetryRequest"), codes.CodeProtocol
				}
				return state
			}
			state.selected = serverHello.GroupName
			state.accepted = true
			return state
		}
	}
}

func validVersionNegotiation(h LongHeader, clientDCID, clientSCID []byte) bool {
	if h.Version != 0 || !equalBytes(h.DCID, clientSCID) || !equalBytes(h.SCID, clientDCID) || len(h.VersionNegotiation) == 0 {
		return false
	}
	for _, version := range h.VersionNegotiation {
		if version == uint32(Version1) {
			return false
		}
	}
	return true
}

func clientTransportParameters(initialSCID []byte) []byte {
	var out []byte
	appendParam := func(id uint64, value []byte) {
		out, _ = appendVarint(out, id)
		out, _ = appendVarint(out, uint64(len(value)))
		out = append(out, value...)
	}
	appendInteger := func(id, value uint64) { b, _ := appendVarint(nil, value); appendParam(id, b) }
	appendInteger(0x01, 10_000)
	appendInteger(0x03, 1200)
	appendInteger(0x04, 16_384)
	appendInteger(0x05, 4096)
	appendInteger(0x06, 4096)
	appendInteger(0x07, 4096)
	appendInteger(0x08, 0)
	appendInteger(0x09, 0)
	appendInteger(0x0e, 2)
	appendParam(0x0f, initialSCID)
	return out
}

func sendInitialClose(raw io.Writer, keys packetKeys, dcid, scid, token []byte, packetNumber uint64) error {
	frames := []byte{byte(FrameConnectionClose), 0, 0, 0}
	packet, _, err := buildPacket(keys, dcid, scid, token, frames, 1200, packetNumber)
	if err != nil {
		return err
	}
	_, err = raw.Write(packet)
	return err
}

func buildInitialFlight(keys packetKeys, dcid, scid, token, cryptoData []byte, firstPacketNumber uint64) ([][]byte, uint64, error) {
	if len(cryptoData) == 0 || len(cryptoData) > MaxCryptoBytes {
		return nil, firstPacketNumber, ErrCryptoCap
	}
	packets := make([][]byte, 0, MaxInitialFlightDatagrams)
	offset := 0
	packetNumber := firstPacketNumber
	for offset < len(cryptoData) {
		low, high, best := 1, len(cryptoData)-offset, 0
		if high > MaxCryptoBytes {
			high = MaxCryptoBytes
		}
		var bestPacket []byte
		for low <= high {
			chunkLen := low + (high-low)/2
			packet, _, err := buildPacket(keys, dcid, scid, token, cryptoFrame(uint64(offset), cryptoData[offset:offset+chunkLen]), 1200, packetNumber)
			if err != nil {
				return nil, firstPacketNumber, err
			}
			if len(packet) <= MaxInitialDatagram {
				best, bestPacket = chunkLen, packet
				low = chunkLen + 1
			} else {
				high = chunkLen - 1
			}
		}
		if best == 0 {
			return nil, firstPacketNumber, fmt.Errorf("%w: ClientHello does not fit QUIC Initial datagram", ErrCapExceeded)
		}
		packets = append(packets, bestPacket)
		offset += best
		packetNumber++
		if len(packets) > MaxInitialFlightDatagrams && offset < len(cryptoData) {
			return nil, firstPacketNumber, fmt.Errorf("%w: ClientHello exceeds two-datagram flight", ErrCapExceeded)
		}
	}
	if len(packets) > MaxInitialFlightDatagrams {
		return nil, firstPacketNumber, fmt.Errorf("%w: ClientHello exceeds two-datagram flight", ErrCapExceeded)
	}
	return packets, packetNumber, nil
}

func classifyQUICError(err error) codes.ErrorCode {
	var netErr interface{ Timeout() bool }
	if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &netErr) && netErr.Timeout() {
		return codes.CodeTimeout
	}
	return codes.CodeProtocol
}
