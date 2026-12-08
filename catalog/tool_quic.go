// SPDX-License-Identifier: Apache-2.0

package catalog

func init() {
	transport := check(CheckQUICTransport, "QUIC transport support", []int{2},
		spec(ReasonQUICV1Accepted, "QUIC version 1 accepted; unverified observation", Info, AnchorUnset, Info, AnchorUnset),
		spec(ReasonQUICRetryRequired, "Server requested address validation; probe retried with its token", Info, AnchorUnset, Info, AnchorUnset),
		spec(ReasonQUICVersionNegotiation, "Server did not offer QUIC version 1", Error, AnchorUnset, Error, AnchorUnset),
		spec(ReasonQUICInconclusive, "QUIC Initial probe was inconclusive", Error, AnchorUnset, Error, AnchorUnset),
	)
	Register(Tool{
		ID: ToolQUIC, Name: "QUIC Initial", Kind: KindTLS, SupportedProtocol: SupportedQUIC,
		Detection: Detection{Scheme: SchemeQUIC, Ports: []PortHint{{Port: 443, Proto: NetworkUDP, Hint: string(ProtocolQUICHTTP3)}}},
		Checks:    []Check{tlsGroups.With(), transport}, Closes: []CoverageProtocol{ProtocolQUICHTTP3},
	})
}
