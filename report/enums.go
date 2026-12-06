// SPDX-License-Identifier: Apache-2.0
package report

import (
	"fmt"
)

func ParseReportSchemaVersion(raw string) (ReportSchemaVersion, error) {
	return parseReportEnum(raw, []ReportSchemaVersion{ReportSchemaV1})
}
func (v *ReportSchemaVersion) UnmarshalText(data []byte) error {
	parsed, err := ParseReportSchemaVersion(string(data))
	if err == nil {
		*v = parsed
	}
	return err
}
func ParseScannerName(raw string) (ScannerName, error) {
	return parseReportEnum(raw, []ScannerName{ScannerPQCMap})
}
func (v *ScannerName) UnmarshalText(data []byte) error {
	parsed, err := ParseScannerName(string(data))
	if err == nil {
		*v = parsed
	}
	return err
}

func parseReportEnum[T ~string](raw string, values []T) (T, error) {
	for _, value := range values {
		if raw == string(value) {
			return value, nil
		}
	}
	var zero T
	return zero, fmt.Errorf("unknown report enum value %q", raw)
}

func ParseMode(raw string) (Mode, error) {
	return parseReportEnum(raw, []Mode{ModeScan, ModeCheck, ModeDiscover})
}
func (v *Mode) UnmarshalText(data []byte) error {
	parsed, err := ParseMode(string(data))
	if err == nil {
		*v = parsed
	}
	return err
}
func ParsePrivilege(raw string) (Privilege, error) {
	return parseReportEnum(raw, []Privilege{PrivilegeDefault, PrivilegeRoot})
}
func (v *Privilege) UnmarshalText(data []byte) error {
	parsed, err := ParsePrivilege(string(data))
	if err == nil {
		*v = parsed
	}
	return err
}
func ParseTargetSource(raw string) (TargetSource, error) {
	return parseReportEnum(raw, []TargetSource{TargetSourceArgument, TargetSourceTargetsFile, TargetSourceDiscovery, TargetSourceNmap})
}
func (v *TargetSource) UnmarshalText(data []byte) error {
	parsed, err := ParseTargetSource(string(data))
	if err == nil {
		*v = parsed
	}
	return err
}
func ParseSocketProto(raw string) (SocketProto, error) {
	return parseReportEnum(raw, []SocketProto{SocketTCP, SocketUDP})
}
func (v *SocketProto) UnmarshalText(data []byte) error {
	parsed, err := ParseSocketProto(string(data))
	if err == nil {
		*v = parsed
	}
	return err
}
func ParseSocketScope(raw string) (SocketScope, error) {
	return parseReportEnum(raw, []SocketScope{ScopeLoopback, ScopeLinkLocal, ScopePrivate, ScopeReserved, ScopePublic})
}
func (v *SocketScope) UnmarshalText(data []byte) error {
	parsed, err := ParseSocketScope(string(data))
	if err == nil {
		*v = parsed
	}
	return err
}
func ParseSocketIdentified(raw string) (SocketIdentified, error) {
	return parseReportEnum(raw, []SocketIdentified{IdentifiedTLS, IdentifiedSSH, IdentifiedSMTP, IdentifiedIMAP, IdentifiedPOP3, IdentifiedUnknown, IdentifiedSkipped, IdentifiedExcluded})
}
func (v *SocketIdentified) UnmarshalText(data []byte) error {
	parsed, err := ParseSocketIdentified(string(data))
	if err == nil {
		*v = parsed
	}
	return err
}
func ParseUncheckedKind(raw string) (UncheckedKind, error) {
	return parseReportEnum(raw, []UncheckedKind{UncheckedKindSocket, UncheckedKindFile, UncheckedKindName, UncheckedKindUDP, UncheckedKindPlatform, UncheckedKindPackage, UncheckedKindUnchecked})
}
func (v *UncheckedKind) UnmarshalText(data []byte) error {
	parsed, err := ParseUncheckedKind(string(data))
	if err == nil {
		*v = parsed
	}
	return err
}
func ParseUncheckedReason(raw string) (UncheckedReason, error) {
	return parseReportEnum(raw, []UncheckedReason{UncheckedUnknownProtocol, UncheckedPlaintextOrUnknown, UncheckedSniffInconclusive, UncheckedTLSNameUnknown, UncheckedUDPNotProbeable, UncheckedRootRequired, UncheckedNoTool, UncheckedUnreachable, UncheckedSymlinkEscape, UncheckedPathOutsideRoots, UncheckedChangedDuringWalk, UncheckedNotRegularFile, UncheckedForeignKeyring, UncheckedTruncated, UncheckedDKIMSelectorUnknown, UncheckedUnsupportedPackageManager, UncheckedUnsupportedPlatform})
}
func (v *UncheckedReason) UnmarshalText(data []byte) error {
	parsed, err := ParseUncheckedReason(string(data))
	if err == nil {
		*v = parsed
	}
	return err
}
func ParseSoftwareSource(raw string) (SoftwareSource, error) {
	return parseReportEnum(raw, []SoftwareSource{SoftwareSourceDPKG, SoftwareSourcePacman})
}
func (v *SoftwareSource) UnmarshalText(data []byte) error {
	parsed, err := ParseSoftwareSource(string(data))
	if err == nil {
		*v = parsed
	}
	return err
}
func ParseNameSource(raw string) (NameSource, error) {
	return parseReportEnum(raw, []NameSource{NameSourceFlag, NameSourceCaddyfile, NameSourceCaddyJSON, NameSourceNginx, NameSourcePostfix, NameSourceCertificateSANs, NameSourceHostname})
}
func (v *NameSource) UnmarshalText(data []byte) error {
	parsed, err := ParseNameSource(string(data))
	if err == nil {
		*v = parsed
	}
	return err
}

func ParseObservedResult(raw string) (ObservedResult, error) {
	return parseReportEnum(raw, []ObservedResult{ObservedUnknown, ObservedAccepted, ObservedRejected})
}
func (v *ObservedResult) UnmarshalText(data []byte) error {
	parsed, err := ParseObservedResult(string(data))
	if err == nil {
		*v = parsed
	}
	return err
}
