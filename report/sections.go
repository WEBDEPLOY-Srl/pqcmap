// SPDX-License-Identifier: Apache-2.0
package report

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/WEBDEPLOY-Srl/pqgrade/internal/sanitize"
)

func (r Report) writeTextSections(w io.Writer) error {
	if r.Inventory != nil {
		if _, err := io.WriteString(w, "Inventory\n"); err != nil {
			return err
		}
		if r.Inventory.Hostname != "" || r.Inventory.Platform != "" {
			if _, err := fmt.Fprintf(w, "  host: %s  platform: %s\n", sanitize.Remote([]byte(r.Inventory.Hostname), 253), sanitize.Remote([]byte(r.Inventory.Platform), 128)); err != nil {
				return err
			}
		}
		if len(r.Inventory.Sockets) > 0 {
			sockets := append([]Socket(nil), r.Inventory.Sockets...)
			sort.Slice(sockets, func(i, j int) bool {
				if sockets[i].Bind != sockets[j].Bind {
					return sockets[i].Bind < sockets[j].Bind
				}
				return sockets[i].Port < sockets[j].Port
			})
			for _, socket := range sockets {
				hint := ""
				if socket.Hint != nil {
					hint = *socket.Hint
				}
				process := ""
				if socket.Process != nil {
					process = *socket.Process
				}
				if _, err := fmt.Fprintf(w, "  socket: %s %s:%d scope=%s uid=%d netns=%s identified=%s process=%s hint=%s targets=%s\n", socket.Proto, sanitize.Remote([]byte(socket.Bind), 256), socket.Port, socket.Scope, socket.UID, sanitize.Remote([]byte(socket.NetNS), 128), socket.Identified, sanitize.Remote([]byte(process), 128), sanitize.Remote([]byte(hint), 128), sanitize.Remote([]byte(strings.Join(socket.Targets, ", ")), 512)); err != nil {
					return err
				}
			}
		}
		if len(r.Inventory.Names.Sources) > 0 {
			sources := append([]NameSource(nil), r.Inventory.Names.Sources...)
			sort.Slice(sources, func(i, j int) bool { return sources[i] < sources[j] })
			labels := make([]string, 0, len(sources))
			for _, source := range sources {
				labels = append(labels, string(source))
			}
			if _, err := fmt.Fprintf(w, "  names: %d from %s\n", r.Inventory.Names.Count, strings.Join(labels, ", ")); err != nil {
				return err
			}
		}
		files := append([]File(nil), r.Inventory.Files...)
		sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
		for _, file := range files {
			if _, err := fmt.Fprintf(w, "  file: %s (%s, readable=%t, resolved=%s)\n", sanitize.Remote([]byte(file.Path), 4096), file.Tool, file.Readable, sanitize.Remote([]byte(file.Resolved), 4096)); err != nil {
				return err
			}
		}
		software := append([]Software(nil), r.Inventory.Software...)
		sort.Slice(software, func(i, j int) bool { return software[i].Package < software[j].Package })
		for _, item := range software {
			if _, err := fmt.Fprintf(w, "  software: %s %s (%s) %s\n", sanitize.Remote([]byte(item.Package), 128), sanitize.Remote([]byte(item.Version), 128), item.Source, sanitize.Remote([]byte(item.Hint), 128)); err != nil {
				return err
			}
		}
	}
	if len(r.Unchecked) > 0 {
		rows := append([]Unchecked(nil), r.Unchecked...)
		sort.Slice(rows, func(i, j int) bool {
			if rows[i].Subject != rows[j].Subject {
				return rows[i].Subject < rows[j].Subject
			}
			if rows[i].Kind != rows[j].Kind {
				return rows[i].Kind < rows[j].Kind
			}
			return rows[i].Reason < rows[j].Reason
		})
		if _, err := fmt.Fprintf(w, "Not checked (%d)\n", len(rows)); err != nil {
			return err
		}
		for _, row := range rows {
			if _, err := fmt.Fprintf(w, "  %s  %s  %s  %s\n", sanitize.Remote([]byte(row.Subject), 4096), row.Kind, row.Reason, sanitize.Remote([]byte(row.Detail), 256)); err != nil {
				return err
			}
		}
	}
	if r.Coverage != nil {
		if _, err := io.WriteString(w, "Coverage\n"); err != nil {
			return err
		}
		sources := append([]string(nil), catalogCoverageSources(*r.Coverage)...)
		if _, err := fmt.Fprintf(w, "  examined: %s\n", strings.Join(sources, ", ")); err != nil {
			return err
		}
		supported := make([]string, 0, len(r.Coverage.ProtocolsSupported))
		for _, protocol := range r.Coverage.ProtocolsSupported {
			supported = append(supported, string(protocol))
		}
		sort.Strings(supported)
		if _, err := fmt.Fprintf(w, "  supported: %s\n", strings.Join(supported, ", ")); err != nil {
			return err
		}
		skipped := append([]CoverageSkipped(nil), r.Coverage.SourcesSkipped...)
		sort.Slice(skipped, func(i, j int) bool { return skipped[i].Source < skipped[j].Source })
		for _, row := range skipped {
			if _, err := fmt.Fprintf(w, "  skipped: %s (%s)\n", row.Source, row.Reason); err != nil {
				return err
			}
		}
		unsupported := append([]CoverageProtocol(nil), r.Coverage.ProtocolsNotSupported...)
		sort.Slice(unsupported, func(i, j int) bool { return unsupported[i].Protocol < unsupported[j].Protocol })
		for _, row := range unsupported {
			if _, err := fmt.Fprintf(w, "  unsupported: %s %s ports=%s (%s)\n", row.Protocol, row.Transport, joinInts(row.Ports), row.Reason); err != nil {
				return err
			}
		}
		for _, note := range r.Coverage.Notes {
			if _, err := fmt.Fprintf(w, "  note: %s\n", sanitize.Remote([]byte(note), 512)); err != nil {
				return err
			}
		}
	}
	return nil
}
