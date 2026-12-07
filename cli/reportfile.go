// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"fmt"
	"os"
)

func openReportFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(0o600); err != nil {
		closeErr := f.Close()
		if closeErr != nil {
			return nil, fmt.Errorf("chmod report: %w; close report: %v", err, closeErr)
		}
		return nil, err
	}
	return f, nil
}
