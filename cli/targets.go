// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

type targetFileKey string

var ErrInvalidTargetsFile = errors.New("invalid targets file")

type targetFileError struct{ cause error }

func (err targetFileError) Error() string        { return err.cause.Error() }
func (err targetFileError) Unwrap() error        { return err.cause }
func (err targetFileError) Is(target error) bool { return target == ErrInvalidTargetsFile }

func invalidTargetsFile(err error) error {
	if err == nil || errors.Is(err, ErrInvalidTargetsFile) {
		return err
	}
	return targetFileError{cause: err}
}

func invalidTargetsFilef(format string, args ...any) error {
	return invalidTargetsFile(fmt.Errorf(format, args...))
}

const (
	targetFileKeyHost      targetFileKey = "host"
	targetFileKeySNI       targetFileKey = "sni"
	targetFileComment                    = "#"
	maxTargetFileLineBytes               = 1024
	maxTargetFileLines                   = 1000
)

func parseTargetFileKey(raw string) (targetFileKey, error) {
	key := targetFileKey(raw)
	switch key {
	case targetFileKeyHost, targetFileKeySNI:
		return key, nil
	default:
		return "", invalidTargetsFilef("unknown targets-file key %q", raw)
	}
}

func parseTargets(input io.Reader, maxTargets int) ([]targetArg, error) {
	return parseTargetsWithSNI(input, maxTargets, "")
}

func parseTargetsWithSNI(input io.Reader, maxTargets int, defaultSNI string) ([]targetArg, error) {
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, maxTargetFileLineBytes+1), maxTargetFileLineBytes+1)
	var targets []targetArg
	lineNumber := 0
	for scanner.Scan() {
		lineNumber++
		if lineNumber > maxTargetFileLines {
			return nil, invalidTargetsFilef("targets file has more than %d lines", maxTargetFileLines)
		}
		line := scanner.Text()
		if strings.HasSuffix(line, "\r") {
			line = strings.TrimSuffix(line, "\r")
		}
		if len(line) > maxTargetFileLineBytes {
			return nil, invalidTargetsFilef("targets file line %d exceeds %d bytes", lineNumber, maxTargetFileLineBytes)
		}
		if !utf8.ValidString(line) {
			return nil, invalidTargetsFilef("targets file line %d is not valid UTF-8", lineNumber)
		}
		for _, character := range line {
			if unicode.IsControl(character) {
				return nil, invalidTargetsFilef("targets file line %d contains a control character", lineNumber)
			}
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, targetFileComment) {
			continue
		}
		fields := strings.Fields(trimmed)
		values := map[targetFileKey]string{}
		var targetURL string
		for _, field := range fields {
			if targetURL != "" {
				return nil, invalidTargetsFilef("targets file line %d must contain one target URL", lineNumber)
			}
			keyRaw, value, isPair := strings.Cut(field, "=")
			if !isPair {
				targetURL = field
				continue
			}
			key, err := parseTargetFileKey(keyRaw)
			if err != nil {
				return nil, invalidTargetsFile(fmt.Errorf("targets file line %d: %w", lineNumber, err))
			}
			if value == "" {
				return nil, invalidTargetsFilef("targets file line %d has an empty %s value", lineNumber, key)
			}
			if _, exists := values[key]; exists {
				return nil, invalidTargetsFilef("targets file line %d repeats key %s", lineNumber, key)
			}
			if utf8.RuneCountInString(value) > 253 {
				return nil, invalidTargetsFilef("targets file line %d has a %s value longer than 253 characters", lineNumber, key)
			}
			values[key] = value
		}
		if targetURL == "" {
			return nil, invalidTargetsFilef("targets file line %d is missing a target URL", lineNumber)
		}
		sni := defaultSNI
		if value, ok := values[targetFileKeySNI]; ok {
			sni = value
		}
		target, err := parseTarget(targetURL, sni)
		if err != nil {
			return nil, invalidTargetsFile(fmt.Errorf("targets file line %d: %w", lineNumber, err))
		}
		if host, ok := values[targetFileKeyHost]; ok {
			target.host = &host
		}
		target.source = report.TargetSourceTargetsFile
		targets = append(targets, target)
		if err := targetLimitError(len(targets), maxTargets); err != nil {
			return nil, invalidTargetsFile(err)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, invalidTargetsFilef("targets file line exceeds %d bytes or could not be read", maxTargetFileLineBytes)
	}
	return targets, nil
}

func loadTargetsFile(path string, maxTargets int) ([]targetArg, error) {
	return loadTargetsFileWithSNI(path, maxTargets, "")
}

func loadTargetsFileWithSNI(path string, maxTargets int, defaultSNI string) ([]targetArg, error) {
	var content []byte
	var err error
	if path == operatorStdinPath {
		content, err = readOperatorBytes(stdin, targetsFileMaxBytes)
	} else {
		var input io.ReadCloser
		input, err = openOperatorFile(path, targetsFileMaxBytes)
		if err == nil {
			content, err = io.ReadAll(input)
			closeErr := input.Close()
			if err == nil {
				err = closeErr
			}
		}
	}
	if errors.Is(err, ErrInputTooLarge) {
		return nil, invalidTargetsFile(errors.New("targets file larger than 1 MiB"))
	}
	if err != nil {
		return nil, invalidTargetsFile(fmt.Errorf("read targets file: %w", err))
	}
	return parseTargetsWithSNI(bytes.NewReader(content), maxTargets, defaultSNI)
}
