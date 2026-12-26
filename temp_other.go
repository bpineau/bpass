//go:build !linux

package main

import "errors"

func isTmpfs(string) bool {
	return false
}

func defaultTempBase() (string, bool, error) {
	return "", false, errors.New("no verified tmpfs available on this OS; set BPASS_TMPDIR to override")
}
