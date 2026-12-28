//go:build !darwin

package main

import "errors"

func (a *app) tryTouchIDPassphrase() ([]byte, bool, error) {
	return nil, false, nil
}

func (a *app) cmdTouchID([]string) error {
	return errors.New("touchid is only supported on macOS")
}
