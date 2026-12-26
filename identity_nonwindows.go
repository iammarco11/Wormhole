//go:build !windows

package main

import (
	"errors"
	"os"
)

func pairingConfigRoot(configDir string) (string, error) {
	return configDir, nil
}

func restrictPairingDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errors.New("the pairing storage path is not a directory")
	}
	return os.Chmod(path, 0o700)
}

func protectPairingData(data []byte) ([]byte, error) {
	return data, nil
}

func unprotectPairingData(data []byte) ([]byte, error) {
	return data, nil
}
