package service

import (
	"errors"
	"os"
)

const cleanupPending = "cleanup pending"

func stoppedStatus(configPath string) (string, error) {
	_, err := os.Stat(configPath)
	if errors.Is(err, os.ErrNotExist) {
		return "stopped", nil
	}
	return cleanupPending, err
}

func finishGatewayCleanup(configPath, statusPath string, cleanupErr error) error {
	if cleanupErr != nil {
		return cleanupErr
	}
	if err := os.Remove(statusPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// Keep the protected config until all other cleanup has succeeded.
	if err := os.Remove(configPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
