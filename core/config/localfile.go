package config

import (
	"os"
	"path/filepath"
)

func WriteLocalFile(path string, data []byte, createOnly bool) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}

	// Write beside the destination so a failed write leaves the previous file intact.
	temp, err := os.CreateTemp(dir, ".profile-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	defer temp.Close()

	if _, err := temp.Write(data); err != nil {
		return err
	}
	if err := temp.Sync(); err != nil {
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	if createOnly {
		// Publish a complete first identity without overwriting a concurrent launch.
		return os.Link(temp.Name(), path)
	}
	return os.Rename(temp.Name(), path)
}
