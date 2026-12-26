package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

type DeviceProfile struct {
	Name     string `json:"name"`
	Endpoint string `json:"endpoint"`
}

func (s *Shell) loadProfile() (DeviceProfile, error) {
	content, err := os.ReadFile(s.profilePath)
	if errors.Is(err, os.ErrNotExist) {
		name := s.info.Platform + " " + strings.ToLower(s.info.Role)
		return DeviceProfile{Name: name}, nil
	}
	if err != nil {
		return DeviceProfile{}, err
	}

	var profile DeviceProfile
	if err := json.Unmarshal(content, &profile); err != nil {
		return DeviceProfile{}, err
	}
	return normalizeProfile(profile)
}

func (s *Shell) SaveProfile(profile DeviceProfile) (DeviceProfile, error) {
	profile, err := normalizeProfile(profile)
	if err != nil {
		return DeviceProfile{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if err := saveProfileFile(s.profilePath, profile); err != nil {
		return DeviceProfile{}, fmt.Errorf("save local profile: %w", err)
	}
	return profile, nil
}

func normalizeProfile(profile DeviceProfile) (DeviceProfile, error) {
	profile.Name = strings.TrimSpace(profile.Name)
	if profile.Name == "" {
		return DeviceProfile{}, errors.New("enter a device name")
	}

	profile.Endpoint = strings.TrimSpace(profile.Endpoint)
	if profile.Endpoint != "" {
		endpoint, err := netip.ParseAddrPort(profile.Endpoint)
		if err != nil || !endpoint.Addr().Is4() || endpoint.Port() == 0 {
			return DeviceProfile{}, errors.New("enter an IPv4 address and port, for example 203.0.113.10:51820")
		}
		profile.Endpoint = endpoint.String()
	}
	return profile, nil
}

func saveProfileFile(path string, profile DeviceProfile) error {
	data, err := json.MarshalIndent(profile, "", "  ")
	if err != nil {
		return err
	}
	return writeLocalFile(path, append(data, '\n'), false)
}

func writeLocalFile(path string, data []byte, createOnly bool) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}

	// Write beside the destination so a failed write leaves the last profile intact.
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
