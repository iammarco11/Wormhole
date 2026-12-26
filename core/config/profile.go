package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"

	"github.com/iammarco11/Wormhole/core/types"
)

type ProfileStore struct {
	Path        string
	DefaultName string
}

func (store ProfileStore) Load() (types.DeviceProfile, error) {
	content, err := os.ReadFile(store.Path)
	if errors.Is(err, os.ErrNotExist) {
		return types.DeviceProfile{Name: store.DefaultName}, nil
	}
	if err != nil {
		return types.DeviceProfile{}, err
	}

	var profile types.DeviceProfile
	if err := json.Unmarshal(content, &profile); err != nil {
		return types.DeviceProfile{}, err
	}
	return NormalizeProfile(profile)
}

func (store ProfileStore) Save(profile types.DeviceProfile) (types.DeviceProfile, error) {
	profile, err := NormalizeProfile(profile)
	if err != nil {
		return types.DeviceProfile{}, err
	}

	if err := saveProfileFile(store.Path, profile); err != nil {
		return types.DeviceProfile{}, fmt.Errorf("save local profile: %w", err)
	}
	return profile, nil
}

func NormalizeProfile(profile types.DeviceProfile) (types.DeviceProfile, error) {
	profile.Name = strings.TrimSpace(profile.Name)
	if profile.Name == "" {
		return types.DeviceProfile{}, errors.New("enter a device name")
	}

	profile.Endpoint = strings.TrimSpace(profile.Endpoint)
	if profile.Endpoint != "" {
		endpoint, err := netip.ParseAddrPort(profile.Endpoint)
		if err != nil || !endpoint.Addr().Is4() || endpoint.Port() == 0 {
			return types.DeviceProfile{}, errors.New("enter an IPv4 address and port, for example 203.0.113.10:51820")
		}
		profile.Endpoint = endpoint.String()
	}
	return profile, nil
}

func saveProfileFile(path string, profile types.DeviceProfile) error {
	data, err := json.MarshalIndent(profile, "", "  ")
	if err != nil {
		return err
	}
	return WriteLocalFile(path, append(data, '\n'), false)
}
