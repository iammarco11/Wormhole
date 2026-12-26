package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type pairedPeer struct {
	Name      string `json:"name"`
	PublicKey string `json:"publicKey"`
	Endpoint  string `json:"endpoint,omitempty"`
}

func (peer pairedPeer) fingerprint() string {
	key, err := parseWireGuardKey(peer.PublicKey)
	if err != nil {
		return ""
	}
	return keyFingerprint(key)
}

// pairingRecord stays in Go. Wails only receives the public fingerprint and pairing views.
type pairingRecord struct {
	PrivateKey string      `json:"privateKey"`
	Peer       *pairedPeer `json:"peer,omitempty"`
}

func loadOrCreateIdentity(path string) (pairingRecord, wgtypes.Key, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return pairingRecord{}, wgtypes.Key{}, err
	}
	if err := restrictPairingDirectory(dir); err != nil {
		return pairingRecord{}, wgtypes.Key{}, err
	}
	record, publicKey, err := readPairingRecord(path)
	if !errors.Is(err, os.ErrNotExist) {
		return record, publicKey, err
	}

	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return pairingRecord{}, wgtypes.Key{}, err
	}
	record = pairingRecord{PrivateKey: key.String()}
	if err := writePairingRecord(path, record, true); err != nil {
		if errors.Is(err, os.ErrExist) {
			return readPairingRecord(path)
		}
		return pairingRecord{}, wgtypes.Key{}, err
	}
	return record, key.PublicKey(), nil
}

func readPairingRecord(path string) (pairingRecord, wgtypes.Key, error) {
	protected, err := os.ReadFile(path)
	if err != nil {
		return pairingRecord{}, wgtypes.Key{}, err
	}
	data, err := unprotectPairingData(protected)
	if err != nil {
		return pairingRecord{}, wgtypes.Key{}, err
	}
	defer clear(data)

	var record pairingRecord
	if err := json.Unmarshal(data, &record); err != nil {
		return pairingRecord{}, wgtypes.Key{}, errors.New("the local pairing file is invalid")
	}
	privateKey, err := parseWireGuardKey(record.PrivateKey)
	if err != nil {
		return pairingRecord{}, wgtypes.Key{}, errors.New("the local WireGuard identity is invalid")
	}
	publicKey := privateKey.PublicKey()
	if record.Peer != nil {
		key, err := parseWireGuardKey(record.Peer.PublicKey)
		if err != nil || key == publicKey {
			return pairingRecord{}, wgtypes.Key{}, errors.New("the saved peer has an invalid WireGuard public key")
		}
		profile, err := normalizeProfile(DeviceProfile{Name: record.Peer.Name, Endpoint: record.Peer.Endpoint})
		if err != nil {
			return pairingRecord{}, wgtypes.Key{}, errors.New("the saved peer profile is invalid")
		}
		record.Peer.Name = profile.Name
		record.Peer.Endpoint = profile.Endpoint
	}
	return record, publicKey, nil
}

func writePairingRecord(path string, record pairingRecord, createOnly bool) error {
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	defer clear(data)
	protected, err := protectPairingData(data)
	if err != nil {
		return err
	}
	return writeLocalFile(path, protected, createOnly)
}

func (s *Shell) savePeer(peer *pairedPeer) error {
	next := s.pairing
	next.Peer = peer
	if err := writePairingRecord(s.pairingPath, next, false); err != nil {
		return fmt.Errorf("save WireGuard pairing: %w", err)
	}
	s.pairing = next
	return nil
}

func parseWireGuardKey(encoded string) (wgtypes.Key, error) {
	key, err := wgtypes.ParseKey(encoded)
	if err != nil || key == (wgtypes.Key{}) || key.String() != encoded {
		return wgtypes.Key{}, errors.New("invalid WireGuard key")
	}
	return key, nil
}

func keyFingerprint(key wgtypes.Key) string {
	digest := sha256.Sum256(key[:])
	return hex.EncodeToString(digest[:16])
}
