package pairing

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/iammarco11/Wormhole/core/config"
	"github.com/iammarco11/Wormhole/core/types"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type Identity struct {
	path      string
	record    pairingRecord
	publicKey wgtypes.Key
}

func Open(path string) (*Identity, error) {
	record, publicKey, err := loadOrCreateIdentity(path)
	if err != nil {
		return nil, err
	}
	return &Identity{path: path, record: record, publicKey: publicKey}, nil
}

func (identity *Identity) PublicKey() wgtypes.Key {
	return identity.publicKey
}

// pairingRecord stays in Go. Wails only receives the public fingerprint and pairing views.
type pairingRecord struct {
	PrivateKey string `json:"privateKey"`
	Peer       *Peer  `json:"peer,omitempty"`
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
	privateKey, err := ParseKey(record.PrivateKey)
	if err != nil {
		return pairingRecord{}, wgtypes.Key{}, errors.New("the local WireGuard identity is invalid")
	}
	publicKey := privateKey.PublicKey()
	if record.Peer != nil {
		key, err := ParseKey(record.Peer.PublicKey)
		if err != nil || key == publicKey {
			return pairingRecord{}, wgtypes.Key{}, errors.New("the saved peer has an invalid WireGuard public key")
		}
		profile, err := config.NormalizeProfile(types.DeviceProfile{Name: record.Peer.Name, Endpoint: record.Peer.Endpoint})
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
	return config.WriteLocalFile(path, protected, createOnly)
}

func ParseKey(encoded string) (wgtypes.Key, error) {
	key, err := wgtypes.ParseKey(encoded)
	if err != nil || key == (wgtypes.Key{}) || key.String() != encoded {
		return wgtypes.Key{}, errors.New("invalid WireGuard key")
	}
	return key, nil
}

func KeyFingerprint(key wgtypes.Key) string {
	digest := sha256.Sum256(key[:])
	return hex.EncodeToString(digest[:16])
}
