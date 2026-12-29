package pairing

import (
	"errors"
	"fmt"

	"github.com/iammarco11/Wormhole/core/tunnel"
)

type Peer struct {
	Name      string `json:"name"`
	PublicKey string `json:"publicKey"`
	Endpoint  string `json:"endpoint,omitempty"`
}

func (peer Peer) Fingerprint() string {
	key, err := ParseKey(peer.PublicKey)
	if err != nil {
		return ""
	}
	return KeyFingerprint(key)
}

func (identity *Identity) Peer() *Peer {
	if identity.record.Peer == nil {
		return nil
	}
	peer := *identity.record.Peer
	return &peer
}

func (identity *Identity) SetPeer(peer *Peer) error {
	next := identity.record
	next.Peer = nil
	if peer != nil {
		savedPeer := *peer
		next.Peer = &savedPeer
	}
	if err := writePairingRecord(identity.path, next, false); err != nil {
		return fmt.Errorf("save WireGuard pairing: %w", err)
	}
	identity.record = next
	return nil
}

// TunnelKeys supplies the local identity and the explicitly approved or trusted peer.
func (identity *Identity) TunnelKeys() (tunnel.Keys, error) {
	if identity.record.Peer == nil {
		return tunnel.Keys{}, errors.New("approve or trust a peer before starting a tunnel")
	}
	private, err := ParseKey(identity.record.PrivateKey)
	if err != nil {
		return tunnel.Keys{}, err
	}
	peer, err := ParseKey(identity.record.Peer.PublicKey)
	if err != nil {
		return tunnel.Keys{}, err
	}
	return tunnel.Keys{Private: private, Peer: peer}, nil
}
