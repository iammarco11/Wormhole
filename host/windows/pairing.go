package windows

import (
	"crypto/rand"
	"errors"
	"fmt"
	"strings"

	"github.com/iammarco11/Wormhole/core/config"
	"github.com/iammarco11/Wormhole/core/types"
	"github.com/iammarco11/Wormhole/pairing"
)

type Pairing struct {
	identity     *pairing.Identity
	invitationID string
	pendingPeer  pairing.Peer
}

func NewPairing(identity *pairing.Identity, state *types.WorkflowState) *Pairing {
	if peer := identity.Peer(); peer != nil {
		state.PeerApproval = types.PeerApproved
		state.Host = types.HostSession{PeerName: peer.Name, PeerFingerprint: peer.Fingerprint()}
	}
	return &Pairing{identity: identity}
}

func (host *Pairing) SetOpen(state *types.WorkflowState, enabled bool) {
	if enabled {
		if state.Hosting == types.HostingStopped {
			state.Hosting = types.HostingActive
			host.invitationID = rand.Text()
		}
		return
	}

	state.Hosting = types.HostingStopped
	host.invitationID = ""
	if state.PeerApproval == types.PeerPending {
		host.pendingPeer = pairing.Peer{}
		state.PeerApproval = types.PeerUnpaired
		state.Host = types.HostSession{}
	}
}

func (host *Pairing) CreateInvitation(state types.WorkflowState, profiles config.ProfileStore) (string, error) {
	if state.Hosting != types.HostingActive {
		return "", errors.New("open pairing on the host before copying an invitation")
	}
	profile, err := profiles.Load()
	if err != nil {
		return "", fmt.Errorf("load local profile: %w", err)
	}
	return (pairing.Invitation{
		ID: host.invitationID, HostName: profile.Name,
		Endpoint: profile.Endpoint, HostPublicKey: host.identity.PublicKey().String(),
	}).Code()
}

func (host *Pairing) ImportResponse(state *types.WorkflowState, code string) error {
	if state.Hosting != types.HostingActive {
		return errors.New("open pairing before importing a client response")
	}
	response, err := pairing.DecodeResponse(code)
	if err != nil {
		return err
	}
	publicKey := host.identity.PublicKey()
	if response.InvitationID != host.invitationID || response.HostPublicKey != publicKey.String() {
		return errors.New("this response belongs to a different host or pairing session. Copy a fresh invitation")
	}
	if state.PeerApproval != types.PeerUnpaired {
		return errors.New("resolve the pending request or revoke the approved client first")
	}
	key, err := pairing.ParseKey(response.ClientPublicKey)
	if err != nil || key == publicKey {
		return errors.New("the response has an invalid client public key")
	}
	name := strings.TrimSpace(response.ClientName)
	if name == "" {
		return errors.New("the response is missing a client name")
	}
	host.pendingPeer = pairing.Peer{Name: name, PublicKey: key.String()}
	state.Host = types.HostSession{PeerName: name, PeerFingerprint: pairing.KeyFingerprint(key)}
	state.PeerApproval = types.PeerPending
	return nil
}

func (host *Pairing) ReviewRequest(state *types.WorkflowState, approve bool) error {
	if state.PeerApproval != types.PeerPending {
		return errors.New("there is no pending pairing request")
	}
	if approve {
		if err := host.identity.SetPeer(&host.pendingPeer); err != nil {
			return err
		}
		state.PeerApproval = types.PeerApproved
	} else {
		state.PeerApproval = types.PeerUnpaired
		state.Host = types.HostSession{}
	}
	host.pendingPeer = pairing.Peer{}
	return nil
}

func (host *Pairing) RevokePeer(state *types.WorkflowState) error {
	if state.PeerApproval != types.PeerApproved {
		return errors.New("there is no approved client")
	}
	if err := host.identity.SetPeer(nil); err != nil {
		return err
	}
	state.PeerApproval = types.PeerUnpaired
	state.Host = types.HostSession{}
	host.invitationID = ""
	if state.Hosting == types.HostingActive {
		host.invitationID = rand.Text()
	}
	return nil
}
