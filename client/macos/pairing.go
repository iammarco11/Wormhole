package macos

import (
	"errors"
	"fmt"
	"strings"

	"github.com/iammarco11/Wormhole/core/config"
	"github.com/iammarco11/Wormhole/core/types"
	"github.com/iammarco11/Wormhole/pairing"
)

type Pairing struct {
	identity          *pairing.Identity
	pendingInvitation pairing.Invitation
}

func NewPairing(identity *pairing.Identity, state *types.WorkflowState) *Pairing {
	if peer := identity.Peer(); peer != nil {
		state.PeerApproval = types.PeerTrusted
		state.Client = clientPairing(*peer, "")
	}
	return &Pairing{identity: identity}
}

func (client *Pairing) ImportInvitation(state *types.WorkflowState, code string) error {
	invitation, err := pairing.DecodeInvitation(code)
	if err != nil {
		return err
	}
	if strings.TrimSpace(invitation.ID) == "" {
		return errors.New("the invitation is missing a pairing session")
	}
	key, err := pairing.ParseKey(invitation.HostPublicKey)
	if err != nil || key == client.identity.PublicKey() {
		return errors.New("the invitation has an invalid host public key")
	}
	host, err := config.NormalizeProfile(types.DeviceProfile{Name: invitation.HostName, Endpoint: invitation.Endpoint})
	if err != nil {
		return fmt.Errorf("invalid host profile in the invitation: %w", err)
	}
	invitation.HostName = host.Name
	invitation.Endpoint = host.Endpoint

	if types.ConnectionActive(state.Connection) {
		return errors.New("disconnect or cancel the connection before importing another invitation")
	}
	if peer := client.identity.Peer(); peer != nil && peer.PublicKey != invitation.HostPublicKey {
		return errors.New("forget the saved host before trusting a different key")
	}
	client.pendingInvitation = invitation
	state.Client.Review = types.HostKeyReview{Name: host.Name, Fingerprint: pairing.KeyFingerprint(key)}
	return nil
}

func (client *Pairing) ReviewHostKey(state *types.WorkflowState, profiles config.ProfileStore, trust bool) error {
	invitation := client.pendingInvitation
	if invitation.ID == "" {
		return errors.New("there is no host key to review")
	}
	if !trust {
		client.pendingInvitation = pairing.Invitation{}
		state.Client.Review = types.HostKeyReview{}
		return nil
	}
	if types.ConnectionActive(state.Connection) {
		return errors.New("disconnect or cancel the connection before trusting a host invitation")
	}
	profile, err := profiles.Load()
	if err != nil {
		return fmt.Errorf("load local profile: %w", err)
	}
	response, err := (pairing.Response{
		InvitationID: invitation.ID, HostPublicKey: invitation.HostPublicKey,
		ClientName: profile.Name, ClientPublicKey: client.identity.PublicKey().String(),
	}).Code()
	if err != nil {
		return err
	}
	peer := pairing.Peer{Name: invitation.HostName, PublicKey: invitation.HostPublicKey, Endpoint: invitation.Endpoint}
	if err := client.identity.SetPeer(&peer); err != nil {
		return err
	}
	client.pendingInvitation = pairing.Invitation{}
	state.PeerApproval = types.PeerTrusted
	state.Client = clientPairing(peer, response)
	state.Connection = types.ConnectionDisconnected
	state.Tunnel = types.ClientTunnel{}
	return nil
}

func (client *Pairing) ForgetHost(state *types.WorkflowState) error {
	if types.ConnectionActive(state.Connection) {
		return errors.New("disconnect or cancel the connection before forgetting the host")
	}
	if err := client.identity.SetPeer(nil); err != nil {
		return err
	}
	client.pendingInvitation = pairing.Invitation{}
	state.PeerApproval = types.PeerUnpaired
	state.Client = types.ClientPairing{}
	state.Connection = types.ConnectionDisconnected
	state.Tunnel = types.ClientTunnel{}
	return nil
}

func clientPairing(peer pairing.Peer, response string) types.ClientPairing {
	return types.ClientPairing{
		HostName: peer.Name, Endpoint: peer.Endpoint,
		HostFingerprint: peer.Fingerprint(), Response: response,
	}
}
