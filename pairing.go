package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const demoCodePrefix = "wormhole-demo-v1:"
const maxDemoCodeLength = 4096

type demoInvitation struct {
	ID       string `json:"id"`
	HostName string `json:"hostName"`
	Endpoint string `json:"endpoint,omitempty"`
}

type demoResponse struct {
	InvitationID string `json:"invitationId"`
	ClientName   string `json:"clientName"`
}

type ClientPairing struct {
	HostName string `json:"hostName"`
	Endpoint string `json:"endpoint"`
	Response string `json:"response"`
}

func (s *Shell) CreateDemoInvitation() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.info.Role != "Host" || s.workflow.Hosting != hostingActive {
		return "", errors.New("start demo hosting before copying an invitation")
	}
	profile, err := s.loadProfile()
	if err != nil {
		return "", fmt.Errorf("load local profile: %w", err)
	}
	return encodeDemoCode("invite", demoInvitation{
		ID:       s.workflow.Host.invitationID,
		HostName: profile.Name,
		Endpoint: profile.Endpoint,
	})
}

func (s *Shell) ImportDemoInvitation(code string) (WorkflowState, error) {
	if s.info.Role != "Client" {
		return WorkflowState{}, errors.New("import the invitation on the client")
	}
	var invitation demoInvitation
	if err := decodeDemoCode("invite", code, &invitation); err != nil {
		return WorkflowState{}, err
	}
	if strings.TrimSpace(invitation.ID) == "" {
		return WorkflowState{}, errors.New("the invitation is missing a hosting session")
	}
	host, err := normalizeProfile(DeviceProfile{Name: invitation.HostName, Endpoint: invitation.Endpoint})
	if err != nil {
		return WorkflowState{}, fmt.Errorf("invalid host profile in the invitation: %w", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.workflow.Connection == connectionConnected {
		return WorkflowState{}, errors.New("disconnect the demo connection before importing another host")
	}
	profile, err := s.loadProfile()
	if err != nil {
		return WorkflowState{}, fmt.Errorf("load local profile: %w", err)
	}
	response, err := encodeDemoCode("response", demoResponse{
		InvitationID: invitation.ID,
		ClientName:   profile.Name,
	})
	if err != nil {
		return WorkflowState{}, err
	}
	s.workflow.Client = ClientPairing{HostName: host.Name, Endpoint: host.Endpoint, Response: response}
	s.workflow.PeerApproval = peerPending
	s.workflow.Connection = connectionDisconnected
	s.workflow.Demo = DemoConnection{}
	return s.workflow, nil
}

func (s *Shell) ImportDemoResponse(code string) (WorkflowState, error) {
	return s.changeHost(func(state *WorkflowState) error {
		if state.Hosting != hostingActive {
			return errors.New("start demo hosting before importing a pairing response")
		}
		var response demoResponse
		if err := decodeDemoCode("response", code, &response); err != nil {
			return err
		}
		if response.InvitationID != state.Host.invitationID {
			return errors.New("this response belongs to a different hosting session. Copy a fresh invitation")
		}
		clientName := strings.TrimSpace(response.ClientName)
		if clientName == "" {
			return errors.New("the response is missing a client name")
		}
		return queuePairingRequest(state, clientName)
	})
}

func encodeDemoCode(kind string, payload any) (string, error) {
	data, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	code := demoCodePrefix + kind + ":" + base64.RawURLEncoding.EncodeToString(data)
	if len(code) > maxDemoCodeLength {
		return "", errors.New("the pairing code is too long. Shorten the device name")
	}
	return code, nil
}

func decodeDemoCode(kind, code string, payload any) error {
	code = strings.TrimSpace(code)
	if len(code) > maxDemoCodeLength {
		return errors.New("the pairing code is too long")
	}
	encoded, ok := strings.CutPrefix(code, demoCodePrefix+kind+":")
	if !ok {
		return fmt.Errorf("paste a Wormhole v1 %s code", kind)
	}
	data, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || json.Unmarshal(data, payload) != nil {
		return fmt.Errorf("the %s code is malformed", kind)
	}
	return nil
}
