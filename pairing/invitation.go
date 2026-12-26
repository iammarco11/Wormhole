package pairing

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

const pairingCodePrefix = "wormhole-wg-v1:"
const maxPairingCodeLength = 4096

type Invitation struct {
	ID            string `json:"id"`
	HostName      string `json:"hostName"`
	Endpoint      string `json:"endpoint,omitempty"`
	HostPublicKey string `json:"hostPublicKey"`
}

type Response struct {
	InvitationID    string `json:"invitationId"`
	HostPublicKey   string `json:"hostPublicKey"`
	ClientName      string `json:"clientName"`
	ClientPublicKey string `json:"clientPublicKey"`
}

func (invitation Invitation) Code() (string, error) {
	return encodePairingCode("invite", invitation)
}

func DecodeInvitation(code string) (Invitation, error) {
	var invitation Invitation
	err := decodePairingCode("invite", code, &invitation)
	return invitation, err
}

func (response Response) Code() (string, error) {
	return encodePairingCode("response", response)
}

func DecodeResponse(code string) (Response, error) {
	var response Response
	err := decodePairingCode("response", code, &response)
	return response, err
}

func encodePairingCode(kind string, payload any) (string, error) {
	data, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	code := pairingCodePrefix + kind + ":" + base64.RawURLEncoding.EncodeToString(data)
	if len(code) > maxPairingCodeLength {
		return "", errors.New("the pairing code is too long. Shorten the device name")
	}
	return code, nil
}

func decodePairingCode(kind, code string, payload any) error {
	code = strings.TrimSpace(code)
	if len(code) > maxPairingCodeLength {
		return errors.New("the pairing code is too long")
	}
	encoded, ok := strings.CutPrefix(code, pairingCodePrefix+kind+":")
	if !ok {
		return fmt.Errorf("paste a Wormhole WireGuard v1 %s code", kind)
	}
	data, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return fmt.Errorf("the %s code is malformed", kind)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(payload) != nil || decoder.Decode(new(any)) != io.EOF {
		return fmt.Errorf("the %s code is malformed", kind)
	}
	return nil
}
