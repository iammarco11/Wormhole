package connection

import (
	"errors"
	"fmt"

	"github.com/iammarco11/Wormhole/core/config"
	"github.com/iammarco11/Wormhole/core/types"
)

func ConnectDemo(state *types.WorkflowState, profiles config.ProfileStore, fail bool) error {
	if state.Client.HostName == "" {
		return errors.New("review and trust a host before connecting")
	}
	if state.Connection == types.ConnectionConnected {
		return errors.New("disconnect the current demo connection first")
	}

	profile, err := profiles.Load()
	if err != nil {
		return fmt.Errorf("load local profile: %w", err)
	}
	endpoint := profile.Endpoint
	if endpoint == "" {
		endpoint = state.Client.Endpoint
	}

	state.Demo = types.DemoConnection{Endpoint: endpoint}
	state.Connection = types.ConnectionConnected
	if err := simulateDemoDial(endpoint, fail); err != nil {
		state.Demo.Failure = err.Error()
		state.Connection = types.ConnectionFailed
	}
	return nil
}

func DisconnectDemo(state *types.WorkflowState) {
	state.Connection = types.ConnectionDisconnected
	state.Demo = types.DemoConnection{}
}

func simulateDemoDial(endpoint string, fail bool) error {
	switch {
	case endpoint == "":
		return errors.New("add an endpoint in the local profile")
	case fail:
		return errors.New("the simulated host did not respond")
	default:
		return nil
	}
}
