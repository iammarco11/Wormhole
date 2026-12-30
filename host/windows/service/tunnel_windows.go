package service

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/iammarco11/Wormhole/core/tunnel"
	"github.com/iammarco11/Wormhole/host/windows/gateway"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const serviceName = "WireGuardTunnel$" + tunnelName

type Tunnel struct{}

func (Tunnel) Status() (string, error) {
	legacy, _, err := legacyPaths()
	if err != nil {
		return "", err
	}
	if status, err := stoppedStatus(legacy); status != "stopped" || err != nil {
		return status, err
	}
	executable, _, err := gatewayPaths()
	if err != nil {
		return "", err
	}
	manager, err := connectManager()
	if err != nil {
		return "", err
	}
	defer manager.Disconnect()
	service, err := openGateway(manager, executable)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		configPath, err := serviceConfigPath()
		if err != nil {
			return "", err
		}
		return stoppedStatus(configPath)
	}
	if errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
		return "stopping", nil
	}
	if err != nil {
		return "", err
	}
	defer service.Close()
	result, err := service.Query()
	if err != nil {
		return "", err
	}
	switch result.State {
	case svc.Running:
		return "running", nil
	case svc.StartPending:
		return "starting", nil
	case svc.StopPending:
		return "stopping", nil
	default:
		return "gateway offline", nil
	}
}

func (host Tunnel) Start(keys tunnel.Keys) error {
	configPath, err := serviceConfigPath()
	if err != nil {
		return err
	}

	status, err := host.Status()
	if err != nil {
		return err
	}
	switch status {
	case "running":
		return nil
	case "gateway offline":
		return errors.New("stop the existing Wormhole gateway, then start hosting again")
	case cleanupPending:
		return errors.New("retry gateway cleanup before starting hosting again")
	case "starting", "stopping":
		return errors.New("wait for the Wormhole gateway to finish its current operation")
	}
	if err := saveTunnelConfig(configPath, keys); err != nil {
		return fmt.Errorf("save protected tunnel configuration: %w", err)
	}

	if err := installGateway(); err != nil {
		if report, _ := host.NetworkStatus(); report.Detail != "" {
			err = fmt.Errorf("%w: %s", err, report.Detail)
		}
		return errors.Join(err, host.Stop())
	}
	return nil
}

func (Tunnel) Stop() error {
	configPath, err := serviceConfigPath()
	if err != nil {
		return err
	}
	legacy, executable, err := legacyPaths()
	if err != nil {
		return err
	}
	_, status, err := gatewayPaths()
	if err != nil {
		return err
	}
	if err := stopGateway(); err != nil {
		return err
	}
	if err := gateway.WireGuardFirewall(context.Background(), ""); err != nil {
		return err
	}
	// Older releases left WinNAT and WFP rules alongside their protected config.
	// A fresh installation never calls WinNAT.
	if legacyStatus, err := stoppedStatus(legacy); err != nil {
		return err
	} else if legacyStatus == cleanupPending {
		if err := stopTunnel(legacy, executable); err != nil {
			return err
		}
		if err := finishGatewayCleanup(legacy, status, errors.Join(
			gateway.RemoveNAT(context.Background()), gateway.RemoveIsolation(),
		)); err != nil {
			return err
		}
	}
	return finishGatewayCleanup(configPath, status, nil)
}

func stopTunnel(configPath, executable string) error {
	manager, err := connectManager()
	if err != nil {
		return err
	}
	defer manager.Disconnect()

	service, err := openTunnel(manager, configPath, executable)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil
	}
	if err != nil {
		return err
	}
	defer service.Close()

	return disableAndDelete(service)
}

func disableAndDelete(service *mgr.Service) error {
	// Disable startup before revocation so the old peer cannot return after a reboot.
	serviceConfig, err := service.Config()
	if err != nil {
		return err
	}
	serviceConfig.StartType = mgr.StartDisabled
	if err := service.UpdateConfig(serviceConfig); err != nil {
		return err
	}

	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) {
		status, err := service.Query()
		if err != nil {
			return err
		}
		switch status.State {
		case svc.Stopped:
			return service.Delete()
		case svc.Running, svc.Paused:
			if _, err := service.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
				return err
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	return errors.New("the WireGuard tunnel service did not stop")
}

func connectManager() (*mgr.Mgr, error) {
	manager, err := mgr.Connect()
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return nil, errors.New("run Wormhole as administrator to manage the Windows tunnel service")
	}
	return manager, err
}

func openTunnel(manager *mgr.Mgr, configPath, executable string) (*mgr.Service, error) {
	return openOwnedService(manager, serviceName, executable, "/tunnelservice", configPath)
}
