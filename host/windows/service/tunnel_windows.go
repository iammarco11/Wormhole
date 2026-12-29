package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"time"

	"github.com/iammarco11/Wormhole/core/tunnel"
	"github.com/iammarco11/Wormhole/host/windows/gateway"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const serviceName = "WireGuardTunnel$" + tunnelName

type Tunnel struct{}

func (Tunnel) tunnelStatus() (string, error) {
	configPath, executable, err := servicePaths()
	if err != nil {
		return "", err
	}
	manager, err := connectManager()
	if err != nil {
		return "", err
	}
	defer manager.Disconnect()

	service, err := openTunnel(manager, configPath, executable)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return "stopped", nil
	}
	if errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
		return "stopping", nil
	}
	if err != nil {
		return "", err
	}
	defer service.Close()
	status, err := service.Query()
	if err != nil {
		return "", err
	}
	switch status.State {
	case svc.Running:
		return "running", nil
	case svc.StartPending:
		return "starting", nil
	case svc.StopPending:
		return "stopping", nil
	default:
		return "stopped", nil
	}
}

func (host Tunnel) Status() (string, error) {
	status, err := host.tunnelStatus()
	if err != nil || status == "starting" || status == "stopping" {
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
		if status == "stopped" {
			configPath, _, err := servicePaths()
			if err != nil {
				return "", err
			}
			return stoppedStatus(configPath)
		}
		return "gateway offline", nil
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
		if status != "running" {
			return "gateway offline", nil
		}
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
	configPath, executable, err := servicePaths()
	if err != nil {
		return err
	}
	if _, err := os.Stat(executable); errors.Is(err, os.ErrNotExist) {
		return errors.New("install WireGuard for Windows before starting the host tunnel")
	} else if err != nil {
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
		return errors.New("stop the existing WireGuard tunnel, then start hosting again")
	case cleanupPending:
		return errors.New("retry gateway cleanup before starting hosting again")
	case "starting", "stopping":
		return errors.New("wait for the WireGuard service to finish its current operation")
	}
	if err := saveTunnelConfig(configPath, keys); err != nil {
		return fmt.Errorf("save protected tunnel configuration: %w", err)
	}

	prepare := func() error {
		if err := gateway.InstallIsolation(); err != nil {
			return err
		}
		if err := gateway.EnsureNAT(context.Background()); err != nil {
			return err
		}
		if err := startTunnel(executable, configPath, host); err != nil {
			return err
		}
		if err := installGateway(); err != nil {
			report, _ := host.NetworkStatus()
			if report.Detail != "" {
				return fmt.Errorf("%w: %s", err, report.Detail)
			}
			return err
		}
		return nil
	}
	if err := prepare(); err != nil {
		return errors.Join(err, host.Stop())
	}
	return nil
}

func startTunnel(executable, configPath string, host Tunnel) error {
	if err := runCommand(executable, "/installtunnelservice", configPath); err != nil {
		return fmt.Errorf("install WireGuard tunnel service: %w", err)
	}
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		status, err := host.tunnelStatus()
		if err != nil {
			return err
		}
		if status == "running" {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return errors.New("the WireGuard tunnel service did not reach Running")
}

func (Tunnel) Stop() error {
	configPath, executable, err := servicePaths()
	if err != nil {
		return err
	}
	gatewayErr := stopGateway()
	tunnelErr := stopTunnel(configPath, executable)
	if tunnelErr != nil {
		return errors.Join(gatewayErr, tunnelErr)
	}
	if gatewayErr != nil {
		return gatewayErr
	}
	_, status, err := gatewayPaths()
	if err != nil {
		return err
	}
	cleanupErr := errors.Join(gateway.WireGuardFirewall(context.Background(), false),
		gateway.RemoveNAT(context.Background()), gateway.RemoveIsolation())
	return finishGatewayCleanup(configPath, status, cleanupErr)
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

func runCommand(name string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, name, args...)
	command.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return command.Run()
}
