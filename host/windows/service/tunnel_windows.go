package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/iammarco11/Wormhole/core/tunnel"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const serviceName = "WireGuardTunnel$" + tunnelName

type Tunnel struct{}

func (Tunnel) Status() (string, error) {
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
	case "starting", "stopping":
		return errors.New("wait for the WireGuard service to finish its current operation")
	}
	if err := saveTunnelConfig(configPath, keys); err != nil {
		return fmt.Errorf("save protected tunnel configuration: %w", err)
	}

	if err := startTunnel(executable, configPath, host); err != nil {
		return errors.Join(err, host.Stop())
	}
	return nil
}

func startTunnel(executable, configPath string, host Tunnel) error {
	if err := firewall(true); err != nil {
		return err
	}
	if err := runCommand(executable, "/installtunnelservice", configPath); err != nil {
		return fmt.Errorf("install WireGuard tunnel service: %w", err)
	}
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		status, err := host.Status()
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
	if err := stopTunnel(configPath, executable); err != nil {
		return err
	}
	removeErr := os.Remove(configPath)
	if errors.Is(removeErr, os.ErrNotExist) {
		removeErr = nil
	}
	return errors.Join(removeErr, firewall(false))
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

	// Disable startup before revocation so the old peer cannot return after a reboot.
	serviceConfig, err := service.Config()
	if err != nil {
		return err
	}
	serviceConfig.StartType = mgr.StartDisabled
	if err := service.UpdateConfig(serviceConfig); err != nil {
		return err
	}

	deadline := time.Now().Add(15 * time.Second)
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
	service, err := manager.OpenService(serviceName)
	if err != nil {
		return nil, err
	}
	serviceConfig, err := service.Config()
	if err == nil {
		args, parseErr := windows.DecomposeCommandLine(serviceConfig.BinaryPathName)
		if parseErr != nil || len(args) != 3 || args[1] != "/tunnelservice" ||
			!strings.EqualFold(args[0], executable) || !strings.EqualFold(args[2], configPath) {
			err = errors.New("the Windows service name is already in use by another tunnel")
		}
	}
	if err != nil {
		service.Close()
		return nil, err
	}
	return service, nil
}

func firewall(allow bool) error {
	const name = "Wormhole-V1-WireGuard-LAN"
	const stop = "$rule = Get-NetFirewallRule -Name '" + name + "' -ErrorAction SilentlyContinue; if ($rule) { $rule | Remove-NetFirewallRule }; "
	script := "$ErrorActionPreference = 'Stop'; " + stop
	if allow {
		script += fmt.Sprintf("New-NetFirewallRule -Name '%s' -DisplayName 'Wormhole WireGuard (local subnet)' -Direction Inbound -Action Allow -Protocol UDP -LocalPort %d -RemoteAddress LocalSubnet -Profile Any | Out-Null", name, tunnel.ListenPort)
	}
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	if err := runCommand(system+"\\WindowsPowerShell\\v1.0\\powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script); err != nil {
		return fmt.Errorf("update the Wormhole LAN firewall rule: %w", err)
	}
	return nil
}

func runCommand(name string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, name, args...)
	command.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return command.Run()
}
