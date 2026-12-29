package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/iammarco11/Wormhole/core/config"
	"github.com/iammarco11/Wormhole/core/tunnel"
	"github.com/iammarco11/Wormhole/core/types"
	"github.com/iammarco11/Wormhole/diagnostics"
	"github.com/iammarco11/Wormhole/host/windows/gateway"
	"github.com/iammarco11/Wormhole/networking/discovery"
	"github.com/iammarco11/Wormhole/networking/portmapping"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const gatewayName = "WormholeV1Gateway"
const GatewayFlag = "--wormhole-gateway-service"

func gatewayPaths() (executable, status string, err error) {
	conf, _, err := servicePaths()
	if err != nil {
		return "", "", err
	}
	dir := filepath.Dir(conf)
	return filepath.Join(dir, "wormhole-gateway.exe"), filepath.Join(dir, "network-status.json"), nil
}

func RunGatewayService() error {
	_, path, err := gatewayPaths()
	if err != nil {
		return err
	}
	return svc.Run(gatewayName, &gatewayHandler{statusPath: path})
}

type gatewayHandler struct {
	statusPath string
	lastReport types.HostNetwork
}

func (handler *gatewayHandler) Execute(_ []string, requests <-chan svc.ChangeRequest, statuses chan<- svc.Status) (bool, uint32) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	status := svc.Status{State: svc.StartPending, WaitHint: 45000, CheckPoint: 1}
	statuses <- status
	ready := make(chan error, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := handler.run(ctx, ready); err != nil {
			handler.publish(types.HostNetwork{Detail: err.Error()})
		}
	}()

	cancelService := func() (bool, uint32) {
		statuses <- svc.Status{State: svc.StopPending, WaitHint: 40000, CheckPoint: 1}
		cancel()
		<-done
		return false, 0
	}
	for {
		select {
		case err := <-ready:
			if err != nil {
				<-done
				return true, 1
			}
			status = svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
			statuses <- status
		case <-done:
			return true, 1
		case request, ok := <-requests:
			if !ok {
				return cancelService()
			}
			switch request.Cmd {
			case svc.Interrogate:
				statuses <- status
			case svc.Stop, svc.Shutdown:
				return cancelService()
			}
		}
	}
}

func (handler *gatewayHandler) run(ctx context.Context, ready chan<- error) error {
	handler.publish(types.HostNetwork{Detail: "Starting Windows forwarding and isolation…"})
	prepare := func() error {
		if err := gateway.InstallIsolation(); err != nil {
			return err
		}
		if err := gateway.EnsureNAT(ctx); err != nil {
			return err
		}
		if err := gateway.Forward(ctx, true); err != nil {
			return fmt.Errorf("enable forwarding on the WireGuard adapter: %w", err)
		}
		return gateway.WireGuardFirewall(ctx, true)
	}
	defer func() {
		// Leave the persistent isolation rules installed until the WireGuard service stops.
		_ = gateway.Forward(context.Background(), false)
		_ = gateway.WireGuardFirewall(context.Background(), false)
	}()

	if err := prepare(); err != nil {
		ready <- err
		return err
	}
	handler.publish(types.HostNetwork{Detail: "Checking the Internet uplink and router port mapping…"})
	ready <- nil
	return handler.watchUplink(ctx)
}

func (handler *gatewayHandler) watchUplink(ctx context.Context) error {
	var current gateway.Uplink
	var lease *portmapping.Lease
	var renewAt time.Time
	var latestLookup time.Time
	var public netip.Addr
	closeLease := func() {
		if lease != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = lease.Close(ctx)
			cancel()
			lease = nil
		}
	}
	defer closeLease()
	for ctx.Err() == nil {
		status, err := (Tunnel{}).tunnelStatus()
		if err != nil || status != "running" {
			return errors.New("the WireGuard service is no longer running. The gateway stopped")
		}
		uplink, err := gateway.FindUplink(ctx)
		if err != nil {
			uplink = gateway.Uplink{}
		}
		now := time.Now()
		if current != uplink {
			closeLease()
			current, latestLookup, renewAt = uplink, time.Time{}, time.Time{}
			public = netip.Addr{}
			if err := gateway.InstallIsolation(); err != nil {
				return err
			}
		}
		if uplink.Local.IsValid() && now.Sub(latestLookup) >= time.Minute {
			public, _ = discovery.PublicIPv4(ctx, uplink.Local)
			latestLookup = now
		}
		if public.IsValid() && public == uplink.Local {
			closeLease()
		}
		if uplink.Router.IsValid() && !uplink.Router.IsUnspecified() && public != uplink.Local && !now.Before(renewAt) {
			if lease == nil {
				lease, _ = portmapping.Open(ctx, uplink.Local, uplink.Router, tunnel.ListenPort)
			} else if err := lease.Renew(ctx); err != nil {
				closeLease()
			}
			if lease != nil {
				renewAt = now.Add(lease.Lifetime / 2)
			} else {
				renewAt = now.Add(30 * time.Second)
			}
		}
		var mapping string
		var external netip.AddrPort
		if lease != nil {
			mapping, external = lease.Protocol, lease.External
		}
		handler.publish(diagnostics.Endpoint(uplink.Local, uplink.Router, public, mapping, external))

		timer := time.NewTimer(5 * time.Second)
		select {
		case <-ctx.Done():
		case <-timer.C:
		}
		timer.Stop()
	}
	return nil
}

func (handler *gatewayHandler) publish(report types.HostNetwork) {
	if handler.lastReport == report {
		return
	}
	data, err := json.Marshal(report)
	if err == nil && config.WriteLocalFile(handler.statusPath, data, false) == nil {
		handler.lastReport = report
	}
}

func (Tunnel) NetworkStatus() (types.HostNetwork, error) {
	_, path, err := gatewayPaths()
	if err != nil {
		return types.HostNetwork{}, err
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return types.HostNetwork{}, nil
	}
	if err != nil {
		return types.HostNetwork{}, err
	}
	var report types.HostNetwork
	err = json.Unmarshal(data, &report)
	return report, err
}

func installGateway() error {
	executable, _, err := gatewayPaths()
	if err != nil {
		return err
	}
	manager, err := connectManager()
	if err != nil {
		return err
	}
	defer manager.Disconnect()
	existing, err := openGateway(manager, executable)
	if err == nil {
		existing.Close()
		return errors.New("stop the existing Wormhole gateway before starting again")
	}
	if !errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return err
	}
	current, err := os.Executable()
	if err != nil {
		return err
	}
	data, err := os.ReadFile(current)
	if err != nil {
		return err
	}
	if err := config.WriteLocalFile(executable, data, false); err != nil {
		return fmt.Errorf("install the Wormhole gateway executable under Program Files: %w", err)
	}

	service, err := manager.CreateService(gatewayName, executable, mgr.Config{
		ServiceType: windows.SERVICE_WIN32_OWN_PROCESS, StartType: mgr.StartAutomatic,
		ErrorControl: mgr.ErrorNormal, DisplayName: "Wormhole IPv4 Gateway",
		Dependencies: []string{serviceName, "BFE"},
	}, GatewayFlag)
	if err != nil {
		return err
	}
	defer service.Close()
	if err := service.Start(); err != nil {
		return err
	}
	return waitService(service, svc.Running, 50*time.Second)
}

func stopGateway() error {
	executable, _, err := gatewayPaths()
	if err != nil {
		return err
	}
	manager, err := connectManager()
	if err != nil {
		return err
	}
	defer manager.Disconnect()
	service, err := openGateway(manager, executable)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil
	}
	if err != nil {
		return err
	}
	defer service.Close()
	return disableAndDelete(service)
}

func openGateway(manager *mgr.Mgr, executable string) (*mgr.Service, error) {
	return openOwnedService(manager, gatewayName, executable, GatewayFlag)
}

func waitService(service *mgr.Service, target svc.State, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		result, err := service.Query()
		if err != nil {
			return err
		}
		if result.State == target {
			return nil
		}
		if target == svc.Running && result.State == svc.Stopped {
			return errors.New("the Wormhole gateway service stopped during startup")
		}
		time.Sleep(200 * time.Millisecond)
	}
	return errors.New("the Windows service did not reach the requested state")
}

func openOwnedService(manager *mgr.Mgr, name string, cmdline ...string) (*mgr.Service, error) {
	service, err := manager.OpenService(name)
	if err != nil {
		return nil, err
	}
	serviceConfig, err := service.Config()
	if err == nil {
		args, parseErr := windows.DecomposeCommandLine(serviceConfig.BinaryPathName)
		if parseErr != nil || len(args) != len(cmdline) {
			err = errors.New("the Windows service name is already in use")
		} else {
			for i, arg := range args {
				if !strings.EqualFold(arg, cmdline[i]) {
					err = errors.New("the Windows service name is already in use")
					break
				}
			}
		}
	}
	if err != nil {
		service.Close()
		return nil, err
	}
	return service, nil
}
