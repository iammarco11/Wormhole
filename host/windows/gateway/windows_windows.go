package gateway

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"

	"github.com/iammarco11/Wormhole/core/tunnel"
	"golang.org/x/sys/windows"
)

const natName = "Wormhole-V1-IPv4-Gateway"

func EnsureNAT(ctx context.Context) error {
	const prefix = tunnel.GatewayPrefix
	script := `
if ((Get-Service -Name SharedAccess -ErrorAction SilentlyContinue).Status -eq 'Running') {
    throw 'Windows Internet Connection Sharing is running. Wormhole requires an independent WinNAT gateway.'
}
$existing = @(Get-NetNat)
if (@($existing | Where-Object { $_.Name -ne '` + natName + `' -or $_.InternalIPInterfaceAddressPrefix -ne '` + prefix + `' }).Count) {
    throw 'Another WinNAT network is configured. Wormhole cannot create a second gateway.'
}
if (!$existing.Count) {
    New-NetNat -Name '` + natName + `' -InternalIPInterfaceAddressPrefix '` + prefix + `' | Out-Null
}
`
	if _, err := powerShell(ctx, script); err != nil {
		return fmt.Errorf("configure the Windows WinNAT gateway: %w", err)
	}
	return nil
}

func RemoveNAT(ctx context.Context) error {
	script := `
if (Get-Command Get-NetNat -ErrorAction SilentlyContinue) {
    Get-NetNat | Where-Object { $_.Name -eq '` + natName + `' -and $_.InternalIPInterfaceAddressPrefix -eq '` + tunnel.GatewayPrefix + `' } |
        Remove-NetNat -Confirm:$false
}
`
	_, err := powerShell(ctx, script)
	return err
}

func Forward(ctx context.Context, enabled bool) error {
	mode := "Disabled"
	if enabled {
		mode = "Enabled"
	}
	script := `
$ip = @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object {
    $_.InterfaceAlias -eq '` + tunnel.WindowsAdapter + `' -and $_.IPAddress -eq '` + tunnel.HostAddress + `'
})
if ($ip.Count -eq 1) {
    Set-NetIPInterface -InterfaceIndex $ip[0].InterfaceIndex -AddressFamily IPv4 -PolicyStore ActiveStore -Forwarding ` + mode + `
} elseif ($ip.Count -gt 1 -or '` + mode + `' -eq 'Enabled') {
    throw 'The Wormhole WireGuard adapter is not ready.'
}
`
	_, err := powerShell(ctx, script)
	return err
}

func WireGuardFirewall(ctx context.Context, enabled bool) error {
	const name = "Wormhole-V1-WireGuard-UDP"
	const oldName = "Wormhole-V1-WireGuard-LAN"
	script := `Get-NetFirewallRule -ErrorAction Stop | Where-Object { $_.Name -eq '` + name + `' -or $_.Name -eq '` + oldName + `' } | Remove-NetFirewallRule; `
	if enabled {
		script += fmt.Sprintf("New-NetFirewallRule -Name '%s' -DisplayName 'Wormhole WireGuard UDP' -Direction Inbound -Action Allow -Protocol UDP -LocalPort %d -Profile Any | Out-Null", name, tunnel.ListenPort)
	}
	_, err := powerShell(ctx, script)
	return err
}

type Uplink struct {
	Local  netip.Addr
	Router netip.Addr
}

func FindUplink(ctx context.Context) (Uplink, error) {
	script := `
$route = @(Find-NetRoute -RemoteIPAddress '1.1.1.1')
$ip = ($route | Where-Object { $_.IPAddress } | Select-Object -First 1).IPAddress
$nextHop = ($route | Where-Object { $_.NextHop } | Select-Object -First 1).NextHop
@{ Local = [string]$ip; Router = [string]$nextHop } | ConvertTo-Json -Compress
`
	output, err := powerShell(ctx, script)
	if err != nil {
		return Uplink{}, err
	}
	var found struct{ Local, Router string }
	if err := json.Unmarshal(output, &found); err != nil {
		return Uplink{}, err
	}
	local, err := netip.ParseAddr(found.Local)
	if err != nil || !local.Is4() || local.IsLoopback() || local.IsUnspecified() || local.IsLinkLocalUnicast() ||
		netip.MustParsePrefix(tunnel.GatewayPrefix).Contains(local) {
		return Uplink{}, errors.New("no usable IPv4 Internet uplink")
	}
	router, _ := netip.ParseAddr(found.Router)
	return Uplink{Local: local, Router: router}, nil
}

func powerShell(ctx context.Context, script string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 18*time.Second)
	defer cancel()
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, err
	}
	source := utf16.Encode([]rune("$ErrorActionPreference = 'Stop'; [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new(); " + script))
	encoded := make([]byte, 0, len(source)*2)
	for _, char := range source {
		encoded = binary.LittleEndian.AppendUint16(encoded, char)
	}
	command := exec.CommandContext(ctx, filepath.Join(system, "WindowsPowerShell", "v1.0", "powershell.exe"),
		"-NoProfile", "-NonInteractive", "-EncodedCommand", base64.StdEncoding.EncodeToString(encoded))
	command.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	output, err := command.Output()
	if err != nil {
		// PowerShell emits structured CLIXML on stderr for encoded commands.
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			if message := powerShellError(exit.Stderr); message != "" {
				return nil, errors.New(message)
			}
		}
		return nil, err
	}
	return output, nil
}

func powerShellError(stderr []byte) string {
	for _, text := range []string{
		"Windows Internet Connection Sharing is running. Wormhole requires an independent WinNAT gateway.",
		"Another WinNAT network is configured. Wormhole cannot create a second gateway.",
		"The Wormhole WireGuard adapter is not ready.",
	} {
		if strings.Contains(string(stderr), text) {
			return text
		}
	}
	if strings.Contains(string(stderr), "CommandNotFoundException") {
		return "a required Windows networking command is unavailable on this system"
	}
	return ""
}
