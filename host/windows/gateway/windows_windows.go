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

func RemoveNAT(ctx context.Context) error {
	script := `
if (Get-Command Get-NetNat -ErrorAction SilentlyContinue) {
    try {
        $networks = Get-NetNat -ErrorAction Stop
    } catch {
        if ($_.FullyQualifiedErrorId -like 'HRESULT 0x80041010,*') { return }
        throw
    }
    $networks | Where-Object { $_.Name -eq '` + natName + `' -and $_.InternalIPInterfaceAddressPrefix -eq '` + tunnel.GatewayPrefix + `' } |
        Remove-NetNat -Confirm:$false
}
`
	_, err := powerShell(ctx, script)
	return err
}

func WireGuardFirewall(ctx context.Context, executable string) error {
	const name = "Wormhole-V1-WireGuard-UDP"
	const oldName = "Wormhole-V1-WireGuard-LAN"
	script := `Get-NetFirewallRule -ErrorAction Stop | Where-Object { $_.Name -eq '` + name + `' -or $_.Name -eq '` + oldName + `' } | Remove-NetFirewallRule; `
	if executable != "" {
		script += fmt.Sprintf("New-NetFirewallRule -Name '%s' -DisplayName 'Wormhole WireGuard UDP' -Direction Inbound -Action Allow -Program '%s' -Protocol UDP -LocalPort %d -Profile Any | Out-Null",
			name, strings.ReplaceAll(executable, "'", "''"), tunnel.ListenPort)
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
	source := utf16.Encode([]rune("$ErrorActionPreference = 'Stop'; [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new(); try { & { " + script + "\n} } catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }"))
	encoded := make([]byte, 0, len(source)*2)
	for _, char := range source {
		encoded = binary.LittleEndian.AppendUint16(encoded, char)
	}
	command := exec.CommandContext(ctx, filepath.Join(system, "WindowsPowerShell", "v1.0", "powershell.exe"),
		"-NoProfile", "-NonInteractive", "-EncodedCommand", base64.StdEncoding.EncodeToString(encoded))
	command.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	output, err := command.Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			if message := strings.TrimSpace(string(exit.Stderr)); message != "" {
				return nil, errors.New(message)
			}
		}
		return nil, err
	}
	return output, nil
}
