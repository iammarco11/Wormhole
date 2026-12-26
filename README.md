# Wormhole

Wormhole is a self-hosted, peer-to-peer VPN project. The desktop shell opens as **Wormhole Host** on Windows and **Wormhole Client** on macOS. Both use the same React frontend and display the role returned by the Go backend through Wails.

## Run locally

Use Go 1.26 and Node.js 22.12 or newer. On macOS, install the Xcode command-line tools. On Windows, install the Microsoft Edge WebView2 Runtime if it is missing.

From the repository root on either OS:

```sh
npm --prefix frontend ci
npm --prefix frontend run build
go run .
```

The window displays its platform, role, and current workflow status. Use **Local profile** to save a device name and an optional IPv4 endpoint such as `203.0.113.10:51820`.

The app saves the profile under `~/Library/Application Support/Wormhole/client.json` on macOS and `%APPDATA%\Wormhole\host.json` on Windows. Workflow status starts fresh each time the app opens.

## WireGuard pairing

1. On Windows, select **Open pairing**, then **Copy invitation**. The invitation contains the saved host name, public key, and optional endpoint.
2. On macOS, paste it into **Host invitation** and select **Import invitation**. Compare the displayed fingerprint with **This device key fingerprint** on the host over a trusted channel. Select **Trust host key**, then **Copy response**.
3. On Windows, paste the response into **Pairing response** and select **Review response**. Compare the fingerprint with the one displayed on the client, then approve or decline the request. **Revoke client** removes the saved approval.

The private key stays in local pairing storage. On macOS the pairing directory and files use owner-only permissions. On Windows the pairing data is stored under `%LOCALAPPDATA%\Wormhole\pairing`, protected with Windows DPAPI and restricted to the current user and LocalSystem. The `wormhole-wg-v1` codes exchange public keys. The approved client and trusted host survive a restart. Open a fresh invitation to generate a new response after restarting.

## Windows host tunnel

Install the official [WireGuard for Windows](https://www.wireguard.com/install/) package and run Wormhole as administrator. Pair and approve a client, then select **Start hosting**. Wormhole registers an automatic WireGuard tunnel service with a machine-DPAPI-protected configuration. Hosting continues after the desktop window closes and resumes at boot. **Stop hosting** removes the service and its LAN UDP firewall rule. **Revoke client** stops hosting before deleting the approval.

The host listens on UDP 51820 for the local subnet. With both devices on the same LAN, put the Windows machine’s LAN address and port 51820 in the host profile. The tunnel addresses are `10.203.217.1` for the host and `10.203.217.2` for the client. This milestone enables the direct tunnel path; Internet forwarding and DNS are separate milestones.

## macOS client tunnel

Build and start the separate privileged helper as the macOS user who runs Wormhole:

```sh
go build -o bin/wormhole-client-tunnel ./client/macos/cmd/wormhole-client-tunnel
sudo ./bin/wormhole-client-tunnel
```

Keep that terminal open. Launch the desktop app as your normal user. After trusting the host key, select **Connect**. The app reports a connection once WireGuard has authenticated the host. Use **Disconnect** or close the app to release the tunnel. Press Ctrl-C in the helper terminal to stop the helper. The desktop connects to a per-user local socket and keeps the connection open while it owns the tunnel.

The invitation supplies the default endpoint. Save an **Endpoint override** in the local profile to use a different address for the next connection without changing the trusted key. Clearing the override restores the invitation endpoint. Only traffic to the host tunnel address is routed through the tunnel in this milestone. Default routes and DNS are unchanged.

Run `go test ./...` after building the frontend to check pairing, service orchestration, and a real WireGuard handshake and HTTP request between userspace peers.

## Repository layout

- `main.go` starts the Wails desktop app on both platforms and embeds the frontend.
- `desktop/` exposes the role workflows to Wails. `core/` holds shared profiles, workflow types, and tunnel settings.
- `pairing/` owns WireGuard identities, pairing codes, and saved peer authorization.
- `host/windows/` runs the host pairing flow. `client/macos/` runs the client pairing flow and the demo connection.
- `frontend/src/pages/` contains the host and client screens. Shared components and generated Wails bindings live under `frontend/src/components/` and `frontend/src/services/bindings/`.
- `tests/` exercises the full workflows across both roles. Package-level tests live with the code they cover.

## Regenerate the Go bindings

Build the frontend once so its embedded assets exist. After changing a bound Go method or type, regenerate the checked-in TypeScript bindings and rebuild the frontend.

```sh
go run github.com/wailsapp/wails/v3/cmd/wails3@v3.2.0 generate bindings -ts -i -noevents -names -d frontend/src/services/bindings
npm --prefix frontend run build
```
