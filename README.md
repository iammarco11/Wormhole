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

## Windows Internet gateway

Run the Wormhole Windows executable as administrator. Pair and approve a client, then select **Start hosting**. Wormhole bundles its WireGuard engine and installs its own gateway service. The service can start at boot and keeps hosting after the app closes.

The gateway forwards IPv4 TCP and UDP to Internet destinations through Windows sockets. It blocks private and directly connected destinations, including the host, and the router's known public aliases. Ping and other IP protocols are outside this gateway's supported traffic. **Stop hosting** retires the service and its firewall rule. **Revoke client** stops hosting before deleting approval.

If upgrading from a build that used WinNAT, select **Retry cleanup** once if prompted. This removes the previous Wormhole gateway before starting the bundled gateway.

### Connect from another network

The host listens on UDP 51820. On the same LAN, use the **LAN endpoint** shown in the host app. For a remote connection, the gateway tries PCP, NAT-PMP, and UPnP on its default router. It renews short UDP leases while hosting and attempts to release its lease on stop. It queries ipify over HTTPS for the public IPv4. You can enter the public IP manually if the lookup is unavailable.

Use the **Public endpoint** shown by the host in its profile or the client's endpoint override. If automatic port mapping fails, forward external UDP 51820 to the Windows LAN endpoint at the router. If you choose a different external port, use that port in the public endpoint. A router WAN address behind upstream NAT or CGNAT may prevent inbound traffic. Check upstream forwarding or ask the ISP about public IPv4. Test the public endpoint from a different network and confirm a WireGuard handshake. A router mapping alone does not establish reachability.

## macOS full tunnel

Copy Wormhole Client from the disk image into **Applications**, then open it and select **Enable VPN**. In System Settings, approve Wormhole's background service with an administrator account. Return to Wormhole, import and trust the host invitation, and select **Connect** after the host approves you. macOS starts the approved helper when needed, including after a reboot.

The invitation supplies the default endpoint. Save an **Endpoint override** to use a different address or port without changing the trusted host key.

After **Connect**, the helper keeps the WireGuard endpoint on the existing network, routes IPv4 Internet traffic through the tunnel, sets temporary IPv4 DNS resolvers, and blocks off-tunnel traffic and non-loopback IPv6 with a macOS packet filter anchor. Connecting clears existing IPv6 packet filter states. The helper requires the standard macOS `com.apple/*` PF anchor and refuses to replace conflicting routes. **Connected** requires an authenticated handshake and a DNS response through the gateway. On disconnect, app exit, or repeated gateway health-check failure, Wormhole releases its temporary routes, DNS, and packet filter state. The app reports a failed or unconfirmed cleanup.

On connection failure, macOS restores local Internet access before retrying. Wormhole makes up to eight automatic retries, waiting 1, 2, 4, 8, 16, 30, 30, and 30 seconds before the respective attempts. Each attempt has a 45-second deadline and can take up to five extra seconds to confirm cleanup. **Cancel connection** stops waiting or cancels the current attempt. **Retry connection** starts a new sequence. An unconfirmed cleanup stops automatic retries.

Run `go test ./...` after building the frontend. The automated walkthrough checks a real WireGuard handshake and an HTTP request outside the tunnel subnet using userspace peers. Native verification requires a Windows host for service, forwarding, and firewall tests, and administrator access on macOS for route, DNS, and PF tests. Test a remote connection across two networks and compare the client's public IPv4 with the Windows host's.

## Build release packages

On a Mac with Go, Node.js, and the Xcode command-line tools, run:

```sh
npm --prefix frontend ci
./installers/build-release.sh
```

The files are written to `bin/release/`. The two standalone Windows EXEs target AMD64 and ARM64 and include the gateway. Run the host as administrator. The universal macOS disk image contains the app and privileged helper for Intel and Apple Silicon, with a minimum target of macOS 14.5. The app is ad-hoc signed for personal-use testing. Set `WORMHOLE_MAC_SIGN_IDENTITY` to a Developer ID Application identity to sign the app and helper for notarization.

### Verify the macOS setup

From a fresh macOS account, open the downloaded disk image and copy the app into **Applications**. Select **Enable VPN** and confirm **Connect** becomes available after approving the helper. Connect and disconnect, restart the Mac and reconnect, then disable the background service in System Settings and confirm re-approval restores access.

### Verify a Windows package

On clean Windows 11 Home and Pro systems, run the matching EXE as administrator. Pair the Mac and start hosting. Confirm the Mac can resolve DNS and browse through the tunnel, and its public IPv4 matches the host's. Use a reachable UDP endpoint if the devices are on different networks. Verify host and LAN destinations remain blocked, then revoke the client while traffic is active and confirm the service stops and the client can no longer pass traffic.

## Repository layout

- `main.go` starts the Wails desktop app on both platforms and embeds the frontend.
- `desktop/` exposes the role workflows to Wails. `core/` holds shared profiles, workflow types, and tunnel settings.
- `pairing/` owns WireGuard identities, pairing codes, and saved peer authorization.
- `host/windows/` holds the WireGuard service and IPv4 gateway. `client/macos/` holds pairing, the privileged tunnel helper, and routing policy.
- `networking/` discovers the public address and manages UDP leases. `diagnostics/` turns routing and mapping results into connection guidance.
- `frontend/src/pages/` contains the host and client screens. Shared components and generated Wails bindings live under `frontend/src/components/` and `frontend/src/services/bindings/`.
- `tests/` exercises the full workflows across both roles. Package-level tests live with the code they cover.

## Regenerate the Go bindings

Build the frontend once so its embedded assets exist. After changing a bound Go method or type, regenerate the checked-in TypeScript bindings and rebuild the frontend.

```sh
go run github.com/wailsapp/wails/v3/cmd/wails3@v3.2.0 generate bindings -ts -i -noevents -names -d frontend/src/services/bindings
npm --prefix frontend run build
```
