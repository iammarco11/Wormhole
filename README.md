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

## Demo pairing

1. On Windows, start demo hosting and select **Copy invitation**. The invitation contains the saved host name and optional endpoint.
2. On macOS, paste it into **Host invitation**, select **Import invitation**, then **Copy response**.
3. On Windows, paste the response into **Pairing response** and select **Review response**. Approve or decline the request, or revoke the approved client later.

**Simulate request** creates a local request for testing the host on one machine. Demo codes are for manual exchange, and pairing state resets when the app exits.

## Demo connection

After importing a host invitation on macOS, select **Connect demo**, **Disconnect demo**, or **Simulate failure**. These controls simulate the outcome locally. Host approval stays on the host until a real tunnel can confirm it.

The invitation supplies the default endpoint. Save an **Endpoint override** in the local profile to use a different address for the next connection without changing the imported host. Clearing the override restores the invitation endpoint.

Run `go test ./...` after building the frontend to check platform roles, workflow startup, profile persistence, and demo host controls.

## Regenerate the Go bindings

Build the frontend once so its embedded assets exist. After changing a bound Go method or type, regenerate the checked-in TypeScript bindings and rebuild the frontend.

```sh
go run github.com/wailsapp/wails/v3/cmd/wails3@v3.2.0 generate bindings -ts -i -noevents -names
npm --prefix frontend run build
```
