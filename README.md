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

The window should display its platform, its role, and **Go backend responding**. Run `go test ./...` after building the frontend to check the platform-to-role mapping.

## Regenerate the Go bindings

Build the frontend once so its embedded assets exist. After changing a bound Go method or type, regenerate the checked-in TypeScript bindings and rebuild the frontend.

```sh
go run github.com/wailsapp/wails/v3/cmd/wails3@v3.2.0 generate bindings -ts -i -noevents -names
npm --prefix frontend run build
```
