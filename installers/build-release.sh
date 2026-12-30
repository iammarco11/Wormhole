#!/bin/sh
set -eu

project=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
output=${1:-"$project/bin/release"}

if [ "$(uname -s)" != Darwin ]; then
    echo "Building the macOS disk image requires a Mac with the Xcode command-line tools." >&2
    exit 1
fi

mkdir -p "$output"
output=$(CDPATH= cd -- "$output" && pwd)
stage=$(mktemp -d "${TMPDIR:-/tmp}/wormhole-release.XXXXXX")
trap 'rm -rf "$stage"' EXIT
cd "$project"

npm --prefix frontend run build
for arch in amd64 arm64; do
    case "$arch" in
        amd64) label=AMD64 ;;
        arm64) label=ARM64 ;;
    esac
    GOOS=windows GOARCH="$arch" CGO_ENABLED=0 go build -trimpath -ldflags=-H=windowsgui \
        -o "$stage/Wormhole-Host-Windows-$label.exe" .
done

for arch in amd64 arm64; do
    # Wails links against objects built for macOS 14.5.
    export MACOSX_DEPLOYMENT_TARGET=14.5
    GOOS=darwin GOARCH="$arch" CGO_ENABLED=1 go build -trimpath -ldflags=-extldflags=-mmacosx-version-min=14.5 \
        -o "$stage/client-$arch" .
    GOOS=darwin GOARCH="$arch" CGO_ENABLED=1 go build -trimpath -ldflags=-extldflags=-mmacosx-version-min=14.5 \
        -o "$stage/helper-$arch" ./client/macos/cmd/wormhole-client-tunnel
done

dmg_folder="$stage/disk"
app="$dmg_folder/Wormhole Client.app"
helper="$app/Contents/Helpers/wormhole-client-tunnel"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Helpers" "$app/Contents/Resources" "$app/Contents/Library/LaunchDaemons"
cp installers/macos/com.iammarco11.wormhole.tunnel.plist "$app/Contents/Library/LaunchDaemons/"
cp installers/macos/AppIcon.icns "$app/Contents/Resources/"
cp installers/macos/Info.plist "$app/Contents/Info.plist"
lipo -create "$stage/client-amd64" "$stage/client-arm64" -output "$app/Contents/MacOS/WormholeClient"
lipo -create "$stage/helper-amd64" "$stage/helper-arm64" -output "$helper"
chmod 755 "$app/Contents/MacOS/WormholeClient" "$helper"
if [ -n "${WORMHOLE_MAC_SIGN_IDENTITY:-}" ]; then
    codesign --force --options runtime --timestamp --sign "$WORMHOLE_MAC_SIGN_IDENTITY" "$helper"
    codesign --force --options runtime --timestamp --sign "$WORMHOLE_MAC_SIGN_IDENTITY" "$app"
else
    codesign --force --sign - "$helper"
    codesign --force --sign - "$app"
fi
codesign --verify --deep --strict "$app"

ln -s /Applications "$dmg_folder/Applications"
cp 'installers/macos/Getting Started.txt' "$dmg_folder/Getting Started.txt"
hdiutil create -fs HFS+ -format UDZO -volname "Wormhole Client" -srcfolder "$dmg_folder" \
    "$stage/Wormhole-Client-macOS-Universal.dmg"

for name in Wormhole-Host-Windows-AMD64.exe Wormhole-Host-Windows-ARM64.exe Wormhole-Client-macOS-Universal.dmg; do
    mv "$stage/$name" "$output/$name"
    printf '%s\n' "$output/$name"
done
