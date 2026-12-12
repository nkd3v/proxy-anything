#!/bin/sh
# Builds "dist/Proxy Anything.app". Needs Go and the Xcode Command Line Tools.
set -eu
cd "$(dirname "$0")"
export MACOSX_DEPLOYMENT_TARGET=13.0
arch=$(uname -m)
app="dist/Proxy Anything.app"
rm -rf build "$app"
mkdir -p build/AppIcon.iconset "$app/Contents/MacOS" "$app/Contents/Resources"

(cd engine && CGO_ENABLED=1 go build -trimpath -ldflags="-s -w" -o "../$app/Contents/MacOS/proxy-anything-engine" .)
swiftc -O -swift-version 5 -parse-as-library -target "$arch-apple-macos13.0" \
  -o "$app/Contents/MacOS/Proxy Anything" \
  app/Main.swift app/EngineLauncher.swift app/ControlSocket.swift app/Tunnel.swift app/ContentView.swift

swiftc -o build/make-icon app/make-icon.swift
build/make-icon build/AppIcon.iconset
iconutil -c icns -o "$app/Contents/Resources/AppIcon.icns" build/AppIcon.iconset
cp app/Info.plist "$app/Contents/Info.plist"
codesign --force --sign - "$app/Contents/MacOS/proxy-anything-engine"
codesign --force --sign - "$app"
echo "Built $app"
