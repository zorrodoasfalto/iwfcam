#!/usr/bin/env bash
set -euo pipefail

echo "Compilando IWFCam JT-B9 RTSP Bridge V19..."
go mod tidy
go build -trimpath -ldflags="-s -w" -o iwfcam-jtb9-v19 .
chmod +x iwfcam-jtb9-v19
echo "OK: ./iwfcam-jtb9-v19"
