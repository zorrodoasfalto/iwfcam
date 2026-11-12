#!/usr/bin/env bash
set -euo pipefail

exec ./iwfcam-jtb9-v19 \
  --ip 192.168.2.3 \
  --stream-port 0 \
  --local-port 36891 \
  --rtsp-port 7554 \
  --media-timeout 8 \
  --reconnect-delay 3 \
  --reconnect-max 60
