# IWFCam JT-B9 RTSP Bridge V18

V18 keeps the V17 self-healing RTSP server and fixes the P2P reconnect path.

## What changed

The working iWFCam capture shows this order:

1. cloud preflight / REG / CONNECT
2. NAT punch
3. **relay bootstrap burst** (cmd0, 13, 14, 15/0, 15/2, 21)
4. direct `2TEG` hello
5. stage1 echo / stage2
6. stream commands

V15-V17 had intentionally disabled step 3. That can work in some camera states, but the
camera can later ignore every direct hello even though the official app still works.
V18 restores the relay bootstrap before direct P2P.

V18 also adds multi-path recovery while keeping the same UDP socket/NAT mapping:

- try LAN endpoint discovered by `1TEG` first
- if LAN does not answer, try `camPublic` returned by the cloud
- if both fail, refresh NAT punch + relay bootstrap and retry both
- once an endpoint answers stage1/stage2, it becomes the active endpoint for keepalives,
  ACKs, H264/audio and shutdown
- RTSP stays on the same port while P2P is renegotiated

## Build

```bash
chmod +x build.sh run.sh
./build.sh
```

## PM2

```bash
pm2 delete iwfcam-1
pm2 start ecosystem.config.cjs
pm2 save
pm2 logs iwfcam-1 --lines 100
```

## RTSP

```text
rtsp://192.168.1.12:7554/cam
```

## Expected V18 logs

A normal LAN recovery should contain lines like:

```text
CLOUD: relay bootstrap V18 ...
P2P[LAN]: tentando endpoint 192.168.2.3:xxxxx
P2P[LAN] RX: ... stage=1 counter=9
P2P[LAN]: stage2/counter=... => sessao estabelecida
P2P: handshake concluido; endpoint ativo=...
```

If LAN fails, V18 automatically continues with:

```text
P2P: LAN nao respondeu; fallback automatico para camPublic=...
P2P[PUBLIC]: ...
```
