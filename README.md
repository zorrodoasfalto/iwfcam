# IWFCam JT-B9 RTSP Bridge V19

V19 keeps the V18 protocol flow and makes recovery faster, quieter and easier to diagnose.

## What changed in V19

- **Continuous RTP across reconnects.** The RTP encoders and clocks are created once per
  process, so RTSP clients keep the same SSRC, sequence numbers and a monotonic timestamp
  while the camera session is renegotiated. Audio timestamps follow the same clock.
- **Faster recovery.** `--media-timeout` now defaults to 8s (was 15s) and the cloud setup
  stops waiting as soon as the authoritative server has answered (~2s instead of ~4.5s).
  A single drop costs about 13s without video instead of about 22s.
- **Backoff.** The retry delay starts at `--reconnect-delay` and doubles after each failed
  or short session, up to `--reconnect-max` (60s). A session that published H264 for 60s
  resets it. This stops the bridge from registering in the cloud every few seconds during
  a long outage, and from fighting forever with another client that takes the camera.
- **Watchdog cannot be starved.** The H264 timeout is checked on every loop iteration, not
  only when the socket is idle or a video packet arrives.
- **Cloud relay visibility.** Media that the camera pushes through the vendor cloud relay
  is counted and shown in `STATUS` and in the per-session summary.
- **Quiet logs.** Per-packet lines and hex dumps only appear with `--debug`. A normal
  reconnect logs about a dozen lines.
- **Cloud session validation.** A session packet is only accepted if it is for this camera
  ID and has a plausible public endpoint; a preflight session must also echo our client ID.
  A bogus reply now fails fast with `sem sessao cloud valida` instead of costing a full
  handshake cycle.
- **Cloud server discovery.** A camera can move to another vendor cloud server when it
  reboots, and each server assigns its own client ID. Every session now asks all cloud
  servers (from a throwaway socket) which one serves the camera: that server answers the
  registration with a short reply carrying the client ID it assigned; the others answer
  with a zeroed reply or a bogus session. The bridge then uses that client ID, and logs
  `CLOUD: camera atendida por <server> com clientID=...` whenever it changes.
- **`--client-id`.** Only a fallback now, used when discovery fails. The cloud client ID is a flag (default: the ID captured from the app).
  The cloud rejects IDs it does not know, so only a real ID from another app account works.

The camera serves one session per client ID: whoever connects last takes the stream. Do not
run a second bridge or open the app with the same account while recording.

`STATUS` line, every 10s:

```text
STATUS: 25.0 fps; quadros=250 incompletos=0 audio=80; relay nuvem=0 pkts/0 KB; outros=2; ultimo H264 ha 0s
```

Install log rotation once on the server:

```bash
pm2 install pm2-logrotate
```

## What changed in V18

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

## Expected logs

A normal LAN recovery should contain lines like:

```text
CLOUD: cmd6 recebido; relay bootstrap enviado antes do P2P direto (relayID=...)
P2P[LAN]: tentando endpoint 192.168.2.3:xxxxx
P2P[LAN]: stage2/counter=... => sessao estabelecida
P2P: handshake concluido; endpoint ativo=...
MEDIA: primeiro H264 publicado ...
```

If LAN fails, the bridge automatically continues with:

```text
P2P: LAN nao respondeu; fallback automatico para camPublic=...
P2P[PUBLIC]: ...
```
