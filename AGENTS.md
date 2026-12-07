# AGENTS.md

## captured (../captured/)

Capture and encode in one process. The agent spawns it per stream (and briefly for display listing). See `../captured/README.md` for the full protocol.

- **Control**: JSON-RPC 2.0 lines on captured's stdin/stdout. Methods `list`, `get`, `set`, `start`, `stop`, plus a `stopped` notification. Properties are generic keys like `video.bitrate`, `video.codec`, `video.encoder`, `stats.encode_avg_ms`.
- **Media**: encoded records on fd 3 (an inherited handle passed with `--media fd:<handle>` on Windows): `[u32 BE len][u8 type][u8 flags][u16 0][u64 BE pts µs][payload]`. Type 0 is one access unit (flag bit 0 keyframe), type 2 is a format JSON.
- **Build**: cgo with libavcodec/libavutil/libswscale dev packages. `kms_nvidia` needs `setcap cap_sys_admin+ep` on the binary.

## agent (this dir)

Spawns captured, forwards its encoded access units over an encrypted WebSocket control transport, and opportunistically upgrades that session to WebTransport/QUIC when the browser and network support it.

### Ports

| Port | Transport | Purpose |
|------|-----------|---------|
| 52020 | UDP | WebTransport upgrade endpoint — `/wt` for JSON control + uni-stream media (QUIC over UDP) |
| 52021 | TCP | Plaintext pairing/API endpoint plus encrypted WebSocket `/ws` for self-signed agents |
| 52022 | TCP | HTTPS web UI, pairing API and encrypted WebSocket `/ws` (the WSS path for CA-trusted agents) |

### Protocol

**Initial endpoint**: `ws://<server>:52021/ws` for a self-signed agent, or `wss://<server>:52022/ws` when the agent has a CA-trusted certificate.

The plaintext WebSocket is not plaintext application data: after pairing, client and agent use the pairing-derived HKDF key to perform a nonce-bound handshake and seal every binary WebSocket message with AES-256-GCM. Frame types inside the encrypted envelope are control JSON or binary video. A browser page served over HTTPS cannot use the plaintext `ws://` fallback because of mixed-content rules; that path is for the desktop app or an HTTP-served client.

When the encrypted WebSocket session is established, the agent returns WebTransport upgrade metadata including a single-use ticket and, for self-signed certificates, the current certificate hash. If browser WebTransport and UDP are available, the client opens `https://<server>:52020/wt?ticket=<ticket>`, pins the hash for a self-signed cert, and retires the WebSocket before streaming. If the upgrade fails, the already-established encrypted WebSocket remains the transport.

Each client then has one logical session with:
- one control channel for JSON messages (a WebTransport bidirectional stream, or encrypted WebSocket control frames)
- one video channel (a WebTransport server-initiated unidirectional stream, or encrypted WebSocket video frames)

JSON control messages (bidirectional stream):
```json
{"type":"list-displays"} → {"type":"displays","displays":[...]}
{"type":"start","display_id":0,"fps":60} → {"type":"started","width":1920,"height":1080,"codec":"h264"}
{"type":"stop"} → {"type":"stopped"}
{"type":"stream-ended"}  // sent to the other subscribers when the owner stops or leaves
{"type":"fingerprint-refresh","algorithm":"sha-256","fingerprint":"<hex>"}  // sent on cert rotation
```

Video records use one record per access unit. On WebTransport they are written to the video unidirectional stream; on WebSocket the same record bytes are the payload of encrypted video frames:

| Bytes | Description |
|-------|-------------|
| 1 | Flags; bit 0 is set when the access unit contains an IDR NAL |
| 8 | Timestamp in milliseconds since the stream started, big-endian uint64 |
| 4 | Access-unit payload length, big-endian uint32 |
| N | Annex B access unit payload, including start codes |

The client may receive records split across reads and must parse each complete
record before decoding it.

`start` also accepts optional `codec` and `bitrate`.

On connect the agent pushes an **unsolicited `displays`** before the client asks
for anything. Clients must tolerate `displays` arriving unprompted.

Unrecognized message types are answered with
`{"type":"error","message":"unknown type: <t>"}`. There is no `ping` handler.

Only the active stream owner can inject input; other viewers' input is ignored.
Input events are not logged. Enable/disable host injection with `--input on|off`
(default `on`). Unavailable injection returns one error per session on first input.
Linux needs an authorized `DISPLAY`, libX11 and libXtst (XTEST); macOS needs
Accessibility permission. Held keys/buttons are released when the stream ends.

Windows relative pointer movement is sent as an absolute `SendInput` move from
the current cursor position, so it is pixel-exact and host pointer speed and
acceleration do not apply. Programs that read raw relative mouse input (some
games) see absolute moves.

macOS applies held Shift/Control/Option/Command flags to keyboard and pointer
events, with a session-local CapsLock toggle. Unsupported macOS codes currently
include F13–F24, PrintScreen, Pause, ScrollLock, NumLock, Insert, ContextMenu,
IntlBackslash, and all Numpad codes; these return an unsupported-key error.

```json
{"type":"input","kind":"mouse","dx":10,"dy":-5,"buttons":0}
{"type":"input","kind":"mousedown","button":0}
{"type":"input","kind":"mouseup","button":0}
{"type":"input","kind":"wheel","dx":0,"dy":40}
{"type":"input","kind":"key","code":"KeyA","down":true}
{"type":"input","kind":"touch","id":0,"x":0.5,"y":0.5,"phase":"start"}
```

Mouse movement is relative. DOM buttons 0–4 are left, middle, right, back,
forward. Wheel deltas are pixels (down positive); X11 accumulates 40 pixels
per wheel notch. Keys use `KeyboardEvent.code`, with modifiers sent separately.
Touch maps one contact to the active display's absolute pointer and left button;
phases are `start`, `move`, `end`, `cancel`. Additional contacts are ignored.

### Pairing and authentication

Every `/wt` upgrade must carry a short-lived, single-use authentication ticket
(`/wt?ticket=<ticket>` or `Authorization: Bearer <ticket>`), or it is refused
with 401 before any session exists. Tickets are minted inside an authenticated
encrypted WebSocket session for the WebTransport upgrade; they are never placed
in a plaintext WebSocket URL. The pairing identity protocol replaces the shared
viewer token:

- `distance-agent pair` creates a random 6-digit code, prints it and opens a
  5-minute pairing window with at most 5 wrong attempts. The window is shared
  through `<config dir>/pairing-window.json` (mode 0600), so the command works
  with an already-running agent using the same config dir.
- `POST /pair/v1/start` and `/pair/v1/finish` run SPAKE2 over edwards25519 and
  exchange Ed25519 device identity keys in AES-256-GCM sealed boxes.
- Pairing also derives a session key used by the encrypted WebSocket
  transport. Re-pairing the same browser identity through another address adds
  another pairing-instance key rather than invalidating the first address.
- `POST /auth/v1/challenge` and `/auth/v1/response` are the legacy HTTPS-only
  device-key ticket flow. They are not served on the plaintext port because
  their ticket is a bearer credential.
- `distance-agent devices` lists paired devices; `distance-agent unpair
  <device_id>` revokes one. Identity and device state live in `<config
  dir>/devices.json` (mode 0600).
- The PAKE pairing endpoints are served on both `:52021` and `:52022`; the
  legacy ticket-issuing endpoints remain HTTPS-only. `/api/info` advertises the
  certificate hashes, WebTransport port and WebSocket support.

### Origin checks

WT upgrades accept an empty `Origin`, an `Origin` matching the request `Host`,
and the agent's own `https://<host>:<webPort>`. A viewer served from any other
origin (reverse proxy, separate web deployment) is rejected unless that origin is
passed with `--allow-origin`.

### Cert system

- Self-signed ECDSA P-256 certificate, 13-day validity
- SHA-256 fingerprint of DER-encoded cert
- Auto-rotation: checks every hour, generates new cert if < 7 days left
- On rotation, sends `fingerprint-refresh` to all connected clients
- Storage: `~/.config/distancedesktop/ec-cert.pem`, `ec-key.pem`
- No CA chain, no `security add-trusted-cert` needed

### Client connection (browser JavaScript)
The client first opens the encrypted WebSocket endpoint, then uses the upgrade metadata returned in its encrypted `server-auth` message:
```js
const transport = new WebTransport(upgrade.url, {
  serverCertificateHashes: upgrade.fingerprint ? [{
    algorithm: "sha-256",
    value: new Uint8Array(fingerprintBytes)
  }] : []
});
await transport.ready;
const stream = await transport.createBidirectionalStream();
```
If that upgrade fails or WebTransport is unavailable, the client keeps using the encrypted WebSocket.

**Note**: MoQ integration has been removed. Video uses the framed H.264 format above on either transport.

### Web UI

Embedded HTML at `https://<server>:52022/` for pairing a browser with the 6-digit code, connecting over the encrypted WebSocket transport and choosing a display. `/api/info` exposes the current certificate fingerprint, SPKI hash, WebTransport port and LAN IPs.

### Flags

| Flag | Purpose |
|------|---------|
| `--addr :52020` | WebTransport listen address (UDP) |
| `--web :52022` | Web UI listen address (TCP) |
| `--http :52021` | Plaintext pairing/API and encrypted WebSocket listen address (TCP; empty disables) |
| `--fingerprint` | Print SHA-256 fingerprint and exit |
| `--cert cert.pem` | Custom TLS certificate (ECDSA P-256 PEM) |
| `--key key.pem` | Custom TLS private key (ECDSA P-256 PEM) |
| `--backend auto\|captured\|sunshine\|vnc\|rdp` | Video backend (auto probes in order captured → sunshine → vnc → rdp) |
| `--captured "bin=...,pipeline=...,video.encoder=..."` | captured binary (default `$CAPTURED_BIN`, then `captured` on PATH) and any captured properties to set on start, except `video.codec`, which comes from the client's `start` (the viewer only decodes H.264). `pipeline` also picks which pipeline's displays are listed |
| `--sunshine "addr=host:47989"` | Sunshine/Moonlight host address |
| `--vnc "addr=host:5901"` | VNC server address |
| `--rdp "addr=host:3389"` | RDP server address |
| `--allow-origin <origin>` | Additional allowed browser `Origin` for WT upgrades (repeatable; `*` allows any). Needed when the viewer is hosted somewhere other than the agent's own `:52022`, e.g. behind a reverse proxy. |
| `--config-dir <path>` | Agent config directory containing identity, devices, pairing window and certs |
| `--dry-run` | List displays via the selected backend and exit |

### Architecture

```text
backend.Backend { ListDisplays(ctx) ([]Display,error); StartStream(ctx, StartRequest) (Stream,error); Stream.Chunks() <-chan H264Chunk }   (src/backend/backend.go)
  ├─ captured  — spawned captured child, capture + encode in one process (src/backend/captured.go)
  ├─ sunshine  — Moonlight RTSP passthrough H264 (STUB, src/backend/sunshine.go)
  ├─ vnc       — RFB frame polling (STUB, src/backend/vnc.go)
  └─ rdp       — MS-RDPBCGR (STUB, src/backend/rdp.go)

activeBackend (chosen via --backend at startup):
  └─ StartStream → Stream.Chunks() channel
       └─ publishStream goroutine frames complete access units and writes records to every subscriber's WT uni stream
```

### Start sequence
1. Client opens WebTransport session → opens bidirectional stream → sends `{"type":"start"}`
2. Agent spawns captured with a pipe on fd 3 → sends JSON-RPC `start` with display, fps, codec and bitrate (plus `--captured` properties)
3. captured replies with every property, including `video.size` and `video.active_encoder`
4. Agent opens unidirectional stream on the caller's session → adds caller as owner + subscriber
5. Each video record on fd 3 is one access unit; it goes straight into a framed record for every subscriber's unidirectional stream (no framer pass)
6. Agent responds to caller with `{"type":"started","width":...,"height":...,"codec":"h264"}`

### Stop sequence
1. A non-owner's `{"type":"stop"}` only detaches that viewer; the owner's held input and injector remain active. An owner stop cancels the publish context, releases held input, and closes captured's stdin, which makes it stop and exit (killed after 2 s)
2. Send `{"type":"stream-ended"}` to all subscribers → close all sessions
3. Set `state = nil`

When the captured child dies or reports `stopped` (e.g. the X server it
captures went away), the agent respawns it with backoff instead of tearing
the stream down: subscribers are held at the next keyframe, which the new
child is asked for, and capture resumes when the display server returns.
The stream only ends on owner stop/disconnect or the last subscriber leaving.

Linux input survives X server restarts the same way: libX11's IO error
handler cannot return without exiting the process, so it marks the
connection dead and parks its goroutine. Injection runs on a dedicated,
replaceable worker goroutine; a dead injector is abandoned (never closed)
and the next input event builds a fresh injector once the server is back.

### Owner disconnect
- If the client that started the stream (the owner) sends `stop` or disconnects, the stream is torn down and the other subscribers receive `stream-ended`
- A `stop` or disconnect from any other subscriber only closes that subscriber's video stream; the stream keeps running for the rest, unless no subscribers remain

### Late joiners
- Clients connecting while a stream is active are auto-registered as subscribers (no video until they send `start`)
- On `start`, agent opens a unidirectional stream on their session for video and asks captured for a keyframe (`video.keyframe`), since captured only sends IDRs on request by default

### Fingerprint refresh flow
1. Cert rotation goroutine detects < 7 days remaining
2. Generates new ECDSA P-256 cert, saves to disk
3. Sends `{"type":"fingerprint-refresh","algorithm":"sha-256","fingerprint":"<hex>"}` to all connected subs
4. Client caches the new fingerprint for its next reconnect
5. Even if the broadcast is missed, the next encrypted WebSocket handshake
   returns the current WebTransport upgrade hash, and plaintext
   `GET /fingerprint` on the HTTP port returns the current certificate
   fingerprint as a hex string

**Caveat:** the rotation broadcast only reaches sessions subscribed to a *live*
stream — `broadcastControlMsg` returns early when no stream is active, and
subscribers are only registered when a stream exists at connect time. A
connected-but-idle client is not notified, but still receives current hashes
when it next authenticates.

**With `--cert`/`--key`** there is no cert manager: no fingerprint push and no
rotation loop. That is the reverse-proxy / publicly-trusted-cert mode, where
clients use WSS and WebTransport without `serverCertificateHashes`.

## Dependencies

- `github.com/okdaichi/webtransport-go` — WebTransport over QUIC/HTTP-3
- `github.com/quic-go/quic-go` — QUIC transport layer

## Build

The embedded viewer is a separate Vite app in `src/web`, not a build of the
standalone client repository. Rebuild and commit its tracked `dist` assets before
building the agent; changing the source alone does not update an existing binary.

```sh
cd src/web
npm ci
npm run build
node --test tests/video.test.mjs
cd ../..
go build -o build/agent ./src
```

```sh
go build -o agent .
```
