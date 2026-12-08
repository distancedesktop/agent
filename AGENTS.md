# AGENTS.md

## captured (../captured/)

Capture and encode in one process. The agent spawns it per stream (and briefly
for display listing). See `../captured/README.md` for the full protocol.

- **Control**: JSON-RPC 2.0 lines on captured's stdin/stdout. Methods `list`,
  `get`, `set`, `start`, `stop`, plus a `stopped` notification. Properties are
  generic keys like `video.bitrate`, `video.codec`, `video.encoder`,
  `stats.encode_avg_ms`.
- **Media**: encoded records on fd 3 (an inherited handle passed with
  `--media fd:<handle>` on Windows):
  `[u32 BE len][u8 type][u8 flags][u16 0][u64 BE pts µs][payload]`. Type 0 is
  one access unit (flag bit 0 keyframe), type 2 is a format JSON.
- **Build**: cgo with libavcodec/libavutil/libswscale dev packages.
  `kms_nvidia` needs `setcap cap_sys_admin+ep` on the binary.

## agent (this directory)

The agent spawns captured, fans its encoded access units out to paired viewers,
and injects input for the stream owner. Distance Relay Protocol v1 is implemented
for direct LAN transports and relay-mediated operation. The agent does **not**
embed a browser UI; operators self-host the standalone Distance client.

### Ports

| Port | Transport | Purpose |
|------|-----------|---------|
| 52020 | UDP | WebTransport `/wt`; QUIC control and media streams |
| 52021 | TCP | plaintext HTTP pairing/API plus encrypted WebSocket `/ws` for direct LAN use |
| 52022 | TCP | HTTPS pairing/API plus encrypted WebSocket `/ws` (WSS when CA-trusted) |

The plaintext HTTP port never carries plaintext application desktop data. It
carries the PAKE pairing exchange, public metadata, and `distance-e2e-v1`
handshake/ciphertext only.

### End-to-end transport protocol

Every v1 application transport uses `distance-e2e-v1` before application
traffic. Pairing is the only application authorization mechanism. There is no
plaintext application fallback, shared viewer token, or ticket-only WebTransport
authorization on these paths.

Handshake summary:

1. The client sends a `client-hello` with its paired device id, optional relay
   `host_id`, `client_session_id`, `attempt_id`, random nonce, and ephemeral
   X25519 public key.
2. The agent replies with a well-formed `server-hello` even for unknown or
   revoked devices, then authenticates the first encrypted `client-auth`
   control record. Unknown devices fail there without allocating a desktop
   session.
3. Keys are transcript-bound with HKDF-SHA-256 from `X25519 shared secret ||
   32-byte pairing session key`. Control and video use separate AES-256-GCM lane
   keys. The agent verifies `client-auth` before sending encrypted
   `server-auth` or any application data.
4. Stream-oriented WT control uses `u32be` length framing. WS/WSS and WebRTC
   use one text message per plaintext handshake message and one binary message
   per encrypted envelope.

After authentication, the first application control message must be
`select-attempt` with the same `client_session_id` and `attempt_id`. The first
valid selection for `(paired device identity, client_session_id)` is committed
atomically, `selected` is idempotent, sibling attempts are discarded, and
unselected handshakes expire after five seconds. Media, input, and exclusive
stream state are not allocated before selection.

Control records carry exactly one JSON object. Important messages:

```json
{"type":"list-displays"} → {"type":"displays","displays":[...]}
{"type":"start","display_id":0,"fps":60} → {"type":"started","width":1920,"height":1080,"codec":"h264"}
{"type":"stop"} → {"type":"stopped"}
{"type":"request-keyframe"}
{"type":"stream-ended"}
{"type":"fingerprint-refresh","algorithm":"sha-256","fingerprint":"<hex>"}
```

The agent pushes unsolicited `displays` after selection. `request-keyframe`
maps to the backend keyframe request mechanism. Unknown types receive
`{"type":"error","message":"unknown type: <type>"}`.

Video records are the existing framed access-unit records:

| Bytes | Description |
|-------|-------------|
| 1 | flags; bit 0 means IDR/keyframe |
| 8 | timestamp in milliseconds since stream start, big-endian uint64 |
| 4 | access-unit payload length, big-endian uint32 |
| N | Annex B access-unit payload, including start codes |

WT and WS/WSS reliable video lanes use complete-video records. WebRTC uses
unreliable video fragments as specified in relay spec section 12.2: at most
1024 bytes of access-unit payload per fragment, with reassembly metadata and a
4 MiB total-size limit.

WS/WSS control and video share one ordered WebSocket. The agent queues only a
small number of video frames, drops non-key video before encryption/counter
assignment when backpressured, holds the viewer until the next IDR, requests an
IDR from the encoder, and does not drop control merely because video is behind.

### Direct client connection shape

A direct client may connect to:

- `https://<host>:52020/wt` for WebTransport;
- `ws://<host>:52021/ws` for direct LAN WebSocket;
- `wss://<host>:52022/ws` when TLS is CA-trusted or otherwise accepted.

All three run the same `distance-e2e-v1` handshake, attempt selection, control
protocol, and video framing. Direct LAN sessions do not require relay signaling.
A client that sends a non-empty `host_id` must send the enrolled host id; an
empty `host_id` is accepted only on direct paths.

The certificate fingerprint is only a WebTransport availability hint for
browser `serverCertificateHashes`; it is not an end-to-end trust root.

### Pairing and revocation

`distance-agent pair` creates a random six-digit code, prints it, and opens a
five-minute pairing window with at most five wrong attempts. The window is
shared through `<config dir>/pairing-window.json` (mode 0600), so the command
works with an already-running agent using the same config dir.

`POST /pair/v1/start` and `/pair/v1/finish` run SPAKE2 over edwards25519,
exchange Ed25519 identity keys in AES-256-GCM sealed boxes, and derive the
32-byte pairing session key used by `distance-e2e-v1`. Re-pairing the same
browser identity through another address adds another pairing-instance key.

`distance-agent devices` lists paired devices; `distance-agent unpair
<device_id>` revokes one. Identity and device state live in `<config
dir>/devices.json` (mode 0600). Unpairing closes active sessions for that
device; a revoked device receives a well-formed server-hello on new attempts
but fails key confirmation without session allocation.

The old `/auth/v1/challenge` and `/auth/v1/response` ticket flow is not served
in v1. Pairing is the only application authorization.

### Relay enrollment operator flow

Relay enrollment is out-of-band. The operator needs the relay base URL, an
enrollment token, and the relay-provisioned opaque `host_id` from the relay.

Recommended flow:

```sh
distance-agent enroll \
  --relay-url https://relay.example \
  --enrollment-token 'ent_...' \
  --host-id 'host_...' \
  --name 'Asher workstation'
```

This writes `<config dir>/relay.json` with mode 0600 and then exits. Restart
the agent to connect the control tunnel. Supplying the token as a flag can
expose it in shell history on some systems; operators who provision the file
through configuration management may instead write the same JSON themselves
with mode 0600:

```json
{
  "base_url": "https://relay.example",
  "enrollment_token": "ent_...",
  "host_id": "host_...",
  "name": "Asher workstation",
  "relay_origins": ["https://relay.example"],
  "endpoint_hints": [
    {"transport":"wt","url":"https://host.example:52020/wt","scope":"public"}
  ]
}
```

Optional endpoint hints describe public or NAT-port-forwarded direct endpoints.
Automatically discovered interfaces are advertised only as `lan` scope. WT
endpoint metadata includes the current self-signed certificate hash when
appropriate. Additional trusted relay origins for `prepare-attempt` dial-back
URLs may be supplied in `relay_origins` or with repeated `--relay-origin`
flags. Runtime flag overrides are also available as `--relay-url`,
`--relay-enrollment-token`, `--relay-host-id`, and `--relay-name`, but the
config file is the safer normal path.

Example endpoint-hint enrollment flag (repeatable):

```sh
distance-agent enroll ... \
  --endpoint-hint 'transport=wt,url=https://host.example:52020/wt,scope=public'
```

### Relay control tunnel and data paths

When enrolled, the agent maintains one persistent outbound signaling-only
control tunnel to `<relay>/v1/agent-tunnel`: WebTransport over QUIC preferred,
WSS fallback. The first message is exact `agent-register` with the bearer
`enrollment_token`, host id, version, supported transports, and direct endpoint
metadata. The agent handles `register-ack`, sends application heartbeats at the
advertised interval (maximum/default 15 seconds), treats three intervals without
tunnel traffic as dead, reconnects with exponential backoff and jitter, honors
`HTTPS_PROXY` for WSS through Go's HTTP transport, and re-probes WT at most
once every five minutes while on fallback. Certificate rotation drops the
tunnel so replacement registration carries updated endpoint metadata.

Relayed pairing requests are passed as opaque bodies through the normal PAKE
handlers; responses use standard padded base64 in `pairing-response`. Pairing
window and wrong-attempt limits are shared across direct and relayed paths.
`client_subject` in `session-start` is untrusted metadata only.

`prepare-attempt` is accepted only for `wt` or `wss` data URLs whose origin is
the enrolled relay or a configured relay origin. The agent dials that dedicated
connection outbound with `Authorization: Bearer <agent_data_token>` and then
runs normal `distance-e2e-v1` session handling on it. Media is never
multiplexed over the persistent control tunnel. `session-close` closes matching
dial-back attempts and WebRTC sessions.

For WebRTC, the client is SDP offerer and the agent is answerer. The agent
creates negotiated data channels before applying SDP: `control` id 0 ordered
and `video` id 1 unordered/maxRetransmits 0. It uses exactly the ICE server
list supplied by `rtc-transports`, returns `rtc-answer`, and trickles ICE both
directions through the relay control tunnel. Distance e2e and application
messages run inside the data channels.

### Input

Only the active stream owner can inject input; other viewers' input is ignored.
Input events are not logged. Enable/disable host injection with `--input
on|off` (default `on`). Unavailable injection returns one error per session on
first input. Linux needs an authorized `DISPLAY`, libX11 and libXtst (XTEST);
macOS needs Accessibility permission. Held keys/buttons are released when the
stream ends.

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
forward. Wheel deltas are pixels (down positive); X11 accumulates 40 pixels per
wheel notch. Keys use `KeyboardEvent.code`, with modifiers sent separately.
Touch maps one contact to the active display's absolute pointer and left
button; phases are `start`, `move`, `end`, `cancel`. Additional contacts are
ignored.

Linux input survives X server restarts: libX11's IO error handler cannot return
without exiting the process, so it marks the connection dead and parks its
goroutine. Injection runs on a dedicated, replaceable worker goroutine; a dead
injector is abandoned (never closed) and the next input event builds a fresh
injector once the server is back.

### Origin checks

WT upgrades allow any browser `Origin` by default because pairing and
`distance-e2e-v1` are explicit cryptographic credentials rather than ambient
browser authority, and the standalone client is normally self-hosted on its own
origin. Operators can opt into restrictions with repeated `--allow-origin`
flags; then an empty `Origin`, an `Origin` matching the request `Host`, and the
configured origins are accepted.

### Certificate system

- Self-signed ECDSA P-256 certificate, 13-day validity
- SHA-256 fingerprint of DER-encoded certificate
- Auto-rotation checks hourly and rotates when fewer than 7 days remain
- On rotation, sends `fingerprint-refresh` to active stream subscribers and
  re-registers relay endpoint metadata by replacing the control tunnel
- Storage: `<config dir>/ec-cert.pem`, `ec-key.pem`
- `GET /fingerprint` on either HTTP port returns the current fingerprint as hex

With `--cert`/`--key` there is no cert manager: no fingerprint push and no
rotation loop. That is the reverse-proxy / publicly-trusted-cert mode.

### Architecture

```text
backend.Backend { ListDisplays(ctx) ([]Display,error); StartStream(ctx, StartRequest) (Stream,error); Stream.Chunks() <-chan H264Chunk }
  ├─ captured  — spawned captured child, capture + encode in one process
  ├─ sunshine  — Moonlight RTSP passthrough H264 (STUB)
  ├─ vnc       — RFB frame polling (STUB)
  └─ rdp       — MS-RDPBCGR (STUB)

authenticated session transport
  ├─ WT: one client-initiated bidi control stream + agent-initiated uni video stream
  ├─ WS/WSS: shared ordered socket with bounded loss-tolerant video queue
  └─ WebRTC: ordered control data channel + unreliable unordered video data channel
```

Start sequence:

1. Complete `distance-e2e-v1` and commit `select-attempt`.
2. Client sends `start` with display, fps, codec and bitrate.
3. Agent spawns captured with a pipe on fd 3 and starts the backend stream.
4. Agent opens the session video lane and adds the caller as owner/subscriber.
5. Encoded access units are framed and encrypted independently per session.
6. Agent responds with `started`.

Stop sequence:

1. A non-owner `stop` detaches only that viewer. An owner stop cancels the
   publish context, releases held input, and closes captured's stdin.
2. Send `stream-ended` to subscribers, close video lanes, and tear down shared
   state.
3. When captured dies or reports `stopped` because the display server went
   away, the agent respawns it with backoff and holds subscribers at the next
   keyframe instead of tearing down the stream.

### Flags

| Flag | Purpose |
|------|---------|
| `--addr :52020` | WebTransport listen address (UDP) |
| `--web :52022` | HTTPS API/WSS listen address (TCP) |
| `--http :52021` | Plaintext pairing/API and encrypted WebSocket listen address (TCP; empty disables) |
| `--fingerprint` | Print SHA-256 fingerprint and exit |
| `--cert cert.pem` | Custom TLS certificate (ECDSA P-256 PEM) |
| `--key key.pem` | Custom TLS private key (ECDSA P-256 PEM) |
| `--backend auto\|captured\|sunshine\|vnc\|rdp` | Video backend |
| `--captured "bin=...,pipeline=...,video.encoder=..."` | captured binary and properties |
| `--sunshine "addr=host:47989"` | Sunshine/Moonlight host address |
| `--vnc "addr=host:5901"` | VNC server address |
| `--rdp "addr=host:3389"` | RDP server address |
| `--allow-origin <origin>` | Restrict browser `Origin` for WT upgrades (repeatable; `*` allows any) |
| `--config-dir <path>` | Agent config directory containing identity, devices, pairing window, relay enrollment and certs |
| `--relay-url <url>` | Runtime relay base URL override |
| `--relay-enrollment-token <token>` | Runtime relay enrollment token override (config file preferred) |
| `--relay-host-id <id>` | Runtime relay host id override |
| `--relay-name <name>` | Runtime host display name override |
| `--relay-origin <origin>` | Additional trusted relay origin for data dial-back (repeatable) |
| `--input on\|off` | Host input injection (default `on`) |
| `--dry-run` | List displays via the selected backend and exit |

### Dependencies

- `github.com/okdaichi/webtransport-go` — WebTransport over QUIC/HTTP-3
- `github.com/quic-go/quic-go` — QUIC transport layer
- `github.com/coder/websocket` — WebSocket transport
- `github.com/pion/webrtc/v4` — WebRTC data-channel answerer

## Build

```sh
go build -o build/agent ./src
```
