# Distance Agent

Distance Agent captures and encodes the host desktop, then serves it to paired
Distance clients over end-to-end encrypted WebTransport, WebSocket, or WebRTC
transports. It implements the agent side of Distance Relay Protocol v1 while
preserving direct LAN operation. The agent does not embed a browser UI;
self-host the standalone Distance client.

## Build and test

```sh
go build -o build/agent ./src
go test ./src/...
go vet ./src/...
```

## Pairing

Pairing is the only application authorization mechanism:

```sh
distance-agent pair
```

Enter the printed six-digit code in the client within five minutes. List or
revoke devices with:

```sh
distance-agent devices
distance-agent unpair <device_id>
```

Every v1 session then performs `distance-e2e-v1` mutual authentication using
the paired Ed25519 identity keys and pairing session key before any desktop
control, input, or media traffic. Direct clients may use:

- WebTransport: `https://<host>:52020/wt`
- direct LAN WebSocket: `ws://<host>:52021/ws`
- secure WebSocket: `wss://<host>:52022/ws`

## Relay enrollment

Relay enrollment is provisioned out of band. Obtain the relay base URL,
enrollment token, and relay-provisioned `host_id`, then run:

```sh
distance-agent enroll \
  --relay-url https://relay.example \
  --enrollment-token 'ent_...' \
  --host-id 'host_...' \
  --name 'My workstation'
```

This writes `<config dir>/relay.json` with mode 0600. Restart the agent; it
maintains one outbound signaling-only control tunnel to the relay
(WebTransport preferred, WSS fallback). Relayed desktop traffic uses separate
dedicated outbound data connections or WebRTC, never the control tunnel.

Public direct endpoints are not guessed. If NAT port forwarding or a public
address exists, enroll it explicitly, for example:

```sh
distance-agent enroll \
  --relay-url https://relay.example \
  --enrollment-token 'ent_...' \
  --host-id 'host_...' \
  --endpoint-hint 'transport=wt,url=https://host.example:52020/wt,scope=public'
```

Additional trusted relay origins for dial-back URLs can be supplied with
repeated `--relay-origin` enrollment flags. Runtime overrides are available as
`--relay-url`, `--relay-enrollment-token`, `--relay-host-id`, and
`--relay-name`, but the mode-0600 config file is the safer normal path because
command lines and shell history can expose tokens.

See [AGENTS.md](AGENTS.md) for the full protocol, architecture, input, backend,
certificate, and flag documentation.
