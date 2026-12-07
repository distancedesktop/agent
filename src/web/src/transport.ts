import type { ClientMessage, ServerMessage, ControlMessage, VideoFrameRecord } from './types'
import { VideoRecordParser } from './video'

export interface ConnectOptions {
  // ws:// or wss:// endpoint for the agent's encrypted WebSocket transport.
  url: string
  deviceId: string
  // Non-extractable HKDF key established by pairing. Per-session directional
  // AES-GCM keys are derived with the client/server hello nonces.
  sessionKey: CryptoKey
  preferWebTransport?: boolean
}

export interface TransportStats {
  bitrate: number
  rtt: number
  // performance.now() when rtt was measured; 0 when never measured.
  rttAt: number
  rxBytes: number
}

// Advertised for forward compatibility only: the agent's upgrader treats
// ApplicationProtocols as an allow-list, and omitting the wt-protocol header
// negotiates fine (which is what the agent's own viewer does). Sending it costs
// nothing and keeps us working if the agent ever starts requiring a protocol.
const WT_PROTOCOLS = ['moq-lite-04']
const WT_UPGRADE_TIMEOUT_MS = 4000
const WS_ENCRYPTION_VERSION = 'distance-ws-aes-gcm-v1'
const WS_KIND_CONTROL = 1
const WS_KIND_VIDEO = 2

type MessageHandler = (msg: ControlMessage) => void
type VideoHandler = (frame: VideoFrameRecord) => void
type StatsHandler = (stats: TransportStats) => void
type ActiveTransport = 'ws' | 'wt' | null

type WSQueueItem =
  | { type: 'text'; data: string }
  | { type: 'binary'; data: Uint8Array }
  | { type: 'close'; reason: string }
  | { type: 'error'; reason: string }

class WSMessageQueue {
  private items: WSQueueItem[] = []
  private waiter: { resolve: (item: WSQueueItem) => void, reject: (err: Error) => void } | null = null

  constructor(ws: WebSocket) {
    ws.binaryType = 'arraybuffer'
    ws.addEventListener('message', (event) => {
      if (typeof event.data === 'string') this.push({ type: 'text', data: event.data })
      else if (event.data instanceof ArrayBuffer) this.push({ type: 'binary', data: new Uint8Array(event.data) })
      else if (event.data instanceof Blob) {
        void event.data.arrayBuffer().then(buf => this.push({ type: 'binary', data: new Uint8Array(buf) }))
      }
    })
    ws.addEventListener('close', (event) => this.push({ type: 'close', reason: event.reason || 'websocket closed' }))
    ws.addEventListener('error', () => this.push({ type: 'error', reason: 'websocket error' }))
  }

  read(timeoutMs = 0): Promise<WSQueueItem> {
    const queued = this.items.shift()
    if (queued) return Promise.resolve(queued)
    if (this.waiter) return Promise.reject(new Error('concurrent websocket reads'))
    return new Promise((resolve, reject) => {
      let timer: number | undefined
      this.waiter = {
        resolve: (item) => {
          if (timer !== undefined) globalThis.clearTimeout(timer)
          resolve(item)
        },
        reject: (err) => {
          if (timer !== undefined) globalThis.clearTimeout(timer)
          reject(err)
        }
      }
      if (timeoutMs > 0) {
        timer = globalThis.setTimeout(() => {
          this.waiter = null
          reject(new Error('timed out waiting for websocket handshake'))
        }, timeoutMs)
      }
    })
  }

  private push(item: WSQueueItem): void {
    const waiter = this.waiter
    this.waiter = null
    if (waiter) waiter.resolve(item)
    else this.items.push(item)
  }
}

function openWebSocket(url: string): Promise<{ ws: WebSocket, queue: WSMessageQueue }> {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url)
    const queue = new WSMessageQueue(ws)
    const timer = globalThis.setTimeout(() => {
      cleanup()
      try { ws.close() } catch { /* ignore */ }
      reject(new Error('timed out opening websocket'))
    }, 5000)
    const cleanup = () => {
      globalThis.clearTimeout(timer)
      ws.removeEventListener('open', onOpen)
      ws.removeEventListener('error', onError)
    }
    const onOpen = () => {
      cleanup()
      resolve({ ws, queue })
    }
    const onError = () => {
      cleanup()
      reject(new Error('websocket connection failed'))
    }
    ws.addEventListener('open', onOpen, { once: true })
    ws.addEventListener('error', onError, { once: true })
  })
}

function bytesCopy(bytes: Uint8Array): Uint8Array {
  const out = new Uint8Array(new ArrayBuffer(bytes.length))
  out.set(bytes)
  return out
}

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let at = 0
  for (const part of parts) {
    out.set(part, at)
    at += part.length
  }
  return out
}

function nonceFor(counter: bigint): Uint8Array {
  const out = new Uint8Array(12)
  new DataView(out.buffer).setBigUint64(4, counter, false)
  return out
}

function randomBytes(length: number): Uint8Array {
  const out = new Uint8Array(length)
  crypto.getRandomValues(out)
  return out
}

function b64urlEncode(bytes: Uint8Array): string {
  let binary = ''
  for (const b of bytes) binary += String.fromCharCode(b)
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '')
}

async function deriveSessionKey(baseKey: CryptoKey, salt: Uint8Array, info: string): Promise<CryptoKey> {
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: bytesCopy(salt), info: bytesCopy(new TextEncoder().encode(info)) },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  )
}

class WSSecureChannel {
  private sendCounter = 0n
  private recvCounter = 0n
  private sendKey: CryptoKey
  private recvKey: CryptoKey

  constructor(sendKey: CryptoKey, recvKey: CryptoKey) {
    this.sendKey = sendKey
    this.recvKey = recvKey
  }

  static async create(baseKey: CryptoKey, clientNonce: Uint8Array, serverNonce: Uint8Array): Promise<WSSecureChannel> {
    const salt = concatBytes(clientNonce, serverNonce)
    const clientToServer = await deriveSessionKey(baseKey, salt, 'distance-ws-client-v1')
    const serverToClient = await deriveSessionKey(baseKey, salt, 'distance-ws-server-v1')
    return new WSSecureChannel(clientToServer, serverToClient)
  }

  async encrypt(kind: number, payload: Uint8Array): Promise<Uint8Array> {
    const counter = this.sendCounter++
    const nonce = nonceFor(counter)
    const plaintext = concatBytes(new Uint8Array([kind]), payload)
    const sealed = new Uint8Array(await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: bytesCopy(nonce) },
      this.sendKey,
      bytesCopy(plaintext)
    ))
    return concatBytes(nonce, sealed)
  }

  async decrypt(message: Uint8Array): Promise<{ kind: number, payload: Uint8Array }> {
    if (message.length < 12 + 16 + 1) throw new Error('encrypted websocket message too short')
    const counter = new DataView(message.buffer, message.byteOffset, message.byteLength).getBigUint64(4, false)
    if (counter !== this.recvCounter) throw new Error('encrypted websocket message counter mismatch')
    const nonce = message.slice(0, 12)
    const plaintext = new Uint8Array(await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: bytesCopy(nonce) },
      this.recvKey,
      bytesCopy(message.slice(12))
    ))
    this.recvCounter++
    if (plaintext.length === 0) throw new Error('encrypted websocket message missing kind')
    return { kind: plaintext[0], payload: plaintext.slice(1) }
  }
}

interface WTUpgradeInfo {
  url?: unknown
  fingerprint?: unknown
}

interface WSServerAuth {
  type?: unknown
  client_nonce?: unknown
  server_nonce?: unknown
  webtransport?: WTUpgradeInfo
}

function withTimeout<T>(promise: Promise<T>, ms: number, message: string): Promise<T> {
  return Promise.race([
    promise,
    new Promise<T>((_, reject) => globalThis.setTimeout(() => reject(new Error(message)), ms))
  ])
}

export class Transport {
  private wt: WebTransport | null = null
  private ctrlWriter: WritableStreamDefaultWriter<Uint8Array> | null = null
  private ctrlReader: ReadableStreamDefaultReader<Uint8Array> | null = null

  private ws: WebSocket | null = null
  private wsSecure: WSSecureChannel | null = null
  private wsVideoParser = new VideoRecordParser()
  private wsSendChain: Promise<void> = Promise.resolve()
  private active: ActiveTransport = null

  private msgHandler: MessageHandler | null = null
  private videoHandler: VideoHandler | null = null
  private statsHandler: StatsHandler | null = null

  private ctrlBuf: Uint8Array = new Uint8Array(0)
  private enc = new TextEncoder()
  private dec = new TextDecoder()

  private rxBytes = 0
  private windowBytes = 0
  private lastWindow = performance.now()
  private bitrate = 0

  // Control messages and their replies are ordered on the same channel. Each
  // display/start request gets its own timestamp, so back-to-back requests do
  // not overwrite one another's round-trip measurement.
  private pendingSince: number[] = []
  private rtt = 0
  private rttAt = 0

  private statsTimer: number | undefined
  private closed = false

  onMessage(h: MessageHandler) {
    this.msgHandler = h
  }
  setVideoHandler(h: VideoHandler) {
    this.videoHandler = h
  }
  onStats(h: StatsHandler) {
    this.statsHandler = h
  }

  get connected(): boolean {
    return this.active !== null
  }

  get kind(): ActiveTransport {
    return this.active
  }

  async connect(opts: ConnectOptions): Promise<void> {
    this.closed = false
    const { ws, queue } = await openWebSocket(opts.url)
    try {
      const clientNonce = randomBytes(16)
      ws.send(JSON.stringify({
        type: 'client-hello',
        device_id: opts.deviceId,
        nonce: b64urlEncode(clientNonce),
        encryption: WS_ENCRYPTION_VERSION
      }))

      const helloItem = await queue.read(5000)
      if (helloItem.type !== 'text') throw new Error(itemError(helloItem, 'agent did not answer the websocket handshake'))
      const hello = JSON.parse(helloItem.data) as { type?: unknown, nonce?: unknown, encryption?: unknown, message?: unknown }
      if (hello.type === 'error') throw new Error(typeof hello.message === 'string' ? hello.message : 'websocket pairing failed')
      if (hello.type !== 'server-hello' || hello.encryption !== WS_ENCRYPTION_VERSION || typeof hello.nonce !== 'string') {
        throw new Error('agent does not support encrypted websocket transport')
      }
      const serverNonce = decodeB64URL16(hello.nonce)
      const secure = await WSSecureChannel.create(opts.sessionKey, clientNonce, serverNonce)
      const serverNonceB64 = b64urlEncode(serverNonce)
      const clientAuth = this.enc.encode(JSON.stringify({
        type: 'client-auth',
        client_nonce: b64urlEncode(clientNonce),
        server_nonce: serverNonceB64
      }))
      ws.send(bytesCopy(await secure.encrypt(WS_KIND_CONTROL, clientAuth)))

      const authItem = await queue.read(5000)
      if (authItem.type !== 'binary') throw new Error(itemError(authItem, 'agent did not authenticate the websocket'))
      const authFrame = await secure.decrypt(authItem.data)
      if (authFrame.kind !== WS_KIND_CONTROL) throw new Error('agent sent an invalid websocket authentication')
      const auth = JSON.parse(this.dec.decode(authFrame.payload)) as WSServerAuth
      if (auth.type !== 'server-auth' || auth.client_nonce !== b64urlEncode(clientNonce) || auth.server_nonce !== serverNonceB64) {
        throw new Error('agent websocket authentication failed')
      }

      this.ws = ws
      this.wsSecure = secure
      this.active = 'ws'
      void this.readWSLoop(ws, queue, secure)

      this.statsTimer = globalThis.setInterval(() => this.tickStats(), 1000)

      const upgrade = auth.webtransport
      let upgraded = false
      if (opts.preferWebTransport !== false && upgrade && typeof upgrade.url === 'string' && typeof WebTransport !== 'undefined') {
        const fingerprint = typeof upgrade.fingerprint === 'string' ? upgrade.fingerprint : ''
        upgraded = await this.tryWebTransportUpgrade(upgrade.url, fingerprint)
      }
      if (upgraded) {
        this.promoteWebTransport()
      } else if (ws.readyState !== WebSocket.OPEN) {
        throw new Error('websocket closed while negotiating the transport')
      }
    } catch (err) {
      try { ws.close() } catch { /* ignore */ }
      this.close()
      throw err
    }
  }

  send(msg: ClientMessage): void {
    if (!this.active) throw new Error('not connected')
    if (msg.type === 'list-displays' || msg.type === 'start') {
      this.pendingSince.push(performance.now())
    }
    const payload = this.enc.encode(JSON.stringify(msg))
    if (this.active === 'wt') {
      if (!this.ctrlWriter) throw new Error('not connected')
      const bytes = concatBytes(payload, new Uint8Array([0x0a]))
      this.ctrlWriter.write(bytes).catch(() => {
        if (!this.closed) this.msgHandler?.({ type: 'stream-ended' } as ServerMessage)
      })
      return
    }

    const ws = this.ws
    const secure = this.wsSecure
    if (!ws || !secure) throw new Error('not connected')
    this.wsSendChain = this.wsSendChain.catch(() => { /* keep the send queue alive */ }).then(async () => {
      if (this.closed || this.ws !== ws || this.wsSecure !== secure || this.active !== 'ws') return
      const sealed = await secure.encrypt(WS_KIND_CONTROL, payload)
      ws.send(bytesCopy(sealed))
    }).catch(() => {
      if (!this.closed && this.active === 'ws') this.msgHandler?.({ type: 'stream-ended' } as ServerMessage)
    })
  }

  listDisplays(): void {
    this.send({ type: 'list-displays' })
  }

  start(displayId: number, opts: { fps?: number; codec?: string; bitrate?: number } = {}): void {
    this.send({ type: 'start', display_id: displayId, ...opts })
  }

  stop(): void {
    this.send({ type: 'stop' })
  }

  getStats(): TransportStats {
    return { bitrate: this.bitrate, rtt: this.rtt, rttAt: this.rttAt, rxBytes: this.rxBytes }
  }

  close(): void {
    this.closed = true
    if (this.statsTimer) globalThis.clearInterval(this.statsTimer)
    this.statsTimer = undefined
    try { this.ctrlWriter?.close().catch(() => { /* already closed */ }) } catch { /* ignore */ }
    try { this.wt?.close() } catch { /* ignore */ }
    try { this.ws?.close() } catch { /* ignore */ }
    this.wt = null
    this.ctrlWriter = null
    this.ctrlReader = null
    this.ws = null
    this.wsSecure = null
    this.active = null
    this.wsVideoParser = new VideoRecordParser()
    this.ctrlBuf = new Uint8Array(0)
    this.rxBytes = 0
    this.windowBytes = 0
    this.bitrate = 0
    this.rtt = 0
    this.rttAt = 0
    this.pendingSince = []
  }

  private async tryWebTransportUpgrade(url: string, fingerprint: string): Promise<boolean> {
    let wt: WebTransport | null = null
    try {
      wt = new WebTransport(url, buildOptions(fingerprint ? [fingerprint] : []))
      await withTimeout(wt.ready, WT_UPGRADE_TIMEOUT_MS, 'webtransport upgrade timed out')
      const bidi = await withTimeout(wt.createBidirectionalStream(), WT_UPGRADE_TIMEOUT_MS, 'webtransport control stream timed out')
      this.wt = wt
      this.ctrlWriter = bidi.writable.getWriter()
      this.ctrlReader = bidi.readable.getReader()

      const notifyIfCurrent = () => {
        if (this.closed || this.wt !== wt || this.active !== 'wt') return
        this.msgHandler?.({ type: 'stream-ended' } as ServerMessage)
      }
      wt.closed.then(notifyIfCurrent, notifyIfCurrent).catch(() => { /* session closed */ })
      void this.readWTControlLoop(this.ctrlReader, wt)
      void this.readWTVideoLoop(wt)
      return true
    } catch {
      try { wt?.close() } catch { /* ignore */ }
      if (this.wt === wt) {
        this.wt = null
        this.ctrlWriter = null
        this.ctrlReader = null
      }
      return false
    }
  }

  // The upgrade completed, so the WebSocket fallback is retired. Stream state
  // has not been started yet by design: connect() does not resolve until this
  // negotiation finishes.
  private promoteWebTransport(): void {
    const ws = this.ws
    this.active = 'wt'
    this.ws = null
    this.wsSecure = null
    try { ws?.close() } catch { /* ignore */ }
  }

  private async readWSLoop(ws: WebSocket, queue: WSMessageQueue, secure: WSSecureChannel): Promise<void> {
    try {
      while (!this.closed) {
        const item = await queue.read()
        if (item.type === 'close' || item.type === 'error') throw new Error(item.reason)
        if (item.type !== 'binary') continue
        const frame = await secure.decrypt(item.data)
        if (frame.kind === WS_KIND_CONTROL) {
          this.handleControlText(this.dec.decode(frame.payload))
        } else if (frame.kind === WS_KIND_VIDEO) {
          this.rxBytes += frame.payload.byteLength
          this.windowBytes += frame.payload.byteLength
          for (const videoFrame of this.wsVideoParser.push(frame.payload)) {
            try {
              this.videoHandler?.(videoFrame)
            } catch (err) {
              console.warn('[transport] discarded video frame', err)
            }
          }
        }
      }
    } catch (err) {
      if (!this.closed && this.ws === ws && this.active === 'ws') {
        console.warn('[transport] websocket closed', err)
        this.msgHandler?.({ type: 'stream-ended' } as ServerMessage)
      }
    }
  }

  private handleControlText(text: string): void {
    const trimmed = text.trim()
    if (!trimmed) return
    let msg: ControlMessage
    try { msg = JSON.parse(trimmed) } catch { return }
    if ((msg.type === 'displays' || msg.type === 'started') && this.pendingSince.length) {
      this.rttAt = performance.now()
      this.rtt = Math.round(this.rttAt - this.pendingSince.shift()!)
    }
    this.msgHandler?.(msg)
  }

  private async readWTControlLoop(reader: ReadableStreamDefaultReader<Uint8Array>, wt: WebTransport): Promise<void> {
    try {
      while (true) {
        const { value, done } = await reader.read()
        if (done) break
        if (!value) continue
        this.ctrlBuf = concat(this.ctrlBuf, value)
        let nl: number
        while ((nl = findNL(this.ctrlBuf)) !== -1) {
          const line = this.dec.decode(this.ctrlBuf.subarray(0, nl))
          this.ctrlBuf = this.ctrlBuf.subarray(nl + 1)
          this.handleControlText(line)
        }
      }
    } catch {
      if (!this.closed && this.wt === wt && this.active === 'wt') this.msgHandler?.({ type: 'stream-ended' } as ServerMessage)
    }
  }

  private async readWTVideoLoop(wt: WebTransport): Promise<void> {
    try {
      const streamReader = wt.incomingUnidirectionalStreams.getReader()
      while (true) {
        const { value: recv, done: sdone } = await streamReader.read()
        if (sdone) break
        if (!recv) continue
        // Each value is a WebTransportReceiveStream, which *is* a ReadableStream.
        void this.pumpVideoStream(recv as unknown as ReadableStream<Uint8Array>)
      }
    } catch {
      /* session closed */
    }
  }

  // Drained in its own task so a second video stream (after stop/start) is
  // picked up promptly instead of waiting on the previous one to end.
  private async pumpVideoStream(stream: ReadableStream<Uint8Array>): Promise<void> {
    const reader = stream.getReader()
    const parser = new VideoRecordParser()
    try {
      while (true) {
        const { value, done } = await reader.read()
        if (done) break
        if (!value || value.byteLength === 0) continue
        this.rxBytes += value.byteLength
        this.windowBytes += value.byteLength
        for (const frame of parser.push(value)) {
          try {
            this.videoHandler?.(frame)
          } catch (err) {
            console.warn('[transport] discarded video frame', err)
          }
        }
      }
      parser.finish()
    } catch (err) {
      if (!this.closed) console.warn('[transport] video stream error', err)
    } finally {
      try { reader.releaseLock() } catch { /* already released */ }
    }
  }

  private tickStats(): void {
    const now = performance.now()
    const dt = (now - this.lastWindow) / 1000
    if (dt > 0) {
      this.bitrate = Math.round((this.windowBytes * 8) / dt)
      this.windowBytes = 0
      this.lastWindow = now
    }
    this.statsHandler?.(this.getStats())
  }
}

// serverCertificateHashes / protocols are missing from some lib.dom releases,
// so the option bag is assembled and cast once here.
function buildOptions(fingerprints: string[]): WebTransportOptions {
  const opts: Record<string, unknown> = { protocols: WT_PROTOCOLS }
  if (fingerprints.length > 0) {
    opts.serverCertificateHashes = fingerprints.map(fp => ({
      algorithm: 'sha-256',
      value: parseFingerprint(fp)
    }))
  }
  return opts as WebTransportOptions
}

// Parse a SHA-256 fingerprint, tolerating colon/space separators.
export function parseFingerprint(hex: string): Uint8Array {
  const bytes = hexToBytes(hex)
  if (bytes.length !== 32) {
    throw new Error('fingerprint must be a 32-byte SHA-256 hex string')
  }
  return bytes
}

export function isValidFingerprint(hex: string): boolean {
  try {
    parseFingerprint(hex)
    return true
  } catch {
    return false
  }
}

// Normalized lowercase hex, so dedupe survives formatting differences.
export function normalizeFingerprint(hex: string): string {
  return hex.replace(/[^0-9a-fA-F]/g, '').toLowerCase()
}

function concat(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length)
  out.set(a, 0)
  out.set(b, a.length)
  return out
}

function findNL(buf: Uint8Array): number {
  for (let i = 0; i < buf.length; i++) {
    if (buf[i] === 0x0a) return i
  }
  return -1
}

function hexToBytes(hex: string): Uint8Array {
  const clean = normalizeFingerprint(hex)
  if (clean.length % 2 !== 0) throw new Error('invalid hex length')
  const out = new Uint8Array(clean.length / 2)
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.substring(i * 2, i * 2 + 2), 16)
  }
  return out
}

function decodeB64URL16(text: string): Uint8Array {
  const clean = text.replace(/-/g, '+').replace(/_/g, '/')
  const binary = atob(clean + '='.repeat((4 - clean.length % 4) % 4))
  const out = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i)
  if (out.length !== 16) throw new Error('invalid websocket nonce')
  return out
}

function itemError(item: WSQueueItem, fallback: string): string {
  if (item.type === 'close' || item.type === 'error') return item.reason
  return fallback
}

// The pairing-key handshake authenticates the WebSocket itself, so no ticket or
// other bearer token is placed in this URL.
export function wsUrl(host: string, port: number, secure: boolean): string {
  const h = host.replace(/^https?:\/\//, '').replace(/\/$/, '')
  return `${secure ? 'wss' : 'ws'}://${h}:${port}/ws`
}

// Kept for protocol diagnostics and older callers; new connections start at wsUrl.
export function wtUrl(host: string, port: number, ticket?: string): string {
  const h = host.replace(/^https?:\/\//, '').replace(/\/$/, '')
  const base = `https://${h}:${port}/wt`
  return ticket ? `${base}?ticket=${encodeURIComponent(ticket)}` : base
}
