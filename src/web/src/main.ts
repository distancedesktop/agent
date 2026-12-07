import '../style.css'
import { Transport } from './transport'
import { Decoder } from './decoder'
import { InputController } from './input'
import { ConnectScreen, type ConnectDeps } from './ui/connect'
import { StatsOverlay } from './ui/stats'
import { toast } from './util'
import type { ConnectPayload, ControlMessage, Display, InputMessage } from './types'
import { updatePairingFingerprint } from './pairing'

// Frame rate requested from the agent. Also the decoder's timestamp base, so the
// two must agree or presentation timestamps drift from real time.
const REQUESTED_FPS = 60

const connectEl = document.getElementById('connect')!
const viewerEl = document.getElementById('viewer')!
const canvas = document.getElementById('stage') as HTMLCanvasElement
const statsEl = document.getElementById('stats')!
const hintEl = document.getElementById('viewer-hint')!

const transport = new Transport()
const decoder = new Decoder(canvas)
const stats = new StatsOverlay(statsEl)
const input = new InputController((m: InputMessage) => transport.send(m))

let currentAPIBase: string | undefined
let startErrorHandler: ((err: Error) => void) | undefined
let pendingList: { resolve: (d: Display[]) => void; reject: (e: Error) => void } | null = null

transport.onMessage((msg: ControlMessage) => handleMessage(msg))
transport.setVideoHandler((frame) => decoder.feedFrame(frame))
transport.onStats((s) => stats.update({ bitrate: s.bitrate, rtt: s.rtt, online: transport.connected }))

decoder.onFps = (fps) => stats.update({ fps })
decoder.onFirstFrame = () => stats.show()

function handleMessage(msg: ControlMessage): void {
  switch (msg.type) {
    case 'displays':
      if (pendingList) {
        pendingList.resolve(msg.displays)
        pendingList = null
      }
      break
    case 'started':
      onStarted(msg)
      break
    case 'error':
      if (pendingList) {
        pendingList.reject(new Error(msg.message))
        pendingList = null
      } else if (startErrorHandler) {
        const handler = startErrorHandler
        startErrorHandler = undefined
        handler(new Error(msg.message))
      } else {
        toast(`Agent: ${msg.message}`, 'err')
      }
      break
    case 'stopped':
    case 'stream-ended':
      onStreamEnded(msg.type)
      break
    case 'fingerprint-refresh':
      // Cert hashes are connection parameters, not authentication secrets. A
      // rotation notice arrives over an already-authenticated session, so save
      // it silently for the next reconnect.
      if (currentAPIBase) void updatePairingFingerprint(currentAPIBase, msg.fingerprint)
      break
  }
}

function onStarted(msg: Extract<ControlMessage, { type: 'started' }>): void {
  startErrorHandler = undefined
  decoder.configure(msg.codec, msg.width, msg.height, REQUESTED_FPS)
  stats.update({ width: msg.width, height: msg.height })
  connectEl.classList.add('hidden')
  viewerEl.classList.remove('hidden')
  // width/height already published to overlay; now reveal it
  stats.show()
  input.attach(canvas)
  fadeHint()
  toast(`Streaming ${msg.width}×${msg.height}`, 'ok')
}

function onStreamEnded(kind: string): void {
  startErrorHandler = undefined
  transport.close()
  toast(kind === 'stopped' ? 'Stream stopped' : 'Stream ended', 'info')
  input.detach()
  decoder.reset()
  viewerEl.classList.add('hidden')
  connectEl.classList.remove('hidden')
  connectScreen.render()
}

function fadeHint(): void {
  window.setTimeout(() => {
    if (hintEl) hintEl.style.opacity = '0'
  }, 6000)
}

// Press ~ to toggle the stats overlay.
window.addEventListener('keydown', (e) => {
  if (e.key === '~' || e.key === '`') {
    if (viewerEl.classList.contains('hidden')) return
    stats.toggle()
  }
})

function wsURL(apiBase: string): string {
  const u = new URL(apiBase)
  u.protocol = u.protocol === 'https:' ? 'wss:' : 'ws:'
  u.pathname = `${u.pathname.replace(/\/$/, '')}/ws`
  u.search = ''
  u.hash = ''
  return u.toString()
}

const deps: ConnectDeps = {
  connectAndList: (payload: ConnectPayload) =>
    new Promise<Display[]>((resolve, reject) => {
      const url = wsURL(payload.apiBase ?? location.origin)
      transport
        .connect({ url, deviceId: payload.deviceId, sessionKey: payload.sessionKey })
        .then(() => {
          pendingList = { resolve, reject }
          transport.listDisplays()
          // Safety timeout in case the agent never answers.
          window.setTimeout(() => {
            if (pendingList) {
              pendingList.reject(new Error('timed out waiting for displays'))
              pendingList = null
            }
          }, 8000)
        })
        .catch(reject)
    }),
  startStream: (displayId: number, onError?: (err: Error) => void) => {
    startErrorHandler = onError
    transport.start(displayId, { fps: REQUESTED_FPS })
  },
  onConnected: (payload) => {
    currentAPIBase = payload.apiBase
  },
}

const connectScreen = new ConnectScreen(connectEl, deps)
connectScreen.render(true)
