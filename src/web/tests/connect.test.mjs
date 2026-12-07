import assert from 'node:assert/strict'
import { test } from 'node:test'
import { build } from 'esbuild'
import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const outdir = mkdtempSync(join(tmpdir(), 'distance-connect-test-'))
const bundlePath = join(outdir, 'connect-bundle.mjs')
await build({
  entryPoints: ['src/ui/connect.ts'],
  bundle: true,
  format: 'esm',
  platform: 'browser',
  outfile: bundlePath,
  logLevel: 'silent'
})

class FakeElement {
  constructor(tag) {
    this.tagName = tag.toUpperCase()
    this.children = []
    this.listeners = new Map()
    this.className = ''
    this.textContent = ''
    this.disabled = false
    this.value = ''
    this.attributes = {}
  }
  append(...children) {
    this.children.push(...children)
  }
  setAttribute(name, value) {
    this.attributes[name] = value
    if (name === 'value') this.value = value
  }
  addEventListener(type, fn) {
    this.listeners.set(type, fn)
  }
  set innerHTML(value) {
    if (value === '') this.children = []
  }
  get innerHTML() {
    return ''
  }
}

function installFakeDOM() {
  globalThis.document = {
    createElement: (tag) => new FakeElement(tag),
    getElementById: () => null
  }
  Object.defineProperty(globalThis, 'location', { value: { origin: 'https://agent.test:52022' }, configurable: true })
  Object.defineProperty(globalThis, 'navigator', { value: { platform: 'TestOS' }, configurable: true })
  Object.defineProperty(globalThis, 'window', {
    value: { setTimeout, clearTimeout, setInterval, clearInterval },
    configurable: true
  })
}

function pairedRecord(fingerprint) {
  return {
    deviceId: '0123456789abcdef0123456789abcdef',
    clientName: 'browser test',
    agentPubkey: 'agent',
    spkiHashHex: 'old-spki',
    fingerprint,
    pairedAt: 1
  }
}

const displays = [
  { id: 0, width: 1920, height: 1080, x: 0, y: 0, refresh_rate: 60 },
  { id: 1, width: 1280, height: 720, x: 1920, y: 0, refresh_rate: 60 }
]

test('paired reload authenticates and starts the last display without a Connect click', async () => {
  installFakeDOM()
  const { ConnectScreen } = await import(bundlePath)
  const stored = pairedRecord('old-cert-hash')
  const rotatedHash = 'a'.repeat(64)
  const started = []
  const payloads = []
  const screen = new ConnectScreen(new FakeElement('div'), {
    connectAndList: async (payload) => {
      payloads.push(payload)
      return displays
    },
    startStream: (id) => started.push(id),
    pairing: {
      loadPairingRecord: async () => stored,
      authenticate: async () => ({ ticket: 'ticket', fingerprint: rotatedHash, wtPort: 52020, record: { ...stored, fingerprint: rotatedHash } }),
      loadLastDisplay: async () => 1,
      saveLastDisplay: async () => {},
      deletePairing: async () => {},
      pairWithAgent: async () => stored
    }
  })
  await screen.render(true)
  assert.equal(payloads.length, 1)
  assert.equal(payloads[0].fingerprint, rotatedHash)
  assert.deepEqual(started, [1])
})

test('paired reload falls back to display selection when the last display is gone', async () => {
  installFakeDOM()
  const { ConnectScreen } = await import(bundlePath)
  const stored = pairedRecord('cert-hash')
  const started = []
  const screen = new ConnectScreen(new FakeElement('div'), {
    connectAndList: async () => displays,
    startStream: (id) => started.push(id),
    pairing: {
      loadPairingRecord: async () => stored,
      authenticate: async () => ({ ticket: 'ticket', fingerprint: 'cert-hash', wtPort: 52020, record: stored }),
      loadLastDisplay: async () => 7,
      saveLastDisplay: async () => {},
      deletePairing: async () => {},
      pairWithAgent: async () => stored
    }
  })
  await screen.render(true)
  assert.deepEqual(started, [])
})


test('stream end render does not reconnect without a new page load', async () => {
  installFakeDOM()
  const { ConnectScreen } = await import(bundlePath)
  const stored = pairedRecord('cert-hash')
  let connectCalls = 0
  const screen = new ConnectScreen(new FakeElement('div'), {
    connectAndList: async () => {
      connectCalls++
      return displays
    },
    startStream: () => {},
    pairing: {
      loadPairingRecord: async () => stored,
      authenticate: async () => ({ ticket: 'ticket', fingerprint: 'cert-hash', wtPort: 52020, record: stored }),
      loadLastDisplay: async () => 1,
      saveLastDisplay: async () => {},
      deletePairing: async () => {},
      pairWithAgent: async () => stored
    }
  })
  await screen.render(false)
  assert.equal(connectCalls, 0)
})

function textOf(node) {
  return [node.textContent || '', ...node.children.map((child) => typeof child === 'string' ? child : textOf(child))].join(' ')
}

test('rejected automatic start falls back to the display picker', async () => {
  installFakeDOM()
  const { ConnectScreen } = await import(bundlePath)
  const stored = pairedRecord('cert-hash')
  let startError
  const root = new FakeElement('div')
  const screen = new ConnectScreen(root, {
    connectAndList: async () => displays,
    startStream: (_id, onError) => {
      startError = onError
    },
    pairing: {
      loadPairingRecord: async () => stored,
      authenticate: async () => ({ ticket: 'ticket', fingerprint: 'cert-hash', wtPort: 52020, record: stored }),
      loadLastDisplay: async () => 1,
      saveLastDisplay: async () => {},
      deletePairing: async () => {},
      pairWithAgent: async () => stored
    }
  })
  await screen.render(true)
  assert.equal(typeof startError, 'function')
  startError(new Error('display rejected'))
  assert.match(textOf(root), /Choose a display/)
})

test('a superseded auth challenge is retried before forgetting the pairing', async () => {
  installFakeDOM()
  const { ConnectScreen } = await import(bundlePath)
  const stored = pairedRecord('cert-hash')
  let authCalls = 0
  let deleteCalls = 0
  let connectCalls = 0
  const screen = new ConnectScreen(new FakeElement('div'), {
    connectAndList: async () => {
      connectCalls++
      return displays
    },
    startStream: () => {},
    pairing: {
      loadPairingRecord: async () => stored,
      authenticate: async () => {
        authCalls++
        if (authCalls === 1) {
          const err = new Error('Pair again')
          err.status = 401
          throw err
        }
        return { ticket: 'ticket', fingerprint: 'cert-hash', wtPort: 52020, record: stored }
      },
      loadLastDisplay: async () => 1,
      saveLastDisplay: async () => {},
      deletePairing: async () => {
        deleteCalls++
      },
      pairWithAgent: async () => stored
    }
  })
  await screen.render(true)
  assert.equal(authCalls, 2)
  assert.equal(deleteCalls, 0)
  assert.equal(connectCalls, 1)
})
