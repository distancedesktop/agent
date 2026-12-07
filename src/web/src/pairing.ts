import { ed25519 } from '@noble/curves/ed25519.js'
import { bytesToNumberLE, concatBytes } from '@noble/curves/utils.js'
import { sha256, sha512 } from '@noble/hashes/sha2.js'
import { hkdf } from '@noble/hashes/hkdf.js'
import { hmac } from '@noble/hashes/hmac.js'
import type { Display } from './types'

function bytesToHex(b: Uint8Array): string {
  let out = ''
  for (const x of b) out += x.toString(16).padStart(2, '0')
  return out
}

const Point = ed25519.Point
const Fn = Point.Fn
const M = Point.fromHex('d048032c6ea0b6d697ddc2e86bda85a33adac920f1bf18e1b0c6d166a5cecdaf')
const N = Point.fromHex('d3bfb518f44f3430f29d0c92af503865a1ed3281dc69b35dd868ba85f886c4ab')
const enc = new TextEncoder()

export interface Identity {
  keyPair: CryptoKeyPair
  publicKey: Uint8Array
  deviceId: string
}

export interface PairingRecord {
  deviceId: string
  clientName: string
  agentPubkey: string
  spkiHashHex: string
  fingerprint: string
  pairedAt: number
  // Non-extractable HKDF key derived during pairing. Structured-cloned into
  // IndexedDB with the record; it is never exported as bytes after pairing.
  sessionKey?: CryptoKey
}

export interface AgentInfo {
  fingerprint: string
  spki_hash: string
  wt_port?: number
  ips?: string[]
}

function b64encode(b: Uint8Array): string {
  let bin = ''
  for (const x of b) bin += String.fromCharCode(x)
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function b64decode(s: string): Uint8Array {
  const pad = '='.repeat((4 - (s.length % 4)) % 4)
  const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/') + pad)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

function lp(parts: Uint8Array[], b: Uint8Array): void {
  const n = new Uint8Array(8)
  new DataView(n.buffer).setUint32(0, b.length, true)
  parts.push(n, b)
}

export function pairingTranscript(pakeA: Uint8Array, clientName: string, sessionID: string, pakeB: Uint8Array): Uint8Array {
  const parts: Uint8Array[] = []
  lp(parts, enc.encode('distance-client'))
  lp(parts, enc.encode('distance-agent'))
  lp(parts, pakeA)
  lp(parts, enc.encode(clientName))
  lp(parts, pakeB)
  lp(parts, enc.encode(sessionID))
  return sha256(concatBytes(...parts))
}

function scalarFromUniform(b: Uint8Array): bigint {
  return Fn.create(bytesToNumberLE(b))
}

function passwordScalar(code: string): bigint {
  return scalarFromUniform(sha512(concatBytes(enc.encode('distance-pair-v1-password\0'), enc.encode(code))))
}

interface SpakeState {
  w: bigint
  xy: bigint
  msg: Uint8Array
}

function spakeStart(code: string, random64: Uint8Array): SpakeState {
  const w = passwordScalar(code)
  const xy = scalarFromUniform(random64)
  const base = Point.BASE.multiply(xy)
  const blind = M.multiply(w)
  return { w, xy, msg: base.add(blind).toBytes() }
}

function spakeFinish(state: SpakeState, peerMsg: Uint8Array): Uint8Array {
  if (peerMsg.length !== 32) throw new Error('invalid SPAKE2 peer message')
  if (b64encode(peerMsg) === b64encode(state.msg)) throw new Error('reflected SPAKE2 message')
  const peer = Point.fromBytes(peerMsg)
  const core = peer.subtract(N.multiply(state.w))
  const k = core.multiply(state.xy).multiply(8n)
  if (k.equals(Point.ZERO)) throw new Error('invalid SPAKE2 shared point')
  return k.toBytes()
}

function keys(shared: Uint8Array): { kConfirm: Uint8Array; kSeal: Uint8Array; kSession: Uint8Array } {
  const salt = enc.encode('distance-pair-v1')
  return {
    kConfirm: hkdf(sha256, shared, salt, enc.encode('confirm'), 32),
    kSeal: hkdf(sha256, shared, salt, enc.encode('seal'), 32),
    kSession: hkdf(sha256, shared, salt, enc.encode('session'), 32)
  }
}

function confirmMAC(k: Uint8Array, side: 'A' | 'B', transcript: Uint8Array): Uint8Array {
  return hmac(sha256, k, concatBytes(enc.encode(side), transcript))
}

async function aesKey(k: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey('raw', k as BufferSource, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt'])
}

async function seal(k: Uint8Array, plaintext: Uint8Array): Promise<Uint8Array> {
  const nonce = crypto.getRandomValues(new Uint8Array(12))
  const key = await aesKey(k)
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, key, plaintext as BufferSource))
  return concatBytes(nonce, ciphertext)
}

async function open(k: Uint8Array, box: Uint8Array): Promise<Uint8Array> {
  if (box.length < 12 + 16) throw new Error('sealed box too short')
  const key = await aesKey(k)
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: box.slice(0, 12) }, key, box.slice(12) as BufferSource))
}

function openDB(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open('distance-agent-viewer', 1)
    req.onupgradeneeded = () => req.result.createObjectStore('pairing')
    req.onsuccess = () => resolve(req.result)
    req.onerror = () => reject(req.error)
  })
}

async function idbGet<T>(key: string): Promise<T | undefined> {
  const db = await openDB()
  return new Promise((resolve, reject) => {
    const tx = db.transaction('pairing', 'readonly')
    const req = tx.objectStore('pairing').get(key)
    req.onsuccess = () => resolve(req.result as T | undefined)
    req.onerror = () => reject(req.error)
    tx.oncomplete = () => db.close()
  })
}

async function idbPut(key: string, value: unknown): Promise<void> {
  const db = await openDB()
  return new Promise((resolve, reject) => {
    const tx = db.transaction('pairing', 'readwrite')
    tx.objectStore('pairing').put(value, key)
    tx.oncomplete = () => {
      db.close()
      resolve()
    }
    tx.onerror = () => reject(tx.error)
  })
}

async function idbDelete(key: string): Promise<void> {
  const db = await openDB()
  return new Promise((resolve, reject) => {
    const tx = db.transaction('pairing', 'readwrite')
    tx.objectStore('pairing').delete(key)
    tx.oncomplete = () => {
      db.close()
      resolve()
    }
    tx.onerror = () => reject(tx.error)
  })
}

export async function deletePairing(apiBase: string): Promise<void> {
  await idbDelete(recordKey(apiBase))
}

function recordKey(apiBase: string): string {
  return `agent:${apiBase}`
}

export async function loadIdentity(): Promise<Identity> {
  let keyPair = await idbGet<CryptoKeyPair>('identity')
  if (!keyPair) {
    try {
      keyPair = (await crypto.subtle.generateKey({ name: 'Ed25519' } as any, false, ['sign', 'verify'])) as CryptoKeyPair
    } catch {
      throw new Error('This browser does not support non-extractable WebCrypto Ed25519 keys')
    }
    await idbPut('identity', keyPair)
  }
  const publicKey = new Uint8Array(await crypto.subtle.exportKey('raw', keyPair.publicKey))
  const deviceId = bytesToHex(sha256(publicKey).slice(0, 16))
  return { keyPair, publicKey, deviceId }
}

export async function loadPairingRecord(apiBase: string): Promise<PairingRecord | undefined> {
  return idbGet<PairingRecord>(recordKey(apiBase))
}

async function postJSON<T>(apiBase: string, path: string, body: unknown): Promise<T> {
  const rsp = await fetch(`${apiBase}${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body)
  })
  if (!rsp.ok) {
    const err = new Error(rsp.status === 401 ? 'Pair again' : `Agent rejected the request (${rsp.status})`)
    ;(err as any).status = rsp.status
    throw err
  }
  return (await rsp.json()) as T
}

export async function agentInfo(apiBase: string): Promise<AgentInfo> {
  const rsp = await fetch(`${apiBase}/api/info`)
  if (!rsp.ok) throw new Error(`Could not read agent info (${rsp.status})`)
  return (await rsp.json()) as AgentInfo
}

export async function pairWithAgent(apiBase: string, code: string, clientName: string): Promise<PairingRecord> {
  if (!/^\d{6}$/.test(code)) throw new Error('Enter the 6-digit pairing code')
  const identity = await loadIdentity()
  const spake = spakeStart(code, crypto.getRandomValues(new Uint8Array(64)))
  const start = await postJSON<{ pake_msg_B: string; session_id: string }>(apiBase, '/pair/v1/start', {
    pake_msg_A: b64encode(spake.msg),
    client_name: clientName
  })
  const pakeB = b64decode(start.pake_msg_B)
  const shared = spakeFinish(spake, pakeB)
  const { kConfirm, kSeal, kSession } = keys(shared)
  const transcript = pairingTranscript(spake.msg, clientName, start.session_id, pakeB)
  const plaintext = concatBytes(identity.publicKey, enc.encode(clientName))
  const sealedClient = await seal(kSeal, plaintext)
  const finish = await postJSON<{ confirm_B: string; sealed: string }>(apiBase, '/pair/v1/finish', {
    session_id: start.session_id,
    confirm_A: b64encode(confirmMAC(kConfirm, 'A', transcript)),
    sealed: b64encode(sealedClient)
  })
  const gotConfirm = b64decode(finish.confirm_B)
  const wantConfirm = confirmMAC(kConfirm, 'B', transcript)
  if (b64encode(gotConfirm) !== b64encode(wantConfirm)) throw new Error('Agent key confirmation failed')
  const agentPlaintext = await open(kSeal, b64decode(finish.sealed))
  if (agentPlaintext.length !== 96) throw new Error('Agent identity response was malformed')
  const sessionKey = await crypto.subtle.importKey('raw', kSession as BufferSource, 'HKDF', false, ['deriveKey'])
  kSession.fill(0)
  const record: PairingRecord = {
    deviceId: identity.deviceId,
    clientName,
    agentPubkey: b64encode(agentPlaintext.slice(0, 32)),
    spkiHashHex: bytesToHex(agentPlaintext.slice(32, 64)),
    fingerprint: bytesToHex(agentPlaintext.slice(64, 96)),
    pairedAt: Date.now(),
    sessionKey
  }
  await idbPut(recordKey(apiBase), record)
  return record
}

function authMessage(nonce: Uint8Array): Uint8Array {
  return concatBytes(enc.encode('distance-auth-v1'), nonce)
}

async function authenticateOnce(apiBase: string): Promise<{ ticket: string; fingerprint: string; wtPort: number; record: PairingRecord }> {
  const [identity, record, info] = await Promise.all([loadIdentity(), loadPairingRecord(apiBase), agentInfo(apiBase)])
  if (!record) throw new Error('Pair this browser first')
  if (!Number.isInteger(info.wt_port) || info.wt_port! <= 0 || info.wt_port! > 65535) throw new Error('Agent did not provide a WebTransport port')
  const wtPort = info.wt_port!
  const challenge = await postJSON<{ nonce: string; agent_sig: string }>(apiBase, '/auth/v1/challenge', {
    device_id: record.deviceId
  })
  const nonce = b64decode(challenge.nonce)
  const agentPub = b64decode(record.agentPubkey)
  const verifyKey = await crypto.subtle.importKey('raw', agentPub as BufferSource, { name: 'Ed25519' } as any, false, ['verify'])
  const valid = await crypto.subtle.verify(
    { name: 'Ed25519' } as any,
    verifyKey,
    b64decode(challenge.agent_sig) as BufferSource,
    authMessage(nonce) as BufferSource
  )
  if (!valid) throw new Error('Agent identity verification failed')
  const sig = new Uint8Array(
    await crypto.subtle.sign({ name: 'Ed25519' } as any, identity.keyPair.privateKey, authMessage(nonce) as BufferSource)
  )
  const out = await postJSON<{ ticket: string; spki_hash: string; cert_hash: string }>(apiBase, '/auth/v1/response', {
    device_id: record.deviceId,
    sig: b64encode(sig)
  })
  if (!/^[0-9a-f]{64}$/i.test(out.cert_hash)) throw new Error('Agent returned a malformed certificate hash')
  const currentRecord: PairingRecord = { ...record, spkiHashHex: out.spki_hash, fingerprint: out.cert_hash }
  const latest = await loadPairingRecord(apiBase)
  if (!latest || latest.deviceId !== record.deviceId) throw new Error('Pairing was forgotten')
  await idbPut(recordKey(apiBase), currentRecord)
  return { ticket: out.ticket, fingerprint: out.cert_hash, wtPort, record: currentRecord }
}

export async function updatePairingFingerprint(apiBase: string, fingerprint: string): Promise<void> {
  if (!/^[0-9a-f]{64}$/i.test(fingerprint)) return
  const record = await loadPairingRecord(apiBase)
  if (!record) return
  await idbPut(recordKey(apiBase), { ...record, fingerprint })
}

function lastDisplayKey(apiBase: string): string {
  return `last-display:${apiBase}`
}

export async function saveLastDisplay(apiBase: string, displayID: number): Promise<void> {
  await idbPut(lastDisplayKey(apiBase), displayID)
}

export async function loadLastDisplay(apiBase: string): Promise<number | undefined> {
  const value = await idbGet<number>(lastDisplayKey(apiBase))
  return Number.isInteger(value) ? value : undefined
}

export function chooseReconnectDisplay(displays: Display[], lastDisplayID: number | undefined): number | undefined {
  if (lastDisplayID === undefined) return undefined
  return displays.some((d) => d.id === lastDisplayID) ? lastDisplayID : undefined
}

export async function authenticate(apiBase: string): Promise<{ ticket: string; fingerprint: string; wtPort: number; record: PairingRecord }> {
  return authenticateOnce(apiBase)
}

export const __pairingTest = { spakeStart, spakeFinish, pairingTranscript, keys, confirmMAC, authMessage, b64encode, b64decode }
