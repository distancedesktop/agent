import assert from 'node:assert/strict'
import { test } from 'node:test'
import { __pairingTest as p } from '../src/pairing.ts'

function fixed(n, start) {
  return Uint8Array.from({ length: n }, (_, i) => (start + i) & 0xff)
}

test('browser pairing cryptography matches the committed Go interop vector', () => {
  const a = p.spakeStart('123456', fixed(64, 0x10))
  const pakeB = p.b64decode('j8yZSUKAjL4BGzPccaH3r4k6WdRSCXpk_CCC5X-2beQ')
  const shared = p.spakeFinish(a, pakeB)
  const keys = p.keys(shared)
  const transcript = p.pairingTranscript(a.msg, 'Vector Client', 'AAECAwQFBgcICQoLDA0ODw', pakeB)

  assert.equal(p.b64encode(a.msg), 'AlXieQlMLFIYz4b8DPA9-FqVvfpn2fj3NCBG0yOzu0Y')
  assert.equal(p.b64encode(shared), '_FDsgF85X0iCB3Z7fsB9Vne54pzCl2gvwSpCcFvWeWE')
  assert.equal(Buffer.from(transcript).toString('hex'), 'ce6743a3c3c6130162b2068135af6ced6aa56851a6c6a0bbf08dfea3a1e09c20')
  assert.equal(p.b64encode(keys.kConfirm), 'E3vKjXsL5fkuH8YxCGeJIV0OevuVbLe6r8gXJ6ebAFE')
  assert.equal(p.b64encode(keys.kSeal), 'uKz_4ZCxQysmWS8ncM1IhS7zbYTtqpbkcsITi2ADNTY')
  assert.equal(p.b64encode(p.confirmMAC(keys.kConfirm, 'A', transcript)), 'wUwyOb4RfakVOr_ciuHKDqlya1wv5pQpNE1UEx4qN78')
  assert.equal(p.b64encode(p.confirmMAC(keys.kConfirm, 'B', transcript)), 'GSbcT0zQxIwXAVXdQkLuOXPYQeYtKWY7sxA1fy5BJrs')

  const spki = Buffer.from('c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf', 'hex')
  const certHash = Buffer.from('d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef', 'hex')
  const authNonce = Buffer.from('e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff', 'hex')
  assert.equal(
    Buffer.from(p.authMessage(authNonce, spki, certHash)).toString('hex'),
    '64697374616e63652d617574682d7631e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeffc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef'
  )
})
