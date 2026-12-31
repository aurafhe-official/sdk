// Optional integration test. Microsoft SEAL runs locally. No AURA service is contacted.
// Use in an isolated Node test process with synthetic numbers only.
import assert from 'node:assert/strict'
import test from 'node:test'
import { randomUUID } from 'node:crypto'
import SEAL from 'node-seal'
import { connect } from '@aurafhe/sdk'

// The reference evaluator receives the public parameters and serialized operands.
function evaluator(s, ctx) {
  const ev = new s.Evaluator(ctx)
  return function add(left, right) {
    const a = new s.Ciphertext(), b = new s.Ciphertext(), result = new s.Ciphertext()
    try {
      a.loadFromBase64(ctx, left)
      b.loadFromBase64(ctx, right)
      ev.add(a, b, result)
      return result.saveToBase64(s.ComprModeType.none)
    } finally { a.delete(); b.delete(); result.delete() }
  }
}

test('local Microsoft SEAL reference | encrypt, transport, add, decrypt', async t => {
  const s = await SEAL()
  const params = new s.EncryptionParameters(s.SchemeType.bfv)
  params.setPolyModulusDegree(4096)
  params.setCoeffModulus(s.CoeffModulus.BFVDefault(4096, s.SecLevelType.tc128))
  params.setPlainModulus(s.PlainModulus.Batching(4096, 20))
  const ctx = new s.SEALContext(params, true, s.SecLevelType.tc128)
  assert.ok(ctx.parametersSet())
  const add = evaluator(s, ctx)
  const keyId = randomUUID()
  const keys = new s.KeyGenerator(ctx)
  const encoder = new s.BatchEncoder(ctx)
  const encryptor = new s.Encryptor(ctx, keys.createPublicKey())
  const decryptor = new s.Decryptor(ctx, keys.secretKey())
  const provider = {
    encryptInt(value) {
      const plain = new s.Plaintext(), encrypted = new s.Ciphertext()
      try {
        encoder.encode(BigInt64Array.of(value), plain)
        encryptor.encrypt(plain, encrypted)
        return { domain:'int', keyId, ciphertext:encrypted.saveToBase64(s.ComprModeType.none) }
      } finally { plain.delete(); encrypted.delete() }
    },
    decryptInt({ciphertext}) {
      const plain = new s.Plaintext(), encrypted = new s.Ciphertext()
      try {
        encrypted.loadFromBase64(ctx, ciphertext)
        decryptor.decrypt(encrypted, plain)
        return encoder.decodeBigInt64(plain)[0]
      } finally { plain.delete(); encrypted.delete() }
    }
  }

  // Only the HTTP transport is simulated. No network fallback and no token.
  let calls = 0
  t.mock.method(globalThis, 'fetch', async (url, init) => {
    const path = new URL(url).pathname
    assert.equal(init.headers.authorization, undefined)
    if (path === '/health') return Response.json({status:'ok', role:'compute', secretKeyLoaded:false, keyId})
    if (path === '/functions') return Response.json({arity2:['AddCipherInt']})
    assert.equal(path, '/call')
    const body = JSON.parse(init.body)
    assert.deepEqual(Object.keys(body).sort(), ['args','fn'])
    assert.equal(body.fn, 'AddCipherInt')
    assert.equal(body.args.length, 2)
    calls++
    return Response.json({result:add(...body.args)})
  })
  const checked = await connect().checkProvider(provider)
  assert.deepEqual(checked, {operation:'add', verified:true})
  assert.equal(calls, 1)
})
