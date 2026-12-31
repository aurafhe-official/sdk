// Public protocol adapter. No native modules, secrets or decryption service.
import { createHash, createPublicKey, generateKeyPairSync, randomBytes, sign, verify } from 'node:crypto'

const compute = 'https://compute.afhe.io'
const engine = 'https://api.afhe.io:8443'
const max = 2 ** 21
const names = new Map([['add', 'Add'], ['sub', 'Substract'], ['mul', 'Multiply'], ['div', 'Divide']])
const domains = new Map([['int', 'Int'], ['float', 'Float']])
const validKey = s => typeof s === 'string' && /^[A-Za-z0-9_.:-]{1,128}$/.test(s)
function opaque(s) {
  return typeof s === 'string' && Buffer.byteLength(s) <= max && s.length >= 16 &&
    /^[!-~]+$/.test(s) && !/^[+0-9.eE-]+$/.test(s)
}
function check(ok, message = 'INVALID_RESPONSE') {
  if (!ok) throw new Error(message)
}

async function request(url, body, token) {
  check(process.env.NODE_TLS_REJECT_UNAUTHORIZED !== '0', 'TLS_REQUIRED')
  const headers = { accept: 'application/json' }
  if (token !== undefined) headers.authorization = 'Bearer ' + token
  if (body) headers['content-type'] = 'application/json'
  let response
  try {
    response = await fetch(url, {
      method: body ? 'POST' : 'GET', redirect: 'error', credentials: 'omit',
      signal: AbortSignal.timeout(15000), headers, body: body && JSON.stringify(body)
    })
  } catch { throw new Error('CONNECTION_FAILED') }
  try {
    check(response.status === 200, 'HTTP_' + response.status)
    check(response.headers.get('content-type')?.split(';')[0].trim().toLowerCase() === 'application/json')
    check(response.body && Number(response.headers.get('content-length')) <= 2 * max)
    const chunks = []
    let bytes = 0
    for await (const chunk of response.body) {
      bytes += chunk.byteLength
      check(bytes <= 2 * max)
      chunks.push(chunk)
    }
    const value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)))
    check(value && typeof value === 'object' && !Array.isArray(value))
    return value
  } catch (error) {
    if (response.status !== 200) throw new Error('HTTP_' + response.status)
    throw new Error('INVALID_RESPONSE')
  } finally { await response.body?.cancel().catch(() => {}) }
}

export async function status() {
  const r = await request(compute + '/api/status')
  check(typeof r.nativeJobs === 'boolean' && typeof r.sandbox === 'string' && typeof r.service?.tls === 'string')
  return { sandbox: r.sandbox, nativeJobs: r.nativeJobs, tls: r.service.tls }
}

// Only a fixed public test vector. Verify the pinned receipt, never trust a server-supplied signer.
export async function sample() {
  const caseId = 'order-pass'
  const { publicKey, privateKey } = generateKeyPairSync('ed25519')
  const nonce = randomBytes(32).toString('base64url')
  const signed = Buffer.from(JSON.stringify(['aura.sandbox.v1', caseId, nonce]))
  const signature = sign(null, signed, privateKey).toString('base64url')
  const r = await request(compute + '/v1/sandbox/jobs', {
    caseId, nonce, signature, key: publicKey.export({format:'jwk'}).x
  })
  const receipt = r.receipt
  const record = receipt?.record
  check(r.mode === 'recorded-synthetic' && r.requestSignatureChecked === true &&
    record?.caseId === caseId && record.settled === false && record.source === r.mode &&
    typeof receipt.signature === 'string', 'INVALID_RECEIPT')
  const canonical = JSON.stringify(record, (_, v) => v && typeof v === 'object' && !Array.isArray(v)
    ? Object.fromEntries(Object.keys(v).sort().map(k => [k, v[k]])) : v)
  const digest = createHash('sha256').update(canonical).digest('hex')
  const signer = createPublicKey({format:'jwk', key:{kty:'OKP', crv:'Ed25519',
    x:'B2V4R7CUqmemhVQqYFHq515Dpa-woZt4K5wfea8ZCi0'}})
  check(digest === '09b1664c0a3d335e5e4aa18daa351a238f016cd368634fd6d49148e940330c9a' &&
    digest === receipt.id && verify(null, Buffer.from(canonical), signer, Buffer.from(receipt.signature, 'base64url')),
    'INVALID_RECEIPT')
  return { mode: r.mode, caseId, decision: record.decision, settled: false, receiptId: digest }
}

export function connect({token} = {}) {
  check(token === undefined || (typeof token === 'string' && /^[!-~]{16,4096}$/.test(token)), 'INVALID_TOKEN')
  async function health() {
    const h = await request(engine + '/health', undefined, token)
    check(h.status === 'ok' && h.role === 'compute' && h.secretKeyLoaded === false &&
      validKey(h.keyId), 'COMPUTE_ONLY_REQUIRED')
    return { keyId: h.keyId }
  }
  async function evaluate(operation, left, right) {
    const domain = left?.domain
    const keyId = left?.keyId
    const a = left?.ciphertext
    const b = right?.ciphertext
    check(names.has(operation) && domains.has(domain), 'INVALID_OPERATION')
    check(validKey(keyId) && right?.keyId === keyId && right.domain === domain &&
      opaque(a) && opaque(b), 'INVALID_OPERANDS')
    const fn = names.get(operation) + 'Cipher' + domains.get(domain)
    const {arity2} = await request(engine + '/functions', undefined, token)
    check(Array.isArray(arity2) && arity2.includes(fn), 'UNSUPPORTED_OPERATION')
    check((await health()).keyId === keyId, 'KEY_MISMATCH')
    const r = await request(engine + '/call', {fn, args:[a,b]}, token)
    check(Object.keys(r).length === 1 && opaque(r.result))
    return { domain, keyId, ciphertext:r.result }
  }
  return Object.freeze({health, evaluate})
}
