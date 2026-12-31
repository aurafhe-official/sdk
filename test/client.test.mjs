import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { connect, sample, status } from '../index.mjs'

const left = {domain:'int',keyId:'owner',ciphertext:'fixture-encrypted-A'}
const right = {...left,ciphertext:'fixture-encrypted-B'}
const health = {status:'ok',role:'compute',secretKeyLoaded:false,keyId:'owner'}
const client = connect()
const evaluate = () => client.evaluate('add',left,right)
function stub(t, replies) {
  const sent = []
  t.mock.method(globalThis, 'fetch', async (url, opts) => {
    sent.push({url, ...opts})
    const data = replies.shift()
    return data instanceof Response ? data : Response.json(data)
  })
  return sent
}
test('only the function and ciphertexts leave the client',async t=>{
  const calls = stub(t,[{arity2:['AddCipherInt']},health,{result:right.ciphertext}])
  assert.deepEqual(await evaluate(),right)
  assert.deepEqual(calls.map(c=>new URL(c.url).pathname),['/functions','/health','/call'])
  assert.ok(calls.every(c=>c.redirect==='error' && c.url.startsWith('https://api.afhe.io:8443/')))
  assert.deepEqual(JSON.parse(calls[2].body),{fn:'AddCipherInt',args:[left.ciphertext,right.ciphertext]})
})
for (const change of [{secretKeyLoaded:true},{secretKeyLoaded:null},{role:'owner'},{keyId:'other'},{status:'down'}]) {
  test('refuse unsafe health '+JSON.stringify(change),async t=>{
    const calls = stub(t,[{arity2:['AddCipherInt']},{...health,...change}])
    await assert.rejects(evaluate(),/COMPUTE_ONLY_REQUIRED|KEY_MISMATCH/)
    assert.equal(calls.length,2)
  })
}
test('invalid operations and operands fail before network access',async t=>{
  const calls = stub(t,[])
  await assert.rejects(client.evaluate('decrypt',left,right))
  for(const delta of [{domain:'float'},{keyId:'other'},{ciphertext:'25'},{ciphertext:'x'.repeat(2097153)}]){
    await assert.rejects(client.evaluate('add',left,{...right,...delta}))
  }
  assert.equal(calls.length,0)
})
test('unsupported arithmetic stops before sending data',async t=>{
  const calls=stub(t,[{arity2:[]}])
  await assert.rejects(evaluate(),/UNSUPPORTED/)
  assert.equal(calls.length,1)
})
test('public status receives no authorization',async t=>{
  const calls = stub(t,[{nativeJobs:false,service:{tls:'expired'},sandbox:'recorded'}])
  assert.equal((await status()).nativeJobs,false)
  assert.equal(calls[0].headers.authorization,undefined)
})
test('reject malformed or untrusted receipts',async t=>{
  stub(t,[{mode:'recorded-synthetic',requestSignatureChecked:true,
    receipt:{record:{caseId:'order-pass',source:'recorded-synthetic',settled:false},signature:'fake'}}])
  await assert.rejects(sample(),/INVALID_RECEIPT/)
})
test('redact authorization and server diagnostics',async t=>{
  stub(t,[new Response('private diagnostic',{status:403})])
  await assert.rejects(client.health(),{message:'HTTP_403'})
})
test('reject unexpected response fields',async t=>{
  stub(t,[{arity2:['AddCipherInt']},health,{result:left.ciphertext,extra:true}])
  await assert.rejects(evaluate(),/INVALID_RESPONSE/)
})
test('refuse invalid credentials',()=>assert.throws(()=>connect({token:'bad\nvalue'})))
const cases=JSON.parse(readFileSync(new URL('./decisions.json',import.meta.url)))
assert.equal(new Set(cases.map(r=>r.id)).size,13)
for(const {id,inputs,expected} of cases){
  test('offline decision vector '+id,()=>{
    const [amount,available,limit]=inputs.map(BigInt)
    assert.equal(amount>0n && amount<=available && amount<=limit,expected)
  })
}

test('only named sandbox cases can be sent',async t=>{
  const calls=stub(t,[])
  await assert.rejects(sample('arbitrary'),/INVALID_CASE/)
  assert.equal(calls.length,0)
})
for (const expected of [42n,43n]) {
  test('provider check with decrypted value '+expected,async t=>{
    const calls=stub(t,[health,{arity2:['AddCipherInt']},health,{result:right.ciphertext}])
    const provider={
      encryptInt:n=>n===25n? left:right,
      decryptInt:r=>{assert.deepEqual(r,right); return expected}
    }
    const check=client.checkProvider(provider)
    if(expected===42n) assert.deepEqual(await check,{operation:'add', verified:true})
    else await assert.rejects(check,/WRONG_RESULT/)
    assert.equal(calls.filter(c=>c.method==='POST').length,1)
  })
}
test('unavailable service stops before provider access',async t=>{
  stub(t,[new Response(null,{status:503})])
  const local=t.mock.fn()
  await assert.rejects(client.checkProvider({encryptInt:local,decryptInt:local}),/HTTP_503/)
  assert.equal(local.mock.callCount(),0)
})
