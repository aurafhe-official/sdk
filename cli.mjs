#!/usr/bin/env node
import { status, sample, connect } from './index.mjs'
const command = process.argv[2]
try {
  let data
  if (command === 'status') data = await status()
  else if (command === 'sample') data = await sample(process.argv[3])
  else if (command === 'health') {
    await connect({token:process.env.AURA_ACCESS_TOKEN}).health()
    data = {computeOnlyReported:true}
  } else throw new Error('Usage: node cli.mjs status | sample [case-id] | health')
  console.log(JSON.stringify(data, null, 2))
} catch (e) {
  console.error(/^[A-Z0-9_]+$|^Usage: node cli/.test(e.message) ? e.message : 'REQUEST_FAILED')
  process.exitCode = 1
}
