import { status, sample, connect } from '@aurafhe/sdk'
import type { LocalProvider, Ciphertext } from '@aurafhe/sdk'

console.log(await status())
const receipt = await sample('borrow-excess')
if (receipt.decision || receipt.settled) throw new Error('Unexpected reference result')
console.log(receipt)

// Call only after the owner provider and compute endpoint have been provisioned.
// The optional token is an API credential, never an encryption key.
export async function integrate(provider: LocalProvider, token?: string) {
  const client = connect({token})
  await client.checkProvider(provider)
  return async function add(a: Ciphertext, b: Ciphertext) {
    return client.evaluate('add', a, b)
  }
}
