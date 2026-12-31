# AURA Compute SDK

**Developer preview**  ·  JavaScript & TypeScript  ·  Python  ·  Go

Check AURA Compute availability, verify a signed reference decision or send two encrypted operands to a compatible AURA coprocessor. Each client uses its language's standard library. This repository contains public client code only.

[Compute](https://compute.afhe.io) · [MCP integration](https://github.com/aurafhe-official/mcp) · [Security and scope](SECURITY.md)

## First request

Use Node.js 22.14 or later. No wallet, installation or credentials are needed for the first two commands.

```sh
git clone https://github.com/aurafhe-official/sdk.git
cd sdk
node cli.mjs status
node cli.mjs sample
```

| Command | Service | What success establishes |
| --- | --- | --- |
| `status` | AURA Compute | Returns the reported sandbox mode, native job flag and TLS status. |
| `sample` | Signed sandbox | Checks the pinned record and signature for a recorded, synthetic order. No settlement takes place. |
| `health` | Native coprocessor | Checks that the service reports a compute role, no loaded secret key and a key identifier. May require service access. |

**Use synthetic data only.** A signed sample can be replayed. It proves neither fresh execution nor FHE performance. Native evaluation is experimental and requires a separately provisioned encryption provider and compatible service. The public SDK cannot generate keys or decrypt results.

## Connect your application

### JavaScript and TypeScript

Import from a reviewed checkout. The Node entry point includes TypeScript declarations. The package is marked private to prevent accidental npm publication.

```js
import { status, connect } from './index.mjs'

console.log(await status())

// Obtain both envelopes from the same approved local encryption provider.
export async function addEncrypted(left, right) {
  const service = connect({ token: process.env.AURA_ACCESS_TOKEN })
  return service.evaluate('add', left, right)
}
```

Each envelope contains a domain (`int` or `float`), a nonsecret `keyId` and an opaque `ciphertext` string. The result uses the same format. Only the selected operation name and two ciphertext strings are included in the evaluation body. The service must already have the matching evaluation context. The client rejects mismatched keys or domains.

### Python 3.10+

Run from the checkout or include `aura_sdk.py` in your application. Use `Ciphertext(domain, key_id, ciphertext)` for the local provider's output.

```python
import os
from aura_sdk import Client, status

print(status())

def add_encrypted(left, right):
    return Client(os.getenv("AURA_ACCESS_TOKEN")).evaluate("add", left, right)
```

### Go 1.22+

Import the module from a reviewed commit. For local development use a Go workspace with the SDK and your application. Call `aura.Status(ctx)` for availability. Populate `aura.Ciphertext` with the provider's Domain, KeyID and Value.

```go
import (
    "context"
    "os"
    aura "github.com/aurafhe-official/sdk"
)

func addEncrypted(ctx context.Context, left, right aura.Ciphertext) (aura.Ciphertext, error) {
    client, err := aura.New(os.Getenv("AURA_ACCESS_TOKEN"))
    if err != nil {
        return aura.Ciphertext{}, err
    }
    return client.Evaluate(ctx, "add", left, right)
}
```

## Native evaluation

Run `node cli.mjs health` to check the native endpoint. Supply a service token through your deployment's secret manager if required. Never place a token in a URL, a browser bundle or a commit.

1. Encrypt locally in a separate, approved client. Keep the decryption key with the data owner.
2. Choose `add`, `sub`, `mul` or `div`. The SDK checks the advertised operations and the active compute context before submitting the ciphertext pair to `https://api.afhe.io:8443/call`.
3. Decrypt and verify locally. Before integration, check a known synthetic result, a rejected mismatched key and the provider's numeric limits. Never authorize a payment from a transport response alone.

A failed request returns an error. The client never substitutes a sandbox result. Check the service and its TLS certificate if health is unavailable. Keep certificate verification enabled.

## Reproduce the checks

```sh
node --test test/*.test.mjs
python3 -B -m unittest discover -s test
go test ./...
go vet ./...
```

The offline suite includes 13 public exchange and lending decision vectors. These check expected outcomes in plaintext. Transport tests use synthetic stand-ins to verify request shape and refusal behavior. Run the three CLI checks separately for network diagnostics.

[MIT license](LICENSE) covers the public files in this repository.
