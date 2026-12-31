# AURA Compute SDK

**Developer preview 2** · Node.js 22.14+ · TypeScript · Python 3.10+ · Go 1.22+

Connect an application to [AURA Compute](https://compute.afhe.io), verify a signed decision, and integrate an owner-controlled encryption provider. The public client ships no engine, keys or native binaries.

[First request](#first-request) · [Install](#add-to-an-application) · [Provider contract](#connect-your-encryption-provider) · [Checks](#verify-the-integration) · [Security](SECURITY.md)

## First request

In this release directory, run these commands without installing any dependencies.

```sh
node cli.mjs status
node cli.mjs sample order-pass
node cli.mjs sample borrow-excess
```

The two samples should return `decision: true` and `decision: false` respectively. Both must return `mode: "recorded-synthetic"` and `settled: false`. Each client signs a request with an ephemeral key and verifies the pinned record digest and Ed25519 signature. The decision is a replayable reference result. It cannot authorize a payment or demonstrate new FHE execution.

| Choose a path | Requirements | What you can check |
| --- | --- | --- |
| Hosted samples | Internet access | HTTP integration, signatures, approval and rejection handling |
| Local encrypted test | Optional node-seal library | Real encrypted addition with Microsoft SEAL and an in-process test transport |
| Native AURA evaluation | Healthy coprocessor, compatible owner provider and service access | Encrypted arithmetic with local result verification |

**Use synthetic inputs only.** If the native service is offline, the SDK returns an error. It never substitutes a recorded result. A native provider is distributed separately.

## Add to an application

Use a reviewed copy of this release. In the commands below, `../sdk` is its path relative to your application. The npm package is marked private to prevent accidental publication. Install from the source directory rather than relying on a registry name.

### JavaScript and TypeScript

```sh
npm install --install-links --ignore-scripts ../sdk
npx --no-install aura-compute sample order-limit
```

```js
import { status, sample, cases, connect } from '@aurafhe/sdk'

console.log(await status())
const receipt = await sample('borrow-equal')
console.log(receipt.caseId, receipt.decision, receipt.settled)
```

Use ES modules. For TypeScript use NodeNext module resolution. [verify.mts](examples/verify.mts) shows the signed request and a typed integration function. The optional native token belongs on your backend.

### Python

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install "../sdk[samples]"
python ../sdk/examples/verify.py
```

```python
from aura_sdk import Client, Ciphertext, sample, status

print(status())
print(sample('order-balance'))
```

The samples extra installs cryptography for Ed25519. Use `python -m pip install ../sdk` for just the status and native transport. [verify.py](examples/verify.py) only makes public requests unless you invoke its integration function.

### Go

From a new application directory, point your module at the reviewed local source.

```sh
go mod init example.org/aura-integration
go mod edit -replace github.com/aurafhe-official/sdk=../sdk
go mod edit -require github.com/aurafhe-official/sdk@v0.0.0
go run ../sdk/examples/go/main.go
```

Use `import aura "github.com/aurafhe-official/sdk"`. [main.go](examples/go/main.go) demonstrates a bounded context, status lookup, error handling and a signed decision.

### Supported cases

| Decision | Case identifiers |
| --- | --- |
| Approve | `order-pass`, `borrow-equal`, `borrow-max` |
| Decline | `order-balance`, `order-limit`, `order-zero`, `borrow-excess` |

Enumerate them using `cases` in JavaScript, `CASES` in Python or `aura.Cases()` in Go. Custom order data is never accepted by the sample API.

## Connect your encryption provider

First run `node cli.mjs health`. It contacts the native service. If your deployment requires authentication, configure `AURA_ACCESS_TOKEN` using a secret manager. It is a service credential, never a decryption key.

Implement local encryption and decryption inside your trusted application. The provider must return ciphertexts compatible with the provisioned AURA evaluation context. Do not send another engine's ciphertexts to AURA. This SDK does not implement the proprietary provider.

| Language | Provider methods | Run the 25 + 17 check | Submit a pair |
| --- | --- | --- | --- |
| JS / TS | `encryptInt(bigint)`, `decryptInt(envelope)` returning bigint | `await client.checkProvider(provider)` | `await client.evaluate('add', a, b)` |
| Python | `encrypt_int(int)`, `decrypt_int(envelope)` returning int | `client.check_provider(provider)` | `client.evaluate('add', a, b)` |
| Go | `aura.LocalProvider` | `client.CheckProvider(ctx, provider)` | `client.Evaluate(ctx, "add", a, b)` |

```js
import { connect } from '@aurafhe/sdk'

export async function verifyConnection(provider) {
  const client = connect({ token: process.env.AURA_ACCESS_TOKEN })
  await client.checkProvider(provider)
  return client
}
```

For Python use `Client(os.getenv("AURA_ACCESS_TOKEN"))`. For Go use `aura.New(os.Getenv("AURA_ACCESS_TOKEN"))` and handle the returned error. Provider checks perform one synthetic addition and require exactly 42 after local decryption. A successful check demonstrates a matching result for this pair only.

- Pass `{ domain, keyId, ciphertext }`, Python `Ciphertext(domain, key_id, ciphertext)` or Go `aura.Ciphertext{Domain: d, KeyID: id, Value: ct}`. Do not pass customer inputs as strings. See [wire constraints](SECURITY.md).
- Supported operations are `add`, `sub`, `mul` and `div` over `int` or `float` when advertised by the service. Both inputs must share a domain and key ID. Check numeric range and rounding with the provider.
- The SDK checks supported functions and the reported compute role, active key ID and absence of a secret key. Only an operation name and two ciphertexts are posted to the native evaluation route. Decrypt locally. Never log operands or credentials.

| Failure | Next step |
| --- | --- |
| HTTP 401 or 403 | Check service access and the backend credential. |
| HTTP 503, timeout or TLS failure | Check service availability and certificate validity. Stop native work until resolved. |
| Unsupported operation or key mismatch | Verify advertised capabilities and the provisioned context. Never relabel ciphertexts. |
| Invalid receipt or wrong result | Reject the response. Review the signer or provider with the service owner. |

## Verify the integration

Run the offline suite from this release directory.

```sh
node --test test/*.test.mjs
python3 -B -m unittest discover -s test
go test ./...
go vet ./...
```

The 13 offline decision vectors check expected outcomes in plaintext. Transport tests also check refusals, output validation and a wrong locally decrypted result.

For an optional encrypted integration test, use an isolated copy of this directory and Node 24. The external dependency stays outside the public SDK package. No credentials are needed.

```sh
npm install --no-save --package-lock=false --ignore-scripts node-seal@7.0.0
node --test examples/local-seal.test.mjs
```

This test replaces the network with a local test handler. Microsoft SEAL encrypts, adds and decrypts, using temporary keys. It does not contact the native AURA endpoint. See the [source](examples/local-seal.test.mjs) before adapting a provider.

[MIT license](LICENSE) · [Private security reports](https://github.com/aurafhe-official/sdk/security/advisories/new)
