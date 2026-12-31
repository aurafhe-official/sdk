# Security and disclosure

Please use [private vulnerability reporting](https://github.com/aurafhe-official/sdk/security/advisories/new). Include a minimal synthetic reproduction, the client version and the class of impact. Leave out credentials, real ciphertexts, private source, key material and customer information.

## Trust boundary

- Run this preview on a trusted backend with a supported runtime. The clients use fixed HTTPS origins, reject redirects and bound response reads. The optional bearer credential goes only to the native API. Keep secrets out of logs, crash reports and command arguments.
- The caller must ensure the values are genuine encrypted outputs. Format checks cannot identify all plaintext. The wire profile accepts printable non-space ASCII strings of 16 bytes to 2 MiB, excluding numeric-looking values. Use a compatible owner-side encoder. Never pad plaintext to pass validation.
- A health response is a service claim. It does not attest a machine, bind an evaluation to a key, prove correct computation or rule out a context change between calls. The operator can observe timing, network identity, operation and payload sizes. This SDK provides no payment routing or anonymity guarantee.
- Each signed sandbox case is pinned to a specific public reference receipt. A changed signing key or record requires independent review. Do not automatically update either pin from a live response.
- Before production use, require independently reviewed key custody, authenticated context binding, replay controls and result verification. Keep real financial data and settlement disabled during integration.

## Release process

This repository is a distribution copy. Review changes in private before exporting individual files. Never push development history, binaries, archives, compiled clients, source maps, logs or secret configuration. Review the full bytes, metadata and package contents independently. Keep branch and tag writes restricted. Local ignore rules are an additional precaution and cannot prevent forced additions. No release job or npm publishing credential is required.
