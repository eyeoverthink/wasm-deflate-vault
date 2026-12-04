# WASM Deflate Vault (`v2.0.0`)

[![CI](https://github.com/eyeoverthink/wasm-deflate-vault/actions/workflows/ci.yml/badge.svg)](https://github.com/eyeoverthink/wasm-deflate-vault/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Zero-dependency, **100% offline** unification of `java__java-rosetta-stone-perfect-v2.html` + `transmutation__Transmutation-Bridge-Key-Encoded.html`:

- **Live Vault Studio:** https://eyeoverthink.github.io/wasm-deflate-vault/
- **Repository:** https://github.com/eyeoverthink/wasm-deflate-vault (`v2.0.0`, Apache-2.0)

## Primitives

1. **Deflate-in-WASM container (`packDeflateWasmContainer` / `unpackAndVerifyWasmContainer`):** Compresses multi-file bundles via `CompressionStream('deflate')` (`78 9c` zlib header) and embeds the payload in a `.wasm` linear-memory Data segment alongside `"wdv.manifest"` (manifest, Ed25519 signature, signer key). The module holds data and four constant-returning functions; inflating happens in JavaScript. File contents may be strings or `Uint8Array` (binary files come back as `Uint8Array`).
   The verifier **never compiles or runs the module**: it parses the bytes, requires exactly the layout this package writes, then checks SHA-256, the Ed25519 signature, and the per-file Merkle root. Inflated size is capped (`maxInflatedBytes`, default 64 MiB).
2. **Per-File RFC 6962 Merkle Inclusion Proofs:** Proves any single file (`getFileMerkleProof` / `verifyFileMerkleProof`) against the signed root.
3. **Standard PKZIP (`0x04034b50` + CRC-32) Builder & Inspector** + **Variation-Selector Signed Carrier Bridge**.

## Trust model (2.0.0)

A signature only means something if you know whose key made it. The verifier therefore **never trusts the key embedded in a vault**: pass the signer's raw Ed25519 public key (64 hex characters) as `expectedPublicKeys`. Without it, or with any other key, the result is `ok: false` and no files are returned. Small-order Ed25519 keys, which verify any message without a private key, are always refused.

```js
const packed = await packDeflateWasmContainer(files, { keyPair });   // packed.publicKeyHex
const res = await unpackAndVerifyWasmContainer(wasmBytes, { expectedPublicKeys: [trustedSignerHex] });
if (res.ok) use(res.files);
```

`decodeBridgeCarrier(text, { expectedPublicKeys })` follows the same rule.

Breaking changes from 1.x: `unpackAndVerifyWasmContainer` and `decodeBridgeCarrier` return `ok: false` without pinned keys; `checks` gains `keyTrusted`.

Known limits: the per-file Merkle tree duplicates an odd node and joins name and content with `0x1f`, so it is **not** RFC 6962 and two different file maps can share a root; use it as a change detector only. The zip writer writes names as given (sanitise `..` and absolute paths yourself).

## Quick Start

```bash
npm install @eyeoverthink/wasm-deflate-vault
npm test
```

## License

Apache-2.0 — see [LICENSE](LICENSE).
