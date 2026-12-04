# WASM Deflate Vault (`v1.0.0`)

[![CI](https://github.com/eyeoverthink/wasm-deflate-vault/actions/workflows/ci.yml/badge.svg)](https://github.com/eyeoverthink/wasm-deflate-vault/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Zero-dependency, **100% offline** unification of `java__java-rosetta-stone-perfect-v2.html` + `transmutation__Transmutation-Bridge-Key-Encoded.html`:

- **Live Vault Studio:** https://eyeoverthink.github.io/wasm-deflate-vault/
- **Repository:** https://github.com/eyeoverthink/wasm-deflate-vault (`v1.0.0`, Apache-2.0)

## Primitives

1. **Self-Extracting Deflate-in-WASM (`packDeflateWasmContainer` / `unpackAndVerifyWasmContainer`):** Compresses multi-file bundles via `CompressionStream('deflate')` (`78 9c` zlib header), embeds the payload into a `.wasm` linear-memory Data segment alongside `"wdv.manifest"`, instantiates via native `WebAssembly.instantiate()`, and verifies magic `0x57445631`, SHA-256, Ed25519 signature, and RFC 6962 Merkle root.
2. **Per-File RFC 6962 Merkle Inclusion Proofs:** Proves any single file (`getFileMerkleProof` / `verifyFileMerkleProof`) against the signed root.
3. **Standard PKZIP (`0x04034b50` + CRC-32) Builder & Inspector** + **Variation-Selector Signed Carrier Bridge**.

## Quick Start

```bash
npm install @eyeoverthink/wasm-deflate-vault
npm test
```

## License

Apache-2.0 — see [LICENSE](LICENSE).
