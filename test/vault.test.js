import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  VERSION,
  VAULT_MAGIC,
  buildZipArchive,
  inspectZipArchive,
  buildFileMerkleTree,
  getFileMerkleProof,
  verifyFileMerkleProof,
  packDeflateWasmContainer,
  unpackAndVerifyWasmContainer,
  findWasmDataSegmentByteOffset,
  encodeBridgeCarrier,
  decodeBridgeCarrier,
} from "../src/wasm-deflate-vault.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const SAMPLE_FILES = {
  "Main.java": "public class Main { public static void main(String[] args) { System.out.println(42); } }",
  "LinkedList.java": "public class LinkedList<T> { Node<T> head; public int size() { return 0; } }",
  "MerkleBridge.java": "public class MerkleBridge { public static String tag() { return \"WDV1\"; } }",
};

test("Package parity: src/wasm-deflate-vault.js and docs/wasm-deflate-vault.js are byte-identical", (t) => {
  assert.equal(VERSION, "1.0.0");
  assert.equal(VAULT_MAGIC, 0x57445631);
  const docsPath = path.join(__dirname, "../docs/wasm-deflate-vault.js");
  if (!fs.existsSync(docsPath)) { t.skip("docs/ not included in published npm tarball"); return; }
  const a = fs.readFileSync(path.join(__dirname, "../src/wasm-deflate-vault.js"), "utf8");
  const b = fs.readFileSync(docsPath, "utf8");
  assert.equal(a, b);
});

test("Deflate-in-WASM packs zlib 78 9c bundle, instantiates via WebAssembly.instantiate(), & rejects 1-byte tamper", async () => {
  const packed = await packDeflateWasmContainer(SAMPLE_FILES);
  assert.equal(packed.manifest.compressed, true);
  assert.equal(packed.manifest.zlibHeaderHex, "789c");
  assert.equal(packed.wasmBytes[0], 0x00);
  assert.equal(packed.wasmBytes[1], 0x61);
  assert.equal(packed.wasmBytes[2], 0x73);
  assert.equal(packed.wasmBytes[3], 0x6d);

  const unpacked = await unpackAndVerifyWasmContainer(packed.wasmBytes);
  assert.equal(unpacked.ok, true);
  assert.deepEqual(unpacked.checks, { magicOk: true, sha256Ok: true, signatureOk: true, merkleOk: true });
  assert.deepEqual(unpacked.files, SAMPLE_FILES);

  // Flip 1 byte in active Data segment payload -> fails SHA-256 check fail-closed
  const dataOff = findWasmDataSegmentByteOffset(packed.wasmBytes);
  assert.ok(dataOff > 0);
  const mutated = new Uint8Array(packed.wasmBytes);
  mutated[dataOff + 5] ^= 0xff;
  const tampered = await unpackAndVerifyWasmContainer(mutated);
  assert.equal(tampered.ok, false);
  assert.equal(tampered.checks.sha256Ok, false);
});

test("Per-file RFC 6962 Merkle sibling proofs verify clean file & reject 1-char edit", async () => {
  const tree = await buildFileMerkleTree(SAMPLE_FILES);
  const proof = getFileMerkleProof(tree, "LinkedList.java");
  const valid = await verifyFileMerkleProof({
    filename: "LinkedList.java",
    content: SAMPLE_FILES["LinkedList.java"],
    ...proof,
  });
  assert.equal(valid.ok, true);

  const forged = await verifyFileMerkleProof({
    filename: "LinkedList.java",
    content: SAMPLE_FILES["LinkedList.java"] + " ",
    ...proof,
  });
  assert.equal(forged.ok, false);
});

test("PKZIP (0x04034b50 + CRC-32) builder/inspector & Variation-Selector Ed25519 bridge carrier", async () => {
  const zip = buildZipArchive(SAMPLE_FILES);
  assert.equal(zip[0], 0x50); // 'P'
  assert.equal(zip[1], 0x4b); // 'K'
  const inspected = inspectZipArchive(zip);
  assert.equal(inspected.ok, true);
  assert.equal(inspected.entryCount, 3);
  assert.ok(inspected.entries.every((e) => e.crcValid));

  // Mutate 1 byte in first filename (CD mismatch) and 1 byte in data (CRC-32 mismatch) -> both fail
  const badNameZip = new Uint8Array(zip);
  badNameZip[35] ^= 0x01;
  assert.equal(inspectZipArchive(badNameZip).ok, false);

  const badDataZip = new Uint8Array(zip);
  badDataZip[60] ^= 0xff;
  assert.equal(inspectZipArchive(badDataZip).ok, false);

  // Signed manifest bridge over Unicode Variation Selectors
  const packed = await packDeflateWasmContainer(SAMPLE_FILES);
  const bridged = encodeBridgeCarrier(packed.envelope, "📦");
  const verifiedBridge = await decodeBridgeCarrier(bridged.carrier);
  assert.equal(verifiedBridge.ok, true);
  assert.equal(verifiedBridge.signatureValid, true);
  assert.equal(verifiedBridge.manifest.merkleRootHex, packed.manifest.merkleRootHex);

  // Mutate middle variation selector -> fails verification cleanly
  const chars = Array.from(bridged.carrier);
  chars[25] = "\uFE00";
  const brokenBridge = await decodeBridgeCarrier(chars.join(""));
  assert.equal(brokenBridge.ok, false);
});
