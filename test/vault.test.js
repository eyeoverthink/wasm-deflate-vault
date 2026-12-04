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
  isSmallOrderKey,
  publicKeyToHex,
} from "../src/wasm-deflate-vault.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const SAMPLE_FILES = {
  "Main.java": "public class Main { public static void main(String[] args) { System.out.println(42); } }",
  "LinkedList.java": "public class LinkedList<T> { Node<T> head; public int size() { return 0; } }",
  "MerkleBridge.java": "public class MerkleBridge { public static String tag() { return \"WDV1\"; } }",
};

test("Package parity: src/wasm-deflate-vault.js and docs/wasm-deflate-vault.js are byte-identical", (t) => {
  assert.equal(VERSION, "2.0.0");
  assert.equal(VAULT_MAGIC, 0x57445631);
  const docsPath = path.join(__dirname, "../docs/wasm-deflate-vault.js");
  if (!fs.existsSync(docsPath)) { t.skip("docs/ not included in published npm tarball"); return; }
  const a = fs.readFileSync(path.join(__dirname, "../src/wasm-deflate-vault.js"), "utf8");
  const b = fs.readFileSync(docsPath, "utf8");
  assert.equal(a, b);
});

test("Deflate-in-WASM packs zlib 78 9c bundle, verifies it without running it, & rejects 1-byte tamper", async () => {
  const packed = await packDeflateWasmContainer(SAMPLE_FILES);
  assert.equal(packed.manifest.compressed, true);
  assert.equal(packed.manifest.zlibHeaderHex, "789c");
  assert.equal(packed.wasmBytes[0], 0x00);
  assert.equal(packed.wasmBytes[1], 0x61);
  assert.equal(packed.wasmBytes[2], 0x73);
  assert.equal(packed.wasmBytes[3], 0x6d);

  const unpacked = await unpackAndVerifyWasmContainer(packed.wasmBytes, { expectedPublicKeys: packed.publicKeyHex });
  assert.equal(unpacked.ok, true);
  assert.deepEqual(unpacked.checks, { magicOk: true, sha256Ok: true, keyTrusted: true, signatureOk: true, merkleOk: true });
  assert.deepEqual(unpacked.files, SAMPLE_FILES);

  // Flip 1 byte in active Data segment payload -> fails SHA-256 check fail-closed
  const dataOff = findWasmDataSegmentByteOffset(packed.wasmBytes);
  assert.ok(dataOff > 0);
  const mutated = new Uint8Array(packed.wasmBytes);
  mutated[dataOff + 5] ^= 0xff;
  const tampered = await unpackAndVerifyWasmContainer(mutated, { expectedPublicKeys: packed.publicKeyHex });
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
  const verifiedBridge = await decodeBridgeCarrier(bridged.carrier, { expectedPublicKeys: packed.publicKeyHex });
  assert.equal(verifiedBridge.ok, true);
  assert.equal(verifiedBridge.signatureValid, true);
  assert.equal(verifiedBridge.manifest.merkleRootHex, packed.manifest.merkleRootHex);

  // Mutate middle variation selector -> fails verification cleanly
  const chars = Array.from(bridged.carrier);
  chars[25] = "\uFE00";
  const brokenBridge = await decodeBridgeCarrier(chars.join(""), { expectedPublicKeys: packed.publicKeyHex });
  assert.equal(brokenBridge.ok, false);
});

// ---------------------------------------------------------------------------
// Regression tests for the 2026-12-04 review.
// ---------------------------------------------------------------------------

const uleb = (v) => { const o = []; do { let b = v & 0x7f; v >>>= 7; if (v) b |= 0x80; o.push(b); } while (v); return o; };
const SMALL_ORDER_SPKI_B64 = Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from("01" + "00".repeat(31), "hex")]).toString("base64");
const ZERO_SIG_B64 = Buffer.from("01" + "00".repeat(63), "hex").toString("base64");

function replaceManifest(wasm, envelope) {
  // swap the trailing wdv.manifest custom section for one holding `envelope`
  let p = 8; let start = -1; let end = -1;
  while (p < wasm.length) { const s = p, id = wasm[p++]; let len = 0, sh = 0, b; do { b = wasm[p++]; len |= (b & 0x7f) << sh; sh += 7; } while (b & 0x80); if (id === 0) { start = s; end = p + len; } p += len; }
  const body = [0x0c, ...Buffer.from("wdv.manifest"), ...Buffer.from(JSON.stringify(envelope))];
  return Uint8Array.from([...wasm.subarray(0, start), 0, ...uleb(body.length), ...body, ...wasm.subarray(end)]);
}

test("Review: a module with a looping start function is refused without being run", async () => {
  // This module would never return if instantiated (start = `loop br 0 end`). The verifier must not run it.
  const custom = [0x0c, ...Buffer.from("wdv.manifest"), ...Buffer.from(JSON.stringify({ manifest: { fileCount: 1 }, signatureB64: "", publicKeySpkiB64: "" }))];
  const wasm = Uint8Array.from([
    0, 0x61, 0x73, 0x6d, 1, 0, 0, 0,
    1, 4, 1, 0x60, 0, 0,
    3, 2, 1, 0,
    8, 1, 0,
    10, 9, 1, 7, 0, 0x03, 0x40, 0x0c, 0, 0x0b, 0x0b,
    0, custom.length, ...custom,
  ]);
  assert.equal(WebAssembly.validate(wasm), true);
  const original = WebAssembly.instantiate;
  let instantiated = false;
  WebAssembly.instantiate = async (...a) => { instantiated = true; return original(...a); };
  try {
    const t0 = Date.now();
    const r = await unpackAndVerifyWasmContainer(wasm, { expectedPublicKeys: "11".repeat(32) });
    assert.equal(r.ok, false);
    assert.ok(Date.now() - t0 < 2000);
  } finally {
    WebAssembly.instantiate = original;
  }
  assert.equal(instantiated, false);
});

test("Review: a vault is never compiled or instantiated, even when it verifies", async () => {
  const packed = await packDeflateWasmContainer({ "a.txt": "hello" });
  const orig = { i: WebAssembly.instantiate, c: WebAssembly.compile, M: WebAssembly.Module };
  let touched = false;
  WebAssembly.instantiate = async () => { touched = true; throw new Error("no"); };
  WebAssembly.compile = async () => { touched = true; throw new Error("no"); };
  try {
    const r = await unpackAndVerifyWasmContainer(packed.wasmBytes, { expectedPublicKeys: packed.publicKeyHex });
    assert.equal(r.ok, true);
  } finally {
    WebAssembly.instantiate = orig.i; WebAssembly.compile = orig.c;
  }
  assert.equal(touched, false);
});

test("Review: extra sections (e.g. a start function) make a vault non-canonical", async () => {
  const packed = await packDeflateWasmContainer({ "a.txt": "hello" });
  const w = packed.wasmBytes;
  // insert an extra custom section right after the header
  const extra = [0, 3, 1, 0x78, 0x00];
  const mutated = Uint8Array.from([...w.subarray(0, 8), ...extra, ...w.subarray(8)]);
  const r = await unpackAndVerifyWasmContainer(mutated, { expectedPublicKeys: packed.publicKeyHex });
  assert.equal(r.ok, false);
  assert.equal(r.error, "NON_CANONICAL_VAULT_MODULE");
});

test("Review: no pinned key, a different key, or the small-order key is never trusted", async () => {
  const signer = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const other = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const signerHex = await publicKeyToHex(signer.publicKey);
  const otherHex = await publicKeyToHex(other.publicKey);
  const packed = await packDeflateWasmContainer({ "invoice.txt": "pay alice" }, { keyPair: signer });
  assert.equal(packed.publicKeyHex, signerHex);

  const none = await unpackAndVerifyWasmContainer(packed.wasmBytes);
  assert.equal(none.ok, false);
  assert.equal(none.error, "NO_EXPECTED_PUBLIC_KEYS");
  assert.equal(none.files, undefined);

  const wrong = await unpackAndVerifyWasmContainer(packed.wasmBytes, { expectedPublicKeys: [otherHex] });
  assert.equal(wrong.ok, false);
  assert.equal(wrong.error, "SIGNER_NOT_TRUSTED");

  const right = await unpackAndVerifyWasmContainer(packed.wasmBytes, { expectedPublicKeys: [otherHex, signerHex.toUpperCase()] });
  assert.equal(right.ok, true);

  // Keyless forgery: small-order key, R = identity, S = 0, edited manifest.
  const forgedEnv = {
    manifest: { ...packed.manifest, issuedAt: "1999-01-01T00:00:00Z", note: "no private key used" },
    signatureB64: ZERO_SIG_B64,
    publicKeySpkiB64: SMALL_ORDER_SPKI_B64,
    edFxTag: "ED-FX:FORGED",
  };
  const forged = replaceManifest(packed.wasmBytes, forgedEnv);
  const smallHex = "01" + "00".repeat(31);
  assert.equal(isSmallOrderKey(smallHex), true);
  for (const keys of [undefined, signerHex, smallHex, [smallHex, signerHex]]) {
    const r = await unpackAndVerifyWasmContainer(forged, { expectedPublicKeys: keys });
    assert.equal(r.ok, false);
    assert.equal(r.checks.signatureOk, false);
  }
  const bridge = await decodeBridgeCarrier(encodeBridgeCarrier(forgedEnv).carrier, { expectedPublicKeys: smallHex });
  assert.equal(bridge.ok, false);
  assert.equal(bridge.error, "WEAK_SIGNER_KEY");

  // A real signature from an unpinned key does not pass the bridge either.
  const b2 = await decodeBridgeCarrier(encodeBridgeCarrier(packed.envelope).carrier);
  assert.equal(b2.ok, false);
  assert.equal(b2.signatureValid, false);
});

test("Review: isSmallOrderKey covers the blocklist and the sign-bit variants", () => {
  assert.equal(isSmallOrderKey("00".repeat(32)), true);
  assert.equal(isSmallOrderKey("01" + "00".repeat(31)), true);
  assert.equal(isSmallOrderKey("01" + "00".repeat(30) + "80"), true);
  assert.equal(isSmallOrderKey("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"), true);
  assert.equal(isSmallOrderKey("not-hex"), true);
  assert.equal(isSmallOrderKey("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"), false);
});

test("Review: binary (Uint8Array) files round-trip exactly", async () => {
  const bin = new Uint8Array(256);
  for (let i = 0; i < 256; i++) bin[i] = i;
  const files = { "bin.dat": bin, "note.txt": "text", "empty.bin": new Uint8Array(0) };
  const packed = await packDeflateWasmContainer(files);
  const r = await unpackAndVerifyWasmContainer(packed.wasmBytes, { expectedPublicKeys: packed.publicKeyHex });
  assert.equal(r.ok, true);
  assert.equal(r.checks.merkleOk, true);
  assert.ok(r.files["bin.dat"] instanceof Uint8Array);
  assert.deepEqual(Array.from(r.files["bin.dat"]), Array.from(bin));
  assert.equal(r.files["note.txt"], "text");
  assert.equal(r.files["empty.bin"].length, 0);
});

test("Review: findWasmDataSegmentByteOffset points at the payload for every size", async () => {
  for (const n of [1, 10, 60, 200, 8000, 40000]) {
    const bytes = new Uint8Array(n);
    crypto.getRandomValues(bytes.subarray(0, Math.min(n, 65536)));
    const packed = await packDeflateWasmContainer({ "f.bin": bytes });
    const off = findWasmDataSegmentByteOffset(packed.wasmBytes);
    const payload = packed.wasmBytes.subarray(off, off + packed.manifest.payloadLen);
    assert.equal(Buffer.from(payload.subarray(0, 2)).toString("hex"), packed.manifest.zlibHeaderHex, `n=${n}`);
    const h = Buffer.from(await crypto.subtle.digest("SHA-256", payload)).toString("hex");
    assert.equal(h, packed.manifest.payloadSha256Hex, `n=${n}`);
  }
  assert.equal(findWasmDataSegmentByteOffset(new Uint8Array([1, 2, 3])), -1);
});

test("Review: inflating is capped", async () => {
  const packed = await packDeflateWasmContainer({ "big.txt": "A".repeat(2 * 1024 * 1024) });
  const r = await unpackAndVerifyWasmContainer(packed.wasmBytes, { expectedPublicKeys: packed.publicKeyHex, maxInflatedBytes: 1024 * 1024 });
  assert.equal(r.ok, false);
  assert.equal(r.error, "INFLATED_PAYLOAD_TOO_LARGE");
});

test("Review: bridge carrier ignores variation selectors outside the payload run", async () => {
  const packed = await packDeflateWasmContainer({ "a.txt": "hi" });
  const c = encodeBridgeCarrier(packed.envelope).carrier;
  const r = await decodeBridgeCarrier("I \u2764\ufe0f this " + c, { expectedPublicKeys: packed.publicKeyHex });
  assert.equal(r.ok, true);
});

test("Review: buildZipArchive handles 70,000 entries", () => {
  const many = Object.fromEntries(Array.from({ length: 70000 }, (_, i) => [`f${i}`, ""]));
  const zip = buildZipArchive(many);
  assert.equal(zip[0], 0x50);
});
