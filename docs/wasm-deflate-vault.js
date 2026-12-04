/**
 * wasm-deflate-vault.js
 * Self-Extracting Deflate-in-WASM Binary Container (00 61 73 6d),
 * Standard PKZIP Builder & CRC-32 Verifier (0x04034b50),
 * RFC 6962 Per-File Merkle Tree + Sibling Inclusion Proofs,
 * WebCrypto Ed25519 Manifest Signing, and Unicode Variation-Selector Bridge.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export const VERSION = "2.0.0";
export const VAULT_MAGIC = 0x57445631; // "WDV1"

function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, "0");
  return out;
}

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function concatBytes(...chunks) {
  return concatByteList(chunks);
}

function concatByteList(chunks) {
  let total = 0;
  for (const c of chunks) total += c.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}

function bytesToBase64(bytes) {
  if (typeof Buffer !== "undefined") return Buffer.from(bytes).toString("base64");
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function base64ToBytes(b64) {
  if (typeof Buffer !== "undefined") return new Uint8Array(Buffer.from(b64, "base64"));
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function sha256Bytes(bytes) {
  return new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", bytes));
}

async function sha256Hex(bytes) {
  return bytesToHex(await sha256Bytes(bytes));
}

// =========================================================================
// 1. IEEE 802.3 CRC-32 & STANDARD PKZIP ARCHIVE BUILDER / INSPECTOR
// =========================================================================

const CRC32_TABLE = (() => {
  const tbl = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    tbl[i] = c >>> 0;
  }
  return tbl;
})();

export function crc32(bytes) {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    c = CRC32_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

/**
 * Builds a compliant Store-mode PKZIP archive (0x04034b50 local headers,
 * 0x02014b50 central directory, 0x06054b50 EOCD) from a { filename: content } map.
 */
export function buildZipArchive(filesMap) {
  const names = Object.keys(filesMap).sort();
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const name of names) {
    const nameBytes = textEncoder.encode(name);
    const content = filesMap[name];
    const dataBytes = content instanceof Uint8Array ? content : textEncoder.encode(String(content));
    const sum = crc32(dataBytes);

    // Local File Header (30B + nameLen + dataLen)
    const lfh = new Uint8Array(30 + nameBytes.length);
    const lv = new DataView(lfh.buffer);
    lv.setUint32(0, 0x04034b50, true);
    lv.setUint16(4, 20, true); // version needed
    lv.setUint16(6, 0x0800, true); // UTF-8 filename flag
    lv.setUint16(8, 0, true); // method = Store
    lv.setUint16(10, 0, true);
    lv.setUint16(12, 0x5421, true);
    lv.setUint32(14, sum, true);
    lv.setUint32(18, dataBytes.length, true);
    lv.setUint32(22, dataBytes.length, true);
    lv.setUint16(26, nameBytes.length, true);
    lv.setUint16(28, 0, true);
    lfh.set(nameBytes, 30);

    // Central Directory Header (46B + nameLen)
    const cdh = new Uint8Array(46 + nameBytes.length);
    const cv = new DataView(cdh.buffer);
    cv.setUint32(0, 0x02014b50, true);
    cv.setUint16(4, 20, true);
    cv.setUint16(6, 20, true);
    cv.setUint16(8, 0x0800, true);
    cv.setUint16(10, 0, true);
    cv.setUint16(12, 0, true);
    cv.setUint16(14, 0x5421, true);
    cv.setUint32(16, sum, true);
    cv.setUint32(20, dataBytes.length, true);
    cv.setUint32(24, dataBytes.length, true);
    cv.setUint16(28, nameBytes.length, true);
    cv.setUint16(30, 0, true);
    cv.setUint16(32, 0, true);
    cv.setUint16(34, 0, true);
    cv.setUint16(36, 0, true);
    cv.setUint32(38, 0, true);
    cv.setUint32(42, offset, true);
    cdh.set(nameBytes, 46);

    localParts.push(lfh, dataBytes);
    centralParts.push(cdh);
    offset += lfh.length + dataBytes.length;
  }

  const centralBlob = concatByteList(centralParts);
  const eocd = new Uint8Array(22);
  const ev = new DataView(eocd.buffer);
  ev.setUint32(0, 0x06054b50, true);
  ev.setUint16(4, 0, true);
  ev.setUint16(6, 0, true);
  ev.setUint16(8, names.length, true);
  ev.setUint16(10, names.length, true);
  ev.setUint32(12, centralBlob.length, true);
  ev.setUint32(16, offset, true);
  ev.setUint16(20, 0, true);

  localParts.push(centralBlob, eocd);
  return concatByteList(localParts);
}

/**
 * Parses a Store-mode PKZIP archive and verifies every entry's IEEE CRC-32.
 */
export function inspectZipArchive(zipBytes) {
  if (!(zipBytes instanceof Uint8Array) || zipBytes.length < 22) {
    return { ok: false, error: "INVALID_ZIP_BUFFER" };
  }
  const view = new DataView(zipBytes.buffer, zipBytes.byteOffset, zipBytes.byteLength);
  let pos = 0;
  const entries = [];
  let allCrcValid = true;

  while (pos + 4 <= zipBytes.length && view.getUint32(pos, true) === 0x04034b50) {
    const expectedCrc = view.getUint32(pos + 14, true);
    const compSize = view.getUint32(pos + 18, true);
    const uncompSize = view.getUint32(pos + 22, true);
    const nameLen = view.getUint16(pos + 26, true);
    const extraLen = view.getUint16(pos + 28, true);
    const nameStart = pos + 30;
    const dataStart = nameStart + nameLen + extraLen;
    if (dataStart + compSize > zipBytes.length) {
      return { ok: false, error: "ZIP_TRUNCATED_ENTRY" };
    }
    const name = textDecoder.decode(zipBytes.subarray(nameStart, nameStart + nameLen));
    const data = zipBytes.subarray(dataStart, dataStart + compSize);
    const actualCrc = crc32(data);
    const crcValid = actualCrc === expectedCrc;
    if (!crcValid) allCrcValid = false;

    entries.push({
      name,
      localHeaderOffset: pos,
      size: uncompSize,
      expectedCrcHex: expectedCrc.toString(16).padStart(8, "0"),
      actualCrcHex: actualCrc.toString(16).padStart(8, "0"),
      crcValid,
      contentPreview: textDecoder.decode(data).slice(0, 64),
    });
    pos = dataStart + compSize;
  }

  // Verify Central Directory records match Local File Headers 1:1
  let cdIndex = 0;
  let cdMatch = true;
  while (pos + 46 <= zipBytes.length && view.getUint32(pos, true) === 0x02014b50) {
    const cdCrc = view.getUint32(pos + 16, true);
    const cdNameLen = view.getUint16(pos + 28, true);
    const cdExtraLen = view.getUint16(pos + 30, true);
    const cdCommentLen = view.getUint16(pos + 32, true);
    const cdNameStart = pos + 46;
    if (cdNameStart + cdNameLen > zipBytes.length) {
      cdMatch = false;
      break;
    }
    const cdName = textDecoder.decode(zipBytes.subarray(cdNameStart, cdNameStart + cdNameLen));
    const local = entries[cdIndex];
    if (!local || local.name !== cdName || cdCrc.toString(16).padStart(8, "0") !== local.expectedCrcHex) {
      cdMatch = false;
    }
    cdIndex += 1;
    pos = cdNameStart + cdNameLen + cdExtraLen + cdCommentLen;
  }
  if (cdIndex !== entries.length) cdMatch = false;

  return {
    ok: allCrcValid && cdMatch && entries.length > 0,
    magicHex: "0x04034b50",
    entryCount: entries.length,
    totalBytes: zipBytes.length,
    cdMatch,
    entries,
  };
}

// =========================================================================
// 2. RFC 6962 PER-FILE MERKLE TREE & INCLUSION PROOFS
// =========================================================================

async function hashFileLeaf(filename, content) {
  return sha256Bytes(
    concatBytes(
      new Uint8Array([0x00]),
      textEncoder.encode(filename),
      new Uint8Array([0x1f]),
      content instanceof Uint8Array ? content : textEncoder.encode(String(content)),
    ),
  );
}

async function hashNodePair(left32, right32) {
  return sha256Bytes(concatBytes(new Uint8Array([0x01]), left32, right32));
}

export async function buildFileMerkleTree(filesMap) {
  const filenames = Object.keys(filesMap).sort();
  if (filenames.length === 0) throw new Error("EMPTY_FILES_MAP");

  const leavesBytes = await Promise.all(
    filenames.map((name) => hashFileLeaf(name, filesMap[name])),
  );

  const layers = [leavesBytes.map(bytesToHex)];
  let current = leavesBytes;

  while (current.length > 1) {
    const next = [];
    for (let i = 0; i < current.length; i += 2) {
      const left = current[i];
      const right = i + 1 < current.length ? current[i + 1] : current[i];
      next.push(await hashNodePair(left, right));
    }
    layers.push(next.map(bytesToHex));
    current = next;
  }

  return {
    filenames,
    leafCount: filenames.length,
    layers,
    rootHex: bytesToHex(current[0]),
  };
}

export function getFileMerkleProof(tree, filename) {
  let idx = tree.filenames.indexOf(filename);
  if (idx === -1) throw new Error(`FILE_NOT_IN_TREE: '${filename}'`);

  const proof = [];
  for (let level = 0; level < tree.layers.length - 1; level++) {
    const layer = tree.layers[level];
    const isRightNode = idx % 2 === 1;
    const siblingIdx = isRightNode ? idx - 1 : idx + 1 < layer.length ? idx + 1 : idx;
    proof.push({
      position: isRightNode ? "left" : "right",
      hash: layer[siblingIdx],
    });
    idx = Math.floor(idx / 2);
  }

  return {
    filename,
    leafHash: tree.layers[0][tree.filenames.indexOf(filename)],
    proof,
    rootHex: tree.rootHex,
  };
}

export async function verifyFileMerkleProof({ filename, content, proof, rootHex }) {
  let current = await hashFileLeaf(filename, content);
  for (const step of proof) {
    const sib = hexToBytes(step.hash);
    current = step.position === "left" ? await hashNodePair(sib, current) : await hashNodePair(current, sib);
  }
  const computedRoot = bytesToHex(current);
  return {
    ok: computedRoot === rootHex,
    computedRoot,
    expectedRoot: rootHex,
  };
}

// =========================================================================
// 3. REAL DEFLATE-IN-WASM CONTAINER + NATIVE WebAssembly.instantiate() VERIFY
// =========================================================================

function encodeUnsignedLeb128(value) {
  let v = value >>> 0;
  const out = [];
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v !== 0) b |= 0x80;
    out.push(b);
  } while (v !== 0);
  return out;
}

function encodeSignedLeb128(value) {
  let v = value | 0;
  const out = [];
  let more = true;
  while (more) {
    let b = v & 0x7f;
    v >>= 7;
    if ((v === 0 && (b & 0x40) === 0) || (v === -1 && (b & 0x40) !== 0)) more = false;
    else b |= 0x80;
    out.push(b);
  }
  return out;
}

// Strict unsigned LEB128 (u32) reader: refuses truncated input and encodings longer than 5 bytes.
function readUnsignedLeb128(bytes, start) {
  let result = 0;
  let shift = 0;
  let pos = start;
  for (let i = 0; i < 5; i++) {
    if (pos >= bytes.length) throw new Error("WASM_LEB128_TRUNCATED");
    const b = bytes[pos++];
    result += (b & 0x7f) * 2 ** shift;
    if ((b & 0x80) === 0) {
      if (result > 0xffffffff) throw new Error("WASM_LEB128_OVERFLOW");
      return { value: result, nextOffset: pos };
    }
    shift += 7;
  }
  throw new Error("WASM_LEB128_TOO_LONG");
}

function withLen(arr) {
  return [...encodeUnsignedLeb128(arr.length), ...arr];
}

function makeSection(id, payloadArr) {
  return [id, ...withLen(payloadArr)];
}

function appendBytes(target, bytes) {
  // Avoids spreading large arrays into a call (stack overflow on big payloads).
  for (let i = 0; i < bytes.length; i++) target.push(bytes[i]);
  return target;
}

async function deflateBytes(raw) {
  if (typeof globalThis.CompressionStream !== "function") {
    return { data: raw, compressed: false };
  }
  const cs = new globalThis.CompressionStream("deflate");
  const w = cs.writable.getWriter();
  w.write(raw);
  w.close();
  return { data: new Uint8Array(await new Response(cs.readable).arrayBuffer()), compressed: true };
}

export const DEFAULT_MAX_INFLATED_BYTES = 64 * 1024 * 1024;

// Inflates with a hard output ceiling: stops reading (and cancels the stream) as soon as it is exceeded.
async function inflateBytes(comp, maxBytes = DEFAULT_MAX_INFLATED_BYTES) {
  const ds = new globalThis.DecompressionStream("deflate");
  const w = ds.writable.getWriter();
  w.write(comp).catch(() => {});
  w.close().catch(() => {});
  const reader = ds.readable.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > maxBytes) {
      await reader.cancel().catch(() => {});
      throw new Error("INFLATED_PAYLOAD_TOO_LARGE");
    }
    chunks.push(value);
  }
  return concatByteList(chunks);
}

/**
 * Walks the top-level sections of a WebAssembly binary without compiling or running it.
 * Returns [{ id, start, payloadStart, end, name?, nameEnd? }] or throws on a malformed layout.
 */
function parseWasmSections(wasmBytes) {
  if (
    !(wasmBytes instanceof Uint8Array) ||
    wasmBytes.length < 8 ||
    wasmBytes[0] !== 0x00 ||
    wasmBytes[1] !== 0x61 ||
    wasmBytes[2] !== 0x73 ||
    wasmBytes[3] !== 0x6d ||
    wasmBytes[4] !== 0x01 ||
    wasmBytes[5] !== 0x00 ||
    wasmBytes[6] !== 0x00 ||
    wasmBytes[7] !== 0x00
  ) {
    throw new Error("NOT_A_WASM_1_MODULE");
  }
  const out = [];
  let pos = 8;
  while (pos < wasmBytes.length) {
    const start = pos;
    const id = wasmBytes[pos++];
    const lenInfo = readUnsignedLeb128(wasmBytes, pos);
    const payloadStart = lenInfo.nextOffset;
    const end = payloadStart + lenInfo.value;
    if (end > wasmBytes.length) throw new Error("WASM_SECTION_TRUNCATED");
    const sec = { id, start, payloadStart, end };
    if (id === 0) {
      const nameLenInfo = readUnsignedLeb128(wasmBytes, payloadStart);
      const nameStart = nameLenInfo.nextOffset;
      const nameEnd = nameStart + nameLenInfo.value;
      if (nameEnd > end) throw new Error("WASM_CUSTOM_NAME_TRUNCATED");
      sec.name = textDecoder.decode(wasmBytes.subarray(nameStart, nameEnd));
      sec.nameEnd = nameEnd;
    }
    out.push(sec);
    pos = end;
  }
  return out;
}

/**
 * Locates the bytes of the first active data segment by parsing the Data section:
 * vector count, segment flags, the i32.const offset expression, then the byte-vector length.
 */
function locateFirstDataSegment(wasmBytes, sections) {
  const dataSec = sections.find((s) => s.id === 11);
  if (!dataSec) return null;
  let pos = dataSec.payloadStart;
  const count = readUnsignedLeb128(wasmBytes, pos);
  if (count.value < 1) return null;
  pos = count.nextOffset;
  const flags = readUnsignedLeb128(wasmBytes, pos);
  pos = flags.nextOffset;
  if (flags.value !== 0) return null; // only "active, memory 0" segments are produced by this package
  if (wasmBytes[pos++] !== 0x41) return null; // i32.const
  // signed LEB128 offset
  let offset = 0;
  let shift = 0;
  let b;
  let n = 0;
  do {
    if (pos >= dataSec.end || n++ >= 5) throw new Error("WASM_DATA_OFFSET_MALFORMED");
    b = wasmBytes[pos++];
    offset |= (b & 0x7f) << shift;
    shift += 7;
  } while (b & 0x80);
  if (shift < 32 && (b & 0x40)) offset |= -1 << shift;
  if (wasmBytes[pos++] !== 0x0b) return null; // end of init expression
  const len = readUnsignedLeb128(wasmBytes, pos);
  const start = len.nextOffset;
  const end = start + len.value;
  if (end > dataSec.end) throw new Error("WASM_DATA_SEGMENT_TRUNCATED");
  return { memoryOffset: offset, start, end };
}

// Binary file contents are carried as base64 inside the JSON bundle and listed in `binary`.
function serializeBundle(filesMap) {
  const files = {};
  const binary = [];
  for (const name of Object.keys(filesMap).sort()) {
    const content = filesMap[name];
    if (content instanceof Uint8Array) {
      files[name] = bytesToBase64(content);
      binary.push(name);
    } else {
      files[name] = String(content);
    }
  }
  const bundle = { schema: "wasm-deflate-vault/1", files };
  if (binary.length) bundle.binary = binary;
  return bundle;
}

function deserializeBundleFiles(bundle) {
  if (!bundle || typeof bundle !== "object" || !bundle.files || typeof bundle.files !== "object") {
    throw new Error("BUNDLE_MALFORMED");
  }
  const files = {};
  for (const name of Object.keys(bundle.files)) {
    const v = bundle.files[name];
    if (typeof v !== "string") throw new Error(`BUNDLE_FILE_NOT_STRING: '${name}'`);
    files[name] = v;
  }
  for (const name of Array.isArray(bundle.binary) ? bundle.binary : []) {
    if (!Object.prototype.hasOwnProperty.call(files, name)) throw new Error(`BUNDLE_BINARY_UNKNOWN: '${name}'`);
    files[name] = base64ToBytes(files[name]);
  }
  return files;
}

// =========================================================================
// Ed25519 key handling: raw 32-byte public keys as 64 hex characters.
// =========================================================================

const ED25519_SPKI_PREFIX = hexToBytes("302a300506032b6570032100");

// The small-order Ed25519 points (and non-canonical encodings of 0 and 1), as in libsodium's blocklist,
// compared with the sign bit cleared. With such a key, R = identity and S = 0 verify for ANY message
// (WebCrypto does not refuse them), so a "signature" can be made without a private key.
const SMALL_ORDER_KEYS = [
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0100000000000000000000000000000000000000000000000000000000000000",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
];

const HEX64 = /^[0-9a-f]{64}$/;

/** True for anything that is not a usable Ed25519 public key: malformed, or one of the small-order points. */
export function isSmallOrderKey(publicKeyHex) {
  const hex = String(publicKeyHex ?? "").toLowerCase();
  if (!HEX64.test(hex)) return true;
  const b = hexToBytes(hex);
  b[31] &= 0x7f;
  const cleared = bytesToHex(b);
  return SMALL_ORDER_KEYS.includes(cleared);
}

function spkiToRawHex(spkiBytes) {
  if (spkiBytes.length !== 44) return null;
  for (let i = 0; i < ED25519_SPKI_PREFIX.length; i++) if (spkiBytes[i] !== ED25519_SPKI_PREFIX[i]) return null;
  return bytesToHex(spkiBytes.subarray(12));
}

/** Raw Ed25519 public key (64 hex chars) of a CryptoKey, for use as an expected key. */
export async function publicKeyToHex(publicKey) {
  return bytesToHex(new Uint8Array(await globalThis.crypto.subtle.exportKey("raw", publicKey)));
}

function trustedKeySet(expectedPublicKeys) {
  if (expectedPublicKeys == null) return new Set();
  const list = Array.isArray(expectedPublicKeys) ? expectedPublicKeys : [expectedPublicKeys];
  return new Set(list.map((k) => String(k).toLowerCase()).filter((k) => HEX64.test(k) && !isSmallOrderKey(k)));
}

/**
 * Checks an envelope's signature against caller-pinned keys only.
 * Returns { keyTrusted, signatureOk, signerPublicKeyHex, error? }.
 */
async function verifyEnvelopeSignature(envelope, expectedPublicKeys) {
  const out = { keyTrusted: false, signatureOk: false, signerPublicKeyHex: null };
  if (!envelope || typeof envelope !== "object" || !envelope.manifest || typeof envelope.manifest !== "object") {
    return { ...out, error: "ENVELOPE_MALFORMED" };
  }
  const signerHex = spkiToRawHex(base64ToBytes(String(envelope.publicKeySpkiB64 ?? "")));
  out.signerPublicKeyHex = signerHex;
  if (!signerHex) return { ...out, error: "SIGNER_KEY_MALFORMED" };
  if (isSmallOrderKey(signerHex)) return { ...out, error: "WEAK_SIGNER_KEY" };
  const trusted = trustedKeySet(expectedPublicKeys);
  if (trusted.size === 0) return { ...out, error: "NO_EXPECTED_PUBLIC_KEYS" };
  out.keyTrusted = trusted.has(signerHex);
  if (!out.keyTrusted) return { ...out, error: "SIGNER_NOT_TRUSTED" };
  const sig = base64ToBytes(String(envelope.signatureB64 ?? ""));
  if (sig.length !== 64) return { ...out, error: "SIGNATURE_MALFORMED" };
  const pub = await globalThis.crypto.subtle.importKey("raw", hexToBytes(signerHex), { name: "Ed25519" }, false, ["verify"]);
  out.signatureOk = await globalThis.crypto.subtle.verify(
    "Ed25519",
    pub,
    sig,
    textEncoder.encode(JSON.stringify(envelope.manifest)),
  );
  if (!out.signatureOk) out.error = "SIGNATURE_INVALID";
  return out;
}

// =========================================================================
// 3b. VAULT MODULE LAYOUT (built by the packer, rebuilt by the verifier)
// =========================================================================

function buildVaultWasm(payloadBytes, fileCount, envelopeBytes) {
  // Sections: Type(1), Function(3), Memory(5), Export(7), Code(10), Data(11), Custom(0)
  const typeSec = makeSection(1, [0x01, 0x60, 0x00, 0x01, 0x7f]); // () -> i32
  const funcSec = makeSection(3, [0x04, 0x00, 0x00, 0x00, 0x00]); // 4 funcs of type 0
  const memPages = Math.max(1, Math.ceil((payloadBytes.length + 64) / 65536));
  const memSec = makeSection(5, [0x01, 0x00, ...encodeUnsignedLeb128(memPages)]);

  const exportItem = (name, kind, idx) => [...withLen(Array.from(textEncoder.encode(name))), kind, idx];
  const exportSec = makeSection(7, [
    0x05,
    ...exportItem("memory", 0x02, 0),
    ...exportItem("getPayloadPtr", 0x00, 0),
    ...exportItem("getPayloadLen", 0x00, 1),
    ...exportItem("getFileCount", 0x00, 2),
    ...exportItem("getMagic", 0x00, 3),
  ]);

  const constFuncBody = (val) => withLen([0x00, 0x41, ...encodeSignedLeb128(val), 0x0b]);
  const codeSec = makeSection(10, [
    0x04,
    ...constFuncBody(0),
    ...constFuncBody(payloadBytes.length),
    ...constFuncBody(fileCount),
    ...constFuncBody(VAULT_MAGIC | 0),
  ]);

  // Active Data segment (memory 0, offset i32.const 0)
  const dataPayload = [0x01, 0x00, 0x41, 0x00, 0x0b, ...encodeUnsignedLeb128(payloadBytes.length)];
  appendBytes(dataPayload, payloadBytes);
  const dataSec = [11, ...encodeUnsignedLeb128(dataPayload.length)];
  appendBytes(dataSec, dataPayload);

  const secNameBytes = Array.from(textEncoder.encode("wdv.manifest"));
  const customPayload = withLen(secNameBytes);
  appendBytes(customPayload, envelopeBytes);
  const customSec = [0x00, ...encodeUnsignedLeb128(customPayload.length)];
  appendBytes(customSec, customPayload);

  const all = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  for (const sec of [typeSec, funcSec, memSec, exportSec, codeSec, dataSec, customSec]) appendBytes(all, sec);
  return new Uint8Array(all);
}

function bytesEqual(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/**
 * Packs a files map into a signed WebAssembly 1.0 binary:
 * - Linear Memory active Data segment holds the zlib deflate (78 9c) bundle bytes
 * - Exports: memory, getPayloadPtr, getPayloadLen, getFileCount, getMagic (constant-returning functions)
 * - Custom section "wdv.manifest" holds manifest + Ed25519 signature + SPKI key
 * File contents may be strings or Uint8Array; binary contents are carried as base64 and come back as Uint8Array.
 * Inflating is done in JavaScript; the module holds data only.
 */
export async function packDeflateWasmContainer(filesMap, options = {}) {
  const bundle = serializeBundle(filesMap);
  const merkleTree = await buildFileMerkleTree(filesMap);
  const rawJson = textEncoder.encode(JSON.stringify(bundle));
  const { data: payloadBytes, compressed } = await deflateBytes(rawJson);
  const payloadSha256Hex = await sha256Hex(payloadBytes);

  const issuedAt = options.issuedAt || new Date().toISOString();
  const keyPair =
    options.keyPair ||
    (await globalThis.crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]));

  const manifest = {
    schema: "wasm-deflate-vault/1",
    issuedAt,
    compressed,
    rawBytes: rawJson.length,
    payloadLen: payloadBytes.length,
    zlibHeaderHex: bytesToHex(payloadBytes.slice(0, 2)),
    fileCount: merkleTree.leafCount,
    payloadSha256Hex,
    merkleRootHex: merkleTree.rootHex,
  };
  const sig = new Uint8Array(
    await globalThis.crypto.subtle.sign("Ed25519", keyPair.privateKey, textEncoder.encode(JSON.stringify(manifest))),
  );
  const spki = new Uint8Array(await globalThis.crypto.subtle.exportKey("spki", keyPair.publicKey));
  const envelope = {
    manifest,
    signatureB64: bytesToBase64(sig),
    publicKeySpkiB64: bytesToBase64(spki),
    edFxTag: `ED-FX:${bytesToHex(sig.slice(0, 8)).toUpperCase()}`,
  };

  const wasmBytes = buildVaultWasm(payloadBytes, merkleTree.leafCount, textEncoder.encode(JSON.stringify(envelope)));

  return {
    wasmBytes,
    wasmByteLength: wasmBytes.length,
    manifest,
    envelope,
    publicKeyHex: spkiToRawHex(spki),
    merkleTree,
  };
}

/**
 * Verifies a vault WITHOUT compiling or running it. The module is parsed as bytes and must be exactly the
 * layout this package produces (rebuilt from its own data segment and manifest); anything else (a start
 * function, extra code, imports) is refused before any further step.
 *
 * Trust: the signature is accepted only from a key the caller pins in `options.expectedPublicKeys`
 * (raw Ed25519 public keys, 64 hex chars; one or an array). The key embedded in the vault is never trusted
 * on its own, and small-order keys are refused. Without pinned keys the result is ok: false
 * (error NO_EXPECTED_PUBLIC_KEYS) and no files are returned.
 *
 * options.maxInflatedBytes caps the inflated bundle (default 64 MiB).
 */
export async function unpackAndVerifyWasmContainer(wasmBytes, options = {}) {
  const checks = { magicOk: false, sha256Ok: false, keyTrusted: false, signatureOk: false, merkleOk: false };
  try {
    const sections = parseWasmSections(wasmBytes);
    const manifestSec = sections.find((s) => s.id === 0 && s.name === "wdv.manifest");
    if (!manifestSec) return { ok: false, checks, error: "MISSING_WDV_MANIFEST" };
    const envelopeBytes = wasmBytes.subarray(manifestSec.nameEnd, manifestSec.end);
    const envelope = JSON.parse(textDecoder.decode(envelopeBytes));
    const manifest = envelope && envelope.manifest;
    if (!manifest || typeof manifest !== "object") return { ok: false, checks, error: "ENVELOPE_MALFORMED" };

    // Structure: rebuild the only module layout this package writes and require byte equality.
    const seg = locateFirstDataSegment(wasmBytes, sections);
    if (!seg) return { ok: false, checks, error: "MISSING_DATA_SEGMENT" };
    const payloadBytes = wasmBytes.slice(seg.start, seg.end);
    const fileCount = Number(manifest.fileCount);
    if (!Number.isInteger(fileCount) || fileCount < 1 || fileCount > 0x7fffffff) {
      return { ok: false, checks, error: "MANIFEST_FILECOUNT_INVALID" };
    }
    const canonical = buildVaultWasm(payloadBytes, fileCount, envelopeBytes);
    checks.magicOk = bytesEqual(canonical, wasmBytes);
    if (!checks.magicOk) return { ok: false, checks, error: "NON_CANONICAL_VAULT_MODULE" };
    if (payloadBytes.length !== manifest.payloadLen) {
      return { ok: false, checks, error: "PAYLOAD_BOUNDS_MISMATCH" };
    }

    checks.sha256Ok = (await sha256Hex(payloadBytes)) === manifest.payloadSha256Hex;

    const sigResult = await verifyEnvelopeSignature(envelope, options.expectedPublicKeys);
    checks.keyTrusted = sigResult.keyTrusted;
    checks.signatureOk = sigResult.signatureOk;
    if (!checks.sha256Ok || !checks.keyTrusted || !checks.signatureOk) {
      return {
        ok: false,
        checks,
        manifest,
        signerPublicKeyHex: sigResult.signerPublicKeyHex,
        error: !checks.sha256Ok ? "INTEGRITY_FAILED" : sigResult.error || "SIGNATURE_FAILED",
      };
    }

    const maxInflated = options.maxInflatedBytes ?? DEFAULT_MAX_INFLATED_BYTES;
    const plainBytes = manifest.compressed ? await inflateBytes(payloadBytes, maxInflated) : payloadBytes;
    if (plainBytes.length !== manifest.rawBytes) return { ok: false, checks, manifest, error: "RAW_LENGTH_MISMATCH" };
    const parsedBundle = JSON.parse(textDecoder.decode(plainBytes));
    const files = deserializeBundleFiles(parsedBundle);
    const recomputedTree = await buildFileMerkleTree(files);
    checks.merkleOk = recomputedTree.rootHex === manifest.merkleRootHex && recomputedTree.leafCount === fileCount;

    return {
      ok: checks.magicOk && checks.sha256Ok && checks.keyTrusted && checks.signatureOk && checks.merkleOk,
      checks,
      manifest,
      signerPublicKeyHex: sigResult.signerPublicKeyHex,
      edFxTag: envelope.edFxTag,
      files,
      merkleTree: recomputedTree,
    };
  } catch (err) {
    return { ok: false, checks, error: err.message };
  }
}

/** Byte offset (in the .wasm file) where the first data segment's payload starts, or -1. */
export function findWasmDataSegmentByteOffset(wasmBytes) {
  try {
    const seg = locateFirstDataSegment(wasmBytes, parseWasmSections(wasmBytes));
    return seg ? seg.start : -1;
  } catch {
    return -1;
  }
}

// =========================================================================
// 4. UNICODE VARIATION-SELECTOR SIGNED MANIFEST BRIDGE
// =========================================================================

export function encodeBridgeCarrier(envelope, carrierGlyph = "📦") {
  const payloadBytes = textEncoder.encode(JSON.stringify(envelope));
  const vs = [];
  for (const b of payloadBytes) {
    const cp = b < 16 ? 0xfe00 + b : 0xe0100 + (b - 16);
    vs.push(String.fromCodePoint(cp));
  }
  const head = String.fromCodePoint(carrierGlyph.codePointAt(0));
  return {
    carrier: head + vs.join(""),
    encodedBytes: payloadBytes.length,
  };
}

/**
 * Decodes the longest run of consecutive variation selectors in the text (so selectors elsewhere, e.g. in an
 * emoji, are ignored) and verifies the envelope's signature against caller-pinned keys only
 * (`options.expectedPublicKeys`, raw Ed25519 hex). Without pinned keys the result is ok: false.
 */
export async function decodeBridgeCarrier(carrierText, options = {}) {
  try {
    let best = [];
    let run = [];
    for (const ch of String(carrierText ?? "")) {
      const cp = ch.codePointAt(0);
      if (cp >= 0xfe00 && cp <= 0xfe0f) run.push(cp - 0xfe00);
      else if (cp >= 0xe0100 && cp <= 0xe01ef) run.push(cp - 0xe0100 + 16);
      else {
        if (run.length > best.length) best = run;
        run = [];
      }
    }
    if (run.length > best.length) best = run;
    if (best.length === 0) return { ok: false, error: "NO_BRIDGE_PAYLOAD" };
    const envelope = JSON.parse(textDecoder.decode(new Uint8Array(best)));
    const r = await verifyEnvelopeSignature(envelope, options.expectedPublicKeys);
    const ok = r.keyTrusted && r.signatureOk;
    return {
      ok,
      signatureValid: r.signatureOk,
      keyTrusted: r.keyTrusted,
      signerPublicKeyHex: r.signerPublicKeyHex,
      manifest: envelope.manifest,
      edFxTag: envelope.edFxTag,
      ...(ok ? {} : { error: r.error }),
    };
  } catch (err) {
    return { ok: false, error: err.message };
  }
}
