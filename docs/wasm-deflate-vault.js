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

export const VERSION = "1.0.0";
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

  const centralBlob = concatBytes(...centralParts);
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

  return concatBytes(...localParts, centralBlob, eocd);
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

function readUnsignedLeb128(bytes, start) {
  let result = 0;
  let shift = 0;
  let pos = start;
  while (pos < bytes.length) {
    const b = bytes[pos++];
    result |= (b & 0x7f) << shift;
    if ((b & 0x80) === 0) break;
    shift += 7;
  }
  return { value: result >>> 0, nextOffset: pos };
}

function withLen(arr) {
  return [...encodeUnsignedLeb128(arr.length), ...arr];
}

function makeSection(id, payloadArr) {
  return [id, ...withLen(payloadArr)];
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

async function inflateBytes(comp) {
  const ds = new globalThis.DecompressionStream("deflate");
  const w = ds.writable.getWriter();
  w.write(comp);
  w.close();
  return new Uint8Array(await new Response(ds.readable).arrayBuffer());
}

function parseWasmCustomSections(wasmBytes) {
  const out = [];
  if (
    wasmBytes.length < 8 ||
    wasmBytes[0] !== 0x00 ||
    wasmBytes[1] !== 0x61 ||
    wasmBytes[2] !== 0x73 ||
    wasmBytes[3] !== 0x6d
  ) {
    return out;
  }
  let pos = 8;
  while (pos < wasmBytes.length) {
    const secId = wasmBytes[pos++];
    const lenInfo = readUnsignedLeb128(wasmBytes, pos);
    pos = lenInfo.nextOffset;
    const end = pos + lenInfo.value;
    if (end > wasmBytes.length) break;
    if (secId === 0) {
      const nameLenInfo = readUnsignedLeb128(wasmBytes, pos);
      const nameStart = nameLenInfo.nextOffset;
      const nameEnd = nameStart + nameLenInfo.value;
      const name = textDecoder.decode(wasmBytes.subarray(nameStart, nameEnd));
      const payload = wasmBytes.subarray(nameEnd, end);
      out.push({ name, payload, dataOffset: nameEnd });
    } else if (secId === 11) {
      out.push({ id: 11, offset: pos, end });
    }
    pos = end;
  }
  return out;
}

/**
 * Packs a files map into a signed self-extracting WebAssembly 1.0 binary:
 * - Linear Memory active Data segment holds zlib deflate (78 9c) bundle bytes
 * - Exports: memory, getPayloadPtr, getPayloadLen, getFileCount, getMagic
 * - Custom section "wdv.manifest" holds manifest + Ed25519 signature + SPKI key
 */
export async function packDeflateWasmContainer(filesMap, options = {}) {
  const merkleTree = await buildFileMerkleTree(filesMap);
  const rawJson = textEncoder.encode(JSON.stringify({ schema: "wasm-deflate-vault/1", files: filesMap }));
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

  // Build WASM sections: Type(1), Function(3), Memory(5), Export(7), Code(10), Data(11), Custom(0)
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
    ...constFuncBody(merkleTree.leafCount),
    ...constFuncBody(VAULT_MAGIC | 0),
  ]);

  // Active Data segment (memory 0, offset i32.const 0)
  const dataSec = makeSection(11, [
    0x01,
    0x00,
    0x41, 0x00, 0x0b,
    ...encodeUnsignedLeb128(payloadBytes.length),
    ...Array.from(payloadBytes),
  ]);

  const secNameBytes = Array.from(textEncoder.encode("wdv.manifest"));
  const envBytes = Array.from(textEncoder.encode(JSON.stringify(envelope)));
  const customSec = makeSection(0, [...withLen(secNameBytes), ...envBytes]);

  const wasmBytes = new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...typeSec,
    ...funcSec,
    ...memSec,
    ...exportSec,
    ...codeSec,
    ...dataSec,
    ...customSec,
  ]);

  return {
    wasmBytes,
    wasmByteLength: wasmBytes.length,
    manifest,
    envelope,
    merkleTree,
  };
}

export async function unpackAndVerifyWasmContainer(wasmBytes) {
  const checks = { magicOk: false, sha256Ok: false, signatureOk: false, merkleOk: false };
  try {
    const sections = parseWasmCustomSections(wasmBytes);
    const manifestSec = sections.find((s) => s.name === "wdv.manifest");
    if (!manifestSec) return { ok: false, checks, error: "MISSING_WDV_MANIFEST" };

    const envelope = JSON.parse(textDecoder.decode(manifestSec.payload));
    const { manifest, signatureB64, publicKeySpkiB64 } = envelope;

    const { instance } = await WebAssembly.instantiate(wasmBytes, {});
    const { exports } = instance;
    checks.magicOk = (exports.getMagic() >>> 0) === VAULT_MAGIC;
    if (!checks.magicOk) return { ok: false, checks, error: "VAULT_MAGIC_MISMATCH" };

    const ptr = exports.getPayloadPtr() >>> 0;
    const len = exports.getPayloadLen() >>> 0;
    const memView = new Uint8Array(exports.memory.buffer);
    if (ptr + len > memView.length || len !== manifest.payloadLen) {
      return { ok: false, checks, error: "PAYLOAD_BOUNDS_MISMATCH" };
    }
    const payloadBytes = memView.slice(ptr, ptr + len);

    const actualSha = await sha256Hex(payloadBytes);
    checks.sha256Ok = actualSha === manifest.payloadSha256Hex;

    const pub = await globalThis.crypto.subtle.importKey(
      "spki",
      base64ToBytes(publicKeySpkiB64),
      { name: "Ed25519" },
      false,
      ["verify"],
    );
    checks.signatureOk = await globalThis.crypto.subtle.verify(
      "Ed25519",
      pub,
      base64ToBytes(signatureB64),
      textEncoder.encode(JSON.stringify(manifest)),
    );

    if (!checks.sha256Ok || !checks.signatureOk) {
      return { ok: false, checks, manifest, error: "INTEGRITY_OR_SIGNATURE_FAILED" };
    }

    const plainBytes = manifest.compressed ? await inflateBytes(payloadBytes) : payloadBytes;
    const parsedBundle = JSON.parse(textDecoder.decode(plainBytes));
    const recomputedTree = await buildFileMerkleTree(parsedBundle.files);
    checks.merkleOk = recomputedTree.rootHex === manifest.merkleRootHex;

    return {
      ok: checks.magicOk && checks.sha256Ok && checks.signatureOk && checks.merkleOk,
      checks,
      manifest,
      edFxTag: envelope.edFxTag,
      files: parsedBundle.files,
      merkleTree: recomputedTree,
    };
  } catch (err) {
    return { ok: false, checks, error: err.message };
  }
}

export function findWasmDataSegmentByteOffset(wasmBytes) {
  const sections = parseWasmCustomSections(wasmBytes);
  const dataSec = sections.find((s) => s.id === 11);
  return dataSec ? dataSec.offset + 8 : -1;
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

export async function decodeBridgeCarrier(carrierText) {
  try {
    const bytes = [];
    for (const ch of String(carrierText ?? "")) {
      const cp = ch.codePointAt(0);
      if (cp >= 0xfe00 && cp <= 0xfe0f) bytes.push(cp - 0xfe00);
      else if (cp >= 0xe0100 && cp <= 0xe01ef) bytes.push(cp - 0xe0100 + 16);
    }
    if (bytes.length === 0) return { ok: false, error: "NO_BRIDGE_PAYLOAD" };
    const envelope = JSON.parse(textDecoder.decode(new Uint8Array(bytes)));
    const pub = await globalThis.crypto.subtle.importKey(
      "spki",
      base64ToBytes(envelope.publicKeySpkiB64),
      { name: "Ed25519" },
      false,
      ["verify"],
    );
    const sigValid = await globalThis.crypto.subtle.verify(
      "Ed25519",
      pub,
      base64ToBytes(envelope.signatureB64),
      textEncoder.encode(JSON.stringify(envelope.manifest)),
    );
    return {
      ok: sigValid,
      signatureValid: sigValid,
      manifest: envelope.manifest,
      edFxTag: envelope.edFxTag,
    };
  } catch (err) {
    return { ok: false, error: err.message };
  }
}
