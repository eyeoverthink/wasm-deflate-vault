export const VERSION: string;
export const VAULT_MAGIC: number;

export function crc32(bytes: Uint8Array): number;
export function buildZipArchive(filesMap: Record<string, string | Uint8Array>): Uint8Array;
export function inspectZipArchive(zipBytes: Uint8Array): { ok: boolean; magicHex?: string; entryCount?: number; totalBytes?: number; cdMatch?: boolean; entries?: unknown[]; error?: string };

export function buildFileMerkleTree(filesMap: Record<string, string | Uint8Array>): Promise<{ filenames: string[]; leafCount: number; layers: string[][]; rootHex: string }>;
export function getFileMerkleProof(tree: { filenames: string[]; layers: string[][]; rootHex: string }, filename: string): { filename: string; leafHash: string; proof: Array<{ position: "left" | "right"; hash: string }>; rootHex: string };
export function verifyFileMerkleProof(opts: { filename: string; content: string | Uint8Array; proof: Array<{ position: "left" | "right"; hash: string }>; rootHex: string }): Promise<{ ok: boolean; computedRoot: string; expectedRoot: string }>;

export const DEFAULT_MAX_INFLATED_BYTES: number;

/** Raw Ed25519 public keys as 64 hex characters; one or a list. */
export type ExpectedPublicKeys = string | string[];

/** True for a malformed key or one of the small-order Ed25519 points (which verify any message). */
export function isSmallOrderKey(publicKeyHex: string): boolean;
/** Raw Ed25519 public key of a CryptoKey as 64 hex characters. */
export function publicKeyToHex(publicKey: CryptoKey): Promise<string>;

export function packDeflateWasmContainer(filesMap: Record<string, string | Uint8Array>, options?: { issuedAt?: string; keyPair?: CryptoKeyPair }): Promise<{ wasmBytes: Uint8Array; wasmByteLength: number; manifest: Record<string, unknown>; envelope: Record<string, unknown>; publicKeyHex: string; merkleTree: Awaited<ReturnType<typeof buildFileMerkleTree>> }>;
/** Never compiles or runs the module. ok is true only when the signer is one of `expectedPublicKeys`. */
export function unpackAndVerifyWasmContainer(wasmBytes: Uint8Array, options?: { expectedPublicKeys?: ExpectedPublicKeys; maxInflatedBytes?: number }): Promise<{ ok: boolean; checks: { magicOk: boolean; sha256Ok: boolean; keyTrusted: boolean; signatureOk: boolean; merkleOk: boolean }; manifest?: Record<string, unknown>; signerPublicKeyHex?: string | null; edFxTag?: string; files?: Record<string, string | Uint8Array>; merkleTree?: Awaited<ReturnType<typeof buildFileMerkleTree>>; error?: string }>;
export function findWasmDataSegmentByteOffset(wasmBytes: Uint8Array): number;

export function encodeBridgeCarrier(envelope: Record<string, unknown>, carrierGlyph?: string): { carrier: string; encodedBytes: number };
export function decodeBridgeCarrier(carrierText: string, options?: { expectedPublicKeys?: ExpectedPublicKeys }): Promise<{ ok: boolean; signatureValid?: boolean; keyTrusted?: boolean; signerPublicKeyHex?: string | null; manifest?: Record<string, unknown>; edFxTag?: string; error?: string }>;
