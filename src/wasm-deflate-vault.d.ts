export const VERSION: string;
export const VAULT_MAGIC: number;

export function crc32(bytes: Uint8Array): number;
export function buildZipArchive(filesMap: Record<string, string | Uint8Array>): Uint8Array;
export function inspectZipArchive(zipBytes: Uint8Array): { ok: boolean; magicHex?: string; entryCount?: number; totalBytes?: number; cdMatch?: boolean; entries?: unknown[]; error?: string };

export function buildFileMerkleTree(filesMap: Record<string, string | Uint8Array>): Promise<{ filenames: string[]; leafCount: number; layers: string[][]; rootHex: string }>;
export function getFileMerkleProof(tree: { filenames: string[]; layers: string[][]; rootHex: string }, filename: string): { filename: string; leafHash: string; proof: Array<{ position: "left" | "right"; hash: string }>; rootHex: string };
export function verifyFileMerkleProof(opts: { filename: string; content: string | Uint8Array; proof: Array<{ position: "left" | "right"; hash: string }>; rootHex: string }): Promise<{ ok: boolean; computedRoot: string; expectedRoot: string }>;

export function packDeflateWasmContainer(filesMap: Record<string, string | Uint8Array>, options?: { issuedAt?: string; keyPair?: CryptoKeyPair }): Promise<{ wasmBytes: Uint8Array; wasmByteLength: number; manifest: Record<string, unknown>; envelope: Record<string, unknown>; merkleTree: Awaited<ReturnType<typeof buildFileMerkleTree>> }>;
export function unpackAndVerifyWasmContainer(wasmBytes: Uint8Array): Promise<{ ok: boolean; checks: { magicOk: boolean; sha256Ok: boolean; signatureOk: boolean; merkleOk: boolean }; manifest?: Record<string, unknown>; edFxTag?: string; files?: Record<string, string>; merkleTree?: Awaited<ReturnType<typeof buildFileMerkleTree>>; error?: string }>;
export function findWasmDataSegmentByteOffset(wasmBytes: Uint8Array): number;

export function encodeBridgeCarrier(envelope: Record<string, unknown>, carrierGlyph?: string): { carrier: string; encodedBytes: number };
export function decodeBridgeCarrier(carrierText: string): Promise<{ ok: boolean; signatureValid?: boolean; manifest?: Record<string, unknown>; edFxTag?: string; error?: string }>;
