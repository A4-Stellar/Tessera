import { bytesToHex, hexToBytes } from "./mmr";

export interface PermitPayload {
  version: number;
  contract: string;
  networkId: Uint8Array;
  nonce: bigint;
  owner: string;
  spender: string;
  amount: bigint;
  deadlineLedger: number;
}

export interface DividendClaim {
  distributionId: number;
  account: string;
  amount: bigint;
  proof: Uint8Array[];
}

export interface CoSigner {
  address: string;
  signature: string;
}

function u32be(value: number): Uint8Array {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value);
  return out;
}

function u64be(value: bigint): Uint8Array {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, value);
  return out;
}

function i128be(value: bigint): Uint8Array {
  const min = -(1n << 127n);
  const max = (1n << 127n) - 1n;
  if (value < min || value > max) throw new Error("i128 out of range");
  let v = BigInt.asUintN(128, value);
  const out = new Uint8Array(16);
  for (let i = 15; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function text(value: string): Uint8Array {
  return new TextEncoder().encode(value);
}

export function encodePermitPayload(payload: PermitPayload): Uint8Array {
  if (payload.networkId.length !== 32) throw new Error("networkId must be 32 bytes");
  return new Uint8Array([
    ...u32be(payload.version),
    ...text(payload.contract),
    ...payload.networkId,
    ...u64be(payload.nonce),
    ...text(payload.owner),
    ...text(payload.spender),
    ...i128be(payload.amount),
    ...u32be(payload.deadlineLedger),
  ]);
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return Uint8Array.from(bytes).buffer;
}

export async function signPermit(payload: PermitPayload, privateKey: Uint8Array): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest("SHA-256", toArrayBuffer(encodePermitPayload(payload)));
  try {
    const key = await crypto.subtle.importKey("pkcs8", toArrayBuffer(privateKey), { name: "Ed25519" }, false, ["sign"]);
    return new Uint8Array(await crypto.subtle.sign("Ed25519", key, digest));
  } catch (error) {
    throw new Error(`Ed25519 permit signing failed: ${String(error)}`);
  }
}

export async function verifyPermitSignature(
  payload: PermitPayload,
  publicKey: Uint8Array,
  signature: Uint8Array,
): Promise<boolean> {
  const digest = await crypto.subtle.digest("SHA-256", toArrayBuffer(encodePermitPayload(payload)));
  const key = await crypto.subtle.importKey("raw", toArrayBuffer(publicKey), { name: "Ed25519" }, false, ["verify"]);
  return crypto.subtle.verify("Ed25519", key, toArrayBuffer(signature), digest);
}

export async function dividendMerkleLeaf(claim: Omit<DividendClaim, "proof">): Promise<Uint8Array> {
  const parts = [...u64be(BigInt(claim.distributionId)), ...text(claim.account), ...i128be(claim.amount)];
  return new Uint8Array(await crypto.subtle.digest("SHA-256", toArrayBuffer(new Uint8Array(parts))));
}

export async function assembleDividendClaim(claim: DividendClaim): Promise<DividendClaim> {
  if (claim.amount < 0n) throw new Error("dividend amount must be non-negative");
  if (!claim.account) throw new Error("account is required");
  return claim;
}

export async function verifyDividendMerkleClaim(claim: DividendClaim, trustedRoot: string): Promise<boolean> {
  let current = await dividendMerkleLeaf({ distributionId: claim.distributionId, account: claim.account, amount: claim.amount });
  for (const sibling of claim.proof) {
    const joined = new Uint8Array(64);
    joined.set(current, 0);
    joined.set(sibling, 32);
    current = new Uint8Array(await crypto.subtle.digest("SHA-256", toArrayBuffer(joined)));
  }
  return bytesToHex(current) === trustedRoot.toLowerCase();
}

export function assembleComplianceMultisig(addresses: string[], signatures: CoSigner[], threshold: number): {
  approved: boolean;
  signers: CoSigner[];
} {
  if (!Number.isInteger(threshold) || threshold < 1) throw new Error("threshold must be positive");
  const allowed = new Set(addresses);
  const unique = new Map(signatures.filter((entry) => allowed.has(entry.address)).map((entry) => [entry.address, entry]));
  return { approved: unique.size >= threshold, signers: [...unique.values()] };
}
