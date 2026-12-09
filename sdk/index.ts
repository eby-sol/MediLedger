// Small client helpers shared by the tests and the web app.
import { PublicKey } from "@solana/web3.js";
import { createHash } from "crypto";

export const PROGRAM_ID = new PublicKey("GLqYws2Ggooza5p5p6BCCjyqWe7Ghg5JuKdDoLioD56x");
const enc = (s: string) => Buffer.from(s);
const u32le = (n: number) => {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(n);
  return b;
};

export const pda = (seeds: (Buffer | Uint8Array)[]) => PublicKey.findProgramAddressSync(seeds, PROGRAM_ID)[0];
export const regulatorPda = () => pda([enc("regulator")]);
export const institutionPda = (id: string) => pda([enc("institution"), enc(id)]);
export const doctorTreePda = (inst: PublicKey) => pda([enc("doctor_tree"), inst.toBuffer()]);
export const rxTreePda = (inst: PublicKey) => pda([enc("rx_tree"), inst.toBuffer()]);
export const doctorPda = (inst: PublicKey, id: string) => pda([enc("doctor"), inst.toBuffer(), enc(id)]);
export const patientPda = (inst: PublicKey, id: string) => pda([enc("patient"), inst.toBuffer(), enc(id)]);
export const rxPda = (patient: PublicKey, index: number) => pda([enc("rx"), patient.toBuffer(), u32le(index)]);
export const grantPda = (patient: PublicKey, grantee: PublicKey) =>
  pda([enc("grant"), patient.toBuffer(), grantee.toBuffer()]);

export const sha256 = (...b: Uint8Array[]): Buffer => {
  const h = createHash("sha256");
  b.forEach((x) => h.update(x));
  return h.digest();
};

/** h_i = sha256(h_{i-1} || c_i || ts_le(i64) || author). Mirrors util::entry_hash. */
export function entryHash(prev: Uint8Array, content: Uint8Array, ts: number, author: PublicKey): Buffer {
  const t = Buffer.alloc(8);
  t.writeBigInt64LE(BigInt(ts));
  return sha256(prev, content, t, author.toBuffer());
}

export interface ChainEntry {
  prevHash: number[];
  contentCommitment: number[];
  entryHash: number[];
  timestamp: { toString(): string };
  author: PublicKey;
}

/** Verifies a chain of prescriptions (oldest first). Returns the index of the first bad entry, or -1. */
export function verifyChain(entries: ChainEntry[]): number {
  let prev: Buffer = Buffer.alloc(32);
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    if (!Buffer.from(e.prevHash).equals(prev)) return i;
    const h = entryHash(prev, Buffer.from(e.contentCommitment), Number(e.timestamp.toString()), e.author);
    if (!h.equals(Buffer.from(e.entryHash))) return i;
    prev = h;
  }
  return -1;
}
