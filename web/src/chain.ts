// Client side logic: PDAs, hash chain verification, browser side encryption, ancestry lookup.
import { AnchorProvider, Program, BN } from "@coral-xyz/anchor";
import { Connection, PublicKey, SystemProgram } from "@solana/web3.js";
import { sha256 } from "@noble/hashes/sha256";
import idl from "./idl.json";

export const PROGRAM_ID = new PublicKey("GLqYws2Ggooza5p5p6BCCjyqWe7Ghg5JuKdDoLioD56x");
export const DEVNET = "https://api.devnet.solana.com";

const te = new TextEncoder();
const ab = (u: Uint8Array): ArrayBuffer => u.buffer.slice(u.byteOffset, u.byteOffset + u.byteLength) as ArrayBuffer;
const u32le = (n: number) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n, true); return b; };
const pda = (seeds: Uint8Array[]) => PublicKey.findProgramAddressSync(seeds, PROGRAM_ID)[0];
export const institutionPda = (id: string) => pda([te.encode("institution"), te.encode(id)]);
export const doctorPda = (inst: PublicKey, id: string) => pda([te.encode("doctor"), inst.toBytes(), te.encode(id)]);
export const patientPda = (inst: PublicKey, id: string) => pda([te.encode("patient"), inst.toBytes(), te.encode(id)]);
export const rxPda = (patient: PublicKey, i: number) => pda([te.encode("rx"), patient.toBytes(), u32le(i)]);

export const hex = (b: ArrayLike<number>) => Array.from(b as number[]).map((x) => x.toString(16).padStart(2, "0")).join("");
export const bytes = (s: string) => Uint8Array.from(s.match(/../g)!.map((h) => parseInt(h, 16)));

export function makeProgram(connection: Connection, wallet?: any): any {
  const provider = new AnchorProvider(connection, wallet ?? ({ publicKey: PublicKey.default } as any), { commitment: "confirmed" });
  return new Program(idl as any, provider) as any;
}

/** Institutions above `inst` (parent first, ending at the DMO), as remaining accounts. */
export async function ancestors(program: any, inst: any): Promise<{ pubkey: PublicKey; isSigner: boolean; isWritable: boolean }[]> {
  const out: PublicKey[] = [];
  let cur = inst;
  while (cur.level > 0) {
    out.push(cur.parent);
    cur = await program.account.institution.fetch(cur.parent);
  }
  return out.map((pubkey) => ({ pubkey, isSigner: false, isWritable: false }));
}

/** Same formula as util::entry_hash in the program. */
export function entryHash(prev: Uint8Array, content: Uint8Array, ts: bigint, author: PublicKey): Uint8Array {
  const t = new Uint8Array(8);
  new DataView(t.buffer).setBigInt64(0, ts, true);
  const all = new Uint8Array(32 + 32 + 8 + 32);
  all.set(prev, 0); all.set(content, 32); all.set(t, 64); all.set(author.toBytes(), 72);
  return sha256(all);
}

export interface Checked { index: number; ok: boolean; reason: string; entry: any }
export function verifyChain(entries: any[]): Checked[] {
  let prev: Uint8Array = new Uint8Array(32);
  let broken = false;
  return entries.map((e, index) => {
    const linked = hex(e.prevHash) === hex(prev);
    const h = entryHash(Uint8Array.from(e.prevHash), Uint8Array.from(e.contentCommitment), BigInt(e.timestamp.toString()), e.author);
    const hashOk = hex(h) === hex(e.entryHash);
    const ok = !broken && linked && hashOk;
    const reason = ok ? "hash chain intact" : !linked ? "link to previous entry broken" : !hashOk ? "entry hash does not match its contents" : "earlier entry already failed";
    if (!ok) broken = true;
    prev = Uint8Array.from(e.entryHash);
    return { index, ok, reason, entry: e };
  });
}

export async function fetchChain(program: any, patient: PublicKey) {
  const p = await program.account.patient.fetch(patient);
  const entries: any[] = [];
  for (let i = 0; i < p.entryCount; i++) entries.push(await program.account.prescription.fetch(rxPda(patient, i)));
  return { patient: p, checked: verifyChain(entries) };
}

// ---- encryption: the plaintext never leaves the browser; only a commitment goes on chain ----
export async function encryptRecord(plaintext: string) {
  const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: ab(iv) }, key, ab(te.encode(plaintext))));
  const raw = new Uint8Array(await crypto.subtle.exportKey("raw", key));
  const blob = new Uint8Array(iv.length + ct.length);
  blob.set(iv, 0); blob.set(ct, iv.length);
  // commitment to the ciphertext: anyone holding the record can recompute it, nobody can read it without the key
  const commitment = sha256(blob);
  return { blob, commitment, keyHex: hex(raw) };
}

export { BN, SystemProgram };
