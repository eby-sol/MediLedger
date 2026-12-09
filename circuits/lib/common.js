// Shared helpers: field encoding, doctor merkle tree (Poseidon) and proof formatting.
// Everything here must stay byte-for-byte compatible with the Rust program.
const crypto = require("crypto");
const { buildPoseidon } = require("circomlibjs");

const P = 21888242871839275222246405745257275088696311157297823662689037894645226208583n; // base field
const DEPTH = 10;

const toBE32 = (x) => Buffer.from(BigInt(x).toString(16).padStart(64, "0"), "hex");
const fromBE = (buf) => BigInt("0x" + Buffer.from(buf).toString("hex"));
const sha256 = (...bufs) => {
  const h = crypto.createHash("sha256");
  bufs.forEach((b) => h.update(b));
  return h.digest();
};

/** Doctor id as a field element: sha256 with the top byte dropped (< 2^248). */
const doctorIdField = (id) => fromBE(sha256(Buffer.from(id)).subarray(1));

/** Binds a proof to one prescription. Same formula as `zk::binding` in Rust. */
function binding(patient32, content32, index) {
  const i = Buffer.alloc(4);
  i.writeUInt32LE(index);
  const h = sha256(Buffer.from(patient32), Buffer.from(content32), i);
  h[0] = 0;
  return fromBE(h);
}

class DoctorTree {
  static async create() {
    const t = new DoctorTree();
    t.poseidon = await buildPoseidon();
    t.F = t.poseidon.F;
    t.zeros = [0n];
    for (let i = 1; i < DEPTH; i++) t.zeros.push(t.hash(t.zeros[i - 1], t.zeros[i - 1]));
    t.leaves = [];
    return t;
  }
  hash(l, r) {
    return this.F.toObject(this.poseidon([l, r]));
  }
  leafOf(secret, doctorId) {
    return this.hash(BigInt(secret), BigInt(doctorId));
  }
  insert(leaf) {
    this.leaves.push(BigInt(leaf));
    return this.leaves.length - 1;
  }
  levels() {
    const out = [this.leaves.slice()];
    for (let d = 0; d < DEPTH; d++) {
      const cur = out[d];
      const next = [];
      for (let i = 0; i < Math.max(cur.length, 1); i += 2) {
        next.push(this.hash(cur[i] ?? this.zeros[d], cur[i + 1] ?? this.zeros[d]));
      }
      out.push(next);
    }
    return out;
  }
  root() {
    return this.levels()[DEPTH][0];
  }
  path(index) {
    const lv = this.levels();
    const pathElements = [];
    const pathIndices = [];
    let idx = index;
    for (let d = 0; d < DEPTH; d++) {
      const sib = idx ^ 1;
      pathElements.push(lv[d][sib] ?? this.zeros[d]);
      pathIndices.push(idx & 1);
      idx >>= 1;
    }
    return { pathElements, pathIndices };
  }
}

/** snarkjs proof -> bytes in the layout groth16-solana expects. */
function proofToBytes(proof) {
  const a = [BigInt(proof.pi_a[0]), (P - BigInt(proof.pi_a[1])) % P]; // A is negated
  const b = proof.pi_b; // [[x0,x1],[y0,y1],[1,0]]
  const proofA = Buffer.concat([toBE32(a[0]), toBE32(a[1])]);
  const proofB = Buffer.concat([
    toBE32(b[0][1]), toBE32(b[0][0]), toBE32(b[1][1]), toBE32(b[1][0]),
  ]);
  const proofC = Buffer.concat([toBE32(proof.pi_c[0]), toBE32(proof.pi_c[1])]);
  return { proofA, proofB, proofC };
}

module.exports = { P, DEPTH, toBE32, fromBE, sha256, doctorIdField, binding, DoctorTree, proofToBytes };
