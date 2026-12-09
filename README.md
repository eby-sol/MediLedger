# MediLedger

A hierarchical, append only prescription integrity system for Kerala's health sector, built on Solana (devnet).

DMO → Medical College → District Hospital → PHC → Doctor. Patient data stays off chain and encrypted. Only hashes, commitments, signatures, timestamps and institution identifiers go on chain.

Program id (devnet): `GLqYws2Ggooza5p5p6BCCjyqWe7Ghg5JuKdDoLioD56x`

## What is in here

| Path | What |
| --- | --- |
| `programs/mediledger` | Anchor 0.31.1 program (15 instructions) |
| `circuits/` | circom circuit `DoctorMembership(10)`, proving key, WASM, build scripts |
| `tests/` | End to end Anchor tests (TypeScript) |
| `sdk/` | PDA and hash chain helpers |
| `web/` | Vite + React wallet app (Phantom/Solflare, devnet) |
| `idl/` | IDL (CI regenerates the authoritative one with `anchor build`) |
| `.github/workflows` | `ci.yml` (build and test), `deploy-devnet.yml` (manual deploy) |

## How it works

- **Append only.** A prescription is a write once PDA (`rx`, patient, index). No instruction updates or closes it. Entries are hash chained: `h_i = sha256(h_{i-1} ‖ content_commitment ‖ timestamp ‖ author)`, with the timestamp from the Clock sysvar. Anyone can recompute the chain; editing any entry breaks every later hash.
- **Hierarchy.** Each child stores its parent. Writes pass the ancestors as remaining accounts; the program walks child → parent, checks keys, levels and that every ancestor is active. Deactivating an institution freezes writes below it but never deletes history.
- **Approval.** Medical colleges are activated and deactivated by an on chain vote of 2 of 3 DMO signers (a bitmask on the institution).
- **Compressed prescriptions.** `append_prescription_compressed` appends a keccak leaf to a depth 20 incremental Merkle tree (frontier and root only) instead of creating an account. The entry is emitted as an event for indexers.
- **Doctor membership proof (zero knowledge).** Doctors are leaves `Poseidon(secret, id)` in an on chain Poseidon tree. `create_prescription_zk` verifies a Groth16 proof (alt_bn128 syscalls via `groth16-solana`) that the author is in the tree, bound to the exact patient, content and index, without revealing which doctor.
- **Referrals.** A doctor of the patient's institution creates an `AccessGrant` PDA (grantee, expiry, wrapped key). `record_access` emits an audit event for parent reads.

## Run it

```bash
# Rust unit tests (merkle trees, hash chain, a real Groth16 proof)
cargo test --lib

# end to end (needs Solana 2.2.x and Anchor 0.31.1)
npm install --legacy-peer-deps && (cd circuits && npm ci)
cp keys/mediledger-program-keypair.json target/deploy/mediledger-keypair.json
anchor test

# web app
cd web && npm install --legacy-peer-deps && npm run dev
```

## Deploy to devnet from GitHub

1. Push this repo to GitHub.
2. Optional: add a repository secret `DEVNET_DEPLOYER_KEYPAIR` (the JSON array of a funded devnet wallet). Without it the workflow generates a throwaway wallet and tries an airdrop, which devnet often rate limits.
3. Actions → `deploy-devnet` → Run workflow. It builds, deploys with the program keypair in `keys/`, and publishes the IDL. The workflow summary links the explorer.

Rebuilding the circuit (`npm run circuits:build`) creates a **new** proving key and verifying key; `programs/mediledger/src/zk_vk.rs` and the test fixture must be regenerated together (`circuits/scripts/export-vk-rust.js`, `circuits/scripts/prove.js`).

## Honest limitations

- **Not FROST.** College approval is an on chain 2 of 3 vote, not a threshold signature scheme.
- **Dev trusted setup.** The Groth16 keys come from a single party development setup. A real deployment needs a proper multi party ceremony.
- **ZK proofs check the latest doctor root only.** A deactivated doctor stays in the tree, so revoking proof ability needs a tree rebuild.
- **`initialize_regulator` can be front run** by whoever calls it first. Use a fresh program id and initialise immediately.
- **Keys are custodial.** The web app shows the record key once; there is no key service, no real IPFS storage and no proxy re-encryption. Those are application layer work.
- **Reads cannot be blocked on Solana.** `record_access` is an audit trail that honest key services must require, not an access control.
- **`keys/mediledger-program-keypair.json` is committed on purpose for devnet.** Never reuse it for mainnet.
- Nothing here has had a security audit. The SBF build, `anchor test` and deployment run only in CI or on your machine; they could not be run in the environment that wrote this code.
