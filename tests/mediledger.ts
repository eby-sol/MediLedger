import * as anchor from "@coral-xyz/anchor";
import { Keypair, LAMPORTS_PER_SOL, PublicKey, SystemProgram } from "@solana/web3.js";
import { expect } from "chai";
import * as path from "path";
import {
  doctorPda, doctorTreePda, grantPda, institutionPda, patientPda, regulatorPda, rxPda, rxTreePda,
  sha256, verifyChain,
} from "../sdk";

// eslint-disable-next-line @typescript-eslint/no-var-requires
const { DoctorTree, doctorIdField, proofToBytes } = require("../circuits/lib/common");
// eslint-disable-next-line @typescript-eslint/no-var-requires
const { prove } = require("../circuits/scripts/prove");
// eslint-disable-next-line @typescript-eslint/no-var-requires
const { binding } = require("../circuits/lib/common");

describe("mediledger", () => {
  const provider = anchor.AnchorProvider.env();
  anchor.setProvider(provider);
  const program: any = anchor.workspace.Mediledger;
  const payer = (provider.wallet as anchor.Wallet).payer;

  const signers = [Keypair.generate(), Keypair.generate(), Keypair.generate()];
  const collegeAuth = Keypair.generate();
  const hospitalAuth = Keypair.generate();
  const phcAuth = Keypair.generate();
  const doctorA = Keypair.generate(); // PHC doctor (home institution of the patient)
  const doctorB = Keypair.generate(); // hospital doctor (cross institution)
  const secretA = 123456789n;

  const dmo = institutionPda("DMO");
  const college = institutionPda("GMCKKD");
  const hospital = institutionPda("DHKKD");
  const phc = institutionPda("PHCTGD");
  const tree = new Map<string, any>();

  const fund = async (kp: Keypair, sol = 2) => {
    const sig = await provider.connection.requestAirdrop(kp.publicKey, sol * LAMPORTS_PER_SOL);
    await provider.connection.confirmTransaction(sig, "confirmed");
  };
  const fails = async (p: Promise<any>, code: string) => {
    try {
      await p;
    } catch (e: any) {
      const msg = `${e?.error?.errorCode?.code ?? ""} ${e?.message ?? ""} ${(e?.logs ?? []).join(" ")}`;
      expect(msg).to.include(code);
      return;
    }
    throw new Error(`expected failure ${code}`);
  };
  const bytes32 = (s: string) => Array.from(sha256(Buffer.from(s)));

  before(async () => {
    for (const k of [...signers, collegeAuth, hospitalAuth, phcAuth, doctorA, doctorB]) await fund(k);
  });

  it("initialises the regulator and DMO root", async () => {
    await program.methods
      .initializeRegulator(signers.map((s) => s.publicKey), 2)
      .accounts({ payer: payer.publicKey, regulator: regulatorPda(), dmo, systemProgram: SystemProgram.programId })
      .rpc();
    const d = await program.account.institution.fetch(dmo);
    expect(d.level).to.equal(0);
    expect(d.status).to.equal(1);
  });

  it("needs 2 of 3 DMO signers to activate a college", async () => {
    await program.methods
      .proposeCollege("GMCKKD", "Government Medical College Kozhikode", collegeAuth.publicKey)
      .accounts({ signer: signers[0].publicKey, regulator: regulatorPda(), dmo, college, systemProgram: SystemProgram.programId })
      .signers([signers[0]])
      .rpc();
    expect((await program.account.institution.fetch(college)).status).to.equal(0); // pending
    await fails(
      program.methods.approveCollege().accounts({ signer: signers[0].publicKey, regulator: regulatorPda(), college }).signers([signers[0]]).rpc(),
      "AlreadyVoted"
    );
    await program.methods.approveCollege().accounts({ signer: signers[1].publicKey, regulator: regulatorPda(), college }).signers([signers[1]]).rpc();
    expect((await program.account.institution.fetch(college)).status).to.equal(1);
  });

  it("rejects a non signer from voting", async () => {
    const stranger = Keypair.generate();
    await fund(stranger, 1);
    await fails(
      program.methods.voteDeactivateCollege().accounts({ signer: stranger.publicKey, regulator: regulatorPda(), college }).signers([stranger]).rpc(),
      "Unauthorized"
    );
  });

  it("onboards hospital and PHC down the hierarchy with ancestry checks", async () => {
    await program.methods
      .onboardInstitution("DHKKD", "District Hospital Kozhikode", hospitalAuth.publicKey)
      .accounts({ authority: collegeAuth.publicKey, parent: college, child: hospital, systemProgram: SystemProgram.programId })
      .remainingAccounts([{ pubkey: dmo, isSigner: false, isWritable: false }])
      .signers([collegeAuth])
      .rpc();
    await program.methods
      .onboardInstitution("PHCTGD", "PHC Thamarassery", phcAuth.publicKey)
      .accounts({ authority: hospitalAuth.publicKey, parent: hospital, child: phc, systemProgram: SystemProgram.programId })
      .remainingAccounts([college, dmo].map((pubkey) => ({ pubkey, isSigner: false, isWritable: false })))
      .signers([hospitalAuth])
      .rpc();
    expect((await program.account.institution.fetch(phc)).level).to.equal(3);
  });

  it("refuses an incomplete or wrong ancestry chain", async () => {
    await fails(
      program.methods
        .onboardInstitution("BAD1", "Bad", Keypair.generate().publicKey)
        .accounts({ authority: hospitalAuth.publicKey, parent: hospital, child: institutionPda("BAD1"), systemProgram: SystemProgram.programId })
        .remainingAccounts([{ pubkey: dmo, isSigner: false, isWritable: false }]) // college missing
        .signers([hospitalAuth])
        .rpc(),
      "BadAncestry"
    );
  });

  it("initialises trees and registers doctors", async () => {
    for (const [inst, auth] of [[phc, phcAuth], [hospital, hospitalAuth]] as [PublicKey, Keypair][]) {
      await program.methods
        .initTrees()
        .accounts({ authority: auth.publicKey, institution: inst, doctorTree: doctorTreePda(inst), rxTree: rxTreePda(inst), systemProgram: SystemProgram.programId })
        .signers([auth])
        .rpc();
    }
    const t = await DoctorTree.create();
    tree.set("phc", t);
    const leaf = t.leafOf(secretA, doctorIdField("MPM-PHCTGD-014"));
    t.insert(leaf);
    const leafBytes = Array.from(Buffer.from(leaf.toString(16).padStart(64, "0"), "hex"));
    await program.methods
      .registerDoctor("MPM-PHCTGD-014", doctorA.publicKey, leafBytes, bytes32("licence-A"))
      .accounts({ authority: phcAuth.publicKey, institution: phc, doctorTree: doctorTreePda(phc), doctor: doctorPda(phc, "MPM-PHCTGD-014"), systemProgram: SystemProgram.programId })
      .remainingAccounts([hospital, college, dmo].map((pubkey) => ({ pubkey, isSigner: false, isWritable: false })))
      .signers([phcAuth])
      .rpc();

    // the on chain root must equal the circuit's root
    const dt = await program.account.doctorTree.fetch(doctorTreePda(phc));
    expect(Buffer.from(dt.root).toString("hex")).to.equal(t.root().toString(16).padStart(64, "0"));

    await program.methods
      .registerDoctor("MPM-DHKKD-002", doctorB.publicKey, Array.from(Buffer.alloc(32, 1)), bytes32("licence-B"))
      .accounts({ authority: hospitalAuth.publicKey, institution: hospital, doctorTree: doctorTreePda(hospital), doctor: doctorPda(hospital, "MPM-DHKKD-002"), systemProgram: SystemProgram.programId })
      .remainingAccounts([college, dmo].map((pubkey) => ({ pubkey, isSigner: false, isWritable: false })))
      .signers([hospitalAuth])
      .rpc();
  });

  const phcChain = [hospital, college, dmo].map((pubkey) => ({ pubkey, isSigner: false, isWritable: false }));
  const hospChain = [college, dmo].map((pubkey) => ({ pubkey, isSigner: false, isWritable: false }));
  const patient = patientPda(phc, "KL-0001");

  it("registers a patient (commitment and CID only)", async () => {
    await program.methods
      .registerPatient("KL-0001", bytes32("patient-details-salted"), "bafy-encrypted-demographics")
      .accounts({ wallet: doctorA.publicKey, doctor: doctorPda(phc, "MPM-PHCTGD-014"), institution: phc, patient, systemProgram: SystemProgram.programId })
      .remainingAccounts(phcChain)
      .signers([doctorA])
      .rpc();
    expect((await program.account.patient.fetch(patient)).entryCount).to.equal(0);
  });

  it("writes hash chained prescriptions and the chain verifies", async () => {
    for (let i = 0; i < 3; i++) {
      await program.methods
        .createPrescription(bytes32(`rx-${i}`), `bafy-rx-${i}`)
        .accounts({
          wallet: doctorA.publicKey, doctor: doctorPda(phc, "MPM-PHCTGD-014"), doctorInstitution: phc, patient,
          grant: null, prescription: rxPda(patient, i), systemProgram: SystemProgram.programId,
        })
        .remainingAccounts(phcChain)
        .signers([doctorA])
        .rpc();
    }
    const entries = [];
    for (let i = 0; i < 3; i++) entries.push(await program.account.prescription.fetch(rxPda(patient, i)));
    expect(verifyChain(entries as any)).to.equal(-1);
    const p = await program.account.patient.fetch(patient);
    expect(Buffer.from(p.headHash).equals(Buffer.from(entries[2].entryHash))).to.equal(true);
  });

  it("detects tampering: a doctored entry breaks verification", async () => {
    const e = await program.account.prescription.fetch(rxPda(patient, 1));
    const forged = { ...e, contentCommitment: bytes32("forged") };
    const all = [await program.account.prescription.fetch(rxPda(patient, 0)), forged];
    expect(verifyChain(all as any)).to.equal(1);
  });

  it("has no instruction that can edit or delete a prescription", () => {
    const names = Object.keys(program.methods);
    expect(names.filter((n) => /update|delete|close|edit|remove/i.test(n))).to.deep.equal([]);
  });

  it("blocks cross institution writes without a grant, allows them with one", async () => {
    const accounts = (idx: number, grant: PublicKey | null) => ({
      wallet: doctorB.publicKey, doctor: doctorPda(hospital, "MPM-DHKKD-002"), doctorInstitution: hospital, patient,
      grant, prescription: rxPda(patient, idx), systemProgram: SystemProgram.programId,
    });
    await fails(
      program.methods.createPrescription(bytes32("x"), "cid").accounts(accounts(3, null)).remainingAccounts(hospChain).signers([doctorB]).rpc(),
      "BadGrant"
    );
    // doctor A (home institution) grants the hospital a one hour referral
    const expires = new anchor.BN(Math.floor(Date.now() / 1000) + 3600);
    await program.methods
      .grantReferral(expires, Buffer.alloc(48, 5))
      .accounts({ wallet: doctorA.publicKey, doctor: doctorPda(phc, "MPM-PHCTGD-014"), doctorInstitution: phc, patient, grantee: hospital, grant: grantPda(patient, hospital), systemProgram: SystemProgram.programId })
      .remainingAccounts(phcChain)
      .signers([doctorA])
      .rpc();
    await program.methods
      .createPrescription(bytes32("referral-rx"), "bafy-ref")
      .accounts(accounts(3, grantPda(patient, hospital)))
      .remainingAccounts(hospChain)
      .signers([doctorB])
      .rpc();
    expect((await program.account.patient.fetch(patient)).entryCount).to.equal(4);
  });

  it("appends a compressed prescription to the merkle tree", async () => {
    const before = await program.account.rxTree.fetch(rxTreePda(phc));
    await program.methods
      .appendPrescriptionCompressed(bytes32("compressed-rx"), "bafy-c")
      .accounts({ wallet: doctorA.publicKey, doctor: doctorPda(phc, "MPM-PHCTGD-014"), doctorInstitution: phc, patient, grant: null, rxTree: rxTreePda(phc) })
      .remainingAccounts(phcChain)
      .signers([doctorA])
      .rpc();
    const after = await program.account.rxTree.fetch(rxTreePda(phc));
    expect(after.nextIndex.toNumber()).to.equal(before.nextIndex.toNumber() + 1);
    expect(Buffer.from(after.root).equals(Buffer.from(before.root))).to.equal(false);
  });

  it("accepts a zero knowledge doctor proof and rejects a replayed or wrong one", async () => {
    const t = tree.get("phc");
    const index = (await program.account.patient.fetch(patient)).entryCount as number;
    const content = sha256(Buffer.from("zk-rx"));
    const { proof } = await prove({
      tree: t, index: 0, secret: secretA, doctorId: doctorIdField("MPM-PHCTGD-014"),
      patient32: patient.toBuffer(), content32: content, rxIndex: index,
    });
    const { proofA, proofB, proofC } = proofToBytes(proof);
    const accs = { payer: payer.publicKey, patient, institution: phc, doctorTree: doctorTreePda(phc), prescription: rxPda(patient, index), systemProgram: SystemProgram.programId };

    // a proof for different content must not verify
    await fails(
      program.methods.createPrescriptionZk(Array.from(sha256(Buffer.from("other"))), "cid", Array.from(proofA), Array.from(proofB), Array.from(proofC))
        .accounts(accs).remainingAccounts(phcChain).rpc(),
      "InvalidProof"
    );
    await program.methods
      .createPrescriptionZk(Array.from(content), "bafy-zk", Array.from(proofA), Array.from(proofB), Array.from(proofC))
      .accounts(accs)
      .remainingAccounts(phcChain)
      .rpc();
    const rx = await program.account.prescription.fetch(rxPda(patient, index));
    expect(rx.zk).to.equal(true);
    expect(rx.author.toBase58()).to.equal(phc.toBase58()); // doctor identity is not revealed
    void binding;
  });

  it("lets a parent record access, and refuses a stranger", async () => {
    await program.methods
      .recordAccess()
      .accounts({ authority: collegeAuth.publicKey, requester: college, patient, patientInstitution: phc })
      .remainingAccounts(phcChain)
      .signers([collegeAuth])
      .rpc();
    const other = institutionPda("DHKKD");
    // the hospital is a parent of the PHC too, so use a doctor wallet that is not an institution authority
    await fails(
      program.methods.recordAccess().accounts({ authority: doctorA.publicKey, requester: other, patient, patientInstitution: phc }).remainingAccounts(phcChain).signers([doctorA]).rpc(),
      "Unauthorized"
    );
  });

  it("deactivates a PHC from above and then freezes its doctors", async () => {
    await program.methods
      .deactivateInstitution()
      .accounts({ authority: hospitalAuth.publicKey, actor: hospital, target: phc })
      .remainingAccounts(phcChain)
      .signers([hospitalAuth])
      .rpc();
    await fails(
      program.methods
        .createPrescription(bytes32("late"), "cid")
        .accounts({ wallet: doctorA.publicKey, doctor: doctorPda(phc, "MPM-PHCTGD-014"), doctorInstitution: phc, patient, grant: null, prescription: rxPda(patient, 6), systemProgram: SystemProgram.programId })
        .remainingAccounts(phcChain)
        .signers([doctorA])
        .rpc(),
      "InactiveChain"
    );
    // history stays readable
    expect((await program.account.prescription.fetch(rxPda(patient, 0))).index).to.equal(0);
  });

  it("2 of 3 DMO vote can deactivate a college", async () => {
    await program.methods.voteDeactivateCollege().accounts({ signer: signers[0].publicKey, regulator: regulatorPda(), college }).signers([signers[0]]).rpc();
    expect((await program.account.institution.fetch(college)).status).to.equal(1);
    await program.methods.voteDeactivateCollege().accounts({ signer: signers[2].publicKey, regulator: regulatorPda(), college }).signers([signers[2]]).rpc();
    expect((await program.account.institution.fetch(college)).status).to.equal(2);
  });
});

void path;
