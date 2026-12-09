import { useMemo, useState } from "react";
import { useConnection, useWallet } from "@solana/wallet-adapter-react";
import { WalletMultiButton } from "@solana/wallet-adapter-react-ui";
import {
  PROGRAM_ID, SystemProgram, ancestors, doctorPda, encryptRecord, fetchChain, hex,
  institutionPda, makeProgram, patientPda, rxPda, Checked,
} from "./chain";

export default function App() {
  const { connection } = useConnection();
  const wallet = useWallet();
  const program = useMemo(() => makeProgram(connection, wallet.publicKey ? wallet : undefined), [connection, wallet]);

  const [instId, setInstId] = useState("PHCTGD");
  const [doctorId, setDoctorId] = useState("MPM-PHCTGD-014");
  const [patientId, setPatientId] = useState("KL-0001");
  const [text, setText] = useState("");
  const [msg, setMsg] = useState("");
  const [chain, setChain] = useState<Checked[] | null>(null);
  const [keyOut, setKeyOut] = useState("");

  const run = async (label: string, f: () => Promise<string | void>) => {
    setMsg(`${label}…`);
    try {
      const r = await f();
      setMsg(r ? `${label}: ${r}` : `${label}: done`);
    } catch (e: any) {
      setMsg(`${label} failed: ${e?.error?.errorMessage ?? e?.message ?? String(e)}`);
    }
  };

  const inst = () => institutionPda(instId);
  const patient = () => patientPda(inst(), patientId);

  const load = () => run("Load chain", async () => {
    const { checked } = await fetchChain(program, patient());
    setChain(checked);
    const bad = checked.filter((c) => !c.ok).length;
    return bad ? `${bad} entries FAILED verification` : `${checked.length} entries verified`;
  });

  const registerPatient = () => run("Register patient", async () => {
    const i = await program.account.institution.fetch(inst());
    const salted = crypto.getRandomValues(new Uint8Array(32)); // stand in for sha256(details || salt)
    const sig = await program.methods
      .registerPatient(patientId, Array.from(salted), "ipfs-encrypted-demographics")
      .accounts({ wallet: wallet.publicKey, doctor: doctorPda(inst(), doctorId), institution: inst(), patient: patient(), systemProgram: SystemProgram.programId })
      .remainingAccounts(await ancestors(program, i))
      .rpc();
    return sig;
  });

  const writeRx = () => run("Write prescription", async () => {
    const i = await program.account.institution.fetch(inst());
    const p = await program.account.patient.fetch(patient());
    const { commitment, keyHex } = await encryptRecord(text);
    setKeyOut(keyHex);
    const sig = await program.methods
      .createPrescription(Array.from(commitment), "ipfs-ciphertext")
      .accounts({
        wallet: wallet.publicKey, doctor: doctorPda(inst(), doctorId), doctorInstitution: inst(), patient: patient(),
        grant: null, prescription: rxPda(patient(), p.entryCount), systemProgram: SystemProgram.programId,
      })
      .remainingAccounts(await ancestors(program, i))
      .rpc();
    setText("");
    return sig;
  });

  return (
    <main>
      <header>
        <div>
          <h1>MediLedger</h1>
          <p className="sub">Append only prescription integrity on Solana devnet. Program {PROGRAM_ID.toBase58().slice(0, 8)}…</p>
        </div>
        <WalletMultiButton />
      </header>

      <div className="card">
        <h2>Who and which patient</h2>
        <div className="row">
          <input value={instId} onChange={(e) => setInstId(e.target.value)} placeholder="Institution id" />
          <input value={doctorId} onChange={(e) => setDoctorId(e.target.value)} placeholder="Doctor id (writes only)" />
          <input value={patientId} onChange={(e) => setPatientId(e.target.value)} placeholder="Patient id" />
        </div>
        <div className="row">
          <button onClick={load}>Verify patient chain</button>
          <button disabled={!wallet.publicKey} onClick={registerPatient}>Register patient</button>
        </div>
        <p className="note">Reading and verifying needs no wallet: the hash chain is recomputed in your browser from on chain data.</p>
      </div>

      <div className="card">
        <h2>Write a prescription</h2>
        <textarea value={text} onChange={(e) => setText(e.target.value)} placeholder="Prescription text. It is encrypted here with AES-GCM and only a SHA-256 commitment goes on chain." />
        <div className="row">
          <button disabled={!wallet.publicKey || !text} onClick={writeRx}>Encrypt and write</button>
        </div>
        {keyOut && (
          <p className="note">Record key (save it, it is not stored anywhere): <span className="mono">{keyOut}</span></p>
        )}
      </div>

      {msg && <div className="card mono">{msg}</div>}

      {chain && (
        <div className="card">
          <h2>Prescription history ({chain.length})</h2>
          {chain.map((c) => (
            <div className="entry" key={c.index}>
              <strong>#{c.index}</strong> <span className={c.ok ? "ok" : "bad"}>{c.ok ? "verified" : "FAILED"}: {c.reason}</span>
              <div className="mono">commitment {hex(c.entry.contentCommitment)}</div>
              <div className="mono">entry hash {hex(c.entry.entryHash)}</div>
              <div className="note">
                {new Date(Number(c.entry.timestamp.toString()) * 1000).toLocaleString()} · {c.entry.zk ? "zero knowledge author proof" : "doctor " + c.entry.author.toBase58().slice(0, 8) + "…"}
              </div>
            </div>
          ))}
        </div>
      )}
    </main>
  );
}
