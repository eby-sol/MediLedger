// Builds a real proof for a small doctor tree and writes a fixture for the Rust
// unit test. Also usable as a reference for the web app's prover.
const fs = require("fs");
const path = require("path");
const snarkjs = require("snarkjs");
const { DoctorTree, doctorIdField, binding, toBE32, proofToBytes } = require("../lib/common");

const build = path.join(__dirname, "../build");

async function prove({ tree, index, secret, doctorId, patient32, content32, rxIndex }) {
  const { pathElements, pathIndices } = tree.path(index);
  const input = {
    root: tree.root().toString(),
    binding: binding(patient32, content32, rxIndex).toString(),
    secret: secret.toString(),
    doctorId: doctorId.toString(),
    pathElements: pathElements.map(String),
    pathIndices: pathIndices.map(String),
  };
  const { proof, publicSignals } = await snarkjs.groth16.fullProve(
    input,
    path.join(build, "doctor_membership_js/doctor_membership.wasm"),
    path.join(build, "doctor_membership.zkey")
  );
  return { proof, publicSignals, input };
}

module.exports = { prove };

if (require.main === module) {
  (async () => {
    const tree = await DoctorTree.create();
    const docs = ["MPM-PHCTGD-014", "MPM-PHCTGD-011", "MPM-PHCTGD-007"];
    const secrets = [123456789n, 987654321n, 555555555n];
    docs.forEach((d, i) => tree.insert(tree.leafOf(secrets[i], doctorIdField(d))));
    const patient32 = Buffer.alloc(32, 7);
    const content32 = Buffer.alloc(32, 9);
    const rxIndex = 0;
    const idx = 1;
    const { proof, publicSignals } = await prove({
      tree, index: idx, secret: secrets[idx], doctorId: doctorIdField(docs[idx]), patient32, content32, rxIndex,
    });
    const vkey = JSON.parse(fs.readFileSync(path.join(build, "verification_key.json"), "utf8"));
    const ok = await snarkjs.groth16.verify(vkey, publicSignals, proof);
    console.log("snarkjs verify:", ok);
    if (!ok) process.exit(1);
    const { proofA, proofB, proofC } = proofToBytes(proof);
    const fixture = {
      root: toBE32(tree.root()).toString("hex"),
      binding: toBE32(binding(patient32, content32, rxIndex)).toString("hex"),
      patient: patient32.toString("hex"),
      content: content32.toString("hex"),
      index: rxIndex,
      leaves: tree.leaves.map((l) => toBE32(l).toString("hex")),
      proofA: proofA.toString("hex"),
      proofB: proofB.toString("hex"),
      proofC: proofC.toString("hex"),
    };
    const out = path.join(__dirname, "../../programs/mediledger/tests/fixtures");
    fs.mkdirSync(out, { recursive: true });
    fs.writeFileSync(path.join(out, "proof.json"), JSON.stringify(fixture, null, 2));
    console.log("fixture written; root", fixture.root);
    process.exit(0);
  })();
}
