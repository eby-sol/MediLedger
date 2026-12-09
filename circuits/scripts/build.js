// Dev-only build: compiles the circuit, runs a single-party powers of tau and
// phase 2 setup (NOT a secure ceremony), and exports the verifying key.
const { execSync } = require("child_process");
const fs = require("fs");
const path = require("path");
const snarkjs = require("snarkjs");

const root = path.join(__dirname, "..");
const build = path.join(root, "build");
fs.mkdirSync(build, { recursive: true });

(async () => {
  execSync(
    "npx circom2 doctor_membership.circom --r1cs --wasm --sym -o build -l node_modules",
    { cwd: root, stdio: "inherit" }
  );
  const r1cs = path.join(build, "doctor_membership.r1cs");
  const ptau0 = path.join(build, "pot_0.ptau");
  const ptau1 = path.join(build, "pot_1.ptau");
  const ptauF = path.join(build, "pot_final.ptau");
  const zkey = path.join(build, "doctor_membership.zkey");
  const vkeyPath = path.join(build, "verification_key.json");
  const power = 13;
  if (!fs.existsSync(ptauF)) {
    await snarkjs.powersOfTau.newAccumulator(await snarkjs.curves.getCurveFromName("bn128"), power, ptau0);
    await snarkjs.powersOfTau.contribute(ptau0, ptau1, "mediledger dev", crypto_entropy());
    await snarkjs.powersOfTau.preparePhase2(ptau1, ptauF);
  }
  await snarkjs.zKey.newZKey(r1cs, ptauF, path.join(build, "tmp0.zkey"));
  await snarkjs.zKey.contribute(path.join(build, "tmp0.zkey"), zkey, "mediledger dev", crypto_entropy());
  const vkey = await snarkjs.zKey.exportVerificationKey(zkey);
  fs.writeFileSync(vkeyPath, JSON.stringify(vkey, null, 2));
  console.log("verification key written:", vkeyPath);
  process.exit(0);
})();

function crypto_entropy() {
  return require("crypto").randomBytes(32).toString("hex");
}
