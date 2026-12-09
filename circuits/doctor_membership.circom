pragma circom 2.0.0;

include "circomlib/circuits/poseidon.circom";
include "circomlib/circuits/mux1.circom";

// Proves that the prover knows (secret, doctorId) whose Poseidon commitment is a
// leaf of the institution's doctor tree with the given root, without revealing
// which leaf. `binding` ties the proof to one prescription so it cannot be
// replayed on another one.
template DoctorMembership(depth) {
    signal input root;     // public: current root of the institution doctor tree
    signal input binding;  // public: hash of (patient, content commitment, index)
    signal input secret;
    signal input doctorId;
    signal input pathElements[depth];
    signal input pathIndices[depth];

    component leaf = Poseidon(2);
    leaf.inputs[0] <== secret;
    leaf.inputs[1] <== doctorId;

    signal cur[depth + 1];
    cur[0] <== leaf.out;

    component mux[depth];
    component hasher[depth];
    for (var i = 0; i < depth; i++) {
        pathIndices[i] * (pathIndices[i] - 1) === 0;
        mux[i] = MultiMux1(2);
        mux[i].c[0][0] <== cur[i];
        mux[i].c[0][1] <== pathElements[i];
        mux[i].c[1][0] <== pathElements[i];
        mux[i].c[1][1] <== cur[i];
        mux[i].s <== pathIndices[i];
        hasher[i] = Poseidon(2);
        hasher[i].inputs[0] <== mux[i].out[0];
        hasher[i].inputs[1] <== mux[i].out[1];
        cur[i + 1] <== hasher[i].out;
    }
    root === cur[depth];

    signal bindingSquare;
    bindingSquare <== binding * binding;
}

component main {public [root, binding]} = DoctorMembership(10);
