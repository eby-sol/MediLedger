use anchor_lang::prelude::*;
use anchor_lang::solana_program::hash::hashv;
use groth16_solana::groth16::Groth16Verifier;

use crate::errors::MediError;
use crate::zk_vk::VERIFYING_KEY;

/// Ties a proof to one prescription: sha256(patient || content || index_le)
/// with the top byte cleared so the value is a valid BN254 field element.
/// Must match `binding()` in circuits/lib/common.js.
pub fn binding(patient: &Pubkey, content_commitment: &[u8; 32], index: u32) -> [u8; 32] {
    let mut h = hashv(&[patient.as_ref(), content_commitment, &index.to_le_bytes()]).to_bytes();
    h[0] = 0;
    h
}

/// Verifies a doctor membership proof. Public inputs are [root, binding].
pub fn verify_membership(
    proof_a: &[u8; 64],
    proof_b: &[u8; 128],
    proof_c: &[u8; 64],
    root: &[u8; 32],
    binding: &[u8; 32],
) -> Result<()> {
    let inputs = [*root, *binding];
    let mut verifier = Groth16Verifier::new(proof_a, proof_b, proof_c, &inputs, &VERIFYING_KEY)
        .map_err(|_| error!(MediError::InvalidProof))?;
    verifier.verify().map_err(|_| error!(MediError::InvalidProof))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::merkle::{append, empty_root, poseidon_pair, zeros};
    use crate::state::DOCTOR_TREE_DEPTH;

    #[derive(serde::Deserialize)]
    struct Fixture {
        root: String,
        binding: String,
        patient: String,
        content: String,
        index: u32,
        leaves: Vec<String>,
        #[serde(rename = "proofA")]
        proof_a: String,
        #[serde(rename = "proofB")]
        proof_b: String,
        #[serde(rename = "proofC")]
        proof_c: String,
    }

    fn fixture() -> Fixture {
        let raw = include_str!("../tests/fixtures/proof.json");
        serde_json::from_str(raw).unwrap()
    }

    fn arr<const N: usize>(h: &str) -> [u8; N] {
        let v = hex::decode(h).unwrap();
        v.try_into().unwrap()
    }

    #[test]
    fn real_proof_verifies() {
        let f = fixture();
        let patient = Pubkey::new_from_array(arr::<32>(&f.patient));
        let content = arr::<32>(&f.content);
        assert_eq!(binding(&patient, &content, f.index), arr::<32>(&f.binding));
        verify_membership(
            &arr::<64>(&f.proof_a),
            &arr::<128>(&f.proof_b),
            &arr::<64>(&f.proof_c),
            &arr::<32>(&f.root),
            &arr::<32>(&f.binding),
        )
        .unwrap();
    }

    #[test]
    fn wrong_root_or_binding_fails() {
        let f = fixture();
        let mut bad_root = arr::<32>(&f.root);
        bad_root[31] ^= 1;
        let a = arr::<64>(&f.proof_a);
        let b = arr::<128>(&f.proof_b);
        let c = arr::<64>(&f.proof_c);
        assert!(verify_membership(&a, &b, &c, &bad_root, &arr::<32>(&f.binding)).is_err());
        let mut bad_bind = arr::<32>(&f.binding);
        bad_bind[31] ^= 1;
        assert!(verify_membership(&a, &b, &c, &arr::<32>(&f.root), &bad_bind).is_err());
    }

    /// The on chain Poseidon tree must give the same root as the JS tree the
    /// circuit was proven against.
    #[test]
    fn onchain_poseidon_tree_matches_circuit_tree() {
        let f = fixture();
        let z = zeros::<DOCTOR_TREE_DEPTH>(poseidon_pair).unwrap();
        let mut filled = [[0u8; 32]; DOCTOR_TREE_DEPTH];
        let mut root = empty_root::<DOCTOR_TREE_DEPTH>(&z, poseidon_pair).unwrap();
        for (i, leaf) in f.leaves.iter().enumerate() {
            root = append::<DOCTOR_TREE_DEPTH>(&mut filled, &z, i as u64, arr::<32>(leaf), poseidon_pair).unwrap();
        }
        assert_eq!(root, arr::<32>(&f.root));
    }
}
