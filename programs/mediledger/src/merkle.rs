use anchor_lang::prelude::*;
use anchor_lang::solana_program::keccak;

use crate::errors::MediError;

pub fn keccak_pair(l: &[u8; 32], r: &[u8; 32]) -> Result<[u8; 32]> {
    Ok(keccak::hashv(&[l, r]).0)
}

pub fn poseidon_pair(l: &[u8; 32], r: &[u8; 32]) -> Result<[u8; 32]> {
    solana_poseidon::hashv(
        solana_poseidon::Parameters::Bn254X5,
        solana_poseidon::Endianness::BigEndian,
        &[&l[..], &r[..]],
    )
    .map(|h| h.to_bytes())
    .map_err(|_| error!(MediError::PoseidonFailure))
}

/// Hashes of empty subtrees: zeros[0] is the empty leaf.
pub fn zeros<const D: usize>(hash2: fn(&[u8; 32], &[u8; 32]) -> Result<[u8; 32]>) -> Result<[[u8; 32]; D]> {
    let mut z = [[0u8; 32]; D];
    for i in 1..D {
        z[i] = hash2(&z[i - 1], &z[i - 1])?;
    }
    Ok(z)
}

/// Root of an empty tree of depth D.
pub fn empty_root<const D: usize>(
    zeros: &[[u8; 32]; D],
    hash2: fn(&[u8; 32], &[u8; 32]) -> Result<[u8; 32]>,
) -> Result<[u8; 32]> {
    hash2(&zeros[D - 1], &zeros[D - 1])
}

/// Append a leaf to an incremental (frontier only) merkle tree and return the
/// new root. No proof is needed to append, so appends never conflict.
pub fn append<const D: usize>(
    filled: &mut [[u8; 32]; D],
    zeros: &[[u8; 32]; D],
    next_index: u64,
    leaf: [u8; 32],
    hash2: fn(&[u8; 32], &[u8; 32]) -> Result<[u8; 32]>,
) -> Result<[u8; 32]> {
    require!(next_index < (1u64 << D), MediError::TreeFull);
    let mut idx = next_index;
    let mut cur = leaf;
    for level in 0..D {
        let (l, r) = if idx & 1 == 0 {
            filled[level] = cur;
            (cur, zeros[level])
        } else {
            (filled[level], cur)
        };
        cur = hash2(&l, &r)?;
        idx >>= 1;
    }
    Ok(cur)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kk(l: &[u8; 32], r: &[u8; 32]) -> Result<[u8; 32]> {
        Ok(keccak::hashv(&[l, r]).0)
    }

    /// Reference: build the full tree from all leaves and return the root.
    fn full_root<const D: usize>(leaves: &[[u8; 32]], z: &[[u8; 32]; D]) -> [u8; 32] {
        let mut level: Vec<[u8; 32]> = leaves.to_vec();
        for d in 0..D {
            let mut next = Vec::new();
            let mut i = 0;
            while i < level.len() || (i == 0 && level.is_empty()) {
                let l = level.get(i).copied().unwrap_or(z[d]);
                let r = level.get(i + 1).copied().unwrap_or(z[d]);
                next.push(kk(&l, &r).unwrap());
                i += 2;
            }
            if next.is_empty() {
                next.push(kk(&z[d], &z[d]).unwrap());
            }
            level = next;
        }
        level[0]
    }

    #[test]
    fn incremental_matches_full_tree() {
        const D: usize = 5;
        let z = zeros::<D>(kk).unwrap();
        let mut filled = [[0u8; 32]; D];
        let mut leaves: Vec<[u8; 32]> = vec![];
        assert_eq!(empty_root::<D>(&z, kk).unwrap(), full_root::<D>(&[], &z));
        for i in 0..20u64 {
            let leaf = keccak::hashv(&[&i.to_le_bytes()]).0;
            leaves.push(leaf);
            let root = append::<D>(&mut filled, &z, i, leaf, kk).unwrap();
            assert_eq!(root, full_root::<D>(&leaves, &z), "mismatch after {} leaves", i + 1);
        }
    }

    #[test]
    fn tree_full_is_rejected() {
        const D: usize = 2;
        let z = zeros::<D>(kk).unwrap();
        let mut filled = [[0u8; 32]; D];
        for i in 0..4u64 {
            append::<D>(&mut filled, &z, i, [i as u8 + 1; 32], kk).unwrap();
        }
        assert!(append::<D>(&mut filled, &z, 4, [9u8; 32], kk).is_err());
    }
}
