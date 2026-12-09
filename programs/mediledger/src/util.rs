use anchor_lang::prelude::*;
use anchor_lang::solana_program::hash::hashv;

use crate::errors::MediError;
use crate::state::*;

pub struct ChainNode {
    pub key: Pubkey,
    pub inst: Institution,
}

pub fn require_text(s: &str, max: usize) -> Result<()> {
    require!(!s.is_empty() && s.len() <= max, MediError::TextTooLong);
    Ok(())
}

/// Reads the parents of `start` from the supplied accounts, bottom up, and
/// checks that each one is the parent stored in the child. Needs exactly
/// `start.level` accounts (a level 3 PHC supplies hospital, college, DMO).
pub fn walk_chain<'info>(start: &Institution, ancestors: &[AccountInfo<'info>]) -> Result<Vec<ChainNode>> {
    let mut out: Vec<ChainNode> = Vec::new();
    let mut expected = start.parent;
    let mut level = start.level;
    let mut i = 0usize;
    while level > 0 {
        require!(i < ancestors.len(), MediError::AncestryIncomplete);
        let info = &ancestors[i];
        require_keys_eq!(info.key(), expected, MediError::BadAncestry);
        require_keys_eq!(*info.owner, crate::ID, MediError::BadAncestry);
        let inst: Institution = {
            let data = info.try_borrow_data()?;
            Institution::try_deserialize(&mut &data[..])?
        };
        require!(inst.level + 1 == level, MediError::BadAncestry);
        expected = inst.parent;
        level = inst.level;
        out.push(ChainNode { key: info.key(), inst });
        i += 1;
    }
    Ok(out)
}

/// The institution and every parent up to the DMO must be active.
pub fn require_active_chain<'info>(start: &Institution, ancestors: &[AccountInfo<'info>]) -> Result<Vec<ChainNode>> {
    require!(start.status == STATUS_ACTIVE, MediError::InactiveChain);
    let chain = walk_chain(start, ancestors)?;
    for n in &chain {
        require!(n.inst.status == STATUS_ACTIVE, MediError::InactiveChain);
    }
    Ok(chain)
}

/// Hash chain step: h_i = H(h_{i-1} || c_i || t || author).
pub fn entry_hash(prev: &[u8; 32], content: &[u8; 32], ts: i64, author: &Pubkey) -> [u8; 32] {
    hashv(&[prev, content, &ts.to_le_bytes(), author.as_ref()]).to_bytes()
}

pub fn popcount(x: u8) -> u8 {
    x.count_ones() as u8
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_chain_changes_with_every_input() {
        let a = Pubkey::new_unique();
        let base = entry_hash(&[0; 32], &[1; 32], 100, &a);
        assert_ne!(base, entry_hash(&[2; 32], &[1; 32], 100, &a));
        assert_ne!(base, entry_hash(&[0; 32], &[3; 32], 100, &a));
        assert_ne!(base, entry_hash(&[0; 32], &[1; 32], 101, &a));
        assert_ne!(base, entry_hash(&[0; 32], &[1; 32], 100, &Pubkey::new_unique()));
        assert_eq!(base, entry_hash(&[0; 32], &[1; 32], 100, &a));
    }

    #[test]
    fn editing_an_old_entry_breaks_every_later_hash() {
        let doc = Pubkey::new_unique();
        let contents = [[1u8; 32], [2u8; 32], [3u8; 32]];
        let run = |cs: &[[u8; 32]]| {
            let mut prev = [0u8; 32];
            let mut out = vec![];
            for (i, c) in cs.iter().enumerate() {
                prev = entry_hash(&prev, c, 1000 + i as i64, &doc);
                out.push(prev);
            }
            out
        };
        let good = run(&contents);
        let mut tampered = contents;
        tampered[0][0] ^= 1;
        let bad = run(&tampered);
        for i in 0..3 {
            assert_ne!(good[i], bad[i], "entry {} should differ", i + 1);
        }
    }
}
