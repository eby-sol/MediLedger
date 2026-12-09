use anchor_lang::prelude::*;

pub const MAX_ID: usize = 24;
pub const MAX_NAME: usize = 64;
pub const MAX_DOCTOR_ID: usize = 32;
pub const MAX_PATIENT_ID: usize = 16;
pub const MAX_CID: usize = 64;
pub const MAX_WRAPPED_KEY: usize = 128;
pub const DOCTOR_TREE_DEPTH: usize = 10;
pub const RX_TREE_DEPTH: usize = 20;
pub const MAX_LEVEL: u8 = 3;

pub const STATUS_PENDING: u8 = 0;
pub const STATUS_ACTIVE: u8 = 1;
pub const STATUS_INACTIVE: u8 = 2;

pub const SEED_REGULATOR: &[u8] = b"regulator";
pub const SEED_INSTITUTION: &[u8] = b"institution";
pub const SEED_DOCTOR_TREE: &[u8] = b"doctor_tree";
pub const SEED_RX_TREE: &[u8] = b"rx_tree";
pub const SEED_DOCTOR: &[u8] = b"doctor";
pub const SEED_PATIENT: &[u8] = b"patient";
pub const SEED_RX: &[u8] = b"rx";
pub const SEED_GRANT: &[u8] = b"grant";

/// Root of the hierarchy: the DMO signer set and approval threshold.
#[account]
#[derive(InitSpace)]
pub struct Regulator {
    pub signers: [Pubkey; 3],
    pub threshold: u8,
    pub dmo: Pubkey,
    pub bump: u8,
}

/// One node of the hierarchy: DMO (level 0), Medical College (1),
/// District Hospital (2) or PHC (3).
#[account]
#[derive(InitSpace, Debug)]
pub struct Institution {
    #[max_len(MAX_ID)]
    pub id: String,
    #[max_len(MAX_NAME)]
    pub name: String,
    pub authority: Pubkey,
    /// `Pubkey::default()` for the DMO root.
    pub parent: Pubkey,
    pub level: u8,
    pub status: u8,
    /// Bit i set when regulator signer i approved this college.
    pub approvals: u8,
    /// Bit i set when regulator signer i voted to deactivate this college.
    pub deactivation_votes: u8,
    pub doctor_count: u32,
    pub patient_count: u32,
    pub trees_ready: bool,
    pub created_at: i64,
    pub bump: u8,
}

/// Poseidon incremental tree of doctor credentials (for zero knowledge proofs).
#[account]
#[derive(InitSpace)]
pub struct DoctorTree {
    pub institution: Pubkey,
    pub next_index: u32,
    pub root: [u8; 32],
    pub filled: [[u8; 32]; DOCTOR_TREE_DEPTH],
    pub zeros: [[u8; 32]; DOCTOR_TREE_DEPTH],
    pub bump: u8,
}

/// Keccak incremental tree of compressed prescription leaves. Only the
/// frontier and the root are stored, never the leaves.
#[account]
#[derive(InitSpace)]
pub struct RxTree {
    pub institution: Pubkey,
    pub next_index: u64,
    pub root: [u8; 32],
    pub filled: [[u8; 32]; RX_TREE_DEPTH],
    pub zeros: [[u8; 32]; RX_TREE_DEPTH],
    pub bump: u8,
}

#[account]
#[derive(InitSpace)]
pub struct Doctor {
    #[max_len(MAX_DOCTOR_ID)]
    pub doctor_id: String,
    pub institution: Pubkey,
    pub wallet: Pubkey,
    pub leaf: [u8; 32],
    pub leaf_index: u32,
    pub status: u8,
    pub reg_hash: [u8; 32],
    pub registered_at: i64,
    pub bump: u8,
}

/// Patient pseudonym. Name and details live off chain, encrypted.
#[account]
#[derive(InitSpace)]
pub struct Patient {
    #[max_len(MAX_PATIENT_ID)]
    pub patient_id: String,
    pub institution: Pubkey,
    /// H(patient id || details || salt)
    pub commitment: [u8; 32],
    /// Content id of the encrypted patient details.
    #[max_len(MAX_CID)]
    pub cid: String,
    pub registered_by: Pubkey,
    pub entry_count: u32,
    pub head_hash: [u8; 32],
    pub created_at: i64,
    pub bump: u8,
}

/// Write once prescription. No instruction updates or closes it.
#[account]
#[derive(InitSpace)]
pub struct Prescription {
    pub patient: Pubkey,
    pub institution: Pubkey,
    /// Doctor account, or the institution key for zero knowledge entries.
    pub author: Pubkey,
    pub zk: bool,
    pub index: u32,
    pub prev_hash: [u8; 32],
    pub content_commitment: [u8; 32],
    pub entry_hash: [u8; 32],
    #[max_len(MAX_CID)]
    pub cid: String,
    pub timestamp: i64,
    pub bump: u8,
}

/// Referral: lets another institution decrypt a patient's record for a while.
#[account]
#[derive(InitSpace)]
pub struct AccessGrant {
    pub patient: Pubkey,
    pub grantee: Pubkey,
    pub granted_by: Pubkey,
    pub expires_at: i64,
    #[max_len(MAX_WRAPPED_KEY)]
    pub wrapped_key: Vec<u8>,
    pub created_at: i64,
    pub bump: u8,
}

pub const DMO_ID: &[u8] = b"DMO";
