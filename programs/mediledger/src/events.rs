use anchor_lang::prelude::*;

#[event]
pub struct RegulatorInitialized { pub dmo: Pubkey, pub threshold: u8 }

#[event]
pub struct InstitutionOnboarded { pub institution: Pubkey, pub parent: Pubkey, pub level: u8, pub id: String, pub status: u8 }

#[event]
pub struct CollegeVote { pub institution: Pubkey, pub signer: Pubkey, pub approve: bool, pub votes: u8, pub status: u8 }

#[event]
pub struct DoctorRegistered { pub doctor: Pubkey, pub institution: Pubkey, pub leaf: [u8; 32], pub leaf_index: u32, pub new_root: [u8; 32] }

#[event]
pub struct PatientRegistered { pub patient: Pubkey, pub institution: Pubkey, pub doctor: Pubkey, pub commitment: [u8; 32], pub cid: String }

#[event]
pub struct PrescriptionCreated {
    pub patient: Pubkey, pub prescription: Pubkey, pub author: Pubkey, pub zk: bool,
    pub index: u32, pub prev_hash: [u8; 32], pub content_commitment: [u8; 32],
    pub entry_hash: [u8; 32], pub cid: String, pub timestamp: i64,
}

#[event]
pub struct PrescriptionCompressed {
    pub patient: Pubkey, pub author: Pubkey, pub index: u32, pub leaf_index: u64,
    pub prev_hash: [u8; 32], pub content_commitment: [u8; 32], pub entry_hash: [u8; 32],
    pub leaf: [u8; 32], pub new_root: [u8; 32], pub cid: String, pub timestamp: i64,
}

#[event]
pub struct ReferralGranted { pub patient: Pubkey, pub grantee: Pubkey, pub granted_by: Pubkey, pub expires_at: i64 }

#[event]
pub struct AccessRecorded { pub patient: Pubkey, pub requester: Pubkey, pub timestamp: i64 }

#[event]
pub struct Deactivated { pub target: Pubkey, pub kind: u8, pub by: Pubkey }
