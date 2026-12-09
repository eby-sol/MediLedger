use anchor_lang::prelude::*;

#[error_code]
pub enum MediError {
    #[msg("Text field is empty or too long")]
    TextTooLong,
    #[msg("Institution level is not valid for this action")]
    BadLevel,
    #[msg("Institution or one of its parents is not active")]
    InactiveChain,
    #[msg("Account is not active")]
    NotActive,
    #[msg("Signer is not allowed to do this")]
    Unauthorized,
    #[msg("The list of parent institutions is incomplete")]
    AncestryIncomplete,
    #[msg("The list of parent institutions does not match the stored hierarchy")]
    BadAncestry,
    #[msg("This signer has already voted")]
    AlreadyVoted,
    #[msg("Approval threshold is not valid")]
    BadThreshold,
    #[msg("Institution is already active")]
    AlreadyActive,
    #[msg("The merkle tree is full")]
    TreeFull,
    #[msg("Poseidon hashing failed")]
    PoseidonFailure,
    #[msg("Zero knowledge proof is not valid")]
    InvalidProof,
    #[msg("Doctor is not allowed to write for this patient")]
    NotPatientInstitution,
    #[msg("Referral grant is missing, wrong or expired")]
    BadGrant,
    #[msg("Referral key is too large")]
    KeyTooLarge,
    #[msg("Value is not a valid field element")]
    BadFieldElement,
    #[msg("Arithmetic overflow")]
    Overflow,
}
