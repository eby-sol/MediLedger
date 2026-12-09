//! MediLedger: a hierarchical, append only prescription integrity system.
//!
//! Hierarchy: DMO (level 0) -> Medical College (1) -> District Hospital (2) -> PHC (3).
//! Patient data stays off chain and encrypted. Only hashes, commitments,
//! signatures, timestamps and institution identifiers are stored here.
//! There is no instruction that updates or closes a prescription.

use anchor_lang::prelude::*;
use anchor_lang::solana_program::{hash::hashv, keccak};
use groth16_solana::groth16::is_less_than_bn254_field_size_be;

pub mod errors;
pub mod events;
pub mod merkle;
pub mod state;
pub mod util;
pub mod zk;
pub mod zk_vk;

use errors::MediError;
use events::*;
use state::*;
use util::*;

declare_id!("GLqYws2Ggooza5p5p6BCCjyqWe7Ghg5JuKdDoLioD56x");

#[program]
pub mod mediledger {
    use super::*;

    // ------------------------------------------------------------------
    // Regulator and hierarchy
    // ------------------------------------------------------------------

    /// Creates the regulator (3 signers, approval threshold) and the DMO root.
    pub fn initialize_regulator(ctx: Context<InitializeRegulator>, signers: [Pubkey; 3], threshold: u8) -> Result<()> {
        require!(threshold >= 1 && threshold as usize <= signers.len(), MediError::BadThreshold);
        let now = Clock::get()?.unix_timestamp;

        let dmo = &mut ctx.accounts.dmo;
        dmo.id = "DMO".to_string();
        dmo.name = "District Medical Office".to_string();
        dmo.authority = ctx.accounts.regulator.key();
        dmo.parent = Pubkey::default();
        dmo.level = 0;
        dmo.status = STATUS_ACTIVE;
        dmo.created_at = now;
        dmo.bump = ctx.bumps.dmo;

        let reg = &mut ctx.accounts.regulator;
        reg.signers = signers;
        reg.threshold = threshold;
        reg.dmo = ctx.accounts.dmo.key();
        reg.bump = ctx.bumps.regulator;

        emit!(RegulatorInitialized { dmo: reg.dmo, threshold });
        Ok(())
    }

    /// A DMO signer proposes a Medical College. It stays pending until the
    /// threshold of DMO signers has approved it.
    pub fn propose_college(ctx: Context<ProposeCollege>, id: String, name: String, authority: Pubkey) -> Result<()> {
        require_text(&id, MAX_ID)?;
        require_text(&name, MAX_NAME)?;
        let idx = signer_index(&ctx.accounts.regulator, &ctx.accounts.signer.key())?;
        let threshold = ctx.accounts.regulator.threshold;
        let dmo_key = ctx.accounts.dmo.key();

        let c = &mut ctx.accounts.college;
        c.id = id.clone();
        c.name = name;
        c.authority = authority;
        c.parent = dmo_key;
        c.level = 1;
        c.approvals = 1 << idx;
        c.status = if popcount(c.approvals) >= threshold { STATUS_ACTIVE } else { STATUS_PENDING };
        c.created_at = Clock::get()?.unix_timestamp;
        c.bump = ctx.bumps.college;
        emit!(InstitutionOnboarded { institution: c.key(), parent: dmo_key, level: 1, id, status: c.status });
        Ok(())
    }

    /// A DMO signer approves a pending college (one vote per signer).
    pub fn approve_college(ctx: Context<VoteCollege>) -> Result<()> {
        let idx = signer_index(&ctx.accounts.regulator, &ctx.accounts.signer.key())?;
        let threshold = ctx.accounts.regulator.threshold;
        let c = &mut ctx.accounts.college;
        require!(c.status == STATUS_PENDING, MediError::AlreadyActive);
        require!(c.approvals & (1 << idx) == 0, MediError::AlreadyVoted);
        c.approvals |= 1 << idx;
        if popcount(c.approvals) >= threshold {
            c.status = STATUS_ACTIVE;
        }
        emit!(CollegeVote { institution: c.key(), signer: ctx.accounts.signer.key(), approve: true, votes: popcount(c.approvals), status: c.status });
        Ok(())
    }

    /// DMO signers vote to deactivate a college. Needs the same threshold.
    pub fn vote_deactivate_college(ctx: Context<VoteCollege>) -> Result<()> {
        let idx = signer_index(&ctx.accounts.regulator, &ctx.accounts.signer.key())?;
        let threshold = ctx.accounts.regulator.threshold;
        let c = &mut ctx.accounts.college;
        require!(c.status == STATUS_ACTIVE, MediError::NotActive);
        require!(c.deactivation_votes & (1 << idx) == 0, MediError::AlreadyVoted);
        c.deactivation_votes |= 1 << idx;
        if popcount(c.deactivation_votes) >= threshold {
            c.status = STATUS_INACTIVE;
            emit!(Deactivated { target: c.key(), kind: 0, by: ctx.accounts.regulator.key() });
        }
        emit!(CollegeVote { institution: c.key(), signer: ctx.accounts.signer.key(), approve: false, votes: popcount(c.deactivation_votes), status: c.status });
        Ok(())
    }

    /// A parent institution onboards a child one level below it
    /// (college -> district hospital, district hospital -> PHC).
    pub fn onboard_institution(ctx: Context<OnboardInstitution>, id: String, name: String, authority: Pubkey) -> Result<()> {
        require_text(&id, MAX_ID)?;
        require_text(&name, MAX_NAME)?;
        let parent = &ctx.accounts.parent;
        require!(parent.level >= 1 && parent.level < MAX_LEVEL, MediError::BadLevel);
        require_active_chain(parent, ctx.remaining_accounts)?;

        let parent_key = parent.key();
        let level = parent.level + 1;
        let c = &mut ctx.accounts.child;
        c.id = id.clone();
        c.name = name;
        c.authority = authority;
        c.parent = parent_key;
        c.level = level;
        c.status = STATUS_ACTIVE;
        c.created_at = Clock::get()?.unix_timestamp;
        c.bump = ctx.bumps.child;
        emit!(InstitutionOnboarded { institution: c.key(), parent: parent_key, level, id, status: STATUS_ACTIVE });
        Ok(())
    }

    /// Creates the doctor tree (Poseidon) and the compressed prescription tree
    /// (keccak) of an institution.
    pub fn init_trees(ctx: Context<InitTrees>) -> Result<()> {
        let inst = &mut ctx.accounts.institution;
        require!(inst.level >= 1, MediError::BadLevel);
        require!(inst.status == STATUS_ACTIVE, MediError::NotActive);
        require!(!inst.trees_ready, MediError::AlreadyActive);
        inst.trees_ready = true;
        let inst_key = inst.key();

        let dt = &mut ctx.accounts.doctor_tree;
        dt.institution = inst_key;
        dt.next_index = 0;
        dt.zeros = merkle::zeros::<DOCTOR_TREE_DEPTH>(merkle::poseidon_pair)?;
        dt.filled = [[0u8; 32]; DOCTOR_TREE_DEPTH];
        dt.root = merkle::empty_root::<DOCTOR_TREE_DEPTH>(&dt.zeros, merkle::poseidon_pair)?;
        dt.bump = ctx.bumps.doctor_tree;

        let rt = &mut ctx.accounts.rx_tree;
        rt.institution = inst_key;
        rt.next_index = 0;
        rt.zeros = merkle::zeros::<RX_TREE_DEPTH>(merkle::keccak_pair)?;
        rt.filled = [[0u8; 32]; RX_TREE_DEPTH];
        rt.root = merkle::empty_root::<RX_TREE_DEPTH>(&rt.zeros, merkle::keccak_pair)?;
        rt.bump = ctx.bumps.rx_tree;
        Ok(())
    }

    // ------------------------------------------------------------------
    // Doctors and patients
    // ------------------------------------------------------------------

    /// An institution registers a doctor and adds the doctor's credential
    /// commitment `Poseidon(secret, id)` to its doctor tree.
    pub fn register_doctor(ctx: Context<RegisterDoctor>, doctor_id: String, wallet: Pubkey, leaf: [u8; 32], reg_hash: [u8; 32]) -> Result<()> {
        require_text(&doctor_id, MAX_DOCTOR_ID)?;
        require!(is_less_than_bn254_field_size_be(&leaf), MediError::BadFieldElement);
        let inst = &mut ctx.accounts.institution;
        require!(inst.trees_ready, MediError::NotActive);
        require_active_chain(inst, ctx.remaining_accounts)?;

        let tree = &mut ctx.accounts.doctor_tree;
        let index = tree.next_index;
        let zeros = tree.zeros;
        let root = merkle::append::<DOCTOR_TREE_DEPTH>(&mut tree.filled, &zeros, index as u64, leaf, merkle::poseidon_pair)?;
        tree.root = root;
        tree.next_index = index.checked_add(1).ok_or(MediError::Overflow)?;
        inst.doctor_count = inst.doctor_count.checked_add(1).ok_or(MediError::Overflow)?;

        let d = &mut ctx.accounts.doctor;
        d.doctor_id = doctor_id;
        d.institution = inst.key();
        d.wallet = wallet;
        d.leaf = leaf;
        d.leaf_index = index;
        d.status = STATUS_ACTIVE;
        d.reg_hash = reg_hash;
        d.registered_at = Clock::get()?.unix_timestamp;
        d.bump = ctx.bumps.doctor;
        emit!(DoctorRegistered { doctor: d.key(), institution: d.institution, leaf, leaf_index: index, new_root: root });
        Ok(())
    }

    /// A doctor registers a patient. Only a commitment and the CID of the
    /// encrypted details are stored.
    pub fn register_patient(ctx: Context<RegisterPatient>, patient_id: String, commitment: [u8; 32], cid: String) -> Result<()> {
        require_text(&patient_id, MAX_PATIENT_ID)?;
        require_text(&cid, MAX_CID)?;
        require!(ctx.accounts.doctor.status == STATUS_ACTIVE, MediError::NotActive);
        require_active_chain(&ctx.accounts.institution, ctx.remaining_accounts)?;

        let inst = &mut ctx.accounts.institution;
        inst.patient_count = inst.patient_count.checked_add(1).ok_or(MediError::Overflow)?;
        let now = Clock::get()?.unix_timestamp;
        let p = &mut ctx.accounts.patient;
        p.patient_id = patient_id;
        p.institution = inst.key();
        p.commitment = commitment;
        p.cid = cid.clone();
        p.registered_by = ctx.accounts.doctor.key();
        p.entry_count = 0;
        p.head_hash = [0u8; 32];
        p.created_at = now;
        p.bump = ctx.bumps.patient;
        emit!(PatientRegistered { patient: p.key(), institution: p.institution, doctor: p.registered_by, commitment, cid });
        Ok(())
    }

    // ------------------------------------------------------------------
    // Prescriptions (append only)
    // ------------------------------------------------------------------

    /// Writes a prescription as its own write once account.
    pub fn create_prescription(ctx: Context<CreatePrescription>, content_commitment: [u8; 32], cid: String) -> Result<()> {
        require_text(&cid, MAX_CID)?;
        let now = Clock::get()?.unix_timestamp;
        let patient_key = ctx.accounts.patient.key();
        authorize_write(
            &ctx.accounts.doctor, &ctx.accounts.doctor_institution, &ctx.accounts.patient,
            patient_key, ctx.accounts.grant.as_ref(), ctx.remaining_accounts, now,
        )?;
        let doctor_key = ctx.accounts.doctor.key();
        let inst_key = ctx.accounts.patient.institution;
        let p = &mut ctx.accounts.patient;
        let prev = p.head_hash;
        let index = p.entry_count;
        let h = entry_hash(&prev, &content_commitment, now, &doctor_key);
        p.head_hash = h;
        p.entry_count = index.checked_add(1).ok_or(MediError::Overflow)?;

        let rx = &mut ctx.accounts.prescription;
        rx.patient = patient_key;
        rx.institution = inst_key;
        rx.author = doctor_key;
        rx.zk = false;
        rx.index = index;
        rx.prev_hash = prev;
        rx.content_commitment = content_commitment;
        rx.entry_hash = h;
        rx.cid = cid.clone();
        rx.timestamp = now;
        rx.bump = ctx.bumps.prescription;
        emit!(PrescriptionCreated {
            patient: patient_key, prescription: rx.key(), author: doctor_key, zk: false, index,
            prev_hash: prev, content_commitment, entry_hash: h, cid, timestamp: now,
        });
        Ok(())
    }

    /// Writes a prescription into the institution's compressed tree. No
    /// account is created: the leaf is appended to the merkle tree and the full
    /// entry is emitted as an event for indexers.
    pub fn append_prescription_compressed(ctx: Context<AppendCompressed>, content_commitment: [u8; 32], cid: String) -> Result<()> {
        require_text(&cid, MAX_CID)?;
        let now = Clock::get()?.unix_timestamp;
        let patient_key = ctx.accounts.patient.key();
        authorize_write(
            &ctx.accounts.doctor, &ctx.accounts.doctor_institution, &ctx.accounts.patient,
            patient_key, ctx.accounts.grant.as_ref(), ctx.remaining_accounts, now,
        )?;
        let doctor_key = ctx.accounts.doctor.key();
        let p = &mut ctx.accounts.patient;
        let prev = p.head_hash;
        let index = p.entry_count;
        let h = entry_hash(&prev, &content_commitment, now, &doctor_key);
        p.head_hash = h;
        p.entry_count = index.checked_add(1).ok_or(MediError::Overflow)?;

        let leaf = keccak::hashv(&[&h, patient_key.as_ref(), &index.to_le_bytes()]).0;
        let tree = &mut ctx.accounts.rx_tree;
        let leaf_index = tree.next_index;
        let zeros = tree.zeros;
        let root = merkle::append::<RX_TREE_DEPTH>(&mut tree.filled, &zeros, leaf_index, leaf, merkle::keccak_pair)?;
        tree.root = root;
        tree.next_index = leaf_index + 1;
        emit!(PrescriptionCompressed {
            patient: patient_key, author: doctor_key, index, leaf_index, prev_hash: prev,
            content_commitment, entry_hash: h, leaf, new_root: root, cid, timestamp: now,
        });
        Ok(())
    }

    /// Writes a prescription authorised by a zero knowledge proof that the
    /// author is a registered doctor of the patient's institution, without
    /// revealing which doctor. Anyone (for example the hospital backend) can
    /// submit the transaction and pay for it.
    pub fn create_prescription_zk(
        ctx: Context<CreatePrescriptionZk>, content_commitment: [u8; 32], cid: String,
        proof_a: [u8; 64], proof_b: [u8; 128], proof_c: [u8; 64],
    ) -> Result<()> {
        require_text(&cid, MAX_CID)?;
        require_active_chain(&ctx.accounts.institution, ctx.remaining_accounts)?;
        let now = Clock::get()?.unix_timestamp;
        let patient_key = ctx.accounts.patient.key();
        let index = ctx.accounts.patient.entry_count;

        let bind = zk::binding(&patient_key, &content_commitment, index);
        zk::verify_membership(&proof_a, &proof_b, &proof_c, &ctx.accounts.doctor_tree.root, &bind)?;

        let inst_key = ctx.accounts.institution.key();
        let p = &mut ctx.accounts.patient;
        let prev = p.head_hash;
        let h = entry_hash(&prev, &content_commitment, now, &inst_key);
        p.head_hash = h;
        p.entry_count = index.checked_add(1).ok_or(MediError::Overflow)?;

        let rx = &mut ctx.accounts.prescription;
        rx.patient = patient_key;
        rx.institution = inst_key;
        rx.author = inst_key;
        rx.zk = true;
        rx.index = index;
        rx.prev_hash = prev;
        rx.content_commitment = content_commitment;
        rx.entry_hash = h;
        rx.cid = cid.clone();
        rx.timestamp = now;
        rx.bump = ctx.bumps.prescription;
        emit!(PrescriptionCreated {
            patient: patient_key, prescription: rx.key(), author: inst_key, zk: true, index,
            prev_hash: prev, content_commitment, entry_hash: h, cid, timestamp: now,
        });
        Ok(())
    }

    // ------------------------------------------------------------------
    // Referral and access records
    // ------------------------------------------------------------------

    /// A doctor of the patient's own institution grants another institution
    /// time limited access. `wrapped_key` is the record key re-encrypted for
    /// the receiving institution (proxy re-encryption output).
    pub fn grant_referral(ctx: Context<GrantReferral>, expires_at: i64, wrapped_key: Vec<u8>) -> Result<()> {
        require!(wrapped_key.len() <= MAX_WRAPPED_KEY, MediError::KeyTooLarge);
        let now = Clock::get()?.unix_timestamp;
        require!(expires_at > now, MediError::BadGrant);
        require!(ctx.accounts.doctor.status == STATUS_ACTIVE, MediError::NotActive);
        require_keys_eq!(ctx.accounts.doctor.institution, ctx.accounts.patient.institution, MediError::NotPatientInstitution);
        require_active_chain(&ctx.accounts.doctor_institution, ctx.remaining_accounts)?;
        require!(ctx.accounts.grantee.status == STATUS_ACTIVE, MediError::InactiveChain);

        let g = &mut ctx.accounts.grant;
        g.patient = ctx.accounts.patient.key();
        g.grantee = ctx.accounts.grantee.key();
        g.granted_by = ctx.accounts.doctor.key();
        g.expires_at = expires_at;
        g.wrapped_key = wrapped_key;
        g.created_at = now;
        g.bump = ctx.bumps.grant;
        emit!(ReferralGranted { patient: g.patient, grantee: g.grantee, granted_by: g.granted_by, expires_at });
        Ok(())
    }

    /// An institution above the patient's institution (or the institution
    /// itself) records that it accessed the patient. Key services should only
    /// release decryption keys after this record exists, which makes every
    /// parent chain read accountable.
    pub fn record_access(ctx: Context<RecordAccess>) -> Result<()> {
        let requester = &ctx.accounts.requester;
        require!(requester.status == STATUS_ACTIVE, MediError::NotActive);
        let home = &ctx.accounts.patient_institution;
        if requester.key() != home.key() {
            let chain = walk_chain(home, ctx.remaining_accounts)?;
            require!(chain.iter().any(|n| n.key == requester.key()), MediError::Unauthorized);
            for n in &chain {
                require!(n.inst.status == STATUS_ACTIVE, MediError::InactiveChain);
            }
        }
        emit!(AccessRecorded {
            patient: ctx.accounts.patient.key(), requester: requester.key(),
            timestamp: Clock::get()?.unix_timestamp,
        });
        Ok(())
    }

    // ------------------------------------------------------------------
    // Deactivation (never deletes anything already written)
    // ------------------------------------------------------------------

    /// A parent institution deactivates a district hospital or PHC below it.
    /// Colleges are deactivated by DMO vote instead.
    pub fn deactivate_institution(ctx: Context<DeactivateInstitution>) -> Result<()> {
        let target = &mut ctx.accounts.target;
        require!(target.level >= 2, MediError::BadLevel);
        require!(ctx.accounts.actor.status == STATUS_ACTIVE, MediError::NotActive);
        let chain = walk_chain(target, ctx.remaining_accounts)?;
        require!(chain.iter().any(|n| n.key == ctx.accounts.actor.key()), MediError::Unauthorized);
        target.status = STATUS_INACTIVE;
        emit!(Deactivated { target: target.key(), kind: 1, by: ctx.accounts.actor.key() });
        Ok(())
    }

    /// The doctor's own institution, or any parent above it, deactivates a doctor.
    pub fn deactivate_doctor(ctx: Context<DeactivateDoctor>) -> Result<()> {
        require!(ctx.accounts.actor.status == STATUS_ACTIVE, MediError::NotActive);
        let actor_key = ctx.accounts.actor.key();
        if actor_key != ctx.accounts.doctor_institution.key() {
            let chain = walk_chain(&ctx.accounts.doctor_institution, ctx.remaining_accounts)?;
            require!(chain.iter().any(|n| n.key == actor_key), MediError::Unauthorized);
        }
        let d = &mut ctx.accounts.doctor;
        d.status = STATUS_INACTIVE;
        emit!(Deactivated { target: d.key(), kind: 2, by: actor_key });
        Ok(())
    }
}

// ----------------------------------------------------------------------
// Helpers
// ----------------------------------------------------------------------

fn signer_index(reg: &Regulator, signer: &Pubkey) -> Result<u8> {
    reg.signers.iter().position(|s| s == signer).map(|i| i as u8).ok_or_else(|| error!(MediError::Unauthorized))
}

/// Checks that `doctor` may append to `patient`: the doctor and every
/// institution above them are active, and the doctor either belongs to the
/// patient's institution or holds an unexpired referral grant.
fn authorize_write<'a, 'b>(
    doctor: &Doctor,
    doctor_institution: &Institution,
    patient: &Patient,
    patient_key: Pubkey,
    grant: Option<&Account<'a, AccessGrant>>,
    ancestors: &[AccountInfo<'b>],
    now: i64,
) -> Result<()> {
    require!(doctor.status == STATUS_ACTIVE, MediError::NotActive);
    require_active_chain(doctor_institution, ancestors)?;
    if doctor.institution != patient.institution {
        let g = grant.ok_or_else(|| error!(MediError::BadGrant))?;
        let (expected, _) = Pubkey::find_program_address(&[SEED_GRANT, patient_key.as_ref(), doctor.institution.as_ref()], &crate::ID);
        require_keys_eq!(g.key(), expected, MediError::BadGrant);
        require!(g.patient == patient_key && g.grantee == doctor.institution && g.expires_at > now, MediError::BadGrant);
    }
    Ok(())
}

// ----------------------------------------------------------------------
// Accounts
// ----------------------------------------------------------------------

#[derive(Accounts)]
pub struct InitializeRegulator<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(init, payer = payer, space = 8 + Regulator::INIT_SPACE, seeds = [SEED_REGULATOR], bump)]
    pub regulator: Account<'info, Regulator>,
    #[account(init, payer = payer, space = 8 + Institution::INIT_SPACE, seeds = [SEED_INSTITUTION, DMO_ID], bump)]
    pub dmo: Account<'info, Institution>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
#[instruction(id: String)]
pub struct ProposeCollege<'info> {
    #[account(mut)]
    pub signer: Signer<'info>,
    #[account(seeds = [SEED_REGULATOR], bump = regulator.bump)]
    pub regulator: Account<'info, Regulator>,
    #[account(seeds = [SEED_INSTITUTION, DMO_ID], bump = dmo.bump)]
    pub dmo: Account<'info, Institution>,
    #[account(init, payer = signer, space = 8 + Institution::INIT_SPACE, seeds = [SEED_INSTITUTION, id.as_bytes()], bump)]
    pub college: Account<'info, Institution>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct VoteCollege<'info> {
    pub signer: Signer<'info>,
    #[account(seeds = [SEED_REGULATOR], bump = regulator.bump)]
    pub regulator: Account<'info, Regulator>,
    #[account(mut, constraint = college.level == 1 @ MediError::BadLevel,
        seeds = [SEED_INSTITUTION, college.id.as_bytes()], bump = college.bump)]
    pub college: Account<'info, Institution>,
}

#[derive(Accounts)]
#[instruction(id: String)]
pub struct OnboardInstitution<'info> {
    #[account(mut)]
    pub authority: Signer<'info>,
    #[account(constraint = parent.authority == authority.key() @ MediError::Unauthorized,
        seeds = [SEED_INSTITUTION, parent.id.as_bytes()], bump = parent.bump)]
    pub parent: Account<'info, Institution>,
    #[account(init, payer = authority, space = 8 + Institution::INIT_SPACE, seeds = [SEED_INSTITUTION, id.as_bytes()], bump)]
    pub child: Account<'info, Institution>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct InitTrees<'info> {
    #[account(mut)]
    pub authority: Signer<'info>,
    #[account(mut, constraint = institution.authority == authority.key() @ MediError::Unauthorized,
        seeds = [SEED_INSTITUTION, institution.id.as_bytes()], bump = institution.bump)]
    pub institution: Account<'info, Institution>,
    #[account(init, payer = authority, space = 8 + DoctorTree::INIT_SPACE,
        seeds = [SEED_DOCTOR_TREE, institution.key().as_ref()], bump)]
    pub doctor_tree: Box<Account<'info, DoctorTree>>,
    #[account(init, payer = authority, space = 8 + RxTree::INIT_SPACE,
        seeds = [SEED_RX_TREE, institution.key().as_ref()], bump)]
    pub rx_tree: Box<Account<'info, RxTree>>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
#[instruction(doctor_id: String)]
pub struct RegisterDoctor<'info> {
    #[account(mut)]
    pub authority: Signer<'info>,
    #[account(mut, constraint = institution.authority == authority.key() @ MediError::Unauthorized,
        seeds = [SEED_INSTITUTION, institution.id.as_bytes()], bump = institution.bump)]
    pub institution: Account<'info, Institution>,
    #[account(mut, seeds = [SEED_DOCTOR_TREE, institution.key().as_ref()], bump = doctor_tree.bump)]
    pub doctor_tree: Box<Account<'info, DoctorTree>>,
    #[account(init, payer = authority, space = 8 + Doctor::INIT_SPACE,
        seeds = [SEED_DOCTOR, institution.key().as_ref(), doctor_id.as_bytes()], bump)]
    pub doctor: Account<'info, Doctor>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
#[instruction(patient_id: String)]
pub struct RegisterPatient<'info> {
    #[account(mut)]
    pub wallet: Signer<'info>,
    #[account(constraint = doctor.wallet == wallet.key() @ MediError::Unauthorized,
        seeds = [SEED_DOCTOR, doctor.institution.as_ref(), doctor.doctor_id.as_bytes()], bump = doctor.bump)]
    pub doctor: Account<'info, Doctor>,
    #[account(mut, address = doctor.institution)]
    pub institution: Account<'info, Institution>,
    #[account(init, payer = wallet, space = 8 + Patient::INIT_SPACE,
        seeds = [SEED_PATIENT, institution.key().as_ref(), patient_id.as_bytes()], bump)]
    pub patient: Account<'info, Patient>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct CreatePrescription<'info> {
    #[account(mut)]
    pub wallet: Signer<'info>,
    #[account(constraint = doctor.wallet == wallet.key() @ MediError::Unauthorized,
        seeds = [SEED_DOCTOR, doctor.institution.as_ref(), doctor.doctor_id.as_bytes()], bump = doctor.bump)]
    pub doctor: Account<'info, Doctor>,
    #[account(address = doctor.institution)]
    pub doctor_institution: Account<'info, Institution>,
    #[account(mut, seeds = [SEED_PATIENT, patient.institution.as_ref(), patient.patient_id.as_bytes()], bump = patient.bump)]
    pub patient: Account<'info, Patient>,
    pub grant: Option<Account<'info, AccessGrant>>,
    #[account(init, payer = wallet, space = 8 + Prescription::INIT_SPACE,
        seeds = [SEED_RX, patient.key().as_ref(), &patient.entry_count.to_le_bytes()], bump)]
    pub prescription: Account<'info, Prescription>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct AppendCompressed<'info> {
    pub wallet: Signer<'info>,
    #[account(constraint = doctor.wallet == wallet.key() @ MediError::Unauthorized,
        seeds = [SEED_DOCTOR, doctor.institution.as_ref(), doctor.doctor_id.as_bytes()], bump = doctor.bump)]
    pub doctor: Account<'info, Doctor>,
    #[account(address = doctor.institution)]
    pub doctor_institution: Account<'info, Institution>,
    #[account(mut, seeds = [SEED_PATIENT, patient.institution.as_ref(), patient.patient_id.as_bytes()], bump = patient.bump)]
    pub patient: Account<'info, Patient>,
    pub grant: Option<Account<'info, AccessGrant>>,
    #[account(mut, seeds = [SEED_RX_TREE, patient.institution.as_ref()], bump = rx_tree.bump)]
    pub rx_tree: Box<Account<'info, RxTree>>,
}

#[derive(Accounts)]
pub struct CreatePrescriptionZk<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(mut, seeds = [SEED_PATIENT, patient.institution.as_ref(), patient.patient_id.as_bytes()], bump = patient.bump)]
    pub patient: Account<'info, Patient>,
    #[account(address = patient.institution)]
    pub institution: Account<'info, Institution>,
    #[account(seeds = [SEED_DOCTOR_TREE, institution.key().as_ref()], bump = doctor_tree.bump)]
    pub doctor_tree: Box<Account<'info, DoctorTree>>,
    #[account(init, payer = payer, space = 8 + Prescription::INIT_SPACE,
        seeds = [SEED_RX, patient.key().as_ref(), &patient.entry_count.to_le_bytes()], bump)]
    pub prescription: Account<'info, Prescription>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct GrantReferral<'info> {
    #[account(mut)]
    pub wallet: Signer<'info>,
    #[account(constraint = doctor.wallet == wallet.key() @ MediError::Unauthorized,
        seeds = [SEED_DOCTOR, doctor.institution.as_ref(), doctor.doctor_id.as_bytes()], bump = doctor.bump)]
    pub doctor: Account<'info, Doctor>,
    #[account(address = doctor.institution)]
    pub doctor_institution: Account<'info, Institution>,
    #[account(seeds = [SEED_PATIENT, patient.institution.as_ref(), patient.patient_id.as_bytes()], bump = patient.bump)]
    pub patient: Account<'info, Patient>,
    #[account(seeds = [SEED_INSTITUTION, grantee.id.as_bytes()], bump = grantee.bump)]
    pub grantee: Account<'info, Institution>,
    #[account(init, payer = wallet, space = 8 + AccessGrant::INIT_SPACE,
        seeds = [SEED_GRANT, patient.key().as_ref(), grantee.key().as_ref()], bump)]
    pub grant: Account<'info, AccessGrant>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct RecordAccess<'info> {
    pub authority: Signer<'info>,
    #[account(constraint = requester.authority == authority.key() @ MediError::Unauthorized,
        seeds = [SEED_INSTITUTION, requester.id.as_bytes()], bump = requester.bump)]
    pub requester: Account<'info, Institution>,
    #[account(seeds = [SEED_PATIENT, patient.institution.as_ref(), patient.patient_id.as_bytes()], bump = patient.bump)]
    pub patient: Account<'info, Patient>,
    #[account(address = patient.institution)]
    pub patient_institution: Account<'info, Institution>,
}

#[derive(Accounts)]
pub struct DeactivateInstitution<'info> {
    pub authority: Signer<'info>,
    #[account(constraint = actor.authority == authority.key() @ MediError::Unauthorized,
        seeds = [SEED_INSTITUTION, actor.id.as_bytes()], bump = actor.bump)]
    pub actor: Account<'info, Institution>,
    #[account(mut, seeds = [SEED_INSTITUTION, target.id.as_bytes()], bump = target.bump)]
    pub target: Account<'info, Institution>,
}

#[derive(Accounts)]
pub struct DeactivateDoctor<'info> {
    pub authority: Signer<'info>,
    #[account(constraint = actor.authority == authority.key() @ MediError::Unauthorized,
        seeds = [SEED_INSTITUTION, actor.id.as_bytes()], bump = actor.bump)]
    pub actor: Account<'info, Institution>,
    #[account(mut, seeds = [SEED_DOCTOR, doctor.institution.as_ref(), doctor.doctor_id.as_bytes()], bump = doctor.bump)]
    pub doctor: Account<'info, Doctor>,
    #[account(address = doctor.institution)]
    pub doctor_institution: Account<'info, Institution>,
}

#[allow(dead_code)]
fn _unused(_: &[u8]) -> [u8; 32] {
    hashv(&[]).to_bytes()
}
