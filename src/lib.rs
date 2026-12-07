#![allow(unexpected_cfgs)]
//! QRAFT PQ multisig (beta, unaudited). Deployed on Solana mainnet at SGJLUQV912tLsttFp4haSvqSEuJjk8qEVXVw1rZpj2x.
//! A k-of-n SLH-DSA-SHA2-128f multisig with a timelock. Its authority PDA can hold the upgrade
//! authority of any Solana program, so upgrades need post-quantum signatures, not an Ed25519 key.
//! Every proposal is approved signer by signer: the SLH-DSA signature is uploaded to a staging
//! account and verified on-chain in bounded steps, then recorded as an approval.
pub mod slh;
use solana_program::{
    account_info::{next_account_info, AccountInfo},
    bpf_loader_upgradeable,
    clock::Clock,
    entrypoint::ProgramResult,
    program::{invoke, invoke_signed},
    program_error::ProgramError,
    pubkey::Pubkey,
    rent::Rent,
    system_instruction, system_program,
    sysvar::Sysvar,
};
#[cfg(not(feature = "no-entrypoint"))]
solana_program::entrypoint!(process_instruction);

pub const MAX_KEYS: usize = 5;
pub const MAX_TIMELOCK: u64 = 30 * 86_400;
pub const ACTION_MAX: usize = 176;
const GOV_MAGIC: &[u8; 8] = b"QPQGOV01";
const PROP_MAGIC: &[u8; 8] = b"QPQPRP01";
const STAGE_MAGIC: &[u8; 8] = b"QPQSTG01";
const DOMAIN: &[u8] = b"QRAFT_PQ_GOV_V1";
// Gov: magic 0..8, create_key 8..40, threshold 40, n 41, timelock 42..50, next_id 50..58,
// config_version 58..66, bump 66, auth_bump 67, keys 68..228.
pub const GOV_BYTES: usize = 68 + MAX_KEYS * 32;
// Proposal: magic 0..8, gov 8..40, id 40..48, config_version 48..56, approvals 56, status 57
// (0 open, 1 executed, 2 cancelled), ready_at 58..66 (i64, 0 = not approved yet), bump 66,
// action_len 67, action 68..244.
pub const PROP_BYTES: usize = 68 + ACTION_MAX;
// Stage: magic 0..8, uploader 8..40, proposal 40..72, signer 72, state 73 (0 upload, 1 verify,
// 2 verified, 3 consumed), written 74..78, pk 78..110, work 110..718, signature 718..
pub const STAGE_HEADER: usize = 718;
pub const STAGE_BYTES: usize = STAGE_HEADER + slh::SIGNATURE_BYTES;

fn err(code: u32) -> ProgramError {
    ProgramError::Custom(code)
}
fn writable(a: &AccountInfo) -> ProgramResult {
    if !a.is_writable {
        return Err(ProgramError::InvalidAccountData);
    }
    Ok(())
}
fn signer(a: &AccountInfo) -> ProgramResult {
    if !a.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    Ok(())
}
fn u64_at(d: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(d[o..o + 8].try_into().unwrap())
}
fn i64_at(d: &[u8], o: usize) -> i64 {
    i64::from_le_bytes(d[o..o + 8].try_into().unwrap())
}

/// Creates a program-owned PDA even if someone pre-funded its address.
fn create_pda<'a>(
    payer: &AccountInfo<'a>,
    target: &AccountInfo<'a>,
    system: &AccountInfo<'a>,
    program: &Pubkey,
    size: usize,
    seeds: &[&[u8]],
) -> ProgramResult {
    if target.owner != &system_program::ID || !target.data_is_empty() {
        return Err(ProgramError::AccountAlreadyInitialized);
    }
    let rent = Rent::get()?.minimum_balance(size);
    if target.lamports() < rent {
        invoke(
            &system_instruction::transfer(payer.key, target.key, rent - target.lamports()),
            &[payer.clone(), target.clone(), system.clone()],
        )?;
    }
    invoke_signed(&system_instruction::allocate(target.key, size as u64), &[target.clone(), system.clone()], &[seeds])?;
    invoke_signed(&system_instruction::assign(target.key, program), &[target.clone(), system.clone()], &[seeds])?;
    Ok(())
}

fn gov_check(a: &AccountInfo, program: &Pubkey) -> ProgramResult {
    if a.owner != program {
        return Err(ProgramError::IncorrectProgramId);
    }
    let d = a.try_borrow_data()?;
    if d.len() != GOV_BYTES || &d[..8] != GOV_MAGIC {
        return Err(ProgramError::InvalidAccountData);
    }
    let expected = Pubkey::create_program_address(&[b"gov", &d[8..40], &[d[66]]], program)?;
    if expected != *a.key {
        return Err(ProgramError::InvalidSeeds);
    }
    Ok(())
}
fn prop_check(a: &AccountInfo, program: &Pubkey, gov: &Pubkey) -> ProgramResult {
    if a.owner != program {
        return Err(ProgramError::IncorrectProgramId);
    }
    let d = a.try_borrow_data()?;
    if d.len() != PROP_BYTES || &d[..8] != PROP_MAGIC || d[8..40] != gov.to_bytes() {
        return Err(ProgramError::InvalidAccountData);
    }
    let expected = Pubkey::create_program_address(&[b"prop", gov.as_ref(), &d[40..48], &[d[66]]], program)?;
    if expected != *a.key {
        return Err(ProgramError::InvalidSeeds);
    }
    Ok(())
}
fn stage_check(a: &AccountInfo, program: &Pubkey) -> ProgramResult {
    if a.owner != program {
        return Err(ProgramError::IncorrectProgramId);
    }
    let d = a.try_borrow_data()?;
    if d.len() != STAGE_BYTES || &d[..8] != STAGE_MAGIC {
        return Err(ProgramError::InvalidAccountData);
    }
    Ok(())
}

/// Checks a config: 1 <= threshold <= n <= 5, distinct keys, bounded timelock.
fn check_config(threshold: u8, n: u8, timelock: u64, keys: &[u8]) -> ProgramResult {
    let n = n as usize;
    if n == 0 || n > MAX_KEYS || threshold == 0 || threshold as usize > n || timelock > MAX_TIMELOCK || keys.len() != n * 32 {
        return Err(err(20));
    }
    for i in 0..n {
        for j in i + 1..n {
            if keys[i * 32..i * 32 + 32] == keys[j * 32..j * 32 + 32] {
                return Err(err(21));
            }
        }
    }
    Ok(())
}

/// Action encoding (first byte = kind):
/// 0 Upgrade { program, buffer, spill }      1 SetAuthority { program, new (zero = freeze) }
/// 2 SetConfig { threshold, n, timelock, keys } 3 Cancel { proposal id }
fn check_action(a: &[u8]) -> ProgramResult {
    let ok = match a.first() {
        Some(0) => a.len() == 97,
        Some(1) => a.len() == 65,
        Some(2) => a.len() >= 11 && check_config(a[1], a[2], u64_at(a, 3), &a[11..]).is_ok(),
        Some(3) => a.len() == 9,
        _ => false,
    };
    if !ok {
        return Err(err(22));
    }
    Ok(())
}

/// The exact bytes every signer signs: domain, program, gov, proposal id, config version, action.
pub fn message(program: &Pubkey, gov: &Pubkey, prop: &[u8]) -> Vec<u8> {
    let n = prop[67] as usize;
    let mut m = Vec::with_capacity(DOMAIN.len() + 64 + 17 + n);
    m.extend_from_slice(DOMAIN);
    m.extend_from_slice(program.as_ref());
    m.extend_from_slice(gov.as_ref());
    m.extend_from_slice(&prop[40..56]);
    m.push(n as u8);
    m.extend_from_slice(&prop[68..68 + n]);
    m
}

pub fn process_instruction(program: &Pubkey, accounts: &[AccountInfo], input: &[u8]) -> ProgramResult {
    let (&op, data) = input.split_first().ok_or(ProgramError::InvalidInstructionData)?;
    match op {
        0 => init_gov(program, accounts, data),
        1 => propose(program, accounts, data),
        2 => init_stage(program, accounts, data),
        3 => upload(program, accounts, data),
        4 => seal(program, accounts, data),
        5 => verify(program, accounts, data),
        6 => approve(program, accounts, data),
        7 => execute(program, accounts, data),
        8 => close_stage(program, accounts, data),
        _ => Err(ProgramError::InvalidInstructionData),
    }
}

// Accounts: payer (s,w), gov (w), system. Data: create_key 32, threshold, n, timelock u64, keys n*32.
fn init_gov(program: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    if data.len() < 42 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let mut it = accounts.iter();
    let payer = next_account_info(&mut it)?;
    let gov = next_account_info(&mut it)?;
    let system = next_account_info(&mut it)?;
    signer(payer)?;
    writable(payer)?;
    writable(gov)?;
    if *system.key != system_program::ID {
        return Err(ProgramError::IncorrectProgramId);
    }
    check_config(data[32], data[33], u64_at(data, 34), &data[42..])?;
    let (key, bump) = Pubkey::find_program_address(&[b"gov", &data[..32]], program);
    if key != *gov.key {
        return Err(ProgramError::InvalidSeeds);
    }
    create_pda(payer, gov, system, program, GOV_BYTES, &[b"gov", &data[..32], &[bump]])?;
    let (_, auth_bump) = Pubkey::find_program_address(&[b"auth", gov.key.as_ref()], program);
    let mut d = gov.try_borrow_mut_data()?;
    d.fill(0);
    d[..8].copy_from_slice(GOV_MAGIC);
    d[8..40].copy_from_slice(&data[..32]);
    d[40] = data[32];
    d[41] = data[33];
    d[42..50].copy_from_slice(&data[34..42]);
    d[66] = bump;
    d[67] = auth_bump;
    d[68..68 + data.len() - 42].copy_from_slice(&data[42..]);
    Ok(())
}

// Accounts: payer (s,w), gov (w), proposal (w), system. Data: action.
fn propose(program: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    if data.len() > ACTION_MAX {
        return Err(ProgramError::InvalidInstructionData);
    }
    check_action(data)?;
    let mut it = accounts.iter();
    let payer = next_account_info(&mut it)?;
    let gov = next_account_info(&mut it)?;
    let prop = next_account_info(&mut it)?;
    let system = next_account_info(&mut it)?;
    signer(payer)?;
    writable(payer)?;
    writable(gov)?;
    writable(prop)?;
    gov_check(gov, program)?;
    if *system.key != system_program::ID {
        return Err(ProgramError::IncorrectProgramId);
    }
    let (id, version) = {
        let g = gov.try_borrow_data()?;
        (u64_at(&g, 50), u64_at(&g, 58))
    };
    let idb = id.to_le_bytes();
    let (key, bump) = Pubkey::find_program_address(&[b"prop", gov.key.as_ref(), &idb], program);
    if key != *prop.key {
        return Err(ProgramError::InvalidSeeds);
    }
    create_pda(payer, prop, system, program, PROP_BYTES, &[b"prop", gov.key.as_ref(), &idb, &[bump]])?;
    gov.try_borrow_mut_data()?[50..58].copy_from_slice(&(id + 1).to_le_bytes());
    let mut d = prop.try_borrow_mut_data()?;
    d.fill(0);
    d[..8].copy_from_slice(PROP_MAGIC);
    d[8..40].copy_from_slice(gov.key.as_ref());
    d[40..48].copy_from_slice(&idb);
    d[48..56].copy_from_slice(&version.to_le_bytes());
    d[66] = bump;
    d[67] = data.len() as u8;
    d[68..68 + data.len()].copy_from_slice(data);
    Ok(())
}

// Stage account: created by the client (program-owned, zeroed, rent-exempt, STAGE_BYTES) and
// signed in this transaction. Accounts: uploader (s), stage (s,w), proposal. Data: signer index.
fn init_stage(program: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    if data.len() != 1 || data[0] as usize >= MAX_KEYS {
        return Err(ProgramError::InvalidInstructionData);
    }
    let mut it = accounts.iter();
    let uploader = next_account_info(&mut it)?;
    let stage = next_account_info(&mut it)?;
    let prop = next_account_info(&mut it)?;
    signer(uploader)?;
    signer(stage)?;
    writable(stage)?;
    if stage.owner != program || prop.owner != program {
        return Err(ProgramError::IncorrectProgramId);
    }
    if prop.try_borrow_data()?.get(..8) != Some(&PROP_MAGIC[..]) {
        return Err(ProgramError::InvalidAccountData);
    }
    let mut d = stage.try_borrow_mut_data()?;
    if d.len() != STAGE_BYTES || d.iter().any(|x| *x != 0) || !Rent::get()?.is_exempt(stage.lamports(), d.len()) {
        return Err(ProgramError::InvalidAccountData);
    }
    d[..8].copy_from_slice(STAGE_MAGIC);
    d[8..40].copy_from_slice(uploader.key.as_ref());
    d[40..72].copy_from_slice(prop.key.as_ref());
    d[72] = data[0];
    Ok(())
}

// Accounts: uploader (s), stage (w). Data: offset u32 (sequential), bytes 1..900.
fn upload(program: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    if data.len() < 5 || data.len() > 904 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let mut it = accounts.iter();
    let uploader = next_account_info(&mut it)?;
    let stage = next_account_info(&mut it)?;
    stage_check(stage, program)?;
    writable(stage)?;
    let mut d = stage.try_borrow_mut_data()?;
    if !uploader.is_signer || d[8..40] != uploader.key.to_bytes() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    let offset = u32::from_le_bytes(data[..4].try_into().unwrap()) as usize;
    let written = u32::from_le_bytes(d[74..78].try_into().unwrap()) as usize;
    let end = offset.checked_add(data.len() - 4).ok_or(ProgramError::InvalidInstructionData)?;
    if d[73] != 0 || offset != written || end > slh::SIGNATURE_BYTES {
        return Err(ProgramError::InvalidInstructionData);
    }
    d[STAGE_HEADER + offset..STAGE_HEADER + end].copy_from_slice(&data[4..]);
    d[74..78].copy_from_slice(&(end as u32).to_le_bytes());
    Ok(())
}

// Accounts: stage (w), proposal, gov. Builds the message from on-chain state and starts verification.
fn seal(program: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    if !data.is_empty() {
        return Err(ProgramError::InvalidInstructionData);
    }
    let mut it = accounts.iter();
    let stage = next_account_info(&mut it)?;
    let prop = next_account_info(&mut it)?;
    let gov = next_account_info(&mut it)?;
    stage_check(stage, program)?;
    writable(stage)?;
    gov_check(gov, program)?;
    prop_check(prop, program, gov.key)?;
    let g = gov.try_borrow_data()?;
    let p = prop.try_borrow_data()?;
    let mut d = stage.try_borrow_mut_data()?;
    let idx = d[72] as usize;
    if d[73] != 0
        || d[40..72] != prop.key.to_bytes()
        || u32::from_le_bytes(d[74..78].try_into().unwrap()) as usize != slh::SIGNATURE_BYTES
        || idx >= g[41] as usize
        || p[57] != 0
        || p[48..56] != g[58..66]
    {
        return Err(err(30));
    }
    let pk: [u8; 32] = g[68 + idx * 32..100 + idx * 32].try_into().unwrap();
    let msg = message(program, gov.key, &p);
    let mut work = [0u8; slh::WORK_BYTES];
    slh::start(&mut work, &pk, &d[STAGE_HEADER..], &msg).map_err(|_| err(31))?;
    d[78..110].copy_from_slice(&pk);
    d[110..718].copy_from_slice(&work);
    d[73] = 1;
    Ok(())
}

// Accounts: stage (w). Data: steps 1..4, expected current phase (guards against duplicated txs).
fn verify(program: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    if data.len() != 2 || data[0] == 0 || data[0] > 4 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let stage = accounts.first().ok_or(ProgramError::NotEnoughAccountKeys)?;
    stage_check(stage, program)?;
    writable(stage)?;
    let mut d = stage.try_borrow_mut_data()?;
    if d[73] != 1 || d[110] != data[1] {
        return Err(ProgramError::InvalidAccountData);
    }
    let pk: [u8; 32] = d[78..110].try_into().unwrap();
    let mut work: [u8; slh::WORK_BYTES] = d[110..718].try_into().unwrap();
    let mut done = false;
    for _ in 0..data[0] {
        done = slh::step(&mut work, &pk, &d[STAGE_HEADER..]).map_err(|_| err(32))?;
        if done {
            break;
        }
    }
    d[110..718].copy_from_slice(&work);
    if done {
        d[73] = 2;
    }
    Ok(())
}

// Accounts: stage (w), proposal (w), gov. Records a verified approval.
fn approve(program: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    if !data.is_empty() {
        return Err(ProgramError::InvalidInstructionData);
    }
    let mut it = accounts.iter();
    let stage = next_account_info(&mut it)?;
    let prop = next_account_info(&mut it)?;
    let gov = next_account_info(&mut it)?;
    stage_check(stage, program)?;
    writable(stage)?;
    writable(prop)?;
    gov_check(gov, program)?;
    prop_check(prop, program, gov.key)?;
    let g = gov.try_borrow_data()?;
    let mut p = prop.try_borrow_mut_data()?;
    let mut d = stage.try_borrow_mut_data()?;
    let idx = d[72] as usize;
    if d[73] != 2
        || d[110] != 55
        || d[40..72] != prop.key.to_bytes()
        || idx >= g[41] as usize
        || d[78..110] != g[68 + idx * 32..100 + idx * 32]
        || p[57] != 0
        || p[48..56] != g[58..66]
    {
        return Err(err(40));
    }
    d[73] = 3;
    p[56] |= 1 << idx;
    if p[56].count_ones() >= g[40] as u32 && i64_at(&p, 58) == 0 {
        let now = Clock::get()?.unix_timestamp;
        let delay = if p[68] == 3 { 0 } else { u64_at(&g, 42) as i64 };
        p[58..66].copy_from_slice(&now.checked_add(delay).ok_or(ProgramError::ArithmeticOverflow)?.max(1).to_le_bytes());
    }
    Ok(())
}

// Accounts: proposal (w), gov (w), authority PDA, then per action:
//  Upgrade: programdata (w), program (w), buffer (w), spill (w), rent, clock, loader
//  SetAuthority: programdata (w), program, loader [, new authority]
//  SetConfig: none            Cancel: target proposal (w)
fn execute(program: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    if !data.is_empty() {
        return Err(ProgramError::InvalidInstructionData);
    }
    let mut it = accounts.iter();
    let prop = next_account_info(&mut it)?;
    let gov = next_account_info(&mut it)?;
    let auth = next_account_info(&mut it)?;
    writable(prop)?;
    writable(gov)?;
    gov_check(gov, program)?;
    prop_check(prop, program, gov.key)?;
    let auth_bump = gov.try_borrow_data()?[67];
    let auth_seeds: &[&[u8]] = &[b"auth", gov.key.as_ref(), &[auth_bump]];
    if Pubkey::create_program_address(auth_seeds, program)? != *auth.key {
        return Err(ProgramError::InvalidSeeds);
    }
    let action = {
        let g = gov.try_borrow_data()?;
        let mut p = prop.try_borrow_mut_data()?;
        let ready = i64_at(&p, 58);
        if p[57] != 0
            || p[48..56] != g[58..66]
            || p[56].count_ones() < g[40] as u32
            || ready == 0
            || Clock::get()?.unix_timestamp < ready
        {
            return Err(err(50));
        }
        p[57] = 1;
        p[68..68 + p[67] as usize].to_vec()
    };
    let key = |o: usize| Pubkey::new_from_array(action[o..o + 32].try_into().unwrap());
    match action[0] {
        0 => {
            let (target, buffer, spill) = (key(1), key(33), key(65));
            let ix = bpf_loader_upgradeable::upgrade(&target, &buffer, auth.key, &spill);
            let mut infos = vec![auth.clone()];
            for meta in &ix.accounts {
                if meta.pubkey != *auth.key {
                    infos.push(accounts.iter().find(|a| a.key == &meta.pubkey).ok_or(ProgramError::NotEnoughAccountKeys)?.clone());
                }
            }
            infos.push(accounts.iter().find(|a| a.key == &bpf_loader_upgradeable::id()).ok_or(ProgramError::NotEnoughAccountKeys)?.clone());
            invoke_signed(&ix, &infos, &[auth_seeds])?;
        }
        1 => {
            let (target, new) = (key(1), key(33));
            let new = if new == Pubkey::default() { None } else { Some(new) };
            let ix = bpf_loader_upgradeable::set_upgrade_authority(&target, auth.key, new.as_ref());
            let mut infos = vec![auth.clone()];
            for meta in &ix.accounts {
                if meta.pubkey != *auth.key {
                    infos.push(accounts.iter().find(|a| a.key == &meta.pubkey).ok_or(ProgramError::NotEnoughAccountKeys)?.clone());
                }
            }
            infos.push(accounts.iter().find(|a| a.key == &bpf_loader_upgradeable::id()).ok_or(ProgramError::NotEnoughAccountKeys)?.clone());
            invoke_signed(&ix, &infos, &[auth_seeds])?;
        }
        2 => {
            let mut g = gov.try_borrow_mut_data()?;
            let n = action[2] as usize;
            g[40] = action[1];
            g[41] = action[2];
            g[42..50].copy_from_slice(&action[3..11]);
            g[68..].fill(0);
            g[68..68 + n * 32].copy_from_slice(&action[11..11 + n * 32]);
            let v = u64_at(&g, 58) + 1;
            g[58..66].copy_from_slice(&v.to_le_bytes());
        }
        3 => {
            let target = next_account_info(&mut it)?;
            writable(target)?;
            prop_check(target, program, gov.key)?;
            let mut t = target.try_borrow_mut_data()?;
            if t[40..48] != action[1..9] || t[57] != 0 {
                return Err(err(51));
            }
            t[57] = 2;
        }
        _ => return Err(err(22)),
    }
    Ok(())
}

// Accounts: uploader (s,w), stage (w). Returns the staging rent to the uploader.
fn close_stage(program: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    if !data.is_empty() {
        return Err(ProgramError::InvalidInstructionData);
    }
    let mut it = accounts.iter();
    let uploader = next_account_info(&mut it)?;
    let stage = next_account_info(&mut it)?;
    stage_check(stage, program)?;
    writable(uploader)?;
    writable(stage)?;
    if uploader.key == stage.key || !uploader.is_signer || stage.try_borrow_data()?[8..40] != uploader.key.to_bytes() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    let total = uploader.lamports().checked_add(stage.lamports()).ok_or(ProgramError::ArithmeticOverflow)?;
    **uploader.try_borrow_mut_lamports()? = total;
    **stage.try_borrow_mut_lamports()? = 0;
    stage.try_borrow_mut_data()?.fill(0);
    Ok(())
}
