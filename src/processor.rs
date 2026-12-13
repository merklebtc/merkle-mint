//! Instructions:
//!   Initialize     admin sets the vault keys, the mint and a Bitcoin checkpoint, once
//!   SubmitHeaders  anyone extends (or reorganises onto a longer) Bitcoin header chain; every header's
//!                  link, proof of work, difficulty and timestamp are checked here
//!   StageTx        anyone uploads a large Bitcoin transaction in pieces into their own stage account
//!   MintStaged     MintDeposit for a staged transaction; the stage is closed and its rent returned
//!   MintDeposit    anyone proves a Bitcoin deposit: the transaction is in a block the chain holds with
//!                  enough confirmations, the output pays the vault address of the owner, and it was never
//!                  minted before. The program mints exactly the output's sats to the owner.
//! Nothing else can mint: the mint authority is a program address only MintDeposit signs for.

#![allow(deprecated)]

use borsh::{BorshDeserialize, BorshSerialize};
use solana_program::{
    account_info::{next_account_info, AccountInfo},
    entrypoint::ProgramResult,
    msg,
    program::{invoke, invoke_signed},
    program_error::ProgramError,
    program_pack::Pack,
    pubkey::Pubkey,
    rent::Rent,
    system_instruction, system_program,
    sysvar::Sysvar,
};

use crate::btc::{self, Header, HEADER_LEN, RETARGET_INTERVAL};
use crate::deposit;
use crate::state::*;

#[derive(BorshSerialize, BorshDeserialize, Debug, Clone)]
pub enum Ix {
    Initialize { base_keys: [[u8; 32]; 3], reserve_owner: Pubkey, min_conf: u32, height: u32, header: Vec<u8>, period_start_time: u32 },
    SubmitHeaders { start_height: u32, headers: Vec<u8> },
    MintDeposit { height: u32, tx: Vec<u8>, index: u32, branch: Vec<[u8; 32]>, vout: u32, owner: Pubkey, reserve: bool },
    StageTx { offset: u32, bytes: Vec<u8> },
    MintStaged { height: u32, index: u32, branch: Vec<[u8; 32]>, vout: u32, owner: Pubkey, reserve: bool },
}

#[repr(u32)]
pub enum Err { Linked = 1, Pow, Bits, Time, Shorter, Unknown, Confirmations, Proof, Output, Account, Done, Period, Tx }
impl From<Err> for ProgramError { fn from(e: Err) -> Self { ProgramError::Custom(e as u32) } }

pub fn process(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    match Ix::try_from_slice(data).map_err(|_| ProgramError::InvalidInstructionData)? {
        Ix::Initialize { base_keys, reserve_owner, min_conf, height, header, period_start_time } =>
            initialize(program_id, accounts, base_keys, reserve_owner, min_conf, height, &header, period_start_time),
        Ix::SubmitHeaders { start_height, headers } => submit_headers(program_id, accounts, start_height, &headers),
        Ix::MintDeposit { height, tx, index, branch, vout, owner, reserve } =>
            mint_deposit(program_id, accounts, height, &tx, index, &branch, vout, owner, reserve),
        Ix::StageTx { offset, bytes } => stage_tx(program_id, accounts, offset, &bytes),
        Ix::MintStaged { height, index, branch, vout, owner, reserve } =>
            mint_staged(program_id, accounts, height, index, &branch, vout, owner, reserve),
    }
}

fn create_pda<'a>(payer: &AccountInfo<'a>, acct: &AccountInfo<'a>, sys: &AccountInfo<'a>, program_id: &Pubkey, seeds: &[&[u8]], len: usize) -> ProgramResult {
    let (key, bump) = Pubkey::find_program_address(seeds, program_id);
    if key != *acct.key { return Err(Err::Account.into()); }
    if acct.lamports() > 0 && acct.data_len() > 0 { return Err(Err::Done.into()); }
    let lamports = Rent::get()?.minimum_balance(len);
    let mut s: Vec<&[u8]> = seeds.to_vec();
    let b = [bump]; s.push(&b);
    invoke_signed(&system_instruction::create_account(payer.key, acct.key, lamports, len as u64, program_id), &[payer.clone(), acct.clone(), sys.clone()], &[&s])
}

fn pda(program_id: &Pubkey, seeds: &[&[u8]], acct: &AccountInfo) -> Result<u8, ProgramError> {
    let (key, bump) = Pubkey::find_program_address(seeds, program_id);
    if key != *acct.key || acct.owner != program_id && seeds != [MINT_AUTH_SEED] { return Err(Err::Account.into()); }
    Ok(bump)
}

#[allow(clippy::too_many_arguments)]
fn initialize(program_id: &Pubkey, accounts: &[AccountInfo], base_keys: [[u8; 32]; 3], reserve_owner: Pubkey, min_conf: u32, height: u32, raw: &[u8], period_start_time: u32) -> ProgramResult {
    let it = &mut accounts.iter();
    let admin = next_account_info(it)?; let config = next_account_info(it)?; let chain = next_account_info(it)?;
    let mint = next_account_info(it)?; let sys = next_account_info(it)?;
    if !admin.is_signer || *sys.key != system_program::id() || min_conf == 0 { return Err(ProgramError::InvalidArgument); }
    if *mint.owner != spl_token::id() { return Err(Err::Account.into()); }
    let h = Header::parse(raw).ok_or(Err::Tx)?;
    if !btc::check_pow(raw, h.bits) { return Err(Err::Pow.into()); }
    if deposit::reserve_script(&base_keys).is_none() { return Err(Err::Output.into()); }
    create_pda(admin, config, sys, program_id, &[CONFIG_SEED], CONFIG_LEN)?;
    create_pda(admin, chain, sys, program_id, &[CHAIN_SEED], CHAIN_LEN)?;
    let cfg = Config { admin: *admin.key, mint: *mint.key, reserve_owner, base_keys, min_conf, minted: 0 };
    cfg.serialize(&mut &mut config.data.borrow_mut()[..])?;
    let mut d = chain.data.borrow_mut();
    let mut c = Chain { d: &mut d };
    c.put(&Entry { height, hash: btc::header_hash(raw), root: h.merkle_root, time: h.time, bits: h.bits });
    c.set_tip(height);
    c.push_period(height - height % RETARGET_INTERVAL, period_start_time);
    msg!("merkle mint initialized at bitcoin height {}", height);
    Ok(())
}

fn median_time_past(c: &Chain, h: u32) -> Option<u32> {
    let mut t: Vec<u32> = (0..11u32).filter_map(|i| h.checked_sub(i)).filter_map(|x| c.get(x)).map(|e| e.time).collect();
    if t.is_empty() { return None; }
    t.sort_unstable();
    Some(t[t.len() / 2])
}

fn submit_headers(program_id: &Pubkey, accounts: &[AccountInfo], start: u32, headers: &[u8]) -> ProgramResult {
    let it = &mut accounts.iter();
    let chain = next_account_info(it)?;
    pda(program_id, &[CHAIN_SEED], chain)?;
    if headers.is_empty() || headers.len() % HEADER_LEN != 0 { return Err(Err::Tx.into()); }
    let mut d = chain.data.borrow_mut();
    let mut c = Chain { d: &mut d };
    let old_tip = c.tip();
    if start == 0 || start > old_tip + 1 { return Err(Err::Linked.into()); }
    let mut prev = c.get(start - 1).ok_or(Err::Unknown)?;
    let mut h = start;
    for raw in headers.chunks(HEADER_LEN) {
        let hd = Header::parse(raw).ok_or(Err::Tx)?;
        if hd.prev != prev.hash { return Err(Err::Linked.into()); }
        let want = if h % RETARGET_INTERVAL == 0 {
            let first = c.period_start_time(h - RETARGET_INTERVAL).ok_or(Err::Period)?;
            btc::retarget(prev.bits, first, prev.time)
        } else { prev.bits };
        if hd.bits != want { return Err(Err::Bits.into()); }
        if !btc::check_pow(raw, hd.bits) { return Err(Err::Pow.into()); }
        if let Some(mtp) = median_time_past(&c, h - 1) { if hd.time <= mtp { return Err(Err::Time.into()); } }
        let e = Entry { height: h, hash: btc::header_hash(raw), root: hd.merkle_root, time: hd.time, bits: hd.bits };
        c.put(&e);
        if h % RETARGET_INTERVAL == 0 { c.push_period(h, hd.time); }
        prev = e; h += 1;
    }
    let new_tip = h - 1;
    // replacing blocks is only allowed onto a longer chain
    if new_tip <= old_tip && start <= old_tip { return Err(Err::Shorter.into()); }
    c.set_tip(new_tip);
    msg!("bitcoin tip {}", new_tip);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn mint_deposit(program_id: &Pubkey, accounts: &[AccountInfo], height: u32, tx: &[u8], index: u32, branch: &[[u8; 32]], vout: u32, owner: Pubkey, reserve: bool) -> ProgramResult {
    let it = &mut accounts.iter();
    let payer = next_account_info(it)?; let config = next_account_info(it)?; let chain = next_account_info(it)?;
    let record = next_account_info(it)?; let mint = next_account_info(it)?; let dest = next_account_info(it)?;
    let auth = next_account_info(it)?; let token_prog = next_account_info(it)?; let sys = next_account_info(it)?;
    if !payer.is_signer || *token_prog.key != spl_token::id() || *sys.key != system_program::id() { return Err(ProgramError::InvalidArgument); }
    pda(program_id, &[CONFIG_SEED], config)?;
    pda(program_id, &[CHAIN_SEED], chain)?;
    let auth_bump = pda(program_id, &[MINT_AUTH_SEED], auth)?;
    let mut cfg = Config::try_from_slice(&config.data.borrow())?;
    if cfg.mint != *mint.key { return Err(Err::Account.into()); }

    // the block is on the chain with enough confirmations
    let (root, tip) = { let mut d = chain.data.borrow_mut(); let c = Chain { d: &mut d }; (c.get(height).ok_or(Err::Unknown)?.root, c.tip()) };
    if tip < height || tip - height + 1 < cfg.min_conf { return Err(Err::Confirmations.into()); }
    // the transaction is in that block (64 byte transactions could pose as inner merkle nodes)
    if tx.len() == 64 || branch.len() > 32 { return Err(Err::Tx.into()); }
    let txid = btc::sha256d(&[tx]);
    if btc::merkle_root_from_branch(&txid, index, branch) != root { return Err(Err::Proof.into()); }
    // the output pays the owner's vault address
    let outs = btc::parse_tx_outputs(tx).ok_or(Err::Tx)?;
    let out = outs.get(vout as usize).ok_or(Err::Output)?;
    let expect = if reserve { deposit::reserve_script(&cfg.base_keys) } else { deposit::deposit_script(&cfg.base_keys, &owner.to_bytes()) }.ok_or(Err::Output)?;
    if out.script[..] != expect[..] || out.value == 0 { return Err(Err::Output.into()); }
    let to = if reserve { cfg.reserve_owner } else { owner };
    let ta = spl_token::state::Account::unpack(&dest.data.borrow())?;
    if ta.mint != cfg.mint || ta.owner != to || *dest.owner != spl_token::id() { return Err(Err::Account.into()); }

    // never twice: the record's address is the outpoint
    let vb = vout.to_le_bytes();
    create_pda(payer, record, sys, program_id, &[DEPOSIT_SEED, &txid, &vb], DEPOSIT_LEN)?;
    let slot = solana_program::clock::Clock::get()?.slot;
    DepositRecord { owner: to, sats: out.value, height, slot }.serialize(&mut &mut record.data.borrow_mut()[..])?;

    invoke_signed(
        &spl_token::instruction::mint_to(&spl_token::id(), mint.key, dest.key, auth.key, &[], out.value)?,
        &[mint.clone(), dest.clone(), auth.clone(), token_prog.clone()],
        &[&[MINT_AUTH_SEED, &[auth_bump]]],
    )?;
    cfg.minted = cfg.minted.saturating_add(out.value);
    cfg.serialize(&mut &mut config.data.borrow_mut()[..])?;
    msg!("minted {} sats for deposit at height {}", out.value, height);
    Ok(())
}

fn r32(b: &[u8]) -> usize { u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize }

/// accounts: payer (signer), stage, system program. Writes `bytes` at `offset`; offset 0 starts a new transaction.
fn stage_tx(program_id: &Pubkey, accounts: &[AccountInfo], offset: u32, bytes: &[u8]) -> ProgramResult {
    let it = &mut accounts.iter();
    let payer = next_account_info(it)?; let stage = next_account_info(it)?; let sys = next_account_info(it)?;
    if !payer.is_signer || *sys.key != system_program::id() { return Err(ProgramError::InvalidArgument); }
    let seeds: &[&[u8]] = &[STAGE_SEED, payer.key.as_ref()];
    let (key, _) = Pubkey::find_program_address(seeds, program_id);
    if key != *stage.key { return Err(Err::Account.into()); }
    let (offset, end) = (offset as usize, offset as usize + bytes.len());
    if end > MAX_STAGE { return Err(Err::Tx.into()); }
    let need = 4 + end;
    if stage.data_len() == 0 {
        if offset != 0 { return Err(Err::Tx.into()); }
        create_pda(payer, stage, sys, program_id, seeds, need)?;
    } else {
        if stage.owner != program_id { return Err(Err::Account.into()); }
        if need > stage.data_len() {
            let rent = Rent::get()?.minimum_balance(need);
            if rent > stage.lamports() {
                invoke(&system_instruction::transfer(payer.key, stage.key, rent - stage.lamports()), &[payer.clone(), stage.clone(), sys.clone()])?;
            }
            stage.resize(need)?;
        }
    }
    let mut d = stage.data.borrow_mut();
    let cur = r32(&d[0..4]);
    let len = if offset == 0 { end } else if offset > cur { return Err(Err::Tx.into()); } else { cur.max(end) };
    d[4 + offset..4 + end].copy_from_slice(bytes);
    d[0..4].copy_from_slice(&(len as u32).to_le_bytes());
    Ok(())
}

/// MintDeposit with the transaction read from the payer's stage, which is closed afterwards.
/// accounts: the nine of MintDeposit, then the stage.
#[allow(clippy::too_many_arguments)]
fn mint_staged(program_id: &Pubkey, accounts: &[AccountInfo], height: u32, index: u32, branch: &[[u8; 32]], vout: u32, owner: Pubkey, reserve: bool) -> ProgramResult {
    if accounts.len() < 10 { return Err(ProgramError::NotEnoughAccountKeys); }
    let payer = &accounts[0]; let stage = &accounts[9];
    let (key, _) = Pubkey::find_program_address(&[STAGE_SEED, payer.key.as_ref()], program_id);
    if key != *stage.key || stage.owner != program_id || stage.data_len() < 4 { return Err(Err::Account.into()); }
    let tx = { let d = stage.data.borrow(); let len = r32(&d[0..4]); if 4 + len > d.len() { return Err(Err::Tx.into()); } d[4..4 + len].to_vec() };
    mint_deposit(program_id, &accounts[..9], height, &tx, index, branch, vout, owner, reserve)?;
    let lamports = stage.lamports();
    **stage.lamports.borrow_mut() = 0;
    **payer.lamports.borrow_mut() += lamports;
    stage.resize(0)?;
    Ok(())
}
