//! Account layouts. The chain account is a fixed size byte layout read and written in place.

use borsh::{BorshDeserialize, BorshSerialize};
use solana_program::pubkey::Pubkey;

pub const CONFIG_SEED: &[u8] = b"config";
pub const CHAIN_SEED: &[u8] = b"chain";
pub const MINT_AUTH_SEED: &[u8] = b"mint_auth";
pub const DEPOSIT_SEED: &[u8] = b"dep";
/// one per payer: a Bitcoin transaction uploaded in pieces when it is too big to fit in one Solana transaction
pub const STAGE_SEED: &[u8] = b"stage";
pub const MAX_STAGE: usize = 400_000;

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq)]
pub struct Config {
    pub admin: Pubkey,
    pub mint: Pubkey,
    /// where deposits to the reserve address itself are minted
    pub reserve_owner: Pubkey,
    /// x only base keys of the 2 of 3 vault: app key 1, app key 2, recovery key
    pub base_keys: [[u8; 32]; 3],
    pub min_conf: u32,
    pub minted: u64,
}
pub const CONFIG_LEN: usize = 32 * 3 + 32 * 3 + 4 + 8;

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq)]
pub struct DepositRecord { pub owner: Pubkey, pub sats: u64, pub height: u32, pub slot: u64 }
pub const DEPOSIT_LEN: usize = 32 + 8 + 4 + 8;

// chain account: tip_height u32 | periods [(start u32, time u32); 2] | ring [entry; RING]
// entry: height u32 | hash [32] | merkle root [32] | time u32 | bits u32
pub const RING: usize = 120;
pub const ENTRY_LEN: usize = 4 + 32 + 32 + 4 + 4;
pub const CHAIN_HEAD: usize = 4 + 16;
pub const CHAIN_LEN: usize = CHAIN_HEAD + RING * ENTRY_LEN;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Entry { pub height: u32, pub hash: [u8; 32], pub root: [u8; 32], pub time: u32, pub bits: u32 }

fn r32(b: &[u8], o: usize) -> u32 { u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]) }
fn w32(b: &mut [u8], o: usize, v: u32) { b[o..o + 4].copy_from_slice(&v.to_le_bytes()); }

pub struct Chain<'a> { pub d: &'a mut [u8] }

impl<'a> Chain<'a> {
    pub fn tip(&self) -> u32 { r32(self.d, 0) }
    pub fn set_tip(&mut self, h: u32) { w32(self.d, 0, h) }
    pub fn period(&self, i: usize) -> (u32, u32) { (r32(self.d, 4 + i * 8), r32(self.d, 8 + i * 8)) }
    /// remembers the start time of the period beginning at `start`, newest first
    pub fn push_period(&mut self, start: u32, time: u32) {
        let (s0, t0) = self.period(0);
        if s0 == start { w32(self.d, 8, time); return; }
        if start < s0 { return; }
        w32(self.d, 12, s0); w32(self.d, 16, t0);
        w32(self.d, 4, start); w32(self.d, 8, time);
    }
    pub fn period_start_time(&self, start: u32) -> Option<u32> {
        (0..2).map(|i| self.period(i)).find(|(s, t)| *s == start && *t != 0).map(|(_, t)| t)
    }
    fn off(h: u32) -> usize { CHAIN_HEAD + (h as usize % RING) * ENTRY_LEN }
    pub fn get(&self, h: u32) -> Option<Entry> {
        let o = Self::off(h);
        let d = &self.d[o..o + ENTRY_LEN];
        if r32(d, 0) != h || d[4..36] == [0u8; 32] { return None; }
        let mut hash = [0u8; 32]; hash.copy_from_slice(&d[4..36]);
        let mut root = [0u8; 32]; root.copy_from_slice(&d[36..68]);
        Some(Entry { height: h, hash, root, time: r32(d, 68), bits: r32(d, 72) })
    }
    pub fn put(&mut self, e: &Entry) {
        let o = Self::off(e.height);
        let d = &mut self.d[o..o + ENTRY_LEN];
        w32(d, 0, e.height); d[4..36].copy_from_slice(&e.hash); d[36..68].copy_from_slice(&e.root); w32(d, 68, e.time); w32(d, 72, e.bits);
    }
}
