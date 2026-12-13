//! Bitcoin pieces the program checks itself: block headers and their proof of work, difficulty
//! retargets, transaction merkle proofs and transaction outputs.

use solana_program::hash::hashv as sha256v;

pub const HEADER_LEN: usize = 80;
pub const RETARGET_INTERVAL: u32 = 2016;
pub const TARGET_TIMESPAN: u32 = 14 * 24 * 60 * 60;
/// the easiest target Bitcoin mainnet allows (bits 0x1d00ffff)
pub const POW_LIMIT_BITS: u32 = 0x1d00ffff;

pub fn sha256d(data: &[&[u8]]) -> [u8; 32] {
    let first = sha256v(data).to_bytes();
    sha256v(&[&first]).to_bytes()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub version: u32,
    pub prev: [u8; 32],
    pub merkle_root: [u8; 32],
    pub time: u32,
    pub bits: u32,
    pub nonce: u32,
}

fn u32le(b: &[u8]) -> u32 { u32::from_le_bytes([b[0], b[1], b[2], b[3]]) }

impl Header {
    pub fn parse(b: &[u8]) -> Option<Header> {
        if b.len() != HEADER_LEN { return None; }
        let mut prev = [0u8; 32]; prev.copy_from_slice(&b[4..36]);
        let mut merkle_root = [0u8; 32]; merkle_root.copy_from_slice(&b[36..68]);
        Some(Header { version: u32le(&b[0..4]), prev, merkle_root, time: u32le(&b[68..72]), bits: u32le(&b[72..76]), nonce: u32le(&b[76..80]) })
    }
}

/// block hash in internal byte order (little endian, as it appears in the next header's prev field)
pub fn header_hash(raw: &[u8]) -> [u8; 32] { sha256d(&[raw]) }

// 256 bit unsigned math, little endian u64 limbs
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct U256(pub [u64; 4]);

impl U256 {
    pub const ZERO: U256 = U256([0; 4]);
    pub fn from_le_bytes(b: &[u8; 32]) -> U256 {
        let mut l = [0u64; 4];
        for i in 0..4 { let mut w = [0u8; 8]; w.copy_from_slice(&b[i * 8..i * 8 + 8]); l[i] = u64::from_le_bytes(w); }
        U256(l)
    }
    pub fn from_u64(v: u64) -> U256 { U256([v, 0, 0, 0]) }
    pub fn is_zero(&self) -> bool { self.0 == [0; 4] }
    pub fn cmp(&self, o: &U256) -> core::cmp::Ordering {
        for i in (0..4).rev() { if self.0[i] != o.0[i] { return self.0[i].cmp(&o.0[i]); } }
        core::cmp::Ordering::Equal
    }
    pub fn bits(&self) -> u32 {
        for i in (0..4).rev() { if self.0[i] != 0 { return 64 * i as u32 + 64 - self.0[i].leading_zeros(); } }
        0
    }
    pub fn shl(&self, n: u32) -> U256 {
        let mut r = [0u64; 4];
        let (w, b) = ((n / 64) as usize, n % 64);
        for i in (0..4).rev() {
            if i < w { continue; }
            let mut v = self.0[i - w] << b;
            if b > 0 && i > w { v |= self.0[i - w - 1] >> (64 - b); }
            r[i] = v;
        }
        U256(r)
    }
    pub fn shr(&self, n: u32) -> U256 {
        let mut r = [0u64; 4];
        let (w, b) = ((n / 64) as usize, n % 64);
        for i in 0..4 {
            if i + w > 3 { continue; }
            let mut v = self.0[i + w] >> b;
            if b > 0 && i + w + 1 < 4 { v |= self.0[i + w + 1] << (64 - b); }
            r[i] = v;
        }
        U256(r)
    }
    /// multiply by a small number; None on overflow
    pub fn mul_u64(&self, m: u64) -> Option<U256> {
        let mut r = [0u64; 4];
        let mut carry: u128 = 0;
        for i in 0..4 { let p = self.0[i] as u128 * m as u128 + carry; r[i] = p as u64; carry = p >> 64; }
        if carry != 0 { None } else { Some(U256(r)) }
    }
    pub fn div_u64(&self, d: u64) -> U256 {
        let mut r = [0u64; 4];
        let mut rem: u128 = 0;
        for i in (0..4).rev() { let cur = (rem << 64) | self.0[i] as u128; r[i] = (cur / d as u128) as u64; rem = cur % d as u128; }
        U256(r)
    }
}

/// compact "bits" to a full target. None for negative or overflowing encodings.
pub fn target_from_bits(bits: u32) -> Option<U256> {
    let exp = bits >> 24;
    let mant = bits & 0x007f_ffff;
    if bits & 0x0080_0000 != 0 && mant != 0 { return None; }
    if mant == 0 { return Some(U256::ZERO); }
    let t = if exp <= 3 { U256::from_u64((mant >> (8 * (3 - exp))) as u64) } else { U256::from_u64(mant as u64).shl(8 * (exp - 3)) };
    if exp > 3 && t.shr(8 * (exp - 3)) != U256::from_u64(mant as u64) { return None; }
    Some(t)
}

/// full target to compact "bits" (Bitcoin Core's GetCompact)
pub fn bits_from_target(t: &U256) -> u32 {
    let mut size = (t.bits() + 7) / 8;
    let mut compact: u32 = if size <= 3 { (t.0[0] << (8 * (3 - size))) as u32 } else { t.shr(8 * (size - 3)).0[0] as u32 };
    if compact & 0x0080_0000 != 0 { compact >>= 8; size += 1; }
    compact | (size << 24)
}

/// the header's hash is at or below the target its bits declare
pub fn check_pow(raw: &[u8], bits: u32) -> bool {
    let target = match target_from_bits(bits) { Some(t) if !t.is_zero() => t, _ => return false };
    let limit = target_from_bits(POW_LIMIT_BITS).unwrap();
    if target.cmp(&limit) == core::cmp::Ordering::Greater { return false; }
    let h = U256::from_le_bytes(&header_hash(raw));
    h.cmp(&target) != core::cmp::Ordering::Greater
}

/// next bits at a retarget boundary: old target scaled by how long the last 2016 blocks took
pub fn retarget(prev_bits: u32, first_time: u32, last_time: u32) -> u32 {
    let mut span = last_time.saturating_sub(first_time);
    span = span.clamp(TARGET_TIMESPAN / 4, TARGET_TIMESPAN * 4);
    let old = target_from_bits(prev_bits).unwrap_or(U256::ZERO);
    let limit = target_from_bits(POW_LIMIT_BITS).unwrap();
    // old * span / timespan, done as (old / timespan) * span when the multiply would overflow
    let new = match old.mul_u64(span as u64) { Some(m) => m.div_u64(TARGET_TIMESPAN as u64), None => old.div_u64(TARGET_TIMESPAN as u64).mul_u64(span as u64).unwrap_or(limit) };
    let new = if new.cmp(&limit) == core::cmp::Ordering::Greater { limit } else { new };
    bits_from_target(&new)
}

/// walks a merkle branch from a txid (internal byte order) up to the root
pub fn merkle_root_from_branch(txid: &[u8; 32], index: u32, branch: &[[u8; 32]]) -> [u8; 32] {
    let mut h = *txid;
    let mut i = index;
    for sib in branch {
        h = if i & 1 == 1 { sha256d(&[sib, &h]) } else { sha256d(&[&h, sib]) };
        i >>= 1;
    }
    h
}

fn read_varint(b: &[u8], p: &mut usize) -> Option<u64> {
    let f = *b.get(*p)?; *p += 1;
    let n = match f { 0xfd => 2, 0xfe => 4, 0xff => 8, _ => return Some(f as u64) };
    let s = b.get(*p..*p + n)?; *p += n;
    let mut v = 0u64; for (k, x) in s.iter().enumerate() { v |= (*x as u64) << (8 * k); }
    Some(v)
}

pub struct TxOut { pub value: u64, pub script: Vec<u8> }

/// parses a transaction in its legacy (non witness) serialization, the form its txid is the hash of
pub fn parse_tx_outputs(tx: &[u8]) -> Option<Vec<TxOut>> {
    let mut p = 4usize;
    if tx.get(4) == Some(&0) { return None; }                // witness serialization: the txid would not match
    let nin = read_varint(tx, &mut p)?;
    if nin == 0 || nin > 10_000 { return None; }
    for _ in 0..nin {
        p = p.checked_add(36)?;
        let sl = read_varint(tx, &mut p)? as usize;
        p = p.checked_add(sl)?.checked_add(4)?;
    }
    let nout = read_varint(tx, &mut p)?;
    if nout == 0 || nout > 10_000 { return None; }
    let mut outs = Vec::with_capacity(nout as usize);
    for _ in 0..nout {
        let v = tx.get(p..p + 8)?; p += 8;
        let mut w = [0u8; 8]; w.copy_from_slice(v);
        let sl = read_varint(tx, &mut p)? as usize;
        let script = tx.get(p..p + sl)?.to_vec(); p += sl;
        outs.push(TxOut { value: u64::from_le_bytes(w), script });
    }
    if p + 4 != tx.len() { return None; }
    Some(outs)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn hx(s: &str) -> Vec<u8> { hex::decode(s).unwrap() }

    // Bitcoin block 840000 header (the 2024 halving block)
    const H840000: &str = "00e05f2aab948491071265ad552351d0ad625745668da54b0172010000000000000000004f89a5d73bd4d4887f25981fe81892ccafda10c27f52d6f3dd28183a7c411b03b7072366194203177d9863ea";

    #[test]
    fn real_header_has_valid_pow() {
        let raw = hx(H840000);
        let h = Header::parse(&raw).unwrap();
        assert_eq!(h.bits, 0x17034219);
        assert!(check_pow(&raw, h.bits));
        let mut bad = raw.clone(); bad[79] ^= 1;
        assert!(!check_pow(&bad, h.bits));
        let mut hash = header_hash(&raw); hash.reverse();
        assert_eq!(hex::encode(hash), "0000000000000000000320283a032748cef8227873ff4872689bf23f1cda83a5");
    }

    #[test]
    fn bits_round_trip() {
        for b in [0x1d00ffffu32, 0x1703255b, 0x17034219, 0x1b0404cb] {
            assert_eq!(bits_from_target(&target_from_bits(b).unwrap()), b);
        }
    }

    #[test]
    fn retarget_matches_mainnet() {
        // a full period at the target pace keeps the target
        assert_eq!(retarget(0x1d00ffff, 0, TARGET_TIMESPAN), 0x1d00ffff);
        // twice as fast halves the target
        let half = retarget(0x1b0404cb, 0, TARGET_TIMESPAN / 2);
        let a = target_from_bits(0x1b0404cb).unwrap().div_u64(2);
        assert_eq!(half, bits_from_target(&a));
        // clamped at 4x
        assert_eq!(retarget(0x1b0404cb, 0, TARGET_TIMESPAN * 10), retarget(0x1b0404cb, 0, TARGET_TIMESPAN * 4));
    }

    #[test]
    fn real_mainnet_retarget() {
        let first = Header::parse(&hx("0000812e28e0ae3dea13180d58259e5e080ccf85034389b9ea3a020000000000000000001ad95d81e9bb6eebe2668c0826ae14cde2b19ec9d5dca9bc34369f1db566ad25ed011766194203175f4c38b0")).unwrap();
        let last = Header::parse(&hx("00007020f28f327af5d2ce53ebc4b8e1541094eb0992990fb8bf020000000000000000004a2acb77ce32fa5ed2fee962efcd3c3e2bb642d5e19859b63b6657a76dba00cbec1a296619420317072116d8")).unwrap();
        let next_raw = hx("04e000204be80184cc04d777daad1189724bc32a949e04601ebf0200000000000000000078ce8a1195d00b58c530046ec369868aa4cc856bf139ef2636192ced886ed412881c2966db3103172b1d1f06");
        let next = Header::parse(&next_raw).unwrap();
        assert_eq!(retarget(last.bits, first.time, last.time), next.bits);   // 840672 bits from 838656..840671
        assert!(check_pow(&next_raw, next.bits));
    }

    #[test]
    fn merkle_branch() {
        let a = sha256d(&[b"a"]); let b = sha256d(&[b"b"]); let c = sha256d(&[b"c"]); let d = sha256d(&[b"d"]);
        let ab = sha256d(&[&a, &b]); let cd = sha256d(&[&c, &d]); let root = sha256d(&[&ab, &cd]);
        assert_eq!(merkle_root_from_branch(&c, 2, &[d, ab]), root);
        assert_eq!(merkle_root_from_branch(&b, 1, &[a, cd]), root);
        assert_ne!(merkle_root_from_branch(&b, 0, &[a, cd]), root);
    }
}
