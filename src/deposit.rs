//! Rebuilds a user's deposit address the same way the vault does, onchain:
//!   t = taggedHash('merkle/msig/deposit', owner) mod n,  K_i' = K_i + t*G
//!   tr(NUMS, {multi_a(2,K1',K2',K3'), and_v(v:pk(K3'),older(12960))})
//! Point additions use the secp256k1_recover syscall: recovering with R = P (x = r, even y), s = r and
//! e = -t*r gives r^-1 (s*R - e*G) = P + t*G.

use solana_program::hash::hashv as sha256v;
use solana_program::secp256k1_recover::secp256k1_recover;

pub const DEPOSIT_TAG: &[u8] = b"merkle/msig/deposit";
pub const NUMS: [u8; 32] = [0x50, 0x92, 0x9b, 0x74, 0xc1, 0xa0, 0x49, 0x54, 0xb7, 0x8b, 0x4b, 0x60, 0x35, 0xe9, 0x7a, 0x5e,
    0x07, 0x8a, 0x5a, 0x0f, 0x28, 0xec, 0x96, 0xd5, 0x47, 0xbf, 0xee, 0x9a, 0xce, 0x80, 0x3a, 0xc0];
/// secp256k1 group order, big endian
pub const N: [u8; 32] = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41];
pub const RECOVERY_BLOCKS_PUSH: [u8; 3] = [0x02, 0xa0, 0x32]; // 12960 as a script number

pub fn tagged_hash(tag: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let th = sha256v(&[tag]).to_bytes();
    let mut v: Vec<&[u8]> = vec![&th, &th];
    v.extend_from_slice(parts);
    sha256v(&v).to_bytes()
}

// scalar math mod n, big endian 32 byte numbers
fn ge(a: &[u8; 32], b: &[u8; 32]) -> bool { a >= b }
fn sub(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut r = [0u8; 32]; let mut borrow = 0i16;
    for i in (0..32).rev() { let mut d = a[i] as i16 - b[i] as i16 - borrow; borrow = if d < 0 { d += 256; 1 } else { 0 }; r[i] = d as u8; }
    r
}
fn add_mod(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut r = [0u8; 32]; let mut carry = 0u16;
    for i in (0..32).rev() { let s = a[i] as u16 + b[i] as u16 + carry; r[i] = s as u8; carry = s >> 8; }
    if carry > 0 || ge(&r, &N) { sub(&r, &N) } else { r }
}
pub fn reduce(a: &[u8; 32]) -> [u8; 32] { if ge(a, &N) { sub(a, &N) } else { *a } }
pub fn mul_mod(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let (a, b) = (reduce(a), reduce(b));
    let mut acc = [0u8; 32];
    for byte in b.iter() {
        for bit in (0..8).rev() {
            acc = add_mod(&acc, &acc);
            if (byte >> bit) & 1 == 1 { acc = add_mod(&acc, &a); }
        }
    }
    acc
}
pub fn neg_mod(a: &[u8; 32]) -> [u8; 32] { let a = reduce(a); if a == [0u8; 32] { a } else { sub(&N, &a) } }

/// x only key P (even y) plus t*G, as an x only key. None when the syscall refuses.
pub fn add_tweak(p: &[u8; 32], t: &[u8; 32]) -> Option<[u8; 32]> {
    if ge(p, &N) { return None; }                          // r must be below n (true for all but ~2^-128 of keys)
    let t = reduce(t);
    if t == [0u8; 32] { return Some(*p); }
    let e = neg_mod(&mul_mod(&t, p));
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(p);
    sig[32..].copy_from_slice(p);
    let q = secp256k1_recover(&e, 0, &sig).ok()?.to_bytes();
    let mut x = [0u8; 32]; x.copy_from_slice(&q[..32]);
    Some(x)
}

pub fn owner_tweak(owner: &[u8; 32]) -> [u8; 32] { reduce(&tagged_hash(DEPOSIT_TAG, &[owner])) }

pub fn multisig_leaf(k1: &[u8; 32], k2: &[u8; 32], k3: &[u8; 32]) -> Vec<u8> {
    let mut s = Vec::with_capacity(104);
    s.push(0x20); s.extend_from_slice(k1); s.push(0xac);
    s.push(0x20); s.extend_from_slice(k2); s.push(0xba);
    s.push(0x20); s.extend_from_slice(k3); s.push(0xba);
    s.push(0x52); s.push(0x9c);
    s
}
pub fn recovery_leaf(k3: &[u8; 32]) -> Vec<u8> {
    let mut s = Vec::with_capacity(38);
    s.push(0x20); s.extend_from_slice(k3); s.push(0xad); s.extend_from_slice(&RECOVERY_BLOCKS_PUSH); s.push(0xb2);
    s
}
fn tap_leaf(script: &[u8]) -> [u8; 32] { tagged_hash(b"TapLeaf", &[&[0xc0], &[script.len() as u8], script]) }

/// the scriptPubKey (OP_1 <32 bytes>) of the vault output for these three base keys and owner
pub fn deposit_script(base: &[[u8; 32]; 3], owner: &[u8; 32]) -> Option<[u8; 34]> { vault_script(base, &owner_tweak(owner)) }

/// the reserve output itself: the base keys, no owner tweak
pub fn reserve_script(base: &[[u8; 32]; 3]) -> Option<[u8; 34]> { vault_script(base, &[0u8; 32]) }

pub fn vault_script(base: &[[u8; 32]; 3], t: &[u8; 32]) -> Option<[u8; 34]> {
    let t = *t;
    let k1 = add_tweak(&base[0], &t)?; let k2 = add_tweak(&base[1], &t)?; let k3 = add_tweak(&base[2], &t)?;
    let a = tap_leaf(&multisig_leaf(&k1, &k2, &k3));
    let b = tap_leaf(&recovery_leaf(&k3));
    let root = if a <= b { tagged_hash(b"TapBranch", &[&a, &b]) } else { tagged_hash(b"TapBranch", &[&b, &a]) };
    let tweak = tagged_hash(b"TapTweak", &[&NUMS, &root]);
    if ge(&tweak, &N) { return None; }
    let q = add_tweak(&NUMS, &tweak)?;
    let mut out = [0u8; 34]; out[0] = 0x51; out[1] = 0x20; out[2..].copy_from_slice(&q);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn h32(s: &str) -> [u8; 32] { let v = hex::decode(s).unwrap(); let mut a = [0u8; 32]; a.copy_from_slice(&v); a }

    // app keys from secrets 0x01..01 and 0x02..02, the live recovery key, owner 0x07..07
    #[test]
    fn matches_the_vault() {
        let v: serde_json::Value = serde_json::from_str(include_str!("../tests/vec.json")).unwrap();
        let base = [h32(v["base"][0].as_str().unwrap()), h32(v["base"][1].as_str().unwrap()), h32(v["base"][2].as_str().unwrap())];
        let owner = [7u8; 32];
        assert_eq!(hex::encode(owner_tweak(&owner)), v["t"].as_str().unwrap());
        let t = owner_tweak(&owner);
        for i in 0..3 { assert_eq!(hex::encode(add_tweak(&base[i], &t).unwrap()), v["pubs"][i].as_str().unwrap()); }
        assert_eq!(hex::encode(deposit_script(&base, &owner).unwrap()), v["script"].as_str().unwrap());
        assert_ne!(deposit_script(&base, &[8u8; 32]).unwrap().to_vec(), hex::decode(v["script"].as_str().unwrap()).unwrap());
    }

    #[test]
    fn live_reserve_address() {
        let base = [h32("4bca8487c855eb5c4b0b967b9cc64bd97d80c150bef9420b31dfaf02f277ed48"), h32("6a0a868e2319c752610b42706b1c9a88c6ef995f747b93de2fffbcef0bca75b7"), h32("efdad74c7f2ae6f502b5e0e1ae3061d771f7e68ed5856eef7d988a83f2e6cada")];
        assert_eq!(hex::encode(reserve_script(&base).unwrap()), "5120227a5dcae1c0f2b684bc974be55f50ffee1aa243a0864b1b81d8e96643e738ec");   // output 0 of mainnet tx 73530adc
    }

    #[test]
    fn scalar_math() {
        let one = { let mut a = [0u8; 32]; a[31] = 1; a };
        assert_eq!(mul_mod(&one, &N), [0u8; 32]);
        assert_eq!(add_mod(&neg_mod(&one), &one), [0u8; 32]);
    }
}
