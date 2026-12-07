//! Incremental FIPS 205 SLH-DSA-SHA2-128f verifier.
//! SHA256 is delegated to Solana's syscall on SBF. No secret material is handled.
//! Each step computes one FORS tree or one XMSS layer, bounding transaction work.
use solana_program::hash::hashv;

pub const SIGNATURE_BYTES: usize = 17088;
pub const CONTEXT: &[u8] = b"QRAFT_GOV_V1";
pub const WORK_BYTES: usize = 608;
const N: usize = 16;

fn hash(parts: &[&[u8]]) -> [u8; 32] {
    hashv(parts).to_bytes()
}
fn t_hash(seed: &[u8], address: &[u8; 22], data: &[u8]) -> [u8; N] {
    // FIPS 205 section 11.2.1: PK.seed is padded to a full SHA256 block.
    let h = hash(&[seed, &[0u8; 48], address, data]);
    h[..N].try_into().unwrap()
}
fn address(layer: u8, tree: u64, kind: u8, keypair: u32, height: u32, index: u32) -> [u8; 22] {
    let mut a = [0; 22];
    a[0] = layer;
    a[1..9].copy_from_slice(&tree.to_be_bytes());
    a[9] = kind;
    a[10..14].copy_from_slice(&keypair.to_be_bytes());
    a[14..18].copy_from_slice(&height.to_be_bytes());
    a[18..22].copy_from_slice(&index.to_be_bytes());
    a
}
fn node(bytes: &[u8], offset: usize) -> [u8; N] {
    bytes[offset..offset + N].try_into().unwrap()
}
fn parent(seed: &[u8], addr: &[u8; 22], left: &[u8; N], right: &[u8; N]) -> [u8; N] {
    let mut both = [0; 32];
    both[..16].copy_from_slice(left);
    both[16..].copy_from_slice(right);
    t_hash(seed, addr, &both)
}

/// Byte layout: phase 0..55 (1), md (25), tree (8 LE), leaf (4 LE),
/// current root (16), FORS roots (528), reserved zeros (26).
/// A state is trusted only when owned by this program and initialized from a sealed buffer.
pub fn start(
    work: &mut [u8],
    pk: &[u8; 32],
    sig: &[u8],
    message: &[u8],
) -> Result<(), &'static str> {
    if work.len() != WORK_BYTES || sig.len() != SIGNATURE_BYTES {
        return Err("Invalid verifier buffer");
    }
    work.fill(0);
    let ctx_prefix = [0, CONTEXT.len() as u8];
    let digest = hash(&[&sig[..16], pk, &ctx_prefix, CONTEXT, message]);
    let first = hash(&[&sig[..16], &pk[..16], &digest, &0u32.to_be_bytes()]);
    let second = hash(&[&sig[..16], &pk[..16], &digest, &1u32.to_be_bytes()]);
    let mut expanded = [0u8; 34];
    expanded[..32].copy_from_slice(&first);
    expanded[32..].copy_from_slice(&second[..2]);
    work[1..26].copy_from_slice(&expanded[..25]);
    let tree = u64::from_be_bytes(expanded[25..33].try_into().unwrap()) & 0x7fff_ffff_ffff_ffff;
    work[26..34].copy_from_slice(&tree.to_le_bytes());
    work[34..38].copy_from_slice(&((expanded[33] & 7) as u32).to_le_bytes());
    Ok(())
}

/// Returns true only after all 33 FORS trees and 22 hypertree layers match PK.root.
pub fn step(work: &mut [u8], pk: &[u8; 32], sig: &[u8]) -> Result<bool, &'static str> {
    if work.len() != WORK_BYTES || sig.len() != SIGNATURE_BYTES {
        return Err("Invalid verifier buffer");
    }
    let phase = work[0] as usize;
    if phase >= 55 {
        return Err("Verifier already complete");
    }
    let seed = &pk[..16];
    let tree = u64::from_le_bytes(work[26..34].try_into().unwrap());
    let leaf = u32::from_le_bytes(work[34..38].try_into().unwrap());
    if phase < 33 {
        // Algorithm 4 base_2^6, consuming digest bits most significant first.
        let mut idx = 0u32;
        for bit in 0..6 {
            let pos = phase * 6 + bit;
            idx = (idx << 1) | (((work[1 + pos / 8] >> (7 - pos % 8)) & 1) as u32);
        }
        let mut index = (phase as u32) * 64 + idx;
        let offset = 16 + phase * 112;
        let mut root = t_hash(
            seed,
            &address(0, tree, 3, leaf, 0, index),
            &sig[offset..offset + 16],
        );
        for height in 1..=6 {
            let sibling = node(sig, offset + height * 16);
            let addr = address(0, tree, 3, leaf, height as u32, index >> 1);
            root = if index & 1 == 0 {
                parent(seed, &addr, &root, &sibling)
            } else {
                parent(seed, &addr, &sibling, &root)
            };
            index >>= 1;
        }
        work[54 + phase * 16..70 + phase * 16].copy_from_slice(&root);
        if phase == 32 {
            let root = t_hash(seed, &address(0, tree, 4, leaf, 0, 0), &work[54..582]);
            work[38..54].copy_from_slice(&root);
        }
    } else {
        let layer = (phase - 33) as u8;
        let offset = 16 + 33 * 112 + (layer as usize) * 608;
        let message = node(work, 38);
        let mut digits = [0u8; 35];
        let mut checksum = 0u16;
        for i in 0..32 {
            digits[i] = (message[i / 2] >> if i % 2 == 0 { 4 } else { 0 }) & 15;
            checksum += 15 - digits[i] as u16;
        }
        checksum <<= 4;
        let c = checksum.to_be_bytes();
        digits[32] = c[0] >> 4;
        digits[33] = c[0] & 15;
        digits[34] = c[1] >> 4;
        let mut endpoints = [0u8; 560];
        for chain in 0..35 {
            let mut value = node(sig, offset + chain * 16);
            for j in digits[chain]..15 {
                value = t_hash(
                    seed,
                    &address(layer, tree, 0, leaf, chain as u32, j as u32),
                    &value,
                );
            }
            endpoints[chain * 16..chain * 16 + 16].copy_from_slice(&value);
        }
        let mut root = t_hash(seed, &address(layer, tree, 1, leaf, 0, 0), &endpoints);
        let mut index = leaf;
        for height in 1..=3 {
            let sibling = node(sig, offset + 560 + (height - 1) * 16);
            let addr = address(layer, tree, 2, 0, height as u32, index >> 1);
            root = if index & 1 == 0 {
                parent(seed, &addr, &root, &sibling)
            } else {
                parent(seed, &addr, &sibling, &root)
            };
            index >>= 1;
        }
        work[38..54].copy_from_slice(&root);
        work[34..38].copy_from_slice(&((tree & 7) as u32).to_le_bytes());
        work[26..34].copy_from_slice(&(tree >> 3).to_le_bytes());
        if layer == 21 && root != pk[16..32] {
            return Err("Invalid SLH-DSA signature");
        }
    }
    work[0] += 1;
    Ok(work[0] == 55)
}
