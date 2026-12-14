//! Judecca FIR — Personal Forge (`FIRF1`)
//!
//! Each user who builds Judecca FIR gets a unique compile-time 256-bit `FIR_FORGE_SEED`
//! baked into their compiler binary (`build.rs`), personalizing:
//! - Keyed Dual-Layer Ghost `.j9` (Speck128-CTR + Speck128-MAC64 in Unicode Variation Selectors)
//! - Forge-Keyed State/Epoch dialect (`--forge-state`)
//! - Per-builder `FIR2` VM ISA & key-share derivation (`FIR_FORGE_ISA_SEED`)

use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::JudeccaError;

include!(concat!(env!("OUT_DIR"), "/fir_forge_baked.rs"));

const FRG1_MAGIC: [u8; 4] = *b"FRG1";
const VS_MARKER: char = '\u{2060}'; // Word Joiner (invisible)
const VS_BASE: u32 = 0xFE00; // Variation Selectors U+FE00..=U+FE0F (16 nibbles)

#[inline]
fn speck128_round(x: &mut u64, y: &mut u64, k: u64) {
    *x = x.rotate_right(8).wrapping_add(*y) ^ k;
    *y = y.rotate_left(3) ^ *x;
}

#[inline]
fn speck128_encrypt_block(key: [u64; 2], pt: [u64; 2]) -> [u64; 2] {
    let mut k0 = key[0];
    let mut l0 = key[1];
    let mut y = pt[0];
    let mut x = pt[1];
    for i in 0u64..32 {
        speck128_round(&mut x, &mut y, k0);
        speck128_round(&mut l0, &mut k0, i);
    }
    [y, x]
}

fn derive_subkeys(seed: &[u8; 32], nonce: u64) -> ([u64; 2], [u64; 2]) {
    let k0 = u64::from_le_bytes(seed[0..8].try_into().unwrap());
    let k1 = u64::from_le_bytes(seed[8..16].try_into().unwrap());
    let k2 = u64::from_le_bytes(seed[16..24].try_into().unwrap());
    let k3 = u64::from_le_bytes(seed[24..32].try_into().unwrap());
    let mix = speck128_encrypt_block([k0, k1], [k2 ^ nonce, k3 ^ 0x9e37_79b9_7f4a_7c15]);
    let enc_key = speck128_encrypt_block(
        [mix[0] ^ k0, mix[1] ^ k2],
        [nonce ^ 0x4652_4731_454e_4301, k1.wrapping_add(k3)],
    );
    let mac_key = speck128_encrypt_block(
        [mix[1] ^ k1, mix[0] ^ k3],
        [nonce ^ 0x4652_4731_4d41_4302, k0.wrapping_add(k2)],
    );
    (enc_key, mac_key)
}

fn speck128_ctr_xor(enc_key: [u64; 2], nonce: u64, data: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; data.len()];
    let mut ctr = 0u64;
    let mut pos = 0usize;
    while pos < data.len() {
        let ks = speck128_encrypt_block(enc_key, [nonce, ctr]);
        let mut blk = [0u8; 16];
        blk[0..8].copy_from_slice(&ks[0].to_le_bytes());
        blk[8..16].copy_from_slice(&ks[1].to_le_bytes());
        let take = (data.len() - pos).min(16);
        for i in 0..take {
            out[pos + i] = data[pos + i] ^ blk[i];
        }
        pos += take;
        ctr = ctr.wrapping_add(1);
    }
    out
}

fn speck128_mac64(mac_key: [u64; 2], nonce: u64, data: &[u8]) -> u64 {
    let mut h0 = nonce ^ 0x4652_4731_4d43_3634;
    let mut h1 = (data.len() as u64).rotate_left(17) ^ 0x9e37_79b9_7f4a_7c15;
    let mut pos = 0usize;
    while pos < data.len() {
        let mut blk = [0u8; 16];
        let take = (data.len() - pos).min(16);
        blk[..take].copy_from_slice(&data[pos..pos + take]);
        let w0 = u64::from_le_bytes(blk[0..8].try_into().unwrap());
        let w1 = u64::from_le_bytes(blk[8..16].try_into().unwrap());
        let c = speck128_encrypt_block(mac_key, [h0 ^ w0, h1 ^ w1]);
        h0 = c[0];
        h1 = c[1];
        pos += 16;
    }
    let fin = speck128_encrypt_block(mac_key, [h0 ^ 0xdead_f00d_4652_4731, h1 ^ (data.len() as u64)]);
    fin[0] ^ fin[1]
}

fn os_random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        use std::io::Read;
        if f.read_exact(&mut buf).is_ok() {
            return buf;
        }
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x4652_4731_u64);
    let mut x = nanos ^ ((std::process::id() as u64) << 32) ^ FIR_FORGE_ISA_SEED;
    for chunk in buf.chunks_mut(8) {
        x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = x;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        let b = z.to_le_bytes();
        let n = chunk.len();
        chunk.copy_from_slice(&b[..n]);
    }
    buf
}

pub fn generate_forge_key_hex() -> String {
    let bytes = os_random_bytes::<32>();
    let mut s = String::with_capacity(64);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

pub fn write_forge_key_file(path: &Path) -> Result<String, JudeccaError> {
    let hex = generate_forge_key_hex();
    fs::write(path, format!("{hex}\n"))
        .map_err(|e| JudeccaError::new("E4002", format!("failed to save forge key: {e}"), None))?;
    Ok(hex)
}

fn encode_vs_payload(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2 + 2);
    out.push(VS_MARKER);
    for &b in bytes {
        let hi = (b >> 4) as u32;
        let lo = (b & 0x0f) as u32;
        out.push(char::from_u32(VS_BASE + hi).unwrap());
        out.push(char::from_u32(VS_BASE + lo).unwrap());
    }
    out.push(VS_MARKER);
    out
}

fn extract_vs_payload(source: &str) -> Option<Vec<u8>> {
    let start = source.find(VS_MARKER)?;
    let rest = &source[start + VS_MARKER.len_utf8()..];
    let end = rest.find(VS_MARKER)?;
    let inner = &rest[..end];
    let mut nibbles = Vec::new();
    for ch in inner.chars() {
        let cp = ch as u32;
        if (VS_BASE..=VS_BASE + 15).contains(&cp) {
            nibbles.push((cp - VS_BASE) as u8);
        } else {
            return None;
        }
    }
    if nibbles.len() < 48 || nibbles.len() % 2 != 0 {
        return None;
    }
    let mut bytes = Vec::with_capacity(nibbles.len() / 2);
    for pair in nibbles.chunks_exact(2) {
        bytes.push((pair[0] << 4) | pair[1]);
    }
    Some(bytes)
}

pub fn strip_vs_layer(source: &str) -> String {
    source
        .chars()
        .filter(|&ch| {
            let cp = ch as u32;
            ch != VS_MARKER && !(VS_BASE..=VS_BASE + 15).contains(&cp)
        })
        .collect()
}

/// Seal `real_source` inside `decoy_source` using a 256-bit FIR Forge seed.
///
/// - Hand-typing visible code loses the invisible Variation Selectors -> runs `decoy_source`.
/// - Copying the full file into a different builder (different seed) -> MAC fails silently -> runs `decoy_source`.
/// - Running in the matching builder -> MAC verifies -> decrypts and runs `real_source`.
pub fn seal_fir_dual_ghost_with_seed(
    real_source: &str,
    decoy_source: &str,
    seed: &[u8; 32],
) -> String {
    let nonce_bytes = os_random_bytes::<8>();
    let nonce = u64::from_le_bytes(nonce_bytes);
    let (enc_key, mac_key) = derive_subkeys(seed, nonce);
    let pt = real_source.as_bytes();
    let ct = speck128_ctr_xor(enc_key, nonce, pt);
    let tag = speck128_mac64(mac_key, nonce, &ct);

    let mut frame = Vec::with_capacity(24 + ct.len());
    frame.extend_from_slice(&FRG1_MAGIC);
    frame.extend_from_slice(&nonce.to_le_bytes());
    frame.extend_from_slice(&(ct.len() as u32).to_le_bytes());
    frame.extend_from_slice(&tag.to_le_bytes());
    frame.extend_from_slice(&ct);

    let hidden = encode_vs_payload(&frame);
    let clean_decoy = strip_vs_layer(decoy_source);
    if let Some(nl) = clean_decoy.find('\n') {
        let mut out = String::with_capacity(clean_decoy.len() + hidden.len());
        out.push_str(&clean_decoy[..nl]);
        out.push_str(&hidden);
        out.push_str(&clean_decoy[nl..]);
        out
    } else {
        format!("{clean_decoy}{hidden}")
    }
}

pub fn seal_fir_dual_ghost(real_source: &str, decoy_source: &str) -> String {
    seal_fir_dual_ghost_with_seed(real_source, decoy_source, &FIR_FORGE_SEED)
}

pub fn try_unseal_fir_dual_ghost_with_seed(source: &str, seed: &[u8; 32]) -> Option<String> {
    let frame = extract_vs_payload(source)?;
    if frame.len() < 24 || frame[0..4] != FRG1_MAGIC {
        return None;
    }
    let nonce = u64::from_le_bytes(frame[4..12].try_into().unwrap());
    let ct_len = u32::from_le_bytes(frame[12..16].try_into().unwrap()) as usize;
    let tag = u64::from_le_bytes(frame[16..24].try_into().unwrap());
    if frame.len() != 24 + ct_len {
        return None;
    }
    let ct = &frame[24..];
    let (enc_key, mac_key) = derive_subkeys(seed, nonce);
    let expected = speck128_mac64(mac_key, nonce, ct);
    // constant-time tag comparison
    if (tag ^ expected) != 0 {
        return None;
    }
    let pt = speck128_ctr_xor(enc_key, nonce, ct);
    String::from_utf8(pt).ok()
}

/// Resolve a potentially FIR-sealed source using this builder's baked `FIR_FORGE_SEED`.
/// Returns `(resolved_source, unsealed_real_layer)`.
pub fn resolve_forged_source(source: &str) -> (String, bool) {
    let portable = std::env::var("JUDECCA_PORTABLE")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    if !portable {
        if let Some(real) = try_unseal_fir_dual_ghost_with_seed(source, &FIR_FORGE_SEED) {
            return (real, true);
        }
    }
    if source.contains(VS_MARKER) {
        (strip_vs_layer(source), false)
    } else {
        (source.to_owned(), false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dual_ghost_matches_owner_and_falls_back_to_decoy_for_others() {
        let seed_a = [0x11u8; 32];
        let seed_b = [0x22u8; 32];
        let real = "%u8;\n:main 77 !;\n";
        let decoy = "%u8;\n:main 13 !;\n";

        let sealed = seal_fir_dual_ghost_with_seed(real, decoy, &seed_a);
        // Visible text (hand-typed without Variation Selectors) == decoy
        assert_eq!(strip_vs_layer(&sealed), decoy);
        // Builder A unseals real source
        assert_eq!(
            try_unseal_fir_dual_ghost_with_seed(&sealed, &seed_a).as_deref(),
            Some(real)
        );
        // Builder B fails MAC silently -> falls back to decoy
        assert_eq!(try_unseal_fir_dual_ghost_with_seed(&sealed, &seed_b), None);
    }
}
