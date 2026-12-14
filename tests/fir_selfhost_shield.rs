use std::fs;
use std::path::PathBuf;

use judecca::fir_shield::{generate_fir_key_file, issue_fir_lease_token, load_fir_key_file};
use judecca::memory::{RegionId, RegionStore, TypedHandle, DEFAULT_MAX_OBJECTS};
use judecca::{
    compile_path, run_function_with_memory, BytecodeProgram, TraceLevel, Value, MAX_LOGICAL_HEAP,
};

const SHIELD_FUEL: u64 = 200_000_000;

// Reference implementations mirroring src/fir_shield.rs for bit-exact cross-checking.
fn ref_speck128_encrypt_block(k: [u64; 2], pt: [u64; 2]) -> [u64; 2] {
    let mut x = pt[1];
    let mut y = pt[0];
    let mut b = k[0];
    let mut a = k[1];
    for r in 0u64..32 {
        x = (x.rotate_right(8).wrapping_add(y)) ^ b;
        y = y.rotate_left(3) ^ x;
        a = (a.rotate_right(8).wrapping_add(b)) ^ r;
        b = b.rotate_left(3) ^ a;
    }
    [y, x]
}

fn ref_speck128_ctr_xor(key: [u64; 2], nonce: u64, data: &mut [u8]) {
    let mut ctr = 0u64;
    let mut pos = 0usize;
    while pos < data.len() {
        let blk = ref_speck128_encrypt_block(key, [nonce, ctr]);
        let mut ks = [0u8; 16];
        ks[..8].copy_from_slice(&blk[0].to_le_bytes());
        ks[8..].copy_from_slice(&blk[1].to_le_bytes());
        let take = (data.len() - pos).min(16);
        for i in 0..take {
            data[pos + i] ^= ks[i];
        }
        pos += take;
        ctr = ctr.wrapping_add(1);
    }
}

fn ref_speck_mac64(key: [u64; 2], fn_id: u16, data: &[u8]) -> u64 {
    let mut h0 = (fn_id as u64) ^ (data.len() as u64).wrapping_mul(0x9e37_79b9);
    let mut h1 = 0x517c_c1b7_2722_0a95u64 ^ (fn_id as u64).rotate_left(17);
    let mut pos = 0usize;
    while pos < data.len() {
        let mut b0 = 0u64;
        let mut b1 = 0u64;
        for i in 0..8 {
            if pos + i < data.len() {
                b0 |= (data[pos + i] as u64) << (i * 8);
            }
            if pos + 8 + i < data.len() {
                b1 |= (data[pos + 8 + i] as u64) << (i * 8);
            }
        }
        let blk = ref_speck128_encrypt_block(key, [h0 ^ b0, h1 ^ b1]);
        h0 = blk[0];
        h1 = blk[1];
        pos += 16;
    }
    let fin = ref_speck128_encrypt_block(key, [h0 ^ 0xdead_beef_u64, h1 ^ (data.len() as u64)]);
    fin[0] ^ fin[1]
}

fn ref_xorshift64_star(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *state = x;
    x.wrapping_mul(0x2545_f491_4f6c_dd1d)
}

fn load_shield_program() -> BytecodeProgram {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("compiler-self/fir_shield_self.jud");
    compile_path(&path).expect("compile compiler-self/fir_shield_self.jud")
}

fn call_bytes(
    prog: &BytecodeProgram,
    fn_name: &str,
    args: &[Value],
    store: &RegionStore<u8>,
) -> Vec<u8> {
    let res = run_function_with_memory(
        prog,
        fn_name,
        args,
        0,
        0,
        SHIELD_FUEL,
        TraceLevel::Off,
        &store.snapshot(),
    );
    assert!(res.error.is_none(), "{fn_name} VM error: {:?}", res.error);
    let out_raw = match res.values.first() {
        Some(Value::Bytes(raw)) => *raw,
        other => panic!("{fn_name} unexpected return value: {other:?}"),
    };
    let mem = RegionStore::from_snapshot(res.memory, DEFAULT_MAX_OBJECTS, MAX_LOGICAL_HEAP)
        .expect("restore VM memory");
    mem.as_slice(TypedHandle::<u8>::from_raw(out_raw))
        .expect("read output bytes")
        .to_vec()
}

fn call_u64(
    prog: &BytecodeProgram,
    fn_name: &str,
    args: &[Value],
    store: &RegionStore<u8>,
) -> u64 {
    let res = run_function_with_memory(
        prog,
        fn_name,
        args,
        0,
        0,
        SHIELD_FUEL,
        TraceLevel::Off,
        &store.snapshot(),
    );
    assert!(res.error.is_none(), "{fn_name} VM error: {:?}", res.error);
    match res.values.first() {
        Some(Value::U64(v)) => *v,
        other => panic!("{fn_name} unexpected return value: {other:?}"),
    }
}

fn call_word(
    prog: &BytecodeProgram,
    fn_name: &str,
    args: &[Value],
    store: &RegionStore<u8>,
) -> u8 {
    let res = run_function_with_memory(
        prog,
        fn_name,
        args,
        0,
        0,
        SHIELD_FUEL,
        TraceLevel::Off,
        &store.snapshot(),
    );
    assert!(res.error.is_none(), "{fn_name} VM error: {:?}", res.error);
    match res.values.first() {
        Some(Value::Word(w)) => *w,
        other => panic!("{fn_name} unexpected return value: {other:?}"),
    }
}

fn unpack_u64_pair(bytes: &[u8]) -> [u64; 2] {
    assert_eq!(bytes.len(), 16, "expected 16 bytes for [u64; 2]");
    [
        u64::from_le_bytes(bytes[0..8].try_into().unwrap()),
        u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
    ]
}

#[test]
fn selfhost_speck128_block_matches_rust_and_nsa_vectors() {
    let prog = load_shield_program();
    let store = RegionStore::new(RegionId(0));

    // Official NSA Speck128/128 test vector:
    // Key: 0f0e0d0c0b0a0908 0706050403020100 -> k0 = 0x0706050403020100, k1 = 0x0f0e0d0c0b0a0908
    // PT:  6c61766975716520 7469206564616d20 -> pt0 = 0x7469206564616d20, pt1 = 0x6c61766975716520
    // CT:  a65d985179783265 7860fedf5c570d18 -> ct0 = 0x7860fedf5c570d18, ct1 = 0xa65d985179783265
    let nsa_k = [0x0706_0504_0302_0100u64, 0x0f0e_0d0c_0b0a_0908u64];
    let nsa_pt = [0x7469_2065_6461_6d20u64, 0x6c61_7669_7571_6520u64];
    let nsa_ct_expected = [0x7860_fedf_5c57_0d18u64, 0xa65d_9851_7978_3265u64];

    let nsa_out = call_bytes(
        &prog,
        "speck128_encrypt_block",
        &[
            Value::U64(nsa_k[0]),
            Value::U64(nsa_k[1]),
            Value::U64(nsa_pt[0]),
            Value::U64(nsa_pt[1]),
        ],
        &store,
    );
    let nsa_ct = unpack_u64_pair(&nsa_out);
    assert_eq!(nsa_ct, nsa_ct_expected, "NSA Speck128/128 vector mismatch");
    assert_eq!(nsa_ct, ref_speck128_encrypt_block(nsa_k, nsa_pt));

    // Additional edge-case and high-bit vectors cross-checked against Rust reference.
    let cases = [
        ([0u64, 0u64], [0u64, 0u64]),
        ([u64::MAX, u64::MAX], [u64::MAX, u64::MAX]),
        (
            [0x0123_4567_89ab_cdef, 0xfedc_ba98_7654_3210],
            [0x4649_5232_0000_0001, 0xdead_beef_cafe_babe],
        ),
        (
            [0x8000_0000_0000_0001, 0x5555_aaaa_3333_cccc],
            [0x1122_3344_5566_7788, 0x99aa_bbcc_ddee_ff00],
        ),
    ];
    for (k, pt) in cases {
        let out = call_bytes(
            &prog,
            "speck128_encrypt_block",
            &[
                Value::U64(k[0]),
                Value::U64(k[1]),
                Value::U64(pt[0]),
                Value::U64(pt[1]),
            ],
            &store,
        );
        let got = unpack_u64_pair(&out);
        let expected = ref_speck128_encrypt_block(k, pt);
        assert_eq!(got, expected, "Speck128/128 mismatch for k={k:x?} pt={pt:x?}");
    }
}

#[test]
fn selfhost_speck128_ctr_roundtrip_and_mac64_tamper_detection() {
    let prog = load_shield_program();
    let key = [0x9e37_79b9_7f4a_7c15u64, 0xbf58_476d_1ce4_e5b9u64];
    let nonce = 0x1357_9bdf_2468_ace0u64;

    let lengths = [0usize, 1, 7, 8, 15, 16, 17, 31, 32, 33, 44, 100, 257];
    for (idx, &len) in lengths.iter().enumerate() {
        let plain: Vec<u8> = (0..len)
            .map(|i| ((i * 73 + idx * 19 + 11) & 0xff) as u8)
            .collect();

        // 1. Encrypt with self-hosted Speck128-CTR and compare byte-for-byte with Rust reference.
        let mut store = RegionStore::new(RegionId(0));
        let h_plain = store.alloc(plain.clone()).expect("alloc plain");
        let ct = call_bytes(
            &prog,
            "speck128_ctr_xor",
            &[
                Value::U64(key[0]),
                Value::U64(key[1]),
                Value::U64(nonce),
                Value::Bytes(h_plain.raw()),
            ],
            &store,
        );
        let mut ref_ct = plain.clone();
        ref_speck128_ctr_xor(key, nonce, &mut ref_ct);
        assert_eq!(ct, ref_ct, "CTR ciphertext mismatch at len={len}");

        // 2. Decrypt ciphertext -> lossless roundtrip.
        let mut store_dec = RegionStore::new(RegionId(0));
        let h_ct = store_dec.alloc(ct.clone()).expect("alloc ct");
        let rt = call_bytes(
            &prog,
            "speck128_ctr_xor",
            &[
                Value::U64(key[0]),
                Value::U64(key[1]),
                Value::U64(nonce),
                Value::Bytes(h_ct.raw()),
            ],
            &store_dec,
        );
        assert_eq!(rt, plain, "CTR roundtrip mismatch at len={len}");

        // 3. MAC64 must match Rust reference bit-for-bit.
        let fn_id = match idx % 4 {
            0 => 0u16,
            1 => 1u16,
            2 => 0x4c31u16,
            _ => 0xffffu16,
        };
        let mac = call_u64(
            &prog,
            "speck128_mac64",
            &[
                Value::U64(key[0]),
                Value::U64(key[1]),
                Value::U16(fn_id),
                Value::Bytes(h_plain.raw()),
            ],
            &store,
        );
        let ref_mac = ref_speck_mac64(key, fn_id, &plain);
        assert_eq!(mac, ref_mac, "MAC64 mismatch at len={len}, fn_id={fn_id:#x}");

        // 4. 1-byte tamper detection (first, middle, and last byte).
        if len > 0 {
            let probe_positions = [0usize, len / 2, len - 1];
            for pos in probe_positions {
                let mut tampered = plain.clone();
                tampered[pos] ^= 0x01;
                let mut store_t = RegionStore::new(RegionId(0));
                let h_t = store_t.alloc(tampered).expect("alloc tampered");
                let tampered_mac = call_u64(
                    &prog,
                    "speck128_mac64",
                    &[
                        Value::U64(key[0]),
                        Value::U64(key[1]),
                        Value::U16(fn_id),
                        Value::Bytes(h_t.raw()),
                    ],
                    &store_t,
                );
                assert_ne!(
                    tampered_mac, mac,
                    "MAC64 failed to detect 1-bit tamper at len={len} pos={pos}"
                );
            }
        }
    }
}

#[test]
fn selfhost_4share_key_split_and_46_handler_isa_bijection() {
    let prog = load_shield_program();

    // 1. 4-share algebraic key split and reconstruction.
    let key_cases = [
        ([0x0123_4567_89ab_cdefu64, 0xfedc_ba98_7654_3210u64], 0u64),
        ([0u64, 0u64], 0xdead_beef_1234_5678u64),
        ([u64::MAX, 0x8000_0000_0000_0001u64], u64::MAX),
        ([0x4649_5232_5348_4945u64, 0x4c44_5f53_454c_4631u64], 42u64),
    ];

    for (key, seed) in key_cases {
        let store = RegionStore::new(RegionId(0));
        let shares = call_bytes(
            &prog,
            "fir_split_key_4shares",
            &[Value::U64(key[0]), Value::U64(key[1]), Value::U64(seed)],
            &store,
        );
        assert_eq!(shares.len(), 72, "4-share bundle must be 72 bytes");

        // Verify odd_mul is odd and algebra matches src/fir_shield.rs.
        let odd_mul = u64::from_le_bytes(shares[64..72].try_into().unwrap());
        assert_eq!(odd_mul & 1, 1, "odd_mul must be odd");

        let mut store_r = RegionStore::new(RegionId(0));
        let h_shares = store_r.alloc(shares.clone()).expect("alloc shares");
        let rec = call_bytes(
            &prog,
            "fir_reconstruct_key_4shares",
            &[Value::Bytes(h_shares.raw())],
            &store_r,
        );
        assert_eq!(
            unpack_u64_pair(&rec),
            key,
            "4-share key reconstruction mismatch"
        );

        // Corrupting a single share byte must alter the reconstructed key.
        let mut bad_shares = shares.clone();
        bad_shares[17] ^= 0x80;
        let mut store_bad = RegionStore::new(RegionId(0));
        let h_bad = store_bad.alloc(bad_shares).expect("alloc bad shares");
        let bad_rec = call_bytes(
            &prog,
            "fir_reconstruct_key_4shares",
            &[Value::Bytes(h_bad.raw())],
            &store_bad,
        );
        assert_ne!(unpack_u64_pair(&bad_rec), key);
    }

    // Malformed share buffer length must fail closed with empty output.
    let mut store_short = RegionStore::new(RegionId(0));
    let h_short = store_short.alloc(vec![0u8; 71]).expect("alloc short");
    let short_rec = call_bytes(
        &prog,
        "fir_reconstruct_key_4shares",
        &[Value::Bytes(h_short.raw())],
        &store_short,
    );
    assert!(short_rec.is_empty(), "short share bundle must return empty");

    // 2. 46-handler homophone ISA shuffle (23x2) and bijection verification.
    let isa_seeds = [0u64, 1, 42, 0x2545_f491_4f6c_dd1d, u64::MAX];
    for seed in isa_seeds {
        let store = RegionStore::new(RegionId(0));
        let perm = call_bytes(&prog, "fir_isa_shuffle_46", &[Value::U64(seed)], &store);
        assert_eq!(perm.len(), 46, "ISA shuffle must produce 46 handlers");

        // Compare element-for-element with Rust xorshift64* Fisher-Yates reference.
        let mut ref_perm: Vec<u8> = (0u8..46u8).collect();
        let mut st = seed | 1;
        for i in (1..46).rev() {
            let j = (ref_xorshift64_star(&mut st) as usize) % (i + 1);
            ref_perm.swap(i, j);
        }
        assert_eq!(perm, ref_perm, "ISA shuffle diverged from Rust xorshift64* for seed={seed}");

        // Verify bijection in both Rust and pure JUDECCA.
        let mut seen = [false; 46];
        for &b in &perm {
            assert!(b < 46, "handler index out of range: {b}");
            assert!(!seen[b as usize], "duplicate handler index: {b}");
            seen[b as usize] = true;
        }
        assert!(seen.iter().all(|&s| s));

        let mut store_v = RegionStore::new(RegionId(0));
        let h_perm = store_v.alloc(perm.clone()).expect("alloc perm");
        let ok = call_word(
            &prog,
            "fir_isa_verify_bijection_46",
            &[Value::Bytes(h_perm.raw())],
            &store_v,
        );
        assert_eq!(ok, 1, "valid 46-handler bijection rejected");
    }

    // Duplicate entry must be rejected by fir_isa_verify_bijection_46.
    let mut dup_perm: Vec<u8> = (0u8..46u8).collect();
    dup_perm[10] = dup_perm[3];
    let mut store_dup = RegionStore::new(RegionId(0));
    let h_dup = store_dup.alloc(dup_perm).expect("alloc dup_perm");
    assert_eq!(
        call_word(
            &prog,
            "fir_isa_verify_bijection_46",
            &[Value::Bytes(h_dup.raw())],
            &store_dup
        ),
        0,
        "duplicate handler table must be rejected"
    );
}

#[test]
fn selfhost_firl_lease_verify_valid_expired_tampered_and_unmask() {
    let prog = load_shield_program();
    let tmp_dir = std::env::temp_dir().join(format!(
        "judecca_fir_selfhost_lease_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).expect("create temp dir");
    let key_path = tmp_dir.join("fir_selfhost.key");

    generate_fir_key_file(&key_path).expect("generate FIR key file");
    let (server_share, mask_k, auth_k) = load_fir_key_file(&key_path).expect("load FIR key file");

    let expires_at = 1_800_000_000u64;
    let valid_token =
        issue_fir_lease_token(&key_path, expires_at).expect("issue valid FIRL lease token");
    assert_eq!(valid_token.len(), 93);
    assert!(valid_token.starts_with("FIRL:"));

    // 1. Valid token before expiry (now < expires_at) -> PASS + exact server_share unmask.
    let mut store_ok = RegionStore::new(RegionId(0));
    let h_ok = store_ok
        .alloc(valid_token.as_bytes().to_vec())
        .expect("alloc valid token");
    assert_eq!(
        call_word(
            &prog,
            "firl_verify_lease",
            &[
                Value::Bytes(h_ok.raw()),
                Value::U64(auth_k[0]),
                Value::U64(auth_k[1]),
                Value::U64(expires_at - 60),
            ],
            &store_ok,
        ),
        1,
        "valid FIRL token must pass"
    );
    assert_eq!(
        call_word(
            &prog,
            "firl_verify_lease_code",
            &[
                Value::Bytes(h_ok.raw()),
                Value::U64(auth_k[0]),
                Value::U64(auth_k[1]),
                Value::U64(expires_at),
            ],
            &store_ok,
        ),
        0,
        "token at exact expires_at boundary must pass"
    );
    let unmasked = call_bytes(
        &prog,
        "firl_unmask_share",
        &[
            Value::Bytes(h_ok.raw()),
            Value::U64(mask_k[0]),
            Value::U64(mask_k[1]),
            Value::U64(auth_k[0]),
            Value::U64(auth_k[1]),
            Value::U64(expires_at - 60),
        ],
        &store_ok,
    );
    assert_eq!(
        unpack_u64_pair(&unmasked),
        server_share,
        "unmasked server share must match key file"
    );

    // 2. Perpetual token (expires_at = 0) -> PASS even for large now_ts.
    let perp_token = issue_fir_lease_token(&key_path, 0).expect("issue perpetual token");
    let mut store_perp = RegionStore::new(RegionId(0));
    let h_perp = store_perp
        .alloc(perp_token.as_bytes().to_vec())
        .expect("alloc perpetual token");
    assert_eq!(
        call_word(
            &prog,
            "firl_verify_lease",
            &[
                Value::Bytes(h_perp.raw()),
                Value::U64(auth_k[0]),
                Value::U64(auth_k[1]),
                Value::U64(u64::MAX - 1),
            ],
            &store_perp,
        ),
        1,
        "perpetual FIRL token (expires_at=0) must pass"
    );

    // 3. Expired token (now_ts = expires_at + 1) -> REJECT with code 3 and empty unmask.
    assert_eq!(
        call_word(
            &prog,
            "firl_verify_lease",
            &[
                Value::Bytes(h_ok.raw()),
                Value::U64(auth_k[0]),
                Value::U64(auth_k[1]),
                Value::U64(expires_at + 1),
            ],
            &store_ok,
        ),
        0,
        "expired FIRL token must be rejected"
    );
    assert_eq!(
        call_word(
            &prog,
            "firl_verify_lease_code",
            &[
                Value::Bytes(h_ok.raw()),
                Value::U64(auth_k[0]),
                Value::U64(auth_k[1]),
                Value::U64(expires_at + 1),
            ],
            &store_ok,
        ),
        3,
        "expired FIRL token must return status code 3"
    );
    let exp_unmask = call_bytes(
        &prog,
        "firl_unmask_share",
        &[
            Value::Bytes(h_ok.raw()),
            Value::U64(mask_k[0]),
            Value::U64(mask_k[1]),
            Value::U64(auth_k[0]),
            Value::U64(auth_k[1]),
            Value::U64(expires_at + 1),
        ],
        &store_ok,
    );
    assert!(exp_unmask.is_empty(), "expired token must not unmask share");

    // 4. Tampered token (flip 1 hex digit in payload and 1 hex digit in MAC tag) -> REJECT (code 2).
    for flip_idx in [15usize, 50usize, 91usize] {
        let mut tampered = valid_token.as_bytes().to_vec();
        tampered[flip_idx] = if tampered[flip_idx] == b'0' { b'1' } else { b'0' };
        let mut store_t = RegionStore::new(RegionId(0));
        let h_t = store_t.alloc(tampered).expect("alloc tampered token");
        assert_eq!(
            call_word(
                &prog,
                "firl_verify_lease",
                &[
                    Value::Bytes(h_t.raw()),
                    Value::U64(auth_k[0]),
                    Value::U64(auth_k[1]),
                    Value::U64(expires_at - 60),
                ],
                &store_t,
            ),
            0,
            "tampered token at index {flip_idx} must be rejected"
        );
        assert_eq!(
            call_word(
                &prog,
                "firl_verify_lease_code",
                &[
                    Value::Bytes(h_t.raw()),
                    Value::U64(auth_k[0]),
                    Value::U64(auth_k[1]),
                    Value::U64(expires_at - 60),
                ],
                &store_t,
            ),
            2,
            "tampered token at index {flip_idx} must fail MAC64 (code 2)"
        );
    }

    // 5. Wrong auth key -> REJECT (code 2).
    assert_eq!(
        call_word(
            &prog,
            "firl_verify_lease_code",
            &[
                Value::Bytes(h_ok.raw()),
                Value::U64(auth_k[0] ^ 1),
                Value::U64(auth_k[1]),
                Value::U64(expires_at - 60),
            ],
            &store_ok,
        ),
        2,
        "wrong auth_k must fail MAC64 (code 2)"
    );

    // 6. Malformed tokens (bad prefix, truncated, invalid hex) -> REJECT (code 1).
    let mut bad_prefix = valid_token.as_bytes().to_vec();
    bad_prefix[0] = b'X';
    let mut bad_hex = valid_token.as_bytes().to_vec();
    bad_hex[20] = b'z';
    let truncated = valid_token.as_bytes()[..92].to_vec();

    for malformed in [bad_prefix, bad_hex, truncated] {
        let mut store_m = RegionStore::new(RegionId(0));
        let h_m = store_m.alloc(malformed).expect("alloc malformed");
        assert_eq!(
            call_word(
                &prog,
                "firl_verify_lease",
                &[
                    Value::Bytes(h_m.raw()),
                    Value::U64(auth_k[0]),
                    Value::U64(auth_k[1]),
                    Value::U64(expires_at - 60),
                ],
                &store_m,
            ),
            0
        );
        assert_eq!(
            call_word(
                &prog,
                "firl_verify_lease_code",
                &[
                    Value::Bytes(h_m.raw()),
                    Value::U64(auth_k[0]),
                    Value::U64(auth_k[1]),
                    Value::U64(expires_at - 60),
                ],
                &store_m,
            ),
            1
        );
    }

    let _ = fs::remove_dir_all(&tmp_dir);
}
