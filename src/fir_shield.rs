//! Judecca FIR Shield v2 (`FIR2`) — Public Standalone Obfuscated Binary Builder.
//!
//! Self-contained standalone binary protection pipeline:
//! - **Speck128/128-CTR** per-function encryption + SipHash-style 64-bit MAC tag per function
//! - **On-demand per-function decryption & immediate RAM wipe** on every call/return
//! - **4-Share algebraic key reconstruction** (`(S0 + S1) ^ (S2 * odd) ^ S3`)
//! - **Shuffled function IDs + 2..=3 argument-dependent branching decoy functions**
//! - **2x Homophone opcodes (46 active opcodes) + stateful xorshift64* operand/opcode keystream**
//! - **Masked `locals[]` and `stk[]` frames** + stripped Linux ELF64 / Windows PE64 `.exe` output

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::process::Command;

use crate::{BytecodeProgram, FunctionCode, Instr, JudeccaError};

#[repr(u8)]
#[derive(Clone, Copy, Debug)]
enum FirOp {
    PushU64 = 0,
    LoadLocal = 1,
    StoreLocal = 2,
    Dup = 3,
    Drop = 4,
    Swap = 5,
    Add = 6,
    Sub = 7,
    Mul = 8,
    Div = 9,
    Mod = 10,
    BitAnd = 11,
    BitOr = 12,
    BitXor = 13,
    Cmp = 14,
    BoolNot = 15,
    BoolAnd = 16,
    BoolOr = 17,
    Output = 18,
    Jmp = 19,
    Jz = 20,
    Call = 21,
    HostCall = 22,
}
const FIR_OP_RET: usize = 23;
const FIR_TOTAL_OPS: usize = 24;
const FIR_HOMOPHONES: usize = 2;

struct FirRng(u64);
impl FirRng {
    fn from_os() -> Self {
        let mut buf = [0u8; 8];
        if let Ok(mut f) = fs::File::open("/dev/urandom") {
            use std::io::Read;
            let _ = f.read_exact(&mut buf);
        } else {
            let t = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0x1234_5678_9abc_def1);
            buf = t.to_le_bytes();
        }
        let forged = u64::from_le_bytes(buf) ^ crate::fir_forge::FIR_FORGE_ISA_SEED;
        Self(forged | 1)
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn fill(&mut self, out: &mut [u8]) {
        for b in out.iter_mut() {
            *b = (self.next_u64() >> 24) as u8;
        }
    }
    fn shuffle<T>(&mut self, slice: &mut [T]) {
        for i in (1..slice.len()).rev() {
            let j = (self.next_u64() as usize) % (i + 1);
            slice.swap(i, j);
        }
    }
}

/// Speck128/128 single 128-bit block encryption (32 rounds, ARX).
fn speck128_encrypt_block(k: [u64; 2], pt: [u64; 2]) -> [u64; 2] {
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

fn speck128_ctr_xor(key: [u64; 2], nonce: u64, data: &mut [u8]) {
    let mut ctr = 0u64;
    let mut pos = 0usize;
    while pos < data.len() {
        let blk = speck128_encrypt_block(key, [nonce, ctr]);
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

/// Keyed 64-bit ARX integrity tag (CBC-MAC over Speck128).
fn speck_mac64(key: [u64; 2], fn_id: u16, data: &[u8]) -> u64 {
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
        let blk = speck128_encrypt_block(key, [h0 ^ b0, h1 ^ b1]);
        h0 = blk[0];
        h1 = blk[1];
        pos += 16;
    }
    let fin = speck128_encrypt_block(key, [h0 ^ 0xdead_beef_u64, h1 ^ (data.len() as u64)]);
    fin[0] ^ fin[1]
}

struct FirIsa {
    op_map: [[u8; FIR_HOMOPHONES]; FIR_TOTAL_OPS],
    xs_mul: u64,
    rs_seed: u64,
    op_salt: u64,
    im_salt: u64,
    stk_salt: u64,
    loc_salt: u64,
    handler_order: Vec<(usize, usize)>,
}

impl FirIsa {
    fn random(rng: &mut FirRng) -> Self {
        let mut pool: Vec<u8> = (0u8..=255u8).collect();
        rng.shuffle(&mut pool);
        let mut op_map = [[0u8; FIR_HOMOPHONES]; FIR_TOTAL_OPS];
        for i in 0..FIR_TOTAL_OPS {
            for a in 0..FIR_HOMOPHONES {
                op_map[i][a] = pool[i * FIR_HOMOPHONES + a];
            }
        }
        let mut order = Vec::with_capacity(FIR_TOTAL_OPS * FIR_HOMOPHONES);
        for i in 0..FIR_TOTAL_OPS {
            for a in 0..FIR_HOMOPHONES {
                order.push((i, a));
            }
        }
        rng.shuffle(&mut order);
        Self {
            op_map,
            xs_mul: rng.next_u64() | 1,
            rs_seed: rng.next_u64() | 1,
            op_salt: rng.next_u64() | 1,
            im_salt: rng.next_u64() | 1,
            stk_salt: rng.next_u64() | 1,
            loc_salt: rng.next_u64() | 1,
            handler_order: order,
        }
    }

    fn xmix(&self, mut x: u64) -> u64 {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        x.wrapping_mul(self.xs_mul)
    }

    fn init_rs(&self, pcnt: u8, lcnt: u16, hret: u8) -> u64 {
        self.xmix(self.rs_seed ^ ((pcnt as u64) << 40) ^ ((lcnt as u64) << 8) ^ (hret as u64))
    }

    fn ks_step(&self, pc: u64, rs: &mut u64) -> u64 {
        let ks = self.xmix(*rs ^ self.im_salt ^ pc.wrapping_mul(self.xs_mul));
        *rs = self.xmix(*rs ^ ks ^ pc);
        ks
    }

    fn emit_op(&self, out: &mut Vec<u8>, idx: usize, rs: &mut u64) {
        let pc = out.len() as u64;
        let alias = ((*rs ^ pc ^ self.op_salt) as usize) & 1;
        let mask = (self.xmix(*rs ^ self.op_salt ^ pc.wrapping_mul(self.xs_mul)) & 0xFF) as u8;
        let enc = self.op_map[idx][alias] ^ mask;
        out.push(enc);
        *rs = self.xmix(*rs ^ ((enc as u64) << 24) ^ pc);
    }

    fn emit_u8(&self, out: &mut Vec<u8>, v: u8, rs: &mut u64) {
        let pc = out.len() as u64;
        let m = (self.ks_step(pc, rs) & 0xFF) as u8;
        out.push(v ^ m);
    }

    fn emit_u16(&self, out: &mut Vec<u8>, v: u16, rs: &mut u64) {
        let pc = out.len() as u64;
        let m = (self.ks_step(pc, rs) & 0xFFFF) as u16;
        out.extend_from_slice(&(v ^ m).to_le_bytes());
    }

    fn emit_u64(&self, out: &mut Vec<u8>, v: u64, rs: &mut u64) {
        let pc = out.len() as u64;
        let m = self.ks_step(pc, rs);
        out.extend_from_slice(&(v ^ m).to_le_bytes());
    }

    fn build_decoy_fn(&self, rng: &mut FirRng) -> Vec<u8> {
        let mut out = Vec::with_capacity(128);
        let (pcnt, lcnt, hret) = (2u8, 4u16, 1u8);
        out.push(pcnt);
        out.extend_from_slice(&lcnt.to_le_bytes());
        out.push(hret);
        let mut rs = self.init_rs(pcnt, lcnt, hret);
        let c1 = (rng.next_u64() & 0xFF) | 1;
        let c2 = (rng.next_u64() & 0xFF) | 3;

        // local[2] = (arg0 ^ c1) + (arg1 * c2) % 251
        self.emit_op(&mut out, FirOp::LoadLocal as usize, &mut rs);
        self.emit_u16(&mut out, 0, &mut rs);
        self.emit_op(&mut out, FirOp::PushU64 as usize, &mut rs);
        self.emit_u64(&mut out, c1, &mut rs);
        self.emit_op(&mut out, FirOp::BitXor as usize, &mut rs);
        self.emit_u8(&mut out, 8, &mut rs);
        self.emit_op(&mut out, FirOp::LoadLocal as usize, &mut rs);
        self.emit_u16(&mut out, 1, &mut rs);
        self.emit_op(&mut out, FirOp::PushU64 as usize, &mut rs);
        self.emit_u64(&mut out, c2, &mut rs);
        self.emit_op(&mut out, FirOp::Mul as usize, &mut rs);
        self.emit_u8(&mut out, 8, &mut rs);
        self.emit_op(&mut out, FirOp::Add as usize, &mut rs);
        self.emit_u8(&mut out, 8, &mut rs);
        self.emit_op(&mut out, FirOp::PushU64 as usize, &mut rs);
        self.emit_u64(&mut out, 251, &mut rs);
        self.emit_op(&mut out, FirOp::Mod as usize, &mut rs);
        self.emit_u8(&mut out, 8, &mut rs);
        self.emit_op(&mut out, FirOp::StoreLocal as usize, &mut rs);
        self.emit_u16(&mut out, 2, &mut rs);

        // return local[2] ^ arg0
        self.emit_op(&mut out, FirOp::LoadLocal as usize, &mut rs);
        self.emit_u16(&mut out, 2, &mut rs);
        self.emit_op(&mut out, FirOp::LoadLocal as usize, &mut rs);
        self.emit_u16(&mut out, 0, &mut rs);
        self.emit_op(&mut out, FirOp::BitXor as usize, &mut rs);
        self.emit_u8(&mut out, 8, &mut rs);
        self.emit_op(&mut out, FIR_OP_RET, &mut rs);
        out
    }
}

fn max_repeat_depth(instrs: &[Instr]) -> u16 {
    let mut best = 0u16;
    for ins in instrs {
        let d = match ins {
            Instr::Branch { then_code, else_code } => {
                max_repeat_depth(then_code).max(max_repeat_depth(else_code))
            }
            Instr::Repeat { count, body } => {
                let inner = max_repeat_depth(body);
                if *count > 2 { 1 + inner } else { inner }
            }
            _ => 0,
        };
        if d > best { best = d; }
    }
    best
}

fn compile_body(
    instrs: &[Instr],
    program: &BytecodeProgram,
    isa: &FirIsa,
    fn_map: &HashMap<String, u16>,
    width: u8,
    temp_local: u16,
    out: &mut Vec<u8>,
    rs: &mut u64,
) -> Result<(), JudeccaError> {
    for ins in instrs {
        match ins {
            Instr::PushWord(w) => {
                isa.emit_op(out, FirOp::PushU64 as usize, rs);
                isa.emit_u64(out, u64::from(*w), rs);
            }
            Instr::PushU64(v) => {
                isa.emit_op(out, FirOp::PushU64 as usize, rs);
                isa.emit_u64(out, *v, rs);
            }
            Instr::HostCall { id, argc } => {
                isa.emit_op(out, FirOp::HostCall as usize, rs);
                isa.emit_u8(out, *id, rs);
                isa.emit_u8(out, *argc, rs);
            }
            Instr::PushBool(b) => {
                isa.emit_op(out, FirOp::PushU64 as usize, rs);
                isa.emit_u64(out, u64::from(*b), rs);
            }
            Instr::Load(slot) => {
                isa.emit_op(out, FirOp::LoadLocal as usize, rs);
                isa.emit_u16(out, *slot, rs);
            }
            Instr::Store(slot) => {
                isa.emit_op(out, FirOp::StoreLocal as usize, rs);
                isa.emit_u16(out, *slot, rs);
            }
            Instr::Dup => isa.emit_op(out, FirOp::Dup as usize, rs),
            Instr::Drop => isa.emit_op(out, FirOp::Drop as usize, rs),
            Instr::Swap => isa.emit_op(out, FirOp::Swap as usize, rs),
            Instr::Binary(op) => {
                let fop = match op.as_str() {
                    "+" => FirOp::Add,
                    "-" => FirOp::Sub,
                    "*" => FirOp::Mul,
                    "/" => FirOp::Div,
                    "%" => FirOp::Mod,
                    "&" => FirOp::BitAnd,
                    "|" => FirOp::BitOr,
                    "^" => FirOp::BitXor,
                    other => {
                        return Err(JudeccaError::new("E1001", format!("unsupported FIR operation: {other}"), None))
                    }
                };
                isa.emit_op(out, fop as usize, rs);
                isa.emit_u8(out, width, rs);
            }
            Instr::FixedBinary { width: w, op } => {
                let fop = match op.as_str() {
                    "+" => FirOp::Add,
                    "-" => FirOp::Sub,
                    "*" => FirOp::Mul,
                    "/" => FirOp::Div,
                    "%" => FirOp::Mod,
                    "&" => FirOp::BitAnd,
                    "|" => FirOp::BitOr,
                    "^" => FirOp::BitXor,
                    other => {
                        return Err(JudeccaError::new("E1001", format!("unsupported FIR fixed-width operation: {other}"), None))
                    }
                };
                isa.emit_op(out, fop as usize, rs);
                isa.emit_u8(out, *w, rs);
            }
            Instr::Compare(op) | Instr::FixedCompare { op, .. } => {
                let k: u8 = match op.as_str() {
                    "=" | "==" => 0,
                    "!=" => 1,
                    "<" => 2,
                    "<=" => 3,
                    ">" => 4,
                    ">=" => 5,
                    other => {
                        return Err(JudeccaError::new("E1001", format!("unsupported FIR comparison: {other}"), None))
                    }
                };
                isa.emit_op(out, FirOp::Cmp as usize, rs);
                isa.emit_u8(out, k, rs);
            }
            Instr::BoolNot => isa.emit_op(out, FirOp::BoolNot as usize, rs),
            Instr::BoolAnd => isa.emit_op(out, FirOp::BoolAnd as usize, rs),
            Instr::BoolOr => isa.emit_op(out, FirOp::BoolOr as usize, rs),
            Instr::Output => isa.emit_op(out, FirOp::Output as usize, rs),
            Instr::Call(idx) => {
                let callee = program.functions.get(*idx as usize).ok_or_else(|| {
                    JudeccaError::new("E2002", format!("function index not found: {idx}"), None)
                })?;
                let fid = *fn_map.get(&callee.name).ok_or_else(|| {
                    JudeccaError::new("E2002", format!("missing FIR function mapping: {}", callee.name), None)
                })?;
                isa.emit_op(out, FirOp::Call as usize, rs);
                isa.emit_u16(out, fid, rs);
                isa.emit_u8(out, callee.params.len() as u8, rs);
            }
            Instr::Branch { then_code, else_code } => {
                isa.emit_op(out, FirOp::Jz as usize, rs);
                let jz_pos = out.len();
                let ks_jz_rel = isa.ks_step(jz_pos as u64, rs);
                out.extend_from_slice(&0u32.to_le_bytes());
                let ks_jz_del = isa.ks_step((jz_pos + 4) as u64, rs);
                out.extend_from_slice(&0u64.to_le_bytes());
                let rs_after_jz = *rs;
                let jz_twist = isa.xmix(rs_after_jz ^ (jz_pos as u64) ^ isa.rs_seed);

                let mut rs_then = rs_after_jz;
                compile_body(then_code, program, isa, fn_map, width, temp_local, out, &mut rs_then)?;
                isa.emit_op(out, FirOp::Jmp as usize, &mut rs_then);
                let jmp_pos = out.len();
                let ks_jmp_rel = isa.ks_step(jmp_pos as u64, &mut rs_then);
                out.extend_from_slice(&0u32.to_le_bytes());
                let ks_jmp_del = isa.ks_step((jmp_pos + 4) as u64, &mut rs_then);
                out.extend_from_slice(&0u64.to_le_bytes());
                let rs_after_jmp = rs_then;

                let else_start = out.len();
                let jz_rel = (else_start as i64 - (jz_pos as i64 + 12)) as i32;
                out[jz_pos..jz_pos + 4].copy_from_slice(&((jz_rel as u32) ^ (ks_jz_rel as u32)).to_le_bytes());
                out[jz_pos + 4..jz_pos + 12].copy_from_slice(&(jz_twist ^ ks_jz_del).to_le_bytes());

                let mut rs_else = rs_after_jz ^ jz_twist;
                compile_body(else_code, program, isa, fn_map, width, temp_local, out, &mut rs_else)?;

                let end_pos = out.len();
                let jmp_rel = (end_pos as i64 - (jmp_pos as i64 + 12)) as i32;
                let jmp_del = rs_else ^ rs_after_jmp;
                out[jmp_pos..jmp_pos + 4].copy_from_slice(&((jmp_rel as u32) ^ (ks_jmp_rel as u32)).to_le_bytes());
                out[jmp_pos + 4..jmp_pos + 12].copy_from_slice(&(jmp_del ^ ks_jmp_del).to_le_bytes());
                *rs = rs_else;
            }
            Instr::Repeat { count, body } => {
                if *count <= 2 {
                    for _ in 0..*count {
                        compile_body(body, program, isa, fn_map, width, temp_local, out, rs)?;
                    }
                } else {
                    // Emit compact counter loop using hidden local slot `temp_local`
                    isa.emit_op(out, FirOp::PushU64 as usize, rs);
                    isa.emit_u64(out, u64::from(*count), rs);
                    isa.emit_op(out, FirOp::StoreLocal as usize, rs);
                    isa.emit_u16(out, temp_local, rs);

                    let loop_start = out.len();
                    let rs_loop_start = *rs;

                    isa.emit_op(out, FirOp::LoadLocal as usize, rs);
                    isa.emit_u16(out, temp_local, rs);
                    isa.emit_op(out, FirOp::Jz as usize, rs);
                    let jz_pos = out.len();
                    let ks_jz_rel = isa.ks_step(jz_pos as u64, rs);
                    out.extend_from_slice(&0u32.to_le_bytes());
                    let ks_jz_del = isa.ks_step((jz_pos + 4) as u64, rs);
                    out.extend_from_slice(&0u64.to_le_bytes());
                    let rs_after_jz = *rs;
                    let jz_twist = isa.xmix(rs_after_jz ^ (jz_pos as u64) ^ isa.rs_seed);

                    isa.emit_op(out, FirOp::LoadLocal as usize, rs);
                    isa.emit_u16(out, temp_local, rs);
                    isa.emit_op(out, FirOp::PushU64 as usize, rs);
                    isa.emit_u64(out, 1, rs);
                    isa.emit_op(out, FirOp::Sub as usize, rs);
                    isa.emit_u8(out, 64, rs);
                    isa.emit_op(out, FirOp::StoreLocal as usize, rs);
                    isa.emit_u16(out, temp_local, rs);

                    compile_body(body, program, isa, fn_map, width, temp_local + 1, out, rs)?;

                    isa.emit_op(out, FirOp::Jmp as usize, rs);
                    let jmp_pos = out.len();
                    let ks_jmp_rel = isa.ks_step(jmp_pos as u64, rs);
                    out.extend_from_slice(&0u32.to_le_bytes());
                    let ks_jmp_del = isa.ks_step((jmp_pos + 4) as u64, rs);
                    out.extend_from_slice(&0u64.to_le_bytes());
                    let rs_after_jmp = *rs;

                    let jmp_rel = (loop_start as i64 - (jmp_pos as i64 + 12)) as i32;
                    let jmp_del = rs_loop_start ^ rs_after_jmp;
                    out[jmp_pos..jmp_pos + 4].copy_from_slice(&((jmp_rel as u32) ^ (ks_jmp_rel as u32)).to_le_bytes());
                    out[jmp_pos + 4..jmp_pos + 12].copy_from_slice(&(jmp_del ^ ks_jmp_del).to_le_bytes());

                    let loop_end = out.len();
                    let jz_rel = (loop_end as i64 - (jz_pos as i64 + 12)) as i32;
                    out[jz_pos..jz_pos + 4].copy_from_slice(&((jz_rel as u32) ^ (ks_jz_rel as u32)).to_le_bytes());
                    out[jz_pos + 4..jz_pos + 12].copy_from_slice(&(jz_twist ^ ks_jz_del).to_le_bytes());

                    *rs = rs_after_jz ^ jz_twist;
                }
            }
            other => {
                return Err(JudeccaError::new("E1001", format!("unsupported FIR instruction: {:?}", std::mem::discriminant(other)), None))
            }
        }
    }
    Ok(())
}

fn compile_fn(
    f: &FunctionCode,
    program: &BytecodeProgram,
    isa: &FirIsa,
    fn_map: &HashMap<String, u16>,
) -> Result<Vec<u8>, JudeccaError> {
    let mut out = Vec::with_capacity(64);
    let pcnt = f.params.len() as u8;
    let base_locals = (f.params.len() + f.locals.len()) as u16;
    let lcnt = base_locals + max_repeat_depth(&f.code);
    let hret = u8::from(!f.returns.is_empty());
    out.push(pcnt);
    out.extend_from_slice(&lcnt.to_le_bytes());
    out.push(hret);
    let mut rs = isa.init_rs(pcnt, lcnt, hret);
    compile_body(&f.code, program, isa, fn_map, program.word_width, base_locals, &mut out, &mut rs)?;
    isa.emit_op(&mut out, FIR_OP_RET, &mut rs);
    Ok(out)
}

fn fmt_hex_array(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 5);
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 { s.push(','); }
        if i % 16 == 0 { s.push_str("\n    "); }
        s.push_str(&format!("0x{b:02x}"));
    }
    s
}

fn emit_fir_handler(op: usize, alias: usize, with_stdlib: bool) -> String {
    match op {
        0 => {
            let dec = if alias == 0 { "raw ^ ks" } else { "(raw | ks) - (raw & ks)" };
            format!(
                "            uint64_t ks = fir_ks((uint64_t)pc, &rs, k_im, k_xm); uint64_t raw = rd64(c + pc); pc += 8;\n            stk[sp++] = ({dec}) ^ sm;"
            )
        }
        1 => "            uint64_t ks = fir_ks((uint64_t)pc, &rs, k_im, k_xm); uint16_t s = (uint16_t)(rd16(c + pc) ^ (uint16_t)ks); pc += 2;\n            stk[sp++] = (locals[s] ^ lm ^ ((uint64_t)s * k_ls)) ^ sm;".to_owned(),
        2 => "            uint64_t ks = fir_ks((uint64_t)pc, &rs, k_im, k_xm); uint16_t s = (uint16_t)(rd16(c + pc) ^ (uint16_t)ks); pc += 2;\n            locals[s] = (stk[--sp] ^ sm) ^ lm ^ ((uint64_t)s * k_ls);".to_owned(),
        3 => "            uint64_t v = stk[sp - 1]; stk[sp++] = v;".to_owned(),
        4 => "            sp--;".to_owned(),
        5 => "            uint64_t t = stk[sp - 1]; stk[sp - 1] = stk[sp - 2]; stk[sp - 2] = t;".to_owned(),
        6 => {
            let expr = if alias == 0 { "(a ^ b) + ((a & b) << 1)" } else { "(a | b) + (a & b)" };
            format!("            uint8_t w = c[pc] ^ (uint8_t)fir_ks((uint64_t)pc, &rs, k_im, k_xm); pc++; uint64_t m = wmask(w);\n            uint64_t b = (stk[--sp] ^ sm) & m, a = (stk[--sp] ^ sm) & m; stk[sp++] = (({expr}) & m) ^ sm;")
        }
        7 => {
            let expr = if alias == 0 { "a + (~b) + 1ULL" } else { "(a ^ b) - (((~a) & b) << 1)" };
            format!("            uint8_t w = c[pc] ^ (uint8_t)fir_ks((uint64_t)pc, &rs, k_im, k_xm); pc++; uint64_t m = wmask(w);\n            uint64_t b = (stk[--sp] ^ sm) & m, a = (stk[--sp] ^ sm) & m; stk[sp++] = (({expr}) & m) ^ sm;")
        }
        8 => {
            let expr = if alias == 0 { "a * b" } else { "((a | b) * b) - (((~a) & b) * b)" };
            format!("            uint8_t w = c[pc] ^ (uint8_t)fir_ks((uint64_t)pc, &rs, k_im, k_xm); pc++; uint64_t m = wmask(w);\n            uint64_t b = (stk[--sp] ^ sm) & m, a = (stk[--sp] ^ sm) & m; stk[sp++] = (({expr}) & m) ^ sm;")
        }
        9 => "            uint8_t w = c[pc] ^ (uint8_t)fir_ks((uint64_t)pc, &rs, k_im, k_xm); pc++; uint64_t m = wmask(w);\n            uint64_t b = (stk[--sp] ^ sm) & m, a = (stk[--sp] ^ sm) & m; stk[sp++] = (b ? ((a / b) & m) : 0ULL) ^ sm;".to_owned(),
        10 => "            uint8_t w = c[pc] ^ (uint8_t)fir_ks((uint64_t)pc, &rs, k_im, k_xm); pc++; uint64_t m = wmask(w);\n            uint64_t b = (stk[--sp] ^ sm) & m, a = (stk[--sp] ^ sm) & m; stk[sp++] = (b ? ((a % b) & m) : 0ULL) ^ sm;".to_owned(),
        11 => "            uint8_t w = c[pc] ^ (uint8_t)fir_ks((uint64_t)pc, &rs, k_im, k_xm); pc++; uint64_t m = wmask(w);\n            uint64_t b = (stk[--sp] ^ sm) & m, a = (stk[--sp] ^ sm) & m; stk[sp++] = ((a & b) & m) ^ sm;".to_owned(),
        12 => "            uint8_t w = c[pc] ^ (uint8_t)fir_ks((uint64_t)pc, &rs, k_im, k_xm); pc++; uint64_t m = wmask(w);\n            uint64_t b = (stk[--sp] ^ sm) & m, a = (stk[--sp] ^ sm) & m; stk[sp++] = ((a | b) & m) ^ sm;".to_owned(),
        13 => {
            let expr = if alias == 0 { "(a | b) - (a & b)" } else { "((~a) & b) | (a & (~b))" };
            format!("            uint8_t w = c[pc] ^ (uint8_t)fir_ks((uint64_t)pc, &rs, k_im, k_xm); pc++; uint64_t m = wmask(w);\n            uint64_t b = (stk[--sp] ^ sm) & m, a = (stk[--sp] ^ sm) & m; stk[sp++] = (({expr}) & m) ^ sm;")
        }
        14 => "            uint8_t k = c[pc] ^ (uint8_t)fir_ks((uint64_t)pc, &rs, k_im, k_xm); pc++;\n            uint64_t b = stk[--sp] ^ sm, a = stk[--sp] ^ sm;\n            uint64_t r = (k==0)?(a==b):(k==1)?(a!=b):(k==2)?(a<b):(k==3)?(a<=b):(k==4)?(a>b):(a>=b); stk[sp++] = r ^ sm;".to_owned(),
        15 => "            uint64_t v = stk[sp - 1] ^ sm; stk[sp - 1] = (v ? 0ULL : 1ULL) ^ sm;".to_owned(),
        16 => "            uint64_t b = stk[--sp] ^ sm, a = stk[--sp] ^ sm; stk[sp++] = ((a && b) ? 1ULL : 0ULL) ^ sm;".to_owned(),
        17 => "            uint64_t b = stk[--sp] ^ sm, a = stk[--sp] ^ sm; stk[sp++] = ((a || b) ? 1ULL : 0ULL) ^ sm;".to_owned(),
        18 => "            printf(\"%llu\\n\", (unsigned long long)((stk[--sp] ^ sm) & 0xffULL));".to_owned(),
        19 => "            uint64_t kr = fir_ks((uint64_t)pc, &rs, k_im, k_xm); int32_t rel = (int32_t)(rd32(c + pc) ^ (uint32_t)kr); pc += 4;\n            uint64_t kd = fir_ks((uint64_t)pc, &rs, k_im, k_xm); uint64_t del = rd64(c + pc) ^ kd; pc += 8;\n            rs ^= del; pc = (size_t)((int64_t)pc + rel);".to_owned(),
        20 => "            uint64_t kr = fir_ks((uint64_t)pc, &rs, k_im, k_xm); int32_t rel = (int32_t)(rd32(c + pc) ^ (uint32_t)kr); pc += 4;\n            uint64_t kd = fir_ks((uint64_t)pc, &rs, k_im, k_xm); uint64_t del = rd64(c + pc) ^ kd; pc += 8;\n            if ((stk[--sp] ^ sm) == 0) { rs ^= del; pc = (size_t)((int64_t)pc + rel); }".to_owned(),
        21 => "            uint64_t kf = fir_ks((uint64_t)pc, &rs, k_im, k_xm); uint16_t tf = (uint16_t)(rd16(c + pc) ^ (uint16_t)kf); pc += 2;\n            uint8_t ac = c[pc] ^ (uint8_t)fir_ks((uint64_t)pc, &rs, k_im, k_xm); pc++;\n            uint64_t ca[16]; for (int i = (int)ac - 1; i >= 0; i--) ca[i] = stk[--sp] ^ sm;\n            stk[sp++] = fir_exec(mk, tf, ca, ac, depth - 1) ^ sm;".to_owned(),
        22 => {
            let invoke = if with_stdlib {
                "fir_hostcall_vm(hc_id, ha[0], ha[1], ha[2], ha[3], ha[4])"
            } else {
                "(void)hc_id, (void)ha, 0ULL"
            };
            format!(
                "            uint8_t hc_id = c[pc] ^ (uint8_t)fir_ks((uint64_t)pc, &rs, k_im, k_xm); pc++;
            uint8_t ac = c[pc] ^ (uint8_t)fir_ks((uint64_t)pc, &rs, k_im, k_xm); pc++;
            uint64_t ha[5] = {{0ULL, 0ULL, 0ULL, 0ULL, 0ULL}};
            for (int i = (int)ac - 1; i >= 0; i--) {{ uint64_t v = stk[--sp] ^ sm; if (i < 5) ha[i] = v; }}
            stk[sp++] = ({invoke}) ^ sm;"
            )
        }
        23 => "            running = 0;".to_owned(),
        _ => unreachable!(),
    }
}


/// Generate a 48-byte FIR server key file (`server_share[16] || mask_k[16] || auth_k[16]`).
pub fn generate_fir_key_file(path: &Path) -> Result<(), JudeccaError> {
    let mut rng = FirRng::from_os();
    let mut raw = [0u8; 48];
    for b in &mut raw {
        *b = (rng.next_u64() >> 24) as u8;
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }
    fs::write(path, &raw)
        .map_err(|e| JudeccaError::new("E4002", format!("failed to save FIR key file: {e}"), None))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

pub fn load_fir_key_file(path: &Path) -> Result<([u64; 2], [u64; 2], [u64; 2]), JudeccaError> {
    let raw = fs::read(path)
        .map_err(|e| JudeccaError::new("E4002", format!("failed to read FIR key file: {e}"), None))?;
    if raw.len() != 48 {
        return Err(JudeccaError::new("E4003", "FIR key file must be exactly 48 bytes", None));
    }
    let rd = |o: usize| u64::from_le_bytes(raw[o..o + 8].try_into().unwrap());
    Ok(([rd(0), rd(8)], [rd(16), rd(24)], [rd(32), rd(40)]))
}

/// Issue a `FIRL:` lease token (44 bytes -> 88 hex chars) using Speck128 masking + Speck128 MAC64.
pub fn issue_fir_lease_token(key_path: &Path, expires_at: u64) -> Result<String, JudeccaError> {
    let (server_share, mask_k, auth_k) = load_fir_key_file(key_path)?;
    let mut rng = FirRng::from_os();
    let nonce = rng.next_u64();
    let pad = speck128_encrypt_block(mask_k, [nonce, expires_at]);
    let masked = [server_share[0] ^ pad[0], server_share[1] ^ pad[1]];

    let mut payload = Vec::with_capacity(44);
    payload.extend_from_slice(b"FIRL");
    payload.extend_from_slice(&expires_at.to_le_bytes());
    payload.extend_from_slice(&nonce.to_le_bytes());
    payload.extend_from_slice(&masked[0].to_le_bytes());
    payload.extend_from_slice(&masked[1].to_le_bytes());
    let tag = speck_mac64(auth_k, 0x4c31, &payload);
    payload.extend_from_slice(&tag.to_le_bytes());

    let mut hex = String::with_capacity(5 + payload.len() * 2);
    hex.push_str("FIRL:");
    for b in payload {
        hex.push_str(&format!("{b:02x}"));
    }
    Ok(hex)
}

/// Build a standalone FIR Shield v2 executable (Linux ELF or Windows PE64 `.exe`).
pub fn build_fir_shield_executable(
    program: &BytecodeProgram,
    entry_name: &str,
    arguments: &[u64],
    print_result: bool,
    target_windows: bool,
    fir_key_path: Option<&Path>,
    out_path: &Path,
) -> Result<(), JudeccaError> {
    build_fir_shield_executable_with_stdlib(
        program,
        entry_name,
        arguments,
        print_result,
        target_windows,
        fir_key_path,
        false,
        out_path,
    )
}

/// Build a standalone FIR Shield v2 executable with optional linked C99 `fir_stdlib` runtime.
pub fn build_fir_shield_executable_with_stdlib(
    program: &BytecodeProgram,
    entry_name: &str,
    arguments: &[u64],
    print_result: bool,
    target_windows: bool,
    fir_key_path: Option<&Path>,
    with_stdlib: bool,
    out_path: &Path,
) -> Result<(), JudeccaError> {
    let mut rng = FirRng::from_os();
    let isa = FirIsa::random(&mut rng);

    let real_n = program.functions.len();
    let decoy_n = 2 + (rng.next_u64() as usize % 2); // 2..=3 realistic decoys
    let total_n = real_n + decoy_n;

    let mut phys_ids: Vec<u16> = (0..total_n as u16).collect();
    rng.shuffle(&mut phys_ids);

    let mut fn_map = HashMap::new();
    for (i, f) in program.functions.iter().enumerate() {
        fn_map.insert(f.name.clone(), phys_ids[i]);
    }
    let entry_id = *fn_map.get(entry_name).ok_or_else(|| {
        JudeccaError::new("E2002", format!("entry function not found: {entry_name}"), None)
    })?;

    let lease_keys = match fir_key_path {
        Some(kp) => Some(load_fir_key_file(kp)?),
        None => None,
    };
    // Master 128-bit Speck key: if server-leased, embed ONLY `local_k = master_k ^ server_share`!
    let master_k = [rng.next_u64() | 1, rng.next_u64() | 1];
    let embedded_k = match lease_keys {
        Some((srv_share, _, _)) => [master_k[0] ^ srv_share[0], master_k[1] ^ srv_share[1]],
        None => master_k,
    };
    let odd_mul = rng.next_u64() | 1;
    let s0 = [rng.next_u64(), rng.next_u64()];
    let s1 = [rng.next_u64(), rng.next_u64()];
    let s2 = [rng.next_u64(), rng.next_u64()];
    let s3 = [
        embedded_k[0] ^ s0[0].wrapping_add(s1[0]) ^ s2[0].wrapping_mul(odd_mul),
        embedded_k[1] ^ s0[1].wrapping_add(s1[1]) ^ s2[1].wrapping_mul(odd_mul),
    ];

    // Compile all real + decoy functions and encrypt each individually with Speck128-CTR + MAC64
    let mut slot_blobs: Vec<Option<(Vec<u8>, u64, u64)>> = vec![None; total_n];
    for (i, f) in program.functions.iter().enumerate() {
        let fid = phys_ids[i];
        let mut plain = compile_fn(f, program, &isa, &fn_map)?;
        let fn_key = speck128_encrypt_block(master_k, [fid as u64, 0x4649_5232_u64]);
        let nonce = rng.next_u64();
        let mac = speck_mac64(fn_key, fid, &plain);
        speck128_ctr_xor(fn_key, nonce, &mut plain);
        slot_blobs[fid as usize] = Some((plain, nonce, mac));
    }
    for d in 0..decoy_n {
        let fid = phys_ids[real_n + d];
        let mut plain = isa.build_decoy_fn(&mut rng);
        let fn_key = speck128_encrypt_block(master_k, [fid as u64, 0x4649_5232_u64]);
        let nonce = rng.next_u64();
        let mac = speck_mac64(fn_key, fid, &plain);
        speck128_ctr_xor(fn_key, nonce, &mut plain);
        slot_blobs[fid as usize] = Some((plain, nonce, mac));
    }

    // 2-share split 6 VM constants
    let raw_c = [isa.xs_mul, isa.rs_seed, isa.op_salt, isa.im_salt, isa.stk_salt, isa.loc_salt];
    let mut c_m = [0u64; 6];
    for m in &mut c_m { *m = rng.next_u64() | 1; }

    let mut c = String::with_capacity(32768);
    c.push_str("#include <stdint.h>\n#include <stddef.h>\n#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n#include <time.h>\n\n");
    if with_stdlib {
        c.push_str("extern uint64_t fir_hostcall_vm(uint8_t id, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4);\n\n");
    }
    c.push_str(&format!(
        "static const uint64_t FIR_S0[2]={{0x{:016x}ULL,0x{:016x}ULL}};\n\
         static const uint64_t FIR_S1[2]={{0x{:016x}ULL,0x{:016x}ULL}};\n\
         static const uint64_t FIR_S2[2]={{0x{:016x}ULL,0x{:016x}ULL}};\n\
         static const uint64_t FIR_S3[2]={{0x{:016x}ULL,0x{:016x}ULL}};\n\
         static const uint64_t FIR_OM = 0x{:016x}ULL;\n",
        s0[0], s0[1], s1[0], s1[1], s2[0], s2[1], s3[0], s3[1], odd_mul
    ));
    c.push_str("static const uint64_t FIR_C1[6]={\n");
    for i in 0..6 { c.push_str(&format!("    0x{:016x}ULL,\n", raw_c[i] ^ c_m[i])); }
    c.push_str("};\nstatic const uint64_t FIR_C2[6]={\n");
    for i in 0..6 { c.push_str(&format!("    0x{:016x}ULL,\n", c_m[i])); }
    c.push_str("};\n");

    for (i, slot) in slot_blobs.iter().enumerate() {
        let (enc, _, _) = slot.as_ref().unwrap();
        c.push_str(&format!("static const uint8_t FIR_FN_{i}[{}] = {{{}}};\n", enc.len(), fmt_hex_array(enc)));
    }
    c.push_str("typedef struct { const uint8_t *enc; size_t len; uint64_t nonce; uint64_t mac; } FirSlot;\nstatic const FirSlot FIR_SLOTS[] = {\n");
    for (i, slot) in slot_blobs.iter().enumerate() {
        let (enc, nonce, mac) = slot.as_ref().unwrap();
        c.push_str(&format!("    {{ FIR_FN_{i}, {}, 0x{:016x}ULL, 0x{:016x}ULL }},\n", enc.len(), nonce, mac));
    }
    c.push_str(&format!("}};\nstatic const uint16_t FIR_SLOT_COUNT = {total_n}u;\n"));

    c.push_str(
        r#"
static void fir_wipe(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    for (size_t i = 0; i < n; i++) v[i] = 0;
}
static inline uint64_t ror64(uint64_t x, int r) { return (x >> r) | (x << (64 - r)); }
static inline uint64_t rol64(uint64_t x, int r) { return (x << r) | (x >> (64 - r)); }
static void speck128_enc(const uint64_t k[2], uint64_t in0, uint64_t in1, uint64_t out[2]) {
    uint64_t y = in0, x = in1, b = k[0], a = k[1];
    for (uint64_t r = 0; r < 32; r++) {
        x = (ror64(x, 8) + y) ^ b;
        y = rol64(y, 3) ^ x;
        a = (ror64(a, 8) + b) ^ r;
        b = rol64(b, 3) ^ a;
    }
    out[0] = y; out[1] = x;
}
static void speck_ctr(const uint64_t k[2], uint64_t nonce, uint8_t *d, size_t n) {
    uint64_t ctr = 0; size_t pos = 0;
    while (pos < n) {
        uint64_t blk[2]; speck128_enc(k, nonce, ctr, blk);
        uint8_t ks[16];
        for (int i = 0; i < 8; i++) { ks[i] = (uint8_t)(blk[0] >> (i*8)); ks[8+i] = (uint8_t)(blk[1] >> (i*8)); }
        size_t take = (n - pos < 16) ? (n - pos) : 16;
        for (size_t i = 0; i < take; i++) d[pos + i] ^= ks[i];
        pos += take; ctr++;
    }
}
static uint64_t speck_mac(const uint64_t k[2], uint16_t fid, const uint8_t *d, size_t n) {
    uint64_t h0 = (uint64_t)fid ^ ((uint64_t)n * 0x9e3779b9ULL);
    uint64_t h1 = 0x517cc1b727220a95ULL ^ rol64((uint64_t)fid, 17);
    size_t pos = 0;
    while (pos < n) {
        uint64_t b0 = 0, b1 = 0;
        for (int i = 0; i < 8; i++) {
            if (pos + (size_t)i < n) b0 |= ((uint64_t)d[pos + i]) << (i*8);
            if (pos + 8 + (size_t)i < n) b1 |= ((uint64_t)d[pos + 8 + i]) << (i*8);
        }
        uint64_t blk[2]; speck128_enc(k, h0 ^ b0, h1 ^ b1, blk);
        h0 = blk[0]; h1 = blk[1]; pos += 16;
    }
    uint64_t fin[2]; speck128_enc(k, h0 ^ 0xdeadbeefULL, h1 ^ (uint64_t)n, fin);
    return fin[0] ^ fin[1];
}
static inline uint64_t fir_c(int idx) { volatile uint64_t a = FIR_C1[idx], b = FIR_C2[idx]; return a ^ b; }
static inline uint64_t fir_xmix(uint64_t x, uint64_t xm) { x ^= x >> 12; x ^= x << 25; x ^= x >> 27; return x * xm; }
static inline uint64_t fir_ks(uint64_t pc, uint64_t *rs, uint64_t im, uint64_t xm) {
    uint64_t ks = fir_xmix((*rs) ^ im ^ (pc * xm), xm);
    *rs = fir_xmix((*rs) ^ ks ^ pc, xm);
    return ks;
}
static uint16_t rd16(const uint8_t *p) { return (uint16_t)p[0] | ((uint16_t)p[1] << 8); }
static uint32_t rd32(const uint8_t *p) { return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24); }
static uint64_t rd64(const uint8_t *p) { return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32); }
static uint64_t wmask(uint8_t w) { return w == 8 ? 0xffULL : w == 16 ? 0xffffULL : w == 32 ? 0xffffffffULL : ~0ULL; }
static uint64_t G_SEQ = 0;

static uint64_t fir_exec(const uint64_t mk[2], uint16_t fid, const uint64_t *args, uint8_t argc, int depth) {
    if (fid >= FIR_SLOT_COUNT || depth <= 0) exit(2);
    const FirSlot *sl = &FIR_SLOTS[fid];
    uint8_t *c = (uint8_t *)malloc(sl->len);
    if (!c) exit(1);
    memcpy(c, sl->enc, sl->len);
    uint64_t fk[2];
    speck128_enc(mk, (uint64_t)fid, 0x46495232ULL, fk);
    speck_ctr(fk, sl->nonce, c, sl->len);
    if (speck_mac(fk, fid, c, sl->len) != sl->mac) {
        fir_wipe(fk, sizeof(fk)); fir_wipe(c, sl->len); free(c); exit(4);
    }
    fir_wipe(fk, sizeof(fk));

    uint64_t k_xm = fir_c(0), k_rs = fir_c(1), k_os = fir_c(2), k_im = fir_c(3), k_ss = fir_c(4), k_ls = fir_c(5);
    uint8_t pcnt = c[0]; uint16_t lcnt = rd16(c + 1); uint8_t has_ret = c[3];
    uint64_t locals[512], stk[1024];
    G_SEQ++;
    uint64_t sm = fir_xmix(k_ss ^ (uint64_t)(uintptr_t)c ^ (G_SEQ * k_xm), k_xm);
    uint64_t lm = fir_xmix(k_ls ^ (uint64_t)(uintptr_t)locals ^ (G_SEQ * k_ss), k_xm);
    for (uint16_t i = 0; i < lcnt; i++) {
        uint64_t v = (i < pcnt && i < argc) ? args[i] : 0ULL;
        locals[i] = v ^ lm ^ ((uint64_t)i * k_ls);
    }
    uint64_t rs = fir_xmix(k_rs ^ ((uint64_t)pcnt << 40) ^ ((uint64_t)lcnt << 8) ^ (uint64_t)has_ret, k_xm);
    size_t sp = 0, pc = 4, len = sl->len;
    int running = 1;
    while (running && pc < len) {
        uint64_t op_pc = (uint64_t)pc;
        uint8_t enc_op = c[pc++];
        uint8_t op = enc_op ^ (uint8_t)(fir_xmix(rs ^ k_os ^ (op_pc * k_xm), k_xm) & 0xffu);
        rs = fir_xmix(rs ^ ((uint64_t)enc_op << 24) ^ op_pc, k_xm);
        switch (op) {
"#,
    );

    for &(op_idx, alias) in &isa.handler_order {
        let byte_op = isa.op_map[op_idx][alias];
        c.push_str(&format!("        case 0x{byte_op:02x}: {{\n"));
        c.push_str(&emit_fir_handler(op_idx, alias, with_stdlib));
        c.push_str("\n            break;\n        }\n");
    }

    let arg_init: String = if arguments.is_empty() {
        "0ULL".to_owned()
    } else {
        arguments.iter().map(|a| format!("{a}ULL")).collect::<Vec<_>>().join(", ")
    };

    c.push_str(&format!(
        r#"        default: fir_wipe(c, len); free(c); exit(3);
        }}
    }}
    uint64_t res = (has_ret && sp > 0) ? (stk[sp - 1] ^ sm) : 0ULL;
    fir_wipe(locals, sizeof(locals));
    fir_wipe(stk, sizeof(stk));
    fir_wipe(c, len);
    free(c);
    return res;
}}

{lease_verify_c}
int main(void) {{
    uint64_t mk[2];
    for (int i = 0; i < 2; i++) {{
        volatile uint64_t a = FIR_S0[i], b = FIR_S1[i], d = FIR_S2[i], e = FIR_S3[i], om = FIR_OM;
        mk[i] = (a + b) ^ (d * om) ^ e;
    }}
    {lease_call_c}
    uint64_t init_args[] = {{ {arg_init} }};
    uint64_t ret = fir_exec(mk, {entry_id}u, init_args, {argc}u, 256);
    {print_stmt}
    fir_wipe(mk, sizeof(mk));
    return 0;
}}
"#,
        lease_verify_c = match lease_keys {
            Some((_, mk_mask, mk_auth)) => {
                let m1 = [rng.next_u64(), rng.next_u64()];
                let a1 = [rng.next_u64(), rng.next_u64()];
                format!(
                    r#"static const uint64_t FIR_MK1[2]={{0x{:016x}ULL,0x{:016x}ULL}};
static const uint64_t FIR_MK2[2]={{0x{:016x}ULL,0x{:016x}ULL}};
static const uint64_t FIR_AK1[2]={{0x{:016x}ULL,0x{:016x}ULL}};
static const uint64_t FIR_AK2[2]={{0x{:016x}ULL,0x{:016x}ULL}};
static int fir_hex_val(char ch) {{
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
}}
static int fir_apply_lease(uint64_t mk[2]) {{
    static const uint8_t ENV_M[10] = {{ 'F'^0x21,'I'^0x22,'R'^0x23,'_'^0x24,'L'^0x25,'E'^0x26,'A'^0x27,'S'^0x28,'E'^0x29,0^0x2a }};
    char ename[10];
    for (int i = 0; i < 10; i++) ename[i] = (char)(ENV_M[i] ^ (uint8_t)(0x21 + i));
    const char *tok = getenv(ename);
    fir_wipe(ename, sizeof(ename));
    if (!tok || strlen(tok) != 93 || strncmp(tok, "FIRL:", 5) != 0) return 0;
    uint8_t raw[44];
    for (int i = 0; i < 44; i++) {{
        int hi = fir_hex_val(tok[5 + i*2]), lo = fir_hex_val(tok[6 + i*2]);
        if (hi < 0 || lo < 0) return 0;
        raw[i] = (uint8_t)((hi << 4) | lo);
    }}
    volatile uint32_t _lm = 0x336699ccu;
    if ((rd32(raw) ^ _lm) != (0x4c524946u ^ 0x336699ccu)) return 0;
    uint64_t ak[2] = {{ FIR_AK1[0] ^ FIR_AK2[0], FIR_AK1[1] ^ FIR_AK2[1] }};
    uint64_t exp_tag = speck_mac(ak, 0x4c31u, raw, 36);
    fir_wipe(ak, sizeof(ak));
    uint64_t got_tag = rd64(raw + 36);
    if (exp_tag != got_tag) {{ fir_wipe(raw, sizeof(raw)); return 0; }}
    uint64_t exp_at = rd64(raw + 4);
    if (exp_at != 0 && (uint64_t)time(NULL) > exp_at) {{ fir_wipe(raw, sizeof(raw)); return 0; }}
    uint64_t nonce = rd64(raw + 12);
    uint64_t mask_k[2] = {{ FIR_MK1[0] ^ FIR_MK2[0], FIR_MK1[1] ^ FIR_MK2[1] }};
    uint64_t pad[2];
    speck128_enc(mask_k, nonce, exp_at, pad);
    fir_wipe(mask_k, sizeof(mask_k));
    mk[0] ^= rd64(raw + 20) ^ pad[0];
    mk[1] ^= rd64(raw + 28) ^ pad[1];
    fir_wipe(pad, sizeof(pad));
    fir_wipe(raw, sizeof(raw));
    return 1;
}}"#,
                    mk_mask[0] ^ m1[0], mk_mask[1] ^ m1[1], m1[0], m1[1],
                    mk_auth[0] ^ a1[0], mk_auth[1] ^ a1[1], a1[0], a1[1],
                )
            }
            None => String::new(),
        },
        lease_call_c = if lease_keys.is_some() {
            "if (!fir_apply_lease(mk)) { fir_wipe(mk, sizeof(mk)); return 5; }"
        } else {
            ""
        },
        arg_init = arg_init,
        entry_id = entry_id,
        argc = arguments.len(),
        print_stmt = if print_result {
            "printf(\"%llu\\n\", (unsigned long long)ret);"
        } else {
            "(void)ret;"
        }
    ));

    let tmp_dir = std::env::temp_dir().join(format!("judecca_fir2_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir)
        .map_err(|e| JudeccaError::new("E4002", format!("failed to create temporary directory: {e}"), None))?;
    let c_path = tmp_dir.join("fir2.c");
    fs::write(&c_path, &c)
        .map_err(|e| JudeccaError::new("E4002", format!("failed to write C source: {e}"), None))?;

    let stdlib_c_path = tmp_dir.join("fir_stdlib.c");
    if with_stdlib {
        let stdlib_src = crate::fir_stdlib::emit_fir_stdlib_c_for_current_builder();
        fs::write(&stdlib_c_path, stdlib_src)
            .map_err(|e| JudeccaError::new("E4002", format!("failed to write fir_stdlib.c: {e}"), None))?;
    }

    let cc_bin = if target_windows { "x86_64-w64-mingw32-gcc" } else { "cc" };
    let out_tmp = tmp_dir.join(if target_windows { "out.exe" } else { "out.elf" });
    let mut cc_args = vec!["-O2", "-g0", "-s"];
    if !target_windows {
        cc_args.extend_from_slice(&["-fPIE", "-pie"]);
    }
    cc_args.extend_from_slice(&["-o", out_tmp.to_str().unwrap(), c_path.to_str().unwrap()]);
    if with_stdlib {
        cc_args.push(stdlib_c_path.to_str().unwrap());
        cc_args.push("-lm");
        if target_windows {
            cc_args.push("-lws2_32");
        } else {
            cc_args.push("-ldl");
        }
    }

    let st = Command::new(cc_bin)
        .args(&cc_args)
        .output()
        .map_err(|e| JudeccaError::new("E9001", format!("failed to execute {cc_bin}: {e}"), None))?;
    if !st.status.success() {
        let _ = fs::remove_dir_all(&tmp_dir);
        return Err(JudeccaError::new(
            "E9001",
            format!("FIR2 link failed: {}", String::from_utf8_lossy(&st.stderr)),
            None,
        ));
    }
    if let Some(p) = out_path.parent() {
        if !p.as_os_str().is_empty() {
            let _ = fs::create_dir_all(p);
        }
    }
    fs::copy(&out_tmp, out_path)
        .map_err(|e| JudeccaError::new("E4002", format!("failed to copy output file: {e}"), None))?;
    let _ = fs::remove_dir_all(&tmp_dir);
    Ok(())
}
