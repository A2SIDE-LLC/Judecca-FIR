//! G7 Bootstrap Fixed-Point Test (B0 -> B1 -> B2 -> B3).
//!
//! Compiles the self-host native compiler (`compile_unit_symbol_object` and its
//! entire transitive callee closure across `compiler-self/*.jud`) as separate
//! ELF64 `.o` units, links them with `ld -r` into B1.o, executes B1 natively
//! to produce B2.o, executes B2 natively to produce B3.o, and verifies exact
//! byte-for-byte equality (B2 == B3, and B1 == B2) plus VM functional parity.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use judecca::memory::{LogicalHandle, RegionId, RegionStore, TypedHandle};
use judecca::native_runtime::NativeMemoryContext;
use judecca::{
    compile_path, compile_source, run_function_with_memory, TraceLevel, Value, DEFAULT_FUEL,
    MAX_LOGICAL_HEAP,
};

fn work_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "judecca_g7_{tag}_{}_{}",
        std::process::id(),
        nanos
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn sha256_hex(path: &Path) -> String {
    let out = Command::new("sha256sum")
        .arg(path)
        .output()
        .expect("sha256sum must be available");
    assert!(out.status.success(), "sha256sum failed");
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .next()
        .unwrap()
        .to_owned()
}

fn resolve_native_runtime_symbol(name: &str) -> u64 {
    use judecca::native_runtime::*;
    let addr = match name {
        "judecca_native_last_error" => judecca_native_last_error as *const () as usize,
        "judecca_native_output" => judecca_native_output as *const () as usize,
        "judecca_native_bytes_new" => judecca_native_bytes_new as *const () as usize,
        "judecca_native_bytes_len" => judecca_native_bytes_len as *const () as usize,
        "judecca_native_bytes_len_u16" => judecca_native_bytes_len_u16 as *const () as usize,
        "judecca_native_bytes_get" => judecca_native_bytes_get as *const () as usize,
        "judecca_native_bytes_set" => judecca_native_bytes_set as *const () as usize,
        "judecca_native_bytes_free" => judecca_native_bytes_free as *const () as usize,
        "judecca_native_array_new" => judecca_native_array_new as *const () as usize,
        "judecca_native_array_len" => judecca_native_array_len as *const () as usize,
        "judecca_native_array_get" => judecca_native_array_get as *const () as usize,
        "judecca_native_array_set" => judecca_native_array_set as *const () as usize,
        "judecca_native_array_free" => judecca_native_array_free as *const () as usize,
        "judecca_native_array_u16_new" => judecca_native_array_u16_new as *const () as usize,
        "judecca_native_array_u16_len" => judecca_native_array_u16_len as *const () as usize,
        "judecca_native_array_u16_get" => judecca_native_array_u16_get as *const () as usize,
        "judecca_native_array_u16_set" => judecca_native_array_u16_set as *const () as usize,
        "judecca_native_array_u16_free" => judecca_native_array_u16_free as *const () as usize,
        "judecca_native_array_u32_new" => judecca_native_array_u32_new as *const () as usize,
        "judecca_native_array_u32_len" => judecca_native_array_u32_len as *const () as usize,
        "judecca_native_array_u32_get" => judecca_native_array_u32_get as *const () as usize,
        "judecca_native_array_u32_set" => judecca_native_array_u32_set as *const () as usize,
        "judecca_native_array_u32_free" => judecca_native_array_u32_free as *const () as usize,
        "judecca_native_array_u64_new" => judecca_native_array_u64_new as *const () as usize,
        "judecca_native_array_u64_len" => judecca_native_array_u64_len as *const () as usize,
        "judecca_native_array_u64_get" => judecca_native_array_u64_get as *const () as usize,
        "judecca_native_array_u64_set" => judecca_native_array_u64_set as *const () as usize,
        "judecca_native_array_u64_free" => judecca_native_array_u64_free as *const () as usize,
        "judecca_native_u16_to_bytes" => judecca_native_u16_to_bytes as *const () as usize,
        "judecca_native_u32_to_bytes" => judecca_native_u32_to_bytes as *const () as usize,
        "judecca_native_u64_to_bytes" => judecca_native_u64_to_bytes as *const () as usize,
        "judecca_native_u16_from_bytes" => judecca_native_u16_from_bytes as *const () as usize,
        "judecca_native_u32_from_bytes" => judecca_native_u32_from_bytes as *const () as usize,
        "judecca_native_u64_from_bytes" => judecca_native_u64_from_bytes as *const () as usize,
        "judecca_native_utf8_valid" => judecca_native_utf8_valid as *const () as usize,
        "judecca_native_utf8_from_bytes" => judecca_native_utf8_from_bytes as *const () as usize,
        "judecca_native_utf8_len" => judecca_native_utf8_len as *const () as usize,
        "judecca_native_utf8_byte_len" => judecca_native_utf8_byte_len as *const () as usize,
        "judecca_native_utf8_to_bytes" => judecca_native_utf8_to_bytes as *const () as usize,
        "judecca_native_utf8_free" => judecca_native_utf8_free as *const () as usize,
        other => panic!("unexpected external symbol in linked ELF object: {other}"),
    };
    addr as u64
}

fn read_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(b[off..off + 2].try_into().unwrap())
}
fn read_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}
fn read_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}
fn read_i64(b: &[u8], off: usize) -> i64 {
    i64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}
fn read_cstr(buf: &[u8], off: usize) -> &str {
    let end = buf[off..].iter().position(|&c| c == 0).unwrap();
    std::str::from_utf8(&buf[off..off + end]).unwrap()
}

struct LoadedElf {
    map_ptr: *mut u8,
    map_len: usize,
    symbols: BTreeMap<String, usize>,
}

impl LoadedElf {
    fn load(object: &[u8]) -> Self {
        assert!(object.len() >= 64 && &object[0..4] == b"\x7fELF");
        let e_shoff = read_u64(object, 40) as usize;
        let e_shentsize = read_u16(object, 58) as usize;
        let e_shnum = read_u16(object, 60) as usize;
        let e_shstrndx = read_u16(object, 62) as usize;

        let shstr_hdr = e_shoff + e_shstrndx * e_shentsize;
        let shstr_off = read_u64(object, shstr_hdr + 24) as usize;
        let shstr_sz = read_u64(object, shstr_hdr + 32) as usize;
        let shstrtab = &object[shstr_off..shstr_off + shstr_sz];

        let mut text_sec = None;
        let mut symtab_sec = None;
        let mut strtab_sec = None;
        let mut rela_text_sec = None;

        for idx in 0..e_shnum {
            let hdr = e_shoff + idx * e_shentsize;
            let name_off = read_u32(object, hdr) as usize;
            let name = read_cstr(shstrtab, name_off);
            let off = read_u64(object, hdr + 24) as usize;
            let sz = read_u64(object, hdr + 32) as usize;
            match name {
                ".text" => text_sec = Some((idx as u16, off, sz)),
                ".symtab" => symtab_sec = Some((off, sz)),
                ".strtab" => strtab_sec = Some((off, sz)),
                ".rela.text" => rela_text_sec = Some((off, sz)),
                _ => {}
            }
        }

        let (text_shndx, text_off, text_sz) = text_sec.expect("missing .text");
        let (sym_off, sym_sz) = symtab_sec.expect("missing .symtab");
        let (str_off, str_sz) = strtab_sec.expect("missing .strtab");
        let strtab = &object[str_off..str_off + str_sz];

        let mut symbols = BTreeMap::new();
        let sym_count = sym_sz / 24;
        for si in 0..sym_count {
            let s = sym_off + si * 24;
            let st_name = read_u32(object, s) as usize;
            let st_shndx = read_u16(object, s + 6);
            let st_value = read_u64(object, s + 8) as usize;
            if st_shndx == text_shndx && st_name != 0 {
                let name = read_cstr(strtab, st_name);
                if !name.is_empty() {
                    symbols.insert(name.to_owned(), st_value);
                }
            }
        }

        let mut relocs: Vec<(usize, u32, u32, i64)> = Vec::new();
        if let Some((rela_off, rela_sz)) = rela_text_sec {
            for ri in 0..(rela_sz / 24) {
                let e = rela_off + ri * 24;
                let r_offset = read_u64(object, e) as usize;
                let r_info = read_u64(object, e + 8);
                let r_addend = read_i64(object, e + 16);
                let sym_idx = (r_info >> 32) as u32;
                let r_type = (r_info & 0xffff_ffff) as u32;
                relocs.push((r_offset, sym_idx, r_type, r_addend));
            }
        }

        // Deduplicate external runtime trampolines by symbol index.
        let mut ext_tramps: BTreeMap<u32, (usize, u64)> = BTreeMap::new();
        let tramp_base = (text_sz + 15) & !15;
        for &(_, sym_idx, r_type, _) in &relocs {
            assert!(
                r_type == 4 || r_type == 2,
                "unsupported relocation type {r_type}"
            );
            let s = sym_off + (sym_idx as usize) * 24;
            let st_shndx = read_u16(object, s + 6);
            if st_shndx == 0 && !ext_tramps.contains_key(&sym_idx) {
                let st_name = read_u32(object, s) as usize;
                let name = read_cstr(strtab, st_name);
                let target = resolve_native_runtime_symbol(name);
                let off = tramp_base + ext_tramps.len() * 16;
                ext_tramps.insert(sym_idx, (off, target));
            }
        }

        let map_len = (tramp_base + ext_tramps.len() * 16 + 4095) & !4095;
        let map_len = map_len.max(4096);

        extern "C" {
            fn mmap(
                addr: *mut u8,
                length: usize,
                prot: i32,
                flags: i32,
                fd: i32,
                offset: isize,
            ) -> *mut u8;
        }
        let map_ptr = unsafe { mmap(std::ptr::null_mut(), map_len, 1 | 2 | 4, 0x22, -1, 0) };
        assert_ne!(map_ptr as isize, -1, "mmap RWX failed");

        unsafe {
            let mem = std::slice::from_raw_parts_mut(map_ptr, map_len);
            mem[..text_sz].copy_from_slice(&object[text_off..text_off + text_sz]);

            for &(off, target) in ext_tramps.values() {
                // mov rax, imm64; jmp rax
                mem[off] = 0x48;
                mem[off + 1] = 0xb8;
                mem[off + 2..off + 10].copy_from_slice(&target.to_le_bytes());
                mem[off + 10] = 0xff;
                mem[off + 11] = 0xe0;
            }

            for &(r_offset, sym_idx, _, r_addend) in &relocs {
                let s = sym_off + (sym_idx as usize) * 24;
                let st_shndx = read_u16(object, s + 6);
                let target_off: i64 = if st_shndx == 0 {
                    ext_tramps[&sym_idx].0 as i64
                } else {
                    assert_eq!(st_shndx, text_shndx, "unexpected section {st_shndx}");
                    read_u64(object, s + 8) as i64
                };
                let rel = target_off + r_addend - (r_offset as i64);
                let rel32 = i32::try_from(rel).expect("rel32 overflow");
                mem[r_offset..r_offset + 4].copy_from_slice(&rel32.to_le_bytes());
            }
        }

        Self {
            map_ptr,
            map_len,
            symbols,
        }
    }

    fn call_symbol(&self, name: &str, args: &[u64; 6], ctx: &mut NativeMemoryContext) -> (u64, u64) {
        let off = *self
            .symbols
            .get(name)
            .unwrap_or_else(|| panic!("symbol not found in loaded ELF: {name}"));
        let entry = unsafe { self.map_ptr.add(off) as u64 };
        let ctx_ptr = (ctx as *mut NativeMemoryContext) as u64;
        let rax: u64;
        let rdx: u64;
        unsafe {
            std::arch::asm!(
                "push r12",
                "sub rsp, 8",
                "mov r12, {ctx}",
                "call {entry}",
                "add rsp, 8",
                "pop r12",
                entry = in(reg) entry,
                ctx = in(reg) ctx_ptr,
                in("rdi") args[0],
                in("rsi") args[1],
                in("rdx") args[2],
                in("rcx") args[3],
                in("r8") args[4],
                in("r9") args[5],
                lateout("rax") rax,
                lateout("rdx") rdx,
                lateout("rcx") _,
                lateout("rsi") _,
                lateout("rdi") _,
                lateout("r8") _,
                lateout("r9") _,
                lateout("r10") _,
                lateout("r11") _,
                clobber_abi("C"),
            );
        }
        (rax, rdx)
    }

    fn compile_unit(&self, source: &str) -> Vec<u8> {
        let mut store = RegionStore::new(RegionId(0));
        let h = store.alloc(source.as_bytes().to_vec()).unwrap();
        let raw_h = ((h.raw().generation as u64) << 32) | (h.raw().object as u64);
        let mut ctx = NativeMemoryContext::from_snapshot(store.snapshot()).unwrap();
        let (rax, rdx) = self.call_symbol(
            "judecca_fn_compile_unit_symbol_object",
            &[raw_h, 0, 0, 0, 0, 0],
            &mut ctx,
        );
        assert_eq!(rdx, 0, "native self-host compiler trapped (rax={rax:#x})");
        let out_handle = LogicalHandle {
            region: RegionId(0),
            generation: (rax >> 32) as u32,
            object: (rax & 0xffff_ffff) as u32,
        };
        let out_store = RegionStore::from_snapshot(
            ctx.snapshot(),
            judecca::memory::DEFAULT_MAX_OBJECTS,
            MAX_LOGICAL_HEAP,
        )
        .unwrap();
        out_store
            .as_slice(TypedHandle::<u8>::from_raw(out_handle))
            .unwrap()
            .to_vec()
    }
}

impl Drop for LoadedElf {
    fn drop(&mut self) {
        extern "C" {
            fn munmap(addr: *mut u8, length: usize) -> i32;
        }
        unsafe {
            munmap(self.map_ptr, self.map_len);
        }
    }
}

fn split_module(src: &str) -> (String, Vec<(String, String)>) {
    let mut header = String::new();
    let mut fns: Vec<(String, String)> = Vec::new();
    for line in src.split_inclusive('\n') {
        if line.starts_with(':') {
            let name = line[1..].split('<').next().unwrap().to_owned();
            fns.push((name, String::new()));
        }
        if line.trim_start().starts_with("import ") {
            continue;
        }
        match fns.last_mut() {
            Some((_, body)) => body.push_str(line),
            None => header.push_str(line),
        }
    }
    (header, fns)
}

fn extern_proto(body: &str) -> String {
    let sig = body.split('{').next().unwrap().trim_end();
    format!("{sig};\n")
}

fn direct_callees(body: &str, names: &[String]) -> Vec<usize> {
    let mut out = Vec::new();
    let mut code_only = String::new();
    for line in body.lines().skip(1) {
        code_only.push_str(line.split("//").next().unwrap());
        code_only.push('\n');
    }
    for (j, n) in names.iter().enumerate() {
        let pat = format!(":{n}");
        let mut found = false;
        for (pos, _) in code_only.match_indices(&pat) {
            if pos > 0 && code_only.as_bytes()[pos - 1] == b':' {
                continue;
            }
            let after = code_only[pos + pat.len()..].chars().next().unwrap_or(' ');
            if !(after.is_ascii_alphanumeric() || after == '_' || after == '<') {
                found = true;
            }
        }
        if found {
            out.push(j);
        }
    }
    out
}

fn build_compiler_units() -> Vec<(String, String)> {
    let files = [
        "lexer",
        "parser",
        "ir",
        "optimizer",
        "dynamic",
        "codegen",
        "object",
        "bytecode",
        "compiler",
    ];
    let mut fns: Vec<(String, String)> = Vec::new();
    let mut records = String::new();
    for f in files {
        let src = std::fs::read_to_string(format!("compiler-self/{f}.jud")).unwrap();
        let (header, list) = split_module(&src);
        for l in header.split_inclusive('\n') {
            if !l.trim_start().starts_with("//") && !l.starts_with("%u8") {
                records.push_str(l);
            }
        }
        fns.extend(list);
    }
    let names: Vec<String> = fns.iter().map(|(n, _)| n.clone()).collect();
    let entry_idx = names
        .iter()
        .position(|n| n == "compile_unit_symbol_object")
        .expect("compile_unit_symbol_object must exist");

    // Transitive callee closure of `compile_unit_symbol_object`.
    let mut closure = vec![entry_idx];
    let mut k = 0;
    while k < closure.len() {
        for c in direct_callees(&fns[closure[k]].1, &names) {
            if !closure.contains(&c) {
                closure.push(c);
            }
        }
        k += 1;
    }
    closure.sort();

    let mut units = Vec::with_capacity(closure.len());
    for idx in closure {
        let (name, body) = &fns[idx];
        let mut direct = direct_callees(body, &names);
        direct.retain(|&j| j != idx);
        let mut text = format!("%u8;\n{records}");
        for &j in &direct {
            text.push_str(&extern_proto(&fns[j].1));
        }
        text.push_str(body);
        units.push((name.clone(), text));
    }
    units
}

fn link_units(dir: &Path, stage: &str, objs: &[Vec<u8>]) -> (PathBuf, Vec<u8>) {
    let mut paths = Vec::with_capacity(objs.len());
    for (i, obj) in objs.iter().enumerate() {
        let p = dir.join(format!("{stage}_{i:03}.o"));
        std::fs::write(&p, obj).unwrap();
        paths.push(p);
    }
    let out_path = dir.join(format!("{stage}.o"));
    let mut cmd = Command::new("ld");
    cmd.arg("-r");
    for p in &paths {
        cmd.arg(p);
    }
    cmd.arg("-o").arg(&out_path);
    let out = cmd.output().expect("ld -r must run");
    assert!(
        out.status.success(),
        "ld -r failed for {stage}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let bytes = std::fs::read(&out_path).unwrap();
    (out_path, bytes)
}

#[test]
fn g7_bootstrap_b0_b1_b2_b3_fixed_point() {
    let units = build_compiler_units();
    println!("G7 bootstrap units (compile_unit_symbol_object closure): {}", units.len());

    let dir = work_dir("fixed_point");

    // --- B0 -> B1 (Reference Rust VM compiling all self-host compiler units) ---
    let b0_facade = compile_path(Path::new("compiler-self/compiler.jud"))
        .expect("B0 reference compiler must compile compiler-self/compiler.jud");
    let mut b1_objs = Vec::with_capacity(units.len());
    for (name, src) in &units {
        let mut store = RegionStore::new(RegionId(0));
        let h = store.alloc(src.as_bytes().to_vec()).unwrap();
        let res = run_function_with_memory(
            &b0_facade,
            "compile_unit_symbol_object",
            &[Value::Bytes(h.raw())],
            0,
            0,
            200_000_000,
            TraceLevel::Off,
            &store.snapshot(),
        );
        assert_eq!(res.error, None, "B0 VM error on unit {name}: {:?}", res.error);
        let Value::Bytes(out_h) = res.values[0] else {
            panic!("B0 did not return bytes for {name}");
        };
        let mem = RegionStore::from_snapshot(
            res.memory,
            judecca::memory::DEFAULT_MAX_OBJECTS,
            MAX_LOGICAL_HEAP,
        )
        .unwrap();
        let obj = mem
            .as_slice(TypedHandle::<u8>::from_raw(out_h))
            .unwrap()
            .to_vec();
        assert!(!obj.is_empty(), "B0 produced empty object for unit {name}");
        b1_objs.push(obj);
    }
    let (b1_path, b1_bytes) = link_units(&dir, "B1", &b1_objs);
    let b1_hash = sha256_hex(&b1_path);
    println!("G7 B1.o: {} bytes, sha256={b1_hash}", b1_bytes.len());

    // Verify B1.o with readelf: zero warnings, zero unresolved judecca_fn_* symbols.
    let re_out = Command::new("readelf")
        .args(["-h", "-S", "-s", "-r"])
        .arg(&b1_path)
        .output()
        .expect("readelf");
    assert!(re_out.status.success());
    assert!(
        String::from_utf8_lossy(&re_out.stderr).is_empty(),
        "readelf warnings on B1.o: {}",
        String::from_utf8_lossy(&re_out.stderr)
    );
    let re_stdout = String::from_utf8_lossy(&re_out.stdout);
    assert!(
        !re_stdout.contains("UND judecca_fn_"),
        "B1.o still has unresolved user function symbols"
    );

    // --- B1 -> B2 (Native B1 compiling all self-host compiler units) ---
    let b1_native = LoadedElf::load(&b1_bytes);
    let mut b2_objs = Vec::with_capacity(units.len());
    for (name, src) in &units {
        let obj = b1_native.compile_unit(src);
        assert!(!obj.is_empty(), "B1 native produced empty object for unit {name}");
        b2_objs.push(obj);
    }
    let (b2_path, b2_bytes) = link_units(&dir, "B2", &b2_objs);
    let b2_hash = sha256_hex(&b2_path);
    println!("G7 B2.o: {} bytes, sha256={b2_hash}", b2_bytes.len());

    // --- B2 -> B3 (Native B2 compiling all self-host compiler units) ---
    let b2_native = LoadedElf::load(&b2_bytes);
    let mut b3_objs = Vec::with_capacity(units.len());
    for (name, src) in &units {
        let obj = b2_native.compile_unit(src);
        assert!(!obj.is_empty(), "B2 native produced empty object for unit {name}");
        b3_objs.push(obj);
    }
    let (b3_path, b3_bytes) = link_units(&dir, "B3", &b3_objs);
    let b3_hash = sha256_hex(&b3_path);
    println!("G7 B3.o: {} bytes, sha256={b3_hash}", b3_bytes.len());

    // --- Fixed-point verification ---
    for (i, (name, _)) in units.iter().enumerate() {
        assert_eq!(
            b1_objs[i], b2_objs[i],
            "B1 vs B2 mismatch on unit {i} ({name})"
        );
        assert_eq!(
            b2_objs[i], b3_objs[i],
            "B2 vs B3 mismatch on unit {i} ({name})"
        );
    }
    assert_eq!(b2_bytes, b3_bytes, "B2.o and B3.o must be byte-for-byte identical");
    assert_eq!(b1_bytes, b2_bytes, "B1.o and B2.o must be byte-for-byte identical");
    println!("G7 FIXED POINT VERIFIED: B1 == B2 == B3 ({} bytes, sha256={b3_hash})", b3_bytes.len());

    // --- Functional verification: B3 compiles a 2-unit user program and matches VM ---
    let b3_native = LoadedElf::load(&b3_bytes);
    let user_u1 = "%u8; :sq<x:word> -> word { x x *; };";
    let user_u2 = "%u8; :sq<x:word> -> word; :entry<a:word b:word> -> word { a :sq b :sq +; };";
    let o1 = b3_native.compile_unit(user_u1);
    let o2 = b3_native.compile_unit(user_u2);
    let (_, user_linked) = link_units(&dir, "user_b3", &[o1, o2]);
    let user_elf = LoadedElf::load(&user_linked);

    let ref_prog = compile_source(
        "%u8; :sq<x:word> -> word { x x *; }; :entry<a:word b:word> -> word { a :sq b :sq +; };",
    )
    .unwrap();
    for (a, b) in [(0u8, 0u8), (3, 4), (10, 12), (255, 1)] {
        let mut ctx = NativeMemoryContext::new();
        let (rax, rdx) = user_elf.call_symbol(
            "judecca_fn_entry",
            &[u64::from(a), u64::from(b), 0, 0, 0, 0],
            &mut ctx,
        );
        let empty = RegionStore::new(RegionId(0));
        let vm = run_function_with_memory(
            &ref_prog,
            "entry",
            &[Value::Word(a), Value::Word(b)],
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Off,
            &empty.snapshot(),
        );
        assert!(vm.error.is_none());
        assert_eq!(rdx, 0);
        assert_eq!(vec![Value::Word(rax as u8)], vm.values);
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn g7_bootstrap_full_standalone_cli_b1_b2_b3_fixed_point() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let self_dir = manifest_dir.join("compiler-self");
    let driver_c = manifest_dir.join("runtime/selfhost_driver.c");
    let dir = work_dir("standalone_cli_b1_b2_b3");

    let judecca_bin = PathBuf::from(env!("CARGO_BIN_EXE_judecca"));
    let out = Command::new(&judecca_bin)
        .args(["selfc", "bootstrap"])
        .arg(&self_dir)
        .arg(&dir)
        .arg("--driver-c")
        .arg(&driver_c)
        .output()
        .expect("run judecca selfc bootstrap");
    assert!(
        out.status.success(),
        "judecca selfc bootstrap failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    println!("{stdout}");
    assert!(stdout.contains("selfc bootstrap OK:"));

    let b1_o = dir.join("b1/compiler.o");
    let b2_o = dir.join("b2/compiler.o");
    let b3_o = dir.join("b3/compiler.o");
    let b1_exe = dir.join("B1");
    let b2_exe = dir.join("B2");
    let b3_exe = dir.join("B3");

    let b1_o_bytes = std::fs::read(&b1_o).expect("read B1.o");
    let b2_o_bytes = std::fs::read(&b2_o).expect("read B2.o");
    let b3_o_bytes = std::fs::read(&b3_o).expect("read B3.o");
    assert_eq!(b1_o_bytes, b2_o_bytes, "B1.o != B2.o");
    assert_eq!(b2_o_bytes, b3_o_bytes, "B2.o != B3.o");

    let b1_exe_bytes = std::fs::read(&b1_exe).expect("read B1");
    let b2_exe_bytes = std::fs::read(&b2_exe).expect("read B2");
    let b3_exe_bytes = std::fs::read(&b3_exe).expect("read B3");
    assert_eq!(b1_exe_bytes, b2_exe_bytes, "B1 != B2");
    assert_eq!(b2_exe_bytes, b3_exe_bytes, "B2 != B3");

    // Verify B3.o is well-formed ELF with zero warnings and zero unresolved judecca_fn_* symbols.
    let re = Command::new("readelf")
        .args(["-h", "-S", "-s", "-r"])
        .arg(&b3_o)
        .output()
        .expect("readelf B3.o");
    assert!(re.status.success(), "readelf failed");
    assert!(
        re.stderr.is_empty(),
        "readelf warnings: {}",
        String::from_utf8_lossy(&re.stderr)
    );
    let re_stdout = String::from_utf8_lossy(&re.stdout);
    assert!(
        !re_stdout.contains("UND judecca_fn_"),
        "unresolved user function symbol in B3.o"
    );

    // Functional check: standalone B3 compiles a 2-unit user program, links via ld -r + cc,
    // executes natively, and matches actual VM (`run_function_with_memory`).
    let u1_jud = dir.join("user_u1.jud");
    let u2_jud = dir.join("user_u2.jud");
    let u1_o = dir.join("user_u1.o");
    let u2_o = dir.join("user_u2.o");
    std::fs::write(&u1_jud, "%u8; :sq<x:word> -> word { x x *; };").unwrap();
    std::fs::write(
        &u2_jud,
        "%u8; :sq<x:word> -> word; :entry<a:word b:word> -> word { a :sq b :sq +; };",
    )
    .unwrap();

    for (inp, outp) in [(&u1_jud, &u1_o), (&u2_jud, &u2_o)] {
        let r = Command::new(&b3_exe)
            .arg("compile-unit")
            .arg(inp)
            .arg(outp)
            .output()
            .expect("B3 compile-unit");
        assert!(
            r.status.success(),
            "B3 compile-unit failed: {}",
            String::from_utf8_lossy(&r.stderr)
        );
    }

    let user_c = dir.join("user_driver.c");
    let user_bin = dir.join("user_bin");
    std::fs::write(
        &user_c,
        r#"#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
typedef struct { uint64_t rax; uint64_t rdx; } R;
extern R judecca_fn_entry(uint64_t a, uint64_t b);
int main(int argc, char **argv) {
    uint64_t a = strtoull(argv[1], NULL, 10);
    uint64_t b = strtoull(argv[2], NULL, 10);
    R r = judecca_fn_entry(a, b);
    printf("%llu %llu\n", (unsigned long long)r.rax, (unsigned long long)r.rdx);
    return 0;
}
"#,
    )
    .unwrap();
    let cc = Command::new("cc")
        .args(["-O0", "-o"])
        .arg(&user_bin)
        .arg(&user_c)
        .arg(&u1_o)
        .arg(&u2_o)
        .output()
        .expect("cc user_bin");
    assert!(
        cc.status.success(),
        "cc user_bin failed: {}",
        String::from_utf8_lossy(&cc.stderr)
    );

    let ref_prog = compile_source(
        "%u8; :sq<x:word> -> word { x x *; }; :entry<a:word b:word> -> word { a :sq b :sq +; };",
    )
    .unwrap();
    for (a, b) in [(0u8, 0u8), (3, 4), (10, 12), (255, 1)] {
        let run = Command::new(&user_bin)
            .args([a.to_string(), b.to_string()])
            .output()
            .expect("run user_bin");
        assert!(run.status.success());
        let parts: Vec<u64> = String::from_utf8_lossy(&run.stdout)
            .split_whitespace()
            .map(|s| s.parse::<u64>().unwrap())
            .collect();
        let empty = RegionStore::new(RegionId(0));
        let vm = run_function_with_memory(
            &ref_prog,
            "entry",
            &[Value::Word(a), Value::Word(b)],
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Off,
            &empty.snapshot(),
        );
        assert!(vm.error.is_none());
        assert_eq!(parts[1], 0);
        assert_eq!(vec![Value::Word(parts[0] as u8)], vm.values);
    }

    let _ = std::fs::remove_dir_all(&dir);
}
