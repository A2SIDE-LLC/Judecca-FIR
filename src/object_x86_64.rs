//! Minimal ELF64 relocatable-object writer for the M4 backend slice.
//!
//! The writer deliberately emits one `.text` section, a small relocation table,
//! and one defined global function symbol plus any referenced undefined symbols.
//! It does not link, load, or execute the object. Keeping the format writer
//! small makes the ELF layout and relocation contract testable before linker
//! integration.

use std::{
    path::Path,
    process::Command,
    sync::atomic::AtomicU64,
};

#[cfg(unix)]

use crate::{
    codegen_x86_64::{
        encode_for_object, MachineFunction, MachineInstr, Reg, Relocation,
        NATIVE_CONTEXT_EPOCH_REG, NATIVE_CONTEXT_STATE_REG, SYSV_INTEGER_ARGUMENT_REGS,
    },
    JudeccaError,
};

const ELF_HEADER_SIZE: usize = 64;
const ELF_SECTION_HEADER_SIZE: usize = 64;
const ET_REL: u16 = 1;
const EM_X86_64: u16 = 62;
const SHT_PROGBITS: u32 = 1;
const SHT_SYMTAB: u32 = 2;
const SHT_STRTAB: u32 = 3;
const SHT_RELA: u32 = 4;
const SHT_NOTE: u32 = 7;
const SHF_ALLOC: u64 = 2;
const SHF_EXECINSTR: u64 = 4;
const STB_LOCAL: u8 = 0;
const STB_GLOBAL: u8 = 1;
const STT_NOTYPE: u8 = 0;
const STT_FUNC: u8 = 2;

const SELFHOST_RUNTIME_C: &str = include_str!("../runtime/selfhost_driver.c");
static LINK_TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy)]
struct SectionHeader {
    name: u32,
    section_type: u32,
    flags: u64,
    address: u64,
    offset: u64,
    size: u64,
    link: u32,
    info: u32,
    address_align: u64,
    entry_size: u64,
}

/// Write one validated Machine IR function as a little-endian ELF64 ET_REL.
///
/// The resulting object has `.text`, `.rela.text`, `.symtab`, `.strtab`, and
/// `.shstrtab` sections. Internal rel32 labels are resolved before the object
/// is assembled; external calls become `R_X86_64_PLT32` relocations.
pub fn write_elf_relocatable(function: &MachineFunction) -> Result<Vec<u8>, JudeccaError> {
    if function.name.as_bytes().contains(&0)
        || function
            .external_symbols
            .iter()
            .any(|symbol| symbol.as_bytes().contains(&0))
    {
        return Err(JudeccaError::new(
            "E9001",
            "ELF symbol name cannot contain NUL characters",
            None,
        ));
    }
    if function.uses_runtime {
        return Err(JudeccaError::new(
            "E9001",
            "native runtime function cannot be emitted as a freestanding ELF object",
            None,
        ));
    }
    if function.external_symbols.iter().any(String::is_empty) {
        return Err(JudeccaError::new(
            "E9001",
            "external ELF symbol name is empty",
            None,
        ));
    }
    let encoded = encode_for_object(function)?;
    let text = encoded.bytes;

    let mut string_table = vec![0u8];
    let symbol_name = append_string(&mut string_table, &function.name);
    let external_symbol_names = function
        .external_symbols
        .iter()
        .map(|symbol| append_string(&mut string_table, symbol))
        .collect::<Vec<_>>();

    let mut section_name_table = vec![0u8];
    let text_name = append_string(&mut section_name_table, ".text");
    let rela_text_name = append_string(&mut section_name_table, ".rela.text");
    let symtab_name = append_string(&mut section_name_table, ".symtab");
    let strtab_name = append_string(&mut section_name_table, ".strtab");
    let shstrtab_name = append_string(&mut section_name_table, ".shstrtab");

    let symbol_table = make_symbol_table(symbol_name, text.len() as u64, &external_symbol_names);
    let relocation_table = make_relocation_table(&encoded.relocations);
    let mut object = vec![0u8; ELF_HEADER_SIZE];
    let text_offset = append_aligned(&mut object, 1, &text);
    let relocation_offset = append_aligned(&mut object, 8, &relocation_table);
    let symtab_offset = append_aligned(&mut object, 8, &symbol_table);
    let strtab_offset = append_aligned(&mut object, 1, &string_table);
    let shstrtab_offset = append_aligned(&mut object, 1, &section_name_table);

    let section_header_offset = align_up(object.len(), 8);
    object.resize(section_header_offset, 0);
    let section_headers = [
        SectionHeader {
            name: 0,
            section_type: 0,
            flags: 0,
            address: 0,
            offset: 0,
            size: 0,
            link: 0,
            info: 0,
            address_align: 0,
            entry_size: 0,
        },
        SectionHeader {
            name: text_name,
            section_type: SHT_PROGBITS,
            flags: SHF_ALLOC | SHF_EXECINSTR,
            address: 0,
            offset: text_offset as u64,
            size: text.len() as u64,
            link: 0,
            info: 0,
            address_align: 1,
            entry_size: 0,
        },
        SectionHeader {
            name: rela_text_name,
            section_type: SHT_RELA,
            flags: 0,
            address: 0,
            offset: relocation_offset as u64,
            size: relocation_table.len() as u64,
            link: 3,
            info: 1,
            address_align: 8,
            entry_size: 24,
        },
        SectionHeader {
            name: symtab_name,
            section_type: SHT_SYMTAB,
            flags: 0,
            address: 0,
            offset: symtab_offset as u64,
            size: symbol_table.len() as u64,
            link: 4,
            info: 1,
            address_align: 8,
            entry_size: 24,
        },
        SectionHeader {
            name: strtab_name,
            section_type: SHT_STRTAB,
            flags: 0,
            address: 0,
            offset: strtab_offset as u64,
            size: string_table.len() as u64,
            link: 0,
            info: 0,
            address_align: 1,
            entry_size: 0,
        },
        SectionHeader {
            name: shstrtab_name,
            section_type: SHT_STRTAB,
            flags: 0,
            address: 0,
            offset: shstrtab_offset as u64,
            size: section_name_table.len() as u64,
            link: 0,
            info: 0,
            address_align: 1,
            entry_size: 0,
        },
    ];
    for section in section_headers {
        append_section_header(&mut object, section);
    }

    let mut header = [0u8; ELF_HEADER_SIZE];
    header[..4].copy_from_slice(b"\x7fELF");
    header[4] = 2;
    header[5] = 1;
    header[6] = 1;
    put_u16(&mut header, 16, ET_REL);
    put_u16(&mut header, 18, EM_X86_64);
    put_u32(&mut header, 20, 1);
    put_u64(&mut header, 40, section_header_offset as u64);
    put_u16(&mut header, 52, ELF_HEADER_SIZE as u16);
    put_u16(&mut header, 58, ELF_SECTION_HEADER_SIZE as u16);
    put_u16(&mut header, 60, section_headers.len() as u16);
    put_u16(&mut header, 62, 5);
    object[..ELF_HEADER_SIZE].copy_from_slice(&header);

    Ok(object)
}

/// Build the minimal freestanding entry point used by the native smoke path.
///
/// This is deliberately narrower than JUDECCA's general native ABI: the source
/// function must be a pure `word`/`bool` scalar function with up to six System V
/// arguments and an RAX scalar result. The wrapper loads explicit byte-sized arguments,
/// converts
/// the result to Linux's process exit argument, and invokes exit through the
/// syscall instruction. It is a validation/demo path, not the general
/// JUDECCA runtime or host ABI.
pub fn make_freestanding_exit_wrapper(
    function: &MachineFunction,
    arguments: &[u8],
) -> Result<MachineFunction, JudeccaError> {
    let arguments = arguments.iter().copied().map(u64::from).collect::<Vec<_>>();
    make_freestanding_exit_wrapper_inner(function, &arguments, None)
}

/// Build a freestanding wrapper with the initial logical state in the native context ABI.
pub fn make_freestanding_exit_wrapper_with_context(
    function: &MachineFunction,
    arguments: &[u8],
    initial_state: u8,
) -> Result<MachineFunction, JudeccaError> {
    let arguments = arguments.iter().copied().map(u64::from).collect::<Vec<_>>();
    make_freestanding_exit_wrapper_inner(function, &arguments, Some(initial_state))
}

/// Build a freestanding wrapper for typed scalar values represented in
/// System V integer registers.
pub fn make_freestanding_exit_wrapper_with_values(
    function: &MachineFunction,
    arguments: &[u64],
) -> Result<MachineFunction, JudeccaError> {
    make_freestanding_exit_wrapper_inner(function, arguments, None)
}

/// Build a typed-scalar freestanding wrapper with the initial logical state.
pub fn make_freestanding_exit_wrapper_with_context_values(
    function: &MachineFunction,
    arguments: &[u64],
    initial_state: u8,
) -> Result<MachineFunction, JudeccaError> {
    make_freestanding_exit_wrapper_inner(function, arguments, Some(initial_state))
}

fn make_freestanding_exit_wrapper_inner(
    function: &MachineFunction,
    arguments: &[u64],
    initial_state: Option<u8>,
) -> Result<MachineFunction, JudeccaError> {
    function.validate_sysv()?;

    if function.uses_runtime
        || function
            .body
            .iter()
            .any(|instruction| matches!(instruction, MachineInstr::CallAbsolute { .. }))
    {
        return Err(JudeccaError::new(
            "E9001",
            "native runtime function cannot be used in freestanding ELF execution",
            None,
        ));
    }

    if function.uses_context != initial_state.is_some() {
        return Err(JudeccaError::new(
            "E9001",
            "native context function requires an initial state, while a pure function cannot take state",
            None,
        ));
    }

    if function.params.len() != arguments.len() {
        return Err(JudeccaError::new(
            "E9001",
            format!(
                "freestanding exit wrapper argument count mismatch: expected={} actual={}",
                function.params.len(),
                arguments.len()
            ),
            None,
        ));
    }
    if function.return_reg != Reg::Rax {
        return Err(JudeccaError::new(
            "E9001",
            "freestanding exit wrapper requires an RAX return value",
            None,
        ));
    }
    if !function.external_symbols.is_empty() {
        return Err(JudeccaError::new(
            "E9001",
            "freestanding exit wrapper does not support external symbols",
            None,
        ));
    }
    if function.body.is_empty()
        || !matches!(function.body.last(), Some(MachineInstr::Ret))
        || function
            .body
            .iter()
            .take(function.body.len().saturating_sub(1))
            .any(|instruction| matches!(instruction, MachineInstr::Ret))
    {
        return Err(JudeccaError::new(
            "E9001",
            "freestanding exit wrapper requires one final return instruction",
            None,
        ));
    }

    let trap_success_label = if function.reports_traps {
        let max_label = function
            .body
            .iter()
            .filter_map(|instruction| match instruction {
                MachineInstr::Label(label) => Some(*label),
                _ => None,
            })
            .max()
            .unwrap_or(0);
        Some(max_label.checked_add(1).ok_or_else(|| {
            JudeccaError::new("E9001", "too many native wrapper labels", None)
        })?)
    } else {
        None
    };
    let mut body = Vec::with_capacity(function.body.len() + arguments.len() + 10);
    if let Some(initial_state) = initial_state {
        body.push(MachineInstr::MovImm64 {
            dst: NATIVE_CONTEXT_STATE_REG,
            imm: u64::from(initial_state),
        });
        body.push(MachineInstr::MovImm64 {
            dst: NATIVE_CONTEXT_EPOCH_REG,
            imm: 0,
        });
    }
    for (register, argument) in SYSV_INTEGER_ARGUMENT_REGS
        .iter()
        .zip(arguments.iter().copied())
    {
        body.push(MachineInstr::MovImm64 {
            dst: *register,
            imm: argument,
        });
    }
    body.extend_from_slice(&function.body[..function.body.len() - 1]);
    if let Some(success_label) = trap_success_label {
        body.push(MachineInstr::CmpImm8 {
            dst: Reg::Rdx,
            imm: 0,
        });
        body.push(MachineInstr::Jcc {
            condition: crate::codegen_x86_64::Condition::Equal,
            target: success_label,
        });
        body.push(MachineInstr::MovReg {
            dst: Reg::Rdi,
            src: Reg::Rax,
        });
        body.push(MachineInstr::MovImm64 {
            dst: Reg::Rax,
            imm: 60,
        });
        body.push(MachineInstr::Syscall);
        body.push(MachineInstr::Label(success_label));
    }
    body.push(MachineInstr::MovReg {
        dst: Reg::Rdi,
        src: Reg::Rax,
    });
    body.push(MachineInstr::MovImm64 {
        dst: Reg::Rax,
        imm: 60,
    });
    body.push(MachineInstr::Syscall);

    Ok(MachineFunction::new("_start", body))
}

/// Link an already-written JUDECCA ELF object with the system `ld`.
///
/// This intentionally uses a freestanding `_start` entry and no C runtime.
/// It is a narrow Linux x86-64 integration hook, not a general linker driver:
/// callers must provide `_start`, and external symbols still need to be
/// supplied by additional objects or a future runtime link policy.
pub fn link_object_with_system_ld(
    object_path: &Path,
    executable_path: &Path,
) -> Result<(), JudeccaError> {
    let output = Command::new("ld")
        .arg("-nostdlib")
        .arg("-e")
        .arg("_start")
        .arg("-o")
        .arg(executable_path)
        .arg(object_path)
        .output()
        .map_err(|error| {
            JudeccaError::new("E9001", format!("failed to execute system ld: {}", error), None)
        })?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    Err(JudeccaError::new(
        "E9001",
        format!(
            "system ld failed to link object: {}{}",
            stdout, stderr
        ),
        None,
    ))
}

fn append_string(table: &mut Vec<u8>, value: &str) -> u32 {
    let offset = table.len() as u32;
    table.extend_from_slice(value.as_bytes());
    table.push(0);
    offset
}

fn make_symbol_table(name: u32, size: u64, external_names: &[u32]) -> Vec<u8> {
    let mut table = vec![0u8; 24];
    table.extend_from_slice(&name.to_le_bytes());
    table.push((STB_GLOBAL << 4) | STT_FUNC);
    table.push(0);
    table.extend_from_slice(&1u16.to_le_bytes());
    table.extend_from_slice(&0u64.to_le_bytes());
    table.extend_from_slice(&size.to_le_bytes());
    for external_name in external_names {
        table.extend_from_slice(&external_name.to_le_bytes());
        table.push((STB_GLOBAL << 4) | STT_NOTYPE);
        table.push(0);
        table.extend_from_slice(&0u16.to_le_bytes());
        table.extend_from_slice(&0u64.to_le_bytes());
        table.extend_from_slice(&0u64.to_le_bytes());
    }
    table
}

fn make_relocation_table(relocations: &[Relocation]) -> Vec<u8> {
    let mut table = Vec::with_capacity(relocations.len() * 24);
    for relocation in relocations {
        table.extend_from_slice(&relocation.offset.to_le_bytes());
        let symbol_index = relocation.symbol as u64 + 2;
        let info = (symbol_index << 32) | relocation.kind as u64;
        table.extend_from_slice(&info.to_le_bytes());
        table.extend_from_slice(&relocation.addend.to_le_bytes());
    }
    table
}

fn append_aligned(output: &mut Vec<u8>, alignment: usize, data: &[u8]) -> usize {
    let offset = align_up(output.len(), alignment);
    output.resize(offset, 0);
    output.extend_from_slice(data);
    offset
}

fn append_section_header(output: &mut Vec<u8>, section: SectionHeader) {
    let offset = output.len();
    output.resize(offset + ELF_SECTION_HEADER_SIZE, 0);
    put_u32(output, offset, section.name);
    put_u32(output, offset + 4, section.section_type);
    put_u64(output, offset + 8, section.flags);
    put_u64(output, offset + 16, section.address);
    put_u64(output, offset + 24, section.offset);
    put_u64(output, offset + 32, section.size);
    put_u32(output, offset + 40, section.link);
    put_u32(output, offset + 44, section.info);
    put_u64(output, offset + 48, section.address_align);
    put_u64(output, offset + 56, section.entry_size);
}

fn align_up(value: usize, alignment: usize) -> usize {
    debug_assert!(alignment.is_power_of_two());
    (value + alignment - 1) & !(alignment - 1)
}

fn put_u16(output: &mut [u8], offset: usize, value: u16) {
    output[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(output: &mut [u8], offset: usize, value: u32) {
    output[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(output: &mut [u8], offset: usize, value: u64) {
    output[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Result<u16, JudeccaError> {
    if offset + 2 > bytes.len() {
        return Err(JudeccaError::new("E4003", "truncated ELF file", None));
    }
    Ok(u16::from_le_bytes([bytes[offset], bytes[offset + 1]]))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, JudeccaError> {
    if offset + 4 > bytes.len() {
        return Err(JudeccaError::new("E4003", "truncated ELF file", None));
    }
    Ok(u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ]))
}

fn read_u64_le(bytes: &[u8], offset: usize) -> Result<u64, JudeccaError> {
    if offset + 8 > bytes.len() {
        return Err(JudeccaError::new("E4003", "truncated ELF file", None));
    }
    Ok(u64::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7],
    ]))
}

fn read_cstr(table: &[u8], offset: usize) -> &str {
    if offset >= table.len() {
        return "";
    }
    let slice = &table[offset..];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    std::str::from_utf8(&slice[..end]).unwrap_or("")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codegen_x86_64::{MachineInstr, Reg};
    use std::{fs, process::Command};

    fn read_u16(bytes: &[u8], offset: usize) -> u16 {
        u16::from_le_bytes(bytes[offset..offset + 2].try_into().unwrap())
    }

    fn read_u32(bytes: &[u8], offset: usize) -> u32 {
        u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
    }

    fn read_u64(bytes: &[u8], offset: usize) -> u64 {
        u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
    }

    fn read_i64(bytes: &[u8], offset: usize) -> i64 {
        i64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
    }

    #[test]
    fn writes_elf64_relocatable_header_and_text_section() {
        let function = MachineFunction::new(
            "add_one",
            vec![
                MachineInstr::MovReg {
                    dst: Reg::Rax,
                    src: Reg::Rdi,
                },
                MachineInstr::Ret,
            ],
        )
        .with_params(vec![Reg::Rdi]);
        let text = function.encode().unwrap();
        let object = write_elf_relocatable(&function).unwrap();

        assert_eq!(&object[..4], b"\x7fELF");
        assert_eq!(object[4], 2);
        assert_eq!(object[5], 1);
        assert_eq!(read_u16(&object, 16), ET_REL);
        assert_eq!(read_u16(&object, 18), EM_X86_64);
        assert_eq!(read_u16(&object, 60), 6);
        assert_eq!(read_u16(&object, 62), 5);

        let section_headers = read_u64(&object, 40) as usize;
        let text_header = section_headers + ELF_SECTION_HEADER_SIZE;
        let text_offset = read_u64(&object, text_header + 24) as usize;
        let text_size = read_u64(&object, text_header + 32) as usize;
        assert_eq!(text_size, text.len());
        assert_eq!(
            &object[text_offset..text_offset + text_size],
            text.as_slice()
        );
    }

    #[test]
    fn writes_global_function_symbol_and_string_tables() {
        let function = MachineFunction::new("entry", vec![MachineInstr::Ret]);
        let object = write_elf_relocatable(&function).unwrap();
        let section_headers = read_u64(&object, 40) as usize;
        let symtab_header = section_headers + 3 * ELF_SECTION_HEADER_SIZE;
        let strtab_header = section_headers + 4 * ELF_SECTION_HEADER_SIZE;
        let symtab = read_u64(&object, symtab_header + 24) as usize;
        let strtab = read_u64(&object, strtab_header + 24) as usize;

        assert_eq!(read_u32(&object, symtab + 24), 1);
        assert_eq!(object[symtab + 28], (STB_GLOBAL << 4) | STT_FUNC);
        assert_eq!(read_u16(&object, symtab + 30), 1);
        assert_eq!(read_u64(&object, symtab + 40), 1);
        assert_eq!(&object[strtab + 1..strtab + 6], b"entry");
    }

    #[test]
    fn emits_external_call_plt32_relocation_and_undefined_symbol() {
        let function = MachineFunction::new(
            "caller",
            vec![MachineInstr::CallExternal { symbol: 0 }, MachineInstr::Ret],
        )
        .with_external_symbols(vec!["puts".to_owned()]);
        assert_eq!(function.encode().unwrap_err().code, "E9001");

        let object = write_elf_relocatable(&function).unwrap();
        let section_headers = read_u64(&object, 40) as usize;
        let rela_header = section_headers + 2 * ELF_SECTION_HEADER_SIZE;
        let symtab_header = section_headers + 3 * ELF_SECTION_HEADER_SIZE;
        let strtab_header = section_headers + 4 * ELF_SECTION_HEADER_SIZE;
        let rela = read_u64(&object, rela_header + 24) as usize;
        let symtab = read_u64(&object, symtab_header + 24) as usize;
        let strtab = read_u64(&object, strtab_header + 24) as usize;

        assert_eq!(read_u64(&object, rela_header + 32), 24);
        assert_eq!(read_u64(&object, rela), 1);
        let relocation_info = read_u64(&object, rela + 8);
        assert_eq!(relocation_info >> 32, 2);
        assert_eq!(relocation_info as u32, 4);
        assert_eq!(read_i64(&object, rela + 16), -4);
        assert_eq!(read_u32(&object, symtab + 48), 8);
        assert_eq!(&object[strtab + 8..strtab + 12], b"puts");
    }

    #[test]
    fn links_and_runs_a_freestanding_start_object() {
        if Command::new("ld").arg("--version").output().is_err() {
            return;
        }
        let function = MachineFunction::new(
            "mix",
            vec![
                MachineInstr::MovReg {
                    dst: Reg::Rax,
                    src: Reg::Rdi,
                },
                MachineInstr::AddReg {
                    dst: Reg::Rax,
                    src: Reg::Rsi,
                },
                MachineInstr::MovImm64 {
                    dst: Reg::Rcx,
                    imm: 3,
                },
                MachineInstr::MulReg {
                    dst: Reg::Rax,
                    src: Reg::Rcx,
                },
                MachineInstr::AndImm32 {
                    dst: Reg::Rax,
                    imm: 0xff,
                },
                MachineInstr::Ret,
            ],
        )
        .with_params(vec![Reg::Rdi, Reg::Rsi]);
        let object_path =
            std::env::temp_dir().join(format!("judecca-link-test-{}.o", std::process::id()));
        let executable_path =
            std::env::temp_dir().join(format!("judecca-link-test-{}", std::process::id()));
        let start = make_freestanding_exit_wrapper(&function, &[4, 5]).unwrap();
        let object = write_elf_relocatable(&start).unwrap();
        fs::write(&object_path, object).unwrap();
        link_object_with_system_ld(&object_path, &executable_path).unwrap();
        let status = Command::new(&executable_path).status().unwrap();
        assert_eq!(status.code(), Some(27));
        let _ = fs::remove_file(object_path);
        let _ = fs::remove_file(executable_path);
    }

    #[test]
    fn preserves_machine_encoder_errors() {
        let function = MachineFunction::new("", vec![MachineInstr::Ret]);
        let error = write_elf_relocatable(&function).unwrap_err();
        assert_eq!(error.code, "E9001");

        let nul_name = MachineFunction::new("bad\0name", vec![MachineInstr::Ret]);
        let error = write_elf_relocatable(&nul_name).unwrap_err();
        assert_eq!(error.code, "E9001");
        let mismatch =
            MachineFunction::new("one", vec![MachineInstr::Ret]).with_params(vec![Reg::Rdi]);
        let error = make_freestanding_exit_wrapper(&mismatch, &[]).unwrap_err();
        assert_eq!(error.code, "E9001");
    }
}
