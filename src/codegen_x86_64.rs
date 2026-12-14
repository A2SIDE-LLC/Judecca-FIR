//! x86-64 Machine IR, lowering, and instruction encoder for the native backend.
//!
//! The module owns the backend's small machine representation, lowering helpers,
//! rel32 label fixups, and System V register contract. General-purpose register
//! allocation is still intentionally limited; W^X execution and ELF emission
//! are connected through the native engine and object writer modules.

use crate::{BytecodeProgram, Effects, FunctionCode, Instr, JudeccaError, ValueType, Word};
use std::collections::{HashMap, VecDeque};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Reg {
    Rax = 0,
    Rcx = 1,
    Rdx = 2,
    Rbx = 3,
    Rsp = 4,
    Rbp = 5,
    Rsi = 6,
    Rdi = 7,
    R8 = 8,
    R9 = 9,
    R10 = 10,
    R11 = 11,
    R12 = 12,
    R13 = 13,
    R14 = 14,
    R15 = 15,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Condition {
    Equal,
    NotEqual,
    Below,
    BelowEqual,
    Above,
    AboveEqual,
}

impl Condition {
    fn opcode(self) -> u8 {
        match self {
            Self::Equal => 0x84,
            Self::NotEqual => 0x85,
            Self::Below => 0x82,
            Self::BelowEqual => 0x86,
            Self::Above => 0x87,
            Self::AboveEqual => 0x83,
        }
    }

    fn setcc_opcode(self) -> u8 {
        match self {
            Self::Equal => 0x94,
            Self::NotEqual => 0x95,
            Self::Below => 0x92,
            Self::BelowEqual => 0x96,
            Self::Above => 0x97,
            Self::AboveEqual => 0x93,
        }
    }

    pub(crate) fn cmov_opcode(self) -> u8 {
        match self {
            Self::Equal => 0x44,
            Self::NotEqual => 0x45,
            Self::Below => 0x42,
            Self::BelowEqual => 0x46,
            Self::Above => 0x47,
            Self::AboveEqual => 0x43,
        }
    }

    pub fn invert(self) -> Self {
        match self {
            Self::Equal => Self::NotEqual,
            Self::NotEqual => Self::Equal,
            Self::Below => Self::AboveEqual,
            Self::BelowEqual => Self::Above,
            Self::Above => Self::BelowEqual,
            Self::AboveEqual => Self::Below,
        }
    }
}

impl Reg {
    fn code(self) -> u8 {
        self as u8
    }

    fn low(self) -> u8 {
        self.code() & 7
    }

    fn high(self) -> bool {
        self.code() & 8 != 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MachineInstr {
    MovImm64 {
        dst: Reg,
        imm: u64,
    },
    MovReg {
        dst: Reg,
        src: Reg,
    },
    AddReg {
        dst: Reg,
        src: Reg,
    },
    SubReg {
        dst: Reg,
        src: Reg,
    },
    MulReg {
        dst: Reg,
        src: Reg,
    },
    XorReg {
        dst: Reg,
        src: Reg,
    },
    AndReg {
        dst: Reg,
        src: Reg,
    },
    OrReg {
        dst: Reg,
        src: Reg,
    },
    CmpReg {
        lhs: Reg,
        rhs: Reg,
    },
    Setcc {
        condition: Condition,
        dst: Reg,
    },
    Cmovcc {
        condition: Condition,
        dst: Reg,
        src: Reg,
    },
    NotReg {
        dst: Reg,
    },
    NegReg {
        dst: Reg,
    },
    AddImm8 {
        dst: Reg,
        imm: i8,
    },
    SubImm8 {
        dst: Reg,
        imm: i8,
    },
    CmpImm8 {
        dst: Reg,
        imm: i8,
    },
    CmpImm32 {
        dst: Reg,
        imm: i32,
    },
    AndImm32 {
        dst: Reg,
        imm: u32,
    },
    ShlImm8 {
        dst: Reg,
        imm: u8,
    },
    ShrImm8 {
        dst: Reg,
        imm: u8,
    },
    RolImm8 {
        dst: Reg,
        imm: u8,
    },
    RorImm8 {
        dst: Reg,
        imm: u8,
    },
    PushReg(Reg),
    PopReg(Reg),
    LoadStack {
        dst: Reg,
        offset: i32,
    },
    StoreStack {
        src: Reg,
        offset: i32,
    },
    LoadMem64 {
        dst: Reg,
        base: Reg,
        disp: i32,
    },
    StoreMem64 {
        base: Reg,
        disp: i32,
        src: Reg,
    },
    LoadMemU8Indexed {
        dst: Reg,
        base: Reg,
        index: Reg,
    },
    StoreMemU8Indexed {
        base: Reg,
        index: Reg,
        src: Reg,
    },
    DivReg {
        divisor: Reg,
    },
    ShiftLeftCl {
        dst: Reg,
    },
    ShiftRightCl {
        dst: Reg,
    },
    RotateLeft8Cl {
        dst: Reg,
    },
    Label(u32),
    Jmp {
        target: u32,
    },
    Jcc {
        condition: Condition,
        target: u32,
    },
    Call {
        target: u32,
    },
    CallExternal {
        symbol: u32,
    },
    /// Call another lowered function within a multi-function AOT module.
    CallLocalFn {
        index: usize,
    },
    /// Zero-byte address marker recorded during encoding for encrypted debug maps.
    DebugMarker(u32),
    /// Call an in-process runtime entry through an absolute address.
    /// This form is intentionally rejected by the ELF object writer; it is
    /// only valid after the W^X JIT linker has fixed the current process ABI.
    CallAbsolute {
        address: u64,
    },
    Syscall,
    Nop,
    Ret,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MachineFunction {
    pub name: String,
    pub params: Vec<Reg>,
    pub return_reg: Reg,
    pub body: Vec<MachineInstr>,
    pub external_symbols: Vec<String>,
    /// When set, RDX is zero for a normal return and nonzero for a native trap.
    pub reports_traps: bool,
    /// When set, R10 carries context state and R11 carries the epoch.
    pub uses_context: bool,
    /// When set, R12 carries the opaque in-process runtime context pointer.
    pub uses_runtime: bool,
    /// When set, R13 carries a metered fuel counter and R8 returns its remainder.
    pub uses_fuel: bool,
    /// When set, R13 carries a release-poll budget counter (fuel_remaining stays 0).
    pub uses_poll: bool,
}

impl MachineFunction {
    pub fn new(name: impl Into<String>, body: Vec<MachineInstr>) -> Self {
        Self {
            name: name.into(),
            params: Vec::new(),
            return_reg: Reg::Rax,
            body,
            external_symbols: Vec::new(),
            reports_traps: false,
            uses_context: false,
            uses_runtime: false,
            uses_fuel: false,
            uses_poll: false,
        }
    }

    pub fn with_params(mut self, params: Vec<Reg>) -> Self {
        self.params = params;
        self
    }

    pub fn with_external_symbols(mut self, symbols: Vec<String>) -> Self {
        self.external_symbols = symbols;
        self
    }

    pub fn with_trap_status(mut self) -> Self {
        self.reports_traps = true;
        self
    }

    pub fn with_context(mut self) -> Self {
        self.uses_context = true;
        self
    }

    pub fn with_runtime(mut self) -> Self {
        self.uses_runtime = true;
        self
    }

    pub fn with_fuel(mut self) -> Self {
        self.uses_fuel = true;
        self
    }

    pub fn with_poll(mut self) -> Self {
        self.uses_poll = true;
        self
    }

    pub fn validate_sysv(&self) -> Result<(), JudeccaError> {
        if self.name.is_empty() {
            return Err(JudeccaError::new(
                "E9001",
                "native function name is empty",
                None,
            ));
        }
        if self.params.len() > SYSV_INTEGER_ARGUMENT_REGS.len() {
            return Err(JudeccaError::new(
                "E9001",
                "exceeded System V ABI integer argument count",
                None,
            ));
        }
        if self.params != SYSV_INTEGER_ARGUMENT_REGS[..self.params.len()] {
            return Err(JudeccaError::new(
                "E9001",
                "Machine IR argument registers do not match System V ABI order",
                None,
            ));
        }
        if self.return_reg != Reg::Rax {
            return Err(JudeccaError::new(
                "E9001",
                "word return value must be lowered into RAX",
                None,
            ));
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, JudeccaError> {
        self.validate_sysv()?;
        Ok(encode_body(&self.body, self.external_symbols.len(), false)?.bytes)
    }
}

pub const SYSV_INTEGER_ARGUMENT_REGS: [Reg; 6] =
    [Reg::Rdi, Reg::Rsi, Reg::Rdx, Reg::Rcx, Reg::R8, Reg::R9];
pub const SYSV_INTEGER_RETURN_REG: Reg = Reg::Rax;
pub const NATIVE_CONTEXT_STATE_REG: Reg = Reg::R10;
pub const NATIVE_CONTEXT_EPOCH_REG: Reg = Reg::R11;
pub const NATIVE_RUNTIME_REG: Reg = Reg::R12;
pub const NATIVE_FUEL_REG: Reg = Reg::R13;
pub(crate) const R_X86_64_PLT32: u32 = 4;
const MAX_NATIVE_REPEAT_UNROLL_COUNT: u32 = 8;
const MAX_NATIVE_REPEAT_UNROLL_INSTRS: usize = 32;
const MAX_NATIVE_FRAME_SLOTS: usize = 4096;
const NATIVE_E3001_CODE: u64 = 0x3001;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Relocation {
    pub offset: u64,
    pub symbol: u32,
    pub kind: u32,
    pub addend: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EncodedFunction {
    pub bytes: Vec<u8>,
    pub relocations: Vec<Relocation>,
    pub markers: HashMap<u32, usize>,
}

pub(crate) fn encode_body_with_markers(
    body: &[MachineInstr],
    external_symbol_count: usize,
    allow_external_relocations: bool,
) -> Result<EncodedFunction, JudeccaError> {
    encode_body(body, external_symbol_count, allow_external_relocations)
}

pub(crate) fn encode_for_object(
    function: &MachineFunction,
) -> Result<EncodedFunction, JudeccaError> {
    function.validate_sysv()?;
    if function.uses_runtime
        || function
            .body
            .iter()
            .any(|instruction| matches!(instruction, MachineInstr::CallAbsolute { .. }))
    {
        return Err(JudeccaError::new(
            "E9001",
            "native runtime absolute call is only available in in-process JIT",
            None,
        ));
    }
    encode_body(&function.body, function.external_symbols.len(), true)
}

fn rex(w: bool, reg: Reg, rm: Reg) -> u8 {
    0x40 | if w { 0x08 } else { 0 }
        | if reg.high() { 0x04 } else { 0 }
        | if rm.high() { 0x01 } else { 0 }
}

fn modrm_register(reg: Reg, rm: Reg) -> u8 {
    0b11_000_000 | (reg.low() << 3) | rm.low()
}

fn encode_reg_reg(opcode: u8, dst: Reg, src: Reg, output: &mut Vec<u8>) {
    output.push(rex(true, src, dst));
    output.push(opcode);
    output.push(modrm_register(src, dst));
}

fn encode_reg_imm8(opcode_extension: u8, dst: Reg, imm: i8, output: &mut Vec<u8>) {
    output.push(rex(true, Reg::Rax, dst));
    output.push(0x83);
    output.push(0b11_000_000 | (opcode_extension << 3) | dst.low());
    output.push(imm as u8);
}

fn encode_reg_imm32(opcode_extension: u8, dst: Reg, imm: u32, output: &mut Vec<u8>) {
    // 32-bit ALU writes zero-extend to 64 bits. This is intentional for
    // fixed-width masks, especially u32::MAX; REX.W would sign-extend the
    // immediate and leave the upper half of a u64 value set.
    output.push(rex(false, Reg::Rax, dst));
    output.push(0x81);
    output.push(0b11_000_000 | (opcode_extension << 3) | dst.low());
    output.extend_from_slice(&imm.to_le_bytes());
}

fn encode_cmp_imm32(dst: Reg, imm: i32, output: &mut Vec<u8>) {
    output.push(rex(true, Reg::Rax, dst));
    output.push(0x81);
    output.push(0b11_111_000 | dst.low());
    output.extend_from_slice(&imm.to_le_bytes());
}

fn encode_shift_imm8(opcode_extension: u8, dst: Reg, imm: u8, output: &mut Vec<u8>) {
    output.push(rex(true, Reg::Rax, dst));
    output.push(0xc1);
    output.push(0b11_000_000 | (opcode_extension << 3) | dst.low());
    output.push(imm);
}

fn encode_base_disp_memory(opcode: u8, reg: Reg, base: Reg, disp: i32, output: &mut Vec<u8>) {
    let (mode, disp_kind) = if disp == 0 && base.low() != 5 {
        (0b00, 0)
    } else if (-128..=127).contains(&disp) {
        (0b01, 1)
    } else {
        (0b10, 4)
    };
    output.push(rex(true, reg, base));
    output.push(opcode);
    output.push((mode << 6) | (reg.low() << 3) | base.low());
    if base.low() == 4 {
        // RSP/R12 base requires an explicit SIB byte with index=none(4).
        output.push(0x24);
    }
    match disp_kind {
        0 => {}
        1 => output.push(disp as i8 as u8),
        _ => output.extend_from_slice(&disp.to_le_bytes()),
    }
}

fn encode_movzx_u8_indexed(dst: Reg, base: Reg, index: Reg, output: &mut Vec<u8>) {
    debug_assert!(index != Reg::Rsp, "RSP cannot be used as an x86-64 SIB index");
    let rex_byte = 0x48
        | if dst.high() { 0x04 } else { 0 }
        | if index.high() { 0x02 } else { 0 }
        | if base.high() { 0x01 } else { 0 };
    let need_disp8 = base.low() == 5;
    let mode = if need_disp8 { 0b01 } else { 0b00 };
    output.push(rex_byte);
    output.push(0x0f);
    output.push(0xb6);
    output.push((mode << 6) | (dst.low() << 3) | 0b100);
    output.push((index.low() << 3) | base.low());
    if need_disp8 {
        output.push(0x00);
    }
}

fn encode_store_u8_indexed(base: Reg, index: Reg, src: Reg, output: &mut Vec<u8>) {
    debug_assert!(index != Reg::Rsp, "RSP cannot be used as an x86-64 SIB index");
    let rex_byte = 0x40
        | if src.high() { 0x04 } else { 0 }
        | if index.high() { 0x02 } else { 0 }
        | if base.high() { 0x01 } else { 0 };
    let need_disp8 = base.low() == 5;
    let mode = if need_disp8 { 0b01 } else { 0b00 };
    output.push(rex_byte);
    output.push(0x88);
    output.push((mode << 6) | (src.low() << 3) | 0b100);
    output.push((index.low() << 3) | base.low());
    if need_disp8 {
        output.push(0x00);
    }
}

fn encode_group_reg(opcode: u8, opcode_extension: u8, dst: Reg, output: &mut Vec<u8>) {
    output.push(rex(true, Reg::Rax, dst));
    output.push(opcode);
    output.push(0b11_000_000 | (opcode_extension << 3) | dst.low());
}

fn encode_group_byte_cl(opcode_extension: u8, dst: Reg, output: &mut Vec<u8>) {
    output.push(0x40 | if dst.high() { 0x01 } else { 0x00 });
    output.push(0xd2);
    output.push(0b11_000_000 | (opcode_extension << 3) | dst.low());
}

fn encode_rbp_memory(opcode: u8, reg: Reg, offset: i32, output: &mut Vec<u8>) {
    let short = (-128..=127).contains(&offset);
    let mode = if short { 0b01 } else { 0b10 };
    output.push(rex(true, reg, Reg::Rbp));
    output.push(opcode);
    output.push((mode << 6) | (reg.low() << 3) | Reg::Rbp.low());
    if short {
        output.push(offset as i8 as u8);
    } else {
        output.extend_from_slice(&offset.to_le_bytes());
    }
}

fn encode_two_byte_reg_reg(opcode: u8, dst: Reg, src: Reg, output: &mut Vec<u8>) {
    output.push(rex(true, dst, src));
    output.push(0x0f);
    output.push(opcode);
    output.push(modrm_register(dst, src));
}

fn encode_setcc(condition: Condition, dst: Reg, output: &mut Vec<u8>) {
    // A REX prefix is required for SPL/BPL/SIL/DIL and selects the low byte
    // of R8-R15 when B is set. The W/R bits are intentionally clear.
    output.push(0x40 | if dst.high() { 0x01 } else { 0x00 });
    output.push(0x0f);
    output.push(condition.setcc_opcode());
    output.push(0b11_000_000 | dst.low());
}

fn encode_instruction(instruction: MachineInstr, output: &mut Vec<u8>) {
    match instruction {
        MachineInstr::MovImm64 { dst, imm } => {
            output.push(0x48 | if dst.high() { 0x01 } else { 0x00 });
            output.push(0xb8 + dst.low());
            output.extend_from_slice(&imm.to_le_bytes());
        }
        MachineInstr::MovReg { dst, src } => encode_reg_reg(0x89, dst, src, output),
        MachineInstr::AddReg { dst, src } => encode_reg_reg(0x01, dst, src, output),
        MachineInstr::SubReg { dst, src } => encode_reg_reg(0x29, dst, src, output),
        MachineInstr::MulReg { dst, src } => encode_two_byte_reg_reg(0xaf, dst, src, output),
        MachineInstr::DivReg { divisor } => encode_group_reg(0xf7, 6, divisor, output),
        MachineInstr::ShiftLeftCl { dst } => encode_group_reg(0xd3, 4, dst, output),
        MachineInstr::ShiftRightCl { dst } => encode_group_reg(0xd3, 5, dst, output),
        MachineInstr::RotateLeft8Cl { dst } => encode_group_byte_cl(0, dst, output),
        MachineInstr::XorReg { dst, src } => encode_reg_reg(0x31, dst, src, output),
        MachineInstr::AndReg { dst, src } => encode_reg_reg(0x21, dst, src, output),
        MachineInstr::OrReg { dst, src } => encode_reg_reg(0x09, dst, src, output),
        MachineInstr::CmpReg { lhs, rhs } => encode_reg_reg(0x39, lhs, rhs, output),
        MachineInstr::Setcc { condition, dst } => encode_setcc(condition, dst, output),
        MachineInstr::Cmovcc {
            condition,
            dst,
            src,
        } => encode_two_byte_reg_reg(condition.cmov_opcode(), dst, src, output),
        MachineInstr::NotReg { dst } => encode_group_reg(0xf7, 2, dst, output),
        MachineInstr::NegReg { dst } => encode_group_reg(0xf7, 3, dst, output),
        MachineInstr::AddImm8 { dst, imm } => encode_reg_imm8(0, dst, imm, output),
        MachineInstr::SubImm8 { dst, imm } => encode_reg_imm8(5, dst, imm, output),
        MachineInstr::CmpImm8 { dst, imm } => encode_reg_imm8(7, dst, imm, output),
        MachineInstr::CmpImm32 { dst, imm } => encode_cmp_imm32(dst, imm, output),
        MachineInstr::AndImm32 { dst, imm } => encode_reg_imm32(4, dst, imm, output),
        MachineInstr::ShlImm8 { dst, imm } => encode_shift_imm8(4, dst, imm, output),
        MachineInstr::ShrImm8 { dst, imm } => encode_shift_imm8(5, dst, imm, output),
        MachineInstr::RolImm8 { dst, imm } => encode_shift_imm8(0, dst, imm, output),
        MachineInstr::RorImm8 { dst, imm } => encode_shift_imm8(1, dst, imm, output),
        MachineInstr::PushReg(reg) => {
            if reg.high() {
                output.push(0x41);
            }
            output.push(0x50 + reg.low());
        }
        MachineInstr::PopReg(reg) => {
            if reg.high() {
                output.push(0x41);
            }
            output.push(0x58 + reg.low());
        }
        MachineInstr::LoadStack { dst, offset } => encode_rbp_memory(0x8b, dst, offset, output),
        MachineInstr::StoreStack { src, offset } => encode_rbp_memory(0x89, src, offset, output),
        MachineInstr::LoadMem64 { dst, base, disp } => {
            encode_base_disp_memory(0x8b, dst, base, disp, output)
        }
        MachineInstr::StoreMem64 { base, disp, src } => {
            encode_base_disp_memory(0x89, src, base, disp, output)
        }
        MachineInstr::LoadMemU8Indexed { dst, base, index } => {
            encode_movzx_u8_indexed(dst, base, index, output)
        }
        MachineInstr::StoreMemU8Indexed { base, index, src } => {
            encode_store_u8_indexed(base, index, src, output)
        }
        MachineInstr::Label(_)
        | MachineInstr::Jmp { .. }
        | MachineInstr::Jcc { .. }
        | MachineInstr::Call { .. }
        | MachineInstr::CallExternal { .. }
        | MachineInstr::CallLocalFn { .. }
        | MachineInstr::DebugMarker(_) => {
            unreachable!("control-flow and marker instructions are encoded in encode_body")
        }
        MachineInstr::CallAbsolute { address } => {
            encode_instruction(
                MachineInstr::MovImm64 {
                    dst: Reg::Rax,
                    imm: address,
                },
                output,
            );
            output.extend_from_slice(&[0x48, 0xff, 0xd0]);
        }
        MachineInstr::Syscall => output.extend_from_slice(&[0x0f, 0x05]),
        MachineInstr::Nop => output.push(0x90),
        MachineInstr::Ret => output.push(0xc3),
    }
}

struct Rel32Fixup {
    displacement_offset: usize,
    instruction_end: usize,
    target: u32,
}

fn encode_body(
    body: &[MachineInstr],
    external_symbol_count: usize,
    allow_external_relocations: bool,
) -> Result<EncodedFunction, JudeccaError> {
    let mut bytes = Vec::new();
    let mut labels = HashMap::new();
    let mut markers = HashMap::new();
    let mut fixups = Vec::new();
    let mut relocations = Vec::new();

    for instruction in body {
        match *instruction {
            MachineInstr::DebugMarker(marker) => {
                markers.insert(marker, bytes.len());
            }
            MachineInstr::CallLocalFn { index } => {
                return Err(JudeccaError::new(
                    "E9001",
                    format!("unresolved AOT internal function call index {index}"),
                    None,
                ));
            }
            MachineInstr::Label(label) => {
                if labels.insert(label, bytes.len()).is_some() {
                    return Err(JudeccaError::new(
                        "E9001",
                        format!("duplicate native label {}", label),
                        None,
                    ));
                }
            }
            MachineInstr::Jmp { target } => {
                bytes.push(0xe9);
                let displacement_offset = bytes.len();
                bytes.extend_from_slice(&0i32.to_le_bytes());
                fixups.push(Rel32Fixup {
                    displacement_offset,
                    instruction_end: bytes.len(),
                    target,
                });
            }
            MachineInstr::Call { target } => {
                bytes.push(0xe8);
                let displacement_offset = bytes.len();
                bytes.extend_from_slice(&0i32.to_le_bytes());
                fixups.push(Rel32Fixup {
                    displacement_offset,
                    instruction_end: bytes.len(),
                    target,
                });
            }
            MachineInstr::Jcc { condition, target } => {
                bytes.push(0x0f);
                bytes.push(condition.opcode());
                let displacement_offset = bytes.len();
                bytes.extend_from_slice(&0i32.to_le_bytes());
                fixups.push(Rel32Fixup {
                    displacement_offset,
                    instruction_end: bytes.len(),
                    target,
                });
            }
            MachineInstr::CallExternal { symbol } => {
                if symbol as usize >= external_symbol_count {
                    return Err(JudeccaError::new(
                        "E9001",
                        format!("undefined external symbol index {}", symbol),
                        None,
                    ));
                }
                if !allow_external_relocations {
                    return Err(JudeccaError::new(
                        "E9001",
                        "external calls can only be encoded via the ELF object writer",
                        None,
                    ));
                }
                bytes.push(0xe8);
                let displacement_offset = bytes.len();
                bytes.extend_from_slice(&0i32.to_le_bytes());
                relocations.push(Relocation {
                    offset: displacement_offset as u64,
                    symbol,
                    kind: R_X86_64_PLT32,
                    addend: -4,
                });
            }
            instruction => encode_instruction(instruction, &mut bytes),
        }
    }

    for fixup in fixups {
        let target_offset = labels.get(&fixup.target).copied().ok_or_else(|| {
            JudeccaError::new(
                "E9001",
                format!("undefined native label {}", fixup.target),
                None,
            )
        })?;
        let displacement = target_offset as i64 - fixup.instruction_end as i64;
        let displacement = i32::try_from(displacement).map_err(|_| {
            JudeccaError::new(
                "E9001",
                format!(
                    "native rel32 label {} displacement out of range",
                    fixup.target
                ),
                None,
            )
        })?;
        bytes[fixup.displacement_offset..fixup.displacement_offset + 4]
            .copy_from_slice(&displacement.to_le_bytes());
    }

    Ok(EncodedFunction {
        bytes,
        relocations,
        markers,
    })
}

fn comparison_condition(operator: &str) -> Option<Condition> {
    match operator {
        "=" => Some(Condition::Equal),
        "!=" => Some(Condition::NotEqual),
        "<" => Some(Condition::Below),
        "<=" => Some(Condition::BelowEqual),
        ">" => Some(Condition::Above),
        ">=" => Some(Condition::AboveEqual),
        _ => None,
    }
}

fn native_scratch_registers(
    _argument_registers: &[Reg],
    protected_registers: &[Reg],
) -> Result<(Reg, Reg), JudeccaError> {
    let all_scratch = [
        Reg::Rax,
        Reg::Rcx,
        Reg::Rdx,
        Reg::Rsi,
        Reg::Rdi,
        Reg::R8,
        Reg::R9,
        Reg::R10,
        Reg::R11,
    ];
    let scratch_registers = all_scratch
        .iter()
        .copied()
        .filter(|register| !protected_registers.contains(register))
        .collect::<Vec<_>>();
    if scratch_registers.len() < 2 {
        return Err(JudeccaError::new(
            "E9001",
            "native lowering requires two caller-saved scratch registers",
            None,
        ));
    }
    Ok((scratch_registers[0], scratch_registers[1]))
}

fn native_context_scratch_registers(
    value_register: Reg,
    rhs_register: Reg,
) -> Result<(Reg, Reg), JudeccaError> {
    let candidates = [Reg::R8, Reg::R9, Reg::Rdx, Reg::Rcx, Reg::Rsi, Reg::Rdi];
    let registers = candidates
        .iter()
        .copied()
        .filter(|register| {
            *register != value_register
                && *register != rhs_register
                && *register != NATIVE_CONTEXT_STATE_REG
                && *register != NATIVE_CONTEXT_EPOCH_REG
        })
        .collect::<Vec<_>>();
    if registers.len() < 2 {
        return Err(JudeccaError::new(
            "E9001",
            "insufficient scratch registers for state calculation in native context lowering",
            None,
        ));
    }
    Ok((registers[0], registers[1]))
}

fn native_local_offset(frame_slot: usize) -> Result<i32, JudeccaError> {
    let bytes = frame_slot
        .checked_add(1)
        .and_then(|slot| slot.checked_mul(8))
        .and_then(|bytes| i32::try_from(bytes).ok())
        .ok_or_else(|| {
            JudeccaError::new(
                "E9001",
                "native local frame offset out of range",
                None,
            )
        })?;
    Ok(-bytes)
}

fn native_fresh_label(next_label: &mut u32) -> Result<u32, JudeccaError> {
    let label = *next_label;
    *next_label = next_label
        .checked_add(1)
        .ok_or_else(|| JudeccaError::new("E9001", "too many native labels", None))?;
    Ok(label)
}

fn native_emit_state_variant_body(
    variant: u8,
    value_register: Reg,
    rhs_register: Reg,
    state_register: Reg,
    temp_register: Reg,
    next_label: &mut u32,
    body: &mut Vec<MachineInstr>,
) -> Result<(), JudeccaError> {
    match variant {
        0 => {
            body.push(MachineInstr::AddReg {
                dst: value_register,
                src: rhs_register,
            });
            body.push(MachineInstr::AddReg {
                dst: value_register,
                src: state_register,
            });
        }
        1 => {
            body.push(MachineInstr::XorReg {
                dst: rhs_register,
                src: state_register,
            });
            body.push(MachineInstr::PushReg(rhs_register));
            body.push(MachineInstr::MovReg {
                dst: temp_register,
                src: state_register,
            });
            body.push(MachineInstr::AndImm32 {
                dst: temp_register,
                imm: 7,
            });
            body.push(MachineInstr::MovReg {
                dst: Reg::Rcx,
                src: temp_register,
            });
            body.push(MachineInstr::PopReg(state_register));
            body.push(MachineInstr::RotateLeft8Cl {
                dst: state_register,
            });
            body.push(MachineInstr::XorReg {
                dst: value_register,
                src: state_register,
            });
        }
        2 => {
            body.push(MachineInstr::AddReg {
                dst: value_register,
                src: rhs_register,
            });
            body.push(MachineInstr::MovReg {
                dst: temp_register,
                src: state_register,
            });
            body.push(MachineInstr::AddReg {
                dst: temp_register,
                src: temp_register,
            });
            body.push(MachineInstr::AddImm8 {
                dst: temp_register,
                imm: 1,
            });
            body.push(MachineInstr::MulReg {
                dst: value_register,
                src: temp_register,
            });
        }
        3 => {
            let variant_zero = native_fresh_label(next_label)?;
            let variant_one = native_fresh_label(next_label)?;
            let variant_two = native_fresh_label(next_label)?;
            let variant_three = native_fresh_label(next_label)?;
            let join = native_fresh_label(next_label)?;

            body.push(MachineInstr::MovReg {
                dst: temp_register,
                src: state_register,
            });
            body.push(MachineInstr::AndImm32 {
                dst: temp_register,
                imm: 3,
            });
            body.push(MachineInstr::CmpImm8 {
                dst: temp_register,
                imm: 0,
            });
            body.push(MachineInstr::Jcc {
                condition: Condition::Equal,
                target: variant_zero,
            });
            body.push(MachineInstr::CmpImm8 {
                dst: temp_register,
                imm: 1,
            });
            body.push(MachineInstr::Jcc {
                condition: Condition::Equal,
                target: variant_one,
            });
            body.push(MachineInstr::CmpImm8 {
                dst: temp_register,
                imm: 2,
            });
            body.push(MachineInstr::Jcc {
                condition: Condition::Equal,
                target: variant_two,
            });
            body.push(MachineInstr::Jmp {
                target: variant_three,
            });

            body.push(MachineInstr::Label(variant_zero));
            native_emit_state_variant_body(
                0,
                value_register,
                rhs_register,
                state_register,
                temp_register,
                next_label,
                body,
            )?;
            body.push(MachineInstr::Jmp { target: join });

            body.push(MachineInstr::Label(variant_one));
            native_emit_state_variant_body(
                1,
                value_register,
                rhs_register,
                state_register,
                temp_register,
                next_label,
                body,
            )?;
            body.push(MachineInstr::Jmp { target: join });

            body.push(MachineInstr::Label(variant_two));
            native_emit_state_variant_body(
                2,
                value_register,
                rhs_register,
                state_register,
                temp_register,
                next_label,
                body,
            )?;
            body.push(MachineInstr::Jmp { target: join });

            body.push(MachineInstr::Label(variant_three));
            body.push(MachineInstr::AddReg {
                dst: value_register,
                src: rhs_register,
            });
            body.push(MachineInstr::MovReg {
                dst: temp_register,
                src: state_register,
            });
            body.push(MachineInstr::AndImm32 {
                dst: temp_register,
                imm: 7,
            });
            body.push(MachineInstr::MovReg {
                dst: Reg::Rcx,
                src: temp_register,
            });
            body.push(MachineInstr::RotateLeft8Cl {
                dst: value_register,
            });
            body.push(MachineInstr::XorReg {
                dst: value_register,
                src: state_register,
            });
            body.push(MachineInstr::Label(join));
        }
        _ => {
            return Err(JudeccaError::new(
                "E9001",
                format!("invalid native state variant {}", variant),
                None,
            ));
        }
    }
    Ok(())
}

fn native_emit_context_advance(temp_register: Reg, body: &mut Vec<MachineInstr>) {
    body.push(MachineInstr::MovReg {
        dst: temp_register,
        src: NATIVE_CONTEXT_STATE_REG,
    });
    body.push(MachineInstr::AddReg {
        dst: NATIVE_CONTEXT_STATE_REG,
        src: NATIVE_CONTEXT_STATE_REG,
    });
    body.push(MachineInstr::AddReg {
        dst: NATIVE_CONTEXT_STATE_REG,
        src: NATIVE_CONTEXT_STATE_REG,
    });
    body.push(MachineInstr::AddReg {
        dst: NATIVE_CONTEXT_STATE_REG,
        src: temp_register,
    });
    body.push(MachineInstr::AddImm8 {
        dst: NATIVE_CONTEXT_STATE_REG,
        imm: 1,
    });
    body.push(MachineInstr::AndImm32 {
        dst: NATIVE_CONTEXT_STATE_REG,
        imm: 0xff,
    });
    body.push(MachineInstr::AddImm8 {
        dst: NATIVE_CONTEXT_EPOCH_REG,
        imm: 1,
    });
}

fn native_runtime_symbol_name(instruction: &Instr) -> Option<&'static str> {
    let name = match instruction {
        Instr::Output => "judecca_native_output",
        Instr::BytesAlloc | Instr::BytesAllocU16 => "judecca_native_bytes_new",
        Instr::BytesLen => "judecca_native_bytes_len",
        Instr::BytesLenU16 => "judecca_native_bytes_len_u16",
        Instr::BytesGet | Instr::BytesGetU16 => "judecca_native_bytes_get",
        Instr::BytesSet | Instr::BytesSetU16 => "judecca_native_bytes_set",
        Instr::BytesFree => "judecca_native_bytes_free",
        Instr::ArrayAlloc => "judecca_native_array_new",
        Instr::ArrayLen => "judecca_native_array_len",
        Instr::ArrayGet => "judecca_native_array_get",
        Instr::ArraySet => "judecca_native_array_set",
        Instr::ArrayFree => "judecca_native_array_free",
        Instr::ArrayU16Alloc => "judecca_native_array_u16_new",
        Instr::ArrayU16Len => "judecca_native_array_u16_len",
        Instr::ArrayU16Get => "judecca_native_array_u16_get",
        Instr::ArrayU16Set => "judecca_native_array_u16_set",
        Instr::ArrayU16Free => "judecca_native_array_u16_free",
        Instr::ArrayU32Alloc => "judecca_native_array_u32_new",
        Instr::ArrayU32Len => "judecca_native_array_u32_len",
        Instr::ArrayU32Get => "judecca_native_array_u32_get",
        Instr::ArrayU32Set => "judecca_native_array_u32_set",
        Instr::ArrayU32Free => "judecca_native_array_u32_free",
        Instr::ArrayU64Alloc => "judecca_native_array_u64_new",
        Instr::ArrayU64Len => "judecca_native_array_u64_len",
        Instr::ArrayU64Get => "judecca_native_array_u64_get",
        Instr::ArrayU64Set => "judecca_native_array_u64_set",
        Instr::ArrayU64Free => "judecca_native_array_u64_free",
        Instr::U16FromBytes => "judecca_native_u16_from_bytes",
        Instr::U16ToBytes => "judecca_native_u16_to_bytes",
        Instr::U32FromBytes => "judecca_native_u32_from_bytes",
        Instr::U32ToBytes => "judecca_native_u32_to_bytes",
        Instr::U64FromBytes => "judecca_native_u64_from_bytes",
        Instr::U64ToBytes => "judecca_native_u64_to_bytes",
        Instr::Utf8Valid => "judecca_native_utf8_valid",
        Instr::Utf8FromBytes => "judecca_native_utf8_from_bytes",
        Instr::Utf8Len => "judecca_native_utf8_len",
        Instr::Utf8ByteLen => "judecca_native_utf8_byte_len",
        Instr::Utf8ToBytes => "judecca_native_utf8_to_bytes",
        Instr::Utf8Free => "judecca_native_utf8_free",
        _ => return None,
    };
    Some(name)
}

struct AotLowerCtx<'a> {
    external_symbols: &'a mut Vec<String>,
    fn_index_map: &'a HashMap<usize, usize>,
    propagate_trap_label: u32,
    uses_call_depth: bool,
}

impl<'a> AotLowerCtx<'a> {
    fn intern_symbol(&mut self, name: &str) -> u32 {
        if let Some(pos) = self.external_symbols.iter().position(|s| s == name) {
            return pos as u32;
        }
        let idx = self.external_symbols.len() as u32;
        self.external_symbols.push(name.to_owned());
        idx
    }
}

fn native_emit_runtime_call_maybe_aot(
    instruction_or_last_error: Option<&Instr>,
    address: u64,
    uses_context: bool,
    stack_depth: usize,
    aot: Option<&mut AotLowerCtx<'_>>,
    body: &mut Vec<MachineInstr>,
) -> Result<(), JudeccaError> {
    if let Some(aot_ctx) = aot {
        let sym_name = match instruction_or_last_error {
            Some(instr) => native_runtime_symbol_name(instr).ok_or_else(|| {
                JudeccaError::new("E9001", "AOT runtime symbol name not found", None)
            })?,
            None => "judecca_native_last_error",
        };
        let symbol = aot_ctx.intern_symbol(sym_name);
        let padding = stack_depth % 2 == 1;
        if padding {
            body.push(MachineInstr::PushReg(Reg::Rdx));
        }
        if uses_context {
            body.push(MachineInstr::PushReg(NATIVE_CONTEXT_STATE_REG));
            body.push(MachineInstr::PushReg(NATIVE_CONTEXT_EPOCH_REG));
        }
        body.push(MachineInstr::MovReg {
            dst: Reg::Rdi,
            src: NATIVE_RUNTIME_REG,
        });
        body.push(MachineInstr::CallExternal { symbol });
        if uses_context {
            body.push(MachineInstr::PopReg(NATIVE_CONTEXT_EPOCH_REG));
            body.push(MachineInstr::PopReg(NATIVE_CONTEXT_STATE_REG));
        }
        if padding {
            body.push(MachineInstr::PopReg(Reg::Rdx));
        }
        Ok(())
    } else {
        native_emit_runtime_call(address, uses_context, stack_depth, body);
        Ok(())
    }
}

fn native_runtime_address(instruction: &Instr) -> Option<u64> {
    let address = match instruction {
        Instr::Output => crate::native_runtime::judecca_native_output as *const () as usize,
        Instr::BytesAlloc | Instr::BytesAllocU16 => {
            crate::native_runtime::judecca_native_bytes_new as *const () as usize
        }
        Instr::BytesLen => crate::native_runtime::judecca_native_bytes_len as *const () as usize,
        Instr::BytesLenU16 => {
            crate::native_runtime::judecca_native_bytes_len_u16 as *const () as usize
        }
        Instr::BytesGet | Instr::BytesGetU16 => {
            crate::native_runtime::judecca_native_bytes_get as *const () as usize
        }
        Instr::BytesSet | Instr::BytesSetU16 => {
            crate::native_runtime::judecca_native_bytes_set as *const () as usize
        }
        Instr::BytesFree => crate::native_runtime::judecca_native_bytes_free as *const () as usize,
        Instr::ArrayAlloc => crate::native_runtime::judecca_native_array_new as *const () as usize,
        Instr::ArrayLen => crate::native_runtime::judecca_native_array_len as *const () as usize,
        Instr::ArrayGet => crate::native_runtime::judecca_native_array_get as *const () as usize,
        Instr::ArraySet => crate::native_runtime::judecca_native_array_set as *const () as usize,
        Instr::ArrayFree => crate::native_runtime::judecca_native_array_free as *const () as usize,
        Instr::ArrayU16Alloc => {
            crate::native_runtime::judecca_native_array_u16_new as *const () as usize
        }
        Instr::ArrayU16Len => {
            crate::native_runtime::judecca_native_array_u16_len as *const () as usize
        }
        Instr::ArrayU16Get => {
            crate::native_runtime::judecca_native_array_u16_get as *const () as usize
        }
        Instr::ArrayU16Set => {
            crate::native_runtime::judecca_native_array_u16_set as *const () as usize
        }
        Instr::ArrayU16Free => {
            crate::native_runtime::judecca_native_array_u16_free as *const () as usize
        }
        Instr::ArrayU32Alloc => {
            crate::native_runtime::judecca_native_array_u32_new as *const () as usize
        }
        Instr::ArrayU32Len => {
            crate::native_runtime::judecca_native_array_u32_len as *const () as usize
        }
        Instr::ArrayU32Get => {
            crate::native_runtime::judecca_native_array_u32_get as *const () as usize
        }
        Instr::ArrayU32Set => {
            crate::native_runtime::judecca_native_array_u32_set as *const () as usize
        }
        Instr::ArrayU32Free => {
            crate::native_runtime::judecca_native_array_u32_free as *const () as usize
        }
        Instr::ArrayU64Alloc => {
            crate::native_runtime::judecca_native_array_u64_new as *const () as usize
        }
        Instr::ArrayU64Len => {
            crate::native_runtime::judecca_native_array_u64_len as *const () as usize
        }
        Instr::ArrayU64Get => {
            crate::native_runtime::judecca_native_array_u64_get as *const () as usize
        }
        Instr::ArrayU64Set => {
            crate::native_runtime::judecca_native_array_u64_set as *const () as usize
        }
        Instr::ArrayU64Free => {
            crate::native_runtime::judecca_native_array_u64_free as *const () as usize
        }
        Instr::U16FromBytes => {
            crate::native_runtime::judecca_native_u16_from_bytes as *const () as usize
        }
        Instr::U16ToBytes => {
            crate::native_runtime::judecca_native_u16_to_bytes as *const () as usize
        }
        Instr::U32FromBytes => {
            crate::native_runtime::judecca_native_u32_from_bytes as *const () as usize
        }
        Instr::U32ToBytes => {
            crate::native_runtime::judecca_native_u32_to_bytes as *const () as usize
        }
        Instr::U64FromBytes => {
            crate::native_runtime::judecca_native_u64_from_bytes as *const () as usize
        }
        Instr::U64ToBytes => {
            crate::native_runtime::judecca_native_u64_to_bytes as *const () as usize
        }
        Instr::Utf8Valid => crate::native_runtime::judecca_native_utf8_valid as *const () as usize,
        Instr::Utf8FromBytes => {
            crate::native_runtime::judecca_native_utf8_from_bytes as *const () as usize
        }
        Instr::Utf8Len => crate::native_runtime::judecca_native_utf8_len as *const () as usize,
        Instr::Utf8ByteLen => {
            crate::native_runtime::judecca_native_utf8_byte_len as *const () as usize
        }
        Instr::Utf8ToBytes => {
            crate::native_runtime::judecca_native_utf8_to_bytes as *const () as usize
        }
        Instr::Utf8Free => crate::native_runtime::judecca_native_utf8_free as *const () as usize,
        _ => return None,
    };
    Some(address as u64)
}

fn native_emit_runtime_call(
    address: u64,
    uses_context: bool,
    stack_depth: usize,
    body: &mut Vec<MachineInstr>,
) {
    // The prologue makes the frame area 16-byte aligned. Existing operand
    // values add one word each; a temporary RDX push restores alignment when
    // the number of live stack values is odd. Context registers are caller
    // saved in SysV, so preserve them around the runtime call as well.
    let padding = stack_depth % 2 == 1;
    if padding {
        body.push(MachineInstr::PushReg(Reg::Rdx));
    }
    if uses_context {
        body.push(MachineInstr::PushReg(NATIVE_CONTEXT_STATE_REG));
        body.push(MachineInstr::PushReg(NATIVE_CONTEXT_EPOCH_REG));
    }
    body.push(MachineInstr::MovReg {
        dst: Reg::Rdi,
        src: NATIVE_RUNTIME_REG,
    });
    body.push(MachineInstr::CallAbsolute { address });
    if uses_context {
        body.push(MachineInstr::PopReg(NATIVE_CONTEXT_EPOCH_REG));
        body.push(MachineInstr::PopReg(NATIVE_CONTEXT_STATE_REG));
    }
    if padding {
        body.push(MachineInstr::PopReg(Reg::Rdx));
    }
}

fn native_runtime_last_error_address() -> u64 {
    crate::native_runtime::judecca_native_last_error as *const () as usize as u64
}

/// Pure straight-line instructions that cannot trap, branch, call, or mutate
/// external state (memory, output, context). Consecutive runs can safely
/// coalesce their R13 poll/fuel budget check into one `cmp r13, k; jb trap;
/// sub r13, k` with 100% identical observable boundary semantics.
fn is_pure_non_trapping_budget_instr(instruction: &Instr) -> bool {
    match instruction {
        Instr::PushWord(_)
        | Instr::PushBool(_)
        | Instr::Load(_)
        | Instr::Store(_)
        | Instr::Dup
        | Instr::Drop
        | Instr::Swap
        | Instr::BoolNot
        | Instr::BoolAnd
        | Instr::BoolOr
        | Instr::Compare(_)
        | Instr::FixedCompare { .. }
        | Instr::U16FromWord
        | Instr::U32FromWord
        | Instr::U64FromWord => true,
        Instr::Binary(op) => matches!(op.as_str(), "+" | "-" | "*" | "^" | "&" | "|"),
        Instr::FixedBinary { op, .. } => matches!(op.as_str(), "+" | "-" | "*" | "^" | "&" | "|"),
        _ => false,
    }
}

fn repeat_body_cost(code: &[Instr]) -> usize {
    let mut total = 0usize;
    for instr in code {
        let step = match instr {
            Instr::Repeat { count, body } => {
                1usize.saturating_add((*count as usize).saturating_mul(repeat_body_cost(body)))
            }
            Instr::Branch {
                then_code,
                else_code,
            } => 1usize
                .saturating_add(repeat_body_cost(then_code))
                .saturating_add(repeat_body_cost(else_code)),
            Instr::Snapshot(inner) => 1usize.saturating_add(repeat_body_cost(inner)),
            Instr::Call(_) => 16,
            _ => 1,
        };
        total = total.saturating_add(step);
    }
    total
}

/// Validates a handle in `Rsi` against the `#[repr(C)]` fast-slot table in `R12`
/// (`[r12+0]=fast_slots_ptr`, `[r12+8]=fast_slots_len`, 32-byte `NativeFastSlot`:
/// `[+0]=data`, `[+8]=len`, `[+16]=live_gen`), jumping to `memory_trap_label` on
/// null context, zero generation, out-of-range slot index, or generation mismatch.
/// Preserves `Rcx`, `Rdx`, `R10`, `R11`, `R12`, `R13`; returns `&fast_slots[idx]` in `Rdi`.
fn native_emit_inline_mem_slot_lookup(memory_trap_label: u32, body: &mut Vec<MachineInstr>) {
    body.push(MachineInstr::CmpImm8 {
        dst: NATIVE_RUNTIME_REG,
        imm: 0,
    });
    body.push(MachineInstr::Jcc {
        condition: Condition::Equal,
        target: memory_trap_label,
    });
    body.push(MachineInstr::MovReg {
        dst: Reg::Rdi,
        src: Reg::Rsi,
    });
    body.push(MachineInstr::AndImm32 {
        dst: Reg::Rdi,
        imm: u32::MAX,
    });
    body.push(MachineInstr::ShrImm8 {
        dst: Reg::Rsi,
        imm: 32,
    });
    body.push(MachineInstr::CmpImm8 {
        dst: Reg::Rsi,
        imm: 0,
    });
    body.push(MachineInstr::Jcc {
        condition: Condition::Equal,
        target: memory_trap_label,
    });
    body.push(MachineInstr::LoadMem64 {
        dst: Reg::Rax,
        base: NATIVE_RUNTIME_REG,
        disp: 8,
    });
    body.push(MachineInstr::CmpReg {
        lhs: Reg::Rdi,
        rhs: Reg::Rax,
    });
    body.push(MachineInstr::Jcc {
        condition: Condition::AboveEqual,
        target: memory_trap_label,
    });
    body.push(MachineInstr::LoadMem64 {
        dst: Reg::Rax,
        base: NATIVE_RUNTIME_REG,
        disp: 0,
    });
    body.push(MachineInstr::ShlImm8 {
        dst: Reg::Rdi,
        imm: 5,
    });
    body.push(MachineInstr::AddReg {
        dst: Reg::Rdi,
        src: Reg::Rax,
    });
    body.push(MachineInstr::LoadMem64 {
        dst: Reg::Rax,
        base: Reg::Rdi,
        disp: 16,
    });
    body.push(MachineInstr::CmpReg {
        lhs: Reg::Rax,
        rhs: Reg::Rsi,
    });
    body.push(MachineInstr::Jcc {
        condition: Condition::NotEqual,
        target: memory_trap_label,
    });
}

fn native_emit_runtime_error_check(
    memory_trap_label: u32,
    resource_trap_label: u32,
    uses_context: bool,
    stack_depth: usize,
    next_label: &mut u32,
    aot: Option<&mut AotLowerCtx<'_>>,
    body: &mut Vec<MachineInstr>,
) -> Result<(), JudeccaError> {
    native_emit_runtime_error_check_with_arithmetic(
        memory_trap_label,
        None,
        resource_trap_label,
        uses_context,
        stack_depth,
        next_label,
        aot,
        body,
    )
}

fn native_emit_runtime_error_check_with_arithmetic(
    memory_trap_label: u32,
    arithmetic_trap_label: Option<u32>,
    resource_trap_label: u32,
    uses_context: bool,
    stack_depth: usize,
    next_label: &mut u32,
    aot: Option<&mut AotLowerCtx<'_>>,
    body: &mut Vec<MachineInstr>,
) -> Result<(), JudeccaError> {
    let continue_label = native_fresh_label(next_label)?;
    body.push(MachineInstr::MovImm64 {
        dst: Reg::Rdx,
        imm: crate::native_runtime::NATIVE_MEMORY_ERROR,
    });
    body.push(MachineInstr::CmpReg {
        lhs: Reg::Rax,
        rhs: Reg::Rdx,
    });
    body.push(MachineInstr::Jcc {
        condition: Condition::NotEqual,
        target: continue_label,
    });
    native_emit_runtime_call_maybe_aot(
        None,
        native_runtime_last_error_address(),
        uses_context,
        stack_depth,
        aot,
        body,
    )?;
    body.push(MachineInstr::MovImm64 {
        dst: Reg::Rdx,
        imm: crate::native_runtime::NATIVE_MEMORY_ERROR_CODE,
    });
    body.push(MachineInstr::CmpReg {
        lhs: Reg::Rax,
        rhs: Reg::Rdx,
    });
    body.push(MachineInstr::Jcc {
        condition: Condition::Equal,
        target: memory_trap_label,
    });
    if let Some(arithmetic_trap_label) = arithmetic_trap_label {
        body.push(MachineInstr::MovImm64 {
            dst: Reg::Rdx,
            imm: crate::native_runtime::NATIVE_ARITHMETIC_ERROR_CODE,
        });
        body.push(MachineInstr::CmpReg {
            lhs: Reg::Rax,
            rhs: Reg::Rdx,
        });
        body.push(MachineInstr::Jcc {
            condition: Condition::Equal,
            target: arithmetic_trap_label,
        });
    }
    body.push(MachineInstr::Jmp {
        target: resource_trap_label,
    });
    body.push(MachineInstr::Label(continue_label));
    Ok(())
}

fn lower_word_code(
    code: &[Instr],
    argument_registers: &[Reg],
    value_register: Reg,
    rhs_register: Reg,
    local_base: usize,
    local_count: usize,
    functions: Option<&[FunctionCode]>,
    call_stack: &mut Vec<usize>,
    protected_registers: &[Reg],
    uses_context: bool,
    uses_runtime: bool,
    metered: bool,
    polled: bool,
    skip_final_fuel: bool,
    trap_label: Option<u32>,
    memory_trap_label: Option<u32>,
    resource_trap_label: Option<u32>,
    snapshot_slot: Option<usize>,
    frame_slots: &mut usize,
    stack_depth: &mut usize,
    next_label: &mut u32,
    mut aot: Option<&mut AotLowerCtx<'_>>,
    body: &mut Vec<MachineInstr>,
) -> Result<(), JudeccaError> {
    let mut next_budget_idx = 0usize;
    for (instruction_index, instruction) in code.iter().enumerate() {
        if (polled || metered) && instruction_index >= next_budget_idx {
            let should_charge = |idx: usize| -> bool {
                if polled {
                    true
                } else {
                    !(skip_final_fuel
                        && idx + 1 == code.len()
                        && matches!(code[idx], Instr::PushWord(0)))
                }
            };
            if should_charge(instruction_index) {
                let resource_trap_label = resource_trap_label.ok_or_else(|| {
                    JudeccaError::new(
                        "E9001",
                        if polled {
                            "missing resource trap label for native poll instrumentation"
                        } else {
                            "missing resource trap label for native fuel instrumentation"
                        },
                        None,
                    )
                })?;
                let mut end_idx = instruction_index + 1;
                if is_pure_non_trapping_budget_instr(instruction) {
                    while end_idx < code.len()
                        && (end_idx - instruction_index) < 127
                        && should_charge(end_idx)
                        && is_pure_non_trapping_budget_instr(&code[end_idx])
                    {
                        end_idx += 1;
                    }
                }
                let count = (end_idx - instruction_index) as i8;
                body.push(MachineInstr::CmpImm8 {
                    dst: NATIVE_FUEL_REG,
                    imm: count,
                });
                body.push(MachineInstr::Jcc {
                    condition: Condition::Below,
                    target: resource_trap_label,
                });
                body.push(MachineInstr::SubImm8 {
                    dst: NATIVE_FUEL_REG,
                    imm: count,
                });
                next_budget_idx = end_idx;
            } else {
                next_budget_idx = instruction_index + 1;
            }
        }
        match instruction {
            Instr::PushWord(value) => {
                body.push(MachineInstr::MovImm64 {
                    dst: value_register,
                    imm: *value as u64,
                });
                body.push(MachineInstr::PushReg(value_register));
                *stack_depth += 1;
            }
            Instr::PushBool(value) => {
                body.push(MachineInstr::MovImm64 {
                    dst: value_register,
                    imm: u64::from(*value),
                });
                body.push(MachineInstr::PushReg(value_register));
                *stack_depth += 1;
            }
            Instr::Load(slot) => {
                let slot = *slot as usize;
                if slot >= local_count {
                    return Err(JudeccaError::new(
                        "E9001",
                        "native local slot out of function metadata bounds",
                        None,
                    ));
                }
                let offset = native_local_offset(local_base + slot)?;
                body.push(MachineInstr::LoadStack {
                    dst: value_register,
                    offset,
                });
                body.push(MachineInstr::PushReg(value_register));
                *stack_depth += 1;
            }
            Instr::Store(slot) => {
                if *stack_depth < 1 {
                    return Err(JudeccaError::new(
                        "E9001",
                        "native local store stack underflow",
                        None,
                    ));
                }
                let slot = *slot as usize;
                if slot >= local_count {
                    return Err(JudeccaError::new(
                        "E9001",
                        "native local store slot out of function metadata bounds",
                        None,
                    ));
                }
                let offset = native_local_offset(local_base + slot)?;
                body.push(MachineInstr::PopReg(value_register));
                body.push(MachineInstr::StoreStack {
                    src: value_register,
                    offset,
                });
                *stack_depth -= 1;
            }
            Instr::Dup => {
                if *stack_depth < 1 {
                    return Err(JudeccaError::new(
                        "E9001",
                        "native dup stack underflow",
                        None,
                    ));
                }
                body.push(MachineInstr::PopReg(value_register));
                body.push(MachineInstr::PushReg(value_register));
                body.push(MachineInstr::PushReg(value_register));
                *stack_depth += 1;
            }
            Instr::Drop => {
                if *stack_depth < 1 {
                    return Err(JudeccaError::new(
                        "E9001",
                        "native drop stack underflow",
                        None,
                    ));
                }
                body.push(MachineInstr::PopReg(value_register));
                *stack_depth -= 1;
            }
            Instr::Swap => {
                if *stack_depth < 2 {
                    return Err(JudeccaError::new(
                        "E9001",
                        "native swap stack underflow",
                        None,
                    ));
                }
                body.push(MachineInstr::PopReg(rhs_register));
                body.push(MachineInstr::PopReg(value_register));
                body.push(MachineInstr::PushReg(rhs_register));
                body.push(MachineInstr::PushReg(value_register));
            }
            Instr::BoolNot => {
                if *stack_depth < 1 {
                    return Err(JudeccaError::new(
                        "E9001",
                        "native bool not stack underflow",
                        None,
                    ));
                }
                body.push(MachineInstr::PopReg(value_register));
                body.push(MachineInstr::MovImm64 {
                    dst: rhs_register,
                    imm: 1,
                });
                body.push(MachineInstr::XorReg {
                    dst: value_register,
                    src: rhs_register,
                });
                body.push(MachineInstr::AndImm32 {
                    dst: value_register,
                    imm: 1,
                });
                body.push(MachineInstr::PushReg(value_register));
            }
            Instr::BoolAnd | Instr::BoolOr => {
                if *stack_depth < 2 {
                    return Err(JudeccaError::new(
                        "E9001",
                        "native bool binary stack underflow",
                        None,
                    ));
                }
                body.push(MachineInstr::PopReg(rhs_register));
                body.push(MachineInstr::PopReg(value_register));
                body.push(if matches!(instruction, Instr::BoolAnd) {
                    MachineInstr::AndReg {
                        dst: value_register,
                        src: rhs_register,
                    }
                } else {
                    MachineInstr::OrReg {
                        dst: value_register,
                        src: rhs_register,
                    }
                });
                body.push(MachineInstr::AndImm32 {
                    dst: value_register,
                    imm: 1,
                });
                body.push(MachineInstr::PushReg(value_register));
                *stack_depth -= 1;
            }
            Instr::FixedBinary { width, op } => {
                if *stack_depth < 2 {
                    return Err(JudeccaError::new(
                        "E9001",
                        "native fixed arithmetic stack underflow",
                        None,
                    ));
                }
                let mask = match *width {
                    16 => Some(0xffff),
                    32 => Some(u32::MAX),
                    64 => None,
                    _ => {
                        return Err(JudeccaError::new(
                            "E9001",
                            format!("unsupported width {} for native fixed arithmetic", width),
                            None,
                        ))
                    }
                };
                body.push(MachineInstr::PopReg(rhs_register));
                body.push(MachineInstr::PopReg(value_register));
                if let Some(mask) = mask {
                    body.push(MachineInstr::AndImm32 {
                        dst: value_register,
                        imm: mask,
                    });
                    body.push(MachineInstr::AndImm32 {
                        dst: rhs_register,
                        imm: mask,
                    });
                }
                match op.as_str() {
                    "+" => body.push(MachineInstr::AddReg {
                        dst: value_register,
                        src: rhs_register,
                    }),
                    "-" => body.push(MachineInstr::SubReg {
                        dst: value_register,
                        src: rhs_register,
                    }),
                    "*" => body.push(MachineInstr::MulReg {
                        dst: value_register,
                        src: rhs_register,
                    }),
                    "^" => body.push(MachineInstr::XorReg {
                        dst: value_register,
                        src: rhs_register,
                    }),
                    "&" => body.push(MachineInstr::AndReg {
                        dst: value_register,
                        src: rhs_register,
                    }),
                    "|" => body.push(MachineInstr::OrReg {
                        dst: value_register,
                        src: rhs_register,
                    }),
                    "/" | "%" => {
                        let trap_label = trap_label.ok_or_else(|| {
                            JudeccaError::new(
                                "E9001",
                                "missing trap label for native fixed arithmetic",
                                None,
                            )
                        })?;
                        if value_register != Reg::Rax || rhs_register == Reg::Rdx {
                            return Err(JudeccaError::new(
                                "E9001",
                                "native fixed division requires RAX/RDX scratch contract",
                                None,
                            ));
                        }
                        body.push(MachineInstr::CmpImm8 {
                            dst: rhs_register,
                            imm: 0,
                        });
                        body.push(MachineInstr::Jcc {
                            condition: Condition::Equal,
                            target: trap_label,
                        });
                        body.push(MachineInstr::XorReg {
                            dst: Reg::Rdx,
                            src: Reg::Rdx,
                        });
                        body.push(MachineInstr::DivReg {
                            divisor: rhs_register,
                        });
                        if op == "%" {
                            body.push(MachineInstr::MovReg {
                                dst: Reg::Rax,
                                src: Reg::Rdx,
                            });
                        }
                    }
                    "<<" | ">>" => {
                        let trap_label = trap_label.ok_or_else(|| {
                            JudeccaError::new(
                                "E9001",
                                "missing trap label for native fixed shift",
                                None,
                            )
                        })?;
                        body.push(MachineInstr::CmpImm8 {
                            dst: rhs_register,
                            imm: *width as i8,
                        });
                        body.push(MachineInstr::Jcc {
                            condition: Condition::AboveEqual,
                            target: trap_label,
                        });
                        body.push(MachineInstr::MovReg {
                            dst: Reg::Rcx,
                            src: rhs_register,
                        });
                        if op == "<<" {
                            body.push(MachineInstr::ShiftLeftCl {
                                dst: value_register,
                            });
                        } else {
                            body.push(MachineInstr::ShiftRightCl {
                                dst: value_register,
                            });
                        }
                    }
                    _ => {
                        return Err(JudeccaError::new(
                            "E9001",
                            format!("unsupported operation {} in native fixed lowering", op),
                            None,
                        ))
                    }
                }
                if let Some(mask) = mask {
                    body.push(MachineInstr::AndImm32 {
                        dst: value_register,
                        imm: mask,
                    });
                }
                body.push(MachineInstr::PushReg(value_register));
                *stack_depth -= 1;
            }
            Instr::FixedCompare { width, op } => {
                if *stack_depth < 2 {
                    return Err(JudeccaError::new(
                        "E9001",
                        "native fixed comparison stack underflow",
                        None,
                    ));
                }
                let mask = match *width {
                    16 => Some(0xffff),
                    32 => Some(u32::MAX),
                    64 => None,
                    _ => {
                        return Err(JudeccaError::new(
                            "E9001",
                            format!("unsupported width {} for native fixed comparison", width),
                            None,
                        ))
                    }
                };
                let condition = comparison_condition(op).ok_or_else(|| {
                    JudeccaError::new(
                        "E9001",
                        format!("unsupported comparison {} in native fixed lowering", op),
                        None,
                    )
                })?;
                body.push(MachineInstr::PopReg(rhs_register));
                body.push(MachineInstr::PopReg(value_register));
                if let Some(mask) = mask {
                    body.push(MachineInstr::AndImm32 {
                        dst: value_register,
                        imm: mask,
                    });
                    body.push(MachineInstr::AndImm32 {
                        dst: rhs_register,
                        imm: mask,
                    });
                }
                body.push(MachineInstr::CmpReg {
                    lhs: value_register,
                    rhs: rhs_register,
                });
                body.push(MachineInstr::Setcc {
                    condition,
                    dst: value_register,
                });
                body.push(MachineInstr::AndImm32 {
                    dst: value_register,
                    imm: 1,
                });
                body.push(MachineInstr::PushReg(value_register));
                *stack_depth -= 1;
            }
            Instr::Binary(operator) => {
                if *stack_depth < 2 {
                    return Err(JudeccaError::new(
                        "E9001",
                        "native lowering stack underflow",
                        None,
                    ));
                }
                body.push(MachineInstr::PopReg(rhs_register));
                body.push(MachineInstr::PopReg(value_register));
                match operator.as_str() {
                    "+" => body.push(MachineInstr::AddReg {
                        dst: value_register,
                        src: rhs_register,
                    }),
                    "-" => body.push(MachineInstr::SubReg {
                        dst: value_register,
                        src: rhs_register,
                    }),
                    "*" => body.push(MachineInstr::MulReg {
                        dst: value_register,
                        src: rhs_register,
                    }),
                    "^" => body.push(MachineInstr::XorReg {
                        dst: value_register,
                        src: rhs_register,
                    }),
                    "&" => body.push(MachineInstr::AndReg {
                        dst: value_register,
                        src: rhs_register,
                    }),
                    "|" => body.push(MachineInstr::OrReg {
                        dst: value_register,
                        src: rhs_register,
                    }),
                    "/" | "%" => {
                        let trap_label = trap_label.ok_or_else(|| {
                            JudeccaError::new(
                                "E9001",
                                "missing trap label for native checked arithmetic",
                                None,
                            )
                        })?;
                        if value_register != Reg::Rax || rhs_register == Reg::Rdx {
                            return Err(JudeccaError::new(
                                "E9001",
                                "native division requires RAX/RDX scratch contract",
                                None,
                            ));
                        }
                        body.push(MachineInstr::CmpImm8 {
                            dst: rhs_register,
                            imm: 0,
                        });
                        body.push(MachineInstr::Jcc {
                            condition: Condition::Equal,
                            target: trap_label,
                        });
                        body.push(MachineInstr::XorReg {
                            dst: Reg::Rdx,
                            src: Reg::Rdx,
                        });
                        body.push(MachineInstr::DivReg {
                            divisor: rhs_register,
                        });
                        if operator == "%" {
                            body.push(MachineInstr::MovReg {
                                dst: Reg::Rax,
                                src: Reg::Rdx,
                            });
                        }
                    }
                    "<<" | ">>" => {
                        let trap_label = trap_label.ok_or_else(|| {
                            JudeccaError::new(
                                "E9001",
                                "missing trap label for native checked arithmetic",
                                None,
                            )
                        })?;
                        body.push(MachineInstr::CmpImm8 {
                            dst: rhs_register,
                            imm: 8,
                        });
                        body.push(MachineInstr::Jcc {
                            condition: Condition::AboveEqual,
                            target: trap_label,
                        });
                        body.push(MachineInstr::MovReg {
                            dst: Reg::Rcx,
                            src: rhs_register,
                        });
                        if operator == "<<" {
                            body.push(MachineInstr::ShiftLeftCl {
                                dst: value_register,
                            });
                        } else {
                            body.push(MachineInstr::ShiftRightCl {
                                dst: value_register,
                            });
                        }
                    }
                    _ => {
                        return Err(JudeccaError::new(
                            "E9001",
                            format!(
                                "unsupported operation {} in native word lowering",
                                operator
                            ),
                            None,
                        ))
                    }
                }
                body.push(MachineInstr::AndImm32 {
                    dst: value_register,
                    imm: 0xff,
                });
                body.push(MachineInstr::PushReg(value_register));
                *stack_depth -= 1;
            }
            Instr::Compare(operator) => {
                if *stack_depth < 2 {
                    return Err(JudeccaError::new(
                        "E9001",
                        "native comparison stack underflow",
                        None,
                    ));
                }
                let condition = comparison_condition(operator).ok_or_else(|| {
                    JudeccaError::new(
                        "E9001",
                        format!("unsupported comparison {} in native lowering", operator),
                        None,
                    )
                })?;
                body.push(MachineInstr::PopReg(rhs_register));
                body.push(MachineInstr::PopReg(value_register));
                body.push(MachineInstr::CmpReg {
                    lhs: value_register,
                    rhs: rhs_register,
                });
                body.push(MachineInstr::Setcc {
                    condition,
                    dst: value_register,
                });
                body.push(MachineInstr::AndImm32 {
                    dst: value_register,
                    imm: 1,
                });
                body.push(MachineInstr::PushReg(value_register));
                *stack_depth -= 1;
            }
            Instr::U16FromWord | Instr::U32FromWord | Instr::U64FromWord => {
                if *stack_depth < 1 {
                    return Err(JudeccaError::new(
                        "E9001",
                        "native wide scalar conversion stack underflow",
                        None,
                    ));
                }
                // uN_from_word widens the already checked u8 word. Both
                // representations occupy one native stack word.
            }
            Instr::U16ToWord | Instr::U32ToWord | Instr::U64ToWord => {
                if *stack_depth < 1 {
                    return Err(JudeccaError::new(
                        "E9001",
                        "native wide scalar conversion stack underflow",
                        None,
                    ));
                }
                let trap_label = trap_label.ok_or_else(|| {
                    JudeccaError::new(
                        "E9001",
                        "missing trap label for native wide scalar conversion",
                        None,
                    )
                })?;
                body.push(MachineInstr::PopReg(value_register));
                body.push(MachineInstr::MovImm64 {
                    dst: rhs_register,
                    imm: u64::from(Word::MAX),
                });
                body.push(MachineInstr::CmpReg {
                    lhs: value_register,
                    rhs: rhs_register,
                });
                body.push(MachineInstr::Jcc {
                    condition: Condition::Above,
                    target: trap_label,
                });
                body.push(MachineInstr::PushReg(value_register));
            }
            Instr::Utf8Valid
            | Instr::Utf8FromBytes
            | Instr::Utf8Len
            | Instr::Utf8ByteLen
            | Instr::Utf8ToBytes => {
                if !uses_runtime {
                    return Err(JudeccaError::new(
                        "E9001",
                        "missing runtime ABI for native UTF-8 operation",
                        None,
                    ));
                }
                if *stack_depth < 1 {
                    return Err(JudeccaError::new(
                        "E9001",
                        "native UTF-8 operation stack underflow",
                        None,
                    ));
                }
                let memory_trap_label = memory_trap_label.ok_or_else(|| {
                    JudeccaError::new(
                        "E9001",
                        "missing memory trap label for native UTF-8 operation",
                        None,
                    )
                })?;
                let resource_trap_label = resource_trap_label.ok_or_else(|| {
                    JudeccaError::new(
                        "E9001",
                        "missing resource trap label for native UTF-8 operation",
                        None,
                    )
                })?;
                let address = native_runtime_address(instruction).ok_or_else(|| {
                    JudeccaError::new("E9001", "missing native UTF-8 runtime symbol", None)
                })?;
                body.push(MachineInstr::PopReg(Reg::Rsi));
                native_emit_runtime_call_maybe_aot(
                    Some(instruction),
                    address,
                    uses_context,
                    *stack_depth - 1,
                    aot.as_deref_mut(),
                    body,
                )?;
                let arithmetic_trap_label = if matches!(instruction, Instr::Utf8Valid) {
                    None
                } else {
                    trap_label
                };
                native_emit_runtime_error_check_with_arithmetic(
                    memory_trap_label,
                    arithmetic_trap_label,
                    resource_trap_label,
                    uses_context,
                    *stack_depth - 1,
                    next_label,
                    aot.as_deref_mut(),
                    body,
                )?;
                if matches!(
                    instruction,
                    Instr::Utf8Valid | Instr::Utf8Len | Instr::Utf8ByteLen
                ) {
                    body.push(MachineInstr::AndImm32 {
                        dst: Reg::Rax,
                        imm: 0xff,
                    });
                }
                body.push(MachineInstr::PushReg(Reg::Rax));
            }
            Instr::U16FromBytes
            | Instr::U16ToBytes
            | Instr::U32FromBytes
            | Instr::U32ToBytes
            | Instr::U64FromBytes
            | Instr::U64ToBytes => {
                if !uses_runtime {
                    return Err(JudeccaError::new(
                        "E9001",
                        "missing runtime ABI for native fixed-width bytes operation",
                        None,
                    ));
                }
                if *stack_depth < 1 {
                    return Err(JudeccaError::new(
                        "E9001",
                        "native fixed-width bytes stack underflow",
                        None,
                    ));
                }
                let memory_trap_label = memory_trap_label.ok_or_else(|| {
                    JudeccaError::new(
                        "E9001",
                        "missing memory trap label for native fixed-width bytes operation",
                        None,
                    )
                })?;
                let resource_trap_label = resource_trap_label.ok_or_else(|| {
                    JudeccaError::new(
                        "E9001",
                        "missing resource trap label for native fixed-width bytes operation",
                        None,
                    )
                })?;
                let address = native_runtime_address(instruction).ok_or_else(|| {
                    JudeccaError::new(
                        "E9001",
                        "missing native fixed-width bytes runtime symbol",
                        None,
                    )
                })?;
                body.push(MachineInstr::PopReg(Reg::Rsi));
                native_emit_runtime_call_maybe_aot(
                    Some(instruction),
                    address,
                    uses_context,
                    *stack_depth - 1,
                    aot.as_deref_mut(),
                    body,
                )?;
                native_emit_runtime_error_check_with_arithmetic(
                    memory_trap_label,
                    trap_label,
                    resource_trap_label,
                    uses_context,
                    *stack_depth - 1,
                    next_label,
                    aot.as_deref_mut(),
                    body,
                )?;
                body.push(MachineInstr::PushReg(Reg::Rax));
            }
            Instr::BytesAlloc
            | Instr::BytesAllocU16
            | Instr::ArrayAlloc
            | Instr::ArrayU16Alloc
            | Instr::ArrayU32Alloc
            | Instr::ArrayU64Alloc => {
                if !uses_runtime {
                    return Err(JudeccaError::new(
                        "E9001",
                        "missing runtime ABI for native memory operation",
                        None,
                    ));
                }
                if *stack_depth < 1 {
                    return Err(JudeccaError::new(
                        "E9001",
                        "native memory allocation stack underflow",
                        None,
                    ));
                }
                let memory_trap_label = memory_trap_label.ok_or_else(|| {
                    JudeccaError::new(
                        "E9001",
                        "missing memory trap label for native memory operation",
                        None,
                    )
                })?;
                let resource_trap_label = resource_trap_label.ok_or_else(|| {
                    JudeccaError::new(
                        "E9001",
                        "missing resource trap label for native memory operation",
                        None,
                    )
                })?;
                let address = native_runtime_address(instruction).ok_or_else(|| {
                    JudeccaError::new("E9001", "missing native memory runtime symbol", None)
                })?;
                body.push(MachineInstr::PopReg(Reg::Rsi));
                native_emit_runtime_call_maybe_aot(
                    Some(instruction),
                    address,
                    uses_context,
                    *stack_depth - 1,
                    aot.as_deref_mut(),
                    body,
                )?;
                native_emit_runtime_error_check(
                    memory_trap_label,
                    resource_trap_label,
                    uses_context,
                    *stack_depth - 1,
                    next_label,
                    aot.as_deref_mut(),
                    body,
                )?;
                body.push(MachineInstr::PushReg(Reg::Rax));
            }
            Instr::BytesLen | Instr::ArrayLen => {
                if !uses_runtime {
                    return Err(JudeccaError::new(
                        "E9001",
                        "missing runtime ABI for native memory operation",
                        None,
                    ));
                }
                if *stack_depth < 1 {
                    return Err(JudeccaError::new(
                        "E9001",
                        "native memory length stack underflow",
                        None,
                    ));
                }
                let memory_trap_label = memory_trap_label.ok_or_else(|| {
                    JudeccaError::new(
                        "E9001",
                        "missing memory trap label for native memory operation",
                        None,
                    )
                })?;
                body.push(MachineInstr::PopReg(Reg::Rsi));
                if let Some(aot_ctx) = aot.as_deref_mut() {
                    let resource_trap_label = resource_trap_label.ok_or_else(|| {
                        JudeccaError::new(
                            "E9001",
                            "missing resource trap label for native memory operation",
                            None,
                        )
                    })?;
                    let address = native_runtime_address(instruction).ok_or_else(|| {
                        JudeccaError::new("E9001", "missing native memory runtime symbol", None)
                    })?;
                    native_emit_runtime_call_maybe_aot(
                        Some(instruction),
                        address,
                        uses_context,
                        *stack_depth - 1,
                        Some(aot_ctx),
                        body,
                    )?;
                    native_emit_runtime_error_check(
                        memory_trap_label,
                        resource_trap_label,
                        uses_context,
                        *stack_depth - 1,
                        next_label,
                        aot.as_deref_mut(),
                        body,
                    )?;
                } else {
                    native_emit_inline_mem_slot_lookup(memory_trap_label, body);
                    body.push(MachineInstr::LoadMem64 {
                        dst: Reg::Rax,
                        base: Reg::Rdi,
                        disp: 8,
                    });
                }
                body.push(MachineInstr::AndImm32 {
                    dst: Reg::Rax,
                    imm: 0xff,
                });
                body.push(MachineInstr::PushReg(Reg::Rax));
            }
            Instr::BytesLenU16
            | Instr::ArrayU16Len
            | Instr::ArrayU32Len
            | Instr::ArrayU64Len => {
                if !uses_runtime {
                    return Err(JudeccaError::new(
                        "E9001",
                        "missing runtime ABI for native memory operation",
                        None,
                    ));
                }
                if *stack_depth < 1 {
                    return Err(JudeccaError::new(
                        "E9001",
                        "native memory length stack underflow",
                        None,
                    ));
                }
                let memory_trap_label = memory_trap_label.ok_or_else(|| {
                    JudeccaError::new(
                        "E9001",
                        "missing memory trap label for native memory operation",
                        None,
                    )
                })?;
                let resource_trap_label = resource_trap_label.ok_or_else(|| {
                    JudeccaError::new(
                        "E9001",
                        "missing resource trap label for native memory operation",
                        None,
                    )
                })?;
                let address = native_runtime_address(instruction).ok_or_else(|| {
                    JudeccaError::new("E9001", "missing native memory runtime symbol", None)
                })?;
                body.push(MachineInstr::PopReg(Reg::Rsi));
                native_emit_runtime_call_maybe_aot(
                    Some(instruction),
                    address,
                    uses_context,
                    *stack_depth - 1,
                    aot.as_deref_mut(),
                    body,
                )?;
                native_emit_runtime_error_check(
                    memory_trap_label,
                    resource_trap_label,
                    uses_context,
                    *stack_depth - 1,
                    next_label,
                    aot.as_deref_mut(),
                    body,
                )?;
                let length_mask = match instruction {
                    Instr::BytesLen | Instr::ArrayLen => Some(0xff),
                    Instr::BytesLenU16 | Instr::ArrayU16Len => Some(0xffff),
                    Instr::ArrayU32Len => Some(u32::MAX),
                    Instr::ArrayU64Len => None,
                    _ => unreachable!("native length mask for non-length instruction"),
                };
                if let Some(mask) = length_mask {
                    body.push(MachineInstr::AndImm32 {
                        dst: Reg::Rax,
                        imm: mask,
                    });
                }
                body.push(MachineInstr::PushReg(Reg::Rax));
            }
            Instr::BytesGet | Instr::ArrayGet => {
                if !uses_runtime {
                    return Err(JudeccaError::new(
                        "E9001",
                        "missing runtime ABI for native memory operation",
                        None,
                    ));
                }
                if *stack_depth < 2 {
                    return Err(JudeccaError::new(
                        "E9001",
                        "native memory get stack underflow",
                        None,
                    ));
                }
                let memory_trap_label = memory_trap_label.ok_or_else(|| {
                    JudeccaError::new(
                        "E9001",
                        "missing memory trap label for native memory operation",
                        None,
                    )
                })?;
                body.push(MachineInstr::PopReg(Reg::Rdx));
                body.push(MachineInstr::PopReg(Reg::Rsi));
                if let Some(aot_ctx) = aot.as_deref_mut() {
                    let resource_trap_label = resource_trap_label.ok_or_else(|| {
                        JudeccaError::new(
                            "E9001",
                            "missing resource trap label for native memory operation",
                            None,
                        )
                    })?;
                    let address = native_runtime_address(instruction).ok_or_else(|| {
                        JudeccaError::new("E9001", "missing native memory runtime symbol", None)
                    })?;
                    native_emit_runtime_call_maybe_aot(
                        Some(instruction),
                        address,
                        uses_context,
                        *stack_depth - 2,
                        Some(aot_ctx),
                        body,
                    )?;
                    native_emit_runtime_error_check(
                        memory_trap_label,
                        resource_trap_label,
                        uses_context,
                        *stack_depth - 2,
                        next_label,
                        aot.as_deref_mut(),
                        body,
                    )?;
                    body.push(MachineInstr::AndImm32 {
                        dst: Reg::Rax,
                        imm: 0xff,
                    });
                } else {
                    native_emit_inline_mem_slot_lookup(memory_trap_label, body);
                    body.push(MachineInstr::LoadMem64 {
                        dst: Reg::Rax,
                        base: Reg::Rdi,
                        disp: 8,
                    });
                    body.push(MachineInstr::CmpReg {
                        lhs: Reg::Rdx,
                        rhs: Reg::Rax,
                    });
                    body.push(MachineInstr::Jcc {
                        condition: Condition::AboveEqual,
                        target: memory_trap_label,
                    });
                    body.push(MachineInstr::LoadMem64 {
                        dst: Reg::Rax,
                        base: Reg::Rdi,
                        disp: 0,
                    });
                    body.push(MachineInstr::LoadMemU8Indexed {
                        dst: Reg::Rax,
                        base: Reg::Rax,
                        index: Reg::Rdx,
                    });
                }
                body.push(MachineInstr::PushReg(Reg::Rax));
                *stack_depth -= 1;
            }
            Instr::BytesGetU16
            | Instr::ArrayU16Get
            | Instr::ArrayU32Get
            | Instr::ArrayU64Get => {
                if !uses_runtime {
                    return Err(JudeccaError::new(
                        "E9001",
                        "missing runtime ABI for native memory operation",
                        None,
                    ));
                }
                if *stack_depth < 2 {
                    return Err(JudeccaError::new(
                        "E9001",
                        "native memory get stack underflow",
                        None,
                    ));
                }
                let memory_trap_label = memory_trap_label.ok_or_else(|| {
                    JudeccaError::new(
                        "E9001",
                        "missing memory trap label for native memory operation",
                        None,
                    )
                })?;
                let resource_trap_label = resource_trap_label.ok_or_else(|| {
                    JudeccaError::new(
                        "E9001",
                        "missing resource trap label for native memory operation",
                        None,
                    )
                })?;
                let address = native_runtime_address(instruction).ok_or_else(|| {
                    JudeccaError::new("E9001", "missing native memory runtime symbol", None)
                })?;
                body.push(MachineInstr::PopReg(Reg::Rdx));
                body.push(MachineInstr::PopReg(Reg::Rsi));
                native_emit_runtime_call_maybe_aot(
                    Some(instruction),
                    address,
                    uses_context,
                    *stack_depth - 2,
                    aot.as_deref_mut(),
                    body,
                )?;
                native_emit_runtime_error_check(
                    memory_trap_label,
                    resource_trap_label,
                    uses_context,
                    *stack_depth - 2,
                    next_label,
                    aot.as_deref_mut(),
                    body,
                )?;
                if matches!(instruction, Instr::BytesGet | Instr::ArrayGet) {
                    body.push(MachineInstr::AndImm32 {
                        dst: Reg::Rax,
                        imm: 0xff,
                    });
                }
                body.push(MachineInstr::PushReg(Reg::Rax));
                *stack_depth -= 1;
            }
            Instr::BytesSet | Instr::ArraySet => {
                if !uses_runtime {
                    return Err(JudeccaError::new(
                        "E9001",
                        "missing runtime ABI for native memory operation",
                        None,
                    ));
                }
                if *stack_depth < 3 {
                    return Err(JudeccaError::new(
                        "E9001",
                        "native memory set stack underflow",
                        None,
                    ));
                }
                let memory_trap_label = memory_trap_label.ok_or_else(|| {
                    JudeccaError::new(
                        "E9001",
                        "missing memory trap label for native memory operation",
                        None,
                    )
                })?;
                body.push(MachineInstr::PopReg(Reg::Rcx));
                body.push(MachineInstr::PopReg(Reg::Rdx));
                body.push(MachineInstr::PopReg(Reg::Rsi));
                if let Some(aot_ctx) = aot.as_deref_mut() {
                    let resource_trap_label = resource_trap_label.ok_or_else(|| {
                        JudeccaError::new(
                            "E9001",
                            "missing resource trap label for native memory operation",
                            None,
                        )
                    })?;
                    let address = native_runtime_address(instruction).ok_or_else(|| {
                        JudeccaError::new("E9001", "missing native memory runtime symbol", None)
                    })?;
                    native_emit_runtime_call_maybe_aot(
                        Some(instruction),
                        address,
                        uses_context,
                        *stack_depth - 3,
                        Some(aot_ctx),
                        body,
                    )?;
                    native_emit_runtime_error_check(
                        memory_trap_label,
                        resource_trap_label,
                        uses_context,
                        *stack_depth - 3,
                        next_label,
                        aot.as_deref_mut(),
                        body,
                    )?;
                } else {
                    body.push(MachineInstr::CmpImm32 {
                        dst: Reg::Rcx,
                        imm: 255,
                    });
                    body.push(MachineInstr::Jcc {
                        condition: Condition::Above,
                        target: memory_trap_label,
                    });
                    native_emit_inline_mem_slot_lookup(memory_trap_label, body);
                    body.push(MachineInstr::LoadMem64 {
                        dst: Reg::Rax,
                        base: Reg::Rdi,
                        disp: 8,
                    });
                    body.push(MachineInstr::CmpReg {
                        lhs: Reg::Rdx,
                        rhs: Reg::Rax,
                    });
                    body.push(MachineInstr::Jcc {
                        condition: Condition::AboveEqual,
                        target: memory_trap_label,
                    });
                    body.push(MachineInstr::LoadMem64 {
                        dst: Reg::Rax,
                        base: Reg::Rdi,
                        disp: 0,
                    });
                    body.push(MachineInstr::StoreMemU8Indexed {
                        base: Reg::Rax,
                        index: Reg::Rdx,
                        src: Reg::Rcx,
                    });
                }
                *stack_depth -= 3;
            }
            Instr::BytesSetU16
            | Instr::ArrayU16Set
            | Instr::ArrayU32Set
            | Instr::ArrayU64Set => {
                if !uses_runtime {
                    return Err(JudeccaError::new(
                        "E9001",
                        "missing runtime ABI for native memory operation",
                        None,
                    ));
                }
                if *stack_depth < 3 {
                    return Err(JudeccaError::new(
                        "E9001",
                        "native memory set stack underflow",
                        None,
                    ));
                }
                let memory_trap_label = memory_trap_label.ok_or_else(|| {
                    JudeccaError::new(
                        "E9001",
                        "missing memory trap label for native memory operation",
                        None,
                    )
                })?;
                let resource_trap_label = resource_trap_label.ok_or_else(|| {
                    JudeccaError::new(
                        "E9001",
                        "missing resource trap label for native memory operation",
                        None,
                    )
                })?;
                let address = native_runtime_address(instruction).ok_or_else(|| {
                    JudeccaError::new("E9001", "missing native memory runtime symbol", None)
                })?;
                body.push(MachineInstr::PopReg(Reg::Rcx));
                body.push(MachineInstr::PopReg(Reg::Rdx));
                body.push(MachineInstr::PopReg(Reg::Rsi));
                native_emit_runtime_call_maybe_aot(
                    Some(instruction),
                    address,
                    uses_context,
                    *stack_depth - 3,
                    aot.as_deref_mut(),
                    body,
                )?;
                native_emit_runtime_error_check(
                    memory_trap_label,
                    resource_trap_label,
                    uses_context,
                    *stack_depth - 3,
                    next_label,
                    aot.as_deref_mut(),
                    body,
                )?;
                *stack_depth -= 3;
            }
            Instr::Output
            | Instr::BytesFree
            | Instr::ArrayFree
            | Instr::ArrayU16Free
            | Instr::ArrayU32Free
            | Instr::ArrayU64Free
            | Instr::Utf8Free => {
                if !uses_runtime {
                    return Err(JudeccaError::new(
                        "E9001",
                        "missing runtime ABI for native memory operation",
                        None,
                    ));
                }
                if *stack_depth < 1 {
                    return Err(JudeccaError::new(
                        "E9001",
                        "native memory free stack underflow",
                        None,
                    ));
                }
                let memory_trap_label = memory_trap_label.ok_or_else(|| {
                    JudeccaError::new(
                        "E9001",
                        "missing memory trap label for native memory operation",
                        None,
                    )
                })?;
                let resource_trap_label = resource_trap_label.ok_or_else(|| {
                    JudeccaError::new(
                        "E9001",
                        "missing resource trap label for native memory operation",
                        None,
                    )
                })?;
                let address = native_runtime_address(instruction).ok_or_else(|| {
                    JudeccaError::new("E9001", "missing native memory runtime symbol", None)
                })?;
                body.push(MachineInstr::PopReg(Reg::Rsi));
                native_emit_runtime_call_maybe_aot(
                    Some(instruction),
                    address,
                    uses_context,
                    *stack_depth - 1,
                    aot.as_deref_mut(),
                    body,
                )?;
                native_emit_runtime_error_check(
                    memory_trap_label,
                    resource_trap_label,
                    uses_context,
                    *stack_depth - 1,
                    next_label,
                    aot.as_deref_mut(),
                    body,
                )?;
                *stack_depth -= 1;
            }
            Instr::State | Instr::StateOp(_) => {
                if !uses_context {
                    return Err(JudeccaError::new(
                        "E9001",
                        "missing context ABI for native state operation",
                        None,
                    ));
                }
                if *stack_depth < 2 {
                    return Err(JudeccaError::new(
                        "E9001",
                        "native state operation stack underflow",
                        None,
                    ));
                }
                let trap_label = trap_label.ok_or_else(|| {
                    JudeccaError::new(
                        "E9001",
                        "missing trap label for native state operation",
                        None,
                    )
                })?;
                let variant = match instruction {
                    Instr::State => 0,
                    Instr::StateOp(variant) => *variant,
                    _ => unreachable!(),
                };
                let (state_register, temp_register) =
                    native_context_scratch_registers(value_register, rhs_register)?;
                body.push(MachineInstr::PopReg(rhs_register));
                body.push(MachineInstr::PopReg(value_register));
                if snapshot_slot.is_none() {
                    body.push(MachineInstr::MovImm64 {
                        dst: temp_register,
                        imm: u64::MAX,
                    });
                    body.push(MachineInstr::CmpReg {
                        lhs: NATIVE_CONTEXT_EPOCH_REG,
                        rhs: temp_register,
                    });
                    body.push(MachineInstr::Jcc {
                        condition: Condition::Equal,
                        target: trap_label,
                    });
                    body.push(MachineInstr::MovReg {
                        dst: state_register,
                        src: NATIVE_CONTEXT_STATE_REG,
                    });
                } else {
                    body.push(MachineInstr::LoadStack {
                        dst: state_register,
                        offset: native_local_offset(snapshot_slot.unwrap())?,
                    });
                }
                native_emit_state_variant_body(
                    variant,
                    value_register,
                    rhs_register,
                    state_register,
                    temp_register,
                    next_label,
                    body,
                )?;
                body.push(MachineInstr::AndImm32 {
                    dst: value_register,
                    imm: 0xff,
                });
                if snapshot_slot.is_none() {
                    native_emit_context_advance(temp_register, body);
                }
                body.push(MachineInstr::PushReg(value_register));
                *stack_depth -= 1;
            }
            Instr::Snapshot(snapshot_code) => {
                if !uses_context {
                    return Err(JudeccaError::new(
                        "E9001",
                        "missing context ABI for native snapshot",
                        None,
                    ));
                }
                if let Some(capture_slot) = snapshot_slot {
                    lower_word_code(
                        snapshot_code,
                        argument_registers,
                        value_register,
                        rhs_register,
                        local_base,
                        local_count,
                        functions,
                        call_stack,
                        protected_registers,
                        uses_context,
                        uses_runtime,
                        metered,
                        polled,
                        false,
                        trap_label,
                        memory_trap_label,
                        resource_trap_label,
                        Some(capture_slot),
                        frame_slots,
                        stack_depth,
                        next_label,
                        aot.as_deref_mut(),
                        body,
                    )?;
                    continue;
                }
                let capture_slot = *frame_slots;
                *frame_slots = (*frame_slots).checked_add(1).ok_or_else(|| {
                    JudeccaError::new("E9001", "native snapshot frame slot count overflow", None)
                })?;
                if *frame_slots > MAX_NATIVE_FRAME_SLOTS {
                    return Err(JudeccaError::new(
                        "E9001",
                        format!(
                            "native local frame limit exceeded: max={} actual={}",
                            MAX_NATIVE_FRAME_SLOTS, frame_slots
                        ),
                        None,
                    ));
                }
                body.push(MachineInstr::MovReg {
                    dst: value_register,
                    src: NATIVE_CONTEXT_STATE_REG,
                });
                body.push(MachineInstr::StoreStack {
                    src: value_register,
                    offset: native_local_offset(capture_slot)?,
                });
                lower_word_code(
                    snapshot_code,
                    argument_registers,
                    value_register,
                    rhs_register,
                    local_base,
                    local_count,
                    functions,
                    call_stack,
                    protected_registers,
                    uses_context,
                    uses_runtime,
                    metered,
                    polled,
                    false,
                    trap_label,
                    memory_trap_label,
                    resource_trap_label,
                    Some(capture_slot),
                    frame_slots,
                    stack_depth,
                    next_label,
                    aot.as_deref_mut(),
                    body,
                )?;
                let trap_label = trap_label.ok_or_else(|| {
                    JudeccaError::new(
                        "E9001",
                        "missing trap label for native snapshot commit",
                        None,
                    )
                })?;
                body.push(MachineInstr::MovImm64 {
                    dst: value_register,
                    imm: u64::MAX,
                });
                body.push(MachineInstr::CmpReg {
                    lhs: NATIVE_CONTEXT_EPOCH_REG,
                    rhs: value_register,
                });
                body.push(MachineInstr::Jcc {
                    condition: Condition::Equal,
                    target: trap_label,
                });
                native_emit_context_advance(value_register, body);
            }
            Instr::Call(index) => {
                let functions = functions.ok_or_else(|| {
                    JudeccaError::new(
                        "E9001",
                        "native function call requires program-level lowering",
                        None,
                    )
                })?;
                let callee_index = *index as usize;
                let callee = functions.get(callee_index).ok_or_else(|| {
                    JudeccaError::new(
                        "E9001",
                        format!("native call function index not found: {}", callee_index),
                        None,
                    )
                })?;
                if let Some(aot_ctx) = aot.as_deref_mut() {
                    if snapshot_slot.is_none() {
                        validate_aot_function(callee)?;
                        if *stack_depth < callee.params.len() {
                            return Err(JudeccaError::new(
                                "E9001",
                                "insufficient operand stack for native call arguments",
                                None,
                            ));
                        }
                        let module_callee_index =
                            *aot_ctx.fn_index_map.get(&callee_index).ok_or_else(|| {
                                JudeccaError::new(
                                    "E9001",
                                    format!("missing AOT call target function mapping: {callee_index}"),
                                    None,
                                )
                            })?;
                        let callee_arguments = &SYSV_INTEGER_ARGUMENT_REGS[..callee.params.len()];
                        for register in callee_arguments.iter().rev() {
                            body.push(MachineInstr::PopReg(*register));
                            *stack_depth -= 1;
                        }
                        if aot_ctx.uses_call_depth {
                            let resource_trap = resource_trap_label.ok_or_else(|| {
                                JudeccaError::new(
                                    "E9001",
                                    "missing resource trap label for AOT recursion depth check",
                                    None,
                                )
                            })?;
                            body.push(MachineInstr::CmpImm8 {
                                dst: NATIVE_FUEL_REG,
                                imm: 0,
                            });
                            body.push(MachineInstr::Jcc {
                                condition: Condition::Equal,
                                target: resource_trap,
                            });
                            body.push(MachineInstr::SubImm8 {
                                dst: NATIVE_FUEL_REG,
                                imm: 1,
                            });
                        }
                        let need_pad = *stack_depth % 2 == 1;
                        if need_pad {
                            body.push(MachineInstr::SubImm8 {
                                dst: Reg::Rsp,
                                imm: 8,
                            });
                        }
                        body.push(MachineInstr::CallLocalFn {
                            index: module_callee_index,
                        });
                        if need_pad {
                            body.push(MachineInstr::AddImm8 {
                                dst: Reg::Rsp,
                                imm: 8,
                            });
                        }
                        if aot_ctx.uses_call_depth {
                            body.push(MachineInstr::AddImm8 {
                                dst: NATIVE_FUEL_REG,
                                imm: 1,
                            });
                        }
                        body.push(MachineInstr::CmpImm8 {
                            dst: Reg::Rdx,
                            imm: 0,
                        });
                        body.push(MachineInstr::Jcc {
                            condition: Condition::NotEqual,
                            target: aot_ctx.propagate_trap_label,
                        });
                        body.push(MachineInstr::PushReg(Reg::Rax));
                        *stack_depth += 1;
                        continue;
                    }
                }
                if call_stack.contains(&callee_index) {
                    return Err(JudeccaError::new(
                        "E9001",
                        "recursion is not supported in native pure call inlining",
                        None,
                    ));
                }
                if aot.is_some() {
                    validate_aot_function(callee)?;
                } else {
                    validate_native_word_function(callee)?;
                }
                if *stack_depth < callee.params.len() {
                    return Err(JudeccaError::new(
                        "E9001",
                        "insufficient operand stack for native call arguments",
                        None,
                    ));
                }

                let callee_arguments =
                    SYSV_INTEGER_ARGUMENT_REGS[..callee.params.len()].to_vec();
                let callee_protected = protected_registers.to_vec();
                let (callee_value_register, callee_rhs_register) =
                    native_scratch_registers(&callee_arguments, &callee_protected)?;
                for register in callee_arguments.iter().rev() {
                    body.push(MachineInstr::PopReg(*register));
                    *stack_depth -= 1;
                }

                let callee_base = *frame_slots;
                *frame_slots = (*frame_slots)
                    .checked_add(callee.locals.len())
                    .ok_or_else(|| {
                        JudeccaError::new(
                            "E9001",
                            "native local frame slot count out of range",
                            None,
                        )
                    })?;
                if *frame_slots > MAX_NATIVE_FRAME_SLOTS {
                    return Err(JudeccaError::new(
                        "E9001",
                        format!(
                            "native local frame limit exceeded: max={} actual={}",
                            MAX_NATIVE_FRAME_SLOTS, frame_slots
                        ),
                        None,
                    ));
                }
                for (slot, register) in callee_arguments.iter().enumerate() {
                    body.push(MachineInstr::StoreStack {
                        src: *register,
                        offset: native_local_offset(callee_base + slot)?,
                    });
                }

                let callee_start_depth = *stack_depth;
                call_stack.push(callee_index);
                let result = lower_word_code(
                    &callee.code,
                    &callee_arguments,
                    callee_value_register,
                    callee_rhs_register,
                    callee_base,
                    callee.locals.len(),
                    Some(functions),
                    call_stack,
                    &callee_protected,
                    uses_context,
                    uses_runtime,
                    metered,
                    polled,
                    false,
                    trap_label,
                    memory_trap_label,
                    resource_trap_label,
                    snapshot_slot,
                    frame_slots,
                    stack_depth,
                    next_label,
                    aot.as_deref_mut(),
                    body,
                );
                call_stack.pop();
                result?;
                if *stack_depth != callee_start_depth + 1 {
                    return Err(JudeccaError::new(
                        "E9001",
                        "native call result stack does not hold a single word",
                        None,
                    ));
                }
            }
            Instr::Repeat { count, body: repeat_code } => {
                let repeat_stack_depth = *stack_depth;
                let should_unroll = *count == 0
                    || (*count <= MAX_NATIVE_REPEAT_UNROLL_COUNT
                        && (*count as usize).saturating_mul(repeat_body_cost(repeat_code))
                            <= MAX_NATIVE_REPEAT_UNROLL_INSTRS);
                if should_unroll {
                    for _ in 0..*count {
                        lower_word_code(
                            repeat_code,
                            argument_registers,
                            value_register,
                            rhs_register,
                            local_base,
                            local_count,
                            functions,
                            call_stack,
                            protected_registers,
                            uses_context,
                            uses_runtime,
                            metered,
                            polled,
                            false,
                            trap_label,
                            memory_trap_label,
                            resource_trap_label,
                            snapshot_slot,
                            frame_slots,
                            stack_depth,
                            next_label,
                            aot.as_deref_mut(),
                            body,
                        )?;
                        if *stack_depth != repeat_stack_depth {
                            return Err(JudeccaError::new(
                                "E9001",
                                "native repeat body does not preserve operand stack depth",
                                None,
                            ));
                        }
                    }
                } else {
                    // Keep the iteration counter in a reserved RBP slot so
                    // the operand stack and nested lowering can use scratch
                    // registers freely.
                    let counter_slot = *frame_slots;
                    *frame_slots = (*frame_slots).checked_add(1).ok_or_else(|| {
                        JudeccaError::new("E9001", "native repeat counter slot overflow", None)
                    })?;
                    if *frame_slots > MAX_NATIVE_FRAME_SLOTS {
                        return Err(JudeccaError::new(
                            "E9001",
                            format!(
                                "native local frame limit exceeded: max={} actual={}",
                                MAX_NATIVE_FRAME_SLOTS, frame_slots
                            ),
                            None,
                        ));
                    }
                    let start_label = native_fresh_label(next_label)?;
                    let counter_offset = native_local_offset(counter_slot)?;

                    // `should_unroll` already handled `*count == 0`, so `*count >= 1`
                    // and a bottom-tested loop eliminates the unconditional back-edge jmp.
                    body.push(MachineInstr::MovImm64 {
                        dst: value_register,
                        imm: u64::from(*count),
                    });
                    body.push(MachineInstr::StoreStack {
                        src: value_register,
                        offset: counter_offset,
                    });
                    body.push(MachineInstr::Label(start_label));

                    lower_word_code(
                        repeat_code,
                        argument_registers,
                        value_register,
                        rhs_register,
                        local_base,
                        local_count,
                        functions,
                        call_stack,
                        protected_registers,
                        uses_context,
                        uses_runtime,
                        metered,
                        polled,
                        false,
                        trap_label,
                        memory_trap_label,
                        resource_trap_label,
                        snapshot_slot,
                        frame_slots,
                        stack_depth,
                        next_label,
                        aot.as_deref_mut(),
                        body,
                    )?;
                    if *stack_depth != repeat_stack_depth {
                        return Err(JudeccaError::new(
                            "E9001",
                            "native repeat body does not preserve operand stack depth",
                            None,
                        ));
                    }
                    body.push(MachineInstr::LoadStack {
                        dst: value_register,
                        offset: counter_offset,
                    });
                    body.push(MachineInstr::SubImm8 {
                        dst: value_register,
                        imm: 1,
                    });
                    // StoreStack (`mov [rbp+disp], reg`) preserves EFLAGS, so ZF from SubImm8
                    // directly drives the loop back-edge branch.
                    body.push(MachineInstr::StoreStack {
                        src: value_register,
                        offset: counter_offset,
                    });
                    body.push(MachineInstr::Jcc {
                        condition: Condition::NotEqual,
                        target: start_label,
                    });
                }
            }
            Instr::Branch {
                then_code,
                else_code,
            } => {
                if *stack_depth < 1 {
                    return Err(JudeccaError::new(
                        "E9001",
                        "native branch condition stack underflow",
                        None,
                    ));
                }
                let then_label = *next_label;
                *next_label = (*next_label).checked_add(1).ok_or_else(|| {
                    JudeccaError::new("E9001", "too many native labels", None)
                })?;
                let end_label = *next_label;
                *next_label = (*next_label).checked_add(1).ok_or_else(|| {
                    JudeccaError::new("E9001", "too many native labels", None)
                })?;

                body.push(MachineInstr::PopReg(rhs_register));
                body.push(MachineInstr::CmpImm8 {
                    dst: rhs_register,
                    imm: 0,
                });
                body.push(MachineInstr::Jcc {
                    condition: Condition::NotEqual,
                    target: then_label,
                });
                *stack_depth -= 1;
                let branch_input_depth = *stack_depth;

                lower_word_code(
                    else_code,
                    argument_registers,
                    value_register,
                    rhs_register,
                    local_base,
                    local_count,
                    functions,
                    call_stack,
                    protected_registers,
                    uses_context,
                    uses_runtime,
                    metered,
                    polled,
                    false,
                    trap_label,
                    memory_trap_label,
                    resource_trap_label,
                    snapshot_slot,
                    frame_slots,
                    stack_depth,
                    next_label,
                    aot.as_deref_mut(),
                    body,
                )?;
                let else_depth = *stack_depth;
                body.push(MachineInstr::Jmp { target: end_label });
                body.push(MachineInstr::Label(then_label));

                *stack_depth = branch_input_depth;
                lower_word_code(
                    then_code,
                    argument_registers,
                    value_register,
                    rhs_register,
                    local_base,
                    local_count,
                    functions,
                    call_stack,
                    protected_registers,
                    uses_context,
                    uses_runtime,
                    metered,
                    polled,
                    false,
                    trap_label,
                    memory_trap_label,
                    resource_trap_label,
                    snapshot_slot,
                    frame_slots,
                    stack_depth,
                    next_label,
                    aot.as_deref_mut(),
                    body,
                )?;
                let then_depth = *stack_depth;
                if then_depth != else_depth {
                    return Err(JudeccaError::new(
                        "E9001",
                        format!(
                            "native branch stack depths do not converge: then={} else={}",
                            then_depth, else_depth
                        ),
                        None,
                    ));
                }
                body.push(MachineInstr::Label(end_label));
                *stack_depth = else_depth;
            }
            Instr::ResultOk if aot.is_some() => {
                if *stack_depth < 1 {
                    return Err(JudeccaError::new("E9001", "native result_ok stack underflow", None));
                }
                body.push(MachineInstr::PopReg(value_register));
                body.push(MachineInstr::AndImm32 { dst: value_register, imm: 0xff });
                body.push(MachineInstr::MovImm64 { dst: rhs_register, imm: 0x100 });
                body.push(MachineInstr::OrReg { dst: value_register, src: rhs_register });
                body.push(MachineInstr::PushReg(value_register));
            }
            Instr::ResultErr if aot.is_some() => {
                if *stack_depth < 1 {
                    return Err(JudeccaError::new("E9001", "native result_err stack underflow", None));
                }
                body.push(MachineInstr::PopReg(value_register));
                body.push(MachineInstr::AndImm32 { dst: value_register, imm: 0xff });
                body.push(MachineInstr::PushReg(value_register));
            }
            Instr::ResultIsOk if aot.is_some() => {
                if *stack_depth < 1 {
                    return Err(JudeccaError::new("E9001", "native result_is_ok stack underflow", None));
                }
                body.push(MachineInstr::PopReg(value_register));
                body.push(MachineInstr::ShrImm8 { dst: value_register, imm: 8 });
                body.push(MachineInstr::AndImm32 { dst: value_register, imm: 1 });
                body.push(MachineInstr::PushReg(value_register));
            }
            Instr::ResultUnwrap if aot.is_some() => {
                if *stack_depth < 1 {
                    return Err(JudeccaError::new("E9001", "native result_unwrap stack underflow", None));
                }
                let trap = trap_label.ok_or_else(|| {
                    JudeccaError::new("E9001", "missing trap label for native result_unwrap", None)
                })?;
                body.push(MachineInstr::PopReg(value_register));
                body.push(MachineInstr::CmpImm32 { dst: value_register, imm: 0x100 });
                body.push(MachineInstr::Jcc { condition: Condition::Below, target: trap });
                body.push(MachineInstr::AndImm32 { dst: value_register, imm: 0xff });
                body.push(MachineInstr::PushReg(value_register));
            }
            Instr::ResultUnwrapOr if aot.is_some() => {
                if *stack_depth < 2 {
                    return Err(JudeccaError::new("E9001", "native result_unwrap_or stack underflow", None));
                }
                body.push(MachineInstr::PopReg(rhs_register));
                body.push(MachineInstr::PopReg(value_register));
                body.push(MachineInstr::CmpImm32 { dst: value_register, imm: 0x100 });
                body.push(MachineInstr::Cmovcc {
                    condition: Condition::Below,
                    dst: value_register,
                    src: rhs_register,
                });
                body.push(MachineInstr::AndImm32 { dst: value_register, imm: 0xff });
                body.push(MachineInstr::PushReg(value_register));
                *stack_depth -= 1;
            }
            Instr::ResultError if aot.is_some() => {
                if *stack_depth < 1 {
                    return Err(JudeccaError::new("E9001", "native result_error stack underflow", None));
                }
                let trap = trap_label.ok_or_else(|| {
                    JudeccaError::new("E9001", "missing trap label for native result_error", None)
                })?;
                body.push(MachineInstr::PopReg(value_register));
                body.push(MachineInstr::CmpImm32 { dst: value_register, imm: 0x100 });
                body.push(MachineInstr::Jcc { condition: Condition::AboveEqual, target: trap });
                body.push(MachineInstr::AndImm32 { dst: value_register, imm: 0xff });
                body.push(MachineInstr::PushReg(value_register));
            }
            Instr::RecordMake if aot.is_some() => {
                if *stack_depth < 2 {
                    return Err(JudeccaError::new("E9001", "native record_make stack underflow", None));
                }
                body.push(MachineInstr::PopReg(rhs_register));
                body.push(MachineInstr::PopReg(value_register));
                body.push(MachineInstr::AndImm32 { dst: value_register, imm: 0xff });
                body.push(MachineInstr::AndImm32 { dst: rhs_register, imm: 0xff });
                body.push(MachineInstr::ShlImm8 { dst: rhs_register, imm: 8 });
                body.push(MachineInstr::OrReg { dst: value_register, src: rhs_register });
                body.push(MachineInstr::PushReg(value_register));
                *stack_depth -= 1;
            }
            Instr::RecordFirst if aot.is_some() => {
                if *stack_depth < 1 {
                    return Err(JudeccaError::new("E9001", "native record_first stack underflow", None));
                }
                body.push(MachineInstr::PopReg(value_register));
                body.push(MachineInstr::AndImm32 { dst: value_register, imm: 0xff });
                body.push(MachineInstr::PushReg(value_register));
            }
            Instr::RecordSecond if aot.is_some() => {
                if *stack_depth < 1 {
                    return Err(JudeccaError::new("E9001", "native record_second stack underflow", None));
                }
                body.push(MachineInstr::PopReg(value_register));
                body.push(MachineInstr::ShrImm8 { dst: value_register, imm: 8 });
                body.push(MachineInstr::AndImm32 { dst: value_register, imm: 0xff });
                body.push(MachineInstr::PushReg(value_register));
            }
            Instr::RecordGet if aot.is_some() => {
                if *stack_depth < 2 {
                    return Err(JudeccaError::new("E9001", "native record_get stack underflow", None));
                }
                let trap = trap_label.ok_or_else(|| {
                    JudeccaError::new("E9001", "missing trap label for native record_get", None)
                })?;
                body.push(MachineInstr::PopReg(Reg::Rcx));
                body.push(MachineInstr::PopReg(Reg::Rax));
                body.push(MachineInstr::CmpImm8 { dst: Reg::Rcx, imm: 8 });
                body.push(MachineInstr::Jcc { condition: Condition::AboveEqual, target: trap });
                body.push(MachineInstr::ShlImm8 { dst: Reg::Rcx, imm: 3 });
                body.push(MachineInstr::ShiftRightCl { dst: Reg::Rax });
                body.push(MachineInstr::AndImm32 { dst: Reg::Rax, imm: 0xff });
                body.push(MachineInstr::PushReg(Reg::Rax));
                *stack_depth -= 1;
            }
            Instr::RecordWithFirst if aot.is_some() => {
                if *stack_depth < 2 {
                    return Err(JudeccaError::new("E9001", "native record_with_first stack underflow", None));
                }
                body.push(MachineInstr::PopReg(rhs_register));
                body.push(MachineInstr::PopReg(value_register));
                body.push(MachineInstr::AndImm32 { dst: rhs_register, imm: 0xff });
                body.push(MachineInstr::ShrImm8 { dst: value_register, imm: 8 });
                body.push(MachineInstr::ShlImm8 { dst: value_register, imm: 8 });
                body.push(MachineInstr::OrReg { dst: value_register, src: rhs_register });
                body.push(MachineInstr::PushReg(value_register));
                *stack_depth -= 1;
            }
            Instr::RecordWithSecond if aot.is_some() => {
                if *stack_depth < 2 {
                    return Err(JudeccaError::new("E9001", "native record_with_second stack underflow", None));
                }
                body.push(MachineInstr::PopReg(rhs_register));
                body.push(MachineInstr::PopReg(value_register));
                body.push(MachineInstr::AndImm32 { dst: rhs_register, imm: 0xff });
                body.push(MachineInstr::ShlImm8 { dst: rhs_register, imm: 8 });
                body.push(MachineInstr::PushReg(rhs_register));
                body.push(MachineInstr::MovImm64 { dst: rhs_register, imm: !0xff00u64 });
                body.push(MachineInstr::AndReg { dst: value_register, src: rhs_register });
                body.push(MachineInstr::PopReg(rhs_register));
                body.push(MachineInstr::OrReg { dst: value_register, src: rhs_register });
                body.push(MachineInstr::PushReg(value_register));
                *stack_depth -= 1;
            }
            Instr::RecordMakeNamed { field_count, .. } if aot.is_some() => {
                let count = *field_count as usize;
                if count == 0 || count > crate::MAX_RECORD_FIELDS || *stack_depth < count {
                    return Err(JudeccaError::new("E9001", "invalid field count for native record_make_named", None));
                }
                body.push(MachineInstr::MovImm64 { dst: value_register, imm: 0 });
                for field in (0..count).rev() {
                    body.push(MachineInstr::PopReg(rhs_register));
                    body.push(MachineInstr::AndImm32 { dst: rhs_register, imm: 0xff });
                    if field > 0 {
                        body.push(MachineInstr::ShlImm8 {
                            dst: rhs_register,
                            imm: (field * 8) as u8,
                        });
                    }
                    body.push(MachineInstr::OrReg { dst: value_register, src: rhs_register });
                    *stack_depth -= 1;
                }
                body.push(MachineInstr::PushReg(value_register));
                *stack_depth += 1;
            }
            Instr::RecordGetNamed { field, .. } if aot.is_some() => {
                if *stack_depth < 1 || *field as usize >= crate::MAX_RECORD_FIELDS {
                    return Err(JudeccaError::new("E9001", "native record_get_named error", None));
                }
                body.push(MachineInstr::PopReg(value_register));
                if *field > 0 {
                    body.push(MachineInstr::ShrImm8 {
                        dst: value_register,
                        imm: field * 8,
                    });
                }
                body.push(MachineInstr::AndImm32 { dst: value_register, imm: 0xff });
                body.push(MachineInstr::PushReg(value_register));
            }
            Instr::RecordWithNamed { field, .. } if aot.is_some() => {
                if *stack_depth < 2 || *field as usize >= crate::MAX_RECORD_FIELDS {
                    return Err(JudeccaError::new("E9001", "native record_with_named error", None));
                }
                let shift = *field * 8;
                let clear_mask = !(0xffu64 << (shift as u32));
                body.push(MachineInstr::PopReg(rhs_register));
                body.push(MachineInstr::PopReg(value_register));
                body.push(MachineInstr::AndImm32 { dst: rhs_register, imm: 0xff });
                if shift > 0 {
                    body.push(MachineInstr::ShlImm8 { dst: rhs_register, imm: shift });
                }
                body.push(MachineInstr::PushReg(rhs_register));
                body.push(MachineInstr::MovImm64 { dst: rhs_register, imm: clear_mask });
                body.push(MachineInstr::AndReg { dst: value_register, src: rhs_register });
                body.push(MachineInstr::PopReg(rhs_register));
                body.push(MachineInstr::OrReg { dst: value_register, src: rhs_register });
                body.push(MachineInstr::PushReg(value_register));
                *stack_depth -= 1;
            }
            _ => return Err(JudeccaError::new(
                "E9001",
                "native word lowering currently supports load/literal/stack/arithmetic/compare/branch/repeat/call and typed memory/UTF-8 runtime operations",
                None,
            )),
        }
    }
    Ok(())
}

/// Lower a scalar function after checking the subset accepted by this
/// native backend.
fn validate_native_word_function(function: &FunctionCode) -> Result<(), JudeccaError> {
    let is_scalar = |ty: &ValueType| {
        matches!(
            ty,
            ValueType::Word | ValueType::Bool | ValueType::U16 | ValueType::U32 | ValueType::U64
        )
    };
    if function.params.iter().any(|ty| !is_scalar(ty))
        || function.returns.len() != 1
        || !function.returns.iter().all(is_scalar)
    {
        return Err(JudeccaError::new(
            "E9001",
            "native scalar lowering currently only supports word/bool/u16/u32/u64 -> word/bool/u16/u32/u64 functions",
            None,
        ));
    }
    if function.dynamic {
        return Err(JudeccaError::new(
            "E9001",
            "native lowering does not currently support dynamic functions",
            None,
        ));
    }
    let allowed_effects = Effects::MAY_TRAP
        | Effects::CTX_READ
        | Effects::CTX_ADVANCE
        | Effects::OPENS_SNAPSHOT
        | Effects::IO
        | Effects::MEM_READ
        | Effects::MEM_WRITE
        | Effects::ALLOC
        | Effects::FREE;
    let unsupported_effects = function.effects.0 & !allowed_effects.0;
    if unsupported_effects != Effects::NONE.0 {
        return Err(JudeccaError::new(
            "E9001",
            "native scalar lowering currently only supports checked/context/snapshot/output/bytes-array/typed-array/UTF-8 runtime effects",
            None,
        ));
    }
    if function.params.len() > SYSV_INTEGER_ARGUMENT_REGS.len() {
        return Err(JudeccaError::new(
            "E9001",
            "native word lowering currently supports up to 6 System V integer arguments",
            None,
        ));
    }
    if function.locals.len() < function.params.len() {
        return Err(JudeccaError::new(
            "E9001",
            "function local metadata is shorter than parameter list",
            None,
        ));
    }
    Ok(())
}

fn native_scalar_mask(ty: ValueType) -> Option<u32> {
    match ty {
        ValueType::Word => Some(0xff),
        ValueType::Bool => Some(1),
        ValueType::U16 => Some(0xffff),
        ValueType::U32 => Some(u32::MAX),
        ValueType::U64 => None,
        _ => None,
    }
}

fn peephole_optimize_body(body: Vec<MachineInstr>) -> Vec<MachineInstr> {
    // Pass 1: collapse adjacent PushReg(a) + PopReg(b) pairs (preserving push/pop balance
    // and EFLAGS; never crosses labels or control flow).
    let mut pass1 = Vec::with_capacity(body.len());
    for instr in body {
        if let (Some(MachineInstr::PushReg(src)), MachineInstr::PopReg(dst)) =
            (pass1.last().copied(), instr)
        {
            if src != Reg::Rsp && dst != Reg::Rsp {
                pass1.pop();
                if src != dst {
                    pass1.push(MachineInstr::MovReg { dst, src });
                }
                continue;
            }
        }
        pass1.push(instr);
    }

    // Pass 2: fold LoadStack/MovImm64 -> MovReg(dst, tmp) when `tmp` is immediately
    // overwritten without being read by the following instruction, and drop no-op MovReg.
    let mut pass2 = Vec::with_capacity(pass1.len());
    let mut i = 0usize;
    while i < pass1.len() {
        if let MachineInstr::MovReg { dst, src } = pass1[i] {
            if dst == src {
                i += 1;
                continue;
            }
        }
        if i + 2 < pass1.len() {
            if let MachineInstr::MovReg { dst: b, src: a2 } = pass1[i + 1] {
                if b != Reg::Rbp && b != Reg::Rsp {
                    let overwrites_a = |a: Reg| {
                        matches!(
                            pass1[i + 2],
                            MachineInstr::PopReg(r)
                                | MachineInstr::MovImm64 { dst: r, .. }
                                | MachineInstr::LoadStack { dst: r, .. }
                                if r == a
                        )
                    };
                    match pass1[i] {
                        MachineInstr::LoadStack { dst: a, offset }
                            if a == a2 && overwrites_a(a) =>
                        {
                            pass2.push(MachineInstr::LoadStack { dst: b, offset });
                            i += 2;
                            continue;
                        }
                        MachineInstr::MovImm64 { dst: a, imm } if a == a2 && overwrites_a(a) => {
                            pass2.push(MachineInstr::MovImm64 { dst: b, imm });
                            i += 2;
                            continue;
                        }
                        _ => {}
                    }
                }
            }
        }
        pass2.push(pass1[i]);
        i += 1;
    }
    pass2
}

fn lower_word_function_inner(
    function: &FunctionCode,
    functions: Option<&[FunctionCode]>,
    call_stack: &mut Vec<usize>,
    metered: bool,
    polled: bool,
    skip_final_fuel: bool,
) -> Result<MachineFunction, JudeccaError> {
    validate_native_word_function(function)?;
    if metered && polled {
        return Err(JudeccaError::new(
            "E9001",
            "native metered and polled profiles cannot be enabled simultaneously",
            None,
        ));
    }

    let argument_registers = SYSV_INTEGER_ARGUMENT_REGS[..function.params.len()].to_vec();
    let uses_context = function.effects.0 & (Effects::CTX_READ.0 | Effects::CTX_ADVANCE.0) != 0;
    let memory_effects = Effects::MEM_READ | Effects::MEM_WRITE | Effects::ALLOC | Effects::FREE;
    let runtime_effects = memory_effects | Effects::IO;
    let uses_runtime = function.effects.intersects(runtime_effects);
    let uses_r13_budget = metered || polled;
    let mut context_protected = Vec::new();
    if uses_context {
        context_protected.push(NATIVE_CONTEXT_STATE_REG);
        context_protected.push(NATIVE_CONTEXT_EPOCH_REG);
    }
    if uses_runtime {
        context_protected.push(NATIVE_RUNTIME_REG);
    }
    let (value_register, rhs_register) =
        native_scratch_registers(&argument_registers, &context_protected)?;
    let mut frame_slots = function.locals.len();
    if frame_slots > MAX_NATIVE_FRAME_SLOTS {
        return Err(JudeccaError::new(
            "E9001",
            format!(
                "native local frame limit exceeded: max={} actual={}",
                MAX_NATIVE_FRAME_SLOTS, frame_slots
            ),
            None,
        ));
    }
    let mut stack_depth = 0usize;
    let mut next_label = 0u32;
    let trap_label = if function
        .effects
        .intersects(Effects::MAY_TRAP | Effects::CTX_ADVANCE)
    {
        let label = next_label;
        next_label = next_label
            .checked_add(1)
            .ok_or_else(|| JudeccaError::new("E9001", "too many native labels", None))?;
        Some(label)
    } else {
        None
    };
    let memory_trap_label = if uses_runtime {
        let label = next_label;
        next_label = next_label
            .checked_add(1)
            .ok_or_else(|| JudeccaError::new("E9001", "too many native labels", None))?;
        Some(label)
    } else {
        None
    };
    let resource_trap_label = if uses_r13_budget || uses_runtime {
        let label = next_label;
        next_label = next_label
            .checked_add(1)
            .ok_or_else(|| JudeccaError::new("E9001", "too many native labels", None))?;
        Some(label)
    } else {
        None
    };
    let epilogue_label =
        if trap_label.is_some() || memory_trap_label.is_some() || resource_trap_label.is_some() {
            let label = next_label;
            next_label = next_label.checked_add(1).ok_or_else(|| {
                JudeccaError::new("E9001", "too many native labels", None)
            })?;
            Some(label)
        } else {
            None
        };
    let mut body = Vec::new();

    lower_word_code(
        &function.code,
        &argument_registers,
        value_register,
        rhs_register,
        0,
        function.locals.len(),
        functions,
        call_stack,
        &context_protected,
        uses_context,
        uses_runtime,
        metered,
        polled,
        skip_final_fuel,
        trap_label,
        memory_trap_label,
        resource_trap_label,
        None,
        &mut frame_slots,
        &mut stack_depth,
        &mut next_label,
        None,
        &mut body,
    )?;

    if stack_depth != 1 {
        return Err(JudeccaError::new(
            "E9001",
            "native lowering result stack does not hold a single word",
            None,
        ));
    }

    let mut full_body = Vec::new();
    if uses_r13_budget {
        // R13 is callee-saved in System V. It carries the caller-provided fuel
        // or release-poll budget counter while the generated body executes.
        full_body.push(MachineInstr::PushReg(NATIVE_FUEL_REG));
    }
    if uses_runtime {
        // R12 is callee-saved in System V. The runtime context is an ABI
        // input, so generated code must restore it before returning to Rust.
        full_body.push(MachineInstr::PushReg(NATIVE_RUNTIME_REG));
    }
    full_body.extend([
        MachineInstr::PushReg(Reg::Rbp),
        MachineInstr::MovReg {
            dst: Reg::Rbp,
            src: Reg::Rsp,
        },
    ]);
    if frame_slots > 0 || uses_runtime {
        full_body.push(MachineInstr::MovImm64 {
            dst: Reg::Rax,
            imm: 0,
        });
        for _ in 0..frame_slots {
            full_body.push(MachineInstr::PushReg(Reg::Rax));
        }
        // After saving R12, RSP is 8 mod 16 immediately below RBP.
        // Runtime calls need an aligned pre-call stack, so add a pad only
        // when the local frame has even parity.
        let saved_metering_registers = usize::from(uses_r13_budget);
        if uses_runtime && (frame_slots + saved_metering_registers) % 2 == 0 {
            full_body.push(MachineInstr::PushReg(Reg::Rax));
        }
    }
    for (slot, register) in argument_registers.iter().enumerate() {
        full_body.push(MachineInstr::StoreStack {
            src: *register,
            offset: native_local_offset(slot)?,
        });
    }
    full_body.extend(peephole_optimize_body(body));
    full_body.push(MachineInstr::PopReg(Reg::Rax));
    if let Some(mask) = native_scalar_mask(function.returns[0]) {
        full_body.push(MachineInstr::AndImm32 {
            dst: Reg::Rax,
            imm: mask,
        });
    }
    if let Some(epilogue_label) = epilogue_label {
        full_body.push(MachineInstr::MovImm64 {
            dst: Reg::Rdx,
            imm: 0,
        });
        full_body.push(MachineInstr::Jmp {
            target: epilogue_label,
        });
        if let Some(trap_label) = trap_label {
            full_body.push(MachineInstr::Label(trap_label));
            full_body.push(MachineInstr::MovImm64 {
                dst: Reg::Rax,
                imm: NATIVE_E3001_CODE,
            });
            full_body.push(MachineInstr::MovImm64 {
                dst: Reg::Rdx,
                imm: 1,
            });
            full_body.push(MachineInstr::Jmp {
                target: epilogue_label,
            });
        }
        if let Some(memory_trap_label) = memory_trap_label {
            full_body.push(MachineInstr::Label(memory_trap_label));
            full_body.push(MachineInstr::MovImm64 {
                dst: Reg::Rax,
                imm: crate::native_runtime::NATIVE_MEMORY_ERROR_CODE,
            });
            full_body.push(MachineInstr::MovImm64 {
                dst: Reg::Rdx,
                imm: 1,
            });
            full_body.push(MachineInstr::Jmp {
                target: epilogue_label,
            });
        }
        if let Some(resource_trap_label) = resource_trap_label {
            full_body.push(MachineInstr::Label(resource_trap_label));
            full_body.push(MachineInstr::MovImm64 {
                dst: Reg::Rax,
                imm: crate::native_runtime::NATIVE_RESOURCE_ERROR_CODE,
            });
            full_body.push(MachineInstr::MovImm64 {
                dst: Reg::Rdx,
                imm: 1,
            });
            full_body.push(MachineInstr::Jmp {
                target: epilogue_label,
            });
        }
        full_body.push(MachineInstr::Label(epilogue_label));
        if metered {
            // R8 is caller-saved and is returned through the native bridge as
            // the remaining fuel counter before R13 is restored.
            full_body.push(MachineInstr::MovReg {
                dst: Reg::R8,
                src: NATIVE_FUEL_REG,
            });
        }
    }
    full_body.push(MachineInstr::MovReg {
        dst: Reg::Rsp,
        src: Reg::Rbp,
    });
    full_body.push(MachineInstr::PopReg(Reg::Rbp));
    if uses_runtime {
        full_body.push(MachineInstr::PopReg(NATIVE_RUNTIME_REG));
    }
    if uses_r13_budget {
        full_body.push(MachineInstr::PopReg(NATIVE_FUEL_REG));
    }
    full_body.push(MachineInstr::Ret);
    let mut machine =
        MachineFunction::new(function.name.clone(), full_body).with_params(argument_registers);
    if uses_context {
        machine = machine.with_context();
    }
    if uses_runtime {
        machine = machine.with_runtime();
    }
    if epilogue_label.is_some() {
        machine = machine.with_trap_status();
    }
    if metered {
        machine = machine.with_fuel();
    }
    if polled {
        machine = machine.with_poll();
    }
    machine.encode()?;
    Ok(machine)
}

/// Lower one scalar function without resolving source-level calls.
pub fn lower_word_function(function: &FunctionCode) -> Result<MachineFunction, JudeccaError> {
    let mut call_stack = Vec::new();
    lower_word_function_inner(function, None, &mut call_stack, false, false, false)
}

/// Lower one scalar function with an R13 fuel counter.
pub fn lower_word_function_metered(
    function: &FunctionCode,
) -> Result<MachineFunction, JudeccaError> {
    let mut call_stack = Vec::new();
    lower_word_function_inner(function, None, &mut call_stack, true, false, false)
}

/// Lower one scalar function and inline supported static pure calls.
pub fn lower_word_program_function(
    functions: &[FunctionCode],
    index: usize,
) -> Result<MachineFunction, JudeccaError> {
    if index >= functions.len() {
        return Err(JudeccaError::new(
            "E9001",
            format!("native program function index not found: {}", index),
            None,
        ));
    }
    let mut call_stack = vec![index];
    lower_word_function_inner(
        &functions[index],
        Some(functions),
        &mut call_stack,
        false,
        false,
        false,
    )
}

/// Lower one program function with deterministic poll checks and inline supported static calls.
pub fn lower_word_program_function_polled(
    functions: &[FunctionCode],
    index: usize,
) -> Result<MachineFunction, JudeccaError> {
    if index >= functions.len() {
        return Err(JudeccaError::new(
            "E9001",
            format!("native program function index not found: {index}"),
            None,
        ));
    }
    let mut call_stack = vec![index];
    lower_word_function_inner(
        &functions[index],
        Some(functions),
        &mut call_stack,
        false,
        true,
        false,
    )
}

/// Lower the synthetic top-level main entry with deterministic poll checks.
pub fn lower_word_program_function_polled_main(
    functions: &[FunctionCode],
    index: usize,
) -> Result<MachineFunction, JudeccaError> {
    lower_word_program_function_polled(functions, index)
}

/// Lower one program function with fuel metering and inline supported static calls.
pub fn lower_word_program_function_metered(
    functions: &[FunctionCode],
    index: usize,
) -> Result<MachineFunction, JudeccaError> {
    if index >= functions.len() {
        return Err(JudeccaError::new(
            "E9001",
            format!("native program function index not found: {index}"),
            None,
        ));
    }
    let mut call_stack = vec![index];
    lower_word_function_inner(
        &functions[index],
        Some(functions),
        &mut call_stack,
        true,
        false,
        false,
    )
}

/// Lower the synthetic top-level main entry while excluding its private dummy
/// return word from fuel accounting.
pub fn lower_word_program_function_metered_main(
    functions: &[FunctionCode],
    index: usize,
) -> Result<MachineFunction, JudeccaError> {
    if index >= functions.len() {
        return Err(JudeccaError::new(
            "E9001",
            format!("native program function index not found: {index}"),
            None,
        ));
    }
    let mut call_stack = vec![index];
    lower_word_function_inner(
        &functions[index],
        Some(functions),
        &mut call_stack,
        true,
        false,
        true,
    )
}

/// Multi-function AOT module lowered for hardened/standalone ELF emission.
#[derive(Clone, Debug)]
pub struct AotModule {
    pub functions: Vec<MachineFunction>,
    pub entry_index: usize,
    pub is_main_entry: bool,
    pub uses_context: bool,
    pub uses_runtime: bool,
    pub uses_call_depth: bool,
    pub entry_param_types: Vec<ValueType>,
    pub entry_return_type: ValueType,
}

fn is_aot_value_type(ty: &ValueType) -> bool {
    matches!(
        ty,
        ValueType::Word
            | ValueType::Bool
            | ValueType::U16
            | ValueType::U32
            | ValueType::U64
            | ValueType::Result
            | ValueType::Record(_)
            | ValueType::Bytes
            | ValueType::Array
            | ValueType::ArrayU16
            | ValueType::ArrayU32
            | ValueType::ArrayU64
            | ValueType::Utf8
    )
}

fn validate_aot_function(function: &FunctionCode) -> Result<(), JudeccaError> {
    if function.params.iter().any(|ty| !is_aot_value_type(ty))
        || function.returns.len() != 1
        || !function.returns.iter().all(is_aot_value_type)
    {
        return Err(JudeccaError::new(
            "E9001",
            "unsupported function signature for AOT lowering",
            None,
        ));
    }
    if function.params.len() > SYSV_INTEGER_ARGUMENT_REGS.len() {
        return Err(JudeccaError::new(
            "E9001",
            "AOT lowering currently supports up to 6 System V integer arguments",
            None,
        ));
    }
    if function.locals.len() < function.params.len() {
        return Err(JudeccaError::new(
            "E9001",
            "function local metadata is shorter than parameter list",
            None,
        ));
    }
    Ok(())
}

fn collect_code_callees(code: &[Instr], out: &mut Vec<usize>) {
    for instr in code {
        match instr {
            Instr::Call(idx) => out.push(*idx as usize),
            Instr::Snapshot(inner) => collect_code_callees(inner, out),
            Instr::Branch {
                then_code,
                else_code,
            } => {
                collect_code_callees(then_code, out);
                collect_code_callees(else_code, out);
            }
            Instr::Repeat { body, .. } => collect_code_callees(body, out),
            _ => {}
        }
    }
}

fn code_uses_context(code: &[Instr]) -> bool {
    for instr in code {
        match instr {
            Instr::State | Instr::StateOp(_) | Instr::Snapshot(_) => return true,
            Instr::Branch {
                then_code,
                else_code,
            } => {
                if code_uses_context(then_code) || code_uses_context(else_code) {
                    return true;
                }
            }
            Instr::Repeat { body, .. } => {
                if code_uses_context(body) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn code_uses_runtime(code: &[Instr]) -> bool {
    for instr in code {
        match instr {
            Instr::Output
            | Instr::BytesAlloc
            | Instr::BytesAllocU16
            | Instr::BytesLen
            | Instr::BytesLenU16
            | Instr::BytesGet
            | Instr::BytesGetU16
            | Instr::BytesSet
            | Instr::BytesSetU16
            | Instr::BytesFree
            | Instr::ArrayAlloc
            | Instr::ArrayLen
            | Instr::ArrayGet
            | Instr::ArraySet
            | Instr::ArrayFree
            | Instr::ArrayU16Alloc
            | Instr::ArrayU16Len
            | Instr::ArrayU16Get
            | Instr::ArrayU16Set
            | Instr::ArrayU16Free
            | Instr::ArrayU32Alloc
            | Instr::ArrayU32Len
            | Instr::ArrayU32Get
            | Instr::ArrayU32Set
            | Instr::ArrayU32Free
            | Instr::ArrayU64Alloc
            | Instr::ArrayU64Len
            | Instr::ArrayU64Get
            | Instr::ArrayU64Set
            | Instr::ArrayU64Free
            | Instr::U16FromBytes
            | Instr::U16ToBytes
            | Instr::U32FromBytes
            | Instr::U32ToBytes
            | Instr::U64FromBytes
            | Instr::U64ToBytes
            | Instr::Utf8Valid
            | Instr::Utf8FromBytes
            | Instr::Utf8Len
            | Instr::Utf8ByteLen
            | Instr::Utf8ToBytes
            | Instr::Utf8Free => return true,
            Instr::Snapshot(inner) => {
                if code_uses_runtime(inner) {
                    return true;
                }
            }
            Instr::Branch {
                then_code,
                else_code,
            } => {
                if code_uses_runtime(then_code) || code_uses_runtime(else_code) {
                    return true;
                }
            }
            Instr::Repeat { body, .. } => {
                if code_uses_runtime(body) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn code_has_calls(code: &[Instr]) -> bool {
    let mut callees = Vec::new();
    collect_code_callees(code, &mut callees);
    !callees.is_empty()
}

fn lower_aot_function(
    function: &FunctionCode,
    all_functions: &[FunctionCode],
    fn_index_map: &HashMap<usize, usize>,
    uses_context: bool,
    uses_runtime: bool,
    uses_call_depth: bool,
) -> Result<MachineFunction, JudeccaError> {
    validate_aot_function(function)?;
    let argument_registers = SYSV_INTEGER_ARGUMENT_REGS[..function.params.len()].to_vec();
    let mut context_protected = Vec::new();
    if uses_context {
        context_protected.push(NATIVE_CONTEXT_STATE_REG);
        context_protected.push(NATIVE_CONTEXT_EPOCH_REG);
    }
    if uses_runtime {
        context_protected.push(NATIVE_RUNTIME_REG);
    }
    let (value_register, rhs_register) =
        native_scratch_registers(&argument_registers, &context_protected)?;

    let mut frame_slots = function.locals.len();
    if frame_slots > MAX_NATIVE_FRAME_SLOTS {
        return Err(JudeccaError::new(
            "E9001",
            format!(
                "native local frame limit exceeded: max={} actual={}",
                MAX_NATIVE_FRAME_SLOTS, frame_slots
            ),
            None,
        ));
    }

    let mut stack_depth = 0usize;
    let mut next_label = 0u32;
    let trap_label = native_fresh_label(&mut next_label)?;
    let memory_trap_label = native_fresh_label(&mut next_label)?;
    let resource_trap_label = native_fresh_label(&mut next_label)?;
    let propagate_trap_label = native_fresh_label(&mut next_label)?;
    let epilogue_label = native_fresh_label(&mut next_label)?;

    let mut external_symbols = Vec::new();
    let mut body = Vec::new();
    let mut call_stack = Vec::new();
    {
        let mut aot_ctx = AotLowerCtx {
            external_symbols: &mut external_symbols,
            fn_index_map,
            propagate_trap_label,
            uses_call_depth,
        };
        lower_word_code(
            &function.code,
            &argument_registers,
            value_register,
            rhs_register,
            0,
            function.locals.len(),
            Some(all_functions),
            &mut call_stack,
            &context_protected,
            uses_context,
            uses_runtime,
            false,
            false,
            false,
            Some(trap_label),
            Some(memory_trap_label),
            Some(resource_trap_label),
            None,
            &mut frame_slots,
            &mut stack_depth,
            &mut next_label,
            Some(&mut aot_ctx),
            &mut body,
        )?;
    }

    if stack_depth != 1 {
        return Err(JudeccaError::new(
            "E9001",
            format!(
                "AOT lowering result stack depth is not 1 ({}): actual={stack_depth}",
                function.name
            ),
            None,
        ));
    }

    let mut full_body = Vec::new();
    full_body.extend([
        MachineInstr::PushReg(Reg::Rbp),
        MachineInstr::MovReg {
            dst: Reg::Rbp,
            src: Reg::Rsp,
        },
    ]);
    if frame_slots > 0 {
        full_body.push(MachineInstr::MovImm64 {
            dst: Reg::Rax,
            imm: 0,
        });
        for _ in 0..frame_slots {
            full_body.push(MachineInstr::PushReg(Reg::Rax));
        }
        if frame_slots % 2 == 1 {
            full_body.push(MachineInstr::PushReg(Reg::Rax));
        }
    }
    for (slot, register) in argument_registers.iter().enumerate() {
        full_body.push(MachineInstr::StoreStack {
            src: *register,
            offset: native_local_offset(slot)?,
        });
    }
    full_body.extend(peephole_optimize_body(body));
    full_body.push(MachineInstr::PopReg(Reg::Rax));
    if let Some(mask) = native_scalar_mask(function.returns[0]) {
        full_body.push(MachineInstr::AndImm32 {
            dst: Reg::Rax,
            imm: mask,
        });
    }
    full_body.push(MachineInstr::MovImm64 {
        dst: Reg::Rdx,
        imm: 0,
    });
    full_body.push(MachineInstr::Jmp {
        target: epilogue_label,
    });

    full_body.push(MachineInstr::Label(trap_label));
    full_body.push(MachineInstr::MovImm64 {
        dst: Reg::Rax,
        imm: NATIVE_E3001_CODE,
    });
    full_body.push(MachineInstr::MovImm64 {
        dst: Reg::Rdx,
        imm: 1,
    });
    full_body.push(MachineInstr::Jmp {
        target: epilogue_label,
    });

    full_body.push(MachineInstr::Label(memory_trap_label));
    full_body.push(MachineInstr::MovImm64 {
        dst: Reg::Rax,
        imm: crate::native_runtime::NATIVE_MEMORY_ERROR_CODE,
    });
    full_body.push(MachineInstr::MovImm64 {
        dst: Reg::Rdx,
        imm: 1,
    });
    full_body.push(MachineInstr::Jmp {
        target: epilogue_label,
    });

    full_body.push(MachineInstr::Label(resource_trap_label));
    full_body.push(MachineInstr::MovImm64 {
        dst: Reg::Rax,
        imm: crate::native_runtime::NATIVE_RESOURCE_ERROR_CODE,
    });
    full_body.push(MachineInstr::MovImm64 {
        dst: Reg::Rdx,
        imm: 1,
    });
    full_body.push(MachineInstr::Jmp {
        target: epilogue_label,
    });

    full_body.push(MachineInstr::Label(propagate_trap_label));
    full_body.push(MachineInstr::Jmp {
        target: epilogue_label,
    });

    full_body.push(MachineInstr::Label(epilogue_label));
    full_body.push(MachineInstr::MovReg {
        dst: Reg::Rsp,
        src: Reg::Rbp,
    });
    full_body.push(MachineInstr::PopReg(Reg::Rbp));
    full_body.push(MachineInstr::Ret);

    let mut machine = MachineFunction::new(function.name.clone(), full_body)
        .with_params(argument_registers)
        .with_external_symbols(external_symbols)
        .with_trap_status();
    if uses_context {
        machine = machine.with_context();
    }
    if uses_runtime {
        machine = machine.with_runtime();
    }
    Ok(machine)
}

/// Lower a full `BytecodeProgram` (either a named `--function` or top-level `main`)
/// into a multi-function `AotModule` supporting recursion, records, results, dynamic
/// functions, and external `judecca_native_*` runtime symbols.
pub fn lower_program_for_aot(
    program: &BytecodeProgram,
    entry_function: Option<&str>,
) -> Result<AotModule, JudeccaError> {
    program.validate()?;
    let mut all_functions = program.functions.clone();
    let (entry_orig_index, is_main_entry) = if let Some(name) = entry_function {
        let idx = all_functions
            .iter()
            .position(|function| function.name == name)
            .ok_or_else(|| {
                JudeccaError::new("E1001", format!("function {name} not found in program"), None)
            })?;
        (idx, false)
    } else {
        let mut main_code = program.main.clone();
        main_code.push(Instr::PushWord(0));
        let locals = (0..program.main_locals)
            .map(|i| format!("__main_local_{i}"))
            .collect();
        let main_idx = all_functions.len();
        all_functions.push(FunctionCode {
            name: "__judecca_main".to_owned(),
            params: Vec::new(),
            returns: vec![ValueType::Word],
            locals,
            code: main_code,
            effects: Effects::NONE,
            opens_snapshot: false,
            dynamic: false,
        });
        (main_idx, true)
    };

    // BFS reachability from entry function
    let mut visited = Vec::new();
    let mut fn_index_map = HashMap::new();
    let mut queue = VecDeque::new();
    queue.push_back(entry_orig_index);
    while let Some(orig_idx) = queue.pop_front() {
        if fn_index_map.contains_key(&orig_idx) {
            continue;
        }
        let mod_idx = visited.len();
        fn_index_map.insert(orig_idx, mod_idx);
        visited.push(orig_idx);
        let mut callees = Vec::new();
        collect_code_callees(&all_functions[orig_idx].code, &mut callees);
        for callee in callees {
            if callee < all_functions.len() && !fn_index_map.contains_key(&callee) {
                queue.push_back(callee);
            }
        }
    }

    let mut uses_context = false;
    let mut uses_runtime = false;
    let mut uses_call_depth = false;
    for &orig_idx in &visited {
        let func = &all_functions[orig_idx];
        if code_uses_context(&func.code)
            || func
                .effects
                .intersects(Effects::CTX_READ | Effects::CTX_ADVANCE | Effects::OPENS_SNAPSHOT)
        {
            uses_context = true;
        }
        if code_uses_runtime(&func.code)
            || func.effects.intersects(
                Effects::IO
                    | Effects::MEM_READ
                    | Effects::MEM_WRITE
                    | Effects::ALLOC
                    | Effects::FREE,
            )
        {
            uses_runtime = true;
        }
        if code_has_calls(&func.code) {
            uses_call_depth = true;
        }
    }

    let mut lowered = Vec::with_capacity(visited.len());
    for &orig_idx in &visited {
        let machine = lower_aot_function(
            &all_functions[orig_idx],
            &all_functions,
            &fn_index_map,
            uses_context,
            uses_runtime,
            uses_call_depth,
        )?;
        lowered.push(machine);
    }

    let entry_fn = &all_functions[entry_orig_index];
    Ok(AotModule {
        functions: lowered,
        entry_index: 0,
        is_main_entry,
        uses_context,
        uses_runtime,
        uses_call_depth,
        entry_param_types: entry_fn.params.clone(),
        entry_return_type: entry_fn.returns[0],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_leaf_word_addition_with_sysv_registers() {
        let function = MachineFunction::new(
            "add_one",
            vec![
                MachineInstr::MovReg {
                    dst: Reg::Rax,
                    src: Reg::Rdi,
                },
                MachineInstr::AddImm8 {
                    dst: Reg::Rax,
                    imm: 1,
                },
                MachineInstr::Ret,
            ],
        )
        .with_params(vec![Reg::Rdi]);
        assert_eq!(
            function.encode().unwrap(),
            vec![0x48, 0x89, 0xf8, 0x48, 0x83, 0xc0, 0x01, 0xc3]
        );
    }

    #[test]
    fn encodes_setcc_into_a_low_byte_register() {
        let function = MachineFunction::new(
            "setcc",
            vec![
                MachineInstr::CmpImm8 {
                    dst: Reg::Rax,
                    imm: 0,
                },
                MachineInstr::Setcc {
                    condition: Condition::Equal,
                    dst: Reg::Rsi,
                },
                MachineInstr::AndImm32 {
                    dst: Reg::Rsi,
                    imm: 1,
                },
                MachineInstr::Ret,
            ],
        );
        assert_eq!(
            function.encode().unwrap(),
            vec![
                0x48, 0x83, 0xf8, 0x00, 0x40, 0x0f, 0x94, 0xc6, 0x40, 0x81, 0xe6, 0x01, 0x00, 0x00,
                0x00, 0xc3,
            ]
        );
    }

    #[test]
    fn encodes_high_register_rex_bits_and_immediates() {
        let function = MachineFunction::new(
            "high_regs",
            vec![
                MachineInstr::MovImm64 {
                    dst: Reg::R8,
                    imm: 0x1122_3344_5566_7788,
                },
                MachineInstr::MovReg {
                    dst: Reg::Rax,
                    src: Reg::R8,
                },
                MachineInstr::Ret,
            ],
        );
        assert_eq!(
            function.encode().unwrap(),
            vec![
                0x49, 0xb8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x4c, 0x89, 0xc0, 0xc3,
            ]
        );
    }

    #[test]
    fn rejects_non_sysv_parameter_order_and_excess_arguments() {
        let wrong_order =
            MachineFunction::new("wrong", vec![MachineInstr::Ret]).with_params(vec![Reg::Rsi]);
        assert_eq!(wrong_order.encode().unwrap_err().code, "E9001");

        let too_many = MachineFunction::new("too_many", vec![MachineInstr::Ret]).with_params(vec![
            Reg::Rdi,
            Reg::Rsi,
            Reg::Rdx,
            Reg::Rcx,
            Reg::R8,
            Reg::R9,
            Reg::R10,
        ]);
        assert_eq!(too_many.encode().unwrap_err().code, "E9001");
    }

    #[test]
    fn encodes_arithmetic_and_callee_saved_stack_primitives() {
        let function = MachineFunction::new(
            "ops",
            vec![
                MachineInstr::PushReg(Reg::R12),
                MachineInstr::XorReg {
                    dst: Reg::Rax,
                    src: Reg::Rax,
                },
                MachineInstr::SubImm8 {
                    dst: Reg::Rax,
                    imm: -1,
                },
                MachineInstr::CmpImm8 {
                    dst: Reg::Rax,
                    imm: 7,
                },
                MachineInstr::PopReg(Reg::R12),
                MachineInstr::Ret,
            ],
        );
        assert_eq!(
            function.encode().unwrap(),
            vec![
                0x41, 0x54, 0x48, 0x31, 0xc0, 0x48, 0x83, 0xe8, 0xff, 0x48, 0x83, 0xf8, 0x07, 0x41,
                0x5c, 0xc3
            ]
        );
    }

    #[test]
    fn resolves_forward_rel32_jump_and_equal_branch_fixups() {
        let function = MachineFunction::new(
            "flow",
            vec![
                MachineInstr::Jmp { target: 1 },
                MachineInstr::MovImm64 {
                    dst: Reg::Rax,
                    imm: 0x1122_3344_5566_7788,
                },
                MachineInstr::Label(1),
                MachineInstr::CmpImm8 {
                    dst: Reg::Rax,
                    imm: 0,
                },
                MachineInstr::Jcc {
                    condition: Condition::Equal,
                    target: 2,
                },
                MachineInstr::Label(2),
                MachineInstr::Ret,
            ],
        );
        assert_eq!(
            function.encode().unwrap(),
            vec![
                0xe9, 0x0a, 0x00, 0x00, 0x00, 0x48, 0xb8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22,
                0x11, 0x48, 0x83, 0xf8, 0x00, 0x0f, 0x84, 0x00, 0x00, 0x00, 0x00, 0xc3,
            ]
        );
    }

    #[test]
    fn resolves_backward_rel32_branch_and_rejects_bad_labels() {
        let loop_function = MachineFunction::new(
            "loop",
            vec![
                MachineInstr::Label(7),
                MachineInstr::AddImm8 {
                    dst: Reg::Rax,
                    imm: 1,
                },
                MachineInstr::Jcc {
                    condition: Condition::NotEqual,
                    target: 7,
                },
                MachineInstr::Ret,
            ],
        );
        assert_eq!(
            loop_function.encode().unwrap(),
            vec![0x48, 0x83, 0xc0, 0x01, 0x0f, 0x85, 0xf6, 0xff, 0xff, 0xff, 0xc3]
        );

        let missing = MachineFunction::new(
            "missing",
            vec![MachineInstr::Jmp { target: 9 }, MachineInstr::Ret],
        );
        assert_eq!(missing.encode().unwrap_err().code, "E9001");

        let duplicate = MachineFunction::new(
            "duplicate",
            vec![
                MachineInstr::Label(1),
                MachineInstr::Label(1),
                MachineInstr::Ret,
            ],
        );
        assert_eq!(duplicate.encode().unwrap_err().code, "E9001");
    }

    #[test]
    fn resolves_internal_call_rel32_fixup() {
        let function = MachineFunction::new(
            "caller",
            vec![
                MachineInstr::Call { target: 1 },
                MachineInstr::Ret,
                MachineInstr::Label(1),
                MachineInstr::Ret,
            ],
        );
        assert_eq!(
            function.encode().unwrap(),
            vec![0xe8, 0x01, 0x00, 0x00, 0x00, 0xc3, 0xc3]
        );
    }

    #[test]
    fn lowers_pure_word_function_and_masks_u8_values() {
        let program = crate::compile_source("%u8; :add_one<x:word> -> word { x 1 +; };").unwrap();
        let machine = lower_word_function(&program.functions[0]).unwrap();

        assert_eq!(machine.params, vec![Reg::Rdi]);
        assert!(machine.body.iter().any(|instruction| {
            matches!(
                instruction,
                MachineInstr::AndImm32 {
                    dst: Reg::Rax,
                    imm: 0xff
                }
            )
        }));
        assert_eq!(machine.body.last(), Some(&MachineInstr::Ret));
        assert!(!machine.encode().unwrap().is_empty());
    }

    #[test]
    fn lowers_two_argument_multiply_and_native_output_effect() {
        let program =
            crate::compile_source("%u8; :mix<a:word b:word> -> word { a b + 3 *; };").unwrap();
        let machine = lower_word_function(&program.functions[0]).unwrap();
        assert_eq!(machine.params, vec![Reg::Rdi, Reg::Rsi]);
        assert!(machine
            .body
            .iter()
            .any(|instruction| matches!(instruction, MachineInstr::MulReg { .. })));

        let stateful = crate::compile_source("%u8; :stateful<x:word> -> word { x 1 ~; };").unwrap();
        let stateful_machine = lower_word_function(&stateful.functions[0]).unwrap();
        assert!(stateful_machine.uses_context);
        assert!(stateful_machine.reports_traps);
        stateful_machine.encode().unwrap();

        let effectful =
            crate::compile_source("%u8; :effectful<x:word> -> word { x 1 + ! 0; };").unwrap();
        let effectful_machine = lower_word_function(&effectful.functions[0]).unwrap();
        assert!(effectful_machine.uses_runtime);
        assert!(effectful_machine
            .body
            .iter()
            .any(|instruction| { matches!(instruction, MachineInstr::CallAbsolute { .. }) }));
    }

    #[test]
    fn lowers_checked_word_arithmetic_and_reports_traps() {
        let division = crate::compile_source("%u8; :half<x:word> -> word { x 2 /; };").unwrap();
        assert_eq!(division.functions[0].effects, Effects::MAY_TRAP);
        let division_machine = lower_word_function(&division.functions[0]).unwrap();
        assert!(division_machine.reports_traps);
        assert!(division_machine.body.iter().any(|instruction| {
            matches!(instruction, MachineInstr::DivReg { divisor: Reg::Rcx })
        }));
        assert!(division_machine.body.iter().any(|instruction| {
            matches!(
                instruction,
                MachineInstr::Jcc {
                    condition: Condition::Equal,
                    ..
                }
            )
        }));
        division_machine.encode().unwrap();

        let called = crate::compile_source(
            "%u8; :half<x:word> -> word { x 2 /; }; :after<x:word> -> word { x :half 1 +; };",
        )
        .unwrap();
        let after = called
            .functions
            .iter()
            .position(|function| function.name == "after")
            .unwrap();
        let called_machine = lower_word_program_function(&called.functions, after).unwrap();
        assert!(called_machine.reports_traps);
        assert!(called_machine
            .body
            .iter()
            .any(|instruction| matches!(instruction, MachineInstr::DivReg { .. })));
        called_machine.encode().unwrap();

        let shift = crate::compile_source("%u8; :shift<x:word> -> word { x 2 <<; };").unwrap();
        let shift_machine = lower_word_function(&shift.functions[0]).unwrap();
        assert!(shift_machine.reports_traps);
        assert!(shift_machine
            .body
            .iter()
            .any(|instruction| matches!(instruction, MachineInstr::ShiftLeftCl { .. })));
        assert!(shift_machine.body.iter().any(|instruction| {
            matches!(
                instruction,
                MachineInstr::Jcc {
                    condition: Condition::AboveEqual,
                    ..
                }
            )
        }));
        shift_machine.encode().unwrap();
    }

    #[test]
    fn spills_deep_word_expression_to_a_balanced_machine_stack() {
        let program = crate::compile_source(
            "%u8; :deep<x:word> -> word { x 1 2 3 4 5 6 7 8 + + + + + + + +; };",
        )
        .unwrap();
        let machine = lower_word_function(&program.functions[0]).unwrap();
        let pushes = machine
            .body
            .iter()
            .filter(|instruction| matches!(instruction, MachineInstr::PushReg(_)))
            .count();
        let pops = machine
            .body
            .iter()
            .filter(|instruction| matches!(instruction, MachineInstr::PopReg(_)))
            .count();

        assert!(
            pushes > 2,
            "deep expression should use machine-stack spills"
        );
        assert_eq!(
            pushes,
            pops + program.functions[0].locals.len(),
            "operand stack must be balanced; local frame slots are released by the epilogue"
        );
        assert_eq!(machine.body.last(), Some(&MachineInstr::Ret));
        machine.encode().unwrap();
    }

    #[test]
    fn lowers_static_pure_calls_and_rejects_recursive_calls() {
        let program = crate::compile_source(
            "%u8; :inc<x:word> -> word { x 1 +; }; :forward<x:word> -> word { x :inc; };",
        )
        .unwrap();
        let index = program
            .functions
            .iter()
            .position(|function| function.name == "forward")
            .unwrap();
        let machine = lower_word_program_function(&program.functions, index).unwrap();
        assert!(!machine
            .body
            .iter()
            .any(|instruction| matches!(instruction, MachineInstr::Call { .. })));
        assert!(
            machine
                .body
                .iter()
                .filter(|instruction| matches!(instruction, MachineInstr::AddReg { .. }))
                .count()
                >= 1
        );
        machine.encode().unwrap();

        let non_tail = crate::compile_source(
            "%u8; :inc<x:word> -> word { x 1 +; }; :after<x:word> -> word { x :inc 1 +; };",
        )
        .unwrap();
        let index = non_tail
            .functions
            .iter()
            .position(|function| function.name == "after")
            .unwrap();
        let machine = lower_word_program_function(&non_tail.functions, index).unwrap();
        assert!(!machine
            .body
            .iter()
            .any(|instruction| matches!(instruction, MachineInstr::Call { .. })));
        assert!(
            machine
                .body
                .iter()
                .filter(|instruction| matches!(instruction, MachineInstr::AddReg { .. }))
                .count()
                >= 2
        );
        machine.encode().unwrap();

        let preserved = crate::compile_source(
            "%u8; :inc<x:word> -> word { [y::x 1 +]; y; }; :after<x:word> -> word { x :inc x +; };",
        )
        .unwrap();
        let index = preserved
            .functions
            .iter()
            .position(|function| function.name == "after")
            .unwrap();
        let machine = lower_word_program_function(&preserved.functions, index).unwrap();
        assert!(machine
            .body
            .iter()
            .any(|instruction| matches!(instruction, MachineInstr::LoadStack { .. })));
        assert!(machine
            .body
            .iter()
            .any(|instruction| matches!(instruction, MachineInstr::StoreStack { .. })));
        machine.encode().unwrap();

        let recursive = crate::compile_source("%u8; :loop<x:word> -> word { x :loop; };").unwrap();
        let error = lower_word_program_function(&recursive.functions, 0).unwrap_err();
        assert_eq!(error.code, "E9001");
    }

    #[test]
    fn lowers_locals_and_parameter_assignment_through_the_rbp_frame() {
        let program =
            crate::compile_source("%u8; :locals<x:word> -> word { [y::x 1 +]; y x + -> x; x; };")
                .unwrap();
        let machine = lower_word_function(&program.functions[0]).unwrap();
        assert!(machine
            .body
            .iter()
            .any(|instruction| matches!(instruction, MachineInstr::LoadStack { .. })));
        assert!(machine
            .body
            .iter()
            .any(|instruction| matches!(instruction, MachineInstr::StoreStack { .. })));
        assert_eq!(machine.body.first(), Some(&MachineInstr::PushReg(Reg::Rbp)));
        assert_eq!(
            machine.body.get(1),
            Some(&MachineInstr::MovReg {
                dst: Reg::Rbp,
                src: Reg::Rsp
            })
        );
        machine.encode().unwrap();
    }

    #[test]
    fn lowers_context_state_ops_with_one_commit_per_operation() {
        for operator in ["~", "~1", "~2", "~3"] {
            let source = format!(
                "%u8; :state<x:word> -> word {{ [first::x 3 {}]; 0 0 {}; }};",
                operator, operator
            );
            let program = crate::compile_source(&source).unwrap();
            let machine = lower_word_function(&program.functions[0]).unwrap();
            assert!(machine.uses_context);
            assert!(machine.reports_traps);
            assert!(
                machine
                    .body
                    .iter()
                    .filter(|instruction| matches!(
                        instruction,
                        MachineInstr::AddImm8 {
                            dst: Reg::R11,
                            imm: 1
                        }
                    ))
                    .count()
                    >= 2
            );
            machine.encode().unwrap();
        }
    }

    #[test]
    fn lowers_bounded_and_large_repeats_with_stack_preservation() {
        let program =
            crate::compile_source("%u8; :acc<x:word> -> word { x 3 #{ 1 + }; };").unwrap();
        assert_eq!(program.functions[0].effects, Effects::NONE);
        let machine = lower_word_function(&program.functions[0]).unwrap();
        assert!(
            machine
                .body
                .iter()
                .filter(|instruction| matches!(instruction, MachineInstr::AddReg { .. }))
                .count()
                >= 3
        );
        machine.encode().unwrap();

        let source = "%u8; :large<x:word> -> word { x 1025 #{ 1 + }; };";
        let program = crate::compile_source(source).unwrap();
        let machine = lower_word_function(&program.functions[0]).unwrap();
        assert!(machine
            .body
            .iter()
            .any(|instruction| matches!(instruction, MachineInstr::Label(_))));
        assert!(machine
            .body
            .iter()
            .any(|instruction| matches!(instruction, MachineInstr::Jcc { .. })));
        assert!(machine
            .body
            .iter()
            .any(|instruction| matches!(instruction, MachineInstr::LoadStack { .. })));
        assert!(machine
            .body
            .iter()
            .any(|instruction| matches!(instruction, MachineInstr::StoreStack { .. })));
        machine.encode().unwrap();

        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            let empty = crate::memory::RegionSnapshot::empty(crate::memory::RegionId(0));
            let native =
                crate::native_engine::execute_word_function(&program, "large", &[40], 0, 0, &empty)
                    .unwrap();
            let vm = crate::native_engine::execute_word_function_vm(
                &program,
                "large",
                &[40],
                0,
                0,
                crate::DEFAULT_FUEL,
                &empty,
            )
            .unwrap();
            assert_eq!(native.value, vm.value);
            assert_eq!(native.state, vm.state);
            assert_eq!(native.epoch, vm.epoch);

            let state_program = crate::compile_source(
                "%u8; :large_state<x:word> -> word { x 1025 #{ 1 2 ~ :drop; }; };",
            )
            .unwrap();
            let native_state = crate::native_engine::execute_word_function(
                &state_program,
                "large_state",
                &[40],
                7,
                0,
                &empty,
            )
            .unwrap();
            let vm_state = crate::native_engine::execute_word_function_vm(
                &state_program,
                "large_state",
                &[40],
                7,
                0,
                crate::DEFAULT_FUEL,
                &empty,
            )
            .unwrap();
            assert_eq!(native_state.value, vm_state.value);
            assert_eq!(native_state.state, vm_state.state);
            assert_eq!(native_state.epoch, vm_state.epoch);
        }
    }

    #[test]
    fn lowers_comparisons_and_structured_branches() {
        let program =
            crate::compile_source("%u8; :choose<x:word> -> word { x 0 > ?{ 1 }:{ 2 }; };").unwrap();
        let machine = lower_word_function(&program.functions[0]).unwrap();
        assert!(machine.body.iter().any(|instruction| {
            matches!(
                instruction,
                MachineInstr::Setcc {
                    condition: Condition::Above,
                    ..
                }
            )
        }));
        assert!(machine
            .body
            .iter()
            .any(|instruction| matches!(instruction, MachineInstr::Jcc { .. })));
        assert!(machine
            .body
            .iter()
            .any(|instruction| matches!(instruction, MachineInstr::Jmp { .. })));
        assert_eq!(machine.body.last(), Some(&MachineInstr::Ret));
        machine.encode().unwrap();

        let snapshot =
            crate::compile_source("%u8; :snapshot<x:word> -> word { @{ x 1 ~ } };").unwrap();
        let snapshot_machine = lower_word_function(&snapshot.functions[0]).unwrap();
        assert!(snapshot_machine.uses_context);
        assert!(snapshot_machine.reports_traps);
        assert!(snapshot_machine
            .body
            .iter()
            .any(|instruction| { matches!(instruction, MachineInstr::LoadStack { .. }) }));
        assert_eq!(
            snapshot_machine
                .body
                .iter()
                .filter(|instruction| matches!(
                    instruction,
                    MachineInstr::AddImm8 {
                        dst: Reg::R11,
                        imm: 1
                    }
                ))
                .count(),
            1,
            "snapshot body state op must share one outer commit"
        );
        snapshot_machine.encode().unwrap();

        let nested_snapshot =
            crate::compile_source("%u8; :nested<x:word> -> word { @{ @{ x 1 ~ } } };").unwrap();
        let nested_machine = lower_word_function(&nested_snapshot.functions[0]).unwrap();
        assert_eq!(
            nested_machine
                .body
                .iter()
                .filter(|instruction| matches!(
                    instruction,
                    MachineInstr::AddImm8 {
                        dst: Reg::R11,
                        imm: 1
                    }
                ))
                .count(),
            1,
            "nested snapshots must emit only the outer commit"
        );
        nested_machine.encode().unwrap();
    }

    #[test]
    fn encodes_inline_memory_and_shift_instructions_accurately() {
        let machine = MachineFunction::new(
            "mem_enc",
            vec![
                MachineInstr::LoadMem64 {
                    dst: Reg::Rcx,
                    base: Reg::R12,
                    disp: 0,
                },
                MachineInstr::LoadMem64 {
                    dst: Reg::Rax,
                    base: Reg::R12,
                    disp: 8,
                },
                MachineInstr::LoadMem64 {
                    dst: Reg::Rax,
                    base: Reg::Rdi,
                    disp: 16,
                },
                MachineInstr::LoadMemU8Indexed {
                    dst: Reg::Rax,
                    base: Reg::Rax,
                    index: Reg::Rdx,
                },
                MachineInstr::StoreMemU8Indexed {
                    base: Reg::Rax,
                    index: Reg::Rdx,
                    src: Reg::Rcx,
                },
                MachineInstr::ShlImm8 {
                    dst: Reg::Rdi,
                    imm: 5,
                },
                MachineInstr::ShrImm8 {
                    dst: Reg::Rsi,
                    imm: 32,
                },
                MachineInstr::CmpImm32 {
                    dst: Reg::Rcx,
                    imm: 255,
                },
                MachineInstr::Ret,
            ],
        );
        let bytes = machine.encode().unwrap();
        assert_eq!(
            bytes,
            vec![
                0x49, 0x8b, 0x0c, 0x24, // mov rcx, [r12]
                0x49, 0x8b, 0x44, 0x24, 0x08, // mov rax, [r12+8]
                0x48, 0x8b, 0x47, 0x10, // mov rax, [rdi+16]
                0x48, 0x0f, 0xb6, 0x04, 0x10, // movzx rax, byte ptr [rax+rdx]
                0x40, 0x88, 0x0c, 0x10, // mov byte ptr [rax+rdx], cl
                0x48, 0xc1, 0xe7, 0x05, // shl rdi, 5
                0x48, 0xc1, 0xee, 0x20, // shr rsi, 32
                0x48, 0x81, 0xf9, 0xff, 0x00, 0x00, 0x00, // cmp rcx, 255
                0xc3, // ret
            ]
        );
    }

    #[test]
    fn polled_uses_inline_r13_without_poll_calls_and_caps_repeat_unroll() {
        let program = crate::compile_source(
            "%u8; :loop_arr<n:word> -> word { [a::16 :array_new]; [i::0]; [acc::n]; 225 #{ a i 15 & 7 :array_set; acc a i 15 & :array_get + -> acc; i 1 + -> i; }; [len::a :array_len]; a :array_free; acc len +; };",
        )
        .unwrap();
        let polled = lower_word_program_function_polled(&program.functions, 0).unwrap();
        assert!(polled.uses_poll);
        assert!(!polled.uses_fuel);
        assert!(polled.uses_runtime);
        let bytes = polled.encode().unwrap();
        assert!(
            bytes.len() < 4096,
            "cost-capped repeat + inline array access should stay compact, got {} bytes",
            bytes.len()
        );
        let poll_addr = crate::native_runtime::judecca_native_poll as *const () as usize as u64;
        assert!(
            !polled
                .body
                .iter()
                .any(|instr| matches!(instr, MachineInstr::CallAbsolute { address } if *address == poll_addr)),
            "polled mode should use inline R13 checks instead of C-ABI poll calls"
        );
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            let empty = crate::memory::RegionSnapshot::empty(crate::memory::RegionId(0));
            let native_res = crate::native_engine::execute_word_function_with_poll(
                &program, "loop_arr", &[3], 0, 0, &empty, 100_000,
            )
            .unwrap();
            let vm_res = crate::native_engine::execute_word_function_vm(
                &program, "loop_arr", &[3], 0, 0, 100_000, &empty,
            )
            .unwrap();
            assert_eq!(native_res.value, vm_res.value);
            assert_eq!(native_res.memory, vm_res.memory);

            // Inline array_get/array_set/array_len must still trap E3101 on OOB and UAF
            let uaf = crate::compile_source(
                "%u8; :uaf<x:word> -> word { [a::4 :array_new]; a :array_free; a 0 :array_get; };",
            )
            .unwrap();
            let err = crate::native_engine::execute_word_function_with_poll(
                &uaf, "uaf", &[0], 0, 0, &empty, 1000,
            )
            .unwrap_err();
            assert_eq!(err.code, "E3101");

            let oob_set = crate::compile_source(
                "%u8; :oob<x:word> -> word { [a::2 :array_new]; a 2 x :array_set; a :array_free; 0; };",
            )
            .unwrap();
            let err2 = crate::native_engine::execute_word_function_with_poll(
                &oob_set, "oob", &[9], 0, 0, &empty, 1000,
            )
            .unwrap_err();
            assert_eq!(err2.code, "E3101");
        }
    }

    #[test]
    fn encodes_extended_instructions_and_markers() {
        let body = vec![
            MachineInstr::DebugMarker(10),
            MachineInstr::Cmovcc {
                condition: Condition::Equal,
                dst: Reg::R14,
                src: Reg::R15,
            },
            MachineInstr::RolImm8 {
                dst: Reg::Rax,
                imm: 7,
            },
            MachineInstr::RorImm8 {
                dst: Reg::R14,
                imm: 13,
            },
            MachineInstr::NotReg { dst: Reg::Rbx },
            MachineInstr::NegReg { dst: Reg::R15 },
            MachineInstr::StoreMem64 {
                base: Reg::Rsp,
                disp: 0,
                src: Reg::R14,
            },
            MachineInstr::DebugMarker(20),
            MachineInstr::Ret,
        ];
        let enc = encode_body_with_markers(&body, 0, false).unwrap();
        assert_eq!(enc.markers.get(&10), Some(&0));
        // cmove r14, r15 -> 4d 0f 44 f7 (4 bytes)
        assert_eq!(&enc.bytes[0..4], &[0x4d, 0x0f, 0x44, 0xf7]);
        // rol rax, 7 -> 48 c1 c0 07 (4 bytes)
        assert_eq!(&enc.bytes[4..8], &[0x48, 0xc1, 0xc0, 0x07]);
        // ror r14, 13 -> 49 c1 ce 0d (4 bytes)
        assert_eq!(&enc.bytes[8..12], &[0x49, 0xc1, 0xce, 0x0d]);
        // not rbx -> 48 f7 d3 (3 bytes)
        assert_eq!(&enc.bytes[12..15], &[0x48, 0xf7, 0xd3]);
        // neg r15 -> 49 f7 df (3 bytes)
        assert_eq!(&enc.bytes[15..18], &[0x49, 0xf7, 0xdf]);
        // mov [rsp], r14 -> 4c 89 34 24 (4 bytes)
        assert_eq!(&enc.bytes[18..22], &[0x4c, 0x89, 0x34, 0x24]);
        assert_eq!(enc.markers.get(&20), Some(&22));
        assert_eq!(enc.bytes[22], 0xc3);
    }

    #[test]
    fn lowers_multi_function_aot_module_with_recursion_record_result_dynamic() {
        for path in [
            "examples/recursion.jud",
            "examples/recursion_depth.jud",
            "examples/record.jud",
            "examples/record_schema.jud",
            "examples/result.jud",
            "examples/dynamic_session.jud",
            "examples/sort.jud",
            "examples/utf8.jud",
        ] {
            let program = crate::compile_path(std::path::Path::new(path)).unwrap();
            let module = lower_program_for_aot(&program, None).unwrap();
            assert!(!module.functions.is_empty(), "{path}");
        }
    }
}
