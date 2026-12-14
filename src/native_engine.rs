//! In-process x86-64 execution for the native backend.
//!
//! The object/ELF path deliberately cannot contain absolute runtime calls. This
//! module is the separate in-process path: it lowers a checked scalar function,
//! copies its bytes into an RW mapping, flips that mapping to RX, and invokes it
//! through the documented native context ABI. The generated code is unmapped as
//! soon as the call returns; no native pointer is persisted in a session.

pub const NATIVE_RUNTIME_ABI_VERSION: u16 = 1;
pub const NATIVE_IR_VERSION: u16 = 1;
pub const NATIVE_BACKEND_BUILD_ID: u64 = 0x4a55444543434131;

use crate::{
    memory::{RegionId, RegionSnapshot, RegionStore, DEFAULT_MAX_OBJECTS},
    optimizer::OptimizationProfile,
    serialize_bytecode, ApprovedDynamicCandidate, BytecodeProgram, DynamicBuilder,
    DynamicCallResult, DynamicCandidate, DynamicCodeVersion, DynamicPolicy, DynamicRuntime,
    DynamicScalarCallResult, Effects, FunctionCode, Instr, JudeccaError, TraceLevel, Value,
    ValueType, Word, MAX_LOGICAL_HEAP,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReferenceFunctionResult {
    pub value: Word,
    pub state: Word,
    pub epoch: u64,
    pub memory: RegionSnapshot,
    pub output: Vec<Word>,
    pub steps: u64,
    pub fuel_remaining: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReferenceScalarFunctionResult {
    pub value: u64,
    pub state: Word,
    pub epoch: u64,
    pub memory: RegionSnapshot,
    pub output: Vec<Word>,
    pub steps: u64,
    pub fuel_remaining: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeFunctionResult {
    pub value: Word,
    pub state: Word,
    pub epoch: u64,
    pub memory: RegionSnapshot,
    pub output: Vec<Word>,
    pub code_bytes: usize,
    pub fuel_remaining: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeScalarFunctionResult {
    pub value: u64,
    pub state: Word,
    pub epoch: u64,
    pub memory: RegionSnapshot,
    pub output: Vec<Word>,
    pub code_bytes: usize,
    pub fuel_remaining: u64,
}

/// Lightweight Copy result for warm repeated native calls reusing a cached
/// entry and runtime context. Callers materialize `RegionSnapshot` or output
/// buffers on demand via `NativeCodeCache::last_memory_snapshot` / `last_output`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativeWarmCallResult {
    pub value: Word,
    pub state: Word,
    pub epoch: u64,
    pub code_bytes: usize,
    pub fuel_remaining: u64,
    pub output_len: usize,
    pub live_slots: usize,
    pub total_slots: usize,
}

/// Generation-checked handle to a compiled entry inside `NativeCodeCache`.
/// Invalidated automatically whenever `clear()` or `clear_dynamic()` runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PreparedWordEntry {
    cache_generation: u64,
    slot: usize,
    code_bytes: usize,
}

impl PreparedWordEntry {
    pub const fn code_bytes(&self) -> usize {
        self.code_bytes
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativeCacheIdentity {
    pub language_version: &'static str,
    pub bytecode_version: u16,
    pub ir_version: u16,
    pub word_width: u8,
    pub runtime_abi_version: u16,
    pub backend_build_id: u64,
    pub cpu_features: u64,
}

fn is_native_scalar_type(ty: ValueType) -> bool {
    matches!(
        ty,
        ValueType::Word | ValueType::Bool | ValueType::U16 | ValueType::U32 | ValueType::U64
    )
}

fn is_word_scalar_type(ty: ValueType) -> bool {
    matches!(ty, ValueType::Word | ValueType::Bool)
}

fn native_scalar_limit(ty: ValueType) -> u64 {
    match ty {
        ValueType::Word => u64::from(Word::MAX),
        ValueType::Bool => 1,
        ValueType::U16 => u64::from(u16::MAX),
        ValueType::U32 => u64::from(u32::MAX),
        ValueType::U64 => u64::MAX,
        _ => 0,
    }
}

fn validate_native_scalar_argument(ty: ValueType, value: u64) -> Result<(), JudeccaError> {
    if !is_native_scalar_type(ty) || value > native_scalar_limit(ty) {
        return Err(JudeccaError::new(
            "E2002",
            format!(
                "native {} argument out of range: value={} max={}",
                ty.name(),
                value,
                native_scalar_limit(ty)
            ),
            None,
        ));
    }
    Ok(())
}

fn native_value_from_scalar(ty: ValueType, value: u64) -> Result<Value, JudeccaError> {
    validate_native_scalar_argument(ty, value)?;
    Ok(match ty {
        ValueType::Word => Value::Word(value as Word),
        ValueType::Bool => Value::Bool(value != 0),
        ValueType::U16 => Value::U16(value as u16),
        ValueType::U32 => Value::U32(value as u32),
        ValueType::U64 => Value::U64(value),
        _ => {
            return Err(JudeccaError::new(
                "E9001",
                "unsupported type for native scalar value",
                None,
            ))
        }
    })
}

fn native_scalar_from_value(ty: ValueType, value: &Value) -> Result<u64, JudeccaError> {
    let result = match (ty, value) {
        (ValueType::Word, Value::Word(value)) => u64::from(*value),
        (ValueType::Bool, Value::Bool(value)) => u64::from(*value),
        (ValueType::U16, Value::U16(value)) => u64::from(*value),
        (ValueType::U32, Value::U32(value)) => u64::from(*value),
        (ValueType::U64, Value::U64(value)) => *value,
        _ => {
            return Err(JudeccaError::new(
                "E2002",
                "function return type does not match native scalar value",
                None,
            ))
        }
    };
    validate_native_scalar_argument(ty, result)?;
    Ok(result)
}

fn validate_native_scalar_signature(function: &FunctionCode) -> Result<(), JudeccaError> {
    if function.params.iter().any(|ty| !is_native_scalar_type(*ty))
        || function.returns.len() != 1
        || !is_native_scalar_type(function.returns[0])
    {
        return Err(JudeccaError::new(
            "E9001",
            "native scalar functions only support word/bool/u16/u32/u64 arguments and a single scalar return",
            None,
        ));
    }
    Ok(())
}

fn native_main_effects(code: &[Instr], functions: &[FunctionCode]) -> Effects {
    let mut effects = Effects::NONE;
    for instruction in code {
        let instruction_effects = match instruction {
            Instr::Binary(op) if matches!(op.as_str(), "/" | "%" | "<<" | ">>") => {
                Effects::MAY_TRAP
            }
            Instr::FixedBinary { .. } => Effects::MAY_TRAP,
            Instr::State | Instr::StateOp(_) => {
                Effects::CTX_READ | Effects::CTX_ADVANCE | Effects::MAY_TRAP
            }
            Instr::Output => Effects::IO,
            Instr::BytesAlloc
            | Instr::BytesAllocU16
            | Instr::ArrayAlloc
            | Instr::ArrayU16Alloc
            | Instr::ArrayU32Alloc
            | Instr::ArrayU64Alloc
            | Instr::U16ToBytes
            | Instr::U32ToBytes
            | Instr::U64ToBytes
            | Instr::Utf8ToBytes => Effects::ALLOC | Effects::MAY_TRAP,
            Instr::BytesLen
            | Instr::BytesGet
            | Instr::BytesLenU16
            | Instr::BytesGetU16
            | Instr::ArrayLen
            | Instr::ArrayGet
            | Instr::ArrayU16Len
            | Instr::ArrayU16Get
            | Instr::ArrayU32Len
            | Instr::ArrayU32Get
            | Instr::ArrayU64Len
            | Instr::ArrayU64Get
            | Instr::Utf8Valid
            | Instr::Utf8FromBytes
            | Instr::Utf8Len
            | Instr::Utf8ByteLen
            | Instr::U16FromBytes
            | Instr::U32FromBytes
            | Instr::U64FromBytes => Effects::MEM_READ | Effects::MAY_TRAP,
            Instr::BytesSet
            | Instr::BytesSetU16
            | Instr::ArraySet
            | Instr::ArrayU16Set
            | Instr::ArrayU32Set
            | Instr::ArrayU64Set => Effects::MEM_WRITE | Effects::MAY_TRAP,
            Instr::BytesFree
            | Instr::ArrayFree
            | Instr::ArrayU16Free
            | Instr::ArrayU32Free
            | Instr::ArrayU64Free
            | Instr::Utf8Free => Effects::FREE | Effects::MAY_TRAP,
            Instr::ResultUnwrap
            | Instr::ResultError
            | Instr::U16ToWord
            | Instr::U32ToWord
            | Instr::U64ToWord => Effects::MAY_TRAP,
            Instr::Call(index) => functions
                .get(*index as usize)
                .map(|function| function.effects)
                .unwrap_or(Effects::MAY_TRAP),
            Instr::Snapshot(body) => {
                native_main_effects(body, functions)
                    | Effects::CTX_READ
                    | Effects::CTX_ADVANCE
                    | Effects::MAY_TRAP
                    | Effects::OPENS_SNAPSHOT
            }
            Instr::Branch {
                then_code,
                else_code,
            } => {
                native_main_effects(then_code, functions)
                    | native_main_effects(else_code, functions)
            }
            Instr::Repeat { body, .. } => native_main_effects(body, functions),
            _ => Effects::NONE,
        };
        effects = effects | instruction_effects;
    }
    effects
}

fn prepare_main_program(
    program: &BytecodeProgram,
) -> Result<(BytecodeProgram, usize), JudeccaError> {
    program.validate()?;
    // A top-level run observes a frozen program image. Dynamic activation must
    // happen before this preparation; once the active function is copied into
    // this image, its slot is lowered like the selected version for this run.
    let mut main_program = freeze_dynamic_functions(program);
    let main_effects = native_main_effects(&main_program.main, &main_program.functions);
    let mut main_code = main_program.main.clone();
    // The source-level main has an empty final stack. The native lowering API
    // is function-shaped, so return a private zero that the CLI never prints.
    main_code.push(Instr::PushWord(0));
    let main_index = main_program.functions.len();
    let locals = (0..main_program.main_locals)
        .map(|index| format!("__main_local_{index}"))
        .collect();
    main_program.functions.push(FunctionCode {
        name: "__judecca_main".to_owned(),
        params: Vec::new(),
        returns: vec![ValueType::Word],
        locals,
        code: main_code,
        effects: main_effects,
        opens_snapshot: main_effects.contains(Effects::OPENS_SNAPSHOT),
        dynamic: false,
    });
    main_program.main.clear();
    main_program.main_locals = 0;
    main_program.validate()?;
    Ok((main_program, main_index))
}

fn canonical_program_cache_digest(
    program: &BytecodeProgram,
    profile: OptimizationProfile,
) -> Result<u64, JudeccaError> {
    let bytes = serialize_bytecode(program)?;
    let mut hash = 0xcbf29ce484222325u64;
    for byte in profile.name().as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    for byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    Ok(hash)
}

fn freeze_dynamic_functions(program: &BytecodeProgram) -> BytecodeProgram {
    let mut frozen = program.clone();
    for function in &mut frozen.functions {
        function.dynamic = false;
    }
    frozen
}

#[derive(Clone, Debug)]
pub struct NativeProgramArtifact {
    program: BytecodeProgram,
    canonical_digest: u64,
    profile: OptimizationProfile,
}

impl NativeProgramArtifact {
    pub fn prepare(program: &BytecodeProgram) -> Result<Self, JudeccaError> {
        Self::prepare_with_profile(program, OptimizationProfile::Release)
    }

    pub fn prepare_with_profile(
        program: &BytecodeProgram,
        profile: OptimizationProfile,
    ) -> Result<Self, JudeccaError> {
        Ok(Self {
            program: program.clone(),
            canonical_digest: canonical_program_cache_digest(program, profile)?,
            profile,
        })
    }

    /// Prepare a static entry with the currently active dynamic slot bodies
    /// treated as part of this immutable run image. The frozen flags are
    /// included in the canonical digest so a later slot activation cannot hit
    /// an entry compiled for an older body.
    pub fn prepare_frozen(program: &BytecodeProgram) -> Result<Self, JudeccaError> {
        Self::prepare_frozen_with_profile(program, OptimizationProfile::Release)
    }

    pub fn prepare_frozen_with_profile(
        program: &BytecodeProgram,
        profile: OptimizationProfile,
    ) -> Result<Self, JudeccaError> {
        program.validate()?;
        let frozen = freeze_dynamic_functions(program);
        frozen.validate()?;
        Self::prepare_with_profile(&frozen, profile)
    }

    /// Prepare the artifact appropriate for a named entry. Dynamic entries
    /// retain their slot marker for the explicit live-candidate path; static
    /// entries freeze all active dynamic callees into the artifact.
    pub fn prepare_for_entry(program: &BytecodeProgram, name: &str) -> Result<Self, JudeccaError> {
        Self::prepare_for_entry_with_profile(program, name, OptimizationProfile::Release)
    }

    pub fn prepare_for_entry_with_profile(
        program: &BytecodeProgram,
        name: &str,
        profile: OptimizationProfile,
    ) -> Result<Self, JudeccaError> {
        let index = program
            .functions
            .iter()
            .position(|function| function.name == name)
            .ok_or_else(|| {
                JudeccaError::new("E2002", format!("function not found: {name}"), None)
            })?;
        Self::prepare_for_entry_index_with_profile(program, index, profile)
    }

    pub fn prepare_for_entry_index(
        program: &BytecodeProgram,
        index: usize,
    ) -> Result<Self, JudeccaError> {
        Self::prepare_for_entry_index_with_profile(program, index, OptimizationProfile::Release)
    }

    pub fn prepare_for_entry_index_with_profile(
        program: &BytecodeProgram,
        index: usize,
        profile: OptimizationProfile,
    ) -> Result<Self, JudeccaError> {
        program.validate()?;
        let function = program.functions.get(index).ok_or_else(|| {
            JudeccaError::new("E2002", format!("function index not found: {index}"), None)
        })?;
        if function.dynamic {
            Self::prepare_with_profile(program, profile)
        } else {
            Self::prepare_frozen_with_profile(program, profile)
        }
    }

    pub fn program(&self) -> &BytecodeProgram {
        &self.program
    }

    pub fn digest(&self) -> u64 {
        self.canonical_digest
    }

    pub fn profile(&self) -> OptimizationProfile {
        self.profile
    }

    /// Prepare the source-level main sequence for the function-shaped native
    /// ABI. The returned index is private to this artifact and is not a source
    /// function slot.
    pub fn prepare_main(program: &BytecodeProgram) -> Result<(Self, usize), JudeccaError> {
        Self::prepare_main_with_profile(program, OptimizationProfile::Release)
    }

    pub fn prepare_main_with_profile(
        program: &BytecodeProgram,
        profile: OptimizationProfile,
    ) -> Result<(Self, usize), JudeccaError> {
        let (main_program, main_index) = prepare_main_program(program)?;
        Ok((
            Self::prepare_with_profile(&main_program, profile)?,
            main_index,
        ))
    }
}

/// Native adapter for the validated dynamic slot contract. The logical memory
///
/// `DynamicRuntime` remains the source of truth for candidate shape, revision,
/// activation, and VM fallback semantics. This wrapper only replaces a live
/// call with the process-local native cache when the active candidate can be
/// lowered. A compile/lowering failure falls back to the same active function
/// through the VM; it never calls an older slot revision.
pub struct NativeDynamicRuntime {
    runtime: DynamicRuntime,
    artifact: NativeProgramArtifact,
    cache: NativeCodeCache,
}

impl NativeDynamicRuntime {
    pub fn new(program: BytecodeProgram, state: Word, epoch: u64) -> Result<Self, JudeccaError> {
        Self::new_with_memory(program, state, epoch, RegionSnapshot::empty(RegionId(0)))
    }

    pub fn new_with_memory(
        program: BytecodeProgram,
        state: Word,
        epoch: u64,
        memory: RegionSnapshot,
    ) -> Result<Self, JudeccaError> {
        let runtime = DynamicRuntime::new_with_memory(program, state, epoch, memory)?;
        let artifact = NativeProgramArtifact::prepare(runtime.program())?;
        Ok(Self {
            runtime,
            artifact,
            cache: NativeCodeCache::new(64 * 1024 * 1024),
        })
    }

    pub fn runtime(&self) -> &DynamicRuntime {
        &self.runtime
    }

    pub fn state(&self) -> Word {
        self.runtime.state()
    }

    pub fn epoch(&self) -> u64 {
        self.runtime.epoch()
    }

    pub fn memory(&self) -> &RegionSnapshot {
        self.runtime.memory()
    }

    pub fn export_dynamic_versions(&self) -> Result<Vec<DynamicCodeVersion>, JudeccaError> {
        self.runtime.export_dynamic_versions()
    }

    pub fn restore_dynamic_versions(
        &mut self,
        versions: &[DynamicCodeVersion],
    ) -> Result<(), JudeccaError> {
        let mut restored = self.runtime.clone();
        restored.restore_dynamic_versions(versions)?;
        let artifact = NativeProgramArtifact::prepare(restored.program())?;
        self.runtime = restored;
        self.artifact = artifact;
        self.cache.clear();
        Ok(())
    }

    pub fn revision(&self, slot: &str) -> Result<u64, JudeccaError> {
        self.runtime.revision(slot)
    }

    pub fn begin_trace(&mut self) -> Result<(), JudeccaError> {
        self.runtime.begin_trace()
    }

    pub fn take_trace(&mut self) -> Result<crate::DynamicTraceRecord, JudeccaError> {
        self.runtime.take_trace()
    }

    pub fn code_builder(&self, slot: &str) -> Result<DynamicBuilder, JudeccaError> {
        self.runtime.code_builder(slot)
    }

    pub fn code_build(&self, slot: &str, source: &str) -> Result<DynamicCandidate, JudeccaError> {
        self.runtime.code_build(slot, source)
    }

    pub fn code_build_from_artifact(
        &self,
        slot: &str,
        artifact: &crate::BytecodeProgram,
    ) -> Result<DynamicCandidate, JudeccaError> {
        self.runtime.code_build_from_artifact(slot, artifact)
    }

    pub fn code_build_from_bytes(
        &self,
        slot: &str,
        bytes: &[u8],
    ) -> Result<DynamicCandidate, JudeccaError> {
        self.runtime.code_build_from_bytes(slot, bytes)
    }

    pub fn code_validate(
        &self,
        candidate: &DynamicCandidate,
        policy: DynamicPolicy,
    ) -> Result<ApprovedDynamicCandidate, JudeccaError> {
        self.runtime.code_validate(candidate, policy)
    }

    pub fn code_pin(&self, slot: &str) -> Result<crate::FixedCodeHandle, JudeccaError> {
        self.runtime.code_pin(slot)
    }

    pub fn code_activate(
        &mut self,
        slot: &str,
        expected_revision: u64,
        approved: ApprovedDynamicCandidate,
    ) -> Result<u64, JudeccaError> {
        let revision = self
            .runtime
            .code_activate(slot, expected_revision, approved)?;
        self.artifact = NativeProgramArtifact::prepare(self.runtime.program())?;
        // The serialized program digest changes at activation. Retire every
        // entry from the old artifact, including static entries keyed by it.
        self.cache.clear();
        Ok(revision)
    }

    pub fn activate_source(
        &mut self,
        slot: &str,
        expected_revision: u64,
        source: &str,
    ) -> Result<u64, JudeccaError> {
        let candidate = self.runtime.code_build(slot, source)?;
        let approved = self
            .runtime
            .code_validate(&candidate, DynamicPolicy::default())?;
        self.code_activate(slot, expected_revision, approved)
    }

    pub fn cache_stats(&self) -> NativeCacheStats {
        self.cache.stats()
    }

    pub fn clear_cache(&mut self) {
        self.cache.clear();
    }

    pub fn call_live(&mut self, slot: &str, arguments: &[Word], fuel: u64) -> DynamicCallResult {
        if let Err(error) = self.runtime.ensure_trace_capacity() {
            return DynamicCallResult {
                values: Vec::new(),
                output: Vec::new(),
                state: self.state(),
                epoch: self.epoch(),
                memory: self.runtime.memory().clone(),
                error: Some(error),
            };
        }
        let Some(index) = self
            .runtime
            .program()
            .functions
            .iter()
            .position(|function| function.name == slot && function.dynamic)
        else {
            // Keep invalid-slot calls on the source-of-truth path so an active
            // trace records the same error event as DynamicRuntime.
            return self.runtime.code_call_live(slot, arguments, fuel);
        };
        let native = self
            .cache
            .execute_artifact_dynamic_word_function_index_with_fuel(
                &self.artifact,
                index,
                arguments,
                self.runtime.state(),
                self.runtime.epoch(),
                self.runtime.memory(),
                fuel,
            );
        match native {
            Ok(result) => {
                if result.memory.slots.is_empty() && self.runtime.memory().slots.is_empty() {
                    self.runtime.adopt_native_state(result.state, result.epoch);
                } else {
                    self.runtime.adopt_native_context(
                        result.state,
                        result.epoch,
                        result.memory.clone(),
                    );
                }
                let result = DynamicCallResult {
                    values: vec![result.value],
                    output: result.output,
                    state: result.state,
                    epoch: result.epoch,
                    memory: result.memory,
                    error: None,
                };
                self.runtime
                    .record_external_live_call(slot, arguments, fuel, &result);
                result
            }
            Err(_error) => self.runtime.code_call_live(slot, arguments, fuel),
        }
    }

    pub fn call_live_scalar(
        &mut self,
        slot: &str,
        arguments: &[u64],
        fuel: u64,
    ) -> DynamicScalarCallResult {
        if let Err(error) = self.runtime.ensure_trace_capacity() {
            return DynamicScalarCallResult {
                value: None,
                value_type: ValueType::Word,
                output: Vec::new(),
                state: self.state(),
                epoch: self.epoch(),
                memory: self.runtime.memory().clone(),
                error: Some(error),
            };
        }
        let Some(index) = self
            .runtime
            .program()
            .functions
            .iter()
            .position(|function| function.name == slot && function.dynamic)
        else {
            return self.runtime.code_call_live_scalar(slot, arguments, fuel);
        };
        let value_type = self.runtime.program().functions[index]
            .returns
            .first()
            .copied()
            .unwrap_or(ValueType::Word);
        let native = self
            .cache
            .execute_artifact_dynamic_scalar_function_index_with_fuel(
                &self.artifact,
                index,
                arguments,
                self.runtime.state(),
                self.runtime.epoch(),
                self.runtime.memory(),
                fuel,
            );
        match native {
            Ok(result) => {
                if result.memory.slots.is_empty() && self.runtime.memory().slots.is_empty() {
                    self.runtime.adopt_native_state(result.state, result.epoch);
                } else {
                    self.runtime.adopt_native_context(
                        result.state,
                        result.epoch,
                        result.memory.clone(),
                    );
                }
                let result = DynamicScalarCallResult {
                    value: Some(result.value),
                    value_type,
                    output: result.output,
                    state: result.state,
                    epoch: result.epoch,
                    memory: result.memory,
                    error: None,
                };
                self.runtime
                    .record_external_live_scalar_call_at(index, arguments, fuel, &result);
                result
            }
            Err(_error) => self.runtime.code_call_live_scalar(slot, arguments, fuel),
        }
    }

    pub fn call_fixed_scalar(
        &mut self,
        handle: &crate::FixedCodeHandle,
        arguments: &[u64],
        fuel: u64,
    ) -> DynamicScalarCallResult {
        if let Err(error) = self.runtime.ensure_trace_capacity() {
            return DynamicScalarCallResult {
                value: None,
                value_type: ValueType::Word,
                output: Vec::new(),
                state: self.state(),
                epoch: self.epoch(),
                memory: self.runtime.memory().clone(),
                error: Some(error),
            };
        }
        let value_type = handle
            .function
            .returns
            .first()
            .copied()
            .unwrap_or(ValueType::Word);
        let (program, index, handle_bytecode) = match self.runtime.fixed_handle_program(handle) {
            Ok(value) => value,
            Err(_) => return self.runtime.code_call_fixed_scalar(handle, arguments, fuel),
        };
        let artifact = match NativeProgramArtifact::prepare(&program) {
            Ok(artifact) => artifact,
            Err(_) => return self.runtime.code_call_fixed_scalar(handle, arguments, fuel),
        };
        let initial_memory = self.runtime.memory().clone();
        let native = self
            .cache
            .execute_artifact_dynamic_scalar_function_index_with_fuel(
                &artifact,
                index,
                arguments,
                self.state(),
                self.epoch(),
                &initial_memory,
                fuel,
            );
        match native {
            Ok(result) => {
                self.runtime.adopt_native_context(
                    result.state,
                    result.epoch,
                    result.memory.clone(),
                );
                let result = DynamicScalarCallResult {
                    value: Some(result.value),
                    value_type,
                    output: result.output,
                    state: result.state,
                    epoch: result.epoch,
                    memory: result.memory,
                    error: None,
                };
                self.runtime.record_external_fixed_scalar_call(
                    handle,
                    handle_bytecode,
                    arguments,
                    fuel,
                    &result,
                );
                result
            }
            Err(_error) => self.runtime.code_call_fixed_scalar(handle, arguments, fuel),
        }
    }

    pub fn call_fixed(
        &mut self,
        handle: &crate::FixedCodeHandle,
        arguments: &[Word],
        fuel: u64,
    ) -> DynamicCallResult {
        if let Err(error) = self.runtime.ensure_trace_capacity() {
            return DynamicCallResult {
                values: Vec::new(),
                output: Vec::new(),
                state: self.state(),
                epoch: self.epoch(),
                memory: self.runtime.memory().clone(),
                error: Some(error),
            };
        }
        let (program, index, handle_bytecode) = match self.runtime.fixed_handle_program(handle) {
            Ok(value) => value,
            Err(_) => return self.runtime.code_call_fixed(handle, arguments, fuel),
        };
        let artifact = match NativeProgramArtifact::prepare(&program) {
            Ok(artifact) => artifact,
            Err(_) => return self.runtime.code_call_fixed(handle, arguments, fuel),
        };
        let initial_memory = self.runtime.memory().clone();
        let native = self
            .cache
            .execute_artifact_dynamic_word_function_index_with_fuel(
                &artifact,
                index,
                arguments,
                self.state(),
                self.epoch(),
                &initial_memory,
                fuel,
            );
        match native {
            Ok(result) => {
                self.runtime.adopt_native_context(
                    result.state,
                    result.epoch,
                    result.memory.clone(),
                );
                let result = DynamicCallResult {
                    values: vec![result.value],
                    output: result.output,
                    state: result.state,
                    epoch: result.epoch,
                    memory: result.memory,
                    error: None,
                };
                self.runtime.record_external_fixed_call(
                    handle,
                    handle_bytecode,
                    arguments,
                    fuel,
                    &result,
                );
                result
            }
            Err(_error) => self.runtime.code_call_fixed(handle, arguments, fuel),
        }
    }
}

/// Execute one scalar-returning JUDECCA function through the reference VM
/// without entering the program main sequence. This API is intentionally
/// narrower than `run_bytecode`: parameters and the single result must be
/// `word` or `bool`; bool values cross the API as packed 0/1 words. Memory
/// handles are created inside the function and travel as packed native words.
pub fn execute_word_function_vm(
    program: &BytecodeProgram,
    name: &str,
    arguments: &[Word],
    state: Word,
    epoch: u64,
    fuel: u64,
    initial_memory: &RegionSnapshot,
) -> Result<ReferenceFunctionResult, JudeccaError> {
    execute_word_function_vm_profile(
        program,
        name,
        arguments,
        state,
        epoch,
        fuel,
        initial_memory,
        None,
    )
}

pub fn execute_word_function_vm_with_poll(
    program: &BytecodeProgram,
    name: &str,
    arguments: &[Word],
    state: Word,
    epoch: u64,
    fuel: u64,
    initial_memory: &RegionSnapshot,
    poll_limit: u64,
) -> Result<ReferenceFunctionResult, JudeccaError> {
    execute_word_function_vm_profile(
        program,
        name,
        arguments,
        state,
        epoch,
        fuel,
        initial_memory,
        Some(poll_limit),
    )
}

fn execute_word_function_vm_profile(
    program: &BytecodeProgram,
    name: &str,
    arguments: &[Word],
    state: Word,
    epoch: u64,
    fuel: u64,
    initial_memory: &RegionSnapshot,
    poll_limit: Option<u64>,
) -> Result<ReferenceFunctionResult, JudeccaError> {
    program.validate()?;
    if initial_memory.region != RegionId(0) {
        return Err(JudeccaError::new(
            "E5001",
            "invalid VM function memory region",
            None,
        ));
    }
    let function = program
        .functions
        .iter()
        .find(|function| function.name == name)
        .ok_or_else(|| {
            JudeccaError::new("E2002", format!("function not found: {name}"), None)
        })?;
    let is_scalar =
        |ty: &crate::ValueType| matches!(ty, crate::ValueType::Word | crate::ValueType::Bool);
    if function.params.iter().any(|ty| !is_scalar(ty))
        || function.returns.len() != 1
        || !function.returns.iter().all(is_scalar)
    {
        return Err(JudeccaError::new(
            "E9001",
            "VM reference function API only supports word/bool scalar functions",
            None,
        ));
    }
    if arguments.len() != function.params.len() {
        return Err(JudeccaError::new(
            "E2002",
            format!(
                "VM function argument count mismatch: expected={} actual={}",
                function.params.len(),
                arguments.len()
            ),
            None,
        ));
    }
    let bytes = RegionStore::from_snapshot(
        initial_memory.clone(),
        DEFAULT_MAX_OBJECTS,
        MAX_LOGICAL_HEAP,
    )?;
    let mut vm = crate::Vm::new_with_poll(
        program.clone(),
        state,
        epoch,
        fuel,
        TraceLevel::Off,
        bytes,
        poll_limit,
    );
    let mut values = Vec::with_capacity(arguments.len());
    for (argument, ty) in arguments.iter().copied().zip(&function.params) {
        let value = match ty {
            crate::ValueType::Word => Value::Word(argument),
            crate::ValueType::Bool if argument <= 1 => Value::Bool(argument != 0),
            crate::ValueType::Bool => {
                return Err(JudeccaError::new(
                    "E2002",
                    "VM bool argument must be 0 or 1",
                    None,
                ))
            }
            _ => unreachable!("scalar validation should reject this type"),
        };
        values.push(value);
    }
    let values = vm.call_function(function, values)?;
    let value = match values.as_slice() {
        [Value::Word(value)] => *value,
        [Value::Bool(value)] => Word::from(*value),
        _ => {
            return Err(JudeccaError::new(
                "E2002",
                "VM function did not return a single scalar value",
                None,
            ))
        }
    };
    Ok(ReferenceFunctionResult {
        value,
        state: vm.state,
        epoch: vm.epoch,
        memory: vm.bytes.snapshot(),
        output: vm.output.clone(),
        steps: vm.steps,
        fuel_remaining: vm.fuel,
    })
}

/// Execute one word/bool/u16/u32/u64 scalar function through the reference VM.
pub fn execute_scalar_function_vm(
    program: &BytecodeProgram,
    name: &str,
    arguments: &[u64],
    state: Word,
    epoch: u64,
    fuel: u64,
    initial_memory: &RegionSnapshot,
) -> Result<ReferenceScalarFunctionResult, JudeccaError> {
    execute_scalar_function_vm_profile(
        program,
        name,
        arguments,
        state,
        epoch,
        fuel,
        initial_memory,
        None,
    )
}

pub fn execute_scalar_function_vm_with_poll(
    program: &BytecodeProgram,
    name: &str,
    arguments: &[u64],
    state: Word,
    epoch: u64,
    fuel: u64,
    initial_memory: &RegionSnapshot,
    poll_limit: u64,
) -> Result<ReferenceScalarFunctionResult, JudeccaError> {
    execute_scalar_function_vm_profile(
        program,
        name,
        arguments,
        state,
        epoch,
        fuel,
        initial_memory,
        Some(poll_limit),
    )
}

fn execute_scalar_function_vm_profile(
    program: &BytecodeProgram,
    name: &str,
    arguments: &[u64],
    state: Word,
    epoch: u64,
    fuel: u64,
    initial_memory: &RegionSnapshot,
    poll_limit: Option<u64>,
) -> Result<ReferenceScalarFunctionResult, JudeccaError> {
    program.validate()?;
    if initial_memory.region != RegionId(0) {
        return Err(JudeccaError::new(
            "E5001",
            "invalid VM scalar function memory region",
            None,
        ));
    }
    let function = program
        .functions
        .iter()
        .find(|function| function.name == name)
        .ok_or_else(|| {
            JudeccaError::new("E2002", format!("function not found: {name}"), None)
        })?;
    validate_native_scalar_signature(function)?;
    if arguments.len() != function.params.len() {
        return Err(JudeccaError::new(
            "E2002",
            format!(
                "VM scalar function argument count mismatch: expected={} actual={}",
                function.params.len(),
                arguments.len()
            ),
            None,
        ));
    }
    let bytes = RegionStore::from_snapshot(
        initial_memory.clone(),
        DEFAULT_MAX_OBJECTS,
        MAX_LOGICAL_HEAP,
    )?;
    let mut vm = crate::Vm::new_with_poll(
        program.clone(),
        state,
        epoch,
        fuel,
        TraceLevel::Off,
        bytes,
        poll_limit,
    );
    let values = arguments
        .iter()
        .copied()
        .zip(function.params.iter().copied())
        .map(|(value, ty)| native_value_from_scalar(ty, value))
        .collect::<Result<Vec<_>, _>>()?;
    let values = vm.call_function(function, values)?;
    let return_type = function.returns[0];
    let value = match values.as_slice() {
        [value] => native_scalar_from_value(return_type, value)?,
        _ => {
            return Err(JudeccaError::new(
                "E2002",
                "VM scalar function did not return a single value",
                None,
            ))
        }
    };
    Ok(ReferenceScalarFunctionResult {
        value,
        state: vm.state,
        epoch: vm.epoch,
        memory: vm.bytes.snapshot(),
        output: vm.output.clone(),
        steps: vm.steps,
        fuel_remaining: vm.fuel,
    })
}

/// Execute the source-level top-level sequence through the native word
/// lowering subset. The returned dummy value is intentionally not exposed by
/// the CLI; output/state/epoch/memory are the observable main result.
pub fn execute_program_main(
    program: &BytecodeProgram,
    state: Word,
    epoch: u64,
    initial_memory: &RegionSnapshot,
) -> Result<NativeFunctionResult, JudeccaError> {
    let (artifact, index) = NativeProgramArtifact::prepare_main(program)?;
    execute_word_function_index(artifact.program(), index, &[], state, epoch, initial_memory)
}

/// Execute the source-level top-level sequence with native fuel metering.
pub fn execute_program_main_with_fuel(
    program: &BytecodeProgram,
    state: Word,
    epoch: u64,
    initial_memory: &RegionSnapshot,
    fuel: u64,
) -> Result<NativeFunctionResult, JudeccaError> {
    let (artifact, index) = NativeProgramArtifact::prepare_main(program)?;
    execute_word_function_index_with_fuel_mode(
        artifact.program(),
        index,
        &[],
        state,
        epoch,
        initial_memory,
        fuel,
        true,
    )
}

/// Execute the source-level top-level sequence with deterministic native poll checks.
pub fn execute_program_main_with_poll(
    program: &BytecodeProgram,
    state: Word,
    epoch: u64,
    initial_memory: &RegionSnapshot,
    poll_limit: u64,
) -> Result<NativeFunctionResult, JudeccaError> {
    let (artifact, index) = NativeProgramArtifact::prepare_main(program)?;
    execute_word_function_index_with_poll(
        artifact.program(),
        index,
        &[],
        state,
        epoch,
        initial_memory,
        poll_limit,
    )
}

/// Execute the source-level top-level sequence using an explicit optimization
/// profile. The default convenience APIs remain release-profiled.
pub fn execute_program_main_with_profile(
    program: &BytecodeProgram,
    state: Word,
    epoch: u64,
    initial_memory: &RegionSnapshot,
    profile: OptimizationProfile,
) -> Result<NativeFunctionResult, JudeccaError> {
    let (main_program, index) = prepare_main_program(program)?;
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        return platform::execute(
            &main_program,
            index,
            &[],
            state,
            epoch,
            initial_memory,
            profile,
        );
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        let _ = (main_program, index, state, epoch, initial_memory, profile);
        Err(JudeccaError::new(
            "E9001",
            "native in-process execution requires Linux x86-64",
            None,
        ))
    }
}

pub fn execute_program_main_with_fuel_profile(
    program: &BytecodeProgram,
    state: Word,
    epoch: u64,
    initial_memory: &RegionSnapshot,
    fuel: u64,
    profile: OptimizationProfile,
) -> Result<NativeFunctionResult, JudeccaError> {
    let (main_program, index) = prepare_main_program(program)?;
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        return platform::execute_with_fuel(
            &main_program,
            index,
            &[],
            state,
            epoch,
            initial_memory,
            fuel,
            true,
            profile,
        );
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        let _ = (
            main_program,
            index,
            state,
            epoch,
            initial_memory,
            fuel,
            profile,
        );
        Err(JudeccaError::new(
            "E9001",
            "native in-process execution requires Linux x86-64",
            None,
        ))
    }
}

pub fn execute_program_main_with_poll_profile(
    program: &BytecodeProgram,
    state: Word,
    epoch: u64,
    initial_memory: &RegionSnapshot,
    poll_limit: u64,
    profile: OptimizationProfile,
) -> Result<NativeFunctionResult, JudeccaError> {
    let (main_program, index) = prepare_main_program(program)?;
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        return platform::execute_with_poll(
            &main_program,
            index,
            &[],
            state,
            epoch,
            initial_memory,
            poll_limit,
            profile,
        );
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        let _ = (
            main_program,
            index,
            state,
            epoch,
            initial_memory,
            poll_limit,
            profile,
        );
        Err(JudeccaError::new(
            "E9001",
            "native in-process execution requires Linux x86-64",
            None,
        ))
    }
}

/// Execute a scalar-returning function with deterministic native poll checks.
pub fn execute_word_function_with_poll(
    program: &BytecodeProgram,
    name: &str,
    arguments: &[Word],
    state: Word,
    epoch: u64,
    initial_memory: &RegionSnapshot,
    poll_limit: u64,
) -> Result<NativeFunctionResult, JudeccaError> {
    let index = program
        .functions
        .iter()
        .position(|function| function.name == name)
        .ok_or_else(|| {
            JudeccaError::new("E2002", format!("function not found: {name}"), None)
        })?;
    execute_word_function_index_with_poll(
        program,
        index,
        arguments,
        state,
        epoch,
        initial_memory,
        poll_limit,
    )
}

/// Execute a scalar-returning function with native R13 fuel metering.
pub fn execute_word_function_with_fuel(
    program: &BytecodeProgram,
    name: &str,
    arguments: &[Word],
    state: Word,
    epoch: u64,
    initial_memory: &RegionSnapshot,
    fuel: u64,
) -> Result<NativeFunctionResult, JudeccaError> {
    let index = program
        .functions
        .iter()
        .position(|function| function.name == name)
        .ok_or_else(|| {
            JudeccaError::new("E2002", format!("function not found: {name}"), None)
        })?;
    execute_word_function_index_with_fuel(
        program,
        index,
        arguments,
        state,
        epoch,
        initial_memory,
        fuel,
    )
}

pub fn execute_word_function(
    program: &BytecodeProgram,
    name: &str,
    arguments: &[Word],
    state: Word,
    epoch: u64,
    initial_memory: &RegionSnapshot,
) -> Result<NativeFunctionResult, JudeccaError> {
    let index = program
        .functions
        .iter()
        .position(|function| function.name == name)
        .ok_or_else(|| {
            JudeccaError::new("E2002", format!("function not found: {name}"), None)
        })?;
    execute_word_function_index(program, index, arguments, state, epoch, initial_memory)
}

fn native_scalar_function_index(
    program: &BytecodeProgram,
    name: &str,
) -> Result<usize, JudeccaError> {
    program
        .functions
        .iter()
        .position(|function| function.name == name)
        .ok_or_else(|| JudeccaError::new("E2002", format!("function not found: {name}"), None))
}

/// Execute a word/bool/u16/u32/u64 function with an explicit optimizer profile.
pub fn execute_scalar_function_with_profile(
    program: &BytecodeProgram,
    name: &str,
    arguments: &[u64],
    state: Word,
    epoch: u64,
    initial_memory: &RegionSnapshot,
    profile: OptimizationProfile,
) -> Result<NativeScalarFunctionResult, JudeccaError> {
    let index = native_scalar_function_index(program, name)?;
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        return platform::execute_scalar(
            program,
            index,
            arguments,
            state,
            epoch,
            initial_memory,
            profile,
        );
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        let _ = (
            program,
            index,
            arguments,
            state,
            epoch,
            initial_memory,
            profile,
        );
        Err(JudeccaError::new(
            "E9001",
            "native in-process execution requires Linux x86-64",
            None,
        ))
    }
}

pub fn execute_scalar_function_with_fuel_profile(
    program: &BytecodeProgram,
    name: &str,
    arguments: &[u64],
    state: Word,
    epoch: u64,
    initial_memory: &RegionSnapshot,
    fuel: u64,
    profile: OptimizationProfile,
) -> Result<NativeScalarFunctionResult, JudeccaError> {
    let index = native_scalar_function_index(program, name)?;
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        return platform::execute_scalar_with_fuel(
            program,
            index,
            arguments,
            state,
            epoch,
            initial_memory,
            fuel,
            profile,
        );
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        let _ = (
            program,
            index,
            arguments,
            state,
            epoch,
            initial_memory,
            fuel,
            profile,
        );
        Err(JudeccaError::new(
            "E9001",
            "native in-process execution requires Linux x86-64",
            None,
        ))
    }
}

pub fn execute_scalar_function_with_poll_profile(
    program: &BytecodeProgram,
    name: &str,
    arguments: &[u64],
    state: Word,
    epoch: u64,
    initial_memory: &RegionSnapshot,
    poll_limit: u64,
    profile: OptimizationProfile,
) -> Result<NativeScalarFunctionResult, JudeccaError> {
    let index = native_scalar_function_index(program, name)?;
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        return platform::execute_scalar_with_poll(
            program,
            index,
            arguments,
            state,
            epoch,
            initial_memory,
            poll_limit,
            profile,
        );
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        let _ = (
            program,
            index,
            arguments,
            state,
            epoch,
            initial_memory,
            poll_limit,
            profile,
        );
        Err(JudeccaError::new(
            "E9001",
            "native in-process execution requires Linux x86-64",
            None,
        ))
    }
}

pub fn execute_word_function_with_profile(
    program: &BytecodeProgram,
    name: &str,
    arguments: &[Word],
    state: Word,
    epoch: u64,
    initial_memory: &RegionSnapshot,
    profile: OptimizationProfile,
) -> Result<NativeFunctionResult, JudeccaError> {
    let index = program
        .functions
        .iter()
        .position(|function| function.name == name)
        .ok_or_else(|| JudeccaError::new("E2002", format!("function not found: {name}"), None))?;
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        return platform::execute(
            program,
            index,
            arguments,
            state,
            epoch,
            initial_memory,
            profile,
        );
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        let _ = (
            program,
            index,
            arguments,
            state,
            epoch,
            initial_memory,
            profile,
        );
        Err(JudeccaError::new(
            "E9001",
            "native in-process execution requires Linux x86-64",
            None,
        ))
    }
}

pub fn execute_word_function_with_fuel_profile(
    program: &BytecodeProgram,
    name: &str,
    arguments: &[Word],
    state: Word,
    epoch: u64,
    initial_memory: &RegionSnapshot,
    fuel: u64,
    profile: OptimizationProfile,
) -> Result<NativeFunctionResult, JudeccaError> {
    let index = program
        .functions
        .iter()
        .position(|function| function.name == name)
        .ok_or_else(|| JudeccaError::new("E2002", format!("function not found: {name}"), None))?;
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        return platform::execute_with_fuel(
            program,
            index,
            arguments,
            state,
            epoch,
            initial_memory,
            fuel,
            false,
            profile,
        );
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        let _ = (
            program,
            index,
            arguments,
            state,
            epoch,
            initial_memory,
            fuel,
            profile,
        );
        Err(JudeccaError::new(
            "E9001",
            "native in-process execution requires Linux x86-64",
            None,
        ))
    }
}

pub fn execute_word_function_with_poll_profile(
    program: &BytecodeProgram,
    name: &str,
    arguments: &[Word],
    state: Word,
    epoch: u64,
    initial_memory: &RegionSnapshot,
    poll_limit: u64,
    profile: OptimizationProfile,
) -> Result<NativeFunctionResult, JudeccaError> {
    let index = program
        .functions
        .iter()
        .position(|function| function.name == name)
        .ok_or_else(|| JudeccaError::new("E2002", format!("function not found: {name}"), None))?;
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        return platform::execute_with_poll(
            program,
            index,
            arguments,
            state,
            epoch,
            initial_memory,
            poll_limit,
            profile,
        );
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        let _ = (
            program,
            index,
            arguments,
            state,
            epoch,
            initial_memory,
            poll_limit,
            profile,
        );
        Err(JudeccaError::new(
            "E9001",
            "native in-process execution requires Linux x86-64",
            None,
        ))
    }
}

pub fn execute_scalar_function(
    program: &BytecodeProgram,
    name: &str,
    arguments: &[u64],
    state: Word,
    epoch: u64,
    initial_memory: &RegionSnapshot,
) -> Result<NativeScalarFunctionResult, JudeccaError> {
    let index = native_scalar_function_index(program, name)?;
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        return platform::execute_scalar(
            program,
            index,
            arguments,
            state,
            epoch,
            initial_memory,
            OptimizationProfile::Release,
        );
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        let _ = (program, index, arguments, state, epoch, initial_memory);
        Err(JudeccaError::new(
            "E9001",
            "in-process native execution is currently only supported on Linux x86-64",
            None,
        ))
    }
}

/// Execute a wide scalar function with native fuel metering.
pub fn execute_scalar_function_with_fuel(
    program: &BytecodeProgram,
    name: &str,
    arguments: &[u64],
    state: Word,
    epoch: u64,
    initial_memory: &RegionSnapshot,
    fuel: u64,
) -> Result<NativeScalarFunctionResult, JudeccaError> {
    let index = native_scalar_function_index(program, name)?;
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        return platform::execute_scalar_with_fuel(
            program,
            index,
            arguments,
            state,
            epoch,
            initial_memory,
            fuel,
            OptimizationProfile::Release,
        );
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        let _ = (
            program,
            index,
            arguments,
            state,
            epoch,
            initial_memory,
            fuel,
        );
        Err(JudeccaError::new(
            "E9001",
            "in-process native execution is currently only supported on Linux x86-64",
            None,
        ))
    }
}

/// Execute a wide scalar function with deterministic native poll checks.
pub fn execute_scalar_function_with_poll(
    program: &BytecodeProgram,
    name: &str,
    arguments: &[u64],
    state: Word,
    epoch: u64,
    initial_memory: &RegionSnapshot,
    poll_limit: u64,
) -> Result<NativeScalarFunctionResult, JudeccaError> {
    let index = native_scalar_function_index(program, name)?;
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        return platform::execute_scalar_with_poll(
            program,
            index,
            arguments,
            state,
            epoch,
            initial_memory,
            poll_limit,
            OptimizationProfile::Release,
        );
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        let _ = (
            program,
            index,
            arguments,
            state,
            epoch,
            initial_memory,
            poll_limit,
            OptimizationProfile::Release,
        );
        Err(JudeccaError::new(
            "E9001",
            "in-process native execution is currently only supported on Linux x86-64",
            None,
        ))
    }
}

/// Execute a function by its bytecode function index through the native ABI.
pub fn execute_word_function_index(
    program: &BytecodeProgram,
    index: usize,
    arguments: &[Word],
    state: Word,
    epoch: u64,
    initial_memory: &RegionSnapshot,
) -> Result<NativeFunctionResult, JudeccaError> {
    program.validate()?;
    if initial_memory.region != RegionId(0) {
        return Err(JudeccaError::new(
            "E5001",
            "invalid native memory region",
            None,
        ));
    }
    let function = program.functions.get(index).ok_or_else(|| {
        JudeccaError::new("E2002", format!("function index not found: {index}"), None)
    })?;
    if arguments.len() != function.params.len() {
        return Err(JudeccaError::new(
            "E2002",
            format!(
                "native function argument count mismatch: expected={} actual={}",
                function.params.len(),
                arguments.len()
            ),
            None,
        ));
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        return platform::execute(
            program,
            index,
            arguments,
            state,
            epoch,
            initial_memory,
            OptimizationProfile::Release,
        );
    }

    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        let _ = (program, index, arguments, state, epoch, initial_memory);
        Err(JudeccaError::new(
            "E9001",
            "in-process native execution is currently only supported on Linux x86-64",
            None,
        ))
    }
}

/// Execute a function by index with deterministic native poll checks.
pub fn execute_word_function_index_with_poll(
    program: &BytecodeProgram,
    index: usize,
    arguments: &[Word],
    state: Word,
    epoch: u64,
    initial_memory: &RegionSnapshot,
    poll_limit: u64,
) -> Result<NativeFunctionResult, JudeccaError> {
    program.validate()?;
    if initial_memory.region != RegionId(0) {
        return Err(JudeccaError::new(
            "E5001",
            "invalid native memory region",
            None,
        ));
    }
    let function = program.functions.get(index).ok_or_else(|| {
        JudeccaError::new("E2002", format!("function index not found: {index}"), None)
    })?;
    if arguments.len() != function.params.len() {
        return Err(JudeccaError::new(
            "E2002",
            format!(
                "native function argument count mismatch: expected={} actual={}",
                function.params.len(),
                arguments.len()
            ),
            None,
        ));
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        return platform::execute_with_poll(
            program,
            index,
            arguments,
            state,
            epoch,
            initial_memory,
            poll_limit,
            OptimizationProfile::Release,
        );
    }

    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        let _ = (
            program,
            index,
            arguments,
            state,
            epoch,
            initial_memory,
            poll_limit,
        );
        Err(JudeccaError::new(
            "E9001",
            "in-process native execution is currently only supported on Linux x86-64",
            None,
        ))
    }
}

/// Execute a function by index with native R13 fuel metering.
pub fn execute_word_function_index_with_fuel(
    program: &BytecodeProgram,
    index: usize,
    arguments: &[Word],
    state: Word,
    epoch: u64,
    initial_memory: &RegionSnapshot,
    fuel: u64,
) -> Result<NativeFunctionResult, JudeccaError> {
    execute_word_function_index_with_fuel_mode(
        program,
        index,
        arguments,
        state,
        epoch,
        initial_memory,
        fuel,
        false,
    )
}

fn execute_word_function_index_with_fuel_mode(
    program: &BytecodeProgram,
    index: usize,
    arguments: &[Word],
    state: Word,
    epoch: u64,
    initial_memory: &RegionSnapshot,
    fuel: u64,
    skip_final_fuel: bool,
) -> Result<NativeFunctionResult, JudeccaError> {
    program.validate()?;
    if initial_memory.region != RegionId(0) {
        return Err(JudeccaError::new(
            "E5001",
            "invalid native memory region",
            None,
        ));
    }
    let function = program.functions.get(index).ok_or_else(|| {
        JudeccaError::new("E2002", format!("function index not found: {index}"), None)
    })?;
    if arguments.len() != function.params.len() {
        return Err(JudeccaError::new(
            "E2002",
            format!(
                "native function argument count mismatch: expected={} actual={}",
                function.params.len(),
                arguments.len()
            ),
            None,
        ));
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        return platform::execute_with_fuel(
            program,
            index,
            arguments,
            state,
            epoch,
            initial_memory,
            fuel,
            skip_final_fuel,
            OptimizationProfile::Release,
        );
    }

    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        let _ = (
            program,
            index,
            arguments,
            state,
            epoch,
            initial_memory,
            fuel,
            skip_final_fuel,
        );
        Err(JudeccaError::new(
            "E9001",
            "in-process native execution is currently only supported on Linux x86-64",
            None,
        ))
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use platform::{NativeCacheStats, NativeCodeCache};

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NativeCacheStats {
    pub hits: u64,
    pub misses: u64,
    pub entries: usize,
    pub cached_code_bytes: usize,
    pub bypassed_inserts: u64,
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
pub struct NativeCodeCache;

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
impl NativeCodeCache {
    pub fn new(_max_code_bytes: usize) -> Self {
        Self
    }

    pub fn identity(&self, word_width: u8) -> NativeCacheIdentity {
        let _ = self;
        NativeCacheIdentity {
            language_version: crate::LANGUAGE_VERSION,
            bytecode_version: crate::BYTECODE_VERSION,
            ir_version: NATIVE_IR_VERSION,
            word_width,
            runtime_abi_version: NATIVE_RUNTIME_ABI_VERSION,
            backend_build_id: NATIVE_BACKEND_BUILD_ID,
            cpu_features: 0,
        }
    }

    pub fn clear(&mut self) {}

    pub fn clear_dynamic(&mut self) -> usize {
        0
    }

    pub fn execute_artifact_scalar_function(
        &mut self,
        artifact: &NativeProgramArtifact,
        name: &str,
        arguments: &[u64],
        state: Word,
        epoch: u64,
        initial_memory: &RegionSnapshot,
    ) -> Result<NativeScalarFunctionResult, JudeccaError> {
        let _ = (artifact, name, arguments, state, epoch, initial_memory);
        Err(JudeccaError::new(
            "E9001",
            "in-process native execution is currently only supported on Linux x86-64",
            None,
        ))
    }

    pub fn execute_artifact_scalar_function_with_fuel(
        &mut self,
        artifact: &NativeProgramArtifact,
        name: &str,
        arguments: &[u64],
        state: Word,
        epoch: u64,
        initial_memory: &RegionSnapshot,
        fuel: u64,
    ) -> Result<NativeScalarFunctionResult, JudeccaError> {
        let _ = (
            artifact,
            name,
            arguments,
            state,
            epoch,
            initial_memory,
            fuel,
        );
        Err(JudeccaError::new(
            "E9001",
            "in-process native execution is currently only supported on Linux x86-64",
            None,
        ))
    }

    pub fn execute_artifact_scalar_function_with_poll(
        &mut self,
        artifact: &NativeProgramArtifact,
        name: &str,
        arguments: &[u64],
        state: Word,
        epoch: u64,
        initial_memory: &RegionSnapshot,
        poll_limit: u64,
    ) -> Result<NativeScalarFunctionResult, JudeccaError> {
        let _ = (
            artifact,
            name,
            arguments,
            state,
            epoch,
            initial_memory,
            poll_limit,
        );
        Err(JudeccaError::new(
            "E9001",
            "in-process native execution is currently only supported on Linux x86-64",
            None,
        ))
    }

    pub fn execute_artifact_dynamic_scalar_function(
        &mut self,
        artifact: &NativeProgramArtifact,
        name: &str,
        arguments: &[u64],
        state: Word,
        epoch: u64,
        initial_memory: &RegionSnapshot,
    ) -> Result<NativeScalarFunctionResult, JudeccaError> {
        let _ = (artifact, name, arguments, state, epoch, initial_memory);
        Err(JudeccaError::new(
            "E9001",
            "in-process native execution is currently only supported on Linux x86-64",
            None,
        ))
    }

    pub fn execute_artifact_dynamic_scalar_function_with_fuel(
        &mut self,
        artifact: &NativeProgramArtifact,
        name: &str,
        arguments: &[u64],
        state: Word,
        epoch: u64,
        initial_memory: &RegionSnapshot,
        fuel: u64,
    ) -> Result<NativeScalarFunctionResult, JudeccaError> {
        let _ = (
            artifact,
            name,
            arguments,
            state,
            epoch,
            initial_memory,
            fuel,
        );
        Err(JudeccaError::new(
            "E9001",
            "in-process native execution is currently only supported on Linux x86-64",
            None,
        ))
    }

    pub fn execute_artifact_dynamic_scalar_function_with_poll(
        &mut self,
        artifact: &NativeProgramArtifact,
        name: &str,
        arguments: &[u64],
        state: Word,
        epoch: u64,
        initial_memory: &RegionSnapshot,
        poll_limit: u64,
    ) -> Result<NativeScalarFunctionResult, JudeccaError> {
        let _ = (
            artifact,
            name,
            arguments,
            state,
            epoch,
            initial_memory,
            poll_limit,
        );
        Err(JudeccaError::new(
            "E9001",
            "in-process native execution is currently only supported on Linux x86-64",
            None,
        ))
    }

    pub fn execute_artifact_dynamic_scalar_function_index_with_fuel(
        &mut self,
        artifact: &NativeProgramArtifact,
        index: usize,
        arguments: &[u64],
        state: Word,
        epoch: u64,
        initial_memory: &RegionSnapshot,
        fuel: u64,
    ) -> Result<NativeScalarFunctionResult, JudeccaError> {
        let _ = (
            artifact,
            index,
            arguments,
            state,
            epoch,
            initial_memory,
            fuel,
        );
        Err(JudeccaError::new(
            "E9001",
            "in-process native execution is currently only supported on Linux x86-64",
            None,
        ))
    }

    pub fn execute_artifact_word_function(
        &mut self,
        _artifact: &NativeProgramArtifact,
        _name: &str,
        _arguments: &[Word],
        _state: Word,
        _epoch: u64,
        _initial_memory: &RegionSnapshot,
    ) -> Result<NativeFunctionResult, JudeccaError> {
        Err(JudeccaError::new(
            "E9001",
            "in-process native execution is currently only supported on Linux x86-64",
            None,
        ))
    }

    pub fn execute_artifact_word_function_with_poll(
        &mut self,
        _artifact: &NativeProgramArtifact,
        _name: &str,
        _arguments: &[Word],
        _state: Word,
        _epoch: u64,
        _initial_memory: &RegionSnapshot,
        _poll_limit: u64,
    ) -> Result<NativeFunctionResult, JudeccaError> {
        Err(JudeccaError::new(
            "E9001",
            "in-process native execution is currently only supported on Linux x86-64",
            None,
        ))
    }

    pub fn execute_artifact_word_function_index_with_poll(
        &mut self,
        _artifact: &NativeProgramArtifact,
        _index: usize,
        _arguments: &[Word],
        _state: Word,
        _epoch: u64,
        _initial_memory: &RegionSnapshot,
        _poll_limit: u64,
    ) -> Result<NativeFunctionResult, JudeccaError> {
        Err(JudeccaError::new(
            "E9001",
            "in-process native execution is currently only supported on Linux x86-64",
            None,
        ))
    }

    pub fn execute_artifact_word_function_index(
        &mut self,
        _artifact: &NativeProgramArtifact,
        _index: usize,
        _arguments: &[Word],
        _state: Word,
        _epoch: u64,
        _initial_memory: &RegionSnapshot,
    ) -> Result<NativeFunctionResult, JudeccaError> {
        self.execute_artifact_word_function(
            _artifact,
            "",
            _arguments,
            _state,
            _epoch,
            _initial_memory,
        )
    }

    pub fn execute_artifact_word_function_index_with_fuel(
        &mut self,
        artifact: &NativeProgramArtifact,
        index: usize,
        arguments: &[Word],
        state: Word,
        epoch: u64,
        initial_memory: &RegionSnapshot,
        fuel: u64,
    ) -> Result<NativeFunctionResult, JudeccaError> {
        let _ = (
            artifact,
            index,
            arguments,
            state,
            epoch,
            initial_memory,
            fuel,
        );
        Err(JudeccaError::new(
            "E9001",
            "in-process native execution is currently only supported on Linux x86-64",
            None,
        ))
    }

    pub fn execute_artifact_word_function_index_with_fuel_main(
        &mut self,
        artifact: &NativeProgramArtifact,
        index: usize,
        arguments: &[Word],
        state: Word,
        epoch: u64,
        initial_memory: &RegionSnapshot,
        fuel: u64,
    ) -> Result<NativeFunctionResult, JudeccaError> {
        self.execute_artifact_word_function_index_with_fuel(
            artifact,
            index,
            arguments,
            state,
            epoch,
            initial_memory,
            fuel,
        )
    }

    pub fn execute_artifact_dynamic_word_function(
        &mut self,
        _artifact: &NativeProgramArtifact,
        _name: &str,
        _arguments: &[Word],
        _state: Word,
        _epoch: u64,
        _initial_memory: &RegionSnapshot,
    ) -> Result<NativeFunctionResult, JudeccaError> {
        Err(JudeccaError::new(
            "E9001",
            "in-process native execution is currently only supported on Linux x86-64",
            None,
        ))
    }

    pub fn execute_artifact_dynamic_word_function_with_poll(
        &mut self,
        _artifact: &NativeProgramArtifact,
        _name: &str,
        _arguments: &[Word],
        _state: Word,
        _epoch: u64,
        _initial_memory: &RegionSnapshot,
        _poll_limit: u64,
    ) -> Result<NativeFunctionResult, JudeccaError> {
        Err(JudeccaError::new(
            "E9001",
            "in-process native execution is currently only supported on Linux x86-64",
            None,
        ))
    }

    pub fn execute_artifact_dynamic_word_function_index_with_poll(
        &mut self,
        _artifact: &NativeProgramArtifact,
        _index: usize,
        _arguments: &[Word],
        _state: Word,
        _epoch: u64,
        _initial_memory: &RegionSnapshot,
        _poll_limit: u64,
    ) -> Result<NativeFunctionResult, JudeccaError> {
        Err(JudeccaError::new(
            "E9001",
            "in-process native execution is currently only supported on Linux x86-64",
            None,
        ))
    }

    pub fn execute_artifact_dynamic_word_function_index(
        &mut self,
        _artifact: &NativeProgramArtifact,
        _index: usize,
        _arguments: &[Word],
        _state: Word,
        _epoch: u64,
        _initial_memory: &RegionSnapshot,
    ) -> Result<NativeFunctionResult, JudeccaError> {
        self.execute_artifact_dynamic_word_function(
            _artifact,
            "",
            _arguments,
            _state,
            _epoch,
            _initial_memory,
        )
    }

    pub fn execute_artifact_dynamic_word_function_index_with_fuel(
        &mut self,
        artifact: &NativeProgramArtifact,
        index: usize,
        arguments: &[Word],
        state: Word,
        epoch: u64,
        initial_memory: &RegionSnapshot,
        fuel: u64,
    ) -> Result<NativeFunctionResult, JudeccaError> {
        let _ = (
            artifact,
            index,
            arguments,
            state,
            epoch,
            initial_memory,
            fuel,
        );
        Err(JudeccaError::new(
            "E9001",
            "in-process native execution is currently only supported on Linux x86-64",
            None,
        ))
    }

    pub fn stats(&self) -> NativeCacheStats {
        NativeCacheStats::default()
    }

    pub fn prepare_artifact_word_function_with_poll(
        &mut self,
        _artifact: &NativeProgramArtifact,
        _name: &str,
    ) -> Result<PreparedWordEntry, JudeccaError> {
        Err(JudeccaError::new(
            "E9001",
            "in-process native execution is currently only supported on Linux x86-64",
            None,
        ))
    }

    pub fn prepare_artifact_word_function_with_fuel(
        &mut self,
        _artifact: &NativeProgramArtifact,
        _name: &str,
    ) -> Result<PreparedWordEntry, JudeccaError> {
        Err(JudeccaError::new(
            "E9001",
            "in-process native execution is currently only supported on Linux x86-64",
            None,
        ))
    }

    pub fn prepare_artifact_word_function_index_with_poll(
        &mut self,
        _artifact: &NativeProgramArtifact,
        _index: usize,
    ) -> Result<PreparedWordEntry, JudeccaError> {
        Err(JudeccaError::new(
            "E9001",
            "in-process native execution is currently only supported on Linux x86-64",
            None,
        ))
    }

    pub fn prepare_artifact_word_function_index_with_fuel_main(
        &mut self,
        _artifact: &NativeProgramArtifact,
        _index: usize,
    ) -> Result<PreparedWordEntry, JudeccaError> {
        Err(JudeccaError::new(
            "E9001",
            "in-process native execution is currently only supported on Linux x86-64",
            None,
        ))
    }

    pub fn prepare_artifact_dynamic_word_function_with_poll(
        &mut self,
        _artifact: &NativeProgramArtifact,
        _name: &str,
    ) -> Result<PreparedWordEntry, JudeccaError> {
        Err(JudeccaError::new(
            "E9001",
            "in-process native execution is currently only supported on Linux x86-64",
            None,
        ))
    }

    pub fn prepare_artifact_dynamic_word_function_with_fuel(
        &mut self,
        _artifact: &NativeProgramArtifact,
        _name: &str,
    ) -> Result<PreparedWordEntry, JudeccaError> {
        Err(JudeccaError::new(
            "E9001",
            "in-process native execution is currently only supported on Linux x86-64",
            None,
        ))
    }

    pub fn execute_prepared_word(
        &mut self,
        _entry: &PreparedWordEntry,
        _arguments: &[Word],
        _state: Word,
        _epoch: u64,
        _initial_memory: &RegionSnapshot,
        _fuel: u64,
        _poll_limit: Option<u64>,
    ) -> Result<NativeWarmCallResult, JudeccaError> {
        Err(JudeccaError::new(
            "E9001",
            "in-process native execution is currently only supported on Linux x86-64",
            None,
        ))
    }

    pub fn last_output(&self) -> &[u8] {
        &[]
    }

    pub fn last_memory_snapshot(&self) -> RegionSnapshot {
        RegionSnapshot::empty(RegionId(0))
    }

    pub fn execute_word_function(
        &mut self,
        _program: &BytecodeProgram,
        _name: &str,
        _arguments: &[Word],
        _state: Word,
        _epoch: u64,
        _initial_memory: &RegionSnapshot,
    ) -> Result<NativeFunctionResult, JudeccaError> {
        Err(JudeccaError::new(
            "E9001",
            "in-process native execution is currently only supported on Linux x86-64",
            None,
        ))
    }

    pub fn execute_word_function_with_fuel(
        &mut self,
        _program: &BytecodeProgram,
        _name: &str,
        _arguments: &[Word],
        _state: Word,
        _epoch: u64,
        _initial_memory: &RegionSnapshot,
        _fuel: u64,
    ) -> Result<NativeFunctionResult, JudeccaError> {
        Err(JudeccaError::new(
            "E9001",
            "in-process native execution is currently only supported on Linux x86-64",
            None,
        ))
    }

    pub fn execute_dynamic_word_function(
        &mut self,
        _program: &BytecodeProgram,
        _name: &str,
        _arguments: &[Word],
        _state: Word,
        _epoch: u64,
        _initial_memory: &RegionSnapshot,
    ) -> Result<NativeFunctionResult, JudeccaError> {
        Err(JudeccaError::new(
            "E9001",
            "in-process native execution is currently only supported on Linux x86-64",
            None,
        ))
    }

    pub fn execute_dynamic_word_function_with_fuel(
        &mut self,
        _program: &BytecodeProgram,
        _name: &str,
        _arguments: &[Word],
        _state: Word,
        _epoch: u64,
        _initial_memory: &RegionSnapshot,
        _fuel: u64,
    ) -> Result<NativeFunctionResult, JudeccaError> {
        Err(JudeccaError::new(
            "E9001",
            "in-process native execution is currently only supported on Linux x86-64",
            None,
        ))
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod platform {
    use super::*;
    use crate::{
        codegen_x86_64::{
            lower_word_program_function, lower_word_program_function_metered,
            lower_word_program_function_metered_main, lower_word_program_function_polled,
            lower_word_program_function_polled_main,
        },
        native_runtime::{
            NativeMemoryContext, NATIVE_ARITHMETIC_ERROR_CODE, NATIVE_MEMORY_ERROR_CODE,
            NATIVE_RESOURCE_ERROR_CODE,
        },
        optimizer::{optimize_program_with_profile, OptimizationProfile},
        BYTECODE_VERSION, LANGUAGE_VERSION,
    };
    use core::arch::asm;
    use std::{
        collections::HashMap,
        ffi::c_void,
        ptr::{copy_nonoverlapping, null_mut},
    };

    const PROT_READ: i32 = 0x1;
    const PROT_WRITE: i32 = 0x2;
    const PROT_EXEC: i32 = 0x4;
    const MAP_PRIVATE: i32 = 0x02;
    const MAP_ANONYMOUS: i32 = 0x20;
    const MAP_FAILED: *mut c_void = usize::MAX as *mut c_void;
    const SC_PAGESIZE: i32 = 30;

    fn host_cpu_feature_mask() -> u64 {
        let mut mask = 0u64;
        if std::is_x86_feature_detected!("sse2") {
            mask |= 1 << 0;
        }
        if std::is_x86_feature_detected!("popcnt") {
            mask |= 1 << 1;
        }
        if std::is_x86_feature_detected!("bmi1") {
            mask |= 1 << 2;
        }
        if std::is_x86_feature_detected!("bmi2") {
            mask |= 1 << 3;
        }
        if std::is_x86_feature_detected!("avx") {
            mask |= 1 << 4;
        }
        if std::is_x86_feature_detected!("avx2") {
            mask |= 1 << 5;
        }
        mask
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct CacheEnvironment {
        runtime_abi_version: u16,
        backend_build_id: u64,
        cpu_features: u64,
    }

    impl CacheEnvironment {
        fn current() -> Self {
            Self {
                runtime_abi_version: NATIVE_RUNTIME_ABI_VERSION,
                backend_build_id: NATIVE_BACKEND_BUILD_ID,
                cpu_features: host_cpu_feature_mask(),
            }
        }
    }

    extern "C" {
        fn mmap(
            address: *mut c_void,
            length: usize,
            protection: i32,
            flags: i32,
            file_descriptor: i32,
            offset: i64,
        ) -> *mut c_void;
        fn mprotect(address: *mut c_void, length: usize, protection: i32) -> i32;
        fn munmap(address: *mut c_void, length: usize) -> i32;
        fn sysconf(name: i32) -> isize;
    }

    struct ExecutableCode {
        address: *mut u8,
        mapped_len: usize,
    }

    impl ExecutableCode {
        fn new(bytes: &[u8]) -> Result<Self, JudeccaError> {
            if bytes.is_empty() {
                return Err(JudeccaError::new(
                    "E9001",
                    "native code is empty",
                    None,
                ));
            }
            let page_size = unsafe { sysconf(SC_PAGESIZE) };
            if page_size <= 0 {
                return Err(JudeccaError::new(
                    "E9001",
                    "failed to query host page size",
                    None,
                ));
            }
            let page_size = usize::try_from(page_size)
                .map_err(|_| JudeccaError::new("E9001", "host page size is too large", None))?;
            let mapped_len = bytes
                .len()
                .checked_add(page_size - 1)
                .and_then(|length| length.checked_div(page_size))
                .and_then(|pages| pages.checked_mul(page_size))
                .ok_or_else(|| {
                    JudeccaError::new("E9001", "native code mapping size overflow", None)
                })?;
            let address = unsafe {
                mmap(
                    null_mut(),
                    mapped_len,
                    PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            if address == MAP_FAILED {
                return Err(JudeccaError::new(
                    "E9001",
                    "failed to map native code as RW",
                    None,
                ));
            }
            unsafe {
                copy_nonoverlapping(bytes.as_ptr(), address.cast::<u8>(), bytes.len());
            }
            if unsafe { mprotect(address, mapped_len, PROT_READ | PROT_EXEC) } != 0 {
                unsafe {
                    let _ = munmap(address, mapped_len);
                }
                return Err(JudeccaError::new(
                    "E9001",
                    "failed to switch native code mapping to RX",
                    None,
                ));
            }
            Ok(Self {
                address: address.cast(),
                mapped_len,
            })
        }

        fn entry(&self) -> *const u8 {
            self.address.cast_const()
        }
    }

    impl Drop for ExecutableCode {
        fn drop(&mut self) {
            unsafe {
                let _ = munmap(self.address.cast(), self.mapped_len);
            }
        }
    }

    #[derive(Clone, Copy, Debug, Default)]
    struct NativeCall {
        value: u64,
        state: u64,
        epoch: u64,
        status: u64,
        fuel_remaining: u64,
    }

    struct CompiledFunction {
        executable: ExecutableCode,
        uses_context: bool,
        parameter_count: usize,
        parameter_types: Vec<ValueType>,
        all_word_scalar_params: bool,
        has_bool_params: bool,
        is_word_return: bool,
        code_bytes: usize,
        mapped_bytes: usize,
        uses_fuel: bool,
        uses_poll: bool,
    }

    impl CompiledFunction {
        #[allow(clippy::too_many_arguments)]
        fn compile(
            program: &BytecodeProgram,
            index: usize,
            allow_dynamic: bool,
            metered: bool,
            skip_final_fuel: bool,
            polled: bool,
            profile: OptimizationProfile,
        ) -> Result<Self, JudeccaError> {
            let compilation_program = if program
                .functions
                .get(index)
                .is_some_and(|function| !function.dynamic)
            {
                freeze_dynamic_functions(program)
            } else {
                program.clone()
            };
            let (mut optimized_program, _) =
                optimize_program_with_profile(&compilation_program, profile)?;
            let function = optimized_program.functions.get(index).ok_or_else(|| {
                JudeccaError::new("E2002", format!("function index not found: {index}"), None)
            })?;
            if function.dynamic && !allow_dynamic {
                return Err(JudeccaError::new(
                    "E9001",
                    "native engine does not execute dynamic functions without an explicit dynamic path",
                    None,
                ));
            }
            if function.dynamic && function.effects.contains(crate::Effects::IO) {
                return Err(JudeccaError::new(
                    "E7001",
                    "native dynamic candidate must be a native-supported IO-free execution",
                    None,
                ));
            }
            validate_native_scalar_signature(function)?;
            let parameter_types = function.params.clone();
            let return_type = function.returns[0];
            if optimized_program.functions[index].dynamic {
                optimized_program.functions[index].dynamic = false;
            }
            let machine = if polled && skip_final_fuel {
                lower_word_program_function_polled_main(&optimized_program.functions, index)?
            } else if polled {
                lower_word_program_function_polled(&optimized_program.functions, index)?
            } else if metered && skip_final_fuel {
                lower_word_program_function_metered_main(&optimized_program.functions, index)?
            } else if metered {
                lower_word_program_function_metered(&optimized_program.functions, index)?
            } else {
                lower_word_program_function(&optimized_program.functions, index)?
            };

            let bytes = machine.encode()?;
            let code_bytes = bytes.len();
            let executable = ExecutableCode::new(&bytes)?;
            let mapped_bytes = executable.mapped_len;
            let all_word_scalar_params = parameter_types
                .iter()
                .copied()
                .all(is_word_scalar_type);
            let has_bool_params = parameter_types.contains(&ValueType::Bool);
            let is_word_return = is_word_scalar_type(return_type);
            Ok(Self {
                executable,
                uses_context: machine.uses_context,
                parameter_count: machine.params.len(),
                parameter_types,
                all_word_scalar_params,
                has_bool_params,
                is_word_return,
                code_bytes,
                mapped_bytes,
                uses_fuel: machine.uses_fuel,
                uses_poll: machine.uses_poll,
            })
        }

        #[inline]
        fn invoke_warm_with_context(
            &self,
            context: &mut NativeMemoryContext,
            arguments: &[Word],
            state: Word,
            epoch: u64,
            initial_memory: &RegionSnapshot,
            fuel: u64,
            poll_limit: Option<u64>,
        ) -> Result<NativeWarmCallResult, JudeccaError> {
            if !self.all_word_scalar_params || !self.is_word_return {
                return Err(JudeccaError::new(
                    "E9001",
                    "word native API only supports word/bool scalar functions",
                    None,
                ));
            }
            if arguments.len() != self.parameter_count {
                return Err(JudeccaError::new(
                    "E2002",
                    format!(
                        "native function argument count mismatch: expected={} actual={}",
                        self.parameter_count,
                        arguments.len()
                    ),
                    None,
                ));
            }
            if self.has_bool_params {
                for (argument, ty) in arguments.iter().copied().zip(&self.parameter_types) {
                    if *ty == ValueType::Bool && argument > 1 {
                        return Err(JudeccaError::new(
                            "E2002",
                            "native bool argument must be 0 or 1",
                            None,
                        ));
                    }
                }
            }
            context.reset_from_snapshot_with_poll(initial_memory, poll_limit)?;
            let mut native_arguments = [0u64; 6];
            if !arguments.is_empty() {
                for (slot, argument) in arguments.iter().copied().enumerate() {
                    native_arguments[slot] = u64::from(argument);
                }
            }
            let budget = if self.uses_poll {
                poll_limit.unwrap_or(u64::MAX)
            } else {
                fuel
            };
            let call = unsafe {
                invoke_entry(
                    self.executable.entry(),
                    native_arguments,
                    u64::from(state),
                    epoch,
                    context,
                    budget,
                )
            };
            if call.status != 0 {
                return Err(native_error(call.value));
            }
            Ok(NativeWarmCallResult {
                value: (call.value & 0xff) as Word,
                state: if self.uses_context {
                    (call.state & 0xff) as Word
                } else {
                    state
                },
                epoch: if self.uses_context { call.epoch } else { epoch },
                code_bytes: self.code_bytes,
                fuel_remaining: if self.uses_fuel {
                    call.fuel_remaining
                } else {
                    0
                },
                output_len: context.output_slice().len(),
                live_slots: context.live_slot_count(),
                total_slots: context.slot_count(),
            })
        }

        fn invoke_with_context(
            &self,
            context: &mut NativeMemoryContext,
            arguments: &[Word],
            state: Word,
            epoch: u64,
            initial_memory: &RegionSnapshot,
            fuel: u64,
            poll_limit: Option<u64>,
        ) -> Result<NativeFunctionResult, JudeccaError> {
            let warm = self.invoke_warm_with_context(
                context,
                arguments,
                state,
                epoch,
                initial_memory,
                fuel,
                poll_limit,
            )?;
            Ok(NativeFunctionResult {
                value: warm.value,
                state: warm.state,
                epoch: warm.epoch,
                memory: context.snapshot(),
                output: context.output_snapshot(),
                code_bytes: warm.code_bytes,
                fuel_remaining: warm.fuel_remaining,
            })
        }

        fn invoke(
            &self,
            arguments: &[Word],
            state: Word,
            epoch: u64,
            initial_memory: &RegionSnapshot,
            fuel: u64,
            poll_limit: Option<u64>,
        ) -> Result<NativeFunctionResult, JudeccaError> {
            let mut context = NativeMemoryContext::new();
            self.invoke_with_context(
                &mut context,
                arguments,
                state,
                epoch,
                initial_memory,
                fuel,
                poll_limit,
            )
        }

        fn invoke_scalar_with_context(
            &self,
            context: &mut NativeMemoryContext,
            arguments: &[u64],
            state: Word,
            epoch: u64,
            initial_memory: &RegionSnapshot,
            fuel: u64,
            poll_limit: Option<u64>,
        ) -> Result<NativeScalarFunctionResult, JudeccaError> {
            if arguments.len() != self.parameter_count {
                return Err(JudeccaError::new(
                    "E2002",
                    format!(
                        "native scalar function argument count mismatch: expected={} actual={}",
                        self.parameter_count,
                        arguments.len()
                    ),
                    None,
                ));
            }
            for (argument, ty) in arguments.iter().copied().zip(&self.parameter_types) {
                validate_native_scalar_argument(*ty, argument)?;
            }
            context.reset_from_snapshot_with_poll(initial_memory, poll_limit)?;
            let mut native_arguments = [0u64; 6];
            if !arguments.is_empty() {
                for (slot, argument) in arguments.iter().copied().enumerate() {
                    native_arguments[slot] = argument;
                }
            }
            let budget = if self.uses_poll {
                poll_limit.unwrap_or(u64::MAX)
            } else {
                fuel
            };
            let call = unsafe {
                invoke_entry(
                    self.executable.entry(),
                    native_arguments,
                    u64::from(state),
                    epoch,
                    context,
                    budget,
                )
            };
            if call.status != 0 {
                return Err(native_error(call.value));
            }
            Ok(NativeScalarFunctionResult {
                value: call.value,
                state: if self.uses_context {
                    (call.state & 0xff) as Word
                } else {
                    state
                },
                epoch: if self.uses_context { call.epoch } else { epoch },
                memory: context.snapshot(),
                output: context.output_snapshot(),
                code_bytes: self.code_bytes,
                fuel_remaining: if self.uses_fuel {
                    call.fuel_remaining
                } else {
                    0
                },
            })
        }

        fn invoke_scalar(
            &self,
            arguments: &[u64],
            state: Word,
            epoch: u64,
            initial_memory: &RegionSnapshot,
            fuel: u64,
            poll_limit: Option<u64>,
        ) -> Result<NativeScalarFunctionResult, JudeccaError> {
            let mut context = NativeMemoryContext::new();
            self.invoke_scalar_with_context(
                &mut context,
                arguments,
                state,
                epoch,
                initial_memory,
                fuel,
                poll_limit,
            )
        }
    }

    #[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
    struct CacheKey {
        program_digest: u64,
        function_index: usize,
        dynamic: bool,
        metered: bool,
        skip_final_fuel: bool,
        polled: bool,
        optimization_profile: OptimizationProfile,
        language_version: &'static str,
        bytecode_version: u16,
        ir_version: u16,
        word_width: u8,
        runtime_abi_version: u16,
        backend_build_id: u64,
        cpu_features: u64,
    }

    impl CacheKey {
        #[inline]
        #[allow(clippy::too_many_arguments)]
        fn new(
            program_digest: u64,
            function_index: usize,
            dynamic: bool,
            metered: bool,
            skip_final_fuel: bool,
            polled: bool,
            optimization_profile: OptimizationProfile,
            word_width: u8,
            environment: CacheEnvironment,
        ) -> Self {
            Self {
                program_digest,
                function_index,
                dynamic,
                metered,
                skip_final_fuel,
                polled,
                optimization_profile,
                language_version: LANGUAGE_VERSION,
                bytecode_version: BYTECODE_VERSION,
                ir_version: NATIVE_IR_VERSION,
                word_width,
                runtime_abi_version: environment.runtime_abi_version,
                backend_build_id: environment.backend_build_id,
                cpu_features: environment.cpu_features,
            }
        }

        #[inline]
        fn is_dynamic(self) -> bool {
            self.dynamic
        }
    }

    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct NativeCacheStats {
        pub hits: u64,
        pub misses: u64,
        pub entries: usize,
        pub cached_code_bytes: usize,
        pub bypassed_inserts: u64,
    }

    /// Process-local native code cache. The key carries the canonical
    /// artifact digest, function index, optimization/metering/poll profile,
    /// and word width (the language/bytecode/IR/ABI/CPU environment is fixed
    /// for the process-local cache instance). Callers should call clear_dynamic
    /// after a dynamic activation to reclaim entries for retired revisions.
    pub struct NativeCodeCache {
        entries: Vec<Option<CompiledFunction>>,
        index_by_key: HashMap<CacheKey, usize>,
        last_hit: Option<(CacheKey, usize)>,
        scratch_ctx: NativeMemoryContext,
        generation: u64,
        environment: CacheEnvironment,
        max_code_bytes: usize,
        cached_code_bytes: usize,
        hits: u64,
        misses: u64,
        bypassed_inserts: u64,
    }

    impl NativeCodeCache {
        pub fn new(max_code_bytes: usize) -> Self {
            Self {
                entries: Vec::new(),
                index_by_key: HashMap::new(),
                last_hit: None,
                scratch_ctx: NativeMemoryContext::new(),
                generation: 1,
                environment: CacheEnvironment::current(),
                max_code_bytes,
                cached_code_bytes: 0,
                hits: 0,
                misses: 0,
                bypassed_inserts: 0,
            }
        }

        #[inline]
        fn lookup_slot(&mut self, key: CacheKey) -> Option<usize> {
            if let Some((last_key, slot)) = self.last_hit {
                if last_key == key {
                    return Some(slot);
                }
            }
            let slot = *self.index_by_key.get(&key)?;
            self.last_hit = Some((key, slot));
            Some(slot)
        }

        fn insert_compiled(&mut self, key: CacheKey, compiled: CompiledFunction) -> Option<usize> {
            if compiled.mapped_bytes <= self.max_code_bytes
                && self
                    .cached_code_bytes
                    .checked_add(compiled.mapped_bytes)
                    .is_some_and(|bytes| bytes <= self.max_code_bytes)
            {
                self.cached_code_bytes += compiled.mapped_bytes;
                let slot = if let Some(free_slot) = self.entries.iter().position(Option::is_none) {
                    self.entries[free_slot] = Some(compiled);
                    free_slot
                } else {
                    let s = self.entries.len();
                    self.entries.push(Some(compiled));
                    s
                };
                self.index_by_key.insert(key, slot);
                self.last_hit = Some((key, slot));
                Some(slot)
            } else {
                self.bypassed_inserts = self.bypassed_inserts.saturating_add(1);
                None
            }
        }

        pub fn identity(&self, word_width: u8) -> NativeCacheIdentity {
            NativeCacheIdentity {
                language_version: LANGUAGE_VERSION,
                bytecode_version: BYTECODE_VERSION,
                ir_version: NATIVE_IR_VERSION,
                word_width,
                runtime_abi_version: self.environment.runtime_abi_version,
                backend_build_id: self.environment.backend_build_id,
                cpu_features: self.environment.cpu_features,
            }
        }

        pub fn clear(&mut self) {
            self.entries.clear();
            self.index_by_key.clear();
            self.last_hit = None;
            self.cached_code_bytes = 0;
            self.generation = self.generation.wrapping_add(1);
        }

        pub fn clear_dynamic(&mut self) -> usize {
            let keys: Vec<CacheKey> = self
                .index_by_key
                .keys()
                .copied()
                .filter(|key| key.is_dynamic())
                .collect();
            let mut removed = 0usize;
            for key in keys {
                if let Some(slot) = self.index_by_key.remove(&key) {
                    if let Some(compiled) = self.entries[slot].take() {
                        self.cached_code_bytes =
                            self.cached_code_bytes.saturating_sub(compiled.mapped_bytes);
                        removed += 1;
                    }
                }
            }
            if removed > 0 {
                self.last_hit = None;
                self.generation = self.generation.wrapping_add(1);
                if self.index_by_key.is_empty() {
                    self.entries.clear();
                }
            }
            removed
        }

        pub fn stats(&self) -> NativeCacheStats {
            NativeCacheStats {
                hits: self.hits,
                misses: self.misses,
                entries: self.index_by_key.len(),
                cached_code_bytes: self.cached_code_bytes,
                bypassed_inserts: self.bypassed_inserts,
            }
        }

        pub fn last_output(&self) -> &[u8] {
            self.scratch_ctx.output_slice()
        }

        pub fn last_memory_snapshot(&self) -> RegionSnapshot {
            self.scratch_ctx.snapshot()
        }

        fn prepare_artifact_word_index_profile(
            &mut self,
            artifact: &NativeProgramArtifact,
            index: usize,
            dynamic: bool,
            metered: bool,
            skip_final_fuel: bool,
            polled: bool,
        ) -> Result<PreparedWordEntry, JudeccaError> {
            let program = artifact.program();
            let function = program.functions.get(index).ok_or_else(|| {
                let code = if dynamic { "E7001" } else { "E2002" };
                JudeccaError::new(code, format!("function index not found: {index}"), None)
            })?;
            if dynamic && !function.dynamic {
                return Err(JudeccaError::new(
                    "E7001",
                    "dynamic native path requires a [dynamic] function",
                    None,
                ));
            }
            if !dynamic && function.dynamic {
                return Err(JudeccaError::new(
                    "E9001",
                    "native engine does not execute dynamic functions without an explicit dynamic path",
                    None,
                ));
            }
            let key = CacheKey::new(
                artifact.digest(),
                index,
                dynamic,
                metered,
                skip_final_fuel,
                polled,
                artifact.profile(),
                program.word_width,
                self.environment,
            );
            if let Some(slot) = self.lookup_slot(key) {
                self.hits = self.hits.saturating_add(1);
                let code_bytes = self.entries[slot].as_ref().unwrap().code_bytes;
                return Ok(PreparedWordEntry {
                    cache_generation: self.generation,
                    slot,
                    code_bytes,
                });
            }
            self.misses = self.misses.saturating_add(1);
            let compiled = CompiledFunction::compile(
                program,
                index,
                dynamic,
                metered,
                skip_final_fuel,
                polled,
                artifact.profile(),
            )?;
            let code_bytes = compiled.code_bytes;
            let Some(slot) = self.insert_compiled(key, compiled) else {
                return Err(JudeccaError::new(
                    "E6001",
                    "cannot store prepared entry: native code cache size limit exceeded",
                    None,
                ));
            };
            Ok(PreparedWordEntry {
                cache_generation: self.generation,
                slot,
                code_bytes,
            })
        }

        pub fn prepare_artifact_word_function_with_poll(
            &mut self,
            artifact: &NativeProgramArtifact,
            name: &str,
        ) -> Result<PreparedWordEntry, JudeccaError> {
            let index = artifact
                .program()
                .functions
                .iter()
                .position(|function| function.name == name)
                .ok_or_else(|| {
                    JudeccaError::new("E2002", format!("function not found: {name}"), None)
                })?;
            self.prepare_artifact_word_index_profile(artifact, index, false, false, false, true)
        }

        pub fn prepare_artifact_word_function_with_fuel(
            &mut self,
            artifact: &NativeProgramArtifact,
            name: &str,
        ) -> Result<PreparedWordEntry, JudeccaError> {
            let index = artifact
                .program()
                .functions
                .iter()
                .position(|function| function.name == name)
                .ok_or_else(|| {
                    JudeccaError::new("E2002", format!("function not found: {name}"), None)
                })?;
            self.prepare_artifact_word_index_profile(artifact, index, false, true, false, false)
        }

        pub fn prepare_artifact_word_function_index_with_poll(
            &mut self,
            artifact: &NativeProgramArtifact,
            index: usize,
        ) -> Result<PreparedWordEntry, JudeccaError> {
            self.prepare_artifact_word_index_profile(artifact, index, false, false, false, true)
        }

        pub fn prepare_artifact_word_function_index_with_fuel_main(
            &mut self,
            artifact: &NativeProgramArtifact,
            index: usize,
        ) -> Result<PreparedWordEntry, JudeccaError> {
            self.prepare_artifact_word_index_profile(artifact, index, false, true, true, false)
        }

        pub fn prepare_artifact_dynamic_word_function_with_poll(
            &mut self,
            artifact: &NativeProgramArtifact,
            name: &str,
        ) -> Result<PreparedWordEntry, JudeccaError> {
            let index = artifact
                .program()
                .functions
                .iter()
                .position(|function| function.name == name)
                .ok_or_else(|| {
                    JudeccaError::new("E7001", format!("function not found: {name}"), None)
                })?;
            self.prepare_artifact_word_index_profile(artifact, index, true, false, false, true)
        }

        pub fn prepare_artifact_dynamic_word_function_with_fuel(
            &mut self,
            artifact: &NativeProgramArtifact,
            name: &str,
        ) -> Result<PreparedWordEntry, JudeccaError> {
            let index = artifact
                .program()
                .functions
                .iter()
                .position(|function| function.name == name)
                .ok_or_else(|| {
                    JudeccaError::new("E7001", format!("function not found: {name}"), None)
                })?;
            self.prepare_artifact_word_index_profile(artifact, index, true, true, false, false)
        }

        #[inline]
        pub fn execute_prepared_word(
            &mut self,
            entry: &PreparedWordEntry,
            arguments: &[Word],
            state: Word,
            epoch: u64,
            initial_memory: &RegionSnapshot,
            fuel: u64,
            poll_limit: Option<u64>,
        ) -> Result<NativeWarmCallResult, JudeccaError> {
            if initial_memory.region != RegionId(0) {
                return Err(JudeccaError::new(
                    "E5001",
                    "invalid native memory region",
                    None,
                ));
            }
            if entry.cache_generation != self.generation {
                return Err(JudeccaError::new(
                    "E7001",
                    "expired prepared native entry",
                    None,
                ));
            }
            let Some(compiled) = self.entries.get(entry.slot).and_then(Option::as_ref) else {
                return Err(JudeccaError::new(
                    "E7001",
                    "prepared native entry does not exist",
                    None,
                ));
            };
            self.hits = self.hits.saturating_add(1);
            compiled.invoke_warm_with_context(
                &mut self.scratch_ctx,
                arguments,
                state,
                epoch,
                initial_memory,
                fuel,
                poll_limit,
            )
        }

        pub fn execute_scalar_function(
            &mut self,
            program: &BytecodeProgram,
            name: &str,
            arguments: &[u64],
            state: Word,
            epoch: u64,
            initial_memory: &RegionSnapshot,
        ) -> Result<NativeScalarFunctionResult, JudeccaError> {
            let artifact = NativeProgramArtifact::prepare_for_entry(program, name)?;
            self.execute_artifact_scalar_function(
                &artifact,
                name,
                arguments,
                state,
                epoch,
                initial_memory,
            )
        }

        pub fn execute_scalar_function_with_fuel(
            &mut self,
            program: &BytecodeProgram,
            name: &str,
            arguments: &[u64],
            state: Word,
            epoch: u64,
            initial_memory: &RegionSnapshot,
            fuel: u64,
        ) -> Result<NativeScalarFunctionResult, JudeccaError> {
            let artifact = NativeProgramArtifact::prepare_for_entry(program, name)?;
            self.execute_artifact_scalar_function_with_fuel(
                &artifact,
                name,
                arguments,
                state,
                epoch,
                initial_memory,
                fuel,
            )
        }

        pub fn execute_scalar_function_with_poll(
            &mut self,
            program: &BytecodeProgram,
            name: &str,
            arguments: &[u64],
            state: Word,
            epoch: u64,
            initial_memory: &RegionSnapshot,
            poll_limit: u64,
        ) -> Result<NativeScalarFunctionResult, JudeccaError> {
            let artifact = NativeProgramArtifact::prepare_for_entry(program, name)?;
            self.execute_artifact_scalar_function_with_poll(
                &artifact,
                name,
                arguments,
                state,
                epoch,
                initial_memory,
                poll_limit,
            )
        }

        pub fn execute_artifact_scalar_function(
            &mut self,
            artifact: &NativeProgramArtifact,
            name: &str,
            arguments: &[u64],
            state: Word,
            epoch: u64,
            initial_memory: &RegionSnapshot,
        ) -> Result<NativeScalarFunctionResult, JudeccaError> {
            let index = artifact
                .program()
                .functions
                .iter()
                .position(|function| function.name == name)
                .ok_or_else(|| {
                    JudeccaError::new("E2002", format!("function not found: {name}"), None)
                })?;
            self.execute_artifact_scalar_function_index_profile(
                artifact,
                index,
                arguments,
                state,
                epoch,
                initial_memory,
                0,
                false,
                false,
                None,
            )
        }

        pub fn execute_artifact_scalar_function_with_fuel(
            &mut self,
            artifact: &NativeProgramArtifact,
            name: &str,
            arguments: &[u64],
            state: Word,
            epoch: u64,
            initial_memory: &RegionSnapshot,
            fuel: u64,
        ) -> Result<NativeScalarFunctionResult, JudeccaError> {
            let index = artifact
                .program()
                .functions
                .iter()
                .position(|function| function.name == name)
                .ok_or_else(|| {
                    JudeccaError::new("E2002", format!("function not found: {name}"), None)
                })?;
            self.execute_artifact_scalar_function_index_profile(
                artifact,
                index,
                arguments,
                state,
                epoch,
                initial_memory,
                fuel,
                true,
                false,
                None,
            )
        }

        pub fn execute_artifact_scalar_function_with_poll(
            &mut self,
            artifact: &NativeProgramArtifact,
            name: &str,
            arguments: &[u64],
            state: Word,
            epoch: u64,
            initial_memory: &RegionSnapshot,
            poll_limit: u64,
        ) -> Result<NativeScalarFunctionResult, JudeccaError> {
            let index = artifact
                .program()
                .functions
                .iter()
                .position(|function| function.name == name)
                .ok_or_else(|| {
                    JudeccaError::new("E2002", format!("function not found: {name}"), None)
                })?;
            self.execute_artifact_scalar_function_index_profile(
                artifact,
                index,
                arguments,
                state,
                epoch,
                initial_memory,
                0,
                false,
                true,
                Some(poll_limit),
            )
        }

        fn execute_artifact_scalar_function_index_profile(
            &mut self,
            artifact: &NativeProgramArtifact,
            index: usize,
            arguments: &[u64],
            state: Word,
            epoch: u64,
            initial_memory: &RegionSnapshot,
            fuel: u64,
            metered: bool,
            polled: bool,
            poll_limit: Option<u64>,
        ) -> Result<NativeScalarFunctionResult, JudeccaError> {
            let program = artifact.program();
            if initial_memory.region != RegionId(0) {
                return Err(JudeccaError::new(
                    "E5001",
                    "invalid native scalar memory region",
                    None,
                ));
            }
            let function = program.functions.get(index).ok_or_else(|| {
                JudeccaError::new("E2002", format!("function index not found: {index}"), None)
            })?;
            if function.dynamic {
                return Err(JudeccaError::new(
                    "E9001",
                    "wide scalar cache path does not accept dynamic functions",
                    None,
                ));
            }
            if arguments.len() != function.params.len() {
                return Err(JudeccaError::new(
                    "E2002",
                    format!(
                        "native scalar function argument count mismatch: expected={} actual={}",
                        function.params.len(),
                        arguments.len()
                    ),
                    None,
                ));
            }
            let key = CacheKey::new(
                artifact.digest(),
                index,
                false,
                metered,
                false,
                polled,
                artifact.profile(),
                program.word_width,
                self.environment,
            );
            if let Some(slot) = self.lookup_slot(key) {
                self.hits = self.hits.saturating_add(1);
                let compiled = self.entries[slot].as_ref().unwrap();
                return compiled.invoke_scalar_with_context(
                    &mut self.scratch_ctx,
                    arguments,
                    state,
                    epoch,
                    initial_memory,
                    fuel,
                    poll_limit,
                );
            }
            self.misses = self.misses.saturating_add(1);
            let compiled = CompiledFunction::compile(
                program,
                index,
                false,
                metered,
                false,
                polled,
                artifact.profile(),
            )?;
            let result = compiled.invoke_scalar_with_context(
                &mut self.scratch_ctx,
                arguments,
                state,
                epoch,
                initial_memory,
                fuel,
                poll_limit,
            );
            let _ = self.insert_compiled(key, compiled);
            result
        }

        pub fn execute_artifact_dynamic_scalar_function(
            &mut self,
            artifact: &NativeProgramArtifact,
            name: &str,
            arguments: &[u64],
            state: Word,
            epoch: u64,
            initial_memory: &RegionSnapshot,
        ) -> Result<NativeScalarFunctionResult, JudeccaError> {
            let index = artifact
                .program()
                .functions
                .iter()
                .position(|function| function.name == name)
                .ok_or_else(|| {
                    JudeccaError::new("E7001", format!("function not found: {name}"), None)
                })?;
            self.execute_artifact_dynamic_scalar_function_index_profile(
                artifact,
                index,
                arguments,
                state,
                epoch,
                initial_memory,
                0,
                false,
                false,
                None,
            )
        }

        pub fn execute_artifact_dynamic_scalar_function_with_fuel(
            &mut self,
            artifact: &NativeProgramArtifact,
            name: &str,
            arguments: &[u64],
            state: Word,
            epoch: u64,
            initial_memory: &RegionSnapshot,
            fuel: u64,
        ) -> Result<NativeScalarFunctionResult, JudeccaError> {
            let index = artifact
                .program()
                .functions
                .iter()
                .position(|function| function.name == name)
                .ok_or_else(|| {
                    JudeccaError::new("E7001", format!("function not found: {name}"), None)
                })?;
            self.execute_artifact_dynamic_scalar_function_index_profile(
                artifact,
                index,
                arguments,
                state,
                epoch,
                initial_memory,
                fuel,
                true,
                false,
                None,
            )
        }

        pub fn execute_artifact_dynamic_scalar_function_with_poll(
            &mut self,
            artifact: &NativeProgramArtifact,
            name: &str,
            arguments: &[u64],
            state: Word,
            epoch: u64,
            initial_memory: &RegionSnapshot,
            poll_limit: u64,
        ) -> Result<NativeScalarFunctionResult, JudeccaError> {
            let index = artifact
                .program()
                .functions
                .iter()
                .position(|function| function.name == name)
                .ok_or_else(|| {
                    JudeccaError::new("E7001", format!("function not found: {name}"), None)
                })?;
            self.execute_artifact_dynamic_scalar_function_index_profile(
                artifact,
                index,
                arguments,
                state,
                epoch,
                initial_memory,
                0,
                false,
                true,
                Some(poll_limit),
            )
        }

        pub fn execute_artifact_dynamic_scalar_function_index_with_fuel(
            &mut self,
            artifact: &NativeProgramArtifact,
            index: usize,
            arguments: &[u64],
            state: Word,
            epoch: u64,
            initial_memory: &RegionSnapshot,
            fuel: u64,
        ) -> Result<NativeScalarFunctionResult, JudeccaError> {
            self.execute_artifact_dynamic_scalar_function_index_profile(
                artifact,
                index,
                arguments,
                state,
                epoch,
                initial_memory,
                fuel,
                true,
                false,
                None,
            )
        }

        fn execute_artifact_dynamic_scalar_function_index_profile(
            &mut self,
            artifact: &NativeProgramArtifact,
            index: usize,
            arguments: &[u64],
            state: Word,
            epoch: u64,
            initial_memory: &RegionSnapshot,
            fuel: u64,
            metered: bool,
            polled: bool,
            poll_limit: Option<u64>,
        ) -> Result<NativeScalarFunctionResult, JudeccaError> {
            let program = artifact.program();
            if initial_memory.region != RegionId(0) {
                return Err(JudeccaError::new(
                    "E5001",
                    "invalid native dynamic scalar memory region",
                    None,
                ));
            }
            let function = program.functions.get(index).ok_or_else(|| {
                JudeccaError::new("E7001", format!("function index not found: {index}"), None)
            })?;
            if !function.dynamic {
                return Err(JudeccaError::new(
                    "E7001",
                    "dynamic scalar native path requires a [dynamic] function",
                    None,
                ));
            }
            validate_native_scalar_signature(function)?;
            if function.effects.contains(Effects::IO) {
                return Err(JudeccaError::new(
                    "E7001",
                    "native dynamic scalar candidate must be a native-supported IO-free execution",
                    None,
                ));
            }
            if arguments.len() != function.params.len() {
                return Err(JudeccaError::new(
                    "E2002",
                    format!(
                        "native scalar function argument count mismatch: expected={} actual={}",
                        function.params.len(),
                        arguments.len()
                    ),
                    None,
                ));
            }
            let key = CacheKey::new(
                artifact.digest(),
                index,
                true,
                metered,
                false,
                polled,
                artifact.profile(),
                program.word_width,
                self.environment,
            );
            if let Some(slot) = self.lookup_slot(key) {
                self.hits = self.hits.saturating_add(1);
                let compiled = self.entries[slot].as_ref().unwrap();
                return compiled.invoke_scalar_with_context(
                    &mut self.scratch_ctx,
                    arguments,
                    state,
                    epoch,
                    initial_memory,
                    fuel,
                    poll_limit,
                );
            }
            self.misses = self.misses.saturating_add(1);
            let compiled = CompiledFunction::compile(
                program,
                index,
                true,
                metered,
                false,
                polled,
                artifact.profile(),
            )?;
            let result = compiled.invoke_scalar_with_context(
                &mut self.scratch_ctx,
                arguments,
                state,
                epoch,
                initial_memory,
                fuel,
                poll_limit,
            );
            let _ = self.insert_compiled(key, compiled);
            result
        }

        pub fn execute_word_function(
            &mut self,
            program: &BytecodeProgram,
            name: &str,
            arguments: &[Word],
            state: Word,
            epoch: u64,
            initial_memory: &RegionSnapshot,
        ) -> Result<NativeFunctionResult, JudeccaError> {
            let artifact = NativeProgramArtifact::prepare_for_entry(program, name)?;
            self.execute_artifact_word_function(
                &artifact,
                name,
                arguments,
                state,
                epoch,
                initial_memory,
            )
        }

        pub fn execute_word_function_with_fuel(
            &mut self,
            program: &BytecodeProgram,
            name: &str,
            arguments: &[Word],
            state: Word,
            epoch: u64,
            initial_memory: &RegionSnapshot,
            fuel: u64,
        ) -> Result<NativeFunctionResult, JudeccaError> {
            let artifact = NativeProgramArtifact::prepare_for_entry(program, name)?;
            self.execute_artifact_word_function_with_fuel(
                &artifact,
                name,
                arguments,
                state,
                epoch,
                initial_memory,
                fuel,
            )
        }

        pub fn execute_word_function_index(
            &mut self,
            program: &BytecodeProgram,
            index: usize,
            arguments: &[Word],
            state: Word,
            epoch: u64,
            initial_memory: &RegionSnapshot,
        ) -> Result<NativeFunctionResult, JudeccaError> {
            let artifact = NativeProgramArtifact::prepare_for_entry_index(program, index)?;
            self.execute_artifact_word_function_index(
                &artifact,
                index,
                arguments,
                state,
                epoch,
                initial_memory,
            )
        }

        pub fn execute_artifact_word_function(
            &mut self,
            artifact: &NativeProgramArtifact,
            name: &str,
            arguments: &[Word],
            state: Word,
            epoch: u64,
            initial_memory: &RegionSnapshot,
        ) -> Result<NativeFunctionResult, JudeccaError> {
            let index = artifact
                .program()
                .functions
                .iter()
                .position(|function| function.name == name)
                .ok_or_else(|| {
                    JudeccaError::new("E2002", format!("function not found: {name}"), None)
                })?;
            self.execute_artifact_word_function_index(
                artifact,
                index,
                arguments,
                state,
                epoch,
                initial_memory,
            )
        }

        pub fn execute_artifact_word_function_with_fuel(
            &mut self,
            artifact: &NativeProgramArtifact,
            name: &str,
            arguments: &[Word],
            state: Word,
            epoch: u64,
            initial_memory: &RegionSnapshot,
            fuel: u64,
        ) -> Result<NativeFunctionResult, JudeccaError> {
            let index = artifact
                .program()
                .functions
                .iter()
                .position(|function| function.name == name)
                .ok_or_else(|| {
                    JudeccaError::new("E2002", format!("function not found: {name}"), None)
                })?;
            self.execute_artifact_word_function_index_with_fuel(
                artifact,
                index,
                arguments,
                state,
                epoch,
                initial_memory,
                fuel,
            )
        }

        pub fn execute_artifact_word_function_with_poll(
            &mut self,
            artifact: &NativeProgramArtifact,
            name: &str,
            arguments: &[Word],
            state: Word,
            epoch: u64,
            initial_memory: &RegionSnapshot,
            poll_limit: u64,
        ) -> Result<NativeFunctionResult, JudeccaError> {
            let index = artifact
                .program()
                .functions
                .iter()
                .position(|function| function.name == name)
                .ok_or_else(|| {
                    JudeccaError::new("E2002", format!("function not found: {name}"), None)
                })?;
            self.execute_artifact_word_function_index_with_poll(
                artifact,
                index,
                arguments,
                state,
                epoch,
                initial_memory,
                poll_limit,
            )
        }

        pub fn execute_artifact_word_function_index(
            &mut self,
            artifact: &NativeProgramArtifact,
            index: usize,
            arguments: &[Word],
            state: Word,
            epoch: u64,
            initial_memory: &RegionSnapshot,
        ) -> Result<NativeFunctionResult, JudeccaError> {
            self.execute_artifact_word_function_index_profile(
                artifact,
                index,
                arguments,
                state,
                epoch,
                initial_memory,
                0,
                false,
                false,
                false,
                None,
            )
        }

        pub fn execute_artifact_word_function_index_with_fuel(
            &mut self,
            artifact: &NativeProgramArtifact,
            index: usize,
            arguments: &[Word],
            state: Word,
            epoch: u64,
            initial_memory: &RegionSnapshot,
            fuel: u64,
        ) -> Result<NativeFunctionResult, JudeccaError> {
            self.execute_artifact_word_function_index_profile(
                artifact,
                index,
                arguments,
                state,
                epoch,
                initial_memory,
                fuel,
                true,
                false,
                false,
                None,
            )
        }

        pub fn execute_artifact_word_function_index_with_fuel_main(
            &mut self,
            artifact: &NativeProgramArtifact,
            index: usize,
            arguments: &[Word],
            state: Word,
            epoch: u64,
            initial_memory: &RegionSnapshot,
            fuel: u64,
        ) -> Result<NativeFunctionResult, JudeccaError> {
            self.execute_artifact_word_function_index_profile(
                artifact,
                index,
                arguments,
                state,
                epoch,
                initial_memory,
                fuel,
                true,
                true,
                false,
                None,
            )
        }

        pub fn execute_artifact_word_function_index_with_poll(
            &mut self,
            artifact: &NativeProgramArtifact,
            index: usize,
            arguments: &[Word],
            state: Word,
            epoch: u64,
            initial_memory: &RegionSnapshot,
            poll_limit: u64,
        ) -> Result<NativeFunctionResult, JudeccaError> {
            self.execute_artifact_word_function_index_profile(
                artifact,
                index,
                arguments,
                state,
                epoch,
                initial_memory,
                0,
                false,
                false,
                true,
                Some(poll_limit),
            )
        }

        fn execute_artifact_word_function_index_profile(
            &mut self,
            artifact: &NativeProgramArtifact,
            index: usize,
            arguments: &[Word],
            state: Word,
            epoch: u64,
            initial_memory: &RegionSnapshot,
            fuel: u64,
            metered: bool,
            skip_final_fuel: bool,
            polled: bool,
            poll_limit: Option<u64>,
        ) -> Result<NativeFunctionResult, JudeccaError> {
            let program = artifact.program();
            if initial_memory.region != RegionId(0) {
                return Err(JudeccaError::new(
                    "E5001",
                    "invalid native memory region",
                    None,
                ));
            }
            let function = program.functions.get(index).ok_or_else(|| {
                JudeccaError::new("E2002", format!("function index not found: {index}"), None)
            })?;
            if arguments.len() != function.params.len() {
                return Err(JudeccaError::new(
                    "E2002",
                    format!(
                        "native function argument count mismatch: expected={} actual={}",
                        function.params.len(),
                        arguments.len()
                    ),
                    None,
                ));
            }
            if function.dynamic {
                return Err(JudeccaError::new(
                    "E9001",
                    "native engine does not execute dynamic functions without an explicit dynamic path",
                    None,
                ));
            }
            let key = CacheKey::new(
                artifact.digest(),
                index,
                false,
                metered,
                skip_final_fuel,
                polled,
                artifact.profile(),
                program.word_width,
                self.environment,
            );
            if let Some(slot) = self.lookup_slot(key) {
                self.hits = self.hits.saturating_add(1);
                let compiled = self.entries[slot].as_ref().unwrap();
                return compiled.invoke_with_context(
                    &mut self.scratch_ctx,
                    arguments,
                    state,
                    epoch,
                    initial_memory,
                    fuel,
                    poll_limit,
                );
            }
            self.misses = self.misses.saturating_add(1);
            let compiled = CompiledFunction::compile(
                program,
                index,
                false,
                metered,
                skip_final_fuel,
                polled,
                artifact.profile(),
            )?;
            let result = compiled.invoke_with_context(
                &mut self.scratch_ctx,
                arguments,
                state,
                epoch,
                initial_memory,
                fuel,
                poll_limit,
            );
            let _ = self.insert_compiled(key, compiled);
            result
        }

        pub fn execute_dynamic_word_function(
            &mut self,
            program: &BytecodeProgram,
            name: &str,
            arguments: &[Word],
            state: Word,
            epoch: u64,
            initial_memory: &RegionSnapshot,
        ) -> Result<NativeFunctionResult, JudeccaError> {
            let artifact = NativeProgramArtifact::prepare(program)?;
            self.execute_artifact_dynamic_word_function(
                &artifact,
                name,
                arguments,
                state,
                epoch,
                initial_memory,
            )
        }

        pub fn execute_dynamic_word_function_index(
            &mut self,
            program: &BytecodeProgram,
            index: usize,
            arguments: &[Word],
            state: Word,
            epoch: u64,
            initial_memory: &RegionSnapshot,
        ) -> Result<NativeFunctionResult, JudeccaError> {
            let artifact = NativeProgramArtifact::prepare(program)?;
            self.execute_artifact_dynamic_word_function_index(
                &artifact,
                index,
                arguments,
                state,
                epoch,
                initial_memory,
            )
        }

        pub fn execute_artifact_dynamic_word_function(
            &mut self,
            artifact: &NativeProgramArtifact,
            name: &str,
            arguments: &[Word],
            state: Word,
            epoch: u64,
            initial_memory: &RegionSnapshot,
        ) -> Result<NativeFunctionResult, JudeccaError> {
            let index = artifact
                .program()
                .functions
                .iter()
                .position(|function| function.name == name)
                .ok_or_else(|| {
                    JudeccaError::new("E7001", format!("function not found: {name}"), None)
                })?;
            self.execute_artifact_dynamic_word_function_index(
                artifact,
                index,
                arguments,
                state,
                epoch,
                initial_memory,
            )
        }

        pub fn execute_artifact_dynamic_word_function_with_fuel(
            &mut self,
            artifact: &NativeProgramArtifact,
            name: &str,
            arguments: &[Word],
            state: Word,
            epoch: u64,
            initial_memory: &RegionSnapshot,
            fuel: u64,
        ) -> Result<NativeFunctionResult, JudeccaError> {
            let index = artifact
                .program()
                .functions
                .iter()
                .position(|function| function.name == name)
                .ok_or_else(|| {
                    JudeccaError::new("E7001", format!("function not found: {name}"), None)
                })?;
            self.execute_artifact_dynamic_word_function_index_with_fuel(
                artifact,
                index,
                arguments,
                state,
                epoch,
                initial_memory,
                fuel,
            )
        }

        pub fn execute_artifact_dynamic_word_function_with_poll(
            &mut self,
            artifact: &NativeProgramArtifact,
            name: &str,
            arguments: &[Word],
            state: Word,
            epoch: u64,
            initial_memory: &RegionSnapshot,
            poll_limit: u64,
        ) -> Result<NativeFunctionResult, JudeccaError> {
            let index = artifact
                .program()
                .functions
                .iter()
                .position(|function| function.name == name)
                .ok_or_else(|| {
                    JudeccaError::new("E7001", format!("function not found: {name}"), None)
                })?;
            self.execute_artifact_dynamic_word_function_index_with_poll(
                artifact,
                index,
                arguments,
                state,
                epoch,
                initial_memory,
                poll_limit,
            )
        }

        pub fn execute_artifact_dynamic_word_function_index(
            &mut self,
            artifact: &NativeProgramArtifact,
            index: usize,
            arguments: &[Word],
            state: Word,
            epoch: u64,
            initial_memory: &RegionSnapshot,
        ) -> Result<NativeFunctionResult, JudeccaError> {
            self.execute_artifact_dynamic_word_function_index_profile(
                artifact,
                index,
                arguments,
                state,
                epoch,
                initial_memory,
                0,
                false,
                false,
                None,
            )
        }

        pub fn execute_artifact_dynamic_word_function_index_with_fuel(
            &mut self,
            artifact: &NativeProgramArtifact,
            index: usize,
            arguments: &[Word],
            state: Word,
            epoch: u64,
            initial_memory: &RegionSnapshot,
            fuel: u64,
        ) -> Result<NativeFunctionResult, JudeccaError> {
            self.execute_artifact_dynamic_word_function_index_profile(
                artifact,
                index,
                arguments,
                state,
                epoch,
                initial_memory,
                fuel,
                true,
                false,
                None,
            )
        }

        pub fn execute_artifact_dynamic_word_function_index_with_poll(
            &mut self,
            artifact: &NativeProgramArtifact,
            index: usize,
            arguments: &[Word],
            state: Word,
            epoch: u64,
            initial_memory: &RegionSnapshot,
            poll_limit: u64,
        ) -> Result<NativeFunctionResult, JudeccaError> {
            self.execute_artifact_dynamic_word_function_index_profile(
                artifact,
                index,
                arguments,
                state,
                epoch,
                initial_memory,
                0,
                false,
                true,
                Some(poll_limit),
            )
        }

        fn execute_artifact_dynamic_word_function_index_profile(
            &mut self,
            artifact: &NativeProgramArtifact,
            index: usize,
            arguments: &[Word],
            state: Word,
            epoch: u64,
            initial_memory: &RegionSnapshot,
            fuel: u64,
            metered: bool,
            polled: bool,
            poll_limit: Option<u64>,
        ) -> Result<NativeFunctionResult, JudeccaError> {
            let program = artifact.program();
            if initial_memory.region != RegionId(0) {
                return Err(JudeccaError::new(
                    "E5001",
                    "invalid native memory region",
                    None,
                ));
            }
            let function = program.functions.get(index).ok_or_else(|| {
                JudeccaError::new("E7001", format!("function index not found: {index}"), None)
            })?;
            if !function.dynamic {
                return Err(JudeccaError::new(
                    "E7001",
                    "dynamic native path requires a [dynamic] function",
                    None,
                ));
            }
            if arguments.len() != function.params.len() {
                return Err(JudeccaError::new(
                    "E2002",
                    format!(
                        "native function argument count mismatch: expected={} actual={}",
                        function.params.len(),
                        arguments.len()
                    ),
                    None,
                ));
            }
            let key = CacheKey::new(
                artifact.digest(),
                index,
                true,
                metered,
                false,
                polled,
                artifact.profile(),
                program.word_width,
                self.environment,
            );
            if let Some(slot) = self.lookup_slot(key) {
                self.hits = self.hits.saturating_add(1);
                let compiled = self.entries[slot].as_ref().unwrap();
                return compiled.invoke_with_context(
                    &mut self.scratch_ctx,
                    arguments,
                    state,
                    epoch,
                    initial_memory,
                    fuel,
                    poll_limit,
                );
            }
            self.misses = self.misses.saturating_add(1);
            let compiled = CompiledFunction::compile(
                program,
                index,
                true,
                metered,
                false,
                polled,
                artifact.profile(),
            )?;
            let result = compiled.invoke_with_context(
                &mut self.scratch_ctx,
                arguments,
                state,
                epoch,
                initial_memory,
                fuel,
                poll_limit,
            );
            let _ = self.insert_compiled(key, compiled);
            result
        }
    }

    // This bridge is deliberately handwritten because generated code uses R10,
    // R11, and R12 for the language context rather than ordinary C arguments.
    // R15 temporarily saves the caller's stack pointer; it is restored before
    // leaving the asm block. All caller-saved registers that the generated code
    // may overwrite are explicit outputs so Rust does not reuse stale values.
    #[allow(unused_assignments)]
    unsafe fn invoke_entry(
        entry: *const u8,
        arguments: [u64; 6],
        state: u64,
        epoch: u64,
        context: *mut NativeMemoryContext,
        fuel: u64,
    ) -> NativeCall {
        let entry_address = entry as usize as u64;
        let mut value = 0u64;
        let mut arg0 = arguments[0];
        let mut arg1 = arguments[1];
        let arg2 = arguments[2];
        let mut arg3 = arguments[3];
        let arg4 = arguments[4];
        let mut arg5 = arguments[5];
        let mut state = state;
        let mut epoch = epoch;
        let mut fuel_remaining = 0u64;
        let mut status = 0u64;
        asm!(
            "push r15",
            "mov r15, rsp",
            "and rsp, -16",
            "call rax",
            "mov rsp, r15",
            "pop r15",
            inlateout("rax") entry_address => value,
            inlateout("rdi") arg0,
            inlateout("rsi") arg1,
            inlateout("rdx") arg2 => status,
            inlateout("rcx") arg3,
            inlateout("r8") arg4 => fuel_remaining,
            inlateout("r9") arg5,
            inlateout("r10") state,
            inlateout("r11") epoch,
            in("r12") context,
            in("r13") fuel,

        );
        NativeCall {
            value,
            state,
            epoch,
            status,
            fuel_remaining,
        }
    }

    fn native_error(code: u64) -> JudeccaError {
        match code {
            NATIVE_ARITHMETIC_ERROR_CODE => JudeccaError::new(
                "E3001",
                "defined arithmetic or context error during native execution",
                None,
            ),
            NATIVE_MEMORY_ERROR_CODE => JudeccaError::new(
                "E3101",
                "handle, bounds, or region lifetime error during native execution",
                None,
            ),
            NATIVE_RESOURCE_ERROR_CODE => JudeccaError::new(
                "E6001",
                "memory resource limit exceeded during native execution",
                None,
            ),
            other => JudeccaError::new(
                "E9001",
                format!("unknown native trap code 0x{other:016x}"),
                None,
            ),
        }
    }

    pub(super) fn execute(
        program: &BytecodeProgram,
        index: usize,
        arguments: &[Word],
        state: Word,
        epoch: u64,
        initial_memory: &RegionSnapshot,
        profile: OptimizationProfile,
    ) -> Result<NativeFunctionResult, JudeccaError> {
        program.validate()?;
        if initial_memory.region != RegionId(0) {
            return Err(JudeccaError::new(
                "E5001",
                "invalid native memory region",
                None,
            ));
        }
        let function = program.functions.get(index).ok_or_else(|| {
            JudeccaError::new("E2002", format!("function index not found: {index}"), None)
        })?;
        if arguments.len() != function.params.len() {
            return Err(JudeccaError::new(
                "E2002",
                format!(
                    "native function argument count mismatch: expected={} actual={}",
                    function.params.len(),
                    arguments.len()
                ),
                None,
            ));
        }
        let compiled =
            CompiledFunction::compile(program, index, false, false, false, false, profile)?;
        compiled.invoke(arguments, state, epoch, initial_memory, 0, None)
    }

    pub(super) fn execute_scalar(
        program: &BytecodeProgram,
        index: usize,
        arguments: &[u64],
        state: Word,
        epoch: u64,
        initial_memory: &RegionSnapshot,
        profile: OptimizationProfile,
    ) -> Result<NativeScalarFunctionResult, JudeccaError> {
        program.validate()?;
        if initial_memory.region != RegionId(0) {
            return Err(JudeccaError::new(
                "E5001",
                "invalid native scalar memory region",
                None,
            ));
        }
        let function = program.functions.get(index).ok_or_else(|| {
            JudeccaError::new("E2002", format!("function index not found: {index}"), None)
        })?;
        if arguments.len() != function.params.len() {
            return Err(JudeccaError::new(
                "E2002",
                format!(
                    "native scalar function argument count mismatch: expected={} actual={}",
                    function.params.len(),
                    arguments.len()
                ),
                None,
            ));
        }
        let compiled =
            CompiledFunction::compile(program, index, false, false, false, false, profile)?;
        compiled.invoke_scalar(arguments, state, epoch, initial_memory, 0, None)
    }

    pub(super) fn execute_scalar_with_fuel(
        program: &BytecodeProgram,
        index: usize,
        arguments: &[u64],
        state: Word,
        epoch: u64,
        initial_memory: &RegionSnapshot,
        fuel: u64,
        profile: OptimizationProfile,
    ) -> Result<NativeScalarFunctionResult, JudeccaError> {
        program.validate()?;
        if initial_memory.region != RegionId(0) {
            return Err(JudeccaError::new(
                "E5001",
                "invalid native scalar memory region",
                None,
            ));
        }
        let function = program.functions.get(index).ok_or_else(|| {
            JudeccaError::new("E2002", format!("function index not found: {index}"), None)
        })?;
        if arguments.len() != function.params.len() {
            return Err(JudeccaError::new(
                "E2002",
                format!(
                    "native scalar function argument count mismatch: expected={} actual={}",
                    function.params.len(),
                    arguments.len()
                ),
                None,
            ));
        }
        let compiled =
            CompiledFunction::compile(program, index, false, true, false, false, profile)?;
        compiled.invoke_scalar(arguments, state, epoch, initial_memory, fuel, None)
    }

    pub(super) fn execute_scalar_with_poll(
        program: &BytecodeProgram,
        index: usize,
        arguments: &[u64],
        state: Word,
        epoch: u64,
        initial_memory: &RegionSnapshot,
        poll_limit: u64,
        profile: OptimizationProfile,
    ) -> Result<NativeScalarFunctionResult, JudeccaError> {
        program.validate()?;
        if initial_memory.region != RegionId(0) {
            return Err(JudeccaError::new(
                "E5001",
                "invalid native scalar memory region",
                None,
            ));
        }
        let function = program.functions.get(index).ok_or_else(|| {
            JudeccaError::new("E2002", format!("function index not found: {index}"), None)
        })?;
        if arguments.len() != function.params.len() {
            return Err(JudeccaError::new(
                "E2002",
                format!(
                    "native scalar function argument count mismatch: expected={} actual={}",
                    function.params.len(),
                    arguments.len()
                ),
                None,
            ));
        }
        let compiled =
            CompiledFunction::compile(program, index, false, false, false, true, profile)?;
        compiled.invoke_scalar(arguments, state, epoch, initial_memory, 0, Some(poll_limit))
    }

    pub(super) fn execute_with_poll(
        program: &BytecodeProgram,
        index: usize,
        arguments: &[Word],
        state: Word,
        epoch: u64,
        initial_memory: &RegionSnapshot,
        poll_limit: u64,
        profile: OptimizationProfile,
    ) -> Result<NativeFunctionResult, JudeccaError> {
        program.validate()?;
        if initial_memory.region != RegionId(0) {
            return Err(JudeccaError::new(
                "E5001",
                "invalid native memory region",
                None,
            ));
        }
        let function = program.functions.get(index).ok_or_else(|| {
            JudeccaError::new("E2002", format!("function index not found: {index}"), None)
        })?;
        if arguments.len() != function.params.len() {
            return Err(JudeccaError::new(
                "E2002",
                format!(
                    "native function argument count mismatch: expected={} actual={}",
                    function.params.len(),
                    arguments.len()
                ),
                None,
            ));
        }
        let compiled =
            CompiledFunction::compile(program, index, false, false, false, true, profile)?;
        compiled.invoke(arguments, state, epoch, initial_memory, 0, Some(poll_limit))
    }

    pub(super) fn execute_with_fuel(
        program: &BytecodeProgram,
        index: usize,
        arguments: &[Word],
        state: Word,
        epoch: u64,
        initial_memory: &RegionSnapshot,
        fuel: u64,
        skip_final_fuel: bool,
        profile: OptimizationProfile,
    ) -> Result<NativeFunctionResult, JudeccaError> {
        program.validate()?;
        if initial_memory.region != RegionId(0) {
            return Err(JudeccaError::new(
                "E5001",
                "invalid native memory region",
                None,
            ));
        }
        let function = program.functions.get(index).ok_or_else(|| {
            JudeccaError::new("E2002", format!("function index not found: {index}"), None)
        })?;
        if arguments.len() != function.params.len() {
            return Err(JudeccaError::new(
                "E2002",
                format!(
                    "native function argument count mismatch: expected={} actual={}",
                    function.params.len(),
                    arguments.len()
                ),
                None,
            ));
        }
        let compiled = CompiledFunction::compile(
            program,
            index,
            false,
            true,
            skip_final_fuel,
            false,
            profile,
        )?;
        compiled.invoke(arguments, state, epoch, initial_memory, fuel, None)
    }

    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::too_many_arguments)]
    #[cfg(test)]
    mod cache_key_tests {
        use super::*;

        #[test]
        fn native_cache_key_carries_artifact_and_environment_identity() {
            let environment = CacheEnvironment::current();
            let key = CacheKey {
                program_digest: 7,
                function_index: 0,
                dynamic: false,
                metered: false,
                skip_final_fuel: false,
                polled: false,
                optimization_profile: OptimizationProfile::Release,
                language_version: LANGUAGE_VERSION,
                bytecode_version: BYTECODE_VERSION,
                ir_version: NATIVE_IR_VERSION,
                word_width: 8,
                runtime_abi_version: environment.runtime_abi_version,
                backend_build_id: environment.backend_build_id,
                cpu_features: environment.cpu_features,
            };

            assert_eq!(key.language_version, LANGUAGE_VERSION);
            assert_eq!(key.bytecode_version, BYTECODE_VERSION);
            assert_eq!(key.ir_version, NATIVE_IR_VERSION);
            assert_eq!(key.word_width, 8);
            assert_eq!(key.runtime_abi_version, environment.runtime_abi_version);
            assert_eq!(key.backend_build_id, environment.backend_build_id);
            assert_eq!(key.cpu_features, environment.cpu_features);
            assert_ne!(environment.backend_build_id, 0);
            assert_ne!(environment.cpu_features, 0);

            let cache = NativeCodeCache::new(1 << 20);
            let identity = cache.identity(8);
            assert_eq!(identity.language_version, LANGUAGE_VERSION);
            assert_eq!(identity.bytecode_version, BYTECODE_VERSION);
            assert_eq!(identity.ir_version, NATIVE_IR_VERSION);
            assert_eq!(identity.word_width, 8);
            assert_eq!(
                identity.runtime_abi_version,
                environment.runtime_abi_version
            );
            assert_eq!(identity.backend_build_id, environment.backend_build_id);
            assert_eq!(identity.cpu_features, environment.cpu_features);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{compile_source, memory::RegionSnapshot};

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn ssa_branch_on_non_empty_stack_does_not_duplicate_values() {
        // Regression (BRCG3): evaluating ?{...}:{...} with a non-empty stack caused the SSA
        // builder to push the entire then-stack on top of saved_stack, triggering
        // E2001 in the outer branch.
        let source = "%u8; \
            :pick<x:word> -> word { x 0 > ?{ x x 1 > ?{ 1 }:{ 2 } + }:{ x }; }; \
            :keep<x:word> -> word { x 3 x 2 > ?{ 4 }:{ 5 } + +; }; \
            :deep<x:word> -> word { 1 2 x 0 > ?{ x 3 > ?{ 10 }:{ 20 } }:{ 30 } + +; };";
        let parsed = crate::parse(source).unwrap();
        let signatures = crate::typecheck(&parsed).unwrap();
        let ssa = crate::build_ssa(&parsed, &signatures).unwrap();
        crate::verify_ssa(&ssa).unwrap();
        // keep: pre-branch stack [x, 3] + 1 branch result -> 3 phis (first 2 hold the same value).
        let keep = ssa.functions.iter().find(|f| f.name == "keep").unwrap();
        let phis = keep
            .instructions
            .iter()
            .filter(|instruction| instruction.op == "phi")
            .count();
        assert_eq!(phis, 3);

        let program = compile_source(source).unwrap();
        let empty = RegionSnapshot::empty(crate::memory::RegionId(0));
        for name in ["pick", "keep", "deep"] {
            for input in [0, 1, 2, 3, 4, 5, 200] {
                let vm = execute_word_function_vm(
                    &program,
                    name,
                    &[input],
                    0,
                    0,
                    crate::DEFAULT_FUEL,
                    &empty,
                );
                let native = execute_word_function(&program, name, &[input], 0, 0, &empty);
                match (vm, native) {
                    (Ok(vm), Ok(native)) => {
                        assert_eq!(native.value, vm.value, "{name}({input})");
                        assert_eq!(native.state, vm.state);
                        assert_eq!(native.epoch, vm.epoch);
                    }
                    (Err(vm), Err(native)) => assert_eq!(native.code, vm.code),
                    (vm, native) => panic!("{name}({input}): vm={vm:?} native={native:?}"),
                }
            }
        }
    }

    #[test]
    fn native_word_subset_differential_matches_vm_reference() {
        let program = compile_source(
            "%u8;              :calc<x:word> -> word { x 3 * 5 +; };              :state_step<x:word> -> word { x 1 ~3; };              :memory<x:word> -> word { [buf::x :bytes_new]; buf 0 42 :bytes_set; buf 0 :bytes_get; buf :bytes_free; };",
        )
        .unwrap();
        let empty = RegionSnapshot::empty(crate::memory::RegionId(0));

        for state in [0, 1, 2, 3, 7, 255] {
            for input in [0, 1, 5, 127, 255] {
                let vm = execute_word_function_vm(
                    &program,
                    "calc",
                    &[input],
                    state,
                    0,
                    crate::DEFAULT_FUEL,
                    &empty,
                )
                .unwrap();
                let native =
                    execute_word_function(&program, "calc", &[input], state, 0, &empty).unwrap();
                assert_eq!(native.value, vm.value);
                assert_eq!(native.state, vm.state);
                assert_eq!(native.epoch, vm.epoch);
                assert_eq!(native.memory, vm.memory);
            }
        }

        let vm_state = execute_word_function_vm(
            &program,
            "state_step",
            &[4],
            7,
            0,
            crate::DEFAULT_FUEL,
            &empty,
        )
        .unwrap();
        let native_state =
            execute_word_function(&program, "state_step", &[4], 7, 0, &empty).unwrap();
        assert_eq!(native_state.value, vm_state.value);
        assert_eq!(native_state.state, vm_state.state);
        assert_eq!(native_state.epoch, vm_state.epoch);

        let vm_memory =
            execute_word_function_vm(&program, "memory", &[3], 0, 0, crate::DEFAULT_FUEL, &empty)
                .unwrap();
        let native_memory = execute_word_function(&program, "memory", &[3], 0, 0, &empty).unwrap();
        assert_eq!(native_memory.value, vm_memory.value);
        assert_eq!(native_memory.state, vm_memory.state);
        assert_eq!(native_memory.epoch, vm_memory.epoch);
        assert_eq!(native_memory.memory, vm_memory.memory);

        let bad = compile_source("%u8; :bad<x:word> -> word { x 0 /; };").unwrap();
        let vm_error =
            execute_word_function_vm(&bad, "bad", &[4], 0, 0, crate::DEFAULT_FUEL, &empty)
                .unwrap_err();
        let native_error = execute_word_function(&bad, "bad", &[4], 0, 0, &empty).unwrap_err();
        assert_eq!(vm_error.code, "E3001");
        assert_eq!(native_error.code, "E3001");
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn native_bool_scalar_subset_differential_matches_vm_reference() {
        let program = compile_source(
            "%u8; :invert<x:bool> -> bool { x :not; }; :choose<x:bool> -> word { x ?{ 42; }:{ 7; }; };",
        )
        .unwrap();
        let empty = RegionSnapshot::empty(crate::memory::RegionId(0));

        for input in [0, 1] {
            let vm = execute_word_function_vm(
                &program,
                "invert",
                &[input],
                0,
                0,
                crate::DEFAULT_FUEL,
                &empty,
            )
            .unwrap();
            let native = execute_word_function(&program, "invert", &[input], 0, 0, &empty).unwrap();
            assert_eq!(native.value, vm.value);
            assert_eq!(native.state, vm.state);
            assert_eq!(native.epoch, vm.epoch);
            assert_eq!(native.memory, vm.memory);
        }

        for input in [0, 1] {
            let vm = execute_word_function_vm(
                &program,
                "choose",
                &[input],
                0,
                0,
                crate::DEFAULT_FUEL,
                &empty,
            )
            .unwrap();
            let native = execute_word_function(&program, "choose", &[input], 0, 0, &empty).unwrap();
            assert_eq!(native.value, vm.value);
            assert_eq!(native.state, vm.state);
            assert_eq!(native.epoch, vm.epoch);
            assert_eq!(native.memory, vm.memory);
        }

        let vm_error =
            execute_word_function_vm(&program, "invert", &[2], 0, 0, crate::DEFAULT_FUEL, &empty)
                .unwrap_err();
        let native_error =
            execute_word_function(&program, "invert", &[2], 0, 0, &empty).unwrap_err();
        assert_eq!(vm_error.code, "E2002");
        assert_eq!(native_error.code, "E2002");
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn native_wide_scalar_subset_differential_matches_vm_reference() {
        let program = compile_source(
            "%u8; :u16_add<x:u16> -> u16 { x 1 :u16_from_word :u16_add; }; :u32_mul<x:u32> -> u32 { x 2 :u32_from_word :u32_mul; }; :u64_pass<x:u64> -> u64 { x; }; :u16_gt<x:u16> -> bool { x 255 :u16_from_word :u16_gt; };",
        )
        .unwrap();
        let empty = RegionSnapshot::empty(crate::memory::RegionId(0));

        for (name, input, expected) in [
            ("u16_add", 65_535, 0),
            ("u32_mul", 0xffff_fffe, 0xffff_fffc),
            ("u64_pass", 0x0123_4567_89ab_cdef, 0x0123_4567_89ab_cdef),
            ("u16_gt", 256, 1),
        ] {
            let vm = execute_scalar_function_vm(
                &program,
                name,
                &[input],
                0,
                0,
                crate::DEFAULT_FUEL,
                &empty,
            )
            .unwrap();
            let native = execute_scalar_function(&program, name, &[input], 0, 0, &empty).unwrap();
            assert_eq!(vm.value, expected);
            assert_eq!(native.value, expected);
            assert_eq!(native.value, vm.value);
            assert_eq!(native.state, vm.state);
            assert_eq!(native.epoch, vm.epoch);
            assert_eq!(native.memory, vm.memory);
        }

        let artifact = NativeProgramArtifact::prepare(&program).unwrap();
        let mut cache = NativeCodeCache::new(64 * 1024 * 1024);
        let first = cache
            .execute_artifact_scalar_function(
                &artifact,
                "u64_pass",
                &[0x0123_4567_89ab_cdef],
                0,
                0,
                &empty,
            )
            .unwrap();
        let second = cache
            .execute_artifact_scalar_function(
                &artifact,
                "u64_pass",
                &[0x0123_4567_89ab_cdef],
                0,
                0,
                &empty,
            )
            .unwrap();
        assert_eq!(first.value, second.value);
        assert_eq!(first.state, second.state);
        assert_eq!(first.epoch, second.epoch);
        assert!(cache.stats().hits >= 1);

        let vm_error = execute_scalar_function_vm(
            &program,
            "u16_add",
            &[u64::from(u16::MAX) + 1],
            0,
            0,
            crate::DEFAULT_FUEL,
            &empty,
        )
        .unwrap_err();
        let native_error = execute_scalar_function(
            &program,
            "u16_add",
            &[u64::from(u16::MAX) + 1],
            0,
            0,
            &empty,
        )
        .unwrap_err();
        assert_eq!(vm_error.code, "E2002");
        assert_eq!(native_error.code, "E2002");
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn executes_native_bytes_runtime_with_generation_checked_free() {
        let program = compile_source(
            "%u8; :memory<x:word> -> word { [buf::x :bytes_new]; buf 0 42 :bytes_set; buf 0 :bytes_get; buf :bytes_free; };",
        )
        .unwrap();
        let result = execute_word_function(
            &program,
            "memory",
            &[3],
            0,
            0,
            &RegionSnapshot::empty(crate::memory::RegionId(0)),
        )
        .unwrap();
        assert_eq!(result.value, 42);
        assert_eq!(result.memory.active_objects(), 0);
        assert_eq!(result.memory.active_elements(), 0);
        assert!(result.code_bytes > 0);
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn native_wide_bytes_u16_matches_vm_and_preserves_bounds_contract() {
        let program = compile_source(
            "%u8; :wide_len<x:word> -> u16 { [n::255 :u16_from_word 45 :u16_from_word :u16_add]; [buf::n :bytes_new_u16]; [actual::buf :bytes_len_u16]; buf :bytes_free; actual; }; :wide_get<x:word> -> word { [n::255 :u16_from_word 45 :u16_from_word :u16_add]; [idx::n 1 :u16_from_word :u16_sub]; [buf::n :bytes_new_u16]; buf idx 171 :bytes_set_u16; [actual::buf idx :bytes_get_u16]; buf :bytes_free; actual; };",
        )
        .unwrap();
        let empty = RegionSnapshot::empty(crate::memory::RegionId(0));

        let vm_len = execute_scalar_function_vm(
            &program,
            "wide_len",
            &[0],
            0,
            0,
            crate::DEFAULT_FUEL,
            &empty,
        )
        .unwrap();
        let native_len = execute_scalar_function(&program, "wide_len", &[0], 0, 0, &empty).unwrap();
        assert_eq!(vm_len.value, 300);
        assert_eq!(native_len.value, vm_len.value);
        assert_eq!(native_len.memory, vm_len.memory);

        let vm_get = execute_scalar_function_vm(
            &program,
            "wide_get",
            &[0],
            0,
            0,
            crate::DEFAULT_FUEL,
            &empty,
        )
        .unwrap();
        let native_get = execute_scalar_function(&program, "wide_get", &[0], 0, 0, &empty).unwrap();
        assert_eq!(vm_get.value, 171);
        assert_eq!(native_get.value, vm_get.value);
        assert_eq!(native_get.memory, vm_get.memory);
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn native_output_preserves_order_and_return_value() {
        let program = compile_source("%u8; :emit<x:word> -> word { x !; x 1 +; };").unwrap();
        let empty = RegionSnapshot::empty(crate::memory::RegionId(0));
        let vm =
            execute_word_function_vm(&program, "emit", &[4], 0, 0, crate::DEFAULT_FUEL, &empty)
                .unwrap();
        let native = execute_word_function(&program, "emit", &[4], 0, 0, &empty).unwrap();

        assert_eq!(vm.output, vec![4]);
        assert_eq!(native.output, vm.output);
        assert_eq!(native.value, vm.value);
        assert_eq!(native.state, vm.state);
        assert_eq!(native.epoch, vm.epoch);
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn native_fuel_matches_vm_exhaustion_boundary() {
        let program = compile_source("%u8; :acc<x:word> -> word { x 3 #{ 1 + }; };").unwrap();
        let empty = RegionSnapshot::empty(crate::memory::RegionId(0));
        let vm_ok = execute_word_function_vm(&program, "acc", &[40], 0, 0, 8, &empty).unwrap();
        let native_ok =
            execute_word_function_with_fuel(&program, "acc", &[40], 0, 0, &empty, 8).unwrap();
        assert_eq!(native_ok.value, vm_ok.value);
        assert_eq!(native_ok.fuel_remaining, vm_ok.fuel_remaining);

        let vm_error =
            execute_word_function_vm(&program, "acc", &[40], 0, 0, 7, &empty).unwrap_err();
        let native_error =
            execute_word_function_with_fuel(&program, "acc", &[40], 0, 0, &empty, 7).unwrap_err();
        assert_eq!(vm_error.code, "E6001");
        assert_eq!(native_error.code, "E6001");
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn native_main_utf8_matches_vm_output_and_memory() {
        let program = compile_source(include_str!("../examples/utf8.jud")).unwrap();
        let empty = RegionSnapshot::empty(crate::memory::RegionId(0));
        let vm = crate::run_bytecode(&program, 0, 0, crate::DEFAULT_FUEL, TraceLevel::Off);
        assert!(vm.error.is_none());
        let native = execute_program_main(&program, 0, 0, &empty).unwrap();
        assert_eq!(native.output, vm.output);
        assert_eq!(native.memory, vm.memory);
        assert_eq!(native.output, vec![1, 1, 3, 3]);
        assert_eq!(native.memory.active_objects(), 0);

        let invalid = compile_source(
            "%u8; [raw::1 :bytes_new]; raw 0 255 :bytes_set; raw :utf8_from_bytes :utf8_free;",
        )
        .unwrap();
        let vm_error = crate::run_bytecode(&invalid, 0, 0, crate::DEFAULT_FUEL, TraceLevel::Off)
            .error
            .unwrap();
        let native_error = execute_program_main(&invalid, 0, 0, &empty).unwrap_err();
        assert_eq!(vm_error.code, "E3001");
        assert_eq!(native_error.code, "E3001");
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn native_fixed_width_length_error_preserves_e3001() {
        let program =
            compile_source("%u8; [raw::1 :bytes_new]; raw :u16_from_bytes :u16_to_word !;")
                .unwrap();
        let empty = RegionSnapshot::empty(crate::memory::RegionId(0));
        let vm = crate::run_bytecode(&program, 0, 0, crate::DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(
            vm.error.as_ref().map(|error| error.code.as_str()),
            Some("E3001")
        );
        let native = execute_program_main(&program, 0, 0, &empty).unwrap_err();
        assert_eq!(native.code, "E3001");
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn native_cache_separates_optimization_profiles() {
        let program = compile_source("%u8; :calc<x:word> -> word { 1 2 + x +; };").unwrap();
        let debug =
            NativeProgramArtifact::prepare_with_profile(&program, OptimizationProfile::Debug)
                .unwrap();
        let release =
            NativeProgramArtifact::prepare_with_profile(&program, OptimizationProfile::Release)
                .unwrap();
        assert_ne!(debug.digest(), release.digest());
        assert_eq!(debug.profile(), OptimizationProfile::Debug);
        assert_eq!(release.profile(), OptimizationProfile::Release);

        let empty = RegionSnapshot::empty(crate::memory::RegionId(0));
        let mut cache = NativeCodeCache::new(1 << 20);
        let debug_result = cache
            .execute_artifact_word_function(&debug, "calc", &[4], 0, 0, &empty)
            .unwrap();
        let release_result = cache
            .execute_artifact_word_function(&release, "calc", &[4], 0, 0, &empty)
            .unwrap();
        assert_eq!(debug_result.value, 7);
        assert_eq!(release_result.value, 7);
        assert_eq!(cache.stats().misses, 2);
        assert_eq!(cache.stats().entries, 2);
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn native_cache_separates_metered_profile_and_reuses_it() {
        let program = compile_source("%u8; :acc<x:word> -> word { x 3 #{ 1 + }; }; ").unwrap();
        let artifact = NativeProgramArtifact::prepare(&program).unwrap();
        let empty = RegionSnapshot::empty(crate::memory::RegionId(0));
        let mut cache = NativeCodeCache::new(1 << 20);

        let unmetered = cache
            .execute_artifact_word_function(&artifact, "acc", &[40], 0, 0, &empty)
            .unwrap();
        let metered = cache
            .execute_artifact_word_function_with_fuel(&artifact, "acc", &[40], 0, 0, &empty, 8)
            .unwrap();
        let warm_metered = cache
            .execute_artifact_word_function_with_fuel(&artifact, "acc", &[40], 0, 0, &empty, 8)
            .unwrap();
        assert_eq!(unmetered.value, metered.value);
        assert_eq!(metered.value, warm_metered.value);
        assert_eq!(metered.fuel_remaining, warm_metered.fuel_remaining);
        assert_eq!((cache.stats().misses, cache.stats().hits), (2, 1));
        assert_eq!(cache.stats().entries, 2);

        let exhausted = cache
            .execute_artifact_word_function_with_fuel(&artifact, "acc", &[40], 0, 0, &empty, 7)
            .unwrap_err();
        assert_eq!(exhausted.code, "E6001");
        assert_eq!((cache.stats().misses, cache.stats().hits), (2, 2));
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn native_main_metered_cache_does_not_charge_synthetic_return() {
        let program = compile_source("%u8; 4 5 ~ !;").unwrap();
        let (artifact, index) = NativeProgramArtifact::prepare_main(&program).unwrap();
        let empty = RegionSnapshot::empty(crate::memory::RegionId(0));
        let mut cache = NativeCodeCache::new(1 << 20);
        let result = cache
            .execute_artifact_word_function_index_with_fuel_main(
                &artifact,
                index,
                &[],
                7,
                0,
                &empty,
                4,
            )
            .unwrap();
        assert_eq!(result.output, vec![16]);
        assert_eq!((result.state, result.epoch), (36, 1));
        assert_eq!(result.fuel_remaining, 0);
        assert_eq!(cache.stats().entries, 1);
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn native_main_matches_vm_output_and_context() {
        let program = compile_source("%u8; 4 5 ~ !;").unwrap();
        let empty = RegionSnapshot::empty(crate::memory::RegionId(0));
        let vm = crate::run_bytecode(&program, 7, 0, crate::DEFAULT_FUEL, TraceLevel::Off);
        assert!(vm.error.is_none());

        let native = execute_program_main(&program, 7, 0, &empty).unwrap();
        assert_eq!(native.output, vm.output);
        assert_eq!(native.state, vm.state);
        assert_eq!(native.epoch, vm.epoch);
        assert_eq!(native.memory, vm.memory);
        assert_eq!(native.output, vec![16]);
        assert_eq!(native.state, 36);
        assert_eq!(native.epoch, 1);
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn native_static_entry_uses_activated_dynamic_callee() {
        let source =
            "%u8; :step<x:word> -> word [dynamic] { x 1 +; }; :outer<x:word> -> word { x :step; };";
        let program = compile_source(source).unwrap();
        let mut runtime = DynamicRuntime::new(program, 0, 0).unwrap();
        let first_candidate = runtime
            .code_build("step", "%u8; :step<x:word> -> word { x 2 +; };")
            .unwrap();
        let first_approved = runtime
            .code_validate(&first_candidate, DynamicPolicy::default())
            .unwrap();
        assert_eq!(runtime.code_activate("step", 0, first_approved).unwrap(), 1);

        let first_program = runtime.program().clone();
        let empty = RegionSnapshot::empty(crate::memory::RegionId(0));
        let vm = execute_word_function_vm(
            &first_program,
            "outer",
            &[10],
            0,
            0,
            crate::DEFAULT_FUEL,
            &empty,
        )
        .unwrap();
        let native = execute_word_function(&first_program, "outer", &[10], 0, 0, &empty).unwrap();
        assert_eq!(native.value, vm.value);
        assert_eq!((native.state, native.epoch), (vm.state, vm.epoch));
        assert_eq!(native.value, 12);

        let mut cache = NativeCodeCache::new(1 << 20);
        let first_artifact =
            NativeProgramArtifact::prepare_for_entry(&first_program, "outer").unwrap();
        let cached_first = cache
            .execute_artifact_word_function(&first_artifact, "outer", &[10], 0, 0, &empty)
            .unwrap();
        assert_eq!(cached_first.value, 12);

        let second_candidate = runtime
            .code_build("step", "%u8; :step<x:word> -> word { x 3 +; };")
            .unwrap();
        let second_approved = runtime
            .code_validate(&second_candidate, DynamicPolicy::default())
            .unwrap();
        assert_eq!(
            runtime.code_activate("step", 1, second_approved).unwrap(),
            2
        );

        let second_program = runtime.program().clone();
        let second_artifact =
            NativeProgramArtifact::prepare_for_entry(&second_program, "outer").unwrap();
        let cached_second = cache
            .execute_artifact_word_function(&second_artifact, "outer", &[10], 0, 0, &empty)
            .unwrap();
        assert_eq!(cached_second.value, 13);
        assert_eq!((cache.stats().misses, cache.stats().hits), (2, 0));
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn native_main_uses_activated_dynamic_version_and_memory() {
        let base_source = "%u8; :step<x:word> -> word [dynamic] { [seed::x :bytes_new]; seed 0 x :bytes_set; seed :bytes_len; }; 3 :step !;";
        let program = compile_source(base_source).unwrap();
        let mut runtime = DynamicRuntime::new(program.clone(), 0, 0).unwrap();
        let candidate = runtime
            .code_build(
                "step",
                "%u8; :step<x:word> -> word { [seed::1 :bytes_new]; seed 0 x :bytes_set; seed :bytes_len; };",
            )
            .unwrap();
        let approved = runtime
            .code_validate(&candidate, DynamicPolicy::default())
            .unwrap();
        assert_eq!(runtime.code_activate("step", 0, approved).unwrap(), 1);

        let active = runtime.program().clone();
        let empty = RegionSnapshot::empty(crate::memory::RegionId(0));
        let vm = crate::run_bytecode_with_memory(
            &active,
            7,
            0,
            crate::DEFAULT_FUEL,
            TraceLevel::Off,
            &empty,
        );
        assert!(vm.error.is_none());
        let native = execute_program_main(&active, 7, 0, &empty).unwrap();

        assert_eq!(native.output, vm.output);
        assert_eq!(native.state, vm.state);
        assert_eq!(native.epoch, vm.epoch);
        assert_eq!(native.memory, vm.memory);
        assert_eq!(native.output, vec![1]);
        assert_eq!(native.memory.active_objects(), 1);
        assert_eq!(native.memory.active_elements(), 1);
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn native_main_typed_arrays_match_vm_output_and_memory() {
        let program = compile_source(include_str!("../examples/native_array_wide.jud")).unwrap();
        let empty = RegionSnapshot::empty(crate::memory::RegionId(0));
        let vm = crate::run_bytecode(&program, 0, 0, crate::DEFAULT_FUEL, TraceLevel::Off);
        assert!(vm.error.is_none());
        let native = execute_program_main(&program, 0, 0, &empty).unwrap();
        assert_eq!(native.output, vm.output);
        assert_eq!(native.state, vm.state);
        assert_eq!(native.epoch, vm.epoch);
        assert_eq!(native.memory, vm.memory);
        assert_eq!(native.output, vec![42, 2, 43, 2, 44, 2]);
        assert_eq!(native.memory.active_objects(), 0);
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn native_cache_reuses_wx_entry_and_respects_code_quota() {
        let program = compile_source("%u8; :add<x:word> -> word { 1 2 + x +; };").unwrap();
        let empty = RegionSnapshot::empty(crate::memory::RegionId(0));
        let mut cache = NativeCodeCache::new(1 << 20);
        let first = cache
            .execute_word_function(&program, "add", &[4], 0, 0, &empty)
            .unwrap();
        let second = cache
            .execute_word_function(&program, "add", &[4], 0, 0, &empty)
            .unwrap();
        assert_eq!(first.value, 7);
        assert_eq!(second.value, 7);
        assert_eq!(first.code_bytes, second.code_bytes);
        let stats = cache.stats();
        assert_eq!((stats.misses, stats.hits, stats.entries), (1, 1, 1));
        assert!(stats.cached_code_bytes >= first.code_bytes);

        cache.clear();
        assert_eq!(cache.stats().entries, 0);
        let _ = cache
            .execute_word_function(&program, "add", &[4], 0, 0, &empty)
            .unwrap();
        assert_eq!(cache.stats().misses, 2);

        let mut tiny = NativeCodeCache::new(1);
        let _ = tiny
            .execute_word_function(&program, "add", &[4], 0, 0, &empty)
            .unwrap();
        assert_eq!(tiny.stats().entries, 0);
        assert_eq!(tiny.stats().bypassed_inserts, 1);
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn native_prepared_artifact_warm_path_reuses_without_repreparation() {
        let program = compile_source("%u8; :add<x:word> -> word { x 1 +; };").unwrap();
        let artifact = NativeProgramArtifact::prepare(&program).unwrap();
        let empty = RegionSnapshot::empty(crate::memory::RegionId(0));
        let mut cache = NativeCodeCache::new(1 << 20);

        let first = cache
            .execute_artifact_word_function(&artifact, "add", &[4], 0, 0, &empty)
            .unwrap();
        let second = cache
            .execute_artifact_word_function(&artifact, "add", &[5], 0, 0, &empty)
            .unwrap();

        assert_eq!((first.value, second.value), (5, 6));
        assert_eq!((cache.stats().misses, cache.stats().hits), (1, 1));
        assert_eq!(artifact.program().digest, program.digest);
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn native_dynamic_candidate_uses_explicit_cache_path() {
        let program = compile_source("%u8; :step<x:word> -> word [dynamic] { x 1 +; };").unwrap();
        let empty = RegionSnapshot::empty(crate::memory::RegionId(0));
        let mut cache = NativeCodeCache::new(1 << 20);
        let first = cache
            .execute_dynamic_word_function(&program, "step", &[4], 0, 0, &empty)
            .unwrap();
        let second = cache
            .execute_dynamic_word_function(&program, "step", &[4], 0, 0, &empty)
            .unwrap();
        assert_eq!((first.value, second.value), (5, 5));
        assert_eq!((cache.stats().misses, cache.stats().hits), (1, 1));
        assert_eq!(
            cache
                .execute_word_function(&program, "step", &[4], 0, 0, &empty)
                .unwrap_err()
                .code,
            "E9001"
        );

        let mut patched = program.clone();
        patched.functions[0].code =
            compile_source("%u8; :step<x:word> -> word [dynamic] { x 2 +; };")
                .unwrap()
                .functions[0]
                .code
                .clone();
        let patched_result = cache
            .execute_dynamic_word_function(&patched, "step", &[4], 0, 0, &empty)
            .unwrap();
        assert_eq!(patched_result.value, 6);
        assert_eq!((cache.stats().misses, cache.stats().hits), (2, 1));
        assert_eq!(cache.stats().entries, 2);
        assert_eq!(cache.clear_dynamic(), 2);
        assert_eq!(cache.stats().entries, 0);
        assert_eq!(cache.stats().cached_code_bytes, 0);
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn native_dynamic_scalar_falls_back_to_current_vm_version() {
        let program =
            compile_source("%u8; :io16<x:u16> -> u16 [dynamic] { x :u16_to_word !; x; };").unwrap();
        let mut runtime = NativeDynamicRuntime::new(program, 0, 0).unwrap();
        let result = runtime.call_live_scalar("io16", &[10], crate::DEFAULT_FUEL);
        assert_eq!(result.value, Some(10));
        assert_eq!(result.value_type, ValueType::U16);
        assert_eq!(result.output, vec![10]);
        assert_eq!(result.error, None);
        assert_eq!((result.state, result.epoch), (0, 0));
        assert_eq!(runtime.cache_stats().entries, 0);
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn native_dynamic_scalar_preserves_state_and_snapshot_commit() {
        let source = "%u8; :state16<x:u16> -> u16 [dynamic] { x :u16_to_word 1 ~ :u16_from_word; }; :snapshot16<x:u16> -> u16 [dynamic] { @{ x :u16_to_word 1 ~ :u16_from_word }; };";
        let program = compile_source(source).unwrap();
        let mut state_runtime = NativeDynamicRuntime::new(program.clone(), 7, 0).unwrap();
        let state_result = state_runtime.call_live_scalar("state16", &[10], crate::DEFAULT_FUEL);
        assert_eq!(state_result.value, Some(18));
        assert_eq!(state_result.value_type, ValueType::U16);
        assert_eq!(state_result.error, None);
        assert_eq!((state_result.state, state_result.epoch), (36, 1));

        let mut snapshot_runtime = NativeDynamicRuntime::new(program, 7, 0).unwrap();
        let snapshot_result =
            snapshot_runtime.call_live_scalar("snapshot16", &[10], crate::DEFAULT_FUEL);
        assert_eq!(snapshot_result.value, Some(18));
        assert_eq!(snapshot_result.value_type, ValueType::U16);
        assert_eq!(snapshot_result.error, None);
        assert_eq!((snapshot_result.state, snapshot_result.epoch), (36, 1));
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn native_nested_snapshots_and_indirect_calls_share_one_commit() {
        let program = compile_source(
            "%u8; :inner<y:word> -> word { @{ y 1 ~ } }; :calc<x:word> -> word { @{ [y::x]; @{ y 1 + -> y; }; y :inner } };",
        )
        .unwrap();
        let empty = RegionSnapshot::empty(crate::memory::RegionId(0));
        let vm =
            execute_word_function_vm(&program, "calc", &[10], 7, 0, crate::DEFAULT_FUEL, &empty)
                .unwrap();
        let native = execute_word_function(&program, "calc", &[10], 7, 0, &empty).unwrap();

        assert_eq!(vm.value, 19);
        assert_eq!(native.value, vm.value);
        assert_eq!((native.state, native.epoch), (36, 1));
        assert_eq!((native.state, native.epoch), (vm.state, vm.epoch));
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn native_dynamic_scalar_cache_preserves_fixed_width_and_revision() {
        let program =
            compile_source("%u8; :step<x:u64> -> u64 [dynamic] { x 1 :u64_from_word :u64_add; };")
                .unwrap();
        let mut runtime = NativeDynamicRuntime::new(program, 0, 0).unwrap();
        let input = u64::MAX - 4;

        let first = runtime.call_live_scalar("step", &[input], crate::DEFAULT_FUEL);
        assert_eq!(first.value, Some(u64::MAX - 3));
        assert_eq!(first.value_type, ValueType::U64);
        assert_eq!(first.error, None);
        let second = runtime.call_live_scalar("step", &[input], crate::DEFAULT_FUEL);
        assert_eq!(second.value, first.value);
        assert_eq!(
            (runtime.cache_stats().misses, runtime.cache_stats().hits),
            (1, 1)
        );

        let fixed = runtime.code_pin("step").unwrap();
        runtime
            .activate_source(
                "step",
                0,
                "%u8; :step<x:u64> -> u64 { x 2 :u64_from_word :u64_add; };",
            )
            .unwrap();
        let live = runtime.call_live_scalar("step", &[input], crate::DEFAULT_FUEL);
        let pinned = runtime.call_fixed_scalar(&fixed, &[input], crate::DEFAULT_FUEL);
        assert_eq!(live.value, Some(u64::MAX - 2));
        assert_eq!(pinned.value, Some(u64::MAX - 3));
        assert_eq!(live.value_type, ValueType::U64);
        assert_eq!(pinned.value_type, ValueType::U64);
        assert_eq!(runtime.revision("step").unwrap(), 1);
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn native_dynamic_runtime_activates_and_falls_back_to_active_vm_version() {
        let program = compile_source("%u8; :step<x:word> -> word [dynamic] { x !; x; };").unwrap();
        let mut runtime = NativeDynamicRuntime::new(program, 0, 0).unwrap();

        // The active version has IO, which the current native dynamic compiler
        // rejects. Fallback must still execute that current version in the VM.
        let old = runtime.call_live("step", &[4], crate::DEFAULT_FUEL);
        assert_eq!(old.values, vec![4]);
        assert_eq!(old.output, vec![4]);
        assert_eq!(old.error, None);

        let revision = runtime
            .activate_source("step", 0, "%u8; :step<x:word> -> word { x 3 +; };")
            .unwrap();
        assert_eq!(revision, 1);
        let current = runtime.call_live("step", &[4], crate::DEFAULT_FUEL);
        assert_eq!(current.values, vec![7]);
        assert_eq!(current.output, Vec::<Word>::new());
        assert_eq!((current.state, current.epoch), (0, 0));
        assert_eq!(runtime.revision("step").unwrap(), 1);
        assert_eq!(runtime.cache_stats().entries, 1);
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn native_dynamic_memory_matches_vm_and_trace_v3() {
        let source =
            "%u8; :step<x:word> -> word [dynamic] { [buf::x :bytes_new]; buf 0 x :bytes_set; buf :bytes_len; };";
        let memory_source =
            "%u8; :step<x:word> -> word { [buf::x :bytes_new]; buf 0 x :bytes_set; buf :bytes_len; };";
        let program = compile_source(source).unwrap();
        let mut vm = DynamicRuntime::new(program.clone(), 0, 0).unwrap();
        let mut native = NativeDynamicRuntime::new(program, 0, 0).unwrap();

        let vm_candidate = vm.code_build("step", memory_source).unwrap();
        let vm_approved = vm
            .code_validate(&vm_candidate, DynamicPolicy::default())
            .unwrap();
        vm.code_activate("step", 0, vm_approved).unwrap();

        native.begin_trace().unwrap();
        native.activate_source("step", 0, memory_source).unwrap();

        for input in [3, 17, 255] {
            let expected = vm.code_call_live("step", &[input], crate::DEFAULT_FUEL);
            let actual = native.call_live("step", &[input], crate::DEFAULT_FUEL);
            assert_eq!(actual.values, expected.values, "input={input}");
            assert_eq!(actual.output, expected.output, "input={input}");
            assert_eq!(actual.state, expected.state, "input={input}");
            assert_eq!(actual.epoch, expected.epoch, "input={input}");
            assert_eq!(actual.memory, expected.memory, "input={input}");
            assert_eq!(
                actual.error.as_ref().map(|error| error.code.as_str()),
                expected.error.as_ref().map(|error| error.code.as_str()),
                "input={input}"
            );
        }
        assert_eq!(native.memory().active_objects(), 3);
        assert!(native.cache_stats().hits >= 2);

        let trace = native.take_trace().unwrap();
        let encoded = trace.to_bytes().unwrap();
        assert!(String::from_utf8_lossy(&encoded).starts_with("JDTRACE 3\n"));
        let decoded = crate::DynamicTraceRecord::from_bytes(&encoded).unwrap();
        assert_eq!(decoded.initial_memory, trace.initial_memory);
        assert_eq!(decoded.final_memory, trace.final_memory);
        assert_eq!(decoded.events, trace.events);
        let replay = crate::replay_dynamic_trace(&decoded).unwrap();
        assert_eq!(replay.memory, native.memory().clone());
        assert_eq!(replay.events, trace.events);
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn native_dynamic_memory_trap_preserves_vm_observation() {
        let source =
            "%u8; :step<x:word> -> word [dynamic] { [buf::x :bytes_new]; buf :bytes_len :drop; buf :bytes_free; x; };";
        let candidate = "%u8; :step<x:word> -> word { [buf::x :bytes_new]; buf 1 :bytes_get; };";
        let program = compile_source(source).unwrap();
        let mut vm = DynamicRuntime::new(program.clone(), 0, 0).unwrap();
        let mut native = NativeDynamicRuntime::new(program, 0, 0).unwrap();

        let vm_candidate = vm.code_build("step", candidate).unwrap();
        let vm_approved = vm
            .code_validate(&vm_candidate, DynamicPolicy::default())
            .unwrap();
        vm.code_activate("step", 0, vm_approved).unwrap();

        native.begin_trace().unwrap();
        native.activate_source("step", 0, candidate).unwrap();

        let expected = vm.code_call_live("step", &[0], crate::DEFAULT_FUEL);
        let actual = native.call_live("step", &[0], crate::DEFAULT_FUEL);
        assert_eq!(
            actual.error.as_ref().map(|error| error.code.as_str()),
            Some("E3101")
        );
        assert_eq!(
            actual.error.as_ref().map(|error| error.code.as_str()),
            expected.error.as_ref().map(|error| error.code.as_str())
        );
        assert_eq!(actual.values, expected.values);
        assert_eq!(actual.state, expected.state);
        assert_eq!(actual.epoch, expected.epoch);
        assert_eq!(actual.memory, expected.memory);
        assert_eq!(actual.memory.active_objects(), 1);

        let trace = native.take_trace().unwrap();
        let encoded = trace.to_bytes().unwrap();
        assert!(String::from_utf8_lossy(&encoded).starts_with("JDTRACE 3\n"));
        let decoded = crate::DynamicTraceRecord::from_bytes(&encoded).unwrap();
        let replay = crate::replay_dynamic_trace(&decoded).unwrap();
        assert_eq!(replay.memory, actual.memory);
        assert_eq!(replay.events, trace.events);
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn native_dynamic_runtime_live_trace_replays_native_results() {
        let program = compile_source("%u8; :step<x:word> -> word [dynamic] { x 1 +; };").unwrap();
        let mut runtime = NativeDynamicRuntime::new(program, 7, 0).unwrap();
        runtime.begin_trace().unwrap();
        let fixed = runtime.code_pin("step").unwrap();

        let initial = runtime.call_live("step", &[10], crate::DEFAULT_FUEL);
        assert_eq!(initial.values, vec![11]);
        assert_eq!(initial.error, None);

        runtime
            .activate_source("step", 0, "%u8; :step<x:word> -> word { x 2 +; }; ")
            .unwrap();
        let patched = runtime.call_live("step", &[10], crate::DEFAULT_FUEL);
        assert_eq!(patched.values, vec![12]);
        assert_eq!(patched.error, None);

        let pinned = runtime.call_fixed(&fixed, &[10], crate::DEFAULT_FUEL);
        assert_eq!(pinned.values, vec![11]);
        assert_eq!(pinned.error, None);

        let trace = runtime.take_trace().unwrap();
        assert_eq!(trace.events.len(), 4);
        let replay = crate::replay_dynamic_trace(&trace).unwrap();
        assert_eq!((replay.state, replay.epoch), (7, 0));
        assert_eq!(replay.events, trace.events);
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn native_dynamic_candidate_inlines_allowed_static_scalar_helper() {
        let program = compile_source(
            "%u8; :inc<x:word> -> word { x 2 +; }; :step<x:word> -> word [dynamic] { x 1 +; };",
        )
        .unwrap();
        let mut runtime = NativeDynamicRuntime::new(program, 0, 0).unwrap();
        let mut builder = runtime.code_builder("step").unwrap();
        builder.argument(0);
        builder.call("inc").unwrap();
        let candidate = builder.build().unwrap();
        let approved = runtime
            .code_validate(&candidate, DynamicPolicy::default())
            .unwrap();
        runtime.begin_trace().unwrap();
        runtime.code_activate("step", 0, approved).unwrap();

        let result = runtime.call_live("step", &[10], crate::DEFAULT_FUEL);
        assert_eq!(result.error, None);
        assert_eq!(result.values, vec![12]);
        assert!(runtime.cache_stats().entries >= 1);

        let trace = runtime.take_trace().unwrap();
        let replay = crate::replay_dynamic_trace(&trace).unwrap();
        assert_eq!(replay.events, trace.events);
        assert_eq!(replay.state, runtime.state());
        assert_eq!(replay.epoch, runtime.epoch());
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn native_dynamic_source_candidate_inlines_allowed_static_scalar_helper() {
        let program = compile_source(
            "%u8; :inc<a:word b:word> -> word { a b +; }; :step<x:word> -> word [dynamic] { x 1 +; };",
        )
        .unwrap();
        let mut runtime = NativeDynamicRuntime::new(program, 0, 0).unwrap();
        runtime
            .activate_source("step", 0, "%u8; :step<x:word> -> word { x 2 :inc; };")
            .unwrap();

        let result = runtime.call_live("step", &[10], crate::DEFAULT_FUEL);
        assert_eq!(result.error, None);
        assert_eq!(result.values, vec![12]);
        assert!(runtime.cache_stats().entries >= 1);
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn native_dynamic_source_candidate_preserves_scalar_helper_return_type() {
        let program = compile_source(
            "%u8; :is_zero<x:word> -> bool { x 0 =; }; :step<x:word> -> bool [dynamic] { false; };",
        )
        .unwrap();
        let mut runtime = NativeDynamicRuntime::new(program, 0, 0).unwrap();
        runtime
            .activate_source("step", 0, "%u8; :step<x:word> -> bool { x :is_zero; };")
            .unwrap();

        let zero = runtime.call_live_scalar("step", &[0], crate::DEFAULT_FUEL);
        assert_eq!(zero.value, Some(1));
        assert_eq!(zero.value_type, crate::ValueType::Bool);
        assert_eq!(zero.error, None);

        let nonzero = runtime.call_live_scalar("step", &[1], crate::DEFAULT_FUEL);
        assert_eq!(nonzero.value, Some(0));
        assert_eq!(nonzero.value_type, crate::ValueType::Bool);
        assert_eq!(nonzero.error, None);
        assert!(runtime.cache_stats().entries >= 1);
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn native_dynamic_static_helper_failure_falls_back_to_same_version() {
        let program = compile_source(
            "%u8; :box<x:word> -> word { x 0 :record_make :record_first; }; \
             :step<x:word> -> word [dynamic] { x 1 +; };",
        )
        .unwrap();
        let mut runtime = NativeDynamicRuntime::new(program, 0, 0).unwrap();
        let mut builder = runtime.code_builder("step").unwrap();
        builder.argument(0).call("box").unwrap();
        let candidate = builder.build().unwrap();
        let approved = runtime
            .code_validate(&candidate, DynamicPolicy::default())
            .unwrap();
        runtime.begin_trace().unwrap();
        runtime.code_activate("step", 0, approved).unwrap();

        let result = runtime.call_live("step", &[10], crate::DEFAULT_FUEL);
        assert_eq!(result.error, None);
        assert_eq!(result.values, vec![10]);
        assert_eq!(runtime.revision("step").unwrap(), 1);
        assert_eq!(runtime.cache_stats().entries, 0);
        assert_eq!(runtime.cache_stats().misses, 1);

        let trace = runtime.take_trace().unwrap();
        let replay = crate::replay_dynamic_trace(&trace).unwrap();
        assert_eq!(replay.events, trace.events);
        assert_eq!(replay.state, runtime.state());
        assert_eq!(replay.epoch, runtime.epoch());
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn native_dynamic_candidate_preserves_branch_and_context_semantics() {
        let branch = compile_source(
            "%u8; :choose<x:word> -> word [dynamic] { x 10 > ?{ x 1 +; }:{ x 1 -; }; };",
        )
        .unwrap();
        let state =
            compile_source("%u8; :state_step<x:word> -> word [dynamic] { x 1 ~; };").unwrap();
        let branch_artifact = NativeProgramArtifact::prepare(&branch).unwrap();
        let state_artifact = NativeProgramArtifact::prepare(&state).unwrap();
        let empty = RegionSnapshot::empty(crate::memory::RegionId(0));
        let mut cache = NativeCodeCache::new(1 << 20);

        let high = cache
            .execute_artifact_dynamic_word_function(&branch_artifact, "choose", &[12], 0, 0, &empty)
            .unwrap();
        let low = cache
            .execute_artifact_dynamic_word_function(&branch_artifact, "choose", &[3], 0, 0, &empty)
            .unwrap();
        let context = cache
            .execute_artifact_dynamic_word_function(
                &state_artifact,
                "state_step",
                &[4],
                7,
                0,
                &empty,
            )
            .unwrap();

        assert_eq!((high.value, low.value), (13, 2));
        assert_eq!((context.value, context.state, context.epoch), (12, 36, 1));
        assert_eq!((cache.stats().misses, cache.stats().hits), (2, 1));
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn native_context_and_memory_preserve_both_abis() {
        let program = compile_source(
            "%u8; :mixed<x:word> -> word { [buf::x :bytes_new]; x 1 ~ :drop; buf 0 42 :bytes_set; buf 0 :bytes_get; buf :bytes_free; };",
        )
        .unwrap();
        let result = execute_word_function(
            &program,
            "mixed",
            &[3],
            7,
            0,
            &RegionSnapshot::empty(crate::memory::RegionId(0)),
        )
        .unwrap();
        assert_eq!(result.value, 42);
        assert_eq!((result.state, result.epoch), (36, 1));
        assert_eq!(result.memory.active_objects(), 0);
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn native_poll_profile_is_deterministic_and_separate_from_fuel() {
        let program = compile_source("%u8; :acc<x:word> -> word { x 3 #{ 1 + }; };").unwrap();
        let empty = RegionSnapshot::empty(crate::memory::RegionId(0));
        let success =
            execute_word_function_with_poll(&program, "acc", &[40], 0, 0, &empty, 8).unwrap();
        assert_eq!(success.value, 43);
        assert_eq!(success.fuel_remaining, 0);
        let error =
            execute_word_function_with_poll(&program, "acc", &[40], 0, 0, &empty, 7).unwrap_err();
        assert_eq!(error.code, "E6001");
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn native_memory_resource_trap_is_e6001() {
        let program =
            compile_source("%u8; :alloc<x:word> -> word { [buf::1 :bytes_new]; buf :bytes_len; };")
                .unwrap();
        let snapshot = RegionSnapshot {
            region: crate::memory::RegionId(0),
            slots: (0..crate::memory::DEFAULT_MAX_OBJECTS)
                .map(|_| crate::memory::RegionSlotSnapshot {
                    generation: 1,
                    value: Some(vec![0]),
                    retired: false,
                })
                .collect(),
        };
        let error = execute_word_function(&program, "alloc", &[0], 0, 0, &snapshot).unwrap_err();
        assert_eq!(error.code, "E6001");
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn native_memory_bounds_trap_is_e3101() {
        let program =
            compile_source("%u8; :bad<x:word> -> word { [buf::x :bytes_new]; buf 1 :bytes_get; };")
                .unwrap();
        let error = execute_word_function(
            &program,
            "bad",
            &[1],
            0,
            0,
            &RegionSnapshot::empty(crate::memory::RegionId(0)),
        )
        .unwrap_err();
        assert_eq!(error.code, "E3101");
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn prepared_word_entry_matches_artifact_execution_and_invalidates_on_clear() {
        let program = compile_source(
            "%u8;\n\
             :acc<x:word> -> word { x 3 #{ 1 + }; };\n\
             :io_mem<x:word> -> word { [buf::2 :bytes_new]; buf 0 x :bytes_set; 65 !; buf 0 :bytes_get; };\n\
             :dyn_add<x:word> -> word [dynamic] { x 2 +; };",
        )
        .unwrap();
        let artifact = NativeProgramArtifact::prepare(&program).unwrap();
        let empty = RegionSnapshot::empty(crate::memory::RegionId(0));
        let mut cache = NativeCodeCache::new(1 << 20);

        // 1) Verify static function poll/fuel paths and boundary value consistency
        let acc_poll = cache
            .prepare_artifact_word_function_with_poll(&artifact, "acc")
            .unwrap();
        let warm_ok = cache
            .execute_prepared_word(&acc_poll, &[40], 0, 0, &empty, 0, Some(8))
            .unwrap();
        let ref_ok = cache
            .execute_artifact_word_function_with_poll(&artifact, "acc", &[40], 0, 0, &empty, 8)
            .unwrap();
        assert_eq!(warm_ok.value, ref_ok.value);
        assert_eq!(warm_ok.state, ref_ok.state);
        assert_eq!(warm_ok.epoch, ref_ok.epoch);
        assert_eq!(warm_ok.code_bytes, ref_ok.code_bytes);
        assert_eq!(warm_ok.fuel_remaining, ref_ok.fuel_remaining);
        assert_eq!(cache.last_output(), ref_ok.output.as_slice());
        assert_eq!(cache.last_memory_snapshot(), ref_ok.memory);

        let poll_err = cache
            .execute_prepared_word(&acc_poll, &[40], 0, 0, &empty, 0, Some(7))
            .unwrap_err();
        assert_eq!(poll_err.code, "E6001");

        let acc_fuel = cache
            .prepare_artifact_word_function_with_fuel(&artifact, "acc")
            .unwrap();
        let warm_fuel = cache
            .execute_prepared_word(&acc_fuel, &[40], 0, 0, &empty, 100, None)
            .unwrap();
        let ref_fuel = cache
            .execute_artifact_word_function_with_fuel(&artifact, "acc", &[40], 0, 0, &empty, 100)
            .unwrap();
        assert_eq!(warm_fuel.value, ref_fuel.value);
        assert_eq!(warm_fuel.fuel_remaining, ref_fuel.fuel_remaining);

        // 2) Verify reused context reset after output and memory allocation
        let io_entry = cache
            .prepare_artifact_word_function_with_poll(&artifact, "io_mem")
            .unwrap();
        let io_res = cache
            .execute_prepared_word(&io_entry, &[77], 0, 0, &empty, 0, Some(100))
            .unwrap();
        assert_eq!(io_res.value, 77);
        assert_eq!(io_res.output_len, 1);
        assert_eq!(io_res.live_slots, 1);
        assert_eq!(cache.last_output(), &[65]);
        assert_eq!(cache.last_memory_snapshot().active_objects(), 1);

        let clean_res = cache
            .execute_prepared_word(&acc_poll, &[10], 0, 0, &empty, 0, Some(100))
            .unwrap();
        assert_eq!(clean_res.value, 13);
        assert_eq!(clean_res.output_len, 0);
        assert_eq!(clean_res.live_slots, 0);
        assert!(cache.last_output().is_empty());
        assert_eq!(cache.last_memory_snapshot().active_objects(), 0);

        // 3) Verify existing handle invalidation on clear / clear_dynamic
        assert_eq!(cache.clear_dynamic(), 0);
        let still_valid = cache
            .execute_prepared_word(&acc_poll, &[10], 0, 0, &empty, 0, Some(100))
            .unwrap();
        assert_eq!(still_valid.value, 13);

        let dyn_poll = cache
            .prepare_artifact_dynamic_word_function_with_poll(&artifact, "dyn_add")
            .unwrap();
        let dyn_res = cache
            .execute_prepared_word(&dyn_poll, &[10], 0, 0, &empty, 0, Some(100))
            .unwrap();
        assert_eq!(dyn_res.value, 12);
        assert_eq!(cache.clear_dynamic(), 1);
        let stale_after_dyn = cache
            .execute_prepared_word(&dyn_poll, &[10], 0, 0, &empty, 0, Some(100))
            .unwrap_err();
        assert_eq!(stale_after_dyn.code, "E7001");

        let acc_poll2 = cache
            .prepare_artifact_word_function_with_poll(&artifact, "acc")
            .unwrap();
        cache.clear();
        let stale_after_clear = cache
            .execute_prepared_word(&acc_poll2, &[10], 0, 0, &empty, 0, Some(100))
            .unwrap_err();
        assert_eq!(stale_after_clear.code, "E7001");
    }
}
