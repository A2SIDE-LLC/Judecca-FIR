use std::{
    collections::BTreeMap,
    fmt::Write as _,
    fs,
    path::{Path, PathBuf},
    time::Instant,
};

use judecca::{
    compile_path, run_bytecode_with_memory, serialize_bytecode, BytecodeProgram, JudeccaError,
    TraceLevel, ValueType, Word, DEFAULT_FUEL,
};
use judecca::{
    memory::{RegionId, RegionSnapshot},
    native_engine::{
        NativeCacheIdentity, NativeCodeCache, NativeFunctionResult, NativeProgramArtifact,
        NativeScalarFunctionResult,
    },
    optimizer::{optimize_program_with_profile, OptimizationProfile},
};

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
use judecca::native_engine::{
    execute_program_main_with_fuel_profile, execute_scalar_function_with_fuel_profile,
    execute_word_function_with_fuel_profile,
};

#[derive(Clone, Debug)]
enum JsonValue {
    Null,
    Bool,
    Number(u128),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            position: 0,
        }
    }

    fn parse(mut self) -> Result<JsonValue, JudeccaError> {
        let value = self.value()?;
        self.whitespace();
        if self.position != self.bytes.len() {
            return Err(manifest_error("trailing JSON tokens after manifest"));
        }
        Ok(value)
    }

    fn value(&mut self) -> Result<JsonValue, JudeccaError> {
        self.whitespace();
        let byte = self
            .bytes
            .get(self.position)
            .copied()
            .ok_or_else(|| manifest_error("empty manifest value"))?;
        match byte {
            b'n' => {
                self.literal(b"null")?;
                Ok(JsonValue::Null)
            }
            b't' => {
                self.literal(b"true")?;
                Ok(JsonValue::Bool)
            }
            b'f' => {
                self.literal(b"false")?;
                Ok(JsonValue::Bool)
            }
            b'"' => Ok(JsonValue::String(self.string()?)),
            b'[' => self.array(),
            b'{' => self.object(),
            b'0'..=b'9' => Ok(JsonValue::Number(self.number()?)),
            _ => Err(manifest_error("unsupported JSON value")),
        }
    }

    fn whitespace(&mut self) {
        while self
            .bytes
            .get(self.position)
            .is_some_and(|byte| matches!(byte, b' ' | b'\n' | b'\r' | b'\t'))
        {
            self.position += 1;
        }
    }

    fn literal(&mut self, literal: &[u8]) -> Result<(), JudeccaError> {
        let end = self
            .position
            .checked_add(literal.len())
            .ok_or_else(|| manifest_error("manifest offset overflow"))?;
        if self.bytes.get(self.position..end) != Some(literal) {
            return Err(manifest_error("invalid JSON literal"));
        }
        self.position = end;
        Ok(())
    }

    fn string(&mut self) -> Result<String, JudeccaError> {
        if self.bytes.get(self.position) != Some(&b'"') {
            return Err(manifest_error("expected JSON string"));
        }
        self.position += 1;
        let mut result = Vec::new();
        loop {
            let byte = self
                .bytes
                .get(self.position)
                .copied()
                .ok_or_else(|| manifest_error("unterminated JSON string"))?;
            self.position += 1;
            match byte {
                b'"' => {
                    return String::from_utf8(result)
                        .map_err(|_| manifest_error("invalid UTF-8 in manifest string"));
                }
                b'\\' => {
                    let escaped = self
                        .bytes
                        .get(self.position)
                        .copied()
                        .ok_or_else(|| manifest_error("unterminated JSON escape sequence"))?;
                    self.position += 1;
                    match escaped {
                        b'"' => result.push(b'"'),
                        b'\\' => result.push(b'\\'),
                        b'/' => result.push(b'/'),
                        b'b' => result.push(8),
                        b'f' => result.push(12),
                        b'n' => result.push(b'\n'),
                        b'r' => result.push(b'\r'),
                        b't' => result.push(b'\t'),
                        b'u' => {
                            let code = self.hex_u16()?;
                            let character = char::from_u32(u32::from(code)).ok_or_else(|| {
                                manifest_error("invalid JSON unicode escape")
                            })?;
                            let mut encoded = [0u8; 4];
                            result
                                .extend_from_slice(character.encode_utf8(&mut encoded).as_bytes());
                        }
                        _ => return Err(manifest_error("unsupported JSON escape sequence")),
                    }
                }
                byte if byte < 0x20 => {
                    return Err(manifest_error("control character in JSON string"));
                }
                byte => result.push(byte),
            }
        }
    }

    fn hex_u16(&mut self) -> Result<u16, JudeccaError> {
        let end = self
            .position
            .checked_add(4)
            .ok_or_else(|| manifest_error("manifest offset overflow"))?;
        let bytes = self
            .bytes
            .get(self.position..end)
            .ok_or_else(|| manifest_error("truncated JSON unicode escape"))?;
        self.position = end;
        let mut value = 0u16;
        for byte in bytes {
            let digit = hex_digit(*byte)?;
            value = value
                .checked_mul(16)
                .and_then(|value| value.checked_add(digit))
                .ok_or_else(|| manifest_error("JSON unicode escape overflow"))?;
        }
        Ok(value)
    }

    fn number(&mut self) -> Result<u128, JudeccaError> {
        let start = self.position;
        while self
            .bytes
            .get(self.position)
            .is_some_and(|byte| byte.is_ascii_digit())
        {
            self.position += 1;
        }
        let text = std::str::from_utf8(
            self.bytes
                .get(start..self.position)
                .ok_or_else(|| manifest_error("invalid JSON number range"))?,
        )
        .map_err(|_| manifest_error("JSON number is not valid UTF-8"))?;
        text.parse::<u128>()
            .map_err(|_| manifest_error("JSON number is too large"))
    }

    fn array(&mut self) -> Result<JsonValue, JudeccaError> {
        self.position += 1;
        let mut values = Vec::new();
        loop {
            self.whitespace();
            if self.bytes.get(self.position) == Some(&b']') {
                self.position += 1;
                return Ok(JsonValue::Array(values));
            }
            values.push(self.value()?);
            self.whitespace();
            match self.bytes.get(self.position).copied() {
                Some(b',') => self.position += 1,
                Some(b']') => {
                    self.position += 1;
                    return Ok(JsonValue::Array(values));
                }
                _ => return Err(manifest_error("expected separator in JSON array")),
            }
        }
    }

    fn object(&mut self) -> Result<JsonValue, JudeccaError> {
        self.position += 1;
        let mut values = BTreeMap::new();
        loop {
            self.whitespace();
            if self.bytes.get(self.position) == Some(&b'}') {
                self.position += 1;
                return Ok(JsonValue::Object(values));
            }
            let key = self.string()?;
            self.whitespace();
            if self.bytes.get(self.position) != Some(&b':') {
                return Err(manifest_error("expected ':' in JSON object"));
            }
            self.position += 1;
            let value = self.value()?;
            if values.insert(key, value).is_some() {
                return Err(manifest_error("duplicate key in manifest object"));
            }
            self.whitespace();
            match self.bytes.get(self.position).copied() {
                Some(b',') => self.position += 1,
                Some(b'}') => {
                    self.position += 1;
                    return Ok(JsonValue::Object(values));
                }
                _ => return Err(manifest_error("expected separator in JSON object")),
            }
        }
    }
}

fn hex_digit(byte: u8) -> Result<u16, JudeccaError> {
    match byte {
        b'0'..=b'9' => Ok(u16::from(byte - b'0')),
        b'a'..=b'f' => Ok(u16::from(byte - b'a' + 10)),
        b'A'..=b'F' => Ok(u16::from(byte - b'A' + 10)),
        _ => Err(manifest_error("non-hex digit in JSON unicode escape")),
    }
}

fn manifest_error(message: impl Into<String>) -> JudeccaError {
    JudeccaError::new("E1001", message.into(), None)
}

fn object<'a>(
    value: &'a JsonValue,
    name: &str,
) -> Result<&'a BTreeMap<String, JsonValue>, JudeccaError> {
    match value {
        JsonValue::Object(value) => Ok(value),
        _ => Err(manifest_error(format!("{name} must be a JSON object"))),
    }
}

fn required<'a>(
    value: &'a BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<&'a JsonValue, JudeccaError> {
    value
        .get(key)
        .ok_or_else(|| manifest_error(format!("manifest requires {key}")))
}

fn optional_string(
    value: &BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<Option<String>, JudeccaError> {
    match value.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::String(value)) => Ok(Some(value.clone())),
        _ => Err(manifest_error(format!("{key} must be a string"))),
    }
}

fn required_string(value: &BTreeMap<String, JsonValue>, key: &str) -> Result<String, JudeccaError> {
    match required(value, key)? {
        JsonValue::String(value) => Ok(value.clone()),
        _ => Err(manifest_error(format!("{key} must be a string"))),
    }
}

fn optional_u64(
    value: &BTreeMap<String, JsonValue>,
    key: &str,
    default: u64,
) -> Result<u64, JudeccaError> {
    match value.get(key) {
        None | Some(JsonValue::Null) => Ok(default),
        Some(JsonValue::Number(value)) => u64::try_from(*value)
            .map_err(|_| manifest_error(format!("{key} exceeds u64 range"))),
        _ => Err(manifest_error(format!("{key} must be a non-negative integer"))),
    }
}

fn required_u64(value: &BTreeMap<String, JsonValue>, key: &str) -> Result<u64, JudeccaError> {
    match required(value, key)? {
        JsonValue::Number(value) => u64::try_from(*value)
            .map_err(|_| manifest_error(format!("{key} exceeds u64 range"))),
        _ => Err(manifest_error(format!("{key} must be a non-negative integer"))),
    }
}

fn array_u64(value: &BTreeMap<String, JsonValue>, key: &str) -> Result<Vec<u64>, JudeccaError> {
    match value.get(key) {
        None | Some(JsonValue::Null) => Ok(Vec::new()),
        Some(JsonValue::Array(values)) => values
            .iter()
            .enumerate()
            .map(|(index, value)| match value {
                JsonValue::Number(value) => u64::try_from(*value)
                    .map_err(|_| manifest_error(format!("{key}[{index}] exceeds u64 range"))),
                _ => Err(manifest_error(format!("{key}[{index}] must be an integer"))),
            })
            .collect(),
        _ => Err(manifest_error(format!("{key} must be an array of integers"))),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Engine {
    Vm,
    Native,
}

#[derive(Clone, Debug)]
struct BenchSpec {
    id: String,
    source_label: String,
    source: PathBuf,
    engine: Engine,
    function: Option<String>,
    arguments: Vec<u64>,
    initial_state: Word,
    fuel: u64,
    profile: OptimizationProfile,
    warmup: u64,
    iterations: u64,
}

fn parse_manifest(path: &Path) -> Result<Vec<BenchSpec>, JudeccaError> {
    let bytes = fs::read(path).map_err(|error| {
        JudeccaError::new("E4002", format!("failed to read manifest: {error}"), None)
    })?;
    let text =
        String::from_utf8(bytes).map_err(|_| manifest_error("manifest is not valid UTF-8"))?;
    let root = JsonParser::new(&text).parse()?;
    let root = object(&root, "manifest")?;
    if required_u64(root, "schema")? != 1 {
        return Err(manifest_error("only bench manifest schema version 1 is supported"));
    }
    let default_warmup = optional_u64(root, "warmup", 2)?;
    let default_iterations = optional_u64(root, "iterations", 10)?;
    validate_counts(default_warmup, default_iterations)?;
    let entries = match required(root, "benchmarks")? {
        JsonValue::Array(entries) => entries,
        _ => return Err(manifest_error("benchmarks must be a JSON array")),
    };
    if entries.is_empty() || entries.len() > 256 {
        return Err(manifest_error("benchmarks count must be within 1..256"));
    }
    let manifest_dir = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut specs = Vec::with_capacity(entries.len());
    for (index, entry) in entries.iter().enumerate() {
        let entry = object(entry, &format!("benchmarks[{index}]"))?;
        let id = required_string(entry, "id")?;
        if id.is_empty() {
            return Err(manifest_error(format!(
                "benchmarks[{index}].id must not be empty"
            )));
        }
        let source_label = required_string(entry, "source")?;
        let source_path = PathBuf::from(&source_label);
        let source = if source_path.exists() {
            source_path
        } else {
            manifest_dir.join(&source_path)
        };
        if !source.is_file() {
            return Err(JudeccaError::new(
                "E4002",
                format!("bench source not found: {}", source.display()),
                None,
            ));
        }
        let engine = match required_string(entry, "engine")?.as_str() {
            "vm" => Engine::Vm,
            "native" => Engine::Native,
            other => {
                return Err(manifest_error(format!(
                    "unsupported bench engine: {other}"
                )))
            }
        };
        let function = optional_string(entry, "function")?;
        let arguments = array_u64(entry, "arguments")?;
        if arguments.len() > 6 {
            return Err(manifest_error("bench native function supports at most 6 arguments"));
        }
        let initial_state = optional_u64(entry, "initial_state", 0)?;
        if initial_state > u64::from(Word::MAX) {
            return Err(manifest_error("bench initial_state must be in 0..255"));
        }
        let fuel = optional_u64(entry, "fuel", DEFAULT_FUEL)?;
        let profile = match optional_string(entry, "profile")?
            .as_deref()
            .unwrap_or("release")
        {
            "debug" => OptimizationProfile::Debug,
            "release" => OptimizationProfile::Release,
            other => {
                return Err(manifest_error(format!(
                    "bench {} profile must be debug or release",
                    other
                )))
            }
        };
        let warmup = optional_u64(entry, "warmup", default_warmup)?;
        let iterations = optional_u64(entry, "iterations", default_iterations)?;
        validate_counts(warmup, iterations)?;
        if engine == Engine::Vm && function.is_some() {
            return Err(manifest_error("VM bench currently supports only source main"));
        }
        if engine == Engine::Vm && !arguments.is_empty() {
            return Err(manifest_error(
                "VM main bench does not accept arguments",
            ));
        }
        specs.push(BenchSpec {
            id,
            source_label,
            source,
            engine,
            function,
            arguments,
            initial_state: initial_state as Word,
            fuel,
            profile,
            warmup,
            iterations,
        });
    }
    Ok(specs)
}

fn validate_counts(warmup: u64, iterations: u64) -> Result<(), JudeccaError> {
    if warmup > 1_000_000 || iterations == 0 || iterations > 1_000_000 {
        return Err(manifest_error(
            "bench warmup must be in 0..1000000 and iterations in 1..1000000",
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Observation {
    output: Vec<u64>,
    return_value: Option<u64>,
    state: Word,
    epoch: u64,
    steps: Option<u64>,
    code_bytes: Option<usize>,
    fuel_remaining: Option<u64>,
}

fn native_error(spec: &BenchSpec, error: JudeccaError) -> JudeccaError {
    JudeccaError::new(
        "E8001",
        format!("bench {} native execution failed: {}", spec.id, error),
        None,
    )
}

#[derive(Clone, Copy, Debug, Default)]
struct BenchCacheStats {
    hits: u64,
    misses: u64,
    entries: usize,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
struct NativeBenchState {
    cache: NativeCodeCache,
    artifact: NativeProgramArtifact,
    main_index: Option<usize>,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl NativeBenchState {
    fn new(spec: &BenchSpec, program: &BytecodeProgram) -> Result<Self, JudeccaError> {
        if let Some(function_name) = &spec.function {
            Ok(Self {
                cache: NativeCodeCache::new(64 * 1024 * 1024),
                artifact: NativeProgramArtifact::prepare_for_entry_with_profile(
                    program,
                    function_name,
                    spec.profile,
                )?,
                main_index: None,
            })
        } else {
            let (artifact, main_index) =
                NativeProgramArtifact::prepare_main_with_profile(program, spec.profile)?;
            Ok(Self {
                cache: NativeCodeCache::new(64 * 1024 * 1024),
                artifact,
                main_index: Some(main_index),
            })
        }
    }

    fn stats(&self) -> BenchCacheStats {
        let stats = self.cache.stats();
        BenchCacheStats {
            hits: stats.hits,
            misses: stats.misses,
            entries: stats.entries,
        }
    }

    fn cache_identity(&self, word_width: u8) -> NativeCacheIdentity {
        self.cache.identity(word_width)
    }

    fn scalar(
        &mut self,
        program: &BytecodeProgram,
        name: &str,
        arguments: &[u64],
        state: Word,
        fuel: u64,
        profile: OptimizationProfile,
    ) -> Result<NativeScalarFunctionResult, JudeccaError> {
        let index = self
            .artifact
            .program()
            .functions
            .iter()
            .position(|function| function.name == name)
            .ok_or_else(|| manifest_error(format!("bench function not found: {name}")))?;
        let function = self.artifact.program().functions[index].clone();
        let memory = RegionSnapshot::empty(RegionId(0));
        if function.dynamic {
            self.cache
                .execute_artifact_dynamic_scalar_function_with_fuel(
                    &self.artifact,
                    name,
                    arguments,
                    state,
                    0,
                    &memory,
                    fuel,
                )
        } else {
            self.cache.execute_artifact_scalar_function_with_fuel(
                &self.artifact,
                name,
                arguments,
                state,
                0,
                &memory,
                fuel,
            )
        }
        .map_err(|error| {
            let _ = (program, index, profile);
            error
        })
    }

    fn word(
        &mut self,
        program: &BytecodeProgram,
        name: &str,
        arguments: &[Word],
        state: Word,
        fuel: u64,
        profile: OptimizationProfile,
    ) -> Result<NativeFunctionResult, JudeccaError> {
        let index = self
            .artifact
            .program()
            .functions
            .iter()
            .position(|function| function.name == name)
            .ok_or_else(|| manifest_error(format!("bench function not found: {name}")))?;
        let function = self.artifact.program().functions[index].clone();
        let memory = RegionSnapshot::empty(RegionId(0));
        if function.dynamic {
            self.cache.execute_artifact_dynamic_word_function_with_fuel(
                &self.artifact,
                name,
                arguments,
                state,
                0,
                &memory,
                fuel,
            )
        } else {
            self.cache.execute_artifact_word_function_with_fuel(
                &self.artifact,
                name,
                arguments,
                state,
                0,
                &memory,
                fuel,
            )
        }
        .map_err(|error| {
            let _ = (program, index, profile);
            error
        })
    }

    fn main(
        &mut self,
        program: &BytecodeProgram,
        state: Word,
        fuel: u64,
        profile: OptimizationProfile,
    ) -> Result<NativeFunctionResult, JudeccaError> {
        let memory = RegionSnapshot::empty(RegionId(0));
        self.cache
            .execute_artifact_word_function_index_with_fuel_main(
                &self.artifact,
                self.main_index
                    .ok_or_else(|| manifest_error("bench main entry is missing"))?,
                &[],
                state,
                0,
                &memory,
                fuel,
            )
            .map_err(|error| {
                let _ = (program, profile);
                error
            })
    }
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
struct NativeBenchState;

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
impl NativeBenchState {
    fn new(_spec: &BenchSpec, _program: &BytecodeProgram) -> Result<Self, JudeccaError> {
        Ok(Self)
    }

    fn stats(&self) -> BenchCacheStats {
        BenchCacheStats::default()
    }

    fn cache_identity(&self, word_width: u8) -> NativeCacheIdentity {
        NativeCodeCache::new(0).identity(word_width)
    }

    fn scalar(
        &mut self,
        program: &BytecodeProgram,
        name: &str,
        arguments: &[u64],
        state: Word,
        fuel: u64,
        profile: OptimizationProfile,
    ) -> Result<NativeScalarFunctionResult, JudeccaError> {
        execute_scalar_function_with_fuel_profile(
            program,
            name,
            arguments,
            state,
            0,
            &RegionSnapshot::empty(RegionId(0)),
            fuel,
            profile,
        )
    }

    fn word(
        &mut self,
        program: &BytecodeProgram,
        name: &str,
        arguments: &[Word],
        state: Word,
        fuel: u64,
    ) -> Result<NativeFunctionResult, JudeccaError> {
        execute_word_function_with_fuel_profile(
            program,
            name,
            arguments,
            state,
            0,
            &RegionSnapshot::empty(RegionId(0)),
            fuel,
            profile,
        )
    }

    fn main(
        &mut self,
        program: &BytecodeProgram,
        state: Word,
        fuel: u64,
    ) -> Result<NativeFunctionResult, JudeccaError> {
        execute_program_main_with_fuel_profile(
            program,
            state,
            0,
            &RegionSnapshot::empty(RegionId(0)),
            fuel,
            profile,
        )
    }
}

fn run_one(
    spec: &BenchSpec,
    program: &BytecodeProgram,
    native: &mut NativeBenchState,
) -> Result<Observation, JudeccaError> {
    let memory = RegionSnapshot::empty(RegionId(0));
    match spec.engine {
        Engine::Vm => {
            let run = run_bytecode_with_memory(
                program,
                spec.initial_state,
                0,
                spec.fuel,
                TraceLevel::Off,
                &memory,
            );
            if let Some(error) = run.error {
                return Err(JudeccaError::new(
                    "E8001",
                    format!("bench {} VM execution failed: {}", spec.id, error),
                    None,
                ));
            }
            Ok(Observation {
                output: run.output.into_iter().map(u64::from).collect(),
                return_value: None,
                state: run.state,
                epoch: run.epoch,
                steps: Some(run.steps),
                code_bytes: None,
                fuel_remaining: Some(run.fuel_budget.saturating_sub(run.steps)),
            })
        }
        Engine::Native => {
            if let Some(function_name) = &spec.function {
                let function = program
                    .functions
                    .iter()
                    .find(|function| function.name == *function_name)
                    .ok_or_else(|| {
                        manifest_error(format!(
                            "bench {} function not found: {function_name}",
                            spec.id
                        ))
                    })?;
                if spec.arguments.len() != function.params.len() {
                    return Err(manifest_error(format!(
                        "bench {} argument count mismatch: expected={} actual={}",
                        spec.id,
                        function.params.len(),
                        spec.arguments.len()
                    )));
                }
                for (argument, ty) in spec.arguments.iter().copied().zip(&function.params) {
                    let maximum = match ty {
                        ValueType::Word => u64::from(Word::MAX),
                        ValueType::Bool => 1,
                        ValueType::U16 => u64::from(u16::MAX),
                        ValueType::U32 => u64::from(u32::MAX),
                        ValueType::U64 => u64::MAX,
                        _ => {
                            return Err(manifest_error(format!(
                                "bench {} uses a non-native-scalar function type",
                                spec.id
                            )))
                        }
                    };
                    if argument > maximum {
                        return Err(manifest_error(format!(
                            "bench {} argument exceeds type range: max={maximum}",
                            spec.id
                        )));
                    }
                }
                let wide = function
                    .params
                    .iter()
                    .chain(&function.returns)
                    .any(|ty| matches!(ty, ValueType::U16 | ValueType::U32 | ValueType::U64));
                if wide {
                    let result = native
                        .scalar(
                            program,
                            function_name,
                            &spec.arguments,
                            spec.initial_state,
                            spec.fuel,
                            spec.profile,
                        )
                        .map_err(|error| native_error(spec, error))?;
                    Ok(Observation {
                        output: result.output.into_iter().map(u64::from).collect(),
                        return_value: Some(result.value),
                        state: result.state,
                        epoch: result.epoch,
                        steps: None,
                        code_bytes: Some(result.code_bytes),
                        fuel_remaining: Some(result.fuel_remaining),
                    })
                } else {
                    let word_arguments = spec
                        .arguments
                        .iter()
                        .copied()
                        .map(|value| value as Word)
                        .collect::<Vec<_>>();
                    let result = native
                        .word(
                            program,
                            function_name,
                            &word_arguments,
                            spec.initial_state,
                            spec.fuel,
                            spec.profile,
                        )
                        .map_err(|error| native_error(spec, error))?;
                    Ok(Observation {
                        output: result.output.into_iter().map(u64::from).collect(),
                        return_value: Some(u64::from(result.value)),
                        state: result.state,
                        epoch: result.epoch,
                        steps: None,
                        code_bytes: Some(result.code_bytes),
                        fuel_remaining: Some(result.fuel_remaining),
                    })
                }
            } else {
                if !spec.arguments.is_empty() {
                    return Err(manifest_error(format!(
                        "bench {} main does not accept arguments",
                        spec.id
                    )));
                }
                let result = native
                    .main(program, spec.initial_state, spec.fuel, spec.profile)
                    .map_err(|error| native_error(spec, error))?;
                Ok(Observation {
                    output: result.output.into_iter().map(u64::from).collect(),
                    return_value: None,
                    state: result.state,
                    epoch: result.epoch,
                    steps: None,
                    code_bytes: Some(result.code_bytes),
                    fuel_remaining: Some(result.fuel_remaining),
                })
            }
        }
    }
}

#[derive(Debug)]
struct BenchResult {
    spec: BenchSpec,
    compile_ns: u128,
    artifact_bytes: usize,
    elapsed_ns: Vec<u128>,
    cache_hits: u64,
    cache_misses: u64,
    cache_entries: usize,
    cache_identity: Option<NativeCacheIdentity>,
    observation: Observation,
}

fn percentile_95(values: &[u128]) -> u128 {
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let rank = ((sorted.len() * 95).saturating_add(99) / 100).saturating_sub(1);
    sorted[rank.min(sorted.len() - 1)]
}

fn median(values: &[u128]) -> u128 {
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    sorted[sorted.len() / 2]
}

fn run_benchmarks(specs: Vec<BenchSpec>) -> Result<Vec<BenchResult>, JudeccaError> {
    let mut results = Vec::with_capacity(specs.len());
    for spec in specs {
        let compile_start = Instant::now();
        let source_program = compile_path(&spec.source)?;
        let (program, _) = optimize_program_with_profile(&source_program, spec.profile)?;
        let compile_ns = compile_start.elapsed().as_nanos();
        let artifact_bytes = serialize_bytecode(&program)?.len();
        let mut native = NativeBenchState::new(&spec, &program)?;
        let cache_identity = if spec.engine == Engine::Native {
            Some(native.cache_identity(program.word_width))
        } else {
            None
        };
        for _ in 0..spec.warmup {
            run_one(&spec, &program, &mut native)?;
        }
        let mut elapsed_ns = Vec::with_capacity(spec.iterations as usize);
        let mut observation = None;
        for _ in 0..spec.iterations {
            let start = Instant::now();
            let current = run_one(&spec, &program, &mut native)?;
            let elapsed = start.elapsed().as_nanos();
            if let Some(expected) = &observation {
                if expected != &current {
                    return Err(JudeccaError::new(
                        "E8001",
                        format!("bench {} is not deterministic across iterations", spec.id),
                        None,
                    ));
                }
            } else {
                observation = Some(current);
            }
            elapsed_ns.push(elapsed);
        }
        let cache_stats = native.stats();
        results.push(BenchResult {
            spec,
            compile_ns,
            artifact_bytes,
            elapsed_ns,
            cache_hits: cache_stats.hits,
            cache_misses: cache_stats.misses,
            cache_entries: cache_stats.entries,
            cache_identity,
            observation: observation.expect("iterations is nonzero"),
        });
    }
    Ok(results)
}

fn json_string(value: &str) -> String {
    let mut result = String::with_capacity(value.len() + 2);
    result.push('"');
    for character in value.chars() {
        match character {
            '"' => result.push_str("\\\""),
            '\\' => result.push_str("\\\\"),
            '\n' => result.push_str("\\n"),
            '\r' => result.push_str("\\r"),
            '\t' => result.push_str("\\t"),
            character if character.is_control() => {
                let _ = write!(result, "\\u{:04x}", character as u32);
            }
            character => result.push(character),
        }
    }
    result.push('"');
    result
}

fn json_u64_array(values: &[u64]) -> String {
    let mut result = String::from("[");
    for (index, value) in values.iter().enumerate() {
        if index > 0 {
            result.push(',');
        }
        result.push_str(&value.to_string());
    }
    result.push(']');
    result
}

fn cache_identity_json(identity: NativeCacheIdentity) -> String {
    format!(
        "{{\"language_version\":{},\"bytecode_version\":{},\"ir_version\":{},\"word_width\":{},\"runtime_abi_version\":{},\"backend_build_id\":{},\"cpu_features\":{}}}",
        json_string(identity.language_version),
        identity.bytecode_version,
        identity.ir_version,
        identity.word_width,
        identity.runtime_abi_version,
        identity.backend_build_id,
        identity.cpu_features
    )
}

fn json_u128_array(values: &[u128]) -> String {
    let mut result = String::from("[");
    for (index, value) in values.iter().enumerate() {
        if index > 0 {
            result.push(',');
        }
        result.push_str(&value.to_string());
    }
    result.push(']');
    result
}

fn write_report(path: &Path, manifest: &Path, results: &[BenchResult]) -> Result<(), JudeccaError> {
    let mut report = String::from("{\n  \"schema\": 1,\n  \"language_version\": ");
    report.push_str(&json_string(judecca::LANGUAGE_VERSION));
    report.push_str(",\n  \"manifest\": ");
    report.push_str(&json_string(&manifest.display().to_string()));
    report.push_str(",\n  \"results\": [\n");
    for (index, result) in results.iter().enumerate() {
        if index > 0 {
            report.push_str(",\n");
        }
        let spec = &result.spec;
        let engine = match spec.engine {
            Engine::Vm => "vm",
            Engine::Native => "native",
        };
        report.push_str("    {\n");
        report.push_str("      \"id\": ");
        report.push_str(&json_string(&spec.id));
        report.push_str(",\n      \"source\": ");
        report.push_str(&json_string(&spec.source_label));
        report.push_str(",\n      \"engine\": ");
        report.push_str(&json_string(engine));
        report.push_str(",\n      \"warmup\": ");
        report.push_str(&spec.warmup.to_string());
        report.push_str(",\n      \"iterations\": ");
        report.push_str(&spec.iterations.to_string());
        report.push_str(",\n      \"compile_ns\": ");
        report.push_str(&result.compile_ns.to_string());
        report.push_str(",\n      \"artifact_bytes\": ");
        report.push_str(&result.artifact_bytes.to_string());
        report.push_str(",\n      \"cache_hits\": ");
        report.push_str(&result.cache_hits.to_string());
        report.push_str(",\n      \"cache_misses\": ");
        report.push_str(&result.cache_misses.to_string());
        report.push_str(",\n      \"cache_entries\": ");
        report.push_str(&result.cache_entries.to_string());
        report.push_str(",\n      \"cache_identity\": ");
        match result.cache_identity {
            Some(identity) => report.push_str(&cache_identity_json(identity)),
            None => report.push_str("null"),
        }
        report.push_str(",\n      \"elapsed_ns\": ");
        report.push_str(&json_u128_array(&result.elapsed_ns));
        report.push_str(",\n      \"median_ns\": ");
        report.push_str(&median(&result.elapsed_ns).to_string());
        report.push_str(",\n      \"p95_ns\": ");
        report.push_str(&percentile_95(&result.elapsed_ns).to_string());
        report.push_str(",\n      \"arguments\": ");
        report.push_str(&json_u64_array(&spec.arguments));
        report.push_str(",\n      \"initial_state\": ");
        report.push_str(&u64::from(spec.initial_state).to_string());
        report.push_str(",\n      \"fuel\": ");
        report.push_str(&spec.fuel.to_string());
        report.push_str(",\n      \"profile\": ");
        report.push_str(&json_string(spec.profile.name()));
        report.push_str(",\n      \"observation\": {\n        \"output\": ");
        report.push_str(&json_u64_array(&result.observation.output));
        report.push_str(",\n        \"return_value\": ");
        match result.observation.return_value {
            Some(value) => report.push_str(&value.to_string()),
            None => report.push_str("null"),
        }
        report.push_str(",\n        \"state\": ");
        report.push_str(&u64::from(result.observation.state).to_string());
        report.push_str(",\n        \"epoch\": ");
        report.push_str(&result.observation.epoch.to_string());
        report.push_str(",\n        \"steps\": ");
        match result.observation.steps {
            Some(value) => report.push_str(&value.to_string()),
            None => report.push_str("null"),
        }
        report.push_str(",\n        \"code_bytes\": ");
        match result.observation.code_bytes {
            Some(value) => report.push_str(&value.to_string()),
            None => report.push_str("null"),
        }
        report.push_str(",\n        \"fuel_remaining\": ");
        match result.observation.fuel_remaining {
            Some(value) => report.push_str(&value.to_string()),
            None => report.push_str("null"),
        }
        report.push_str("\n      }\n    }");
    }
    report.push_str("\n  ]\n}\n");
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)
            .map_err(|error| JudeccaError::new("E4002", error.to_string(), None))?;
    }
    fs::write(path, report).map_err(|error| {
        JudeccaError::new("E4002", format!("failed to write bench report: {error}"), None)
    })
}

pub fn run(manifest_path: &Path, output_path: &Path) -> Result<(), JudeccaError> {
    let specs = parse_manifest(manifest_path)?;
    let results = run_benchmarks(specs)?;
    write_report(output_path, manifest_path, &results)?;
    println!(
        "BENCH OK results={} report={}",
        results.len(),
        output_path.display()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bench_manifest_parser_accepts_million_sample_dynamic_budget() {
        let manifest = r#"{
            "schema": 1,
            "warmup": 5,
            "iterations": 1000000,
            "benchmarks": [{
                "id": "warm-dynamic",
                "source": "examples/native_dynamic.jud",
                "engine": "native",
                "function": "step",
                "arguments": [4]
            }]
        }"#;
        let root = JsonParser::new(manifest).parse().unwrap();
        let object = object(&root, "manifest").unwrap();
        assert_eq!(required_u64(object, "iterations").unwrap(), 1_000_000);
        assert!(optional_u64(object, "iterations", 0).unwrap() <= 1_000_000);
        validate_counts(5, 1_000_000).unwrap();
    }

    #[test]
    fn bench_manifest_parser_accepts_repeated_and_local_fields() {
        let manifest = r#"{
            "schema": 1,
            "warmup": 0,
            "iterations": 2,
            "benchmarks": [{
                "id": "raw",
                "source": "examples/raw.jud",
                "engine": "vm",
                "initial_state": 7,
                "fuel": 100
            }]
        }"#;
        let root = JsonParser::new(manifest).parse().unwrap();
        let object = object(&root, "manifest").unwrap();
        assert_eq!(required_u64(object, "schema").unwrap(), 1);
        assert_eq!(optional_u64(object, "iterations", 0).unwrap(), 2);
    }
}
