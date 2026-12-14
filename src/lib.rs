use std::{
    collections::{HashMap, HashSet},
    fmt,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    rc::Rc,
};

pub const LANGUAGE_VERSION: &str = "0.3.0-dev";
pub const BYTECODE_VERSION: u16 = 16;
pub const DEFAULT_FUEL: u64 = 1_000_000;
// 0.3-dev uses explicit heap execution-frame stacks in both the VM and the independent
// oracle; the portable language call-depth cap is 256.
pub const MAX_CALL_DEPTH: usize = 256;
pub const MAX_STACK: usize = 65_536;
pub const MAX_OUTPUT: usize = 1 << 20;
pub const MAX_TRACE: usize = 256 << 20;
pub const MAX_LOGICAL_HEAP: usize = 64 << 20;
pub const MAX_RECORD_FIELDS: usize = 8;
pub const MAX_DYNAMIC_NODES: usize = 4_096;
// System V x86-64 exposes six integer argument registers to the in-process
// native lowering used by dynamic static-helper calls.
pub const MAX_DYNAMIC_STATIC_HELPER_ARGS: usize = 6;

pub mod codegen_x86_64;
pub mod memory;
pub mod native_engine;
pub mod native_runtime;
pub mod object_x86_64;
pub mod optimizer;
pub mod fir_forge;
pub mod fir_shield;
pub mod fir_stdlib;
pub mod surface;

pub type Word = u8;

use memory::{
    deserialize_snapshot, serialize_snapshot, LogicalHandle, RegionId, RegionSnapshot, RegionStore,
    TypedHandle, DEFAULT_MAX_OBJECTS,
};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Span {
    pub start: usize,
    pub end: usize,
    pub line: usize,
    pub column: usize,
}

impl Span {
    fn new(start: usize, end: usize, line: usize, column: usize) -> Self {
        Self {
            start,
            end,
            line,
            column,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JudeccaError {
    pub code: String,
    pub message: String,
    pub span: Option<Span>,
}

impl JudeccaError {
    pub fn new(code: impl Into<String>, message: impl Into<String>, span: Option<Span>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            span,
        }
    }

    fn at(code: &str, message: impl Into<String>, span: &Span) -> Self {
        Self::new(code, message, Some(span.clone()))
    }
}

impl fmt::Display for JudeccaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(span) = &self.span {
            write!(
                f,
                "{} at {}:{}: {}",
                self.code, span.line, span.column, self.message
            )
        } else {
            write!(f, "{}: {}", self.code, self.message)
        }
    }
}

impl std::error::Error for JudeccaError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ValueType {
    Word,
    Bool,
    Bytes,
    Utf8,
    Array,
    U16,
    U32,
    U64,
    ArrayU16,
    ArrayU32,
    ArrayU64,
    Result,
    Record(u16),
    Void,
}

impl ValueType {
    fn name(self) -> &'static str {
        match self {
            Self::Word => "word",
            Self::Bool => "bool",
            Self::Bytes => "bytes",
            Self::Utf8 => "utf8",
            Self::Array => "array",
            Self::U16 => "u16",
            Self::U32 => "u32",
            Self::U64 => "u64",
            Self::ArrayU16 => "array_u16",
            Self::ArrayU32 => "array_u32",
            Self::ArrayU64 => "array_u64",
            Self::Result => "result",
            Self::Record(_) => "record",
            Self::Void => "void",
        }
    }

    fn tag(self) -> u8 {
        match self {
            Self::Word => 0,
            Self::Bool => 1,
            Self::Bytes => 2,
            Self::Utf8 => 3,
            Self::Array => 5,
            Self::Void => 4,
            Self::U16 => 6,
            Self::U32 => 7,
            Self::U64 => 8,
            Self::ArrayU16 => 9,
            Self::ArrayU32 => 10,
            Self::ArrayU64 => 11,
            Self::Result => 12,
            Self::Record(_) => 13,
        }
    }

    fn from_tag(tag: u8) -> Result<Self, JudeccaError> {
        match tag {
            0 => Ok(Self::Word),
            1 => Ok(Self::Bool),
            2 => Ok(Self::Bytes),
            3 => Ok(Self::Utf8),
            4 => Ok(Self::Void),
            5 => Ok(Self::Array),
            6 => Ok(Self::U16),
            7 => Ok(Self::U32),
            8 => Ok(Self::U64),
            9 => Ok(Self::ArrayU16),
            10 => Ok(Self::ArrayU32),
            11 => Ok(Self::ArrayU64),
            12 => Ok(Self::Result),
            13 => Ok(Self::Record(0)),
            _ => Err(JudeccaError::new("E5001", "unknown type tag", None)),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Word(Word),
    Bool(bool),
    Bytes(LogicalHandle),
    Utf8(LogicalHandle),
    Array(LogicalHandle),
    U16(u16),
    U32(u32),
    U64(u64),
    ArrayU16(LogicalHandle),
    ArrayU32(LogicalHandle),
    ArrayU64(LogicalHandle),
    Result {
        ok: bool,
        value: Word,
    },
    Record {
        schema: u16,
        fields: [Word; MAX_RECORD_FIELDS],
        len: u8,
    },
}

impl Value {
    fn ty(&self) -> ValueType {
        match self {
            Self::Word(_) => ValueType::Word,
            Self::Bool(_) => ValueType::Bool,
            Self::Bytes(_) => ValueType::Bytes,
            Self::Utf8(_) => ValueType::Utf8,
            Self::Array(_) => ValueType::Array,
            Self::U16(_) => ValueType::U16,
            Self::U32(_) => ValueType::U32,
            Self::U64(_) => ValueType::U64,
            Self::ArrayU16(_) => ValueType::ArrayU16,
            Self::ArrayU32(_) => ValueType::ArrayU32,
            Self::ArrayU64(_) => ValueType::ArrayU64,
            Self::Result { .. } => ValueType::Result,
            Self::Record { schema, .. } => ValueType::Record(*schema),
        }
    }
}

fn record_value(schema: u16, fields: &[Word]) -> Value {
    debug_assert!(!fields.is_empty() && fields.len() <= MAX_RECORD_FIELDS);
    let mut storage = [0; MAX_RECORD_FIELDS];
    storage[..fields.len()].copy_from_slice(fields);
    Value::Record {
        schema,
        fields: storage,
        len: fields.len() as u8,
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Effects(pub u32);

impl Effects {
    pub const NONE: Self = Self(0);
    pub const CTX_READ: Self = Self(1 << 0);
    pub const CTX_ADVANCE: Self = Self(1 << 1);
    pub const MEM_READ: Self = Self(1 << 2);
    pub const MEM_WRITE: Self = Self(1 << 3);
    pub const ALLOC: Self = Self(1 << 4);
    pub const FREE: Self = Self(1 << 5);
    pub const CODE_READ: Self = Self(1 << 6);
    pub const CODE_BUILD: Self = Self(1 << 7);
    pub const CODE_ACTIVATE: Self = Self(1 << 8);
    pub const IO: Self = Self(1 << 9);
    pub const MAY_TRAP: Self = Self(1 << 10);
    pub const MAY_DIVERGE: Self = Self(1 << 11);
    pub const OPENS_SNAPSHOT: Self = Self(1 << 12);
    pub const KNOWN: Self = Self((1 << 13) - 1);

    fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    fn intersects(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    fn is_known(self) -> bool {
        self.0 & !Self::KNOWN.0 == 0
    }

    fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl std::ops::BitOr for Effects {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        self.union(rhs)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FunctionSig {
    pub name: String,
    pub params: Vec<ValueType>,
    pub returns: Vec<ValueType>,
    pub effects: Effects,
    pub opens_snapshot: bool,
    pub dynamic: bool,
}

#[derive(Clone, Debug)]
pub struct Program {
    pub word_width: u8,
    pub imports: Vec<ImportDecl>,
    pub records: Vec<RecordDecl>,
    pub functions: Vec<Function>,
    pub body: Vec<Stmt>,
}

#[derive(Clone, Debug)]
pub struct ImportDecl {
    pub name: String,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordDecl {
    pub name: String,
    pub fields: Vec<RecordField>,
    pub span: Span,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordField {
    pub name: String,
    pub ty: ValueType,
    pub span: Span,
}

#[derive(Clone, Debug)]
pub struct Function {
    pub name: String,
    pub params: Vec<Param>,
    pub return_type: Option<ValueType>,
    pub dynamic: bool,
    pub body: Vec<Stmt>,
    pub span: Span,
}

#[derive(Clone, Debug)]
pub struct Param {
    pub name: String,
    pub ty: ValueType,
    pub span: Span,
}

#[derive(Clone, Debug)]
pub enum Stmt {
    Literal {
        value: Value,
        span: Span,
    },
    Ident {
        name: String,
        span: Span,
    },
    Op {
        op: String,
        span: Span,
    },
    Call {
        name: String,
        span: Span,
    },
    Local {
        name: String,
        init: Vec<Stmt>,
        span: Span,
    },
    Store {
        name: String,
        span: Span,
    },
    Snapshot {
        body: Vec<Stmt>,
        span: Span,
    },
    Branch {
        then_body: Vec<Stmt>,
        else_body: Vec<Stmt>,
        span: Span,
    },
    Repeat {
        count: u64,
        body: Vec<Stmt>,
        span: Span,
    },
    HostCall {
        id: u8,
        argc: u8,
        span: Span,
    },
}

impl Stmt {
    fn span(&self) -> &Span {
        match self {
            Self::Literal { span, .. }
            | Self::Ident { span, .. }
            | Self::Op { span, .. }
            | Self::Call { span, .. }
            | Self::Local { span, .. }
            | Self::Store { span, .. }
            | Self::Snapshot { span, .. }
            | Self::Branch { span, .. }
            | Self::Repeat { span, .. }
            | Self::HostCall { span, .. } => span,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum TokenKind {
    DirectiveU8,
    DirectiveU64,
    HostCall(u8, u8),
    Number(u64),
    Bool(bool),
    Ident(String),
    Colon,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Semicolon,
    Arrow,
    Question,
    Hash,
    At,
    Operator(String),
    Eof,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Token {
    pub kind: TokenKind,
    pub span: Span,
}

fn is_ident_continue(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn is_delimiter(byte: Option<u8>) -> bool {
    byte.map(|b| !is_ident_continue(b)).unwrap_or(true)
}

pub fn lex(source: &str) -> Result<Vec<Token>, JudeccaError> {
    let bytes = source.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0;
    let mut line = 1;
    let mut column = 1;

    while i < bytes.len() {
        let byte = bytes[i];
        if byte == b' ' || byte == b'\t' || byte == b'\x0b' || byte == b'\x0c' {
            i += 1;
            column += 1;
            continue;
        }
        if byte == b'\n' {
            i += 1;
            line += 1;
            column = 1;
            continue;
        }
        if byte == b'\r' {
            i += 1;
            if i < bytes.len() && bytes[i] == b'\n' {
                i += 1;
            }
            line += 1;
            column = 1;
            continue;
        }
        if byte == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            column += 2;
            while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
                column += 1;
            }
            continue;
        }

        let start = i;
        let start_line = line;
        let start_column = column;
        let token = match byte {
            b'%' if source[i..].starts_with("%u8") && is_delimiter(bytes.get(i + 3).copied()) => {
                i += 3;
                column += 3;
                TokenKind::DirectiveU8
            }
            b'%' if source[i..].starts_with("%u64") && is_delimiter(bytes.get(i + 4).copied()) => {
                i += 4;
                column += 4;
                TokenKind::DirectiveU64
            }
            b'$' if source[i..].starts_with("$hc<") => {
                i += 4;
                column += 4;
                let id_start = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                    column += 1;
                }
                let id_str = &source[id_start..i];
                if id_str.is_empty() || i >= bytes.len() || bytes[i] != b',' {
                    return Err(JudeccaError::at(
                        "E1001",
                        "invalid hostcall syntax; expected $hc<id,argc>",
                        &Span::new(start, i, start_line, start_column),
                    ));
                }
                i += 1;
                column += 1;
                let argc_start = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                    column += 1;
                }
                let argc_str = &source[argc_start..i];
                if argc_str.is_empty() || i >= bytes.len() || bytes[i] != b'>' {
                    return Err(JudeccaError::at(
                        "E1001",
                        "invalid hostcall syntax; expected $hc<id,argc>",
                        &Span::new(start, i, start_line, start_column),
                    ));
                }
                i += 1;
                column += 1;
                let id: u8 = id_str.parse().map_err(|_| {
                    JudeccaError::at(
                        "E1001",
                        "hostcall id out of u8 range",
                        &Span::new(start, i, start_line, start_column),
                    )
                })?;
                let argc: u8 = argc_str.parse().map_err(|_| {
                    JudeccaError::at(
                        "E1001",
                        "hostcall argc out of u8 range",
                        &Span::new(start, i, start_line, start_column),
                    )
                })?;
                TokenKind::HostCall(id, argc)
            }
            b'%' => {
                i += 1;
                column += 1;
                TokenKind::Operator("%".to_owned())
            }
            b':' => {
                i += 1;
                column += 1;
                TokenKind::Colon
            }
            b'{' => {
                i += 1;
                column += 1;
                TokenKind::LBrace
            }
            b'}' => {
                i += 1;
                column += 1;
                TokenKind::RBrace
            }
            b'[' => {
                i += 1;
                column += 1;
                TokenKind::LBracket
            }
            b']' => {
                i += 1;
                column += 1;
                TokenKind::RBracket
            }
            b';' => {
                i += 1;
                column += 1;
                TokenKind::Semicolon
            }
            b'?' => {
                i += 1;
                column += 1;
                TokenKind::Question
            }
            b'#' => {
                i += 1;
                column += 1;
                TokenKind::Hash
            }
            b'@' => {
                i += 1;
                column += 1;
                TokenKind::At
            }
            b'-' if i + 1 < bytes.len() && bytes[i + 1] == b'>' => {
                i += 2;
                column += 2;
                TokenKind::Arrow
            }
            b'0'..=b'9' => {
                let mut end = i;
                if bytes[end] == b'0'
                    && end + 1 < bytes.len()
                    && (bytes[end + 1] == b'x' || bytes[end + 1] == b'X')
                {
                    end += 2;
                    let digits = end;
                    while end < bytes.len() && bytes[end].is_ascii_hexdigit() {
                        end += 1;
                    }
                    if end == digits {
                        return Err(JudeccaError::at(
                            "E1001",
                            "0x literal has no digits",
                            &Span::new(start, end, start_line, start_column),
                        ));
                    }
                    let text = &source[digits..end];
                    let value = u64::from_str_radix(text, 16).map_err(|_| {
                        JudeccaError::at(
                            "E1001",
                            "integer literal exceeds u64 range",
                            &Span::new(start, end, start_line, start_column),
                        )
                    })?;
                    column += end - i;
                    i = end;
                    TokenKind::Number(value)
                } else {
                    while end < bytes.len() && bytes[end].is_ascii_digit() {
                        end += 1;
                    }
                    let text = &source[i..end];
                    let value = text.parse::<u64>().map_err(|_| {
                        JudeccaError::at(
                            "E1001",
                            "integer literal exceeds u64 range",
                            &Span::new(start, end, start_line, start_column),
                        )
                    })?;
                    column += end - i;
                    i = end;
                    TokenKind::Number(value)
                }
            }
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let mut end = i + 1;
                while end < bytes.len() && is_ident_continue(bytes[end]) {
                    end += 1;
                }
                let text = &source[i..end];
                i = end;
                column += end - start;
                match text {
                    "true" => TokenKind::Bool(true),
                    "false" => TokenKind::Bool(false),
                    _ => TokenKind::Ident(text.to_owned()),
                }
            }
            b'~' => {
                let mut end = i + 1;
                while end < bytes.len() && bytes[end].is_ascii_digit() {
                    end += 1;
                }
                let text = &source[i..end];
                i = end;
                column += end - start;
                TokenKind::Operator(text.to_owned())
            }
            b'<' | b'>' | b'!' | b'=' | b'+' | b'-' | b'*' | b'/' | b'^' | b'&' | b'|' => {
                let two = if i + 1 < bytes.len() && bytes[i + 1].is_ascii() {
                    &source[i..i + 2]
                } else {
                    ""
                };
                let op = if matches!(two, "<<" | ">>" | "<=" | ">=" | "!=") {
                    i += 2;
                    column += 2;
                    two.to_owned()
                } else {
                    i += 1;
                    column += 1;
                    (byte as char).to_string()
                };
                TokenKind::Operator(op)
            }
            _ => {
                let span = Span::new(start, start + 1, start_line, start_column);
                return Err(JudeccaError::at(
                    "E1001",
                    format!("unsupported character {:?}", byte as char),
                    &span,
                ));
            }
        };
        tokens.push(Token {
            kind: token,
            span: Span::new(start, i, start_line, start_column),
        });
    }

    tokens.push(Token {
        kind: TokenKind::Eof,
        span: Span::new(source.len(), source.len(), line, column),
    });
    Ok(tokens)
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    word_width: u8,
    records: Vec<RecordDecl>,
    record_names: HashMap<String, u16>,
}

impl Parser {
    fn new(tokens: Vec<Token>) -> Self {
        Self {
            tokens,
            pos: 0,
            word_width: 8,
            records: Vec::new(),
            record_names: HashMap::new(),
        }
    }

    fn peek(&self) -> &Token {
        &self.tokens[self.pos]
    }

    fn peek_next(&self) -> &Token {
        self.tokens.get(self.pos + 1).unwrap_or(self.peek())
    }

    fn take(&mut self) -> Token {
        let token = self.tokens[self.pos].clone();
        self.pos += 1;
        token
    }

    fn error<T>(
        &self,
        code: &str,
        message: impl Into<String>,
        span: &Span,
    ) -> Result<T, JudeccaError> {
        Err(JudeccaError::at(code, message, span))
    }

    fn expect_simple(&mut self, expected: TokenKind, message: &str) -> Result<Token, JudeccaError> {
        if self.peek().kind == expected {
            Ok(self.take())
        } else {
            self.error("E1001", message, &self.peek().span)
        }
    }

    fn expect_op(&mut self, expected: &str, message: &str) -> Result<Token, JudeccaError> {
        match &self.peek().kind {
            TokenKind::Operator(op) if op == expected => Ok(self.take()),
            _ => self.error("E1001", message, &self.peek().span),
        }
    }

    fn expect_ident(&mut self, message: &str) -> Result<(String, Span), JudeccaError> {
        match self.take().kind {
            TokenKind::Ident(name) => {
                let span = self.tokens[self.pos - 1].span.clone();
                Ok((name, span))
            }
            _ => self.error("E1001", message, &self.tokens[self.pos - 1].span),
        }
    }

    fn is_function_start(&self) -> bool {
        matches!(self.peek().kind, TokenKind::Colon)
            && matches!(self.peek_next().kind, TokenKind::Ident(_))
            && matches!(self.tokens.get(self.pos + 2).map(|t| &t.kind), Some(TokenKind::Operator(op)) if op == "<")
    }

    fn parse_program(&mut self) -> Result<Program, JudeccaError> {
        match self.peek().kind {
            TokenKind::DirectiveU8 => {
                self.take();
                self.word_width = 8;
            }
            TokenKind::DirectiveU64 => {
                self.take();
                self.word_width = 64;
            }
            _ => {
                return self.error(
                    "E1001",
                    "program must start with %u8; or %u64;",
                    &self.peek().span,
                );
            }
        }
        while self.peek().kind == TokenKind::Semicolon {
            self.take();
        }

        let mut imports = Vec::new();
        while matches!(&self.peek().kind, TokenKind::Ident(name) if name == "import") {
            let keyword = self.take();
            let (name, name_span) = self.expect_ident("expected module name after import")?;
            let end = self
                .expect_simple(TokenKind::Semicolon, "expected ; after import declaration")?
                .span
                .end;
            if imports
                .iter()
                .any(|import: &ImportDecl| import.name == name)
            {
                return self.error(
                    "E1001",
                    format!("duplicate import of module {} in the same file", name),
                    &name_span,
                );
            }
            imports.push(ImportDecl {
                name,
                span: Span::new(
                    keyword.span.start,
                    end.max(name_span.end),
                    keyword.span.line,
                    keyword.span.column,
                ),
            });
        }

        while matches!(&self.peek().kind, TokenKind::Ident(name) if name == "record") {
            let record = self.parse_record()?;
            self.records.push(record);
            while self.peek().kind == TokenKind::Semicolon {
                self.take();
            }
        }

        let mut functions = Vec::new();
        while self.is_function_start() {
            functions.push(self.parse_function()?);
            while self.peek().kind == TokenKind::Semicolon {
                self.take();
            }
        }

        if matches!(&self.peek().kind, TokenKind::Ident(name) if name == "import") {
            return self.error(
                "E1001",
                "import declarations must appear before functions at the start of the program",
                &self.peek().span,
            );
        }

        let body = self.parse_sequence_until_eof()?;
        Ok(Program {
            word_width: self.word_width,
            imports,
            records: self.records.clone(),
            functions,
            body,
        })
    }

    fn parse_record(&mut self) -> Result<RecordDecl, JudeccaError> {
        let start = self.expect_ident("expected record declaration")?.1;
        let (name, name_span) = self.expect_ident("expected record name")?;
        if self.record_names.contains_key(&name) {
            return self.error(
                "E2002",
                format!("duplicate record declaration {}", name),
                &name_span,
            );
        }
        let schema = self.records.len().checked_add(1).ok_or_else(|| {
            JudeccaError::at("E6001", "record schema count out of range", &name_span)
        })?;
        if schema > u16::MAX as usize {
            return self.error(
                "E6001",
                "record schema count exceeds bytecode limit",
                &name_span,
            );
        }
        self.expect_simple(TokenKind::LBrace, "expected { for record body")?;
        let mut fields = Vec::new();
        while self.peek().kind != TokenKind::RBrace {
            if self.peek().kind == TokenKind::Eof {
                return self.error(
                    "E1001",
                    "unclosed record body",
                    &self.peek().span,
                );
            }
            let (field_name, field_span) = self.expect_ident("expected record field name")?;
            if fields
                .iter()
                .any(|field: &RecordField| field.name == field_name)
            {
                return self.error(
                    "E2002",
                    format!("duplicate record field {}", field_name),
                    &field_span,
                );
            }
            self.expect_simple(TokenKind::Colon, "expected : after record field")?;
            let ty = self.parse_type()?;
            if ty != ValueType::Word {
                return self.error(
                    "E1001",
                    "0.2-dev record fields only support word",
                    &field_span,
                );
            }
            let field_end = self
                .expect_simple(TokenKind::Semicolon, "expected ; after record field")?
                .span
                .end;
            fields.push(RecordField {
                name: field_name,
                ty,
                span: Span::new(
                    field_span.start,
                    field_end.max(field_span.end),
                    field_span.line,
                    field_span.column,
                ),
            });
            if fields.len() > MAX_RECORD_FIELDS {
                return self.error(
                    "E6001",
                    format!("record can have at most {} fields", MAX_RECORD_FIELDS),
                    &field_span,
                );
            }
        }
        let end = self
            .expect_simple(TokenKind::RBrace, "expected } to close record body")?
            .span
            .end;
        if fields.is_empty() {
            return self.error(
                "E1001",
                "record must have at least one field",
                &name_span,
            );
        }
        self.expect_simple(TokenKind::Semicolon, "expected ; after record declaration")?;
        self.record_names.insert(name.clone(), schema as u16);
        Ok(RecordDecl {
            name,
            fields,
            span: Span::new(
                start.start,
                end.max(name_span.end),
                start.line,
                start.column,
            ),
        })
    }

    fn parse_function(&mut self) -> Result<Function, JudeccaError> {
        let start = self
            .expect_simple(TokenKind::Colon, "function declaration must start with :name")?
            .span;
        let (name, _) = self.expect_ident("expected function name")?;
        self.expect_op("<", "expected < to start function parameters")?;

        let mut params = Vec::new();
        while !matches!(&self.peek().kind, TokenKind::Operator(op) if op == ">") {
            let (param_name, param_span) = self.expect_ident("expected function parameter name")?;
            let ty = if self.peek().kind == TokenKind::Colon {
                self.take();
                self.parse_type()?
            } else {
                ValueType::Word
            };
            if ty == ValueType::Void {
                return self.error(
                    "E1001",
                    "void cannot be used as a function parameter type",
                    &param_span,
                );
            }
            params.push(Param {
                name: param_name,
                ty,
                span: param_span,
            });
        }
        let end_angle = self.expect_op(">", "expected > to end function parameters")?;
        let return_type = if self.peek().kind == TokenKind::Arrow {
            self.take();
            Some(self.parse_type()?)
        } else {
            None
        };
        let dynamic = if self.peek().kind == TokenKind::LBracket {
            self.take();
            let (attribute, attribute_span) = self.expect_ident("expected function attribute name")?;
            if attribute != "dynamic" {
                return self.error(
                    "E1001",
                    format!("unsupported function attribute {}", attribute),
                    &attribute_span,
                );
            }
            self.expect_simple(TokenKind::RBracket, "expected ] after function attribute")?;
            true
        } else {
            false
        };
        let body = self.parse_block()?;
        let end = self
            .expect_simple(TokenKind::Semicolon, "expected ; after function definition")?
            .span
            .end;
        Ok(Function {
            name,
            params,
            return_type,
            dynamic,
            body,
            span: Span::new(
                start.start,
                end.max(end_angle.span.end),
                start.line,
                start.column,
            ),
        })
    }

    fn parse_type(&mut self) -> Result<ValueType, JudeccaError> {
        let (name, span) = self.expect_ident("expected type name")?;
        match name.as_str() {
            "word" => Ok(if self.word_width == 64 {
                ValueType::U64
            } else {
                ValueType::Word
            }),
            "bool" => Ok(ValueType::Bool),
            "bytes" => Ok(ValueType::Bytes),
            "utf8" => Ok(ValueType::Utf8),
            "array" => Ok(ValueType::Array),
            "u16" => Ok(ValueType::U16),
            "u32" => Ok(ValueType::U32),
            "u64" => Ok(ValueType::U64),
            "array_u16" => Ok(ValueType::ArrayU16),
            "array_u32" => Ok(ValueType::ArrayU32),
            "array_u64" => Ok(ValueType::ArrayU64),
            "result" => Ok(ValueType::Result),
            "record" => Ok(ValueType::Record(0)),
            name if self.record_names.contains_key(name) => {
                Ok(ValueType::Record(self.record_names[name]))
            }
            "void" => Ok(ValueType::Void),
            _ => self.error("E1001", format!("unsupported type {}", name), &span),
        }
    }

    fn parse_block(&mut self) -> Result<Vec<Stmt>, JudeccaError> {
        self.expect_simple(TokenKind::LBrace, "expected {")?;
        let body = self.parse_sequence_until(TokenKind::RBrace)?;
        self.expect_simple(TokenKind::RBrace, "expected }")?;
        Ok(body)
    }

    fn parse_sequence_until_eof(&mut self) -> Result<Vec<Stmt>, JudeccaError> {
        let mut body = Vec::new();
        while self.peek().kind != TokenKind::Eof {
            if self.peek().kind == TokenKind::Semicolon {
                self.take();
                continue;
            }
            body.push(self.parse_stmt()?);
        }
        Ok(body)
    }

    fn parse_sequence_until(&mut self, stop: TokenKind) -> Result<Vec<Stmt>, JudeccaError> {
        let mut body = Vec::new();
        while self.peek().kind != stop {
            if self.peek().kind == TokenKind::Eof {
                return self.error(
                    "E1001",
                    "unexpected end of file before block closed",
                    &self.peek().span,
                );
            }
            if self.peek().kind == TokenKind::Semicolon {
                self.take();
                continue;
            }
            body.push(self.parse_stmt()?);
        }
        Ok(body)
    }

    fn parse_stmt(&mut self) -> Result<Stmt, JudeccaError> {
        let token = self.peek().clone();
        match token.kind {
            TokenKind::Number(count) if self.peek_next().kind == TokenKind::Hash => {
                self.take();
                self.take();
                let body = self.parse_block()?;
                Ok(Stmt::Repeat {
                    count,
                    body,
                    span: token.span,
                })
            }
            TokenKind::Number(value) => {
                self.take();
                if self.word_width == 64 {
                    Ok(Stmt::Literal {
                        value: Value::U64(value),
                        span: token.span,
                    })
                } else {
                    if value > Word::MAX as u64 {
                        return self.error(
                            "E1001",
                            "0.1 word literal must be in range 0..255",
                            &token.span,
                        );
                    }
                    Ok(Stmt::Literal {
                        value: Value::Word(value as Word),
                        span: token.span,
                    })
                }
            }
            TokenKind::HostCall(id, argc) => {
                self.take();
                Ok(Stmt::HostCall {
                    id,
                    argc,
                    span: token.span,
                })
            }
            TokenKind::Bool(value) => {
                self.take();
                Ok(Stmt::Literal {
                    value: Value::Bool(value),
                    span: token.span,
                })
            }
            TokenKind::Ident(name) => {
                self.take();
                Ok(Stmt::Ident {
                    name,
                    span: token.span,
                })
            }
            TokenKind::Operator(op) => {
                self.take();
                Ok(Stmt::Op {
                    op,
                    span: token.span,
                })
            }
            TokenKind::Colon => {
                self.take();
                let (name, _) = self.expect_ident("expected call target name")?;
                Ok(Stmt::Call {
                    name,
                    span: token.span,
                })
            }
            TokenKind::Arrow => {
                self.take();
                let (name, _) = self.expect_ident("expected target local variable name for assignment")?;
                if self.peek().kind == TokenKind::Semicolon {
                    self.take();
                }
                Ok(Stmt::Store {
                    name,
                    span: token.span,
                })
            }
            TokenKind::LBracket => {
                self.take();
                let (name, _) = self.expect_ident("expected local variable name")?;
                self.expect_simple(TokenKind::Colon, "expected first : in ::")?;
                self.expect_simple(TokenKind::Colon, "expected second : in ::")?;
                let init = self.parse_sequence_until(TokenKind::RBracket)?;
                self.expect_simple(TokenKind::RBracket, "expected ]")?;
                if self.peek().kind == TokenKind::Semicolon {
                    self.take();
                }
                Ok(Stmt::Local {
                    name,
                    init,
                    span: token.span,
                })
            }
            TokenKind::At => {
                self.take();
                let body = self.parse_block()?;
                Ok(Stmt::Snapshot {
                    body,
                    span: token.span,
                })
            }
            TokenKind::Question => {
                self.take();
                let then_body = self.parse_block()?;
                self.expect_simple(TokenKind::Colon, "expected : after branch then block")?;
                let else_body = self.parse_block()?;
                Ok(Stmt::Branch {
                    then_body,
                    else_body,
                    span: token.span,
                })
            }
            _ => self.error("E1001", "unexpected token in expression", &token.span),
        }
    }
}

pub fn parse(source: &str) -> Result<Program, JudeccaError> {
    let normalized = surface::normalize_to_jud(source, None)?;
    let tokens = lex(&normalized)?;
    Parser::new(tokens).parse_program()
}

fn fixed_type(width: u8) -> Option<ValueType> {
    match width {
        16 => Some(ValueType::U16),
        32 => Some(ValueType::U32),
        64 => Some(ValueType::U64),
        _ => None,
    }
}

fn fixed_builtin_parts(name: &str) -> Option<(u8, &'static str, bool)> {
    let (width, operation) = if let Some(operation) = name.strip_prefix("u16_") {
        (16, operation)
    } else if let Some(operation) = name.strip_prefix("u32_") {
        (32, operation)
    } else if let Some(operation) = name.strip_prefix("u64_") {
        (64, operation)
    } else {
        return None;
    };
    let (operator, compare) = match operation {
        "add" => ("+", false),
        "sub" => ("-", false),
        "mul" => ("*", false),
        "div" => ("/", false),
        "rem" => ("%", false),
        "xor" => ("^", false),
        "and" => ("&", false),
        "or" => ("|", false),
        "shl" => ("<<", false),
        "shr" => (">>", false),
        "eq" => ("=", true),
        "ne" => ("!=", true),
        "lt" => ("<", true),
        "le" => ("<=", true),
        "gt" => (">", true),
        "ge" => (">=", true),
        _ => return None,
    };
    Some((width, operator, compare))
}

fn fixed_builtin_signature(name: &str) -> Option<(Vec<ValueType>, Vec<ValueType>, Effects)> {
    let (width, operator, compare) = fixed_builtin_parts(name)?;
    let ty = fixed_type(width)?;
    let effects = if compare || matches!(operator, "+" | "-" | "*" | "^" | "&" | "|") {
        Effects::NONE
    } else {
        Effects::MAY_TRAP
    };
    Some((
        vec![ty, ty],
        vec![if compare { ValueType::Bool } else { ty }],
        effects,
    ))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RecordBuiltin {
    Make,
    Get(u8),
    With(u8),
}

fn record_builtin_parts(name: &str, records: &[RecordDecl]) -> Option<(u16, RecordBuiltin)> {
    for (index, record) in records.iter().enumerate() {
        let schema = index.checked_add(1)?.try_into().ok()?;
        if name == format!("{}_make", record.name) {
            return Some((schema, RecordBuiltin::Make));
        }
        for (field_index, field) in record.fields.iter().enumerate() {
            let field_index = field_index.try_into().ok()?;
            if name == format!("{}_{}", record.name, field.name) {
                return Some((schema, RecordBuiltin::Get(field_index)));
            }
            if name == format!("{}_with_{}", record.name, field.name) {
                return Some((schema, RecordBuiltin::With(field_index)));
            }
        }
    }
    None
}

fn record_builtin_signature(
    name: &str,
    records: &[RecordDecl],
) -> Option<(Vec<ValueType>, Vec<ValueType>, Effects)> {
    let (schema, builtin) = record_builtin_parts(name, records)?;
    let record_type = ValueType::Record(schema);
    match builtin {
        RecordBuiltin::Make => Some((
            records[schema as usize - 1]
                .fields
                .iter()
                .map(|field| field.ty)
                .collect(),
            vec![record_type],
            Effects::NONE,
        )),
        RecordBuiltin::Get(field) => Some((
            vec![record_type],
            vec![records[schema as usize - 1].fields[field as usize].ty],
            Effects::NONE,
        )),
        RecordBuiltin::With(field) => Some((
            vec![
                record_type,
                records[schema as usize - 1].fields[field as usize].ty,
            ],
            vec![record_type],
            Effects::NONE,
        )),
    }
}

fn builtin_signature(name: &str) -> Option<(Vec<ValueType>, Vec<ValueType>, Effects)> {
    match name {
        "dup" => Some((
            vec![ValueType::Word],
            vec![ValueType::Word, ValueType::Word],
            Effects::NONE,
        )),
        "drop" => Some((vec![ValueType::Word], vec![], Effects::NONE)),
        "swap" => Some((
            vec![ValueType::Word, ValueType::Word],
            vec![ValueType::Word, ValueType::Word],
            Effects::NONE,
        )),
        "not" => Some((vec![ValueType::Bool], vec![ValueType::Bool], Effects::NONE)),
        "and" | "or" => Some((
            vec![ValueType::Bool, ValueType::Bool],
            vec![ValueType::Bool],
            Effects::NONE,
        )),
        "bytes_new" => Some((
            vec![ValueType::Word],
            vec![ValueType::Bytes],
            Effects::ALLOC | Effects::MAY_TRAP,
        )),
        "bytes_len" => Some((
            vec![ValueType::Bytes],
            vec![ValueType::Word],
            Effects::MEM_READ | Effects::MAY_TRAP,
        )),
        "bytes_get" => Some((
            vec![ValueType::Bytes, ValueType::Word],
            vec![ValueType::Word],
            Effects::MEM_READ | Effects::MAY_TRAP,
        )),
        "bytes_set" => Some((
            vec![ValueType::Bytes, ValueType::Word, ValueType::Word],
            vec![],
            Effects::MEM_WRITE | Effects::MAY_TRAP,
        )),
        "bytes_new_u16" => Some((
            vec![ValueType::U16],
            vec![ValueType::Bytes],
            Effects::ALLOC | Effects::MAY_TRAP,
        )),
        "bytes_len_u16" => Some((
            vec![ValueType::Bytes],
            vec![ValueType::U16],
            Effects::MEM_READ | Effects::MAY_TRAP,
        )),
        "bytes_get_u16" => Some((
            vec![ValueType::Bytes, ValueType::U16],
            vec![ValueType::Word],
            Effects::MEM_READ | Effects::MAY_TRAP,
        )),
        "bytes_set_u16" => Some((
            vec![ValueType::Bytes, ValueType::U16, ValueType::Word],
            vec![],
            Effects::MEM_WRITE | Effects::MAY_TRAP,
        )),
        "bytes_free" => Some((
            vec![ValueType::Bytes],
            vec![],
            Effects::FREE | Effects::MAY_TRAP,
        )),
        "utf8_valid" => Some((
            vec![ValueType::Bytes],
            vec![ValueType::Bool],
            Effects::MEM_READ,
        )),
        "utf8_from_bytes" => Some((
            vec![ValueType::Bytes],
            vec![ValueType::Utf8],
            Effects::MEM_READ | Effects::ALLOC | Effects::MAY_TRAP,
        )),
        "utf8_len" => Some((
            vec![ValueType::Utf8],
            vec![ValueType::Word],
            Effects::MEM_READ | Effects::MAY_TRAP,
        )),
        "utf8_byte_len" => Some((
            vec![ValueType::Utf8],
            vec![ValueType::Word],
            Effects::MEM_READ | Effects::MAY_TRAP,
        )),
        "utf8_to_bytes" => Some((
            vec![ValueType::Utf8],
            vec![ValueType::Bytes],
            Effects::MEM_READ | Effects::ALLOC | Effects::MAY_TRAP,
        )),
        "utf8_free" => Some((
            vec![ValueType::Utf8],
            vec![],
            Effects::FREE | Effects::MAY_TRAP,
        )),
        "array_new" => Some((
            vec![ValueType::Word],
            vec![ValueType::Array],
            Effects::ALLOC | Effects::MAY_TRAP,
        )),
        "array_len" => Some((
            vec![ValueType::Array],
            vec![ValueType::Word],
            Effects::MEM_READ | Effects::MAY_TRAP,
        )),
        "array_get" => Some((
            vec![ValueType::Array, ValueType::Word],
            vec![ValueType::Word],
            Effects::MEM_READ | Effects::MAY_TRAP,
        )),
        "array_set" => Some((
            vec![ValueType::Array, ValueType::Word, ValueType::Word],
            vec![],
            Effects::MEM_WRITE | Effects::MAY_TRAP,
        )),
        "array_free" => Some((
            vec![ValueType::Array],
            vec![],
            Effects::FREE | Effects::MAY_TRAP,
        )),
        "array_u16_new" => Some((
            vec![ValueType::Word],
            vec![ValueType::ArrayU16],
            Effects::ALLOC | Effects::MAY_TRAP,
        )),
        "array_u16_len" => Some((
            vec![ValueType::ArrayU16],
            vec![ValueType::Word],
            Effects::MEM_READ | Effects::MAY_TRAP,
        )),
        "array_u16_get" => Some((
            vec![ValueType::ArrayU16, ValueType::Word],
            vec![ValueType::U16],
            Effects::MEM_READ | Effects::MAY_TRAP,
        )),
        "array_u16_set" => Some((
            vec![ValueType::ArrayU16, ValueType::Word, ValueType::U16],
            vec![],
            Effects::MEM_WRITE | Effects::MAY_TRAP,
        )),
        "array_u16_free" => Some((
            vec![ValueType::ArrayU16],
            vec![],
            Effects::FREE | Effects::MAY_TRAP,
        )),
        "array_u32_new" => Some((
            vec![ValueType::Word],
            vec![ValueType::ArrayU32],
            Effects::ALLOC | Effects::MAY_TRAP,
        )),
        "array_u32_len" => Some((
            vec![ValueType::ArrayU32],
            vec![ValueType::Word],
            Effects::MEM_READ | Effects::MAY_TRAP,
        )),
        "array_u32_get" => Some((
            vec![ValueType::ArrayU32, ValueType::Word],
            vec![ValueType::U32],
            Effects::MEM_READ | Effects::MAY_TRAP,
        )),
        "array_u32_set" => Some((
            vec![ValueType::ArrayU32, ValueType::Word, ValueType::U32],
            vec![],
            Effects::MEM_WRITE | Effects::MAY_TRAP,
        )),
        "array_u32_free" => Some((
            vec![ValueType::ArrayU32],
            vec![],
            Effects::FREE | Effects::MAY_TRAP,
        )),
        "array_u64_new" => Some((
            vec![ValueType::Word],
            vec![ValueType::ArrayU64],
            Effects::ALLOC | Effects::MAY_TRAP,
        )),
        "array_u64_len" => Some((
            vec![ValueType::ArrayU64],
            vec![ValueType::Word],
            Effects::MEM_READ | Effects::MAY_TRAP,
        )),
        "array_u64_get" => Some((
            vec![ValueType::ArrayU64, ValueType::Word],
            vec![ValueType::U64],
            Effects::MEM_READ | Effects::MAY_TRAP,
        )),
        "array_u64_set" => Some((
            vec![ValueType::ArrayU64, ValueType::Word, ValueType::U64],
            vec![],
            Effects::MEM_WRITE | Effects::MAY_TRAP,
        )),
        "array_u64_free" => Some((
            vec![ValueType::ArrayU64],
            vec![],
            Effects::FREE | Effects::MAY_TRAP,
        )),
        "result_ok" => Some((
            vec![ValueType::Word],
            vec![ValueType::Result],
            Effects::NONE,
        )),
        "result_err" => Some((
            vec![ValueType::Word],
            vec![ValueType::Result],
            Effects::NONE,
        )),
        "result_is_ok" => Some((
            vec![ValueType::Result],
            vec![ValueType::Bool],
            Effects::NONE,
        )),
        "result_unwrap" => Some((
            vec![ValueType::Result],
            vec![ValueType::Word],
            Effects::MAY_TRAP,
        )),
        "result_unwrap_or" => Some((
            vec![ValueType::Result, ValueType::Word],
            vec![ValueType::Word],
            Effects::NONE,
        )),
        "result_error" => Some((
            vec![ValueType::Result],
            vec![ValueType::Word],
            Effects::MAY_TRAP,
        )),
        "record_make" => Some((
            vec![ValueType::Word, ValueType::Word],
            vec![ValueType::Record(0)],
            Effects::NONE,
        )),
        "record_first" => Some((
            vec![ValueType::Record(0)],
            vec![ValueType::Word],
            Effects::NONE,
        )),
        "record_second" => Some((
            vec![ValueType::Record(0)],
            vec![ValueType::Word],
            Effects::NONE,
        )),
        "record_get" => Some((
            vec![ValueType::Record(0), ValueType::Word],
            vec![ValueType::Word],
            Effects::MAY_TRAP,
        )),
        "record_with_first" => Some((
            vec![ValueType::Record(0), ValueType::Word],
            vec![ValueType::Record(0)],
            Effects::NONE,
        )),
        "record_with_second" => Some((
            vec![ValueType::Record(0), ValueType::Word],
            vec![ValueType::Record(0)],
            Effects::NONE,
        )),
        "u16_from_word" => Some((vec![ValueType::Word], vec![ValueType::U16], Effects::NONE)),
        "u16_to_word" => Some((
            vec![ValueType::U16],
            vec![ValueType::Word],
            Effects::MAY_TRAP,
        )),
        "u16_from_bytes" => Some((
            vec![ValueType::Bytes],
            vec![ValueType::U16],
            Effects::MEM_READ | Effects::MAY_TRAP,
        )),
        "u16_to_bytes" => Some((
            vec![ValueType::U16],
            vec![ValueType::Bytes],
            Effects::ALLOC | Effects::MAY_TRAP,
        )),
        "u32_from_word" => Some((vec![ValueType::Word], vec![ValueType::U32], Effects::NONE)),
        "u32_to_word" => Some((
            vec![ValueType::U32],
            vec![ValueType::Word],
            Effects::MAY_TRAP,
        )),
        "u32_from_bytes" => Some((
            vec![ValueType::Bytes],
            vec![ValueType::U32],
            Effects::MEM_READ | Effects::MAY_TRAP,
        )),
        "u32_to_bytes" => Some((
            vec![ValueType::U32],
            vec![ValueType::Bytes],
            Effects::ALLOC | Effects::MAY_TRAP,
        )),
        "u64_from_word" => Some((vec![ValueType::Word], vec![ValueType::U64], Effects::NONE)),
        "u64_to_word" => Some((
            vec![ValueType::U64],
            vec![ValueType::Word],
            Effects::MAY_TRAP,
        )),
        "u64_from_bytes" => Some((
            vec![ValueType::Bytes],
            vec![ValueType::U64],
            Effects::MEM_READ | Effects::MAY_TRAP,
        )),
        "u64_to_bytes" => Some((
            vec![ValueType::U64],
            vec![ValueType::Bytes],
            Effects::ALLOC | Effects::MAY_TRAP,
        )),
        _ => fixed_builtin_signature(name),
    }
}

fn builtin_signature_for(
    name: &str,
    records: &[RecordDecl],
) -> Option<(Vec<ValueType>, Vec<ValueType>, Effects)> {
    builtin_signature(name).or_else(|| record_builtin_signature(name, records))
}

fn types_compatible(expected: ValueType, actual: ValueType) -> bool {
    expected == actual
        || matches!(expected, ValueType::Record(0)) && matches!(actual, ValueType::Record(_))
}

fn pop_type(
    stack: &mut Vec<ValueType>,
    expected: ValueType,
    span: &Span,
) -> Result<(), JudeccaError> {
    let actual = stack
        .pop()
        .ok_or_else(|| JudeccaError::at("E2001", "value stack is empty", span))?;
    if !types_compatible(expected, actual) {
        return Err(JudeccaError::at(
            "E2002",
            format!(
                "expected {}, found {}",
                expected.name(),
                actual.name()
            ),
            span,
        ));
    }
    Ok(())
}

fn check_sequence(
    sequence: &[Stmt],
    stack: &mut Vec<ValueType>,
    env: &mut HashMap<String, ValueType>,
    in_snapshot: bool,
    snapshot_outer: Option<&HashSet<String>>,
    program: &Program,
    signatures: &mut [FunctionSig],
    states: &mut [u8],
    recursive: &[bool],
    effects: &mut Effects,
    opens_snapshot: &mut bool,
) -> Result<(), JudeccaError> {
    for stmt in sequence {
        let span = stmt.span();
        match stmt {
            Stmt::Literal { value, .. } => stack.push(value.ty()),
            Stmt::Ident { name, .. } => {
                let ty = env.get(name).copied().ok_or_else(|| {
                    JudeccaError::at("E2002", format!("unknown local variable {}", name), span)
                })?;
                stack.push(ty);
            }
            Stmt::Local { name, init, .. } => {
                if env.contains_key(name) {
                    return Err(JudeccaError::at(
                        "E2002",
                        format!("local variable {} is already declared", name),
                        span,
                    ));
                }
                let mut init_stack = Vec::new();
                let mut init_env = env.clone();
                check_sequence(
                    init,
                    &mut init_stack,
                    &mut init_env,
                    in_snapshot,
                    snapshot_outer,
                    program,
                    signatures,
                    states,
                    recursive,
                    effects,
                    opens_snapshot,
                )?;
                if init_stack.len() != 1 {
                    return Err(JudeccaError::at(
                        "E2001",
                        "local variable initializer must produce a single value",
                        span,
                    ));
                }
                env.insert(name.clone(), init_stack[0]);
            }
            Stmt::Store { name, .. } => {
                let ty = env.get(name).copied().ok_or_else(|| {
                    JudeccaError::at("E2002", format!("unknown local variable {}", name), span)
                })?;
                if in_snapshot
                    && snapshot_outer
                        .map(|locals| locals.contains(name))
                        .unwrap_or(false)
                {
                    return Err(JudeccaError::at(
                        "E2101",
                        format!("cannot write outer local variable {} inside snapshot", name),
                        span,
                    ));
                }
                pop_type(stack, ty, span)?;
            }
            Stmt::Op { op, .. } => match op.as_str() {
                "+" | "-" | "*" | "/" | "%" | "^" | "&" | "|" | "<<" | ">>" => {
                    let word_ty = if program.word_width == 64 {
                        ValueType::U64
                    } else {
                        ValueType::Word
                    };
                    pop_type(stack, word_ty, span)?;
                    pop_type(stack, word_ty, span)?;
                    stack.push(word_ty);
                    if matches!(op.as_str(), "/" | "%" | "<<" | ">>") {
                        *effects = effects.union(Effects::MAY_TRAP);
                    }
                }
                "=" | "!=" | "<" | "<=" | ">" | ">=" => {
                    let word_ty = if program.word_width == 64 {
                        ValueType::U64
                    } else {
                        ValueType::Word
                    };
                    pop_type(stack, word_ty, span)?;
                    pop_type(stack, word_ty, span)?;
                    stack.push(ValueType::Bool);
                }
                "~" | "~0" => {
                    pop_type(stack, ValueType::Word, span)?;
                    pop_type(stack, ValueType::Word, span)?;
                    stack.push(ValueType::Word);
                    *effects =
                        effects.union(Effects::CTX_READ | Effects::CTX_ADVANCE | Effects::MAY_TRAP);
                }
                "~1" | "~2" | "~3" => {
                    pop_type(stack, ValueType::Word, span)?;
                    pop_type(stack, ValueType::Word, span)?;
                    stack.push(ValueType::Word);
                    *effects =
                        effects.union(Effects::CTX_READ | Effects::CTX_ADVANCE | Effects::MAY_TRAP);
                }
                "!" => {
                    let word_ty = if program.word_width == 64 {
                        ValueType::U64
                    } else {
                        ValueType::Word
                    };
                    pop_type(stack, word_ty, span)?;
                    if in_snapshot {
                        return Err(JudeccaError::at(
                            "E2101",
                            "output effect is not allowed inside snapshot",
                            span,
                        ));
                    }
                    *effects = effects.union(Effects::IO);
                }
                _ => {
                    return Err(JudeccaError::at(
                        "E1001",
                        format!("unknown operator {}", op),
                        span,
                    ))
                }
            },
            Stmt::Call { name, .. } => {
                if program.word_width == 64 && matches!(name.as_str(), "dup" | "drop" | "swap") {
                    match name.as_str() {
                        "dup" => {
                            let ty = stack
                                .last()
                                .copied()
                                .ok_or_else(|| JudeccaError::at("E2001", "stack underflow", span))?;
                            stack.push(ty);
                        }
                        "drop" => {
                            stack
                                .pop()
                                .ok_or_else(|| JudeccaError::at("E2001", "stack underflow", span))?;
                        }
                        "swap" => {
                            let b = stack
                                .pop()
                                .ok_or_else(|| JudeccaError::at("E2001", "stack underflow", span))?;
                            let a = stack
                                .pop()
                                .ok_or_else(|| JudeccaError::at("E2001", "stack underflow", span))?;
                            stack.push(b);
                            stack.push(a);
                        }
                        _ => unreachable!(),
                    }
                    continue;
                }
                if let Some((params, returns, call_effects)) =
                    builtin_signature_for(name, &program.records)
                {
                    for ty in params.iter().rev() {
                        pop_type(stack, *ty, span)?;
                    }
                    stack.extend(returns);
                    *effects = effects.union(call_effects);
                    continue;
                }
                let index = program
                    .functions
                    .iter()
                    .position(|f| f.name == *name)
                    .ok_or_else(|| {
                        JudeccaError::at("E2002", format!("unknown function {}", name), span)
                    })?;
                infer_function(index, program, signatures, states, recursive)?;
                let sig = signatures[index].clone();
                for ty in sig.params.iter().rev() {
                    pop_type(stack, *ty, span)?;
                }
                stack.extend(sig.returns.iter().copied());
                if in_snapshot {
                    if sig.effects.intersects(
                        Effects::IO
                            | Effects::MEM_WRITE
                            | Effects::ALLOC
                            | Effects::FREE
                            | Effects::CODE_BUILD
                            | Effects::CODE_ACTIVATE,
                    ) {
                        return Err(JudeccaError::at(
                            "E2101",
                            format!("effect of {} is not allowed inside snapshot", name),
                            span,
                        ));
                    }
                }
                *effects = effects.union(sig.effects);
                *opens_snapshot |=
                    sig.opens_snapshot || sig.effects.contains(Effects::OPENS_SNAPSHOT);
                if sig.effects.contains(Effects::MAY_DIVERGE) {
                    *effects = effects.union(Effects::MAY_DIVERGE);
                }
            }
            Stmt::Snapshot { body, .. } => {
                let mut inner_stack = stack.clone();
                let mut inner_env = env.clone();
                let protected_locals =
                    (!in_snapshot).then(|| env.keys().cloned().collect::<HashSet<_>>());
                let protected_locals = if in_snapshot {
                    snapshot_outer
                } else {
                    protected_locals.as_ref()
                };
                let mut inner_effects = Effects::NONE;
                let mut inner_opens = false;
                check_sequence(
                    body,
                    &mut inner_stack,
                    &mut inner_env,
                    true,
                    protected_locals,
                    program,
                    signatures,
                    states,
                    recursive,
                    &mut inner_effects,
                    &mut inner_opens,
                )?;
                if inner_effects.intersects(
                    Effects::IO
                        | Effects::MEM_WRITE
                        | Effects::ALLOC
                        | Effects::FREE
                        | Effects::CODE_BUILD
                        | Effects::CODE_ACTIVATE,
                ) {
                    return Err(JudeccaError::at(
                        "E2101",
                        "disallowed effect in snapshot body",
                        span,
                    ));
                }
                *stack = inner_stack;
                *effects = effects.union(
                    inner_effects | Effects::CTX_READ | Effects::CTX_ADVANCE | Effects::MAY_TRAP,
                );
                *opens_snapshot = true;
            }
            Stmt::Branch {
                then_body,
                else_body,
                ..
            } => {
                pop_type(stack, ValueType::Bool, span)?;
                let mut then_stack = stack.clone();
                let mut else_stack = stack.clone();
                let mut then_env = env.clone();
                let mut else_env = env.clone();
                let mut then_effects = Effects::NONE;
                let mut else_effects = Effects::NONE;
                let mut then_opens = false;
                let mut else_opens = false;
                check_sequence(
                    then_body,
                    &mut then_stack,
                    &mut then_env,
                    in_snapshot,
                    snapshot_outer,
                    program,
                    signatures,
                    states,
                    recursive,
                    &mut then_effects,
                    &mut then_opens,
                )?;
                check_sequence(
                    else_body,
                    &mut else_stack,
                    &mut else_env,
                    in_snapshot,
                    snapshot_outer,
                    program,
                    signatures,
                    states,
                    recursive,
                    &mut else_effects,
                    &mut else_opens,
                )?;
                if then_stack != else_stack {
                    return Err(JudeccaError::at(
                        "E2001",
                        "branch arms have mismatched stack types",
                        span,
                    ));
                }
                *stack = then_stack;
                *effects = effects.union(then_effects | else_effects);
                *opens_snapshot |= then_opens || else_opens;
            }
            Stmt::HostCall { argc, .. } => {
                let word_ty = if program.word_width == 64 {
                    ValueType::U64
                } else {
                    ValueType::Word
                };
                for _ in 0..*argc {
                    pop_type(stack, word_ty, span)?;
                }
                stack.push(word_ty);
                if in_snapshot {
                    return Err(JudeccaError::at(
                        "E2101",
                        "hostcall is not allowed inside snapshot",
                        span,
                    ));
                }
                *effects = effects.union(Effects::IO);
            }
            Stmt::Repeat { count, body, .. } => {
                let mut loop_stack = stack.clone();
                let mut loop_env = env.clone();
                let mut loop_effects = Effects::NONE;
                let mut loop_opens = false;
                check_sequence(
                    body,
                    &mut loop_stack,
                    &mut loop_env,
                    in_snapshot,
                    snapshot_outer,
                    program,
                    signatures,
                    states,
                    recursive,
                    &mut loop_effects,
                    &mut loop_opens,
                )?;
                if loop_stack != *stack {
                    return Err(JudeccaError::at(
                        "E2001",
                        "stack types differ before and after repeat body",
                        span,
                    ));
                }
                // A zero-count repeat still type-checks its body, but its
                // effects are unreachable at runtime. This keeps function
                // summaries and bytecode metadata aligned with the VM.
                if *count != 0 {
                    *effects = effects.union(loop_effects);
                    *opens_snapshot |= loop_opens;
                }
                // The repeat count is a finite literal. Resource exhaustion is
                // metering, not semantic divergence, so the loop itself adds no
                // MAY_DIVERGE effect. Recursive or otherwise unbounded calls
                // still carry MAY_DIVERGE through their function summaries.
            }
        }
    }
    Ok(())
}

fn collect_function_calls(sequence: &[Stmt], calls: &mut Vec<String>, records: &[RecordDecl]) {
    for stmt in sequence {
        match stmt {
            Stmt::Call { name, .. } if builtin_signature_for(name, records).is_none() => {
                calls.push(name.clone());
            }
            Stmt::Local { init, .. } | Stmt::Snapshot { body: init, .. } => {
                collect_function_calls(init, calls, records);
            }
            Stmt::Branch {
                then_body,
                else_body,
                ..
            } => {
                collect_function_calls(then_body, calls, records);
                collect_function_calls(else_body, calls, records);
            }
            Stmt::Repeat { count, body, .. } if *count != 0 => {
                collect_function_calls(body, calls, records)
            }
            Stmt::Repeat { .. } => {}
            _ => {}
        }
    }
}

fn function_reaches(
    graph: &[Vec<usize>],
    current: usize,
    target: usize,
    visited: &mut [bool],
) -> bool {
    if current == target {
        return true;
    }
    if visited[current] {
        return false;
    }
    visited[current] = true;
    graph[current]
        .iter()
        .any(|callee| function_reaches(graph, *callee, target, visited))
}

fn infer_function(
    index: usize,
    program: &Program,
    signatures: &mut [FunctionSig],
    states: &mut [u8],
    recursive: &[bool],
) -> Result<(), JudeccaError> {
    if states[index] == 2 {
        return Ok(());
    }
    if states[index] == 1 {
        if program.functions[index].return_type.is_some() {
            return Ok(());
        }
        return Err(JudeccaError::at(
            "E2002",
            "recursive function must declare an explicit return type",
            &program.functions[index].span,
        ));
    }
    states[index] = 1;
    let function = program.functions[index].clone();
    let mut env = HashMap::new();
    let mut params = Vec::new();
    for param in &function.params {
        if env.insert(param.name.clone(), param.ty).is_some() {
            return Err(JudeccaError::at(
                "E2002",
                format!("duplicate parameter {}", param.name),
                &param.span,
            ));
        }
        params.push(param.ty);
    }
    let mut stack = Vec::new();
    let mut effects = if recursive[index] {
        Effects::MAY_DIVERGE
    } else {
        Effects::NONE
    };
    let mut opens_snapshot = false;
    let result = check_sequence(
        &function.body,
        &mut stack,
        &mut env,
        false,
        None,
        program,
        signatures,
        states,
        recursive,
        &mut effects,
        &mut opens_snapshot,
    );
    if let Err(error) = result {
        states[index] = 0;
        return Err(error);
    }

    let returns = if let Some(return_type) = function.return_type {
        if return_type == ValueType::Void {
            if !stack.is_empty() {
                return Err(JudeccaError::at(
                    "E2002",
                    "void function must return with an empty stack",
                    &function.span,
                ));
            }
            Vec::new()
        } else {
            if stack.len() != 1 || stack[0] != return_type {
                return Err(JudeccaError::at(
                    "E2002",
                    format!(
                        "function {} must return a single {}",
                        function.name,
                        return_type.name()
                    ),
                    &function.span,
                ));
            }
            vec![return_type]
        }
    } else {
        stack
    };

    signatures[index] = FunctionSig {
        name: function.name,
        params,
        returns,
        effects: effects
            | if opens_snapshot {
                Effects::OPENS_SNAPSHOT
            } else {
                Effects::NONE
            },
        opens_snapshot,
        dynamic: function.dynamic,
    };
    states[index] = 2;
    Ok(())
}

pub fn typecheck(program: &Program) -> Result<Vec<FunctionSig>, JudeccaError> {
    if !program.imports.is_empty() {
        return Err(JudeccaError::new(
            "E1001",
            "source containing imports must be loaded via compile_path with a file path",
            None,
        ));
    }
    let mut signatures = program
        .functions
        .iter()
        .map(|function| FunctionSig {
            name: function.name.clone(),
            params: function.params.iter().map(|p| p.ty).collect(),
            returns: function
                .return_type
                .and_then(|ty| {
                    if ty == ValueType::Void {
                        None
                    } else {
                        Some(ty)
                    }
                })
                .into_iter()
                .collect(),
            effects: Effects::NONE,
            opens_snapshot: false,
            dynamic: function.dynamic,
        })
        .collect::<Vec<_>>();

    let mut seen = HashMap::new();
    for (index, function) in program.functions.iter().enumerate() {
        if seen.insert(function.name.clone(), index).is_some() {
            return Err(JudeccaError::at(
                "E2002",
                format!("duplicate function {}", function.name),
                &function.span,
            ));
        }
    }

    let mut function_indices = HashMap::new();
    for (index, function) in program.functions.iter().enumerate() {
        function_indices.insert(function.name.clone(), index);
    }
    let mut graph = vec![Vec::new(); program.functions.len()];
    for (index, function) in program.functions.iter().enumerate() {
        let mut calls = Vec::new();
        collect_function_calls(&function.body, &mut calls, &program.records);
        for name in calls {
            if let Some(callee) = function_indices.get(&name).copied() {
                if !graph[index].contains(&callee) {
                    graph[index].push(callee);
                }
            }
        }
    }
    let recursive = graph
        .iter()
        .enumerate()
        .map(|(index, callees)| {
            callees.iter().any(|callee| {
                *callee == index
                    || function_reaches(&graph, *callee, index, &mut vec![false; graph.len()])
            })
        })
        .collect::<Vec<_>>();
    for (index, is_recursive) in recursive.iter().copied().enumerate() {
        if is_recursive {
            if program.functions[index].return_type.is_none() {
                return Err(JudeccaError::at(
                    "E2002",
                    "recursive function must declare an explicit return type",
                    &program.functions[index].span,
                ));
            }
            signatures[index].effects = Effects::MAY_DIVERGE;
        }
    }

    let mut states = vec![0u8; program.functions.len()];
    let max_iterations = program.functions.len().saturating_add(1).max(1);
    let mut converged = false;
    for _ in 0..max_iterations {
        let previous = signatures.clone();
        states.fill(0);
        for index in 0..program.functions.len() {
            infer_function(index, program, &mut signatures, &mut states, &recursive)?;
        }
        if signatures == previous {
            converged = true;
            break;
        }
    }
    if !converged {
        return Err(JudeccaError::new(
            "E8001",
            "function effect summary failed to converge within iteration limit",
            None,
        ));
    }

    let mut main_stack = Vec::new();
    let mut env = HashMap::new();
    let mut effects = Effects::NONE;
    let mut opens_snapshot = false;
    check_sequence(
        &program.body,
        &mut main_stack,
        &mut env,
        false,
        None,
        program,
        &mut signatures,
        &mut states,
        &recursive,
        &mut effects,
        &mut opens_snapshot,
    )?;
    if !main_stack.is_empty() {
        return Err(JudeccaError::new(
            "E2001",
            "top-level execution sequence must end with an empty stack",
            None,
        ));
    }
    Ok(signatures)
}

#[derive(Clone, Debug)]
pub struct SsaInstr {
    pub id: u32,
    pub op: String,
    pub inputs: Vec<u32>,
    pub output: Option<(u32, ValueType)>,
    pub ctx_in: u32,
    pub ctx_out: Option<u32>,
    pub origin: Span,
    pub effects: Effects,
    pub repeat_count: Option<u64>,
    pub repeat_back_token: Option<u32>,
}

#[derive(Clone, Debug)]
pub struct SsaFunction {
    pub name: String,
    pub params: Vec<ValueType>,
    pub returns: Vec<ValueType>,
    pub effects: Effects,
    pub instructions: Vec<SsaInstr>,
}

#[derive(Clone, Debug)]
pub struct SsaProgram {
    pub functions: Vec<SsaFunction>,
    pub main: SsaFunction,
}

const SSA_REPEAT_UNROLL_LIMIT: u64 = 1024;
const SSA_LOOP_BACK_PLACEHOLDER: u32 = u32::MAX;

struct SsaBuilder<'a> {
    signatures: &'a [FunctionSig],
    records: &'a [RecordDecl],
    word_width: u8,
    values: u32,
    next_token: u32,
    token: u32,
    snapshot_depth: usize,
    stack: Vec<u32>,
    locals: HashMap<String, u32>,
    value_types: HashMap<u32, ValueType>,
    instructions: Vec<SsaInstr>,
}

impl<'a> SsaBuilder<'a> {
    fn new(signatures: &'a [FunctionSig], records: &'a [RecordDecl], word_width: u8) -> Self {
        Self {
            signatures,
            records,
            word_width,
            values: 0,
            next_token: 1,
            token: 0,
            snapshot_depth: 0,
            stack: Vec::new(),
            locals: HashMap::new(),
            value_types: HashMap::new(),
            instructions: Vec::new(),
        }
    }

    fn new_value(&mut self) -> u32 {
        let id = self.values;
        self.values += 1;
        id
    }

    fn emit(
        &mut self,
        op: impl Into<String>,
        inputs: Vec<u32>,
        ty: Option<ValueType>,
        origin: &Span,
        effects: Effects,
        advances: bool,
    ) -> Option<u32> {
        let output = ty.map(|value_type| (self.new_value(), value_type));
        let ctx_in = self.token;
        let ctx_out = if advances {
            let next = self.next_token;
            self.next_token += 1;
            self.token = next;
            Some(next)
        } else {
            None
        };
        let id = self.instructions.len() as u32;
        if let Some((value, value_type)) = output.as_ref() {
            self.value_types.insert(*value, *value_type);
        }
        self.instructions.push(SsaInstr {
            id,
            op: op.into(),
            inputs,
            output,
            ctx_in,
            ctx_out,
            origin: origin.clone(),
            effects,
            repeat_count: None,
            repeat_back_token: None,
        });
        output.map(|(value, _)| value)
    }

    fn compile_seq(&mut self, seq: &[Stmt]) -> Result<(), JudeccaError> {
        for stmt in seq {
            let span = stmt.span();
            match stmt {
                Stmt::Literal { value, .. } => {
                    if let Some(value_id) = self.emit(
                        "const",
                        vec![],
                        Some(value.ty()),
                        span,
                        Effects::NONE,
                        false,
                    ) {
                        self.stack.push(value_id);
                    }
                }
                Stmt::Ident { name, .. } => {
                    let value_id = *self.locals.get(name).ok_or_else(|| {
                        JudeccaError::at("E2002", format!("unknown local variable {}", name), span)
                    })?;
                    self.stack.push(value_id);
                }
                Stmt::Local { name, init, .. } => {
                    let saved_stack = self.stack.clone();
                    self.stack.clear();
                    self.compile_seq(init)?;
                    let value_id = self.stack.pop().ok_or_else(|| {
                        JudeccaError::at("E2001", "local initializer produced no value", span)
                    })?;
                    self.stack = saved_stack;
                    self.locals.insert(name.clone(), value_id);
                }
                Stmt::Store { name, .. } => {
                    let value_id = self
                        .stack
                        .pop()
                        .ok_or_else(|| JudeccaError::at("E2001", "missing value for assignment", span))?;
                    self.locals.insert(name.clone(), value_id);
                    self.emit("store", vec![value_id], None, span, Effects::NONE, false);
                }
                Stmt::Op { op, .. } => match op.as_str() {
                    "+" | "-" | "*" | "/" | "%" | "^" | "&" | "|" | "<<" | ">>" | "=" | "!="
                    | "<" | "<=" | ">" | ">=" => {
                        let rhs = self.stack.pop().ok_or_else(|| {
                            JudeccaError::at("E2001", "missing right-hand operand", span)
                        })?;
                        let lhs = self.stack.pop().ok_or_else(|| {
                            JudeccaError::at("E2001", "missing left-hand operand", span)
                        })?;
                        let ty = if matches!(op.as_str(), "=" | "!=" | "<" | "<=" | ">" | ">=") {
                            ValueType::Bool
                        } else if self.word_width == 64 {
                            ValueType::U64
                        } else {
                            ValueType::Word
                        };
                        let output = self
                            .emit(
                                op.clone(),
                                vec![lhs, rhs],
                                Some(ty),
                                span,
                                if matches!(op.as_str(), "/" | "%" | "<<" | ">>") {
                                    Effects::MAY_TRAP
                                } else {
                                    Effects::NONE
                                },
                                false,
                            )
                            .unwrap();
                        self.stack.push(output);
                    }
                    "~" | "~0" | "~1" | "~2" | "~3" => {
                        let rhs = self.stack.pop().ok_or_else(|| {
                            JudeccaError::at("E2001", "missing right-hand operand for state operation", span)
                        })?;
                        let lhs = self.stack.pop().ok_or_else(|| {
                            JudeccaError::at("E2001", "missing left-hand operand for state operation", span)
                        })?;
                        let variant = match op.as_str() {
                            "~" | "~0" => 0,
                            "~1" => 1,
                            "~2" => 2,
                            "~3" => 3,
                            _ => unreachable!(),
                        };
                        let advances = self.snapshot_depth == 0;
                        let output = self
                            .emit(
                                if variant == 0 {
                                    "state_op".to_owned()
                                } else {
                                    format!("state_op_{}", variant)
                                },
                                vec![lhs, rhs],
                                Some(ValueType::Word),
                                span,
                                Effects::CTX_READ | Effects::CTX_ADVANCE | Effects::MAY_TRAP,
                                advances,
                            )
                            .unwrap();
                        self.stack.push(output);
                    }
                    "!" => {
                        let value_id = self.stack.pop().ok_or_else(|| {
                            JudeccaError::at("E2001", "missing value to output", span)
                        })?;
                        self.emit("output", vec![value_id], None, span, Effects::IO, false);
                    }
                    _ => {
                        return Err(JudeccaError::at(
                            "E1001",
                            format!("unsupported SSA operation {}", op),
                            span,
                        ))
                    }
                },
                Stmt::Call { name, .. } => {
                    if let Some((params, returns, effects)) =
                        builtin_signature_for(name, self.records)
                    {
                        let mut inputs = Vec::new();
                        for _ in &params {
                            inputs.push(self.stack.pop().ok_or_else(|| {
                                JudeccaError::at("E2001", "missing builtin call argument", span)
                            })?);
                        }
                        inputs.reverse();
                        if returns.is_empty() {
                            self.emit(
                                format!("builtin:{}", name),
                                inputs,
                                None,
                                span,
                                effects,
                                false,
                            );
                        } else {
                            for ty in returns {
                                let output = self
                                    .emit(
                                        format!("builtin:{}", name),
                                        inputs.clone(),
                                        Some(ty),
                                        span,
                                        effects,
                                        false,
                                    )
                                    .unwrap();
                                self.stack.push(output);
                            }
                        }
                    } else {
                        let index = self
                            .signatures
                            .iter()
                            .position(|sig| sig.name == *name)
                            .ok_or_else(|| {
                                JudeccaError::at("E2002", format!("unknown function {}", name), span)
                            })?;
                        let sig = self.signatures[index].clone();
                        let mut inputs = Vec::new();
                        for _ in &sig.params {
                            inputs.push(self.stack.pop().ok_or_else(|| {
                                JudeccaError::at("E2001", "missing call argument", span)
                            })?);
                        }
                        inputs.reverse();
                        let advances =
                            self.snapshot_depth == 0 && sig.effects.contains(Effects::CTX_ADVANCE);
                        if sig.returns.is_empty() {
                            self.emit(
                                format!("call:{}", name),
                                inputs,
                                None,
                                span,
                                sig.effects,
                                advances,
                            );
                        } else {
                            for (index, ty) in sig.returns.iter().enumerate() {
                                let output = self
                                    .emit(
                                        if index == 0 {
                                            format!("call:{}", name)
                                        } else {
                                            format!("call.result:{}", name)
                                        },
                                        inputs.clone(),
                                        Some(*ty),
                                        span,
                                        if index == 0 {
                                            sig.effects
                                        } else {
                                            Effects::NONE
                                        },
                                        index == 0 && advances,
                                    )
                                    .unwrap();
                                self.stack.push(output);
                            }
                        }
                    }
                }
                Stmt::Snapshot { body, .. } => {
                    let outermost = self.snapshot_depth == 0;
                    self.emit(
                        "snapshot.begin",
                        vec![],
                        None,
                        span,
                        if outermost {
                            Effects::CTX_READ
                        } else {
                            Effects::NONE
                        },
                        false,
                    );
                    self.snapshot_depth += 1;
                    self.compile_seq(body)?;
                    self.snapshot_depth -= 1;
                    self.emit(
                        "snapshot.commit",
                        vec![],
                        None,
                        span,
                        if outermost {
                            Effects::CTX_ADVANCE | Effects::MAY_TRAP
                        } else {
                            Effects::NONE
                        },
                        outermost,
                    );
                }
                Stmt::Branch {
                    then_body,
                    else_body,
                    ..
                } => {
                    let condition = self
                        .stack
                        .pop()
                        .ok_or_else(|| JudeccaError::at("E2001", "missing branch condition", span))?;
                    self.emit("branch", vec![condition], None, span, Effects::NONE, false);
                    let branch_entry_token = self.token;
                    self.emit("branch.then", vec![], None, span, Effects::NONE, false);
                    let saved_stack = self.stack.clone();
                    let saved_locals = self.locals.clone();

                    self.compile_seq(then_body)?;
                    let then_stack = self.stack.clone();

                    self.stack = saved_stack.clone();
                    self.locals = saved_locals.clone();
                    self.emit("branch.else", vec![], None, span, Effects::NONE, false);
                    self.token = branch_entry_token;
                    self.compile_seq(else_body)?;
                    let else_stack = self.stack.clone();

                    self.stack = saved_stack;
                    self.locals = saved_locals;
                    self.emit("branch.join", vec![], None, span, Effects::NONE, true);
                    if then_stack.len() != else_stack.len() {
                        return Err(JudeccaError::at(
                            "E2001",
                            "SSA branch arms have different value counts",
                            span,
                        ));
                    }
                    // The then/else stacks already represent the full stack including the
                    // pre-branch stack (saved_stack). The phi-merged result replaces the
                    // entire stack; pushing onto saved_stack would duplicate values.
                    self.stack.clear();
                    for (then_value, else_value) in then_stack.iter().zip(&else_stack) {
                        let then_type =
                            self.value_types.get(then_value).copied().ok_or_else(|| {
                                JudeccaError::at(
                                    "E8001",
                                    format!("missing type for SSA value {} in then branch", then_value),
                                    span,
                                )
                            })?;
                        let else_type =
                            self.value_types.get(else_value).copied().ok_or_else(|| {
                                JudeccaError::at(
                                    "E8001",
                                    format!("missing type for SSA value {} in else branch", else_value),
                                    span,
                                )
                            })?;
                        if then_type != else_type {
                            return Err(JudeccaError::at(
                                "E2002",
                                "mismatched SSA phi input types",
                                span,
                            ));
                        }
                        let merged = self
                            .emit(
                                "phi",
                                vec![*then_value, *else_value],
                                Some(then_type),
                                span,
                                Effects::NONE,
                                false,
                            )
                            .unwrap();
                        self.stack.push(merged);
                    }
                }
                Stmt::HostCall { id, argc, .. } => {
                    let mut args = Vec::with_capacity(*argc as usize);
                    for _ in 0..*argc {
                        args.push(self.stack.pop().ok_or_else(|| {
                            JudeccaError::at("E2001", "SSA hostcall stack underflow", span)
                        })?);
                    }
                    args.reverse();
                    let ret_ty = if self.word_width == 64 {
                        ValueType::U64
                    } else {
                        ValueType::Word
                    };
                    let val = self
                        .emit(
                            &format!("hostcall_{id}"),
                            args,
                            Some(ret_ty),
                            span,
                            Effects::IO,
                            false,
                        )
                        .unwrap();
                    self.stack.push(val);
                }
                Stmt::Repeat { count, body, .. } => {
                    let marker = self.instructions.len();
                    self.emit("repeat", vec![], None, span, Effects::NONE, false);
                    self.instructions[marker].repeat_count = Some(*count);

                    // Small fixed repeats are expanded so each state read,
                    // commit token, trap point, and value definition is
                    // represented exactly in SSA.
                    if *count <= SSA_REPEAT_UNROLL_LIMIT {
                        for _ in 0..*count {
                            self.compile_seq(body)?;
                        }
                        continue;
                    }

                    // Larger fixed repeats use one loop-carried body. The
                    // source-level count remains metadata; the runtime
                    // bytecode still performs the exact number of iterations.
                    let base_stack = self.stack.clone();
                    let base_locals = self.locals.clone();
                    let header_token = self.next_token;
                    self.next_token += 1;
                    self.token = header_token;
                    self.instructions[marker].ctx_out = Some(header_token);

                    let mut stack_phis = Vec::new();
                    for initial in &base_stack {
                        let ty = self.value_types.get(initial).copied().ok_or_else(|| {
                            JudeccaError::at(
                                "E8001",
                                format!("missing type for repeat SSA value {}", initial),
                                span,
                            )
                        })?;
                        let value = self
                            .emit(
                                "loop.phi",
                                vec![*initial, SSA_LOOP_BACK_PLACEHOLDER],
                                Some(ty),
                                span,
                                Effects::NONE,
                                false,
                            )
                            .unwrap();
                        stack_phis.push((self.instructions.len() - 1, value));
                    }

                    let mut local_names = base_locals.keys().cloned().collect::<Vec<_>>();
                    local_names.sort();
                    let mut local_phis = Vec::new();
                    for name in local_names {
                        let initial = base_locals[&name];
                        let ty = self.value_types.get(&initial).copied().ok_or_else(|| {
                            JudeccaError::at(
                                "E8001",
                                format!("missing SSA type for repeat local {}", name),
                                span,
                            )
                        })?;
                        let value = self
                            .emit(
                                "loop.phi",
                                vec![initial, SSA_LOOP_BACK_PLACEHOLDER],
                                Some(ty),
                                span,
                                Effects::NONE,
                                false,
                            )
                            .unwrap();
                        self.locals.insert(name.clone(), value);
                        local_phis.push((name, self.instructions.len() - 1));
                    }
                    self.stack = stack_phis.iter().map(|(_, value)| *value).collect();

                    self.compile_seq(body)?;
                    let body_stack = self.stack.clone();
                    if body_stack.len() != base_stack.len() {
                        return Err(JudeccaError::at(
                            "E2001",
                            "SSA value count differs before and after repeat body",
                            span,
                        ));
                    }

                    for ((phi_index, _), body_value) in stack_phis.iter().zip(&body_stack) {
                        self.instructions[*phi_index].inputs[1] = *body_value;
                    }

                    let mut after_locals = base_locals.clone();
                    for (name, phi_index) in local_phis {
                        if let Some(body_value) = self.locals.get(&name).copied() {
                            self.instructions[phi_index].inputs[1] = body_value;
                            after_locals.insert(name, body_value);
                        }
                    }

                    let back_token = self.token;
                    self.instructions[marker].repeat_back_token = Some(back_token);
                    self.emit("repeat.end", vec![], None, span, Effects::NONE, false);
                    self.stack = body_stack;
                    self.locals = after_locals;
                }
            }
        }
        Ok(())
    }
}

pub fn build_ssa(
    program: &Program,
    signatures: &[FunctionSig],
) -> Result<SsaProgram, JudeccaError> {
    let mut functions = Vec::new();
    for function in &program.functions {
        let index = signatures
            .iter()
            .position(|sig| sig.name == function.name)
            .unwrap();
        let mut builder = SsaBuilder::new(signatures, &program.records, program.word_width);
        for param in &function.params {
            let value = builder.new_value();
            builder.value_types.insert(value, param.ty);
            builder.locals.insert(param.name.clone(), value);
        }
        builder.compile_seq(&function.body)?;
        functions.push(SsaFunction {
            name: function.name.clone(),
            params: signatures[index].params.clone(),
            returns: signatures[index].returns.clone(),
            effects: signatures[index].effects,
            instructions: builder.instructions,
        });
    }
    let mut main_builder = SsaBuilder::new(signatures, &program.records, program.word_width);
    main_builder.compile_seq(&program.body)?;
    Ok(SsaProgram {
        functions,
        main: SsaFunction {
            name: "<main>".to_owned(),
            params: vec![],
            returns: vec![],
            effects: Effects::NONE,
            instructions: main_builder.instructions,
        },
    })
}

fn verify_ssa_inputs(
    instruction: &SsaInstr,
    defined: &HashMap<u32, ValueType>,
    expected: &[ValueType],
) -> Result<(), JudeccaError> {
    if instruction.inputs.len() != expected.len() {
        return Err(JudeccaError::at(
            "E8001",
            format!(
                "SSA {} input count mismatch: expected={} actual={}",
                instruction.op,
                expected.len(),
                instruction.inputs.len()
            ),
            &instruction.origin,
        ));
    }
    for (input, expected_type) in instruction.inputs.iter().zip(expected) {
        let actual_type = defined.get(input).ok_or_else(|| {
            JudeccaError::at(
                "E8001",
                format!("undefined SSA value {}", input),
                &instruction.origin,
            )
        })?;
        if !types_compatible(*expected_type, *actual_type) {
            return Err(JudeccaError::at(
                "E8001",
                format!(
                    "SSA {} input type mismatch: expected={} actual={}",
                    instruction.op,
                    expected_type.name(),
                    actual_type.name()
                ),
                &instruction.origin,
            ));
        }
    }
    Ok(())
}

fn verify_ssa_output(
    instruction: &SsaInstr,
    expected: Option<ValueType>,
) -> Result<(), JudeccaError> {
    let actual = instruction.output.map(|(_, ty)| ty);
    let compatible = match (expected, actual) {
        (None, None) => true,
        (Some(expected), Some(actual)) => types_compatible(expected, actual),
        _ => false,
    };
    if !compatible {
        return Err(JudeccaError::at(
            "E8001",
            format!(
                "SSA {} output type mismatch: expected={:?} actual={:?}",
                instruction.op, expected, actual
            ),
            &instruction.origin,
        ));
    }
    Ok(())
}

fn verify_ssa_instruction(
    instruction: &SsaInstr,
    defined: &HashMap<u32, ValueType>,
) -> Result<(), JudeccaError> {
    match instruction.op.as_str() {
        "const" => {
            if !instruction.inputs.is_empty() || instruction.output.is_none() {
                return Err(JudeccaError::at(
                    "E8001",
                    "invalid inputs/outputs for SSA const",
                    &instruction.origin,
                ));
            }
        }
        "+" | "-" | "*" | "^" | "&" | "|" | "<<" | ">>" | "/" | "%" => {
            let ty = instruction
                .inputs
                .first()
                .and_then(|id| defined.get(id).copied())
                .filter(|t| *t == ValueType::U64)
                .unwrap_or(ValueType::Word);
            verify_ssa_inputs(instruction, defined, &[ty, ty])?;
            verify_ssa_output(instruction, Some(ty))?;
        }
        "=" | "!=" | "<" | "<=" | ">" | ">=" => {
            let ty = instruction
                .inputs
                .first()
                .and_then(|id| defined.get(id).copied())
                .filter(|t| *t == ValueType::U64)
                .unwrap_or(ValueType::Word);
            verify_ssa_inputs(instruction, defined, &[ty, ty])?;
            verify_ssa_output(instruction, Some(ValueType::Bool))?;
        }
        "state_op" | "state_op_1" | "state_op_2" | "state_op_3" => {
            verify_ssa_inputs(instruction, defined, &[ValueType::Word, ValueType::Word])?;
            verify_ssa_output(instruction, Some(ValueType::Word))?;
            if !instruction.effects.contains(Effects::CTX_READ) {
                return Err(JudeccaError::at(
                    "E8001",
                    "SSA state operation missing ctx.read effect",
                    &instruction.origin,
                ));
            }
        }
        op if op.starts_with("hostcall_") => {
            for input in &instruction.inputs {
                if !defined.contains_key(input) {
                    return Err(JudeccaError::at(
                        "E8001",
                        format!("undefined SSA hostcall input {input}"),
                        &instruction.origin,
                    ));
                }
            }
            if !instruction.effects.contains(Effects::IO) {
                return Err(JudeccaError::at(
                    "E8001",
                    "SSA hostcall missing IO effect",
                    &instruction.origin,
                ));
            }
        }
        "output" => {
            let ty = instruction
                .inputs
                .first()
                .and_then(|id| defined.get(id).copied())
                .filter(|t| *t == ValueType::U64)
                .unwrap_or(ValueType::Word);
            verify_ssa_inputs(instruction, defined, &[ty])?;
            verify_ssa_output(instruction, None)?;
            if !instruction.effects.contains(Effects::IO) {
                return Err(JudeccaError::at(
                    "E8001",
                    "SSA output missing io effect",
                    &instruction.origin,
                ));
            }
        }
        "store" => {
            if instruction.inputs.len() != 1 {
                return Err(JudeccaError::at(
                    "E8001",
                    "invalid SSA store input count",
                    &instruction.origin,
                ));
            }
            if !defined.contains_key(&instruction.inputs[0]) {
                return Err(JudeccaError::at(
                    "E8001",
                    "undefined SSA store input",
                    &instruction.origin,
                ));
            }
            verify_ssa_output(instruction, None)?;
        }
        "branch" => {
            verify_ssa_inputs(instruction, defined, &[ValueType::Bool])?;
            verify_ssa_output(instruction, None)?;
        }
        "branch.then" | "branch.else" | "branch.join" => {
            if !instruction.inputs.is_empty() {
                return Err(JudeccaError::at(
                    "E8001",
                    format!("SSA {} must not have inputs", instruction.op),
                    &instruction.origin,
                ));
            }
            verify_ssa_output(instruction, None)?;
        }
        "repeat" => {
            if !instruction.inputs.is_empty() || instruction.repeat_count.is_none() {
                return Err(JudeccaError::at(
                    "E8001",
                    "SSA repeat metadata is invalid",
                    &instruction.origin,
                ));
            }
            verify_ssa_output(instruction, None)?;
        }
        "repeat.end" => {
            if !instruction.inputs.is_empty() {
                return Err(JudeccaError::at(
                    "E8001",
                    "SSA repeat.end must not have inputs",
                    &instruction.origin,
                ));
            }
            verify_ssa_output(instruction, None)?;
        }
        "loop.phi" => {
            if instruction.inputs.len() != 2 {
                return Err(JudeccaError::at(
                    "E8001",
                    "SSA loop.phi requires initial and back-edge values",
                    &instruction.origin,
                ));
            }
            let Some((_, ty)) = instruction.output else {
                return Err(JudeccaError::at(
                    "E8001",
                    "missing SSA loop.phi result",
                    &instruction.origin,
                ));
            };
            if ty == ValueType::Void {
                return Err(JudeccaError::at(
                    "E8001",
                    "SSA loop.phi result cannot be void",
                    &instruction.origin,
                ));
            }
        }
        "snapshot.begin" | "snapshot.commit" => {
            if !instruction.inputs.is_empty() {
                return Err(JudeccaError::at(
                    "E8001",
                    format!("SSA {} must not have inputs", instruction.op),
                    &instruction.origin,
                ));
            }
            verify_ssa_output(instruction, None)?;
        }
        "phi" => {
            if instruction.inputs.len() != 2 {
                return Err(JudeccaError::at(
                    "E8001",
                    "SSA phi requires two branch inputs",
                    &instruction.origin,
                ));
            }
            let first = defined.get(&instruction.inputs[0]).ok_or_else(|| {
                JudeccaError::at(
                    "E8001",
                    format!("undefined SSA phi value {}", instruction.inputs[0]),
                    &instruction.origin,
                )
            })?;
            let second = defined.get(&instruction.inputs[1]).ok_or_else(|| {
                JudeccaError::at(
                    "E8001",
                    format!("undefined SSA phi value {}", instruction.inputs[1]),
                    &instruction.origin,
                )
            })?;
            if first != second {
                return Err(JudeccaError::at(
                    "E8001",
                    "mismatched SSA phi input types",
                    &instruction.origin,
                ));
            }
            verify_ssa_output(instruction, Some(*first))?;
        }
        op if op.starts_with("builtin:")
            || op.starts_with("call:")
            || op.starts_with("call.result:") => {}
        _ => {
            return Err(JudeccaError::at(
                "E8001",
                format!("unknown SSA op {}", instruction.op),
                &instruction.origin,
            ))
        }
    }
    if instruction.op != "branch.join"
        && instruction.op != "repeat"
        && instruction.ctx_out.is_some()
        && !instruction.effects.contains(Effects::CTX_ADVANCE)
    {
        return Err(JudeccaError::at(
            "E8001",
            "SSA op emitting a context token is missing ctx.advance effect",
            &instruction.origin,
        ));
    }
    Ok(())
}

#[derive(Clone)]
struct SsaBranchFrame {
    entry_token: u32,
    base_defined: HashMap<u32, ValueType>,
    then_defined: Option<HashMap<u32, ValueType>>,
    else_defined: Option<HashMap<u32, ValueType>>,
    joined: bool,
    phi_open: bool,
}

struct SsaRepeatFrame {
    marker_index: usize,
    header_token: u32,
    branch_depth: usize,
    phi_open: bool,
    phi_indices: Vec<usize>,
}

fn verify_ssa_function(function: &SsaFunction) -> Result<(), JudeccaError> {
    let mut defined = HashMap::<u32, ValueType>::new();
    for (index, ty) in function.params.iter().enumerate() {
        if *ty == ValueType::Void {
            return Err(JudeccaError::new(
                "E8001",
                "SSA parameter cannot be void",
                None,
            ));
        }
        defined.insert(index as u32, *ty);
    }
    let mut token = 0u32;
    let mut branches = Vec::<SsaBranchFrame>::new();
    let mut repeats = Vec::<SsaRepeatFrame>::new();

    for (index, instruction) in function.instructions.iter().enumerate() {
        if instruction.id != index as u32 {
            return Err(JudeccaError::at(
                "E8001",
                "SSA instruction id out of sequence",
                &instruction.origin,
            ));
        }

        if branches
            .last()
            .is_some_and(|branch| branch.phi_open && instruction.op != "phi")
        {
            branches.pop();
        }
        if let Some(repeat) = repeats.last_mut() {
            if instruction.op != "loop.phi" && instruction.op != "repeat.end" {
                repeat.phi_open = false;
            }
        }

        match instruction.op.as_str() {
            "repeat" => {
                if instruction.ctx_in != token {
                    return Err(JudeccaError::at(
                        "E8001",
                        "SSA repeat header context token chain is broken",
                        &instruction.origin,
                    ));
                }
                verify_ssa_instruction(instruction, &defined)?;
                let count = instruction.repeat_count.unwrap();
                match (instruction.ctx_out, instruction.repeat_back_token) {
                    (None, None) if count <= SSA_REPEAT_UNROLL_LIMIT => {}
                    (Some(next), Some(_)) if count > SSA_REPEAT_UNROLL_LIMIT => {
                        if next <= token {
                            return Err(JudeccaError::at(
                                "E8001",
                                "SSA repeat header token did not advance",
                                &instruction.origin,
                            ));
                        }
                        token = next;
                        repeats.push(SsaRepeatFrame {
                            marker_index: index,
                            header_token: next,
                            branch_depth: branches.len(),
                            phi_open: true,
                            phi_indices: Vec::new(),
                        });
                    }
                    _ => {
                        return Err(JudeccaError::at(
                            "E8001",
                            "SSA repeat count does not match loop-carried metadata",
                            &instruction.origin,
                        ));
                    }
                }
                continue;
            }
            "loop.phi" => {
                let repeat = repeats.last_mut().ok_or_else(|| {
                    JudeccaError::at(
                        "E8001",
                        "SSA loop.phi appeared without a repeat header",
                        &instruction.origin,
                    )
                })?;
                if !repeat.phi_open || instruction.ctx_in != repeat.header_token {
                    return Err(JudeccaError::at(
                        "E8001",
                        "invalid SSA loop.phi position or context token",
                        &instruction.origin,
                    ));
                }
                if instruction.inputs.len() != 2 {
                    return Err(JudeccaError::at(
                        "E8001",
                        "invalid SSA loop.phi input count",
                        &instruction.origin,
                    ));
                }
                let initial_type = defined.get(&instruction.inputs[0]).ok_or_else(|| {
                    JudeccaError::at(
                        "E8001",
                        format!(
                            "undefined SSA loop.phi initial value {}",
                            instruction.inputs[0]
                        ),
                        &instruction.origin,
                    )
                })?;
                verify_ssa_output(instruction, Some(*initial_type))?;
                if let Some(back_type) = defined.get(&instruction.inputs[1]) {
                    if back_type != initial_type {
                        return Err(JudeccaError::at(
                            "E8001",
                            "mismatched SSA loop.phi back-edge type",
                            &instruction.origin,
                        ));
                    }
                }
                let (value, ty) = instruction.output.ok_or_else(|| {
                    JudeccaError::at("E8001", "missing SSA loop.phi result", &instruction.origin)
                })?;
                if ty == ValueType::Void || defined.insert(value, ty).is_some() {
                    return Err(JudeccaError::at(
                        "E8001",
                        "invalid SSA loop.phi result",
                        &instruction.origin,
                    ));
                }
                repeat.phi_indices.push(index);
                continue;
            }
            "repeat.end" => {
                let repeat = repeats.pop().ok_or_else(|| {
                    JudeccaError::at(
                        "E8001",
                        "SSA repeat.end appeared without a repeat header",
                        &instruction.origin,
                    )
                })?;
                while branches.len() > repeat.branch_depth
                    && branches.last().is_some_and(|branch| branch.phi_open)
                {
                    branches.pop();
                }
                if branches.len() != repeat.branch_depth || instruction.ctx_in != token {
                    return Err(JudeccaError::at(
                        "E8001",
                        "unclosed control flow at SSA repeat.end",
                        &instruction.origin,
                    ));
                }
                verify_ssa_instruction(instruction, &defined)?;
                let marker = &function.instructions[repeat.marker_index];
                if marker.ctx_out != Some(repeat.header_token)
                    || marker.repeat_back_token != Some(token)
                {
                    return Err(JudeccaError::at(
                        "E8001",
                        "mismatched SSA repeat back-edge context token",
                        &instruction.origin,
                    ));
                }
                for phi_index in repeat.phi_indices {
                    let phi = &function.instructions[phi_index];
                    let back_value = phi.inputs[1];
                    if back_value == SSA_LOOP_BACK_PLACEHOLDER {
                        return Err(JudeccaError::at(
                            "E8001",
                            "missing SSA loop.phi back-edge value",
                            &phi.origin,
                        ));
                    }
                    let initial_type = defined.get(&phi.inputs[0]).ok_or_else(|| {
                        JudeccaError::at("E8001", "SSA loop.phi initial value was lost", &phi.origin)
                    })?;
                    let back_type = defined.get(&back_value).ok_or_else(|| {
                        JudeccaError::at(
                            "E8001",
                            format!(
                                "undefined SSA loop.phi back-edge value {}",
                                back_value
                            ),
                            &phi.origin,
                        )
                    })?;
                    if initial_type != back_type
                        || phi.output.map(|(_, ty)| ty) != Some(*initial_type)
                    {
                        return Err(JudeccaError::at(
                            "E8001",
                            "SSA loop.phi back-edge type check failed",
                            &phi.origin,
                        ));
                    }
                }
                continue;
            }
            "branch.then" => {
                let branch = branches.last().ok_or_else(|| {
                    JudeccaError::at(
                        "E8001",
                        "SSA branch.then appeared without a branch",
                        &instruction.origin,
                    )
                })?;
                if branch.then_defined.is_some()
                    || branch.else_defined.is_some()
                    || instruction.ctx_in != branch.entry_token
                {
                    return Err(JudeccaError::at(
                        "E8001",
                        "invalid SSA branch.then path",
                        &instruction.origin,
                    ));
                }
                verify_ssa_instruction(instruction, &defined)?;
                continue;
            }
            "branch.else" => {
                let branch = branches.last_mut().ok_or_else(|| {
                    JudeccaError::at(
                        "E8001",
                        "SSA branch.else appeared without a branch",
                        &instruction.origin,
                    )
                })?;
                if branch.then_defined.is_some()
                    || branch.else_defined.is_some()
                    || instruction.ctx_in != token
                {
                    return Err(JudeccaError::at(
                        "E8001",
                        "invalid SSA branch.else path",
                        &instruction.origin,
                    ));
                }
                verify_ssa_instruction(instruction, &defined)?;
                branch.then_defined = Some(defined.clone());
                defined = branch.base_defined.clone();
                token = branch.entry_token;
                continue;
            }
            "branch.join" => {
                let branch = branches.last_mut().ok_or_else(|| {
                    JudeccaError::at(
                        "E8001",
                        "SSA branch.join appeared without a branch",
                        &instruction.origin,
                    )
                })?;
                if branch.then_defined.is_none()
                    || branch.else_defined.is_some()
                    || branch.joined
                    || instruction.ctx_in != token
                {
                    return Err(JudeccaError::at(
                        "E8001",
                        "invalid SSA branch.join path",
                        &instruction.origin,
                    ));
                }
                let next = instruction.ctx_out.ok_or_else(|| {
                    JudeccaError::at(
                        "E8001",
                        "SSA branch.join missing context phi result",
                        &instruction.origin,
                    )
                })?;
                if next <= token {
                    return Err(JudeccaError::at(
                        "E8001",
                        "SSA branch.join token did not advance",
                        &instruction.origin,
                    ));
                }
                verify_ssa_instruction(instruction, &defined)?;
                branch.else_defined = Some(defined.clone());
                branch.joined = true;
                branch.phi_open = true;
                defined = branch.base_defined.clone();
                token = next;
                continue;
            }
            "phi" => {
                let branch = branches.last_mut().ok_or_else(|| {
                    JudeccaError::at(
                        "E8001",
                        "SSA phi appeared without a branch join",
                        &instruction.origin,
                    )
                })?;
                if !branch.phi_open || instruction.ctx_in != token {
                    return Err(JudeccaError::at(
                        "E8001",
                        "SSA phi does not use a valid join token",
                        &instruction.origin,
                    ));
                }
                let then_defined = branch.then_defined.as_ref().ok_or_else(|| {
                    JudeccaError::at(
                        "E8001",
                        "missing then path for SSA phi",
                        &instruction.origin,
                    )
                })?;
                let else_defined = branch.else_defined.as_ref().ok_or_else(|| {
                    JudeccaError::at(
                        "E8001",
                        "missing else path for SSA phi",
                        &instruction.origin,
                    )
                })?;
                if instruction.inputs.len() != 2 {
                    return Err(JudeccaError::at(
                        "E8001",
                        "SSA phi requires two branch inputs",
                        &instruction.origin,
                    ));
                }
                let then_type = then_defined.get(&instruction.inputs[0]).ok_or_else(|| {
                    JudeccaError::at(
                        "E8001",
                        format!("SSA phi value {} not defined on then path", instruction.inputs[0]),
                        &instruction.origin,
                    )
                })?;
                let else_type = else_defined.get(&instruction.inputs[1]).ok_or_else(|| {
                    JudeccaError::at(
                        "E8001",
                        format!("SSA phi value {} not defined on else path", instruction.inputs[1]),
                        &instruction.origin,
                    )
                })?;
                if then_type != else_type {
                    return Err(JudeccaError::at(
                        "E8001",
                        "mismatched SSA phi input types",
                        &instruction.origin,
                    ));
                }
                verify_ssa_output(instruction, Some(*then_type))?;
                if let Some((value, ty)) = instruction.output {
                    if ty == ValueType::Void || defined.insert(value, ty).is_some() {
                        return Err(JudeccaError::at(
                            "E8001",
                            "invalid SSA phi result",
                            &instruction.origin,
                        ));
                    }
                } else {
                    return Err(JudeccaError::at(
                        "E8001",
                        "missing SSA phi result",
                        &instruction.origin,
                    ));
                }
                continue;
            }
            _ => {}
        }

        if instruction.ctx_in != token {
            return Err(JudeccaError::at(
                "E8001",
                "SSA context token chain is broken",
                &instruction.origin,
            ));
        }
        for input in &instruction.inputs {
            if !defined.contains_key(input) {
                return Err(JudeccaError::at(
                    "E8001",
                    format!("undefined SSA value {}", input),
                    &instruction.origin,
                ));
            }
        }
        verify_ssa_instruction(instruction, &defined)?;
        if let Some((value, ty)) = instruction.output {
            if ty == ValueType::Void {
                return Err(JudeccaError::at(
                    "E8001",
                    "SSA output cannot be void",
                    &instruction.origin,
                ));
            }
            if defined.insert(value, ty).is_some() {
                return Err(JudeccaError::at(
                    "E8001",
                    format!("duplicate definition of SSA value {}", value),
                    &instruction.origin,
                ));
            }
        }
        if let Some(next) = instruction.ctx_out {
            if next <= token {
                return Err(JudeccaError::at(
                    "E8001",
                    "context token must increase monotonically",
                    &instruction.origin,
                ));
            }
            token = next;
        }
        if instruction.op == "branch" {
            branches.push(SsaBranchFrame {
                entry_token: token,
                base_defined: defined.clone(),
                then_defined: None,
                else_defined: None,
                joined: false,
                phi_open: false,
            });
        }
    }
    if branches.iter().any(|branch| !branch.joined) {
        return Err(JudeccaError::new(
            "E8001",
            "SSA branch ended without a join",
            None,
        ));
    }
    if !repeats.is_empty() {
        return Err(JudeccaError::new(
            "E8001",
            "SSA repeat ended without repeat.end",
            None,
        ));
    }
    Ok(())
}

pub fn verify_ssa(program: &SsaProgram) -> Result<(), JudeccaError> {
    for function in &program.functions {
        verify_ssa_function(function)?;
    }
    verify_ssa_function(&program.main)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Instr {
    PushWord(Word),
    PushU64(u64),
    HostCall {
        id: u8,
        argc: u8,
    },
    PushBool(bool),
    Load(u16),
    Store(u16),
    Binary(String),
    Compare(String),
    FixedBinary {
        width: u8,
        op: String,
    },
    FixedCompare {
        width: u8,
        op: String,
    },
    State,
    StateOp(u8),
    Output,
    Dup,
    Drop,
    Swap,
    BoolNot,
    BoolAnd,
    BoolOr,
    BytesAlloc,
    BytesLen,
    BytesGet,
    BytesSet,
    BytesAllocU16,
    BytesLenU16,
    BytesGetU16,
    BytesSetU16,
    BytesFree,
    Utf8Valid,
    Utf8FromBytes,
    Utf8Len,
    Utf8ByteLen,
    Utf8ToBytes,
    Utf8Free,
    ArrayAlloc,
    ArrayLen,
    ArrayGet,
    ArraySet,
    ArrayFree,
    ArrayU16Alloc,
    ArrayU16Len,
    ArrayU16Get,
    ArrayU16Set,
    ArrayU16Free,
    ArrayU32Alloc,
    ArrayU32Len,
    ArrayU32Get,
    ArrayU32Set,
    ArrayU32Free,
    ArrayU64Alloc,
    ArrayU64Len,
    ArrayU64Get,
    ArrayU64Set,
    ArrayU64Free,
    ResultOk,
    ResultErr,
    ResultIsOk,
    ResultUnwrap,
    ResultUnwrapOr,
    ResultError,
    RecordMake,
    RecordFirst,
    RecordSecond,
    RecordGet,
    RecordWithFirst,
    RecordWithSecond,
    RecordMakeNamed {
        schema: u16,
        field_count: u8,
    },
    RecordGetNamed {
        schema: u16,
        field: u8,
    },
    RecordWithNamed {
        schema: u16,
        field: u8,
    },
    U16FromWord,
    U16ToWord,
    U16FromBytes,
    U16ToBytes,
    U32FromWord,
    U32ToWord,
    U32FromBytes,
    U32ToBytes,
    U64FromWord,
    U64ToWord,
    U64FromBytes,
    U64ToBytes,
    Call(u16),
    Snapshot(Vec<Instr>),
    Branch {
        then_code: Vec<Instr>,
        else_code: Vec<Instr>,
    },
    Repeat {
        count: u32,
        body: Vec<Instr>,
    },
}

#[derive(Clone, Debug)]
pub struct FunctionCode {
    pub name: String,
    pub params: Vec<ValueType>,
    pub returns: Vec<ValueType>,
    pub locals: Vec<String>,
    pub code: Vec<Instr>,
    pub effects: Effects,
    pub opens_snapshot: bool,
    pub dynamic: bool,
}

#[derive(Clone, Debug)]
pub struct BytecodeProgram {
    pub word_width: u8,
    pub records: Vec<RecordDecl>,
    pub functions: Vec<FunctionCode>,
    pub main: Vec<Instr>,
    pub main_locals: u16,
    pub digest: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DynamicPolicy {
    pub max_nodes: usize,
}

impl Default for DynamicPolicy {
    fn default() -> Self {
        Self {
            max_nodes: MAX_DYNAMIC_NODES,
        }
    }
}

/// Execution budget for the bounded dynamic contract checker.
///
/// A contract result is always scoped to these states, input domains, fuel,
/// and the current program digest. A complete finite scope can be reported as
/// VERIFIED; an incomplete scope is reported as UNKNOWN rather than being
/// mistaken for a universal proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContractBudget {
    pub max_cases: u64,
    pub fuel_per_case: u64,
    pub initial_states: Vec<Word>,
}

impl Default for ContractBudget {
    fn default() -> Self {
        Self {
            max_cases: 65_536,
            fuel_per_case: DEFAULT_FUEL,
            initial_states: (0..=Word::MAX).collect(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContractScope {
    pub verifier_version: &'static str,
    pub memory_model: &'static str,
    pub language_version: &'static str,
    pub word_width: u8,
    pub slot: String,
    pub program_digest: u64,
    pub parameter_types: Vec<ValueType>,
    pub return_type: Option<ValueType>,
    pub effects: Effects,
    pub initial_states: Vec<Word>,
    pub argument_value_counts: Vec<u64>,
    pub total_cases: u64,
    pub case_budget: u64,
    pub fuel_per_case: u64,
}

impl ContractScope {
    fn unavailable(slot: &str, program_digest: u64, budget: &ContractBudget) -> Self {
        Self {
            verifier_version: "contract-bounded-v1",
            memory_model: "region-id/generation/typed-handle-v1",
            language_version: LANGUAGE_VERSION,
            word_width: 8,
            slot: slot.to_owned(),
            program_digest,
            parameter_types: Vec::new(),
            return_type: None,
            effects: Effects::NONE,
            initial_states: budget.initial_states.clone(),
            argument_value_counts: Vec::new(),
            total_cases: 0,
            case_budget: budget.max_cases,
            fuel_per_case: budget.fuel_per_case,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ContractResult {
    Verified {
        scope: ContractScope,
        checked_cases: u64,
    },
    Counterexample {
        scope: ContractScope,
        checked_cases: u64,
        initial_state: Word,
        arguments: Vec<u64>,
        expected: DynamicScalarCallSnapshot,
        actual: DynamicScalarCallSnapshot,
    },
    Unknown {
        scope: ContractScope,
        checked_cases: u64,
        reason: String,
    },
    Unsupported {
        scope: ContractScope,
        reason: String,
    },
    ToolError {
        scope: ContractScope,
        error: JudeccaError,
    },
}

impl ContractResult {
    pub fn status(&self) -> &'static str {
        match self {
            Self::Verified { .. } => "VERIFIED",
            Self::Counterexample { .. } => "COUNTEREXAMPLE",
            Self::Unknown { .. } => "UNKNOWN",
            Self::Unsupported { .. } => "UNSUPPORTED",
            Self::ToolError { .. } => "TOOL_ERROR",
        }
    }

    pub fn scope(&self) -> &ContractScope {
        match self {
            Self::Verified { scope, .. }
            | Self::Counterexample { scope, .. }
            | Self::Unknown { scope, .. }
            | Self::Unsupported { scope, .. }
            | Self::ToolError { scope, .. } => scope,
        }
    }

    pub fn checked_cases(&self) -> u64 {
        match self {
            Self::Verified { checked_cases, .. }
            | Self::Counterexample { checked_cases, .. }
            | Self::Unknown { checked_cases, .. } => *checked_cases,
            Self::Unsupported { .. } | Self::ToolError { .. } => 0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DynamicBinary {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    Xor,
    And,
    Or,
    Shl,
    Shr,
}

impl DynamicBinary {
    fn as_str(self) -> &'static str {
        match self {
            Self::Add => "+",
            Self::Sub => "-",
            Self::Mul => "*",
            Self::Div => "/",
            Self::Rem => "%",
            Self::Xor => "^",
            Self::And => "&",
            Self::Or => "|",
            Self::Shl => "<<",
            Self::Shr => ">>",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DynamicCompare {
    Equal,
    NotEqual,
    Less,
    LessOrEqual,
    Greater,
    GreaterOrEqual,
}

impl DynamicCompare {
    fn as_str(self) -> &'static str {
        match self {
            Self::Equal => "=",
            Self::NotEqual => "!=",
            Self::Less => "<",
            Self::LessOrEqual => "<=",
            Self::Greater => ">",
            Self::GreaterOrEqual => ">=",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DynamicOp {
    Word(Word),
    Bool(bool),
    Argument(u8),
    FixedFromWord(u8),
    Binary(DynamicBinary),
    Compare(DynamicCompare),
    FixedBinary {
        width: u8,
        operation: DynamicBinary,
    },
    FixedCompare {
        width: u8,
        operation: DynamicCompare,
    },
    State(u8),
    Output,
    Dup,
    Drop,
    Swap,
    Call(String),
    Branch {
        then_ops: Vec<DynamicOp>,
        else_ops: Vec<DynamicOp>,
    },
    Repeat {
        count: u32,
        body: Vec<DynamicOp>,
    },
}

impl DynamicOp {
    pub fn word(value: Word) -> Self {
        Self::Word(value)
    }

    pub fn bool(value: bool) -> Self {
        Self::Bool(value)
    }

    pub fn argument(index: u8) -> Self {
        Self::Argument(index)
    }

    pub fn fixed_from_word(width: u8) -> Self {
        Self::FixedFromWord(width)
    }

    pub fn binary(operation: DynamicBinary) -> Self {
        Self::Binary(operation)
    }

    pub fn compare(operation: DynamicCompare) -> Self {
        Self::Compare(operation)
    }

    pub fn fixed_binary(width: u8, operation: DynamicBinary) -> Self {
        Self::FixedBinary { width, operation }
    }

    pub fn fixed_compare(width: u8, operation: DynamicCompare) -> Self {
        Self::FixedCompare { width, operation }
    }

    pub fn state(variant: u8) -> Self {
        Self::State(variant)
    }

    pub fn branch(then_ops: Vec<Self>, else_ops: Vec<Self>) -> Self {
        Self::Branch { then_ops, else_ops }
    }

    pub fn repeat(count: u32, body: Vec<Self>) -> Self {
        Self::Repeat { count, body }
    }
}

#[derive(Clone, Debug)]
struct DynamicStaticCallTarget {
    name: String,
    index: u16,
    params: Vec<ValueType>,
    return_type: ValueType,
}

fn dynamic_scalar_zero_value(ty: ValueType) -> Value {
    match ty {
        ValueType::Word => Value::Word(0),
        ValueType::Bool => Value::Bool(false),
        ValueType::U16 => Value::U16(0),
        ValueType::U32 => Value::U32(0),
        ValueType::U64 => Value::U64(0),
        _ => unreachable!("dynamic static helper return must be scalar"),
    }
}

fn dynamic_static_call_stub(target: &DynamicStaticCallTarget) -> Function {
    Function {
        name: target.name.clone(),
        params: target
            .params
            .iter()
            .enumerate()
            .map(|(index, ty)| Param {
                name: format!("arg{}", index),
                ty: *ty,
                span: Span::default(),
            })
            .collect(),
        return_type: Some(target.return_type),
        dynamic: false,
        body: vec![Stmt::Literal {
            value: dynamic_scalar_zero_value(target.return_type),
            span: Span::default(),
        }],
        span: Span::default(),
    }
}

#[derive(Clone, Debug)]
pub struct DynamicBuilder {
    slot: String,
    slot_index: u16,
    base_digest: u64,
    built_revision: u64,
    params: Vec<ValueType>,
    returns: Vec<ValueType>,
    static_call_targets: Vec<DynamicStaticCallTarget>,
    ops: Vec<DynamicOp>,
}

impl DynamicBuilder {
    pub fn emit(&mut self, operation: DynamicOp) -> &mut Self {
        self.ops.push(operation);
        self
    }

    pub fn push_word(&mut self, value: Word) -> &mut Self {
        self.emit(DynamicOp::Word(value))
    }

    pub fn push_bool(&mut self, value: bool) -> &mut Self {
        self.emit(DynamicOp::Bool(value))
    }

    pub fn argument(&mut self, index: u8) -> &mut Self {
        self.emit(DynamicOp::Argument(index))
    }

    pub fn fixed_from_word(&mut self, width: u8) -> &mut Self {
        self.emit(DynamicOp::FixedFromWord(width))
    }

    pub fn binary(&mut self, operation: DynamicBinary) -> &mut Self {
        self.emit(DynamicOp::Binary(operation))
    }

    pub fn compare(&mut self, operation: DynamicCompare) -> &mut Self {
        self.emit(DynamicOp::Compare(operation))
    }

    pub fn fixed_binary(&mut self, width: u8, operation: DynamicBinary) -> &mut Self {
        self.emit(DynamicOp::FixedBinary { width, operation })
    }

    pub fn fixed_compare(&mut self, width: u8, operation: DynamicCompare) -> &mut Self {
        self.emit(DynamicOp::FixedCompare { width, operation })
    }

    pub fn state(&mut self, variant: u8) -> &mut Self {
        self.emit(DynamicOp::State(variant))
    }

    pub fn output(&mut self) -> &mut Self {
        self.emit(DynamicOp::Output)
    }

    pub fn dup(&mut self) -> &mut Self {
        self.emit(DynamicOp::Dup)
    }

    pub fn drop(&mut self) -> &mut Self {
        self.emit(DynamicOp::Drop)
    }

    pub fn swap(&mut self) -> &mut Self {
        self.emit(DynamicOp::Swap)
    }

    /// Append a call to a pure scalar helper explicitly exposed by the
    /// originating runtime. Dynamic slots and effectful helpers are not
    /// exposed through this method.
    pub fn call(&mut self, name: &str) -> Result<&mut Self, JudeccaError> {
        if self
            .static_call_targets
            .iter()
            .any(|target| target.name == name)
        {
            self.emit(DynamicOp::Call(name.to_owned()));
            Ok(self)
        } else {
            Err(JudeccaError::new(
                "E7001",
                format!("disallowed static helper call: {name}"),
                None,
            ))
        }
    }

    pub fn branch(&mut self, then_ops: Vec<DynamicOp>, else_ops: Vec<DynamicOp>) -> &mut Self {
        self.emit(DynamicOp::Branch { then_ops, else_ops })
    }

    pub fn repeat(&mut self, count: u32, body: Vec<DynamicOp>) -> &mut Self {
        self.emit(DynamicOp::Repeat { count, body })
    }

    pub fn build(self) -> Result<DynamicCandidate, JudeccaError> {
        let requested_nodes = dynamic_op_node_count(&self.ops);
        if requested_nodes > MAX_DYNAMIC_NODES {
            return Err(JudeccaError::new(
                "E6001",
                "typed dynamic candidate exceeded IR node limit",
                None,
            ));
        }
        let params = self
            .params
            .iter()
            .enumerate()
            .map(|(index, ty)| Param {
                name: format!("arg{}", index),
                ty: *ty,
                span: Span::default(),
            })
            .collect();
        let mut functions = vec![Function {
            name: self.slot.clone(),
            params,
            return_type: self.returns.first().copied(),
            dynamic: true,
            body: dynamic_ops_to_stmts(&self.ops)?,
            span: Span::default(),
        }];
        for target in &self.static_call_targets {
            functions.push(dynamic_static_call_stub(target));
        }
        let program = Program {
            word_width: 8,
            imports: Vec::new(),
            records: Vec::new(),
            functions,
            body: Vec::new(),
        };
        let digest = source_digest(&dynamic_ops_canonical(
            &self.slot,
            &self.params,
            &self.returns,
            &self.ops,
        ));
        let compiled = compile_program(&program, digest)?;
        let mut function =
            compiled.functions.into_iter().next().ok_or_else(|| {
                JudeccaError::new("E7001", "missing typed candidate function", None)
            })?;
        remap_dynamic_builder_calls(&mut function.code, &self.static_call_targets)?;
        function.dynamic = true;
        if function.params != self.params || function.returns != self.returns {
            return Err(JudeccaError::new(
                "E7001",
                "typed candidate I/O types do not match builder signature",
                None,
            ));
        }
        let nodes = code_node_count(&function.code);
        if nodes > MAX_DYNAMIC_NODES {
            return Err(JudeccaError::new(
                "E6001",
                "typed dynamic candidate exceeded IR node limit",
                None,
            ));
        }
        Ok(DynamicCandidate {
            slot: self.slot,
            slot_index: self.slot_index,
            base_digest: self.base_digest,
            built_revision: self.built_revision,
            function,
            digest,
            nodes,
        })
    }
}

#[derive(Clone, Debug)]
pub struct DynamicCandidate {
    slot: String,
    slot_index: u16,
    base_digest: u64,
    built_revision: u64,
    function: FunctionCode,
    digest: u64,
    nodes: usize,
}

impl DynamicCandidate {
    pub fn slot(&self) -> &str {
        &self.slot
    }

    pub fn digest(&self) -> u64 {
        self.digest
    }

    pub fn nodes(&self) -> usize {
        self.nodes
    }
}

#[derive(Clone, Debug)]
pub struct ApprovedDynamicCandidate {
    candidate: DynamicCandidate,
    revision: u64,
}

impl ApprovedDynamicCandidate {
    pub fn slot(&self) -> &str {
        &self.candidate.slot
    }

    pub fn digest(&self) -> u64 {
        self.candidate.digest
    }
}

#[derive(Clone, Debug)]
pub struct FixedCodeHandle {
    slot: String,
    revision: u64,
    base_digest: u64,
    function: FunctionCode,
}

impl FixedCodeHandle {
    pub fn slot(&self) -> &str {
        &self.slot
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }
}

/// A persisted, canonical active version for one dynamic slot.
///
/// The bytecode is a full program image with the selected slot replaced. It
/// never contains a native pointer; the receiving runtime revalidates it
/// against its immutable base program before activation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DynamicCodeVersion {
    pub slot: String,
    pub revision: u64,
    pub bytecode: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct DynamicCallResult {
    pub values: Vec<Word>,
    pub output: Vec<Word>,
    pub state: Word,
    pub epoch: u64,
    pub memory: RegionSnapshot,
    pub error: Option<JudeccaError>,
}

#[derive(Clone, Debug)]
pub struct DynamicScalarCallResult {
    pub value: Option<u64>,
    pub value_type: ValueType,
    pub output: Vec<Word>,
    pub state: Word,
    pub epoch: u64,
    pub memory: RegionSnapshot,
    pub error: Option<JudeccaError>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DynamicCallSnapshot {
    pub values: Vec<Word>,
    pub output: Vec<Word>,
    pub state: Word,
    pub epoch: u64,
    pub memory: RegionSnapshot,
    pub error_code: Option<String>,
}

impl DynamicCallSnapshot {
    pub(crate) fn from_result(result: &DynamicCallResult) -> Self {
        Self {
            values: result.values.clone(),
            output: result.output.clone(),
            state: result.state,
            epoch: result.epoch,
            memory: result.memory.clone(),
            error_code: result.error.as_ref().map(|error| error.code.clone()),
        }
    }
}

#[derive(Clone, Debug)]
pub enum SmallU64Args {
    Inline { len: u8, values: [u64; 2] },
    Heap(Box<[u64]>),
}

impl SmallU64Args {
    #[inline]
    pub fn from_slice(args: &[u64]) -> Self {
        match args.len() {
            0 => Self::Inline {
                len: 0,
                values: [0, 0],
            },
            1 => Self::Inline {
                len: 1,
                values: [args[0], 0],
            },
            2 => Self::Inline {
                len: 2,
                values: [args[0], args[1]],
            },
            _ => Self::Heap(args.into()),
        }
    }

    #[inline]
    pub fn from_vec(args: Vec<u64>) -> Self {
        if args.len() <= 2 {
            Self::from_slice(&args)
        } else {
            Self::Heap(args.into_boxed_slice())
        }
    }

    #[inline]
    pub fn as_slice(&self) -> &[u64] {
        match self {
            Self::Inline { len, values } => &values[..usize::from(*len)],
            Self::Heap(boxed) => boxed,
        }
    }
}

impl std::ops::Deref for SmallU64Args {
    type Target = [u64];
    #[inline]
    fn deref(&self) -> &[u64] {
        self.as_slice()
    }
}

impl PartialEq for SmallU64Args {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl Eq for SmallU64Args {}

#[derive(Clone, Debug)]
pub enum TraceSlotName {
    Inline { len: u8, bytes: [u8; 14] },
    Heap(std::sync::Arc<String>),
}

impl TraceSlotName {
    #[inline]
    pub fn from_str(slot: &str) -> Self {
        let raw = slot.as_bytes();
        if raw.len() <= 14 {
            let mut bytes = [0u8; 14];
            bytes[..raw.len()].copy_from_slice(raw);
            Self::Inline {
                len: raw.len() as u8,
                bytes,
            }
        } else {
            Self::Heap(std::sync::Arc::new(slot.to_string()))
        }
    }

    #[inline]
    pub fn from_string(slot: String) -> Self {
        if slot.len() <= 14 {
            Self::from_str(&slot)
        } else {
            Self::Heap(std::sync::Arc::new(slot))
        }
    }

    #[inline]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Inline { len, bytes } => {
                std::str::from_utf8(&bytes[..usize::from(*len)]).unwrap_or("")
            }
            Self::Heap(arc) => arc.as_str(),
        }
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Inline { len, bytes } => &bytes[..usize::from(*len)],
            Self::Heap(arc) => arc.as_bytes(),
        }
    }
}

impl std::ops::Deref for TraceSlotName {
    type Target = str;
    #[inline]
    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl PartialEq for TraceSlotName {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl Eq for TraceSlotName {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DynamicScalarCallExtra {
    pub output: Vec<Word>,
    pub memory: RegionSnapshot,
    pub error_code: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DynamicScalarCallSnapshot {
    pub value: Option<u64>,
    pub value_type: ValueType,
    pub state: Word,
    pub epoch: u64,
    pub extra: Option<Box<DynamicScalarCallExtra>>,
}

impl DynamicScalarCallSnapshot {
    #[inline]
    pub(crate) fn from_result(result: &DynamicScalarCallResult) -> Self {
        let extra = if result.output.is_empty()
            && is_empty_region0_snapshot(&result.memory)
            && result.error.is_none()
        {
            None
        } else {
            Some(Box::new(DynamicScalarCallExtra {
                output: result.output.clone(),
                memory: result.memory.clone(),
                error_code: result.error.as_ref().map(|error| error.code.clone()),
            }))
        };
        Self {
            value: result.value,
            value_type: result.value_type,
            state: result.state,
            epoch: result.epoch,
            extra,
        }
    }

    #[inline]
    fn from_parts(
        value: Option<u64>,
        value_type: ValueType,
        output: Vec<Word>,
        state: Word,
        epoch: u64,
        memory: RegionSnapshot,
        error_code: Option<String>,
    ) -> Self {
        let extra = if output.is_empty()
            && is_empty_region0_snapshot(&memory)
            && error_code.is_none()
        {
            None
        } else {
            Some(Box::new(DynamicScalarCallExtra {
                output,
                memory,
                error_code,
            }))
        };
        Self {
            value,
            value_type,
            state,
            epoch,
            extra,
        }
    }

    #[inline]
    fn has_memory(&self) -> bool {
        self.extra
            .as_ref()
            .is_some_and(|extra| !is_empty_region0_snapshot(&extra.memory))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DynamicActivationEvent {
    pub slot: String,
    pub expected_revision: u64,
    pub approved_revision: u64,
    pub candidate_digest: u64,
    pub candidate_bytecode: Vec<u8>,
    pub revision: Option<u64>,
    pub error_code: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DynamicLiveCallEvent {
    pub slot: String,
    pub arguments: Vec<Word>,
    pub fuel: u64,
    pub result: DynamicCallSnapshot,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DynamicFixedCallEvent {
    pub slot: String,
    pub revision: u64,
    pub handle_bytecode: Vec<u8>,
    pub arguments: Vec<Word>,
    pub fuel: u64,
    pub result: DynamicCallSnapshot,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DynamicScalarLiveFastEvent {
    pub arg0: u64,
    pub fuel: u64,
    pub value: u64,
    pub epoch: u64,
    pub slot_bytes: [u8; 14],
    pub slot_len: u8,
    pub arg_len: u8,
    pub value_type: ValueType,
    pub state: Word,
    pub has_value: bool,
}

impl DynamicScalarLiveFastEvent {
    #[inline]
    pub fn slot_bytes(&self) -> &[u8] {
        &self.slot_bytes[..usize::from(self.slot_len)]
    }

    #[inline]
    pub fn slot_str(&self) -> &str {
        std::str::from_utf8(self.slot_bytes()).unwrap_or("")
    }

    #[inline]
    pub fn args_slice(&self) -> &[u64] {
        if self.arg_len == 0 {
            &[]
        } else {
            std::slice::from_ref(&self.arg0)
        }
    }

    #[inline]
    pub fn value_opt(&self) -> Option<u64> {
        if self.has_value {
            Some(self.value)
        } else {
            None
        }
    }

    #[inline]
    fn matches_full(&self, full: &DynamicScalarLiveCallEvent) -> bool {
        full.result.extra.is_none()
            && self.fuel == full.fuel
            && self.value_opt() == full.result.value
            && self.value_type == full.result.value_type
            && self.state == full.result.state
            && self.epoch == full.result.epoch
            && self.slot_bytes() == full.slot.as_bytes()
            && self.args_slice() == full.arguments.as_slice()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DynamicScalarLiveCallEvent {
    pub slot: TraceSlotName,
    pub arguments: SmallU64Args,
    pub fuel: u64,
    pub result: DynamicScalarCallSnapshot,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DynamicScalarFixedCallEvent {
    pub slot: String,
    pub revision: u64,
    pub handle_bytecode: Vec<u8>,
    pub arguments: SmallU64Args,
    pub fuel: u64,
    pub result: DynamicScalarCallSnapshot,
}

#[derive(Clone, Debug)]
pub enum DynamicTraceEvent {
    Activation(Box<DynamicActivationEvent>),
    LiveCall(Box<DynamicLiveCallEvent>),
    FixedCall(Box<DynamicFixedCallEvent>),
    ScalarLiveFast(DynamicScalarLiveFastEvent),
    ScalarLiveCall(Box<DynamicScalarLiveCallEvent>),
    ScalarFixedCall(Box<DynamicScalarFixedCallEvent>),
}

impl PartialEq for DynamicTraceEvent {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Activation(a), Self::Activation(b)) => a == b,
            (Self::LiveCall(a), Self::LiveCall(b)) => a == b,
            (Self::FixedCall(a), Self::FixedCall(b)) => a == b,
            (Self::ScalarLiveFast(a), Self::ScalarLiveFast(b)) => a == b,
            (Self::ScalarLiveCall(a), Self::ScalarLiveCall(b)) => a == b,
            (Self::ScalarLiveFast(a), Self::ScalarLiveCall(b)) => a.matches_full(b),
            (Self::ScalarLiveCall(a), Self::ScalarLiveFast(b)) => b.matches_full(a),
            (Self::ScalarFixedCall(a), Self::ScalarFixedCall(b)) => a == b,
            _ => false,
        }
    }
}

impl Eq for DynamicTraceEvent {}

#[inline]
fn make_scalar_live_event_from_parts(
    slot: TraceSlotName,
    arguments: SmallU64Args,
    fuel: u64,
    result: DynamicScalarCallSnapshot,
) -> DynamicTraceEvent {
    if result.extra.is_none() && arguments.as_slice().len() <= 1 {
        if let TraceSlotName::Inline { len, bytes } = slot {
            let args = arguments.as_slice();
            return DynamicTraceEvent::ScalarLiveFast(DynamicScalarLiveFastEvent {
                arg0: args.first().copied().unwrap_or(0),
                fuel,
                value: result.value.unwrap_or(0),
                epoch: result.epoch,
                slot_bytes: bytes,
                slot_len: len,
                arg_len: args.len() as u8,
                value_type: result.value_type,
                state: result.state,
                has_value: result.value.is_some(),
            });
        }
    }
    DynamicTraceEvent::ScalarLiveCall(Box::new(DynamicScalarLiveCallEvent {
        slot,
        arguments,
        fuel,
        result,
    }))
}

#[derive(Clone, Debug)]
struct DynamicTraceSession {
    program_digest: u64,
    bytecode: std::sync::Arc<Vec<u8>>,
    initial_state: Word,
    initial_epoch: u64,
    initial_memory: RegionSnapshot,
    initial_revisions: Vec<u64>,
    events: Vec<DynamicTraceEvent>,
}

#[derive(Clone, Debug)]
pub struct DynamicTraceRecord {
    pub program_digest: u64,
    pub initial_state: Word,
    pub initial_epoch: u64,
    pub initial_memory: RegionSnapshot,
    pub initial_revisions: Vec<u64>,
    pub final_state: Word,
    pub final_epoch: u64,
    pub final_memory: RegionSnapshot,
    pub bytecode: Vec<u8>,
    pub events: Vec<DynamicTraceEvent>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DynamicReplayResult {
    pub state: Word,
    pub epoch: u64,
    pub memory: RegionSnapshot,
    pub events: Vec<DynamicTraceEvent>,
}

fn dynamic_scalar_return_type(function: &FunctionCode) -> ValueType {
    function.returns.first().copied().unwrap_or(ValueType::Word)
}

fn dynamic_scalar_signature(function: &FunctionCode) -> Result<ValueType, JudeccaError> {
    if function
        .params
        .iter()
        .any(|ty| !is_dynamic_scalar_type(*ty))
        || function.returns.len() != 1
        || !is_dynamic_scalar_type(function.returns[0])
    {
        return Err(JudeccaError::new(
            "E9001",
            "dynamic scalar call only supports word/bool/u16/u32/u64 arguments and a single scalar return",
            None,
        ));
    }
    Ok(function.returns[0])
}

fn dynamic_value_from_scalar(ty: ValueType, value: u64) -> Result<Value, JudeccaError> {
    let valid = match ty {
        ValueType::Word => value <= u64::from(Word::MAX),
        ValueType::Bool => value <= 1,
        ValueType::U16 => value <= u64::from(u16::MAX),
        ValueType::U32 => value <= u64::from(u32::MAX),
        ValueType::U64 => true,
        _ => false,
    };
    if !valid {
        return Err(JudeccaError::new(
            "E2002",
            format!("dynamic {} argument out of range", ty.name()),
            None,
        ));
    }
    Ok(match ty {
        ValueType::Word => Value::Word(value as Word),
        ValueType::Bool => Value::Bool(value != 0),
        ValueType::U16 => Value::U16(value as u16),
        ValueType::U32 => Value::U32(value as u32),
        ValueType::U64 => Value::U64(value),
        _ => unreachable!("dynamic scalar signature should reject non-scalars"),
    })
}

fn dynamic_scalar_from_value(ty: ValueType, value: &Value) -> Result<u64, JudeccaError> {
    let result = match (ty, value) {
        (ValueType::Word, Value::Word(value)) => u64::from(*value),
        (ValueType::Bool, Value::Bool(value)) => u64::from(*value),
        (ValueType::U16, Value::U16(value)) => u64::from(*value),
        (ValueType::U32, Value::U32(value)) => u64::from(*value),
        (ValueType::U64, Value::U64(value)) => *value,
        _ => {
            return Err(JudeccaError::new(
                "E2002",
                "dynamic scalar return value does not match return type",
                None,
            ))
        }
    };
    Ok(result)
}

fn dynamic_scalar_error_with_memory(
    value_type: ValueType,
    state: Word,
    epoch: u64,
    memory: RegionSnapshot,
    error: JudeccaError,
) -> DynamicScalarCallResult {
    DynamicScalarCallResult {
        value: None,
        value_type,
        output: Vec::new(),
        state,
        epoch,
        memory,
        error: Some(error),
    }
}

#[derive(Clone, Debug)]
pub struct DynamicRuntime {
    base_program: BytecodeProgram,
    program: BytecodeProgram,
    slot_names: Vec<TraceSlotName>,
    cached_bytecode: Option<std::sync::Arc<Vec<u8>>>,
    last_trace_event_cap: usize,
    revisions: Vec<u64>,
    effect_bounds: Vec<Effects>,
    state: Word,
    epoch: u64,
    memory: RegionSnapshot,
    trace: Option<DynamicTraceSession>,
}

impl DynamicRuntime {
    pub fn new(program: BytecodeProgram, state: Word, epoch: u64) -> Result<Self, JudeccaError> {
        Self::new_with_memory(program, state, epoch, RegionSnapshot::empty(RegionId(0)))
    }

    pub fn new_with_memory(
        program: BytecodeProgram,
        state: Word,
        epoch: u64,
        memory: RegionSnapshot,
    ) -> Result<Self, JudeccaError> {
        program.validate()?;
        if memory.region != RegionId(0) {
            return Err(JudeccaError::new(
                "E5001",
                "invalid dynamic runtime memory region",
                None,
            ));
        }
        RegionStore::from_snapshot(memory.clone(), DEFAULT_MAX_OBJECTS, MAX_LOGICAL_HEAP)?;
        for function in &program.functions {
            if function.dynamic
                && (!function.params.iter().all(|ty| is_dynamic_scalar_type(*ty))
                    || !function
                        .returns
                        .iter()
                        .all(|ty| is_dynamic_scalar_type(*ty)))
            {
                return Err(JudeccaError::new(
                    "E1001",
                    "dynamic runtime currently only supports scalar (word/bool/u16/u32/u64) signatures",
                    None,
                ));
            }
        }
        let effect_bounds = program
            .functions
            .iter()
            .map(|function| function.effects)
            .collect();
        let slot_names = program
            .functions
            .iter()
            .map(|function| TraceSlotName::from_str(&function.name))
            .collect();
        Ok(Self {
            base_program: program.clone(),
            slot_names,
            cached_bytecode: None,
            last_trace_event_cap: 0,
            revisions: vec![0; program.functions.len()],
            effect_bounds,
            program,
            state,
            epoch,
            memory,
            trace: None,
        })
    }

    pub fn program(&self) -> &BytecodeProgram {
        &self.program
    }

    /// Export only activated dynamic slots as canonical bytecode versions.
    pub fn export_dynamic_versions(&self) -> Result<Vec<DynamicCodeVersion>, JudeccaError> {
        let mut versions = Vec::new();
        for (index, function) in self.program.functions.iter().enumerate() {
            let revision = self.revisions.get(index).copied().unwrap_or(0);
            if !function.dynamic || revision == 0 {
                continue;
            }
            let mut program = self.base_program.clone();
            program.functions[index] = function.clone();
            versions.push(DynamicCodeVersion {
                slot: function.name.clone(),
                revision,
                bytecode: serialize_bytecode(&program)?,
            });
        }
        Ok(versions)
    }

    /// Restore persisted dynamic versions after validating them against the
    /// immutable base program. The operation is transactional.
    pub fn restore_dynamic_versions(
        &mut self,
        versions: &[DynamicCodeVersion],
    ) -> Result<(), JudeccaError> {
        if self.trace.is_some() {
            return Err(JudeccaError::new(
                "E7001",
                "cannot restore dynamic versions into a runtime with an active trace",
                None,
            ));
        }
        if versions.len() > self.base_program.functions.len() {
            return Err(JudeccaError::new(
                "E6001",
                "session dynamic version count exceeds function count",
                None,
            ));
        }

        let base_bytecode = serialize_bytecode(&self.base_program)?;
        let mut restored = self.base_program.clone();
        let mut revisions = vec![0; restored.functions.len()];
        let mut seen = HashSet::new();

        for version in versions {
            if version.revision == 0 || !seen.insert(version.slot.clone()) {
                return Err(JudeccaError::new(
                    "E5001",
                    "corrupted slot/revision in session dynamic version",
                    None,
                ));
            }
            let version_program = deserialize_bytecode(&version.bytecode)?;
            if version_program.digest != self.base_program.digest
                || version_program.functions.len() != self.base_program.functions.len()
            {
                return Err(JudeccaError::new(
                    "E5001",
                    "session dynamic version does not match base program",
                    None,
                ));
            }
            let index = self
                .base_program
                .functions
                .iter()
                .position(|function| function.name == version.slot)
                .ok_or_else(|| {
                    JudeccaError::new(
                        "E5001",
                        format!("session dynamic slot not found: {}", version.slot),
                        None,
                    )
                })?;
            if !self.base_program.functions[index].dynamic {
                return Err(JudeccaError::new(
                    "E5001",
                    "session dynamic version does not point to a dynamic slot",
                    None,
                ));
            }

            let function = version_program.functions[index].clone();
            let mut normalized = version_program;
            normalized.functions[index] = self.base_program.functions[index].clone();
            if serialize_bytecode(&normalized)? != base_bytecode {
                return Err(JudeccaError::new(
                    "E5001",
                    "program outside slot changed in session dynamic version",
                    None,
                ));
            }
            self.validate_candidate_shape(index, &function)?;
            restored.functions[index] = function;
            revisions[index] = version.revision;
        }

        restored.validate()?;
        self.slot_names = restored
            .functions
            .iter()
            .map(|function| TraceSlotName::from_str(&function.name))
            .collect();
        self.program = restored;
        self.cached_bytecode = None;
        self.revisions = revisions;
        Ok(())
    }

    pub fn state(&self) -> Word {
        self.state
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn memory(&self) -> &RegionSnapshot {
        &self.memory
    }

    /// Synchronize the logical context after an embedding engine executes the
    /// currently active, already validated function version.
    pub fn adopt_native_context(&mut self, state: Word, epoch: u64, memory: RegionSnapshot) {
        self.state = state;
        self.epoch = epoch;
        self.memory = memory;
    }

    pub fn adopt_native_state(&mut self, state: Word, epoch: u64) {
        self.state = state;
        self.epoch = epoch;
    }

    pub fn revision(&self, slot: &str) -> Result<u64, JudeccaError> {
        let index = self.dynamic_slot_index(slot)?;
        Ok(self.revisions[index])
    }

    pub fn begin_trace(&mut self) -> Result<(), JudeccaError> {
        if self.trace.is_some() {
            return Err(JudeccaError::new(
                "E7001",
                "dynamic trace is already active",
                None,
            ));
        }
        let bytecode = match &self.cached_bytecode {
            Some(cached) => std::sync::Arc::clone(cached),
            None => {
                let encoded = std::sync::Arc::new(serialize_bytecode(&self.program)?);
                self.cached_bytecode = Some(std::sync::Arc::clone(&encoded));
                encoded
            }
        };
        let initial_cap = self.last_trace_event_cap.max(64);
        self.trace = Some(DynamicTraceSession {
            program_digest: self.program.digest,
            bytecode,
            initial_state: self.state,
            initial_epoch: self.epoch,
            initial_memory: self.memory.clone(),
            initial_revisions: self.revisions.clone(),
            events: Vec::with_capacity(initial_cap),
        });
        Ok(())
    }

    pub fn take_trace(&mut self) -> Result<DynamicTraceRecord, JudeccaError> {
        let session = self
            .trace
            .take()
            .ok_or_else(|| JudeccaError::new("E7001", "no active dynamic trace", None))?;
        self.last_trace_event_cap = session.events.len().min(65_536);
        DynamicTraceRecord::from_session(session, self.state, self.epoch, self.memory.clone())
    }

    #[inline]
    pub(crate) fn ensure_trace_capacity(&self) -> Result<(), JudeccaError> {
        if self
            .trace
            .as_ref()
            .is_some_and(|trace| trace.events.len() >= 1_000_000)
        {
            return Err(JudeccaError::new(
                "E6001",
                "dynamic trace event limit exceeded",
                None,
            ));
        }
        Ok(())
    }

    fn record_trace_event(&mut self, event: DynamicTraceEvent) {
        if let Some(trace) = &mut self.trace {
            trace.events.push(event);
        }
    }

    pub(crate) fn record_external_live_call(
        &mut self,
        slot: &str,
        arguments: &[Word],
        fuel: u64,
        result: &DynamicCallResult,
    ) {
        if self.trace.is_some() {
            self.record_trace_event(DynamicTraceEvent::LiveCall(Box::new(DynamicLiveCallEvent {
                slot: slot.to_owned(),
                arguments: arguments.to_vec(),
                fuel,
                result: DynamicCallSnapshot::from_result(result),
            })));
        }
    }

    pub(crate) fn fixed_handle_program(
        &self,
        handle: &FixedCodeHandle,
    ) -> Result<(BytecodeProgram, usize, Vec<u8>), JudeccaError> {
        if handle.base_digest != self.program.digest {
            return Err(JudeccaError::new(
                "E7001",
                "fixed code handle belongs to a different program",
                None,
            ));
        }
        let slot_index = self.dynamic_slot_index(&handle.slot)?;
        let mut program = self.program.clone();
        program.functions[slot_index] = handle.function.clone();
        let bytecode = serialize_bytecode(&program)?;
        Ok((program, slot_index, bytecode))
    }

    pub(crate) fn record_external_fixed_call(
        &mut self,
        handle: &FixedCodeHandle,
        handle_bytecode: Vec<u8>,
        arguments: &[Word],
        fuel: u64,
        result: &DynamicCallResult,
    ) {
        if self.trace.is_some() {
            self.record_trace_event(DynamicTraceEvent::FixedCall(Box::new(
                DynamicFixedCallEvent {
                    slot: handle.slot.clone(),
                    revision: handle.revision,
                    handle_bytecode,
                    arguments: arguments.to_vec(),
                    fuel,
                    result: DynamicCallSnapshot::from_result(result),
                },
            )));
        }
    }

    #[inline]
    pub(crate) fn record_external_live_scalar_call_at(
        &mut self,
        slot_index: usize,
        arguments: &[u64],
        fuel: u64,
        result: &DynamicScalarCallResult,
    ) {
        if let Some(trace) = &mut self.trace {
            if arguments.len() <= 1
                && result.output.is_empty()
                && result.error.is_none()
                && result.memory.slots.is_empty()
                && result.memory.region == RegionId(0)
            {
                if let TraceSlotName::Inline { len, bytes } = self.slot_names[slot_index] {
                    trace.events.push(DynamicTraceEvent::ScalarLiveFast(
                        DynamicScalarLiveFastEvent {
                            arg0: arguments.first().copied().unwrap_or(0),
                            fuel,
                            value: result.value.unwrap_or(0),
                            epoch: result.epoch,
                            slot_bytes: bytes,
                            slot_len: len,
                            arg_len: arguments.len() as u8,
                            value_type: result.value_type,
                            state: result.state,
                            has_value: result.value.is_some(),
                        },
                    ));
                    return;
                }
            }
            self.record_external_live_scalar_call_slow(slot_index, arguments, fuel, result);
        }
    }

    #[cold]
    #[inline(never)]
    fn record_external_live_scalar_call_slow(
        &mut self,
        slot_index: usize,
        arguments: &[u64],
        fuel: u64,
        result: &DynamicScalarCallResult,
    ) {
        if let Some(trace) = &mut self.trace {
            let slot = self.slot_names[slot_index].clone();
            trace
                .events
                .push(DynamicTraceEvent::ScalarLiveCall(Box::new(
                    DynamicScalarLiveCallEvent {
                        slot,
                        arguments: SmallU64Args::from_slice(arguments),
                        fuel,
                        result: DynamicScalarCallSnapshot::from_result(result),
                    },
                )));
        }
    }

    pub(crate) fn record_external_live_scalar_call(
        &mut self,
        slot: &str,
        arguments: &[u64],
        fuel: u64,
        result: &DynamicScalarCallResult,
    ) {
        if let Some(trace) = &mut self.trace {
            let slot_name = self
                .slot_names
                .iter()
                .find(|name| name.as_bytes() == slot.as_bytes())
                .cloned()
                .unwrap_or_else(|| TraceSlotName::from_str(slot));
            trace.events.push(make_scalar_live_event_from_parts(
                slot_name,
                SmallU64Args::from_slice(arguments),
                fuel,
                DynamicScalarCallSnapshot::from_result(result),
            ));
        }
    }

    pub(crate) fn record_external_fixed_scalar_call(
        &mut self,
        handle: &FixedCodeHandle,
        handle_bytecode: Vec<u8>,
        arguments: &[u64],
        fuel: u64,
        result: &DynamicScalarCallResult,
    ) {
        if self.trace.is_some() {
            self.record_trace_event(DynamicTraceEvent::ScalarFixedCall(Box::new(
                DynamicScalarFixedCallEvent {
                    slot: handle.slot.clone(),
                    revision: handle.revision,
                    handle_bytecode,
                    arguments: SmallU64Args::from_slice(arguments),
                    fuel,
                    result: DynamicScalarCallSnapshot::from_result(result),
                },
            )));
        }
    }

    pub fn code_builder(&self, slot: &str) -> Result<DynamicBuilder, JudeccaError> {
        let slot_index = self.dynamic_slot_index(slot)?;
        let target = &self.program.functions[slot_index];
        if !target.params.iter().all(|ty| is_dynamic_scalar_type(*ty))
            || !target.returns.iter().all(|ty| is_dynamic_scalar_type(*ty))
        {
            return Err(JudeccaError::new(
                "E1001",
                "typed dynamic builder currently only supports scalar signatures",
                None,
            ));
        }
        let static_call_targets = dynamic_static_call_targets(&self.program);
        Ok(DynamicBuilder {
            slot: slot.to_owned(),
            slot_index: slot_index as u16,
            base_digest: self.program.digest,
            built_revision: self.revisions[slot_index],
            params: target.params.clone(),
            returns: target.returns.clone(),
            static_call_targets,
            ops: Vec::new(),
        })
    }

    fn dynamic_slot_index(&self, slot: &str) -> Result<usize, JudeccaError> {
        match self
            .program
            .functions
            .iter()
            .position(|function| function.name == slot)
        {
            Some(index) if self.program.functions[index].dynamic => Ok(index),
            Some(_) => Err(JudeccaError::new(
                "E7001",
                format!("function {} is not a dynamic slot", slot),
                None,
            )),
            None => Err(JudeccaError::new(
                "E7001",
                format!("dynamic slot {} does not exist", slot),
                None,
            )),
        }
    }

    pub fn code_build(&self, slot: &str, source: &str) -> Result<DynamicCandidate, JudeccaError> {
        let slot_index = self.dynamic_slot_index(slot)?;
        let parsed = parse(source)?;
        if !parsed.imports.is_empty()
            || !parsed.records.is_empty()
            || !parsed.body.is_empty()
            || parsed.functions.len() != 1
        {
            return Err(JudeccaError::new(
                "E7001",
                "dynamic candidate must contain exactly one function",
                None,
            ));
        }
        if parsed.functions[0].name != slot {
            return Err(JudeccaError::new(
                "E7001",
                format!(
                    "candidate function {} does not match slot {}",
                    parsed.functions[0].name, slot
                ),
                None,
            ));
        }
        if stmt_node_count(&parsed.functions[0].body) > MAX_DYNAMIC_NODES {
            return Err(JudeccaError::new(
                "E6001",
                "dynamic candidate exceeded IR node limit",
                None,
            ));
        }
        let canonical_source = format_program(&parsed);
        let static_call_targets = dynamic_static_call_targets(&self.program);
        let mut called_functions = Vec::new();
        collect_function_calls(
            &parsed.functions[0].body,
            &mut called_functions,
            &parsed.records,
        );
        for name in called_functions {
            if self
                .program
                .functions
                .iter()
                .any(|function| function.name == name)
                && !static_call_targets.iter().any(|target| target.name == name)
            {
                return Err(JudeccaError::new(
                    "E7001",
                    format!(
                        "dynamic source candidate calls disallowed function {}",
                        name
                    ),
                    None,
                ));
            }
        }

        let mut candidate_functions = vec![parsed.functions[0].clone()];
        for target in &static_call_targets {
            candidate_functions.push(dynamic_static_call_stub(target));
        }
        let candidate_program = Program {
            word_width: parsed.word_width,
            imports: Vec::new(),
            records: parsed.records.clone(),
            functions: candidate_functions,
            body: Vec::new(),
        };
        let compiled = compile_program(&candidate_program, source_digest(&canonical_source))?;
        let mut function = compiled
            .functions
            .into_iter()
            .next()
            .ok_or_else(|| JudeccaError::new("E7001", "missing candidate function", None))?;
        remap_dynamic_builder_calls(&mut function.code, &static_call_targets)?;
        function.dynamic = true;
        let target = &self.program.functions[slot_index];
        if target.params != function.params || target.returns != function.returns {
            return Err(JudeccaError::new(
                "E7001",
                "candidate I/O types do not match slot signature",
                None,
            ));
        }
        if !function.params.iter().all(|ty| is_dynamic_scalar_type(*ty))
            || !function
                .returns
                .iter()
                .all(|ty| is_dynamic_scalar_type(*ty))
        {
            return Err(JudeccaError::new(
                "E1001",
                "dynamic candidate currently only supports scalar signatures",
                None,
            ));
        }
        let nodes = code_node_count(&function.code);
        if nodes > MAX_DYNAMIC_NODES {
            return Err(JudeccaError::new(
                "E6001",
                "dynamic candidate exceeded IR node limit",
                None,
            ));
        }
        Ok(DynamicCandidate {
            slot: slot.to_owned(),
            slot_index: slot_index as u16,
            base_digest: self.program.digest,
            built_revision: self.revisions[slot_index],
            digest: source_digest(&canonical_source),
            function,
            nodes,
        })
    }

    /// Adopt a validated one-function JBC0 artifact as a dynamic candidate.
    ///
    /// The artifact's main sequence is intentionally ignored: only its single
    /// dynamic function is imported into this runtime's immutable program.
    /// Requiring one function keeps function-call indices unambiguous while
    /// `BytecodeProgram::validate` and the runtime candidate checks preserve
    /// the normal bytecode, signature, effect, and revision boundaries.
    pub fn code_build_from_artifact(
        &self,
        slot: &str,
        artifact: &BytecodeProgram,
    ) -> Result<DynamicCandidate, JudeccaError> {
        let slot_index = self.dynamic_slot_index(slot)?;
        if artifact.word_width != self.program.word_width {
            return Err(JudeccaError::new(
                "E7001",
                "dynamic artifact word width does not match current runtime",
                None,
            ));
        }
        if artifact.functions.len() != 1 {
            return Err(JudeccaError::new(
                "E7001",
                "dynamic artifact must contain exactly one function",
                None,
            ));
        }
        artifact.validate()?;
        let function = artifact.functions[0].clone();
        if function.name != slot {
            return Err(JudeccaError::new(
                "E7001",
                format!(
                    "artifact function {} does not match slot {}",
                    function.name, slot
                ),
                None,
            ));
        }
        if !function.params.iter().all(|ty| is_dynamic_scalar_type(*ty))
            || !function
                .returns
                .iter()
                .all(|ty| is_dynamic_scalar_type(*ty))
        {
            return Err(JudeccaError::new(
                "E1001",
                "dynamic artifact currently only supports scalar signatures",
                None,
            ));
        }
        let nodes = self.validate_candidate_shape(slot_index, &function)?;
        Ok(DynamicCandidate {
            slot: slot.to_owned(),
            slot_index: slot_index as u16,
            base_digest: self.program.digest,
            built_revision: self.revisions[slot_index],
            digest: artifact.digest,
            function,
            nodes,
        })
    }

    /// Deserialize and adopt a raw JBC0 artifact as a dynamic candidate.
    ///
    /// Checksum, bytecode version, structural validation, signature, effect,
    /// and current slot revision checks all happen before the candidate can be
    /// validated or activated. The raw bytes are never treated as executable
    /// native code.
    pub fn code_build_from_bytes(
        &self,
        slot: &str,
        bytes: &[u8],
    ) -> Result<DynamicCandidate, JudeccaError> {
        let artifact = deserialize_bytecode(bytes)?;
        self.code_build_from_artifact(slot, &artifact)
    }

    fn validate_candidate_shape(
        &self,
        slot_index: usize,
        function: &FunctionCode,
    ) -> Result<usize, JudeccaError> {
        if !function.dynamic {
            return Err(JudeccaError::new(
                "E7001",
                "dynamic candidate is not in dynamic executable form",
                None,
            ));
        }
        validate_dynamic_candidate_calls(&function.code, &self.program.functions)?;
        let target = self.program.functions.get(slot_index).ok_or_else(|| {
            JudeccaError::new("E7001", "invalid dynamic slot index", None)
        })?;
        if function.params != target.params
            || function.returns != target.returns
            || function.effects.0 & !self.effect_bounds[slot_index].0 != 0
        {
            return Err(JudeccaError::new(
                "E7001",
                "candidate exceeds slot signature/effect bounds",
                None,
            ));
        }
        let nodes = code_node_count(&function.code);
        if nodes > MAX_DYNAMIC_NODES {
            return Err(JudeccaError::new(
                "E6001",
                "dynamic candidate exceeded IR node limit",
                None,
            ));
        }
        Ok(nodes)
    }

    pub fn code_validate(
        &self,
        candidate: &DynamicCandidate,
        policy: DynamicPolicy,
    ) -> Result<ApprovedDynamicCandidate, JudeccaError> {
        let slot_index = self.dynamic_slot_index(&candidate.slot)?;
        if slot_index != candidate.slot_index as usize
            || candidate.base_digest != self.program.digest
            || candidate.built_revision != self.revisions[slot_index]
        {
            return Err(JudeccaError::new(
                "E7001",
                "dynamic candidate does not match current slot revision",
                None,
            ));
        }
        if policy.max_nodes == 0
            || candidate.nodes > policy.max_nodes
            || candidate.nodes > MAX_DYNAMIC_NODES
        {
            return Err(JudeccaError::new(
                "E6001",
                "dynamic candidate exceeds policy node limit",
                None,
            ));
        }
        if !candidate.function.dynamic {
            return Err(JudeccaError::new(
                "E7001",
                "dynamic candidate is not in dynamic executable form",
                None,
            ));
        }
        validate_dynamic_candidate_calls(&candidate.function.code, &self.program.functions)?;
        let target = &self.program.functions[slot_index];
        if candidate.function.params != target.params
            || candidate.function.returns != target.returns
            || candidate.function.effects.0 & !self.effect_bounds[slot_index].0 != 0
        {
            return Err(JudeccaError::new(
                "E7001",
                "candidate exceeds slot signature/effect bounds",
                None,
            ));
        }
        let mut checked = self.program.clone();
        checked.functions[slot_index] = candidate.function.clone();
        checked.validate()?;
        Ok(ApprovedDynamicCandidate {
            candidate: candidate.clone(),
            revision: self.revisions[slot_index],
        })
    }

    /// Compare a candidate against the currently active slot over an explicit
    /// finite scope. This checker is intentionally conservative: incomplete
    /// enumeration is UNKNOWN, and effects outside the isolated VM model are
    /// UNSUPPORTED. It never changes the caller's runtime or activates code.
    pub fn verify_dynamic_candidate_contract(
        &self,
        candidate: &DynamicCandidate,
        budget: ContractBudget,
    ) -> ContractResult {
        let mut scope = ContractScope::unavailable(&candidate.slot, self.program.digest, &budget);
        let slot_index = match self.dynamic_slot_index(&candidate.slot) {
            Ok(index) => index,
            Err(error) => return ContractResult::ToolError { scope, error },
        };
        let target = &self.program.functions[slot_index];
        scope.parameter_types = target.params.clone();
        scope.return_type = target.returns.first().copied();
        scope.effects = target.effects | candidate.function.effects;

        if let Err(error) = self.code_validate(candidate, DynamicPolicy::default()) {
            return ContractResult::ToolError { scope, error };
        }

        let supported_effects = Effects::CTX_READ.0
            | Effects::CTX_ADVANCE.0
            | Effects::MEM_READ.0
            | Effects::MEM_WRITE.0
            | Effects::ALLOC.0
            | Effects::FREE.0
            | Effects::MAY_TRAP.0
            | Effects::OPENS_SNAPSHOT.0;
        let unsupported_effects = scope.effects.0 & !supported_effects;
        if unsupported_effects != 0 {
            return ContractResult::Unsupported {
                scope,
                reason: format!(
                    "bounded contract checker does not model effect bits 0x{unsupported_effects:08x}"
                ),
            };
        }

        let mut domains = Vec::with_capacity(target.params.len());
        for ty in &target.params {
            let Some(domain) = contract_argument_domain(*ty) else {
                return ContractResult::Unsupported {
                    scope,
                    reason: format!(
                        "bounded contract checker does not model {} argument domains",
                        ty.name()
                    ),
                };
            };
            scope.argument_value_counts.push(domain.len() as u64);
            domains.push(domain);
        }
        let argument_cases = domains.iter().fold(1u64, |total, domain| {
            total.saturating_mul(domain.len() as u64)
        });
        scope.total_cases = (scope.initial_states.len() as u64).saturating_mul(argument_cases);

        if budget.max_cases == 0 {
            return ContractResult::Unknown {
                scope,
                checked_cases: 0,
                reason: "contract case budget is zero".to_owned(),
            };
        }
        if budget.fuel_per_case == 0 {
            return ContractResult::Unknown {
                scope,
                checked_cases: 0,
                reason: "contract fuel budget is zero".to_owned(),
            };
        }
        if scope.initial_states.is_empty() {
            return ContractResult::Unknown {
                scope,
                checked_cases: 0,
                reason: "contract initial-state scope is empty".to_owned(),
            };
        }

        let mut baseline_template = self.clone();
        baseline_template.trace = None;
        let mut candidate_template = baseline_template.clone();
        candidate_template.program.functions[slot_index] = candidate.function.clone();
        let mut checked_cases = 0u64;

        for &initial_state in &scope.initial_states {
            let mut indices = vec![0usize; domains.len()];
            loop {
                if checked_cases >= budget.max_cases {
                    let total_cases = scope.total_cases;
                    return ContractResult::Unknown {
                        scope,
                        checked_cases,
                        reason: format!(
                            "case budget exhausted before covering {} cases",
                            total_cases
                        ),
                    };
                }
                let arguments: Vec<u64> = domains
                    .iter()
                    .zip(&indices)
                    .map(|(domain, index)| domain[*index])
                    .collect();

                let mut baseline = baseline_template.clone();
                baseline.state = initial_state;
                let mut candidate_runtime = candidate_template.clone();
                candidate_runtime.state = initial_state;
                let expected_result = baseline.code_call_live_scalar(
                    &candidate.slot,
                    &arguments,
                    budget.fuel_per_case,
                );
                let actual_result = candidate_runtime.code_call_live_scalar(
                    &candidate.slot,
                    &arguments,
                    budget.fuel_per_case,
                );
                checked_cases += 1;

                if expected_result
                    .error
                    .as_ref()
                    .is_some_and(|error| error.code == "E6001")
                    || actual_result
                        .error
                        .as_ref()
                        .is_some_and(|error| error.code == "E6001")
                {
                    return ContractResult::Unknown {
                        scope,
                        checked_cases,
                        reason: "a case exhausted the execution resource budget".to_owned(),
                    };
                }

                let expected = DynamicScalarCallSnapshot::from_result(&expected_result);
                let actual = DynamicScalarCallSnapshot::from_result(&actual_result);
                if expected != actual {
                    return ContractResult::Counterexample {
                        scope,
                        checked_cases,
                        initial_state,
                        arguments,
                        expected,
                        actual,
                    };
                }

                if !advance_contract_indices(&mut indices, &domains) {
                    break;
                }
            }
        }

        ContractResult::Verified {
            scope,
            checked_cases,
        }
    }

    pub fn code_activate(
        &mut self,
        slot: &str,
        expected_revision: u64,
        approved: ApprovedDynamicCandidate,
    ) -> Result<u64, JudeccaError> {
        self.ensure_trace_capacity()?;
        let trace_metadata = if self.trace.is_some() {
            Some((
                approved.candidate.digest,
                approved.revision,
                self.candidate_bytecode(&approved.candidate)?,
            ))
        } else {
            None
        };
        let result = self.code_activate_inner(slot, expected_revision, approved);
        if let Some((candidate_digest, approved_revision, candidate_bytecode)) = trace_metadata {
            let (revision, error_code) = match &result {
                Ok(revision) => (Some(*revision), None),
                Err(error) => (None, Some(error.code.clone())),
            };
            self.record_trace_event(DynamicTraceEvent::Activation(Box::new(
                DynamicActivationEvent {
                    slot: slot.to_owned(),
                    expected_revision,
                    approved_revision,
                    candidate_digest,
                    candidate_bytecode,
                    revision,
                    error_code,
                },
            )));
        }
        result
    }

    fn code_activate_inner(
        &mut self,
        slot: &str,
        expected_revision: u64,
        approved: ApprovedDynamicCandidate,
    ) -> Result<u64, JudeccaError> {
        let slot_index = self.dynamic_slot_index(slot)?;
        if approved.candidate.slot != slot
            || approved.candidate.slot_index as usize != slot_index
            || approved.candidate.base_digest != self.program.digest
            || approved.revision != expected_revision
            || self.revisions[slot_index] != expected_revision
        {
            return Err(JudeccaError::new(
                "E7001",
                "dynamic slot revision conflict",
                None,
            ));
        }
        let next_revision = expected_revision
            .checked_add(1)
            .ok_or_else(|| JudeccaError::new("E7001", "dynamic slot revision overflow", None))?;
        self.program.functions[slot_index] = approved.candidate.function;
        self.cached_bytecode = None;
        self.revisions[slot_index] = next_revision;
        Ok(next_revision)
    }

    fn candidate_bytecode(&self, candidate: &DynamicCandidate) -> Result<Vec<u8>, JudeccaError> {
        let slot_index = candidate.slot_index as usize;
        let mut program = self.program.clone();
        if slot_index >= program.functions.len() {
            return Err(JudeccaError::new(
                "E7001",
                "invalid dynamic candidate slot index",
                None,
            ));
        }
        program.functions[slot_index] = candidate.function.clone();
        serialize_bytecode(&program)
    }

    fn fixed_handle_bytecode(&self, handle: &FixedCodeHandle) -> Result<Vec<u8>, JudeccaError> {
        let slot_index = self.dynamic_slot_index(&handle.slot)?;
        let mut program = self.program.clone();
        program.functions[slot_index] = handle.function.clone();
        serialize_bytecode(&program)
    }

    pub fn code_pin(&self, slot: &str) -> Result<FixedCodeHandle, JudeccaError> {
        let slot_index = self.dynamic_slot_index(slot)?;
        Ok(FixedCodeHandle {
            slot: slot.to_owned(),
            revision: self.revisions[slot_index],
            base_digest: self.program.digest,
            function: self.program.functions[slot_index].clone(),
        })
    }

    pub fn code_call_live(
        &mut self,
        slot: &str,
        arguments: &[Word],
        fuel: u64,
    ) -> DynamicCallResult {
        if let Err(error) = self.ensure_trace_capacity() {
            return DynamicCallResult {
                values: Vec::new(),
                output: Vec::new(),
                state: self.state,
                epoch: self.epoch,
                memory: self.memory.clone(),
                error: Some(error),
            };
        }
        let arguments = arguments.to_vec();
        let result = match self.dynamic_slot_index(slot) {
            Ok(index) => {
                self.call_function_code(self.program.functions[index].clone(), &arguments, fuel)
            }
            Err(error) => DynamicCallResult {
                values: Vec::new(),
                output: Vec::new(),
                state: self.state,
                epoch: self.epoch,
                memory: self.memory.clone(),
                error: Some(error),
            },
        };
        self.record_external_live_call(slot, &arguments, fuel, &result);
        result
    }

    pub fn code_call_fixed(
        &mut self,
        handle: &FixedCodeHandle,
        arguments: &[Word],
        fuel: u64,
    ) -> DynamicCallResult {
        if let Err(error) = self.ensure_trace_capacity() {
            return DynamicCallResult {
                values: Vec::new(),
                output: Vec::new(),
                state: self.state,
                epoch: self.epoch,
                memory: self.memory.clone(),
                error: Some(error),
            };
        }
        let arguments = arguments.to_vec();
        let handle_bytecode = if self.trace.is_some() && handle.base_digest == self.program.digest {
            match self.fixed_handle_bytecode(handle) {
                Ok(bytecode) => bytecode,
                Err(error) => {
                    return DynamicCallResult {
                        values: Vec::new(),
                        output: Vec::new(),
                        state: self.state,
                        epoch: self.epoch,
                        memory: self.memory.clone(),
                        error: Some(error),
                    }
                }
            }
        } else {
            Vec::new()
        };
        let result = if handle.base_digest != self.program.digest {
            DynamicCallResult {
                values: Vec::new(),
                output: Vec::new(),
                state: self.state,
                epoch: self.epoch,
                memory: self.memory.clone(),
                error: Some(JudeccaError::new(
                    "E7001",
                    "fixed code handle belongs to a different program",
                    None,
                )),
            }
        } else {
            self.call_function_code(handle.function.clone(), &arguments, fuel)
        };
        if self.trace.is_some() {
            self.record_trace_event(DynamicTraceEvent::FixedCall(Box::new(
                DynamicFixedCallEvent {
                    slot: handle.slot.clone(),
                    revision: handle.revision,
                    handle_bytecode,
                    arguments,
                    fuel,
                    result: DynamicCallSnapshot::from_result(&result),
                },
            )));
        }
        result
    }

    pub fn code_call_live_scalar(
        &mut self,
        slot: &str,
        arguments: &[u64],
        fuel: u64,
    ) -> DynamicScalarCallResult {
        if let Err(error) = self.ensure_trace_capacity() {
            return dynamic_scalar_error_with_memory(
                ValueType::Word,
                self.state,
                self.epoch,
                self.memory.clone(),
                error,
            );
        }
        let arguments = arguments.to_vec();
        let result = match self.dynamic_slot_index(slot) {
            Ok(index) => {
                let function = self.program.functions[index].clone();
                let value_type = dynamic_scalar_return_type(&function);
                match dynamic_scalar_signature(&function) {
                    Ok(_) => self.call_scalar_function_code(function, &arguments, fuel),
                    Err(error) => dynamic_scalar_error_with_memory(
                        value_type,
                        self.state,
                        self.epoch,
                        self.memory.clone(),
                        error,
                    ),
                }
            }
            Err(error) => dynamic_scalar_error_with_memory(
                ValueType::Word,
                self.state,
                self.epoch,
                self.memory.clone(),
                error,
            ),
        };
        self.record_external_live_scalar_call(slot, &arguments, fuel, &result);
        result
    }

    pub fn code_call_fixed_scalar(
        &mut self,
        handle: &FixedCodeHandle,
        arguments: &[u64],
        fuel: u64,
    ) -> DynamicScalarCallResult {
        if let Err(error) = self.ensure_trace_capacity() {
            return dynamic_scalar_error_with_memory(
                ValueType::Word,
                self.state,
                self.epoch,
                self.memory.clone(),
                error,
            );
        }
        let value_type = dynamic_scalar_return_type(&handle.function);
        let handle_bytecode = if self.trace.is_some() && handle.base_digest == self.program.digest {
            match self.fixed_handle_bytecode(handle) {
                Ok(bytecode) => bytecode,
                Err(error) => {
                    let result = dynamic_scalar_error_with_memory(
                        value_type,
                        self.state,
                        self.epoch,
                        self.memory.clone(),
                        error,
                    );
                    self.record_external_fixed_scalar_call(
                        handle,
                        Vec::new(),
                        arguments,
                        fuel,
                        &result,
                    );
                    return result;
                }
            }
        } else {
            Vec::new()
        };
        let result = if handle.base_digest != self.program.digest {
            dynamic_scalar_error_with_memory(
                value_type,
                self.state,
                self.epoch,
                self.memory.clone(),
                JudeccaError::new("E7001", "fixed code handle belongs to a different program", None),
            )
        } else {
            match dynamic_scalar_signature(&handle.function) {
                Ok(_) => self.call_scalar_function_code(handle.function.clone(), arguments, fuel),
                Err(error) => dynamic_scalar_error_with_memory(
                    value_type,
                    self.state,
                    self.epoch,
                    self.memory.clone(),
                    error,
                ),
            }
        };
        self.record_external_fixed_scalar_call(handle, handle_bytecode, arguments, fuel, &result);
        result
    }

    fn call_scalar_function_code(
        &mut self,
        function: FunctionCode,
        arguments: &[u64],
        fuel: u64,
    ) -> DynamicScalarCallResult {
        let value_type = dynamic_scalar_return_type(&function);
        if let Err(error) = dynamic_scalar_signature(&function) {
            return dynamic_scalar_error_with_memory(
                value_type,
                self.state,
                self.epoch,
                self.memory.clone(),
                error,
            );
        }
        if arguments.len() != function.params.len() {
            return dynamic_scalar_error_with_memory(
                value_type,
                self.state,
                self.epoch,
                self.memory.clone(),
                JudeccaError::new(
                    "E2002",
                    format!(
                        "dynamic scalar function argument count mismatch: expected={} actual={}",
                        function.params.len(),
                        arguments.len()
                    ),
                    None,
                ),
            );
        }
        let mut values = Vec::with_capacity(arguments.len());
        for (argument, ty) in arguments.iter().copied().zip(&function.params) {
            match dynamic_value_from_scalar(*ty, argument) {
                Ok(value) => values.push(value),
                Err(error) => {
                    return dynamic_scalar_error_with_memory(
                        value_type,
                        self.state,
                        self.epoch,
                        self.memory.clone(),
                        error,
                    );
                }
            }
        }
        let bytes = match RegionStore::from_snapshot(
            self.memory.clone(),
            DEFAULT_MAX_OBJECTS,
            MAX_LOGICAL_HEAP,
        ) {
            Ok(bytes) => bytes,
            Err(error) => {
                return dynamic_scalar_error_with_memory(
                    value_type,
                    self.state,
                    self.epoch,
                    self.memory.clone(),
                    error,
                );
            }
        };
        let mut vm = Vm::new(
            self.program.clone(),
            self.state,
            self.epoch,
            fuel,
            TraceLevel::Off,
            bytes,
        );
        let result = vm.call_function(&function, values);
        self.state = vm.state;
        self.epoch = vm.epoch;
        let memory = vm.bytes.snapshot();
        self.memory = memory.clone();
        let output = vm.output;
        match result {
            Ok(values) => match values.as_slice() {
                [value] => match dynamic_scalar_from_value(value_type, value) {
                    Ok(value) => DynamicScalarCallResult {
                        value: Some(value),
                        value_type,
                        output,
                        state: self.state,
                        epoch: self.epoch,
                        memory,
                        error: None,
                    },
                    Err(error) => DynamicScalarCallResult {
                        value: None,
                        value_type,
                        output,
                        state: self.state,
                        epoch: self.epoch,
                        memory,
                        error: Some(error),
                    },
                },
                _ => dynamic_scalar_error_with_memory(
                    value_type,
                    self.state,
                    self.epoch,
                    memory,
                    JudeccaError::new(
                        "E2002",
                        "dynamic scalar function did not return a single value",
                        None,
                    ),
                ),
            },
            Err(error) => DynamicScalarCallResult {
                value: None,
                value_type,
                output,
                state: self.state,
                epoch: self.epoch,
                memory,
                error: Some(error),
            },
        }
    }

    fn call_function_code(
        &mut self,
        function: FunctionCode,
        arguments: &[Word],
        fuel: u64,
    ) -> DynamicCallResult {
        let bytes = match RegionStore::from_snapshot(
            self.memory.clone(),
            DEFAULT_MAX_OBJECTS,
            MAX_LOGICAL_HEAP,
        ) {
            Ok(bytes) => bytes,
            Err(error) => {
                return DynamicCallResult {
                    values: Vec::new(),
                    output: Vec::new(),
                    state: self.state,
                    epoch: self.epoch,
                    memory: self.memory.clone(),
                    error: Some(error),
                };
            }
        };
        let mut vm = Vm::new(
            self.program.clone(),
            self.state,
            self.epoch,
            fuel,
            TraceLevel::Off,
            bytes,
        );
        let values = arguments.iter().copied().map(Value::Word).collect();
        let result = vm.call_function(&function, values);
        self.state = vm.state;
        self.epoch = vm.epoch;
        let memory = vm.bytes.snapshot();
        self.memory = memory.clone();
        let (values, error) = match result {
            Ok(values) => {
                let mut words = Vec::with_capacity(values.len());
                for value in values {
                    match value {
                        Value::Word(value) => words.push(value),
                        _ => {
                            return DynamicCallResult {
                                values: Vec::new(),
                                output: vm.output,
                                state: self.state,
                                epoch: self.epoch,
                                memory,
                                error: Some(JudeccaError::new(
                                    "E2002",
                                    "dynamic call result is not a word",
                                    None,
                                )),
                            }
                        }
                    }
                }
                (words, None)
            }
            Err(error) => (Vec::new(), Some(error)),
        };
        DynamicCallResult {
            values,
            output: vm.output,
            state: self.state,
            epoch: self.epoch,
            memory,
            error,
        }
    }
}

fn code_node_count(code: &[Instr]) -> usize {
    code.iter()
        .map(|instruction| {
            1 + match instruction {
                Instr::Snapshot(body) => code_node_count(body),
                Instr::Branch {
                    then_code,
                    else_code,
                } => code_node_count(then_code) + code_node_count(else_code),
                Instr::Repeat { body, .. } => code_node_count(body),
                _ => 0,
            }
        })
        .sum()
}

fn dynamic_op_node_count(ops: &[DynamicOp]) -> usize {
    ops.iter()
        .map(|operation| {
            1 + match operation {
                DynamicOp::Branch { then_ops, else_ops } => {
                    dynamic_op_node_count(then_ops) + dynamic_op_node_count(else_ops)
                }
                DynamicOp::Repeat { body, .. } => dynamic_op_node_count(body),
                _ => 0,
            }
        })
        .sum()
}

fn stmt_node_count(statements: &[Stmt]) -> usize {
    statements
        .iter()
        .map(|statement| {
            1 + match statement {
                Stmt::Local { init, .. } => stmt_node_count(init),
                Stmt::Snapshot { body, .. } => stmt_node_count(body),
                Stmt::Branch {
                    then_body,
                    else_body,
                    ..
                } => stmt_node_count(then_body) + stmt_node_count(else_body),
                Stmt::Repeat { body, .. } => stmt_node_count(body),
                Stmt::HostCall { .. } => 0,
                _ => 0,
            }
        })
        .sum()
}

fn dynamic_fixed_builtin_name(
    width: u8,
    operation: DynamicBinary,
    compare: bool,
) -> Result<String, JudeccaError> {
    let prefix = match width {
        16 | 32 | 64 => format!("u{width}_"),
        _ => {
            return Err(JudeccaError::new(
                "E7001",
                "typed dynamic candidate fixed width is not 16/32/64",
                None,
            ))
        }
    };
    let suffix = match operation {
        DynamicBinary::Add => "add",
        DynamicBinary::Sub => "sub",
        DynamicBinary::Mul => "mul",
        DynamicBinary::Div => "div",
        DynamicBinary::Rem => "rem",
        DynamicBinary::Xor => "xor",
        DynamicBinary::And => "and",
        DynamicBinary::Or => "or",
        DynamicBinary::Shl => "shl",
        DynamicBinary::Shr => "shr",
    };
    if compare {
        return Err(JudeccaError::new(
            "E7001",
            format!(
                "fixed-width comparison {} must use DynamicCompare",
                suffix
            ),
            None,
        ));
    }
    Ok(format!("{prefix}{suffix}"))
}

fn dynamic_fixed_compare_name(
    width: u8,
    operation: DynamicCompare,
) -> Result<String, JudeccaError> {
    let prefix = match width {
        16 | 32 | 64 => format!("u{width}_"),
        _ => {
            return Err(JudeccaError::new(
                "E7001",
                "typed dynamic candidate fixed width is not 16/32/64",
                None,
            ))
        }
    };
    let suffix = match operation {
        DynamicCompare::Equal => "eq",
        DynamicCompare::NotEqual => "ne",
        DynamicCompare::Less => "lt",
        DynamicCompare::LessOrEqual => "le",
        DynamicCompare::Greater => "gt",
        DynamicCompare::GreaterOrEqual => "ge",
    };
    Ok(format!("{prefix}{suffix}"))
}

fn dynamic_ops_to_stmts(ops: &[DynamicOp]) -> Result<Vec<Stmt>, JudeccaError> {
    let mut statements = Vec::with_capacity(ops.len());
    for operation in ops {
        let span = Span::default();
        let statement = match operation {
            DynamicOp::Word(value) => Stmt::Literal {
                value: Value::Word(*value),
                span,
            },
            DynamicOp::Bool(value) => Stmt::Literal {
                value: Value::Bool(*value),
                span,
            },
            DynamicOp::Argument(index) => Stmt::Ident {
                name: format!("arg{}", index),
                span,
            },
            DynamicOp::FixedFromWord(width) => Stmt::Call {
                name: match width {
                    16 | 32 | 64 => format!("u{width}_from_word"),
                    _ => {
                        return Err(JudeccaError::new(
                            "E7001",
                            "typed dynamic candidate fixed width is not 16/32/64",
                            None,
                        ))
                    }
                },
                span,
            },
            DynamicOp::Binary(operation) => Stmt::Op {
                op: operation.as_str().to_owned(),
                span,
            },
            DynamicOp::Compare(operation) => Stmt::Op {
                op: operation.as_str().to_owned(),
                span,
            },
            DynamicOp::FixedBinary { width, operation } => Stmt::Call {
                name: dynamic_fixed_builtin_name(*width, *operation, false)?,
                span,
            },
            DynamicOp::FixedCompare { width, operation } => Stmt::Call {
                name: dynamic_fixed_compare_name(*width, *operation)?,
                span,
            },
            DynamicOp::State(variant) => Stmt::Op {
                op: match variant {
                    0 => "~",
                    1 => "~1",
                    2 => "~2",
                    3 => "~3",
                    _ => {
                        return Err(JudeccaError::new(
                            "E7001",
                            "invalid state variant in typed dynamic candidate",
                            None,
                        ))
                    }
                }
                .to_owned(),
                span,
            },
            DynamicOp::Output => Stmt::Op {
                op: "!".to_owned(),
                span,
            },
            DynamicOp::Dup => Stmt::Call {
                name: "dup".to_owned(),
                span,
            },
            DynamicOp::Drop => Stmt::Call {
                name: "drop".to_owned(),
                span,
            },
            DynamicOp::Swap => Stmt::Call {
                name: "swap".to_owned(),
                span,
            },
            DynamicOp::Call(name) => Stmt::Call {
                name: name.clone(),
                span,
            },
            DynamicOp::Branch { then_ops, else_ops } => Stmt::Branch {
                then_body: dynamic_ops_to_stmts(then_ops)?,
                else_body: dynamic_ops_to_stmts(else_ops)?,
                span,
            },
            DynamicOp::Repeat { count, body } => Stmt::Repeat {
                count: *count as u64,
                body: dynamic_ops_to_stmts(body)?,
                span,
            },
        };
        statements.push(statement);
    }
    Ok(statements)
}

fn remap_dynamic_builder_calls(
    code: &mut [Instr],
    targets: &[DynamicStaticCallTarget],
) -> Result<(), JudeccaError> {
    for instruction in code {
        match instruction {
            Instr::Call(index) => {
                let placeholder = usize::from(*index).checked_sub(1).ok_or_else(|| {
                    JudeccaError::new(
                        "E7001",
                        "invalid typed candidate call index",
                        None,
                    )
                })?;
                let target = targets.get(placeholder).ok_or_else(|| {
                    JudeccaError::new("E7001", "missing typed candidate static helper", None)
                })?;
                *index = target.index;
            }
            Instr::Snapshot(body) => remap_dynamic_builder_calls(body, targets)?,
            Instr::Branch {
                then_code,
                else_code,
            } => {
                remap_dynamic_builder_calls(then_code, targets)?;
                remap_dynamic_builder_calls(else_code, targets)?;
            }
            Instr::Repeat { body, .. } => remap_dynamic_builder_calls(body, targets)?,
            _ => {}
        }
    }
    Ok(())
}

fn validate_dynamic_candidate_calls(
    code: &[Instr],
    functions: &[FunctionCode],
) -> Result<(), JudeccaError> {
    for instruction in code {
        match instruction {
            Instr::Call(index) => {
                let callee = functions.get(*index as usize).ok_or_else(|| {
                    JudeccaError::new("E7001", "missing dynamic candidate call index", None)
                })?;
                if callee.dynamic {
                    return Err(JudeccaError::new(
                        "E7001",
                        "dynamic candidate cannot directly call another dynamic slot",
                        None,
                    ));
                }
            }
            Instr::Snapshot(body) => validate_dynamic_candidate_calls(body, functions)?,
            Instr::Branch {
                then_code,
                else_code,
            } => {
                validate_dynamic_candidate_calls(then_code, functions)?;
                validate_dynamic_candidate_calls(else_code, functions)?;
            }
            Instr::Repeat { body, .. } => validate_dynamic_candidate_calls(body, functions)?,
            _ => {}
        }
    }
    Ok(())
}

fn dynamic_static_call_targets(program: &BytecodeProgram) -> Vec<DynamicStaticCallTarget> {
    program
        .functions
        .iter()
        .enumerate()
        .filter_map(|(index, function)| {
            if function.dynamic
                || function.params.len() > MAX_DYNAMIC_STATIC_HELPER_ARGS
                || function.returns.len() != 1
                || !function.params.iter().all(|ty| is_dynamic_scalar_type(*ty))
                || !is_dynamic_scalar_type(function.returns[0])
                || function.effects != Effects::NONE
            {
                return None;
            }
            Some(DynamicStaticCallTarget {
                name: function.name.clone(),
                index: index as u16,
                params: function.params.clone(),
                return_type: function.returns[0],
            })
        })
        .collect()
}

fn is_dynamic_scalar_type(ty: ValueType) -> bool {
    matches!(
        ty,
        ValueType::Word | ValueType::Bool | ValueType::U16 | ValueType::U32 | ValueType::U64
    )
}

fn contract_argument_domain(ty: ValueType) -> Option<Vec<u64>> {
    Some(match ty {
        ValueType::Word => (0..=u64::from(Word::MAX)).collect(),
        ValueType::Bool => vec![0, 1],
        ValueType::U16 => vec![0, 1, 2, 0x7fff, 0xfffe, u64::from(u16::MAX)],
        ValueType::U32 => vec![0, 1, 2, 0x7fff_ffff, 0xffff_fffe, u64::from(u32::MAX)],
        ValueType::U64 => vec![0, 1, 2, 1u64 << 63, u64::MAX - 1, u64::MAX],
        _ => return None,
    })
}

fn advance_contract_indices(indices: &mut [usize], domains: &[Vec<u64>]) -> bool {
    for index in (0..indices.len()).rev() {
        indices[index] += 1;
        if indices[index] < domains[index].len() {
            return true;
        }
        indices[index] = 0;
    }
    false
}

fn dynamic_ops_canonical(
    slot: &str,
    params: &[ValueType],
    returns: &[ValueType],
    ops: &[DynamicOp],
) -> String {
    format!("slot={slot};params={params:?};returns={returns:?};ops={ops:?}")
}

fn collect_locals(sequence: &[Stmt], locals: &mut Vec<String>) {
    for stmt in sequence {
        match stmt {
            Stmt::Local { name, init, .. } => {
                if !locals.contains(name) {
                    locals.push(name.clone());
                }
                collect_locals(init, locals);
            }
            Stmt::Snapshot { body, .. } => collect_locals(body, locals),
            Stmt::Branch {
                then_body,
                else_body,
                ..
            } => {
                collect_locals(then_body, locals);
                collect_locals(else_body, locals);
            }
            Stmt::Repeat { body, .. } => collect_locals(body, locals),
            Stmt::HostCall { .. } => {},
            _ => {}
        }
    }
}

fn builtin_instr(name: &str) -> Option<Instr> {
    match name {
        "dup" => Some(Instr::Dup),
        "drop" => Some(Instr::Drop),
        "swap" => Some(Instr::Swap),
        "not" => Some(Instr::BoolNot),
        "and" => Some(Instr::BoolAnd),
        "or" => Some(Instr::BoolOr),
        "bytes_new" => Some(Instr::BytesAlloc),
        "bytes_len" => Some(Instr::BytesLen),
        "bytes_get" => Some(Instr::BytesGet),
        "bytes_set" => Some(Instr::BytesSet),
        "bytes_new_u16" => Some(Instr::BytesAllocU16),
        "bytes_len_u16" => Some(Instr::BytesLenU16),
        "bytes_get_u16" => Some(Instr::BytesGetU16),
        "bytes_set_u16" => Some(Instr::BytesSetU16),
        "bytes_free" => Some(Instr::BytesFree),
        "utf8_valid" => Some(Instr::Utf8Valid),
        "utf8_from_bytes" => Some(Instr::Utf8FromBytes),
        "utf8_len" => Some(Instr::Utf8Len),
        "utf8_byte_len" => Some(Instr::Utf8ByteLen),
        "utf8_to_bytes" => Some(Instr::Utf8ToBytes),
        "utf8_free" => Some(Instr::Utf8Free),
        "array_new" => Some(Instr::ArrayAlloc),
        "array_len" => Some(Instr::ArrayLen),
        "array_get" => Some(Instr::ArrayGet),
        "array_set" => Some(Instr::ArraySet),
        "array_free" => Some(Instr::ArrayFree),
        "array_u16_new" => Some(Instr::ArrayU16Alloc),
        "array_u16_len" => Some(Instr::ArrayU16Len),
        "array_u16_get" => Some(Instr::ArrayU16Get),
        "array_u16_set" => Some(Instr::ArrayU16Set),
        "array_u16_free" => Some(Instr::ArrayU16Free),
        "array_u32_new" => Some(Instr::ArrayU32Alloc),
        "array_u32_len" => Some(Instr::ArrayU32Len),
        "array_u32_get" => Some(Instr::ArrayU32Get),
        "array_u32_set" => Some(Instr::ArrayU32Set),
        "array_u32_free" => Some(Instr::ArrayU32Free),
        "array_u64_new" => Some(Instr::ArrayU64Alloc),
        "array_u64_len" => Some(Instr::ArrayU64Len),
        "array_u64_get" => Some(Instr::ArrayU64Get),
        "array_u64_set" => Some(Instr::ArrayU64Set),
        "array_u64_free" => Some(Instr::ArrayU64Free),
        "result_ok" => Some(Instr::ResultOk),
        "result_err" => Some(Instr::ResultErr),
        "result_is_ok" => Some(Instr::ResultIsOk),
        "result_unwrap" => Some(Instr::ResultUnwrap),
        "result_unwrap_or" => Some(Instr::ResultUnwrapOr),
        "result_error" => Some(Instr::ResultError),
        "record_make" => Some(Instr::RecordMake),
        "record_first" => Some(Instr::RecordFirst),
        "record_second" => Some(Instr::RecordSecond),
        "record_get" => Some(Instr::RecordGet),
        "record_with_first" => Some(Instr::RecordWithFirst),
        "record_with_second" => Some(Instr::RecordWithSecond),
        "u16_from_word" => Some(Instr::U16FromWord),
        "u16_to_word" => Some(Instr::U16ToWord),
        "u16_from_bytes" => Some(Instr::U16FromBytes),
        "u16_to_bytes" => Some(Instr::U16ToBytes),
        "u32_from_word" => Some(Instr::U32FromWord),
        "u32_to_word" => Some(Instr::U32ToWord),
        "u32_from_bytes" => Some(Instr::U32FromBytes),
        "u32_to_bytes" => Some(Instr::U32ToBytes),
        "u64_from_word" => Some(Instr::U64FromWord),
        "u64_to_word" => Some(Instr::U64ToWord),
        "u64_from_bytes" => Some(Instr::U64FromBytes),
        "u64_to_bytes" => Some(Instr::U64ToBytes),
        _ => fixed_builtin_instr(name),
    }
}

fn builtin_instr_for(name: &str, records: &[RecordDecl]) -> Option<Instr> {
    if let Some(instruction) = builtin_instr(name) {
        return Some(instruction);
    }
    match record_builtin_parts(name, records)? {
        (schema, RecordBuiltin::Make) => Some(Instr::RecordMakeNamed {
            schema,
            field_count: records[schema as usize - 1].fields.len() as u8,
        }),
        (schema, RecordBuiltin::Get(field)) => Some(Instr::RecordGetNamed { schema, field }),
        (schema, RecordBuiltin::With(field)) => Some(Instr::RecordWithNamed { schema, field }),
    }
}

fn fixed_builtin_instr(name: &str) -> Option<Instr> {
    let (width, operator, compare) = fixed_builtin_parts(name)?;
    if compare {
        Some(Instr::FixedCompare {
            width,
            op: operator.to_owned(),
        })
    } else {
        Some(Instr::FixedBinary {
            width,
            op: operator.to_owned(),
        })
    }
}

fn lower_sequence(
    sequence: &[Stmt],
    locals: &HashMap<String, u16>,
    function_indices: &HashMap<String, u16>,
    records: &[RecordDecl],
    word_width: u8,
) -> Result<Vec<Instr>, JudeccaError> {
    let mut code = Vec::new();
    for stmt in sequence {
        let span = stmt.span();
        match stmt {
            Stmt::Literal { value, .. } => match value {
                Value::Word(value) => code.push(Instr::PushWord(*value)),
                Value::U64(value) => code.push(Instr::PushU64(*value)),
                Value::Bool(value) => code.push(Instr::PushBool(*value)),
                Value::Bytes(_) => {
                    return Err(JudeccaError::at(
                        "E1001",
                        "bytes handle cannot be written as a literal",
                        span,
                    ))
                }
                Value::Utf8(_) => {
                    return Err(JudeccaError::at(
                        "E1001",
                        "utf8 handle cannot be written as a literal",
                        span,
                    ))
                }
                Value::Array(_) => {
                    return Err(JudeccaError::at(
                        "E1001",
                        "array handle cannot be written as a literal",
                        span,
                    ))
                }
                Value::U16(_)
                | Value::U32(_)
                | Value::ArrayU16(_)
                | Value::ArrayU32(_)
                | Value::ArrayU64(_) => {
                    return Err(JudeccaError::at(
                        "E1001",
                        "fixed-width integer cannot be written as a literal",
                        span,
                    ))
                }
                Value::Result { .. } => {
                    return Err(JudeccaError::at(
                        "E1001",
                        "result value cannot be written as a literal",
                        span,
                    ))
                }
                Value::Record { .. } => {
                    return Err(JudeccaError::at(
                        "E1001",
                        "record value cannot be written as a literal",
                        span,
                    ))
                }
            },
            Stmt::Ident { name, .. } => {
                let slot = locals.get(name).copied().ok_or_else(|| {
                    JudeccaError::at(
                        "E2002",
                        format!("cannot lower local variable {}", name),
                        span,
                    )
                })?;
                code.push(Instr::Load(slot));
            }
            Stmt::Local { name, init, .. } => {
                code.extend(lower_sequence(init, locals, function_indices, records, word_width)?);
                let slot = locals.get(name).copied().ok_or_else(|| {
                    JudeccaError::at("E2002", format!("missing slot for local variable {}", name), span)
                })?;
                code.push(Instr::Store(slot));
            }
            Stmt::Store { name, .. } => {
                let slot = locals.get(name).copied().ok_or_else(|| {
                    JudeccaError::at("E2002", format!("missing slot for local variable {}", name), span)
                })?;
                code.push(Instr::Store(slot));
            }
            Stmt::Op { op, .. } => match op.as_str() {
                "+" | "-" | "*" | "/" | "%" | "^" | "&" | "|" | "<<" | ">>" => {
                    if word_width == 64 {
                        code.push(Instr::FixedBinary {
                            width: 64,
                            op: op.clone(),
                        })
                    } else {
                        code.push(Instr::Binary(op.clone()))
                    }
                }
                "=" | "!=" | "<" | "<=" | ">" | ">=" => {
                    if word_width == 64 {
                        code.push(Instr::FixedCompare {
                            width: 64,
                            op: op.clone(),
                        })
                    } else {
                        code.push(Instr::Compare(op.clone()))
                    }
                }
                "~" | "~0" => code.push(Instr::State),
                "~1" => code.push(Instr::StateOp(1)),
                "~2" => code.push(Instr::StateOp(2)),
                "~3" => code.push(Instr::StateOp(3)),
                "!" => code.push(Instr::Output),
                _ => {
                    return Err(JudeccaError::at(
                        "E1001",
                        format!("unsupported bytecode operation {}", op),
                        span,
                    ))
                }
            },
            Stmt::Call { name, .. } => {
                if let Some(instruction) = builtin_instr_for(name, records) {
                    code.push(instruction);
                } else {
                    let index = function_indices.get(name).copied().ok_or_else(|| {
                        JudeccaError::at("E2002", format!("called function {} does not exist", name), span)
                    })?;
                    code.push(Instr::Call(index));
                }
            }
            Stmt::Snapshot { body, .. } => code.push(Instr::Snapshot(lower_sequence(
                body,
                locals,
                function_indices,
                records,
                word_width,
            )?)),
            Stmt::Branch {
                then_body,
                else_body,
                ..
            } => code.push(Instr::Branch {
                then_code: lower_sequence(then_body, locals, function_indices, records, word_width)?,
                else_code: lower_sequence(else_body, locals, function_indices, records, word_width)?,
            }),
            Stmt::Repeat { count, body, .. } => {
                if *count > u32::MAX as u64 {
                    return Err(JudeccaError::at(
                        "E6001",
                        "repeat count exceeds bytecode range",
                        span,
                    ));
                }
                code.push(Instr::Repeat {
                    count: *count as u32,
                    body: lower_sequence(body, locals, function_indices, records, word_width)?,
                });
            }
            Stmt::HostCall { id, argc, .. } => {
                code.push(Instr::HostCall {
                    id: *id,
                    argc: *argc,
                });
            }
        }
    }
    Ok(code)
}

#[inline]
fn fnv1a(bytes: &[u8]) -> u64 {
    const PRIME: u64 = 0x100000001b3;
    let mut hash = 0xcbf29ce484222325u64;
    let mut chunks = bytes.chunks_exact(8);
    for chunk in &mut chunks {
        hash = (hash ^ u64::from(chunk[0])).wrapping_mul(PRIME);
        hash = (hash ^ u64::from(chunk[1])).wrapping_mul(PRIME);
        hash = (hash ^ u64::from(chunk[2])).wrapping_mul(PRIME);
        hash = (hash ^ u64::from(chunk[3])).wrapping_mul(PRIME);
        hash = (hash ^ u64::from(chunk[4])).wrapping_mul(PRIME);
        hash = (hash ^ u64::from(chunk[5])).wrapping_mul(PRIME);
        hash = (hash ^ u64::from(chunk[6])).wrapping_mul(PRIME);
        hash = (hash ^ u64::from(chunk[7])).wrapping_mul(PRIME);
    }
    for &byte in chunks.remainder() {
        hash = (hash ^ u64::from(byte)).wrapping_mul(PRIME);
    }
    hash
}

pub fn source_digest(source: &str) -> u64 {
    fnv1a(source.as_bytes())
}

fn module_error(code: &str, message: impl Into<String>, span: Option<&Span>) -> JudeccaError {
    let message = message.into();
    match span {
        Some(span) => JudeccaError::at(code, message, span),
        None => JudeccaError::new(code, message, None),
    }
}

#[derive(Clone, Debug)]
struct LoadedModule {
    path: PathBuf,
    program: Program,
    source_digest: u64,
    dependency_digest: u64,
    digest: u64,
}

fn module_dependency_digest(imports: &[(String, u64)]) -> u64 {
    if imports.is_empty() {
        return 0;
    }
    let mut material = Vec::new();
    material.extend_from_slice(b"JUDECCA-DEPENDENCIES\0");
    for (name, digest) in imports {
        material.extend_from_slice(&(name.len() as u32).to_le_bytes());
        material.extend_from_slice(name.as_bytes());
        material.extend_from_slice(&digest.to_le_bytes());
    }
    fnv1a(&material)
}

fn loaded_module_digest(source: &str, imports: &[(String, u64)]) -> u64 {
    if imports.is_empty() {
        return source_digest(source);
    }
    let mut material = Vec::new();
    material.extend_from_slice(b"JUDECCA-MODULE\0");
    material.extend_from_slice(&source_digest(source).to_le_bytes());
    for (name, digest) in imports {
        material.extend_from_slice(&(name.len() as u32).to_le_bytes());
        material.extend_from_slice(name.as_bytes());
        material.extend_from_slice(&digest.to_le_bytes());
    }
    fnv1a(&material)
}

fn load_module_recursive(
    path: &Path,
    import_span: Option<&Span>,
    stack: &mut Vec<PathBuf>,
    modules: &mut Vec<LoadedModule>,
    loaded: &mut HashMap<PathBuf, usize>,
) -> Result<usize, JudeccaError> {
    let canonical = fs::canonicalize(path).map_err(|error| {
        module_error(
            "E4002",
            format!("failed to read module file {}: {}", path.display(), error),
            import_span,
        )
    })?;
    if let Some(index) = loaded.get(&canonical).copied() {
        return Ok(index);
    }
    if let Some(cycle_start) = stack.iter().position(|entry| entry == &canonical) {
        let mut chain = stack[cycle_start..]
            .iter()
            .map(|entry| entry.display().to_string())
            .collect::<Vec<_>>();
        chain.push(canonical.display().to_string());
        return Err(module_error(
            "E1001",
            format!("cyclic module dependency: {}", chain.join(" -> ")),
            import_span,
        ));
    }
    let source = fs::read_to_string(&canonical).map_err(|error| {
        module_error(
            "E4002",
            format!(
                "failed to read module file {}: {}",
                canonical.display(),
                error
            ),
            import_span,
        )
    })?;
    let program = parse(&source).map_err(|mut error| {
        error.message = format!("{}: {}", canonical.display(), error.message);
        error
    })?;

    stack.push(canonical.clone());
    let mut imports = Vec::new();
    let parent = canonical.parent().unwrap_or_else(|| Path::new("."));
    for import in &program.imports {
        let child_path = ["jud", "jds", "jai", "j9"]
            .iter()
            .map(|ext| parent.join(format!("{}.{ext}", import.name)))
            .find(|cand| cand.exists())
            .unwrap_or_else(|| parent.join(format!("{}.jud", import.name)));
        let child_index =
            load_module_recursive(&child_path, Some(&import.span), stack, modules, loaded)?;
        imports.push((import.name.clone(), modules[child_index].digest));
    }
    stack.pop();

    let source_digest = source_digest(&source);
    let dependency_digest = module_dependency_digest(&imports);
    let digest = loaded_module_digest(&source, &imports);
    let index = modules.len();
    modules.push(LoadedModule {
        path: canonical.clone(),
        program,
        source_digest,
        dependency_digest,
        digest,
    });
    loaded.insert(canonical, index);
    Ok(index)
}

#[derive(Clone, Debug)]
struct ModuleGraph {
    root_index: usize,
    modules: Vec<LoadedModule>,
    program: Program,
    digest: u64,
}

fn load_module_graph(path: &Path) -> Result<ModuleGraph, JudeccaError> {
    let mut stack = Vec::new();
    let mut modules = Vec::new();
    let mut loaded = HashMap::new();
    let root_index = load_module_recursive(path, None, &mut stack, &mut modules, &mut loaded)?;
    let root = modules
        .get(root_index)
        .cloned()
        .ok_or_else(|| JudeccaError::new("E8001", "root module not found", None))?;

    for (index, module) in modules.iter().enumerate() {
        if index != root_index && !module.program.body.is_empty() {
            return Err(JudeccaError::new(
                "E1001",
                format!(
                    "imported module {} cannot have a top-level body",
                    module.path.display()
                ),
                None,
            ));
        }
    }

    let mut records = Vec::new();
    let mut record_maps = Vec::with_capacity(modules.len());
    for module in &modules {
        let mut map = Vec::with_capacity(module.program.records.len());
        for record in &module.program.records {
            if records
                .iter()
                .any(|existing: &RecordDecl| existing.name == record.name)
            {
                return Err(JudeccaError::at(
                    "E2002",
                    format!("duplicate record {} in module graph", record.name),
                    &record.span,
                ));
            }
            let schema = records.len().checked_add(1).ok_or_else(|| {
                JudeccaError::at(
                    "E6001",
                    "record schema count out of range",
                    &record.span,
                )
            })?;
            if schema > u16::MAX as usize {
                return Err(JudeccaError::at(
                    "E6001",
                    "record schema count exceeds bytecode limit",
                    &record.span,
                ));
            }
            map.push(schema as u16);
            records.push(record.clone());
        }
        record_maps.push(map);
    }

    let mut functions = Vec::new();
    for (index, module) in modules.iter().enumerate() {
        if index != root_index {
            functions.extend(
                module
                    .program
                    .functions
                    .iter()
                    .map(|function| remap_function_record_types(function, &record_maps[index]))
                    .collect::<Result<Vec<_>, _>>()?,
            );
        }
    }
    functions.extend(
        root.program
            .functions
            .iter()
            .map(|function| remap_function_record_types(function, &record_maps[root_index]))
            .collect::<Result<Vec<_>, _>>()?,
    );
    let program = Program {
        word_width: root.program.word_width,
        imports: Vec::new(),
        records,
        functions,
        body: root.program.body,
    };
    Ok(ModuleGraph {
        root_index,
        modules,
        program,
        digest: root.digest,
    })
}

fn remap_function_record_types(function: &Function, map: &[u16]) -> Result<Function, JudeccaError> {
    let mut function = function.clone();
    for param in &mut function.params {
        param.ty = remap_record_type(param.ty, map, &param.span)?;
    }
    function.return_type = function
        .return_type
        .map(|ty| remap_record_type(ty, map, &function.span))
        .transpose()?;
    Ok(function)
}

fn remap_record_type(ty: ValueType, map: &[u16], span: &Span) -> Result<ValueType, JudeccaError> {
    match ty {
        ValueType::Record(schema) if schema != 0 => map
            .get(schema as usize - 1)
            .copied()
            .map(ValueType::Record)
            .ok_or_else(|| JudeccaError::at("E1001", "record schema not found", span)),
        _ => Ok(ty),
    }
}

pub fn compile_path(path: &Path) -> Result<BytecodeProgram, JudeccaError> {
    let graph = load_module_graph(path)?;
    compile_program(&graph.program, graph.digest)
}

fn compile_program_checked(
    program: &Program,
    digest: u64,
    signatures: &[FunctionSig],
) -> Result<BytecodeProgram, JudeccaError> {
    let ssa = build_ssa(program, signatures)?;
    verify_ssa(&ssa)?;

    let function_indices = program
        .functions
        .iter()
        .enumerate()
        .map(|(i, f)| (f.name.clone(), i as u16))
        .collect::<HashMap<_, _>>();
    let mut functions = Vec::new();
    for (index, function) in program.functions.iter().enumerate() {
        let mut local_names = function
            .params
            .iter()
            .map(|p| p.name.clone())
            .collect::<Vec<_>>();
        collect_locals(&function.body, &mut local_names);
        let locals = local_names
            .iter()
            .enumerate()
            .map(|(i, name)| (name.clone(), i as u16))
            .collect::<HashMap<_, _>>();
        functions.push(FunctionCode {
            name: function.name.clone(),
            params: signatures[index].params.clone(),
            returns: signatures[index].returns.clone(),
            locals: local_names,
            code: lower_sequence(
                &function.body,
                &locals,
                &function_indices,
                &program.records,
                program.word_width,
            )?,
            effects: signatures[index].effects,
            opens_snapshot: signatures[index].opens_snapshot,
            dynamic: signatures[index].dynamic,
        });
    }
    let mut main_local_names = Vec::new();
    collect_locals(&program.body, &mut main_local_names);
    if main_local_names.len() > u16::MAX as usize {
        return Err(JudeccaError::new(
            "E6001",
            "top-level local variable count exceeds bytecode limit",
            None,
        ));
    }
    let main_locals = main_local_names
        .iter()
        .enumerate()
        .map(|(i, name)| (name.clone(), i as u16))
        .collect::<HashMap<_, _>>();
    Ok(BytecodeProgram {
        word_width: program.word_width,
        records: program.records.clone(),
        functions,
        main: lower_sequence(
            &program.body,
            &main_locals,
            &function_indices,
            &program.records,
            program.word_width,
        )?,
        main_locals: main_local_names.len() as u16,
        digest,
    })
}

fn compile_program(program: &Program, digest: u64) -> Result<BytecodeProgram, JudeccaError> {
    let signatures = typecheck(program)?;
    compile_program_checked(program, digest, &signatures)
}

fn module_interface_digest(
    module: &LoadedModule,
    signatures: &[FunctionSig],
) -> Result<u64, JudeccaError> {
    let mut material = Vec::new();
    material.extend_from_slice(b"JUDECCA-INTERFACE\0");
    for record in &module.program.records {
        material.extend_from_slice(&(record.name.len() as u32).to_le_bytes());
        material.extend_from_slice(record.name.as_bytes());
        material.extend_from_slice(&(record.fields.len() as u32).to_le_bytes());
        for field in &record.fields {
            material.extend_from_slice(&(field.name.len() as u32).to_le_bytes());
            material.extend_from_slice(field.name.as_bytes());
            append_type_digest(&mut material, field.ty);
        }
    }
    for function in &module.program.functions {
        let signature = signatures
            .iter()
            .find(|signature| signature.name == function.name)
            .ok_or_else(|| {
                JudeccaError::new(
                    "E8001",
                    format!("function signature not found for module {}", function.name),
                    None,
                )
            })?;
        material.extend_from_slice(&(signature.name.len() as u32).to_le_bytes());
        material.extend_from_slice(signature.name.as_bytes());
        material.extend_from_slice(&(signature.params.len() as u32).to_le_bytes());
        for ty in &signature.params {
            append_type_digest(&mut material, *ty);
        }
        material.extend_from_slice(&(signature.returns.len() as u32).to_le_bytes());
        for ty in &signature.returns {
            append_type_digest(&mut material, *ty);
        }
        material.extend_from_slice(&signature.effects.0.to_le_bytes());
        material.push(u8::from(signature.opens_snapshot));
    }
    Ok(fnv1a(&material))
}

fn append_type_digest(material: &mut Vec<u8>, ty: ValueType) {
    material.push(ty.tag());
    if let ValueType::Record(schema) = ty {
        material.extend_from_slice(&schema.to_le_bytes());
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncrementalBuildReport {
    pub cache_hit: bool,
    pub unchanged_modules: Vec<String>,
    pub invalidated_modules: Vec<String>,
    pub interface_changed_modules: Vec<String>,
    pub program_digest: u64,
}

#[derive(Clone, Debug)]
pub struct IncrementalBuild {
    pub program: BytecodeProgram,
    pub report: IncrementalBuildReport,
}

#[derive(Clone, Debug)]
struct IncrementalCacheModule {
    path: String,
    source_digest: u64,
    dependency_digest: u64,
    digest: u64,
    interface_digest: u64,
}

#[derive(Clone, Debug)]
struct IncrementalCache {
    root_path: String,
    root_digest: u64,
    artifact: Vec<u8>,
    modules: Vec<IncrementalCacheModule>,
}

fn cache_digest(value: &str, field: &str) -> Result<u64, JudeccaError> {
    u64::from_str_radix(value, 16)
        .map_err(|_| JudeccaError::new("E5001", format!("corrupted cache {}", field), None))
}

fn read_incremental_cache(path: &Path) -> Result<Option<IncrementalCache>, JudeccaError> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(JudeccaError::new(
                "E4002",
                format!("failed to read incremental cache: {}", error),
                None,
            ))
        }
    };
    if bytes.len() > 64 << 20 {
        return Err(JudeccaError::new(
            "E6001",
            "incremental cache is too large",
            None,
        ));
    }
    let text = String::from_utf8(bytes)
        .map_err(|_| JudeccaError::new("E5001", "incremental cache is not valid UTF-8", None))?;
    let lines = text.lines().collect::<Vec<_>>();
    if lines.len() < 4 || lines.first().copied() != Some("JINC 1") {
        return Err(JudeccaError::new(
            "E5001",
            "invalid incremental cache magic/version",
            None,
        ));
    }
    let checksum_line = lines.last().copied().unwrap_or_default();
    let expected = checksum_line
        .strip_prefix("checksum=")
        .map(|value| cache_digest(value, "checksum"))
        .transpose()?
        .ok_or_else(|| JudeccaError::new("E5001", "missing incremental cache checksum", None))?;
    let body = lines[..lines.len() - 1]
        .iter()
        .map(|line| format!("{}\n", line))
        .collect::<String>();
    if fnv1a(body.as_bytes()) != expected {
        return Err(JudeccaError::new(
            "E5001",
            "incremental cache checksum mismatch",
            None,
        ));
    }

    let mut root_path = None;
    let mut root_digest = None;
    let mut artifact = None;
    let mut modules = Vec::new();
    let mut seen_paths = HashSet::new();
    for line in &lines[1..lines.len() - 1] {
        if let Some(value) = line.strip_prefix("root_path=") {
            let decoded = String::from_utf8(hex_decode(value)?).map_err(|_| {
                JudeccaError::new("E5001", "cache root_path is not valid UTF-8", None)
            })?;
            root_path = Some(decoded);
        } else if let Some(value) = line.strip_prefix("root_digest=") {
            root_digest = Some(cache_digest(value, "root_digest")?);
        } else if let Some(value) = line.strip_prefix("artifact=") {
            artifact = Some(hex_decode(value)?);
        } else if let Some(value) = line.strip_prefix("module=") {
            let fields = value.split('|').collect::<Vec<_>>();
            if fields.len() != 5 {
                return Err(JudeccaError::new(
                    "E5001",
                    "corrupted incremental cache module field",
                    None,
                ));
            }
            let module_path = String::from_utf8(hex_decode(fields[0])?).map_err(|_| {
                JudeccaError::new("E5001", "cache module path is not valid UTF-8", None)
            })?;
            if !seen_paths.insert(module_path.clone()) {
                return Err(JudeccaError::new(
                    "E5001",
                    "duplicate module in incremental cache",
                    None,
                ));
            }
            modules.push(IncrementalCacheModule {
                path: module_path,
                source_digest: cache_digest(fields[1], "source_digest")?,
                dependency_digest: cache_digest(fields[2], "dependency_digest")?,
                digest: cache_digest(fields[3], "digest")?,
                interface_digest: cache_digest(fields[4], "interface_digest")?,
            });
        } else if !line.is_empty() {
            return Err(JudeccaError::new(
                "E5001",
                format!("unknown field in incremental cache: {}", line),
                None,
            ));
        }
    }
    Ok(Some(IncrementalCache {
        root_path: root_path
            .ok_or_else(|| JudeccaError::new("E5001", "missing cache root_path", None))?,
        root_digest: root_digest
            .ok_or_else(|| JudeccaError::new("E5001", "missing cache root_digest", None))?,
        artifact: artifact
            .ok_or_else(|| JudeccaError::new("E5001", "missing cache artifact", None))?,
        modules,
    }))
}

fn write_incremental_cache(
    path: &Path,
    graph: &ModuleGraph,
    program: &BytecodeProgram,
    signatures: &[FunctionSig],
) -> Result<(), JudeccaError> {
    let root_path = graph.modules[graph.root_index].path.to_string_lossy();
    let artifact = serialize_bytecode(program)?;
    let mut text = String::from("JINC 1\n");
    text.push_str(&format!("root_path={}\n", hex_encode(root_path.as_bytes())));
    text.push_str(&format!("root_digest={:016x}\n", graph.digest));
    text.push_str(&format!("artifact={}\n", hex_encode(&artifact)));
    for module in &graph.modules {
        let interface_digest = module_interface_digest(module, signatures)?;
        text.push_str(&format!(
            "module={}|{:016x}|{:016x}|{:016x}|{:016x}\n",
            hex_encode(module.path.to_string_lossy().as_bytes()),
            module.source_digest,
            module.dependency_digest,
            module.digest,
            interface_digest,
        ));
    }
    let checksum = fnv1a(text.as_bytes());
    text.push_str(&format!("checksum={:016x}\n", checksum));
    if text.len() > 64 << 20 {
        return Err(JudeccaError::new(
            "E6001",
            "incremental cache is too large",
            None,
        ));
    }
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent).map_err(io_error)?;
    }
    fs::write(path, text).map_err(io_error)
}

fn cache_module_matches(current: &LoadedModule, cached: &IncrementalCacheModule) -> bool {
    current.path.to_string_lossy() == cached.path
        && current.source_digest == cached.source_digest
        && current.dependency_digest == cached.dependency_digest
        && current.digest == cached.digest
}

pub fn compile_path_incremental(
    path: &Path,
    cache_path: &Path,
) -> Result<IncrementalBuild, JudeccaError> {
    let graph = load_module_graph(path)?;
    let root_path = graph.modules[graph.root_index]
        .path
        .to_string_lossy()
        .to_string();
    let cached = read_incremental_cache(cache_path)?;
    if let Some(cache) = &cached {
        let artifact = deserialize_bytecode(&cache.artifact);
        if cache.root_path == root_path
            && cache.root_digest == graph.digest
            && cache.modules.len() == graph.modules.len()
            && graph.modules.iter().all(|current| {
                cache
                    .modules
                    .iter()
                    .any(|candidate| cache_module_matches(current, candidate))
            })
        {
            let program = artifact?;
            if program.digest == graph.digest {
                return Ok(IncrementalBuild {
                    program,
                    report: IncrementalBuildReport {
                        cache_hit: true,
                        unchanged_modules: graph
                            .modules
                            .iter()
                            .map(|module| module.path.to_string_lossy().to_string())
                            .collect(),
                        invalidated_modules: Vec::new(),
                        interface_changed_modules: Vec::new(),
                        program_digest: graph.digest,
                    },
                });
            }
        }
    }

    let signatures = typecheck(&graph.program)?;
    let program = compile_program_checked(&graph.program, graph.digest, &signatures)?;
    let mut unchanged_modules = Vec::new();
    let mut invalidated_modules = Vec::new();
    let mut interface_changed_modules = Vec::new();
    for module in &graph.modules {
        let path = module.path.to_string_lossy().to_string();
        let current_interface = module_interface_digest(module, &signatures)?;
        if let Some(previous) = cached.as_ref().and_then(|cache| {
            cache
                .modules
                .iter()
                .find(|candidate| candidate.path == path)
        }) {
            if cache_module_matches(module, previous) {
                unchanged_modules.push(path.clone());
            } else {
                invalidated_modules.push(path.clone());
            }
            if current_interface != previous.interface_digest {
                interface_changed_modules.push(path);
            }
        } else {
            invalidated_modules.push(path);
        }
    }
    write_incremental_cache(cache_path, &graph, &program, &signatures)?;
    Ok(IncrementalBuild {
        program,
        report: IncrementalBuildReport {
            cache_hit: false,
            unchanged_modules,
            invalidated_modules,
            interface_changed_modules,
            program_digest: graph.digest,
        },
    })
}

pub fn compile_source(source: &str) -> Result<BytecodeProgram, JudeccaError> {
    let program = parse(source)?;
    let source_span = Span::new(0, source.len(), 1, 1);
    if !program.imports.is_empty() {
        return Err(JudeccaError::at(
            "E1001",
            "source containing imports must be loaded via compile_path with a file path",
            &source_span,
        ));
    }
    compile_program(&program, source_digest(source)).map_err(|mut error| {
        // Structural and semantic errors normally carry the offending token.
        // Whole-program invariants (for example a non-empty top-level stack)
        // have no narrower origin, but must still be traceable to this source.
        if error.span.is_none() {
            error.span = Some(source_span);
        }
        error
    })
}

impl BytecodeProgram {
    pub fn validate(&self) -> Result<(), JudeccaError> {
        if self.word_width != 8 && self.word_width != 64 {
            return Err(JudeccaError::new(
                "E5001",
                "bytecode currently only supports word width 8",
                None,
            ));
        }
        if self.records.len() > u16::MAX as usize {
            return Err(JudeccaError::new(
                "E5001",
                "record schema count exceeds bytecode limit",
                None,
            ));
        }
        if !self.records.is_empty() {
            let use_set = self.records.len() > 16;
            let mut record_names = if use_set {
                HashSet::with_capacity(self.records.len())
            } else {
                HashSet::new()
            };
            for (r_idx, record) in self.records.iter().enumerate() {
                let duplicate = if use_set {
                    !record_names.insert(record.name.as_str())
                } else {
                    self.records[..r_idx]
                        .iter()
                        .any(|prev| prev.name == record.name)
                };
                if record.name.is_empty()
                    || duplicate
                    || record.fields.is_empty()
                    || record.fields.len() > MAX_RECORD_FIELDS
                {
                    return Err(JudeccaError::new(
                        "E5001",
                        "invalid record metadata",
                        None,
                    ));
                }
                let use_field_set = record.fields.len() > 16;
                let mut field_names = if use_field_set {
                    HashSet::with_capacity(record.fields.len())
                } else {
                    HashSet::new()
                };
                for (f_idx, field) in record.fields.iter().enumerate() {
                    let dup_field = if use_field_set {
                        !field_names.insert(field.name.as_str())
                    } else {
                        record.fields[..f_idx]
                            .iter()
                            .any(|prev| prev.name == field.name)
                    };
                    if field.name.is_empty() || dup_field || field.ty != ValueType::Word {
                        return Err(JudeccaError::new(
                            "E5001",
                            "invalid record field metadata",
                            None,
                        ));
                    }
                }
            }
        }
        let use_fn_set = self.functions.len() > 16;
        let mut function_names = if use_fn_set {
            HashSet::with_capacity(self.functions.len())
        } else {
            HashSet::new()
        };
        for (fn_idx, function) in self.functions.iter().enumerate() {
            let dup_fn = if use_fn_set {
                !function_names.insert(function.name.as_str())
            } else {
                self.functions[..fn_idx]
                    .iter()
                    .any(|prev| prev.name == function.name)
            };
            let has_dup_local = if function.locals.len() <= 16 {
                let mut dup = false;
                for i in 0..function.locals.len() {
                    if function.locals[..i]
                        .iter()
                        .any(|prev| prev == &function.locals[i])
                    {
                        dup = true;
                        break;
                    }
                }
                dup
            } else {
                let mut seen = HashSet::with_capacity(function.locals.len());
                function
                    .locals
                    .iter()
                    .any(|local| !seen.insert(local.as_str()))
            };
            if !function.effects.is_known()
                || function.name.is_empty()
                || dup_fn
                || function.locals.len() < function.params.len()
                || function.locals.iter().any(|local| local.is_empty())
                || has_dup_local
                || function
                    .params
                    .iter()
                    .chain(function.returns.iter())
                    .any(|ty| {
                        *ty == ValueType::Void || validate_value_type(*ty, &self.records).is_err()
                    })
            {
                return Err(JudeccaError::new(
                    "E5001",
                    "invalid function bytecode metadata",
                    None,
                ));
            }
            validate_code(
                &function.code,
                self.functions.len(),
                function.locals.len(),
                &self.records,
            )?;
            let inferred_effects = infer_bytecode_effects(&function.code, &self.functions);
            if inferred_effects.0 & !function.effects.0 != 0
                || function.opens_snapshot != inferred_effects.contains(Effects::OPENS_SNAPSHOT)
            {
                return Err(JudeccaError::new(
                    "E5001",
                    format!(
                        "effect metadata of function {} does not match bytecode: declared={:#x} inferred={:#x}",
                        function.name, function.effects.0, inferred_effects.0
                    ),
                    None,
                ));
            }
        }
        validate_code(
            &self.main,
            self.functions.len(),
            self.main_locals as usize,
            &self.records,
        )?;
        validate_bytecode_types(self)
    }

    pub fn uses_memory(&self) -> bool {
        let memory_effects =
            Effects::MEM_READ | Effects::MEM_WRITE | Effects::ALLOC | Effects::FREE;
        self.functions.iter().any(|function| {
            function.effects.intersects(memory_effects) || code_uses_memory(&function.code)
        }) || code_uses_memory(&self.main)
    }
}

fn validate_value_type(ty: ValueType, records: &[RecordDecl]) -> Result<(), JudeccaError> {
    if let ValueType::Record(schema) = ty {
        if schema != 0 && schema as usize > records.len() {
            return Err(JudeccaError::new(
                "E5001",
                "record schema does not exist",
                None,
            ));
        }
    }
    Ok(())
}

fn infer_bytecode_effects(code: &[Instr], functions: &[FunctionCode]) -> Effects {
    let mut effects = Effects::NONE;
    for instruction in code {
        let instruction_effects = match instruction {
            Instr::Binary(op) if matches!(op.as_str(), "/" | "%" | "<<" | ">>") => {
                Effects::MAY_TRAP
            }
            Instr::FixedBinary { op, .. } if matches!(op.as_str(), "/" | "%" | "<<" | ">>") => {
                Effects::MAY_TRAP
            }
            Instr::State | Instr::StateOp(_) => {
                Effects::CTX_READ | Effects::CTX_ADVANCE | Effects::MAY_TRAP
            }
            Instr::Output | Instr::HostCall { .. } => Effects::IO,
            Instr::BytesAlloc
            | Instr::BytesAllocU16
            | Instr::ArrayAlloc
            | Instr::ArrayU16Alloc
            | Instr::ArrayU32Alloc
            | Instr::ArrayU64Alloc
            | Instr::U16ToBytes
            | Instr::U32ToBytes
            | Instr::U64ToBytes => Effects::ALLOC | Effects::MAY_TRAP,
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
            | Instr::ArrayU64Get => Effects::MEM_READ | Effects::MAY_TRAP,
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
            | Instr::ArrayU64Free => Effects::FREE | Effects::MAY_TRAP,
            Instr::Utf8Valid => Effects::MEM_READ,
            Instr::Utf8FromBytes | Instr::Utf8ToBytes => {
                Effects::MEM_READ | Effects::ALLOC | Effects::MAY_TRAP
            }
            Instr::Utf8Len | Instr::Utf8ByteLen => Effects::MEM_READ | Effects::MAY_TRAP,
            Instr::Utf8Free => Effects::FREE | Effects::MAY_TRAP,
            Instr::U16FromBytes | Instr::U32FromBytes | Instr::U64FromBytes => {
                Effects::MEM_READ | Effects::MAY_TRAP
            }
            Instr::RecordGet
            | Instr::ResultUnwrap
            | Instr::ResultError
            | Instr::U16ToWord
            | Instr::U32ToWord
            | Instr::U64ToWord => Effects::MAY_TRAP,
            Instr::Call(index) => functions
                .get(*index as usize)
                .map(|function| function.effects)
                .unwrap_or(Effects::MAY_TRAP),
            Instr::Snapshot(body) => {
                infer_bytecode_effects(body, functions)
                    | Effects::CTX_READ
                    | Effects::CTX_ADVANCE
                    | Effects::MAY_TRAP
                    | Effects::OPENS_SNAPSHOT
            }
            Instr::Branch {
                then_code,
                else_code,
            } => {
                infer_bytecode_effects(then_code, functions)
                    | infer_bytecode_effects(else_code, functions)
            }
            Instr::Repeat { count, body } if *count != 0 => infer_bytecode_effects(body, functions),
            Instr::Repeat { .. } => Effects::NONE,
            _ => Effects::NONE,
        };
        effects = effects | instruction_effects;
    }
    effects
}

fn code_uses_memory(code: &[Instr]) -> bool {
    code.iter().any(|instruction| match instruction {
        Instr::BytesAlloc
        | Instr::BytesLen
        | Instr::BytesGet
        | Instr::BytesSet
        | Instr::BytesAllocU16
        | Instr::BytesLenU16
        | Instr::BytesGetU16
        | Instr::BytesSetU16
        | Instr::BytesFree
        | Instr::Utf8Valid
        | Instr::Utf8FromBytes
        | Instr::Utf8Len
        | Instr::Utf8ByteLen
        | Instr::Utf8ToBytes
        | Instr::Utf8Free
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
        | Instr::U64ToBytes => true,
        Instr::Snapshot(body) => code_uses_memory(body),
        Instr::Branch {
            then_code,
            else_code,
        } => code_uses_memory(then_code) || code_uses_memory(else_code),
        Instr::Repeat { count, body } if *count != 0 => code_uses_memory(body),
        Instr::Repeat { .. } => false,
        _ => false,
    })
}

fn validate_code(
    code: &[Instr],
    function_count: usize,
    local_count: usize,
    records: &[RecordDecl],
) -> Result<(), JudeccaError> {
    if code.len() > 1_000_000 {
        return Err(JudeccaError::new(
            "E6001",
            "bytecode instruction count exceeds limit",
            None,
        ));
    }
    for instruction in code {
        match instruction {
            Instr::Binary(op)
                if !matches!(
                    op.as_str(),
                    "+" | "-" | "*" | "/" | "%" | "^" | "&" | "|" | "<<" | ">>"
                ) =>
            {
                return Err(JudeccaError::new(
                    "E5001",
                    "unknown binary bytecode opcode",
                    None,
                ));
            }
            Instr::FixedBinary { width, op }
                if fixed_type(*width).is_none()
                    || !matches!(
                        op.as_str(),
                        "+" | "-" | "*" | "/" | "%" | "^" | "&" | "|" | "<<" | ">>"
                    ) =>
            {
                return Err(JudeccaError::new(
                    "E5001",
                    "unknown fixed binary bytecode opcode",
                    None,
                ));
            }
            Instr::Compare(op) if !matches!(op.as_str(), "=" | "!=" | "<" | "<=" | ">" | ">=") => {
                return Err(JudeccaError::new(
                    "E5001",
                    "unknown compare bytecode opcode",
                    None,
                ));
            }
            Instr::FixedCompare { width, op }
                if fixed_type(*width).is_none()
                    || !matches!(op.as_str(), "=" | "!=" | "<" | "<=" | ">" | ">=") =>
            {
                return Err(JudeccaError::new(
                    "E5001",
                    "unknown fixed compare bytecode opcode",
                    None,
                ));
            }
            Instr::Load(slot) | Instr::Store(slot) if *slot as usize >= local_count => {
                return Err(JudeccaError::new(
                    "E5001",
                    "local slot does not exist",
                    None,
                ));
            }
            Instr::Call(index) if *index as usize >= function_count => {
                return Err(JudeccaError::new(
                    "E5001",
                    "function index does not exist",
                    None,
                ));
            }
            Instr::StateOp(variant) if !matches!(*variant, 1..=3) => {
                return Err(JudeccaError::new(
                    "E5001",
                    "unknown state opcode",
                    None,
                ));
            }
            Instr::RecordMakeNamed {
                schema,
                field_count,
            } if *schema == 0
                || *schema as usize > records.len()
                || *field_count as usize != records[*schema as usize - 1].fields.len() =>
            {
                return Err(JudeccaError::new(
                    "E5001",
                    "record construction opcode does not match metadata",
                    None,
                ));
            }
            Instr::RecordGetNamed { schema, field } | Instr::RecordWithNamed { schema, field }
                if *schema == 0
                    || *schema as usize > records.len()
                    || *field as usize >= records[*schema as usize - 1].fields.len() =>
            {
                return Err(JudeccaError::new(
                    "E5001",
                    "record field opcode does not match metadata",
                    None,
                ));
            }
            Instr::Snapshot(body) => validate_code(body, function_count, local_count, records)?,
            Instr::Branch {
                then_code,
                else_code,
            } => {
                validate_code(then_code, function_count, local_count, records)?;
                validate_code(else_code, function_count, local_count, records)?;
            }
            Instr::Repeat { body, .. } => {
                validate_code(body, function_count, local_count, records)?
            }
            _ => {}
        }
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct BytecodeTypeState {
    stack: Vec<ValueType>,
    locals: Vec<Option<ValueType>>,
}

fn invalid_bytecode(message: impl Into<String>) -> JudeccaError {
    JudeccaError::new("E5001", message, None)
}

fn bytecode_push_type(stack: &mut Vec<ValueType>, ty: ValueType) -> Result<(), JudeccaError> {
    if stack.len() >= MAX_STACK {
        return Err(JudeccaError::new(
            "E6001",
            "bytecode value stack limit exceeded",
            None,
        ));
    }
    stack.push(ty);
    Ok(())
}

fn bytecode_pop_type(
    stack: &mut Vec<ValueType>,
    expected: ValueType,
) -> Result<ValueType, JudeccaError> {
    let actual = stack
        .pop()
        .ok_or_else(|| invalid_bytecode("bytecode value stack underflow"))?;
    if !types_compatible(expected, actual) {
        return Err(invalid_bytecode(format!(
            "bytecode stack type mismatch: expected={} actual={}",
            expected.name(),
            actual.name()
        )));
    }
    Ok(actual)
}

fn bytecode_pop_any(stack: &mut Vec<ValueType>) -> Result<ValueType, JudeccaError> {
    stack
        .pop()
        .ok_or_else(|| invalid_bytecode("bytecode value stack underflow"))
}

fn apply_bytecode_signature(
    state: &mut BytecodeTypeState,
    params: &[ValueType],
    returns: &[ValueType],
) -> Result<(), JudeccaError> {
    for ty in params.iter().rev() {
        bytecode_pop_type(&mut state.stack, *ty)?;
    }
    for ty in returns {
        bytecode_push_type(&mut state.stack, *ty)?;
    }
    Ok(())
}

fn bytecode_builtin_name(instruction: &Instr) -> Option<&'static str> {
    match instruction {
        Instr::BoolNot => Some("not"),
        Instr::BoolAnd => Some("and"),
        Instr::BoolOr => Some("or"),
        Instr::BytesAlloc => Some("bytes_new"),
        Instr::BytesLen => Some("bytes_len"),
        Instr::BytesGet => Some("bytes_get"),
        Instr::BytesSet => Some("bytes_set"),
        Instr::BytesAllocU16 => Some("bytes_new_u16"),
        Instr::BytesLenU16 => Some("bytes_len_u16"),
        Instr::BytesGetU16 => Some("bytes_get_u16"),
        Instr::BytesSetU16 => Some("bytes_set_u16"),
        Instr::BytesFree => Some("bytes_free"),
        Instr::Utf8Valid => Some("utf8_valid"),
        Instr::Utf8FromBytes => Some("utf8_from_bytes"),
        Instr::Utf8Len => Some("utf8_len"),
        Instr::Utf8ByteLen => Some("utf8_byte_len"),
        Instr::Utf8ToBytes => Some("utf8_to_bytes"),
        Instr::Utf8Free => Some("utf8_free"),
        Instr::ArrayAlloc => Some("array_new"),
        Instr::ArrayLen => Some("array_len"),
        Instr::ArrayGet => Some("array_get"),
        Instr::ArraySet => Some("array_set"),
        Instr::ArrayFree => Some("array_free"),
        Instr::ArrayU16Alloc => Some("array_u16_new"),
        Instr::ArrayU16Len => Some("array_u16_len"),
        Instr::ArrayU16Get => Some("array_u16_get"),
        Instr::ArrayU16Set => Some("array_u16_set"),
        Instr::ArrayU16Free => Some("array_u16_free"),
        Instr::ArrayU32Alloc => Some("array_u32_new"),
        Instr::ArrayU32Len => Some("array_u32_len"),
        Instr::ArrayU32Get => Some("array_u32_get"),
        Instr::ArrayU32Set => Some("array_u32_set"),
        Instr::ArrayU32Free => Some("array_u32_free"),
        Instr::ArrayU64Alloc => Some("array_u64_new"),
        Instr::ArrayU64Len => Some("array_u64_len"),
        Instr::ArrayU64Get => Some("array_u64_get"),
        Instr::ArrayU64Set => Some("array_u64_set"),
        Instr::ArrayU64Free => Some("array_u64_free"),
        Instr::ResultOk => Some("result_ok"),
        Instr::ResultErr => Some("result_err"),
        Instr::ResultIsOk => Some("result_is_ok"),
        Instr::ResultUnwrap => Some("result_unwrap"),
        Instr::ResultUnwrapOr => Some("result_unwrap_or"),
        Instr::ResultError => Some("result_error"),
        Instr::RecordMake => Some("record_make"),
        Instr::RecordFirst => Some("record_first"),
        Instr::RecordSecond => Some("record_second"),
        Instr::RecordGet => Some("record_get"),
        Instr::U16FromWord => Some("u16_from_word"),
        Instr::U16ToWord => Some("u16_to_word"),
        Instr::U16FromBytes => Some("u16_from_bytes"),
        Instr::U16ToBytes => Some("u16_to_bytes"),
        Instr::U32FromWord => Some("u32_from_word"),
        Instr::U32ToWord => Some("u32_to_word"),
        Instr::U32FromBytes => Some("u32_from_bytes"),
        Instr::U32ToBytes => Some("u32_to_bytes"),
        Instr::U64FromWord => Some("u64_from_word"),
        Instr::U64ToWord => Some("u64_to_word"),
        Instr::U64FromBytes => Some("u64_from_bytes"),
        Instr::U64ToBytes => Some("u64_to_bytes"),
        _ => None,
    }
}

fn join_bytecode_type(
    left: Option<ValueType>,
    right: Option<ValueType>,
) -> Result<Option<ValueType>, JudeccaError> {
    match (left, right) {
        (same, other) if same == other => Ok(same),
        (Some(ValueType::Record(_)), Some(ValueType::Record(_))) => Ok(Some(ValueType::Record(0))),
        (None, Some(_)) | (Some(_), None) => Ok(None),
        _ => Err(invalid_bytecode(
            "mismatched local variable types across bytecode branch",
        )),
    }
}

fn merge_bytecode_branches(
    then_state: BytecodeTypeState,
    else_state: BytecodeTypeState,
) -> Result<BytecodeTypeState, JudeccaError> {
    if then_state.stack.len() != else_state.stack.len() {
        return Err(invalid_bytecode(
            "mismatched stack heights across bytecode branch",
        ));
    }
    let stack = then_state
        .stack
        .into_iter()
        .zip(else_state.stack)
        .map(|(left, right)| {
            join_bytecode_type(Some(left), Some(right))?
                .ok_or_else(|| invalid_bytecode("cannot merge bytecode branch stack types"))
        })
        .collect::<Result<Vec<_>, JudeccaError>>()?;
    let locals = then_state
        .locals
        .into_iter()
        .zip(else_state.locals)
        .map(|(left, right)| join_bytecode_type(left, right))
        .collect::<Result<Vec<_>, JudeccaError>>()?;
    Ok(BytecodeTypeState { stack, locals })
}

fn validate_typed_code(
    code: &[Instr],
    state: &mut BytecodeTypeState,
    program: &BytecodeProgram,
    snapshot_protected: Option<&[bool]>,
) -> Result<(), JudeccaError> {
    let snapshot_forbidden = Effects::IO
        | Effects::MEM_WRITE
        | Effects::ALLOC
        | Effects::FREE
        | Effects::CODE_BUILD
        | Effects::CODE_ACTIVATE;

    for instruction in code {
        if snapshot_protected.is_some()
            && infer_bytecode_effects(std::slice::from_ref(instruction), &program.functions)
                .intersects(snapshot_forbidden)
        {
            return Err(invalid_bytecode(
                "disallowed effect in snapshot bytecode",
            ));
        }

        match instruction {
            Instr::PushWord(_) => bytecode_push_type(&mut state.stack, ValueType::Word)?,
            Instr::PushU64(_) => bytecode_push_type(&mut state.stack, ValueType::U64)?,
            Instr::HostCall { argc, .. } => {
                let word_ty = if program.word_width == 64 {
                    ValueType::U64
                } else {
                    ValueType::Word
                };
                let pops = vec![word_ty; *argc as usize];
                apply_bytecode_signature(state, &pops, &[word_ty])?;
            }
            Instr::PushBool(_) => bytecode_push_type(&mut state.stack, ValueType::Bool)?,
            Instr::Load(slot) => {
                let ty = state
                    .locals
                    .get(*slot as usize)
                    .copied()
                    .flatten()
                    .ok_or_else(|| {
                        invalid_bytecode("reading uninitialized bytecode local variable")
                    })?;
                bytecode_push_type(&mut state.stack, ty)?;
            }
            Instr::Store(slot) => {
                if snapshot_protected
                    .and_then(|protected| protected.get(*slot as usize))
                    .copied()
                    .unwrap_or(false)
                {
                    return Err(invalid_bytecode(
                        "snapshot bytecode mutates outer local variable",
                    ));
                }
                let value = bytecode_pop_any(&mut state.stack)?;
                let target = state
                    .locals
                    .get_mut(*slot as usize)
                    .ok_or_else(|| invalid_bytecode("bytecode local slot does not exist"))?;
                if let Some(expected) = *target {
                    if !types_compatible(expected, value) {
                        return Err(invalid_bytecode(
                            "storing mismatched type into bytecode local variable",
                        ));
                    }
                } else {
                    *target = Some(value);
                }
            }
            Instr::Binary(_) | Instr::State | Instr::StateOp(_) => {
                apply_bytecode_signature(
                    state,
                    &[ValueType::Word, ValueType::Word],
                    &[ValueType::Word],
                )?;
            }
            Instr::Compare(_) => {
                apply_bytecode_signature(
                    state,
                    &[ValueType::Word, ValueType::Word],
                    &[ValueType::Bool],
                )?;
            }
            Instr::FixedBinary { width, .. } => {
                let ty = fixed_type(*width)
                    .ok_or_else(|| invalid_bytecode("unsupported fixed width"))?;
                apply_bytecode_signature(state, &[ty, ty], &[ty])?;
            }
            Instr::FixedCompare { width, .. } => {
                let ty = fixed_type(*width)
                    .ok_or_else(|| invalid_bytecode("unsupported fixed width"))?;
                apply_bytecode_signature(state, &[ty, ty], &[ValueType::Bool])?;
            }
            Instr::Output => {
                let word_ty = if program.word_width == 64 {
                    ValueType::U64
                } else {
                    ValueType::Word
                };
                apply_bytecode_signature(state, &[word_ty], &[])?;
            }
            Instr::Dup => {
                let ty = *state
                    .stack
                    .last()
                    .ok_or_else(|| invalid_bytecode("no value to dup in bytecode"))?;
                bytecode_push_type(&mut state.stack, ty)?;
            }
            Instr::Drop => {
                bytecode_pop_any(&mut state.stack)?;
            }
            Instr::Swap => {
                if state.stack.len() < 2 {
                    return Err(invalid_bytecode("bytecode swap requires two values"));
                }
                let len = state.stack.len();
                state.stack.swap(len - 1, len - 2);
            }
            Instr::RecordWithFirst | Instr::RecordWithSecond => {
                bytecode_pop_type(&mut state.stack, ValueType::Word)?;
                let record = bytecode_pop_type(&mut state.stack, ValueType::Record(0))?;
                bytecode_push_type(&mut state.stack, record)?;
            }
            Instr::RecordMakeNamed {
                schema,
                field_count,
            } => {
                let record = &program.records[*schema as usize - 1];
                if record.fields.len() != *field_count as usize {
                    return Err(invalid_bytecode(
                        "record construction bytecode field count mismatch",
                    ));
                }
                let params = record
                    .fields
                    .iter()
                    .map(|field| field.ty)
                    .collect::<Vec<_>>();
                apply_bytecode_signature(state, &params, &[ValueType::Record(*schema)])?;
            }
            Instr::RecordGetNamed { schema, field } => {
                let ty = program.records[*schema as usize - 1].fields[*field as usize].ty;
                apply_bytecode_signature(state, &[ValueType::Record(*schema)], &[ty])?;
            }
            Instr::RecordWithNamed { schema, field } => {
                let ty = program.records[*schema as usize - 1].fields[*field as usize].ty;
                apply_bytecode_signature(
                    state,
                    &[ValueType::Record(*schema), ty],
                    &[ValueType::Record(*schema)],
                )?;
            }
            Instr::Call(index) => {
                let function = &program.functions[*index as usize];
                apply_bytecode_signature(state, &function.params, &function.returns)?;
            }
            Instr::Snapshot(body) => {
                if let Some(protected) = snapshot_protected {
                    validate_typed_code(body, state, program, Some(protected))?;
                } else {
                    let protected = state.locals.iter().map(Option::is_some).collect::<Vec<_>>();
                    validate_typed_code(body, state, program, Some(&protected))?;
                }
            }
            Instr::Branch {
                then_code,
                else_code,
            } => {
                bytecode_pop_type(&mut state.stack, ValueType::Bool)?;
                let mut then_state = state.clone();
                let mut else_state = state.clone();
                validate_typed_code(then_code, &mut then_state, program, snapshot_protected)?;
                validate_typed_code(else_code, &mut else_state, program, snapshot_protected)?;
                *state = merge_bytecode_branches(then_state, else_state)?;
            }
            Instr::Repeat { count, body } => {
                let entry_stack = state.stack.clone();
                let mut body_state = state.clone();
                validate_typed_code(body, &mut body_state, program, snapshot_protected)?;
                if body_state.stack != entry_stack {
                    return Err(invalid_bytecode(
                        "stack types differ before and after bytecode repeat body",
                    ));
                }
                if *count != 0 {
                    if *count > 1 {
                        let mut second_state = body_state.clone();
                        validate_typed_code(body, &mut second_state, program, snapshot_protected)?;
                        if second_state != body_state {
                            return Err(invalid_bytecode(
                                "local types vary across iterations in bytecode repeat body",
                            ));
                        }
                    }
                    *state = body_state;
                }
            }
            instruction => {
                let name = bytecode_builtin_name(instruction)
                    .ok_or_else(|| invalid_bytecode("missing type signature for bytecode instruction"))?;
                let (params, returns, _) = builtin_signature(name)
                    .ok_or_else(|| invalid_bytecode("missing bytecode builtin signature"))?;
                apply_bytecode_signature(state, &params, &returns)?;
            }
        }
    }
    Ok(())
}

fn validate_bytecode_types(program: &BytecodeProgram) -> Result<(), JudeccaError> {
    for function in &program.functions {
        let mut locals = vec![None; function.locals.len()];
        for (slot, ty) in function.params.iter().copied().enumerate() {
            locals[slot] = Some(ty);
        }
        let mut state = BytecodeTypeState {
            stack: Vec::new(),
            locals,
        };
        validate_typed_code(&function.code, &mut state, program, None)?;
        if state.stack.len() != function.returns.len()
            || !function
                .returns
                .iter()
                .zip(&state.stack)
                .all(|(expected, actual)| types_compatible(*expected, *actual))
        {
            return Err(invalid_bytecode(format!(
                "bytecode return stack of function {} does not match signature",
                function.name
            )));
        }
    }

    let mut main = BytecodeTypeState {
        stack: Vec::new(),
        locals: vec![None; program.main_locals as usize],
    };
    validate_typed_code(&program.main, &mut main, program, None)?;
    if !main.stack.is_empty() {
        return Err(invalid_bytecode(
            "top-level bytecode must end with an empty stack",
        ));
    }
    Ok(())
}

struct ByteWriter {
    bytes: Vec<u8>,
}

impl ByteWriter {
    fn new() -> Self {
        Self { bytes: Vec::new() }
    }
    fn u8(&mut self, value: u8) {
        self.bytes.push(value);
    }
    fn u16(&mut self, value: u16) {
        self.bytes.extend_from_slice(&value.to_le_bytes());
    }
    fn u32(&mut self, value: u32) {
        self.bytes.extend_from_slice(&value.to_le_bytes());
    }
    fn u64(&mut self, value: u64) {
        self.bytes.extend_from_slice(&value.to_le_bytes());
    }
    fn string(&mut self, value: &str) {
        self.u32(value.len() as u32);
        self.bytes.extend_from_slice(value.as_bytes());
    }
}

struct ByteReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> ByteReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }
    fn take(&mut self, count: usize) -> Result<&'a [u8], JudeccaError> {
        if self
            .pos
            .checked_add(count)
            .filter(|end| *end <= self.bytes.len())
            .is_none()
        {
            return Err(JudeccaError::new("E5001", "truncated bytecode", None));
        }
        let start = self.pos;
        self.pos += count;
        Ok(&self.bytes[start..self.pos])
    }
    fn u8(&mut self) -> Result<u8, JudeccaError> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, JudeccaError> {
        let mut array = [0u8; 2];
        array.copy_from_slice(self.take(2)?);
        Ok(u16::from_le_bytes(array))
    }
    fn u32(&mut self) -> Result<u32, JudeccaError> {
        let mut array = [0u8; 4];
        array.copy_from_slice(self.take(4)?);
        Ok(u32::from_le_bytes(array))
    }
    fn u64(&mut self) -> Result<u64, JudeccaError> {
        let mut array = [0u8; 8];
        array.copy_from_slice(self.take(8)?);
        Ok(u64::from_le_bytes(array))
    }
    fn string(&mut self) -> Result<String, JudeccaError> {
        let len = self.u32()? as usize;
        if len > 1 << 20 {
            return Err(JudeccaError::new(
                "E5001",
                "string length exceeds limit",
                None,
            ));
        }
        String::from_utf8(self.take(len)?.to_vec())
            .map_err(|_| JudeccaError::new("E5001", "string is not valid UTF-8", None))
    }
}

fn write_type(writer: &mut ByteWriter, ty: ValueType) {
    writer.u8(ty.tag());
    if let ValueType::Record(schema) = ty {
        writer.u16(schema);
    }
}

fn read_type(reader: &mut ByteReader<'_>) -> Result<ValueType, JudeccaError> {
    let ty = ValueType::from_tag(reader.u8()?)?;
    if matches!(ty, ValueType::Record(0)) {
        Ok(ValueType::Record(reader.u16()?))
    } else {
        Ok(ty)
    }
}

fn write_types(writer: &mut ByteWriter, types: &[ValueType]) {
    writer.u32(types.len() as u32);
    for ty in types {
        write_type(writer, *ty);
    }
}

fn read_types(reader: &mut ByteReader<'_>) -> Result<Vec<ValueType>, JudeccaError> {
    let count = reader.u32()? as usize;
    if count > 1024 {
        return Err(JudeccaError::new("E5001", "type list is too large", None));
    }
    (0..count).map(|_| read_type(reader)).collect()
}

fn write_code(writer: &mut ByteWriter, code: &[Instr]) {
    writer.u32(code.len() as u32);
    for instruction in code {
        match instruction {
            Instr::PushWord(value) => {
                writer.u8(0);
                writer.u8(*value);
            }
            Instr::PushU64(value) => {
                writer.u8(200);
                writer.u64(*value);
            }
            Instr::HostCall { id, argc } => {
                writer.u8(201);
                writer.u8(*id);
                writer.u8(*argc);
            }
            Instr::PushBool(value) => {
                writer.u8(1);
                writer.u8(u8::from(*value));
            }
            Instr::Load(slot) => {
                writer.u8(2);
                writer.u16(*slot);
            }
            Instr::Store(slot) => {
                writer.u8(3);
                writer.u16(*slot);
            }
            Instr::Binary(op) => {
                writer.u8(4);
                writer.string(op);
            }
            Instr::Compare(op) => {
                writer.u8(5);
                writer.string(op);
            }
            Instr::FixedBinary { width, op } => {
                writer.u8(61);
                writer.u8(*width);
                writer.string(op);
            }
            Instr::FixedCompare { width, op } => {
                writer.u8(62);
                writer.u8(*width);
                writer.string(op);
            }
            Instr::ResultOk => writer.u8(63),
            Instr::ResultErr => writer.u8(64),
            Instr::ResultIsOk => writer.u8(65),
            Instr::ResultUnwrap => writer.u8(66),
            Instr::ResultUnwrapOr => writer.u8(67),
            Instr::ResultError => writer.u8(68),
            Instr::RecordMake => writer.u8(69),
            Instr::RecordFirst => writer.u8(70),
            Instr::RecordSecond => writer.u8(71),
            Instr::RecordGet => writer.u8(78),
            Instr::RecordWithFirst => writer.u8(72),
            Instr::RecordWithSecond => writer.u8(73),
            Instr::RecordMakeNamed {
                schema,
                field_count,
            } => {
                writer.u8(74);
                writer.u16(*schema);
                writer.u8(*field_count);
            }
            Instr::RecordGetNamed { schema, field } => {
                writer.u8(75);
                writer.u16(*schema);
                writer.u8(*field);
            }
            Instr::RecordWithNamed { schema, field } => {
                writer.u8(76);
                writer.u16(*schema);
                writer.u8(*field);
            }
            Instr::State => writer.u8(6),
            Instr::StateOp(variant) => {
                writer.u8(77);
                writer.u8(*variant);
            }
            Instr::Output => writer.u8(7),
            Instr::Dup => writer.u8(8),
            Instr::Drop => writer.u8(9),
            Instr::Swap => writer.u8(10),
            Instr::BoolNot => writer.u8(11),
            Instr::BoolAnd => writer.u8(12),
            Instr::BoolOr => writer.u8(13),
            Instr::BytesAlloc => writer.u8(18),
            Instr::BytesLen => writer.u8(19),
            Instr::BytesGet => writer.u8(20),
            Instr::BytesSet => writer.u8(21),
            Instr::BytesAllocU16 => writer.u8(79),
            Instr::BytesLenU16 => writer.u8(80),
            Instr::BytesGetU16 => writer.u8(81),
            Instr::BytesSetU16 => writer.u8(82),
            Instr::BytesFree => writer.u8(22),
            Instr::Utf8Valid => writer.u8(23),
            Instr::Utf8FromBytes => writer.u8(24),
            Instr::Utf8Len => writer.u8(25),
            Instr::Utf8ByteLen => writer.u8(26),
            Instr::Utf8ToBytes => writer.u8(27),
            Instr::Utf8Free => writer.u8(28),
            Instr::ArrayAlloc => writer.u8(29),
            Instr::ArrayLen => writer.u8(30),
            Instr::ArrayGet => writer.u8(31),
            Instr::ArraySet => writer.u8(32),
            Instr::ArrayFree => writer.u8(33),
            Instr::ArrayU16Alloc => writer.u8(46),
            Instr::ArrayU16Len => writer.u8(47),
            Instr::ArrayU16Get => writer.u8(48),
            Instr::ArrayU16Set => writer.u8(49),
            Instr::ArrayU16Free => writer.u8(50),
            Instr::ArrayU32Alloc => writer.u8(51),
            Instr::ArrayU32Len => writer.u8(52),
            Instr::ArrayU32Get => writer.u8(53),
            Instr::ArrayU32Set => writer.u8(54),
            Instr::ArrayU32Free => writer.u8(55),
            Instr::ArrayU64Alloc => writer.u8(56),
            Instr::ArrayU64Len => writer.u8(57),
            Instr::ArrayU64Get => writer.u8(58),
            Instr::ArrayU64Set => writer.u8(59),
            Instr::ArrayU64Free => writer.u8(60),
            Instr::U16FromWord => writer.u8(34),
            Instr::U16ToWord => writer.u8(35),
            Instr::U16FromBytes => writer.u8(36),
            Instr::U16ToBytes => writer.u8(37),
            Instr::U32FromWord => writer.u8(38),
            Instr::U32ToWord => writer.u8(39),
            Instr::U32FromBytes => writer.u8(40),
            Instr::U32ToBytes => writer.u8(41),
            Instr::U64FromWord => writer.u8(42),
            Instr::U64ToWord => writer.u8(43),
            Instr::U64FromBytes => writer.u8(44),
            Instr::U64ToBytes => writer.u8(45),
            Instr::Call(index) => {
                writer.u8(14);
                writer.u16(*index);
            }
            Instr::Snapshot(body) => {
                writer.u8(15);
                write_code(writer, body);
            }
            Instr::Branch {
                then_code,
                else_code,
            } => {
                writer.u8(16);
                write_code(writer, then_code);
                write_code(writer, else_code);
            }
            Instr::Repeat { count, body } => {
                writer.u8(17);
                writer.u32(*count);
                write_code(writer, body);
            }
        }
    }
}

fn read_code(reader: &mut ByteReader<'_>, depth: usize) -> Result<Vec<Instr>, JudeccaError> {
    if depth > 64 {
        return Err(JudeccaError::new(
            "E5001",
            "bytecode nesting depth exceeds limit",
            None,
        ));
    }
    let count = reader.u32()? as usize;
    if count > 1_000_000 {
        return Err(JudeccaError::new(
            "E6001",
            "bytecode instruction count exceeds limit",
            None,
        ));
    }
    let mut code = Vec::with_capacity(count.min(4096));
    for _ in 0..count {
        let tag = reader.u8()?;
        let instruction = match tag {
            0 => Instr::PushWord(reader.u8()?),
            200 => Instr::PushU64(reader.u64()?),
            201 => Instr::HostCall {
                id: reader.u8()?,
                argc: reader.u8()?,
            },
            1 => {
                let value = reader.u8()?;
                if value > 1 {
                    return Err(JudeccaError::new(
                        "E5001",
                        "bool bytecode value must be 0 or 1",
                        None,
                    ));
                }
                Instr::PushBool(value != 0)
            }
            2 => Instr::Load(reader.u16()?),
            3 => Instr::Store(reader.u16()?),
            4 => Instr::Binary(reader.string()?),
            5 => Instr::Compare(reader.string()?),
            61 => Instr::FixedBinary {
                width: reader.u8()?,
                op: reader.string()?,
            },
            62 => Instr::FixedCompare {
                width: reader.u8()?,
                op: reader.string()?,
            },
            63 => Instr::ResultOk,
            64 => Instr::ResultErr,
            65 => Instr::ResultIsOk,
            66 => Instr::ResultUnwrap,
            67 => Instr::ResultUnwrapOr,
            68 => Instr::ResultError,
            69 => Instr::RecordMake,
            70 => Instr::RecordFirst,
            71 => Instr::RecordSecond,
            78 => Instr::RecordGet,
            72 => Instr::RecordWithFirst,
            73 => Instr::RecordWithSecond,
            74 => Instr::RecordMakeNamed {
                schema: reader.u16()?,
                field_count: reader.u8()?,
            },
            75 => Instr::RecordGetNamed {
                schema: reader.u16()?,
                field: reader.u8()?,
            },
            76 => Instr::RecordWithNamed {
                schema: reader.u16()?,
                field: reader.u8()?,
            },
            6 => Instr::State,
            77 => Instr::StateOp(reader.u8()?),
            7 => Instr::Output,
            8 => Instr::Dup,
            9 => Instr::Drop,
            10 => Instr::Swap,
            11 => Instr::BoolNot,
            12 => Instr::BoolAnd,
            13 => Instr::BoolOr,
            18 => Instr::BytesAlloc,
            19 => Instr::BytesLen,
            20 => Instr::BytesGet,
            21 => Instr::BytesSet,
            79 => Instr::BytesAllocU16,
            80 => Instr::BytesLenU16,
            81 => Instr::BytesGetU16,
            82 => Instr::BytesSetU16,
            22 => Instr::BytesFree,
            23 => Instr::Utf8Valid,
            24 => Instr::Utf8FromBytes,
            25 => Instr::Utf8Len,
            26 => Instr::Utf8ByteLen,
            27 => Instr::Utf8ToBytes,
            28 => Instr::Utf8Free,
            29 => Instr::ArrayAlloc,
            30 => Instr::ArrayLen,
            31 => Instr::ArrayGet,
            32 => Instr::ArraySet,
            33 => Instr::ArrayFree,
            46 => Instr::ArrayU16Alloc,
            47 => Instr::ArrayU16Len,
            48 => Instr::ArrayU16Get,
            49 => Instr::ArrayU16Set,
            50 => Instr::ArrayU16Free,
            51 => Instr::ArrayU32Alloc,
            52 => Instr::ArrayU32Len,
            53 => Instr::ArrayU32Get,
            54 => Instr::ArrayU32Set,
            55 => Instr::ArrayU32Free,
            56 => Instr::ArrayU64Alloc,
            57 => Instr::ArrayU64Len,
            58 => Instr::ArrayU64Get,
            59 => Instr::ArrayU64Set,
            60 => Instr::ArrayU64Free,
            34 => Instr::U16FromWord,
            35 => Instr::U16ToWord,
            36 => Instr::U16FromBytes,
            37 => Instr::U16ToBytes,
            38 => Instr::U32FromWord,
            39 => Instr::U32ToWord,
            40 => Instr::U32FromBytes,
            41 => Instr::U32ToBytes,
            42 => Instr::U64FromWord,
            43 => Instr::U64ToWord,
            44 => Instr::U64FromBytes,
            45 => Instr::U64ToBytes,
            14 => Instr::Call(reader.u16()?),
            15 => Instr::Snapshot(read_code(reader, depth + 1)?),
            16 => Instr::Branch {
                then_code: read_code(reader, depth + 1)?,
                else_code: read_code(reader, depth + 1)?,
            },
            17 => Instr::Repeat {
                count: reader.u32()?,
                body: read_code(reader, depth + 1)?,
            },
            _ => {
                return Err(JudeccaError::new(
                    "E5001",
                    "unknown bytecode opcode",
                    None,
                ))
            }
        };
        code.push(instruction);
    }
    Ok(code)
}

pub fn serialize_bytecode(program: &BytecodeProgram) -> Result<Vec<u8>, JudeccaError> {
    program.validate()?;
    let mut writer = ByteWriter::new();
    writer.bytes.extend_from_slice(b"JBC0");
    writer.u16(BYTECODE_VERSION);
    writer.u8(program.word_width);
    writer.u8(0);
    writer.u64(program.digest);
    writer.u16(program.records.len() as u16);
    for record in &program.records {
        writer.string(&record.name);
        writer.u8(record.fields.len() as u8);
        for field in &record.fields {
            writer.string(&field.name);
            write_type(&mut writer, field.ty);
        }
    }
    writer.u32(program.functions.len() as u32);
    for function in &program.functions {
        writer.string(&function.name);
        write_types(&mut writer, &function.params);
        write_types(&mut writer, &function.returns);
        writer.u32(function.locals.len() as u32);
        for local in &function.locals {
            writer.string(local);
        }
        writer.u32(function.effects.0);
        writer.u8(u8::from(function.opens_snapshot));
        writer.u8(u8::from(function.dynamic));
        write_code(&mut writer, &function.code);
    }
    writer.u16(program.main_locals);
    write_code(&mut writer, &program.main);
    let checksum = fnv1a(&writer.bytes);
    writer.u64(checksum);
    Ok(writer.bytes)
}

pub fn deserialize_bytecode(bytes: &[u8]) -> Result<BytecodeProgram, JudeccaError> {
    if bytes.len() > 64 << 20 {
        return Err(JudeccaError::new(
            "E6001",
            "bytecode file is too large",
            None,
        ));
    }
    if bytes.len() < 8 {
        return Err(JudeccaError::new(
            "E5001",
            "missing bytecode checksum",
            None,
        ));
    }
    let payload_len = bytes.len() - 8;
    let payload = &bytes[..payload_len];
    let mut checksum_bytes = [0u8; 8];
    checksum_bytes.copy_from_slice(&bytes[payload_len..]);
    let expected_checksum = u64::from_le_bytes(checksum_bytes);
    if fnv1a(payload) != expected_checksum {
        return Err(JudeccaError::new(
            "E5001",
            "bytecode checksum mismatch",
            None,
        ));
    }
    let mut reader = ByteReader::new(payload);
    if reader.take(4)? != b"JBC0" {
        return Err(JudeccaError::new("E5001", "invalid JBC0 magic", None));
    }
    if reader.u16()? != BYTECODE_VERSION {
        return Err(JudeccaError::new(
            "E5001",
            "unsupported bytecode version",
            None,
        ));
    }
    let word_width = reader.u8()?;
    let _flags = reader.u8()?;
    let digest = reader.u64()?;
    let record_count = reader.u16()? as usize;
    if record_count > u16::MAX as usize {
        return Err(JudeccaError::new(
            "E6001",
            "record schema count exceeds bytecode limit",
            None,
        ));
    }
    let mut records = Vec::with_capacity(record_count);
    for _ in 0..record_count {
        let name = reader.string()?;
        let field_count = reader.u8()? as usize;
        if field_count == 0 || field_count > MAX_RECORD_FIELDS {
            return Err(JudeccaError::new(
                "E5001",
                "invalid record field count",
                None,
            ));
        }
        let mut fields = Vec::with_capacity(field_count);
        for _ in 0..field_count {
            fields.push(RecordField {
                name: reader.string()?,
                ty: read_type(&mut reader)?,
                span: Span::default(),
            });
        }
        records.push(RecordDecl {
            name,
            fields,
            span: Span::default(),
        });
    }
    let function_count = reader.u32()? as usize;
    if function_count > 4096 {
        return Err(JudeccaError::new(
            "E6001",
            "function count exceeds limit",
            None,
        ));
    }
    let mut functions = Vec::with_capacity(function_count);
    for _ in 0..function_count {
        let name = reader.string()?;
        let params = read_types(&mut reader)?;
        let returns = read_types(&mut reader)?;
        let local_count = reader.u32()? as usize;
        if local_count > 65536 {
            return Err(JudeccaError::new(
                "E6001",
                "local slot count exceeds limit",
                None,
            ));
        }
        let mut locals = Vec::with_capacity(local_count);
        for _ in 0..local_count {
            locals.push(reader.string()?);
        }
        let effects = Effects(reader.u32()?);
        let opens_snapshot = match reader.u8()? {
            0 => false,
            1 => true,
            _ => {
                return Err(JudeccaError::new(
                    "E5001",
                    "invalid opens_snapshot flag",
                    None,
                ))
            }
        };
        let dynamic = match reader.u8()? {
            0 => false,
            1 => true,
            _ => {
                return Err(JudeccaError::new(
                    "E5001",
                    "invalid dynamic flag",
                    None,
                ))
            }
        };
        let code = read_code(&mut reader, 0)?;
        functions.push(FunctionCode {
            name,
            params,
            returns,
            locals,
            code,
            effects,
            opens_snapshot,
            dynamic,
        });
    }
    let main_locals = reader.u16()?;
    let main = read_code(&mut reader, 0)?;
    if reader.pos != payload.len() {
        return Err(JudeccaError::new(
            "E5001",
            "trailing unknown data after bytecode",
            None,
        ));
    }
    let program = BytecodeProgram {
        word_width,
        records,
        functions,
        main,
        main_locals,
        digest,
    };
    program.validate()?;
    Ok(program)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TraceLevel {
    Off,
    Events,
    Full,
}

impl TraceLevel {
    fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Events => "events",
            Self::Full => "full",
        }
    }

    pub fn parse(value: &str) -> Result<Self, JudeccaError> {
        match value {
            "off" => Ok(Self::Off),
            "events" => Ok(Self::Events),
            "full" => Ok(Self::Full),
            _ => Err(JudeccaError::new(
                "E1001",
                format!("unsupported recording level {}", value),
                None,
            )),
        }
    }
}

#[derive(Clone, Debug)]
pub struct RunResult {
    pub output: Vec<Word>,
    pub state: Word,
    pub epoch: u64,
    pub steps: u64,
    pub fuel_budget: u64,
    pub events: Vec<String>,
    pub memory: RegionSnapshot,
    pub error: Option<JudeccaError>,
}

impl RunResult {
    pub fn is_success(&self) -> bool {
        self.error.is_none()
    }
}

/// Result of invoking a named JUDECCA function through the embedding VM.
///
/// Unlike the scalar convenience APIs, this preserves every typed return value
/// and the logical region snapshot. It is intentionally an execution result
/// rather than a host-side success/error `Result`: language traps are returned
/// in `error` together with the state and memory that existed at the trap.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FunctionRunResult {
    pub values: Vec<Value>,
    pub output: Vec<Word>,
    pub state: Word,
    pub epoch: u64,
    pub steps: u64,
    pub fuel_budget: u64,
    pub fuel_remaining: u64,
    pub events: Vec<String>,
    pub memory: RegionSnapshot,
    pub error: Option<JudeccaError>,
}

impl FunctionRunResult {
    pub fn is_success(&self) -> bool {
        self.error.is_none()
    }
}

/// Invoke a named function with arbitrary typed values and a logical memory
/// snapshot. This is the embedding boundary used by the self-hosting compiler
/// stages: host code supplies source bytes as a typed handle and receives the
/// typed IR/token handle plus the resulting logical memory snapshot.
///
/// The function's declared parameter and return types are checked by the same
/// VM frame verifier used for ordinary calls. Native execution has separate
/// scalar/memory lowering entry points; this generic API deliberately defines
/// the portable reference semantics first.
pub fn run_function_with_memory(
    program: &BytecodeProgram,
    name: &str,
    arguments: &[Value],
    state: Word,
    epoch: u64,
    fuel: u64,
    trace_level: TraceLevel,
    initial_memory: &RegionSnapshot,
) -> FunctionRunResult {
    let initial = || FunctionRunResult {
        values: Vec::new(),
        output: Vec::new(),
        state,
        epoch,
        steps: 0,
        fuel_budget: fuel,
        fuel_remaining: fuel,
        events: Vec::new(),
        memory: initial_memory.clone(),
        error: None,
    };

    if let Err(error) = program.validate() {
        let mut result = initial();
        result.error = Some(error);
        return result;
    }
    if initial_memory.region != RegionId(0) {
        let mut result = initial();
        result.error = Some(JudeccaError::new(
            "E5001",
            "invalid VM function memory region",
            None,
        ));
        return result;
    }
    let Some(function) = program
        .functions
        .iter()
        .find(|function| function.name == name)
    else {
        let mut result = initial();
        result.error = Some(JudeccaError::new(
            "E2002",
            format!("function not found: {name}"),
            None,
        ));
        return result;
    };
    let bytes = match RegionStore::from_snapshot(
        initial_memory.clone(),
        memory::DEFAULT_MAX_OBJECTS,
        MAX_LOGICAL_HEAP,
    ) {
        Ok(bytes) => bytes,
        Err(error) => {
            let mut result = initial();
            result.error = Some(error);
            return result;
        }
    };
    let mut vm = Vm::new(program.clone(), state, epoch, fuel, trace_level, bytes);
    let call = vm.call_function(function, arguments.to_vec());
    let (values, error) = match call {
        Ok(values) => (values, None),
        Err(error) => (Vec::new(), Some(error)),
    };
    FunctionRunResult {
        values,
        output: vm.output,
        state: vm.state,
        epoch: vm.epoch,
        steps: vm.steps,
        fuel_budget: vm.fuel_budget,
        fuel_remaining: vm.fuel,
        events: vm.events,
        memory: vm.bytes.snapshot(),
        error,
    }
}

pub fn run_function(
    program: &BytecodeProgram,
    name: &str,
    arguments: &[Value],
    state: Word,
    epoch: u64,
    fuel: u64,
    trace_level: TraceLevel,
) -> FunctionRunResult {
    run_function_with_memory(
        program,
        name,
        arguments,
        state,
        epoch,
        fuel,
        trace_level,
        &RegionSnapshot::empty(RegionId(0)),
    )
}

fn decode_fixed_width(bytes: &[u8], width: usize) -> Result<u64, JudeccaError> {
    if bytes.len() != width {
        return Err(JudeccaError::new(
            "E3001",
            format!("fixed-width integer requires exactly {} bytes", width),
            None,
        ));
    }
    let mut value = 0u64;
    for (index, byte) in bytes.iter().copied().enumerate() {
        value |= (byte as u64) << (index * 8);
    }
    Ok(value)
}

fn encode_fixed_width(value: u64, width: usize) -> Vec<u8> {
    (0..width)
        .map(|index| ((value >> (index * 8)) & 0xff) as u8)
        .collect()
}

fn typed_array_byte_len(length: Word, width: usize) -> Result<usize, JudeccaError> {
    (length as usize)
        .checked_mul(width)
        .ok_or_else(|| JudeccaError::new("E6001", "typed array byte length overflow", None))
}

fn typed_array_element_count(byte_len: usize, width: usize) -> Result<usize, JudeccaError> {
    if width == 0 || byte_len % width != 0 {
        return Err(JudeccaError::new(
            "E3101",
            "corrupted typed array payload width",
            None,
        ));
    }
    Ok(byte_len / width)
}

fn typed_array_range(
    index: Word,
    width: usize,
    byte_len: usize,
) -> Result<(usize, usize), JudeccaError> {
    let start = (index as usize)
        .checked_mul(width)
        .ok_or_else(|| JudeccaError::new("E3101", "typed array index overflow", None))?;
    let end = start
        .checked_add(width)
        .ok_or_else(|| JudeccaError::new("E3101", "typed array index overflow", None))?;
    if end > byte_len {
        return Err(JudeccaError::new(
            "E3101",
            "typed array index out of bounds",
            None,
        ));
    }
    Ok((start, end))
}

fn fixed_mask(width: u8) -> u64 {
    if width == 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    }
}

fn fixed_binary_value(width: u8, operator: &str, lhs: u64, rhs: u64) -> Result<u64, JudeccaError> {
    let mask = fixed_mask(width);
    let lhs = lhs & mask;
    let rhs = rhs & mask;
    let value = match operator {
        "+" => lhs.wrapping_add(rhs),
        "-" => lhs.wrapping_sub(rhs),
        "*" => lhs.wrapping_mul(rhs),
        "/" => {
            if rhs == 0 {
                return Err(JudeccaError::new(
                    "E3001",
                    "division by zero for fixed-width integer",
                    None,
                ));
            }
            lhs / rhs
        }
        "%" => {
            if rhs == 0 {
                return Err(JudeccaError::new(
                    "E3001",
                    "remainder by zero for fixed-width integer",
                    None,
                ));
            }
            lhs % rhs
        }
        "^" => lhs ^ rhs,
        "&" => lhs & rhs,
        "|" => lhs | rhs,
        "<<" => {
            if rhs >= width as u64 {
                return Err(JudeccaError::new("E3001", "fixed-width shift out of range", None));
            }
            lhs << (rhs as u32)
        }
        ">>" => {
            if rhs >= width as u64 {
                return Err(JudeccaError::new("E3001", "fixed-width shift out of range", None));
            }
            lhs >> (rhs as u32)
        }
        _ => {
            return Err(JudeccaError::new(
                "E9001",
                format!("unknown fixed binary opcode {}", operator),
                None,
            ))
        }
    };
    Ok(value & mask)
}

fn fixed_compare_value(operator: &str, lhs: u64, rhs: u64) -> Result<bool, JudeccaError> {
    match operator {
        "=" => Ok(lhs == rhs),
        "!=" => Ok(lhs != rhs),
        "<" => Ok(lhs < rhs),
        "<=" => Ok(lhs <= rhs),
        ">" => Ok(lhs > rhs),
        ">=" => Ok(lhs >= rhs),
        _ => Err(JudeccaError::new(
            "E9001",
            format!("unknown fixed compare opcode {}", operator),
            None,
        )),
    }
}

fn fixed_value(width: u8, value: u64) -> Result<Value, JudeccaError> {
    match width {
        16 => Ok(Value::U16(value as u16)),
        32 => Ok(Value::U32(value as u32)),
        64 => Ok(Value::U64(value)),
        _ => Err(JudeccaError::new(
            "E5001",
            "unsupported fixed width",
            None,
        )),
    }
}

fn rotate_left_word(value: Word, amount: Word) -> Word {
    let shift = amount & 7;
    if shift == 0 {
        value
    } else {
        value.rotate_left(shift as u32)
    }
}

fn state_op_value(variant: u8, lhs: Word, rhs: Word, state: Word) -> Result<Word, JudeccaError> {
    let value = match variant {
        0 => lhs.wrapping_add(rhs).wrapping_add(state),
        1 => lhs ^ rotate_left_word(rhs ^ state, state & 7),
        2 => lhs
            .wrapping_add(rhs)
            .wrapping_mul(state.wrapping_mul(2).wrapping_add(1)),
        3 => match state & 3 {
            0 => lhs.wrapping_add(rhs).wrapping_add(state),
            1 => lhs ^ rotate_left_word(rhs ^ state, state & 7),
            2 => lhs
                .wrapping_add(rhs)
                .wrapping_mul(state.wrapping_mul(2).wrapping_add(1)),
            3 => rotate_left_word(lhs.wrapping_add(rhs), state & 7) ^ state,
            _ => unreachable!(),
        },
        _ => {
            return Err(JudeccaError::new(
                "E9001",
                format!("unknown state opcode {}", variant),
                None,
            ))
        }
    };
    Ok(value)
}

struct Vm {
    program: BytecodeProgram,
    state: Word,
    epoch: u64,
    fuel: u64,
    fuel_budget: u64,
    poll_remaining: Option<u64>,
    output: Vec<Word>,
    steps: u64,
    trace_level: TraceLevel,
    events: Vec<String>,
    snapshot: Option<Word>,
    bytes: RegionStore<u8>,
}

enum VmControl {
    Code { code: Rc<[Instr]>, pc: usize },
    Repeat { body: Rc<[Instr]>, remaining: u32 },
    SnapshotEnd { commits: bool },
}

struct VmFrame {
    controls: Vec<VmControl>,
    stack: Vec<Value>,
    locals: Vec<Option<Value>>,
    return_types: Option<Vec<ValueType>>,
}

struct VmCall {
    function: FunctionCode,
    args: Vec<Value>,
}

impl VmFrame {
    fn main(code: &[Instr], local_count: usize) -> Self {
        Self {
            controls: vec![VmControl::Code {
                code: Rc::from(code.to_vec()),
                pc: 0,
            }],
            stack: Vec::new(),
            locals: vec![None; local_count],
            return_types: None,
        }
    }
}

impl Vm {
    fn new(
        program: BytecodeProgram,
        state: Word,
        epoch: u64,
        fuel: u64,
        trace_level: TraceLevel,
        bytes: RegionStore<u8>,
    ) -> Self {
        Self::new_with_poll(program, state, epoch, fuel, trace_level, bytes, None)
    }

    fn new_with_poll(
        program: BytecodeProgram,
        state: Word,
        epoch: u64,
        fuel: u64,
        trace_level: TraceLevel,
        bytes: RegionStore<u8>,
        poll_limit: Option<u64>,
    ) -> Self {
        Self {
            program,
            state,
            epoch,
            fuel,
            fuel_budget: fuel,
            poll_remaining: poll_limit,
            output: Vec::new(),
            steps: 0,
            trace_level,
            events: if trace_level == TraceLevel::Full {
                Vec::with_capacity(256)
            } else {
                Vec::new()
            },
            snapshot: None,
            bytes,
        }
    }

    fn runtime_error(&self, code: &str, message: impl Into<String>) -> JudeccaError {
        JudeccaError::new(code, message, None)
    }

    fn consume(&mut self, instruction: &Instr) -> Result<(), JudeccaError> {
        if let Some(remaining) = self.poll_remaining.as_mut() {
            if *remaining == 0 {
                return Err(self.runtime_error("E6001", "poll limit exceeded"));
            }
            *remaining -= 1;
        }
        if self.fuel == 0 {
            return Err(self.runtime_error("E6001", "fuel limit exceeded"));
        }
        self.fuel -= 1;
        self.steps = self.steps.saturating_add(1);
        if self.trace_level == TraceLevel::Full {
            self.events.push(format_vm_trace_event(
                self.steps,
                instruction_name(instruction),
                self.state,
                self.epoch,
            ));
            if self.events.len() > 5_000_000 {
                return Err(self.runtime_error("E6001", "full trace event limit exceeded"));
            }
        }
        Ok(())
    }

    fn advance(&mut self) -> Result<(), JudeccaError> {
        if self.epoch == u64::MAX {
            return Err(self.runtime_error(
                "E3001",
                "cannot commit context due to epoch overflow",
            ));
        }
        self.state = self.state.wrapping_mul(5).wrapping_add(1);
        self.epoch += 1;
        Ok(())
    }

    fn pop(&self, stack: &mut Vec<Value>) -> Result<Value, JudeccaError> {
        stack
            .pop()
            .ok_or_else(|| self.runtime_error("E2001", "value stack is empty"))
    }

    fn pop_word(&self, stack: &mut Vec<Value>) -> Result<Word, JudeccaError> {
        match self.pop(stack)? {
            Value::Word(value) => Ok(value),
            _ => Err(self.runtime_error("E2002", "expected word value")),
        }
    }

    fn pop_bool(&self, stack: &mut Vec<Value>) -> Result<bool, JudeccaError> {
        match self.pop(stack)? {
            Value::Bool(value) => Ok(value),
            _ => Err(self.runtime_error("E2002", "expected bool value")),
        }
    }

    fn pop_result(&self, stack: &mut Vec<Value>) -> Result<(bool, Word), JudeccaError> {
        match self.pop(stack)? {
            Value::Result { ok, value } => Ok((ok, value)),
            _ => Err(self.runtime_error("E2002", "expected result value")),
        }
    }

    fn pop_record(
        &self,
        stack: &mut Vec<Value>,
    ) -> Result<(u16, [Word; MAX_RECORD_FIELDS], u8), JudeccaError> {
        match self.pop(stack)? {
            Value::Record {
                schema,
                fields,
                len,
            } => Ok((schema, fields, len)),
            _ => Err(self.runtime_error("E2002", "expected record value")),
        }
    }

    fn pop_bytes(&self, stack: &mut Vec<Value>) -> Result<TypedHandle<u8>, JudeccaError> {
        match self.pop(stack)? {
            Value::Bytes(handle) => Ok(TypedHandle::from_raw(handle)),
            _ => Err(self.runtime_error("E2002", "expected bytes handle")),
        }
    }

    fn pop_utf8(&self, stack: &mut Vec<Value>) -> Result<TypedHandle<u8>, JudeccaError> {
        match self.pop(stack)? {
            Value::Utf8(handle) => Ok(TypedHandle::from_raw(handle)),
            _ => Err(self.runtime_error("E2002", "expected utf8 handle")),
        }
    }

    fn pop_array(&self, stack: &mut Vec<Value>) -> Result<TypedHandle<u8>, JudeccaError> {
        match self.pop(stack)? {
            Value::Array(handle) => Ok(TypedHandle::from_raw(handle)),
            _ => Err(self.runtime_error("E2002", "expected array handle")),
        }
    }

    fn pop_u16(&self, stack: &mut Vec<Value>) -> Result<u16, JudeccaError> {
        match self.pop(stack)? {
            Value::U16(value) => Ok(value),
            _ => Err(self.runtime_error("E2002", "expected u16 value")),
        }
    }

    fn pop_u32(&self, stack: &mut Vec<Value>) -> Result<u32, JudeccaError> {
        match self.pop(stack)? {
            Value::U32(value) => Ok(value),
            _ => Err(self.runtime_error("E2002", "expected u32 value")),
        }
    }

    fn pop_u64(&self, stack: &mut Vec<Value>) -> Result<u64, JudeccaError> {
        match self.pop(stack)? {
            Value::U64(value) => Ok(value),
            _ => Err(self.runtime_error("E2002", "expected u64 value")),
        }
    }

    fn pop_array_u16(&self, stack: &mut Vec<Value>) -> Result<TypedHandle<u8>, JudeccaError> {
        match self.pop(stack)? {
            Value::ArrayU16(handle) => Ok(TypedHandle::from_raw(handle)),
            _ => Err(self.runtime_error("E2002", "expected array_u16 handle")),
        }
    }

    fn pop_array_u32(&self, stack: &mut Vec<Value>) -> Result<TypedHandle<u8>, JudeccaError> {
        match self.pop(stack)? {
            Value::ArrayU32(handle) => Ok(TypedHandle::from_raw(handle)),
            _ => Err(self.runtime_error("E2002", "expected array_u32 handle")),
        }
    }

    fn pop_array_u64(&self, stack: &mut Vec<Value>) -> Result<TypedHandle<u8>, JudeccaError> {
        match self.pop(stack)? {
            Value::ArrayU64(handle) => Ok(TypedHandle::from_raw(handle)),
            _ => Err(self.runtime_error("E2002", "expected array_u64 handle")),
        }
    }

    fn pop_fixed(&self, stack: &mut Vec<Value>, width: u8) -> Result<u64, JudeccaError> {
        let value = self.pop(stack)?;
        match (width, value) {
            (16, Value::U16(value)) => Ok(value as u64),
            (32, Value::U32(value)) => Ok(value as u64),
            (64, Value::U64(value)) => Ok(value),
            (16 | 32 | 64, _) => {
                Err(self.runtime_error("E2002", format!("expected u{} value", width)))
            }
            _ => Err(self.runtime_error("E5001", "unsupported fixed width")),
        }
    }

    fn push(&self, stack: &mut Vec<Value>, value: Value) -> Result<(), JudeccaError> {
        if stack.len() >= MAX_STACK {
            return Err(self.runtime_error("E6001", "value stack limit exceeded"));
        }
        stack.push(value);
        Ok(())
    }

    fn execute_instruction(
        &mut self,
        instruction: &Instr,
        stack: &mut Vec<Value>,
        locals: &mut [Option<Value>],
        controls: &mut Vec<VmControl>,
    ) -> Result<Option<VmCall>, JudeccaError> {
        match instruction {
            Instr::PushWord(value) => self.push(stack, Value::Word(*value))?,
            Instr::PushU64(value) => self.push(stack, Value::U64(*value))?,
            Instr::HostCall { argc, .. } => {
                for _ in 0..*argc {
                    self.pop(stack)?;
                }
                let zero = if self.program.word_width == 64 {
                    Value::U64(0)
                } else {
                    Value::Word(0)
                };
                self.push(stack, zero)?;
            }
            Instr::PushBool(value) => self.push(stack, Value::Bool(*value))?,
            Instr::Load(slot) => {
                let value = locals
                    .get(*slot as usize)
                    .and_then(|value| value.clone())
                    .ok_or_else(|| {
                        self.runtime_error("E2002", "read uninitialized local variable")
                    })?;
                self.push(stack, value)?;
            }
            Instr::Store(slot) => {
                let value = self.pop(stack)?;
                let target = locals
                    .get_mut(*slot as usize)
                    .ok_or_else(|| self.runtime_error("E2002", "local slot does not exist"))?;
                *target = Some(value);
            }
            Instr::Binary(op) => {
                let rhs = self.pop_word(stack)?;
                let lhs = self.pop_word(stack)?;
                let value = match op.as_str() {
                    "+" => lhs.wrapping_add(rhs),
                    "-" => lhs.wrapping_sub(rhs),
                    "*" => lhs.wrapping_mul(rhs),
                    "/" => {
                        if rhs == 0 {
                            return Err(self.runtime_error("E3001", "division by zero"));
                        }
                        lhs / rhs
                    }
                    "%" => {
                        if rhs == 0 {
                            return Err(
                                self.runtime_error("E3001", "remainder by zero")
                            );
                        }
                        lhs % rhs
                    }
                    "^" => lhs ^ rhs,
                    "&" => lhs & rhs,
                    "|" => lhs | rhs,
                    "<<" => {
                        if rhs >= 8 {
                            return Err(self.runtime_error("E3001", "shift amount exceeds width"));
                        }
                        lhs << rhs
                    }
                    ">>" => {
                        if rhs >= 8 {
                            return Err(self.runtime_error("E3001", "shift amount exceeds width"));
                        }
                        lhs >> rhs
                    }
                    _ => {
                        return Err(
                            self.runtime_error("E9001", format!("unknown binary opcode {}", op))
                        )
                    }
                };
                self.push(stack, Value::Word(value))?;
            }
            Instr::Compare(op) => {
                let rhs = self.pop_word(stack)?;
                let lhs = self.pop_word(stack)?;
                let value = match op.as_str() {
                    "=" => lhs == rhs,
                    "!=" => lhs != rhs,
                    "<" => lhs < rhs,
                    "<=" => lhs <= rhs,
                    ">" => lhs > rhs,
                    ">=" => lhs >= rhs,
                    _ => {
                        return Err(
                            self.runtime_error("E9001", format!("unknown comparison opcode {}", op))
                        )
                    }
                };
                self.push(stack, Value::Bool(value))?;
            }
            Instr::FixedBinary { width, op } => {
                let rhs = self.pop_fixed(stack, *width)?;
                let lhs = self.pop_fixed(stack, *width)?;
                let value = fixed_binary_value(*width, op, lhs, rhs)?;
                self.push(stack, fixed_value(*width, value)?)?;
            }
            Instr::FixedCompare { width, op } => {
                let rhs = self.pop_fixed(stack, *width)?;
                let lhs = self.pop_fixed(stack, *width)?;
                let value = fixed_compare_value(op, lhs, rhs)?;
                self.push(stack, Value::Bool(value))?;
            }
            Instr::State | Instr::StateOp(_) => {
                let rhs = self.pop_word(stack)?;
                let lhs = self.pop_word(stack)?;
                let state = self.snapshot.unwrap_or(self.state);
                let variant = match instruction {
                    Instr::State => 0,
                    Instr::StateOp(variant) => *variant,
                    _ => unreachable!(),
                };
                let value = state_op_value(variant, lhs, rhs, state)?;
                self.push(stack, Value::Word(value))?;
                if self.snapshot.is_none() {
                    self.advance()?;
                }
            }
            Instr::Output => {
                let value = match self.pop(stack)? {
                    Value::Word(v) => v,
                    Value::U64(v) => v as u8,
                    _ => return Err(self.runtime_error("E2002", "expected word for output")),
                };
                if self.output.len() >= MAX_OUTPUT {
                    return Err(self.runtime_error("E6001", "logical output limit exceeded"));
                }
                self.output.push(value);
            }
            Instr::Dup => {
                let value = stack
                    .last()
                    .cloned()
                    .ok_or_else(|| self.runtime_error("E2001", "no value to dup"))?;
                self.push(stack, value)?;
            }
            Instr::Drop => {
                self.pop(stack)?;
            }
            Instr::Swap => {
                if stack.len() < 2 {
                    return Err(self.runtime_error("E2001", "swap requires two values"));
                }
                let len = stack.len();
                stack.swap(len - 1, len - 2);
            }
            Instr::BoolNot => {
                let value = self.pop_bool(stack)?;
                self.push(stack, Value::Bool(!value))?;
            }
            Instr::BoolAnd | Instr::BoolOr => {
                let rhs = self.pop_bool(stack)?;
                let lhs = self.pop_bool(stack)?;
                let value = if matches!(instruction, Instr::BoolAnd) {
                    lhs && rhs
                } else {
                    lhs || rhs
                };
                self.push(stack, Value::Bool(value))?;
            }
            Instr::ResultOk => {
                let value = self.pop_word(stack)?;
                self.push(stack, Value::Result { ok: true, value })?;
            }
            Instr::ResultErr => {
                let value = self.pop_word(stack)?;
                self.push(stack, Value::Result { ok: false, value })?;
            }
            Instr::ResultIsOk => {
                let (ok, _) = self.pop_result(stack)?;
                self.push(stack, Value::Bool(ok))?;
            }
            Instr::ResultUnwrap => {
                let (ok, value) = self.pop_result(stack)?;
                if !ok {
                    return Err(self.runtime_error("E3001", "cannot unwrap err result"));
                }
                self.push(stack, Value::Word(value))?;
            }
            Instr::ResultUnwrapOr => {
                let fallback = self.pop_word(stack)?;
                let (ok, value) = self.pop_result(stack)?;
                self.push(stack, Value::Word(if ok { value } else { fallback }))?;
            }
            Instr::ResultError => {
                let (ok, value) = self.pop_result(stack)?;
                if ok {
                    return Err(self.runtime_error("E3001", "requested error on ok result"));
                }
                self.push(stack, Value::Word(value))?;
            }
            Instr::RecordMake => {
                let second = self.pop_word(stack)?;
                let first = self.pop_word(stack)?;
                self.push(stack, record_value(0, &[first, second]))?;
            }
            Instr::RecordFirst => {
                let (_schema, fields, len) = self.pop_record(stack)?;
                if len < 2 {
                    return Err(self.runtime_error("E2002", "expected record value with at least two fields"));
                }
                let first = fields[0];
                self.push(stack, Value::Word(first))?;
            }
            Instr::RecordSecond => {
                let (_schema, fields, len) = self.pop_record(stack)?;
                if len < 2 {
                    return Err(self.runtime_error("E2002", "expected record value with at least two fields"));
                }
                let second = fields[1];
                self.push(stack, Value::Word(second))?;
            }
            Instr::RecordGet => {
                let index = self.pop_word(stack)? as usize;
                let (_schema, fields, len) = self.pop_record(stack)?;
                if index >= len as usize {
                    return Err(
                        self.runtime_error("E3001", "record field index out of bounds")
                    );
                }
                self.push(stack, Value::Word(fields[index]))?;
            }
            Instr::RecordWithFirst => {
                let first = self.pop_word(stack)?;
                let (schema, mut fields, len) = self.pop_record(stack)?;
                if len < 2 {
                    return Err(self.runtime_error("E2002", "expected record value with at least two fields"));
                }
                fields[0] = first;
                self.push(
                    stack,
                    Value::Record {
                        schema,
                        fields,
                        len,
                    },
                )?;
            }
            Instr::RecordWithSecond => {
                let second = self.pop_word(stack)?;
                let (schema, mut fields, len) = self.pop_record(stack)?;
                if len < 2 {
                    return Err(self.runtime_error("E2002", "expected record value with at least two fields"));
                }
                fields[1] = second;
                self.push(
                    stack,
                    Value::Record {
                        schema,
                        fields,
                        len,
                    },
                )?;
            }
            Instr::RecordMakeNamed {
                schema,
                field_count,
            } => {
                if *field_count == 0 || *field_count as usize > MAX_RECORD_FIELDS {
                    return Err(self.runtime_error("E5001", "invalid record field count"));
                }
                let mut fields = [0; MAX_RECORD_FIELDS];
                for field in (0..*field_count as usize).rev() {
                    fields[field] = self.pop_word(stack)?;
                }
                self.push(
                    stack,
                    Value::Record {
                        schema: *schema,
                        fields,
                        len: *field_count,
                    },
                )?;
            }
            Instr::RecordGetNamed { schema, field } => {
                let (actual_schema, fields, len) = self.pop_record(stack)?;
                if actual_schema != *schema || *field >= len {
                    return Err(
                        self.runtime_error("E2002", "record schema/field mismatch")
                    );
                }
                self.push(stack, Value::Word(fields[*field as usize]))?;
            }
            Instr::RecordWithNamed { schema, field } => {
                let value = self.pop_word(stack)?;
                let (actual_schema, mut fields, len) = self.pop_record(stack)?;
                if actual_schema != *schema || *field >= len {
                    return Err(
                        self.runtime_error("E2002", "record schema/field mismatch")
                    );
                }
                fields[*field as usize] = value;
                self.push(
                    stack,
                    Value::Record {
                        schema: *schema,
                        fields,
                        len,
                    },
                )?;
            }
            Instr::BytesAlloc => {
                let length = self.pop_word(stack)?;
                let handle = self.bytes.alloc(vec![0; length as usize])?;
                self.push(stack, Value::Bytes(handle.raw()))?;
            }
            Instr::BytesAllocU16 => {
                let length = self.pop_u16(stack)?;
                let handle = self.bytes.alloc(vec![0; length as usize])?;
                self.push(stack, Value::Bytes(handle.raw()))?;
            }
            Instr::BytesLen => {
                let handle = self.pop_bytes(stack)?;
                let length = self.bytes.len(handle)?;
                if length > Word::MAX as usize {
                    return Err(self.runtime_error("E6001", "bytes length exceeds word range"));
                }
                self.push(stack, Value::Word(length as Word))?;
            }
            Instr::BytesGet => {
                let index = self.pop_word(stack)?;
                let handle = self.pop_bytes(stack)?;
                let value = *self.bytes.get(handle, index as usize)?;
                self.push(stack, Value::Word(value))?;
            }
            Instr::BytesLenU16 => {
                let handle = self.pop_bytes(stack)?;
                let length = self.bytes.len(handle)?;
                let length = u16::try_from(length).map_err(|_| {
                    self.runtime_error("E6001", "bytes length exceeds u16 range")
                })?;
                self.push(stack, Value::U16(length))?;
            }
            Instr::BytesGetU16 => {
                let index = self.pop_u16(stack)?;
                let handle = self.pop_bytes(stack)?;
                let value = *self.bytes.get(handle, index as usize)?;
                self.push(stack, Value::Word(value))?;
            }
            Instr::BytesSet => {
                let value = self.pop_word(stack)?;
                let index = self.pop_word(stack)?;
                let handle = self.pop_bytes(stack)?;
                *self.bytes.get_mut(handle, index as usize)? = value;
            }
            Instr::BytesSetU16 => {
                let value = self.pop_word(stack)?;
                let index = self.pop_u16(stack)?;
                let handle = self.pop_bytes(stack)?;
                *self.bytes.get_mut(handle, index as usize)? = value;
            }
            Instr::BytesFree => {
                let handle = self.pop_bytes(stack)?;
                self.bytes.free(handle)?;
            }
            Instr::Utf8Valid => {
                let handle = self.pop_bytes(stack)?;
                let valid = std::str::from_utf8(self.bytes.as_slice(handle)?).is_ok();
                self.push(stack, Value::Bool(valid))?;
            }
            Instr::Utf8FromBytes => {
                let handle = self.pop_bytes(stack)?;
                let payload = self.bytes.as_slice(handle)?.to_vec();
                if std::str::from_utf8(&payload).is_err() {
                    return Err(self.runtime_error("E3001", "invalid UTF-8 byte sequence"));
                }
                let text = self.bytes.alloc(payload)?;
                self.push(stack, Value::Utf8(text.raw()))?;
            }
            Instr::Utf8Len => {
                let handle = self.pop_utf8(stack)?;
                let payload = self.bytes.as_slice(handle)?;
                let text = std::str::from_utf8(payload).map_err(|_| {
                    self.runtime_error("E3001", "corrupted UTF-8 handle payload")
                })?;
                let count = text.chars().count();
                if count > Word::MAX as usize {
                    return Err(
                        self.runtime_error("E6001", "UTF-8 scalar count exceeds word range")
                    );
                }
                self.push(stack, Value::Word(count as Word))?;
            }
            Instr::Utf8ByteLen => {
                let handle = self.pop_utf8(stack)?;
                let payload = self.bytes.as_slice(handle)?;
                if std::str::from_utf8(payload).is_err() {
                    return Err(
                        self.runtime_error("E3001", "corrupted UTF-8 handle payload")
                    );
                }
                if payload.len() > Word::MAX as usize {
                    return Err(
                        self.runtime_error("E6001", "UTF-8 byte length exceeds word range")
                    );
                }
                self.push(stack, Value::Word(payload.len() as Word))?;
            }
            Instr::Utf8ToBytes => {
                let handle = self.pop_utf8(stack)?;
                let payload = self.bytes.as_slice(handle)?.to_vec();
                if std::str::from_utf8(&payload).is_err() {
                    return Err(
                        self.runtime_error("E3001", "corrupted UTF-8 handle payload")
                    );
                }
                let bytes = self.bytes.alloc(payload)?;
                self.push(stack, Value::Bytes(bytes.raw()))?;
            }
            Instr::Utf8Free => {
                let handle = self.pop_utf8(stack)?;
                self.bytes.free(handle)?;
            }
            Instr::ArrayAlloc => {
                let length = self.pop_word(stack)?;
                let handle = self.bytes.alloc(vec![0; length as usize])?;
                self.push(stack, Value::Array(handle.raw()))?;
            }
            Instr::ArrayLen => {
                let handle = self.pop_array(stack)?;
                let length = self.bytes.len(handle)?;
                if length > Word::MAX as usize {
                    return Err(self.runtime_error("E6001", "array length exceeds word range"));
                }
                self.push(stack, Value::Word(length as Word))?;
            }
            Instr::ArrayGet => {
                let index = self.pop_word(stack)?;
                let handle = self.pop_array(stack)?;
                let value = *self.bytes.get(handle, index as usize)?;
                self.push(stack, Value::Word(value))?;
            }
            Instr::ArraySet => {
                let value = self.pop_word(stack)?;
                let index = self.pop_word(stack)?;
                let handle = self.pop_array(stack)?;
                *self.bytes.get_mut(handle, index as usize)? = value;
            }
            Instr::ArrayFree => {
                let handle = self.pop_array(stack)?;
                self.bytes.free(handle)?;
            }
            Instr::ArrayU16Alloc => {
                let length = self.pop_word(stack)?;
                let byte_len = typed_array_byte_len(length, 2)?;
                let handle = self.bytes.alloc(vec![0; byte_len])?;
                self.push(stack, Value::ArrayU16(handle.raw()))?;
            }
            Instr::ArrayU16Len => {
                let handle = self.pop_array_u16(stack)?;
                let byte_len = self.bytes.len(handle)?;
                let length = typed_array_element_count(byte_len, 2)?;
                if length > Word::MAX as usize {
                    return Err(
                        self.runtime_error("E6001", "array_u16 length exceeds word range")
                    );
                }
                self.push(stack, Value::Word(length as Word))?;
            }
            Instr::ArrayU16Get => {
                let index = self.pop_word(stack)?;
                let handle = self.pop_array_u16(stack)?;
                let payload = self.bytes.as_slice(handle)?;
                let (start, end) = typed_array_range(index, 2, payload.len())?;
                let value = decode_fixed_width(&payload[start..end], 2)?;
                self.push(stack, Value::U16(value as u16))?;
            }
            Instr::ArrayU16Set => {
                let value = self.pop_u16(stack)?;
                let index = self.pop_word(stack)?;
                let handle = self.pop_array_u16(stack)?;
                let payload = self.bytes.as_mut_slice(handle)?;
                let (start, end) = typed_array_range(index, 2, payload.len())?;
                payload[start..end].copy_from_slice(&encode_fixed_width(value as u64, 2));
            }
            Instr::ArrayU16Free => {
                let handle = self.pop_array_u16(stack)?;
                self.bytes.free(handle)?;
            }
            Instr::ArrayU32Alloc => {
                let length = self.pop_word(stack)?;
                let byte_len = typed_array_byte_len(length, 4)?;
                let handle = self.bytes.alloc(vec![0; byte_len])?;
                self.push(stack, Value::ArrayU32(handle.raw()))?;
            }
            Instr::ArrayU32Len => {
                let handle = self.pop_array_u32(stack)?;
                let byte_len = self.bytes.len(handle)?;
                let length = typed_array_element_count(byte_len, 4)?;
                if length > Word::MAX as usize {
                    return Err(
                        self.runtime_error("E6001", "array_u32 length exceeds word range")
                    );
                }
                self.push(stack, Value::Word(length as Word))?;
            }
            Instr::ArrayU32Get => {
                let index = self.pop_word(stack)?;
                let handle = self.pop_array_u32(stack)?;
                let payload = self.bytes.as_slice(handle)?;
                let (start, end) = typed_array_range(index, 4, payload.len())?;
                let value = decode_fixed_width(&payload[start..end], 4)?;
                self.push(stack, Value::U32(value as u32))?;
            }
            Instr::ArrayU32Set => {
                let value = self.pop_u32(stack)?;
                let index = self.pop_word(stack)?;
                let handle = self.pop_array_u32(stack)?;
                let payload = self.bytes.as_mut_slice(handle)?;
                let (start, end) = typed_array_range(index, 4, payload.len())?;
                payload[start..end].copy_from_slice(&encode_fixed_width(value as u64, 4));
            }
            Instr::ArrayU32Free => {
                let handle = self.pop_array_u32(stack)?;
                self.bytes.free(handle)?;
            }
            Instr::ArrayU64Alloc => {
                let length = self.pop_word(stack)?;
                let byte_len = typed_array_byte_len(length, 8)?;
                let handle = self.bytes.alloc(vec![0; byte_len])?;
                self.push(stack, Value::ArrayU64(handle.raw()))?;
            }
            Instr::ArrayU64Len => {
                let handle = self.pop_array_u64(stack)?;
                let byte_len = self.bytes.len(handle)?;
                let length = typed_array_element_count(byte_len, 8)?;
                if length > Word::MAX as usize {
                    return Err(
                        self.runtime_error("E6001", "array_u64 length exceeds word range")
                    );
                }
                self.push(stack, Value::Word(length as Word))?;
            }
            Instr::ArrayU64Get => {
                let index = self.pop_word(stack)?;
                let handle = self.pop_array_u64(stack)?;
                let payload = self.bytes.as_slice(handle)?;
                let (start, end) = typed_array_range(index, 8, payload.len())?;
                let value = decode_fixed_width(&payload[start..end], 8)?;
                self.push(stack, Value::U64(value))?;
            }
            Instr::ArrayU64Set => {
                let value = self.pop_u64(stack)?;
                let index = self.pop_word(stack)?;
                let handle = self.pop_array_u64(stack)?;
                let payload = self.bytes.as_mut_slice(handle)?;
                let (start, end) = typed_array_range(index, 8, payload.len())?;
                payload[start..end].copy_from_slice(&encode_fixed_width(value, 8));
            }
            Instr::ArrayU64Free => {
                let handle = self.pop_array_u64(stack)?;
                self.bytes.free(handle)?;
            }
            Instr::U16FromWord => {
                let value = self.pop_word(stack)?;
                self.push(stack, Value::U16(value as u16))?;
            }
            Instr::U16ToWord => {
                let value = self.pop_u16(stack)?;
                if value > Word::MAX as u16 {
                    return Err(
                        self.runtime_error("E3001", "u16 value out of range when narrowing to word")
                    );
                }
                self.push(stack, Value::Word(value as Word))?;
            }
            Instr::U16FromBytes => {
                let handle = self.pop_bytes(stack)?;
                let value = decode_fixed_width(self.bytes.as_slice(handle)?, 2)?;
                self.push(stack, Value::U16(value as u16))?;
            }
            Instr::U16ToBytes => {
                let value = self.pop_u16(stack)?;
                let handle = self.bytes.alloc(encode_fixed_width(value as u64, 2))?;
                self.push(stack, Value::Bytes(handle.raw()))?;
            }
            Instr::U32FromWord => {
                let value = self.pop_word(stack)?;
                self.push(stack, Value::U32(value as u32))?;
            }
            Instr::U32ToWord => {
                let value = self.pop_u32(stack)?;
                if value > Word::MAX as u32 {
                    return Err(
                        self.runtime_error("E3001", "u32 value out of range when narrowing to word")
                    );
                }
                self.push(stack, Value::Word(value as Word))?;
            }
            Instr::U32FromBytes => {
                let handle = self.pop_bytes(stack)?;
                let value = decode_fixed_width(self.bytes.as_slice(handle)?, 4)?;
                self.push(stack, Value::U32(value as u32))?;
            }
            Instr::U32ToBytes => {
                let value = self.pop_u32(stack)?;
                let handle = self.bytes.alloc(encode_fixed_width(value as u64, 4))?;
                self.push(stack, Value::Bytes(handle.raw()))?;
            }
            Instr::U64FromWord => {
                let value = self.pop_word(stack)?;
                self.push(stack, Value::U64(value as u64))?;
            }
            Instr::U64ToWord => {
                let value = self.pop_u64(stack)?;
                if value > Word::MAX as u64 {
                    return Err(
                        self.runtime_error("E3001", "u64 value out of range when narrowing to word")
                    );
                }
                self.push(stack, Value::Word(value as Word))?;
            }
            Instr::U64FromBytes => {
                let handle = self.pop_bytes(stack)?;
                let value = decode_fixed_width(self.bytes.as_slice(handle)?, 8)?;
                self.push(stack, Value::U64(value))?;
            }
            Instr::U64ToBytes => {
                let value = self.pop_u64(stack)?;
                let handle = self.bytes.alloc(encode_fixed_width(value, 8))?;
                self.push(stack, Value::Bytes(handle.raw()))?;
            }
            Instr::Call(index) => {
                let function = self
                    .program
                    .functions
                    .get(*index as usize)
                    .cloned()
                    .ok_or_else(|| {
                        self.runtime_error("E5001", "function index does not exist")
                    })?;
                let mut args = Vec::new();
                for _ in &function.params {
                    args.push(self.pop(stack)?);
                }
                args.reverse();
                return Ok(Some(VmCall { function, args }));
            }
            Instr::Snapshot(body) => {
                let commits = self.snapshot.is_none();
                if commits {
                    self.snapshot = Some(self.state);
                }
                controls.push(VmControl::SnapshotEnd { commits });
                controls.push(VmControl::Code {
                    code: Rc::from(body.to_vec()),
                    pc: 0,
                });
            }
            Instr::Branch {
                then_code,
                else_code,
            } => {
                let condition = self.pop_bool(stack)?;
                let code = if condition { then_code } else { else_code };
                controls.push(VmControl::Code {
                    code: Rc::from(code.to_vec()),
                    pc: 0,
                });
            }
            Instr::Repeat { count, body } => {
                if *count != 0 {
                    controls.push(VmControl::Repeat {
                        body: Rc::from(body.to_vec()),
                        remaining: *count,
                    });
                }
            }
        }
        Ok(None)
    }

    fn next_instruction(&mut self, frame: &mut VmFrame) -> Result<Option<Instr>, JudeccaError> {
        enum ControlAction {
            Pop,
            Instruction(Instr),
            PushCode(Rc<[Instr]>),
            FinishSnapshot(bool),
        }

        loop {
            let action = {
                let Some(control) = frame.controls.last_mut() else {
                    return Ok(None);
                };
                match control {
                    VmControl::Code { code, pc } => {
                        if *pc >= code.len() {
                            ControlAction::Pop
                        } else {
                            let instruction = code[*pc].clone();
                            *pc += 1;
                            ControlAction::Instruction(instruction)
                        }
                    }
                    VmControl::Repeat { body, remaining } => {
                        if *remaining == 0 {
                            ControlAction::Pop
                        } else {
                            *remaining -= 1;
                            ControlAction::PushCode(body.clone())
                        }
                    }
                    VmControl::SnapshotEnd { commits } => ControlAction::FinishSnapshot(*commits),
                }
            };

            match action {
                ControlAction::Pop => {
                    frame.controls.pop();
                }
                ControlAction::Instruction(instruction) => return Ok(Some(instruction)),
                ControlAction::PushCode(code) => {
                    frame.controls.push(VmControl::Code { code, pc: 0 });
                }
                ControlAction::FinishSnapshot(commits) => {
                    frame.controls.pop();
                    if commits {
                        self.snapshot = None;
                        self.advance()?;
                    }
                }
            }
        }
    }

    fn frame_for_function(
        &self,
        function: &FunctionCode,
        args: Vec<Value>,
    ) -> Result<VmFrame, JudeccaError> {
        if args.len() != function.params.len() {
            return Err(self.runtime_error("E2002", "function argument count mismatch"));
        }
        let mut locals = vec![None; function.locals.len()];
        for (index, value) in args.into_iter().enumerate() {
            if !types_compatible(function.params[index], value.ty()) {
                return Err(self.runtime_error("E2002", "function argument type mismatch"));
            }
            locals[index] = Some(value);
        }
        Ok(VmFrame {
            controls: vec![VmControl::Code {
                code: Rc::from(function.code.to_vec()),
                pc: 0,
            }],
            stack: Vec::new(),
            locals,
            return_types: Some(function.returns.clone()),
        })
    }

    fn finish_frame(&self, frame: VmFrame) -> Result<Vec<Value>, JudeccaError> {
        let VmFrame {
            stack,
            return_types,
            ..
        } = frame;
        let Some(return_types) = return_types else {
            return Ok(stack);
        };
        if stack.len() != return_types.len() {
            return Err(self.runtime_error("E2001", "function return stack count mismatch"));
        }
        for (value, ty) in stack.iter().zip(&return_types) {
            if !types_compatible(*ty, value.ty()) {
                return Err(self.runtime_error("E2002", "function return type mismatch"));
            }
        }
        Ok(stack)
    }

    fn execute_frames(&mut self, mut frames: Vec<VmFrame>) -> Result<Vec<Value>, JudeccaError> {
        loop {
            let instruction = {
                let frame = frames
                    .last_mut()
                    .ok_or_else(|| self.runtime_error("E5001", "execution frame stack is empty"))?;
                match self.next_instruction(frame) {
                    Ok(instruction) => instruction,
                    Err(error) => {
                        self.snapshot = None;
                        return Err(error);
                    }
                }
            };

            let Some(instruction) = instruction else {
                let frame = frames
                    .pop()
                    .ok_or_else(|| self.runtime_error("E5001", "execution frame stack is empty"))?;
                let returns = match self.finish_frame(frame) {
                    Ok(returns) => returns,
                    Err(error) => {
                        self.snapshot = None;
                        return Err(error);
                    }
                };
                if let Some(caller) = frames.last_mut() {
                    for value in returns {
                        if let Err(error) = self.push(&mut caller.stack, value) {
                            self.snapshot = None;
                            return Err(error);
                        }
                    }
                    continue;
                }
                return Ok(returns);
            };

            if let Err(error) = self.consume(&instruction) {
                self.snapshot = None;
                return Err(error);
            }

            let call = {
                let frame = frames
                    .last_mut()
                    .ok_or_else(|| self.runtime_error("E5001", "execution frame stack is empty"))?;
                match self.execute_instruction(
                    &instruction,
                    &mut frame.stack,
                    &mut frame.locals,
                    &mut frame.controls,
                ) {
                    Ok(call) => call,
                    Err(error) => {
                        self.snapshot = None;
                        return Err(error);
                    }
                }
            };

            let Some(call) = call else {
                continue;
            };
            if frames.len() > MAX_CALL_DEPTH {
                self.snapshot = None;
                return Err(self.runtime_error("E6001", "call depth limit exceeded"));
            }
            let child = match self.frame_for_function(&call.function, call.args) {
                Ok(child) => child,
                Err(error) => {
                    self.snapshot = None;
                    return Err(error);
                }
            };
            frames.push(child);
        }
    }

    fn call_function(
        &mut self,
        function: &FunctionCode,
        args: Vec<Value>,
    ) -> Result<Vec<Value>, JudeccaError> {
        let frame = self.frame_for_function(function, args)?;
        self.execute_frames(vec![frame])
    }

    fn run(mut self) -> RunResult {
        let main = VmFrame::main(&self.program.main, self.program.main_locals as usize);
        let error = match self.execute_frames(vec![main]) {
            Ok(stack) if stack.is_empty() => None,
            Ok(_) => Some(self.runtime_error("E2001", "top-level stack is not empty")),
            Err(error) => Some(error),
        };
        RunResult {
            output: self.output,
            state: self.state,
            epoch: self.epoch,
            steps: self.steps,
            fuel_budget: self.fuel_budget,
            events: self.events,
            memory: self.bytes.snapshot(),
            error,
        }
    }
}

fn instruction_name(instruction: &Instr) -> &'static str {
    match instruction {
        Instr::PushWord(_) => "push_word",
        Instr::PushU64(_) => "push_u64",
        Instr::HostCall { .. } => "hostcall",
        Instr::PushBool(_) => "push_bool",
        Instr::Load(_) => "load",
        Instr::Store(_) => "store",
        Instr::Binary(_) => "binary",
        Instr::Compare(_) => "compare",
        Instr::FixedBinary { .. } => "fixed_binary",
        Instr::FixedCompare { .. } => "fixed_compare",
        Instr::State => "state",
        Instr::StateOp(_) => "state_op",
        Instr::Output => "output",
        Instr::Dup => "dup",
        Instr::Drop => "drop",
        Instr::Swap => "swap",
        Instr::BoolNot => "not",
        Instr::BoolAnd => "and",
        Instr::BoolOr => "or",
        Instr::BytesAlloc => "bytes_new",
        Instr::BytesLen => "bytes_len",
        Instr::BytesGet => "bytes_get",
        Instr::BytesSet => "bytes_set",
        Instr::BytesAllocU16 => "bytes_new_u16",
        Instr::BytesLenU16 => "bytes_len_u16",
        Instr::BytesGetU16 => "bytes_get_u16",
        Instr::BytesSetU16 => "bytes_set_u16",
        Instr::BytesFree => "bytes_free",
        Instr::Utf8Valid => "utf8_valid",
        Instr::Utf8FromBytes => "utf8_from_bytes",
        Instr::Utf8Len => "utf8_len",
        Instr::Utf8ByteLen => "utf8_byte_len",
        Instr::Utf8ToBytes => "utf8_to_bytes",
        Instr::Utf8Free => "utf8_free",
        Instr::ArrayAlloc => "array_new",
        Instr::ArrayLen => "array_len",
        Instr::ArrayGet => "array_get",
        Instr::ArraySet => "array_set",
        Instr::ArrayFree => "array_free",
        Instr::ArrayU16Alloc => "array_u16_new",
        Instr::ArrayU16Len => "array_u16_len",
        Instr::ArrayU16Get => "array_u16_get",
        Instr::ArrayU16Set => "array_u16_set",
        Instr::ArrayU16Free => "array_u16_free",
        Instr::ArrayU32Alloc => "array_u32_new",
        Instr::ArrayU32Len => "array_u32_len",
        Instr::ArrayU32Get => "array_u32_get",
        Instr::ArrayU32Set => "array_u32_set",
        Instr::ArrayU32Free => "array_u32_free",
        Instr::ArrayU64Alloc => "array_u64_new",
        Instr::ArrayU64Len => "array_u64_len",
        Instr::ArrayU64Get => "array_u64_get",
        Instr::ArrayU64Set => "array_u64_set",
        Instr::ArrayU64Free => "array_u64_free",
        Instr::ResultOk => "result_ok",
        Instr::ResultErr => "result_err",
        Instr::ResultIsOk => "result_is_ok",
        Instr::ResultUnwrap => "result_unwrap",
        Instr::ResultUnwrapOr => "result_unwrap_or",
        Instr::ResultError => "result_error",
        Instr::RecordMake => "record_make",
        Instr::RecordFirst => "record_first",
        Instr::RecordSecond => "record_second",
        Instr::RecordGet => "record_get",
        Instr::RecordWithFirst => "record_with_first",
        Instr::RecordWithSecond => "record_with_second",
        Instr::RecordMakeNamed { .. } => "record_make_named",
        Instr::RecordGetNamed { .. } => "record_get_named",
        Instr::RecordWithNamed { .. } => "record_with_named",
        Instr::U16FromWord => "u16_from_word",
        Instr::U16ToWord => "u16_to_word",
        Instr::U16FromBytes => "u16_from_bytes",
        Instr::U16ToBytes => "u16_to_bytes",
        Instr::U32FromWord => "u32_from_word",
        Instr::U32ToWord => "u32_to_word",
        Instr::U32FromBytes => "u32_from_bytes",
        Instr::U32ToBytes => "u32_to_bytes",
        Instr::U64FromWord => "u64_from_word",
        Instr::U64ToWord => "u64_to_word",
        Instr::U64FromBytes => "u64_from_bytes",
        Instr::U64ToBytes => "u64_to_bytes",
        Instr::Call(_) => "call",
        Instr::Snapshot(_) => "snapshot",
        Instr::Branch { .. } => "branch",
        Instr::Repeat { .. } => "repeat",
    }
}

pub fn run_bytecode(
    program: &BytecodeProgram,
    state: Word,
    epoch: u64,
    fuel: u64,
    trace_level: TraceLevel,
) -> RunResult {
    let empty = RegionSnapshot::empty(RegionId(0));
    run_bytecode_with_memory(program, state, epoch, fuel, trace_level, &empty)
}

pub fn run_bytecode_with_memory(
    program: &BytecodeProgram,
    state: Word,
    epoch: u64,
    fuel: u64,
    trace_level: TraceLevel,
    initial_memory: &RegionSnapshot,
) -> RunResult {
    run_bytecode_with_memory_profile(
        program,
        state,
        epoch,
        fuel,
        trace_level,
        initial_memory,
        None,
    )
}

/// Execute bytecode with a deterministic instruction-boundary poll budget.
/// Poll and fuel are independent limits; callers should normally select one.
pub fn run_bytecode_with_memory_and_poll(
    program: &BytecodeProgram,
    state: Word,
    epoch: u64,
    fuel: u64,
    trace_level: TraceLevel,
    initial_memory: &RegionSnapshot,
    poll_limit: u64,
) -> RunResult {
    run_bytecode_with_memory_profile(
        program,
        state,
        epoch,
        fuel,
        trace_level,
        initial_memory,
        Some(poll_limit),
    )
}

fn run_bytecode_with_memory_profile(
    program: &BytecodeProgram,
    state: Word,
    epoch: u64,
    fuel: u64,
    trace_level: TraceLevel,
    initial_memory: &RegionSnapshot,
    poll_limit: Option<u64>,
) -> RunResult {
    if let Err(error) = program.validate() {
        return RunResult {
            output: vec![],
            state,
            epoch,
            steps: 0,
            fuel_budget: fuel,
            events: vec![],
            memory: initial_memory.clone(),
            error: Some(error),
        };
    }
    if initial_memory.region != RegionId(0) {
        return RunResult {
            output: vec![],
            state,
            epoch,
            steps: 0,
            fuel_budget: fuel,
            events: vec![],
            memory: initial_memory.clone(),
            error: Some(JudeccaError::new(
                "E5001",
                "invalid VM bytes region",
                None,
            )),
        };
    }
    let bytes = match RegionStore::from_snapshot(
        initial_memory.clone(),
        memory::DEFAULT_MAX_OBJECTS,
        MAX_LOGICAL_HEAP,
    ) {
        Ok(bytes) => bytes,
        Err(error) => {
            return RunResult {
                output: vec![],
                state,
                epoch,
                steps: 0,
                fuel_budget: fuel,
                events: vec![],
                memory: initial_memory.clone(),
                error: Some(error),
            }
        }
    };
    Vm::new_with_poll(
        program.clone(),
        state,
        epoch,
        fuel,
        trace_level,
        bytes,
        poll_limit,
    )
    .run()
}

const TWO_DIGITS_LUT: &[u8; 200] = b"\
0001020304050607080910111213141516171819\
2021222324252627282930313233343536373839\
4041424344454647484950515253545556575859\
6061626364656667686970717273747576777879\
8081828384858687888990919293949596979899";

#[inline]
fn push_u64_ascii(out: &mut Vec<u8>, mut value: u64) {
    if value < 10 {
        out.push(b'0' + value as u8);
        return;
    }
    if value < 100 {
        let idx = (value as usize) * 2;
        out.extend_from_slice(&TWO_DIGITS_LUT[idx..idx + 2]);
        return;
    }
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    while value >= 100 {
        let rem = (value % 100) as usize * 2;
        value /= 100;
        i -= 2;
        buf[i] = TWO_DIGITS_LUT[rem];
        buf[i + 1] = TWO_DIGITS_LUT[rem + 1];
    }
    if value < 10 {
        i -= 1;
        buf[i] = b'0' + value as u8;
    } else {
        let idx = (value as usize) * 2;
        i -= 2;
        buf[i] = TWO_DIGITS_LUT[idx];
        buf[i + 1] = TWO_DIGITS_LUT[idx + 1];
    }
    out.extend_from_slice(&buf[i..]);
}

#[inline]
fn push_u64_str(out: &mut String, mut value: u64) {
    if value < 10 {
        out.push((b'0' + value as u8) as char);
        return;
    }
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    while value >= 100 {
        let rem = (value % 100) as usize * 2;
        value /= 100;
        i -= 2;
        buf[i] = TWO_DIGITS_LUT[rem];
        buf[i + 1] = TWO_DIGITS_LUT[rem + 1];
    }
    if value < 10 {
        i -= 1;
        buf[i] = b'0' + value as u8;
    } else {
        let idx = (value as usize) * 2;
        i -= 2;
        buf[i] = TWO_DIGITS_LUT[idx];
        buf[i + 1] = TWO_DIGITS_LUT[idx + 1];
    }
    if let Ok(digits) = std::str::from_utf8(&buf[i..]) {
        out.push_str(digits);
    }
}

#[inline]
fn format_vm_trace_event(steps: u64, name: &str, state: Word, epoch: u64) -> String {
    let mut out = String::with_capacity(24 + name.len());
    push_u64_str(&mut out, steps);
    out.push('|');
    out.push_str(name);
    out.push('|');
    push_u64_str(&mut out, u64::from(state));
    out.push('|');
    push_u64_str(&mut out, epoch);
    out
}

#[inline]
fn push_hex_u64(out: &mut Vec<u8>, value: u64) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut buf = [0u8; 16];
    for (idx, slot) in buf.iter_mut().enumerate() {
        let shift = (15 - idx) * 4;
        *slot = HEX[((value >> shift) & 0xf) as usize];
    }
    out.extend_from_slice(&buf);
}

#[inline]
fn push_hex_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.reserve(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize]);
        out.push(HEX[(byte & 15) as usize]);
    }
}

#[inline]
fn push_u64_list_ascii(out: &mut Vec<u8>, values: &[u64]) {
    for (idx, &value) in values.iter().enumerate() {
        if idx > 0 {
            out.push(b',');
        }
        push_u64_ascii(out, value);
    }
}

#[inline]
fn is_empty_region0_snapshot(snapshot: &RegionSnapshot) -> bool {
    snapshot.region == RegionId(0) && snapshot.slots.is_empty()
}

fn push_snapshot_hex(out: &mut Vec<u8>, snapshot: &RegionSnapshot) -> Result<(), JudeccaError> {
    if is_empty_region0_snapshot(snapshot) {
        // Canonical JMEM v1 empty RegionId(0) payload (13 bytes -> 26 hex chars)
        out.extend_from_slice(b"4a4d454d010000000000000000");
        return Ok(());
    }
    let bytes = serialize_snapshot(snapshot)?;
    push_hex_bytes(out, &bytes);
    Ok(())
}

fn verify_serialized_bytecode_digest(bytes: &[u8], expected_digest: u64) -> Result<(), JudeccaError> {
    if bytes.len() >= 24 && bytes.len() <= (64 << 20) && &bytes[0..4] == b"JBC0" {
        let version = u16::from_le_bytes([bytes[4], bytes[5]]);
        if version == BYTECODE_VERSION {
            let payload_len = bytes.len() - 8;
            let mut checksum_bytes = [0u8; 8];
            checksum_bytes.copy_from_slice(&bytes[payload_len..]);
            if fnv1a(&bytes[..payload_len]) == u64::from_le_bytes(checksum_bytes) {
                let mut digest_bytes = [0u8; 8];
                digest_bytes.copy_from_slice(&bytes[8..16]);
                if u64::from_le_bytes(digest_bytes) == expected_digest {
                    return Ok(());
                }
                return Err(JudeccaError::new(
                    "E5001",
                    "dynamic trace program digest does not match bytecode",
                    None,
                ));
            }
        }
    }
    let program = deserialize_bytecode(bytes)?;
    if program.digest != expected_digest {
        return Err(JudeccaError::new(
            "E5001",
            "dynamic trace program digest does not match bytecode",
            None,
        ));
    }
    Ok(())
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 15) as usize] as char);
    }
    output
}

fn hex_decode(text: &str) -> Result<Vec<u8>, JudeccaError> {
    if text.len() % 2 != 0 {
        return Err(JudeccaError::new("E5001", "odd hex string length", None));
    }
    let mut bytes = Vec::with_capacity(text.len() / 2);
    let raw = text.as_bytes();
    for index in (0..raw.len()).step_by(2) {
        let high = (raw[index] as char)
            .to_digit(16)
            .ok_or_else(|| JudeccaError::new("E5001", "invalid hex", None))?;
        let low = (raw[index + 1] as char)
            .to_digit(16)
            .ok_or_else(|| JudeccaError::new("E5001", "invalid hex", None))?;
        bytes.push(((high << 4) | low) as u8);
    }
    Ok(bytes)
}

fn encode_string(text: &str) -> String {
    hex_encode(text.as_bytes())
}

fn decode_string(text: &str) -> Result<String, JudeccaError> {
    String::from_utf8(hex_decode(text)?)
        .map_err(|_| JudeccaError::new("E5001", "trace string is not valid UTF-8", None))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TraceEntry {
    Main,
    Function {
        name: String,
        arguments: Vec<Word>,
        return_value: Option<Word>,
    },
    ScalarFunction {
        name: String,
        arguments: Vec<u64>,
        return_value: Option<u64>,
    },
}

fn write_trace_entry_bytes(out: &mut Vec<u8>, entry: &TraceEntry) {
    match entry {
        TraceEntry::Main => out.extend_from_slice(b"main"),
        TraceEntry::Function {
            name,
            arguments,
            return_value,
        } => {
            out.extend_from_slice(b"function|");
            push_hex_bytes(out, name.as_bytes());
            out.push(b'|');
            push_hex_bytes(out, arguments);
            out.push(b'|');
            match return_value {
                Some(value) => push_u64_ascii(out, u64::from(*value)),
                None => out.push(b'-'),
            }
        }
        TraceEntry::ScalarFunction {
            name,
            arguments,
            return_value,
        } => {
            out.extend_from_slice(b"scalar_function|");
            push_hex_bytes(out, name.as_bytes());
            out.push(b'|');
            push_u64_list_ascii(out, arguments);
            out.push(b'|');
            match return_value {
                Some(value) => push_u64_ascii(out, *value),
                None => out.push(b'-'),
            }
        }
    }
}

fn trace_entry_from_text(text: &str) -> Result<TraceEntry, JudeccaError> {
    if text == "main" {
        return Ok(TraceEntry::Main);
    }
    let pieces = text.split('|').collect::<Vec<_>>();
    if pieces.len() == 4 && pieces[0] == "function" {
        let name = decode_string(pieces[1])?;
        if name.is_empty() {
            return Err(JudeccaError::new(
                "E5001",
                "trace function name is empty",
                None,
            ));
        }
        let return_value = if pieces[3] == "-" {
            None
        } else {
            Some(parse_trace_word(pieces[3], "trace function return value")?)
        };
        return Ok(TraceEntry::Function {
            name,
            arguments: hex_decode(pieces[2])?,
            return_value,
        });
    }
    if pieces.len() == 4 && pieces[0] == "scalar_function" {
        let name = decode_string(pieces[1])?;
        if name.is_empty() {
            return Err(JudeccaError::new(
                "E5001",
                "trace scalar function name is empty",
                None,
            ));
        }
        let arguments = if pieces[2].is_empty() {
            Vec::new()
        } else {
            pieces[2]
                .split(',')
                .map(|value| parse_trace_u64(value, "trace scalar function argument"))
                .collect::<Result<Vec<_>, _>>()?
        };
        let return_value = if pieces[3] == "-" {
            None
        } else {
            Some(parse_trace_u64(pieces[3], "trace scalar function return value")?)
        };
        return Ok(TraceEntry::ScalarFunction {
            name,
            arguments,
            return_value,
        });
    }
    Err(JudeccaError::new(
        "E5001",
        "corrupted trace entry format",
        None,
    ))
}

#[derive(Clone, Debug)]
pub struct TraceRecord {
    pub entry: TraceEntry,
    pub level: TraceLevel,
    pub program_digest: u64,
    pub word_width: u8,
    pub initial_state: Word,
    pub initial_epoch: u64,
    pub initial_memory: RegionSnapshot,
    pub final_state: Word,
    pub final_epoch: u64,
    pub final_memory: RegionSnapshot,
    pub output: Vec<Word>,
    pub steps: u64,
    pub fuel_budget: u64,
    pub bytecode: Vec<u8>,
    pub error: Option<JudeccaError>,
    pub events: Vec<String>,
}

impl TraceRecord {
    pub fn from_run(
        level: TraceLevel,
        program: &BytecodeProgram,
        initial_state: Word,
        initial_epoch: u64,
        run: &RunResult,
    ) -> Result<Self, JudeccaError> {
        let empty = RegionSnapshot::empty(RegionId(0));
        Self::from_run_with_memory(level, program, initial_state, initial_epoch, &empty, run)
    }

    pub fn from_run_with_memory(
        level: TraceLevel,
        program: &BytecodeProgram,
        initial_state: Word,
        initial_epoch: u64,
        initial_memory: &RegionSnapshot,
        run: &RunResult,
    ) -> Result<Self, JudeccaError> {
        Ok(Self {
            entry: TraceEntry::Main,
            level,
            program_digest: program.digest,
            word_width: program.word_width,
            initial_state,
            initial_epoch,
            initial_memory: initial_memory.clone(),
            final_state: run.state,
            final_epoch: run.epoch,
            final_memory: run.memory.clone(),
            output: run.output.clone(),
            steps: run.steps,
            fuel_budget: run.fuel_budget,
            bytecode: serialize_bytecode(program)?,
            error: run.error.clone(),
            events: if level == TraceLevel::Full {
                run.events.clone()
            } else {
                Vec::new()
            },
        })
    }

    pub fn from_function_observation(
        level: TraceLevel,
        program: &BytecodeProgram,
        function_name: &str,
        arguments: &[Word],
        initial_state: Word,
        initial_epoch: u64,
        initial_memory: &RegionSnapshot,
        return_value: Option<Word>,
        output: &[Word],
        final_state: Word,
        final_epoch: u64,
        final_memory: &RegionSnapshot,
        steps: u64,
        fuel_budget: u64,
        error: Option<JudeccaError>,
        events: &[String],
    ) -> Result<Self, JudeccaError> {
        if function_name.is_empty() {
            return Err(JudeccaError::new(
                "E1001",
                "trace function name is empty",
                None,
            ));
        }
        Ok(Self {
            entry: TraceEntry::Function {
                name: function_name.to_owned(),
                arguments: arguments.to_vec(),
                return_value,
            },
            level,
            program_digest: program.digest,
            word_width: program.word_width,
            initial_state,
            initial_epoch,
            initial_memory: initial_memory.clone(),
            final_state,
            final_epoch,
            final_memory: final_memory.clone(),
            output: output.to_vec(),
            steps,
            fuel_budget,
            bytecode: serialize_bytecode(program)?,
            error,
            events: if level == TraceLevel::Full {
                events.to_vec()
            } else {
                Vec::new()
            },
        })
    }

    pub fn from_scalar_function_observation(
        level: TraceLevel,
        program: &BytecodeProgram,
        function_name: &str,
        arguments: &[u64],
        initial_state: Word,
        initial_epoch: u64,
        initial_memory: &RegionSnapshot,
        return_value: Option<u64>,
        output: &[Word],
        final_state: Word,
        final_epoch: u64,
        final_memory: &RegionSnapshot,
        steps: u64,
        fuel_budget: u64,
        error: Option<JudeccaError>,
        events: &[String],
    ) -> Result<Self, JudeccaError> {
        if function_name.is_empty() {
            return Err(JudeccaError::new(
                "E1001",
                "trace scalar function name is empty",
                None,
            ));
        }
        Ok(Self {
            entry: TraceEntry::ScalarFunction {
                name: function_name.to_owned(),
                arguments: arguments.to_vec(),
                return_value,
            },
            level,
            program_digest: program.digest,
            word_width: program.word_width,
            initial_state,
            initial_epoch,
            initial_memory: initial_memory.clone(),
            final_state,
            final_epoch,
            final_memory: final_memory.clone(),
            output: output.to_vec(),
            steps,
            fuel_budget,
            bytecode: serialize_bytecode(program)?,
            error,
            events: if level == TraceLevel::Full {
                events.to_vec()
            } else {
                Vec::new()
            },
        })
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, JudeccaError> {
        let est_cap = 512
            + self.bytecode.len() * 2
            + self.output.len() * 2
            + self.events.len() * 48;
        let mut out = Vec::with_capacity(est_cap);
        if matches!(self.entry, TraceEntry::ScalarFunction { .. }) {
            out.extend_from_slice(b"JTRACE 6\n");
        } else {
            out.extend_from_slice(b"JTRACE 5\n");
        }
        out.extend_from_slice(b"level=");
        out.extend_from_slice(self.level.as_str().as_bytes());
        out.extend_from_slice(b"\nentry=");
        write_trace_entry_bytes(&mut out, &self.entry);
        out.extend_from_slice(b"\nprogram_digest=");
        push_hex_u64(&mut out, self.program_digest);
        out.extend_from_slice(b"\nword_width=");
        push_u64_ascii(&mut out, u64::from(self.word_width));
        out.extend_from_slice(b"\ninitial_state=");
        push_u64_ascii(&mut out, u64::from(self.initial_state));
        out.extend_from_slice(b"\ninitial_epoch=");
        push_u64_ascii(&mut out, self.initial_epoch);
        out.extend_from_slice(b"\ninitial_memory=");
        push_snapshot_hex(&mut out, &self.initial_memory)?;
        out.extend_from_slice(b"\nfinal_state=");
        push_u64_ascii(&mut out, u64::from(self.final_state));
        out.extend_from_slice(b"\nfinal_epoch=");
        push_u64_ascii(&mut out, self.final_epoch);
        out.extend_from_slice(b"\nfinal_memory=");
        push_snapshot_hex(&mut out, &self.final_memory)?;
        out.extend_from_slice(b"\nsteps=");
        push_u64_ascii(&mut out, self.steps);
        out.extend_from_slice(b"\nfuel_budget=");
        push_u64_ascii(&mut out, self.fuel_budget);
        out.extend_from_slice(b"\noutput=");
        push_hex_bytes(&mut out, &self.output);
        out.extend_from_slice(b"\nbytecode=");
        push_hex_bytes(&mut out, &self.bytecode);
        out.push(b'\n');
        match &self.error {
            None => out.extend_from_slice(b"outcome=OK\n"),
            Some(error) => {
                out.extend_from_slice(b"outcome=ERR|");
                push_hex_bytes(&mut out, error.code.as_bytes());
                out.push(b'|');
                push_hex_bytes(&mut out, error.message.as_bytes());
                out.push(b'|');
                if let Some(span) = &error.span {
                    push_u64_ascii(&mut out, span.start as u64);
                }
                out.push(b'|');
                if let Some(span) = &error.span {
                    push_u64_ascii(&mut out, span.line as u64);
                }
                out.push(b'\n');
            }
        }
        for event in &self.events {
            out.extend_from_slice(b"event=");
            push_hex_bytes(&mut out, event.as_bytes());
            out.push(b'\n');
        }
        let checksum = fnv1a(&out);
        out.extend_from_slice(b"checksum=");
        push_hex_u64(&mut out, checksum);
        out.push(b'\n');
        Ok(out)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, JudeccaError> {
        if bytes.len() > MAX_TRACE {
            return Err(JudeccaError::new("E6001", "trace file is too large", None));
        }
        let text = String::from_utf8(bytes.to_vec())
            .map_err(|_| JudeccaError::new("E5001", "trace is not valid UTF-8", None))?;
        let lines = text.lines().collect::<Vec<_>>();
        if lines.len() < 2 {
            return Err(JudeccaError::new(
                "E5001",
                "missing trace checksum",
                None,
            ));
        }
        let checksum_line = lines.last().copied().unwrap_or_default();
        let expected_checksum = checksum_line
            .strip_prefix("checksum=")
            .and_then(|value| u64::from_str_radix(value, 16).ok())
            .ok_or_else(|| JudeccaError::new("E5001", "corrupted trace checksum", None))?;
        let body = lines[..lines.len() - 1]
            .iter()
            .map(|line| format!("{}\n", line))
            .collect::<String>();
        if fnv1a(body.as_bytes()) != expected_checksum {
            return Err(JudeccaError::new(
                "E5001",
                "trace checksum mismatch",
                None,
            ));
        }
        let mut level = None;
        let mut entry = None;
        let mut program_digest = None;
        let mut word_width = None;
        let mut initial_state = None;
        let mut initial_epoch = None;
        let mut initial_memory = None;
        let mut final_state = None;
        let mut final_epoch = None;
        let mut final_memory = None;
        let mut steps = None;
        let mut fuel_budget = None;
        let mut output = None;
        let mut bytecode = None;
        let mut error = None;
        let mut outcome_seen = false;
        let mut events = Vec::new();

        for (line_number, line) in lines[..lines.len() - 1].iter().enumerate() {
            if line_number == 0 {
                if *line != "JTRACE 4" && *line != "JTRACE 5" && *line != "JTRACE 6" {
                    return Err(JudeccaError::new(
                        "E5001",
                        "invalid JTRACE magic/version",
                        None,
                    ));
                }
                continue;
            }
            if let Some(value) = line.strip_prefix("level=") {
                level = Some(TraceLevel::parse(value)?);
            } else if let Some(value) = line.strip_prefix("entry=") {
                entry = Some(trace_entry_from_text(value)?);
            } else if let Some(value) = line.strip_prefix("program_digest=") {
                program_digest = u64::from_str_radix(value, 16).ok();
            } else if let Some(value) = line.strip_prefix("word_width=") {
                word_width = value.parse::<u8>().ok();
            } else if let Some(value) = line.strip_prefix("initial_state=") {
                initial_state = value.parse::<u8>().ok();
            } else if let Some(value) = line.strip_prefix("initial_epoch=") {
                initial_epoch = value.parse::<u64>().ok();
            } else if let Some(value) = line.strip_prefix("initial_memory=") {
                initial_memory = Some(deserialize_snapshot(&hex_decode(value)?)?);
            } else if let Some(value) = line.strip_prefix("final_state=") {
                final_state = value.parse::<u8>().ok();
            } else if let Some(value) = line.strip_prefix("final_epoch=") {
                final_epoch = value.parse::<u64>().ok();
            } else if let Some(value) = line.strip_prefix("final_memory=") {
                final_memory = Some(deserialize_snapshot(&hex_decode(value)?)?);
            } else if let Some(value) = line.strip_prefix("steps=") {
                steps = value.parse::<u64>().ok();
            } else if let Some(value) = line.strip_prefix("fuel_budget=") {
                fuel_budget = value.parse::<u64>().ok();
            } else if let Some(value) = line.strip_prefix("output=") {
                output = Some(hex_decode(value)?);
            } else if let Some(value) = line.strip_prefix("bytecode=") {
                bytecode = Some(hex_decode(value)?);
            } else if let Some(value) = line.strip_prefix("outcome=") {
                outcome_seen = true;
                if value == "OK" {
                    error = None;
                } else if let Some(rest) = value.strip_prefix("ERR|") {
                    let pieces = rest.split('|').collect::<Vec<_>>();
                    if pieces.len() < 2 {
                        return Err(JudeccaError::new(
                            "E5001",
                            "corrupted trace error field",
                            None,
                        ));
                    }
                    error = Some(JudeccaError::new(
                        decode_string(pieces[0])?,
                        decode_string(pieces[1])?,
                        None,
                    ));
                } else {
                    return Err(JudeccaError::new(
                        "E5001",
                        "corrupted trace outcome",
                        None,
                    ));
                }
            } else if let Some(value) = line.strip_prefix("event=") {
                events.push(decode_string(value)?);
            } else if !line.is_empty() {
                return Err(JudeccaError::new(
                    "E5001",
                    format!("unknown trace field: {}", line),
                    None,
                ));
            }
        }

        let record = Self {
            entry: entry.unwrap_or(TraceEntry::Main),
            level: level
                .ok_or_else(|| JudeccaError::new("E5001", "missing trace level", None))?,
            program_digest: program_digest
                .ok_or_else(|| JudeccaError::new("E5001", "missing trace digest", None))?,
            word_width: word_width
                .ok_or_else(|| JudeccaError::new("E5001", "missing trace word width", None))?,
            initial_state: initial_state
                .ok_or_else(|| JudeccaError::new("E5001", "missing trace initial state", None))?,
            initial_epoch: initial_epoch
                .ok_or_else(|| JudeccaError::new("E5001", "missing trace initial epoch", None))?,
            initial_memory: initial_memory
                .ok_or_else(|| JudeccaError::new("E5001", "missing trace initial memory", None))?,
            final_state: final_state
                .ok_or_else(|| JudeccaError::new("E5001", "missing trace final state", None))?,
            final_epoch: final_epoch
                .ok_or_else(|| JudeccaError::new("E5001", "missing trace final epoch", None))?,
            final_memory: final_memory
                .ok_or_else(|| JudeccaError::new("E5001", "missing trace final memory", None))?,
            output: output
                .ok_or_else(|| JudeccaError::new("E5001", "missing trace output", None))?,
            steps: steps
                .ok_or_else(|| JudeccaError::new("E5001", "missing trace steps", None))?,
            fuel_budget: fuel_budget
                .ok_or_else(|| JudeccaError::new("E5001", "missing trace fuel budget", None))?,
            bytecode: bytecode
                .ok_or_else(|| JudeccaError::new("E5001", "missing trace bytecode", None))?,
            error: if outcome_seen {
                error
            } else {
                return Err(JudeccaError::new("E5001", "missing trace outcome", None));
            },
            events,
        };
        if record.bytecode.len() > 64 << 20 || record.output.len() > MAX_OUTPUT {
            return Err(JudeccaError::new(
                "E6001",
                "trace internal data limit exceeded",
                None,
            ));
        }
        Ok(record)
    }
}

pub fn write_trace(path: &Path, record: &TraceRecord) -> Result<(), JudeccaError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(io_error)?;
    }
    fs::write(path, record.to_bytes()?).map_err(io_error)
}

pub fn read_trace(path: &Path) -> Result<TraceRecord, JudeccaError> {
    let bytes = fs::read(path).map_err(io_error)?;
    TraceRecord::from_bytes(&bytes)
}

fn run_scalar_function_with_memory(
    program: &BytecodeProgram,
    name: &str,
    arguments: &[u64],
    state: Word,
    epoch: u64,
    fuel: u64,
    trace_level: TraceLevel,
    initial_memory: &RegionSnapshot,
) -> (RunResult, Option<u64>) {
    let invalid = |error: JudeccaError| RunResult {
        output: Vec::new(),
        state,
        epoch,
        steps: 0,
        fuel_budget: fuel,
        events: Vec::new(),
        memory: initial_memory.clone(),
        error: Some(error),
    };
    if let Err(error) = program.validate() {
        return (invalid(error), None);
    }
    if initial_memory.region != RegionId(0) {
        return (
            invalid(JudeccaError::new(
                "E5001",
                "invalid VM scalar function memory region",
                None,
            )),
            None,
        );
    }
    let function = match program
        .functions
        .iter()
        .find(|function| function.name == name)
    {
        Some(function) => function.clone(),
        None => {
            return (
                invalid(JudeccaError::new(
                    "E2002",
                    format!("function not found: {name}"),
                    None,
                )),
                None,
            )
        }
    };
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
        return (
            invalid(JudeccaError::new(
                "E9001",
                "trace scalar function replay only supports word/bool/u16/u32/u64 scalar functions",
                None,
            )),
            None,
        );
    }
    if arguments.len() != function.params.len() {
        return (
            invalid(JudeccaError::new(
                "E2002",
                format!(
                    "function argument count mismatch: expected={} actual={}",
                    function.params.len(),
                    arguments.len()
                ),
                None,
            )),
            None,
        );
    }
    let bytes = match RegionStore::from_snapshot(
        initial_memory.clone(),
        memory::DEFAULT_MAX_OBJECTS,
        MAX_LOGICAL_HEAP,
    ) {
        Ok(bytes) => bytes,
        Err(error) => return (invalid(error), None),
    };
    let mut vm = Vm::new(program.clone(), state, epoch, fuel, trace_level, bytes);
    let mut values = Vec::with_capacity(arguments.len());
    for (argument, ty) in arguments.iter().copied().zip(&function.params) {
        let value = match ty {
            ValueType::Word if argument <= u64::from(Word::MAX) => Value::Word(argument as Word),
            ValueType::Bool if argument <= 1 => Value::Bool(argument != 0),
            ValueType::U16 if argument <= u64::from(u16::MAX) => Value::U16(argument as u16),
            ValueType::U32 if argument <= u64::from(u32::MAX) => Value::U32(argument as u32),
            ValueType::U64 => Value::U64(argument),
            ValueType::Word | ValueType::Bool | ValueType::U16 | ValueType::U32 => {
                return (
                    invalid(JudeccaError::new(
                        "E2002",
                        "trace scalar function argument out of type range",
                        None,
                    )),
                    None,
                )
            }
            _ => unreachable!("scalar validation should reject this type"),
        };
        values.push(value);
    }
    let call = vm.call_function(&function, values);
    let (return_value, error) = match call {
        Ok(values) => match values.as_slice() {
            [value] => {
                let converted = match (function.returns[0], value) {
                    (ValueType::Word, Value::Word(value)) => Ok(u64::from(*value)),
                    (ValueType::Bool, Value::Bool(value)) => Ok(u64::from(*value)),
                    (ValueType::U16, Value::U16(value)) => Ok(u64::from(*value)),
                    (ValueType::U32, Value::U32(value)) => Ok(u64::from(*value)),
                    (ValueType::U64, Value::U64(value)) => Ok(*value),
                    _ => Err(JudeccaError::new(
                        "E2002",
                        "trace scalar function return type does not match signature",
                        None,
                    )),
                };
                match converted {
                    Ok(value) => (Some(value), None),
                    Err(error) => (None, Some(error)),
                }
            }
            _ => (
                None,
                Some(JudeccaError::new(
                    "E2002",
                    "function did not return a single scalar value",
                    None,
                )),
            ),
        },
        Err(error) => (None, Some(error)),
    };
    (
        RunResult {
            output: vm.output,
            state: vm.state,
            epoch: vm.epoch,
            steps: vm.steps,
            fuel_budget: vm.fuel_budget,
            events: vm.events,
            memory: vm.bytes.snapshot(),
            error,
        },
        return_value,
    )
}

fn run_word_function_with_memory(
    program: &BytecodeProgram,
    name: &str,
    arguments: &[Word],
    state: Word,
    epoch: u64,
    fuel: u64,
    trace_level: TraceLevel,
    initial_memory: &RegionSnapshot,
) -> (RunResult, Option<Word>) {
    let arguments = arguments
        .iter()
        .map(|value| u64::from(*value))
        .collect::<Vec<_>>();
    let (run, return_value) = run_scalar_function_with_memory(
        program,
        name,
        &arguments,
        state,
        epoch,
        fuel,
        trace_level,
        initial_memory,
    );
    (run, return_value.map(|value| value as Word))
}

pub fn replay_artifact(record: &TraceRecord) -> Result<RunResult, JudeccaError> {
    let program = deserialize_bytecode(&record.bytecode)?;
    if program.digest != record.program_digest {
        return Err(JudeccaError::new(
            "E5001",
            "trace program digest does not match bytecode",
            None,
        ));
    }
    let (run, return_value) = match &record.entry {
        TraceEntry::Main => (
            run_bytecode_with_memory(
                &program,
                record.initial_state,
                record.initial_epoch,
                record.fuel_budget,
                record.level,
                &record.initial_memory,
            ),
            None,
        ),
        TraceEntry::Function {
            name,
            arguments,
            return_value: _,
        } => {
            let (run, return_value) = run_word_function_with_memory(
                &program,
                name,
                arguments,
                record.initial_state,
                record.initial_epoch,
                record.fuel_budget,
                record.level,
                &record.initial_memory,
            );
            (run, return_value.map(u64::from))
        }
        TraceEntry::ScalarFunction {
            name,
            arguments,
            return_value: _,
        } => run_scalar_function_with_memory(
            &program,
            name,
            arguments,
            record.initial_state,
            record.initial_epoch,
            record.fuel_budget,
            record.level,
            &record.initial_memory,
        ),
    };
    let expected_return = match &record.entry {
        TraceEntry::Function { return_value, .. } => return_value.map(u64::from),
        TraceEntry::ScalarFunction { return_value, .. } => *return_value,
        TraceEntry::Main => None,
    };
    if !matches!(record.entry, TraceEntry::Main) && return_value != expected_return {
        return Err(JudeccaError::new(
            "E5001",
            "artifact replay function return value differs from recorded trace",
            None,
        ));
    }
    if run.output != record.output
        || run.state != record.final_state
        || run.epoch != record.final_epoch
        || run.memory != record.final_memory
        || (record.level != TraceLevel::Events && run.steps != record.steps)
    {
        return Err(JudeccaError::new(
            "E5001",
            "artifact replay observation differs from recorded trace",
            None,
        ));
    }
    match (&record.error, &run.error) {
        (None, None) => {}
        (Some(expected), Some(actual)) if expected.code == actual.code => {}
        (None, Some(actual)) => {
            return Err(JudeccaError::new(
                "E5001",
                format!("recorded trace succeeded, but replay failed with {}", actual.code),
                None,
            ))
        }
        (Some(expected), None) => {
            return Err(JudeccaError::new(
                "E5001",
                format!("recorded error {} did not occur during replay", expected.code),
                None,
            ))
        }
        (Some(expected), Some(actual)) => {
            return Err(JudeccaError::new(
                "E5001",
                format!("error mismatch: {} != {}", expected.code, actual.code),
                None,
            ))
        }
    }
    Ok(run)
}

impl DynamicTraceRecord {
    fn from_session(
        session: DynamicTraceSession,
        final_state: Word,
        final_epoch: u64,
        final_memory: RegionSnapshot,
    ) -> Result<Self, JudeccaError> {
        Ok(Self {
            program_digest: session.program_digest,
            initial_state: session.initial_state,
            initial_epoch: session.initial_epoch,
            initial_memory: session.initial_memory,
            initial_revisions: session.initial_revisions,
            final_state,
            final_epoch,
            final_memory,
            bytecode: (*session.bytecode).clone(),
            events: session.events,
        })
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, JudeccaError> {
        verify_serialized_bytecode_digest(&self.bytecode, self.program_digest)?;
        let header_has_memory = !is_empty_region0_snapshot(&self.initial_memory)
            || !is_empty_region0_snapshot(&self.final_memory);
        if !header_has_memory
            && matches!(
                self.events.first(),
                Some(DynamicTraceEvent::ScalarLiveFast(_))
            )
        {
            if let Some(bytes) = self.to_bytes_for_version(2, true)? {
                return Ok(bytes);
            }
            return Ok(self
                .to_bytes_for_version(3, false)?
                .expect("v3 serialization always completes"));
        }
        let mut has_memory = header_has_memory;
        let mut has_scalar = false;
        if !has_memory {
            for event in &self.events {
                match event {
                    DynamicTraceEvent::Activation(_) => {}
                    DynamicTraceEvent::LiveCall(ev) => {
                        if !is_empty_region0_snapshot(&ev.result.memory) {
                            has_memory = true;
                            break;
                        }
                    }
                    DynamicTraceEvent::FixedCall(ev) => {
                        if !is_empty_region0_snapshot(&ev.result.memory) {
                            has_memory = true;
                            break;
                        }
                    }
                    DynamicTraceEvent::ScalarLiveFast(_) => {
                        has_scalar = true;
                    }
                    DynamicTraceEvent::ScalarLiveCall(ev) => {
                        has_scalar = true;
                        if ev.result.extra.is_some() && ev.result.has_memory() {
                            has_memory = true;
                            break;
                        }
                    }
                    DynamicTraceEvent::ScalarFixedCall(ev) => {
                        has_scalar = true;
                        if ev.result.extra.is_some() && ev.result.has_memory() {
                            has_memory = true;
                            break;
                        }
                    }
                }
            }
        }
        let version = if has_memory {
            3u8
        } else if has_scalar || self.initial_revisions.iter().any(|revision| *revision != 0) {
            2u8
        } else {
            1u8
        };
        Ok(self
            .to_bytes_for_version(version, false)?
            .expect("explicit version serialization always completes"))
    }

    fn to_bytes_for_version(
        &self,
        version: u8,
        abort_on_memory: bool,
    ) -> Result<Option<Vec<u8>>, JudeccaError> {
        let est_cap = 512 + self.bytecode.len() * 2 + self.events.len() * 56;
        let mut out = Vec::with_capacity(est_cap);
        out.extend_from_slice(b"JDTRACE ");
        out.push(b'0' + version);
        out.extend_from_slice(b"\nprogram_digest=");
        push_hex_u64(&mut out, self.program_digest);
        out.extend_from_slice(b"\ninitial_state=");
        push_u64_ascii(&mut out, u64::from(self.initial_state));
        out.extend_from_slice(b"\ninitial_epoch=");
        push_u64_ascii(&mut out, self.initial_epoch);
        out.push(b'\n');
        if version >= 3 {
            out.extend_from_slice(b"initial_memory=");
            push_snapshot_hex(&mut out, &self.initial_memory)?;
            out.push(b'\n');
        }
        if version >= 2 {
            out.extend_from_slice(b"initial_revisions=");
            push_u64_list_ascii(&mut out, &self.initial_revisions);
            out.push(b'\n');
        }
        out.extend_from_slice(b"final_state=");
        push_u64_ascii(&mut out, u64::from(self.final_state));
        out.extend_from_slice(b"\nfinal_epoch=");
        push_u64_ascii(&mut out, self.final_epoch);
        out.push(b'\n');
        if version >= 3 {
            out.extend_from_slice(b"final_memory=");
            push_snapshot_hex(&mut out, &self.final_memory)?;
            out.push(b'\n');
        }
        out.extend_from_slice(b"bytecode=");
        push_hex_bytes(&mut out, &self.bytecode);
        out.push(b'\n');
        let include_memory = version >= 3;
        let mut cached_fast_slot_bytes = [0u8; 14];
        let mut cached_fast_slot_len: u8 = u8::MAX;
        let mut cached_fast_fuel: u64 = 0;
        let mut cached_prefix: Vec<u8> = Vec::new();
        let events = &self.events;
        let mut idx = 0usize;
        while idx < events.len() {
            match &events[idx] {
                DynamicTraceEvent::ScalarLiveFast(ev) => {
                    let mut run = 1usize;
                    while idx + run < events.len() {
                        if let DynamicTraceEvent::ScalarLiveFast(next) = &events[idx + run] {
                            if next == ev {
                                run += 1;
                                continue;
                            }
                        }
                        break;
                    }
                    if cached_fast_slot_len != ev.slot_len
                        || cached_fast_fuel != ev.fuel
                        || cached_fast_slot_bytes != ev.slot_bytes
                    {
                        cached_prefix.clear();
                        cached_prefix.extend_from_slice(b"event=scalar_live|");
                        push_hex_bytes(&mut cached_prefix, ev.slot_bytes());
                        cached_prefix.push(b'|');
                        push_u64_ascii(&mut cached_prefix, ev.fuel);
                        cached_prefix.push(b'|');
                        cached_fast_slot_bytes = ev.slot_bytes;
                        cached_fast_slot_len = ev.slot_len;
                        cached_fast_fuel = ev.fuel;
                    }
                    let line_start = out.len();
                    out.reserve(cached_prefix.len() + 96);
                    out.extend_from_slice(&cached_prefix);
                    push_u64_ascii(&mut out, u64::from(ev.value_type.tag()));
                    out.push(b'|');
                    if ev.arg_len != 0 {
                        push_u64_ascii(&mut out, ev.arg0);
                    }
                    out.push(b'|');
                    if ev.has_value {
                        push_u64_ascii(&mut out, ev.value);
                    } else {
                        out.push(b'-');
                    }
                    out.extend_from_slice(b"||");
                    push_u64_ascii(&mut out, u64::from(ev.state));
                    out.push(b'|');
                    push_u64_ascii(&mut out, ev.epoch);
                    if include_memory {
                        out.extend_from_slice(b"|-|4a4d454d010000000000000000\n");
                    } else {
                        out.extend_from_slice(b"|-\n");
                    }
                    if run > 1 {
                        let line_len = out.len() - line_start;
                        out.reserve((run - 1) * line_len);
                        let mut copied = 1usize;
                        while copied < run {
                            let chunk = copied.min(run - copied);
                            out.extend_from_within(line_start..(line_start + chunk * line_len));
                            copied += chunk;
                        }
                    }
                    idx += run;
                }
                event => {
                    if abort_on_memory {
                        let event_has_memory = match event {
                            DynamicTraceEvent::Activation(_) => false,
                            DynamicTraceEvent::LiveCall(ev) => {
                                !is_empty_region0_snapshot(&ev.result.memory)
                            }
                            DynamicTraceEvent::FixedCall(ev) => {
                                !is_empty_region0_snapshot(&ev.result.memory)
                            }
                            DynamicTraceEvent::ScalarLiveFast(_) => false,
                            DynamicTraceEvent::ScalarLiveCall(ev) => {
                                ev.result.extra.is_some() && ev.result.has_memory()
                            }
                            DynamicTraceEvent::ScalarFixedCall(ev) => {
                                ev.result.extra.is_some() && ev.result.has_memory()
                            }
                        };
                        if event_has_memory {
                            return Ok(None);
                        }
                    }
                    out.extend_from_slice(b"event=");
                    write_dynamic_trace_event(&mut out, event, include_memory)?;
                    out.push(b'\n');
                    idx += 1;
                }
            }
        }
        let checksum = fnv1a(&out);
        out.extend_from_slice(b"checksum=");
        push_hex_u64(&mut out, checksum);
        out.push(b'\n');
        if out.len() > MAX_TRACE {
            return Err(JudeccaError::new(
                "E6001",
                "dynamic trace is too large",
                None,
            ));
        }
        Ok(Some(out))
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, JudeccaError> {
        if bytes.len() > MAX_TRACE {
            return Err(JudeccaError::new(
                "E6001",
                "dynamic trace file is too large",
                None,
            ));
        }
        let text = String::from_utf8(bytes.to_vec())
            .map_err(|_| JudeccaError::new("E5001", "dynamic trace is not valid UTF-8", None))?;
        let lines = text.lines().collect::<Vec<_>>();
        let version = match lines.first().copied() {
            Some("JDTRACE 1") => 1,
            Some("JDTRACE 2") => 2,
            Some("JDTRACE 3") => 3,
            _ => {
                return Err(JudeccaError::new(
                    "E5001",
                    "invalid dynamic trace magic/version",
                    None,
                ))
            }
        };
        if lines.len() < 2 {
            return Err(JudeccaError::new(
                "E5001",
                "dynamic trace is empty",
                None,
            ));
        }
        let checksum_line = lines.last().copied().unwrap_or_default();
        let expected_checksum = checksum_line
            .strip_prefix("checksum=")
            .and_then(|value| u64::from_str_radix(value, 16).ok())
            .ok_or_else(|| {
                JudeccaError::new("E5001", "corrupted dynamic trace checksum", None)
            })?;
        let body = lines[..lines.len() - 1]
            .iter()
            .map(|line| format!("{}\n", line))
            .collect::<String>();
        if fnv1a(body.as_bytes()) != expected_checksum {
            return Err(JudeccaError::new(
                "E5001",
                "dynamic trace checksum mismatch",
                None,
            ));
        }

        let mut program_digest = None;
        let mut initial_state = None;
        let mut initial_epoch = None;
        let mut initial_memory = None;
        let mut initial_revisions = None;
        let mut final_state = None;
        let mut final_epoch = None;
        let mut final_memory = None;
        let mut bytecode = None;
        let mut events = Vec::new();
        for line in &lines[1..lines.len() - 1] {
            if let Some(value) = line.strip_prefix("program_digest=") {
                program_digest = Some(parse_trace_hex_u64(value, "program digest")?);
            } else if let Some(value) = line.strip_prefix("initial_state=") {
                initial_state = Some(parse_trace_word(value, "initial state")?);
            } else if let Some(value) = line.strip_prefix("initial_epoch=") {
                initial_epoch = Some(parse_trace_u64(value, "initial epoch")?);
            } else if let Some(value) = line.strip_prefix("initial_memory=") {
                initial_memory = Some(parse_trace_memory(value)?);
            } else if let Some(value) = line.strip_prefix("initial_revisions=") {
                initial_revisions = Some(parse_trace_u64_list(value, "initial revision")?);
            } else if let Some(value) = line.strip_prefix("final_state=") {
                final_state = Some(parse_trace_word(value, "final state")?);
            } else if let Some(value) = line.strip_prefix("final_epoch=") {
                final_epoch = Some(parse_trace_u64(value, "final epoch")?);
            } else if let Some(value) = line.strip_prefix("final_memory=") {
                final_memory = Some(parse_trace_memory(value)?);
            } else if let Some(value) = line.strip_prefix("bytecode=") {
                bytecode = Some(hex_decode(value)?);
            } else if let Some(value) = line.strip_prefix("event=") {
                events.push(dynamic_trace_event_from_text(value, version >= 3)?);
                if events.len() > 1_000_000 {
                    return Err(JudeccaError::new(
                        "E6001",
                        "dynamic trace event limit exceeded",
                        None,
                    ));
                }
            } else {
                return Err(JudeccaError::new(
                    "E5001",
                    format!("unknown dynamic trace field: {}", line),
                    None,
                ));
            }
        }
        let empty_memory = RegionSnapshot::empty(RegionId(0));
        let initial_memory = if version >= 3 {
            initial_memory.ok_or_else(|| {
                JudeccaError::new("E5001", "missing dynamic trace initial memory", None)
            })?
        } else {
            empty_memory.clone()
        };
        let final_memory = if version >= 3 {
            final_memory.ok_or_else(|| {
                JudeccaError::new("E5001", "missing dynamic trace final memory", None)
            })?
        } else {
            empty_memory
        };
        let record = Self {
            program_digest: program_digest.ok_or_else(|| {
                JudeccaError::new("E5001", "missing dynamic trace digest", None)
            })?,
            initial_state: initial_state.ok_or_else(|| {
                JudeccaError::new("E5001", "missing dynamic trace initial state", None)
            })?,
            initial_epoch: initial_epoch.ok_or_else(|| {
                JudeccaError::new("E5001", "missing dynamic trace initial epoch", None)
            })?,
            initial_memory,
            initial_revisions: initial_revisions.unwrap_or_default(),
            final_state: final_state.ok_or_else(|| {
                JudeccaError::new("E5001", "missing dynamic trace final state", None)
            })?,
            final_epoch: final_epoch.ok_or_else(|| {
                JudeccaError::new("E5001", "missing dynamic trace final epoch", None)
            })?,
            final_memory,
            bytecode: bytecode.ok_or_else(|| {
                JudeccaError::new("E5001", "missing dynamic trace bytecode", None)
            })?,
            events,
        };
        let program = deserialize_bytecode(&record.bytecode)?;
        if program.digest != record.program_digest {
            return Err(JudeccaError::new(
                "E5001",
                "dynamic trace program digest does not match bytecode",
                None,
            ));
        }
        let mut record = record;
        if record.initial_revisions.is_empty() {
            record.initial_revisions = vec![0; program.functions.len()];
        } else if record.initial_revisions.len() != program.functions.len() {
            return Err(JudeccaError::new(
                "E5001",
                "dynamic trace initial revision count does not match function count",
                None,
            ));
        }
        Ok(record)
    }
}

fn write_dynamic_trace_event(
    out: &mut Vec<u8>,
    event: &DynamicTraceEvent,
    include_memory: bool,
) -> Result<(), JudeccaError> {
    match event {
        DynamicTraceEvent::Activation(ev) => {
            out.extend_from_slice(b"activation|");
            push_hex_bytes(out, ev.slot.as_bytes());
            out.push(b'|');
            push_u64_ascii(out, ev.expected_revision);
            out.push(b'|');
            push_u64_ascii(out, ev.approved_revision);
            out.push(b'|');
            push_hex_u64(out, ev.candidate_digest);
            out.push(b'|');
            push_hex_bytes(out, &ev.candidate_bytecode);
            out.push(b'|');
            match ev.revision {
                Some(value) => push_u64_ascii(out, value),
                None => out.push(b'-'),
            }
            out.push(b'|');
            match ev.error_code.as_deref() {
                Some(code) => push_hex_bytes(out, code.as_bytes()),
                None => out.push(b'-'),
            }
            Ok(())
        }
        DynamicTraceEvent::LiveCall(ev) => {
            out.extend_from_slice(b"live|");
            push_hex_bytes(out, ev.slot.as_bytes());
            out.push(b'|');
            push_u64_ascii(out, ev.fuel);
            out.push(b'|');
            push_hex_bytes(out, &ev.arguments);
            out.push(b'|');
            push_hex_bytes(out, &ev.result.values);
            out.push(b'|');
            push_hex_bytes(out, &ev.result.output);
            out.push(b'|');
            push_u64_ascii(out, u64::from(ev.result.state));
            out.push(b'|');
            push_u64_ascii(out, ev.result.epoch);
            out.push(b'|');
            match ev.result.error_code.as_deref() {
                Some(code) => push_hex_bytes(out, code.as_bytes()),
                None => out.push(b'-'),
            }
            if include_memory {
                out.push(b'|');
                push_snapshot_hex(out, &ev.result.memory)?;
            }
            Ok(())
        }
        DynamicTraceEvent::FixedCall(ev) => {
            out.extend_from_slice(b"fixed|");
            push_hex_bytes(out, ev.slot.as_bytes());
            out.push(b'|');
            push_u64_ascii(out, ev.revision);
            out.push(b'|');
            push_hex_bytes(out, &ev.handle_bytecode);
            out.push(b'|');
            push_u64_ascii(out, ev.fuel);
            out.push(b'|');
            push_hex_bytes(out, &ev.arguments);
            out.push(b'|');
            push_hex_bytes(out, &ev.result.values);
            out.push(b'|');
            push_hex_bytes(out, &ev.result.output);
            out.push(b'|');
            push_u64_ascii(out, u64::from(ev.result.state));
            out.push(b'|');
            push_u64_ascii(out, ev.result.epoch);
            out.push(b'|');
            match ev.result.error_code.as_deref() {
                Some(code) => push_hex_bytes(out, code.as_bytes()),
                None => out.push(b'-'),
            }
            if include_memory {
                out.push(b'|');
                push_snapshot_hex(out, &ev.result.memory)?;
            }
            Ok(())
        }
        DynamicTraceEvent::ScalarLiveFast(ev) => {
            out.extend_from_slice(b"scalar_live|");
            push_hex_bytes(out, ev.slot_bytes());
            out.push(b'|');
            push_u64_ascii(out, ev.fuel);
            out.push(b'|');
            push_u64_ascii(out, u64::from(ev.value_type.tag()));
            out.push(b'|');
            if ev.arg_len != 0 {
                push_u64_ascii(out, ev.arg0);
            }
            out.push(b'|');
            if ev.has_value {
                push_u64_ascii(out, ev.value);
            } else {
                out.push(b'-');
            }
            out.extend_from_slice(b"||");
            push_u64_ascii(out, u64::from(ev.state));
            out.push(b'|');
            push_u64_ascii(out, ev.epoch);
            if include_memory {
                out.extend_from_slice(b"|-|4a4d454d010000000000000000");
            } else {
                out.extend_from_slice(b"|-");
            }
            Ok(())
        }
        DynamicTraceEvent::ScalarLiveCall(ev) => {
            out.extend_from_slice(b"scalar_live|");
            push_hex_bytes(out, ev.slot.as_bytes());
            out.push(b'|');
            push_u64_ascii(out, ev.fuel);
            out.push(b'|');
            push_u64_ascii(out, u64::from(ev.result.value_type.tag()));
            out.push(b'|');
            push_u64_list_ascii(out, ev.arguments.as_slice());
            out.push(b'|');
            match ev.result.value {
                Some(value) => push_u64_ascii(out, value),
                None => out.push(b'-'),
            }
            out.push(b'|');
            if let Some(extra) = &ev.result.extra {
                push_hex_bytes(out, &extra.output);
            }
            out.push(b'|');
            push_u64_ascii(out, u64::from(ev.result.state));
            out.push(b'|');
            push_u64_ascii(out, ev.result.epoch);
            out.push(b'|');
            match ev
                .result
                .extra
                .as_ref()
                .and_then(|extra| extra.error_code.as_deref())
            {
                Some(code) => push_hex_bytes(out, code.as_bytes()),
                None => out.push(b'-'),
            }
            if include_memory {
                out.push(b'|');
                match &ev.result.extra {
                    Some(extra) => push_snapshot_hex(out, &extra.memory)?,
                    None => out.extend_from_slice(b"4a4d454d010000000000000000"),
                }
            }
            Ok(())
        }
        DynamicTraceEvent::ScalarFixedCall(ev) => {
            out.extend_from_slice(b"scalar_fixed|");
            push_hex_bytes(out, ev.slot.as_bytes());
            out.push(b'|');
            push_u64_ascii(out, ev.revision);
            out.push(b'|');
            push_hex_bytes(out, &ev.handle_bytecode);
            out.push(b'|');
            push_u64_ascii(out, ev.fuel);
            out.push(b'|');
            push_u64_ascii(out, u64::from(ev.result.value_type.tag()));
            out.push(b'|');
            push_u64_list_ascii(out, ev.arguments.as_slice());
            out.push(b'|');
            match ev.result.value {
                Some(value) => push_u64_ascii(out, value),
                None => out.push(b'-'),
            }
            out.push(b'|');
            if let Some(extra) = &ev.result.extra {
                push_hex_bytes(out, &extra.output);
            }
            out.push(b'|');
            push_u64_ascii(out, u64::from(ev.result.state));
            out.push(b'|');
            push_u64_ascii(out, ev.result.epoch);
            out.push(b'|');
            match ev
                .result
                .extra
                .as_ref()
                .and_then(|extra| extra.error_code.as_deref())
            {
                Some(code) => push_hex_bytes(out, code.as_bytes()),
                None => out.push(b'-'),
            }
            if include_memory {
                out.push(b'|');
                match &ev.result.extra {
                    Some(extra) => push_snapshot_hex(out, &extra.memory)?,
                    None => out.extend_from_slice(b"4a4d454d010000000000000000"),
                }
            }
            Ok(())
        }
    }
}

fn parse_trace_u64_list(value: &str, field: &str) -> Result<Vec<u64>, JudeccaError> {
    if value.is_empty() {
        return Ok(Vec::new());
    }
    value
        .split(',')
        .map(|item| parse_trace_u64(item, field))
        .collect()
}

fn parse_trace_scalar_type(value: &str) -> Result<ValueType, JudeccaError> {
    let tag = value.parse::<u8>().map_err(|_| {
        JudeccaError::new(
            "E5001",
            "invalid dynamic trace scalar type tag",
            None,
        )
    })?;
    let ty = ValueType::from_tag(tag)?;
    if !is_dynamic_scalar_type(ty) {
        return Err(JudeccaError::new(
            "E5001",
            "not a dynamic trace scalar type",
            None,
        ));
    }
    Ok(ty)
}

fn parse_trace_optional_scalar(
    value: &str,
    ty: ValueType,
    field: &str,
) -> Result<Option<u64>, JudeccaError> {
    if value == "-" {
        return Ok(None);
    }
    let value = parse_trace_u64(value, field)?;
    let valid = match ty {
        ValueType::Word => value <= u64::from(Word::MAX),
        ValueType::Bool => value <= 1,
        ValueType::U16 => value <= u64::from(u16::MAX),
        ValueType::U32 => value <= u64::from(u32::MAX),
        ValueType::U64 => true,
        _ => false,
    };
    if !valid {
        return Err(JudeccaError::new(
            "E5001",
            format!("dynamic trace {} value out of type range", field),
            None,
        ));
    }
    Ok(Some(value))
}

fn parse_trace_memory(value: &str) -> Result<RegionSnapshot, JudeccaError> {
    let snapshot = deserialize_snapshot(&hex_decode(value)?)?;
    if snapshot.region != RegionId(0) {
        return Err(JudeccaError::new(
            "E5001",
            "invalid dynamic trace memory region",
            None,
        ));
    }
    Ok(snapshot)
}

fn dynamic_trace_event_from_text(
    text: &str,
    include_memory: bool,
) -> Result<DynamicTraceEvent, JudeccaError> {
    let pieces = text.split('|').collect::<Vec<_>>();
    let empty_memory = || RegionSnapshot::empty(RegionId(0));
    match pieces.first().copied() {
        Some("activation") if pieces.len() == 8 => {
            Ok(DynamicTraceEvent::Activation(Box::new(
                DynamicActivationEvent {
                    slot: decode_string(pieces[1])?,
                    expected_revision: parse_trace_u64(
                        pieces[2],
                        "activation expected revision",
                    )?,
                    approved_revision: parse_trace_u64(
                        pieces[3],
                        "activation approved revision",
                    )?,
                    candidate_digest: parse_trace_hex_u64(pieces[4], "candidate digest")?,
                    candidate_bytecode: hex_decode(pieces[5])?,
                    revision: parse_trace_optional_u64(pieces[6], "activation revision")?,
                    error_code: parse_trace_optional_string(pieces[7])?,
                },
            )))
        }
        Some("live") if pieces.len() == if include_memory { 10 } else { 9 } => {
            let memory = if include_memory {
                parse_trace_memory(pieces[9])?
            } else {
                empty_memory()
            };
            Ok(DynamicTraceEvent::LiveCall(Box::new(DynamicLiveCallEvent {
                slot: decode_string(pieces[1])?,
                fuel: parse_trace_u64(pieces[2], "live fuel")?,
                arguments: hex_decode(pieces[3])?,
                result: DynamicCallSnapshot {
                    values: hex_decode(pieces[4])?,
                    output: hex_decode(pieces[5])?,
                    state: parse_trace_word(pieces[6], "live state")?,
                    epoch: parse_trace_u64(pieces[7], "live epoch")?,
                    memory,
                    error_code: parse_trace_optional_string(pieces[8])?,
                },
            })))
        }
        Some("fixed") if pieces.len() == if include_memory { 12 } else { 11 } => {
            let memory = if include_memory {
                parse_trace_memory(pieces[11])?
            } else {
                empty_memory()
            };
            Ok(DynamicTraceEvent::FixedCall(Box::new(
                DynamicFixedCallEvent {
                    slot: decode_string(pieces[1])?,
                    revision: parse_trace_u64(pieces[2], "fixed revision")?,
                    handle_bytecode: hex_decode(pieces[3])?,
                    fuel: parse_trace_u64(pieces[4], "fixed fuel")?,
                    arguments: hex_decode(pieces[5])?,
                    result: DynamicCallSnapshot {
                        values: hex_decode(pieces[6])?,
                        output: hex_decode(pieces[7])?,
                        state: parse_trace_word(pieces[8], "fixed state")?,
                        epoch: parse_trace_u64(pieces[9], "fixed epoch")?,
                        memory,
                        error_code: parse_trace_optional_string(pieces[10])?,
                    },
                },
            )))
        }
        Some("scalar_live") if pieces.len() == if include_memory { 11 } else { 10 } => {
            let memory = if include_memory {
                parse_trace_memory(pieces[10])?
            } else {
                empty_memory()
            };
            let value_type = parse_trace_scalar_type(pieces[3])?;
            Ok(make_scalar_live_event_from_parts(
                TraceSlotName::from_string(decode_string(pieces[1])?),
                SmallU64Args::from_vec(parse_trace_u64_list(
                    pieces[4],
                    "scalar live argument",
                )?),
                parse_trace_u64(pieces[2], "scalar live fuel")?,
                DynamicScalarCallSnapshot::from_parts(
                    parse_trace_optional_scalar(pieces[5], value_type, "scalar live value")?,
                    value_type,
                    hex_decode(pieces[6])?,
                    parse_trace_word(pieces[7], "scalar live state")?,
                    parse_trace_u64(pieces[8], "scalar live epoch")?,
                    memory,
                    parse_trace_optional_string(pieces[9])?,
                ),
            ))
        }
        Some("scalar_fixed") if pieces.len() == if include_memory { 13 } else { 12 } => {
            let memory = if include_memory {
                parse_trace_memory(pieces[12])?
            } else {
                empty_memory()
            };
            let value_type = parse_trace_scalar_type(pieces[5])?;
            Ok(DynamicTraceEvent::ScalarFixedCall(Box::new(
                DynamicScalarFixedCallEvent {
                    slot: decode_string(pieces[1])?,
                    revision: parse_trace_u64(pieces[2], "scalar fixed revision")?,
                    handle_bytecode: hex_decode(pieces[3])?,
                    fuel: parse_trace_u64(pieces[4], "scalar fixed fuel")?,
                    result: DynamicScalarCallSnapshot::from_parts(
                        parse_trace_optional_scalar(
                            pieces[7],
                            value_type,
                            "scalar fixed value",
                        )?,
                        value_type,
                        hex_decode(pieces[8])?,
                        parse_trace_word(pieces[9], "scalar fixed state")?,
                        parse_trace_u64(pieces[10], "scalar fixed epoch")?,
                        memory,
                        parse_trace_optional_string(pieces[11])?,
                    ),
                    arguments: SmallU64Args::from_vec(parse_trace_u64_list(
                        pieces[6],
                        "scalar fixed argument",
                    )?),
                },
            )))
        }
        _ => Err(JudeccaError::new(
            "E5001",
            "corrupted dynamic trace event format",
            None,
        )),
    }
}

fn parse_trace_u64(value: &str, field: &str) -> Result<u64, JudeccaError> {
    value.parse::<u64>().map_err(|_| {
        JudeccaError::new(
            "E5001",
            format!("invalid dynamic trace {} value", field),
            None,
        )
    })
}

fn parse_trace_hex_u64(value: &str, field: &str) -> Result<u64, JudeccaError> {
    u64::from_str_radix(value, 16).map_err(|_| {
        JudeccaError::new(
            "E5001",
            format!("invalid dynamic trace {} value", field),
            None,
        )
    })
}

fn parse_trace_word(value: &str, field: &str) -> Result<Word, JudeccaError> {
    let value = parse_trace_u64(value, field)?;
    if value > Word::MAX as u64 {
        return Err(JudeccaError::new(
            "E5001",
            format!("dynamic trace {} exceeds word range", field),
            None,
        ));
    }
    Ok(value as Word)
}

fn parse_trace_optional_u64(value: &str, field: &str) -> Result<Option<u64>, JudeccaError> {
    if value == "-" {
        Ok(None)
    } else {
        Ok(Some(parse_trace_u64(value, field)?))
    }
}

fn parse_trace_optional_string(value: &str) -> Result<Option<String>, JudeccaError> {
    if value == "-" {
        Ok(None)
    } else {
        Ok(Some(decode_string(value)?))
    }
}

pub fn replay_dynamic_trace(
    record: &DynamicTraceRecord,
) -> Result<DynamicReplayResult, JudeccaError> {
    let program = deserialize_bytecode(&record.bytecode)?;
    if program.digest != record.program_digest {
        return Err(JudeccaError::new(
            "E5001",
            "dynamic trace program digest does not match bytecode",
            None,
        ));
    }
    let mut runtime = DynamicRuntime::new_with_memory(
        program,
        record.initial_state,
        record.initial_epoch,
        record.initial_memory.clone(),
    )?;
    if record.initial_revisions.len() != runtime.revisions.len() {
        return Err(dynamic_replay_mismatch("initial revisions"));
    }
    runtime.revisions = record.initial_revisions.clone();
    let mut actual_events = Vec::with_capacity(record.events.len());
    for event in &record.events {
        match event {
            DynamicTraceEvent::Activation(ev) => {
                let candidate_program = deserialize_bytecode(&ev.candidate_bytecode)?;
                if candidate_program.digest != record.program_digest
                    || candidate_program.functions.len() != runtime.program.functions.len()
                {
                    return Err(JudeccaError::new(
                        "E5001",
                        "dynamic trace candidate program differs from original",
                        None,
                    ));
                }
                let slot_index = runtime.dynamic_slot_index(&ev.slot)?;
                let function = candidate_program.functions[slot_index].clone();
                let nodes = runtime.validate_candidate_shape(slot_index, &function)?;
                let candidate = DynamicCandidate {
                    slot: ev.slot.clone(),
                    slot_index: slot_index as u16,
                    base_digest: runtime.program.digest,
                    built_revision: ev.approved_revision,
                    function,
                    digest: ev.candidate_digest,
                    nodes,
                };
                let approved = ApprovedDynamicCandidate {
                    candidate,
                    revision: ev.approved_revision,
                };
                let actual = runtime.code_activate_inner(&ev.slot, ev.expected_revision, approved);
                let actual_revision = actual.as_ref().ok().copied();
                let actual_error = actual.as_ref().err().map(|error| error.code.clone());
                if actual_revision != ev.revision || actual_error != ev.error_code {
                    return Err(dynamic_replay_mismatch("activation"));
                }
                actual_events.push(event.clone());
            }
            DynamicTraceEvent::LiveCall(ev) => {
                let actual = runtime.code_call_live(&ev.slot, &ev.arguments, ev.fuel);
                let actual_snapshot = DynamicCallSnapshot::from_result(&actual);
                if actual_snapshot != ev.result {
                    return Err(dynamic_replay_mismatch("live call"));
                }
                actual_events.push(DynamicTraceEvent::LiveCall(Box::new(DynamicLiveCallEvent {
                    slot: ev.slot.clone(),
                    arguments: ev.arguments.clone(),
                    fuel: ev.fuel,
                    result: actual_snapshot,
                })));
            }
            DynamicTraceEvent::ScalarLiveFast(ev) => {
                let actual = runtime.code_call_live_scalar(ev.slot_str(), ev.args_slice(), ev.fuel);
                let actual_snapshot = DynamicScalarCallSnapshot::from_result(&actual);
                if actual_snapshot.extra.is_some()
                    || actual_snapshot.value != ev.value_opt()
                    || actual_snapshot.value_type != ev.value_type
                    || actual_snapshot.state != ev.state
                    || actual_snapshot.epoch != ev.epoch
                {
                    return Err(dynamic_replay_mismatch("scalar live call"));
                }
                actual_events.push(DynamicTraceEvent::ScalarLiveFast(*ev));
            }
            DynamicTraceEvent::ScalarLiveCall(ev) => {
                let actual = runtime.code_call_live_scalar(&ev.slot, &ev.arguments, ev.fuel);
                let actual_snapshot = DynamicScalarCallSnapshot::from_result(&actual);
                if actual_snapshot != ev.result {
                    return Err(dynamic_replay_mismatch("scalar live call"));
                }
                actual_events.push(make_scalar_live_event_from_parts(
                    ev.slot.clone(),
                    ev.arguments.clone(),
                    ev.fuel,
                    actual_snapshot,
                ));
            }
            DynamicTraceEvent::FixedCall(ev) => {
                let actual = if ev.handle_bytecode.is_empty() {
                    DynamicCallResult {
                        values: Vec::new(),
                        output: Vec::new(),
                        state: runtime.state,
                        epoch: runtime.epoch,
                        memory: runtime.memory.clone(),
                        error: Some(JudeccaError::new(
                            "E7001",
                            "fixed code handle belongs to a different program",
                            None,
                        )),
                    }
                } else {
                    let handle_program = deserialize_bytecode(&ev.handle_bytecode)?;
                    if handle_program.digest != record.program_digest
                        || handle_program.functions.len() != runtime.program.functions.len()
                    {
                        return Err(dynamic_replay_mismatch("fixed handle program"));
                    }
                    let slot_index = runtime.dynamic_slot_index(&ev.slot)?;
                    let function = handle_program.functions[slot_index].clone();
                    runtime.validate_candidate_shape(slot_index, &function)?;
                    let handle = FixedCodeHandle {
                        slot: ev.slot.clone(),
                        revision: ev.revision,
                        base_digest: runtime.program.digest,
                        function,
                    };
                    runtime.code_call_fixed(&handle, &ev.arguments, ev.fuel)
                };
                let actual_snapshot = DynamicCallSnapshot::from_result(&actual);
                if actual_snapshot != ev.result {
                    return Err(dynamic_replay_mismatch("fixed call"));
                }
                actual_events.push(DynamicTraceEvent::FixedCall(Box::new(
                    DynamicFixedCallEvent {
                        slot: ev.slot.clone(),
                        revision: ev.revision,
                        handle_bytecode: ev.handle_bytecode.clone(),
                        arguments: ev.arguments.clone(),
                        fuel: ev.fuel,
                        result: actual_snapshot,
                    },
                )));
            }
            DynamicTraceEvent::ScalarFixedCall(ev) => {
                let actual = if ev.handle_bytecode.is_empty() {
                    DynamicScalarCallResult {
                        value: None,
                        value_type: ev.result.value_type,
                        output: Vec::new(),
                        state: runtime.state,
                        epoch: runtime.epoch,
                        memory: runtime.memory.clone(),
                        error: Some(JudeccaError::new(
                            "E7001",
                            "fixed code handle belongs to a different program",
                            None,
                        )),
                    }
                } else {
                    let handle_program = deserialize_bytecode(&ev.handle_bytecode)?;
                    if handle_program.digest != record.program_digest
                        || handle_program.functions.len() != runtime.program.functions.len()
                    {
                        return Err(dynamic_replay_mismatch("scalar fixed handle program"));
                    }
                    let slot_index = runtime.dynamic_slot_index(&ev.slot)?;
                    let function = handle_program.functions[slot_index].clone();
                    runtime.validate_candidate_shape(slot_index, &function)?;
                    let handle = FixedCodeHandle {
                        slot: ev.slot.clone(),
                        revision: ev.revision,
                        base_digest: runtime.program.digest,
                        function,
                    };
                    runtime.code_call_fixed_scalar(&handle, &ev.arguments, ev.fuel)
                };
                let actual_snapshot = DynamicScalarCallSnapshot::from_result(&actual);
                if actual_snapshot != ev.result {
                    return Err(dynamic_replay_mismatch("scalar fixed call"));
                }
                actual_events.push(DynamicTraceEvent::ScalarFixedCall(Box::new(
                    DynamicScalarFixedCallEvent {
                        slot: ev.slot.clone(),
                        revision: ev.revision,
                        handle_bytecode: ev.handle_bytecode.clone(),
                        arguments: ev.arguments.clone(),
                        fuel: ev.fuel,
                        result: actual_snapshot,
                    },
                )));
            }
        }
    }
    if runtime.state != record.final_state
        || runtime.epoch != record.final_epoch
        || runtime.memory != record.final_memory
    {
        return Err(dynamic_replay_mismatch("final state"));
    }
    Ok(DynamicReplayResult {
        state: runtime.state,
        epoch: runtime.epoch,
        memory: runtime.memory,
        events: actual_events,
    })
}

fn dynamic_replay_mismatch(subject: &str) -> JudeccaError {
    JudeccaError::new(
        "E5001",
        format!("dynamic trace replay mismatch: {}", subject),
        None,
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionScalarValue {
    pub function: String,
    pub value_type: ValueType,
    pub value: u64,
}

#[derive(Clone, Debug)]
pub struct SessionState {
    pub program_digest: u64,
    pub revision: u64,
    pub run_id: u64,
    pub word_width: u8,
    pub state: Word,
    pub epoch: u64,
    pub output: Vec<Word>,
    pub last_value: Option<SessionScalarValue>,
    pub memory: RegionSnapshot,
    pub dynamic_versions: Vec<DynamicCodeVersion>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SaveFailPoint {
    AfterTempCreate,
    AfterWrite,
    AfterFileSync,
    AfterRename,
    BeforeDirectorySync,
    AfterDirectorySync,
}

fn injected_save_failure(
    failpoint: Option<SaveFailPoint>,
    current: SaveFailPoint,
) -> Result<(), JudeccaError> {
    if failpoint == Some(current) {
        return Err(JudeccaError::new(
            "E4002",
            format!("test-injected session save failure at {:?}", current),
            None,
        ));
    }
    Ok(())
}

struct SessionLock {
    path: PathBuf,
}

impl Drop for SessionLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn acquire_session_lock(path: &Path) -> Result<SessionLock, JudeccaError> {
    let lock_path = PathBuf::from(format!("{}.lock", path.display()));
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&lock_path)
        .map_err(|error| {
            if error.kind() == io::ErrorKind::AlreadyExists {
                JudeccaError::new("E4002", "session is locked by another writer", None)
            } else {
                io_error(error)
            }
        })?;
    Ok(SessionLock { path: lock_path })
}

fn io_error(error: io::Error) -> JudeccaError {
    JudeccaError::new("E4002", error.to_string(), None)
}

fn session_text(session: &SessionState) -> Result<String, JudeccaError> {
    let memory = serialize_snapshot(&session.memory)?;
    let (last_function, last_value_type, last_value) = match &session.last_value {
        Some(value) => (
            encode_string(&value.function),
            value.value_type.tag().to_string(),
            value.value.to_string(),
        ),
        None => (String::new(), String::new(), String::new()),
    };
    let version = if session.dynamic_versions.is_empty() {
        3
    } else {
        4
    };
    let mut body = format!(
        "JSTATE {}\nprogram_digest={:016x}\nrevision={}\nrun_id={}\nword_width={}\nstate={}\nepoch={}\noutput={}\nmemory={}\nlast_function={}\nlast_value_type={}\nlast_value={}\n",
        version,
        session.program_digest,
        session.revision,
        session.run_id,
        session.word_width,
        session.state,
        session.epoch,
        hex_encode(&session.output),
        hex_encode(&memory),
        last_function,
        last_value_type,
        last_value,
    );
    let mut seen_slots = HashSet::new();
    for dynamic_version in &session.dynamic_versions {
        if dynamic_version.revision == 0 || !seen_slots.insert(dynamic_version.slot.clone()) {
            return Err(JudeccaError::new(
                "E4002",
                "invalid slot/revision in session dynamic version",
                None,
            ));
        }
        let version_program = deserialize_bytecode(&dynamic_version.bytecode)?;
        if version_program.digest != session.program_digest {
            return Err(JudeccaError::new(
                "E4002",
                "session dynamic version program digest mismatch",
                None,
            ));
        }
        body.push_str(&format!(
            "dynamic_version={}|{}|{}\n",
            encode_string(&dynamic_version.slot),
            dynamic_version.revision,
            hex_encode(&dynamic_version.bytecode),
        ));
    }
    let checksum = fnv1a(body.as_bytes());
    Ok(format!("{}checksum={:016x}\n", body, checksum))
}

pub fn save_session(path: &Path, session: &SessionState) -> Result<(), JudeccaError> {
    save_session_internal(path, session, None, None)
}

/// Atomically replace a session only when the on-disk revision is the one the
/// caller originally loaded.
///
/// This is the normal commit path for execution and patch commands. The lock
/// serializes the comparison with the rename, while the revision check rejects
/// a writer that performed work from a stale snapshot.
pub fn save_session_update(
    path: &Path,
    expected_revision: u64,
    session: &SessionState,
) -> Result<(), JudeccaError> {
    save_session_internal(path, session, None, Some(expected_revision))
}

/// Save a session with an optional deterministic failure injection point.
///
/// The default save path passes None. The explicit hook exists for acceptance
/// tests of the atomic-save recovery contract and is opt-in.
pub fn save_session_with_failpoint(
    path: &Path,
    session: &SessionState,
    failpoint: Option<SaveFailPoint>,
) -> Result<(), JudeccaError> {
    save_session_internal(path, session, failpoint, None)
}

fn save_session_internal(
    path: &Path,
    session: &SessionState,
    failpoint: Option<SaveFailPoint>,
    expected_revision: Option<u64>,
) -> Result<(), JudeccaError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(io_error)?;
    let _lock = acquire_session_lock(path)?;
    if let Some(expected_revision) = expected_revision {
        let current = load_session(path)?;
        let next_revision = expected_revision.checked_add(1).ok_or_else(|| {
            JudeccaError::new("E4001", "session revision overflow", None)
        })?;
        let next_run_id = current.run_id.checked_add(1).ok_or_else(|| {
            JudeccaError::new("E4001", "session run ID overflow", None)
        })?;
        if current.revision != expected_revision
            || session.revision != next_revision
            || session.run_id != next_run_id
            || current.program_digest != session.program_digest
        {
            return Err(JudeccaError::new(
                "E4001",
                format!(
                    "session revision conflict: expected={} actual={}",
                    expected_revision, current.revision
                ),
                None,
            ));
        }
    }
    let text = session_text(session)?;
    let temp = path.with_extension(format!("tmp.{}.{}", std::process::id(), session.run_id));
    let mut file = match File::create(&temp) {
        Ok(file) => file,
        Err(error) => return Err(io_error(error)),
    };
    if let Err(error) = injected_save_failure(failpoint, SaveFailPoint::AfterTempCreate) {
        let _ = fs::remove_file(&temp);
        return Err(error);
    }
    if let Err(error) = file.write_all(text.as_bytes()) {
        let _ = fs::remove_file(&temp);
        return Err(io_error(error));
    }
    if let Err(error) = injected_save_failure(failpoint, SaveFailPoint::AfterWrite) {
        let _ = fs::remove_file(&temp);
        return Err(error);
    }
    if let Err(error) = file.sync_all() {
        let _ = fs::remove_file(&temp);
        return Err(io_error(error));
    }
    if let Err(error) = injected_save_failure(failpoint, SaveFailPoint::AfterFileSync) {
        let _ = fs::remove_file(&temp);
        return Err(error);
    }
    if let Err(error) = fs::rename(&temp, path) {
        let _ = fs::remove_file(&temp);
        return Err(io_error(error));
    }
    if let Err(error) = injected_save_failure(failpoint, SaveFailPoint::AfterRename) {
        return Err(error);
    }
    if let Err(error) = injected_save_failure(failpoint, SaveFailPoint::BeforeDirectorySync) {
        return Err(error);
    }
    if let Err(error) = File::open(parent).and_then(|directory| directory.sync_all()) {
        return Err(io_error(error));
    }
    injected_save_failure(failpoint, SaveFailPoint::AfterDirectorySync)
}

pub fn load_session(path: &Path) -> Result<SessionState, JudeccaError> {
    let bytes = fs::read(path).map_err(io_error)?;
    if bytes.len() > 64 << 20 {
        return Err(JudeccaError::new(
            "E6001",
            "session file is too large",
            None,
        ));
    }
    let text = String::from_utf8(bytes)
        .map_err(|_| JudeccaError::new("E5001", "session is not valid UTF-8", None))?;
    let lines = text.lines().collect::<Vec<_>>();
    let version = lines
        .first()
        .and_then(|line| line.strip_prefix("JSTATE "))
        .and_then(|value| value.parse::<u8>().ok());
    if lines.len() < 9 || !matches!(version, Some(1 | 2 | 3 | 4)) {
        return Err(JudeccaError::new(
            "E5001",
            "invalid JSTATE magic/version",
            None,
        ));
    }
    let mut fields = HashMap::new();
    let mut dynamic_version_fields = Vec::new();
    for line in &lines[1..] {
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| JudeccaError::new("E5001", "corrupted session field", None))?;
        if key == "dynamic_version" {
            dynamic_version_fields.push(value.to_owned());
        } else {
            fields.insert(key, value);
        }
    }
    let checksum_text = lines[..lines.len() - 1]
        .iter()
        .map(|line| format!("{}\n", line))
        .collect::<String>();
    let expected = u64::from_str_radix(fields.get("checksum").copied().unwrap_or(""), 16)
        .map_err(|_| JudeccaError::new("E5001", "corrupted session checksum", None))?;
    if fnv1a(checksum_text.as_bytes()) != expected {
        return Err(JudeccaError::new(
            "E5001",
            "session checksum mismatch",
            None,
        ));
    }
    let program_digest =
        u64::from_str_radix(fields.get("program_digest").copied().unwrap_or(""), 16).map_err(
            |_| JudeccaError::new("E5001", "corrupted session program digest", None),
        )?;
    if !dynamic_version_fields.is_empty() && version != Some(4) {
        return Err(JudeccaError::new(
            "E5001",
            "JSTATE 1/2/3 cannot contain dynamic versions",
            None,
        ));
    }
    let memory = if matches!(version, Some(2 | 3 | 4)) {
        let encoded = fields
            .get("memory")
            .copied()
            .ok_or_else(|| JudeccaError::new("E5001", "missing session memory", None))?;
        deserialize_snapshot(&hex_decode(encoded)?)?
    } else {
        RegionSnapshot::empty(RegionId(0))
    };
    if memory.region != RegionId(0) {
        return Err(JudeccaError::new(
            "E5001",
            "session currently only supports restoring bytes region 0",
            None,
        ));
    }
    let last_value = if matches!(version, Some(3 | 4)) {
        let encoded_function = fields
            .get("last_function")
            .copied()
            .ok_or_else(|| JudeccaError::new("E5001", "missing session last_function", None))?;
        let encoded_type = fields.get("last_value_type").copied().ok_or_else(|| {
            JudeccaError::new("E5001", "missing session last_value_type", None)
        })?;
        let encoded_value = fields
            .get("last_value")
            .copied()
            .ok_or_else(|| JudeccaError::new("E5001", "missing session last_value", None))?;
        if encoded_function.is_empty() && encoded_type.is_empty() && encoded_value.is_empty() {
            None
        } else {
            let function = decode_string(encoded_function)?;
            if function.is_empty() {
                return Err(JudeccaError::new(
                    "E5001",
                    "session last_function is empty",
                    None,
                ));
            }
            let type_tag = encoded_type.parse::<u8>().map_err(|_| {
                JudeccaError::new("E5001", "corrupted session last_value_type", None)
            })?;
            let value_type = ValueType::from_tag(type_tag)?;
            let value = encoded_value.parse::<u64>().map_err(|_| {
                JudeccaError::new("E5001", "corrupted session last_value", None)
            })?;
            let valid = match value_type {
                ValueType::Word => value <= u64::from(Word::MAX),
                ValueType::Bool => value <= 1,
                ValueType::U16 => value <= u64::from(u16::MAX),
                ValueType::U32 => value <= u64::from(u32::MAX),
                ValueType::U64 => true,
                _ => false,
            };
            if !valid {
                return Err(JudeccaError::new(
                    "E5001",
                    "session scalar value out of type range",
                    None,
                ));
            }
            Some(SessionScalarValue {
                function,
                value_type,
                value,
            })
        }
    } else {
        None
    };
    let mut dynamic_versions = Vec::new();
    let mut seen_slots = HashSet::new();
    if dynamic_version_fields.len() > MAX_DYNAMIC_NODES {
        return Err(JudeccaError::new(
            "E6001",
            "too many session dynamic versions",
            None,
        ));
    }
    for encoded in dynamic_version_fields {
        let pieces = encoded.split('|').collect::<Vec<_>>();
        if pieces.len() != 3 {
            return Err(JudeccaError::new(
                "E5001",
                "corrupted session dynamic version format",
                None,
            ));
        }
        let slot = decode_string(pieces[0])?;
        let revision = pieces[1].parse::<u64>().map_err(|_| {
            JudeccaError::new(
                "E5001",
                "corrupted session dynamic version revision",
                None,
            )
        })?;
        let bytecode = hex_decode(pieces[2])?;
        if slot.is_empty() || revision == 0 || !seen_slots.insert(slot.clone()) {
            return Err(JudeccaError::new(
                "E5001",
                "corrupted slot/revision in session dynamic version",
                None,
            ));
        }
        let version_program = deserialize_bytecode(&bytecode)?;
        if version_program.digest != program_digest {
            return Err(JudeccaError::new(
                "E5001",
                "session dynamic version program digest mismatch",
                None,
            ));
        }
        dynamic_versions.push(DynamicCodeVersion {
            slot,
            revision,
            bytecode,
        });
    }

    Ok(SessionState {
        program_digest,
        revision: fields
            .get("revision")
            .and_then(|v| v.parse().ok())
            .ok_or_else(|| JudeccaError::new("E5001", "corrupted session revision", None))?,
        run_id: fields
            .get("run_id")
            .and_then(|v| v.parse().ok())
            .ok_or_else(|| JudeccaError::new("E5001", "corrupted session run_id", None))?,
        word_width: fields
            .get("word_width")
            .and_then(|v| v.parse().ok())
            .ok_or_else(|| JudeccaError::new("E5001", "corrupted session word width", None))?,
        state: fields
            .get("state")
            .and_then(|v| v.parse().ok())
            .ok_or_else(|| JudeccaError::new("E5001", "corrupted session state", None))?,
        epoch: fields
            .get("epoch")
            .and_then(|v| v.parse().ok())
            .ok_or_else(|| JudeccaError::new("E5001", "corrupted session epoch", None))?,
        output: hex_decode(fields.get("output").copied().unwrap_or(""))?,
        last_value,
        memory,
        dynamic_versions,
    })
}

pub fn new_session(program: &BytecodeProgram, state: Word) -> SessionState {
    SessionState {
        program_digest: program.digest,
        revision: 0,
        run_id: 0,
        word_width: program.word_width,
        state,
        epoch: 0,
        output: Vec::new(),
        last_value: None,
        memory: RegionSnapshot::empty(RegionId(0)),
        dynamic_versions: Vec::new(),
    }
}

fn fmt_sequence(sequence: &[Stmt], indent: usize, output: &mut String) {
    let pad = "    ".repeat(indent);
    for stmt in sequence {
        output.push_str(&pad);
        match stmt {
            Stmt::Literal {
                value: Value::Word(value),
                ..
            } => output.push_str(&value.to_string()),
            Stmt::Literal {
                value: Value::Bool(value),
                ..
            } => output.push_str(if *value { "true" } else { "false" }),
            Stmt::Literal {
                value: Value::Bytes(_),
                ..
            } => output.push_str("<bytes>"),
            Stmt::Literal {
                value: Value::Utf8(_),
                ..
            } => output.push_str("<utf8>"),
            Stmt::Literal {
                value: Value::Array(_),
                ..
            } => output.push_str("<array>"),
            Stmt::Literal {
                value: Value::U16(_),
                ..
            } => output.push_str("<u16>"),
            Stmt::Literal {
                value: Value::U32(_),
                ..
            } => output.push_str("<u32>"),
            Stmt::Literal {
                value: Value::U64(_),
                ..
            } => output.push_str("<u64>"),
            Stmt::Literal {
                value: Value::ArrayU16(_),
                ..
            } => output.push_str("<array_u16>"),
            Stmt::Literal {
                value: Value::ArrayU32(_),
                ..
            } => output.push_str("<array_u32>"),
            Stmt::Literal {
                value: Value::ArrayU64(_),
                ..
            } => output.push_str("<array_u64>"),
            Stmt::Literal {
                value: Value::Result { .. },
                ..
            } => output.push_str("<result>"),
            Stmt::Literal {
                value: Value::Record { .. },
                ..
            } => output.push_str("<record>"),
            Stmt::Ident { name, .. } => output.push_str(name),
            Stmt::Op { op, .. } => output.push_str(op),
            Stmt::Call { name, .. } => {
                output.push(':');
                output.push_str(name);
            }
            Stmt::Store { name, .. } => {
                output.push_str("-> ");
                output.push_str(name);
            }
            Stmt::Local { name, init, .. } => {
                output.push('[');
                output.push_str(name);
                output.push_str("::");
                output.push('\n');
                fmt_sequence(init, indent + 1, output);
                output.push_str(&pad);
                output.push(']');
            }
            Stmt::Snapshot { body, .. } => {
                output.push_str("@{\n");
                fmt_sequence(body, indent + 1, output);
                output.push_str(&pad);
                output.push('}');
            }
            Stmt::Branch {
                then_body,
                else_body,
                ..
            } => {
                output.push_str("?{\n");
                fmt_sequence(then_body, indent + 1, output);
                output.push_str(&pad);
                output.push_str("}:{\n");
                fmt_sequence(else_body, indent + 1, output);
                output.push_str(&pad);
                output.push('}');
            }
            Stmt::Repeat { count, body, .. } => {
                output.push_str(&count.to_string());
                output.push_str(" #{\n");
                fmt_sequence(body, indent + 1, output);
                output.push_str(&pad);
                output.push('}');
            }
            Stmt::HostCall { id, argc, .. } => {
                output.push_str(&format!("$hc<{id},{argc}>"));
            }
        }
        output.push_str(";\n");
    }
}

pub fn format_program(program: &Program) -> String {
    let mut output = format!("%u{};\n", program.word_width);
    for import in &program.imports {
        output.push_str("import ");
        output.push_str(&import.name);
        output.push_str(";\n");
    }
    for record in &program.records {
        output.push_str("record ");
        output.push_str(&record.name);
        output.push_str(" {\n");
        for field in &record.fields {
            output.push_str("    ");
            output.push_str(&field.name);
            output.push(':');
            output.push_str(field.ty.name());
            output.push_str(";\n");
        }
        output.push_str("};\n");
    }
    for function in &program.functions {
        output.push(':');
        output.push_str(&function.name);
        output.push('<');
        for (index, param) in function.params.iter().enumerate() {
            if index > 0 {
                output.push(' ');
            }
            output.push_str(&param.name);
            if param.ty != ValueType::Word {
                output.push(':');
                output.push_str(&format_type_name(program, param.ty));
            }
        }
        output.push('>');
        if let Some(ty) = function.return_type {
            output.push_str(" -> ");
            output.push_str(&format_type_name(program, ty));
        }
        if function.dynamic {
            output.push_str(" [dynamic]");
        }
        output.push_str(" {\n");
        fmt_sequence(&function.body, 1, &mut output);
        output.push_str("};\n");
    }
    fmt_sequence(&program.body, 0, &mut output);
    output
}

fn format_type_name(program: &Program, ty: ValueType) -> String {
    match ty {
        ValueType::Record(schema) if schema != 0 => program
            .records
            .get(schema as usize - 1)
            .map(|record| record.name.clone())
            .unwrap_or_else(|| ty.name().to_owned()),
        _ => ty.name().to_owned(),
    }
}

struct OracleByteSlot {
    generation: u32,
    value: Option<Vec<u8>>,
    retired: bool,
}

struct OracleBytes {
    slots: Vec<OracleByteSlot>,
    active_elements: usize,
}

impl OracleBytes {
    fn new() -> Self {
        Self {
            slots: Vec::new(),
            active_elements: 0,
        }
    }

    fn alloc(&mut self, length: Word) -> Result<LogicalHandle, JudeccaError> {
        self.alloc_payload(vec![0; length as usize])
    }

    fn alloc_payload(&mut self, value: Vec<u8>) -> Result<LogicalHandle, JudeccaError> {
        let length = value.len();
        let new_total = self
            .active_elements
            .checked_add(length)
            .ok_or_else(|| JudeccaError::new("E6001", "oracle bytes accounting overflow", None))?;
        if new_total > MAX_LOGICAL_HEAP {
            return Err(JudeccaError::new(
                "E6001",
                "oracle logical heap limit exceeded",
                None,
            ));
        }
        let slot_index = if let Some(index) = self
            .slots
            .iter()
            .position(|slot| slot.value.is_none() && !slot.retired)
        {
            index
        } else {
            if self.slots.len() >= memory::DEFAULT_MAX_OBJECTS
                || self.slots.len() >= u32::MAX as usize
            {
                return Err(JudeccaError::new(
                    "E6001",
                    "oracle region object count limit exceeded",
                    None,
                ));
            }
            let index = self.slots.len();
            self.slots.push(OracleByteSlot {
                generation: 1,
                value: Some(value),
                retired: false,
            });
            self.active_elements = new_total;
            return Ok(LogicalHandle::new(RegionId(0), 1, index as u32));
        };

        let generation = self.slots[slot_index].generation;
        self.slots[slot_index].value = Some(value);
        self.active_elements = new_total;
        Ok(LogicalHandle::new(
            RegionId(0),
            generation,
            slot_index as u32,
        ))
    }

    fn validate(&self, handle: LogicalHandle) -> Result<usize, JudeccaError> {
        if handle.region != RegionId(0) {
            return Err(JudeccaError::new(
                "E3101",
                "oracle handle belongs to a different region",
                None,
            ));
        }
        let index = handle.object as usize;
        let slot = self
            .slots
            .get(index)
            .ok_or_else(|| JudeccaError::new("E3101", "oracle unknown handle", None))?;
        if slot.retired || slot.value.is_none() || slot.generation != handle.generation {
            return Err(JudeccaError::new("E3101", "oracle stale handle", None));
        }
        Ok(index)
    }

    fn len(&self, handle: LogicalHandle) -> Result<usize, JudeccaError> {
        let index = self.validate(handle)?;
        Ok(self.slots[index].value.as_ref().map_or(0, Vec::len))
    }

    fn slice(&self, handle: LogicalHandle) -> Result<&[u8], JudeccaError> {
        let index = self.validate(handle)?;
        self.slots[index]
            .value
            .as_deref()
            .ok_or_else(|| JudeccaError::new("E3101", "oracle stale handle", None))
    }

    fn get(&self, handle: LogicalHandle, index: usize) -> Result<u8, JudeccaError> {
        let slot_index = self.validate(handle)?;
        self.slots[slot_index]
            .value
            .as_ref()
            .and_then(|values| values.get(index))
            .copied()
            .ok_or_else(|| JudeccaError::new("E3101", "oracle bytes bounds", None))
    }

    fn set(&mut self, handle: LogicalHandle, index: usize, value: u8) -> Result<(), JudeccaError> {
        let slot_index = self.validate(handle)?;
        self.slots[slot_index]
            .value
            .as_mut()
            .and_then(|values| values.get_mut(index))
            .map(|target| *target = value)
            .ok_or_else(|| JudeccaError::new("E3101", "oracle bytes bounds", None))
    }

    fn free(&mut self, handle: LogicalHandle) -> Result<(), JudeccaError> {
        let index = self.validate(handle)?;
        let slot = &mut self.slots[index];
        let values = slot
            .value
            .take()
            .ok_or_else(|| JudeccaError::new("E3101", "oracle already freed", None))?;
        self.active_elements -= values.len();
        if slot.generation == u32::MAX {
            slot.retired = true;
        } else {
            slot.generation += 1;
        }
        Ok(())
    }

    fn snapshot(&self) -> RegionSnapshot {
        RegionSnapshot {
            region: RegionId(0),
            slots: self
                .slots
                .iter()
                .map(|slot| memory::RegionSlotSnapshot {
                    generation: slot.generation,
                    value: slot.value.clone(),
                    retired: slot.retired,
                })
                .collect(),
        }
    }
}

fn oracle_utf8_scalar_count(bytes: &[u8]) -> Result<usize, JudeccaError> {
    let mut index = 0usize;
    let mut count = 0usize;
    while index < bytes.len() {
        let first = bytes[index];
        let width = match first {
            0x00..=0x7f => 1,
            0xc2..=0xdf => 2,
            0xe0..=0xef => 3,
            0xf0..=0xf4 => 4,
            _ => {
                return Err(JudeccaError::new(
                    "E3001",
                    "invalid UTF-8 byte sequence",
                    None,
                ))
            }
        };
        let end = index
            .checked_add(width)
            .ok_or_else(|| JudeccaError::new("E3001", "UTF-8 length calculation overflow", None))?;
        if end > bytes.len() {
            return Err(JudeccaError::new(
                "E3001",
                "invalid UTF-8 byte sequence",
                None,
            ));
        }
        if width >= 2 {
            let second = bytes[index + 1];
            if !(0x80..=0xbf).contains(&second)
                || (first == 0xe0 && second < 0xa0)
                || (first == 0xed && second > 0x9f)
                || (first == 0xf0 && second < 0x90)
                || (first == 0xf4 && second > 0x8f)
            {
                return Err(JudeccaError::new(
                    "E3001",
                    "invalid UTF-8 byte sequence",
                    None,
                ));
            }
            for byte in &bytes[index + 2..end] {
                if !(0x80..=0xbf).contains(byte) {
                    return Err(JudeccaError::new(
                        "E3001",
                        "invalid UTF-8 byte sequence",
                        None,
                    ));
                }
            }
        }
        count = count.checked_add(1).ok_or_else(|| {
            JudeccaError::new("E3001", "UTF-8 scalar count calculation overflow", None)
        })?;
        index = end;
    }
    Ok(count)
}

fn oracle_decode_fixed_width(bytes: &[u8], width: usize) -> Result<u64, JudeccaError> {
    if bytes.len() != width {
        return Err(JudeccaError::new(
            "E3001",
            format!("oracle fixed-width integer needs {} bytes", width),
            None,
        ));
    }
    let mut value = 0u64;
    let mut shift = 0u32;
    for byte in bytes {
        value |= (*byte as u64) << shift;
        shift += 8;
    }
    Ok(value)
}

fn oracle_encode_fixed_width(value: u64, width: usize) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(width);
    let mut remaining = value;
    for _ in 0..width {
        bytes.push((remaining & 0xff) as u8);
        remaining >>= 8;
    }
    bytes
}

fn oracle_typed_array_byte_len(length: Word, width: usize) -> Result<usize, JudeccaError> {
    (length as usize)
        .checked_mul(width)
        .ok_or_else(|| JudeccaError::new("E6001", "oracle typed array byte overflow", None))
}

fn oracle_typed_array_element_count(byte_len: usize, width: usize) -> Result<usize, JudeccaError> {
    if width == 0 || byte_len % width != 0 {
        return Err(JudeccaError::new(
            "E3101",
            "oracle typed array payload width is invalid",
            None,
        ));
    }
    Ok(byte_len / width)
}

fn oracle_typed_array_range(
    index: Word,
    width: usize,
    byte_len: usize,
) -> Result<(usize, usize), JudeccaError> {
    let start = (index as usize)
        .checked_mul(width)
        .ok_or_else(|| JudeccaError::new("E3101", "oracle typed array index overflow", None))?;
    let end = start
        .checked_add(width)
        .ok_or_else(|| JudeccaError::new("E3101", "oracle typed array index overflow", None))?;
    if end > byte_len {
        return Err(JudeccaError::new(
            "E3101",
            "oracle typed array index is out of bounds",
            None,
        ));
    }
    Ok((start, end))
}

fn oracle_fixed_mask(width: u8) -> u64 {
    match width {
        16 => 0xffff,
        32 => 0xffff_ffff,
        64 => u64::MAX,
        _ => 0,
    }
}

fn oracle_fixed_binary_value(
    width: u8,
    operator: &str,
    lhs: u64,
    rhs: u64,
) -> Result<u64, JudeccaError> {
    let mask = oracle_fixed_mask(width);
    let lhs = lhs & mask;
    let rhs = rhs & mask;
    let result = match operator {
        "+" => lhs.wrapping_add(rhs),
        "-" => lhs.wrapping_sub(rhs),
        "*" => lhs.wrapping_mul(rhs),
        "/" => {
            if rhs == 0 {
                return Err(JudeccaError::new(
                    "E3001",
                    "oracle fixed division by zero",
                    None,
                ));
            }
            lhs / rhs
        }
        "%" => {
            if rhs == 0 {
                return Err(JudeccaError::new(
                    "E3001",
                    "oracle fixed remainder by zero",
                    None,
                ));
            }
            lhs % rhs
        }
        "^" => lhs ^ rhs,
        "&" => lhs & rhs,
        "|" => lhs | rhs,
        "<<" => {
            if rhs >= width as u64 {
                return Err(JudeccaError::new("E3001", "oracle fixed shift", None));
            }
            lhs << (rhs as u32)
        }
        ">>" => {
            if rhs >= width as u64 {
                return Err(JudeccaError::new("E3001", "oracle fixed shift", None));
            }
            lhs >> (rhs as u32)
        }
        _ => {
            return Err(JudeccaError::new(
                "E9001",
                format!("oracle unknown fixed binary opcode {}", operator),
                None,
            ))
        }
    };
    Ok(result & mask)
}

fn oracle_fixed_compare_value(operator: &str, lhs: u64, rhs: u64) -> Result<bool, JudeccaError> {
    match operator {
        "=" => Ok(lhs == rhs),
        "!=" => Ok(lhs != rhs),
        "<" => Ok(lhs < rhs),
        "<=" => Ok(lhs <= rhs),
        ">" => Ok(lhs > rhs),
        ">=" => Ok(lhs >= rhs),
        _ => Err(JudeccaError::new(
            "E9001",
            format!("oracle unknown fixed compare opcode {}", operator),
            None,
        )),
    }
}

fn oracle_pop_fixed(stack: &mut Vec<Value>, width: u8, span: &Span) -> Result<u64, JudeccaError> {
    let value = stack
        .pop()
        .ok_or_else(|| JudeccaError::at("E2001", "oracle fixed operand", span))?;
    match (width, value) {
        (16, Value::U16(value)) => Ok(value as u64),
        (32, Value::U32(value)) => Ok(value as u64),
        (64, Value::U64(value)) => Ok(value),
        (16 | 32 | 64, _) => Err(JudeccaError::at(
            "E2002",
            format!("oracle u{} operand type", width),
            span,
        )),
        _ => Err(JudeccaError::at(
            "E5001",
            "oracle unsupported fixed width",
            span,
        )),
    }
}

fn oracle_fixed_value(width: u8, value: u64, span: &Span) -> Result<Value, JudeccaError> {
    match width {
        16 => Ok(Value::U16(value as u16)),
        32 => Ok(Value::U32(value as u32)),
        64 => Ok(Value::U64(value)),
        _ => Err(JudeccaError::at(
            "E5001",
            "oracle unsupported fixed width",
            span,
        )),
    }
}

fn oracle_advance(state: &mut Word, epoch: &mut u64) -> Result<(), JudeccaError> {
    if *epoch == u64::MAX {
        return Err(JudeccaError::new("E3001", "epoch overflow", None));
    }
    *state = state.wrapping_mul(5).wrapping_add(1);
    *epoch += 1;
    Ok(())
}

fn oracle_rotate_left_word(value: Word, amount: Word) -> Word {
    let shift = amount & 7;
    if shift == 0 {
        value
    } else {
        ((value << shift) | (value >> (8 - shift))) as Word
    }
}

fn oracle_state_op_value(
    variant: u8,
    lhs: Word,
    rhs: Word,
    state: Word,
    span: &Span,
) -> Result<Word, JudeccaError> {
    let value = match variant {
        0 => lhs.wrapping_add(rhs).wrapping_add(state),
        1 => lhs ^ oracle_rotate_left_word(rhs ^ state, state & 7),
        2 => lhs
            .wrapping_add(rhs)
            .wrapping_mul(state.wrapping_mul(2).wrapping_add(1)),
        3 => match state & 3 {
            0 => lhs.wrapping_add(rhs).wrapping_add(state),
            1 => lhs ^ oracle_rotate_left_word(rhs ^ state, state & 7),
            2 => lhs
                .wrapping_add(rhs)
                .wrapping_mul(state.wrapping_mul(2).wrapping_add(1)),
            3 => oracle_rotate_left_word(lhs.wrapping_add(rhs), state & 7) ^ state,
            _ => unreachable!(),
        },
        _ => return Err(JudeccaError::at("E9001", "oracle state opcode", span)),
    };
    Ok(value)
}

fn oracle_eval_record_builtin(
    name: &str,
    records: &[RecordDecl],
    stack: &mut Vec<Value>,
    span: &Span,
) -> Result<(), JudeccaError> {
    let (schema, builtin) = record_builtin_parts(name, records)
        .ok_or_else(|| JudeccaError::at("E2002", "oracle unknown record builtin", span))?;
    let expected_len = records[schema as usize - 1].fields.len();
    match builtin {
        RecordBuiltin::Make => {
            let mut fields = [0; MAX_RECORD_FIELDS];
            for field in (0..expected_len).rev() {
                fields[field] = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle record constructor", span))?
                {
                    Value::Word(value) => value,
                    _ => return Err(JudeccaError::at("E2002", "oracle record field type", span)),
                };
            }
            stack.push(Value::Record {
                schema,
                fields,
                len: expected_len as u8,
            });
        }
        RecordBuiltin::Get(field) => {
            let (actual_schema, fields, len) = match stack
                .pop()
                .ok_or_else(|| JudeccaError::at("E2001", "oracle record getter", span))?
            {
                Value::Record {
                    schema,
                    fields,
                    len,
                } => (schema, fields, len),
                _ => return Err(JudeccaError::at("E2002", "oracle record getter type", span)),
            };
            if actual_schema != schema
                || len as usize != expected_len
                || field as usize >= expected_len
            {
                return Err(JudeccaError::at(
                    "E2002",
                    "oracle record schema/field mismatch",
                    span,
                ));
            }
            stack.push(Value::Word(fields[field as usize]));
        }
        RecordBuiltin::With(field) => {
            let value = match stack
                .pop()
                .ok_or_else(|| JudeccaError::at("E2001", "oracle record update value", span))?
            {
                Value::Word(value) => value,
                _ => return Err(JudeccaError::at("E2002", "oracle record update type", span)),
            };
            let (actual_schema, mut fields, len) = match stack
                .pop()
                .ok_or_else(|| JudeccaError::at("E2001", "oracle record update record", span))?
            {
                Value::Record {
                    schema,
                    fields,
                    len,
                } => (schema, fields, len),
                _ => {
                    return Err(JudeccaError::at(
                        "E2002",
                        "oracle record update record type",
                        span,
                    ))
                }
            };
            if actual_schema != schema
                || len as usize != expected_len
                || field as usize >= expected_len
            {
                return Err(JudeccaError::at(
                    "E2002",
                    "oracle record schema/field mismatch",
                    span,
                ));
            }
            fields[field as usize] = value;
            stack.push(Value::Record {
                schema,
                fields,
                len,
            });
        }
    }
    Ok(())
}

enum OracleControl {
    Code {
        code: Rc<[Stmt]>,
        pc: usize,
    },
    Repeat {
        body: Rc<[Stmt]>,
        remaining: u64,
    },
    SnapshotEnd {
        outer_locals: HashMap<String, Value>,
        commits: bool,
    },
    LocalEnd {
        name: String,
        span: Span,
        outer_stack: Vec<Value>,
    },
}

struct OracleFrame {
    controls: Vec<OracleControl>,
    stack: Vec<Value>,
    locals: HashMap<String, Value>,
    snapshot: Option<Word>,
    call_depth: usize,
}

struct OracleCall {
    function: Function,
    args: Vec<Value>,
    snapshot: Option<Word>,
}

enum OracleAction {
    Continue,
    Call(OracleCall),
}

fn oracle_next_statement(
    frame: &mut OracleFrame,
    state: &mut Word,
    epoch: &mut u64,
) -> Result<Option<Stmt>, JudeccaError> {
    enum ControlAction {
        Pop,
        Statement(Stmt),
        PushCode(Rc<[Stmt]>),
        FinishSnapshot {
            outer_locals: HashMap<String, Value>,
            commits: bool,
        },
        FinishLocal {
            name: String,
            span: Span,
            outer_stack: Vec<Value>,
        },
    }

    loop {
        let action = {
            let Some(control) = frame.controls.last_mut() else {
                return Ok(None);
            };
            match control {
                OracleControl::Code { code, pc } => {
                    if *pc >= code.len() {
                        ControlAction::Pop
                    } else {
                        let statement = code[*pc].clone();
                        *pc += 1;
                        ControlAction::Statement(statement)
                    }
                }
                OracleControl::Repeat { body, remaining } => {
                    if *remaining == 0 {
                        ControlAction::Pop
                    } else {
                        *remaining -= 1;
                        ControlAction::PushCode(body.clone())
                    }
                }
                OracleControl::SnapshotEnd {
                    outer_locals,
                    commits,
                } => ControlAction::FinishSnapshot {
                    outer_locals: std::mem::take(outer_locals),
                    commits: *commits,
                },
                OracleControl::LocalEnd {
                    name,
                    span,
                    outer_stack,
                } => ControlAction::FinishLocal {
                    name: name.clone(),
                    span: span.clone(),
                    outer_stack: std::mem::take(outer_stack),
                },
            }
        };

        match action {
            ControlAction::Pop => {
                frame.controls.pop();
            }
            ControlAction::Statement(statement) => return Ok(Some(statement)),
            ControlAction::PushCode(code) => {
                frame.controls.push(OracleControl::Code { code, pc: 0 });
            }
            ControlAction::FinishSnapshot {
                outer_locals,
                commits,
            } => {
                frame.controls.pop();
                if commits {
                    frame.locals = outer_locals;
                    frame.snapshot = None;
                    oracle_advance(state, epoch)?;
                } else {
                    frame
                        .locals
                        .retain(|name, _| outer_locals.contains_key(name));
                }
            }
            ControlAction::FinishLocal {
                name,
                span,
                outer_stack,
            } => {
                frame.controls.pop();
                let value = if frame.stack.len() == 1 {
                    frame.stack.pop().unwrap()
                } else {
                    return Err(JudeccaError::at("E2001", "oracle local initializer", &span));
                };
                frame.stack = outer_stack;
                frame.locals.insert(name, value);
            }
        }
    }
}

fn oracle_execute(
    program: &Program,
    functions: &HashMap<String, Function>,
    state: &mut Word,
    epoch: &mut u64,
    output: &mut Vec<Word>,
    fuel: &mut u64,
    memory: &mut OracleBytes,
) -> Result<Vec<Value>, JudeccaError> {
    let mut frames = vec![OracleFrame {
        controls: vec![OracleControl::Code {
            code: Rc::from(program.body.to_vec()),
            pc: 0,
        }],
        stack: Vec::new(),
        locals: HashMap::new(),
        snapshot: None,
        call_depth: 0,
    }];

    loop {
        let statement = {
            let frame = frames
                .last_mut()
                .ok_or_else(|| JudeccaError::new("E5001", "oracle frame stack is empty", None))?;
            oracle_next_statement(frame, state, epoch)?
        };

        let Some(statement) = statement else {
            let frame = frames
                .pop()
                .ok_or_else(|| JudeccaError::new("E5001", "oracle frame stack is empty", None))?;
            if let Some(caller) = frames.last_mut() {
                caller.stack.extend(frame.stack);
                continue;
            }
            return Ok(frame.stack);
        };

        if *fuel == 0 {
            return Err(JudeccaError::new("E6001", "oracle fuel exhausted", None));
        }
        *fuel -= 1;

        let action = {
            let frame = frames
                .last_mut()
                .ok_or_else(|| JudeccaError::new("E5001", "oracle frame stack is empty", None))?;
            oracle_execute_statement(
                &statement,
                &mut frame.stack,
                &mut frame.locals,
                functions,
                &program.records,
                memory,
                state,
                epoch,
                &mut frame.snapshot,
                output,
                &mut frame.controls,
            )?
        };

        match action {
            OracleAction::Continue => {}
            OracleAction::Call(call) => {
                let call_depth =
                    frames
                        .last()
                        .map(|frame| frame.call_depth + 1)
                        .ok_or_else(|| {
                            JudeccaError::new("E5001", "oracle frame stack is empty", None)
                        })?;
                if call_depth > MAX_CALL_DEPTH {
                    return Err(JudeccaError::new("E6001", "call depth exceeded", None));
                }
                let mut locals = HashMap::new();
                for (param, value) in call.function.params.iter().zip(call.args) {
                    locals.insert(param.name.clone(), value);
                }
                frames.push(OracleFrame {
                    controls: vec![OracleControl::Code {
                        code: Rc::from(call.function.body.to_vec()),
                        pc: 0,
                    }],
                    stack: Vec::new(),
                    locals,
                    snapshot: call.snapshot,
                    call_depth,
                });
            }
        }
    }
}

fn oracle_execute_statement(
    statement: &Stmt,
    stack: &mut Vec<Value>,
    locals: &mut HashMap<String, Value>,
    functions: &HashMap<String, Function>,
    records: &[RecordDecl],
    memory: &mut OracleBytes,
    state: &mut Word,
    epoch: &mut u64,
    snapshot: &mut Option<Word>,
    output: &mut Vec<Word>,
    controls: &mut Vec<OracleControl>,
) -> Result<OracleAction, JudeccaError> {
    match statement {
        Stmt::Literal { value, .. } => stack.push(value.clone()),
        Stmt::Ident { name, span } => stack.push(
            locals
                .get(name)
                .cloned()
                .ok_or_else(|| JudeccaError::at("E2002", "oracle unknown local", span))?,
        ),
        Stmt::Local { name, init, span } => {
            let outer_stack = std::mem::take(stack);
            controls.push(OracleControl::LocalEnd {
                name: name.clone(),
                span: span.clone(),
                outer_stack,
            });
            controls.push(OracleControl::Code {
                code: Rc::from(init.to_vec()),
                pc: 0,
            });
        }
        Stmt::Store { name, span } => {
            let value = stack
                .pop()
                .ok_or_else(|| JudeccaError::at("E2001", "oracle store stack", span))?;
            if !locals.contains_key(name) {
                return Err(JudeccaError::at("E2002", "oracle unknown store", span));
            }
            locals.insert(name.clone(), value);
        }
        Stmt::Op { op, span } => match op.as_str() {
            "~" | "~0" | "~1" | "~2" | "~3" => {
                let rhs = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle state rhs", span))?
                {
                    Value::Word(v) => v,
                    _ => return Err(JudeccaError::at("E2002", "oracle state type", span)),
                };
                let lhs = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle state lhs", span))?
                {
                    Value::Word(v) => v,
                    _ => return Err(JudeccaError::at("E2002", "oracle state type", span)),
                };
                let captured = (*snapshot).unwrap_or(*state);
                let variant = match op.as_str() {
                    "~" | "~0" => 0,
                    "~1" => 1,
                    "~2" => 2,
                    "~3" => 3,
                    _ => unreachable!(),
                };
                stack.push(Value::Word(oracle_state_op_value(
                    variant, lhs, rhs, captured, span,
                )?));
                if (*snapshot).is_none() {
                    oracle_advance(state, epoch)?;
                }
            }
            "!" => {
                let value = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle output stack", span))?
                {
                    Value::Word(v) => v,
                    _ => return Err(JudeccaError::at("E2002", "oracle output type", span)),
                };
                output.push(value);
            }
            "+" | "-" | "*" | "/" | "%" | "^" | "&" | "|" | "<<" | ">>" => {
                let rhs = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle binary rhs", span))?
                {
                    Value::Word(v) => v,
                    _ => return Err(JudeccaError::at("E2002", "oracle binary type", span)),
                };
                let lhs = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle binary lhs", span))?
                {
                    Value::Word(v) => v,
                    _ => return Err(JudeccaError::at("E2002", "oracle binary type", span)),
                };
                let value = match op.as_str() {
                    "+" => lhs.wrapping_add(rhs),
                    "-" => lhs.wrapping_sub(rhs),
                    "*" => lhs.wrapping_mul(rhs),
                    "/" => {
                        if rhs == 0 {
                            return Err(JudeccaError::at("E3001", "oracle div zero", span));
                        } else {
                            lhs / rhs
                        }
                    }
                    "%" => {
                        if rhs == 0 {
                            return Err(JudeccaError::at("E3001", "oracle rem zero", span));
                        } else {
                            lhs % rhs
                        }
                    }
                    "^" => lhs ^ rhs,
                    "&" => lhs & rhs,
                    "|" => lhs | rhs,
                    "<<" => {
                        if rhs >= 8 {
                            return Err(JudeccaError::at("E3001", "oracle shift", span));
                        } else {
                            lhs << rhs
                        }
                    }
                    ">>" => {
                        if rhs >= 8 {
                            return Err(JudeccaError::at("E3001", "oracle shift", span));
                        } else {
                            lhs >> rhs
                        }
                    }
                    _ => unreachable!(),
                };
                stack.push(Value::Word(value));
            }
            "=" | "!=" | "<" | "<=" | ">" | ">=" => {
                let rhs = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle cmp rhs", span))?
                {
                    Value::Word(v) => v,
                    _ => return Err(JudeccaError::at("E2002", "oracle cmp type", span)),
                };
                let lhs = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle cmp lhs", span))?
                {
                    Value::Word(v) => v,
                    _ => return Err(JudeccaError::at("E2002", "oracle cmp type", span)),
                };
                let value = match op.as_str() {
                    "=" => lhs == rhs,
                    "!=" => lhs != rhs,
                    "<" => lhs < rhs,
                    "<=" => lhs <= rhs,
                    ">" => lhs > rhs,
                    ">=" => lhs >= rhs,
                    _ => false,
                };
                stack.push(Value::Bool(value));
            }
            _ => {
                return Err(JudeccaError::at(
                    "E1001",
                    "oracle unsupported operation",
                    span,
                ))
            }
        },
        Stmt::Call { name, span } => match name.as_str() {
            "dup" => {
                let value = stack
                    .last()
                    .cloned()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle dup", span))?;
                stack.push(value);
            }
            "drop" => {
                stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle drop", span))?;
            }
            "swap" => {
                if stack.len() < 2 {
                    return Err(JudeccaError::at("E2001", "oracle swap", span));
                }
                let n = stack.len();
                stack.swap(n - 1, n - 2);
            }
            "not" => {
                let value = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle not", span))?
                {
                    Value::Bool(v) => v,
                    _ => return Err(JudeccaError::at("E2002", "oracle not type", span)),
                };
                stack.push(Value::Bool(!value));
            }
            "and" | "or" => {
                let rhs = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle bool rhs", span))?
                {
                    Value::Bool(v) => v,
                    _ => return Err(JudeccaError::at("E2002", "oracle bool type", span)),
                };
                let lhs = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle bool lhs", span))?
                {
                    Value::Bool(v) => v,
                    _ => return Err(JudeccaError::at("E2002", "oracle bool type", span)),
                };
                stack.push(Value::Bool(if name == "and" {
                    lhs && rhs
                } else {
                    lhs || rhs
                }));
            }
            "result_ok" => {
                let value = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle result_ok", span))?
                {
                    Value::Word(value) => value,
                    _ => return Err(JudeccaError::at("E2002", "oracle result_ok type", span)),
                };
                stack.push(Value::Result { ok: true, value });
            }
            "result_err" => {
                let value = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle result_err", span))?
                {
                    Value::Word(value) => value,
                    _ => return Err(JudeccaError::at("E2002", "oracle result_err type", span)),
                };
                stack.push(Value::Result { ok: false, value });
            }
            "result_is_ok" => {
                let (ok, _) = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle result_is_ok", span))?
                {
                    Value::Result { ok, value } => (ok, value),
                    _ => return Err(JudeccaError::at("E2002", "oracle result_is_ok type", span)),
                };
                stack.push(Value::Bool(ok));
            }
            "result_unwrap" => {
                let (ok, value) = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle result_unwrap", span))?
                {
                    Value::Result { ok, value } => (ok, value),
                    _ => return Err(JudeccaError::at("E2002", "oracle result_unwrap type", span)),
                };
                if !ok {
                    return Err(JudeccaError::at("E3001", "oracle err result unwrap", span));
                }
                stack.push(Value::Word(value));
            }
            "result_unwrap_or" => {
                let fallback = match stack.pop().ok_or_else(|| {
                    JudeccaError::at("E2001", "oracle result_unwrap_or fallback", span)
                })? {
                    Value::Word(value) => value,
                    _ => {
                        return Err(JudeccaError::at(
                            "E2002",
                            "oracle result_unwrap_or fallback type",
                            span,
                        ))
                    }
                };
                let (ok, value) = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle result_unwrap_or", span))?
                {
                    Value::Result { ok, value } => (ok, value),
                    _ => {
                        return Err(JudeccaError::at(
                            "E2002",
                            "oracle result_unwrap_or type",
                            span,
                        ))
                    }
                };
                stack.push(Value::Word(if ok { value } else { fallback }));
            }
            "result_error" => {
                let (ok, value) = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle result_error", span))?
                {
                    Value::Result { ok, value } => (ok, value),
                    _ => return Err(JudeccaError::at("E2002", "oracle result_error type", span)),
                };
                if ok {
                    return Err(JudeccaError::at("E3001", "oracle ok result error", span));
                }
                stack.push(Value::Word(value));
            }
            "record_make" => {
                let second = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle record_make", span))?
                {
                    Value::Word(value) => value,
                    _ => return Err(JudeccaError::at("E2002", "oracle record_make type", span)),
                };
                let first = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle record_make", span))?
                {
                    Value::Word(value) => value,
                    _ => return Err(JudeccaError::at("E2002", "oracle record_make type", span)),
                };
                stack.push(record_value(0, &[first, second]));
            }
            "record_first" => {
                let first = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle record_first", span))?
                {
                    Value::Record { fields, len, .. } if len >= 2 => fields[0],
                    _ => return Err(JudeccaError::at("E2002", "oracle record_first type", span)),
                };
                stack.push(Value::Word(first));
            }
            "record_second" => {
                let second = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle record_second", span))?
                {
                    Value::Record { fields, len, .. } if len >= 2 => fields[1],
                    _ => return Err(JudeccaError::at("E2002", "oracle record_second type", span)),
                };
                stack.push(Value::Word(second));
            }
            "record_get" => {
                let index = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle record_get index", span))?
                {
                    Value::Word(value) => value as usize,
                    _ => {
                        return Err(JudeccaError::at(
                            "E2002",
                            "oracle record_get index type",
                            span,
                        ))
                    }
                };
                let fields = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle record_get record", span))?
                {
                    Value::Record { fields, len, .. } if index < len as usize => fields,
                    Value::Record { .. } => {
                        return Err(JudeccaError::at(
                            "E3001",
                            "oracle record field index out of range",
                            span,
                        ))
                    }
                    _ => {
                        return Err(JudeccaError::at(
                            "E2002",
                            "oracle record_get record type",
                            span,
                        ))
                    }
                };
                stack.push(Value::Word(fields[index]));
            }
            "record_with_first" => {
                let first = match stack.pop().ok_or_else(|| {
                    JudeccaError::at("E2001", "oracle record_with_first value", span)
                })? {
                    Value::Word(value) => value,
                    _ => {
                        return Err(JudeccaError::at(
                            "E2002",
                            "oracle record_with_first value type",
                            span,
                        ))
                    }
                };
                let (schema, mut fields, len) = match stack.pop().ok_or_else(|| {
                    JudeccaError::at("E2001", "oracle record_with_first record", span)
                })? {
                    Value::Record {
                        schema,
                        fields,
                        len,
                    } if len >= 2 => (schema, fields, len),
                    _ => {
                        return Err(JudeccaError::at(
                            "E2002",
                            "oracle record_with_first record type",
                            span,
                        ))
                    }
                };
                fields[0] = first;
                stack.push(Value::Record {
                    schema,
                    fields,
                    len,
                });
            }
            "record_with_second" => {
                let second = match stack.pop().ok_or_else(|| {
                    JudeccaError::at("E2001", "oracle record_with_second value", span)
                })? {
                    Value::Word(value) => value,
                    _ => {
                        return Err(JudeccaError::at(
                            "E2002",
                            "oracle record_with_second value type",
                            span,
                        ))
                    }
                };
                let (schema, mut fields, len) = match stack.pop().ok_or_else(|| {
                    JudeccaError::at("E2001", "oracle record_with_second record", span)
                })? {
                    Value::Record {
                        schema,
                        fields,
                        len,
                    } if len >= 2 => (schema, fields, len),
                    _ => {
                        return Err(JudeccaError::at(
                            "E2002",
                            "oracle record_with_second record type",
                            span,
                        ))
                    }
                };
                fields[1] = second;
                stack.push(Value::Record {
                    schema,
                    fields,
                    len,
                });
            }
            "bytes_new" => {
                let length = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle bytes_new", span))?
                {
                    Value::Word(value) => value,
                    _ => return Err(JudeccaError::at("E2002", "oracle bytes_new type", span)),
                };
                stack.push(Value::Bytes(memory.alloc(length)?));
            }
            "bytes_new_u16" => {
                let length = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle bytes_new_u16", span))?
                {
                    Value::U16(value) => value,
                    _ => return Err(JudeccaError::at("E2002", "oracle bytes_new_u16 type", span)),
                };
                stack.push(Value::Bytes(
                    memory.alloc_payload(vec![0; length as usize])?,
                ));
            }
            "bytes_len" => {
                let handle = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle bytes_len", span))?
                {
                    Value::Bytes(handle) => handle,
                    _ => return Err(JudeccaError::at("E2002", "oracle bytes_len type", span)),
                };
                let length = memory.len(handle)?;
                if length > Word::MAX as usize {
                    return Err(JudeccaError::at("E6001", "oracle bytes length", span));
                }
                stack.push(Value::Word(length as Word));
            }
            "bytes_len_u16" => {
                let handle = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle bytes_len_u16", span))?
                {
                    Value::Bytes(handle) => handle,
                    _ => return Err(JudeccaError::at("E2002", "oracle bytes_len_u16 type", span)),
                };
                let length = u16::try_from(memory.len(handle)?)
                    .map_err(|_| JudeccaError::at("E6001", "oracle bytes u16 length", span))?;
                stack.push(Value::U16(length));
            }
            "bytes_get" => {
                let index = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle bytes_get index", span))?
                {
                    Value::Word(value) => value,
                    _ => {
                        return Err(JudeccaError::at(
                            "E2002",
                            "oracle bytes_get index type",
                            span,
                        ))
                    }
                };
                let handle = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle bytes_get handle", span))?
                {
                    Value::Bytes(handle) => handle,
                    _ => {
                        return Err(JudeccaError::at(
                            "E2002",
                            "oracle bytes_get handle type",
                            span,
                        ))
                    }
                };
                stack.push(Value::Word(memory.get(handle, index as usize)?));
            }
            "bytes_get_u16" => {
                let index = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle bytes_get_u16 index", span))?
                {
                    Value::U16(value) => value,
                    _ => {
                        return Err(JudeccaError::at(
                            "E2002",
                            "oracle bytes_get_u16 index type",
                            span,
                        ))
                    }
                };
                let handle = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle bytes_get_u16 handle", span))?
                {
                    Value::Bytes(handle) => handle,
                    _ => {
                        return Err(JudeccaError::at(
                            "E2002",
                            "oracle bytes_get_u16 handle type",
                            span,
                        ))
                    }
                };
                stack.push(Value::Word(memory.get(handle, index as usize)?));
            }
            "bytes_set" => {
                let value = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle bytes_set value", span))?
                {
                    Value::Word(value) => value,
                    _ => {
                        return Err(JudeccaError::at(
                            "E2002",
                            "oracle bytes_set value type",
                            span,
                        ))
                    }
                };
                let index = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle bytes_set index", span))?
                {
                    Value::Word(value) => value,
                    _ => {
                        return Err(JudeccaError::at(
                            "E2002",
                            "oracle bytes_set index type",
                            span,
                        ))
                    }
                };
                let handle = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle bytes_set handle", span))?
                {
                    Value::Bytes(handle) => handle,
                    _ => {
                        return Err(JudeccaError::at(
                            "E2002",
                            "oracle bytes_set handle type",
                            span,
                        ))
                    }
                };
                memory.set(handle, index as usize, value)?;
            }
            "bytes_set_u16" => {
                let value = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle bytes_set_u16 value", span))?
                {
                    Value::Word(value) => value,
                    _ => {
                        return Err(JudeccaError::at(
                            "E2002",
                            "oracle bytes_set_u16 value type",
                            span,
                        ))
                    }
                };
                let index = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle bytes_set_u16 index", span))?
                {
                    Value::U16(value) => value,
                    _ => {
                        return Err(JudeccaError::at(
                            "E2002",
                            "oracle bytes_set_u16 index type",
                            span,
                        ))
                    }
                };
                let handle = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle bytes_set_u16 handle", span))?
                {
                    Value::Bytes(handle) => handle,
                    _ => {
                        return Err(JudeccaError::at(
                            "E2002",
                            "oracle bytes_set_u16 handle type",
                            span,
                        ))
                    }
                };
                memory.set(handle, index as usize, value)?;
            }
            "bytes_free" => {
                let handle = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle bytes_free", span))?
                {
                    Value::Bytes(handle) => handle,
                    _ => return Err(JudeccaError::at("E2002", "oracle bytes_free type", span)),
                };
                memory.free(handle)?;
            }
            "utf8_valid" => {
                let handle = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle utf8_valid", span))?
                {
                    Value::Bytes(handle) => handle,
                    _ => return Err(JudeccaError::at("E2002", "oracle utf8_valid type", span)),
                };
                let valid = oracle_utf8_scalar_count(memory.slice(handle)?).is_ok();
                stack.push(Value::Bool(valid));
            }
            "utf8_from_bytes" => {
                let handle = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle utf8_from_bytes", span))?
                {
                    Value::Bytes(handle) => handle,
                    _ => {
                        return Err(JudeccaError::at(
                            "E2002",
                            "oracle utf8_from_bytes type",
                            span,
                        ))
                    }
                };
                let payload = memory.slice(handle)?.to_vec();
                oracle_utf8_scalar_count(&payload)?;
                stack.push(Value::Utf8(memory.alloc_payload(payload)?));
            }
            "utf8_len" => {
                let handle = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle utf8_len", span))?
                {
                    Value::Utf8(handle) => handle,
                    _ => return Err(JudeccaError::at("E2002", "oracle utf8_len type", span)),
                };
                let count = oracle_utf8_scalar_count(memory.slice(handle)?)?;
                if count > Word::MAX as usize {
                    return Err(JudeccaError::at("E6001", "oracle utf8 scalar length", span));
                }
                stack.push(Value::Word(count as Word));
            }
            "utf8_byte_len" => {
                let handle = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle utf8_byte_len", span))?
                {
                    Value::Utf8(handle) => handle,
                    _ => return Err(JudeccaError::at("E2002", "oracle utf8_byte_len type", span)),
                };
                let payload = memory.slice(handle)?;
                oracle_utf8_scalar_count(payload)?;
                if payload.len() > Word::MAX as usize {
                    return Err(JudeccaError::at("E6001", "oracle utf8 byte length", span));
                }
                stack.push(Value::Word(payload.len() as Word));
            }
            "utf8_to_bytes" => {
                let handle = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle utf8_to_bytes", span))?
                {
                    Value::Utf8(handle) => handle,
                    _ => return Err(JudeccaError::at("E2002", "oracle utf8_to_bytes type", span)),
                };
                let payload = memory.slice(handle)?.to_vec();
                oracle_utf8_scalar_count(&payload)?;
                stack.push(Value::Bytes(memory.alloc_payload(payload)?));
            }
            "utf8_free" => {
                let handle = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle utf8_free", span))?
                {
                    Value::Utf8(handle) => handle,
                    _ => return Err(JudeccaError::at("E2002", "oracle utf8_free type", span)),
                };
                memory.free(handle)?;
            }
            "array_new" => {
                let length = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle array_new", span))?
                {
                    Value::Word(value) => value,
                    _ => return Err(JudeccaError::at("E2002", "oracle array_new type", span)),
                };
                stack.push(Value::Array(memory.alloc(length)?));
            }
            "array_len" => {
                let handle = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle array_len", span))?
                {
                    Value::Array(handle) => handle,
                    _ => return Err(JudeccaError::at("E2002", "oracle array_len type", span)),
                };
                let length = memory.len(handle)?;
                if length > Word::MAX as usize {
                    return Err(JudeccaError::at("E6001", "oracle array length", span));
                }
                stack.push(Value::Word(length as Word));
            }
            "array_get" => {
                let index = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle array_get index", span))?
                {
                    Value::Word(value) => value,
                    _ => {
                        return Err(JudeccaError::at(
                            "E2002",
                            "oracle array_get index type",
                            span,
                        ))
                    }
                };
                let handle = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle array_get handle", span))?
                {
                    Value::Array(handle) => handle,
                    _ => {
                        return Err(JudeccaError::at(
                            "E2002",
                            "oracle array_get handle type",
                            span,
                        ))
                    }
                };
                stack.push(Value::Word(memory.get(handle, index as usize)?));
            }
            "array_set" => {
                let value = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle array_set value", span))?
                {
                    Value::Word(value) => value,
                    _ => {
                        return Err(JudeccaError::at(
                            "E2002",
                            "oracle array_set value type",
                            span,
                        ))
                    }
                };
                let index = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle array_set index", span))?
                {
                    Value::Word(value) => value,
                    _ => {
                        return Err(JudeccaError::at(
                            "E2002",
                            "oracle array_set index type",
                            span,
                        ))
                    }
                };
                let handle = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle array_set handle", span))?
                {
                    Value::Array(handle) => handle,
                    _ => {
                        return Err(JudeccaError::at(
                            "E2002",
                            "oracle array_set handle type",
                            span,
                        ))
                    }
                };
                memory.set(handle, index as usize, value)?;
            }
            "array_free" => {
                let handle = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle array_free", span))?
                {
                    Value::Array(handle) => handle,
                    _ => return Err(JudeccaError::at("E2002", "oracle array_free type", span)),
                };
                memory.free(handle)?;
            }
            "array_u16_new" => {
                let length = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle array_u16_new", span))?
                {
                    Value::Word(value) => value,
                    _ => return Err(JudeccaError::at("E2002", "oracle array_u16_new type", span)),
                };
                let byte_len = oracle_typed_array_byte_len(length, 2)?;
                stack.push(Value::ArrayU16(memory.alloc_payload(vec![0; byte_len])?));
            }
            "array_u16_len" => {
                let handle = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle array_u16_len", span))?
                {
                    Value::ArrayU16(handle) => handle,
                    _ => return Err(JudeccaError::at("E2002", "oracle array_u16_len type", span)),
                };
                let length = oracle_typed_array_element_count(memory.len(handle)?, 2)?;
                if length > Word::MAX as usize {
                    return Err(JudeccaError::at("E6001", "oracle array_u16 length", span));
                }
                stack.push(Value::Word(length as Word));
            }
            "array_u16_get" => {
                let index = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle array_u16_get index", span))?
                {
                    Value::Word(value) => value,
                    _ => {
                        return Err(JudeccaError::at(
                            "E2002",
                            "oracle array_u16_get index type",
                            span,
                        ))
                    }
                };
                let handle = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle array_u16_get handle", span))?
                {
                    Value::ArrayU16(handle) => handle,
                    _ => {
                        return Err(JudeccaError::at(
                            "E2002",
                            "oracle array_u16_get handle type",
                            span,
                        ))
                    }
                };
                let payload = memory.slice(handle)?;
                let (start, end) = oracle_typed_array_range(index, 2, payload.len())?;
                let value = oracle_decode_fixed_width(&payload[start..end], 2)?;
                stack.push(Value::U16(value as u16));
            }
            "array_u16_set" => {
                let value = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle array_u16_set value", span))?
                {
                    Value::U16(value) => value,
                    _ => {
                        return Err(JudeccaError::at(
                            "E2002",
                            "oracle array_u16_set value type",
                            span,
                        ))
                    }
                };
                let index = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle array_u16_set index", span))?
                {
                    Value::Word(value) => value,
                    _ => {
                        return Err(JudeccaError::at(
                            "E2002",
                            "oracle array_u16_set index type",
                            span,
                        ))
                    }
                };
                let handle = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle array_u16_set handle", span))?
                {
                    Value::ArrayU16(handle) => handle,
                    _ => {
                        return Err(JudeccaError::at(
                            "E2002",
                            "oracle array_u16_set handle type",
                            span,
                        ))
                    }
                };
                let byte_len = memory.len(handle)?;
                let (start, _) = oracle_typed_array_range(index, 2, byte_len)?;
                for (offset, byte) in oracle_encode_fixed_width(value as u64, 2)
                    .into_iter()
                    .enumerate()
                {
                    memory.set(handle, start + offset, byte)?;
                }
            }
            "array_u16_free" => {
                let handle = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle array_u16_free", span))?
                {
                    Value::ArrayU16(handle) => handle,
                    _ => {
                        return Err(JudeccaError::at(
                            "E2002",
                            "oracle array_u16_free type",
                            span,
                        ))
                    }
                };
                memory.free(handle)?;
            }
            "array_u32_new" => {
                let length = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle array_u32_new", span))?
                {
                    Value::Word(value) => value,
                    _ => return Err(JudeccaError::at("E2002", "oracle array_u32_new type", span)),
                };
                let byte_len = oracle_typed_array_byte_len(length, 4)?;
                stack.push(Value::ArrayU32(memory.alloc_payload(vec![0; byte_len])?));
            }
            "array_u32_len" => {
                let handle = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle array_u32_len", span))?
                {
                    Value::ArrayU32(handle) => handle,
                    _ => return Err(JudeccaError::at("E2002", "oracle array_u32_len type", span)),
                };
                let length = oracle_typed_array_element_count(memory.len(handle)?, 4)?;
                if length > Word::MAX as usize {
                    return Err(JudeccaError::at("E6001", "oracle array_u32 length", span));
                }
                stack.push(Value::Word(length as Word));
            }
            "array_u32_get" => {
                let index = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle array_u32_get index", span))?
                {
                    Value::Word(value) => value,
                    _ => {
                        return Err(JudeccaError::at(
                            "E2002",
                            "oracle array_u32_get index type",
                            span,
                        ))
                    }
                };
                let handle = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle array_u32_get handle", span))?
                {
                    Value::ArrayU32(handle) => handle,
                    _ => {
                        return Err(JudeccaError::at(
                            "E2002",
                            "oracle array_u32_get handle type",
                            span,
                        ))
                    }
                };
                let payload = memory.slice(handle)?;
                let (start, end) = oracle_typed_array_range(index, 4, payload.len())?;
                let value = oracle_decode_fixed_width(&payload[start..end], 4)?;
                stack.push(Value::U32(value as u32));
            }
            "array_u32_set" => {
                let value = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle array_u32_set value", span))?
                {
                    Value::U32(value) => value,
                    _ => {
                        return Err(JudeccaError::at(
                            "E2002",
                            "oracle array_u32_set value type",
                            span,
                        ))
                    }
                };
                let index = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle array_u32_set index", span))?
                {
                    Value::Word(value) => value,
                    _ => {
                        return Err(JudeccaError::at(
                            "E2002",
                            "oracle array_u32_set index type",
                            span,
                        ))
                    }
                };
                let handle = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle array_u32_set handle", span))?
                {
                    Value::ArrayU32(handle) => handle,
                    _ => {
                        return Err(JudeccaError::at(
                            "E2002",
                            "oracle array_u32_set handle type",
                            span,
                        ))
                    }
                };
                let byte_len = memory.len(handle)?;
                let (start, _) = oracle_typed_array_range(index, 4, byte_len)?;
                for (offset, byte) in oracle_encode_fixed_width(value as u64, 4)
                    .into_iter()
                    .enumerate()
                {
                    memory.set(handle, start + offset, byte)?;
                }
            }
            "array_u32_free" => {
                let handle = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle array_u32_free", span))?
                {
                    Value::ArrayU32(handle) => handle,
                    _ => {
                        return Err(JudeccaError::at(
                            "E2002",
                            "oracle array_u32_free type",
                            span,
                        ))
                    }
                };
                memory.free(handle)?;
            }
            "array_u64_new" => {
                let length = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle array_u64_new", span))?
                {
                    Value::Word(value) => value,
                    _ => return Err(JudeccaError::at("E2002", "oracle array_u64_new type", span)),
                };
                let byte_len = oracle_typed_array_byte_len(length, 8)?;
                stack.push(Value::ArrayU64(memory.alloc_payload(vec![0; byte_len])?));
            }
            "array_u64_len" => {
                let handle = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle array_u64_len", span))?
                {
                    Value::ArrayU64(handle) => handle,
                    _ => return Err(JudeccaError::at("E2002", "oracle array_u64_len type", span)),
                };
                let length = oracle_typed_array_element_count(memory.len(handle)?, 8)?;
                if length > Word::MAX as usize {
                    return Err(JudeccaError::at("E6001", "oracle array_u64 length", span));
                }
                stack.push(Value::Word(length as Word));
            }
            "array_u64_get" => {
                let index = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle array_u64_get index", span))?
                {
                    Value::Word(value) => value,
                    _ => {
                        return Err(JudeccaError::at(
                            "E2002",
                            "oracle array_u64_get index type",
                            span,
                        ))
                    }
                };
                let handle = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle array_u64_get handle", span))?
                {
                    Value::ArrayU64(handle) => handle,
                    _ => {
                        return Err(JudeccaError::at(
                            "E2002",
                            "oracle array_u64_get handle type",
                            span,
                        ))
                    }
                };
                let payload = memory.slice(handle)?;
                let (start, end) = oracle_typed_array_range(index, 8, payload.len())?;
                let value = oracle_decode_fixed_width(&payload[start..end], 8)?;
                stack.push(Value::U64(value));
            }
            "array_u64_set" => {
                let value = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle array_u64_set value", span))?
                {
                    Value::U64(value) => value,
                    _ => {
                        return Err(JudeccaError::at(
                            "E2002",
                            "oracle array_u64_set value type",
                            span,
                        ))
                    }
                };
                let index = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle array_u64_set index", span))?
                {
                    Value::Word(value) => value,
                    _ => {
                        return Err(JudeccaError::at(
                            "E2002",
                            "oracle array_u64_set index type",
                            span,
                        ))
                    }
                };
                let handle = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle array_u64_set handle", span))?
                {
                    Value::ArrayU64(handle) => handle,
                    _ => {
                        return Err(JudeccaError::at(
                            "E2002",
                            "oracle array_u64_set handle type",
                            span,
                        ))
                    }
                };
                let byte_len = memory.len(handle)?;
                let (start, _) = oracle_typed_array_range(index, 8, byte_len)?;
                for (offset, byte) in oracle_encode_fixed_width(value, 8).into_iter().enumerate() {
                    memory.set(handle, start + offset, byte)?;
                }
            }
            "array_u64_free" => {
                let handle = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle array_u64_free", span))?
                {
                    Value::ArrayU64(handle) => handle,
                    _ => {
                        return Err(JudeccaError::at(
                            "E2002",
                            "oracle array_u64_free type",
                            span,
                        ))
                    }
                };
                memory.free(handle)?;
            }
            "u16_from_word" => {
                let value = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle u16_from_word", span))?
                {
                    Value::Word(value) => value,
                    _ => return Err(JudeccaError::at("E2002", "oracle u16_from_word type", span)),
                };
                stack.push(Value::U16(value as u16));
            }
            "u16_to_word" => {
                let value = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle u16_to_word", span))?
                {
                    Value::U16(value) => value,
                    _ => return Err(JudeccaError::at("E2002", "oracle u16_to_word type", span)),
                };
                if value > Word::MAX as u16 {
                    return Err(JudeccaError::at(
                        "E3001",
                        "oracle u16 narrowing overflow",
                        span,
                    ));
                }
                stack.push(Value::Word(value as Word));
            }
            "u16_from_bytes" => {
                let handle = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle u16_from_bytes", span))?
                {
                    Value::Bytes(handle) => handle,
                    _ => {
                        return Err(JudeccaError::at(
                            "E2002",
                            "oracle u16_from_bytes type",
                            span,
                        ))
                    }
                };
                let value = oracle_decode_fixed_width(memory.slice(handle)?, 2)?;
                stack.push(Value::U16(value as u16));
            }
            "u16_to_bytes" => {
                let value = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle u16_to_bytes", span))?
                {
                    Value::U16(value) => value,
                    _ => return Err(JudeccaError::at("E2002", "oracle u16_to_bytes type", span)),
                };
                stack.push(Value::Bytes(
                    memory.alloc_payload(oracle_encode_fixed_width(value as u64, 2))?,
                ));
            }
            "u32_from_word" => {
                let value = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle u32_from_word", span))?
                {
                    Value::Word(value) => value,
                    _ => return Err(JudeccaError::at("E2002", "oracle u32_from_word type", span)),
                };
                stack.push(Value::U32(value as u32));
            }
            "u32_to_word" => {
                let value = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle u32_to_word", span))?
                {
                    Value::U32(value) => value,
                    _ => return Err(JudeccaError::at("E2002", "oracle u32_to_word type", span)),
                };
                if value > Word::MAX as u32 {
                    return Err(JudeccaError::at(
                        "E3001",
                        "oracle u32 narrowing overflow",
                        span,
                    ));
                }
                stack.push(Value::Word(value as Word));
            }
            "u32_from_bytes" => {
                let handle = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle u32_from_bytes", span))?
                {
                    Value::Bytes(handle) => handle,
                    _ => {
                        return Err(JudeccaError::at(
                            "E2002",
                            "oracle u32_from_bytes type",
                            span,
                        ))
                    }
                };
                let value = oracle_decode_fixed_width(memory.slice(handle)?, 4)?;
                stack.push(Value::U32(value as u32));
            }
            "u32_to_bytes" => {
                let value = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle u32_to_bytes", span))?
                {
                    Value::U32(value) => value,
                    _ => return Err(JudeccaError::at("E2002", "oracle u32_to_bytes type", span)),
                };
                stack.push(Value::Bytes(
                    memory.alloc_payload(oracle_encode_fixed_width(value as u64, 4))?,
                ));
            }
            "u64_from_word" => {
                let value = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle u64_from_word", span))?
                {
                    Value::Word(value) => value,
                    _ => return Err(JudeccaError::at("E2002", "oracle u64_from_word type", span)),
                };
                stack.push(Value::U64(value as u64));
            }
            "u64_to_word" => {
                let value = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle u64_to_word", span))?
                {
                    Value::U64(value) => value,
                    _ => return Err(JudeccaError::at("E2002", "oracle u64_to_word type", span)),
                };
                if value > Word::MAX as u64 {
                    return Err(JudeccaError::at(
                        "E3001",
                        "oracle u64 narrowing overflow",
                        span,
                    ));
                }
                stack.push(Value::Word(value as Word));
            }
            "u64_from_bytes" => {
                let handle = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle u64_from_bytes", span))?
                {
                    Value::Bytes(handle) => handle,
                    _ => {
                        return Err(JudeccaError::at(
                            "E2002",
                            "oracle u64_from_bytes type",
                            span,
                        ))
                    }
                };
                let value = oracle_decode_fixed_width(memory.slice(handle)?, 8)?;
                stack.push(Value::U64(value));
            }
            "u64_to_bytes" => {
                let value = match stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle u64_to_bytes", span))?
                {
                    Value::U64(value) => value,
                    _ => return Err(JudeccaError::at("E2002", "oracle u64_to_bytes type", span)),
                };
                stack.push(Value::Bytes(
                    memory.alloc_payload(oracle_encode_fixed_width(value, 8))?,
                ));
            }
            _ if record_builtin_parts(name.as_str(), records).is_some() => {
                oracle_eval_record_builtin(name, records, stack, span)?;
            }
            _ if fixed_builtin_parts(name.as_str()).is_some() => {
                let (width, operator, compare) = fixed_builtin_parts(name.as_str()).unwrap();
                let rhs = oracle_pop_fixed(stack, width, span)?;
                let lhs = oracle_pop_fixed(stack, width, span)?;
                if compare {
                    stack.push(Value::Bool(oracle_fixed_compare_value(operator, lhs, rhs)?));
                } else {
                    let value = oracle_fixed_binary_value(width, operator, lhs, rhs)?;
                    stack.push(oracle_fixed_value(width, value, span)?);
                }
            }
            _ => {
                let function = functions
                    .get(name)
                    .ok_or_else(|| JudeccaError::at("E2002", "oracle unknown function", span))?
                    .clone();
                let mut args = Vec::new();
                for _ in &function.params {
                    args.push(
                        stack
                            .pop()
                            .ok_or_else(|| JudeccaError::at("E2001", "oracle call args", span))?,
                    );
                }
                args.reverse();
                return Ok(OracleAction::Call(OracleCall {
                    function,
                    args,
                    snapshot: *snapshot,
                }));
            }
        },
        Stmt::Snapshot { body, .. } => {
            let commits = (*snapshot).is_none();
            if commits {
                *snapshot = Some(*state);
            }
            let outer_locals = locals.clone();
            controls.push(OracleControl::SnapshotEnd {
                outer_locals,
                commits,
            });
            controls.push(OracleControl::Code {
                code: Rc::from(body.to_vec()),
                pc: 0,
            });
        }
        Stmt::Branch {
            then_body,
            else_body,
            span,
        } => {
            let condition = match stack
                .pop()
                .ok_or_else(|| JudeccaError::at("E2001", "oracle branch", span))?
            {
                Value::Bool(v) => v,
                _ => return Err(JudeccaError::at("E2002", "oracle branch type", span)),
            };
            let body = if condition { then_body } else { else_body };
            controls.push(OracleControl::Code {
                code: Rc::from(body.to_vec()),
                pc: 0,
            });
        }
        Stmt::HostCall { argc, span, .. } => {
            for _ in 0..*argc {
                stack
                    .pop()
                    .ok_or_else(|| JudeccaError::at("E2001", "oracle hostcall arg", span))?;
            }
            stack.push(Value::Word(0));
        }
        Stmt::Repeat { count, body, .. } => {
            if *count != 0 {
                controls.push(OracleControl::Repeat {
                    body: Rc::from(body.to_vec()),
                    remaining: *count,
                });
            }
        }
    }
    Ok(OracleAction::Continue)
}

pub fn oracle_run(program: &Program, state: Word, epoch: u64, fuel: u64) -> RunResult {
    let functions = program
        .functions
        .iter()
        .map(|function| (function.name.clone(), function.clone()))
        .collect::<HashMap<_, _>>();
    let mut machine_state = state;
    let mut machine_epoch = epoch;
    let mut output = Vec::new();
    let mut memory = OracleBytes::new();
    let mut budget = fuel;
    let error = oracle_execute(
        program,
        &functions,
        &mut machine_state,
        &mut machine_epoch,
        &mut output,
        &mut budget,
        &mut memory,
    )
    .err();
    RunResult {
        output,
        state: machine_state,
        epoch: machine_epoch,
        steps: fuel.saturating_sub(budget),
        fuel_budget: fuel,
        events: Vec::new(),
        memory: memory.snapshot(),
        error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_ascii_after_operator_without_panicking() {
        for source in ["%u8; 1 +é;", "%u8; 1 <é;", "%u8; 1 !é;", "%u8; 1 =é;"] {
            let result = std::panic::catch_unwind(|| lex(source));
            assert!(result.is_ok(), "lexer panicked for {source:?}");
            assert!(
                result.unwrap().is_err(),
                "invalid UTF-8 source was accepted"
            );
        }
    }

    #[test]
    fn parses_and_runs_raw_state_sequence() {
        let source = "%u8; 19 23 ~ !;";
        let program = compile_source(source).unwrap();
        let mut state = 7;
        let mut output = Vec::new();
        for expected in [49, 78, 223] {
            let run = run_bytecode(&program, state, 0, DEFAULT_FUEL, TraceLevel::Off);
            assert_eq!(run.error, None);
            assert_eq!(run.output, vec![expected]);
            output.extend(run.output);
            state = run.state;
        }
        assert_eq!(output, vec![49, 78, 223]);
        assert_eq!(state, 138);
    }

    #[test]
    fn vm_poll_profile_is_deterministic_and_separate_from_fuel() {
        let program = compile_source("%u8; 1 2 + !;").unwrap();
        let success = run_bytecode_with_memory_and_poll(
            &program,
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Off,
            &RegionSnapshot::empty(RegionId(0)),
            4,
        );
        assert_eq!(success.error, None);
        assert_eq!(success.output, vec![3]);
        let exhausted = run_bytecode_with_memory_and_poll(
            &program,
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Off,
            &RegionSnapshot::empty(RegionId(0)),
            3,
        );
        assert_eq!(
            exhausted.error.as_ref().map(|error| error.code.as_str()),
            Some("E6001")
        );
        assert!(exhausted.output.is_empty());
    }

    #[test]
    fn snapshot_cancels_state_value() {
        let source = "%u8; :sum<a b>{ @{ a b ~ 0 0 ~ - } }; 19 23 :sum !;";
        let program = compile_source(source).unwrap();
        let run = run_bytecode(&program, 7, 0, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(run.error, None);
        assert_eq!(run.output, vec![42]);
        assert_eq!(run.state, 36);
        assert_eq!(run.epoch, 1);
    }

    #[test]
    fn state_operations_match_independent_oracle_and_round_trip() {
        let known = [
            ("%u8; 1 2 ~1 !;", 7, 131),
            ("%u8; 3 4 ~2 !;", 36, 255),
            ("%u8; 5 6 ~3 !;", 181, 115),
        ];
        for (source, state, expected) in known {
            let ast = parse(source).unwrap();
            let program = compile_source(source).unwrap();
            let vm = run_bytecode(&program, state, 0, DEFAULT_FUEL, TraceLevel::Full);
            let oracle = oracle_run(&ast, state, 0, DEFAULT_FUEL);
            assert_eq!(vm.error, None);
            assert_eq!(vm.output, vec![expected]);
            assert_eq!(vm.output, oracle.output);
            assert_eq!((vm.state, vm.epoch), (oracle.state, oracle.epoch));
        }

        for state in 0..=Word::MAX {
            for lhs in [0, 1, 19, 127, 255] {
                for rhs in [0, 2, 23, 128, 255] {
                    for variant in 1..=3 {
                        let source = format!("%u8; {} {} ~{} !;", lhs, rhs, variant);
                        let ast = parse(&source).unwrap();
                        let program = compile_source(&source).unwrap();
                        let vm = run_bytecode(&program, state, 0, DEFAULT_FUEL, TraceLevel::Off);
                        let oracle = oracle_run(&ast, state, 0, DEFAULT_FUEL);
                        assert_eq!(vm.error, None, "state={} variant={}", state, variant);
                        assert_eq!(vm.output, oracle.output);
                        assert_eq!((vm.state, vm.epoch), (oracle.state, oracle.epoch));
                    }
                }
            }
        }

        let snapshot_source = "%u8; @{ 1 2 ~3 3 4 ~1 } ! !;";
        let snapshot_ast = parse(snapshot_source).unwrap();
        let snapshot_program = compile_source(snapshot_source).unwrap();
        let snapshot_vm = run_bytecode(&snapshot_program, 7, 0, DEFAULT_FUEL, TraceLevel::Off);
        let snapshot_oracle = oracle_run(&snapshot_ast, 7, 0, DEFAULT_FUEL);
        assert_eq!(snapshot_vm.error, None);
        assert_eq!(snapshot_vm.output, vec![130, 134]);
        assert_eq!(snapshot_vm.output, snapshot_oracle.output);
        assert_eq!((snapshot_vm.state, snapshot_vm.epoch), (36, 1));

        let encoded = serialize_bytecode(&compile_source("%u8; 1 2 ~1 !;").unwrap()).unwrap();
        let restored = deserialize_bytecode(&encoded).unwrap();
        let replay = run_bytecode(&restored, 7, 0, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(replay.error, None);
        assert_eq!(replay.output, vec![131]);
    }

    #[test]
    fn bytecode_round_trip() {
        let program = compile_source("%u8; 1 2 + !;").unwrap();
        let bytes = serialize_bytecode(&program).unwrap();
        let restored = deserialize_bytecode(&bytes).unwrap();
        let run = run_bytecode(&restored, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(run.output, vec![3]);
        for index in [0, bytes.len() / 2, bytes.len() - 1] {
            let mut corrupted = bytes.clone();
            corrupted[index] ^= 0x01;
            let error = deserialize_bytecode(&corrupted).unwrap_err();
            assert_eq!(error.code, "E5001");
        }
        let truncated = deserialize_bytecode(&bytes[..bytes.len() - 1]).unwrap_err();
        assert_eq!(truncated.code, "E5001");
    }

    #[test]
    fn oracle_matches_vm_on_snapshot() {
        let source = "%u8; :sum<a b>{ @{ a b ~ 0 0 ~ - } }; 19 23 :sum !;";
        let ast = parse(source).unwrap();
        let bytecode = compile_source(source).unwrap();
        let vm = run_bytecode(&bytecode, 177, 9, DEFAULT_FUEL, TraceLevel::Off);
        let oracle = oracle_run(&ast, 177, 9, DEFAULT_FUEL);
        assert_eq!(vm.output, oracle.output);
        assert_eq!(vm.state, oracle.state);
        assert_eq!(vm.epoch, oracle.epoch);
        assert_eq!(
            vm.error.as_ref().map(|e| &e.code),
            oracle.error.as_ref().map(|e| &e.code)
        );
    }

    #[test]
    fn nested_snapshots_share_capture_and_preserve_snapshot_local_updates() {
        let source =
            "%u8; :calc<x:word> -> word { @{ [y::x]; @{ y 1 + -> y; }; y 1 ~ } }; 10 :calc !;";
        let ast = parse(source).unwrap();
        let signatures = typecheck(&ast).unwrap();
        let ssa = build_ssa(&ast, &signatures).unwrap();
        verify_ssa(&ssa).unwrap();
        let commits = ssa.functions[0]
            .instructions
            .iter()
            .filter(|instruction| instruction.op == "snapshot.commit")
            .collect::<Vec<_>>();
        assert_eq!(commits.len(), 2);
        assert_eq!(
            commits
                .iter()
                .filter(|instruction| instruction.ctx_out.is_some())
                .count(),
            1
        );
        let program = compile_source(source).unwrap();
        let vm = run_bytecode(&program, 7, 0, DEFAULT_FUEL, TraceLevel::Full);
        let oracle = oracle_run(&ast, 7, 0, DEFAULT_FUEL);

        assert_eq!(vm.error, None);
        assert_eq!(oracle.error, None);
        assert_eq!(vm.output, vec![19]);
        assert_eq!(vm.output, oracle.output);
        assert_eq!((vm.state, vm.epoch), (36, 1));
        assert_eq!((vm.state, vm.epoch), (oracle.state, oracle.epoch));

        let external_store = compile_source("%u8; [x::1]; @{ @{ 2 -> x; } };").unwrap_err();
        assert_eq!(external_store.code, "E2101");
        let nested_output = compile_source("%u8; @{ @{ 1 !; } };").unwrap_err();
        assert_eq!(nested_output.code, "E2101");

        let trap_source = "%u8; @{ @{ 1 0 / } } :drop;";
        let trap_ast = parse(trap_source).unwrap();
        let trap_program = compile_source(trap_source).unwrap();
        let trap_vm = run_bytecode(&trap_program, 7, 0, DEFAULT_FUEL, TraceLevel::Off);
        let trap_oracle = oracle_run(&trap_ast, 7, 0, DEFAULT_FUEL);
        assert_eq!(
            trap_vm.error.as_ref().map(|error| error.code.as_str()),
            Some("E3001")
        );
        assert_eq!(
            trap_oracle.error.as_ref().map(|error| error.code.as_str()),
            Some("E3001")
        );
        assert_eq!((trap_vm.state, trap_vm.epoch), (7, 0));
        assert_eq!(
            (trap_vm.state, trap_vm.epoch),
            (trap_oracle.state, trap_oracle.epoch)
        );
    }

    #[test]
    fn exercises_locals_branches_and_repeats() {
        let local = compile_source("%u8; [x::19]; x 23 + !;").unwrap();
        let local_run = run_bytecode(&local, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(local_run.error, None);
        assert_eq!(local_run.output, vec![42]);

        let branch = compile_source("%u8; true ?{ 1 !; }:{ 2 !; };").unwrap();
        let branch_run = run_bytecode(&branch, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(branch_run.error, None);
        assert_eq!(branch_run.output, vec![1]);

        let repeat = compile_source("%u8; 3 #{ 7 !; };").unwrap();
        let repeat_run = run_bytecode(&repeat, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(repeat_run.error, None);
        assert_eq!(repeat_run.output, vec![7, 7, 7]);
    }

    #[test]
    fn bytes_builtin_round_trip_matches_independent_oracle() {
        let source = "%u8; :read<b:bytes> -> word { b 0 :bytes_get }; [buf::4 :bytes_new]; buf 0 65 :bytes_set; buf :read !; buf :bytes_len !; buf :bytes_free;";
        let ast = parse(source).unwrap();
        let program = compile_source(source).unwrap();
        let vm = run_bytecode(&program, 91, 4, DEFAULT_FUEL, TraceLevel::Full);
        let oracle = oracle_run(&ast, 91, 4, DEFAULT_FUEL);
        assert_eq!(vm.output, vec![65, 4]);
        assert_eq!(vm.output, oracle.output);
        assert_eq!(vm.state, oracle.state);
        assert_eq!(vm.epoch, oracle.epoch);
        assert_eq!(
            vm.error.as_ref().map(|error| &error.code),
            oracle.error.as_ref().map(|error| &error.code)
        );

        let bytes = serialize_bytecode(&program).unwrap();
        let restored = deserialize_bytecode(&bytes).unwrap();
        let replay = run_bytecode(&restored, 91, 4, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(replay.output, vec![65, 4]);
        assert_eq!(replay.error, None);
    }

    #[test]
    fn bytes_bounds_and_snapshot_write_are_rejected() {
        let bounds = compile_source("%u8; 1 :bytes_new 1 :bytes_get !;").unwrap();
        let bounds_run = run_bytecode(&bounds, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(
            bounds_run.error.as_ref().map(|error| error.code.as_str()),
            Some("E3101")
        );

        let snapshot_write =
            compile_source("%u8; [buf::1 :bytes_new]; @{ buf 0 1 :bytes_set }; buf :bytes_free;")
                .unwrap_err();
        assert_eq!(snapshot_write.code, "E2101");
    }

    #[test]
    fn utf8_round_trip_matches_independent_oracle() {
        let source = "%u8; [raw::3 :bytes_new]; raw 0 0xe3 :bytes_set; raw 1 0x81 :bytes_set; raw 2 0x82 :bytes_set; raw :utf8_valid ?{ 1 !; }:{ 0 !; }; [txt::raw :utf8_from_bytes]; txt :utf8_len !; txt :utf8_byte_len !; [round::txt :utf8_to_bytes]; round :bytes_len !; round :bytes_free; txt :utf8_to_bytes :bytes_free; txt :utf8_free; raw :bytes_free;";
        let ast = parse(source).unwrap();
        let program = compile_source(source).unwrap();
        let vm = run_bytecode(&program, 17, 3, DEFAULT_FUEL, TraceLevel::Full);
        let oracle = oracle_run(&ast, 17, 3, DEFAULT_FUEL);
        assert_eq!(vm.output, vec![1, 1, 3, 3]);
        assert_eq!(vm.output, oracle.output);
        assert_eq!((vm.state, vm.epoch), (oracle.state, oracle.epoch));
        assert_eq!(vm.memory, oracle.memory);
        assert_eq!(vm.memory.active_objects(), 0);
        assert_eq!(vm.memory.active_elements(), 0);
        assert_eq!(
            vm.error.as_ref().map(|error| &error.code),
            oracle.error.as_ref().map(|error| &error.code)
        );

        let encoded = serialize_bytecode(&program).unwrap();
        let restored = deserialize_bytecode(&encoded).unwrap();
        let replay = run_bytecode(&restored, 17, 3, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(replay.output, vm.output);
        assert_eq!(replay.memory, vm.memory);
    }

    #[test]
    fn utf8_rejects_invalid_sequences_and_keeps_validation_typed() {
        let source = "%u8; [raw::2 :bytes_new]; raw 0 0xc0 :bytes_set; raw 1 0x80 :bytes_set; raw :utf8_valid ?{ 1 !; }:{ 0 !; }; raw :utf8_from_bytes :utf8_free; raw :bytes_free;";
        let ast = parse(source).unwrap();
        let program = compile_source(source).unwrap();
        let vm = run_bytecode(&program, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
        let oracle = oracle_run(&ast, 0, 0, DEFAULT_FUEL);
        assert_eq!(vm.output, vec![0]);
        assert_eq!(
            vm.error.as_ref().map(|error| error.code.as_str()),
            Some("E3001")
        );
        assert_eq!(
            vm.error.as_ref().map(|error| &error.code),
            oracle.error.as_ref().map(|error| &error.code)
        );

        let type_error = compile_source("%u8; [raw::1 :bytes_new]; raw :utf8_len !;").unwrap_err();
        assert_eq!(type_error.code, "E2002");
    }

    #[test]
    fn typed_array_round_trip_is_distinct_from_bytes() {
        let source = "%u8; :read<a:array> -> word { a 0 :array_get }; [array::4 :array_new]; array 0 19 :array_set; array 1 23 :array_set; array :read !; array 1 :array_get !; array :array_len !; array :array_free;";
        let ast = parse(source).unwrap();
        let program = compile_source(source).unwrap();
        let vm = run_bytecode(&program, 41, 2, DEFAULT_FUEL, TraceLevel::Full);
        let oracle = oracle_run(&ast, 41, 2, DEFAULT_FUEL);
        assert_eq!(vm.output, vec![19, 23, 4]);
        assert_eq!(vm.output, oracle.output);
        assert_eq!((vm.state, vm.epoch), (oracle.state, oracle.epoch));
        assert_eq!(vm.memory, oracle.memory);
        assert_eq!(vm.memory.active_objects(), 0);
        assert_eq!(vm.memory.active_elements(), 0);

        let encoded = serialize_bytecode(&program).unwrap();
        let restored = deserialize_bytecode(&encoded).unwrap();
        let replay = run_bytecode(&restored, 41, 2, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(replay.output, vm.output);
        assert_eq!(replay.memory, vm.memory);
    }

    #[test]
    fn typed_array_snapshot_reads_and_write_rules_are_checked() {
        let source = "%u8; [array::2 :array_new]; array 0 7 :array_set; @{ array 0 :array_get } !; array :array_free;";
        let program = compile_source(source).unwrap();
        let run = run_bytecode(&program, 9, 0, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(run.error, None);
        assert_eq!(run.output, vec![7]);
        assert_eq!((run.state, run.epoch), (46, 1));

        let write = compile_source(
            "%u8; [array::1 :array_new]; @{ array 0 1 :array_set }; array :array_free;",
        )
        .unwrap_err();
        assert_eq!(write.code, "E2101");

        let mismatch =
            compile_source("%u8; [array::1 :array_new]; array :bytes_len !;").unwrap_err();
        assert_eq!(mismatch.code, "E2002");
    }

    #[test]
    fn fixed_width_bytes_round_trip_matches_independent_oracle() {
        let source = "%u8; [raw16::2 :bytes_new]; raw16 0 0x34 :bytes_set; raw16 1 0x12 :bytes_set; [wide16::raw16 :u16_from_bytes]; [encoded16::wide16 :u16_to_bytes]; encoded16 0 :bytes_get !; encoded16 1 :bytes_get !; encoded16 :bytes_free; wide16 :u16_to_bytes :bytes_free; raw16 :bytes_free; [raw32::4 :bytes_new]; raw32 0 0x78 :bytes_set; raw32 1 0x56 :bytes_set; raw32 2 0x34 :bytes_set; raw32 3 0x12 :bytes_set; [wide32::raw32 :u32_from_bytes]; [encoded32::wide32 :u32_to_bytes]; encoded32 0 :bytes_get !; encoded32 1 :bytes_get !; encoded32 2 :bytes_get !; encoded32 3 :bytes_get !; encoded32 :bytes_free; wide32 :u32_to_bytes :bytes_free; raw32 :bytes_free; [raw64::8 :bytes_new]; raw64 0 0x88 :bytes_set; raw64 1 0x77 :bytes_set; raw64 2 0x66 :bytes_set; raw64 3 0x55 :bytes_set; raw64 4 0x44 :bytes_set; raw64 5 0x33 :bytes_set; raw64 6 0x22 :bytes_set; raw64 7 0x11 :bytes_set; [wide64::raw64 :u64_from_bytes]; [encoded64::wide64 :u64_to_bytes]; encoded64 0 :bytes_get !; encoded64 1 :bytes_get !; encoded64 2 :bytes_get !; encoded64 3 :bytes_get !; encoded64 4 :bytes_get !; encoded64 5 :bytes_get !; encoded64 6 :bytes_get !; encoded64 7 :bytes_get !; encoded64 :bytes_free; wide64 :u64_to_bytes :bytes_free; raw64 :bytes_free;";
        let ast = parse(source).unwrap();
        let program = compile_source(source).unwrap();
        let vm = run_bytecode(&program, 13, 5, DEFAULT_FUEL, TraceLevel::Full);
        let oracle = oracle_run(&ast, 13, 5, DEFAULT_FUEL);
        let expected = vec![
            0x34, 0x12, 0x78, 0x56, 0x34, 0x12, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11,
        ];
        assert_eq!(vm.output, expected);
        assert_eq!(vm.output, oracle.output);
        assert_eq!((vm.state, vm.epoch), (oracle.state, oracle.epoch));
        assert_eq!(vm.memory, oracle.memory);
        assert_eq!(vm.memory.active_objects(), 0);
        assert_eq!(vm.memory.active_elements(), 0);

        let encoded = serialize_bytecode(&program).unwrap();
        let restored = deserialize_bytecode(&encoded).unwrap();
        let replay = run_bytecode(&restored, 13, 5, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(replay.output, expected);
        assert_eq!(replay.memory, vm.memory);
        assert_eq!(replay.error, None);
    }

    #[test]
    fn fixed_width_word_bridge_and_exact_width_errors_are_typed() {
        let source = "%u8; [v16::42 :u16_from_word]; v16 :u16_to_word !; [v32::43 :u32_from_word]; v32 :u32_to_word !; [v64::44 :u64_from_word]; v64 :u64_to_word !;";
        let ast = parse(source).unwrap();
        let program = compile_source(source).unwrap();
        let vm = run_bytecode(&program, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
        let oracle = oracle_run(&ast, 0, 0, DEFAULT_FUEL);
        assert_eq!(vm.output, vec![42, 43, 44]);
        assert_eq!(vm.output, oracle.output);
        assert_eq!(vm.error, None);
        assert_eq!(oracle.error, None);

        let wrong_width = compile_source(
            "%u8; [raw::1 :bytes_new]; raw :u16_from_bytes :u16_to_word !; raw :bytes_free;",
        )
        .unwrap();
        let wrong_width_run = run_bytecode(&wrong_width, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(
            wrong_width_run
                .error
                .as_ref()
                .map(|error| error.code.as_str()),
            Some("E3001")
        );

        let narrowing = compile_source("%u8; 1 :u16_from_word :u16_to_word !;").unwrap();
        let narrowing_run = run_bytecode(&narrowing, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(narrowing_run.error, None);
        assert_eq!(narrowing_run.output, vec![1]);

        let mixed = compile_source("%u8; [raw::2 :bytes_new]; raw :u32_from_bytes !;").unwrap_err();
        assert_eq!(mixed.code, "E2002");
    }

    #[test]
    fn typed_arrays_preserve_element_width_and_type() {
        let source = "%u8; [raw16::2 :bytes_new]; raw16 0 0x34 :bytes_set; raw16 1 0x12 :bytes_set; [wide16::raw16 :u16_from_bytes]; [values16::2 :array_u16_new]; values16 0 wide16 :array_u16_set; values16 :array_u16_len !; [back16::values16 0 :array_u16_get :u16_to_bytes]; back16 0 :bytes_get !; back16 1 :bytes_get !; back16 :bytes_free; raw16 :bytes_free; values16 :array_u16_free; [values32::2 :array_u32_new]; [wide32::42 :u32_from_word]; values32 1 wide32 :array_u32_set; values32 :array_u32_len !; [back32::values32 1 :array_u32_get :u32_to_bytes]; back32 0 :bytes_get !; back32 1 :bytes_get !; back32 2 :bytes_get !; back32 3 :bytes_get !; back32 :bytes_free; values32 :array_u32_free; [values64::2 :array_u64_new]; [wide64::44 :u64_from_word]; values64 1 wide64 :array_u64_set; values64 :array_u64_len !; [back64::values64 1 :array_u64_get :u64_to_bytes]; back64 0 :bytes_get !; back64 1 :bytes_get !; back64 2 :bytes_get !; back64 3 :bytes_get !; back64 4 :bytes_get !; back64 5 :bytes_get !; back64 6 :bytes_get !; back64 7 :bytes_get !; back64 :bytes_free; values64 :array_u64_free;";
        let ast = parse(source).unwrap();
        let program = compile_source(source).unwrap();
        let vm = run_bytecode(&program, 23, 7, DEFAULT_FUEL, TraceLevel::Full);
        let oracle = oracle_run(&ast, 23, 7, DEFAULT_FUEL);
        let expected = vec![2, 0x34, 0x12, 2, 42, 0, 0, 0, 2, 44, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(vm.output, expected);
        assert_eq!(vm.output, oracle.output);
        assert_eq!((vm.state, vm.epoch), (oracle.state, oracle.epoch));
        assert_eq!(vm.memory, oracle.memory);
        assert_eq!(vm.memory.active_objects(), 0);
        assert_eq!(vm.memory.active_elements(), 0);

        let encoded = serialize_bytecode(&program).unwrap();
        let restored = deserialize_bytecode(&encoded).unwrap();
        let replay = run_bytecode(&restored, 23, 7, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(replay.output, expected);
        assert_eq!(replay.memory, vm.memory);
        assert_eq!(replay.error, None);

        let mismatch =
            compile_source("%u8; [values::1 :array_u16_new]; values 0 1 :array_u16_set;")
                .unwrap_err();
        assert_eq!(mismatch.code, "E2002");

        let cross_width =
            compile_source("%u8; [values::1 :array_u16_new]; values :array_u32_len !;")
                .unwrap_err();
        assert_eq!(cross_width.code, "E2002");
    }

    #[test]
    fn typed_array_snapshot_reads_and_bounds_are_checked() {
        let source = "%u8; [values::1 :array_u16_new]; @{ values 0 :array_u16_get :u16_to_word } !; values :array_u16_free;";
        let program = compile_source(source).unwrap();
        let run = run_bytecode(&program, 9, 0, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(run.error, None);
        assert_eq!(run.output, vec![0]);
        assert_eq!((run.state, run.epoch), (46, 1));

        let write = compile_source(
            "%u8; [values::1 :array_u16_new]; @{ values 0 1 :u16_from_word :array_u16_set }; values :array_u16_free;",
        )
        .unwrap_err();
        assert_eq!(write.code, "E2101");

        let bounds = compile_source(
            "%u8; [values::1 :array_u16_new]; values 1 :array_u16_get :u16_to_word !; values :array_u16_free;",
        )
        .unwrap();
        let bounds_run = run_bytecode(&bounds, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(
            bounds_run.error.as_ref().map(|error| error.code.as_str()),
            Some("E3101")
        );
    }

    #[test]
    fn fixed_width_arithmetic_and_comparison_match_independent_oracle() {
        let source = "%u8; [one16::1 :u16_from_word]; [two16::2 :u16_from_word]; [three16::3 :u16_from_word]; one16 two16 :u16_add :u16_to_word !; two16 one16 :u16_sub :u16_to_word !; two16 three16 :u16_mul :u16_to_word !; three16 two16 :u16_div :u16_to_word !; three16 two16 :u16_rem :u16_to_word !; one16 two16 :u16_xor :u16_to_word !; three16 two16 :u16_and :u16_to_word !; one16 two16 :u16_or :u16_to_word !; one16 three16 :u16_shl :u16_to_word !; [eight16::8 :u16_from_word]; eight16 two16 :u16_shr :u16_to_word !; one16 two16 :u16_eq ?{ 1 !; }:{ 0 !; }; one16 two16 :u16_ne ?{ 1 !; }:{ 0 !; }; one16 two16 :u16_lt ?{ 1 !; }:{ 0 !; }; one16 one16 :u16_le ?{ 1 !; }:{ 0 !; }; two16 one16 :u16_gt ?{ 1 !; }:{ 0 !; }; two16 two16 :u16_ge ?{ 1 !; }:{ 0 !; }; [raw16::2 :bytes_new]; raw16 0 0xff :bytes_set; raw16 1 0xff :bytes_set; [max16::raw16 :u16_from_bytes]; raw16 :bytes_free; [wrapped16::max16 one16 :u16_add :u16_to_bytes]; wrapped16 0 :bytes_get !; wrapped16 1 :bytes_get !; wrapped16 :bytes_free; [a32::200 :u32_from_word]; [b32::3 :u32_from_word]; a32 b32 :u32_add :u32_to_word !; [a64::100 :u64_from_word]; [b64::23 :u64_from_word]; a64 b64 :u64_add :u64_to_word !;";
        let ast = parse(source).unwrap();
        let program = compile_source(source).unwrap();
        let vm = run_bytecode(&program, 5, 3, DEFAULT_FUEL, TraceLevel::Full);
        let oracle = oracle_run(&ast, 5, 3, DEFAULT_FUEL);
        let expected = vec![
            3, 1, 6, 1, 1, 3, 2, 3, 8, 2, 0, 1, 1, 1, 1, 1, 0, 0, 203, 123,
        ];
        assert_eq!(vm.output, expected);
        assert_eq!(vm.output, oracle.output);
        assert_eq!((vm.state, vm.epoch), (oracle.state, oracle.epoch));
        assert_eq!(vm.memory, oracle.memory);
        assert_eq!(vm.memory.active_objects(), 0);
        assert_eq!(vm.memory.active_elements(), 0);

        let encoded = serialize_bytecode(&program).unwrap();
        let restored = deserialize_bytecode(&encoded).unwrap();
        let replay = run_bytecode(&restored, 5, 3, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(replay.output, expected);
        assert_eq!(replay.memory, vm.memory);
        assert_eq!(replay.error, None);
    }

    #[test]
    fn fixed_width_arithmetic_preserves_errors_and_rejects_mixed_widths() {
        let division =
            compile_source("%u8; 1 :u16_from_word 0 :u16_from_word :u16_div :u16_to_word !;")
                .unwrap();
        let division_run = run_bytecode(&division, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(
            division_run.error.as_ref().map(|error| error.code.as_str()),
            Some("E3001")
        );

        let shift =
            compile_source("%u8; 1 :u16_from_word 16 :u16_from_word :u16_shl :u16_to_word !;")
                .unwrap();
        let shift_run = run_bytecode(&shift, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(
            shift_run.error.as_ref().map(|error| error.code.as_str()),
            Some("E3001")
        );

        let mixed =
            compile_source("%u8; 1 :u16_from_word 1 :u32_from_word :u16_add :u16_to_word !;")
                .unwrap_err();
        assert_eq!(mixed.code, "E2002");
    }

    #[test]
    fn recursion_and_mutual_recursion_match_independent_oracle() {
        let direct = "%u8; :countdown<n:word> -> word { n 0 = ?{ 0; }:{ n 1 - :countdown 1 +; }; }; 5 :countdown !;";
        let direct_ast = parse(direct).unwrap();
        let direct_program = compile_source(direct).unwrap();
        let direct_vm = run_bytecode(&direct_program, 7, 3, DEFAULT_FUEL, TraceLevel::Full);
        let direct_oracle = oracle_run(&direct_ast, 7, 3, DEFAULT_FUEL);
        assert_eq!(direct_vm.output, vec![5]);
        assert_eq!(direct_vm.output, direct_oracle.output);
        assert_eq!((direct_vm.state, direct_vm.epoch), (7, 3));
        assert_eq!(
            (direct_vm.state, direct_vm.epoch),
            (direct_oracle.state, direct_oracle.epoch)
        );
        assert_eq!(direct_vm.error, None);
        assert_eq!(direct_oracle.error, None);

        let mutual = "%u8; :even<n:word> -> bool { n 0 = ?{ true; }:{ n 1 - :odd; }; }; :odd<n:word> -> bool { n 0 = ?{ false; }:{ n 1 - :even; }; }; 5 :even ?{ 1 !; }:{ 0 !; };";
        let mutual_ast = parse(mutual).unwrap();
        let mutual_program = compile_source(mutual).unwrap();
        let mutual_vm = run_bytecode(&mutual_program, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
        let mutual_oracle = oracle_run(&mutual_ast, 0, 0, DEFAULT_FUEL);
        assert_eq!(mutual_vm.output, vec![0]);
        assert_eq!(mutual_vm.output, mutual_oracle.output);
        assert_eq!((mutual_vm.state, mutual_vm.epoch), (0, 0));
        assert_eq!(
            (mutual_vm.state, mutual_vm.epoch),
            (mutual_oracle.state, mutual_oracle.epoch)
        );
        assert_eq!(mutual_vm.error, None);
        assert_eq!(mutual_oracle.error, None);
    }

    #[test]
    fn recursion_requires_explicit_return_and_enforces_depth() {
        let inferred =
            compile_source("%u8; :loop<x:word> { x :loop; }; 1 :loop :drop;").unwrap_err();
        assert_eq!(inferred.code, "E2002");

        let deep =
            compile_source("%u8; :loop<x:word> -> word { x :loop; }; 1 :loop :drop;").unwrap();
        let deep_ast = parse("%u8; :loop<x:word> -> word { x :loop; }; 1 :loop :drop;").unwrap();
        let deep_vm = run_bytecode(&deep, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
        let deep_oracle = oracle_run(&deep_ast, 0, 0, DEFAULT_FUEL);
        assert_eq!(
            deep_vm.error.as_ref().map(|error| error.code.as_str()),
            Some("E6001")
        );
        assert_eq!(
            deep_oracle.error.as_ref().map(|error| error.code.as_str()),
            Some("E6001")
        );
        assert_eq!(deep_vm.output, deep_oracle.output);
        assert_eq!(
            (deep_vm.state, deep_vm.epoch),
            (deep_oracle.state, deep_oracle.epoch)
        );
    }

    #[test]
    fn vm_recursion_boundary_runs_on_explicit_heap_frames() {
        let source = format!(
            "%u8; :countdown<n:word> -> word {{ n 0 = ?{{ 0; }}:{{ n 1 - :countdown; }}; }}; {} :countdown !;",
            MAX_CALL_DEPTH - 1
        );
        let program = compile_source(&source).unwrap();
        let run = run_bytecode(&program, 0, 0, 10_000, TraceLevel::Off);
        assert_eq!(run.output, vec![0]);
        assert_eq!(run.error, None);

        let too_deep = "%u8; :loop<x:word> -> word { x :loop; }; 1 :loop :drop;".to_owned();
        let program = compile_source(&too_deep).unwrap();
        let run = run_bytecode(&program, 0, 0, 10_000, TraceLevel::Off);
        assert_eq!(
            run.error.as_ref().map(|error| error.code.as_str()),
            Some("E6001")
        );
    }

    #[test]
    fn result_values_match_independent_oracle_and_bytecode_round_trip() {
        let source = "%u8; :read<x:word> -> result { x 0 = ?{ 100 :result_err; }:{ x :result_ok; }; }; 0 :read 9 :result_unwrap_or !; 7 :read :result_is_ok ?{ 1 !; }:{ 0 !; }; 7 :read :result_unwrap !; 0 :read :result_error !;";
        let ast = parse(source).unwrap();
        let program = compile_source(source).unwrap();
        let vm = run_bytecode(&program, 23, 4, DEFAULT_FUEL, TraceLevel::Full);
        let oracle = oracle_run(&ast, 23, 4, DEFAULT_FUEL);
        let expected = vec![9, 1, 7, 100];
        assert_eq!(vm.error, None);
        assert_eq!(vm.output, expected);
        assert_eq!(vm.output, oracle.output);
        assert_eq!((vm.state, vm.epoch), (oracle.state, oracle.epoch));
        assert_eq!(vm.memory, oracle.memory);

        let encoded = serialize_bytecode(&program).unwrap();
        let restored = deserialize_bytecode(&encoded).unwrap();
        let replay = run_bytecode(&restored, 23, 4, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(replay.error, None);
        assert_eq!(replay.output, expected);
        assert_eq!((replay.state, replay.epoch), (vm.state, vm.epoch));
    }

    #[test]
    fn result_errors_and_return_types_are_checked() {
        let typed = "%u8; :make<x:word> -> result { x :result_ok; }; 11 :make :result_unwrap !;";
        let typed_ast = parse(typed).unwrap();
        let typed_program = compile_source(typed).unwrap();
        let typed_vm = run_bytecode(&typed_program, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
        let typed_oracle = oracle_run(&typed_ast, 0, 0, DEFAULT_FUEL);
        assert_eq!(typed_vm.output, vec![11]);
        assert_eq!(typed_vm.output, typed_oracle.output);
        assert_eq!(typed_vm.error, None);
        assert_eq!(typed_oracle.error, None);

        let mismatch =
            compile_source("%u8; :bad<x:word> -> word { x :result_ok; }; 1 :bad !;").unwrap_err();
        assert_eq!(mismatch.code, "E2002");

        for source in [
            "%u8; 7 :result_err :result_unwrap !;",
            "%u8; 7 :result_ok :result_error !;",
        ] {
            let ast = parse(source).unwrap();
            let program = compile_source(source).unwrap();
            let vm = run_bytecode(&program, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
            let oracle = oracle_run(&ast, 0, 0, DEFAULT_FUEL);
            assert_eq!(
                vm.error.as_ref().map(|error| error.code.as_str()),
                Some("E3001")
            );
            assert_eq!(
                oracle.error.as_ref().map(|error| error.code.as_str()),
                Some("E3001")
            );
            assert_eq!(vm.output, oracle.output);
            assert_eq!((vm.state, vm.epoch), (oracle.state, oracle.epoch));
        }

        let wrong_payload = compile_source("%u8; true :result_ok;").unwrap_err();
        assert_eq!(wrong_payload.code, "E2002");
    }

    #[test]
    fn record_values_match_independent_oracle_and_bytecode_round_trip() {
        let source = include_str!("../examples/record.jud");
        let ast = parse(source).unwrap();
        let program = compile_source(source).unwrap();
        let vm = run_bytecode(&program, 23, 4, DEFAULT_FUEL, TraceLevel::Full);
        let oracle = oracle_run(&ast, 23, 4, DEFAULT_FUEL);
        let expected = vec![3, 4, 4, 3];
        assert_eq!(vm.error, None);
        assert_eq!(vm.output, expected);
        assert_eq!(vm.output, oracle.output);
        assert_eq!((vm.state, vm.epoch), (oracle.state, oracle.epoch));
        assert_eq!(vm.memory, oracle.memory);

        let encoded = serialize_bytecode(&program).unwrap();
        let restored = deserialize_bytecode(&encoded).unwrap();
        let replay = run_bytecode(&restored, 23, 4, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(replay.error, None);
        assert_eq!(replay.output, expected);
        assert_eq!((replay.state, replay.epoch), (vm.state, vm.epoch));
        assert_eq!(replay.memory, vm.memory);
    }

    #[test]
    fn record_types_and_immutable_updates_are_checked() {
        let valid = "%u8; [pair::1 2 :record_make]; pair 9 :record_with_first :record_second !; pair 8 :record_with_second :record_first !;";
        let program = compile_source(valid).unwrap();
        let run = run_bytecode(&program, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(run.error, None);
        assert_eq!(run.output, vec![2, 1]);

        let generic_source = "%u8; record Point { x:word; y:word; }; [point::7 9 :Point_make]; point 0 :record_get !; point 1 :record_get !;";
        let generic_ast = parse(generic_source).unwrap();
        let generic_program = compile_source(generic_source).unwrap();
        let generic_vm = run_bytecode(&generic_program, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
        let generic_oracle = oracle_run(&generic_ast, 0, 0, DEFAULT_FUEL);
        assert_eq!(generic_vm.error, None);
        assert_eq!(generic_vm.output, vec![7, 9]);
        assert_eq!(generic_vm.output, generic_oracle.output);
        assert_eq!(generic_oracle.error, None);

        let out_of_range = compile_source(
            "%u8; record Point { x:word; y:word; }; [point::7 9 :Point_make]; point 2 :record_get !;",
        )
        .unwrap();
        let out_of_range_vm = run_bytecode(&out_of_range, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(
            out_of_range_vm
                .error
                .as_ref()
                .map(|error| error.code.as_str()),
            Some("E3001")
        );

        for source in [
            "%u8; 1 :record_first !;",
            "%u8; 1 2 :record_make true :record_with_first;",
            "%u8; :bad<a:word b:word> -> word { a b :record_make; }; 1 2 :bad !;",
        ] {
            let error = compile_source(source).unwrap_err();
            assert_eq!(error.code, "E2002");
        }
    }

    #[test]
    fn record_schema_values_are_typed_and_round_trip() {
        let source = include_str!("../examples/record_schema.jud");
        let ast = parse(source).unwrap();
        let formatted = format_program(&ast);
        assert_eq!(format_program(&parse(&formatted).unwrap()), formatted);
        let program = compile_source(source).unwrap();
        assert_eq!(program.records.len(), 1);
        assert_eq!(program.records[0].name, "Point");
        assert_eq!(program.records[0].fields.len(), 2);

        let vm = run_bytecode(&program, 13, 2, DEFAULT_FUEL, TraceLevel::Full);
        let oracle = oracle_run(&ast, 13, 2, DEFAULT_FUEL);
        assert_eq!(vm.error, None);
        assert_eq!(vm.output, vec![3, 4, 4, 3, 7]);
        assert_eq!(vm.output, oracle.output);
        assert_eq!((vm.state, vm.epoch), (oracle.state, oracle.epoch));
        assert_eq!(vm.memory, oracle.memory);

        let encoded = serialize_bytecode(&program).unwrap();
        let restored = deserialize_bytecode(&encoded).unwrap();
        let replay = run_bytecode(&restored, 13, 2, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(replay.error, None);
        assert_eq!(replay.output, vm.output);
        assert_eq!((replay.state, replay.epoch), (vm.state, vm.epoch));
    }

    #[test]
    fn record_schema_rejects_cross_schema_and_invalid_fields() {
        let cross_schema = compile_source(
            "%u8; record Point { x:word; y:word; }; record Size { w:word; h:word; }; [p::1 2 :Point_make]; p :Size_w !;",
        )
        .unwrap_err();
        assert_eq!(cross_schema.code, "E2002");

        for source in [
            "%u8; record Empty { };",
            "%u8; record Duplicate { x:word; x:word; };",
            "%u8; record BoolField { ok:bool; };",
        ] {
            let error = compile_source(source).unwrap_err();
            assert!(matches!(error.code.as_str(), "E1001" | "E2002"));
        }
    }

    #[test]
    fn modules_resolve_nested_functions_and_dependency_digest() {
        let root =
            std::env::temp_dir().join(format!("judecca-m2-modules-{}-graph", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            root.join("helper.jud"),
            "%u8; :step<x:word> -> word { x 1 +; };",
        )
        .unwrap();
        std::fs::write(
            root.join("math.jud"),
            "%u8; import helper; :inc<x:word> -> word { x :step; };",
        )
        .unwrap();
        let main_path = root.join("main.jud");
        std::fs::write(&main_path, "%u8; import math; 5 :inc !;").unwrap();

        let parsed = parse("%u8; import math; 5 :inc !;").unwrap();
        let formatted = format_program(&parsed);
        assert_eq!(formatted, "%u8;\nimport math;\n5;\n:inc;\n!;\n");
        assert_eq!(format_program(&parse(&formatted).unwrap()), formatted);

        let program = compile_path(&main_path).unwrap();
        assert_eq!(program.functions.len(), 2);
        let run = run_bytecode(&program, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(run.error, None);
        assert_eq!(run.output, vec![6]);

        let encoded = serialize_bytecode(&program).unwrap();
        let restored = deserialize_bytecode(&encoded).unwrap();
        assert_eq!(
            run_bytecode(&restored, 0, 0, DEFAULT_FUEL, TraceLevel::Off).output,
            vec![6]
        );

        std::fs::write(
            root.join("helper.jud"),
            "%u8; :step<x:word> -> word { x 2 +; };",
        )
        .unwrap();
        let changed = compile_path(&main_path).unwrap();
        assert_ne!(program.digest, changed.digest);
        assert_eq!(
            run_bytecode(&changed, 0, 0, DEFAULT_FUEL, TraceLevel::Off).output,
            vec![7]
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn modules_reject_cycles_duplicate_imports_and_imported_bodies() {
        let root =
            std::env::temp_dir().join(format!("judecca-m2-modules-{}-errors", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("a.jud"), "%u8; import b;").unwrap();
        std::fs::write(root.join("b.jud"), "%u8; import a;").unwrap();
        let cycle = compile_path(&root.join("a.jud")).unwrap_err();
        assert_eq!(cycle.code, "E1001");
        assert!(cycle.message.contains("cyclic"));

        std::fs::write(root.join("duplicate.jud"), "%u8; import a; import a;").unwrap();
        let duplicate = compile_path(&root.join("duplicate.jud")).unwrap_err();
        assert_eq!(duplicate.code, "E1001");
        assert!(duplicate.message.contains("duplicate"));

        std::fs::write(root.join("body.jud"), "%u8; 1 !;").unwrap();
        std::fs::write(root.join("imports_body.jud"), "%u8; import body;").unwrap();
        let body = compile_path(&root.join("imports_body.jud")).unwrap_err();
        assert_eq!(body.code, "E1001");
        assert!(body.message.contains("top-level body"));

        let direct = compile_source("%u8; import a;").unwrap_err();
        assert_eq!(direct.code, "E1001");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn modules_resolve_named_records_and_remap_schema_ids() {
        let root =
            std::env::temp_dir().join(format!("judecca-m2-module-records-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            root.join("ops.jud"),
            "%u8; record Point { x:word; y:word; }; :move<p:Point dx:word> -> Point { p dx :Point_with_x; };",
        )
        .unwrap();
        std::fs::write(
            root.join("other.jud"),
            "%u8; record Box { x:word; y:word; };",
        )
        .unwrap();
        let main_path = root.join("main.jud");
        let cache_path = root.join("records.jinc");
        std::fs::write(
            &main_path,
            "%u8; import ops; import other; [p::3 4 :Point_make]; p 9 :move :Point_y !; p :Point_x !; 8 6 :Box_make :Box_y !;",
        )
        .unwrap();

        let first = compile_path_incremental(&main_path, &cache_path).unwrap();
        assert_eq!(first.program.records.len(), 2);
        assert_eq!(first.program.records[0].name, "Point");
        assert_eq!(first.program.records[1].name, "Box");
        let move_code = first
            .program
            .functions
            .iter()
            .find(|function| function.name == "move")
            .unwrap();
        assert_eq!(
            move_code.params,
            vec![ValueType::Record(1), ValueType::Word]
        );
        assert_eq!(move_code.returns, vec![ValueType::Record(1)]);
        let run = run_bytecode(&first.program, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(run.error, None);
        assert_eq!(run.output, vec![4, 3, 6]);

        let encoded = serialize_bytecode(&first.program).unwrap();
        let restored = deserialize_bytecode(&encoded).unwrap();
        assert_eq!(restored.records.len(), first.program.records.len());
        assert_eq!(restored.records[0].name, "Point");
        assert_eq!(restored.records[1].name, "Box");
        assert_eq!(
            restored.records[0]
                .fields
                .iter()
                .map(|field| field.name.as_str())
                .collect::<Vec<_>>(),
            vec!["x", "y"]
        );
        assert_eq!(
            run_bytecode(&restored, 0, 0, DEFAULT_FUEL, TraceLevel::Off).output,
            run.output
        );

        let second = compile_path_incremental(&main_path, &cache_path).unwrap();
        assert!(second.report.cache_hit);
        assert_eq!(second.program.digest, first.program.digest);

        std::fs::write(
            root.join("other.jud"),
            "%u8; record Box { z:word; y:word; };",
        )
        .unwrap();
        let changed_schema = compile_path_incremental(&main_path, &cache_path).unwrap();
        assert!(!changed_schema.report.cache_hit);
        assert_ne!(changed_schema.program.digest, first.program.digest);
        assert!(changed_schema
            .report
            .interface_changed_modules
            .iter()
            .any(|path| path.ends_with("other.jud")));
        assert_eq!(
            run_bytecode(&changed_schema.program, 0, 0, DEFAULT_FUEL, TraceLevel::Off).output,
            vec![4, 3, 6]
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn incremental_cache_reuses_artifact_and_reports_invalidation_scope() {
        let root =
            std::env::temp_dir().join(format!("judecca-m2-incremental-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            root.join("helper.jud"),
            "%u8; :step<x:word> -> word { x 1 +; };",
        )
        .unwrap();
        std::fs::write(
            root.join("math.jud"),
            "%u8; import helper; :inc<x:word> -> word { x :step; };",
        )
        .unwrap();
        let main_path = root.join("main.jud");
        let cache_path = root.join("build.jinc");
        std::fs::write(&main_path, "%u8; import math; 5 :inc !;").unwrap();

        let first = compile_path_incremental(&main_path, &cache_path).unwrap();
        assert!(!first.report.cache_hit);
        assert_eq!(first.report.unchanged_modules.len(), 0);
        assert_eq!(first.report.invalidated_modules.len(), 3);
        assert_eq!(
            run_bytecode(&first.program, 0, 0, DEFAULT_FUEL, TraceLevel::Off).output,
            vec![6]
        );

        let second = compile_path_incremental(&main_path, &cache_path).unwrap();
        assert!(second.report.cache_hit);
        assert_eq!(second.report.unchanged_modules.len(), 3);
        assert_eq!(second.report.invalidated_modules.len(), 0);
        assert_eq!(second.program.digest, first.program.digest);

        std::fs::write(&main_path, "%u8; import math; 6 :inc !;").unwrap();
        let changed_root = compile_path_incremental(&main_path, &cache_path).unwrap();
        assert!(!changed_root.report.cache_hit);
        assert_eq!(changed_root.report.unchanged_modules.len(), 2);
        assert_eq!(changed_root.report.invalidated_modules.len(), 1);
        assert!(changed_root
            .report
            .invalidated_modules
            .iter()
            .any(|path| path.ends_with("main.jud")));
        assert!(changed_root.report.interface_changed_modules.is_empty());
        assert_eq!(
            run_bytecode(&changed_root.program, 0, 0, DEFAULT_FUEL, TraceLevel::Off).output,
            vec![7]
        );

        std::fs::write(
            root.join("helper.jud"),
            "%u8; :step<x:word> -> word { x 1 /; };",
        )
        .unwrap();
        let changed_effect = compile_path_incremental(&main_path, &cache_path).unwrap();
        assert!(!changed_effect.report.cache_hit);
        assert_eq!(changed_effect.report.invalidated_modules.len(), 3);
        assert!(changed_effect
            .report
            .interface_changed_modules
            .iter()
            .any(|path| path.ends_with("helper.jud")));
        assert_eq!(
            run_bytecode(&changed_effect.program, 0, 0, DEFAULT_FUEL, TraceLevel::Off).output,
            vec![6]
        );

        std::fs::write(&cache_path, b"corrupt").unwrap();
        let corrupt = compile_path_incremental(&main_path, &cache_path).unwrap_err();
        assert_eq!(corrupt.code, "E5001");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn rejects_unsupported_and_invalid_programs() {
        let unknown_attribute =
            compile_source("%u8; :step<x:word> -> word [wat] { x };").unwrap_err();
        assert_eq!(unknown_attribute.code, "E1001");

        let type_error = compile_source("%u8; true 1 + !;").unwrap_err();
        assert_eq!(type_error.code, "E2002");

        let nested = compile_source("%u8; @{ @{ 1 2 + } } !;").unwrap();
        let nested_run = run_bytecode(&nested, 7, 0, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(nested_run.error, None);
        assert_eq!(nested_run.output, vec![3]);
        assert_eq!((nested_run.state, nested_run.epoch), (36, 1));

        let indirect_nested = compile_source(
            "%u8; :inner<x:word> -> word { @{ x; } }; :middle<x:word> -> word { x :inner; }; :outer<x:word> -> word { @{ x :middle; } }; 1 :outer !;",
        )
        .unwrap();
        let indirect_nested_run =
            run_bytecode(&indirect_nested, 7, 0, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(indirect_nested_run.error, None);
        assert_eq!(indirect_nested_run.output, vec![1]);
        assert_eq!(
            (indirect_nested_run.state, indirect_nested_run.epoch),
            (36, 1)
        );

        let indirect_snapshot =
            compile_source("%u8; :inner<x:word> -> word { @{ x; } }; :middle<x:word> -> word { x :inner; }; 5 :middle !;")
                .unwrap();
        let indirect_run = run_bytecode(&indirect_snapshot, 7, 0, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(indirect_run.error, None);
        assert_eq!(indirect_run.output, vec![5]);
        assert_eq!((indirect_run.state, indirect_run.epoch), (36, 1));

        let outer_store = compile_source("%u8; [x::1]; @{ 2 -> x; }; x !;").unwrap_err();
        assert_eq!(outer_store.code, "E2101");

        let div = compile_source("%u8; 1 0 / !;").unwrap();
        let div_run = run_bytecode(&div, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(
            div_run.error.as_ref().map(|error| error.code.as_str()),
            Some("E3001")
        );
        assert_eq!((div_run.state, div_run.epoch), (0, 0));

        let shift = compile_source("%u8; 1 8 << !;").unwrap();
        let shift_run = run_bytecode(&shift, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(
            shift_run.error.as_ref().map(|error| error.code.as_str()),
            Some("E3001")
        );
    }

    #[test]
    fn dynamic_slots_build_validate_activate_live_and_pin() {
        let source = "%u8; :step<x:word> -> word [dynamic] { [b::x :bytes_new]; b :bytes_len :drop; b :bytes_free; x 1 +; };";
        let parsed = parse(source).unwrap();
        assert!(parsed.functions[0].dynamic);
        assert!(format_program(&parsed).contains("[dynamic]"));

        let program = compile_source(source).unwrap();
        assert!(program.functions[0].dynamic);
        let encoded = serialize_bytecode(&program).unwrap();
        let decoded = deserialize_bytecode(&encoded).unwrap();
        assert!(decoded.functions[0].dynamic);

        let mut runtime = DynamicRuntime::new(program, 0, 0).unwrap();
        assert_eq!(runtime.revision("step").unwrap(), 0);

        let before_patch = runtime.code_call_live("step", &[10], DEFAULT_FUEL);
        assert_eq!(before_patch.error, None);
        assert_eq!(before_patch.values, vec![11]);
        assert_eq!((before_patch.state, before_patch.epoch), (0, 0));

        let fixed = runtime.code_pin("step").unwrap();
        assert_eq!(fixed.slot(), "step");
        assert_eq!(fixed.revision(), 0);

        let candidate = runtime
            .code_build("step", "%u8; :step<x:word> -> word { x 2 +; };")
            .unwrap();
        assert_eq!(candidate.slot(), "step");
        assert!(candidate.nodes() > 0);
        let approved = runtime
            .code_validate(&candidate, DynamicPolicy::default())
            .unwrap();
        assert_eq!(approved.slot(), "step");
        let revision = runtime.code_activate("step", 0, approved).unwrap();
        assert_eq!(revision, 1);

        let after_patch = runtime.code_call_live("step", &[10], DEFAULT_FUEL);
        assert_eq!(after_patch.error, None);
        assert_eq!(after_patch.values, vec![12]);
        let pinned = runtime.code_call_fixed(&fixed, &[10], DEFAULT_FUEL);
        assert_eq!(pinned.error, None);
        assert_eq!(pinned.values, vec![11]);

        let stale = runtime
            .code_build("step", "%u8; :step<x:word> -> word { x 3 +; };")
            .unwrap();
        let stale_approved = runtime
            .code_validate(&stale, DynamicPolicy::default())
            .unwrap();
        let conflict = runtime
            .code_activate("step", 0, stale_approved)
            .unwrap_err();
        assert_eq!(conflict.code, "E7001");

        let memory_candidate = runtime
            .code_build(
                "step",
                "%u8; :step<x:word> -> word { [b::1 :bytes_new]; b :bytes_len; b :bytes_free; x +; };",
            )
            .unwrap();
        let memory_approved = runtime
            .code_validate(&memory_candidate, DynamicPolicy::default())
            .unwrap();
        runtime.code_activate("step", 1, memory_approved).unwrap();
        let memory_result = runtime.code_call_live("step", &[10], DEFAULT_FUEL);
        assert_eq!(memory_result.error, None);
        assert_eq!(memory_result.values, vec![11]);
        assert_eq!(memory_result.memory.active_objects(), 0);
    }

    #[test]
    fn dynamic_source_candidate_calls_allowed_static_scalar_helper() {
        let program = compile_source(
            "%u8; :inc<a:word b:word> -> word { a b +; }; :step<x:word> -> word [dynamic] { x 1 +; };",
        )
        .unwrap();
        let mut runtime = DynamicRuntime::new(program, 0, 0).unwrap();

        let candidate = runtime
            .code_build("step", "%u8; :step<x:word> -> word { x 2 :inc; };")
            .unwrap();
        let approved = runtime
            .code_validate(&candidate, DynamicPolicy::default())
            .unwrap();
        runtime.code_activate("step", 0, approved).unwrap();

        let result = runtime.code_call_live("step", &[10], DEFAULT_FUEL);
        assert_eq!(result.error, None);
        assert_eq!(result.values, vec![12]);
    }

    #[test]
    fn dynamic_source_candidate_rejects_non_pure_helpers() {
        let program = compile_source(
            "%u8;              :other<x:word> -> word [dynamic] { x 2 +; };              :emit<x:word> -> word { x :dup !; };              :allocate<x:word> -> word { [b::1 :bytes_new]; b :bytes_len; b :bytes_free; x +; };              :step<x:word> -> word [dynamic] { x 1 +; };",
        )
        .unwrap();
        let runtime = DynamicRuntime::new(program, 0, 0).unwrap();

        for source in [
            "%u8; :step<x:word> -> word { x :other; };",
            "%u8; :step<x:word> -> word { x :emit; };",
            "%u8; :step<x:word> -> word { x :allocate; };",
        ] {
            let error = runtime.code_build("step", source).unwrap_err();
            assert_eq!(error.code, "E7001", "source={source}");
        }
    }

    #[test]
    fn typed_dynamic_builder_calls_allowed_static_scalar_helper() {
        let program = compile_source(
            "%u8; :inc<a:word b:word> -> word { a b +; }; :step<x:word> -> word [dynamic] { x 1 +; };",
        )
        .unwrap();
        let mut runtime = DynamicRuntime::new(program, 0, 0).unwrap();
        let mut builder = runtime.code_builder("step").unwrap();
        builder.argument(0).push_word(2);
        builder.call("inc").unwrap();
        let candidate = builder.build().unwrap();
        let approved = runtime
            .code_validate(&candidate, DynamicPolicy::default())
            .unwrap();
        runtime.code_activate("step", 0, approved).unwrap();
        let result = runtime.code_call_live("step", &[10], DEFAULT_FUEL);
        assert_eq!(result.error, None);
        assert_eq!(result.values, vec![12]);
    }

    #[test]
    fn typed_dynamic_builder_supports_scalar_helper_return_type_change() {
        let program = compile_source(
            "%u8; :is_zero<x:word> -> bool { x 0 =; }; :step<x:word> -> bool [dynamic] { false; };",
        )
        .unwrap();
        let mut runtime = DynamicRuntime::new(program, 0, 0).unwrap();
        let mut builder = runtime.code_builder("step").unwrap();
        builder.argument(0).call("is_zero").unwrap();
        let candidate = builder.build().unwrap();
        let approved = runtime
            .code_validate(&candidate, DynamicPolicy::default())
            .unwrap();
        runtime.code_activate("step", 0, approved).unwrap();

        let zero = runtime.code_call_live_scalar("step", &[0], DEFAULT_FUEL);
        assert_eq!(zero.value, Some(1));
        assert_eq!(zero.value_type, ValueType::Bool);
        assert_eq!(zero.error, None);

        let nonzero = runtime.code_call_live_scalar("step", &[1], DEFAULT_FUEL);
        assert_eq!(nonzero.value, Some(0));
        assert_eq!(nonzero.value_type, ValueType::Bool);
        assert_eq!(nonzero.error, None);
    }

    #[test]
    fn typed_dynamic_builder_rejects_dynamic_io_and_memory_helpers() {
        let program = compile_source(
            "%u8; \
             :other<x:word> -> word [dynamic] { x 2 +; }; \
             :emit<x:word> -> word { x :dup !; }; \
             :allocate<x:word> -> word { [b::1 :bytes_new]; b :bytes_len; b :bytes_free; x +; }; \
             :step<x:word> -> word [dynamic] { x 1 +; };",
        )
        .unwrap();
        let runtime = DynamicRuntime::new(program, 0, 0).unwrap();
        let mut builder = runtime.code_builder("step").unwrap();

        assert_eq!(builder.call("other").unwrap_err().code, "E7001");
        assert_eq!(builder.call("emit").unwrap_err().code, "E7001");
        assert_eq!(builder.call("allocate").unwrap_err().code, "E7001");
    }

    #[test]
    fn typed_dynamic_builder_emits_checked_branch_and_state_candidate() {
        let program = compile_source("%u8; :step<x:word> -> word [dynamic] { x 1 ~3; };").unwrap();
        let mut runtime = DynamicRuntime::new(program, 7, 0).unwrap();

        let mut builder = runtime.code_builder("step").unwrap();
        builder
            .argument(0)
            .push_word(10)
            .compare(DynamicCompare::Greater)
            .branch(
                vec![
                    DynamicOp::argument(0),
                    DynamicOp::word(1),
                    DynamicOp::binary(DynamicBinary::Add),
                ],
                vec![
                    DynamicOp::argument(0),
                    DynamicOp::word(1),
                    DynamicOp::binary(DynamicBinary::Sub),
                ],
            );
        let candidate = builder.build().unwrap();
        assert!(candidate.nodes() >= 5);
        let approved = runtime
            .code_validate(&candidate, DynamicPolicy::default())
            .unwrap();
        runtime.code_activate("step", 0, approved).unwrap();

        let high = runtime.code_call_live("step", &[20], DEFAULT_FUEL);
        assert_eq!(high.error, None);
        assert_eq!(high.values, vec![21]);
        assert_eq!((high.state, high.epoch), (7, 0));
        let low = runtime.code_call_live("step", &[5], DEFAULT_FUEL);
        assert_eq!(low.error, None);
        assert_eq!(low.values, vec![4]);
        assert_eq!((low.state, low.epoch), (7, 0));

        let mut state_builder = runtime.code_builder("step").unwrap();
        state_builder.argument(0).push_word(1).state(3);
        let state_candidate = state_builder.build().unwrap();
        let state_approved = runtime
            .code_validate(&state_candidate, DynamicPolicy::default())
            .unwrap();
        runtime.code_activate("step", 1, state_approved).unwrap();
        let state_result = runtime.code_call_live("step", &[1], DEFAULT_FUEL);
        assert_eq!(state_result.error, None);
        assert_eq!(state_result.state, 36);
        assert_eq!(state_result.epoch, 1);

        let mut invalid = runtime.code_builder("step").unwrap();
        invalid
            .push_bool(true)
            .push_word(1)
            .binary(DynamicBinary::Add);
        let error = invalid.build().unwrap_err();
        assert_eq!(error.code, "E2002");

        let mut oversized = runtime.code_builder("step").unwrap();
        for _ in 0..=MAX_DYNAMIC_NODES {
            oversized.push_word(1);
        }
        let cap_error = oversized.build().unwrap_err();
        assert_eq!(cap_error.code, "E6001");
    }

    #[test]
    fn typed_dynamic_scalar_builder_source_and_trace_preserve_width() {
        let program =
            compile_source("%u8; :step<x:u16> -> u16 [dynamic] { x 1 :u16_from_word :u16_add; };")
                .unwrap();
        let mut runtime = DynamicRuntime::new(program, 0, 0).unwrap();

        let mut builder = runtime.code_builder("step").unwrap();
        builder
            .argument(0)
            .push_word(1)
            .fixed_from_word(16)
            .fixed_binary(16, DynamicBinary::Add);
        let candidate = builder.build().unwrap();
        let approved = runtime
            .code_validate(&candidate, DynamicPolicy::default())
            .unwrap();
        runtime.code_activate("step", 0, approved).unwrap();

        let result = runtime.code_call_live_scalar("step", &[u16::MAX as u64], DEFAULT_FUEL);
        assert_eq!(result.value, Some(0));
        assert_eq!(result.value_type, ValueType::U16);
        assert_eq!(result.error, None);

        runtime.begin_trace().unwrap();
        let fixed = runtime.code_pin("step").unwrap();
        let initial = runtime.code_call_live_scalar("step", &[10], DEFAULT_FUEL);
        assert_eq!(initial.value, Some(11));

        let source = runtime
            .code_build(
                "step",
                "%u8; :step<x:u16> -> u16 { x 2 :u16_from_word :u16_add; };",
            )
            .unwrap();
        let approved = runtime
            .code_validate(&source, DynamicPolicy::default())
            .unwrap();
        runtime.code_activate("step", 1, approved).unwrap();

        let pinned = runtime.code_call_fixed_scalar(&fixed, &[10], DEFAULT_FUEL);
        let live = runtime.code_call_live_scalar("step", &[10], DEFAULT_FUEL);
        assert_eq!((pinned.value, live.value), (Some(11), Some(12)));
        assert_eq!(pinned.value_type, ValueType::U16);
        assert_eq!(live.value_type, ValueType::U16);

        let trace = runtime.take_trace().unwrap();
        let encoded = trace.to_bytes().unwrap();
        assert!(String::from_utf8_lossy(&encoded).starts_with("JDTRACE 2\n"));
        let decoded = DynamicTraceRecord::from_bytes(&encoded).unwrap();
        assert_eq!(decoded.events, trace.events);
        let replay = replay_dynamic_trace(&decoded).unwrap();
        assert_eq!((replay.state, replay.epoch), (0, 0));
        assert_eq!(replay.events, trace.events);
    }

    #[test]
    fn dynamic_trace_round_trip_replays_patch_conflict_live_and_fixed_calls() {
        let program = compile_source("%u8; :step<x:word> -> word [dynamic] { x 1 +; };").unwrap();
        let mut runtime = DynamicRuntime::new(program, 0, 0).unwrap();
        runtime.begin_trace().unwrap();

        let fixed = runtime.code_pin("step").unwrap();
        let initial = runtime.code_call_live("step", &[10], DEFAULT_FUEL);
        assert_eq!(initial.values, vec![11]);

        let candidate = runtime
            .code_build("step", "%u8; :step<x:word> -> word { x 2 +; };")
            .unwrap();
        let approved = runtime
            .code_validate(&candidate, DynamicPolicy::default())
            .unwrap();
        runtime.code_activate("step", 0, approved).unwrap();

        let pinned = runtime.code_call_fixed(&fixed, &[10], DEFAULT_FUEL);
        assert_eq!(pinned.values, vec![11]);

        let stale = runtime
            .code_build("step", "%u8; :step<x:word> -> word { x 3 +; };")
            .unwrap();
        let stale_approved = runtime
            .code_validate(&stale, DynamicPolicy::default())
            .unwrap();
        let conflict = runtime.code_activate("step", 0, stale_approved);
        assert_eq!(conflict.unwrap_err().code, "E7001");

        let live = runtime.code_call_live("step", &[10], DEFAULT_FUEL);
        assert_eq!(live.values, vec![12]);
        let trace = runtime.take_trace().unwrap();
        assert_eq!(trace.events.len(), 5);

        let decoded = DynamicTraceRecord::from_bytes(&trace.to_bytes().unwrap()).unwrap();
        assert_eq!(decoded.events, trace.events);
        let replay = replay_dynamic_trace(&decoded).unwrap();
        assert_eq!((replay.state, replay.epoch), (0, 0));
        assert_eq!(replay.events, trace.events);
    }

    #[test]
    fn ssa_repeat_unrolls_bounded_counts_and_omits_zero_count_effects() {
        let parsed = parse("%u8; :loop<x:word> -> word { x 3 #{ 1 2 ~ :drop; }; };").unwrap();
        let signatures = typecheck(&parsed).unwrap();
        let ssa = build_ssa(&parsed, &signatures).unwrap();
        verify_ssa(&ssa).unwrap();

        let function = &ssa.functions[0];
        let marker = function
            .instructions
            .iter()
            .find(|instruction| instruction.op == "repeat")
            .unwrap();
        assert_eq!(marker.repeat_count, Some(3));
        let state_ops = function
            .instructions
            .iter()
            .filter(|instruction| instruction.op == "state_op")
            .collect::<Vec<_>>();
        assert_eq!(state_ops.len(), 3);
        assert_eq!(
            state_ops
                .iter()
                .map(|instruction| instruction.ctx_out)
                .collect::<Vec<_>>(),
            vec![Some(1), Some(2), Some(3)]
        );

        let large = parse("%u8; :large<x:word> -> word { x 1025 #{ 1 2 ~ :drop; }; };").unwrap();
        let large_signatures = typecheck(&large).unwrap();
        let large_ssa = build_ssa(&large, &large_signatures).unwrap();
        verify_ssa(&large_ssa).unwrap();
        let large_function = &large_ssa.functions[0];
        let large_marker = large_function
            .instructions
            .iter()
            .find(|instruction| instruction.op == "repeat")
            .unwrap();
        assert_eq!(large_marker.repeat_count, Some(1025));
        assert!(large_marker.ctx_out.is_some());
        assert!(large_marker.repeat_back_token.is_some());
        assert!(large_function
            .instructions
            .iter()
            .any(|instruction| instruction.op == "loop.phi"));
        assert!(large_function
            .instructions
            .iter()
            .any(|instruction| instruction.op == "repeat.end"));
        assert_eq!(
            large_function
                .instructions
                .iter()
                .filter(|instruction| instruction.op == "state_op")
                .count(),
            1
        );

        let large_source = "%u8; :large<x:word> -> word { x 1025 #{ 1 2 ~ :drop; }; }; 7 :large !;";
        let large_ast = parse(large_source).unwrap();
        let large_program = compile_source(large_source).unwrap();
        let large_vm = run_bytecode(&large_program, 7, 0, DEFAULT_FUEL, TraceLevel::Off);
        let large_oracle = oracle_run(&large_ast, 7, 0, DEFAULT_FUEL);
        assert_eq!(large_vm.error, None);
        assert_eq!(large_vm.output, vec![7]);
        assert_eq!(
            (large_vm.state, large_vm.epoch),
            (large_oracle.state, large_oracle.epoch)
        );
        assert_eq!((large_vm.state, large_vm.epoch), (large_oracle.state, 1025));

        let zero = parse("%u8; :zero<x:word> -> word { x 0 #{ 1 2 ~ :drop; }; };").unwrap();
        let zero_signatures = typecheck(&zero).unwrap();
        assert_eq!(zero_signatures[0].effects, Effects::NONE);
        let zero_ssa = build_ssa(&zero, &zero_signatures).unwrap();
        verify_ssa(&zero_ssa).unwrap();
        let zero_function = &zero_ssa.functions[0];
        assert_eq!(
            zero_function
                .instructions
                .iter()
                .find(|instruction| instruction.op == "repeat")
                .and_then(|instruction| instruction.repeat_count),
            Some(0)
        );
        assert!(!zero_function
            .instructions
            .iter()
            .any(|instruction| instruction.op == "state_op"));

        let zero_program =
            compile_source("%u8; :zero<x:word> -> word { x 0 #{ 1 2 ~ :drop; }; }; 7 :zero !;")
                .unwrap();
        assert_eq!(zero_program.functions[0].effects, Effects::NONE);
        let zero_run = run_bytecode(&zero_program, 9, 4, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(zero_run.error, None);
        assert_eq!(zero_run.output, vec![7]);
        assert_eq!((zero_run.state, zero_run.epoch), (9, 4));
    }

    #[test]
    fn ssa_branch_phi_preserves_joined_value_types() {
        let parsed = parse("%u8; :pick<x:word> -> word { x 0 > ?{ x; }:{ 0; } };").unwrap();
        let signatures = typecheck(&parsed).unwrap();
        let ssa = build_ssa(&parsed, &signatures).unwrap();
        verify_ssa(&ssa).unwrap();
        let function = &ssa.functions[0];
        assert!(function.instructions.iter().any(|instruction| {
            instruction.op == "phi" && instruction.output.map(|(_, ty)| ty) == Some(ValueType::Word)
        }));
    }

    #[test]
    fn ssa_branch_context_phi_accepts_path_specific_state_consumption() {
        let parsed =
            parse("%u8; :choose<x:word> -> word { x 0 > ?{ 1 2 ~; }:{ 3 4 +; } };").unwrap();
        let signatures = typecheck(&parsed).unwrap();
        let ssa = build_ssa(&parsed, &signatures).unwrap();
        verify_ssa(&ssa).unwrap();
        let function = &ssa.functions[0];
        assert!(function
            .instructions
            .iter()
            .any(|instruction| instruction.op == "branch.join"));
        assert!(function
            .instructions
            .iter()
            .any(|instruction| { instruction.op == "state_op" && instruction.ctx_out.is_some() }));
    }

    #[test]
    fn ssa_builder_restores_stack_after_local_initialization() {
        let parsed = parse("%u8; 1 [x::2]; :drop x !;").unwrap();
        let signatures = typecheck(&parsed).unwrap();
        let ssa = build_ssa(&parsed, &signatures).unwrap();
        verify_ssa(&ssa).unwrap();
        assert!(ssa
            .main
            .instructions
            .iter()
            .any(|instruction| { instruction.op == "builtin:drop" }));
    }

    #[test]
    fn ssa_verifier_rejects_mismatched_known_operation_types() {
        let origin = Span::default();
        let program = SsaProgram {
            functions: Vec::new(),
            main: SsaFunction {
                name: "<main>".to_owned(),
                params: Vec::new(),
                returns: Vec::new(),
                effects: Effects::NONE,
                instructions: vec![
                    SsaInstr {
                        id: 0,
                        op: "const".to_owned(),
                        inputs: Vec::new(),
                        output: Some((0, ValueType::Bool)),
                        ctx_in: 0,
                        ctx_out: None,
                        origin: origin.clone(),
                        effects: Effects::NONE,
                        repeat_count: None,
                        repeat_back_token: None,
                    },
                    SsaInstr {
                        id: 1,
                        op: "+".to_owned(),
                        inputs: vec![0, 0],
                        output: Some((1, ValueType::Word)),
                        ctx_in: 0,
                        ctx_out: None,
                        origin,
                        effects: Effects::NONE,
                        repeat_count: None,
                        repeat_back_token: None,
                    },
                ],
            },
        };
        assert_eq!(verify_ssa(&program).unwrap_err().code, "E8001");
    }

    #[test]
    fn bytecode_validator_rejects_unknown_effects_and_opcodes() {
        let bad_opcode = BytecodeProgram {
            word_width: 8,
            records: Vec::new(),
            functions: Vec::new(),
            main: vec![Instr::Binary("unknown".to_owned())],
            main_locals: 0,
            digest: 0,
        };
        assert_eq!(bad_opcode.validate().unwrap_err().code, "E5001");

        let bad_state_opcode = BytecodeProgram {
            word_width: 8,
            records: Vec::new(),
            functions: Vec::new(),
            main: vec![Instr::StateOp(4)],
            main_locals: 0,
            digest: 0,
        };
        assert_eq!(bad_state_opcode.validate().unwrap_err().code, "E5001");

        let bad_effect = BytecodeProgram {
            word_width: 8,
            records: Vec::new(),
            functions: vec![FunctionCode {
                name: "bad".to_owned(),
                params: Vec::new(),
                returns: Vec::new(),
                locals: Vec::new(),
                code: Vec::new(),
                effects: Effects(1 << 31),
                opens_snapshot: false,
                dynamic: false,
            }],
            main: Vec::new(),
            main_locals: 0,
            digest: 0,
        };
        assert_eq!(bad_effect.validate().unwrap_err().code, "E5001");
    }

    #[test]
    fn bytecode_validator_rejects_underreported_effects_and_snapshot_flags() {
        let source =
            "%u8; :emit<x:word> -> word { x !; x; }; :capture<x:word> -> word { @{ x; } };";
        let program = compile_source(source).unwrap();

        let mut underreported = program.clone();
        underreported.functions[0].effects = Effects::NONE;
        let error = underreported.validate().unwrap_err();
        assert_eq!(error.code, "E5001");

        let mut wrong_snapshot_flag = program;
        wrong_snapshot_flag.functions[1].opens_snapshot = false;
        let error = wrong_snapshot_flag.validate().unwrap_err();
        assert_eq!(error.code, "E5001");
    }

    #[test]
    fn bytecode_validator_rejects_function_frames_smaller_than_parameters() {
        let mut program =
            compile_source("%u8; :constant<x:word> -> word { 1; }; 9 :constant !;").unwrap();
        program.functions[0].locals.clear();

        assert_eq!(program.validate().unwrap_err().code, "E5001");
        assert_eq!(serialize_bytecode(&program).unwrap_err().code, "E5001");

        let run = run_bytecode(&program, 0, 0, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(
            run.error.as_ref().map(|error| error.code.as_str()),
            Some("E5001")
        );
        assert_eq!(run.steps, 0);
    }

    #[test]
    fn bytecode_validator_rejects_stack_and_control_flow_type_mismatches() {
        let mut wrong_operand = compile_source("%u8;").unwrap();
        wrong_operand.main = vec![
            Instr::PushBool(true),
            Instr::PushWord(1),
            Instr::Binary("+".to_owned()),
        ];
        assert_eq!(wrong_operand.validate().unwrap_err().code, "E5001");

        let mut wrong_call =
            compile_source("%u8; :identity<x:word> -> word { x; }; 1 :identity :drop;").unwrap();
        wrong_call.main[0] = Instr::PushBool(true);
        assert_eq!(wrong_call.validate().unwrap_err().code, "E5001");

        let mut wrong_branch = compile_source("%u8;").unwrap();
        wrong_branch.main = vec![
            Instr::PushBool(true),
            Instr::Branch {
                then_code: vec![Instr::PushWord(1)],
                else_code: vec![Instr::PushBool(false)],
            },
            Instr::Drop,
        ];
        assert_eq!(wrong_branch.validate().unwrap_err().code, "E5001");

        let mut wrong_repeat = compile_source("%u8;").unwrap();
        wrong_repeat.main = vec![Instr::Repeat {
            count: 2,
            body: vec![Instr::PushWord(1)],
        }];
        assert_eq!(wrong_repeat.validate().unwrap_err().code, "E5001");
    }

    #[test]
    fn bytecode_validator_enforces_snapshot_effect_and_local_rules() {
        let mut output = compile_source("%u8;").unwrap();
        output.main = vec![Instr::Snapshot(vec![Instr::PushWord(42), Instr::Output])];
        assert_eq!(output.validate().unwrap_err().code, "E5001");

        let mut outer_store = compile_source("%u8; [x::1];").unwrap();
        outer_store
            .main
            .push(Instr::Snapshot(vec![Instr::PushWord(2), Instr::Store(0)]));
        assert_eq!(outer_store.validate().unwrap_err().code, "E5001");

        let mut nested = compile_source("%u8;").unwrap();
        nested.main = vec![Instr::Snapshot(vec![Instr::Snapshot(Vec::new())])];
        nested.validate().unwrap();
        let nested_run = run_bytecode(&nested, 7, 0, DEFAULT_FUEL, TraceLevel::Off);
        assert_eq!(nested_run.error, None);
        assert_eq!((nested_run.state, nested_run.epoch), (36, 1));
    }

    #[test]
    fn session_and_trace_round_trip_with_nested_paths() {
        let program = compile_source("%u8; 19 23 ~ !;").unwrap();
        let root =
            std::env::temp_dir().join(format!("judecca-session-test-{}", std::process::id()));
        let session_path = root.join("nested").join("state.jstate");
        let session = new_session(&program, 7);
        save_session(&session_path, &session).unwrap();
        let restored = load_session(&session_path).unwrap();
        assert_eq!(restored.program_digest, program.digest);
        assert_eq!(restored.state, 7);
        assert_eq!(restored.revision, 0);

        let run = run_bytecode(&program, 7, 0, DEFAULT_FUEL, TraceLevel::Full);
        let record = TraceRecord::from_run(TraceLevel::Full, &program, 7, 0, &run).unwrap();
        let record_bytes = record.to_bytes().unwrap();
        let decoded = TraceRecord::from_bytes(&record_bytes).unwrap();
        let mut corrupted_trace = record_bytes.clone();
        let corruption_index = corrupted_trace.len() / 2;
        corrupted_trace[corruption_index] ^= 0x01;
        let trace_error = TraceRecord::from_bytes(&corrupted_trace).unwrap_err();
        assert_eq!(trace_error.code, "E5001");
        let replay = replay_artifact(&decoded).unwrap();
        assert_eq!(replay.output, vec![49]);
        assert_eq!((replay.state, replay.epoch), (36, 1));

        let limited_program = compile_source("%u8; 3 #{ 1 :drop; };").unwrap();
        let limited_run = run_bytecode(&limited_program, 0, 0, 1, TraceLevel::Full);
        assert_eq!(
            limited_run.error.as_ref().map(|error| error.code.as_str()),
            Some("E6001")
        );
        let limited_record =
            TraceRecord::from_run(TraceLevel::Full, &limited_program, 0, 0, &limited_run).unwrap();
        let limited_replay =
            replay_artifact(&TraceRecord::from_bytes(&limited_record.to_bytes().unwrap()).unwrap());
        assert_eq!(
            limited_replay
                .as_ref()
                .err()
                .and_then(|error| error.code.as_str().strip_prefix("E5001")),
            None
        );
        assert_eq!(limited_replay.unwrap().error.unwrap().code, "E6001");

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn function_trace_round_trip_replays_return_value_and_arguments() {
        let program = compile_source("%u8; :emit<x:word> -> word { x !; x 1 +; };").unwrap();
        let empty = RegionSnapshot::empty(RegionId(0));
        let (run, return_value) = run_word_function_with_memory(
            &program,
            "emit",
            &[4],
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Events,
            &empty,
        );
        assert_eq!(run.error, None);
        assert_eq!(return_value, Some(5));
        assert_eq!(run.output, vec![4]);

        let record = TraceRecord::from_function_observation(
            TraceLevel::Events,
            &program,
            "emit",
            &[4],
            0,
            0,
            &empty,
            return_value,
            &run.output,
            run.state,
            run.epoch,
            &run.memory,
            run.steps,
            run.fuel_budget,
            run.error.clone(),
            &run.events,
        )
        .unwrap();
        let decoded = TraceRecord::from_bytes(&record.to_bytes().unwrap()).unwrap();
        assert_eq!(decoded.entry, record.entry);
        let replay = replay_artifact(&decoded).unwrap();
        assert_eq!(replay.output, vec![4]);
        assert_eq!((replay.state, replay.epoch), (0, 0));
    }

    #[test]
    fn session_round_trip_preserves_wide_scalar_result() {
        let program = compile_source("%u8; :pass<x:u64> -> u64 { x; };").unwrap();
        let root =
            std::env::temp_dir().join(format!("judecca-scalar-session-{}", std::process::id()));
        let path = root.join("nested").join("state.jstate");
        let mut session = new_session(&program, 7);
        let value = 81_985_529_216_486_895u64;
        session.last_value = Some(SessionScalarValue {
            function: "pass".to_owned(),
            value_type: ValueType::U64,
            value,
        });
        save_session(&path, &session).unwrap();
        let restored = load_session(&path).unwrap();
        assert_eq!(restored.last_value, session.last_value);
        let bytes = std::fs::read(&path).unwrap();
        assert!(bytes.starts_with(b"JSTATE 3\n"));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn session_round_trip_preserves_dynamic_code_versions() {
        let source = "%u8; :step<x:word> -> word [dynamic] { x 1 +; };";
        let program = compile_source(source).unwrap();
        let mut runtime = DynamicRuntime::new(program.clone(), 7, 0).unwrap();
        let candidate = runtime
            .code_build("step", "%u8; :step<x:word> -> word { x 2 +; };")
            .unwrap();
        let approved = runtime
            .code_validate(&candidate, DynamicPolicy::default())
            .unwrap();
        assert_eq!(runtime.code_activate("step", 0, approved).unwrap(), 1);

        let versions = runtime.export_dynamic_versions().unwrap();
        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0].slot, "step");
        assert_eq!(versions[0].revision, 1);

        let root =
            std::env::temp_dir().join(format!("judecca-dynamic-session-{}", std::process::id()));
        let path = root.join("nested").join("state.jstate");
        let mut session = new_session(&program, 7);
        session.last_value = Some(SessionScalarValue {
            function: "step".to_owned(),
            value_type: ValueType::Word,
            value: 12,
        });
        session.dynamic_versions = versions.clone();
        save_session(&path, &session).unwrap();

        let bytes = std::fs::read(&path).unwrap();
        assert!(bytes.starts_with(b"JSTATE 4\n"));
        let restored_session = load_session(&path).unwrap();
        assert_eq!(restored_session.last_value, session.last_value);
        assert_eq!(restored_session.dynamic_versions, versions);

        let mut restored = DynamicRuntime::new(program, 7, 0).unwrap();
        restored
            .restore_dynamic_versions(&restored_session.dynamic_versions)
            .unwrap();
        let result = restored.code_call_live_scalar("step", &[10], DEFAULT_FUEL);
        assert_eq!(result.error, None);
        assert_eq!(result.value, Some(12));
        assert_eq!(restored.revision("step").unwrap(), 1);
        assert_eq!(restored.export_dynamic_versions().unwrap(), versions);

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn dynamic_version_restore_rejects_tampered_program_transactionally() {
        let source =
            "%u8; :helper<x:word> -> word { x 1 +; }; :step<x:word> -> word [dynamic] { x 1 +; };";
        let program = compile_source(source).unwrap();
        let mut runtime = DynamicRuntime::new(program.clone(), 0, 0).unwrap();
        let candidate = runtime
            .code_build("step", "%u8; :step<x:word> -> word { x 2 +; };")
            .unwrap();
        let approved = runtime
            .code_validate(&candidate, DynamicPolicy::default())
            .unwrap();
        runtime.code_activate("step", 0, approved).unwrap();

        let exported = runtime.export_dynamic_versions().unwrap();
        let mut tampered_program = deserialize_bytecode(&exported[0].bytecode).unwrap();
        tampered_program.functions[0].code =
            compile_source("%u8; :helper<x:word> -> word { x 9 +; };")
                .unwrap()
                .functions[0]
                .code
                .clone();
        let mut tampered = exported[0].clone();
        tampered.bytecode = serialize_bytecode(&tampered_program).unwrap();

        let mut restored = DynamicRuntime::new(program, 0, 0).unwrap();
        let error = restored.restore_dynamic_versions(&[tampered]).unwrap_err();
        assert_eq!(error.code, "E5001");
        assert_eq!(restored.revision("step").unwrap(), 0);
        let result = restored.code_call_live_scalar("step", &[4], DEFAULT_FUEL);
        assert_eq!(result.error, None);
        assert_eq!(result.value, Some(5));
    }

    #[test]
    fn scalar_trace_round_trip_preserves_wide_arguments_and_return() {
        let program = compile_source("%u8; :pass<x:u64> -> u64 { x; };").unwrap();
        let empty = RegionSnapshot::empty(RegionId(0));
        let argument = 81_985_529_216_486_895u64;
        let (run, return_value) = run_scalar_function_with_memory(
            &program,
            "pass",
            &[argument],
            0,
            0,
            DEFAULT_FUEL,
            TraceLevel::Events,
            &empty,
        );
        assert_eq!(run.error, None);
        assert_eq!(return_value, Some(argument));

        let record = TraceRecord::from_scalar_function_observation(
            TraceLevel::Events,
            &program,
            "pass",
            &[argument],
            0,
            0,
            &empty,
            return_value,
            &run.output,
            run.state,
            run.epoch,
            &run.memory,
            run.steps,
            run.fuel_budget,
            run.error.clone(),
            &run.events,
        )
        .unwrap();
        let bytes = record.to_bytes().unwrap();
        assert!(bytes.starts_with(b"JTRACE 6\n"));
        let decoded = TraceRecord::from_bytes(&bytes).unwrap();
        assert_eq!(decoded.entry, record.entry);
        let replay = replay_artifact(&decoded).unwrap();
        assert_eq!(replay.output, run.output);
        assert_eq!((replay.state, replay.epoch), (run.state, run.epoch));
    }

    #[test]
    fn session_and_trace_preserve_logical_memory_graph() {
        let source = "%u8; [buf::3 :bytes_new]; buf 0 77 :bytes_set; buf 0 :bytes_get !;";
        let program = compile_source(source).unwrap();
        let empty = RegionSnapshot::empty(RegionId(0));
        let first =
            run_bytecode_with_memory(&program, 0, 0, DEFAULT_FUEL, TraceLevel::Full, &empty);
        assert_eq!(first.error, None);
        assert_eq!(first.output, vec![77]);
        assert_eq!(first.memory.active_objects(), 1);
        assert_eq!(first.memory.active_elements(), 3);
        assert_eq!(
            first.memory.slots[0].value.as_deref(),
            Some(&[77, 0, 0][..])
        );

        let root =
            std::env::temp_dir().join(format!("judecca-memory-session-{}", std::process::id()));
        let path = root.join("nested").join("memory.jstate");
        let mut session = new_session(&program, 0);
        session.memory = first.memory.clone();
        session.output = first.output.clone();
        save_session(&path, &session).unwrap();
        let restored = load_session(&path).unwrap();
        assert_eq!(restored.memory, first.memory);

        let resumed = run_bytecode_with_memory(
            &program,
            restored.state,
            restored.epoch,
            DEFAULT_FUEL,
            TraceLevel::Off,
            &restored.memory,
        );
        let record = TraceRecord::from_run_with_memory(
            TraceLevel::Full,
            &program,
            restored.state,
            restored.epoch,
            &restored.memory,
            &resumed,
        )
        .unwrap();
        let decoded = TraceRecord::from_bytes(&record.to_bytes().unwrap()).unwrap();
        let replay = replay_artifact(&decoded).unwrap();
        assert_eq!(replay.output, resumed.output);
        assert_eq!(replay.memory, resumed.memory);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn trace_slot_name_small_args_and_dynamic_trace_round_trip() {
        assert_eq!(std::mem::size_of::<TraceSlotName>(), 16);
        assert!(std::mem::size_of::<DynamicTraceEvent>() <= 64);
        let short = TraceSlotName::from_str("step");
        let exact14 = TraceSlotName::from_str("fourteen_bytes");
        let long = TraceSlotName::from_str("very_long_dynamic_slot_name");
        assert_eq!(short.as_str(), "step");
        assert_eq!(exact14.as_str(), "fourteen_bytes");
        assert_eq!(long.as_str(), "very_long_dynamic_slot_name");
        assert_eq!(short, TraceSlotName::from_string("step".to_string()));
        assert_eq!(
            long,
            TraceSlotName::from_string("very_long_dynamic_slot_name".to_string())
        );

        let a0 = SmallU64Args::from_slice(&[]);
        let a1 = SmallU64Args::from_slice(&[42]);
        let a2 = SmallU64Args::from_slice(&[7, 9]);
        let a3 = SmallU64Args::from_slice(&[1, 2, 3]);
        assert_eq!(a0.as_slice(), &[]);
        assert_eq!(a1.as_slice(), &[42]);
        assert_eq!(a2.as_slice(), &[7, 9]);
        assert_eq!(a3.as_slice(), &[1, 2, 3]);
        assert_eq!(a3, SmallU64Args::from_vec(vec![1, 2, 3]));

        let mut empty_hex = Vec::new();
        push_snapshot_hex(&mut empty_hex, &RegionSnapshot::empty(RegionId(0))).unwrap();
        assert_eq!(empty_hex, b"4a4d454d010000000000000000");

        let source = "%u8;\n:step<x:word> -> word [dynamic] { x 1 + };\n:very_long_dynamic_slot_name<a:word b:word c:word> -> word [dynamic] { a b + c + };\n0 :step !;";
        let program = compile_source(source).unwrap();
        let mut rt = DynamicRuntime::new(program, 0, 0).unwrap();
        rt.begin_trace().unwrap();
        for _ in 0..4 {
            let r = rt.code_call_live_scalar("step", &[4], DEFAULT_FUEL);
            assert_eq!(r.value, Some(5));
        }
        let r_diff = rt.code_call_live_scalar("step", &[9], DEFAULT_FUEL);
        assert_eq!(r_diff.value, Some(10));
        let r_long = rt.code_call_live_scalar("very_long_dynamic_slot_name", &[1, 2, 3], DEFAULT_FUEL);
        assert_eq!(r_long.value, Some(6));
        let trace = rt.take_trace().unwrap();
        assert_eq!(trace.events.len(), 6);
        let bytes = trace.to_bytes().unwrap();
        let decoded = DynamicTraceRecord::from_bytes(&bytes).unwrap();
        assert_eq!(decoded.events, trace.events);
        let replayed = replay_dynamic_trace(&decoded).unwrap();
        assert_eq!(replayed.events, decoded.events);

        // Verify optimistic v2 -> v3 fallback when a fast scalar event precedes a memory-bearing event.
        let mem_source = "%u8;\n:step<x:word> -> word [dynamic] { x 1 + };\n:alloc_tmp<x:word> -> word [dynamic] { [b::2 :bytes_new]; b 0 x :bytes_set; b 0 :bytes_get };\n0 :step !;";
        let mem_program = compile_source(mem_source).unwrap();
        let mut mem_rt = DynamicRuntime::new(mem_program, 0, 0).unwrap();
        mem_rt.begin_trace().unwrap();
        assert_eq!(mem_rt.code_call_live_scalar("step", &[2], DEFAULT_FUEL).value, Some(3));
        assert_eq!(mem_rt.code_call_live_scalar("step", &[2], DEFAULT_FUEL).value, Some(3));
        assert_eq!(mem_rt.code_call_live_scalar("alloc_tmp", &[9], DEFAULT_FUEL).value, Some(9));
        let mem_trace = mem_rt.take_trace().unwrap();
        let mem_bytes = mem_trace.to_bytes().unwrap();
        assert!(mem_bytes.starts_with(b"JDTRACE 3\n"));
        let mem_decoded = DynamicTraceRecord::from_bytes(&mem_bytes).unwrap();
        assert_eq!(mem_decoded.events, mem_trace.events);
        let mem_replayed = replay_dynamic_trace(&mem_decoded).unwrap();
        assert_eq!(mem_replayed.events, mem_decoded.events);
    }
}
