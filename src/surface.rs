//! JUDECCA 3-Tier Surface Syntax Frontend:
//! - Heaven (`.jds`): Ergonomic Rust/C-like infix syntax supporting all 14 JUDECCA types,
//!   `struct`/`record`, `enum` (`Enum::Variant`), `const`, `import`, `dynamic fn`,
//!   `match` (`=>`, `|`, `..`, `..=`, `_`, `Ok(v)`, `Err(e)`),
//!   array literals `[a, b, c]`, char `'A'`, byte/string literals `b"..."` / `bytes("...")` / `utf8("...")`,
//!   `u16/u32/u64` literal synthesis & type-aware operators, `&&`/`||`/`!`, compound assignments,
//!   `for i in a..b`, `while cond max N`, `repeat(N)`, `snapshot { ... }`, `arr[i]` indexing,
//!   `.field`/`.method()`, and `Ok`/`Err` results.
//! - Purgatory (`.jud`): Native JUDECCA postfix stack syntax (pass-through).
//! - Inferno (`.j9` / `j9-stealth`): Triple-cursed 2D Boustrophedon Maze + Arcane Runes +
//!   optional Zero-Width Ghost encoding.

use crate::JudeccaError;
use std::collections::HashMap;
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SurfaceKind {
    Jud,
    Jds,
    Jai,
    J9Maze,
    J9Stealth,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TranspileTarget {
    Jds,
    Jud,
    Jai,
    J9,
    J9Stealth,
}

// ============================================================================
// Auto-detection & top-level entry point
// ============================================================================

const ZW_CHARS: [char; 4] = ['\u{200B}', '\u{200C}', '\u{200D}', '\u{FEFF}'];
const J9_MAZE_HEADER: &str = "//◈JUDECCA-9◈";

pub fn detect_surface_kind(source: &str, path: Option<&Path>) -> SurfaceKind {
    let zw_count = source.chars().filter(|c| ZW_CHARS.contains(c)).take(16).count();
    if zw_count >= 16 {
        return SurfaceKind::J9Stealth;
    }
    if source.trim_start().starts_with(J9_MAZE_HEADER) {
        return SurfaceKind::J9Maze;
    }
    if source.trim_start().starts_with("(judecca-ai") {
        return SurfaceKind::Jai;
    }
    if let Some(p) = path {
        if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
            match ext.to_ascii_lowercase().as_str() {
                "jds" => return SurfaceKind::Jds,
                "jai" => return SurfaceKind::Jai,
                "j9" => return SurfaceKind::J9Maze,
                "jud" => return SurfaceKind::Jud,
                _ => {}
            }
        }
    }
    let mut in_block_comment = false;
    for line in source.lines() {
        let mut t = line.trim();
        if in_block_comment {
            if let Some(end) = t.find("*/") {
                t = t[end + 2..].trim();
                in_block_comment = false;
            } else {
                continue;
            }
        }
        if t.starts_with("/*") {
            if let Some(end) = t.find("*/") {
                t = t[end + 2..].trim();
            } else {
                in_block_comment = true;
                continue;
            }
        }
        if t.is_empty() || t.starts_with("//") {
            continue;
        }
        if t.starts_with("%u") {
            return SurfaceKind::Jud;
        }
        if t.starts_with("fn ")
            || t.starts_with("dynamic ")
            || t.starts_with("word ")
            || t.starts_with("let ")
            || t.starts_with("const ")
            || t.starts_with("type ")
            || t.starts_with("assert(")
            || t.starts_with("struct ")
            || t.starts_with("impl ")
            || t.starts_with("enum ")
            || t.starts_with("match ")
            || t.starts_with("for ")
            || t.starts_with("while ")
            || t.starts_with("repeat")
            || t.starts_with("print(")
            || t.starts_with("snapshot ")
        {
            return SurfaceKind::Jds;
        }
        break;
    }
    SurfaceKind::Jud
}

/// Normalize any supported surface syntax (`.jds`, `.j9`, `j9-stealth`, `.jud`) into canonical `.jud`.
pub fn normalize_to_jud(source: &str, path: Option<&Path>) -> Result<String, JudeccaError> {
    let had_forge_marker = source.contains('\u{2060}');
    let (resolved, unsealed) = crate::fir_forge::resolve_forged_source(source);
    let source = resolved.as_str();
    let effective_path = if unsealed || had_forge_marker { None } else { path };
    match detect_surface_kind(source, effective_path) {
        SurfaceKind::Jud => Ok(source.to_owned()),
        SurfaceKind::Jds => lower_jds_to_jud(source),
        SurfaceKind::Jai => lower_jai_to_jud(source),
        SurfaceKind::J9Maze => decode_j9_maze_to_jud(source),
        SurfaceKind::J9Stealth => {
            let maze = decode_j9_stealth_to_maze(source)?;
            decode_j9_maze_to_jud(&maze)
        }
    }
}

/// Transpile any supported surface syntax to `jud`, `j9`, or `j9-stealth`.
pub fn transpile_surface(
    source: &str,
    path: Option<&Path>,
    target: TranspileTarget,
) -> Result<String, JudeccaError> {
    let kind = detect_surface_kind(source, path);
    match target {
        TranspileTarget::Jds => {
            if kind == SurfaceKind::Jds {
                return Ok(source.to_owned());
            }
            let jud = normalize_to_jud(source, path)?;
            decompile_program(&jud, path, DecompileMode::Jds)
        }
        TranspileTarget::Jai => {
            if kind == SurfaceKind::Jai {
                return Ok(source.to_owned());
            }
            let jud = normalize_to_jud(source, path)?;
            decompile_program(&jud, path, DecompileMode::Jai)
        }
        TranspileTarget::Jud => normalize_to_jud(source, path),
        TranspileTarget::J9 => {
            let jud = normalize_to_jud(source, path)?;
            Ok(encode_jud_to_j9_maze(&jud))
        }
        TranspileTarget::J9Stealth => {
            let jud = normalize_to_jud(source, path)?;
            let maze = encode_jud_to_j9_maze(&jud);
            Ok(encode_j9_maze_to_stealth(&maze))
        }
    }
}

// ============================================================================
// PART 1: Heaven v3 Syntax (`.jds`) -> `.jud` Lowerer
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
enum JdsTok {
    // Keywords
    Fn,
    Dynamic,
    Let,
    Mut,
    Const,
    TypeKw,
    Assert,
    Struct,
    Impl,
    Enum,
    Match,
    Import,
    If,
    Else,
    Repeat,
    For,
    In,
    Step,
    While,
    Max,
    Snapshot,
    Return,
    Print,
    WordKw,
    True,
    False,
    // Literals & identifiers
    Ident(String),
    Number(u64),
    StrLit(Vec<u8>),
    ByteStrLit(Vec<u8>),
    // Delimiters
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Comma,
    Dot,
    DotDot,
    DotDotEq,
    Colon,
    ColonColon,
    Semi,
    Question,
    Arrow,
    FatArrow,
    Assign,
    // Compound assign
    PlusEq,
    MinusEq,
    StarEq,
    SlashEq,
    PercentEq,
    CaretEq,
    AmpEq,
    PipeEq,
    ShlEq,
    ShrEq,
    // Operators
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Caret,
    Amp,
    Pipe,
    AmpAmp,
    PipePipe,
    Shl,
    Shr,
    EqEq,
    NotEq,
    Lt,
    Le,
    Gt,
    Ge,
    Bang,
    Tilde,
    Eof,
}

fn decode_escape(bytes: &[u8], i: &mut usize, line: usize) -> Result<u8, JudeccaError> {
    if *i >= bytes.len() {
        return Err(JudeccaError::new("E1001", format!("JDS line {line}: unterminated escape sequence"), None));
    }
    let ch = bytes[*i];
    *i += 1;
    match ch {
        b'n' => Ok(b'\n'),
        b'r' => Ok(b'\r'),
        b't' => Ok(b'\t'),
        b'0' => Ok(0),
        b'\\' => Ok(b'\\'),
        b'"' => Ok(b'"'),
        b'\'' => Ok(b'\''),
        b'x' => {
            if *i + 2 > bytes.len() {
                return Err(JudeccaError::new("E1001", format!("JDS line {line}: invalid \\xNN hex escape"), None));
            }
            let hex = std::str::from_utf8(&bytes[*i..*i + 2]).unwrap_or("");
            let v = u8::from_str_radix(hex, 16).map_err(|_| {
                JudeccaError::new("E1001", format!("JDS line {line}: invalid \\x{hex} escape"), None)
            })?;
            *i += 2;
            Ok(v)
        }
        other => Err(JudeccaError::new(
            "E1001",
            format!("JDS line {line}: unsupported escape '\\{}'", other as char),
            None,
        )),
    }
}

fn lex_string_bytes(bytes: &[u8], i: &mut usize, line: &mut usize) -> Result<Vec<u8>, JudeccaError> {
    // Assumes opening `"` has already been consumed
    let mut buf = Vec::new();
    while *i < bytes.len() {
        let c = bytes[*i];
        if c == b'"' {
            *i += 1;
            return Ok(buf);
        }
        if c == b'\n' {
            *line += 1;
        }
        if c == b'\\' {
            *i += 1;
            buf.push(decode_escape(bytes, i, *line)?);
        } else {
            buf.push(c);
            *i += 1;
        }
    }
    Err(JudeccaError::new(
        "E1001",
        format!("JDS line {}: unterminated string literal", *line),
        None,
    ))
}

fn lex_jds(src: &str) -> Result<Vec<(JdsTok, usize)>, JudeccaError> {
    let bytes = src.as_bytes();
    let mut i = 0;
    let mut line = 1usize;
    let mut out = Vec::new();
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            let mut closed = false;
            while i + 1 < bytes.len() {
                if bytes[i] == b'\n' {
                    line += 1;
                }
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err(JudeccaError::new(
                    "E1001",
                    format!("JDS line {line}: unterminated block comment /* ... */"),
                    None,
                ));
            }
            continue;
        }
        // Byte string literal `b"..."`
        if b == b'b' && i + 1 < bytes.len() && bytes[i + 1] == b'"' {
            let start_line = line;
            i += 2;
            let raw = lex_string_bytes(bytes, &mut i, &mut line)?;
            out.push((JdsTok::ByteStrLit(raw), start_line));
            continue;
        }
        // String literal `"..."`
        if b == b'"' {
            let start_line = line;
            i += 1;
            let raw = lex_string_bytes(bytes, &mut i, &mut line)?;
            out.push((JdsTok::StrLit(raw), start_line));
            continue;
        }
        // Char literal `'A'` / `'\n'`
        if b == b'\'' {
            let start_line = line;
            i += 1;
            if i >= bytes.len() {
                return Err(JudeccaError::new("E1001", format!("JDS line {line}: unterminated char literal"), None));
            }
            let val = if bytes[i] == b'\\' {
                i += 1;
                decode_escape(bytes, &mut i, line)?
            } else {
                let c = bytes[i];
                i += 1;
                c
            };
            if i >= bytes.len() || bytes[i] != b'\'' {
                return Err(JudeccaError::new("E1001", format!("JDS line {line}: expected closing ' in char literal"), None));
            }
            i += 1;
            out.push((JdsTok::Number(val as u64), start_line));
            continue;
        }
        if b.is_ascii_digit() {
            if b == b'0' && i + 1 < bytes.len() && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X') {
                i += 2;
                let mut clean = String::new();
                while i < bytes.len() && (bytes[i].is_ascii_hexdigit() || bytes[i] == b'_') {
                    if bytes[i] != b'_' {
                        clean.push(bytes[i] as char);
                    }
                    i += 1;
                }
                let v = u64::from_str_radix(&clean, 16).map_err(|_| {
                    JudeccaError::new("E1001", format!("JDS line {line}: invalid hex literal"), None)
                })?;
                out.push((JdsTok::Number(v), line));
            } else if b == b'0' && i + 1 < bytes.len() && (bytes[i + 1] == b'b' || bytes[i + 1] == b'B') {
                i += 2;
                let mut clean = String::new();
                while i < bytes.len() && (bytes[i] == b'0' || bytes[i] == b'1' || bytes[i] == b'_') {
                    if bytes[i] != b'_' {
                        clean.push(bytes[i] as char);
                    }
                    i += 1;
                }
                let v = u64::from_str_radix(&clean, 2).map_err(|_| {
                    JudeccaError::new("E1001", format!("JDS line {line}: invalid binary literal"), None)
                })?;
                out.push((JdsTok::Number(v), line));
            } else {
                let mut clean = String::new();
                while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
                    if bytes[i] != b'_' {
                        clean.push(bytes[i] as char);
                    }
                    i += 1;
                }
                let v = clean.parse::<u64>().map_err(|_| {
                    JudeccaError::new("E1001", format!("JDS line {line}: invalid numeric literal"), None)
                })?;
                out.push((JdsTok::Number(v), line));
            }
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let w = &src[start..i];
            let tok = match w {
                "fn" => JdsTok::Fn,
                "dynamic" => JdsTok::Dynamic,
                "let" => JdsTok::Let,
                "mut" => JdsTok::Mut,
                "const" => JdsTok::Const,
                "type" => JdsTok::TypeKw,
                "assert" => JdsTok::Assert,
                "struct" | "record" => JdsTok::Struct,
                "impl" => JdsTok::Impl,
                "enum" => JdsTok::Enum,
                "match" => JdsTok::Match,
                "import" => JdsTok::Import,
                "if" => JdsTok::If,
                "else" => JdsTok::Else,
                "repeat" => JdsTok::Repeat,
                "for" => JdsTok::For,
                "in" => JdsTok::In,
                "step" => JdsTok::Step,
                "while" => JdsTok::While,
                "max" => JdsTok::Max,
                "snapshot" => JdsTok::Snapshot,
                "return" => JdsTok::Return,
                "print" => JdsTok::Print,
                "word" => JdsTok::WordKw,
                "true" => JdsTok::True,
                "false" => JdsTok::False,
                _ => JdsTok::Ident(w.to_owned()),
            };
            out.push((tok, line));
            continue;
        }
        let next = if i + 1 < bytes.len() { bytes[i + 1] } else { 0 };
        let next2 = if i + 2 < bytes.len() { bytes[i + 2] } else { 0 };
        let (tok, adv) = match (b, next, next2) {
            (b'<', b'<', b'=') => (JdsTok::ShlEq, 3),
            (b'>', b'>', b'=') => (JdsTok::ShrEq, 3),
            (b'.', b'.', b'=') => (JdsTok::DotDotEq, 3),
            (b'.', b'.', _) => (JdsTok::DotDot, 2),
            (b':', b':', _) => (JdsTok::ColonColon, 2),
            (b'=', b'>', _) => (JdsTok::FatArrow, 2),
            (b'-', b'>', _) => (JdsTok::Arrow, 2),
            (b'=', b'=', _) => (JdsTok::EqEq, 2),
            (b'!', b'=', _) => (JdsTok::NotEq, 2),
            (b'<', b'=', _) => (JdsTok::Le, 2),
            (b'>', b'=', _) => (JdsTok::Ge, 2),
            (b'<', b'<', _) => (JdsTok::Shl, 2),
            (b'>', b'>', _) => (JdsTok::Shr, 2),
            (b'&', b'&', _) => (JdsTok::AmpAmp, 2),
            (b'|', b'|', _) => (JdsTok::PipePipe, 2),
            (b'+', b'=', _) => (JdsTok::PlusEq, 2),
            (b'-', b'=', _) => (JdsTok::MinusEq, 2),
            (b'*', b'=', _) => (JdsTok::StarEq, 2),
            (b'/', b'=', _) => (JdsTok::SlashEq, 2),
            (b'%', b'=', _) => (JdsTok::PercentEq, 2),
            (b'^', b'=', _) => (JdsTok::CaretEq, 2),
            (b'&', b'=', _) => (JdsTok::AmpEq, 2),
            (b'|', b'=', _) => (JdsTok::PipeEq, 2),
            (b'(', _, _) => (JdsTok::LParen, 1),
            (b')', _, _) => (JdsTok::RParen, 1),
            (b'{', _, _) => (JdsTok::LBrace, 1),
            (b'}', _, _) => (JdsTok::RBrace, 1),
            (b'[', _, _) => (JdsTok::LBracket, 1),
            (b']', _, _) => (JdsTok::RBracket, 1),
            (b',', _, _) => (JdsTok::Comma, 1),
            (b'.', _, _) => (JdsTok::Dot, 1),
            (b':', _, _) => (JdsTok::Colon, 1),
            (b';', _, _) => (JdsTok::Semi, 1),
            (b'?', _, _) => (JdsTok::Question, 1),
            (b'=', _, _) => (JdsTok::Assign, 1),
            (b'+', _, _) => (JdsTok::Plus, 1),
            (b'-', _, _) => (JdsTok::Minus, 1),
            (b'*', _, _) => (JdsTok::Star, 1),
            (b'/', _, _) => (JdsTok::Slash, 1),
            (b'%', _, _) => (JdsTok::Percent, 1),
            (b'^', _, _) => (JdsTok::Caret, 1),
            (b'&', _, _) => (JdsTok::Amp, 1),
            (b'|', _, _) => (JdsTok::Pipe, 1),
            (b'<', _, _) => (JdsTok::Lt, 1),
            (b'>', _, _) => (JdsTok::Gt, 1),
            (b'!', _, _) => (JdsTok::Bang, 1),
            (b'~', _, _) => (JdsTok::Tilde, 1),
            _ => {
                return Err(JudeccaError::new(
                    "E1001",
                    format!("JDS line {line}: unsupported character '{}'", b as char),
                    None,
                ))
            }
        };
        out.push((tok, line));
        i += adv;
    }
    out.push((JdsTok::Eof, line));
    Ok(out)
}

#[derive(Clone, Debug)]
enum JdsPat {
    Wildcard,
    OkBind(String),
    ErrBind(String),
    Or(Vec<JdsValPat>),
}

#[derive(Clone, Debug)]
enum JdsValPat {
    Exact(JdsExpr),
    Range { start: JdsExpr, end: JdsExpr, inclusive: bool },
}

#[derive(Clone, Debug)]
struct JdsMatchArm {
    pat: JdsPat,
    body: JdsBlock,
}

#[derive(Clone, Debug)]
enum JdsExpr {
    Num(u64),
    Bool(bool),
    Var(String),
    Path(String, String),
    AssocCall(String, String, Vec<JdsExpr>),
    StrLit(Vec<u8>),
    ByteStrLit(Vec<u8>),
    ArrayLit(Vec<JdsExpr>),
    TupleLit(Box<JdsExpr>, Box<JdsExpr>),
    Unary(&'static str, Box<JdsExpr>),
    Binary(&'static str, Box<JdsExpr>, Box<JdsExpr>),
    Call(String, Vec<JdsExpr>),
    Index(Box<JdsExpr>, Box<JdsExpr>),
    Field(Box<JdsExpr>, String),
    Method(Box<JdsExpr>, String, Vec<JdsExpr>),
    StructLit(String, Vec<(String, JdsExpr)>),
    Snapshot(JdsBlock),
    Match {
        scrutinee: Box<JdsExpr>,
        arms: Vec<JdsMatchArm>,
    },
    If {
        cond: Box<JdsExpr>,
        then_blk: JdsBlock,
        else_blk: Option<JdsBlock>,
    },
}

#[derive(Clone, Debug)]
enum JdsStmt {
    Let(String, Option<String>, JdsExpr),
    LetStructDestruct(String, Vec<(String, String)>, JdsExpr),
    LetTupleDestruct(String, String, JdsExpr),
    Assert(JdsExpr),
    Assign(String, JdsExpr),
    CompoundAssign(String, &'static str, JdsExpr),
    IndexAssign(JdsExpr, JdsExpr, JdsExpr),
    Print(JdsExpr),
    Repeat(JdsExpr, JdsBlock),
    For {
        var: String,
        start: JdsExpr,
        end: JdsExpr,
        inclusive: bool,
        step: Option<JdsExpr>,
        body: JdsBlock,
    },
    While {
        cond: JdsExpr,
        max_iters: JdsExpr,
        body: JdsBlock,
    },
    Return(JdsExpr),
    Expr(JdsExpr),
}

#[derive(Clone, Debug)]
struct JdsBlock {
    stmts: Vec<JdsStmt>,
    tail: Option<Box<JdsExpr>>,
}

#[derive(Clone, Debug)]
struct JdsStruct {
    name: String,
    fields: Vec<(String, String)>,
}

#[derive(Clone, Debug)]
struct JdsEnum {
    name: String,
    variants: Vec<(String, Option<JdsExpr>)>,
}

#[derive(Clone, Debug)]
struct JdsFn {
    name: String,
    params: Vec<(String, String)>,
    ret_ty: String,
    dynamic: bool,
    body: JdsBlock,
}

struct JdsProgram {
    word_width: String,
    imports: Vec<String>,
    type_aliases: Vec<(String, String)>,
    consts: Vec<(String, JdsExpr)>,
    enums: Vec<JdsEnum>,
    structs: Vec<JdsStruct>,
    fns: Vec<JdsFn>,
    top: Vec<JdsStmt>,
}

struct JdsParser {
    toks: Vec<(JdsTok, usize)>,
    pos: usize,
    known_structs: Vec<String>,
}

impl JdsParser {
    fn peek(&self) -> &JdsTok {
        &self.toks[self.pos].0
    }
    fn peek_at(&self, offset: usize) -> &JdsTok {
        self.toks.get(self.pos + offset).map(|t| &t.0).unwrap_or(&JdsTok::Eof)
    }
    fn line(&self) -> usize {
        self.toks[self.pos].1
    }
    fn bump(&mut self) -> JdsTok {
        let t = self.toks[self.pos].0.clone();
        if self.pos + 1 < self.toks.len() {
            self.pos += 1;
        }
        t
    }
    fn err(&self, msg: impl Into<String>) -> JudeccaError {
        JudeccaError::new("E1001", format!("JDS line {}: {}", self.line(), msg.into()), None)
    }
    fn expect(&mut self, expected: JdsTok, msg: &str) -> Result<(), JudeccaError> {
        if *self.peek() == expected {
            self.bump();
            Ok(())
        } else {
            Err(self.err(format!("{msg} (current token: {:?})", self.peek())))
        }
    }
    fn expect_ident(&mut self, msg: &str) -> Result<String, JudeccaError> {
        match self.bump() {
            JdsTok::Ident(s) => Ok(s),
            JdsTok::WordKw => Ok("word".to_owned()),
            JdsTok::Max => Ok("max".to_owned()),
            JdsTok::In => Ok("in".to_owned()),
            JdsTok::Step => Ok("step".to_owned()),
            JdsTok::Struct => Ok("record".to_owned()),
            other => Err(self.err(format!("{msg} (current token: {other:?})"))),
        }
    }

    fn parse_program(&mut self) -> Result<JdsProgram, JudeccaError> {
        let mut word_width = "u8".to_owned();
        let mut imports = Vec::new();
        let mut type_aliases = Vec::new();
        let mut consts = Vec::new();
        let mut enums = Vec::new();
        let mut structs = Vec::new();
        let mut fns = Vec::new();
        let mut top = Vec::new();

        if *self.peek() == JdsTok::WordKw && !matches!(self.peek_at(1), JdsTok::LParen) {
            self.bump();
            let w = self.expect_ident("expected word width (e.g. u8 or u64)")?;
            if w != "u8" && w != "u64" {
                return Err(self.err(format!("unsupported word width `{w}` (supported: u8, u64)")));
            }
            word_width = w;
            self.expect(JdsTok::Semi, "expected ;")?;
        }
        while *self.peek() != JdsTok::Eof {
            match self.peek() {
                JdsTok::Import => {
                    self.bump();
                    let module = self.expect_ident("expected import module name")?;
                    self.expect(JdsTok::Semi, "expected ; after import")?;
                    imports.push(module);
                }
                JdsTok::TypeKw => {
                    self.bump();
                    let alias = self.expect_ident("expected type alias name")?;
                    self.expect(JdsTok::Assign, "expected = after type")?;
                    let target = self.expect_ident("expected target type")?;
                    self.expect(JdsTok::Semi, "expected ; after type declaration")?;
                    type_aliases.push((alias, target));
                }
                JdsTok::Const => {
                    self.bump();
                    let name = self.expect_ident("expected const name")?;
                    if *self.peek() == JdsTok::Colon {
                        self.bump();
                        let _ty = self.expect_ident("expected const type")?;
                    }
                    self.expect(JdsTok::Assign, "expected = after const")?;
                    let expr = self.parse_expr()?;
                    self.expect(JdsTok::Semi, "expected ; after const declaration")?;
                    consts.push((name, expr));
                }
                JdsTok::Enum => {
                    enums.push(self.parse_enum()?);
                }
                JdsTok::Struct => {
                    let st = self.parse_struct()?;
                    self.known_structs.push(st.name.clone());
                    structs.push(st);
                }
                JdsTok::Impl => {
                    let mut methods = self.parse_impl()?;
                    fns.append(&mut methods);
                }
                JdsTok::Dynamic => {
                    self.bump();
                    fns.push(self.parse_fn(true)?);
                }
                JdsTok::Fn => {
                    fns.push(self.parse_fn(false)?);
                }
                _ => {
                    top.push(self.parse_stmt()?);
                }
            }
        }
        Ok(JdsProgram { word_width, imports, type_aliases, consts, enums, structs, fns, top })
    }

    fn parse_enum(&mut self) -> Result<JdsEnum, JudeccaError> {
        self.expect(JdsTok::Enum, "expected enum")?;
        let name = self.expect_ident("expected enum name")?;
        self.expect(JdsTok::LBrace, "expected {")?;
        let mut variants = Vec::new();
        while *self.peek() != JdsTok::RBrace && *self.peek() != JdsTok::Eof {
            let vname = self.expect_ident("expected enum variant name")?;
            let val = if *self.peek() == JdsTok::Assign {
                self.bump();
                Some(self.parse_expr()?)
            } else {
                None
            };
            variants.push((vname, val));
            if *self.peek() == JdsTok::Comma {
                self.bump();
            } else {
                break;
            }
        }
        self.expect(JdsTok::RBrace, "expected }")?;
        if *self.peek() == JdsTok::Semi {
            self.bump();
        }
        Ok(JdsEnum { name, variants })
    }

    fn parse_struct(&mut self) -> Result<JdsStruct, JudeccaError> {
        self.expect(JdsTok::Struct, "expected struct/record")?;
        let name = self.expect_ident("expected struct name")?;
        self.expect(JdsTok::LBrace, "expected {")?;
        let mut fields = Vec::new();
        while *self.peek() != JdsTok::RBrace && *self.peek() != JdsTok::Eof {
            let fname = self.expect_ident("expected field name")?;
            self.expect(JdsTok::Colon, "expected :")?;
            let fty = self.expect_ident("expected field type")?;
            fields.push((fname, fty));
            if matches!(self.peek(), JdsTok::Comma | JdsTok::Semi) {
                self.bump();
            } else {
                break;
            }
        }
        self.expect(JdsTok::RBrace, "expected }")?;
        if *self.peek() == JdsTok::Semi {
            self.bump();
        }
        Ok(JdsStruct { name, fields })
    }

    fn parse_impl(&mut self) -> Result<Vec<JdsFn>, JudeccaError> {
        self.expect(JdsTok::Impl, "expected impl")?;
        let ty_name = self.expect_ident("expected impl target type name")?;
        self.expect(JdsTok::LBrace, "expected { after impl")?;
        let mut methods = Vec::new();
        while *self.peek() != JdsTok::RBrace && *self.peek() != JdsTok::Eof {
            let is_dyn = if *self.peek() == JdsTok::Dynamic {
                self.bump();
                true
            } else {
                false
            };
            let mut f = self.parse_fn_with_self(is_dyn, Some(&ty_name))?;
            f.name = format!("{ty_name}__{}", f.name);
            methods.push(f);
        }
        self.expect(JdsTok::RBrace, "expected } after impl")?;
        Ok(methods)
    }

    fn parse_fn(&mut self, dynamic: bool) -> Result<JdsFn, JudeccaError> {
        self.parse_fn_with_self(dynamic, None)
    }

    fn parse_fn_with_self(&mut self, dynamic: bool, self_ty: Option<&str>) -> Result<JdsFn, JudeccaError> {
        self.expect(JdsTok::Fn, "expected fn")?;
        let name = self.expect_ident("expected function name")?;
        self.expect(JdsTok::LParen, "expected (")?;
        let mut params = Vec::new();
        while *self.peek() != JdsTok::RParen {
            let pname = self.expect_ident("expected parameter name")?;
            let pty = if pname == "self" && *self.peek() != JdsTok::Colon {
                self_ty
                    .ok_or_else(|| self.err("self parameter can only be used inside an impl block"))?
                    .to_owned()
            } else {
                self.expect(JdsTok::Colon, "expected :")?;
                self.expect_ident("expected parameter type")?
            };
            params.push((pname, pty));
            if *self.peek() == JdsTok::Comma {
                self.bump();
            } else {
                break;
            }
        }
        self.expect(JdsTok::RParen, "expected )")?;
        let ret_ty = if *self.peek() == JdsTok::Arrow {
            self.bump();
            self.expect_ident("expected return type")?
        } else {
            "void".to_owned()
        };
        let body = self.parse_block()?;
        Ok(JdsFn { name, params, ret_ty, dynamic, body })
    }

    fn parse_block(&mut self) -> Result<JdsBlock, JudeccaError> {
        self.expect(JdsTok::LBrace, "expected {")?;
        let mut stmts = Vec::new();
        let mut tail = None;
        while *self.peek() != JdsTok::RBrace && *self.peek() != JdsTok::Eof {
            match self.peek() {
                JdsTok::Let | JdsTok::Repeat | JdsTok::For | JdsTok::While | JdsTok::Print | JdsTok::Assert | JdsTok::Return => {
                    stmts.push(self.parse_stmt()?);
                }
                _ => {
                    if matches!(self.peek(), JdsTok::Ident(_)) {
                        if let Some(op) = compound_assign_op(self.peek_at(1)) {
                            let name = self.expect_ident("variable name")?;
                            self.bump();
                            let rhs = self.parse_expr()?;
                            self.expect(JdsTok::Semi, "expected ; after assignment")?;
                            stmts.push(JdsStmt::CompoundAssign(name, op, rhs));
                            continue;
                        }
                        if *self.peek_at(1) == JdsTok::Assign {
                            let name = self.expect_ident("variable name")?;
                            self.bump();
                            let rhs = self.parse_expr()?;
                            self.expect(JdsTok::Semi, "expected ; after assignment")?;
                            stmts.push(JdsStmt::Assign(name, rhs));
                            continue;
                        }
                    }
                    let expr = self.parse_expr()?;
                    if *self.peek() == JdsTok::Assign {
                        if let JdsExpr::Index(target, index) = expr {
                            self.bump();
                            let val = self.parse_expr()?;
                            self.expect(JdsTok::Semi, "expected ; after index assignment")?;
                            stmts.push(JdsStmt::IndexAssign(*target, *index, val));
                            continue;
                        }
                    }
                    if *self.peek() == JdsTok::Semi {
                        self.bump();
                        stmts.push(JdsStmt::Expr(expr));
                    } else if *self.peek() == JdsTok::RBrace {
                        tail = Some(Box::new(expr));
                    } else if matches!(expr, JdsExpr::If { .. } | JdsExpr::Match { .. } | JdsExpr::Snapshot(_)) {
                        stmts.push(JdsStmt::Expr(expr));
                    } else {
                        return Err(self.err("expected ; or } at end of statement"));
                    }
                }
            }
        }
        self.expect(JdsTok::RBrace, "expected }")?;
        Ok(JdsBlock { stmts, tail })
    }

    fn parse_stmt(&mut self) -> Result<JdsStmt, JudeccaError> {
        match self.peek() {
            JdsTok::Let => {
                self.bump();
                if *self.peek() == JdsTok::Mut {
                    self.bump();
                }
                // Tuple destructuring: `let (a, b) = expr;`
                if *self.peek() == JdsTok::LParen {
                    self.bump();
                    let a = self.expect_ident("expected first tuple variable name")?;
                    self.expect(JdsTok::Comma, "expected , in tuple destructuring")?;
                    let b = self.expect_ident("expected second tuple variable name")?;
                    self.expect(JdsTok::RParen, "expected )")?;
                    self.expect(JdsTok::Assign, "expected =")?;
                    let expr = self.parse_expr()?;
                    self.expect(JdsTok::Semi, "expected ;")?;
                    return Ok(JdsStmt::LetTupleDestruct(a, b, expr));
                }
                let name = self.expect_ident("expected variable name")?;
                // Struct destructuring: `let Point { x, y: py } = expr;`
                if *self.peek() == JdsTok::LBrace && self.known_structs.contains(&name) {
                    self.bump();
                    let mut bindings = Vec::new();
                    while *self.peek() != JdsTok::RBrace && *self.peek() != JdsTok::Eof {
                        let fname = self.expect_ident("expected struct field name")?;
                        let bind = if *self.peek() == JdsTok::Colon {
                            self.bump();
                            self.expect_ident("expected binding variable name")?
                        } else {
                            fname.clone()
                        };
                        bindings.push((fname, bind));
                        if *self.peek() == JdsTok::Comma {
                            self.bump();
                        } else {
                            break;
                        }
                    }
                    self.expect(JdsTok::RBrace, "expected }")?;
                    self.expect(JdsTok::Assign, "expected =")?;
                    let expr = self.parse_expr()?;
                    self.expect(JdsTok::Semi, "expected ;")?;
                    return Ok(JdsStmt::LetStructDestruct(name, bindings, expr));
                }
                let ty = if *self.peek() == JdsTok::Colon {
                    self.bump();
                    Some(self.expect_ident("expected variable type")?)
                } else {
                    None
                };
                self.expect(JdsTok::Assign, "expected =")?;
                let expr = self.parse_expr()?;
                self.expect(JdsTok::Semi, "expected ;")?;
                Ok(JdsStmt::Let(name, ty, expr))
            }
            JdsTok::Assert => {
                self.bump();
                self.expect(JdsTok::LParen, "expected assert(")?;
                let cond = self.parse_expr()?;
                self.expect(JdsTok::RParen, "expected )")?;
                self.expect(JdsTok::Semi, "expected ;")?;
                Ok(JdsStmt::Assert(cond))
            }
            JdsTok::Print => {
                self.bump();
                self.expect(JdsTok::LParen, "expected print(")?;
                let expr = self.parse_expr()?;
                self.expect(JdsTok::RParen, "expected )")?;
                self.expect(JdsTok::Semi, "expected ;")?;
                Ok(JdsStmt::Print(expr))
            }
            JdsTok::Return => {
                self.bump();
                let expr = self.parse_expr()?;
                self.expect(JdsTok::Semi, "expected ;")?;
                Ok(JdsStmt::Return(expr))
            }
            JdsTok::Repeat => {
                self.bump();
                let has_paren = *self.peek() == JdsTok::LParen;
                if has_paren {
                    self.bump();
                }
                let count = self.parse_expr()?;
                if has_paren {
                    self.expect(JdsTok::RParen, "expected )")?;
                }
                let blk = self.parse_block()?;
                if *self.peek() == JdsTok::Semi {
                    self.bump();
                }
                Ok(JdsStmt::Repeat(count, blk))
            }
            JdsTok::For => {
                self.bump();
                let var = self.expect_ident("expected for loop variable name")?;
                self.expect(JdsTok::In, "expected in after for variable")?;
                let start = self.parse_expr()?;
                let inclusive = match self.bump() {
                    JdsTok::DotDot => false,
                    JdsTok::DotDotEq => true,
                    other => {
                        return Err(self.err(format!("expected .. or ..= in for range (got: {other:?})")))
                    }
                };
                let end = self.parse_expr()?;
                let step = if *self.peek() == JdsTok::Step {
                    self.bump();
                    Some(self.parse_expr()?)
                } else {
                    None
                };
                let body = self.parse_block()?;
                if *self.peek() == JdsTok::Semi {
                    self.bump();
                }
                Ok(JdsStmt::For { var, start, end, inclusive, step, body })
            }
            JdsTok::While => {
                self.bump();
                let cond = self.parse_expr()?;
                self.expect(JdsTok::Max, "JDS while must use `while cond max N { ... }` for deterministic termination")?;
                let max_iters = self.parse_expr()?;
                let body = self.parse_block()?;
                if *self.peek() == JdsTok::Semi {
                    self.bump();
                }
                Ok(JdsStmt::While { cond, max_iters, body })
            }
            JdsTok::Ident(_) if compound_assign_op(self.peek_at(1)).is_some() => {
                let name = self.expect_ident("variable name")?;
                let op = compound_assign_op(self.peek()).unwrap();
                self.bump();
                let expr = self.parse_expr()?;
                self.expect(JdsTok::Semi, "expected ;")?;
                Ok(JdsStmt::CompoundAssign(name, op, expr))
            }
            JdsTok::Ident(_) if *self.peek_at(1) == JdsTok::Assign => {
                let name = self.expect_ident("variable name")?;
                self.bump();
                let expr = self.parse_expr()?;
                self.expect(JdsTok::Semi, "expected ;")?;
                Ok(JdsStmt::Assign(name, expr))
            }
            _ => {
                let expr = self.parse_expr()?;
                if *self.peek() == JdsTok::Assign {
                    if let JdsExpr::Index(target, index) = expr {
                        self.bump();
                        let val = self.parse_expr()?;
                        self.expect(JdsTok::Semi, "expected ;")?;
                        return Ok(JdsStmt::IndexAssign(*target, *index, val));
                    }
                }
                if matches!(expr, JdsExpr::If { .. } | JdsExpr::Match { .. } | JdsExpr::Snapshot(_)) {
                    if *self.peek() == JdsTok::Semi {
                        self.bump();
                    }
                } else {
                    self.expect(JdsTok::Semi, "expected ;")?;
                }
                Ok(JdsStmt::Expr(expr))
            }
        }
    }

    fn parse_expr(&mut self) -> Result<JdsExpr, JudeccaError> {
        if *self.peek() == JdsTok::If {
            return self.parse_if_expr();
        }
        if *self.peek() == JdsTok::Match {
            return self.parse_match_expr();
        }
        if *self.peek() == JdsTok::Snapshot {
            self.bump();
            let blk = self.parse_block()?;
            return Ok(JdsExpr::Snapshot(blk));
        }
        let cond = self.parse_logor()?;
        if *self.peek() == JdsTok::Question {
            self.bump();
            let then_e = self.parse_expr()?;
            self.expect(JdsTok::Colon, "expected : after ternary operator ?")?;
            let else_e = self.parse_expr()?;
            return Ok(JdsExpr::If {
                cond: Box::new(cond),
                then_blk: JdsBlock { stmts: Vec::new(), tail: Some(Box::new(then_e)) },
                else_blk: Some(JdsBlock { stmts: Vec::new(), tail: Some(Box::new(else_e)) }),
            });
        }
        Ok(cond)
    }

    fn parse_match_expr(&mut self) -> Result<JdsExpr, JudeccaError> {
        self.expect(JdsTok::Match, "expected match")?;
        let scrutinee = self.parse_expr()?;
        self.expect(JdsTok::LBrace, "expected { after match")?;
        let mut arms = Vec::new();
        while *self.peek() != JdsTok::RBrace && *self.peek() != JdsTok::Eof {
            let pat = self.parse_match_pat()?;
            self.expect(JdsTok::FatArrow, "expected => after match pattern")?;
            let body = if *self.peek() == JdsTok::LBrace {
                self.parse_block()?
            } else {
                let e = self.parse_expr()?;
                JdsBlock { stmts: Vec::new(), tail: Some(Box::new(e)) }
            };
            arms.push(JdsMatchArm { pat, body });
            if *self.peek() == JdsTok::Comma {
                self.bump();
            }
        }
        self.expect(JdsTok::RBrace, "expected } after match")?;
        Ok(JdsExpr::Match {
            scrutinee: Box::new(scrutinee),
            arms,
        })
    }

    fn parse_match_pat(&mut self) -> Result<JdsPat, JudeccaError> {
        if let JdsTok::Ident(s) = self.peek() {
            if s == "_" {
                self.bump();
                return Ok(JdsPat::Wildcard);
            }
            if (s == "Ok" || s == "Err") && *self.peek_at(1) == JdsTok::LParen {
                let is_ok = s == "Ok";
                self.bump();
                self.bump(); // (
                let bind = self.expect_ident("expected Ok/Err binding variable name")?;
                self.expect(JdsTok::RParen, "expected )")?;
                return Ok(if is_ok { JdsPat::OkBind(bind) } else { JdsPat::ErrBind(bind) });
            }
        }
        let mut items = Vec::new();
        loop {
            let start = self.parse_pat_atom()?;
            if matches!(self.peek(), JdsTok::DotDot | JdsTok::DotDotEq) {
                let inclusive = matches!(self.bump(), JdsTok::DotDotEq);
                let end = self.parse_pat_atom()?;
                items.push(JdsValPat::Range { start, end, inclusive });
            } else {
                items.push(JdsValPat::Exact(start));
            }
            if *self.peek() == JdsTok::Pipe {
                self.bump();
            } else {
                break;
            }
        }
        Ok(JdsPat::Or(items))
    }

    fn parse_pat_atom(&mut self) -> Result<JdsExpr, JudeccaError> {
        self.parse_unary()
    }

    fn parse_if_expr(&mut self) -> Result<JdsExpr, JudeccaError> {
        self.expect(JdsTok::If, "expected if")?;
        let cond = self.parse_expr()?;
        let then_blk = self.parse_block()?;
        let else_blk = if *self.peek() == JdsTok::Else {
            self.bump();
            if *self.peek() == JdsTok::If {
                let nested = self.parse_if_expr()?;
                Some(JdsBlock { stmts: Vec::new(), tail: Some(Box::new(nested)) })
            } else {
                Some(self.parse_block()?)
            }
        } else {
            None
        };
        Ok(JdsExpr::If {
            cond: Box::new(cond),
            then_blk,
            else_blk,
        })
    }

    fn parse_logor(&mut self) -> Result<JdsExpr, JudeccaError> {
        let mut lhs = self.parse_logand()?;
        while *self.peek() == JdsTok::PipePipe {
            self.bump();
            let rhs = self.parse_logand()?;
            lhs = JdsExpr::Binary("||", Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_logand(&mut self) -> Result<JdsExpr, JudeccaError> {
        let mut lhs = self.parse_bitor()?;
        while *self.peek() == JdsTok::AmpAmp {
            self.bump();
            let rhs = self.parse_bitor()?;
            lhs = JdsExpr::Binary("&&", Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_bitor(&mut self) -> Result<JdsExpr, JudeccaError> {
        let mut lhs = self.parse_bitxor()?;
        while *self.peek() == JdsTok::Pipe {
            self.bump();
            let rhs = self.parse_bitxor()?;
            lhs = JdsExpr::Binary("|", Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_bitxor(&mut self) -> Result<JdsExpr, JudeccaError> {
        let mut lhs = self.parse_bitand()?;
        while *self.peek() == JdsTok::Caret {
            self.bump();
            let rhs = self.parse_bitand()?;
            lhs = JdsExpr::Binary("^", Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_bitand(&mut self) -> Result<JdsExpr, JudeccaError> {
        let mut lhs = self.parse_eq()?;
        while *self.peek() == JdsTok::Amp {
            self.bump();
            let rhs = self.parse_eq()?;
            lhs = JdsExpr::Binary("&", Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_eq(&mut self) -> Result<JdsExpr, JudeccaError> {
        let mut lhs = self.parse_cmp()?;
        loop {
            let op = match self.peek() {
                JdsTok::EqEq => "=",
                JdsTok::NotEq => "!=",
                _ => break,
            };
            self.bump();
            let rhs = self.parse_cmp()?;
            lhs = JdsExpr::Binary(op, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_cmp(&mut self) -> Result<JdsExpr, JudeccaError> {
        let mut lhs = self.parse_shift()?;
        loop {
            let op = match self.peek() {
                JdsTok::Lt => "<",
                JdsTok::Le => "<=",
                JdsTok::Gt => ">",
                JdsTok::Ge => ">=",
                _ => break,
            };
            self.bump();
            let rhs = self.parse_shift()?;
            lhs = JdsExpr::Binary(op, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_shift(&mut self) -> Result<JdsExpr, JudeccaError> {
        let mut lhs = self.parse_add()?;
        loop {
            let op = match self.peek() {
                JdsTok::Shl => "<<",
                JdsTok::Shr => ">>",
                _ => break,
            };
            self.bump();
            let rhs = self.parse_add()?;
            lhs = JdsExpr::Binary(op, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_add(&mut self) -> Result<JdsExpr, JudeccaError> {
        let mut lhs = self.parse_mul()?;
        loop {
            let op = match self.peek() {
                JdsTok::Plus => "+",
                JdsTok::Minus => "-",
                _ => break,
            };
            self.bump();
            let rhs = self.parse_mul()?;
            lhs = JdsExpr::Binary(op, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_mul(&mut self) -> Result<JdsExpr, JudeccaError> {
        let mut lhs = self.parse_unary()?;
        loop {
            let op = match self.peek() {
                JdsTok::Star => "*",
                JdsTok::Slash => "/",
                JdsTok::Percent => "%",
                _ => break,
            };
            self.bump();
            let rhs = self.parse_unary()?;
            lhs = JdsExpr::Binary(op, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> Result<JdsExpr, JudeccaError> {
        match self.peek() {
            JdsTok::Minus => {
                self.bump();
                let e = self.parse_unary()?;
                Ok(JdsExpr::Unary("-", Box::new(e)))
            }
            JdsTok::Bang => {
                self.bump();
                let e = self.parse_unary()?;
                Ok(JdsExpr::Unary("!", Box::new(e)))
            }
            JdsTok::Tilde => {
                self.bump();
                let e = self.parse_unary()?;
                Ok(JdsExpr::Unary("~", Box::new(e)))
            }
            _ => self.parse_postfix(),
        }
    }

    fn parse_postfix(&mut self) -> Result<JdsExpr, JudeccaError> {
        let mut expr = self.parse_primary()?;
        loop {
            match self.peek() {
                JdsTok::LBracket => {
                    self.bump();
                    let idx = self.parse_expr()?;
                    self.expect(JdsTok::RBracket, "expected ]")?;
                    expr = JdsExpr::Index(Box::new(expr), Box::new(idx));
                }
                JdsTok::Dot => {
                    self.bump();
                    if let JdsTok::Number(idx) = *self.peek() {
                        self.bump();
                        let fname = match idx {
                            0 => "first".to_owned(),
                            1 => "second".to_owned(),
                            other => format!("{other}"),
                        };
                        expr = JdsExpr::Field(Box::new(expr), fname);
                        continue;
                    }
                    let member = self.expect_ident("expected field or method name")?;
                    if *self.peek() == JdsTok::LParen {
                        self.bump();
                        let mut args = Vec::new();
                        while *self.peek() != JdsTok::RParen {
                            args.push(self.parse_expr()?);
                            if *self.peek() == JdsTok::Comma {
                                self.bump();
                            } else {
                                break;
                            }
                        }
                        self.expect(JdsTok::RParen, "expected )")?;
                        expr = JdsExpr::Method(Box::new(expr), member, args);
                    } else {
                        expr = JdsExpr::Field(Box::new(expr), member);
                    }
                }
                _ => break,
            }
        }
        Ok(expr)
    }

    fn parse_primary(&mut self) -> Result<JdsExpr, JudeccaError> {
        match self.bump() {
            JdsTok::Number(n) => Ok(JdsExpr::Num(n)),
            JdsTok::True => Ok(JdsExpr::Bool(true)),
            JdsTok::False => Ok(JdsExpr::Bool(false)),
            JdsTok::StrLit(raw) => Ok(JdsExpr::StrLit(raw)),
            JdsTok::ByteStrLit(raw) => Ok(JdsExpr::ByteStrLit(raw)),
            JdsTok::LBracket => {
                let mut elems = Vec::new();
                while *self.peek() != JdsTok::RBracket && *self.peek() != JdsTok::Eof {
                    elems.push(self.parse_expr()?);
                    if *self.peek() == JdsTok::Comma {
                        self.bump();
                    } else {
                        break;
                    }
                }
                self.expect(JdsTok::RBracket, "expected ]")?;
                Ok(JdsExpr::ArrayLit(elems))
            }
            JdsTok::LParen => {
                let e = self.parse_expr()?;
                if *self.peek() == JdsTok::Comma {
                    self.bump();
                    let e2 = self.parse_expr()?;
                    self.expect(JdsTok::RParen, "expected )")?;
                    return Ok(JdsExpr::TupleLit(Box::new(e), Box::new(e2)));
                }
                self.expect(JdsTok::RParen, "expected )")?;
                Ok(e)
            }
            JdsTok::WordKw => {
                if *self.peek() == JdsTok::LParen {
                    self.bump();
                    let mut args = Vec::new();
                    while *self.peek() != JdsTok::RParen {
                        args.push(self.parse_expr()?);
                        if *self.peek() == JdsTok::Comma {
                            self.bump();
                        } else {
                            break;
                        }
                    }
                    self.expect(JdsTok::RParen, "expected )")?;
                    Ok(JdsExpr::Call("word".to_owned(), args))
                } else {
                    Ok(JdsExpr::Var("word".to_owned()))
                }
            }
            JdsTok::Ident(name) => {
                if *self.peek() == JdsTok::ColonColon {
                    self.bump();
                    let member = self.expect_ident("expected item name after ::")?;
                    if *self.peek() == JdsTok::LParen {
                        self.bump();
                        let mut args = Vec::new();
                        while *self.peek() != JdsTok::RParen {
                            args.push(self.parse_expr()?);
                            if *self.peek() == JdsTok::Comma {
                                self.bump();
                            } else {
                                break;
                            }
                        }
                        self.expect(JdsTok::RParen, "expected )")?;
                        return Ok(JdsExpr::AssocCall(name, member, args));
                    }
                    return Ok(JdsExpr::Path(name, member));
                }
                if *self.peek() == JdsTok::LParen {
                    self.bump();
                    let mut args = Vec::new();
                    while *self.peek() != JdsTok::RParen {
                        args.push(self.parse_expr()?);
                        if *self.peek() == JdsTok::Comma {
                            self.bump();
                        } else {
                            break;
                        }
                    }
                    self.expect(JdsTok::RParen, "expected )")?;
                    Ok(JdsExpr::Call(name, args))
                } else if *self.peek() == JdsTok::LBrace && self.known_structs.contains(&name) {
                    self.bump();
                    let mut fields = Vec::new();
                    while *self.peek() != JdsTok::RBrace && *self.peek() != JdsTok::Eof {
                        let fname = self.expect_ident("expected field name")?;
                        let fval = if *self.peek() == JdsTok::Colon {
                            self.bump();
                            self.parse_expr()?
                        } else {
                            JdsExpr::Var(fname.clone())
                        };
                        fields.push((fname, fval));
                        if *self.peek() == JdsTok::Comma {
                            self.bump();
                        } else {
                            break;
                        }
                    }
                    self.expect(JdsTok::RBrace, "expected }")?;
                    Ok(JdsExpr::StructLit(name, fields))
                } else {
                    Ok(JdsExpr::Var(name))
                }
            }
            other => Err(self.err(format!("expected expression (current token: {other:?})"))),
        }
    }
}

fn compound_assign_op(tok: &JdsTok) -> Option<&'static str> {
    match tok {
        JdsTok::PlusEq => Some("+"),
        JdsTok::MinusEq => Some("-"),
        JdsTok::StarEq => Some("*"),
        JdsTok::SlashEq => Some("/"),
        JdsTok::PercentEq => Some("%"),
        JdsTok::CaretEq => Some("^"),
        JdsTok::AmpEq => Some("&"),
        JdsTok::PipeEq => Some("|"),
        JdsTok::ShlEq => Some("<<"),
        JdsTok::ShrEq => Some(">>"),
        _ => None,
    }
}

// ============================================================================
// Type-aware JDS -> JUD Lowering Context
// ============================================================================

struct LowerCtx {
    type_aliases: HashMap<String, String>,
    consts: HashMap<String, u64>,
    enum_vals: HashMap<(String, String), u64>,
    records: HashMap<String, Vec<String>>,
    fn_rets: HashMap<String, String>,
    vars: HashMap<String, String>,
    temp_seq: usize,
    pre_stmts: Vec<String>,
}

impl LowerCtx {
    fn resolve_type(&self, ty: &str) -> String {
        let mut cur = ty;
        for _ in 0..8 {
            if let Some(next) = self.type_aliases.get(cur) {
                cur = next.as_str();
            } else {
                break;
            }
        }
        cur.to_owned()
    }

    fn fresh_temp(&mut self, prefix: &str) -> String {
        let id = self.temp_seq;
        self.temp_seq += 1;
        format!("__jds_{prefix}{id}")
    }

    fn flush_pre_stmts(&mut self, out: &mut String) {
        if !self.pre_stmts.is_empty() {
            for s in self.pre_stmts.drain(..) {
                out.push_str(&s);
            }
        }
    }

    fn eval_const(&self, expr: &JdsExpr) -> Option<u64> {
        match expr {
            JdsExpr::Num(n) => Some(*n),
            JdsExpr::Var(name) => self.consts.get(name).copied(),
            JdsExpr::Path(en, var) => self.enum_vals.get(&(en.clone(), var.clone())).copied(),
            JdsExpr::Unary("-", inner) => Some(0u64.wrapping_sub(self.eval_const(inner)?)),
            JdsExpr::Unary("~", inner) => Some(!self.eval_const(inner)?),
            JdsExpr::Binary(op, l, r) => {
                let a = self.eval_const(l)?;
                let b = self.eval_const(r)?;
                match *op {
                    "+" => Some(a.wrapping_add(b)),
                    "-" => Some(a.wrapping_sub(b)),
                    "*" => Some(a.wrapping_mul(b)),
                    "/" => (b != 0).then(|| a / b),
                    "%" => (b != 0).then(|| a % b),
                    "^" => Some(a ^ b),
                    "&" => Some(a & b),
                    "|" => Some(a | b),
                    "<<" => Some(a.wrapping_shl(b as u32)),
                    ">>" => Some(a.wrapping_shr(b as u32)),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn infer_type(&self, expr: &JdsExpr) -> String {
        match expr {
            JdsExpr::Num(_) | JdsExpr::Path(_, _) => "word".to_owned(),
            JdsExpr::AssocCall(ty, m, _) => {
                let key = format!("{ty}__{m}");
                self.fn_rets.get(&key).cloned().unwrap_or_else(|| "word".to_owned())
            }
            JdsExpr::Bool(_) => "bool".to_owned(),
            JdsExpr::StrLit(_) => "utf8".to_owned(),
            JdsExpr::TupleLit(_, _) => "record".to_owned(),
            JdsExpr::ByteStrLit(_) => "bytes".to_owned(),
            JdsExpr::ArrayLit(elems) => {
                if let Some(first) = elems.first() {
                    match self.infer_type(first).as_str() {
                        "u16" => "array_u16".to_owned(),
                        "u32" => "array_u32".to_owned(),
                        "u64" => "array_u64".to_owned(),
                        _ => "array".to_owned(),
                    }
                } else {
                    "array".to_owned()
                }
            }
            JdsExpr::Var(name) => {
                if self.consts.contains_key(name) {
                    "word".to_owned()
                } else {
                    self.vars.get(name).cloned().unwrap_or_else(|| "word".to_owned())
                }
            }
            JdsExpr::Unary("!", _) => "bool".to_owned(),
            JdsExpr::Unary(_, inner) => self.infer_type(inner),
            JdsExpr::Binary(op, lhs, rhs) => {
                if matches!(*op, "=" | "!=" | "<" | "<=" | ">" | ">=" | "&&" | "||") {
                    return "bool".to_owned();
                }
                let lt = self.infer_type(lhs);
                let rt = self.infer_type(rhs);
                if is_fixed_int(&lt) {
                    lt
                } else if is_fixed_int(&rt) {
                    rt
                } else {
                    "word".to_owned()
                }
            }
            JdsExpr::Call(name, _) => match name.as_str() {
                "u16" | "u16_from_word" | "u16_from_bytes" | "bytes_len_u16" => "u16".to_owned(),
                "u32" | "u32_from_word" | "u32_from_bytes" => "u32".to_owned(),
                "u64" | "u64_from_word" | "u64_from_bytes" => "u64".to_owned(),
                "word" | "u16_to_word" | "u32_to_word" | "u64_to_word" => "word".to_owned(),
                "Ok" | "Err" | "result_ok" | "result_err" => "result".to_owned(),
                "result_is_ok" | "utf8_valid" | "not" | "and" | "or" => "bool".to_owned(),
                "bytes" | "bytes_new" | "bytes_new_u16" | "utf8_to_bytes" | "u16_to_bytes" | "u32_to_bytes" | "u64_to_bytes" => {
                    "bytes".to_owned()
                }
                "utf8" | "utf8_from_bytes" => "utf8".to_owned(),
                "array_new" => "array".to_owned(),
                "array_u16_new" => "array_u16".to_owned(),
                "array_u32_new" => "array_u32".to_owned(),
                "array_u64_new" => "array_u64".to_owned(),
                "array_u16_get" => "u16".to_owned(),
                "array_u32_get" => "u32".to_owned(),
                "array_u64_get" => "u64".to_owned(),
                n if n.starts_with("u16_") => {
                    if is_cmp_suffix(&n[4..]) { "bool".to_owned() } else { "u16".to_owned() }
                }
                n if n.starts_with("u32_") => {
                    if is_cmp_suffix(&n[4..]) { "bool".to_owned() } else { "u32".to_owned() }
                }
                n if n.starts_with("u64_") => {
                    if is_cmp_suffix(&n[4..]) { "bool".to_owned() } else { "u64".to_owned() }
                }
                n if self.fn_rets.contains_key(n) => self.fn_rets[n].clone(),
                n if self.records.contains_key(n) => n.to_owned(),
                _ => "word".to_owned(),
            },
            JdsExpr::Index(target, _) => match self.infer_type(target).as_str() {
                "array_u16" => "u16".to_owned(),
                "array_u32" => "u32".to_owned(),
                "array_u64" => "u64".to_owned(),
                _ => "word".to_owned(),
            },
            JdsExpr::Field(_, _) => "word".to_owned(),
            JdsExpr::Method(target, method, _) => {
                let tt = self.infer_type(target);
                match method.as_str() {
                    "is_ok" | "is_valid_utf8" => "bool".to_owned(),
                    "to_word" | "unwrap" | "unwrap_or" | "error" | "len" | "byte_len" => "word".to_owned(),
                    "len_u16" => "u16".to_owned(),
                    "to_bytes" => "bytes".to_owned(),
                    "to_utf8" => "utf8".to_owned(),
                    "to_u16" => "u16".to_owned(),
                    "to_u32" => "u32".to_owned(),
                    "to_u64" => "u64".to_owned(),
                    "free" => "void".to_owned(),
                    m if m.starts_with("with_") => tt,
                    m => {
                        let key = format!("{tt}__{m}");
                        self.fn_rets.get(&key).cloned().unwrap_or_else(|| "word".to_owned())
                    }
                }
            }
            JdsExpr::StructLit(name, _) => name.clone(),
            JdsExpr::Snapshot(blk) => blk
                .tail
                .as_deref()
                .map(|e| self.infer_type(e))
                .unwrap_or_else(|| "word".to_owned()),
            JdsExpr::Match { arms, .. } => arms
                .first()
                .and_then(|a| a.body.tail.as_deref())
                .map(|e| self.infer_type(e))
                .unwrap_or_else(|| "void".to_owned()),
            JdsExpr::If { then_blk, .. } => then_blk
                .tail
                .as_deref()
                .map(|e| self.infer_type(e))
                .unwrap_or_else(|| "void".to_owned()),
        }
    }

    fn emit_fixed_const(width: &str, value: u64, out: &mut String) {
        let masked = match width {
            "u16" => value & 0xFFFF,
            "u32" => value & 0xFFFF_FFFF,
            _ => value,
        };
        if masked <= 0xFF {
            out.push_str(&format!("{masked} :{width}_from_word"));
            return;
        }
        let mut bytes_be = Vec::new();
        let mut v = masked;
        while v > 0 {
            bytes_be.push((v & 0xFF) as u8);
            v >>= 8;
        }
        bytes_be.reverse();
        out.push_str(&format!("{} :{width}_from_word", bytes_be[0]));
        for &b in &bytes_be[1..] {
            out.push_str(&format!(" 8 :{width}_from_word :{width}_shl"));
            if b != 0 {
                out.push_str(&format!(" {b} :{width}_from_word :{width}_or"));
            }
        }
    }

    fn alloc_bytes_lit(&mut self, raw: &[u8]) -> Result<String, JudeccaError> {
        if raw.len() > 255 {
            return Err(JudeccaError::new(
                "E1001",
                "JDS: byte/string literals currently support up to 255 bytes",
                None,
            ));
        }
        let tmp = self.fresh_temp("b");
        let mut init = format!("[{tmp}::{} :bytes_new]; ", raw.len());
        for (idx, &b) in raw.iter().enumerate() {
            init.push_str(&format!("{tmp} {idx} {b} :bytes_set; "));
        }
        self.pre_stmts.push(init);
        self.vars.insert(tmp.clone(), "bytes".to_owned());
        Ok(tmp)
    }

    fn alloc_utf8_lit(&mut self, raw: &[u8]) -> Result<String, JudeccaError> {
        let btmp = self.alloc_bytes_lit(raw)?;
        let utmp = self.fresh_temp("s");
        let init = format!("[{utmp}::{btmp} :utf8_from_bytes]; {btmp} :bytes_free; ");
        self.pre_stmts.push(init);
        self.vars.insert(utmp.clone(), "utf8".to_owned());
        Ok(utmp)
    }

    fn emit_expr_as(&mut self, expr: &JdsExpr, expected_ty: &str, out: &mut String) -> Result<(), JudeccaError> {
        if is_fixed_int(expected_ty) {
            if let Some(c) = self.eval_const(expr) {
                Self::emit_fixed_const(expected_ty, c, out);
                return Ok(());
            }
        }
        self.emit_expr(expr, out)
    }

    fn emit_val_pat_cond(
        &mut self,
        scrut_var: &str,
        scrut_ty: &str,
        pat: &JdsValPat,
        out: &mut String,
    ) -> Result<(), JudeccaError> {
        match pat {
            JdsValPat::Exact(val) => {
                out.push_str(scrut_var);
                out.push(' ');
                self.emit_expr_as(val, scrut_ty, out)?;
                if is_fixed_int(scrut_ty) {
                    out.push_str(&format!(" :{scrut_ty}_eq"));
                } else {
                    out.push_str(" =");
                }
            }
            JdsValPat::Range { start, end, inclusive } => {
                out.push_str(scrut_var);
                out.push(' ');
                self.emit_expr_as(start, scrut_ty, out)?;
                if is_fixed_int(scrut_ty) {
                    out.push_str(&format!(" :{scrut_ty}_ge "));
                } else {
                    out.push_str(" >= ");
                }
                out.push_str(scrut_var);
                out.push(' ');
                self.emit_expr_as(end, scrut_ty, out)?;
                let cmp = if *inclusive {
                    if is_fixed_int(scrut_ty) { format!(":{scrut_ty}_le") } else { "<=".to_owned() }
                } else if is_fixed_int(scrut_ty) {
                    format!(":{scrut_ty}_lt")
                } else {
                    "<".to_owned()
                };
                out.push_str(&format!(" {cmp} :and"));
            }
        }
        Ok(())
    }

    fn emit_match_chain(
        &mut self,
        scrut_var: &str,
        scrut_ty: &str,
        arms: &[JdsMatchArm],
        out: &mut String,
    ) -> Result<(), JudeccaError> {
        if arms.is_empty() {
            return Ok(());
        }
        let head = &arms[0];
        let rest = &arms[1..];
        match &head.pat {
            JdsPat::Wildcard => {
                self.emit_block(&head.body, out)?;
            }
            JdsPat::OkBind(bind) => {
                out.push_str(&format!("{scrut_var} :result_is_ok ?{{ "));
                let saved = self.vars.clone();
                if bind != "_" {
                    out.push_str(&format!("[{bind}::{scrut_var} :result_unwrap]; "));
                    self.vars.insert(bind.clone(), "word".to_owned());
                }
                self.emit_block(&head.body, out)?;
                self.vars = saved;
                out.push_str(" }:{ ");
                self.emit_match_chain(scrut_var, scrut_ty, rest, out)?;
                out.push_str(" }");
            }
            JdsPat::ErrBind(bind) => {
                if rest.is_empty() {
                    let saved = self.vars.clone();
                    if bind != "_" {
                        out.push_str(&format!("[{bind}::{scrut_var} :result_error]; "));
                        self.vars.insert(bind.clone(), "word".to_owned());
                    }
                    self.emit_block(&head.body, out)?;
                    self.vars = saved;
                } else {
                    out.push_str(&format!("{scrut_var} :result_is_ok :not ?{{ "));
                    let saved = self.vars.clone();
                    if bind != "_" {
                        out.push_str(&format!("[{bind}::{scrut_var} :result_error]; "));
                        self.vars.insert(bind.clone(), "word".to_owned());
                    }
                    self.emit_block(&head.body, out)?;
                    self.vars = saved;
                    out.push_str(" }:{ ");
                    self.emit_match_chain(scrut_var, scrut_ty, rest, out)?;
                    out.push_str(" }");
                }
            }
            JdsPat::Or(pats) => {
                for (idx, vp) in pats.iter().enumerate() {
                    if idx > 0 {
                        out.push(' ');
                    }
                    self.emit_val_pat_cond(scrut_var, scrut_ty, vp, out)?;
                    if idx > 0 {
                        out.push_str(" :or");
                    }
                }
                out.push_str(" ?{ ");
                self.emit_block(&head.body, out)?;
                out.push_str(" }:{ ");
                self.emit_match_chain(scrut_var, scrut_ty, rest, out)?;
                out.push_str(" }");
            }
        }
        Ok(())
    }

    fn emit_expr(&mut self, expr: &JdsExpr, out: &mut String) -> Result<(), JudeccaError> {
        match expr {
            JdsExpr::Num(n) => out.push_str(&format!("{n}")),
            JdsExpr::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            JdsExpr::Var(name) => {
                if let Some(&c) = self.consts.get(name) {
                    out.push_str(&format!("{c}"));
                } else {
                    out.push_str(name);
                }
            }
            JdsExpr::AssocCall(ty, m, args) => {
                for a in args {
                    self.emit_expr(a, out)?;
                    out.push(' ');
                }
                out.push_str(&format!(":{ty}__{m}"));
            }
            JdsExpr::Path(en, var) => {
                let v = self.enum_vals.get(&(en.clone(), var.clone())).ok_or_else(|| {
                    JudeccaError::new("E1001", format!("JDS: unknown enum variant `{en}::{var}`"), None)
                })?;
                out.push_str(&format!("{v}"));
            }
            JdsExpr::ByteStrLit(raw) => {
                let tmp = self.alloc_bytes_lit(raw)?;
                out.push_str(&tmp);
            }
            JdsExpr::TupleLit(a, b) => {
                self.emit_expr(a, out)?;
                out.push(' ');
                self.emit_expr(b, out)?;
                out.push_str(" :record_make");
            }
            JdsExpr::StrLit(raw) => {
                let tmp = self.alloc_utf8_lit(raw)?;
                out.push_str(&tmp);
            }
            JdsExpr::ArrayLit(elems) => {
                if elems.len() > 255 {
                    return Err(JudeccaError::new("E1001", "JDS: array literals support up to 255 elements", None));
                }
                let arr_ty = self.infer_type(expr);
                let (new_op, set_op, elem_ty) = match arr_ty.as_str() {
                    "array_u16" => ("array_u16_new", "array_u16_set", "u16"),
                    "array_u32" => ("array_u32_new", "array_u32_set", "u32"),
                    "array_u64" => ("array_u64_new", "array_u64_set", "u64"),
                    _ => ("array_new", "array_set", "word"),
                };
                let tmp = self.fresh_temp("a");
                let mut init = format!("[{tmp}::{} :{new_op}]; ", elems.len());
                for (idx, el) in elems.iter().enumerate() {
                    let mut el_str = String::new();
                    self.emit_expr_as(el, elem_ty, &mut el_str)?;
                    init.push_str(&format!("{tmp} {idx} {el_str} :{set_op}; "));
                }
                self.pre_stmts.push(init);
                self.vars.insert(tmp.clone(), arr_ty);
                out.push_str(&tmp);
            }
            JdsExpr::Unary(op, inner) => {
                let ty = self.infer_type(inner);
                match *op {
                    "-" => {
                        if is_fixed_int(&ty) {
                            Self::emit_fixed_const(&ty, 0, out);
                            out.push(' ');
                            self.emit_expr(inner, out)?;
                            out.push_str(&format!(" :{ty}_sub"));
                        } else {
                            out.push_str("0 ");
                            self.emit_expr(inner, out)?;
                            out.push_str(" -");
                        }
                    }
                    "!" => {
                        self.emit_expr(inner, out)?;
                        if ty == "bool" {
                            out.push_str(" :not");
                        } else {
                            out.push_str(" 0 =");
                        }
                    }
                    "~" => {
                        self.emit_expr(inner, out)?;
                        match ty.as_str() {
                            "u16" => {
                                out.push(' ');
                                Self::emit_fixed_const("u16", 0xFFFF, out);
                                out.push_str(" :u16_xor");
                            }
                            "u32" => {
                                out.push(' ');
                                Self::emit_fixed_const("u32", 0xFFFF_FFFF, out);
                                out.push_str(" :u32_xor");
                            }
                            "u64" => {
                                out.push(' ');
                                Self::emit_fixed_const("u64", u64::MAX, out);
                                out.push_str(" :u64_xor");
                            }
                            _ => out.push_str(" 255 ^"),
                        }
                    }
                    _ => {}
                }
            }
            JdsExpr::Binary(op, lhs, rhs) => {
                if *op == "&&" {
                    self.emit_expr(lhs, out)?;
                    out.push(' ');
                    self.emit_expr(rhs, out)?;
                    out.push_str(" :and");
                    return Ok(());
                }
                if *op == "||" {
                    self.emit_expr(lhs, out)?;
                    out.push(' ');
                    self.emit_expr(rhs, out)?;
                    out.push_str(" :or");
                    return Ok(());
                }
                let lt = self.infer_type(lhs);
                let rt = self.infer_type(rhs);
                let wide = if is_fixed_int(&lt) {
                    Some(lt.as_str())
                } else if is_fixed_int(&rt) {
                    Some(rt.as_str())
                } else {
                    None
                };
                if let Some(w) = wide {
                    self.emit_expr_as(lhs, w, out)?;
                    out.push(' ');
                    self.emit_expr_as(rhs, w, out)?;
                    let suffix = fixed_op_suffix(op);
                    out.push_str(&format!(" :{w}_{suffix}"));
                } else {
                    self.emit_expr(lhs, out)?;
                    out.push(' ');
                    self.emit_expr(rhs, out)?;
                    out.push(' ');
                    out.push_str(op);
                }
            }
            JdsExpr::Call(name, args) => {
                if let Some((hc_id, hc_argc)) = gui_hostcall_spec(name) {
                    if args.len() != hc_argc as usize {
                        return Err(JudeccaError::new(
                            "E1001",
                            format!("JDS: `{name}` expects {hc_argc} argument(s), got {}", args.len()),
                            None,
                        ));
                    }
                    for a in args {
                        self.emit_expr(a, out)?;
                        out.push(' ');
                    }
                    out.push_str(&format!("$hc<{hc_id},{hc_argc}>"));
                    return Ok(());
                }
                // `bytes("hello")` / `utf8("hello")`
                if name == "bytes" && args.len() == 1 {
                    if let JdsExpr::StrLit(raw) | JdsExpr::ByteStrLit(raw) = &args[0] {
                        let tmp = self.alloc_bytes_lit(raw)?;
                        out.push_str(&tmp);
                        return Ok(());
                    }
                }
                if name == "utf8" && args.len() == 1 {
                    if let JdsExpr::StrLit(raw) | JdsExpr::ByteStrLit(raw) = &args[0] {
                        let tmp = self.alloc_utf8_lit(raw)?;
                        out.push_str(&tmp);
                        return Ok(());
                    }
                    self.emit_expr(&args[0], out)?;
                    out.push_str(" :utf8_from_bytes");
                    return Ok(());
                }
                if matches!(name.as_str(), "u16" | "u32" | "u64") && args.len() == 1 {
                    if let Some(c) = self.eval_const(&args[0]) {
                        Self::emit_fixed_const(name, c, out);
                    } else {
                        self.emit_expr(&args[0], out)?;
                        out.push_str(&format!(" :{name}_from_word"));
                    }
                    return Ok(());
                }
                if name == "word" && args.len() == 1 {
                    let at = self.infer_type(&args[0]);
                    self.emit_expr(&args[0], out)?;
                    if is_fixed_int(&at) {
                        out.push_str(&format!(" :{at}_to_word"));
                    }
                    return Ok(());
                }
                if name == "state" && args.is_empty() {
                    out.push_str(":state");
                    return Ok(());
                }
                if matches!(name.as_str(), "dyn_op" | "dyn_op1" | "dyn_op2" | "dyn_op3") && args.len() == 2 {
                    self.emit_expr(&args[0], out)?;
                    out.push(' ');
                    self.emit_expr(&args[1], out)?;
                    let sym = match name.as_str() {
                        "dyn_op" => "~",
                        "dyn_op1" => "~1",
                        "dyn_op2" => "~2",
                        _ => "~3",
                    };
                    out.push(' ');
                    out.push_str(sym);
                    return Ok(());
                }
                if name == "Ok" && args.len() == 1 {
                    self.emit_expr(&args[0], out)?;
                    out.push_str(" :result_ok");
                    return Ok(());
                }
                if name == "Err" && args.len() == 1 {
                    self.emit_expr(&args[0], out)?;
                    out.push_str(" :result_err");
                    return Ok(());
                }
                if self.records.contains_key(name) {
                    for a in args {
                        self.emit_expr(a, out)?;
                        out.push(' ');
                    }
                    out.push_str(&format!(":{name}_make"));
                    return Ok(());
                }
                for a in args {
                    self.emit_expr(a, out)?;
                    out.push(' ');
                }
                out.push(':');
                out.push_str(name);
            }
            JdsExpr::Index(target, idx) => {
                let tt = self.infer_type(target);
                let it = self.infer_type(idx);
                self.emit_expr(target, out)?;
                out.push(' ');
                self.emit_expr(idx, out)?;
                let getter = match tt.as_str() {
                    "bytes" if it == "u16" => "bytes_get_u16",
                    "bytes" => "bytes_get",
                    "array_u16" => "array_u16_get",
                    "array_u32" => "array_u32_get",
                    "array_u64" => "array_u64_get",
                    _ => "array_get",
                };
                out.push_str(&format!(" :{getter}"));
            }
            JdsExpr::Field(target, field) => {
                let tt = self.infer_type(target);
                self.emit_expr(target, out)?;
                if self.records.contains_key(&tt) {
                    out.push_str(&format!(" :{tt}_{field}"));
                } else if field == "first" || field == "second" {
                    out.push_str(&format!(" :record_{field}"));
                } else {
                    return Err(JudeccaError::new(
                        "E1001",
                        format!("JDS: unknown field access `{tt}.{field}` (please specify the variable type explicitly)"),
                        None,
                    ));
                }
            }
            JdsExpr::Method(target, method, args) => {
                let tt = self.infer_type(target);
                self.emit_expr(target, out)?;
                for a in args {
                    out.push(' ');
                    self.emit_expr(a, out)?;
                }
                let builtin = match (tt.as_str(), method.as_str()) {
                    ("bytes", "len") => "bytes_len".to_owned(),
                    ("bytes", "len_u16") => "bytes_len_u16".to_owned(),
                    ("bytes", "free") => "bytes_free".to_owned(),
                    ("bytes", "is_valid_utf8") => "utf8_valid".to_owned(),
                    ("bytes", "to_utf8") => "utf8_from_bytes".to_owned(),
                    ("bytes", "to_u16") => "u16_from_bytes".to_owned(),
                    ("bytes", "to_u32") => "u32_from_bytes".to_owned(),
                    ("bytes", "to_u64") => "u64_from_bytes".to_owned(),
                    ("utf8", "len") => "utf8_len".to_owned(),
                    ("utf8", "byte_len") => "utf8_byte_len".to_owned(),
                    ("utf8", "to_bytes") => "utf8_to_bytes".to_owned(),
                    ("utf8", "free") => "utf8_free".to_owned(),
                    ("array", "len") => "array_len".to_owned(),
                    ("array", "free") => "array_free".to_owned(),
                    ("array_u16", "len") => "array_u16_len".to_owned(),
                    ("array_u16", "free") => "array_u16_free".to_owned(),
                    ("array_u32", "len") => "array_u32_len".to_owned(),
                    ("array_u32", "free") => "array_u32_free".to_owned(),
                    ("array_u64", "len") => "array_u64_len".to_owned(),
                    ("array_u64", "free") => "array_u64_free".to_owned(),
                    ("result", "is_ok") => "result_is_ok".to_owned(),
                    ("result", "unwrap") => "result_unwrap".to_owned(),
                    ("result", "unwrap_or") => "result_unwrap_or".to_owned(),
                    ("result", "error") => "result_error".to_owned(),
                    ("u16", "to_word") => "u16_to_word".to_owned(),
                    ("u32", "to_word") => "u32_to_word".to_owned(),
                    ("u64", "to_word") => "u64_to_word".to_owned(),
                    ("u16", "to_bytes") => "u16_to_bytes".to_owned(),
                    ("u32", "to_bytes") => "u32_to_bytes".to_owned(),
                    ("u64", "to_bytes") => "u64_to_bytes".to_owned(),
                    ("record", "with_first") => "record_with_first".to_owned(),
                    ("record", "with_second") => "record_with_second".to_owned(),
                    (rec, m) if self.records.contains_key(rec) && m.starts_with("with_") => {
                        format!("{rec}_{m}")
                    }
                    (ty, m) => {
                        let key = format!("{ty}__{m}");
                        if self.fn_rets.contains_key(&key) {
                            key
                        } else {
                            m.to_owned()
                        }
                    }
                };
                out.push_str(&format!(" :{builtin}"));
            }
            JdsExpr::StructLit(name, provided) => {
                let order = self.records.get(name).cloned().ok_or_else(|| {
                    JudeccaError::new("E1001", format!("JDS: undeclared struct `{name}`"), None)
                })?;
                if provided.len() != order.len() {
                    return Err(JudeccaError::new(
                        "E1001",
                        format!("JDS: struct `{name}` field count mismatch"),
                        None,
                    ));
                }
                for field_name in &order {
                    let (_, val_expr) = provided
                        .iter()
                        .find(|(k, _)| k == field_name)
                        .ok_or_else(|| {
                            JudeccaError::new(
                                "E1001",
                                format!("JDS: struct `{name}` is missing field `{field_name}`"),
                                None,
                            )
                        })?;
                    self.emit_expr(val_expr, out)?;
                    out.push(' ');
                }
                out.push_str(&format!(":{name}_make"));
            }
            JdsExpr::Snapshot(blk) => {
                out.push_str("@{ ");
                self.emit_block(blk, out)?;
                out.push_str(" }");
            }
            JdsExpr::Match { scrutinee, arms } => {
                let scrut_ty = self.infer_type(scrutinee);
                let scrut_var = match scrutinee.as_ref() {
                    JdsExpr::Var(v) if !self.consts.contains_key(v) => v.clone(),
                    _ => {
                        let tmp = self.fresh_temp("m");
                        let mut s_code = String::new();
                        self.emit_expr(scrutinee, &mut s_code)?;
                        self.pre_stmts.push(format!("[{tmp}::{s_code}]; "));
                        self.vars.insert(tmp.clone(), scrut_ty.clone());
                        tmp
                    }
                };
                self.emit_match_chain(&scrut_var, &scrut_ty, arms, out)?;
            }
            JdsExpr::If { cond, then_blk, else_blk } => {
                self.emit_expr(cond, out)?;
                out.push_str(" ?{ ");
                self.emit_block(then_blk, out)?;
                out.push_str(" }:{ ");
                if let Some(eb) = else_blk {
                    self.emit_block(eb, out)?;
                }
                out.push_str(" }");
            }
        }
        Ok(())
    }

    fn emit_stmt(&mut self, stmt: &JdsStmt, out: &mut String) -> Result<(), JudeccaError> {
        let mut body_out = String::new();
        match stmt {
            JdsStmt::LetStructDestruct(st_name, bindings, expr) => {
                let tmp = self.fresh_temp("d");
                self.emit_expr(expr, &mut body_out)?;
                let val_code = std::mem::take(&mut body_out);
                body_out.push_str(&format!("[{tmp}::{val_code}]; "));
                for (fname, bind) in bindings {
                    if bind != "_" {
                        body_out.push_str(&format!("[{bind}::{tmp} :{st_name}_{fname}]; "));
                        self.vars.insert(bind.clone(), "word".to_owned());
                    }
                }
            }
            JdsStmt::LetTupleDestruct(a, b, expr) => {
                let tmp = self.fresh_temp("t");
                self.emit_expr(expr, &mut body_out)?;
                let val_code = std::mem::take(&mut body_out);
                body_out.push_str(&format!("[{tmp}::{val_code}]; "));
                if a != "_" {
                    body_out.push_str(&format!("[{a}::{tmp} :record_first]; "));
                    self.vars.insert(a.clone(), "word".to_owned());
                }
                if b != "_" {
                    body_out.push_str(&format!("[{b}::{tmp} :record_second]; "));
                    self.vars.insert(b.clone(), "word".to_owned());
                }
            }
            JdsStmt::Assert(cond) => {
                self.emit_expr(cond, &mut body_out)?;
                body_out.push_str(" ?{}:{ 1 0 / :drop; }; ");
            }
            JdsStmt::Let(name, ann_ty, expr) => {
                let ty = ann_ty
                    .as_deref()
                    .map(|t| self.resolve_type(t))
                    .unwrap_or_else(|| self.infer_type(expr));
                if name == "_" {
                    self.emit_expr_as(expr, &ty, &mut body_out)?;
                    body_out.push_str(" :drop; ");
                    self.flush_pre_stmts(out);
                    out.push_str(&body_out);
                    return Ok(());
                }
                body_out.push('[');
                body_out.push_str(name);
                body_out.push_str("::");
                self.emit_expr_as(expr, &ty, &mut body_out)?;
                body_out.push_str("]; ");
                self.vars.insert(name.clone(), ty);
            }
            JdsStmt::Assign(name, expr) => {
                let ty = self.vars.get(name).cloned().unwrap_or_else(|| "word".to_owned());
                self.emit_expr_as(expr, &ty, &mut body_out)?;
                body_out.push_str(" -> ");
                body_out.push_str(name);
                body_out.push_str("; ");
            }
            JdsStmt::CompoundAssign(name, op, rhs) => {
                let synthetic = JdsExpr::Binary(op, Box::new(JdsExpr::Var(name.clone())), Box::new(rhs.clone()));
                self.emit_expr(&synthetic, &mut body_out)?;
                body_out.push_str(" -> ");
                body_out.push_str(name);
                body_out.push_str("; ");
            }
            JdsStmt::IndexAssign(target, idx, val) => {
                let tt = self.infer_type(target);
                let it = self.infer_type(idx);
                let elem_ty = match tt.as_str() {
                    "array_u16" => "u16",
                    "array_u32" => "u32",
                    "array_u64" => "u64",
                    _ => "word",
                };
                self.emit_expr(target, &mut body_out)?;
                body_out.push(' ');
                self.emit_expr(idx, &mut body_out)?;
                body_out.push(' ');
                self.emit_expr_as(val, elem_ty, &mut body_out)?;
                let setter = match tt.as_str() {
                    "bytes" if it == "u16" => "bytes_set_u16",
                    "bytes" => "bytes_set",
                    "array_u16" => "array_u16_set",
                    "array_u32" => "array_u32_set",
                    "array_u64" => "array_u64_set",
                    _ => "array_set",
                };
                body_out.push_str(&format!(" :{setter}; "));
            }
            JdsStmt::Print(expr) => {
                let ty = self.infer_type(expr);
                self.emit_expr(expr, &mut body_out)?;
                if is_fixed_int(&ty) {
                    body_out.push_str(&format!(" :{ty}_to_word"));
                }
                body_out.push_str(" !; ");
            }
            JdsStmt::Repeat(count_expr, blk) => {
                let count = self.eval_const(count_expr).ok_or_else(|| {
                    JudeccaError::new("E1001", "JDS: repeat count must be a compile-time constant", None)
                })?;
                body_out.push_str(&format!("{count}#{{ "));
                self.emit_block(blk, &mut body_out)?;
                body_out.push_str(" }; ");
            }
            JdsStmt::For { var, start, end, inclusive, step, body } => {
                let s = self.eval_const(start).ok_or_else(|| {
                    JudeccaError::new("E1001", "JDS: for start value must be a constant", None)
                })?;
                let e = self.eval_const(end).ok_or_else(|| {
                    JudeccaError::new("E1001", "JDS: for end value must be a constant", None)
                })?;
                let st = if let Some(se) = step {
                    let v = self.eval_const(se).ok_or_else(|| {
                        JudeccaError::new("E1001", "JDS: for step must be a constant", None)
                    })?;
                    if v == 0 {
                        return Err(JudeccaError::new("E1001", "JDS: for step cannot be 0", None));
                    }
                    v
                } else {
                    1
                };
                let count = if *inclusive {
                    if e >= s { (e - s) / st + 1 } else { 0 }
                } else if e > s {
                    (e - s - 1) / st + 1
                } else {
                    0
                };
                let saved = self.vars.clone();
                self.vars.insert(var.clone(), "word".to_owned());
                body_out.push_str(&format!("[{var}::{s}]; {count}#{{ "));
                self.emit_block(body, &mut body_out)?;
                body_out.push_str(&format!(" {var} {st} + -> {var}; }}; "));
                self.vars = saved;
            }
            JdsStmt::While { cond, max_iters, body } => {
                let limit = self.eval_const(max_iters).ok_or_else(|| {
                    JudeccaError::new("E1001", "JDS: while max bound must be a constant", None)
                })?;
                let mut cond_out = String::new();
                self.emit_expr(cond, &mut cond_out)?;
                body_out.push_str(&format!("{limit}#{{ {cond_out} ?{{ "));
                self.emit_block(body, &mut body_out)?;
                body_out.push_str(" }:{} }; ");
            }
            JdsStmt::Return(expr) => {
                self.emit_expr(expr, &mut body_out)?;
                body_out.push_str("; ");
            }
            JdsStmt::Expr(expr) => {
                self.emit_expr(expr, &mut body_out)?;
                if matches!(expr, JdsExpr::Call(n, _) if gui_hostcall_spec(n).is_some()) {
                    body_out.push_str(" :drop; ");
                } else {
                    body_out.push_str("; ");
                }
            }
        }
        self.flush_pre_stmts(out);
        out.push_str(&body_out);
        Ok(())
    }

    fn emit_block(&mut self, blk: &JdsBlock, out: &mut String) -> Result<(), JudeccaError> {
        let saved_vars = self.vars.clone();
        let saved_pre = std::mem::take(&mut self.pre_stmts);
        for s in &blk.stmts {
            self.emit_stmt(s, out)?;
        }
        if let Some(tail) = &blk.tail {
            let mut tail_out = String::new();
            self.emit_expr(tail, &mut tail_out)?;
            self.flush_pre_stmts(out);
            out.push_str(&tail_out);
        }
        self.pre_stmts = saved_pre;
        self.vars = saved_vars;
        Ok(())
    }
}

fn gui_hostcall_spec(name: &str) -> Option<(u8, u8)> {
    match name {
        "gui_open" => Some((1, 2)),
        "gui_clear" => Some((2, 1)),
        "gui_rect" => Some((3, 5)),
        "gui_pixel" => Some((4, 3)),
        "gui_num" => Some((5, 4)),
        "gui_present" => Some((6, 0)),
        "gui_key" => Some((7, 1)),
        "gui_sleep" => Some((8, 1)),
        "gui_close" => Some((9, 0)),
        _ => None,
    }
}

fn is_fixed_int(ty: &str) -> bool {
    matches!(ty, "u16" | "u32" | "u64")
}

fn is_cmp_suffix(s: &str) -> bool {
    matches!(s, "eq" | "ne" | "lt" | "le" | "gt" | "ge")
}

fn fixed_op_suffix(op: &str) -> &'static str {
    match op {
        "+" => "add",
        "-" => "sub",
        "*" => "mul",
        "/" => "div",
        "%" => "rem",
        "^" => "xor",
        "&" => "and",
        "|" => "or",
        "<<" => "shl",
        ">>" => "shr",
        "=" => "eq",
        "!=" => "ne",
        "<" => "lt",
        "<=" => "le",
        ">" => "gt",
        ">=" => "ge",
        _ => "add",
    }
}

pub fn lower_jds_to_jud(source: &str) -> Result<String, JudeccaError> {
    let toks = lex_jds(source)?;
    let mut parser = JdsParser {
        toks,
        pos: 0,
        known_structs: Vec::new(),
    };
    let prog = parser.parse_program()?;

    let mut ctx = LowerCtx {
        type_aliases: HashMap::new(),
        consts: HashMap::new(),
        enum_vals: HashMap::new(),
        records: HashMap::new(),
        fn_rets: HashMap::new(),
        vars: HashMap::new(),
        temp_seq: 0,
        pre_stmts: Vec::new(),
    };

    for (alias, target) in &prog.type_aliases {
        ctx.type_aliases.insert(alias.clone(), target.clone());
    }
    for (name, expr) in &prog.consts {
        let v = ctx.eval_const(expr).ok_or_else(|| {
            JudeccaError::new(
                "E1001",
                format!("JDS: const `{name}` must be a compile-time integer constant expression"),
                None,
            )
        })?;
        ctx.consts.insert(name.clone(), v);
    }
    for en in &prog.enums {
        let mut next_val = 0u64;
        for (vname, explicit) in &en.variants {
            let v = if let Some(e) = explicit {
                ctx.eval_const(e).ok_or_else(|| {
                    JudeccaError::new(
                        "E1001",
                        format!("JDS: enum `{}::{vname}` value must be a constant expression", en.name),
                        None,
                    )
                })?
            } else {
                next_val
            };
            ctx.enum_vals.insert((en.name.clone(), vname.clone()), v);
            next_val = v.wrapping_add(1);
        }
    }
    for st in &prog.structs {
        ctx.records.insert(
            st.name.clone(),
            st.fields.iter().map(|(f, _)| f.clone()).collect(),
        );
    }
    for f in &prog.fns {
        let r = ctx.resolve_type(&f.ret_ty);
        ctx.fn_rets.insert(f.name.clone(), r);
    }

    let mut out = format!("%{};\n\n", prog.word_width);

    for module in &prog.imports {
        out.push_str(&format!("import {module};\n"));
    }
    if !prog.imports.is_empty() {
        out.push('\n');
    }

    for st in &prog.structs {
        out.push_str(&format!("record {} {{ ", st.name));
        for (fname, fty) in &st.fields {
            let rty = ctx.resolve_type(fty);
            out.push_str(&format!("{fname}: {rty}; "));
        }
        out.push_str("};\n");
    }
    if !prog.structs.is_empty() {
        out.push('\n');
    }

    for f in &prog.fns {
        let saved = ctx.vars.clone();
        ctx.vars.clear();
        ctx.pre_stmts.clear();
        out.push(':');
        out.push_str(&f.name);
        out.push('<');
        for (idx, (pn, pt)) in f.params.iter().enumerate() {
            if idx > 0 {
                out.push(' ');
            }
            let rpt = ctx.resolve_type(pt);
            out.push_str(pn);
            out.push(':');
            out.push_str(&rpt);
            ctx.vars.insert(pn.clone(), rpt);
        }
        let rret = ctx.resolve_type(&f.ret_ty);
        out.push_str("> -> ");
        out.push_str(&rret);
        if f.dynamic {
            out.push_str(" [dynamic]");
        }
        out.push_str(" {\n    ");
        ctx.emit_block(&f.body, &mut out)?;
        out.push_str("\n};\n\n");
        ctx.vars = saved;
    }

    for s in &prog.top {
        ctx.emit_stmt(s, &mut out)?;
        out.push('\n');
    }
    Ok(out)
}

// ============================================================================
// PART 2: Triple-Hell Inferno Syntax (`.j9` 2D Boustrophedon Maze + Runes + Zero-Width)
// ============================================================================

/// 16 arcane glyphs representing nibbles 0x0..0xF (zero ASCII letters, zero digits!)
const J9_RUNES: [char; 16] = [
    '◈', '◇', '❖', '⟐', '⊕', '⊖', '⊗', '⊘',
    '⊻', '⊼', '⊽', '⟠', '⟣', '⟤', '⟪', '⟫',
];

fn nibble_to_rune(n: u8) -> char {
    J9_RUNES[(n & 0x0F) as usize]
}

fn rune_to_nibble(c: char) -> Option<u8> {
    J9_RUNES.iter().position(|&r| r == c).map(|i| i as u8)
}

/// Deterministic position-dependent keystream so identical bytes in `.jud` never produce repeating runes.
fn j9_mask(pos: usize) -> u8 {
    let mut x = (pos as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0x6A09_E667_F3BC_C908;
    x ^= x >> 30;
    x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94D0_49BB_1331_11EB);
    (x ^ (x >> 31)) as u8
}

/// Encode `.jud` into a 2D Boustrophedon Maze (`.j9`):
/// - Even data rows flow LEFT -> RIGHT (`>` ... `v`)
/// - Odd data rows flow RIGHT -> LEFT (`v` ... `<`)
/// - Each data byte is masked with position-dependent splitmix64 and rendered as 2 arcane runes
/// - Unused tail cells are filled with decoy runes, terminated by `◆`
pub fn encode_jud_to_j9_maze(jud: &str) -> String {
    let raw = jud.as_bytes();
    let mut runes: Vec<char> = Vec::with_capacity(raw.len() * 2);
    for (idx, &b) in raw.iter().enumerate() {
        let m = b ^ j9_mask(idx);
        runes.push(nibble_to_rune(m >> 4));
        runes.push(nibble_to_rune(m & 0x0F));
    }

    const COLS: usize = 36; // payload cells per row (between left/right arrow rails)
    let mut rows: Vec<Vec<char>> = Vec::new();
    let mut cursor = 0usize;
    let mut row_idx = 0usize;

    while cursor < runes.len() {
        let left_to_right = row_idx % 2 == 0;
        let remain = runes.len() - cursor;
        let take = remain.min(COLS);
        let is_last = cursor + take >= runes.len();
        let mut row = vec!['·'; COLS + 2];

        if left_to_right {
            row[0] = '→';
            for c in 0..take {
                row[1 + c] = runes[cursor + c];
            }
            if is_last {
                if take < COLS {
                    row[1 + take] = '◆';
                    for c in (take + 1)..COLS {
                        row[1 + c] = nibble_to_rune(j9_mask(cursor + c + 777));
                    }
                    row[COLS + 1] = '│';
                } else {
                    row[COLS + 1] = '◆';
                }
            } else {
                row[COLS + 1] = '↓';
            }
        } else {
            row[COLS + 1] = '←';
            for c in 0..take {
                row[COLS - c] = runes[cursor + c];
            }
            if is_last {
                if take < COLS {
                    row[COLS - take] = '◆';
                    for c in (take + 1)..COLS {
                        row[COLS - c] = nibble_to_rune(j9_mask(cursor + c + 999));
                    }
                    row[0] = '│';
                } else {
                    row[0] = '◆';
                }
            } else {
                row[0] = '↓';
            }
        }
        rows.push(row);
        cursor += take;
        row_idx += 1;
    }

    let mut out = String::new();
    out.push_str(J9_MAZE_HEADER);
    out.push_str(" [2D-BOUSTROPHEDON-RUNE-MAZE]\n");
    out.push('┌');
    for _ in 0..(COLS + 2) {
        out.push('─');
    }
    out.push_str("┐\n");
    for r in &rows {
        out.push('│');
        for &ch in r {
            out.push(ch);
        }
        out.push_str("│\n");
    }
    out.push('└');
    for _ in 0..(COLS + 2) {
        out.push('─');
    }
    out.push_str("┘\n");
    out
}

/// Walk the 2D Boustrophedon Maze starting at `(0, 0)` inside the box border,
/// following `>`, `<`, `v`, `^` arrows until `◆`, and decode back to `.jud`.
pub fn decode_j9_maze_to_jud(maze: &str) -> Result<String, JudeccaError> {
    let mut grid: Vec<Vec<char>> = Vec::new();
    for line in maze.lines() {
        let chars: Vec<char> = line.chars().collect();
        if chars.len() >= 3 && chars[0] == '│' && chars[chars.len() - 1] == '│' {
            grid.push(chars[1..chars.len() - 1].to_vec());
        }
    }
    if grid.is_empty() {
        return Err(JudeccaError::new("E1001", "J9 maze grid not found", None));
    }
    let h = grid.len() as isize;
    let w = grid[0].len() as isize;
    let (mut r, mut c): (isize, isize) = (0, 0);
    let (mut dr, mut dc): (isize, isize) = (0, 1);
    let mut nibbles: Vec<u8> = Vec::new();
    let max_steps = (h * w * 2) as usize + 16;

    for _ in 0..max_steps {
        if r < 0 || r >= h || c < 0 || c >= w {
            return Err(JudeccaError::new("E1001", "J9 maze traversal went out of grid bounds", None));
        }
        let ch = grid[r as usize][c as usize];
        match ch {
            '◆' => break,
            '>' | '→' => {
                dr = 0;
                dc = 1;
            }
            '<' | '←' => {
                dr = 0;
                dc = -1;
            }
            'v' | '↓' => {
                dr = 1;
                dc = 0;
            }
            '^' | '↑' => {
                dr = -1;
                dc = 0;
            }
            other => {
                if let Some(nib) = rune_to_nibble(other) {
                    nibbles.push(nib);
                }
            }
        }
        r += dr;
        c += dc;
    }

    if nibbles.len() % 2 != 0 {
        return Err(JudeccaError::new("E1001", "J9 maze rune length is invalid", None));
    }
    let mut bytes = Vec::with_capacity(nibbles.len() / 2);
    for (idx, chunk) in nibbles.chunks_exact(2).enumerate() {
        let m = (chunk[0] << 4) | chunk[1];
        bytes.push(m ^ j9_mask(idx));
    }
    String::from_utf8(bytes)
        .map_err(|_| JudeccaError::new("E1001", "J9 maze decoded output is not valid UTF-8", None))
}

/// Hide a `.j9` maze inside invisible Zero-Width Unicode characters disguised as benign comments.
pub fn encode_j9_maze_to_stealth(maze: &str) -> String {
    let raw = maze.as_bytes();
    let mut zw = String::with_capacity(raw.len() * 4);
    for &b in raw {
        zw.push(ZW_CHARS[((b >> 6) & 3) as usize]);
        zw.push(ZW_CHARS[((b >> 4) & 3) as usize]);
        zw.push(ZW_CHARS[((b >> 2) & 3) as usize]);
        zw.push(ZW_CHARS[(b & 3) as usize]);
    }
    let cover = [
        "// Project configuration file (auto-generated)",
        "// Environment initialization complete - do not modify",
        "// Version: 1.0.0",
        "// Status: OK",
    ];
    let chunk_chars = (zw.chars().count() / cover.len()).max(1);
    let zw_vec: Vec<char> = zw.chars().collect();
    let mut out = String::new();
    for (idx, line) in cover.iter().enumerate() {
        out.push_str(line);
        let start = idx * chunk_chars;
        let end = if idx + 1 == cover.len() {
            zw_vec.len()
        } else {
            ((idx + 1) * chunk_chars).min(zw_vec.len())
        };
        if start < zw_vec.len() {
            for &ch in &zw_vec[start..end] {
                out.push(ch);
            }
        }
        out.push('\n');
    }
    out
}

pub fn decode_j9_stealth_to_maze(source: &str) -> Result<String, JudeccaError> {
    let mut crumbs: Vec<u8> = Vec::new();
    for ch in source.chars() {
        if let Some(pos) = ZW_CHARS.iter().position(|&z| z == ch) {
            crumbs.push(pos as u8);
        }
    }
    if crumbs.len() < 4 || crumbs.len() % 4 != 0 {
        return Err(JudeccaError::new("E1001", "J9 ghost code stream is corrupted", None));
    }
    let mut bytes = Vec::with_capacity(crumbs.len() / 4);
    for chunk in crumbs.chunks_exact(4) {
        bytes.push((chunk[0] << 6) | (chunk[1] << 4) | (chunk[2] << 2) | chunk[3]);
    }
    String::from_utf8(bytes)
        .map_err(|_| JudeccaError::new("E1001", "J9 ghost code decoding failed", None))
}


// ============================================================================
// PART 3: AI-Only Canonical S-Expression Syntax (`.jai`)
// ============================================================================

#[derive(Clone, Debug)]
enum SExpr {
    Atom(String),
    Num(u64),
    Str(Vec<u8>),
    List(Vec<SExpr>),
}

fn parse_sexprs(src: &str) -> Result<Vec<SExpr>, JudeccaError> {
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut line = 1usize;

    fn skip_ws(bytes: &[u8], i: &mut usize, line: &mut usize) {
        while *i < bytes.len() {
            let b = bytes[*i];
            if b == b'\n' {
                *line += 1;
                *i += 1;
            } else if b.is_ascii_whitespace() {
                *i += 1;
            } else if b == b';' || (b == b'/' && *i + 1 < bytes.len() && bytes[*i + 1] == b'/') {
                while *i < bytes.len() && bytes[*i] != b'\n' {
                    *i += 1;
                }
            } else {
                break;
            }
        }
    }

    fn parse_one(bytes: &[u8], i: &mut usize, line: &mut usize) -> Result<SExpr, JudeccaError> {
        skip_ws(bytes, i, line);
        if *i >= bytes.len() {
            return Err(JudeccaError::new("E1001", format!("JAI line {}: unexpected EOF", *line), None));
        }
        let b = bytes[*i];
        if b == b'(' {
            *i += 1;
            let mut items = Vec::new();
            loop {
                skip_ws(bytes, i, line);
                if *i >= bytes.len() {
                    return Err(JudeccaError::new("E1001", format!("JAI line {}: unclosed '('", *line), None));
                }
                if bytes[*i] == b')' {
                    *i += 1;
                    return Ok(SExpr::List(items));
                }
                items.push(parse_one(bytes, i, line)?);
            }
        }
        if b == b'"' {
            *i += 1;
            let raw = lex_string_bytes(bytes, i, line)?;
            return Ok(SExpr::Str(raw));
        }
        let start = *i;
        while *i < bytes.len() {
            let c = bytes[*i];
            if c.is_ascii_whitespace() || c == b'(' || c == b')' || c == b';' {
                break;
            }
            *i += 1;
        }
        let tok = std::str::from_utf8(&bytes[start..*i]).map_err(|_| {
            JudeccaError::new("E1001", format!("JAI line {}: UTF-8 error", *line), None)
        })?;
        if let Some(hex) = tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X")) {
            let clean: String = hex.chars().filter(|&c| c != '_').collect();
            if let Ok(v) = u64::from_str_radix(&clean, 16) {
                return Ok(SExpr::Num(v));
            }
        } else if tok.bytes().all(|c| c.is_ascii_digit() || c == b'_') && !tok.is_empty() {
            let clean: String = tok.chars().filter(|&c| c != '_').collect();
            if let Ok(v) = clean.parse::<u64>() {
                return Ok(SExpr::Num(v));
            }
        }
        Ok(SExpr::Atom(tok.to_owned()))
    }

    let mut forms = Vec::new();
    loop {
        skip_ws(bytes, &mut i, &mut line);
        if i >= bytes.len() {
            break;
        }
        forms.push(parse_one(bytes, &mut i, &mut line)?);
    }
    Ok(forms)
}

struct JaiLowerCtx {
    consts: HashMap<String, u64>,
    temp_seq: usize,
    pre_stmts: Vec<String>,
}

impl JaiLowerCtx {
    fn fresh(&mut self, p: &str) -> String {
        let id = self.temp_seq;
        self.temp_seq += 1;
        format!("__jai_{p}{id}")
    }
    fn flush(&mut self, out: &mut String) {
        for s in self.pre_stmts.drain(..) {
            out.push_str(&s);
        }
    }
    fn expect_atom<'a>(e: &'a SExpr, msg: &str) -> Result<&'a str, JudeccaError> {
        match e {
            SExpr::Atom(s) => Ok(s.as_str()),
            _ => Err(JudeccaError::new("E1001", format!("JAI: {msg}"), None)),
        }
    }
    fn expect_num(&self, e: &SExpr, msg: &str) -> Result<u64, JudeccaError> {
        match e {
            SExpr::Num(n) => Ok(*n),
            SExpr::Atom(s) => self.consts.get(s).copied().ok_or_else(|| {
                JudeccaError::new("E1001", format!("JAI: {msg} (unknown constant {s})"), None)
            }),
            _ => Err(JudeccaError::new("E1001", format!("JAI: {msg}"), None)),
        }
    }

    fn emit_expr(&mut self, expr: &SExpr, out: &mut String) -> Result<(), JudeccaError> {
        match expr {
            SExpr::Num(n) => out.push_str(&format!("{n}")),
            SExpr::Atom(a) => {
                if let Some(&v) = self.consts.get(a) {
                    out.push_str(&format!("{v}"));
                } else {
                    out.push_str(a);
                }
            }
            SExpr::Str(raw) => {
                let tmp = self.alloc_bytes(raw)?;
                out.push_str(&tmp);
            }
            SExpr::List(items) if !items.is_empty() => {
                let head = Self::expect_atom(&items[0], "expected operator or keyword")?;
                match head {
                    "+" | "-" | "*" | "/" | "%" | "^" | "&" | "|" | "<<" | ">>"
                    | "!=" | "<" | "<=" | ">" | ">=" => {
                        if items.len() != 3 {
                            return Err(JudeccaError::new("E1001", format!("JAI: expected ({head} a b) form"), None));
                        }
                        self.emit_expr(&items[1], out)?;
                        out.push(' ');
                        self.emit_expr(&items[2], out)?;
                        out.push(' ');
                        out.push_str(head);
                    }
                    "==" | "=" => {
                        if items.len() != 3 {
                            return Err(JudeccaError::new("E1001", "JAI: expected (== a b) form", None));
                        }
                        self.emit_expr(&items[1], out)?;
                        out.push(' ');
                        self.emit_expr(&items[2], out)?;
                        out.push_str(" =");
                    }
                    "and" | "or" => {
                        self.emit_expr(&items[1], out)?;
                        out.push(' ');
                        self.emit_expr(&items[2], out)?;
                        out.push_str(&format!(" :{head}"));
                    }
                    "state" if items.len() == 1 => {
                        out.push_str(":state");
                    }
                    "~" | "~1" | "~2" | "~3" => {
                        if items.len() != 3 {
                            return Err(JudeccaError::new("E1001", format!("JAI: expected ({head} a b) form"), None));
                        }
                        self.emit_expr(&items[1], out)?;
                        out.push(' ');
                        self.emit_expr(&items[2], out)?;
                        out.push(' ');
                        out.push_str(head);
                    }
                    "not" => {
                        self.emit_expr(&items[1], out)?;
                        out.push_str(" :not");
                    }
                    "ok" if items.len() == 2 => {
                        self.emit_expr(&items[1], out)?;
                        out.push_str(" :result_ok");
                    }
                    "err" if items.len() == 2 => {
                        self.emit_expr(&items[1], out)?;
                        out.push_str(" :result_err");
                    }
                    "array" | "array_u16" | "array_u32" | "array_u64" => {
                        let (new_op, set_op) = match head {
                            "array_u16" => ("array_u16_new", "array_u16_set"),
                            "array_u32" => ("array_u32_new", "array_u32_set"),
                            "array_u64" => ("array_u64_new", "array_u64_set"),
                            _ => ("array_new", "array_set"),
                        };
                        let tmp = self.fresh("a");
                        let elems = &items[1..];
                        let mut init = format!("[{tmp}::{} :{new_op}]; ", elems.len());
                        for (idx, el) in elems.iter().enumerate() {
                            let mut es = String::new();
                            self.emit_expr(el, &mut es)?;
                            init.push_str(&format!("{tmp} {idx} {es} :{set_op}; "));
                        }
                        self.pre_stmts.push(init);
                        out.push_str(&tmp);
                    }
                    "match" => {
                        if items.len() < 3 {
                            return Err(JudeccaError::new("E1001", "JAI: expected (match expr (case ...) ...)", None));
                        }
                        let tmp = self.fresh("m");
                        let mut sc = String::new();
                        self.emit_expr(&items[1], &mut sc)?;
                        self.pre_stmts.push(format!("[{tmp}::{sc}]; "));
                        self.emit_jai_match(&tmp, &items[2..], out)?;
                    }
                    "u16" | "u32" | "u64" if items.len() == 2 => {
                        if let Ok(v) = self.expect_num(&items[1], "") {
                            LowerCtx::emit_fixed_const(head, v, out);
                        } else {
                            self.emit_expr(&items[1], out)?;
                            out.push_str(&format!(" :{head}_from_word"));
                        }
                    }
                    "bytes" if items.len() == 2 => {
                        if let SExpr::Str(raw) = &items[1] {
                            let tmp = self.alloc_bytes(raw)?;
                            out.push_str(&tmp);
                        } else {
                            self.emit_expr(&items[1], out)?;
                            out.push_str(" :bytes_new");
                        }
                    }
                    "utf8" if items.len() == 2 => {
                        if let SExpr::Str(raw) = &items[1] {
                            let btmp = self.alloc_bytes(raw)?;
                            let stmp = self.fresh("s");
                            self.pre_stmts.push(format!("[{stmp}::{btmp} :utf8_from_bytes]; {btmp} :bytes_free; "));
                            out.push_str(&stmp);
                        } else {
                            self.emit_expr(&items[1], out)?;
                            out.push_str(" :utf8_from_bytes");
                        }
                    }
                    "if" => {
                        if items.len() < 3 {
                            return Err(JudeccaError::new("E1001", "JAI: expected (if cond then [else])", None));
                        }
                        self.emit_expr(&items[1], out)?;
                        out.push_str(" ?{ ");
                        self.emit_branch_body(&items[2], out)?;
                        out.push_str(" }:{ ");
                        if items.len() >= 4 {
                            self.emit_branch_body(&items[3], out)?;
                        }
                        out.push_str(" }");
                    }
                    "snapshot" => {
                        out.push_str("@{ ");
                        self.emit_body(&items[1..], out)?;
                        out.push_str(" }");
                    }
                    "call" => {
                        let fname = Self::expect_atom(&items[1], "expected call function name")?;
                        for a in &items[2..] {
                            self.emit_expr(a, out)?;
                            out.push(' ');
                        }
                        out.push(':');
                        out.push_str(fname);
                    }
                    other => {
                        let fname = other.strip_prefix(':').unwrap_or(other);
                        for a in &items[1..] {
                            self.emit_expr(a, out)?;
                            out.push(' ');
                        }
                        out.push(':');
                        out.push_str(fname);
                    }
                }
            }
            _ => return Err(JudeccaError::new("E1001", "JAI: empty list expression", None)),
        }
        Ok(())
    }

    fn alloc_bytes(&mut self, raw: &[u8]) -> Result<String, JudeccaError> {
        let tmp = self.fresh("b");
        let mut init = format!("[{tmp}::{} :bytes_new]; ", raw.len());
        for (idx, &b) in raw.iter().enumerate() {
            init.push_str(&format!("{tmp} {idx} {b} :bytes_set; "));
        }
        self.pre_stmts.push(init);
        Ok(tmp)
    }

    fn emit_jai_match(&mut self, tmp: &str, arms: &[SExpr], out: &mut String) -> Result<(), JudeccaError> {
        if arms.is_empty() {
            return Ok(());
        }
        let arm = match &arms[0] {
            SExpr::List(v) if !v.is_empty() => v,
            _ => return Err(JudeccaError::new("E1001", "JAI: match arm must be a list", None)),
        };
        let rest = &arms[1..];
        let tag = Self::expect_atom(&arm[0], "expected match arm tag")?;
        match tag {
            "default" | "_" => self.emit_body(&arm[1..], out),
            "ok" => {
                let bind = Self::expect_atom(&arm[1], "expected ok binding name")?;
                out.push_str(&format!("{tmp} :result_is_ok ?{{ "));
                if bind != "_" {
                    out.push_str(&format!("[{bind}::{tmp} :result_unwrap]; "));
                }
                self.emit_body(&arm[2..], out)?;
                out.push_str(" }:{ ");
                self.emit_jai_match(tmp, rest, out)?;
                out.push_str(" }");
                Ok(())
            }
            "err" => {
                let bind = Self::expect_atom(&arm[1], "expected err binding name")?;
                if rest.is_empty() {
                    if bind != "_" {
                        out.push_str(&format!("[{bind}::{tmp} :result_error]; "));
                    }
                    self.emit_body(&arm[2..], out)
                } else {
                    out.push_str(&format!("{tmp} :result_is_ok :not ?{{ "));
                    if bind != "_" {
                        out.push_str(&format!("[{bind}::{tmp} :result_error]; "));
                    }
                    self.emit_body(&arm[2..], out)?;
                    out.push_str(" }:{ ");
                    self.emit_jai_match(tmp, rest, out)?;
                    out.push_str(" }");
                    Ok(())
                }
            }
            "case" => {
                out.push_str(&format!("{tmp} "));
                self.emit_expr(&arm[1], out)?;
                out.push_str(" = ?{ ");
                self.emit_body(&arm[2..], out)?;
                out.push_str(" }:{ ");
                self.emit_jai_match(tmp, rest, out)?;
                out.push_str(" }");
                Ok(())
            }
            other => Err(JudeccaError::new("E1001", format!("JAI: unknown match arm `{other}`"), None)),
        }
    }

    fn emit_branch_body(&mut self, node: &SExpr, out: &mut String) -> Result<(), JudeccaError> {
        if let SExpr::List(items) = node {
            if let Some(SExpr::Atom(h)) = items.first() {
                if h == "then" || h == "else" || h == "do" {
                    return self.emit_body(&items[1..], out);
                }
            }
        }
        let saved_pre = std::mem::take(&mut self.pre_stmts);
        let mut eout = String::new();
        self.emit_expr(node, &mut eout)?;
        self.flush(out);
        out.push_str(&eout);
        self.pre_stmts = saved_pre;
        Ok(())
    }

    fn emit_stmt(&mut self, node: &SExpr, out: &mut String) -> Result<(), JudeccaError> {
        let mut bout = String::new();
        if let SExpr::List(items) = node {
            if let Some(SExpr::Atom(head)) = items.first() {
                match head.as_str() {
                    "let" => {
                        let name = Self::expect_atom(&items[1], "expected let variable name")?;
                        bout.push_str(&format!("[{name}::"));
                        self.emit_expr(&items[2], &mut bout)?;
                        bout.push_str("]; ");
                        self.flush(out);
                        out.push_str(&bout);
                        return Ok(());
                    }
                    "set" => {
                        let name = Self::expect_atom(&items[1], "expected set variable name")?;
                        self.emit_expr(&items[2], &mut bout)?;
                        bout.push_str(&format!(" -> {name}; "));
                        self.flush(out);
                        out.push_str(&bout);
                        return Ok(());
                    }
                    "assert" => {
                        self.emit_expr(&items[1], &mut bout)?;
                        bout.push_str(" ?{}:{ 1 0 / :drop; }; ");
                        self.flush(out);
                        out.push_str(&bout);
                        return Ok(());
                    }
                    "drop" => {
                        self.emit_expr(&items[1], &mut bout)?;
                        bout.push_str(" :drop; ");
                        self.flush(out);
                        out.push_str(&bout);
                        return Ok(());
                    }
                    "print" => {
                        self.emit_expr(&items[1], &mut bout)?;
                        bout.push_str(" !; ");
                        self.flush(out);
                        out.push_str(&bout);
                        return Ok(());
                    }
                    "while" => {
                        // (while cond max N body...)
                        let limit = self.expect_num(&items[3], "expected while max constant")?;
                        let mut cond_s = String::new();
                        self.emit_expr(&items[1], &mut cond_s)?;
                        bout.push_str(&format!("{limit}#{{ {cond_s} ?{{ "));
                        self.emit_body(&items[4..], &mut bout)?;
                        bout.push_str(" }:{} }; ");
                        self.flush(out);
                        out.push_str(&bout);
                        return Ok(());
                    }
                    "repeat" => {
                        let n = self.expect_num(&items[1], "expected repeat constant count")?;
                        bout.push_str(&format!("{n}#{{ "));
                        self.emit_body(&items[2..], &mut bout)?;
                        bout.push_str(" }; ");
                        self.flush(out);
                        out.push_str(&bout);
                        return Ok(());
                    }
                    "for" => {
                        let var = Self::expect_atom(&items[1], "expected for variable")?;
                        let s = self.expect_num(&items[2], "expected for start constant")?;
                        let e = self.expect_num(&items[3], "expected for end constant")?;
                        let cnt = e.saturating_sub(s);
                        bout.push_str(&format!("[{var}::{s}]; {cnt}#{{ "));
                        self.emit_body(&items[4..], &mut bout)?;
                        bout.push_str(&format!(" {var} 1 + -> {var}; }}; "));
                        self.flush(out);
                        out.push_str(&bout);
                        return Ok(());
                    }
                    "return" => {
                        self.emit_expr(&items[1], &mut bout)?;
                        bout.push_str("; ");
                        self.flush(out);
                        out.push_str(&bout);
                        return Ok(());
                    }
                    _ => {}
                }
            }
        }
        self.emit_expr(node, &mut bout)?;
        bout.push_str("; ");
        self.flush(out);
        out.push_str(&bout);
        Ok(())
    }

    fn emit_body(&mut self, items: &[SExpr], out: &mut String) -> Result<(), JudeccaError> {
        let saved_pre = std::mem::take(&mut self.pre_stmts);
        for (idx, item) in items.iter().enumerate() {
            let is_last = idx + 1 == items.len();
            let is_stmt_form = matches!(
                item,
                SExpr::List(v) if matches!(
                    v.first(),
                    Some(SExpr::Atom(h)) if matches!(h.as_str(), "let" | "set" | "print" | "assert" | "drop" | "repeat" | "for" | "while" | "return")
                )
            );
            if is_last && !is_stmt_form {
                let mut tout = String::new();
                self.emit_expr(item, &mut tout)?;
                self.flush(out);
                out.push_str(&tout);
            } else {
                self.emit_stmt(item, out)?;
            }
        }
        self.pre_stmts = saved_pre;
        Ok(())
    }
}

pub fn lower_jai_to_jud(source: &str) -> Result<String, JudeccaError> {
    let forms = parse_sexprs(source)?;
    if forms.len() != 1 {
        return Err(JudeccaError::new("E1001", "JAI: expected a single top-level (judecca-ai ...) block", None));
    }
    let root = match &forms[0] {
        SExpr::List(v) if matches!(v.first(), Some(SExpr::Atom(h)) if h == "judecca-ai") => v,
        _ => return Err(JudeccaError::new("E1001", "JAI: must start with (judecca-ai v1 ...)", None)),
    };

    let mut ctx = JaiLowerCtx {
        consts: HashMap::new(),
        temp_seq: 0,
        pre_stmts: Vec::new(),
    };
    let mut out = String::from("%u8;\n\n");

    for item in &root[1..] {
        if let SExpr::Atom(a) = item {
            if a == "v1" {
                continue;
            }
        }
        let list = match item {
            SExpr::List(v) if !v.is_empty() => v,
            _ => continue,
        };
        let head = JaiLowerCtx::expect_atom(&list[0], "expected top-level item name")?;
        match head {
            "word" => {}
            "jud-raw" => {
                if let Some(SExpr::Str(raw)) = list.get(1) {
                    return String::from_utf8(raw.clone())
                        .map_err(|_| JudeccaError::new("E1001", "JAI: jud-raw UTF-8 error", None));
                }
            }
            "import" => {
                let m = JaiLowerCtx::expect_atom(&list[1], "expected import name")?;
                out.push_str(&format!("import {m};\n"));
            }
            "enum" => {
                let ename = JaiLowerCtx::expect_atom(&list[1], "expected enum name")?;
                let mut next_v = 0u64;
                for vitem in &list[2..] {
                    match vitem {
                        SExpr::Atom(vn) => {
                            ctx.consts.insert(format!("{ename}::{vn}"), next_v);
                            ctx.consts.insert(format!("{ename}_{vn}"), next_v);
                            next_v += 1;
                        }
                        SExpr::List(pair) if pair.len() >= 2 => {
                            let vn = JaiLowerCtx::expect_atom(&pair[0], "enum variant name")?;
                            let val = ctx.expect_num(&pair[1], "enum variant value")?;
                            ctx.consts.insert(format!("{ename}::{vn}"), val);
                            ctx.consts.insert(format!("{ename}_{vn}"), val);
                            next_v = val + 1;
                        }
                        _ => {}
                    }
                }
            }
            "const" => {
                let k = JaiLowerCtx::expect_atom(&list[1], "expected const name")?;
                let v = ctx.expect_num(&list[2], "expected const value")?;
                ctx.consts.insert(k.to_owned(), v);
            }
            "record" | "struct" => {
                let name = JaiLowerCtx::expect_atom(&list[1], "expected record name")?;
                out.push_str(&format!("record {name} {{ "));
                for f in &list[2..] {
                    if let SExpr::List(fv) = f {
                        let fnm = JaiLowerCtx::expect_atom(&fv[0], "field name")?;
                        let fty = JaiLowerCtx::expect_atom(&fv[1], "field type")?;
                        out.push_str(&format!("{fnm}: {fty}; "));
                    }
                }
                out.push_str("};\n");
            }
            "fn" => {
                let fname = JaiLowerCtx::expect_atom(&list[1], "expected fn name")?;
                let params = match &list[2] {
                    SExpr::List(pv) => pv,
                    _ => return Err(JudeccaError::new("E1001", "JAI: expected fn parameter list", None)),
                };
                // Support `(fn name ((a word)) -> word [(meta ...)] body...)`
                let mut cursor = 3usize;
                let mut ret_ty = "void";
                if matches!(list.get(cursor), Some(SExpr::Atom(a)) if a == "->") {
                    ret_ty = JaiLowerCtx::expect_atom(&list[cursor + 1], "expected return type")?;
                    cursor += 2;
                }
                let mut is_dynamic = false;
                if let Some(SExpr::List(mv)) = list.get(cursor) {
                    if matches!(mv.first(), Some(SExpr::Atom(h)) if h == "meta") {
                        for m in &mv[1..] {
                            if let SExpr::List(pair) = m {
                                if matches!(pair.first(), Some(SExpr::Atom(k)) if k == "dynamic")
                                    && matches!(pair.get(1), Some(SExpr::Atom(v)) if v == "true")
                                {
                                    is_dynamic = true;
                                }
                            }
                        }
                        cursor += 1;
                    }
                }
                out.push_str(&format!(":{fname}<"));
                for (pi, p) in params.iter().enumerate() {
                    if pi > 0 {
                        out.push(' ');
                    }
                    if let SExpr::List(pv) = p {
                        let pn = JaiLowerCtx::expect_atom(&pv[0], "parameter name")?;
                        let pt = JaiLowerCtx::expect_atom(&pv[1], "parameter type")?;
                        out.push_str(&format!("{pn}:{pt}"));
                    }
                }
                out.push_str(&format!("> -> {ret_ty}"));
                if is_dynamic {
                    out.push_str(" [dynamic]");
                }
                out.push_str(" {\n    ");
                ctx.emit_body(&list[cursor..], &mut out)?;
                out.push_str("\n};\n\n");
            }
            "main" => {
                for s in &list[1..] {
                    ctx.emit_stmt(s, &mut out)?;
                    out.push('\n');
                }
            }
            _ => {
                ctx.emit_stmt(item, &mut out)?;
                out.push('\n');
            }
        }
    }
    Ok(out)
}

fn fmt_jai_bytes(raw: &[u8]) -> String {
    let mut s = String::from("\"");
    for &b in raw {
        match b {
            b'\\' => s.push_str("\\\\"),
            b'"' => s.push_str("\\\""),
            b'\n' => s.push_str("\\n"),
            b'\r' => s.push_str("\\r"),
            b'\t' => s.push_str("\\t"),
            0x20..=0x7E => s.push(b as char),
            _ => s.push_str(&format!("\\x{b:02x}")),
        }
    }
    s.push('"');
    s
}

fn emit_jds_expr_as_jai(expr: &JdsExpr, out: &mut String) {
    match expr {
        JdsExpr::Num(n) => out.push_str(&format!("{n}")),
        JdsExpr::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        JdsExpr::Var(v) => out.push_str(v),
        JdsExpr::Path(e, v) => out.push_str(&format!("{e}::{v}")),
        JdsExpr::AssocCall(ty, m, args) => {
            out.push_str(&format!("(call {ty}__{m}"));
            for a in args {
                out.push(' ');
                emit_jds_expr_as_jai(a, out);
            }
            out.push(')');
        }
        JdsExpr::ArrayLit(elems) => {
            out.push_str("(array");
            for el in elems {
                out.push(' ');
                emit_jds_expr_as_jai(el, out);
            }
            out.push(')');
        }
        JdsExpr::ByteStrLit(raw) => out.push_str(&format!("(bytes {})", fmt_jai_bytes(raw))),
        JdsExpr::StrLit(raw) => out.push_str(&format!("(utf8 {})", fmt_jai_bytes(raw))),
        JdsExpr::Unary("!", inner) => {
            out.push_str("(not ");
            emit_jds_expr_as_jai(inner, out);
            out.push(')');
        }
        JdsExpr::Unary("-", inner) => {
            out.push_str("(- 0 ");
            emit_jds_expr_as_jai(inner, out);
            out.push(')');
        }
        JdsExpr::Unary("~", inner) => {
            out.push_str("(^ ");
            emit_jds_expr_as_jai(inner, out);
            out.push_str(" 255)");
        }
        JdsExpr::Unary(_, inner) => emit_jds_expr_as_jai(inner, out),
        JdsExpr::Binary(op, l, r) => {
            let jop = match *op {
                "=" => "==",
                "&&" => "and",
                "||" => "or",
                o => o,
            };
            out.push_str(&format!("({jop} "));
            emit_jds_expr_as_jai(l, out);
            out.push(' ');
            emit_jds_expr_as_jai(r, out);
            out.push(')');
        }
        JdsExpr::Index(t, i) => {
            out.push_str("(bytes_get ");
            emit_jds_expr_as_jai(t, out);
            out.push(' ');
            emit_jds_expr_as_jai(i, out);
            out.push(')');
        }
        JdsExpr::Method(t, m, args) => {
            let fnm = match m.as_str() {
                "free" => "bytes_free",
                "len" => "bytes_len",
                other => other,
            };
            out.push_str(&format!("({fnm} "));
            emit_jds_expr_as_jai(t, out);
            for a in args {
                out.push(' ');
                emit_jds_expr_as_jai(a, out);
            }
            out.push(')');
        }
        JdsExpr::Call(name, args) => {
            out.push_str(&format!("(call {name}"));
            for a in args {
                out.push(' ');
                emit_jds_expr_as_jai(a, out);
            }
            out.push(')');
        }
        JdsExpr::If { cond, then_blk, else_blk } => {
            out.push_str("(if ");
            emit_jds_expr_as_jai(cond, out);
            out.push_str(" (then ");
            emit_jds_block_as_jai(then_blk, out);
            out.push(')');
            if let Some(eb) = else_blk {
                out.push_str(" (else ");
                emit_jds_block_as_jai(eb, out);
                out.push(')');
            }
            out.push(')');
        }
        JdsExpr::Snapshot(blk) => {
            out.push_str("(snapshot ");
            emit_jds_block_as_jai(blk, out);
            out.push(')');
        }
        _ => out.push_str("0"),
    }
}

fn emit_jds_stmt_as_jai(stmt: &JdsStmt, out: &mut String, indent: &str) {
    match stmt {
        JdsStmt::Let(n, _, e) => {
            out.push_str(&format!("{indent}(let {n} "));
            emit_jds_expr_as_jai(e, out);
            out.push_str(")\n");
        }
        JdsStmt::CompoundAssign(n, op, e) => {
            out.push_str(&format!("{indent}(set {n} ({op} {n} "));
            emit_jds_expr_as_jai(e, out);
            out.push_str("))\n");
        }
        JdsStmt::While { cond, max_iters, body } => {
            out.push_str(&format!("{indent}(while "));
            emit_jds_expr_as_jai(cond, out);
            out.push_str(" max ");
            emit_jds_expr_as_jai(max_iters, out);
            out.push('\n');
            for s in &body.stmts {
                emit_jds_stmt_as_jai(s, out, &format!("{indent}  "));
            }
            out.push_str(&format!("{indent})\n"));
        }
        JdsStmt::Assign(n, e) => {
            out.push_str(&format!("{indent}(set {n} "));
            emit_jds_expr_as_jai(e, out);
            out.push_str(")\n");
        }
        JdsStmt::Print(e) => {
            out.push_str(&format!("{indent}(print "));
            emit_jds_expr_as_jai(e, out);
            out.push_str(")\n");
        }
        JdsStmt::For { var, start, end, body, .. } => {
            out.push_str(&format!("{indent}(for {var} "));
            emit_jds_expr_as_jai(start, out);
            out.push(' ');
            emit_jds_expr_as_jai(end, out);
            out.push('\n');
            for s in &body.stmts {
                emit_jds_stmt_as_jai(s, out, &format!("{indent}  "));
            }
            out.push_str(&format!("{indent})\n"));
        }
        JdsStmt::Repeat(c, blk) => {
            out.push_str(&format!("{indent}(repeat "));
            emit_jds_expr_as_jai(c, out);
            out.push('\n');
            for s in &blk.stmts {
                emit_jds_stmt_as_jai(s, out, &format!("{indent}  "));
            }
            out.push_str(&format!("{indent})\n"));
        }
        JdsStmt::Return(e) => {
            out.push_str(&format!("{indent}(return "));
            emit_jds_expr_as_jai(e, out);
            out.push_str(")\n");
        }
        JdsStmt::Expr(e) => {
            out.push_str(indent);
            emit_jds_expr_as_jai(e, out);
            out.push('\n');
        }
        _ => {}
    }
}

fn emit_jds_block_as_jai(blk: &JdsBlock, out: &mut String) {
    for s in &blk.stmts {
        emit_jds_stmt_as_jai(s, out, "");
    }
    if let Some(tail) = &blk.tail {
        emit_jds_expr_as_jai(tail, out);
    }
}

pub fn emit_jds_to_jai(source: &str) -> Result<String, JudeccaError> {
    let toks = lex_jds(source)?;
    let mut parser = JdsParser {
        toks,
        pos: 0,
        known_structs: Vec::new(),
    };
    let prog = parser.parse_program()?;
    let mut out = String::from("(judecca-ai v1 (word u8)\n");
    for m in &prog.imports {
        out.push_str(&format!("  (import {m})\n"));
    }
    for (k, v) in &prog.consts {
        out.push_str(&format!("  (const {k} "));
        emit_jds_expr_as_jai(v, &mut out);
        out.push_str(")\n");
    }
    for st in &prog.structs {
        out.push_str(&format!("  (record {}", st.name));
        for (fnm, fty) in &st.fields {
            out.push_str(&format!(" ({fnm} {fty})"));
        }
        out.push_str(")\n");
    }
    for f in &prog.fns {
        out.push_str(&format!("  (fn {} (", f.name));
        for (i, (pn, pt)) in f.params.iter().enumerate() {
            if i > 0 {
                out.push(' ');
            }
            out.push_str(&format!("({pn} {pt})"));
        }
        out.push_str(&format!(") -> {}\n", f.ret_ty));
        if f.dynamic {
            out.push_str("    (meta (dynamic true))\n");
        }
        for s in &f.body.stmts {
            emit_jds_stmt_as_jai(s, &mut out, "    ");
        }
        if let Some(tail) = &f.body.tail {
            out.push_str("    ");
            emit_jds_expr_as_jai(tail, &mut out);
            out.push('\n');
        }
        out.push_str("  )\n");
    }
    if !prog.top.is_empty() {
        out.push_str("  (main\n");
        for s in &prog.top {
            emit_jds_stmt_as_jai(s, &mut out, "    ");
        }
        out.push_str("  )\n");
    }
    out.push_str(")\n");
    Ok(out)
}


// ============================================================================
// PART 4: Symbolic Stack Decompilers (`.jud` AST -> `.jds` & `.jai`)
// ============================================================================

fn format_value_type(ty: crate::ValueType, records: &[crate::RecordDecl]) -> String {
    match ty {
        crate::ValueType::Word => "word".to_owned(),
        crate::ValueType::Bool => "bool".to_owned(),
        crate::ValueType::Bytes => "bytes".to_owned(),
        crate::ValueType::Utf8 => "utf8".to_owned(),
        crate::ValueType::Array => "array".to_owned(),
        crate::ValueType::U16 => "u16".to_owned(),
        crate::ValueType::U32 => "u32".to_owned(),
        crate::ValueType::U64 => "u64".to_owned(),
        crate::ValueType::ArrayU16 => "array_u16".to_owned(),
        crate::ValueType::ArrayU32 => "array_u32".to_owned(),
        crate::ValueType::ArrayU64 => "array_u64".to_owned(),
        crate::ValueType::Result => "result".to_owned(),
        crate::ValueType::Void => "void".to_owned(),
        crate::ValueType::Record(schema) => {
            if schema > 0 {
                records
                    .get((schema - 1) as usize)
                    .map(|r| r.name.clone())
                    .unwrap_or_else(|| "record".to_owned())
            } else {
                "record".to_owned()
            }
        }
    }
}

fn call_arity_and_ret(
    name: &str,
    records: &[crate::RecordDecl],
    fn_sigs: &HashMap<String, (usize, bool)>,
) -> (usize, bool) {
    if let Some(&(arity, has_ret)) = fn_sigs.get(name) {
        return (arity, has_ret);
    }
    for r in records {
        if name == format!("{}_make", r.name) {
            return (r.fields.len(), true);
        }
        for f in &r.fields {
            if name == format!("{}_{}", r.name, f.name) {
                return (1, true);
            }
            if name == format!("{}_with_{}", r.name, f.name) {
                return (2, true);
            }
        }
    }
    if name.starts_with("u16_") || name.starts_with("u32_") || name.starts_with("u64_") {
        let suffix = &name[4..];
        return match suffix {
            "from_word" | "to_word" | "from_bytes" | "to_bytes" => (1, true),
            _ => (2, true),
        };
    }
    match name {
        "state" => (0, true),

        "not" | "bytes_new" | "bytes_len" | "bytes_new_u16" | "bytes_len_u16"
        | "utf8_valid" | "utf8_from_bytes" | "utf8_len" | "utf8_byte_len" | "utf8_to_bytes"
        | "array_new" | "array_len" | "array_u16_new" | "array_u16_len"
        | "array_u32_new" | "array_u32_len" | "array_u64_new" | "array_u64_len"
        | "result_ok" | "result_err" | "result_is_ok" | "result_unwrap" | "result_error"
        | "record_first" | "record_second" => (1, true),

        "bytes_free" | "utf8_free" | "array_free" | "array_u16_free" | "array_u32_free" | "array_u64_free" => (1, false),

        "and" | "or" | "bytes_get" | "bytes_get_u16"
        | "array_get" | "array_u16_get" | "array_u32_get" | "array_u64_get"
        | "result_unwrap_or" | "record_make" | "record_get"
        | "record_with_first" | "record_with_second" => (2, true),

        "bytes_set" | "bytes_set_u16"
        | "array_set" | "array_u16_set" | "array_u32_set" | "array_u64_set" => (3, false),

        _ => (0, false),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DecompileMode {
    Jds,
    Jai,
}

struct Decompiler<'a> {
    mode: DecompileMode,
    records: &'a [crate::RecordDecl],
    fn_sigs: HashMap<String, (usize, bool)>,
    tmp_seq: usize,
}

impl<'a> Decompiler<'a> {
    fn fresh(&mut self, p: &str) -> String {
        let id = self.tmp_seq;
        self.tmp_seq += 1;
        format!("__d_{p}{id}")
    }

    fn fmt_val(&self, v: &crate::Value) -> String {
        match v {
            crate::Value::Word(w) => format!("{w}"),
            crate::Value::Bool(b) => if *b { "true".to_owned() } else { "false".to_owned() },
            crate::Value::U16(n) => format!("{n}"),
            crate::Value::U32(n) => format!("{n}"),
            crate::Value::U64(n) => format!("{n}"),
            _ => "0".to_owned(),
        }
    }

    fn fmt_binary(&self, op: &str, a: &str, b: &str) -> String {
        match self.mode {
            DecompileMode::Jds => match op {
                "=" => format!("({a} == {b})"),
                "~" => format!("dyn_op({a}, {b})"),
                "~1" => format!("dyn_op1({a}, {b})"),
                "~2" => format!("dyn_op2({a}, {b})"),
                "~3" => format!("dyn_op3({a}, {b})"),
                _ => format!("({a} {op} {b})"),
            },
            DecompileMode::Jai => {
                let jop = if op == "=" { "==" } else { op };
                format!("({jop} {a} {b})")
            }
        }
    }

    fn fmt_call(&self, name: &str, args: &[String]) -> String {
        match self.mode {
            DecompileMode::Jds => match name {
                "and" if args.len() == 2 => format!("({} && {})", args[0], args[1]),
                "or" if args.len() == 2 => format!("({} || {})", args[0], args[1]),
                "not" if args.len() == 1 => format!("(!{})", args[0]),
                _ => format!("{name}({})", args.join(", ")),
            },
            DecompileMode::Jai => {
                if self.fn_sigs.contains_key(name) {
                    if args.is_empty() {
                        format!("(call {name})")
                    } else {
                        format!("(call {name} {})", args.join(" "))
                    }
                } else if args.is_empty() {
                    format!("({name})")
                } else {
                    format!("({name} {})", args.join(" "))
                }
            }
        }
    }

    fn decompile_stmts(
        &mut self,
        stmts: &[crate::Stmt],
        indent: &str,
        out_lines: &mut Vec<String>,
        stack: &mut Vec<String>,
    ) -> Result<(), JudeccaError> {
        for stmt in stmts {
            match stmt {
                crate::Stmt::Literal { value, .. } => {
                    stack.push(self.fmt_val(value));
                }
                crate::Stmt::Ident { name, .. } => {
                    stack.push(name.clone());
                }
                crate::Stmt::Op { op, .. } => match op.as_str() {
                    "$" => {
                        let s = match self.mode {
                            DecompileMode::Jds => "state()".to_owned(),
                            DecompileMode::Jai => "(state)".to_owned(),
                        };
                        stack.push(s);
                    }
                    "!" => {
                        let v = stack.pop().unwrap_or_else(|| "0".to_owned());
                        let line = match self.mode {
                            DecompileMode::Jds => format!("{indent}print({v});"),
                            DecompileMode::Jai => format!("{indent}(print {v})"),
                        };
                        out_lines.push(line);
                    }
                    other => {
                        let b = stack.pop().unwrap_or_else(|| "0".to_owned());
                        let a = stack.pop().unwrap_or_else(|| "0".to_owned());
                        stack.push(self.fmt_binary(other, &a, &b));
                    }
                },
                crate::Stmt::Call { name, .. } => match name.as_str() {
                    "dup" => {
                        let v = stack.pop().unwrap_or_else(|| "0".to_owned());
                        let tmp = self.fresh("dup");
                        let line = match self.mode {
                            DecompileMode::Jds => format!("{indent}let {tmp} = {v};"),
                            DecompileMode::Jai => format!("{indent}(let {tmp} {v})"),
                        };
                        out_lines.push(line);
                        stack.push(tmp.clone());
                        stack.push(tmp);
                    }
                    "drop" => {
                        let v = stack.pop().unwrap_or_else(|| "0".to_owned());
                        let line = match self.mode {
                            DecompileMode::Jds => format!("{indent}let _ = {v};"),
                            DecompileMode::Jai => format!("{indent}(drop {v})"),
                        };
                        out_lines.push(line);
                    }
                    "swap" => {
                        let b = stack.pop().unwrap_or_else(|| "0".to_owned());
                        let a = stack.pop().unwrap_or_else(|| "0".to_owned());
                        stack.push(b);
                        stack.push(a);
                    }
                    other => {
                        let (arity, has_ret) = call_arity_and_ret(other, self.records, &self.fn_sigs);
                        let mut args = Vec::with_capacity(arity);
                        for _ in 0..arity {
                            args.push(stack.pop().unwrap_or_else(|| "0".to_owned()));
                        }
                        args.reverse();
                        let expr = self.fmt_call(other, &args);
                        if has_ret {
                            stack.push(expr);
                        } else {
                            let line = match self.mode {
                                DecompileMode::Jds => format!("{indent}{expr};"),
                                DecompileMode::Jai => format!("{indent}{expr}"),
                            };
                            out_lines.push(line);
                        }
                    }
                },
                crate::Stmt::Local { name, init, .. } => {
                    let mut init_stack = Vec::new();
                    self.decompile_stmts(init, indent, out_lines, &mut init_stack)?;
                    let val = init_stack.pop().unwrap_or_else(|| "0".to_owned());
                    let line = match self.mode {
                        DecompileMode::Jds => format!("{indent}let mut {name} = {val};"),
                        DecompileMode::Jai => format!("{indent}(let {name} {val})"),
                    };
                    out_lines.push(line);
                }
                crate::Stmt::Store { name, .. } => {
                    let val = stack.pop().unwrap_or_else(|| "0".to_owned());
                    let line = match self.mode {
                        DecompileMode::Jds => format!("{indent}{name} = {val};"),
                        DecompileMode::Jai => format!("{indent}(set {name} {val})"),
                    };
                    out_lines.push(line);
                }
                crate::Stmt::Snapshot { body, .. } => {
                    let mut sub_lines = Vec::new();
                    let mut sub_stack = Vec::new();
                    let sub_ind = format!("{indent}    ");
                    self.decompile_stmts(body, &sub_ind, &mut sub_lines, &mut sub_stack)?;
                    if sub_stack.is_empty() {
                        let block_expr = match self.mode {
                            DecompileMode::Jds => {
                                let mut b = String::from("snapshot {\n");
                                for l in &sub_lines {
                                    b.push_str(l);
                                    b.push('\n');
                                }
                                b.push_str(&format!("{indent}}}"));
                                b
                            }
                            DecompileMode::Jai => {
                                let mut b = String::from("(snapshot");
                                for l in &sub_lines {
                                    b.push('\n');
                                    b.push_str(l);
                                }
                                b.push(')');
                                b
                            }
                        };
                        out_lines.push(format!("{indent}{block_expr}"));
                    } else if sub_stack.len() == 1 {
                        let val_expr = sub_stack.pop().unwrap();
                        let block_expr = match self.mode {
                            DecompileMode::Jds => {
                                let mut b = String::from("snapshot {\n");
                                for l in &sub_lines {
                                    b.push_str(l);
                                    b.push('\n');
                                }
                                b.push_str(&format!("{sub_ind}{val_expr}\n{indent}}}"));
                                b
                            }
                            DecompileMode::Jai => {
                                let mut b = String::from("(snapshot");
                                for l in &sub_lines {
                                    b.push('\n');
                                    b.push_str(l);
                                }
                                b.push_str(&format!("\n{sub_ind}{val_expr})"));
                                b
                            }
                        };
                        stack.push(block_expr);
                    } else if sub_stack.len() == 2 {
                        // Preserve sequential inner snapshot state by packing both values in one snapshot tuple
                        let v1 = sub_stack.pop().unwrap();
                        let v0 = sub_stack.pop().unwrap();
                        let tmp = self.fresh("snap");
                        match self.mode {
                            DecompileMode::Jds => {
                                let mut b = format!("{indent}let {tmp} = snapshot {{\n");
                                for l in &sub_lines {
                                    b.push_str(l);
                                    b.push('\n');
                                }
                                b.push_str(&format!("{sub_ind}({v0}, {v1})\n{indent}}};"));
                                out_lines.push(b);
                                stack.push(format!("{tmp}.0"));
                                stack.push(format!("{tmp}.1"));
                            }
                            DecompileMode::Jai => {
                                let mut b = format!("{indent}(let {tmp} (snapshot");
                                for l in &sub_lines {
                                    b.push('\n');
                                    b.push_str(l);
                                }
                                b.push_str(&format!("\n{sub_ind}(record_make {v0} {v1})))"));
                                out_lines.push(b);
                                stack.push(format!("(record_first {tmp})"));
                                stack.push(format!("(record_second {tmp})"));
                            }
                        }
                    } else {
                        for val_expr in sub_stack {
                            let block_expr = match self.mode {
                                DecompileMode::Jds => format!("snapshot {{ {val_expr} }}"),
                                DecompileMode::Jai => format!("(snapshot {val_expr})"),
                            };
                            stack.push(block_expr);
                        }
                    }
                }
                crate::Stmt::Branch { then_body, else_body, .. } => {
                    let cond = stack.pop().unwrap_or_else(|| "false".to_owned());
                    let sub_ind = format!("{indent}    ");
                    let mut then_lines = Vec::new();
                    let mut then_stack = Vec::new();
                    self.decompile_stmts(then_body, &sub_ind, &mut then_lines, &mut then_stack)?;
                    let mut else_lines = Vec::new();
                    let mut else_stack = Vec::new();
                    self.decompile_stmts(else_body, &sub_ind, &mut else_lines, &mut else_stack)?;

                    let then_tail = then_stack.pop();
                    let else_tail = else_stack.pop();
                    let produces_val = then_tail.is_some() || else_tail.is_some();

                    let expr = match self.mode {
                        DecompileMode::Jds => {
                            let mut b = format!("if {cond} {{\n");
                            for l in &then_lines {
                                b.push_str(l);
                                b.push('\n');
                            }
                            if let Some(t) = &then_tail {
                                b.push_str(&format!("{sub_ind}{t}\n"));
                            }
                            if !else_lines.is_empty() || else_tail.is_some() {
                                b.push_str(&format!("{indent}}} else {{\n"));
                                for l in &else_lines {
                                    b.push_str(l);
                                    b.push('\n');
                                }
                                if let Some(t) = &else_tail {
                                    b.push_str(&format!("{sub_ind}{t}\n"));
                                }
                            }
                            b.push_str(&format!("{indent}}}"));
                            b
                        }
                        DecompileMode::Jai => {
                            let mut b = format!("(if {cond}\n{sub_ind}(then");
                            for l in &then_lines {
                                b.push('\n');
                                b.push_str(l);
                            }
                            if let Some(t) = &then_tail {
                                b.push_str(&format!("\n{sub_ind}    {t}"));
                            }
                            b.push(')');
                            if !else_lines.is_empty() || else_tail.is_some() {
                                b.push_str(&format!("\n{sub_ind}(else"));
                                for l in &else_lines {
                                    b.push('\n');
                                    b.push_str(l);
                                }
                                if let Some(t) = &else_tail {
                                    b.push_str(&format!("\n{sub_ind}    {t}"));
                                }
                                b.push(')');
                            }
                            b.push(')');
                            b
                        }
                    };
                    if produces_val {
                        stack.push(expr);
                    } else {
                        out_lines.push(format!("{indent}{expr}"));
                    }
                }
                crate::Stmt::Repeat { count, body, .. } => {
                    let sub_ind = format!("{indent}    ");
                    let mut body_lines = Vec::new();
                    let mut body_stack = Vec::new();
                    self.decompile_stmts(body, &sub_ind, &mut body_lines, &mut body_stack)?;
                    let block = match self.mode {
                        DecompileMode::Jds => {
                            let mut b = format!("{indent}repeat({count}) {{\n");
                            for l in &body_lines {
                                b.push_str(l);
                                b.push('\n');
                            }
                            b.push_str(&format!("{indent}}}"));
                            b
                        }
                        DecompileMode::Jai => {
                            let mut b = format!("{indent}(repeat {count}");
                            for l in &body_lines {
                                b.push('\n');
                                b.push_str(l);
                            }
                            b.push(')');
                            b
                        }
                    };
                    out_lines.push(block);
                }
                crate::Stmt::HostCall { id, argc, .. } => {
                    let mut args = Vec::with_capacity(*argc as usize);
                    for _ in 0..*argc {
                        args.push(stack.pop().unwrap_or_else(|| "0".to_owned()));
                    }
                    args.reverse();
                    let name = match id {
                        1 => "gui_open",
                        2 => "gui_clear",
                        3 => "gui_rect",
                        4 => "gui_pixel",
                        5 => "gui_num",
                        6 => "gui_present",
                        7 => "gui_key",
                        8 => "gui_sleep",
                        9 => "gui_close",
                        _ => "hostcall",
                    };
                    let expr = match self.mode {
                        DecompileMode::Jds => format!("{name}({})", args.join(", ")),
                        DecompileMode::Jai => {
                            if args.is_empty() {
                                format!("({name})")
                            } else {
                                format!("({name} {})", args.join(" "))
                            }
                        }
                    };
                    stack.push(expr);
                }
            }
        }
        Ok(())
    }
}

fn collect_imported_sigs(
    prog: &crate::Program,
    base_dir: &Path,
    fn_sigs: &mut HashMap<String, (usize, bool)>,
    visited: &mut std::collections::HashSet<std::path::PathBuf>,
) {
    for imp in &prog.imports {
        let cand = ["jud", "jds", "jai", "j9"]
            .iter()
            .map(|ext| base_dir.join(format!("{}.{ext}", imp.name)))
            .find(|c| c.exists());
        let Some(child_path) = cand else { continue };
        let canon = child_path.canonicalize().unwrap_or(child_path.clone());
        if !visited.insert(canon.clone()) {
            continue;
        }
        let Ok(src) = std::fs::read_to_string(&child_path) else { continue };
        let Ok(child_prog) = crate::parse(&src) else { continue };
        for f in &child_prog.functions {
            let has_ret = !matches!(f.return_type, None | Some(crate::ValueType::Void));
            fn_sigs.entry(f.name.clone()).or_insert((f.params.len(), has_ret));
        }
        if let Some(child_dir) = child_path.parent() {
            collect_imported_sigs(&child_prog, child_dir, fn_sigs, visited);
        }
    }
}

fn decompile_program(jud: &str, path: Option<&Path>, mode: DecompileMode) -> Result<String, JudeccaError> {
    let prog = crate::parse(jud)?;
    let mut fn_sigs = HashMap::new();
    for f in &prog.functions {
        let has_ret = !matches!(f.return_type, None | Some(crate::ValueType::Void));
        fn_sigs.insert(f.name.clone(), (f.params.len(), has_ret));
    }
    if let Some(base_dir) = path.and_then(|p| p.parent()) {
        let mut visited = std::collections::HashSet::new();
        collect_imported_sigs(&prog, base_dir, &mut fn_sigs, &mut visited);
    }
    let mut dec = Decompiler {
        mode,
        records: &prog.records,
        fn_sigs,
        tmp_seq: 0,
    };

    let mut out = String::new();
    match mode {
        DecompileMode::Jds => {
            out.push_str("word u8;\n\n");
            for imp in &prog.imports {
                out.push_str(&format!("import {};\n", imp.name));
            }
            if !prog.imports.is_empty() {
                out.push('\n');
            }
            for rec in &prog.records {
                out.push_str(&format!("struct {} {{\n", rec.name));
                for f in &rec.fields {
                    let ft = format_value_type(f.ty, &prog.records);
                    out.push_str(&format!("    {}: {},\n", f.name, ft));
                }
                out.push_str("}\n\n");
            }
            for f in &prog.functions {
                if f.dynamic {
                    out.push_str("dynamic ");
                }
                out.push_str(&format!("fn {}(", f.name));
                for (i, p) in f.params.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    let pt = format_value_type(p.ty, &prog.records);
                    out.push_str(&format!("{}: {}", p.name, pt));
                }
                out.push(')');
                if let Some(rt) = f.return_type {
                    if rt != crate::ValueType::Void {
                        out.push_str(&format!(" -> {}", format_value_type(rt, &prog.records)));
                    }
                }
                out.push_str(" {\n");
                let mut lines = Vec::new();
                let mut stack = Vec::new();
                dec.decompile_stmts(&f.body, "    ", &mut lines, &mut stack)?;
                for l in &lines {
                    out.push_str(l);
                    out.push('\n');
                }
                if let Some(tail) = stack.pop() {
                    out.push_str(&format!("    {tail}\n"));
                }
                out.push_str("}\n\n");
            }
            let mut top_lines = Vec::new();
            let mut top_stack = Vec::new();
            dec.decompile_stmts(&prog.body, "", &mut top_lines, &mut top_stack)?;
            for l in &top_lines {
                out.push_str(l);
                out.push('\n');
            }
            for leftover in top_stack {
                out.push_str(&format!("let _ = {leftover};\n"));
            }
        }
        DecompileMode::Jai => {
            out.push_str("(judecca-ai v1 (word u8)\n");
            for imp in &prog.imports {
                out.push_str(&format!("  (import {})\n", imp.name));
            }
            for rec in &prog.records {
                out.push_str(&format!("  (record {}", rec.name));
                for f in &rec.fields {
                    let ft = format_value_type(f.ty, &prog.records);
                    out.push_str(&format!(" ({} {})", f.name, ft));
                }
                out.push_str(")\n");
            }
            for f in &prog.functions {
                out.push_str(&format!("  (fn {} (", f.name));
                for (i, p) in f.params.iter().enumerate() {
                    if i > 0 {
                        out.push(' ');
                    }
                    let pt = format_value_type(p.ty, &prog.records);
                    out.push_str(&format!("({} {})", p.name, pt));
                }
                let rt = f
                    .return_type
                    .map(|r| format_value_type(r, &prog.records))
                    .unwrap_or_else(|| "void".to_owned());
                out.push_str(&format!(") -> {rt}\n"));
                if f.dynamic {
                    out.push_str("    (meta (dynamic true))\n");
                }
                let mut lines = Vec::new();
                let mut stack = Vec::new();
                dec.decompile_stmts(&f.body, "    ", &mut lines, &mut stack)?;
                for l in &lines {
                    out.push_str(l);
                    out.push('\n');
                }
                if let Some(tail) = stack.pop() {
                    out.push_str(&format!("    {tail}\n"));
                }
                out.push_str("  )\n");
            }
            if !prog.body.is_empty() {
                out.push_str("  (main\n");
                let mut top_lines = Vec::new();
                let mut top_stack = Vec::new();
                dec.decompile_stmts(&prog.body, "    ", &mut top_lines, &mut top_stack)?;
                for l in &top_lines {
                    out.push_str(l);
                    out.push('\n');
                }
                for leftover in top_stack {
                    out.push_str(&format!("    (drop {leftover})\n"));
                }
                out.push_str("  )\n");
            }
            out.push_str(")\n");
        }
    }
    Ok(out)
}

pub fn decompile_jud_to_jds(jud: &str) -> Result<String, JudeccaError> {
    decompile_program(jud, None, DecompileMode::Jds)
}

pub fn decompile_jud_to_jai(jud: &str) -> Result<String, JudeccaError> {
    decompile_program(jud, None, DecompileMode::Jai)
}
