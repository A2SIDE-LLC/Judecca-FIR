/*
 * JUDECCA FIR v1.5.2 — Real-World .jds Surface Desugarer & Strict Semantic Validator.
 *
 * Included by runtime/selfhost_driver.c right after fir_variant.c (inside #ifndef JUDECCA_RUNTIME_ONLY).
 * Runs RIGHT AFTER fir_variant_preprocess_surface (so Mode B dialects inherit everything)
 * and RIGHT BEFORE judecca_fn_surface_normalize_to_jud.
 *
 * Skips canonical .jud, .jai, .j9, .ghost, and JS-syntax .jjs files so self-hosting
 * (compiler-self .jud sources, B1 == B2) and WASM JS modules remain 100% untouched.
 *
 * Features:
 *   - Exact 1-based (line, col) diagnostics for syntax (E2001), arity (E3001), undefined idents (E3002)
 *   - True short-circuit && and || (works in if/while/value expressions, zero stack clobber)
 *   - enum Name { A, B = 5, C, } with Name::B and Name.B lowering
 *   - struct Name { f: ty, } + impl Name { fn m(self, ...) } via SROA (Scalar Replacement of Aggregates)
 *   - match expr { pat1 | pat2 => body, _ => default, } (expression & statement, single scrutinee eval)
 *   - Fixed-size arrays [init; N], [e0, e1, ...], a[i], a[i] = v, a[i] op= v, a.len() (1 <= N <= 64)
 *   - assert(cond) -> __fir_assert(cond, line)
 *   - print("hello") / print(str_var) -> print_str(...) while keeping numeric print(...)
 */

#include <ctype.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__GNUC__) || defined(__clang__)
#define FIR_DS_MAYBE_UNUSED __attribute__((unused))
#else
#define FIR_DS_MAYBE_UNUSED
#endif

/* Strict compile-time low-entropy secret check (--strict-secret-entropy / FIR_STRICT_SECRET_ENTROPY=1) */
static int g_fir_strict_secret_entropy = 0;

static int ds_strict_secret_entropy_enabled(void) {
    if (g_fir_strict_secret_entropy) return 1;
    const char *e = getenv("FIR_STRICT_SECRET_ENTROPY");
    return (e && e[0] != '\0' && strcmp(e, "0") != 0) ? 1 : 0;
}

static inline double ds_u2d(uint64_t u) {
    double d = 0.0;
    memcpy(&d, &u, sizeof(d));
    return d;
}

static inline uint64_t ds_d2u(double d) {
    uint64_t u = 0ULL;
    memcpy(&u, &d, sizeof(u));
    return u;
}

/* -------------------------------------------------------------------------
 * Dynamic byte buffer (self-contained, OOM-safe)
 * ------------------------------------------------------------------------- */
typedef struct {
    char *data;
    size_t len;
    size_t cap;
    int oom;
} DsBuf;

static void ds_buf_init(DsBuf *b) {
    b->data = NULL;
    b->len = 0u;
    b->cap = 0u;
    b->oom = 0;
}

static void ds_buf_free(DsBuf *b) {
    free(b->data);
    b->data = NULL;
    b->len = 0u;
    b->cap = 0u;
    b->oom = 0;
}

static int ds_buf_reserve(DsBuf *b, size_t extra) {
    if (b->oom) return -1;
    if (extra > (size_t)-1 - b->len - 1u) { b->oom = 1; return -1; }
    size_t need = b->len + extra + 1u;
    if (need <= b->cap) return 0;
    size_t ncap = b->cap ? b->cap : 256u;
    while (ncap < need) {
        if (ncap > ((size_t)-1) / 2u) { ncap = need; break; }
        ncap *= 2u;
    }
    char *p = (char *)realloc(b->data, ncap);
    if (!p) { b->oom = 1; return -1; }
    b->data = p;
    b->cap = ncap;
    return 0;
}

static void ds_buf_append(DsBuf *b, const char *s, size_t n) {
    if (n == 0u || b->oom) return;
    if (ds_buf_reserve(b, n) != 0) return;
    memcpy(b->data + b->len, s, n);
    b->len += n;
    b->data[b->len] = '\0';
}

static void ds_buf_cstr(DsBuf *b, const char *s) {
    if (!s) return;
    ds_buf_append(b, s, strlen(s));
}

static void ds_buf_ch(DsBuf *b, char c) {
    ds_buf_append(b, &c, 1u);
}

static void ds_buf_fmt(DsBuf *b, const char *fmt, ...) {
    if (b->oom) return;
    char tmp[256];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n < 0) return;
    if ((size_t)n < sizeof(tmp)) {
        ds_buf_append(b, tmp, (size_t)n);
        return;
    }
    char *dyn = (char *)malloc((size_t)n + 1u);
    if (!dyn) { b->oom = 1; return; }
    va_start(ap, fmt);
    int n2 = vsnprintf(dyn, (size_t)n + 1u, fmt, ap);
    va_end(ap);
    if (n2 > 0) ds_buf_append(b, dyn, (size_t)n2);
    free(dyn);
}

/* -------------------------------------------------------------------------
 * Token kinds & Lexer with exact 1-based (line, col)
 * ------------------------------------------------------------------------- */
typedef enum {
    DS_EOF = 0,
    DS_IDENT,
    DS_NUM,
    DS_FLOAT,
    DS_STR,
    /* Keywords */
    DS_KW_WORD,
    DS_KW_CONST,
    DS_KW_ENUM,
    DS_KW_STRUCT,
    DS_KW_IMPL,
    DS_KW_FN,
    DS_KW_LET,
    DS_KW_MUT,
    DS_KW_IF,
    DS_KW_ELSE,
    DS_KW_WHILE,
    DS_KW_MAX,
    DS_KW_FOR,
    DS_KW_IN,
    DS_KW_MATCH,
    DS_KW_RETURN,
    DS_KW_BREAK,
    DS_KW_CONTINUE,
    DS_KW_TRUE,
    DS_KW_FALSE,
    DS_KW_PRINT,
    DS_KW_ASSERT,
    DS_KW_SELF,
    DS_KW_PUB,
    DS_KW_IMPORT,
    /* Punctuation & Operators */
    DS_LPAREN,    /* ( */
    DS_RPAREN,    /* ) */
    DS_LBRACE,    /* { */
    DS_RBRACE,    /* } */
    DS_LBRACK,    /* [ */
    DS_RBRACK,    /* ] */
    DS_SEMI,      /* ; */
    DS_COLON,     /* : */
    DS_DCOLON,    /* :: */
    DS_COMMA,     /* , */
    DS_DOT,       /* . */
    DS_DOTDOT,    /* .. */
    DS_DOTDOTEQ,  /* ..= */
    DS_ARROW,     /* -> */
    DS_FATARROW,  /* => */
    DS_ASSIGN,    /* = */
    DS_ADD_EQ,    /* += */
    DS_SUB_EQ,    /* -= */
    DS_MUL_EQ,    /* *= */
    DS_DIV_EQ,    /* /= */
    DS_MOD_EQ,    /* %= */
    DS_EQ,        /* == */
    DS_NE,        /* != */
    DS_LT,        /* < */
    DS_LE,        /* <= */
    DS_GT,        /* > */
    DS_GE,        /* >= */
    DS_PLUS,      /* + */
    DS_MINUS,     /* - */
    DS_STAR,      /* * */
    DS_SLASH,     /* / */
    DS_PERCENT,   /* % */
    DS_AMP,       /* & */
    DS_PIPE,      /* | */
    DS_CARET,     /* ^ */
    DS_SHL,       /* << */
    DS_SHR,       /* >> */
    DS_LAND,      /* && */
    DS_LOR,       /* || */
    DS_BANG,      /* ! */
    DS_TILDE      /* ~ */
} DsTokKind;

typedef struct {
    DsTokKind kind;
    const char *ptr;
    size_t len;
    uint64_t num;
    uint32_t line;
    uint32_t col;
} DsTok;

typedef struct {
    DsTok *items;
    size_t count;
    size_t cap;
} DsTokVec;

static int ds_tv_push(DsTokVec *v, DsTok t) {
    if (v->count >= v->cap) {
        size_t ncap = v->cap ? v->cap * 2u : 256u;
        DsTok *ni = (DsTok *)realloc(v->items, ncap * sizeof(DsTok));
        if (!ni) return -1;
        v->items = ni;
        v->cap = ncap;
    }
    v->items[v->count++] = t;
    return 0;
}

static int ds_tok_eq(const DsTok *t, const char *s) {
    size_t n = strlen(s);
    return t->len == n && memcmp(t->ptr, s, n) == 0;
}

static int ds_is_ident_start(unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

static int ds_is_ident_cont(unsigned char c) {
    return ds_is_ident_start(c) || (c >= '0' && c <= '9');
}

static DsTokKind ds_classify_kw(const char *s, size_t n) {
    switch (n) {
        case 2:
            if (memcmp(s, "fn", 2) == 0) return DS_KW_FN;
            if (memcmp(s, "if", 2) == 0) return DS_KW_IF;
            if (memcmp(s, "in", 2) == 0) return DS_KW_IN;
            break;
        case 3:
            if (memcmp(s, "let", 3) == 0) return DS_KW_LET;
            if (memcmp(s, "mut", 3) == 0) return DS_KW_MUT;
            if (memcmp(s, "max", 3) == 0) return DS_KW_MAX;
            if (memcmp(s, "for", 3) == 0) return DS_KW_FOR;
            if (memcmp(s, "pub", 3) == 0) return DS_KW_PUB;
            break;
        case 4:
            if (memcmp(s, "word", 4) == 0) return DS_KW_WORD;
            if (memcmp(s, "enum", 4) == 0) return DS_KW_ENUM;
            if (memcmp(s, "impl", 4) == 0) return DS_KW_IMPL;
            if (memcmp(s, "else", 4) == 0) return DS_KW_ELSE;
            if (memcmp(s, "true", 4) == 0) return DS_KW_TRUE;
            if (memcmp(s, "self", 4) == 0) return DS_KW_SELF;
            break;
        case 5:
            if (memcmp(s, "const", 5) == 0) return DS_KW_CONST;
            if (memcmp(s, "while", 5) == 0) return DS_KW_WHILE;
            if (memcmp(s, "match", 5) == 0) return DS_KW_MATCH;
            if (memcmp(s, "false", 5) == 0) return DS_KW_FALSE;
            if (memcmp(s, "break", 5) == 0) return DS_KW_BREAK;
            if (memcmp(s, "print", 5) == 0) return DS_KW_PRINT;
            break;
        case 6:
            if (memcmp(s, "struct", 6) == 0) return DS_KW_STRUCT;
            if (memcmp(s, "return", 6) == 0) return DS_KW_RETURN;
            if (memcmp(s, "assert", 6) == 0) return DS_KW_ASSERT;
            if (memcmp(s, "import", 6) == 0) return DS_KW_IMPORT;
            break;
        case 8:
            if (memcmp(s, "continue", 8) == 0) return DS_KW_CONTINUE;
            break;
        default:
            break;
    }
    return DS_IDENT;
}

static void ds_set_diag(FirSurfaceDiag *d, const char *code, uint32_t line, uint32_t col, const char *fmt, ...) {
    if (!d) return;
    snprintf(d->code, sizeof(d->code), "%s", code ? code : "E2001");
    d->line = line ? line : 1u;
    d->col = col ? col : 1u;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(d->msg, sizeof(d->msg), fmt, ap);
    va_end(ap);
}

static int ds_has_ext_ci(const char *path, const char *ext) {
    if (!path || !ext) return 0;
    size_t pl = strlen(path), el = strlen(ext);
    if (pl < el) return 0;
    for (size_t i = 0u; i < el; i++) {
        if (tolower((unsigned char)path[pl - el + i]) != tolower((unsigned char)ext[i])) return 0;
    }
    return 1;
}

/* Determine whether this buffer should pass through the .jds surface desugarer.
 * NEVER activates on canonical .jud, .jai, .j9, .ghost, or JS-syntax .jjs files. */
static int fir_surface_should_desugar(const char *in_path, const uint8_t *src, size_t len) {
    if (!src || len == 0u) return 0;
    if (in_path) {
        if (ds_has_ext_ci(in_path, ".jud") ||
            ds_has_ext_ci(in_path, ".jai") ||
            ds_has_ext_ci(in_path, ".j9")  ||
            ds_has_ext_ci(in_path, ".ghost")) {
            return 0;
        }
#if FIR_VARIANT_ACTIVE
        if (ds_has_ext_ci(in_path, FIR_VAR_SEAL_EXT)) return 0;
#endif
    }
    /* Check J9 header before skipping comments */
    size_t scan = 0u;
    if (len >= 3u && src[0] == 0xEFu && src[1] == 0xBBu && src[2] == 0xBFu) scan = 3u;
    while (scan < len && (src[scan] == ' ' || src[scan] == '\t' || src[scan] == '\r' || src[scan] == '\n')) scan++;
    if (scan + 17u <= len && src[scan] == '/' && src[scan + 1u] == '/' &&
        src[scan + 2u] == 0xE2u && src[scan + 3u] == 0x97u && src[scan + 4u] == 0x88u &&
        src[scan + 14u] == 0xE2u && src[scan + 15u] == 0x97u && src[scan + 16u] == 0x88u) {
        return 0;
    }
    /* Check Ghost zero-width markers in first 1024 bytes */
    size_t gmax = len < 1024u ? len : 1024u;
    for (size_t gi = scan; gi + 2u < gmax; gi++) {
        if (src[gi] == 0xE2u && src[gi + 1u] == 0x80u &&
            (src[gi + 2u] == 0x8Bu || src[gi + 2u] == 0x8Cu || src[gi + 2u] == 0x8Du)) {
            return 0;
        }
    }
    /* Skip whitespace and comments to inspect first meaningful byte/keyword */
    size_t i = scan;
    while (i < len) {
        uint8_t b = src[i];
        if (b == ' ' || b == '\t' || b == '\r' || b == '\n') { i++; continue; }
        if (b == '/' && i + 1u < len && src[i + 1u] == '/') {
            i += 2u;
            while (i < len && src[i] != '\n') i++;
            continue;
        }
        if (b == '/' && i + 1u < len && src[i + 1u] == '*') {
            i += 2u;
            while (i + 1u < len && !(src[i] == '*' && src[i + 1u] == '/')) i++;
            i = (i + 1u < len) ? (i + 2u) : len;
            continue;
        }
        break;
    }
    if (i >= len) return 0;
    /* Canonical .jud or .jai or non-ASCII (.j9/ghost) */
    if (src[i] == '%' || src[i] == ':' || src[i] == '(' || src[i] >= 0x80u) return 0;

    /* Detect JS-style .jjs (`function name(...)`) vs Rust-like .jds (`fn name(...)`).
     * Skip if top-level contains `function ` keyword (handled directly by fir_wasm_emit.c). */
    int has_js_function = 0;
    {
        size_t j = i;
        int depth = 0;
        while (j < len) {
            uint8_t c = src[j];
            if (c == '/' && j + 1u < len && src[j + 1u] == '/') {
                j += 2u; while (j < len && src[j] != '\n') j++; continue;
            }
            if (c == '/' && j + 1u < len && src[j + 1u] == '*') {
                j += 2u; while (j + 1u < len && !(src[j] == '*' && src[j + 1u] == '/')) j++;
                j = (j + 1u < len) ? (j + 2u) : len; continue;
            }
            if (c == '"') {
                j++;
                while (j < len && src[j] != '"') {
                    if (src[j] == '\\' && j + 1u < len) j += 2u;
                    else j++;
                }
                if (j < len) j++;
                continue;
            }
            if (c == '{') { depth++; j++; continue; }
            if (c == '}') { if (depth > 0) depth--; j++; continue; }
            if (depth == 0 && ds_is_ident_start(c)) {
                size_t st = j;
                while (j < len && ds_is_ident_cont(src[j])) j++;
                if (j - st == 8u && memcmp(src + st, "function", 8u) == 0) {
                    has_js_function = 1;
                    break;
                }
                continue;
            }
            j++;
        }
    }
    if (has_js_function) return 0;

    if (in_path) {
        if (ds_has_ext_ci(in_path, ".jds") || ds_has_ext_ci(in_path, ".jjs")) return 1;
#if FIR_VARIANT_ACTIVE
        if (ds_has_ext_ci(in_path, FIR_VAR_EXT) || ds_has_ext_ci(in_path, FIR_VAR_WASM_EXT)) return 1;
#endif
    }
    static const char *const kws[] = {
        "word", "const", "enum", "struct", "impl", "fn", "pub", "import",
        "let", "if", "while", "for", "match", "return", "print", "assert"
    };
    for (size_t k = 0u; k < sizeof(kws) / sizeof(kws[0]); k++) {
        size_t kl = strlen(kws[k]);
        if (i + kl <= len && memcmp(src + i, kws[k], kl) == 0 &&
            (i + kl == len || !ds_is_ident_cont(src[i + kl]))) {
            return 1;
        }
    }
    return 0;
}

static int ds_lex(const uint8_t *src, size_t len, DsTokVec *out, FirSurfaceDiag *diag) {
    memset(out, 0, sizeof(*out));
    size_t i = 0u;
    uint32_t line = 1u, col = 1u;
    if (len >= 3u && src[0] == 0xEFu && src[1] == 0xBBu && src[2] == 0xBFu) i = 3u;

    while (i < len) {
        unsigned char c = src[i];
        if (c == ' ' || c == '\t' || c == '\r') { i++; col++; continue; }
        if (c == '\n') { i++; line++; col = 1u; continue; }
        if (c == '/' && i + 1u < len && src[i + 1u] == '/') {
            i += 2u; col += 2u;
            while (i < len && src[i] != '\n') { i++; col++; }
            continue;
        }
        if (c == '/' && i + 1u < len && src[i + 1u] == '*') {
            uint32_t cl = line, cc = col;
            i += 2u; col += 2u;
            int closed = 0;
            while (i + 1u < len) {
                if (src[i] == '*' && src[i + 1u] == '/') {
                    i += 2u; col += 2u; closed = 1; break;
                }
                if (src[i] == '\n') { i++; line++; col = 1u; }
                else { i++; col++; }
            }
            if (!closed) {
                ds_set_diag(diag, "E2001", cl, cc, "unterminated block comment");
                free(out->items); out->items = NULL; out->count = 0u;
                return -1;
            }
            continue;
        }

        DsTok t;
        memset(&t, 0, sizeof(t));
        t.ptr = (const char *)(src + i);
        t.line = line;
        t.col = col;

        /* String literal */
        if (c == '"') {
            size_t st = i;
            uint32_t sl = line, sc = col;
            i++; col++;
            int closed = 0;
            while (i < len) {
                unsigned char ch = src[i];
                if (ch == '\\') {
                    if (i + 1u >= len) {
                        ds_set_diag(diag, "E2001", line, col, "unterminated string escape");
                        free(out->items); out->items = NULL; out->count = 0u;
                        return -1;
                    }
                    i += 2u; col += 2u;
                    continue;
                }
                if (ch == '"') { i++; col++; closed = 1; break; }
                if (ch == '\n') {
                    ds_set_diag(diag, "E2001", sl, sc, "unterminated string literal");
                    free(out->items); out->items = NULL; out->count = 0u;
                    return -1;
                }
                i++; col++;
            }
            if (!closed) {
                ds_set_diag(diag, "E2001", sl, sc, "unterminated string literal");
                free(out->items); out->items = NULL; out->count = 0u;
                return -1;
            }
            t.kind = DS_STR;
            t.len = i - st;
            if (ds_tv_push(out, t) != 0) goto oom;
            continue;
        }

        /* Integer literal (dec, 0x hex, 0b bin) */
        if (c >= '0' && c <= '9') {
            size_t st = i;
            uint64_t val = 0ULL;
            if (c == '0' && i + 1u < len && (src[i + 1u] == 'x' || src[i + 1u] == 'X')) {
                i += 2u; col += 2u;
                size_t digits = 0u;
                while (i < len) {
                    unsigned char h = src[i];
                    if (h == '_') { i++; col++; continue; }
                    int d = -1;
                    if (h >= '0' && h <= '9') d = (int)(h - '0');
                    else if (h >= 'a' && h <= 'f') d = 10 + (int)(h - 'a');
                    else if (h >= 'A' && h <= 'F') d = 10 + (int)(h - 'A');
                    else break;
                    val = (val << 4) | (uint64_t)d;
                    digits++; i++; col++;
                }
                if (digits == 0u) {
                    ds_set_diag(diag, "E2001", t.line, t.col, "invalid hexadecimal literal");
                    free(out->items); out->items = NULL; out->count = 0u;
                    return -1;
                }
            } else if (c == '0' && i + 1u < len && (src[i + 1u] == 'b' || src[i + 1u] == 'B')) {
                i += 2u; col += 2u;
                size_t digits = 0u;
                while (i < len) {
                    unsigned char h = src[i];
                    if (h == '_') { i++; col++; continue; }
                    if (h == '0' || h == '1') {
                        val = (val << 1) | (uint64_t)(h - '0');
                        digits++; i++; col++;
                    } else break;
                }
                if (digits == 0u) {
                    ds_set_diag(diag, "E2001", t.line, t.col, "invalid binary literal");
                    free(out->items); out->items = NULL; out->count = 0u;
                    return -1;
                }
            } else {
                while (i < len) {
                    unsigned char h = src[i];
                    if (h == '_') { i++; col++; continue; }
                    if (h >= '0' && h <= '9') {
                        val = val * 10ULL + (uint64_t)(h - '0');
                        i++; col++;
                    } else break;
                }
                /* IEEE-754 f64 literal: digits.digits([eE][+-]?digits)? or digits[eE][+-]?digits
                 * (does NOT trigger on range syntax `0..10` because src[i+1] is '.', not a digit). */
                int is_dot_f = (i + 1u < len && src[i] == '.' && src[i + 1u] >= '0' && src[i + 1u] <= '9');
                int is_exp_f = (i < len && (src[i] == 'e' || src[i] == 'E'));
                if (is_dot_f || is_exp_f) {
                    if (is_dot_f) {
                        i++; col++; /* consume '.' */
                        while (i < len && ((src[i] >= '0' && src[i] <= '9') || src[i] == '_')) {
                            i++; col++;
                        }
                    }
                    if (i < len && (src[i] == 'e' || src[i] == 'E')) {
                        i++; col++;
                        if (i < len && (src[i] == '+' || src[i] == '-')) { i++; col++; }
                        size_t edigits = 0u;
                        while (i < len && ((src[i] >= '0' && src[i] <= '9') || src[i] == '_')) {
                            if (src[i] != '_') edigits++;
                            i++; col++;
                        }
                        if (edigits == 0u) {
                            ds_set_diag(diag, "E2001", t.line, t.col, "invalid floating-point exponent");
                            free(out->items); out->items = NULL; out->count = 0u;
                            return -1;
                        }
                    }
                    if (i < len && ds_is_ident_start(src[i])) {
                        ds_set_diag(diag, "E2001", line, col, "unexpected character in floating-point literal");
                        free(out->items); out->items = NULL; out->count = 0u;
                        return -1;
                    }
                    char fbuf[128];
                    size_t fl = 0u;
                    for (size_t fi = st; fi < i; fi++) {
                        if (src[fi] == '_') continue;
                        if (fl + 1u >= sizeof(fbuf)) {
                            ds_set_diag(diag, "E2001", t.line, t.col, "floating-point literal too long");
                            free(out->items); out->items = NULL; out->count = 0u;
                            return -1;
                        }
                        fbuf[fl++] = (char)src[fi];
                    }
                    fbuf[fl] = '\0';
                    char *endp = NULL;
                    double dv = strtod(fbuf, &endp);
                    if (!endp || endp != fbuf + fl) {
                        ds_set_diag(diag, "E2001", t.line, t.col, "invalid floating-point literal '%s'", fbuf);
                        free(out->items); out->items = NULL; out->count = 0u;
                        return -1;
                    }
                    t.kind = DS_FLOAT;
                    t.len = i - st;
                    t.num = ds_d2u(dv);
                    if (ds_tv_push(out, t) != 0) goto oom;
                    continue;
                }
            }
            if (i < len && ds_is_ident_start(src[i])) {
                ds_set_diag(diag, "E2001", line, col, "unexpected character in number literal");
                free(out->items); out->items = NULL; out->count = 0u;
                return -1;
            }
            t.kind = DS_NUM;
            t.len = i - st;
            t.num = val;
            if (ds_tv_push(out, t) != 0) goto oom;
            continue;
        }

        /* Identifier or keyword */
        if (ds_is_ident_start(c)) {
            size_t st = i;
            while (i < len && ds_is_ident_cont(src[i])) { i++; col++; }
            t.len = i - st;
            t.kind = ds_classify_kw(t.ptr, t.len);
            if (ds_tv_push(out, t) != 0) goto oom;
            continue;
        }

        /* 3-char punctuators */
        if (c == '.' && i + 2u < len && src[i + 1u] == '.' && src[i + 2u] == '=') {
            t.kind = DS_DOTDOTEQ; t.len = 3u; i += 3u; col += 3u;
            if (ds_tv_push(out, t) != 0) goto oom;
            continue;
        }

        /* 2-char punctuators */
        if (i + 1u < len) {
            unsigned char n = src[i + 1u];
            DsTokKind k2 = DS_EOF;
            if (c == '-' && n == '>') k2 = DS_ARROW;
            else if (c == '=' && n == '>') k2 = DS_FATARROW;
            else if (c == ':' && n == ':') k2 = DS_DCOLON;
            else if (c == '.' && n == '.') k2 = DS_DOTDOT;
            else if (c == '=' && n == '=') k2 = DS_EQ;
            else if (c == '!' && n == '=') k2 = DS_NE;
            else if (c == '<' && n == '=') k2 = DS_LE;
            else if (c == '>' && n == '=') k2 = DS_GE;
            else if (c == '<' && n == '<') k2 = DS_SHL;
            else if (c == '>' && n == '>') k2 = DS_SHR;
            else if (c == '&' && n == '&') k2 = DS_LAND;
            else if (c == '|' && n == '|') k2 = DS_LOR;
            else if (c == '+' && n == '=') k2 = DS_ADD_EQ;
            else if (c == '-' && n == '=') k2 = DS_SUB_EQ;
            else if (c == '*' && n == '=') k2 = DS_MUL_EQ;
            else if (c == '/' && n == '=') k2 = DS_DIV_EQ;
            else if (c == '%' && n == '=') k2 = DS_MOD_EQ;
            if (k2 != DS_EOF) {
                t.kind = k2; t.len = 2u; i += 2u; col += 2u;
                if (ds_tv_push(out, t) != 0) goto oom;
                continue;
            }
        }

        /* 1-char punctuators */
        DsTokKind k1 = DS_EOF;
        switch (c) {
            case '(': k1 = DS_LPAREN; break;
            case ')': k1 = DS_RPAREN; break;
            case '{': k1 = DS_LBRACE; break;
            case '}': k1 = DS_RBRACE; break;
            case '[': k1 = DS_LBRACK; break;
            case ']': k1 = DS_RBRACK; break;
            case ';': k1 = DS_SEMI; break;
            case ':': k1 = DS_COLON; break;
            case ',': k1 = DS_COMMA; break;
            case '.': k1 = DS_DOT; break;
            case '=': k1 = DS_ASSIGN; break;
            case '<': k1 = DS_LT; break;
            case '>': k1 = DS_GT; break;
            case '+': k1 = DS_PLUS; break;
            case '-': k1 = DS_MINUS; break;
            case '*': k1 = DS_STAR; break;
            case '/': k1 = DS_SLASH; break;
            case '%': k1 = DS_PERCENT; break;
            case '&': k1 = DS_AMP; break;
            case '|': k1 = DS_PIPE; break;
            case '^': k1 = DS_CARET; break;
            case '!': k1 = DS_BANG; break;
            case '~': k1 = DS_TILDE; break;
            default: break;
        }
        if (k1 != DS_EOF) {
            t.kind = k1; t.len = 1u; i++; col++;
            if (ds_tv_push(out, t) != 0) goto oom;
            continue;
        }

        ds_set_diag(diag, "E2001", line, col, "unexpected character '%c' (0x%02x)",
                    (c >= 32 && c < 127) ? (char)c : '?', (unsigned)c);
        free(out->items); out->items = NULL; out->count = 0u;
        return -1;
    }

    DsTok eof;
    memset(&eof, 0, sizeof(eof));
    eof.kind = DS_EOF;
    eof.ptr = "";
    eof.len = 0u;
    eof.line = line;
    eof.col = col;
    if (ds_tv_push(out, eof) != 0) goto oom;
    return 0;

oom:
    ds_set_diag(diag, "E6001", line, col, "out of memory during lexing");
    free(out->items); out->items = NULL; out->count = 0u;
    return -1;
}

/* -------------------------------------------------------------------------
 * Built-in & Hostcall Registry (complete exact arity table)
 * ------------------------------------------------------------------------- */
typedef enum {
    DS_TY_WORD = 0,
    DS_TY_I64,
    DS_TY_F64,
    DS_TY_STR,
    DS_TY_STRUCT,
    DS_TY_ARRAY,
    DS_TY_VOID
} DsTyKind;

static int ds_ty_is_scalar(DsTyKind k) {
    return k == DS_TY_WORD || k == DS_TY_I64 || k == DS_TY_F64 || k == DS_TY_STR;
}

typedef struct {
    const char *name;
    int argc;
    DsTyKind ret_kind;
} DsBuiltinSpec;

static const DsBuiltinSpec DS_BUILTINS[] = {
    /* Core language & bytes builtins */
    {"print", 1, DS_TY_WORD},
    {"print_str", 1, DS_TY_WORD},
    {"print_i64", 1, DS_TY_WORD},
    {"print_f64", 1, DS_TY_WORD},
    {"assert", 1, DS_TY_WORD},
    {"__fir_assert", 2, DS_TY_WORD},
    {"bytes_new_u16", 1, DS_TY_WORD},
    {"bytes_get_u16", 2, DS_TY_WORD},
    {"bytes_set_u16", 3, DS_TY_WORD},
    {"bytes_len_u16", 1, DS_TY_WORD},
    {"bytes_free", 1, DS_TY_WORD},
    /* First-class signed i64 builtins (v1.6.0) */
    {"i64_lt", 2, DS_TY_WORD},
    {"i64_le", 2, DS_TY_WORD},
    {"i64_gt", 2, DS_TY_WORD},
    {"i64_ge", 2, DS_TY_WORD},
    {"i64_div", 2, DS_TY_I64},
    {"i64_mod", 2, DS_TY_I64},
    {"i64_shr", 2, DS_TY_I64},
    /* First-class IEEE-754 f64 builtins (v1.6.0) */
    {"f64_add", 2, DS_TY_F64},
    {"f64_sub", 2, DS_TY_F64},
    {"f64_mul", 2, DS_TY_F64},
    {"f64_div", 2, DS_TY_F64},
    {"f64_neg", 1, DS_TY_F64},
    {"f64_eq", 2, DS_TY_WORD},
    {"f64_ne", 2, DS_TY_WORD},
    {"f64_lt", 2, DS_TY_WORD},
    {"f64_le", 2, DS_TY_WORD},
    {"f64_gt", 2, DS_TY_WORD},
    {"f64_ge", 2, DS_TY_WORD},
    {"i64_to_f64", 1, DS_TY_F64},
    {"u64_to_f64", 1, DS_TY_F64},
    {"f64_to_i64", 1, DS_TY_I64},
    {"f64_to_u64", 1, DS_TY_WORD},
    /* GUI hostcalls (1..12) */
    {"gui_open", 2, DS_TY_WORD},
    {"gui_clear", 1, DS_TY_WORD},
    {"gui_rect", 5, DS_TY_WORD},
    {"gui_pixel", 3, DS_TY_WORD},
    {"gui_num", 4, DS_TY_WORD},
    {"gui_present", 0, DS_TY_WORD},
    {"gui_key", 1, DS_TY_WORD},
    {"gui_sleep", 1, DS_TY_WORD},
    {"gui_close", 0, DS_TY_WORD},
    {"gui_line", 5, DS_TY_WORD},
    {"gui_ticks_ms", 0, DS_TY_WORD},
    {"gui_save_ppm", 1, DS_TY_WORD},
    /* Legacy f64 stdlib hostcalls (24..28) */
    {"f64_sqrt", 1, DS_TY_F64},
    {"f64_ftoi", 1, DS_TY_WORD},
    {"f64_itof", 1, DS_TY_WORD},
    {"f64_cmp", 2, DS_TY_WORD},
    {"f64_unmask", 4, DS_TY_WORD},
    /* FS hostcalls (30..34) */
    {"fs_write", 2, 0},
    {"fs_read", 1, 0},
    {"fs_exists", 1, 0},
    {"fs_size", 1, 0},
    {"fs_delete", 1, 0},
    /* Net hostcalls (40..46) */
    {"net_listen", 1, 0},
    {"net_local_port", 1, 0},
    {"net_connect", 1, 0},
    {"net_accept", 1, 0},
    {"net_send", 2, 0},
    {"net_recv", 1, 0},
    {"net_close", 1, 0},
    /* JSON hostcalls (50..56 + json_valid) */
    {"json_new_obj", 0, 0},
    {"json_set_int", 3, 0},
    {"json_parse", 1, 0},
    {"json_get_int", 2, 0},
    {"json_has_key", 2, 0},
    {"json_stringify", 1, 0},
    {"json_free", 1, 0},
    {"json_valid", 1, 0},
    /* HTTP hostcalls (60..67) */
    {"http_listen", 1, 0},
    {"http_server_port", 1, 0},
    {"http_accept_reply", 3, 0},
    {"http_get", 1, 0},
    {"http_post", 2, 0},
    {"http_resp_status", 1, 0},
    {"http_resp_body", 1, 0},
    {"http_close", 1, 0},
    /* Sync & Threads */
    {"atomic_new", 1, 0},
    {"atomic_load", 1, 0},
    {"atomic_store", 2, 0},
    {"atomic_add", 2, 0},
    {"atomic_cas", 3, 0},
    {"mutex_new", 0, 0},
    {"mutex_lock", 1, 0},
    {"mutex_unlock", 1, 0},
    {"chan_new", 1, 0},
    {"chan_send", 2, 0},
    {"chan_recv", 1, 0},
    {"chan_close", 1, 0},
    {"thread_spawn", 2, 0},
    {"thread_join", 1, 0},
    /* FFI */
    {"ffi_open", 1, 0},
    {"ffi_sym", 2, 0},
    {"ffi_call0", 1, 0},
    {"ffi_call1", 2, 0},
    {"ffi_call2", 3, 0},
    {"ffi_call3", 4, 0},
    {"ffi_call4", 5, 0},
    {"ffi_call_f64_1", 2, 0},
    {"ffi_call_f64_2", 3, 0},
    {"ffi_f64_from_milli", 1, 0},
    {"ffi_f64_to_milli", 1, 0},
    {"ffi_buf_alloc", 1, 0},
    {"ffi_buf_free", 1, 0},
    {"ffi_buf_ptr", 1, 0},
    {"ffi_buf_write_i64", 3, 0},
    {"ffi_buf_read_i64", 2, 0},
    {"ffi_buf_write_str", 3, 0},
    {"ffi_close", 1, 0},
    /* OpenGL 3D */
    {"gl3d_open", 2, 0},
    {"gl3d_begin", 1, 0},
    {"gl3d_camera", 5, 0},
    {"gl3d_cube", 7, 0},
    {"gl3d_box", 8, 0},
    {"gl3d_hud_rect", 5, 0},
    {"gl3d_hud_num", 4, 0},
    {"gl3d_fps", 0, 0},
    {"gl3d_present", 0, 0},
    {"gl3d_key", 1, 0},
    {"gl3d_close", 0, 0},
    {"gl3d_width", 0, 0},
    {"gl3d_height", 0, 0},
    {"gl3d_key_down", 1, 0},
    {"gl3d_mouse_x", 0, 0},
    {"gl3d_mouse_y", 0, 0},
    {"gl3d_mouse_btn", 0, 0},
    {"gl3d_tex_checker", 3, 0},
    {"gl3d_tex_load", 1, 0},
    {"gl3d_tex_bind", 1, 0},
    {"gl3d_tex_free", 1, 0},
    {"gl3d_light", 3, 0},
    {"gl3d_blend", 1, 0},
    {"gl3d_tri", 10, 0},
    {"gl3d_sphere", 6, 0},
    {"gl3d_plane", 7, 0},
    {"gl3d_mesh_load", 1, 0},
    {"gl3d_mesh_draw", 9, 0},
    {"gl3d_mesh_free", 1, 0},
    {"gl3d_hud_text", 5, 0},
    {"gl3d_fov", 1, 0},
    {"gl3d_look_at", 6, 0},
    {"gl3d_fog", 4, 0},
    {"gl3d_cylinder", 7, 0},
    {"gl3d_line", 7, 0},
    {"gl3d_grid", 4, 0},
    {"gl3d_wireframe", 1, 0},
    /* Vulkan */
    {"vk_init", 0, 0},
    {"vk_device_count", 0, 0},
    {"vk_device_vendor", 0, 0},
    {"vk_device_api_ver", 0, 0},
    {"vk_alloc_buf", 1, 0},
    {"vk_free_buf", 1, 0},
    {"vk_print_info", 0, 0},
    {"vk_shutdown", 0, 0},
    {"vk3d_open", 2, 0},
    {"vk3d_begin", 1, 0},
    {"vk3d_camera", 5, 0},
    {"vk3d_cube", 4, 0},
    {"vk3d_box", 7, 0},
    {"vk3d_hud_rect", 5, 0},
    {"vk3d_hud_num", 4, 0},
    {"vk3d_fps", 0, 0},
    {"vk3d_present", 0, 0},
    {"vk3d_key", 1, 0},
    {"vk3d_key_down", 1, 0},
    {"vk3d_mouse_x", 0, 0},
    {"vk3d_mouse_y", 0, 0},
    {"vk3d_mouse_btn", 0, 0},
    {"vk3d_light", 3, 0},
    {"vk3d_tri", 10, 0},
    {"vk3d_load_spirv", 2, 0},
    {"vk3d_width", 0, 0},
    {"vk3d_height", 0, 0},
    {"vk3d_tex_checker", 3, 0},
    {"vk3d_tex_load", 1, 0},
    {"vk3d_tex_bind", 1, 0},
    {"vk3d_tex_free", 1, 0},
    {"vk3d_mesh_load", 1, 0},
    {"vk3d_mesh_draw", 9, 0},
    {"vk3d_mesh_free", 1, 0},
    {"vk3d_light_set", 6, 0},
    {"vk3d_blend", 1, 0},
    {"vk3d_fog", 4, 0},
    {"vk3d_material", 3, 0},
    {"vk3d_sphere", 6, 0},
    {"vk3d_plane", 7, 0},
    {"vk3d_cylinder", 7, 0},
    {"vk3d_line", 7, 0},
    {"vk3d_hud_text", 5, 0},
    {"vk3d_hud_sprite", 6, 0},
    {"vk3d_fov", 1, 0},
    {"vk3d_look_at", 6, 0},
    {"vk3d_sky", 3, 0},
    {"vk3d_grid", 4, 0},
    {"vk3d_wireframe", 1, 0},
    {"vk3d_cull", 1, 0},
    {"vk3d_close", 0, 0},
    /* WASM / Web hostcalls */
    {"web_clear", 1, 0},
    {"web_rect", 5, 0},
    {"web_log", 1, 0},
    {"web_text", 4, 0},
    {"web_circle", 4, 0},
    {"web_line", 6, 0},
    {"web_tri", 7, 0},
    {"web_alpha", 1, 0},
    {"web_mem_set", 2, 0},
    {"web_mem_get", 1, 0},
    {"web_arr_set", 2, 0},
    {"web_arr_get", 1, 0},
    {"web_slot_add", 2, 0},
    {"web_domain_hash", 0, 0},
    {"fir_forge_id", 0, 0},
    {"fir_protect_mix", 1, 0},
    {"fir_decoy_guard", 1, 0}
};

static const DsBuiltinSpec *ds_find_builtin(const char *s, size_t n) {
    for (size_t i = 0u; i < sizeof(DS_BUILTINS) / sizeof(DS_BUILTINS[0]); i++) {
        if (strlen(DS_BUILTINS[i].name) == n && memcmp(DS_BUILTINS[i].name, s, n) == 0) {
            return &DS_BUILTINS[i];
        }
    }
    return NULL;
}

/* -------------------------------------------------------------------------
 * Symbol tables & Parser state
 * ------------------------------------------------------------------------- */
typedef struct {
    DsTyKind kind;
    int struct_idx;     /* valid for DS_TY_STRUCT */
    int arr_len;        /* valid for DS_TY_ARRAY (1..65536) */
    DsTyKind elem_kind; /* DS_TY_WORD, DS_TY_I64, DS_TY_F64, or DS_TY_STR */
} DsType;

typedef struct {
    char name[64];
    uint64_t val;
    DsTyKind kind;
} DsConst;

typedef struct {
    char fn_name[96];
    uint32_t line;
    uint32_t col;
    uint64_t val;
    int is_ne;
} DsAuditFinding;

typedef struct {
    char name[64];
    uint64_t val;
} DsEnumVar;

typedef struct {
    char name[64];
    DsEnumVar vars[128];
    int n_vars;
} DsEnumDef;

typedef struct {
    char name[64];
    DsTyKind kind; /* DS_TY_WORD or DS_TY_STR */
} DsField;

typedef struct {
    char name[64];
    DsField fields[32];
    int n_fields;
} DsStructDef;

typedef struct {
    char name[64];
    DsType ty;
} DsParam;

typedef struct {
    char name[64];
    char mangled[96]; /* same as name for free fns; _m_<Struct>_<fn> for impl methods */
    int struct_idx;   /* -1 for free fn; >= 0 for impl method */
    int has_self;     /* 1 if first param is self */
    DsParam params[16]; /* explicit params (excluding self) */
    int n_params;
    DsType ret_ty;
    int has_ret;
} DsFnSig;

typedef struct {
    char name[64];
    char canon[64];
    DsType ty;
    int scope_depth;
} DsVar;

typedef struct {
    const DsTok *toks;
    size_t n_toks;
    size_t pos;
    FirSurfaceDiag *diag;
    int has_err;

    char word_name[16]; /* "u64", "u8", etc. */
    int word_declared;
    uint64_t word_mask;

    DsConst consts[512];
    int n_consts;

    DsEnumDef enums[128];
    int n_enums;

    DsStructDef structs[128];
    int n_structs;

    DsFnSig fns[512];
    int n_fns;

    /* Active lexical scope stack inside current function */
    DsVar vars[256];
    int n_vars;
    int scope_depth;
    int tmp_seq;
    int rename_seq;
    int loop_depth;
    int loop_scope_depth[64];
    int no_struct_lit;
    int cur_fn_has_ret;
    DsTyKind cur_fn_ret_kind;
    DsTyKind expected_ty_kind;
    int in_fn;
    char cur_fn_name[96];

    /* Compile-time security audit collection (W4001 / E4001) */
    int audit_collect;
    DsAuditFinding *findings;
    int n_findings;
    int cap_findings;

    /* Names already claimed in current function (to detect shadowing across kinds/scopes) */
    char used_names[256][64];
    DsTyKind used_kinds[256];
    int n_used;
} DsParser;

static const DsTok *ds_peek_at(const DsParser *p, size_t delta) {
    size_t idx = p->pos + delta;
    if (idx >= p->n_toks) return &p->toks[p->n_toks - 1u];
    return &p->toks[idx];
}

static const DsTok *ds_peek(const DsParser *p) {
    return ds_peek_at(p, 0u);
}

static const DsTok *ds_bump(DsParser *p) {
    const DsTok *t = ds_peek(p);
    if (p->pos + 1u < p->n_toks) p->pos++;
    return t;
}

static void ds_err(DsParser *p, const char *code, const DsTok *tok, const char *fmt, ...) {
    if (p->has_err) return;
    p->has_err = 1;
    if (!p->diag) return;
    snprintf(p->diag->code, sizeof(p->diag->code), "%s", code ? code : "E2001");
    p->diag->line = (tok && tok->line) ? tok->line : 1u;
    p->diag->col  = (tok && tok->col)  ? tok->col  : 1u;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(p->diag->msg, sizeof(p->diag->msg), fmt, ap);
    va_end(ap);
}

static void ds_tok_desc(const DsTok *t, char *buf, size_t cap) {
    if (!t || t->kind == DS_EOF) {
        snprintf(buf, cap, "end of file");
        return;
    }
    size_t n = t->len < 32u ? t->len : 32u;
    snprintf(buf, cap, "'%.*s'", (int)n, t->ptr);
}

static int ds_expect(DsParser *p, DsTokKind want, const char *what) {
    const DsTok *t = ds_peek(p);
    if (t->kind == want) {
        ds_bump(p);
        return 0;
    }
    char got[48];
    ds_tok_desc(t, got, sizeof(got));
    ds_err(p, "E2001", t, "expected %s, found %s", what, got);
    return -1;
}

static int ds_find_const(const DsParser *p, const char *s, size_t n) {
    for (int i = p->n_consts - 1; i >= 0; i--) {
        if (strlen(p->consts[i].name) == n && memcmp(p->consts[i].name, s, n) == 0) return i;
    }
    return -1;
}

static int ds_find_enum(const DsParser *p, const char *s, size_t n) {
    for (int i = 0; i < p->n_enums; i++) {
        if (strlen(p->enums[i].name) == n && memcmp(p->enums[i].name, s, n) == 0) return i;
    }
    return -1;
}

static int ds_find_enum_var(const DsEnumDef *ed, const char *s, size_t n) {
    for (int i = 0; i < ed->n_vars; i++) {
        if (strlen(ed->vars[i].name) == n && memcmp(ed->vars[i].name, s, n) == 0) return i;
    }
    return -1;
}

static int ds_find_struct(const DsParser *p, const char *s, size_t n) {
    for (int i = 0; i < p->n_structs; i++) {
        if (strlen(p->structs[i].name) == n && memcmp(p->structs[i].name, s, n) == 0) return i;
    }
    return -1;
}

static int ds_find_field(const DsStructDef *sd, const char *s, size_t n) {
    for (int i = 0; i < sd->n_fields; i++) {
        if (strlen(sd->fields[i].name) == n && memcmp(sd->fields[i].name, s, n) == 0) return i;
    }
    return -1;
}

static int ds_find_fn(const DsParser *p, const char *s, size_t n) {
    for (int i = 0; i < p->n_fns; i++) {
        if (p->fns[i].struct_idx < 0 &&
            strlen(p->fns[i].name) == n && memcmp(p->fns[i].name, s, n) == 0) return i;
    }
    return -1;
}

static int ds_find_method(const DsParser *p, int struct_idx, const char *s, size_t n) {
    for (int i = 0; i < p->n_fns; i++) {
        if (p->fns[i].struct_idx == struct_idx &&
            strlen(p->fns[i].name) == n && memcmp(p->fns[i].name, s, n) == 0) return i;
    }
    return -1;
}

static int ds_find_var(const DsParser *p, const char *s, size_t n) {
    for (int i = p->n_vars - 1; i >= 0; i--) {
        if (strlen(p->vars[i].name) == n && memcmp(p->vars[i].name, s, n) == 0) return i;
    }
    return -1;
}

static void ds_scope_push(DsParser *p) {
    p->scope_depth++;
}

static void ds_scope_pop(DsParser *p) {
    while (p->n_vars > 0 && p->vars[p->n_vars - 1].scope_depth >= p->scope_depth) {
        p->n_vars--;
    }
    if (p->scope_depth > 0) p->scope_depth--;
}

static int ds_add_var(DsParser *p, const char *name, size_t nlen, DsType ty, const DsTok *tok, char out_canon[64]) {
    if (p->n_vars >= 256) {
        ds_err(p, "E2001", tok, "too many local variables in function (max 256)");
        return -1;
    }
    if (nlen == 0u || nlen >= 56u) {
        ds_err(p, "E2001", tok, "variable name length out of range");
        return -1;
    }
    /* Rename if shadowing an active outer var or previously used with a different type kind */
    int need_rename = (ds_find_var(p, name, nlen) >= 0);
    if (!need_rename) {
        for (int i = 0; i < p->n_used; i++) {
            if (strlen(p->used_names[i]) == nlen && memcmp(p->used_names[i], name, nlen) == 0 &&
                p->used_kinds[i] != ty.kind) {
                need_rename = 1;
                break;
            }
        }
    }
    DsVar *v = &p->vars[p->n_vars++];
    memset(v, 0, sizeof(*v));
    memcpy(v->name, name, nlen);
    v->name[nlen] = '\0';
    v->ty = ty;
    v->scope_depth = p->scope_depth;
    if (need_rename) {
        int seq = p->rename_seq++;
        snprintf(v->canon, sizeof(v->canon), "%.32s_%d", v->name, seq);
    } else {
        memcpy(v->canon, name, nlen);
        v->canon[nlen] = '\0';
        if (p->n_used < 256) {
            memcpy(p->used_names[p->n_used], name, nlen);
            p->used_names[p->n_used][nlen] = '\0';
            p->used_kinds[p->n_used] = ty.kind;
            p->n_used++;
        }
    }
    if (out_canon) memcpy(out_canon, v->canon, sizeof(v->canon));
    return 0;
}

static void ds_emit_struct_slot(DsBuf *b, const char *canon, const char *field) {
    ds_buf_fmt(b, "_s_%.24s_%.24s", canon, field);
}

static void ds_emit_arr_slot(DsBuf *b, const char *canon, int idx) {
    ds_buf_fmt(b, "_a_%.28s_%d", canon, idx);
}

/* -------------------------------------------------------------------------
 * Constant expression evaluator (for const, enum, array len, for bounds, match pats)
 * ------------------------------------------------------------------------- */
static int ds_eval_const_expr_t(DsParser *p, uint64_t *out_val, DsTyKind *out_kind);

static int ds_eval_const_primary_t(DsParser *p, uint64_t *out_val, DsTyKind *out_kind) {
    const DsTok *t = ds_peek(p);
    *out_kind = DS_TY_WORD;
    if (t->kind == DS_NUM) {
        *out_val = t->num;
        ds_bump(p);
        return 0;
    }
    if (t->kind == DS_FLOAT) {
        *out_val = t->num;
        *out_kind = DS_TY_F64;
        ds_bump(p);
        return 0;
    }
    if (t->kind == DS_KW_TRUE) { *out_val = 1ULL; ds_bump(p); return 0; }
    if (t->kind == DS_KW_FALSE) { *out_val = 0ULL; ds_bump(p); return 0; }
    if (t->kind == DS_LPAREN) {
        ds_bump(p);
        if (ds_eval_const_expr_t(p, out_val, out_kind) != 0) return -1;
        return ds_expect(p, DS_RPAREN, "')'");
    }
    if (t->kind == DS_IDENT) {
        /* Enum::Variant or Enum.Variant */
        if (ds_peek_at(p, 1u)->kind == DS_DCOLON || ds_peek_at(p, 1u)->kind == DS_DOT) {
            int ei = ds_find_enum(p, t->ptr, t->len);
            if (ei < 0) {
                ds_err(p, "E3002", t, "undefined enum '%.*s'", (int)t->len, t->ptr);
                return -1;
            }
            ds_bump(p);
            ds_bump(p);
            const DsTok *vt = ds_peek(p);
            if (vt->kind != DS_IDENT) {
                ds_err(p, "E2001", vt, "expected enum variant name");
                return -1;
            }
            int vi = ds_find_enum_var(&p->enums[ei], vt->ptr, vt->len);
            if (vi < 0) {
                ds_err(p, "E3002", vt, "unknown variant '%.*s' in enum '%s'",
                       (int)vt->len, vt->ptr, p->enums[ei].name);
                return -1;
            }
            *out_val = p->enums[ei].vars[vi].val;
            ds_bump(p);
            return 0;
        }
        int ci = ds_find_const(p, t->ptr, t->len);
        if (ci >= 0) {
            *out_val = p->consts[ci].val;
            *out_kind = p->consts[ci].kind;
            ds_bump(p);
            return 0;
        }
        ds_err(p, "E3002", t, "undefined constant '%.*s'", (int)t->len, t->ptr);
        return -1;
    }
    char got[48];
    ds_tok_desc(t, got, sizeof(got));
    ds_err(p, "E2001", t, "expected constant expression, found %s", got);
    return -1;
}

static int ds_eval_const_unary_t(DsParser *p, uint64_t *out_val, DsTyKind *out_kind) {
    if (ds_peek(p)->kind == DS_MINUS) {
        ds_bump(p);
        uint64_t v = 0ULL;
        DsTyKind k = DS_TY_WORD;
        if (ds_eval_const_unary_t(p, &v, &k) != 0) return -1;
        if (k == DS_TY_F64) {
            *out_val = ds_d2u(-ds_u2d(v));
            *out_kind = DS_TY_F64;
        } else {
            *out_val = (0ULL - v) & p->word_mask;
            *out_kind = k;
        }
        return 0;
    }
    if (ds_peek(p)->kind == DS_BANG) {
        ds_bump(p);
        uint64_t v = 0ULL;
        DsTyKind k = DS_TY_WORD;
        if (ds_eval_const_unary_t(p, &v, &k) != 0) return -1;
        *out_val = (v == 0ULL) ? 1ULL : 0ULL;
        *out_kind = DS_TY_WORD;
        return 0;
    }
    if (ds_peek(p)->kind == DS_TILDE) {
        ds_bump(p);
        uint64_t v = 0ULL;
        DsTyKind k = DS_TY_WORD;
        if (ds_eval_const_unary_t(p, &v, &k) != 0) return -1;
        *out_val = (~v) & p->word_mask;
        *out_kind = k;
        return 0;
    }
    return ds_eval_const_primary_t(p, out_val, out_kind);
}

static int ds_eval_const_mul_t(DsParser *p, uint64_t *out_val, DsTyKind *out_kind) {
    if (ds_eval_const_unary_t(p, out_val, out_kind) != 0) return -1;
    while (ds_peek(p)->kind == DS_STAR || ds_peek(p)->kind == DS_SLASH || ds_peek(p)->kind == DS_PERCENT) {
        DsTokKind op = ds_bump(p)->kind;
        uint64_t r = 0ULL;
        DsTyKind rk = DS_TY_WORD;
        if (ds_eval_const_unary_t(p, &r, &rk) != 0) return -1;
        if (*out_kind == DS_TY_F64 || rk == DS_TY_F64) {
            double da = ds_u2d(*out_val), db = ds_u2d(r);
            if (op == DS_STAR) *out_val = ds_d2u(da * db);
            else if (op == DS_SLASH) *out_val = ds_d2u(da / db);
            else { ds_err(p, "E2001", ds_peek(p), "modulo '%%' is not supported on f64 constants"); return -1; }
            *out_kind = DS_TY_F64;
        } else if (*out_kind == DS_TY_I64 || rk == DS_TY_I64) {
            int64_t sa = (int64_t)(*out_val), sb = (int64_t)r;
            if (op == DS_STAR) *out_val = (*out_val * r) & p->word_mask;
            else if (op == DS_SLASH) {
                if (sb == 0) *out_val = 0ULL;
                else if (sa == (-9223372036854775807LL - 1LL) && sb == -1LL) *out_val = (uint64_t)sa;
                else *out_val = ((uint64_t)(sa / sb)) & p->word_mask;
            } else {
                if (sb == 0) *out_val = 0ULL;
                else if (sa == (-9223372036854775807LL - 1LL) && sb == -1LL) *out_val = 0ULL;
                else *out_val = ((uint64_t)(sa % sb)) & p->word_mask;
            }
            *out_kind = DS_TY_I64;
        } else {
            if (op == DS_STAR) *out_val = (*out_val * r) & p->word_mask;
            else if (op == DS_SLASH) *out_val = r ? ((*out_val / r) & p->word_mask) : 0ULL;
            else *out_val = r ? ((*out_val % r) & p->word_mask) : 0ULL;
        }
    }
    return 0;
}

static int ds_eval_const_add_t(DsParser *p, uint64_t *out_val, DsTyKind *out_kind) {
    if (ds_eval_const_mul_t(p, out_val, out_kind) != 0) return -1;
    while (ds_peek(p)->kind == DS_PLUS || ds_peek(p)->kind == DS_MINUS) {
        DsTokKind op = ds_bump(p)->kind;
        uint64_t r = 0ULL;
        DsTyKind rk = DS_TY_WORD;
        if (ds_eval_const_mul_t(p, &r, &rk) != 0) return -1;
        if (*out_kind == DS_TY_F64 || rk == DS_TY_F64) {
            double da = ds_u2d(*out_val), db = ds_u2d(r);
            *out_val = ds_d2u(op == DS_PLUS ? (da + db) : (da - db));
            *out_kind = DS_TY_F64;
        } else {
            if (op == DS_PLUS) *out_val = (*out_val + r) & p->word_mask;
            else *out_val = (*out_val - r) & p->word_mask;
            if (rk == DS_TY_I64) *out_kind = DS_TY_I64;
        }
    }
    return 0;
}

static int ds_eval_const_shift_t(DsParser *p, uint64_t *out_val, DsTyKind *out_kind) {
    if (ds_eval_const_add_t(p, out_val, out_kind) != 0) return -1;
    while (ds_peek(p)->kind == DS_SHL || ds_peek(p)->kind == DS_SHR) {
        DsTokKind op = ds_bump(p)->kind;
        uint64_t r = 0ULL;
        DsTyKind rk = DS_TY_WORD;
        if (ds_eval_const_add_t(p, &r, &rk) != 0) return -1;
        if (op == DS_SHL) *out_val = (r < 64ULL ? (*out_val << r) : 0ULL) & p->word_mask;
        else if (*out_kind == DS_TY_I64 || rk == DS_TY_I64) {
            unsigned sh = (unsigned)(r & 63ULL);
            int64_t sa = (int64_t)(*out_val);
            uint64_t res = (sh == 0u) ? *out_val : ((sa >= 0) ? (*out_val >> sh) : ((*out_val >> sh) | (~0ULL << (64u - sh))));
            *out_val = res & p->word_mask;
            *out_kind = DS_TY_I64;
        } else {
            *out_val = (r < 64ULL ? (*out_val >> r) : 0ULL) & p->word_mask;
        }
    }
    return 0;
}

static int ds_eval_const_expr_t(DsParser *p, uint64_t *out_val, DsTyKind *out_kind) {
    if (ds_eval_const_shift_t(p, out_val, out_kind) != 0) return -1;
    while (ds_peek(p)->kind == DS_AMP || ds_peek(p)->kind == DS_CARET || ds_peek(p)->kind == DS_PIPE) {
        DsTokKind op = ds_bump(p)->kind;
        uint64_t r = 0ULL;
        DsTyKind rk = DS_TY_WORD;
        if (ds_eval_const_shift_t(p, &r, &rk) != 0) return -1;
        if (op == DS_AMP) *out_val = (*out_val & r) & p->word_mask;
        else if (op == DS_CARET) *out_val = (*out_val ^ r) & p->word_mask;
        else *out_val = (*out_val | r) & p->word_mask;
        if (rk == DS_TY_I64) *out_kind = DS_TY_I64;
    }
    return 0;
}

static int ds_eval_const_unary(DsParser *p, uint64_t *out_val) {
    DsTyKind dk = DS_TY_WORD;
    return ds_eval_const_unary_t(p, out_val, &dk);
}

static int ds_eval_const_expr(DsParser *p, uint64_t *out_val) {
    DsTyKind dk = DS_TY_WORD;
    return ds_eval_const_expr_t(p, out_val, &dk);
}

/* Try evaluating a pure constant expression without mutating parser on failure */
static int ds_try_eval_const(DsParser *p, uint64_t *out_val) {
    size_t saved_pos = p->pos;
    int saved_err = p->has_err;
    FirSurfaceDiag *saved_diag = p->diag;
    p->diag = NULL;
    p->has_err = 0;
    int rc = ds_eval_const_expr(p, out_val);
    int failed = (rc != 0 || p->has_err);
    p->diag = saved_diag;
    p->has_err = saved_err;
    if (failed) {
        p->pos = saved_pos;
        return -1;
    }
    return 0;
}

/* -------------------------------------------------------------------------
 * Type annotation parser: word | u8 | u16 | u32 | u64 | i64 | f64 | bool | str | void | Struct | [ty; N]
 * ------------------------------------------------------------------------- */
static int ds_parse_type(DsParser *p, DsType *out_ty) {
    memset(out_ty, 0, sizeof(*out_ty));
    out_ty->struct_idx = -1;
    const DsTok *t = ds_peek(p);
    if (t->kind == DS_LBRACK) {
        ds_bump(p);
        DsType elem;
        if (ds_parse_type(p, &elem) != 0) return -1;
        if (!ds_ty_is_scalar(elem.kind)) {
            ds_err(p, "E2001", t, "array element type must be scalar word, i64, f64, or str");
            return -1;
        }
        if (ds_expect(p, DS_SEMI, "';' in array type") != 0) return -1;
        uint64_t n = 0ULL;
        const DsTok *nt = ds_peek(p);
        if (ds_eval_const_expr(p, &n) != 0) return -1;
        if (n < 1ULL || n > 65536ULL) {
            ds_err(p, "E2001", nt, "fixed array length must be between 1 and 65536 (got %llu)",
                   (unsigned long long)n);
            return -1;
        }
        if (ds_expect(p, DS_RBRACK, "']'") != 0) return -1;
        out_ty->kind = DS_TY_ARRAY;
        out_ty->arr_len = (int)n;
        out_ty->elem_kind = elem.kind;
        return 0;
    }
    if (t->kind == DS_KW_WORD) {
        ds_bump(p);
        out_ty->kind = DS_TY_WORD;
        return 0;
    }
    if (t->kind == DS_IDENT) {
        if (ds_tok_eq(t, "i64")) {
            ds_bump(p);
            out_ty->kind = DS_TY_I64;
            return 0;
        }
        if (ds_tok_eq(t, "f64")) {
            ds_bump(p);
            out_ty->kind = DS_TY_F64;
            return 0;
        }
        if (ds_tok_eq(t, "u64") || ds_tok_eq(t, "u32") || ds_tok_eq(t, "u16") ||
            ds_tok_eq(t, "u8")  || ds_tok_eq(t, "i32") ||
            ds_tok_eq(t, "bool") || ds_tok_eq(t, "usize") || ds_tok_eq(t, "bytes")) {
            ds_bump(p);
            out_ty->kind = DS_TY_WORD;
            return 0;
        }
        if (ds_tok_eq(t, "str")) {
            ds_bump(p);
            out_ty->kind = DS_TY_STR;
            return 0;
        }
        if (ds_tok_eq(t, "void")) {
            ds_bump(p);
            out_ty->kind = DS_TY_VOID;
            return 0;
        }
        int si = ds_find_struct(p, t->ptr, t->len);
        if (si >= 0) {
            ds_bump(p);
            out_ty->kind = DS_TY_STRUCT;
            out_ty->struct_idx = si;
            return 0;
        }
        int ei = ds_find_enum(p, t->ptr, t->len);
        if (ei >= 0) {
            ds_bump(p);
            out_ty->kind = DS_TY_WORD;
            return 0;
        }
        ds_err(p, "E3002", t, "unknown type '%.*s'", (int)t->len, t->ptr);
        return -1;
    }
    char got[48];
    ds_tok_desc(t, got, sizeof(got));
    ds_err(p, "E2001", t, "expected type name, found %s", got);
    return -1;
}

static int ds_skip_balanced_braces(DsParser *p) {
    const DsTok *open = ds_peek(p);
    if (ds_expect(p, DS_LBRACE, "'{'") != 0) return -1;
    int depth = 1;
    while (depth > 0 && ds_peek(p)->kind != DS_EOF) {
        DsTokKind k = ds_bump(p)->kind;
        if (k == DS_LBRACE) depth++;
        else if (k == DS_RBRACE) depth--;
    }
    if (depth != 0) {
        ds_err(p, "E2001", open, "unclosed '{'");
        return -1;
    }
    return 0;
}

/* -------------------------------------------------------------------------
 * Pass 1: Collect top-level word, const, enum, struct, fn, impl signatures
 * ------------------------------------------------------------------------- */
static int ds_parse_fn_header(DsParser *p, int impl_struct_idx, DsFnSig *sig) {
    memset(sig, 0, sizeof(*sig));
    sig->struct_idx = impl_struct_idx;
    sig->ret_ty.kind = DS_TY_VOID;
    sig->ret_ty.struct_idx = -1;

    if (ds_expect(p, DS_KW_FN, "'fn'") != 0) return -1;
    const DsTok *nt = ds_peek(p);
    if (nt->kind != DS_IDENT) {
        ds_err(p, "E2001", nt, "expected function name");
        return -1;
    }
    if (nt->len >= sizeof(sig->name)) {
        ds_err(p, "E2001", nt, "function name too long");
        return -1;
    }
    memcpy(sig->name, nt->ptr, nt->len);
    sig->name[nt->len] = '\0';
    if (impl_struct_idx >= 0) {
        snprintf(sig->mangled, sizeof(sig->mangled), "_m_%.24s_%.24s",
                 p->structs[impl_struct_idx].name, sig->name);
    } else {
        snprintf(sig->mangled, sizeof(sig->mangled), "%s", sig->name);
    }
    ds_bump(p);

    if (ds_expect(p, DS_LPAREN, "'('") != 0) return -1;
    int first = 1;
    while (ds_peek(p)->kind != DS_RPAREN && ds_peek(p)->kind != DS_EOF) {
        if (!first) {
            if (ds_expect(p, DS_COMMA, "',' or ')'") != 0) return -1;
            if (ds_peek(p)->kind == DS_RPAREN) break;
        }
        first = 0;

        /* Handle self / mut self inside impl */
        if (impl_struct_idx >= 0 && sig->n_params == 0 && !sig->has_self) {
            if (ds_peek(p)->kind == DS_KW_MUT && ds_peek_at(p, 1u)->kind == DS_KW_SELF) {
                ds_bump(p);
                ds_bump(p);
                sig->has_self = 1;
                if (ds_peek(p)->kind == DS_COLON) {
                    ds_bump(p);
                    DsType sty;
                    if (ds_parse_type(p, &sty) != 0) return -1;
                }
                continue;
            }
            if (ds_peek(p)->kind == DS_KW_SELF) {
                ds_bump(p);
                sig->has_self = 1;
                if (ds_peek(p)->kind == DS_COLON) {
                    ds_bump(p);
                    DsType sty;
                    if (ds_parse_type(p, &sty) != 0) return -1;
                }
                continue;
            }
        }

        if (ds_peek(p)->kind == DS_KW_MUT) ds_bump(p);
        const DsTok *pt = ds_peek(p);
        if (pt->kind != DS_IDENT) {
            ds_err(p, "E2001", pt, "expected parameter name");
            return -1;
        }
        if (sig->n_params >= 16) {
            ds_err(p, "E2001", pt, "function '%s' has too many parameters (max 16)", sig->name);
            return -1;
        }
        DsParam *pr = &sig->params[sig->n_params++];
        memset(pr, 0, sizeof(*pr));
        size_t pl = pt->len < sizeof(pr->name) - 1u ? pt->len : sizeof(pr->name) - 1u;
        memcpy(pr->name, pt->ptr, pl);
        pr->name[pl] = '\0';
        pr->ty.kind = DS_TY_WORD;
        pr->ty.struct_idx = -1;
        ds_bump(p);

        if (ds_peek(p)->kind == DS_COLON) {
            ds_bump(p);
            if (ds_parse_type(p, &pr->ty) != 0) return -1;
        }
    }
    if (ds_expect(p, DS_RPAREN, "')'") != 0) return -1;

    if (ds_peek(p)->kind == DS_ARROW) {
        ds_bump(p);
        if (ds_parse_type(p, &sig->ret_ty) != 0) return -1;
        sig->has_ret = (sig->ret_ty.kind != DS_TY_VOID) ? 1 : 0;
    } else {
        sig->has_ret = 0;
    }
    return 0;
}

static int ds_pass1_scan(DsParser *p) {
    p->pos = 0u;
    snprintf(p->word_name, sizeof(p->word_name), "u64");
    p->word_mask = 0xFFFFFFFFFFFFFFFFULL;

    /* Pass 1A: word, enum, struct, const (so types/consts exist before fn signatures!) */
    while (ds_peek(p)->kind != DS_EOF) {
        const DsTok *t = ds_peek(p);
        if (t->kind == DS_KW_PUB) { ds_bump(p); t = ds_peek(p); }

        if (t->kind == DS_KW_WORD) {
            ds_bump(p);
            const DsTok *wt = ds_peek(p);
            if (wt->kind != DS_IDENT) {
                ds_err(p, "E2001", wt, "expected word width (u8, u16, u32, or u64)");
                return -1;
            }
            if (ds_tok_eq(wt, "u8"))       { snprintf(p->word_name, sizeof(p->word_name), "u8");  p->word_mask = 0xFFULL; }
            else if (ds_tok_eq(wt, "u16")) { snprintf(p->word_name, sizeof(p->word_name), "u16"); p->word_mask = 0xFFFFULL; }
            else if (ds_tok_eq(wt, "u32")) { snprintf(p->word_name, sizeof(p->word_name), "u32"); p->word_mask = 0xFFFFFFFFULL; }
            else if (ds_tok_eq(wt, "u64")) { snprintf(p->word_name, sizeof(p->word_name), "u64"); p->word_mask = 0xFFFFFFFFFFFFFFFFULL; }
            else {
                ds_err(p, "E2001", wt, "unsupported word width '%.*s'", (int)wt->len, wt->ptr);
                return -1;
            }
            p->word_declared = 1;
            ds_bump(p);
            if (ds_expect(p, DS_SEMI, "';' after word declaration") != 0) return -1;
            continue;
        }
        if (t->kind == DS_KW_ENUM) {
            ds_bump(p);
            const DsTok *nt = ds_peek(p);
            if (nt->kind != DS_IDENT) {
                ds_err(p, "E2001", nt, "expected enum name");
                return -1;
            }
            if (p->n_enums >= 128) {
                ds_err(p, "E2001", nt, "too many enum definitions (max 128)");
                return -1;
            }
            DsEnumDef *ed = &p->enums[p->n_enums++];
            memset(ed, 0, sizeof(*ed));
            size_t nl = nt->len < sizeof(ed->name) - 1u ? nt->len : sizeof(ed->name) - 1u;
            memcpy(ed->name, nt->ptr, nl);
            ed->name[nl] = '\0';
            ds_bump(p);
            if (ds_expect(p, DS_LBRACE, "'{' after enum name") != 0) return -1;
            uint64_t next_val = 0ULL;
            while (ds_peek(p)->kind != DS_RBRACE && ds_peek(p)->kind != DS_EOF) {
                const DsTok *vt = ds_peek(p);
                if (vt->kind != DS_IDENT) {
                    ds_err(p, "E2001", vt, "expected enum variant name");
                    return -1;
                }
                if (ed->n_vars >= 128) {
                    ds_err(p, "E2001", vt, "too many variants in enum '%s' (max 128)", ed->name);
                    return -1;
                }
                DsEnumVar *ev = &ed->vars[ed->n_vars++];
                size_t vl = vt->len < sizeof(ev->name) - 1u ? vt->len : sizeof(ev->name) - 1u;
                memcpy(ev->name, vt->ptr, vl);
                ev->name[vl] = '\0';
                ds_bump(p);
                if (ds_peek(p)->kind == DS_ASSIGN) {
                    ds_bump(p);
                    if (ds_eval_const_expr(p, &next_val) != 0) return -1;
                }
                ev->val = next_val & p->word_mask;
                next_val = (next_val + 1ULL) & p->word_mask;
                if (ds_peek(p)->kind == DS_COMMA) {
                    ds_bump(p);
                } else if (ds_peek(p)->kind != DS_RBRACE) {
                    ds_err(p, "E2001", ds_peek(p), "expected ',' or '}' in enum '%s'", ed->name);
                    return -1;
                }
            }
            if (ds_expect(p, DS_RBRACE, "'}' after enum body") != 0) return -1;
            if (ds_peek(p)->kind == DS_SEMI) ds_bump(p);
            continue;
        }
        if (t->kind == DS_KW_STRUCT) {
            ds_bump(p);
            const DsTok *nt = ds_peek(p);
            if (nt->kind != DS_IDENT) {
                ds_err(p, "E2001", nt, "expected struct name");
                return -1;
            }
            if (p->n_structs >= 128) {
                ds_err(p, "E2001", nt, "too many struct definitions (max 128)");
                return -1;
            }
            DsStructDef *sd = &p->structs[p->n_structs++];
            memset(sd, 0, sizeof(*sd));
            size_t nl = nt->len < sizeof(sd->name) - 1u ? nt->len : sizeof(sd->name) - 1u;
            memcpy(sd->name, nt->ptr, nl);
            sd->name[nl] = '\0';
            ds_bump(p);
            if (ds_expect(p, DS_LBRACE, "'{' after struct name") != 0) return -1;
            while (ds_peek(p)->kind != DS_RBRACE && ds_peek(p)->kind != DS_EOF) {
                if (ds_peek(p)->kind == DS_KW_PUB) ds_bump(p);
                const DsTok *ft = ds_peek(p);
                if (ft->kind != DS_IDENT) {
                    ds_err(p, "E2001", ft, "expected struct field name");
                    return -1;
                }
                if (sd->n_fields >= 32) {
                    ds_err(p, "E2001", ft, "too many fields in struct '%s' (max 32)", sd->name);
                    return -1;
                }
                if (ds_find_field(sd, ft->ptr, ft->len) >= 0) {
                    ds_err(p, "E2001", ft, "duplicate field '%.*s' in struct '%s'",
                           (int)ft->len, ft->ptr, sd->name);
                    return -1;
                }
                DsField *fl = &sd->fields[sd->n_fields++];
                size_t flen = ft->len < sizeof(fl->name) - 1u ? ft->len : sizeof(fl->name) - 1u;
                memcpy(fl->name, ft->ptr, flen);
                fl->name[flen] = '\0';
                ds_bump(p);
                if (ds_expect(p, DS_COLON, "':' after field name") != 0) return -1;
                DsType fty;
                if (ds_parse_type(p, &fty) != 0) return -1;
                if (!ds_ty_is_scalar(fty.kind)) {
                    ds_err(p, "E2001", ft, "struct field '%s' must have scalar word, i64, f64, or str type", fl->name);
                    return -1;
                }
                fl->kind = fty.kind;
                if (ds_peek(p)->kind == DS_COMMA) {
                    ds_bump(p);
                } else if (ds_peek(p)->kind != DS_RBRACE) {
                    ds_err(p, "E2001", ds_peek(p), "expected ',' or '}' in struct '%s'", sd->name);
                    return -1;
                }
            }
            if (ds_expect(p, DS_RBRACE, "'}' after struct body") != 0) return -1;
            if (ds_peek(p)->kind == DS_SEMI) ds_bump(p);
            continue;
        }
        if (t->kind == DS_KW_CONST) {
            ds_bump(p);
            const DsTok *nt = ds_peek(p);
            if (nt->kind != DS_IDENT) {
                ds_err(p, "E2001", nt, "expected const name");
                return -1;
            }
            if (p->n_consts >= 512) {
                ds_err(p, "E2001", nt, "too many const declarations (max 512)");
                return -1;
            }
            ds_bump(p);
            int has_ann = 0;
            DsType cty;
            memset(&cty, 0, sizeof(cty));
            cty.struct_idx = -1;
            if (ds_peek(p)->kind == DS_COLON) {
                ds_bump(p);
                if (ds_parse_type(p, &cty) != 0) return -1;
                has_ann = 1;
            }
            if (ds_expect(p, DS_ASSIGN, "'=' in const declaration") != 0) return -1;
            uint64_t val = 0ULL;
            DsTyKind eval_kind = DS_TY_WORD;
            if (ds_eval_const_expr_t(p, &val, &eval_kind) != 0) return -1;
            if (ds_expect(p, DS_SEMI, "';' after const declaration") != 0) return -1;
            DsConst *cn = &p->consts[p->n_consts++];
            size_t nl = nt->len < sizeof(cn->name) - 1u ? nt->len : sizeof(cn->name) - 1u;
            memcpy(cn->name, nt->ptr, nl);
            cn->name[nl] = '\0';
            cn->kind = has_ann ? cty.kind : eval_kind;
            if (cn->kind == DS_TY_F64 && eval_kind != DS_TY_F64) {
                val = ds_d2u(eval_kind == DS_TY_I64 ? (double)(int64_t)val : (double)val);
            }
            cn->val = val;
            continue;
        }
        if (t->kind == DS_KW_FN) {
            ds_bump(p);
            while (ds_peek(p)->kind != DS_LBRACE && ds_peek(p)->kind != DS_EOF) ds_bump(p);
            if (ds_skip_balanced_braces(p) != 0) return -1;
            continue;
        }
        if (t->kind == DS_KW_IMPL) {
            ds_bump(p);
            while (ds_peek(p)->kind != DS_LBRACE && ds_peek(p)->kind != DS_EOF) ds_bump(p);
            if (ds_skip_balanced_braces(p) != 0) return -1;
            continue;
        }
        if (t->kind == DS_LBRACE) {
            if (ds_skip_balanced_braces(p) != 0) return -1;
        } else {
            ds_bump(p);
        }
    }

    /* Pass 1B: Collect all fn and impl method signatures (now all structs/enums are known!) */
    p->pos = 0u;
    while (ds_peek(p)->kind != DS_EOF) {
        const DsTok *t = ds_peek(p);
        if (t->kind == DS_KW_PUB) { ds_bump(p); t = ds_peek(p); }

        if (t->kind == DS_KW_WORD || t->kind == DS_KW_CONST) {
            while (ds_peek(p)->kind != DS_SEMI && ds_peek(p)->kind != DS_EOF) ds_bump(p);
            if (ds_peek(p)->kind == DS_SEMI) ds_bump(p);
            continue;
        }
        if (t->kind == DS_KW_ENUM || t->kind == DS_KW_STRUCT) {
            ds_bump(p);
            while (ds_peek(p)->kind != DS_LBRACE && ds_peek(p)->kind != DS_EOF) ds_bump(p);
            if (ds_skip_balanced_braces(p) != 0) return -1;
            if (ds_peek(p)->kind == DS_SEMI) ds_bump(p);
            continue;
        }
        if (t->kind == DS_KW_FN) {
            if (p->n_fns >= 512) {
                ds_err(p, "E2001", t, "too many functions (max 512)");
                return -1;
            }
            DsFnSig *sig = &p->fns[p->n_fns++];
            if (ds_parse_fn_header(p, -1, sig) != 0) return -1;
            if (ds_skip_balanced_braces(p) != 0) return -1;
            continue;
        }
        if (t->kind == DS_KW_IMPL) {
            ds_bump(p);
            const DsTok *st = ds_peek(p);
            if (st->kind != DS_IDENT) {
                ds_err(p, "E2001", st, "expected struct name after 'impl'");
                return -1;
            }
            int si = ds_find_struct(p, st->ptr, st->len);
            if (si < 0) {
                ds_err(p, "E3002", st, "impl for undefined struct '%.*s'", (int)st->len, st->ptr);
                return -1;
            }
            ds_bump(p);
            if (ds_expect(p, DS_LBRACE, "'{' after impl target") != 0) return -1;
            while (ds_peek(p)->kind != DS_RBRACE && ds_peek(p)->kind != DS_EOF) {
                if (ds_peek(p)->kind == DS_KW_PUB) ds_bump(p);
                if (ds_peek(p)->kind != DS_KW_FN) {
                    ds_err(p, "E2001", ds_peek(p), "expected 'fn' inside impl '%s'", p->structs[si].name);
                    return -1;
                }
                if (p->n_fns >= 512) {
                    ds_err(p, "E2001", ds_peek(p), "too many functions (max 512)");
                    return -1;
                }
                DsFnSig *sig = &p->fns[p->n_fns++];
                if (ds_parse_fn_header(p, si, sig) != 0) return -1;
                if (ds_skip_balanced_braces(p) != 0) return -1;
            }
            if (ds_expect(p, DS_RBRACE, "'}' after impl body") != 0) return -1;
            continue;
        }
        if (t->kind == DS_LBRACE) {
            if (ds_skip_balanced_braces(p) != 0) return -1;
        } else {
            ds_bump(p);
        }
    }
    return 0;
}

/* -------------------------------------------------------------------------
 * Pass 2: Full Recursive Descent + Strict Semantics + Canonical .jds Emit
 * ------------------------------------------------------------------------- */
static int ds_parse_expr(DsParser *p, DsBuf *pre, DsBuf *expr, DsType *out_ty);
static int ds_parse_block(DsParser *p, DsBuf *out, const char *assign_target, int *out_assigned, DsType *out_ty, int allow_tail);
static int ds_parse_stmt(DsParser *p, DsBuf *out, int is_tail_pos, const char *assign_target, int *out_assigned, DsType *out_ty, int *out_tail_freed);

/* Emit balanced binary if-tree for dynamic array read: sets target = _a_<canon>_<idx> */
static void ds_emit_arr_read_tree(DsBuf *out, const char *canon, const char *idx_var, const char *dst_var, int lo, int hi) {
    if (lo + 1 == hi) {
        ds_buf_fmt(out, "%s=", dst_var);
        ds_emit_arr_slot(out, canon, lo);
        ds_buf_cstr(out, ";\n");
        return;
    }
    int mid = lo + (hi - lo) / 2;
    ds_buf_fmt(out, "if %s<%d{\n", idx_var, mid);
    ds_emit_arr_read_tree(out, canon, idx_var, dst_var, lo, mid);
    ds_buf_cstr(out, "}else{\n");
    ds_emit_arr_read_tree(out, canon, idx_var, dst_var, mid, hi);
    ds_buf_cstr(out, "}\n");
}

/* Emit typed assignment: lhs op= rhs (handles f64 & i64 compound ops cleanly) */
static int ds_emit_typed_assign(
    DsParser *p,
    const DsTok *tok,
    DsBuf *out,
    const char *lhs,
    DsTyKind lhs_kind,
    DsTokKind opk,
    const char *rhs_data,
    size_t rhs_len
) {
    if (opk == DS_ASSIGN) {
        ds_buf_fmt(out, "%s=(", lhs);
        ds_buf_append(out, rhs_data, rhs_len);
        ds_buf_cstr(out, ");\n");
        return 0;
    }
    if (lhs_kind == DS_TY_F64) {
        const char *fn = NULL;
        if (opk == DS_ADD_EQ) fn = "f64_add";
        else if (opk == DS_SUB_EQ) fn = "f64_sub";
        else if (opk == DS_MUL_EQ) fn = "f64_mul";
        else if (opk == DS_DIV_EQ) fn = "f64_div";
        else {
            ds_err(p, "E2001", tok, "compound modulo '%%=' is not supported on f64");
            return -1;
        }
        ds_buf_fmt(out, "%s=%s(%s,(", lhs, fn, lhs);
        ds_buf_append(out, rhs_data, rhs_len);
        ds_buf_cstr(out, "));\n");
        return 0;
    }
    if (lhs_kind == DS_TY_I64 && (opk == DS_DIV_EQ || opk == DS_MOD_EQ)) {
        const char *fn = (opk == DS_DIV_EQ) ? "i64_div" : "i64_mod";
        ds_buf_fmt(out, "%s=%s(%s,(", lhs, fn, lhs);
        ds_buf_append(out, rhs_data, rhs_len);
        ds_buf_cstr(out, "));\n");
        return 0;
    }
    const char *ops = NULL;
    switch (opk) {
        case DS_ADD_EQ: ops = "+="; break;
        case DS_SUB_EQ: ops = "-="; break;
        case DS_MUL_EQ: ops = "*="; break;
        case DS_DIV_EQ: ops = "/="; break;
        case DS_MOD_EQ: ops = "%="; break;
        default: ops = "="; break;
    }
    ds_buf_fmt(out, "%s%s(", lhs, ops);
    ds_buf_append(out, rhs_data, rhs_len);
    ds_buf_cstr(out, ");\n");
    return 0;
}

static void ds_merge_branch_ty(DsType *dst, DsTyKind src) {
    if (!dst) return;
    if (src == DS_TY_STR || src == DS_TY_F64 || src == DS_TY_I64) {
        if (dst->kind == DS_TY_WORD || dst->kind == DS_TY_VOID) dst->kind = src;
    }
}

static int ds_has_large_arrays_from_depth(const DsParser *p, int min_depth) {
    for (int i = p->n_vars - 1; i >= 0; i--) {
        if (p->vars[i].scope_depth < min_depth) break;
        if (p->vars[i].ty.kind == DS_TY_ARRAY && p->vars[i].ty.arr_len > 64) return 1;
    }
    return 0;
}

static void ds_emit_free_large_arrays_from_depth(const DsParser *p, DsBuf *out, int min_depth) {
    for (int i = p->n_vars - 1; i >= 0; i--) {
        if (p->vars[i].scope_depth < min_depth) break;
        if (p->vars[i].ty.kind == DS_TY_ARRAY && p->vars[i].ty.arr_len > 64) {
            ds_buf_fmt(out, "bytes_free(%s);\n", p->vars[i].canon);
        }
    }
}

static int ds_span_is_match_temp(const DsParser *p, size_t start, size_t end) {
    while (start + 2u <= end && p->toks[start].kind == DS_LPAREN && p->toks[end - 1u].kind == DS_RPAREN) {
        start++; end--;
    }
    if (end != start + 1u) return 0;
    const DsTok *t = &p->toks[start];
    if (t->kind != DS_IDENT || t->len < 3u) return 0;
    if (t->ptr[0] != '_' || t->ptr[1] != 'm') return 0;
    for (size_t k = 2u; k < t->len; k++) {
        if (t->ptr[k] < '0' || t->ptr[k] > '9') return 0;
    }
    return 1;
}

static int ds_is_low_entropy_const_span(
    const DsParser *p,
    size_t start,
    size_t end,
    DsTyKind ty,
    uint64_t *out_val,
    const DsTok **out_tok
) {
    if (ty == DS_TY_F64 || ty == DS_TY_STR) return 0;
    while (start + 2u <= end && p->toks[start].kind == DS_LPAREN && p->toks[end - 1u].kind == DS_RPAREN) {
        int depth = 0, wraps_all = 1;
        for (size_t k = start; k + 1u < end; k++) {
            if (p->toks[k].kind == DS_LPAREN) depth++;
            else if (p->toks[k].kind == DS_RPAREN) depth--;
            if (depth == 0) { wraps_all = 0; break; }
        }
        if (!wraps_all) break;
        start++; end--;
    }
    if (end != start + 1u) return 0;
    const DsTok *t = &p->toks[start];
    if (t->kind == DS_NUM) {
        if (t->num >= 2ULL && t->num <= 65535ULL) {
            *out_val = t->num;
            *out_tok = t;
            return 1;
        }
        return 0;
    }
    if (t->kind == DS_IDENT) {
        int ci = ds_find_const(p, t->ptr, t->len);
        if (ci >= 0 && p->consts[ci].kind != DS_TY_F64) {
            uint64_t v = p->consts[ci].val;
            if (v >= 2ULL && v <= 65535ULL) {
                *out_val = v;
                *out_tok = t;
                return 1;
            }
        }
    }
    return 0;
}

static int ds_record_low_entropy(DsParser *p, const DsTok *tok, uint64_t val, int is_ne) {
    if (!p->in_fn) return 0;
    if (p->audit_collect) {
        if (p->n_findings >= p->cap_findings) {
            int ncap = p->cap_findings ? p->cap_findings * 2 : 32;
            DsAuditFinding *nf = (DsAuditFinding *)realloc(p->findings, (size_t)ncap * sizeof(DsAuditFinding));
            if (!nf) return 0;
            p->findings = nf;
            p->cap_findings = ncap;
        }
        DsAuditFinding *f = &p->findings[p->n_findings++];
        memset(f, 0, sizeof(*f));
        snprintf(f->fn_name, sizeof(f->fn_name), "%s", p->cur_fn_name[0] ? p->cur_fn_name : "<fn>");
        f->line = (tok && tok->line) ? tok->line : 1u;
        f->col = (tok && tok->col) ? tok->col : 1u;
        f->val = val;
        f->is_ne = is_ne;
        return 0;
    }
    if (ds_strict_secret_entropy_enabled()) {
        ds_err(p, "E4001", tok,
               "function '%s' compares against low-entropy constant %llu (<=16-bit); "
               "vulnerable to offline brute-force in Tier 1 --fir. "
               "Use a >=64-bit secret or move to Tier 3 --fir-enclave.",
               p->cur_fn_name[0] ? p->cur_fn_name : "<fn>",
               (unsigned long long)val);
        return -1;
    }
    return 0;
}

/* Emit balanced binary if-tree for dynamic array write: _a_<canon>_<idx> op= val_var */
static int ds_emit_arr_write_tree(
    DsParser *p,
    const DsTok *tok,
    DsBuf *out,
    const char *canon,
    DsTyKind elem_kind,
    DsTokKind opk,
    const char *idx_var,
    const char *val_var,
    int lo,
    int hi
) {
    if (lo + 1 == hi) {
        char slot[80];
        snprintf(slot, sizeof(slot), "_a_%.28s_%d", canon, lo);
        return ds_emit_typed_assign(p, tok, out, slot, elem_kind, opk, val_var, strlen(val_var));
    }
    int mid = lo + (hi - lo) / 2;
    ds_buf_fmt(out, "if %s<%d{\n", idx_var, mid);
    if (ds_emit_arr_write_tree(p, tok, out, canon, elem_kind, opk, idx_var, val_var, lo, mid) != 0) return -1;
    ds_buf_cstr(out, "}else{\n");
    if (ds_emit_arr_write_tree(p, tok, out, canon, elem_kind, opk, idx_var, val_var, mid, hi) != 0) return -1;
    ds_buf_cstr(out, "}\n");
    return 0;
}

static const char *ds_assign_op_str(DsTokKind k) {
    switch (k) {
        case DS_ASSIGN: return "=";
        case DS_ADD_EQ: return "+=";
        case DS_SUB_EQ: return "-=";
        case DS_MUL_EQ: return "*=";
        case DS_DIV_EQ: return "/=";
        case DS_MOD_EQ: return "%=";
        default: return NULL;
    }
}

/* Parse struct literal: StructName { f1: e1, f2: e2, } into field_exprs[0..n_fields-1] */
static int ds_parse_struct_lit(DsParser *p, int si, DsBuf *pre, DsBuf field_exprs[32], const DsTok *name_tok) {
    const DsStructDef *sd = &p->structs[si];
    uint8_t seen[32];
    memset(seen, 0, sizeof(seen));
    for (int f = 0; f < sd->n_fields; f++) ds_buf_init(&field_exprs[f]);

    if (ds_expect(p, DS_LBRACE, "'{' in struct literal") != 0) goto fail;
    while (ds_peek(p)->kind != DS_RBRACE && ds_peek(p)->kind != DS_EOF) {
        const DsTok *ft = ds_peek(p);
        if (ft->kind != DS_IDENT) {
            ds_err(p, "E2001", ft, "expected field name in struct '%s' literal", sd->name);
            goto fail;
        }
        int fi = ds_find_field(sd, ft->ptr, ft->len);
        if (fi < 0) {
            ds_err(p, "E3002", ft, "unknown field '%.*s' on struct '%s'",
                   (int)ft->len, ft->ptr, sd->name);
            goto fail;
        }
        if (seen[fi]) {
            ds_err(p, "E2001", ft, "duplicate field '%s' in struct '%s' literal", sd->fields[fi].name, sd->name);
            goto fail;
        }
        ds_bump(p);
        if (ds_expect(p, DS_COLON, "':' after struct field name") != 0) goto fail;
        DsType ety;
        int saved_nsl = p->no_struct_lit;
        DsTyKind saved_exp = p->expected_ty_kind;
        p->no_struct_lit = 0;
        p->expected_ty_kind = sd->fields[fi].kind;
        int rc = ds_parse_expr(p, pre, &field_exprs[fi], &ety);
        p->no_struct_lit = saved_nsl;
        p->expected_ty_kind = saved_exp;
        if (rc != 0) goto fail;
        seen[fi] = 1u;
        if (ds_peek(p)->kind == DS_COMMA) {
            ds_bump(p);
        } else if (ds_peek(p)->kind != DS_RBRACE) {
            ds_err(p, "E2001", ds_peek(p), "expected ',' or '}' in struct literal");
            goto fail;
        }
    }
    if (ds_expect(p, DS_RBRACE, "'}' after struct literal") != 0) goto fail;
    for (int f = 0; f < sd->n_fields; f++) {
        if (!seen[f]) {
            ds_err(p, "E2001", name_tok, "missing field '%s' in struct '%s' literal",
                   sd->fields[f].name, sd->name);
            goto fail;
        }
    }
    return 0;

fail:
    for (int f = 0; f < sd->n_fields; f++) ds_buf_free(&field_exprs[f]);
    return -1;
}

/* Parse argument list (arg0, arg1, ...) and validate arity + expand struct args for user fns */
static int ds_parse_call_args(
    DsParser *p,
    const DsTok *call_tok,
    const char *call_name,
    const DsFnSig *sig,
    int expected_argc,
    int is_builtin,
    const char *self_canon,
    int self_struct_idx,
    DsBuf *pre,
    DsBuf *out_call
) {
    if (ds_expect(p, DS_LPAREN, "'('") != 0) return -1;

    DsBuf arg_exprs[16];
    DsType arg_tys[16];
    int arg_struct_var[16];
    DsBuf arg_struct_fields[16][32];
    int arg_is_slit[16];
    int n_args = 0;
    for (int i = 0; i < 16; i++) {
        ds_buf_init(&arg_exprs[i]);
        memset(&arg_tys[i], 0, sizeof(arg_tys[i]));
        arg_tys[i].struct_idx = -1;
        arg_struct_var[i] = -1;
        arg_is_slit[i] = 0;
    }

    int saved_nsl = p->no_struct_lit;
    p->no_struct_lit = 0;

    int first = 1;
    while (ds_peek(p)->kind != DS_RPAREN && ds_peek(p)->kind != DS_EOF) {
        if (!first) {
            if (ds_expect(p, DS_COMMA, "',' or ')'") != 0) goto fail;
            if (ds_peek(p)->kind == DS_RPAREN) break;
        }
        first = 0;
        if (n_args >= 16) {
            ds_err(p, "E2001", ds_peek(p), "too many call arguments (max 16)");
            goto fail;
        }
        /* Check if argument is a struct literal `P { ... }` */
        if (ds_peek(p)->kind == DS_IDENT && ds_peek_at(p, 1u)->kind == DS_LBRACE) {
            int si = ds_find_struct(p, ds_peek(p)->ptr, ds_peek(p)->len);
            if (si >= 0) {
                const DsTok *st = ds_bump(p);
                if (ds_parse_struct_lit(p, si, pre, arg_struct_fields[n_args], st) != 0) goto fail;
                arg_tys[n_args].kind = DS_TY_STRUCT;
                arg_tys[n_args].struct_idx = si;
                arg_is_slit[n_args] = 1;
                n_args++;
                continue;
            }
        }
        /* Check if argument is a bare struct variable */
        if (ds_peek(p)->kind == DS_IDENT &&
            (ds_peek_at(p, 1u)->kind == DS_COMMA || ds_peek_at(p, 1u)->kind == DS_RPAREN)) {
            int vi = ds_find_var(p, ds_peek(p)->ptr, ds_peek(p)->len);
            if (vi >= 0 && p->vars[vi].ty.kind == DS_TY_STRUCT) {
                ds_bump(p);
                arg_tys[n_args] = p->vars[vi].ty;
                arg_struct_var[n_args] = vi;
                n_args++;
                continue;
            }
        }
        DsTyKind saved_exp = p->expected_ty_kind;
        p->expected_ty_kind = (sig && n_args < sig->n_params) ? sig->params[n_args].ty.kind : DS_TY_WORD;
        int arc_e = ds_parse_expr(p, pre, &arg_exprs[n_args], &arg_tys[n_args]);
        p->expected_ty_kind = saved_exp;
        if (arc_e != 0) goto fail;
        n_args++;
    }
    p->no_struct_lit = saved_nsl;

    if (ds_expect(p, DS_RPAREN, "')'") != 0) goto fail;

    int want = sig ? sig->n_params : expected_argc;
    if (n_args != want) {
        ds_err(p, "E3001", call_tok, "%s '%s' expects %d argument%s, got %d",
               is_builtin ? "builtin" : "function",
               call_name, want, (want == 1) ? "" : "s", n_args);
        goto fail;
    }

    if (sig) {
        for (int i = 0; i < n_args; i++) {
            if (sig->params[i].ty.kind == DS_TY_STRUCT) {
                if (arg_tys[i].kind != DS_TY_STRUCT ||
                    arg_tys[i].struct_idx != sig->params[i].ty.struct_idx) {
                    ds_err(p, "E2001", call_tok, "argument %d of '%s' must be struct '%s'",
                           i + 1, call_name, p->structs[sig->params[i].ty.struct_idx].name);
                    goto fail;
                }
            } else if (arg_tys[i].kind == DS_TY_STRUCT) {
                ds_err(p, "E2001", call_tok, "unexpected struct argument %d to '%s'", i + 1, call_name);
                goto fail;
            }
        }
    }

    /* Special handling for print(arg) -> print_str / print_i64 / print_f64 / print */
    if (is_builtin && strcmp(call_name, "print") == 0) {
        if (arg_tys[0].kind == DS_TY_STR) {
            ds_buf_cstr(out_call, "print_str(");
        } else if (arg_tys[0].kind == DS_TY_I64) {
            ds_buf_cstr(out_call, "print_i64(");
        } else if (arg_tys[0].kind == DS_TY_F64) {
            ds_buf_cstr(out_call, "print_f64(");
        } else {
            ds_buf_cstr(out_call, "print(");
        }
        ds_buf_append(out_call, arg_exprs[0].data, arg_exprs[0].len);
        ds_buf_ch(out_call, ')');
        goto ok;
    }
    if (is_builtin && strcmp(call_name, "assert") == 0) {
        ds_buf_cstr(out_call, "__fir_assert((");
        ds_buf_append(out_call, arg_exprs[0].data, arg_exprs[0].len);
        ds_buf_fmt(out_call, "),%u)", (unsigned)call_tok->line);
        goto ok;
    }

    /* Emit flattened call */
    ds_buf_fmt(out_call, "%s(", sig ? sig->mangled : call_name);
    int emitted_arg = 0;
    if (self_canon && self_struct_idx >= 0) {
        const DsStructDef *sd = &p->structs[self_struct_idx];
        for (int f = 0; f < sd->n_fields; f++) {
            if (emitted_arg++) ds_buf_ch(out_call, ',');
            ds_emit_struct_slot(out_call, self_canon, sd->fields[f].name);
        }
    }
    for (int i = 0; i < n_args; i++) {
        if (arg_tys[i].kind == DS_TY_STRUCT) {
            const DsStructDef *sd = &p->structs[arg_tys[i].struct_idx];
            if (arg_is_slit[i]) {
                for (int f = 0; f < sd->n_fields; f++) {
                    if (emitted_arg++) ds_buf_ch(out_call, ',');
                    ds_buf_append(out_call, arg_struct_fields[i][f].data, arg_struct_fields[i][f].len);
                }
            } else {
                const char *vcanon = p->vars[arg_struct_var[i]].canon;
                for (int f = 0; f < sd->n_fields; f++) {
                    if (emitted_arg++) ds_buf_ch(out_call, ',');
                    ds_emit_struct_slot(out_call, vcanon, sd->fields[f].name);
                }
            }
        } else {
            if (emitted_arg++) ds_buf_ch(out_call, ',');
            ds_buf_append(out_call, arg_exprs[i].data, arg_exprs[i].len);
        }
    }
    ds_buf_ch(out_call, ')');

ok:
    for (int i = 0; i < 16; i++) {
        ds_buf_free(&arg_exprs[i]);
        if (arg_is_slit[i]) {
            int nf = p->structs[arg_tys[i].struct_idx].n_fields;
            for (int f = 0; f < nf; f++) ds_buf_free(&arg_struct_fields[i][f]);
        }
    }
    return 0;

fail:
    p->no_struct_lit = saved_nsl;
    for (int i = 0; i < 16; i++) {
        ds_buf_free(&arg_exprs[i]);
        if (arg_is_slit[i]) {
            int nf = p->structs[arg_tys[i].struct_idx].n_fields;
            for (int f = 0; f < nf; f++) ds_buf_free(&arg_struct_fields[i][f]);
        }
    }
    return -1;
}

/* Parse match as expression or statement (if assign_target != NULL, assigns arm value into assign_target) */
static int ds_parse_match(DsParser *p, DsBuf *out, const char *assign_target, int *out_assigned, DsType *out_ty) {
    if (out_ty) { memset(out_ty, 0, sizeof(*out_ty)); out_ty->struct_idx = -1; }
    if (ds_expect(p, DS_KW_MATCH, "'match'") != 0) return -1;

    DsBuf scr_pre, scr_expr;
    ds_buf_init(&scr_pre);
    ds_buf_init(&scr_expr);
    DsType scr_ty;
    int saved_nsl = p->no_struct_lit;
    p->no_struct_lit = 1;
    int rc = ds_parse_expr(p, &scr_pre, &scr_expr, &scr_ty);
    p->no_struct_lit = saved_nsl;
    if (rc != 0) { ds_buf_free(&scr_pre); ds_buf_free(&scr_expr); return -1; }

    int mid = p->tmp_seq++;
    if (scr_pre.len > 0u) ds_buf_append(out, scr_pre.data, scr_pre.len);
    ds_buf_fmt(out, "let _m%d=(", mid);
    ds_buf_append(out, scr_expr.data, scr_expr.len);
    ds_buf_cstr(out, ");\n");
    ds_buf_free(&scr_pre);
    ds_buf_free(&scr_expr);

    if (ds_expect(p, DS_LBRACE, "'{' after match scrutinee") != 0) return -1;

    int arm_idx = 0;
    int nested_else = 0;
    int seen_wild = 0;
    while (ds_peek(p)->kind != DS_RBRACE && ds_peek(p)->kind != DS_EOF) {
        if (seen_wild) {
            ds_err(p, "E2001", ds_peek(p), "unreachable match arm after '_' wildcard");
            return -1;
        }
        int is_wild = 0;
        uint64_t pats[32];
        int n_pats = 0;

        if (ds_peek(p)->kind == DS_IDENT && ds_tok_eq(ds_peek(p), "_")) {
            ds_bump(p);
            is_wild = 1;
            seen_wild = 1;
        } else {
            for (;;) {
                if (n_pats >= 32) {
                    ds_err(p, "E2001", ds_peek(p), "too many '|' alternatives in match arm (max 32)");
                    return -1;
                }
                uint64_t pv = 0ULL;
                if (ds_eval_const_unary(p, &pv) != 0) return -1;
                pats[n_pats++] = pv;
                if (ds_peek(p)->kind == DS_PIPE) { ds_bump(p); continue; }
                break;
            }
        }

        if (ds_expect(p, DS_FATARROW, "'=>' in match arm") != 0) return -1;

        if (is_wild) {
            if (arm_idx > 0) {
                ds_buf_cstr(out, "else{\n");
            }
        } else {
            if (arm_idx > 0) {
                ds_buf_cstr(out, "else{\n");
                nested_else++;
            }
            if (n_pats == 1) {
                if (scr_ty.kind == DS_TY_F64) {
                    ds_buf_fmt(out, "if f64_eq(_m%d,%llu){\n", mid, (unsigned long long)pats[0]);
                } else {
                    ds_buf_fmt(out, "if _m%d==%llu{\n", mid, (unsigned long long)pats[0]);
                }
            } else {
                ds_buf_cstr(out, "if (");
                for (int pi = 0; pi < n_pats; pi++) {
                    if (pi > 0) ds_buf_ch(out, '+');
                    if (scr_ty.kind == DS_TY_F64) {
                        ds_buf_fmt(out, "f64_eq(_m%d,%llu)", mid, (unsigned long long)pats[pi]);
                    } else {
                        ds_buf_fmt(out, "(_m%d==%llu)", mid, (unsigned long long)pats[pi]);
                    }
                }
                ds_buf_cstr(out, ")!=0{\n");
            }
        }

        int is_blk = (ds_peek(p)->kind == DS_LBRACE);
        if (is_blk) {
            DsType bty;
            memset(&bty, 0, sizeof(bty)); bty.struct_idx = -1;
            if (ds_parse_block(p, out, assign_target, out_assigned, &bty, assign_target != NULL) != 0) return -1;
            ds_merge_branch_ty(out_ty, bty.kind);
        } else {
            DsBuf apre, aexpr;
            ds_buf_init(&apre);
            ds_buf_init(&aexpr);
            DsType aty;
            if (ds_parse_expr(p, &apre, &aexpr, &aty) != 0) {
                ds_buf_free(&apre); ds_buf_free(&aexpr); return -1;
            }
            if (apre.len > 0u) ds_buf_append(out, apre.data, apre.len);
            if (assign_target) {
                ds_buf_fmt(out, "%s=(", assign_target);
                ds_buf_append(out, aexpr.data, aexpr.len);
                ds_buf_cstr(out, ");\n");
                if (out_assigned) *out_assigned = 1;
            } else {
                ds_buf_append(out, aexpr.data, aexpr.len);
                ds_buf_cstr(out, ";\n");
            }
            ds_merge_branch_ty(out_ty, aty.kind);
            ds_buf_free(&apre);
            ds_buf_free(&aexpr);
        }

        if (is_wild) {
            if (arm_idx > 0) ds_buf_cstr(out, "}\n");
        } else {
            ds_buf_cstr(out, "}\n");
        }
        arm_idx++;

        if (ds_peek(p)->kind == DS_COMMA) {
            ds_bump(p);
        } else if (!is_blk && ds_peek(p)->kind != DS_RBRACE) {
            ds_err(p, "E2001", ds_peek(p), "expected ',' or '}' after match arm");
            return -1;
        }
    }

    while (nested_else > 0) {
        ds_buf_cstr(out, "}\n");
        nested_else--;
    }

    if (ds_expect(p, DS_RBRACE, "'}' after match arms") != 0) return -1;
    return 0;
}

/* Parse if/else-if/else chain; if assign_target != NULL, assigns branch tail exprs into assign_target */
static int ds_parse_if_chain(
    DsParser *p,
    DsBuf *out,
    const char *assign_target,
    int *out_assigned,
    DsType *out_ty,
    int allow_tail
) {
    if (ds_expect(p, DS_KW_IF, "'if'") != 0) return -1;

    DsBuf cpre, cexpr;
    ds_buf_init(&cpre);
    ds_buf_init(&cexpr);
    DsType cty;
    int saved_nsl = p->no_struct_lit;
    p->no_struct_lit = 1;
    int rc = ds_parse_expr(p, &cpre, &cexpr, &cty);
    p->no_struct_lit = saved_nsl;
    if (rc != 0) { ds_buf_free(&cpre); ds_buf_free(&cexpr); return -1; }

    if (cpre.len > 0u) ds_buf_append(out, cpre.data, cpre.len);
    ds_buf_cstr(out, "if ");
    ds_buf_append(out, cexpr.data, cexpr.len);
    ds_buf_cstr(out, "{\n");
    ds_buf_free(&cpre);
    ds_buf_free(&cexpr);

    DsType tty;
    memset(&tty, 0, sizeof(tty)); tty.struct_idx = -1;
    if (ds_parse_block(p, out, assign_target, out_assigned, &tty, allow_tail) != 0) return -1;
    ds_merge_branch_ty(out_ty, tty.kind);
    ds_buf_cstr(out, "}");

    if (ds_peek(p)->kind == DS_KW_ELSE) {
        ds_bump(p);
        ds_buf_cstr(out, "else{\n");
        if (ds_peek(p)->kind == DS_KW_IF) {
            DsType ety;
            memset(&ety, 0, sizeof(ety)); ety.struct_idx = -1;
            if (ds_parse_if_chain(p, out, assign_target, out_assigned, &ety, allow_tail) != 0) return -1;
            ds_merge_branch_ty(out_ty, ety.kind);
        } else {
            DsType ety;
            memset(&ety, 0, sizeof(ety)); ety.struct_idx = -1;
            if (ds_parse_block(p, out, assign_target, out_assigned, &ety, allow_tail) != 0) return -1;
            ds_merge_branch_ty(out_ty, ety.kind);
        }
        ds_buf_cstr(out, "}\n");
    } else {
        ds_buf_cstr(out, "\n");
    }
    return 0;
}

static int ds_parse_cast_call(
    DsParser *p,
    const DsTok *ctok,
    DsTyKind target_kind,
    DsBuf *pre,
    DsBuf *expr,
    DsType *out_ty
) {
    if (ds_expect(p, DS_LPAREN, "'('") != 0) return -1;
    if (ds_peek(p)->kind == DS_RPAREN) {
        ds_err(p, "E3001", ctok, "cast '%.*s' expects 1 argument, got 0", (int)ctok->len, ctok->ptr);
        return -1;
    }
    DsBuf sub;
    ds_buf_init(&sub);
    DsType sty;
    int saved_nsl = p->no_struct_lit;
    DsTyKind saved_exp = p->expected_ty_kind;
    p->no_struct_lit = 0;
    p->expected_ty_kind = (target_kind == DS_TY_I64) ? DS_TY_I64 : DS_TY_WORD;
    int rc = ds_parse_expr(p, pre, &sub, &sty);
    p->no_struct_lit = saved_nsl;
    p->expected_ty_kind = saved_exp;
    if (rc != 0) { ds_buf_free(&sub); return -1; }
    if (ds_peek(p)->kind == DS_COMMA) {
        ds_err(p, "E3001", ctok, "cast '%.*s' expects 1 argument", (int)ctok->len, ctok->ptr);
        ds_buf_free(&sub);
        return -1;
    }
    if (ds_expect(p, DS_RPAREN, "')'") != 0) { ds_buf_free(&sub); return -1; }

    if (target_kind == DS_TY_F64) {
        if (sty.kind == DS_TY_F64) {
            ds_buf_ch(expr, '(');
            ds_buf_append(expr, sub.data, sub.len);
            ds_buf_ch(expr, ')');
        } else if (sty.kind == DS_TY_I64) {
            ds_buf_cstr(expr, "i64_to_f64(");
            ds_buf_append(expr, sub.data, sub.len);
            ds_buf_ch(expr, ')');
        } else {
            ds_buf_cstr(expr, "u64_to_f64(");
            ds_buf_append(expr, sub.data, sub.len);
            ds_buf_ch(expr, ')');
        }
        out_ty->kind = DS_TY_F64;
    } else if (target_kind == DS_TY_I64) {
        if (sty.kind == DS_TY_F64) {
            ds_buf_cstr(expr, "f64_to_i64(");
            ds_buf_append(expr, sub.data, sub.len);
            ds_buf_ch(expr, ')');
        } else {
            ds_buf_ch(expr, '(');
            ds_buf_append(expr, sub.data, sub.len);
            ds_buf_ch(expr, ')');
        }
        out_ty->kind = DS_TY_I64;
    } else {
        if (sty.kind == DS_TY_F64) {
            ds_buf_cstr(expr, "f64_to_u64(");
            ds_buf_append(expr, sub.data, sub.len);
            ds_buf_ch(expr, ')');
        } else {
            ds_buf_ch(expr, '(');
            ds_buf_append(expr, sub.data, sub.len);
            ds_buf_ch(expr, ')');
        }
        out_ty->kind = DS_TY_WORD;
    }
    ds_buf_free(&sub);
    return 0;
}

static int ds_parse_primary(DsParser *p, DsBuf *pre, DsBuf *expr, DsType *out_ty) {
    memset(out_ty, 0, sizeof(*out_ty));
    out_ty->kind = DS_TY_WORD;
    out_ty->struct_idx = -1;

    const DsTok *t = ds_peek(p);
    if (t->kind == DS_NUM) {
        ds_buf_fmt(expr, "%llu", (unsigned long long)t->num);
        ds_bump(p);
        return 0;
    }
    if (t->kind == DS_FLOAT) {
        ds_buf_fmt(expr, "%llu", (unsigned long long)t->num);
        out_ty->kind = DS_TY_F64;
        ds_bump(p);
        return 0;
    }
    if (t->kind == DS_KW_WORD && ds_peek_at(p, 1u)->kind == DS_LPAREN) {
        ds_bump(p);
        return ds_parse_cast_call(p, t, DS_TY_WORD, pre, expr, out_ty);
    }
    if (t->kind == DS_KW_TRUE) {
        ds_buf_cstr(expr, "true");
        ds_bump(p);
        return 0;
    }
    if (t->kind == DS_KW_FALSE) {
        ds_buf_cstr(expr, "false");
        ds_bump(p);
        return 0;
    }
    if (t->kind == DS_STR) {
        ds_buf_append(expr, t->ptr, t->len);
        out_ty->kind = DS_TY_STR;
        ds_bump(p);
        return 0;
    }
    if (t->kind == DS_LPAREN) {
        ds_bump(p);
        int saved_nsl = p->no_struct_lit;
        p->no_struct_lit = 0;
        DsBuf inner;
        ds_buf_init(&inner);
        int rc = ds_parse_expr(p, pre, &inner, out_ty);
        p->no_struct_lit = saved_nsl;
        if (rc != 0) { ds_buf_free(&inner); return -1; }
        if (ds_expect(p, DS_RPAREN, "')'") != 0) { ds_buf_free(&inner); return -1; }
        ds_buf_ch(expr, '(');
        ds_buf_append(expr, inner.data, inner.len);
        ds_buf_ch(expr, ')');
        ds_buf_free(&inner);
        return 0;
    }
    if (t->kind == DS_KW_IF) {
        int id = p->tmp_seq++;
        char dst[32];
        snprintf(dst, sizeof(dst), "_i%d", id);
        ds_buf_fmt(pre, "let %s=0;\n", dst);
        int assigned = 0;
        if (ds_parse_if_chain(p, pre, dst, &assigned, out_ty, 1) != 0) return -1;
        ds_buf_cstr(expr, dst);
        return 0;
    }
    if (t->kind == DS_KW_MATCH) {
        int id = p->tmp_seq++;
        char dst[32];
        snprintf(dst, sizeof(dst), "_mr%d", id);
        ds_buf_fmt(pre, "let %s=0;\n", dst);
        int assigned = 0;
        if (ds_parse_match(p, pre, dst, &assigned, out_ty) != 0) return -1;
        ds_buf_cstr(expr, dst);
        return 0;
    }
    if (t->kind == DS_KW_PRINT) {
        ds_bump(p);
        return ds_parse_call_args(p, t, "print", NULL, 1, 1, NULL, -1, pre, expr);
    }
    if (t->kind == DS_KW_ASSERT) {
        ds_bump(p);
        return ds_parse_call_args(p, t, "assert", NULL, 1, 1, NULL, -1, pre, expr);
    }
    if (t->kind == DS_KW_SELF) {
        int vi = ds_find_var(p, "self", 4u);
        if (vi < 0) {
            ds_err(p, "E3002", t, "'self' used outside impl method");
            return -1;
        }
        ds_bump(p);
        if (ds_peek(p)->kind != DS_DOT) {
            ds_err(p, "E2001", ds_peek(p), "expected '.' after 'self'");
            return -1;
        }
        ds_bump(p);
        const DsTok *mt = ds_peek(p);
        if (mt->kind != DS_IDENT) {
            ds_err(p, "E2001", mt, "expected field or method name after 'self.'");
            return -1;
        }
        int si = p->vars[vi].ty.struct_idx;
        if (ds_peek_at(p, 1u)->kind == DS_LPAREN) {
            int mi = ds_find_method(p, si, mt->ptr, mt->len);
            if (mi < 0) {
                ds_err(p, "E3002", mt, "unknown method '%.*s' on struct '%s'",
                       (int)mt->len, mt->ptr, p->structs[si].name);
                return -1;
            }
            ds_bump(p);
            *out_ty = p->fns[mi].ret_ty;
            return ds_parse_call_args(p, mt, p->fns[mi].name, &p->fns[mi], 0, 0,
                                      p->vars[vi].canon, si, pre, expr);
        }
        int fi = ds_find_field(&p->structs[si], mt->ptr, mt->len);
        if (fi < 0) {
            ds_err(p, "E3002", mt, "unknown field '%.*s' on struct '%s'",
                   (int)mt->len, mt->ptr, p->structs[si].name);
            return -1;
        }
        ds_bump(p);
        out_ty->kind = p->structs[si].fields[fi].kind;
        ds_emit_struct_slot(expr, p->vars[vi].canon, p->structs[si].fields[fi].name);
        return 0;
    }
    if (t->kind == DS_IDENT) {
        /* Case 1: Enum::Variant or Struct::method(...) */
        if (ds_peek_at(p, 1u)->kind == DS_DCOLON) {
            int ei = ds_find_enum(p, t->ptr, t->len);
            if (ei >= 0) {
                ds_bump(p);
                ds_bump(p);
                const DsTok *vt = ds_peek(p);
                if (vt->kind != DS_IDENT) {
                    ds_err(p, "E2001", vt, "expected variant name after '::'");
                    return -1;
                }
                int vi = ds_find_enum_var(&p->enums[ei], vt->ptr, vt->len);
                if (vi < 0) {
                    ds_err(p, "E3002", vt, "unknown variant '%.*s' in enum '%s'",
                           (int)vt->len, vt->ptr, p->enums[ei].name);
                    return -1;
                }
                ds_bump(p);
                ds_buf_fmt(expr, "%llu", (unsigned long long)p->enums[ei].vars[vi].val);
                return 0;
            }
            int si = ds_find_struct(p, t->ptr, t->len);
            if (si >= 0) {
                ds_bump(p);
                ds_bump(p);
                const DsTok *mt = ds_peek(p);
                if (mt->kind != DS_IDENT) {
                    ds_err(p, "E2001", mt, "expected method name after '::'");
                    return -1;
                }
                int mi = ds_find_method(p, si, mt->ptr, mt->len);
                if (mi < 0) {
                    ds_err(p, "E3002", mt, "unknown associated function '%.*s' on '%s'",
                           (int)mt->len, mt->ptr, p->structs[si].name);
                    return -1;
                }
                ds_bump(p);
                *out_ty = p->fns[mi].ret_ty;
                return ds_parse_call_args(p, mt, p->fns[mi].name, &p->fns[mi], 0, 0,
                                          NULL, -1, pre, expr);
            }
            ds_err(p, "E3002", t, "undefined enum or type '%.*s'", (int)t->len, t->ptr);
            return -1;
        }

        /* Case 2: Type cast `i64(e)` / `u64(e)` / `f64(e)` OR Function call `name(args...)` */
        if (ds_peek_at(p, 1u)->kind == DS_LPAREN) {
            if (ds_tok_eq(t, "i64")) {
                ds_bump(p);
                return ds_parse_cast_call(p, t, DS_TY_I64, pre, expr, out_ty);
            }
            if (ds_tok_eq(t, "u64")) {
                ds_bump(p);
                return ds_parse_cast_call(p, t, DS_TY_WORD, pre, expr, out_ty);
            }
            if (ds_tok_eq(t, "f64")) {
                ds_bump(p);
                return ds_parse_cast_call(p, t, DS_TY_F64, pre, expr, out_ty);
            }
            int fi = ds_find_fn(p, t->ptr, t->len);
            if (fi >= 0) {
                ds_bump(p);
                *out_ty = p->fns[fi].ret_ty;
                return ds_parse_call_args(p, t, p->fns[fi].name, &p->fns[fi], 0, 0,
                                          NULL, -1, pre, expr);
            }
            const DsBuiltinSpec *bi = ds_find_builtin(t->ptr, t->len);
            if (bi) {
                ds_bump(p);
                out_ty->kind = bi->ret_kind;
                return ds_parse_call_args(p, t, bi->name, NULL, bi->argc, 1,
                                          NULL, -1, pre, expr);
            }
            ds_err(p, "E3002", t, "undefined function '%.*s'", (int)t->len, t->ptr);
            return -1;
        }

        /* Case 3: Local variable (possibly with .field / .method() / [idx]) */
        int vi = ds_find_var(p, t->ptr, t->len);
        if (vi >= 0) {
            DsVar v = p->vars[vi];
            ds_bump(p);
            if (ds_peek(p)->kind == DS_DOT) {
                ds_bump(p);
                const DsTok *mt = ds_peek(p);
                if (mt->kind != DS_IDENT) {
                    ds_err(p, "E2001", mt, "expected field or method name after '.'");
                    return -1;
                }
                if (v.ty.kind == DS_TY_ARRAY) {
                    if (ds_tok_eq(mt, "len") && ds_peek_at(p, 1u)->kind == DS_LPAREN) {
                        ds_bump(p);
                        if (ds_expect(p, DS_LPAREN, "'('") != 0) return -1;
                        if (ds_peek(p)->kind != DS_RPAREN) {
                            ds_err(p, "E3001", mt, "method 'len' expects 0 arguments");
                            return -1;
                        }
                        ds_bump(p);
                        ds_buf_fmt(expr, "%d", v.ty.arr_len);
                        return 0;
                    }
                    ds_err(p, "E3002", mt, "unknown method '%.*s' on array '%s'",
                           (int)mt->len, mt->ptr, v.name);
                    return -1;
                }
                if (v.ty.kind == DS_TY_STRUCT) {
                    int si = v.ty.struct_idx;
                    if (ds_peek_at(p, 1u)->kind == DS_LPAREN) {
                        int mi = ds_find_method(p, si, mt->ptr, mt->len);
                        if (mi < 0) {
                            ds_err(p, "E3002", mt, "unknown method '%.*s' on struct '%s'",
                                   (int)mt->len, mt->ptr, p->structs[si].name);
                            return -1;
                        }
                        if (!p->fns[mi].has_self) {
                            ds_err(p, "E2001", mt, "method '%s' does not take 'self'", p->fns[mi].name);
                            return -1;
                        }
                        ds_bump(p);
                        *out_ty = p->fns[mi].ret_ty;
                        return ds_parse_call_args(p, mt, p->fns[mi].name, &p->fns[mi], 0, 0,
                                                  v.canon, si, pre, expr);
                    }
                    int fi = ds_find_field(&p->structs[si], mt->ptr, mt->len);
                    if (fi < 0) {
                        ds_err(p, "E3002", mt, "unknown field '%.*s' on struct '%s'",
                               (int)mt->len, mt->ptr, p->structs[si].name);
                        return -1;
                    }
                    ds_bump(p);
                    out_ty->kind = p->structs[si].fields[fi].kind;
                    ds_emit_struct_slot(expr, v.canon, p->structs[si].fields[fi].name);
                    return 0;
                }
                ds_err(p, "E2001", mt, "cannot access '.%.*s' on scalar variable '%s'",
                       (int)mt->len, mt->ptr, v.name);
                return -1;
            }
            if (ds_peek(p)->kind == DS_LBRACK) {
                if (v.ty.kind != DS_TY_ARRAY) {
                    ds_err(p, "E2001", t, "cannot index non-array variable '%s'", v.name);
                    return -1;
                }
                ds_bump(p);
                out_ty->kind = v.ty.elem_kind;
                if (v.ty.arr_len > 64) {
                    /* Large array (65..65536): bytes-backed O(1) read */
                    DsBuf idx_expr;
                    ds_buf_init(&idx_expr);
                    DsType ity;
                    int saved_nsl = p->no_struct_lit;
                    DsTyKind saved_exp = p->expected_ty_kind;
                    p->no_struct_lit = 0;
                    p->expected_ty_kind = DS_TY_WORD;
                    int rc = ds_parse_expr(p, pre, &idx_expr, &ity);
                    p->no_struct_lit = saved_nsl;
                    p->expected_ty_kind = saved_exp;
                    if (rc != 0) { ds_buf_free(&idx_expr); return -1; }
                    if (ds_expect(p, DS_RBRACK, "']'") != 0) { ds_buf_free(&idx_expr); return -1; }
                    ds_buf_fmt(expr, "bytes_get_u16(%s,(", v.canon);
                    ds_buf_append(expr, idx_expr.data, idx_expr.len);
                    ds_buf_cstr(expr, "))");
                    ds_buf_free(&idx_expr);
                    return 0;
                }
                uint64_t cidx = 0ULL;
                size_t save = p->pos;
                if (ds_try_eval_const(p, &cidx) == 0 && ds_peek(p)->kind == DS_RBRACK) {
                    ds_bump(p);
                    if (cidx < (uint64_t)v.ty.arr_len) {
                        ds_emit_arr_slot(expr, v.canon, (int)cidx);
                    } else {
                        ds_buf_cstr(expr, "0");
                    }
                    return 0;
                }
                p->pos = save;
                DsBuf idx_expr;
                ds_buf_init(&idx_expr);
                DsType ity;
                int saved_nsl = p->no_struct_lit;
                p->no_struct_lit = 0;
                int rc = ds_parse_expr(p, pre, &idx_expr, &ity);
                p->no_struct_lit = saved_nsl;
                if (rc != 0) { ds_buf_free(&idx_expr); return -1; }
                if (ds_expect(p, DS_RBRACK, "']'") != 0) { ds_buf_free(&idx_expr); return -1; }

                int id = p->tmp_seq++;
                char ivar[32], vvar[32];
                snprintf(ivar, sizeof(ivar), "_ix%d", id);
                snprintf(vvar, sizeof(vvar), "_av%d", id);
                ds_buf_fmt(pre, "let %s=(", ivar);
                ds_buf_append(pre, idx_expr.data, idx_expr.len);
                ds_buf_fmt(pre, ");\nlet %s=0;\nif %s<%d{\n", vvar, ivar, v.ty.arr_len);
                ds_emit_arr_read_tree(pre, v.canon, ivar, vvar, 0, v.ty.arr_len);
                ds_buf_cstr(pre, "}\n");
                ds_buf_free(&idx_expr);
                ds_buf_cstr(expr, vvar);
                return 0;
            }
            if (v.ty.kind == DS_TY_STRUCT || v.ty.kind == DS_TY_ARRAY) {
                ds_err(p, "E2001", t, "aggregate variable '%s' cannot be used as a scalar value", v.name);
                return -1;
            }
            out_ty->kind = v.ty.kind;
            ds_buf_cstr(expr, v.canon);
            return 0;
        }

        /* Case 4: Enum.Variant (dot syntax like S.B) */
        if (ds_peek_at(p, 1u)->kind == DS_DOT) {
            int ei = ds_find_enum(p, t->ptr, t->len);
            if (ei >= 0) {
                ds_bump(p);
                ds_bump(p);
                const DsTok *vt = ds_peek(p);
                if (vt->kind != DS_IDENT) {
                    ds_err(p, "E2001", vt, "expected variant name after '.'");
                    return -1;
                }
                int evi = ds_find_enum_var(&p->enums[ei], vt->ptr, vt->len);
                if (evi < 0) {
                    ds_err(p, "E3002", vt, "unknown variant '%.*s' in enum '%s'",
                           (int)vt->len, vt->ptr, p->enums[ei].name);
                    return -1;
                }
                ds_bump(p);
                ds_buf_fmt(expr, "%llu", (unsigned long long)p->enums[ei].vars[evi].val);
                return 0;
            }
        }

        /* Case 5: Constant reference */
        int ci = ds_find_const(p, t->ptr, t->len);
        if (ci >= 0) {
            ds_bump(p);
            out_ty->kind = p->consts[ci].kind;
            ds_buf_fmt(expr, "%llu", (unsigned long long)p->consts[ci].val);
            return 0;
        }

        /* Case 6: Function pointer value (e.g. thread_spawn(worker, arg)) */
        int fi = ds_find_fn(p, t->ptr, t->len);
        if (fi >= 0) {
            ds_bump(p);
            ds_buf_cstr(expr, p->fns[fi].mangled);
            return 0;
        }

        ds_err(p, "E3002", t, "undefined variable '%.*s'", (int)t->len, t->ptr);
        return -1;
    }

    char got[48];
    ds_tok_desc(t, got, sizeof(got));
    ds_err(p, "E2001", t, "expected expression, found %s", got);
    return -1;
}

static int ds_parse_unary(DsParser *p, DsBuf *pre, DsBuf *expr, DsType *out_ty) {
    if (ds_peek(p)->kind == DS_BANG) {
        ds_bump(p);
        DsBuf sub; ds_buf_init(&sub);
        if (ds_parse_unary(p, pre, &sub, out_ty) != 0) { ds_buf_free(&sub); return -1; }
        ds_buf_cstr(expr, "!(");
        ds_buf_append(expr, sub.data, sub.len);
        ds_buf_ch(expr, ')');
        ds_buf_free(&sub);
        out_ty->kind = DS_TY_WORD;
        return 0;
    }
    if (ds_peek(p)->kind == DS_MINUS) {
        ds_bump(p);
        /* Fast-path literal negative float: flip IEEE-754 sign bit directly at compile time */
        if (ds_peek(p)->kind == DS_FLOAT) {
            const DsTok *ft = ds_bump(p);
            uint64_t neg_bits = ft->num ^ (1ULL << 63);
            ds_buf_fmt(expr, "%llu", (unsigned long long)neg_bits);
            memset(out_ty, 0, sizeof(*out_ty));
            out_ty->kind = DS_TY_F64;
            out_ty->struct_idx = -1;
            return 0;
        }
        DsBuf sub; ds_buf_init(&sub);
        if (ds_parse_unary(p, pre, &sub, out_ty) != 0) { ds_buf_free(&sub); return -1; }
        if (out_ty->kind == DS_TY_F64) {
            ds_buf_cstr(expr, "f64_neg(");
            ds_buf_append(expr, sub.data, sub.len);
            ds_buf_ch(expr, ')');
            ds_buf_free(&sub);
            out_ty->kind = DS_TY_F64;
            return 0;
        }
        ds_buf_cstr(expr, "(0-(");
        ds_buf_append(expr, sub.data, sub.len);
        ds_buf_cstr(expr, "))");
        ds_buf_free(&sub);
        if (out_ty->kind == DS_TY_I64 || p->expected_ty_kind == DS_TY_I64) out_ty->kind = DS_TY_I64;
        else out_ty->kind = DS_TY_WORD;
        return 0;
    }
    if (ds_peek(p)->kind == DS_TILDE) {
        ds_bump(p);
        DsBuf sub; ds_buf_init(&sub);
        if (ds_parse_unary(p, pre, &sub, out_ty) != 0) { ds_buf_free(&sub); return -1; }
        ds_buf_cstr(expr, "((");
        ds_buf_append(expr, sub.data, sub.len);
        ds_buf_fmt(expr, ")^%llu)", (unsigned long long)p->word_mask);
        ds_buf_free(&sub);
        if (out_ty->kind != DS_TY_I64) out_ty->kind = DS_TY_WORD;
        return 0;
    }
    return ds_parse_primary(p, pre, expr, out_ty);
}

static int ds_parse_mul(DsParser *p, DsBuf *pre, DsBuf *expr, DsType *out_ty) {
    if (ds_parse_unary(p, pre, expr, out_ty) != 0) return -1;
    while (ds_peek(p)->kind == DS_STAR || ds_peek(p)->kind == DS_SLASH || ds_peek(p)->kind == DS_PERCENT) {
        const DsTok *opt = ds_bump(p);
        DsTokKind op = opt->kind;
        DsBuf rhs; ds_buf_init(&rhs); DsType rty;
        if (ds_parse_unary(p, pre, &rhs, &rty) != 0) { ds_buf_free(&rhs); return -1; }
        DsBuf comb; ds_buf_init(&comb);
        if (out_ty->kind == DS_TY_F64 || rty.kind == DS_TY_F64) {
            if (op == DS_PERCENT) {
                ds_err(p, "E2001", opt, "modulo '%%' is not supported on f64");
                ds_buf_free(&rhs); ds_buf_free(&comb);
                return -1;
            }
            ds_buf_cstr(&comb, op == DS_STAR ? "f64_mul(" : "f64_div(");
            ds_buf_append(&comb, expr->data, expr->len);
            ds_buf_ch(&comb, ',');
            ds_buf_append(&comb, rhs.data, rhs.len);
            ds_buf_ch(&comb, ')');
            out_ty->kind = DS_TY_F64;
        } else if (out_ty->kind == DS_TY_I64 || rty.kind == DS_TY_I64) {
            if (op == DS_STAR) {
                ds_buf_ch(&comb, '(');
                ds_buf_append(&comb, expr->data, expr->len);
                ds_buf_ch(&comb, '*');
                ds_buf_append(&comb, rhs.data, rhs.len);
                ds_buf_ch(&comb, ')');
            } else {
                ds_buf_cstr(&comb, op == DS_SLASH ? "i64_div(" : "i64_mod(");
                ds_buf_append(&comb, expr->data, expr->len);
                ds_buf_ch(&comb, ',');
                ds_buf_append(&comb, rhs.data, rhs.len);
                ds_buf_ch(&comb, ')');
            }
            out_ty->kind = DS_TY_I64;
        } else {
            ds_buf_ch(&comb, '(');
            ds_buf_append(&comb, expr->data, expr->len);
            ds_buf_ch(&comb, op == DS_STAR ? '*' : (op == DS_SLASH ? '/' : '%'));
            ds_buf_append(&comb, rhs.data, rhs.len);
            ds_buf_ch(&comb, ')');
            out_ty->kind = DS_TY_WORD;
        }
        ds_buf_free(&rhs);
        ds_buf_free(expr);
        *expr = comb;
    }
    return 0;
}

static int ds_parse_add(DsParser *p, DsBuf *pre, DsBuf *expr, DsType *out_ty) {
    if (ds_parse_mul(p, pre, expr, out_ty) != 0) return -1;
    while (ds_peek(p)->kind == DS_PLUS || ds_peek(p)->kind == DS_MINUS) {
        DsTokKind op = ds_bump(p)->kind;
        DsBuf rhs; ds_buf_init(&rhs); DsType rty;
        if (ds_parse_mul(p, pre, &rhs, &rty) != 0) { ds_buf_free(&rhs); return -1; }
        DsBuf comb; ds_buf_init(&comb);
        if (out_ty->kind == DS_TY_F64 || rty.kind == DS_TY_F64) {
            ds_buf_cstr(&comb, op == DS_PLUS ? "f64_add(" : "f64_sub(");
            ds_buf_append(&comb, expr->data, expr->len);
            ds_buf_ch(&comb, ',');
            ds_buf_append(&comb, rhs.data, rhs.len);
            ds_buf_ch(&comb, ')');
            out_ty->kind = DS_TY_F64;
        } else {
            ds_buf_ch(&comb, '(');
            ds_buf_append(&comb, expr->data, expr->len);
            ds_buf_ch(&comb, op == DS_PLUS ? '+' : '-');
            ds_buf_append(&comb, rhs.data, rhs.len);
            ds_buf_ch(&comb, ')');
            out_ty->kind = (out_ty->kind == DS_TY_I64 || rty.kind == DS_TY_I64) ? DS_TY_I64 : DS_TY_WORD;
        }
        ds_buf_free(&rhs);
        ds_buf_free(expr);
        *expr = comb;
    }
    return 0;
}

static int ds_parse_shift(DsParser *p, DsBuf *pre, DsBuf *expr, DsType *out_ty) {
    if (ds_parse_add(p, pre, expr, out_ty) != 0) return -1;
    while (ds_peek(p)->kind == DS_SHL || ds_peek(p)->kind == DS_SHR) {
        const DsTok *opt = ds_bump(p);
        DsTokKind op = opt->kind;
        DsBuf rhs; ds_buf_init(&rhs); DsType rty;
        if (ds_parse_add(p, pre, &rhs, &rty) != 0) { ds_buf_free(&rhs); return -1; }
        if (out_ty->kind == DS_TY_F64 || rty.kind == DS_TY_F64) {
            ds_err(p, "E2001", opt, "bit shift is not supported on f64");
            ds_buf_free(&rhs);
            return -1;
        }
        DsBuf comb; ds_buf_init(&comb);
        if (op == DS_SHR && (out_ty->kind == DS_TY_I64 || rty.kind == DS_TY_I64)) {
            ds_buf_cstr(&comb, "i64_shr(");
            ds_buf_append(&comb, expr->data, expr->len);
            ds_buf_ch(&comb, ',');
            ds_buf_append(&comb, rhs.data, rhs.len);
            ds_buf_ch(&comb, ')');
            out_ty->kind = DS_TY_I64;
        } else {
            ds_buf_ch(&comb, '(');
            ds_buf_append(&comb, expr->data, expr->len);
            ds_buf_cstr(&comb, op == DS_SHL ? "<<" : ">>");
            ds_buf_append(&comb, rhs.data, rhs.len);
            ds_buf_ch(&comb, ')');
            out_ty->kind = (out_ty->kind == DS_TY_I64 || rty.kind == DS_TY_I64) ? DS_TY_I64 : DS_TY_WORD;
        }
        ds_buf_free(&rhs);
        ds_buf_free(expr);
        *expr = comb;
    }
    return 0;
}

static int ds_parse_rel(DsParser *p, DsBuf *pre, DsBuf *expr, DsType *out_ty) {
    if (ds_parse_shift(p, pre, expr, out_ty) != 0) return -1;
    while (ds_peek(p)->kind == DS_LT || ds_peek(p)->kind == DS_LE ||
           ds_peek(p)->kind == DS_GT || ds_peek(p)->kind == DS_GE) {
        DsTokKind op = ds_bump(p)->kind;
        DsBuf rhs; ds_buf_init(&rhs); DsType rty;
        if (ds_parse_shift(p, pre, &rhs, &rty) != 0) { ds_buf_free(&rhs); return -1; }
        DsBuf comb; ds_buf_init(&comb);
        if (out_ty->kind == DS_TY_F64 || rty.kind == DS_TY_F64) {
            const char *fn = (op == DS_LT) ? "f64_lt(" : (op == DS_LE ? "f64_le(" : (op == DS_GT ? "f64_gt(" : "f64_ge("));
            ds_buf_cstr(&comb, fn);
            ds_buf_append(&comb, expr->data, expr->len);
            ds_buf_ch(&comb, ',');
            ds_buf_append(&comb, rhs.data, rhs.len);
            ds_buf_ch(&comb, ')');
        } else if (out_ty->kind == DS_TY_I64 || rty.kind == DS_TY_I64) {
            const char *fn = (op == DS_LT) ? "i64_lt(" : (op == DS_LE ? "i64_le(" : (op == DS_GT ? "i64_gt(" : "i64_ge("));
            ds_buf_cstr(&comb, fn);
            ds_buf_append(&comb, expr->data, expr->len);
            ds_buf_ch(&comb, ',');
            ds_buf_append(&comb, rhs.data, rhs.len);
            ds_buf_ch(&comb, ')');
        } else {
            ds_buf_ch(&comb, '(');
            ds_buf_append(&comb, expr->data, expr->len);
            ds_buf_cstr(&comb, op == DS_LT ? "<" : (op == DS_LE ? "<=" : (op == DS_GT ? ">" : ">=")));
            ds_buf_append(&comb, rhs.data, rhs.len);
            ds_buf_ch(&comb, ')');
        }
        ds_buf_free(&rhs);
        ds_buf_free(expr);
        *expr = comb;
        out_ty->kind = DS_TY_WORD;
    }
    return 0;
}

static int ds_parse_eq(DsParser *p, DsBuf *pre, DsBuf *expr, DsType *out_ty) {
    size_t lhs_start = p->pos;
    if (ds_parse_rel(p, pre, expr, out_ty) != 0) return -1;
    size_t lhs_end = p->pos;
    while (ds_peek(p)->kind == DS_EQ || ds_peek(p)->kind == DS_NE) {
        const DsTok *opt = ds_bump(p);
        DsTokKind op = opt->kind;
        size_t rhs_start = p->pos;
        DsBuf rhs; ds_buf_init(&rhs); DsType rty;
        if (ds_parse_rel(p, pre, &rhs, &rty) != 0) { ds_buf_free(&rhs); return -1; }
        size_t rhs_end = p->pos;

        /* Compile-time low-entropy secret audit (W4001 / E4001) */
        if (p->in_fn &&
            out_ty->kind != DS_TY_F64 && rty.kind != DS_TY_F64 &&
            out_ty->kind != DS_TY_STR && rty.kind != DS_TY_STR &&
            !ds_span_is_match_temp(p, lhs_start, lhs_end) &&
            !ds_span_is_match_temp(p, rhs_start, rhs_end)) {
            uint64_t cval = 0ULL;
            const DsTok *ctok = NULL;
            if (ds_is_low_entropy_const_span(p, rhs_start, rhs_end, rty.kind, &cval, &ctok) ||
                ds_is_low_entropy_const_span(p, lhs_start, lhs_end, out_ty->kind, &cval, &ctok)) {
                if (ds_record_low_entropy(p, ctok ? ctok : opt, cval, op == DS_NE) != 0) {
                    ds_buf_free(&rhs);
                    return -1;
                }
            }
        }

        DsBuf comb; ds_buf_init(&comb);
        if (out_ty->kind == DS_TY_F64 || rty.kind == DS_TY_F64) {
            ds_buf_cstr(&comb, op == DS_EQ ? "f64_eq(" : "f64_ne(");
            ds_buf_append(&comb, expr->data, expr->len);
            ds_buf_ch(&comb, ',');
            ds_buf_append(&comb, rhs.data, rhs.len);
            ds_buf_ch(&comb, ')');
        } else {
            ds_buf_ch(&comb, '(');
            ds_buf_append(&comb, expr->data, expr->len);
            ds_buf_cstr(&comb, op == DS_EQ ? "==" : "!=");
            ds_buf_append(&comb, rhs.data, rhs.len);
            ds_buf_ch(&comb, ')');
        }
        ds_buf_free(&rhs);
        ds_buf_free(expr);
        *expr = comb;
        out_ty->kind = DS_TY_WORD;
        lhs_start = rhs_end;
        lhs_end = rhs_end;
    }
    return 0;
}

static int ds_parse_bitand(DsParser *p, DsBuf *pre, DsBuf *expr, DsType *out_ty) {
    if (ds_parse_eq(p, pre, expr, out_ty) != 0) return -1;
    while (ds_peek(p)->kind == DS_AMP) {
        ds_bump(p);
        DsBuf rhs; ds_buf_init(&rhs); DsType rty;
        if (ds_parse_eq(p, pre, &rhs, &rty) != 0) { ds_buf_free(&rhs); return -1; }
        DsBuf comb; ds_buf_init(&comb);
        ds_buf_ch(&comb, '(');
        ds_buf_append(&comb, expr->data, expr->len);
        ds_buf_ch(&comb, '&');
        ds_buf_append(&comb, rhs.data, rhs.len);
        ds_buf_ch(&comb, ')');
        ds_buf_free(&rhs);
        ds_buf_free(expr);
        *expr = comb;
        out_ty->kind = (out_ty->kind == DS_TY_I64 || rty.kind == DS_TY_I64) ? DS_TY_I64 : DS_TY_WORD;
    }
    return 0;
}

static int ds_parse_bitxor(DsParser *p, DsBuf *pre, DsBuf *expr, DsType *out_ty) {
    if (ds_parse_bitand(p, pre, expr, out_ty) != 0) return -1;
    while (ds_peek(p)->kind == DS_CARET) {
        ds_bump(p);
        DsBuf rhs; ds_buf_init(&rhs); DsType rty;
        if (ds_parse_bitand(p, pre, &rhs, &rty) != 0) { ds_buf_free(&rhs); return -1; }
        DsBuf comb; ds_buf_init(&comb);
        ds_buf_ch(&comb, '(');
        ds_buf_append(&comb, expr->data, expr->len);
        ds_buf_ch(&comb, '^');
        ds_buf_append(&comb, rhs.data, rhs.len);
        ds_buf_ch(&comb, ')');
        ds_buf_free(&rhs);
        ds_buf_free(expr);
        *expr = comb;
        out_ty->kind = (out_ty->kind == DS_TY_I64 || rty.kind == DS_TY_I64) ? DS_TY_I64 : DS_TY_WORD;
    }
    return 0;
}

static int ds_parse_bitor(DsParser *p, DsBuf *pre, DsBuf *expr, DsType *out_ty) {
    if (ds_parse_bitxor(p, pre, expr, out_ty) != 0) return -1;
    while (ds_peek(p)->kind == DS_PIPE) {
        ds_bump(p);
        DsBuf rhs; ds_buf_init(&rhs); DsType rty;
        if (ds_parse_bitxor(p, pre, &rhs, &rty) != 0) { ds_buf_free(&rhs); return -1; }
        DsBuf comb; ds_buf_init(&comb);
        ds_buf_ch(&comb, '(');
        ds_buf_append(&comb, expr->data, expr->len);
        ds_buf_ch(&comb, '|');
        ds_buf_append(&comb, rhs.data, rhs.len);
        ds_buf_ch(&comb, ')');
        ds_buf_free(&rhs);
        ds_buf_free(expr);
        *expr = comb;
        out_ty->kind = (out_ty->kind == DS_TY_I64 || rty.kind == DS_TY_I64) ? DS_TY_I64 : DS_TY_WORD;
    }
    return 0;
}

/* True short-circuit && */
static int ds_parse_and(DsParser *p, DsBuf *pre, DsBuf *expr, DsType *out_ty) {
    if (ds_parse_bitor(p, pre, expr, out_ty) != 0) return -1;
    while (ds_peek(p)->kind == DS_LAND) {
        ds_bump(p);
        int id = p->tmp_seq++;
        DsBuf rpre, rexpr;
        ds_buf_init(&rpre);
        ds_buf_init(&rexpr);
        DsType rty;
        if (ds_parse_bitor(p, &rpre, &rexpr, &rty) != 0) {
            ds_buf_free(&rpre); ds_buf_free(&rexpr); return -1;
        }
        ds_buf_fmt(pre, "let _s%d=0;\nif ", id);
        ds_buf_append(pre, expr->data, expr->len);
        ds_buf_cstr(pre, "{\n");
        if (rpre.len > 0u) ds_buf_append(pre, rpre.data, rpre.len);
        ds_buf_cstr(pre, "if ");
        ds_buf_append(pre, rexpr.data, rexpr.len);
        ds_buf_fmt(pre, "{_s%d=1;}\n}\n", id);
        ds_buf_free(&rpre);
        ds_buf_free(&rexpr);
        ds_buf_free(expr);
        ds_buf_init(expr);
        ds_buf_fmt(expr, "_s%d", id);
        out_ty->kind = DS_TY_WORD;
    }
    return 0;
}

/* True short-circuit || */
static int ds_parse_expr(DsParser *p, DsBuf *pre, DsBuf *expr, DsType *out_ty) {
    if (ds_parse_and(p, pre, expr, out_ty) != 0) return -1;
    while (ds_peek(p)->kind == DS_LOR) {
        ds_bump(p);
        int id = p->tmp_seq++;
        DsBuf rpre, rexpr;
        ds_buf_init(&rpre);
        ds_buf_init(&rexpr);
        DsType rty;
        if (ds_parse_and(p, &rpre, &rexpr, &rty) != 0) {
            ds_buf_free(&rpre); ds_buf_free(&rexpr); return -1;
        }
        ds_buf_fmt(pre, "let _s%d=0;\nif ", id);
        ds_buf_append(pre, expr->data, expr->len);
        ds_buf_fmt(pre, "{_s%d=1;}else{\n", id);
        if (rpre.len > 0u) ds_buf_append(pre, rpre.data, rpre.len);
        ds_buf_cstr(pre, "if ");
        ds_buf_append(pre, rexpr.data, rexpr.len);
        ds_buf_fmt(pre, "{_s%d=1;}\n}\n", id);
        ds_buf_free(&rpre);
        ds_buf_free(&rexpr);
        ds_buf_free(expr);
        ds_buf_init(expr);
        ds_buf_fmt(expr, "_s%d", id);
        out_ty->kind = DS_TY_WORD;
    }
    return 0;
}

/* Parse `let [mut] name [: ty] = rhs;` */
static int ds_parse_let(DsParser *p, DsBuf *out) {
    ds_bump(p); /* consume 'let' */
    if (ds_peek(p)->kind == DS_KW_MUT) ds_bump(p);
    const DsTok *nt = ds_peek(p);
    if (nt->kind != DS_IDENT) {
        ds_err(p, "E2001", nt, "expected variable name after 'let'");
        return -1;
    }
    ds_bump(p);

    int has_ann = 0;
    DsType ann_ty;
    memset(&ann_ty, 0, sizeof(ann_ty));
    ann_ty.struct_idx = -1;
    if (ds_peek(p)->kind == DS_COLON) {
        ds_bump(p);
        if (ds_parse_type(p, &ann_ty) != 0) return -1;
        has_ann = 1;
    }
    if (ds_expect(p, DS_ASSIGN, "'=' in let declaration") != 0) return -1;

    /* RHS Case 1: Array literal `[init; N]` or `[e0, e1, ...]` */
    if (ds_peek(p)->kind == DS_LBRACK) {
        const DsTok *bt = ds_bump(p);
        DsBuf e0_pre, e0;
        ds_buf_init(&e0_pre);
        ds_buf_init(&e0);
        DsType e0_ty;
        int saved_nsl = p->no_struct_lit;
        DsTyKind saved_exp = p->expected_ty_kind;
        p->no_struct_lit = 0;
        p->expected_ty_kind = (has_ann && ann_ty.kind == DS_TY_ARRAY) ? ann_ty.elem_kind : DS_TY_WORD;
        if (ds_parse_expr(p, &e0_pre, &e0, &e0_ty) != 0) {
            p->no_struct_lit = saved_nsl;
            p->expected_ty_kind = saved_exp;
            ds_buf_free(&e0_pre); ds_buf_free(&e0);
            return -1;
        }
        if (ds_peek(p)->kind == DS_SEMI) {
            /* Repeat syntax: [init; N] */
            ds_bump(p);
            uint64_t n = 0ULL;
            const DsTok *cnt_t = ds_peek(p);
            if (ds_eval_const_expr(p, &n) != 0) {
                p->no_struct_lit = saved_nsl;
                p->expected_ty_kind = saved_exp;
                ds_buf_free(&e0_pre); ds_buf_free(&e0);
                return -1;
            }
            p->no_struct_lit = saved_nsl;
            p->expected_ty_kind = saved_exp;
            if (n < 1ULL || n > 65536ULL) {
                ds_err(p, "E2001", cnt_t, "fixed array length must be 1..65536 (got %llu)",
                       (unsigned long long)n);
                ds_buf_free(&e0_pre); ds_buf_free(&e0);
                return -1;
            }
            if (ds_expect(p, DS_RBRACK, "']'") != 0 ||
                ds_expect(p, DS_SEMI, "';' after array let declaration") != 0) {
                ds_buf_free(&e0_pre); ds_buf_free(&e0);
                return -1;
            }
            if (has_ann && (ann_ty.kind != DS_TY_ARRAY || ann_ty.arr_len != (int)n)) {
                ds_err(p, "E2001", bt, "array type annotation mismatch (expected length %d, got %llu)",
                       ann_ty.arr_len, (unsigned long long)n);
                ds_buf_free(&e0_pre); ds_buf_free(&e0);
                return -1;
            }
            DsType aty;
            memset(&aty, 0, sizeof(aty));
            aty.kind = DS_TY_ARRAY;
            aty.struct_idx = -1;
            aty.arr_len = (int)n;
            aty.elem_kind = has_ann ? ann_ty.elem_kind : e0_ty.kind;
            char canon[64];
            if (ds_add_var(p, nt->ptr, nt->len, aty, nt, canon) != 0) {
                ds_buf_free(&e0_pre); ds_buf_free(&e0);
                return -1;
            }
            if (e0_pre.len > 0u) ds_buf_append(out, e0_pre.data, e0_pre.len);
            if (n > 64ULL) {
                /* Large fixed array (65..65536): bytes-backed allocation */
                ds_buf_fmt(out, "let %s=bytes_new_u16(%llu);\n", canon, (unsigned long long)n);
                int is_zero = ((e0.len == 1u && e0.data[0] == '0') ||
                               (e0.len == 5u && memcmp(e0.data, "false", 5u) == 0));
                if (!is_zero) {
                    int iid = p->tmp_seq++;
                    ds_buf_fmt(out, "let _ai%d=(", iid);
                    ds_buf_append(out, e0.data, e0.len);
                    ds_buf_fmt(out, ");\nlet _al%d=0;\nwhile _al%d<%llu{\nbytes_set_u16(%s,_al%d,_ai%d);\n_al%d+=1;\n}\n",
                               iid, iid, (unsigned long long)n, canon, iid, iid, iid);
                }
            } else {
                int is_simple = (e0.len > 0u && e0.len <= 20u && (e0.data[0] >= '0' && e0.data[0] <= '9'));
                char init_ref[48];
                if (!is_simple) {
                    int iid = p->tmp_seq++;
                    snprintf(init_ref, sizeof(init_ref), "_ai%d", iid);
                    ds_buf_fmt(out, "let %s=(", init_ref);
                    ds_buf_append(out, e0.data, e0.len);
                    ds_buf_cstr(out, ");\n");
                }
                for (int k = 0; k < (int)n; k++) {
                    ds_buf_cstr(out, "let ");
                    ds_emit_arr_slot(out, canon, k);
                    ds_buf_ch(out, '=');
                    if (is_simple) ds_buf_append(out, e0.data, e0.len);
                    else ds_buf_cstr(out, init_ref);
                    ds_buf_cstr(out, ";\n");
                }
            }
            ds_buf_free(&e0_pre);
            ds_buf_free(&e0);
            return 0;
        }
        /* List syntax: [e0, e1, ...] (SROA for <=64, bytes-backed for 65..65536) */
        int ecap = 64;
        DsBuf *elems = (DsBuf *)malloc((size_t)ecap * sizeof(DsBuf));
        if (!elems) {
            p->no_struct_lit = saved_nsl;
            ds_buf_free(&e0_pre); ds_buf_free(&e0);
            ds_err(p, "E6001", bt, "out of memory");
            return -1;
        }
        int nelems = 0;
        if (e0_pre.len > 0u) ds_buf_append(out, e0_pre.data, e0_pre.len);
        ds_buf_free(&e0_pre);
        elems[nelems++] = e0;

        while (ds_peek(p)->kind == DS_COMMA) {
            ds_bump(p);
            if (ds_peek(p)->kind == DS_RBRACK) break;
            if (nelems >= 65536) {
                p->no_struct_lit = saved_nsl;
                ds_err(p, "E2001", ds_peek(p), "fixed array literal exceeds max 65536 elements");
                for (int k = 0; k < nelems; k++) ds_buf_free(&elems[k]);
                free(elems);
                return -1;
            }
            if (nelems >= ecap) {
                int ncap = ecap * 2;
                if (ncap > 65536) ncap = 65536;
                DsBuf *ne = (DsBuf *)realloc(elems, (size_t)ncap * sizeof(DsBuf));
                if (!ne) {
                    p->no_struct_lit = saved_nsl;
                    ds_err(p, "E6001", ds_peek(p), "out of memory");
                    for (int k = 0; k < nelems; k++) ds_buf_free(&elems[k]);
                    free(elems);
                    return -1;
                }
                elems = ne;
                ecap = ncap;
            }
            DsBuf ep, ex; ds_buf_init(&ep); ds_buf_init(&ex); DsType et;
            if (ds_parse_expr(p, &ep, &ex, &et) != 0) {
                p->no_struct_lit = saved_nsl;
                p->expected_ty_kind = saved_exp;
                ds_buf_free(&ep); ds_buf_free(&ex);
                for (int k = 0; k < nelems; k++) ds_buf_free(&elems[k]);
                free(elems);
                return -1;
            }
            if (ep.len > 0u) ds_buf_append(out, ep.data, ep.len);
            ds_buf_free(&ep);
            elems[nelems++] = ex;
        }
        p->no_struct_lit = saved_nsl;
        p->expected_ty_kind = saved_exp;
        if (ds_expect(p, DS_RBRACK, "']'") != 0 ||
            ds_expect(p, DS_SEMI, "';' after array let declaration") != 0) {
            for (int k = 0; k < nelems; k++) ds_buf_free(&elems[k]);
            free(elems);
            return -1;
        }
        if (has_ann && (ann_ty.kind != DS_TY_ARRAY || ann_ty.arr_len != nelems)) {
            ds_err(p, "E2001", bt, "array type annotation mismatch (expected length %d, got %d)",
                   ann_ty.arr_len, nelems);
            for (int k = 0; k < nelems; k++) ds_buf_free(&elems[k]);
            free(elems);
            return -1;
        }
        DsType aty;
        memset(&aty, 0, sizeof(aty));
        aty.kind = DS_TY_ARRAY;
        aty.struct_idx = -1;
        aty.arr_len = nelems;
        aty.elem_kind = has_ann ? ann_ty.elem_kind : e0_ty.kind;
        char canon[64];
        if (ds_add_var(p, nt->ptr, nt->len, aty, nt, canon) != 0) {
            for (int k = 0; k < nelems; k++) ds_buf_free(&elems[k]);
            free(elems);
            return -1;
        }
        if (nelems > 64) {
            ds_buf_fmt(out, "let %s=bytes_new_u16(%d);\n", canon, nelems);
            for (int k = 0; k < nelems; k++) {
                if (!(elems[k].len == 1u && elems[k].data[0] == '0')) {
                    ds_buf_fmt(out, "bytes_set_u16(%s,%d,(", canon, k);
                    ds_buf_append(out, elems[k].data, elems[k].len);
                    ds_buf_cstr(out, "));\n");
                }
                ds_buf_free(&elems[k]);
            }
        } else {
            for (int k = 0; k < nelems; k++) {
                ds_buf_cstr(out, "let ");
                ds_emit_arr_slot(out, canon, k);
                ds_buf_cstr(out, "=(");
                ds_buf_append(out, elems[k].data, elems[k].len);
                ds_buf_cstr(out, ");\n");
                ds_buf_free(&elems[k]);
            }
        }
        free(elems);
        return 0;
    }

    /* RHS Case 2: Struct literal `StructName { ... }` */
    if (ds_peek(p)->kind == DS_IDENT && ds_peek_at(p, 1u)->kind == DS_LBRACE) {
        int si = ds_find_struct(p, ds_peek(p)->ptr, ds_peek(p)->len);
        if (si >= 0) {
            const DsTok *st = ds_bump(p);
            DsBuf fexprs[32];
            DsBuf spre; ds_buf_init(&spre);
            if (ds_parse_struct_lit(p, si, &spre, fexprs, st) != 0) {
                ds_buf_free(&spre); return -1;
            }
            if (ds_expect(p, DS_SEMI, "';' after struct let declaration") != 0) {
                ds_buf_free(&spre);
                for (int f = 0; f < p->structs[si].n_fields; f++) ds_buf_free(&fexprs[f]);
                return -1;
            }
            if (has_ann && (ann_ty.kind != DS_TY_STRUCT || ann_ty.struct_idx != si)) {
                ds_err(p, "E2001", st, "struct type mismatch in let declaration");
                ds_buf_free(&spre);
                for (int f = 0; f < p->structs[si].n_fields; f++) ds_buf_free(&fexprs[f]);
                return -1;
            }
            DsType sty;
            memset(&sty, 0, sizeof(sty));
            sty.kind = DS_TY_STRUCT;
            sty.struct_idx = si;
            char canon[64];
            if (ds_add_var(p, nt->ptr, nt->len, sty, nt, canon) != 0) {
                ds_buf_free(&spre);
                for (int f = 0; f < p->structs[si].n_fields; f++) ds_buf_free(&fexprs[f]);
                return -1;
            }
            if (spre.len > 0u) ds_buf_append(out, spre.data, spre.len);
            ds_buf_free(&spre);
            const DsStructDef *sd = &p->structs[si];
            for (int f = 0; f < sd->n_fields; f++) {
                ds_buf_cstr(out, "let ");
                ds_emit_struct_slot(out, canon, sd->fields[f].name);
                ds_buf_cstr(out, "=(");
                ds_buf_append(out, fexprs[f].data, fexprs[f].len);
                ds_buf_cstr(out, ");\n");
                ds_buf_free(&fexprs[f]);
            }
            return 0;
        }
    }

    /* RHS Case 3: Struct or Array copy `let q = p;` */
    if (ds_peek(p)->kind == DS_IDENT && ds_peek_at(p, 1u)->kind == DS_SEMI) {
        int vi = ds_find_var(p, ds_peek(p)->ptr, ds_peek(p)->len);
        if (vi >= 0 && (p->vars[vi].ty.kind == DS_TY_STRUCT || p->vars[vi].ty.kind == DS_TY_ARRAY)) {
            DsVar srcv = p->vars[vi];
            ds_bump(p);
            ds_bump(p); /* ';' */
            char canon[64];
            if (ds_add_var(p, nt->ptr, nt->len, srcv.ty, nt, canon) != 0) return -1;
            if (srcv.ty.kind == DS_TY_STRUCT) {
                const DsStructDef *sd = &p->structs[srcv.ty.struct_idx];
                for (int f = 0; f < sd->n_fields; f++) {
                    ds_buf_cstr(out, "let ");
                    ds_emit_struct_slot(out, canon, sd->fields[f].name);
                    ds_buf_ch(out, '=');
                    ds_emit_struct_slot(out, srcv.canon, sd->fields[f].name);
                    ds_buf_cstr(out, ";\n");
                }
            } else if (srcv.ty.arr_len > 64) {
                int cid = p->tmp_seq++;
                ds_buf_fmt(out,
                    "let %s=bytes_new_u16(%d);\nlet _ac%d=0;\nwhile _ac%d<%d{\n"
                    "bytes_set_u16(%s,_ac%d,bytes_get_u16(%s,_ac%d));\n_ac%d+=1;\n}\n",
                    canon, srcv.ty.arr_len, cid, cid, srcv.ty.arr_len,
                    canon, cid, srcv.canon, cid, cid);
            } else {
                for (int k = 0; k < srcv.ty.arr_len; k++) {
                    ds_buf_cstr(out, "let ");
                    ds_emit_arr_slot(out, canon, k);
                    ds_buf_ch(out, '=');
                    ds_emit_arr_slot(out, srcv.canon, k);
                    ds_buf_cstr(out, ";\n");
                }
            }
            return 0;
        }
    }

    /* RHS Case 4: Direct `let x = if ...;` or `let x = match ...;` (saves a temp local!) */
    if ((ds_peek(p)->kind == DS_KW_IF || ds_peek(p)->kind == DS_KW_MATCH) &&
        ds_find_var(p, nt->ptr, nt->len) < 0) {
        size_t save_pos = p->pos;
        int save_tmp = p->tmp_seq;
        char direct_name[64];
        size_t nl = nt->len < sizeof(direct_name) - 1u ? nt->len : sizeof(direct_name) - 1u;
        memcpy(direct_name, nt->ptr, nl);
        direct_name[nl] = '\0';
        int can_direct = 1;
        for (int ui = 0; ui < p->n_used; ui++) {
            if (strcmp(p->used_names[ui], direct_name) == 0 && !ds_ty_is_scalar(p->used_kinds[ui])) {
                can_direct = 0; break;
            }
        }
        if (can_direct) {
            DsBuf tmp; ds_buf_init(&tmp);
            DsType dty; memset(&dty, 0, sizeof(dty)); dty.struct_idx = -1;
            int assigned = 0;
            int drc = (ds_peek(p)->kind == DS_KW_IF)
                ? ds_parse_if_chain(p, &tmp, direct_name, &assigned, &dty, 1)
                : ds_parse_match(p, &tmp, direct_name, &assigned, &dty);
            if (drc == 0 && ds_peek(p)->kind == DS_SEMI) {
                ds_bump(p);
                DsType vty = has_ann ? ann_ty : dty;
                char canon[64];
                if (ds_add_var(p, nt->ptr, nt->len, vty, nt, canon) != 0) {
                    ds_buf_free(&tmp); return -1;
                }
                ds_buf_fmt(out, "let %s=0;\n", canon);
                ds_buf_append(out, tmp.data, tmp.len);
                ds_buf_free(&tmp);
                return 0;
            }
            ds_buf_free(&tmp);
            if (p->has_err) return -1;
            p->pos = save_pos;
            p->tmp_seq = save_tmp;
        }
    }

    /* RHS Case 5: Scalar / str expression */
    DsBuf pre, expr;
    ds_buf_init(&pre);
    ds_buf_init(&expr);
    DsType ety;
    int saved_nsl = p->no_struct_lit;
    DsTyKind saved_exp = p->expected_ty_kind;
    p->no_struct_lit = 0;
    p->expected_ty_kind = has_ann ? ann_ty.kind : DS_TY_WORD;
    int rc = ds_parse_expr(p, &pre, &expr, &ety);
    p->no_struct_lit = saved_nsl;
    p->expected_ty_kind = saved_exp;
    if (rc != 0) { ds_buf_free(&pre); ds_buf_free(&expr); return -1; }
    if (ds_expect(p, DS_SEMI, "';' after let declaration") != 0) {
        ds_buf_free(&pre); ds_buf_free(&expr); return -1;
    }

    DsType vty = has_ann ? ann_ty : ety;
    char canon[64];
    if (ds_add_var(p, nt->ptr, nt->len, vty, nt, canon) != 0) {
        ds_buf_free(&pre); ds_buf_free(&expr); return -1;
    }
    if (pre.len > 0u) ds_buf_append(out, pre.data, pre.len);
    ds_buf_fmt(out, "let %s=", canon);
    ds_buf_append(out, expr.data, expr.len);
    ds_buf_cstr(out, ";\n");
    ds_buf_free(&pre);
    ds_buf_free(&expr);
    return 0;
}

static int ds_parse_while(DsParser *p, DsBuf *out) {
    ds_bump(p); /* while */
    DsBuf cpre, cexpr;
    ds_buf_init(&cpre);
    ds_buf_init(&cexpr);
    DsType cty;
    int saved_nsl = p->no_struct_lit;
    p->no_struct_lit = 1;
    int rc = ds_parse_expr(p, &cpre, &cexpr, &cty);
    p->no_struct_lit = saved_nsl;
    if (rc != 0) { ds_buf_free(&cpre); ds_buf_free(&cexpr); return -1; }

    int has_max = 0;
    uint64_t max_val = 0ULL;
    if (ds_peek(p)->kind == DS_KW_MAX) {
        ds_bump(p);
        if (ds_eval_const_expr(p, &max_val) != 0) {
            ds_buf_free(&cpre); ds_buf_free(&cexpr); return -1;
        }
        has_max = 1;
    }

    if (p->loop_depth < 64) p->loop_scope_depth[p->loop_depth] = p->scope_depth + 1;
    p->loop_depth++;
    if (cpre.len == 0u) {
        ds_buf_cstr(out, "while ");
        ds_buf_append(out, cexpr.data, cexpr.len);
        if (has_max) ds_buf_fmt(out, " max %llu", (unsigned long long)max_val);
        ds_buf_cstr(out, "{\n");
        rc = ds_parse_block(p, out, NULL, NULL, NULL, 0);
        ds_buf_cstr(out, "}\n");
    } else {
        ds_buf_cstr(out, "while 1");
        if (has_max) ds_buf_fmt(out, " max %llu", (unsigned long long)max_val);
        ds_buf_cstr(out, "{\n");
        ds_buf_append(out, cpre.data, cpre.len);
        ds_buf_cstr(out, "if !(");
        ds_buf_append(out, cexpr.data, cexpr.len);
        ds_buf_cstr(out, "){break;}\n");
        rc = ds_parse_block(p, out, NULL, NULL, NULL, 0);
        ds_buf_cstr(out, "}\n");
    }
    p->loop_depth--;
    ds_buf_free(&cpre);
    ds_buf_free(&cexpr);
    return rc;
}

static int ds_parse_for(DsParser *p, DsBuf *out) {
    ds_bump(p); /* for */
    const DsTok *vt = ds_peek(p);
    if (vt->kind != DS_IDENT) {
        ds_err(p, "E2001", vt, "expected loop variable name after 'for'");
        return -1;
    }
    ds_bump(p);
    if (ds_expect(p, DS_KW_IN, "'in' in for loop") != 0) return -1;

    /* Try constant bounds first (keeps native fast `for i in a..b` in fir_surface_5tier.jud!) */
    size_t save = p->pos;
    uint64_t cs = 0ULL, ce = 0ULL;
    int is_const_range = 0;
    int incl = 0;
    if (ds_try_eval_const(p, &cs) == 0 &&
        (ds_peek(p)->kind == DS_DOTDOT || ds_peek(p)->kind == DS_DOTDOTEQ)) {
        incl = (ds_bump(p)->kind == DS_DOTDOTEQ);
        if (ds_try_eval_const(p, &ce) == 0 && ds_peek(p)->kind == DS_LBRACE &&
            cs <= 65534ULL && ce <= 65534ULL) {
            is_const_range = 1;
        }
    }

    DsType vty;
    memset(&vty, 0, sizeof(vty));
    vty.kind = DS_TY_WORD;
    vty.struct_idx = -1;

    if (is_const_range) {
        ds_scope_push(p);
        char canon[64];
        if (ds_add_var(p, vt->ptr, vt->len, vty, vt, canon) != 0) { ds_scope_pop(p); return -1; }
        ds_buf_fmt(out, "for %s in %llu%s%llu{\n",
                   canon, (unsigned long long)cs, incl ? "..=" : "..", (unsigned long long)ce);
        if (p->loop_depth < 64) p->loop_scope_depth[p->loop_depth] = p->scope_depth + 1;
        p->loop_depth++;
        int rc = ds_parse_block(p, out, NULL, NULL, NULL, 0);
        p->loop_depth--;
        ds_scope_pop(p);
        ds_buf_cstr(out, "}\n");
        return rc;
    }

    /* Dynamic range fallback: desugar to while loop with safe continue/break */
    p->pos = save;
    DsBuf spre, sexpr, epre, eexpr;
    ds_buf_init(&spre); ds_buf_init(&sexpr);
    ds_buf_init(&epre); ds_buf_init(&eexpr);
    DsType sty, ety;
    int saved_nsl = p->no_struct_lit;
    p->no_struct_lit = 1;
    int rc = ds_parse_expr(p, &spre, &sexpr, &sty);
    if (rc == 0) {
        if (ds_peek(p)->kind == DS_DOTDOT) { incl = 0; ds_bump(p); }
        else if (ds_peek(p)->kind == DS_DOTDOTEQ) { incl = 1; ds_bump(p); }
        else { ds_err(p, "E2001", ds_peek(p), "expected '..' or '..=' in for range"); rc = -1; }
    }
    if (rc == 0) rc = ds_parse_expr(p, &epre, &eexpr, &ety);
    p->no_struct_lit = saved_nsl;
    if (rc != 0) {
        ds_buf_free(&spre); ds_buf_free(&sexpr);
        ds_buf_free(&epre); ds_buf_free(&eexpr);
        return -1;
    }

    int is_signed_range = (sty.kind == DS_TY_I64 || ety.kind == DS_TY_I64);
    if (is_signed_range) vty.kind = DS_TY_I64;

    int fid = p->tmp_seq++;
    ds_scope_push(p);
    char canon[64];
    if (ds_add_var(p, vt->ptr, vt->len, vty, vt, canon) != 0) {
        ds_scope_pop(p);
        ds_buf_free(&spre); ds_buf_free(&sexpr);
        ds_buf_free(&epre); ds_buf_free(&eexpr);
        return -1;
    }
    if (spre.len > 0u) ds_buf_append(out, spre.data, spre.len);
    if (epre.len > 0u) ds_buf_append(out, epre.data, epre.len);
    ds_buf_fmt(out, "let %s=(", canon);
    ds_buf_append(out, sexpr.data, sexpr.len);
    ds_buf_fmt(out, ");\nlet _fe%d=(", fid);
    ds_buf_append(out, eexpr.data, eexpr.len);
    if (is_signed_range) {
        ds_buf_fmt(out, ");\nlet _ff%d=0;\nwhile 1{\nif _ff%d{%s+=1;}\n_ff%d=1;\nif %s(%s,_fe%d){break;}\n",
                   fid, fid, canon, fid, incl ? "i64_gt" : "i64_ge", canon, fid);
    } else {
        ds_buf_fmt(out, ");\nlet _ff%d=0;\nwhile 1{\nif _ff%d{%s+=1;}\n_ff%d=1;\nif %s%s_fe%d{break;}\n",
                   fid, fid, canon, fid, canon, incl ? ">" : ">=", fid);
    }
    ds_buf_free(&spre); ds_buf_free(&sexpr);
    ds_buf_free(&epre); ds_buf_free(&eexpr);

    if (p->loop_depth < 64) p->loop_scope_depth[p->loop_depth] = p->scope_depth + 1;
    p->loop_depth++;
    rc = ds_parse_block(p, out, NULL, NULL, NULL, 0);
    p->loop_depth--;
    ds_scope_pop(p);
    ds_buf_cstr(out, "}\n");
    return rc;
}

static int ds_parse_stmt(
    DsParser *p,
    DsBuf *out,
    int is_tail_pos,
    const char *assign_target,
    int *out_assigned,
    DsType *out_ty,
    int *out_tail_freed
) {
    const DsTok *t = ds_peek(p);
    if (t->kind == DS_SEMI) { ds_bump(p); return 0; }
    if (t->kind == DS_KW_IMPORT) {
        ds_err(p, "E2003", t, "'import' is only allowed at top level");
        return -1;
    }
    if (t->kind == DS_KW_LET) return ds_parse_let(p, out);
    if (t->kind == DS_KW_WHILE) return ds_parse_while(p, out);
    if (t->kind == DS_KW_FOR) return ds_parse_for(p, out);
    if (t->kind == DS_KW_BREAK) {
        if (p->loop_depth <= 0) {
            ds_err(p, "E2001", t, "'break' outside of loop");
            return -1;
        }
        ds_bump(p);
        if (ds_expect(p, DS_SEMI, "';' after 'break'") != 0) return -1;
        if (p->loop_depth <= 64) {
            int lmin = p->loop_scope_depth[p->loop_depth - 1];
            ds_emit_free_large_arrays_from_depth(p, out, lmin);
        }
        ds_buf_cstr(out, "break;\n");
        if (out_tail_freed && ds_peek(p)->kind == DS_RBRACE) *out_tail_freed = 1;
        return 0;
    }
    if (t->kind == DS_KW_CONTINUE) {
        if (p->loop_depth <= 0) {
            ds_err(p, "E2001", t, "'continue' outside of loop");
            return -1;
        }
        ds_bump(p);
        if (ds_expect(p, DS_SEMI, "';' after 'continue'") != 0) return -1;
        if (p->loop_depth <= 64) {
            int lmin = p->loop_scope_depth[p->loop_depth - 1];
            ds_emit_free_large_arrays_from_depth(p, out, lmin);
        }
        ds_buf_cstr(out, "continue;\n");
        if (out_tail_freed && ds_peek(p)->kind == DS_RBRACE) *out_tail_freed = 1;
        return 0;
    }
    if (t->kind == DS_KW_RETURN) {
        ds_bump(p);
        if (ds_peek(p)->kind == DS_SEMI) {
            ds_bump(p);
            ds_emit_free_large_arrays_from_depth(p, out, 1);
            ds_buf_cstr(out, "return 0;\n");
            if (out_tail_freed && ds_peek(p)->kind == DS_RBRACE) *out_tail_freed = 1;
            return 0;
        }
        DsBuf pre, expr; ds_buf_init(&pre); ds_buf_init(&expr); DsType ety;
        int saved_nsl = p->no_struct_lit;
        DsTyKind saved_exp = p->expected_ty_kind;
        p->no_struct_lit = 0;
        p->expected_ty_kind = p->cur_fn_ret_kind;
        int rc = ds_parse_expr(p, &pre, &expr, &ety);
        p->no_struct_lit = saved_nsl;
        p->expected_ty_kind = saved_exp;
        if (rc != 0) { ds_buf_free(&pre); ds_buf_free(&expr); return -1; }
        if (ds_expect(p, DS_SEMI, "';' after return expression") != 0) {
            ds_buf_free(&pre); ds_buf_free(&expr); return -1;
        }
        if (pre.len > 0u) ds_buf_append(out, pre.data, pre.len);
        if (ds_has_large_arrays_from_depth(p, 1)) {
            int rid = p->tmp_seq++;
            ds_buf_fmt(out, "let _rv%d=(", rid);
            ds_buf_append(out, expr.data, expr.len);
            ds_buf_cstr(out, ");\n");
            ds_emit_free_large_arrays_from_depth(p, out, 1);
            ds_buf_fmt(out, "return _rv%d;\n", rid);
        } else {
            ds_buf_cstr(out, "return ");
            ds_buf_append(out, expr.data, expr.len);
            ds_buf_cstr(out, ";\n");
        }
        ds_buf_free(&pre);
        ds_buf_free(&expr);
        if (out_tail_freed && ds_peek(p)->kind == DS_RBRACE) *out_tail_freed = 1;
        return 0;
    }
    if (t->kind == DS_KW_IF) {
        if (assign_target) {
            return ds_parse_if_chain(p, out, assign_target, out_assigned, out_ty, 1);
        }
        if (is_tail_pos && p->cur_fn_has_ret) {
            int id = p->tmp_seq++;
            char dst[32];
            snprintf(dst, sizeof(dst), "_i%d", id);
            DsBuf tmp; ds_buf_init(&tmp);
            int assigned = 0;
            if (ds_parse_if_chain(p, &tmp, dst, &assigned, out_ty, 1) != 0) {
                ds_buf_free(&tmp); return -1;
            }
            if (ds_peek(p)->kind == DS_SEMI) ds_bump(p);
            if (assigned && ds_peek(p)->kind == DS_RBRACE) {
                ds_buf_fmt(out, "let %s=0;\n", dst);
                ds_buf_append(out, tmp.data, tmp.len);
                if (ds_has_large_arrays_from_depth(p, p->scope_depth)) {
                    ds_emit_free_large_arrays_from_depth(p, out, p->scope_depth);
                    if (out_tail_freed) *out_tail_freed = 1;
                }
                ds_buf_fmt(out, "%s\n", dst);
            } else if (assigned) {
                ds_buf_fmt(out, "let %s=0;\n", dst);
                ds_buf_append(out, tmp.data, tmp.len);
            } else {
                ds_buf_append(out, tmp.data, tmp.len);
            }
            ds_buf_free(&tmp);
            return 0;
        }
        if (ds_parse_if_chain(p, out, NULL, NULL, NULL, 0) != 0) return -1;
        if (ds_peek(p)->kind == DS_SEMI) ds_bump(p);
        return 0;
    }
    if (t->kind == DS_KW_MATCH) {
        if (assign_target) {
            return ds_parse_match(p, out, assign_target, out_assigned, out_ty);
        }
        if (is_tail_pos && p->cur_fn_has_ret) {
            int id = p->tmp_seq++;
            char dst[32];
            snprintf(dst, sizeof(dst), "_mr%d", id);
            DsBuf tmp; ds_buf_init(&tmp);
            int assigned = 0;
            if (ds_parse_match(p, &tmp, dst, &assigned, out_ty) != 0) {
                ds_buf_free(&tmp); return -1;
            }
            if (ds_peek(p)->kind == DS_SEMI) ds_bump(p);
            if (assigned && ds_peek(p)->kind == DS_RBRACE) {
                ds_buf_fmt(out, "let %s=0;\n", dst);
                ds_buf_append(out, tmp.data, tmp.len);
                if (ds_has_large_arrays_from_depth(p, p->scope_depth)) {
                    ds_emit_free_large_arrays_from_depth(p, out, p->scope_depth);
                    if (out_tail_freed) *out_tail_freed = 1;
                }
                ds_buf_fmt(out, "%s\n", dst);
            } else if (assigned) {
                ds_buf_fmt(out, "let %s=0;\n", dst);
                ds_buf_append(out, tmp.data, tmp.len);
            } else {
                ds_buf_append(out, tmp.data, tmp.len);
            }
            ds_buf_free(&tmp);
            return 0;
        }
        if (ds_parse_match(p, out, NULL, NULL, NULL) != 0) return -1;
        if (ds_peek(p)->kind == DS_SEMI) ds_bump(p);
        return 0;
    }

    /* Assignments:
     *   1) ident op= expr;
     *   2) ident.field op= expr;  (or self.field op= expr;)
     *   3) ident[idx] op= expr;
     */
    if (t->kind == DS_IDENT || t->kind == DS_KW_SELF) {
        /* 1) ident op= expr; */
        const char *op1 = (t->kind == DS_IDENT) ? ds_assign_op_str(ds_peek_at(p, 1u)->kind) : NULL;
        if (op1) {
            int vi = ds_find_var(p, t->ptr, t->len);
            if (vi < 0) {
                ds_err(p, "E3002", t, "undefined variable '%.*s'", (int)t->len, t->ptr);
                return -1;
            }
            DsVar lhs = p->vars[vi];
            DsTokKind opk = ds_peek_at(p, 1u)->kind;
            ds_bump(p);
            ds_bump(p);
            if (lhs.ty.kind == DS_TY_STRUCT) {
                if (opk != DS_ASSIGN) {
                    ds_err(p, "E2001", t, "compound assignment not supported on struct '%s'", lhs.name);
                    return -1;
                }
                const DsStructDef *sd = &p->structs[lhs.ty.struct_idx];
                if (ds_peek(p)->kind == DS_IDENT && ds_peek_at(p, 1u)->kind == DS_LBRACE) {
                    int si = ds_find_struct(p, ds_peek(p)->ptr, ds_peek(p)->len);
                    if (si != lhs.ty.struct_idx) {
                        ds_err(p, "E2001", ds_peek(p), "struct type mismatch in assignment");
                        return -1;
                    }
                    const DsTok *st = ds_bump(p);
                    DsBuf fexprs[32];
                    DsBuf spre; ds_buf_init(&spre);
                    if (ds_parse_struct_lit(p, si, &spre, fexprs, st) != 0) { ds_buf_free(&spre); return -1; }
                    if (ds_expect(p, DS_SEMI, "';' after assignment") != 0) {
                        ds_buf_free(&spre);
                        for (int f = 0; f < sd->n_fields; f++) ds_buf_free(&fexprs[f]);
                        return -1;
                    }
                    if (spre.len > 0u) ds_buf_append(out, spre.data, spre.len);
                    ds_buf_free(&spre);
                    for (int f = 0; f < sd->n_fields; f++) {
                        ds_emit_struct_slot(out, lhs.canon, sd->fields[f].name);
                        ds_buf_cstr(out, "=(");
                        ds_buf_append(out, fexprs[f].data, fexprs[f].len);
                        ds_buf_cstr(out, ");\n");
                        ds_buf_free(&fexprs[f]);
                    }
                    return 0;
                }
                const DsTok *rt = ds_peek(p);
                int rvi = (rt->kind == DS_IDENT) ? ds_find_var(p, rt->ptr, rt->len) : -1;
                if (rvi < 0 || p->vars[rvi].ty.kind != DS_TY_STRUCT ||
                    p->vars[rvi].ty.struct_idx != lhs.ty.struct_idx) {
                    ds_err(p, "E2001", rt, "expected struct '%s' value in assignment", sd->name);
                    return -1;
                }
                DsVar rhs = p->vars[rvi];
                ds_bump(p);
                if (ds_expect(p, DS_SEMI, "';' after assignment") != 0) return -1;
                for (int f = 0; f < sd->n_fields; f++) {
                    ds_emit_struct_slot(out, lhs.canon, sd->fields[f].name);
                    ds_buf_ch(out, '=');
                    ds_emit_struct_slot(out, rhs.canon, sd->fields[f].name);
                    ds_buf_cstr(out, ";\n");
                }
                return 0;
            }
            if (lhs.ty.kind == DS_TY_ARRAY) {
                ds_err(p, "E2001", t, "whole-array reassignment is not supported (assign elements a[i] = ...)");
                return -1;
            }
            DsBuf pre, expr; ds_buf_init(&pre); ds_buf_init(&expr); DsType ety;
            int saved_nsl = p->no_struct_lit;
            DsTyKind saved_exp = p->expected_ty_kind;
            p->no_struct_lit = 0;
            p->expected_ty_kind = lhs.ty.kind;
            int rc = ds_parse_expr(p, &pre, &expr, &ety);
            p->no_struct_lit = saved_nsl;
            p->expected_ty_kind = saved_exp;
            if (rc != 0) { ds_buf_free(&pre); ds_buf_free(&expr); return -1; }
            if (ds_expect(p, DS_SEMI, "';' after assignment") != 0) {
                ds_buf_free(&pre); ds_buf_free(&expr); return -1;
            }
            if (pre.len > 0u) ds_buf_append(out, pre.data, pre.len);
            int arc = ds_emit_typed_assign(p, t, out, lhs.canon, lhs.ty.kind, opk, expr.data, expr.len);
            ds_buf_free(&pre);
            ds_buf_free(&expr);
            return arc;
        }

        /* 2) ident.field op= expr; or self.field op= expr; */
        if (ds_peek_at(p, 1u)->kind == DS_DOT &&
            ds_peek_at(p, 2u)->kind == DS_IDENT &&
            ds_assign_op_str(ds_peek_at(p, 3u)->kind) != NULL) {
            int vi = (t->kind == DS_KW_SELF) ? ds_find_var(p, "self", 4u) : ds_find_var(p, t->ptr, t->len);
            if (vi < 0) {
                ds_err(p, "E3002", t, "undefined variable '%.*s'", (int)t->len, t->ptr);
                return -1;
            }
            DsVar lhs = p->vars[vi];
            if (lhs.ty.kind != DS_TY_STRUCT) {
                ds_err(p, "E2001", t, "variable '%s' is not a struct", lhs.name);
                return -1;
            }
            const DsStructDef *sd = &p->structs[lhs.ty.struct_idx];
            const DsTok *ft = ds_peek_at(p, 2u);
            int fi = ds_find_field(sd, ft->ptr, ft->len);
            if (fi < 0) {
                ds_err(p, "E3002", ft, "unknown field '%.*s' on struct '%s'",
                       (int)ft->len, ft->ptr, sd->name);
                return -1;
            }
            DsTokKind fopk = ds_peek_at(p, 3u)->kind;
            ds_bump(p); ds_bump(p); ds_bump(p); ds_bump(p);
            DsBuf pre, expr; ds_buf_init(&pre); ds_buf_init(&expr); DsType ety;
            int saved_nsl = p->no_struct_lit;
            DsTyKind saved_exp = p->expected_ty_kind;
            p->no_struct_lit = 0;
            p->expected_ty_kind = sd->fields[fi].kind;
            int rc = ds_parse_expr(p, &pre, &expr, &ety);
            p->no_struct_lit = saved_nsl;
            p->expected_ty_kind = saved_exp;
            if (rc != 0) { ds_buf_free(&pre); ds_buf_free(&expr); return -1; }
            if (ds_expect(p, DS_SEMI, "';' after field assignment") != 0) {
                ds_buf_free(&pre); ds_buf_free(&expr); return -1;
            }
            if (pre.len > 0u) ds_buf_append(out, pre.data, pre.len);
            char slot[80];
            snprintf(slot, sizeof(slot), "_s_%.24s_%.24s", lhs.canon, sd->fields[fi].name);
            int arc = ds_emit_typed_assign(p, ft, out, slot, sd->fields[fi].kind, fopk, expr.data, expr.len);
            ds_buf_free(&pre);
            ds_buf_free(&expr);
            return arc;
        }

        /* 3) ident[idx] op= expr; (lookahead past balanced [...] for assign op) */
        if (t->kind == DS_IDENT && ds_peek_at(p, 1u)->kind == DS_LBRACK) {
            size_t scan = p->pos + 2u;
            int depth = 1;
            while (scan < p->n_toks && depth > 0) {
                if (p->toks[scan].kind == DS_LBRACK) depth++;
                else if (p->toks[scan].kind == DS_RBRACK) depth--;
                scan++;
            }
            const char *aop = (depth == 0 && scan < p->n_toks) ? ds_assign_op_str(p->toks[scan].kind) : NULL;
            if (aop) {
                DsTokKind aopk = p->toks[scan].kind;
                int vi = ds_find_var(p, t->ptr, t->len);
                if (vi < 0) {
                    ds_err(p, "E3002", t, "undefined variable '%.*s'", (int)t->len, t->ptr);
                    return -1;
                }
                DsVar arr = p->vars[vi];
                if (arr.ty.kind != DS_TY_ARRAY) {
                    ds_err(p, "E2001", t, "cannot index non-array variable '%s'", arr.name);
                    return -1;
                }
                ds_bump(p); /* ident */
                ds_bump(p); /* [ */
                uint64_t cidx = 0ULL;
                size_t idx_save = p->pos;
                int is_const_idx = (arr.ty.arr_len <= 64 && ds_try_eval_const(p, &cidx) == 0 && ds_peek(p)->kind == DS_RBRACK);
                DsBuf ipre, iexpr; ds_buf_init(&ipre); ds_buf_init(&iexpr);
                if (is_const_idx) {
                    ds_bump(p); /* ] */
                } else {
                    p->pos = idx_save;
                    DsType ity;
                    int saved_nsl = p->no_struct_lit;
                    p->no_struct_lit = 0;
                    int rc = ds_parse_expr(p, &ipre, &iexpr, &ity);
                    p->no_struct_lit = saved_nsl;
                    if (rc != 0 || ds_expect(p, DS_RBRACK, "']'") != 0) {
                        ds_buf_free(&ipre); ds_buf_free(&iexpr); return -1;
                    }
                }
                ds_bump(p); /* op= */
                DsBuf vpre, vexpr; ds_buf_init(&vpre); ds_buf_init(&vexpr); DsType vty;
                int saved_nsl = p->no_struct_lit;
                DsTyKind saved_exp = p->expected_ty_kind;
                p->no_struct_lit = 0;
                p->expected_ty_kind = arr.ty.elem_kind;
                int rc = ds_parse_expr(p, &vpre, &vexpr, &vty);
                p->no_struct_lit = saved_nsl;
                p->expected_ty_kind = saved_exp;
                if (rc != 0 || ds_expect(p, DS_SEMI, "';' after array assignment") != 0) {
                    ds_buf_free(&ipre); ds_buf_free(&iexpr);
                    ds_buf_free(&vpre); ds_buf_free(&vexpr);
                    return -1;
                }
                if (ipre.len > 0u) ds_buf_append(out, ipre.data, ipre.len);
                if (vpre.len > 0u) ds_buf_append(out, vpre.data, vpre.len);
                int arc = 0;
                if (arr.ty.arr_len > 64) {
                    /* Large array (65..65536): bytes_set_u16 + typed read-modify-write via __idx_k */
                    if (aopk == DS_ASSIGN) {
                        ds_buf_fmt(out, "bytes_set_u16(%s,(", arr.canon);
                        ds_buf_append(out, iexpr.data, iexpr.len);
                        ds_buf_cstr(out, "),(");
                        ds_buf_append(out, vexpr.data, vexpr.len);
                        ds_buf_cstr(out, "));\n");
                    } else {
                        int id = p->tmp_seq++;
                        ds_buf_fmt(out, "let __idx_%d=(", id);
                        ds_buf_append(out, iexpr.data, iexpr.len);
                        ds_buf_fmt(out, ");\nlet __val_%d=(", id);
                        ds_buf_append(out, vexpr.data, vexpr.len);
                        ds_buf_cstr(out, ");\n");
                        if (arr.ty.elem_kind == DS_TY_F64) {
                            const char *fn = NULL;
                            if (aopk == DS_ADD_EQ) fn = "f64_add";
                            else if (aopk == DS_SUB_EQ) fn = "f64_sub";
                            else if (aopk == DS_MUL_EQ) fn = "f64_mul";
                            else if (aopk == DS_DIV_EQ) fn = "f64_div";
                            else {
                                ds_err(p, "E2001", t, "compound modulo '%%=' is not supported on [f64; N]");
                                arc = -1;
                            }
                            if (arc == 0) {
                                ds_buf_fmt(out, "bytes_set_u16(%s,__idx_%d,%s(bytes_get_u16(%s,__idx_%d),__val_%d));\n",
                                           arr.canon, id, fn, arr.canon, id, id);
                            }
                        } else if (arr.ty.elem_kind == DS_TY_I64 && (aopk == DS_DIV_EQ || aopk == DS_MOD_EQ)) {
                            const char *fn = (aopk == DS_DIV_EQ) ? "i64_div" : "i64_mod";
                            ds_buf_fmt(out, "bytes_set_u16(%s,__idx_%d,%s(bytes_get_u16(%s,__idx_%d),__val_%d));\n",
                                       arr.canon, id, fn, arr.canon, id, id);
                        } else {
                            char binop = (aopk == DS_ADD_EQ) ? '+' : (aopk == DS_SUB_EQ ? '-' : (aopk == DS_MUL_EQ ? '*' : (aopk == DS_DIV_EQ ? '/' : '%')));
                            ds_buf_fmt(out, "bytes_set_u16(%s,__idx_%d,(bytes_get_u16(%s,__idx_%d)%c__val_%d));\n",
                                       arr.canon, id, arr.canon, id, binop, id);
                        }
                    }
                } else if (is_const_idx) {
                    if (cidx < (uint64_t)arr.ty.arr_len) {
                        char slot[80];
                        snprintf(slot, sizeof(slot), "_a_%.28s_%d", arr.canon, (int)cidx);
                        arc = ds_emit_typed_assign(p, t, out, slot, arr.ty.elem_kind, aopk, vexpr.data, vexpr.len);
                    } else {
                        int did = p->tmp_seq++;
                        ds_buf_fmt(out, "let _d%d=(", did);
                        ds_buf_append(out, vexpr.data, vexpr.len);
                        ds_buf_cstr(out, ");\n");
                    }
                } else {
                    int id = p->tmp_seq++;
                    char ivar[32], vvar[32];
                    snprintf(ivar, sizeof(ivar), "_ix%d", id);
                    snprintf(vvar, sizeof(vvar), "_vl%d", id);
                    ds_buf_fmt(out, "let %s=(", ivar);
                    ds_buf_append(out, iexpr.data, iexpr.len);
                    ds_buf_fmt(out, ");\nlet %s=(", vvar);
                    ds_buf_append(out, vexpr.data, vexpr.len);
                    ds_buf_fmt(out, ");\nif %s<%d{\n", ivar, arr.ty.arr_len);
                    arc = ds_emit_arr_write_tree(p, t, out, arr.canon, arr.ty.elem_kind, aopk, ivar, vvar, 0, arr.ty.arr_len);
                    ds_buf_cstr(out, "}\n");
                }
                ds_buf_free(&ipre); ds_buf_free(&iexpr);
                ds_buf_free(&vpre); ds_buf_free(&vexpr);
                return arc;
            }
        }
    }

    /* Expression statement OR tail expression */
    DsBuf pre, expr; ds_buf_init(&pre); ds_buf_init(&expr); DsType ety;
    int saved_nsl = p->no_struct_lit;
    DsTyKind saved_exp = p->expected_ty_kind;
    p->no_struct_lit = 0;
    if (is_tail_pos && !assign_target && p->cur_fn_has_ret) {
        p->expected_ty_kind = p->cur_fn_ret_kind;
    }
    int rc = ds_parse_expr(p, &pre, &expr, &ety);
    p->no_struct_lit = saved_nsl;
    p->expected_ty_kind = saved_exp;
    if (rc != 0) { ds_buf_free(&pre); ds_buf_free(&expr); return -1; }

    if (ds_peek(p)->kind == DS_SEMI) {
        ds_bump(p);
        if (pre.len > 0u) ds_buf_append(out, pre.data, pre.len);
        ds_buf_append(out, expr.data, expr.len);
        ds_buf_cstr(out, ";\n");
    } else if (ds_peek(p)->kind == DS_RBRACE && is_tail_pos) {
        if (pre.len > 0u) ds_buf_append(out, pre.data, pre.len);
        int has_la = ds_has_large_arrays_from_depth(p, p->scope_depth);
        if (assign_target) {
            ds_buf_fmt(out, "%s=(", assign_target);
            ds_buf_append(out, expr.data, expr.len);
            ds_buf_cstr(out, ");\n");
            if (has_la) {
                ds_emit_free_large_arrays_from_depth(p, out, p->scope_depth);
                if (out_tail_freed) *out_tail_freed = 1;
            }
            if (out_assigned) *out_assigned = 1;
        } else if (has_la) {
            int rid = p->tmp_seq++;
            ds_buf_fmt(out, "let _rv%d=(", rid);
            ds_buf_append(out, expr.data, expr.len);
            ds_buf_cstr(out, ");\n");
            ds_emit_free_large_arrays_from_depth(p, out, p->scope_depth);
            ds_buf_fmt(out, "_rv%d\n", rid);
            if (out_tail_freed) *out_tail_freed = 1;
        } else {
            ds_buf_append(out, expr.data, expr.len);
            ds_buf_ch(out, '\n');
        }
        if (out_ty) *out_ty = ety;
    } else {
        char got[48];
        ds_tok_desc(ds_peek(p), got, sizeof(got));
        ds_err(p, "E2001", ds_peek(p), "expected ';' after expression, found %s", got);
        ds_buf_free(&pre); ds_buf_free(&expr);
        return -1;
    }
    ds_buf_free(&pre);
    ds_buf_free(&expr);
    return 0;
}

static int ds_parse_block(
    DsParser *p,
    DsBuf *out,
    const char *assign_target,
    int *out_assigned,
    DsType *out_ty,
    int allow_tail
) {
    if (ds_expect(p, DS_LBRACE, "'{'") != 0) return -1;
    ds_scope_push(p);
    int tail_freed = 0;
    while (ds_peek(p)->kind != DS_RBRACE && ds_peek(p)->kind != DS_EOF) {
        if (ds_parse_stmt(p, out, allow_tail, assign_target, out_assigned, out_ty, &tail_freed) != 0) {
            ds_scope_pop(p);
            return -1;
        }
    }
    if (!tail_freed && ds_has_large_arrays_from_depth(p, p->scope_depth)) {
        ds_emit_free_large_arrays_from_depth(p, out, p->scope_depth);
    }
    ds_scope_pop(p);
    return ds_expect(p, DS_RBRACE, "'}'");
}

static int ds_emit_fn_def(DsParser *p, int impl_struct_idx, DsBuf *out) {
    DsFnSig sig;
    if (ds_parse_fn_header(p, impl_struct_idx, &sig) != 0) return -1;

    p->n_vars = 0;
    p->scope_depth = 0;
    p->n_used = 0;
    p->tmp_seq = 0;
    p->rename_seq = 0;
    p->loop_depth = 0;
    p->cur_fn_has_ret = sig.has_ret;
    p->cur_fn_ret_kind = sig.has_ret ? sig.ret_ty.kind : DS_TY_VOID;
    p->expected_ty_kind = DS_TY_WORD;
    p->in_fn = 1;
    snprintf(p->cur_fn_name, sizeof(p->cur_fn_name), "%s", sig.mangled);

    ds_scope_push(p);

    ds_buf_fmt(out, "fn %s(", sig.mangled);
    int emitted_p = 0;

    if (sig.has_self && impl_struct_idx >= 0) {
        DsType sty;
        memset(&sty, 0, sizeof(sty));
        sty.kind = DS_TY_STRUCT;
        sty.struct_idx = impl_struct_idx;
        char self_canon[64];
        if (ds_add_var(p, "self", 4u, sty, ds_peek(p), self_canon) != 0) return -1;
        const DsStructDef *sd = &p->structs[impl_struct_idx];
        for (int f = 0; f < sd->n_fields; f++) {
            if (emitted_p++) ds_buf_ch(out, ',');
            ds_emit_struct_slot(out, self_canon, sd->fields[f].name);
            ds_buf_cstr(out, ":word");
        }
    }

    for (int i = 0; i < sig.n_params; i++) {
        char pcanon[64];
        if (ds_add_var(p, sig.params[i].name, strlen(sig.params[i].name), sig.params[i].ty, ds_peek(p), pcanon) != 0) {
            return -1;
        }
        if (sig.params[i].ty.kind == DS_TY_STRUCT) {
            const DsStructDef *sd = &p->structs[sig.params[i].ty.struct_idx];
            for (int f = 0; f < sd->n_fields; f++) {
                if (emitted_p++) ds_buf_ch(out, ',');
                ds_emit_struct_slot(out, pcanon, sd->fields[f].name);
                ds_buf_cstr(out, ":word");
            }
        } else {
            if (emitted_p++) ds_buf_ch(out, ',');
            ds_buf_fmt(out, "%s:word", pcanon);
        }
    }

    if (sig.has_ret) ds_buf_cstr(out, ")->word{\n");
    else ds_buf_cstr(out, "){\n");

    int rc = ds_parse_block(p, out, NULL, NULL, NULL, sig.has_ret ? 1 : 0);
    ds_scope_pop(p);
    p->in_fn = 0;
    p->cur_fn_name[0] = '\0';
    if (rc != 0) return -1;
    ds_buf_cstr(out, "}\n");
    return 0;
}

static int ds_pass2_emit(DsParser *p, DsBuf *out) {
    p->pos = 0u;
    if (p->word_declared) ds_buf_fmt(out, "word %s;\n", p->word_name);

    p->n_vars = 0;
    p->scope_depth = 0;
    p->n_used = 0;
    p->tmp_seq = 0;
    p->rename_seq = 0;
    p->loop_depth = 0;
    p->cur_fn_has_ret = 1;

    while (ds_peek(p)->kind != DS_EOF) {
        const DsTok *t = ds_peek(p);
        if (t->kind == DS_KW_PUB) { ds_bump(p); t = ds_peek(p); }

        if (t->kind == DS_KW_WORD || t->kind == DS_KW_CONST) {
            while (ds_peek(p)->kind != DS_SEMI && ds_peek(p)->kind != DS_EOF) ds_bump(p);
            if (ds_peek(p)->kind == DS_SEMI) ds_bump(p);
            continue;
        }
        if (t->kind == DS_KW_ENUM || t->kind == DS_KW_STRUCT) {
            ds_bump(p);
            while (ds_peek(p)->kind != DS_LBRACE && ds_peek(p)->kind != DS_EOF) ds_bump(p);
            if (ds_skip_balanced_braces(p) != 0) return -1;
            if (ds_peek(p)->kind == DS_SEMI) ds_bump(p);
            continue;
        }
        if (t->kind == DS_KW_FN) {
            if (ds_emit_fn_def(p, -1, out) != 0) return -1;
            continue;
        }
        if (t->kind == DS_KW_IMPL) {
            ds_bump(p);
            const DsTok *st = ds_peek(p);
            int si = ds_find_struct(p, st->ptr, st->len);
            if (si < 0) {
                ds_err(p, "E3002", st, "impl for undefined struct '%.*s'", (int)st->len, st->ptr);
                return -1;
            }
            ds_bump(p);
            if (ds_expect(p, DS_LBRACE, "'{'") != 0) return -1;
            while (ds_peek(p)->kind != DS_RBRACE && ds_peek(p)->kind != DS_EOF) {
                if (ds_peek(p)->kind == DS_KW_PUB) ds_bump(p);
                if (ds_emit_fn_def(p, si, out) != 0) return -1;
            }
            if (ds_expect(p, DS_RBRACE, "'}'") != 0) return -1;
            continue;
        }
        if (ds_parse_stmt(p, out, 1, NULL, NULL, NULL, NULL) != 0) return -1;
    }
    if (ds_has_large_arrays_from_depth(p, 0)) {
        ds_emit_free_large_arrays_from_depth(p, out, 0);
    }
    return 0;
}

/* -------------------------------------------------------------------------
 * Multi-File `import "rel/path.jds";` Resolver (v1.6.0)
 * ------------------------------------------------------------------------- */
typedef struct {
    char path[4096];
    int has_stat;
    dev_t dev;
    ino_t ino;
} DsFileId;

typedef struct {
    DsFileId loaded[64];
    int n_loaded;
    DsFileId stack[16];
    int depth;
    char word_name[16];
    int word_declared;
    DsBuf body;
    FirSurfaceDiag *diag;
} DsImportCtx;

typedef struct {
    size_t start;
    size_t end;
} DsByteRange;

static uint8_t *ds_read_file_bytes(const char *path, size_t *out_len) {
    *out_len = 0u;
    FILE *fp = fopen(path, "rb");
    if (!fp) return NULL;
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return NULL; }
    long sz = ftell(fp);
    if (sz < 0) { fclose(fp); return NULL; }
    rewind(fp);
    uint8_t *buf = (uint8_t *)malloc((size_t)sz + 1u);
    if (!buf) { fclose(fp); return NULL; }
    size_t nr = (sz > 0) ? fread(buf, 1u, (size_t)sz, fp) : 0u;
    fclose(fp);
    buf[nr] = 0u;
    *out_len = nr;
    return buf;
}

static void ds_normalize_abs_path(const char *in_path, char out[4096]) {
    char raw[4096];
    if (!in_path || !in_path[0]) {
        snprintf(out, 4096u, ".");
        return;
    }
    if (in_path[0] == '/') {
        snprintf(raw, sizeof(raw), "%s", in_path);
    } else {
        char cwd[2048];
        if (getcwd(cwd, sizeof(cwd)) != NULL) {
            snprintf(raw, sizeof(raw), "%s/%s", cwd, in_path);
        } else {
            snprintf(raw, sizeof(raw), "%s", in_path);
        }
    }
    /* Collapse /./, //, and a/.. segments cleanly */
    const char *segs[256];
    size_t seg_lens[256];
    int nsegs = 0;
    int is_abs = (raw[0] == '/');
    const char *p = raw;
    while (*p) {
        while (*p == '/' || *p == '\\') p++;
        if (!*p) break;
        const char *st = p;
        while (*p && *p != '/' && *p != '\\') p++;
        size_t sl = (size_t)(p - st);
        if (sl == 1u && st[0] == '.') continue;
        if (sl == 2u && st[0] == '.' && st[1] == '.') {
            if (nsegs > 0) nsegs--;
            continue;
        }
        if (nsegs < 256) {
            segs[nsegs] = st;
            seg_lens[nsegs] = sl;
            nsegs++;
        }
    }
    size_t pos = 0u;
    if (is_abs && pos + 1u < 4096u) out[pos++] = '/';
    for (int i = 0; i < nsegs; i++) {
        if (i > 0 && pos + 1u < 4096u) out[pos++] = '/';
        size_t copy = seg_lens[i];
        if (pos + copy >= 4096u) copy = 4095u - pos;
        memcpy(out + pos, segs[i], copy);
        pos += copy;
    }
    if (pos == 0u) out[pos++] = is_abs ? '/' : '.';
    out[pos] = '\0';
}

static void ds_make_file_id(const char *path, DsFileId *fid) {
    memset(fid, 0, sizeof(*fid));
    ds_normalize_abs_path(path, fid->path);
    struct stat st;
    if (path && path[0] && stat(path, &st) == 0) {
        fid->has_stat = 1;
        fid->dev = st.st_dev;
        fid->ino = st.st_ino;
    }
}

static int ds_file_id_eq(const DsFileId *a, const DsFileId *b) {
    if (a->has_stat && b->has_stat) {
        return (a->dev == b->dev && a->ino == b->ino);
    }
    return strcmp(a->path, b->path) == 0;
}

static int ds_unquote_import_path(const DsTok *tok, char out[1024], FirSurfaceDiag *diag) {
    if (!tok || tok->kind != DS_STR || tok->len < 2u) {
        ds_set_diag(diag, "E2003", tok ? tok->line : 1u, tok ? tok->col : 1u,
                    "expected string literal path after 'import'");
        return -1;
    }
    size_t o = 0u;
    for (size_t i = 1u; i + 1u < tok->len; i++) {
        char c = tok->ptr[i];
        if (c == '\\') {
            ds_set_diag(diag, "E2003", tok->line, tok->col, "invalid escape or backslash in import path");
            return -1;
        }
        if (o + 1u >= 1024u) {
            ds_set_diag(diag, "E2003", tok->line, tok->col, "import path too long");
            return -1;
        }
        out[o++] = c;
    }
    out[o] = '\0';
    if (o == 0u) {
        ds_set_diag(diag, "E2003", tok->line, tok->col, "empty import path");
        return -1;
    }
    if (out[0] == '/' || out[0] == '\\' ||
        (isalpha((unsigned char)out[0]) && out[1] == ':')) {
        ds_set_diag(diag, "E2003", tok->line, tok->col, "absolute import path '%s' is not allowed", out);
        return -1;
    }
    /* Reject '..' traversal in any path segment */
    const char *p = out;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        const char *st = p;
        while (*p && *p != '/') p++;
        if ((size_t)(p - st) == 2u && st[0] == '.' && st[1] == '.') {
            ds_set_diag(diag, "E2003", tok->line, tok->col,
                        "path traversal '..' in import '%s' is not allowed", out);
            return -1;
        }
    }
    return 0;
}

static void ds_resolve_rel_import(const char *cur_path, const char *rel, char out[4096]) {
    if (!cur_path || !cur_path[0]) {
        snprintf(out, 4096u, "%s", rel);
        return;
    }
    const char *sl = strrchr(cur_path, '/');
    const char *bs = strrchr(cur_path, '\\');
    if (bs && (!sl || bs > sl)) sl = bs;
    if (!sl) {
        snprintf(out, 4096u, "%s", rel);
        return;
    }
    size_t dlen = (size_t)(sl - cur_path);
    if (dlen == 0u) {
        snprintf(out, 4096u, "/%s", rel);
        return;
    }
    if (dlen > 3000u) dlen = 3000u;
    snprintf(out, 4096u, "%.*s/%s", (int)dlen, cur_path, rel);
}

static int ds_import_process_file(
    DsImportCtx *ctx,
    const char *file_path,
    const uint8_t *src,
    size_t src_len,
    const DsTok *import_site_tok
) {
    DsFileId fid;
    ds_make_file_id(file_path, &fid);

    for (int i = 0; i < ctx->depth; i++) {
        if (ds_file_id_eq(&ctx->stack[i], &fid)) {
            ds_set_diag(ctx->diag, "E2003",
                        import_site_tok ? import_site_tok->line : 1u,
                        import_site_tok ? import_site_tok->col : 1u,
                        "circular import detected involving '%s'", file_path ? file_path : "<input>");
            return -1;
        }
    }
    for (int i = 0; i < ctx->n_loaded; i++) {
        if (ds_file_id_eq(&ctx->loaded[i], &fid)) {
            return 0; /* diamond import deduplication */
        }
    }
    if (ctx->depth >= 16) {
        ds_set_diag(ctx->diag, "E2003",
                    import_site_tok ? import_site_tok->line : 1u,
                    import_site_tok ? import_site_tok->col : 1u,
                    "import nesting depth exceeds maximum (16)");
        return -1;
    }
    if (ctx->n_loaded >= 64) {
        ds_set_diag(ctx->diag, "E2003",
                    import_site_tok ? import_site_tok->line : 1u,
                    import_site_tok ? import_site_tok->col : 1u,
                    "imported file count exceeds maximum (64)");
        return -1;
    }

    ctx->stack[ctx->depth++] = fid;

    DsTokVec tv;
    if (ds_lex(src, src_len, &tv, ctx->diag) != 0) {
        ctx->depth--;
        return -1;
    }

    DsByteRange strips[128];
    int n_strips = 0;
    size_t import_tok_idx[64];
    int n_imports = 0;

    /* Pass A: Scan top-level word headers & import statements in this file */
    int bdepth = 0;
    int at_stmt_start = 1;
    for (size_t i = 0u; i < tv.count && tv.items[i].kind != DS_EOF; i++) {
        DsTokKind k = tv.items[i].kind;
        if (k == DS_LBRACE) { bdepth++; at_stmt_start = 0; continue; }
        if (k == DS_RBRACE) {
            if (bdepth > 0) bdepth--;
            if (bdepth == 0) at_stmt_start = 1;
            continue;
        }
        if (bdepth != 0) continue;
        if (k == DS_SEMI) { at_stmt_start = 1; continue; }
        if (k == DS_KW_PUB && at_stmt_start) continue;
        if (!at_stmt_start) continue;

        if (k == DS_KW_WORD) {
            if (i + 2u >= tv.count || tv.items[i + 1u].kind != DS_IDENT || tv.items[i + 2u].kind != DS_SEMI) {
                ds_set_diag(ctx->diag, "E2001", tv.items[i].line, tv.items[i].col,
                            "malformed 'word' declaration");
                free(tv.items);
                ctx->depth--;
                return -1;
            }
            const DsTok *wt = &tv.items[i + 1u];
            char wn[16];
            if (ds_tok_eq(wt, "u8")) snprintf(wn, sizeof(wn), "u8");
            else if (ds_tok_eq(wt, "u16")) snprintf(wn, sizeof(wn), "u16");
            else if (ds_tok_eq(wt, "u32")) snprintf(wn, sizeof(wn), "u32");
            else if (ds_tok_eq(wt, "u64")) snprintf(wn, sizeof(wn), "u64");
            else {
                ds_set_diag(ctx->diag, "E2001", wt->line, wt->col,
                            "unsupported word width '%.*s'", (int)wt->len, wt->ptr);
                free(tv.items);
                ctx->depth--;
                return -1;
            }
            if (ctx->word_declared) {
                if (strcmp(ctx->word_name, wn) != 0) {
                    ds_set_diag(ctx->diag, "E2003", wt->line, wt->col,
                                "word width mismatch in '%s': expected 'word %s;', found 'word %s;'",
                                file_path ? file_path : "<input>", ctx->word_name, wn);
                    free(tv.items);
                    ctx->depth--;
                    return -1;
                }
            } else {
                ctx->word_declared = 1;
                snprintf(ctx->word_name, sizeof(ctx->word_name), "%s", wn);
            }
            if (n_strips < 128) {
                strips[n_strips].start = (size_t)(tv.items[i].ptr - (const char *)src);
                strips[n_strips].end = (size_t)(tv.items[i + 2u].ptr - (const char *)src) + tv.items[i + 2u].len;
                n_strips++;
            }
            i += 2u;
            at_stmt_start = 1;
            continue;
        }
        if (k == DS_KW_IMPORT) {
            if (i + 2u >= tv.count || tv.items[i + 1u].kind != DS_STR || tv.items[i + 2u].kind != DS_SEMI) {
                ds_set_diag(ctx->diag, "E2003", tv.items[i].line, tv.items[i].col,
                            "expected `import \"rel/path.jds\";`");
                free(tv.items);
                ctx->depth--;
                return -1;
            }
            if (n_imports >= 64) {
                ds_set_diag(ctx->diag, "E2003", tv.items[i].line, tv.items[i].col,
                            "too many import statements in single file (max 64)");
                free(tv.items);
                ctx->depth--;
                return -1;
            }
            import_tok_idx[n_imports++] = i;
            if (n_strips < 128) {
                strips[n_strips].start = (size_t)(tv.items[i].ptr - (const char *)src);
                strips[n_strips].end = (size_t)(tv.items[i + 2u].ptr - (const char *)src) + tv.items[i + 2u].len;
                n_strips++;
            }
            i += 2u;
            at_stmt_start = 1;
            continue;
        }
        at_stmt_start = 0;
    }

    /* Pass B: Recursively resolve all imported files BEFORE emitting this file's declarations */
    for (int ii = 0; ii < n_imports; ii++) {
        size_t ti = import_tok_idx[ii];
        const DsTok *ptok = &tv.items[ti + 1u];
        char rel[1024];
        if (ds_unquote_import_path(ptok, rel, ctx->diag) != 0) {
            free(tv.items);
            ctx->depth--;
            return -1;
        }
        char resolved[4096];
        ds_resolve_rel_import(file_path, rel, resolved);
        size_t ilen = 0u;
        uint8_t *ibuf = ds_read_file_bytes(resolved, &ilen);
        if (!ibuf) {
            ds_set_diag(ctx->diag, "E2003", ptok->line, ptok->col,
                        "cannot open imported file '%s' (resolved '%s')", rel, resolved);
            free(tv.items);
            ctx->depth--;
            return -1;
        }
        uint8_t *vsrc = NULL;
        size_t vlen = 0u;
        if (fir_variant_preprocess_surface(resolved, ibuf, ilen, &vsrc, &vlen) != 0) {
            free(ibuf);
            ds_set_diag(ctx->diag, "E2003", ptok->line, ptok->col,
                        "variant dialect preprocessing failed for imported file '%s'", rel);
            free(tv.items);
            ctx->depth--;
            return -1;
        }
        if (vsrc) {
            free(ibuf);
            ibuf = vsrc;
            ilen = vlen;
        }
        int rrc = ds_import_process_file(ctx, resolved, ibuf, ilen, ptok);
        free(ibuf);
        if (rrc != 0) {
            free(tv.items);
            ctx->depth--;
            return -1;
        }
    }

    free(tv.items);

    /* Pass C: Append this file's bytes with `word ...;` and `import ...;` ranges stripped */
    size_t cursor = 0u;
    if (src_len >= 3u && src[0] == 0xEFu && src[1] == 0xBBu && src[2] == 0xBFu) cursor = 3u;
    for (int si = 0; si < n_strips; si++) {
        if (strips[si].start > cursor && strips[si].start <= src_len) {
            ds_buf_append(&ctx->body, (const char *)(src + cursor), strips[si].start - cursor);
        }
        if (strips[si].end > cursor && strips[si].end <= src_len) {
            cursor = strips[si].end;
        }
    }
    if (cursor < src_len) {
        ds_buf_append(&ctx->body, (const char *)(src + cursor), src_len - cursor);
    }
    ds_buf_ch(&ctx->body, '\n');

    ctx->depth--;
    if (ctx->n_loaded < 64) {
        ctx->loaded[ctx->n_loaded++] = fid;
    }
    return ctx->body.oom ? -1 : 0;
}

/* Returns 0 with *out_merged == NULL if file has no top-level imports (fast path),
 * 0 with *out_merged != NULL if imports were resolved & inlined, -1 on error. */
static int ds_resolve_imports_if_needed(
    const char *in_path,
    const uint8_t *src,
    size_t src_len,
    uint8_t **out_merged,
    size_t *out_len,
    FirSurfaceDiag *diag
) {
    *out_merged = NULL;
    *out_len = 0u;

    /* Quick lexical check: only allocate DsImportCtx when a top-level `import` exists */
    DsTokVec quick;
    if (ds_lex(src, src_len, &quick, diag) != 0) return -1;
    int has_import = 0;
    int bdepth = 0;
    for (size_t i = 0u; i < quick.count && quick.items[i].kind != DS_EOF; i++) {
        if (quick.items[i].kind == DS_LBRACE) bdepth++;
        else if (quick.items[i].kind == DS_RBRACE) { if (bdepth > 0) bdepth--; }
        else if (bdepth == 0 && quick.items[i].kind == DS_KW_IMPORT) {
            has_import = 1;
            break;
        }
    }
    free(quick.items);
    if (!has_import) return 0;

    DsImportCtx *ctx = (DsImportCtx *)calloc(1u, sizeof(DsImportCtx));
    if (!ctx) {
        ds_set_diag(diag, "E6001", 1u, 1u, "out of memory during import resolution");
        return -1;
    }
    ds_buf_init(&ctx->body);
    ctx->diag = diag;

    int rc = ds_import_process_file(ctx, in_path, src, src_len, NULL);
    if (rc != 0 || ctx->body.oom) {
        if (ctx->body.oom && diag && !diag->msg[0]) {
            ds_set_diag(diag, "E6001", 1u, 1u, "out of memory during import resolution");
        }
        ds_buf_free(&ctx->body);
        free(ctx);
        return -1;
    }

    DsBuf combined;
    ds_buf_init(&combined);
    if (ctx->word_declared) {
        ds_buf_fmt(&combined, "word %s;\n", ctx->word_name);
    }
    ds_buf_append(&combined, ctx->body.data, ctx->body.len);
    ds_buf_free(&ctx->body);
    free(ctx);

    if (combined.oom) {
        ds_buf_free(&combined);
        ds_set_diag(diag, "E6001", 1u, 1u, "out of memory assembling imports");
        return -1;
    }
    *out_merged = (uint8_t *)combined.data;
    *out_len = combined.len;
    return 0;
}

/* -------------------------------------------------------------------------
 * Public entry points
 * ------------------------------------------------------------------------- */
FIR_DS_MAYBE_UNUSED
static void fir_surface_print_diag(const char *in_path, const FirSurfaceDiag *diag) {
    if (!diag) return;
    fprintf(stderr, "error[%s] %s:%u:%u: %s\n",
            diag->code[0] ? diag->code : "E2001",
            in_path ? in_path : "<input>",
            (unsigned)(diag->line ? diag->line : 1u),
            (unsigned)(diag->col ? diag->col : 1u),
            diag->msg[0] ? diag->msg : "surface error");
}

FIR_DS_MAYBE_UNUSED
static int fir_surface_desugar_jds(
    const char *in_path,
    const uint8_t *src,
    size_t src_len,
    uint8_t **out_buf,
    size_t *out_len,
    FirSurfaceDiag *diag
) {
    *out_buf = NULL;
    *out_len = 0u;
    if (diag) memset(diag, 0, sizeof(*diag));

    if (!fir_surface_should_desugar(in_path, src, src_len)) {
        return 0;
    }

    uint8_t *merged = NULL;
    size_t merged_len = 0u;
    if (ds_resolve_imports_if_needed(in_path, src, src_len, &merged, &merged_len, diag) != 0) {
        return -1;
    }
    const uint8_t *work_src = merged ? merged : src;
    size_t work_len = merged ? merged_len : src_len;

    DsTokVec tv;
    if (ds_lex(work_src, work_len, &tv, diag) != 0) {
        free(merged);
        return -1;
    }

    DsParser *p = (DsParser *)calloc(1u, sizeof(DsParser));
    if (!p) {
        free(tv.items);
        free(merged);
        ds_set_diag(diag, "E6001", 1u, 1u, "out of memory");
        return -1;
    }
    p->toks = tv.items;
    p->n_toks = tv.count;
    p->diag = diag;

    DsBuf out;
    ds_buf_init(&out);

    int rc = ds_pass1_scan(p);
    if (rc == 0 && !p->has_err) {
        rc = ds_pass2_emit(p, &out);
    }

    int failed = (rc != 0 || p->has_err || out.oom);
    if (out.oom && diag && !diag->msg[0]) {
        ds_set_diag(diag, "E6001", 1u, 1u, "out of memory during desugaring");
    }

    free(p->findings);
    free(p);
    free(tv.items);
    free(merged);

    if (failed) {
        ds_buf_free(&out);
        return -1;
    }

    *out_buf = (uint8_t *)out.data;
    *out_len = out.len;
    return 0;
}

/* -------------------------------------------------------------------------
 * Chunked Surface Normalization (lifts 65,534-byte .jds limit cleanly!)
 * ------------------------------------------------------------------------- */
static int ds_is_canonical_jud_buf(const uint8_t *src, size_t len) {
    if (!src || len == 0u) return 0;
    size_t i = 0u;
    if (len >= 3u && src[0] == 0xEFu && src[1] == 0xBBu && src[2] == 0xBFu) i = 3u;
    while (i < len) {
        uint8_t b = src[i];
        if (b == ' ' || b == '\t' || b == '\r' || b == '\n') { i++; continue; }
        if (b == '/' && i + 1u < len && src[i + 1u] == '/') {
            i += 2u; while (i < len && src[i] != '\n') i++; continue;
        }
        if (b == '/' && i + 1u < len && src[i + 1u] == '*') {
            i += 2u; while (i + 1u < len && !(src[i] == '*' && src[i + 1u] == '/')) i++;
            i = (i + 1u < len) ? (i + 2u) : len; continue;
        }
        break;
    }
    return (i < len && (src[i] == '%' || src[i] == ':')) ? 1 : 0;
}

static size_t ds_strip_jud_word_header(const uint8_t *jud, size_t len) {
    size_t i = 0u;
    while (i < len && (jud[i] == ' ' || jud[i] == '\t' || jud[i] == '\r' || jud[i] == '\n')) i++;
    if (i < len && jud[i] == '%') {
        size_t j = i + 1u;
        while (j < len && ds_is_ident_cont(jud[j])) j++;
        while (j < len && (jud[j] == ' ' || jud[j] == '\t')) j++;
        if (j < len && jud[j] == ';') {
            j++;
            while (j < len && (jud[j] == '\r' || jud[j] == '\n')) j++;
            return j;
        }
    }
    return 0u;
}

typedef struct {
    size_t start;
    size_t end;
    size_t tok_count;
} DsChunkItem;

FIR_DS_MAYBE_UNUSED
static int fir_surface_normalize_chunked(
    const char *in_path,
    const uint8_t *jds_src,
    size_t jds_len,
    uint8_t **out_jud,
    size_t *out_len,
    FirSurfaceDiag *diag
) {
    *out_jud = NULL;
    *out_len = 0u;
    if (judecca_fn_surface_normalize_to_jud == NULL) {
        ds_set_diag(diag, "E2001", 1u, 1u, "surface normalizer is not linked in this binary");
        return -1;
    }

    /* Lex once to measure exact token count & top-level boundaries.
     * Note: self-hosted fir_surface_5tier.jud caps a single call at:
     *   - 6000 lexer tokens (30004-byte token table)
     *   - 40960-byte normalized .jud output buffer
     *   - 128 top-level declarations
     * Fast path calls normalizer once whenever comfortably under all three limits;
     * otherwise splits cleanly at top-level fn/stmt boundaries. */
    if (jds_len < 12000u) {
        if (compile_source_bytes((void *)judecca_fn_surface_normalize_to_jud, jds_src, jds_len, out_jud, out_len) != 0) {
            ds_set_diag(diag, "E2001", 1u, 1u, "surface normalization failed for '%s'", in_path ? in_path : "<input>");
            return -1;
        }
        return 0;
    }

    DsTokVec tv;
    if (ds_lex(jds_src, jds_len, &tv, diag) != 0) return -1;

    DsBuf header;
    ds_buf_init(&header);
    size_t header_toks = 0u;

    DsChunkItem *items = NULL;
    size_t n_items = 0u, cap_items = 0u;

    size_t i = 0u;
    while (i < tv.count && tv.items[i].kind != DS_EOF) {
        size_t item_start_tok = i;
        if (tv.items[i].kind == DS_KW_PUB && i + 1u < tv.count) i++;
        DsTokKind k = tv.items[i].kind;

        if (k == DS_KW_WORD || k == DS_KW_CONST) {
            size_t j = i;
            while (j < tv.count && tv.items[j].kind != DS_SEMI && tv.items[j].kind != DS_EOF) j++;
            if (j < tv.count && tv.items[j].kind == DS_SEMI) {
                size_t s_off = (size_t)(tv.items[item_start_tok].ptr - (const char *)jds_src);
                size_t e_off = (size_t)(tv.items[j].ptr - (const char *)jds_src) + tv.items[j].len;
                ds_buf_append(&header, (const char *)(jds_src + s_off), e_off - s_off);
                ds_buf_ch(&header, '\n');
                header_toks += (j + 1u) - item_start_tok;
                i = j + 1u;
                continue;
            }
        }

        size_t s_off = (size_t)(tv.items[item_start_tok].ptr - (const char *)jds_src);
        size_t j = i;
        if (k == DS_KW_FN) {
            while (j < tv.count && tv.items[j].kind != DS_LBRACE && tv.items[j].kind != DS_EOF) j++;
            if (j < tv.count && tv.items[j].kind == DS_LBRACE) {
                int depth = 1;
                j++;
                while (j < tv.count && depth > 0 && tv.items[j].kind != DS_EOF) {
                    if (tv.items[j].kind == DS_LBRACE) depth++;
                    else if (tv.items[j].kind == DS_RBRACE) depth--;
                    j++;
                }
            }
        } else {
            /* Top-level statement(s): advance to ';' or closing '}' at depth 0 */
            int depth = 0;
            while (j < tv.count && tv.items[j].kind != DS_EOF) {
                if (tv.items[j].kind == DS_LBRACE) depth++;
                else if (tv.items[j].kind == DS_RBRACE) {
                    if (depth > 0) depth--;
                    if (depth == 0) { j++; break; }
                } else if (depth == 0 && tv.items[j].kind == DS_SEMI) {
                    j++;
                    break;
                }
                j++;
            }
        }
        size_t next_i = (j > item_start_tok) ? j : (item_start_tok + 1u);
        size_t e_off = (next_i > item_start_tok && next_i - 1u < tv.count && tv.items[next_i - 1u].kind != DS_EOF)
            ? ((size_t)(tv.items[next_i - 1u].ptr - (const char *)jds_src) + tv.items[next_i - 1u].len)
            : jds_len;
        if (n_items >= cap_items) {
            size_t ncap = cap_items ? cap_items * 2u : 64u;
            DsChunkItem *ni = (DsChunkItem *)realloc(items, ncap * sizeof(DsChunkItem));
            if (!ni) {
                free(items); ds_buf_free(&header); free(tv.items);
                ds_set_diag(diag, "E6001", 1u, 1u, "out of memory splitting surface chunks");
                return -1;
            }
            items = ni; cap_items = ncap;
        }
        items[n_items].start = s_off;
        items[n_items].end = e_off;
        items[n_items].tok_count = next_i - item_start_tok;
        n_items++;
        i = next_i;
    }
    size_t total_toks = tv.count;
    free(tv.items);

    /* Single-shot fast path when safely below all 3 normalizer limits */
    if (jds_len < 20000u && total_toks < 4500u && n_items < 64u) {
        free(items);
        ds_buf_free(&header);
        if (compile_source_bytes((void *)judecca_fn_surface_normalize_to_jud, jds_src, jds_len, out_jud, out_len) != 0) {
            ds_set_diag(diag, "E2001", 1u, 1u, "surface normalization failed for '%s'", in_path ? in_path : "<input>");
            return -1;
        }
        return 0;
    }

    if (header.oom || header.len >= 16000u || header_toks >= 2000u) {
        free(items); ds_buf_free(&header);
        ds_set_diag(diag, "E2001", 1u, 1u, "surface header exceeds chunk normalization limit");
        return -1;
    }

    DsBuf final_jud;
    ds_buf_init(&final_jud);
    size_t idx = 0u;
    int chunk_no = 0;
    while (idx < n_items) {
        DsBuf chunk;
        ds_buf_init(&chunk);
        if (header.len > 0u) ds_buf_append(&chunk, header.data, header.len);
        size_t chunk_toks = header_toks;
        size_t added = 0u;
        while (idx < n_items) {
            size_t ilen = items[idx].end - items[idx].start;
            size_t itoks = items[idx].tok_count;
            size_t proj_bytes = chunk.len + ilen + 1u;
            size_t proj_toks = chunk_toks + itoks;
            if (added > 0u && (proj_bytes >= 20000u || proj_toks >= 4200u || added >= 60u)) break;
            if (added == 0u && (proj_bytes >= 55000u || proj_toks >= 5800u)) {
                ds_buf_free(&chunk); ds_buf_free(&final_jud); free(items); ds_buf_free(&header);
                ds_set_diag(diag, "E2001", 1u, 1u,
                            "single top-level function (%zu bytes, %zu tokens) exceeds surface normalizer chunk limit",
                            ilen, itoks);
                return -1;
            }
            ds_buf_append(&chunk, (const char *)(jds_src + items[idx].start), ilen);
            ds_buf_ch(&chunk, '\n');
            chunk_toks = proj_toks;
            added++;
            idx++;
        }
        if (chunk.oom) {
            ds_buf_free(&chunk); ds_buf_free(&final_jud); free(items); ds_buf_free(&header);
            ds_set_diag(diag, "E6001", 1u, 1u, "out of memory building surface chunk");
            return -1;
        }
        uint8_t *cjud = NULL;
        size_t cjud_len = 0u;
        if (compile_source_bytes((void *)judecca_fn_surface_normalize_to_jud,
                                 (const uint8_t *)chunk.data, chunk.len, &cjud, &cjud_len) != 0) {
            ds_buf_free(&chunk); ds_buf_free(&final_jud); free(items); ds_buf_free(&header);
            ds_set_diag(diag, "E2001", 1u, 1u,
                        "surface normalization failed on chunk %d of '%s'",
                        chunk_no + 1, in_path ? in_path : "<input>");
            return -1;
        }
        ds_buf_free(&chunk);
        size_t skip = (chunk_no > 0) ? ds_strip_jud_word_header(cjud, cjud_len) : 0u;
        if (skip < cjud_len) {
            ds_buf_append(&final_jud, (const char *)(cjud + skip), cjud_len - skip);
            ds_buf_ch(&final_jud, '\n');
        }
        free(cjud);
        chunk_no++;
    }

    free(items);
    ds_buf_free(&header);
    if (final_jud.oom) {
        ds_buf_free(&final_jud);
        ds_set_diag(diag, "E6001", 1u, 1u, "out of memory assembling normalized .jud chunks");
        return -1;
    }
    *out_jud = (uint8_t *)final_jud.data;
    *out_len = final_jud.len;
    return 0;
}

FIR_DS_MAYBE_UNUSED
static int fir_surface_normalize_to_jud_any_size(
    const char *in_path,
    const uint8_t *src,
    size_t src_len,
    uint8_t **out_jud,
    size_t *out_len,
    FirSurfaceDiag *diag
) {
    *out_jud = NULL;
    *out_len = 0u;
    if (diag) memset(diag, 0, sizeof(*diag));

    uint8_t *dsrc = NULL;
    size_t dlen = 0u;
    if (fir_surface_desugar_jds(in_path, src, src_len, &dsrc, &dlen, diag) != 0) {
        return -1;
    }

    const uint8_t *wbuf = dsrc ? dsrc : src;
    size_t wlen = dsrc ? dlen : src_len;
    int was_jds = (dsrc != NULL);

    /* Canonical .jud passes straight through at any size (including when normalizer is absent) */
    if (!was_jds && ds_is_canonical_jud_buf(wbuf, wlen)) {
        if (judecca_fn_surface_normalize_to_jud != NULL && wlen > 0u && wlen < 60000u) {
            int rc = compile_source_bytes((void *)judecca_fn_surface_normalize_to_jud, wbuf, wlen, out_jud, out_len);
            if (rc == 0) return 0;
        }
        uint8_t *cp = (uint8_t *)malloc(wlen + 1u);
        if (!cp) {
            ds_set_diag(diag, "E6001", 1u, 1u, "out of memory");
            return -1;
        }
        if (wlen > 0u) memcpy(cp, wbuf, wlen);
        cp[wlen] = 0u;
        *out_jud = cp;
        *out_len = wlen;
        return 0;
    }

    if (judecca_fn_surface_normalize_to_jud == NULL) {
        free(dsrc);
        ds_set_diag(diag, "E2001", 1u, 1u, "surface normalizer is not linked in this binary");
        return -1;
    }

    int rc = 0;
    if (was_jds) {
        rc = fir_surface_normalize_chunked(in_path, wbuf, wlen, out_jud, out_len, diag);
    } else if (wlen > 0u && wlen < 65535u) {
        if (compile_source_bytes((void *)judecca_fn_surface_normalize_to_jud, wbuf, wlen, out_jud, out_len) != 0) {
            ds_set_diag(diag, "E2001", 1u, 1u, "surface normalization failed for '%s'", in_path ? in_path : "<input>");
            rc = -1;
        }
    } else {
        ds_set_diag(diag, "E2001", 1u, 1u,
                    "source size (%zu bytes) exceeds 65534-byte surface limit for non-.jds input", wlen);
        rc = -1;
    }
    free(dsrc);
    return rc;
}

/* -------------------------------------------------------------------------
 * Compile-Time Low-Entropy Secret Auditor (W4001 / E4001)
 * ------------------------------------------------------------------------- */
static void ds_print_json_str(const char *s) {
    putchar('"');
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
            if (*p == '"') fputs("\\\"", stdout);
            else if (*p == '\\') fputs("\\\\", stdout);
            else if (*p == '\n') fputs("\\n", stdout);
            else if (*p == '\r') fputs("\\r", stdout);
            else if (*p == '\t') fputs("\\t", stdout);
            else if (*p < 0x20u) printf("\\u%04x", (unsigned)*p);
            else putchar((int)*p);
        }
    }
    putchar('"');
}

FIR_DS_MAYBE_UNUSED
static int fir_surface_security_audit(const char *in_path, int json_mode) {
    if (!in_path || !in_path[0]) {
        if (json_mode) printf("{\"ok\":false,\"error\":\"missing input path\"}\n");
        else fprintf(stderr, "error[E2001]: missing input path for security audit\n");
        return 1;
    }
    size_t src_len = 0u;
    uint8_t *src = ds_read_file_bytes(in_path, &src_len);
    if (!src) {
        if (json_mode) {
            printf("{\"ok\":false,\"file\":");
            ds_print_json_str(in_path);
            printf(",\"error\":\"failed to read source file\"}\n");
        } else {
            fprintf(stderr, "error[E2001] %s:1:1: failed to read source file\n", in_path);
        }
        return 1;
    }

    uint8_t *vsrc = NULL;
    size_t vlen = 0u;
    if (fir_variant_preprocess_surface(in_path, src, src_len, &vsrc, &vlen) != 0) {
        free(src);
        if (json_mode) printf("{\"ok\":false,\"error\":\"variant preprocessing failed\"}\n");
        else fprintf(stderr, "error[E2001] %s:1:1: variant preprocessing failed\n", in_path);
        return 1;
    }
    if (vsrc) {
        free(src);
        src = vsrc;
        src_len = vlen;
    }

    FirSurfaceDiag diag;
    memset(&diag, 0, sizeof(diag));

    uint8_t *merged = NULL;
    size_t merged_len = 0u;
    if (ds_resolve_imports_if_needed(in_path, src, src_len, &merged, &merged_len, &diag) != 0) {
        free(src);
        if (json_mode) {
            printf("{\"ok\":false,\"file\":");
            ds_print_json_str(in_path);
            printf(",\"code\":"); ds_print_json_str(diag.code);
            printf(",\"line\":%u,\"col\":%u,\"error\":", (unsigned)diag.line, (unsigned)diag.col);
            ds_print_json_str(diag.msg);
            printf("}\n");
        } else {
            fir_surface_print_diag(in_path, &diag);
        }
        return 1;
    }
    const uint8_t *work_src = merged ? merged : src;
    size_t work_len = merged ? merged_len : src_len;

    DsTokVec tv;
    if (ds_lex(work_src, work_len, &tv, &diag) != 0) {
        free(merged);
        free(src);
        if (json_mode) {
            printf("{\"ok\":false,\"file\":");
            ds_print_json_str(in_path);
            printf(",\"code\":"); ds_print_json_str(diag.code);
            printf(",\"line\":%u,\"col\":%u,\"error\":", (unsigned)diag.line, (unsigned)diag.col);
            ds_print_json_str(diag.msg);
            printf("}\n");
        } else {
            fir_surface_print_diag(in_path, &diag);
        }
        return 1;
    }

    DsParser *p = (DsParser *)calloc(1u, sizeof(DsParser));
    if (!p) {
        free(tv.items); free(merged); free(src);
        return 1;
    }
    p->toks = tv.items;
    p->n_toks = tv.count;
    p->diag = &diag;
    p->audit_collect = 1;

    DsBuf dummy_out;
    ds_buf_init(&dummy_out);

    int rc = ds_pass1_scan(p);
    if (rc == 0 && !p->has_err) {
        rc = ds_pass2_emit(p, &dummy_out);
    }
    ds_buf_free(&dummy_out);

    if (rc != 0 || p->has_err) {
        if (json_mode) {
            printf("{\"ok\":false,\"file\":");
            ds_print_json_str(in_path);
            printf(",\"code\":"); ds_print_json_str(diag.code);
            printf(",\"line\":%u,\"col\":%u,\"error\":", (unsigned)diag.line, (unsigned)diag.col);
            ds_print_json_str(diag.msg);
            printf("}\n");
        } else {
            fir_surface_print_diag(in_path, &diag);
        }
        free(p->findings); free(p); free(tv.items); free(merged); free(src);
        return 1;
    }

    int strict_fail = (ds_strict_secret_entropy_enabled() && p->n_findings > 0) ? 1 : 0;

    if (json_mode) {
        printf("{\"ok\":%s,\"file\":", strict_fail ? "false" : "true");
        ds_print_json_str(in_path);
        printf(",\"warning_count\":%d,\"warnings\":[", p->n_findings);
        for (int i = 0; i < p->n_findings; i++) {
            const DsAuditFinding *f = &p->findings[i];
            if (i > 0) putchar(',');
            char msg[384];
            snprintf(msg, sizeof(msg),
                     "function '%s' compares against low-entropy constant %llu (<=16-bit); "
                     "vulnerable to offline brute-force in Tier 1 --fir. "
                     "Use a >=64-bit secret or move to Tier 3 --fir-enclave.",
                     f->fn_name, (unsigned long long)f->val);
            printf("{\"code\":\"W4001\",\"file\":");
            ds_print_json_str(in_path);
            printf(",\"line\":%u,\"col\":%u,\"function\":", (unsigned)f->line, (unsigned)f->col);
            ds_print_json_str(f->fn_name);
            printf(",\"constant\":%llu,\"op\":\"%s\",\"message\":",
                   (unsigned long long)f->val, f->is_ne ? "!=" : "==");
            ds_print_json_str(msg);
            putchar('}');
        }
        printf("],\"functions\":[");
        for (int fi = 0; fi < p->n_fns; fi++) {
            int fcnt = 0;
            for (int k = 0; k < p->n_findings; k++) {
                if (strcmp(p->findings[k].fn_name, p->fns[fi].mangled) == 0) fcnt++;
            }
            if (fi > 0) putchar(',');
            printf("{\"name\":");
            ds_print_json_str(p->fns[fi].mangled);
            printf(",\"warnings\":%d,\"recommendation\":\"%s\"}",
                   fcnt, fcnt > 0 ? "tier3-enclave-or-64bit-secret" : "tier1-fir-safe");
        }
        printf("]}\n");
    } else {
        for (int i = 0; i < p->n_findings; i++) {
            const DsAuditFinding *f = &p->findings[i];
            printf("warning[W4001] %s:%u:%u: function '%s' compares against low-entropy constant %llu (<=16-bit); "
                   "vulnerable to offline brute-force in Tier 1 --fir. "
                   "Use a >=64-bit secret or move to Tier 3 --fir-enclave.\n",
                   in_path, (unsigned)f->line, (unsigned)f->col, f->fn_name, (unsigned long long)f->val);
        }
        printf("audit summary (%s): %d function(s), %d warning(s)\n", in_path, p->n_fns, p->n_findings);
        for (int fi = 0; fi < p->n_fns; fi++) {
            int fcnt = 0;
            for (int k = 0; k < p->n_findings; k++) {
                if (strcmp(p->findings[k].fn_name, p->fns[fi].mangled) == 0) fcnt++;
            }
            if (fcnt > 0) {
                printf("  fn %s: WARN (%d low-entropy comparison(s)) -> use >=64-bit secret or Tier 3 --fir-enclave\n",
                       p->fns[fi].mangled, fcnt);
            } else {
                printf("  fn %s: OK (Tier 1 --fir safe)\n", p->fns[fi].mangled);
            }
        }
    }

    free(p->findings);
    free(p);
    free(tv.items);
    free(merged);
    free(src);
    return strict_fail ? 1 : 0;
}
