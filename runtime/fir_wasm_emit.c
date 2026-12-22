#define FIR_HAS_BUILD_WASM_EX 1
#define FIR_HAS_BUILD_WASM_V4 1
#define FIR_HAS_WASM_APPEND_CUSTOM_SECTION 1
/*
 * JUDECCA FIR - Pure C99 WebAssembly 1.0 Binary Emitter & .jds/.jjs Frontend
 * Zero Rust, zero LLVM, zero Emscripten.
 *
 * Emits 100% W3C WebAssembly 1.0 spec-compliant .wasm binaries with:
 *   - Personal Forge (FIRF1) 2-step ARX/XOR key-bound constant obfuscation & fir_forge_id()
 *   - Silent domain-bound decoy gate: fir_entry(domain_hash), fir_decoy_guard(expected), fir_protect_mix(x)
 *   - Canvas 2D / Optional WebGL2 / Input Host Bridge: web_clear, web_rect, web_log, web_domain_hash, web_text, web_circle, web_line, web_tri, web_alpha
 *   - Safe linear memory & typed array helpers: web_mem_set/get, web_arr_set/get, web_slot_add
 *   - Optional --web-out <dir> minimal HTML + JS loader bundle (with optional fir_frame rAF loop)
 *   - W3C Custom Section appender: fir_wasm_append_custom_section()
 */

#ifndef JUDECCA_FIR_WASM_EMIT_C
#define JUDECCA_FIR_WASM_EMIT_C

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <ctype.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#ifndef FIR_2FA_C_INCLUDED
#include "fir_2fa.c"
#endif

#ifndef FIR_X25519_C_INCLUDED
#include "fir_x25519.c"
#endif

/* --------------------------------------------------------------------------
 * Dynamic byte buffer + LEB128 encoders
 * -------------------------------------------------------------------------- */

typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
    int oom;
} WasmBuf;

static void wasm_buf_init(WasmBuf *b) {
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
    b->oom = 0;
}

static void wasm_buf_free(WasmBuf *b) {
    free(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
    b->oom = 0;
}

static int wasm_buf_reserve(WasmBuf *b, size_t extra) {
    if (b->oom) return -1;
    if (extra > SIZE_MAX - b->len || b->len + extra > (256U << 20)) {
        b->oom = 1;
        return -1;
    }
    size_t need = b->len + extra;
    if (need <= b->cap) return 0;
    size_t ncap = b->cap ? b->cap : 256;
    while (ncap < need) {
        if (ncap > SIZE_MAX / 2) {
            ncap = need;
            break;
        }
        ncap *= 2;
    }
    uint8_t *nd = (uint8_t *)realloc(b->data, ncap);
    if (!nd) {
        b->oom = 1;
        return -1;
    }
    b->data = nd;
    b->cap = ncap;
    return 0;
}

static void wasm_buf_push(WasmBuf *b, uint8_t v) {
    if (wasm_buf_reserve(b, 1) == 0) {
        b->data[b->len++] = v;
    }
}

static void wasm_buf_append(WasmBuf *b, const void *src, size_t n) {
    if (n == 0) return;
    if (wasm_buf_reserve(b, n) == 0) {
        memcpy(b->data + b->len, src, n);
        b->len += n;
    }
}

static void wasm_buf_uleb32(WasmBuf *b, uint32_t v) {
    do {
        uint8_t byte = (uint8_t)(v & 0x7fu);
        v >>= 7;
        if (v != 0) byte |= 0x80u;
        wasm_buf_push(b, byte);
    } while (v != 0);
}

static size_t wasm_uleb32_len(uint32_t v) {
    size_t n = 1u;
    while (v >= 0x80u) {
        v >>= 7;
        n++;
    }
    return n;
}

static void wasm_buf_sleb32(WasmBuf *b, int32_t v) {
    for (;;) {
        uint8_t byte = (uint8_t)(v & 0x7f);
        int neg = v < 0;
        uint32_t uv = (uint32_t)v;
        uv = (uv >> 7) | (neg ? (~0u << 25) : 0u);
        v = (int32_t)uv;
        int sign_bit = (byte & 0x40) != 0;
        if ((v == 0 && !sign_bit) || (v == -1 && sign_bit)) {
            wasm_buf_push(b, byte);
            break;
        }
        wasm_buf_push(b, (uint8_t)(byte | 0x80u));
    }
}

static void wasm_buf_sleb64(WasmBuf *b, int64_t v) {
    for (;;) {
        uint8_t byte = (uint8_t)(v & 0x7f);
        int neg = v < 0;
        uint64_t uv = (uint64_t)v;
        uv = (uv >> 7) | (neg ? (~0ULL << 57) : 0ULL);
        v = (int64_t)uv;
        int sign_bit = (byte & 0x40) != 0;
        if ((v == 0 && !sign_bit) || (v == -1 && sign_bit)) {
            wasm_buf_push(b, byte);
            break;
        }
        wasm_buf_push(b, (uint8_t)(byte | 0x80u));
    }
}

static void wasm_buf_str(WasmBuf *b, const char *s) {
    size_t n = strlen(s);
    wasm_buf_uleb32(b, (uint32_t)n);
    wasm_buf_append(b, s, n);
}

static void wasm_emit_section(WasmBuf *out, uint8_t sec_id, const WasmBuf *payload) {
    if (payload->oom) {
        out->oom = 1;
        return;
    }
    wasm_buf_push(out, sec_id);
    wasm_buf_uleb32(out, (uint32_t)payload->len);
    wasm_buf_append(out, payload->data, payload->len);
}

/* --------------------------------------------------------------------------
 * Personal Forge (FIRF1) key derivation
 * -------------------------------------------------------------------------- */

static uint64_t wasm_fnv1a64(const uint8_t *data, size_t len) {
    uint64_t h = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)data[i];
        h *= 0x100000001b3ULL;
    }
    return h;
}

static uint64_t wasm_splitmix64(uint64_t x) {
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

static void wasm_sha256_bytes(const uint8_t *data, size_t len, uint8_t out[32]) {
    fir_2fa_sha256_ctx ctx;
    fir_2fa_sha256_init(&ctx);
    if (len > 0) {
        fir_2fa_sha256_update(&ctx, data, len);
    }
    fir_2fa_sha256_final(&ctx, out);
    fir_2fa_memzero(&ctx, sizeof(ctx));
}

static int wasm_derive_forge_keys(uint64_t *out_key, uint64_t *out_forge_id) {
    const char *env_seed = getenv("JUDECCA_FORGE_SEED");
    const char *env_legacy = getenv("JUDECCA_FIR_FORGE_KEY");
    const char *seed_str = NULL;
    if (env_seed && env_seed[0] != '\0') {
        seed_str = env_seed;
    } else if (env_legacy && env_legacy[0] != '\0') {
        seed_str = env_legacy;
    }

    uint64_t k = 0, id = 0;
    if (seed_str != NULL) {
        static const uint8_t DOM[] = "JUDECCA-WASM-FORGE-V2:";
        fir_2fa_sha256_ctx ctx;
        uint8_t digest[32];
        fir_2fa_sha256_init(&ctx);
        fir_2fa_sha256_update(&ctx, DOM, sizeof(DOM) - 1u);
        fir_2fa_sha256_update(&ctx, (const uint8_t *)seed_str, strlen(seed_str));
#if FIR_FORGE_PROFILE_ACTIVE
        {
            uint8_t fsalt[17];
            uint64_t ws = (uint64_t)FIR_FORGE_WASM_SALT;
            uint64_t s0 = (uint64_t)FIR_FORGE_SALT_0 ^ (uint64_t)FIR_FORGE_SALT_1;
            for (int b = 0; b < 8; b++) {
                fsalt[b] = (uint8_t)((ws >> (b * 8)) & 0xFFu);
                fsalt[8 + b] = (uint8_t)((s0 >> (b * 8)) & 0xFFu);
            }
            fsalt[16] = (uint8_t)(FIR_FORGE_WASM_SPLIT_FAMILY & 0xFFu);
            fir_2fa_sha256_update(&ctx, fsalt, sizeof(fsalt));
            fir_2fa_memzero(fsalt, sizeof(fsalt));
        }
#endif
        fir_2fa_sha256_final(&ctx, digest);
        fir_2fa_memzero(&ctx, sizeof(ctx));

        for (int i = 0; i < 8; i++) {
            k  |= ((uint64_t)digest[i]) << (i * 8);
            id |= ((uint64_t)digest[8 + i]) << (i * 8);
        }
        fir_2fa_memzero(digest, sizeof(digest));
    } else {
        uint8_t rnd[16];
        if (fir_2fa_urandom(rnd, sizeof(rnd)) != 0) {
            fir_2fa_memzero(rnd, sizeof(rnd));
            return -1;
        }
        for (int i = 0; i < 8; i++) {
            k  |= ((uint64_t)rnd[i]) << (i * 8);
            id |= ((uint64_t)rnd[8 + i]) << (i * 8);
        }
        fir_2fa_memzero(rnd, sizeof(rnd));
    }

    if (k == 0) k = 0x4649524631574153ULL;
    if (id == 0) id = 0x4a55444543434131ULL;
    *out_key = k;
    *out_forge_id = id;
    return 0;
}

/* --------------------------------------------------------------------------
 * AEAD-V3 master key parser for --fir-shield encrypted WASM payload.enc
 * -------------------------------------------------------------------------- */

static int wasm_hex_nibble(char ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return 10 + (ch - 'a');
    if (ch >= 'A' && ch <= 'F') return 10 + (ch - 'A');
    return -1;
}

/*
 * Strict fail-closed 64-hex (32B direct) or 32-hex (16B -> SHA-256("JUDECCA-WASM-KEY16\0" || key16))
 * master key parser. Matches firl_web_parse_master_key_256 in selfhost_firl_web.c identically.
 * Returns 0 on success, -1 on missing or invalid key.
 */
static int wasm_parse_master_key_256(const char *key_hex, uint8_t out_key[32]) {
    if (!key_hex || !out_key) return -1;
    const char *p = key_hex;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) p += 2;

    size_t hex_len = 0;
    while (p[hex_len] && p[hex_len] != ' ' && p[hex_len] != '\t' &&
           p[hex_len] != '\r' && p[hex_len] != '\n') {
        if (wasm_hex_nibble(p[hex_len]) < 0) return -1;
        hex_len++;
    }
    const char *tail = p + hex_len;
    while (*tail == ' ' || *tail == '\t' || *tail == '\r' || *tail == '\n') tail++;
    if (*tail != '\0') return -1;

    if (hex_len != 32u && hex_len != 64u) {
        return -1;
    }

    uint8_t raw[32];
    memset(raw, 0, sizeof(raw));
    size_t nbytes = hex_len / 2u;
    for (size_t i = 0; i < nbytes; i++) {
        int hi = wasm_hex_nibble(p[i * 2u]);
        int lo = wasm_hex_nibble(p[i * 2u + 1u]);
        if (hi < 0 || lo < 0) {
            fir_2fa_memzero(raw, sizeof(raw));
            return -1;
        }
        raw[i] = (uint8_t)((hi << 4) | lo);
    }

    if (nbytes == 32u) {
        memcpy(out_key, raw, 32u);
    } else {
        static const uint8_t KEY16_DOM[19] = "JUDECCA-WASM-KEY16";
        uint8_t kbuf[35];
        memcpy(kbuf, KEY16_DOM, 19u);
        memcpy(kbuf + 19u, raw, 16u);
        wasm_sha256_bytes(kbuf, sizeof(kbuf), out_key);
        fir_2fa_memzero(kbuf, sizeof(kbuf));
    }
    fir_2fa_memzero(raw, sizeof(raw));
    return 0;
}

/* --------------------------------------------------------------------------
 * Lexer for .jjs and .jds
 * -------------------------------------------------------------------------- */

typedef enum {
    WTOK_EOF = 0,
    WTOK_IDENT,
    WTOK_INT,
    WTOK_KW_FUNCTION,
    WTOK_KW_FN,
    WTOK_KW_PUB,
    WTOK_KW_LET,
    WTOK_KW_CONST,
    WTOK_KW_MUT,
    WTOK_KW_IF,
    WTOK_KW_ELSE,
    WTOK_KW_WHILE,
    WTOK_KW_FOR,
    WTOK_KW_RETURN,
    WTOK_KW_BREAK,
    WTOK_KW_CONTINUE,
    WTOK_KW_TRUE,
    WTOK_KW_FALSE,
    WTOK_KW_EXPORT,
    WTOK_LPAREN,
    WTOK_RPAREN,
    WTOK_LBRACE,
    WTOK_RBRACE,
    WTOK_COMMA,
    WTOK_SEMI,
    WTOK_COLON,
    WTOK_ARROW,      /* -> */
    WTOK_ASSIGN,     /* = */
    WTOK_PLUS_EQ,    /* += */
    WTOK_MINUS_EQ,   /* -= */
    WTOK_STAR_EQ,    /* *= */
    WTOK_SLASH_EQ,   /* /= */
    WTOK_PLUS_PLUS,  /* ++ */
    WTOK_MINUS_MINUS,/* -- */
    WTOK_PLUS,
    WTOK_MINUS,
    WTOK_STAR,
    WTOK_SLASH,
    WTOK_PERCENT,
    WTOK_AMP,
    WTOK_PIPE,
    WTOK_CARET,
    WTOK_TILDE,
    WTOK_BANG,
    WTOK_AND_AND,
    WTOK_OR_OR,
    WTOK_SHL,
    WTOK_SHR,
    WTOK_EQ,
    WTOK_NE,
    WTOK_LT,
    WTOK_LE,
    WTOK_GT,
    WTOK_GE
} WTokKind;

typedef struct {
    WTokKind kind;
    char text[128];
    uint64_t ival;
    int line;
} WTok;

typedef struct {
    const char *src;
    size_t len;
    size_t pos;
    int line;
    WTok cur;
    WTok peek;
    int has_peek;
    int err;
    char err_msg[256];
} WLexer;

static void wlex_error(WLexer *lx, const char *msg) {
    if (!lx->err) {
        lx->err = 1;
        snprintf(lx->err_msg, sizeof(lx->err_msg), "line %d: %s", lx->line, msg);
    }
}

static void wlex_skip_ws(WLexer *lx) {
    while (lx->pos < lx->len) {
        char c = lx->src[lx->pos];
        if (c == ' ' || c == '\t' || c == '\r') {
            lx->pos++;
        } else if (c == '\n') {
            lx->pos++;
            lx->line++;
        } else if (c == '/' && lx->pos + 1 < lx->len && lx->src[lx->pos + 1] == '/') {
            lx->pos += 2;
            while (lx->pos < lx->len && lx->src[lx->pos] != '\n') lx->pos++;
        } else if (c == '/' && lx->pos + 1 < lx->len && lx->src[lx->pos + 1] == '*') {
            lx->pos += 2;
            while (lx->pos + 1 < lx->len &&
                   !(lx->src[lx->pos] == '*' && lx->src[lx->pos + 1] == '/')) {
                if (lx->src[lx->pos] == '\n') lx->line++;
                lx->pos++;
            }
            if (lx->pos + 1 < lx->len) lx->pos += 2;
        } else {
            break;
        }
    }
}

static WTok wlex_read_tok(WLexer *lx) {
    WTok t;
    memset(&t, 0, sizeof(t));
    wlex_skip_ws(lx);
    t.line = lx->line;
    if (lx->pos >= lx->len) {
        t.kind = WTOK_EOF;
        return t;
    }

    char c = lx->src[lx->pos];
    char n = (lx->pos + 1 < lx->len) ? lx->src[lx->pos + 1] : '\0';

    /* Identifier or keyword */
    if (isalpha((unsigned char)c) || c == '_') {
        size_t start = lx->pos;
        while (lx->pos < lx->len &&
               (isalnum((unsigned char)lx->src[lx->pos]) || lx->src[lx->pos] == '_')) {
            lx->pos++;
        }
        size_t nlen = lx->pos - start;
        if (nlen >= sizeof(t.text)) nlen = sizeof(t.text) - 1;
        memcpy(t.text, lx->src + start, nlen);
        t.text[nlen] = '\0';

        if (strcmp(t.text, "function") == 0) t.kind = WTOK_KW_FUNCTION;
        else if (strcmp(t.text, "fn") == 0) t.kind = WTOK_KW_FN;
        else if (strcmp(t.text, "pub") == 0) t.kind = WTOK_KW_PUB;
        else if (strcmp(t.text, "let") == 0) t.kind = WTOK_KW_LET;
        else if (strcmp(t.text, "const") == 0) t.kind = WTOK_KW_CONST;
        else if (strcmp(t.text, "mut") == 0) t.kind = WTOK_KW_MUT;
        else if (strcmp(t.text, "if") == 0) t.kind = WTOK_KW_IF;
        else if (strcmp(t.text, "else") == 0) t.kind = WTOK_KW_ELSE;
        else if (strcmp(t.text, "while") == 0) t.kind = WTOK_KW_WHILE;
        else if (strcmp(t.text, "for") == 0) t.kind = WTOK_KW_FOR;
        else if (strcmp(t.text, "return") == 0) t.kind = WTOK_KW_RETURN;
        else if (strcmp(t.text, "break") == 0) t.kind = WTOK_KW_BREAK;
        else if (strcmp(t.text, "continue") == 0) t.kind = WTOK_KW_CONTINUE;
        else if (strcmp(t.text, "true") == 0) { t.kind = WTOK_KW_TRUE; t.ival = 1; }
        else if (strcmp(t.text, "false") == 0) { t.kind = WTOK_KW_FALSE; t.ival = 0; }
        else if (strcmp(t.text, "export") == 0) t.kind = WTOK_KW_EXPORT;
        else t.kind = WTOK_IDENT;
        return t;
    }

    /* Integer literal (decimal, 0x hex, 0b binary, optional _ separators and type suffix) */
    if (isdigit((unsigned char)c)) {
        uint64_t val = 0;
        if (c == '0' && (n == 'x' || n == 'X')) {
            lx->pos += 2;
            while (lx->pos < lx->len) {
                char ch = lx->src[lx->pos];
                if (ch == '_') { lx->pos++; continue; }
                if (ch >= '0' && ch <= '9') { val = (val << 4) | (uint64_t)(ch - '0'); lx->pos++; }
                else if (ch >= 'a' && ch <= 'f') { val = (val << 4) | (uint64_t)(ch - 'a' + 10); lx->pos++; }
                else if (ch >= 'A' && ch <= 'F') { val = (val << 4) | (uint64_t)(ch - 'A' + 10); lx->pos++; }
                else break;
            }
        } else if (c == '0' && (n == 'b' || n == 'B')) {
            lx->pos += 2;
            while (lx->pos < lx->len) {
                char ch = lx->src[lx->pos];
                if (ch == '_') { lx->pos++; continue; }
                if (ch == '0' || ch == '1') { val = (val << 1) | (uint64_t)(ch - '0'); lx->pos++; }
                else break;
            }
        } else {
            while (lx->pos < lx->len) {
                char ch = lx->src[lx->pos];
                if (ch == '_') { lx->pos++; continue; }
                if (ch >= '0' && ch <= '9') { val = val * 10ULL + (uint64_t)(ch - '0'); lx->pos++; }
                else break;
            }
        }
        /* Skip optional Rust/JS BigInt numeric suffix (u64, i64, u32, i32, n) */
        if (lx->pos < lx->len && (lx->src[lx->pos] == 'u' || lx->src[lx->pos] == 'i' || lx->src[lx->pos] == 'n')) {
            while (lx->pos < lx->len && isalnum((unsigned char)lx->src[lx->pos])) lx->pos++;
        }
        t.kind = WTOK_INT;
        t.ival = val;
        return t;
    }

    /* Two-character operators */
    if (c == '-' && n == '>') { lx->pos += 2; t.kind = WTOK_ARROW; return t; }
    if (c == '=' && n == '=') { lx->pos += 2; t.kind = WTOK_EQ; return t; }
    if (c == '!' && n == '=') { lx->pos += 2; t.kind = WTOK_NE; return t; }
    if (c == '<' && n == '=') { lx->pos += 2; t.kind = WTOK_LE; return t; }
    if (c == '>' && n == '=') { lx->pos += 2; t.kind = WTOK_GE; return t; }
    if (c == '<' && n == '<') { lx->pos += 2; t.kind = WTOK_SHL; return t; }
    if (c == '>' && n == '>') { lx->pos += 2; t.kind = WTOK_SHR; return t; }
    if (c == '&' && n == '&') { lx->pos += 2; t.kind = WTOK_AND_AND; return t; }
    if (c == '|' && n == '|') { lx->pos += 2; t.kind = WTOK_OR_OR; return t; }
    if (c == '+' && n == '=') { lx->pos += 2; t.kind = WTOK_PLUS_EQ; return t; }
    if (c == '-' && n == '=') { lx->pos += 2; t.kind = WTOK_MINUS_EQ; return t; }
    if (c == '*' && n == '=') { lx->pos += 2; t.kind = WTOK_STAR_EQ; return t; }
    if (c == '/' && n == '=') { lx->pos += 2; t.kind = WTOK_SLASH_EQ; return t; }
    if (c == '+' && n == '+') { lx->pos += 2; t.kind = WTOK_PLUS_PLUS; return t; }
    if (c == '-' && n == '-') { lx->pos += 2; t.kind = WTOK_MINUS_MINUS; return t; }

    /* Single-character tokens */
    lx->pos++;
    switch (c) {
        case '(': t.kind = WTOK_LPAREN; break;
        case ')': t.kind = WTOK_RPAREN; break;
        case '{': t.kind = WTOK_LBRACE; break;
        case '}': t.kind = WTOK_RBRACE; break;
        case ',': t.kind = WTOK_COMMA; break;
        case ';': t.kind = WTOK_SEMI; break;
        case ':': t.kind = WTOK_COLON; break;
        case '=': t.kind = WTOK_ASSIGN; break;
        case '+': t.kind = WTOK_PLUS; break;
        case '-': t.kind = WTOK_MINUS; break;
        case '*': t.kind = WTOK_STAR; break;
        case '/': t.kind = WTOK_SLASH; break;
        case '%': t.kind = WTOK_PERCENT; break;
        case '&': t.kind = WTOK_AMP; break;
        case '|': t.kind = WTOK_PIPE; break;
        case '^': t.kind = WTOK_CARET; break;
        case '~': t.kind = WTOK_TILDE; break;
        case '!': t.kind = WTOK_BANG; break;
        case '<': t.kind = WTOK_LT; break;
        case '>': t.kind = WTOK_GT; break;
        default: {
            char msg[64];
            snprintf(msg, sizeof(msg), "unexpected character '%c' (0x%02x)", c, (unsigned char)c);
            wlex_error(lx, msg);
            t.kind = WTOK_EOF;
            break;
        }
    }
    return t;
}

static void wlex_init(WLexer *lx, const char *src, size_t len) {
    memset(lx, 0, sizeof(*lx));
    lx->src = src;
    lx->len = len;
    lx->line = 1;
    lx->cur = wlex_read_tok(lx);
}

static void wlex_next(WLexer *lx) {
    if (lx->has_peek) {
        lx->cur = lx->peek;
        lx->has_peek = 0;
    } else {
        lx->cur = wlex_read_tok(lx);
    }
}

static WTok wlex_peek(WLexer *lx) {
    if (!lx->has_peek) {
        lx->peek = wlex_read_tok(lx);
        lx->has_peek = 1;
    }
    return lx->peek;
}

static int wlex_expect(WLexer *lx, WTokKind k, const char *what) {
    if (lx->cur.kind != k) {
        char msg[128];
        snprintf(msg, sizeof(msg), "expected %s", what);
        wlex_error(lx, msg);
        return -1;
    }
    wlex_next(lx);
    return 0;
}

/* --------------------------------------------------------------------------
 * Compiler state & symbol tables
 * -------------------------------------------------------------------------- */

#define WASM_MAX_FUNCS   128
#define WASM_MAX_LOCALS  128
#define WASM_MAX_PARAMS  16
#define WASM_MAX_CONSTS  128
#define WASM_MAX_LOOPS   32

/* Fixed function indices:
 *   0: env.web_clear(i32)
 *   1: env.web_rect(i32, i32, i32, i32, i32)
 *   2: env.web_log(i64)
 *   3: env.web_domain_hash() -> i64
 *   4: env.web_text(i32, i32, i64, i32)
 *   5: env.web_circle(i32, i32, i32, i32)
 *   6: env.web_line(i32, i32, i32, i32, i32, i32)
 *   7: env.web_tri(i32, i32, i32, i32, i32, i32, i32)
 *   8: env.web_alpha(i32)
 *   9: internal $fir_get_domain_hash() -> i64
 *   10: export fir_forge_id() -> i64
 *   11: internal $fir_mem_get(i64) -> i64
 *   12: internal $fir_mem_set(i64, i64) -> i64
 *   13: internal $fir_protect_mix(i64) -> i64
 *   14: internal $fir_arr_get(i64) -> i64
 *   15: internal $fir_arr_set(i64, i64) -> i64
 *   16: internal $fir_slot_add(i64, i64) -> i64
 *   17 .. 17+n-1: user functions
 *   17+n: export fir_entry(i64) -> i64
 */
#define WASM_FN_WEB_CLEAR       0u
#define WASM_FN_WEB_RECT        1u
#define WASM_FN_WEB_LOG         2u
#define WASM_FN_ENV_DOMAIN_HASH 3u
#define WASM_FN_WEB_TEXT        4u
#define WASM_FN_WEB_CIRCLE      5u
#define WASM_FN_WEB_LINE        6u
#define WASM_FN_WEB_TRI         7u
#define WASM_FN_WEB_ALPHA       8u
#define WASM_FN_GET_DOMAIN_HASH 9u
#define WASM_FN_FORGE_ID        10u
#define WASM_FN_MEM_GET         11u
#define WASM_FN_MEM_SET         12u
#define WASM_FN_PROTECT_MIX     13u
#define WASM_FN_ARR_GET         14u
#define WASM_FN_ARR_SET         15u
#define WASM_FN_SLOT_ADD        16u
#define WASM_FN_USER_BASE       17u
#define WASM_TYPE_I64_BASE      7u

typedef struct {
    char name[128];
    uint32_t arity;
    uint32_t func_idx;
    size_t body_pos; /* lexer byte offset of '{' */
    int body_line;
    char params[WASM_MAX_PARAMS][128];
    WasmBuf code;
    uint32_t extra_locals;
} WFunc;

typedef struct {
    char name[128];
    uint32_t local_idx;
    int is_const;
    uint64_t const_val;
} WLocal;

typedef struct {
    char name[128];
    uint64_t val;
} WGlobalConst;

typedef struct {
    WFunc funcs[WASM_MAX_FUNCS];
    uint32_t num_funcs;
    int main_idx; /* index into funcs[] */

    WGlobalConst gconsts[WASM_MAX_CONSTS];
    uint32_t num_gconsts;

    WLocal locals[WASM_MAX_LOCALS];
    uint32_t num_locals;
    uint32_t cur_num_params;

    /* Control nesting depth for break/continue */
    int ctrl_depth;
    int loop_block_depth[WASM_MAX_LOOPS];
    int loop_header_depth[WASM_MAX_LOOPS];
    int loop_sp;

    uint64_t forge_key;
    uint64_t forge_id;
    uint64_t cur_func_salt;
    uint32_t const_seq;
    int parse_depth;
    int div_tmp_a;
    int div_tmp_b;
    int fir_shield;
} WCompiler;

#define WASM_MAX_PARSE_DEPTH 256

static void wcomp_emit_i64_const(WCompiler *c, WasmBuf *code, uint64_t val, int force_obfuscate) {
    /* 2-step Forge-keyed ARX/XOR constant decode with per-function salt:
     *   mode 0: c_enc = (val + k2) ^ k1  =>  ((c_enc ^ k1) - k2)
     *   mode 1: c_enc = (val ^ k2) + k1  =>  ((c_enc - k1) ^ k2)
     * Different Forge keys produce structurally distinct instruction streams.
     */
    if (force_obfuscate || (c->fir_shield && val != 0ULL && val != 1ULL) || val >= 0x10000ULL) {
        uint64_t seq = (uint64_t)(++c->const_seq);
#if FIR_FORGE_PROFILE_ACTIVE
        uint64_t salt = (c->cur_func_salt ? c->cur_func_salt : c->forge_key) ^ (uint64_t)FIR_FORGE_WASM_SALT;
        uint64_t k1 = wasm_splitmix64(salt ^ (seq * 0xbf58476d1ce4e5b9ULL));
        uint64_t k2 = wasm_splitmix64(c->forge_key ^ (uint64_t)FIR_FORGE_WASM_SALT ^ k1 ^ (seq * 0x94d049bb133111ebULL));
        if (c->fir_shield) {
#if FIR_FORGE_WASM_SPLIT_FAMILY == 0
            uint64_t m = k1;
            (void)k2;
            wasm_buf_push(code, 0x42); /* i64.const (val ^ m) */
            wasm_buf_sleb64(code, (int64_t)(val ^ m));
            wasm_buf_push(code, 0x42); /* i64.const m */
            wasm_buf_sleb64(code, (int64_t)m);
            wasm_buf_push(code, 0x85); /* i64.xor */
#elif FIR_FORGE_WASM_SPLIT_FAMILY == 1
            uint64_t m = k1;
            (void)k2;
            wasm_buf_push(code, 0x42); /* i64.const (val - m) */
            wasm_buf_sleb64(code, (int64_t)(val - m));
            wasm_buf_push(code, 0x42); /* i64.const m */
            wasm_buf_sleb64(code, (int64_t)m);
            wasm_buf_push(code, 0x7c); /* i64.add */
#else
            uint64_t m1 = k1;
            uint64_t m2 = k2;
            wasm_buf_push(code, 0x42); /* i64.const ((val ^ m1) - m2) */
            wasm_buf_sleb64(code, (int64_t)((val ^ m1) - m2));
            wasm_buf_push(code, 0x42); /* i64.const m2 */
            wasm_buf_sleb64(code, (int64_t)m2);
            wasm_buf_push(code, 0x7c); /* i64.add */
            wasm_buf_push(code, 0x42); /* i64.const m1 */
            wasm_buf_sleb64(code, (int64_t)m1);
            wasm_buf_push(code, 0x85); /* i64.xor */
#endif
            return;
        }
#else
        uint64_t salt = c->cur_func_salt ? c->cur_func_salt : c->forge_key;
        uint64_t k1 = wasm_splitmix64(salt ^ (seq * 0xbf58476d1ce4e5b9ULL));
        uint64_t k2 = wasm_splitmix64(c->forge_key ^ k1 ^ (seq * 0x94d049bb133111ebULL));
#endif
        if ((k1 & 1ULL) == 0ULL) {
            uint64_t enc = (val + k2) ^ k1;
            wasm_buf_push(code, 0x42); /* i64.const enc */
            wasm_buf_sleb64(code, (int64_t)enc);
            wasm_buf_push(code, 0x42); /* i64.const k1 */
            wasm_buf_sleb64(code, (int64_t)k1);
            wasm_buf_push(code, 0x85); /* i64.xor */
            wasm_buf_push(code, 0x42); /* i64.const k2 */
            wasm_buf_sleb64(code, (int64_t)k2);
            wasm_buf_push(code, 0x7d); /* i64.sub */
        } else {
            uint64_t enc = (val ^ k2) + k1;
            wasm_buf_push(code, 0x42); /* i64.const enc */
            wasm_buf_sleb64(code, (int64_t)enc);
            wasm_buf_push(code, 0x42); /* i64.const k1 */
            wasm_buf_sleb64(code, (int64_t)k1);
            wasm_buf_push(code, 0x7d); /* i64.sub */
            wasm_buf_push(code, 0x42); /* i64.const k2 */
            wasm_buf_sleb64(code, (int64_t)k2);
            wasm_buf_push(code, 0x85); /* i64.xor */
        }
    } else {
        wasm_buf_push(code, 0x42); /* i64.const */
        wasm_buf_sleb64(code, (int64_t)val);
    }
}

static int wcomp_find_local(const WCompiler *c, const char *name) {
    for (int i = (int)c->num_locals - 1; i >= 0; i--) {
        if (strcmp(c->locals[i].name, name) == 0) return i;
    }
    return -1;
}

static int wcomp_find_gconst(const WCompiler *c, const char *name) {
    for (uint32_t i = 0; i < c->num_gconsts; i++) {
        if (strcmp(c->gconsts[i].name, name) == 0) return (int)i;
    }
    return -1;
}

static int wcomp_find_func(const WCompiler *c, const char *name) {
    for (uint32_t i = 0; i < c->num_funcs; i++) {
        if (strcmp(c->funcs[i].name, name) == 0) return (int)i;
    }
    return -1;
}

static uint32_t wcomp_add_local(WCompiler *c, WLexer *lx, const char *name, int is_const, uint64_t cval) {
    if (c->num_locals >= WASM_MAX_LOCALS) {
        wlex_error(lx, "too many local variables");
        return 0;
    }
    uint32_t idx = c->num_locals++;
    size_t nlen = strlen(name);
    if (nlen >= sizeof(c->locals[idx].name)) nlen = sizeof(c->locals[idx].name) - 1;
    memmove(c->locals[idx].name, name, nlen);
    c->locals[idx].name[nlen] = '\0';
    c->locals[idx].local_idx = idx;
    c->locals[idx].is_const = is_const;
    c->locals[idx].const_val = cval;
    return idx;
}

/* Skip optional Rust/JDS type annotation: `: ident` */
static void wparse_skip_type(WLexer *lx) {
    if (lx->cur.kind == WTOK_COLON) {
        wlex_next(lx);
        if (lx->cur.kind == WTOK_IDENT) {
            wlex_next(lx);
        }
    }
}

/* --------------------------------------------------------------------------
 * Expression parser & bytecode emitter (always leaves 1 i64 on WASM stack)
 * -------------------------------------------------------------------------- */

static void wparse_expr(WCompiler *c, WLexer *lx, WasmBuf *code);

/* Try to fold a simple constant argument (for fir_decoy_guard obfuscation) */
static int wtry_const_ident(const WCompiler *c, const char *name, uint64_t *out) {
    int li = wcomp_find_local(c, name);
    if (li >= 0 && c->locals[li].is_const) {
        *out = c->locals[li].const_val;
        return 1;
    }
    int gi = wcomp_find_gconst(c, name);
    if (gi >= 0) {
        *out = c->gconsts[gi].val;
        return 1;
    }
    return 0;
}

static void wparse_primary_inner(WCompiler *c, WLexer *lx, WasmBuf *code);

static void wparse_primary(WCompiler *c, WLexer *lx, WasmBuf *code) {
    if (lx->err) return;
    if (c->parse_depth >= WASM_MAX_PARSE_DEPTH) {
        wlex_error(lx, "maximum parse recursion depth exceeded");
        return;
    }
    c->parse_depth++;
    wparse_primary_inner(c, lx, code);
    c->parse_depth--;
}

static void wparse_primary_inner(WCompiler *c, WLexer *lx, WasmBuf *code) {
    if (lx->err) return;

    if (lx->cur.kind == WTOK_INT || lx->cur.kind == WTOK_KW_TRUE || lx->cur.kind == WTOK_KW_FALSE) {
        uint64_t v = lx->cur.ival;
        wlex_next(lx);
        wcomp_emit_i64_const(c, code, v, 0);
        return;
    }

    if (lx->cur.kind == WTOK_LPAREN) {
        wlex_next(lx);
        wparse_expr(c, lx, code);
        wlex_expect(lx, WTOK_RPAREN, "')'");
        return;
    }

    if (lx->cur.kind == WTOK_IDENT) {
        char name[128];
        snprintf(name, sizeof(name), "%s", lx->cur.text);
        wlex_next(lx);

        /* Function call */
        if (lx->cur.kind == WTOK_LPAREN) {
            wlex_next(lx);

            /* Built-in: web_clear(rgb) */
            if (strcmp(name, "web_clear") == 0) {
                wparse_expr(c, lx, code);
                wasm_buf_push(code, 0xa7); /* i32.wrap_i64 */
                wlex_expect(lx, WTOK_RPAREN, "')'");
                wasm_buf_push(code, 0x10); /* call */
                wasm_buf_uleb32(code, WASM_FN_WEB_CLEAR);
                wasm_buf_push(code, 0x42); /* i64.const 0 */
                wasm_buf_sleb64(code, 0);
                return;
            }

            /* Built-in: web_rect(x, y, w, h, rgb) */
            if (strcmp(name, "web_rect") == 0) {
                for (int a = 0; a < 5; a++) {
                    if (a > 0) wlex_expect(lx, WTOK_COMMA, "','");
                    wparse_expr(c, lx, code);
                    wasm_buf_push(code, 0xa7); /* i32.wrap_i64 */
                }
                wlex_expect(lx, WTOK_RPAREN, "')'");
                wasm_buf_push(code, 0x10); /* call */
                wasm_buf_uleb32(code, WASM_FN_WEB_RECT);
                wasm_buf_push(code, 0x42); /* i64.const 0 */
                wasm_buf_sleb64(code, 0);
                return;
            }

            /* Built-in: web_log(val) */
            if (strcmp(name, "web_log") == 0) {
                wparse_expr(c, lx, code);
                wlex_expect(lx, WTOK_RPAREN, "')'");
                wasm_buf_push(code, 0x10); /* call */
                wasm_buf_uleb32(code, WASM_FN_WEB_LOG);
                wasm_buf_push(code, 0x42); /* i64.const 0 */
                wasm_buf_sleb64(code, 0);
                return;
            }

            /* Built-in: web_text(x, y, val, rgb) */
            if (strcmp(name, "web_text") == 0) {
                wparse_expr(c, lx, code);
                wasm_buf_push(code, 0xa7); /* x: i32.wrap_i64 */
                wlex_expect(lx, WTOK_COMMA, "','");
                wparse_expr(c, lx, code);
                wasm_buf_push(code, 0xa7); /* y: i32.wrap_i64 */
                wlex_expect(lx, WTOK_COMMA, "','");
                wparse_expr(c, lx, code);  /* val: i64 */
                wlex_expect(lx, WTOK_COMMA, "','");
                wparse_expr(c, lx, code);
                wasm_buf_push(code, 0xa7); /* rgb: i32.wrap_i64 */
                wlex_expect(lx, WTOK_RPAREN, "')'");
                wasm_buf_push(code, 0x10); /* call */
                wasm_buf_uleb32(code, WASM_FN_WEB_TEXT);
                wasm_buf_push(code, 0x42); /* i64.const 0 */
                wasm_buf_sleb64(code, 0);
                return;
            }

            /* Built-in: web_circle(x, y, r, rgb) */
            if (strcmp(name, "web_circle") == 0) {
                for (int a = 0; a < 4; a++) {
                    if (a > 0) wlex_expect(lx, WTOK_COMMA, "','");
                    wparse_expr(c, lx, code);
                    wasm_buf_push(code, 0xa7); /* i32.wrap_i64 */
                }
                wlex_expect(lx, WTOK_RPAREN, "')'");
                wasm_buf_push(code, 0x10); /* call */
                wasm_buf_uleb32(code, WASM_FN_WEB_CIRCLE);
                wasm_buf_push(code, 0x42); /* i64.const 0 */
                wasm_buf_sleb64(code, 0);
                return;
            }

            /* Built-in: web_line(x1, y1, x2, y2, w, rgb) */
            if (strcmp(name, "web_line") == 0) {
                for (int a = 0; a < 6; a++) {
                    if (a > 0) wlex_expect(lx, WTOK_COMMA, "','");
                    wparse_expr(c, lx, code);
                    wasm_buf_push(code, 0xa7); /* i32.wrap_i64 */
                }
                wlex_expect(lx, WTOK_RPAREN, "')'");
                wasm_buf_push(code, 0x10); /* call */
                wasm_buf_uleb32(code, WASM_FN_WEB_LINE);
                wasm_buf_push(code, 0x42); /* i64.const 0 */
                wasm_buf_sleb64(code, 0);
                return;
            }

            /* Built-in: web_tri(x1, y1, x2, y2, x3, y3, rgb) */
            if (strcmp(name, "web_tri") == 0) {
                for (int a = 0; a < 7; a++) {
                    if (a > 0) wlex_expect(lx, WTOK_COMMA, "','");
                    wparse_expr(c, lx, code);
                    wasm_buf_push(code, 0xa7); /* i32.wrap_i64 */
                }
                wlex_expect(lx, WTOK_RPAREN, "')'");
                wasm_buf_push(code, 0x10); /* call */
                wasm_buf_uleb32(code, WASM_FN_WEB_TRI);
                wasm_buf_push(code, 0x42); /* i64.const 0 */
                wasm_buf_sleb64(code, 0);
                return;
            }

            /* Built-in: web_alpha(a_255) */
            if (strcmp(name, "web_alpha") == 0) {
                wparse_expr(c, lx, code);
                wasm_buf_push(code, 0xa7); /* i32.wrap_i64 */
                wlex_expect(lx, WTOK_RPAREN, "')'");
                wasm_buf_push(code, 0x10); /* call */
                wasm_buf_uleb32(code, WASM_FN_WEB_ALPHA);
                wasm_buf_push(code, 0x42); /* i64.const 0 */
                wasm_buf_sleb64(code, 0);
                return;
            }

            /* Built-in: web_mem_set(idx, val) -> i64 (clamped safely to >= 256 within 64 KiB page) */
            if (strcmp(name, "web_mem_set") == 0) {
                wparse_expr(c, lx, code);
                wlex_expect(lx, WTOK_COMMA, "','");
                wparse_expr(c, lx, code);
                wlex_expect(lx, WTOK_RPAREN, "')'");
                wasm_buf_push(code, 0x10); /* call */
                wasm_buf_uleb32(code, WASM_FN_MEM_SET);
                return;
            }

            /* Built-in: web_mem_get(idx) -> i64 (clamped safely to >= 256 within 64 KiB page) */
            if (strcmp(name, "web_mem_get") == 0) {
                wparse_expr(c, lx, code);
                wlex_expect(lx, WTOK_RPAREN, "')'");
                wasm_buf_push(code, 0x10); /* call */
                wasm_buf_uleb32(code, WASM_FN_MEM_GET);
                return;
            }

            /* Built-in: web_arr_set(idx, val) -> i64 (4096-element safe i64 array at 4096 + (idx & 4095) * 8) */
            if (strcmp(name, "web_arr_set") == 0) {
                wparse_expr(c, lx, code);
                wlex_expect(lx, WTOK_COMMA, "','");
                wparse_expr(c, lx, code);
                wlex_expect(lx, WTOK_RPAREN, "')'");
                wasm_buf_push(code, 0x10); /* call */
                wasm_buf_uleb32(code, WASM_FN_ARR_SET);
                return;
            }

            /* Built-in: web_arr_get(idx) -> i64 (4096-element safe i64 array at 4096 + (idx & 4095) * 8) */
            if (strcmp(name, "web_arr_get") == 0) {
                wparse_expr(c, lx, code);
                wlex_expect(lx, WTOK_RPAREN, "')'");
                wasm_buf_push(code, 0x10); /* call */
                wasm_buf_uleb32(code, WASM_FN_ARR_GET);
                return;
            }

            /* Built-in: web_slot_add(slot, delta) -> i64 (RMW on state slot 256 + (slot & 255) * 8) */
            if (strcmp(name, "web_slot_add") == 0) {
                wparse_expr(c, lx, code);
                wlex_expect(lx, WTOK_COMMA, "','");
                wparse_expr(c, lx, code);
                wlex_expect(lx, WTOK_RPAREN, "')'");
                wasm_buf_push(code, 0x10); /* call */
                wasm_buf_uleb32(code, WASM_FN_SLOT_ADD);
                return;
            }

            /* Built-in: web_domain_hash() -> i64 */
            if (strcmp(name, "web_domain_hash") == 0) {
                wlex_expect(lx, WTOK_RPAREN, "')'");
                wasm_buf_push(code, 0x10); /* call */
                wasm_buf_uleb32(code, WASM_FN_GET_DOMAIN_HASH);
                return;
            }

            /* Built-in: fir_forge_id() -> i64 */
            if (strcmp(name, "fir_forge_id") == 0) {
                wlex_expect(lx, WTOK_RPAREN, "')'");
                wasm_buf_push(code, 0x10); /* call */
                wasm_buf_uleb32(code, WASM_FN_FORGE_ID);
                return;
            }

            /* Built-in: fir_protect_mix(x) -> i64 (mixes x with runtime domain hash & Forge key) */
            if (strcmp(name, "fir_protect_mix") == 0) {
                wparse_expr(c, lx, code);
                wlex_expect(lx, WTOK_RPAREN, "')'");
                wasm_buf_push(code, 0x10); /* call */
                wasm_buf_uleb32(code, WASM_FN_PROTECT_MIX);
                return;
            }

            /* Built-in: fir_decoy_guard(expected_hash) -> i64 (1 if match, 0 if decoy) */
            if (strcmp(name, "fir_decoy_guard") == 0) {
                /* Emit actual domain hash */
                wasm_buf_push(code, 0x10); /* call $fir_get_domain_hash */
                wasm_buf_uleb32(code, WASM_FN_GET_DOMAIN_HASH);

                /* If expected_hash is a literal or known const, force Forge XOR obfuscation */
                uint64_t expected_const = 0;
                if (lx->cur.kind == WTOK_INT && wlex_peek(lx).kind == WTOK_RPAREN) {
                    expected_const = lx->cur.ival;
                    wlex_next(lx);
                    wcomp_emit_i64_const(c, code, expected_const, 1);
                } else if (lx->cur.kind == WTOK_IDENT && wlex_peek(lx).kind == WTOK_RPAREN &&
                           wtry_const_ident(c, lx->cur.text, &expected_const)) {
                    wlex_next(lx);
                    wcomp_emit_i64_const(c, code, expected_const, 1);
                } else {
                    wparse_expr(c, lx, code);
                }
                wlex_expect(lx, WTOK_RPAREN, "')'");

                wasm_buf_push(code, 0x51); /* i64.eq -> i32 */
                wasm_buf_push(code, 0xad); /* i64.extend_i32_u -> i64 */
                return;
            }

            /* User-defined function call */
            int fi = wcomp_find_func(c, name);
            if (fi < 0) {
                char msg[192];
                snprintf(msg, sizeof(msg), "undefined function '%s'", name);
                wlex_error(lx, msg);
                return;
            }
            uint32_t nargs = 0;
            if (lx->cur.kind != WTOK_RPAREN) {
                for (;;) {
                    wparse_expr(c, lx, code);
                    nargs++;
                    if (lx->cur.kind == WTOK_COMMA) {
                        wlex_next(lx);
                    } else {
                        break;
                    }
                }
            }
            wlex_expect(lx, WTOK_RPAREN, "')'");
            if (nargs != c->funcs[fi].arity) {
                char msg[192];
                snprintf(msg, sizeof(msg), "function '%s' expects %u args, got %u",
                         name, c->funcs[fi].arity, nargs);
                wlex_error(lx, msg);
                return;
            }
            wasm_buf_push(code, 0x10); /* call */
            wasm_buf_uleb32(code, c->funcs[fi].func_idx);
            return;
        }

        /* Local variable or global constant */
        int li = wcomp_find_local(c, name);
        if (li >= 0) {
            wasm_buf_push(code, 0x20); /* local.get */
            wasm_buf_uleb32(code, c->locals[li].local_idx);
            return;
        }
        int gi = wcomp_find_gconst(c, name);
        if (gi >= 0) {
            wcomp_emit_i64_const(c, code, c->gconsts[gi].val, 0);
            return;
        }

        char msg[192];
        snprintf(msg, sizeof(msg), "undefined variable '%s'", name);
        wlex_error(lx, msg);
        return;
    }

    wlex_error(lx, "expected expression");
}

static void wparse_unary_inner(WCompiler *c, WLexer *lx, WasmBuf *code);

static void wparse_unary(WCompiler *c, WLexer *lx, WasmBuf *code) {
    if (lx->err) return;
    if (c->parse_depth >= WASM_MAX_PARSE_DEPTH) {
        wlex_error(lx, "maximum parse recursion depth exceeded");
        return;
    }
    c->parse_depth++;
    wparse_unary_inner(c, lx, code);
    c->parse_depth--;
}

static void wparse_unary_inner(WCompiler *c, WLexer *lx, WasmBuf *code) {
    if (lx->cur.kind == WTOK_MINUS) {
        wlex_next(lx);
        wasm_buf_push(code, 0x42); /* i64.const 0 */
        wasm_buf_sleb64(code, 0);
        wparse_unary(c, lx, code);
        wasm_buf_push(code, 0x7d); /* i64.sub */
        return;
    }
    if (lx->cur.kind == WTOK_PLUS) {
        wlex_next(lx);
        wparse_unary(c, lx, code);
        return;
    }
    if (lx->cur.kind == WTOK_BANG) {
        wlex_next(lx);
        wparse_unary(c, lx, code);
        wasm_buf_push(code, 0x50); /* i64.eqz -> i32 */
        wasm_buf_push(code, 0xad); /* i64.extend_i32_u */
        return;
    }
    if (lx->cur.kind == WTOK_TILDE) {
        wlex_next(lx);
        wparse_unary(c, lx, code);
        wasm_buf_push(code, 0x42); /* i64.const -1 */
        wasm_buf_sleb64(code, -1);
        wasm_buf_push(code, 0x85); /* i64.xor */
        return;
    }
    wparse_primary(c, lx, code);
}

static void wcomp_emit_guarded_div_rem_u(WCompiler *c, WLexer *lx, WasmBuf *code, int is_rem) {
    if (c->div_tmp_a < 0) {
        c->div_tmp_a = (int)wcomp_add_local(c, lx, "__fir_div_a", 0, 0);
        c->div_tmp_b = (int)wcomp_add_local(c, lx, "__fir_div_b", 0, 0);
        if (lx->err) return;
    }
    uint32_t ta = (uint32_t)c->div_tmp_a;
    uint32_t tb = (uint32_t)c->div_tmp_b;
    wasm_buf_push(code, 0x21); wasm_buf_uleb32(code, tb);   /* local.set tb */
    wasm_buf_push(code, 0x21); wasm_buf_uleb32(code, ta);   /* local.set ta */
    wasm_buf_push(code, 0x20); wasm_buf_uleb32(code, tb);   /* local.get tb */
    wasm_buf_push(code, 0x50);                              /* i64.eqz */
    wasm_buf_push(code, 0x04); wasm_buf_push(code, 0x7e);   /* if (result i64) */
    wasm_buf_push(code, 0x42); wasm_buf_sleb64(code, 0);    /*   i64.const 0 */
    wasm_buf_push(code, 0x05);                              /* else */
    wasm_buf_push(code, 0x20); wasm_buf_uleb32(code, ta);   /*   local.get ta */
    wasm_buf_push(code, 0x20); wasm_buf_uleb32(code, tb);   /*   local.get tb */
    wasm_buf_push(code, is_rem ? 0x82 : 0x80);              /*   i64.rem_u / i64.div_u */
    wasm_buf_push(code, 0x0b);                              /* end */
}

static void wparse_mul(WCompiler *c, WLexer *lx, WasmBuf *code) {
    wparse_unary(c, lx, code);
    while (!lx->err && (lx->cur.kind == WTOK_STAR || lx->cur.kind == WTOK_SLASH || lx->cur.kind == WTOK_PERCENT)) {
        WTokKind op = lx->cur.kind;
        wlex_next(lx);
        wparse_unary(c, lx, code);
        if (op == WTOK_STAR) wasm_buf_push(code, 0x7e);         /* i64.mul */
        else if (op == WTOK_SLASH) wcomp_emit_guarded_div_rem_u(c, lx, code, 0);
        else wcomp_emit_guarded_div_rem_u(c, lx, code, 1);
    }
}

static void wparse_add(WCompiler *c, WLexer *lx, WasmBuf *code) {
    wparse_mul(c, lx, code);
    while (!lx->err && (lx->cur.kind == WTOK_PLUS || lx->cur.kind == WTOK_MINUS)) {
        WTokKind op = lx->cur.kind;
        wlex_next(lx);
        wparse_mul(c, lx, code);
        wasm_buf_push(code, (op == WTOK_PLUS) ? 0x7c : 0x7d); /* i64.add / i64.sub */
    }
}

static void wparse_shift(WCompiler *c, WLexer *lx, WasmBuf *code) {
    wparse_add(c, lx, code);
    while (!lx->err && (lx->cur.kind == WTOK_SHL || lx->cur.kind == WTOK_SHR)) {
        WTokKind op = lx->cur.kind;
        wlex_next(lx);
        wparse_add(c, lx, code);
        wasm_buf_push(code, (op == WTOK_SHL) ? 0x86 : 0x88); /* i64.shl / i64.shr_u */
    }
}

static void wparse_rel(WCompiler *c, WLexer *lx, WasmBuf *code) {
    wparse_shift(c, lx, code);
    while (!lx->err && (lx->cur.kind == WTOK_LT || lx->cur.kind == WTOK_LE ||
                        lx->cur.kind == WTOK_GT || lx->cur.kind == WTOK_GE)) {
        WTokKind op = lx->cur.kind;
        wlex_next(lx);
        wparse_shift(c, lx, code);
        if (op == WTOK_LT) wasm_buf_push(code, 0x54);       /* i64.lt_u */
        else if (op == WTOK_LE) wasm_buf_push(code, 0x58);  /* i64.le_u */
        else if (op == WTOK_GT) wasm_buf_push(code, 0x56);  /* i64.gt_u */
        else wasm_buf_push(code, 0x5a);                     /* i64.ge_u */
        wasm_buf_push(code, 0xad);                          /* i64.extend_i32_u */
    }
}

static void wparse_eq(WCompiler *c, WLexer *lx, WasmBuf *code) {
    wparse_rel(c, lx, code);
    while (!lx->err && (lx->cur.kind == WTOK_EQ || lx->cur.kind == WTOK_NE)) {
        WTokKind op = lx->cur.kind;
        wlex_next(lx);
        wparse_rel(c, lx, code);
        wasm_buf_push(code, (op == WTOK_EQ) ? 0x51 : 0x52); /* i64.eq / i64.ne */
        wasm_buf_push(code, 0xad);                          /* i64.extend_i32_u */
    }
}

static void wparse_bitand(WCompiler *c, WLexer *lx, WasmBuf *code) {
    wparse_eq(c, lx, code);
    while (!lx->err && lx->cur.kind == WTOK_AMP) {
        wlex_next(lx);
        wparse_eq(c, lx, code);
        wasm_buf_push(code, 0x83); /* i64.and */
    }
}

static void wparse_bitxor(WCompiler *c, WLexer *lx, WasmBuf *code) {
    wparse_bitand(c, lx, code);
    while (!lx->err && lx->cur.kind == WTOK_CARET) {
        wlex_next(lx);
        wparse_bitand(c, lx, code);
        wasm_buf_push(code, 0x85); /* i64.xor */
    }
}

static void wparse_bitor(WCompiler *c, WLexer *lx, WasmBuf *code) {
    wparse_bitxor(c, lx, code);
    while (!lx->err && lx->cur.kind == WTOK_PIPE) {
        wlex_next(lx);
        wparse_bitxor(c, lx, code);
        wasm_buf_push(code, 0x84); /* i64.or */
    }
}

static void wparse_logand(WCompiler *c, WLexer *lx, WasmBuf *code) {
    wparse_bitor(c, lx, code);
    while (!lx->err && lx->cur.kind == WTOK_AND_AND) {
        wlex_next(lx);
        wasm_buf_push(code, 0x50); /* i64.eqz */
        wasm_buf_push(code, 0x45); /* i32.eqz -> lhs != 0 */
        wasm_buf_push(code, 0x04); /* if (i64) */
        wasm_buf_push(code, 0x7e);
        c->ctrl_depth++;
        wparse_bitor(c, lx, code);
        wasm_buf_push(code, 0x50); /* i64.eqz */
        wasm_buf_push(code, 0x45); /* i32.eqz */
        wasm_buf_push(code, 0xad); /* i64.extend_i32_u */
        wasm_buf_push(code, 0x05); /* else */
        wasm_buf_push(code, 0x42); /* i64.const 0 */
        wasm_buf_sleb64(code, 0);
        wasm_buf_push(code, 0x0b); /* end */
        c->ctrl_depth--;
    }
}

static void wparse_logor(WCompiler *c, WLexer *lx, WasmBuf *code) {
    wparse_logand(c, lx, code);
    while (!lx->err && lx->cur.kind == WTOK_OR_OR) {
        wlex_next(lx);
        wasm_buf_push(code, 0x50); /* i64.eqz */
        wasm_buf_push(code, 0x45); /* i32.eqz -> lhs != 0 */
        wasm_buf_push(code, 0x04); /* if (i64) */
        wasm_buf_push(code, 0x7e);
        c->ctrl_depth++;
        wasm_buf_push(code, 0x42); /* i64.const 1 */
        wasm_buf_sleb64(code, 1);
        wasm_buf_push(code, 0x05); /* else */
        wparse_logand(c, lx, code);
        wasm_buf_push(code, 0x50); /* i64.eqz */
        wasm_buf_push(code, 0x45); /* i32.eqz */
        wasm_buf_push(code, 0xad); /* i64.extend_i32_u */
        wasm_buf_push(code, 0x0b); /* end */
        c->ctrl_depth--;
    }
}

static void wparse_expr(WCompiler *c, WLexer *lx, WasmBuf *code) {
    wparse_logor(c, lx, code);
}

/* --------------------------------------------------------------------------
 * Statement parser
 * -------------------------------------------------------------------------- */

static void wparse_block(WCompiler *c, WLexer *lx, WasmBuf *code);

/* Parse assignment or var decl without trailing semicolon (used by normal stmts and for-init/step) */
static void wparse_simple_stmt(WCompiler *c, WLexer *lx, WasmBuf *code) {
    if (lx->cur.kind == WTOK_KW_LET || lx->cur.kind == WTOK_KW_CONST) {
        int is_const = (lx->cur.kind == WTOK_KW_CONST);
        wlex_next(lx);
        if (lx->cur.kind == WTOK_KW_MUT) wlex_next(lx);
        if (lx->cur.kind != WTOK_IDENT) {
            wlex_error(lx, "expected variable name");
            return;
        }
        char vname[128];
        snprintf(vname, sizeof(vname), "%s", lx->cur.text);
        wlex_next(lx);
        wparse_skip_type(lx);
        wlex_expect(lx, WTOK_ASSIGN, "'='");

        /* Track integer const value for fir_decoy_guard folding */
        int tracked_const = 0;
        uint64_t cval = 0;
        if (is_const && lx->cur.kind == WTOK_INT &&
            (wlex_peek(lx).kind == WTOK_SEMI || wlex_peek(lx).kind == WTOK_RPAREN)) {
            tracked_const = 1;
            cval = lx->cur.ival;
        }

        wparse_expr(c, lx, code);
        uint32_t lidx = wcomp_add_local(c, lx, vname, tracked_const, cval);
        wasm_buf_push(code, 0x21); /* local.set */
        wasm_buf_uleb32(code, lidx);
        return;
    }

    if (lx->cur.kind == WTOK_IDENT) {
        WTok pk = wlex_peek(lx);
        if (pk.kind == WTOK_ASSIGN || pk.kind == WTOK_PLUS_EQ || pk.kind == WTOK_MINUS_EQ ||
            pk.kind == WTOK_STAR_EQ || pk.kind == WTOK_SLASH_EQ ||
            pk.kind == WTOK_PLUS_PLUS || pk.kind == WTOK_MINUS_MINUS) {
            char vname[128];
            snprintf(vname, sizeof(vname), "%s", lx->cur.text);
            int li = wcomp_find_local(c, vname);
            if (li < 0) {
                char msg[192];
                snprintf(msg, sizeof(msg), "cannot assign to undefined variable '%s'", vname);
                wlex_error(lx, msg);
                return;
            }
            wlex_next(lx); /* consume ident */
            WTokKind op = lx->cur.kind;
            wlex_next(lx); /* consume op */

            if (op == WTOK_ASSIGN) {
                wparse_expr(c, lx, code);
            } else if (op == WTOK_PLUS_PLUS || op == WTOK_MINUS_MINUS) {
                wasm_buf_push(code, 0x20); /* local.get */
                wasm_buf_uleb32(code, c->locals[li].local_idx);
                wasm_buf_push(code, 0x42); /* i64.const 1 */
                wasm_buf_sleb64(code, 1);
                wasm_buf_push(code, (op == WTOK_PLUS_PLUS) ? 0x7c : 0x7d);
            } else {
                wasm_buf_push(code, 0x20); /* local.get */
                wasm_buf_uleb32(code, c->locals[li].local_idx);
                wparse_expr(c, lx, code);
                if (op == WTOK_PLUS_EQ) wasm_buf_push(code, 0x7c);
                else if (op == WTOK_MINUS_EQ) wasm_buf_push(code, 0x7d);
                else if (op == WTOK_STAR_EQ) wasm_buf_push(code, 0x7e);
                else wcomp_emit_guarded_div_rem_u(c, lx, code, 0);
            }
            wasm_buf_push(code, 0x21); /* local.set */
            wasm_buf_uleb32(code, c->locals[li].local_idx);
            return;
        }
    }

    /* Expression statement */
    wparse_expr(c, lx, code);
    wasm_buf_push(code, 0x1a); /* drop */
}

static void wparse_stmt_inner(WCompiler *c, WLexer *lx, WasmBuf *code);

static void wparse_stmt(WCompiler *c, WLexer *lx, WasmBuf *code) {
    if (lx->err) return;
    if (c->parse_depth >= WASM_MAX_PARSE_DEPTH) {
        wlex_error(lx, "maximum parse recursion depth exceeded");
        return;
    }
    c->parse_depth++;
    wparse_stmt_inner(c, lx, code);
    c->parse_depth--;
}

static void wparse_stmt_inner(WCompiler *c, WLexer *lx, WasmBuf *code) {
    if (lx->err) return;

    if (lx->cur.kind == WTOK_SEMI) {
        wlex_next(lx);
        return;
    }

    if (lx->cur.kind == WTOK_LBRACE) {
        wparse_block(c, lx, code);
        return;
    }

    if (lx->cur.kind == WTOK_KW_RETURN) {
        wlex_next(lx);
        if (lx->cur.kind == WTOK_SEMI || lx->cur.kind == WTOK_RBRACE) {
            wasm_buf_push(code, 0x42); /* i64.const 0 */
            wasm_buf_sleb64(code, 0);
        } else {
            wparse_expr(c, lx, code);
        }
        if (lx->cur.kind == WTOK_SEMI) wlex_next(lx);
        wasm_buf_push(code, 0x0f); /* return */
        return;
    }

    if (lx->cur.kind == WTOK_KW_BREAK) {
        wlex_next(lx);
        if (lx->cur.kind == WTOK_SEMI) wlex_next(lx);
        if (c->loop_sp <= 0) {
            wlex_error(lx, "'break' outside of loop");
            return;
        }
        uint32_t rel = (uint32_t)(c->ctrl_depth - c->loop_block_depth[c->loop_sp - 1]);
        wasm_buf_push(code, 0x0c); /* br */
        wasm_buf_uleb32(code, rel);
        return;
    }

    if (lx->cur.kind == WTOK_KW_CONTINUE) {
        wlex_next(lx);
        if (lx->cur.kind == WTOK_SEMI) wlex_next(lx);
        if (c->loop_sp <= 0) {
            wlex_error(lx, "'continue' outside of loop");
            return;
        }
        uint32_t rel = (uint32_t)(c->ctrl_depth - c->loop_header_depth[c->loop_sp - 1]);
        wasm_buf_push(code, 0x0c); /* br */
        wasm_buf_uleb32(code, rel);
        return;
    }

    if (lx->cur.kind == WTOK_KW_IF) {
        wlex_next(lx);
        if (lx->cur.kind == WTOK_LPAREN) {
            wlex_next(lx);
            wparse_expr(c, lx, code);
            wlex_expect(lx, WTOK_RPAREN, "')'");
        } else {
            wparse_expr(c, lx, code);
        }
        wasm_buf_push(code, 0x50); /* i64.eqz */
        wasm_buf_push(code, 0x45); /* i32.eqz -> i32 truthy */
        wasm_buf_push(code, 0x04); /* if (void) */
        wasm_buf_push(code, 0x40);
        c->ctrl_depth++;
        wparse_block(c, lx, code);
        if (lx->cur.kind == WTOK_KW_ELSE) {
            wlex_next(lx);
            wasm_buf_push(code, 0x05); /* else */
            if (lx->cur.kind == WTOK_KW_IF) {
                wparse_stmt(c, lx, code);
            } else {
                wparse_block(c, lx, code);
            }
        }
        wasm_buf_push(code, 0x0b); /* end */
        c->ctrl_depth--;
        return;
    }

    if (lx->cur.kind == WTOK_KW_WHILE) {
        wlex_next(lx);
        wasm_buf_push(code, 0x02); /* block (void) */
        wasm_buf_push(code, 0x40);
        c->ctrl_depth++;
        int blk_d = c->ctrl_depth;

        wasm_buf_push(code, 0x03); /* loop (void) */
        wasm_buf_push(code, 0x40);
        c->ctrl_depth++;
        int lp_d = c->ctrl_depth;

        if (c->loop_sp >= WASM_MAX_LOOPS) {
            wlex_error(lx, "maximum loop nesting depth exceeded");
            return;
        }
        c->loop_block_depth[c->loop_sp] = blk_d;
        c->loop_header_depth[c->loop_sp] = lp_d;
        c->loop_sp++;

        if (lx->cur.kind == WTOK_LPAREN) {
            wlex_next(lx);
            wparse_expr(c, lx, code);
            wlex_expect(lx, WTOK_RPAREN, "')'");
        } else {
            wparse_expr(c, lx, code);
        }
        wasm_buf_push(code, 0x50); /* i64.eqz */
        wasm_buf_push(code, 0x0d); /* br_if 1 (break block) */
        wasm_buf_uleb32(code, 1);

        wparse_block(c, lx, code);

        wasm_buf_push(code, 0x0c); /* br 0 (loop) */
        wasm_buf_uleb32(code, 0);
        wasm_buf_push(code, 0x0b); /* end loop */
        c->ctrl_depth--;
        wasm_buf_push(code, 0x0b); /* end block */
        c->ctrl_depth--;
        if (c->loop_sp > 0) c->loop_sp--;
        return;
    }

    if (lx->cur.kind == WTOK_KW_FOR) {
        wlex_next(lx);
        wlex_expect(lx, WTOK_LPAREN, "'('");

        /* Init */
        if (lx->cur.kind != WTOK_SEMI) {
            wparse_simple_stmt(c, lx, code);
        }
        wlex_expect(lx, WTOK_SEMI, "';'");

        wasm_buf_push(code, 0x02); /* block (void) - break target */
        wasm_buf_push(code, 0x40);
        c->ctrl_depth++;
        int blk_d = c->ctrl_depth;

        wasm_buf_push(code, 0x03); /* loop (void) */
        wasm_buf_push(code, 0x40);
        c->ctrl_depth++;

        /* Condition */
        if (lx->cur.kind != WTOK_SEMI) {
            wparse_expr(c, lx, code);
            wasm_buf_push(code, 0x50); /* i64.eqz */
            wasm_buf_push(code, 0x0d); /* br_if 1 */
            wasm_buf_uleb32(code, 1);
        }
        wlex_expect(lx, WTOK_SEMI, "';'");

        /* Compile step into a temporary buffer, then append after body */
        WasmBuf step_buf;
        wasm_buf_init(&step_buf);
        if (lx->cur.kind != WTOK_RPAREN) {
            wparse_simple_stmt(c, lx, &step_buf);
        }
        wlex_expect(lx, WTOK_RPAREN, "')'");

        /* Inner block around body so `continue;` exits body and runs step before `br 0` */
        wasm_buf_push(code, 0x02); /* block (void) - continue target */
        wasm_buf_push(code, 0x40);
        c->ctrl_depth++;
        int cont_d = c->ctrl_depth;

        if (c->loop_sp >= WASM_MAX_LOOPS) {
            wasm_buf_free(&step_buf);
            wlex_error(lx, "maximum loop nesting depth exceeded");
            return;
        }
        c->loop_block_depth[c->loop_sp] = blk_d;
        c->loop_header_depth[c->loop_sp] = cont_d;
        c->loop_sp++;

        /* Body */
        wparse_block(c, lx, code);

        wasm_buf_push(code, 0x0b); /* end continue block */
        c->ctrl_depth--;

        /* Append step */
        wasm_buf_append(code, step_buf.data, step_buf.len);
        wasm_buf_free(&step_buf);

        wasm_buf_push(code, 0x0c); /* br 0 */
        wasm_buf_uleb32(code, 0);
        wasm_buf_push(code, 0x0b); /* end loop */
        c->ctrl_depth--;
        wasm_buf_push(code, 0x0b); /* end block */
        c->ctrl_depth--;
        if (c->loop_sp > 0) c->loop_sp--;
        return;
    }

    wparse_simple_stmt(c, lx, code);
    if (lx->cur.kind == WTOK_SEMI) wlex_next(lx);
}

static void wparse_block(WCompiler *c, WLexer *lx, WasmBuf *code) {
    if (lx->err) return;
    if (c->parse_depth >= WASM_MAX_PARSE_DEPTH) {
        wlex_error(lx, "maximum parse recursion depth exceeded");
        return;
    }
    c->parse_depth++;
    if (wlex_expect(lx, WTOK_LBRACE, "'{'") == 0) {
        while (!lx->err && lx->cur.kind != WTOK_RBRACE && lx->cur.kind != WTOK_EOF) {
            wparse_stmt(c, lx, code);
        }
        wlex_expect(lx, WTOK_RBRACE, "'}'");
    }
    c->parse_depth--;
}

/* --------------------------------------------------------------------------
 * Pass 1: Scan top-level functions and global consts
 * -------------------------------------------------------------------------- */

static int wpass1_scan(WCompiler *c, const char *src, size_t len, char *err_out, size_t err_cap) {
    WLexer lx;
    wlex_init(&lx, src, len);

    while (!lx.err && lx.cur.kind != WTOK_EOF) {
        if (lx.cur.kind == WTOK_KW_PUB || lx.cur.kind == WTOK_KW_EXPORT) {
            wlex_next(&lx);
            continue;
        }

        /* Top-level const NAME [: type] = literal; */
        if (lx.cur.kind == WTOK_KW_CONST) {
            wlex_next(&lx);
            if (lx.cur.kind != WTOK_IDENT) {
                wlex_error(&lx, "expected const name");
                break;
            }
            char cname[128];
            snprintf(cname, sizeof(cname), "%s", lx.cur.text);
            wlex_next(&lx);
            wparse_skip_type(&lx);
            wlex_expect(&lx, WTOK_ASSIGN, "'='");
            int neg = 0;
            if (lx.cur.kind == WTOK_MINUS) { neg = 1; wlex_next(&lx); }
            if (lx.cur.kind != WTOK_INT && lx.cur.kind != WTOK_KW_TRUE && lx.cur.kind != WTOK_KW_FALSE) {
                wlex_error(&lx, "top-level const must be an integer literal");
                break;
            }
            uint64_t val = neg ? (uint64_t)(-(int64_t)lx.cur.ival) : lx.cur.ival;
            wlex_next(&lx);
            if (lx.cur.kind == WTOK_SEMI) wlex_next(&lx);
            if (c->num_gconsts < WASM_MAX_CONSTS) {
                snprintf(c->gconsts[c->num_gconsts].name, sizeof(c->gconsts[0].name), "%s", cname);
                c->gconsts[c->num_gconsts].val = val;
                c->num_gconsts++;
            }
            continue;
        }

        if (lx.cur.kind == WTOK_IDENT && strcmp(lx.cur.text, "word") == 0) {
            wlex_next(&lx);
            if (lx.cur.kind == WTOK_IDENT) wlex_next(&lx);
            if (lx.cur.kind == WTOK_SEMI) wlex_next(&lx);
            continue;
        }
        if (lx.cur.kind == WTOK_KW_FUNCTION || lx.cur.kind == WTOK_KW_FN) {
            wlex_next(&lx);
            if (lx.cur.kind != WTOK_IDENT) {
                wlex_error(&lx, "expected function name");
                break;
            }
            if (c->num_funcs >= WASM_MAX_FUNCS) {
                wlex_error(&lx, "too many functions");
                break;
            }
            WFunc *fn = &c->funcs[c->num_funcs];
            memset(fn, 0, sizeof(*fn));
            wasm_buf_init(&fn->code);
            snprintf(fn->name, sizeof(fn->name), "%s", lx.cur.text);
            fn->func_idx = WASM_FN_USER_BASE + c->num_funcs;
            if (strcmp(fn->name, "main") == 0) c->main_idx = (int)c->num_funcs;
            wlex_next(&lx);

            wlex_expect(&lx, WTOK_LPAREN, "'('");
            while (!lx.err && lx.cur.kind != WTOK_RPAREN && lx.cur.kind != WTOK_EOF) {
                if (lx.cur.kind == WTOK_KW_MUT) wlex_next(&lx);
                if (lx.cur.kind != WTOK_IDENT) {
                    wlex_error(&lx, "expected parameter name");
                    break;
                }
                if (fn->arity >= WASM_MAX_PARAMS) {
                    wlex_error(&lx, "too many function parameters");
                    break;
                }
                snprintf(fn->params[fn->arity], sizeof(fn->params[0]), "%s", lx.cur.text);
                fn->arity++;
                wlex_next(&lx);
                wparse_skip_type(&lx);
                if (lx.cur.kind == WTOK_COMMA) wlex_next(&lx);
                else break;
            }
            wlex_expect(&lx, WTOK_RPAREN, "')'");

            /* Optional return type: -> u64 / : i64 */
            if (lx.cur.kind == WTOK_ARROW || lx.cur.kind == WTOK_COLON) {
                wlex_next(&lx);
                if (lx.cur.kind == WTOK_IDENT) wlex_next(&lx);
            }

            if (lx.cur.kind != WTOK_LBRACE) {
                wlex_error(&lx, "expected '{' for function body");
                break;
            }

            /* Record exact byte position of '{' (lexer has already consumed '{' into cur) */
            fn->body_pos = lx.pos - 1;
            fn->body_line = lx.cur.line;
            c->num_funcs++;

            /* Skip balanced braces */
            int depth = 1;
            wlex_next(&lx);
            while (!lx.err && depth > 0 && lx.cur.kind != WTOK_EOF) {
                if (lx.cur.kind == WTOK_LBRACE) depth++;
                else if (lx.cur.kind == WTOK_RBRACE) depth--;
                wlex_next(&lx);
            }
            continue;
        }

        wlex_error(&lx, "expected top-level 'function', 'fn', or 'const'");
        break;
    }

    if (lx.err) {
        snprintf(err_out, err_cap, "%s", lx.err_msg);
        return -1;
    }
    if (c->main_idx < 0) {
        snprintf(err_out, err_cap, "no 'main' function found");
        return -1;
    }
    return 0;
}

/* --------------------------------------------------------------------------
 * Pass 2: Compile each function body to WASM 1.0 bytecode
 * -------------------------------------------------------------------------- */

static int wpass2_compile(WCompiler *c, const char *src, size_t len, char *err_out, size_t err_cap) {
    for (uint32_t i = 0; i < c->num_funcs; i++) {
        WFunc *fn = &c->funcs[i];
        c->num_locals = 0;
        c->cur_num_params = fn->arity;
        c->ctrl_depth = 0;
        c->loop_sp = 0;
        c->div_tmp_a = -1;
        c->div_tmp_b = -1;
        uint64_t name_h = wasm_fnv1a64((const uint8_t *)fn->name, strlen(fn->name));
        c->cur_func_salt = wasm_splitmix64(c->forge_key ^ name_h ^ ((uint64_t)(i + 1) * 0x9e3779b97f4a7c15ULL));
        c->const_seq = 0;

        WLexer lx;
        memset(&lx, 0, sizeof(lx));
        lx.src = src;
        lx.len = len;
        lx.pos = fn->body_pos;
        lx.line = fn->body_line;
        lx.cur = wlex_read_tok(&lx);

        for (uint32_t p = 0; p < fn->arity; p++) {
            wcomp_add_local(c, &lx, fn->params[p], 0, 0);
        }

        wparse_block(c, &lx, &fn->code);
        if (lx.err) {
            snprintf(err_out, err_cap, "in function '%.64s': %.160s", fn->name, lx.err_msg);
            return -1;
        }

        /* Default fallback return value 0 + end */
        wasm_buf_push(&fn->code, 0x42); /* i64.const 0 */
        wasm_buf_sleb64(&fn->code, 0);
        wasm_buf_push(&fn->code, 0x0b); /* end */

        if (fn->code.oom) {
            snprintf(err_out, err_cap, "out of memory while compiling function '%.64s'", fn->name);
            return -1;
        }

        fn->extra_locals = (c->num_locals > fn->arity) ? (c->num_locals - fn->arity) : 0;
    }
    return 0;
}

/* --------------------------------------------------------------------------
 * Emit complete W3C WebAssembly 1.0 binary
 * -------------------------------------------------------------------------- */

static void wasm_emit_func_body(WasmBuf *code_sec, uint32_t extra_i64_locals, const WasmBuf *insns) {
    if (insns->oom) {
        code_sec->oom = 1;
        return;
    }
    WasmBuf body;
    wasm_buf_init(&body);
    if (extra_i64_locals == 0) {
        wasm_buf_uleb32(&body, 0);
    } else {
        wasm_buf_uleb32(&body, 1);
        wasm_buf_uleb32(&body, extra_i64_locals);
        wasm_buf_push(&body, 0x7e); /* i64 */
    }
    wasm_buf_append(&body, insns->data, insns->len);
    if (body.oom) {
        code_sec->oom = 1;
        wasm_buf_free(&body);
        return;
    }

    wasm_buf_uleb32(code_sec, (uint32_t)body.len);
    wasm_buf_append(code_sec, body.data, body.len);
    wasm_buf_free(&body);
}

static int fir_compile_to_wasm_v5(const char *src, size_t src_len, int fir_shield,
                                  WasmBuf *out_wasm, uint64_t *out_forge_id,
                                  FirWasmWmMeta *wm_out,
                                  char *err_out, size_t err_cap) {
    if (wm_out) memset(wm_out, 0, sizeof(*wm_out));
    WCompiler *c = (WCompiler *)calloc(1, sizeof(WCompiler));
    if (!c) {
        snprintf(err_out, err_cap, "out of memory");
        return -1;
    }
    c->main_idx = -1;
    c->fir_shield = fir_shield ? 1 : 0;
    if (wasm_derive_forge_keys(&c->forge_key, &c->forge_id) != 0) {
        snprintf(err_out, err_cap, "failed to generate random forge_id from /dev/urandom");
        fir_2fa_memzero(c, sizeof(*c));
        free(c);
        return -1;
    }
    if (out_forge_id) *out_forge_id = c->forge_id;

    if (wpass1_scan(c, src, src_len, err_out, err_cap) != 0 ||
        wpass2_compile(c, src, src_len, err_out, err_cap) != 0) {
        for (uint32_t i = 0; i < c->num_funcs; i++) wasm_buf_free(&c->funcs[i].code);
        fir_2fa_memzero(c, sizeof(*c));
        free(c);
        return -1;
    }

    uint32_t max_arity = 2u;
    for (uint32_t i = 0; i < c->num_funcs; i++) {
        if (c->funcs[i].arity > max_arity) max_arity = c->funcs[i].arity;
    }

    /* WASM binary header: \0asm + version 1 */
    static const uint8_t WASM_HDR[8] = { 0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00 };
    wasm_buf_append(out_wasm, WASM_HDR, 8);

    /* Section 1: Type */
    {
        WasmBuf sec;
        wasm_buf_init(&sec);
        uint32_t num_types = WASM_TYPE_I64_BASE + (max_arity + 1);
        wasm_buf_uleb32(&sec, num_types);

        /* Type 0: (i32) -> () */
        wasm_buf_push(&sec, 0x60);
        wasm_buf_uleb32(&sec, 1); wasm_buf_push(&sec, 0x7f);
        wasm_buf_uleb32(&sec, 0);

        /* Type 1: (i32, i32, i32, i32, i32) -> () */
        wasm_buf_push(&sec, 0x60);
        wasm_buf_uleb32(&sec, 5);
        for (int k = 0; k < 5; k++) wasm_buf_push(&sec, 0x7f);
        wasm_buf_uleb32(&sec, 0);

        /* Type 2: (i64) -> () */
        wasm_buf_push(&sec, 0x60);
        wasm_buf_uleb32(&sec, 1); wasm_buf_push(&sec, 0x7e);
        wasm_buf_uleb32(&sec, 0);

        /* Type 3: (i32, i32, i64, i32) -> ()  [env.web_text] */
        wasm_buf_push(&sec, 0x60);
        wasm_buf_uleb32(&sec, 4);
        wasm_buf_push(&sec, 0x7f);
        wasm_buf_push(&sec, 0x7f);
        wasm_buf_push(&sec, 0x7e);
        wasm_buf_push(&sec, 0x7f);
        wasm_buf_uleb32(&sec, 0);

        /* Type 4: (i32, i32, i32, i32) -> ()  [env.web_circle] */
        wasm_buf_push(&sec, 0x60);
        wasm_buf_uleb32(&sec, 4);
        for (int k = 0; k < 4; k++) wasm_buf_push(&sec, 0x7f);
        wasm_buf_uleb32(&sec, 0);

        /* Type 5: (i32, i32, i32, i32, i32, i32) -> ()  [env.web_line] */
        wasm_buf_push(&sec, 0x60);
        wasm_buf_uleb32(&sec, 6);
        for (int k = 0; k < 6; k++) wasm_buf_push(&sec, 0x7f);
        wasm_buf_uleb32(&sec, 0);

        /* Type 6: (i32, i32, i32, i32, i32, i32, i32) -> ()  [env.web_tri] */
        wasm_buf_push(&sec, 0x60);
        wasm_buf_uleb32(&sec, 7);
        for (int k = 0; k < 7; k++) wasm_buf_push(&sec, 0x7f);
        wasm_buf_uleb32(&sec, 0);

        /* Types 7..7+max_arity: (i64 x arity) -> (i64) */
        for (uint32_t ar = 0; ar <= max_arity; ar++) {
            wasm_buf_push(&sec, 0x60);
            wasm_buf_uleb32(&sec, ar);
            for (uint32_t p = 0; p < ar; p++) wasm_buf_push(&sec, 0x7e);
            wasm_buf_uleb32(&sec, 1); wasm_buf_push(&sec, 0x7e);
        }

        wasm_emit_section(out_wasm, 1, &sec);
        wasm_buf_free(&sec);
    }

    /* Section 2: Import (9 functions from "env") */
    {
        WasmBuf sec;
        wasm_buf_init(&sec);
        wasm_buf_uleb32(&sec, 9);

        wasm_buf_str(&sec, "env"); wasm_buf_str(&sec, "web_clear");
        wasm_buf_push(&sec, 0x00); wasm_buf_uleb32(&sec, 0);

        wasm_buf_str(&sec, "env"); wasm_buf_str(&sec, "web_rect");
        wasm_buf_push(&sec, 0x00); wasm_buf_uleb32(&sec, 1);

        wasm_buf_str(&sec, "env"); wasm_buf_str(&sec, "web_log");
        wasm_buf_push(&sec, 0x00); wasm_buf_uleb32(&sec, 2);

        wasm_buf_str(&sec, "env"); wasm_buf_str(&sec, "web_domain_hash");
        wasm_buf_push(&sec, 0x00); wasm_buf_uleb32(&sec, WASM_TYPE_I64_BASE + 0);

        wasm_buf_str(&sec, "env"); wasm_buf_str(&sec, "web_text");
        wasm_buf_push(&sec, 0x00); wasm_buf_uleb32(&sec, 3);

        wasm_buf_str(&sec, "env"); wasm_buf_str(&sec, "web_circle");
        wasm_buf_push(&sec, 0x00); wasm_buf_uleb32(&sec, 4);

        wasm_buf_str(&sec, "env"); wasm_buf_str(&sec, "web_line");
        wasm_buf_push(&sec, 0x00); wasm_buf_uleb32(&sec, 5);

        wasm_buf_str(&sec, "env"); wasm_buf_str(&sec, "web_tri");
        wasm_buf_push(&sec, 0x00); wasm_buf_uleb32(&sec, 6);

        wasm_buf_str(&sec, "env"); wasm_buf_str(&sec, "web_alpha");
        wasm_buf_push(&sec, 0x00); wasm_buf_uleb32(&sec, 0);

        wasm_emit_section(out_wasm, 2, &sec);
        wasm_buf_free(&sec);
    }

    int emit_wm = (fir_shield && wm_out != NULL) ? 1 : 0;
    uint32_t real_main_func_idx = c->funcs[c->main_idx].func_idx;
    uint32_t main_arity = c->funcs[c->main_idx].arity;
    uint32_t main_func_idx = emit_wm ? (WASM_FN_USER_BASE + c->num_funcs) : real_main_func_idx;
    uint32_t fir_entry_idx = WASM_FN_USER_BASE + c->num_funcs + (emit_wm ? 1u : 0u);
    int fir_frame_user_idx = wcomp_find_func(c, "fir_frame");

    /* Section 3: Function */
    {
        WasmBuf sec;
        wasm_buf_init(&sec);
        /* get_domain_hash, forge_id, mem_get, mem_set, protect_mix, arr_get, arr_set, slot_add, users..., [main_wm_wrap], fir_entry */
        uint32_t num_defined = 8u + c->num_funcs + (emit_wm ? 2u : 1u);
        wasm_buf_uleb32(&sec, num_defined);

        wasm_buf_uleb32(&sec, WASM_TYPE_I64_BASE + 0); /* $fir_get_domain_hash: () -> i64 */
        wasm_buf_uleb32(&sec, WASM_TYPE_I64_BASE + 0); /* fir_forge_id: () -> i64 */
        wasm_buf_uleb32(&sec, WASM_TYPE_I64_BASE + 1); /* $fir_mem_get: (i64) -> i64 */
        wasm_buf_uleb32(&sec, WASM_TYPE_I64_BASE + 2); /* $fir_mem_set: (i64, i64) -> i64 */
        wasm_buf_uleb32(&sec, WASM_TYPE_I64_BASE + 1); /* $fir_protect_mix: (i64) -> i64 */
        wasm_buf_uleb32(&sec, WASM_TYPE_I64_BASE + 1); /* $fir_arr_get: (i64) -> i64 */
        wasm_buf_uleb32(&sec, WASM_TYPE_I64_BASE + 2); /* $fir_arr_set: (i64, i64) -> i64 */
        wasm_buf_uleb32(&sec, WASM_TYPE_I64_BASE + 2); /* $fir_slot_add: (i64, i64) -> i64 */
        for (uint32_t i = 0; i < c->num_funcs; i++) {
            wasm_buf_uleb32(&sec, WASM_TYPE_I64_BASE + c->funcs[i].arity);
        }
        if (emit_wm) {
            wasm_buf_uleb32(&sec, WASM_TYPE_I64_BASE + main_arity); /* $main_wm_wrap */
        }
        wasm_buf_uleb32(&sec, WASM_TYPE_I64_BASE + 1); /* fir_entry: (i64) -> i64 */

        wasm_emit_section(out_wasm, 3, &sec);
        wasm_buf_free(&sec);
    }

    /* Section 5: Memory (1 page = 64 KiB) */
    {
        WasmBuf sec;
        wasm_buf_init(&sec);
        wasm_buf_uleb32(&sec, 1);
        wasm_buf_push(&sec, 0x00); /* limits: min only */
        wasm_buf_uleb32(&sec, 1);  /* 1 page */
        wasm_emit_section(out_wasm, 5, &sec);
        wasm_buf_free(&sec);
    }

    /* Section 7: Export */
    {
        WasmBuf sec;
        wasm_buf_init(&sec);
        uint32_t num_exports = 4u + (fir_frame_user_idx >= 0 ? 1u : 0u);
        wasm_buf_uleb32(&sec, num_exports);

        wasm_buf_str(&sec, "memory");
        wasm_buf_push(&sec, 0x02); wasm_buf_uleb32(&sec, 0);

        wasm_buf_str(&sec, "main");
        wasm_buf_push(&sec, 0x00); wasm_buf_uleb32(&sec, main_func_idx);

        wasm_buf_str(&sec, "fir_entry");
        wasm_buf_push(&sec, 0x00); wasm_buf_uleb32(&sec, fir_entry_idx);

        wasm_buf_str(&sec, "fir_forge_id");
        wasm_buf_push(&sec, 0x00); wasm_buf_uleb32(&sec, WASM_FN_FORGE_ID);

        if (fir_frame_user_idx >= 0) {
            wasm_buf_str(&sec, "fir_frame");
            wasm_buf_push(&sec, 0x00);
            wasm_buf_uleb32(&sec, c->funcs[fir_frame_user_idx].func_idx);
        }

        wasm_emit_section(out_wasm, 7, &sec);
        wasm_buf_free(&sec);
    }

    /* Section 10: Code */
    {
        WasmBuf sec;
        wasm_buf_init(&sec);
        uint32_t num_defined = 8u + c->num_funcs + (emit_wm ? 2u : 1u);
        wasm_buf_uleb32(&sec, num_defined);
        size_t wm_body_off_in_sec = 0u;
        size_t rel_u_off[FIR_WASM_WM_SLOTS] = { 0u, 0u, 0u, 0u };
        size_t rel_v_off[FIR_WASM_WM_SLOTS] = { 0u, 0u, 0u, 0u };
        uint64_t wm_orig_val[FIR_WASM_WM_SLOTS] = { 0ULL, 0ULL, 0ULL, 0ULL };
        uint64_t wm_slot_pad[FIR_WASM_WM_SLOTS] = { 0ULL, 0ULL, 0ULL, 0ULL };
        uint64_t wm_init_u[FIR_WASM_WM_SLOTS] = { 0ULL, 0ULL, 0ULL, 0ULL };
        uint64_t wm_init_v[FIR_WASM_WM_SLOTS] = { 0ULL, 0ULL, 0ULL, 0ULL };
        size_t rel_tardos_u_off[FIR_TARDOS_BITS];
        size_t rel_tardos_v_off[FIR_TARDOS_BITS];
        uint64_t tardos_orig_val[FIR_TARDOS_BITS];
        uint64_t tardos_u0_val[FIR_TARDOS_BITS];
        uint64_t tardos_u1_val[FIR_TARDOS_BITS];
        memset(rel_tardos_u_off, 0, sizeof(rel_tardos_u_off));
        memset(rel_tardos_v_off, 0, sizeof(rel_tardos_v_off));
        memset(tardos_orig_val, 0, sizeof(tardos_orig_val));
        memset(tardos_u0_val, 0, sizeof(tardos_u0_val));
        memset(tardos_u1_val, 0, sizeof(tardos_u1_val));
        int wm_rng_err = 0;

        /* Body 0: $fir_get_domain_hash() -> i64
         * If mem[8] != 0 (set by fir_entry), return i64.load(0); else call env.web_domain_hash().
         */
        {
            WasmBuf b;
            wasm_buf_init(&b);
            wasm_buf_push(&b, 0x41); wasm_buf_sleb32(&b, 8);          /* i32.const 8 */
            wasm_buf_push(&b, 0x28); wasm_buf_uleb32(&b, 2); wasm_buf_uleb32(&b, 0); /* i32.load */
            wasm_buf_push(&b, 0x04); wasm_buf_push(&b, 0x7e);         /* if (i64) */
            wasm_buf_push(&b, 0x41); wasm_buf_sleb32(&b, 0);          /*   i32.const 0 */
            wasm_buf_push(&b, 0x29); wasm_buf_uleb32(&b, 3); wasm_buf_uleb32(&b, 0); /* i64.load */
            wasm_buf_push(&b, 0x05);                                  /* else */
            wasm_buf_push(&b, 0x10); wasm_buf_uleb32(&b, WASM_FN_ENV_DOMAIN_HASH); /* call env.web_domain_hash */
            wasm_buf_push(&b, 0x0b);                                  /* end if */
            wasm_buf_push(&b, 0x0b);                                  /* end func */
            wasm_emit_func_body(&sec, 0, &b);
            wasm_buf_free(&b);
        }

        /* Body 1: fir_forge_id() -> i64 (2-step ARX/XOR obfuscated with Personal Forge key) */
        {
            WasmBuf b;
            wasm_buf_init(&b);
            c->cur_func_salt = wasm_splitmix64(c->forge_key ^ 0x464f524745494431ULL);
            c->const_seq = 0;
            wcomp_emit_i64_const(c, &b, c->forge_id, 1);
            wasm_buf_push(&b, 0x0b); /* end */
            wasm_emit_func_body(&sec, 0, &b);
            wasm_buf_free(&b);
        }

        /* Body 2: $fir_mem_get(idx: i64) -> i64
         * Clamps idx to [0, 8159], maps to linear memory byte offset 256 + idx * 8
         * (range [256 .. 65528], never touches 0..255 Forge/domain header or overflows 64 KiB).
         */
        {
            WasmBuf b;
            wasm_buf_init(&b);
            /* if (idx < 0) idx = 0 */
            wasm_buf_push(&b, 0x20); wasm_buf_uleb32(&b, 0);          /* local.get 0 */
            wasm_buf_push(&b, 0x42); wasm_buf_sleb64(&b, 0);          /* i64.const 0 */
            wasm_buf_push(&b, 0x53);                                  /* i64.lt_s */
            wasm_buf_push(&b, 0x04); wasm_buf_push(&b, 0x40);         /* if (void) */
            wasm_buf_push(&b, 0x42); wasm_buf_sleb64(&b, 0);          /*   i64.const 0 */
            wasm_buf_push(&b, 0x21); wasm_buf_uleb32(&b, 0);          /*   local.set 0 */
            wasm_buf_push(&b, 0x0b);                                  /* end */
            /* if (idx > 8159) idx = 8159 */
            wasm_buf_push(&b, 0x20); wasm_buf_uleb32(&b, 0);          /* local.get 0 */
            wasm_buf_push(&b, 0x42); wasm_buf_sleb64(&b, 8159);       /* i64.const 8159 */
            wasm_buf_push(&b, 0x55);                                  /* i64.gt_s */
            wasm_buf_push(&b, 0x04); wasm_buf_push(&b, 0x40);         /* if (void) */
            wasm_buf_push(&b, 0x42); wasm_buf_sleb64(&b, 8159);       /*   i64.const 8159 */
            wasm_buf_push(&b, 0x21); wasm_buf_uleb32(&b, 0);          /*   local.set 0 */
            wasm_buf_push(&b, 0x0b);                                  /* end */
            /* i64.load(256 + (i32.wrap_i64(idx) << 3)) */
            wasm_buf_push(&b, 0x41); wasm_buf_sleb32(&b, 256);        /* i32.const 256 */
            wasm_buf_push(&b, 0x20); wasm_buf_uleb32(&b, 0);          /* local.get 0 */
            wasm_buf_push(&b, 0xa7);                                  /* i32.wrap_i64 */
            wasm_buf_push(&b, 0x41); wasm_buf_sleb32(&b, 3);          /* i32.const 3 */
            wasm_buf_push(&b, 0x74);                                  /* i32.shl */
            wasm_buf_push(&b, 0x6a);                                  /* i32.add */
            wasm_buf_push(&b, 0x29); wasm_buf_uleb32(&b, 3); wasm_buf_uleb32(&b, 0); /* i64.load */
            wasm_buf_push(&b, 0x0b);                                  /* end func */
            wasm_emit_func_body(&sec, 0, &b);
            wasm_buf_free(&b);
        }

        /* Body 3: $fir_mem_set(idx: i64, val: i64) -> i64
         * Clamps idx to [0, 8159], stores val at byte offset 256 + idx * 8, returns val.
         */
        {
            WasmBuf b;
            wasm_buf_init(&b);
            /* if (idx < 0) idx = 0 */
            wasm_buf_push(&b, 0x20); wasm_buf_uleb32(&b, 0);          /* local.get 0 */
            wasm_buf_push(&b, 0x42); wasm_buf_sleb64(&b, 0);          /* i64.const 0 */
            wasm_buf_push(&b, 0x53);                                  /* i64.lt_s */
            wasm_buf_push(&b, 0x04); wasm_buf_push(&b, 0x40);         /* if (void) */
            wasm_buf_push(&b, 0x42); wasm_buf_sleb64(&b, 0);          /*   i64.const 0 */
            wasm_buf_push(&b, 0x21); wasm_buf_uleb32(&b, 0);          /*   local.set 0 */
            wasm_buf_push(&b, 0x0b);                                  /* end */
            /* if (idx > 8159) idx = 8159 */
            wasm_buf_push(&b, 0x20); wasm_buf_uleb32(&b, 0);          /* local.get 0 */
            wasm_buf_push(&b, 0x42); wasm_buf_sleb64(&b, 8159);       /* i64.const 8159 */
            wasm_buf_push(&b, 0x55);                                  /* i64.gt_s */
            wasm_buf_push(&b, 0x04); wasm_buf_push(&b, 0x40);         /* if (void) */
            wasm_buf_push(&b, 0x42); wasm_buf_sleb64(&b, 8159);       /*   i64.const 8159 */
            wasm_buf_push(&b, 0x21); wasm_buf_uleb32(&b, 0);          /*   local.set 0 */
            wasm_buf_push(&b, 0x0b);                                  /* end */
            /* i64.store(256 + (i32.wrap_i64(idx) << 3), val) */
            wasm_buf_push(&b, 0x41); wasm_buf_sleb32(&b, 256);        /* i32.const 256 */
            wasm_buf_push(&b, 0x20); wasm_buf_uleb32(&b, 0);          /* local.get 0 */
            wasm_buf_push(&b, 0xa7);                                  /* i32.wrap_i64 */
            wasm_buf_push(&b, 0x41); wasm_buf_sleb32(&b, 3);          /* i32.const 3 */
            wasm_buf_push(&b, 0x74);                                  /* i32.shl */
            wasm_buf_push(&b, 0x6a);                                  /* i32.add */
            wasm_buf_push(&b, 0x20); wasm_buf_uleb32(&b, 1);          /* local.get 1 (val) */
            wasm_buf_push(&b, 0x37); wasm_buf_uleb32(&b, 3); wasm_buf_uleb32(&b, 0); /* i64.store */
            wasm_buf_push(&b, 0x20); wasm_buf_uleb32(&b, 1);          /* return val */
            wasm_buf_push(&b, 0x0b);                                  /* end func */
            wasm_emit_func_body(&sec, 0, &b);
            wasm_buf_free(&b);
        }

        /* Body 4: $fir_protect_mix(x: i64) -> i64
         * Mixes x with runtime domain hash and Personal Forge key using SplitMix64 avalanche.
         * Silently diverges if domain hash is spoofed or stripped, with zero exceptions.
         */
        {
            WasmBuf b;
            wasm_buf_init(&b);
            c->cur_func_salt = wasm_splitmix64(c->forge_key ^ 0x50524f544d495831ULL);
            c->const_seq = 0;
            wasm_buf_push(&b, 0x20); wasm_buf_uleb32(&b, 0);          /* local.get 0 (x) */
            wasm_buf_push(&b, 0x10); wasm_buf_uleb32(&b, WASM_FN_GET_DOMAIN_HASH); /* domain_hash */
            wasm_buf_push(&b, 0x85);                                  /* i64.xor */
            wcomp_emit_i64_const(c, &b, c->forge_key, 1);             /* obfuscated forge_key */
            wasm_buf_push(&b, 0x85);                                  /* i64.xor */
            wcomp_emit_i64_const(c, &b, 0x9e3779b97f4a7c15ULL, 1);    /* golden ratio mult */
            wasm_buf_push(&b, 0x7e);                                  /* i64.mul */
            wasm_buf_push(&b, 0x22); wasm_buf_uleb32(&b, 0);          /* local.tee 0 */
            wasm_buf_push(&b, 0x20); wasm_buf_uleb32(&b, 0);          /* local.get 0 */
            wasm_buf_push(&b, 0x42); wasm_buf_sleb64(&b, 30);         /* i64.const 30 */
            wasm_buf_push(&b, 0x88);                                  /* i64.shr_u */
            wasm_buf_push(&b, 0x85);                                  /* i64.xor */
            wasm_buf_push(&b, 0x0b);                                  /* end func */
            wasm_emit_func_body(&sec, 0, &b);
            wasm_buf_free(&b);
        }

        /* Body 5: $fir_arr_get(idx: i64) -> i64
         * Masked 4096-element 64-bit array read at linear memory offset 4096 + (idx & 4095) * 8
         * (range [4096 .. 36856], strictly within 256..65536).
         */
        {
            WasmBuf b;
            wasm_buf_init(&b);
            wasm_buf_push(&b, 0x41); wasm_buf_sleb32(&b, 4096);       /* i32.const 4096 */
            wasm_buf_push(&b, 0x20); wasm_buf_uleb32(&b, 0);          /* local.get 0 (idx) */
            wasm_buf_push(&b, 0xa7);                                  /* i32.wrap_i64 */
            wasm_buf_push(&b, 0x41); wasm_buf_sleb32(&b, 4095);       /* i32.const 4095 */
            wasm_buf_push(&b, 0x71);                                  /* i32.and */
            wasm_buf_push(&b, 0x41); wasm_buf_sleb32(&b, 3);          /* i32.const 3 */
            wasm_buf_push(&b, 0x74);                                  /* i32.shl */
            wasm_buf_push(&b, 0x6a);                                  /* i32.add */
            wasm_buf_push(&b, 0x29); wasm_buf_uleb32(&b, 3); wasm_buf_uleb32(&b, 0); /* i64.load */
            wasm_buf_push(&b, 0x0b);                                  /* end func */
            wasm_emit_func_body(&sec, 0, &b);
            wasm_buf_free(&b);
        }

        /* Body 6: $fir_arr_set(idx: i64, val: i64) -> i64
         * Masked 4096-element 64-bit array write at linear memory offset 4096 + (idx & 4095) * 8,
         * returns val.
         */
        {
            WasmBuf b;
            wasm_buf_init(&b);
            wasm_buf_push(&b, 0x41); wasm_buf_sleb32(&b, 4096);       /* i32.const 4096 */
            wasm_buf_push(&b, 0x20); wasm_buf_uleb32(&b, 0);          /* local.get 0 (idx) */
            wasm_buf_push(&b, 0xa7);                                  /* i32.wrap_i64 */
            wasm_buf_push(&b, 0x41); wasm_buf_sleb32(&b, 4095);       /* i32.const 4095 */
            wasm_buf_push(&b, 0x71);                                  /* i32.and */
            wasm_buf_push(&b, 0x41); wasm_buf_sleb32(&b, 3);          /* i32.const 3 */
            wasm_buf_push(&b, 0x74);                                  /* i32.shl */
            wasm_buf_push(&b, 0x6a);                                  /* i32.add */
            wasm_buf_push(&b, 0x20); wasm_buf_uleb32(&b, 1);          /* local.get 1 (val) */
            wasm_buf_push(&b, 0x37); wasm_buf_uleb32(&b, 3); wasm_buf_uleb32(&b, 0); /* i64.store */
            wasm_buf_push(&b, 0x20); wasm_buf_uleb32(&b, 1);          /* return val */
            wasm_buf_push(&b, 0x0b);                                  /* end func */
            wasm_emit_func_body(&sec, 0, &b);
            wasm_buf_free(&b);
        }

        /* Body 7: $fir_slot_add(slot: i64, delta: i64) -> i64
         * Atomic-style read-modify-write on state slot 256 + (slot & 255) * 8, returns new value.
         */
        {
            WasmBuf b;
            wasm_buf_init(&b);
            /* addr for store */
            wasm_buf_push(&b, 0x41); wasm_buf_sleb32(&b, 256);        /* i32.const 256 */
            wasm_buf_push(&b, 0x20); wasm_buf_uleb32(&b, 0);          /* local.get 0 (slot) */
            wasm_buf_push(&b, 0xa7);                                  /* i32.wrap_i64 */
            wasm_buf_push(&b, 0x41); wasm_buf_sleb32(&b, 255);        /* i32.const 255 */
            wasm_buf_push(&b, 0x71);                                  /* i32.and */
            wasm_buf_push(&b, 0x41); wasm_buf_sleb32(&b, 3);          /* i32.const 3 */
            wasm_buf_push(&b, 0x74);                                  /* i32.shl */
            wasm_buf_push(&b, 0x6a);                                  /* i32.add */
            /* addr for load */
            wasm_buf_push(&b, 0x41); wasm_buf_sleb32(&b, 256);        /* i32.const 256 */
            wasm_buf_push(&b, 0x20); wasm_buf_uleb32(&b, 0);          /* local.get 0 (slot) */
            wasm_buf_push(&b, 0xa7);                                  /* i32.wrap_i64 */
            wasm_buf_push(&b, 0x41); wasm_buf_sleb32(&b, 255);        /* i32.const 255 */
            wasm_buf_push(&b, 0x71);                                  /* i32.and */
            wasm_buf_push(&b, 0x41); wasm_buf_sleb32(&b, 3);          /* i32.const 3 */
            wasm_buf_push(&b, 0x74);                                  /* i32.shl */
            wasm_buf_push(&b, 0x6a);                                  /* i32.add */
            wasm_buf_push(&b, 0x29); wasm_buf_uleb32(&b, 3); wasm_buf_uleb32(&b, 0); /* i64.load */
            wasm_buf_push(&b, 0x20); wasm_buf_uleb32(&b, 1);          /* local.get 1 (delta) */
            wasm_buf_push(&b, 0x7c);                                  /* i64.add */
            wasm_buf_push(&b, 0x22); wasm_buf_uleb32(&b, 1);          /* local.tee 1 (new_val) */
            wasm_buf_push(&b, 0x37); wasm_buf_uleb32(&b, 3); wasm_buf_uleb32(&b, 0); /* i64.store */
            wasm_buf_push(&b, 0x20); wasm_buf_uleb32(&b, 1);          /* return new_val */
            wasm_buf_push(&b, 0x0b);                                  /* end func */
            wasm_emit_func_body(&sec, 0, &b);
            wasm_buf_free(&b);
        }

        /* Bodies 8..: User functions */
        for (uint32_t i = 0; i < c->num_funcs; i++) {
            wasm_emit_func_body(&sec, c->funcs[i].extra_locals, &c->funcs[i].code);
        }

        /* Optional live 4-slot + 128-bit Tardos 10-byte padded SLEB128 watermark wrapper around main() */
        if (emit_wm) {
            uint8_t rbuf[FIR_WASM_WM_SLOTS * 16u];
            uint8_t tbuf[FIR_TARDOS_BITS * 24u];
            if (fir_2fa_urandom(rbuf, sizeof(rbuf)) != 0 ||
                fir_2fa_urandom(tbuf, sizeof(tbuf)) != 0) {
                fir_2fa_memzero(rbuf, sizeof(rbuf));
                fir_2fa_memzero(tbuf, sizeof(tbuf));
                wm_rng_err = 1;
            } else {
                for (uint32_t wi = 0u; wi < FIR_WASM_WM_SLOTS; wi++) {
                    wm_orig_val[wi] = fir_x25519_load_le64(rbuf + (size_t)wi * 16u);
                    wm_slot_pad[wi] = fir_x25519_load_le64(rbuf + (size_t)wi * 16u + 8u);
                }
                for (uint32_t ti = 0u; ti < FIR_TARDOS_BITS; ti++) {
                    tardos_orig_val[ti] = fir_x25519_load_le64(tbuf + (size_t)ti * 24u + 0u);
                    uint64_t u0 = fir_x25519_load_le64(tbuf + (size_t)ti * 24u + 8u);
                    uint64_t u1 = fir_x25519_load_le64(tbuf + (size_t)ti * 24u + 16u);
                    if (u0 == 0ULL) u0 = 0x9E3779B97F4A7C15ULL ^ (uint64_t)(ti + 1u);
                    if (u1 == 0ULL || u1 == u0) u1 = u0 ^ 0xBF58476D1CE4E5B9ULL;
                    if (u1 == 0ULL) u1 = 0x517CC1B727220A95ULL;
                    tardos_u0_val[ti] = u0;
                    tardos_u1_val[ti] = u1;
                }
                fir_2fa_memzero(rbuf, sizeof(rbuf));
                fir_2fa_memzero(tbuf, sizeof(tbuf));

                WasmBuf b;
                wasm_buf_init(&b);
                for (uint32_t p = 0u; p < main_arity; p++) {
                    wasm_buf_push(&b, 0x20); wasm_buf_uleb32(&b, p); /* local.get p */
                }
                wasm_buf_push(&b, 0x10); wasm_buf_uleb32(&b, real_main_func_idx); /* call real main */

                c->cur_func_salt = wasm_splitmix64(c->forge_key ^ 0x574D534C4F545335ULL);
                c->const_seq = 0u;
                for (uint32_t wi = 0u; wi < FIR_WASM_WM_SLOTS; wi++) {
                    uint8_t s10[10];
                    wm_init_u[wi] = wm_slot_pad[wi];
                    wm_init_v[wi] = wm_orig_val[wi] ^ wm_init_u[wi];

                    wasm_buf_push(&b, 0x42); /* i64.const u_i (10B padded SLEB128) */
                    rel_u_off[wi] = b.len;
                    fir_wasm_encode_sleb64_10(wm_init_u[wi], s10);
                    wasm_buf_append(&b, s10, 10u);

                    wasm_buf_push(&b, 0x42); /* i64.const v_i (10B padded SLEB128) */
                    rel_v_off[wi] = b.len;
                    fir_wasm_encode_sleb64_10(wm_init_v[wi], s10);
                    wasm_buf_append(&b, s10, 10u);

                    wasm_buf_push(&b, 0x85); /* i64.xor => u_i ^ v_i */
                    wcomp_emit_i64_const(c, &b, wm_orig_val[wi], 1); /* obfuscated orig_val[i] */
                    wasm_buf_push(&b, 0x85); /* i64.xor => 0 iff intact */
                    if (wi > 0u) {
                        wasm_buf_push(&b, 0x84); /* i64.or */
                    }
                }
                /* 128 live Tardos collusion-resistant split pairs folded into main() taint */
                for (uint32_t ti = 0u; ti < FIR_TARDOS_BITS; ti++) {
                    uint8_t s10[10];
                    uint64_t u_init = tardos_u0_val[ti];
                    uint64_t v_init = tardos_orig_val[ti] ^ u_init;

                    wasm_buf_push(&b, 0x42); /* i64.const u_j (10B padded SLEB128) */
                    rel_tardos_u_off[ti] = b.len;
                    fir_wasm_encode_sleb64_10(u_init, s10);
                    wasm_buf_append(&b, s10, 10u);

                    wasm_buf_push(&b, 0x42); /* i64.const v_j (10B padded SLEB128) */
                    rel_tardos_v_off[ti] = b.len;
                    fir_wasm_encode_sleb64_10(v_init, s10);
                    wasm_buf_append(&b, s10, 10u);

                    wasm_buf_push(&b, 0x85); /* i64.xor => u_j ^ v_j */
                    wcomp_emit_i64_const(c, &b, tardos_orig_val[ti], 1); /* obfuscated orig_j */
                    wasm_buf_push(&b, 0x85); /* i64.xor => 0 iff intact */
                    wasm_buf_push(&b, 0x84); /* i64.or => fold into taint */
                }
                wasm_buf_push(&b, 0x85); /* i64.xor: result ^ taint (0 when intact) */
                wasm_buf_push(&b, 0x0b); /* end func */

                if (b.oom) {
                    sec.oom = 1;
                } else {
                    wasm_buf_uleb32(&sec, (uint32_t)(1u + b.len));
                    wasm_buf_push(&sec, 0x00); /* 0 extra locals */
                    wm_body_off_in_sec = sec.len;
                    wasm_buf_append(&sec, b.data, b.len);
                }
                wasm_buf_free(&b);
            }
        }

        /* fir_entry(i64 domain_hash) -> i64
         * Stores domain_hash into linear memory slot 0, sets flag at slot 8, invokes main().
         */
        {
            WasmBuf b;
            wasm_buf_init(&b);
            wasm_buf_push(&b, 0x41); wasm_buf_sleb32(&b, 0);          /* i32.const 0 */
            wasm_buf_push(&b, 0x20); wasm_buf_uleb32(&b, 0);          /* local.get 0 */
            wasm_buf_push(&b, 0x37); wasm_buf_uleb32(&b, 3); wasm_buf_uleb32(&b, 0); /* i64.store */
            wasm_buf_push(&b, 0x41); wasm_buf_sleb32(&b, 8);          /* i32.const 8 */
            wasm_buf_push(&b, 0x41); wasm_buf_sleb32(&b, 1);          /* i32.const 1 */
            wasm_buf_push(&b, 0x36); wasm_buf_uleb32(&b, 2); wasm_buf_uleb32(&b, 0); /* i32.store */
            wasm_buf_push(&b, 0x10); wasm_buf_uleb32(&b, main_func_idx); /* call main */
            wasm_buf_push(&b, 0x0b);                                  /* end */
            wasm_emit_func_body(&sec, 0, &b);
            wasm_buf_free(&b);
        }

        size_t code_payload_off = out_wasm->len + 1u + wasm_uleb32_len((uint32_t)sec.len);
        wasm_emit_section(out_wasm, 10, &sec);
        wasm_buf_free(&sec);

        if (wm_rng_err) {
            for (uint32_t i = 0; i < c->num_funcs; i++) wasm_buf_free(&c->funcs[i].code);
            fir_2fa_memzero(c, sizeof(*c));
            free(c);
            snprintf(err_out, err_cap, "failed to generate WASM watermark slots from /dev/urandom");
            wasm_buf_free(out_wasm);
            return -1;
        }
        if (emit_wm && !out_wasm->oom) {
            wm_out->valid = 1u;
            wm_out->slot_count = FIR_WASM_WM_SLOTS;
            int slot_ok = 1;
            for (uint32_t wi = 0u; wi < FIR_WASM_WM_SLOTS; wi++) {
                size_t abs_u = code_payload_off + wm_body_off_in_sec + rel_u_off[wi];
                size_t abs_v = code_payload_off + wm_body_off_in_sec + rel_v_off[wi];
                uint64_t chk_u = 0ULL, chk_v = 0ULL;
                if (abs_u + 10u > out_wasm->len || abs_v + 10u > out_wasm->len ||
                    abs_u > 0xFFFFFFFFu || abs_v > 0xFFFFFFFFu ||
                    fir_wasm_decode_sleb64_10(out_wasm->data + abs_u, &chk_u) != 0 ||
                    fir_wasm_decode_sleb64_10(out_wasm->data + abs_v, &chk_v) != 0 ||
                    chk_u != wm_init_u[wi] || chk_v != wm_init_v[wi] ||
                    (chk_u ^ chk_v) != wm_orig_val[wi]) {
                    slot_ok = 0;
                    break;
                }
                wm_out->u_off[wi] = (uint32_t)abs_u;
                wm_out->v_off[wi] = (uint32_t)abs_v;
                wm_out->orig_val[wi] = wm_orig_val[wi];
                wm_out->slot_pad[wi] = wm_slot_pad[wi];
            }
            if (slot_ok) {
                wm_out->tardos_count = FIR_TARDOS_BITS;
                for (uint32_t ti = 0u; ti < FIR_TARDOS_BITS; ti++) {
                    size_t abs_u = code_payload_off + wm_body_off_in_sec + rel_tardos_u_off[ti];
                    size_t abs_v = code_payload_off + wm_body_off_in_sec + rel_tardos_v_off[ti];
                    uint64_t chk_u = 0ULL, chk_v = 0ULL;
                    if (abs_u + 10u > out_wasm->len || abs_v + 10u > out_wasm->len ||
                        abs_u > 0xFFFFFFFFu || abs_v > 0xFFFFFFFFu ||
                        fir_wasm_decode_sleb64_10(out_wasm->data + abs_u, &chk_u) != 0 ||
                        fir_wasm_decode_sleb64_10(out_wasm->data + abs_v, &chk_v) != 0 ||
                        chk_u != tardos_u0_val[ti] ||
                        chk_v != (tardos_orig_val[ti] ^ tardos_u0_val[ti]) ||
                        (chk_u ^ chk_v) != tardos_orig_val[ti] ||
                        tardos_u0_val[ti] == 0ULL || tardos_u1_val[ti] == 0ULL ||
                        tardos_u0_val[ti] == tardos_u1_val[ti]) {
                        slot_ok = 0;
                        break;
                    }
                    wm_out->tardos_u_off[ti] = (uint32_t)abs_u;
                    wm_out->tardos_v_off[ti] = (uint32_t)abs_v;
                    wm_out->tardos_u0[ti] = tardos_u0_val[ti];
                    wm_out->tardos_u1[ti] = tardos_u1_val[ti];
                    wm_out->tardos_orig[ti] = tardos_orig_val[ti];
                }
            }
            fir_2fa_memzero(wm_orig_val, sizeof(wm_orig_val));
            fir_2fa_memzero(wm_slot_pad, sizeof(wm_slot_pad));
            fir_2fa_memzero(wm_init_u, sizeof(wm_init_u));
            fir_2fa_memzero(wm_init_v, sizeof(wm_init_v));
            fir_2fa_memzero(tardos_orig_val, sizeof(tardos_orig_val));
            fir_2fa_memzero(tardos_u0_val, sizeof(tardos_u0_val));
            fir_2fa_memzero(tardos_u1_val, sizeof(tardos_u1_val));
            if (!slot_ok) {
                fir_2fa_memzero(wm_out, sizeof(*wm_out));
                for (uint32_t i = 0; i < c->num_funcs; i++) wasm_buf_free(&c->funcs[i].code);
                fir_2fa_memzero(c, sizeof(*c));
                free(c);
                snprintf(err_out, err_cap, "internal error: WASM watermark slot offset verification failed");
                wasm_buf_free(out_wasm);
                return -1;
            }
        }
    }

    /* Section 11: Data (FIRF1 Personal Forge header at offset 16) */
    {
        WasmBuf sec;
        wasm_buf_init(&sec);
        wasm_buf_uleb32(&sec, 1u);         /* 1 data segment */
        wasm_buf_uleb32(&sec, 0);          /* memory index 0 (active) */
        wasm_buf_push(&sec, 0x41);         /* i32.const 16 */
        wasm_buf_sleb32(&sec, 16);
        wasm_buf_push(&sec, 0x0b);         /* end init expr */

        uint8_t meta[32];
        memset(meta, 0, sizeof(meta));
        memcpy(meta, "FIRF1WSM", 8);
        uint64_t fid = c->forge_id;
        uint64_t fchk = wasm_splitmix64(c->forge_key ^ c->forge_id ^ 0x5741534d46495231ULL);
        for (int k = 0; k < 8; k++) {
            meta[8 + k] = (uint8_t)((fid >> (k * 8)) & 0xffu);
            meta[16 + k] = (uint8_t)((fchk >> (k * 8)) & 0xffu);
        }
#if FIR_VARIANT_ACTIVE
        {
            char _m1[4], _m2[4];
            fir_var_magic_fwm(_m1);
            fir_var_magic_fir(_m2);
            memcpy(meta + 24, _m1, 4u);
            memcpy(meta + 28, _m2, 4u);
        }
#else
        memcpy(meta + 24, "JUDECCA1", 8);
#endif

        wasm_buf_uleb32(&sec, (uint32_t)sizeof(meta));
        wasm_buf_append(&sec, meta, sizeof(meta));

        wasm_emit_section(out_wasm, 11, &sec);
        wasm_buf_free(&sec);
    }

    for (uint32_t i = 0; i < c->num_funcs; i++) wasm_buf_free(&c->funcs[i].code);
    fir_2fa_memzero(c, sizeof(*c));
    free(c);
    if (out_wasm->oom) {
        snprintf(err_out, err_cap, "out of memory while emitting wasm binary");
        wasm_buf_free(out_wasm);
        return -1;
    }
    return 0;
}

/*
 * Decoy-only W3C WebAssembly 1.0 module for --fir-shield app.wasm.
 * Contains ZERO bytes of the user's source, functions, strings, globals, or keys.
 * Exports only: memory, decoy_render() -> i64, fir_decoy_frame(i64, i64) -> i64,
 * and dummy fir_shield_exec(i64, i64, i64) -> i64 (always renders decoy and returns 0).
 */
static int wasm_emit_decoy_module(WasmBuf *out_wasm) {
    static const uint8_t WASM_HDR[8] = { 0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00 };
    wasm_buf_append(out_wasm, WASM_HDR, 8);

    /* Section 1: Type */
    {
        WasmBuf sec;
        wasm_buf_init(&sec);
        wasm_buf_uleb32(&sec, 6);

        /* Type 0: (i32) -> ()  [env.web_clear] */
        wasm_buf_push(&sec, 0x60);
        wasm_buf_uleb32(&sec, 1); wasm_buf_push(&sec, 0x7f);
        wasm_buf_uleb32(&sec, 0);

        /* Type 1: (i32, i32, i32, i32, i32) -> ()  [env.web_rect] */
        wasm_buf_push(&sec, 0x60);
        wasm_buf_uleb32(&sec, 5);
        for (int k = 0; k < 5; k++) wasm_buf_push(&sec, 0x7f);
        wasm_buf_uleb32(&sec, 0);

        /* Type 2: (i32, i32, i64, i32) -> ()  [env.web_text] */
        wasm_buf_push(&sec, 0x60);
        wasm_buf_uleb32(&sec, 4);
        wasm_buf_push(&sec, 0x7f);
        wasm_buf_push(&sec, 0x7f);
        wasm_buf_push(&sec, 0x7e);
        wasm_buf_push(&sec, 0x7f);
        wasm_buf_uleb32(&sec, 0);

        /* Type 3: () -> (i64)  [decoy_render] */
        wasm_buf_push(&sec, 0x60);
        wasm_buf_uleb32(&sec, 0);
        wasm_buf_uleb32(&sec, 1); wasm_buf_push(&sec, 0x7e);

        /* Type 4: (i64, i64) -> (i64)  [fir_decoy_frame] */
        wasm_buf_push(&sec, 0x60);
        wasm_buf_uleb32(&sec, 2); wasm_buf_push(&sec, 0x7e); wasm_buf_push(&sec, 0x7e);
        wasm_buf_uleb32(&sec, 1); wasm_buf_push(&sec, 0x7e);

        /* Type 5: (i64, i64, i64) -> (i64)  [fir_shield_exec] */
        wasm_buf_push(&sec, 0x60);
        wasm_buf_uleb32(&sec, 3);
        wasm_buf_push(&sec, 0x7e); wasm_buf_push(&sec, 0x7e); wasm_buf_push(&sec, 0x7e);
        wasm_buf_uleb32(&sec, 1); wasm_buf_push(&sec, 0x7e);

        wasm_emit_section(out_wasm, 1, &sec);
        wasm_buf_free(&sec);
    }

    /* Section 2: Import (3 minimal neutral canvas hooks from "env") */
    {
        WasmBuf sec;
        wasm_buf_init(&sec);
        wasm_buf_uleb32(&sec, 3);

        wasm_buf_str(&sec, "env"); wasm_buf_str(&sec, "web_clear");
        wasm_buf_push(&sec, 0x00); wasm_buf_uleb32(&sec, 0);

        wasm_buf_str(&sec, "env"); wasm_buf_str(&sec, "web_rect");
        wasm_buf_push(&sec, 0x00); wasm_buf_uleb32(&sec, 1);

        wasm_buf_str(&sec, "env"); wasm_buf_str(&sec, "web_text");
        wasm_buf_push(&sec, 0x00); wasm_buf_uleb32(&sec, 2);

        wasm_emit_section(out_wasm, 2, &sec);
        wasm_buf_free(&sec);
    }

    /* Section 3: Function (3 decoy functions: idx 3, 4, 5) */
    {
        WasmBuf sec;
        wasm_buf_init(&sec);
        wasm_buf_uleb32(&sec, 3);
        wasm_buf_uleb32(&sec, 3); /* decoy_render */
        wasm_buf_uleb32(&sec, 4); /* fir_decoy_frame */
        wasm_buf_uleb32(&sec, 5); /* fir_shield_exec */
        wasm_emit_section(out_wasm, 3, &sec);
        wasm_buf_free(&sec);
    }

    /* Section 5: Memory (1 page = 64 KiB) */
    {
        WasmBuf sec;
        wasm_buf_init(&sec);
        wasm_buf_uleb32(&sec, 1);
        wasm_buf_push(&sec, 0x00);
        wasm_buf_uleb32(&sec, 1);
        wasm_emit_section(out_wasm, 5, &sec);
        wasm_buf_free(&sec);
    }

    /* Section 7: Export (decoy-only exports; zero user exports) */
    {
        WasmBuf sec;
        wasm_buf_init(&sec);
        wasm_buf_uleb32(&sec, 4);

        wasm_buf_str(&sec, "memory");
        wasm_buf_push(&sec, 0x02); wasm_buf_uleb32(&sec, 0);

        wasm_buf_str(&sec, "decoy_render");
        wasm_buf_push(&sec, 0x00); wasm_buf_uleb32(&sec, 3);

        wasm_buf_str(&sec, "fir_decoy_frame");
        wasm_buf_push(&sec, 0x00); wasm_buf_uleb32(&sec, 4);

        wasm_buf_str(&sec, "fir_shield_exec");
        wasm_buf_push(&sec, 0x00); wasm_buf_uleb32(&sec, 5);

        wasm_emit_section(out_wasm, 7, &sec);
        wasm_buf_free(&sec);
    }

    /* Section 10: Code */
    {
        WasmBuf sec;
        wasm_buf_init(&sec);
        wasm_buf_uleb32(&sec, 3);

        /* Body 0: decoy_render() -> i64 (draws neutral 4040 placeholder canvas) */
        {
            WasmBuf b;
            wasm_buf_init(&b);
            wasm_buf_push(&b, 0x41); wasm_buf_sleb32(&b, 0x08090c);
            wasm_buf_push(&b, 0x10); wasm_buf_uleb32(&b, 0); /* env.web_clear */
            wasm_buf_push(&b, 0x41); wasm_buf_sleb32(&b, 240);
            wasm_buf_push(&b, 0x41); wasm_buf_sleb32(&b, 190);
            wasm_buf_push(&b, 0x41); wasm_buf_sleb32(&b, 320);
            wasm_buf_push(&b, 0x41); wasm_buf_sleb32(&b, 120);
            wasm_buf_push(&b, 0x41); wasm_buf_sleb32(&b, 0x11151d);
            wasm_buf_push(&b, 0x10); wasm_buf_uleb32(&b, 1); /* env.web_rect */
            wasm_buf_push(&b, 0x41); wasm_buf_sleb32(&b, 380);
            wasm_buf_push(&b, 0x41); wasm_buf_sleb32(&b, 242);
            wasm_buf_push(&b, 0x42); wasm_buf_sleb64(&b, 4040);
            wasm_buf_push(&b, 0x41); wasm_buf_sleb32(&b, 0x3a4252);
            wasm_buf_push(&b, 0x10); wasm_buf_uleb32(&b, 2); /* env.web_text */
            wasm_buf_push(&b, 0x42); wasm_buf_sleb64(&b, 4040);
            wasm_buf_push(&b, 0x0b);
            wasm_emit_func_body(&sec, 0, &b);
            wasm_buf_free(&b);
        }

        /* Body 1: fir_decoy_frame(tick: i64, domain_hash: i64) -> i64 */
        {
            WasmBuf b;
            wasm_buf_init(&b);
            wasm_buf_push(&b, 0x10); wasm_buf_uleb32(&b, 3); /* call decoy_render */
            wasm_buf_push(&b, 0x0b);
            wasm_emit_func_body(&sec, 0, &b);
            wasm_buf_free(&b);
        }

        /* Body 2: fir_shield_exec(a: i64, b: i64, c: i64) -> i64 (always decoy 0) */
        {
            WasmBuf b;
            wasm_buf_init(&b);
            wasm_buf_push(&b, 0x10); wasm_buf_uleb32(&b, 3); /* call decoy_render */
            wasm_buf_push(&b, 0x1a);                          /* drop */
            wasm_buf_push(&b, 0x42); wasm_buf_sleb64(&b, 0);  /* i64.const 0 */
            wasm_buf_push(&b, 0x0b);
            wasm_emit_func_body(&sec, 0, &b);
            wasm_buf_free(&b);
        }

        wasm_emit_section(out_wasm, 10, &sec);
        wasm_buf_free(&sec);
    }

    return out_wasm->oom ? -1 : 0;
}

/*
 * Parse strict 64-hex string into 32 bytes (used for optional --enclave-sign-key-hex).
 */
static int wasm_parse_hex32_strict(const char *hex, uint8_t out[32]) {
    if (!hex || strlen(hex) != 64u) return -1;
    for (int i = 0; i < 32; i++) {
        int hi = wasm_hex_nibble(hex[i * 2]);
        int lo = wasm_hex_nibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) {
            fir_2fa_memzero(out, 32u);
            return -1;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static void wasm_derive_enclave_sign_key(const uint8_t master_key[32], uint8_t out[32]) {
    static const uint8_t label[24] = {
        'J','U','D','E','C','C','A','-','E','N','C','L','A','V','E','-','S','I','G','N','-','V','3',0
    };
    fir_2fa_hmac_sha256(master_key, 32u, label, sizeof(label), out);
}

/*
 * Write signed server-side V4 streaming bundle (.firwasm, magic "FWM4"):
 *   bin_id   = SHA-256(real_wasm || 16B random salt)
 *   K_bin    = HMAC-SHA256(master_key, "JUDECCA-WASM-BIN-V3\0" (20B) || bin_id[32])
 *   sign_key = explicit --enclave-sign-key-hex / FIRL_ENCLAVE_KEY_HEX, or
 *              HMAC-SHA256(master_key, "JUDECCA-ENCLAVE-SIGN-V3\0" (24B))
 *   bundle   = fir_stream_write_bundle(bundle_path, "FWM4", bin_id, K_bin, sign_key, real_wasm, real_len)
 * Static K_bin and static payload ciphertext are NEVER delivered to the browser.
 */
static int wasm_write_stream_bundle_v5(const WasmBuf *real_wasm, const FirWasmWmMeta *wm_meta,
                                       const char *key_hex,
                                       const char *enclave_sign_key_hex,
                                       const char *bundle_path,
                                       uint8_t out_bin_id[32],
                                       char *err_out, size_t err_cap) {
    if (!real_wasm || !real_wasm->data || real_wasm->len < 8u || !bundle_path || !bundle_path[0]) {
        snprintf(err_out, err_cap, "invalid real wasm buffer or bundle path");
        return -1;
    }
    if (real_wasm->len > 0xFFFFFFFFu) {
        snprintf(err_out, err_cap, "wasm payload exceeds 4 GiB limit");
        return -1;
    }

    const char *eff_key_hex = (key_hex && key_hex[0] != '\0') ? key_hex : getenv("FIRL_KEY_HEX");
    if (!eff_key_hex || eff_key_hex[0] == '\0') {
        snprintf(err_out, err_cap, "--fir-shield requires --fir-key-hex <32-or-64-hex> or FIRL_KEY_HEX");
        return -1;
    }

    uint8_t master_key[32];
    uint8_t sign_key[32];
    uint8_t salt[16];
    uint8_t bin_id[32];
    uint8_t k_bin[32];
    memset(master_key, 0, sizeof(master_key));
    memset(sign_key, 0, sizeof(sign_key));
    memset(salt, 0, sizeof(salt));
    memset(bin_id, 0, sizeof(bin_id));
    memset(k_bin, 0, sizeof(k_bin));

    if (wasm_parse_master_key_256(eff_key_hex, master_key) != 0) {
        fir_2fa_memzero(master_key, sizeof(master_key));
        snprintf(err_out, err_cap, "invalid --fir-key-hex / FIRL_KEY_HEX (expected 32 or 64 hex characters)");
        return -1;
    }

    if (enclave_sign_key_hex && enclave_sign_key_hex[0] != '\0') {
        if (wasm_parse_hex32_strict(enclave_sign_key_hex, sign_key) != 0) {
            fir_2fa_memzero(master_key, sizeof(master_key));
            fir_2fa_memzero(sign_key, sizeof(sign_key));
            snprintf(err_out, err_cap, "invalid --enclave-sign-key-hex (expected 64 hex characters)");
            return -1;
        }
    } else {
        const char *env_esk = getenv("FIRL_ENCLAVE_KEY_HEX");
        if (env_esk && env_esk[0] != '\0') {
            if (wasm_parse_hex32_strict(env_esk, sign_key) != 0) {
                fir_2fa_memzero(master_key, sizeof(master_key));
                fir_2fa_memzero(sign_key, sizeof(sign_key));
                snprintf(err_out, err_cap, "invalid FIRL_ENCLAVE_KEY_HEX (expected 64 hex characters)");
                return -1;
            }
        } else {
            wasm_derive_enclave_sign_key(master_key, sign_key);
        }
    }

    if (fir_2fa_urandom(salt, sizeof(salt)) != 0) {
        fir_2fa_memzero(master_key, sizeof(master_key));
        fir_2fa_memzero(sign_key, sizeof(sign_key));
        fir_2fa_memzero(salt, sizeof(salt));
        snprintf(err_out, err_cap, "failed to read random bytes from /dev/urandom");
        return -1;
    }

    {
        fir_2fa_sha256_ctx sctx;
        fir_2fa_sha256_init(&sctx);
        fir_2fa_sha256_update(&sctx, real_wasm->data, real_wasm->len);
        fir_2fa_sha256_update(&sctx, salt, sizeof(salt));
        fir_2fa_sha256_final(&sctx, bin_id);
        fir_2fa_memzero(&sctx, sizeof(sctx));
        fir_2fa_memzero(salt, sizeof(salt));
    }

    {
        static const uint8_t BIN_DOM[20] = "JUDECCA-WASM-BIN-V3";
        uint8_t kmsg[52];
        memcpy(kmsg, BIN_DOM, 20u);
        memcpy(kmsg + 20u, bin_id, 32u);
        fir_2fa_hmac_sha256(master_key, 32u, kmsg, sizeof(kmsg), k_bin);
        fir_2fa_memzero(kmsg, sizeof(kmsg));
        fir_2fa_memzero(master_key, sizeof(master_key));
    }

    uint8_t wmeta_buf[FIR_WM_WASM_META_MAX_SIZE];
    size_t wmeta_len = 0u;
    memset(wmeta_buf, 0, sizeof(wmeta_buf));
    if (wm_meta && wm_meta->valid) {
        wmeta_len = fir_wm_encode_wasm_meta(wm_meta, wmeta_buf, sizeof(wmeta_buf));
        if (wmeta_len == 0u) {
            fir_2fa_memzero(k_bin, sizeof(k_bin));
            fir_2fa_memzero(sign_key, sizeof(sign_key));
            snprintf(err_out, err_cap, "failed to encode WASM watermark metadata");
            return -1;
        }
    }

    char _fwm_magic[4]; fir_var_magic_fwm(_fwm_magic);
    int wrc = fir_stream_write_bundle_ex(bundle_path, _fwm_magic, bin_id, k_bin, sign_key,
                                         real_wasm->data, real_wasm->len,
                                         wmeta_len > 0u ? wmeta_buf : NULL, wmeta_len);
    fir_2fa_memzero(wmeta_buf, sizeof(wmeta_buf));
    fir_2fa_memzero(k_bin, sizeof(k_bin));
    fir_2fa_memzero(sign_key, sizeof(sign_key));
    if (wrc != 0) {
        snprintf(err_out, err_cap, "failed to write signed server bundle '%s'", bundle_path);
        return -1;
    }
    (void)chmod(bundle_path, 0600);

    if (out_bin_id) {
        memcpy(out_bin_id, bin_id, 32u);
    }
    return 0;
}

/* --------------------------------------------------------------------------
 * File & --web-out <dir> bundle helpers
 * -------------------------------------------------------------------------- */

static int wasm_mkdir_p(const char *path) {
    char tmp[4096];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(tmp)) return -1;
    memcpy(tmp, path, len + 1);
    while (len > 1 && tmp[len - 1] == '/') tmp[--len] = '\0';
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
            *p = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
    return 0;
}

static int wasm_write_bytes(const char *path, const void *data, size_t len) {
    FILE *f = fopen(path, "wb");
    if (!f) {
        fprintf(stderr, "wasm: failed to open '%s' for writing: %s\n", path, strerror(errno));
        return -1;
    }
    if (len > 0 && fwrite(data, 1, len, f) != len) {
        fprintf(stderr, "wasm: failed to write '%s'\n", path);
        fclose(f);
        return -1;
    }
    fclose(f);
    return 0;
}

static int wasm_validate_lease_url(const char *url) {
    if (!url) return -1;
    size_t prefix_len = 0;
    if (strncmp(url, "http://", 7) == 0) prefix_len = 7;
    else if (strncmp(url, "https://", 8) == 0) prefix_len = 8;
    else return -1;
    size_t len = strlen(url);
    if (len <= prefix_len || len > 2048) return -1;
    for (size_t i = 0; i < len; i++) {
        unsigned char ch = (unsigned char)url[i];
        if (ch <= 0x20 || ch >= 0x7f) return -1;
        if (ch == '\'' || ch == '"' || ch == '\\' || ch == '<' || ch == '>') return -1;
    }
    return 0;
}

static int wasm_write_lease_proxy_py(const char *dir) {
    static const char LEASE_PROXY_PY[] =
        "#!/usr/bin/env python3\n"
        "\"\"\"Example authenticated backend endpoint for /api/lease-proof and /api/rpc-proof.\n"
        "Requires FIRL_PROOF_SECRET (64 hex chars) and either:\n"
        "  - SESSION_TOKENS (';' or newline separated '<token>@<64-hex-bin_id>[:lease|:rpc]' or\n"
        "    '<user>:<token>@<bin_id1>,<bin_id2>[:lease|:rpc]', each token >= 16 chars), or\n"
        "  - SESSION_TOKEN (>= 16 chars) together with ALLOWED_BIN_IDS (comma-separated 64-hex bin_ids).\n"
        "Optional: ALLOWED_ORIGIN (default http://127.0.0.1:8000; Origin header is mandatory), PORT (default 19460).\n"
        "Never embed FIRL_PROOF_SECRET in browser-delivered JavaScript.\n"
        "Do not serve this file from your public webroot; move it to your backend.\n"
        "\"\"\"\n"
        "from collections import defaultdict\n"
        "import hashlib, hmac, json, os, socket, struct, sys, threading, time\n"
        "from http.cookies import SimpleCookie\n"
        "from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer\n"
        "\n"
        "HEX_CHARS = set('0123456789abcdefABCDEF')\n"
        "ALL_SCOPES = frozenset(('lease', 'rpc'))\n"
        "\n"
        "def _parse_bin_ids(raw, label):\n"
        "    parts = [p.strip() for p in raw.split(',')]\n"
        "    if not parts or any(len(p) != 64 or not all(c in HEX_CHARS for c in p) for p in parts):\n"
        "        print(f'error: {label} must be comma-separated 64-hex bin_ids', file=sys.stderr)\n"
        "        sys.exit(2)\n"
        "    return frozenset(p.lower() for p in parts)\n"
        "\n"
        "def _load_config():\n"
        "    raw_secret = os.environ.get('FIRL_PROOF_SECRET', '').strip()\n"
        "    if len(raw_secret) != 64 or not all(c in HEX_CHARS for c in raw_secret):\n"
        "        print('error: FIRL_PROOF_SECRET must be 64 hex characters', file=sys.stderr)\n"
        "        sys.exit(2)\n"
        "    secret = bytes.fromhex(raw_secret)\n"
        "    entries = []\n"
        "    raw_tokens = os.environ.get('SESSION_TOKENS', '')\n"
        "    if raw_tokens.strip():\n"
        "        for line in raw_tokens.replace('\\r', '\\n').split('\\n'):\n"
        "            for item in line.split(';'):\n"
        "                item = item.strip()\n"
        "                if not item or item.startswith('#'):\n"
        "                    continue\n"
        "                lhs, sep, rhs = item.rpartition('@')\n"
        "                lhs = lhs.strip()\n"
        "                rhs = rhs.strip()\n"
        "                if not sep or not lhs or not rhs:\n"
        "                    print('error: SESSION_TOKENS entries must bind to 64-hex bin_id(s): <token>@<bin_id>[:lease|:rpc]', file=sys.stderr)\n"
        "                    sys.exit(2)\n"
        "                if ':' in rhs:\n"
        "                    bins_part, _, scope_part = rhs.partition(':')\n"
        "                    scope_norm = scope_part.strip().lower()\n"
        "                    if scope_norm == 'lease':\n"
        "                        scopes = frozenset(('lease',))\n"
        "                    elif scope_norm == 'rpc':\n"
        "                        scopes = frozenset(('rpc',))\n"
        "                    else:\n"
        "                        print('error: SESSION_TOKENS route scope must be :lease or :rpc', file=sys.stderr)\n"
        "                        sys.exit(2)\n"
        "                else:\n"
        "                    bins_part = rhs\n"
        "                    scopes = ALL_SCOPES\n"
        "                bins = _parse_bin_ids(bins_part, 'SESSION_TOKENS bin_id')\n"
        "                if ':' in lhs:\n"
        "                    user, _, tok = lhs.partition(':')\n"
        "                    user = user.strip()\n"
        "                    if not user or len(user) > 64 or len(tok) < 16:\n"
        "                        print('error: SESSION_TOKENS token must be at least 16 characters and user 1..64 chars', file=sys.stderr)\n"
        "                        sys.exit(2)\n"
        "                    entries.append((tok.encode('utf-8'), bins, scopes, user))\n"
        "                    entries.append((lhs.encode('utf-8'), bins, scopes, user))\n"
        "                else:\n"
        "                    if len(lhs) < 16:\n"
        "                        print('error: SESSION_TOKENS token must be at least 16 characters', file=sys.stderr)\n"
        "                        sys.exit(2)\n"
        "                    uid = 'tok_' + hashlib.sha256(lhs.encode('utf-8')).hexdigest()[:12]\n"
        "                    entries.append((lhs.encode('utf-8'), bins, scopes, uid))\n"
        "        if not entries:\n"
        "            print('error: SESSION_TOKENS has no valid entries', file=sys.stderr)\n"
        "            sys.exit(2)\n"
        "    single_tok = os.environ.get('SESSION_TOKEN', '')\n"
        "    raw_allowed = os.environ.get('ALLOWED_BIN_IDS', '').strip()\n"
        "    if single_tok:\n"
        "        if len(single_tok) < 16:\n"
        "            print('error: SESSION_TOKEN must be at least 16 characters', file=sys.stderr)\n"
        "            sys.exit(2)\n"
        "        if not raw_allowed:\n"
        "            print('error: SESSION_TOKEN requires ALLOWED_BIN_IDS (comma-separated 64-hex bin_ids)', file=sys.stderr)\n"
        "            sys.exit(2)\n"
        "        suser = os.environ.get('SESSION_USER', 'default').strip()[:64] or 'default'\n"
        "        entries.append((single_tok.encode('utf-8'), _parse_bin_ids(raw_allowed, 'ALLOWED_BIN_IDS'), ALL_SCOPES, suser))\n"
        "    if not entries:\n"
        "        print('error: configure SESSION_TOKENS or both SESSION_TOKEN and ALLOWED_BIN_IDS', file=sys.stderr)\n"
        "        sys.exit(2)\n"
        "    try:\n"
        "        port = int(os.environ.get('PORT', '19460'))\n"
        "    except ValueError:\n"
        "        print('error: PORT must be an integer', file=sys.stderr)\n"
        "        sys.exit(2)\n"
        "    if port < 1 or port > 65535:\n"
        "        print('error: PORT must be between 1 and 65535', file=sys.stderr)\n"
        "        sys.exit(2)\n"
        "    allowed_origin = os.environ.get('ALLOWED_ORIGIN', 'http://127.0.0.1:8000').strip()\n"
        "    if not allowed_origin or allowed_origin == '*':\n"
        "        print('error: ALLOWED_ORIGIN must be an explicit origin (not empty or *)', file=sys.stderr)\n"
        "        sys.exit(2)\n"
        "    return secret, tuple(entries), allowed_origin, port\n"
        "\n"
        "SECRET, SESSION_ENTRIES, ALLOWED_ORIGIN, PORT = _load_config()\n"
        "MAX_BODY = 1024\n"
        "MAX_CONCURRENT = 64\n"
        "MAX_PER_IP = 4\n"
        "REQ_DEADLINE_S = 3.0\n"
        "_CONN_SEM = threading.BoundedSemaphore(MAX_CONCURRENT)\n"
        "_IP_LOCK = threading.Lock()\n"
        "_IP_COUNTS = defaultdict(int)\n"
        "\n"
        "class _DeadlineReader:\n"
        "    def __init__(self, sock, deadline):\n"
        "        self._sock = sock\n"
        "        self._deadline = deadline\n"
        "        self._buf = bytearray()\n"
        "\n"
        "    def _recv_chunk(self, max_bytes=4096):\n"
        "        now = time.monotonic()\n"
        "        if now >= self._deadline:\n"
        "            raise TimeoutError('request deadline exceeded')\n"
        "        self._sock.settimeout(max(0.05, self._deadline - now))\n"
        "        try:\n"
        "            chunk = self._sock.recv(max_bytes)\n"
        "        except (socket.timeout, TimeoutError):\n"
        "            raise TimeoutError('request deadline exceeded')\n"
        "        if time.monotonic() >= self._deadline:\n"
        "            raise TimeoutError('request deadline exceeded')\n"
        "        return chunk\n"
        "\n"
        "    def readline(self, limit=-1):\n"
        "        while True:\n"
        "            nl = self._buf.find(b'\\n')\n"
        "            if nl != -1:\n"
        "                end = nl + 1\n"
        "                if limit >= 0 and end > limit:\n"
        "                    end = limit\n"
        "                out = bytes(self._buf[:end])\n"
        "                del self._buf[:end]\n"
        "                return out\n"
        "            if limit >= 0 and len(self._buf) >= limit:\n"
        "                out = bytes(self._buf[:limit])\n"
        "                del self._buf[:limit]\n"
        "                return out\n"
        "            if time.monotonic() >= self._deadline:\n"
        "                raise TimeoutError('request deadline exceeded')\n"
        "            chunk = self._recv_chunk(4096)\n"
        "            if not chunk:\n"
        "                out = bytes(self._buf)\n"
        "                self._buf.clear()\n"
        "                return out\n"
        "            self._buf.extend(chunk)\n"
        "\n"
        "    def read(self, n=-1):\n"
        "        if n == 0:\n"
        "            return b''\n"
        "        if n < 0:\n"
        "            chunks = [bytes(self._buf)]\n"
        "            self._buf.clear()\n"
        "            while True:\n"
        "                if time.monotonic() >= self._deadline:\n"
        "                    raise TimeoutError('request deadline exceeded')\n"
        "                chunk = self._recv_chunk(4096)\n"
        "                if not chunk:\n"
        "                    break\n"
        "                chunks.append(chunk)\n"
        "            return b''.join(chunks)\n"
        "        while len(self._buf) < n:\n"
        "            if time.monotonic() >= self._deadline:\n"
        "                raise TimeoutError('request deadline exceeded')\n"
        "            need = min(4096, n - len(self._buf))\n"
        "            chunk = self._recv_chunk(need)\n"
        "            if not chunk:\n"
        "                break\n"
        "            self._buf.extend(chunk)\n"
        "        out = bytes(self._buf[:n])\n"
        "        del self._buf[:n]\n"
        "        return out\n"
        "\n"
        "    def close(self):\n"
        "        self._buf.clear()\n"
        "\n"
        "class ThreadedLeaseServer(ThreadingHTTPServer):\n"
        "    daemon_threads = True\n"
        "    allow_reuse_address = True\n"
        "\n"
        "class Handler(BaseHTTPRequestHandler):\n"
        "    timeout = REQ_DEADLINE_S\n"
        "\n"
        "    def setup(self):\n"
        "        self._deadline = time.monotonic() + REQ_DEADLINE_S\n"
        "        super().setup()\n"
        "        try:\n"
        "            self.rfile.close()\n"
        "        except Exception:\n"
        "            pass\n"
        "        self.connection.settimeout(REQ_DEADLINE_S)\n"
        "        self.rfile = _DeadlineReader(self.connection, self._deadline)\n"
        "\n"
        "    def _reject_429(self):\n"
        "        body = b'{\"error\":\"too_many_requests\"}'\n"
        "        resp = (\n"
        "            b'HTTP/1.1 429 Too Many Requests\\r\\n'\n"
        "            b'Content-Type: application/json\\r\\n'\n"
        "            b'Content-Length: ' + str(len(body)).encode('ascii') + b'\\r\\n'\n"
        "            b'Connection: close\\r\\n\\r\\n' + body\n"
        "        )\n"
        "        try:\n"
        "            self.connection.settimeout(0.2)\n"
        "            try:\n"
        "                self.connection.recv(4096)\n"
        "            except OSError:\n"
        "                pass\n"
        "            self.wfile.write(resp)\n"
        "            self.wfile.flush()\n"
        "            try:\n"
        "                self.connection.shutdown(socket.SHUT_WR)\n"
        "            except OSError:\n"
        "                pass\n"
        "        except OSError:\n"
        "            pass\n"
        "\n"
        "    def handle(self):\n"
        "        ip = self.client_address[0] if self.client_address else ''\n"
        "        if not _CONN_SEM.acquire(blocking=False):\n"
        "            self._reject_429()\n"
        "            return\n"
        "        with _IP_LOCK:\n"
        "            if _IP_COUNTS[ip] >= MAX_PER_IP:\n"
        "                over = True\n"
        "            else:\n"
        "                _IP_COUNTS[ip] += 1\n"
        "                over = False\n"
        "        if over:\n"
        "            _CONN_SEM.release()\n"
        "            self._reject_429()\n"
        "            return\n"
        "        try:\n"
        "            self.close_connection = True\n"
        "            self.handle_one_request()\n"
        "        except (TimeoutError, socket.timeout, OSError):\n"
        "            self.close_connection = True\n"
        "        finally:\n"
        "            with _IP_LOCK:\n"
        "                _IP_COUNTS[ip] -= 1\n"
        "                if _IP_COUNTS[ip] <= 0:\n"
        "                    del _IP_COUNTS[ip]\n"
        "            _CONN_SEM.release()\n"
        "\n"
        "    def _send_json(self, code, payload):\n"
        "        body = json.dumps(payload, separators=(',', ':')).encode('utf-8')\n"
        "        self.close_connection = True\n"
        "        rem = self._deadline - time.monotonic()\n"
        "        self.connection.settimeout(max(0.05, rem))\n"
        "        self.send_response(code)\n"
        "        self.send_header('Content-Type', 'application/json')\n"
        "        self.send_header('Cache-Control', 'no-store')\n"
        "        self.send_header('Content-Length', str(len(body)))\n"
        "        self.send_header('Connection', 'close')\n"
        "        self.end_headers()\n"
        "        self.wfile.write(body)\n"
        "\n"
        "    def _authenticate(self):\n"
        "        cands = []\n"
        "        auth = self.headers.get('Authorization', '')\n"
        "        if auth.startswith('Bearer '):\n"
        "            tok = auth[7:].strip()\n"
        "            if tok:\n"
        "                cands.append(tok.encode('utf-8'))\n"
        "        raw_cookie = self.headers.get('Cookie', '')\n"
        "        if raw_cookie:\n"
        "            jar = SimpleCookie()\n"
        "            try:\n"
        "                jar.load(raw_cookie)\n"
        "                m = jar.get('judecca_session')\n"
        "                if m is not None and m.value:\n"
        "                    cands.append(m.value.encode('utf-8'))\n"
        "            except Exception:\n"
        "                pass\n"
        "        if not cands:\n"
        "            return None\n"
        "        matched = []\n"
        "        for tok_bytes, bin_set, scope_set, uid in SESSION_ENTRIES:\n"
        "            hit = False\n"
        "            for cand in cands:\n"
        "                if hmac.compare_digest(cand, tok_bytes):\n"
        "                    hit = True\n"
        "            if hit:\n"
        "                matched.append((bin_set, scope_set, uid))\n"
        "        return matched if matched else None\n"
        "\n"
        "    def do_POST(self):\n"
        "        if self.path == '/api/lease-proof':\n"
        "            domain = b'JUDECCA-WEB-LEASE-V4\\x00'\n"
        "            req_scope = 'lease'\n"
        "        elif self.path == '/api/rpc-proof':\n"
        "            domain = b'JUDECCA-WEB-RPC-V4\\x00'\n"
        "            req_scope = 'rpc'\n"
        "        else:\n"
        "            self._send_json(404, {'error': 'not found'}); return\n"
        "        origin = self.headers.get('Origin')\n"
        "        if not origin or origin != ALLOWED_ORIGIN:\n"
        "            self._send_json(403, {'error': 'origin_mismatch'}); return\n"
        "        matched = self._authenticate()\n"
        "        if matched is None:\n"
        "            self._send_json(401, {'error': 'unauthorized'}); return\n"
        "        allowed_bins = set()\n"
        "        all_bins = set()\n"
        "        scope_ok = False\n"
        "        for bin_set, scope_set, _uid in matched:\n"
        "            all_bins.update(bin_set)\n"
        "            if req_scope in scope_set:\n"
        "                scope_ok = True\n"
        "                allowed_bins.update(bin_set)\n"
        "        if not scope_ok:\n"
        "            self._send_json(403, {'error': 'scope_not_allowed'}); return\n"
        "        try:\n"
        "            length = int(self.headers.get('Content-Length', '0'))\n"
        "        except ValueError:\n"
        "            self._send_json(400, {'error': 'invalid content-length'}); return\n"
        "        if length <= 0 or length > MAX_BODY:\n"
        "            self._send_json(400, {'error': 'invalid body size'}); return\n"
        "        try:\n"
        "            raw_body = self.rfile.read(length)\n"
        "        except (TimeoutError, socket.timeout):\n"
        "            self.close_connection = True\n"
        "            return\n"
        "        if len(raw_body) != length:\n"
        "            self._send_json(400, {'error': 'incomplete body'}); return\n"
        "        try:\n"
        "            data = json.loads(raw_body)\n"
        "            if not isinstance(data, dict):\n"
        "                raise ValueError('body')\n"
        "            nonce = int(str(data['nonce']), 0) & 0xFFFFFFFFFFFFFFFF\n"
        "            bin_id_hex = data['bin_id']\n"
        "            if not isinstance(bin_id_hex, str) or len(bin_id_hex) != 64 or not all(c in HEX_CHARS for c in bin_id_hex):\n"
        "                raise ValueError('bin_id')\n"
        "            bin_id_norm = bin_id_hex.lower()\n"
        "            bin_id = bytes.fromhex(bin_id_norm)\n"
        "        except (ValueError, KeyError, TypeError):\n"
        "            self._send_json(400, {'error': 'invalid request'}); return\n"
        "        if bin_id_norm not in allowed_bins:\n"
        "            if bin_id_norm in all_bins:\n"
        "                self._send_json(403, {'error': 'scope_not_allowed'}); return\n"
        "            self._send_json(403, {'error': 'bin_id_not_allowed'}); return\n"
        "        user_id = 'default'\n"
        "        for bin_set, scope_set, uid in matched:\n"
        "            if req_scope in scope_set and bin_id_norm in bin_set:\n"
        "                user_id = uid\n"
        "                break\n"
        "        msg = domain + struct.pack('<Q', nonce) + bin_id + ALLOWED_ORIGIN.encode('utf-8') + b'\\x00' + user_id.encode('utf-8')\n"
        "        proof = hmac.new(SECRET, msg, hashlib.sha256).hexdigest()\n"
        "        self._send_json(200, {'proof': proof, 'bin_id': bin_id.hex(), 'user_id': user_id})\n"
        "\n"
        "if __name__ == '__main__':\n"
        "    ThreadedLeaseServer(('127.0.0.1', PORT), Handler).serve_forever()\n";

    char path[4096];
    int pn = snprintf(path, sizeof(path), "%s/lease_proxy_example.py", dir);
    if (pn <= 0 || (size_t)pn >= sizeof(path)) return -1;
    if (wasm_write_bytes(path, LEASE_PROXY_PY, sizeof(LEASE_PROXY_PY) - 1) != 0) return -1;
    fprintf(stderr,
        "note: --web-out loader.js requests HMAC-SHA256 V4 proofs (binding user_id) from /api/lease-proof "
        "(override with window.__JUDECCA_LEASE_PROOF_URL__; /api/rpc-proof issues domain-separated proofs for POST /rpc). Compute "
        "HMAC-SHA256(FIRL_PROOF_SECRET, \"JUDECCA-WEB-LEASE-V4\\0\" || nonce_le8 || bin_id32 || origin || \"\\0\" || user_id) for /lease "
        "and HMAC-SHA256(FIRL_PROOF_SECRET, \"JUDECCA-WEB-RPC-V4\\0\" || nonce_le8 || bin_id32 || origin || \"\\0\" || user_id) for /rpc "
        "on your authenticated backend; never embed FIRL_PROOF_SECRET in browser JS. "
        "Do not serve lease_proxy_example.py from your public webroot; move it to your backend.\n");
    return 0;
}

static const char WASM_INDEX_HTML_PLAIN[] =
    "<!DOCTYPE html>\n"
    "<html lang=\"en\">\n"
    "<head>\n"
    "  <meta charset=\"utf-8\">\n"
    "  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
    "  <title>JUDECCA FIR WebAssembly</title>\n"
    "  <style>\n"
    "    html, body { margin: 0; height: 100%; background: #090c14; display: grid; place-items: center; }\n"
    "    canvas { max-width: 100vw; max-height: 100vh; border: 1px solid #1e293b; border-radius: 6px; }\n"
    "  </style>\n"
    "</head>\n"
    "<body>\n"
    "  <canvas id=\"judecca-canvas\" width=\"800\" height=\"500\"></canvas>\n"
    "  <script src=\"loader.js\"></script>\n"
    "</body>\n"
    "</html>\n";

static const char WASM_INDEX_HTML_SHIELD[] =
    "<!DOCTYPE html>\n"
    "<html lang=\"en\">\n"
    "<head>\n"
    "  <meta charset=\"utf-8\">\n"
    "  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
    "  <title>Service</title>\n"
    "  <style>\n"
    "    * { box-sizing: border-box; margin: 0; padding: 0; }\n"
    "    html, body { width: 100%; height: 100%; overflow: hidden; background: #08090c; display: grid; place-items: center; }\n"
    "    canvas { max-width: 100vw; max-height: 100vh; display: block; }\n"
    "  </style>\n"
    "</head>\n"
    "<body>\n"
    "  <canvas id=\"app-canvas\" width=\"800\" height=\"500\"></canvas>\n"
    "  <script src=\"loader.js\"></script>\n"
    "</body>\n"
    "</html>\n";

static int wasm_emit_web_bundle_ex(const char *dir, const WasmBuf *wasm,
                                   int fir_shield, const char *bin_id_hex,
                                   const char *lease_url) {
    if (lease_url && lease_url[0] != '\0') {
        if (wasm_validate_lease_url(lease_url) != 0) {
            fprintf(stderr, "wasm: invalid lease_url (must start with http:// or https:// with no quotes, whitespace, or control chars)\n");
            return -1;
        }
    }
    if (fir_shield) {
        uint8_t chk[32];
        if (!bin_id_hex || wasm_parse_hex32_strict(bin_id_hex, chk) != 0) {
            fprintf(stderr, "wasm: internal error: missing or invalid bin_id for --fir-shield bundle\n");
            return -1;
        }
    }
    if (wasm_mkdir_p(dir) != 0) {
        fprintf(stderr, "wasm: failed to create web-out directory '%s'\n", dir);
        return -1;
    }

    char path[4096];

    /* 1. app.wasm (233B decoy-only under --fir-shield; real module otherwise; ZERO payload.enc!) */
    snprintf(path, sizeof(path), "%s/app.wasm", dir);
    if (wasm_write_bytes(path, wasm->data, wasm->len) != 0) return -1;

    /* 2. loader.js */
    snprintf(path, sizeof(path), "%s/loader.js", dir);
    if (!fir_shield) {
        static const char LOADER_JS[] =
            "/* JUDECCA FIR WebAssembly 1.0 Minimal Loader */\n"
            "(async function () {\n"
            "  const canvas = document.getElementById('judecca-canvas') || document.querySelector('canvas');\n"
            "  const useGL2 = (typeof window !== 'undefined' && !!window.FIR_WEBGL2);\n"
            "  const gl = (canvas && useGL2) ? canvas.getContext('webgl2') : null;\n"
            "  const ctx = (canvas && !gl) ? canvas.getContext('2d') : null;\n"
            "  function fnv1a64(str) {\n"
            "    let h = 0xcbf29ce484222325n;\n"
            "    const prime = 0x100000001b3n;\n"
            "    const mask = 0xffffffffffffffffn;\n"
            "    for (let i = 0; i < str.length; i++) {\n"
            "      h ^= BigInt(str.charCodeAt(i) & 0xff);\n"
            "      h = (h * prime) & mask;\n"
            "    }\n"
            "    return BigInt.asIntN(64, h);\n"
            "  }\n"
            "  function rgbHex(rgb) {\n"
            "    return '#' + ((rgb >>> 0) & 0xffffff).toString(16).padStart(6, '0');\n"
            "  }\n"
            "  function glClearRgb(rgb) {\n"
            "    const u = (rgb >>> 0);\n"
            "    gl.clearColor(((u >> 16) & 255) / 255, ((u >> 8) & 255) / 255, (u & 255) / 255, 1.0);\n"
            "  }\n"
            "  const host = (typeof window !== 'undefined' && window.FIR_DOMAIN_OVERRIDE)\n"
            "    ? String(window.FIR_DOMAIN_OVERRIDE)\n"
            "    : ((typeof window !== 'undefined' && window.location && window.location.hostname) || 'localhost');\n"
            "  const domainHash = fnv1a64(host);\n"
            "  const imports = {\n"
            "    env: {\n"
            "      web_clear(rgb) {\n"
            "        if (gl) {\n"
            "          gl.disable(gl.SCISSOR_TEST);\n"
            "          glClearRgb(rgb);\n"
            "          gl.clear(gl.COLOR_BUFFER_BIT);\n"
            "          return;\n"
            "        }\n"
            "        if (!ctx) return;\n"
            "        ctx.fillStyle = rgbHex(rgb);\n"
            "        ctx.fillRect(0, 0, canvas.width, canvas.height);\n"
            "      },\n"
            "      web_rect(x, y, w, h, rgb) {\n"
            "        if (gl) {\n"
            "          gl.enable(gl.SCISSOR_TEST);\n"
            "          gl.scissor(x, canvas.height - (y + h), w, h);\n"
            "          glClearRgb(rgb);\n"
            "          gl.clear(gl.COLOR_BUFFER_BIT);\n"
            "          gl.disable(gl.SCISSOR_TEST);\n"
            "          return;\n"
            "        }\n"
            "        if (!ctx) return;\n"
            "        ctx.fillStyle = rgbHex(rgb);\n"
            "        ctx.fillRect(x, y, w, h);\n"
            "      },\n"
            "      web_log(val) {\n"
            "        console.log('[JUDECCA FIR]', val.toString());\n"
            "      },\n"
            "      web_text(x, y, val, rgb) {\n"
            "        if (!ctx) return;\n"
            "        ctx.fillStyle = rgbHex(rgb);\n"
            "        ctx.font = 'bold 14px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace';\n"
            "        ctx.textBaseline = 'top';\n"
            "        ctx.fillText(val.toString(), x, y);\n"
            "      },\n"
            "      web_circle(x, y, r, rgb) {\n"
            "        if (!ctx || r <= 0) return;\n"
            "        ctx.beginPath();\n"
            "        ctx.arc(x, y, r, 0, Math.PI * 2);\n"
            "        ctx.fillStyle = rgbHex(rgb);\n"
            "        ctx.fill();\n"
            "      },\n"
            "      web_line(x1, y1, x2, y2, w, rgb) {\n"
            "        if (!ctx) return;\n"
            "        ctx.beginPath();\n"
            "        ctx.moveTo(x1, y1);\n"
            "        ctx.lineTo(x2, y2);\n"
            "        ctx.lineWidth = w > 0 ? w : 1;\n"
            "        ctx.strokeStyle = rgbHex(rgb);\n"
            "        ctx.stroke();\n"
            "      },\n"
            "      web_tri(x1, y1, x2, y2, x3, y3, rgb) {\n"
            "        if (!ctx) return;\n"
            "        ctx.beginPath();\n"
            "        ctx.moveTo(x1, y1);\n"
            "        ctx.lineTo(x2, y2);\n"
            "        ctx.lineTo(x3, y3);\n"
            "        ctx.closePath();\n"
            "        ctx.fillStyle = rgbHex(rgb);\n"
            "        ctx.fill();\n"
            "      },\n"
            "      web_alpha(a) {\n"
            "        if (!ctx) return;\n"
            "        ctx.globalAlpha = Math.max(0, Math.min(255, a)) / 255;\n"
            "      },\n"
            "      web_domain_hash() {\n"
            "        return domainHash;\n"
            "      }\n"
            "    }\n"
            "  };\n"
            "  const resp = await fetch('app.wasm');\n"
            "  const bytes = await resp.arrayBuffer();\n"
            "  const { instance } = await WebAssembly.instantiate(bytes, imports);\n"
            "  function setSlot(slot, val) {\n"
            "    if (!instance || !instance.exports || !instance.exports.memory) return;\n"
            "    const mem64 = new BigInt64Array(instance.exports.memory.buffer);\n"
            "    mem64[32 + (slot & 255)] = BigInt(Math.trunc(val));\n"
            "  }\n"
            "  if (canvas && typeof canvas.addEventListener === 'function') {\n"
            "    const updateMouse = (e) => {\n"
            "      const r = canvas.getBoundingClientRect();\n"
            "      const sx = r.width > 0 ? canvas.width / r.width : 1;\n"
            "      const sy = r.height > 0 ? canvas.height / r.height : 1;\n"
            "      setSlot(2, (e.clientX - r.left) * sx);\n"
            "      setSlot(3, (e.clientY - r.top) * sy);\n"
            "    };\n"
            "    canvas.addEventListener('mousemove', updateMouse);\n"
            "    canvas.addEventListener('mousedown', (e) => { updateMouse(e); setSlot(13, 1); });\n"
            "    canvas.addEventListener('mouseup', () => { setSlot(13, 0); });\n"
            "    canvas.addEventListener('mouseleave', () => { setSlot(13, 0); });\n"
            "  }\n"
            "  if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {\n"
            "    window.addEventListener('keydown', (e) => {\n"
            "      setSlot(12, e.keyCode || (e.key && e.key.length === 1 ? e.key.charCodeAt(0) : 0));\n"
            "    });\n"
            "    window.addEventListener('keyup', () => { setSlot(12, 0); });\n"
            "  }\n"
            "  if (typeof instance.exports.fir_frame === 'function') {\n"
            "    let tick = 0n;\n"
            "    function step() {\n"
            "      instance.exports.fir_frame(tick++, domainHash);\n"
            "      if (typeof requestAnimationFrame === 'function') requestAnimationFrame(step);\n"
            "    }\n"
            "    if (typeof requestAnimationFrame === 'function') requestAnimationFrame(step);\n"
            "    else instance.exports.fir_frame(0n, domainHash);\n"
            "  } else {\n"
            "    const rc = instance.exports.fir_entry(domainHash);\n"
            "    console.log('[JUDECCA FIR] exit=' + rc.toString() + ' forge=' + instance.exports.fir_forge_id().toString(16));\n"
            "  }\n"
            "})();\n";
        if (wasm_write_bytes(path, LOADER_JS, sizeof(LOADER_JS) - 1) != 0) return -1;
    } else {
        const char *lurl = (lease_url && lease_url[0] != '\0') ? lease_url : "";
        uint8_t _js_el[20], _js_ml[20];
        fir_var_aead_labels(_js_el, _js_ml);
        char loader_buf[32768];
        int n = snprintf(loader_buf, sizeof(loader_buf),
            "/* WebAssembly 1.0 Service Loader (V5 Ephemeral X25519 Stream) */\n"
            "(async function () {\n"
            "  const canvas = (typeof document !== 'undefined' && document)\n"
            "    ? (document.getElementById('app-canvas') || document.querySelector('canvas'))\n"
            "    : null;\n"
            "  const useGL2 = (typeof window !== 'undefined' && !!window.FIR_WEBGL2);\n"
            "  const gl = (canvas && useGL2) ? canvas.getContext('webgl2') : null;\n"
            "  const ctx = (canvas && !gl) ? canvas.getContext('2d') : null;\n"
            "  const LEASE_URL = (typeof window !== 'undefined' && window.FIR_LEASE_URL)\n"
            "    ? String(window.FIR_LEASE_URL).replace(/\\/+$/, '')\n"
            "    : '%s'.replace(/\\/+$/, '');\n"
            "  const BIN_ID_HEX = '%s';\n"
            "  function fnv1a64(str) {\n"
            "    let h = 0xcbf29ce484222325n;\n"
            "    const prime = 0x100000001b3n;\n"
            "    const mask = 0xffffffffffffffffn;\n"
            "    for (let i = 0; i < str.length; i++) {\n"
            "      h ^= BigInt(str.charCodeAt(i) & 0xff);\n"
            "      h = (h * prime) & mask;\n"
            "    }\n"
            "    return BigInt.asIntN(64, h);\n"
            "  }\n"
            "  function rgbHex(rgb) {\n"
            "    return '#' + ((rgb >>> 0) & 0xffffff).toString(16).padStart(6, '0');\n"
            "  }\n"
            "  function glClearRgb(rgb) {\n"
            "    const u = (rgb >>> 0);\n"
            "    gl.clearColor(((u >> 16) & 255) / 255, ((u >> 8) & 255) / 255, (u & 255) / 255, 1.0);\n"
            "  }\n"
            "  function hexToBytes(hex, byteLen) {\n"
            "    if (typeof hex !== 'string' || hex.length !== byteLen * 2 || !/^[0-9a-fA-F]+$/.test(hex)) return null;\n"
            "    const out = new Uint8Array(byteLen);\n"
            "    for (let i = 0; i < byteLen; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);\n"
            "    return out;\n"
            "  }\n"
            "  function bytesToHex(u8) {\n"
            "    let s = '';\n"
            "    for (let i = 0; i < u8.length; i++) s += u8[i].toString(16).padStart(2, '0');\n"
            "    return s;\n"
            "  }\n"
            "  function isZero32(u8) {\n"
            "    let acc = 0;\n"
            "    for (let i = 0; i < 32; i++) acc |= u8[i];\n"
            "    return acc === 0;\n"
            "  }\n"
            "  const P25519 = (1n << 255n) - 19n;\n"
            "  const X25519_BASE = new Uint8Array(32); X25519_BASE[0] = 9;\n"
            "  function fpMod(a) { const r = a %% P25519; return r < 0n ? r + P25519 : r; }\n"
            "  function fpPow(base, exp) {\n"
            "    let r = 1n, b = fpMod(base), e = exp;\n"
            "    while (e > 0n) { if (e & 1n) r = (r * b) %% P25519; b = (b * b) %% P25519; e >>= 1n; }\n"
            "    return r;\n"
            "  }\n"
            "  function x25519(scalarBytes, uBytes) {\n"
            "    const k = new Uint8Array(scalarBytes);\n"
            "    k[0] &= 248; k[31] = (k[31] & 127) | 64;\n"
            "    let kb = 0n, u = 0n;\n"
            "    for (let i = 31; i >= 0; i--) {\n"
            "      kb = (kb << 8n) | BigInt(k[i]);\n"
            "      u = (u << 8n) | BigInt(i === 31 ? (uBytes[i] & 127) : uBytes[i]);\n"
            "    }\n"
            "    k.fill(0);\n"
            "    const x1 = fpMod(u);\n"
            "    let x2 = 1n, z2 = 0n, x3 = x1, z3 = 1n, swap = 0n;\n"
            "    for (let t = 254; t >= 0; t--) {\n"
            "      const kt = (kb >> BigInt(t)) & 1n;\n"
            "      swap ^= kt;\n"
            "      if (swap) { [x2, x3] = [x3, x2]; [z2, z3] = [z3, z2]; }\n"
            "      swap = kt;\n"
            "      const A = fpMod(x2 + z2), AA = fpMod(A * A);\n"
            "      const B = fpMod(x2 - z2), BB = fpMod(B * B);\n"
            "      const E = fpMod(AA - BB);\n"
            "      const C = fpMod(x3 + z3), D = fpMod(x3 - z3);\n"
            "      const DA = fpMod(D * A), CB = fpMod(C * B);\n"
            "      const t1 = fpMod(DA + CB); x3 = fpMod(t1 * t1);\n"
            "      const t2 = fpMod(DA - CB); z3 = fpMod(x1 * fpMod(t2 * t2));\n"
            "      x2 = fpMod(AA * BB);\n"
            "      z2 = fpMod(E * fpMod(AA + fpMod(121665n * E)));\n"
            "    }\n"
            "    if (swap) { [x2, x3] = [x3, x2]; [z2, z3] = [z3, z2]; }\n"
            "    let res = fpMod(x2 * fpPow(z2, P25519 - 2n));\n"
            "    const out = new Uint8Array(32);\n"
            "    for (let i = 0; i < 32; i++) { out[i] = Number(res & 0xffn); res >>= 8n; }\n"
            "    return out;\n"
            "  }\n"
            "  function b64ToBytes(b64) {\n"
            "    if (typeof b64 !== 'string' || !b64.length) return null;\n"
            "    const bin = atob(b64);\n"
            "    const out = new Uint8Array(bin.length);\n"
            "    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i) & 0xff;\n"
            "    return out;\n"
            "  }\n"
            "  function ctEq(a, b) {\n"
            "    if (!a || !b || a.length !== b.length) return false;\n"
            "    let diff = 0;\n"
            "    for (let i = 0; i < a.length; i++) diff |= (a[i] ^ b[i]);\n"
            "    return diff === 0;\n"
            "  }\n"
            "  function writeU64LE(buf, off, val) {\n"
            "    let v = BigInt(val);\n"
            "    for (let i = 0; i < 8; i++) {\n"
            "      buf[off + i] = Number(v & 0xffn);\n"
            "      v >>= 8n;\n"
            "    }\n"
            "  }\n"
            "  function labelWithNonce(label, nonce12) {\n"
            "    const out = new Uint8Array(label.length + 1 + 12);\n"
            "    for (let i = 0; i < label.length; i++) out[i] = label.charCodeAt(i);\n"
            "    out[label.length] = 0;\n"
            "    out.set(nonce12, label.length + 1);\n"
            "    return out;\n"
            "  }\n"
            "  async function importHmacKey(raw) {\n"
            "    return crypto.subtle.importKey('raw', raw, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);\n"
            "  }\n"
            "  async function hmacSha256(keyObj, data) {\n"
            "    return new Uint8Array(await crypto.subtle.sign('HMAC', keyObj, data));\n"
            "  }\n"
            "  async function aeadOpen(keyBytes, nonce12, aad, ct, tag) {\n"
            "    const kBase = await importHmacKey(keyBytes);\n"
            "    const encKeyRaw = await hmacSha256(kBase, labelWithNonce('%s', nonce12));\n"
            "    const macKeyRaw = await hmacSha256(kBase, labelWithNonce('%s', nonce12));\n"
            "    try {\n"
            "      const macKey = await importHmacKey(macKeyRaw);\n"
            "      const macInput = new Uint8Array(12 + 8 + aad.length + 8 + ct.length);\n"
            "      macInput.set(nonce12, 0);\n"
            "      writeU64LE(macInput, 12, aad.length);\n"
            "      macInput.set(aad, 20);\n"
            "      writeU64LE(macInput, 20 + aad.length, ct.length);\n"
            "      macInput.set(ct, 28 + aad.length);\n"
            "      const calcTag = await hmacSha256(macKey, macInput);\n"
            "      const ok = ctEq(calcTag, tag);\n"
            "      calcTag.fill(0);\n"
            "      if (!ok) throw new Error('auth');\n"
            "      const encKey = await importHmacKey(encKeyRaw);\n"
            "      const pt = new Uint8Array(ct.length);\n"
            "      const ctrBe = new Uint8Array(4);\n"
            "      for (let off = 0, ctr = 0; off < ct.length; off += 32, ctr++) {\n"
            "        ctrBe[0] = (ctr >>> 24) & 0xff;\n"
            "        ctrBe[1] = (ctr >>> 16) & 0xff;\n"
            "        ctrBe[2] = (ctr >>> 8) & 0xff;\n"
            "        ctrBe[3] = ctr & 0xff;\n"
            "        const ks = await hmacSha256(encKey, ctrBe);\n"
            "        const chunk = Math.min(32, ct.length - off);\n"
            "        for (let i = 0; i < chunk; i++) pt[off + i] = ct[off + i] ^ ks[i];\n"
            "        ks.fill(0);\n"
            "      }\n"
            "      return pt;\n"
            "    } finally {\n"
            "      encKeyRaw.fill(0);\n"
            "      macKeyRaw.fill(0);\n"
            "    }\n"
            "  }\n"
            "  const host = (typeof window !== 'undefined' && window.FIR_DOMAIN_OVERRIDE)\n"
            "    ? String(window.FIR_DOMAIN_OVERRIDE)\n"
            "    : ((typeof window !== 'undefined' && window.location && window.location.hostname) || 'localhost');\n"
            "  const domainHash = fnv1a64(host);\n"
            "  const imports = {\n"
            "    env: {\n"
            "      web_clear(rgb) {\n"
            "        if (gl) {\n"
            "          gl.disable(gl.SCISSOR_TEST);\n"
            "          glClearRgb(rgb);\n"
            "          gl.clear(gl.COLOR_BUFFER_BIT);\n"
            "          return;\n"
            "        }\n"
            "        if (!ctx) return;\n"
            "        ctx.fillStyle = rgbHex(rgb);\n"
            "        ctx.fillRect(0, 0, canvas.width, canvas.height);\n"
            "      },\n"
            "      web_rect(x, y, w, h, rgb) {\n"
            "        if (gl) {\n"
            "          gl.enable(gl.SCISSOR_TEST);\n"
            "          gl.scissor(x, canvas.height - (y + h), w, h);\n"
            "          glClearRgb(rgb);\n"
            "          gl.clear(gl.COLOR_BUFFER_BIT);\n"
            "          gl.disable(gl.SCISSOR_TEST);\n"
            "          return;\n"
            "        }\n"
            "        if (!ctx) return;\n"
            "        ctx.fillStyle = rgbHex(rgb);\n"
            "        ctx.fillRect(x, y, w, h);\n"
            "      },\n"
            "      web_log(val) {\n"
            "        console.log('[app]', val.toString());\n"
            "      },\n"
            "      web_text(x, y, val, rgb) {\n"
            "        if (!ctx) return;\n"
            "        ctx.fillStyle = rgbHex(rgb);\n"
            "        ctx.font = 'bold 14px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace';\n"
            "        ctx.textBaseline = 'top';\n"
            "        ctx.fillText(val.toString(), x, y);\n"
            "      },\n"
            "      web_circle(x, y, r, rgb) {\n"
            "        if (!ctx || r <= 0) return;\n"
            "        ctx.beginPath();\n"
            "        ctx.arc(x, y, r, 0, Math.PI * 2);\n"
            "        ctx.fillStyle = rgbHex(rgb);\n"
            "        ctx.fill();\n"
            "      },\n"
            "      web_line(x1, y1, x2, y2, w, rgb) {\n"
            "        if (!ctx) return;\n"
            "        ctx.beginPath();\n"
            "        ctx.moveTo(x1, y1);\n"
            "        ctx.lineTo(x2, y2);\n"
            "        ctx.lineWidth = w > 0 ? w : 1;\n"
            "        ctx.strokeStyle = rgbHex(rgb);\n"
            "        ctx.stroke();\n"
            "      },\n"
            "      web_tri(x1, y1, x2, y2, x3, y3, rgb) {\n"
            "        if (!ctx) return;\n"
            "        ctx.beginPath();\n"
            "        ctx.moveTo(x1, y1);\n"
            "        ctx.lineTo(x2, y2);\n"
            "        ctx.lineTo(x3, y3);\n"
            "        ctx.closePath();\n"
            "        ctx.fillStyle = rgbHex(rgb);\n"
            "        ctx.fill();\n"
            "      },\n"
            "      web_alpha(a) {\n"
            "        if (!ctx) return;\n"
            "        ctx.globalAlpha = Math.max(0, Math.min(255, a)) / 255;\n"
            "      },\n"
            "      web_domain_hash() {\n"
            "        return domainHash;\n"
            "      }\n"
            "    }\n"
            "  };\n"
            "  let instance = null;\n"
            "  let isDecoy = false;\n"
            "  try {\n"
            "    if (!LEASE_URL || typeof crypto === 'undefined' || !crypto.subtle) {\n"
            "      throw new Error('lease');\n"
            "    }\n"
            "    const binId = hexToBytes(BIN_ID_HEX, 32);\n"
            "    if (!binId) throw new Error('bin_id');\n"
            "    const PROOF_URL = (typeof window !== 'undefined' && window.__JUDECCA_LEASE_PROOF_URL__)\n"
            "      ? window.__JUDECCA_LEASE_PROOF_URL__\n"
            "      : '/api/lease-proof';\n"
            "    const ePriv = crypto.getRandomValues(new Uint8Array(32));\n"
            "    const clientPub = x25519(ePriv, X25519_BASE);\n"
            "    let shared = null;\n"
            "    let sessionKey = null;\n"
            "    let nonce12 = null;\n"
            "    let tag = null;\n"
            "    let ct = null;\n"
            "    let realWasm = null;\n"
            "    try {\n"
            "      const chResp = await fetch(LEASE_URL + '/challenge', { method: 'GET', mode: 'cors' });\n"
            "      if (!chResp.ok) throw new Error('challenge');\n"
            "      const ch = await chResp.json();\n"
            "      if (!ch || !ch.nonce) throw new Error('nonce');\n"
            "      const prResp = await fetch(PROOF_URL, {\n"
            "        method: 'POST',\n"
            "        credentials: 'include',\n"
            "        headers: { 'Content-Type': 'application/json' },\n"
            "        body: JSON.stringify({ nonce: ch.nonce, bin_id: BIN_ID_HEX })\n"
            "      });\n"
            "      if (!prResp.ok) throw new Error('proof');\n"
            "      const pr = await prResp.json();\n"
            "      if (!pr || typeof pr.proof !== 'string') throw new Error('proof');\n"
            "      const leaseReq = {\n"
            "        nonce: ch.nonce,\n"
            "        bin_id: BIN_ID_HEX,\n"
            "        proof: pr.proof,\n"
            "        client_pub: bytesToHex(clientPub)\n"
            "      };\n"
            "      if (typeof pr.user_id === 'string' && pr.user_id.length > 0) {\n"
            "        leaseReq.user_id = pr.user_id;\n"
            "      }\n"
            "      const leaseResp = await fetch(LEASE_URL + '/lease', {\n"
            "        method: 'POST',\n"
            "        mode: 'cors',\n"
            "        headers: { 'Content-Type': 'application/json' },\n"
            "        body: JSON.stringify(leaseReq)\n"
            "      });\n"
            "      if (!leaseResp.ok) throw new Error('lease');\n"
            "      const lease = await leaseResp.json();\n"
            "      if (!lease || typeof lease.server_pub !== 'string' || typeof lease.nonce !== 'string' ||\n"
            "          typeof lease.ct_b64 !== 'string' || typeof lease.tag !== 'string') {\n"
            "        throw new Error('stream');\n"
            "      }\n"
            "      if (typeof lease.bin_id === 'string' && lease.bin_id.toLowerCase() !== BIN_ID_HEX.toLowerCase()) {\n"
            "        throw new Error('bin_id');\n"
            "      }\n"
            "      const serverPub = hexToBytes(lease.server_pub, 32);\n"
            "      nonce12 = hexToBytes(lease.nonce, 12);\n"
            "      tag = hexToBytes(lease.tag, 32);\n"
            "      ct = b64ToBytes(lease.ct_b64);\n"
            "      if (!serverPub || !nonce12 || !tag || !ct) throw new Error('stream');\n"
            "      shared = x25519(ePriv, serverPub);\n"
            "      ePriv.fill(0);\n"
            "      if (isZero32(shared)) throw new Error('dh');\n"
            "      const kdfLbl = 'JUDECCA-WEB-X25519-V5';\n"
            "      const kdfMsg = new Uint8Array(kdfLbl.length + 1 + 32 + 32 + 32 + 12);\n"
            "      for (let i = 0; i < kdfLbl.length; i++) kdfMsg[i] = kdfLbl.charCodeAt(i);\n"
            "      kdfMsg[kdfLbl.length] = 0;\n"
            "      kdfMsg.set(clientPub, kdfLbl.length + 1);\n"
            "      kdfMsg.set(serverPub, kdfLbl.length + 1 + 32);\n"
            "      kdfMsg.set(binId, kdfLbl.length + 1 + 64);\n"
            "      kdfMsg.set(nonce12, kdfLbl.length + 1 + 96);\n"
            "      const sharedKey = await importHmacKey(shared);\n"
            "      shared.fill(0);\n"
            "      sessionKey = new Uint8Array(await crypto.subtle.sign('HMAC', sharedKey, kdfMsg));\n"
            "      kdfMsg.fill(0);\n"
            "      realWasm = await aeadOpen(sessionKey, nonce12, binId, ct, tag);\n"
            "      sessionKey.fill(0);\n"
            "      const res = await WebAssembly.instantiate(realWasm, imports);\n"
            "      instance = res.instance;\n"
            "    } finally {\n"
            "      ePriv.fill(0);\n"
            "      if (shared) shared.fill(0);\n"
            "      if (sessionKey) sessionKey.fill(0);\n"
            "      if (realWasm) realWasm.fill(0);\n"
            "      if (nonce12) nonce12.fill(0);\n"
            "      if (tag) tag.fill(0);\n"
            "      if (ct) ct.fill(0);\n"
            "    }\n"
            "  } catch (_e) {\n"
            "    isDecoy = true;\n"
            "    const dResp = await fetch('app.wasm');\n"
            "    const dBytes = await dResp.arrayBuffer();\n"
            "    const res = await WebAssembly.instantiate(dBytes, imports);\n"
            "    instance = res.instance;\n"
            "  }\n"
            "  function setSlot(slot, val) {\n"
            "    if (!instance || !instance.exports || !instance.exports.memory) return;\n"
            "    const mem64 = new BigInt64Array(instance.exports.memory.buffer);\n"
            "    mem64[32 + (slot & 255)] = BigInt(Math.trunc(val));\n"
            "  }\n"
            "  if (canvas && typeof canvas.addEventListener === 'function') {\n"
            "    const updateMouse = (e) => {\n"
            "      const r = canvas.getBoundingClientRect();\n"
            "      const sx = r.width > 0 ? canvas.width / r.width : 1;\n"
            "      const sy = r.height > 0 ? canvas.height / r.height : 1;\n"
            "      setSlot(2, (e.clientX - r.left) * sx);\n"
            "      setSlot(3, (e.clientY - r.top) * sy);\n"
            "    };\n"
            "    canvas.addEventListener('mousemove', updateMouse);\n"
            "    canvas.addEventListener('mousedown', (e) => { updateMouse(e); setSlot(13, 1); });\n"
            "    canvas.addEventListener('mouseup', () => { setSlot(13, 0); });\n"
            "    canvas.addEventListener('mouseleave', () => { setSlot(13, 0); });\n"
            "  }\n"
            "  if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {\n"
            "    window.addEventListener('keydown', (e) => {\n"
            "      setSlot(12, e.keyCode || (e.key && e.key.length === 1 ? e.key.charCodeAt(0) : 0));\n"
            "    });\n"
            "    window.addEventListener('keyup', () => { setSlot(12, 0); });\n"
            "  }\n"
            "  if (isDecoy) {\n"
            "    if (typeof instance.exports.fir_decoy_frame === 'function') {\n"
            "      instance.exports.fir_decoy_frame(0n, domainHash);\n"
            "    } else if (typeof instance.exports.decoy_render === 'function') {\n"
            "      instance.exports.decoy_render();\n"
            "    }\n"
            "  } else {\n"
            "    if (typeof instance.exports.fir_entry === 'function') {\n"
            "      instance.exports.fir_entry(domainHash);\n"
            "    }\n"
            "    if (typeof instance.exports.fir_frame === 'function') {\n"
            "      let tick = 0n;\n"
            "      function step() {\n"
            "        instance.exports.fir_frame(tick++, domainHash);\n"
            "        if (typeof requestAnimationFrame === 'function') requestAnimationFrame(step);\n"
            "      }\n"
            "      if (typeof requestAnimationFrame === 'function') requestAnimationFrame(step);\n"
            "      else instance.exports.fir_frame(0n, domainHash);\n"
            "    }\n"
            "  }\n"
            "})();\n",
            lurl,
            bin_id_hex,
            (const char *)_js_el,
            (const char *)_js_ml);
        if (n <= 0 || (size_t)n >= sizeof(loader_buf)) return -1;
        if (wasm_write_bytes(path, loader_buf, (size_t)n) != 0) return -1;
    }

    if (lease_url && lease_url[0] != '\0') {
        if (wasm_write_lease_proxy_py(dir) != 0) return -1;
    }

    /* 3. index.html (brand-neutral under --fir-shield; responsive canvas + loader.js only) */
    snprintf(path, sizeof(path), "%s/index.html", dir);
    if (fir_shield) {
        if (wasm_write_bytes(path, WASM_INDEX_HTML_SHIELD, sizeof(WASM_INDEX_HTML_SHIELD) - 1) != 0) return -1;
    } else {
        if (wasm_write_bytes(path, WASM_INDEX_HTML_PLAIN, sizeof(WASM_INDEX_HTML_PLAIN) - 1) != 0) return -1;
    }
    return 0;
}

/*
 * Emit thin Web Enclave bundle for `--target wasm32 --fir-enclave`:
 *   - 233B decoy-only app.wasm (0 bytes of secret code)
 *   - loader.js exporting window.judeccaEnclaveCall(fnId, args) via
 *     GET LEASE_URL + '/challenge' -> POST '/api/rpc-proof' -> POST LEASE_URL + '/rpc'
 *   - lease_proxy_example.py (backend helper)
 *   - index.html
 */
static int fir_emit_wasm_web_enclave(const char *web_out_dir, const char *out_wasm,
                                     const uint8_t bin_id[32], const char *lease_url) {
    if (!web_out_dir || !web_out_dir[0] || !bin_id || !lease_url || !lease_url[0]) {
        fprintf(stderr, "wasm-enclave: --web-out <dir> and --fir-lease <url> are required\n");
        return 1;
    }
    if (wasm_validate_lease_url(lease_url) != 0) {
        fprintf(stderr, "wasm-enclave: invalid lease URL '%s' (expected http:// or https://)\n", lease_url);
        return 1;
    }
    if (wasm_mkdir_p(web_out_dir) != 0) {
        fprintf(stderr, "wasm-enclave: failed to create web-out directory '%s'\n", web_out_dir);
        return 1;
    }

    WasmBuf decoy;
    wasm_buf_init(&decoy);
    if (wasm_emit_decoy_module(&decoy) != 0 || decoy.oom || decoy.len < 8u) {
        fprintf(stderr, "wasm-enclave: failed to emit decoy app.wasm\n");
        wasm_buf_free(&decoy);
        return 1;
    }

    char bin_id_hex[65];
    if (fir_2fa_hex_encode(bin_id, 32u, bin_id_hex, sizeof(bin_id_hex)) != 0) {
        wasm_buf_free(&decoy);
        return 1;
    }

    char path[4096];
    snprintf(path, sizeof(path), "%s/app.wasm", web_out_dir);
    if (wasm_write_bytes(path, decoy.data, decoy.len) != 0) {
        wasm_buf_free(&decoy);
        return 1;
    }
    if (out_wasm && out_wasm[0] != '\0') {
        if (wasm_write_bytes(out_wasm, decoy.data, decoy.len) != 0) {
            wasm_buf_free(&decoy);
            return 1;
        }
    }

    char loader_buf[12288];
    int n = snprintf(loader_buf, sizeof(loader_buf),
        "/* WebAssembly 1.0 Thin Enclave RPC Loader (0 bytes secret code in browser) */\n"
        "(function () {\n"
        "  const LEASE_URL = (typeof window !== 'undefined' && window.FIR_LEASE_URL)\n"
        "    ? String(window.FIR_LEASE_URL).replace(/\\/+$/, '')\n"
        "    : '%s'.replace(/\\/+$/, '');\n"
        "  const BIN_ID_HEX = '%s';\n"
        "  async function judeccaEnclaveCall(fnId, args) {\n"
        "    if (!LEASE_URL) throw new Error('missing lease URL');\n"
        "    const fid = Number(fnId);\n"
        "    if (!Number.isInteger(fid) || fid < 0 || fid > 0xffffffff) {\n"
        "      throw new Error('invalid fnId');\n"
        "    }\n"
        "    const normArgs = Array.isArray(args)\n"
        "      ? args.map((v) => (typeof v === 'bigint' ? v.toString() : String(v)))\n"
        "      : [];\n"
        "    const RPC_PROOF_URL = (typeof window !== 'undefined' && window.__JUDECCA_RPC_PROOF_URL__)\n"
        "      ? window.__JUDECCA_RPC_PROOF_URL__\n"
        "      : '/api/rpc-proof';\n"
        "    const chResp = await fetch(LEASE_URL + '/challenge', { method: 'GET', mode: 'cors' });\n"
        "    if (!chResp.ok) throw new Error('challenge failed: ' + chResp.status);\n"
        "    const ch = await chResp.json();\n"
        "    if (!ch || !ch.nonce) throw new Error('missing challenge nonce');\n"
        "    const prResp = await fetch(RPC_PROOF_URL, {\n"
        "      method: 'POST',\n"
        "      credentials: 'include',\n"
        "      headers: { 'Content-Type': 'application/json' },\n"
        "      body: JSON.stringify({ nonce: ch.nonce, bin_id: BIN_ID_HEX })\n"
        "    });\n"
        "    if (!prResp.ok) throw new Error('rpc proof failed: ' + prResp.status);\n"
        "    const pr = await prResp.json();\n"
        "    if (!pr || typeof pr.proof !== 'string') throw new Error('invalid rpc proof');\n"
        "    const rpcReq = {\n"
        "      nonce: ch.nonce,\n"
        "      bin_id: BIN_ID_HEX,\n"
        "      proof: pr.proof,\n"
        "      fn_id: fid,\n"
        "      args: normArgs\n"
        "    };\n"
        "    if (typeof pr.user_id === 'string' && pr.user_id.length > 0) {\n"
        "      rpcReq.user_id = pr.user_id;\n"
        "    }\n"
        "    const rpcResp = await fetch(LEASE_URL + '/rpc', {\n"
        "      method: 'POST',\n"
        "      mode: 'cors',\n"
        "      headers: { 'Content-Type': 'application/json' },\n"
        "      body: JSON.stringify(rpcReq)\n"
        "    });\n"
        "    const rpc = await rpcResp.json();\n"
        "    if (!rpcResp.ok || !rpc || !rpc.ok) {\n"
        "      throw new Error((rpc && rpc.error) ? String(rpc.error) : ('rpc failed: ' + rpcResp.status));\n"
        "    }\n"
        "    return rpc;\n"
        "  }\n"
        "  if (typeof window !== 'undefined') {\n"
        "    window.judeccaEnclaveCall = judeccaEnclaveCall;\n"
        "    window.__JUDECCA_ENCLAVE_BIN_ID__ = BIN_ID_HEX;\n"
        "  }\n"
        "  (async function () {\n"
        "    try {\n"
        "      const canvas = (typeof document !== 'undefined' && document) ? (document.getElementById('app-canvas') || document.querySelector('canvas')) : null;\n"
        "      const ctx = canvas ? canvas.getContext('2d') : null;\n"
        "      function rgbHex(rgb) { return '#' + ((rgb >>> 0) & 0xffffff).toString(16).padStart(6, '0'); }\n"
        "      const imports = {\n"
        "        env: {\n"
        "          web_clear(rgb) { if (!ctx) return; ctx.fillStyle = rgbHex(rgb); ctx.fillRect(0, 0, canvas.width, canvas.height); },\n"
        "          web_rect(x, y, w, h, rgb) { if (!ctx) return; ctx.fillStyle = rgbHex(rgb); ctx.fillRect(x, y, w, h); },\n"
        "          web_text(x, y, val, rgb) { if (!ctx) return; ctx.fillStyle = rgbHex(rgb); ctx.font = 'bold 14px monospace'; ctx.textBaseline = 'top'; ctx.fillText(val.toString(), x, y); }\n"
        "        }\n"
        "      };\n"
        "      const dResp = await fetch('app.wasm');\n"
        "      if (!dResp.ok) return;\n"
        "      const { instance } = await WebAssembly.instantiate(await dResp.arrayBuffer(), imports);\n"
        "      if (typeof instance.exports.fir_decoy_frame === 'function') instance.exports.fir_decoy_frame(0n, 0n);\n"
        "      else if (typeof instance.exports.decoy_render === 'function') instance.exports.decoy_render();\n"
        "    } catch (_e) {}\n"
        "  })();\n"
        "})();\n",
        lease_url,
        bin_id_hex);
    if (n <= 0 || (size_t)n >= sizeof(loader_buf)) {
        wasm_buf_free(&decoy);
        return 1;
    }

    snprintf(path, sizeof(path), "%s/loader.js", web_out_dir);
    if (wasm_write_bytes(path, loader_buf, (size_t)n) != 0) {
        wasm_buf_free(&decoy);
        return 1;
    }

    if (wasm_write_lease_proxy_py(web_out_dir) != 0) {
        wasm_buf_free(&decoy);
        return 1;
    }

    snprintf(path, sizeof(path), "%s/index.html", web_out_dir);
    if (wasm_write_bytes(path, WASM_INDEX_HTML_SHIELD, sizeof(WASM_INDEX_HTML_SHIELD) - 1) != 0) {
        wasm_buf_free(&decoy);
        return 1;
    }

    printf("built wasm32 web enclave: %s (app.wasm=%zuB [decoy], bin_id=%s)\n",
           web_out_dir, decoy.len, bin_id_hex);
    wasm_buf_free(&decoy);
    return 0;
}

int fir_build_wasm_v4(const char *in_path, const char *out_wasm, const char *web_out_dir,
                      int fir_shield, const char *lease_url, const char *key_hex,
                      const char *wasm_bundle_out, const char *enclave_sign_key_hex) {
    FILE *f = fopen(in_path, "rb");
    if (!f) {
        fprintf(stderr, "wasm: failed to open '%s': %s\n", in_path, strerror(errno));
        return 1;
    }
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return 1; }
    long sz = ftell(f);
    if (sz < 0) { fclose(f); return 1; }
    rewind(f);

    char *src = (char *)malloc((size_t)sz + 1);
    if (!src) { fclose(f); return 1; }
    size_t nread = fread(src, 1, (size_t)sz, f);
    int ferr = ferror(f);
    fclose(f);
    if (ferr || nread != (size_t)sz) {
        fprintf(stderr, "wasm: failed to read '%s'\n", in_path);
        free(src);
        return 1;
    }
    src[nread] = '\0';
    {
        uint8_t *vsrc = NULL;
        size_t vlen = 0u;
        if (fir_variant_preprocess_surface(in_path, (const uint8_t *)src, nread, &vsrc, &vlen) != 0) {
            free(src);
            return 1;
        }
        if (vsrc) {
            free(src);
            src = (char *)vsrc;
            nread = vlen;
        }
        uint8_t *dsrc = NULL;
        size_t dlen = 0u;
        FirSurfaceDiag sdiag;
        if (fir_surface_desugar_jds(in_path, (const uint8_t *)src, nread, &dsrc, &dlen, &sdiag) != 0) {
            fir_surface_print_diag(in_path, &sdiag);
            free(src);
            return 1;
        }
        if (dsrc) {
            free(src);
            src = (char *)dsrc;
            nread = dlen;
        }
    }

    WasmBuf real_wasm;
    wasm_buf_init(&real_wasm);
    FirWasmWmMeta wm_meta;
    memset(&wm_meta, 0, sizeof(wm_meta));
    uint64_t forge_id = 0;
    char err_msg[256];
    err_msg[0] = '\0';

    if (fir_compile_to_wasm_v5(src, nread, fir_shield, &real_wasm, &forge_id,
                               fir_shield ? &wm_meta : NULL,
                               err_msg, sizeof(err_msg)) != 0 ||
        real_wasm.oom || real_wasm.len < 8u) {
        fprintf(stderr, "wasm compile error (%s): %s\n", in_path, err_msg[0] ? err_msg : "wasm emit failed");
        free(src);
        wasm_buf_free(&real_wasm);
        return 1;
    }
    free(src);

    int has_web_out = (web_out_dir && web_out_dir[0] != '\0') ? 1 : 0;
    int has_out_wasm = (out_wasm && out_wasm[0] != '\0') ? 1 : 0;

    WasmBuf out_bin;
    wasm_buf_init(&out_bin);
    uint8_t bin_id[32];
    memset(bin_id, 0, sizeof(bin_id));
    char bin_id_hex[65];
    bin_id_hex[0] = '\0';
    char bundle_path[4096];
    bundle_path[0] = '\0';

    const WasmBuf *emit_wasm = &real_wasm;
    if (fir_shield) {
        if (wasm_bundle_out && wasm_bundle_out[0] != '\0') {
            int bn = snprintf(bundle_path, sizeof(bundle_path), "%s", wasm_bundle_out);
            if (bn <= 0 || (size_t)bn >= sizeof(bundle_path)) {
                fprintf(stderr, "wasm shield error: --wasm-bundle-out path too long\n");
                fir_2fa_memzero(real_wasm.data, real_wasm.len);
                wasm_buf_free(&real_wasm);
                return 1;
            }
        } else if (has_web_out) {
            if (wasm_mkdir_p(web_out_dir) != 0) {
                fprintf(stderr, "wasm: failed to create web-out directory '%s'\n", web_out_dir);
                fir_2fa_memzero(real_wasm.data, real_wasm.len);
                wasm_buf_free(&real_wasm);
                return 1;
            }
            int bn = snprintf(bundle_path, sizeof(bundle_path), "%s/server_only.firwasm", web_out_dir);
            if (bn <= 0 || (size_t)bn >= sizeof(bundle_path)) {
                fprintf(stderr, "wasm shield error: web-out path too long\n");
                fir_2fa_memzero(real_wasm.data, real_wasm.len);
                wasm_buf_free(&real_wasm);
                return 1;
            }
        } else if (has_out_wasm) {
            int bn = snprintf(bundle_path, sizeof(bundle_path), "%s.firwasm", out_wasm);
            if (bn <= 0 || (size_t)bn >= sizeof(bundle_path)) {
                fprintf(stderr, "wasm shield error: output path too long\n");
                fir_2fa_memzero(real_wasm.data, real_wasm.len);
                wasm_buf_free(&real_wasm);
                return 1;
            }
        } else {
            fprintf(stderr, "wasm shield error: missing output path\n");
            fir_2fa_memzero(real_wasm.data, real_wasm.len);
            wasm_buf_free(&real_wasm);
            return 1;
        }

        int bwrc = wasm_write_stream_bundle_v5(&real_wasm, &wm_meta, key_hex, enclave_sign_key_hex,
                                               bundle_path, bin_id, err_msg, sizeof(err_msg));
        fir_2fa_memzero(&wm_meta, sizeof(wm_meta));
        if (bwrc != 0) {
            fprintf(stderr, "wasm shield error (%s): %s\n", in_path, err_msg[0] ? err_msg : "bundle seal failed");
            fir_2fa_memzero(real_wasm.data, real_wasm.len);
            wasm_buf_free(&real_wasm);
            return 1;
        }
        fir_2fa_memzero(real_wasm.data, real_wasm.len);
        wasm_buf_free(&real_wasm);

        if (wasm_emit_decoy_module(&out_bin) != 0 || out_bin.oom || out_bin.len < 8u) {
            fprintf(stderr, "wasm shield error (%s): failed to emit decoy app.wasm\n", in_path);
            wasm_buf_free(&out_bin);
            return 1;
        }
        (void)fir_2fa_hex_encode(bin_id, sizeof(bin_id), bin_id_hex, sizeof(bin_id_hex));
        emit_wasm = &out_bin;
    }

    if (has_out_wasm) {
        if (wasm_write_bytes(out_wasm, emit_wasm->data, emit_wasm->len) != 0) {
            wasm_buf_free(&real_wasm);
            wasm_buf_free(&out_bin);
            return 1;
        }
    }

    if (has_web_out) {
        if (wasm_emit_web_bundle_ex(web_out_dir, emit_wasm, fir_shield,
                                    fir_shield ? bin_id_hex : NULL, lease_url) != 0) {
            wasm_buf_free(&real_wasm);
            wasm_buf_free(&out_bin);
            return 1;
        }
    }

    if (fir_shield) {
        fprintf(stderr,
            "note: %s is a signed server-only WASM stream bundle (bin_id=%s). "
            "Do NOT serve it from your public webroot; move it to your backend and run: "
            "firl-web-serve --wasm-bundle %s\n",
            bundle_path, bin_id_hex, bundle_path);
        fflush(stderr);
    }

    if (has_web_out) {
        if (fir_shield) {
            printf("built wasm32 web bundle: %s (app.wasm=%zuB [decoy], server_bundle=%s, bin_id=%s, forge_id=0x%016llx, shield=stream-v5)\n",
                   web_out_dir, emit_wasm->len, bundle_path, bin_id_hex,
                   (unsigned long long)forge_id);
        } else {
            printf("built wasm32 web bundle: %s (app.wasm=%zuB, forge_id=0x%016llx)\n",
                   web_out_dir, emit_wasm->len, (unsigned long long)forge_id);
        }
    } else if (has_out_wasm) {
        if (fir_shield) {
            printf("built wasm32 binary: %s (%zuB [decoy], server_bundle=%s, bin_id=%s, forge_id=0x%016llx, shield=stream-v5)\n",
                   out_wasm, emit_wasm->len, bundle_path, bin_id_hex,
                   (unsigned long long)forge_id);
        } else {
            printf("built wasm32 binary: %s (%zuB, forge_id=0x%016llx)\n",
                   out_wasm, emit_wasm->len, (unsigned long long)forge_id);
        }
    }

    wasm_buf_free(&real_wasm);
    wasm_buf_free(&out_bin);
    return 0;
}

int fir_build_wasm_ex(const char *in_path, const char *out_wasm, const char *web_out_dir,
                      int fir_shield, const char *lease_url, const char *key_hex) {
    return fir_build_wasm_v4(in_path, out_wasm, web_out_dir, fir_shield, lease_url, key_hex, NULL, NULL);
}

/* Append a W3C WebAssembly 1.0 Custom Section (section id = 0) with unsigned
 * LEB128 section & name lengths to an existing .wasm binary on disk.
 * Returns 0 on success, -1 on validation or I/O error.
 */
int fir_wasm_append_custom_section(const char *wasm_path, const char *sec_name,
                                   const uint8_t *payload, size_t payload_len) {
    if (!wasm_path || wasm_path[0] == '\0' || !sec_name || sec_name[0] == '\0') {
        return -1;
    }
    if (payload_len > 0 && !payload) {
        return -1;
    }
    size_t name_len = strlen(sec_name);
    if (name_len > (1U << 20) || payload_len > (64U << 20)) {
        return -1;
    }

    FILE *f = fopen(wasm_path, "r+b");
    if (!f) {
        return -1;
    }
    static const uint8_t WASM_MAGIC[8] = {
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00
    };
    uint8_t hdr[8];
    if (fread(hdr, 1, sizeof(hdr), f) != sizeof(hdr) ||
        memcmp(hdr, WASM_MAGIC, sizeof(WASM_MAGIC)) != 0) {
        fclose(f);
        return -1;
    }

    WasmBuf body, sec;
    wasm_buf_init(&body);
    wasm_buf_init(&sec);
    wasm_buf_str(&body, sec_name);
    if (payload_len > 0) {
        wasm_buf_append(&body, payload, payload_len);
    }
    if (body.oom || body.len < name_len + payload_len) {
        wasm_buf_free(&body);
        fclose(f);
        return -1;
    }
    wasm_emit_section(&sec, 0x00, &body);
    wasm_buf_free(&body);
    if (sec.oom || sec.len < 2u + name_len + payload_len) {
        wasm_buf_free(&sec);
        fclose(f);
        return -1;
    }

    int rc = 0;
    if (fseek(f, 0, SEEK_END) != 0 ||
        fwrite(sec.data, 1, sec.len, f) != sec.len ||
        fflush(f) != 0) {
        rc = -1;
    }
    wasm_buf_free(&sec);
    if (fclose(f) != 0) {
        rc = -1;
    }
    return rc;
}

int fir_build_wasm(const char *in_path, const char *out_path, const char *web_out_dir) {
    return fir_build_wasm_ex(in_path, out_path, web_out_dir, 0, NULL, NULL);
}

#endif /* JUDECCA_FIR_WASM_EMIT_C */
