/* JUDECCA FIR v1.3.0 — Personal Build-Bound Source Semantics & Compile-Time String Encryption (C99)
 *
 * Self-contained single-file module (header-guarded for direct #include in selfhost_driver.c
 * and fir_stdlib_bridge.c).
 *
 * Feature 1: Personal Build-Bound Source Semantics (forge-bind / forge-unbind)
 *   - fir_forge_derive_fp(seed_hex)
 *   - fir_forge_bind_file(in_path, out_path, build_fp)
 *   - fir_forge_unbind_file(in_path, out_path, build_fp)
 *   - fir_forge_unbind_to_temp(in_path, build_fp, out_tmp_path, cap)
 *
 * Feature 2: Compile-Time String Literal Encryption (--enc-strings)
 *   - fir_enc_strings_c_file(c_path, seed)
 */

#ifndef FIR_FORGE_BIND_C_INCLUDED
#define FIR_FORGE_BIND_C_INCLUDED

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include <ctype.h>
#include <fcntl.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif

#define FIR_FB_MARKER        "// @judecca-forge-bound"
#define FIR_FB_MARKER_LEN    23U
#define FIR_FB_HEADER_LINE   "// @judecca-forge-bound v1\n"
#define FIR_FB_HEADER_V2     "// @judecca-forge-bound v2\n"
#define FIR_FB_MAX_FN_NAME   128U

/* --------------------------------------------------------------------------
 * Internal Hash / Mixing / Self-Contained SHA-256 Primitives
 * -------------------------------------------------------------------------- */

static void fir_fb_memzero(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0;
    }
}

typedef struct {
    uint32_t state[8];
    uint64_t total_len;
    uint8_t  buf[64];
    size_t   buflen;
} FirFbSha256Ctx;

static uint32_t fir_fb_rotr32(uint32_t x, unsigned int n) {
    return (x >> n) | (x << (32U - n));
}

static void fir_fb_sha256_compress(uint32_t state[8], const uint8_t block[64]) {
    static const uint32_t k[64] = {
        0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
        0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
        0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
        0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
        0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
        0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
        0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
        0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
        0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
        0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
        0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
        0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
        0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
        0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
        0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
        0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
    };
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[i * 4] << 24) |
               ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) |
               ((uint32_t)block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = fir_fb_rotr32(w[i - 15], 7U) ^ fir_fb_rotr32(w[i - 15], 18U) ^ (w[i - 15] >> 3U);
        uint32_t s1 = fir_fb_rotr32(w[i - 2], 17U) ^ fir_fb_rotr32(w[i - 2], 19U) ^ (w[i - 2] >> 10U);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = fir_fb_rotr32(e, 6U) ^ fir_fb_rotr32(e, 11U) ^ fir_fb_rotr32(e, 25U);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + k[i] + w[i];
        uint32_t S0 = fir_fb_rotr32(a, 2U) ^ fir_fb_rotr32(a, 13U) ^ fir_fb_rotr32(a, 22U);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;
        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
    fir_fb_memzero(w, sizeof(w));
}

static void fir_fb_sha256_init(FirFbSha256Ctx *ctx) {
    ctx->state[0] = 0x6a09e667U; ctx->state[1] = 0xbb67ae85U;
    ctx->state[2] = 0x3c6ef372U; ctx->state[3] = 0xa54ff53aU;
    ctx->state[4] = 0x510e527fU; ctx->state[5] = 0x9b05688cU;
    ctx->state[6] = 0x1f83d9abU; ctx->state[7] = 0x5be0cd19U;
    ctx->total_len = 0;
    ctx->buflen = 0;
}

static void fir_fb_sha256_update(FirFbSha256Ctx *ctx, const uint8_t *data, size_t len) {
    if (!data || len == 0) return;
    ctx->total_len += (uint64_t)len;
    size_t off = 0;
    if (ctx->buflen > 0U && ctx->buflen < 64U) {
        size_t take = 64U - ctx->buflen;
        if (take > len) take = len;
        memcpy(ctx->buf + ctx->buflen, data, take);
        ctx->buflen += take;
        off += take;
        if (ctx->buflen == 64U) {
            fir_fb_sha256_compress(ctx->state, ctx->buf);
            ctx->buflen = 0U;
        }
    }
    while (off + 64U <= len) {
        fir_fb_sha256_compress(ctx->state, data + off);
        off += 64U;
    }
    if (off < len) {
        size_t rem = len - off;
        memcpy(ctx->buf, data + off, rem);
        ctx->buflen = rem;
    }
}

static void fir_fb_sha256_final(FirFbSha256Ctx *ctx, uint8_t out[32]) {
    uint64_t bits = ctx->total_len * 8ULL;
    ctx->buf[ctx->buflen++] = 0x80U;
    if (ctx->buflen > 56U) {
        while (ctx->buflen < 64U) ctx->buf[ctx->buflen++] = 0;
        fir_fb_sha256_compress(ctx->state, ctx->buf);
        ctx->buflen = 0;
    }
    while (ctx->buflen < 56U) ctx->buf[ctx->buflen++] = 0;
    for (int i = 0; i < 8; i++) {
        ctx->buf[56 + i] = (uint8_t)(bits >> (56 - i * 8));
    }
    fir_fb_sha256_compress(ctx->state, ctx->buf);
    for (int i = 0; i < 8; i++) {
        out[i * 4]     = (uint8_t)(ctx->state[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(ctx->state[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(ctx->state[i] >> 8);
        out[i * 4 + 3] = (uint8_t)(ctx->state[i]);
    }
    fir_fb_memzero(ctx, sizeof(*ctx));
}

static uint64_t fir_fb_fnv1a64(const char *s) {
    uint64_t h = 14695981039346656037ULL;
    if (!s) return h;
    for (const unsigned char *p = (const unsigned char *)s; *p; ++p) {
        h ^= (uint64_t)(*p);
        h *= 1099511628211ULL;
    }
    return h;
}

static uint64_t fir_fb_splitmix64(uint64_t x) {
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

static uint32_t fir_fb_lit_mask(uint64_t build_fp, const char *fn_name, uint64_t lit_idx) {
    return (uint32_t)(fir_fb_splitmix64(
        build_fp ^ fir_fb_fnv1a64(fn_name) ^ (lit_idx * 0x9e3779b97f4a7c15ULL)
    ) & 0x7FFFU);
}

static uint32_t fir_fb_lit_mask_v2(const uint8_t key32[32], const char *fn_name, uint64_t lit_idx) {
    FirFbSha256Ctx ctx;
    uint8_t dig[32];
    uint8_t idx_le[8];
    for (int b = 0; b < 8; b++) {
        idx_le[b] = (uint8_t)((lit_idx >> (b * 8)) & 0xFFU);
    }
    fir_fb_sha256_init(&ctx);
    fir_fb_sha256_update(&ctx, (const uint8_t *)"JUDECCA-FORGE-MASK-V2", 21U);
    fir_fb_sha256_update(&ctx, key32, 32U);
    if (fn_name && fn_name[0]) {
        fir_fb_sha256_update(&ctx, (const uint8_t *)fn_name, strlen(fn_name));
    }
    uint8_t sep = 0;
    fir_fb_sha256_update(&ctx, &sep, 1U);
    fir_fb_sha256_update(&ctx, idx_le, 8U);
    fir_fb_sha256_final(&ctx, dig);
    uint32_t m = ((uint32_t)dig[0] | ((uint32_t)dig[1] << 8)) & 0x7FFFU;
    fir_fb_memzero(dig, sizeof(dig));
    return m;
}

/* --------------------------------------------------------------------------
 * Dynamic Byte Buffer & File I/O Helpers
 * -------------------------------------------------------------------------- */

typedef struct {
    char  *data;
    size_t len;
    size_t cap;
    int    oom;
} FirFbBuf;

static void fir_fb_buf_init(FirFbBuf *b) {
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
    b->oom = 0;
}

static void fir_fb_buf_free(FirFbBuf *b) {
    free(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
    b->oom = 0;
}

static int fir_fb_buf_reserve(FirFbBuf *b, size_t extra) {
    if (b->oom) return 0;
    if (extra > SIZE_MAX - b->len - 1U) {
        b->oom = 1;
        return 0;
    }
    size_t need = b->len + extra + 1U;
    if (need <= b->cap) return 1;
    size_t ncap = b->cap ? b->cap : 1024U;
    while (ncap < need) {
        if (ncap > SIZE_MAX / 2U) {
            ncap = need;
            break;
        }
        ncap *= 2U;
    }
    char *nd = (char *)realloc(b->data, ncap);
    if (!nd) {
        b->oom = 1;
        return 0;
    }
    b->data = nd;
    b->cap = ncap;
    return 1;
}

static void fir_fb_buf_append(FirFbBuf *b, const char *s, size_t n) {
    if (n == 0 || b->oom) return;
    if (!fir_fb_buf_reserve(b, n)) return;
    memcpy(b->data + b->len, s, n);
    b->len += n;
    b->data[b->len] = '\0';
}

static void fir_fb_buf_append_cstr(FirFbBuf *b, const char *s) {
    if (!s) return;
    fir_fb_buf_append(b, s, strlen(s));
}

static void fir_fb_buf_append_ch(FirFbBuf *b, char c) {
    fir_fb_buf_append(b, &c, 1U);
}

static char *fir_fb_read_file(const char *path, size_t *out_len) {
    if (!path) return NULL;
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return NULL;
    }
    long sz = ftell(f);
    if (sz < 0) {
        fclose(f);
        return NULL;
    }
    if (fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        return NULL;
    }
    size_t ulen = (size_t)sz;
    char *buf = (char *)malloc(ulen + 1U);
    if (!buf) {
        fclose(f);
        return NULL;
    }
    if (ulen > 0 && fread(buf, 1U, ulen, f) != ulen) {
        free(buf);
        fclose(f);
        return NULL;
    }
    buf[ulen] = '\0';
    fclose(f);
    if (out_len) *out_len = ulen;
    return buf;
}

static int fir_fb_write_file_flags(const char *path, const char *data, size_t len, int use_excl) {
    if (!path) return -1;
    int flags = O_WRONLY | O_CREAT | O_NOFOLLOW | (use_excl ? O_EXCL : O_TRUNC);
    int fd = open(path, flags, 0600);
    if (fd < 0) return -1;
    FILE *f = fdopen(fd, "wb");
    if (!f) {
        close(fd);
        return -1;
    }
    if (len > 0 && fwrite(data, 1U, len, f) != len) {
        fclose(f);
        return -1;
    }
    if (fclose(f) != 0) return -1;
    return 0;
}

static int fir_fb_write_file(const char *path, const char *data, size_t len) {
    return fir_fb_write_file_flags(path, data, len, 0);
}

static int fir_fb_is_ident_start(unsigned char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_';
}

static int fir_fb_is_ident_cont(unsigned char c) {
    return fir_fb_is_ident_start(c) || (c >= '0' && c <= '9');
}

static int fir_fb_is_digit(unsigned char c) {
    return (c >= '0' && c <= '9');
}

static int fir_fb_hex_val(unsigned char c) {
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return (int)(c - 'A' + 10);
    return -1;
}

/* ==========================================================================
 * FEATURE 1: Personal Build-Bound Source Semantics (forge-bind / forge-unbind)
 * ========================================================================== */

uint64_t fir_forge_derive_fp(const char *seed_hex) {
    uint64_t h = fir_fb_fnv1a64(seed_hex ? seed_hex : "");
    return fir_fb_splitmix64(h ^ 0x4a55444543434131ULL);
}

/* Skip whitespace and comments when peeking ahead for function header syntax. */
static size_t fir_fb_skip_ws_comments(const char *src, size_t len, size_t pos) {
    while (pos < len) {
        unsigned char c = (unsigned char)src[pos];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            pos++;
            continue;
        }
        if (c == '/' && pos + 1U < len && src[pos + 1U] == '/') {
            pos += 2U;
            while (pos < len && src[pos] != '\n') pos++;
            continue;
        }
        if (c == '/' && pos + 1U < len && src[pos + 1U] == '*') {
            pos += 2U;
            while (pos + 1U < len && !(src[pos] == '*' && src[pos + 1U] == '/')) pos++;
            if (pos + 1U < len) pos += 2U;
            else pos = len;
            continue;
        }
        break;
    }
    return pos;
}

static int fir_fb_has_marker(const char *src, size_t len) {
    if (len < FIR_FB_MARKER_LEN || memcmp(src, FIR_FB_MARKER, FIR_FB_MARKER_LEN) != 0) return 0;
    if (len == FIR_FB_MARKER_LEN) return 1;
    char c = src[FIR_FB_MARKER_LEN];
    return (c == ' ' || c == '\t' || c == '\r' || c == '\n');
}

/* Detect bound header version: 0 = unbound, 1 = v1, 2 = v2, -1 = unknown future version. */
static int fir_fb_detect_version(const char *src, size_t len) {
    if (!fir_fb_has_marker(src, len)) return 0;
    size_t p = FIR_FB_MARKER_LEN;
    while (p < len && (src[p] == ' ' || src[p] == '\t')) p++;
    if (p >= len || src[p] == '\r' || src[p] == '\n') return 1;
    size_t vs = p;
    while (p < len && src[p] != ' ' && src[p] != '\t' && src[p] != '\r' && src[p] != '\n') p++;
    size_t vl = p - vs;
    if (vl == 2U && memcmp(src + vs, "v1", 2U) == 0) return 1;
    if (vl == 2U && memcmp(src + vs, "v2", 2U) == 0) return 2;
    return -1;
}

static int fir_fb_parse_seed_hex64(const char *seed_hex64, uint8_t out_seed[32]) {
    if (!seed_hex64) return -1;
    if (strlen(seed_hex64) != 64U) return -1;
    for (size_t i = 0; i < 32U; i++) {
        int hi = fir_fb_hex_val((unsigned char)seed_hex64[i * 2U]);
        int lo = fir_fb_hex_val((unsigned char)seed_hex64[i * 2U + 1U]);
        if (hi < 0 || lo < 0) {
            fir_fb_memzero(out_seed, 32U);
            return -1;
        }
        out_seed[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static int fir_fb_derive_v2_key_and_pubid(const char *seed_hex64, uint8_t out_key[32], uint64_t *out_pub_id) {
    uint8_t raw_seed[32];
    if (fir_fb_parse_seed_hex64(seed_hex64, raw_seed) != 0) return -1;

    FirFbSha256Ctx ctx;
    fir_fb_sha256_init(&ctx);
    fir_fb_sha256_update(&ctx, (const uint8_t *)"JUDECCA-FORGE-BIND-V2", 21U);
    fir_fb_sha256_update(&ctx, raw_seed, 32U);
    fir_fb_sha256_final(&ctx, out_key);
    fir_fb_memzero(raw_seed, sizeof(raw_seed));

    if (out_pub_id) {
        uint8_t pub_dig[32];
        fir_fb_sha256_init(&ctx);
        fir_fb_sha256_update(&ctx, (const uint8_t *)"JUDECCA-FORGE-PUBID-V2", 22U);
        fir_fb_sha256_update(&ctx, out_key, 32U);
        fir_fb_sha256_final(&ctx, pub_dig);
        uint64_t pid = 0;
        for (int i = 0; i < 8; i++) {
            pid = (pid << 8) | (uint64_t)pub_dig[i];
        }
        *out_pub_id = pid;
        fir_fb_memzero(pub_dig, sizeof(pub_dig));
    }
    return 0;
}

/* Core symmetric XOR transform supporting both v1 (build_fp) and v2 (256-bit key32). */
static int fir_fb_transform_file_ex(
    const char *in_path,
    const char *out_path,
    int version,
    uint64_t build_fp,
    const uint8_t key32[32],
    int is_bind,
    int use_excl
) {
    if (!in_path || !out_path) return -1;
    if (version == 2 && !key32) return -1;

    size_t src_len = 0;
    char *src = fir_fb_read_file(in_path, &src_len);
    if (!src) return -1;

    int existing_ver = fir_fb_detect_version(src, src_len);
    if (existing_ver < 0) {
        free(src);
        return -1;
    }
    if (is_bind && version == 2 && existing_ver != 0) {
        /* Refuse double-binding an already-bound source file */
        free(src);
        return -1;
    }

    FirFbBuf out;
    fir_fb_buf_init(&out);
    if (!fir_fb_buf_reserve(&out, src_len + 64U)) {
        free(src);
        return -1;
    }

    size_t i = 0;
    int has_marker = (existing_ver > 0);

    if (is_bind) {
        if (!has_marker) {
            fir_fb_buf_append_cstr(&out, (version == 2) ? FIR_FB_HEADER_V2 : FIR_FB_HEADER_LINE);
        }
    } else {
        if (has_marker) {
            while (i < src_len && src[i] != '\n') i++;
            if (i < src_len && src[i] == '\n') i++;
        }
    }

    int brace_depth = 0;
    int in_fn_body = 0;
    int fn_body_depth = 0;
    int has_pending_fn = 0;
    char pending_fn[FIR_FB_MAX_FN_NAME];
    char cur_fn[FIR_FB_MAX_FN_NAME];
    pending_fn[0] = '\0';
    cur_fn[0] = '\0';
    uint64_t lit_idx = 0;
    char prev_sig_char = '\0';

    while (i < src_len) {
        unsigned char c = (unsigned char)src[i];

        /* Line comment */
        if (c == '/' && i + 1U < src_len && src[i + 1U] == '/') {
            size_t start = i;
            i += 2U;
            while (i < src_len && src[i] != '\n') i++;
            fir_fb_buf_append(&out, src + start, i - start);
            continue;
        }

        /* Block comment */
        if (c == '/' && i + 1U < src_len && src[i + 1U] == '*') {
            size_t start = i;
            i += 2U;
            while (i + 1U < src_len && !(src[i] == '*' && src[i + 1U] == '/')) i++;
            if (i + 1U < src_len) i += 2U;
            else i = src_len;
            fir_fb_buf_append(&out, src + start, i - start);
            continue;
        }

        /* Double-quoted string literal */
        if (c == '"') {
            size_t start = i++;
            while (i < src_len) {
                if (src[i] == '\\' && i + 1U < src_len) {
                    i += 2U;
                    continue;
                }
                if (src[i] == '"') {
                    i++;
                    break;
                }
                i++;
            }
            fir_fb_buf_append(&out, src + start, i - start);
            prev_sig_char = '"';
            continue;
        }

        /* Single-quoted string/char literal */
        if (c == '\'') {
            size_t start = i++;
            while (i < src_len && src[i] != '\n') {
                if (src[i] == '\\' && i + 1U < src_len) {
                    i += 2U;
                    continue;
                }
                if (src[i] == '\'') {
                    i++;
                    break;
                }
                i++;
            }
            fir_fb_buf_append(&out, src + start, i - start);
            prev_sig_char = '\'';
            continue;
        }

        /* Braces track function body scope */
        if (c == '{') {
            brace_depth++;
            if (!in_fn_body && has_pending_fn) {
                in_fn_body = 1;
                fn_body_depth = brace_depth;
                memcpy(cur_fn, pending_fn, sizeof(cur_fn));
                lit_idx = 0;
                has_pending_fn = 0;
            }
            fir_fb_buf_append_ch(&out, '{');
            prev_sig_char = '{';
            i++;
            continue;
        }

        if (c == '}') {
            if (brace_depth > 0) brace_depth--;
            if (in_fn_body && brace_depth < fn_body_depth) {
                in_fn_body = 0;
                cur_fn[0] = '\0';
                lit_idx = 0;
            }
            fir_fb_buf_append_ch(&out, '}');
            prev_sig_char = '}';
            i++;
            continue;
        }

        if (c == ';') {
            if (!in_fn_body && brace_depth == 0) {
                has_pending_fn = 0;
            }
            fir_fb_buf_append_ch(&out, ';');
            prev_sig_char = ';';
            i++;
            continue;
        }

        /* .jud function header: :name<...> or :name{ at brace_depth == 0 */
        if (c == ':' && !in_fn_body && brace_depth == 0 && prev_sig_char != ':') {
            if (i + 1U < src_len && fir_fb_is_ident_start((unsigned char)src[i + 1U])) {
                size_t nstart = i + 1U;
                size_t nend = nstart;
                while (nend < src_len && fir_fb_is_ident_cont((unsigned char)src[nend])) nend++;
                size_t after = fir_fb_skip_ws_comments(src, src_len, nend);
                if (after < src_len && (src[after] == '<' || src[after] == '(' || src[after] == '{')) {
                    size_t nlen = nend - nstart;
                    if (nlen >= FIR_FB_MAX_FN_NAME) nlen = FIR_FB_MAX_FN_NAME - 1U;
                    memcpy(pending_fn, src + nstart, nlen);
                    pending_fn[nlen] = '\0';
                    has_pending_fn = 1;
                }
            }
            fir_fb_buf_append_ch(&out, ':');
            prev_sig_char = ':';
            i++;
            continue;
        }

        /* Identifier (automatically skips u64 / i64 / var123) */
        if (fir_fb_is_ident_start(c)) {
            size_t start = i++;
            while (i < src_len && fir_fb_is_ident_cont((unsigned char)src[i])) i++;
            size_t tok_len = i - start;

            /* Detect `fn <name>(` or `function <name>(` */
            if (!in_fn_body &&
                ((tok_len == 2U && memcmp(src + start, "fn", 2U) == 0) ||
                 (tok_len == 8U && memcmp(src + start, "function", 8U) == 0))) {
                size_t p = fir_fb_skip_ws_comments(src, src_len, i);
                if (p < src_len && fir_fb_is_ident_start((unsigned char)src[p])) {
                    size_t nstart = p;
                    while (p < src_len && fir_fb_is_ident_cont((unsigned char)src[p])) p++;
                    size_t nend = p;
                    size_t after = fir_fb_skip_ws_comments(src, src_len, nend);
                    if (after < src_len && src[after] == '(') {
                        size_t nlen = nend - nstart;
                        if (nlen >= FIR_FB_MAX_FN_NAME) nlen = FIR_FB_MAX_FN_NAME - 1U;
                        memcpy(pending_fn, src + nstart, nlen);
                        pending_fn[nlen] = '\0';
                        has_pending_fn = 1;
                    }
                }
            }

            fir_fb_buf_append(&out, src + start, tok_len);
            prev_sig_char = 'A';
            continue;
        }

        /* Numeric literal token */
        if (fir_fb_is_digit(c)) {
            size_t start = i++;
            int pure_dec = 1;
            while (i < src_len && fir_fb_is_ident_cont((unsigned char)src[i])) {
                if (!fir_fb_is_digit((unsigned char)src[i])) pure_dec = 0;
                i++;
            }
            size_t tok_len = i - start;

            /* Skip floats (3.14, .14), hex/bin/oct/typed (0x..., 10u64), leading zeros (02) */
            int is_float_part = (prev_sig_char == '.') ||
                                (i + 1U < src_len && src[i] == '.' && fir_fb_is_digit((unsigned char)src[i + 1U]));
            int leading_zero = (tok_len > 1U && src[start] == '0');

            if (in_fn_body && pure_dec && !is_float_part && !leading_zero && tok_len <= 10U) {
                uint64_t val = 0;
                for (size_t k = 0; k < tok_len; ++k) {
                    val = val * 10ULL + (uint64_t)(src[start + k] - '0');
                }
                if (val >= 2ULL && val <= 0x7FFFFFFFULL) {
                    uint32_t mask = (version == 2)
                        ? fir_fb_lit_mask_v2(key32, cur_fn, lit_idx)
                        : fir_fb_lit_mask(build_fp, cur_fn, lit_idx);
                    lit_idx++;
                    uint32_t xored = (uint32_t)val ^ mask;
                    /* Preserve exact involution: only replace if xored also lies in [2, 0x7FFFFFFF] */
                    if (xored >= 2U && xored <= 0x7FFFFFFFU) {
                        char numbuf[32];
                        int n = snprintf(numbuf, sizeof(numbuf), "%u", xored);
                        if (n > 0) {
                            fir_fb_buf_append(&out, numbuf, (size_t)n);
                            prev_sig_char = '0';
                            continue;
                        }
                    }
                }
            }

            fir_fb_buf_append(&out, src + start, tok_len);
            prev_sig_char = '0';
            continue;
        }

        /* Default: copy single character */
        fir_fb_buf_append_ch(&out, (char)c);
        if (c != ' ' && c != '\t' && c != '\r' && c != '\n') {
            prev_sig_char = (char)c;
        }
        i++;
    }

    free(src);
    if (out.oom) {
        fir_fb_buf_free(&out);
        return -1;
    }

    int rc = fir_fb_write_file_flags(out_path, out.data ? out.data : "", out.len, use_excl);
    fir_fb_buf_free(&out);
    return rc;
}

static int fir_fb_transform_file(const char *in_path, const char *out_path, uint64_t build_fp, int is_bind, int use_excl) {
    return fir_fb_transform_file_ex(in_path, out_path, 1, build_fp, NULL, is_bind, use_excl);
}

static int fir_fb_probe_file_version(const char *path) {
    if (!path || !path[0]) return 0;
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return -2;
    char probe[64];
    ssize_t n = read(fd, probe, sizeof(probe));
    close(fd);
    if (n < 0) return -2;
    return fir_fb_detect_version(probe, (size_t)n);
}

int fir_forge_is_bound_file(const char *path) {
    int ver = fir_fb_probe_file_version(path);
    return (ver >= 1) ? 1 : 0;
}

int fir_forge_derive_pub_id_v2(const char *seed_hex64, uint64_t *out_pub_id) {
    if (!out_pub_id) return -1;
    uint8_t key32[32];
    int rc = fir_fb_derive_v2_key_and_pubid(seed_hex64, key32, out_pub_id);
    fir_fb_memzero(key32, sizeof(key32));
    return rc;
}

int fir_forge_bind_file_v2(const char *in_path, const char *out_path, const char *seed_hex64, uint64_t *out_pub_id) {
    if (!in_path || !out_path || !seed_hex64) return -1;
    uint8_t key32[32];
    uint64_t pub_id = 0;
    if (fir_fb_derive_v2_key_and_pubid(seed_hex64, key32, &pub_id) != 0) {
        return -1;
    }
    int rc = fir_fb_transform_file_ex(in_path, out_path, 2, 0, key32, 1, 0);
    fir_fb_memzero(key32, sizeof(key32));
    if (rc != 0) return -1;
    if (out_pub_id) *out_pub_id = pub_id;
    return 0;
}

static int fir_forge_unbind_file_auto_flags(const char *in_path, const char *out_path, const char *seed_hex64, int use_excl) {
    if (!in_path || !out_path || !seed_hex64) return -1;
    uint8_t key32[32];
    if (fir_fb_derive_v2_key_and_pubid(seed_hex64, key32, NULL) != 0) {
        return -1;
    }
    int ver = fir_fb_probe_file_version(in_path);
    int rc = -1;
    if (ver == 2) {
        rc = fir_fb_transform_file_ex(in_path, out_path, 2, 0, key32, 0, use_excl);
    } else if (ver == 1) {
        uint64_t fp = fir_forge_derive_fp(seed_hex64);
        rc = fir_fb_transform_file_ex(in_path, out_path, 1, fp, NULL, 0, use_excl);
    }
    fir_fb_memzero(key32, sizeof(key32));
    return rc;
}

int fir_forge_unbind_file_auto(const char *in_path, const char *out_path, const char *seed_hex64) {
    return fir_forge_unbind_file_auto_flags(in_path, out_path, seed_hex64, 0);
}

int fir_forge_unbind_to_temp_auto(
    const char *in_path,
    const char *seed_hex64,
    char *out_tmp,
    size_t cap,
    char *out_dir,
    size_t dir_cap
) {
    if (!in_path || !out_tmp || cap == 0) return -1;
    if (out_tmp != in_path) out_tmp[0] = '\0';
    if (out_dir && dir_cap > 0) out_dir[0] = '\0';

    int ver = fir_fb_probe_file_version(in_path);
    if (ver == 0) return 0;
    if (ver < 0) return -1;
    if (!seed_hex64 || !seed_hex64[0]) return -1;

    const char *base = strrchr(in_path, '/');
    const char *base_bs = strrchr(in_path, '\\');
    if (base_bs && (!base || base_bs > base)) base = base_bs;
    base = base ? (base + 1) : in_path;
    const char *ext = strrchr(base, '.');
    if (!ext || strlen(ext) > 16U) ext = "";

    char dir_tmpl[] = "/tmp/judecca_fbind_XXXXXX";
    char *dir = mkdtemp(dir_tmpl);
    if (!dir) return -1;

    if (out_dir && dir_cap > 0) {
        int dn = snprintf(out_dir, dir_cap, "%s", dir);
        if (dn < 0 || (size_t)dn >= dir_cap) {
            out_dir[0] = '\0';
            rmdir(dir);
            return -1;
        }
    }

    int needed = snprintf(out_tmp, cap, "%s/src%s", dir, ext);
    if (needed < 0 || (size_t)needed >= cap) {
        out_tmp[0] = '\0';
        if (out_dir && dir_cap > 0) out_dir[0] = '\0';
        rmdir(dir);
        return -1;
    }

    if (fir_forge_unbind_file_auto_flags(in_path, out_tmp, seed_hex64, 1) != 0) {
        unlink(out_tmp);
        rmdir(dir);
        out_tmp[0] = '\0';
        if (out_dir && dir_cap > 0) out_dir[0] = '\0';
        return -1;
    }
    return 1;
}

int fir_forge_bind_file(const char *in_path, const char *out_path, uint64_t build_fp) {
    return fir_fb_transform_file(in_path, out_path, build_fp, 1, 0);
}

int fir_forge_unbind_file(const char *in_path, const char *out_path, uint64_t build_fp) {
    return fir_fb_transform_file(in_path, out_path, build_fp, 0, 0);
}

int fir_forge_unbind_to_temp(const char *in_path, uint64_t build_fp, char *out_tmp_path, size_t cap) {
    if (!in_path || !out_tmp_path || cap == 0) return -1;

    FILE *f = fopen(in_path, "rb");
    if (!f) return -1;
    char probe[FIR_FB_MARKER_LEN];
    size_t nread = fread(probe, 1U, FIR_FB_MARKER_LEN, f);
    fclose(f);

    if (!fir_fb_has_marker(probe, nread)) {
        if (out_tmp_path != in_path) out_tmp_path[0] = '\0';
        return 0;
    }

    /* Preserve original file extension (.jds / .jud / .jjs / etc.) */
    const char *base = strrchr(in_path, '/');
    const char *base_bs = strrchr(in_path, '\\');
    if (base_bs && (!base || base_bs > base)) base = base_bs;
    base = base ? (base + 1) : in_path;
    const char *ext = strrchr(base, '.');
    if (!ext || strlen(ext) > 16U) ext = "";

    char dir_tmpl[] = "/tmp/judecca_fbind_XXXXXX";
    char *dir = mkdtemp(dir_tmpl);
    if (!dir) return -1;

    int needed = snprintf(out_tmp_path, cap, "%s/src%s", dir, ext);
    if (needed < 0 || (size_t)needed >= cap) {
        rmdir(dir);
        return -1;
    }

    if (fir_fb_transform_file(in_path, out_tmp_path, build_fp, 0, 1) != 0) {
        unlink(out_tmp_path);
        rmdir(dir);
        return -1;
    }

    return 1;
}

/* ==========================================================================
 * FEATURE 2: Compile-Time String Literal Encryption (--enc-strings)
 * ========================================================================== */

/* Parse a C string literal (including adjacent concatenated literals "a""b")
 * starting at src[pos] == '"'. Returns 1 on success, advancing *out_end past the
 * closing quote of the final segment, and filling decoded_out with the raw bytes
 * (without trailing NUL). */
static int fir_fb_parse_c_strlit(const char *src, size_t len, size_t pos,
                                 size_t *out_end, FirFbBuf *decoded_out) {
    if (pos >= len || src[pos] != '"') return 0;
    size_t cur = pos;

    while (cur < len && src[cur] == '"') {
        cur++; /* skip opening '"' */
        int closed = 0;
        while (cur < len) {
            unsigned char ch = (unsigned char)src[cur];
            if (ch == '"') {
                cur++;
                closed = 1;
                break;
            }
            if (ch == '\\' && cur + 1U < len) {
                cur++;
                unsigned char ec = (unsigned char)src[cur++];
                switch (ec) {
                    case 'n':  fir_fb_buf_append_ch(decoded_out, '\n'); break;
                    case 'r':  fir_fb_buf_append_ch(decoded_out, '\r'); break;
                    case 't':  fir_fb_buf_append_ch(decoded_out, '\t'); break;
                    case '\\': fir_fb_buf_append_ch(decoded_out, '\\'); break;
                    case '"':  fir_fb_buf_append_ch(decoded_out, '"');  break;
                    case '\'': fir_fb_buf_append_ch(decoded_out, '\''); break;
                    case '?':  fir_fb_buf_append_ch(decoded_out, '?');  break;
                    case 'a':  fir_fb_buf_append_ch(decoded_out, '\a'); break;
                    case 'b':  fir_fb_buf_append_ch(decoded_out, '\b'); break;
                    case 'f':  fir_fb_buf_append_ch(decoded_out, '\f'); break;
                    case 'v':  fir_fb_buf_append_ch(decoded_out, '\v'); break;
                    case 'x': {
                        unsigned int val = 0;
                        int hv;
                        while (cur < len && (hv = fir_fb_hex_val((unsigned char)src[cur])) >= 0) {
                            val = (val << 4U) | (unsigned int)hv;
                            cur++;
                        }
                        fir_fb_buf_append_ch(decoded_out, (char)(val & 0xFFU));
                        break;
                    }
                    default:
                        if (ec >= '0' && ec <= '7') {
                            unsigned int val = (unsigned int)(ec - '0');
                            int cnt = 1;
                            while (cnt < 3 && cur < len && src[cur] >= '0' && src[cur] <= '7') {
                                val = (val << 3U) | (unsigned int)(src[cur] - '0');
                                cur++;
                                cnt++;
                            }
                            fir_fb_buf_append_ch(decoded_out, (char)(val & 0xFFU));
                        } else {
                            fir_fb_buf_append_ch(decoded_out, (char)ec);
                        }
                        break;
                }
                continue;
            }
            fir_fb_buf_append_ch(decoded_out, (char)ch);
            cur++;
        }
        if (!closed) return 0;

        /* Check for adjacent C string literal concatenation across whitespace */
        size_t next = cur;
        while (next < len && (src[next] == ' ' || src[next] == '\t' || src[next] == '\r' || src[next] == '\n')) {
            next++;
        }
        if (next < len && src[next] == '"') {
            cur = next;
        } else {
            break;
        }
    }

    if (decoded_out->oom) return 0;
    *out_end = cur;
    return 1;
}

/* Emit a single `static const char *fir_dec_str_<idx>(void)` helper into `helpers`. */
static void fir_fb_emit_dec_helper(FirFbBuf *helpers, uint64_t seed, size_t idx,
                                   const unsigned char *raw, size_t raw_len) {
    size_t total = raw_len + 1U; /* include NUL terminator */
    uint64_t pre_k = fir_fb_splitmix64(
        seed ^ ((uint64_t)idx * 0x9e3779b97f4a7c15ULL) ^ 0x535452454e4332ULL
    );
    uint64_t share_a = fir_fb_splitmix64(
        seed ^ ((uint64_t)idx * 0xbf58476d1ce4e5b9ULL) ^ 0x53484152455f4132ULL
    );
    uint64_t share_b = pre_k ^ share_a;
    uint64_t k0 = fir_fb_splitmix64(share_a ^ share_b);

    char hdr[160];
    int hn = snprintf(hdr, sizeof(hdr),
        "static const char *fir_dec_str_%zu(void) {\n"
        "    static const uint8_t enc[%zu] = {",
        idx, total);
    if (hn > 0) fir_fb_buf_append(helpers, hdr, (size_t)hn);

    uint64_t st = k0;
    for (size_t i = 0; i < total; ++i) {
        st = fir_fb_splitmix64(st ^ (uint64_t)i);
        uint8_t kb = (uint8_t)(st & 0xFFU);
        uint8_t plain = (i < raw_len) ? raw[i] : 0U;
        uint8_t cipher = plain ^ kb;
        char cell[16];
        int cn = snprintf(cell, sizeof(cell), "%s0x%02xU%s",
                          (i % 12U == 0U) ? "\n        " : " ",
                          (unsigned int)cipher,
                          (i + 1U < total) ? "," : "");
        if (cn > 0) fir_fb_buf_append(helpers, cell, (size_t)cn);
    }

    char body[1536];
    int bn = snprintf(body, sizeof(body),
        "\n    };\n"
        "    static char buf[%zu];\n"
        "    static int done = 0;\n"
        "    if (__atomic_load_n(&done, __ATOMIC_ACQUIRE) != 2) {\n"
        "        int expected = 0;\n"
        "        if (__atomic_compare_exchange_n(&done, &expected, 1, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {\n"
        "            volatile uint64_t SHARE_A = 0x%016llxULL;\n"
        "            volatile uint64_t SHARE_B = 0x%016llxULL;\n"
        "            uint64_t mx = (SHARE_A ^ SHARE_B) + 0x9e3779b97f4a7c15ULL;\n"
        "            mx = (mx ^ (mx >> 30)) * 0xbf58476d1ce4e5b9ULL;\n"
        "            mx = (mx ^ (mx >> 27)) * 0x94d049bb133111ebULL;\n"
        "            volatile uint64_t st = mx ^ (mx >> 31);\n"
        "            for (size_t i = 0; i < %zuU; ++i) {\n"
        "                uint64_t s = (st ^ (uint64_t)i) + 0x9e3779b97f4a7c15ULL;\n"
        "                s = (s ^ (s >> 30)) * 0xbf58476d1ce4e5b9ULL;\n"
        "                s = (s ^ (s >> 27)) * 0x94d049bb133111ebULL;\n"
        "                s = s ^ (s >> 31);\n"
        "                st = s;\n"
        "                buf[i] = (char)(enc[i] ^ (uint8_t)(s & 0xFFU));\n"
        "            }\n"
        "            __atomic_store_n(&done, 2, __ATOMIC_RELEASE);\n"
        "        } else {\n"
        "            while (__atomic_load_n(&done, __ATOMIC_ACQUIRE) != 2) {}\n"
        "        }\n"
        "    }\n"
        "    return buf;\n"
        "}\n\n",
        total, (unsigned long long)share_a, (unsigned long long)share_b, total);
    if (bn > 0) fir_fb_buf_append(helpers, body, (size_t)bn);
}

/* Match either `FIR_PUSH((uint64_t)(uintptr_t)` or `_st[_sp++] = (uint64_t)(uintptr_t)`
 * immediately before a `"` literal. Checks backwards from `quote_pos` in `src`. */
static int fir_fb_match_vm_str_push(const char *src, size_t quote_pos) {
    size_t p = quote_pos;
    while (p > 0 && (src[p - 1U] == ' ' || src[p - 1U] == '\t')) p--;
    const char *pat = "(uint64_t)(uintptr_t)";
    size_t pat_len = strlen(pat);
    if (p < pat_len) return 0;
    if (memcmp(src + p - pat_len, pat, pat_len) != 0) return 0;
    p -= pat_len;
    while (p > 0 && (src[p - 1U] == ' ' || src[p - 1U] == '\t')) p--;
    if (p == 0) return 0;
    if (src[p - 1U] == '(') {
        p--;
        while (p > 0 && (src[p - 1U] == ' ' || src[p - 1U] == '\t')) p--;
        const char *mac = "FIR_PUSH";
        size_t mac_len = strlen(mac);
        if (p < mac_len) return 0;
        if (memcmp(src + p - mac_len, mac, mac_len) != 0) return 0;
        size_t before = p - mac_len;
        if (before > 0 && fir_fb_is_ident_cont((unsigned char)src[before - 1U])) return 0;
        return 1;
    }
    if (src[p - 1U] == '=') {
        p--;
        while (p > 0 && (src[p - 1U] == ' ' || src[p - 1U] == '\t')) p--;
        const char *lhs = "_st[_sp++]";
        size_t lhs_len = strlen(lhs);
        if (p < lhs_len) return 0;
        return (memcmp(src + p - lhs_len, lhs, lhs_len) == 0);
    }
    return 0;
}

/* Match `const char *<ident> = ` (non-static) immediately before a `"` literal. */
static int fir_fb_match_const_char_ptr_init(const char *src, size_t quote_pos) {
    size_t p = quote_pos;
    while (p > 0 && (src[p - 1U] == ' ' || src[p - 1U] == '\t')) p--;
    if (p == 0 || src[p - 1U] != '=') return 0;
    p--;
    if (p > 0 && (src[p - 1U] == '=' || src[p - 1U] == '!' || src[p - 1U] == '<' || src[p - 1U] == '>')) {
        return 0; /* ==, !=, <=, >= */
    }
    while (p > 0 && (src[p - 1U] == ' ' || src[p - 1U] == '\t')) p--;

    /* Identifier name */
    size_t id_end = p;
    while (p > 0 && fir_fb_is_ident_cont((unsigned char)src[p - 1U])) p--;
    if (p == id_end || !fir_fb_is_ident_start((unsigned char)src[p])) return 0;

    while (p > 0 && (src[p - 1U] == ' ' || src[p - 1U] == '\t')) p--;
    if (p == 0 || src[p - 1U] != '*') return 0;
    p--;
    while (p > 0 && (src[p - 1U] == ' ' || src[p - 1U] == '\t')) p--;

    /* Expect `char` */
    if (p < 4U || memcmp(src + p - 4U, "char", 4U) != 0) return 0;
    p -= 4U;
    if (p > 0 && fir_fb_is_ident_cont((unsigned char)src[p - 1U])) return 0;
    while (p > 0 && (src[p - 1U] == ' ' || src[p - 1U] == '\t')) p--;

    /* Expect `const` */
    if (p < 5U || memcmp(src + p - 5U, "const", 5U) != 0) return 0;
    p -= 5U;
    if (p > 0 && fir_fb_is_ident_cont((unsigned char)src[p - 1U])) return 0;

    /* Reject `static const char *` (local static initializers must be constant in C99) */
    while (p > 0 && (src[p - 1U] == ' ' || src[p - 1U] == '\t')) p--;
    if (p >= 6U && memcmp(src + p - 6U, "static", 6U) == 0) {
        if (p == 6U || !fir_fb_is_ident_cont((unsigned char)src[p - 7U])) {
            return 0;
        }
    }
    return 1;
}

/* Find the insertion offset right after the top preamble of `#include <...>` / `#ifndef` / `#define`
 * so injected helpers see <stdint.h> and <stddef.h> and stay after feature-test macros. */
static size_t fir_fb_find_helper_insert_pos(const char *src, size_t len) {
    size_t pos = 0;
    size_t last_sys_include_end = 0;
    int saw_include = 0;

    while (pos < len) {
        size_t line_start = pos;
        while (pos < len && (src[pos] == ' ' || src[pos] == '\t')) pos++;

        /* Blank line */
        if (pos < len && (src[pos] == '\n' || src[pos] == '\r')) {
            while (pos < len && (src[pos] == '\r' || src[pos] == '\n')) pos++;
            continue;
        }
        /* Line comment */
        if (pos + 1U < len && src[pos] == '/' && src[pos + 1U] == '/') {
            while (pos < len && src[pos] != '\n') pos++;
            if (pos < len) pos++;
            continue;
        }
        /* Block comment */
        if (pos + 1U < len && src[pos] == '/' && src[pos + 1U] == '*') {
            pos += 2U;
            while (pos + 1U < len && !(src[pos] == '*' && src[pos + 1U] == '/')) pos++;
            if (pos + 1U < len) pos += 2U;
            else pos = len;
            continue;
        }
        /* Preprocessor line in top preamble */
        if (pos < len && src[pos] == '#') {
            size_t hash_pos = pos + 1U;
            while (hash_pos < len && (src[hash_pos] == ' ' || src[hash_pos] == '\t')) hash_pos++;
            int is_inc = (hash_pos + 7U <= len && memcmp(src + hash_pos, "include", 7U) == 0);
            int is_sys_inc = 0;
            if (is_inc) {
                size_t q = hash_pos + 7U;
                while (q < len && (src[q] == ' ' || src[q] == '\t')) q++;
                if (q < len && src[q] == '<') is_sys_inc = 1;
            }
            /* Stop before non-system #include "..." (e.g. #include "fir_stdlib_rt.c") */
            if (is_inc && !is_sys_inc) {
                pos = line_start;
                break;
            }
            while (pos < len) {
                if (src[pos] == '\\' && pos + 1U < len && src[pos + 1U] == '\n') {
                    pos += 2U;
                    continue;
                }
                if (src[pos] == '\n') {
                    pos++;
                    break;
                }
                pos++;
            }
            if (is_sys_inc) {
                last_sys_include_end = pos;
                saw_include = 1;
            }
            continue;
        }

        /* First non-preamble C token reached */
        pos = line_start;
        break;
    }

    return saw_include ? last_sys_include_end : pos;
}

int fir_enc_strings_c_file(const char *c_path, uint64_t seed) {
    if (!c_path) return -1;

    size_t src_len = 0;
    char *src = fir_fb_read_file(c_path, &src_len);
    if (!src) return -1;

    size_t insert_pos = fir_fb_find_helper_insert_pos(src, src_len);

    FirFbBuf helpers;
    FirFbBuf body;
    fir_fb_buf_init(&helpers);
    fir_fb_buf_init(&body);

    size_t str_count = 0;
    int brace_depth = 0;
    size_t i = insert_pos;
    int at_line_start = 1;

    while (i < src_len) {
        unsigned char c = (unsigned char)src[i];

        /* Preprocessor directive: copy verbatim (including backslash continuations) */
        if (at_line_start && c == '#') {
            size_t start = i;
            while (i < src_len) {
                if (src[i] == '\\' && i + 1U < src_len && src[i + 1U] == '\n') {
                    i += 2U;
                    continue;
                }
                if (src[i] == '\n') {
                    i++;
                    break;
                }
                i++;
            }
            fir_fb_buf_append(&body, src + start, i - start);
            at_line_start = 1;
            continue;
        }

        /* Line comment */
        if (c == '/' && i + 1U < src_len && src[i + 1U] == '/') {
            size_t start = i;
            i += 2U;
            while (i < src_len && src[i] != '\n') i++;
            fir_fb_buf_append(&body, src + start, i - start);
            at_line_start = 0;
            continue;
        }

        /* Block comment */
        if (c == '/' && i + 1U < src_len && src[i + 1U] == '*') {
            size_t start = i;
            i += 2U;
            while (i + 1U < src_len && !(src[i] == '*' && src[i + 1U] == '/')) i++;
            if (i + 1U < src_len) i += 2U;
            else i = src_len;
            fir_fb_buf_append(&body, src + start, i - start);
            at_line_start = 0;
            continue;
        }

        /* Single-quoted char literal */
        if (c == '\'') {
            size_t start = i++;
            while (i < src_len) {
                if (src[i] == '\\' && i + 1U < src_len) {
                    i += 2U;
                    continue;
                }
                if (src[i] == '\'') {
                    i++;
                    break;
                }
                i++;
            }
            fir_fb_buf_append(&body, src + start, i - start);
            at_line_start = 0;
            continue;
        }

        /* Double-quoted string literal */
        if (c == '"') {
            int should_enc = (brace_depth > 0) &&
                             (fir_fb_match_vm_str_push(src, i) ||
                              fir_fb_match_const_char_ptr_init(src, i));
            if (should_enc) {
                FirFbBuf decoded;
                fir_fb_buf_init(&decoded);
                size_t lit_end = i;
                if (fir_fb_parse_c_strlit(src, src_len, i, &lit_end, &decoded)) {
                    size_t idx = str_count++;
                    fir_fb_emit_dec_helper(&helpers, seed, idx,
                                           (const unsigned char *)(decoded.data ? decoded.data : ""),
                                           decoded.len);
                    char call[64];
                    int cn = snprintf(call, sizeof(call), "fir_dec_str_%zu()", idx);
                    if (cn > 0) fir_fb_buf_append(&body, call, (size_t)cn);
                    fir_fb_buf_free(&decoded);
                    i = lit_end;
                    at_line_start = 0;
                    continue;
                }
                fir_fb_buf_free(&decoded);
            }

            /* Not encrypted: copy string literal verbatim */
            size_t start = i++;
            while (i < src_len) {
                if (src[i] == '\\' && i + 1U < src_len) {
                    i += 2U;
                    continue;
                }
                if (src[i] == '"') {
                    i++;
                    break;
                }
                i++;
            }
            fir_fb_buf_append(&body, src + start, i - start);
            at_line_start = 0;
            continue;
        }

        if (c == '{') brace_depth++;
        else if (c == '}' && brace_depth > 0) brace_depth--;

        fir_fb_buf_append_ch(&body, (char)c);
        if (c == '\n') at_line_start = 1;
        else if (c != ' ' && c != '\t' && c != '\r') at_line_start = 0;
        i++;
    }

    if (helpers.oom || body.oom) {
        fir_fb_buf_free(&helpers);
        fir_fb_buf_free(&body);
        free(src);
        return -1;
    }

    /* Nothing encrypted -> leave file untouched and succeed */
    if (str_count == 0) {
        fir_fb_buf_free(&helpers);
        fir_fb_buf_free(&body);
        free(src);
        return 0;
    }

    FirFbBuf final_out;
    fir_fb_buf_init(&final_out);
    fir_fb_buf_append(&final_out, src, insert_pos);
    fir_fb_buf_append_cstr(&final_out,
#if FIR_VARIANT_ACTIVE
        "\n/* Compile-Time Encrypted String Decoders */\n"
#else
        "\n/* JUDECCA Compile-Time Encrypted String Decoders (--enc-strings) */\n"
#endif
        "#include <stdint.h>\n"
        "#include <stddef.h>\n\n");
    if (helpers.data && helpers.len > 0) {
        fir_fb_buf_append(&final_out, helpers.data, helpers.len);
    }
    if (body.data && body.len > 0) {
        fir_fb_buf_append(&final_out, body.data, body.len);
    }

    int rc = final_out.oom ? -1 : fir_fb_write_file(c_path, final_out.data ? final_out.data : "", final_out.len);

    fir_fb_buf_free(&final_out);
    fir_fb_buf_free(&helpers);
    fir_fb_buf_free(&body);
    free(src);
    return rc;
}

#endif /* FIR_FORGE_BIND_C_INCLUDED */
