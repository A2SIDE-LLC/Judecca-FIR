/*
 * fir_ed25519.c — JUDECCA-FIR v1.6.0:
 *   1. Pure C11 FIPS 180-4 SHA-512 (streaming init/update/final)
 *   2. Pure C11 RFC 8032 Ed25519 signing & verification (constant-time scalar ops)
 *   3. Detached artifact signature CLI handlers:
 *        - cmd_sig_keygen  (--priv-out <path> --pub-out <path>)
 *        - cmd_sig_sign    (<file> --key <priv_file> -o <file.sig>)
 *        - cmd_sig_verify  (<file> <file.sig> --pub <pub_file_or_64hex>)
 *
 * Pure C11 + POSIX (libc.so.6 ONLY, zero external libraries).
 * Designed to compile cleanly standalone AND when #include-d into
 * runtime/selfhost_driver.c right after fir_x25519.c.
 */
#ifndef FIR_ED25519_C_INCLUDED
#define FIR_ED25519_C_INCLUDED

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif

#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif

#ifndef FIR_2FA_C_INCLUDED
#include "fir_2fa.c"
#endif

#if defined(__GNUC__) || defined(__clang__)
#define FIR_ED25519_MAYBE_UNUSED __attribute__((unused))
#else
#define FIR_ED25519_MAYBE_UNUSED
#endif

/* =========================================================================
 * 1. Pure C11 FIPS 180-4 SHA-512
 * ========================================================================= */

typedef struct {
    uint64_t state[8];
    uint64_t total_lo;
    uint64_t total_hi;
    uint8_t buf[128];
    size_t buf_len;
} fir_sha512_ctx;

static const uint64_t FIR_SHA512_K[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
};

static inline uint64_t fir_sha512_rotr(uint64_t x, unsigned n) {
    return (x >> n) | (x << (64u - n));
}

static inline uint64_t fir_sha512_load_be64(const uint8_t p[8]) {
    return ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48) |
           ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32) |
           ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16) |
           ((uint64_t)p[6] << 8)  |  (uint64_t)p[7];
}

static inline void fir_sha512_store_be64(uint8_t p[8], uint64_t v) {
    p[0] = (uint8_t)((v >> 56) & 0xffu);
    p[1] = (uint8_t)((v >> 48) & 0xffu);
    p[2] = (uint8_t)((v >> 40) & 0xffu);
    p[3] = (uint8_t)((v >> 32) & 0xffu);
    p[4] = (uint8_t)((v >> 24) & 0xffu);
    p[5] = (uint8_t)((v >> 16) & 0xffu);
    p[6] = (uint8_t)((v >> 8)  & 0xffu);
    p[7] = (uint8_t)(v & 0xffu);
}

static void fir_sha512_compress(uint64_t st[8], const uint8_t blk[128]) {
    uint64_t w[80];
    for (int i = 0; i < 16; i++) {
        w[i] = fir_sha512_load_be64(blk + (size_t)i * 8u);
    }
    for (int i = 16; i < 80; i++) {
        uint64_t s0 = fir_sha512_rotr(w[i - 15], 1u) ^
                      fir_sha512_rotr(w[i - 15], 8u) ^
                      (w[i - 15] >> 7);
        uint64_t s1 = fir_sha512_rotr(w[i - 2], 19u) ^
                      fir_sha512_rotr(w[i - 2], 61u) ^
                      (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint64_t a = st[0], b = st[1], c = st[2], d = st[3];
    uint64_t e = st[4], f = st[5], g = st[6], h = st[7];

    for (int i = 0; i < 80; i++) {
        uint64_t S1 = fir_sha512_rotr(e, 14u) ^ fir_sha512_rotr(e, 18u) ^ fir_sha512_rotr(e, 41u);
        uint64_t ch = (e & f) ^ ((~e) & g);
        uint64_t temp1 = h + S1 + ch + FIR_SHA512_K[i] + w[i];
        uint64_t S0 = fir_sha512_rotr(a, 28u) ^ fir_sha512_rotr(a, 34u) ^ fir_sha512_rotr(a, 39u);
        uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint64_t temp2 = S0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    st[0] += a; st[1] += b; st[2] += c; st[3] += d;
    st[4] += e; st[5] += f; st[6] += g; st[7] += h;
    fir_2fa_memzero(w, sizeof(w));
}

FIR_ED25519_MAYBE_UNUSED
static void fir_sha512_init(fir_sha512_ctx *ctx) {
    ctx->state[0] = 0x6a09e667f3bcc908ULL;
    ctx->state[1] = 0xbb67ae8584caa73bULL;
    ctx->state[2] = 0x3c6ef372fe94f82bULL;
    ctx->state[3] = 0xa54ff53a5f1d36f1ULL;
    ctx->state[4] = 0x510e527fade682d1ULL;
    ctx->state[5] = 0x9b05688c2b3e6c1fULL;
    ctx->state[6] = 0x1f83d9abfb41bd6bULL;
    ctx->state[7] = 0x5be0cd19137e2179ULL;
    ctx->total_lo = 0ULL;
    ctx->total_hi = 0ULL;
    ctx->buf_len = 0u;
}

FIR_ED25519_MAYBE_UNUSED
static void fir_sha512_update(fir_sha512_ctx *ctx, const uint8_t *data, size_t len) {
    if (!data || len == 0u) return;

    uint64_t prev_lo = ctx->total_lo;
    ctx->total_lo += (uint64_t)len;
    if (ctx->total_lo < prev_lo) {
        ctx->total_hi++;
    }

    size_t off = 0u;
    if (ctx->buf_len > 0u) {
        size_t take = 128u - ctx->buf_len;
        if (take > len) take = len;
        memcpy(ctx->buf + ctx->buf_len, data, take);
        ctx->buf_len += take;
        off += take;
        if (ctx->buf_len == 128u) {
            fir_sha512_compress(ctx->state, ctx->buf);
            ctx->buf_len = 0u;
        }
    }
    while (off + 128u <= len) {
        fir_sha512_compress(ctx->state, data + off);
        off += 128u;
    }
    if (off < len) {
        size_t rem = len - off;
        memcpy(ctx->buf, data + off, rem);
        ctx->buf_len = rem;
    }
}

FIR_ED25519_MAYBE_UNUSED
static void fir_sha512_final(fir_sha512_ctx *ctx, uint8_t out[64]) {
    uint64_t bit_lo = ctx->total_lo << 3;
    uint64_t bit_hi = (ctx->total_hi << 3) | (ctx->total_lo >> 61);

    ctx->buf[ctx->buf_len++] = 0x80u;
    if (ctx->buf_len > 112u) {
        memset(ctx->buf + ctx->buf_len, 0, 128u - ctx->buf_len);
        fir_sha512_compress(ctx->state, ctx->buf);
        ctx->buf_len = 0u;
    }
    memset(ctx->buf + ctx->buf_len, 0, 112u - ctx->buf_len);
    fir_sha512_store_be64(ctx->buf + 112u, bit_hi);
    fir_sha512_store_be64(ctx->buf + 120u, bit_lo);
    fir_sha512_compress(ctx->state, ctx->buf);

    for (int i = 0; i < 8; i++) {
        fir_sha512_store_be64(out + (size_t)i * 8u, ctx->state[i]);
    }
    fir_2fa_memzero(ctx, sizeof(*ctx));
}

FIR_ED25519_MAYBE_UNUSED
static void fir_sha512(const uint8_t *data, size_t len, uint8_t out[64]) {
    fir_sha512_ctx ctx;
    fir_sha512_init(&ctx);
    if (data && len > 0u) fir_sha512_update(&ctx, data, len);
    fir_sha512_final(&ctx, out);
}

/* =========================================================================
 * 2. Pure C11 RFC 8032 Ed25519 (GF(2^255 - 19) + Extended Twisted Edwards)
 * ========================================================================= */

typedef int64_t fir_ed_gf[16];

static const fir_ed_gf FIR_ED_GF0 = { 0 };
static const fir_ed_gf FIR_ED_GF1 = { 1 };

static const fir_ed_gf FIR_ED_D = {
    0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070,
    0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203
};

static const fir_ed_gf FIR_ED_D2 = {
    0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0,
    0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406
};

static const fir_ed_gf FIR_ED_BX = {
    0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c,
    0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169
};

static const fir_ed_gf FIR_ED_BY = {
    0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
    0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666
};

static const fir_ed_gf FIR_ED_I = {
    0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43,
    0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83
};

static const uint8_t FIR_ED_L[32] = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
    0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
};

static inline int64_t fir_ed_asr(int64_t x, unsigned shift) {
    uint64_t ux = (uint64_t)x;
    uint64_t sign = (uint64_t)0 - (ux >> 63);
    return (int64_t)((ux >> shift) | (sign << (64u - shift)));
}

static void fir_ed_set(fir_ed_gf o, const fir_ed_gf a) {
    for (int i = 0; i < 16; i++) o[i] = a[i];
}

static void fir_ed_car(fir_ed_gf o) {
    for (int i = 0; i < 16; i++) {
        o[i] += 65536LL;
        int64_t c = fir_ed_asr(o[i], 16u);
        int64_t carry = c - 1;
        if (i < 15) {
            o[i + 1] += carry;
        } else {
            o[0] += 38 * carry;
        }
        o[i] -= (int64_t)((uint64_t)c << 16);
    }
}

static void fir_ed_sel(fir_ed_gf p, fir_ed_gf q, int b) {
    volatile uint64_t vc = (uint64_t)0 - (uint64_t)(b & 1);
    uint64_t c = vc;
    for (int i = 0; i < 16; i++) {
        uint64_t up = (uint64_t)p[i];
        uint64_t uq = (uint64_t)q[i];
        uint64_t t = c & (up ^ uq);
        p[i] = (int64_t)(up ^ t);
        q[i] = (int64_t)(uq ^ t);
    }
}

static void fir_ed_pack(uint8_t o[32], const fir_ed_gf n) {
    fir_ed_gf t, m;
    for (int i = 0; i < 16; i++) t[i] = n[i];
    fir_ed_car(t);
    fir_ed_car(t);
    fir_ed_car(t);
    for (int j = 0; j < 2; j++) {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; i++) {
            m[i] = t[i] - 0xffff - (fir_ed_asr(m[i - 1], 16u) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - (fir_ed_asr(m[14], 16u) & 1);
        int b = (int)(fir_ed_asr(m[15], 16u) & 1);
        m[14] &= 0xffff;
        fir_ed_sel(t, m, 1 - b);
    }
    for (int i = 0; i < 16; i++) {
        o[2 * i]     = (uint8_t)((uint64_t)t[i] & 0xffu);
        o[2 * i + 1] = (uint8_t)(((uint64_t)t[i] >> 8) & 0xffu);
    }
}

static int fir_ed_neq(const fir_ed_gf a, const fir_ed_gf b) {
    uint8_t c[32], d[32];
    fir_ed_pack(c, a);
    fir_ed_pack(d, b);
    return fir_2fa_ct_eq(c, d, 32u) ? 0 : 1;
}

static uint8_t fir_ed_par(const fir_ed_gf a) {
    uint8_t d[32];
    fir_ed_pack(d, a);
    return (uint8_t)(d[0] & 1u);
}

static void fir_ed_unpack(fir_ed_gf o, const uint8_t n[32]) {
    for (int i = 0; i < 16; i++) {
        o[i] = (int64_t)n[2 * i] + ((int64_t)n[2 * i + 1] << 8);
    }
    o[15] &= 0x7fff;
}

static void fir_ed_A(fir_ed_gf o, const fir_ed_gf a, const fir_ed_gf b) {
    for (int i = 0; i < 16; i++) o[i] = a[i] + b[i];
}

static void fir_ed_Z(fir_ed_gf o, const fir_ed_gf a, const fir_ed_gf b) {
    for (int i = 0; i < 16; i++) o[i] = a[i] - b[i];
}

static void fir_ed_M(fir_ed_gf o, const fir_ed_gf a, const fir_ed_gf b) {
    int64_t t[31];
    for (int i = 0; i < 31; i++) t[i] = 0;
    for (int i = 0; i < 16; i++) {
        for (int j = 0; j < 16; j++) {
            t[i + j] += a[i] * b[j];
        }
    }
    for (int i = 0; i < 15; i++) {
        t[i] += 38 * t[i + 16];
    }
    for (int i = 0; i < 16; i++) o[i] = t[i];
    fir_ed_car(o);
    fir_ed_car(o);
}

static void fir_ed_S(fir_ed_gf o, const fir_ed_gf a) {
    fir_ed_M(o, a, a);
}

static void fir_ed_inv(fir_ed_gf o, const fir_ed_gf i) {
    fir_ed_gf c;
    fir_ed_set(c, i);
    for (int a = 253; a >= 0; a--) {
        fir_ed_S(c, c);
        if (a != 2 && a != 4) fir_ed_M(c, c, i);
    }
    fir_ed_set(o, c);
}

static void fir_ed_pow2523(fir_ed_gf o, const fir_ed_gf i) {
    fir_ed_gf c;
    fir_ed_set(c, i);
    for (int a = 250; a >= 0; a--) {
        fir_ed_S(c, c);
        if (a != 1) fir_ed_M(c, c, i);
    }
    fir_ed_set(o, c);
}

static void fir_ed_add(fir_ed_gf p[4], fir_ed_gf q[4]) {
    fir_ed_gf a, b, c, d, e, f, g, h, t;
    fir_ed_Z(a, p[1], p[0]);
    fir_ed_Z(t, q[1], q[0]);
    fir_ed_M(a, a, t);
    fir_ed_A(b, p[0], p[1]);
    fir_ed_A(t, q[0], q[1]);
    fir_ed_M(b, b, t);
    fir_ed_M(c, p[3], q[3]);
    fir_ed_M(c, c, FIR_ED_D2);
    fir_ed_M(d, p[2], q[2]);
    fir_ed_A(d, d, d);
    fir_ed_Z(e, b, a);
    fir_ed_Z(f, d, c);
    fir_ed_A(g, d, c);
    fir_ed_A(h, b, a);
    fir_ed_M(p[0], e, f);
    fir_ed_M(p[1], h, g);
    fir_ed_M(p[2], g, f);
    fir_ed_M(p[3], e, h);
}

static void fir_ed_cswap(fir_ed_gf p[4], fir_ed_gf q[4], uint8_t b) {
    for (int i = 0; i < 4; i++) {
        fir_ed_sel(p[i], q[i], (int)(b & 1u));
    }
}

static void fir_ed_scalarmult(fir_ed_gf p[4], const fir_ed_gf q_in[4], const uint8_t s[32]) {
    fir_ed_gf q[4];
    for (int i = 0; i < 4; i++) fir_ed_set(q[i], q_in[i]);
    fir_ed_set(p[0], FIR_ED_GF0);
    fir_ed_set(p[1], FIR_ED_GF1);
    fir_ed_set(p[2], FIR_ED_GF1);
    fir_ed_set(p[3], FIR_ED_GF0);
    for (int i = 255; i >= 0; --i) {
        uint8_t b = (uint8_t)((s[i >> 3] >> (i & 7)) & 1u);
        fir_ed_cswap(p, q, b);
        fir_ed_add(q, p);
        fir_ed_add(p, p);
        fir_ed_cswap(p, q, b);
    }
    fir_2fa_memzero(q, sizeof(q));
}

static void fir_ed_scalarbase(fir_ed_gf p[4], const uint8_t s[32]) {
    fir_ed_gf q[4];
    fir_ed_set(q[0], FIR_ED_BX);
    fir_ed_set(q[1], FIR_ED_BY);
    fir_ed_set(q[2], FIR_ED_GF1);
    fir_ed_M(q[3], FIR_ED_BX, FIR_ED_BY);
    fir_ed_scalarmult(p, q, s);
}

static void fir_ed_pack_point(uint8_t r[32], fir_ed_gf p[4]) {
    fir_ed_gf tx, ty, zi;
    fir_ed_inv(zi, p[2]);
    fir_ed_M(tx, p[0], zi);
    fir_ed_M(ty, p[1], zi);
    fir_ed_pack(r, ty);
    r[31] ^= (uint8_t)(fir_ed_par(tx) << 7);
}

/* Check canonical y < 2^255 - 19 (RFC 8032 Section 5.1.3). */
static int fir_ed_y_is_canonical(const uint8_t p[32]) {
    uint8_t y31 = (uint8_t)(p[31] & 0x7fu);
    if (y31 < 0x7fu) return 1;
    for (int i = 30; i >= 1; i--) {
        if (p[i] < 0xffu) return 1;
    }
    return (p[0] < 0xedu) ? 1 : 0;
}

/* Constant-time check that 32-byte little-endian scalar s < L. */
static int fir_ed_scalar_is_canonical(const uint8_t s[32]) {
    uint32_t borrow = 0u;
    for (int i = 0; i < 32; i++) {
        uint32_t diff = (uint32_t)s[i] - (uint32_t)FIR_ED_L[i] - borrow;
        borrow = (diff >> 31) & 1u;
    }
    /* s < L iff subtracting L produced a borrow out of byte 31 */
    return (int)borrow;
}

static int fir_ed_unpackneg(fir_ed_gf r[4], const uint8_t p[32]) {
    if (!fir_ed_y_is_canonical(p)) return -1;

    fir_ed_gf t, chk, num, den, den2, den4, den6;
    fir_ed_set(r[2], FIR_ED_GF1);
    fir_ed_unpack(r[1], p);
    fir_ed_S(num, r[1]);
    fir_ed_M(den, num, FIR_ED_D);
    fir_ed_Z(num, num, r[2]);
    fir_ed_A(den, r[2], den);

    fir_ed_S(den2, den);
    fir_ed_S(den4, den2);
    fir_ed_M(den6, den4, den2);
    fir_ed_M(t, den6, num);
    fir_ed_M(t, t, den);

    fir_ed_pow2523(t, t);
    fir_ed_M(t, t, num);
    fir_ed_M(t, t, den);
    fir_ed_M(t, t, den);
    fir_ed_M(r[0], t, den);

    fir_ed_S(chk, r[0]);
    fir_ed_M(chk, chk, den);
    if (fir_ed_neq(chk, num)) {
        fir_ed_M(r[0], r[0], FIR_ED_I);
    }

    fir_ed_S(chk, r[0]);
    fir_ed_M(chk, chk, den);
    if (fir_ed_neq(chk, num)) {
        return -1;
    }

    uint8_t x0 = (uint8_t)((p[31] >> 7) & 1u);
    /* RFC 8032 Section 5.1.3: if x == 0 and x_0 == 1, decoding fails. */
    if (!fir_ed_neq(r[0], FIR_ED_GF0) && x0 == 1u) {
        return -1;
    }

    /* Negate point so caller can compute [S]B + [h](-A) = [S]B - [h]A. */
    if (fir_ed_par(r[0]) == x0) {
        fir_ed_Z(r[0], FIR_ED_GF0, r[0]);
    }
    fir_ed_M(r[3], r[0], r[1]);
    return 0;
}

static void fir_ed_modL(uint8_t r[32], int64_t x[64]) {
    for (int i = 63; i >= 32; --i) {
        int64_t carry = 0;
        int j, k;
        for (j = i - 32, k = i - 12; j < k; ++j) {
            x[j] += carry - 16 * x[i] * (int64_t)FIR_ED_L[j - (i - 32)];
            carry = fir_ed_asr(x[j] + 128, 8u);
            x[j] -= carry * 256;
        }
        x[j] += carry;
        x[i] = 0;
    }
    int64_t carry = 0;
    int64_t q31 = fir_ed_asr(x[31], 4u);
    for (int j = 0; j < 32; ++j) {
        x[j] += carry - q31 * (int64_t)FIR_ED_L[j];
        carry = fir_ed_asr(x[j], 8u);
        x[j] &= 255;
    }
    for (int j = 0; j < 32; ++j) {
        x[j] -= carry * (int64_t)FIR_ED_L[j];
    }
    for (int i = 0; i < 32; ++i) {
        x[i + 1] += fir_ed_asr(x[i], 8u);
        r[i] = (uint8_t)(x[i] & 255);
    }
    /* Final constant-time canonical reduction in case r >= L */
    uint8_t sub[32];
    uint32_t borrow = 0u;
    for (int i = 0; i < 32; i++) {
        uint32_t diff = (uint32_t)r[i] - (uint32_t)FIR_ED_L[i] - borrow;
        sub[i] = (uint8_t)(diff & 0xffu);
        borrow = (diff >> 31) & 1u;
    }
    uint8_t mask = (uint8_t)(0u - (1u - borrow));
    for (int i = 0; i < 32; i++) {
        r[i] = (uint8_t)((r[i] & (uint8_t)(~mask)) | (sub[i] & mask));
    }
    fir_2fa_memzero(sub, sizeof(sub));
}

static void fir_ed_reduce64(uint8_t out[32], const uint8_t in[64]) {
    int64_t x[64];
    for (int i = 0; i < 64; i++) x[i] = (int64_t)in[i];
    fir_ed_modL(out, x);
    fir_2fa_memzero(x, sizeof(x));
}

FIR_ED25519_MAYBE_UNUSED
static void fir_ed25519_pubkey(uint8_t pk[32], const uint8_t sk[32]) {
    uint8_t d[64];
    fir_sha512(sk, 32u, d);
    d[0]  &= 248u;
    d[31] &= 63u;
    d[31] |= 64u;

    fir_ed_gf p[4];
    fir_ed_scalarbase(p, d);
    fir_ed_pack_point(pk, p);

    fir_2fa_memzero(d, sizeof(d));
    fir_2fa_memzero(p, sizeof(p));
}

FIR_ED25519_MAYBE_UNUSED
static void fir_ed25519_sign(
    uint8_t sig[64],
    const uint8_t *msg,
    size_t len,
    const uint8_t sk[32],
    const uint8_t pk[32]
) {
    uint8_t az[64];
    fir_sha512(sk, 32u, az);
    az[0]  &= 248u;
    az[31] &= 63u;
    az[31] |= 64u;

    /* r = SHA-512(prefix || msg) mod L */
    uint8_t r_hash[64];
    uint8_t r_scalar[32];
    fir_sha512_ctx ctx;
    fir_sha512_init(&ctx);
    fir_sha512_update(&ctx, az + 32u, 32u);
    if (msg && len > 0u) fir_sha512_update(&ctx, msg, len);
    fir_sha512_final(&ctx, r_hash);
    fir_ed_reduce64(r_scalar, r_hash);

    /* R = [r]B */
    fir_ed_gf R[4];
    fir_ed_scalarbase(R, r_scalar);
    fir_ed_pack_point(sig, R);

    /* k = SHA-512(R || pk || msg) mod L */
    uint8_t k_hash[64];
    uint8_t k_scalar[32];
    fir_sha512_init(&ctx);
    fir_sha512_update(&ctx, sig, 32u);
    fir_sha512_update(&ctx, pk, 32u);
    if (msg && len > 0u) fir_sha512_update(&ctx, msg, len);
    fir_sha512_final(&ctx, k_hash);
    fir_ed_reduce64(k_scalar, k_hash);

    /* S = (r + k * a) mod L */
    int64_t x[64];
    for (int i = 0; i < 32; i++) x[i] = (int64_t)r_scalar[i];
    for (int i = 32; i < 64; i++) x[i] = 0;
    for (int i = 0; i < 32; i++) {
        for (int j = 0; j < 32; j++) {
            x[i + j] += (int64_t)k_scalar[i] * (int64_t)az[j];
        }
    }
    fir_ed_modL(sig + 32u, x);

    fir_2fa_memzero(az, sizeof(az));
    fir_2fa_memzero(r_hash, sizeof(r_hash));
    fir_2fa_memzero(r_scalar, sizeof(r_scalar));
    fir_2fa_memzero(k_hash, sizeof(k_hash));
    fir_2fa_memzero(k_scalar, sizeof(k_scalar));
    fir_2fa_memzero(x, sizeof(x));
    fir_2fa_memzero(R, sizeof(R));
}

/* Returns 0 on valid signature, -1 on invalid. */
FIR_ED25519_MAYBE_UNUSED
static int fir_ed25519_verify(
    const uint8_t sig[64],
    const uint8_t *msg,
    size_t len,
    const uint8_t pk[32]
) {
    if (!sig || !pk) return -1;
    if (!fir_ed_scalar_is_canonical(sig + 32u)) return -1;

    fir_ed_gf negA[4], p[4], q[4];
    if (fir_ed_unpackneg(negA, pk) != 0) return -1;

    uint8_t h_hash[64];
    uint8_t h_scalar[32];
    fir_sha512_ctx ctx;
    fir_sha512_init(&ctx);
    fir_sha512_update(&ctx, sig, 32u);
    fir_sha512_update(&ctx, pk, 32u);
    if (msg && len > 0u) fir_sha512_update(&ctx, msg, len);
    fir_sha512_final(&ctx, h_hash);
    fir_ed_reduce64(h_scalar, h_hash);

    /* Compute [S]B + [h](-A) and compare with R = sig[0..31] */
    fir_ed_scalarmult(p, negA, h_scalar);
    fir_ed_scalarbase(q, sig + 32u);
    fir_ed_add(p, q);

    uint8_t check_R[32];
    fir_ed_pack_point(check_R, p);

    int ok = fir_2fa_ct_eq(check_R, sig, 32u);
    return ok ? 0 : -1;
}

/* =========================================================================
 * 3. Hex / File / Domain-Separated Artifact Signing Helpers + CLI Handlers
 * ========================================================================= */

static int fir_ed25519_hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

FIR_ED25519_MAYBE_UNUSED
static int fir_ed25519_parse_hex(const char *hex, size_t nbytes, uint8_t *out) {
    if (!hex || !out) return -1;
    if (strlen(hex) != nbytes * 2u) return -1;
    for (size_t i = 0; i < nbytes; i++) {
        int hi = fir_ed25519_hex_nibble(hex[i * 2u]);
        int lo = fir_ed25519_hex_nibble(hex[i * 2u + 1u]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static int fir_ed25519_write_all_fd(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0u;
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        off += (size_t)w;
    }
    return 0;
}

static int fir_ed25519_read_hex_file(const char *path, size_t nbytes, uint8_t *out) {
    if (!path || !path[0] || !out) return -1;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > 4096) {
        close(fd);
        return -1;
    }
    char buf[512];
    size_t got = 0u;
    while (got + 1u < sizeof(buf)) {
        ssize_t r = read(fd, buf + got, sizeof(buf) - 1u - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            close(fd);
            fir_2fa_memzero(buf, sizeof(buf));
            return -1;
        }
        if (r == 0) break;
        got += (size_t)r;
    }
    close(fd);
    buf[got] = '\0';

    char *p = buf;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    size_t plen = strlen(p);
    while (plen > 0u && (p[plen - 1u] == ' ' || p[plen - 1u] == '\t' ||
                         p[plen - 1u] == '\r' || p[plen - 1u] == '\n')) {
        p[--plen] = '\0';
    }
    int rc = fir_ed25519_parse_hex(p, nbytes, out);
    fir_2fa_memzero(buf, sizeof(buf));
    return rc;
}

static int fir_ed25519_sha256_file(const char *path, uint8_t out_sha256[32]) {
    if (!path || !path[0] || !out_sha256) return -1;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }
    fir_2fa_sha256_ctx ctx;
    fir_2fa_sha256_init(&ctx);
    uint8_t buf[16384];
    for (;;) {
        ssize_t r = read(fd, buf, sizeof(buf));
        if (r < 0) {
            if (errno == EINTR) continue;
            close(fd);
            fir_2fa_memzero(&ctx, sizeof(ctx));
            return -1;
        }
        if (r == 0) break;
        fir_2fa_sha256_update(&ctx, buf, (size_t)r);
    }
    close(fd);
    fir_2fa_sha256_final(&ctx, out_sha256);
    fir_2fa_memzero(&ctx, sizeof(ctx));
    return 0;
}

#define FIR_SIG_V1_DOMAIN     "JUDECCA-SIG-V1"
#define FIR_SIG_V1_DOMAIN_LEN 15u /* includes trailing NUL byte */

FIR_ED25519_MAYBE_UNUSED
static void fir_ed25519_build_v1_msg(uint8_t out_msg[47], const uint8_t sha256_bytes[32]) {
    memcpy(out_msg, FIR_SIG_V1_DOMAIN, FIR_SIG_V1_DOMAIN_LEN);
    memcpy(out_msg + FIR_SIG_V1_DOMAIN_LEN, sha256_bytes, 32u);
}

FIR_ED25519_MAYBE_UNUSED
static int cmd_sig_keygen(int argc, char **argv) {
    const char *priv_out = NULL;
    const char *pub_out = NULL;

    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--priv-out") == 0 && i + 1 < argc) {
            priv_out = argv[++i];
        } else if (strcmp(argv[i], "--pub-out") == 0 && i + 1 < argc) {
            pub_out = argv[++i];
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            printf("Usage: %s sig-keygen --priv-out <path> --pub-out <path>\n", argv[0]);
            return 0;
        } else {
            fprintf(stderr, "sig-keygen: unknown or incomplete option '%s'\n", argv[i]);
            return 2;
        }
    }
    if (!priv_out || !priv_out[0] || !pub_out || !pub_out[0]) {
        fprintf(stderr, "Usage: %s sig-keygen --priv-out <path> --pub-out <path>\n", argv[0]);
        return 2;
    }
    if (strcmp(priv_out, pub_out) == 0) {
        fprintf(stderr, "sig-keygen: --priv-out and --pub-out must be distinct paths\n");
        return 2;
    }

    uint8_t sk[32];
    uint8_t pk[32];
    char sk_hex[66];
    char pk_hex[66];
    memset(sk, 0, sizeof(sk));
    memset(pk, 0, sizeof(pk));
    memset(sk_hex, 0, sizeof(sk_hex));
    memset(pk_hex, 0, sizeof(pk_hex));

    if (fir_2fa_urandom(sk, sizeof(sk)) != 0) {
        fprintf(stderr, "sig-keygen: failed to read /dev/urandom\n");
        return 1;
    }
    fir_ed25519_pubkey(pk, sk);

    if (fir_2fa_hex_encode(sk, sizeof(sk), sk_hex, 65u) != 0 ||
        fir_2fa_hex_encode(pk, sizeof(pk), pk_hex, 65u) != 0) {
        fir_2fa_memzero(sk, sizeof(sk));
        fir_2fa_memzero(sk_hex, sizeof(sk_hex));
        fprintf(stderr, "sig-keygen: hex encoding failed\n");
        return 1;
    }
    sk_hex[64] = '\n';
    sk_hex[65] = '\0';
    pk_hex[64] = '\n';
    pk_hex[65] = '\0';

    int priv_fd = open(priv_out, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (priv_fd < 0) {
        fir_2fa_memzero(sk, sizeof(sk));
        fir_2fa_memzero(sk_hex, sizeof(sk_hex));
        fprintf(stderr, "sig-keygen: failed to create private key '%s': %s\n", priv_out, strerror(errno));
        return 1;
    }
    (void)fchmod(priv_fd, 0600);
    int wrc = fir_ed25519_write_all_fd(priv_fd, (const uint8_t *)sk_hex, 65u);
    int crc = close(priv_fd);
    fir_2fa_memzero(sk, sizeof(sk));
    fir_2fa_memzero(sk_hex, sizeof(sk_hex));
    if (wrc != 0 || crc != 0) {
        (void)unlink(priv_out);
        fprintf(stderr, "sig-keygen: failed writing private key '%s'\n", priv_out);
        return 1;
    }

    int pub_fd = open(pub_out, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (pub_fd < 0) {
        (void)unlink(priv_out);
        fprintf(stderr, "sig-keygen: failed to create public key '%s': %s\n", pub_out, strerror(errno));
        return 1;
    }
    (void)fchmod(pub_fd, 0644);
    wrc = fir_ed25519_write_all_fd(pub_fd, (const uint8_t *)pk_hex, 65u);
    crc = close(pub_fd);
    if (wrc != 0 || crc != 0) {
        (void)unlink(pub_out);
        (void)unlink(priv_out);
        fprintf(stderr, "sig-keygen: failed writing public key '%s'\n", pub_out);
        return 1;
    }

    /* NEVER print private key; print public key hex only. */
    pk_hex[64] = '\0';
    printf("%s\n", pk_hex);
    fflush(stdout);
    return 0;
}

FIR_ED25519_MAYBE_UNUSED
static int cmd_sig_sign(int argc, char **argv) {
    const char *file_path = NULL;
    const char *key_path = NULL;
    const char *out_path = NULL;

    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--key") == 0 && i + 1 < argc) {
            key_path = argv[++i];
        } else if ((strcmp(argv[i], "-o") == 0 || strcmp(argv[i], "--out") == 0) && i + 1 < argc) {
            out_path = argv[++i];
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            printf("Usage: %s sig-sign <file> --key <priv_file> -o <file.sig>\n", argv[0]);
            return 0;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "sig-sign: unknown or incomplete option '%s'\n", argv[i]);
            return 2;
        } else if (!file_path) {
            file_path = argv[i];
        } else {
            fprintf(stderr, "sig-sign: unexpected extra argument '%s'\n", argv[i]);
            return 2;
        }
    }
    if (!file_path || !key_path || !out_path) {
        fprintf(stderr, "Usage: %s sig-sign <file> --key <priv_file> -o <file.sig>\n", argv[0]);
        return 2;
    }

    uint8_t sk[32];
    uint8_t pk[32];
    uint8_t digest[32];
    uint8_t msg[47];
    uint8_t sig[64];
    memset(sk, 0, sizeof(sk));

    if (fir_ed25519_read_hex_file(key_path, 32u, sk) != 0) {
        fir_2fa_memzero(sk, sizeof(sk));
        fprintf(stderr, "sig-sign: failed to read 64-hex private key from '%s'\n", key_path);
        return 1;
    }
    if (fir_ed25519_sha256_file(file_path, digest) != 0) {
        fir_2fa_memzero(sk, sizeof(sk));
        fprintf(stderr, "sig-sign: failed to hash file '%s': %s\n", file_path, strerror(errno));
        return 1;
    }

    fir_ed25519_pubkey(pk, sk);
    fir_ed25519_build_v1_msg(msg, digest);
    fir_ed25519_sign(sig, msg, sizeof(msg), sk, pk);
    fir_2fa_memzero(sk, sizeof(sk));

    char pk_hex[65], sha_hex[65], sig_hex[129];
    if (fir_2fa_hex_encode(pk, 32u, pk_hex, sizeof(pk_hex)) != 0 ||
        fir_2fa_hex_encode(digest, 32u, sha_hex, sizeof(sha_hex)) != 0 ||
        fir_2fa_hex_encode(sig, 64u, sig_hex, sizeof(sig_hex)) != 0) {
        fprintf(stderr, "sig-sign: hex encoding failed\n");
        return 1;
    }

    char out_buf[512];
    int n = snprintf(out_buf, sizeof(out_buf),
                     "version=%s\n"
                     "pubkey=%s\n"
                     "sha256=%s\n"
                     "sig=%s\n",
                     FIR_SIG_V1_DOMAIN, pk_hex, sha_hex, sig_hex);
    if (n <= 0 || (size_t)n >= sizeof(out_buf)) {
        fprintf(stderr, "sig-sign: signature format overflow\n");
        return 1;
    }

    int fd = open(out_path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) {
        fprintf(stderr, "sig-sign: failed to open '%s': %s\n", out_path, strerror(errno));
        return 1;
    }
    int wrc = fir_ed25519_write_all_fd(fd, (const uint8_t *)out_buf, (size_t)n);
    int crc = close(fd);
    if (wrc != 0 || crc != 0) {
        (void)unlink(out_path);
        fprintf(stderr, "sig-sign: failed writing '%s'\n", out_path);
        return 1;
    }

    printf("Signed '%s' -> '%s' (pubkey=%s sha256=%s)\n", file_path, out_path, pk_hex, sha_hex);
    fflush(stdout);
    return 0;
}

FIR_ED25519_MAYBE_UNUSED
static int cmd_sig_verify(int argc, char **argv) {
    const char *file_path = NULL;
    const char *sig_path = NULL;
    const char *pub_arg = NULL;

    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--pub") == 0 && i + 1 < argc) {
            pub_arg = argv[++i];
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            printf("Usage: %s sig-verify <file> <file.sig> --pub <pub_file_or_64hex>\n", argv[0]);
            return 0;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "sig-verify: unknown or incomplete option '%s'\n", argv[i]);
            return 2;
        } else if (!file_path) {
            file_path = argv[i];
        } else if (!sig_path) {
            sig_path = argv[i];
        } else {
            fprintf(stderr, "sig-verify: unexpected extra argument '%s'\n", argv[i]);
            return 2;
        }
    }
    if (!file_path || !sig_path || !pub_arg) {
        fprintf(stderr, "Usage: %s sig-verify <file> <file.sig> --pub <pub_file_or_64hex>\n", argv[0]);
        return 2;
    }

    uint8_t supplied_pk[32];
    if (fir_ed25519_parse_hex(pub_arg, 32u, supplied_pk) != 0) {
        if (fir_ed25519_read_hex_file(pub_arg, 32u, supplied_pk) != 0) {
            fprintf(stderr, "sig-verify: invalid --pub (expected 64-hex string or key file '%s')\n", pub_arg);
            return 1;
        }
    }

    /* Read detached ASCII signature file */
    int sfd = open(sig_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (sfd < 0) {
        fprintf(stderr, "sig-verify: failed to open signature file '%s': %s\n", sig_path, strerror(errno));
        return 1;
    }
    struct stat sst;
    if (fstat(sfd, &sst) != 0 || !S_ISREG(sst.st_mode) || sst.st_size <= 0 || sst.st_size > 4096) {
        close(sfd);
        fprintf(stderr, "sig-verify: invalid signature file '%s'\n", sig_path);
        return 1;
    }
    char sbuf[4097];
    size_t sgot = 0u;
    while (sgot + 1u < sizeof(sbuf)) {
        ssize_t r = read(sfd, sbuf + sgot, sizeof(sbuf) - 1u - sgot);
        if (r < 0) {
            if (errno == EINTR) continue;
            close(sfd);
            fprintf(stderr, "sig-verify: failed reading '%s'\n", sig_path);
            return 1;
        }
        if (r == 0) break;
        sgot += (size_t)r;
    }
    close(sfd);
    sbuf[sgot] = '\0';

    int seen_ver = 0, seen_pk = 0, seen_sha = 0, seen_sig = 0;
    uint8_t sig_pk[32];
    uint8_t sig_sha[32];
    uint8_t sig_bytes[64];
    char sig_sha_hex[65];
    char sig_pk_hex[65];
    memset(sig_sha_hex, 0, sizeof(sig_sha_hex));
    memset(sig_pk_hex, 0, sizeof(sig_pk_hex));

    size_t pos = 0u;
    while (pos < sgot) {
        size_t lstart = pos;
        while (pos < sgot && sbuf[pos] != '\n') pos++;
        size_t llen = pos - lstart;
        if (llen > 0u && sbuf[lstart + llen - 1u] == '\r') llen--;
        if (pos < sgot && sbuf[pos] == '\n') pos++;
        if (llen == 0u) continue;

        const char *line = sbuf + lstart;
        if (line[0] == '#') continue;
        const char *eq = (const char *)memchr(line, '=', llen);
        if (!eq) {
            fprintf(stderr, "sig-verify: malformed line in '%s'\n", sig_path);
            return 1;
        }
        size_t klen = (size_t)(eq - line);
        const char *val = eq + 1;
        size_t vlen = llen - klen - 1u;
        char vbuf[256];
        if (vlen >= sizeof(vbuf)) {
            fprintf(stderr, "sig-verify: overly long field in '%s'\n", sig_path);
            return 1;
        }
        memcpy(vbuf, val, vlen);
        vbuf[vlen] = '\0';

        if (klen == 7u && memcmp(line, "version", 7u) == 0) {
            if (seen_ver || strcmp(vbuf, FIR_SIG_V1_DOMAIN) != 0) {
                fprintf(stderr, "sig-verify: unsupported or duplicate version '%s'\n", vbuf);
                return 1;
            }
            seen_ver = 1;
        } else if (klen == 6u && memcmp(line, "pubkey", 6u) == 0) {
            if (seen_pk || fir_ed25519_parse_hex(vbuf, 32u, sig_pk) != 0) {
                fprintf(stderr, "sig-verify: invalid or duplicate pubkey field\n");
                return 1;
            }
            memcpy(sig_pk_hex, vbuf, 65u);
            seen_pk = 1;
        } else if (klen == 6u && memcmp(line, "sha256", 6u) == 0) {
            if (seen_sha || fir_ed25519_parse_hex(vbuf, 32u, sig_sha) != 0) {
                fprintf(stderr, "sig-verify: invalid or duplicate sha256 field\n");
                return 1;
            }
            memcpy(sig_sha_hex, vbuf, 65u);
            seen_sha = 1;
        } else if (klen == 3u && memcmp(line, "sig", 3u) == 0) {
            if (seen_sig || fir_ed25519_parse_hex(vbuf, 64u, sig_bytes) != 0) {
                fprintf(stderr, "sig-verify: invalid or duplicate sig field\n");
                return 1;
            }
            seen_sig = 1;
        } else {
            fprintf(stderr, "sig-verify: unknown field in '%s'\n", sig_path);
            return 1;
        }
    }

    if (!seen_ver || !seen_pk || !seen_sha || !seen_sig) {
        fprintf(stderr, "sig-verify: incomplete signature file '%s'\n", sig_path);
        return 1;
    }

    if (!fir_2fa_ct_eq(sig_pk, supplied_pk, 32u)) {
        fprintf(stderr, "sig-verify: FAILED — signature pubkey does not match --pub\n");
        return 1;
    }

    uint8_t computed_sha[32];
    if (fir_ed25519_sha256_file(file_path, computed_sha) != 0) {
        fprintf(stderr, "sig-verify: failed to hash '%s': %s\n", file_path, strerror(errno));
        return 1;
    }
    if (!fir_2fa_ct_eq(computed_sha, sig_sha, 32u)) {
        fprintf(stderr, "sig-verify: FAILED — file SHA-256 mismatch (file tampered)\n");
        return 1;
    }

    uint8_t msg[47];
    fir_ed25519_build_v1_msg(msg, computed_sha);
    if (fir_ed25519_verify(sig_bytes, msg, sizeof(msg), supplied_pk) != 0) {
        fprintf(stderr, "sig-verify: FAILED — invalid Ed25519 signature\n");
        return 1;
    }

    printf("OK: valid Ed25519 signature (pubkey=%s sha256=%s)\n", sig_pk_hex, sig_sha_hex);
    fflush(stdout);
    return 0;
}

#endif /* FIR_ED25519_C_INCLUDED */
