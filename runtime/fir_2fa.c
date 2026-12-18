/*
 * fir_2fa.c — JUDECCA v1.3.0 Local Offline 2FA (RFC 6238 TOTP + Encrypted Vault)
 *             and Discord Bot 2FA Approval HTTP Bridge Client.
 *
 * Pure C99 + POSIX. Zero external crypto or HTTP library dependencies.
 * Can be either #include-d directly into selfhost_driver.c or compiled standalone.
 */
#ifndef FIR_2FA_C_INCLUDED
#define FIR_2FA_C_INCLUDED

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif

/* =========================================================================
 * Constants (J2FA1 legacy 108B + J2FA2 hardened 136B)
 * ========================================================================= */

#define FIR_2FA_VAULT_MAGIC         "J2FA1\0\0\0"
#define FIR_2FA_V2_VAULT_MAGIC      "J2FA2\0\0\0"
#define FIR_2FA_VAULT_MAGIC_LEN     8u
#define FIR_2FA_SALT_LEN            16u
#define FIR_2FA_NONCE_LEN           16u
#define FIR_2FA_TOTP_SECRET_LEN     20u
#define FIR_2FA_SEED_LEN            32u
#define FIR_2FA_STEP_LEN            8u
#define FIR_2FA_PLAIN_LEN           (FIR_2FA_TOTP_SECRET_LEN + FIR_2FA_SEED_LEN) /* 52 (J2FA1) */
#define FIR_2FA_V2_PLAIN_LEN        (FIR_2FA_TOTP_SECRET_LEN + FIR_2FA_SEED_LEN + FIR_2FA_STEP_LEN) /* 60 (J2FA2) */
#define FIR_2FA_TAG_LEN             32u
#define FIR_2FA_VAULT_SIZE          (FIR_2FA_VAULT_MAGIC_LEN + FIR_2FA_SALT_LEN + FIR_2FA_PLAIN_LEN + FIR_2FA_TAG_LEN) /* 108 */
#define FIR_2FA_V2_AUTH_LEN         (FIR_2FA_VAULT_MAGIC_LEN + 4u + FIR_2FA_SALT_LEN + FIR_2FA_NONCE_LEN + FIR_2FA_V2_PLAIN_LEN) /* 104 */
#define FIR_2FA_V2_VAULT_SIZE       (FIR_2FA_V2_AUTH_LEN + FIR_2FA_TAG_LEN) /* 136 */
#define FIR_2FA_KDF_ROUNDS          10000u
#define FIR_2FA_V2_DEFAULT_ROUNDS   600000u
#define FIR_2FA_V2_MIN_ROUNDS       200000u
#define FIR_2FA_V2_MAX_ROUNDS       10000000u
#define FIR_2FA_MIN_PIN_LEN         8u

/* =========================================================================
 * Constant-time helpers & secure memory wiping
 * ========================================================================= */

static void fir_2fa_memzero(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0;
    }
}

static int fir_2fa_ct_eq(const uint8_t *a, const uint8_t *b, size_t len) {
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0;
}

static int fir_2fa_ct_eq_u32(uint32_t a, uint32_t b) {
    uint32_t x = a ^ b;
    x |= x >> 16;
    x |= x >> 8;
    x |= x >> 4;
    x |= x >> 2;
    x |= x >> 1;
    return (int)(1u ^ (x & 1u));
}

static uint32_t fir_2fa_rotl32(uint32_t x, unsigned int n) {
    return (x << n) | (x >> (32u - n));
}

static uint32_t fir_2fa_rotr32(uint32_t x, unsigned int n) {
    return (x >> n) | (x << (32u - n));
}

static uint32_t fir_2fa_load_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           ((uint32_t)p[3]);
}

static void fir_2fa_store_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

static uint64_t fir_2fa_load_be64(const uint8_t *p) {
    return ((uint64_t)p[0] << 56) |
           ((uint64_t)p[1] << 48) |
           ((uint64_t)p[2] << 40) |
           ((uint64_t)p[3] << 32) |
           ((uint64_t)p[4] << 24) |
           ((uint64_t)p[5] << 16) |
           ((uint64_t)p[6] << 8)  |
           ((uint64_t)p[7]);
}

static void fir_2fa_store_be64(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v >> 56);
    p[1] = (uint8_t)(v >> 48);
    p[2] = (uint8_t)(v >> 40);
    p[3] = (uint8_t)(v >> 32);
    p[4] = (uint8_t)(v >> 24);
    p[5] = (uint8_t)(v >> 16);
    p[6] = (uint8_t)(v >> 8);
    p[7] = (uint8_t)(v);
}

/* =========================================================================
 * RFC 3174 SHA-1
 * ========================================================================= */

typedef struct {
    uint32_t state[5];
    uint64_t total_len;
    uint8_t  buf[64];
    size_t   buflen;
} fir_2fa_sha1_ctx;

static void fir_2fa_sha1_compress(uint32_t state[5], const uint8_t block[64]) {
    uint32_t w[80];
    for (int i = 0; i < 16; i++) {
        w[i] = fir_2fa_load_be32(block + (size_t)i * 4u);
    }
    for (int i = 16; i < 80; i++) {
        w[i] = fir_2fa_rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1u);
    }

    uint32_t a = state[0];
    uint32_t b = state[1];
    uint32_t c = state[2];
    uint32_t d = state[3];
    uint32_t e = state[4];

    for (int i = 0; i < 80; i++) {
        uint32_t f, k;
        if (i < 20) {
            f = (b & c) | ((~b) & d);
            k = 0x5A827999u;
        } else if (i < 40) {
            f = b ^ c ^ d;
            k = 0x6ED9EBA1u;
        } else if (i < 60) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8F1BBCDCu;
        } else {
            f = b ^ c ^ d;
            k = 0xCA62C1D6u;
        }
        uint32_t temp = fir_2fa_rotl32(a, 5u) + f + e + k + w[i];
        e = d;
        d = c;
        c = fir_2fa_rotl32(b, 30u);
        b = a;
        a = temp;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;

    fir_2fa_memzero(w, sizeof(w));
}

static void fir_2fa_sha1_init(fir_2fa_sha1_ctx *ctx) {
    ctx->state[0] = 0x67452301u;
    ctx->state[1] = 0xEFCDAB89u;
    ctx->state[2] = 0x98BADCFEu;
    ctx->state[3] = 0x10325476u;
    ctx->state[4] = 0xC3D2E1F0u;
    ctx->total_len = 0;
    ctx->buflen = 0;
}

static void fir_2fa_sha1_update(fir_2fa_sha1_ctx *ctx, const uint8_t *data, size_t len) {
    ctx->total_len += (uint64_t)len;
    size_t off = 0;
    if (ctx->buflen > 0) {
        size_t take = 64u - ctx->buflen;
        if (take > len) take = len;
        memcpy(ctx->buf + ctx->buflen, data, take);
        ctx->buflen += take;
        off += take;
        if (ctx->buflen == 64u) {
            fir_2fa_sha1_compress(ctx->state, ctx->buf);
            ctx->buflen = 0;
        }
    }
    while (off + 64u <= len) {
        fir_2fa_sha1_compress(ctx->state, data + off);
        off += 64u;
    }
    if (off < len) {
        ctx->buflen = len - off;
        memcpy(ctx->buf, data + off, ctx->buflen);
    }
}

static void fir_2fa_sha1_final(fir_2fa_sha1_ctx *ctx, uint8_t out[20]) {
    uint64_t bit_len = ctx->total_len * 8u;
    ctx->buf[ctx->buflen++] = 0x80u;
    if (ctx->buflen > 56u) {
        memset(ctx->buf + ctx->buflen, 0, 64u - ctx->buflen);
        fir_2fa_sha1_compress(ctx->state, ctx->buf);
        ctx->buflen = 0;
    }
    memset(ctx->buf + ctx->buflen, 0, 56u - ctx->buflen);
    fir_2fa_store_be64(ctx->buf + 56u, bit_len);
    fir_2fa_sha1_compress(ctx->state, ctx->buf);

    for (int i = 0; i < 5; i++) {
        fir_2fa_store_be32(out + (size_t)i * 4u, ctx->state[i]);
    }
    fir_2fa_memzero(ctx, sizeof(*ctx));
}

static void fir_2fa_hmac_sha1(const uint8_t *key, size_t key_len,
                              const uint8_t *msg, size_t msg_len,
                              uint8_t out[20]) {
    uint8_t k_block[64];
    uint8_t ipad[64];
    uint8_t opad[64];
    uint8_t inner_hash[20];
    fir_2fa_sha1_ctx ctx;

    memset(k_block, 0, sizeof(k_block));
    if (key_len > 64u) {
        fir_2fa_sha1_init(&ctx);
        fir_2fa_sha1_update(&ctx, key, key_len);
        fir_2fa_sha1_final(&ctx, k_block);
    } else if (key_len > 0) {
        memcpy(k_block, key, key_len);
    }

    for (size_t i = 0; i < 64u; i++) {
        ipad[i] = (uint8_t)(k_block[i] ^ 0x36u);
        opad[i] = (uint8_t)(k_block[i] ^ 0x5Cu);
    }

    fir_2fa_sha1_init(&ctx);
    fir_2fa_sha1_update(&ctx, ipad, 64u);
    if (msg_len > 0) {
        fir_2fa_sha1_update(&ctx, msg, msg_len);
    }
    fir_2fa_sha1_final(&ctx, inner_hash);

    fir_2fa_sha1_init(&ctx);
    fir_2fa_sha1_update(&ctx, opad, 64u);
    fir_2fa_sha1_update(&ctx, inner_hash, 20u);
    fir_2fa_sha1_final(&ctx, out);

    fir_2fa_memzero(k_block, sizeof(k_block));
    fir_2fa_memzero(ipad, sizeof(ipad));
    fir_2fa_memzero(opad, sizeof(opad));
    fir_2fa_memzero(inner_hash, sizeof(inner_hash));
}

/* =========================================================================
 * FIPS 180-4 SHA-256 & HMAC-SHA256
 * ========================================================================= */

typedef struct {
    uint32_t state[8];
    uint64_t total_len;
    uint8_t  buf[64];
    size_t   buflen;
} fir_2fa_sha256_ctx;

static const uint32_t fir_2fa_sha256_k[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static void fir_2fa_sha256_compress_fast(uint32_t state[8], const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = fir_2fa_load_be32(block + (size_t)i * 4u);
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = fir_2fa_rotr32(w[i - 15], 7u) ^ fir_2fa_rotr32(w[i - 15], 18u) ^ (w[i - 15] >> 3);
        uint32_t s1 = fir_2fa_rotr32(w[i - 2], 17u) ^ fir_2fa_rotr32(w[i - 2], 19u) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = state[0];
    uint32_t b = state[1];
    uint32_t c = state[2];
    uint32_t d = state[3];
    uint32_t e = state[4];
    uint32_t f = state[5];
    uint32_t g = state[6];
    uint32_t h = state[7];

    for (int i = 0; i < 64; i++) {
        uint32_t S1 = fir_2fa_rotr32(e, 6u) ^ fir_2fa_rotr32(e, 11u) ^ fir_2fa_rotr32(e, 25u);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + fir_2fa_sha256_k[i] + w[i];
        uint32_t S0 = fir_2fa_rotr32(a, 2u) ^ fir_2fa_rotr32(a, 13u) ^ fir_2fa_rotr32(a, 22u);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((noinline))
#endif
static void fir_2fa_scrub_compress_stack(void) {
    uint8_t scrub[320];
    fir_2fa_memzero(scrub, sizeof(scrub));
}

static void fir_2fa_sha256_compress(uint32_t state[8], const uint8_t block[64]) {
    fir_2fa_sha256_compress_fast(state, block);
    fir_2fa_scrub_compress_stack();
}

static void fir_2fa_sha256_init(fir_2fa_sha256_ctx *ctx) {
    ctx->state[0] = 0x6a09e667u;
    ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u;
    ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu;
    ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu;
    ctx->state[7] = 0x5be0cd19u;
    ctx->total_len = 0;
    ctx->buflen = 0;
}

static void fir_2fa_sha256_update(fir_2fa_sha256_ctx *ctx, const uint8_t *data, size_t len) {
    ctx->total_len += (uint64_t)len;
    size_t off = 0;
    if (ctx->buflen > 0) {
        size_t take = 64u - ctx->buflen;
        if (take > len) take = len;
        memcpy(ctx->buf + ctx->buflen, data, take);
        ctx->buflen += take;
        off += take;
        if (ctx->buflen == 64u) {
            fir_2fa_sha256_compress(ctx->state, ctx->buf);
            ctx->buflen = 0;
        }
    }
    while (off + 64u <= len) {
        fir_2fa_sha256_compress(ctx->state, data + off);
        off += 64u;
    }
    if (off < len) {
        ctx->buflen = len - off;
        memcpy(ctx->buf, data + off, ctx->buflen);
    }
}

static void fir_2fa_sha256_final(fir_2fa_sha256_ctx *ctx, uint8_t out[32]) {
    uint64_t bit_len = ctx->total_len * 8u;
    ctx->buf[ctx->buflen++] = 0x80u;
    if (ctx->buflen > 56u) {
        memset(ctx->buf + ctx->buflen, 0, 64u - ctx->buflen);
        fir_2fa_sha256_compress(ctx->state, ctx->buf);
        ctx->buflen = 0;
    }
    memset(ctx->buf + ctx->buflen, 0, 56u - ctx->buflen);
    fir_2fa_store_be64(ctx->buf + 56u, bit_len);
    fir_2fa_sha256_compress(ctx->state, ctx->buf);

    for (int i = 0; i < 8; i++) {
        fir_2fa_store_be32(out + (size_t)i * 4u, ctx->state[i]);
    }
    fir_2fa_memzero(ctx, sizeof(*ctx));
}

static void fir_2fa_hmac_sha256(const uint8_t *key, size_t key_len,
                                const uint8_t *msg, size_t msg_len,
                                uint8_t out[32]) {
    uint8_t k_block[64];
    uint8_t ipad[64];
    uint8_t opad[64];
    uint8_t inner_hash[32];
    fir_2fa_sha256_ctx ctx;

    memset(k_block, 0, sizeof(k_block));
    if (key_len > 64u) {
        fir_2fa_sha256_init(&ctx);
        fir_2fa_sha256_update(&ctx, key, key_len);
        fir_2fa_sha256_final(&ctx, k_block);
    } else if (key_len > 0) {
        memcpy(k_block, key, key_len);
    }

    for (size_t i = 0; i < 64u; i++) {
        ipad[i] = (uint8_t)(k_block[i] ^ 0x36u);
        opad[i] = (uint8_t)(k_block[i] ^ 0x5Cu);
    }

    fir_2fa_sha256_init(&ctx);
    fir_2fa_sha256_update(&ctx, ipad, 64u);
    if (msg_len > 0) {
        fir_2fa_sha256_update(&ctx, msg, msg_len);
    }
    fir_2fa_sha256_final(&ctx, inner_hash);

    fir_2fa_sha256_init(&ctx);
    fir_2fa_sha256_update(&ctx, opad, 64u);
    fir_2fa_sha256_update(&ctx, inner_hash, 32u);
    fir_2fa_sha256_final(&ctx, out);

    fir_2fa_memzero(k_block, sizeof(k_block));
    fir_2fa_memzero(ipad, sizeof(ipad));
    fir_2fa_memzero(opad, sizeof(opad));
    fir_2fa_memzero(inner_hash, sizeof(inner_hash));
}

/* =========================================================================
 * Base32, Hex, /dev/urandom, KDF
 * ========================================================================= */

static int fir_2fa_base32_encode(const uint8_t *in, size_t in_len, char *out, size_t out_cap) {
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    size_t out_pos = 0;
    uint32_t buffer = 0;
    int bits_left = 0;

    for (size_t i = 0; i < in_len; i++) {
        buffer = (buffer << 8) | in[i];
        bits_left += 8;
        while (bits_left >= 5) {
            if (out_pos + 1u >= out_cap) return -1;
            bits_left -= 5;
            out[out_pos++] = alphabet[(buffer >> bits_left) & 0x1Fu];
        }
    }
    if (bits_left > 0) {
        if (out_pos + 1u >= out_cap) return -1;
        out[out_pos++] = alphabet[(buffer << (5 - bits_left)) & 0x1Fu];
    }
    if (out_pos >= out_cap) return -1;
    out[out_pos] = '\0';
    return 0;
}

static int fir_2fa_hex_encode(const uint8_t *in, size_t in_len, char *out, size_t out_cap) {
    static const char hex[] = "0123456789abcdef";
    if (!out || out_cap < in_len * 2u + 1u) return -1;
    for (size_t i = 0; i < in_len; i++) {
        out[i * 2u]      = hex[(in[i] >> 4) & 0x0Fu];
        out[i * 2u + 1u] = hex[in[i] & 0x0Fu];
    }
    out[in_len * 2u] = '\0';
    return 0;
}

static int fir_2fa_urandom(uint8_t *buf, size_t len) {
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return -1;
    size_t got = 0;
    while (got < len) {
        ssize_t n = read(fd, buf + got, len - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        if (n == 0) {
            close(fd);
            return -1;
        }
        got += (size_t)n;
    }
    close(fd);
    return 0;
}

static void fir_2fa_derive_key(const char *pin, const uint8_t salt[FIR_2FA_SALT_LEN], uint8_t out_key[32]) {
    size_t pin_len = strlen(pin);
    fir_2fa_sha256_ctx ctx;

    fir_2fa_sha256_init(&ctx);
    fir_2fa_sha256_update(&ctx, (const uint8_t *)pin, pin_len);
    fir_2fa_sha256_update(&ctx, salt, FIR_2FA_SALT_LEN);
    fir_2fa_sha256_final(&ctx, out_key);

    for (uint32_t r = 1; r < FIR_2FA_KDF_ROUNDS; r++) {
        fir_2fa_sha256_init(&ctx);
        fir_2fa_sha256_update(&ctx, out_key, 32u);
        fir_2fa_sha256_update(&ctx, (const uint8_t *)pin, pin_len);
        fir_2fa_sha256_update(&ctx, salt, FIR_2FA_SALT_LEN);
        fir_2fa_sha256_final(&ctx, out_key);
    }
}

static void fir_2fa_expand_keys(const uint8_t master_key[32],
                                uint8_t keystream[FIR_2FA_PLAIN_LEN],
                                uint8_t mac_key[32]) {
    fir_2fa_sha256_ctx ctx;
    uint8_t blk1[32];

    fir_2fa_sha256_init(&ctx);
    fir_2fa_sha256_update(&ctx, master_key, 32u);
    fir_2fa_sha256_update(&ctx, (const uint8_t *)"J2FA1-ENC0", 10u);
    fir_2fa_sha256_final(&ctx, keystream);

    fir_2fa_sha256_init(&ctx);
    fir_2fa_sha256_update(&ctx, master_key, 32u);
    fir_2fa_sha256_update(&ctx, (const uint8_t *)"J2FA1-ENC1", 10u);
    fir_2fa_sha256_final(&ctx, blk1);
    memcpy(keystream + 32u, blk1, FIR_2FA_PLAIN_LEN - 32u);

    fir_2fa_sha256_init(&ctx);
    fir_2fa_sha256_update(&ctx, master_key, 32u);
    fir_2fa_sha256_update(&ctx, (const uint8_t *)"J2FA1-MAC0", 10u);
    fir_2fa_sha256_final(&ctx, mac_key);

    fir_2fa_memzero(blk1, sizeof(blk1));
}

/* PBKDF2-HMAC-SHA256 (dkLen = 32) with ipad/opad SHA-256 midstate caching. */
static void fir_2fa_pbkdf2_sha256(const char *pin,
                                  const uint8_t salt[FIR_2FA_SALT_LEN],
                                  uint32_t rounds,
                                  uint8_t out_key[32]) {
    size_t pin_len = pin ? strlen(pin) : 0u;
    uint8_t k_block[64];
    uint8_t ipad[64];
    uint8_t opad[64];
    uint32_t ipad_state[8];
    uint32_t opad_state[8];
    fir_2fa_sha256_ctx ctx;

    memset(k_block, 0, sizeof(k_block));
    if (pin_len > 64u) {
        fir_2fa_sha256_init(&ctx);
        fir_2fa_sha256_update(&ctx, (const uint8_t *)pin, pin_len);
        fir_2fa_sha256_final(&ctx, k_block);
    } else if (pin_len > 0u) {
        memcpy(k_block, pin, pin_len);
    }

    for (size_t i = 0; i < 64u; i++) {
        ipad[i] = (uint8_t)(k_block[i] ^ 0x36u);
        opad[i] = (uint8_t)(k_block[i] ^ 0x5Cu);
    }

    fir_2fa_sha256_init(&ctx);
    memcpy(ipad_state, ctx.state, sizeof(ipad_state));
    memcpy(opad_state, ctx.state, sizeof(opad_state));
    fir_2fa_sha256_compress_fast(ipad_state, ipad);
    fir_2fa_sha256_compress_fast(opad_state, opad);

    /* U_1 = HMAC-SHA256(pin, salt[16] || INT_32_BE(1)) */
    uint8_t int1[4] = { 0u, 0u, 0u, 1u };
    uint8_t inner[32];
    memcpy(ctx.state, ipad_state, sizeof(ipad_state));
    ctx.total_len = 64u;
    ctx.buflen = 0u;
    fir_2fa_sha256_update(&ctx, salt, FIR_2FA_SALT_LEN);
    fir_2fa_sha256_update(&ctx, int1, sizeof(int1));
    fir_2fa_sha256_final(&ctx, inner);

    /* Padded 64-byte block template for 32-byte payload after a 64-byte ipad/opad block (total 96B = 768 bits) */
    uint8_t blk[64];
    memset(blk, 0, sizeof(blk));
    memcpy(blk, inner, 32u);
    blk[32] = 0x80u;
    fir_2fa_store_be64(blk + 56u, (64ull + 32ull) * 8ull);

    uint32_t st[8];
    uint32_t acc[8];
    memcpy(st, opad_state, sizeof(st));
    fir_2fa_sha256_compress_fast(st, blk);
    for (int j = 0; j < 8; j++) {
        acc[j] = st[j];
        fir_2fa_store_be32(blk + (size_t)j * 4u, st[j]);
    }

    /* U_2 .. U_rounds using cached midstates and pre-padded 64B single-block buffer */
    for (uint32_t r = 1u; r < rounds; r++) {
        memcpy(st, ipad_state, sizeof(st));
        fir_2fa_sha256_compress_fast(st, blk);
        for (int j = 0; j < 8; j++) {
            fir_2fa_store_be32(blk + (size_t)j * 4u, st[j]);
        }

        memcpy(st, opad_state, sizeof(st));
        fir_2fa_sha256_compress_fast(st, blk);
        for (int j = 0; j < 8; j++) {
            acc[j] ^= st[j];
            fir_2fa_store_be32(blk + (size_t)j * 4u, st[j]);
        }
    }
    fir_2fa_scrub_compress_stack();

    for (int j = 0; j < 8; j++) {
        fir_2fa_store_be32(out_key + (size_t)j * 4u, acc[j]);
    }

    fir_2fa_memzero(k_block, sizeof(k_block));
    fir_2fa_memzero(ipad, sizeof(ipad));
    fir_2fa_memzero(opad, sizeof(opad));
    fir_2fa_memzero(ipad_state, sizeof(ipad_state));
    fir_2fa_memzero(opad_state, sizeof(opad_state));
    fir_2fa_memzero(inner, sizeof(inner));
    fir_2fa_memzero(blk, sizeof(blk));
    fir_2fa_memzero(st, sizeof(st));
    fir_2fa_memzero(acc, sizeof(acc));
}

static void fir_2fa_expand_keys_v2(const uint8_t master_key[32],
                                   const uint8_t enc_nonce[FIR_2FA_NONCE_LEN],
                                   uint8_t enc_ks[FIR_2FA_V2_PLAIN_LEN],
                                   uint8_t mac_key[32]) {
    uint8_t msg[FIR_2FA_NONCE_LEN + 10u];
    uint8_t blk[32];

    memcpy(msg, enc_nonce, FIR_2FA_NONCE_LEN);

    memcpy(msg + FIR_2FA_NONCE_LEN, "J2FA2-ENC\x01", 10u);
    fir_2fa_hmac_sha256(master_key, 32u, msg, sizeof(msg), blk);
    memcpy(enc_ks, blk, 32u);

    memcpy(msg + FIR_2FA_NONCE_LEN, "J2FA2-ENC\x02", 10u);
    fir_2fa_hmac_sha256(master_key, 32u, msg, sizeof(msg), blk);
    memcpy(enc_ks + 32u, blk, FIR_2FA_V2_PLAIN_LEN - 32u);

    memcpy(msg + FIR_2FA_NONCE_LEN, "J2FA2-MAC\x01", 10u);
    fir_2fa_hmac_sha256(master_key, 32u, msg, sizeof(msg), mac_key);

    fir_2fa_memzero(msg, sizeof(msg));
    fir_2fa_memzero(blk, sizeof(blk));
}

/* =========================================================================
 * Public API: RFC 6238 TOTP
 * ========================================================================= */

static uint32_t fir_2fa_totp_code_step(const uint8_t *secret, size_t secret_len, uint64_t counter) {
    uint8_t msg[8];
    uint8_t digest[20];

    fir_2fa_store_be64(msg, counter);
    fir_2fa_hmac_sha1(secret, secret_len, msg, sizeof(msg), digest);

    uint8_t offset = (uint8_t)(digest[19] & 0x0Fu);
    uint32_t bin_code = ((uint32_t)(digest[offset]     & 0x7Fu) << 24) |
                        ((uint32_t)(digest[offset + 1] & 0xFFu) << 16) |
                        ((uint32_t)(digest[offset + 2] & 0xFFu) << 8)  |
                        ((uint32_t)(digest[offset + 3] & 0xFFu));

    fir_2fa_memzero(digest, sizeof(digest));
    fir_2fa_memzero(msg, sizeof(msg));
    return bin_code % 1000000u;
}

uint32_t fir_2fa_totp_code(const uint8_t *secret, size_t secret_len, uint64_t unix_time) {
    return fir_2fa_totp_code_step(secret, secret_len, unix_time / 30u);
}

/* Match TOTP in [now-30, now, now+30] (constant-time comparisons) and enforce replay protection:
 * requires (int64_t)matched_step > last_totp_step. */
static int fir_2fa_match_totp_step(const uint8_t *secret, size_t secret_len,
                                   uint32_t user_code, uint64_t now,
                                   int64_t last_totp_step, uint64_t *out_matched_step) {
    if (!secret || secret_len == 0) return 0;

    int has_prev = (now >= 30u) ? 1 : 0;
    uint64_t s_prev = has_prev ? ((now - 30u) / 30u) : 0u;
    uint64_t s_curr = now / 30u;
    uint64_t s_next = s_curr + 1u;

    uint32_t c_prev = fir_2fa_totp_code_step(secret, secret_len, s_prev);
    uint32_t c_curr = fir_2fa_totp_code_step(secret, secret_len, s_curr);
    uint32_t c_next = fir_2fa_totp_code_step(secret, secret_len, s_next);

    int m_prev = fir_2fa_ct_eq_u32(c_prev, user_code) & has_prev;
    int m_curr = fir_2fa_ct_eq_u32(c_curr, user_code);
    int m_next = fir_2fa_ct_eq_u32(c_next, user_code);

    if (m_prev && (int64_t)s_prev > last_totp_step) {
        if (out_matched_step) *out_matched_step = s_prev;
        return 1;
    }
    if (m_curr && (int64_t)s_curr > last_totp_step) {
        if (out_matched_step) *out_matched_step = s_curr;
        return 1;
    }
    if (m_next && (int64_t)s_next > last_totp_step) {
        if (out_matched_step) *out_matched_step = s_next;
        return 1;
    }
    return 0;
}

/* Returns 1 if user_code matches TOTP at now-30, now, or now+30 (constant time); 0 otherwise. */
int fir_2fa_verify_totp(const uint8_t *secret, size_t secret_len, uint32_t user_code, uint64_t now) {
    return fir_2fa_match_totp_step(secret, secret_len, user_code, now, -1, NULL);
}

/* =========================================================================
 * Public API: Local Offline 2FA Encrypted Vault
 * ========================================================================= */

static int fir_2fa_url_encode(const char *src, char *dst, size_t dst_cap) {
    static const char hex[] = "0123456789ABCDEF";
    size_t j = 0;
    for (size_t i = 0; src[i] != '\0'; i++) {
        unsigned char c = (unsigned char)src[i];
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~') {
            if (j + 1 >= dst_cap) return -1;
            dst[j++] = (char)c;
        } else {
            if (j + 3 >= dst_cap) return -1;
            dst[j++] = '%';
            dst[j++] = hex[(c >> 4) & 0x0Fu];
            dst[j++] = hex[c & 0x0Fu];
        }
    }
    dst[j] = '\0';
    return 0;
}

/* Atomically seal/re-seal a J2FA2 (136-byte) vault with a fresh random 16-byte enc_nonce. */
static int fir_2fa_seal_v2_vault_atomic(const char *vault_path,
                                        uint32_t rounds,
                                        const uint8_t salt[FIR_2FA_SALT_LEN],
                                        const uint8_t master_key[32],
                                        const uint8_t totp_secret[FIR_2FA_TOTP_SECRET_LEN],
                                        const uint8_t forge_seed[FIR_2FA_SEED_LEN],
                                        uint64_t last_totp_step) {
    if (!vault_path || rounds < FIR_2FA_V2_MIN_ROUNDS || rounds > FIR_2FA_V2_MAX_ROUNDS) {
        return -1;
    }

    uint8_t enc_nonce[FIR_2FA_NONCE_LEN];
    uint8_t enc_ks[FIR_2FA_V2_PLAIN_LEN];
    uint8_t mac_key[32];
    uint8_t plain[FIR_2FA_V2_PLAIN_LEN];
    uint8_t vault[FIR_2FA_V2_VAULT_SIZE];
    char tmp_path[1024];
    int tmp_created = 0;
    int fd = -1;
    int rc = -1;

    if (fir_2fa_urandom(enc_nonce, sizeof(enc_nonce)) != 0) {
        goto cleanup;
    }

    fir_2fa_expand_keys_v2(master_key, enc_nonce, enc_ks, mac_key);

    memcpy(plain, totp_secret, FIR_2FA_TOTP_SECRET_LEN);
    memcpy(plain + FIR_2FA_TOTP_SECRET_LEN, forge_seed, FIR_2FA_SEED_LEN);
    fir_2fa_store_be64(plain + FIR_2FA_TOTP_SECRET_LEN + FIR_2FA_SEED_LEN, last_totp_step);

    memcpy(vault, FIR_2FA_V2_VAULT_MAGIC, FIR_2FA_VAULT_MAGIC_LEN);
    fir_2fa_store_be32(vault + 8u, rounds);
    memcpy(vault + 12u, salt, FIR_2FA_SALT_LEN);
    memcpy(vault + 28u, enc_nonce, FIR_2FA_NONCE_LEN);

    uint8_t *ct = vault + 44u;
    for (size_t i = 0; i < FIR_2FA_V2_PLAIN_LEN; i++) {
        ct[i] = (uint8_t)(plain[i] ^ enc_ks[i]);
    }

    fir_2fa_hmac_sha256(mac_key, sizeof(mac_key), vault, FIR_2FA_V2_AUTH_LEN, vault + FIR_2FA_V2_AUTH_LEN);

    for (int attempt = 0; attempt < 8; attempt++) {
        uint32_t rnd = 0;
        if (fir_2fa_urandom((uint8_t *)&rnd, sizeof(rnd)) != 0) {
            goto cleanup;
        }
        int tn = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%lu.%08x",
                          vault_path, (unsigned long)getpid(), (unsigned int)rnd);
        if (tn < 0 || (size_t)tn >= sizeof(tmp_path)) {
            goto cleanup;
        }
        fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
        if (fd >= 0) {
            tmp_created = 1;
            break;
        }
        if (errno != EEXIST) {
            goto cleanup;
        }
    }
    if (fd < 0) goto cleanup;
    if (fchmod(fd, 0600) != 0) goto cleanup;

    size_t written = 0;
    while (written < sizeof(vault)) {
        ssize_t w = write(fd, vault + written, sizeof(vault) - written);
        if (w < 0) {
            if (errno == EINTR) continue;
            goto cleanup;
        }
        written += (size_t)w;
    }
    if (close(fd) != 0) {
        fd = -1;
        goto cleanup;
    }
    fd = -1;

    if (rename(tmp_path, vault_path) != 0) {
        goto cleanup;
    }
    tmp_created = 0;
    rc = 0;

cleanup:
    if (fd >= 0) close(fd);
    if (tmp_created) unlink(tmp_path);
    fir_2fa_memzero(enc_nonce, sizeof(enc_nonce));
    fir_2fa_memzero(enc_ks, sizeof(enc_ks));
    fir_2fa_memzero(mac_key, sizeof(mac_key));
    fir_2fa_memzero(plain, sizeof(plain));
    fir_2fa_memzero(vault, sizeof(vault));
    return rc;
}

typedef struct {
    int      version; /* 1 = J2FA1 (108B), 2 = J2FA2 (136B) */
    uint32_t rounds;
    uint8_t  salt[FIR_2FA_SALT_LEN];
    uint8_t  master_key[32];
    uint8_t  totp_secret[FIR_2FA_TOTP_SECRET_LEN];
    uint8_t  forge_seed[FIR_2FA_SEED_LEN];
    int64_t  last_totp_step;
} fir_2fa_opened_vault_t;

/* Read and authenticate either a J2FA2 (136B) or legacy J2FA1 (108B) vault. */
static int fir_2fa_read_and_decrypt_vault(const char *vault_path,
                                          const char *pin,
                                          const fir_2fa_opened_vault_t *cached,
                                          fir_2fa_opened_vault_t *out) {
    memset(out, 0, sizeof(*out));
    uint8_t vault[FIR_2FA_V2_VAULT_SIZE + 1u];
    uint8_t keystream[FIR_2FA_V2_PLAIN_LEN];
    uint8_t mac_key[32];
    uint8_t expected_tag[FIR_2FA_TAG_LEN];
    uint8_t plain[FIR_2FA_V2_PLAIN_LEN];
    int rc = -1;

    int fd = open(vault_path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) goto cleanup;

    size_t got = 0;
    while (got < sizeof(vault)) {
        ssize_t r = read(fd, vault + got, sizeof(vault) - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            close(fd);
            goto cleanup;
        }
        if (r == 0) break;
        got += (size_t)r;
    }
    close(fd);

    if (got == FIR_2FA_V2_VAULT_SIZE &&
        fir_2fa_ct_eq(vault, (const uint8_t *)FIR_2FA_V2_VAULT_MAGIC, FIR_2FA_VAULT_MAGIC_LEN)) {
        uint32_t rounds = fir_2fa_load_be32(vault + 8u);
        if (rounds < FIR_2FA_V2_MIN_ROUNDS || rounds > FIR_2FA_V2_MAX_ROUNDS) {
            goto cleanup;
        }
        const uint8_t *salt = vault + 12u;
        const uint8_t *enc_nonce = vault + 28u;
        const uint8_t *ct = vault + 44u;
        const uint8_t *tag = vault + FIR_2FA_V2_AUTH_LEN;

        if (cached && cached->version == 2 && cached->rounds == rounds &&
            fir_2fa_ct_eq(cached->salt, salt, FIR_2FA_SALT_LEN)) {
            memcpy(out->master_key, cached->master_key, 32u);
        } else {
            fir_2fa_pbkdf2_sha256(pin, salt, rounds, out->master_key);
        }
        fir_2fa_expand_keys_v2(out->master_key, enc_nonce, keystream, mac_key);
        fir_2fa_hmac_sha256(mac_key, sizeof(mac_key), vault, FIR_2FA_V2_AUTH_LEN, expected_tag);
        if (!fir_2fa_ct_eq(expected_tag, tag, FIR_2FA_TAG_LEN)) {
            goto cleanup;
        }
        for (size_t i = 0; i < FIR_2FA_V2_PLAIN_LEN; i++) {
            plain[i] = (uint8_t)(ct[i] ^ keystream[i]);
        }
        out->version = 2;
        out->rounds = rounds;
        memcpy(out->salt, salt, FIR_2FA_SALT_LEN);
        memcpy(out->totp_secret, plain, FIR_2FA_TOTP_SECRET_LEN);
        memcpy(out->forge_seed, plain + FIR_2FA_TOTP_SECRET_LEN, FIR_2FA_SEED_LEN);
        out->last_totp_step = (int64_t)fir_2fa_load_be64(plain + FIR_2FA_TOTP_SECRET_LEN + FIR_2FA_SEED_LEN);
        rc = 0;
    } else if (got == FIR_2FA_VAULT_SIZE &&
               fir_2fa_ct_eq(vault, (const uint8_t *)FIR_2FA_VAULT_MAGIC, FIR_2FA_VAULT_MAGIC_LEN)) {
        const uint8_t *salt = vault + FIR_2FA_VAULT_MAGIC_LEN;
        const uint8_t *ct = salt + FIR_2FA_SALT_LEN;
        const uint8_t *tag = ct + FIR_2FA_PLAIN_LEN;

        if (cached && cached->version == 1 &&
            fir_2fa_ct_eq(cached->salt, salt, FIR_2FA_SALT_LEN)) {
            memcpy(out->master_key, cached->master_key, 32u);
        } else {
            fir_2fa_derive_key(pin, salt, out->master_key);
        }
        fir_2fa_expand_keys(out->master_key, keystream, mac_key);
        fir_2fa_hmac_sha256(mac_key, sizeof(mac_key),
                            vault, FIR_2FA_VAULT_MAGIC_LEN + FIR_2FA_SALT_LEN + FIR_2FA_PLAIN_LEN,
                            expected_tag);
        if (!fir_2fa_ct_eq(expected_tag, tag, FIR_2FA_TAG_LEN)) {
            goto cleanup;
        }
        for (size_t i = 0; i < FIR_2FA_PLAIN_LEN; i++) {
            plain[i] = (uint8_t)(ct[i] ^ keystream[i]);
        }
        out->version = 1;
        out->rounds = FIR_2FA_KDF_ROUNDS;
        memcpy(out->salt, salt, FIR_2FA_SALT_LEN);
        memcpy(out->totp_secret, plain, FIR_2FA_TOTP_SECRET_LEN);
        memcpy(out->forge_seed, plain + FIR_2FA_TOTP_SECRET_LEN, FIR_2FA_SEED_LEN);
        out->last_totp_step = -1;
        rc = 0;
    }

cleanup:
    fir_2fa_memzero(vault, sizeof(vault));
    fir_2fa_memzero(keystream, sizeof(keystream));
    fir_2fa_memzero(mac_key, sizeof(mac_key));
    fir_2fa_memzero(expected_tag, sizeof(expected_tag));
    fir_2fa_memzero(plain, sizeof(plain));
    if (rc != 0) {
        fir_2fa_memzero(out, sizeof(*out));
    }
    return rc;
}

static int fir_2fa_is_ascii_ws(unsigned char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f';
}

static int fir_2fa_is_ascii_punct(unsigned char c) {
    if (c < 0x21u || c > 0x7Eu) return 0;
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) return 0;
    return 1;
}

static unsigned char fir_2fa_fold_latin1(uint32_t cp) {
    if (cp >= 0x00C0u && cp <= 0x00C5u) return 'A';
    if (cp == 0x00C7u) return 'C';
    if (cp >= 0x00C8u && cp <= 0x00CBu) return 'E';
    if (cp >= 0x00CCu && cp <= 0x00CFu) return 'I';
    if (cp == 0x00D1u) return 'N';
    if ((cp >= 0x00D2u && cp <= 0x00D6u) || cp == 0x00D8u) return 'O';
    if (cp >= 0x00D9u && cp <= 0x00DCu) return 'U';
    if (cp == 0x00DDu) return 'Y';
    if (cp == 0x00DFu) return 's';
    if (cp >= 0x00E0u && cp <= 0x00E5u) return 'a';
    if (cp == 0x00E7u) return 'c';
    if (cp >= 0x00E8u && cp <= 0x00EBu) return 'e';
    if (cp >= 0x00ECu && cp <= 0x00EFu) return 'i';
    if (cp == 0x00F1u) return 'n';
    if ((cp >= 0x00F2u && cp <= 0x00F6u) || cp == 0x00F8u) return 'o';
    if (cp >= 0x00F9u && cp <= 0x00FCu) return 'u';
    if (cp == 0x00FDu || cp == 0x00FFu) return 'y';
    return 0;
}

static unsigned char fir_2fa_fold_confusable(uint32_t cp) {
    switch (cp) {
        /* Latin confusables */
        case 0x0131u: return 'i'; /* ı */
        case 0x0261u: return 'g'; /* ɡ */
        /* Greek uppercase */
        case 0x0391u: return 'A'; /* Α */
        case 0x0392u: return 'B'; /* Β */
        case 0x0395u: return 'E'; /* Ε */
        case 0x0396u: return 'Z'; /* Ζ */
        case 0x0397u: return 'H'; /* Η */
        case 0x0399u: return 'I'; /* Ι */
        case 0x039Au: return 'K'; /* Κ */
        case 0x039Cu: return 'M'; /* Μ */
        case 0x039Du: return 'N'; /* Ν */
        case 0x039Fu: return 'O'; /* Ο */
        case 0x03A1u: return 'P'; /* Ρ */
        case 0x03A4u: return 'T'; /* Τ */
        case 0x03A5u: return 'Y'; /* Υ */
        case 0x03A7u: return 'X'; /* Χ */
        /* Greek lowercase */
        case 0x03B1u: return 'a'; /* α */
        case 0x03B5u: return 'e'; /* ε */
        case 0x03B9u: return 'i'; /* ι */
        case 0x03BAu: return 'k'; /* κ */
        case 0x03BDu: return 'v'; /* ν */
        case 0x03BFu: return 'o'; /* ο */
        case 0x03C1u: return 'p'; /* ρ */
        case 0x03C4u: return 't'; /* τ */
        case 0x03C5u: return 'u'; /* υ */
        case 0x03C7u: return 'x'; /* χ */
        /* Cyrillic uppercase */
        case 0x0405u: return 'S'; /* Ѕ */
        case 0x0406u: return 'I'; /* І */
        case 0x0408u: return 'J'; /* Ј */
        case 0x0410u: return 'A'; /* А */
        case 0x0412u: return 'B'; /* В */
        case 0x0415u: return 'E'; /* Е */
        case 0x041Au: return 'K'; /* К */
        case 0x041Cu: return 'M'; /* М */
        case 0x041Du: return 'H'; /* Н */
        case 0x041Eu: return 'O'; /* О */
        case 0x0420u: return 'P'; /* Р */
        case 0x0421u: return 'C'; /* С */
        case 0x0422u: return 'T'; /* Т */
        case 0x0423u: return 'Y'; /* У */
        case 0x0425u: return 'X'; /* Х */
        /* Cyrillic lowercase */
        case 0x0430u: return 'a'; /* а */
        case 0x0432u: return 'b'; /* в */
        case 0x0435u: return 'e'; /* е */
        case 0x043Au: return 'k'; /* к */
        case 0x043Cu: return 'm'; /* м */
        case 0x043Du: return 'h'; /* н */
        case 0x043Eu: return 'o'; /* о */
        case 0x0440u: return 'p'; /* р */
        case 0x0441u: return 'c'; /* с */
        case 0x0442u: return 't'; /* т */
        case 0x0443u: return 'y'; /* у */
        case 0x0445u: return 'x'; /* х */
        case 0x0455u: return 's'; /* ѕ */
        case 0x0456u: return 'i'; /* і */
        case 0x0458u: return 'j'; /* ј */
        default: return 0;
    }
}

static uint32_t fir_2fa_utf8_next(const unsigned char *s, size_t len, size_t *pos) {
    size_t i = *pos;
    unsigned char b0 = s[i];
    if (b0 < 0x80u) {
        *pos = i + 1u;
        return (uint32_t)b0;
    }
    if ((b0 & 0xE0u) == 0xC0u && i + 1u < len) {
        unsigned char b1 = s[i + 1u];
        if ((b1 & 0xC0u) == 0x80u) {
            uint32_t cp = (((uint32_t)(b0 & 0x1Fu)) << 6) | (uint32_t)(b1 & 0x3Fu);
            if (cp >= 0x80u) {
                *pos = i + 2u;
                return cp;
            }
        }
    } else if ((b0 & 0xF0u) == 0xE0u && i + 2u < len) {
        unsigned char b1 = s[i + 1u];
        unsigned char b2 = s[i + 2u];
        if ((b1 & 0xC0u) == 0x80u && (b2 & 0xC0u) == 0x80u) {
            uint32_t cp = (((uint32_t)(b0 & 0x0Fu)) << 12) |
                          (((uint32_t)(b1 & 0x3Fu)) << 6) |
                          (uint32_t)(b2 & 0x3Fu);
            if (cp >= 0x800u && !(cp >= 0xD800u && cp <= 0xDFFFu)) {
                *pos = i + 3u;
                return cp;
            }
        }
    } else if ((b0 & 0xF8u) == 0xF0u && i + 3u < len) {
        unsigned char b1 = s[i + 1u];
        unsigned char b2 = s[i + 2u];
        unsigned char b3 = s[i + 3u];
        if ((b1 & 0xC0u) == 0x80u && (b2 & 0xC0u) == 0x80u && (b3 & 0xC0u) == 0x80u) {
            uint32_t cp = (((uint32_t)(b0 & 0x07u)) << 18) |
                          (((uint32_t)(b1 & 0x3Fu)) << 12) |
                          (((uint32_t)(b2 & 0x3Fu)) << 6) |
                          (uint32_t)(b3 & 0x3Fu);
            if (cp >= 0x10000u && cp <= 0x10FFFFu) {
                *pos = i + 4u;
                return cp;
            }
        }
    }
    *pos = i + 1u;
    return 0x110000u + (uint32_t)b0;
}

static char fir_2fa_unshift_char(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return (char)(c - 'A' + 'a');
    switch (c) {
        case '!': return '1';
        case '@': return '2';
        case '#': return '3';
        case '$': return '4';
        case '%': return '5';
        case '^': return '6';
        case '&': return '7';
        case '*': return '8';
        case '(': return '9';
        case ')': return '0';
        case '<': return ',';
        case '>': return '.';
        case '?': return '/';
        case ':': return ';';
        case '"': return '\'';
        case '+': return '=';
        case '_': return '-';
        default: return (char)c;
    }
}

static int fir_2fa_leet_char_match(char lc, char w) {
    if (lc == w) return 1;
    if ((lc == '@' || lc == '4') && w == 'a') return 1;
    if (lc == '3' && w == 'e') return 1;
    if ((lc == '1' || lc == '!') && (w == 'i' || w == 'l')) return 1;
    if (lc == '0' && w == 'o') return 1;
    if ((lc == '$' || lc == '5') && w == 's') return 1;
    if (lc == '7' && w == 't') return 1;
    return 0;
}

static int fir_2fa_match_leet_at(const char *lower, size_t nlen, size_t pos, const char *word, size_t wlen) {
    if (pos + wlen > nlen) return 0;
    for (size_t k = 0; k < wlen; k++) {
        if (!fir_2fa_leet_char_match(lower[pos + k], word[k])) return 0;
    }
    return 1;
}

static int fir_2fa_is_vowel(unsigned char lc) {
    return lc == 'a' || lc == 'e' || lc == 'i' || lc == 'o' || lc == 'u';
}

static int fir_2fa_is_vowely(unsigned char lc) {
    return fir_2fa_is_vowel(lc) || lc == 'y';
}

static int fir_2fa_is_valid_onset2(unsigned char a, unsigned char b) {
    static const char *const k_onsets[] = {
        "bl","br","ch","cl","cr","dr","dw","fl","fr","gh","gl","gr","gw",
        "kh","kl","kn","kr","kw","ph","pl","pr","ps","qu","rh","sc","sh",
        "sk","sl","sm","sn","sp","sq","st","sw","th","tr","ts","tw","wh","wr","zh"
    };
    if (b == 'y') {
        return a == 'm' || a == 'b' || a == 'c' || a == 'd' || a == 'f' ||
               a == 'g' || a == 'h' || a == 'k' || a == 'l' || a == 'n' ||
               a == 'p' || a == 'r' || a == 's' || a == 't' || a == 'v' ||
               a == 'w' || a == 'z';
    }
    size_t n = sizeof(k_onsets) / sizeof(k_onsets[0]);
    for (size_t i = 0; i < n; i++) {
        if ((unsigned char)k_onsets[i][0] == a && (unsigned char)k_onsets[i][1] == b) {
            return 1;
        }
    }
    return 0;
}

static int fir_2fa_looks_like_word(const unsigned char *norm, size_t start, size_t len) {
    if (len < 3u || len > 12u) return 0;
    unsigned char buf[13];
    size_t vy_cnt = 0u;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = norm[start + i];
        unsigned char lc = (c >= 'A' && c <= 'Z') ? (unsigned char)(c - 'A' + 'a') : c;
        buf[i] = lc;
        if (fir_2fa_is_vowely(lc)) vy_cnt++;
    }
    if (vy_cnt == 0u) return 0;
    if (len >= 7u && vy_cnt < 2u) return 0;
    for (size_t i = 0; i < len; i++) {
        if (buf[i] == 'q' && (i + 1u >= len || buf[i + 1u] != 'u')) return 0;
    }
    for (size_t i = 0; i + 1u < len; i++) {
        if (buf[i] == buf[i + 1u]) {
            unsigned char c = buf[i];
            if (c == 'h' || c == 'q' || c == 'v' || c == 'w' ||
                c == 'x' || c == 'y' || c == 'j' || c == 'k') {
                return 0;
            }
        }
    }
    if (!fir_2fa_is_vowel(buf[0]) && !fir_2fa_is_vowel(buf[1])) {
        if (!fir_2fa_is_valid_onset2(buf[0], buf[1])) return 0;
    }
    size_t crun = 0u, vrun = 0u;
    for (size_t i = 0; i < len; i++) {
        if (fir_2fa_is_vowely(buf[i])) {
            crun = 0u;
            vrun++;
            if (vrun >= 4u) return 0;
            if (vrun == 3u && i >= 2u) {
                unsigned char a = buf[i - 2u], b = buf[i - 1u], c = buf[i];
                int ok_v3 = (a == 'e' && b == 'o' && c == 'u') ||
                            (a == 'e' && b == 'a' && c == 'u') ||
                            (a == 'i' && b == 'o' && c == 'u') ||
                            (a == 'u' && b == 'e' && c == 'e') ||
                            (a == 'o' && b == 'u' && c == 'i') ||
                            (a == 'o' && b == 'o' && c == 'y') ||
                            (a == 'a' && b == 'y' && c == 'e') ||
                            (a == 'e' && b == 'y' && c == 'e');
                if (!ok_v3) return 0;
            }
        } else {
            vrun = 0u;
            crun++;
            if (crun >= 4u) return 0;
        }
    }
    for (size_t i = 0; i + 2u < len; i++) {
        if (!fir_2fa_is_vowely(buf[i]) && !fir_2fa_is_vowely(buf[i + 1u]) && !fir_2fa_is_vowely(buf[i + 2u])) {
            int has_liq = 0;
            for (size_t k = 0; k < 3u; k++) {
                unsigned char c = buf[i + k];
                if (c == 'r' || c == 'l' || c == 'h' || c == 's' || c == 'n' || c == 't') has_liq = 1;
                if (c == 'j' || c == 'q' || c == 'v' || c == 'x' || c == 'z') return 0;
            }
            if (!has_liq) return 0;
        }
    }
    if (!fir_2fa_is_vowely(buf[len - 1u]) && !fir_2fa_is_vowely(buf[len - 2u])) {
        unsigned char a = buf[len - 2u], b = buf[len - 1u];
        if (a == 'j' || a == 'q' || a == 'v' || a == 'x' || a == 'w') return 0;
        if (b == 'j' || b == 'q' || b == 'v' || b == 'w') return 0;
    }
    return 1;
}

static int fir_2fa_is_wd_pre_sep(unsigned char c) {
    return c == '!' || c == '@' || c == '#' || c == '$';
}

static int fir_2fa_is_wd_mid_sep(unsigned char c) {
    return c == '_' || c == '-' || c == '.' || c == ' ' ||
           c == '@' || c == '#' || c == '$' || c == '!';
}

static int fir_2fa_is_wd_end_sep(unsigned char c) {
    return c == '!' || c == '?' || c == '@' || c == '#' ||
           c == '$' || c == '*' || c == '.';
}

static int fir_2fa_eval_word_digits_parts(const unsigned char *norm,
                                          size_t l_start, size_t l_len,
                                          size_t d_start, size_t d_len,
                                          int p_pre, int p_mid, int p_end,
                                          unsigned char mid_c, unsigned char end_c,
                                          int is_dl_order) {
    if (l_len < 3u || l_len > 12u || d_len < 1u || d_len > 4u) return 0;
    int tot_p = p_pre + p_mid + p_end;
    if (tot_p >= 2) {
        int clean_mid = (mid_c == '_' || mid_c == '-' || mid_c == '.' || mid_c == ' ');
        int clean_end = (end_c == '!' || end_c == '?');
        if (!(p_pre == 0 && p_mid == 1 && p_end == 1 && clean_mid && clean_end)) {
            return 0;
        }
    }
    size_t upper_cnt = 0u;
    size_t lower_cnt = 0u;
    for (size_t i = 0; i < l_len; i++) {
        unsigned char c = norm[l_start + i];
        if (c >= 'A' && c <= 'Z') upper_cnt++;
        else if (c >= 'a' && c <= 'z') lower_cnt++;
        else return 0;
    }
    int first_upper = (norm[l_start] >= 'A' && norm[l_start] <= 'Z');
    int is_all_upper = (lower_cnt == 0u);
    int is_word_casing = (upper_cnt == 0u) || is_all_upper || (upper_cnt == 1u && first_upper);
    int is_4digit_year = (d_len == 4u &&
                          ((norm[d_start] == '1' && norm[d_start + 1u] == '9') ||
                           (norm[d_start] == '2' && norm[d_start + 1u] == '0')));
    if (!(is_word_casing || is_4digit_year)) return 0;
    if (is_4digit_year) {
        /* 4-digit year + letters is extremely low-FP even without strict phonotactics */
        int has_v = 0;
        for (size_t i = 0; i < l_len; i++) {
            unsigned char c = norm[l_start + i];
            unsigned char lc = (c >= 'A' && c <= 'Z') ? (unsigned char)(c - 'A' + 'a') : c;
            if (fir_2fa_is_vowely(lc)) has_v = 1;
        }
        return has_v;
    }
    if (p_pre && d_len == 1u) return 0;
    if (is_dl_order && p_mid && d_len == 1u) return 0;
    if (is_all_upper && (l_len < 4u || d_len < 2u)) return 0;
    return fir_2fa_looks_like_word(norm, l_start, l_len);
}

static int fir_2fa_check_word_digits(const unsigned char *norm, size_t nlen) {
    /* Order A: [0..1 pre] + [3..12 letters] + [0..1 mid] + [1..4 digits] + [0..1 end] */
    {
        size_t i = 0;
        int p_pre = 0, p_mid = 0, p_end = 0;
        unsigned char mid_c = 0, end_c = 0;
        if (i < nlen && fir_2fa_is_wd_pre_sep(norm[i])) { p_pre = 1; i++; }
        size_t l_start = i;
        while (i < nlen && ((norm[i] >= 'a' && norm[i] <= 'z') || (norm[i] >= 'A' && norm[i] <= 'Z'))) i++;
        size_t l_len = i - l_start;
        if (i < nlen && fir_2fa_is_wd_mid_sep(norm[i])) { p_mid = 1; mid_c = norm[i]; i++; }
        size_t d_start = i;
        while (i < nlen && (norm[i] >= '0' && norm[i] <= '9')) i++;
        size_t d_len = i - d_start;
        if (i < nlen && fir_2fa_is_wd_end_sep(norm[i])) { p_end = 1; end_c = norm[i]; i++; }
        if (i == nlen && fir_2fa_eval_word_digits_parts(norm, l_start, l_len, d_start, d_len,
                                                        p_pre, p_mid, p_end, mid_c, end_c, 0)) {
            return 1;
        }
    }
    /* Order B: [1..4 digits] + [0..1 mid] + [3..12 letters] + [0..1 end] */
    {
        size_t i = 0;
        int p_pre = 0, p_mid = 0, p_end = 0;
        unsigned char mid_c = 0, end_c = 0;
        size_t d_start = i;
        while (i < nlen && (norm[i] >= '0' && norm[i] <= '9')) i++;
        size_t d_len = i - d_start;
        if (i < nlen && fir_2fa_is_wd_mid_sep(norm[i])) { p_mid = 1; mid_c = norm[i]; i++; }
        size_t l_start = i;
        while (i < nlen && ((norm[i] >= 'a' && norm[i] <= 'z') || (norm[i] >= 'A' && norm[i] <= 'Z'))) i++;
        size_t l_len = i - l_start;
        if (i < nlen && fir_2fa_is_wd_end_sep(norm[i])) { p_end = 1; end_c = norm[i]; i++; }
        if (i == nlen && fir_2fa_eval_word_digits_parts(norm, l_start, l_len, d_start, d_len,
                                                        p_pre, p_mid, p_end, mid_c, end_c, 1)) {
            return 1;
        }
    }
    return 0;
}

static int fir_2fa_span_consistent_case(const unsigned char *orig, size_t start, size_t len) {
    if (!orig) return 1;
    size_t up = 0u, lo = 0u, dig = 0u, sym = 0u;
    int first_letter_idx = -1;
    int first_letter_up = 0;
    for (size_t k = 0; k < len; k++) {
        unsigned char c = orig[start + k];
        if (c >= 'A' && c <= 'Z') {
            if (first_letter_idx < 0) { first_letter_idx = (int)k; first_letter_up = 1; }
            up++;
        } else if (c >= 'a' && c <= 'z') {
            if (first_letter_idx < 0) { first_letter_idx = (int)k; first_letter_up = 0; }
            lo++;
        } else if (c >= '0' && c <= '9') {
            dig++;
        } else {
            sym++;
        }
    }
    if (up > 0u && lo > 0u) {
        if (!(up == 1u && first_letter_up && first_letter_idx == 0)) {
            return 0;
        }
    }
    /* Reject mixed digit+shifted-symbol ("1@3$") or multi-uppercase+unshifted-digit ("CDE3") in 4-char walks */
    if (dig > 0u && (sym > 0u || up >= 2u)) {
        return 0;
    }
    return 1;
}

static void fir_2fa_mark_ascii_runs_ex(const char *s, const unsigned char *orig,
                                       size_t nlen, size_t min_len, uint8_t *penalized) {
    size_t i = 0;
    while (i + min_len <= nlen) {
        unsigned char c0 = (unsigned char)s[i];
        unsigned char c1 = (unsigned char)s[i + 1u];
        if (c0 < 0x21u || c0 > 0x7Eu || c1 < 0x21u || c1 > 0x7Eu) {
            i++;
            continue;
        }
        int diff = (int)c1 - (int)c0;
        if (diff == 1 || diff == -1) {
            size_t j = i + 2u;
            while (j < nlen) {
                unsigned char prev = (unsigned char)s[j - 1u];
                unsigned char cur = (unsigned char)s[j];
                if (cur < 0x21u || cur > 0x7Eu || (int)cur - (int)prev != diff) break;
                j++;
            }
            size_t rlen = j - i;
            if (rlen >= min_len) {
                if (rlen >= 5u || fir_2fa_span_consistent_case(orig, i, rlen)) {
                    for (size_t k = i; k < j; k++) penalized[k] = 1u;
                }
                i = j - 1u;
                continue;
            }
        }
        i++;
    }
}

static int fir_2fa_log2_x100(int pool) {
    if (pool <= 10) return 332;
    if (pool <= 26) return 470;
    if (pool <= 32) return 500;
    if (pool <= 36) return 517;
    if (pool <= 42) return 539;
    if (pool <= 52) return 570;
    if (pool <= 58) return 586;
    if (pool <= 62) return 595;
    if (pool <= 68) return 609;
    if (pool <= 84) return 639;
    return 655;
}

static int fir_2fa_is_invisible_format_cp(uint32_t cp) {
    if (cp == 0x00ADu || cp == 0x034Fu || cp == 0x061Cu ||
        cp == 0x115Fu || cp == 0x1160u || cp == 0x180Eu ||
        cp == 0x3164u || cp == 0xFEFFu || cp == 0xFFA0u) {
        return 1;
    }
    if ((cp >= 0x200Bu && cp <= 0x200Fu) ||
        (cp >= 0x202Au && cp <= 0x202Eu) ||
        (cp >= 0x2060u && cp <= 0x206Fu) ||
        (cp >= 0xFE00u && cp <= 0xFE0Fu) ||
        (cp >= 0xE0100u && cp <= 0xE01EFu)) {
        return 1;
    }
    return 0;
}

static int fir_2fa_is_unicode_space_cp(uint32_t cp) {
    return cp == 0x00A0u || cp == 0x1680u ||
           (cp >= 0x2000u && cp <= 0x200Au) ||
           cp == 0x202Fu || cp == 0x205Fu || cp == 0x3000u;
}

static int fir_2fa_is_script_non_ascii(uint32_t cp) {
    if (cp < 0x80u) return 0;
    if ((cp >= 0x00C0u && cp <= 0x024Fu) ||
        (cp >= 0x0370u && cp <= 0x052Fu) ||
        (cp >= 0x0530u && cp <= 0x1FFFu && cp != 0x1680u && cp != 0x180Eu) ||
        (cp >= 0x3040u && cp <= 0x30FFu) ||
        (cp >= 0x3131u && cp <= 0x318Eu && cp != 0x3164u) ||
        (cp >= 0x3400u && cp <= 0x4DBFu) ||
        (cp >= 0x4E00u && cp <= 0x9FFFu) ||
        (cp >= 0xAC00u && cp <= 0xD7A3u) ||
        (cp >= 0xF900u && cp <= 0xFAFFu)) {
        return 1;
    }
    return 0;
}

static int fir_2fa_is_date_sep(unsigned char c) {
    return c == '-' || c == '.' || c == '/' || c == ' ' || c == '_';
}

static int fir_2fa_parse_digits(const unsigned char *s, size_t n, int *out) {
    int v = 0;
    for (size_t i = 0; i < n; i++) {
        if (s[i] < '0' || s[i] > '9') return 0;
        v = v * 10 + (int)(s[i] - '0');
    }
    *out = v;
    return 1;
}

static int fir_2fa_valid_ymd(int y, int m, int d) {
    return (y >= 1900 && y <= 2099 && m >= 1 && m <= 12 && d >= 1 && d <= 31);
}

static int fir_2fa_valid_year_any(int y, size_t digits) {
    if (digits == 4u) return (y >= 1900 && y <= 2099);
    if (digits == 2u) return (y >= 0 && y <= 99);
    return 0;
}

static void fir_2fa_normalize_date_2k(const unsigned char *src, size_t len, unsigned char *dst) {
    memcpy(dst, src, len);
    dst[len] = '\0';
    for (size_t i = 0; i + 4u <= len; i++) {
        if ((dst[i] == '2' || dst[i] == '1') &&
            (dst[i + 1u] == 'k' || dst[i + 1u] == 'K') &&
            (dst[i + 2u] >= '0' && dst[i + 2u] <= '9') &&
            (dst[i + 3u] >= '0' && dst[i + 3u] <= '9')) {
            dst[i + 1u] = (dst[i] == '2') ? '0' : '9';
            i += 3u;
        }
    }
}

static void fir_2fa_normalize_date_2k_cp(const uint32_t *src, size_t len, uint32_t *dst) {
    for (size_t i = 0; i < len; i++) dst[i] = src[i];
    for (size_t i = 0; i + 4u <= len; i++) {
        if ((dst[i] == (uint32_t)'2' || dst[i] == (uint32_t)'1') &&
            (dst[i + 1u] == (uint32_t)'k' || dst[i + 1u] == (uint32_t)'K') &&
            (dst[i + 2u] >= (uint32_t)'0' && dst[i + 2u] <= (uint32_t)'9') &&
            (dst[i + 3u] >= (uint32_t)'0' && dst[i + 3u] <= (uint32_t)'9')) {
            dst[i + 1u] = (dst[i] == (uint32_t)'2') ? (uint32_t)'0' : (uint32_t)'9';
            i += 3u;
        }
    }
}

static int fir_2fa_match_date8(const unsigned char *s) {
    int a = 0, b = 0, c = 0;
    /* YYYYMMDD */
    if (fir_2fa_parse_digits(s, 4u, &a) &&
        fir_2fa_parse_digits(s + 4u, 2u, &b) &&
        fir_2fa_parse_digits(s + 6u, 2u, &c) &&
        fir_2fa_valid_ymd(a, b, c)) {
        return 1;
    }
    /* MMDDYYYY or DDMMYYYY */
    if (fir_2fa_parse_digits(s, 2u, &a) &&
        fir_2fa_parse_digits(s + 2u, 2u, &b) &&
        fir_2fa_parse_digits(s + 4u, 4u, &c) &&
        (fir_2fa_valid_ymd(c, a, b) || fir_2fa_valid_ymd(c, b, a))) {
        return 1;
    }
    return 0;
}

static int fir_2fa_match_date10(const unsigned char *s) {
    int a = 0, b = 0, c = 0;
    /* YYYY[sep]MM[sep]DD */
    if (fir_2fa_is_date_sep(s[4]) && fir_2fa_is_date_sep(s[7]) &&
        fir_2fa_parse_digits(s, 4u, &a) &&
        fir_2fa_parse_digits(s + 5u, 2u, &b) &&
        fir_2fa_parse_digits(s + 8u, 2u, &c) &&
        fir_2fa_valid_ymd(a, b, c)) {
        return 1;
    }
    /* DD[sep]MM[sep]YYYY or MM[sep]DD[sep]YYYY */
    if (fir_2fa_is_date_sep(s[2]) && fir_2fa_is_date_sep(s[5]) &&
        fir_2fa_parse_digits(s, 2u, &a) &&
        fir_2fa_parse_digits(s + 3u, 2u, &b) &&
        fir_2fa_parse_digits(s + 6u, 4u, &c) &&
        (fir_2fa_valid_ymd(c, a, b) || fir_2fa_valid_ymd(c, b, a))) {
        return 1;
    }
    return 0;
}

static int fir_2fa_is_exact_calendar_date(const unsigned char *s, size_t len) {
    if (len == 8u && fir_2fa_match_date8(s)) return 1;
    if (len == 10u && fir_2fa_match_date10(s)) return 1;
    if (len >= 6u && len <= 10u) {
        size_t i = 0u;
        size_t s1 = i;
        while (i < len && s[i] >= '0' && s[i] <= '9') i++;
        size_t l1 = i - s1;
        if (i >= len || !fir_2fa_is_date_sep(s[i])) return 0;
        i++;
        size_t s2 = i;
        while (i < len && s[i] >= '0' && s[i] <= '9') i++;
        size_t l2 = i - s2;
        if (i >= len || !fir_2fa_is_date_sep(s[i])) return 0;
        i++;
        size_t s3 = i;
        while (i < len && s[i] >= '0' && s[i] <= '9') i++;
        size_t l3 = i - s3;
        if (i == len && l1 > 0u && l2 > 0u && l3 > 0u) {
            int v1 = 0, v2 = 0, v3 = 0;
            if (!fir_2fa_parse_digits(s + s1, l1, &v1) ||
                !fir_2fa_parse_digits(s + s2, l2, &v2) ||
                !fir_2fa_parse_digits(s + s3, l3, &v3)) {
                return 0;
            }
            /* 4-digit year forms */
            if (l1 == 4u && (l2 == 1u || l2 == 2u) && (l3 == 1u || l3 == 2u) &&
                fir_2fa_valid_ymd(v1, v2, v3)) {
                return 1;
            }
            if ((l1 == 1u || l1 == 2u) && (l2 == 1u || l2 == 2u) && l3 == 4u &&
                (fir_2fa_valid_ymd(v3, v1, v2) || fir_2fa_valid_ymd(v3, v2, v1))) {
                return 1;
            }
            /* 2-digit year separator forms: YY/MM/DD, MM/DD/YY, DD/MM/YY */
            if (l1 <= 2u && l2 <= 2u && l3 <= 2u) {
                if (l1 == 2u && v2 >= 1 && v2 <= 12 && v3 >= 1 && v3 <= 31) return 1;
                if (l3 == 2u && ((v1 >= 1 && v1 <= 12 && v2 >= 1 && v2 <= 31) ||
                                 (v2 >= 1 && v2 <= 12 && v1 >= 1 && v1 <= 31))) {
                    return 1;
                }
            }
        }
    }
    return 0;
}

static int fir_2fa_match_month_name(const unsigned char *s, size_t len, size_t *out_mlen) {
    static const char *const k_months[] = {
        "september", "february", "november", "december",
        "january", "october", "august", "march", "april",
        "june", "july", "sept",
        "jan", "feb", "mar", "apr", "may", "jun",
        "jul", "aug", "sep", "oct", "nov", "dec"
    };
    size_t n = sizeof(k_months) / sizeof(k_months[0]);
    for (size_t i = 0; i < n; i++) {
        size_t ml = strlen(k_months[i]);
        if (ml > len) continue;
        int eq = 1;
        for (size_t k = 0; k < ml; k++) {
            unsigned char c = s[k];
            if (c >= 'A' && c <= 'Z') c = (unsigned char)(c - 'A' + 'a');
            if (c != (unsigned char)k_months[i][k]) { eq = 0; break; }
        }
        if (eq) {
            /* Ensure month is not a prefix of a longer alphabetic word */
            if (ml < len && ((s[ml] >= 'a' && s[ml] <= 'z') || (s[ml] >= 'A' && s[ml] <= 'Z'))) {
                continue;
            }
            *out_mlen = ml;
            return 1;
        }
    }
    return 0;
}

static int fir_2fa_valid_day_year_pair(const unsigned char *d1, size_t l1,
                                       const unsigned char *d2, size_t l2) {
    int v1 = 0, v2 = 0;
    if (!fir_2fa_parse_digits(d1, l1, &v1) || !fir_2fa_parse_digits(d2, l2, &v2)) return 0;
    /* (day, year) */
    if ((l1 == 1u || l1 == 2u) && v1 >= 1 && v1 <= 31 && fir_2fa_valid_year_any(v2, l2)) return 1;
    /* (year, day) */
    if ((l2 == 1u || l2 == 2u) && v2 >= 1 && v2 <= 31 && fir_2fa_valid_year_any(v1, l1)) return 1;
    return 0;
}

static int fir_2fa_valid_concat_day_year(const unsigned char *d, size_t dl) {
    /* Try splitting concatenated digits into (day, year) or (year, day) */
    for (size_t sp = 1u; sp < dl; sp++) {
        if (fir_2fa_valid_day_year_pair(d, sp, d + sp, dl - sp)) return 1;
    }
    return 0;
}

static int fir_2fa_is_month_date_sep(unsigned char c) {
    return fir_2fa_is_date_sep(c) || c == ',';
}

static int fir_2fa_is_exact_month_date(const unsigned char *s, size_t len) {
    if (len < 6u || len > 24u) return 0;
    /* Tokenize into up to 3 chunks: 1 month name + 1 or 2 digit chunks, optional seps */
    size_t i = 0u;
    int has_month = 0;
    const unsigned char *dig_ptr[2] = { NULL, NULL };
    size_t dig_len[2] = { 0u, 0u };
    int dig_cnt = 0;

    while (i < len) {
        if (s[i] >= '0' && s[i] <= '9') {
            if (dig_cnt >= 2) return 0;
            size_t st = i;
            while (i < len && s[i] >= '0' && s[i] <= '9') i++;
            dig_ptr[dig_cnt] = s + st;
            dig_len[dig_cnt] = i - st;
            dig_cnt++;
        } else if ((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' && s[i] <= 'Z')) {
            if (has_month) return 0;
            size_t ml = 0u;
            if (!fir_2fa_match_month_name(s + i, len - i, &ml)) return 0;
            has_month = 1;
            i += ml;
        } else if (fir_2fa_is_month_date_sep(s[i])) {
            /* Allow at most 2 consecutive seps (e.g. ", ") and only between tokens */
            if (i == 0u) return 0;
            size_t seps = 0u;
            while (i < len && fir_2fa_is_month_date_sep(s[i])) { i++; seps++; }
            if (seps > 2u || i == len) return 0;
        } else {
            return 0;
        }
    }
    if (!has_month) return 0;
    if (dig_cnt == 2) {
        return fir_2fa_valid_day_year_pair(dig_ptr[0], dig_len[0], dig_ptr[1], dig_len[1]);
    }
    if (dig_cnt == 1) {
        return fir_2fa_valid_concat_day_year(dig_ptr[0], dig_len[0]);
    }
    return 0;
}

static int fir_2fa_parse_cp_digits(const uint32_t *cp, size_t n, int *out) {
    int v = 0;
    for (size_t i = 0; i < n; i++) {
        if (cp[i] < (uint32_t)'0' || cp[i] > (uint32_t)'9') return 0;
        v = v * 10 + (int)(cp[i] - (uint32_t)'0');
    }
    *out = v;
    return 1;
}

static int fir_2fa_is_exact_cjk_date(const uint32_t *cp, size_t len) {
    /* YYYY년MM월DD일, YY년MM월DD일, YYYY年MM月DD日, YY年MM月DD日 (optional spaces) */
    size_t i = 0u;
    size_t y_st = i;
    while (i < len && cp[i] >= (uint32_t)'0' && cp[i] <= (uint32_t)'9') i++;
    size_t y_len = i - y_st;
    if (y_len != 2u && y_len != 4u) return 0;
    if (i >= len || (cp[i] != 0xB144u && cp[i] != 0x5E74u)) return 0; /* 년 / 年 */
    i++;
    while (i < len && cp[i] == (uint32_t)' ') i++;

    size_t m_st = i;
    while (i < len && cp[i] >= (uint32_t)'0' && cp[i] <= (uint32_t)'9') i++;
    size_t m_len = i - m_st;
    if (m_len < 1u || m_len > 2u) return 0;
    if (i >= len || (cp[i] != 0xC6D4u && cp[i] != 0x6708u)) return 0; /* 월 / 月 */
    i++;
    while (i < len && cp[i] == (uint32_t)' ') i++;

    size_t d_st = i;
    while (i < len && cp[i] >= (uint32_t)'0' && cp[i] <= (uint32_t)'9') i++;
    size_t d_len = i - d_st;
    if (d_len < 1u || d_len > 2u) return 0;
    if (i >= len || (cp[i] != 0xC77Cu && cp[i] != 0x65E5u)) return 0; /* 일 / 日 */
    i++;
    if (i != len) return 0;

    int y = 0, m = 0, d = 0;
    if (!fir_2fa_parse_cp_digits(cp + y_st, y_len, &y) ||
        !fir_2fa_parse_cp_digits(cp + m_st, m_len, &m) ||
        !fir_2fa_parse_cp_digits(cp + d_st, d_len, &d)) {
        return 0;
    }
    return fir_2fa_valid_year_any(y, y_len) && m >= 1 && m <= 12 && d >= 1 && d <= 31;
}

static void fir_2fa_mark_keyboard_walks_ex(const char *unshift, const unsigned char *orig,
                                           size_t nlen, size_t std_min_len, size_t ext_min_len,
                                           uint8_t *penalized) {
    static const char *const k_std_tracks[] = {
        "1234567890",
        "qwertyuiop",
        "asdfghjkl",
        "zxcvbnm",
        "1qaz", "2wsx", "3edc", "4rfv", "5tgb",
        "6yhn", "7ujm", "8ik,", "9ol.", "0p;/",
        "zaq1", "xsw2", "cde3", "vfr4", "bgt5", "nhy6", "mju7"
    };
    static const char *const k_ext_tracks[] = {
        "1q2w3e4r5t6y7u8i9o0p",
        "q1w2e3r4t5y6u7i8o9p0",
        "a1s2d3f4g5h6j7k8l9",
        "z1x2c3v4b5n6m7",
        "qazwsxedcrfvtgbyhnujmikolp",
        "',.pyfgcrl/=",
        "aoeuidhtns-",
        ";qjkxbmwvz"
    };
    for (int pass = 0; pass < 2; pass++) {
        const char *const *tracks = (pass == 0) ? k_std_tracks : k_ext_tracks;
        size_t ntracks = (pass == 0)
            ? (sizeof(k_std_tracks) / sizeof(k_std_tracks[0]))
            : (sizeof(k_ext_tracks) / sizeof(k_ext_tracks[0]));
        size_t min_len = (pass == 0) ? std_min_len : ext_min_len;
        for (size_t t = 0; t < ntracks; t++) {
            const char *tr = tracks[t];
            size_t tlen = strlen(tr);
            for (size_t i = 0; i + min_len <= nlen; i++) {
                for (size_t j = 0; j < tlen; j++) {
                    if (unshift[i] != tr[j]) continue;
                    /* Forward match */
                    size_t kf = 1u;
                    while (i + kf < nlen && j + kf < tlen && unshift[i + kf] == tr[j + kf]) {
                        kf++;
                    }
                    if (kf >= min_len) {
                        if (kf >= 5u || fir_2fa_span_consistent_case(orig, i, kf)) {
                            for (size_t m = 0; m < kf; m++) penalized[i + m] = 1u;
                        }
                    }
                    /* Reversed match */
                    size_t kr = 1u;
                    while (i + kr < nlen && kr <= j && unshift[i + kr] == tr[j - kr]) {
                        kr++;
                    }
                    if (kr >= min_len) {
                        if (kr >= 5u || fir_2fa_span_consistent_case(orig, i, kr)) {
                            for (size_t m = 0; m < kr; m++) penalized[i + m] = 1u;
                        }
                    }
                }
            }
        }
    }
}

static void fir_2fa_mark_common_words_ex(const char *lower, const unsigned char *orig,
                                         size_t nlen, size_t min_word_len, uint8_t *penalized) {
    static const char *const k_common_words[] = {
        "password", "mypass", "qwerty", "qwertyui", "asdfghjk", "zxcvbnm",
        "admin", "letmein", "welcome", "iloveyou",
        "summer", "winter", "spring", "autumn", "fall", "korea", "seoul",
        "tokyo", "monkey", "dragon", "master", "shadow", "sunshine",
        "football", "baseball", "soccer", "princess", "trustno", "judecca",
        "secret", "login", "guest", "test",
        "iphone", "galaxy", "samsung", "macbook", "android", "windows",
        "google", "naver", "kakao", "github", "coffee", "flower",
        "promax", "ultra"
    };
    size_t nwords = sizeof(k_common_words) / sizeof(k_common_words[0]);
    for (size_t w = 0; w < nwords; w++) {
        const char *word = k_common_words[w];
        size_t wlen = strlen(word);
        if (wlen < min_word_len || wlen > nlen) continue;
        for (size_t i = 0; i + wlen <= nlen; i++) {
            if (fir_2fa_match_leet_at(lower, nlen, i, word, wlen)) {
                if (wlen <= 4u && orig && !fir_2fa_span_consistent_case(orig, i, wlen)) {
                    continue;
                }
                for (size_t m = 0; m < wlen; m++) penalized[i + m] = 1u;
            }
        }
    }
}

static int fir_2fa_compat_jamo_basic(uint32_t cp) {
    switch (cp) {
        case 0x3131u: return 0;
        case 0x3134u: return 1;
        case 0x3137u: return 2;
        case 0x3139u: return 3;
        case 0x3141u: return 4;
        case 0x3142u: return 5;
        case 0x3145u: return 6;
        case 0x3147u: return 7;
        case 0x3148u: return 8;
        case 0x314Au: return 9;
        case 0x314Bu: return 10;
        case 0x314Cu: return 11;
        case 0x314Du: return 12;
        case 0x314Eu: return 13;
        default: return -1;
    }
}

static int fir_2fa_dubeolsik_jamo_pos(uint32_t cp, int *out_row, int *out_col) {
    switch (cp) {
        /* Top row: ㅂ/ㅃ ㅈ/ㅉ ㄷ/ㄸ ㄱ/ㄲ ㅅ/ㅆ ㅛ ㅕ ㅑ ㅐ/ㅒ ㅔ/ㅖ */
        case 0x3142u: case 0x3143u: *out_row = 0; *out_col = 0; return 1;
        case 0x3148u: case 0x3149u: *out_row = 0; *out_col = 1; return 1;
        case 0x3137u: case 0x3138u: *out_row = 0; *out_col = 2; return 1;
        case 0x3131u: case 0x3132u: *out_row = 0; *out_col = 3; return 1;
        case 0x3145u: case 0x3146u: *out_row = 0; *out_col = 4; return 1;
        case 0x315Bu: *out_row = 0; *out_col = 5; return 1;
        case 0x3155u: *out_row = 0; *out_col = 6; return 1;
        case 0x3151u: *out_row = 0; *out_col = 7; return 1;
        case 0x3150u: case 0x3152u: *out_row = 0; *out_col = 8; return 1;
        case 0x3154u: case 0x3156u: *out_row = 0; *out_col = 9; return 1;
        /* Mid row: ㅁ ㄴ ㅇ ㄹ ㅎ ㅗ ㅓ ㅏ ㅣ */
        case 0x3141u: *out_row = 1; *out_col = 0; return 1;
        case 0x3134u: *out_row = 1; *out_col = 1; return 1;
        case 0x3147u: *out_row = 1; *out_col = 2; return 1;
        case 0x3139u: *out_row = 1; *out_col = 3; return 1;
        case 0x314Eu: *out_row = 1; *out_col = 4; return 1;
        case 0x3157u: *out_row = 1; *out_col = 5; return 1;
        case 0x3153u: *out_row = 1; *out_col = 6; return 1;
        case 0x314Fu: *out_row = 1; *out_col = 7; return 1;
        case 0x3163u: *out_row = 1; *out_col = 8; return 1;
        /* Bot row: ㅋ ㅌ ㅊ ㅍ ㅠ ㅜ ㅡ */
        case 0x314Bu: *out_row = 2; *out_col = 0; return 1;
        case 0x314Cu: *out_row = 2; *out_col = 1; return 1;
        case 0x314Au: *out_row = 2; *out_col = 2; return 1;
        case 0x314Du: *out_row = 2; *out_col = 3; return 1;
        case 0x3160u: *out_row = 2; *out_col = 4; return 1;
        case 0x315Cu: *out_row = 2; *out_col = 5; return 1;
        case 0x3161u: *out_row = 2; *out_col = 6; return 1;
        default: return 0;
    }
}

static int fir_2fa_is_hangul_cp(uint32_t cp) {
    return (cp >= 0xAC00u && cp <= 0xD7A3u) ||
           (cp >= 0x3131u && cp <= 0x318Eu) ||
           (cp >= 0x1100u && cp <= 0x11FFu);
}

static int fir_2fa_mark_hangul_runs(const uint32_t *norm_cp, size_t nlen, uint8_t *penalized) {
    static const int k_cho_basic[19] = {
        0, -1, 1, 2, -1, 3, 4, 5, -1, 6, -1, 7, 8, -1, 9, 10, 11, 12, 13
    };
    static const int k_jung_basic[21] = {
        0, -1, 1, -1, 2, -1, 3, -1, 4, -1, -1, -1, 5, 6, -1, -1, -1, 7, 8, -1, 9
    };
    static const int k_jong_basic[28] = {
        0, 1, -1, -1, 2, -1, -1, 3, 4, -1, -1, -1, -1, -1, -1, -1,
        5, 6, -1, 7, -1, 8, 9, 10, 11, 12, 13, 14
    };

    uint32_t cps[129];
    size_t src_idx[129];
    size_t clen = 0u;
    int has_jamo_kb_walk = 0;
    for (size_t i = 0; i < nlen && clen < 128u; i++) {
        if (norm_cp[i] == (uint32_t)' ') continue;
        cps[clen] = norm_cp[i];
        src_idx[clen] = i;
        clen++;
    }

    for (size_t i = 0; i + 3u < clen; i++) {
        uint32_t c0 = cps[i];
        uint32_t c1 = cps[i + 1u];
        if (c0 >= 0xAC00u && c0 <= 0xD7A3u && c1 >= 0xAC00u && c1 <= 0xD7A3u) {
            uint32_t idx0 = c0 - 0xAC00u;
            uint32_t idx1 = c1 - 0xAC00u;
            int cho0 = (int)(idx0 / 588u), jung0 = (int)((idx0 % 588u) / 28u), jong0 = (int)(idx0 % 28u);
            int cho1 = (int)(idx1 / 588u), jung1 = (int)((idx1 % 588u) / 28u), jong1 = (int)(idx1 % 28u);

            if (jung0 == jung1 && jong0 == jong1 &&
                k_cho_basic[cho0] >= 0 && k_cho_basic[cho1] >= 0) {
                int diff = k_cho_basic[cho1] - k_cho_basic[cho0];
                if (diff == 1 || diff == -1) {
                    size_t j = i + 2u;
                    int prev_b = k_cho_basic[cho1];
                    while (j < clen && cps[j] >= 0xAC00u && cps[j] <= 0xD7A3u) {
                        uint32_t id = cps[j] - 0xAC00u;
                        int ch = (int)(id / 588u), ju = (int)((id % 588u) / 28u), jo = (int)(id % 28u);
                        if (ju != jung0 || jo != jong0 || k_cho_basic[ch] < 0) break;
                        if (k_cho_basic[ch] - prev_b != diff) break;
                        prev_b = k_cho_basic[ch];
                        j++;
                    }
                    if (j - i >= 4u) {
                        for (size_t m = src_idx[i]; m <= src_idx[j - 1u]; m++) penalized[m] = 1u;
                    }
                }
            }

            if (jung0 == jung1 && jong0 == jong1) {
                int diff = cho1 - cho0;
                if (diff == 1 || diff == -1) {
                    size_t j = i + 2u;
                    int prev_c = cho1;
                    while (j < clen && cps[j] >= 0xAC00u && cps[j] <= 0xD7A3u) {
                        uint32_t id = cps[j] - 0xAC00u;
                        int ch = (int)(id / 588u), ju = (int)((id % 588u) / 28u), jo = (int)(id % 28u);
                        if (ju != jung0 || jo != jong0 || ch - prev_c != diff) break;
                        prev_c = ch;
                        j++;
                    }
                    if (j - i >= 4u) {
                        for (size_t m = src_idx[i]; m <= src_idx[j - 1u]; m++) penalized[m] = 1u;
                    }
                }
            }

            if (cho0 == cho1 && jong0 == jong1 &&
                k_jung_basic[jung0] >= 0 && k_jung_basic[jung1] >= 0) {
                int diff = k_jung_basic[jung1] - k_jung_basic[jung0];
                if (diff == 1 || diff == -1) {
                    size_t j = i + 2u;
                    int prev_v = k_jung_basic[jung1];
                    while (j < clen && cps[j] >= 0xAC00u && cps[j] <= 0xD7A3u) {
                        uint32_t id = cps[j] - 0xAC00u;
                        int ch = (int)(id / 588u), ju = (int)((id % 588u) / 28u), jo = (int)(id % 28u);
                        if (ch != cho0 || jo != jong0 || k_jung_basic[ju] < 0) break;
                        if (k_jung_basic[ju] - prev_v != diff) break;
                        prev_v = k_jung_basic[ju];
                        j++;
                    }
                    if (j - i >= 4u) {
                        for (size_t m = src_idx[i]; m <= src_idx[j - 1u]; m++) penalized[m] = 1u;
                    }
                }
            }

            if (cho0 == cho1 && jung0 == jung1 &&
                k_jong_basic[jong0] >= 0 && k_jong_basic[jong1] >= 0) {
                int diff = k_jong_basic[jong1] - k_jong_basic[jong0];
                if (diff == 1 || diff == -1) {
                    size_t j = i + 2u;
                    int prev_f = k_jong_basic[jong1];
                    while (j < clen && cps[j] >= 0xAC00u && cps[j] <= 0xD7A3u) {
                        uint32_t id = cps[j] - 0xAC00u;
                        int ch = (int)(id / 588u), ju = (int)((id % 588u) / 28u), jo = (int)(id % 28u);
                        if (ch != cho0 || ju != jung0 || k_jong_basic[jo] < 0) break;
                        if (k_jong_basic[jo] - prev_f != diff) break;
                        prev_f = k_jong_basic[jo];
                        j++;
                    }
                    if (j - i >= 4u) {
                        for (size_t m = src_idx[i]; m <= src_idx[j - 1u]; m++) penalized[m] = 1u;
                    }
                }
            }
        }

        int jb0 = fir_2fa_compat_jamo_basic(c0);
        int jb1 = fir_2fa_compat_jamo_basic(c1);
        if (jb0 >= 0 && jb1 >= 0) {
            int diff = jb1 - jb0;
            if (diff == 1 || diff == -1) {
                size_t j = i + 2u;
                int prev_j = jb1;
                while (j < clen) {
                    int cur_j = fir_2fa_compat_jamo_basic(cps[j]);
                    if (cur_j < 0 || cur_j - prev_j != diff) break;
                    prev_j = cur_j;
                    j++;
                }
                if (j - i >= 4u) {
                    for (size_t m = src_idx[i]; m <= src_idx[j - 1u]; m++) penalized[m] = 1u;
                }
            }
        }

        /* Korean Dubeolsik keyboard row Jamo walk (>= 5 adjacent Jamo forward or backward) */
        int r0 = 0, col0 = 0, r1 = 0, col1 = 0;
        if (fir_2fa_dubeolsik_jamo_pos(c0, &r0, &col0) &&
            fir_2fa_dubeolsik_jamo_pos(c1, &r1, &col1) &&
            r0 == r1) {
            int diff = col1 - col0;
            if (diff == 1 || diff == -1) {
                size_t j = i + 2u;
                int prev_col = col1;
                while (j < clen) {
                    int rj = 0, colj = 0;
                    if (!fir_2fa_dubeolsik_jamo_pos(cps[j], &rj, &colj)) break;
                    if (rj != r0 || colj - prev_col != diff) break;
                    prev_col = colj;
                    j++;
                }
                if (j - i >= 5u) {
                    for (size_t m = src_idx[i]; m <= src_idx[j - 1u]; m++) penalized[m] = 1u;
                    has_jamo_kb_walk = 1;
                }
            }
        }

        if (fir_2fa_is_hangul_cp(c0) && fir_2fa_is_hangul_cp(c1)) {
            int64_t diff = (int64_t)c1 - (int64_t)c0;
            if (diff == 1 || diff == -1) {
                size_t j = i + 2u;
                while (j < clen && fir_2fa_is_hangul_cp(cps[j]) &&
                       (int64_t)cps[j] - (int64_t)cps[j - 1u] == diff) {
                    j++;
                }
                if (j - i >= 4u) {
                    for (size_t m = src_idx[i]; m <= src_idx[j - 1u]; m++) penalized[m] = 1u;
                }
            }
        }
    }

    fir_2fa_memzero(cps, sizeof(cps));
    fir_2fa_memzero(src_idx, sizeof(src_idx));
    return has_jamo_kb_walk;
}

static int fir_2fa_pin_is_weak(const char *pin, const char **reason) {
    unsigned char norm[129];
    unsigned char date_norm[129];
    uint32_t norm_cp[129];
    uint32_t date_cp[129];
    uint32_t norm_cp_ci[129];
    uint32_t uniq_cs[129];
    uint32_t uniq_ci[129];
    char lower[129];
    char rev_lower[129];
    uint8_t rev_pen[129];
    char unshift[129];
    uint8_t penalized[129];
    unsigned char compact_norm[129];
    char compact_lower[129];
    char compact_unshift[129];
    uint8_t compact_pen[129];
    char compact_leet_lower[129];
    char rev_compact_leet[129];
    uint8_t compact_leet_pen[129];

    memset(norm, 0, sizeof(norm));
    memset(date_norm, 0, sizeof(date_norm));
    memset(norm_cp, 0, sizeof(norm_cp));
    memset(date_cp, 0, sizeof(date_cp));
    memset(norm_cp_ci, 0, sizeof(norm_cp_ci));
    memset(uniq_cs, 0, sizeof(uniq_cs));
    memset(uniq_ci, 0, sizeof(uniq_ci));
    memset(lower, 0, sizeof(lower));
    memset(rev_lower, 0, sizeof(rev_lower));
    memset(rev_pen, 0, sizeof(rev_pen));
    memset(unshift, 0, sizeof(unshift));
    memset(penalized, 0, sizeof(penalized));
    memset(compact_norm, 0, sizeof(compact_norm));
    memset(compact_lower, 0, sizeof(compact_lower));
    memset(compact_unshift, 0, sizeof(compact_unshift));
    memset(compact_pen, 0, sizeof(compact_pen));
    memset(compact_leet_lower, 0, sizeof(compact_leet_lower));
    memset(rev_compact_leet, 0, sizeof(rev_compact_leet));
    memset(compact_leet_pen, 0, sizeof(compact_leet_pen));

    int weak = 1;
    size_t raw_len = pin ? strlen(pin) : 0u;
    if (raw_len == 0u) {
        if (reason) *reason = "2FA PIN must be at least 8 characters";
        goto cleanup;
    }

    /* 1. Control character and leading/trailing whitespace padding checks */
    const unsigned char *raw = (const unsigned char *)pin;
    for (size_t i = 0; i < raw_len; i++) {
        if (raw[i] < 0x20u || raw[i] == 0x7Fu) {
            if (reason) *reason = "2FA PIN must not contain control characters";
            goto cleanup;
        }
    }
    if (fir_2fa_is_ascii_ws(raw[0]) ||
        (raw_len >= 2u && raw[0] == 0xC2u && raw[1] == 0xA0u) ||
        (raw_len >= 3u && raw[0] == 0xE3u && raw[1] == 0x80u && raw[2] == 0x80u)) {
        if (reason) *reason = "2FA PIN must not have leading or trailing whitespace";
        goto cleanup;
    }
    if (fir_2fa_is_ascii_ws(raw[raw_len - 1u]) ||
        (raw_len >= 2u && raw[raw_len - 2u] == 0xC2u && raw[raw_len - 1u] == 0xA0u) ||
        (raw_len >= 3u && raw[raw_len - 3u] == 0xE3u && raw[raw_len - 2u] == 0x80u && raw[raw_len - 1u] == 0x80u)) {
        if (reason) *reason = "2FA PIN must not have leading or trailing whitespace";
        goto cleanup;
    }

    /* 2. UTF-8 NFKC + confusable-to-ASCII normalization into norm[129] */
    size_t pos = 0u;
    size_t nlen = 0u;
    size_t total_nlen = 0u;
    while (pos < raw_len) {
        uint32_t cp = fir_2fa_utf8_next(raw, raw_len, &pos);
        /* Reject invisible Unicode format characters (Cf category, including U+034F CGJ) */
        if (fir_2fa_is_invisible_format_cp(cp)) {
            if (reason) *reason = "2FA PIN must not contain invisible format characters";
            goto cleanup;
        }
        /* Strip combining diacritical marks U+0300..U+036F */
        if (cp >= 0x0300u && cp <= 0x036Fu) {
            continue;
        }
        /* Reject C1 controls U+0080..U+009F */
        if (cp >= 0x0080u && cp <= 0x009Fu) {
            if (reason) *reason = "2FA PIN must not contain control characters";
            goto cleanup;
        }
        unsigned char nb;
        uint32_t ncp;
        if (fir_2fa_is_unicode_space_cp(cp)) {
            nb = ' ';
            ncp = (uint32_t)' ';
        } else if (cp >= 0xFF01u && cp <= 0xFF5Eu) {
            nb = (unsigned char)(cp - 0xFF01u + 0x21u);
            ncp = (uint32_t)nb;
        } else if (cp >= 0x00C0u && cp <= 0x00FFu) {
            unsigned char folded = fir_2fa_fold_latin1(cp);
            if (folded != 0u) {
                nb = folded;
                ncp = (uint32_t)folded;
            } else {
                nb = 0x80u;
                ncp = cp;
            }
        } else if (cp < 0x80u) {
            nb = (unsigned char)cp;
            ncp = cp;
        } else {
            unsigned char conf = fir_2fa_fold_confusable(cp);
            if (conf != 0u) {
                nb = conf;
                ncp = (uint32_t)conf;
            } else {
                nb = 0x80u;
                ncp = cp;
            }
        }
        total_nlen++;
        if (nlen < 128u) {
            norm[nlen] = nb;
            norm_cp[nlen] = ncp;
            norm_cp_ci[nlen] = (ncp >= 'A' && ncp <= 'Z') ? (ncp - 'A' + 'a') : ncp;
            nlen++;
        }
    }
    norm[nlen] = '\0';

    if (nlen > 0u && (norm[0] == ' ' || norm[nlen - 1u] == ' ')) {
        if (reason) *reason = "2FA PIN must not have leading or trailing whitespace";
        goto cleanup;
    }

    /* 3. Minimum normalized codepoint length & distinctness */
    if (total_nlen < FIR_2FA_MIN_PIN_LEN) {
        if (reason) *reason = "2FA PIN must be at least 8 characters";
        goto cleanup;
    }

    size_t distinct_cs = 0u;
    size_t distinct_ci = 0u;
    size_t hangul_distinct = 0u;
    size_t script_non_ascii = 0u;
    int has_lower = 0, has_upper = 0, has_digit = 0, has_other = 0;
    for (size_t i = 0; i < nlen; i++) {
        unsigned char c = norm[i];
        if (c >= 'a' && c <= 'z') has_lower = 1;
        else if (c >= 'A' && c <= 'Z') has_upper = 1;
        else if (c >= '0' && c <= '9') has_digit = 1;
        else has_other = 1;

        if (fir_2fa_is_script_non_ascii(norm_cp[i])) {
            script_non_ascii++;
        }

        lower[i] = (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : (char)c;
        unshift[i] = fir_2fa_unshift_char(c);

        int seen_cs = 0;
        for (size_t j = 0; j < distinct_cs; j++) {
            if (uniq_cs[j] == norm_cp[i]) { seen_cs = 1; break; }
        }
        if (!seen_cs) {
            uniq_cs[distinct_cs++] = norm_cp[i];
            if (norm_cp[i] >= 0xAC00u && norm_cp[i] <= 0xD7A3u) {
                hangul_distinct++;
            }
        }

        int seen_ci = 0;
        for (size_t j = 0; j < distinct_ci; j++) {
            if (uniq_ci[j] == norm_cp_ci[i]) { seen_ci = 1; break; }
        }
        if (!seen_ci) uniq_ci[distinct_ci++] = norm_cp_ci[i];
    }
    lower[nlen] = '\0';
    unshift[nlen] = '\0';

    {
        int cls_init = has_lower + has_upper + has_digit + has_other;
        if (distinct_ci < 4u || (distinct_ci == 4u && !(cls_init == 4 && distinct_cs >= 5u))) {
            if (reason) *reason = "2FA PIN has too few distinct characters (need at least 5)";
            goto cleanup;
        }
    }

    /* 3b. Expanded calendar date detector (numeric, 2-digit year, 2kDD, month names, Korean/CJK) */
    if (total_nlen <= 128u) {
        fir_2fa_normalize_date_2k(norm, nlen, date_norm);
        fir_2fa_normalize_date_2k_cp(norm_cp, nlen, date_cp);

        size_t ds = 0u, de = nlen;
        while (ds < de && fir_2fa_is_ascii_punct(date_norm[ds])) ds++;
        while (de > ds && fir_2fa_is_ascii_punct(date_norm[de - 1u])) de--;
        size_t dlen = de - ds;

        if (fir_2fa_is_exact_calendar_date(date_norm, nlen) ||
            fir_2fa_is_exact_month_date(date_norm, nlen) ||
            fir_2fa_is_exact_cjk_date(date_cp, nlen)) {
            if (reason) *reason = "2FA PIN must not be a calendar date";
            goto cleanup;
        }
        if (dlen >= 6u && dlen < nlen && (nlen - dlen) <= 3u) {
            if (fir_2fa_is_exact_calendar_date(date_norm + ds, dlen) ||
                fir_2fa_is_exact_month_date(date_norm + ds, dlen) ||
                fir_2fa_is_exact_cjk_date(date_cp + ds, dlen)) {
                if (reason) *reason = "2FA PIN must not be a calendar date";
                goto cleanup;
            }
        }
        for (size_t i = 0; i + 10u <= nlen; i++) {
            if (fir_2fa_match_date10(date_norm + i)) {
                if (total_nlen <= 12u) {
                    if (reason) *reason = "2FA PIN must not be a calendar date";
                    goto cleanup;
                }
                for (size_t m = 0; m < 10u; m++) penalized[i + m] = 1u;
            }
        }
        for (size_t i = 0; i + 8u <= nlen; i++) {
            if (fir_2fa_match_date8(date_norm + i)) {
                if (total_nlen <= 10u) {
                    if (reason) *reason = "2FA PIN must not be a calendar date";
                    goto cleanup;
                }
                for (size_t m = 0; m < 8u; m++) penalized[i + m] = 1u;
            }
        }
    }

    /* 4. Word + digits/year structure detector */
    if (total_nlen <= 128u && fir_2fa_check_word_digits(norm, nlen)) {
        if (total_nlen < 14u) {
            if (reason) *reason = "2FA PIN must not use a predictable Word+Digits or Word+Year pattern";
            goto cleanup;
        }
        for (size_t i = 3u; i < nlen; i++) {
            penalized[i] = 1u;
        }
    }

    /* 5. Keyboard-walk (QWERTY, Dvorak, alternating-row, Korean Dubeolsik), ASCII/Hangul runs, common words */
    fir_2fa_mark_keyboard_walks_ex(unshift, norm, nlen, 4u, 6u, penalized);
    fir_2fa_mark_ascii_runs_ex(lower, norm, nlen, 4u, penalized);
    fir_2fa_mark_ascii_runs_ex(unshift, norm, nlen, 4u, penalized);
    if (fir_2fa_mark_hangul_runs(norm_cp, nlen, penalized)) {
        if (reason) *reason = "2FA PIN must not use a keyboard walk";
        goto cleanup;
    }
    fir_2fa_mark_common_words_ex(lower, norm, nlen, 4u, penalized);

    /* 5a. Reversed + leet dictionary check */
    if (nlen >= 5u && total_nlen <= 128u) {
        for (size_t i = 0; i < nlen; i++) {
            rev_lower[i] = lower[nlen - 1u - i];
        }
        rev_lower[nlen] = '\0';
        fir_2fa_mark_common_words_ex(rev_lower, NULL, nlen, 5u, rev_pen);
        for (size_t i = 0; i < nlen; i++) {
            if (rev_pen[i]) {
                penalized[nlen - 1u - i] = 1u;
            }
        }
    }

    /* 5b. Internal whitespace / emoji / separator-stripped compact ASCII re-check */
    if (total_nlen <= 128u) {
        size_t single_char_ws_tokens = 0u;
        size_t ti = 0u;
        while (ti < nlen) {
            while (ti < nlen && norm[ti] == ' ') ti++;
            size_t tstart = ti;
            while (ti < nlen && norm[ti] != ' ') ti++;
            if (ti > tstart && (ti - tstart) == 1u) {
                single_char_ws_tokens++;
            }
        }

        size_t compact_len = 0u;
        size_t compact_leet_len = 0u;
        size_t stripped_ascii_punct = 0u;
        size_t stripped_ws_or_nonascii = 0u;
        for (size_t i = 0; i < nlen; i++) {
            unsigned char c = norm[i];
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
                if (compact_len < 128u) {
                    compact_norm[compact_len] = c;
                    compact_lower[compact_len] = (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : (char)c;
                    compact_unshift[compact_len] = fir_2fa_unshift_char(c);
                    compact_len++;
                }
                if (compact_leet_len < 128u) {
                    compact_leet_lower[compact_leet_len] = (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : (char)c;
                    compact_leet_len++;
                }
            } else {
                if (fir_2fa_is_ascii_punct(c)) {
                    stripped_ascii_punct++;
                } else {
                    stripped_ws_or_nonascii++;
                }
                if ((c == '@' || c == '$') && compact_leet_len < 128u) {
                    compact_leet_lower[compact_leet_len] = (char)c;
                    compact_leet_len++;
                }
            }
        }
        compact_norm[compact_len] = '\0';
        compact_lower[compact_len] = '\0';
        compact_unshift[compact_len] = '\0';
        compact_leet_lower[compact_leet_len] = '\0';

        if (compact_len >= 6u && compact_len < nlen) {
            if (script_non_ascii == 0u && compact_len == 8u && nlen <= 16u &&
                fir_2fa_match_date8(compact_norm)) {
                if (reason) *reason = "2FA PIN must not be a calendar date";
                goto cleanup;
            }
            size_t cmp_kb_min = (single_char_ws_tokens >= 4u) ? 5u : 6u;
            size_t cmp_word_min = (single_char_ws_tokens >= 4u) ? 4u : ((stripped_ascii_punct > 0u && stripped_ascii_punct <= 2u && stripped_ws_or_nonascii == 0u) ? 6u : 5u);
            fir_2fa_mark_keyboard_walks_ex(compact_unshift, NULL, compact_len, cmp_kb_min, cmp_kb_min, compact_pen);
            fir_2fa_mark_ascii_runs_ex(compact_lower, NULL, compact_len, cmp_kb_min, compact_pen);
            fir_2fa_mark_common_words_ex(compact_lower, NULL, compact_len, cmp_word_min, compact_pen);

            /* Also check reversed compact dictionary words (len >= 6) */
            if (compact_len >= 6u) {
                for (size_t i = 0; i < compact_len; i++) {
                    rev_compact_leet[i] = compact_lower[compact_len - 1u - i];
                }
                rev_compact_leet[compact_len] = '\0';
                memset(rev_pen, 0, sizeof(rev_pen));
                fir_2fa_mark_common_words_ex(rev_compact_leet, NULL, compact_len, 6u, rev_pen);
                for (size_t i = 0; i < compact_len; i++) {
                    if (rev_pen[i]) compact_pen[compact_len - 1u - i] = 1u;
                }
            }

            size_t compact_pen_cnt = 0u;
            for (size_t i = 0; i < compact_len; i++) {
                if (compact_pen[i]) compact_pen_cnt++;
            }

            /* Only run compact_word_digits when spaces/emojis were stripped, NEVER across interior ASCII punct */
            int allow_compact_wd = (single_char_ws_tokens >= 4u) ||
                                   (stripped_ascii_punct == 0u && stripped_ws_or_nonascii > 0u);
            int compact_word_digits = (allow_compact_wd && compact_len < 14u &&
                                       fir_2fa_check_word_digits(compact_norm, compact_len));

            if (single_char_ws_tokens >= 4u) {
                if (compact_word_digits ||
                    (compact_pen_cnt >= 4u && (compact_len - compact_pen_cnt) <= 4u)) {
                    if (reason) *reason = "2FA PIN is too weak or predictable (obfuscated weak pattern)";
                    goto cleanup;
                }
            } else if (script_non_ascii == 0u && compact_len <= 14u) {
                if (compact_pen_cnt >= 5u &&
                    (compact_len - compact_pen_cnt) <= 3u &&
                    compact_pen_cnt * 2u >= compact_len) {
                    if (reason) *reason = "2FA PIN is too weak or predictable (obfuscated weak pattern)";
                    goto cleanup;
                }
                if (compact_word_digits && (nlen - compact_len) <= 2u) {
                    if (reason) *reason = "2FA PIN must not use a predictable Word+Digits or Word+Year pattern";
                    goto cleanup;
                }
            }
        }

        if (compact_leet_len >= 6u && compact_leet_len < nlen && compact_leet_len != compact_len) {
            size_t cmp_word_min = (single_char_ws_tokens >= 4u) ? 4u : ((stripped_ascii_punct > 0u && stripped_ascii_punct <= 2u && stripped_ws_or_nonascii == 0u) ? 6u : 5u);
            fir_2fa_mark_common_words_ex(compact_leet_lower, NULL, compact_leet_len, cmp_word_min, compact_leet_pen);
            for (size_t i = 0; i < compact_leet_len; i++) {
                rev_compact_leet[i] = compact_leet_lower[compact_leet_len - 1u - i];
            }
            rev_compact_leet[compact_leet_len] = '\0';
            memset(rev_pen, 0, sizeof(rev_pen));
            fir_2fa_mark_common_words_ex(rev_compact_leet, NULL, compact_leet_len, 6u, rev_pen);
            for (size_t i = 0; i < compact_leet_len; i++) {
                if (rev_pen[i]) compact_leet_pen[compact_leet_len - 1u - i] = 1u;
            }
            size_t compact_leet_pen_cnt = 0u;
            for (size_t i = 0; i < compact_leet_len; i++) {
                if (compact_leet_pen[i]) compact_leet_pen_cnt++;
            }
            if (single_char_ws_tokens >= 4u &&
                compact_leet_pen_cnt >= 4u &&
                (compact_leet_len - compact_leet_pen_cnt) <= 4u) {
                if (reason) *reason = "2FA PIN is too weak or predictable (obfuscated weak pattern)";
                goto cleanup;
            }
            if (script_non_ascii == 0u && compact_leet_len <= 14u &&
                compact_leet_pen_cnt >= 5u &&
                (compact_leet_len - compact_leet_pen_cnt) <= 3u &&
                compact_leet_pen_cnt * 2u >= compact_leet_len) {
                if (reason) *reason = "2FA PIN is too weak or predictable (obfuscated weak pattern)";
                goto cleanup;
            }
        }
    }

    /* Structural repetition deductions */
    {
        /* Exact runs (rlen >= 4 penalize rlen-1; single rlen==3 penalizes 1 char, >=2 triples penalize all extras) */
        size_t exact_pair_runs = 0u;
        size_t exact_triple_runs = 0u;
        size_t i = 0u;
        while (i < nlen) {
            size_t j = i + 1u;
            while (j < nlen && norm_cp[j] == norm_cp[i]) j++;
            size_t rlen = j - i;
            if (rlen >= 2u) exact_pair_runs++;
            if (rlen == 3u) {
                exact_triple_runs++;
                penalized[i + 2u] = 1u;
            } else if (rlen >= 4u) {
                for (size_t k = i + 1u; k < j; k++) penalized[k] = 1u;
            }
            i = j;
        }
        if (exact_triple_runs >= 2u) {
            i = 0u;
            while (i < nlen) {
                size_t j = i + 1u;
                while (j < nlen && norm_cp[j] == norm_cp[i]) j++;
                if (j - i >= 3u) {
                    for (size_t k = i + 1u; k < j; k++) penalized[k] = 1u;
                }
                i = j;
            }
        }
        if (exact_pair_runs >= 3u) {
            for (size_t k = 1u; k < nlen; k++) {
                if (norm_cp[k] == norm_cp[k - 1u]) penalized[k] = 1u;
            }
        }
        /* Case-insensitive runs of length >= 5 (e.g. aAaAa) or >= 3 separate CI pairs when distinct_cs <= 5 */
        size_t ci_pair_runs = 0u;
        i = 0u;
        while (i < nlen) {
            size_t j = i + 1u;
            while (j < nlen && norm_cp_ci[j] == norm_cp_ci[i]) j++;
            size_t rlen = j - i;
            if (rlen >= 2u) ci_pair_runs++;
            if (rlen >= 5u) {
                for (size_t k = i + 1u; k < j; k++) penalized[k] = 1u;
            }
            i = j;
        }
        if (ci_pair_runs >= 3u && distinct_cs <= 5u) {
            for (size_t k = 1u; k < nlen; k++) {
                if (norm_cp_ci[k] == norm_cp_ci[k - 1u]) penalized[k] = 1u;
            }
        }
        /* Repeated 3+ char substrings */
        for (size_t a = 0; a + 3u <= nlen; a++) {
            for (size_t b = a + 1u; b + 3u <= nlen; b++) {
                if (norm_cp_ci[a] == norm_cp_ci[b] &&
                    norm_cp_ci[a + 1u] == norm_cp_ci[b + 1u] &&
                    norm_cp_ci[a + 2u] == norm_cp_ci[b + 2u]) {
                    size_t k = 3u;
                    while (b + k < nlen && a + k < nlen && norm_cp_ci[a + k] == norm_cp_ci[b + k]) {
                        k++;
                    }
                    size_t exact_m = 0u;
                    for (size_t m = 0; m < k; m++) {
                        if (norm_cp[a + m] == norm_cp[b + m]) exact_m++;
                    }
                    if (k >= 4u || exact_m == k) {
                        for (size_t m = 0; m < k; m++) penalized[b + m] = 1u;
                    }
                }
            }
        }
    }

    /* 6. Effective entropy score (integer fixed-point log2_x100, zero libm dependency) */
    {
        size_t pen_cnt = 0u;
        for (size_t i = 0; i < nlen; i++) {
            if (penalized[i]) pen_cnt++;
        }
        int classes = has_lower + has_upper + has_digit + has_other;
        int hangul_strong_passphrase = (hangul_distinct >= 6u && pen_cnt == 0u &&
                                        total_nlen >= FIR_2FA_MIN_PIN_LEN);
        if (classes < 2 && total_nlen < 12u && !hangul_strong_passphrase) {
            if (reason) *reason = "2FA PIN must be at least 12 characters or mix at least 2 character types (e.g. letters and digits)";
            goto cleanup;
        }
        int repeat_extra = 0;
        if (nlen >= 8u && distinct_cs * 2u <= nlen) {
            repeat_extra = (int)(nlen - distinct_cs) - (int)(nlen / 4u);
            if (repeat_extra < 0) repeat_extra = 0;
        }
        int effective_chars = (int)nlen - (int)pen_cnt - repeat_extra;
        if (effective_chars < 0) effective_chars = 0;

        int pool = (has_lower ? 26 : 0) + (has_upper ? 26 : 0) +
                   (has_digit ? 10 : 0) + (has_other ? 32 : 0);
        if (hangul_distinct >= 6u && pool < 94) {
            pool = 94;
        }
        int bits_x100 = effective_chars * fir_2fa_log2_x100(pool);
        if (bits_x100 < 4000) {
            if (reason) *reason = "2FA PIN is too weak or predictable (insufficient effective entropy)";
            goto cleanup;
        }
    }

    weak = 0;

cleanup:
    fir_2fa_memzero(norm, sizeof(norm));
    fir_2fa_memzero(date_norm, sizeof(date_norm));
    fir_2fa_memzero(norm_cp, sizeof(norm_cp));
    fir_2fa_memzero(date_cp, sizeof(date_cp));
    fir_2fa_memzero(norm_cp_ci, sizeof(norm_cp_ci));
    fir_2fa_memzero(uniq_cs, sizeof(uniq_cs));
    fir_2fa_memzero(uniq_ci, sizeof(uniq_ci));
    fir_2fa_memzero(lower, sizeof(lower));
    fir_2fa_memzero(rev_lower, sizeof(rev_lower));
    fir_2fa_memzero(rev_pen, sizeof(rev_pen));
    fir_2fa_memzero(unshift, sizeof(unshift));
    fir_2fa_memzero(penalized, sizeof(penalized));
    fir_2fa_memzero(compact_norm, sizeof(compact_norm));
    fir_2fa_memzero(compact_lower, sizeof(compact_lower));
    fir_2fa_memzero(compact_unshift, sizeof(compact_unshift));
    fir_2fa_memzero(compact_pen, sizeof(compact_pen));
    fir_2fa_memzero(compact_leet_lower, sizeof(compact_leet_lower));
    fir_2fa_memzero(rev_compact_leet, sizeof(rev_compact_leet));
    fir_2fa_memzero(compact_leet_pen, sizeof(compact_leet_pen));
    return weak;
}

int fir_2fa_init_vault(const char *vault_path, const char *label, const char *pin,
                       char *out_uri, size_t uri_cap,
                       char *out_seed_hex, size_t seed_cap) {
    if (!vault_path || !label || !pin || !out_uri || uri_cap == 0 || !out_seed_hex || seed_cap < 65u) {
        return -1;
    }
    out_uri[0] = '\0';
    out_seed_hex[0] = '\0';
    const char *weak_reason = NULL;
    if (fir_2fa_pin_is_weak(pin, &weak_reason)) {
        fprintf(stderr, "%s\n", weak_reason);
        return -1;
    }

    uint8_t totp_secret[FIR_2FA_TOTP_SECRET_LEN];
    uint8_t forge_seed[FIR_2FA_SEED_LEN];
    uint8_t salt[FIR_2FA_SALT_LEN];
    uint8_t master_key[32];
    char b32[64];
    int rc = -1;

    if (fir_2fa_urandom(totp_secret, sizeof(totp_secret)) != 0 ||
        fir_2fa_urandom(forge_seed, sizeof(forge_seed)) != 0 ||
        fir_2fa_urandom(salt, sizeof(salt)) != 0) {
        goto cleanup;
    }

    if (fir_2fa_base32_encode(totp_secret, sizeof(totp_secret), b32, sizeof(b32)) != 0) {
        goto cleanup;
    }

    char enc_label[256];
    if (fir_2fa_url_encode(label, enc_label, sizeof(enc_label)) != 0) {
        goto cleanup;
    }
    int n = snprintf(out_uri, uri_cap, "otpauth://totp/Judecca:%s?secret=%s&issuer=Judecca", enc_label, b32);
    if (n < 0 || (size_t)n >= uri_cap) {
        fir_2fa_memzero(out_uri, uri_cap);
        goto cleanup;
    }

    fir_2fa_pbkdf2_sha256(pin, salt, FIR_2FA_V2_DEFAULT_ROUNDS, master_key);

    if (fir_2fa_hex_encode(forge_seed, sizeof(forge_seed), out_seed_hex, seed_cap) != 0) {
        goto cleanup;
    }

    if (fir_2fa_seal_v2_vault_atomic(vault_path, FIR_2FA_V2_DEFAULT_ROUNDS, salt, master_key,
                                     totp_secret, forge_seed, (uint64_t)(int64_t)-1) != 0) {
        goto cleanup;
    }

    rc = 0;

cleanup:
    fir_2fa_memzero(totp_secret, sizeof(totp_secret));
    fir_2fa_memzero(forge_seed, sizeof(forge_seed));
    fir_2fa_memzero(salt, sizeof(salt));
    fir_2fa_memzero(master_key, sizeof(master_key));
    fir_2fa_memzero(b32, sizeof(b32));
    if (rc != 0) {
        fir_2fa_memzero(out_uri, uri_cap);
        fir_2fa_memzero(out_seed_hex, seed_cap);
    }
    return rc;
}

/* Non-consuming OTP verification helper (checks PIN, HMAC, TOTP, and step > last_totp_step without mutating vault). */
int fir_2fa_verify_vault_code_readonly(const char *vault_path, const char *pin, uint32_t totp_code, uint64_t now) {
    if (!vault_path || !pin || pin[0] == '\0') return -1;
    fir_2fa_opened_vault_t opened;
    if (fir_2fa_read_and_decrypt_vault(vault_path, pin, NULL, &opened) != 0) {
        return -1;
    }
    uint64_t matched_step = 0;
    int ok = fir_2fa_match_totp_step(opened.totp_secret, FIR_2FA_TOTP_SECRET_LEN,
                                     totp_code, now, opened.last_totp_step, &matched_step);
    fir_2fa_memzero(&opened, sizeof(opened));
    return ok ? 0 : -1;
}

int fir_2fa_unlock_local(const char *vault_path, const char *pin, uint32_t totp_code, uint64_t now,
                         char *out_seed_hex, size_t seed_cap) {
    if (out_seed_hex && seed_cap > 0) fir_2fa_memzero(out_seed_hex, seed_cap);
    if (!vault_path || !pin || pin[0] == '\0' || !out_seed_hex || seed_cap < 65u) {
        return -1;
    }
    const char *weak_reason = NULL;
    int pin_is_weak = fir_2fa_pin_is_weak(pin, &weak_reason);
    if (pin_is_weak) {
        const char *allow_legacy = getenv("JUDECCA_2FA_ALLOW_LEGACY_PIN");
        if (!allow_legacy || strcmp(allow_legacy, "1") != 0) {
            fprintf(stderr, "error: OTP key file PIN fails strength policy (%s); re-initialize or set JUDECCA_2FA_ALLOW_LEGACY_PIN=1\n",
                    weak_reason ? weak_reason : "weak PIN");
            fir_2fa_memzero(out_seed_hex, seed_cap);
            return -1;
        }
    }

    fir_2fa_opened_vault_t pre_open;
    fir_2fa_opened_vault_t locked_open;
    uint8_t upg_salt[FIR_2FA_SALT_LEN];
    uint8_t upg_mk[32];
    memset(&pre_open, 0, sizeof(pre_open));
    memset(&locked_open, 0, sizeof(locked_open));
    memset(upg_salt, 0, sizeof(upg_salt));
    memset(upg_mk, 0, sizeof(upg_mk));

    int lock_fd = -1;
    int locked = 0;
    int rc = -1;

    /* 1. Pre-check PIN, HMAC, TOTP, and replay step before creating/acquiring lockfile */
    if (fir_2fa_read_and_decrypt_vault(vault_path, pin, NULL, &pre_open) != 0) {
        goto cleanup;
    }
    uint64_t matched_step = 0;
    if (!fir_2fa_match_totp_step(pre_open.totp_secret, FIR_2FA_TOTP_SECRET_LEN,
                                 totp_code, now, pre_open.last_totp_step, &matched_step)) {
        goto cleanup;
    }

    /* 2. Acquire exclusive POSIX flock on <vault>.lock and re-verify against disk state */
    char lock_path[1024];
    int ln = snprintf(lock_path, sizeof(lock_path), "%s.lock", vault_path);
    if (ln < 0 || (size_t)ln >= sizeof(lock_path)) {
        goto cleanup;
    }
    lock_fd = open(lock_path, O_RDWR | O_CREAT | O_NOFOLLOW, 0600);
    if (lock_fd < 0) {
        goto cleanup;
    }
    while (flock(lock_fd, LOCK_EX) != 0) {
        if (errno == EINTR) continue;
        goto cleanup;
    }
    locked = 1;

    if (fir_2fa_read_and_decrypt_vault(vault_path, pin, &pre_open, &locked_open) != 0) {
        goto cleanup;
    }
    matched_step = 0;
    if (!fir_2fa_match_totp_step(locked_open.totp_secret, FIR_2FA_TOTP_SECRET_LEN,
                                 totp_code, now, locked_open.last_totp_step, &matched_step)) {
        goto cleanup;
    }

    /* 3. Atomically re-seal as J2FA2 with last_totp_step = matched_step and fresh 16B enc_nonce */
    uint32_t seal_rounds = locked_open.rounds;
    const uint8_t *seal_salt = locked_open.salt;
    const uint8_t *seal_mk = locked_open.master_key;
    if (locked_open.version != 2) {
        if (fir_2fa_urandom(upg_salt, sizeof(upg_salt)) != 0) {
            goto cleanup;
        }
        seal_rounds = FIR_2FA_V2_DEFAULT_ROUNDS;
        fir_2fa_pbkdf2_sha256(pin, upg_salt, seal_rounds, upg_mk);
        seal_salt = upg_salt;
        seal_mk = upg_mk;
    }

    if (fir_2fa_seal_v2_vault_atomic(vault_path, seal_rounds, seal_salt, seal_mk,
                                     locked_open.totp_secret, locked_open.forge_seed,
                                     matched_step) != 0) {
        goto cleanup;
    }

    if (fir_2fa_hex_encode(locked_open.forge_seed, FIR_2FA_SEED_LEN, out_seed_hex, seed_cap) != 0) {
        goto cleanup;
    }

    if (pin_is_weak) {
        fprintf(stderr, "warning: OTP key file PIN fails strength policy (%s) allowed via JUDECCA_2FA_ALLOW_LEGACY_PIN=1; re-initialize with a stronger PIN.\n",
                weak_reason ? weak_reason : "weak PIN");
    }

    rc = 0;

cleanup:
    if (locked && lock_fd >= 0) {
        (void)flock(lock_fd, LOCK_UN);
    }
    if (lock_fd >= 0) {
        close(lock_fd);
    }
    fir_2fa_memzero(&pre_open, sizeof(pre_open));
    fir_2fa_memzero(&locked_open, sizeof(locked_open));
    fir_2fa_memzero(upg_salt, sizeof(upg_salt));
    fir_2fa_memzero(upg_mk, sizeof(upg_mk));
    if (rc != 0) {
        fir_2fa_memzero(out_seed_hex, seed_cap);
    }
    return rc;
}

/* =========================================================================
 * Minimal POSIX TCP HTTP/1.1 Client & JSON Helper for Discord 2FA Bridge
 * ========================================================================= */

static int fir_2fa_parse_host_port(const char *hp, char *host, size_t host_cap, char *port, size_t port_cap) {
    if (!hp || !host || !port || host_cap == 0 || port_cap == 0) return -1;
    if (strncmp(hp, "http://", 7) == 0) hp += 7;

    const char *colon = NULL;
    if (hp[0] == '[') {
        const char *rb = strchr(hp, ']');
        if (!rb || rb[1] != ':') return -1;
        size_t hlen = (size_t)(rb - (hp + 1));
        if (hlen == 0 || hlen >= host_cap) return -1;
        memcpy(host, hp + 1, hlen);
        host[hlen] = '\0';
        colon = rb + 1;
    } else {
        colon = strrchr(hp, ':');
        if (!colon) return -1;
        size_t hlen = (size_t)(colon - hp);
        if (hlen == 0 || hlen >= host_cap) return -1;
        memcpy(host, hp, hlen);
        host[hlen] = '\0';
    }

    for (size_t hi = 0; host[hi] != '\0'; hi++) {
        unsigned char hc = (unsigned char)host[hi];
        if (hc <= 0x20u || hc == '\r' || hc == '\n' || isspace(hc) || hc == '/') {
            return -1;
        }
    }

    const char *p = colon + 1;
    size_t plen = 0;
    unsigned long pnum = 0;
    while (p[plen] && p[plen] != '/') {
        if (!isdigit((unsigned char)p[plen])) return -1;
        pnum = pnum * 10ul + (unsigned long)(p[plen] - '0');
        if (pnum > 65535ul) return -1;
        plen++;
    }
    if (plen == 0 || plen >= port_cap || pnum < 1ul || pnum > 65535ul) return -1;
    memcpy(port, p, plen);
    port[plen] = '\0';
    return 0;
}

static int fir_2fa_is_loopback_host(const char *host) {
    if (!host || !host[0]) return 0;
    if (strcmp(host, "127.0.0.1") == 0 ||
        strcmp(host, "::1") == 0 ||
        strcmp(host, "[::1]") == 0) {
        return 1;
    }
    static const char *lh = "localhost";
    for (size_t i = 0; ; i++) {
        unsigned char a = (unsigned char)host[i];
        unsigned char b = (unsigned char)lh[i];
        if (a >= 'A' && a <= 'Z') a = (unsigned char)(a - 'A' + 'a');
        if (a != b) return 0;
        if (b == '\0') return 1;
    }
}

static int fir_2fa_json_escape(const char *src, char *dst, size_t dst_cap) {
    size_t j = 0;
    for (size_t i = 0; src[i] != '\0'; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"' || c == '\\') {
            if (j + 2u >= dst_cap) return -1;
            dst[j++] = '\\';
            dst[j++] = (char)c;
        } else if (c < 0x20u) {
            if (j + 1u >= dst_cap) return -1;
            dst[j++] = ' ';
        } else {
            if (j + 1u >= dst_cap) return -1;
            dst[j++] = (char)c;
        }
    }
    if (j >= dst_cap) return -1;
    dst[j] = '\0';
    return 0;
}

static const char *fir_2fa_json_skip_ws(const char *p) {
    while (p && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
    return p;
}

static int fir_2fa_json_hex4(const char *p, uint32_t *out_cp) {
    uint32_t v = 0;
    for (int i = 0; i < 4; i++) {
        unsigned char c = (unsigned char)p[i];
        uint32_t d;
        if (c >= '0' && c <= '9') d = (uint32_t)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (uint32_t)(10 + (c - 'a'));
        else if (c >= 'A' && c <= 'F') d = (uint32_t)(10 + (c - 'A'));
        else return -1;
        v = (v << 4) | d;
    }
    *out_cp = v;
    return 0;
}

static int fir_2fa_json_parse_string(const char *p, char *out, size_t out_cap, const char **out_end) {
    if (!p || *p != '"') return -1;
    p++;
    size_t j = 0;
    while (*p && *p != '"') {
        unsigned char c = (unsigned char)*p;
        if (c < 0x20u) {
            if (out && out_cap > 0) fir_2fa_memzero(out, out_cap);
            return -1;
        }
        if (c == '\\') {
            p++;
            char esc = *p;
            if (esc == '\0') {
                if (out && out_cap > 0) fir_2fa_memzero(out, out_cap);
                return -1;
            }
            p++;
            char decoded = 0;
            if (esc == '"' || esc == '\\' || esc == '/') {
                decoded = esc;
            } else if (esc == 'b') {
                decoded = '\b';
            } else if (esc == 'f') {
                decoded = '\f';
            } else if (esc == 'n') {
                decoded = '\n';
            } else if (esc == 'r') {
                decoded = '\r';
            } else if (esc == 't') {
                decoded = '\t';
            } else if (esc == 'u') {
                uint32_t cp = 0;
                if (fir_2fa_json_hex4(p, &cp) != 0) {
                    if (out && out_cap > 0) fir_2fa_memzero(out, out_cap);
                    return -1;
                }
                p += 4;
                if (cp == 0) {
                    if (out && out_cap > 0) fir_2fa_memzero(out, out_cap);
                    return -1;
                }
                if (out) {
                    if (cp < 0x80u) {
                        if (j + 1u >= out_cap) { fir_2fa_memzero(out, out_cap); return -1; }
                        out[j++] = (char)cp;
                    } else if (cp < 0x800u) {
                        if (j + 2u >= out_cap) { fir_2fa_memzero(out, out_cap); return -1; }
                        out[j++] = (char)(0xC0u | (cp >> 6));
                        out[j++] = (char)(0x80u | (cp & 0x3Fu));
                    } else {
                        if (j + 3u >= out_cap) { fir_2fa_memzero(out, out_cap); return -1; }
                        out[j++] = (char)(0xE0u | (cp >> 12));
                        out[j++] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
                        out[j++] = (char)(0x80u | (cp & 0x3Fu));
                    }
                }
                continue;
            } else {
                if (out && out_cap > 0) fir_2fa_memzero(out, out_cap);
                return -1;
            }
            if (out) {
                if (j + 1u >= out_cap) { fir_2fa_memzero(out, out_cap); return -1; }
                out[j++] = decoded;
            }
        } else {
            if (out) {
                if (j + 1u >= out_cap) { fir_2fa_memzero(out, out_cap); return -1; }
                out[j++] = (char)c;
            }
            p++;
        }
    }
    if (*p != '"') {
        if (out && out_cap > 0) fir_2fa_memzero(out, out_cap);
        return -1;
    }
    if (out) {
        if (j >= out_cap) { fir_2fa_memzero(out, out_cap); return -1; }
        out[j] = '\0';
    }
    if (out_end) *out_end = p + 1;
    return 0;
}

static int fir_2fa_json_skip_value(const char *p, int depth, const char **out_end) {
    if (!p || depth > 32) return -1;
    p = fir_2fa_json_skip_ws(p);
    if (*p == '"') {
        return fir_2fa_json_parse_string(p, NULL, 0, out_end);
    }
    if (*p == '{') {
        p = fir_2fa_json_skip_ws(p + 1);
        if (*p == '}') {
            if (out_end) *out_end = p + 1;
            return 0;
        }
        while (*p) {
            if (fir_2fa_json_parse_string(p, NULL, 0, &p) != 0) return -1;
            p = fir_2fa_json_skip_ws(p);
            if (*p != ':') return -1;
            p = fir_2fa_json_skip_ws(p + 1);
            if (fir_2fa_json_skip_value(p, depth + 1, &p) != 0) return -1;
            p = fir_2fa_json_skip_ws(p);
            if (*p == ',') {
                p = fir_2fa_json_skip_ws(p + 1);
                continue;
            }
            if (*p == '}') {
                if (out_end) *out_end = p + 1;
                return 0;
            }
            return -1;
        }
        return -1;
    }
    if (*p == '[') {
        p = fir_2fa_json_skip_ws(p + 1);
        if (*p == ']') {
            if (out_end) *out_end = p + 1;
            return 0;
        }
        while (*p) {
            if (fir_2fa_json_skip_value(p, depth + 1, &p) != 0) return -1;
            p = fir_2fa_json_skip_ws(p);
            if (*p == ',') {
                p = fir_2fa_json_skip_ws(p + 1);
                continue;
            }
            if (*p == ']') {
                if (out_end) *out_end = p + 1;
                return 0;
            }
            return -1;
        }
        return -1;
    }
    const char *start = p;
    while (*p && *p != ',' && *p != '}' && *p != ']' &&
           *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') {
        p++;
    }
    if (p == start) return -1;
    if (out_end) *out_end = p;
    return 0;
}

static int fir_2fa_json_get_string(const char *json, const char *key, char *out, size_t out_cap) {
    if (out && out_cap > 0) fir_2fa_memzero(out, out_cap);
    if (!json || !key || !out || out_cap == 0) return -1;

    const char *p = fir_2fa_json_skip_ws(json);
    if (*p != '{') return -1;
    p = fir_2fa_json_skip_ws(p + 1);
    if (*p == '}') return -1;

    while (*p) {
        char kbuf[256];
        int key_matched = 0;
        const char *after_key = NULL;
        if (fir_2fa_json_parse_string(p, kbuf, sizeof(kbuf), &after_key) == 0) {
            key_matched = (strcmp(kbuf, key) == 0);
            p = after_key;
        } else if (fir_2fa_json_parse_string(p, NULL, 0, &after_key) == 0) {
            p = after_key;
        } else {
            fir_2fa_memzero(out, out_cap);
            return -1;
        }

        p = fir_2fa_json_skip_ws(p);
        if (*p != ':') {
            fir_2fa_memzero(out, out_cap);
            return -1;
        }
        p = fir_2fa_json_skip_ws(p + 1);

        if (key_matched) {
            if (*p != '"') {
                fir_2fa_memzero(out, out_cap);
                return -1;
            }
            if (fir_2fa_json_parse_string(p, out, out_cap, &p) != 0) {
                fir_2fa_memzero(out, out_cap);
                return -1;
            }
            return 0;
        }

        if (fir_2fa_json_skip_value(p, 0, &p) != 0) {
            fir_2fa_memzero(out, out_cap);
            return -1;
        }
        p = fir_2fa_json_skip_ws(p);
        if (*p == ',') {
            p = fir_2fa_json_skip_ws(p + 1);
            continue;
        }
        if (*p == '}') break;
        fir_2fa_memzero(out, out_cap);
        return -1;
    }

    fir_2fa_memzero(out, out_cap);
    return -1;
}

static int fir_2fa_http_request(const char *host, const char *port,
                                const char *method, const char *path,
                                const char *extra_hdr, const char *body,
                                int *out_status, char *resp_body, size_t resp_cap) {
    struct addrinfo hints;
    struct addrinfo *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    if (getaddrinfo(host, port, &hints, &res) != 0 || !res) {
        return -1;
    }

    int sock = -1;
    for (struct addrinfo *rp = res; rp != NULL; rp = rp->ai_next) {
        sock = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (sock < 0) continue;

        struct timeval tv;
        tv.tv_sec = 5;
        tv.tv_usec = 0;
        (void)setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        (void)setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

        if (connect(sock, rp->ai_addr, rp->ai_addrlen) == 0) {
            break;
        }
        close(sock);
        sock = -1;
    }
    freeaddrinfo(res);
    if (sock < 0) return -1;

    char req[2048];
    size_t body_len = body ? strlen(body) : 0u;
    int is_ipv6 = (strchr(host, ':') != NULL);
    const char *hl = is_ipv6 ? "[" : "";
    const char *hr = is_ipv6 ? "]" : "";
    const char *ehdr = extra_hdr ? extra_hdr : "";
    int req_len;
    if (body && body_len > 0) {
        req_len = snprintf(req, sizeof(req),
                           "%s %s HTTP/1.0\r\n"
                           "Host: %s%s%s:%s\r\n"
                           "Content-Type: application/json\r\n"
                           "Content-Length: %zu\r\n"
                           "%s"
                           "Connection: close\r\n"
                           "\r\n"
                           "%s",
                           method, path, hl, host, hr, port, body_len, ehdr, body);
    } else {
        req_len = snprintf(req, sizeof(req),
                           "%s %s HTTP/1.0\r\n"
                           "Host: %s%s%s:%s\r\n"
                           "%s"
                           "Connection: close\r\n"
                           "\r\n",
                           method, path, hl, host, hr, port, ehdr);
    }
    if (req_len < 0 || (size_t)req_len >= sizeof(req)) {
        close(sock);
        fir_2fa_memzero(req, sizeof(req));
        return -1;
    }

#ifdef MSG_NOSIGNAL
    int send_flags = MSG_NOSIGNAL;
#else
    int send_flags = 0;
#endif
    size_t sent = 0;
    while (sent < (size_t)req_len) {
        ssize_t n = send(sock, req + sent, (size_t)req_len - sent, send_flags);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            close(sock);
            fir_2fa_memzero(req, sizeof(req));
            return -1;
        }
        sent += (size_t)n;
    }
    fir_2fa_memzero(req, sizeof(req));

    char raw[4096];
    size_t got = 0;
    while (got + 1u < sizeof(raw)) {
        ssize_t n = recv(sock, raw + got, sizeof(raw) - 1u - got, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(sock);
            fir_2fa_memzero(raw, sizeof(raw));
            return -1;
        }
        if (n == 0) break;
        got += (size_t)n;
    }
    close(sock);
    raw[got] = '\0';

    int status = 0;
    if (strncmp(raw, "HTTP/", 5) != 0) {
        fir_2fa_memzero(raw, sizeof(raw));
        return -1;
    }
    const char *sp = strchr(raw, ' ');
    if (!sp) {
        fir_2fa_memzero(raw, sizeof(raw));
        return -1;
    }
    status = atoi(sp + 1);
    *out_status = status;

    const char *body_start = strstr(raw, "\r\n\r\n");
    if (body_start) {
        body_start += 4;
    } else {
        body_start = strstr(raw, "\n\n");
        if (body_start) body_start += 2;
    }

    if (resp_body && resp_cap > 0) {
        if (body_start) {
            size_t blen = strlen(body_start);
            if (blen >= resp_cap) blen = resp_cap - 1u;
            memcpy(resp_body, body_start, blen);
            resp_body[blen] = '\0';
        } else {
            resp_body[0] = '\0';
        }
    }

    fir_2fa_memzero(raw, sizeof(raw));
    return 0;
}

static int fir_2fa_is_valid_hex64(const char *s) {
    if (!s || strlen(s) != 64u) return 0;
    for (size_t i = 0; i < 64u; i++) {
        if (!isxdigit((unsigned char)s[i])) return 0;
    }
    return 1;
}

/* =========================================================================
 * Public API: Discord Bot 2FA Approval Bridge Client
 * ========================================================================= */

int fir_2fa_request_discord(const char *bridge_host_port, const char *project_label,
                            char *out_share_hex, size_t cap, int timeout_sec) {
    if (out_share_hex && cap > 0) out_share_hex[0] = '\0';
    if (!bridge_host_port || !project_label || !out_share_hex || cap < 65u) {
        return -1;
    }
    if (timeout_sec < 1) timeout_sec = 1;

    char host[256];
    char port[16];
    if (fir_2fa_parse_host_port(bridge_host_port, host, sizeof(host), port, sizeof(port)) != 0) {
        return -1;
    }

    const char *allow_remote = getenv("JUDECCA_2FA_ALLOW_REMOTE_HTTP");
    int remote_ok = (allow_remote != NULL && strcmp(allow_remote, "1") == 0);
    if (!remote_ok && !fir_2fa_is_loopback_host(host)) {
        fprintf(stderr, "fir_2fa: rejecting non-loopback Discord bridge host '%s' over plaintext HTTP "
                        "(set JUDECCA_2FA_ALLOW_REMOTE_HTTP=1 to override)\n", host);
        return -1;
    }

    char local_host[128];
    if (gethostname(local_host, sizeof(local_host) - 1u) != 0) {
        strcpy(local_host, "unknown");
    } else {
        local_host[sizeof(local_host) - 1u] = '\0';
    }

    char esc_proj[256];
    char esc_host[256];
    if (fir_2fa_json_escape(project_label, esc_proj, sizeof(esc_proj)) != 0 ||
        fir_2fa_json_escape(local_host, esc_host, sizeof(esc_host)) != 0) {
        return -1;
    }

    char req_body[768];
    int n = snprintf(req_body, sizeof(req_body),
                     "{\"project\":\"%s\",\"host\":\"%s\"}",
                     esc_proj, esc_host);
    if (n < 0 || (size_t)n >= sizeof(req_body)) return -1;

    char req_hdr[192];
    req_hdr[0] = '\0';
    const char *req_tok = getenv("JUDECCA_2FA_REQ_TOKEN");
    if (req_tok && req_tok[0] != '\0') {
        size_t tlen = strlen(req_tok);
        if (tlen > 128u || strchr(req_tok, '\r') || strchr(req_tok, '\n')) {
            return -1;
        }
        n = snprintf(req_hdr, sizeof(req_hdr), "X-Request-Token: %s\r\n", req_tok);
        if (n < 0 || (size_t)n >= sizeof(req_hdr)) {
            fir_2fa_memzero(req_hdr, sizeof(req_hdr));
            return -1;
        }
    }

    int status = 0;
    char resp[1024];
    int hrc = fir_2fa_http_request(host, port, "POST", "/request",
                                   req_hdr[0] ? req_hdr : NULL, req_body,
                                   &status, resp, sizeof(resp));
    fir_2fa_memzero(req_hdr, sizeof(req_hdr));
    if (hrc != 0) {
        return -1;
    }
    if (status < 200 || status >= 300) {
        fir_2fa_memzero(resp, sizeof(resp));
        return -1;
    }

    char req_id[128];
    char poll_secret[128];
    poll_secret[0] = '\0';
    if (fir_2fa_json_get_string(resp, "id", req_id, sizeof(req_id)) != 0 || req_id[0] == '\0') {
        fir_2fa_memzero(resp, sizeof(resp));
        return -1;
    }
    (void)fir_2fa_json_get_string(resp, "poll_secret", poll_secret, sizeof(poll_secret));
    fir_2fa_memzero(resp, sizeof(resp));

    for (size_t i = 0; req_id[i] != '\0'; i++) {
        unsigned char c = (unsigned char)req_id[i];
        if (!isalnum(c) && c != '-' && c != '_') {
            fir_2fa_memzero(poll_secret, sizeof(poll_secret));
            return -1;
        }
    }
    for (size_t i = 0; poll_secret[i] != '\0'; i++) {
        unsigned char c = (unsigned char)poll_secret[i];
        if (!isalnum(c) && c != '-' && c != '_') {
            fir_2fa_memzero(poll_secret, sizeof(poll_secret));
            return -1;
        }
    }

    char poll_path[384];
    if (poll_secret[0] != '\0') {
        n = snprintf(poll_path, sizeof(poll_path), "/poll?id=%s&poll_secret=%s", req_id, poll_secret);
    } else {
        n = snprintf(poll_path, sizeof(poll_path), "/poll?id=%s", req_id);
    }
    fir_2fa_memzero(poll_secret, sizeof(poll_secret));
    if (n < 0 || (size_t)n >= sizeof(poll_path)) {
        fir_2fa_memzero(poll_path, sizeof(poll_path));
        return -1;
    }

    time_t start = time(NULL);
    for (;;) {
        status = 0;
        if (fir_2fa_http_request(host, port, "GET", poll_path, NULL, NULL,
                                 &status, resp, sizeof(resp)) != 0) {
            fir_2fa_memzero(poll_path, sizeof(poll_path));
            fir_2fa_memzero(resp, sizeof(resp));
            return -1;
        }

        if (status == 200) {
            char st_str[32];
            char share[128];
            int ok = (fir_2fa_json_get_string(resp, "status", st_str, sizeof(st_str)) == 0 &&
                      strcmp(st_str, "approved") == 0 &&
                      fir_2fa_json_get_string(resp, "share", share, sizeof(share)) == 0 &&
                      fir_2fa_is_valid_hex64(share));
            fir_2fa_memzero(resp, sizeof(resp));
            fir_2fa_memzero(poll_path, sizeof(poll_path));
            if (ok) {
                memcpy(out_share_hex, share, 65u);
                fir_2fa_memzero(share, sizeof(share));
                return 0;
            }
            fir_2fa_memzero(share, sizeof(share));
            return -1;
        }

        fir_2fa_memzero(resp, sizeof(resp));

        if (status == 202) {
            time_t now = time(NULL);
            if ((int)(now - start) >= timeout_sec) {
                fir_2fa_memzero(poll_path, sizeof(poll_path));
                return -1;
            }
            sleep(1u);
            continue;
        }

        /* 403 denied, 404 expired/not found, or unexpected error */
        return -1;
    }
}

#endif /* FIR_2FA_C_INCLUDED */
