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
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

/* =========================================================================
 * Constants
 * ========================================================================= */

#define FIR_2FA_VAULT_MAGIC      "J2FA1\0\0\0"
#define FIR_2FA_VAULT_MAGIC_LEN  8u
#define FIR_2FA_SALT_LEN         16u
#define FIR_2FA_TOTP_SECRET_LEN  20u
#define FIR_2FA_SEED_LEN         32u
#define FIR_2FA_PLAIN_LEN        (FIR_2FA_TOTP_SECRET_LEN + FIR_2FA_SEED_LEN) /* 52 */
#define FIR_2FA_TAG_LEN          32u
#define FIR_2FA_VAULT_SIZE       (FIR_2FA_VAULT_MAGIC_LEN + FIR_2FA_SALT_LEN + FIR_2FA_PLAIN_LEN + FIR_2FA_TAG_LEN) /* 108 */
#define FIR_2FA_KDF_ROUNDS       10000u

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
    uint8_t diff = 0;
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

static void fir_2fa_sha256_compress(uint32_t state[8], const uint8_t block[64]) {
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

    fir_2fa_memzero(w, sizeof(w));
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

/* =========================================================================
 * Public API: RFC 6238 TOTP
 * ========================================================================= */

uint32_t fir_2fa_totp_code(const uint8_t *secret, size_t secret_len, uint64_t unix_time) {
    uint64_t counter = unix_time / 30u;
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

/* Returns 1 if user_code matches TOTP at now-30, now, or now+30 (constant time); 0 otherwise. */
int fir_2fa_verify_totp(const uint8_t *secret, size_t secret_len, uint32_t user_code, uint64_t now) {
    if (!secret || secret_len == 0) return 0;

    uint64_t t_prev = (now >= 30u) ? (now - 30u) : 0u;
    uint64_t t_curr = now;
    uint64_t t_next = now + 30u;

    uint32_t c_prev = fir_2fa_totp_code(secret, secret_len, t_prev);
    uint32_t c_curr = fir_2fa_totp_code(secret, secret_len, t_curr);
    uint32_t c_next = fir_2fa_totp_code(secret, secret_len, t_next);

    int m_prev = fir_2fa_ct_eq_u32(c_prev, user_code) & (now >= 30u ? 1 : 0);
    int m_curr = fir_2fa_ct_eq_u32(c_curr, user_code);
    int m_next = fir_2fa_ct_eq_u32(c_next, user_code);

    return (m_prev | m_curr | m_next) != 0 ? 1 : 0;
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

int fir_2fa_init_vault(const char *vault_path, const char *label, const char *pin,
                       char *out_uri, size_t uri_cap,
                       char *out_seed_hex, size_t seed_cap) {
    if (!vault_path || !label || !pin || pin[0] == '\0' || !out_uri || uri_cap == 0 || !out_seed_hex || seed_cap < 65u) {
        return -1;
    }
    out_uri[0] = '\0';
    out_seed_hex[0] = '\0';

    uint8_t totp_secret[FIR_2FA_TOTP_SECRET_LEN];
    uint8_t forge_seed[FIR_2FA_SEED_LEN];
    uint8_t salt[FIR_2FA_SALT_LEN];
    uint8_t master_key[32];
    uint8_t keystream[FIR_2FA_PLAIN_LEN];
    uint8_t mac_key[32];
    uint8_t plain[FIR_2FA_PLAIN_LEN];
    uint8_t vault[FIR_2FA_VAULT_SIZE];
    char b32[64];
    char tmp_path[1024];
    int tmp_created = 0;
    int rc = -1;
    int fd = -1;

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

    fir_2fa_derive_key(pin, salt, master_key);
    fir_2fa_expand_keys(master_key, keystream, mac_key);

    memcpy(plain, totp_secret, FIR_2FA_TOTP_SECRET_LEN);
    memcpy(plain + FIR_2FA_TOTP_SECRET_LEN, forge_seed, FIR_2FA_SEED_LEN);

    memcpy(vault, FIR_2FA_VAULT_MAGIC, FIR_2FA_VAULT_MAGIC_LEN);
    memcpy(vault + FIR_2FA_VAULT_MAGIC_LEN, salt, FIR_2FA_SALT_LEN);

    uint8_t *ct = vault + FIR_2FA_VAULT_MAGIC_LEN + FIR_2FA_SALT_LEN;
    for (size_t i = 0; i < FIR_2FA_PLAIN_LEN; i++) {
        ct[i] = (uint8_t)(plain[i] ^ keystream[i]);
    }

    uint8_t *tag = ct + FIR_2FA_PLAIN_LEN;
    fir_2fa_hmac_sha256(mac_key, sizeof(mac_key),
                        vault, FIR_2FA_VAULT_MAGIC_LEN + FIR_2FA_SALT_LEN + FIR_2FA_PLAIN_LEN,
                        tag);

    if (fir_2fa_hex_encode(forge_seed, sizeof(forge_seed), out_seed_hex, seed_cap) != 0) {
        goto cleanup;
    }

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
#ifdef O_NOFOLLOW
        fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
#else
        fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL, 0600);
#endif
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
    fir_2fa_memzero(totp_secret, sizeof(totp_secret));
    fir_2fa_memzero(forge_seed, sizeof(forge_seed));
    fir_2fa_memzero(salt, sizeof(salt));
    fir_2fa_memzero(master_key, sizeof(master_key));
    fir_2fa_memzero(keystream, sizeof(keystream));
    fir_2fa_memzero(mac_key, sizeof(mac_key));
    fir_2fa_memzero(plain, sizeof(plain));
    fir_2fa_memzero(vault, sizeof(vault));
    fir_2fa_memzero(b32, sizeof(b32));
    if (rc != 0) {
        fir_2fa_memzero(out_uri, uri_cap);
        fir_2fa_memzero(out_seed_hex, seed_cap);
    }
    return rc;
}

int fir_2fa_unlock_local(const char *vault_path, const char *pin, uint32_t totp_code, uint64_t now,
                         char *out_seed_hex, size_t seed_cap) {
    if (out_seed_hex && seed_cap > 0) fir_2fa_memzero(out_seed_hex, seed_cap);
    if (!vault_path || !pin || pin[0] == '\0' || !out_seed_hex || seed_cap < 65u) {
        return -1;
    }

    uint8_t vault[FIR_2FA_VAULT_SIZE];
    uint8_t master_key[32];
    uint8_t keystream[FIR_2FA_PLAIN_LEN];
    uint8_t mac_key[32];
    uint8_t expected_tag[FIR_2FA_TAG_LEN];
    uint8_t plain[FIR_2FA_PLAIN_LEN];
    int rc = -1;

#ifdef O_NOFOLLOW
    int fd = open(vault_path, O_RDONLY | O_NOFOLLOW);
#else
    int fd = open(vault_path, O_RDONLY);
#endif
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
    uint8_t extra = 0;
    ssize_t tail = read(fd, &extra, 1);
    close(fd);
    if (got != sizeof(vault) || tail != 0) {
        goto cleanup;
    }

    if (!fir_2fa_ct_eq(vault, (const uint8_t *)FIR_2FA_VAULT_MAGIC, FIR_2FA_VAULT_MAGIC_LEN)) {
        goto cleanup;
    }

    const uint8_t *salt = vault + FIR_2FA_VAULT_MAGIC_LEN;
    const uint8_t *ct   = salt + FIR_2FA_SALT_LEN;
    const uint8_t *tag  = ct + FIR_2FA_PLAIN_LEN;

    fir_2fa_derive_key(pin, salt, master_key);
    fir_2fa_expand_keys(master_key, keystream, mac_key);

    fir_2fa_hmac_sha256(mac_key, sizeof(mac_key),
                        vault, FIR_2FA_VAULT_MAGIC_LEN + FIR_2FA_SALT_LEN + FIR_2FA_PLAIN_LEN,
                        expected_tag);

    if (!fir_2fa_ct_eq(expected_tag, tag, FIR_2FA_TAG_LEN)) {
        goto cleanup;
    }

    for (size_t i = 0; i < FIR_2FA_PLAIN_LEN; i++) {
        plain[i] = (uint8_t)(ct[i] ^ keystream[i]);
    }

    const uint8_t *totp_secret = plain;
    const uint8_t *forge_seed  = plain + FIR_2FA_TOTP_SECRET_LEN;

    if (!fir_2fa_verify_totp(totp_secret, FIR_2FA_TOTP_SECRET_LEN, totp_code, now)) {
        goto cleanup;
    }

    if (fir_2fa_hex_encode(forge_seed, FIR_2FA_SEED_LEN, out_seed_hex, seed_cap) != 0) {
        goto cleanup;
    }

    rc = 0;

cleanup:
    fir_2fa_memzero(vault, sizeof(vault));
    fir_2fa_memzero(master_key, sizeof(master_key));
    fir_2fa_memzero(keystream, sizeof(keystream));
    fir_2fa_memzero(mac_key, sizeof(mac_key));
    fir_2fa_memzero(expected_tag, sizeof(expected_tag));
    fir_2fa_memzero(plain, sizeof(plain));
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
    while (p[plen] && p[plen] != '/') {
        if (!isdigit((unsigned char)p[plen])) return -1;
        plen++;
    }
    if (plen == 0 || plen >= port_cap) return -1;
    memcpy(port, p, plen);
    port[plen] = '\0';
    return 0;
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
                                const char *body,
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
    int req_len;
    if (body && body_len > 0) {
        req_len = snprintf(req, sizeof(req),
                           "%s %s HTTP/1.1\r\n"
                           "Host: %s%s%s:%s\r\n"
                           "Content-Type: application/json\r\n"
                           "Content-Length: %zu\r\n"
                           "Connection: close\r\n"
                           "\r\n"
                           "%s",
                           method, path, hl, host, hr, port, body_len, body);
    } else {
        req_len = snprintf(req, sizeof(req),
                           "%s %s HTTP/1.1\r\n"
                           "Host: %s%s%s:%s\r\n"
                           "Connection: close\r\n"
                           "\r\n",
                           method, path, hl, host, hr, port);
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

    int status = 0;
    char resp[1024];
    if (fir_2fa_http_request(host, port, "POST", "/request", req_body,
                             &status, resp, sizeof(resp)) != 0) {
        return -1;
    }
    if (status < 200 || status >= 300) {
        fir_2fa_memzero(resp, sizeof(resp));
        return -1;
    }

    char req_id[128];
    if (fir_2fa_json_get_string(resp, "id", req_id, sizeof(req_id)) != 0 || req_id[0] == '\0') {
        fir_2fa_memzero(resp, sizeof(resp));
        return -1;
    }
    fir_2fa_memzero(resp, sizeof(resp));

    for (size_t i = 0; req_id[i] != '\0'; i++) {
        unsigned char c = (unsigned char)req_id[i];
        if (!isalnum(c) && c != '-' && c != '_') return -1;
    }

    char poll_path[256];
    n = snprintf(poll_path, sizeof(poll_path), "/poll?id=%s", req_id);
    if (n < 0 || (size_t)n >= sizeof(poll_path)) return -1;

    time_t start = time(NULL);
    for (;;) {
        status = 0;
        if (fir_2fa_http_request(host, port, "GET", poll_path, NULL,
                                 &status, resp, sizeof(resp)) != 0) {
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
