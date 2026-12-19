/*
 * fir_x25519.c — JUDECCA-FIR v1.4.7 Wave 1:
 *   1. Constant-time RFC 7748 X25519 (16-limb int64_t TweetNaCl field arithmetic)
 *   2. RFC 5869 HKDF-SHA256 & Encrypt-then-MAC IND-CCA2 AEAD (WebCrypto-compatible)
 *   3. Standalone C11 crypto emitter for generated runners (fir_emit_x25519_aead_c)
 *   4. Sandboxed Enclave Bytecode Format (.firsrv) & Deterministic Executor (fir_enclave_*)
 *
 * Pure C11 + POSIX (libc.so.6 only, zero external libraries).
 * Designed to be #include-d into runtime/selfhost_driver.c right after fir_shield_max.c.
 */
#ifndef FIR_X25519_C_INCLUDED
#define FIR_X25519_C_INCLUDED

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <dirent.h>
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

#ifndef FIR_SHIELD_MAX_C_INCLUDED
#include "fir_shield_max.c"
#endif

#if defined(__GNUC__) || defined(__clang__)
#define FIR_X25519_MAYBE_UNUSED __attribute__((unused))
#else
#define FIR_X25519_MAYBE_UNUSED
#endif

/* =========================================================================
 * 1. Constant-Time RFC 7748 X25519 (16-limb int64_t field arithmetic)
 * ========================================================================= */

typedef int64_t fir_x25519_gf[16];

static inline int64_t fir_x25519_asr16(int64_t x) {
    uint64_t ux = (uint64_t)x;
    uint64_t sign = (uint64_t)0 - (ux >> 63);
    return (int64_t)((ux >> 16) | (sign << 48));
}

static void fir_x25519_car(fir_x25519_gf o) {
    for (int i = 0; i < 16; i++) {
        o[i] += 65536LL;
        int64_t c = fir_x25519_asr16(o[i]);
        int64_t carry = c - 1;
        if (i < 15) {
            o[i + 1] += carry;
        } else {
            o[0] += 38 * carry;
        }
        o[i] -= (int64_t)((uint64_t)c << 16);
    }
}

static void fir_x25519_sel(fir_x25519_gf p, fir_x25519_gf q, int b) {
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

static void fir_x25519_pack(uint8_t o[32], const fir_x25519_gf n) {
    fir_x25519_gf m, t;
    for (int i = 0; i < 16; i++) t[i] = n[i];
    fir_x25519_car(t);
    fir_x25519_car(t);
    fir_x25519_car(t);
    for (int j = 0; j < 2; j++) {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; i++) {
            m[i] = t[i] - 0xffff - (int64_t)(((uint64_t)m[i - 1] >> 16) & 1ULL);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - (int64_t)(((uint64_t)m[14] >> 16) & 1ULL);
        int b = (int)(((uint64_t)m[15] >> 16) & 1ULL);
        m[14] &= 0xffff;
        fir_x25519_sel(t, m, 1 - b);
    }
    for (int i = 0; i < 16; i++) {
        o[2 * i]     = (uint8_t)((uint64_t)t[i] & 0xffu);
        o[2 * i + 1] = (uint8_t)(((uint64_t)t[i] >> 8) & 0xffu);
    }
    fir_2fa_memzero(m, sizeof(m));
    fir_2fa_memzero(t, sizeof(t));
}

static void fir_x25519_unpack(fir_x25519_gf o, const uint8_t n[32]) {
    for (int i = 0; i < 16; i++) {
        o[i] = (int64_t)n[2 * i] + ((int64_t)n[2 * i + 1] << 8);
    }
    o[15] &= 0x7fff;
}

static void fir_x25519_A(fir_x25519_gf o, const fir_x25519_gf a, const fir_x25519_gf b) {
    for (int i = 0; i < 16; i++) o[i] = a[i] + b[i];
}

static void fir_x25519_Z(fir_x25519_gf o, const fir_x25519_gf a, const fir_x25519_gf b) {
    for (int i = 0; i < 16; i++) o[i] = a[i] - b[i];
}

static void fir_x25519_M(fir_x25519_gf o, const fir_x25519_gf a, const fir_x25519_gf b) {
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
    fir_x25519_car(o);
    fir_x25519_car(o);
}

static void fir_x25519_S(fir_x25519_gf o, const fir_x25519_gf a) {
    fir_x25519_M(o, a, a);
}

static void fir_x25519_inv(fir_x25519_gf o, const fir_x25519_gf i) {
    fir_x25519_gf c;
    for (int a = 0; a < 16; a++) c[a] = i[a];
    for (int a = 253; a >= 0; a--) {
        fir_x25519_S(c, c);
        if (a != 2 && a != 4) fir_x25519_M(c, c, i);
    }
    for (int a = 0; a < 16; a++) o[a] = c[a];
    fir_2fa_memzero(c, sizeof(c));
}

FIR_X25519_MAYBE_UNUSED
static void fir_x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]) {
    static const fir_x25519_gf c121665 = { 0xDB41, 1, 0,0,0,0,0,0,0,0,0,0,0,0,0,0 };
    uint8_t z[32];
    fir_x25519_gf x, a, b, c, d, e, f;

    memcpy(z, scalar, 32);
    z[0] &= 248u;
    z[31] = (uint8_t)((z[31] & 127u) | 64u);

    fir_x25519_unpack(x, point);
    for (int i = 0; i < 16; i++) {
        b[i] = x[i];
        d[i] = a[i] = c[i] = 0;
    }
    a[0] = d[0] = 1;

    for (int i = 254; i >= 0; --i) {
        int r = (int)((z[i >> 3] >> (i & 7)) & 1u);
        fir_x25519_sel(a, b, r);
        fir_x25519_sel(c, d, r);
        fir_x25519_A(e, a, c);
        fir_x25519_Z(a, a, c);
        fir_x25519_A(c, b, d);
        fir_x25519_Z(b, b, d);
        fir_x25519_S(d, e);
        fir_x25519_S(f, a);
        fir_x25519_M(a, c, a);
        fir_x25519_M(c, b, e);
        fir_x25519_A(e, a, c);
        fir_x25519_Z(a, a, c);
        fir_x25519_S(b, a);
        fir_x25519_Z(c, d, f);
        fir_x25519_M(a, c, c121665);
        fir_x25519_A(a, a, d);
        fir_x25519_M(c, c, a);
        fir_x25519_M(a, d, f);
        fir_x25519_M(d, b, x);
        fir_x25519_S(b, e);
        fir_x25519_sel(a, b, r);
        fir_x25519_sel(c, d, r);
    }

    fir_x25519_inv(c, c);
    fir_x25519_M(a, a, c);
    fir_x25519_pack(out, a);

    fir_2fa_memzero(z, sizeof(z));
    fir_2fa_memzero(x, sizeof(x));
    fir_2fa_memzero(a, sizeof(a));
    fir_2fa_memzero(b, sizeof(b));
    fir_2fa_memzero(c, sizeof(c));
    fir_2fa_memzero(d, sizeof(d));
    fir_2fa_memzero(e, sizeof(e));
    fir_2fa_memzero(f, sizeof(f));
}

FIR_X25519_MAYBE_UNUSED
static void fir_x25519_public(uint8_t pub[32], const uint8_t priv[32]) {
    static const uint8_t basepoint[32] = { 9 };
    fir_x25519(pub, priv, basepoint);
}

FIR_X25519_MAYBE_UNUSED
static int fir_x25519_is_zero(const uint8_t buf[32]) {
    uint32_t acc = 0;
    for (size_t i = 0; i < 32u; i++) {
        acc |= (uint32_t)buf[i];
    }
    return (int)((acc - 1u) >> 31);
}

/* =========================================================================
 * 2. RFC 5869 HKDF-SHA256 & Encrypt-then-MAC IND-CCA2 AEAD
 * ========================================================================= */

static void fir_x25519_store_le64(uint8_t out[8], uint64_t v) {
    for (unsigned i = 0; i < 8u; i++) {
        out[i] = (uint8_t)((v >> (i * 8u)) & 0xFFu);
    }
}

static void fir_x25519_store_le32(uint8_t out[4], uint32_t v) {
    for (unsigned i = 0; i < 4u; i++) {
        out[i] = (uint8_t)((v >> (i * 8u)) & 0xFFu);
    }
}

static void fir_x25519_store_le16(uint8_t out[2], uint16_t v) {
    out[0] = (uint8_t)(v & 0xFFu);
    out[1] = (uint8_t)((v >> 8) & 0xFFu);
}

FIR_X25519_MAYBE_UNUSED
static uint64_t fir_x25519_load_le64(const uint8_t in[8]) {
    return ((uint64_t)in[0])       |
           ((uint64_t)in[1] << 8)  |
           ((uint64_t)in[2] << 16) |
           ((uint64_t)in[3] << 24) |
           ((uint64_t)in[4] << 32) |
           ((uint64_t)in[5] << 40) |
           ((uint64_t)in[6] << 48) |
           ((uint64_t)in[7] << 56);
}

static uint32_t fir_x25519_load_le32(const uint8_t in[4]) {
    return ((uint32_t)in[0])       |
           ((uint32_t)in[1] << 8)  |
           ((uint32_t)in[2] << 16) |
           ((uint32_t)in[3] << 24);
}

static uint16_t fir_x25519_load_le16(const uint8_t in[2]) {
    return (uint16_t)((uint16_t)in[0] | ((uint16_t)in[1] << 8));
}

FIR_X25519_MAYBE_UNUSED
static void fir_hkdf_sha256(const uint8_t *ikm, size_t ikm_len,
                            const uint8_t *salt, size_t salt_len,
                            const uint8_t *info, size_t info_len,
                            uint8_t *okm, size_t okm_len) {
    if (!okm || okm_len == 0u) return;

    uint8_t zero_salt[32];
    memset(zero_salt, 0, sizeof(zero_salt));
    const uint8_t *eff_salt = (salt && salt_len > 0u) ? salt : zero_salt;
    size_t eff_salt_len = (salt && salt_len > 0u) ? salt_len : sizeof(zero_salt);

    /* Extract: PRK = HMAC-SHA256(salt, IKM) */
    uint8_t prk[32];
    fir_2fa_hmac_sha256(eff_salt, eff_salt_len, ikm, ikm_len, prk);

    /* Prepare HMAC pads for PRK (32 bytes <= 64-byte block size) */
    uint8_t ipad[64];
    uint8_t opad[64];
    for (size_t i = 0; i < 64u; i++) {
        uint8_t kb = (i < 32u) ? prk[i] : 0u;
        ipad[i] = (uint8_t)(kb ^ 0x36u);
        opad[i] = (uint8_t)(kb ^ 0x5Cu);
    }

    /* Expand: T(i) = HMAC-SHA256(PRK, T(i-1) || info || i) for i = 1..255 */
    size_t max_len = 255u * 32u;
    size_t out_limit = (okm_len > max_len) ? max_len : okm_len;
    if (okm_len > max_len) {
        memset(okm + max_len, 0, okm_len - max_len);
    }

    uint8_t t_prev[32];
    uint8_t t_cur[32];
    uint8_t inner[32];
    fir_2fa_sha256_ctx ctx;
    size_t written = 0u;

    for (unsigned ctr = 1u; ctr <= 255u && written < out_limit; ctr++) {
        uint8_t cbyte = (uint8_t)ctr;

        fir_2fa_sha256_init(&ctx);
        fir_2fa_sha256_update(&ctx, ipad, 64u);
        if (ctr > 1u) {
            fir_2fa_sha256_update(&ctx, t_prev, 32u);
        }
        if (info && info_len > 0u) {
            fir_2fa_sha256_update(&ctx, info, info_len);
        }
        fir_2fa_sha256_update(&ctx, &cbyte, 1u);
        fir_2fa_sha256_final(&ctx, inner);

        fir_2fa_sha256_init(&ctx);
        fir_2fa_sha256_update(&ctx, opad, 64u);
        fir_2fa_sha256_update(&ctx, inner, 32u);
        fir_2fa_sha256_final(&ctx, t_cur);

        size_t take = out_limit - written;
        if (take > 32u) take = 32u;
        memcpy(okm + written, t_cur, take);
        written += take;
        memcpy(t_prev, t_cur, 32u);
    }

    fir_2fa_memzero(prk, sizeof(prk));
    fir_2fa_memzero(ipad, sizeof(ipad));
    fir_2fa_memzero(opad, sizeof(opad));
    fir_2fa_memzero(t_prev, sizeof(t_prev));
    fir_2fa_memzero(t_cur, sizeof(t_cur));
    fir_2fa_memzero(inner, sizeof(inner));
}

static void fir_aead_derive_subkeys(const uint8_t key[32], const uint8_t nonce[12],
                                    uint8_t enc_key[32], uint8_t mac_key[32]) {
    uint8_t enc_label[20];
    uint8_t mac_label[20];
    fir_var_aead_labels(enc_label, mac_label);
    uint8_t msg[32];

    memcpy(msg, enc_label, 20u);
    memcpy(msg + 20u, nonce, 12u);
    fir_2fa_hmac_sha256(key, 32u, msg, 32u, enc_key);

    memcpy(msg, mac_label, 20u);
    memcpy(msg + 20u, nonce, 12u);
    fir_2fa_hmac_sha256(key, 32u, msg, 32u, mac_key);

    fir_2fa_memzero(msg, sizeof(msg));
}

static void fir_aead_compute_tag(const uint8_t mac_key[32], const uint8_t nonce[12],
                                 const uint8_t *aad, size_t aad_len,
                                 const uint8_t *ct, size_t ct_len,
                                 uint8_t tag_out[32]) {
    uint8_t ipad[64];
    uint8_t opad[64];
    uint8_t inner[32];
    uint8_t len_le[8];
    fir_2fa_sha256_ctx ctx;

    for (size_t i = 0; i < 64u; i++) {
        uint8_t kb = (i < 32u) ? mac_key[i] : 0u;
        ipad[i] = (uint8_t)(kb ^ 0x36u);
        opad[i] = (uint8_t)(kb ^ 0x5Cu);
    }

    fir_2fa_sha256_init(&ctx);
    fir_2fa_sha256_update(&ctx, ipad, 64u);
    fir_2fa_sha256_update(&ctx, nonce, 12u);
    fir_x25519_store_le64(len_le, (uint64_t)aad_len);
    fir_2fa_sha256_update(&ctx, len_le, 8u);
    if (aad_len > 0u) {
        fir_2fa_sha256_update(&ctx, aad, aad_len);
    }
    fir_x25519_store_le64(len_le, (uint64_t)ct_len);
    fir_2fa_sha256_update(&ctx, len_le, 8u);
    if (ct_len > 0u) {
        fir_2fa_sha256_update(&ctx, ct, ct_len);
    }
    fir_2fa_sha256_final(&ctx, inner);

    fir_2fa_sha256_init(&ctx);
    fir_2fa_sha256_update(&ctx, opad, 64u);
    fir_2fa_sha256_update(&ctx, inner, 32u);
    fir_2fa_sha256_final(&ctx, tag_out);

    fir_2fa_memzero(ipad, sizeof(ipad));
    fir_2fa_memzero(opad, sizeof(opad));
    fir_2fa_memzero(inner, sizeof(inner));
    fir_2fa_memzero(len_le, sizeof(len_le));
}

static void fir_aead_xor_stream(const uint8_t enc_key[32],
                                const uint8_t *in, uint8_t *out, size_t len) {
    uint8_t ks_block[32];
    uint8_t ctr_be[4];
    uint32_t ctr = 0u;
    size_t off = 0u;

    while (off < len) {
        fir_2fa_store_be32(ctr_be, ctr);
        fir_2fa_hmac_sha256(enc_key, 32u, ctr_be, 4u, ks_block);
        size_t chunk = len - off;
        if (chunk > 32u) chunk = 32u;
        for (size_t i = 0; i < chunk; i++) {
            out[off + i] = (uint8_t)(in[off + i] ^ ks_block[i]);
        }
        off += chunk;
        ctr++;
    }

    fir_2fa_memzero(ks_block, sizeof(ks_block));
    fir_2fa_memzero(ctr_be, sizeof(ctr_be));
}

FIR_X25519_MAYBE_UNUSED
static int fir_aead_seal(const uint8_t key[32], const uint8_t nonce[12],
                         const uint8_t *aad, size_t aad_len,
                         const uint8_t *pt, size_t pt_len,
                         uint8_t *ct_out, uint8_t tag_out[32]) {
    if (!key || !nonce || !tag_out) return -1;
    if (aad_len > 0u && !aad) return -1;
    if (pt_len > 0u && (!pt || !ct_out)) return -1;
    if ((uint64_t)pt_len > (uint64_t)0xFFFFFFFFu * 32ULL) return -1;

    uint8_t enc_key[32];
    uint8_t mac_key[32];
    fir_aead_derive_subkeys(key, nonce, enc_key, mac_key);

    if (pt_len > 0u) {
        fir_aead_xor_stream(enc_key, pt, ct_out, pt_len);
    }
    fir_aead_compute_tag(mac_key, nonce, aad, aad_len, ct_out, pt_len, tag_out);

    fir_2fa_memzero(enc_key, sizeof(enc_key));
    fir_2fa_memzero(mac_key, sizeof(mac_key));
    return 0;
}

FIR_X25519_MAYBE_UNUSED
static int fir_aead_open(const uint8_t key[32], const uint8_t nonce[12],
                         const uint8_t *aad, size_t aad_len,
                         const uint8_t *ct, size_t ct_len,
                         const uint8_t tag[32], uint8_t *pt_out) {
    if (!key || !nonce || !tag) return -1;
    if (aad_len > 0u && !aad) return -1;
    if (ct_len > 0u && (!ct || !pt_out)) return -1;
    if ((uint64_t)ct_len > (uint64_t)0xFFFFFFFFu * 32ULL) return -1;

    uint8_t enc_key[32];
    uint8_t mac_key[32];
    uint8_t calc_tag[32];
    fir_aead_derive_subkeys(key, nonce, enc_key, mac_key);
    fir_aead_compute_tag(mac_key, nonce, aad, aad_len, ct, ct_len, calc_tag);

    int ok = fir_2fa_ct_eq(calc_tag, tag, 32u);
    fir_2fa_memzero(calc_tag, sizeof(calc_tag));

    if (!ok) {
        if (pt_out && ct_len > 0u) {
            fir_2fa_memzero(pt_out, ct_len);
        }
        fir_2fa_memzero(enc_key, sizeof(enc_key));
        fir_2fa_memzero(mac_key, sizeof(mac_key));
        return -1;
    }

    if (ct_len > 0u) {
        fir_aead_xor_stream(enc_key, ct, pt_out, ct_len);
    }

    fir_2fa_memzero(enc_key, sizeof(enc_key));
    fir_2fa_memzero(mac_key, sizeof(mac_key));
    return 0;
}

/* =========================================================================
 * 2B. Standalone Runner C11 Crypto Emitter (fir_emit_x25519_aead_c)
 * ========================================================================= */

FIR_X25519_MAYBE_UNUSED
static int fir_emit_x25519_aead_c(FILE *fp) {
    if (!fp) return -1;

    static const char *const chunks[] = {
        "/* Auto-emitted standalone C11 SHA-256 + HMAC + HKDF + X25519 + AEAD */\n"
        "#ifndef FIR_FX_CRYPTO_INCLUDED\n"
        "#define FIR_FX_CRYPTO_INCLUDED\n"
        "#include <errno.h>\n"
        "#include <fcntl.h>\n"
        "#include <stddef.h>\n"
        "#include <stdint.h>\n"
        "#include <string.h>\n"
        "#include <unistd.h>\n"
        "#ifndef O_CLOEXEC\n"
        "#define O_CLOEXEC 0\n"
        "#endif\n"
        "#if defined(__GNUC__) || defined(__clang__)\n"
        "#define _FX_UNUSED __attribute__((unused))\n"
        "#else\n"
        "#define _FX_UNUSED\n"
        "#endif\n"
        "\n"
        "_FX_UNUSED static void _fx_memzero(void *ptr, size_t len) {\n"
        "    volatile uint8_t *p = (volatile uint8_t *)ptr;\n"
        "    while (len--) *p++ = 0;\n"
        "}\n"
        "\n"
        "_FX_UNUSED static int _fx_ct_eq(const uint8_t *a, const uint8_t *b, size_t len) {\n"
        "    volatile uint8_t diff = 0;\n"
        "    for (size_t i = 0; i < len; i++) diff |= (uint8_t)(a[i] ^ b[i]);\n"
        "    return diff == 0;\n"
        "}\n"
        "\n"
        "_FX_UNUSED static int _fx_urandom(uint8_t *buf, size_t len) {\n"
        "    if (len == 0u) return 0;\n"
        "    if (!buf) return -1;\n"
        "    int fd = open(\"/dev/urandom\", O_RDONLY | O_CLOEXEC);\n"
        "    if (fd < 0) return -1;\n"
        "    size_t got = 0u;\n"
        "    while (got < len) {\n"
        "        ssize_t n = read(fd, buf + got, len - got);\n"
        "        if (n < 0) {\n"
        "            if (errno == EINTR) continue;\n"
        "            close(fd);\n"
        "            return -1;\n"
        "        }\n"
        "        if (n == 0) { close(fd); return -1; }\n"
        "        got += (size_t)n;\n"
        "    }\n"
        "    close(fd);\n"
        "    return 0;\n"
        "}\n"
        "\n",

        "static uint32_t _fx_rotr32(uint32_t x, unsigned n) { return (x >> n) | (x << (32u - n)); }\n"
        "static uint32_t _fx_ld_be32(const uint8_t *p) {\n"
        "    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |\n"
        "           ((uint32_t)p[2] << 8)  | ((uint32_t)p[3]);\n"
        "}\n"
        "static void _fx_st_be32(uint8_t *p, uint32_t v) {\n"
        "    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);\n"
        "    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)(v);\n"
        "}\n"
        "static void _fx_st_be64(uint8_t *p, uint64_t v) {\n"
        "    for (unsigned i = 0; i < 8u; i++) p[i] = (uint8_t)(v >> (56u - i * 8u));\n"
        "}\n"
        "static void _fx_st_le64(uint8_t *p, uint64_t v) {\n"
        "    for (unsigned i = 0; i < 8u; i++) p[i] = (uint8_t)((v >> (i * 8u)) & 0xFFu);\n"
        "}\n"
        "\n"
        "typedef struct { uint32_t st[8]; uint64_t total; uint8_t buf[64]; size_t blen; } _fx_sha256_ctx;\n"
        "static const uint32_t _fx_sha256_k[64] = {\n"
        "    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,\n"
        "    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,\n"
        "    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,\n"
        "    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,\n"
        "    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,\n"
        "    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,\n"
        "    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,\n"
        "    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u\n"
        "};\n"
        "static void _fx_sha256_blk(uint32_t s[8], const uint8_t b[64]) {\n"
        "    uint32_t w[64];\n"
        "    for (int i = 0; i < 16; i++) w[i] = _fx_ld_be32(b + (size_t)i * 4u);\n"
        "    for (int i = 16; i < 64; i++) {\n"
        "        uint32_t s0 = _fx_rotr32(w[i-15], 7u) ^ _fx_rotr32(w[i-15], 18u) ^ (w[i-15] >> 3);\n"
        "        uint32_t s1 = _fx_rotr32(w[i-2], 17u) ^ _fx_rotr32(w[i-2], 19u) ^ (w[i-2] >> 10);\n"
        "        w[i] = w[i-16] + s0 + w[i-7] + s1;\n"
        "    }\n"
        "    uint32_t a=s[0],bv=s[1],c=s[2],d=s[3],e=s[4],f=s[5],g=s[6],h=s[7];\n"
        "    for (int i = 0; i < 64; i++) {\n"
        "        uint32_t S1 = _fx_rotr32(e,6u) ^ _fx_rotr32(e,11u) ^ _fx_rotr32(e,25u);\n"
        "        uint32_t ch = (e & f) ^ ((~e) & g);\n"
        "        uint32_t t1 = h + S1 + ch + _fx_sha256_k[i] + w[i];\n"
        "        uint32_t S0 = _fx_rotr32(a,2u) ^ _fx_rotr32(a,13u) ^ _fx_rotr32(a,22u);\n"
        "        uint32_t mj = (a & bv) ^ (a & c) ^ (bv & c);\n"
        "        uint32_t t2 = S0 + mj;\n"
        "        h=g; g=f; f=e; e=d+t1; d=c; c=bv; bv=a; a=t1+t2;\n"
        "    }\n"
        "    s[0]+=a; s[1]+=bv; s[2]+=c; s[3]+=d; s[4]+=e; s[5]+=f; s[6]+=g; s[7]+=h;\n"
        "    _fx_memzero(w, sizeof(w));\n"
        "}\n"
        "_FX_UNUSED static void _fx_sha256_init(_fx_sha256_ctx *c) {\n"
        "    c->st[0]=0x6a09e667u; c->st[1]=0xbb67ae85u; c->st[2]=0x3c6ef372u; c->st[3]=0xa54ff53au;\n"
        "    c->st[4]=0x510e527fu; c->st[5]=0x9b05688cu; c->st[6]=0x1f83d9abu; c->st[7]=0x5be0cd19u;\n"
        "    c->total = 0u; c->blen = 0u;\n"
        "}\n"
        "_FX_UNUSED static void _fx_sha256_update(_fx_sha256_ctx *c, const uint8_t *d, size_t n) {\n"
        "    c->total += (uint64_t)n;\n"
        "    size_t off = 0u;\n"
        "    if (c->blen > 0u) {\n"
        "        size_t take = 64u - c->blen;\n"
        "        if (take > n) take = n;\n"
        "        memcpy(c->buf + c->blen, d, take);\n"
        "        c->blen += take; off += take;\n"
        "        if (c->blen == 64u) { _fx_sha256_blk(c->st, c->buf); c->blen = 0u; }\n"
        "    }\n"
        "    while (off + 64u <= n) { _fx_sha256_blk(c->st, d + off); off += 64u; }\n"
        "    if (off < n) { c->blen = n - off; memcpy(c->buf, d + off, c->blen); }\n"
        "}\n"
        "_FX_UNUSED static void _fx_sha256_final(_fx_sha256_ctx *c, uint8_t out[32]) {\n"
        "    uint64_t bits = c->total * 8u;\n"
        "    c->buf[c->blen++] = 0x80u;\n"
        "    if (c->blen > 56u) {\n"
        "        memset(c->buf + c->blen, 0, 64u - c->blen);\n"
        "        _fx_sha256_blk(c->st, c->buf);\n"
        "        c->blen = 0u;\n"
        "    }\n"
        "    memset(c->buf + c->blen, 0, 56u - c->blen);\n"
        "    _fx_st_be64(c->buf + 56u, bits);\n"
        "    _fx_sha256_blk(c->st, c->buf);\n"
        "    for (int i = 0; i < 8; i++) _fx_st_be32(out + (size_t)i * 4u, c->st[i]);\n"
        "    _fx_memzero(c, sizeof(*c));\n"
        "}\n"
        "_FX_UNUSED static void _fx_sha256(const uint8_t *d, size_t n, uint8_t out[32]) {\n"
        "    _fx_sha256_ctx c;\n"
        "    _fx_sha256_init(&c);\n"
        "    if (n > 0u) _fx_sha256_update(&c, d, n);\n"
        "    _fx_sha256_final(&c, out);\n"
        "}\n"
        "\n",

        "_FX_UNUSED static void _fx_hmac_sha256(const uint8_t *key, size_t klen,\n"
        "                                       const uint8_t *msg, size_t mlen,\n"
        "                                       uint8_t out[32]) {\n"
        "    uint8_t kb[64], ipad[64], opad[64], inner[32];\n"
        "    _fx_sha256_ctx c;\n"
        "    memset(kb, 0, sizeof(kb));\n"
        "    if (klen > 64u) { _fx_sha256(key, klen, kb); }\n"
        "    else if (klen > 0u) { memcpy(kb, key, klen); }\n"
        "    for (size_t i = 0; i < 64u; i++) {\n"
        "        ipad[i] = (uint8_t)(kb[i] ^ 0x36u);\n"
        "        opad[i] = (uint8_t)(kb[i] ^ 0x5Cu);\n"
        "    }\n"
        "    _fx_sha256_init(&c);\n"
        "    _fx_sha256_update(&c, ipad, 64u);\n"
        "    if (mlen > 0u) _fx_sha256_update(&c, msg, mlen);\n"
        "    _fx_sha256_final(&c, inner);\n"
        "    _fx_sha256_init(&c);\n"
        "    _fx_sha256_update(&c, opad, 64u);\n"
        "    _fx_sha256_update(&c, inner, 32u);\n"
        "    _fx_sha256_final(&c, out);\n"
        "    _fx_memzero(kb, sizeof(kb)); _fx_memzero(ipad, sizeof(ipad));\n"
        "    _fx_memzero(opad, sizeof(opad)); _fx_memzero(inner, sizeof(inner));\n"
        "}\n"
        "\n"
        "_FX_UNUSED static void _fx_hkdf(const uint8_t *ikm, size_t ikm_len,\n"
        "                                const uint8_t *salt, size_t salt_len,\n"
        "                                const uint8_t *info, size_t info_len,\n"
        "                                uint8_t *okm, size_t okm_len) {\n"
        "    if (!okm || okm_len == 0u) return;\n"
        "    uint8_t zsalt[32]; memset(zsalt, 0, sizeof(zsalt));\n"
        "    const uint8_t *es = (salt && salt_len > 0u) ? salt : zsalt;\n"
        "    size_t esl = (salt && salt_len > 0u) ? salt_len : 32u;\n"
        "    uint8_t prk[32], ipad[64], opad[64], tp[32], tc[32], inner[32];\n"
        "    _fx_hmac_sha256(es, esl, ikm, ikm_len, prk);\n"
        "    for (size_t i = 0; i < 64u; i++) {\n"
        "        uint8_t b = (i < 32u) ? prk[i] : 0u;\n"
        "        ipad[i] = (uint8_t)(b ^ 0x36u);\n"
        "        opad[i] = (uint8_t)(b ^ 0x5Cu);\n"
        "    }\n"
        "    size_t maxl = 255u * 32u, lim = (okm_len > maxl) ? maxl : okm_len;\n"
        "    if (okm_len > maxl) memset(okm + maxl, 0, okm_len - maxl);\n"
        "    _fx_sha256_ctx c;\n"
        "    size_t w = 0u;\n"
        "    for (unsigned ctr = 1u; ctr <= 255u && w < lim; ctr++) {\n"
        "        uint8_t cb = (uint8_t)ctr;\n"
        "        _fx_sha256_init(&c); _fx_sha256_update(&c, ipad, 64u);\n"
        "        if (ctr > 1u) _fx_sha256_update(&c, tp, 32u);\n"
        "        if (info && info_len > 0u) _fx_sha256_update(&c, info, info_len);\n"
        "        _fx_sha256_update(&c, &cb, 1u); _fx_sha256_final(&c, inner);\n"
        "        _fx_sha256_init(&c); _fx_sha256_update(&c, opad, 64u);\n"
        "        _fx_sha256_update(&c, inner, 32u); _fx_sha256_final(&c, tc);\n"
        "        size_t take = lim - w; if (take > 32u) take = 32u;\n"
        "        memcpy(okm + w, tc, take); w += take; memcpy(tp, tc, 32u);\n"
        "    }\n"
        "    _fx_memzero(prk, sizeof(prk)); _fx_memzero(ipad, sizeof(ipad));\n"
        "    _fx_memzero(opad, sizeof(opad)); _fx_memzero(tp, sizeof(tp));\n"
        "    _fx_memzero(tc, sizeof(tc)); _fx_memzero(inner, sizeof(inner));\n"
        "}\n"
        "\n",

        "typedef int64_t _fx_gf[16];\n"
        "static inline int64_t _fx_asr16(int64_t x) {\n"
        "    uint64_t ux = (uint64_t)x, s = (uint64_t)0 - (ux >> 63);\n"
        "    return (int64_t)((ux >> 16) | (s << 48));\n"
        "}\n"
        "static void _fx_car(_fx_gf o) {\n"
        "    for (int i = 0; i < 16; i++) {\n"
        "        o[i] += 65536LL;\n"
        "        int64_t c = _fx_asr16(o[i]), carry = c - 1;\n"
        "        if (i < 15) o[i + 1] += carry; else o[0] += 38 * carry;\n"
        "        o[i] -= (int64_t)((uint64_t)c << 16);\n"
        "    }\n"
        "}\n"
        "static void _fx_sel(_fx_gf p, _fx_gf q, int b) {\n"
        "    volatile uint64_t vc = (uint64_t)0 - (uint64_t)(b & 1);\n"
        "    uint64_t c = vc;\n"
        "    for (int i = 0; i < 16; i++) {\n"
        "        uint64_t up = (uint64_t)p[i], uq = (uint64_t)q[i], t = c & (up ^ uq);\n"
        "        p[i] = (int64_t)(up ^ t); q[i] = (int64_t)(uq ^ t);\n"
        "    }\n"
        "}\n"
        "static void _fx_pack(uint8_t o[32], const _fx_gf n) {\n"
        "    _fx_gf m, t;\n"
        "    for (int i = 0; i < 16; i++) t[i] = n[i];\n"
        "    _fx_car(t); _fx_car(t); _fx_car(t);\n"
        "    for (int j = 0; j < 2; j++) {\n"
        "        m[0] = t[0] - 0xffed;\n"
        "        for (int i = 1; i < 15; i++) {\n"
        "            m[i] = t[i] - 0xffff - (int64_t)(((uint64_t)m[i - 1] >> 16) & 1ULL);\n"
        "            m[i - 1] &= 0xffff;\n"
        "        }\n"
        "        m[15] = t[15] - 0x7fff - (int64_t)(((uint64_t)m[14] >> 16) & 1ULL);\n"
        "        int b = (int)(((uint64_t)m[15] >> 16) & 1ULL);\n"
        "        m[14] &= 0xffff;\n"
        "        _fx_sel(t, m, 1 - b);\n"
        "    }\n"
        "    for (int i = 0; i < 16; i++) {\n"
        "        o[2 * i]     = (uint8_t)((uint64_t)t[i] & 0xffu);\n"
        "        o[2 * i + 1] = (uint8_t)(((uint64_t)t[i] >> 8) & 0xffu);\n"
        "    }\n"
        "    _fx_memzero(m, sizeof(m)); _fx_memzero(t, sizeof(t));\n"
        "}\n"
        "static void _fx_unpack(_fx_gf o, const uint8_t n[32]) {\n"
        "    for (int i = 0; i < 16; i++) o[i] = (int64_t)n[2 * i] + ((int64_t)n[2 * i + 1] << 8);\n"
        "    o[15] &= 0x7fff;\n"
        "}\n"
        "static void _fx_A(_fx_gf o, const _fx_gf a, const _fx_gf b) { for (int i=0;i<16;i++) o[i]=a[i]+b[i]; }\n"
        "static void _fx_Z(_fx_gf o, const _fx_gf a, const _fx_gf b) { for (int i=0;i<16;i++) o[i]=a[i]-b[i]; }\n"
        "static void _fx_M(_fx_gf o, const _fx_gf a, const _fx_gf b) {\n"
        "    int64_t t[31]; for (int i=0;i<31;i++) t[i]=0;\n"
        "    for (int i=0;i<16;i++) for (int j=0;j<16;j++) t[i+j] += a[i] * b[j];\n"
        "    for (int i=0;i<15;i++) t[i] += 38 * t[i+16];\n"
        "    for (int i=0;i<16;i++) o[i] = t[i];\n"
        "    _fx_car(o); _fx_car(o);\n"
        "}\n"
        "static void _fx_S(_fx_gf o, const _fx_gf a) { _fx_M(o, a, a); }\n"
        "static void _fx_inv(_fx_gf o, const _fx_gf inp) {\n"
        "    _fx_gf c; for (int a=0;a<16;a++) c[a]=inp[a];\n"
        "    for (int a=253;a>=0;a--) { _fx_S(c,c); if (a!=2 && a!=4) _fx_M(c,c,inp); }\n"
        "    for (int a=0;a<16;a++) o[a]=c[a];\n"
        "    _fx_memzero(c, sizeof(c));\n"
        "}\n"
        "_FX_UNUSED static void _fx_x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]) {\n"
        "    static const _fx_gf c121665 = { 0xDB41, 1, 0,0,0,0,0,0,0,0,0,0,0,0,0,0 };\n"
        "    uint8_t z[32]; _fx_gf x, a, b, c, d, e, f;\n"
        "    memcpy(z, scalar, 32); z[0] &= 248u; z[31] = (uint8_t)((z[31] & 127u) | 64u);\n"
        "    _fx_unpack(x, point);\n"
        "    for (int i=0;i<16;i++) { b[i]=x[i]; d[i]=a[i]=c[i]=0; }\n"
        "    a[0] = d[0] = 1;\n"
        "    for (int i = 254; i >= 0; --i) {\n"
        "        int r = (int)((z[i >> 3] >> (i & 7)) & 1u);\n"
        "        _fx_sel(a,b,r); _fx_sel(c,d,r);\n"
        "        _fx_A(e,a,c); _fx_Z(a,a,c); _fx_A(c,b,d); _fx_Z(b,b,d);\n"
        "        _fx_S(d,e); _fx_S(f,a); _fx_M(a,c,a); _fx_M(c,b,e);\n"
        "        _fx_A(e,a,c); _fx_Z(a,a,c); _fx_S(b,a); _fx_Z(c,d,f);\n"
        "        _fx_M(a,c,c121665); _fx_A(a,a,d); _fx_M(c,c,a);\n"
        "        _fx_M(a,d,f); _fx_M(d,b,x); _fx_S(b,e);\n"
        "        _fx_sel(a,b,r); _fx_sel(c,d,r);\n"
        "    }\n"
        "    _fx_inv(c,c); _fx_M(a,a,c); _fx_pack(out,a);\n"
        "    _fx_memzero(z,sizeof(z)); _fx_memzero(x,sizeof(x)); _fx_memzero(a,sizeof(a));\n"
        "    _fx_memzero(b,sizeof(b)); _fx_memzero(c,sizeof(c)); _fx_memzero(d,sizeof(d));\n"
        "    _fx_memzero(e,sizeof(e)); _fx_memzero(f,sizeof(f));\n"
        "}\n"
        "_FX_UNUSED static void _fx_x25519_public(uint8_t pub[32], const uint8_t priv[32]) {\n"
        "    static const uint8_t bp[32] = { 9 };\n"
        "    _fx_x25519(pub, priv, bp);\n"
        "}\n"
        "_FX_UNUSED static int _fx_x25519_is_zero(const uint8_t buf[32]) {\n"
        "    uint32_t acc = 0;\n"
        "    for (size_t i = 0; i < 32u; i++) acc |= (uint32_t)buf[i];\n"
        "    return (int)((acc - 1u) >> 31);\n"
        "}\n"
        "\n",

        "__FIR_VAR_AEAD_SUBKEYS__"
        "static void _fx_aead_tag(const uint8_t mk[32], const uint8_t nonce[12],\n"
        "                         const uint8_t *aad, size_t aad_len,\n"
        "                         const uint8_t *ct, size_t ct_len, uint8_t tag[32]) {\n"
        "    uint8_t ipad[64], opad[64], inner[32], lle[8];\n"
        "    _fx_sha256_ctx c;\n"
        "    for (size_t i = 0; i < 64u; i++) {\n"
        "        uint8_t b = (i < 32u) ? mk[i] : 0u;\n"
        "        ipad[i] = (uint8_t)(b ^ 0x36u);\n"
        "        opad[i] = (uint8_t)(b ^ 0x5Cu);\n"
        "    }\n"
        "    _fx_sha256_init(&c); _fx_sha256_update(&c, ipad, 64u);\n"
        "    _fx_sha256_update(&c, nonce, 12u);\n"
        "    _fx_st_le64(lle, (uint64_t)aad_len); _fx_sha256_update(&c, lle, 8u);\n"
        "    if (aad_len > 0u) _fx_sha256_update(&c, aad, aad_len);\n"
        "    _fx_st_le64(lle, (uint64_t)ct_len); _fx_sha256_update(&c, lle, 8u);\n"
        "    if (ct_len > 0u) _fx_sha256_update(&c, ct, ct_len);\n"
        "    _fx_sha256_final(&c, inner);\n"
        "    _fx_sha256_init(&c); _fx_sha256_update(&c, opad, 64u);\n"
        "    _fx_sha256_update(&c, inner, 32u); _fx_sha256_final(&c, tag);\n"
        "    _fx_memzero(ipad, sizeof(ipad)); _fx_memzero(opad, sizeof(opad));\n"
        "    _fx_memzero(inner, sizeof(inner)); _fx_memzero(lle, sizeof(lle));\n"
        "}\n"
        "static void _fx_aead_xor(const uint8_t ek[32], const uint8_t *in, uint8_t *out, size_t len) {\n"
        "    uint8_t ks[32], cbe[4]; uint32_t ctr = 0u; size_t off = 0u;\n"
        "    while (off < len) {\n"
        "        _fx_st_be32(cbe, ctr);\n"
        "        _fx_hmac_sha256(ek, 32u, cbe, 4u, ks);\n"
        "        size_t chunk = len - off; if (chunk > 32u) chunk = 32u;\n"
        "        for (size_t i = 0; i < chunk; i++) out[off + i] = (uint8_t)(in[off + i] ^ ks[i]);\n"
        "        off += chunk; ctr++;\n"
        "    }\n"
        "    _fx_memzero(ks, sizeof(ks)); _fx_memzero(cbe, sizeof(cbe));\n"
        "}\n"
        "_FX_UNUSED static int _fx_aead_seal(const uint8_t key[32], const uint8_t nonce[12],\n"
        "                                    const uint8_t *aad, size_t aad_len,\n"
        "                                    const uint8_t *pt, size_t pt_len,\n"
        "                                    uint8_t *ct_out, uint8_t tag_out[32]) {\n"
        "    if (!key || !nonce || !tag_out) return -1;\n"
        "    if (aad_len > 0u && !aad) return -1;\n"
        "    if (pt_len > 0u && (!pt || !ct_out)) return -1;\n"
        "    if ((uint64_t)pt_len > (uint64_t)0xFFFFFFFFu * 32ULL) return -1;\n"
        "    uint8_t ek[32], mk[32];\n"
        "    _fx_aead_subkeys(key, nonce, ek, mk);\n"
        "    if (pt_len > 0u) _fx_aead_xor(ek, pt, ct_out, pt_len);\n"
        "    _fx_aead_tag(mk, nonce, aad, aad_len, ct_out, pt_len, tag_out);\n"
        "    _fx_memzero(ek, sizeof(ek)); _fx_memzero(mk, sizeof(mk));\n"
        "    return 0;\n"
        "}\n"
        "_FX_UNUSED static int _fx_aead_open(const uint8_t key[32], const uint8_t nonce[12],\n"
        "                                    const uint8_t *aad, size_t aad_len,\n"
        "                                    const uint8_t *ct, size_t ct_len,\n"
        "                                    const uint8_t tag[32], uint8_t *pt_out) {\n"
        "    if (!key || !nonce || !tag) return -1;\n"
        "    if (aad_len > 0u && !aad) return -1;\n"
        "    if (ct_len > 0u && (!ct || !pt_out)) return -1;\n"
        "    if ((uint64_t)ct_len > (uint64_t)0xFFFFFFFFu * 32ULL) return -1;\n"
        "    uint8_t ek[32], mk[32], calc[32];\n"
        "    _fx_aead_subkeys(key, nonce, ek, mk);\n"
        "    _fx_aead_tag(mk, nonce, aad, aad_len, ct, ct_len, calc);\n"
        "    int ok = _fx_ct_eq(calc, tag, 32u);\n"
        "    _fx_memzero(calc, sizeof(calc));\n"
        "    if (!ok) {\n"
        "        if (pt_out && ct_len > 0u) _fx_memzero(pt_out, ct_len);\n"
        "        _fx_memzero(ek, sizeof(ek)); _fx_memzero(mk, sizeof(mk));\n"
        "        return -1;\n"
        "    }\n"
        "    if (ct_len > 0u) _fx_aead_xor(ek, ct, pt_out, ct_len);\n"
        "    _fx_memzero(ek, sizeof(ek)); _fx_memzero(mk, sizeof(mk));\n"
        "    return 0;\n"
        "}\n"
        "#endif /* FIR_FX_CRYPTO_INCLUDED */\n"
    };

    for (size_t i = 0; i < sizeof(chunks) / sizeof(chunks[0]); i++) {
        const char *mk = strstr(chunks[i], "__FIR_VAR_AEAD_SUBKEYS__");
        if (!mk) {
            if (fputs(chunks[i], fp) == EOF) return -1;
        } else {
            size_t pre = (size_t)(mk - chunks[i]);
            if (pre > 0u && fwrite(chunks[i], 1u, pre, fp) != pre) return -1;
            uint8_t el[20], ml[20];
            fir_var_aead_labels(el, ml);
            fprintf(fp,
                "static void _fx_aead_subkeys(const uint8_t key[32], const uint8_t nonce[12],\n"
                "                             uint8_t ek[32], uint8_t mk[32]) {\n"
                "    static const uint8_t el[20] = \"%s\";\n"
                "    static const uint8_t ml[20] = \"%s\";\n"
                "    uint8_t msg[32];\n"
                "    memcpy(msg, el, 20u); memcpy(msg + 20u, nonce, 12u);\n"
                "    _fx_hmac_sha256(key, 32u, msg, 32u, ek);\n"
                "    memcpy(msg, ml, 20u); memcpy(msg + 20u, nonce, 12u);\n"
                "    _fx_hmac_sha256(key, 32u, msg, 32u, mk);\n"
                "    _fx_memzero(msg, sizeof(msg));\n"
                "}\n",
                (const char *)el, (const char *)ml);
            const char *tail = mk + strlen("__FIR_VAR_AEAD_SUBKEYS__");
            if (*tail && fputs(tail, fp) == EOF) return -1;
        }
    }
    return ferror(fp) ? -1 : 0;
}

/* =========================================================================
 * 3. Shared Sandboxed Enclave Bytecode Format (.firsrv) & Executor
 * ========================================================================= */

#define FIR_ENCLAVE_MAGIC            "FSRV"
#define FIR_ENCLAVE_VERSION_V1       1u
#define FIR_ENCLAVE_VERSION_V2       2u
#define FIR_ENCLAVE_VERSION          3u
#define FIR_ENCLAVE_MAC_LEN          32u
#define FIR_ENCLAVE_HEADER_SIZE      44u
#define FIR_ENCLAVE_FN_ENTRY_SIZE    20u
#define FIR_ENCLAVE_FLAG_PUBLIC      1u
#define FIR_ENCLAVE_ERR_FORBIDDEN    (-3)
#define FIR_ENCLAVE_MAX_FILE_SIZE    (8u * 1024u * 1024u)
#define FIR_ENCLAVE_MAX_FNS          256u
#define FIR_ENCLAVE_MAX_ARGS         8u
#define FIR_ENCLAVE_MAX_LOCALS       64u
#define FIR_ENCLAVE_STACK_CAP        256
#define FIR_ENCLAVE_LOOP_CAP         64
#define FIR_ENCLAVE_MAX_DEPTH        32u
#define FIR_ENCLAVE_FUEL_LIMIT       1000000u

typedef struct {
    uint32_t fn_id;
    uint16_t nargs;
    uint16_t nlocals;
    uint32_t bc_off;
    uint32_t bc_len;
    uint32_t flags;
} FirEnclaveFn;

typedef struct {
    uint8_t bin_id[32];
    uint32_t fn_count;
    FirEnclaveFn *fns;
    uint8_t *bc;
    size_t bc_total;
} FirEnclaveBundle;

typedef struct {
    FirEnclaveBundle *items;
    size_t count;
    size_t cap;
} FirEnclaveStore;

FIR_X25519_MAYBE_UNUSED
static void fir_enclave_store_init(FirEnclaveStore *st) {
    if (!st) return;
    st->items = NULL;
    st->count = 0u;
    st->cap = 0u;
}

FIR_X25519_MAYBE_UNUSED
static void fir_enclave_store_free(FirEnclaveStore *st) {
    if (!st) return;
    for (size_t i = 0; i < st->count; i++) {
        free(st->items[i].fns);
        free(st->items[i].bc);
    }
    free(st->items);
    st->items = NULL;
    st->count = 0u;
    st->cap = 0u;
}

static int fir_enclave_write_all(int fd, const uint8_t *buf, size_t len) {
    size_t sent = 0u;
    while (sent < len) {
        ssize_t n = write(fd, buf + sent, len - sent);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        sent += (size_t)n;
    }
    return 0;
}

static int fir_enclave_read_all(int fd, uint8_t *buf, size_t len) {
    size_t got = 0u;
    while (got < len) {
        ssize_t n = read(fd, buf + got, len - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        got += (size_t)n;
    }
    return 0;
}

static int fir_enclave_validate_fns(const FirEnclaveFn *fns, uint32_t fn_count, size_t bc_total) {
    if (fn_count > FIR_ENCLAVE_MAX_FNS) return -1;
    if (fn_count > 0u && !fns) return -1;
    for (uint32_t i = 0; i < fn_count; i++) {
        if (fns[i].nargs > FIR_ENCLAVE_MAX_ARGS) return -1;
        if (fns[i].nlocals > FIR_ENCLAVE_MAX_LOCALS) return -1;
        uint64_t end_off = (uint64_t)fns[i].bc_off + (uint64_t)fns[i].bc_len;
        if (end_off > (uint64_t)bc_total) return -1;
        for (uint32_t j = 0; j < i; j++) {
            if (fns[j].fn_id == fns[i].fn_id) return -1;
        }
    }
    return 0;
}

static const char FIR_ENCLAVE_V3_DOMAIN[] = "JUDECCA-FIRSRV-V3"; /* 18 bytes incl. NUL */
_Static_assert(sizeof(FIR_ENCLAVE_V3_DOMAIN) == 18u, "FIRSRV v3 domain must be 18 bytes");

static int fir_enclave_v3_compute_mac(
    const uint8_t key[32],
    const uint8_t *payload,
    size_t payload_len,
    uint8_t out_mac[FIR_ENCLAVE_MAC_LEN]
) {
    if (!key || !out_mac || (payload_len > 0u && !payload)) return -1;
    if (payload_len > FIR_ENCLAVE_MAX_FILE_SIZE) return -1;

    size_t total = sizeof(FIR_ENCLAVE_V3_DOMAIN) + payload_len;
    uint8_t *buf = (uint8_t *)malloc(total);
    if (!buf) return -1;

    memcpy(buf, FIR_ENCLAVE_V3_DOMAIN, sizeof(FIR_ENCLAVE_V3_DOMAIN));
    if (payload_len > 0u) {
        memcpy(buf + sizeof(FIR_ENCLAVE_V3_DOMAIN), payload, payload_len);
    }
    fir_2fa_hmac_sha256(key, 32u, buf, total, out_mac);
    fir_2fa_memzero(buf, total);
    free(buf);
    return 0;
}

FIR_X25519_MAYBE_UNUSED
static int fir_enclave_write_file(
    const char *path,
    const uint8_t bin_id[32],
    const FirEnclaveFn *fns,
    uint32_t fn_count,
    const uint8_t *bc,
    size_t bc_total,
    const uint8_t *sign_key /* 32 bytes -> signed v3; NULL -> unsigned v2 */
) {
    if (!path || !path[0] || !bin_id) return -1;
    if (bc_total > 0u && !bc) return -1;
    if (fir_enclave_validate_fns(fns, fn_count, bc_total) != 0) return -1;

    size_t table_len = (size_t)fn_count * FIR_ENCLAVE_FN_ENTRY_SIZE;
    size_t mac_len = (sign_key != NULL) ? FIR_ENCLAVE_MAC_LEN : 0u;
    if (bc_total > FIR_ENCLAVE_MAX_FILE_SIZE) return -1;
    if (FIR_ENCLAVE_HEADER_SIZE + table_len + mac_len > FIR_ENCLAVE_MAX_FILE_SIZE - bc_total) {
        return -1;
    }

    size_t payload_len = FIR_ENCLAVE_HEADER_SIZE + table_len + bc_total;
    uint8_t *payload = (uint8_t *)malloc(payload_len);
    if (!payload) return -1;

    uint32_t ver = (sign_key != NULL) ? FIR_ENCLAVE_VERSION : FIR_ENCLAVE_VERSION_V2;
    memcpy(payload, FIR_ENCLAVE_MAGIC, 4u);
    fir_x25519_store_le32(payload + 4u, ver);
    memcpy(payload + 8u, bin_id, 32u);
    fir_x25519_store_le32(payload + 40u, fn_count);

    for (uint32_t i = 0; i < fn_count; i++) {
        uint8_t *p = payload + FIR_ENCLAVE_HEADER_SIZE + (size_t)i * FIR_ENCLAVE_FN_ENTRY_SIZE;
        fir_x25519_store_le32(p + 0u,  fns[i].fn_id);
        fir_x25519_store_le16(p + 4u,  fns[i].nargs);
        fir_x25519_store_le16(p + 6u,  fns[i].nlocals);
        fir_x25519_store_le32(p + 8u,  fns[i].bc_off);
        fir_x25519_store_le32(p + 12u, fns[i].bc_len);
        fir_x25519_store_le32(p + 16u, fns[i].flags);
    }
    if (bc_total > 0u) {
        memcpy(payload + FIR_ENCLAVE_HEADER_SIZE + table_len, bc, bc_total);
    }

    uint8_t mac[FIR_ENCLAVE_MAC_LEN];
    memset(mac, 0, sizeof(mac));
    if (sign_key != NULL) {
        if (fir_enclave_v3_compute_mac(sign_key, payload, payload_len, mac) != 0) {
            fir_2fa_memzero(payload, payload_len);
            free(payload);
            fir_2fa_memzero(mac, sizeof(mac));
            return -1;
        }
    }

    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        fir_2fa_memzero(payload, payload_len);
        free(payload);
        fir_2fa_memzero(mac, sizeof(mac));
        return -1;
    }

    int rc = 0;
    if (fchmod(fd, 0600) != 0) rc = -1;
    if (rc == 0 && fir_enclave_write_all(fd, payload, payload_len) != 0) rc = -1;
    if (rc == 0 && sign_key != NULL &&
        fir_enclave_write_all(fd, mac, FIR_ENCLAVE_MAC_LEN) != 0) {
        rc = -1;
    }
    if (close(fd) != 0) rc = -1;

    fir_2fa_memzero(payload, payload_len);
    free(payload);
    fir_2fa_memzero(mac, sizeof(mac));
    return rc;
}

FIR_X25519_MAYBE_UNUSED
static int fir_enclave_load_file(
    FirEnclaveStore *st,
    const char *path,
    const uint8_t *verify_key, /* 32 bytes or NULL */
    int allow_unsigned_v2      /* 0 = fail-closed; 1 = allow unsigned v2 with warning */
) {
    if (!st || !path || !path[0]) return -1;

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;

    struct stat sb;
    if (fstat(fd, &sb) != 0 || !S_ISREG(sb.st_mode)) {
        close(fd);
        return -1;
    }
    if (sb.st_size < (off_t)FIR_ENCLAVE_HEADER_SIZE ||
        (uint64_t)sb.st_size > (uint64_t)FIR_ENCLAVE_MAX_FILE_SIZE) {
        close(fd);
        return -1;
    }

    size_t file_len = (size_t)sb.st_size;
    uint8_t *raw = (uint8_t *)malloc(file_len);
    if (!raw) {
        close(fd);
        return -1;
    }
    if (fir_enclave_read_all(fd, raw, file_len) != 0) {
        fir_2fa_memzero(raw, file_len);
        free(raw);
        close(fd);
        return -1;
    }
    close(fd);

    if (memcmp(raw, FIR_ENCLAVE_MAGIC, 4u) != 0) {
        fir_2fa_memzero(raw, file_len);
        free(raw);
        return -1;
    }

    uint32_t ver = fir_x25519_load_le32(raw + 4u);
    if (ver != FIR_ENCLAVE_VERSION_V2 && ver != FIR_ENCLAVE_VERSION) {
        fprintf(stderr, "enclave error: legacy .firsrv v1 is rejected (rebuild with v1.4.9+)\n");
        fir_2fa_memzero(raw, file_len);
        free(raw);
        return -1;
    }

    size_t payload_len = file_len;
    if (ver == FIR_ENCLAVE_VERSION_V2) {
        if (verify_key != NULL) {
            fprintf(stderr,
                    "enclave error: unsigned .firsrv v2 rejected because a verification key is configured (sign bundle as v3, or omit signing/master key with --allow-unsigned-enclave)\n");
            fir_2fa_memzero(raw, file_len);
            free(raw);
            return -1;
        }
        if (!allow_unsigned_v2) {
            fprintf(stderr,
                    "enclave error: unsigned .firsrv v2 rejected (sign bundle as v3 or pass --allow-unsigned-enclave)\n");
            fir_2fa_memzero(raw, file_len);
            free(raw);
            return -1;
        }
        fprintf(stderr, "[enclave] warning: loading unsigned .firsrv v2 (%s)\n", path);
    } else { /* ver == FIR_ENCLAVE_VERSION (3u) */
        if (verify_key == NULL) {
            fprintf(stderr,
                    "enclave error: signed .firsrv v3 requires a verification key (--enclave-sign-key-hex / FIRL_ENCLAVE_KEY_HEX / --key-hex)\n");
            fir_2fa_memzero(raw, file_len);
            free(raw);
            return -1;
        }
        if (file_len < FIR_ENCLAVE_HEADER_SIZE + FIR_ENCLAVE_MAC_LEN) {
            fprintf(stderr,
                    "enclave error: .firsrv v3 HMAC-SHA256 verification failed (%s)\n", path);
            fir_2fa_memzero(raw, file_len);
            free(raw);
            return -1;
        }
        payload_len = file_len - FIR_ENCLAVE_MAC_LEN;
        uint8_t expected_mac[FIR_ENCLAVE_MAC_LEN];
        if (fir_enclave_v3_compute_mac(verify_key, raw, payload_len, expected_mac) != 0) {
            fir_2fa_memzero(expected_mac, sizeof(expected_mac));
            fir_2fa_memzero(raw, file_len);
            free(raw);
            return -1;
        }
        int mac_ok = fir_2fa_ct_eq(expected_mac, raw + payload_len, FIR_ENCLAVE_MAC_LEN);
        fir_2fa_memzero(expected_mac, sizeof(expected_mac));
        if (!mac_ok) {
            fprintf(stderr,
                    "enclave error: .firsrv v3 HMAC-SHA256 verification failed (%s)\n", path);
            fir_2fa_memzero(raw, file_len);
            free(raw);
            return -1;
        }
    }

    uint32_t fn_count = fir_x25519_load_le32(raw + 40u);
    if (fn_count > FIR_ENCLAVE_MAX_FNS) {
        fir_2fa_memzero(raw, file_len);
        free(raw);
        return -1;
    }
    size_t table_len = (size_t)fn_count * FIR_ENCLAVE_FN_ENTRY_SIZE;
    if (payload_len < FIR_ENCLAVE_HEADER_SIZE + table_len) {
        fir_2fa_memzero(raw, file_len);
        free(raw);
        return -1;
    }

    size_t bc_start = FIR_ENCLAVE_HEADER_SIZE + table_len;
    size_t bc_total = payload_len - bc_start;
    if (FIR_ENCLAVE_HEADER_SIZE + table_len + bc_total != payload_len) {
        fir_2fa_memzero(raw, file_len);
        free(raw);
        return -1;
    }

    FirEnclaveFn *fns = NULL;
    if (fn_count > 0u) {
        fns = (FirEnclaveFn *)calloc(fn_count, sizeof(FirEnclaveFn));
        if (!fns) {
            fir_2fa_memzero(raw, file_len);
            free(raw);
            return -1;
        }
        for (uint32_t i = 0; i < fn_count; i++) {
            const uint8_t *p = raw + FIR_ENCLAVE_HEADER_SIZE + (size_t)i * FIR_ENCLAVE_FN_ENTRY_SIZE;
            fns[i].fn_id   = fir_x25519_load_le32(p + 0u);
            fns[i].nargs   = fir_x25519_load_le16(p + 4u);
            fns[i].nlocals = fir_x25519_load_le16(p + 6u);
            fns[i].bc_off  = fir_x25519_load_le32(p + 8u);
            fns[i].bc_len  = fir_x25519_load_le32(p + 12u);
            fns[i].flags   = fir_x25519_load_le32(p + 16u);
        }
        if (fir_enclave_validate_fns(fns, fn_count, bc_total) != 0) {
            free(fns);
            fir_2fa_memzero(raw, file_len);
            free(raw);
            return -1;
        }
    }

    uint8_t *bc = NULL;
    if (bc_total > 0u) {
        bc = (uint8_t *)malloc(bc_total);
        if (!bc) {
            free(fns);
            fir_2fa_memzero(raw, file_len);
            free(raw);
            return -1;
        }
        memcpy(bc, raw + bc_start, bc_total);
    }

    uint8_t bin_id[32];
    memcpy(bin_id, raw + 8u, 32u);
    fir_2fa_memzero(raw, file_len);
    free(raw);

    /* Replace existing bundle if bin_id already loaded */
    for (size_t i = 0; i < st->count; i++) {
        if (memcmp(st->items[i].bin_id, bin_id, 32u) == 0) {
            free(st->items[i].fns);
            free(st->items[i].bc);
            st->items[i].fn_count = fn_count;
            st->items[i].fns = fns;
            st->items[i].bc = bc;
            st->items[i].bc_total = bc_total;
            return 0;
        }
    }

    if (st->count >= st->cap) {
        size_t ncap = st->cap ? (st->cap * 2u) : 8u;
        FirEnclaveBundle *nitems = (FirEnclaveBundle *)realloc(
            st->items, ncap * sizeof(FirEnclaveBundle));
        if (!nitems) {
            free(fns);
            free(bc);
            return -1;
        }
        st->items = nitems;
        st->cap = ncap;
    }

    FirEnclaveBundle *dst = &st->items[st->count++];
    memcpy(dst->bin_id, bin_id, 32u);
    dst->fn_count = fn_count;
    dst->fns = fns;
    dst->bc = bc;
    dst->bc_total = bc_total;
    return 0;
}

FIR_X25519_MAYBE_UNUSED
static int fir_enclave_load_dir(
    FirEnclaveStore *st,
    const char *dir_path,
    const uint8_t *verify_key,
    int allow_unsigned_v2
) {
    if (!st || !dir_path || !dir_path[0]) return -1;

    DIR *d = opendir(dir_path);
    if (!d) return -1;

    int loaded = 0;
    size_t dlen = strlen(dir_path);
    int need_slash = (dlen > 0u && dir_path[dlen - 1u] != '/') ? 1 : 0;

    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        const char *name = ent->d_name;
        size_t nlen = strlen(name);
        if (nlen <= 7u || strcmp(name + nlen - 7u, ".firsrv") != 0) continue;

        char full[4096];
        if (dlen + (size_t)need_slash + nlen + 1u > sizeof(full)) {
            closedir(d);
            return -1;
        }
        memcpy(full, dir_path, dlen);
        size_t pos = dlen;
        if (need_slash) full[pos++] = '/';
        memcpy(full + pos, name, nlen + 1u);

        struct stat sb;
        if (lstat(full, &sb) != 0 || !S_ISREG(sb.st_mode)) continue;
        if (fir_enclave_load_file(st, full, verify_key, allow_unsigned_v2) != 0) {
            closedir(d);
            return -1;
        }
        loaded++;
    }

    closedir(d);
    return loaded;
}

static const FirEnclaveFn *fir_enclave_find_fn(const FirEnclaveBundle *b, uint32_t fn_id) {
    for (uint32_t i = 0; i < b->fn_count; i++) {
        if (b->fns[i].fn_id == fn_id) return &b->fns[i];
    }
    return NULL;
}

/* Pure deterministic sandbox frame executor: zero syscalls, zero heap allocs. */
static int fir_enclave_exec_frame(const FirEnclaveBundle *bundle,
                                  const FirEnclaveFn *fn,
                                  const uint64_t *args,
                                  uint32_t nargs,
                                  uint32_t depth,
                                  uint32_t *fuel_rem,
                                  uint64_t *out_ret) {
    if (depth >= FIR_ENCLAVE_MAX_DEPTH) return -1;
    if (fn->nlocals > FIR_ENCLAVE_MAX_LOCALS || fn->nargs > FIR_ENCLAVE_MAX_ARGS) return -1;
    if (nargs != (uint32_t)fn->nargs) return -1;
    if ((uint64_t)fn->bc_off + (uint64_t)fn->bc_len > (uint64_t)bundle->bc_total) return -1;

    const uint8_t *bc = bundle->bc + fn->bc_off;
    size_t bc_len = (size_t)fn->bc_len;

    uint64_t st[FIR_ENCLAVE_STACK_CAP];
    uint64_t loc[FIR_ENCLAVE_MAX_LOCALS];
    uint64_t lrem[FIR_ENCLAVE_LOOP_CAP];
    int sp = 0;
    int lsp = 0;
    size_t pc = 0u;

    for (uint32_t i = 0; i < FIR_ENCLAVE_MAX_LOCALS; i++) loc[i] = 0ULL;
    for (uint32_t i = 0; i < nargs && i < (uint32_t)fn->nlocals; i++) loc[i] = args[i];

    #define ENCLAVE_PUSH(v) do { \
        if (sp >= FIR_ENCLAVE_STACK_CAP) return -1; \
        uint64_t _pv = (uint64_t)(v); \
        st[sp++] = _pv; \
    } while (0)

    #define ENCLAVE_POP(dst) do { \
        if (sp <= 0) return -1; \
        (dst) = st[--sp]; \
    } while (0)

    #define ENCLAVE_RD8(dst) do { \
        if (pc >= bc_len) return -1; \
        (dst) = bc[pc++]; \
    } while (0)

    #define ENCLAVE_RD16(dst) do { \
        if (bc_len - pc < 2u) return -1; \
        (dst) = (uint16_t)((uint16_t)bc[pc] | ((uint16_t)bc[pc + 1u] << 8)); \
        pc += 2u; \
    } while (0)

    #define ENCLAVE_RD32(dst) do { \
        if (bc_len - pc < 4u) return -1; \
        (dst) = ((uint32_t)bc[pc])             | \
                ((uint32_t)bc[pc + 1u] << 8)   | \
                ((uint32_t)bc[pc + 2u] << 16)  | \
                ((uint32_t)bc[pc + 3u] << 24); \
        pc += 4u; \
    } while (0)

    #define ENCLAVE_RD64(dst) do { \
        if (bc_len - pc < 8u) return -1; \
        uint64_t _v64 = 0ULL; \
        for (unsigned _j = 0; _j < 8u; _j++) { \
            _v64 |= ((uint64_t)bc[pc + _j] << (_j * 8u)); \
        } \
        (dst) = _v64; \
        pc += 8u; \
    } while (0)

    while (pc < bc_len) {
        if (*fuel_rem == 0u) return -2;
        (*fuel_rem)--;

        uint8_t op = 0u;
        ENCLAVE_RD8(op);

        switch ((FirPolyVmOp)op) {
            case FPVM_NOP:
                break;
            case FPVM_PUSH_U64: {
                uint64_t v = 0ULL;
                ENCLAVE_RD64(v);
                ENCLAVE_PUSH(v);
                break;
            }
            case FPVM_PUSH_U8: {
                uint8_t v = 0u;
                ENCLAVE_RD8(v);
                ENCLAVE_PUSH((uint64_t)v);
                break;
            }
            case FPVM_PUSH_0:
                ENCLAVE_PUSH(0ULL);
                break;
            case FPVM_PUSH_1:
                ENCLAVE_PUSH(1ULL);
                break;
            case FPVM_LOAD_LOC: {
                uint8_t li = 0u;
                ENCLAVE_RD8(li);
                if ((uint16_t)li >= fn->nlocals) return -1;
                ENCLAVE_PUSH(loc[li]);
                break;
            }
            case FPVM_STORE_LOC: {
                uint8_t li = 0u;
                uint64_t v = 0ULL;
                ENCLAVE_RD8(li);
                if ((uint16_t)li >= fn->nlocals) return -1;
                ENCLAVE_POP(v);
                loc[li] = v;
                break;
            }
            case FPVM_POP: {
                uint64_t tmp = 0ULL;
                ENCLAVE_POP(tmp);
                (void)tmp;
                break;
            }
            case FPVM_DUP:
                if (sp < 1) return -1;
                ENCLAVE_PUSH(st[sp - 1]);
                break;
            case FPVM_SWAP:
                if (sp < 2) return -1;
                {
                    uint64_t t = st[sp - 1];
                    st[sp - 1] = st[sp - 2];
                    st[sp - 2] = t;
                }
                break;
            case FPVM_OVER:
                if (sp < 2) return -1;
                ENCLAVE_PUSH(st[sp - 2]);
                break;
            case FPVM_STMT_CAP:
                if (sp > 1) {
                    st[0] = st[sp - 1];
                    sp = 1;
                }
                break;
            case FPVM_ADD: {
                uint64_t b = 0ULL, a = 0ULL;
                ENCLAVE_POP(b);
                ENCLAVE_POP(a);
                ENCLAVE_PUSH(a + b);
                break;
            }
            case FPVM_SUB: {
                uint64_t b = 0ULL, a = 0ULL;
                ENCLAVE_POP(b);
                ENCLAVE_POP(a);
                ENCLAVE_PUSH(a - b);
                break;
            }
            case FPVM_MUL: {
                uint64_t b = 0ULL, a = 0ULL;
                ENCLAVE_POP(b);
                ENCLAVE_POP(a);
                ENCLAVE_PUSH(a * b);
                break;
            }
            case FPVM_DIV: {
                uint64_t b = 0ULL, a = 0ULL;
                ENCLAVE_POP(b);
                ENCLAVE_POP(a);
                ENCLAVE_PUSH(b ? (a / b) : 0ULL);
                break;
            }
            case FPVM_MOD: {
                uint64_t b = 0ULL, a = 0ULL;
                ENCLAVE_POP(b);
                ENCLAVE_POP(a);
                ENCLAVE_PUSH(b ? (a % b) : 0ULL);
                break;
            }
            case FPVM_NEG: {
                uint64_t a = 0ULL;
                ENCLAVE_POP(a);
                ENCLAVE_PUSH(0ULL - a);
                break;
            }
            case FPVM_AND: {
                uint64_t b = 0ULL, a = 0ULL;
                ENCLAVE_POP(b);
                ENCLAVE_POP(a);
                ENCLAVE_PUSH(a & b);
                break;
            }
            case FPVM_OR: {
                uint64_t b = 0ULL, a = 0ULL;
                ENCLAVE_POP(b);
                ENCLAVE_POP(a);
                ENCLAVE_PUSH(a | b);
                break;
            }
            case FPVM_XOR: {
                uint64_t b = 0ULL, a = 0ULL;
                ENCLAVE_POP(b);
                ENCLAVE_POP(a);
                ENCLAVE_PUSH(a ^ b);
                break;
            }
            case FPVM_NOT: {
                uint64_t a = 0ULL;
                ENCLAVE_POP(a);
                ENCLAVE_PUSH(~a);
                break;
            }
            case FPVM_SHL: {
                uint64_t b = 0ULL, a = 0ULL;
                ENCLAVE_POP(b);
                ENCLAVE_POP(a);
                ENCLAVE_PUSH((b < 64ULL) ? (a << b) : 0ULL);
                break;
            }
            case FPVM_SHR: {
                uint64_t b = 0ULL, a = 0ULL;
                ENCLAVE_POP(b);
                ENCLAVE_POP(a);
                ENCLAVE_PUSH((b < 64ULL) ? (a >> b) : 0ULL);
                break;
            }
            case FPVM_LAND: {
                uint64_t b = 0ULL, a = 0ULL;
                ENCLAVE_POP(b);
                ENCLAVE_POP(a);
                ENCLAVE_PUSH((a && b) ? 1ULL : 0ULL);
                break;
            }
            case FPVM_LOR: {
                uint64_t b = 0ULL, a = 0ULL;
                ENCLAVE_POP(b);
                ENCLAVE_POP(a);
                ENCLAVE_PUSH((a || b) ? 1ULL : 0ULL);
                break;
            }
            case FPVM_LNOT: {
                uint64_t a = 0ULL;
                ENCLAVE_POP(a);
                ENCLAVE_PUSH(a ? 0ULL : 1ULL);
                break;
            }
            case FPVM_EQ: {
                uint64_t b = 0ULL, a = 0ULL;
                ENCLAVE_POP(b);
                ENCLAVE_POP(a);
                ENCLAVE_PUSH((a == b) ? 1ULL : 0ULL);
                break;
            }
            case FPVM_NE: {
                uint64_t b = 0ULL, a = 0ULL;
                ENCLAVE_POP(b);
                ENCLAVE_POP(a);
                ENCLAVE_PUSH((a != b) ? 1ULL : 0ULL);
                break;
            }
            case FPVM_LT: {
                uint64_t b = 0ULL, a = 0ULL;
                ENCLAVE_POP(b);
                ENCLAVE_POP(a);
                ENCLAVE_PUSH((a < b) ? 1ULL : 0ULL);
                break;
            }
            case FPVM_LE: {
                uint64_t b = 0ULL, a = 0ULL;
                ENCLAVE_POP(b);
                ENCLAVE_POP(a);
                ENCLAVE_PUSH((a <= b) ? 1ULL : 0ULL);
                break;
            }
            case FPVM_GT: {
                uint64_t b = 0ULL, a = 0ULL;
                ENCLAVE_POP(b);
                ENCLAVE_POP(a);
                ENCLAVE_PUSH((a > b) ? 1ULL : 0ULL);
                break;
            }
            case FPVM_GE: {
                uint64_t b = 0ULL, a = 0ULL;
                ENCLAVE_POP(b);
                ENCLAVE_POP(a);
                ENCLAVE_PUSH((a >= b) ? 1ULL : 0ULL);
                break;
            }
            case FPVM_JMP: {
                uint32_t tg = 0u;
                ENCLAVE_RD32(tg);
                if ((size_t)tg > bc_len) return -1;
                pc = (size_t)tg;
                break;
            }
            case FPVM_JZ: {
                uint32_t tg = 0u;
                uint64_t c = 0ULL;
                ENCLAVE_RD32(tg);
                ENCLAVE_POP(c);
                if (!c) {
                    if ((size_t)tg > bc_len) return -1;
                    pc = (size_t)tg;
                }
                break;
            }
            case FPVM_JNZ: {
                uint32_t tg = 0u;
                uint64_t c = 0ULL;
                ENCLAVE_RD32(tg);
                ENCLAVE_POP(c);
                if (c) {
                    if ((size_t)tg > bc_len) return -1;
                    pc = (size_t)tg;
                }
                break;
            }
            case FPVM_LOOP_BEGIN: {
                uint32_t tg = 0u;
                uint64_t lim = 0ULL;
                ENCLAVE_RD32(tg);
                ENCLAVE_POP(lim);
                if (lim == 0ULL) {
                    if ((size_t)tg > bc_len) return -1;
                    pc = (size_t)tg;
                } else {
                    if (lsp >= FIR_ENCLAVE_LOOP_CAP) return -1;
                    lrem[lsp++] = lim;
                }
                break;
            }
            case FPVM_LOOP_NEXT: {
                uint32_t tg = 0u;
                ENCLAVE_RD32(tg);
                if (lsp <= 0) return -1;
                if (--lrem[lsp - 1] > 0ULL) {
                    if ((size_t)tg > bc_len) return -1;
                    pc = (size_t)tg;
                } else {
                    lsp--;
                }
                break;
            }
            case FPVM_LOOP_BREAK: {
                uint32_t tg = 0u;
                ENCLAVE_RD32(tg);
                if (lsp <= 0 || (size_t)tg > bc_len) return -1;
                lsp--;
                pc = (size_t)tg;
                break;
            }
            case FPVM_CALL_USER: {
                uint16_t fi = 0u;
                uint8_t na = 0u, hr = 0u;
                ENCLAVE_RD16(fi);
                ENCLAVE_RD8(na);
                ENCLAVE_RD8(hr);
                if ((uint32_t)na > FIR_ENCLAVE_MAX_ARGS || sp < (int)na) return -1;
                if (depth + 1u >= FIR_ENCLAVE_MAX_DEPTH) return -1;
                uint64_t ca[FIR_ENCLAVE_MAX_ARGS];
                for (int k = (int)na - 1; k >= 0; k--) {
                    ca[k] = st[--sp];
                }
                const FirEnclaveFn *callee = fir_enclave_find_fn(bundle, (uint32_t)fi);
                if (!callee || (uint32_t)na != (uint32_t)callee->nargs) return -1;
                uint64_t cret = 0ULL;
                int crc = fir_enclave_exec_frame(bundle, callee, ca, (uint32_t)na,
                                                 depth + 1u, fuel_rem, &cret);
                if (crc != 0) return crc;
                if (hr) {
                    ENCLAVE_PUSH(cret);
                }
                break;
            }
            case FPVM_PRINT: {
                /* Zero-syscall sandbox: pop and discard without performing I/O. */
                uint64_t discarded = 0ULL;
                ENCLAVE_POP(discarded);
                (void)discarded;
                break;
            }
            case FPVM_RET: {
                uint64_t rv = 0ULL;
                ENCLAVE_POP(rv);
                *out_ret = rv;
                return 0;
            }
            case FPVM_RET_VOID:
                *out_ret = 0ULL;
                return 0;
            case FPVM_ROT:
                if (sp < 3) return -1;
                {
                    uint64_t c = st[sp - 1];
                    st[sp - 1] = st[sp - 3];
                    st[sp - 3] = st[sp - 2];
                    st[sp - 2] = c;
                }
                break;
            case FPVM_INC: {
                uint64_t a = 0ULL;
                ENCLAVE_POP(a);
                ENCLAVE_PUSH(a + 1ULL);
                break;
            }
            case FPVM_TRAP:
                return -1;
            default:
                return -1;
        }
    }

    #undef ENCLAVE_PUSH
    #undef ENCLAVE_POP
    #undef ENCLAVE_RD8
    #undef ENCLAVE_RD16
    #undef ENCLAVE_RD32
    #undef ENCLAVE_RD64

    *out_ret = (sp > 0) ? st[sp - 1] : 0ULL;
    return 0;
}

FIR_X25519_MAYBE_UNUSED
static int fir_enclave_exec(const FirEnclaveStore *st,
                            const uint8_t bin_id[32],
                            uint32_t fn_id,
                            const uint64_t *args,
                            uint32_t nargs,
                            uint64_t *out_ret) {
    if (!st || !bin_id || !out_ret) return -1;
    if (nargs > FIR_ENCLAVE_MAX_ARGS) return -1;
    if (nargs > 0u && !args) return -1;

    const FirEnclaveBundle *bundle = NULL;
    for (size_t i = 0; i < st->count; i++) {
        if (memcmp(st->items[i].bin_id, bin_id, 32u) == 0) {
            bundle = &st->items[i];
            break;
        }
    }
    if (!bundle) return -1;

    const FirEnclaveFn *fn = fir_enclave_find_fn(bundle, fn_id);
    if (!fn) return -1;
    if ((fn->flags & FIR_ENCLAVE_FLAG_PUBLIC) == 0u) return FIR_ENCLAVE_ERR_FORBIDDEN;

    uint32_t fuel = FIR_ENCLAVE_FUEL_LIMIT;
    uint64_t ret = 0ULL;
    int rc = fir_enclave_exec_frame(bundle, fn, args, nargs, 0u, &fuel, &ret);
    if (rc == 0) {
        *out_ret = ret;
    }
    return rc;
}


/* =========================================================================
 * 5. Server-Hosted Signed Payload Bundles (.firbin "FBN4" & .firwasm "FWM4")
 *    Format (version 4):
 *      magic[4] || version(4B LE = 4) || bin_id[32] || nonce[12] ||
 *      ct_len(4B LE, <= 16 MiB) || ct[ct_len] || aead_tag[32] || bundle_mac[32]
 * ========================================================================= */

#define FIR_STREAM_VERSION       4u
#define FIR_STREAM_VERSION_V5    5u
#define FIR_STREAM_HEADER_SIZE   56u
#define FIR_STREAM_TAG_LEN       32u
#define FIR_STREAM_MAC_LEN       32u
#define FIR_STREAM_MAX_PAYLOAD   (16u * 1024u * 1024u)
#define FIR_STREAM_MAX_META      (64u * 1024u)
#define FIR_STREAM_MAX_CT        (FIR_STREAM_MAX_PAYLOAD + 4u + FIR_STREAM_MAX_META)
#define FIR_STREAM_MIN_FILE_SIZE (FIR_STREAM_HEADER_SIZE + FIR_STREAM_TAG_LEN + FIR_STREAM_MAC_LEN)
#define FIR_STREAM_MAX_FILE_SIZE (FIR_STREAM_HEADER_SIZE + FIR_STREAM_MAX_CT + FIR_STREAM_TAG_LEN + FIR_STREAM_MAC_LEN)

static const char FIR_STREAM_MAC_DOMAIN[]    = "JUDECCA-STREAM-BUNDLE-V4"; /* 25 bytes incl. NUL */
static const char FIR_STREAM_MAC_DOMAIN_V5[] = "JUDECCA-STREAM-BUNDLE-V5"; /* 25 bytes incl. NUL */
_Static_assert(sizeof(FIR_STREAM_MAC_DOMAIN) == 25u, "stream bundle v4 MAC domain must be 25 bytes");
_Static_assert(sizeof(FIR_STREAM_MAC_DOMAIN_V5) == 25u, "stream bundle v5 MAC domain must be 25 bytes");

typedef struct {
    uint8_t bin_id[32];
    uint8_t *payload; /* decrypted payload in server RAM, wiped on free */
    size_t payload_len;
    uint8_t *meta;    /* optional decrypted watermark metadata (FBN5/FWM5), wiped on free */
    size_t meta_len;
} FirStreamEntry;

typedef struct {
    FirStreamEntry *items;
    size_t count;
    size_t cap;
} FirStreamStore;

static void fir_stream_compute_mac_domain(
    const uint8_t sign_key[32],
    const char *domain,
    size_t domain_len,
    const uint8_t *prefix,
    size_t prefix_len,
    uint8_t out_mac[FIR_STREAM_MAC_LEN]
) {
    uint8_t ipad[64];
    uint8_t opad[64];
    uint8_t inner[32];
    fir_2fa_sha256_ctx ctx;

    for (size_t i = 0; i < 64u; i++) {
        uint8_t kb = (i < 32u) ? sign_key[i] : 0u;
        ipad[i] = (uint8_t)(kb ^ 0x36u);
        opad[i] = (uint8_t)(kb ^ 0x5Cu);
    }

    fir_2fa_sha256_init(&ctx);
    fir_2fa_sha256_update(&ctx, ipad, 64u);
    fir_2fa_sha256_update(&ctx, (const uint8_t *)domain, domain_len);
    if (prefix_len > 0u) {
        fir_2fa_sha256_update(&ctx, prefix, prefix_len);
    }
    fir_2fa_sha256_final(&ctx, inner);

    fir_2fa_sha256_init(&ctx);
    fir_2fa_sha256_update(&ctx, opad, 64u);
    fir_2fa_sha256_update(&ctx, inner, 32u);
    fir_2fa_sha256_final(&ctx, out_mac);

    fir_2fa_memzero(ipad, sizeof(ipad));
    fir_2fa_memzero(opad, sizeof(opad));
    fir_2fa_memzero(inner, sizeof(inner));
}

FIR_X25519_MAYBE_UNUSED
static void fir_stream_store_init(FirStreamStore *st) {
    if (!st) return;
    st->items = NULL;
    st->count = 0u;
    st->cap = 0u;
}

FIR_X25519_MAYBE_UNUSED
static void fir_stream_store_free(FirStreamStore *st) {
    if (!st) return;
    for (size_t i = 0; i < st->count; i++) {
        if (st->items[i].payload) {
            if (st->items[i].payload_len > 0u) {
                fir_2fa_memzero(st->items[i].payload, st->items[i].payload_len);
            }
            free(st->items[i].payload);
        }
        if (st->items[i].meta) {
            if (st->items[i].meta_len > 0u) {
                fir_2fa_memzero(st->items[i].meta, st->items[i].meta_len);
            }
            free(st->items[i].meta);
        }
        fir_2fa_memzero(st->items[i].bin_id, 32u);
    }
    free(st->items);
    st->items = NULL;
    st->count = 0u;
    st->cap = 0u;
}

static void fir_stream_hdr_offsets(int is_v5, size_t *off_ver, size_t *off_bid,
                                   size_t *off_nonce, size_t *off_ct) {
    /* 6 disjoint 4-byte-aligned permutations of the 52-byte metadata block [4..56).
     * perm 0 is 100% bit-compatible with stock v1.4.16. */
    static const size_t PERM[6][4] = {
        {  4u,  8u, 40u, 52u }, /* 0: ver(4), bid(32), nonce(12), ct(4) */
        { 52u, 20u,  8u,  4u }, /* 1: ct(4), nonce(12), bid(32), ver(4) */
        { 16u, 24u,  4u, 20u }, /* 2: nonce(12), ver(4), ct(4), bid(32) */
        { 40u,  4u, 44u, 36u }, /* 3: bid(32), ct(4), ver(4), nonce(12) */
        {  4u, 24u,  8u, 20u }, /* 4: ver(4), nonce(12), ct(4), bid(32) */
        { 40u,  8u, 44u,  4u }  /* 5: ct(4), bid(32), ver(4), nonce(12) */
    };
#if FIR_VARIANT_ACTIVE
    int p = is_v5 ? (((int)(FIR_VAR_HDR_PERM)) % 6) : 0;
    if (p < 0) p = 0;
#else
    (void)is_v5;
    int p = 0;
#endif
    *off_ver   = PERM[p][0];
    *off_bid   = PERM[p][1];
    *off_nonce = PERM[p][2];
    *off_ct    = PERM[p][3];
}

FIR_X25519_MAYBE_UNUSED
static int fir_stream_write_bundle_ex(
    const char *path,
    const char magic[4],
    const uint8_t bin_id[32],
    const uint8_t k_bin[32],
    const uint8_t sign_key[32],
    const uint8_t *payload,
    size_t payload_len,
    const uint8_t *meta,
    size_t meta_len
) {
    if (!path || !path[0] || !magic || !bin_id || !k_bin || !sign_key) return -1;
    if (payload_len > FIR_STREAM_MAX_PAYLOAD) return -1;
    if (payload_len > 0u && !payload) return -1;
    if (meta_len > FIR_STREAM_MAX_META) return -1;
    if (meta_len > 0u && !meta) return -1;

    char _vfbn[4], _vfwm[4];
    fir_var_magic_fbn(_vfbn);
    fir_var_magic_fwm(_vfwm);
    int is_v5 = (memcmp(magic, _vfbn, 4u) == 0 || memcmp(magic, _vfwm, 4u) == 0);
    if (!is_v5 && meta_len > 0u) return -1;

    uint8_t nonce[12];
    if (fir_2fa_urandom(nonce, sizeof(nonce)) != 0) {
        fir_2fa_memzero(nonce, sizeof(nonce));
        return -1;
    }

    size_t plain_len = is_v5 ? (4u + meta_len + payload_len) : payload_len;
    uint8_t *v5_plain = NULL;
    const uint8_t *seal_in = payload;
    if (is_v5) {
        v5_plain = (uint8_t *)malloc(plain_len);
        if (!v5_plain) {
            fir_2fa_memzero(nonce, sizeof(nonce));
            return -1;
        }
        fir_x25519_store_le32(v5_plain, (uint32_t)meta_len);
        if (meta_len > 0u) memcpy(v5_plain + 4u, meta, meta_len);
        if (payload_len > 0u) memcpy(v5_plain + 4u + meta_len, payload, payload_len);
        seal_in = v5_plain;
    }

    size_t prefix_len = FIR_STREAM_HEADER_SIZE + plain_len + FIR_STREAM_TAG_LEN;
    size_t total_len = prefix_len + FIR_STREAM_MAC_LEN;
    uint8_t *buf = (uint8_t *)malloc(total_len);
    if (!buf) {
        if (v5_plain) {
            fir_2fa_memzero(v5_plain, plain_len);
            free(v5_plain);
        }
        fir_2fa_memzero(nonce, sizeof(nonce));
        return -1;
    }

    size_t _ov = 4u, _ob = 8u, _on = 40u, _oc = 52u;
    fir_stream_hdr_offsets(is_v5, &_ov, &_ob, &_on, &_oc);
    memcpy(buf + 0u, magic, 4u);
    fir_x25519_store_le32(buf + _ov, is_v5 ? FIR_STREAM_VERSION_V5 : FIR_STREAM_VERSION);
    memcpy(buf + _ob, bin_id, 32u);
    memcpy(buf + _on, nonce, 12u);
    fir_x25519_store_le32(buf + _oc, (uint32_t)plain_len);

    uint8_t aad_v5[36];
    const uint8_t *aad_ptr = bin_id;
    size_t aad_len = 32u;
    if (is_v5) {
        memcpy(aad_v5 + 0u, magic, 4u);
        memcpy(aad_v5 + 4u, bin_id, 32u);
        aad_ptr = aad_v5;
        aad_len = sizeof(aad_v5);
    }

    uint8_t *ct_ptr = (plain_len > 0u) ? (buf + FIR_STREAM_HEADER_SIZE) : NULL;
    uint8_t *tag_ptr = buf + FIR_STREAM_HEADER_SIZE + plain_len;
    int seal_rc = fir_aead_seal(k_bin, nonce, aad_ptr, aad_len, seal_in, plain_len, ct_ptr, tag_ptr);
    if (v5_plain) {
        fir_2fa_memzero(v5_plain, plain_len);
        free(v5_plain);
    }
    fir_2fa_memzero(aad_v5, sizeof(aad_v5));
    fir_2fa_memzero(nonce, sizeof(nonce));
    if (seal_rc != 0) {
        fir_2fa_memzero(buf, total_len);
        free(buf);
        return -1;
    }

    if (is_v5) {
        char _dom5[25];
        fir_var_stream_mac_domain_v5(_dom5);
        fir_stream_compute_mac_domain(sign_key, _dom5, sizeof(_dom5),
                                      buf, prefix_len, buf + prefix_len);
    } else {
        fir_stream_compute_mac_domain(sign_key, FIR_STREAM_MAC_DOMAIN, sizeof(FIR_STREAM_MAC_DOMAIN),
                                      buf, prefix_len, buf + prefix_len);
    }

    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        fir_2fa_memzero(buf, total_len);
        free(buf);
        return -1;
    }

    int rc = 0;
    if (fchmod(fd, 0600) != 0) rc = -1;
    if (rc == 0 && fir_enclave_write_all(fd, buf, total_len) != 0) rc = -1;
    if (close(fd) != 0) rc = -1;

    fir_2fa_memzero(buf, total_len);
    free(buf);
    return rc;
}

FIR_X25519_MAYBE_UNUSED
static int fir_stream_write_bundle(
    const char *path,
    const char magic[4],
    const uint8_t bin_id[32],
    const uint8_t k_bin[32],
    const uint8_t sign_key[32],
    const uint8_t *payload,
    size_t payload_len
) {
    return fir_stream_write_bundle_ex(path, magic, bin_id, k_bin, sign_key, payload, payload_len, NULL, 0u);
}

FIR_X25519_MAYBE_UNUSED
static int fir_stream_load_file(
    FirStreamStore *st,
    const char *path,
    const char magic[4],
    const uint8_t master_key[32],
    const char *kbin_domain,
    size_t kbin_domain_len,
    const uint8_t sign_key[32]
) {
    if (!st || !path || !path[0] || !magic || !master_key || !kbin_domain || !sign_key) return -1;
    if (kbin_domain_len == 0u || kbin_domain_len > 128u) return -1;

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;

    struct stat sb;
    if (fstat(fd, &sb) != 0 || !S_ISREG(sb.st_mode)) {
        close(fd);
        return -1;
    }
    if (sb.st_size < (off_t)FIR_STREAM_MIN_FILE_SIZE ||
        (uint64_t)sb.st_size > (uint64_t)FIR_STREAM_MAX_FILE_SIZE) {
        close(fd);
        return -1;
    }

    size_t file_len = (size_t)sb.st_size;
    uint8_t *raw = (uint8_t *)malloc(file_len);
    if (!raw) {
        close(fd);
        return -1;
    }
    if (fir_enclave_read_all(fd, raw, file_len) != 0) {
        fir_2fa_memzero(raw, file_len);
        free(raw);
        close(fd);
        return -1;
    }
    close(fd);

    /* Determine accepted magic family (variant custom magic when FIR_VARIANT_ACTIVE, else FBN4/FBN5 or FWM4/FWM5) */
    int file_is_v5 = 0;
    int magic_ok = 0;
#if FIR_VARIANT_ACTIVE
    {
        char _vfbn[4], _vfwm[4];
        fir_var_magic_fbn(_vfbn);
        fir_var_magic_fwm(_vfwm);
        if (memcmp(magic, _vfbn, 4u) == 0 || memcmp(magic, "FBN4", 4u) == 0 || memcmp(magic, "FBN5", 4u) == 0) {
            if (memcmp(raw, _vfbn, 4u) == 0) { magic_ok = 1; file_is_v5 = 1; }
        } else if (memcmp(magic, _vfwm, 4u) == 0 || memcmp(magic, "FWM4", 4u) == 0 || memcmp(magic, "FWM5", 4u) == 0) {
            if (memcmp(raw, _vfwm, 4u) == 0) { magic_ok = 1; file_is_v5 = 1; }
        } else if (memcmp(raw, magic, 4u) == 0) {
            magic_ok = 1;
            file_is_v5 = 1;
        }
    }
#else
    if ((memcmp(magic, "FBN4", 4u) == 0 || memcmp(magic, "FBN5", 4u) == 0)) {
        if (memcmp(raw, "FBN4", 4u) == 0) { magic_ok = 1; file_is_v5 = 0; }
        else if (memcmp(raw, "FBN5", 4u) == 0) { magic_ok = 1; file_is_v5 = 1; }
    } else if ((memcmp(magic, "FWM4", 4u) == 0 || memcmp(magic, "FWM5", 4u) == 0)) {
        if (memcmp(raw, "FWM4", 4u) == 0) { magic_ok = 1; file_is_v5 = 0; }
        else if (memcmp(raw, "FWM5", 4u) == 0) { magic_ok = 1; file_is_v5 = 1; }
    } else if (memcmp(raw, magic, 4u) == 0) {
        magic_ok = 1;
        file_is_v5 = 0;
    }
#endif
    if (!magic_ok) {
        fir_2fa_memzero(raw, file_len);
        free(raw);
        return -1;
    }

    /* Verify bundle_mac BEFORE parsing any other header fields */
    size_t prefix_len = file_len - FIR_STREAM_MAC_LEN;
    uint8_t expected_mac[FIR_STREAM_MAC_LEN];
    if (file_is_v5) {
        char _dom5[25];
        fir_var_stream_mac_domain_v5(_dom5);
        fir_stream_compute_mac_domain(sign_key, _dom5, sizeof(_dom5),
                                      raw, prefix_len, expected_mac);
    } else {
        fir_stream_compute_mac_domain(sign_key, FIR_STREAM_MAC_DOMAIN, sizeof(FIR_STREAM_MAC_DOMAIN),
                                      raw, prefix_len, expected_mac);
    }
    int mac_ok = fir_2fa_ct_eq(expected_mac, raw + prefix_len, FIR_STREAM_MAC_LEN);
    fir_2fa_memzero(expected_mac, sizeof(expected_mac));
    if (!mac_ok) {
        fprintf(stderr, "stream bundle error: HMAC-SHA256 verification failed (%s)\n", path);
        fir_2fa_memzero(raw, file_len);
        free(raw);
        return -1;
    }

    size_t _ov = 4u, _ob = 8u, _on = 40u, _oc = 52u;
    fir_stream_hdr_offsets(file_is_v5, &_ov, &_ob, &_on, &_oc);
    uint32_t ver = fir_x25519_load_le32(raw + _ov);
    uint32_t expected_ver = file_is_v5 ? FIR_STREAM_VERSION_V5 : FIR_STREAM_VERSION;
    if (ver != expected_ver) {
        fir_2fa_memzero(raw, file_len);
        free(raw);
        return -1;
    }

    uint32_t ct_len = fir_x25519_load_le32(raw + _oc);
    uint32_t max_ct = file_is_v5 ? FIR_STREAM_MAX_CT : FIR_STREAM_MAX_PAYLOAD;
    if (ct_len > max_ct ||
        (file_is_v5 && ct_len < 4u) ||
        (size_t)FIR_STREAM_HEADER_SIZE + (size_t)ct_len + FIR_STREAM_TAG_LEN + FIR_STREAM_MAC_LEN != file_len) {
        fir_2fa_memzero(raw, file_len);
        free(raw);
        return -1;
    }

    uint8_t file_magic[4];
    uint8_t bin_id[32];
    uint8_t nonce[12];
    memcpy(file_magic, raw + 0u, 4u);
    memcpy(bin_id, raw + _ob, 32u);
    memcpy(nonce, raw + _on, 12u);

    /* Derive per-binary K_bin = HMAC-SHA256(master_key, kbin_domain || bin_id) */
    uint8_t kmsg[160];
    uint8_t k_bin[32];
    memcpy(kmsg, kbin_domain, kbin_domain_len);
    memcpy(kmsg + kbin_domain_len, bin_id, 32u);
    fir_2fa_hmac_sha256(master_key, 32u, kmsg, kbin_domain_len + 32u, k_bin);
    fir_2fa_memzero(kmsg, sizeof(kmsg));

    uint8_t *plain = NULL;
    if (ct_len > 0u) {
        plain = (uint8_t *)malloc((size_t)ct_len);
        if (!plain) {
            fir_2fa_memzero(k_bin, sizeof(k_bin));
            fir_2fa_memzero(nonce, sizeof(nonce));
            fir_2fa_memzero(raw, file_len);
            free(raw);
            return -1;
        }
    }

    uint8_t aad_v5[36];
    const uint8_t *aad_ptr = bin_id;
    size_t aad_len = 32u;
    if (file_is_v5) {
        memcpy(aad_v5 + 0u, file_magic, 4u);
        memcpy(aad_v5 + 4u, bin_id, 32u);
        aad_ptr = aad_v5;
        aad_len = sizeof(aad_v5);
    }

    const uint8_t *ct_ptr = (ct_len > 0u) ? (raw + FIR_STREAM_HEADER_SIZE) : NULL;
    const uint8_t *tag_ptr = raw + FIR_STREAM_HEADER_SIZE + (size_t)ct_len;
    int open_rc = fir_aead_open(k_bin, nonce, aad_ptr, aad_len, ct_ptr, (size_t)ct_len, tag_ptr, plain);
    fir_2fa_memzero(aad_v5, sizeof(aad_v5));
    fir_2fa_memzero(k_bin, sizeof(k_bin));
    fir_2fa_memzero(nonce, sizeof(nonce));
    fir_2fa_memzero(raw, file_len);
    free(raw);

    if (open_rc != 0) {
        if (plain) {
            fir_2fa_memzero(plain, (size_t)ct_len);
            free(plain);
        }
        fprintf(stderr, "stream bundle error: AEAD open failed (%s)\n", path);
        return -1;
    }

    uint8_t *out_payload = NULL;
    size_t out_payload_len = 0u;
    uint8_t *out_meta = NULL;
    size_t out_meta_len = 0u;

    if (!file_is_v5) {
        out_payload = plain;
        out_payload_len = (size_t)ct_len;
        plain = NULL;
    } else {
        uint32_t mlen = fir_x25519_load_le32(plain);
        if (mlen > FIR_STREAM_MAX_META || (size_t)mlen > (size_t)ct_len - 4u) {
            fir_2fa_memzero(plain, (size_t)ct_len);
            free(plain);
            return -1;
        }
        size_t plen = (size_t)ct_len - 4u - (size_t)mlen;
        if (plen > FIR_STREAM_MAX_PAYLOAD) {
            fir_2fa_memzero(plain, (size_t)ct_len);
            free(plain);
            return -1;
        }
        if (mlen > 0u) {
            out_meta = (uint8_t *)malloc((size_t)mlen);
            if (!out_meta) {
                fir_2fa_memzero(plain, (size_t)ct_len);
                free(plain);
                return -1;
            }
            memcpy(out_meta, plain + 4u, (size_t)mlen);
            out_meta_len = (size_t)mlen;
        }
        if (plen > 0u) {
            out_payload = (uint8_t *)malloc(plen);
            if (!out_payload) {
                if (out_meta) {
                    fir_2fa_memzero(out_meta, out_meta_len);
                    free(out_meta);
                }
                fir_2fa_memzero(plain, (size_t)ct_len);
                free(plain);
                return -1;
            }
            memcpy(out_payload, plain + 4u + (size_t)mlen, plen);
            out_payload_len = plen;
        }
        fir_2fa_memzero(plain, (size_t)ct_len);
        free(plain);
        plain = NULL;
    }

    /* Replace existing entry if bin_id already loaded */
    for (size_t i = 0; i < st->count; i++) {
        if (memcmp(st->items[i].bin_id, bin_id, 32u) == 0) {
            if (st->items[i].payload) {
                if (st->items[i].payload_len > 0u) {
                    fir_2fa_memzero(st->items[i].payload, st->items[i].payload_len);
                }
                free(st->items[i].payload);
            }
            if (st->items[i].meta) {
                if (st->items[i].meta_len > 0u) {
                    fir_2fa_memzero(st->items[i].meta, st->items[i].meta_len);
                }
                free(st->items[i].meta);
            }
            st->items[i].payload = out_payload;
            st->items[i].payload_len = out_payload_len;
            st->items[i].meta = out_meta;
            st->items[i].meta_len = out_meta_len;
            return 0;
        }
    }

    if (st->count >= st->cap) {
        size_t ncap = st->cap ? (st->cap * 2u) : 8u;
        FirStreamEntry *nitems = (FirStreamEntry *)realloc(st->items, ncap * sizeof(FirStreamEntry));
        if (!nitems) {
            if (out_payload) {
                fir_2fa_memzero(out_payload, out_payload_len);
                free(out_payload);
            }
            if (out_meta) {
                fir_2fa_memzero(out_meta, out_meta_len);
                free(out_meta);
            }
            return -1;
        }
        st->items = nitems;
        st->cap = ncap;
    }

    FirStreamEntry *dst = &st->items[st->count++];
    memcpy(dst->bin_id, bin_id, 32u);
    dst->payload = out_payload;
    dst->payload_len = out_payload_len;
    dst->meta = out_meta;
    dst->meta_len = out_meta_len;
    return 0;
}

FIR_X25519_MAYBE_UNUSED
static int fir_stream_load_dir(
    FirStreamStore *st,
    const char *dir_path,
    const char *ext,
    const char magic[4],
    const uint8_t master_key[32],
    const char *kbin_domain,
    size_t kbin_domain_len,
    const uint8_t sign_key[32]
) {
    if (!st || !dir_path || !dir_path[0] || !ext || !ext[0] || !magic ||
        !master_key || !kbin_domain || !sign_key) {
        return -1;
    }

    DIR *d = opendir(dir_path);
    if (!d) return -1;

    int loaded = 0;
    size_t dlen = strlen(dir_path);
    size_t elen = strlen(ext);
    int need_slash = (dlen > 0u && dir_path[dlen - 1u] != '/') ? 1 : 0;

    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        const char *name = ent->d_name;
        size_t nlen = strlen(name);
        if (nlen <= elen || strcmp(name + nlen - elen, ext) != 0) continue;

        char full[4096];
        if (dlen + (size_t)need_slash + nlen + 1u > sizeof(full)) {
            closedir(d);
            return -1;
        }
        memcpy(full, dir_path, dlen);
        size_t pos = dlen;
        if (need_slash) full[pos++] = '/';
        memcpy(full + pos, name, nlen + 1u);

        struct stat sb;
        if (lstat(full, &sb) != 0 || !S_ISREG(sb.st_mode)) continue;
        if (fir_stream_load_file(st, full, magic, master_key, kbin_domain, kbin_domain_len, sign_key) != 0) {
            closedir(d);
            return -1;
        }
        loaded++;
    }

    closedir(d);
    return loaded;
}

FIR_X25519_MAYBE_UNUSED
static const FirStreamEntry *fir_stream_find(const FirStreamStore *st, const uint8_t bin_id[32]) {
    if (!st || !bin_id) return NULL;
    for (size_t i = 0; i < st->count; i++) {
        if (memcmp(st->items[i].bin_id, bin_id, 32u) == 0) {
            return &st->items[i];
        }
    }
    return NULL;
}

/* =========================================================================
 * 6. Per-User Forensic Watermarking & 128-Bit Tardos Collusion Fingerprinting
 *    (Native PIC Poly-VM & WASM SLEB128)
 * ========================================================================= */

#define FIR_WM_MAX_BC_REGIONS 64u
#define FIR_WASM_WM_SLOTS     4u
#define FIR_TARDOS_BITS       128u

#define FIR_WM_NATIVE_META_MAGIC    0x314D574Eu /* "NWM1" (legacy v1) */
#define FIR_WM_NATIVE_META_MAGIC_V2 0x324D574Eu /* "NWM2" (v2 + 128-bit Tardos) */
#define FIR_WM_WASM_META_MAGIC      0x314D5757u /* "WWM1" (legacy v1) */
#define FIR_WM_WASM_META_MAGIC_V2   0x324D5757u /* "WWM2" (v2 + 128-bit Tardos) */

#define FIR_WM_NATIVE_META_MAX_SIZE (16u + 64u + FIR_WM_MAX_BC_REGIONS * 8u + 4u + FIR_TARDOS_BITS * 6u)
#define FIR_WM_WASM_META_MAX_SIZE   (12u + FIR_WASM_WM_SLOTS * 24u + 4u + FIR_TARDOS_BITS * 32u)

typedef struct {
    uint32_t valid;
    uint32_t wm_hdr_off;
    uint32_t bc_count;
    uint32_t bc_off[FIR_WM_MAX_BC_REGIONS];
    uint32_t bc_len[FIR_WM_MAX_BC_REGIONS];
    uint64_t base_inv[4];
    uint64_t slot_pad[4];
    uint32_t tardos_count;                   /* 0 or 128 */
    uint32_t tardos_off[FIR_TARDOS_BITS];    /* offset inside bc_pool[0] (relative to bc_off[0]) */
    uint8_t  tardos_b0[FIR_TARDOS_BITS];     /* encrypted unmasked bytecode byte for bit=0 */
    uint8_t  tardos_b1[FIR_TARDOS_BITS];     /* encrypted unmasked bytecode byte for bit=1 */
} FirWmMeta;

typedef struct {
    uint32_t valid;
    uint32_t slot_count;
    uint32_t u_off[FIR_WASM_WM_SLOTS];
    uint32_t v_off[FIR_WASM_WM_SLOTS];
    uint64_t orig_val[FIR_WASM_WM_SLOTS];
    uint64_t slot_pad[FIR_WASM_WM_SLOTS];
    uint32_t tardos_count;                   /* 0 or 128 */
    uint32_t tardos_u_off[FIR_TARDOS_BITS];  /* byte offset of 10B SLEB128 u_j in wasm */
    uint32_t tardos_v_off[FIR_TARDOS_BITS];  /* byte offset of 10B SLEB128 v_j in wasm */
    uint64_t tardos_u0[FIR_TARDOS_BITS];     /* secret random u for bit=0 */
    uint64_t tardos_u1[FIR_TARDOS_BITS];     /* secret random u for bit=1 (u1 != u0) */
    uint64_t tardos_orig[FIR_TARDOS_BITS];   /* u_j ^ v_j == orig_j */
} FirWasmWmMeta;

static const char FIR_WM_TAG_DOMAIN[]    = "JUDECCA-WM-V1";     /* 14 bytes incl. NUL */
static const char FIR_WM_TARDOS_DOMAIN[] = "JUDECCA-TARDOS-V1"; /* 18 bytes incl. NUL */
_Static_assert(sizeof(FIR_WM_TAG_DOMAIN) == 14u, "watermark tag domain must be 14 bytes");
_Static_assert(sizeof(FIR_WM_TARDOS_DOMAIN) == 18u, "tardos domain must be 18 bytes");

/* Pure-integer floor(sqrt(n)) so we never introduce a libm dependency. */
FIR_X25519_MAYBE_UNUSED
static uint64_t fir_wm_isqrt64(uint64_t n) {
    uint64_t res = 0ULL;
    uint64_t bit = 1ULL << 62;
    while (bit > n) bit >>= 2;
    while (bit != 0ULL) {
        if (n >= res + bit) {
            n -= res + bit;
            res = (res >> 1) + bit;
        } else {
            res >>= 1;
        }
        bit >>= 2;
    }
    return res;
}

/* Compute Z-score * 100 for symmetric p=0.5 Tardos codeword matching:
 * Z = (2 * matches - valid) / sqrt(valid). */
FIR_X25519_MAYBE_UNUSED
static int32_t fir_wm_compute_z_x100(uint32_t matches, uint32_t valid) {
    if (valid == 0u) return 0;
    int64_t diff = 2LL * (int64_t)matches - (int64_t)valid;
    uint64_t denom = fir_wm_isqrt64((uint64_t)valid * 10000ULL);
    if (denom == 0ULL) return 0;
    int64_t num = diff * 10000LL;
    return (int32_t)(num / (int64_t)denom);
}

/* wm_tag = HMAC-SHA256(master_key, "JUDECCA-WM-V1\0" || bin_id || identity) */
FIR_X25519_MAYBE_UNUSED
static void fir_wm_derive_tag(
    const uint8_t master_key[32],
    const uint8_t bin_id[32],
    const char *identity,
    size_t id_len,
    uint8_t wm_tag[32]
) {
    if (!master_key || !bin_id || !wm_tag) return;
    uint8_t ipad[64];
    uint8_t opad[64];
    uint8_t inner[32];
    fir_2fa_sha256_ctx ctx;

    for (size_t i = 0; i < 64u; i++) {
        uint8_t kb = (i < 32u) ? master_key[i] : 0u;
        ipad[i] = (uint8_t)(kb ^ 0x36u);
        opad[i] = (uint8_t)(kb ^ 0x5Cu);
    }

    fir_2fa_sha256_init(&ctx);
    fir_2fa_sha256_update(&ctx, ipad, 64u);
    fir_2fa_sha256_update(&ctx, (const uint8_t *)FIR_WM_TAG_DOMAIN, sizeof(FIR_WM_TAG_DOMAIN));
    fir_2fa_sha256_update(&ctx, bin_id, 32u);
    if (identity && id_len > 0u) {
        fir_2fa_sha256_update(&ctx, (const uint8_t *)identity, id_len);
    }
    fir_2fa_sha256_final(&ctx, inner);

    fir_2fa_sha256_init(&ctx);
    fir_2fa_sha256_update(&ctx, opad, 64u);
    fir_2fa_sha256_update(&ctx, inner, 32u);
    fir_2fa_sha256_final(&ctx, wm_tag);

    fir_2fa_memzero(ipad, sizeof(ipad));
    fir_2fa_memzero(opad, sizeof(opad));
    fir_2fa_memzero(inner, sizeof(inner));
    fir_2fa_memzero(&ctx, sizeof(ctx));
}

/* bits16 = HMAC-SHA256(master_key, "JUDECCA-TARDOS-V1\0" || bin_id || identity)[0..15] */
FIR_X25519_MAYBE_UNUSED
static void fir_wm_tardos_codeword(
    const uint8_t master_key[32],
    const uint8_t bin_id[32],
    const char *identity,
    size_t id_len,
    uint8_t bits16[16]
) {
    if (!master_key || !bin_id || !bits16) return;
    uint8_t ipad[64];
    uint8_t opad[64];
    uint8_t inner[32];
    uint8_t full[32];
    fir_2fa_sha256_ctx ctx;

    for (size_t i = 0; i < 64u; i++) {
        uint8_t kb = (i < 32u) ? master_key[i] : 0u;
        ipad[i] = (uint8_t)(kb ^ 0x36u);
        opad[i] = (uint8_t)(kb ^ 0x5Cu);
    }

    fir_2fa_sha256_init(&ctx);
    fir_2fa_sha256_update(&ctx, ipad, 64u);
    fir_2fa_sha256_update(&ctx, (const uint8_t *)FIR_WM_TARDOS_DOMAIN, sizeof(FIR_WM_TARDOS_DOMAIN));
    fir_2fa_sha256_update(&ctx, bin_id, 32u);
    if (identity && id_len > 0u) {
        fir_2fa_sha256_update(&ctx, (const uint8_t *)identity, id_len);
    }
    fir_2fa_sha256_final(&ctx, inner);

    fir_2fa_sha256_init(&ctx);
    fir_2fa_sha256_update(&ctx, opad, 64u);
    fir_2fa_sha256_update(&ctx, inner, 32u);
    fir_2fa_sha256_final(&ctx, full);

    memcpy(bits16, full, 16u);
    fir_2fa_memzero(ipad, sizeof(ipad));
    fir_2fa_memzero(opad, sizeof(opad));
    fir_2fa_memzero(inner, sizeof(inner));
    fir_2fa_memzero(full, sizeof(full));
    fir_2fa_memzero(&ctx, sizeof(ctx));
}

FIR_X25519_MAYBE_UNUSED
static size_t fir_wm_encode_native_meta(const FirWmMeta *m, uint8_t *out, size_t cap) {
    if (!m || !out || m->bc_count > FIR_WM_MAX_BC_REGIONS || m->tardos_count > FIR_TARDOS_BITS) return 0u;
    int use_v2 = (m->tardos_count > 0u);
    size_t need = 16u + 64u + (size_t)m->bc_count * 8u +
                  (use_v2 ? (4u + (size_t)m->tardos_count * 6u) : 0u);
    if (cap < need) return 0u;

    size_t p = 0u;
    fir_x25519_store_le32(out + p, use_v2 ? FIR_WM_NATIVE_META_MAGIC_V2 : FIR_WM_NATIVE_META_MAGIC); p += 4u;
    fir_x25519_store_le32(out + p, m->valid); p += 4u;
    fir_x25519_store_le32(out + p, m->wm_hdr_off); p += 4u;
    fir_x25519_store_le32(out + p, m->bc_count); p += 4u;
    for (uint32_t i = 0u; i < 4u; i++) {
        fir_x25519_store_le64(out + p, m->base_inv[i]); p += 8u;
    }
    for (uint32_t i = 0u; i < 4u; i++) {
        fir_x25519_store_le64(out + p, m->slot_pad[i]); p += 8u;
    }
    for (uint32_t r = 0u; r < m->bc_count; r++) {
        fir_x25519_store_le32(out + p, m->bc_off[r]); p += 4u;
        fir_x25519_store_le32(out + p, m->bc_len[r]); p += 4u;
    }
    if (use_v2) {
        fir_x25519_store_le32(out + p, m->tardos_count); p += 4u;
        for (uint32_t t = 0u; t < m->tardos_count; t++) {
            fir_x25519_store_le32(out + p, m->tardos_off[t]); p += 4u;
            out[p++] = m->tardos_b0[t];
            out[p++] = m->tardos_b1[t];
        }
    }
    return p;
}

FIR_X25519_MAYBE_UNUSED
static int fir_wm_decode_native_meta(const uint8_t *in, size_t len, FirWmMeta *out) {
    if (!in || !out || len < 80u) return -1;
    uint32_t magic = fir_x25519_load_le32(in + 0u);
    int is_v2 = 0;
    if (magic == FIR_WM_NATIVE_META_MAGIC) {
        is_v2 = 0;
    } else if (magic == FIR_WM_NATIVE_META_MAGIC_V2) {
        is_v2 = 1;
    } else {
        return -1;
    }
    uint32_t valid = fir_x25519_load_le32(in + 4u);
    uint32_t hdr_off = fir_x25519_load_le32(in + 8u);
    uint32_t bc_count = fir_x25519_load_le32(in + 12u);
    if (bc_count > FIR_WM_MAX_BC_REGIONS) return -1;
    size_t base_len = 80u + (size_t)bc_count * 8u;
    uint32_t tardos_count = 0u;
    if (is_v2) {
        if (len < base_len + 4u) return -1;
        tardos_count = fir_x25519_load_le32(in + base_len);
        if (tardos_count > FIR_TARDOS_BITS) return -1;
        if (len != base_len + 4u + (size_t)tardos_count * 6u) return -1;
    } else {
        if (len != base_len) return -1;
    }

    memset(out, 0, sizeof(*out));
    out->valid = valid;
    out->wm_hdr_off = hdr_off;
    out->bc_count = bc_count;
    size_t p = 16u;
    for (uint32_t i = 0u; i < 4u; i++) {
        out->base_inv[i] = fir_x25519_load_le64(in + p); p += 8u;
    }
    for (uint32_t i = 0u; i < 4u; i++) {
        out->slot_pad[i] = fir_x25519_load_le64(in + p); p += 8u;
    }
    for (uint32_t r = 0u; r < bc_count; r++) {
        out->bc_off[r] = fir_x25519_load_le32(in + p); p += 4u;
        out->bc_len[r] = fir_x25519_load_le32(in + p); p += 4u;
    }
    if (is_v2) {
        p += 4u; /* tardos_count */
        out->tardos_count = tardos_count;
        for (uint32_t t = 0u; t < tardos_count; t++) {
            out->tardos_off[t] = fir_x25519_load_le32(in + p); p += 4u;
            out->tardos_b0[t] = in[p++];
            out->tardos_b1[t] = in[p++];
        }
    }
    return 0;
}

FIR_X25519_MAYBE_UNUSED
static int fir_wm_stamp_native_blob_ex(
    uint8_t *blob,
    size_t blob_len,
    const FirWmMeta *m,
    const uint8_t wm_tag[32],
    const uint8_t *tardos_bits_opt
) {
    if (!blob || !m || !wm_tag || !m->valid) return -1;
    if (m->bc_count == 0u || m->bc_count > FIR_WM_MAX_BC_REGIONS) return -1;
    if (m->tardos_count > FIR_TARDOS_BITS) return -1;
    size_t hdr_off = (size_t)m->wm_hdr_off;
    if (hdr_off > blob_len || blob_len - hdr_off < 80u) return -1;

    for (uint32_t r = 0u; r < m->bc_count; r++) {
        size_t roff = (size_t)m->bc_off[r];
        size_t rlen = (size_t)m->bc_len[r];
        if (roff > blob_len || rlen > blob_len - roff) return -1;
        /* Reject overlap with 80-byte watermark header */
        if (rlen > 0u && roff < hdr_off + 80u && hdr_off < roff + rlen) return -1;
    }
    if (m->tardos_count > 0u && tardos_bits_opt != NULL) {
        for (uint32_t t = 0u; t < m->tardos_count; t++) {
            if (m->tardos_off[t] >= m->bc_len[0]) return -1;
        }
    }

    uint64_t old_mask = fir_x25519_load_le64(blob + hdr_off);
    uint64_t new_mask = fir_x25519_load_le64(wm_tag);

    /* Unmask bytecode regions with old_mask */
    if (old_mask != 0ULL) {
        for (uint32_t r = 0u; r < m->bc_count; r++) {
            uint8_t *p = blob + m->bc_off[r];
            uint32_t blen = m->bc_len[r];
            for (uint32_t j = 0u; j < blen; j++) {
                p[j] ^= (uint8_t)((old_mask >> ((j & 7u) * 8u)) & 0xFFu);
            }
        }
    }

    /* Stamp 128-bit Tardos dual-opcode bytes into unmasked bc_pool[0] */
    if (m->tardos_count > 0u && tardos_bits_opt != NULL) {
        uint8_t *bc0 = blob + m->bc_off[0];
        for (uint32_t t = 0u; t < m->tardos_count; t++) {
            uint8_t bit = (uint8_t)((tardos_bits_opt[t >> 3] >> (t & 7u)) & 1u);
            bc0[m->tardos_off[t]] = bit ? m->tardos_b1[t] : m->tardos_b0[t];
        }
    }

    /* Re-mask bytecode regions with new_mask and compute FNV-1a-64 checksum */
    uint64_t chk = 0xCBF29CE484222325ULL;
    for (uint32_t r = 0u; r < m->bc_count; r++) {
        uint8_t *p = blob + m->bc_off[r];
        uint32_t blen = m->bc_len[r];
        for (uint32_t j = 0u; j < blen; j++) {
            p[j] ^= (uint8_t)((new_mask >> ((j & 7u) * 8u)) & 0xFFu);
            chk ^= (uint64_t)p[j];
            chk *= 0x100000001B3ULL;
        }
    }

    fir_x25519_store_le64(blob + hdr_off + 0u, new_mask);
    for (uint32_t i = 0u; i < 4u; i++) {
        uint64_t t_i = fir_x25519_load_le64(wm_tag + (size_t)i * 8u);
        uint64_t w_a = t_i ^ m->slot_pad[i];
        uint64_t w_b = w_a ^ m->base_inv[i];
        fir_x25519_store_le64(blob + hdr_off + (1u + (size_t)i * 2u) * 8u, w_a);
        fir_x25519_store_le64(blob + hdr_off + (2u + (size_t)i * 2u) * 8u, w_b);
    }
    fir_x25519_store_le64(blob + hdr_off + 72u, chk);
    return 0;
}

FIR_X25519_MAYBE_UNUSED
static int fir_wm_stamp_native_blob(
    uint8_t *blob,
    size_t blob_len,
    const FirWmMeta *m,
    const uint8_t wm_tag[32]
) {
    return fir_wm_stamp_native_blob_ex(blob, blob_len, m, wm_tag, NULL);
}

/* Returns 0 if valid & consistent, 1 if partial recovery when partially tampered, -1 on OOB/invalid */
FIR_X25519_MAYBE_UNUSED
static int fir_wm_extract_native_blob(
    const uint8_t *leaked,
    size_t leaked_len,
    const FirWmMeta *m,
    uint8_t wm_tag_out[32]
) {
    if (!leaked || !m || !wm_tag_out || !m->valid) return -1;
    size_t hdr_off = (size_t)m->wm_hdr_off;
    if (hdr_off > leaked_len || leaked_len - hdr_off < 80u) return -1;

    uint64_t hdr_mask = fir_x25519_load_le64(leaked + hdr_off);
    int all_ok = 1;
    for (uint32_t i = 0u; i < 4u; i++) {
        uint64_t w_a = fir_x25519_load_le64(leaked + hdr_off + (1u + (size_t)i * 2u) * 8u);
        uint64_t w_b = fir_x25519_load_le64(leaked + hdr_off + (2u + (size_t)i * 2u) * 8u);
        if ((w_a ^ w_b) != m->base_inv[i]) {
            all_ok = 0;
        }
        uint64_t tag_w = w_a ^ m->slot_pad[i];
        fir_x25519_store_le64(wm_tag_out + (size_t)i * 8u, tag_w);
    }
    uint64_t tag0 = fir_x25519_load_le64(wm_tag_out);
    if (tag0 != hdr_mask) {
        all_ok = 0;
        uint64_t w_b0 = fir_x25519_load_le64(leaked + hdr_off + 16u);
        if (((w_b0 ^ m->base_inv[0]) ^ m->slot_pad[0]) == hdr_mask) {
            fir_x25519_store_le64(wm_tag_out, hdr_mask);
        }
    }
    return all_ok ? 0 : 1;
}

/* Score leaked native PIC blob against candidate 128-bit Tardos codeword. */
FIR_X25519_MAYBE_UNUSED
static int fir_wm_score_native_tardos(
    const uint8_t *leaked,
    size_t leaked_len,
    const FirWmMeta *m,
    const uint8_t cand_bits[16],
    uint32_t *out_matches,
    uint32_t *out_valid,
    int32_t *out_z_x100
) {
    if (!leaked || !m || !cand_bits || !m->valid) return -1;
    if (m->tardos_count == 0u || m->tardos_count > FIR_TARDOS_BITS) return -1;
    if (m->bc_count == 0u || m->bc_count > FIR_WM_MAX_BC_REGIONS) return -1;
    size_t hdr_off = (size_t)m->wm_hdr_off;
    if (hdr_off > leaked_len || leaked_len - hdr_off < 80u) return -1;
    size_t bc0_off = (size_t)m->bc_off[0];
    size_t bc0_len = (size_t)m->bc_len[0];
    if (bc0_off > leaked_len || bc0_len > leaked_len - bc0_off) return -1;

    uint64_t leaked_mask = fir_x25519_load_le64(leaked + hdr_off);
    uint32_t matches = 0u;
    uint32_t valid = 0u;
    for (uint32_t j = 0u; j < m->tardos_count; j++) {
        uint32_t toff = m->tardos_off[j];
        if ((size_t)toff >= bc0_len) return -1;
        uint8_t raw = leaked[bc0_off + (size_t)toff];
        uint8_t unmasked = (uint8_t)(raw ^ (uint8_t)((leaked_mask >> ((toff & 7u) * 8u)) & 0xFFu));
        uint8_t cand_bit = (uint8_t)((cand_bits[j >> 3] >> (j & 7u)) & 1u);
        if (unmasked == m->tardos_b0[j]) {
            valid++;
            if (cand_bit == 0u) matches++;
        } else if (unmasked == m->tardos_b1[j]) {
            valid++;
            if (cand_bit == 1u) matches++;
        }
    }
    if (out_matches) *out_matches = matches;
    if (out_valid) *out_valid = valid;
    if (out_z_x100) *out_z_x100 = fir_wm_compute_z_x100(matches, valid);
    return 0;
}

/* Fixed 10-byte WebAssembly SLEB128 (i64.const) encoder & decoder */
FIR_X25519_MAYBE_UNUSED
static void fir_wasm_encode_sleb64_10(uint64_t v, uint8_t out[10]) {
    for (unsigned i = 0u; i < 9u; i++) {
        out[i] = (uint8_t)(((v >> (i * 7u)) & 0x7Fu) | 0x80u);
    }
    out[9] = ((v >> 63) != 0ULL) ? 0x7Fu : 0x00u;
}

FIR_X25519_MAYBE_UNUSED
static int fir_wasm_decode_sleb64_10(const uint8_t in[10], uint64_t *out) {
    if (!in || !out) return -1;
    uint64_t v = 0ULL;
    for (unsigned i = 0u; i < 9u; i++) {
        if ((in[i] & 0x80u) == 0u) return -1;
        v |= ((uint64_t)(in[i] & 0x7Fu) << (i * 7u));
    }
    if (in[9] == 0x00u) {
        /* non-negative i64: bit 63 is 0 */
    } else if (in[9] == 0x7Fu) {
        v |= (1ULL << 63);
    } else {
        return -1;
    }
    *out = v;
    return 0;
}

FIR_X25519_MAYBE_UNUSED
static size_t fir_wm_encode_wasm_meta(const FirWasmWmMeta *m, uint8_t *out, size_t cap) {
    if (!m || !out || m->slot_count > FIR_WASM_WM_SLOTS || m->tardos_count > FIR_TARDOS_BITS) return 0u;
    int use_v2 = (m->tardos_count > 0u);
    size_t need = 12u + (size_t)m->slot_count * 24u +
                  (use_v2 ? (4u + (size_t)m->tardos_count * 32u) : 0u);
    if (cap < need) return 0u;

    size_t p = 0u;
    fir_x25519_store_le32(out + p, use_v2 ? FIR_WM_WASM_META_MAGIC_V2 : FIR_WM_WASM_META_MAGIC); p += 4u;
    fir_x25519_store_le32(out + p, m->valid); p += 4u;
    fir_x25519_store_le32(out + p, m->slot_count); p += 4u;
    for (uint32_t i = 0u; i < m->slot_count; i++) {
        fir_x25519_store_le32(out + p, m->u_off[i]); p += 4u;
        fir_x25519_store_le32(out + p, m->v_off[i]); p += 4u;
        fir_x25519_store_le64(out + p, m->orig_val[i]); p += 8u;
        fir_x25519_store_le64(out + p, m->slot_pad[i]); p += 8u;
    }
    if (use_v2) {
        fir_x25519_store_le32(out + p, m->tardos_count); p += 4u;
        for (uint32_t t = 0u; t < m->tardos_count; t++) {
            fir_x25519_store_le32(out + p, m->tardos_u_off[t]); p += 4u;
            fir_x25519_store_le32(out + p, m->tardos_v_off[t]); p += 4u;
            fir_x25519_store_le64(out + p, m->tardos_u0[t]); p += 8u;
            fir_x25519_store_le64(out + p, m->tardos_u1[t]); p += 8u;
            fir_x25519_store_le64(out + p, m->tardos_orig[t]); p += 8u;
        }
    }
    return p;
}

FIR_X25519_MAYBE_UNUSED
static int fir_wm_decode_wasm_meta(const uint8_t *in, size_t len, FirWasmWmMeta *out) {
    if (!in || !out || len < 12u) return -1;
    uint32_t magic = fir_x25519_load_le32(in + 0u);
    int is_v2 = 0;
    if (magic == FIR_WM_WASM_META_MAGIC) {
        is_v2 = 0;
    } else if (magic == FIR_WM_WASM_META_MAGIC_V2) {
        is_v2 = 1;
    } else {
        return -1;
    }
    uint32_t valid = fir_x25519_load_le32(in + 4u);
    uint32_t slot_count = fir_x25519_load_le32(in + 8u);
    if (slot_count > FIR_WASM_WM_SLOTS) return -1;
    size_t base_len = 12u + (size_t)slot_count * 24u;
    uint32_t tardos_count = 0u;
    if (is_v2) {
        if (len < base_len + 4u) return -1;
        tardos_count = fir_x25519_load_le32(in + base_len);
        if (tardos_count > FIR_TARDOS_BITS) return -1;
        if (len != base_len + 4u + (size_t)tardos_count * 32u) return -1;
    } else {
        if (len != base_len) return -1;
    }

    memset(out, 0, sizeof(*out));
    out->valid = valid;
    out->slot_count = slot_count;
    size_t p = 12u;
    for (uint32_t i = 0u; i < slot_count; i++) {
        out->u_off[i] = fir_x25519_load_le32(in + p); p += 4u;
        out->v_off[i] = fir_x25519_load_le32(in + p); p += 4u;
        out->orig_val[i] = fir_x25519_load_le64(in + p); p += 8u;
        out->slot_pad[i] = fir_x25519_load_le64(in + p); p += 8u;
    }
    if (is_v2) {
        p += 4u; /* tardos_count */
        out->tardos_count = tardos_count;
        for (uint32_t t = 0u; t < tardos_count; t++) {
            out->tardos_u_off[t] = fir_x25519_load_le32(in + p); p += 4u;
            out->tardos_v_off[t] = fir_x25519_load_le32(in + p); p += 4u;
            out->tardos_u0[t] = fir_x25519_load_le64(in + p); p += 8u;
            out->tardos_u1[t] = fir_x25519_load_le64(in + p); p += 8u;
            out->tardos_orig[t] = fir_x25519_load_le64(in + p); p += 8u;
        }
    }
    return 0;
}

FIR_X25519_MAYBE_UNUSED
static int fir_wm_stamp_wasm_blob_ex(
    uint8_t *wasm,
    size_t wasm_len,
    const FirWasmWmMeta *m,
    const uint8_t wm_tag[32],
    const uint8_t *tardos_bits_opt
) {
    if (!wasm || !m || !wm_tag || !m->valid) return -1;
    if (m->slot_count == 0u || m->slot_count > FIR_WASM_WM_SLOTS) return -1;
    if (m->tardos_count > FIR_TARDOS_BITS) return -1;

    for (uint32_t i = 0u; i < m->slot_count; i++) {
        if ((size_t)m->u_off[i] > wasm_len || wasm_len - (size_t)m->u_off[i] < 10u) return -1;
        if ((size_t)m->v_off[i] > wasm_len || wasm_len - (size_t)m->v_off[i] < 10u) return -1;
    }
    if (m->tardos_count > 0u && tardos_bits_opt != NULL) {
        for (uint32_t t = 0u; t < m->tardos_count; t++) {
            if ((size_t)m->tardos_u_off[t] > wasm_len || wasm_len - (size_t)m->tardos_u_off[t] < 10u) return -1;
            if ((size_t)m->tardos_v_off[t] > wasm_len || wasm_len - (size_t)m->tardos_v_off[t] < 10u) return -1;
        }
    }

    for (uint32_t i = 0u; i < m->slot_count; i++) {
        uint64_t t_i = fir_x25519_load_le64(wm_tag + (size_t)(i % 4u) * 8u);
        uint64_t u = t_i ^ m->slot_pad[i];
        uint64_t v = m->orig_val[i] ^ u;
        fir_wasm_encode_sleb64_10(u, wasm + m->u_off[i]);
        fir_wasm_encode_sleb64_10(v, wasm + m->v_off[i]);
    }
    if (m->tardos_count > 0u && tardos_bits_opt != NULL) {
        for (uint32_t t = 0u; t < m->tardos_count; t++) {
            uint8_t bit = (uint8_t)((tardos_bits_opt[t >> 3] >> (t & 7u)) & 1u);
            uint64_t u = bit ? m->tardos_u1[t] : m->tardos_u0[t];
            uint64_t v = m->tardos_orig[t] ^ u;
            fir_wasm_encode_sleb64_10(u, wasm + m->tardos_u_off[t]);
            fir_wasm_encode_sleb64_10(v, wasm + m->tardos_v_off[t]);
        }
    }
    return 0;
}

FIR_X25519_MAYBE_UNUSED
static int fir_wm_stamp_wasm_blob(
    uint8_t *wasm,
    size_t wasm_len,
    const FirWasmWmMeta *m,
    const uint8_t wm_tag[32]
) {
    return fir_wm_stamp_wasm_blob_ex(wasm, wasm_len, m, wm_tag, NULL);
}

FIR_X25519_MAYBE_UNUSED
static int fir_wm_extract_wasm_blob(
    const uint8_t *leaked,
    size_t leaked_len,
    const FirWasmWmMeta *m,
    uint8_t wm_tag_out[32]
) {
    if (!leaked || !m || !wm_tag_out || !m->valid) return -1;
    if (m->slot_count == 0u || m->slot_count > FIR_WASM_WM_SLOTS) return -1;

    memset(wm_tag_out, 0, 32u);
    int all_ok = 1;
    for (uint32_t i = 0u; i < m->slot_count; i++) {
        if ((size_t)m->u_off[i] > leaked_len || leaked_len - (size_t)m->u_off[i] < 10u) return -1;
        if ((size_t)m->v_off[i] > leaked_len || leaked_len - (size_t)m->v_off[i] < 10u) return -1;
        uint64_t u = 0ULL, v = 0ULL;
        if (fir_wasm_decode_sleb64_10(leaked + m->u_off[i], &u) != 0) return -1;
        if (fir_wasm_decode_sleb64_10(leaked + m->v_off[i], &v) != 0) return -1;
        if ((u ^ v) != m->orig_val[i]) {
            all_ok = 0;
        }
        uint64_t wm_u64 = u ^ m->slot_pad[i];
        fir_x25519_store_le64(wm_tag_out + (size_t)(i % 4u) * 8u, wm_u64);
    }
    return all_ok ? 0 : 1;
}

/* Score leaked WASM binary against candidate 128-bit Tardos codeword. */
FIR_X25519_MAYBE_UNUSED
static int fir_wm_score_wasm_tardos(
    const uint8_t *leaked,
    size_t leaked_len,
    const FirWasmWmMeta *m,
    const uint8_t cand_bits[16],
    uint32_t *out_matches,
    uint32_t *out_valid,
    int32_t *out_z_x100
) {
    if (!leaked || !m || !cand_bits || !m->valid) return -1;
    if (m->tardos_count == 0u || m->tardos_count > FIR_TARDOS_BITS) return -1;

    uint32_t matches = 0u;
    uint32_t valid = 0u;
    for (uint32_t j = 0u; j < m->tardos_count; j++) {
        if ((size_t)m->tardos_u_off[j] > leaked_len || leaked_len - (size_t)m->tardos_u_off[j] < 10u) return -1;
        if ((size_t)m->tardos_v_off[j] > leaked_len || leaked_len - (size_t)m->tardos_v_off[j] < 10u) return -1;
        uint64_t u = 0ULL, v = 0ULL;
        if (fir_wasm_decode_sleb64_10(leaked + m->tardos_u_off[j], &u) != 0) continue;
        if (fir_wasm_decode_sleb64_10(leaked + m->tardos_v_off[j], &v) != 0) continue;
        if ((u ^ v) != m->tardos_orig[j]) continue;
        uint8_t cand_bit = (uint8_t)((cand_bits[j >> 3] >> (j & 7u)) & 1u);
        if (u == m->tardos_u0[j]) {
            valid++;
            if (cand_bit == 0u) matches++;
        } else if (u == m->tardos_u1[j]) {
            valid++;
            if (cand_bit == 1u) matches++;
        }
    }
    if (out_matches) *out_matches = matches;
    if (out_valid) *out_valid = valid;
    if (out_z_x100) *out_z_x100 = fir_wm_compute_z_x100(matches, valid);
    return 0;
}

#endif /* FIR_X25519_C_INCLUDED */
