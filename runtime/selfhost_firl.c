/*
 * JUDECCA self-hosted FIR3 AEAD Shield, X25519 V3 Lease / Enclave RPC
 * server & client driver module, and experimental PE32+/ARM64 stub emitter.
 *
 * Included by runtime/selfhost_driver.c when JUDECCA_RUNTIME_ONLY is not set.
 * Cryptographic primitives (X25519, HKDF-SHA256, AEAD, Enclave VM) come from
 * runtime/fir_x25519.c and runtime/fir_2fa.c (libc-only, zero external deps).
 */

#include <arpa/inet.h>
#include <ctype.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <poll.h>
#include <sys/time.h>
#include <time.h>

#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif

static char g_fir_wasm_forge_seed[128];
static uint64_t g_fir_driver_isa_seed = 0;
static int g_fir_driver_has_isa_seed = 0;

static int firl_is_surface_ext(const char *path) {
    if (!path) return 0;
    const char *base = strrchr(path, '/');
    const char *base_bs = strrchr(path, '\\');
    if (base_bs && (!base || base_bs > base)) base = base_bs;
    base = base ? (base + 1) : path;
    const char *ext = strrchr(base, '.');
    if (!ext) return 0;
#if FIR_VARIANT_ACTIVE
    if (fir_var_has_ext_ci(path, FIR_VAR_EXT) || fir_var_has_ext_ci(path, FIR_VAR_WASM_EXT)) {
        return 1;
    }
#endif
    if ((ext[1] == 'j' || ext[1] == 'J') &&
        (ext[2] == 'd' || ext[2] == 'D') &&
        (ext[3] == 's' || ext[3] == 'S') &&
        ext[4] == '\0') {
        return 1;
    }
    if ((ext[1] == 'j' || ext[1] == 'J') &&
        (ext[2] == 'j' || ext[2] == 'J') &&
        (ext[3] == 's' || ext[3] == 'S') &&
        ext[4] == '\0') {
        return 1;
    }
    return 0;
}

/* Pure JUDECCA entrypoints linked from compiler.o and ext.o. */
extern void judecca_fn_compile_program_native(void) __attribute__((weak));
extern void judecca_fn_speck128_encrypt_block(void) __attribute__((weak));
extern void judecca_fn_speck128_ctr_xor(void) __attribute__((weak));
extern void judecca_fn_speck128_mac64(void) __attribute__((weak));
extern void judecca_fn_fir_split_key_4shares(void) __attribute__((weak));
extern void judecca_fn_fir_pack_fir2_container(void) __attribute__((weak));
extern void judecca_fn_fir_emit_pe64_exe(void) __attribute__((weak));
extern void judecca_fn_arm64_emit_elf64_fir2(void) __attribute__((weak));
extern void judecca_fn_arm64_emit_macho_fir2(void) __attribute__((weak));

static JudeccaRet firl_call_judecca_3(
    void *fn,
    NativeMemoryContext *ctx,
    uint64_t arg0,
    uint64_t arg1,
    uint64_t arg2
) {
    JudeccaRet ret;
    register uint64_t r_fn __asm__("r10") = (uint64_t)(uintptr_t)fn;
    register uint64_t r_ctx __asm__("r11") = (uint64_t)(uintptr_t)ctx;
    uint64_t rdx_io = arg2;
    __asm__ volatile(
        "mov %%r11, %%r12\n\t"
        "call *%%r10\n\t"
        : "=a"(ret.rax), "+d"(rdx_io), "+D"(arg0), "+S"(arg1), "+r"(r_fn), "+r"(r_ctx)
        :
        : "rcx", "r8", "r9", "r12", "memory", "cc"
    );
    ret.rdx = rdx_io;
    return ret;
}

static uint64_t firl_rd64_le(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) {
        v |= ((uint64_t)p[i]) << (i * 8);
    }
    return v;
}

static void firl_wr16_le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static void firl_wr32_le(uint8_t *p, uint32_t v) {
    for (int i = 0; i < 4; i++) {
        p[i] = (uint8_t)((v >> (i * 8)) & 0xffu);
    }
}

static void firl_wr64_le(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) {
        p[i] = (uint8_t)((v >> (i * 8)) & 0xffu);
    }
}

static void firl_fill_random(uint8_t *buf, size_t n) {
    if (n == 0) return;
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "judecca-selfhost: fatal: open(/dev/urandom) failed: %s\n", strerror(errno));
        exit(1);
    }
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, buf + got, n - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (r == 0) break;
        got += (size_t)r;
    }
    close(fd);
    if (got != n) {
        fprintf(stderr, "judecca-selfhost: fatal: short read from /dev/urandom\n");
        exit(1);
    }
}

static uint64_t firl_rand_u64(void) {
    uint8_t b[8];
    firl_fill_random(b, sizeof(b));
    uint64_t v = firl_rd64_le(b);
    fir_2fa_memzero(b, sizeof(b));
    return v;
}

static void firl_wipe_and_unlink(const char *file_path) {
    if (!file_path || !file_path[0]) return;
    int fd = open(file_path, O_WRONLY | O_NOFOLLOW);
    if (fd >= 0) {
        struct stat st;
        if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0 && st.st_size <= (16L << 20)) {
            uint8_t zbuf[512];
            memset(zbuf, 0, sizeof(zbuf));
            off_t rem = st.st_size;
            while (rem > 0) {
                size_t chunk = (rem > (off_t)sizeof(zbuf)) ? sizeof(zbuf) : (size_t)rem;
                ssize_t w = write(fd, zbuf, chunk);
                if (w <= 0) break;
                rem -= (off_t)w;
            }
        }
        close(fd);
    }
    unlink(file_path);
}

/* Derive per-binary 32-byte key: HMAC-SHA256(master_key, "JUDECCA-BIN-KEY-V3\0" (19B) || bin_id[32]). */
static void firl_derive_bin_key(const uint8_t master_key[32], const uint8_t bin_id[32], uint8_t k_bin_out[32]) {
    static const uint8_t label[19] = {
        'J','U','D','E','C','C','A','-','B','I','N','-','K','E','Y','-','V','3',0
    };
    uint8_t msg[51];
    memcpy(msg, label, 19u);
    memcpy(msg + 19u, bin_id, 32u);
    fir_2fa_hmac_sha256(master_key, 32u, msg, 51u, k_bin_out);
    fir_2fa_memzero(msg, sizeof(msg));
}

/* Derive per-binary 32-byte execution key K_ext for --external-key at build time
 * (domain-separated from --fir-lease so customers never receive the input master key):
 * K_ext = HMAC-SHA256(input_key, "JUDECCA-EXT-KEY-V3\0" (19B) || bin_id[32]). */
static void firl_derive_ext_key(const uint8_t input_key[32], const uint8_t bin_id[32], uint8_t k_ext_out[32]) {
    static const uint8_t label[19] = {
        'J','U','D','E','C','C','A','-','E','X','T','-','K','E','Y','-','V','3',0
    };
    uint8_t msg[51];
    memcpy(msg, label, 19u);
    memcpy(msg + 19u, bin_id, 32u);
    fir_2fa_hmac_sha256(input_key, 32u, msg, 51u, k_ext_out);
    fir_2fa_memzero(msg, sizeof(msg));
}

/* Derive 32-byte .firsrv v3 enclave signing/verification key from a 32-byte master key:
 * HMAC-SHA256(key32, "JUDECCA-ENCLAVE-SIGN-V3\0" (24B)). */
static void firl_derive_enclave_sign_key(const uint8_t key32[32], uint8_t out[32]) {
    static const uint8_t label[24] = {
        'J','U','D','E','C','C','A','-','E','N','C','L','A','V','E','-','S','I','G','N','-','V','3',0
    };
    fir_2fa_hmac_sha256(key32, 32u, label, sizeof(label), out);
}

/* Generate unique 32-byte bin_id = SHA-256(in_bytes || 16B urandom). */
static void firl_compute_bin_id(const uint8_t *in_bytes, size_t in_len, uint8_t bin_id_out[32]) {
    uint8_t rand16[16];
    firl_fill_random(rand16, sizeof(rand16));
    fir_2fa_sha256_ctx ctx;
    fir_2fa_sha256_init(&ctx);
    if (in_bytes && in_len > 0u) {
        fir_2fa_sha256_update(&ctx, in_bytes, in_len);
    }
    fir_2fa_sha256_update(&ctx, rand16, sizeof(rand16));
    fir_2fa_sha256_final(&ctx, bin_id_out);
    fir_2fa_memzero(rand16, sizeof(rand16));
}

/* Write a single KEY=HEX64 secret line to path with mode 0600 (O_NOFOLLOW + fchmod + fsync),
 * zero-wiping all buffers and printing ZERO secret bytes to stderr. */
static int firl_write_secret_file(const char *path, const char *key_name, const char *hex64) {
    if (!path || !path[0] || !key_name || !key_name[0] || !hex64 || !hex64[0]) {
        fprintf(stderr, "error: invalid --key-out arguments\n");
        return -1;
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        fprintf(stderr, "error: failed to open --key-out '%s': %s\n", path, strerror(errno));
        return -1;
    }
    if (fchmod(fd, 0600) != 0) {
        fprintf(stderr, "error: failed to set mode 0600 on '%s': %s\n", path, strerror(errno));
        close(fd);
        return -1;
    }
    char line[256];
    memset(line, 0, sizeof(line));
    int n = snprintf(line, sizeof(line), "%s=%s\n", key_name, hex64);
    if (n <= 0 || (size_t)n >= sizeof(line)) {
        fir_2fa_memzero(line, sizeof(line));
        close(fd);
        fprintf(stderr, "error: secret line exceeds buffer for '%s'\n", path);
        return -1;
    }
    size_t total = (size_t)n;
    size_t off = 0u;
    while (off < total) {
        ssize_t w = write(fd, line + off, total - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            fir_2fa_memzero(line, sizeof(line));
            close(fd);
            fprintf(stderr, "error: failed writing --key-out '%s': %s\n", path, strerror(errno));
            return -1;
        }
        if (w == 0) {
            fir_2fa_memzero(line, sizeof(line));
            close(fd);
            fprintf(stderr, "error: short write to --key-out '%s'\n", path);
            return -1;
        }
        off += (size_t)w;
    }
    fir_2fa_memzero(line, sizeof(line));
    if (fsync(fd) != 0) {
        fprintf(stderr, "error: fsync failed on --key-out '%s': %s\n", path, strerror(errno));
        close(fd);
        return -1;
    }
    if (close(fd) != 0) {
        fprintf(stderr, "error: close failed on --key-out '%s': %s\n", path, strerror(errno));
        return -1;
    }
    fprintf(stderr, "[judecca] wrote %s to %s (mode 0600)\n", key_name, path);
    fflush(stderr);
    return 0;
}

/* Pure JUDECCA Speck128/128 wrappers (used only by experimental non-Linux stub targets). */
static int firl_jud_speck_block(
    const uint64_t k[2],
    uint64_t pt0,
    uint64_t pt1,
    uint64_t out[2]
) {
    if (judecca_fn_speck128_encrypt_block == NULL) return -1;
    NativeMemoryContext ctx;
    ctx_init(&ctx);
    JudeccaRet r = call_judecca_4(
        (void *)judecca_fn_speck128_encrypt_block,
        &ctx,
        k[0],
        k[1],
        pt0,
        pt1
    );
    if (r.rdx != 0) {
        ctx_destroy(&ctx);
        return -1;
    }
    MemSlot *slot = ctx_resolve(&ctx, r.rax);
    if (!slot || slot->len != 16) {
        ctx_destroy(&ctx);
        return -1;
    }
    out[0] = firl_rd64_le(slot->data);
    out[1] = firl_rd64_le(slot->data + 8);
    ctx_destroy(&ctx);
    return 0;
}

static int firl_jud_speck_ctr(
    const uint64_t k[2],
    uint64_t nonce,
    const uint8_t *in_buf,
    size_t in_len,
    uint8_t **out_buf,
    size_t *out_len
) {
    if (judecca_fn_speck128_ctr_xor == NULL) return -1;
    NativeMemoryContext ctx;
    ctx_init(&ctx);
    uint64_t h = ctx_alloc_bytes(&ctx, in_buf, in_len);
    if (h == UINT64_MAX) {
        ctx_destroy(&ctx);
        return -1;
    }
    JudeccaRet r = call_judecca_4(
        (void *)judecca_fn_speck128_ctr_xor,
        &ctx,
        k[0],
        k[1],
        nonce,
        h
    );
    if (r.rdx != 0) {
        ctx_destroy(&ctx);
        return -1;
    }
    MemSlot *slot = ctx_resolve(&ctx, r.rax);
    if (!slot || slot->len != in_len) {
        ctx_destroy(&ctx);
        return -1;
    }
    uint8_t *copy = (uint8_t *)malloc(slot->len > 0 ? slot->len : 1);
    if (!copy) {
        ctx_destroy(&ctx);
        return -1;
    }
    if (slot->len > 0) memcpy(copy, slot->data, slot->len);
    *out_buf = copy;
    *out_len = slot->len;
    ctx_destroy(&ctx);
    return 0;
}

static int firl_jud_speck_mac64(
    const uint64_t k[2],
    uint16_t fn_id,
    const uint8_t *data,
    size_t len,
    uint64_t *out_tag
) {
    if (judecca_fn_speck128_mac64 == NULL) return -1;
    NativeMemoryContext ctx;
    ctx_init(&ctx);
    uint64_t h = ctx_alloc_bytes(&ctx, data, len);
    if (h == UINT64_MAX) {
        ctx_destroy(&ctx);
        return -1;
    }
    JudeccaRet r = call_judecca_4(
        (void *)judecca_fn_speck128_mac64,
        &ctx,
        k[0],
        k[1],
        (uint64_t)fn_id,
        h
    );
    if (r.rdx != 0) {
        ctx_destroy(&ctx);
        return -1;
    }
    *out_tag = r.rax;
    ctx_destroy(&ctx);
    return 0;
}

static int firl_jud_split_4shares(
    const uint64_t k[2],
    uint64_t seed,
    uint8_t out_shares[72]
) {
    if (judecca_fn_fir_split_key_4shares == NULL) return -1;
    NativeMemoryContext ctx;
    ctx_init(&ctx);
    JudeccaRet r = firl_call_judecca_3(
        (void *)judecca_fn_fir_split_key_4shares,
        &ctx,
        k[0],
        k[1],
        seed
    );
    if (r.rdx != 0) {
        ctx_destroy(&ctx);
        return -1;
    }
    MemSlot *slot = ctx_resolve(&ctx, r.rax);
    if (!slot || slot->len != 72) {
        ctx_destroy(&ctx);
        return -1;
    }
    memcpy(out_shares, slot->data, 72);
    ctx_destroy(&ctx);
    return 0;
}

static int firl_parse_host_port(
    const char *spec,
    char *host_out,
    size_t host_cap,
    uint16_t *port_out
) {
    if (!spec || !spec[0]) return -1;
    const char *colon = strrchr(spec, ':');
    if (!colon) return -1;
    size_t hlen = (size_t)(colon - spec);
    if (hlen >= host_cap) return -1;
    if (hlen == 0) {
        snprintf(host_out, host_cap, "127.0.0.1");
    } else {
        memcpy(host_out, spec, hlen);
        host_out[hlen] = '\0';
    }
    if (strcmp(host_out, "localhost") != 0) {
        struct in_addr ipv4_chk;
        if (inet_pton(AF_INET, host_out, &ipv4_chk) != 1) {
            return -1;
        }
    }
    char *endp = NULL;
    long p = strtol(colon + 1, &endp, 10);
    if (!endp || *endp != '\0' || p < 0 || p > 65535) return -1;
    *port_out = (uint16_t)p;
    return 0;
}

/* =========================================================================
 * firl-keygen: X25519 Server Keypair Generator
 * ========================================================================= */

static int cmd_firl_keygen(int argc, char **argv) {
    if (argc > 2) {
        fprintf(stderr, "Usage: %s firl-keygen\n", argv[0]);
        return 2;
    }
    uint8_t priv[32];
    uint8_t pub[32];
    char priv_hex[65];
    char pub_hex[65];

    firl_fill_random(priv, sizeof(priv));
    fir_x25519_public(pub, priv);
    if (fir_2fa_hex_encode(priv, sizeof(priv), priv_hex, sizeof(priv_hex)) != 0 ||
        fir_2fa_hex_encode(pub, sizeof(pub), pub_hex, sizeof(pub_hex)) != 0) {
        fir_2fa_memzero(priv, sizeof(priv));
        fir_2fa_memzero(pub, sizeof(pub));
        fir_2fa_memzero(priv_hex, sizeof(priv_hex));
        fir_2fa_memzero(pub_hex, sizeof(pub_hex));
        return 1;
    }
    printf("FIRL_SERVER_KEY_HEX=%s\nFIRL_SERVER_PUB_HEX=%s\n", priv_hex, pub_hex);
    fflush(stdout);

    fir_2fa_memzero(priv, sizeof(priv));
    fir_2fa_memzero(pub, sizeof(pub));
    fir_2fa_memzero(priv_hex, sizeof(priv_hex));
    fir_2fa_memzero(pub_hex, sizeof(pub_hex));
    return 0;
}

/* =========================================================================
 * Per-User Token Authentication (bin_id-Bound ACL) & Hot-Reload File Support
 * ========================================================================= */

enum {
    FIRL_MAX_CLI_TOKENS = 64,
    FIRL_MAX_TOKEN_LEN = 256,
    FIRL_MAX_BIN_IDS_PER_TOKEN = 16,
    FIRL_MAX_TOKEN_FILE_BYTES = 65536,
    FIRL_MAX_ALLOW_FNS = 64
};

typedef struct {
    uint8_t bytes[FIRL_MAX_TOKEN_LEN];
    size_t len;
    uint8_t full_bytes[FIRL_MAX_TOKEN_LEN];
    size_t full_len;
    uint8_t bin_ids[FIRL_MAX_BIN_IDS_PER_TOKEN][32];
    size_t bin_id_count;
    int wildcard;   /* 1 if explicit @* */
    int is_unbound; /* 1 if bare token with no '@' suffix */
} FirlUserToken;

typedef struct {
    FirlUserToken static_tokens[FIRL_MAX_CLI_TOKENS];
    size_t static_count;
    const char *tokens_file;
    int allow_unbound;
    int has_wildcard;
    int file_wildcard_warned;
    int have_file_stat;
    time_t file_mtime_sec;
    long file_mtime_nsec;
    off_t file_size;
    ino_t file_ino;
} FirlAuthConfig;

typedef struct {
    uint32_t ids[FIRL_MAX_ALLOW_FNS];
    size_t count;
} FirlFnAllowlist;

static int firl_parse_hex32_quiet(const char *s, size_t len, uint8_t out[32]) {
    if (!s || len != 64u) return -1;
    for (size_t i = 0; i < 32u; i++) {
        int hi = hex_nibble(s[i * 2u]);
        int lo = hex_nibble(s[i * 2u + 1u]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static int firl_parse_u32_strict(const char *s, uint32_t *out) {
    if (!s || !out || s[0] < '0' || s[0] > '9') return 0;
    int base = 10;
    const char *p = s;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        base = 16;
        p = s + 2;
        if (*p == '\0') return 0;
    }
    errno = 0;
    char *end = NULL;
    unsigned long long v = strtoull(p, &end, base);
    if (errno != 0 || !end || *end != '\0' || v > 0xFFFFFFFFULL) return 0;
    *out = (uint32_t)v;
    return 1;
}

static int firl_fn_is_allowed(const FirlFnAllowlist *al, uint32_t fn_id) {
    if (!al || al->count == 0u) return 1;
    for (size_t i = 0; i < al->count; i++) {
        if (al->ids[i] == fn_id) return 1;
    }
    return 0;
}

/* Parse a single token ACL entry:
 *   <token>@<64-hex-bin_id>[,<64-hex-bin_id>...]   (up to 16 bin_ids)
 *   <user>:<token>@<64-hex-bin_id>[,...]
 *   <token>@*  or  <user>:<token>@*                (explicit wildcard)
 *   <token>    or  <user>:<token>                  (unbound; flagged in out->is_unbound)
 * Returns 0 on valid parse, -1 on syntax/length/hex/count error. */
static int firl_auth_parse_entry(const char *raw, size_t raw_len, FirlUserToken *out) {
    if (!raw || !out) return -1;
    memset(out, 0, sizeof(*out));

    while (raw_len > 0u && (*raw == ' ' || *raw == '\t' || *raw == '\r' || *raw == '\n')) {
        raw++;
        raw_len--;
    }
    while (raw_len > 0u &&
           (raw[raw_len - 1u] == ' ' || raw[raw_len - 1u] == '\t' ||
            raw[raw_len - 1u] == '\r' || raw[raw_len - 1u] == '\n')) {
        raw_len--;
    }
    if (raw_len == 0u) return -1;

    const char *at = NULL;
    for (size_t i = raw_len; i > 0u; i--) {
        if (raw[i - 1u] == '@') {
            at = raw + (i - 1u);
            break;
        }
    }

    const char *lhs = raw;
    size_t lhs_len = raw_len;
    if (at != NULL) {
        lhs_len = (size_t)(at - raw);
        const char *rhs = at + 1u;
        size_t rhs_len = raw_len - lhs_len - 1u;
        while (rhs_len > 0u && (*rhs == ' ' || *rhs == '\t')) {
            rhs++;
            rhs_len--;
        }
        while (rhs_len > 0u && (rhs[rhs_len - 1u] == ' ' || rhs[rhs_len - 1u] == '\t')) {
            rhs_len--;
        }
        if (lhs_len == 0u || rhs_len == 0u) return -1;

        if (rhs_len == 1u && rhs[0] == '*') {
            out->wildcard = 1;
            out->is_unbound = 0;
        } else {
            const char *p = rhs;
            const char *rhs_end = rhs + rhs_len;
            while (p <= rhs_end) {
                const char *comma = (const char *)memchr(p, ',', (size_t)(rhs_end - p));
                const char *item_end = comma ? comma : rhs_end;
                const char *is = p;
                const char *ie = item_end;
                while (is < ie && (*is == ' ' || *is == '\t')) is++;
                while (ie > is && (ie[-1] == ' ' || ie[-1] == '\t')) ie--;
                if (ie == is) {
                    fir_2fa_memzero(out, sizeof(*out));
                    return -1;
                }
                if (out->bin_id_count >= FIRL_MAX_BIN_IDS_PER_TOKEN) {
                    fir_2fa_memzero(out, sizeof(*out));
                    return -1;
                }
                if (firl_parse_hex32_quiet(is, (size_t)(ie - is), out->bin_ids[out->bin_id_count]) != 0) {
                    fir_2fa_memzero(out, sizeof(*out));
                    return -1;
                }
                out->bin_id_count++;
                if (!comma) break;
                p = comma + 1;
            }
            if (out->bin_id_count == 0u) {
                fir_2fa_memzero(out, sizeof(*out));
                return -1;
            }
            out->wildcard = 0;
            out->is_unbound = 0;
        }
    } else {
        out->wildcard = 0;
        out->is_unbound = 1;
    }

    const char *colon = (const char *)memchr(lhs, ':', lhs_len);
    if (colon && colon > lhs && (size_t)(colon - lhs) + 1u < lhs_len) {
        const char *after = colon + 1u;
        size_t after_len = lhs_len - (size_t)(after - lhs);
        if (after_len < 1u || after_len > FIRL_MAX_TOKEN_LEN) {
            fir_2fa_memzero(out, sizeof(*out));
            return -1;
        }
        memcpy(out->bytes, after, after_len);
        out->len = after_len;
        if (lhs_len <= FIRL_MAX_TOKEN_LEN) {
            memcpy(out->full_bytes, lhs, lhs_len);
            out->full_len = lhs_len;
        }
    } else {
        if (lhs_len < 1u || lhs_len > FIRL_MAX_TOKEN_LEN) {
            fir_2fa_memzero(out, sizeof(*out));
            return -1;
        }
        memcpy(out->bytes, lhs, lhs_len);
        out->len = lhs_len;
        out->full_len = 0u;
    }
    return 0;
}

static int firl_auth_add_static(FirlAuthConfig *cfg, const char *tok, size_t len) {
    if (!cfg || !tok || len < 1u) return -1;
    if (cfg->static_count >= FIRL_MAX_CLI_TOKENS) return -2;
    FirlUserToken *slot = &cfg->static_tokens[cfg->static_count];
    if (firl_auth_parse_entry(tok, len, slot) != 0) {
        fir_2fa_memzero(slot, sizeof(*slot));
        return -1;
    }
    if (slot->wildcard) {
        cfg->has_wildcard = 1;
    }
    cfg->static_count++;
    return 0;
}

/* Parse FIRL_USER_TOKENS env var:
 * Entries are separated by ';' or newline; ',' also separates entries when
 * not inside '@hex,hex' (i.e., either before any '@' in the current entry,
 * or when the next comma-delimited piece contains '@' or ':'). */
static int firl_auth_add_env(FirlAuthConfig *cfg, const char *raw) {
    if (!raw || !raw[0]) return 0;
    const char *p = raw;
    while (*p != '\0') {
        const char *seg_start = p;
        while (*p != '\0' && *p != ';' && *p != '\n' && *p != '\r') p++;
        const char *seg_end = p;
        if (*p != '\0') p++;

        const char *cur_start = seg_start;
        int seen_at = 0;
        for (const char *q = seg_start; q <= seg_end; q++) {
            int split = 0;
            if (q == seg_end) {
                split = 1;
            } else if (*q == '@') {
                seen_at = 1;
            } else if (*q == ',') {
                if (!seen_at) {
                    split = 1;
                } else {
                    const char *next_start = q + 1;
                    const char *next_comma = (const char *)memchr(next_start, ',', (size_t)(seg_end - next_start));
                    const char *next_end = next_comma ? next_comma : seg_end;
                    int next_has_delim = 0;
                    for (const char *r = next_start; r < next_end; r++) {
                        if (*r == '@' || *r == ':') {
                            next_has_delim = 1;
                            break;
                        }
                    }
                    if (next_has_delim) {
                        split = 1;
                    }
                }
            }
            if (split) {
                const char *es = cur_start;
                const char *ee = q;
                while (es < ee && (*es == ' ' || *es == '\t')) es++;
                while (ee > es && (ee[-1] == ' ' || ee[-1] == '\t')) ee--;
                if (ee > es && *es != '#') {
                    int rc = firl_auth_add_static(cfg, es, (size_t)(ee - es));
                    if (rc != 0) return rc;
                }
                cur_start = q + 1;
                seen_at = 0;
            }
        }
    }
    return 0;
}

static int firl_auth_entry_matches(
    const FirlUserToken *entry,
    const uint8_t *req_tok,
    size_t req_len,
    const uint8_t req_bin_id[32],
    int allow_unbound
) {
    int tok_ok = 0;
    if (entry->len == req_len && fir_2fa_ct_eq(entry->bytes, req_tok, req_len)) {
        tok_ok = 1;
    }
    if (entry->full_len > 0u && entry->full_len == req_len &&
        fir_2fa_ct_eq(entry->full_bytes, req_tok, req_len)) {
        tok_ok = 1;
    }

    int bin_ok = 0;
    if (entry->wildcard) {
        bin_ok = 1;
    } else if (entry->is_unbound) {
        bin_ok = allow_unbound ? 1 : 0;
    } else if (req_bin_id) {
        for (size_t j = 0; j < entry->bin_id_count; j++) {
            bin_ok |= fir_2fa_ct_eq(entry->bin_ids[j], req_bin_id, 32u);
        }
    }
    return (tok_ok && bin_ok) ? 1 : 0;
}

/* Scan tokens file (re-read every call so revocations and bin_id ACL edits take effect immediately).
 * If req_tok != NULL && req_bin_id != NULL, checks constant-time match of both token and bin_id ACL.
 * Returns 1 if matched, 0 if not matched, -1 if file could not be read. */
static int firl_auth_scan_file(
    const char *path,
    const uint8_t *req_tok,
    size_t req_len,
    const uint8_t *req_bin_id,
    int allow_unbound,
    size_t *out_count,
    int *out_has_wildcard,
    int *out_has_unbound,
    int *out_has_malformed,
    struct stat *out_stat,
    uint8_t *matched_tok_out,
    size_t matched_tok_cap,
    size_t *matched_tok_len_out
) {
    if (out_count) *out_count = 0u;
    if (out_has_wildcard) *out_has_wildcard = 0;
    if (out_has_unbound) *out_has_unbound = 0;
    if (out_has_malformed) *out_has_malformed = 0;
    if (!path || !path[0]) return 0;

    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 ||
        (size_t)st.st_size > FIRL_MAX_TOKEN_FILE_BYTES) {
        close(fd);
        return -1;
    }
    if (out_stat) *out_stat = st;

    size_t flen = (size_t)st.st_size;
    uint8_t *buf = (uint8_t *)malloc(flen + 1u);
    if (!buf) {
        close(fd);
        return -1;
    }
    size_t got = 0u;
    while (got < flen) {
        ssize_t r = read(fd, buf + got, flen - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            fir_2fa_memzero(buf, flen + 1u);
            free(buf);
            close(fd);
            return -1;
        }
        if (r == 0) break;
        got += (size_t)r;
    }
    close(fd);
    buf[got] = '\0';

    int matched = 0;
    size_t valid_count = 0u;
    FirlUserToken entry;
    memset(&entry, 0, sizeof(entry));

    size_t pos = 0u;
    while (pos < got) {
        size_t line_start = pos;
        while (pos < got && buf[pos] != '\n') pos++;
        size_t line_end = pos;
        if (pos < got && buf[pos] == '\n') pos++;

        while (line_start < line_end &&
               (buf[line_start] == ' ' || buf[line_start] == '\t' || buf[line_start] == '\r')) {
            line_start++;
        }
        while (line_end > line_start &&
               (buf[line_end - 1u] == ' ' || buf[line_end - 1u] == '\t' || buf[line_end - 1u] == '\r')) {
            line_end--;
        }
        size_t llen = line_end - line_start;
        if (llen == 0u || buf[line_start] == '#') continue;

        if (firl_auth_parse_entry((const char *)(buf + line_start), llen, &entry) != 0) {
            if (out_has_malformed) *out_has_malformed = 1;
            continue;
        }
        if (entry.is_unbound) {
            if (out_has_unbound) *out_has_unbound = 1;
            if (!allow_unbound) continue;
        }
        if (entry.wildcard) {
            if (out_has_wildcard) *out_has_wildcard = 1;
        }
        valid_count++;
        if (req_tok && req_bin_id) {
            if (firl_auth_entry_matches(&entry, req_tok, req_len, req_bin_id, allow_unbound)) {
                matched = 1;
                if (matched_tok_out && matched_tok_len_out && entry.len > 0u && entry.len <= matched_tok_cap) {
                    memcpy(matched_tok_out, entry.bytes, entry.len);
                    *matched_tok_len_out = entry.len;
                }
            }
        }
    }

    fir_2fa_memzero(&entry, sizeof(entry));
    fir_2fa_memzero(buf, flen + 1u);
    free(buf);
    if (out_count) *out_count = valid_count;
    return matched;
}

static int firl_auth_verify(
    FirlAuthConfig *cfg,
    const uint8_t *req_tok,
    size_t req_len,
    const uint8_t req_bin_id[32],
    uint8_t *matched_tok_out,
    size_t matched_tok_cap,
    size_t *matched_tok_len_out
) {
    if (matched_tok_len_out) *matched_tok_len_out = 0u;
    if (!cfg || !req_tok || !req_bin_id || req_len < 1u || req_len > FIRL_MAX_TOKEN_LEN) return 0;
    int matched = 0;
    for (size_t i = 0; i < cfg->static_count; i++) {
        if (firl_auth_entry_matches(&cfg->static_tokens[i], req_tok, req_len, req_bin_id, cfg->allow_unbound)) {
            matched = 1;
            if (matched_tok_out && matched_tok_len_out &&
                cfg->static_tokens[i].len > 0u && cfg->static_tokens[i].len <= matched_tok_cap) {
                memcpy(matched_tok_out, cfg->static_tokens[i].bytes, cfg->static_tokens[i].len);
                *matched_tok_len_out = cfg->static_tokens[i].len;
            }
        }
    }
    if (cfg->tokens_file && cfg->tokens_file[0]) {
        int file_has_wildcard = 0;
        struct stat st;
        memset(&st, 0, sizeof(st));
        int fmatch = firl_auth_scan_file(cfg->tokens_file, req_tok, req_len, req_bin_id,
                                         cfg->allow_unbound, NULL, &file_has_wildcard, NULL, NULL, &st,
                                         matched_tok_out, matched_tok_cap, matched_tok_len_out);
        if (fmatch >= 0) {
            int changed = (!cfg->have_file_stat ||
                           cfg->file_mtime_sec != st.st_mtim.tv_sec ||
                           cfg->file_mtime_nsec != st.st_mtim.tv_nsec ||
                           cfg->file_size != st.st_size ||
                           cfg->file_ino != st.st_ino);
            if (changed) {
                cfg->have_file_stat = 1;
                cfg->file_mtime_sec = st.st_mtim.tv_sec;
                cfg->file_mtime_nsec = st.st_mtim.tv_nsec;
                cfg->file_size = st.st_size;
                cfg->file_ino = st.st_ino;
                cfg->file_wildcard_warned = 0;
            }
            if (file_has_wildcard) {
                if (!cfg->file_wildcard_warned) {
                    fprintf(stderr, "[firl-serve] warning: wildcard @* token loaded from tokens file\n");
                    fflush(stderr);
                    cfg->file_wildcard_warned = 1;
                }
            } else {
                cfg->file_wildcard_warned = 0;
            }
        }
        if (fmatch == 1) {
            matched = 1;
        }
    }
    return matched;
}

/* =========================================================================
 * V3 X25519 Lease + Enclave RPC Server (poll() 64-slot non-blocking)
 * ========================================================================= */

typedef struct {
    uint32_t ip;
    uint64_t ts_ms;
} FirlRateEntry;

static uint64_t firl_now_ms(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (uint64_t)tv.tv_sec * 1000ULL + (uint64_t)(tv.tv_usec / 1000);
}

static int firl_rate_check_and_record(
    FirlRateEntry *ring,
    size_t ring_cap,
    size_t *ring_pos,
    uint32_t ip,
    long rate_limit
) {
    if (rate_limit <= 0) return 1;
    uint64_t now = firl_now_ms();
    long count = 0;
    for (size_t i = 0; i < ring_cap; i++) {
        if (ring[i].ts_ms != 0 && ring[i].ip == ip) {
            if (now >= ring[i].ts_ms && (now - ring[i].ts_ms) < 10000ULL) {
                count++;
            } else {
                ring[i].ts_ms = 0;
            }
        }
    }
    if (count >= rate_limit) return 0;
    ring[*ring_pos].ip = ip;
    ring[*ring_pos].ts_ms = now;
    *ring_pos = (*ring_pos + 1u) % ring_cap;
    return 1;
}

#define FIRL_RPC_SLOTS             256
#define FIRL_RPC_WIN_SEC           10
#define FIRL_RPC_MAX_BINS          12
#define FIRL_RPC_MAX_DIST          32
#define FIRL_RPC_ENUM_THRESH       15
#define FIRL_PROBE_WIN_SEC         60
#define FIRL_PROBE_MAX_TRACK       512
#define FIRL_PROBE_DEFAULT_LIMIT   32
#define FIRL_PROBE_LOCKOUT_BASE_S  60
#define FIRL_PROBE_LOCKOUT_MAX_S   600

typedef struct {
    int64_t sec;
    int count;
} FirlRpcHitBin;

typedef struct {
    uint64_t h;
    int64_t sec;
} FirlRpcDistEntry;

typedef struct {
    uint8_t key[32];
    int in_use;
    FirlRpcHitBin bins[FIRL_RPC_MAX_BINS];
    int bin_count;
    int hit_count;
    FirlRpcDistEntry dist[FIRL_RPC_MAX_DIST];
    int dist_count;
    FirlRpcDistEntry probe_dist[FIRL_PROBE_MAX_TRACK];
    int probe_count;
    long probe_extra_unseen;
    int64_t lockout_until_sec;
    int64_t last_lockout_sec;
    int lockout_strikes;
    int64_t last_sec;
    int64_t last_warn_sec;
} FirlRpcBucket;

typedef struct {
    FirlRpcBucket acct_slots[FIRL_RPC_SLOTS];
    FirlRpcBucket ip_slots[FIRL_RPC_SLOTS];
    int acct_evict;
    int ip_evict;
    long rpc_rate_limit;      /* requests per 10s window; 0 disables */
    long enclave_probe_limit; /* distinct (fn_id, args) per 60s window; 0 disables */
} FirlRpcAcctLimiter;

static FirlRpcBucket *firl_rpc_find_or_alloc(
    FirlRpcBucket *slots, int *evict_idx, const uint8_t key[32], int64_t now_sec
) {
    FirlRpcBucket *found = NULL;
    for (int i = 0; i < FIRL_RPC_SLOTS; i++) {
        FirlRpcBucket *b = &slots[i];
        if (!b->in_use) continue;
        int kept = 0;
        int total = 0;
        for (int j = 0; j < b->bin_count; j++) {
            if (now_sec >= b->bins[j].sec &&
                (now_sec - b->bins[j].sec) < FIRL_RPC_WIN_SEC &&
                b->bins[j].count > 0) {
                b->bins[kept++] = b->bins[j];
                total += b->bins[j].count;
            }
        }
        b->bin_count = kept;
        b->hit_count = total;

        int dkept = 0;
        for (int j = 0; j < b->dist_count; j++) {
            if (now_sec >= b->dist[j].sec &&
                (now_sec - b->dist[j].sec) < FIRL_RPC_WIN_SEC) {
                b->dist[dkept++] = b->dist[j];
            }
        }
        b->dist_count = dkept;

        int pkept = 0;
        for (int j = 0; j < b->probe_count; j++) {
            if (now_sec >= b->probe_dist[j].sec &&
                (now_sec - b->probe_dist[j].sec) < FIRL_PROBE_WIN_SEC) {
                b->probe_dist[pkept++] = b->probe_dist[j];
            }
        }
        if (pkept == 0) b->probe_extra_unseen = 0;
        b->probe_count = pkept;

        int lock_active = (now_sec < b->lockout_until_sec);
        int strikes_recent = (b->lockout_strikes > 0 && now_sec >= b->last_lockout_sec &&
                              (now_sec - b->last_lockout_sec) < 3600);
        if (kept == 0 && dkept == 0 && pkept == 0 && !lock_active && !strikes_recent) {
            b->in_use = 0;
            continue;
        }
        if (memcmp(b->key, key, 32u) == 0) {
            found = b;
        }
    }
    if (!found) {
        for (int i = 0; i < FIRL_RPC_SLOTS; i++) {
            if (!slots[i].in_use) {
                found = &slots[i];
                break;
            }
        }
        if (!found) {
            /* Prefer evicting a non-locked-out slot so attackers cannot flush active lockouts */
            for (int k = 0; k < FIRL_RPC_SLOTS; k++) {
                int cand = (*evict_idx + k) % FIRL_RPC_SLOTS;
                if (now_sec >= slots[cand].lockout_until_sec) {
                    found = &slots[cand];
                    *evict_idx = (cand + 1) % FIRL_RPC_SLOTS;
                    break;
                }
            }
        }
        if (!found) {
            found = &slots[(*evict_idx) % FIRL_RPC_SLOTS];
            *evict_idx = (*evict_idx + 1) % FIRL_RPC_SLOTS;
        }
        memset(found, 0, sizeof(*found));
        memcpy(found->key, key, 32u);
        found->in_use = 1;
    }
    found->last_sec = now_sec;
    return found;
}

static void firl_rpc_bucket_record_hit(FirlRpcBucket *b, int64_t now_sec) {
    for (int j = 0; j < b->bin_count; j++) {
        if (b->bins[j].sec == now_sec) {
            b->bins[j].count++;
            b->hit_count++;
            return;
        }
    }
    if (b->bin_count < FIRL_RPC_MAX_BINS) {
        b->bins[b->bin_count].sec = now_sec;
        b->bins[b->bin_count].count = 1;
        b->bin_count++;
        b->hit_count++;
    }
}

static uint64_t firl_rpc_hash_call(uint32_t fn_id, const uint64_t *args, uint8_t nargs) {
    uint64_t h = 0xCBF29CE484222325ULL;
    uint8_t hdr[5];
    firl_wr32_le(hdr, fn_id);
    hdr[4] = nargs;
    for (size_t i = 0; i < 5u; i++) {
        h ^= (uint64_t)hdr[i];
        h *= 0x100000001B3ULL;
    }
    for (uint8_t a = 0; a < nargs; a++) {
        uint8_t ab[8];
        firl_wr64_le(ab, args[a]);
        for (size_t k = 0; k < 8u; k++) {
            h ^= (uint64_t)ab[k];
            h *= 0x100000001B3ULL;
        }
    }
    return h;
}

static int firl_rpc_check_and_record(
    FirlRpcAcctLimiter *lim,
    uint32_t client_ip,
    const uint8_t *tok,
    size_t tok_len,
    uint32_t fn_id,
    const uint64_t *args,
    uint8_t nargs
) {
    if (!lim) return 1;
    int64_t now_sec = (int64_t)(firl_now_ms() / 1000ULL);

    uint8_t tok_hash[32];
    {
        fir_2fa_sha256_ctx ctx;
        fir_2fa_sha256_init(&ctx);
        if (tok && tok_len > 0u) fir_2fa_sha256_update(&ctx, tok, tok_len);
        fir_2fa_sha256_final(&ctx, tok_hash);
        fir_2fa_memzero(&ctx, sizeof(ctx));
    }

    uint8_t ip_hash[32];
    {
        uint8_t ip_buf[7] = { 'i', 'p', ':', 0, 0, 0, 0 };
        firl_wr32_le(ip_buf + 3u, client_ip);
        fir_2fa_sha256_ctx ctx;
        fir_2fa_sha256_init(&ctx);
        fir_2fa_sha256_update(&ctx, ip_buf, sizeof(ip_buf));
        fir_2fa_sha256_final(&ctx, ip_hash);
        fir_2fa_memzero(&ctx, sizeof(ctx));
    }

    FirlRpcBucket *ab = firl_rpc_find_or_alloc(lim->acct_slots, &lim->acct_evict, tok_hash, now_sec);
    FirlRpcBucket *ib = firl_rpc_find_or_alloc(lim->ip_slots, &lim->ip_evict, ip_hash, now_sec);

    uint64_t call_h = firl_rpc_hash_call(fn_id, args, nargs);

    /* Tier 3 Adaptive Brute-Force / Oracle-Scan Lockout (60s sliding unique-arg tracker) */
    if (lim->enclave_probe_limit > 0) {
        if (now_sec < ab->lockout_until_sec) {
            return -1;
        }
        int pseen = 0;
        for (int j = 0; j < ab->probe_count; j++) {
            if (ab->probe_dist[j].h == call_h) {
                ab->probe_dist[j].sec = now_sec;
                pseen = 1;
                break;
            }
        }
        if (!pseen) {
            long unique_now = (long)ab->probe_count + ab->probe_extra_unseen;
            if (unique_now >= lim->enclave_probe_limit) {
                ab->lockout_strikes++;
                int shift = ab->lockout_strikes - 1;
                if (shift > 4) shift = 4;
                int64_t dur = (int64_t)FIRL_PROBE_LOCKOUT_BASE_S << shift;
                if (dur > FIRL_PROBE_LOCKOUT_MAX_S) dur = FIRL_PROBE_LOCKOUT_MAX_S;
                ab->lockout_until_sec = now_sec + dur;
                ab->last_lockout_sec = now_sec;
                ab->probe_count = 0;
                ab->probe_extra_unseen = 0;
                fprintf(stderr,
                        "[firl-serve] ERR_PROBE_LOCKOUT: token_fp=%02x%02x%02x%02x exceeded %ld distinct (fn_id,args) probes in %ds (strike %d, lockout %llds)\n",
                        (unsigned)tok_hash[0], (unsigned)tok_hash[1],
                        (unsigned)tok_hash[2], (unsigned)tok_hash[3],
                        lim->enclave_probe_limit, FIRL_PROBE_WIN_SEC,
                        ab->lockout_strikes, (long long)dur);
                fflush(stderr);
                return -1;
            }
            if (ab->probe_count < FIRL_PROBE_MAX_TRACK) {
                ab->probe_dist[ab->probe_count].h = call_h;
                ab->probe_dist[ab->probe_count].sec = now_sec;
                ab->probe_count++;
            } else {
                ab->probe_extra_unseen++;
            }
        }
    }

    int seen = 0;
    for (int j = 0; j < ab->dist_count; j++) {
        if (ab->dist[j].h == call_h) {
            ab->dist[j].sec = now_sec;
            seen = 1;
            break;
        }
    }
    if (!seen && ab->dist_count < FIRL_RPC_MAX_DIST) {
        ab->dist[ab->dist_count].h = call_h;
        ab->dist[ab->dist_count].sec = now_sec;
        ab->dist_count++;
    }

    int anomaly = (ab->dist_count > FIRL_RPC_ENUM_THRESH);
    if (anomaly && (ab->last_warn_sec == 0 || (now_sec - ab->last_warn_sec) >= FIRL_RPC_WIN_SEC)) {
        ab->last_warn_sec = now_sec;
        fprintf(stderr,
                "[firl-serve] anomaly: rapid distinct RPC enumeration from token_fp=%02x%02x%02x%02x (distinct=%d in %ds)\n",
                (unsigned)tok_hash[0], (unsigned)tok_hash[1],
                (unsigned)tok_hash[2], (unsigned)tok_hash[3],
                ab->dist_count, FIRL_RPC_WIN_SEC);
        fflush(stderr);
    }

    if (lim->rpc_rate_limit > 0) {
        long eff_acct_lim = lim->rpc_rate_limit;
        if (anomaly) {
            eff_acct_lim = (lim->rpc_rate_limit > 1) ? (lim->rpc_rate_limit / 2) : 1;
        }
        if ((long)ab->hit_count >= eff_acct_lim || (long)ib->hit_count >= lim->rpc_rate_limit) {
            return 0;
        }
    }

    firl_rpc_bucket_record_hit(ab, now_sec);
    firl_rpc_bucket_record_hit(ib, now_sec);
    return 1;
}

enum {
    FIRL_MAX_CONNS = 64,
    FIRL_CONN_RBUF = 4096,
    FIRL_CONN_WBUF = 256,
    FIRL_IDLE_TIMEOUT_MS = 2000
};

typedef struct {
    int fd;
    uint32_t client_ip;
    uint8_t rbuf[FIRL_CONN_RBUF];
    size_t rlen;
    uint8_t wbuf[FIRL_CONN_WBUF];
    uint8_t *dyn_wbuf;
    size_t dyn_wcap;
    size_t wlen;
    size_t wsent;
    int64_t last_active_ms;
    int req_count;
    int close_after_write;
} FirlConn;

static int64_t firl_mono_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000LL);
}

static int firl_set_nonblock(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0) return -1;
    return fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

static void firl_conn_close(FirlConn *c) {
    if (!c) return;
    if (c->fd >= 0) {
        close(c->fd);
        c->fd = -1;
    }
    if (c->dyn_wbuf) {
        fir_2fa_memzero(c->dyn_wbuf, c->dyn_wcap);
        free(c->dyn_wbuf);
        c->dyn_wbuf = NULL;
        c->dyn_wcap = 0u;
    }
    fir_2fa_memzero(c->rbuf, sizeof(c->rbuf));
    fir_2fa_memzero(c->wbuf, sizeof(c->wbuf));
    c->rlen = 0;
    c->wlen = 0;
    c->wsent = 0;
    c->last_active_ms = 0;
    c->req_count = 0;
    c->close_after_write = 0;
}

static int firl_conn_flush(FirlConn *c, int64_t now) {
#ifdef MSG_NOSIGNAL
    const int send_flags = MSG_NOSIGNAL;
#else
    const int send_flags = 0;
#endif
    const uint8_t *wsrc = c->dyn_wbuf ? c->dyn_wbuf : c->wbuf;
    while (c->wsent < c->wlen) {
        ssize_t w = send(c->fd, wsrc + c->wsent, c->wlen - c->wsent, send_flags);
        if (w > 0) {
            c->wsent += (size_t)w;
            c->last_active_ms = now;
            continue;
        }
        if (w < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
        }
        return -1;
    }
    if (c->dyn_wbuf) {
        fir_2fa_memzero(c->dyn_wbuf, c->dyn_wcap);
        free(c->dyn_wbuf);
        c->dyn_wbuf = NULL;
        c->dyn_wcap = 0u;
        c->wlen = 0;
        c->wsent = 0;
    } else if (c->wlen > 0) {
        fir_2fa_memzero(c->wbuf, sizeof(c->wbuf));
        c->wlen = 0;
        c->wsent = 0;
    }
    if (c->close_after_write) {
        firl_conn_close(c);
    }
    return 0;
}

static int firl_enclave_has_fn(
    const FirEnclaveStore *st,
    const uint8_t bin_id[32],
    uint32_t fn_id
) {
    if (!st || !bin_id) return 0;
    for (size_t i = 0; i < st->count; i++) {
        if (memcmp(st->items[i].bin_id, bin_id, 32u) == 0) {
            for (uint32_t j = 0; j < st->items[i].fn_count; j++) {
                if (st->items[i].fns[j].fn_id == fn_id) return 1;
            }
            return 0;
        }
    }
    return 0;
}

/* Process one complete V3 binary frame ('F','3', body_len BE, e_pub[32], nonce[12], ct, tag[32]).
 * Returns 0 and writes encrypted response frame to resp_out (*resp_len_out) on valid AEAD request;
 * returns -1 if transport crypto/framing fails (caller closes connection without replying). */
static int firl_v3_handle_frame(
    const uint8_t *frame,
    size_t frame_len,
    uint32_t client_ip,
    const uint8_t srv_priv[32],
    const uint8_t srv_pub[32],
    const uint8_t *master_key,
    FirlAuthConfig *auth_cfg,
    FirlRpcAcctLimiter *rpc_lim,
    const FirEnclaveStore *enclave_store,
    const FirStreamStore *stream_store,
    int allow_static_key_lease,
    const FirlFnAllowlist *allow_fns,
    uint8_t *resp_out,
    size_t resp_cap,
    uint8_t **dyn_resp_out,
    size_t *dyn_resp_cap_out,
    size_t *resp_len_out
) {
    uint8_t V3_INFO_LBL[16];
    fir_var_link_v3_label(V3_INFO_LBL);
    static const uint8_t REQ_AAD_PFX[5] = { 'F','3','R','E','Q' };
    static const uint8_t RSP_AAD_PFX[5] = { 'F','3','R','S','P' };
    static const uint8_t F4_RSP_AAD_PFX[5] = { 'F','4','R','S','P' };
    const size_t F4_MAX_BODY = (16u << 20);

    *dyn_resp_out = NULL;
    *dyn_resp_cap_out = 0u;
    *resp_len_out = 0u;
    if (frame_len < 4u + 112u || frame_len > 4096u) return -1;
    if (frame[0] != (uint8_t)'F' || frame[1] != (uint8_t)'3') return -1;
    uint16_t body_len = (uint16_t)(((uint16_t)frame[2] << 8) | (uint16_t)frame[3]);
    if ((size_t)body_len + 4u != frame_len || body_len < 112u || body_len > 4092u) return -1;

    const uint8_t *e_pub = frame + 4u;
    const uint8_t *req_nonce = frame + 36u;
    size_t ct_len = (size_t)body_len - 76u;
    const uint8_t *ct = frame + 48u;
    const uint8_t *tag = frame + 48u + ct_len;

    uint8_t ss[32];
    uint8_t info[80];
    uint8_t okm[64];
    uint8_t req_aad[37];
    uint8_t resp_aad[37];
    uint8_t pt[4096];
    uint8_t resp_pt[64];
    uint8_t resp_nonce[12];
    uint8_t resp_ct[64];
    uint8_t resp_tag[32];
    uint8_t k_bin[32];
    uint8_t matched_tok[FIRL_MAX_TOKEN_LEN + 1u];
    size_t matched_tok_len = 0u;
    uint8_t stream_bin_id[32];
    uint64_t args[8];
    uint64_t ret_val = 0ULL;
    int rc = -1;

    memset(ss, 0, sizeof(ss));
    memset(info, 0, sizeof(info));
    memset(okm, 0, sizeof(okm));
    memset(req_aad, 0, sizeof(req_aad));
    memset(resp_aad, 0, sizeof(resp_aad));
    memset(resp_pt, 0, sizeof(resp_pt));
    memset(resp_nonce, 0, sizeof(resp_nonce));
    memset(resp_ct, 0, sizeof(resp_ct));
    memset(resp_tag, 0, sizeof(resp_tag));
    memset(k_bin, 0, sizeof(k_bin));
    memset(matched_tok, 0, sizeof(matched_tok));
    memset(stream_bin_id, 0, sizeof(stream_bin_id));
    memset(args, 0, sizeof(args));

    fir_x25519(ss, srv_priv, e_pub);
    if (fir_x25519_is_zero(ss)) {
        goto done;
    }

    memcpy(info, V3_INFO_LBL, 16u);
    memcpy(info + 16u, e_pub, 32u);
    memcpy(info + 48u, srv_pub, 32u);
    fir_hkdf_sha256(ss, 32u, NULL, 0u, info, 80u, okm, 64u);
    fir_2fa_memzero(ss, sizeof(ss));

    memcpy(req_aad, REQ_AAD_PFX, 5u);
    memcpy(req_aad + 5u, e_pub, 32u);
    if (fir_aead_open(okm, req_nonce, req_aad, 37u, ct, ct_len, tag, pt) != 0) {
        goto done;
    }

    /* Parse plaintext: op(1) || bin_id(32) || tok_len(2 LE) || token[tok_len] || ... */
    size_t resp_pt_len = 1u;
    resp_pt[0] = 0x04u; /* BAD_REQUEST */
    int is_stream_op = (ct_len >= 1u && pt[0] == 0x03u) ? 1 : 0;
    const FirStreamEntry *stream_entry = NULL;

    if (ct_len >= 36u) {
        uint8_t op = pt[0];
        const uint8_t *bin_id = pt + 1u;
        uint16_t tok_len = fir_x25519_load_le16(pt + 33u);

        if (tok_len >= 1u && tok_len <= FIRL_MAX_TOKEN_LEN &&
            35u + (size_t)tok_len <= ct_len) {
            const uint8_t *tok = pt + 35u;
            size_t tail_off = 35u + (size_t)tok_len;

            if (!firl_auth_verify(auth_cfg, tok, (size_t)tok_len, bin_id,
                                  matched_tok, FIRL_MAX_TOKEN_LEN, &matched_tok_len)) {
                resp_pt[0] = 0x01u; /* AUTH_FAILED */
                resp_pt_len = 1u;
            } else if (op == 0x01u) {
                if (!allow_static_key_lease) {
                    resp_pt[0] = 0x04u; /* BAD_REQUEST (static K_bin lease disabled by default) */
                    resp_pt_len = 1u;
                } else if (tail_off != ct_len) {
                    resp_pt[0] = 0x04u; /* BAD_REQUEST */
                    resp_pt_len = 1u;
                } else if (!master_key) {
                    resp_pt[0] = 0x02u; /* NOT_FOUND (fail closed without master key) */
                    resp_pt_len = 1u;
                } else {
                    firl_derive_bin_key(master_key, bin_id, k_bin);
                    resp_pt[0] = 0x00u; /* OK */
                    memcpy(resp_pt + 1u, k_bin, 32u);
                    resp_pt_len = 33u;
                    fir_2fa_memzero(k_bin, sizeof(k_bin));
                }
            } else if (op == 0x03u) {
                if (tail_off != ct_len) {
                    resp_pt[0] = 0x04u; /* BAD_REQUEST */
                    resp_pt_len = 1u;
                } else {
                    const FirStreamEntry *se = stream_store ? fir_stream_find(stream_store, bin_id) : NULL;
                    if (!se || !se->payload || se->payload_len == 0u) {
                        resp_pt[0] = 0x02u; /* NOT_FOUND */
                        resp_pt_len = 1u;
                    } else if (se->payload_len > F4_MAX_BODY - 45u) {
                        resp_pt[0] = 0x04u; /* BAD_REQUEST */
                        resp_pt_len = 1u;
                    } else {
                        stream_entry = se;
                        memcpy(stream_bin_id, bin_id, 32u);
                        if (matched_tok_len == 0u) {
                            memcpy(matched_tok, tok, (size_t)tok_len);
                            matched_tok_len = (size_t)tok_len;
                        }
                    }
                }
            } else if (op == 0x02u) {
                if (ct_len - tail_off < 5u) {
                    resp_pt[0] = 0x04u; /* BAD_REQUEST */
                    resp_pt_len = 1u;
                } else {
                    uint32_t fn_id = fir_x25519_load_le32(pt + tail_off);
                    uint8_t nargs = pt[tail_off + 4u];
                    if (nargs > 8u || ct_len - tail_off != 5u + (size_t)nargs * 8u) {
                        resp_pt[0] = 0x04u; /* BAD_REQUEST */
                        resp_pt_len = 1u;
                    } else if (!firl_fn_is_allowed(allow_fns, fn_id)) {
                        resp_pt[0] = 0x01u; /* AUTH_FAILED */
                        resp_pt_len = 1u;
                    } else if (!firl_enclave_has_fn(enclave_store, bin_id, fn_id)) {
                        resp_pt[0] = 0x02u; /* NOT_FOUND */
                        resp_pt_len = 1u;
                    } else {
                        for (uint8_t ai = 0; ai < nargs; ai++) {
                            args[ai] = firl_rd64_le(pt + tail_off + 5u + (size_t)ai * 8u);
                        }
                        const uint8_t *rl_tok = (matched_tok_len > 0u) ? matched_tok : tok;
                        size_t rl_tok_len = (matched_tok_len > 0u) ? matched_tok_len : (size_t)tok_len;
                        int rl_rc = firl_rpc_check_and_record(rpc_lim, client_ip, rl_tok, rl_tok_len,
                                                              fn_id, args, nargs);
                        if (rl_rc < 0) {
                            resp_pt[0] = 0x06u; /* ERR_PROBE_LOCKOUT */
                            memcpy(resp_pt + 1u, "ERR_PROBE_LOCKOUT", 17u);
                            resp_pt_len = 18u;
                        } else if (rl_rc == 0) {
                            resp_pt[0] = 0x05u; /* RATE_LIMITED */
                            resp_pt_len = 1u;
                        } else {
                        int erc = fir_enclave_exec(enclave_store, bin_id, fn_id, args, (uint32_t)nargs, &ret_val);
                        if (erc == 0) {
                            resp_pt[0] = 0x00u; /* OK */
                            firl_wr64_le(resp_pt + 1u, ret_val);
                            resp_pt_len = 9u;
                        } else if (erc == FIR_ENCLAVE_ERR_FORBIDDEN) {
                            resp_pt[0] = 0x01u; /* AUTH_FAILED */
                            resp_pt_len = 1u;
                        } else if (erc == -2) {
                            resp_pt[0] = 0x03u; /* FUEL_EXCEEDED */
                            resp_pt_len = 1u;
                        } else {
                            resp_pt[0] = 0x04u; /* BAD_REQUEST */
                            resp_pt_len = 1u;
                        }
                        }
                    }
                }
            } else {
                resp_pt[0] = 0x04u; /* BAD_REQUEST */
                resp_pt_len = 1u;
            }
        }
    }

    if (is_stream_op) {
        firl_fill_random(resp_nonce, sizeof(resp_nonce));
        memcpy(resp_aad, F4_RSP_AAD_PFX, 5u);
        memcpy(resp_aad + 5u, e_pub, 32u);
        if (stream_entry != NULL) {
            size_t pt_total = 1u + stream_entry->payload_len;
            uint32_t f4_body_len = (uint32_t)(12u + pt_total + 32u);
            size_t frame_total = 6u + (size_t)f4_body_len;
            uint8_t *dyn_pt = (uint8_t *)malloc(pt_total);
            uint8_t *dyn_frame = (uint8_t *)malloc(frame_total);
            if (!dyn_pt || !dyn_frame) {
                if (dyn_pt) { fir_2fa_memzero(dyn_pt, pt_total); free(dyn_pt); }
                if (dyn_frame) { fir_2fa_memzero(dyn_frame, frame_total); free(dyn_frame); }
                goto done;
            }
            dyn_pt[0] = 0x00u;
            memcpy(dyn_pt + 1u, stream_entry->payload, stream_entry->payload_len);
            if (stream_entry->meta && stream_entry->meta_len > 0u) {
                FirWmMeta wm_meta;
                uint8_t wm_tag[32];
                uint8_t tardos_bits[16];
                memset(&wm_meta, 0, sizeof(wm_meta));
                memset(wm_tag, 0, sizeof(wm_tag));
                memset(tardos_bits, 0, sizeof(tardos_bits));
                int wm_ok = 0;
                if (master_key &&
                    fir_wm_decode_native_meta(stream_entry->meta, stream_entry->meta_len, &wm_meta) == 0 &&
                    wm_meta.valid) {
                    fir_wm_derive_tag(master_key, stream_bin_id,
                                      (const char *)matched_tok, matched_tok_len, wm_tag);
                    fir_wm_tardos_codeword(master_key, stream_bin_id,
                                           (const char *)matched_tok, matched_tok_len, tardos_bits);
                    if (fir_wm_stamp_native_blob_ex(dyn_pt + 1u, stream_entry->payload_len,
                                                    &wm_meta, wm_tag, tardos_bits) == 0) {
                        wm_ok = 1;
                    }
                }
                fir_2fa_memzero(tardos_bits, sizeof(tardos_bits));
                fir_2fa_memzero(wm_tag, sizeof(wm_tag));
                fir_2fa_memzero(&wm_meta, sizeof(wm_meta));
                if (!wm_ok) {
                    fir_2fa_memzero(dyn_pt, pt_total);
                    free(dyn_pt);
                    fir_2fa_memzero(dyn_frame, frame_total);
                    free(dyn_frame);
                    goto done;
                }
            }
            int seal_rc = fir_aead_seal(okm + 32u, resp_nonce, resp_aad, 37u,
                                        dyn_pt, pt_total,
                                        dyn_frame + 18u, dyn_frame + 18u + pt_total);
            fir_2fa_memzero(dyn_pt, pt_total);
            free(dyn_pt);
            if (seal_rc != 0) {
                fir_2fa_memzero(dyn_frame, frame_total);
                free(dyn_frame);
                goto done;
            }
            dyn_frame[0] = (uint8_t)'F';
            dyn_frame[1] = (uint8_t)'4';
            dyn_frame[2] = (uint8_t)((f4_body_len >> 24) & 0xffu);
            dyn_frame[3] = (uint8_t)((f4_body_len >> 16) & 0xffu);
            dyn_frame[4] = (uint8_t)((f4_body_len >> 8) & 0xffu);
            dyn_frame[5] = (uint8_t)(f4_body_len & 0xffu);
            memcpy(dyn_frame + 6u, resp_nonce, 12u);
            *dyn_resp_out = dyn_frame;
            *dyn_resp_cap_out = frame_total;
            *resp_len_out = frame_total;
            rc = 0;
        } else {
            uint32_t f4_body_len = (uint32_t)(12u + resp_pt_len + 32u);
            if (6u + (size_t)f4_body_len > resp_cap) {
                goto done;
            }
            if (fir_aead_seal(okm + 32u, resp_nonce, resp_aad, 37u,
                              resp_pt, resp_pt_len, resp_ct, resp_tag) != 0) {
                goto done;
            }
            resp_out[0] = (uint8_t)'F';
            resp_out[1] = (uint8_t)'4';
            resp_out[2] = (uint8_t)((f4_body_len >> 24) & 0xffu);
            resp_out[3] = (uint8_t)((f4_body_len >> 16) & 0xffu);
            resp_out[4] = (uint8_t)((f4_body_len >> 8) & 0xffu);
            resp_out[5] = (uint8_t)(f4_body_len & 0xffu);
            memcpy(resp_out + 6u, resp_nonce, 12u);
            memcpy(resp_out + 18u, resp_ct, resp_pt_len);
            memcpy(resp_out + 18u + resp_pt_len, resp_tag, 32u);
            *resp_len_out = 6u + (size_t)f4_body_len;
            rc = 0;
        }
    } else {
        uint16_t resp_body_len = (uint16_t)(12u + resp_pt_len + 32u);
        if (4u + (size_t)resp_body_len > resp_cap) {
            goto done;
        }

        firl_fill_random(resp_nonce, sizeof(resp_nonce));
        memcpy(resp_aad, RSP_AAD_PFX, 5u);
        memcpy(resp_aad + 5u, e_pub, 32u);
        if (fir_aead_seal(okm + 32u, resp_nonce, resp_aad, 37u, resp_pt, resp_pt_len, resp_ct, resp_tag) != 0) {
            goto done;
        }

        resp_out[0] = (uint8_t)'F';
        resp_out[1] = (uint8_t)'3';
        resp_out[2] = (uint8_t)((resp_body_len >> 8) & 0xffu);
        resp_out[3] = (uint8_t)(resp_body_len & 0xffu);
        memcpy(resp_out + 4u, resp_nonce, 12u);
        memcpy(resp_out + 16u, resp_ct, resp_pt_len);
        memcpy(resp_out + 16u + resp_pt_len, resp_tag, 32u);
        *resp_len_out = 4u + (size_t)resp_body_len;
        rc = 0;
    }

done:
    fir_2fa_memzero(ss, sizeof(ss));
    fir_2fa_memzero(info, sizeof(info));
    fir_2fa_memzero(okm, sizeof(okm));
    fir_2fa_memzero(req_aad, sizeof(req_aad));
    fir_2fa_memzero(resp_aad, sizeof(resp_aad));
    fir_2fa_memzero(pt, ct_len <= sizeof(pt) ? ct_len : sizeof(pt));
    fir_2fa_memzero(resp_pt, sizeof(resp_pt));
    fir_2fa_memzero(resp_nonce, sizeof(resp_nonce));
    fir_2fa_memzero(resp_ct, sizeof(resp_ct));
    fir_2fa_memzero(resp_tag, sizeof(resp_tag));
    fir_2fa_memzero(k_bin, sizeof(k_bin));
    fir_2fa_memzero(matched_tok, sizeof(matched_tok));
    fir_2fa_memzero(stream_bin_id, sizeof(stream_bin_id));
    fir_2fa_memzero(args, sizeof(args));
    fir_2fa_memzero(&ret_val, sizeof(ret_val));
    return rc;
}

static void firl_serve_print_usage(FILE *out, const char *prog) {
    fprintf(out,
        "Usage: %s firl-serve --bind <addr:port> "
        "[--key-hex <64-hex> | FIRL_KEY_HEX] "
        "[--server-key-hex <64-hex> | FIRL_SERVER_KEY_HEX] "
        "(--user-token <tok@bin_id> | --user-tokens-file <path> | FIRL_USER_TOKENS) "
        "[--allow-unbound-tokens] [--allow-fn <u32>] "
        "[--lease-bundle <file.firbin>] [--lease-dir <dir>] [--allow-static-key-lease] "
        "[--enclave <file.firsrv>] [--enclave-dir <dir>] "
        "[--enclave-sign-key-hex <64-hex>] [--allow-unsigned-enclave] "
        "[--max-requests N] [--rate-limit N] [--rpc-rate-limit N] [--enclave-probe-limit N]\n"
        "  --allow-fn <u32>: restrict RPC to listed fn_id(s) (intersection with public exports)\n"
        "  --rpc-rate-limit N: max enclave RPC calls per 10s per account/IP (default 20, 0 disables)\n"
        "  --enclave-probe-limit N: max unique (fn_id,args) probes per 60s before progressive lockout (default 32, 0 disables)\n",
        prog);
}

static int cmd_firl_serve(int argc, char **argv) {
    const char *bind_spec = NULL;
    char key_hex_buf[256];
    char srv_key_hex_buf[256];
    char enclave_sign_key_hex_buf[256];
    memset(key_hex_buf, 0, sizeof(key_hex_buf));
    memset(srv_key_hex_buf, 0, sizeof(srv_key_hex_buf));
    memset(enclave_sign_key_hex_buf, 0, sizeof(enclave_sign_key_hex_buf));
    int have_master_key_hex = 0;
    int master_key_overflow = 0;
    int have_srv_key_hex = 0;
    int srv_key_overflow = 0;
    int have_enclave_sign_key_hex = 0;
    int enclave_sign_key_overflow = 0;
    int allow_unsigned_enclave = 0;
    int allow_static_key_lease = 0;
    long max_requests = 0;
    long rate_limit = 30;
    long rpc_rate_limit = 20;
    long enclave_probe_limit = FIRL_PROBE_DEFAULT_LIMIT;
    FirlRpcAcctLimiter *rpc_lim = NULL;
    int have_enclave_opt = 0;
    int have_lease_opt = 0;
    const char *enclave_files[64];
    size_t num_enclave_files = 0u;
    const char *enclave_dirs[16];
    size_t num_enclave_dirs = 0u;
    const char *lease_bundle_files[64];
    size_t num_lease_bundle_files = 0u;
    const char *lease_bundle_dirs[16];
    size_t num_lease_bundle_dirs = 0u;
    int exit_rc = 1;

    FirlAuthConfig auth_cfg;
    memset(&auth_cfg, 0, sizeof(auth_cfg));

    FirlFnAllowlist allow_fns;
    memset(&allow_fns, 0, sizeof(allow_fns));

    FirEnclaveStore enclave_store;
    fir_enclave_store_init(&enclave_store);

    FirStreamStore stream_store;
    fir_stream_store_init(&stream_store);

    uint8_t master_key[32];
    uint8_t enclave_verify_key[32];
    uint8_t srv_priv[32];
    uint8_t srv_pub[32];
    int has_master_key = 0;
    int has_enclave_key = 0;
    memset(master_key, 0, sizeof(master_key));
    memset(enclave_verify_key, 0, sizeof(enclave_verify_key));
    memset(srv_priv, 0, sizeof(srv_priv));
    memset(srv_pub, 0, sizeof(srv_pub));

    int srv = -1;
    FirlRateEntry *rl_ring = NULL;
    FirlConn *conns = NULL;

    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--bind") == 0 && i + 1 < argc) {
            bind_spec = argv[++i];
        } else if ((strcmp(argv[i], "--key-hex") == 0 || strcmp(argv[i], "--fir-key-hex") == 0) && i + 1 < argc) {
            char *karg = argv[++i];
            size_t klen = strlen(karg);
            if (klen < sizeof(key_hex_buf)) {
                memcpy(key_hex_buf, karg, klen + 1u);
                master_key_overflow = 0;
            } else {
                key_hex_buf[0] = '\0';
                master_key_overflow = 1;
            }
            fir_2fa_memzero(karg, klen);
            have_master_key_hex = 1;
        } else if (strcmp(argv[i], "--server-key-hex") == 0 && i + 1 < argc) {
            char *karg = argv[++i];
            size_t klen = strlen(karg);
            if (klen < sizeof(srv_key_hex_buf)) {
                memcpy(srv_key_hex_buf, karg, klen + 1u);
                srv_key_overflow = 0;
            } else {
                srv_key_hex_buf[0] = '\0';
                srv_key_overflow = 1;
            }
            fir_2fa_memzero(karg, klen);
            have_srv_key_hex = 1;
        } else if (strcmp(argv[i], "--user-token") == 0 && i + 1 < argc) {
            char *targ = argv[++i];
            size_t tlen = strlen(targ);
            int trc = firl_auth_add_static(&auth_cfg, targ, tlen);
            fir_2fa_memzero(targ, tlen);
            if (trc == -2) {
                fprintf(stderr, "firl-serve: too many --user-token entries (max %d)\n", FIRL_MAX_CLI_TOKENS);
                exit_rc = 2;
                goto cleanup;
            } else if (trc != 0) {
                fprintf(stderr,
                    "firl-serve: invalid --user-token (expected <token>@<64-hex-bin_id>[,...] or <token>@*; token 1..%d bytes, max %d bin_ids)\n",
                    FIRL_MAX_TOKEN_LEN, FIRL_MAX_BIN_IDS_PER_TOKEN);
                exit_rc = 2;
                goto cleanup;
            }
        } else if (strcmp(argv[i], "--user-tokens-file") == 0 && i + 1 < argc) {
            auth_cfg.tokens_file = argv[++i];
        } else if (strcmp(argv[i], "--allow-unbound-tokens") == 0) {
            auth_cfg.allow_unbound = 1;
        } else if (strcmp(argv[i], "--allow-fn") == 0 && i + 1 < argc) {
            const char *farg = argv[++i];
            uint32_t fid = 0;
            if (!firl_parse_u32_strict(farg, &fid)) {
                fprintf(stderr, "firl-serve: invalid --allow-fn '%s' (expected u32)\n", farg);
                exit_rc = 2;
                goto cleanup;
            }
            if (allow_fns.count >= FIRL_MAX_ALLOW_FNS) {
                fprintf(stderr, "firl-serve: too many --allow-fn entries (max %d)\n", FIRL_MAX_ALLOW_FNS);
                exit_rc = 2;
                goto cleanup;
            }
            allow_fns.ids[allow_fns.count++] = fid;
        } else if (strcmp(argv[i], "--enclave") == 0 && i + 1 < argc) {
            if (num_enclave_files >= 64u) {
                fprintf(stderr, "firl-serve: too many --enclave entries (max 64)\n");
                exit_rc = 2;
                goto cleanup;
            }
            enclave_files[num_enclave_files++] = argv[++i];
            have_enclave_opt = 1;
        } else if (strcmp(argv[i], "--enclave-dir") == 0 && i + 1 < argc) {
            if (num_enclave_dirs >= 16u) {
                fprintf(stderr, "firl-serve: too many --enclave-dir entries (max 16)\n");
                exit_rc = 2;
                goto cleanup;
            }
            enclave_dirs[num_enclave_dirs++] = argv[++i];
            have_enclave_opt = 1;
        } else if (strcmp(argv[i], "--enclave-sign-key-hex") == 0 && i + 1 < argc) {
            char *karg = argv[++i];
            size_t klen = strlen(karg);
            if (klen < sizeof(enclave_sign_key_hex_buf)) {
                memcpy(enclave_sign_key_hex_buf, karg, klen + 1u);
                enclave_sign_key_overflow = 0;
            } else {
                enclave_sign_key_hex_buf[0] = '\0';
                enclave_sign_key_overflow = 1;
            }
            fir_2fa_memzero(karg, klen);
            have_enclave_sign_key_hex = 1;
        } else if (strcmp(argv[i], "--allow-unsigned-enclave") == 0) {
            allow_unsigned_enclave = 1;
        } else if (strcmp(argv[i], "--lease-bundle") == 0 && i + 1 < argc) {
            if (num_lease_bundle_files >= 64u) {
                fprintf(stderr, "firl-serve: too many --lease-bundle entries (max 64)\n");
                exit_rc = 2;
                goto cleanup;
            }
            lease_bundle_files[num_lease_bundle_files++] = argv[++i];
            have_lease_opt = 1;
        } else if (strcmp(argv[i], "--lease-dir") == 0 && i + 1 < argc) {
            if (num_lease_bundle_dirs >= 16u) {
                fprintf(stderr, "firl-serve: too many --lease-dir entries (max 16)\n");
                exit_rc = 2;
                goto cleanup;
            }
            lease_bundle_dirs[num_lease_bundle_dirs++] = argv[++i];
            have_lease_opt = 1;
        } else if (strcmp(argv[i], "--allow-static-key-lease") == 0) {
            allow_static_key_lease = 1;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            firl_serve_print_usage(stdout, argv[0]);
            exit_rc = 0;
            goto cleanup;
        } else if (strcmp(argv[i], "--max-requests") == 0 && i + 1 < argc) {
            max_requests = strtol(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--ttl") == 0 && i + 1 < argc) {
            (void)argv[++i]; /* Accepted as a harmless compatibility option. */
        } else if (strcmp(argv[i], "--rate-limit") == 0 && i + 1 < argc) {
            rate_limit = strtol(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--rpc-rate-limit") == 0 && i + 1 < argc) {
            rpc_rate_limit = strtol(argv[++i], NULL, 10);
            if (rpc_rate_limit < 0) rpc_rate_limit = 0;
        } else if (strcmp(argv[i], "--enclave-probe-limit") == 0 && i + 1 < argc) {
            enclave_probe_limit = strtol(argv[++i], NULL, 10);
            if (enclave_probe_limit < 0) enclave_probe_limit = 0;
        } else if (strcmp(argv[i], "--require-nonce") == 0) {
            /* Accepted as a harmless no-op; X25519 AEAD V3 is always enforced. */
        } else if (strcmp(argv[i], "--allow-legacy-lease") == 0) {
            fprintf(stderr,
                "error: --allow-legacy-lease was removed in v1.4.5 "
                "(unauthenticated/plaintext leases are unsupported; use X25519 V3).\n");
            exit_rc = 2;
            goto cleanup;
        } else {
            fprintf(stderr, "unknown firl-serve option: %s\n", argv[i]);
            exit_rc = 2;
            goto cleanup;
        }
    }

    if (master_key_overflow) {
        fprintf(stderr, "firl-serve: --key-hex must be 64 hex characters\n");
        exit_rc = 2;
        goto cleanup;
    }
    if (srv_key_overflow) {
        fprintf(stderr, "firl-serve: --server-key-hex must be 64 hex characters\n");
        exit_rc = 2;
        goto cleanup;
    }
    if (enclave_sign_key_overflow) {
        fprintf(stderr, "firl-serve: --enclave-sign-key-hex must be 64 hex characters\n");
        exit_rc = 2;
        goto cleanup;
    }

    if (!have_master_key_hex) {
        const char *env_k = getenv("FIRL_KEY_HEX");
        if (!env_k || env_k[0] == '\0') {
            env_k = getenv("FIR_KEY_HEX");
        }
        if (env_k && env_k[0] != '\0') {
            size_t elen = strlen(env_k);
            if (elen >= sizeof(key_hex_buf)) {
                fprintf(stderr, "firl-serve: FIRL_KEY_HEX must be 64 hex characters\n");
                exit_rc = 2;
                goto cleanup;
            }
            memcpy(key_hex_buf, env_k, elen + 1u);
            have_master_key_hex = 1;
        }
    }

    if (!have_srv_key_hex) {
        const char *env_sk = getenv("FIRL_SERVER_KEY_HEX");
        if (env_sk && env_sk[0] != '\0') {
            size_t elen = strlen(env_sk);
            if (elen >= sizeof(srv_key_hex_buf)) {
                fprintf(stderr, "firl-serve: FIRL_SERVER_KEY_HEX must be 64 hex characters\n");
                exit_rc = 2;
                goto cleanup;
            }
            memcpy(srv_key_hex_buf, env_sk, elen + 1u);
            have_srv_key_hex = 1;
        }
    }

    {
        const char *env_toks = getenv("FIRL_USER_TOKENS");
        if (env_toks && env_toks[0] != '\0') {
            int erc = firl_auth_add_env(&auth_cfg, env_toks);
            if (erc != 0) {
                fprintf(stderr,
                    "firl-serve: invalid FIRL_USER_TOKENS (max %d tokens, <token>@<64-hex-bin_id>[,...] or <token>@*)\n",
                    FIRL_MAX_CLI_TOKENS);
                exit_rc = 2;
                goto cleanup;
            }
        }
    }

    if (!bind_spec || (!have_master_key_hex && !have_enclave_opt && !have_lease_opt)) {
        firl_serve_print_usage(stderr, argv[0]);
        exit_rc = 2;
        goto cleanup;
    }
    if (allow_static_key_lease) {
        fprintf(stderr,
            "[firl-serve] warning: --allow-static-key-lease enabled; legacy op=0x01 static K_bin leases are exposed\n");
        fflush(stderr);
    }

    /* Enforce bin_id binding unless --allow-unbound-tokens was explicitly passed. */
    if (!auth_cfg.allow_unbound) {
        for (size_t i = 0; i < auth_cfg.static_count; i++) {
            if (auth_cfg.static_tokens[i].is_unbound) {
                fprintf(stderr,
                    "error: token must bind to a 64-hex bin_id (<token>@<bin_id>) or explicit wildcard (<token>@*), or pass --allow-unbound-tokens\n");
                exit_rc = 2;
                goto cleanup;
            }
        }
    }

    /* Fail closed if NO user tokens are configured, or tokens file has unbound/malformed entries. */
    size_t file_token_count = 0u;
    int file_has_wildcard = 0;
    int file_has_unbound = 0;
    int file_has_malformed = 0;
    if (auth_cfg.tokens_file && auth_cfg.tokens_file[0]) {
        struct stat tok_st;
        memset(&tok_st, 0, sizeof(tok_st));
        if (firl_auth_scan_file(auth_cfg.tokens_file, NULL, 0u, NULL, auth_cfg.allow_unbound,
                                &file_token_count, &file_has_wildcard,
                                &file_has_unbound, &file_has_malformed, &tok_st,
                                NULL, 0u, NULL) < 0) {
            fprintf(stderr, "firl-serve: failed to read --user-tokens-file: %s\n", auth_cfg.tokens_file);
            exit_rc = 2;
            goto cleanup;
        }
        if (file_has_unbound && !auth_cfg.allow_unbound) {
            fprintf(stderr,
                "error: token must bind to a 64-hex bin_id (<token>@<bin_id>) or explicit wildcard (<token>@*), or pass --allow-unbound-tokens\n");
            exit_rc = 2;
            goto cleanup;
        }
        if (file_has_malformed) {
            fprintf(stderr, "firl-serve: invalid token ACL entry in --user-tokens-file: %s\n", auth_cfg.tokens_file);
            exit_rc = 2;
            goto cleanup;
        }
        auth_cfg.have_file_stat = 1;
        auth_cfg.file_mtime_sec = tok_st.st_mtim.tv_sec;
        auth_cfg.file_mtime_nsec = tok_st.st_mtim.tv_nsec;
        auth_cfg.file_size = tok_st.st_size;
        auth_cfg.file_ino = tok_st.st_ino;
        if (file_has_wildcard) {
            auth_cfg.has_wildcard = 1;
            auth_cfg.file_wildcard_warned = 1;
        }
    }
    if (auth_cfg.static_count == 0u && file_token_count == 0u) {
        fprintf(stderr,
            "error: at least one user token is required (--user-token, --user-tokens-file, or FIRL_USER_TOKENS)\n");
        exit_rc = 2;
        goto cleanup;
    }
    if (auth_cfg.allow_unbound) {
        fprintf(stderr,
            "[firl-serve] warning: --allow-unbound-tokens enabled; bare tokens can access any bin_id\n");
        fflush(stderr);
    }
    if (auth_cfg.has_wildcard) {
        fprintf(stderr,
            "[firl-serve] warning: wildcard @* token configured; bind tokens to specific bin_id in production\n");
        fflush(stderr);
    }

    if (have_master_key_hex) {
        if (parse_seed32_hex(key_hex_buf, master_key) != 0) {
            exit_rc = 2;
            goto cleanup;
        }
        has_master_key = 1;
    }
    fir_2fa_memzero(key_hex_buf, sizeof(key_hex_buf));

    if (have_enclave_sign_key_hex) {
        if (firl_parse_hex32_quiet(enclave_sign_key_hex_buf,
                                   strlen(enclave_sign_key_hex_buf),
                                   enclave_verify_key) != 0) {
            fprintf(stderr, "firl-serve: --enclave-sign-key-hex must be 64 hex characters\n");
            exit_rc = 2;
            goto cleanup;
        }
        has_enclave_key = 1;
    } else {
        const char *env_esk = getenv("FIRL_ENCLAVE_KEY_HEX");
        if (env_esk && env_esk[0] != '\0') {
            if (firl_parse_hex32_quiet(env_esk, strlen(env_esk), enclave_verify_key) != 0) {
                fprintf(stderr, "firl-serve: FIRL_ENCLAVE_KEY_HEX must be 64 hex characters\n");
                exit_rc = 2;
                goto cleanup;
            }
            has_enclave_key = 1;
        } else if (has_master_key) {
            firl_derive_enclave_sign_key(master_key, enclave_verify_key);
            has_enclave_key = 1;
        } else {
            has_enclave_key = 0;
        }
    }
    fir_2fa_memzero(enclave_sign_key_hex_buf, sizeof(enclave_sign_key_hex_buf));

    for (size_t i = 0; i < num_enclave_files; i++) {
        if (fir_enclave_load_file(&enclave_store, enclave_files[i],
                                  has_enclave_key ? enclave_verify_key : NULL,
                                  allow_unsigned_enclave) != 0) {
            fprintf(stderr, "firl-serve: failed to load enclave file: %s\n", enclave_files[i]);
            exit_rc = 2;
            goto cleanup;
        }
    }
    for (size_t i = 0; i < num_enclave_dirs; i++) {
        if (fir_enclave_load_dir(&enclave_store, enclave_dirs[i],
                                 has_enclave_key ? enclave_verify_key : NULL,
                                 allow_unsigned_enclave) < 0) {
            fprintf(stderr, "firl-serve: failed to load enclave directory: %s\n", enclave_dirs[i]);
            exit_rc = 2;
            goto cleanup;
        }
    }
    if (have_lease_opt) {
        if (!has_master_key) {
            fprintf(stderr, "firl-serve: --lease-bundle / --lease-dir requires --key-hex (or FIRL_KEY_HEX)\n");
            exit_rc = 2;
            goto cleanup;
        }
        static const char NATIVE_KBIN_DOM[19] = "JUDECCA-BIN-KEY-V3";
        char _srv_fbn_m[4];
        fir_var_magic_fbn(_srv_fbn_m);
        const char *_srv_fbn_arg = FIR_VARIANT_ACTIVE ? _srv_fbn_m : "FBN4";
        for (size_t i = 0; i < num_lease_bundle_files; i++) {
            if (fir_stream_load_file(&stream_store, lease_bundle_files[i], _srv_fbn_arg,
                                     master_key, NATIVE_KBIN_DOM, sizeof(NATIVE_KBIN_DOM),
                                     enclave_verify_key) != 0) {
                fprintf(stderr, "firl-serve: failed to load lease bundle: %s\n", lease_bundle_files[i]);
                exit_rc = 2;
                goto cleanup;
            }
        }
        for (size_t i = 0; i < num_lease_bundle_dirs; i++) {
            if (fir_stream_load_dir(&stream_store, lease_bundle_dirs[i], ".firbin", _srv_fbn_arg,
                                    master_key, NATIVE_KBIN_DOM, sizeof(NATIVE_KBIN_DOM),
                                    enclave_verify_key) < 0) {
                fprintf(stderr, "firl-serve: failed to load lease bundle directory: %s\n", lease_bundle_dirs[i]);
                exit_rc = 2;
                goto cleanup;
            }
        }
    }
    fir_2fa_memzero(enclave_verify_key, sizeof(enclave_verify_key));

    if (have_srv_key_hex) {
        if (parse_seed32_hex(srv_key_hex_buf, srv_priv) != 0) {
            exit_rc = 2;
            goto cleanup;
        }
    } else {
        firl_fill_random(srv_priv, sizeof(srv_priv));
    }
    fir_2fa_memzero(srv_key_hex_buf, sizeof(srv_key_hex_buf));
    fir_x25519_public(srv_pub, srv_priv);

    char host[256];
    uint16_t port = 0;
    if (firl_parse_host_port(bind_spec, host, sizeof(host), &port) != 0) {
        fprintf(stderr, "invalid --bind address: %s\n", bind_spec);
        exit_rc = 2;
        goto cleanup;
    }

    srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) {
        perror("socket");
        exit_rc = 1;
        goto cleanup;
    }
    int one = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (strcmp(host, "localhost") == 0) {
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    } else if (inet_pton(AF_INET, host, &addr.sin_addr) != 1) {
        fprintf(stderr, "invalid IPv4 bind host: %s\n", host);
        exit_rc = 2;
        goto cleanup;
    }

    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        perror("bind");
        exit_rc = 1;
        goto cleanup;
    }
    if (listen(srv, 64) != 0) {
        perror("listen");
        exit_rc = 1;
        goto cleanup;
    }

    {
        char srv_pub_hex[65];
        (void)fir_2fa_hex_encode(srv_pub, sizeof(srv_pub), srv_pub_hex, sizeof(srv_pub_hex));
        struct sockaddr_in bound;
        socklen_t blen = sizeof(bound);
        if (getsockname(srv, (struct sockaddr *)&bound, &blen) == 0) {
            char ipbuf[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &bound.sin_addr, ipbuf, sizeof(ipbuf));
            printf("firl-serve listening on %s:%u\n", ipbuf, (unsigned)ntohs(bound.sin_port));
            printf("server_pub=%s\n", srv_pub_hex);
            fflush(stdout);
            fprintf(stderr, "server_pub=%s\n", srv_pub_hex);
            fflush(stderr);
        }
    }

    enum { FIRL_RL_CAP = 4096 };
    rl_ring = (FirlRateEntry *)calloc(FIRL_RL_CAP, sizeof(FirlRateEntry));
    size_t rl_pos = 0;
    if (!rl_ring) {
        exit_rc = 1;
        goto cleanup;
    }

    rpc_lim = (FirlRpcAcctLimiter *)calloc(1u, sizeof(FirlRpcAcctLimiter));
    conns = (FirlConn *)calloc(FIRL_MAX_CONNS, sizeof(FirlConn));
    if (!rpc_lim || !conns || firl_set_nonblock(srv) != 0) {
        exit_rc = 1;
        goto cleanup;
    }
    rpc_lim->rpc_rate_limit = rpc_rate_limit;
    rpc_lim->enclave_probe_limit = enclave_probe_limit;
    for (int i = 0; i < FIRL_MAX_CONNS; i++) {
        conns[i].fd = -1;
    }

#ifdef MSG_NOSIGNAL
    const int rl_send_flags = MSG_NOSIGNAL | MSG_DONTWAIT;
#else
    const int rl_send_flags = MSG_DONTWAIT;
#endif
    static const char ERR_RL[] = "ERR RATE_LIMIT\n";

    struct pollfd pfds[FIRL_MAX_CONNS + 1];
    int slot_map[FIRL_MAX_CONNS + 1];
    long served = 0;

    for (;;) {
        int64_t now = firl_mono_ms();
        int active_conns = 0;
        int active_writers = 0;
        int timeout_ms = -1;

        for (int i = 0; i < FIRL_MAX_CONNS; i++) {
            if (conns[i].fd < 0) continue;
            int64_t elapsed = now - conns[i].last_active_ms;
            if (elapsed >= FIRL_IDLE_TIMEOUT_MS) {
                firl_conn_close(&conns[i]);
                continue;
            }
            active_conns++;
            if (conns[i].wsent < conns[i].wlen) active_writers++;
            int64_t rem = FIRL_IDLE_TIMEOUT_MS - elapsed;
            int rem_ms = (rem < 10) ? 10 : ((rem > 250) ? 250 : (int)rem);
            if (timeout_ms < 0 || rem_ms < timeout_ms) timeout_ms = rem_ms;
        }

        int stop_accepting = (max_requests > 0 && served >= max_requests);
        if (stop_accepting && active_writers == 0) {
            break;
        }

        int nfds = 0;
        if (!stop_accepting) {
            pfds[nfds].fd = srv;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            slot_map[nfds] = -1;
            nfds++;
        }
        for (int i = 0; i < FIRL_MAX_CONNS; i++) {
            if (conns[i].fd < 0) continue;
            short ev = 0;
            if (!conns[i].close_after_write && conns[i].wsent == conns[i].wlen &&
                conns[i].rlen < sizeof(conns[i].rbuf)) {
                ev |= POLLIN;
            }
            if (conns[i].wsent < conns[i].wlen) {
                ev |= POLLOUT;
            }
            if (ev == 0) continue;
            pfds[nfds].fd = conns[i].fd;
            pfds[nfds].events = ev;
            pfds[nfds].revents = 0;
            slot_map[nfds] = i;
            nfds++;
        }

        int pr = poll(pfds, (nfds_t)nfds, active_conns > 0 ? timeout_ms : -1);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) continue;

        now = firl_mono_ms();
        for (int k = 0; k < nfds; k++) {
            short rev = pfds[k].revents;
            if (rev == 0) continue;

            if (slot_map[k] < 0) {
                if (rev & POLLIN) {
                    while (!(max_requests > 0 && served >= max_requests)) {
                        struct sockaddr_in cli_addr;
                        socklen_t cli_len = sizeof(cli_addr);
                        memset(&cli_addr, 0, sizeof(cli_addr));
                        int cli = accept(srv, (struct sockaddr *)&cli_addr, &cli_len);
                        if (cli < 0) {
                            if (errno == EINTR) continue;
                            break;
                        }
                        uint32_t client_ip = cli_addr.sin_addr.s_addr;
                        if (!firl_rate_check_and_record(rl_ring, FIRL_RL_CAP, &rl_pos, client_ip, rate_limit)) {
                            (void)send(cli, ERR_RL, sizeof(ERR_RL) - 1u, rl_send_flags);
                            close(cli);
                            served++;
                            continue;
                        }
                        if (firl_set_nonblock(cli) != 0) {
                            close(cli);
                            continue;
                        }
                        int slot = -1;
                        int oldest = 0;
                        for (int i = 0; i < FIRL_MAX_CONNS; i++) {
                            if (conns[i].fd < 0) {
                                slot = i;
                                break;
                            }
                            if (conns[i].last_active_ms < conns[oldest].last_active_ms) {
                                oldest = i;
                            }
                        }
                        if (slot < 0) {
                            firl_conn_close(&conns[oldest]);
                            slot = oldest;
                        }
                        conns[slot].fd = cli;
                        conns[slot].client_ip = client_ip;
                        conns[slot].rlen = 0;
                        conns[slot].dyn_wbuf = NULL;
                        conns[slot].dyn_wcap = 0u;
                        conns[slot].wlen = 0;
                        conns[slot].wsent = 0;
                        conns[slot].last_active_ms = now;
                        conns[slot].req_count = 0;
                        conns[slot].close_after_write = 0;
                    }
                }
                continue;
            }

            FirlConn *c = &conns[slot_map[k]];
            if (c->fd < 0) continue;
            if (rev & (POLLERR | POLLNVAL)) {
                firl_conn_close(c);
                continue;
            }
            if ((rev & POLLOUT) && c->wsent < c->wlen) {
                if (firl_conn_flush(c, now) != 0) {
                    firl_conn_close(c);
                    continue;
                }
                if (c->fd < 0) continue;
            }
            if ((rev & (POLLIN | POLLHUP)) && !c->close_after_write &&
                c->wsent == c->wlen && c->rlen < sizeof(c->rbuf)) {
                ssize_t r = recv(c->fd, c->rbuf + c->rlen, sizeof(c->rbuf) - c->rlen, 0);
                if (r > 0) {
                    c->rlen += (size_t)r;
                    c->last_active_ms = now;
                } else if (r == 0) {
                    firl_conn_close(c);
                    continue;
                } else {
                    if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                        firl_conn_close(c);
                        continue;
                    }
                }
            }

            while (c->fd >= 0 && !c->close_after_write && c->wsent == c->wlen) {
                if (c->rlen >= 1u && c->rbuf[0] != (uint8_t)'F') {
                    firl_conn_close(c);
                    served++;
                    break;
                }
                if (c->rlen >= 2u && c->rbuf[1] != (uint8_t)'3') {
                    firl_conn_close(c);
                    served++;
                    break;
                }
                if (c->rlen < 4u) {
                    break;
                }
                uint16_t body_len = (uint16_t)(((uint16_t)c->rbuf[2] << 8) | (uint16_t)c->rbuf[3]);
                if (body_len < 112u || body_len > 4092u) {
                    firl_conn_close(c);
                    served++;
                    break;
                }
                size_t frame_len = 4u + (size_t)body_len;
                if (c->rlen < frame_len) {
                    break;
                }
                if (c->req_count > 0 &&
                    !firl_rate_check_and_record(rl_ring, FIRL_RL_CAP, &rl_pos, c->client_ip, rate_limit)) {
                    firl_conn_close(c);
                    served++;
                    break;
                }

                uint8_t frame_copy[FIRL_CONN_RBUF];
                memcpy(frame_copy, c->rbuf, frame_len);
                size_t rem = c->rlen - frame_len;
                if (rem > 0u) {
                    memmove(c->rbuf, c->rbuf + frame_len, rem);
                }
                fir_2fa_memzero(c->rbuf + rem, frame_len);
                c->rlen = rem;

                size_t resp_len = 0u;
                int hrc = firl_v3_handle_frame(
                    frame_copy, frame_len,
                    c->client_ip,
                    srv_priv, srv_pub,
                    has_master_key ? master_key : NULL,
                    &auth_cfg,
                    rpc_lim,
                    &enclave_store,
                    &stream_store,
                    allow_static_key_lease,
                    &allow_fns,
                    c->wbuf, sizeof(c->wbuf),
                    &c->dyn_wbuf, &c->dyn_wcap, &resp_len
                );
                fir_2fa_memzero(frame_copy, frame_len);
                c->req_count++;
                served++;

                if (hrc != 0 || resp_len == 0u) {
                    firl_conn_close(c);
                    break;
                }
                c->wlen = resp_len;
                c->wsent = 0u;
                if (max_requests > 0 && served >= max_requests) {
                    c->close_after_write = 1;
                }
                if (firl_conn_flush(c, now) != 0) {
                    firl_conn_close(c);
                    break;
                }
            }
        }
    }

    exit_rc = 0;

cleanup:
    if (conns) {
        for (int i = 0; i < FIRL_MAX_CONNS; i++) {
            firl_conn_close(&conns[i]);
        }
        free(conns);
    }
    free(rl_ring);
    if (rpc_lim) {
        fir_2fa_memzero(rpc_lim, sizeof(*rpc_lim));
        free(rpc_lim);
    }
    if (srv >= 0) close(srv);
    fir_stream_store_free(&stream_store);
    fir_enclave_store_free(&enclave_store);
    fir_2fa_memzero(&auth_cfg, sizeof(auth_cfg));
    fir_2fa_memzero(master_key, sizeof(master_key));
    fir_2fa_memzero(enclave_verify_key, sizeof(enclave_verify_key));
    fir_2fa_memzero(srv_priv, sizeof(srv_priv));
    fir_2fa_memzero(srv_pub, sizeof(srv_pub));
    fir_2fa_memzero(key_hex_buf, sizeof(key_hex_buf));
    fir_2fa_memzero(srv_key_hex_buf, sizeof(srv_key_hex_buf));
    fir_2fa_memzero(enclave_sign_key_hex_buf, sizeof(enclave_sign_key_hex_buf));
    return exit_rc;
}

/* =========================================================================
 * FIR3 AEAD Runner C11 Emitter (--external-key and --fir-lease V3)
 * ========================================================================= */

static void firl_emit_raw_runner_runtime_c(FILE *f) {
    fputs(fir_shield_raw_syscalls_c(), f);
    fprintf(f,
        "#ifndef FIR_RAW_MMAP_DEFINED\n"
        "#define FIR_RAW_MMAP_DEFINED 1\n"
        "#if defined(__linux__) && defined(__x86_64__)\n"
        "#define FIR_SYS_mmap     9L\n"
        "#define FIR_SYS_mprotect 10L\n"
        "#define FIR_SYS_munmap   11L\n"
        "static inline void *fir_raw_mmap(void *_a, size_t _n, int _p, int _fl, int _fd, long _off) {\n"
        "    long _r = fir_sys6(FIR_SYS_mmap, (long)(uintptr_t)_a, (long)_n, (long)_p, (long)_fl, (long)_fd, _off);\n"
        "    if (_r < 0 && _r > -4096) return MAP_FAILED;\n"
        "    return (void *)(uintptr_t)_r;\n"
        "}\n"
        "static inline int fir_raw_mprotect(void *_a, size_t _n, int _p) {\n"
        "    long _r = fir_sys3(FIR_SYS_mprotect, (long)(uintptr_t)_a, (long)_n, (long)_p);\n"
        "    return (_r < 0 && _r > -4096) ? -1 : 0;\n"
        "}\n"
        "static inline int fir_raw_munmap(void *_a, size_t _n) {\n"
        "    long _r = fir_sys2(FIR_SYS_munmap, (long)(uintptr_t)_a, (long)_n);\n"
        "    return (_r < 0 && _r > -4096) ? -1 : 0;\n"
        "}\n"
        "#else\n"
        "static inline void *fir_raw_mmap(void *_a, size_t _n, int _p, int _fl, int _fd, long _off) {\n"
        "    return mmap(_a, _n, _p, _fl, _fd, (off_t)_off);\n"
        "}\n"
        "static inline int fir_raw_mprotect(void *_a, size_t _n, int _p) {\n"
        "    return mprotect(_a, _n, _p);\n"
        "}\n"
        "static inline int fir_raw_munmap(void *_a, size_t _n) {\n"
        "    return munmap(_a, _n);\n"
        "}\n"
        "#endif\n"
        "#endif\n\n"
        "extern char **environ;\n\n"
        "static int fir_runner_antidebug_ok(int _allow_eacces) {\n"
        "#ifdef __linux__\n"
        "    {\n"
        "        const char p1[] = {'L','D','_','P','R','E','L','O','A','D','='};\n"
        "        const char p2[] = {'L','D','_','A','U','D','I','T','='};\n"
        "        /* 1a. Direct in-process environ check (immune to PR_SET_DUMPABLE EACCES) */\n"
        "        if (environ) {\n"
        "            for (char **ep = environ; *ep != NULL; ep++) {\n"
        "                const char *e = *ep;\n"
        "                size_t el = strlen(e);\n"
        "                if ((el > 11u && memcmp(e, p1, 11u) == 0) ||\n"
        "                    (el > 9u && memcmp(e, p2, 9u) == 0)) {\n"
        "                    return 0;\n"
        "                }\n"
        "            }\n"
        "        }\n"
        "        /* 1b. Raw syscall /proc/self/environ scan (immune to LD_PRELOAD libc hooks) */\n"
        "        const char epath[] = {'/','p','r','o','c','/','s','e','l','f','/','e','n','v','i','r','o','n',0};\n"
        "        long fd = fir_raw_openat(-100, epath, 0, 0);\n"
        "        if (fd < 0) {\n"
        "            if (!(_allow_eacces && fd == -13L)) return 0;\n"
        "        } else {\n"
        "            char buf[2048];\n"
        "            char pfx[16];\n"
        "            size_t pfx_len = 0u;\n"
        "            int bad = 0;\n"
        "            for (;;) {\n"
        "                long nr = fir_raw_read((int)fd, buf, sizeof(buf));\n"
        "                if (nr == -4L) continue;\n"
        "                if (nr <= 0) break;\n"
        "                for (long i = 0; i < nr; i++) {\n"
        "                    char ch = buf[i];\n"
        "                    if (ch == '\\0') {\n"
        "                        if ((pfx_len > 11u && memcmp(pfx, p1, 11u) == 0) ||\n"
        "                            (pfx_len > 9u && memcmp(pfx, p2, 9u) == 0)) {\n"
        "                            bad = 1;\n"
        "                        }\n"
        "                        pfx_len = 0u;\n"
        "                    } else if (pfx_len < sizeof(pfx)) {\n"
        "                        pfx[pfx_len++] = ch;\n"
        "                    }\n"
        "                }\n"
        "                if (bad) break;\n"
        "            }\n"
        "            if ((pfx_len > 11u && memcmp(pfx, p1, 11u) == 0) ||\n"
        "                (pfx_len > 9u && memcmp(pfx, p2, 9u) == 0)) {\n"
        "                bad = 1;\n"
        "            }\n"
        "            (void)fir_raw_close((int)fd);\n"
        "            if (bad) return 0;\n"
        "        }\n"
        "    }\n"
        "    /* 2. Raw syscall /proc/self/status scan for TracerPid != 0 */\n"
        "    {\n"
        "        const char sp[] = {'/','p','r','o','c','/','s','e','l','f','/','s','t','a','t','u','s',0};\n"
        "        const char tp[] = {'T','r','a','c','e','r','P','i','d',':'};\n"
        "        long fd = fir_raw_openat(-100, sp, 0, 0);\n"
        "        if (fd >= 0) {\n"
        "            char sbuf[4096];\n"
        "            size_t got = 0u;\n"
        "            while (got + 1u < sizeof(sbuf)) {\n"
        "                long nr = fir_raw_read((int)fd, sbuf + got, sizeof(sbuf) - 1u - got);\n"
        "                if (nr == -4L) continue;\n"
        "                if (nr <= 0) break;\n"
        "                got += (size_t)nr;\n"
        "            }\n"
        "            (void)fir_raw_close((int)fd);\n"
        "            sbuf[got] = '\\0';\n"
        "            size_t pos = 0u;\n"
        "            while (pos < got) {\n"
        "                size_t ls = pos;\n"
        "                while (pos < got && sbuf[pos] != '\\n') pos++;\n"
        "                size_t le = pos;\n"
        "                if (pos < got && sbuf[pos] == '\\n') pos++;\n"
        "                if (le - ls >= 10u && memcmp(sbuf + ls, tp, 10u) == 0) {\n"
        "                    size_t q = ls + 10u;\n"
        "                    while (q < le && (sbuf[q] == ' ' || sbuf[q] == '\\t')) q++;\n"
        "                    long pid = 0;\n"
        "                    while (q < le && sbuf[q] >= '0' && sbuf[q] <= '9') {\n"
        "                        pid = pid * 10 + (long)(sbuf[q] - '0');\n"
        "                        q++;\n"
        "                    }\n"
        "                    if (pid != 0) return 0;\n"
        "                    break;\n"
        "                }\n"
        "            }\n"
        "        }\n"
        "    }\n"
        "#else\n"
        "    (void)_allow_eacces;\n"
        "#endif\n"
        "    return 1;\n"
        "}\n\n"
        "static void __attribute__((constructor)) fir_harden_nodump(void) {\n"
        "    /* Check raw /proc/self/environ + /proc/self/status BEFORE PR_SET_DUMPABLE=0 restricts /proc/self/environ */\n"
        "    if (!fir_runner_antidebug_ok(0)) {\n"
        "        fir_raw_exit_group(9);\n"
        "    }\n"
        "    struct rlimit rl = { 0, 0 };\n"
        "    (void)fir_raw_setrlimit((long)RLIMIT_CORE, &rl);\n"
        "#ifdef __linux__\n"
        "#ifdef PR_SET_DUMPABLE\n"
        "    (void)fir_raw_prctl((long)PR_SET_DUMPABLE, 0L, 0L, 0L, 0L);\n"
        "#endif\n"
        "#endif\n"
        "}\n\n"
    );
}

static void firl_emit_byte_array(FILE *f, const char *name, const uint8_t *data, size_t len) {
    fprintf(f, "static const uint8_t %s[%zu] = {\n", name, len);
    for (size_t i = 0; i < len; i++) {
        if ((i % 16u) == 0u) fprintf(f, "    ");
        fprintf(f, "0x%02x%s", data[i], (i + 1u < len) ? "," : "");
        if ((i % 16u) == 15u || i + 1u == len) fprintf(f, "\n");
    }
    fprintf(f, "};\n\n");
}

static int firl_write_fir3_runner_c(
    const char *c_path,
    int lease_mode,
    const uint8_t bin_id[32],
    const uint8_t nonce[12],
    const uint8_t *ct,
    size_t ct_len,
    const uint8_t tag[32],
    const uint8_t server_pub[32],
    const char *lease_host,
    uint16_t lease_port,
    int print_result,
    int is_pic_polyvm
) {
    int cfd = open(c_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (cfd < 0) {
        fprintf(stderr, "failed to create runner source %s: %s\n", c_path, strerror(errno));
        return -1;
    }
    FILE *f = fdopen(cfd, "wb");
    if (!f) {
        fprintf(stderr, "failed to fdopen runner source %s: %s\n", c_path, strerror(errno));
        close(cfd);
        unlink(c_path);
        return -1;
    }

    fprintf(f,
        "#define _DEFAULT_SOURCE\n"
        "#define _POSIX_C_SOURCE 200809L\n"
        "#include <errno.h>\n"
        "#include <stdint.h>\n"
        "#include <stddef.h>\n"
        "#include <stdio.h>\n"
        "#include <stdlib.h>\n"
        "#include <string.h>\n"
        "#include <unistd.h>\n"
        "#include <sys/mman.h>\n"
        "#include <sys/resource.h>\n"
        "#ifdef __linux__\n"
        "#include <sys/prctl.h>\n"
        "#endif\n"
    );
    if (lease_mode) {
        fprintf(f,
            "#include <arpa/inet.h>\n"
            "#include <netinet/in.h>\n"
            "#include <sys/socket.h>\n"
            "#include <sys/time.h>\n"
        );
    }
    fprintf(f,
        "#ifndef MAP_ANONYMOUS\n"
        "#define MAP_ANONYMOUS MAP_ANON\n"
        "#endif\n"
    );
    firl_emit_raw_runner_runtime_c(f);

    if (fir_emit_x25519_aead_c(f) != 0) {
        fclose(f);
        firl_wipe_and_unlink(c_path);
        return -1;
    }
    fprintf(f, "\n");

    firl_emit_byte_array(f, "_VX_BIN_ID", bin_id, 32u);
    firl_emit_byte_array(f, "_VX_NONCE", nonce, 12u);
    firl_emit_byte_array(f, "_VX_TAG", tag, 32u);
    firl_emit_byte_array(f, "_VX_CT", ct, ct_len);

    if (lease_mode) {
        firl_emit_byte_array(f, "_VX_SRV_PUB", server_pub, 32u);
        fprintf(f,
            "static const char _VX_LHOST[] = \"%s\";\n"
            "static const uint16_t _VX_LPORT = %u;\n\n"
            "static int _vx_send_all(int fd, const uint8_t *buf, size_t n) {\n"
            "#ifdef MSG_NOSIGNAL\n"
            "    const int flags = MSG_NOSIGNAL;\n"
            "#else\n"
            "    const int flags = 0;\n"
            "#endif\n"
            "    size_t sent = 0u;\n"
            "    while (sent < n) {\n"
            "        ssize_t w = send(fd, buf + sent, n - sent, flags);\n"
            "        if (w < 0) {\n"
            "            if (errno == EINTR) continue;\n"
            "            return 0;\n"
            "        }\n"
            "        if (w == 0) return 0;\n"
            "        sent += (size_t)w;\n"
            "    }\n"
            "    return 1;\n"
            "}\n"
            "static int _vx_recv_all(int fd, uint8_t *buf, size_t n) {\n"
            "    size_t got = 0u;\n"
            "    while (got < n) {\n"
            "        ssize_t r = recv(fd, buf + got, n - got, 0);\n"
            "        if (r < 0) {\n"
            "            if (errno == EINTR) continue;\n"
            "            return 0;\n"
            "        }\n"
            "        if (r == 0) return 0;\n"
            "        got += (size_t)r;\n"
            "    }\n"
            "    return 1;\n"
            "}\n"
            "static int _vx_obtain_key(uint8_t k_bin_out[32]) {\n"
            , lease_host, (unsigned)lease_port);
        {
            uint8_t _vl[16];
            fir_var_link_v3_label(_vl);
            fprintf(f,
                "    static const uint8_t v3_lbl[16] = { %u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u };\n",
                _vl[0],_vl[1],_vl[2],_vl[3],_vl[4],_vl[5],_vl[6],_vl[7],
                _vl[8],_vl[9],_vl[10],_vl[11],_vl[12],_vl[13],_vl[14],_vl[15]);
        }
        fprintf(f,
            "    static const uint8_t req_pfx[5] = { 'F','3','R','E','Q' };\n"
            "    static const uint8_t rsp_pfx[5] = { 'F','3','R','S','P' };\n"
            "    const char *tok = getenv(\"FIR_USER_TOKEN\");\n"
            "    if (!tok) return 0;\n"
            "    size_t tok_len = strlen(tok);\n"
            "    if (tok_len < 1u || tok_len > 256u) return 0;\n"
            "    uint8_t e_priv[32], e_pub[32], ss[32], info[80], okm[64];\n"
            "    uint8_t req_nonce[12], req_aad[37], resp_aad[37];\n"
            "    uint8_t pt[35 + 256];\n"
            "    uint8_t frame[4 + 32 + 12 + 35 + 256 + 32];\n"
            "    uint8_t resp_hdr[4], rbody[256], rpt[256];\n"
            "    int ok = 0, fd = -1;\n"
            "    memset(e_priv, 0, sizeof(e_priv)); memset(e_pub, 0, sizeof(e_pub));\n"
            "    memset(ss, 0, sizeof(ss)); memset(info, 0, sizeof(info)); memset(okm, 0, sizeof(okm));\n"
            "    memset(req_nonce, 0, sizeof(req_nonce)); memset(req_aad, 0, sizeof(req_aad));\n"
            "    memset(resp_aad, 0, sizeof(resp_aad)); memset(pt, 0, sizeof(pt));\n"
            "    memset(frame, 0, sizeof(frame)); memset(resp_hdr, 0, sizeof(resp_hdr));\n"
            "    memset(rbody, 0, sizeof(rbody)); memset(rpt, 0, sizeof(rpt));\n"
            "    if (_fx_urandom(e_priv, 32u) != 0) goto out;\n"
            "    _fx_x25519_public(e_pub, e_priv);\n"
            "    _fx_x25519(ss, e_priv, _VX_SRV_PUB);\n"
            "    _fx_memzero(e_priv, sizeof(e_priv));\n"
            "    if (_fx_x25519_is_zero(ss)) goto out;\n"
            "    memcpy(info, v3_lbl, 16u);\n"
            "    memcpy(info + 16u, e_pub, 32u);\n"
            "    memcpy(info + 48u, _VX_SRV_PUB, 32u);\n"
            "    _fx_hkdf(ss, 32u, NULL, 0u, info, 80u, okm, 64u);\n"
            "    _fx_memzero(ss, sizeof(ss));\n"
            "    pt[0] = 0x01u;\n"
            "    memcpy(pt + 1u, _VX_BIN_ID, 32u);\n"
            "    pt[33] = (uint8_t)(tok_len & 0xffu);\n"
            "    pt[34] = (uint8_t)((tok_len >> 8) & 0xffu);\n"
            "    memcpy(pt + 35u, tok, tok_len);\n"
            "    size_t pt_len = 35u + tok_len;\n"
            "    memcpy(req_aad, req_pfx, 5u);\n"
            "    memcpy(req_aad + 5u, e_pub, 32u);\n"
            "    if (_fx_urandom(req_nonce, 12u) != 0) goto out;\n"
            "    uint16_t body_len = (uint16_t)(32u + 12u + pt_len + 32u);\n"
            "    frame[0] = (uint8_t)'F'; frame[1] = (uint8_t)'3';\n"
            "    frame[2] = (uint8_t)((body_len >> 8) & 0xffu);\n"
            "    frame[3] = (uint8_t)(body_len & 0xffu);\n"
            "    memcpy(frame + 4u, e_pub, 32u);\n"
            "    memcpy(frame + 36u, req_nonce, 12u);\n"
            "    if (_fx_aead_seal(okm, req_nonce, req_aad, 37u, pt, pt_len,\n"
            "                      frame + 48u, frame + 48u + pt_len) != 0) goto out;\n"
            "    _fx_memzero(pt, sizeof(pt));\n"
            "    fd = socket(AF_INET, SOCK_STREAM, 0);\n"
            "    if (fd < 0) goto out;\n"
            "    struct timeval tv; tv.tv_sec = 3; tv.tv_usec = 0;\n"
            "    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));\n"
            "    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));\n"
            "    struct sockaddr_in sa; memset(&sa, 0, sizeof(sa));\n"
            "    sa.sin_family = AF_INET; sa.sin_port = htons(_VX_LPORT);\n"
            "    if (strcmp(_VX_LHOST, \"localhost\") == 0) {\n"
            "        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);\n"
            "    } else if (inet_pton(AF_INET, _VX_LHOST, &sa.sin_addr) != 1) {\n"
            "        goto out;\n"
            "    }\n"
            "    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) goto out;\n"
            "    if (!_vx_send_all(fd, frame, 4u + (size_t)body_len)) goto out;\n"
            "    if (!_vx_recv_all(fd, resp_hdr, 4u)) goto out;\n"
            "    if (resp_hdr[0] != (uint8_t)'F' || resp_hdr[1] != (uint8_t)'3') goto out;\n"
            "    uint16_t rbody_len = (uint16_t)(((uint16_t)resp_hdr[2] << 8) | (uint16_t)resp_hdr[3]);\n"
            "    if (rbody_len < 45u || rbody_len > sizeof(rbody)) goto out;\n"
            "    if (!_vx_recv_all(fd, rbody, (size_t)rbody_len)) goto out;\n"
            "    close(fd); fd = -1;\n"
            "    size_t rct_len = (size_t)rbody_len - 44u;\n"
            "    memcpy(resp_aad, rsp_pfx, 5u);\n"
            "    memcpy(resp_aad + 5u, e_pub, 32u);\n"
            "    if (_fx_aead_open(okm + 32u, rbody, resp_aad, 37u,\n"
            "                      rbody + 12u, rct_len, rbody + 12u + rct_len, rpt) != 0) goto out;\n"
            "    if (rct_len == 33u && rpt[0] == 0x00u) {\n"
            "        memcpy(k_bin_out, rpt + 1u, 32u);\n"
            "        ok = 1;\n"
            "    }\n"
            "out:\n"
            "    if (fd >= 0) close(fd);\n"
            "    _fx_memzero(e_priv, sizeof(e_priv)); _fx_memzero(e_pub, sizeof(e_pub));\n"
            "    _fx_memzero(ss, sizeof(ss)); _fx_memzero(info, sizeof(info));\n"
            "    _fx_memzero(okm, sizeof(okm)); _fx_memzero(req_nonce, sizeof(req_nonce));\n"
            "    _fx_memzero(req_aad, sizeof(req_aad)); _fx_memzero(resp_aad, sizeof(resp_aad));\n"
            "    _fx_memzero(pt, sizeof(pt)); _fx_memzero(frame, sizeof(frame));\n"
            "    _fx_memzero(resp_hdr, sizeof(resp_hdr)); _fx_memzero(rbody, sizeof(rbody));\n"
            "    _fx_memzero(rpt, sizeof(rpt));\n"
            "    return ok;\n"
            "}\n\n"
        );
    } else {
        fprintf(f,
            "static int _vx_hex_val(char c) {\n"
            "    if (c >= '0' && c <= '9') return c - '0';\n"
            "    if (c >= 'a' && c <= 'f') return c - 'a' + 10;\n"
            "    if (c >= 'A' && c <= 'F') return c - 'A' + 10;\n"
            "    return -1;\n"
            "}\n"
            "static int _vx_obtain_key(uint8_t k_ext_out[32]) {\n"
            "    const char *ek = getenv(\"FIR_EXEC_KEY\");\n"
            "    if (!ek || strlen(ek) != 64u) return 0;\n"
            "    for (int i = 0; i < 32; i++) {\n"
            "        int hi = _vx_hex_val(ek[i * 2]);\n"
            "        int lo = _vx_hex_val(ek[i * 2 + 1]);\n"
            "        if (hi < 0 || lo < 0) { _fx_memzero(k_ext_out, 32u); return 0; }\n"
            "        k_ext_out[i] = (uint8_t)((hi << 4) | lo);\n"
            "    }\n"
            "    return 1;\n"
            "}\n\n"
        );
    }

    fprintf(f,
        "int main(void) {\n"
        "    if (!fir_runner_antidebug_ok(1)) {\n"
        "        fir_raw_exit_group(9);\n"
        "    }\n"
        "    uint8_t k_bin[32];\n"
        "    if (!_vx_obtain_key(k_bin)) {\n"
        "        _fx_memzero(k_bin, sizeof(k_bin));\n"
        "        return 5;\n"
        "    }\n"
        "    size_t plen = sizeof(_VX_CT);\n"
        "    size_t map_len = (plen + 4095u) & ~((size_t)4095u);\n"
        "    if (map_len == 0u) map_len = 4096u;\n"
        "    uint8_t *code = (uint8_t *)fir_raw_mmap(NULL, map_len, PROT_READ | PROT_WRITE,\n"
        "                                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);\n"
        "    if (code == MAP_FAILED) {\n"
        "        _fx_memzero(k_bin, sizeof(k_bin));\n"
        "        return 1;\n"
        "    }\n"
        "    int dec_rc = _fx_aead_open(k_bin, _VX_NONCE, _VX_BIN_ID, 32u,\n"
        "                               _VX_CT, plen, _VX_TAG, code);\n"
        "    _fx_memzero(k_bin, sizeof(k_bin));\n"
        "    if (dec_rc != 0) {\n"
        "        _fx_memzero(code, plen);\n"
        "        fir_raw_munmap(code, map_len);\n"
        "        return %d;\n"
        "    }\n"
        "    if (!fir_runner_antidebug_ok(1)) {\n"
        "        _fx_memzero(code, plen);\n"
        "        fir_raw_munmap(code, map_len);\n"
        "        fir_raw_exit_group(9);\n"
        "    }\n"
        "    if (fir_raw_mprotect(code, map_len, PROT_READ | PROT_EXEC) != 0) {\n"
        "        _fx_memzero(code, plen);\n"
        "        fir_raw_munmap(code, map_len);\n"
        "        return 1;\n"
        "    }\n",
        lease_mode ? 4 : 5
    );
    if (is_pic_polyvm) {
        fprintf(f,
            "    uint64_t (*_fir_entry_fn)(void) = NULL;\n"
            "    memcpy(&_fir_entry_fn, &code, sizeof(_fir_entry_fn));\n"
            "    uint64_t ret_rax = _fir_entry_fn();\n"
            "    if (fir_raw_mprotect(code, map_len, PROT_READ | PROT_WRITE) == 0) {\n"
            "        _fx_memzero(code, plen);\n"
            "    }\n"
            "    fir_raw_munmap(code, map_len);\n"
        );
    } else {
        fprintf(f,
            "    uint64_t ret_rax = 0, ret_rdx = 0;\n"
            "    uint64_t dummy_ctx[8] = {0};\n"
            "    __asm__ volatile(\n"
            "        \"mov %%[ctx], %%%%r12\\n\\t\"\n"
            "        \"call *%%[fn]\\n\\t\"\n"
            "        : \"=a\"(ret_rax), \"=d\"(ret_rdx)\n"
            "        : [fn] \"r\"(code), [ctx] \"r\"(dummy_ctx)\n"
            "        : \"rcx\", \"rsi\", \"rdi\", \"r8\", \"r9\", \"r10\", \"r11\", \"r12\", \"memory\", \"cc\"\n"
            "    );\n"
            "    if (fir_raw_mprotect(code, map_len, PROT_READ | PROT_WRITE) == 0) {\n"
            "        _fx_memzero(code, plen);\n"
            "    }\n"
            "    _fx_memzero(dummy_ctx, sizeof(dummy_ctx));\n"
            "    fir_raw_munmap(code, map_len);\n"
            "    if (ret_rdx != 0) return 6;\n"
        );
    }
    if (print_result) {
        fprintf(f,
            "    printf(\"%%llu\\n\", (unsigned long long)ret_rax);\n"
            "    return 0;\n"
            "}\n"
        );
    } else {
        fprintf(f,
            "    return (int)(ret_rax & 0xffULL);\n"
            "}\n"
        );
    }

    int err = ferror(f) ? -1 : 0;
    if (fclose(f) != 0) err = -1;
    if (err != 0) {
        firl_wipe_and_unlink(c_path);
        return -1;
    }
    return 0;
}

/* Thin V4 streaming client runner (--fir-lease): embeds ZERO bytes of code and ZERO bytes of K_bin.
 * Only embeds S_pub[32], bin_id[32], lease_host, and lease_port.
 * Requests op=0x03 (STREAM_EXEC) over X25519 V3, receives F4 ephemeral-key-encrypted payload,
 * decrypts into anonymous mmap, mprotect(PROT_READ|PROT_EXEC), executes, re-protects, wipes & munmaps. */
static int firl_write_fir4_stream_runner_c(
    const char *c_path,
    const uint8_t bin_id[32],
    const uint8_t server_pub[32],
    const char *lease_host,
    uint16_t lease_port,
    int print_result,
    int is_pic_polyvm
) {
    int cfd = open(c_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (cfd < 0) {
        fprintf(stderr, "failed to create runner source %s: %s\n", c_path, strerror(errno));
        return -1;
    }
    FILE *f = fdopen(cfd, "wb");
    if (!f) {
        fprintf(stderr, "failed to fdopen runner source %s: %s\n", c_path, strerror(errno));
        close(cfd);
        unlink(c_path);
        return -1;
    }

    fprintf(f,
        "#define _DEFAULT_SOURCE\n"
        "#define _POSIX_C_SOURCE 200809L\n"
        "#include <errno.h>\n"
        "#include <stdint.h>\n"
        "#include <stddef.h>\n"
        "#include <stdio.h>\n"
        "#include <stdlib.h>\n"
        "#include <string.h>\n"
        "#include <unistd.h>\n"
        "#include <sys/mman.h>\n"
        "#include <sys/resource.h>\n"
        "#include <arpa/inet.h>\n"
        "#include <netinet/in.h>\n"
        "#include <sys/socket.h>\n"
        "#include <sys/time.h>\n"
        "#ifdef __linux__\n"
        "#include <sys/prctl.h>\n"
        "#endif\n"
        "#ifndef MAP_ANONYMOUS\n"
        "#define MAP_ANONYMOUS MAP_ANON\n"
        "#endif\n"
    );
    firl_emit_raw_runner_runtime_c(f);

    if (fir_emit_x25519_aead_c(f) != 0) {
        fclose(f);
        firl_wipe_and_unlink(c_path);
        return -1;
    }
    fprintf(f, "\n");

    firl_emit_byte_array(f, "FIR4_BIN_ID", bin_id, 32u);
    firl_emit_byte_array(f, "FIR4_SERVER_PUB", server_pub, 32u);
    fprintf(f,
        "static const char FIR4_LEASE_HOST[] = \"%s\";\n"
        "static const uint16_t FIR4_LEASE_PORT = %u;\n\n"
        "static int fir4_send_all(int fd, const uint8_t *buf, size_t n) {\n"
        "#ifdef MSG_NOSIGNAL\n"
        "    const int flags = MSG_NOSIGNAL;\n"
        "#else\n"
        "    const int flags = 0;\n"
        "#endif\n"
        "    size_t sent = 0u;\n"
        "    while (sent < n) {\n"
        "        ssize_t w = send(fd, buf + sent, n - sent, flags);\n"
        "        if (w < 0) {\n"
        "            if (errno == EINTR) continue;\n"
        "            return 0;\n"
        "        }\n"
        "        if (w == 0) return 0;\n"
        "        sent += (size_t)w;\n"
        "    }\n"
        "    return 1;\n"
        "}\n"
        "static int fir4_recv_all(int fd, uint8_t *buf, size_t n) {\n"
        "    size_t got = 0u;\n"
        "    while (got < n) {\n"
        "        ssize_t r = recv(fd, buf + got, n - got, 0);\n"
        "        if (r < 0) {\n"
        "            if (errno == EINTR) continue;\n"
        "            return 0;\n"
        "        }\n"
        "        if (r == 0) return 0;\n"
        "        got += (size_t)r;\n"
        "    }\n"
        "    return 1;\n"
        "}\n"
        "static int fir4_stream_payload(uint8_t **code_out, size_t *plen_out, size_t *map_len_out) {\n"
        , lease_host, (unsigned)lease_port);
    {
        uint8_t _vl[16];
        fir_var_link_v3_label(_vl);
        fprintf(f,
            "    static const uint8_t v3_lbl[16] = { %u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u };\n",
            _vl[0],_vl[1],_vl[2],_vl[3],_vl[4],_vl[5],_vl[6],_vl[7],
            _vl[8],_vl[9],_vl[10],_vl[11],_vl[12],_vl[13],_vl[14],_vl[15]);
    }
    fprintf(f,
        "    static const uint8_t req_pfx[5] = { 'F','3','R','E','Q' };\n"
        "    static const uint8_t rsp_pfx[5] = { 'F','4','R','S','P' };\n"
        "    *code_out = NULL; *plen_out = 0u; *map_len_out = 0u;\n"
        "    const char *tok = getenv(\"FIR_USER_TOKEN\");\n"
        "    if (!tok) return 0;\n"
        "    size_t tok_len = strlen(tok);\n"
        "    if (tok_len < 1u || tok_len > 256u) return 0;\n"
        "    uint8_t e_priv[32], e_pub[32], ss[32], info[80], okm[64];\n"
        "    uint8_t req_nonce[12], req_aad[37], resp_aad[37];\n"
        "    uint8_t pt[35 + 256];\n"
        "    uint8_t frame[4 + 32 + 12 + 35 + 256 + 32];\n"
        "    uint8_t resp_hdr[6];\n"
        "    uint8_t *rbody = NULL; size_t rbody_len = 0u;\n"
        "    uint8_t *rpt = NULL; size_t rct_len = 0u;\n"
        "    int ok = 0, fd = -1;\n"
        "    memset(e_priv, 0, sizeof(e_priv)); memset(e_pub, 0, sizeof(e_pub));\n"
        "    memset(ss, 0, sizeof(ss)); memset(info, 0, sizeof(info)); memset(okm, 0, sizeof(okm));\n"
        "    memset(req_nonce, 0, sizeof(req_nonce)); memset(req_aad, 0, sizeof(req_aad));\n"
        "    memset(resp_aad, 0, sizeof(resp_aad)); memset(pt, 0, sizeof(pt));\n"
        "    memset(frame, 0, sizeof(frame)); memset(resp_hdr, 0, sizeof(resp_hdr));\n"
        "    if (_fx_urandom(e_priv, 32u) != 0) goto out;\n"
        "    _fx_x25519_public(e_pub, e_priv);\n"
        "    _fx_x25519(ss, e_priv, FIR4_SERVER_PUB);\n"
        "    _fx_memzero(e_priv, sizeof(e_priv));\n"
        "    if (_fx_x25519_is_zero(ss)) goto out;\n"
        "    memcpy(info, v3_lbl, 16u);\n"
        "    memcpy(info + 16u, e_pub, 32u);\n"
        "    memcpy(info + 48u, FIR4_SERVER_PUB, 32u);\n"
        "    _fx_hkdf(ss, 32u, NULL, 0u, info, 80u, okm, 64u);\n"
        "    _fx_memzero(ss, sizeof(ss));\n"
        "    pt[0] = 0x03u;\n"
        "    memcpy(pt + 1u, FIR4_BIN_ID, 32u);\n"
        "    pt[33] = (uint8_t)(tok_len & 0xffu);\n"
        "    pt[34] = (uint8_t)((tok_len >> 8) & 0xffu);\n"
        "    memcpy(pt + 35u, tok, tok_len);\n"
        "    size_t pt_len = 35u + tok_len;\n"
        "    memcpy(req_aad, req_pfx, 5u);\n"
        "    memcpy(req_aad + 5u, e_pub, 32u);\n"
        "    if (_fx_urandom(req_nonce, 12u) != 0) goto out;\n"
        "    uint16_t body_len = (uint16_t)(32u + 12u + pt_len + 32u);\n"
        "    frame[0] = (uint8_t)'F'; frame[1] = (uint8_t)'3';\n"
        "    frame[2] = (uint8_t)((body_len >> 8) & 0xffu);\n"
        "    frame[3] = (uint8_t)(body_len & 0xffu);\n"
        "    memcpy(frame + 4u, e_pub, 32u);\n"
        "    memcpy(frame + 36u, req_nonce, 12u);\n"
        "    if (_fx_aead_seal(okm, req_nonce, req_aad, 37u, pt, pt_len,\n"
        "                      frame + 48u, frame + 48u + pt_len) != 0) goto out;\n"
        "    _fx_memzero(pt, sizeof(pt));\n"
        "    fd = socket(AF_INET, SOCK_STREAM, 0);\n"
        "    if (fd < 0) goto out;\n"
        "    struct timeval tv; tv.tv_sec = 5; tv.tv_usec = 0;\n"
        "    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));\n"
        "    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));\n"
        "    struct sockaddr_in sa; memset(&sa, 0, sizeof(sa));\n"
        "    sa.sin_family = AF_INET; sa.sin_port = htons(FIR4_LEASE_PORT);\n"
        "    if (strcmp(FIR4_LEASE_HOST, \"localhost\") == 0) {\n"
        "        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);\n"
        "    } else if (inet_pton(AF_INET, FIR4_LEASE_HOST, &sa.sin_addr) != 1) {\n"
        "        goto out;\n"
        "    }\n"
        "    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) goto out;\n"
        "    if (!fir4_send_all(fd, frame, 4u + (size_t)body_len)) goto out;\n"
        "    _fx_memzero(frame, sizeof(frame));\n"
        "    if (!fir4_recv_all(fd, resp_hdr, 6u)) goto out;\n"
        "    if (resp_hdr[0] != (uint8_t)'F' || resp_hdr[1] != (uint8_t)'4') goto out;\n"
        "    uint32_t rbl = _fx_ld_be32(resp_hdr + 2u);\n"
        "    if (rbl < 45u || rbl > (16u << 20)) goto out;\n"
        "    rbody_len = (size_t)rbl;\n"
        "    rbody = (uint8_t *)malloc(rbody_len);\n"
        "    if (!rbody) goto out;\n"
        "    if (!fir4_recv_all(fd, rbody, rbody_len)) goto out;\n"
        "    close(fd); fd = -1;\n"
        "    rct_len = rbody_len - 44u;\n"
        "    rpt = (uint8_t *)malloc(rct_len);\n"
        "    if (!rpt) goto out;\n"
        "    memcpy(resp_aad, rsp_pfx, 5u);\n"
        "    memcpy(resp_aad + 5u, e_pub, 32u);\n"
        "    int dec_rc = _fx_aead_open(okm + 32u, rbody, resp_aad, 37u,\n"
        "                               rbody + 12u, rct_len, rbody + 12u + rct_len, rpt);\n"
        "    _fx_memzero(okm, sizeof(okm));\n"
        "    _fx_memzero(rbody, rbody_len); free(rbody); rbody = NULL; rbody_len = 0u;\n"
        "    if (dec_rc != 0 || rct_len < 2u || rpt[0] != 0x00u) goto out;\n"
        "    size_t plen = rct_len - 1u;\n"
        "    size_t map_len = (plen + 4095u) & ~((size_t)4095u);\n"
        "    if (map_len == 0u) map_len = 4096u;\n"
        "    uint8_t *code = (uint8_t *)fir_raw_mmap(NULL, map_len, PROT_READ | PROT_WRITE,\n"
        "                                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);\n"
        "    if (code == MAP_FAILED) goto out;\n"
        "    memcpy(code, rpt + 1u, plen);\n"
        "    _fx_memzero(rpt, rct_len); free(rpt); rpt = NULL; rct_len = 0u;\n"
        "    *code_out = code; *plen_out = plen; *map_len_out = map_len;\n"
        "    ok = 1;\n"
        "out:\n"
        "    if (fd >= 0) close(fd);\n"
        "    if (rbody) { _fx_memzero(rbody, rbody_len); free(rbody); }\n"
        "    if (rpt) { _fx_memzero(rpt, rct_len); free(rpt); }\n"
        "    _fx_memzero(e_priv, sizeof(e_priv)); _fx_memzero(e_pub, sizeof(e_pub));\n"
        "    _fx_memzero(ss, sizeof(ss)); _fx_memzero(info, sizeof(info));\n"
        "    _fx_memzero(okm, sizeof(okm)); _fx_memzero(req_nonce, sizeof(req_nonce));\n"
        "    _fx_memzero(req_aad, sizeof(req_aad)); _fx_memzero(resp_aad, sizeof(resp_aad));\n"
        "    _fx_memzero(pt, sizeof(pt)); _fx_memzero(frame, sizeof(frame));\n"
        "    _fx_memzero(resp_hdr, sizeof(resp_hdr));\n"
        "    return ok;\n"
        "}\n\n"
        "int main(void) {\n"
        "    if (!fir_runner_antidebug_ok(1)) {\n"
        "        fir_raw_exit_group(9);\n"
        "    }\n"
        "    uint8_t *code = NULL;\n"
        "    size_t plen = 0u, map_len = 0u;\n"
        "    if (!fir4_stream_payload(&code, &plen, &map_len)) {\n"
        "        return 5;\n"
        "    }\n"
        "    if (!fir_runner_antidebug_ok(1)) {\n"
        "        _fx_memzero(code, plen);\n"
        "        fir_raw_munmap(code, map_len);\n"
        "        fir_raw_exit_group(9);\n"
        "    }\n"
        "    if (fir_raw_mprotect(code, map_len, PROT_READ | PROT_EXEC) != 0) {\n"
        "        _fx_memzero(code, plen);\n"
        "        fir_raw_munmap(code, map_len);\n"
        "        return 1;\n"
        "    }\n"
    );
    if (is_pic_polyvm) {
        fprintf(f,
            "    uint64_t (*_fir_entry_fn)(void) = NULL;\n"
            "    memcpy(&_fir_entry_fn, &code, sizeof(_fir_entry_fn));\n"
            "    uint64_t ret_rax = _fir_entry_fn();\n"
            "    if (fir_raw_mprotect(code, map_len, PROT_READ | PROT_WRITE) == 0) {\n"
            "        _fx_memzero(code, plen);\n"
            "    }\n"
            "    fir_raw_munmap(code, map_len);\n"
        );
    } else {
        fprintf(f,
            "    uint64_t ret_rax = 0, ret_rdx = 0;\n"
            "    uint64_t dummy_ctx[8] = {0};\n"
            "    __asm__ volatile(\n"
            "        \"mov %%[ctx], %%%%r12\\n\\t\"\n"
            "        \"call *%%[fn]\\n\\t\"\n"
            "        : \"=a\"(ret_rax), \"=d\"(ret_rdx)\n"
            "        : [fn] \"r\"(code), [ctx] \"r\"(dummy_ctx)\n"
            "        : \"rcx\", \"rsi\", \"rdi\", \"r8\", \"r9\", \"r10\", \"r11\", \"r12\", \"memory\", \"cc\"\n"
            "    );\n"
            "    if (fir_raw_mprotect(code, map_len, PROT_READ | PROT_WRITE) == 0) {\n"
            "        _fx_memzero(code, plen);\n"
            "    }\n"
            "    _fx_memzero(dummy_ctx, sizeof(dummy_ctx));\n"
            "    fir_raw_munmap(code, map_len);\n"
            "    if (ret_rdx != 0) return 6;\n"
        );
    }
    if (print_result) {
        fprintf(f,
            "    printf(\"%%llu\\n\", (unsigned long long)ret_rax);\n"
            "    return 0;\n"
            "}\n"
        );
    } else {
        fprintf(f,
            "    return (int)(ret_rax & 0xffULL);\n"
            "}\n"
        );
    }

    int err = ferror(f) ? -1 : 0;
    if (fclose(f) != 0) err = -1;
    if (err != 0) {
        firl_wipe_and_unlink(c_path);
        return -1;
    }
    return 0;
}

/* Compile input .jud/.jds/.jjs to PIC Poly-VM v4 flat blob (falling back to native backend
 * only if PIC Poly-VM cannot compile the program), also returning bin_id = SHA-256(raw_in || 16B urandom). */
static int firl_compile_native_payload(
    const char *in_path,
    const uint8_t *seed32_opt,
    uint8_t **plain_out,
    size_t *plain_len_out,
    uint8_t bin_id_out[32],
    FirWmMeta *wm_out,
    int *is_pic_polyvm_out
) {
    *plain_out = NULL;
    *plain_len_out = 0u;
    if (wm_out) memset(wm_out, 0, sizeof(*wm_out));
    if (is_pic_polyvm_out) *is_pic_polyvm_out = 0;

    size_t src_len = 0;
    uint8_t *src = read_entire_file(in_path, &src_len);
    if (!src) return -1;

    firl_compute_bin_id(src, src_len, bin_id_out);

    {
        uint8_t *vsrc = NULL;
        size_t vlen = 0u;
        if (fir_variant_preprocess_surface(in_path, src, src_len, &vsrc, &vlen) != 0) {
            free(src);
            return -1;
        }
        if (vsrc) {
            free(src);
            src = vsrc;
            src_len = vlen;
        }
        uint8_t *dsrc = NULL;
        size_t dlen = 0u;
        FirSurfaceDiag sdiag;
        if (fir_surface_desugar_jds(in_path, src, src_len, &dsrc, &dlen, &sdiag) != 0) {
            fir_surface_print_diag(in_path, &sdiag);
            free(src);
            return -1;
        }
        if (dsrc) {
            free(src);
            src = dsrc;
            src_len = dlen;
        }
    }

    int is_surface = firl_is_surface_ext(in_path);
    if (src_len >= 65535u && is_surface) {
        fprintf(stderr, "error: %s (%zu bytes) requires .jds/.jjs surface normalization but exceeds 65534-byte limit\n",
                in_path, src_len);
        free(src);
        return -1;
    }
    if (judecca_fn_surface_normalize_to_jud != NULL && src_len > 0 && src_len < 65535u) {
        uint8_t *norm = NULL;
        size_t norm_len = 0;
        if (compile_source_bytes((void *)judecca_fn_surface_normalize_to_jud, src, src_len, &norm, &norm_len) == 0) {
            free(src);
            src = norm;
            src_len = norm_len;
        } else if (is_surface) {
            fprintf(stderr, "surface normalization failed for %s\n", in_path);
            free(src);
            return -1;
        }
    }

    uint8_t eff_seed32[32];
    memset(eff_seed32, 0, sizeof(eff_seed32));
    if (seed32_opt != NULL) {
        memcpy(eff_seed32, seed32_opt, 32u);
    } else if (g_fir_shield_seed_set) {
        memcpy(eff_seed32, g_fir_shield_seed, 32u);
    } else {
        if (fir_2fa_urandom(eff_seed32, sizeof(eff_seed32)) != 0) {
            fprintf(stderr, "error: failed to read random Poly-VM seed from /dev/urandom\n");
            free(src);
            return -1;
        }
    }

    FirWmMeta local_wm;
    memset(&local_wm, 0, sizeof(local_wm));
    if (fir_compile_pic_polyvm_blob((const char *)src, src_len, eff_seed32,
                                    plain_out, plain_len_out, &local_wm) == 0 &&
        *plain_out != NULL && *plain_len_out > 0u) {
        fir_2fa_memzero(eff_seed32, sizeof(eff_seed32));
        if (wm_out) *wm_out = local_wm;
        if (is_pic_polyvm_out) *is_pic_polyvm_out = 1;
        fir_2fa_memzero(&local_wm, sizeof(local_wm));
        free(src);
        return 0;
    }
    fir_2fa_memzero(eff_seed32, sizeof(eff_seed32));
    fir_2fa_memzero(&local_wm, sizeof(local_wm));
    if (*plain_out) {
        fir_2fa_memzero(*plain_out, *plain_len_out);
        free(*plain_out);
        *plain_out = NULL;
        *plain_len_out = 0u;
    }
    fprintf(stderr, "note: PIC Poly-VM compilation fell back to native backend for %s\n", in_path);

    if (compile_source_bytes((void *)judecca_fn_compile_program_native, src, src_len, plain_out, plain_len_out) != 0) {
        uint8_t *adapted = NULL;
        size_t adapted_len = 0;
        if (fir_adapt_jud_for_core(src, src_len, &adapted, &adapted_len) != 0 ||
            compile_source_bytes((void *)judecca_fn_compile_program_native, adapted, adapted_len, plain_out, plain_len_out) != 0) {
            fprintf(stderr, "failed to compile native payload for %s\n", in_path);
            free(adapted);
            free(src);
            return -1;
        }
        free(adapted);
    }
    free(src);
    if (!*plain_out || *plain_len_out == 0u) {
        fprintf(stderr, "native compiler produced empty payload for %s\n", in_path);
        free(*plain_out);
        *plain_out = NULL;
        *plain_len_out = 0u;
        return -1;
    }
    return 0;
}

static int firl_require_key_sink(const char *key_out_path, int print_key_unsafe) {
    if ((key_out_path && key_out_path[0]) || print_key_unsafe) {
        return 0;
    }
    fprintf(stderr,
        "error: refusing to print secret key to stderr; pass --key-out <path> (writes mode 0600 file), "
        "or --print-key-unsafe for local interactive debugging\n");
    return -1;
}

static int firl_emit_secret_checked(
    const char *key_out_path,
    int print_key_unsafe,
    const char *key_name,
    const uint8_t key32[32]
) {
    char hex64[65];
    memset(hex64, 0, sizeof(hex64));
    if (fir_2fa_hex_encode(key32, 32u, hex64, sizeof(hex64)) != 0) {
        fir_2fa_memzero(hex64, sizeof(hex64));
        return -1;
    }
    int rc = 0;
    if (key_out_path && key_out_path[0]) {
        rc = firl_write_secret_file(key_out_path, key_name, hex64);
    } else if (print_key_unsafe) {
        fprintf(stderr, "[warning] --print-key-unsafe enabled: secret written to stderr\n");
        fprintf(stderr, "%s=%s\n", key_name, hex64);
        fflush(stderr);
        rc = 0;
    } else {
        rc = -1;
    }
    fir_2fa_memzero(hex64, sizeof(hex64));
    return rc;
}

/* =========================================================================
 * cmd_build_fir: K1 + K2 Unified FIR Builder
 * ========================================================================= */


/* =========================================================================
 * Real Cross-Target C11/Poly-VM Compiler Helper (windows-x86_64 / aarch64-linux)
 * ========================================================================= */

static int firl_path_is_executable(const char *path) {
    if (!path || !path[0]) return 0;
    struct stat st;
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode)) return 0;
    return (access(path, X_OK) == 0) ? 1 : 0;
}

static int firl_search_path_exec(const char *name, char *out_path, size_t out_cap) {
    if (!name || !name[0] || !out_path || out_cap == 0u) return -1;
    if (strchr(name, '/') != NULL) {
        if (!firl_path_is_executable(name)) return -1;
        int n = snprintf(out_path, out_cap, "%s", name);
        return (n > 0 && (size_t)n < out_cap) ? 0 : -1;
    }
    const char *path_env = getenv("PATH");
    if (!path_env || !path_env[0]) {
        path_env = "/usr/local/bin:/usr/bin:/bin";
    }
    const char *p = path_env;
    while (*p) {
        const char *colon = strchr(p, ':');
        size_t dlen = colon ? (size_t)(colon - p) : strlen(p);
        char cand[4096];
        int cn;
        if (dlen == 0u) {
            cn = snprintf(cand, sizeof(cand), "./%s", name);
        } else {
            cn = snprintf(cand, sizeof(cand), "%.*s/%s", (int)dlen, p, name);
        }
        if (cn > 0 && (size_t)cn < sizeof(cand) && firl_path_is_executable(cand)) {
            int on = snprintf(out_path, out_cap, "%s", cand);
            return (on > 0 && (size_t)on < out_cap) ? 0 : -1;
        }
        if (!colon) break;
        p = colon + 1;
    }
    return -1;
}

static int firl_find_cross_cc(
    const char *env_var,
    const char *default_cc,
    char *out_path,
    size_t out_cap
) {
    if (env_var && env_var[0]) {
        const char *override = getenv(env_var);
        if (override && override[0]) {
            return firl_search_path_exec(override, out_path, out_cap);
        }
    }
    return firl_search_path_exec(default_cc, out_path, out_cap);
}

static int firl_build_cross_c_target(
    const char *cross_cc,
    int is_windows,
    const char *in_path,
    const char *out_path,
    int with_stdlib,
    const char *entry_fn,
    int print_result,
    uint64_t explicit_seed,
    int has_explicit_seed
) {
    size_t src_len = 0;
    uint8_t *src = read_entire_file(in_path, &src_len);
    if (!src) return 1;

    {
        uint8_t *vsrc = NULL;
        size_t vlen = 0u;
        if (fir_variant_preprocess_surface(in_path, src, src_len, &vsrc, &vlen) != 0) {
            free(src);
            return 1;
        }
        if (vsrc) {
            free(src);
            src = vsrc;
            src_len = vlen;
        }
        uint8_t *dsrc = NULL;
        size_t dlen = 0u;
        FirSurfaceDiag sdiag;
        if (fir_surface_desugar_jds(in_path, src, src_len, &dsrc, &dlen, &sdiag) != 0) {
            fir_surface_print_diag(in_path, &sdiag);
            free(src);
            return 1;
        }
        if (dsrc) {
            free(src);
            src = dsrc;
            src_len = dlen;
        }
    }

    int needs_norm = jud_requires_surface_norm(in_path, src, src_len);
    if (needs_norm && src_len >= 65535u) {
        fprintf(stderr, "surface normalization failed for %s: source size (%zu bytes) >= 65535 byte limit\n",
                in_path, src_len);
        free(src);
        return 1;
    }
    if (needs_norm && judecca_fn_surface_normalize_to_jud == NULL) {
        fprintf(stderr, "surface normalization failed for %s: normalizer is not linked in this binary\n",
                in_path);
        free(src);
        return 1;
    }

    uint8_t *jud = NULL;
    size_t jud_len = 0;
    if (judecca_fn_surface_normalize_to_jud != NULL && src_len > 0u && src_len < 65535u) {
        if (compile_source_bytes((void *)judecca_fn_surface_normalize_to_jud, src, src_len, &jud, &jud_len) != 0) {
            fprintf(stderr, "surface normalization failed for %s\n", in_path);
            free(src);
            return 1;
        }
    } else {
        jud = (uint8_t *)malloc(src_len + 1u);
        if (!jud) { free(src); return 1; }
        if (src_len > 0u) memcpy(jud, src, src_len);
        jud[src_len] = '\0';
        jud_len = src_len;
    }
    free(src);

    uint64_t isa_seed = has_explicit_seed ? explicit_seed : derive_stdlib_isa_seed(jud, jud_len);
    uint16_t hc_ids[24];
    memset(hc_ids, 0, sizeof(hc_ids));
    char rt_c_path[4096];
    rt_c_path[0] = '\0';

    if (with_stdlib) {
        if (fir_stdlib_derive_table(isa_seed, hc_ids) != 0) {
            free(jud);
            return 1;
        }
        if (fir_stdlib_locate_rt_c(rt_c_path, sizeof(rt_c_path)) != 0) {
            fprintf(stderr, "failed to locate runtime/fir_stdlib_rt.c (set JUDECCA_STDLIB_RT_C)\n");
            free(jud);
            return 1;
        }
    }

    uint64_t guard_seed = isa_seed;
    if (g_fir_shield_guard_on) {
        if (fir_shield_ensure_seed() != 0) {
            free(jud);
            return 1;
        }
        guard_seed = isa_seed ^ fir_poly_vm_seed_from_bytes(g_fir_shield_seed);
    }

    StrBuf csrc;
    sb_init(&csrc);
    if (jud_compile_to_c99((const char *)jud, jud_len, with_stdlib, isa_seed, hc_ids,
                           rt_c_path, entry_fn, print_result, &csrc) != 0) {
        free(csrc.data);
        free(jud);
        return 1;
    }
    free(jud);

    char tmp_dir[] = "/tmp/judecca_xbuild_XXXXXX";
    if (!mkdtemp(tmp_dir)) {
        fprintf(stderr, "judecca-selfhost: mkdtemp failed\n");
        free(csrc.data);
        return 1;
    }
    char tmp_c[4096];
    snprintf(tmp_c, sizeof(tmp_c), "%s/cross_build.c", tmp_dir);

    {
        int cfd = open(tmp_c, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
        if (cfd < 0) {
            fprintf(stderr, "judecca-selfhost: open(%s) failed: %s\n", tmp_c, strerror(errno));
            free(csrc.data);
            rmdir(tmp_dir);
            return 1;
        }
        FILE *cfp = fdopen(cfd, "wb");
        if (!cfp) {
            close(cfd);
            unlink(tmp_c);
            free(csrc.data);
            rmdir(tmp_dir);
            return 1;
        }
        int werr = (csrc.len > 0 && fwrite(csrc.data, 1, csrc.len, cfp) != csrc.len) || fflush(cfp) != 0;
        if (fclose(cfp) != 0) werr = 1;
        free(csrc.data);
        if (werr) {
            fprintf(stderr, "judecca-selfhost: failed writing %s\n", tmp_c);
            unlink(tmp_c);
            rmdir(tmp_dir);
            return 1;
        }
    }
    if (g_fir_enc_strings_on) {
        if (fir_enc_strings_c_file(tmp_c, guard_seed) != 0) {
            fprintf(stderr, "judecca-selfhost: --enc-strings failed\n");
            unlink(tmp_c);
            rmdir(tmp_dir);
            return 1;
        }
    }
    if (g_fir_shield_guard_on) {
        if (fir_shield_emit_guard_c(tmp_c, guard_seed) != 0) {
            fprintf(stderr, "judecca-selfhost: --shield guard failed\n");
            unlink(tmp_c);
            rmdir(tmp_dir);
            return 1;
        }
    }

    char *cc_argv[32];
    int ci = 0;
    cc_argv[ci++] = (char *)cross_cc;
    cc_argv[ci++] = "-std=c11";
    cc_argv[ci++] = "-O2";
    cc_argv[ci++] = "-g0";
    cc_argv[ci++] = "-s";
    cc_argv[ci++] = "-fno-ident";
    if (!is_windows) {
        cc_argv[ci++] = "-fvisibility=hidden";
        cc_argv[ci++] = "-fPIE";
        cc_argv[ci++] = "-pie";
        cc_argv[ci++] = "-Wl,--build-id=none";
    }
    cc_argv[ci++] = tmp_c;
    cc_argv[ci++] = "-o";
    cc_argv[ci++] = (char *)out_path;
    if (with_stdlib) {
        cc_argv[ci++] = "-lm";
        if (!is_windows) {
            cc_argv[ci++] = "-ldl";
            cc_argv[ci++] = "-lpthread";
        }
    }
    cc_argv[ci] = NULL;

    int rc = run_process(cc_argv);
    unlink(tmp_c);
    rmdir(tmp_dir);
    return (rc == 0) ? 0 : 1;
}

static int cmd_build_fir(int argc, char **argv) {
    const char *in_path = NULL;
    const char *out_path = NULL;
    const char *target = "linux-x86_64";
    const char *lease_spec = NULL;
    const char *lease_bundle_out = NULL;
    const char *wasm_bundle_out = NULL;
    const char *key_out_path = NULL;
    const char *enclave_spec = NULL;
    int fir_enclave_mode = 0;
    const char *enclave_out = NULL;
    const char *enclave_export = NULL;
    const char *entry_fn = NULL;
    char key_hex_buf[256];
    char server_pub_hex_buf[256];
    char enclave_sign_key_hex_buf[256];
    char cli_seed_buf[128];
    memset(key_hex_buf, 0, sizeof(key_hex_buf));
    memset(server_pub_hex_buf, 0, sizeof(server_pub_hex_buf));
    memset(enclave_sign_key_hex_buf, 0, sizeof(enclave_sign_key_hex_buf));
    memset(cli_seed_buf, 0, sizeof(cli_seed_buf));
    int have_key_hex = 0;
    int key_hex_overflow = 0;
    int have_server_pub_hex = 0;
    int server_pub_overflow = 0;
    int have_enclave_sign_key_hex = 0;
    int enclave_sign_key_overflow = 0;
    int have_cli_seed = 0;
    const char *web_out_dir = NULL;
    int fir_mode = 0;
    int external_key = 0;
    int with_stdlib = 0;
    int print_result = 0;
    int fir_shield = 0;
    int allow_experimental_stub = 0;
    int print_key_unsafe = 0;

    uint8_t key32[32];
    uint8_t k_bin[32];
    uint8_t enclave_sign_key[32];
    uint8_t server_pub[32];
    uint8_t bin_id[32];
    uint8_t nonce12[12];
    uint8_t tag32[32];
    uint64_t master_k[2] = { 0, 0 };
    uint64_t guard_seed = 0;
    uint64_t fn_key[2] = { 0, 0 };
    uint8_t shares[72];
    memset(key32, 0, sizeof(key32));
    memset(k_bin, 0, sizeof(k_bin));
    memset(enclave_sign_key, 0, sizeof(enclave_sign_key));
    memset(server_pub, 0, sizeof(server_pub));
    memset(bin_id, 0, sizeof(bin_id));
    memset(nonce12, 0, sizeof(nonce12));
    memset(tag32, 0, sizeof(tag32));
    memset(shares, 0, sizeof(shares));
    uint8_t *plain_code = NULL;
    size_t plain_len = 0;
    uint8_t *enc_code = NULL;
    uint8_t *fir2_blob = NULL;
    int exit_rc = 1;

    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--fir") == 0) {
            fir_mode = 1;
        } else if (strcmp(argv[i], "--external-key") == 0) {
            external_key = 1;
        } else if (strcmp(argv[i], "--with-stdlib") == 0) {
            with_stdlib = 1;
        } else if (strcmp(argv[i], "--print-result") == 0) {
            print_result = 1;
        } else if (strcmp(argv[i], "--fir-on-the-fly") == 0) {
            /* Accepted as compatibility flag for FIR builds. */
            fir_mode = 1;
        } else if (strcmp(argv[i], "--fir-shield") == 0) {
            fir_shield = 1;
        } else if (strcmp(argv[i], "--allow-experimental-stub") == 0) {
            allow_experimental_stub = 1;
        } else if (strcmp(argv[i], "--print-key-unsafe") == 0) {
            print_key_unsafe = 1;
        } else if ((strcmp(argv[i], "-o") == 0 || strcmp(argv[i], "--output") == 0) && i + 1 < argc) {
            out_path = argv[++i];
        } else if (strcmp(argv[i], "--target") == 0 && i + 1 < argc) {
            target = argv[++i];
        } else if (strcmp(argv[i], "--function") == 0 && i + 1 < argc) {
            entry_fn = argv[++i];
        } else if (strcmp(argv[i], "--fir-lease") == 0 && i + 1 < argc) {
            lease_spec = argv[++i];
        } else if (strcmp(argv[i], "--lease-bundle-out") == 0 && i + 1 < argc) {
            lease_bundle_out = argv[++i];
        } else if (strcmp(argv[i], "--wasm-bundle-out") == 0 && i + 1 < argc) {
            wasm_bundle_out = argv[++i];
        } else if (strcmp(argv[i], "--key-out") == 0 && i + 1 < argc) {
            key_out_path = argv[++i];
        } else if (strcmp(argv[i], "--fir-enclave") == 0) {
            fir_enclave_mode = 1;
            if (i + 1 < argc && argv[i + 1][0] != '-' && strchr(argv[i + 1], ':') != NULL) {
                enclave_spec = argv[++i];
            }
        } else if (strcmp(argv[i], "--enclave-out") == 0 && i + 1 < argc) {
            enclave_out = argv[++i];
        } else if (strcmp(argv[i], "--enclave-export") == 0 && i + 1 < argc) {
            enclave_export = argv[++i];
        } else if (strcmp(argv[i], "--enclave-sign-key-hex") == 0 && i + 1 < argc) {
            char *karg = argv[++i];
            size_t klen = strlen(karg);
            if (klen < sizeof(enclave_sign_key_hex_buf)) {
                memcpy(enclave_sign_key_hex_buf, karg, klen + 1u);
                enclave_sign_key_overflow = 0;
            } else {
                enclave_sign_key_hex_buf[0] = '\0';
                enclave_sign_key_overflow = 1;
            }
            fir_2fa_memzero(karg, klen);
            have_enclave_sign_key_hex = 1;
        } else if (strcmp(argv[i], "--server-pub-hex") == 0 && i + 1 < argc) {
            const char *parg = argv[++i];
            size_t plen = strlen(parg);
            if (plen < sizeof(server_pub_hex_buf)) {
                memcpy(server_pub_hex_buf, parg, plen + 1u);
                server_pub_overflow = 0;
            } else {
                server_pub_hex_buf[0] = '\0';
                server_pub_overflow = 1;
            }
            have_server_pub_hex = 1;
        } else if ((strcmp(argv[i], "--fir-key-hex") == 0 || strcmp(argv[i], "--key-hex") == 0) && i + 1 < argc) {
            char *karg = argv[++i];
            size_t klen = strlen(karg);
            if (klen < sizeof(key_hex_buf)) {
                memcpy(key_hex_buf, karg, klen + 1u);
                key_hex_overflow = 0;
            } else {
                key_hex_buf[0] = '\0';
                key_hex_overflow = 1;
            }
            fir_2fa_memzero(karg, klen);
            have_key_hex = 1;
        } else if (strcmp(argv[i], "--seed") == 0 && i + 1 < argc) {
            char *sarg = argv[++i];
            size_t slen = strlen(sarg);
            if (slen < sizeof(cli_seed_buf)) {
                memcpy(cli_seed_buf, sarg, slen + 1u);
                have_cli_seed = 1;
            }
            fir_2fa_memzero(sarg, slen);
        } else if (strcmp(argv[i], "--web-out") == 0 && i + 1 < argc) {
            web_out_dir = argv[++i];
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "unknown build option: %s\n", argv[i]);
            exit_rc = 2;
            goto cleanup;
        } else if (!in_path) {
            in_path = argv[i];
        } else if (!out_path) {
            out_path = argv[i];
        } else {
            fprintf(stderr, "unexpected build argument: %s\n", argv[i]);
            exit_rc = 2;
            goto cleanup;
        }
    }

    if (key_hex_overflow) {
        fprintf(stderr, "error: --fir-key-hex exceeds maximum key length\n");
        exit_rc = 2;
        goto cleanup;
    }
    if (server_pub_overflow) {
        fprintf(stderr, "error: --server-pub-hex must be 64 hex characters\n");
        exit_rc = 2;
        goto cleanup;
    }
    if (enclave_sign_key_overflow) {
        fprintf(stderr, "error: --enclave-sign-key-hex must be 64 hex characters\n");
        exit_rc = 2;
        goto cleanup;
    }

    /* WASM32 target dispatch (supports V4 --fir-shield streaming & --fir-enclave RPC) */
    {
        int is_wasm_target = (strcmp(target, "wasm32") == 0 ||
                              strcmp(target, "wasm32-unknown-unknown") == 0 ||
                              strcmp(target, "wasm") == 0);
        if (is_wasm_target) {
            if (g_fir_only_csv || g_fir_exclude_csv) {
                fprintf(stderr, "error: %s is only supported for native --fir / --shield=max builds\n",
                        g_fir_only_csv ? "--fir-only" : "--fir-exclude");
                exit_rc = 2;
                goto cleanup;
            }
            if (fir_enclave_mode) {
                if (fir_shield) {
                    fprintf(stderr, "error: --fir-enclave and --fir-shield are mutually exclusive\n");
                    exit_rc = 2;
                    goto cleanup;
                }
                const char *web_rpc_url = (lease_spec && lease_spec[0]) ? lease_spec : enclave_spec;
                if (!in_path || !enclave_out || !enclave_out[0] ||
                    !web_out_dir || !web_out_dir[0] || !web_rpc_url || !web_rpc_url[0]) {
                    fprintf(stderr,
                        "Usage: %s build <in.jds|in.jjs> --target wasm32 --fir-enclave --enclave-out <app.firsrv> --web-out <dir> --fir-lease <http(s)://url> [--enclave-export <fn1,...>] [--enclave-sign-key-hex <64-hex>] [--key-out <path>]\n",
                        argv[0]);
                    exit_rc = 2;
                    goto cleanup;
                }
                if (wasm_validate_lease_url(web_rpc_url) != 0) {
                    fprintf(stderr, "error: --target wasm32 --fir-enclave requires a valid http(s):// URL\n");
                    exit_rc = 2;
                    goto cleanup;
                }
                size_t in_len = 0;
                uint8_t *in_bytes = read_entire_file(in_path, &in_len);
                if (!in_bytes) {
                    exit_rc = 1;
                    goto cleanup;
                }
                firl_compute_bin_id(in_bytes, in_len, bin_id);
                free(in_bytes);

                int generated_enclave_sign_key = 0;
                if (have_enclave_sign_key_hex) {
                    if (firl_parse_hex32_quiet(enclave_sign_key_hex_buf,
                                               strlen(enclave_sign_key_hex_buf),
                                               enclave_sign_key) != 0) {
                        fprintf(stderr, "error: --enclave-sign-key-hex must be 64 hex characters\n");
                        exit_rc = 2;
                        goto cleanup;
                    }
                } else {
                    const char *env_esk = getenv("FIRL_ENCLAVE_KEY_HEX");
                    if (env_esk && env_esk[0] != '\0') {
                        if (firl_parse_hex32_quiet(env_esk, strlen(env_esk), enclave_sign_key) != 0) {
                            fprintf(stderr, "error: FIRL_ENCLAVE_KEY_HEX must be 64 hex characters\n");
                            exit_rc = 2;
                            goto cleanup;
                        }
                    } else {
                        const char *kh = have_key_hex ? key_hex_buf : getenv("FIR_KEY_HEX");
                        if (!kh || kh[0] == '\0') {
                            kh = getenv("FIRL_KEY_HEX");
                        }
                        if (kh && kh[0] != '\0') {
                            if (wasm_parse_master_key_256(kh, key32) != 0) {
                                fprintf(stderr, "error: invalid --fir-key-hex (expected 32 or 64 hex characters)\n");
                                exit_rc = 2;
                                goto cleanup;
                            }
                            firl_derive_enclave_sign_key(key32, enclave_sign_key);
                            fir_2fa_memzero(key32, sizeof(key32));
                        } else {
                            if (firl_require_key_sink(key_out_path, print_key_unsafe) != 0) {
                                exit_rc = 2;
                                goto cleanup;
                            }
                            firl_fill_random(enclave_sign_key, sizeof(enclave_sign_key));
                            generated_enclave_sign_key = 1;
                        }
                    }
                }
                fir_2fa_memzero(enclave_sign_key_hex_buf, sizeof(enclave_sign_key_hex_buf));

                char tmp_dir[] = "/tmp/judecca_wenc_XXXXXX";
                if (!mkdtemp(tmp_dir)) {
                    fprintf(stderr, "judecca-selfhost: mkdtemp failed\n");
                    exit_rc = 1;
                    goto cleanup;
                }
                char tmp_client_c[512];
                snprintf(tmp_client_c, sizeof(tmp_client_c), "%s/client.c", tmp_dir);
                uint8_t dummy_pub[32];
                memset(dummy_pub, 1, sizeof(dummy_pub));
                int brc = fir_compile_enclave_bundle(
                    in_path,
                    enclave_out,
                    tmp_client_c,
                    bin_id,
                    "127.0.0.1",
                    1,
                    dummy_pub,
                    print_result,
                    enclave_export,
                    enclave_sign_key
                );
                firl_wipe_and_unlink(tmp_client_c);
                rmdir(tmp_dir);
                if (brc != 0) {
                    fir_2fa_memzero(enclave_sign_key, sizeof(enclave_sign_key));
                    exit_rc = 1;
                    goto cleanup;
                }
                exit_rc = fir_emit_wasm_web_enclave(web_out_dir, out_path, bin_id, web_rpc_url);
                if (exit_rc != 0) {
                    firl_wipe_and_unlink(enclave_out);
                    fir_2fa_memzero(enclave_sign_key, sizeof(enclave_sign_key));
                    goto cleanup;
                }
                if (generated_enclave_sign_key) {
                    if (firl_emit_secret_checked(key_out_path, print_key_unsafe,
                                                 "FIRL_ENCLAVE_KEY_HEX", enclave_sign_key) != 0) {
                        firl_wipe_and_unlink(enclave_out);
                        fir_2fa_memzero(enclave_sign_key, sizeof(enclave_sign_key));
                        exit_rc = 1;
                        goto cleanup;
                    }
                }
                fir_2fa_memzero(enclave_sign_key, sizeof(enclave_sign_key));
                {
                    char bin_id_hex[65];
                    if (fir_2fa_hex_encode(bin_id, sizeof(bin_id), bin_id_hex, sizeof(bin_id_hex)) == 0) {
                        fprintf(stderr, "bin_id=%s\n", bin_id_hex);
                        fflush(stderr);
                    }
                }
                goto cleanup;
            }

            if (!in_path || (!out_path && !web_out_dir)) {
                fprintf(stderr,
                    "Usage: %s build <in.jds|in.jjs> --target wasm32 [-o <out.wasm>] [--web-out <dir>] [--fir-shield] [--wasm-bundle-out <path.firwasm>] [--fir-lease <host:port|url>] [--fir-key-hex <32-or-64-hex>]\n",
                    argv[0]);
                exit_rc = 2;
                goto cleanup;
            }
            const char *active_seed = have_cli_seed ? cli_seed_buf
                : (g_fir_wasm_forge_seed[0] != '\0' ? g_fir_wasm_forge_seed : NULL);
            char prev_env_seed[128];
            int had_prev_env = 0;
            int set_temp_env = 0;
            prev_env_seed[0] = '\0';
            if (active_seed && active_seed[0] != '\0') {
                const char *cur_env = getenv("JUDECCA_FORGE_SEED");
                if (cur_env && cur_env[0] != '\0') {
                    snprintf(prev_env_seed, sizeof(prev_env_seed), "%s", cur_env);
                    had_prev_env = 1;
                }
                (void)setenv("JUDECCA_FORGE_SEED", active_seed, 1);
                set_temp_env = 1;
            }
#ifdef FIR_HAS_BUILD_WASM_V4
            exit_rc = fir_build_wasm_v4(in_path, out_path, web_out_dir, fir_shield, lease_spec,
                                        have_key_hex ? key_hex_buf : NULL,
                                        wasm_bundle_out,
                                        have_enclave_sign_key_hex ? enclave_sign_key_hex_buf : NULL);
#elif defined(FIR_HAS_BUILD_WASM_EX)
            (void)wasm_bundle_out;
            exit_rc = fir_build_wasm_ex(in_path, out_path, web_out_dir, fir_shield, lease_spec,
                                        have_key_hex ? key_hex_buf : NULL);
#else
            (void)fir_shield;
            (void)wasm_bundle_out;
            exit_rc = fir_build_wasm(in_path, out_path, web_out_dir);
#endif
            if (set_temp_env) {
                if (had_prev_env) {
                    (void)setenv("JUDECCA_FORGE_SEED", prev_env_seed, 1);
                } else {
                    (void)unsetenv("JUDECCA_FORGE_SEED");
                }
            }
            fir_2fa_memzero(prev_env_seed, sizeof(prev_env_seed));
            goto cleanup;
        }
    }

    if (!in_path || !out_path) {
        fprintf(stderr,
            "Usage: %s build <in> -o <out> [--fir] [--external-key] "
            "[--fir-lease <host:port> --server-pub-hex <64-hex> --fir-key-hex <64-hex>] "
            "[--fir-enclave <host:port> --server-pub-hex <64-hex> --enclave-out <path.firsrv> [--enclave-export <fn1,fn2,...>] [--enclave-sign-key-hex <64-hex>]] "
            "[--with-stdlib] [--print-result] [--target linux-x86_64|windows-x86_64|aarch64-linux|aarch64-macos|wasm32]\n",
            argv[0]);
        exit_rc = 2;
        goto cleanup;
    }

    enum {
        TARGET_LINUX_X86_64 = 0,
        TARGET_WINDOWS_X86_64 = 1,
        TARGET_AARCH64_LINUX = 2,
        TARGET_AARCH64_MACOS = 3
    };
    int target_kind = TARGET_LINUX_X86_64;
    if (strcmp(target, "windows-x86_64") == 0) {
        target_kind = TARGET_WINDOWS_X86_64;
    } else if (strcmp(target, "aarch64-linux") == 0 || strcmp(target, "linux-arm64") == 0) {
        target_kind = TARGET_AARCH64_LINUX;
    } else if (strcmp(target, "aarch64-macos") == 0 || strcmp(target, "macos-arm64") == 0) {
        target_kind = TARGET_AARCH64_MACOS;
    } else if (strcmp(target, "linux-x86_64") != 0) {
        fprintf(stderr, "unsupported target: %s (expected linux-x86_64, windows-x86_64, aarch64-linux, or aarch64-macos)\n", target);
        exit_rc = 2;
        goto cleanup;
    }

    int mode_count = (external_key ? 1 : 0) + (lease_spec ? 1 : 0) + (fir_enclave_mode ? 1 : 0);
    if (mode_count > 1) {
        fprintf(stderr, "error: --external-key, --fir-lease, and --fir-enclave are mutually exclusive\n");
        exit_rc = 2;
        goto cleanup;
    }

    int is_real_cross = (!allow_experimental_stub &&
                         (target_kind == TARGET_WINDOWS_X86_64 || target_kind == TARGET_AARCH64_LINUX));

    if ((g_fir_only_csv || g_fir_exclude_csv) &&
        ((target_kind != TARGET_LINUX_X86_64 && !is_real_cross) || mode_count != 0 || (!fir_mode && !g_fir_shield_guard_on))) {
        fprintf(stderr, "error: %s requires native/cross --fir or --shield=max\n",
                g_fir_only_csv ? "--fir-only" : "--fir-exclude");
        exit_rc = 2;
        goto cleanup;
    }

    /* Real runnable cross-targets: windows-x86_64 (MinGW) & aarch64-linux (aarch64-linux-gnu-gcc) */
    if (is_real_cross) {
        if (mode_count != 0) {
            fprintf(stderr,
                "error: --external-key/--fir-lease/--fir-enclave is not yet supported on cross-target '%s' (use --target linux-x86_64 or --allow-experimental-stub)\n",
                target);
            exit_rc = 2;
            goto cleanup;
        }
        char cross_cc[4096];
        if (target_kind == TARGET_WINDOWS_X86_64) {
            if (firl_find_cross_cc("FIR_CC_WINDOWS", "x86_64-w64-mingw32-gcc", cross_cc, sizeof(cross_cc)) != 0) {
                fprintf(stderr,
                    "error: target 'windows-x86_64' requires x86_64-w64-mingw32-gcc (or set FIR_CC_WINDOWS), or pass --allow-experimental-stub\n");
                exit_rc = 2;
                goto cleanup;
            }
        } else {
            if (firl_find_cross_cc("FIR_CC_AARCH64", "aarch64-linux-gnu-gcc", cross_cc, sizeof(cross_cc)) != 0) {
                fprintf(stderr,
                    "error: target 'aarch64-linux' requires aarch64-linux-gnu-gcc (or set FIR_CC_AARCH64), or pass --allow-experimental-stub\n");
                exit_rc = 2;
                goto cleanup;
            }
        }

        uint64_t explicit_seed = g_fir_driver_isa_seed;
        int has_explicit_seed = g_fir_driver_has_isa_seed;
        if (!has_explicit_seed && have_cli_seed) {
            explicit_seed = strtoull(cli_seed_buf, NULL, 16);
            has_explicit_seed = 1;
        }
        int prev_guard = g_fir_shield_guard_on;
        if (fir_mode) {
            g_fir_shield_guard_on = 1;
        }
        exit_rc = firl_build_cross_c_target(
            cross_cc,
            target_kind == TARGET_WINDOWS_X86_64,
            in_path,
            out_path,
            with_stdlib,
            entry_fn,
            print_result,
            explicit_seed,
            has_explicit_seed
        );
        g_fir_shield_guard_on = prev_guard;
        goto cleanup;
    }

    /* K5: Experimental stub containers (aarch64-macos, or explicit --allow-experimental-stub). */
    if (target_kind != TARGET_LINUX_X86_64) {
        if (!allow_experimental_stub) {
            fprintf(stderr,
                "error: target '%s' currently emits only an experimental 0-returning stub container (not a runnable binary). Pass --allow-experimental-stub to emit it anyway.\n",
                target);
            exit_rc = 2;
            goto cleanup;
        }
        fprintf(stderr,
            "warning: target '%s' currently emits only an experimental 0-returning stub container (not a runnable binary).\n",
            target);
    }

    if (target_kind == TARGET_LINUX_X86_64) {
        /* Plain object build when --target linux-x86_64 was passed without any FIR flag. */
        if (!fir_mode && mode_count == 0) {
            exit_rc = cmd_compile_single((void *)judecca_fn_compile_program_symbol_object, in_path, out_path, 1);
            goto cleanup;
        }

        /* ---- Mode A: Offline --fir -> Hardened Polymorphic VM + MBA v2 ---- */
        if (mode_count == 0) {
            uint64_t explicit_seed = g_fir_driver_isa_seed;
            int has_explicit_seed = g_fir_driver_has_isa_seed;
            if (!has_explicit_seed && have_cli_seed) {
                explicit_seed = strtoull(cli_seed_buf, NULL, 16);
                has_explicit_seed = 1;
            }
            int prev_guard = g_fir_shield_guard_on;
            g_fir_shield_guard_on = 1;
            exit_rc = cmd_build_or_run(
                0,
                in_path,
                out_path,
                with_stdlib,
                entry_fn,
                print_result,
                explicit_seed,
                has_explicit_seed
            );
            g_fir_shield_guard_on = prev_guard;
            goto cleanup;
        }

        /* ---- Mode B: --fir-enclave (K2 Server-Enclave Split Execution) ---- */
        if (fir_enclave_mode) {
            if (!enclave_spec || !enclave_spec[0]) {
                fprintf(stderr, "--fir-enclave requires <host:port> endpoint\n");
                exit_rc = 2;
                goto cleanup;
            }
            char enc_host[256];
            uint16_t enc_port = 0;
            if (firl_parse_host_port(enclave_spec, enc_host, sizeof(enc_host), &enc_port) != 0 || enc_port == 0) {
                fprintf(stderr, "invalid --fir-enclave endpoint: %s\n", enclave_spec);
                exit_rc = 2;
                goto cleanup;
            }
            if (!enclave_out || !enclave_out[0]) {
                fprintf(stderr, "--fir-enclave requires --enclave-out <path.firsrv>\n");
                exit_rc = 2;
                goto cleanup;
            }
            const char *sph = have_server_pub_hex ? server_pub_hex_buf : getenv("FIRL_SERVER_PUB_HEX");
            if (!sph || sph[0] == '\0') {
                fprintf(stderr, "--fir-enclave requires --server-pub-hex <64-hex> (or FIRL_SERVER_PUB_HEX env)\n");
                exit_rc = 2;
                goto cleanup;
            }
            if (parse_seed32_hex(sph, server_pub) != 0 || fir_x25519_is_zero(server_pub)) {
                fprintf(stderr, "error: invalid --server-pub-hex\n");
                exit_rc = 2;
                goto cleanup;
            }

            size_t in_len = 0;
            uint8_t *in_bytes = read_entire_file(in_path, &in_len);
            if (!in_bytes) {
                exit_rc = 1;
                goto cleanup;
            }
            firl_compute_bin_id(in_bytes, in_len, bin_id);
            free(in_bytes);

            char tmp_dir[] = "/tmp/judecca_enc_XXXXXX";
            if (!mkdtemp(tmp_dir)) {
                fprintf(stderr, "judecca-selfhost: mkdtemp failed\n");
                exit_rc = 1;
                goto cleanup;
            }
            char tmp_client_c[512];
            snprintf(tmp_client_c, sizeof(tmp_client_c), "%s/client.c", tmp_dir);

            int generated_enclave_sign_key = 0;
            if (have_enclave_sign_key_hex) {
                if (firl_parse_hex32_quiet(enclave_sign_key_hex_buf,
                                           strlen(enclave_sign_key_hex_buf),
                                           enclave_sign_key) != 0) {
                    fprintf(stderr, "error: --enclave-sign-key-hex must be 64 hex characters\n");
                    rmdir(tmp_dir);
                    exit_rc = 2;
                    goto cleanup;
                }
            } else {
                const char *env_esk = getenv("FIRL_ENCLAVE_KEY_HEX");
                if (env_esk && env_esk[0] != '\0') {
                    if (firl_parse_hex32_quiet(env_esk, strlen(env_esk), enclave_sign_key) != 0) {
                        fprintf(stderr, "error: FIRL_ENCLAVE_KEY_HEX must be 64 hex characters\n");
                        rmdir(tmp_dir);
                        exit_rc = 2;
                        goto cleanup;
                    }
                } else {
                    const char *kh = have_key_hex ? key_hex_buf : getenv("FIR_KEY_HEX");
                    if (!kh || kh[0] == '\0') {
                        kh = getenv("FIRL_KEY_HEX");
                    }
                    if (kh && kh[0] != '\0') {
                        if (parse_seed32_hex(kh, key32) != 0) {
                            rmdir(tmp_dir);
                            exit_rc = 2;
                            goto cleanup;
                        }
                        firl_derive_enclave_sign_key(key32, enclave_sign_key);
                        fir_2fa_memzero(key32, sizeof(key32));
                    } else {
                        if (firl_require_key_sink(key_out_path, print_key_unsafe) != 0) {
                            rmdir(tmp_dir);
                            exit_rc = 2;
                            goto cleanup;
                        }
                        firl_fill_random(enclave_sign_key, sizeof(enclave_sign_key));
                        generated_enclave_sign_key = 1;
                    }
                }
            }
            fir_2fa_memzero(enclave_sign_key_hex_buf, sizeof(enclave_sign_key_hex_buf));

            int brc = fir_compile_enclave_bundle(
                in_path,
                enclave_out,
                tmp_client_c,
                bin_id,
                enc_host,
                (int)enc_port,
                server_pub,
                print_result,
                enclave_export,
                enclave_sign_key
            );
            if (brc != 0) {
                fir_2fa_memzero(enclave_sign_key, sizeof(enclave_sign_key));
                firl_wipe_and_unlink(tmp_client_c);
                rmdir(tmp_dir);
                exit_rc = 1;
                goto cleanup;
            }
            (void)chmod(tmp_client_c, 0600);

            char *cc_argv[14];
            cc_argv[0] = "cc";
            cc_argv[1] = "-std=c11";
            cc_argv[2] = "-O2";
            cc_argv[3] = "-g0";
            cc_argv[4] = "-s";
            cc_argv[5] = "-fPIE";
            cc_argv[6] = "-pie";
            cc_argv[7] = "-fvisibility=hidden";
            cc_argv[8] = "-fno-ident";
            cc_argv[9] = "-Wl,--build-id=none";
            cc_argv[10] = "-o";
            cc_argv[11] = (char *)out_path;
            cc_argv[12] = tmp_client_c;
            cc_argv[13] = NULL;
            int rc = run_process(cc_argv);
            firl_wipe_and_unlink(tmp_client_c);
            rmdir(tmp_dir);
            if (rc != 0) {
                firl_wipe_and_unlink(enclave_out);
                fir_2fa_memzero(enclave_sign_key, sizeof(enclave_sign_key));
                exit_rc = 1;
                goto cleanup;
            }
            if (generated_enclave_sign_key) {
                if (firl_emit_secret_checked(key_out_path, print_key_unsafe,
                                             "FIRL_ENCLAVE_KEY_HEX", enclave_sign_key) != 0) {
                    firl_wipe_and_unlink(enclave_out);
                    firl_wipe_and_unlink(out_path);
                    fir_2fa_memzero(enclave_sign_key, sizeof(enclave_sign_key));
                    exit_rc = 1;
                    goto cleanup;
                }
            }
            fir_2fa_memzero(enclave_sign_key, sizeof(enclave_sign_key));
            exit_rc = 0;
            goto cleanup;
        }

        /* ---- Mode C & D: FIR3 AEAD (--external-key or --fir-lease V3) ---- */
        if (judecca_fn_compile_program_native == NULL) {
            fprintf(stderr, "FIR native compiler module is not linked in this binary\n");
            exit_rc = 1;
            goto cleanup;
        }

        char lease_host[256];
        memset(lease_host, 0, sizeof(lease_host));
        uint16_t lease_port = 0;
        int lease_mode = (lease_spec != NULL) ? 1 : 0;
        int has_input_key = 0;

        if (lease_mode) {
            if (firl_parse_host_port(lease_spec, lease_host, sizeof(lease_host), &lease_port) != 0 || lease_port == 0) {
                fprintf(stderr, "invalid --fir-lease endpoint: %s\n", lease_spec);
                exit_rc = 2;
                goto cleanup;
            }
            const char *sph = have_server_pub_hex ? server_pub_hex_buf : getenv("FIRL_SERVER_PUB_HEX");
            if (!sph || sph[0] == '\0') {
                fprintf(stderr, "--fir-lease requires --server-pub-hex <64-hex> (or FIRL_SERVER_PUB_HEX env)\n");
                exit_rc = 2;
                goto cleanup;
            }
            if (parse_seed32_hex(sph, server_pub) != 0 || fir_x25519_is_zero(server_pub)) {
                fprintf(stderr, "error: invalid --server-pub-hex\n");
                exit_rc = 2;
                goto cleanup;
            }
            const char *kh = have_key_hex ? key_hex_buf : getenv("FIRL_KEY_HEX");
            if (!kh || kh[0] == '\0') {
                kh = getenv("FIR_KEY_HEX");
            }
            if (!kh || kh[0] == '\0') {
                fprintf(stderr, "--fir-lease requires --fir-key-hex <64-hex> (or FIRL_KEY_HEX / FIR_KEY_HEX env)\n");
                exit_rc = 2;
                goto cleanup;
            }
            if (parse_seed32_hex(kh, key32) != 0) {
                exit_rc = 2;
                goto cleanup;
            }
        } else {
            /* --external-key: 0 key bytes embedded in binary; always emit derived per-binary K_ext. */
            const char *kh = have_key_hex ? key_hex_buf : getenv("FIR_KEY_HEX");
            if (kh && kh[0] != '\0') {
                if (parse_seed32_hex(kh, key32) != 0) {
                    exit_rc = 2;
                    goto cleanup;
                }
                has_input_key = 1;
            }
        }

        if (!lease_mode) {
            if (firl_require_key_sink(key_out_path, print_key_unsafe) != 0) {
                exit_rc = 2;
                goto cleanup;
            }
        }

        uint8_t cli_seed32[32];
        const uint8_t *seed32_ptr = NULL;
        memset(cli_seed32, 0, sizeof(cli_seed32));
        if (have_cli_seed && cli_seed_buf[0] != '\0') {
            if (firl_parse_hex32_quiet(cli_seed_buf, strlen(cli_seed_buf), cli_seed32) != 0) {
                fir_2fa_sha256_ctx sctx;
                fir_2fa_sha256_init(&sctx);
                fir_2fa_sha256_update(&sctx, (const uint8_t *)cli_seed_buf, strlen(cli_seed_buf));
                fir_2fa_sha256_final(&sctx, cli_seed32);
                fir_2fa_memzero(&sctx, sizeof(sctx));
            }
            seed32_ptr = cli_seed32;
        }

        FirWmMeta wm_meta;
        memset(&wm_meta, 0, sizeof(wm_meta));
        int is_pic_polyvm = 0;
        int cprc = firl_compile_native_payload(in_path, seed32_ptr, &plain_code, &plain_len,
                                               bin_id, &wm_meta, &is_pic_polyvm);
        fir_2fa_memzero(cli_seed32, sizeof(cli_seed32));
        if (cprc != 0) {
            fir_2fa_memzero(&wm_meta, sizeof(wm_meta));
            exit_rc = 1;
            goto cleanup;
        }

        char bundle_path_buf[4096];
        bundle_path_buf[0] = '\0';
        const char *bundle_path = NULL;
        int have_ext_key_to_emit = 0;

        if (lease_mode) {
            firl_derive_bin_key(key32, bin_id, k_bin);
            if (have_enclave_sign_key_hex) {
                if (firl_parse_hex32_quiet(enclave_sign_key_hex_buf,
                                           strlen(enclave_sign_key_hex_buf),
                                           enclave_sign_key) != 0) {
                    fprintf(stderr, "error: --enclave-sign-key-hex must be 64 hex characters\n");
                    fir_2fa_memzero(&wm_meta, sizeof(wm_meta));
                    exit_rc = 2;
                    goto cleanup;
                }
            } else {
                const char *env_esk = getenv("FIRL_ENCLAVE_KEY_HEX");
                if (env_esk && env_esk[0] != '\0') {
                    if (firl_parse_hex32_quiet(env_esk, strlen(env_esk), enclave_sign_key) != 0) {
                        fprintf(stderr, "error: FIRL_ENCLAVE_KEY_HEX must be 64 hex characters\n");
                        fir_2fa_memzero(&wm_meta, sizeof(wm_meta));
                        exit_rc = 2;
                        goto cleanup;
                    }
                } else {
                    firl_derive_enclave_sign_key(key32, enclave_sign_key);
                }
            }
            fir_2fa_memzero(key32, sizeof(key32));
            fir_2fa_memzero(enclave_sign_key_hex_buf, sizeof(enclave_sign_key_hex_buf));

            if (lease_bundle_out && lease_bundle_out[0] != '\0') {
                bundle_path = lease_bundle_out;
            } else {
                int bn = snprintf(bundle_path_buf, sizeof(bundle_path_buf), "%s.firbin", out_path);
                if (bn <= 0 || (size_t)bn >= sizeof(bundle_path_buf)) {
                    fprintf(stderr, "error: default --lease-bundle-out path too long\n");
                    fir_2fa_memzero(&wm_meta, sizeof(wm_meta));
                    exit_rc = 1;
                    goto cleanup;
                }
                bundle_path = bundle_path_buf;
            }

            uint8_t meta_buf[FIR_WM_NATIVE_META_MAX_SIZE];
            size_t meta_len = 0u;
            memset(meta_buf, 0, sizeof(meta_buf));
            if (wm_meta.valid) {
                meta_len = fir_wm_encode_native_meta(&wm_meta, meta_buf, sizeof(meta_buf));
                if (meta_len == 0u) {
                    fprintf(stderr, "error: failed to encode native watermark metadata\n");
                    fir_2fa_memzero(&wm_meta, sizeof(wm_meta));
                    exit_rc = 1;
                    goto cleanup;
                }
            }
            char _fbn_magic[4]; fir_var_magic_fbn(_fbn_magic); int wrc = fir_stream_write_bundle_ex(bundle_path, _fbn_magic, bin_id, k_bin, enclave_sign_key,
                                                 plain_code, plain_len,
                                                 meta_len > 0u ? meta_buf : NULL, meta_len);
            fir_2fa_memzero(meta_buf, sizeof(meta_buf));
            fir_2fa_memzero(&wm_meta, sizeof(wm_meta));
            if (wrc != 0) {
                fprintf(stderr, "error: failed to write lease stream bundle '%s'\n", bundle_path);
                exit_rc = 1;
                goto cleanup;
            }
            (void)chmod(bundle_path, 0600);
            fir_2fa_memzero(k_bin, sizeof(k_bin));
            fir_2fa_memzero(enclave_sign_key, sizeof(enclave_sign_key));
            fir_2fa_memzero(plain_code, plain_len);
            free(plain_code);
            plain_code = NULL;
        } else {
            fir_2fa_memzero(&wm_meta, sizeof(wm_meta));
            if (has_input_key) {
                firl_derive_ext_key(key32, bin_id, k_bin);
                fir_2fa_memzero(key32, sizeof(key32));
            } else {
                firl_fill_random(k_bin, sizeof(k_bin));
            }
            firl_fill_random(nonce12, sizeof(nonce12));

            enc_code = (uint8_t *)malloc(plain_len);
            if (!enc_code) {
                exit_rc = 1;
                goto cleanup;
            }
            if (fir_aead_seal(k_bin, nonce12, bin_id, 32u, plain_code, plain_len, enc_code, tag32) != 0) {
                fprintf(stderr, "FIR3 AEAD seal failed\n");
                exit_rc = 1;
                goto cleanup;
            }
            have_ext_key_to_emit = 1;
            fir_2fa_memzero(plain_code, plain_len);
            free(plain_code);
            plain_code = NULL;
        }

        guard_seed = firl_rand_u64() | 1ULL;

        char tmp_dir[] = "/tmp/judecca_fir3_XXXXXX";
        if (!mkdtemp(tmp_dir)) {
            fprintf(stderr, "judecca-selfhost: mkdtemp failed\n");
            exit_rc = 1;
            goto cleanup;
        }
        char tmp_c[512];
        snprintf(tmp_c, sizeof(tmp_c), "%s/runner.c", tmp_dir);

        int emit_rc = 0;
        if (lease_mode) {
            emit_rc = firl_write_fir4_stream_runner_c(
                tmp_c,
                bin_id,
                server_pub,
                lease_host,
                lease_port,
                print_result,
                is_pic_polyvm
            );
        } else {
            emit_rc = firl_write_fir3_runner_c(
                tmp_c,
                0,
                bin_id,
                nonce12,
                enc_code,
                plain_len,
                tag32,
                server_pub,
                lease_host,
                lease_port,
                print_result,
                is_pic_polyvm
            );
        }
        if (emit_rc != 0) {
            firl_wipe_and_unlink(tmp_c);
            rmdir(tmp_dir);
            if (lease_mode && bundle_path) firl_wipe_and_unlink(bundle_path);
            exit_rc = 1;
            goto cleanup;
        }
        free(enc_code);
        enc_code = NULL;

        if (g_fir_enc_strings_on || g_fir_shield_guard_on) {
            if (fir_shield_emit_guard_c(tmp_c, guard_seed) != 0) {
                fprintf(stderr, "judecca-selfhost: --shield guard failed on runner\n");
                firl_wipe_and_unlink(tmp_c);
                rmdir(tmp_dir);
                if (lease_mode && bundle_path) firl_wipe_and_unlink(bundle_path);
                exit_rc = 1;
                goto cleanup;
            }
        }
        if (g_fir_enc_strings_on) {
            if (fir_enc_strings_c_file(tmp_c, guard_seed) != 0) {
                fprintf(stderr, "judecca-selfhost: --enc-strings failed on runner\n");
                firl_wipe_and_unlink(tmp_c);
                rmdir(tmp_dir);
                if (lease_mode && bundle_path) firl_wipe_and_unlink(bundle_path);
                exit_rc = 1;
                goto cleanup;
            }
        }

        char *cc_argv[14];
        cc_argv[0] = "cc";
        cc_argv[1] = "-std=c11";
        cc_argv[2] = "-O2";
        cc_argv[3] = "-g0";
        cc_argv[4] = "-s";
        cc_argv[5] = "-fPIE";
        cc_argv[6] = "-pie";
        cc_argv[7] = "-fvisibility=hidden";
        cc_argv[8] = "-fno-ident";
        cc_argv[9] = "-Wl,--build-id=none";
        cc_argv[10] = "-o";
        cc_argv[11] = (char *)out_path;
        cc_argv[12] = tmp_c;
        cc_argv[13] = NULL;
        int rc = run_process(cc_argv);
        firl_wipe_and_unlink(tmp_c);
        rmdir(tmp_dir);
        if (rc == 0) {
            if (have_ext_key_to_emit) {
                if (firl_emit_secret_checked(key_out_path, print_key_unsafe,
                                             "FIR_EXEC_KEY", k_bin) != 0) {
                    firl_wipe_and_unlink(out_path);
                    fir_2fa_memzero(k_bin, sizeof(k_bin));
                    exit_rc = 1;
                    goto cleanup;
                }
                fir_2fa_memzero(k_bin, sizeof(k_bin));
            }
            char bin_id_hex[65];
            if (fir_2fa_hex_encode(bin_id, sizeof(bin_id), bin_id_hex, sizeof(bin_id_hex)) == 0) {
                if (lease_mode && bundle_path) {
                    fprintf(stderr, "lease stream bundle: %s (bin_id=%s)\n", bundle_path, bin_id_hex);
                }
                fprintf(stderr, "bin_id=%s\n", bin_id_hex);
                fflush(stderr);
            }
            exit_rc = 0;
        } else {
            fir_2fa_memzero(k_bin, sizeof(k_bin));
            if (lease_mode && bundle_path) firl_wipe_and_unlink(bundle_path);
            exit_rc = 1;
        }
        goto cleanup;
    }

    /* Experimental non-Linux stub container emission (gated by --allow-experimental-stub above). */
    if (judecca_fn_compile_program_native == NULL ||
        judecca_fn_speck128_encrypt_block == NULL ||
        judecca_fn_speck128_ctr_xor == NULL ||
        judecca_fn_speck128_mac64 == NULL ||
        judecca_fn_fir_split_key_4shares == NULL ||
        judecca_fn_fir_pack_fir2_container == NULL) {
        fprintf(stderr, "FIR experimental stub modules are not linked in this binary\n");
        exit_rc = 1;
        goto cleanup;
    }

    if (firl_compile_native_payload(in_path, NULL, &plain_code, &plain_len, bin_id, NULL, NULL) != 0) {
        exit_rc = 1;
        goto cleanup;
    }

    master_k[0] = firl_rand_u64() | 1ULL;
    master_k[1] = firl_rand_u64() | 1ULL;
    if (firl_jud_speck_block(master_k, 0ULL, 0x46495232ULL, fn_key) != 0) {
        fprintf(stderr, "speck128_encrypt_block failed\n");
        exit_rc = 1;
        goto cleanup;
    }
    uint64_t stub_nonce = firl_rand_u64();
    uint64_t mac64 = 0;
    if (firl_jud_speck_mac64(fn_key, 0x4632u, plain_code, plain_len, &mac64) != 0) {
        fprintf(stderr, "speck128_mac64 failed\n");
        exit_rc = 1;
        goto cleanup;
    }
    size_t enc_len = 0;
    if (firl_jud_speck_ctr(fn_key, stub_nonce, plain_code, plain_len, &enc_code, &enc_len) != 0) {
        fprintf(stderr, "speck128_ctr_xor failed\n");
        exit_rc = 1;
        goto cleanup;
    }
    fir_2fa_memzero(fn_key, sizeof(fn_key));
    fir_2fa_memzero(plain_code, plain_len);
    free(plain_code);
    plain_code = NULL;

    if (firl_jud_split_4shares(master_k, firl_rand_u64(), shares) != 0) {
        fprintf(stderr, "fir_split_key_4shares failed\n");
        exit_rc = 1;
        goto cleanup;
    }
    fir_2fa_memzero(master_k, sizeof(master_k));

    uint8_t meta[32];
    memset(meta, 0, sizeof(meta));
    firl_wr16_le(meta + 0, 2u);
    firl_wr16_le(meta + 2, 0u);
    firl_wr64_le(meta + 4, stub_nonce);
    firl_wr64_le(meta + 12, mac64);
    firl_wr32_le(meta + 20, 0u);

    size_t fir2_len = 0;
    {
        NativeMemoryContext ctx;
        ctx_init(&ctx);
        uint64_t hm = ctx_alloc_bytes(&ctx, meta, sizeof(meta));
        uint64_t hs = ctx_alloc_bytes(&ctx, shares, sizeof(shares));
        uint64_t he = ctx_alloc_bytes(&ctx, enc_code, enc_len);
        fir_2fa_memzero(shares, sizeof(shares));
        free(enc_code);
        enc_code = NULL;
        if (hm == UINT64_MAX || hs == UINT64_MAX || he == UINT64_MAX) {
            ctx_destroy(&ctx);
            exit_rc = 1;
            goto cleanup;
        }
        JudeccaRet r = firl_call_judecca_3(
            (void *)judecca_fn_fir_pack_fir2_container,
            &ctx,
            hm,
            hs,
            he
        );
        if (r.rdx != 0) {
            fprintf(stderr, "fir_pack_fir2_container trapped: rdx=0x%llx\n", (unsigned long long)r.rdx);
            ctx_destroy(&ctx);
            exit_rc = 1;
            goto cleanup;
        }
        MemSlot *slot = ctx_resolve(&ctx, r.rax);
        if (!slot || slot->len == 0) {
            fprintf(stderr, "fir_pack_fir2_container returned empty output\n");
            ctx_destroy(&ctx);
            exit_rc = 1;
            goto cleanup;
        }
        fir2_blob = (uint8_t *)malloc(slot->len);
        if (!fir2_blob) {
            ctx_destroy(&ctx);
            exit_rc = 1;
            goto cleanup;
        }
        memcpy(fir2_blob, slot->data, slot->len);
        fir2_len = slot->len;
        ctx_destroy(&ctx);
    }

    if (target_kind == TARGET_AARCH64_LINUX || target_kind == TARGET_AARCH64_MACOS) {
        void *emit_fn = (target_kind == TARGET_AARCH64_LINUX)
            ? (void *)judecca_fn_arm64_emit_elf64_fir2
            : (void *)judecca_fn_arm64_emit_macho_fir2;
        const char *emit_name = (target_kind == TARGET_AARCH64_LINUX)
            ? "arm64_emit_elf64_fir2"
            : "arm64_emit_macho_fir2";
        if (emit_fn == NULL) {
            fprintf(stderr, "%s is not linked in this binary\n", emit_name);
            exit_rc = 1;
            goto cleanup;
        }
        NativeMemoryContext ctx;
        ctx_init(&ctx);
        uint64_t hf = ctx_alloc_bytes(&ctx, fir2_blob, fir2_len);
        free(fir2_blob);
        fir2_blob = NULL;
        if (hf == UINT64_MAX) {
            ctx_destroy(&ctx);
            exit_rc = 1;
            goto cleanup;
        }
        JudeccaRet r = call_judecca_1(emit_fn, &ctx, hf);
        if (r.rdx != 0) {
            fprintf(stderr, "%s trapped: rdx=0x%llx\n", emit_name, (unsigned long long)r.rdx);
            ctx_destroy(&ctx);
            exit_rc = 1;
            goto cleanup;
        }
        MemSlot *slot = ctx_resolve(&ctx, r.rax);
        if (!slot || slot->len == 0) {
            fprintf(stderr, "%s returned empty executable image\n", emit_name);
            ctx_destroy(&ctx);
            exit_rc = 1;
            goto cleanup;
        }
        int wr = write_entire_file(out_path, slot->data, slot->len);
        ctx_destroy(&ctx);
        if (wr != 0) {
            exit_rc = 1;
            goto cleanup;
        }
        chmod(out_path, 0755);
        exit_rc = 0;
        goto cleanup;
    }

    if (target_kind == TARGET_WINDOWS_X86_64) {
        if (judecca_fn_fir_emit_pe64_exe == NULL) {
            fprintf(stderr, "fir_emit_pe64_exe is not linked in this binary\n");
            exit_rc = 1;
            goto cleanup;
        }
        static const uint8_t WIN64_STUB[] = {
            0x48, 0x83, 0xec, 0x28,
            0x31, 0xc0,
            0x48, 0x83, 0xc4, 0x28,
            0xc3
        };
        NativeMemoryContext ctx;
        ctx_init(&ctx);
        uint64_t ht = ctx_alloc_bytes(&ctx, WIN64_STUB, sizeof(WIN64_STUB));
        uint64_t hr = ctx_alloc_bytes(&ctx, fir2_blob, fir2_len);
        free(fir2_blob);
        fir2_blob = NULL;
        if (ht == UINT64_MAX || hr == UINT64_MAX) {
            ctx_destroy(&ctx);
            exit_rc = 1;
            goto cleanup;
        }
        JudeccaRet r = call_judecca_2((void *)judecca_fn_fir_emit_pe64_exe, &ctx, ht, hr);
        if (r.rdx != 0) {
            fprintf(stderr, "fir_emit_pe64_exe trapped: rdx=0x%llx\n", (unsigned long long)r.rdx);
            ctx_destroy(&ctx);
            exit_rc = 1;
            goto cleanup;
        }
        MemSlot *slot = ctx_resolve(&ctx, r.rax);
        if (!slot || slot->len == 0) {
            fprintf(stderr, "fir_emit_pe64_exe returned empty PE image\n");
            ctx_destroy(&ctx);
            exit_rc = 1;
            goto cleanup;
        }
        int wr = write_entire_file(out_path, slot->data, slot->len);
        ctx_destroy(&ctx);
        exit_rc = (wr == 0) ? 0 : 1;
        goto cleanup;
    }

cleanup:
    if (plain_code) {
        fir_2fa_memzero(plain_code, plain_len);
        free(plain_code);
    }
    free(enc_code);
    free(fir2_blob);
    fir_2fa_memzero(key32, sizeof(key32));
    fir_2fa_memzero(k_bin, sizeof(k_bin));
    fir_2fa_memzero(enclave_sign_key, sizeof(enclave_sign_key));
    fir_2fa_memzero(server_pub, sizeof(server_pub));
    fir_2fa_memzero(bin_id, sizeof(bin_id));
    fir_2fa_memzero(nonce12, sizeof(nonce12));
    fir_2fa_memzero(tag32, sizeof(tag32));
    fir_2fa_memzero(master_k, sizeof(master_k));
    fir_2fa_memzero(fn_key, sizeof(fn_key));
    fir_2fa_memzero(shares, sizeof(shares));
    fir_2fa_memzero(key_hex_buf, sizeof(key_hex_buf));
    fir_2fa_memzero(server_pub_hex_buf, sizeof(server_pub_hex_buf));
    fir_2fa_memzero(enclave_sign_key_hex_buf, sizeof(enclave_sign_key_hex_buf));
    fir_2fa_memzero(cli_seed_buf, sizeof(cli_seed_buf));
    fir_2fa_memzero(&guard_seed, sizeof(guard_seed));
    return exit_rc;
}

/* =========================================================================
 * cmd_firl_trace_watermark: Forensic Watermark Extraction & Identity Trace
 * ========================================================================= */

static void firl_trace_wm_usage(FILE *out, const char *prog) {
    fprintf(out,
        "Usage: %s firl-trace-watermark --bundle <app.firbin|app.firwasm> "
        "[--key-hex <64-hex> | FIRL_KEY_HEX] "
        "[--enclave-sign-key-hex <64-hex> | FIRL_ENCLAVE_KEY_HEX] "
        "[--tokens-file <path>] [--user <id1,id2,...>] <leaked_file>\n",
        prog);
}

static int cmd_firl_trace_watermark(int argc, char **argv) {
    const char *bundle_path = NULL;
    const char *leaked_path = NULL;
    const char *tokens_files[16];
    size_t num_tokens_files = 0u;
    const char *user_csvs[32];
    size_t num_user_csvs = 0u;

    char key_hex_buf[256];
    char sign_key_hex_buf[256];
    memset(key_hex_buf, 0, sizeof(key_hex_buf));
    memset(sign_key_hex_buf, 0, sizeof(sign_key_hex_buf));
    int have_key_hex = 0;
    int key_overflow = 0;
    int have_sign_key_hex = 0;
    int sign_key_overflow = 0;

    uint8_t master_key[32];
    uint8_t sign_key[32];
    uint8_t wm_tag[32];
    uint8_t cand_tag[32];
    memset(master_key, 0, sizeof(master_key));
    memset(sign_key, 0, sizeof(sign_key));
    memset(wm_tag, 0, sizeof(wm_tag));
    memset(cand_tag, 0, sizeof(cand_tag));

    FirStreamStore store;
    fir_stream_store_init(&store);
    FirWasmWmMeta wmeta;
    FirWmMeta nmeta;
    memset(&wmeta, 0, sizeof(wmeta));
    memset(&nmeta, 0, sizeof(nmeta));
    uint32_t tardos_count = 0u;
    uint8_t *leaked = NULL;
    size_t leaked_len = 0u;
    int exit_rc = 1;

    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            firl_trace_wm_usage(stdout, argv[0]);
            exit_rc = 0;
            goto cleanup;
        } else if (strcmp(argv[i], "--bundle") == 0 && i + 1 < argc) {
            bundle_path = argv[++i];
        } else if ((strcmp(argv[i], "--key-hex") == 0 || strcmp(argv[i], "--fir-key-hex") == 0) && i + 1 < argc) {
            char *karg = argv[++i];
            size_t klen = strlen(karg);
            if (klen < sizeof(key_hex_buf)) {
                memcpy(key_hex_buf, karg, klen + 1u);
                key_overflow = 0;
            } else {
                key_hex_buf[0] = '\0';
                key_overflow = 1;
            }
            fir_2fa_memzero(karg, klen);
            have_key_hex = 1;
        } else if (strcmp(argv[i], "--enclave-sign-key-hex") == 0 && i + 1 < argc) {
            char *karg = argv[++i];
            size_t klen = strlen(karg);
            if (klen < sizeof(sign_key_hex_buf)) {
                memcpy(sign_key_hex_buf, karg, klen + 1u);
                sign_key_overflow = 0;
            } else {
                sign_key_hex_buf[0] = '\0';
                sign_key_overflow = 1;
            }
            fir_2fa_memzero(karg, klen);
            have_sign_key_hex = 1;
        } else if ((strcmp(argv[i], "--tokens-file") == 0 || strcmp(argv[i], "--user-tokens-file") == 0) && i + 1 < argc) {
            if (num_tokens_files >= 16u) {
                fprintf(stderr, "firl-trace-watermark: too many --tokens-file entries (max 16)\n");
                exit_rc = 2;
                goto cleanup;
            }
            tokens_files[num_tokens_files++] = argv[++i];
        } else if (strcmp(argv[i], "--user") == 0 && i + 1 < argc) {
            if (num_user_csvs >= 32u) {
                fprintf(stderr, "firl-trace-watermark: too many --user entries (max 32)\n");
                exit_rc = 2;
                goto cleanup;
            }
            user_csvs[num_user_csvs++] = argv[++i];
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "firl-trace-watermark: unknown option '%s'\n", argv[i]);
            firl_trace_wm_usage(stderr, argv[0]);
            exit_rc = 2;
            goto cleanup;
        } else if (!leaked_path) {
            leaked_path = argv[i];
        } else {
            fprintf(stderr, "firl-trace-watermark: unexpected argument '%s'\n", argv[i]);
            exit_rc = 2;
            goto cleanup;
        }
    }

    if (key_overflow) {
        fprintf(stderr, "firl-trace-watermark: --key-hex exceeds maximum length\n");
        exit_rc = 2;
        goto cleanup;
    }
    if (sign_key_overflow) {
        fprintf(stderr, "firl-trace-watermark: --enclave-sign-key-hex exceeds maximum length\n");
        exit_rc = 2;
        goto cleanup;
    }
    if (!bundle_path || !bundle_path[0] || !leaked_path || !leaked_path[0]) {
        firl_trace_wm_usage(stderr, argv[0]);
        exit_rc = 2;
        goto cleanup;
    }

    if (!have_key_hex) {
        const char *ek = getenv("FIRL_KEY_HEX");
        if (!ek || !ek[0]) ek = getenv("FIR_KEY_HEX");
        if (ek && ek[0]) {
            size_t elen = strlen(ek);
            if (elen >= sizeof(key_hex_buf)) {
                fprintf(stderr, "firl-trace-watermark: FIRL_KEY_HEX exceeds maximum length\n");
                exit_rc = 2;
                goto cleanup;
            }
            memcpy(key_hex_buf, ek, elen + 1u);
            have_key_hex = 1;
        }
    }
    if (!have_key_hex || key_hex_buf[0] == '\0') {
        fprintf(stderr, "firl-trace-watermark: --key-hex (or FIRL_KEY_HEX / FIR_KEY_HEX) is required\n");
        exit_rc = 2;
        goto cleanup;
    }

    uint8_t hdr4[4];
    memset(hdr4, 0, sizeof(hdr4));
    {
        int bfd = open(bundle_path, O_RDONLY | O_NOFOLLOW);
        if (bfd < 0) {
            fprintf(stderr, "firl-trace-watermark: failed to open bundle '%s': %s\n",
                    bundle_path, strerror(errno));
            exit_rc = 1;
            goto cleanup;
        }
        ssize_t nr = read(bfd, hdr4, 4u);
        close(bfd);
        if (nr != 4) {
            fprintf(stderr, "firl-trace-watermark: truncated bundle '%s'\n", bundle_path);
            exit_rc = 1;
            goto cleanup;
        }
    }

    char _exp_fbn[4], _exp_fwm[4];
    fir_var_magic_fbn(_exp_fbn);
    fir_var_magic_fwm(_exp_fwm);
    int is_wasm = 0;
    if (memcmp(hdr4, _exp_fbn, 4u) == 0) {
        is_wasm = 0;
    } else if (memcmp(hdr4, _exp_fwm, 4u) == 0) {
        is_wasm = 1;
    } else {
        fprintf(stderr,
                "firl-trace-watermark: bundle '%s' is not a v5 watermarked bundle for %s (expected %.4s or %.4s)\n",
                bundle_path, FIR_VAR_NAME, _exp_fbn, _exp_fwm);
        exit_rc = 1;
        goto cleanup;
    }

    if (is_wasm) {
        if (wasm_parse_master_key_256(key_hex_buf, master_key) != 0) {
            fprintf(stderr, "firl-trace-watermark: invalid --key-hex (expected 32 or 64 hex characters)\n");
            exit_rc = 2;
            goto cleanup;
        }
    } else {
        if (firl_parse_hex32_quiet(key_hex_buf, strlen(key_hex_buf), master_key) != 0) {
            fprintf(stderr, "firl-trace-watermark: invalid --key-hex (expected 64 hex characters)\n");
            exit_rc = 2;
            goto cleanup;
        }
    }
    fir_2fa_memzero(key_hex_buf, sizeof(key_hex_buf));

    if (have_sign_key_hex) {
        if (firl_parse_hex32_quiet(sign_key_hex_buf, strlen(sign_key_hex_buf), sign_key) != 0) {
            fprintf(stderr, "firl-trace-watermark: --enclave-sign-key-hex must be 64 hex characters\n");
            exit_rc = 2;
            goto cleanup;
        }
    } else {
        const char *env_sk = getenv("FIRL_ENCLAVE_KEY_HEX");
        if (env_sk && env_sk[0]) {
            if (firl_parse_hex32_quiet(env_sk, strlen(env_sk), sign_key) != 0) {
                fprintf(stderr, "firl-trace-watermark: FIRL_ENCLAVE_KEY_HEX must be 64 hex characters\n");
                exit_rc = 2;
                goto cleanup;
            }
        } else {
            firl_derive_enclave_sign_key(master_key, sign_key);
        }
    }
    fir_2fa_memzero(sign_key_hex_buf, sizeof(sign_key_hex_buf));

    static const char NATIVE_KBIN_DOM[19] = "JUDECCA-BIN-KEY-V3";
    static const char WASM_KBIN_DOM[20]   = "JUDECCA-WASM-BIN-V3";
    if (fir_stream_load_file(&store, bundle_path,
                             is_wasm ? _exp_fwm : _exp_fbn,
                             master_key,
                             is_wasm ? WASM_KBIN_DOM : NATIVE_KBIN_DOM,
                             is_wasm ? sizeof(WASM_KBIN_DOM) : sizeof(NATIVE_KBIN_DOM),
                             sign_key) != 0 || store.count != 1u) {
        fprintf(stderr, "firl-trace-watermark: failed to load & verify bundle '%s'\n", bundle_path);
        exit_rc = 1;
        goto cleanup;
    }

    const FirStreamEntry *entry = &store.items[0];
    if (!entry->meta || entry->meta_len == 0u) {
        fprintf(stderr, "firl-trace-watermark: bundle '%s' contains no watermark metadata\n", bundle_path);
        exit_rc = 1;
        goto cleanup;
    }

    leaked = read_entire_file(leaked_path, &leaked_len);
    if (!leaked || leaked_len == 0u) {
        fprintf(stderr, "firl-trace-watermark: failed to read leaked file '%s'\n", leaked_path);
        exit_rc = 1;
        goto cleanup;
    }

    int ext_rc = -1;
    if (is_wasm) {
        if (fir_wm_decode_wasm_meta(entry->meta, entry->meta_len, &wmeta) != 0 || !wmeta.valid) {
            fprintf(stderr, "firl-trace-watermark: invalid WASM watermark metadata in bundle\n");
            exit_rc = 1;
            goto cleanup;
        }
        tardos_count = wmeta.tardos_count;
        ext_rc = fir_wm_extract_wasm_blob(leaked, leaked_len, &wmeta, wm_tag);
    } else {
        if (fir_wm_decode_native_meta(entry->meta, entry->meta_len, &nmeta) != 0 || !nmeta.valid) {
            fprintf(stderr, "firl-trace-watermark: invalid native watermark metadata in bundle\n");
            exit_rc = 1;
            goto cleanup;
        }
        tardos_count = nmeta.tardos_count;
        ext_rc = fir_wm_extract_native_blob(leaked, leaked_len, &nmeta, wm_tag);
    }

    if (ext_rc < 0 && tardos_count == 0u) {
        fprintf(stderr, "firl-trace-watermark: failed to extract watermark from '%s' (invalid or unwatermarked)\n",
                leaked_path);
        exit_rc = 1;
        goto cleanup;
    }

    if (ext_rc >= 0) {
        char wm_hex[65];
        if (fir_2fa_hex_encode(wm_tag, 32u, wm_hex, sizeof(wm_hex)) != 0) {
            exit_rc = 1;
            goto cleanup;
        }
        if (ext_rc == 1) {
            printf("extracted_wm_id=%s (partial: watermark integrity tampered)\n", wm_hex);
        } else {
            printf("extracted_wm_id=%s\n", wm_hex);
        }
    } else {
        printf("extracted_wm_id=unavailable (legacy header damaged; running Tardos collusion trace)\n");
    }

    int had_candidates = 0;
    int matched_any = 0;

    /* Pass 1: exact 256-bit watermark match; Pass 2: 128-bit Tardos collusion Z-score accuser */
    for (int pass = 0; pass < 2; pass++) {
        if (pass == 0 && ext_rc < 0) continue;
        if (pass == 1 && tardos_count == 0u) break;

        for (size_t tf = 0u; tf < num_tokens_files; tf++) {
            size_t flen = 0u;
            uint8_t *fbuf = read_entire_file(tokens_files[tf], &flen);
            if (!fbuf) {
                fprintf(stderr, "firl-trace-watermark: failed to read tokens file '%s'\n", tokens_files[tf]);
                exit_rc = 1;
                goto cleanup;
            }
            FirlUserToken tok_ent;
            memset(&tok_ent, 0, sizeof(tok_ent));
            size_t pos = 0u;
            size_t line_no = 0u;
            while (pos < flen) {
                line_no++;
                size_t ls = pos;
                while (pos < flen && fbuf[pos] != '\n') pos++;
                size_t le = pos;
                if (pos < flen && fbuf[pos] == '\n') pos++;
                while (ls < le && (fbuf[ls] == ' ' || fbuf[ls] == '\t' || fbuf[ls] == '\r')) ls++;
                while (le > ls && (fbuf[le - 1u] == ' ' || fbuf[le - 1u] == '\t' || fbuf[le - 1u] == '\r')) le--;
                size_t llen = le - ls;
                if (llen == 0u || fbuf[ls] == '#') continue;

                if (firl_auth_parse_entry((const char *)(fbuf + ls), llen, &tok_ent) == 0 && tok_ent.len > 0u) {
                    had_candidates = 1;
                    int is_exact = 0;
                    if (ext_rc >= 0) {
                        fir_wm_derive_tag(master_key, entry->bin_id,
                                          (const char *)tok_ent.bytes, tok_ent.len, cand_tag);
                        is_exact = fir_2fa_ct_eq(cand_tag, wm_tag, 32u);
                        fir_2fa_memzero(cand_tag, sizeof(cand_tag));
                    }

                    uint32_t t_matches = 0u, t_valid = 0u;
                    int32_t t_z = 0;
                    int t_scored = 0;
                    if (tardos_count > 0u && ((pass == 0 && is_exact) || (pass == 1 && !is_exact))) {
                        uint8_t cand_tbits[16];
                        fir_wm_tardos_codeword(master_key, entry->bin_id,
                                               (const char *)tok_ent.bytes, tok_ent.len, cand_tbits);
                        int src_rc = is_wasm
                            ? fir_wm_score_wasm_tardos(leaked, leaked_len, &wmeta, cand_tbits,
                                                       &t_matches, &t_valid, &t_z)
                            : fir_wm_score_native_tardos(leaked, leaked_len, &nmeta, cand_tbits,
                                                         &t_matches, &t_valid, &t_z);
                        fir_2fa_memzero(cand_tbits, sizeof(cand_tbits));
                        if (src_rc == 0) t_scored = 1;
                    }

                    if ((pass == 0 && is_exact) ||
                        (pass == 1 && !is_exact && t_scored && t_valid >= 24u && t_z >= 380)) {
                        uint8_t thash[32];
                        fir_2fa_sha256_ctx hctx;
                        fir_2fa_sha256_init(&hctx);
                        fir_2fa_sha256_update(&hctx, tok_ent.bytes, tok_ent.len);
                        fir_2fa_sha256_final(&hctx, thash);
                        fir_2fa_memzero(&hctx, sizeof(hctx));

                        char fp_hex[17];
                        snprintf(fp_hex, sizeof(fp_hex), "%02x%02x%02x%02x%02x%02x%02x%02x",
                                 (unsigned)thash[0], (unsigned)thash[1], (unsigned)thash[2], (unsigned)thash[3],
                                 (unsigned)thash[4], (unsigned)thash[5], (unsigned)thash[6], (unsigned)thash[7]);
                        size_t show = (tok_ent.len > 6u) ? 5u : ((tok_ent.len > 2u) ? (tok_ent.len / 2u) : 1u);
                        if (pass == 0) {
                            if (t_scored && t_valid > 0u) {
                                const char *zs = (t_z < 0) ? "-" : "+";
                                int32_t za = (t_z < 0) ? -t_z : t_z;
                                printf("MATCH tokens_file=%s line=%zu token_prefix=%.*s*** sha256_prefix=%s (tardos=%u/%u z=%s%d.%02d)\n",
                                       tokens_files[tf], line_no, (int)show, (const char *)tok_ent.bytes, fp_hex,
                                       (unsigned)t_matches, (unsigned)t_valid, zs, (int)(za / 100), (int)(za % 100));
                            } else {
                                printf("MATCH tokens_file=%s line=%zu token_prefix=%.*s*** sha256_prefix=%s\n",
                                       tokens_files[tf], line_no, (int)show, (const char *)tok_ent.bytes, fp_hex);
                            }
                        } else {
                            printf("COLLUSION MATCH tokens_file=%s line=%zu token_prefix=%.*s*** sha256_prefix=%s score=%u/%u z=+%d.%02d\n",
                                   tokens_files[tf], line_no, (int)show, (const char *)tok_ent.bytes, fp_hex,
                                   (unsigned)t_matches, (unsigned)t_valid, (int)(t_z / 100), (int)(t_z % 100));
                        }
                        fir_2fa_memzero(thash, sizeof(thash));
                        matched_any = 1;
                    }
                    fir_2fa_memzero(&tok_ent, sizeof(tok_ent));
                }
            }
            fir_2fa_memzero(fbuf, flen);
            free(fbuf);
        }

        for (size_t ui = 0u; ui < num_user_csvs; ui++) {
            const char *p = user_csvs[ui];
            while (*p) {
                while (*p == ',' || *p == ' ' || *p == '\t') p++;
                if (!*p) break;
                const char *start = p;
                while (*p && *p != ',') p++;
                const char *end = p;
                while (end > start && (end[-1] == ' ' || end[-1] == '\t')) end--;
                size_t ulen = (size_t)(end - start);
                if (ulen > 0u) {
                    had_candidates = 1;
                    int is_exact = 0;
                    if (ext_rc >= 0) {
                        fir_wm_derive_tag(master_key, entry->bin_id, start, ulen, cand_tag);
                        is_exact = fir_2fa_ct_eq(cand_tag, wm_tag, 32u);
                        fir_2fa_memzero(cand_tag, sizeof(cand_tag));
                    }

                    uint32_t t_matches = 0u, t_valid = 0u;
                    int32_t t_z = 0;
                    int t_scored = 0;
                    if (tardos_count > 0u && ((pass == 0 && is_exact) || (pass == 1 && !is_exact))) {
                        uint8_t cand_tbits[16];
                        fir_wm_tardos_codeword(master_key, entry->bin_id, start, ulen, cand_tbits);
                        int src_rc = is_wasm
                            ? fir_wm_score_wasm_tardos(leaked, leaked_len, &wmeta, cand_tbits,
                                                       &t_matches, &t_valid, &t_z)
                            : fir_wm_score_native_tardos(leaked, leaked_len, &nmeta, cand_tbits,
                                                         &t_matches, &t_valid, &t_z);
                        fir_2fa_memzero(cand_tbits, sizeof(cand_tbits));
                        if (src_rc == 0) t_scored = 1;
                    }

                    if (pass == 0 && is_exact) {
                        if (t_scored && t_valid > 0u) {
                            const char *zs = (t_z < 0) ? "-" : "+";
                            int32_t za = (t_z < 0) ? -t_z : t_z;
                            printf("MATCH user=%.*s (tardos=%u/%u z=%s%d.%02d)\n",
                                   (int)ulen, start, (unsigned)t_matches, (unsigned)t_valid,
                                   zs, (int)(za / 100), (int)(za % 100));
                        } else {
                            printf("MATCH user=%.*s\n", (int)ulen, start);
                        }
                        matched_any = 1;
                    } else if (pass == 1 && !is_exact && t_scored && t_valid >= 24u && t_z >= 380) {
                        printf("COLLUSION MATCH user=%.*s score=%u/%u z=+%d.%02d\n",
                               (int)ulen, start, (unsigned)t_matches, (unsigned)t_valid,
                               (int)(t_z / 100), (int)(t_z % 100));
                        matched_any = 1;
                    }
                }
                if (*p == ',') p++;
            }
        }
    }

    if (had_candidates) {
        if (!matched_any) {
            fprintf(stderr, "firl-trace-watermark: NO MATCH among supplied candidates\n");
            exit_rc = 1;
        } else {
            exit_rc = 0;
        }
    } else {
        exit_rc = (ext_rc >= 0) ? 0 : 1;
    }

cleanup:
    fir_2fa_memzero(&wmeta, sizeof(wmeta));
    fir_2fa_memzero(&nmeta, sizeof(nmeta));
    if (leaked) {
        fir_2fa_memzero(leaked, leaked_len);
        free(leaked);
    }
    fir_stream_store_free(&store);
    fir_2fa_memzero(master_key, sizeof(master_key));
    fir_2fa_memzero(sign_key, sizeof(sign_key));
    fir_2fa_memzero(wm_tag, sizeof(wm_tag));
    fir_2fa_memzero(cand_tag, sizeof(cand_tag));
    fir_2fa_memzero(key_hex_buf, sizeof(key_hex_buf));
    fir_2fa_memzero(sign_key_hex_buf, sizeof(sign_key_hex_buf));
    return exit_rc;
}
