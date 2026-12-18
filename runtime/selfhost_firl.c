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
    struct stat *out_stat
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
    const uint8_t req_bin_id[32]
) {
    if (!cfg || !req_tok || !req_bin_id || req_len < 1u || req_len > FIRL_MAX_TOKEN_LEN) return 0;
    int matched = 0;
    for (size_t i = 0; i < cfg->static_count; i++) {
        if (firl_auth_entry_matches(&cfg->static_tokens[i], req_tok, req_len, req_bin_id, cfg->allow_unbound)) {
            matched = 1;
        }
    }
    if (cfg->tokens_file && cfg->tokens_file[0]) {
        int file_has_wildcard = 0;
        struct stat st;
        memset(&st, 0, sizeof(st));
        int fmatch = firl_auth_scan_file(cfg->tokens_file, req_tok, req_len, req_bin_id,
                                         cfg->allow_unbound, NULL, &file_has_wildcard, NULL, NULL, &st);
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
    const uint8_t srv_priv[32],
    const uint8_t srv_pub[32],
    const uint8_t *master_key,
    FirlAuthConfig *auth_cfg,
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
    static const uint8_t V3_INFO_LBL[16] = {
        'J','U','D','E','C','C','A','-','F','I','R','L','-','V','3',0
    };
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

            if (!firl_auth_verify(auth_cfg, tok, (size_t)tok_len, bin_id)) {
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
        "[--max-requests N] [--rate-limit N]\n"
        "  --allow-fn <u32>: restrict RPC to listed fn_id(s) (intersection with public exports)\n",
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
                                &file_has_unbound, &file_has_malformed, &tok_st) < 0) {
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
        for (size_t i = 0; i < num_lease_bundle_files; i++) {
            if (fir_stream_load_file(&stream_store, lease_bundle_files[i], "FBN4",
                                     master_key, NATIVE_KBIN_DOM, sizeof(NATIVE_KBIN_DOM),
                                     enclave_verify_key) != 0) {
                fprintf(stderr, "firl-serve: failed to load lease bundle: %s\n", lease_bundle_files[i]);
                exit_rc = 2;
                goto cleanup;
            }
        }
        for (size_t i = 0; i < num_lease_bundle_dirs; i++) {
            if (fir_stream_load_dir(&stream_store, lease_bundle_dirs[i], ".firbin", "FBN4",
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

    conns = (FirlConn *)calloc(FIRL_MAX_CONNS, sizeof(FirlConn));
    if (!conns || firl_set_nonblock(srv) != 0) {
        exit_rc = 1;
        goto cleanup;
    }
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
                    srv_priv, srv_pub,
                    has_master_key ? master_key : NULL,
                    &auth_cfg,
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
    int print_result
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
        "static void __attribute__((constructor)) fir_harden_nodump(void) {\n"
        "    struct rlimit rl = { 0, 0 };\n"
        "    (void)setrlimit(RLIMIT_CORE, &rl);\n"
        "#ifdef __linux__\n"
        "#ifdef PR_SET_DUMPABLE\n"
        "    (void)prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);\n"
        "#endif\n"
        "#endif\n"
        "}\n\n"
    );

    if (fir_emit_x25519_aead_c(f) != 0) {
        fclose(f);
        firl_wipe_and_unlink(c_path);
        return -1;
    }
    fprintf(f, "\n");

    firl_emit_byte_array(f, "FIR3_BIN_ID", bin_id, 32u);
    firl_emit_byte_array(f, "FIR3_NONCE", nonce, 12u);
    firl_emit_byte_array(f, "FIR3_TAG", tag, 32u);
    firl_emit_byte_array(f, "FIR3_CT", ct, ct_len);

    if (lease_mode) {
        firl_emit_byte_array(f, "FIR3_SERVER_PUB", server_pub, 32u);
        fprintf(f,
            "static const char FIR3_LEASE_HOST[] = \"%s\";\n"
            "static const uint16_t FIR3_LEASE_PORT = %u;\n\n"
            "static int fir3_send_all(int fd, const uint8_t *buf, size_t n) {\n"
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
            "static int fir3_recv_all(int fd, uint8_t *buf, size_t n) {\n"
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
            "static int fir3_obtain_key(uint8_t k_bin_out[32]) {\n"
            "    static const uint8_t v3_lbl[16] = {\n"
            "        'J','U','D','E','C','C','A','-','F','I','R','L','-','V','3',0\n"
            "    };\n"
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
            "    _fx_x25519(ss, e_priv, FIR3_SERVER_PUB);\n"
            "    _fx_memzero(e_priv, sizeof(e_priv));\n"
            "    if (_fx_x25519_is_zero(ss)) goto out;\n"
            "    memcpy(info, v3_lbl, 16u);\n"
            "    memcpy(info + 16u, e_pub, 32u);\n"
            "    memcpy(info + 48u, FIR3_SERVER_PUB, 32u);\n"
            "    _fx_hkdf(ss, 32u, NULL, 0u, info, 80u, okm, 64u);\n"
            "    _fx_memzero(ss, sizeof(ss));\n"
            "    pt[0] = 0x01u;\n"
            "    memcpy(pt + 1u, FIR3_BIN_ID, 32u);\n"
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
            "    sa.sin_family = AF_INET; sa.sin_port = htons(FIR3_LEASE_PORT);\n"
            "    if (strcmp(FIR3_LEASE_HOST, \"localhost\") == 0) {\n"
            "        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);\n"
            "    } else if (inet_pton(AF_INET, FIR3_LEASE_HOST, &sa.sin_addr) != 1) {\n"
            "        goto out;\n"
            "    }\n"
            "    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) goto out;\n"
            "    if (!fir3_send_all(fd, frame, 4u + (size_t)body_len)) goto out;\n"
            "    if (!fir3_recv_all(fd, resp_hdr, 4u)) goto out;\n"
            "    if (resp_hdr[0] != (uint8_t)'F' || resp_hdr[1] != (uint8_t)'3') goto out;\n"
            "    uint16_t rbody_len = (uint16_t)(((uint16_t)resp_hdr[2] << 8) | (uint16_t)resp_hdr[3]);\n"
            "    if (rbody_len < 45u || rbody_len > sizeof(rbody)) goto out;\n"
            "    if (!fir3_recv_all(fd, rbody, (size_t)rbody_len)) goto out;\n"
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
            "}\n\n",
            lease_host,
            (unsigned)lease_port
        );
    } else {
        fprintf(f,
            "static int fir3_hex_val(char c) {\n"
            "    if (c >= '0' && c <= '9') return c - '0';\n"
            "    if (c >= 'a' && c <= 'f') return c - 'a' + 10;\n"
            "    if (c >= 'A' && c <= 'F') return c - 'A' + 10;\n"
            "    return -1;\n"
            "}\n"
            "static int fir3_obtain_key(uint8_t k_ext_out[32]) {\n"
            "    const char *ek = getenv(\"FIR_EXEC_KEY\");\n"
            "    if (!ek || strlen(ek) != 64u) return 0;\n"
            "    for (int i = 0; i < 32; i++) {\n"
            "        int hi = fir3_hex_val(ek[i * 2]);\n"
            "        int lo = fir3_hex_val(ek[i * 2 + 1]);\n"
            "        if (hi < 0 || lo < 0) { _fx_memzero(k_ext_out, 32u); return 0; }\n"
            "        k_ext_out[i] = (uint8_t)((hi << 4) | lo);\n"
            "    }\n"
            "    return 1;\n"
            "}\n\n"
        );
    }

    fprintf(f,
        "int main(void) {\n"
        "    uint8_t k_bin[32];\n"
        "    if (!fir3_obtain_key(k_bin)) {\n"
        "        _fx_memzero(k_bin, sizeof(k_bin));\n"
        "        return 5;\n"
        "    }\n"
        "    size_t plen = sizeof(FIR3_CT);\n"
        "    size_t map_len = (plen + 4095u) & ~((size_t)4095u);\n"
        "    if (map_len == 0u) map_len = 4096u;\n"
        "    uint8_t *code = (uint8_t *)mmap(NULL, map_len, PROT_READ | PROT_WRITE,\n"
        "                                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);\n"
        "    if (code == MAP_FAILED) {\n"
        "        _fx_memzero(k_bin, sizeof(k_bin));\n"
        "        return 1;\n"
        "    }\n"
        "    int dec_rc = _fx_aead_open(k_bin, FIR3_NONCE, FIR3_BIN_ID, 32u,\n"
        "                               FIR3_CT, plen, FIR3_TAG, code);\n"
        "    _fx_memzero(k_bin, sizeof(k_bin));\n"
        "    if (dec_rc != 0) {\n"
        "        _fx_memzero(code, plen);\n"
        "        munmap(code, map_len);\n"
        "        return %d;\n"
        "    }\n"
        "    if (mprotect(code, map_len, PROT_READ | PROT_EXEC) != 0) {\n"
        "        _fx_memzero(code, plen);\n"
        "        munmap(code, map_len);\n"
        "        return 1;\n"
        "    }\n"
        "    uint64_t ret_rax = 0, ret_rdx = 0;\n"
        "    uint64_t dummy_ctx[8] = {0};\n"
        "    __asm__ volatile(\n"
        "        \"mov %%[ctx], %%%%r12\\n\\t\"\n"
        "        \"call *%%[fn]\\n\\t\"\n"
        "        : \"=a\"(ret_rax), \"=d\"(ret_rdx)\n"
        "        : [fn] \"r\"(code), [ctx] \"r\"(dummy_ctx)\n"
        "        : \"rcx\", \"rsi\", \"rdi\", \"r8\", \"r9\", \"r10\", \"r11\", \"r12\", \"memory\", \"cc\"\n"
        "    );\n"
        "    if (mprotect(code, map_len, PROT_READ | PROT_WRITE) == 0) {\n"
        "        _fx_memzero(code, plen);\n"
        "    }\n"
        "    _fx_memzero(dummy_ctx, sizeof(dummy_ctx));\n"
        "    munmap(code, map_len);\n"
        "    if (ret_rdx != 0) return 6;\n",
        lease_mode ? 4 : 5
    );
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
    int print_result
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
        "static void __attribute__((constructor)) fir_harden_nodump(void) {\n"
        "    struct rlimit rl = { 0, 0 };\n"
        "    (void)setrlimit(RLIMIT_CORE, &rl);\n"
        "#ifdef __linux__\n"
        "#ifdef PR_SET_DUMPABLE\n"
        "    (void)prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);\n"
        "#endif\n"
        "#endif\n"
        "}\n\n"
    );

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
        "    static const uint8_t v3_lbl[16] = {\n"
        "        'J','U','D','E','C','C','A','-','F','I','R','L','-','V','3',0\n"
        "    };\n"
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
        "    uint8_t *code = (uint8_t *)mmap(NULL, map_len, PROT_READ | PROT_WRITE,\n"
        "                                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);\n"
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
        "    uint8_t *code = NULL;\n"
        "    size_t plen = 0u, map_len = 0u;\n"
        "    if (!fir4_stream_payload(&code, &plen, &map_len)) {\n"
        "        return 5;\n"
        "    }\n"
        "    if (mprotect(code, map_len, PROT_READ | PROT_EXEC) != 0) {\n"
        "        _fx_memzero(code, plen);\n"
        "        munmap(code, map_len);\n"
        "        return 1;\n"
        "    }\n"
        "    uint64_t ret_rax = 0, ret_rdx = 0;\n"
        "    uint64_t dummy_ctx[8] = {0};\n"
        "    __asm__ volatile(\n"
        "        \"mov %%[ctx], %%%%r12\\n\\t\"\n"
        "        \"call *%%[fn]\\n\\t\"\n"
        "        : \"=a\"(ret_rax), \"=d\"(ret_rdx)\n"
        "        : [fn] \"r\"(code), [ctx] \"r\"(dummy_ctx)\n"
        "        : \"rcx\", \"rsi\", \"rdi\", \"r8\", \"r9\", \"r10\", \"r11\", \"r12\", \"memory\", \"cc\"\n"
        "    );\n"
        "    if (mprotect(code, map_len, PROT_READ | PROT_WRITE) == 0) {\n"
        "        _fx_memzero(code, plen);\n"
        "    }\n"
        "    _fx_memzero(dummy_ctx, sizeof(dummy_ctx));\n"
        "    munmap(code, map_len);\n"
        "    if (ret_rdx != 0) return 6;\n",
        lease_host,
        (unsigned)lease_port
    );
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

/* Compile input .jud/.jds/.jjs to x86-64 native code via pure JUDECCA compiler,
 * also returning bin_id = SHA-256(raw_in_bytes || 16B urandom). */
static int firl_compile_native_payload(
    const char *in_path,
    uint8_t **plain_out,
    size_t *plain_len_out,
    uint8_t bin_id_out[32]
) {
    *plain_out = NULL;
    *plain_len_out = 0u;

    size_t src_len = 0;
    uint8_t *src = read_entire_file(in_path, &src_len);
    if (!src) return -1;

    firl_compute_bin_id(src, src_len, bin_id_out);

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

/* =========================================================================
 * cmd_build_fir: K1 + K2 Unified FIR Builder
 * ========================================================================= */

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
                if (brc == 0 && generated_enclave_sign_key) {
                    char esk_hex[65];
                    if (fir_2fa_hex_encode(enclave_sign_key, sizeof(enclave_sign_key),
                                           esk_hex, sizeof(esk_hex)) == 0) {
                        if (key_out_path && key_out_path[0]) {
                            if (firl_write_secret_file(key_out_path, "FIRL_ENCLAVE_KEY_HEX", esk_hex) != 0) {
                                fir_2fa_memzero(esk_hex, sizeof(esk_hex));
                                fir_2fa_memzero(enclave_sign_key, sizeof(enclave_sign_key));
                                exit_rc = 1;
                                goto cleanup;
                            }
                        } else {
                            fprintf(stderr, "FIRL_ENCLAVE_KEY_HEX=%s\n", esk_hex);
                            fprintf(stderr, "(hint: pass --key-out <file> to keep secrets out of CI logs)\n");
                            fflush(stderr);
                        }
                    }
                    fir_2fa_memzero(esk_hex, sizeof(esk_hex));
                }
                fir_2fa_memzero(enclave_sign_key, sizeof(enclave_sign_key));
                if (brc != 0) {
                    exit_rc = 1;
                    goto cleanup;
                }
                exit_rc = fir_emit_wasm_web_enclave(web_out_dir, out_path, bin_id, web_rpc_url);
                if (exit_rc == 0) {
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

    /* K5: Non-Linux targets fail closed unless --allow-experimental-stub is passed. */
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

    int mode_count = (external_key ? 1 : 0) + (lease_spec ? 1 : 0) + (fir_enclave_mode ? 1 : 0);
    if (mode_count > 1) {
        fprintf(stderr, "error: --external-key, --fir-lease, and --fir-enclave are mutually exclusive\n");
        exit_rc = 2;
        goto cleanup;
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
            if (brc == 0 && generated_enclave_sign_key) {
                char esk_hex[65];
                if (fir_2fa_hex_encode(enclave_sign_key, sizeof(enclave_sign_key),
                                       esk_hex, sizeof(esk_hex)) == 0) {
                    if (key_out_path && key_out_path[0]) {
                        if (firl_write_secret_file(key_out_path, "FIRL_ENCLAVE_KEY_HEX", esk_hex) != 0) {
                            fir_2fa_memzero(esk_hex, sizeof(esk_hex));
                            fir_2fa_memzero(enclave_sign_key, sizeof(enclave_sign_key));
                            firl_wipe_and_unlink(tmp_client_c);
                            rmdir(tmp_dir);
                            exit_rc = 1;
                            goto cleanup;
                        }
                    } else {
                        fprintf(stderr, "FIRL_ENCLAVE_KEY_HEX=%s\n", esk_hex);
                        fprintf(stderr, "(hint: pass --key-out <file> to keep secrets out of CI logs)\n");
                        fflush(stderr);
                    }
                }
                fir_2fa_memzero(esk_hex, sizeof(esk_hex));
            }
            fir_2fa_memzero(enclave_sign_key, sizeof(enclave_sign_key));
            if (brc != 0) {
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
            exit_rc = (rc == 0) ? 0 : 1;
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

        if (firl_compile_native_payload(in_path, &plain_code, &plain_len, bin_id) != 0) {
            exit_rc = 1;
            goto cleanup;
        }

        char bundle_path_buf[4096];
        bundle_path_buf[0] = '\0';
        const char *bundle_path = NULL;

        if (lease_mode) {
            firl_derive_bin_key(key32, bin_id, k_bin);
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
                    exit_rc = 1;
                    goto cleanup;
                }
                bundle_path = bundle_path_buf;
            }

            if (fir_stream_write_bundle(bundle_path, "FBN4", bin_id, k_bin, enclave_sign_key,
                                        plain_code, plain_len) != 0) {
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
            {
                char ext_hex[65];
                if (fir_2fa_hex_encode(k_bin, sizeof(k_bin), ext_hex, sizeof(ext_hex)) != 0) {
                    fir_2fa_memzero(ext_hex, sizeof(ext_hex));
                    exit_rc = 1;
                    goto cleanup;
                }
                if (key_out_path && key_out_path[0]) {
                    if (firl_write_secret_file(key_out_path, "FIR_EXEC_KEY", ext_hex) != 0) {
                        fir_2fa_memzero(ext_hex, sizeof(ext_hex));
                        exit_rc = 1;
                        goto cleanup;
                    }
                } else {
                    fprintf(stderr, "FIR_EXEC_KEY=%s\n", ext_hex);
                    fprintf(stderr, "(hint: pass --key-out <file> to keep secrets out of CI logs)\n");
                    fflush(stderr);
                }
                fir_2fa_memzero(ext_hex, sizeof(ext_hex));
            }
            fir_2fa_memzero(k_bin, sizeof(k_bin));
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
                print_result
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
                print_result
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

    if (firl_compile_native_payload(in_path, &plain_code, &plain_len, bin_id) != 0) {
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
