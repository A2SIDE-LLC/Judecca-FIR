/*
 * JUDECCA FIR - Zero-Dependency C99 Challenge-Response FIRL Web Lease & Enclave Server
 *
 * Serves per-bin_id AEAD-V3 decryption keys for --fir-shield WebAssembly
 * modules and deterministic sandboxed Web Enclave RPC execution with:
 *   - Default loopback bind (127.0.0.1) with explicit --bind <ipv4> override
 *   - Fail-closed key loading (--key-hex 32/64-hex, FIRL_KEY_HEX, --key-file)
 *   - Fail-closed /dev/urandom CSPRNG (no weak time/pid fallback)
 *   - Strict CORS Origin enforcement (wildcard rejected without --allow-wildcard-origin)
 *   - Trusted local reverse-proxy client IP extraction (IPv4 & IPv6) + FIRL_PROXY_SECRET
 *   - Single-use random 64-bit challenge nonces with short TTL (replay rejected)
 *   - V3 HMAC-SHA256 proof binding nonce, bin_id[32], and Origin
 *   - Per-client sliding 10-second window rate limiting (429 Too Many Requests)
 *   - Clean OPTIONS CORS preflight for the allowed Origin only
 *
 * Endpoints:
 *   GET  /challenge  -> 200 {"nonce":"0x...","ttl":5,"exp":...}
 *   POST /lease      -> 200 {"key_hex":"<64-hex>","bin_id":"<64-hex>"}
 *   POST /rpc        -> 200 {"ok":true,"result":"<u64>","result_hex":"0x..."}
 *   GET  /health     -> 200 {"status":"ok","service":"firl-web-serve"}
 *   OPTIONS *        -> 204 (allowed Origin only; 403 otherwise)
 */

#ifndef JUDECCA_SELFHOST_FIRL_WEB_C
#define JUDECCA_SELFHOST_FIRL_WEB_C

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#ifndef FIR_2FA_C_INCLUDED
#include "fir_2fa.c"
#endif

#ifndef FIR_X25519_C_INCLUDED
#include "fir_x25519.c"
#endif

#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif

#define FIRL_WEB_MAX_CHALLENGES   1024
#define FIRL_WEB_MAX_IPS          256
#define FIRL_WEB_RATE_WINDOW      10
#define FIRL_WEB_HDR_DEADLINE_MS  1500LL
#define FIRL_WEB_BODY_DEADLINE_MS 3000LL
#define FIRL_WEB_MAX_ALLOW_FNS    64

#ifndef JUDECCA_FIR_CT_EQ_DEFINED
#define JUDECCA_FIR_CT_EQ_DEFINED
#endif

static void firl_web_sha256_bytes(const uint8_t *data, size_t len, uint8_t out[32]) {
    fir_2fa_sha256_ctx ctx;
    fir_2fa_sha256_init(&ctx);
    if (len > 0) {
        fir_2fa_sha256_update(&ctx, data, len);
    }
    fir_2fa_sha256_final(&ctx, out);
    fir_2fa_memzero(&ctx, sizeof(ctx));
}

static uint64_t firl_web_fnv1a64(const char *s) {
    uint64_t h = 0xcbf29ce484222325ULL;
    if (!s) return h;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        h ^= (uint64_t)(*p);
        h *= 0x100000001b3ULL;
    }
    return h;
}

typedef struct {
    uint64_t nonce;
    uint64_t client_key;
    time_t expires_at;
    int used;
    int active;
} FirlWebChallenge;

typedef struct {
    time_t sec;
    int count;
} FirlWebHitBin;

typedef struct {
    uint64_t client_key;
    int in_use;
    FirlWebHitBin bins[FIRL_WEB_RATE_WINDOW + 2];
    int bin_count;
    int hit_count;
} FirlWebRateBucket;

#define FIRL_WEB_RPC_MAX_DIST        32
#define FIRL_WEB_RPC_ENUM_THRESH     15
#define FIRL_WEB_PROBE_WIN_SEC       60
#define FIRL_WEB_PROBE_MAX_TRACK     512
#define FIRL_WEB_PROBE_DEFAULT_LIMIT 32
#define FIRL_WEB_PROBE_LOCK_BASE_S   60
#define FIRL_WEB_PROBE_LOCK_MAX_S    600

typedef struct {
    uint64_t h;
    time_t sec;
} FirlWebRpcDistEntry;

typedef struct {
    uint8_t key[32];
    int in_use;
    FirlWebHitBin bins[FIRL_WEB_RATE_WINDOW + 2];
    int bin_count;
    int hit_count;
    FirlWebRpcDistEntry dist[FIRL_WEB_RPC_MAX_DIST];
    int dist_count;
    FirlWebRpcDistEntry probe_dist[FIRL_WEB_PROBE_MAX_TRACK];
    int probe_count;
    long probe_extra_unseen;
    time_t lockout_until_sec;
    time_t last_lockout_sec;
    int lockout_strikes;
    time_t last_warn_sec;
} FirlWebRpcBucket;

typedef struct {
    FirlWebChallenge challenges[FIRL_WEB_MAX_CHALLENGES];
    int chal_head;
    FirlWebRateBucket buckets[FIRL_WEB_MAX_IPS];
    int bucket_next_evict;
    FirlWebRpcBucket rpc_ip_buckets[FIRL_WEB_MAX_IPS];
    int rpc_ip_evict;
    FirlWebRpcBucket rpc_acct_buckets[FIRL_WEB_MAX_IPS];
    int rpc_acct_evict;
    uint8_t master_key[32];
    FirEnclaveStore enclaves;
    FirStreamStore wasm_store;
    int allow_static_key_lease;
    uint64_t secret_salt;
    uint8_t proof_secret[32];
    char allowed_origin[512];
    char trust_proxy_header[128];
    int trust_proxy;
    uint8_t proxy_secret_hash[32];
    char proxy_secret[256];
    size_t proxy_secret_len;
    int has_proxy_secret;
    int ttl_sec;
    int rate_limit;
    int rpc_rate_limit;
    int enclave_probe_limit;
    uint32_t allow_fns[FIRL_WEB_MAX_ALLOW_FNS];
    size_t allow_fn_count;
} FirlWebState;

static int firl_web_parse_u32(const char *s, uint32_t *out) {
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

static int firl_web_fn_allowed(const FirlWebState *st, uint32_t fn_id) {
    if (!st || st->allow_fn_count == 0u) return 1;
    for (size_t i = 0; i < st->allow_fn_count; i++) {
        if (st->allow_fns[i] == fn_id) return 1;
    }
    return 0;
}

static volatile sig_atomic_t g_firl_web_stop = 0;

static void firl_web_on_signal(int sig) {
    (void)sig;
    g_firl_web_stop = 1;
}

static int firl_web_hex_nibble(char ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return 10 + (ch - 'a');
    if (ch >= 'A' && ch <= 'F') return 10 + (ch - 'A');
    return -1;
}

static int firl_web_parse_hex32_strict(const char *hex, uint8_t out[32]) {
    if (!hex || !out) return -1;
    if (strlen(hex) != 64u) return -1;
    for (size_t i = 0; i < 32u; i++) {
        int hi = firl_web_hex_nibble(hex[i * 2u]);
        int lo = firl_web_hex_nibble(hex[i * 2u + 1u]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

/* Derive 32-byte .firsrv v3 enclave verification key from master_key:
 * HMAC-SHA256(master_key, "JUDECCA-ENCLAVE-SIGN-V3\0" (24B)). */
static void firl_web_derive_enclave_sign_key(const uint8_t master_key[32], uint8_t out[32]) {
    static const uint8_t label[24] = {
        'J','U','D','E','C','C','A','-','E','N','C','L','A','V','E','-','S','I','G','N','-','V','3',0
    };
    fir_2fa_hmac_sha256(master_key, 32u, label, sizeof(label), out);
}

static int firl_web_rand_bytes(uint8_t *dst, size_t len) {
    if (!dst || len == 0) return -1;
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return -1;
    size_t got = 0;
    while (got < len) {
        ssize_t r = read(fd, dst + got, len - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (r == 0) break;
        got += (size_t)r;
    }
    close(fd);
    return (got == len) ? 0 : -1;
}

/*
 * Strict fail-closed 64-hex (32B direct) or 32-hex (16B -> SHA-256("JUDECCA-WASM-KEY16\0" || key16))
 * master key parser. Matches wasm_parse_master_key_256 in fir_wasm_emit.c identically.
 * Returns 0 on success, -1 on missing or invalid key.
 */
static int firl_web_parse_master_key_256(const char *key_hex, uint8_t out_key[32]) {
    if (!key_hex || !out_key) return -1;
    const char *p = key_hex;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) p += 2;

    size_t hex_len = 0;
    while (p[hex_len] && p[hex_len] != ' ' && p[hex_len] != '\t' &&
           p[hex_len] != '\r' && p[hex_len] != '\n') {
        if (firl_web_hex_nibble(p[hex_len]) < 0) return -1;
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
        int hi = firl_web_hex_nibble(p[i * 2u]);
        int lo = firl_web_hex_nibble(p[i * 2u + 1u]);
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
        firl_web_sha256_bytes(kbuf, sizeof(kbuf), out_key);
        fir_2fa_memzero(kbuf, sizeof(kbuf));
    }
    fir_2fa_memzero(raw, sizeof(raw));
    return 0;
}

static int firl_web_read_key_file(const char *path, char *out_buf, size_t out_cap) {
    if (!path || path[0] == '\0' || !out_buf || out_cap < 68u) return -1;
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) {
        fprintf(stderr, "firl-web-serve: failed to open --key-file '%s': %s\n",
                path, strerror(errno));
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        fprintf(stderr, "firl-web-serve: --key-file '%s' must be a regular file\n", path);
        close(fd);
        return -1;
    }
    if ((st.st_mode & 0077) != 0) {
        fprintf(stderr, "firl-web-serve: warning: --key-file '%s' has mode %04o (0600 recommended)\n",
                path, (unsigned)(st.st_mode & 0777));
    }
    size_t got = 0;
    while (got + 1u < out_cap) {
        ssize_t r = read(fd, out_buf + got, out_cap - 1u - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            fprintf(stderr, "firl-web-serve: failed reading --key-file '%s': %s\n",
                    path, strerror(errno));
            fir_2fa_memzero(out_buf, out_cap);
            close(fd);
            return -1;
        }
        if (r == 0) break;
        got += (size_t)r;
    }
    char extra = 0;
    ssize_t rem = read(fd, &extra, 1);
    close(fd);
    if (rem > 0) {
        fprintf(stderr, "firl-web-serve: --key-file '%s' is too large\n", path);
        fir_2fa_memzero(out_buf, out_cap);
        return -1;
    }
    out_buf[got] = '\0';
    return 0;
}

static uint64_t firl_web_rand64(void) {
    uint64_t v = 0;
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "firl-web-serve: fatal: open(/dev/urandom) failed: %s\n", strerror(errno));
        exit(1);
    }
    uint8_t *dst = (uint8_t *)&v;
    size_t got = 0;
    while (got < sizeof(v)) {
        ssize_t r = read(fd, dst + got, sizeof(v) - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (r == 0) break;
        got += (size_t)r;
    }
    close(fd);
    if (got != sizeof(v)) {
        fprintf(stderr, "firl-web-serve: fatal: short read from /dev/urandom\n");
        exit(1);
    }
    return v ? v : 0x4649524c57454231ULL;
}

static int firl_web_strncasecmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned char ca = (unsigned char)a[i];
        unsigned char cb = (unsigned char)b[i];
        if (tolower(ca) != tolower(cb)) return tolower(ca) - tolower(cb);
        if (ca == '\0') return 0;
    }
    return 0;
}

static int firl_web_find_header(const char *req, size_t hdr_len, const char *name,
                                char *out, size_t out_cap) {
    size_t nlen = strlen(name);
    const char *p = req;
    const char *end = req + hdr_len;
    while (p < end) {
        const char *nl = (const char *)memchr(p, '\n', (size_t)(end - p));
        const char *line_end = nl ? nl : end;
        size_t llen = (size_t)(line_end - p);
        while (llen > 0 && (p[llen - 1] == '\r' || p[llen - 1] == ' ' || p[llen - 1] == '\t')) {
            llen--;
        }
        if (llen > nlen + 1 && firl_web_strncasecmp(p, name, nlen) == 0 && p[nlen] == ':') {
            const char *val = p + nlen + 1;
            const char *vend = p + llen;
            while (val < vend && (*val == ' ' || *val == '\t')) val++;
            size_t vlen = (size_t)(vend - val);
            if (vlen >= out_cap) vlen = out_cap - 1;
            memcpy(out, val, vlen);
            out[vlen] = '\0';
            return 1;
        }
        if (!nl) break;
        p = nl + 1;
    }
    if (out_cap > 0) out[0] = '\0';
    return 0;
}

static int firl_web_count_header(const char *req, size_t hdr_len, const char *name) {
    size_t nlen = strlen(name);
    const char *p = req;
    const char *end = req + hdr_len;
    int count = 0;
    while (p < end) {
        const char *nl = (const char *)memchr(p, '\n', (size_t)(end - p));
        const char *line_end = nl ? nl : end;
        size_t llen = (size_t)(line_end - p);
        while (llen > 0 && (p[llen - 1] == '\r' || p[llen - 1] == ' ' || p[llen - 1] == '\t')) {
            llen--;
        }
        if (llen > nlen && firl_web_strncasecmp(p, name, nlen) == 0) {
            size_t k = nlen;
            while (k < llen && (p[k] == ' ' || p[k] == '\t')) k++;
            if (k < llen && p[k] == ':') {
                count++;
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
    return count;
}

static int firl_web_header_name_is_valid(const char *hdr_name) {
    if (!hdr_name || hdr_name[0] == '\0') return 0;
    size_t len = strlen(hdr_name);
    if (len >= 128u) return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)hdr_name[i];
        if (!(isalnum(c) || c == '-' || c == '_')) return 0;
    }
    return 1;
}

/*
 * Validates serialized HTTP Origin syntax:
 *   http://<host>[:<port>] or https://<host>[:<port>]
 * Rejects NULL, empty, wildcard '*', paths/queries/fragments, whitespace, and control chars.
 */
static int firl_web_origin_is_valid_syntax(const char *origin_hdr) {
    if (!origin_hdr || origin_hdr[0] == '\0') return 0;
    size_t len = strlen(origin_hdr);
    if (len >= 512u) return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)origin_hdr[i];
        if (c < 0x21u || c >= 0x7Fu) return 0;
    }
    const char *host = NULL;
    if (strncmp(origin_hdr, "https://", 8) == 0) {
        host = origin_hdr + 8;
    } else if (strncmp(origin_hdr, "http://", 7) == 0) {
        host = origin_hdr + 7;
    } else {
        return 0;
    }
    if (host[0] == '\0' || host[0] == ':') return 0;
    for (const char *p = host; *p; p++) {
        if (*p == '/' || *p == '?' || *p == '#' || *p == '\\' || *p == '@') {
            return 0;
        }
    }
    const char *port_sep = NULL;
    if (host[0] == '[') {
        const char *rb = strchr(host, ']');
        if (!rb || rb == host + 1) return 0;
        if (rb[1] == ':') {
            port_sep = rb + 1;
        } else if (rb[1] != '\0') {
            return 0;
        }
    } else {
        port_sep = strchr(host, ':');
    }
    if (port_sep) {
        const char *digits = port_sep + 1;
        if (*digits == '\0') return 0;
        long port_v = 0;
        for (const char *d = digits; *d; d++) {
            if (*d < '0' || *d > '9') return 0;
            port_v = port_v * 10L + (*d - '0');
            if (port_v > 65535L) return 0;
        }
        if (port_v <= 0L) return 0;
    }
    return 1;
}

static int firl_web_origin_allowed(const FirlWebState *st, const char *origin_hdr) {
    if (strcmp(st->allowed_origin, "*") == 0) return 1;
    if (!origin_hdr || origin_hdr[0] == '\0') return 0;
    size_t alen = strlen(st->allowed_origin);
    size_t olen = strlen(origin_hdr);
    if (olen != alen) return 0;
    return fir_2fa_ct_eq((const uint8_t *)origin_hdr, (const uint8_t *)st->allowed_origin, alen);
}

/*
 * Canonicalizes an IPv4 or IPv6 address string (optionally comma-separated list
 * from proxy headers, taking the left-most client token; optionally bracketed IPv6)
 * into canon_out and returns 1 on valid IPv4/IPv6, 0 otherwise.
 */
static int firl_web_canonicalize_ip(const char *raw_hdr, char *canon_out, size_t canon_cap) {
    if (!raw_hdr || !canon_out || canon_cap < INET6_ADDRSTRLEN) return 0;
    const char *p = raw_hdr;
    while (*p == ' ' || *p == '\t') p++;
    const char *comma = strchr(p, ',');
    const char *end = comma ? comma : (p + strlen(p));
    while (end > p && (end[-1] == ' ' || end[-1] == '\t')) end--;
    if (end <= p) return 0;

    char tok[128];
    size_t tlen = (size_t)(end - p);
    if (tlen >= sizeof(tok)) return 0;
    memcpy(tok, p, tlen);
    tok[tlen] = '\0';

    if (tok[0] == '[') {
        char *rb = strchr(tok, ']');
        if (!rb) return 0;
        size_t inner = (size_t)(rb - (tok + 1));
        memmove(tok, tok + 1, inner);
        tok[inner] = '\0';
    }

    struct in_addr v4;
    if (inet_pton(AF_INET, tok, &v4) == 1) {
        return inet_ntop(AF_INET, &v4, canon_out, (socklen_t)canon_cap) != NULL ? 1 : 0;
    }
    struct in6_addr v6;
    if (inet_pton(AF_INET6, tok, &v6) == 1) {
        return inet_ntop(AF_INET6, &v6, canon_out, (socklen_t)canon_cap) != NULL ? 1 : 0;
    }
    return 0;
}

static uint64_t firl_web_client_key_from_ip(const FirlWebState *st, const char *ip_str) {
    return firl_web_fnv1a64(ip_str) ^ st->secret_salt;
}

static int firl_web_verify_proxy_secret(const FirlWebState *st, const char *got) {
    if (!got) return 0;
    size_t got_len = strlen(got);
    uint8_t got_hash[32];
    firl_web_sha256_bytes((const uint8_t *)got, got_len, got_hash);
    int hash_ok = fir_2fa_ct_eq(got_hash, st->proxy_secret_hash, 32u);
    fir_2fa_memzero(got_hash, sizeof(got_hash));

    uint8_t got_pad[sizeof(st->proxy_secret)];
    memset(got_pad, 0, sizeof(got_pad));
    size_t copy_len = got_len < sizeof(got_pad) ? got_len : sizeof(got_pad);
    memcpy(got_pad, got, copy_len);
    int pad_ok = fir_2fa_ct_eq(got_pad, (const uint8_t *)st->proxy_secret, sizeof(got_pad));
    fir_2fa_memzero(got_pad, sizeof(got_pad));

    return (hash_ok && pad_ok && got_len == st->proxy_secret_len) ? 1 : 0;
}

static int firl_web_check_rate_limit(FirlWebState *st, uint64_t client_key, time_t now) {
    if (st->rate_limit <= 0) return 0;

    FirlWebRateBucket *b = NULL;
    for (int i = 0; i < FIRL_WEB_MAX_IPS; i++) {
        FirlWebRateBucket *cur = &st->buckets[i];
        if (!cur->in_use) continue;
        int kept = 0;
        int total_hits = 0;
        for (int j = 0; j < cur->bin_count; j++) {
            if (now >= cur->bins[j].sec &&
                (now - cur->bins[j].sec) < FIRL_WEB_RATE_WINDOW &&
                cur->bins[j].count > 0) {
                cur->bins[kept++] = cur->bins[j];
                total_hits += cur->bins[j].count;
            }
        }
        cur->bin_count = kept;
        cur->hit_count = total_hits;
        if (kept == 0) {
            cur->in_use = 0;
            continue;
        }
        if (cur->client_key == client_key) {
            b = cur;
        }
    }

    if (!b) {
        for (int i = 0; i < FIRL_WEB_MAX_IPS; i++) {
            if (!st->buckets[i].in_use) {
                b = &st->buckets[i];
                break;
            }
        }
        if (!b) {
            b = &st->buckets[st->bucket_next_evict % FIRL_WEB_MAX_IPS];
            st->bucket_next_evict = (st->bucket_next_evict + 1) % FIRL_WEB_MAX_IPS;
        }
        memset(b, 0, sizeof(*b));
        b->client_key = client_key;
        b->in_use = 1;
    }

    if (b->hit_count >= st->rate_limit) {
        return 0;
    }

    for (int j = 0; j < b->bin_count; j++) {
        if (b->bins[j].sec == now) {
            b->bins[j].count++;
            b->hit_count++;
            return 1;
        }
    }
    if (b->bin_count < FIRL_WEB_RATE_WINDOW + 2) {
        b->bins[b->bin_count].sec = now;
        b->bins[b->bin_count].count = 1;
        b->bin_count++;
        b->hit_count++;
    }
    return 1;
}

static FirlWebRpcBucket *firl_web_rpc_find_or_alloc(
    FirlWebRpcBucket *slots, int *evict_idx, const uint8_t key[32], time_t now
) {
    FirlWebRpcBucket *b = NULL;
    for (int i = 0; i < FIRL_WEB_MAX_IPS; i++) {
        FirlWebRpcBucket *cur = &slots[i];
        if (!cur->in_use) continue;
        int kept = 0;
        int total_hits = 0;
        for (int j = 0; j < cur->bin_count; j++) {
            if (now >= cur->bins[j].sec &&
                (now - cur->bins[j].sec) < FIRL_WEB_RATE_WINDOW &&
                cur->bins[j].count > 0) {
                cur->bins[kept++] = cur->bins[j];
                total_hits += cur->bins[j].count;
            }
        }
        cur->bin_count = kept;
        cur->hit_count = total_hits;

        int dkept = 0;
        for (int j = 0; j < cur->dist_count; j++) {
            if (now >= cur->dist[j].sec &&
                (now - cur->dist[j].sec) < FIRL_WEB_RATE_WINDOW) {
                cur->dist[dkept++] = cur->dist[j];
            }
        }
        cur->dist_count = dkept;

        int pkept = 0;
        for (int j = 0; j < cur->probe_count; j++) {
            if (now >= cur->probe_dist[j].sec &&
                (now - cur->probe_dist[j].sec) < FIRL_WEB_PROBE_WIN_SEC) {
                cur->probe_dist[pkept++] = cur->probe_dist[j];
            }
        }
        if (pkept == 0) cur->probe_extra_unseen = 0;
        cur->probe_count = pkept;

        int lock_active = (now < cur->lockout_until_sec);
        int strikes_recent = (cur->lockout_strikes > 0 && now >= cur->last_lockout_sec &&
                              (now - cur->last_lockout_sec) < 3600);
        if (kept == 0 && dkept == 0 && pkept == 0 && !lock_active && !strikes_recent) {
            cur->in_use = 0;
            continue;
        }
        if (memcmp(cur->key, key, 32u) == 0) {
            b = cur;
        }
    }
    if (!b) {
        for (int i = 0; i < FIRL_WEB_MAX_IPS; i++) {
            if (!slots[i].in_use) {
                b = &slots[i];
                break;
            }
        }
        if (!b) {
            for (int k = 0; k < FIRL_WEB_MAX_IPS; k++) {
                int cand = (*evict_idx + k) % FIRL_WEB_MAX_IPS;
                if (now >= slots[cand].lockout_until_sec) {
                    b = &slots[cand];
                    *evict_idx = (cand + 1) % FIRL_WEB_MAX_IPS;
                    break;
                }
            }
        }
        if (!b) {
            b = &slots[(*evict_idx) % FIRL_WEB_MAX_IPS];
            *evict_idx = (*evict_idx + 1) % FIRL_WEB_MAX_IPS;
        }
        memset(b, 0, sizeof(*b));
        memcpy(b->key, key, 32u);
        b->in_use = 1;
    }
    return b;
}

static void firl_web_rpc_record_hit(FirlWebRpcBucket *b, time_t now) {
    for (int j = 0; j < b->bin_count; j++) {
        if (b->bins[j].sec == now) {
            b->bins[j].count++;
            b->hit_count++;
            return;
        }
    }
    if (b->bin_count < FIRL_WEB_RATE_WINDOW + 2) {
        b->bins[b->bin_count].sec = now;
        b->bins[b->bin_count].count = 1;
        b->bin_count++;
        b->hit_count++;
    }
}

static int firl_web_check_rpc_rate_limit(
    FirlWebState *st, uint64_t client_key, const char *user_id,
    uint32_t fn_id, const uint64_t *args, uint32_t nargs, time_t now,
    long *out_lockout_rem
) {
    if (out_lockout_rem) *out_lockout_rem = 0;
    uint8_t ip_key[32];
    {
        uint8_t ibuf[11] = { 'i', 'p', ':', 0, 0, 0, 0, 0, 0, 0, 0 };
        fir_x25519_store_le64(ibuf + 3u, client_key);
        firl_web_sha256_bytes(ibuf, sizeof(ibuf), ip_key);
    }

    uint8_t acct_key[32];
    {
        const char *uid = (user_id && user_id[0] != '\0') ? user_id : "anonymous";
        size_t ulen = strlen(uid);
        uint8_t abuf[128];
        if (ulen > sizeof(abuf) - 5u) ulen = sizeof(abuf) - 5u;
        memcpy(abuf, "acct:", 5u);
        memcpy(abuf + 5u, uid, ulen);
        firl_web_sha256_bytes(abuf, 5u + ulen, acct_key);
        fir_2fa_memzero(abuf, sizeof(abuf));
    }

    FirlWebRpcBucket *ib = firl_web_rpc_find_or_alloc(st->rpc_ip_buckets, &st->rpc_ip_evict, ip_key, now);
    FirlWebRpcBucket *ab = firl_web_rpc_find_or_alloc(st->rpc_acct_buckets, &st->rpc_acct_evict, acct_key, now);

    uint64_t call_h = 0xCBF29CE484222325ULL;
    {
        uint8_t hdr[5];
        fir_x25519_store_le32(hdr, fn_id);
        hdr[4] = (uint8_t)(nargs & 0xffu);
        for (size_t i = 0; i < 5u; i++) {
            call_h ^= (uint64_t)hdr[i];
            call_h *= 0x100000001B3ULL;
        }
        for (uint32_t a = 0; a < nargs; a++) {
            uint8_t a8[8];
            fir_x25519_store_le64(a8, args[a]);
            for (size_t k = 0; k < 8u; k++) {
                call_h ^= (uint64_t)a8[k];
                call_h *= 0x100000001B3ULL;
            }
        }
    }

    /* Tier 3 Adaptive Brute-Force / Oracle-Scan Lockout (60s sliding unique-arg tracker) */
    if (st->enclave_probe_limit > 0) {
        if (now < ab->lockout_until_sec) {
            if (out_lockout_rem) *out_lockout_rem = (long)(ab->lockout_until_sec - now);
            return -1;
        }
        int pseen = 0;
        for (int j = 0; j < ab->probe_count; j++) {
            if (ab->probe_dist[j].h == call_h) {
                ab->probe_dist[j].sec = now;
                pseen = 1;
                break;
            }
        }
        if (!pseen) {
            long unique_now = (long)ab->probe_count + ab->probe_extra_unseen;
            if (unique_now >= (long)st->enclave_probe_limit) {
                ab->lockout_strikes++;
                int shift = ab->lockout_strikes - 1;
                if (shift > 4) shift = 4;
                time_t dur = (time_t)FIRL_WEB_PROBE_LOCK_BASE_S << shift;
                if (dur > FIRL_WEB_PROBE_LOCK_MAX_S) dur = FIRL_WEB_PROBE_LOCK_MAX_S;
                ab->lockout_until_sec = now + dur;
                ab->last_lockout_sec = now;
                ab->probe_count = 0;
                ab->probe_extra_unseen = 0;
                if (out_lockout_rem) *out_lockout_rem = (long)dur;
                fprintf(stderr,
                        "[firl-web-serve] enclave_probe_lockout: acct_fp=%02x%02x%02x%02x exceeded %d distinct (fn_id,args) probes in %ds (strike %d, lockout %lds)\n",
                        (unsigned)acct_key[0], (unsigned)acct_key[1],
                        (unsigned)acct_key[2], (unsigned)acct_key[3],
                        st->enclave_probe_limit, FIRL_WEB_PROBE_WIN_SEC,
                        ab->lockout_strikes, (long)dur);
                fflush(stderr);
                return -1;
            }
            if (ab->probe_count < FIRL_WEB_PROBE_MAX_TRACK) {
                ab->probe_dist[ab->probe_count].h = call_h;
                ab->probe_dist[ab->probe_count].sec = now;
                ab->probe_count++;
            } else {
                ab->probe_extra_unseen++;
            }
        }
    }

    int seen = 0;
    for (int j = 0; j < ab->dist_count; j++) {
        if (ab->dist[j].h == call_h) {
            ab->dist[j].sec = now;
            seen = 1;
            break;
        }
    }
    if (!seen && ab->dist_count < FIRL_WEB_RPC_MAX_DIST) {
        ab->dist[ab->dist_count].h = call_h;
        ab->dist[ab->dist_count].sec = now;
        ab->dist_count++;
    }

    int anomaly = (ab->dist_count > FIRL_WEB_RPC_ENUM_THRESH);
    if (anomaly && (ab->last_warn_sec == 0 || (now - ab->last_warn_sec) >= FIRL_WEB_RATE_WINDOW)) {
        ab->last_warn_sec = now;
        fprintf(stderr,
                "[firl-web-serve] anomaly: rapid distinct RPC enumeration from acct_fp=%02x%02x%02x%02x (distinct=%d in %ds)\n",
                (unsigned)acct_key[0], (unsigned)acct_key[1],
                (unsigned)acct_key[2], (unsigned)acct_key[3],
                ab->dist_count, FIRL_WEB_RATE_WINDOW);
        fflush(stderr);
    }

    if (st->rpc_rate_limit > 0) {
        int eff_acct_lim = st->rpc_rate_limit;
        if (anomaly) {
            eff_acct_lim = (st->rpc_rate_limit > 1) ? (st->rpc_rate_limit / 2) : 1;
        }
        if (ab->hit_count >= eff_acct_lim || ib->hit_count >= st->rpc_rate_limit) {
            return 0;
        }
    }

    firl_web_rpc_record_hit(ab, now);
    firl_web_rpc_record_hit(ib, now);
    return 1;
}

static uint64_t firl_web_issue_challenge(FirlWebState *st, uint64_t client_key, time_t now, time_t *out_exp) {
    uint64_t nonce = firl_web_rand64();
    time_t exp = now + (time_t)(st->ttl_sec > 0 ? st->ttl_sec : 5);
    FirlWebChallenge *slot = NULL;

    /* Prefer inactive or expired slots first so recent used nonces still report nonce_reused */
    for (int i = 0; i < FIRL_WEB_MAX_CHALLENGES; i++) {
        int idx = (st->chal_head + i) % FIRL_WEB_MAX_CHALLENGES;
        FirlWebChallenge *cand = &st->challenges[idx];
        if (!cand->active || now >= cand->expires_at) {
            slot = cand;
            st->chal_head = (idx + 1) % FIRL_WEB_MAX_CHALLENGES;
            break;
        }
    }
    /* Next recycle any already-consumed (!active || used || expired) slot before live challenges */
    if (!slot) {
        for (int i = 0; i < FIRL_WEB_MAX_CHALLENGES; i++) {
            int idx = (st->chal_head + i) % FIRL_WEB_MAX_CHALLENGES;
            FirlWebChallenge *cand = &st->challenges[idx];
            if (!cand->active || cand->used || now >= cand->expires_at) {
                slot = cand;
                st->chal_head = (idx + 1) % FIRL_WEB_MAX_CHALLENGES;
                break;
            }
        }
    }
    /* Fallback to FIFO overwrite only when all 1024 slots are live and unconsumed */
    if (!slot) {
        slot = &st->challenges[st->chal_head % FIRL_WEB_MAX_CHALLENGES];
        st->chal_head = (st->chal_head + 1) % FIRL_WEB_MAX_CHALLENGES;
    }

    slot->nonce = nonce;
    slot->client_key = client_key;
    slot->expires_at = exp;
    slot->used = 0;
    slot->active = 1;
    if (out_exp) *out_exp = exp;
    return nonce;
}

/* Returns: 0 = ok, -1 = not found, -2 = already used (replay), -3 = expired, -4 = ip mismatch */
static int firl_web_consume_challenge(FirlWebState *st, uint64_t nonce, uint64_t client_key, time_t now) {
    if (nonce == 0) return -1;
    for (int i = 0; i < FIRL_WEB_MAX_CHALLENGES; i++) {
        FirlWebChallenge *slot = &st->challenges[i];
        if (slot->active && fir_2fa_ct_eq((const uint8_t *)&slot->nonce, (const uint8_t *)&nonce, sizeof(nonce))) {
            if (!fir_2fa_ct_eq((const uint8_t *)&slot->client_key, (const uint8_t *)&client_key, sizeof(client_key))) {
                return -4;
            }
            if (slot->used) return -2;
            if (now >= slot->expires_at) {
                slot->used = 1;
                return -3;
            }
            slot->used = 1;
            return 0;
        }
    }
    return -1;
}

static const char *firl_web_json_skip_ws(const char *p) {
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    return p;
}

/* Parses a JSON string starting at opening '"'; writes unescaped ASCII key if out != NULL */
static const char *firl_web_json_scan_string(const char *p, char *out, size_t out_cap) {
    if (*p != '"') return NULL;
    p++;
    size_t w = 0;
    while (*p) {
        unsigned char c = (unsigned char)*p;
        if (c < 0x20u) return NULL;
        if (c == '"') {
            if (out && out_cap > 0) out[w] = '\0';
            return p + 1;
        }
        if (c == '\\') {
            p++;
            char esc = *p;
            if (!esc) return NULL;
            char decoded = esc;
            switch (esc) {
                case '"': case '\\': case '/': decoded = esc; break;
                case 'b': decoded = '\b'; break;
                case 'f': decoded = '\f'; break;
                case 'n': decoded = '\n'; break;
                case 'r': decoded = '\r'; break;
                case 't': decoded = '\t'; break;
                case 'u':
                    for (int k = 1; k <= 4; k++) {
                        if (firl_web_hex_nibble(p[k]) < 0) return NULL;
                    }
                    p += 4;
                    decoded = '?';
                    break;
                default:
                    return NULL;
            }
            if (out && out_cap > 0) {
                if (w + 1u >= out_cap) return NULL;
                out[w++] = decoded;
            }
            p++;
            continue;
        }
        if (out && out_cap > 0) {
            if (w + 1u >= out_cap) return NULL;
            out[w++] = (char)c;
        }
        p++;
    }
    return NULL;
}

static const char *firl_web_json_skip_value(const char *p) {
    p = firl_web_json_skip_ws(p);
    if (!*p) return NULL;
    if (*p == '"') {
        return firl_web_json_scan_string(p, NULL, 0);
    }
    if (*p == '{' || *p == '[') {
        int depth = 1;
        p++;
        while (*p && depth > 0) {
            if (*p == '"') {
                p = firl_web_json_scan_string(p, NULL, 0);
                if (!p) return NULL;
                continue;
            }
            if (*p == '{' || *p == '[') depth++;
            else if (*p == '}' || *p == ']') depth--;
            p++;
        }
        return depth == 0 ? p : NULL;
    }
    const char *start = p;
    while (*p && *p != ',' && *p != '}' && *p != ']' &&
           *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') {
        p++;
    }
    return (p > start) ? p : NULL;
}

/*
 * Quote-aware top-level JSON object key scanner for u64 fields ("nonce" / "proof").
 * Rejects leading '-' / '+' / whitespace before strtoull and rejects duplicate keys.
 */
static int firl_web_parse_json_u64(const char *body, const char *key, uint64_t *out_val) {
    if (!body || !key || !out_val) return 0;
    const char *p = firl_web_json_skip_ws(body);
    if (*p != '{') return 0;
    p = firl_web_json_skip_ws(p + 1);
    if (*p == '}') return 0;

    int found = 0;
    uint64_t parsed_val = 0;

    while (*p) {
        p = firl_web_json_skip_ws(p);
        if (*p != '"') return 0;
        char kbuf[64];
        p = firl_web_json_scan_string(p, kbuf, sizeof(kbuf));
        if (!p) return 0;
        p = firl_web_json_skip_ws(p);
        if (*p != ':') return 0;
        p = firl_web_json_skip_ws(p + 1);
        if (!*p) return 0;

        if (strcmp(kbuf, key) == 0) {
            if (found) return 0; /* duplicate key rejected */
            int quoted = 0;
            const char *vp = p;
            if (*vp == '"') {
                quoted = 1;
                vp++;
            }
            if (!*vp || *vp == '-' || *vp == '+' || isspace((unsigned char)*vp)) {
                return 0;
            }
            errno = 0;
            char *endp = NULL;
            unsigned long long v = strtoull(vp, &endp, 0);
            if (errno == ERANGE || endp == vp) return 0;
            if (quoted) {
                if (*endp != '"') return 0;
                p = endp + 1;
            } else {
                if (*endp != '\0' && *endp != ',' && *endp != '}' &&
                    *endp != ' ' && *endp != '\t' && *endp != '\r' && *endp != '\n') {
                    return 0;
                }
                p = endp;
            }
            parsed_val = (uint64_t)v;
            found = 1;
        } else {
            p = firl_web_json_skip_value(p);
            if (!p) return 0;
        }

        p = firl_web_json_skip_ws(p);
        if (*p == ',') {
            p++;
            continue;
        }
        if (*p == '}') {
            p = firl_web_json_skip_ws(p + 1);
            if (*p != '\0') return 0;
            if (!found) return 0;
            *out_val = parsed_val;
            return 1;
        }
        return 0;
    }
    return 0;
}

/*
 * Quote-aware top-level JSON object key scanner for string fields (e.g. "proof").
 * Returns: 1 if found and copied as a JSON string, 0 if key absent, -1 if malformed/non-string/too-long/duplicate.
 */
static int firl_web_parse_json_str(const char *body, const char *key, char *out, size_t out_cap) {
    if (!body || !key || !out || out_cap == 0) return -1;
    const char *p = firl_web_json_skip_ws(body);
    if (*p != '{') return -1;
    p = firl_web_json_skip_ws(p + 1);
    if (*p == '}') return 0;

    int found = 0;
    while (*p) {
        p = firl_web_json_skip_ws(p);
        if (*p != '"') return -1;
        char kbuf[64];
        p = firl_web_json_scan_string(p, kbuf, sizeof(kbuf));
        if (!p) return -1;
        p = firl_web_json_skip_ws(p);
        if (*p != ':') return -1;
        p = firl_web_json_skip_ws(p + 1);
        if (!*p) return -1;

        if (strcmp(kbuf, key) == 0) {
            if (found) return -1; /* duplicate key rejected */
            if (*p != '"') return -1; /* non-string (e.g. legacy numeric proof) */
            p = firl_web_json_scan_string(p, out, out_cap);
            if (!p) return -1;
            found = 1;
        } else {
            p = firl_web_json_skip_value(p);
            if (!p) return -1;
        }

        p = firl_web_json_skip_ws(p);
        if (*p == ',') {
            p++;
            continue;
        }
        if (*p == '}') {
            p = firl_web_json_skip_ws(p + 1);
            if (*p != '\0') return -1;
            return found ? 1 : 0;
        }
        return -1;
    }
    return -1;
}

/*
 * Quote-aware top-level JSON object key scanner for arrays of uint64_t (e.g. "args": [10, "0x2a"]).
 * Returns: 1 if found and parsed, 0 if key absent in valid JSON object, -1 on malformed/overflow/duplicate.
 */
static int firl_web_parse_json_u64_array(const char *body, const char *key,
                                         uint64_t *out_vals, uint32_t max_vals,
                                         uint32_t *out_count) {
    if (!body || !key || !out_vals || !out_count) return -1;
    *out_count = 0;
    const char *p = firl_web_json_skip_ws(body);
    if (*p != '{') return -1;
    p = firl_web_json_skip_ws(p + 1);
    if (*p == '}') {
        p = firl_web_json_skip_ws(p + 1);
        return (*p == '\0') ? 0 : -1;
    }

    int found = 0;
    uint32_t count = 0;

    while (*p) {
        p = firl_web_json_skip_ws(p);
        if (*p != '"') return -1;
        char kbuf[64];
        p = firl_web_json_scan_string(p, kbuf, sizeof(kbuf));
        if (!p) return -1;
        p = firl_web_json_skip_ws(p);
        if (*p != ':') return -1;
        p = firl_web_json_skip_ws(p + 1);
        if (!*p) return -1;

        if (strcmp(kbuf, key) == 0) {
            if (found) return -1; /* duplicate key rejected */
            if (*p != '[') return -1;
            p = firl_web_json_skip_ws(p + 1);
            if (*p == ']') {
                p++;
                count = 0;
                found = 1;
            } else {
                for (;;) {
                    if (count >= max_vals) return -1;
                    p = firl_web_json_skip_ws(p);
                    int quoted = 0;
                    const char *vp = p;
                    if (*vp == '"') {
                        quoted = 1;
                        vp++;
                    }
                    if (!*vp || *vp == '-' || *vp == '+' || isspace((unsigned char)*vp)) {
                        return -1;
                    }
                    errno = 0;
                    char *endp = NULL;
                    unsigned long long v = strtoull(vp, &endp, quoted ? 0 : 10);
                    if (errno == ERANGE || endp == vp) return -1;
                    if (quoted) {
                        if (*endp != '"') return -1;
                        p = endp + 1;
                    } else {
                        if (*endp != ',' && *endp != ']' &&
                            *endp != ' ' && *endp != '\t' && *endp != '\r' && *endp != '\n') {
                            return -1;
                        }
                        p = endp;
                    }
                    out_vals[count++] = (uint64_t)v;
                    p = firl_web_json_skip_ws(p);
                    if (*p == ',') {
                        p++;
                        continue;
                    }
                    if (*p == ']') {
                        p++;
                        break;
                    }
                    return -1;
                }
                found = 1;
            }
        } else {
            p = firl_web_json_skip_value(p);
            if (!p) return -1;
        }

        p = firl_web_json_skip_ws(p);
        if (*p == ',') {
            p++;
            continue;
        }
        if (*p == '}') {
            p = firl_web_json_skip_ws(p + 1);
            if (*p != '\0') return -1;
            if (found) *out_count = count;
            return found ? 1 : 0;
        }
        return -1;
    }
    return -1;
}

static int firl_web_base64_encode(const uint8_t *src, size_t src_len,
                                  char *dst, size_t dst_cap) {
    static const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if (!dst) return -1;
    if (src_len > 0u && !src) return -1;
    if (src_len > (SIZE_MAX / 4u) * 3u - 4u) return -1;
    size_t out_len = ((src_len + 2u) / 3u) * 4u;
    if (dst_cap < out_len + 1u) return -1;
    size_t j = 0u;
    size_t i = 0u;
    while (i + 3u <= src_len) {
        uint32_t v = ((uint32_t)src[i] << 16) | ((uint32_t)src[i + 1u] << 8) | (uint32_t)src[i + 2u];
        dst[j++] = B64[(v >> 18) & 0x3fu];
        dst[j++] = B64[(v >> 12) & 0x3fu];
        dst[j++] = B64[(v >> 6) & 0x3fu];
        dst[j++] = B64[v & 0x3fu];
        i += 3u;
    }
    size_t rem = src_len - i;
    if (rem == 1u) {
        uint32_t v = (uint32_t)src[i] << 16;
        dst[j++] = B64[(v >> 18) & 0x3fu];
        dst[j++] = B64[(v >> 12) & 0x3fu];
        dst[j++] = '=';
        dst[j++] = '=';
    } else if (rem == 2u) {
        uint32_t v = ((uint32_t)src[i] << 16) | ((uint32_t)src[i + 1u] << 8);
        dst[j++] = B64[(v >> 18) & 0x3fu];
        dst[j++] = B64[(v >> 12) & 0x3fu];
        dst[j++] = B64[(v >> 6) & 0x3fu];
        dst[j++] = '=';
    }
    dst[j] = '\0';
    return 0;
}

static void firl_web_send_all(int fd, const char *data, size_t len) {
#ifdef MSG_NOSIGNAL
    const int flags = MSG_NOSIGNAL;
#else
    const int flags = 0;
#endif
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, data + sent, len - sent, flags);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        sent += (size_t)n;
    }
}

static void firl_web_send_json_len(int fd, int status, const char *reason,
                                   const char *cors_origin, const char *extra_hdr,
                                   const char *json_body, size_t blen) {
    char hdr[1536];
    int n = 0;
    if (cors_origin && cors_origin[0] != '\0') {
        n = snprintf(hdr, sizeof(hdr),
                     "HTTP/1.1 %d %s\r\n"
                     "Content-Type: application/json\r\n"
                     "Access-Control-Allow-Origin: %s\r\n"
                     "Vary: Origin\r\n"
                     "Cache-Control: no-store\r\n"
                     "%s"
                     "Content-Length: %zu\r\n"
                     "Connection: close\r\n"
                     "\r\n",
                     status, reason, cors_origin,
                     extra_hdr ? extra_hdr : "",
                     blen);
    } else {
        n = snprintf(hdr, sizeof(hdr),
                     "HTTP/1.1 %d %s\r\n"
                     "Content-Type: application/json\r\n"
                     "Cache-Control: no-store\r\n"
                     "%s"
                     "Content-Length: %zu\r\n"
                     "Connection: close\r\n"
                     "\r\n",
                     status, reason,
                     extra_hdr ? extra_hdr : "",
                     blen);
    }
    if (n > 0 && (size_t)n < sizeof(hdr)) {
        firl_web_send_all(fd, hdr, (size_t)n);
        if (json_body && blen > 0u) {
            firl_web_send_all(fd, json_body, blen);
        }
    }
    fir_2fa_memzero(hdr, sizeof(hdr));
}

static void firl_web_send_json(int fd, int status, const char *reason,
                               const char *cors_origin, const char *extra_hdr,
                               const char *json_body) {
    size_t blen = json_body ? strlen(json_body) : 0u;
    firl_web_send_json_len(fd, status, reason, cors_origin, extra_hdr, json_body, blen);
}

/*
 * Shared V3 challenge-response authentication for POST /lease and POST /rpc:
 *   - Requires valid "nonce" (u64, 400 if missing/invalid)
 *   - Requires valid "bin_id" (64-hex -> 32B, 400 if missing/invalid)
 *   - Requires valid "proof" (64-hex -> 32B, 403 if missing/invalid)
 *   - Verifies constant-time HMAC-SHA256(proof_secret,
 *       domain_label[domain_len] || nonce_le8 || bin_id[32] || proof_origin)
 *     where POST /lease uses "JUDECCA-WEB-LEASE-V3\0" (21B)
 *       and POST /rpc   uses "JUDECCA-WEB-RPC-V3\0"   (19B).
 *   - Consumes single-use challenge nonce (403 on invalid/reused/expired)
 * Returns 0 on success (writing bin_id[32]), -1 after sending the HTTP error response.
 */
static int firl_web_user_id_valid(const char *u) {
    if (!u) return 0;
    size_t len = strlen(u);
    if (len == 0u || len > 64u) return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)u[i];
        int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '.' || c == '_' ||
                 c == '-' || c == '@' || c == ':';
        if (!ok) return 0;
    }
    return 1;
}

static int firl_web_auth_v3(FirlWebState *st, int cfd, const char *cors_allow,
                            const char *origin_hdr, const char *req_body,
                            uint64_t client_key, time_t now,
                            const char *domain_v3, size_t domain_v3_len,
                            const char *domain_v4, size_t domain_v4_len,
                            uint8_t out_bin_id[32],
                            char *out_user_id, size_t out_user_cap) {
    if (out_user_id && out_user_cap > 0u) out_user_id[0] = '\0';

    uint64_t nonce = 0;
    if (!firl_web_parse_json_u64(req_body, "nonce", &nonce)) {
        firl_web_send_json(cfd, 400, "Bad Request", cors_allow, NULL, "{\"error\":\"missing_nonce\"}");
        return -1;
    }

    char bin_id_hex[80];
    memset(bin_id_hex, 0, sizeof(bin_id_hex));
    int br = firl_web_parse_json_str(req_body, "bin_id", bin_id_hex, sizeof(bin_id_hex));
    if (br == 0) {
        firl_web_send_json(cfd, 400, "Bad Request", cors_allow, NULL, "{\"error\":\"missing_bin_id\"}");
        return -1;
    }
    if (br < 0 || firl_web_parse_hex32_strict(bin_id_hex, out_bin_id) != 0) {
        firl_web_send_json(cfd, 400, "Bad Request", cors_allow, NULL, "{\"error\":\"invalid_bin_id\"}");
        return -1;
    }

    char user_id[80];
    memset(user_id, 0, sizeof(user_id));
    int ur = firl_web_parse_json_str(req_body, "user_id", user_id, sizeof(user_id));
    if (ur < 0) {
        firl_web_send_json(cfd, 400, "Bad Request", cors_allow, NULL, "{\"error\":\"invalid_user_id\"}");
        return -1;
    }
    int has_user = (ur > 0 && user_id[0] != '\0') ? 1 : 0;
    if (has_user && !firl_web_user_id_valid(user_id)) {
        firl_web_send_json(cfd, 400, "Bad Request", cors_allow, NULL, "{\"error\":\"invalid_user_id\"}");
        return -1;
    }

    char proof_hex[80];
    memset(proof_hex, 0, sizeof(proof_hex));
    int pr = firl_web_parse_json_str(req_body, "proof", proof_hex, sizeof(proof_hex));
    if (pr == 0) {
        firl_web_send_json(cfd, 403, "Forbidden", cors_allow, NULL, "{\"error\":\"missing_proof\"}");
        return -1;
    }
    uint8_t req_mac[32];
    if (pr < 0 || firl_web_parse_hex32_strict(proof_hex, req_mac) != 0) {
        fir_2fa_memzero(proof_hex, sizeof(proof_hex));
        firl_web_send_json(cfd, 403, "Forbidden", cors_allow, NULL, "{\"error\":\"invalid_proof\"}");
        return -1;
    }
    fir_2fa_memzero(proof_hex, sizeof(proof_hex));

    const char *proof_origin = (strcmp(st->allowed_origin, "*") == 0)
        ? (origin_hdr[0] ? origin_hdr : "*")
        : st->allowed_origin;
    size_t origin_len = strlen(proof_origin);
    const char *domain_label = has_user ? domain_v4 : domain_v3;
    size_t domain_len = has_user ? domain_v4_len : domain_v3_len;
    size_t ulen = has_user ? strlen(user_id) : 0u;
    size_t msg_len = domain_len + 40u + origin_len + (has_user ? (1u + ulen) : 0u);
    uint8_t msg[768];
    if (!domain_label || domain_len == 0u || domain_len > 64u || msg_len > sizeof(msg)) {
        fir_2fa_memzero(req_mac, sizeof(req_mac));
        firl_web_send_json(cfd, 403, "Forbidden", cors_allow, NULL, "{\"error\":\"invalid_proof\"}");
        return -1;
    }
    memcpy(msg, domain_label, domain_len);
    for (int k = 0; k < 8; k++) {
        msg[domain_len + (size_t)k] = (uint8_t)((nonce >> (k * 8)) & 0xffu);
    }
    memcpy(msg + domain_len + 8u, out_bin_id, 32u);
    memcpy(msg + domain_len + 40u, proof_origin, origin_len);
    if (has_user) {
        msg[domain_len + 40u + origin_len] = 0u;
        memcpy(msg + domain_len + 40u + origin_len + 1u, user_id, ulen);
    }

    uint8_t expected_mac[32];
    fir_2fa_hmac_sha256(st->proof_secret, 32u, msg, msg_len, expected_mac);
    int proof_ok = fir_2fa_ct_eq(expected_mac, req_mac, 32u);
    fir_2fa_memzero(msg, sizeof(msg));
    fir_2fa_memzero(expected_mac, sizeof(expected_mac));
    fir_2fa_memzero(req_mac, sizeof(req_mac));
    if (!proof_ok) {
        firl_web_send_json(cfd, 403, "Forbidden", cors_allow, NULL, "{\"error\":\"invalid_proof\"}");
        return -1;
    }
    if (has_user && out_user_id && out_user_cap > 0u) {
        snprintf(out_user_id, out_user_cap, "%s", user_id);
    }

    int cr = firl_web_consume_challenge(st, nonce, client_key, now);
    if (cr == -1) {
        firl_web_send_json(cfd, 403, "Forbidden", cors_allow, NULL, "{\"error\":\"invalid_nonce\"}");
        return -1;
    }
    if (cr == -2) {
        firl_web_send_json(cfd, 403, "Forbidden", cors_allow, NULL, "{\"error\":\"nonce_reused\"}");
        return -1;
    }
    if (cr == -3) {
        firl_web_send_json(cfd, 403, "Forbidden", cors_allow, NULL, "{\"error\":\"nonce_expired\"}");
        return -1;
    }
    if (cr != 0) {
        firl_web_send_json(cfd, 403, "Forbidden", cors_allow, NULL, "{\"error\":\"invalid_nonce\"}");
        return -1;
    }
    return 0;
}

static void firl_web_handle_client(FirlWebState *st, int cfd, const struct sockaddr_in *cli_addr) {
    char req[8192];
    size_t total = 0;
    char *hdr_end = NULL;
    size_t content_length = 0;
    int cl_parsed = 0;
    int timed_out = 0;
    struct timespec start_ts;
    clock_gettime(CLOCK_MONOTONIC, &start_ts);

    while (total + 1 < sizeof(req)) {
        struct timespec now_ts;
        clock_gettime(CLOCK_MONOTONIC, &now_ts);
        int64_t elapsed_ms = (int64_t)(now_ts.tv_sec - start_ts.tv_sec) * 1000LL
                           + (int64_t)(now_ts.tv_nsec - start_ts.tv_nsec) / 1000000LL;
        int64_t limit_ms = hdr_end ? FIRL_WEB_BODY_DEADLINE_MS : FIRL_WEB_HDR_DEADLINE_MS;
        if (elapsed_ms >= limit_ms) {
            timed_out = 1;
            break;
        }
        int64_t rem_ms = limit_ms - elapsed_ms;
        struct timeval rtv;
        rtv.tv_sec = (time_t)(rem_ms / 1000LL);
        rtv.tv_usec = (suseconds_t)((rem_ms % 1000LL) * 1000LL);
        if (rtv.tv_sec == 0 && rtv.tv_usec < 1000) rtv.tv_usec = 1000;
        (void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &rtv, sizeof(rtv));

        ssize_t n = recv(cfd, req + total, sizeof(req) - 1 - total, 0);
        if (n <= 0) {
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                timed_out = 1;
            }
            break;
        }
        total += (size_t)n;
        req[total] = '\0';

        if (!hdr_end) {
            hdr_end = strstr(req, "\r\n\r\n");
            if (hdr_end) {
                size_t hdr_len = (size_t)(hdr_end - req);
                if (firl_web_count_header(req, hdr_len, "Transfer-Encoding") > 0) {
                    firl_web_send_json(cfd, 400, "Bad Request", NULL, NULL, "{\"error\":\"transfer_encoding_not_supported\"}");
                    return;
                }
                int cl_count = firl_web_count_header(req, hdr_len, "Content-Length");
                if (cl_count > 1) {
                    firl_web_send_json(cfd, 400, "Bad Request", NULL, NULL, "{\"error\":\"duplicate_content_length\"}");
                    return;
                }
                if (cl_count == 1) {
                    char cl_buf[64];
                    if (!firl_web_find_header(req, hdr_len, "Content-Length", cl_buf, sizeof(cl_buf)) ||
                        cl_buf[0] == '\0') {
                        firl_web_send_json(cfd, 400, "Bad Request", NULL, NULL, "{\"error\":\"invalid_content_length\"}");
                        return;
                    }
                    errno = 0;
                    char *endp = NULL;
                    long cl = strtol(cl_buf, &endp, 10);
                    if (endp == cl_buf || *endp != '\0' || cl < 0) {
                        firl_web_send_json(cfd, 400, "Bad Request", NULL, NULL, "{\"error\":\"invalid_content_length\"}");
                        return;
                    }
                    if (errno == ERANGE || cl >= 4096) {
                        firl_web_send_json(cfd, 413, "Payload Too Large", NULL, NULL, "{\"error\":\"payload_too_large\"}");
                        return;
                    }
                    content_length = (size_t)cl;
                }
                cl_parsed = 1;
            }
        }
        if (cl_parsed) {
            size_t body_have = total - (size_t)((hdr_end + 4) - req);
            if (body_have >= content_length) break;
        }
    }

    if (timed_out) {
        firl_web_send_json(cfd, 408, "Request Timeout", NULL, NULL, "{\"error\":\"request_timeout\"}");
        return;
    }

    if (total == 0 || !hdr_end) {
        firl_web_send_json(cfd, 400, "Bad Request", NULL, NULL, "{\"error\":\"bad_request\"}");
        return;
    }

    if (cl_parsed) {
        size_t body_have = total - (size_t)((hdr_end + 4) - req);
        if (body_have < content_length) {
            firl_web_send_json(cfd, 400, "Bad Request", NULL, NULL, "{\"error\":\"incomplete_body\"}");
            return;
        }
    }

    size_t hdr_len = (size_t)(hdr_end - req);
    char *req_body = hdr_end + 4;
    req_body[content_length] = '\0';

    char method[16] = {0};
    char path[256] = {0};
    if (sscanf(req, "%15s %255s", method, path) != 2) {
        firl_web_send_json(cfd, 400, "Bad Request", NULL, NULL, "{\"error\":\"malformed_request\"}");
        return;
    }

    /* Strip query string if present */
    char *q = strchr(path, '?');
    if (q) *q = '\0';

    time_t now = time(NULL);
    uint32_t tcp_peer_ip = ntohl(cli_addr->sin_addr.s_addr);
    char peer_ip_str[INET6_ADDRSTRLEN];
    if (!inet_ntop(AF_INET, &cli_addr->sin_addr, peer_ip_str, sizeof(peer_ip_str))) {
        snprintf(peer_ip_str, sizeof(peer_ip_str), "0.0.0.0");
    }
    uint64_t client_key = firl_web_client_key_from_ip(st, peer_ip_str);

    /* Enforce FIRL_PROXY_SECRET before trusting proxy headers */
    if (st->has_proxy_secret) {
        char got_secret[256];
        int sec_cnt = firl_web_count_header(req, hdr_len, "X-FIRL-Proxy-Secret");
        int has_hdr = (sec_cnt == 1) &&
                      firl_web_find_header(req, hdr_len, "X-FIRL-Proxy-Secret", got_secret, sizeof(got_secret));
        int ok = has_hdr && firl_web_verify_proxy_secret(st, got_secret);
        fir_2fa_memzero(got_secret, sizeof(got_secret));
        if (!ok) {
            (void)firl_web_check_rate_limit(st, client_key, now);
            firl_web_send_json(cfd, 403, "Forbidden", NULL, NULL, "{\"error\":\"invalid_proxy_secret\"}");
            return;
        }
    }

    /* Extract client IP (IPv4 or IPv6) from trusted proxy header ONLY when FIRL_TRUST_PROXY=1 and TCP peer is 127.0.0.1 */
    if (st->trust_proxy && tcp_peer_ip == INADDR_LOOPBACK && st->trust_proxy_header[0] != '\0') {
        int ph_cnt = firl_web_count_header(req, hdr_len, st->trust_proxy_header);
        if (ph_cnt > 1) {
            (void)firl_web_check_rate_limit(st, client_key, now);
            firl_web_send_json(cfd, 400, "Bad Request", NULL, NULL, "{\"error\":\"duplicate_proxy_header\"}");
            return;
        }
        if (ph_cnt == 1) {
            char raw_ip[128];
            char canon_ip[INET6_ADDRSTRLEN];
            if (!firl_web_find_header(req, hdr_len, st->trust_proxy_header, raw_ip, sizeof(raw_ip)) ||
                !firl_web_canonicalize_ip(raw_ip, canon_ip, sizeof(canon_ip))) {
                (void)firl_web_check_rate_limit(st, client_key, now);
                firl_web_send_json(cfd, 400, "Bad Request", NULL, NULL, "{\"error\":\"invalid_client_ip\"}");
                return;
            }
            client_key = firl_web_client_key_from_ip(st, canon_ip);
        }
    }

    char origin_hdr[512];
    firl_web_find_header(req, hdr_len, "Origin", origin_hdr, sizeof(origin_hdr));
    int origin_syntax_ok = (origin_hdr[0] == '\0') || firl_web_origin_is_valid_syntax(origin_hdr);
    const char *cors_allow = (strcmp(st->allowed_origin, "*") == 0)
        ? "*"
        : st->allowed_origin;
    const char *cors_if_allowed = (origin_syntax_ok && firl_web_origin_allowed(st, origin_hdr))
        ? cors_allow
        : NULL;

    /* Enforce per-client sliding 10-second rate limit BEFORE OPTIONS / Origin branches */
    if (!firl_web_check_rate_limit(st, client_key, now)) {
        firl_web_send_json(cfd, 429, "Too Many Requests", cors_if_allowed,
                           "Retry-After: 10\r\n",
                           "{\"error\":\"rate_limited\"}");
        return;
    }

    if (!origin_syntax_ok) {
        firl_web_send_json(cfd, 403, "Forbidden", NULL, NULL, "{\"error\":\"invalid_origin\"}");
        return;
    }

    /* Health endpoint */
    if (strcmp(method, "GET") == 0 && strcmp(path, "/health") == 0) {
        firl_web_send_json(cfd, 200, "OK", cors_if_allowed, NULL,
                           "{\"status\":\"ok\",\"service\":\"firl-web-serve\"}");
        return;
    }

    /* CORS preflight OPTIONS */
    if (strcmp(method, "OPTIONS") == 0) {
        if (!firl_web_origin_allowed(st, origin_hdr)) {
            firl_web_send_json(cfd, 403, "Forbidden", NULL, NULL, "{\"error\":\"origin_forbidden\"}");
            return;
        }
        char resp[1024];
        int n = snprintf(resp, sizeof(resp),
                         "HTTP/1.1 204 No Content\r\n"
                         "Access-Control-Allow-Origin: %s\r\n"
                         "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
                         "Access-Control-Allow-Headers: Content-Type\r\n"
                         "Access-Control-Max-Age: 60\r\n"
                         "Vary: Origin\r\n"
                         "Content-Length: 0\r\n"
                         "Connection: close\r\n"
                         "\r\n",
                         cors_allow);
        if (n > 0 && (size_t)n < sizeof(resp)) firl_web_send_all(cfd, resp, (size_t)n);
        return;
    }

    /* Enforce Origin header on all protected endpoints */
    if (!firl_web_origin_allowed(st, origin_hdr)) {
        firl_web_send_json(cfd, 403, "Forbidden", NULL, NULL, "{\"error\":\"origin_forbidden\"}");
        return;
    }

    if (strcmp(method, "GET") == 0 && strcmp(path, "/challenge") == 0) {
        time_t exp = 0;
        uint64_t nonce = firl_web_issue_challenge(st, client_key, now, &exp);
        char body[256];
        snprintf(body, sizeof(body),
                 "{\"nonce\":\"0x%016llx\",\"ttl\":%d,\"exp\":%lld}",
                 (unsigned long long)nonce, st->ttl_sec, (long long)exp);
        firl_web_send_json(cfd, 200, "OK", cors_allow, NULL, body);
        return;
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/lease") == 0) {
        uint8_t bin_id[32];
        char user_id[80];
        memset(user_id, 0, sizeof(user_id));
        if (firl_web_auth_v3(st, cfd, cors_allow, origin_hdr, req_body, client_key, now,
                             "JUDECCA-WEB-LEASE-V3\0", 21u,
                             "JUDECCA-WEB-LEASE-V4\0", 21u,
                             bin_id, user_id, sizeof(user_id)) != 0) {
            return;
        }

        const FirStreamEntry *entry = fir_stream_find(&st->wasm_store, bin_id);
        if (entry != NULL && entry->payload != NULL && entry->payload_len > 0u) {
            char cpub_hex[80];
            uint8_t client_pub[32];
            memset(cpub_hex, 0, sizeof(cpub_hex));
            memset(client_pub, 0, sizeof(client_pub));
            int cpr = firl_web_parse_json_str(req_body, "client_pub", cpub_hex, sizeof(cpub_hex));
            if (cpr == 0) {
                firl_web_send_json(cfd, 400, "Bad Request", cors_allow, NULL,
                                   "{\"error\":\"missing_client_pub\"}");
                return;
            }
            if (cpr < 0 || firl_web_parse_hex32_strict(cpub_hex, client_pub) != 0 ||
                fir_x25519_is_zero(client_pub)) {
                firl_web_send_json(cfd, 400, "Bad Request", cors_allow, NULL,
                                   "{\"error\":\"invalid_client_pub\"}");
                return;
            }

            size_t plen = entry->payload_len;
            if (plen > (64u << 20)) {
                firl_web_send_json(cfd, 500, "Internal Server Error", cors_allow, NULL,
                                   "{\"error\":\"bundle_too_large\"}");
                return;
            }

            uint8_t *copy = (uint8_t *)malloc(plen);
            if (!copy) {
                firl_web_send_json(cfd, 500, "Internal Server Error", cors_allow, NULL,
                                   "{\"error\":\"oom\"}");
                return;
            }
            memcpy(copy, entry->payload, plen);

            if (entry->meta && entry->meta_len > 0u) {
                FirWasmWmMeta wmeta;
                uint8_t wm_tag[32];
                uint8_t tardos_bits[16];
                memset(&wmeta, 0, sizeof(wmeta));
                memset(wm_tag, 0, sizeof(wm_tag));
                memset(tardos_bits, 0, sizeof(tardos_bits));
                int wm_ok = 0;
                if (fir_wm_decode_wasm_meta(entry->meta, entry->meta_len, &wmeta) == 0 && wmeta.valid) {
                    const char *wm_id = (user_id[0] != '\0') ? user_id : "anonymous";
                    size_t wm_id_len = strlen(wm_id);
                    fir_wm_derive_tag(st->master_key, bin_id, wm_id, wm_id_len, wm_tag);
                    fir_wm_tardos_codeword(st->master_key, bin_id, wm_id, wm_id_len, tardos_bits);
                    if (fir_wm_stamp_wasm_blob_ex(copy, plen, &wmeta, wm_tag, tardos_bits) == 0) {
                        wm_ok = 1;
                    }
                }
                fir_2fa_memzero(tardos_bits, sizeof(tardos_bits));
                fir_2fa_memzero(wm_tag, sizeof(wm_tag));
                fir_2fa_memzero(&wmeta, sizeof(wmeta));
                if (!wm_ok) {
                    fir_2fa_memzero(copy, plen);
                    free(copy);
                    firl_web_send_json(cfd, 500, "Internal Server Error", cors_allow, NULL,
                                       "{\"error\":\"wm_stamp_failed\"}");
                    return;
                }
            }

            uint8_t srv_e_priv[32];
            uint8_t srv_e_pub[32];
            uint8_t shared[32];
            uint8_t session_key[32];
            uint8_t nonce[12];
            uint8_t tag[32];
            memset(srv_e_priv, 0, sizeof(srv_e_priv));
            memset(srv_e_pub, 0, sizeof(srv_e_pub));
            memset(shared, 0, sizeof(shared));
            memset(session_key, 0, sizeof(session_key));
            memset(nonce, 0, sizeof(nonce));
            memset(tag, 0, sizeof(tag));

            if (fir_2fa_urandom(srv_e_priv, sizeof(srv_e_priv)) != 0 ||
                fir_2fa_urandom(nonce, sizeof(nonce)) != 0) {
                fir_2fa_memzero(srv_e_priv, sizeof(srv_e_priv));
                fir_2fa_memzero(nonce, sizeof(nonce));
                fir_2fa_memzero(copy, plen);
                free(copy);
                firl_web_send_json(cfd, 500, "Internal Server Error", cors_allow, NULL,
                                   "{\"error\":\"rng_failed\"}");
                return;
            }
            fir_x25519_public(srv_e_pub, srv_e_priv);
            fir_x25519(shared, srv_e_priv, client_pub);
            fir_2fa_memzero(srv_e_priv, sizeof(srv_e_priv));

            if (fir_x25519_is_zero(shared)) {
                fir_2fa_memzero(shared, sizeof(shared));
                fir_2fa_memzero(nonce, sizeof(nonce));
                fir_2fa_memzero(copy, plen);
                free(copy);
                firl_web_send_json(cfd, 400, "Bad Request", cors_allow, NULL,
                                   "{\"error\":\"invalid_client_pub\"}");
                return;
            }

            {
                static const uint8_t WEB_X25519_DOM[22] = "JUDECCA-WEB-X25519-V5";
                uint8_t kdf_msg[22u + 32u + 32u + 32u + 12u];
                memcpy(kdf_msg + 0u, WEB_X25519_DOM, 22u);
                memcpy(kdf_msg + 22u, client_pub, 32u);
                memcpy(kdf_msg + 54u, srv_e_pub, 32u);
                memcpy(kdf_msg + 86u, bin_id, 32u);
                memcpy(kdf_msg + 118u, nonce, 12u);
                fir_2fa_hmac_sha256(shared, 32u, kdf_msg, sizeof(kdf_msg), session_key);
                fir_2fa_memzero(kdf_msg, sizeof(kdf_msg));
                fir_2fa_memzero(shared, sizeof(shared));
            }

            uint8_t *ct = (uint8_t *)malloc(plen);
            if (!ct) {
                fir_2fa_memzero(session_key, sizeof(session_key));
                fir_2fa_memzero(nonce, sizeof(nonce));
                fir_2fa_memzero(copy, plen);
                free(copy);
                firl_web_send_json(cfd, 500, "Internal Server Error", cors_allow, NULL,
                                   "{\"error\":\"oom\"}");
                return;
            }
            int seal_rc = fir_aead_seal(session_key, nonce, bin_id, 32u,
                                        copy, plen, ct, tag);
            fir_2fa_memzero(session_key, sizeof(session_key));
            fir_2fa_memzero(copy, plen);
            free(copy);
            if (seal_rc != 0) {
                fir_2fa_memzero(ct, plen);
                free(ct);
                fir_2fa_memzero(nonce, sizeof(nonce));
                fir_2fa_memzero(tag, sizeof(tag));
                firl_web_send_json(cfd, 500, "Internal Server Error", cors_allow, NULL,
                                   "{\"error\":\"seal_failed\"}");
                return;
            }

            size_t b64_len = ((plen + 2u) / 3u) * 4u;
            char *ct_b64 = (char *)malloc(b64_len + 1u);
            if (!ct_b64 || firl_web_base64_encode(ct, plen, ct_b64, b64_len + 1u) != 0) {
                if (ct_b64) {
                    fir_2fa_memzero(ct_b64, b64_len + 1u);
                    free(ct_b64);
                }
                fir_2fa_memzero(ct, plen);
                free(ct);
                fir_2fa_memzero(nonce, sizeof(nonce));
                fir_2fa_memzero(tag, sizeof(tag));
                firl_web_send_json(cfd, 500, "Internal Server Error", cors_allow, NULL,
                                   "{\"error\":\"encode_failed\"}");
                return;
            }
            fir_2fa_memzero(ct, plen);
            free(ct);

            char spub_hex[65];
            char nonce_hex[25];
            char tag_hex[65];
            char bin_hex[65];
            (void)fir_2fa_hex_encode(srv_e_pub, 32u, spub_hex, sizeof(spub_hex));
            (void)fir_2fa_hex_encode(nonce, 12u, nonce_hex, sizeof(nonce_hex));
            (void)fir_2fa_hex_encode(tag, 32u, tag_hex, sizeof(tag_hex));
            (void)fir_2fa_hex_encode(bin_id, 32u, bin_hex, sizeof(bin_hex));
            fir_2fa_memzero(nonce, sizeof(nonce));
            fir_2fa_memzero(tag, sizeof(tag));

            size_t body_cap = b64_len + 512u;
            char *body = (char *)malloc(body_cap);
            if (body) {
                int blen = snprintf(body, body_cap,
                    "{\"server_pub\":\"%s\",\"nonce\":\"%s\",\"ct_b64\":\"%s\",\"tag\":\"%s\",\"bin_id\":\"%s\"}",
                    spub_hex, nonce_hex, ct_b64, tag_hex, bin_hex);
                if (blen > 0 && (size_t)blen < body_cap) {
                    firl_web_send_json_len(cfd, 200, "OK", cors_allow, NULL, body, (size_t)blen);
                } else {
                    firl_web_send_json(cfd, 500, "Internal Server Error", cors_allow, NULL,
                                       "{\"error\":\"format_failed\"}");
                }
                fir_2fa_memzero(body, body_cap);
                free(body);
            } else {
                firl_web_send_json(cfd, 500, "Internal Server Error", cors_allow, NULL,
                                   "{\"error\":\"oom\"}");
            }
            fir_2fa_memzero(spub_hex, sizeof(spub_hex));
            fir_2fa_memzero(nonce_hex, sizeof(nonce_hex));
            fir_2fa_memzero(tag_hex, sizeof(tag_hex));
            fir_2fa_memzero(ct_b64, b64_len + 1u);
            free(ct_b64);
            return;
        }

        if (!st->allow_static_key_lease) {
            firl_web_send_json(cfd, 404, "Not Found", cors_allow, NULL,
                               "{\"error\":\"wasm_bundle_not_found\"}");
            return;
        }

        static const uint8_t BIN_DOM[20] = "JUDECCA-WASM-BIN-V3";
        uint8_t kmsg[52];
        uint8_t k_bin[32];
        char key_hex[65];
        char bin_hex[65];

        memcpy(kmsg, BIN_DOM, 20u);
        memcpy(kmsg + 20u, bin_id, 32u);
        fir_2fa_hmac_sha256(st->master_key, 32u, kmsg, sizeof(kmsg), k_bin);
        fir_2fa_memzero(kmsg, sizeof(kmsg));

        (void)fir_2fa_hex_encode(k_bin, 32u, key_hex, sizeof(key_hex));
        (void)fir_2fa_hex_encode(bin_id, 32u, bin_hex, sizeof(bin_hex));
        fir_2fa_memzero(k_bin, sizeof(k_bin));

        char body[256];
        snprintf(body, sizeof(body),
                 "{\"key_hex\":\"%s\",\"bin_id\":\"%s\"}",
                 key_hex, bin_hex);
        firl_web_send_json(cfd, 200, "OK", cors_allow, NULL, body);
        fir_2fa_memzero(key_hex, sizeof(key_hex));
        fir_2fa_memzero(body, sizeof(body));
        return;
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/rpc") == 0) {
        uint8_t bin_id[32];
        char user_id[80];
        memset(user_id, 0, sizeof(user_id));
        if (firl_web_auth_v3(st, cfd, cors_allow, origin_hdr, req_body, client_key, now,
                             "JUDECCA-WEB-RPC-V3\0", 19u,
                             "JUDECCA-WEB-RPC-V4\0", 19u,
                             bin_id, user_id, sizeof(user_id)) != 0) {
            return;
        }

        uint64_t fn_id_u64 = 0;
        if (!firl_web_parse_json_u64(req_body, "fn_id", &fn_id_u64) || fn_id_u64 > 0xFFFFFFFFULL) {
            firl_web_send_json(cfd, 400, "Bad Request", cors_allow, NULL,
                               "{\"ok\":false,\"error\":\"invalid_fn_id\"}");
            return;
        }
        uint32_t fn_id = (uint32_t)fn_id_u64;
        if (!firl_web_fn_allowed(st, fn_id)) {
            firl_web_send_json(cfd, 403, "Forbidden", cors_allow, NULL,
                               "{\"error\":\"fn_not_allowed\"}");
            return;
        }

        uint64_t args[FIR_ENCLAVE_MAX_ARGS];
        memset(args, 0, sizeof(args));
        uint32_t nargs = 0;
        int ar = firl_web_parse_json_u64_array(req_body, "args", args, FIR_ENCLAVE_MAX_ARGS, &nargs);
        if (ar < 0) {
            firl_web_send_json(cfd, 400, "Bad Request", cors_allow, NULL,
                               "{\"ok\":false,\"error\":\"invalid_args\"}");
            return;
        }

        long lockout_rem = 0;
        int rl_rc = firl_web_check_rpc_rate_limit(st, client_key, user_id, fn_id, args, nargs, now, &lockout_rem);
        if (rl_rc < 0) {
            char ra_hdr[64];
            if (lockout_rem < 1) lockout_rem = 1;
            snprintf(ra_hdr, sizeof(ra_hdr), "Retry-After: %ld\r\n", lockout_rem);
            firl_web_send_json(cfd, 429, "Too Many Requests", cors_allow,
                               ra_hdr,
                               "{\"ok\":false,\"error\":\"enclave_probe_lockout\"}");
            return;
        }
        if (rl_rc == 0) {
            firl_web_send_json(cfd, 429, "Too Many Requests", cors_allow,
                               "Retry-After: 10\r\n",
                               "{\"ok\":false,\"error\":\"rpc_rate_limited\"}");
            return;
        }

        const FirEnclaveBundle *bundle = NULL;
        for (size_t i = 0; i < st->enclaves.count; i++) {
            if (memcmp(st->enclaves.items[i].bin_id, bin_id, 32u) == 0) {
                bundle = &st->enclaves.items[i];
                break;
            }
        }
        const FirEnclaveFn *fn = bundle ? fir_enclave_find_fn(bundle, fn_id) : NULL;
        if (!fn) {
            firl_web_send_json(cfd, 404, "Not Found", cors_allow, NULL,
                               "{\"ok\":false,\"error\":\"enclave_fn_not_found\"}");
            return;
        }

        uint64_t ret = 0;
        int rc = fir_enclave_exec(&st->enclaves, bin_id, fn_id, args, nargs, &ret);
        if (rc == FIR_ENCLAVE_ERR_FORBIDDEN) {
            firl_web_send_json(cfd, 403, "Forbidden", cors_allow, NULL,
                               "{\"error\":\"fn_not_exported\"}");
            return;
        }
        if (nargs != (uint32_t)fn->nargs) {
            firl_web_send_json(cfd, 400, "Bad Request", cors_allow, NULL,
                               "{\"ok\":false,\"error\":\"arity_mismatch\"}");
            return;
        }
        if (rc == -2) {
            firl_web_send_json(cfd, 422, "Unprocessable Entity", cors_allow, NULL,
                               "{\"ok\":false,\"error\":\"fuel_exceeded\"}");
            return;
        }
        if (rc != 0) {
            firl_web_send_json(cfd, 422, "Unprocessable Entity", cors_allow, NULL,
                               "{\"ok\":false,\"error\":\"enclave_exec_failed\"}");
            return;
        }

        char body[256];
        snprintf(body, sizeof(body),
                 "{\"ok\":true,\"result\":\"%llu\",\"result_hex\":\"0x%016llx\"}",
                 (unsigned long long)ret, (unsigned long long)ret);
        firl_web_send_json(cfd, 200, "OK", cors_allow, NULL, body);
        return;
    }

    firl_web_send_json(cfd, 404, "Not Found", cors_allow, NULL, "{\"error\":\"not_found\"}");
}

int cmd_firl_web_serve(int argc, char **argv) {
    const char *bind_str = "127.0.0.1";
    int port = 9460;
    const char *origin = NULL;
    int allow_wildcard_origin = 0;
    const char *trust_proxy_header = NULL;
    int ttl_sec = 5;
    int rate_limit = 20;
    int rpc_rate_limit = 20;
    int enclave_probe_limit = FIRL_WEB_PROBE_DEFAULT_LIMIT;
    char key_buf[256];
    memset(key_buf, 0, sizeof(key_buf));
    int have_cli_key = 0;
    int cli_key_overflow = 0;
    const char *key_file = NULL;
    char proof_buf[128];
    memset(proof_buf, 0, sizeof(proof_buf));
    int have_cli_proof = 0;
    int cli_proof_overflow = 0;
    char enclave_sign_key_buf[256];
    memset(enclave_sign_key_buf, 0, sizeof(enclave_sign_key_buf));
    int have_cli_enclave_key = 0;
    int cli_enclave_key_overflow = 0;
    int allow_unsigned_enclave = 0;
    int allow_static_key_lease = 0;
    const char *enclave_files[64];
    size_t num_enclave_files = 0;
    const char *enclave_dirs[16];
    size_t num_enclave_dirs = 0;
    const char *wasm_bundles[64];
    size_t num_wasm_bundles = 0;
    const char *wasm_dirs[16];
    size_t num_wasm_dirs = 0;
    uint32_t allow_fns[FIRL_WEB_MAX_ALLOW_FNS];
    size_t num_allow_fns = 0;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--bind") == 0 && i + 1 < argc) {
            bind_str = argv[++i];
        } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            port = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--origin") == 0 && i + 1 < argc) {
            origin = argv[++i];
        } else if (strcmp(argv[i], "--allow-wildcard-origin") == 0) {
            allow_wildcard_origin = 1;
        } else if (strcmp(argv[i], "--trust-proxy-header") == 0 && i + 1 < argc) {
            trust_proxy_header = argv[++i];
        } else if (strcmp(argv[i], "--ttl") == 0 && i + 1 < argc) {
            ttl_sec = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--rate-limit") == 0 && i + 1 < argc) {
            rate_limit = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--rpc-rate-limit") == 0 && i + 1 < argc) {
            rpc_rate_limit = atoi(argv[++i]);
            if (rpc_rate_limit < 0) rpc_rate_limit = 0;
        } else if (strcmp(argv[i], "--enclave-probe-limit") == 0 && i + 1 < argc) {
            enclave_probe_limit = atoi(argv[++i]);
            if (enclave_probe_limit < 0) enclave_probe_limit = 0;
        } else if (strcmp(argv[i], "--enclave") == 0 && i + 1 < argc) {
            const char *ef = argv[++i];
            if (num_enclave_files >= 64u) {
                fir_2fa_memzero(key_buf, sizeof(key_buf));
                fir_2fa_memzero(proof_buf, sizeof(proof_buf));
                fir_2fa_memzero(enclave_sign_key_buf, sizeof(enclave_sign_key_buf));
                fprintf(stderr, "firl-web-serve: too many --enclave arguments (max 64)\n");
                return 2;
            }
            enclave_files[num_enclave_files++] = ef;
        } else if (strcmp(argv[i], "--enclave-dir") == 0 && i + 1 < argc) {
            const char *ed = argv[++i];
            if (num_enclave_dirs >= 16u) {
                fir_2fa_memzero(key_buf, sizeof(key_buf));
                fir_2fa_memzero(proof_buf, sizeof(proof_buf));
                fir_2fa_memzero(enclave_sign_key_buf, sizeof(enclave_sign_key_buf));
                fprintf(stderr, "firl-web-serve: too many --enclave-dir arguments (max 16)\n");
                return 2;
            }
            enclave_dirs[num_enclave_dirs++] = ed;
        } else if (strcmp(argv[i], "--allow-fn") == 0 && i + 1 < argc) {
            const char *farg = argv[++i];
            uint32_t fid = 0;
            if (!firl_web_parse_u32(farg, &fid)) {
                fir_2fa_memzero(key_buf, sizeof(key_buf));
                fir_2fa_memzero(proof_buf, sizeof(proof_buf));
                fir_2fa_memzero(enclave_sign_key_buf, sizeof(enclave_sign_key_buf));
                fprintf(stderr, "firl-web-serve: invalid --allow-fn '%s' (expected u32)\n", farg);
                return 2;
            }
            if (num_allow_fns >= FIRL_WEB_MAX_ALLOW_FNS) {
                fir_2fa_memzero(key_buf, sizeof(key_buf));
                fir_2fa_memzero(proof_buf, sizeof(proof_buf));
                fir_2fa_memzero(enclave_sign_key_buf, sizeof(enclave_sign_key_buf));
                fprintf(stderr, "firl-web-serve: too many --allow-fn arguments (max %d)\n",
                        FIRL_WEB_MAX_ALLOW_FNS);
                return 2;
            }
            allow_fns[num_allow_fns++] = fid;
        } else if ((strcmp(argv[i], "--key-hex") == 0 || strcmp(argv[i], "--fir-key-hex") == 0) && i + 1 < argc) {
            char *karg = argv[++i];
            size_t klen = strlen(karg);
            if (klen < sizeof(key_buf)) {
                memcpy(key_buf, karg, klen + 1u);
                cli_key_overflow = 0;
            } else {
                key_buf[0] = '\0';
                cli_key_overflow = 1;
            }
            fir_2fa_memzero(karg, klen);
            have_cli_key = 1;
            key_file = NULL;
        } else if (strcmp(argv[i], "--key-file") == 0 && i + 1 < argc) {
            key_file = argv[++i];
            fir_2fa_memzero(key_buf, sizeof(key_buf));
            have_cli_key = 0;
            cli_key_overflow = 0;
        } else if (strcmp(argv[i], "--proof-secret") == 0 && i + 1 < argc) {
            char *parg = argv[++i];
            size_t plen = strlen(parg);
            if (plen < sizeof(proof_buf)) {
                memcpy(proof_buf, parg, plen + 1u);
                cli_proof_overflow = 0;
            } else {
                proof_buf[0] = '\0';
                cli_proof_overflow = 1;
            }
            fir_2fa_memzero(parg, plen);
            have_cli_proof = 1;
        } else if (strcmp(argv[i], "--enclave-sign-key-hex") == 0 && i + 1 < argc) {
            char *karg = argv[++i];
            size_t klen = strlen(karg);
            if (klen < sizeof(enclave_sign_key_buf)) {
                memcpy(enclave_sign_key_buf, karg, klen + 1u);
                cli_enclave_key_overflow = 0;
            } else {
                enclave_sign_key_buf[0] = '\0';
                cli_enclave_key_overflow = 1;
            }
            fir_2fa_memzero(karg, klen);
            have_cli_enclave_key = 1;
        } else if (strcmp(argv[i], "--allow-unsigned-enclave") == 0) {
            allow_unsigned_enclave = 1;
        } else if (strcmp(argv[i], "--wasm-bundle") == 0 && i + 1 < argc) {
            const char *wb = argv[++i];
            if (num_wasm_bundles >= 64u) {
                fir_2fa_memzero(key_buf, sizeof(key_buf));
                fir_2fa_memzero(proof_buf, sizeof(proof_buf));
                fir_2fa_memzero(enclave_sign_key_buf, sizeof(enclave_sign_key_buf));
                fprintf(stderr, "firl-web-serve: too many --wasm-bundle arguments (max 64)\n");
                return 2;
            }
            wasm_bundles[num_wasm_bundles++] = wb;
        } else if (strcmp(argv[i], "--wasm-dir") == 0 && i + 1 < argc) {
            const char *wd = argv[++i];
            if (num_wasm_dirs >= 16u) {
                fir_2fa_memzero(key_buf, sizeof(key_buf));
                fir_2fa_memzero(proof_buf, sizeof(proof_buf));
                fir_2fa_memzero(enclave_sign_key_buf, sizeof(enclave_sign_key_buf));
                fprintf(stderr, "firl-web-serve: too many --wasm-dir arguments (max 16)\n");
                return 2;
            }
            wasm_dirs[num_wasm_dirs++] = wd;
        } else if (strcmp(argv[i], "--allow-static-key-lease") == 0) {
            allow_static_key_lease = 1;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            fir_2fa_memzero(key_buf, sizeof(key_buf));
            fir_2fa_memzero(proof_buf, sizeof(proof_buf));
            fir_2fa_memzero(enclave_sign_key_buf, sizeof(enclave_sign_key_buf));
            printf("Usage: firl-web-serve [--bind 127.0.0.1] [--port 9460] --origin <https://app.example.com> "
                   "[--allow-wildcard-origin] [--trust-proxy-header <hdr>] [--ttl 5] [--rate-limit 20] [--rpc-rate-limit 20] [--enclave-probe-limit 32] "
                   "[--key-hex <32-or-64-hex> | --key-file <path>] [--proof-secret <64-hex>] "
                   "[--wasm-bundle <file.firwasm>] [--wasm-dir <dir>] [--allow-static-key-lease] "
                   "[--enclave <file.firsrv>] [--enclave-dir <dir>] "
                   "[--enclave-sign-key-hex <64-hex>] [--allow-unsigned-enclave] "
                   "[--allow-fn <u32>]\n"
                   "  --allow-fn <u32>: restrict RPC to listed fn_id(s) (narrowing intersection allowlist with public exports)\n");
            return 0;
        } else if (argv[i][0] == '-') {
            fir_2fa_memzero(key_buf, sizeof(key_buf));
            fir_2fa_memzero(proof_buf, sizeof(proof_buf));
            fir_2fa_memzero(enclave_sign_key_buf, sizeof(enclave_sign_key_buf));
            fprintf(stderr, "firl-web-serve: unknown or incomplete option '%s'\n", argv[i]);
            return 2;
        }
    }

    if (port <= 0 || port > 65535) {
        fir_2fa_memzero(key_buf, sizeof(key_buf));
        fir_2fa_memzero(proof_buf, sizeof(proof_buf));
        fir_2fa_memzero(enclave_sign_key_buf, sizeof(enclave_sign_key_buf));
        fprintf(stderr, "firl-web-serve: invalid port %d\n", port);
        return 2;
    }
    if (rate_limit < 1) {
        fir_2fa_memzero(key_buf, sizeof(key_buf));
        fir_2fa_memzero(proof_buf, sizeof(proof_buf));
        fir_2fa_memzero(enclave_sign_key_buf, sizeof(enclave_sign_key_buf));
        fprintf(stderr, "firl-web-serve: --rate-limit must be >= 1\n");
        return 2;
    }
    if (ttl_sec < 1) ttl_sec = 1;

    struct in_addr bind_in;
    if (!bind_str || inet_pton(AF_INET, bind_str, &bind_in) != 1) {
        fir_2fa_memzero(key_buf, sizeof(key_buf));
        fir_2fa_memzero(proof_buf, sizeof(proof_buf));
        fir_2fa_memzero(enclave_sign_key_buf, sizeof(enclave_sign_key_buf));
        fprintf(stderr, "firl-web-serve: invalid --bind IPv4 address '%s'\n", bind_str ? bind_str : "");
        return 2;
    }

    if (!origin) {
        if (allow_wildcard_origin) {
            origin = "*";
        } else {
            fir_2fa_memzero(key_buf, sizeof(key_buf));
            fir_2fa_memzero(proof_buf, sizeof(proof_buf));
            fir_2fa_memzero(enclave_sign_key_buf, sizeof(enclave_sign_key_buf));
            fprintf(stderr, "firl-web-serve: --origin <http(s)://host[:port]> is required "
                            "(or pass --origin '*' --allow-wildcard-origin)\n");
            return 2;
        }
    }
    if (strcmp(origin, "*") == 0) {
        if (!allow_wildcard_origin) {
            fir_2fa_memzero(key_buf, sizeof(key_buf));
            fir_2fa_memzero(proof_buf, sizeof(proof_buf));
            fir_2fa_memzero(enclave_sign_key_buf, sizeof(enclave_sign_key_buf));
            fprintf(stderr, "firl-web-serve: wildcard --origin '*' is forbidden without --allow-wildcard-origin\n");
            return 2;
        }
    } else if (!firl_web_origin_is_valid_syntax(origin)) {
        fir_2fa_memzero(key_buf, sizeof(key_buf));
        fir_2fa_memzero(proof_buf, sizeof(proof_buf));
        fir_2fa_memzero(enclave_sign_key_buf, sizeof(enclave_sign_key_buf));
        fprintf(stderr, "firl-web-serve: invalid --origin syntax '%s' (expected http(s)://host[:port])\n", origin);
        return 2;
    }

    if (trust_proxy_header && !firl_web_header_name_is_valid(trust_proxy_header)) {
        fir_2fa_memzero(key_buf, sizeof(key_buf));
        fir_2fa_memzero(proof_buf, sizeof(proof_buf));
        fir_2fa_memzero(enclave_sign_key_buf, sizeof(enclave_sign_key_buf));
        fprintf(stderr, "firl-web-serve: invalid --trust-proxy-header '%s'\n", trust_proxy_header);
        return 2;
    }

    if (cli_key_overflow) {
        fir_2fa_memzero(key_buf, sizeof(key_buf));
        fir_2fa_memzero(proof_buf, sizeof(proof_buf));
        fir_2fa_memzero(enclave_sign_key_buf, sizeof(enclave_sign_key_buf));
        fprintf(stderr, "firl-web-serve: --key-hex must be 32 or 64 hex characters\n");
        return 2;
    }
    if (key_file) {
        if (firl_web_read_key_file(key_file, key_buf, sizeof(key_buf)) != 0) {
            fir_2fa_memzero(key_buf, sizeof(key_buf));
            fir_2fa_memzero(proof_buf, sizeof(proof_buf));
            fir_2fa_memzero(enclave_sign_key_buf, sizeof(enclave_sign_key_buf));
            return 2;
        }
    } else if (!have_cli_key) {
        const char *env_k = getenv("FIRL_KEY_HEX");
        if (!env_k || env_k[0] == '\0') {
            fir_2fa_memzero(proof_buf, sizeof(proof_buf));
            fir_2fa_memzero(enclave_sign_key_buf, sizeof(enclave_sign_key_buf));
            fprintf(stderr, "firl-web-serve: missing key; supply --key-hex <32-or-64-hex>, "
                            "--key-file <path>, or FIRL_KEY_HEX\n");
            return 2;
        }
        size_t elen = strlen(env_k);
        if (elen >= sizeof(key_buf)) {
            fir_2fa_memzero(proof_buf, sizeof(proof_buf));
            fir_2fa_memzero(enclave_sign_key_buf, sizeof(enclave_sign_key_buf));
            fprintf(stderr, "firl-web-serve: FIRL_KEY_HEX must be 32 or 64 hex characters\n");
            return 2;
        }
        memcpy(key_buf, env_k, elen + 1u);
    }

    uint8_t master_key[32];
    memset(master_key, 0, sizeof(master_key));
    if (firl_web_parse_master_key_256(key_buf, master_key) != 0) {
        fir_2fa_memzero(key_buf, sizeof(key_buf));
        fir_2fa_memzero(proof_buf, sizeof(proof_buf));
        fir_2fa_memzero(enclave_sign_key_buf, sizeof(enclave_sign_key_buf));
        fir_2fa_memzero(master_key, sizeof(master_key));
        fprintf(stderr, "firl-web-serve: invalid key (expected 32 or 64 hex characters)\n");
        return 2;
    }
    fir_2fa_memzero(key_buf, sizeof(key_buf));

    uint8_t proof_secret[32];
    memset(proof_secret, 0, sizeof(proof_secret));
    if (have_cli_proof) {
        if (cli_proof_overflow || firl_web_parse_hex32_strict(proof_buf, proof_secret) != 0) {
            fir_2fa_memzero(proof_buf, sizeof(proof_buf));
            fir_2fa_memzero(enclave_sign_key_buf, sizeof(enclave_sign_key_buf));
            fir_2fa_memzero(proof_secret, sizeof(proof_secret));
            fir_2fa_memzero(master_key, sizeof(master_key));
            fprintf(stderr, "firl-web-serve: --proof-secret must be 64 hex characters\n");
            return 2;
        }
    } else {
        const char *env_p = getenv("FIRL_PROOF_SECRET");
        if (env_p && env_p[0] != '\0') {
            if (firl_web_parse_hex32_strict(env_p, proof_secret) != 0) {
                fir_2fa_memzero(proof_buf, sizeof(proof_buf));
                fir_2fa_memzero(enclave_sign_key_buf, sizeof(enclave_sign_key_buf));
                fir_2fa_memzero(proof_secret, sizeof(proof_secret));
                fir_2fa_memzero(master_key, sizeof(master_key));
                fprintf(stderr, "firl-web-serve: FIRL_PROOF_SECRET must be 64 hex characters\n");
                return 2;
            }
        } else {
            if (firl_web_rand_bytes(proof_secret, sizeof(proof_secret)) != 0) {
                fir_2fa_memzero(proof_buf, sizeof(proof_buf));
                fir_2fa_memzero(enclave_sign_key_buf, sizeof(enclave_sign_key_buf));
                fir_2fa_memzero(proof_secret, sizeof(proof_secret));
                fir_2fa_memzero(master_key, sizeof(master_key));
                fprintf(stderr, "firl-web-serve: fatal: failed to generate proof secret from /dev/urandom\n");
                return 1;
            }
            fprintf(stderr, "[firl-web] no FIRL_PROOF_SECRET set; generated ephemeral per-process proof secret\n");
        }
    }
    fir_2fa_memzero(proof_buf, sizeof(proof_buf));

    uint8_t enclave_verify_key[32];
    memset(enclave_verify_key, 0, sizeof(enclave_verify_key));
    int has_enclave_key = 0;
    if (have_cli_enclave_key) {
        if (cli_enclave_key_overflow ||
            firl_web_parse_hex32_strict(enclave_sign_key_buf, enclave_verify_key) != 0) {
            fir_2fa_memzero(enclave_sign_key_buf, sizeof(enclave_sign_key_buf));
            fir_2fa_memzero(enclave_verify_key, sizeof(enclave_verify_key));
            fir_2fa_memzero(proof_secret, sizeof(proof_secret));
            fir_2fa_memzero(master_key, sizeof(master_key));
            fprintf(stderr, "firl-web-serve: --enclave-sign-key-hex must be 64 hex characters\n");
            return 2;
        }
        has_enclave_key = 1;
    } else {
        const char *env_esk = getenv("FIRL_ENCLAVE_KEY_HEX");
        if (env_esk && env_esk[0] != '\0') {
            if (firl_web_parse_hex32_strict(env_esk, enclave_verify_key) != 0) {
                fir_2fa_memzero(enclave_sign_key_buf, sizeof(enclave_sign_key_buf));
                fir_2fa_memzero(enclave_verify_key, sizeof(enclave_verify_key));
                fir_2fa_memzero(proof_secret, sizeof(proof_secret));
                fir_2fa_memzero(master_key, sizeof(master_key));
                fprintf(stderr, "firl-web-serve: FIRL_ENCLAVE_KEY_HEX must be 64 hex characters\n");
                return 2;
            }
            has_enclave_key = 1;
        } else {
            firl_web_derive_enclave_sign_key(master_key, enclave_verify_key);
            has_enclave_key = 1;
        }
    }
    fir_2fa_memzero(enclave_sign_key_buf, sizeof(enclave_sign_key_buf));

    const char *proxy_secret_env = getenv("FIRL_PROXY_SECRET");
    if (proxy_secret_env && strlen(proxy_secret_env) >= 256u) {
        fir_2fa_memzero(enclave_verify_key, sizeof(enclave_verify_key));
        fir_2fa_memzero(proof_secret, sizeof(proof_secret));
        fir_2fa_memzero(master_key, sizeof(master_key));
        fprintf(stderr, "firl-web-serve: FIRL_PROXY_SECRET exceeds maximum length (255 bytes)\n");
        return 2;
    }

    FirlWebState *st = (FirlWebState *)calloc(1, sizeof(FirlWebState));
    if (!st) {
        fir_2fa_memzero(enclave_verify_key, sizeof(enclave_verify_key));
        fir_2fa_memzero(proof_secret, sizeof(proof_secret));
        fir_2fa_memzero(master_key, sizeof(master_key));
        fprintf(stderr, "firl-web-serve: out of memory\n");
        return 1;
    }

    memcpy(st->master_key, master_key, sizeof(st->master_key));
    memcpy(st->proof_secret, proof_secret, sizeof(st->proof_secret));
    fir_2fa_memzero(proof_secret, sizeof(proof_secret));
    fir_2fa_memzero(master_key, sizeof(master_key));

    fir_enclave_store_init(&st->enclaves);
    fir_stream_store_init(&st->wasm_store);
    st->allow_static_key_lease = allow_static_key_lease;
    if (allow_static_key_lease) {
        fprintf(stderr, "[firl-web] warning: --allow-static-key-lease enabled; legacy static K_bin leases are exposed when WASM bundle is absent\n");
        fflush(stderr);
    }
    for (size_t i = 0; i < num_enclave_files; i++) {
        if (fir_enclave_load_file(&st->enclaves, enclave_files[i],
                                  has_enclave_key ? enclave_verify_key : NULL,
                                  allow_unsigned_enclave) != 0) {
            fprintf(stderr, "firl-web-serve: failed to load enclave '%s'\n", enclave_files[i]);
            fir_2fa_memzero(enclave_verify_key, sizeof(enclave_verify_key));
            fir_stream_store_free(&st->wasm_store);
            fir_enclave_store_free(&st->enclaves);
            fir_2fa_memzero(st, sizeof(*st));
            free(st);
            return 2;
        }
    }
    for (size_t i = 0; i < num_enclave_dirs; i++) {
        if (fir_enclave_load_dir(&st->enclaves, enclave_dirs[i],
                                 has_enclave_key ? enclave_verify_key : NULL,
                                 allow_unsigned_enclave) < 0) {
            fprintf(stderr, "firl-web-serve: failed to load enclave dir '%s'\n", enclave_dirs[i]);
            fir_2fa_memzero(enclave_verify_key, sizeof(enclave_verify_key));
            fir_stream_store_free(&st->wasm_store);
            fir_enclave_store_free(&st->enclaves);
            fir_2fa_memzero(st, sizeof(*st));
            free(st);
            return 2;
        }
    }
    {
        static const char WASM_KBIN_DOM[20] = "JUDECCA-WASM-BIN-V3";
        char _web_fwm_m[4];
        fir_var_magic_fwm(_web_fwm_m);
        const char *_web_fwm_arg = FIR_VARIANT_ACTIVE ? _web_fwm_m : "FWM4";
        for (size_t i = 0; i < num_wasm_bundles; i++) {
            if (fir_stream_load_file(&st->wasm_store, wasm_bundles[i], _web_fwm_arg,
                                     st->master_key, WASM_KBIN_DOM, sizeof(WASM_KBIN_DOM),
                                     enclave_verify_key) != 0) {
                fprintf(stderr, "firl-web-serve: failed to load wasm bundle '%s'\n", wasm_bundles[i]);
                fir_2fa_memzero(enclave_verify_key, sizeof(enclave_verify_key));
                fir_stream_store_free(&st->wasm_store);
                fir_enclave_store_free(&st->enclaves);
                fir_2fa_memzero(st, sizeof(*st));
                free(st);
                return 2;
            }
        }
        for (size_t i = 0; i < num_wasm_dirs; i++) {
            if (fir_stream_load_dir(&st->wasm_store, wasm_dirs[i], ".firwasm", _web_fwm_arg,
                                    st->master_key, WASM_KBIN_DOM, sizeof(WASM_KBIN_DOM),
                                    enclave_verify_key) < 0) {
                fprintf(stderr, "firl-web-serve: failed to load wasm dir '%s'\n", wasm_dirs[i]);
                fir_2fa_memzero(enclave_verify_key, sizeof(enclave_verify_key));
                fir_stream_store_free(&st->wasm_store);
                fir_enclave_store_free(&st->enclaves);
                fir_2fa_memzero(st, sizeof(*st));
                free(st);
                return 2;
            }
        }
    }
    fir_2fa_memzero(enclave_verify_key, sizeof(enclave_verify_key));

    st->secret_salt = firl_web_rand64();
    snprintf(st->allowed_origin, sizeof(st->allowed_origin), "%s", origin);
    const char *trust_proxy_env = getenv("FIRL_TRUST_PROXY");
    st->trust_proxy = (trust_proxy_env && strcmp(trust_proxy_env, "1") == 0) ? 1 : 0;
    if (trust_proxy_header) {
        snprintf(st->trust_proxy_header, sizeof(st->trust_proxy_header), "%s", trust_proxy_header);
        if (!st->trust_proxy) {
            fprintf(stderr, "firl-web-serve: warning: --trust-proxy-header '%s' ignored unless FIRL_TRUST_PROXY=1\n",
                    trust_proxy_header);
        }
    }
    if (proxy_secret_env && proxy_secret_env[0] != '\0') {
        st->proxy_secret_len = strlen(proxy_secret_env);
        memcpy(st->proxy_secret, proxy_secret_env, st->proxy_secret_len);
        firl_web_sha256_bytes((const uint8_t *)st->proxy_secret, st->proxy_secret_len, st->proxy_secret_hash);
        st->has_proxy_secret = 1;
    }
    st->ttl_sec = ttl_sec;
    st->rate_limit = rate_limit;
    st->rpc_rate_limit = rpc_rate_limit;
    st->enclave_probe_limit = enclave_probe_limit;
    for (size_t i = 0; i < num_allow_fns; i++) {
        st->allow_fns[i] = allow_fns[i];
    }
    st->allow_fn_count = num_allow_fns;

    int sfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sfd < 0) {
        fprintf(stderr, "firl-web-serve: socket() failed: %s\n", strerror(errno));
        fir_stream_store_free(&st->wasm_store);
        fir_enclave_store_free(&st->enclaves);
        fir_2fa_memzero(st, sizeof(*st));
        free(st);
        return 1;
    }

    int opt = 1;
    setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr = bind_in;
    addr.sin_port = htons((uint16_t)port);

    if (bind(sfd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        fprintf(stderr, "firl-web-serve: bind(%s:%d) failed: %s\n", bind_str, port, strerror(errno));
        close(sfd);
        fir_stream_store_free(&st->wasm_store);
        fir_enclave_store_free(&st->enclaves);
        fir_2fa_memzero(st, sizeof(*st));
        free(st);
        return 1;
    }

    if (listen(sfd, 64) != 0) {
        fprintf(stderr, "firl-web-serve: listen() failed: %s\n", strerror(errno));
        close(sfd);
        fir_stream_store_free(&st->wasm_store);
        fir_enclave_store_free(&st->enclaves);
        fir_2fa_memzero(st, sizeof(*st));
        free(st);
        return 1;
    }

    g_firl_web_stop = 0;
    signal(SIGPIPE, SIG_IGN);
    signal(SIGINT, firl_web_on_signal);
    signal(SIGTERM, firl_web_on_signal);

    printf("firl-web-serve: listening on %s:%d (origin=%s, ttl=%ds, rate_limit=%d/10s, enclaves=%zu, wasm_bundles=%zu)\n",
           bind_str, port, st->allowed_origin, st->ttl_sec, st->rate_limit, st->enclaves.count, st->wasm_store.count);
    fflush(stdout);

    while (!g_firl_web_stop) {
        struct sockaddr_in cli;
        socklen_t clen = sizeof(cli);
        int cfd = accept(sfd, (struct sockaddr *)&cli, &clen);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        struct timeval tv = {2, 0};
        setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        firl_web_handle_client(st, cfd, &cli);
        close(cfd);
    }

    close(sfd);
    fir_stream_store_free(&st->wasm_store);
    fir_enclave_store_free(&st->enclaves);
    fir_2fa_memzero(st, sizeof(*st));
    free(st);
    return 0;
}

#endif /* JUDECCA_SELFHOST_FIRL_WEB_C */
