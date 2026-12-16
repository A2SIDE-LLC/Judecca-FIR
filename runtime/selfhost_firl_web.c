/*
 * JUDECCA FIR - Zero-Dependency C99 Challenge-Response FIRL Web Lease Server
 *
 * Serves 2-of-2 Speck128/128 server key shares for --fir-shield WebAssembly
 * modules with:
 *   - Strict CORS Origin enforcement (403 Forbidden on mismatch)
 *   - Single-use random 64-bit challenge nonces with short TTL (replay rejected)
 *   - Per-IP sliding 10-second window rate limiting (429 Too Many Requests)
 *   - Clean OPTIONS CORS preflight for the allowed Origin only
 *
 * Endpoints:
 *   GET  /challenge  -> 200 {"nonce":"0x...","ttl":5,"exp":...}
 *   POST /lease      -> 200 {"share_lo":"0x...","share_hi":"0x..."}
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
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define FIRL_WEB_MAX_CHALLENGES 1024
#define FIRL_WEB_MAX_IPS        256
#define FIRL_WEB_MAX_HITS       256
#define FIRL_WEB_RATE_WINDOW    10

#ifndef JUDECCA_FIR_CT_EQ_DEFINED
#define JUDECCA_FIR_CT_EQ_DEFINED
static int fir_ct_eq(const void *a, const void *b, size_t n) {
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < n; i++) {
        diff |= (uint8_t)(pa[i] ^ pb[i]);
    }
    return diff == 0;
}
#endif

static uint64_t firl_web_fnv1a64(const char *s) {
    uint64_t h = 0xcbf29ce484222325ULL;
    if (!s) return h;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        h ^= (uint64_t)(*p);
        h *= 0x100000001b3ULL;
    }
    return h;
}

static uint64_t fir_proof_mix(uint64_t x) {
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebULL;
    x ^= x >> 31;
    return x;
}

typedef struct {
    uint64_t nonce;
    uint32_t client_ip;
    time_t expires_at;
    int used;
    int active;
} FirlWebChallenge;

typedef struct {
    uint32_t ip;
    int in_use;
    time_t hits[FIRL_WEB_MAX_HITS];
    int hit_count;
} FirlWebRateBucket;

typedef struct {
    FirlWebChallenge challenges[FIRL_WEB_MAX_CHALLENGES];
    int chal_head;
    FirlWebRateBucket buckets[FIRL_WEB_MAX_IPS];
    int bucket_next_evict;
    uint64_t share_lo;
    uint64_t share_hi;
    char allowed_origin[512];
    int ttl_sec;
    int rate_limit;
    uint64_t rng_state;
} FirlWebState;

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

static void firl_web_parse_key_hex_128(const char *key_hex, uint64_t *out_lo, uint64_t *out_hi) {
    /* Must match wasm_parse_key_hex_128 in fir_wasm_emit.c */
    uint64_t def_lo = 0x4a55444543434153ULL;
    uint64_t def_hi = 0x4849454c444b4559ULL;
    if (!key_hex || key_hex[0] == '\0') {
        *out_lo = def_lo;
        *out_hi = def_hi;
        return;
    }
    const char *p = key_hex;
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) p += 2;
    uint8_t raw[16];
    memset(raw, 0, sizeof(raw));
    size_t nbytes = 0;
    while (nbytes < 16 && p[0] && p[1]) {
        int hi = firl_web_hex_nibble(p[0]);
        int lo = firl_web_hex_nibble(p[1]);
        if (hi < 0 || lo < 0) break;
        raw[nbytes++] = (uint8_t)((hi << 4) | lo);
        p += 2;
    }
    if (nbytes == 0) {
        *out_lo = def_lo;
        *out_hi = def_hi;
        return;
    }
    uint64_t klo = 0, khi = 0;
    for (int i = 0; i < 8; i++) {
        klo |= ((uint64_t)raw[i]) << (i * 8);
        khi |= ((uint64_t)raw[8 + i]) << (i * 8);
    }
    *out_lo = klo;
    *out_hi = khi;
}

static uint64_t firl_web_splitmix64(uint64_t x) {
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

static uint64_t firl_web_rand64(FirlWebState *st) {
    uint64_t v = 0;
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        uint8_t *dst = (uint8_t *)&v;
        size_t got = 0;
        while (got < sizeof(v)) {
            ssize_t r = read(fd, dst + got, sizeof(v) - got);
            if (r <= 0) break;
            got += (size_t)r;
        }
        close(fd);
        if (got == sizeof(v)) {
            return v ? v : 0x4649524c57454231ULL;
        }
    }
    st->rng_state = firl_web_splitmix64(st->rng_state ^ (uint64_t)time(NULL) ^ (uint64_t)getpid());
    return st->rng_state ? st->rng_state : 0x4649524c57454231ULL;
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

static int firl_web_origin_is_valid_syntax(const char *origin_hdr) {
    if (!origin_hdr) return 1;
    for (const unsigned char *p = (const unsigned char *)origin_hdr; *p; p++) {
        if (*p < 0x21 || *p >= 0x7F) return 0;
    }
    return 1;
}

static int firl_web_origin_allowed(const FirlWebState *st, const char *origin_hdr) {
    if (strcmp(st->allowed_origin, "*") == 0) return 1;
    if (!origin_hdr || origin_hdr[0] == '\0') return 0;
    size_t alen = strlen(st->allowed_origin);
    size_t olen = strlen(origin_hdr);
    if (olen != alen) return 0;
    return fir_ct_eq(origin_hdr, st->allowed_origin, alen);
}

static int firl_web_check_rate_limit(FirlWebState *st, uint32_t ip, time_t now) {
    if (st->rate_limit <= 0) return 1;

    FirlWebRateBucket *b = NULL;
    for (int i = 0; i < FIRL_WEB_MAX_IPS; i++) {
        if (st->buckets[i].in_use && st->buckets[i].ip == ip) {
            b = &st->buckets[i];
            break;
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
        b->ip = ip;
        b->in_use = 1;
    }

    /* Compact timestamps within the sliding 10s window */
    int kept = 0;
    for (int i = 0; i < b->hit_count; i++) {
        if (now >= b->hits[i] && (now - b->hits[i]) < FIRL_WEB_RATE_WINDOW) {
            b->hits[kept++] = b->hits[i];
        }
    }
    b->hit_count = kept;

    if (b->hit_count >= st->rate_limit) {
        return 0;
    }
    if (b->hit_count < FIRL_WEB_MAX_HITS) {
        b->hits[b->hit_count++] = now;
    }
    return 1;
}

static uint64_t firl_web_issue_challenge(FirlWebState *st, uint32_t client_ip, time_t now, time_t *out_exp) {
    uint64_t nonce = firl_web_rand64(st);
    time_t exp = now + (time_t)(st->ttl_sec > 0 ? st->ttl_sec : 5);
    FirlWebChallenge *slot = &st->challenges[st->chal_head % FIRL_WEB_MAX_CHALLENGES];
    st->chal_head = (st->chal_head + 1) % FIRL_WEB_MAX_CHALLENGES;
    slot->nonce = nonce;
    slot->client_ip = client_ip;
    slot->expires_at = exp;
    slot->used = 0;
    slot->active = 1;
    if (out_exp) *out_exp = exp;
    return nonce;
}

/* Returns: 0 = ok, -1 = not found, -2 = already used (replay), -3 = expired, -4 = ip mismatch */
static int firl_web_consume_challenge(FirlWebState *st, uint64_t nonce, uint32_t client_ip, time_t now) {
    if (nonce == 0) return -1;
    for (int i = 0; i < FIRL_WEB_MAX_CHALLENGES; i++) {
        FirlWebChallenge *slot = &st->challenges[i];
        if (slot->active && fir_ct_eq(&slot->nonce, &nonce, sizeof(nonce))) {
            if (slot->client_ip != client_ip) return -4;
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

static int firl_web_parse_json_u64(const char *body, const char *key, uint64_t *out_val) {
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(body, pat);
    if (!p) return 0;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p != ':') return 0;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    int quoted = 0;
    if (*p == '"') { quoted = 1; p++; }
    if (!*p) return 0;
    char *endp = NULL;
    unsigned long long v = strtoull(p, &endp, 0);
    if (endp == p) return 0;
    if (quoted && *endp != '"') return 0;
    *out_val = (uint64_t)v;
    return 1;
}

static void firl_web_send_all(int fd, const char *data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, data + sent, len - sent, 0);
        if (n <= 0) break;
        sent += (size_t)n;
    }
}

static void firl_web_send_json(int fd, int status, const char *reason,
                               const char *cors_origin, const char *extra_hdr,
                               const char *json_body) {
    char buf[2048];
    size_t blen = json_body ? strlen(json_body) : 0;
    int n = 0;
    if (cors_origin && cors_origin[0] != '\0') {
        n = snprintf(buf, sizeof(buf),
                     "HTTP/1.1 %d %s\r\n"
                     "Content-Type: application/json\r\n"
                     "Access-Control-Allow-Origin: %s\r\n"
                     "Vary: Origin\r\n"
                     "Cache-Control: no-store\r\n"
                     "%s"
                     "Content-Length: %zu\r\n"
                     "Connection: close\r\n"
                     "\r\n"
                     "%s",
                     status, reason, cors_origin,
                     extra_hdr ? extra_hdr : "",
                     blen, json_body ? json_body : "");
    } else {
        n = snprintf(buf, sizeof(buf),
                     "HTTP/1.1 %d %s\r\n"
                     "Content-Type: application/json\r\n"
                     "Cache-Control: no-store\r\n"
                     "%s"
                     "Content-Length: %zu\r\n"
                     "Connection: close\r\n"
                     "\r\n"
                     "%s",
                     status, reason,
                     extra_hdr ? extra_hdr : "",
                     blen, json_body ? json_body : "");
    }
    if (n > 0) {
        firl_web_send_all(fd, buf, (size_t)n < sizeof(buf) ? (size_t)n : sizeof(buf) - 1);
    }
}

static void firl_web_handle_client(FirlWebState *st, int cfd, uint32_t client_ip) {
    char req[8192];
    size_t total = 0;
    const char *hdr_end = NULL;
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
        if (elapsed_ms >= 5000LL) {
            timed_out = 1;
            break;
        }
        int64_t rem_ms = 5000LL - elapsed_ms;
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

    char method[16] = {0};
    char path[256] = {0};
    if (sscanf(req, "%15s %255s", method, path) != 2) {
        firl_web_send_json(cfd, 400, "Bad Request", NULL, NULL, "{\"error\":\"malformed_request\"}");
        return;
    }

    /* Strip query string if present */
    char *q = strchr(path, '?');
    if (q) *q = '\0';

    char origin_hdr[512];
    firl_web_find_header(req, (size_t)(hdr_end - req), "Origin", origin_hdr, sizeof(origin_hdr));
    if (origin_hdr[0] != '\0' && !firl_web_origin_is_valid_syntax(origin_hdr)) {
        firl_web_send_json(cfd, 403, "Forbidden", NULL, NULL, "{\"error\":\"invalid_origin\"}");
        return;
    }
    const char *cors_allow = (strcmp(st->allowed_origin, "*") == 0)
        ? "*"
        : st->allowed_origin;

    /* Health endpoint */
    if (strcmp(method, "GET") == 0 && strcmp(path, "/health") == 0) {
        firl_web_send_json(cfd, 200, "OK", cors_allow, NULL,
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

    time_t now = time(NULL);

    /* Enforce per-IP sliding 10-second rate limit */
    if (!firl_web_check_rate_limit(st, client_ip, now)) {
        firl_web_send_json(cfd, 429, "Too Many Requests", cors_allow,
                           "Retry-After: 10\r\n",
                           "{\"error\":\"rate_limited\"}");
        return;
    }

    if (strcmp(method, "GET") == 0 && strcmp(path, "/challenge") == 0) {
        time_t exp = 0;
        uint64_t nonce = firl_web_issue_challenge(st, client_ip, now, &exp);
        char body[256];
        snprintf(body, sizeof(body),
                 "{\"nonce\":\"0x%016llx\",\"ttl\":%d,\"exp\":%lld}",
                 (unsigned long long)nonce, st->ttl_sec, (long long)exp);
        firl_web_send_json(cfd, 200, "OK", cors_allow, NULL, body);
        return;
    }

    if (strcmp(method, "POST") == 0 && strcmp(path, "/lease") == 0) {
        const char *req_body = hdr_end + 4;
        uint64_t nonce = 0;
        if (!firl_web_parse_json_u64(req_body, "nonce", &nonce)) {
            firl_web_send_json(cfd, 400, "Bad Request", cors_allow, NULL, "{\"error\":\"missing_nonce\"}");
            return;
        }
        uint64_t req_proof = 0;
        if (!firl_web_parse_json_u64(req_body, "proof", &req_proof)) {
            firl_web_send_json(cfd, 403, "Forbidden", cors_allow, NULL, "{\"error\":\"missing_proof\"}");
            return;
        }
        const char *proof_origin = (strcmp(st->allowed_origin, "*") == 0)
            ? (origin_hdr[0] ? origin_hdr : "*")
            : st->allowed_origin;
        uint64_t origin_hash = firl_web_fnv1a64(proof_origin);
        uint64_t expected_proof = fir_proof_mix(nonce ^ origin_hash);
        if (!fir_ct_eq(&expected_proof, &req_proof, sizeof(expected_proof))) {
            firl_web_send_json(cfd, 403, "Forbidden", cors_allow, NULL, "{\"error\":\"invalid_proof\"}");
            return;
        }
        int cr = firl_web_consume_challenge(st, nonce, client_ip, now);
        if (cr == -1) {
            firl_web_send_json(cfd, 403, "Forbidden", cors_allow, NULL, "{\"error\":\"invalid_nonce\"}");
            return;
        }
        if (cr == -2) {
            firl_web_send_json(cfd, 403, "Forbidden", cors_allow, NULL, "{\"error\":\"nonce_reused\"}");
            return;
        }
        if (cr == -3) {
            firl_web_send_json(cfd, 403, "Forbidden", cors_allow, NULL, "{\"error\":\"nonce_expired\"}");
            return;
        }
        if (cr == -4) {
            firl_web_send_json(cfd, 403, "Forbidden", cors_allow, NULL, "{\"error\":\"invalid_nonce\"}");
            return;
        }

        char body[256];
        snprintf(body, sizeof(body),
                 "{\"share_lo\":\"0x%016llx\",\"share_hi\":\"0x%016llx\"}",
                 (unsigned long long)st->share_lo, (unsigned long long)st->share_hi);
        firl_web_send_json(cfd, 200, "OK", cors_allow, NULL, body);
        return;
    }

    firl_web_send_json(cfd, 404, "Not Found", cors_allow, NULL, "{\"error\":\"not_found\"}");
}

int cmd_firl_web_serve(int argc, char **argv) {
    int port = 9460;
    const char *origin = "*";
    int ttl_sec = 5;
    int rate_limit = 20;
    const char *key_hex = NULL;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            port = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--origin") == 0 && i + 1 < argc) {
            origin = argv[++i];
        } else if (strcmp(argv[i], "--ttl") == 0 && i + 1 < argc) {
            ttl_sec = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--rate-limit") == 0 && i + 1 < argc) {
            rate_limit = atoi(argv[++i]);
        } else if ((strcmp(argv[i], "--key-hex") == 0 || strcmp(argv[i], "--fir-key-hex") == 0) && i + 1 < argc) {
            key_hex = argv[++i];
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            printf("Usage: firl-web-serve [--port 9460] [--origin <origin|*>] [--ttl 5] [--rate-limit 20] [--key-hex <32-hex>]\n");
            return 0;
        }
    }

    if (port <= 0 || port > 65535) {
        fprintf(stderr, "firl-web-serve: invalid port %d\n", port);
        return 1;
    }
    if (ttl_sec < 1) ttl_sec = 1;

    FirlWebState *st = (FirlWebState *)calloc(1, sizeof(FirlWebState));
    if (!st) {
        fprintf(stderr, "firl-web-serve: out of memory\n");
        return 1;
    }

    snprintf(st->allowed_origin, sizeof(st->allowed_origin), "%s", origin ? origin : "*");
    st->ttl_sec = ttl_sec;
    st->rate_limit = rate_limit;
    st->rng_state = firl_web_splitmix64((uint64_t)time(NULL) ^ ((uint64_t)getpid() << 16));
    firl_web_parse_key_hex_128(key_hex, &st->share_lo, &st->share_hi);

    int sfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sfd < 0) {
        fprintf(stderr, "firl-web-serve: socket() failed: %s\n", strerror(errno));
        free(st);
        return 1;
    }

    int opt = 1;
    setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons((uint16_t)port);

    if (bind(sfd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        fprintf(stderr, "firl-web-serve: bind(:%d) failed: %s\n", port, strerror(errno));
        close(sfd);
        free(st);
        return 1;
    }

    if (listen(sfd, 64) != 0) {
        fprintf(stderr, "firl-web-serve: listen() failed: %s\n", strerror(errno));
        close(sfd);
        free(st);
        return 1;
    }

    g_firl_web_stop = 0;
    signal(SIGPIPE, SIG_IGN);
    signal(SIGINT, firl_web_on_signal);
    signal(SIGTERM, firl_web_on_signal);

    printf("firl-web-serve: listening on 0.0.0.0:%d (origin=%s, ttl=%ds, rate_limit=%d/10s)\n",
           port, st->allowed_origin, st->ttl_sec, st->rate_limit);
    fflush(stdout);

    while (!g_firl_web_stop) {
        struct sockaddr_in cli;
        socklen_t clen = sizeof(cli);
        int cfd = accept(sfd, (struct sockaddr *)&cli, &clen);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        struct timeval tv = {3, 0};
        setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        uint32_t cip = ntohl(cli.sin_addr.s_addr);
        firl_web_handle_client(st, cfd, cip);
        close(cfd);
    }

    close(sfd);
    free(st);
    return 0;
}

#endif /* JUDECCA_SELFHOST_FIRL_WEB_C */
