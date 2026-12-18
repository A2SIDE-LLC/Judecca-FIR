/*
 * fir_gui_server.c — Pure-C99, zero-dependency built-in 2FA Approval & Forge
 * Control Center GUI for judeccaFIR (`judeccaFIR gui`).
 *
 * Included directly into runtime/selfhost_driver.c (after fir_forge_bind.c
 * and fir_2fa.c). No external libraries or pthreads required.
 */

#include <arpa/inet.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>

#define FIR_GUI_MAX_PENDING      64
#define FIR_GUI_MAX_HISTORY      20
#define FIR_GUI_MAX_HDR          8192
#define FIR_GUI_MAX_BODY         65536
#define FIR_GUI_MAX_REQ_BUF      81920
#define FIR_GUI_IO_TIMEOUT       5
#define FIR_GUI_BUILD_TIMEOUT_MS 60000

typedef struct {
    int used;
    int state; /* 0 = pending, 1 = approved, 2 = denied */
    char id[32];
    char poll_secret[33];
    char peer_ip[64];
    char project[256];
    char host[128];
    time_t created;
    time_t expires;
} FirGuiPending;

typedef struct {
    char id[32];
    char project[128];
    char host[128];
    char action[16];
    time_t ts;
} FirGuiHistory;

typedef struct {
    char bind_ip[64];
    int port;
    int ttl;
    char share_hex[65];
    char admin_token[129];
    char request_token[129];
    int allow_open_requests;
    char self_exe[1024];
    FirGuiPending pending[FIR_GUI_MAX_PENDING];
    FirGuiHistory history[FIR_GUI_MAX_HISTORY];
    int history_count;
} FirGuiState;

static volatile sig_atomic_t g_fir_gui_stop = 0;
static int g_fir_gui_allow_abs_paths = 0;

static void fir_gui_on_signal(int sig) {
    (void)sig;
    g_fir_gui_stop = 1;
}

static int fir_gui_ct_eq_str(const char *a, const char *b) {
    if (!a || !b) return 0;
    size_t la = strlen(a);
    size_t lb = strlen(b);
    if (la != lb || la == 0) return 0;
    return fir_2fa_ct_eq((const uint8_t *)a, (const uint8_t *)b, la);
}

static void fir_gui_set_cloexec(int fd) {
    if (fd < 0) return;
    int fl = fcntl(fd, F_GETFD);
    if (fl >= 0) (void)fcntl(fd, F_SETFD, fl | FD_CLOEXEC);
}

static int fir_gui_strncasecmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned char ca = (unsigned char)tolower((unsigned char)a[i]);
        unsigned char cb = (unsigned char)tolower((unsigned char)b[i]);
        if (ca != cb) return (int)ca - (int)cb;
        if (ca == '\0') return 0;
    }
    return 0;
}

static int fir_gui_strcasecmp(const char *a, const char *b) {
    for (;;) {
        unsigned char ca = (unsigned char)tolower((unsigned char)*a);
        unsigned char cb = (unsigned char)tolower((unsigned char)*b);
        if (ca != cb) return (int)ca - (int)cb;
        if (ca == '\0') return 0;
        a++;
        b++;
    }
}

static void fir_gui_buf_advance(size_t *pos, size_t cap, int n) {
    if (n <= 0 || *pos >= cap || cap == 0) return;
    size_t rem = (cap - 1u) - *pos;
    if ((size_t)n > rem) *pos += rem;
    else *pos += (size_t)n;
}

static int fir_gui_validate_path(const char *p) {
    if (!p || p[0] == '\0' || p[0] == '-') return 0;
    if (!g_fir_gui_allow_abs_paths && (p[0] == '/' || p[0] == '\\')) return 0;
    const char *seg = p;
    for (const char *q = p; ; q++) {
        unsigned char c = (unsigned char)*q;
        if (c == '\0' || c == '/' || c == '\\') {
            size_t slen = (size_t)(q - seg);
            if (slen == 2u && seg[0] == '.' && seg[1] == '.') return 0;
            if (c == '\0') break;
            seg = q + 1;
        } else if (c < 0x20u || c == 0x7fu) {
            return 0;
        }
    }
    return 1;
}

/* Returns 1 if header present once, 0 if absent, -2 if value exceeds out_cap, -3 if duplicate. */
static int fir_gui_get_header(const char *headers, const char *hdr_end,
                              const char *name, char *out, size_t out_cap) {
    if (!headers || !hdr_end || !name || !out || out_cap == 0) return 0;
    out[0] = '\0';
    size_t nlen = strlen(name);
    const char *p = headers;
    int found = 0;
    int too_long = 0;
    while (p < hdr_end) {
        const char *le = strstr(p, "\r\n");
        if (!le || le > hdr_end) le = hdr_end;
        size_t ll = (size_t)(le - p);
        if (ll == 0) break;
        if (ll > nlen && fir_gui_strncasecmp(p, name, nlen) == 0 && p[nlen] == ':') {
            if (found > 0) {
                out[0] = '\0';
                return -3;
            }
            const char *v = p + nlen + 1;
            const char *end = p + ll;
            while (v < end && (*v == ' ' || *v == '\t')) v++;
            while (end > v && (end[-1] == ' ' || end[-1] == '\t')) end--;
            size_t vlen = (size_t)(end - v);
            if (vlen >= out_cap) {
                too_long = 1;
            } else {
                memcpy(out, v, vlen);
                out[vlen] = '\0';
            }
            found = 1;
        }
        if (le >= hdr_end) break;
        p = le + 2;
    }
    if (found && too_long) return -2;
    return found;
}

static int fir_gui_host_allowed(const char *host, const FirGuiState *st) {
    if (!host || !host[0] || !st) return 0;
    char allowed[4][96];
    snprintf(allowed[0], sizeof(allowed[0]), "127.0.0.1:%d", st->port);
    snprintf(allowed[1], sizeof(allowed[1]), "localhost:%d", st->port);
    snprintf(allowed[2], sizeof(allowed[2]), "[::1]:%d", st->port);
    snprintf(allowed[3], sizeof(allowed[3]), "%s:%d", st->bind_ip, st->port);
    for (int i = 0; i < 4; i++) {
        if (fir_gui_strcasecmp(host, allowed[i]) == 0) return 1;
    }
    return 0;
}

static int fir_gui_send_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
#ifdef MSG_NOSIGNAL
    int sflags = MSG_NOSIGNAL;
#else
    int sflags = 0;
#endif
    while (sent < len) {
        ssize_t n = send(fd, p + sent, len - sent, sflags);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        sent += (size_t)n;
    }
    return 0;
}

static size_t fir_gui_json_escape_ml(const char *src, char *dst, size_t dst_cap) {
    if (!src || !dst || dst_cap == 0) return 0;
    size_t j = 0;
    for (size_t i = 0; src[i] != '\0'; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"' || c == '\\') {
            if (j + 2u >= dst_cap) break;
            dst[j++] = '\\';
            dst[j++] = (char)c;
        } else if (c == '\n') {
            if (j + 2u >= dst_cap) break;
            dst[j++] = '\\';
            dst[j++] = 'n';
        } else if (c == '\r') {
            if (j + 2u >= dst_cap) break;
            dst[j++] = '\\';
            dst[j++] = 'r';
        } else if (c == '\t') {
            if (j + 2u >= dst_cap) break;
            dst[j++] = '\\';
            dst[j++] = 't';
        } else if (c < 0x20u) {
            if (j + 6u >= dst_cap) break;
            snprintf(dst + j, dst_cap - j, "\\u%04x", (unsigned)c);
            j += 6u;
        } else {
            if (j + 1u >= dst_cap) break;
            dst[j++] = (char)c;
        }
    }
    dst[j] = '\0';
    return j;
}

static int fir_gui_json_get_bool(const char *json, const char *key, int default_val) {
    if (!json || !key) return default_val;
    size_t klen = strlen(key);
    const char *p = json;
    while ((p = strchr(p, '"')) != NULL) {
        p++;
        if (strncmp(p, key, klen) == 0 && p[klen] == '"') {
            const char *q = p + klen + 1;
            while (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n') q++;
            if (*q != ':') {
                p = q;
                continue;
            }
            q++;
            while (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n') q++;
            if (strncmp(q, "true", 4) == 0) return 1;
            if (strncmp(q, "false", 5) == 0) return 0;
            return default_val;
        }
    }
    return default_val;
}

static void fir_gui_send_response(int fd, int status, const char *status_text,
                                  const char *content_type, const char *extra_headers,
                                  const char *body, size_t body_len) {
    char hdr[1024];
    int n = snprintf(hdr, sizeof(hdr),
                     "HTTP/1.1 %d %s\r\n"
                     "Content-Type: %s\r\n"
                     "Content-Length: %zu\r\n"
                     "X-Content-Type-Options: nosniff\r\n"
                     "X-Frame-Options: DENY\r\n"
                     "Referrer-Policy: no-referrer\r\n"
                     "Cache-Control: no-store\r\n"
                     "%s"
                     "Connection: close\r\n"
                     "\r\n",
                     status, status_text, content_type, body_len,
                     extra_headers ? extra_headers : "");
    if (n > 0 && (size_t)n < sizeof(hdr)) {
        (void)fir_gui_send_all(fd, hdr, (size_t)n);
        if (body && body_len > 0) {
            (void)fir_gui_send_all(fd, body, body_len);
        }
    }
}

static void fir_gui_send_json(int fd, int status, const char *status_text, const char *json) {
    fir_gui_send_response(fd, status, status_text, "application/json; charset=utf-8",
                          NULL, json, strlen(json));
}

static int fir_gui_check_auth(const char *headers, const char *expected_token) {
    if (!headers || !expected_token) return 0;
    const char *p = headers;
    while (*p) {
        const char *line_end = strstr(p, "\r\n");
        size_t line_len = line_end ? (size_t)(line_end - p) : strlen(p);
        if (line_len == 0) break;
        if (line_len > 14 &&
            (p[0] == 'A' || p[0] == 'a') &&
            (p[1] == 'u' || p[1] == 'U') &&
            (p[2] == 't' || p[2] == 'T') &&
            (p[3] == 'h' || p[3] == 'H') &&
            (p[4] == 'o' || p[4] == 'O') &&
            (p[5] == 'r' || p[5] == 'R') &&
            (p[6] == 'i' || p[6] == 'I') &&
            (p[7] == 'z' || p[7] == 'Z') &&
            (p[8] == 'a' || p[8] == 'A') &&
            (p[9] == 't' || p[9] == 'T') &&
            (p[10] == 'i' || p[10] == 'I') &&
            (p[11] == 'o' || p[11] == 'O') &&
            (p[12] == 'n' || p[12] == 'N') &&
            p[13] == ':') {
            const char *v = p + 14;
            const char *end = p + line_len;
            while (v < end && (*v == ' ' || *v == '\t')) v++;
            if ((size_t)(end - v) > 7 && strncmp(v, "Bearer ", 7) == 0) {
                v += 7;
                while (v < end && (*v == ' ' || *v == '\t')) v++;
                while (end > v && (end[-1] == ' ' || end[-1] == '\t')) end--;
                size_t tok_len = (size_t)(end - v);
                if (tok_len > 0 && tok_len < 129) {
                    char tok[129];
                    memcpy(tok, v, tok_len);
                    tok[tok_len] = '\0';
                    int ok = fir_gui_ct_eq_str(tok, expected_token);
                    fir_2fa_memzero(tok, sizeof(tok));
                    return ok;
                }
            }
        }
        if (!line_end) break;
        p = line_end + 2;
    }
    return 0;
}

static int fir_gui_check_request_token(const char *headers, const char *hdr_end, const char *expected_token) {
    if (!expected_token || expected_token[0] == '\0') return 0;
    char tok[129];
    if (fir_gui_get_header(headers, hdr_end, "X-Request-Token", tok, sizeof(tok)) != 1) {
        fir_2fa_memzero(tok, sizeof(tok));
        return 0;
    }
    int ok = fir_gui_ct_eq_str(tok, expected_token);
    fir_2fa_memzero(tok, sizeof(tok));
    return ok;
}

static int fir_gui_is_loopback_ip(const char *ip) {
    if (!ip) return 0;
    return (strcmp(ip, "127.0.0.1") == 0 || strcmp(ip, "::1") == 0);
}

static void fir_gui_effective_peer_ip(const char *headers, const char *hdr_end, const char *sock_ip, char *out, size_t out_cap) {
    if (!out || out_cap == 0) return;
    const char *base = (sock_ip && sock_ip[0]) ? sock_ip : "unknown";
    snprintf(out, out_cap, "%s", base);
    const char *trust = getenv("FIR_GUI_TRUST_PROXY");
    if (!trust || strcmp(trust, "1") != 0 || !fir_gui_is_loopback_ip(base)) {
        return;
    }
    char fwd[256];
    if (fir_gui_get_header(headers, hdr_end, "CF-Connecting-IP", fwd, sizeof(fwd)) != 1 &&
        fir_gui_get_header(headers, hdr_end, "X-Forwarded-For", fwd, sizeof(fwd)) != 1) {
        return;
    }
    char *comma = strchr(fwd, ',');
    if (comma) *comma = '\0';
    char *s = fwd;
    while (*s == ' ' || *s == '\t') s++;
    size_t slen = strlen(s);
    while (slen > 0 && (s[slen - 1] == ' ' || s[slen - 1] == '\t')) s[--slen] = '\0';
    if (slen == 0 || slen >= out_cap) return;
    for (size_t i = 0; i < slen; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!isxdigit(c) && c != '.' && c != ':') return;
    }
    memcpy(out, s, slen + 1);
}

static int fir_gui_query_param(const char *query, const char *key, char *out, size_t out_cap) {
    if (!query || !key || !out || out_cap == 0) return -1;
    out[0] = '\0';
    size_t klen = strlen(key);
    const char *p = query;
    while (*p) {
        const char *amp = strchr(p, '&');
        size_t seg_len = amp ? (size_t)(amp - p) : strlen(p);
        if (seg_len > klen + 1 && strncmp(p, key, klen) == 0 && p[klen] == '=') {
            const char *val = p + klen + 1;
            size_t vlen = seg_len - klen - 1;
            if (vlen == 0 || vlen >= out_cap) return -1;
            for (size_t i = 0; i < vlen; i++) {
                unsigned char c = (unsigned char)val[i];
                if (!isalnum(c) && c != '-' && c != '_') return -1;
            }
            memcpy(out, val, vlen);
            out[vlen] = '\0';
            return 0;
        }
        if (!amp) break;
        p = amp + 1;
    }
    return -1;
}

static void fir_gui_prune_expired(FirGuiState *st) {
    time_t now = time(NULL);
    for (int i = 0; i < FIR_GUI_MAX_PENDING; i++) {
        if (st->pending[i].used && now > st->pending[i].expires) {
            fir_2fa_memzero(&st->pending[i], sizeof(st->pending[i]));
        }
    }
}

static void fir_gui_push_history(FirGuiState *st, const char *id, const char *project,
                                 const char *host, const char *action) {
    int limit = st->history_count < FIR_GUI_MAX_HISTORY ? st->history_count : (FIR_GUI_MAX_HISTORY - 1);
    for (int i = limit; i > 0; i--) {
        st->history[i] = st->history[i - 1];
    }
    FirGuiHistory *h = &st->history[0];
    memset(h, 0, sizeof(*h));
    snprintf(h->id, sizeof(h->id), "%s", id ? id : "");
    snprintf(h->project, sizeof(h->project), "%s", project ? project : "");
    snprintf(h->host, sizeof(h->host), "%s", host ? host : "");
    snprintf(h->action, sizeof(h->action), "%s", action ? action : "");
    h->ts = time(NULL);
    if (st->history_count < FIR_GUI_MAX_HISTORY) st->history_count++;
}

/* =========================================================================
 * Embedded Swiss-Industrial Control Center HTML/CSS/JS (chunked < 3KB each)
 * ========================================================================= */

static const char *const FIR_GUI_HTML_CHUNKS[] = {
    "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
    "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
    "<title>JUDECCA FIR // CONTROL CENTER</title><style>"
    ":root{--bg:#08090c;--panel:#0e1016;--panel2:#13161f;--line:#1c1f26;--line2:#2b303b;"
    "--fg:#e6e8ec;--muted:#7e8594;--red:#d1242f;--red2:#ff3b47;--ok:#2ea043;--warn:#d29922;}"
    "*{box-sizing:border-box;margin:0;padding:0;border-radius:0;}"
    "html,body{background:var(--bg);color:var(--fg);font:13px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;min-height:100vh;}"
    "header{display:flex;align-items:center;justify-content:space-between;padding:12px 20px;border-bottom:1px solid var(--line);background:var(--panel);}"
    ".brand{display:flex;align-items:center;gap:12px;font-weight:700;letter-spacing:.12em;text-transform:uppercase;}"
    ".brand-mark{width:10px;height:18px;background:var(--red);display:inline-block;}"
    ".ver{color:var(--muted);font-weight:400;letter-spacing:.08em;}"
    ".top-right{display:flex;align-items:center;gap:12px;}"
    ".lang-sw{display:flex;border:1px solid var(--line2);}"
    ".lang-sw button{background:transparent;color:var(--muted);border:0;border-right:1px solid var(--line2);padding:4px 9px;cursor:pointer;font:inherit;font-size:11px;letter-spacing:.08em;}"
    ".lang-sw button:last-child{border-right:0;}"
    ".lang-sw button.active{background:var(--red);color:#fff;font-weight:700;}"
    ".status-ind{font-size:11px;letter-spacing:.08em;padding:4px 8px;border:1px solid var(--line2);color:var(--muted);}"
    ".status-ind.on{border-color:var(--ok);color:var(--ok);}"
    ".status-ind.err{border-color:var(--red);color:var(--red2);}"
    "nav{display:flex;border-bottom:1px solid var(--line);background:var(--panel);padding:0 20px;}"
    "nav button{background:transparent;border:0;border-bottom:2px solid transparent;color:var(--muted);padding:11px 16px;cursor:pointer;font:inherit;font-size:12px;letter-spacing:.1em;text-transform:uppercase;}"
    "nav button:hover{color:var(--fg);}"
    "nav button.active{color:var(--fg);border-bottom-color:var(--red);}"
    "main{max-width:1180px;margin:0 auto;padding:20px;}"
    ".tab{display:none;}.tab.active{display:block;}"
    ".grid2{display:grid;grid-template-columns:1fr 1fr;gap:16px;margin-bottom:16px;}"
    "@media(max-width:860px){.grid2{grid-template-columns:1fr;}}"
    ".card{background:var(--panel);border:1px solid var(--line);padding:16px;margin-bottom:16px;}"
    ".card-h{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid var(--line);padding-bottom:10px;margin-bottom:14px;}"
    ".card-t{font-size:11px;letter-spacing:.14em;text-transform:uppercase;color:var(--muted);font-weight:700;}"
    ".kv{display:flex;justify-content:space-between;align-items:center;gap:10px;padding:6px 0;border-bottom:1px solid var(--line);}"
    ".kv:last-child{border-bottom:0;}"
    ".k{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.08em;}"
    ".v{color:var(--fg);word-break:break-all;font-size:12px;}"
    "table{width:100%;border-collapse:collapse;font-size:12px;}"
    "th,td{text-align:left;padding:9px 10px;border-bottom:1px solid var(--line);}"
    "th{color:var(--muted);font-size:11px;letter-spacing:.1em;text-transform:uppercase;background:var(--panel2);}"
    "tr:hover td{background:var(--panel2);}"
    ".btn{background:var(--panel2);color:var(--fg);border:1px solid var(--line2);padding:7px 13px;cursor:pointer;font:inherit;font-size:11px;letter-spacing:.1em;text-transform:uppercase;}"
    ".btn:hover{border-color:var(--fg);}"
    ".btn-red{background:var(--red);border-color:var(--red);color:#fff;font-weight:700;}"
    ".btn-red:hover{background:var(--red2);border-color:var(--red2);}"
    ".btn-ok{background:#122918;border-color:var(--ok);color:#6ee787;font-weight:700;}"
    ".btn-ok:hover{background:var(--ok);color:#08090c;}"
    ".btn-sm{padding:4px 9px;font-size:11px;}"
    ".field{margin-bottom:12px;}"
    ".field label{display:block;color:var(--muted);font-size:11px;letter-spacing:.1em;text-transform:uppercase;margin-bottom:5px;}"
    ".field input[type=text],.field input[type=password]{width:100%;background:var(--bg);color:var(--fg);border:1px solid var(--line2);padding:8px 10px;font:inherit;font-size:12px;}"
    ".field input:focus{outline:none;border-color:var(--red);}"
    ".checks{display:flex;flex-wrap:wrap;gap:16px;margin:12px 0 16px;}"
    ".checks label{display:flex;align-items:center;gap:7px;cursor:pointer;font-size:12px;color:var(--fg);}"
    ".checks input{accent-color:var(--red);width:14px;height:14px;}"
    ".out{background:#050608;border:1px solid var(--line);padding:12px;min-height:110px;max-height:320px;overflow:auto;white-space:pre-wrap;word-break:break-word;font-size:12px;color:#c9d1d9;}"
    ".qr-wrap{display:flex;gap:18px;align-items:flex-start;flex-wrap:wrap;}"
    ".qr-box{background:#fff;padding:10px;border:1px solid var(--line2);display:inline-block;}"
    "#qrCanvas{display:block;image-rendering:pixelated;}"
    ".tag{display:inline-block;padding:2px 6px;border:1px solid var(--line2);font-size:11px;text-transform:uppercase;letter-spacing:.08em;}"
    ".tag-ok{border-color:var(--ok);color:#6ee787;}"
    ".tag-deny{border-color:var(--red);color:var(--red2);}"
    ".auth-bar{display:none;background:#1a0d10;border:1px solid var(--red);padding:12px 16px;margin-bottom:16px;gap:10px;align-items:center;}"
    ".auth-bar.show{display:flex;}"
    ".auth-bar input{flex:1;background:var(--bg);color:var(--fg);border:1px solid var(--line2);padding:6px 9px;font:inherit;}"
    ".empty{color:var(--muted);padding:18px 10px;text-align:center;font-size:12px;}"
    "</style></head><body>",

    "<header>"
    "<div class=\"brand\"><span class=\"brand-mark\"></span><span>JUDECCA FIR</span><span class=\"ver\" id=\"verLbl\">v1.4.13 // CONTROL CENTER</span></div>"
    "<div class=\"top-right\">"
    "<span class=\"status-ind\" id=\"connInd\">CONNECTING</span>"
    "<div class=\"lang-sw\">"
    "<button type=\"button\" data-lang=\"en\" class=\"active\">EN</button>"
    "<button type=\"button\" data-lang=\"ja\">JA</button>"
    "<button type=\"button\" data-lang=\"ko\">KO</button>"
    "</div></div></header>"
    "<nav>"
    "<button type=\"button\" class=\"active\" data-tab=\"t1\" data-i18n=\"tab1\">01 // LIVE 2FA APPROVALS</button>"
    "<button type=\"button\" data-tab=\"t2\" data-i18n=\"tab2\">02 // OTP AUTH &amp; QR</button>"
    "<button type=\"button\" data-tab=\"t3\" data-i18n=\"tab3\">03 // FORGE-BIND &amp; BUILD</button>"
    "</nav><main>"
    "<div class=\"auth-bar\" id=\"authBar\">"
    "<span data-i18n=\"authPrompt\">ADMIN TOKEN REQUIRED</span>"
    "<input type=\"password\" id=\"manualTok\" placeholder=\"Paste 32-hex admin token\">"
    "<button type=\"button\" class=\"btn btn-red\" id=\"setTokBtn\" data-i18n=\"apply\">APPLY</button>"
    "</div>",

    "<section id=\"t1\" class=\"tab active\">"
    "<div class=\"grid2\">"
    "<div class=\"card\"><div class=\"card-h\"><span class=\"card-t\" data-i18n=\"bridgeInfo\">2FA BRIDGE ENDPOINT</span></div>"
    "<div class=\"kv\"><span class=\"k\" data-i18n=\"cliFlag\">CLI FLAG</span><span class=\"v\" id=\"bridgeFlag\">--2fa-discord 127.0.0.1:19455</span></div>"
    "<div class=\"kv\"><span class=\"k\" data-i18n=\"ttlLbl\">REQUEST TTL</span><span class=\"v\" id=\"ttlVal\">300s</span></div>"
    "</div>"
    "<div class=\"card\"><div class=\"card-h\"><span class=\"card-t\" data-i18n=\"activeShare\">ACTIVE FORGE SHARE</span>"
    "<button type=\"button\" class=\"btn btn-sm\" id=\"copyShareBtn\" data-i18n=\"copy\">COPY</button></div>"
    "<div class=\"kv\"><span class=\"k\">256-BIT HEX</span><span class=\"v\" id=\"shareVal\">-</span></div>"
    "</div></div>"
    "<div class=\"card\"><div class=\"card-h\"><span class=\"card-t\" data-i18n=\"pendingTitle\">PENDING BUILD APPROVALS</span><span class=\"k\" id=\"pendCount\">0</span></div>"
    "<table><thead><tr>"
    "<th data-i18n=\"colId\">ID</th><th data-i18n=\"colProj\">PROJECT</th><th data-i18n=\"colHost\">HOST</th><th data-i18n=\"colTtl\">TTL</th><th data-i18n=\"colAct\">ACTION</th>"
    "</tr></thead><tbody id=\"pendBody\"><tr><td colspan=\"5\" class=\"empty\">NO PENDING REQUESTS</td></tr></tbody></table>"
    "</div>"
    "<div class=\"card\"><div class=\"card-h\"><span class=\"card-t\" data-i18n=\"histTitle\">RECENT APPROVAL LOG</span></div>"
    "<table><thead><tr>"
    "<th data-i18n=\"colId\">ID</th><th data-i18n=\"colProj\">PROJECT</th><th data-i18n=\"colHost\">HOST</th><th data-i18n=\"colRes\">RESULT</th><th data-i18n=\"colTime\">TIME</th>"
    "</tr></thead><tbody id=\"histBody\"><tr><td colspan=\"5\" class=\"empty\">NO HISTORY</td></tr></tbody></table>"
    "</div></section>",

    "<section id=\"t2\" class=\"tab\">"
    "<div class=\"grid2\">"
    "<div class=\"card\"><div class=\"card-h\"><span class=\"card-t\" data-i18n=\"totpCreate\">CREATE LOCAL OTP KEY</span></div>"
    "<div class=\"field\"><label data-i18n=\"vaultPath\">KEY FILE PATH</label><input type=\"text\" id=\"vPath\" value=\"/tmp/judecca.vault\"></div>"
    "<div class=\"field\"><label data-i18n=\"vaultLabel\">LABEL</label><input type=\"text\" id=\"vLabel\" value=\"judecca-prod\"></div>"
    "<div class=\"field\"><label data-i18n=\"vaultPin\">PIN</label><input type=\"password\" id=\"vPin\" placeholder=\"Enter PIN\"></div>"
    "<button type=\"button\" class=\"btn btn-red\" id=\"totpBtn\" data-i18n=\"initVault\">GENERATE OTP KEY &amp; QR</button>"
    "<div id=\"totpErr\" style=\"color:var(--red2);margin-top:10px;font-size:12px;\"></div>"
    "</div>"
    "<div class=\"card\"><div class=\"card-h\"><span class=\"card-t\" data-i18n=\"qrTitle\">AUTHENTICATOR QR CODE</span></div>"
    "<div class=\"qr-wrap\">"
    "<div class=\"qr-box\"><canvas id=\"qrCanvas\" width=\"220\" height=\"220\"></canvas></div>"
    "<div style=\"flex:1;min-width:220px;\">"
    "<div class=\"kv\"><span class=\"k\">OTPAUTH URI</span></div><div class=\"v\" id=\"qrUri\" style=\"margin-bottom:10px;\">-</div>"
    "<div class=\"kv\"><span class=\"k\">KEY SEED</span></div><div class=\"v\" id=\"qrSeed\">-</div>"
    "</div></div></div></div></section>",

    "<section id=\"t3\" class=\"tab\">"
    "<div class=\"card\"><div class=\"card-h\"><span class=\"card-t\" data-i18n=\"forgeTitle\">FORGE-BIND &amp; ONE-CLICK SHIELD BUILD</span></div>"
    "<div class=\"grid2\">"
    "<div class=\"field\"><label data-i18n=\"inPath\">INPUT SOURCE (.jud / .jds)</label><input type=\"text\" id=\"bIn\" placeholder=\"/path/to/app.jud\"></div>"
    "<div class=\"field\"><label data-i18n=\"outPath\">OUTPUT PATH</label><input type=\"text\" id=\"bOut\" placeholder=\"/tmp/app.bin\"></div>"
    "</div>"
    "<div class=\"field\"><label data-i18n=\"seedLbl\">FORGE SEED (64-HEX)</label><input type=\"text\" id=\"bSeed\" placeholder=\"Auto-filled from active share\"></div>"
    "<div class=\"checks\">"
    "<label><input type=\"checkbox\" id=\"cShield\" checked> --shield=max</label>"
    "<label><input type=\"checkbox\" id=\"cEnc\"> --enc-strings</label>"
    "<label><input type=\"checkbox\" id=\"cPrint\" checked> --print-result</label>"
    "</div>"
    "<div style=\"display:flex;gap:10px;margin-bottom:14px;\">"
    "<button type=\"button\" class=\"btn\" id=\"bindBtn\" data-i18n=\"runBind\">FORGE-BIND FILE</button>"
    "<button type=\"button\" class=\"btn btn-red\" id=\"buildBtn\" data-i18n=\"runBuild\">SHIELD BUILD</button>"
    "</div>"
    "<div class=\"out\" id=\"buildOut\">// READY</div>"
    "</div></section></main><script>",

    /* Compact Pure-JS ISO/IEC 18004 QR Code Generator (Byte mode, EC Level L, V1..V9) */
    "(function(){\n"
    "var GF_EXP=new Uint8Array(512),GF_LOG=new Uint8Array(256);\n"
    "(function(){var x=1;for(var i=0;i<255;i++){GF_EXP[i]=x;GF_LOG[x]=i;x<<=1;if(x&256)x^=285;}for(var i=255;i<512;i++)GF_EXP[i]=GF_EXP[i-255];})();\n"
    "function gfMul(a,b){return(a&&b)?GF_EXP[GF_LOG[a]+GF_LOG[b]]:0;}\n"
    "function rsGen(deg){var p=[1];for(var i=0;i<deg;i++){var q=[1,GF_EXP[i]],r=new Array(p.length+1).fill(0);for(var a=0;a<p.length;a++)for(var b=0;b<2;b++)r[a+b]^=gfMul(p[a],q[b]);p=r;}return p;}\n"
    "function rsRem(data,ecLen){var g=rsGen(ecLen),rem=new Uint8Array(ecLen);for(var i=0;i<data.length;i++){var f=data[i]^rem[0];for(var j=0;j<ecLen-1;j++)rem[j]=rem[j+1]^gfMul(g[j+1],f);rem[ecLen-1]=gfMul(g[ecLen],f);}return rem;}\n"
    "var VTAB=[null,[19,7,1],[34,10,1],[55,15,1],[80,20,1],[108,26,1],[68,18,2],[78,20,2],[97,24,2],[116,30,2]];\n"
    "var ALIGN=[null,[],[6,18],[6,22],[6,26],[6,30],[6,34],[6,22,38],[6,24,42],[6,26,46]];\n"
    "var VINFO={7:0x07C94,8:0x085BC,9:0x09A99};\n"
    "var FINFO=[0x77C4,0x72F3,0x7DAA,0x789D,0x662F,0x6318,0x6C41,0x6976];\n"
    "function qrEncode(str){\n"
    "  var bytes=new TextEncoder().encode(str),ver=0;\n"
    "  for(var v=1;v<=9;v++){if(bytes.length<=VTAB[v][0]*VTAB[v][2]-2){ver=v;break;}}\n"
    "  if(!ver)return null;\n"
    "  var dPer=VTAB[ver][0],ePer=VTAB[ver][1],nBlk=VTAB[ver][2],totD=dPer*nBlk;\n"
    "  var bits=[];function pb(v,n){for(var i=n-1;i>=0;i--)bits.push((v>>i)&1);}\n"
    "  pb(4,4);pb(bytes.length,8);for(var i=0;i<bytes.length;i++)pb(bytes[i],8);\n"
    "  for(var i=0;i<4&&bits.length<totD*8;i++)bits.push(0);\n"
    "  while(bits.length&7)bits.push(0);\n"
    "  var cw=[];for(var i=0;i<bits.length;i+=8){var b=0;for(var k=0;k<8;k++)b=(b<<1)|bits[i+k];cw.push(b);}\n"
    "  var pad=0;while(cw.length<totD){cw.push(pad?0x11:0xEC);pad^=1;}\n"
    "  var dBlks=[],eBlks=[];\n"
    "  for(var b=0;b<nBlk;b++){var sl=cw.slice(b*dPer,(b+1)*dPer);dBlks.push(sl);eBlks.push(rsRem(sl,ePer));}\n"
    "  var seq=[];for(var i=0;i<dPer;i++)for(var b=0;b<nBlk;b++)seq.push(dBlks[b][i]);\n"
    "  for(var i=0;i<ePer;i++)for(var b=0;b<nBlk;b++)seq.push(eBlks[b][i]);\n",

    "  var sz=ver*4+17,mat=[],res=[];\n"
    "  for(var r=0;r<sz;r++){mat.push(new Uint8Array(sz));res.push(new Uint8Array(sz));}\n"
    "  function setF(r,c,v){if(r>=0&&r<sz&&c>=0&&c<sz){mat[r][c]=v?1:0;res[r][c]=1;}}\n"
    "  function finder(r0,c0){for(var r=-1;r<=7;r++)for(var c=-1;c<=7;c++){var a=r>=0&&r<=6&&c>=0&&c<=6;var on=a&&(r==0||r==6||c==0||c==6||(r>=2&&r<=4&&c>=2&&c<=4));setF(r0+r,c0+c,on);}}\n"
    "  finder(0,0);finder(0,sz-7);finder(sz-7,0);\n"
    "  var ap=ALIGN[ver];\n"
    "  for(var i=0;i<ap.length;i++)for(var j=0;j<ap.length;j++){var cr=ap[i],cc=ap[j];if(res[cr][cc])continue;for(var dr=-2;dr<=2;dr++)for(var dc=-2;dc<=2;dc++)setF(cr+dr,cc+dc,Math.max(Math.abs(dr),Math.abs(dc))!=1);}\n"
    "  for(var i=8;i<sz-8;i++){if(!res[6][i])setF(6,i,(i&1)==0);if(!res[i][6])setF(i,6,(i&1)==0);}\n"
    "  setF(sz-8,8,1);\n"
    "  for(var i=0;i<9;i++){if(!res[8][i])res[8][i]=1;if(!res[i][8])res[i][8]=1;}\n"
    "  for(var i=0;i<8;i++){res[8][sz-1-i]=1;res[sz-1-i][8]=1;}\n"
    "  if(ver>=7){var vi=VINFO[ver];for(var i=0;i<18;i++){var bit=(vi>>i)&1,r=Math.floor(i/3),c=sz-11+(i%3);setF(r,c,bit);setF(c,r,bit);}}\n"
    "  var bi=0,totBits=seq.length*8,up=true;\n"
    "  for(var col=sz-1;col>0;col-=2){if(col==6)col--;for(var step=0;step<sz;step++){var r=up?(sz-1-step):step;for(var dc=0;dc<2;dc++){var c=col-dc;if(!res[r][c]){var v=0;if(bi<totBits)v=(seq[bi>>3]>>(7-(bi&7)))&1;mat[r][c]=v;bi++;}}}up=!up;}\n"
    "  function mCond(m,r,c){switch(m){case 0:return(r+c)%2==0;case 1:return r%2==0;case 2:return c%3==0;case 3:return(r+c)%3==0;case 4:return(Math.floor(r/2)+Math.floor(c/3))%2==0;case 5:return((r*c)%2+(r*c)%3)==0;case 6:return((r*c)%2+(r*c)%3)%2==0;default:return((r+c)%2+(r*c)%3)%2==0;}}\n"
    "  function applyFmt(g,m){var f=FINFO[m];for(var i=0;i<6;i++)g[8][i]=(f>>(14-i))&1;g[8][7]=(f>>8)&1;g[8][8]=(f>>7)&1;g[7][8]=(f>>6)&1;for(var i=0;i<6;i++)g[5-i][8]=(f>>(5-i))&1;for(var i=0;i<8;i++)g[8][sz-1-i]=(f>>i)&1;for(var i=0;i<7;i++)g[sz-7+i][8]=(f>>(14-i))&1;}\n"
    "  var bestM=0,bestP=1e9,bestG=null;\n"
    "  for(var m=0;m<8;m++){var g=[];for(var r=0;r<sz;r++){var row=new Uint8Array(sz);for(var c=0;c<sz;c++)row[c]=res[r][c]?mat[r][c]:(mat[r][c]^(mCond(m,r,c)?1:0));g.push(row);}applyFmt(g,m);var pen=0,dark=0;for(var r=0;r<sz;r++){var run=1;for(var c=0;c<sz;c++){dark+=g[r][c];if(c>0){if(g[r][c]==g[r][c-1])run++;else{if(run>=5)pen+=run-2;run=1;}}}if(run>=5)pen+=run-2;}for(var c=0;c<sz;c++){var run=1;for(var r=1;r<sz;r++){if(g[r][c]==g[r-1][c])run++;else{if(run>=5)pen+=run-2;run=1;}}if(run>=5)pen+=run-2;}pen+=Math.abs(Math.floor(dark*20/(sz*sz))-10)*10;if(pen<bestP){bestP=pen;bestM=m;bestG=g;}}\n"
    "  return bestG;\n"
    "}\n"
    "window.renderQR=function(canvas,text){var g=qrEncode(text);var ctx=canvas.getContext('2d');ctx.fillStyle='#fff';ctx.fillRect(0,0,canvas.width,canvas.height);if(!g)return false;var sz=g.length,q=4,tot=sz+q*2,sc=Math.max(2,Math.floor(canvas.width/tot)),ox=Math.floor((canvas.width-tot*sc)/2),oy=Math.floor((canvas.height-tot*sc)/2);ctx.fillStyle='#000';for(var r=0;r<sz;r++)for(var c=0;c<sz;c++)if(g[r][c])ctx.fillRect(ox+(c+q)*sc,oy+(r+q)*sc,sc,sc);return true;};\n"
    "})();\n",

    /* Application logic + JA/EN/KO i18n */
    "(function(){\n"
    "var I18N={\n"
    "  en:{tab1:'01 // LIVE 2FA APPROVALS',tab2:'02 // OTP AUTH & QR',tab3:'03 // FORGE-BIND & BUILD',authPrompt:'ADMIN TOKEN REQUIRED',apply:'APPLY',bridgeInfo:'2FA BRIDGE ENDPOINT',cliFlag:'CLI FLAG',ttlLbl:'REQUEST TTL',activeShare:'ACTIVE FORGE SHARE',copy:'COPY',pendingTitle:'PENDING BUILD APPROVALS',colId:'ID',colProj:'PROJECT',colHost:'HOST',colTtl:'TTL',colAct:'ACTION',histTitle:'RECENT APPROVAL LOG',colRes:'RESULT',colTime:'TIME',totpCreate:'CREATE LOCAL OTP KEY',vaultPath:'KEY FILE PATH',vaultLabel:'LABEL',vaultPin:'PIN',initVault:'GENERATE OTP KEY & QR',qrTitle:'AUTHENTICATOR QR CODE',forgeTitle:'FORGE-BIND & SHIELD BUILD',inPath:'INPUT SOURCE (.jud / .jds)',outPath:'OUTPUT PATH',seedLbl:'FORGE SEED (64-HEX)',runBind:'FORGE-BIND FILE',runBuild:'SHIELD BUILD',approve:'APPROVE',deny:'DENY',noPend:'No pending requests',noHist:'No approval history yet'},\n"
    "  ja:{tab1:'01 // リアルタイム 2FA 承認',tab2:'02 // OTP 認証 & QR',tab3:'03 // FORGE-BIND & ビルド',authPrompt:'管理トークンが必要です',apply:'適用',bridgeInfo:'2FA ブリッジ接続先',cliFlag:'CLI フラグ',ttlLbl:'有効期限 (TTL)',activeShare:'現在の Forge シード',copy:'コピー',pendingTitle:'承認待ちビルド要求',colId:'ID',colProj:'プロジェクト',colHost:'ホスト',colTtl:'残り時間',colAct:'操作',histTitle:'最近の承認履歴',colRes:'結果',colTime:'時刻',totpCreate:'ローカル OTP 鍵を作成',vaultPath:'鍵ファイルパス',vaultLabel:'ラベル',vaultPin:'PIN コード',initVault:'OTP 鍵 & QR を生成',qrTitle:'認証アプリ用 QR コード',forgeTitle:'FORGE-BIND & SHIELD ビルド',inPath:'入力ソース (.jud / .jds)',outPath:'出力パス',seedLbl:'Forge シード (64桁HEX)',runBind:'FORGE-BIND 実行',runBuild:'SHIELD ビルド実行',approve:'承認',deny:'拒否',noPend:'承認待ちのリクエストはありません',noHist:'承認履歴はまだありません'},\n"
    "  ko:{tab1:'01 // 실시간 2FA 승인',tab2:'02 // OTP 인증 & QR',tab3:'03 // FORGE-BIND & 빌드',authPrompt:'관리자 토큰 필요',apply:'적용',bridgeInfo:'2FA 브리지 주소',cliFlag:'CLI 플래그',ttlLbl:'요청 TTL',activeShare:'활성 Forge 시드',copy:'복사',pendingTitle:'대기 중인 빌드 승인 요청',colId:'ID',colProj:'프로젝트',colHost:'호스트',colTtl:'남은 시간',colAct:'처리',histTitle:'최근 승인 기록',colRes:'결과',colTime:'시각',totpCreate:'로컬 OTP 키 생성',vaultPath:'키 파일 경로',vaultLabel:'라벨',vaultPin:'암호 PIN',initVault:'OTP 키 & QR 생성',qrTitle:'인증 앱 QR 코드',forgeTitle:'FORGE-BIND & 보안 빌드',inPath:'입력 소스 (.jud / .jds)',outPath:'출력 경로',seedLbl:'Forge 시드 (64자리 HEX)',runBind:'소스 바인딩 실행',runBuild:'보안 빌드 실행',approve:'승인',deny:'거부',noPend:'대기 중인 요청이 없습니다',noHist:'승인 기록이 없습니다'}\n"
    "};\n"
    "var LANG='en',TOKEN='',ACTIVE_SHARE='';\n"
    "function readHashToken(){var h=location.hash||'';var m=h.match(/token=([A-Za-z0-9_-]+)/);if(m){TOKEN=m[1];try{history.replaceState(null,'',location.pathname+location.search);}catch(e){}}}\n"
    "readHashToken();\n"
    "function esc(s){return String(s).replace(/[&<>\"']/g,function(c){return{'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;',\"'\":'&#39;'}[c];});}\n"
    "function setLang(l){LANG=I18N[l]?l:'en';document.querySelectorAll('.lang-sw button').forEach(function(b){b.classList.toggle('active',b.dataset.lang===LANG);});document.querySelectorAll('[data-i18n]').forEach(function(el){var k=el.dataset.i18n;if(I18N[LANG][k])el.textContent=I18N[LANG][k];});}\n"
    "document.querySelectorAll('.lang-sw button').forEach(function(b){b.onclick=function(){setLang(b.dataset.lang);};});\n"
    "document.querySelectorAll('nav button').forEach(function(b){b.onclick=function(){document.querySelectorAll('nav button').forEach(function(x){x.classList.remove('active');});document.querySelectorAll('.tab').forEach(function(x){x.classList.remove('active');});b.classList.add('active');document.getElementById(b.dataset.tab).classList.add('active');};});\n",

    "function api(method,url,body){var opt={method:method,headers:{}};if(TOKEN)opt.headers['Authorization']='Bearer '+TOKEN;if(body!==undefined){opt.headers['Content-Type']='application/json';opt.body=JSON.stringify(body);}return fetch(url,opt);}\n"
    "document.getElementById('setTokBtn').onclick=function(){TOKEN=document.getElementById('manualTok').value.trim();document.getElementById('manualTok').value='';pollStatus();};\n"
    "document.getElementById('copyShareBtn').onclick=function(){if(ACTIVE_SHARE&&navigator.clipboard)navigator.clipboard.writeText(ACTIVE_SHARE);};\n"
    "window.actReq=function(kind,id){api('POST','/'+kind+'?id='+encodeURIComponent(id)).then(function(){pollStatus();});};\n"
    "function pollStatus(){\n"
    "  var ind=document.getElementById('connInd');\n"
    "  api('GET','/api/status').then(function(r){\n"
    "    if(r.status===401){ind.textContent='401 UNAUTH';ind.className='status-ind err';document.getElementById('authBar').classList.add('show');return null;}\n"
    "    document.getElementById('authBar').classList.remove('show');\n"
    "    return r.json();\n"
    "  }).then(function(d){\n"
    "    if(!d)return;\n"
    "    ind.textContent='ONLINE // '+d.port;ind.className='status-ind on';\n"
    "    ACTIVE_SHARE=d.share||'';\n"
    "    document.getElementById('shareVal').textContent=ACTIVE_SHARE;\n"
    "    document.getElementById('bridgeFlag').textContent='--2fa-discord '+(d.bind||'127.0.0.1')+':'+d.port;\n"
    "    document.getElementById('ttlVal').textContent=(d.ttl||300)+'s';\n"
    "    var seedEl=document.getElementById('bSeed');if(!seedEl.value&&ACTIVE_SHARE)seedEl.value=ACTIVE_SHARE;\n"
    "    var pb=document.getElementById('pendBody'),ps=d.pending||[];\n"
    "    document.getElementById('pendCount').textContent=String(ps.length);\n"
    "    if(!ps.length){pb.innerHTML='<tr><td colspan=\"5\" class=\"empty\">'+esc(I18N[LANG].noPend)+'</td></tr>';}\n"
    "    else{pb.innerHTML=ps.map(function(p){return '<tr><td>'+esc(p.id)+'</td><td>'+esc(p.project)+'</td><td>'+esc(p.host)+(p.peer_ip?' ('+esc(p.peer_ip)+')':'')+'</td><td>'+p.ttl_left+'s</td><td><button class=\"btn btn-ok btn-sm\" onclick=\"actReq(\\'approve\\',\\''+esc(p.id)+'\\')\">'+esc(I18N[LANG].approve)+'</button> <button class=\"btn btn-red btn-sm\" onclick=\"actReq(\\'deny\\',\\''+esc(p.id)+'\\')\">'+esc(I18N[LANG].deny)+'</button></td></tr>';}).join('');}\n"
    "    var hb=document.getElementById('histBody'),hs=d.history||[];\n"
    "    if(!hs.length){hb.innerHTML='<tr><td colspan=\"5\" class=\"empty\">'+esc(I18N[LANG].noHist)+'</td></tr>';}\n"
    "    else{hb.innerHTML=hs.map(function(h){var cls=h.action==='approved'?'tag tag-ok':'tag tag-deny';var t=new Date((h.ts||0)*1000).toLocaleTimeString();return '<tr><td>'+esc(h.id)+'</td><td>'+esc(h.project)+'</td><td>'+esc(h.host)+'</td><td><span class=\"'+cls+'\">'+esc(h.action)+'</span></td><td>'+esc(t)+'</td></tr>';}).join('');}\n"
    "  }).catch(function(){ind.textContent='OFFLINE';ind.className='status-ind err';});\n"
    "}\n"
    "document.getElementById('totpBtn').onclick=function(){\n"
    "  var errEl=document.getElementById('totpErr');errEl.textContent='';\n"
    "  api('POST','/api/totp-init',{vault:document.getElementById('vPath').value,label:document.getElementById('vLabel').value,pin:document.getElementById('vPin').value})\n"
    "  .then(function(r){return r.json();}).then(function(d){\n"
    "    if(!d.ok){errEl.textContent=d.error||'OTP key init failed';return;}\n"
    "    document.getElementById('qrUri').textContent=d.uri;\n"
    "    document.getElementById('qrSeed').textContent=d.seed;\n"
    "    window.renderQR(document.getElementById('qrCanvas'),d.uri);\n"
    "  }).catch(function(e){errEl.textContent=String(e);});\n"
    "};\n"
    "document.getElementById('bindBtn').onclick=function(){\n"
    "  var o=document.getElementById('buildOut');o.textContent='// RUNNING FORGE-BIND...';\n"
    "  api('POST','/api/forge-bind',{in:document.getElementById('bIn').value,out:document.getElementById('bOut').value,seed:document.getElementById('bSeed').value})\n"
    "  .then(function(r){return r.json();}).then(function(d){o.textContent=d.ok?('FORGE-BIND OK\\nfp = '+d.fp):('ERROR: '+(d.error||'failed'));}).catch(function(e){o.textContent='ERROR: '+e;});\n"
    "};\n"
    "document.getElementById('buildBtn').onclick=function(){\n"
    "  var o=document.getElementById('buildOut');o.textContent='// COMPILING...';\n"
    "  api('POST','/api/build',{in:document.getElementById('bIn').value,out:document.getElementById('bOut').value,seed:document.getElementById('bSeed').value,shield_max:document.getElementById('cShield').checked,enc_strings:document.getElementById('cEnc').checked,print_result:document.getElementById('cPrint').checked})\n"
    "  .then(function(r){return r.json();}).then(function(d){o.textContent='[exit='+d.rc+']\\n'+(d.output||'(no output)');}).catch(function(e){o.textContent='ERROR: '+e;});\n"
    "};\n"
    "pollStatus();setInterval(pollStatus,1000);\n"
    "})();</script></body></html>"
};

static void fir_gui_serve_index(int fd) {
    size_t total = 0;
    size_t n_chunks = sizeof(FIR_GUI_HTML_CHUNKS) / sizeof(FIR_GUI_HTML_CHUNKS[0]);
    for (size_t i = 0; i < n_chunks; i++) {
        total += strlen(FIR_GUI_HTML_CHUNKS[i]);
    }
    const char *csp =
        "Content-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; "
        "style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; "
        "base-uri 'none'; frame-ancestors 'none'; form-action 'none'\r\n";
    char hdr[1024];
    int n = snprintf(hdr, sizeof(hdr),
                     "HTTP/1.1 200 OK\r\n"
                     "Content-Type: text/html; charset=utf-8\r\n"
                     "Content-Length: %zu\r\n"
                     "X-Content-Type-Options: nosniff\r\n"
                     "X-Frame-Options: DENY\r\n"
                     "Referrer-Policy: no-referrer\r\n"
                     "Cache-Control: no-store\r\n"
                     "%s"
                     "Connection: close\r\n"
                     "\r\n",
                     total, csp);
    if (n > 0 && (size_t)n < sizeof(hdr)) {
        if (fir_gui_send_all(fd, hdr, (size_t)n) == 0) {
            for (size_t i = 0; i < n_chunks; i++) {
                if (fir_gui_send_all(fd, FIR_GUI_HTML_CHUNKS[i], strlen(FIR_GUI_HTML_CHUNKS[i])) != 0) {
                    break;
                }
            }
        }
    }
}

/* =========================================================================
 * Endpoint Handlers
 * ========================================================================= */

static void fir_gui_handle_request_2fa(int fd, FirGuiState *st, const char *headers,
                                       const char *hdr_end, const char *peer_ip, const char *body) {
    if (!(st->allow_open_requests && st->request_token[0] == '\0') &&
        !fir_gui_check_request_token(headers, hdr_end, st->request_token)) {
        fir_gui_send_json(fd, 401, "Unauthorized", "{\"error\":\"unauthorized\"}");
        return;
    }
    fir_gui_prune_expired(st);
    int slot = -1;
    for (int i = 0; i < FIR_GUI_MAX_PENDING; i++) {
        if (!st->pending[i].used) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        fir_gui_send_json(fd, 429, "Too Many Requests", "{\"error\":\"too_many_pending\"}");
        return;
    }

    uint8_t rnd[12];
    uint8_t psec[16];
    if (fir_2fa_urandom(rnd, sizeof(rnd)) != 0 || fir_2fa_urandom(psec, sizeof(psec)) != 0) {
        fir_2fa_memzero(rnd, sizeof(rnd));
        fir_2fa_memzero(psec, sizeof(psec));
        fir_gui_send_json(fd, 500, "Internal Server Error", "{\"error\":\"rng_failed\"}");
        return;
    }

    FirGuiPending *p = &st->pending[slot];
    memset(p, 0, sizeof(*p));
    fir_2fa_hex_encode(rnd, sizeof(rnd), p->id, sizeof(p->id));
    fir_2fa_hex_encode(psec, sizeof(psec), p->poll_secret, sizeof(p->poll_secret));
    fir_2fa_memzero(rnd, sizeof(rnd));
    fir_2fa_memzero(psec, sizeof(psec));
    snprintf(p->peer_ip, sizeof(p->peer_ip), "%s", (peer_ip && peer_ip[0]) ? peer_ip : "unknown");

    if (!body || fir_2fa_json_get_string(body, "project", p->project, sizeof(p->project)) != 0 || !p->project[0]) {
        snprintf(p->project, sizeof(p->project), "judecca");
    }
    if (!body || fir_2fa_json_get_string(body, "host", p->host, sizeof(p->host)) != 0 || !p->host[0]) {
        snprintf(p->host, sizeof(p->host), "localhost");
    }
    p->used = 1;
    p->state = 0;
    p->created = time(NULL);
    p->expires = p->created + (time_t)st->ttl;

    char eip[128];
    fir_gui_json_escape_ml(p->peer_ip, eip, sizeof(eip));
    char resp[256];
    snprintf(resp, sizeof(resp), "{\"id\":\"%s\",\"poll_secret\":\"%s\",\"peer_ip\":\"%s\",\"ttl\":%d}",
             p->id, p->poll_secret, eip, st->ttl);
    fir_gui_send_json(fd, 200, "OK", resp);
    fir_2fa_memzero(resp, sizeof(resp));
}

static void fir_gui_handle_poll_2fa(int fd, FirGuiState *st, const char *headers, const char *hdr_end, const char *query) {
    fir_gui_prune_expired(st);
    char id[64];
    if (fir_gui_query_param(query, "id", id, sizeof(id)) != 0) {
        fir_gui_send_json(fd, 400, "Bad Request", "{\"status\":\"bad_request\"}");
        return;
    }
    char poll_secret[128];
    poll_secret[0] = '\0';
    int has_secret = (fir_gui_query_param(query, "poll_secret", poll_secret, sizeof(poll_secret)) == 0 && poll_secret[0] != '\0');
    if (!has_secret) {
        has_secret = (fir_gui_get_header(headers, hdr_end, "X-Poll-Secret", poll_secret, sizeof(poll_secret)) == 1 && poll_secret[0] != '\0');
    }
    for (int i = 0; i < FIR_GUI_MAX_PENDING; i++) {
        FirGuiPending *p = &st->pending[i];
        if (p->used && fir_gui_ct_eq_str(p->id, id)) {
            {
                int sec_ok = (has_secret && fir_gui_ct_eq_str(p->poll_secret, poll_secret));
                fir_2fa_memzero(poll_secret, sizeof(poll_secret));
                if (!sec_ok) {
                    fir_gui_send_json(fd, 403, "Forbidden", "{\"status\":\"forbidden\"}");
                    return;
                }
            }
            if (p->state == 0) {
                fir_gui_send_json(fd, 202, "Accepted", "{\"status\":\"pending\"}");
                return;
            }
            if (p->state == 1) {
                char resp[160];
                snprintf(resp, sizeof(resp), "{\"status\":\"approved\",\"share\":\"%s\"}", st->share_hex);
                fir_2fa_memzero(p, sizeof(*p)); /* single-use: delete immediately */
                fir_gui_send_json(fd, 200, "OK", resp);
                fir_2fa_memzero(resp, sizeof(resp));
                return;
            }
            fir_2fa_memzero(p, sizeof(*p));
            fir_gui_send_json(fd, 403, "Forbidden", "{\"status\":\"denied\"}");
            return;
        }
    }
    fir_2fa_memzero(poll_secret, sizeof(poll_secret));
    fir_gui_send_json(fd, 404, "Not Found", "{\"status\":\"not_found\"}");
}

static void fir_gui_handle_decide_2fa(int fd, FirGuiState *st, const char *query, int approve) {
    fir_gui_prune_expired(st);
    char id[64];
    if (fir_gui_query_param(query, "id", id, sizeof(id)) != 0) {
        fir_gui_send_json(fd, 400, "Bad Request", "{\"error\":\"missing_id\"}");
        return;
    }
    for (int i = 0; i < FIR_GUI_MAX_PENDING; i++) {
        FirGuiPending *p = &st->pending[i];
        if (p->used && p->state == 0 && fir_gui_ct_eq_str(p->id, id)) {
            p->state = approve ? 1 : 2;
            const char *act = approve ? "approved" : "denied";
            fir_gui_push_history(st, p->id, p->project, p->host, act);
            char resp[128];
            snprintf(resp, sizeof(resp), "{\"ok\":true,\"status\":\"%s\",\"id\":\"%s\"}", act, p->id);
            fir_gui_send_json(fd, 200, "OK", resp);
            return;
        }
    }
    fir_gui_send_json(fd, 404, "Not Found", "{\"error\":\"not_found\"}");
}

static void fir_gui_handle_api_status(int fd, FirGuiState *st) {
    fir_gui_prune_expired(st);
    time_t now = time(NULL);

    size_t cap = 32768;
    char *buf = (char *)malloc(cap);
    if (!buf) {
        fir_gui_send_json(fd, 500, "Internal Server Error", "{\"error\":\"oom\"}");
        return;
    }
    size_t pos = 0;
    int wn = snprintf(buf + pos, cap - pos,
                      "{\"version\":\"1.4.13\",\"share\":\"%s\",\"bind\":\"%s\","
                      "\"port\":%d,\"ttl\":%d,\"pending\":[",
                      st->share_hex, st->bind_ip, st->port, st->ttl);
    fir_gui_buf_advance(&pos, cap, wn);

    int first = 1;
    for (int i = 0; i < FIR_GUI_MAX_PENDING && pos + 1024 < cap; i++) {
        FirGuiPending *p = &st->pending[i];
        if (p->used && p->state == 0) {
            char ep[512], eh[256], eip[128];
            fir_gui_json_escape_ml(p->project, ep, sizeof(ep));
            fir_gui_json_escape_ml(p->host, eh, sizeof(eh));
            fir_gui_json_escape_ml(p->peer_ip, eip, sizeof(eip));
            long left = (long)(p->expires - now);
            if (left < 0) left = 0;
            wn = snprintf(buf + pos, cap - pos,
                          "%s{\"id\":\"%s\",\"project\":\"%s\",\"host\":\"%s\",\"peer_ip\":\"%s\",\"ttl_left\":%ld}",
                          first ? "" : ",", p->id, ep, eh, eip, left);
            fir_gui_buf_advance(&pos, cap, wn);
            first = 0;
        }
    }
    wn = snprintf(buf + pos, cap - pos, "],\"history\":[");
    fir_gui_buf_advance(&pos, cap, wn);
    first = 1;
    for (int i = 0; i < st->history_count && pos + 1024 < cap; i++) {
        FirGuiHistory *h = &st->history[i];
        char ep[256], eh[256];
        fir_gui_json_escape_ml(h->project, ep, sizeof(ep));
        fir_gui_json_escape_ml(h->host, eh, sizeof(eh));
        wn = snprintf(buf + pos, cap - pos,
                      "%s{\"id\":\"%s\",\"project\":\"%s\",\"host\":\"%s\","
                      "\"action\":\"%s\",\"ts\":%lld}",
                      first ? "" : ",", h->id, ep, eh, h->action, (long long)h->ts);
        fir_gui_buf_advance(&pos, cap, wn);
        first = 0;
    }
    wn = snprintf(buf + pos, cap - pos, "]}");
    fir_gui_buf_advance(&pos, cap, wn);
    fir_gui_send_response(fd, 200, "OK", "application/json; charset=utf-8", NULL, buf, pos);
    fir_2fa_memzero(buf, cap);
    free(buf);
}

static void fir_gui_handle_totp_init(int fd, const char *body) {
    char vpath[512], label[128], pin[256];
    memset(vpath, 0, sizeof(vpath));
    memset(label, 0, sizeof(label));
    memset(pin, 0, sizeof(pin));

    if (!body ||
        fir_2fa_json_get_string(body, "vault", vpath, sizeof(vpath)) != 0 || !vpath[0] ||
        fir_2fa_json_get_string(body, "pin", pin, sizeof(pin)) != 0 || !pin[0]) {
        fir_2fa_memzero(pin, sizeof(pin));
        fir_gui_send_json(fd, 400, "Bad Request", "{\"ok\":false,\"error\":\"vault and pin required\"}");
        return;
    }
    if (!fir_gui_validate_path(vpath)) {
        fir_2fa_memzero(pin, sizeof(pin));
        fir_gui_send_json(fd, 400, "Bad Request", "{\"ok\":false,\"error\":\"invalid vault path\"}");
        return;
    }
    struct stat sb;
    if (lstat(vpath, &sb) == 0) {
        fir_2fa_memzero(pin, sizeof(pin));
        fir_gui_send_json(fd, 409, "Conflict", "{\"ok\":false,\"error\":\"vault already exists\"}");
        return;
    }
    if (fir_2fa_json_get_string(body, "label", label, sizeof(label)) != 0 || !label[0]) {
        snprintf(label, sizeof(label), "judecca");
    }

    char uri[512], seed[128];
    int rc = fir_2fa_init_vault(vpath, label, pin, uri, sizeof(uri), seed, sizeof(seed));
    fir_2fa_memzero(pin, sizeof(pin));
    if (rc != 0) {
        fir_2fa_memzero(uri, sizeof(uri));
        fir_2fa_memzero(seed, sizeof(seed));
        fir_gui_send_json(fd, 400, "Bad Request", "{\"ok\":false,\"error\":\"fir_2fa_init_vault failed\"}");
        return;
    }

    char ev[1024], eu[1024], es[256];
    fir_gui_json_escape_ml(vpath, ev, sizeof(ev));
    fir_gui_json_escape_ml(uri, eu, sizeof(eu));
    fir_gui_json_escape_ml(seed, es, sizeof(es));
    fir_2fa_memzero(uri, sizeof(uri));
    fir_2fa_memzero(seed, sizeof(seed));

    char resp[2560];
    snprintf(resp, sizeof(resp), "{\"ok\":true,\"vault\":\"%s\",\"uri\":\"%s\",\"seed\":\"%s\"}", ev, eu, es);
    fir_gui_send_json(fd, 200, "OK", resp);
    fir_2fa_memzero(eu, sizeof(eu));
    fir_2fa_memzero(es, sizeof(es));
    fir_2fa_memzero(resp, sizeof(resp));
}

static void fir_gui_handle_forge_bind(int fd, const char *body) {
    char in_p[512], out_p[512], seed[128];
    memset(in_p, 0, sizeof(in_p));
    memset(out_p, 0, sizeof(out_p));
    memset(seed, 0, sizeof(seed));
    if (!body ||
        fir_2fa_json_get_string(body, "in", in_p, sizeof(in_p)) != 0 || !in_p[0] ||
        fir_2fa_json_get_string(body, "out", out_p, sizeof(out_p)) != 0 || !out_p[0] ||
        fir_2fa_json_get_string(body, "seed", seed, sizeof(seed)) != 0 || !seed[0]) {
        fir_2fa_memzero(seed, sizeof(seed));
        fir_gui_send_json(fd, 400, "Bad Request", "{\"ok\":false,\"error\":\"in, out, and seed required\"}");
        return;
    }
    if (!fir_gui_validate_path(in_p) || !fir_gui_validate_path(out_p)) {
        fir_2fa_memzero(seed, sizeof(seed));
        fir_gui_send_json(fd, 400, "Bad Request", "{\"ok\":false,\"error\":\"invalid path\"}");
        return;
    }
    if (!fir_2fa_is_valid_hex64(seed)) {
        fir_2fa_memzero(seed, sizeof(seed));
        fir_gui_send_json(fd, 400, "Bad Request", "{\"ok\":false,\"error\":\"seed must be 64 hex characters\"}");
        return;
    }
    uint64_t fp = fir_forge_derive_fp(seed);
    fir_2fa_memzero(seed, sizeof(seed));
    if (fir_forge_bind_file(in_p, out_p, fp) != 0) {
        fir_gui_send_json(fd, 400, "Bad Request", "{\"ok\":false,\"error\":\"fir_forge_bind_file failed\"}");
        return;
    }
    char resp[128];
    snprintf(resp, sizeof(resp), "{\"ok\":true,\"fp\":\"0x%016llx\"}", (unsigned long long)fp);
    fir_gui_send_json(fd, 200, "OK", resp);
}

static void fir_gui_handle_build(int fd, FirGuiState *st, const char *body) {
    char in_p[512], out_p[512], seed[128];
    memset(in_p, 0, sizeof(in_p));
    memset(out_p, 0, sizeof(out_p));
    memset(seed, 0, sizeof(seed));

    if (!body ||
        fir_2fa_json_get_string(body, "in", in_p, sizeof(in_p)) != 0 || !in_p[0] ||
        fir_2fa_json_get_string(body, "out", out_p, sizeof(out_p)) != 0 || !out_p[0]) {
        fir_2fa_memzero(seed, sizeof(seed));
        fir_gui_send_json(fd, 400, "Bad Request", "{\"ok\":false,\"rc\":2,\"output\":\"in and out required\"}");
        return;
    }
    if (!fir_gui_validate_path(in_p) || !fir_gui_validate_path(out_p)) {
        fir_2fa_memzero(seed, sizeof(seed));
        fir_gui_send_json(fd, 400, "Bad Request", "{\"ok\":false,\"rc\":2,\"output\":\"invalid path\"}");
        return;
    }
    (void)fir_2fa_json_get_string(body, "seed", seed, sizeof(seed));
    if (seed[0] && !fir_2fa_is_valid_hex64(seed)) {
        fir_2fa_memzero(seed, sizeof(seed));
        fir_gui_send_json(fd, 400, "Bad Request", "{\"ok\":false,\"rc\":2,\"output\":\"seed must be 64 hex characters\"}");
        return;
    }
    int shield_max = fir_gui_json_get_bool(body, "shield_max", 0);
    int enc_strings = fir_gui_json_get_bool(body, "enc_strings", 0);
    int print_result = fir_gui_json_get_bool(body, "print_result", 0);

    char *argv[16];
    int ac = 0;
    argv[ac++] = st->self_exe;
    argv[ac++] = "build";
    argv[ac++] = in_p;
    argv[ac++] = "-o";
    argv[ac++] = out_p;
    if (shield_max) argv[ac++] = "--shield=max";
    if (enc_strings) argv[ac++] = "--enc-strings";
    if (print_result) argv[ac++] = "--print-result";
    argv[ac] = NULL;

    int pfd[2];
    if (pipe(pfd) != 0) {
        fir_2fa_memzero(seed, sizeof(seed));
        fir_gui_send_json(fd, 500, "Internal Server Error", "{\"ok\":false,\"rc\":1,\"output\":\"pipe failed\"}");
        return;
    }
    fir_gui_set_cloexec(pfd[0]);
    fir_gui_set_cloexec(pfd[1]);

    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        fir_2fa_memzero(seed, sizeof(seed));
        fir_gui_send_json(fd, 500, "Internal Server Error", "{\"ok\":false,\"rc\":1,\"output\":\"fork failed\"}");
        return;
    }
    if (pid == 0) {
        (void)setpgid(0, 0);
        (void)dup2(pfd[1], STDOUT_FILENO);
        (void)dup2(pfd[1], STDERR_FILENO);
        long maxfd = sysconf(_SC_OPEN_MAX);
        if (maxfd < 3 || maxfd > 4096) maxfd = 1024;
        for (int f = 3; f < (int)maxfd; f++) close(f);
        if (seed[0]) {
            (void)setenv("JUDECCA_FORGE_SEED", seed, 1);
            fir_2fa_memzero(seed, sizeof(seed));
        } else {
            (void)unsetenv("JUDECCA_FORGE_SEED");
        }
        execv(st->self_exe, argv);
        _exit(127);
    }

    (void)setpgid(pid, pid);
    close(pfd[1]);
    fir_2fa_memzero(seed, sizeof(seed));

    struct timespec t_start;
    clock_gettime(CLOCK_MONOTONIC, &t_start);
    int timed_out = 0;

    char *raw = (char *)malloc(32768);
    size_t raw_len = 0;
    if (raw) {
        for (;;) {
            struct timespec t_now;
            clock_gettime(CLOCK_MONOTONIC, &t_now);
            long elapsed_ms = (t_now.tv_sec - t_start.tv_sec) * 1000L +
                              (t_now.tv_nsec - t_start.tv_nsec) / 1000000L;
            long rem_ms = FIR_GUI_BUILD_TIMEOUT_MS - elapsed_ms;
            if (rem_ms <= 0) {
                timed_out = 1;
                (void)kill(-pid, SIGKILL);
                break;
            }
            struct pollfd pf;
            pf.fd = pfd[0];
            pf.events = POLLIN;
            pf.revents = 0;
            int pr = poll(&pf, 1, (int)rem_ms);
            if (pr < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (pr == 0) {
                timed_out = 1;
                (void)kill(-pid, SIGKILL);
                break;
            }
            if (raw_len + 1 >= 32768) {
                char drain[512];
                ssize_t dn = read(pfd[0], drain, sizeof(drain));
                if (dn < 0 && errno == EINTR) continue;
                if (dn <= 0) break;
                continue;
            }
            ssize_t n = read(pfd[0], raw + raw_len, 32767 - raw_len);
            if (n < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (n == 0) break;
            raw_len += (size_t)n;
        }
        if (timed_out && raw_len + 32 < 32768) {
            int tn = snprintf(raw + raw_len, 32768 - raw_len, "\n[build timed out after 60s]");
            fir_gui_buf_advance(&raw_len, 32768, tn);
        }
        raw[raw_len] = '\0';
    } else {
        (void)kill(-pid, SIGKILL);
    }
    close(pfd[0]);

    int wstatus = 0;
    while (waitpid(pid, &wstatus, 0) < 0 && errno == EINTR) {}
    int rc = timed_out ? 124 : (WIFEXITED(wstatus) ? WEXITSTATUS(wstatus) : 128);

    char *esc = (char *)malloc(65536);
    char *resp = (char *)malloc(66000);
    if (raw && esc && resp) {
        fir_gui_json_escape_ml(raw, esc, 65536);
        int rn = snprintf(resp, 66000, "{\"ok\":%s,\"rc\":%d,\"output\":\"%s\"}",
                          rc == 0 ? "true" : "false", rc, esc);
        if (rn > 0) {
            size_t rlen = ((size_t)rn >= 66000u) ? 65999u : (size_t)rn;
            fir_gui_send_response(fd, 200, "OK", "application/json; charset=utf-8", NULL, resp, rlen);
        }
    } else {
        fir_gui_send_json(fd, 500, "Internal Server Error", "{\"ok\":false,\"rc\":1,\"output\":\"oom\"}");
    }
    free(raw);
    free(esc);
    free(resp);
}

/* =========================================================================
 * HTTP Request Reader & Router
 * ========================================================================= */

static void fir_gui_handle_client(int cfd, FirGuiState *st, const char *sock_peer_ip) {
    struct timeval tv;
    tv.tv_sec = FIR_GUI_IO_TIMEOUT;
    tv.tv_usec = 0;
    (void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    char *buf = (char *)malloc(FIR_GUI_MAX_REQ_BUF + 1);
    if (!buf) return;
    buf[0] = '\0';
    size_t len = 0;
    char *hdr_end = NULL;
    size_t content_len = 0;
    size_t hdr_bytes = 0;

    struct timespec t_start;
    clock_gettime(CLOCK_MONOTONIC, &t_start);

    while (len < FIR_GUI_MAX_REQ_BUF) {
        struct timespec t_now;
        clock_gettime(CLOCK_MONOTONIC, &t_now);
        long elapsed_ms = (t_now.tv_sec - t_start.tv_sec) * 1000L +
                          (t_now.tv_nsec - t_start.tv_nsec) / 1000000L;
        long rem_ms = (long)FIR_GUI_IO_TIMEOUT * 1000L - elapsed_ms;
        if (rem_ms <= 0) {
            fir_gui_send_json(cfd, 408, "Request Timeout", "{\"error\":\"timeout\"}");
            goto cleanup;
        }
        struct pollfd pfd;
        pfd.fd = cfd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int pr = poll(&pfd, 1, (int)rem_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            goto cleanup;
        }
        if (pr == 0) {
            fir_gui_send_json(cfd, 408, "Request Timeout", "{\"error\":\"timeout\"}");
            goto cleanup;
        }

        ssize_t n = recv(cfd, buf + len, FIR_GUI_MAX_REQ_BUF - len, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            goto cleanup;
        }
        if (n == 0) break;
        if (memchr(buf + len, '\0', (size_t)n) != NULL) {
            fir_gui_send_json(cfd, 400, "Bad Request", "{\"error\":\"nul_in_request\"}");
            goto cleanup;
        }
        len += (size_t)n;
        buf[len] = '\0';

        if (!hdr_end) {
            hdr_end = strstr(buf, "\r\n\r\n");
            if (!hdr_end) {
                if (len > FIR_GUI_MAX_HDR) {
                    fir_gui_send_json(cfd, 431, "Request Header Fields Too Large",
                                      "{\"error\":\"headers_too_large\"}");
                    goto cleanup;
                }
            } else {
                hdr_bytes = (size_t)((hdr_end + 4) - buf);
                if (hdr_bytes > FIR_GUI_MAX_HDR) {
                    fir_gui_send_json(cfd, 431, "Request Header Fields Too Large",
                                      "{\"error\":\"headers_too_large\"}");
                    goto cleanup;
                }
                /* Strict Content-Length parsing (digits only, ERANGE, no duplicates) */
                int seen_cl = 0;
                const char *p = buf;
                while (p < hdr_end) {
                    const char *le = strstr(p, "\r\n");
                    if (!le || le > hdr_end) le = hdr_end;
                    size_t ll = (size_t)(le - p);
                    if (ll > 15 && fir_gui_strncasecmp(p, "Content-Length:", 15) == 0) {
                        if (seen_cl) {
                            fir_gui_send_json(cfd, 400, "Bad Request",
                                              "{\"error\":\"duplicate_content_length\"}");
                            goto cleanup;
                        }
                        const char *v = p + 15;
                        const char *ve = p + ll;
                        while (v < ve && (*v == ' ' || *v == '\t')) v++;
                        while (ve > v && (ve[-1] == ' ' || ve[-1] == '\t')) ve--;
                        if (v >= ve) {
                            fir_gui_send_json(cfd, 400, "Bad Request",
                                              "{\"error\":\"invalid_content_length\"}");
                            goto cleanup;
                        }
                        for (const char *d = v; d < ve; d++) {
                            if (!isdigit((unsigned char)*d)) {
                                fir_gui_send_json(cfd, 400, "Bad Request",
                                                  "{\"error\":\"invalid_content_length\"}");
                                goto cleanup;
                            }
                        }
                        char cl_tmp[32];
                        size_t cl_len = (size_t)(ve - v);
                        if (cl_len >= sizeof(cl_tmp)) {
                            fir_gui_send_json(cfd, 413, "Payload Too Large",
                                              "{\"error\":\"payload_too_large\"}");
                            goto cleanup;
                        }
                        memcpy(cl_tmp, v, cl_len);
                        cl_tmp[cl_len] = '\0';
                        errno = 0;
                        char *endp = NULL;
                        unsigned long cl = strtoul(cl_tmp, &endp, 10);
                        if (errno == ERANGE || !endp || *endp != '\0') {
                            fir_gui_send_json(cfd, 400, "Bad Request",
                                              "{\"error\":\"invalid_content_length\"}");
                            goto cleanup;
                        }
                        if (cl > FIR_GUI_MAX_BODY || hdr_bytes + cl > FIR_GUI_MAX_REQ_BUF) {
                            fir_gui_send_json(cfd, 413, "Payload Too Large",
                                              "{\"error\":\"payload_too_large\"}");
                            goto cleanup;
                        }
                        content_len = (size_t)cl;
                        seen_cl = 1;
                    }
                    if (le >= hdr_end) break;
                    p = le + 2;
                }
            }
        }
        if (hdr_end) {
            if (len >= hdr_bytes + content_len) break;
        }
    }

    if (!hdr_end) {
        fir_gui_send_json(cfd, 400, "Bad Request", "{\"error\":\"malformed_http\"}");
        goto cleanup;
    }
    if (len < hdr_bytes + content_len) {
        fir_gui_send_json(cfd, 400, "Bad Request", "{\"error\":\"truncated_body\"}");
        goto cleanup;
    }
    if (memchr(buf, '\0', len) != NULL) {
        fir_gui_send_json(cfd, 400, "Bad Request", "{\"error\":\"nul_in_request\"}");
        goto cleanup;
    }

    char method[16], raw_target[512];
    memset(method, 0, sizeof(method));
    memset(raw_target, 0, sizeof(raw_target));
    if (sscanf(buf, "%15s %511s", method, raw_target) != 2) {
        fir_gui_send_json(cfd, 400, "Bad Request", "{\"error\":\"bad_request_line\"}");
        goto cleanup;
    }

    char *qmark = strchr(raw_target, '?');
    const char *query = "";
    if (qmark) {
        *qmark = '\0';
        query = qmark + 1;
    }
    const char *path = raw_target;
    const char *first_crlf = strstr(buf, "\r\n");
    const char *headers = first_crlf ? (first_crlf + 2) : "";
    char *body = hdr_end + 4;
    body[content_len] = '\0';

    /* Strict Host, Origin, and Sec-Fetch-Site protection (DNS rebinding, smuggling & CSRF) */
    char host_hdr[128];
    int has_host = fir_gui_get_header(headers, hdr_end, "Host", host_hdr, sizeof(host_hdr));
    if (has_host == -3) {
        fir_gui_send_json(cfd, 400, "Bad Request", "{\"error\":\"duplicate_host\"}");
        goto cleanup;
    }
    if (has_host != 1 || !fir_gui_host_allowed(host_hdr, st)) {
        fir_gui_send_json(cfd, 403, "Forbidden", "{\"error\":\"forbidden_host\"}");
        goto cleanup;
    }

    char origin_hdr[256];
    int has_origin = fir_gui_get_header(headers, hdr_end, "Origin", origin_hdr, sizeof(origin_hdr));
    if (has_origin == -3) {
        fir_gui_send_json(cfd, 400, "Bad Request", "{\"error\":\"duplicate_origin\"}");
        goto cleanup;
    }
    if (has_origin == -2 ||
        (has_origin == 1 &&
         (fir_gui_strncasecmp(origin_hdr, "http://", 7) != 0 ||
          !fir_gui_host_allowed(origin_hdr + 7, st)))) {
        fir_gui_send_json(cfd, 403, "Forbidden", "{\"error\":\"forbidden_origin\"}");
        goto cleanup;
    }

    char sfs_hdr[64];
    int has_sfs = fir_gui_get_header(headers, hdr_end, "Sec-Fetch-Site", sfs_hdr, sizeof(sfs_hdr));
    if (has_sfs == -3) {
        fir_gui_send_json(cfd, 400, "Bad Request", "{\"error\":\"duplicate_fetch_site\"}");
        goto cleanup;
    }
    if (has_sfs == -2 ||
        (has_sfs == 1 &&
         fir_gui_strcasecmp(sfs_hdr, "same-origin") != 0 &&
         fir_gui_strcasecmp(sfs_hdr, "none") != 0)) {
        fir_gui_send_json(cfd, 403, "Forbidden", "{\"error\":\"forbidden_fetch_site\"}");
        goto cleanup;
    }

    /* Require Content-Type: application/json on POST /request and POST /api/ routes */
    if (strcmp(method, "POST") == 0 &&
        (strcmp(path, "/request") == 0 || strncmp(path, "/api/", 5) == 0)) {
        char ct_hdr[128];
        int has_ct = fir_gui_get_header(headers, hdr_end, "Content-Type", ct_hdr, sizeof(ct_hdr));
        int ct_ok = (has_ct == 1 &&
                     fir_gui_strncasecmp(ct_hdr, "application/json", 16) == 0 &&
                     (ct_hdr[16] == '\0' || ct_hdr[16] == ';' ||
                      ct_hdr[16] == ' ' || ct_hdr[16] == '\t'));
        if (!ct_ok) {
            fir_gui_send_json(cfd, 415, "Unsupported Media Type",
                              "{\"error\":\"content_type_must_be_json\"}");
            goto cleanup;
        }
    }

    /* Public endpoints */
    if (strcmp(method, "GET") == 0 && strcmp(path, "/") == 0) {
        fir_gui_serve_index(cfd);
        goto cleanup;
    }
    if (strcmp(method, "POST") == 0 && strcmp(path, "/request") == 0) {
        char eff_ip[64];
        fir_gui_effective_peer_ip(headers, hdr_end, sock_peer_ip, eff_ip, sizeof(eff_ip));
        fir_gui_handle_request_2fa(cfd, st, headers, hdr_end, eff_ip, body);
        goto cleanup;
    }
    if (strcmp(method, "GET") == 0 && strcmp(path, "/poll") == 0) {
        fir_gui_handle_poll_2fa(cfd, st, headers, hdr_end, query);
        goto cleanup;
    }

    /* Authenticated admin endpoints */
    int is_admin_route =
        (strcmp(method, "POST") == 0 && strcmp(path, "/approve") == 0) ||
        (strcmp(method, "POST") == 0 && strcmp(path, "/deny") == 0) ||
        (strcmp(method, "GET") == 0 && strcmp(path, "/api/status") == 0) ||
        (strcmp(method, "POST") == 0 && strcmp(path, "/api/totp-init") == 0) ||
        (strcmp(method, "POST") == 0 && strcmp(path, "/api/forge-bind") == 0) ||
        (strcmp(method, "POST") == 0 && strcmp(path, "/api/build") == 0);

    if (!is_admin_route) {
        fir_gui_send_json(cfd, 404, "Not Found", "{\"error\":\"not_found\"}");
        goto cleanup;
    }

    if (!fir_gui_check_auth(headers, st->admin_token)) {
        fir_gui_send_json(cfd, 401, "Unauthorized", "{\"error\":\"unauthorized\"}");
        goto cleanup;
    }

    if (strcmp(path, "/approve") == 0) {
        fir_gui_handle_decide_2fa(cfd, st, query, 1);
    } else if (strcmp(path, "/deny") == 0) {
        fir_gui_handle_decide_2fa(cfd, st, query, 0);
    } else if (strcmp(path, "/api/status") == 0) {
        fir_gui_handle_api_status(cfd, st);
    } else if (strcmp(path, "/api/totp-init") == 0) {
        fir_gui_handle_totp_init(cfd, body);
    } else if (strcmp(path, "/api/forge-bind") == 0) {
        fir_gui_handle_forge_bind(cfd, body);
    } else if (strcmp(path, "/api/build") == 0) {
        fir_gui_handle_build(cfd, st, body);
    }

cleanup:
    fir_2fa_memzero(buf, FIR_GUI_MAX_REQ_BUF);
    free(buf);
}

/* =========================================================================
 * CLI Entry Point: `judeccaFIR gui [--bind IP:PORT] [--port P] [--share-hex H] [--ttl S]`
 * ========================================================================= */

static int fir_cmd_gui(int argc, char **argv, const char *self_exe) {
    FirGuiState st;
    memset(&st, 0, sizeof(st));
    snprintf(st.bind_ip, sizeof(st.bind_ip), "127.0.0.1");
    st.port = 19455;
    st.ttl = 300;
    g_fir_gui_allow_abs_paths = 0;

    char cli_share_buf[128];
    memset(cli_share_buf, 0, sizeof(cli_share_buf));
    int has_cli_share = 0;
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--bind") == 0 && i + 1 < argc) {
            const char *b = argv[++i];
            const char *colon = strrchr(b, ':');
            if (colon) {
                size_t iplen = (size_t)(colon - b);
                if (iplen == 0 || iplen >= sizeof(st.bind_ip)) {
                    fir_2fa_memzero(cli_share_buf, sizeof(cli_share_buf));
                    fprintf(stderr, "error: invalid --bind address\n");
                    return 2;
                }
                memcpy(st.bind_ip, b, iplen);
                st.bind_ip[iplen] = '\0';
                st.port = atoi(colon + 1);
            } else {
                snprintf(st.bind_ip, sizeof(st.bind_ip), "%s", b);
            }
        } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            st.port = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--share-hex") == 0 && i + 1 < argc) {
            char *raw_arg = argv[++i];
            snprintf(cli_share_buf, sizeof(cli_share_buf), "%s", raw_arg);
            fir_2fa_memzero(raw_arg, strlen(raw_arg));
            has_cli_share = 1;
        } else if (strcmp(argv[i], "--ttl") == 0 && i + 1 < argc) {
            st.ttl = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--allow-abs-paths") == 0) {
            g_fir_gui_allow_abs_paths = 1;
        } else if (strcmp(argv[i], "--allow-open-requests") == 0) {
            st.allow_open_requests = 1;
        } else if (strcmp(argv[i], "--web") == 0) {
            /* already in web GUI mode; accept as defense-in-depth */
        } else if (strcmp(argv[i], "--lang") == 0 && i + 1 < argc) {
            ++i;
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            fir_2fa_memzero(cli_share_buf, sizeof(cli_share_buf));
            printf("usage: %s gui [--web] [--bind 127.0.0.1:19455] [--port 19455] [--share-hex <64-hex>] [--ttl 300] [--allow-abs-paths] [--allow-open-requests] [--lang ko|en|ja]\n",
                   self_exe ? self_exe : "judeccaFIR");
            return 0;
        } else {
            fir_2fa_memzero(cli_share_buf, sizeof(cli_share_buf));
            fprintf(stderr, "error: unknown gui option: %s\n", argv[i]);
            return 2;
        }
    }

    if (st.port < 1 || st.port > 65535) {
        fir_2fa_memzero(cli_share_buf, sizeof(cli_share_buf));
        fprintf(stderr, "error: invalid port %d\n", st.port);
        return 2;
    }
    if (st.ttl < 5) st.ttl = 5;
    if (st.ttl > 86400) st.ttl = 86400;

    /* Resolve self executable path for fork()+execv() */
    ssize_t rl = readlink("/proc/self/exe", st.self_exe, sizeof(st.self_exe) - 1);
    if (rl > 0) {
        st.self_exe[rl] = '\0';
    } else {
        snprintf(st.self_exe, sizeof(st.self_exe), "%s", self_exe ? self_exe : "judeccaFIR");
    }

    /* Share hex: CLI -> env -> /dev/urandom */
    const char *share_arg = has_cli_share ? cli_share_buf : NULL;
    if (!share_arg || !share_arg[0]) {
        share_arg = getenv("JUDECCA_2FA_SHARE_HEX");
    }
    if (share_arg && share_arg[0]) {
        if (!fir_2fa_is_valid_hex64(share_arg)) {
            fir_2fa_memzero(cli_share_buf, sizeof(cli_share_buf));
            fprintf(stderr, "error: --share-hex / JUDECCA_2FA_SHARE_HEX must be 64 hex characters\n");
            return 2;
        }
        memcpy(st.share_hex, share_arg, 65);
        fir_2fa_memzero(cli_share_buf, sizeof(cli_share_buf));
    } else {
        fir_2fa_memzero(cli_share_buf, sizeof(cli_share_buf));
        uint8_t sbytes[32];
        if (fir_2fa_urandom(sbytes, sizeof(sbytes)) != 0) {
            fprintf(stderr, "error: failed to read /dev/urandom for forge share\n");
            return 1;
        }
        fir_2fa_hex_encode(sbytes, sizeof(sbytes), st.share_hex, sizeof(st.share_hex));
        fir_2fa_memzero(sbytes, sizeof(sbytes));
    }

    /* Default-closed request token for POST /request authentication (H7) */
    const char *env_req_tok = getenv("JUDECCA_2FA_REQ_TOKEN");
    if (env_req_tok && env_req_tok[0] != '\0' && strlen(env_req_tok) <= 128) {
        snprintf(st.request_token, sizeof(st.request_token), "%s", env_req_tok);
    } else if (st.allow_open_requests) {
        fprintf(stderr, "[2fa-web] warning: --allow-open-requests enabled; POST /request does not require X-Request-Token\n");
    } else {
        uint8_t rbytes[16];
        if (fir_2fa_urandom(rbytes, sizeof(rbytes)) != 0) {
            fir_2fa_memzero(&st, sizeof(st));
            fprintf(stderr, "error: failed to read /dev/urandom for request token\n");
            return 1;
        }
        fir_2fa_hex_encode(rbytes, sizeof(rbytes), st.request_token, sizeof(st.request_token));
        fir_2fa_memzero(rbytes, sizeof(rbytes));
        fprintf(stderr, "[2fa-web] request token: %s (set JUDECCA_2FA_REQ_TOKEN on clients)\n", st.request_token);
    }

    /* Admin token: env -> /dev/urandom (128-bit = 32-hex) */
    const char *env_tok = getenv("JUDECCA_2FA_ADMIN_TOKEN");
    if (env_tok && strlen(env_tok) >= 16 && strlen(env_tok) <= 128) {
        snprintf(st.admin_token, sizeof(st.admin_token), "%s", env_tok);
    } else {
        uint8_t tbytes[16];
        if (fir_2fa_urandom(tbytes, sizeof(tbytes)) != 0) {
            fir_2fa_memzero(&st, sizeof(st));
            fprintf(stderr, "error: failed to read /dev/urandom for admin token\n");
            return 1;
        }
        fir_2fa_hex_encode(tbytes, sizeof(tbytes), st.admin_token, sizeof(st.admin_token));
        fir_2fa_memzero(tbytes, sizeof(tbytes));
    }

#ifdef SOCK_CLOEXEC
    int sfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
#else
    int sfd = socket(AF_INET, SOCK_STREAM, 0);
#endif
    if (sfd < 0) {
        perror("socket");
        fir_2fa_memzero(&st, sizeof(st));
        return 1;
    }
    fir_gui_set_cloexec(sfd);
    int one = 1;
    (void)setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)st.port);
    if (inet_pton(AF_INET, st.bind_ip, &addr.sin_addr) != 1) {
        fprintf(stderr, "error: invalid IPv4 bind address: %s\n", st.bind_ip);
        close(sfd);
        fir_2fa_memzero(&st, sizeof(st));
        return 2;
    }

    if (bind(sfd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        perror("bind");
        close(sfd);
        fir_2fa_memzero(&st, sizeof(st));
        return 1;
    }
    if (listen(sfd, 32) != 0) {
        perror("listen");
        close(sfd);
        fir_2fa_memzero(&st, sizeof(st));
        return 1;
    }

    g_fir_gui_stop = 0;
    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = fir_gui_on_signal;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    printf("[JUDECCA GUI] Control Center: http://%s:%d/#token=%s\n", st.bind_ip, st.port, st.admin_token);
    printf("[JUDECCA GUI] 2FA Bridge:     --2fa-discord %s:%d\n", st.bind_ip, st.port);
    printf("[JUDECCA GUI] Forge Share:    [redacted — view in authenticated Control Center]\n");
    fflush(stdout);

    while (!g_fir_gui_stop) {
        struct sockaddr_in cli;
        socklen_t clen = sizeof(cli);
        int cfd = accept(sfd, (struct sockaddr *)&cli, &clen);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        char peer_ip[64];
        if (!inet_ntop(AF_INET, &cli.sin_addr, peer_ip, sizeof(peer_ip))) {
            snprintf(peer_ip, sizeof(peer_ip), "unknown");
        }
        fir_gui_set_cloexec(cfd);
        fir_gui_handle_client(cfd, &st, peer_ip);
        close(cfd);
    }

    close(sfd);
    fir_2fa_memzero(&st, sizeof(st));
    return 0;
}
