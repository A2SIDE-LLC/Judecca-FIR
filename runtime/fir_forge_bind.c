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

#include <ctype.h>
#include <fcntl.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define FIR_FB_MARKER        "// @judecca-forge-bound"
#define FIR_FB_MARKER_LEN    23U
#define FIR_FB_HEADER_LINE   "// @judecca-forge-bound v1\n"
#define FIR_FB_MAX_FN_NAME   128U

/* --------------------------------------------------------------------------
 * Internal Hash / Mixing Primitives
 * -------------------------------------------------------------------------- */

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
    return (len >= FIR_FB_MARKER_LEN && memcmp(src, FIR_FB_MARKER, FIR_FB_MARKER_LEN) == 0);
}

/* Core symmetric XOR transform used by both bind (is_bind=1) and unbind (is_bind=0). */
static int fir_fb_transform_file(const char *in_path, const char *out_path, uint64_t build_fp, int is_bind, int use_excl) {
    if (!in_path || !out_path) return -1;

    size_t src_len = 0;
    char *src = fir_fb_read_file(in_path, &src_len);
    if (!src) return -1;

    FirFbBuf out;
    fir_fb_buf_init(&out);
    if (!fir_fb_buf_reserve(&out, src_len + 64U)) {
        free(src);
        return -1;
    }

    size_t i = 0;
    int has_marker = fir_fb_has_marker(src, src_len);

    if (is_bind) {
        if (!has_marker) {
            fir_fb_buf_append_cstr(&out, FIR_FB_HEADER_LINE);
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
                    uint32_t mask = fir_fb_lit_mask(build_fp, cur_fn, lit_idx);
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
    uint64_t k0 = fir_fb_splitmix64(
        seed ^ ((uint64_t)idx * 0x9e3779b97f4a7c15ULL) ^ 0x535452454e4331ULL
    );

    char hdr[160];
    int hn = snprintf(hdr, sizeof(hdr),
        "static const char *fir_dec_str_%zu(void) {\n"
        "    static const uint8_t enc[%zu] = {",
        idx, total);
    if (hn > 0) fir_fb_buf_append(helpers, hdr, (size_t)hn);

    uint64_t st = k0;
    for (size_t i = 0; i < total; ++i) {
        st = st * 6364136223846793005ULL + 1442695040888963407ULL;
        uint8_t kb = (uint8_t)(st >> 56);
        uint8_t plain = (i < raw_len) ? raw[i] : 0U;
        uint8_t cipher = plain ^ kb;
        char cell[16];
        int cn = snprintf(cell, sizeof(cell), "%s0x%02xU%s",
                          (i % 12U == 0U) ? "\n        " : " ",
                          (unsigned int)cipher,
                          (i + 1U < total) ? "," : "");
        if (cn > 0) fir_fb_buf_append(helpers, cell, (size_t)cn);
    }

    char body[1024];
    int bn = snprintf(body, sizeof(body),
        "\n    };\n"
        "    static char buf[%zu];\n"
        "    static int done = 0;\n"
        "    if (__atomic_load_n(&done, __ATOMIC_ACQUIRE) != 2) {\n"
        "        int expected = 0;\n"
        "        if (__atomic_compare_exchange_n(&done, &expected, 1, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {\n"
        "            volatile uint64_t st = 0x%016llxULL;\n"
        "            for (size_t i = 0; i < %zuU; ++i) {\n"
        "                uint64_t s = st;\n"
        "                s = s * 6364136223846793005ULL + 1442695040888963407ULL;\n"
        "                st = s;\n"
        "                buf[i] = (char)(enc[i] ^ (uint8_t)(s >> 56));\n"
        "            }\n"
        "            __atomic_store_n(&done, 2, __ATOMIC_RELEASE);\n"
        "        } else {\n"
        "            while (__atomic_load_n(&done, __ATOMIC_ACQUIRE) != 2) {}\n"
        "        }\n"
        "    }\n"
        "    return buf;\n"
        "}\n\n",
        total, (unsigned long long)k0, total);
    if (bn > 0) fir_fb_buf_append(helpers, body, (size_t)bn);
}

/* Match `_st[_sp++] = (uint64_t)(uintptr_t)` immediately before a `"` literal.
 * Checks backwards from `quote_pos` in `src`. */
static int fir_fb_match_vm_str_push(const char *src, size_t quote_pos) {
    size_t p = quote_pos;
    while (p > 0 && (src[p - 1U] == ' ' || src[p - 1U] == '\t')) p--;
    const char *pat = "(uint64_t)(uintptr_t)";
    size_t pat_len = strlen(pat);
    if (p < pat_len) return 0;
    if (memcmp(src + p - pat_len, pat, pat_len) != 0) return 0;
    p -= pat_len;
    while (p > 0 && (src[p - 1U] == ' ' || src[p - 1U] == '\t')) p--;
    if (p == 0 || src[p - 1U] != '=') return 0;
    p--;
    while (p > 0 && (src[p - 1U] == ' ' || src[p - 1U] == '\t')) p--;
    const char *lhs = "_st[_sp++]";
    size_t lhs_len = strlen(lhs);
    if (p < lhs_len) return 0;
    return (memcmp(src + p - lhs_len, lhs, lhs_len) == 0);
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
        "\n/* JUDECCA Compile-Time Encrypted String Decoders (--enc-strings) */\n"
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
