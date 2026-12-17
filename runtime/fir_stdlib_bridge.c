/* Judecca Self-Host Standard Library Bridge & Native Build/Run Driver
 *
 * Included by runtime/selfhost_driver.c.
 * Uses pure-JUDECCA compiler-self/fir_stdlib_self.jud entrypoints:
 *   - judecca_fn_fir_stdlib_hostcall_table(isa_seed) -> 48B (24 LE u16 IDs)
 *   - judecca_fn_fir_stdlib_mask_f64_bits(bits, key16, slot, isa_seed) -> u64
 * and compiles normalized .jud programs (u8/u16/u32/u64 + $hc<id,argc>) into
 * real native ELF64 executables with zero Rust dependency.
 */

#include <fcntl.h>
#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif

extern void judecca_fn_fir_stdlib_hostcall_table(void) __attribute__((weak));
extern void judecca_fn_fir_stdlib_mask_f64_bits(void) __attribute__((weak));

static int fir_stdlib_derive_table(uint64_t isa_seed, uint16_t out_ids[24]) {
    if (judecca_fn_fir_stdlib_hostcall_table == NULL) {
        fprintf(stderr, "fir_stdlib_hostcall_table is not linked in this binary\n");
        return 1;
    }
    NativeMemoryContext ctx;
    ctx_init(&ctx);
    JudeccaRet r = call_judecca_1((void *)judecca_fn_fir_stdlib_hostcall_table, &ctx, isa_seed);
    if (r.rdx != 0) {
        fprintf(stderr, "fir_stdlib_hostcall_table trapped: rdx=0x%llx\n",
                (unsigned long long)r.rdx);
        ctx_destroy(&ctx);
        return 1;
    }
    MemSlot *slot = ctx_resolve(&ctx, r.rax);
    if (!slot || slot->len != 48) {
        fprintf(stderr, "fir_stdlib_hostcall_table invalid result (len=%zu)\n",
                slot ? slot->len : 0);
        ctx_destroy(&ctx);
        return 1;
    }
    for (int i = 0; i < 24; i++) {
        out_ids[i] = (uint16_t)slot->data[i * 2] | ((uint16_t)slot->data[i * 2 + 1] << 8);
    }
    ctx_destroy(&ctx);
    return 0;
}

static int fir_stdlib_resolve_abs(const char *cand, char *out_path, size_t cap) {
    struct stat st;
    if (!cand || cand[0] == '\0' || stat(cand, &st) != 0) return -1;
    if (cand[0] == '/') {
        snprintf(out_path, cap, "%s", cand);
        return 0;
    }
    char cwd[2048];
    if (getcwd(cwd, sizeof(cwd)) != NULL) {
        snprintf(out_path, cap, "%s/%s", cwd, cand);
        return 0;
    }
    snprintf(out_path, cap, "%s", cand);
    return 0;
}

static int fir_stdlib_locate_rt_c(char *out_path, size_t cap) {
    const char *env = getenv("JUDECCA_STDLIB_RT_C");
    if (fir_stdlib_resolve_abs(env, out_path, cap) == 0) return 0;
    const char *this_file = __FILE__;
    const char *slash = strrchr(this_file, '/');
    if (slash) {
        char tmp[4096];
        size_t dir_len = (size_t)(slash - this_file);
        if (dir_len + 20 < sizeof(tmp)) {
            memcpy(tmp, this_file, dir_len);
            snprintf(tmp + dir_len, sizeof(tmp) - dir_len, "/fir_stdlib_rt.c");
            if (fir_stdlib_resolve_abs(tmp, out_path, cap) == 0) return 0;
        }
    }
    static const char *cands[] = {
        "runtime/fir_stdlib_rt.c",
        "../runtime/fir_stdlib_rt.c",
        "../../runtime/fir_stdlib_rt.c",
        "fir_stdlib_rt.c",
        NULL
    };
    for (int i = 0; cands[i]; i++) {
        if (fir_stdlib_resolve_abs(cands[i], out_path, cap) == 0) return 0;
    }
    return -1;
}

/* --- .jud Tokenizer & C99 AOT Lowering (supports u8/u16/u32/u64 + $hc<id,argc>) --- */

typedef enum {
    JTOK_EOF = 0,
    JTOK_NUM,
    JTOK_IDENT,
    JTOK_COLON_IDENT, /* :name */
    JTOK_HC,          /* $hc<id,argc> */
    JTOK_STR,         /* "..." */
    JTOK_PERCENT,     /* % */
    JTOK_SEMI,        /* ; */
    JTOK_LBRACK,      /* [ */
    JTOK_RBRACK,      /* ] */
    JTOK_DCOLON,      /* :: */
    JTOK_COLON,       /* : */
    JTOK_ARROW,       /* -> */
    JTOK_QBRACE,      /* ?{ */
    JTOK_HBRACE,      /* #{ */
    JTOK_EBRACE,      /* }:{ */
    JTOK_LBRACE,      /* { */
    JTOK_RBRACE,      /* } */
    JTOK_OP,          /* + - * / % & | ^ << >> = != < <= > >= ! */
} JTokKind;

typedef struct {
    JTokKind kind;
    const char *ptr;
    size_t len;
    uint64_t num;
    uint8_t hc_id;
    uint8_t hc_argc;
} JTok;

typedef struct {
    JTok *items;
    size_t count;
    size_t cap;
} JTokVec;

static void jtv_push(JTokVec *v, JTok t) {
    if (v->count >= v->cap) {
        size_t ncap = v->cap ? v->cap * 2 : 1024;
        v->items = (JTok *)realloc(v->items, ncap * sizeof(JTok));
        if (!v->items) { perror("realloc"); exit(1); }
        v->cap = ncap;
    }
    v->items[v->count++] = t;
}

static int jtok_is_ident_start(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}
static int jtok_is_ident_char(char c) {
    return jtok_is_ident_start(c) || (c >= '0' && c <= '9');
}

static int jud_tokenize(const char *src, size_t len, JTokVec *out) {
    memset(out, 0, sizeof(*out));
    size_t i = 0;
    while (i < len) {
        char c = src[i];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') { i++; continue; }
        if (c == '/' && i + 1 < len && src[i + 1] == '/') {
            i += 2;
            while (i < len && src[i] != '\n') i++;
            continue;
        }
        JTok t;
        memset(&t, 0, sizeof(t));
        t.ptr = src + i;
        if (c == '"') {
            size_t p = i + 1;
            while (p < len && src[p] != '"') {
                if (src[p] == '\\') {
                    if (p + 1 >= len) {
                        fprintf(stderr, "jud_tokenize: unterminated string escape at offset %zu\n", i);
                        free(out->items);
                        out->items = NULL;
                        return 1;
                    }
                    p += 2;
                } else {
                    p++;
                }
            }
            if (p >= len) {
                fprintf(stderr, "jud_tokenize: unterminated string literal at offset %zu\n", i);
                free(out->items);
                out->items = NULL;
                return 1;
            }
            p++;
            t.kind = JTOK_STR;
            t.ptr = src + i;
            t.len = p - i;
            jtv_push(out, t);
            i = p;
            continue;
        }
        if (c == '$' && i + 4 < len && memcmp(src + i, "$hc<", 4) == 0) {
            size_t p = i + 4;
            size_t id_start = p;
            uint64_t id = 0, argc = 0;
            while (p < len && src[p] >= '0' && src[p] <= '9') {
                id = id * 10 + (uint64_t)(src[p++] - '0');
                if (id > 255) {
                    fprintf(stderr, "jud_tokenize: $hc id exceeds 255 at offset %zu\n", i);
                    free(out->items);
                    out->items = NULL;
                    return 1;
                }
            }
            if (p == id_start || p >= len || src[p] != ',') {
                free(out->items);
                out->items = NULL;
                return 1;
            }
            p++;
            size_t argc_start = p;
            while (p < len && src[p] >= '0' && src[p] <= '9') {
                argc = argc * 10 + (uint64_t)(src[p++] - '0');
                if (argc > 5) {
                    fprintf(stderr, "jud_tokenize: $hc argc exceeds 5 at offset %zu\n", i);
                    free(out->items);
                    out->items = NULL;
                    return 1;
                }
            }
            if (p == argc_start || p >= len || src[p] != '>') {
                free(out->items);
                out->items = NULL;
                return 1;
            }
            p++;
            t.kind = JTOK_HC;
            t.len = p - i;
            t.hc_id = (uint8_t)id;
            t.hc_argc = (uint8_t)argc;
            jtv_push(out, t);
            i = p;
            continue;
        }
        if (c == '}' && i + 2 < len && src[i + 1] == ':' && src[i + 2] == '{') {
            t.kind = JTOK_EBRACE; t.len = 3; jtv_push(out, t); i += 3; continue;
        }
        if (c == '?' && i + 1 < len && src[i + 1] == '{') {
            t.kind = JTOK_QBRACE; t.len = 2; jtv_push(out, t); i += 2; continue;
        }
        if (c == '#' && i + 1 < len && src[i + 1] == '{') {
            t.kind = JTOK_HBRACE; t.len = 2; jtv_push(out, t); i += 2; continue;
        }
        if (c == ':' && i + 1 < len && src[i + 1] == ':') {
            t.kind = JTOK_DCOLON; t.len = 2; jtv_push(out, t); i += 2; continue;
        }
        if (c == '-' && i + 1 < len && src[i + 1] == '>') {
            t.kind = JTOK_ARROW; t.len = 2; jtv_push(out, t); i += 2; continue;
        }
        if (c == ':' && i + 1 < len && jtok_is_ident_start(src[i + 1])) {
            size_t p = i + 1;
            while (p < len && jtok_is_ident_char(src[p])) p++;
            size_t fn_len = p - (i + 1);
            if (fn_len > 127) {
                fprintf(stderr, "jud_tokenize: :fn name length (%zu) exceeds 127 chars at offset %zu\n",
                        fn_len, i);
                free(out->items);
                out->items = NULL;
                return 1;
            }
            t.kind = JTOK_COLON_IDENT;
            t.ptr = src + i + 1;
            t.len = fn_len;
            jtv_push(out, t);
            i = p;
            continue;
        }
        if (c >= '0' && c <= '9') {
            size_t p = i;
            uint64_t val = 0;
            if (c == '0' && p + 1 < len && (src[p + 1] == 'x' || src[p + 1] == 'X')) {
                p += 2;
                while (p < len) {
                    char h = src[p];
                    if (h >= '0' && h <= '9') val = (val << 4) | (uint64_t)(h - '0');
                    else if (h >= 'a' && h <= 'f') val = (val << 4) | (uint64_t)(h - 'a' + 10);
                    else if (h >= 'A' && h <= 'F') val = (val << 4) | (uint64_t)(h - 'A' + 10);
                    else if (h == '_') {}
                    else break;
                    p++;
                }
            } else {
                while (p < len && ((src[p] >= '0' && src[p] <= '9') || src[p] == '_')) {
                    if (src[p] != '_') val = val * 10ULL + (uint64_t)(src[p] - '0');
                    p++;
                }
            }
            t.kind = JTOK_NUM;
            t.len = p - i;
            t.num = val;
            jtv_push(out, t);
            i = p;
            continue;
        }
        if (jtok_is_ident_start(c)) {
            size_t p = i;
            while (p < len && jtok_is_ident_char(src[p])) p++;
            size_t id_len = p - i;
            if (id_len > 63) {
                fprintf(stderr, "jud_tokenize: identifier length (%zu) exceeds 63 chars at offset %zu\n",
                        id_len, i);
                free(out->items);
                out->items = NULL;
                return 1;
            }
            t.kind = JTOK_IDENT;
            t.len = id_len;
            jtv_push(out, t);
            i = p;
            continue;
        }
        if (c == '%' && (out->count == 0)) {
            t.kind = JTOK_PERCENT; t.len = 1; jtv_push(out, t); i++; continue;
        }
        if (c == ';') { t.kind = JTOK_SEMI; t.len = 1; jtv_push(out, t); i++; continue; }
        if (c == '[') { t.kind = JTOK_LBRACK; t.len = 1; jtv_push(out, t); i++; continue; }
        if (c == ']') { t.kind = JTOK_RBRACK; t.len = 1; jtv_push(out, t); i++; continue; }
        if (c == ':') { t.kind = JTOK_COLON; t.len = 1; jtv_push(out, t); i++; continue; }
        if (c == '{') { t.kind = JTOK_LBRACE; t.len = 1; jtv_push(out, t); i++; continue; }
        if (c == '}') { t.kind = JTOK_RBRACE; t.len = 1; jtv_push(out, t); i++; continue; }
        if ((c == '<' || c == '>' || c == '!') && i + 1 < len && (src[i + 1] == '=' || src[i + 1] == c)) {
            if (!(c == '!' && src[i + 1] == '!')) {
                t.kind = JTOK_OP; t.len = 2; jtv_push(out, t); i += 2; continue;
            }
        }
        if (c == '+' || c == '-' || c == '*' || c == '/' || c == '%' ||
            c == '&' || c == '|' || c == '^' || c == '=' || c == '<' ||
            c == '>' || c == '!') {
            t.kind = JTOK_OP; t.len = 1; jtv_push(out, t); i++; continue;
        }
        fprintf(stderr, "jud_tokenize: unexpected char '%c' (0x%02x) at offset %zu\n",
                c, (unsigned char)c, i);
        free(out->items);
        out->items = NULL;
        return 1;
    }
    JTok eof;
    memset(&eof, 0, sizeof(eof));
    eof.kind = JTOK_EOF;
    jtv_push(out, eof);
    return 0;
}

static int jtok_eq(const JTok *t, const char *s) {
    size_t sl = strlen(s);
    return t->len == sl && memcmp(t->ptr, s, sl) == 0;
}

typedef struct {
    char name[128];
    char params[16][64];
    int argc;
    int has_ret;
    size_t body_start;
    size_t body_end; /* exclusive, index of matching '}' */
} JFnInfo;

typedef struct {
    char names[256][64];
    int count;
} JNameSet;

static int jns_add(JNameSet *s, const char *p, size_t len) {
    if (len == 0 || len >= 64) {
        fprintf(stderr, "jud_compile_to_c99: local variable name length out of range (1..63)\n");
        return -1;
    }
    for (int i = 0; i < s->count; i++) {
        if (strlen(s->names[i]) == len && memcmp(s->names[i], p, len) == 0) return 0;
    }
    if (s->count >= 256) {
        fprintf(stderr, "jud_compile_to_c99: too many local variables (max 256)\n");
        return -1;
    }
    memcpy(s->names[s->count], p, len);
    s->names[s->count][len] = '\0';
    s->count++;
    return 0;
}

static int jns_contains(const JNameSet *s, const char *p, size_t len) {
    if (!s || len == 0) return 0;
    for (int i = 0; i < s->count; i++) {
        if (strlen(s->names[i]) == len && memcmp(s->names[i], p, len) == 0) return 1;
    }
    return 0;
}

static void sb_appendf(StrBuf *sb, const char *fmt, ...) {
    char tmp[1024];
    va_list ap, ap2;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n <= 0) {
        va_end(ap2);
        return;
    }
    if ((size_t)n < sizeof(tmp)) {
        va_end(ap2);
        sb_append(sb, tmp, (size_t)n);
        return;
    }
    char *dyn = (char *)malloc((size_t)n + 1);
    if (!dyn) {
        va_end(ap2);
        return;
    }
    int n2 = vsnprintf(dyn, (size_t)n + 1, fmt, ap2);
    va_end(ap2);
    if (n2 > 0) {
        sb_append(sb, dyn, (size_t)n2);
    }
    free(dyn);
}

static int jud_hex_nibble(unsigned char c) {
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return (int)(c - 'A' + 10);
    return -1;
}

static void jud_sb_append_c_str_byte(StrBuf *out, unsigned char b) {
    if (b == '\\') {
        sb_append_cstr(out, "\\\\");
    } else if (b == '"') {
        sb_append_cstr(out, "\\\"");
    } else if (b == '?') {
        /* Escape '?' -> '\?' so '??/' and any C99/C11 Phase-1 trigraph can never form! */
        sb_append_cstr(out, "\\?");
    } else if (b == '\n') {
        sb_append_cstr(out, "\\n");
    } else if (b == '\r') {
        sb_append_cstr(out, "\\r");
    } else if (b == '\t') {
        sb_append_cstr(out, "\\t");
    } else if (b < 0x20 || b >= 0x7F) {
        char oct[8];
        snprintf(oct, sizeof(oct), "\\%03o", (unsigned)b);
        sb_append_cstr(out, oct);
    } else {
        char raw = (char)b;
        sb_append(out, &raw, 1);
    }
}

static int g_fir_shield_guard_on;
static uint8_t g_fir_shield_seed[32];
static int g_fir_shield_seed_set;

static int jns_find(const JNameSet *s, const char *p, size_t len) {
    if (!s || len == 0) return -1;
    for (int i = 0; i < s->count; i++) {
        if (strlen(s->names[i]) == len && memcmp(s->names[i], p, len) == 0) return i;
    }
    return -1;
}

static int fir_shield_parse_hex32(const char *hex, uint8_t out[32]) {
    if (!hex || strlen(hex) != 64) return -1;
    for (int i = 0; i < 32; i++) {
        int hi = jud_hex_nibble((unsigned char)hex[i * 2]);
        int lo = jud_hex_nibble((unsigned char)hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static int fir_shield_ensure_seed(void) {
    if (g_fir_shield_seed_set) return 0;
    const char *env = getenv("JUDECCA_FORGE_SEED");
    const char *env_name = "JUDECCA_FORGE_SEED";
    if (!env || env[0] == '\0') {
        env = getenv("FIR_SEED");
        env_name = "FIR_SEED";
    }
    if (env && env[0] != '\0') {
        if (fir_shield_parse_hex32(env, g_fir_shield_seed) != 0) {
            fprintf(stderr, "judecca-selfhost: %s must be exactly 64 hex characters\n", env_name);
            return -1;
        }
        g_fir_shield_seed_set = 1;
        return 0;
    }
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "judecca-selfhost: failed to open /dev/urandom for --shield=max seed: %s\n",
                strerror(errno));
        return -1;
    }
    size_t got = 0;
    while (got < 32) {
        ssize_t r = read(fd, g_fir_shield_seed + got, 32 - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            fprintf(stderr, "judecca-selfhost: failed reading /dev/urandom for --shield=max seed: %s\n",
                    strerror(errno));
            close(fd);
            return -1;
        }
        if (r == 0) {
            fprintf(stderr, "judecca-selfhost: unexpected EOF reading /dev/urandom for --shield=max seed\n");
            close(fd);
            return -1;
        }
        got += (size_t)r;
    }
    close(fd);
    g_fir_shield_seed_set = 1;
    return 0;
}

static void jud_sb_append_masked_u64(StrBuf *out, FirPolyVmCtx *ctx, uint64_t val) {
    uint64_t enc = 0, salt = 0;
    uint32_t idx = 0;
    fir_poly_vm_encode_const(ctx, val, &enc, &idx, &salt);
    sb_appendf(out, "_fv_k(0x%016llxULL, %uu, 0x%016llxULL)",
               (unsigned long long)enc, (unsigned)idx, (unsigned long long)salt);
}

static void jud_emit_shield_preamble(StrBuf *out, FirPolyVmCtx *ctx) {
    sb_append_cstr(out, "static volatile const uint64_t _fv_m[8] = {\n");
    for (int i = 0; i < 8; i++) {
        sb_appendf(out, "    0x%016llxULL%s", (unsigned long long)ctx->masks[i],
                   (i == 7) ? "\n" : ((i & 3) == 3 ? ",\n" : ", "));
    }
    sb_append_cstr(out,
        "};\n"
        "static inline uint64_t _fv_rotl(uint64_t x, unsigned r) {\n"
        "    r &= 63u; return r ? ((x << r) | (x >> (64u - r))) : x;\n"
        "}\n"
        "static inline uint64_t _fv_rotr(uint64_t x, unsigned r) {\n"
        "    r &= 63u; return r ? ((x >> r) | (x << (64u - r))) : x;\n"
        "}\n"
        "static inline uint64_t _fv_k(uint64_t enc, uint32_t idx, uint64_t salt) {\n"
        "    uint64_t m = _fv_m[idx & 7u];\n"
        "    uint64_t s = salt ^ m;\n"
        "    unsigned r = (unsigned)((m ^ (m >> 17)) & 63u);\n"
        "    return _fv_rotr(enc ^ s, r) - (m ^ _fv_rotl(salt, 13u));\n"
        "}\n"
        "static inline uint64_t _fv_add(uint64_t a, uint64_t b) {\n"
        "    uint64_t z0 = _fv_m[0]; uint64_t z = z0 ^ _fv_m[0];\n"
        "    return ((a ^ b) + z) + ((a & b) << 1);\n"
        "}\n"
        "static inline uint64_t _fv_sub(uint64_t a, uint64_t b) {\n"
        "    uint64_t z0 = _fv_m[1]; uint64_t z = z0 ^ _fv_m[1];\n"
        "    return ((a ^ b) + z) - (((~a) & b) << 1);\n"
        "}\n"
        "static inline uint64_t _fv_xor(uint64_t a, uint64_t b) {\n"
        "    uint64_t z0 = _fv_m[2]; uint64_t z = z0 ^ _fv_m[2];\n"
        "    return ((a | b) + z) - (a & b);\n"
        "}\n"
        "static inline uint64_t _fv_and(uint64_t a, uint64_t b) {\n"
        "    uint64_t z0 = _fv_m[3]; uint64_t z = z0 ^ _fv_m[3];\n"
        "    return ((a | b) + z) - (a ^ b);\n"
        "}\n"
        "static inline uint64_t _fv_or(uint64_t a, uint64_t b) {\n"
        "    uint64_t z0 = _fv_m[4]; uint64_t z = z0 ^ _fv_m[4];\n"
        "    return ((a ^ b) + z) + (a & b);\n"
        "}\n\n");
}

static void jud_emit_shield_vm_interp(
    StrBuf *out,
    FirPolyVmCtx *ctx,
    const JFnInfo *fns,
    int n_fns,
    uint64_t word_mask
) {
    sb_append_cstr(out, "static uint64_t _fv_call_user(uint32_t idx, const uint64_t *a) {\n    (void)a;\n");
    if (n_fns == 0) {
        sb_append_cstr(out, "    (void)idx;\n    return 0ULL;\n}\n\n");
    } else {
        sb_append_cstr(out, "    switch (idx) {\n");
        for (int fi = 0; fi < n_fns; fi++) {
            const JFnInfo *fn = &fns[fi];
            if (fn->has_ret) sb_appendf(out, "        case %uu: return jfn_%s(", (unsigned)fi, fn->name);
            else sb_appendf(out, "        case %uu: jfn_%s(", (unsigned)fi, fn->name);
            for (int k = 0; k < fn->argc; k++) {
                if (k > 0) sb_append_cstr(out, ", ");
                sb_appendf(out, "a[%d]", k);
            }
            if (fn->has_ret) sb_append_cstr(out, ");\n");
            else sb_append_cstr(out, "); return 0ULL;\n");
        }
        sb_append_cstr(out, "        default: return 0ULL;\n    }\n}\n\n");
    }

    sb_append_cstr(out,
        "static inline uint64_t _fv_sm64(uint64_t x) {\n"
        "    x += 0x9E3779B97F4A7C15ULL;\n"
        "    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;\n"
        "    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;\n"
        "    return x ^ (x >> 31);\n"
        "}\n"
        "static inline uint8_t _fv_ks(uint64_t seed, uint32_t fn_id, size_t pos) {\n"
        "    uint64_t h = seed ^ ((uint64_t)fn_id * 0xD6E8FEB86659FD93ULL) ^ ((uint64_t)pos * 0xA0761D6478BD642FULL);\n"
        "    return (uint8_t)(_fv_sm64(h) & 0xFFu);\n"
        "}\n"
        "#if defined(__GNUC__) || defined(__clang__)\n"
        "static __attribute__((noinline)) uint64_t _fv_exec(\n"
        "#else\n"
        "static uint64_t _fv_exec(\n"
        "#endif\n"
        "    uint32_t fn_id, const uint8_t *bc, size_t len,\n"
        "    const uint64_t *args, int nargs, int nlocals\n"
        ") {\n"
        "    uint64_t _st[FIR_STACK_CAP];\n"
        "    uint64_t _loc[256];\n"
        "    uint64_t _lrem[128];\n"
        "    int _sp = 0, _lsp = 0;\n"
        "    size_t _pc = 0;\n"
        "    if (nlocals < 0 || nlocals > 256) _exit(1);\n"
        "    for (int _i = 0; _i < nlocals; _i++) _loc[_i] = 0ULL;\n"
        "    for (int _i = 0; _i < nargs && _i < nlocals; _i++) _loc[_i] = args[_i];\n"
        "    volatile uint64_t _vs = ");
    jud_sb_append_masked_u64(out, ctx, ctx->vm_seed);
    sb_append_cstr(out, ";\n    uint64_t _wm = ");
    jud_sb_append_masked_u64(out, ctx, word_mask);
    sb_append_cstr(out,
        ";\n"
        "    #define _FV_RD8(d) do { if (_pc >= len) return 0ULL; (d) = (uint8_t)(bc[_pc] ^ _fv_ks(_vs, fn_id, _pc)); _pc++; } while (0)\n"
        "    #define _FV_RD16(d) do { uint8_t _fv_b0,_fv_b1; _FV_RD8(_fv_b0); _FV_RD8(_fv_b1); (d) = (uint16_t)((uint16_t)_fv_b0 | ((uint16_t)_fv_b1 << 8)); } while (0)\n"
        "    #define _FV_RD32(d) do { uint32_t _fv_v32=0; for (unsigned _fv_j=0;_fv_j<4u;_fv_j++){ uint8_t _fv_bb; _FV_RD8(_fv_bb); _fv_v32 |= ((uint32_t)_fv_bb << (_fv_j*8u)); } (d)=_fv_v32; } while (0)\n"
        "    #define _FV_RD64(d) do { uint64_t _fv_v64=0; for (unsigned _fv_j=0;_fv_j<8u;_fv_j++){ uint8_t _fv_bb; _FV_RD8(_fv_bb); _fv_v64 |= ((uint64_t)_fv_bb << (_fv_j*8u)); } (d)=_fv_v64; } while (0)\n"
        "    while (_pc < len) {\n"
        "        uint8_t _op = 0;\n"
        "        _FV_RD8(_op);\n"
        "        switch (_op) {\n");

    for (int slot = 0; slot < FIR_POLY_VM_OP_COUNT; slot++) {
        FirPolyVmOp op = (FirPolyVmOp)ctx->dec_op[slot];
        sb_appendf(out, "            case %uu: ", (unsigned)slot);
        switch (op) {
            case FPVM_NOP:
                sb_append_cstr(out, "{ uint64_t _z0 = _fv_m[6]; _vs = _vs ^ (_z0 ^ _fv_m[6]); } break;\n");
                break;
            case FPVM_PUSH_U64:
                sb_append_cstr(out, "{ uint64_t _v; _FV_RD64(_v); FIR_PUSH(_v & _wm); } break;\n");
                break;
            case FPVM_PUSH_U8:
                sb_append_cstr(out, "{ uint8_t _v; _FV_RD8(_v); FIR_PUSH((uint64_t)_v & _wm); } break;\n");
                break;
            case FPVM_PUSH_0:
                sb_append_cstr(out, "FIR_PUSH(0ULL); break;\n");
                break;
            case FPVM_PUSH_1:
                sb_append_cstr(out, "FIR_PUSH(1ULL & _wm); break;\n");
                break;
            case FPVM_LOAD_LOC:
                sb_append_cstr(out, "{ uint8_t _li; _FV_RD8(_li); if ((int)_li >= nlocals) _exit(1); FIR_PUSH(_loc[_li]); } break;\n");
                break;
            case FPVM_STORE_LOC:
                sb_append_cstr(out, "{ uint8_t _li; _FV_RD8(_li); if ((int)_li >= nlocals) _exit(1); _loc[_li] = FIR_POP(); } break;\n");
                break;
            case FPVM_POP:
                sb_append_cstr(out, "if (_sp > 0) _sp--; break;\n");
                break;
            case FPVM_DUP:
                sb_append_cstr(out, "{ uint64_t _a = (_sp > 0 ? _st[_sp - 1] : 0ULL); FIR_PUSH(_a); } break;\n");
                break;
            case FPVM_SWAP:
                sb_append_cstr(out, "if (_sp >= 2) { uint64_t _t = _st[_sp - 1]; _st[_sp - 1] = _st[_sp - 2]; _st[_sp - 2] = _t; } break;\n");
                break;
            case FPVM_OVER:
                sb_append_cstr(out, "{ uint64_t _a = (_sp >= 2 ? _st[_sp - 2] : 0ULL); FIR_PUSH(_a); } break;\n");
                break;
            case FPVM_STMT_CAP:
                sb_append_cstr(out, "if (_sp > 1) { _st[0] = _st[_sp - 1]; _sp = 1; } break;\n");
                break;
            case FPVM_ADD:
                sb_append_cstr(out, "{ uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH(_fv_add(_a, _b) & _wm); } break;\n");
                break;
            case FPVM_SUB:
                sb_append_cstr(out, "{ uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH(_fv_sub(_a, _b) & _wm); } break;\n");
                break;
            case FPVM_MUL:
                sb_append_cstr(out, "{ uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH((_a * _b) & _wm); } break;\n");
                break;
            case FPVM_DIV:
                sb_append_cstr(out, "{ uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH(_b ? ((_a / _b) & _wm) : 0ULL); } break;\n");
                break;
            case FPVM_MOD:
                sb_append_cstr(out, "{ uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH(_b ? ((_a % _b) & _wm) : 0ULL); } break;\n");
                break;
            case FPVM_NEG:
                sb_append_cstr(out, "{ uint64_t _a = FIR_POP(); FIR_PUSH(_fv_sub(0ULL, _a) & _wm); } break;\n");
                break;
            case FPVM_AND:
                sb_append_cstr(out, "{ uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH(_fv_and(_a, _b) & _wm); } break;\n");
                break;
            case FPVM_OR:
                sb_append_cstr(out, "{ uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH(_fv_or(_a, _b) & _wm); } break;\n");
                break;
            case FPVM_XOR:
                sb_append_cstr(out, "{ uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH(_fv_xor(_a, _b) & _wm); } break;\n");
                break;
            case FPVM_NOT:
                sb_append_cstr(out, "{ uint64_t _a = FIR_POP(); FIR_PUSH((~_a) & _wm); } break;\n");
                break;
            case FPVM_SHL:
                sb_append_cstr(out, "{ uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH((_b < 64ULL ? (_a << _b) : 0ULL) & _wm); } break;\n");
                break;
            case FPVM_SHR:
                sb_append_cstr(out, "{ uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH((_b < 64ULL ? (_a >> _b) : 0ULL) & _wm); } break;\n");
                break;
            case FPVM_LAND:
                sb_append_cstr(out, "{ uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH((_a && _b) ? 1ULL : 0ULL); } break;\n");
                break;
            case FPVM_LOR:
                sb_append_cstr(out, "{ uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH((_a || _b) ? 1ULL : 0ULL); } break;\n");
                break;
            case FPVM_LNOT:
                sb_append_cstr(out, "{ uint64_t _a = FIR_POP(); FIR_PUSH(_a ? 0ULL : 1ULL); } break;\n");
                break;
            case FPVM_EQ:
                sb_append_cstr(out, "{ uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH((_a == _b) ? 1ULL : 0ULL); } break;\n");
                break;
            case FPVM_NE:
                sb_append_cstr(out, "{ uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH((_a != _b) ? 1ULL : 0ULL); } break;\n");
                break;
            case FPVM_LT:
                sb_append_cstr(out, "{ uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH((_a < _b) ? 1ULL : 0ULL); } break;\n");
                break;
            case FPVM_LE:
                sb_append_cstr(out, "{ uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH((_a <= _b) ? 1ULL : 0ULL); } break;\n");
                break;
            case FPVM_GT:
                sb_append_cstr(out, "{ uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH((_a > _b) ? 1ULL : 0ULL); } break;\n");
                break;
            case FPVM_GE:
                sb_append_cstr(out, "{ uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH((_a >= _b) ? 1ULL : 0ULL); } break;\n");
                break;
            case FPVM_JMP:
                sb_append_cstr(out, "{ uint32_t _tg; _FV_RD32(_tg); if ((size_t)_tg > len) _exit(1); _pc = (size_t)_tg; } break;\n");
                break;
            case FPVM_JZ:
                sb_append_cstr(out, "{ uint32_t _tg; _FV_RD32(_tg); uint64_t _c = FIR_POP(); if (!_c) { if ((size_t)_tg > len) _exit(1); _pc = (size_t)_tg; } } break;\n");
                break;
            case FPVM_JNZ:
                sb_append_cstr(out, "{ uint32_t _tg; _FV_RD32(_tg); uint64_t _c = FIR_POP(); if (_c) { if ((size_t)_tg > len) _exit(1); _pc = (size_t)_tg; } } break;\n");
                break;
            case FPVM_LOOP_BEGIN:
                sb_append_cstr(out, "{ uint32_t _tg; _FV_RD32(_tg); uint64_t _lim = FIR_POP(); if (_lim == 0ULL) { if ((size_t)_tg > len) _exit(1); _pc = (size_t)_tg; } else { if (_lsp >= 128) _exit(1); _lrem[_lsp++] = _lim; } } break;\n");
                break;
            case FPVM_LOOP_NEXT:
                sb_append_cstr(out, "{ uint32_t _tg; _FV_RD32(_tg); if (_lsp <= 0) _exit(1); if (--_lrem[_lsp - 1] > 0ULL) { if ((size_t)_tg > len) _exit(1); _pc = (size_t)_tg; } else { _lsp--; } } break;\n");
                break;
            case FPVM_LOOP_BREAK:
                sb_append_cstr(out, "{ uint32_t _tg; _FV_RD32(_tg); if (_lsp <= 0 || (size_t)_tg > len) _exit(1); _lsp--; _pc = (size_t)_tg; } break;\n");
                break;
            case FPVM_CALL_USER:
                sb_append_cstr(out, "{ uint16_t _fi; uint8_t _na, _hr; _FV_RD16(_fi); _FV_RD8(_na); _FV_RD8(_hr); if (_na > 16u) _exit(1); uint64_t _ca[16]; for (int _k = (int)_na - 1; _k >= 0; _k--) _ca[_k] = FIR_POP(); uint64_t _cr = _fv_call_user((uint32_t)_fi, _ca); if (_hr) FIR_PUSH(_cr); } break;\n");
                break;
            case FPVM_PRINT:
                sb_append_cstr(out, "printf(\"%llu\\n\", (unsigned long long)FIR_POP()); break;\n");
                break;
            case FPVM_RET:
                sb_append_cstr(out, "return FIR_POP();\n");
                break;
            case FPVM_RET_VOID:
                sb_append_cstr(out, "return 0ULL;\n");
                break;
            case FPVM_ROT:
                sb_append_cstr(out, "if (_sp >= 3) { uint64_t _c = _st[_sp - 1]; _st[_sp - 1] = _st[_sp - 3]; _st[_sp - 3] = _st[_sp - 2]; _st[_sp - 2] = _c; } break;\n");
                break;
            case FPVM_INC:
                sb_append_cstr(out, "{ uint64_t _a = FIR_POP(); FIR_PUSH(_fv_add(_a, 1ULL) & _wm); } break;\n");
                break;
            case FPVM_TRAP:
                sb_append_cstr(out, "{ uint64_t _z0 = _fv_m[7]; _vs = _vs ^ _z0; _exit(1); }\n");
                break;
        }
    }

    sb_append_cstr(out,
        "            default: _exit(1);\n"
        "        }\n"
        "    }\n"
        "    #undef _FV_RD8\n"
        "    #undef _FV_RD16\n"
        "    #undef _FV_RD32\n"
        "    #undef _FV_RD64\n"
        "    return (_sp > 0) ? _st[_sp - 1] : 0ULL;\n"
        "}\n\n");
}

typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
} JVmBuf;

static int jvb_push(JVmBuf *b, uint8_t v) {
    if (b->len >= b->cap) {
        size_t ncap = b->cap ? b->cap * 2 : 256;
        uint8_t *nd = (uint8_t *)realloc(b->data, ncap);
        if (!nd) return -1;
        b->data = nd;
        b->cap = ncap;
    }
    b->data[b->len++] = v;
    return 0;
}

static int jvb_push_u16(JVmBuf *b, uint16_t v) {
    return (jvb_push(b, (uint8_t)(v & 0xFFu)) == 0 &&
            jvb_push(b, (uint8_t)((v >> 8) & 0xFFu)) == 0) ? 0 : -1;
}

static int jvb_push_u32(JVmBuf *b, uint32_t v) {
    for (unsigned i = 0; i < 4u; i++) {
        if (jvb_push(b, (uint8_t)((v >> (i * 8u)) & 0xFFu)) != 0) return -1;
    }
    return 0;
}

static int jvb_push_u64(JVmBuf *b, uint64_t v) {
    for (unsigned i = 0; i < 8u; i++) {
        if (jvb_push(b, (uint8_t)((v >> (i * 8u)) & 0xFFu)) != 0) return -1;
    }
    return 0;
}

static void jvb_patch_u32(JVmBuf *b, size_t off, uint32_t v) {
    for (unsigned i = 0; i < 4u; i++) {
        b->data[off + i] = (uint8_t)((v >> (i * 8u)) & 0xFFu);
    }
}

/* Compile a .jud body into permuted, keystream-XOR-masked VM bytecode.
 * Returns 1 if eligible and compiled into *out_bc, 0 to fall back to MBA direct C. */
static int jud_try_compile_body_vm(
    const JTok *toks,
    size_t start,
    size_t end,
    const JFnInfo *fns,
    int n_fns,
    const JNameSet *locals,
    uint64_t word_mask,
    int has_ret,
    const FirPolyVmCtx *ctx,
    uint32_t fn_id,
    JVmBuf *out_bc
) {
    memset(out_bc, 0, sizeof(*out_bc));
    int blk_kind[128];
    int blk_has_else[128];
    size_t blk_patch1[128];
    size_t blk_patch2[128];
    size_t blk_body_pc[128];
    int blk_sp = 0;
    struct { int blk_idx; size_t patch_off; int is_continue; } fixups[256];
    int n_fixups = 0;
    int let_idx[64];
    int let_sp = 0;

    #define VM_FAIL() do { free(out_bc->data); out_bc->data = NULL; out_bc->len = 0; out_bc->cap = 0; return 0; } while (0)
    #define VM_OP(op) do { if (jvb_push(out_bc, ctx->enc_op[(int)(op)]) != 0) VM_FAIL(); } while (0)

    for (size_t i = start; i < end; i++) {
        const JTok *t = &toks[i];
        if (t->kind == JTOK_SEMI) {
            if (let_sp == 0) VM_OP(FPVM_STMT_CAP);
            continue;
        }
        if (t->kind == JTOK_NUM) {
            uint64_t v = t->num & word_mask;
            if (v == 0ULL) {
                VM_OP(FPVM_PUSH_0);
            } else if (v == 1ULL) {
                VM_OP(FPVM_PUSH_1);
            } else {
                VM_OP(FPVM_PUSH_U64);
                if (jvb_push_u64(out_bc, v) != 0) VM_FAIL();
            }
            continue;
        }
        if (t->kind == JTOK_IDENT) {
            if (jtok_eq(t, "true")) {
                VM_OP(FPVM_PUSH_1);
            } else if (jtok_eq(t, "false")) {
                VM_OP(FPVM_PUSH_0);
            } else {
                int li = jns_find(locals, t->ptr, t->len);
                if (li < 0 || li >= 256) VM_FAIL();
                VM_OP(FPVM_LOAD_LOC);
                if (jvb_push(out_bc, (uint8_t)li) != 0) VM_FAIL();
            }
            continue;
        }
        if (t->kind == JTOK_LBRACK) {
            if (i + 2 < end && toks[i + 1].kind == JTOK_IDENT && toks[i + 2].kind == JTOK_DCOLON) {
                if (let_sp >= 64) VM_FAIL();
                int li = jns_find(locals, toks[i + 1].ptr, toks[i + 1].len);
                if (li < 0 || li >= 256) VM_FAIL();
                let_idx[let_sp++] = li;
                i += 2;
                continue;
            }
            VM_FAIL();
        }
        if (t->kind == JTOK_RBRACK) {
            if (let_sp <= 0) VM_FAIL();
            int li = let_idx[--let_sp];
            VM_OP(FPVM_STORE_LOC);
            if (jvb_push(out_bc, (uint8_t)li) != 0) VM_FAIL();
            continue;
        }
        if (t->kind == JTOK_ARROW) {
            if (i + 1 >= end || toks[i + 1].kind != JTOK_IDENT) VM_FAIL();
            i++;
            int li = jns_find(locals, toks[i].ptr, toks[i].len);
            if (li < 0 || li >= 256) VM_FAIL();
            VM_OP(FPVM_STORE_LOC);
            if (jvb_push(out_bc, (uint8_t)li) != 0) VM_FAIL();
            continue;
        }
        if (t->kind == JTOK_QBRACE) {
            if (blk_sp >= 128) VM_FAIL();
            VM_OP(FPVM_JZ);
            blk_kind[blk_sp] = 1;
            blk_has_else[blk_sp] = 0;
            blk_patch1[blk_sp] = out_bc->len;
            blk_patch2[blk_sp] = 0;
            blk_body_pc[blk_sp] = 0;
            if (jvb_push_u32(out_bc, 0u) != 0) VM_FAIL();
            blk_sp++;
            continue;
        }
        if (t->kind == JTOK_EBRACE) {
            if (blk_sp <= 0 || blk_kind[blk_sp - 1] != 1 || blk_has_else[blk_sp - 1]) VM_FAIL();
            VM_OP(FPVM_JMP);
            blk_patch2[blk_sp - 1] = out_bc->len;
            if (jvb_push_u32(out_bc, 0u) != 0) VM_FAIL();
            jvb_patch_u32(out_bc, blk_patch1[blk_sp - 1], (uint32_t)out_bc->len);
            blk_has_else[blk_sp - 1] = 1;
            continue;
        }
        if (t->kind == JTOK_HBRACE) {
            if (blk_sp >= 128) VM_FAIL();
            VM_OP(FPVM_LOOP_BEGIN);
            blk_kind[blk_sp] = 2;
            blk_has_else[blk_sp] = 0;
            blk_patch1[blk_sp] = out_bc->len;
            blk_patch2[blk_sp] = 0;
            if (jvb_push_u32(out_bc, 0u) != 0) VM_FAIL();
            blk_body_pc[blk_sp] = out_bc->len;
            blk_sp++;
            continue;
        }
        if (t->kind == JTOK_RBRACE) {
            if (blk_sp <= 0) VM_FAIL();
            int bi = --blk_sp;
            if (blk_kind[bi] == 1) {
                if (blk_has_else[bi]) jvb_patch_u32(out_bc, blk_patch2[bi], (uint32_t)out_bc->len);
                else jvb_patch_u32(out_bc, blk_patch1[bi], (uint32_t)out_bc->len);
            } else {
                size_t next_pc = out_bc->len;
                VM_OP(FPVM_LOOP_NEXT);
                if (jvb_push_u32(out_bc, (uint32_t)blk_body_pc[bi]) != 0) VM_FAIL();
                size_t end_pc = out_bc->len;
                jvb_patch_u32(out_bc, blk_patch1[bi], (uint32_t)end_pc);
                for (int fi = 0; fi < n_fixups; fi++) {
                    if (fixups[fi].blk_idx == bi) {
                        jvb_patch_u32(out_bc, fixups[fi].patch_off,
                                      (uint32_t)(fixups[fi].is_continue ? next_pc : end_pc));
                        fixups[fi].blk_idx = -1;
                    }
                }
            }
            continue;
        }
        if (t->kind == JTOK_OP) {
            if (jtok_eq(t, "!")) VM_OP(FPVM_PRINT);
            else if (jtok_eq(t, "+")) VM_OP(FPVM_ADD);
            else if (jtok_eq(t, "-")) VM_OP(FPVM_SUB);
            else if (jtok_eq(t, "*")) VM_OP(FPVM_MUL);
            else if (jtok_eq(t, "/")) VM_OP(FPVM_DIV);
            else if (jtok_eq(t, "%")) VM_OP(FPVM_MOD);
            else if (jtok_eq(t, "&")) VM_OP(FPVM_AND);
            else if (jtok_eq(t, "|")) VM_OP(FPVM_OR);
            else if (jtok_eq(t, "^")) VM_OP(FPVM_XOR);
            else if (jtok_eq(t, "<<")) VM_OP(FPVM_SHL);
            else if (jtok_eq(t, ">>")) VM_OP(FPVM_SHR);
            else if (jtok_eq(t, "=")) VM_OP(FPVM_EQ);
            else if (jtok_eq(t, "!=")) VM_OP(FPVM_NE);
            else if (jtok_eq(t, "<")) VM_OP(FPVM_LT);
            else if (jtok_eq(t, "<=")) VM_OP(FPVM_LE);
            else if (jtok_eq(t, ">")) VM_OP(FPVM_GT);
            else if (jtok_eq(t, ">=")) VM_OP(FPVM_GE);
            else VM_FAIL();
            continue;
        }
        if (t->kind == JTOK_COLON_IDENT) {
            if (jtok_eq(t, "and")) VM_OP(FPVM_LAND);
            else if (jtok_eq(t, "or")) VM_OP(FPVM_LOR);
            else if (jtok_eq(t, "not")) VM_OP(FPVM_LNOT);
            else if (jtok_eq(t, "drop")) VM_OP(FPVM_POP);
            else if (jtok_eq(t, "dup")) VM_OP(FPVM_DUP);
            else if (jtok_eq(t, "swap")) VM_OP(FPVM_SWAP);
            else if (jtok_eq(t, "return")) VM_OP(has_ret ? FPVM_RET : FPVM_RET_VOID);
            else if (jtok_eq(t, "break") || jtok_eq(t, "continue")) {
                int is_cont = jtok_eq(t, "continue");
                int target_bi = -1;
                for (int bi = blk_sp - 1; bi >= 0; bi--) {
                    if (blk_kind[bi] == 2) { target_bi = bi; break; }
                }
                if (target_bi < 0 || n_fixups >= 256) VM_FAIL();
                VM_OP(is_cont ? FPVM_JMP : FPVM_LOOP_BREAK);
                fixups[n_fixups].blk_idx = target_bi;
                fixups[n_fixups].patch_off = out_bc->len;
                fixups[n_fixups].is_continue = is_cont;
                n_fixups++;
                if (jvb_push_u32(out_bc, 0u) != 0) VM_FAIL();
            } else {
                int found = -1;
                for (int fi = 0; fi < n_fns; fi++) {
                    if (strlen(fns[fi].name) == t->len && memcmp(fns[fi].name, t->ptr, t->len) == 0) {
                        found = fi;
                        break;
                    }
                }
                if (found < 0 || fns[found].argc > 16) VM_FAIL();
                VM_OP(FPVM_CALL_USER);
                if (jvb_push_u16(out_bc, (uint16_t)found) != 0 ||
                    jvb_push(out_bc, (uint8_t)fns[found].argc) != 0 ||
                    jvb_push(out_bc, (uint8_t)(fns[found].has_ret ? 1u : 0u)) != 0) VM_FAIL();
            }
            continue;
        }
        /* Strings, hostcalls, and any other constructs fall back to MBA direct C. */
        VM_FAIL();
    }
    if (blk_sp != 0 || let_sp != 0) VM_FAIL();
    if (out_bc->len == 0) VM_OP(FPVM_NOP);

    for (size_t i = 0; i < out_bc->len; i++) {
        out_bc->data[i] ^= fir_poly_vm_ks_byte(ctx->vm_seed, fn_id, i);
    }

    #undef VM_OP
    #undef VM_FAIL
    return 1;
}

static void jud_emit_vm_bc_array(StrBuf *out, uint32_t fn_id, const JVmBuf *bc) {
    sb_appendf(out, "static const uint8_t _fv_bc_%u[%zu] = {\n", (unsigned)fn_id, bc->len);
    for (size_t i = 0; i < bc->len; i++) {
        if ((i & 15u) == 0u) sb_append_cstr(out, "    ");
        sb_appendf(out, "0x%02xu%s", (unsigned)bc->data[i],
                   (i + 1u == bc->len) ? "\n" : (((i & 15u) == 15u) ? ",\n" : ", "));
    }
    sb_append_cstr(out, "};\n");
}

static int jud_emit_body_c99(
    const JTok *toks,
    size_t start,
    size_t end,
    const JFnInfo *fns,
    int n_fns,
    const JNameSet *locals,
    int with_stdlib,
    uint64_t word_mask,
    int has_ret,
    FirPolyVmCtx *shield,
    StrBuf *out
) {
    int blk_kind[128]; /* 1 = if/else, 2 = repeat */
    int blk_has_else[128];
    int blk_sp = 0;
    char let_name[64][64];
    int let_sp = 0;
    int loop_seq = 0;

    for (size_t i = start; i < end; i++) {
        const JTok *t = &toks[i];
        if (t->kind == JTOK_SEMI) {
            /* Cap operand stack at statement boundaries while preserving last value for implicit return. */
            if (let_sp == 0) sb_append_cstr(out, "    if (_sp > 1) { _st[0] = _st[_sp - 1]; _sp = 1; }\n");
            continue;
        }
        if (t->kind == JTOK_NUM) {
            if (shield) {
                sb_append_cstr(out, "    FIR_PUSH(");
                jud_sb_append_masked_u64(out, shield, t->num & word_mask);
                sb_append_cstr(out, ");\n");
            } else {
                sb_appendf(out, "    FIR_PUSH((0x%llxULL & 0x%llxULL));\n",
                           (unsigned long long)t->num, (unsigned long long)word_mask);
            }
            continue;
        }
        if (t->kind == JTOK_IDENT) {
            if (jtok_eq(t, "true")) {
                if (shield) {
                    sb_append_cstr(out, "    FIR_PUSH(");
                    jud_sb_append_masked_u64(out, shield, 1ULL);
                    sb_append_cstr(out, ");\n");
                } else {
                    sb_append_cstr(out, "    FIR_PUSH(1ULL);\n");
                }
            } else if (jtok_eq(t, "false")) {
                if (shield) {
                    sb_append_cstr(out, "    FIR_PUSH(");
                    jud_sb_append_masked_u64(out, shield, 0ULL);
                    sb_append_cstr(out, ");\n");
                } else {
                    sb_append_cstr(out, "    FIR_PUSH(0ULL);\n");
                }
            } else {
                int fn_idx = -1;
                if (!jns_contains(locals, t->ptr, t->len)) {
                    for (int fi = 0; fi < n_fns; fi++) {
                        if (strlen(fns[fi].name) == t->len && memcmp(fns[fi].name, t->ptr, t->len) == 0) {
                            fn_idx = fi;
                            break;
                        }
                    }
                }
                if (fn_idx >= 0) {
                    sb_appendf(out, "    FIR_PUSH((uint64_t)(uintptr_t)&jfn_%s);\n", fns[fn_idx].name);
                } else {
                    sb_appendf(out, "    FIR_PUSH(v_%.*s);\n", (int)t->len, t->ptr);
                }
            }
            continue;
        }
        if (t->kind == JTOK_LBRACK) {
            if (i + 2 < end && toks[i + 1].kind == JTOK_IDENT && toks[i + 2].kind == JTOK_DCOLON) {
                if (let_sp >= 64) {
                    fprintf(stderr, "jud_emit_c99: too many nested let bindings (max 64)\n");
                    return 1;
                }
                size_t nl = toks[i + 1].len < 63 ? toks[i + 1].len : 63;
                memcpy(let_name[let_sp], toks[i + 1].ptr, nl);
                let_name[let_sp][nl] = '\0';
                let_sp++;
                i += 2;
                continue;
            }
            fprintf(stderr, "jud_emit_c99: malformed '[' binding\n");
            return 1;
        }
        if (t->kind == JTOK_RBRACK) {
            if (let_sp <= 0) {
                fprintf(stderr, "jud_emit_c99: unmatched ']'\n");
                return 1;
            }
            let_sp--;
            sb_appendf(out, "    v_%s = FIR_POP();\n", let_name[let_sp]);
            continue;
        }
        if (t->kind == JTOK_ARROW) {
            if (i + 1 >= end || toks[i + 1].kind != JTOK_IDENT) {
                fprintf(stderr, "jud_emit_c99: expected ident after '->'\n");
                return 1;
            }
            i++;
            sb_appendf(out, "    v_%.*s = FIR_POP();\n", (int)toks[i].len, toks[i].ptr);
            continue;
        }
        if (t->kind == JTOK_QBRACE) {
            if (blk_sp >= 128) return 1;
            blk_kind[blk_sp] = 1;
            blk_has_else[blk_sp] = 0;
            blk_sp++;
            sb_append_cstr(out, "    if (FIR_POP()) {\n");
            continue;
        }
        if (t->kind == JTOK_EBRACE) {
            if (blk_sp <= 0 || blk_kind[blk_sp - 1] != 1 || blk_has_else[blk_sp - 1]) {
                fprintf(stderr, "jud_emit_c99: unexpected or duplicate '}:{' else clause\n");
                return 1;
            }
            blk_has_else[blk_sp - 1] = 1;
            sb_append_cstr(out, "    } else {\n");
            continue;
        }
        if (t->kind == JTOK_HBRACE) {
            if (blk_sp >= 128) return 1;
            blk_kind[blk_sp] = 2;
            blk_has_else[blk_sp] = 0;
            blk_sp++;
            int id = loop_seq++;
            sb_appendf(out, "    { uint64_t _lim_%d = FIR_POP(); for (uint64_t _i_%d = 0; _i_%d < _lim_%d; _i_%d++) {\n",
                       id, id, id, id, id);
            continue;
        }
        if (t->kind == JTOK_RBRACE) {
            if (blk_sp <= 0) {
                fprintf(stderr, "jud_emit_c99: unmatched '}'\n");
                return 1;
            }
            int k = blk_kind[--blk_sp];
            if (k == 2) sb_append_cstr(out, "    } }\n");
            else sb_append_cstr(out, "    }\n");
            continue;
        }
        if (t->kind == JTOK_STR) {
            sb_append_cstr(out, "    FIR_PUSH((uint64_t)(uintptr_t)\"");
            size_t s_start = (t->len >= 2 && t->ptr[0] == '"') ? 1 : 0;
            size_t s_end = (t->len >= 2 && t->ptr[t->len - 1] == '"') ? (t->len - 1) : t->len;
            for (size_t k = s_start; k < s_end; ) {
                unsigned char ch = (unsigned char)t->ptr[k];
                if (ch == '\\' && k + 1 < s_end) {
                    unsigned char nc = (unsigned char)t->ptr[k + 1];
                    if (nc == 'x') {
                        if (k + 3 >= s_end) {
                            fprintf(stderr, "jud_emit_c99: truncated \\x escape in string literal\n");
                            return 1;
                        }
                        int h1 = jud_hex_nibble((unsigned char)t->ptr[k + 2]);
                        int h2 = jud_hex_nibble((unsigned char)t->ptr[k + 3]);
                        if (h1 < 0 || h2 < 0) {
                            fprintf(stderr, "jud_emit_c99: invalid \\x escape in string literal\n");
                            return 1;
                        }
                        jud_sb_append_c_str_byte(out, (unsigned char)((h1 << 4) | h2));
                        k += 4;
                        continue;
                    }
                    unsigned char decoded = nc;
                    if (nc == 'n') decoded = '\n';
                    else if (nc == 'r') decoded = '\r';
                    else if (nc == 't') decoded = '\t';
                    else if (nc == '\\') decoded = '\\';
                    else if (nc == '"') decoded = '"';
                    else if (nc == '0') decoded = '\0';
                    jud_sb_append_c_str_byte(out, decoded);
                    k += 2;
                    continue;
                }
                if (ch == '\\') {
                    fprintf(stderr, "jud_emit_c99: dangling backslash in string literal\n");
                    return 1;
                }
                jud_sb_append_c_str_byte(out, ch);
                k += 1;
            }
            sb_append_cstr(out, "\");\n");
            continue;
        }
        if (t->kind == JTOK_HC) {
            if (t->hc_argc > 5) {
                fprintf(stderr, "jud_emit_c99: $hc argc (%u) > 5\n", (unsigned)t->hc_argc);
                return 1;
            }
            uint8_t argc = t->hc_argc;
            sb_append_cstr(out, "    { uint64_t _ha[5] = {0,0,0,0,0}; ");
            for (int k = (int)argc - 1; k >= 0; k--) {
                sb_appendf(out, "_ha[%d] = FIR_POP(); ", k);
            }
            if (shield) {
                sb_appendf(out, "FIR_PUSH((fir_hostcall_vm(%u, _ha[0], _ha[1], _ha[2], _ha[3], _ha[4])", (unsigned)t->hc_id);
                if (word_mask != 0xFFFFFFFFFFFFFFFFULL) {
                    sb_append_cstr(out, " & ");
                    jud_sb_append_masked_u64(out, shield, word_mask);
                }
                sb_append_cstr(out, ")); }\n");
            } else {
                sb_appendf(out, "FIR_PUSH((fir_hostcall_vm(%u, _ha[0], _ha[1], _ha[2], _ha[3], _ha[4]) & 0x%llxULL)); }\n",
                           (unsigned)t->hc_id, (unsigned long long)word_mask);
            }
            continue;
        }
        if (t->kind == JTOK_OP) {
            if (jtok_eq(t, "!")) {
                sb_append_cstr(out, "    printf(\"%llu\\n\", (unsigned long long)FIR_POP());\n");
            } else if (shield && (jtok_eq(t, "+") || jtok_eq(t, "-") || jtok_eq(t, "&") || jtok_eq(t, "|") || jtok_eq(t, "^"))) {
                const char *fn_mba = jtok_eq(t, "+") ? "_fv_add" :
                                     jtok_eq(t, "-") ? "_fv_sub" :
                                     jtok_eq(t, "&") ? "_fv_and" :
                                     jtok_eq(t, "|") ? "_fv_or"  : "_fv_xor";
                sb_appendf(out, "    { uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH(%s(_a, _b)", fn_mba);
                if (word_mask != 0xFFFFFFFFFFFFFFFFULL) {
                    sb_append_cstr(out, " & ");
                    jud_sb_append_masked_u64(out, shield, word_mask);
                }
                sb_append_cstr(out, "); }\n");
            } else if (shield && (jtok_eq(t, "*") || jtok_eq(t, "/") || jtok_eq(t, "%") || jtok_eq(t, "<<") || jtok_eq(t, ">>"))) {
                const char *expr = jtok_eq(t, "*")  ? "(_a * _b)" :
                                   jtok_eq(t, "/")  ? "(_b ? (_a / _b) : 0ULL)" :
                                   jtok_eq(t, "%")  ? "(_b ? (_a % _b) : 0ULL)" :
                                   jtok_eq(t, "<<") ? "(_b < 64ULL ? (_a << _b) : 0ULL)" :
                                                      "(_b < 64ULL ? (_a >> _b) : 0ULL)";
                sb_appendf(out, "    { uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH(%s", expr);
                if (word_mask != 0xFFFFFFFFFFFFFFFFULL) {
                    sb_append_cstr(out, " & ");
                    jud_sb_append_masked_u64(out, shield, word_mask);
                }
                sb_append_cstr(out, "); }\n");
            } else if (jtok_eq(t, "+")) {
                sb_appendf(out, "    { uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH(((_a + _b) & 0x%llxULL)); }\n", (unsigned long long)word_mask);
            } else if (jtok_eq(t, "-")) {
                sb_appendf(out, "    { uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH(((_a - _b) & 0x%llxULL)); }\n", (unsigned long long)word_mask);
            } else if (jtok_eq(t, "*")) {
                sb_appendf(out, "    { uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH(((_a * _b) & 0x%llxULL)); }\n", (unsigned long long)word_mask);
            } else if (jtok_eq(t, "/")) {
                sb_appendf(out, "    { uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH((_b ? ((_a / _b) & 0x%llxULL) : 0ULL)); }\n", (unsigned long long)word_mask);
            } else if (jtok_eq(t, "%")) {
                sb_appendf(out, "    { uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH((_b ? ((_a %% _b) & 0x%llxULL) : 0ULL)); }\n", (unsigned long long)word_mask);
            } else if (jtok_eq(t, "&")) {
                sb_appendf(out, "    { uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH(((_a & _b) & 0x%llxULL)); }\n", (unsigned long long)word_mask);
            } else if (jtok_eq(t, "|")) {
                sb_appendf(out, "    { uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH(((_a | _b) & 0x%llxULL)); }\n", (unsigned long long)word_mask);
            } else if (jtok_eq(t, "^")) {
                sb_appendf(out, "    { uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH(((_a ^ _b) & 0x%llxULL)); }\n", (unsigned long long)word_mask);
            } else if (jtok_eq(t, "<<")) {
                sb_appendf(out, "    { uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH(((_b < 64 ? (_a << _b) : 0ULL) & 0x%llxULL)); }\n", (unsigned long long)word_mask);
            } else if (jtok_eq(t, ">>")) {
                sb_appendf(out, "    { uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH(((_b < 64 ? (_a >> _b) : 0ULL) & 0x%llxULL)); }\n", (unsigned long long)word_mask);
            } else if (jtok_eq(t, "=")) {
                sb_append_cstr(out, "    { uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH((_a == _b) ? 1ULL : 0ULL); }\n");
            } else if (jtok_eq(t, "!=")) {
                sb_append_cstr(out, "    { uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH((_a != _b) ? 1ULL : 0ULL); }\n");
            } else if (jtok_eq(t, "<")) {
                sb_append_cstr(out, "    { uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH((_a < _b) ? 1ULL : 0ULL); }\n");
            } else if (jtok_eq(t, "<=")) {
                sb_append_cstr(out, "    { uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH((_a <= _b) ? 1ULL : 0ULL); }\n");
            } else if (jtok_eq(t, ">")) {
                sb_append_cstr(out, "    { uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH((_a > _b) ? 1ULL : 0ULL); }\n");
            } else if (jtok_eq(t, ">=")) {
                sb_append_cstr(out, "    { uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH((_a >= _b) ? 1ULL : 0ULL); }\n");
            } else {
                fprintf(stderr, "jud_emit_c99: unsupported op '%.*s'\n", (int)t->len, t->ptr);
                return 1;
            }
            continue;
        }
        if (t->kind == JTOK_COLON_IDENT) {
            if (jtok_eq(t, "and")) {
                sb_append_cstr(out, "    { uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH((_a && _b) ? 1ULL : 0ULL); }\n");
            } else if (jtok_eq(t, "or")) {
                sb_append_cstr(out, "    { uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH((_a || _b) ? 1ULL : 0ULL); }\n");
            } else if (jtok_eq(t, "not")) {
                sb_append_cstr(out, "    { uint64_t _a = FIR_POP(); FIR_PUSH(_a ? 0ULL : 1ULL); }\n");
            } else if (jtok_eq(t, "drop")) {
                sb_append_cstr(out, "    if (_sp > 0) _sp--;\n");
            } else if (jtok_eq(t, "dup")) {
                sb_append_cstr(out, "    { uint64_t _a = (_sp > 0 ? _st[_sp - 1] : 0ULL); FIR_PUSH(_a); }\n");
            } else if (jtok_eq(t, "swap")) {
                sb_append_cstr(out, "    if (_sp >= 2) { uint64_t _t = _st[_sp - 1]; _st[_sp - 1] = _st[_sp - 2]; _st[_sp - 2] = _t; }\n");
            } else if (with_stdlib && jtok_eq(t, "atomic_new")) {
                sb_append_cstr(out, "    { uint64_t _a0 = FIR_POP(); FIR_PUSH(fir_sync_atomic_new(_a0)); }\n");
            } else if (with_stdlib && jtok_eq(t, "atomic_load")) {
                sb_append_cstr(out, "    { uint64_t _a0 = FIR_POP(); FIR_PUSH(fir_sync_atomic_load(_a0)); }\n");
            } else if (with_stdlib && jtok_eq(t, "atomic_store")) {
                sb_append_cstr(out, "    { uint64_t _a1 = FIR_POP(), _a0 = FIR_POP(); FIR_PUSH(fir_sync_atomic_store(_a0, _a1)); }\n");
            } else if (with_stdlib && jtok_eq(t, "atomic_add")) {
                sb_append_cstr(out, "    { uint64_t _a1 = FIR_POP(), _a0 = FIR_POP(); FIR_PUSH(fir_sync_atomic_add(_a0, _a1)); }\n");
            } else if (with_stdlib && jtok_eq(t, "atomic_cas")) {
                sb_append_cstr(out, "    { uint64_t _a2 = FIR_POP(), _a1 = FIR_POP(), _a0 = FIR_POP(); FIR_PUSH(fir_sync_atomic_cas(_a0, _a1, _a2)); }\n");
            } else if (with_stdlib && jtok_eq(t, "mutex_new")) {
                sb_append_cstr(out, "    { FIR_PUSH(fir_sync_mutex_new()); }\n");
            } else if (with_stdlib && jtok_eq(t, "mutex_lock")) {
                sb_append_cstr(out, "    { uint64_t _a0 = FIR_POP(); FIR_PUSH(fir_sync_mutex_lock(_a0)); }\n");
            } else if (with_stdlib && jtok_eq(t, "mutex_unlock")) {
                sb_append_cstr(out, "    { uint64_t _a0 = FIR_POP(); FIR_PUSH(fir_sync_mutex_unlock(_a0)); }\n");
            } else if (with_stdlib && jtok_eq(t, "chan_new")) {
                sb_append_cstr(out, "    { uint64_t _a0 = FIR_POP(); FIR_PUSH(fir_sync_chan_new(_a0)); }\n");
            } else if (with_stdlib && jtok_eq(t, "chan_send")) {
                sb_append_cstr(out, "    { uint64_t _a1 = FIR_POP(), _a0 = FIR_POP(); FIR_PUSH(fir_sync_chan_send(_a0, _a1)); }\n");
            } else if (with_stdlib && jtok_eq(t, "chan_recv")) {
                sb_append_cstr(out, "    { uint64_t _a0 = FIR_POP(); FIR_PUSH(fir_sync_chan_recv(_a0)); }\n");
            } else if (with_stdlib && jtok_eq(t, "chan_close")) {
                sb_append_cstr(out, "    { uint64_t _a0 = FIR_POP(); FIR_PUSH(fir_sync_chan_close(_a0)); }\n");
            } else if (with_stdlib && jtok_eq(t, "thread_spawn")) {
                sb_append_cstr(out, "    { uint64_t _a1 = FIR_POP(), _a0 = FIR_POP(); FIR_PUSH(fir_sync_thread_spawn(_a0, _a1)); }\n");
            } else if (with_stdlib && jtok_eq(t, "thread_join")) {
                sb_append_cstr(out, "    { uint64_t _a0 = FIR_POP(); FIR_PUSH(fir_sync_thread_join(_a0)); }\n");
            } else if (with_stdlib && jtok_eq(t, "ffi_open")) {
                sb_append_cstr(out, "    { uint64_t _a0 = FIR_POP(); FIR_PUSH(fir_ffi_open(_a0)); }\n");
            } else if (with_stdlib && jtok_eq(t, "ffi_sym")) {
                sb_append_cstr(out, "    { uint64_t _a1 = FIR_POP(), _a0 = FIR_POP(); FIR_PUSH(fir_ffi_sym(_a0, _a1)); }\n");
            } else if (with_stdlib && jtok_eq(t, "ffi_call0")) {
                sb_append_cstr(out, "    { uint64_t _a0 = FIR_POP(); FIR_PUSH(fir_ffi_call0(_a0)); }\n");
            } else if (with_stdlib && jtok_eq(t, "ffi_call1")) {
                sb_append_cstr(out, "    { uint64_t _a1 = FIR_POP(), _a0 = FIR_POP(); FIR_PUSH(fir_ffi_call1(_a0, _a1)); }\n");
            } else if (with_stdlib && jtok_eq(t, "ffi_call2")) {
                sb_append_cstr(out, "    { uint64_t _a2 = FIR_POP(), _a1 = FIR_POP(), _a0 = FIR_POP(); FIR_PUSH(fir_ffi_call2(_a0, _a1, _a2)); }\n");
            } else if (with_stdlib && jtok_eq(t, "ffi_call3")) {
                sb_append_cstr(out, "    { uint64_t _a3 = FIR_POP(), _a2 = FIR_POP(), _a1 = FIR_POP(), _a0 = FIR_POP(); FIR_PUSH(fir_ffi_call3(_a0, _a1, _a2, _a3)); }\n");
            } else if (with_stdlib && jtok_eq(t, "ffi_call4")) {
                sb_append_cstr(out, "    { uint64_t _a4 = FIR_POP(), _a3 = FIR_POP(), _a2 = FIR_POP(), _a1 = FIR_POP(), _a0 = FIR_POP(); FIR_PUSH(fir_ffi_call4(_a0, _a1, _a2, _a3, _a4)); }\n");
            } else if (with_stdlib && jtok_eq(t, "ffi_call_f64_1")) {
                sb_append_cstr(out, "    { uint64_t _a1 = FIR_POP(), _a0 = FIR_POP(); FIR_PUSH((uint64_t)fir_ffi_call_f64_1((int64_t)_a0, (int64_t)_a1)); }\n");
            } else if (with_stdlib && jtok_eq(t, "ffi_call_f64_2")) {
                sb_append_cstr(out, "    { uint64_t _a2 = FIR_POP(), _a1 = FIR_POP(), _a0 = FIR_POP(); FIR_PUSH((uint64_t)fir_ffi_call_f64_2((int64_t)_a0, (int64_t)_a1, (int64_t)_a2)); }\n");
            } else if (with_stdlib && jtok_eq(t, "ffi_f64_from_milli")) {
                sb_append_cstr(out, "    { uint64_t _a0 = FIR_POP(); FIR_PUSH((uint64_t)fir_ffi_f64_from_milli((int64_t)_a0)); }\n");
            } else if (with_stdlib && jtok_eq(t, "ffi_f64_to_milli")) {
                sb_append_cstr(out, "    { uint64_t _a0 = FIR_POP(); FIR_PUSH((uint64_t)fir_ffi_f64_to_milli((int64_t)_a0)); }\n");
            } else if (with_stdlib && jtok_eq(t, "ffi_buf_alloc")) {
                sb_append_cstr(out, "    { uint64_t _a0 = FIR_POP(); FIR_PUSH((uint64_t)fir_ffi_buf_alloc((int64_t)_a0)); }\n");
            } else if (with_stdlib && jtok_eq(t, "ffi_buf_free")) {
                sb_append_cstr(out, "    { uint64_t _a0 = FIR_POP(); FIR_PUSH((uint64_t)fir_ffi_buf_free((int64_t)_a0)); }\n");
            } else if (with_stdlib && jtok_eq(t, "ffi_buf_ptr")) {
                sb_append_cstr(out, "    { uint64_t _a0 = FIR_POP(); FIR_PUSH((uint64_t)fir_ffi_buf_ptr((int64_t)_a0)); }\n");
            } else if (with_stdlib && jtok_eq(t, "ffi_buf_write_i64")) {
                sb_append_cstr(out, "    { uint64_t _a2 = FIR_POP(), _a1 = FIR_POP(), _a0 = FIR_POP(); FIR_PUSH((uint64_t)fir_ffi_buf_write_i64((int64_t)_a0, (int64_t)_a1, (int64_t)_a2)); }\n");
            } else if (with_stdlib && jtok_eq(t, "ffi_buf_read_i64")) {
                sb_append_cstr(out, "    { uint64_t _a1 = FIR_POP(), _a0 = FIR_POP(); FIR_PUSH((uint64_t)fir_ffi_buf_read_i64((int64_t)_a0, (int64_t)_a1)); }\n");
            } else if (with_stdlib && jtok_eq(t, "ffi_buf_write_str")) {
                sb_append_cstr(out, "    { uint64_t _a2 = FIR_POP(), _a1 = FIR_POP(), _a0 = FIR_POP(); FIR_PUSH((uint64_t)fir_ffi_buf_write_str((int64_t)_a0, (int64_t)_a1, (const char *)(uintptr_t)_a2)); }\n");
            } else if (with_stdlib && jtok_eq(t, "ffi_close")) {
                sb_append_cstr(out, "    { uint64_t _a0 = FIR_POP(); FIR_PUSH(fir_ffi_close(_a0)); }\n");
            } else if (with_stdlib && jtok_eq(t, "gl3d_open")) {
                sb_append_cstr(out, "    { uint64_t _a1 = FIR_POP(), _a0 = FIR_POP(); FIR_PUSH(fir_gl3d_open(_a0, _a1)); }\n");
            } else if (with_stdlib && jtok_eq(t, "gl3d_begin")) {
                sb_append_cstr(out, "    { uint64_t _a0 = FIR_POP(); FIR_PUSH(fir_gl3d_begin(_a0)); }\n");
            } else if (with_stdlib && jtok_eq(t, "gl3d_camera")) {
                sb_append_cstr(out, "    { uint64_t _a4 = FIR_POP(), _a3 = FIR_POP(), _a2 = FIR_POP(), _a1 = FIR_POP(), _a0 = FIR_POP(); FIR_PUSH(fir_gl3d_camera(_a0, _a1, _a2, _a3, _a4)); }\n");
            } else if (with_stdlib && jtok_eq(t, "gl3d_cube")) {
                sb_append_cstr(out, "    { uint64_t _a6 = FIR_POP(), _a5 = FIR_POP(), _a4 = FIR_POP(), _a3 = FIR_POP(), _a2 = FIR_POP(), _a1 = FIR_POP(), _a0 = FIR_POP(); FIR_PUSH(fir_gl3d_cube(_a0, _a1, _a2, _a3, _a4, _a5, _a6)); }\n");
            } else if (with_stdlib && jtok_eq(t, "gl3d_box")) {
                sb_append_cstr(out, "    { uint64_t _a7 = FIR_POP(), _a6 = FIR_POP(), _a5 = FIR_POP(), _a4 = FIR_POP(), _a3 = FIR_POP(), _a2 = FIR_POP(), _a1 = FIR_POP(), _a0 = FIR_POP(); FIR_PUSH(fir_gl3d_box(_a0, _a1, _a2, _a3, _a4, _a5, _a6, _a7)); }\n");
            } else if (with_stdlib && jtok_eq(t, "gl3d_hud_rect")) {
                sb_append_cstr(out, "    { uint64_t _a4 = FIR_POP(), _a3 = FIR_POP(), _a2 = FIR_POP(), _a1 = FIR_POP(), _a0 = FIR_POP(); FIR_PUSH(fir_gl3d_hud_rect(_a0, _a1, _a2, _a3, _a4)); }\n");
            } else if (with_stdlib && jtok_eq(t, "gl3d_hud_num")) {
                sb_append_cstr(out, "    { uint64_t _a3 = FIR_POP(), _a2 = FIR_POP(), _a1 = FIR_POP(), _a0 = FIR_POP(); FIR_PUSH(fir_gl3d_hud_num(_a0, _a1, _a2, _a3)); }\n");
            } else if (with_stdlib && jtok_eq(t, "gl3d_fps")) {
                sb_append_cstr(out, "    { FIR_PUSH(fir_gl3d_fps()); }\n");
            } else if (with_stdlib && jtok_eq(t, "gl3d_present")) {
                sb_append_cstr(out, "    { FIR_PUSH(fir_gl3d_present()); }\n");
            } else if (with_stdlib && jtok_eq(t, "gl3d_key")) {
                sb_append_cstr(out, "    { uint64_t _a0 = FIR_POP(); FIR_PUSH(fir_gl3d_key(_a0)); }\n");
            } else if (with_stdlib && jtok_eq(t, "gl3d_close")) {
                sb_append_cstr(out, "    { FIR_PUSH(fir_gl3d_close()); }\n");
            } else if (with_stdlib && jtok_eq(t, "gl3d_width")) {
                sb_append_cstr(out, "    { FIR_PUSH(fir_gl3d_width()); }\n");
            } else if (with_stdlib && jtok_eq(t, "gl3d_height")) {
                sb_append_cstr(out, "    { FIR_PUSH(fir_gl3d_height()); }\n");
            } else if (with_stdlib && jtok_eq(t, "gl3d_key_down")) {
                sb_append_cstr(out, "    { uint64_t _a0 = FIR_POP(); FIR_PUSH((uint64_t)fir_gl3d_key_down((int64_t)_a0)); }\n");
            } else if (with_stdlib && jtok_eq(t, "gl3d_mouse_x")) {
                sb_append_cstr(out, "    { FIR_PUSH((uint64_t)fir_gl3d_mouse_x()); }\n");
            } else if (with_stdlib && jtok_eq(t, "gl3d_mouse_y")) {
                sb_append_cstr(out, "    { FIR_PUSH((uint64_t)fir_gl3d_mouse_y()); }\n");
            } else if (with_stdlib && jtok_eq(t, "gl3d_mouse_btn")) {
                sb_append_cstr(out, "    { FIR_PUSH((uint64_t)fir_gl3d_mouse_btn()); }\n");
            } else if (with_stdlib && jtok_eq(t, "gl3d_tex_checker")) {
                sb_append_cstr(out, "    { uint64_t _a2 = FIR_POP(), _a1 = FIR_POP(), _a0 = FIR_POP(); FIR_PUSH((uint64_t)fir_gl3d_tex_checker((int64_t)_a0, (int64_t)_a1, (int64_t)_a2)); }\n");
            } else if (with_stdlib && jtok_eq(t, "gl3d_tex_load")) {
                sb_append_cstr(out, "    { uint64_t _a0 = FIR_POP(); FIR_PUSH((uint64_t)fir_gl3d_tex_load((const char *)(uintptr_t)_a0)); }\n");
            } else if (with_stdlib && jtok_eq(t, "gl3d_tex_bind")) {
                sb_append_cstr(out, "    { uint64_t _a0 = FIR_POP(); FIR_PUSH((uint64_t)fir_gl3d_tex_bind((int64_t)_a0)); }\n");
            } else if (with_stdlib && jtok_eq(t, "gl3d_tex_free")) {
                sb_append_cstr(out, "    { uint64_t _a0 = FIR_POP(); FIR_PUSH((uint64_t)fir_gl3d_tex_free((int64_t)_a0)); }\n");
            } else if (with_stdlib && jtok_eq(t, "gl3d_light")) {
                sb_append_cstr(out, "    { uint64_t _a2 = FIR_POP(), _a1 = FIR_POP(), _a0 = FIR_POP(); FIR_PUSH((uint64_t)fir_gl3d_light((int64_t)_a0, (int64_t)_a1, (int64_t)_a2)); }\n");
            } else if (with_stdlib && jtok_eq(t, "gl3d_blend")) {
                sb_append_cstr(out, "    { uint64_t _a0 = FIR_POP(); FIR_PUSH((uint64_t)fir_gl3d_blend((int64_t)_a0)); }\n");
            } else if (with_stdlib && jtok_eq(t, "gl3d_tri")) {
                sb_append_cstr(out, "    { uint64_t _a9=FIR_POP(),_a8=FIR_POP(),_a7=FIR_POP(),_a6=FIR_POP(),_a5=FIR_POP(),_a4=FIR_POP(),_a3=FIR_POP(),_a2=FIR_POP(),_a1=FIR_POP(),_a0=FIR_POP(); FIR_PUSH((uint64_t)fir_gl3d_tri((int64_t)_a0,(int64_t)_a1,(int64_t)_a2,(int64_t)_a3,(int64_t)_a4,(int64_t)_a5,(int64_t)_a6,(int64_t)_a7,(int64_t)_a8,(int64_t)_a9)); }\n");
            } else if (with_stdlib && jtok_eq(t, "gl3d_sphere")) {
                sb_append_cstr(out, "    { uint64_t _a5=FIR_POP(),_a4=FIR_POP(),_a3=FIR_POP(),_a2=FIR_POP(),_a1=FIR_POP(),_a0=FIR_POP(); FIR_PUSH((uint64_t)fir_gl3d_sphere((int64_t)_a0,(int64_t)_a1,(int64_t)_a2,(int64_t)_a3,(int64_t)_a4,(int64_t)_a5)); }\n");
            } else if (with_stdlib && jtok_eq(t, "gl3d_plane")) {
                sb_append_cstr(out, "    { uint64_t _a6=FIR_POP(),_a5=FIR_POP(),_a4=FIR_POP(),_a3=FIR_POP(),_a2=FIR_POP(),_a1=FIR_POP(),_a0=FIR_POP(); FIR_PUSH((uint64_t)fir_gl3d_plane((int64_t)_a0,(int64_t)_a1,(int64_t)_a2,(int64_t)_a3,(int64_t)_a4,(int64_t)_a5,(int64_t)_a6)); }\n");
            } else if (with_stdlib && jtok_eq(t, "gl3d_mesh_load")) {
                sb_append_cstr(out, "    { uint64_t _a0 = FIR_POP(); FIR_PUSH((uint64_t)fir_gl3d_mesh_load((const char *)(uintptr_t)_a0)); }\n");
            } else if (with_stdlib && jtok_eq(t, "gl3d_mesh_draw")) {
                sb_append_cstr(out, "    { uint64_t _a8=FIR_POP(),_a7=FIR_POP(),_a6=FIR_POP(),_a5=FIR_POP(),_a4=FIR_POP(),_a3=FIR_POP(),_a2=FIR_POP(),_a1=FIR_POP(),_a0=FIR_POP(); FIR_PUSH((uint64_t)fir_gl3d_mesh_draw((int64_t)_a0,(int64_t)_a1,(int64_t)_a2,(int64_t)_a3,(int64_t)_a4,(int64_t)_a5,(int64_t)_a6,(int64_t)_a7,(int64_t)_a8)); }\n");
            } else if (with_stdlib && jtok_eq(t, "gl3d_mesh_free")) {
                sb_append_cstr(out, "    { uint64_t _a0 = FIR_POP(); FIR_PUSH((uint64_t)fir_gl3d_mesh_free((int64_t)_a0)); }\n");
            } else if (with_stdlib && jtok_eq(t, "gl3d_hud_text")) {
                sb_append_cstr(out, "    { uint64_t _a4=FIR_POP(),_a3=FIR_POP(),_a2=FIR_POP(),_a1=FIR_POP(),_a0=FIR_POP(); FIR_PUSH((uint64_t)fir_gl3d_hud_text((int64_t)_a0,(int64_t)_a1,(const char *)(uintptr_t)_a2,(int64_t)_a3,(int64_t)_a4)); }\n");
            } else if (with_stdlib && jtok_eq(t, "gl3d_fov")) {
                sb_append_cstr(out, "    { uint64_t _a0=FIR_POP(); FIR_PUSH((uint64_t)fir_gl3d_fov((int64_t)_a0)); }\n");
            } else if (with_stdlib && jtok_eq(t, "gl3d_look_at")) {
                sb_append_cstr(out, "    { uint64_t _a5=FIR_POP(),_a4=FIR_POP(),_a3=FIR_POP(),_a2=FIR_POP(),_a1=FIR_POP(),_a0=FIR_POP(); FIR_PUSH((uint64_t)fir_gl3d_look_at((int64_t)_a0,(int64_t)_a1,(int64_t)_a2,(int64_t)_a3,(int64_t)_a4,(int64_t)_a5)); }\n");
            } else if (with_stdlib && jtok_eq(t, "gl3d_fog")) {
                sb_append_cstr(out, "    { uint64_t _a3=FIR_POP(),_a2=FIR_POP(),_a1=FIR_POP(),_a0=FIR_POP(); FIR_PUSH((uint64_t)fir_gl3d_fog((int64_t)_a0,(int64_t)_a1,(int64_t)_a2,(int64_t)_a3)); }\n");
            } else if (with_stdlib && jtok_eq(t, "gl3d_cylinder")) {
                sb_append_cstr(out, "    { uint64_t _a6=FIR_POP(),_a5=FIR_POP(),_a4=FIR_POP(),_a3=FIR_POP(),_a2=FIR_POP(),_a1=FIR_POP(),_a0=FIR_POP(); FIR_PUSH((uint64_t)fir_gl3d_cylinder((int64_t)_a0,(int64_t)_a1,(int64_t)_a2,(int64_t)_a3,(int64_t)_a4,(int64_t)_a5,(int64_t)_a6)); }\n");
            } else if (with_stdlib && jtok_eq(t, "gl3d_line")) {
                sb_append_cstr(out, "    { uint64_t _a6=FIR_POP(),_a5=FIR_POP(),_a4=FIR_POP(),_a3=FIR_POP(),_a2=FIR_POP(),_a1=FIR_POP(),_a0=FIR_POP(); FIR_PUSH((uint64_t)fir_gl3d_line((int64_t)_a0,(int64_t)_a1,(int64_t)_a2,(int64_t)_a3,(int64_t)_a4,(int64_t)_a5,(int64_t)_a6)); }\n");
            } else if (with_stdlib && jtok_eq(t, "gl3d_grid")) {
                sb_append_cstr(out, "    { uint64_t _a3=FIR_POP(),_a2=FIR_POP(),_a1=FIR_POP(),_a0=FIR_POP(); FIR_PUSH((uint64_t)fir_gl3d_grid((int64_t)_a0,(int64_t)_a1,(int64_t)_a2,(int64_t)_a3)); }\n");
            } else if (with_stdlib && jtok_eq(t, "gl3d_wireframe")) {
                sb_append_cstr(out, "    { uint64_t _a0=FIR_POP(); FIR_PUSH((uint64_t)fir_gl3d_wireframe((int64_t)_a0)); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk_init")) {
                sb_append_cstr(out, "    { FIR_PUSH(fir_vk_init()); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk_device_count")) {
                sb_append_cstr(out, "    { FIR_PUSH(fir_vk_device_count()); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk_device_vendor")) {
                sb_append_cstr(out, "    { FIR_PUSH(fir_vk_device_vendor()); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk_device_api_ver")) {
                sb_append_cstr(out, "    { FIR_PUSH(fir_vk_device_api_ver()); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk_alloc_buf")) {
                sb_append_cstr(out, "    { uint64_t _a0 = FIR_POP(); FIR_PUSH(fir_vk_alloc_buf(_a0)); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk_free_buf")) {
                sb_append_cstr(out, "    { uint64_t _a0 = FIR_POP(); FIR_PUSH(fir_vk_free_buf(_a0)); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk_print_info")) {
                sb_append_cstr(out, "    { FIR_PUSH(fir_vk_print_info()); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk_shutdown")) {
                sb_append_cstr(out, "    { FIR_PUSH(fir_vk_shutdown()); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk3d_open")) {
                sb_append_cstr(out, "    { uint64_t _a1 = FIR_POP(), _a0 = FIR_POP(); FIR_PUSH(fir_vk3d_open(_a0, _a1)); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk3d_begin")) {
                sb_append_cstr(out, "    { uint64_t _a0 = FIR_POP(); FIR_PUSH(fir_vk3d_begin(_a0)); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk3d_camera")) {
                sb_append_cstr(out, "    { uint64_t _a4 = FIR_POP(), _a3 = FIR_POP(), _a2 = FIR_POP(), _a1 = FIR_POP(), _a0 = FIR_POP(); FIR_PUSH(fir_vk3d_camera(_a0, _a1, _a2, _a3, _a4)); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk3d_cube")) {
                sb_append_cstr(out, "    { uint64_t _a3 = FIR_POP(), _a2 = FIR_POP(), _a1 = FIR_POP(), _a0 = FIR_POP(); FIR_PUSH(fir_vk3d_cube(_a0, _a1, _a2, _a3)); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk3d_box")) {
                sb_append_cstr(out, "    { uint64_t _a6 = FIR_POP(), _a5 = FIR_POP(), _a4 = FIR_POP(), _a3 = FIR_POP(), _a2 = FIR_POP(), _a1 = FIR_POP(), _a0 = FIR_POP(); FIR_PUSH(fir_vk3d_box(_a0, _a1, _a2, _a3, _a4, _a5, _a6)); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk3d_hud_rect")) {
                sb_append_cstr(out, "    { uint64_t _a4 = FIR_POP(), _a3 = FIR_POP(), _a2 = FIR_POP(), _a1 = FIR_POP(), _a0 = FIR_POP(); FIR_PUSH(fir_vk3d_hud_rect(_a0, _a1, _a2, _a3, _a4)); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk3d_hud_num")) {
                sb_append_cstr(out, "    { uint64_t _a3 = FIR_POP(), _a2 = FIR_POP(), _a1 = FIR_POP(), _a0 = FIR_POP(); FIR_PUSH(fir_vk3d_hud_num(_a0, _a1, _a2, _a3)); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk3d_fps")) {
                sb_append_cstr(out, "    { FIR_PUSH(fir_vk3d_fps()); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk3d_present")) {
                sb_append_cstr(out, "    { FIR_PUSH(fir_vk3d_present()); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk3d_key")) {
                sb_append_cstr(out, "    { uint64_t _a0 = FIR_POP(); FIR_PUSH(fir_vk3d_key(_a0)); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk3d_key_down")) {
                sb_append_cstr(out, "    { uint64_t _a0 = FIR_POP(); FIR_PUSH((uint64_t)fir_vk3d_key_down((int64_t)_a0)); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk3d_mouse_x")) {
                sb_append_cstr(out, "    { FIR_PUSH((uint64_t)fir_vk3d_mouse_x()); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk3d_mouse_y")) {
                sb_append_cstr(out, "    { FIR_PUSH((uint64_t)fir_vk3d_mouse_y()); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk3d_mouse_btn")) {
                sb_append_cstr(out, "    { FIR_PUSH((uint64_t)fir_vk3d_mouse_btn()); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk3d_light")) {
                sb_append_cstr(out, "    { uint64_t _a2 = FIR_POP(), _a1 = FIR_POP(), _a0 = FIR_POP(); FIR_PUSH((uint64_t)fir_vk3d_light((int64_t)_a0, (int64_t)_a1, (int64_t)_a2)); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk3d_tri")) {
                sb_append_cstr(out, "    { uint64_t _a9=FIR_POP(),_a8=FIR_POP(),_a7=FIR_POP(),_a6=FIR_POP(),_a5=FIR_POP(),_a4=FIR_POP(),_a3=FIR_POP(),_a2=FIR_POP(),_a1=FIR_POP(),_a0=FIR_POP(); FIR_PUSH((uint64_t)fir_vk3d_tri((int64_t)_a0,(int64_t)_a1,(int64_t)_a2,(int64_t)_a3,(int64_t)_a4,(int64_t)_a5,(int64_t)_a6,(int64_t)_a7,(int64_t)_a8,(int64_t)_a9)); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk3d_load_spirv")) {
                sb_append_cstr(out, "    { uint64_t _a1 = FIR_POP(), _a0 = FIR_POP(); FIR_PUSH((uint64_t)fir_vk3d_load_spirv((const char *)(uintptr_t)_a0, (const char *)(uintptr_t)_a1)); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk3d_width")) {
                sb_append_cstr(out, "    { FIR_PUSH(fir_vk3d_width()); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk3d_height")) {
                sb_append_cstr(out, "    { FIR_PUSH(fir_vk3d_height()); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk3d_tex_checker")) {
                sb_append_cstr(out, "    { uint64_t _a2 = FIR_POP(), _a1 = FIR_POP(), _a0 = FIR_POP(); FIR_PUSH((uint64_t)fir_vk3d_tex_checker((int64_t)_a0, (int64_t)_a1, (int64_t)_a2)); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk3d_tex_load")) {
                sb_append_cstr(out, "    { uint64_t _a0 = FIR_POP(); FIR_PUSH((uint64_t)fir_vk3d_tex_load((const char *)(uintptr_t)_a0)); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk3d_tex_bind")) {
                sb_append_cstr(out, "    { uint64_t _a0 = FIR_POP(); FIR_PUSH((uint64_t)fir_vk3d_tex_bind((int64_t)_a0)); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk3d_tex_free")) {
                sb_append_cstr(out, "    { uint64_t _a0 = FIR_POP(); FIR_PUSH((uint64_t)fir_vk3d_tex_free((int64_t)_a0)); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk3d_mesh_load")) {
                sb_append_cstr(out, "    { uint64_t _a0 = FIR_POP(); FIR_PUSH((uint64_t)fir_vk3d_mesh_load((const char *)(uintptr_t)_a0)); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk3d_mesh_draw")) {
                sb_append_cstr(out, "    { uint64_t _a8=FIR_POP(),_a7=FIR_POP(),_a6=FIR_POP(),_a5=FIR_POP(),_a4=FIR_POP(),_a3=FIR_POP(),_a2=FIR_POP(),_a1=FIR_POP(),_a0=FIR_POP(); FIR_PUSH((uint64_t)fir_vk3d_mesh_draw((int64_t)_a0,(int64_t)_a1,(int64_t)_a2,(int64_t)_a3,(int64_t)_a4,(int64_t)_a5,(int64_t)_a6,(int64_t)_a7,(int64_t)_a8)); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk3d_mesh_free")) {
                sb_append_cstr(out, "    { uint64_t _a0 = FIR_POP(); FIR_PUSH((uint64_t)fir_vk3d_mesh_free((int64_t)_a0)); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk3d_light_set")) {
                sb_append_cstr(out, "    { uint64_t _a5=FIR_POP(),_a4=FIR_POP(),_a3=FIR_POP(),_a2=FIR_POP(),_a1=FIR_POP(),_a0=FIR_POP(); FIR_PUSH((uint64_t)fir_vk3d_light_set((int64_t)_a0,(int64_t)_a1,(int64_t)_a2,(int64_t)_a3,(int64_t)_a4,(int64_t)_a5)); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk3d_blend")) {
                sb_append_cstr(out, "    { uint64_t _a0 = FIR_POP(); FIR_PUSH((uint64_t)fir_vk3d_blend((int64_t)_a0)); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk3d_fog")) {
                sb_append_cstr(out, "    { uint64_t _a3=FIR_POP(),_a2=FIR_POP(),_a1=FIR_POP(),_a0=FIR_POP(); FIR_PUSH((uint64_t)fir_vk3d_fog((int64_t)_a0,(int64_t)_a1,(int64_t)_a2,(int64_t)_a3)); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk3d_material")) {
                sb_append_cstr(out, "    { uint64_t _a2=FIR_POP(),_a1=FIR_POP(),_a0=FIR_POP(); FIR_PUSH((uint64_t)fir_vk3d_material((int64_t)_a0,(int64_t)_a1,(int64_t)_a2)); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk3d_sphere")) {
                sb_append_cstr(out, "    { uint64_t _a5=FIR_POP(),_a4=FIR_POP(),_a3=FIR_POP(),_a2=FIR_POP(),_a1=FIR_POP(),_a0=FIR_POP(); FIR_PUSH((uint64_t)fir_vk3d_sphere((int64_t)_a0,(int64_t)_a1,(int64_t)_a2,(int64_t)_a3,(int64_t)_a4,(int64_t)_a5)); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk3d_plane")) {
                sb_append_cstr(out, "    { uint64_t _a6=FIR_POP(),_a5=FIR_POP(),_a4=FIR_POP(),_a3=FIR_POP(),_a2=FIR_POP(),_a1=FIR_POP(),_a0=FIR_POP(); FIR_PUSH((uint64_t)fir_vk3d_plane((int64_t)_a0,(int64_t)_a1,(int64_t)_a2,(int64_t)_a3,(int64_t)_a4,(int64_t)_a5,(int64_t)_a6)); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk3d_cylinder")) {
                sb_append_cstr(out, "    { uint64_t _a6=FIR_POP(),_a5=FIR_POP(),_a4=FIR_POP(),_a3=FIR_POP(),_a2=FIR_POP(),_a1=FIR_POP(),_a0=FIR_POP(); FIR_PUSH((uint64_t)fir_vk3d_cylinder((int64_t)_a0,(int64_t)_a1,(int64_t)_a2,(int64_t)_a3,(int64_t)_a4,(int64_t)_a5,(int64_t)_a6)); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk3d_line")) {
                sb_append_cstr(out, "    { uint64_t _a6=FIR_POP(),_a5=FIR_POP(),_a4=FIR_POP(),_a3=FIR_POP(),_a2=FIR_POP(),_a1=FIR_POP(),_a0=FIR_POP(); FIR_PUSH((uint64_t)fir_vk3d_line((int64_t)_a0,(int64_t)_a1,(int64_t)_a2,(int64_t)_a3,(int64_t)_a4,(int64_t)_a5,(int64_t)_a6)); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk3d_hud_text")) {
                sb_append_cstr(out, "    { uint64_t _a4=FIR_POP(),_a3=FIR_POP(),_a2=FIR_POP(),_a1=FIR_POP(),_a0=FIR_POP(); FIR_PUSH((uint64_t)fir_vk3d_hud_text((int64_t)_a0,(int64_t)_a1,(const char *)(uintptr_t)_a2,(int64_t)_a3,(int64_t)_a4)); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk3d_hud_sprite")) {
                sb_append_cstr(out, "    { uint64_t _a5=FIR_POP(),_a4=FIR_POP(),_a3=FIR_POP(),_a2=FIR_POP(),_a1=FIR_POP(),_a0=FIR_POP(); FIR_PUSH((uint64_t)fir_vk3d_hud_sprite((int64_t)_a0,(int64_t)_a1,(int64_t)_a2,(int64_t)_a3,(int64_t)_a4,(int64_t)_a5)); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk3d_fov")) {
                sb_append_cstr(out, "    { uint64_t _a0=FIR_POP(); FIR_PUSH((uint64_t)fir_vk3d_fov((int64_t)_a0)); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk3d_look_at")) {
                sb_append_cstr(out, "    { uint64_t _a5=FIR_POP(),_a4=FIR_POP(),_a3=FIR_POP(),_a2=FIR_POP(),_a1=FIR_POP(),_a0=FIR_POP(); FIR_PUSH((uint64_t)fir_vk3d_look_at((int64_t)_a0,(int64_t)_a1,(int64_t)_a2,(int64_t)_a3,(int64_t)_a4,(int64_t)_a5)); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk3d_sky")) {
                sb_append_cstr(out, "    { uint64_t _a2=FIR_POP(),_a1=FIR_POP(),_a0=FIR_POP(); FIR_PUSH((uint64_t)fir_vk3d_sky((int64_t)_a0,(int64_t)_a1,(int64_t)_a2)); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk3d_grid")) {
                sb_append_cstr(out, "    { uint64_t _a3=FIR_POP(),_a2=FIR_POP(),_a1=FIR_POP(),_a0=FIR_POP(); FIR_PUSH((uint64_t)fir_vk3d_grid((int64_t)_a0,(int64_t)_a1,(int64_t)_a2,(int64_t)_a3)); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk3d_wireframe")) {
                sb_append_cstr(out, "    { uint64_t _a0=FIR_POP(); FIR_PUSH((uint64_t)fir_vk3d_wireframe((int64_t)_a0)); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk3d_cull")) {
                sb_append_cstr(out, "    { uint64_t _a0=FIR_POP(); FIR_PUSH((uint64_t)fir_vk3d_cull((int64_t)_a0)); }\n");
            } else if (with_stdlib && jtok_eq(t, "vk3d_close")) {
                sb_append_cstr(out, "    { FIR_PUSH(fir_vk3d_close()); }\n");
            } else if (with_stdlib && jtok_eq(t, "json_valid")) {
                sb_append_cstr(out, "    { uint64_t _a0 = FIR_POP(); FIR_PUSH(fir_json_valid(_a0)); }\n");
            } else if (with_stdlib && jtok_eq(t, "web_log")) {
                sb_append_cstr(out, "    { uint64_t _a0 = FIR_POP(); printf(\"%llu\\n\", (unsigned long long)_a0); FIR_PUSH(0ULL); }\n");
            } else if (jtok_eq(t, "break")) {
                sb_append_cstr(out, "    break;\n");
            } else if (jtok_eq(t, "continue")) {
                sb_append_cstr(out, "    continue;\n");
            } else if (jtok_eq(t, "return")) {
                if (has_ret) {
                    sb_append_cstr(out, "    return FIR_POP();\n");
                } else {
                    sb_append_cstr(out, "    return;\n");
                }
            } else {
                int found = -1;
                for (int fi = 0; fi < n_fns; fi++) {
                    if (strlen(fns[fi].name) == t->len && memcmp(fns[fi].name, t->ptr, t->len) == 0) {
                        found = fi;
                        break;
                    }
                }
                if (found < 0) {
                    fprintf(stderr, "jud_emit_c99: unknown function :%.*s\n", (int)t->len, t->ptr);
                    return 1;
                }
                const JFnInfo *cf = &fns[found];
                sb_append_cstr(out, "    { ");
                for (int k = cf->argc - 1; k >= 0; k--) {
                    sb_appendf(out, "uint64_t _ca%d = FIR_POP(); ", k);
                }
                if (cf->has_ret) sb_appendf(out, "FIR_PUSH(jfn_%s(", cf->name);
                else sb_appendf(out, "jfn_%s(", cf->name);
                for (int k = 0; k < cf->argc; k++) {
                    if (k > 0) sb_append_cstr(out, ", ");
                    sb_appendf(out, "_ca%d", k);
                }
                if (cf->has_ret) sb_append_cstr(out, ")); }\n");
                else sb_append_cstr(out, "); }\n");
            }
            continue;
        }
        fprintf(stderr, "jud_emit_c99: unexpected token kind %d ('%.*s')\n",
                (int)t->kind, (int)t->len, t->ptr);
        return 1;
    }
    if (blk_sp != 0 || let_sp != 0) {
        fprintf(stderr, "jud_emit_c99: unclosed block or let binding at end of body (blk_sp=%d, let_sp=%d)\n",
                blk_sp, let_sp);
        return 1;
    }
    return 0;
}

static int jud_compile_to_c99(
    const char *jud_src,
    size_t jud_len,
    int with_stdlib,
    uint64_t isa_seed,
    const uint16_t hc_ids[24],
    const char *rt_c_path,
    const char *entry_fn,
    int print_result,
    StrBuf *out
) {
    JTokVec tv;
    if (jud_tokenize(jud_src, jud_len, &tv) != 0) return 1;

    size_t pos = 0;
    uint64_t word_mask = 0xFFULL;
    if (pos + 2 < tv.count && tv.items[pos].kind == JTOK_PERCENT &&
        tv.items[pos + 1].kind == JTOK_IDENT && tv.items[pos + 2].kind == JTOK_SEMI) {
        if (jtok_eq(&tv.items[pos + 1], "u8")) word_mask = 0xFFULL;
        else if (jtok_eq(&tv.items[pos + 1], "u16")) word_mask = 0xFFFFULL;
        else if (jtok_eq(&tv.items[pos + 1], "u32")) word_mask = 0xFFFFFFFFULL;
        else if (jtok_eq(&tv.items[pos + 1], "u64")) word_mask = 0xFFFFFFFFFFFFFFFFULL;
        pos += 3;
    }

    JFnInfo fns[128];
    int n_fns = 0;
    size_t top_start = 0, top_end = 0;

    while (pos < tv.count && tv.items[pos].kind != JTOK_EOF) {
        if (tv.items[pos].kind == JTOK_COLON_IDENT &&
            pos + 1 < tv.count && tv.items[pos + 1].kind == JTOK_OP &&
            jtok_eq(&tv.items[pos + 1], "<")) {
            if (n_fns >= 128) { free(tv.items); return 1; }
            JFnInfo *fn = &fns[n_fns++];
            memset(fn, 0, sizeof(*fn));
            size_t nl = tv.items[pos].len < 127 ? tv.items[pos].len : 127;
            memcpy(fn->name, tv.items[pos].ptr, nl);
            fn->name[nl] = '\0';
            pos += 2; /* skip :name and < */
            while (pos < tv.count && !(tv.items[pos].kind == JTOK_OP && jtok_eq(&tv.items[pos], ">"))) {
                if (tv.items[pos].kind == JTOK_IDENT) {
                    if (fn->argc >= 16) {
                        fprintf(stderr, "jud_compile_to_c99: function '%s' exceeds max 16 parameters\n", fn->name);
                        free(tv.items);
                        return 1;
                    }
                    size_t pl = tv.items[pos].len < 63 ? tv.items[pos].len : 63;
                    memcpy(fn->params[fn->argc], tv.items[pos].ptr, pl);
                    fn->params[fn->argc][pl] = '\0';
                    fn->argc++;
                    pos++;
                    if (pos < tv.count && tv.items[pos].kind == JTOK_COLON) {
                        pos++;
                        if (pos < tv.count && tv.items[pos].kind == JTOK_IDENT) pos++;
                    }
                } else {
                    pos++;
                }
            }
            if (pos < tv.count && tv.items[pos].kind == JTOK_OP && jtok_eq(&tv.items[pos], ">")) pos++;
            if (pos < tv.count && tv.items[pos].kind == JTOK_ARROW) {
                pos++;
                if (pos < tv.count && tv.items[pos].kind == JTOK_IDENT) {
                    fn->has_ret = jtok_eq(&tv.items[pos], "void") ? 0 : 1;
                    pos++;
                }
            }
            if (pos >= tv.count || tv.items[pos].kind != JTOK_LBRACE) {
                fprintf(stderr, "jud_compile_to_c99: expected '{' for function %s\n", fn->name);
                free(tv.items);
                return 1;
            }
            pos++; /* skip '{' */
            fn->body_start = pos;
            int depth = 1;
            while (pos < tv.count && depth > 0) {
                JTokKind k = tv.items[pos].kind;
                if (k == JTOK_LBRACE || k == JTOK_QBRACE || k == JTOK_HBRACE) depth++;
                else if (k == JTOK_RBRACE) depth--;
                if (depth > 0) pos++;
            }
            fn->body_end = pos;
            if (pos < tv.count && tv.items[pos].kind == JTOK_RBRACE) pos++;
            if (pos < tv.count && tv.items[pos].kind == JTOK_SEMI) pos++;
        } else {
            top_start = pos;
            while (pos < tv.count && tv.items[pos].kind != JTOK_EOF) pos++;
            top_end = pos;
            break;
        }
    }

    FirPolyVmCtx sctx;
    FirPolyVmCtx *shield = NULL;
    if (g_fir_shield_guard_on) {
        if (fir_shield_ensure_seed() != 0) {
            free(tv.items);
            return 1;
        }
        fir_poly_vm_ctx_init(&sctx, g_fir_shield_seed);
        shield = &sctx;
    }

    sb_append_cstr(out, "/* Generated by judecca-selfhost (Zero Rust AOT) */\n#ifndef _POSIX_C_SOURCE\n#define _POSIX_C_SOURCE 200809L\n#endif\n#ifndef _DEFAULT_SOURCE\n#define _DEFAULT_SOURCE\n#endif\n");
    sb_append_cstr(out, "#include <stdint.h>\n#include <stdio.h>\n#include <stdlib.h>\n#include <unistd.h>\n\n");
    sb_append_cstr(out,
        "#define FIR_STACK_CAP 1024\n"
        "#define FIR_PUSH(v) do { if (_sp >= FIR_STACK_CAP) { fprintf(stderr, \"fir: operand stack overflow\\n\"); _exit(1); } _st[_sp++] = (uint64_t)(v); } while (0)\n"
        "#define FIR_POP() (_sp > 0 ? _st[--_sp] : 0ULL)\n\n");

    if (shield) {
        jud_emit_shield_preamble(out, shield);
    }

    if (with_stdlib) {
        sb_appendf(out, "#define FIR_STDLIB_ISA_SEED 0x%016llxULL\n", (unsigned long long)isa_seed);
        static const char *hc_names[24] = {
            "FIR_HC_F64_ADD", "FIR_HC_F64_SUB", "FIR_HC_F64_MUL", "FIR_HC_F64_DIV",
            "FIR_HC_F64_SQRT", "FIR_HC_F64_FTOI", "FIR_HC_F64_ITOF", "FIR_HC_F64_CMP",
            "FIR_HC_F64_UNMASK", "FIR_HC_FS_READ", "FIR_HC_FS_WRITE", "FIR_HC_FS_EXISTS",
            "FIR_HC_FS_SIZE", "FIR_HC_NET_LISTEN", "FIR_HC_NET_ACCEPT", "FIR_HC_NET_CONNECT",
            "FIR_HC_NET_SEND", "FIR_HC_NET_RECV", "FIR_HC_NET_CLOSE", "FIR_HC_GUI_OPEN",
            "FIR_HC_GUI_PIXEL", "FIR_HC_GUI_RECT", "FIR_HC_GUI_SAVE_PPM", "FIR_HC_GUI_CLOSE"
        };
        for (int i = 0; i < 24; i++) {
            sb_appendf(out, "#define %s 0x%04xu\n", hc_names[i], (unsigned)hc_ids[i]);
        }
        if (!rt_c_path || rt_c_path[0] == '\0') {
            fprintf(stderr, "jud_compile_to_c99: invalid runtime include path\n");
            free(tv.items);
            return 1;
        }
        for (const char *p = rt_c_path; *p; p++) {
            if (*p == '"' || *p == '\n' || *p == '\r' || *p == '\\') {
                fprintf(stderr, "jud_compile_to_c99: unsafe character in runtime include path\n");
                free(tv.items);
                return 1;
            }
        }
        sb_append_cstr(out, "#include \"");
        sb_append_cstr(out, rt_c_path);
        sb_append_cstr(out, "\"\n\n");
    } else {
        sb_append_cstr(out,
            "static uint64_t fir_hostcall_vm(uint8_t id, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4) {\n"
            "    (void)id; (void)a0; (void)a1; (void)a2; (void)a3; (void)a4; return 0ULL;\n"
            "}\n\n");
    }

    /* Forward declarations */
    for (int fi = 0; fi < n_fns; fi++) {
        const JFnInfo *fn = &fns[fi];
        sb_appendf(out, "static %s jfn_%s(", fn->has_ret ? "uint64_t" : "void", fn->name);
        if (fn->argc == 0) sb_append_cstr(out, "void");
        for (int k = 0; k < fn->argc; k++) {
            if (k > 0) sb_append_cstr(out, ", ");
            sb_appendf(out, "uint64_t v_%s", fn->params[k]);
        }
        sb_append_cstr(out, ");\n");
    }
    sb_append_cstr(out, "\n");

    /* Function definitions (buffered so _fv_exec is emitted before them only if any function uses VM) */
    StrBuf fn_defs;
    sb_init(&fn_defs);
    StrBuf *fdef_out = shield ? &fn_defs : out;
    int any_vm = 0;

    for (int fi = 0; fi < n_fns; fi++) {
        const JFnInfo *fn = &fns[fi];
        JNameSet locals;
        memset(&locals, 0, sizeof(locals));
        for (int k = 0; k < fn->argc; k++) {
            if (jns_add(&locals, fn->params[k], strlen(fn->params[k])) != 0) {
                free(fn_defs.data);
                free(tv.items);
                return 1;
            }
        }
        int param_cnt = locals.count;
        for (size_t i = fn->body_start; i + 2 < fn->body_end; i++) {
            if (tv.items[i].kind == JTOK_LBRACK &&
                tv.items[i + 1].kind == JTOK_IDENT &&
                tv.items[i + 2].kind == JTOK_DCOLON) {
                if (jns_add(&locals, tv.items[i + 1].ptr, tv.items[i + 1].len) != 0) {
                    free(fn_defs.data);
                    free(tv.items);
                    return 1;
                }
            }
        }

        JVmBuf vmbc;
        memset(&vmbc, 0, sizeof(vmbc));
        if (shield && jud_try_compile_body_vm(tv.items, fn->body_start, fn->body_end,
                                              fns, n_fns, &locals, word_mask,
                                              fn->has_ret, shield, (uint32_t)fi, &vmbc)) {
            any_vm = 1;
            jud_emit_vm_bc_array(fdef_out, (uint32_t)fi, &vmbc);
            free(vmbc.data);
            sb_appendf(fdef_out, "static %s jfn_%s(", fn->has_ret ? "uint64_t" : "void", fn->name);
            if (fn->argc == 0) sb_append_cstr(fdef_out, "void");
            for (int k = 0; k < fn->argc; k++) {
                if (k > 0) sb_append_cstr(fdef_out, ", ");
                sb_appendf(fdef_out, "uint64_t v_%s", fn->params[k]);
            }
            sb_append_cstr(fdef_out, ") {\n");
            if (fn->argc > 0) {
                sb_appendf(fdef_out, "    const uint64_t _va[%d] = { ", fn->argc);
                for (int k = 0; k < fn->argc; k++) {
                    if (k > 0) sb_append_cstr(fdef_out, ", ");
                    sb_appendf(fdef_out, "v_%s", fn->params[k]);
                }
                sb_append_cstr(fdef_out, " };\n");
                sb_appendf(fdef_out, "    %s_fv_exec(%uu, _fv_bc_%u, sizeof(_fv_bc_%u), _va, %d, %d);\n",
                           fn->has_ret ? "return " : "(void)",
                           (unsigned)fi, (unsigned)fi, (unsigned)fi, fn->argc, locals.count);
            } else {
                sb_appendf(fdef_out, "    %s_fv_exec(%uu, _fv_bc_%u, sizeof(_fv_bc_%u), NULL, 0, %d);\n",
                           fn->has_ret ? "return " : "(void)",
                           (unsigned)fi, (unsigned)fi, (unsigned)fi, locals.count);
            }
            sb_append_cstr(fdef_out, "}\n\n");
            continue;
        }

        sb_appendf(fdef_out, "static %s jfn_%s(", fn->has_ret ? "uint64_t" : "void", fn->name);
        if (fn->argc == 0) sb_append_cstr(fdef_out, "void");
        for (int k = 0; k < fn->argc; k++) {
            if (k > 0) sb_append_cstr(fdef_out, ", ");
            sb_appendf(fdef_out, "uint64_t v_%s", fn->params[k]);
        }
        sb_append_cstr(fdef_out, ") {\n    uint64_t _st[FIR_STACK_CAP];\n    int _sp = 0;\n");
        for (int k = param_cnt; k < locals.count; k++) {
            sb_appendf(fdef_out, "    uint64_t v_%s = 0;\n", locals.names[k]);
        }
        if (jud_emit_body_c99(tv.items, fn->body_start, fn->body_end, fns, n_fns, &locals, with_stdlib, word_mask, fn->has_ret, shield, fdef_out) != 0) {
            free(fn_defs.data);
            free(tv.items);
            return 1;
        }
        if (fn->has_ret) {
            sb_append_cstr(fdef_out, "    return (_sp > 0) ? _st[_sp - 1] : 0ULL;\n");
        }
        sb_append_cstr(fdef_out, "}\n\n");
    }

    int has_top = (top_end > top_start);
    if (has_top) {
        JNameSet locals;
        memset(&locals, 0, sizeof(locals));
        for (size_t i = top_start; i + 2 < top_end; i++) {
            if (tv.items[i].kind == JTOK_LBRACK &&
                tv.items[i + 1].kind == JTOK_IDENT &&
                tv.items[i + 2].kind == JTOK_DCOLON) {
                if (jns_add(&locals, tv.items[i + 1].ptr, tv.items[i + 1].len) != 0) {
                    free(fn_defs.data);
                    free(tv.items);
                    return 1;
                }
            }
        }
        JVmBuf vmbc;
        memset(&vmbc, 0, sizeof(vmbc));
        if (shield && jud_try_compile_body_vm(tv.items, top_start, top_end,
                                              fns, n_fns, &locals, word_mask,
                                              1, shield, (uint32_t)n_fns, &vmbc)) {
            any_vm = 1;
            jud_emit_vm_bc_array(fdef_out, (uint32_t)n_fns, &vmbc);
            free(vmbc.data);
            sb_appendf(fdef_out,
                       "static uint64_t jfn___top(void) {\n"
                       "    return _fv_exec(%uu, _fv_bc_%u, sizeof(_fv_bc_%u), NULL, 0, %d);\n"
                       "}\n\n",
                       (unsigned)n_fns, (unsigned)n_fns, (unsigned)n_fns, locals.count);
        } else {
            sb_append_cstr(fdef_out, "static uint64_t jfn___top(void) {\n    uint64_t _st[FIR_STACK_CAP];\n    int _sp = 0;\n");
            for (int k = 0; k < locals.count; k++) {
                sb_appendf(fdef_out, "    uint64_t v_%s = 0;\n", locals.names[k]);
            }
            if (jud_emit_body_c99(tv.items, top_start, top_end, fns, n_fns, &locals, with_stdlib, word_mask, 1, shield, fdef_out) != 0) {
                free(fn_defs.data);
                free(tv.items);
                return 1;
            }
            sb_append_cstr(fdef_out, "    return (_sp > 0) ? _st[_sp - 1] : 0ULL;\n}\n\n");
        }
    }

    if (shield) {
        if (any_vm) {
            jud_emit_shield_vm_interp(out, shield, fns, n_fns, word_mask);
        }
        if (fn_defs.len > 0) {
            sb_append(out, fn_defs.data, fn_defs.len);
        }
        free(fn_defs.data);
    }

    /* Resolve entry function */
    const char *chosen = NULL;
    int chosen_has_ret = 1;
    if (entry_fn && entry_fn[0] != '\0') {
        for (int fi = 0; fi < n_fns; fi++) {
            if (strcmp(fns[fi].name, entry_fn) == 0) {
                chosen = fns[fi].name;
                chosen_has_ret = fns[fi].has_ret;
                break;
            }
        }
        if (!chosen) {
            fprintf(stderr, "build: entry function '%s' not found\n", entry_fn);
            free(tv.items);
            return 1;
        }
    } else if (has_top) {
        chosen = "__top";
        chosen_has_ret = 1;
    } else {
        for (int fi = 0; fi < n_fns; fi++) {
            if (strcmp(fns[fi].name, "main") == 0) {
                chosen = fns[fi].name;
                chosen_has_ret = fns[fi].has_ret;
                break;
            }
        }
        if (!chosen && n_fns > 0) {
            chosen = fns[n_fns - 1].name;
            chosen_has_ret = fns[n_fns - 1].has_ret;
        }
    }

    sb_append_cstr(out, "int main(void) {\n");
    if (chosen) {
        if (chosen_has_ret) {
            sb_appendf(out, "    uint64_t ret = jfn_%s();\n", chosen);
            if (print_result) {
                sb_append_cstr(out, "    printf(\"%llu\\n\", (unsigned long long)ret);\n");
                sb_append_cstr(out, "    return 0;\n");
            } else {
                sb_append_cstr(out, "    return (int)(ret & 0xFFULL);\n");
            }
        } else {
            sb_appendf(out, "    jfn_%s();\n", chosen);
            sb_append_cstr(out, "    return 0;\n");
        }
    } else {
        sb_append_cstr(out, "    return 0;\n");
    }
    sb_append_cstr(out, "}\n");

    free(tv.items);
    return 0;
}

static uint64_t derive_stdlib_isa_seed(const uint8_t *buf, size_t len) {
    uint64_t h = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)buf[i];
        h *= 0x100000001b3ULL;
    }
    return h == 0 ? 0x4a55444543434131ULL : h;
}

/* Adapt normalized .jud for the core %u8; native compiler:
 *  - Ensures a %u8; header (replaces %u64;/%u32;/%u16; or prepends %u8;\n)
 *  - Maps u64/i64 signature types (-> u64, :u64) to word
 *  - Strips :return tokens (core .jud uses implicit trailing expression return)
 */
static int fir_adapt_jud_for_core(
    const uint8_t *jud,
    size_t jud_len,
    uint8_t **out_buf,
    size_t *out_len
) {
    StrBuf sb;
    sb_init(&sb);

    size_t i = 0;
    while (i < jud_len && (jud[i] == ' ' || jud[i] == '\t' || jud[i] == '\r' || jud[i] == '\n')) {
        i++;
    }
    if (i < jud_len && jud[i] == '%') {
        size_t semi = i;
        while (semi < jud_len && jud[semi] != ';' && jud[semi] != '\n') semi++;
        if (semi < jud_len && jud[semi] == ';') {
            sb_append_cstr(&sb, "%u8;");
            i = semi + 1;
        } else {
            sb_append_cstr(&sb, "%u8;\n");
            i = 0;
        }
    } else {
        sb_append_cstr(&sb, "%u8;\n");
        i = 0;
    }

    int in_str = 0;
    int in_line_comment = 0;
    int in_angle = 0;
    while (i < jud_len) {
        uint8_t c = jud[i];
        if (in_line_comment) {
            sb_append(&sb, (const char *)&c, 1);
            if (c == '\n') in_line_comment = 0;
            i++;
            continue;
        }
        if (in_str) {
            sb_append(&sb, (const char *)&c, 1);
            if (c == '\\' && i + 1 < jud_len) {
                i++;
                sb_append(&sb, (const char *)&jud[i], 1);
            } else if (c == '"') {
                in_str = 0;
            }
            i++;
            continue;
        }
        if (c == '/' && i + 1 < jud_len && jud[i + 1] == '/') {
            in_line_comment = 1;
            sb_append(&sb, "//", 2);
            i += 2;
            continue;
        }
        if (c == '"') {
            in_str = 1;
            sb_append(&sb, "\"", 1);
            i++;
            continue;
        }
        /* Strip :return token */
        if (c == ':' && i + 7 <= jud_len && memcmp(jud + i, ":return", 7) == 0 &&
            (i + 7 == jud_len || !jtok_is_ident_char((char)jud[i + 7]))) {
            i += 7;
            continue;
        }
        /* Rewrite -> u64 / -> i64 to -> word */
        if (c == '-' && i + 1 < jud_len && jud[i + 1] == '>') {
            sb_append(&sb, "->", 2);
            i += 2;
            while (i < jud_len && (jud[i] == ' ' || jud[i] == '\t')) {
                sb_append(&sb, (const char *)&jud[i], 1);
                i++;
            }
            if (i + 3 <= jud_len &&
                (memcmp(jud + i, "u64", 3) == 0 || memcmp(jud + i, "i64", 3) == 0) &&
                (i + 3 == jud_len || !jtok_is_ident_char((char)jud[i + 3]))) {
                sb_append_cstr(&sb, "word");
                i += 3;
            }
            continue;
        }
        /* Track <...> parameter lists to rewrite :u64 / :i64 -> :word */
        if (c == '<') {
            in_angle++;
            sb_append(&sb, "<", 1);
            i++;
            continue;
        }
        if (c == '>' && in_angle > 0) {
            in_angle--;
            sb_append(&sb, ">", 1);
            i++;
            continue;
        }
        if (in_angle > 0 && c == ':' && i + 4 <= jud_len &&
            (memcmp(jud + i + 1, "u64", 3) == 0 || memcmp(jud + i + 1, "i64", 3) == 0) &&
            (i + 4 == jud_len || !jtok_is_ident_char((char)jud[i + 4]))) {
            sb_append_cstr(&sb, ":word");
            i += 4;
            continue;
        }
        sb_append(&sb, (const char *)&c, 1);
        i++;
    }

    *out_buf = (uint8_t *)sb.data;
    *out_len = sb.len;
    return (*out_buf != NULL) ? 0 : 1;
}

static int g_fir_enc_strings_on = 0;
static int g_fir_shield_guard_on = 0;
static uint8_t g_fir_shield_seed[32];
static int g_fir_shield_seed_set = 0;

static int jud_has_ext_ci(const char *path, const char *ext) {
    if (!path || !ext) return 0;
    size_t pl = strlen(path), el = strlen(ext);
    if (pl < el) return 0;
    for (size_t i = 0; i < el; i++) {
        unsigned char a = (unsigned char)path[pl - el + i];
        unsigned char b = (unsigned char)ext[i];
        if (a >= 'A' && a <= 'Z') a = (unsigned char)(a - 'A' + 'a');
        if (b >= 'A' && b <= 'Z') b = (unsigned char)(b - 'A' + 'a');
        if (a != b) return 0;
    }
    return 1;
}

static int jud_requires_surface_norm(const char *in_path, const uint8_t *src, size_t len) {
    if (jud_has_ext_ci(in_path, ".jds") || jud_has_ext_ci(in_path, ".jjs") ||
        jud_has_ext_ci(in_path, ".jai") || jud_has_ext_ci(in_path, ".j9") ||
        jud_has_ext_ci(in_path, ".ghost")) {
        return 1;
    }
    if (!src || len == 0) return 0;
    size_t i = 0;
    if (len >= 3 && src[0] == 0xEF && src[1] == 0xBB && src[2] == 0xBF) i = 3;
    while (i < len) {
        uint8_t b = src[i];
        if (b == ' ' || b == '\t' || b == '\r' || b == '\n') { i++; continue; }
        if (b == '/' && i + 1 < len && src[i + 1] == '/') {
            i += 2;
            while (i < len && src[i] != '\n') i++;
            continue;
        }
        if (b == '/' && i + 1 < len && src[i + 1] == '*') {
            i += 2;
            while (i + 1 < len && !(src[i] == '*' && src[i + 1] == '/')) i++;
            i = (i + 1 < len) ? (i + 2) : len;
            continue;
        }
        break;
    }
    if (i >= len) return 0;
    if (src[i] == '(' || src[i] >= 0x80) return 1;
    if (src[i] == '%' || src[i] == ':') return 0;
    static const char * const surf_kws[] = {
        "fn", "function", "let", "const", "var", "if", "while", "for",
        "return", "print", "println", "import", "export", "pub", "async"
    };
    for (size_t k = 0; k < sizeof(surf_kws) / sizeof(surf_kws[0]); k++) {
        size_t kl = strlen(surf_kws[k]);
        if (i + kl < len && memcmp(src + i, surf_kws[k], kl) == 0) {
            char nx = (char)src[i + kl];
            if (!jtok_is_ident_char(nx)) return 1;
        }
    }
    return 0;
}

static int cmd_build_or_run(
    int do_run,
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

    int needs_norm = jud_requires_surface_norm(in_path, src, src_len);
    if (needs_norm && src_len >= 65535) {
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
    if (judecca_fn_surface_normalize_to_jud != NULL && src_len > 0 && src_len < 65535) {
        if (compile_source_bytes((void *)judecca_fn_surface_normalize_to_jud, src, src_len, &jud, &jud_len) != 0) {
            fprintf(stderr, "surface normalization failed for %s\n", in_path);
            free(src);
            return 1;
        }
    } else {
        jud = (uint8_t *)malloc(src_len + 1);
        if (!jud) { free(src); return 1; }
        memcpy(jud, src, src_len);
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
    if (jud_compile_to_c99((const char *)jud, jud_len, with_stdlib, isa_seed, hc_ids, rt_c_path, entry_fn, print_result, &csrc) != 0) {
        free(csrc.data);
        free(jud);
        return 1;
    }
    free(jud);

    char tmp_dir[] = "/tmp/judecca_bld_XXXXXX";
    if (!mkdtemp(tmp_dir)) {
        fprintf(stderr, "judecca-selfhost: mkdtemp failed\n");
        free(csrc.data);
        return 1;
    }
    char tmp_c[4096];
    char tmp_exe[4096];
    snprintf(tmp_c, sizeof(tmp_c), "%s/build.c", tmp_dir);
    const char *final_out = out_path;
    if (do_run) {
        snprintf(tmp_exe, sizeof(tmp_exe), "%s/run_bin", tmp_dir);
        final_out = tmp_exe;
    }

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
    cc_argv[ci++] = "cc";
    cc_argv[ci++] = "-O2";
    cc_argv[ci++] = with_stdlib ? "-std=c11" : "-std=c99";
#ifdef __linux__
    cc_argv[ci++] = "-g0";
    cc_argv[ci++] = "-s";
    cc_argv[ci++] = "-fvisibility=hidden";
    cc_argv[ci++] = "-fno-ident";
    cc_argv[ci++] = "-Wl,--build-id=none";
#endif
    cc_argv[ci++] = "-o";
    cc_argv[ci++] = (char *)final_out;
    cc_argv[ci++] = tmp_c;
    if (with_stdlib) {
        cc_argv[ci++] = "-lm";
        cc_argv[ci++] = "-ldl";
        cc_argv[ci++] = "-lpthread";
    }
    cc_argv[ci] = NULL;

    int rc = run_process(cc_argv);
    unlink(tmp_c);
    if (rc != 0) {
        rmdir(tmp_dir);
        return 1;
    }

    if (do_run) {
        char *run_argv[2];
        run_argv[0] = (char *)final_out;
        run_argv[1] = NULL;
        int rrc = run_process(run_argv);
        unlink(final_out);
        rmdir(tmp_dir);
        return rrc;
    }
    rmdir(tmp_dir);
    return 0;
}

static int cmd_stdlib_table(const char *seed_hex) {
    uint64_t seed = strtoull(seed_hex, NULL, 16);
    uint16_t ids[24];
    if (fir_stdlib_derive_table(seed, ids) != 0) return 1;
    for (int i = 0; i < 24; i++) {
        if (i > 0) printf(",");
        printf("%04x", (unsigned)ids[i]);
    }
    printf("\n");
    return 0;
}
