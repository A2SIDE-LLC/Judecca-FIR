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
static int g_fir_vm_fast_on;
static int g_fir_wrap_every_op_on;
static int g_fir_anti_step;
static const char *g_fir_only_csv;
static const char *g_fir_exclude_csv;
static uint8_t g_fir_shield_seed[32];
static int g_fir_shield_seed_set;

static int fir_vm_fast_enabled(void) {
    if (g_fir_vm_fast_on) return 1;
    const char *e = getenv("FIR_VM_FAST");
    return (e && e[0] != '\0' && strcmp(e, "0") != 0) ? 1 : 0;
}

static int fir_wrap_every_op_enabled(void) {
    if (g_fir_wrap_every_op_on) return 1;
    const char *e = getenv("FIR_WRAP_EVERY_OP");
    return (e && e[0] != '\0' && strcmp(e, "0") != 0) ? 1 : 0;
}

static int fir_anti_step_enabled(void) {
    if (g_fir_anti_step) return 1;
    const char *e = getenv("FIR_ANTI_STEP");
    return (e && e[0] != '\0' && strcmp(e, "0") != 0) ? 1 : 0;
}

static void jud_emit_i64_f64_helpers_c(StrBuf *out, int freestanding) {
    sb_append_cstr(out,
        "#ifndef _FV_I64_F64_HELPERS_DEFINED\n"
        "#define _FV_I64_F64_HELPERS_DEFINED 1\n"
        "#if defined(__GNUC__) || defined(__clang__)\n"
        "#define _FV_H_UNUSED __attribute__((unused))\n"
        "#else\n"
        "#define _FV_H_UNUSED\n"
        "#endif\n");
    if (freestanding) {
        sb_append_cstr(out,
            "_FV_H_UNUSED static inline double _fv_u2d(uint64_t _u) {\n"
            "    double _d = 0.0;\n"
            "#if defined(__GNUC__) || defined(__clang__)\n"
            "    __builtin_memcpy(&_d, &_u, sizeof(_d));\n"
            "#else\n"
            "    union { uint64_t u; double d; } _c; _c.u = _u; _d = _c.d;\n"
            "#endif\n"
            "    return _d;\n"
            "}\n"
            "_FV_H_UNUSED static inline uint64_t _fv_d2u(double _d) {\n"
            "    uint64_t _u = 0ULL;\n"
            "#if defined(__GNUC__) || defined(__clang__)\n"
            "    __builtin_memcpy(&_u, &_d, sizeof(_u));\n"
            "#else\n"
            "    union { uint64_t u; double d; } _c; _c.d = _d; _u = _c.u;\n"
            "#endif\n"
            "    return _u;\n"
            "}\n");
    } else {
        sb_append_cstr(out,
            "_FV_H_UNUSED static inline double _fv_u2d(uint64_t _u) {\n"
            "    double _d = 0.0; memcpy(&_d, &_u, sizeof(_d)); return _d;\n"
            "}\n"
            "_FV_H_UNUSED static inline uint64_t _fv_d2u(double _d) {\n"
            "    uint64_t _u = 0ULL; memcpy(&_u, &_d, sizeof(_u)); return _u;\n"
            "}\n");
    }
    sb_append_cstr(out,
        "_FV_H_UNUSED static inline uint64_t _fv_i64_div(uint64_t _a, uint64_t _b) {\n"
        "    int64_t _sa = (int64_t)_a, _sb = (int64_t)_b;\n"
        "    if (_sb == 0) return 0ULL;\n"
        "    if (_sa == (-9223372036854775807LL - 1LL) && _sb == -1LL) return (uint64_t)_sa;\n"
        "    return (uint64_t)(_sa / _sb);\n"
        "}\n"
        "_FV_H_UNUSED static inline uint64_t _fv_i64_mod(uint64_t _a, uint64_t _b) {\n"
        "    int64_t _sa = (int64_t)_a, _sb = (int64_t)_b;\n"
        "    if (_sb == 0) return 0ULL;\n"
        "    if (_sa == (-9223372036854775807LL - 1LL) && _sb == -1LL) return 0ULL;\n"
        "    return (uint64_t)(_sa % _sb);\n"
        "}\n"
        "_FV_H_UNUSED static inline uint64_t _fv_i64_shr(uint64_t _a, uint64_t _b) {\n"
        "    unsigned _sh = (unsigned)(_b & 63ULL);\n"
        "    int64_t _sa = (int64_t)_a;\n"
        "    if (_sh == 0u) return _a;\n"
        "    if (_sa >= 0) return _a >> _sh;\n"
        "    return (_a >> _sh) | (~0ULL << (64u - _sh));\n"
        "}\n"
        "#endif\n\n");
}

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

static void jud_sb_append_masked_u64_rng(StrBuf *out, uint64_t *rng, uint64_t val, int mix_taint) {
    uint32_t form = (uint32_t)(fir_poly_splitmix64(rng) & 3u);
    if (form == 0u) {
        /* Form 0: split-add with opaque register barrier mask */
        uint64_t m = fir_poly_splitmix64(rng);
        uint64_t d = val - m;
        if (mix_taint) {
            sb_appendf(out, "((_FV_M(0x%016llxULL) + 0x%016llxULL) ^ _fv_seal_d())",
                       (unsigned long long)m, (unsigned long long)d);
        } else {
            sb_appendf(out, "(_FV_M(0x%016llxULL) + 0x%016llxULL)",
                       (unsigned long long)m, (unsigned long long)d);
        }
    } else if (form == 1u) {
        /* Form 1: split-xor with opaque register barrier mask */
        uint64_t m = fir_poly_splitmix64(rng);
        uint64_t d = val ^ m;
        if (mix_taint) {
            sb_appendf(out, "((_FV_M(0x%016llxULL) ^ 0x%016llxULL) ^ _fv_seal_d())",
                       (unsigned long long)m, (unsigned long long)d);
        } else {
            sb_appendf(out, "(_FV_M(0x%016llxULL) ^ 0x%016llxULL)",
                       (unsigned long long)m, (unsigned long long)d);
        }
    } else if (form == 2u) {
        /* Form 2: rotate-xor with opaque register barrier mask */
        uint64_t m = fir_poly_splitmix64(rng);
        uint64_t s = fir_poly_splitmix64(rng);
        unsigned r = 1u + (unsigned)(fir_poly_splitmix64(rng) % 63u);
        uint64_t d = fir_poly_vm_rotl64(val ^ s, r) ^ m;
        if (mix_taint) {
            sb_appendf(out, "((_fv_rotr(_FV_M(0x%016llxULL) ^ 0x%016llxULL, %uu) ^ 0x%016llxULL) ^ _fv_seal_d())",
                       (unsigned long long)m, (unsigned long long)d, r, (unsigned long long)s);
        } else {
            sb_appendf(out, "(_fv_rotr(_FV_M(0x%016llxULL) ^ 0x%016llxULL, %uu) ^ 0x%016llxULL)",
                       (unsigned long long)m, (unsigned long long)d, r, (unsigned long long)s);
        }
    } else {
        /* Form 3: odd-affine A*x + B mod 2^64 with opaque register barrier mask */
        uint64_t a = fir_poly_splitmix64(rng) | 1ULL;
        uint64_t x = fir_poly_splitmix64(rng);
        uint64_t b = val - (a * x);
        if (mix_taint) {
            sb_appendf(out, "(((_FV_M(0x%016llxULL) * 0x%016llxULL) + 0x%016llxULL) ^ _fv_seal_d())",
                       (unsigned long long)x, (unsigned long long)a, (unsigned long long)b);
        } else {
            sb_appendf(out, "((_FV_M(0x%016llxULL) * 0x%016llxULL) + 0x%016llxULL)",
                       (unsigned long long)x, (unsigned long long)a, (unsigned long long)b);
        }
    }
}

static void jud_sb_append_masked_u64(StrBuf *out, FirPolyVmV2Ctx *ctx, uint64_t val) {
    jud_sb_append_masked_u64_rng(out, &ctx->rng, val, 1);
}

static int jud_sb_append_decoded_str(StrBuf *out, const JTok *t) {
    size_t s_start = (t->len >= 2 && t->ptr[0] == '"') ? 1 : 0;
    size_t s_end = (t->len >= 2 && t->ptr[t->len - 1] == '"') ? (t->len - 1) : t->len;
    for (size_t k = s_start; k < s_end; ) {
        unsigned char ch = (unsigned char)t->ptr[k];
        if (ch == '\\' && k + 1 < s_end) {
            unsigned char nc = (unsigned char)t->ptr[k + 1];
            if (nc == 'x') {
                if (k + 3 >= s_end) return -1;
                int h1 = jud_hex_nibble((unsigned char)t->ptr[k + 2]);
                int h2 = jud_hex_nibble((unsigned char)t->ptr[k + 3]);
                if (h1 < 0 || h2 < 0) return -1;
                if (out) jud_sb_append_c_str_byte(out, (unsigned char)((h1 << 4) | h2));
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
            if (out) jud_sb_append_c_str_byte(out, decoded);
            k += 2;
            continue;
        }
        if (ch == '\\') return -1;
        if (out) jud_sb_append_c_str_byte(out, ch);
        k += 1;
    }
    return 0;
}

static void fir_synth_emit_wrap_c(StrBuf *out) {
    char tmp[8192];
    int n = fir_synth_format_wrap_c(tmp, sizeof(tmp));
    if (n > 0) sb_append(out, tmp, (size_t)n);
}

static void fir_synth_emit_owh_c(StrBuf *out) {
    char tmp[16384];
    int n = fir_synth_format_owh_c(tmp, sizeof(tmp));
    if (n > 0) sb_append(out, tmp, (size_t)n);
}

static void fir_synth_emit_bc_helpers_c(StrBuf *out) {
    sb_append_cstr(out,
        "_FV_UNUSED static inline uint32_t _fv_bswap32(uint32_t x) {\n"
        "#if defined(__GNUC__) || defined(__clang__)\n"
        "    return __builtin_bswap32(x);\n"
        "#else\n"
        "    return ((x & 0x000000FFu) << 24) | ((x & 0x0000FF00u) << 8) |\n"
        "           ((x & 0x00FF0000u) >> 8)  | ((x & 0xFF000000u) >> 24);\n"
        "#endif\n"
        "}\n"
        "_FV_UNUSED static inline uint32_t _fv_rotr32(uint32_t x, unsigned r) {\n"
        "    r &= 31u; return r ? ((x >> r) | (x << (32u - r))) : x;\n"
        "}\n");
#if FIR_VAR_BC_FRAMING == 3
    {
        unsigned _op_r = ((unsigned)(FIR_VAR_BC_OP_ROT) & 7u) | 1u;
        sb_appendf(out,
            "_FV_UNUSED static inline uint8_t _fv_dec_op(uint8_t c) {\n"
            "    uint8_t x = (uint8_t)((c >> %uu) | (c << %uu));\n"
            "    return (uint8_t)(((x & 0x0Fu) << 4) | ((x & 0xF0u) >> 4));\n"
            "}\n",
            _op_r, 8u - _op_r);
    }
#else
    sb_append_cstr(out,
        "_FV_UNUSED static inline uint8_t _fv_dec_op(uint8_t c) { return c; }\n");
#endif
}

static void fir_synth_emit_ks_mix_c(StrBuf *out) {
#if FIR_FORGE_PROFILE_ACTIVE
    sb_append_cstr(out,
        "_FV_UNUSED static inline uint8_t _fv_ks_mix(uint8_t kp, uint64_t lo) {\n"
        "    (void)lo;\n");
#if FIR_SYNTH_KS_OP == 1
    sb_appendf(out,
        "    return (uint8_t)((kp + 0x%02xu) ^ (uint8_t)((lo * 0x%016llxULL) >> %uu));\n",
        (unsigned)((uint64_t)(FIR_SYNTH_KS_C3) & 0xFFu),
        (unsigned long long)((uint64_t)(FIR_SYNTH_KS_C3) >> 8),
        (unsigned)(FIR_SYNTH_KS_SH));
#elif FIR_SYNTH_KS_OP == 2
    sb_appendf(out,
        "    return (uint8_t)((uint8_t)((kp << %uu) | (kp >> %uu)) ^ 0x%02xu);\n",
        (unsigned)(FIR_SYNTH_KS_SH),
        (unsigned)(8u - (unsigned)(FIR_SYNTH_KS_SH)),
        (unsigned)((uint64_t)(FIR_SYNTH_KS_C3) & 0xFFu));
#elif FIR_SYNTH_KS_OP == 3
    sb_appendf(out,
        "    return (uint8_t)((kp * 0x%02xu) ^ 0x%02xu);\n",
        (unsigned)(((uint64_t)(FIR_SYNTH_KS_C3) & 0xFEu) | 1u),
        (unsigned)(((uint64_t)(FIR_SYNTH_KS_C3) >> 8) & 0xFFu));
#else
    sb_appendf(out,
        "    return (uint8_t)((kp ^ 0x%02xu) + (uint8_t)((lo * 0x%016llxULL) >> %uu));\n",
        (unsigned)((uint64_t)(FIR_SYNTH_KS_C3) & 0xFFu),
        (unsigned long long)((uint64_t)(FIR_SYNTH_KS_C3) >> 8),
        (unsigned)(FIR_SYNTH_KS_SH));
#endif
    sb_appendf(out,
        "}\n"
        "_FV_UNUSED static inline uint8_t _fv_pg_mix(uint8_t pg, uint64_t hi) {\n"
        "    return (uint8_t)(pg ^ (uint8_t)((hi * 0x%016llxULL) >> %uu));\n"
        "}\n",
        (unsigned long long)(((uint64_t)(FIR_SYNTH_KS_C3) >> 16) | 1ULL),
        (unsigned)(FIR_SYNTH_KS_SH));
#else
    (void)out;
#endif
}

static void jud_emit_shield_preamble(StrBuf *out, uint64_t guard_seed, uint64_t *rng) {
    uint64_t seed_a = fir_shield_init_seal(guard_seed);
    uint64_t k_ok = fir_shield_expected_seal(guard_seed);
    sb_append_cstr(out,
        "#if defined(__linux__)\n"
        "#ifndef AT_FDCWD\n"
        "#define AT_FDCWD -100\n"
        "#endif\n"
        "#ifndef O_RDONLY\n"
        "#define O_RDONLY 0\n"
        "#endif\n"
        "#ifndef O_CLOEXEC\n"
        "#define O_CLOEXEC 02000000\n"
        "#endif\n"
        "#endif\n");
    sb_append_cstr(out, fir_shield_raw_syscalls_c());
    sb_appendf(out,
        "#define FIR_HAS_OK_SEAL 1\n"
        "static volatile uint64_t g_fir_ok_seal = 0x%016llxULL;\n"
        "#if defined(__GNUC__) || defined(__clang__)\n"
        "#define _FV_UNUSED __attribute__((unused))\n"
        "#else\n"
        "#define _FV_UNUSED\n"
        "#endif\n"
        "_FV_UNUSED static inline uint64_t _fv_rotr(uint64_t x, unsigned r) {\n"
        "    r &= 63u; return r ? ((x >> r) | (x << (64u - r))) : x;\n"
        "}\n"
        "_FV_UNUSED static inline uint64_t _fv_rotl(uint64_t x, unsigned r) {\n"
        "    r &= 63u; return r ? ((x << r) | (x >> (64u - r))) : x;\n"
        "}\n"
        "_FV_UNUSED static inline uint64_t _fv_bswap64(uint64_t x) {\n"
        "#if defined(__GNUC__) || defined(__clang__)\n"
        "    return __builtin_bswap64(x);\n"
        "#else\n"
        "    return ((x & 0x00000000000000FFULL) << 56) | ((x & 0x000000000000FF00ULL) << 40) |\n"
        "           ((x & 0x0000000000FF0000ULL) << 24) | ((x & 0x00000000FF000000ULL) << 8)  |\n"
        "           ((x & 0x000000FF00000000ULL) >> 8)  | ((x & 0x0000FF0000000000ULL) >> 24) |\n"
        "           ((x & 0x00FF000000000000ULL) >> 40) | ((x & 0xFF00000000000000ULL) >> 56);\n"
        "#endif\n"
        "}\n",
        (unsigned long long)seed_a);
    fir_synth_emit_wrap_c(out);
    fir_synth_emit_owh_c(out);
    fir_synth_emit_ks_mix_c(out);
    fir_synth_emit_bc_helpers_c(out);
    sb_append_cstr(out,
        "#if defined(__GNUC__) || defined(__clang__)\n"
        "#define _FV_M(v) (__extension__ ({ uint64_t _mv = (uint64_t)(v); __asm__(\"\" : \"+r\"(_mv)); _mv; }))\n"
        "#else\n"
        "#define _FV_M(v) (*(volatile uint64_t[]){ (uint64_t)(v) })\n"
        "#endif\n"
        "_FV_UNUSED static inline uint64_t _fv_seal_d(void) {\n"
        "    return g_fir_ok_seal ^ (");
    jud_sb_append_masked_u64_rng(out, rng, k_ok, 0);
    sb_append_cstr(out,
        ");\n"
        "}\n"
        "#if defined(__GNUC__) || defined(__clang__)\n"
        "#define _FV_BARRIER(x) __asm__(\"\" : \"+r\"(x))\n"
        "#else\n"
        "#define _FV_BARRIER(x) do { (x) ^= _fv_seal_d(); } while (0)\n"
        "#endif\n"
        "_FV_UNUSED static inline uint64_t _fv_bpass(uint64_t u, uint64_t xm) {\n"
        "    uint64_t w = _fv_wrap(u, xm);\n"
        "    _FV_BARRIER(w);\n"
        "    return _fv_unwrap(w, xm);\n"
        "}\n"
#if FIR_FORGE_MBA_FAMILY == 1
        "_FV_UNUSED static inline uint64_t _fv_add(uint64_t a, uint64_t b) {\n"
        "    uint64_t t1 = a | b; _FV_BARRIER(t1);\n"
        "    return (t1 + _fv_seal_d()) + (a & b);\n"
        "}\n"
        "_FV_UNUSED static inline uint64_t _fv_sub(uint64_t a, uint64_t b) {\n"
        "    uint64_t t1 = a & (~b); _FV_BARRIER(t1);\n"
        "    return (t1 + _fv_seal_d()) - ((~a) & b);\n"
        "}\n"
        "_FV_UNUSED static inline uint64_t _fv_xor(uint64_t a, uint64_t b) {\n"
        "    uint64_t t1 = a + b; _FV_BARRIER(t1);\n"
        "    return (t1 + _fv_seal_d()) - ((a & b) << 1);\n"
        "}\n"
        "_FV_UNUSED static inline uint64_t _fv_and(uint64_t a, uint64_t b) {\n"
        "    uint64_t t1 = a + b; _FV_BARRIER(t1);\n"
        "    return (t1 + _fv_seal_d()) - (a | b);\n"
        "}\n"
        "_FV_UNUSED static inline uint64_t _fv_or(uint64_t a, uint64_t b) {\n"
        "    uint64_t t1 = a + b; _FV_BARRIER(t1);\n"
        "    return (t1 + _fv_seal_d()) - (a & b);\n"
        "}\n\n"
#elif FIR_FORGE_MBA_FAMILY == 2
        "_FV_UNUSED static inline uint64_t _fv_add(uint64_t a, uint64_t b) {\n"
        "    uint64_t t1 = (a | b) << 1; _FV_BARRIER(t1);\n"
        "    return (t1 + _fv_seal_d()) - (a ^ b);\n"
        "}\n"
        "_FV_UNUSED static inline uint64_t _fv_sub(uint64_t a, uint64_t b) {\n"
        "    uint64_t t1 = (a & (~b)) << 1; _FV_BARRIER(t1);\n"
        "    return (t1 + _fv_seal_d()) - (a ^ b);\n"
        "}\n"
        "_FV_UNUSED static inline uint64_t _fv_xor(uint64_t a, uint64_t b) {\n"
        "    uint64_t t1 = (a | b) << 1; _FV_BARRIER(t1);\n"
        "    return (t1 + _fv_seal_d()) - (a + b);\n"
        "}\n"
        "_FV_UNUSED static inline uint64_t _fv_and(uint64_t a, uint64_t b) {\n"
        "    uint64_t t1 = (~a) | b; _FV_BARRIER(t1);\n"
        "    return (t1 + _fv_seal_d()) - (~a);\n"
        "}\n"
        "_FV_UNUSED static inline uint64_t _fv_or(uint64_t a, uint64_t b) {\n"
        "    uint64_t t1 = a; _FV_BARRIER(t1);\n"
        "    return (t1 + _fv_seal_d()) + ((~a) & b);\n"
        "}\n\n"
#elif FIR_FORGE_MBA_FAMILY == 3
        "_FV_UNUSED static inline uint64_t _fv_add(uint64_t a, uint64_t b) {\n"
        "    uint64_t t1 = a - (~b); _FV_BARRIER(t1);\n"
        "    return (t1 + _fv_seal_d()) - 1ULL;\n"
        "}\n"
        "_FV_UNUSED static inline uint64_t _fv_sub(uint64_t a, uint64_t b) {\n"
        "    uint64_t t1 = a + (~b); _FV_BARRIER(t1);\n"
        "    return (t1 + _fv_seal_d()) + 1ULL;\n"
        "}\n"
        "_FV_UNUSED static inline uint64_t _fv_xor(uint64_t a, uint64_t b) {\n"
        "    uint64_t t1 = a & (~b); _FV_BARRIER(t1);\n"
        "    return (t1 + _fv_seal_d()) + ((~a) & b);\n"
        "}\n"
        "_FV_UNUSED static inline uint64_t _fv_and(uint64_t a, uint64_t b) {\n"
        "    uint64_t t1 = a; _FV_BARRIER(t1);\n"
        "    return (t1 + _fv_seal_d()) - (a & (~b));\n"
        "}\n"
        "_FV_UNUSED static inline uint64_t _fv_or(uint64_t a, uint64_t b) {\n"
        "    uint64_t t1 = (~a) & (~b); _FV_BARRIER(t1);\n"
        "    return (0xFFFFFFFFFFFFFFFFULL - t1) + _fv_seal_d();\n"
        "}\n\n"
#else
        "_FV_UNUSED static inline uint64_t _fv_add(uint64_t a, uint64_t b) {\n"
        "    uint64_t t1 = a ^ b; _FV_BARRIER(t1);\n"
        "    return (t1 + _fv_seal_d()) + ((a & b) << 1);\n"
        "}\n"
        "_FV_UNUSED static inline uint64_t _fv_sub(uint64_t a, uint64_t b) {\n"
        "    uint64_t t1 = a ^ b; _FV_BARRIER(t1);\n"
        "    return (t1 + _fv_seal_d()) - (((~a) & b) << 1);\n"
        "}\n"
        "_FV_UNUSED static inline uint64_t _fv_xor(uint64_t a, uint64_t b) {\n"
        "    uint64_t t1 = a | b; _FV_BARRIER(t1);\n"
        "    return (t1 + _fv_seal_d()) - (a & b);\n"
        "}\n"
        "_FV_UNUSED static inline uint64_t _fv_and(uint64_t a, uint64_t b) {\n"
        "    uint64_t t1 = a | b; _FV_BARRIER(t1);\n"
        "    return (t1 + _fv_seal_d()) - (a ^ b);\n"
        "}\n"
        "_FV_UNUSED static inline uint64_t _fv_or(uint64_t a, uint64_t b) {\n"
        "    uint64_t t1 = a ^ b; _FV_BARRIER(t1);\n"
        "    return (t1 + _fv_seal_d()) + (a & b);\n"
        "}\n\n"
#endif
    );
}

static void jud_emit_shield_call_user(StrBuf *out, const JFnInfo *fns, int n_fns) {
    sb_append_cstr(out, "_FV_UNUSED static uint64_t _fv_call_user(uint32_t idx, const uint64_t *a, uint8_t na) {\n    (void)a; (void)na;\n");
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
                sb_appendf(out, "(na > %uu ? a[%d] : 0ULL)", (unsigned)k, k);
            }
            if (fn->has_ret) sb_append_cstr(out, ");\n");
            else sb_append_cstr(out, "); return 0ULL;\n");
        }
        sb_append_cstr(out, "        default: return 0ULL;\n    }\n}\n\n");
    }
}

typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
} JVmBuf;

typedef struct {
    const JTok **items;
    uint32_t count;
    uint32_t cap;
} JVmStrTab;

static int jvst_push(JVmStrTab *st, const JTok *tok, uint32_t *out_idx) {
    if (st->count >= st->cap) {
        uint32_t ncap = st->cap ? st->cap * 2u : 16u;
        const JTok **ni = (const JTok **)realloc(st->items, (size_t)ncap * sizeof(const JTok *));
        if (!ni) return -1;
        st->items = ni;
        st->cap = ncap;
    }
    *out_idx = st->count;
    st->items[st->count++] = tok;
    return 0;
}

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

static inline uint8_t fir_bc_frame_op_enc(uint8_t b, int use_frame) {
#if FIR_VAR_BC_FRAMING == 3
    if (use_frame) {
        uint8_t x = (uint8_t)(((b & 0x0Fu) << 4) | ((b & 0xF0u) >> 4));
        unsigned r = ((unsigned)(FIR_VAR_BC_OP_ROT) & 7u) | 1u;
        return (uint8_t)((x << r) | (x >> (8u - r)));
    }
#else
    (void)use_frame;
#endif
    return b;
}

static int jvb_push_u16_ex(JVmBuf *b, uint16_t v, int use_frame) {
    size_t off = b->len;
    (void)off;
#if FIR_VAR_BC_FRAMING == 1
    if (use_frame) {
        v ^= (uint16_t)(((uint64_t)off * 0x9E37ULL) ^ (uint64_t)(FIR_VAR_BC_SALT));
    }
#elif FIR_VAR_BC_FRAMING == 2
    if (use_frame) {
        unsigned r = (unsigned)(FIR_VAR_BC_ROT16) & 15u;
        if (r == 0u) r = 5u;
        uint16_t rv = (uint16_t)((v << r) | (v >> (16u - r)));
        return (jvb_push(b, (uint8_t)((rv >> 8) & 0xFFu)) == 0 &&
                jvb_push(b, (uint8_t)(rv & 0xFFu)) == 0) ? 0 : -1;
    }
#else
    (void)use_frame;
#endif
    return (jvb_push(b, (uint8_t)(v & 0xFFu)) == 0 &&
            jvb_push(b, (uint8_t)((v >> 8) & 0xFFu)) == 0) ? 0 : -1;
}

static int jvb_push_u32_ex(JVmBuf *b, uint32_t v, int use_frame) {
    size_t off = b->len;
    (void)off;
#if FIR_VAR_BC_FRAMING == 1
    if (use_frame) {
        v ^= (uint32_t)(((uint64_t)off * 0x9E3779B9ULL) ^ (uint64_t)(FIR_VAR_BC_SALT));
    }
#elif FIR_VAR_BC_FRAMING == 2
    if (use_frame) {
        unsigned r = (unsigned)(FIR_VAR_BC_ROT32) & 31u;
        if (r == 0u) r = 11u;
        uint32_t rv = (v << r) | (v >> (32u - r));
        for (unsigned i = 0; i < 4u; i++) {
            if (jvb_push(b, (uint8_t)((rv >> ((3u - i) * 8u)) & 0xFFu)) != 0) return -1;
        }
        return 0;
    }
#else
    (void)use_frame;
#endif
    for (unsigned i = 0; i < 4u; i++) {
        if (jvb_push(b, (uint8_t)((v >> (i * 8u)) & 0xFFu)) != 0) return -1;
    }
    return 0;
}

static int jvb_push_u64_ex(JVmBuf *b, uint64_t v, int use_frame) {
    size_t off = b->len;
    (void)off;
#if FIR_VAR_BC_FRAMING == 1
    if (use_frame) {
        v ^= (((uint64_t)off * 0x9E3779B97F4A7C15ULL) ^ (uint64_t)(FIR_VAR_BC_SALT));
    }
#elif FIR_VAR_BC_FRAMING == 2
    if (use_frame) {
        unsigned r = (unsigned)(FIR_VAR_BC_ROT64) & 63u;
        if (r == 0u) r = 19u;
        uint64_t rv = fir_poly_vm_rotl64(v, r);
        for (unsigned i = 0; i < 8u; i++) {
            if (jvb_push(b, (uint8_t)((rv >> ((7u - i) * 8u)) & 0xFFu)) != 0) return -1;
        }
        return 0;
    }
#else
    (void)use_frame;
#endif
    for (unsigned i = 0; i < 8u; i++) {
        if (jvb_push(b, (uint8_t)((v >> (i * 8u)) & 0xFFu)) != 0) return -1;
    }
    return 0;
}

static void jvb_patch_u32_ex(JVmBuf *b, size_t off, uint32_t v, int use_frame) {
#if FIR_VAR_BC_FRAMING == 1
    if (use_frame) {
        v ^= (uint32_t)(((uint64_t)off * 0x9E3779B9ULL) ^ (uint64_t)(FIR_VAR_BC_SALT));
    }
#elif FIR_VAR_BC_FRAMING == 2
    if (use_frame) {
        unsigned r = (unsigned)(FIR_VAR_BC_ROT32) & 31u;
        if (r == 0u) r = 11u;
        uint32_t rv = (v << r) | (v >> (32u - r));
        for (unsigned i = 0; i < 4u; i++) {
            b->data[off + i] = (uint8_t)((rv >> ((3u - i) * 8u)) & 0xFFu);
        }
        return;
    }
#else
    (void)use_frame;
#endif
    for (unsigned i = 0; i < 4u; i++) {
        b->data[off + i] = (uint8_t)((v >> (i * 8u)) & 0xFFu);
    }
}

/* Compile a .jud body into either:
 *  - Hardened VM v2 permuted/multi-alias/encrypted bytecode (when fctx != NULL), supporting
 *    FPVM_STR and FPVM_HOSTCALL, OR
 *  - Canonical unencrypted FirPolyVmOp (0..45) enclave bytecode (when fctx == NULL), rejecting
 *    strings, hostcalls, and print (!), and recording any called user function indices in called_fns.
 * Returns 1 on success, 0 if ineligible / fallback needed. */
typedef struct {
    uint32_t count;
    uint32_t off[FIR_TARDOS_BITS];
    uint8_t  b0[FIR_TARDOS_BITS];
    uint8_t  b1[FIR_TARDOS_BITS];
} FirPicTardosSlots;


/* =========================================================================
 * v1.5.2 Semantic Call-Arity Verifier & --vm-fast Shielded Leaf Inliner
 * ========================================================================= */
static int jud_verify_call_arities(
    const JTok *toks,
    size_t start,
    size_t end,
    const JFnInfo *fns,
    int n_fns,
    const char *owner_name
) {
    int sp = 0;
    int let_sp = 0;
    int blk_kind[128];
    int blk_has_else[128];
    int blk_entry_sp[128];
    int blk_then_sp[128];
    int blk_sp = 0;

    for (size_t i = start; i < end; i++) {
        const JTok *t = &toks[i];
        if (t->kind == JTOK_SEMI) {
            if (let_sp == 0 && sp > 1) sp = 1;
            continue;
        }
        if (t->kind == JTOK_NUM || t->kind == JTOK_IDENT || t->kind == JTOK_STR) {
            sp++;
            continue;
        }
        if (t->kind == JTOK_LBRACK) {
            if (i + 2 < end && toks[i + 1].kind == JTOK_IDENT && toks[i + 2].kind == JTOK_DCOLON) {
                if (let_sp < 64) let_sp++;
                i += 2;
            }
            continue;
        }
        if (t->kind == JTOK_RBRACK) {
            if (let_sp > 0) let_sp--;
            if (sp > 0) sp--;
            continue;
        }
        if (t->kind == JTOK_ARROW) {
            if (i + 1 < end && toks[i + 1].kind == JTOK_IDENT) i++;
            if (sp > 0) sp--;
            continue;
        }
        if (t->kind == JTOK_QBRACE) {
            if (sp > 0) sp--;
            if (blk_sp < 128) {
                blk_kind[blk_sp] = 1;
                blk_has_else[blk_sp] = 0;
                blk_entry_sp[blk_sp] = sp;
                blk_then_sp[blk_sp] = sp;
                blk_sp++;
            }
            continue;
        }
        if (t->kind == JTOK_EBRACE) {
            if (blk_sp > 0 && blk_kind[blk_sp - 1] == 1) {
                blk_has_else[blk_sp - 1] = 1;
                blk_then_sp[blk_sp - 1] = sp;
                sp = blk_entry_sp[blk_sp - 1];
            }
            continue;
        }
        if (t->kind == JTOK_HBRACE) {
            if (sp > 0) sp--;
            if (blk_sp < 128) {
                blk_kind[blk_sp] = 2;
                blk_has_else[blk_sp] = 0;
                blk_entry_sp[blk_sp] = sp;
                blk_then_sp[blk_sp] = sp;
                blk_sp++;
            }
            continue;
        }
        if (t->kind == JTOK_RBRACE) {
            if (blk_sp > 0) {
                blk_sp--;
                if (blk_kind[blk_sp] == 1 && blk_has_else[blk_sp]) {
                    if (blk_then_sp[blk_sp] > sp) sp = blk_then_sp[blk_sp];
                } else {
                    if (blk_entry_sp[blk_sp] > sp) sp = blk_entry_sp[blk_sp];
                }
            }
            continue;
        }
        if (t->kind == JTOK_HC) {
            if (sp >= (int)t->hc_argc) sp -= (int)t->hc_argc;
            else sp = 0;
            sp++;
            continue;
        }
        if (t->kind == JTOK_OP) {
            if (jtok_eq(t, "!")) {
                if (sp > 0) sp--;
            } else {
                if (sp >= 2) sp--;
                else sp = 1;
            }
            continue;
        }
        if (t->kind == JTOK_COLON_IDENT) {
            if (jtok_eq(t, "and") || jtok_eq(t, "or")) {
                if (sp >= 2) sp--; else sp = 1;
            } else if (jtok_eq(t, "not") || jtok_eq(t, "swap")) {
                /* unchanged */
            } else if (jtok_eq(t, "drop")) {
                if (sp > 0) sp--;
            } else if (jtok_eq(t, "dup")) {
                sp++;
            } else if (jtok_eq(t, "return") || jtok_eq(t, "break") || jtok_eq(t, "continue")) {
                sp = 0;
            } else if (jtok_eq(t, "print_str") || jtok_eq(t, "print_i64") || jtok_eq(t, "print_f64") ||
                       jtok_eq(t, "f64_neg") || jtok_eq(t, "i64_to_f64") || jtok_eq(t, "u64_to_f64") ||
                       jtok_eq(t, "f64_to_i64") || jtok_eq(t, "f64_to_u64") ||
                       jtok_eq(t, "bytes_new_u16") ||
                       jtok_eq(t, "bytes_len_u16") || jtok_eq(t, "bytes_free")) {
                if (sp < 1) {
                    fprintf(stderr, "error[E3001] in '%s': builtin ':%.*s' expects 1 argument, stack has %d\n",
                            owner_name ? owner_name : "<top>", (int)t->len, t->ptr, sp);
                    return 1;
                }
                /* pop 1, push 1 */
            } else if (jtok_eq(t, "__fir_assert") || jtok_eq(t, "bytes_get_u16") ||
                       jtok_eq(t, "i64_lt") || jtok_eq(t, "i64_le") || jtok_eq(t, "i64_gt") || jtok_eq(t, "i64_ge") ||
                       jtok_eq(t, "i64_div") || jtok_eq(t, "i64_mod") || jtok_eq(t, "i64_shr") ||
                       jtok_eq(t, "f64_add") || jtok_eq(t, "f64_sub") || jtok_eq(t, "f64_mul") || jtok_eq(t, "f64_div") ||
                       jtok_eq(t, "f64_eq") || jtok_eq(t, "f64_ne") ||
                       jtok_eq(t, "f64_lt") || jtok_eq(t, "f64_le") || jtok_eq(t, "f64_gt") || jtok_eq(t, "f64_ge")) {
                if (sp < 2) {
                    fprintf(stderr, "error[E3001] in '%s': builtin ':%.*s' expects 2 arguments, stack has %d\n",
                            owner_name ? owner_name : "<top>", (int)t->len, t->ptr, sp);
                    return 1;
                }
                sp -= 1;
            } else if (jtok_eq(t, "bytes_set_u16")) {
                if (sp < 3) {
                    fprintf(stderr, "error[E3001] in '%s': builtin ':bytes_set_u16' expects 3 arguments, stack has %d\n",
                            owner_name ? owner_name : "<top>", sp);
                    return 1;
                }
                sp -= 2;
            } else {
                int found = -1;
                for (int fi = 0; fi < n_fns; fi++) {
                    if (strlen(fns[fi].name) == t->len && memcmp(fns[fi].name, t->ptr, t->len) == 0) {
                        found = fi;
                        break;
                    }
                }
                if (found >= 0) {
                    if (sp < fns[found].argc) {
                        fprintf(stderr, "error[E3001] in '%s': function '%s' expects %d arguments, got %d\n",
                                owner_name ? owner_name : "<top>", fns[found].name, fns[found].argc, sp);
                        return 1;
                    }
                    sp = sp - fns[found].argc + (fns[found].has_ret ? 1 : 0);
                } else {
                    /* stdlib/gl3d/vk3d/ffi/sync builtin: approximate stack push */
                    sp = (sp > 0) ? sp : 1;
                }
            }
        }
    }
    return 0;
}

typedef struct {
    char **items;
    size_t count;
    size_t cap;
} JStrArena;

static const char *jarena_strdup(JStrArena *a, const char *s) {
    if (a->count >= a->cap) {
        size_t ncap = a->cap ? a->cap * 2u : 64u;
        char **ni = (char **)realloc(a->items, ncap * sizeof(char *));
        if (!ni) return NULL;
        a->items = ni;
        a->cap = ncap;
    }
    size_t len = strlen(s);
    char *cp = (char *)malloc(len + 1u);
    if (!cp) return NULL;
    memcpy(cp, s, len + 1u);
    a->items[a->count++] = cp;
    return cp;
}

static void jarena_free(JStrArena *a) {
    for (size_t i = 0u; i < a->count; i++) free(a->items[i]);
    free(a->items);
    a->items = NULL;
    a->count = 0u;
    a->cap = 0u;
}

/* Check if shielded function `fi` is a pure, non-recursive, stack-balanced leaf helper
 * suitable for .jud token-level inlining under --vm-fast. */
static int jud_fn_is_inlinable_leaf(
    const JTok *toks,
    const JFnInfo *fns,
    int n_fns,
    int fi,
    const uint8_t *fn_shield,
    const char *entry_fn
) {
    const JFnInfo *fn = &fns[fi];
    if (fn_shield && !fn_shield[fi]) return 0;
    if (strcmp(fn->name, "main") == 0) return 0;
    if (entry_fn && entry_fn[0] != '\0' && strcmp(fn->name, entry_fn) == 0) return 0;
    if (fn->body_end <= fn->body_start) return 0;
    size_t blen = fn->body_end - fn->body_start;
    if (blen > 200u) return 0;

    /* Find effective end (stripping optional trailing ';' and single trailing ':return') */
    size_t eff_end = fn->body_end;
    while (eff_end > fn->body_start && toks[eff_end - 1u].kind == JTOK_SEMI) eff_end--;
    if (eff_end > fn->body_start && toks[eff_end - 1u].kind == JTOK_COLON_IDENT &&
        jtok_eq(&toks[eff_end - 1u], "return")) {
        eff_end--;
    }

    JNameSet glocs;
    memset(&glocs, 0, sizeof(glocs));
    for (int k = 0; k < fn->argc; k++) {
        if (jns_add(&glocs, fn->params[k], strlen(fn->params[k])) != 0) return 0;
    }

    int sp = 0;
    int let_sp = 0;
    int blk_has_else[64];
    int blk_entry_sp[64];
    int blk_then_sp[64];
    int blk_sp = 0;

    for (size_t i = fn->body_start; i < eff_end; i++) {
        const JTok *t = &toks[i];
        if (t->kind == JTOK_SEMI) continue;
        if (t->kind == JTOK_STR || t->kind == JTOK_HBRACE) return 0;
        if (t->kind == JTOK_HC) {
            if (t->hc_argc == 2u && t->hc_id >= 20u && t->hc_id <= 23u) {
                if (sp < 2) return 0;
                sp--;
                continue;
            }
            return 0;
        }
        if (t->kind == JTOK_NUM) {
            sp++;
            continue;
        }
        if (t->kind == JTOK_IDENT) {
            if (!jtok_eq(t, "true") && !jtok_eq(t, "false")) {
                if (jns_find(&glocs, t->ptr, t->len) < 0) return 0;
            }
            sp++;
            continue;
        }
        if (t->kind == JTOK_LBRACK) {
            if (i + 2u >= eff_end || toks[i + 1u].kind != JTOK_IDENT || toks[i + 2u].kind != JTOK_DCOLON) return 0;
            if (jns_add(&glocs, toks[i + 1u].ptr, toks[i + 1u].len) != 0 || glocs.count > 32) return 0;
            if (let_sp >= 32) return 0;
            let_sp++;
            i += 2u;
            continue;
        }
        if (t->kind == JTOK_RBRACK) {
            if (let_sp <= 0 || sp < 1) return 0;
            let_sp--;
            sp--;
            continue;
        }
        if (t->kind == JTOK_ARROW) {
            if (i + 1u >= eff_end || toks[i + 1u].kind != JTOK_IDENT) return 0;
            if (jns_find(&glocs, toks[i + 1u].ptr, toks[i + 1u].len) < 0) return 0;
            if (sp < 1) return 0;
            sp--;
            i++;
            continue;
        }
        if (t->kind == JTOK_QBRACE) {
            if (sp < 1 || blk_sp >= 64) return 0;
            sp--;
            blk_has_else[blk_sp] = 0;
            blk_entry_sp[blk_sp] = sp;
            blk_then_sp[blk_sp] = sp;
            blk_sp++;
            continue;
        }
        if (t->kind == JTOK_EBRACE) {
            if (blk_sp <= 0 || blk_has_else[blk_sp - 1]) return 0;
            blk_has_else[blk_sp - 1] = 1;
            blk_then_sp[blk_sp - 1] = sp;
            sp = blk_entry_sp[blk_sp - 1];
            continue;
        }
        if (t->kind == JTOK_RBRACE) {
            if (blk_sp <= 0) return 0;
            blk_sp--;
            if (blk_has_else[blk_sp]) {
                if (blk_then_sp[blk_sp] != sp) return 0;
            } else {
                if (blk_entry_sp[blk_sp] != sp) return 0;
            }
            continue;
        }
        if (t->kind == JTOK_OP) {
            if (jtok_eq(t, "!")) return 0;
            if (sp < 2) return 0;
            sp--;
            continue;
        }
        if (t->kind == JTOK_COLON_IDENT) {
            if (jtok_eq(t, "and") || jtok_eq(t, "or")) { if (sp < 2) return 0; sp--; }
            else if (jtok_eq(t, "not")) { if (sp < 1) return 0; }
            else if (jtok_eq(t, "drop")) { if (sp < 1) return 0; sp--; }
            else if (jtok_eq(t, "dup")) { if (sp < 1) return 0; sp++; }
            else if (jtok_eq(t, "swap")) { if (sp < 2) return 0; }
            else if (jtok_eq(t, "f64_neg") || jtok_eq(t, "i64_to_f64") || jtok_eq(t, "u64_to_f64") ||
                     jtok_eq(t, "f64_to_i64") || jtok_eq(t, "f64_to_u64")) { if (sp < 1) return 0; }
            else if (jtok_eq(t, "i64_lt") || jtok_eq(t, "i64_le") || jtok_eq(t, "i64_gt") || jtok_eq(t, "i64_ge") ||
                     jtok_eq(t, "i64_div") || jtok_eq(t, "i64_mod") || jtok_eq(t, "i64_shr") ||
                     jtok_eq(t, "f64_add") || jtok_eq(t, "f64_sub") || jtok_eq(t, "f64_mul") || jtok_eq(t, "f64_div") ||
                     jtok_eq(t, "f64_eq") || jtok_eq(t, "f64_ne") ||
                     jtok_eq(t, "f64_lt") || jtok_eq(t, "f64_le") || jtok_eq(t, "f64_gt") || jtok_eq(t, "f64_ge")) {
                if (sp < 2) return 0;
                sp--;
            }
            else return 0; /* no user calls, no early return, no stdlib/builtins */
            continue;
        }
        return 0;
    }
    if (blk_sp != 0 || let_sp != 0) return 0;
    if (sp != (fn->has_ret ? 1 : 0)) return 0;
    (void)n_fns;
    return 1;
}

/* Inline eligible shielded leaf-helper calls inside `[start, end)` into `out_tv`,
 * updating `caller_locals` with fresh `__i<k>_<name>` locals. Returns 1 if any inlined. */
static int jud_inline_body_tokens(
    const JTok *toks,
    size_t start,
    size_t end,
    const JFnInfo *fns,
    int n_fns,
    const uint8_t *is_leaf,
    JNameSet *caller_locals,
    JTokVec *out_tv,
    JStrArena *arena
) {
    memset(out_tv, 0, sizeof(*out_tv));
    memset(arena, 0, sizeof(*arena));
    int any = 0;
    int inl_seq = 0;

    for (size_t i = start; i < end; i++) {
        const JTok *t = &toks[i];
        if (t->kind == JTOK_COLON_IDENT) {
            int found = -1;
            for (int fi = 0; fi < n_fns; fi++) {
                if (is_leaf[fi] && strlen(fns[fi].name) == t->len &&
                    memcmp(fns[fi].name, t->ptr, t->len) == 0) {
                    found = fi;
                    break;
                }
            }
            if (found >= 0) {
                const JFnInfo *g = &fns[found];
                size_t eff_end = g->body_end;
                while (eff_end > g->body_start && toks[eff_end - 1u].kind == JTOK_SEMI) eff_end--;
                if (eff_end > g->body_start && toks[eff_end - 1u].kind == JTOK_COLON_IDENT &&
                    jtok_eq(&toks[eff_end - 1u], "return")) {
                    eff_end--;
                }
                JNameSet glocs;
                memset(&glocs, 0, sizeof(glocs));
                for (int k = 0; k < g->argc; k++) {
                    (void)jns_add(&glocs, g->params[k], strlen(g->params[k]));
                }
                for (size_t gi = g->body_start; gi + 2u < eff_end; gi++) {
                    if (toks[gi].kind == JTOK_LBRACK &&
                        toks[gi + 1u].kind == JTOK_IDENT &&
                        toks[gi + 2u].kind == JTOK_DCOLON) {
                        (void)jns_add(&glocs, toks[gi + 1u].ptr, toks[gi + 1u].len);
                    }
                }
                size_t g_span = eff_end - g->body_start;
                size_t rem_span = end - i;
                /* Safety cap: stay well under 256 locals and 900 VM instructions (<= 1024 --vm-fast cap) */
                if (caller_locals->count + glocs.count <= 220 &&
                    out_tv->count + g_span + (size_t)(g->argc * 2) + rem_span <= 850u) {
                    int id = inl_seq++;
                    const char *mapped[64];
                    int ok_map = 1;
                    for (int k = 0; k < glocs.count; k++) {
                        char nb[64];
                        snprintf(nb, sizeof(nb), "__i%d_%.48s", id, glocs.names[k]);
                        mapped[k] = jarena_strdup(arena, nb);
                        if (!mapped[k] || jns_add(caller_locals, mapped[k], strlen(mapped[k])) != 0) {
                            ok_map = 0;
                            break;
                        }
                    }
                    if (ok_map) {
                        /* Bind params in reverse stack order: -> __iK_p_{argc-1} ... -> __iK_p_0 */
                        for (int k = g->argc - 1; k >= 0; k--) {
                            JTok arr_t; memset(&arr_t, 0, sizeof(arr_t));
                            arr_t.kind = JTOK_ARROW; arr_t.ptr = "->"; arr_t.len = 2u;
                            jtv_push(out_tv, arr_t);
                            JTok id_t; memset(&id_t, 0, sizeof(id_t));
                            id_t.kind = JTOK_IDENT;
                            id_t.ptr = mapped[k];
                            id_t.len = strlen(mapped[k]);
                            jtv_push(out_tv, id_t);
                        }
                        /* Emit g's body with renamed locals and NO JTOK_SEMI (100% stack-safe!) */
                        for (size_t gi = g->body_start; gi < eff_end; gi++) {
                            JTok gt = toks[gi];
                            if (gt.kind == JTOK_SEMI) continue;
                            if (gt.kind == JTOK_IDENT && !jtok_eq(&gt, "true") && !jtok_eq(&gt, "false")) {
                                int li = jns_find(&glocs, gt.ptr, gt.len);
                                if (li >= 0) {
                                    gt.ptr = mapped[li];
                                    gt.len = strlen(mapped[li]);
                                }
                            }
                            jtv_push(out_tv, gt);
                        }
                        any = 1;
                        continue;
                    }
                }
            }
        }
        jtv_push(out_tv, *t);
    }
    return any;
}

static void jud_emit_builtin_bytes_rt(StrBuf *out) {
    sb_append_cstr(out,
        "typedef struct { uint64_t *data; uint64_t len; } _fir_bytes_slot_t;\n"
        "static _fir_bytes_slot_t _fir_btab[4096];\n"
        "#if defined(__GNUC__) || defined(__clang__)\n"
        "__attribute__((unused))\n"
        "#endif\n"
        "static uint64_t _fir_bytes_new(uint64_t n) {\n"
        "    if (n > 1048576ULL) return 0ULL;\n"
        "    if (n > ((size_t)-1) / sizeof(uint64_t)) return 0ULL;\n"
        "    for (uint64_t i = 1ULL; i < 4096ULL; i++) {\n"
        "        if (!_fir_btab[i].data && _fir_btab[i].len == 0ULL) {\n"
        "            size_t cnt = n ? (size_t)n : 1u;\n"
        "            uint64_t *p = (uint64_t *)calloc(cnt, sizeof(uint64_t));\n"
        "            if (!p) return 0ULL;\n"
        "            _fir_btab[i].data = p;\n"
        "            _fir_btab[i].len = n;\n"
        "            return i;\n"
        "        }\n"
        "    }\n"
        "    return 0ULL;\n"
        "}\n"
        "#if defined(__GNUC__) || defined(__clang__)\n"
        "__attribute__((unused))\n"
        "#endif\n"
        "static uint64_t _fir_bytes_get(uint64_t h, uint64_t idx, uint64_t wmask) {\n"
        "    if (h == 0ULL || h >= 4096ULL || !_fir_btab[h].data || idx >= _fir_btab[h].len) return 0ULL;\n"
        "    return _fir_btab[h].data[idx] & wmask;\n"
        "}\n"
        "#if defined(__GNUC__) || defined(__clang__)\n"
        "__attribute__((unused))\n"
        "#endif\n"
        "static uint64_t _fir_bytes_set(uint64_t h, uint64_t idx, uint64_t val, uint64_t wmask) {\n"
        "    if (h == 0ULL || h >= 4096ULL || !_fir_btab[h].data || idx >= _fir_btab[h].len) return 0ULL;\n"
        "    _fir_btab[h].data[idx] = val & wmask;\n"
        "    return 0ULL;\n"
        "}\n"
        "#if defined(__GNUC__) || defined(__clang__)\n"
        "__attribute__((unused))\n"
        "#endif\n"
        "static uint64_t _fir_bytes_len(uint64_t h, uint64_t wmask) {\n"
        "    if (h == 0ULL || h >= 4096ULL || !_fir_btab[h].data) return 0ULL;\n"
        "    return _fir_btab[h].len & wmask;\n"
        "}\n"
        "#if defined(__GNUC__) || defined(__clang__)\n"
        "__attribute__((unused))\n"
        "#endif\n"
        "static uint64_t _fir_bytes_free(uint64_t h) {\n"
        "    if (h == 0ULL || h >= 4096ULL || !_fir_btab[h].data) return 0ULL;\n"
        "    free(_fir_btab[h].data);\n"
        "    _fir_btab[h].data = NULL;\n"
        "    _fir_btab[h].len = 0ULL;\n"
        "    return 0ULL;\n"
        "}\n\n");
}

static int jud_try_compile_body_vm_ex(
    const JTok *toks,
    size_t start,
    size_t end,
    const JFnInfo *fns,
    int n_fns,
    const JNameSet *locals,
    uint64_t word_mask,
    int has_ret,
    FirPolyVmFnCtx *fctx,
    JVmBuf *out_bc,
    JVmStrTab *out_strs,
    uint64_t *out_bc_chk,
    uint8_t *called_fns,
    int *out_has_loop,
    int *out_has_self_rec,
    uint32_t *out_n_insns,
    FirPicTardosSlots *tardos_out
) {
    memset(out_bc, 0, sizeof(*out_bc));
    if (out_strs) memset(out_strs, 0, sizeof(*out_strs));
    if (out_bc_chk) *out_bc_chk = 0ULL;
    if (called_fns && n_fns > 0) memset(called_fns, 0, (size_t)n_fns);
    if (out_has_loop) *out_has_loop = 0;
    if (out_has_self_rec) *out_has_self_rec = 0;
    if (out_n_insns) *out_n_insns = 0u;
    int has_loop = 0;
    int has_self_rec = 0;
    uint32_t n_insns = 0u;

    int max_locals = fctx ? 256 : (int)FIR_ENCLAVE_MAX_LOCALS;
    int max_call_args = fctx ? 16 : (int)FIR_ENCLAVE_MAX_ARGS;
    if (locals->count > max_locals) return 0;

    int blk_kind[128];
    int blk_has_else[128];
    size_t blk_patch1[128];
    uint8_t blk_patch1_enc[128];
    size_t blk_patch2[128];
    size_t blk_body_pc[128];
    int blk_sp = 0;
    struct { int blk_idx; size_t patch_off; int is_continue; } fixups[512];
    int n_fixups = 0;
    int let_idx[64];
    int let_sp = 0;
    struct { size_t pos; uint64_t val; int is_ne; } bij_pending[32];
    int bij_sp = 0;

    #define VM_FAIL() do { \
        free(out_bc->data); out_bc->data = NULL; out_bc->len = 0; out_bc->cap = 0; \
        if (out_strs) { free(out_strs->items); out_strs->items = NULL; out_strs->count = 0; out_strs->cap = 0; } \
        return 0; \
    } while (0)
    #define VM_OP(op) do { \
        uint8_t _enc = fctx ? fir_bc_frame_op_enc(fctx->enc_op[(int)(op)], 1) : (uint8_t)(op); \
        if (jvb_push(out_bc, _enc) != 0) VM_FAIL(); \
        n_insns++; \
    } while (0)
    #define VM_OP_ALIAS(opA, opB) do { \
        if (fctx) { \
            int _useB = (int)(fir_poly_splitmix64(&fctx->rng) & 1ULL); \
            uint8_t _enc = fir_bc_frame_op_enc(fctx->enc_op[_useB ? (int)(opB) : (int)(opA)], 1); \
            if (jvb_push(out_bc, _enc) != 0) VM_FAIL(); \
        } else { \
            if (jvb_push(out_bc, (uint8_t)(opA)) != 0) VM_FAIL(); \
        } \
        n_insns++; \
    } while (0)
    #define VM_MASK_CANON() do { \
        if (!fctx && word_mask != 0xFFFFFFFFFFFFFFFFULL) { \
            VM_OP(FPVM_PUSH_U64); \
            if (jvb_push_u64_ex(out_bc, word_mask, fctx != NULL) != 0) VM_FAIL(); \
            VM_OP(FPVM_AND); \
        } \
    } while (0)
    #define VM_PUSH_ENC_U64(raw_val) do { \
        size_t _ioff = out_bc->len; \
        uint64_t _pm = fir_poly_vm_v3_pos_mask(_ioff, fctx->pos_p1, fctx->pos_p2, fctx->pos_p3); \
        uint64_t _ew = ((((uint64_t)(raw_val) ^ _pm) - fctx->imm_addA) * fir_poly_vm_inv64(fctx->imm_mulA)) ^ _pm; \
        if (jvb_push_u64_ex(out_bc, _ew, fctx != NULL) != 0) VM_FAIL(); \
    } while (0)
    #define VM_PUSH_ENC_U64_SW(raw_val) do { \
        size_t _ioff = out_bc->len; \
        uint64_t _pm = fir_poly_vm_v3_pos_mask(_ioff, fctx->pos_p1, fctx->pos_p2, fctx->pos_p3); \
        uint64_t _ew; \
        if (((unsigned)(FIR_SYNTH_OP_SWAP) & 1u) == 0u) { \
            _ew = ((((uint64_t)(raw_val) ^ _pm) - fctx->imm_addA) * fir_poly_vm_inv64(fctx->imm_mulA)) ^ _pm; \
        } else { \
            uint64_t _tv = (((uint64_t)(raw_val) ^ (_pm >> 17)) - fctx->imm_addB) * fir_poly_vm_inv64(fctx->imm_mulB); \
            _ew = fir_poly_vm_rotl64(_tv, fctx->imm_rB) ^ fctx->imm_kB ^ _pm; \
        } \
        if (jvb_push_u64_ex(out_bc, _ew, fctx != NULL) != 0) VM_FAIL(); \
    } while (0)
    #define VM_EMIT_BIJ_CMP(c_val, is_ne_flag) do { \
        uint64_t _ceff = ((uint64_t)(c_val)) & word_mask; \
        uint64_t _salt = fir_poly_splitmix64(&fctx->rng); \
        if (_salt == 0ULL) _salt = 0x517CC1B727220A95ULL; \
        uint64_t _t_lo = 0ULL, _t_hi = 0ULL; \
        fir_synth_owh128_u64(_ceff, _salt, &_t_lo, &_t_hi); \
        VM_OP((is_ne_flag) ? FPVM_BIJ_NE : FPVM_BIJ_EQ); \
        if (((unsigned)(FIR_SYNTH_OP_SWAP) & 8u) == 0u) { \
            VM_PUSH_ENC_U64(_salt); \
            VM_PUSH_ENC_U64(_t_lo); \
            VM_PUSH_ENC_U64(_t_hi); \
        } else { \
            VM_PUSH_ENC_U64(_t_hi); \
            VM_PUSH_ENC_U64(_salt); \
            VM_PUSH_ENC_U64(_t_lo); \
        } \
    } while (0)
    #define VM_EMIT_LOC_IMM_ARITH(op_code, loc_idx, c_val) do { \
        uint64_t _ceff = ((uint64_t)(c_val)) & word_mask; \
        uint64_t _delta = _ceff * fctx->aff_a; \
        VM_OP(op_code); \
        if (((unsigned)(FIR_SYNTH_OP_SWAP) & 1u) == 0u) { \
            if (jvb_push(out_bc, (uint8_t)((uint8_t)(loc_idx) ^ fctx->loc_mA)) != 0) VM_FAIL(); \
            VM_PUSH_ENC_U64(_delta); \
        } else { \
            VM_PUSH_ENC_U64(_delta); \
            if (jvb_push(out_bc, (uint8_t)((uint8_t)(loc_idx) ^ fctx->loc_mA)) != 0) VM_FAIL(); \
        } \
    } while (0)

    if (fctx && tardos_out) {
        memset(tardos_out, 0, sizeof(*tardos_out));
        /* 128-bit live Tardos dual-opcode collusion-resistant fingerprint prologue:
         * pushes E(0), runs 128 pairs of (DUP, opA/opB) across {ADD/ADD_B, SUB/SUB_B, XOR/XOR_B}
         * where both opcodes are randomized 64-slot aliases with identical semantics (0 op 0 == 0),
         * then pops E(0). Each site records its encrypted unmasked b0/b1 byte pair for stamping. */
        VM_OP(FPVM_PUSH_0);
        for (uint32_t ti = 0u; ti < FIR_TARDOS_BITS; ti++) {
            uint64_t r = fir_poly_splitmix64(&fctx->rng);
            int opA, opB;
            switch ((unsigned)(r % 3ULL)) {
                case 0u: opA = FPVM_ADD; opB = FPVM_ADD_B; break;
                case 1u: opA = FPVM_SUB; opB = FPVM_SUB_B; break;
                default: opA = FPVM_XOR; opB = FPVM_XOR_B; break;
            }
            int swap_ab = (int)((r >> 3) & 1ULL);
            uint8_t e0 = fir_bc_frame_op_enc(fctx->enc_op[swap_ab ? opB : opA], 1);
            uint8_t e1 = fir_bc_frame_op_enc(fctx->enc_op[swap_ab ? opA : opB], 1);
            if (e0 == e1) VM_FAIL();
            VM_OP(FPVM_DUP);
            size_t tpos = out_bc->len;
            if (jvb_push(out_bc, e0) != 0) VM_FAIL();
            n_insns++;
            tardos_out->off[ti] = (uint32_t)tpos;
            tardos_out->b0[ti] = e0;
            tardos_out->b1[ti] = e1;
        }
        tardos_out->count = FIR_TARDOS_BITS;
        VM_OP(FPVM_POP);
    }

    for (size_t i = start; i < end; i++) {
        const JTok *t = &toks[i];
        if (t->kind == JTOK_SEMI) {
            if (let_sp == 0) VM_OP(FPVM_STMT_CAP);
            continue;
        }
        if (t->kind == JTOK_NUM) {
            int is_loop_bound = (i + 1 < end && toks[i + 1].kind == JTOK_HBRACE);
            uint64_t v = is_loop_bound ? t->num : (t->num & word_mask);
            if (fctx && !is_loop_bound) {
                /* Super-opcode: 1 + loc -> loc (FPVM_LOC_INC) */
                if (((unsigned)(FIR_SYNTH_SUPER_MASK) & 0x01u) != 0u &&
                    v == 1ULL && i + 4 < end &&
                    toks[i + 1].kind == JTOK_IDENT &&
                    !jtok_eq(&toks[i + 1], "true") && !jtok_eq(&toks[i + 1], "false") &&
                    toks[i + 2].kind == JTOK_OP && jtok_eq(&toks[i + 2], "+") &&
                    toks[i + 3].kind == JTOK_ARROW &&
                    toks[i + 4].kind == JTOK_IDENT) {
                    int li1 = jns_find(locals, toks[i + 1].ptr, toks[i + 1].len);
                    int li2 = jns_find(locals, toks[i + 4].ptr, toks[i + 4].len);
                    if (li1 >= 0 && li1 < max_locals && li1 == li2) {
                        VM_OP(FPVM_LOC_INC);
                        if (jvb_push(out_bc, (uint8_t)((uint8_t)li1 ^ fctx->loc_mA)) != 0) VM_FAIL();
                        i += 4;
                        continue;
                    }
                }
                /* Super-opcode: CONST + loc -> FPVM_LOC_ADD_IMM */
                if (((unsigned)(FIR_SYNTH_SUPER_MASK) & 0x02u) != 0u &&
                    i + 2 < end &&
                    toks[i + 1].kind == JTOK_IDENT &&
                    !jtok_eq(&toks[i + 1], "true") && !jtok_eq(&toks[i + 1], "false") &&
                    toks[i + 2].kind == JTOK_OP && jtok_eq(&toks[i + 2], "+")) {
                    int li1 = jns_find(locals, toks[i + 1].ptr, toks[i + 1].len);
                    if (li1 >= 0 && li1 < max_locals) {
                        VM_EMIT_LOC_IMM_ARITH(FPVM_LOC_ADD_IMM, li1, v);
                        i += 2;
                        continue;
                    }
                }
                /* 6-Round Non-Linear Bijective Constant Compare: expr == CONST / expr != CONST
                 * Under --vm-fast, trivial boolean flags 0/1 use homomorphic affine FPVM_EQ/NE (_enc0/_enc1). */
                if ((!fir_vm_fast_enabled() || v > 1ULL) &&
                    i + 1 < end && toks[i + 1].kind == JTOK_OP &&
                    (jtok_eq(&toks[i + 1], "=") || jtok_eq(&toks[i + 1], "!=")) &&
                    !(bij_sp > 0 && bij_pending[bij_sp - 1].pos == i + 1)) {
                    int is_ne = jtok_eq(&toks[i + 1], "!=") ? 1 : 0;
                    VM_EMIT_BIJ_CMP(v, is_ne);
                    i += 1;
                    continue;
                }
                /* 6-Round Non-Linear Bijective Constant Compare: CONST == expr / CONST != expr */
                if ((!fir_vm_fast_enabled() || v > 1ULL) && bij_sp < 32) {
                    int depth = 0;
                    size_t match_j = 0u;
                    int match_ne = 0;
                    for (size_t j = i + 1; j < end; j++) {
                        const JTok *tj = &toks[j];
                        if (tj->kind == JTOK_NUM) {
                            if (j + 1 < end && toks[j + 1].kind == JTOK_HBRACE) break;
                            depth++;
                        } else if (tj->kind == JTOK_IDENT) {
                            depth++;
                        } else if (tj->kind == JTOK_OP) {
                            if (depth == 1 && (jtok_eq(tj, "=") || jtok_eq(tj, "!="))) {
                                if (!(bij_sp > 0 && bij_pending[bij_sp - 1].pos == j)) {
                                    match_j = j;
                                    match_ne = jtok_eq(tj, "!=") ? 1 : 0;
                                }
                                break;
                            }
                            if (jtok_eq(tj, "!")) break;
                            if (depth < 2) break;
                            depth--;
                        } else if (tj->kind == JTOK_COLON_IDENT) {
                            if (jtok_eq(tj, "not")) {
                                if (depth < 1) break;
                            } else if (jtok_eq(tj, "and") || jtok_eq(tj, "or")) {
                                if (depth < 2) break;
                                depth--;
                            } else if (jtok_eq(tj, "drop") || jtok_eq(tj, "dup") ||
                                       jtok_eq(tj, "swap") || jtok_eq(tj, "return") ||
                                       jtok_eq(tj, "break") || jtok_eq(tj, "continue")) {
                                break;
                            } else {
                                int found = -1;
                                for (int fi = 0; fi < n_fns; fi++) {
                                    if (strlen(fns[fi].name) == tj->len &&
                                        memcmp(fns[fi].name, tj->ptr, tj->len) == 0) {
                                        found = fi;
                                        break;
                                    }
                                }
                                if (found < 0 || !fns[found].has_ret || depth < fns[found].argc) break;
                                depth = depth - fns[found].argc + 1;
                            }
                        } else {
                            break;
                        }
                    }
                    if (match_j > i) {
                        bij_pending[bij_sp].pos = match_j;
                        bij_pending[bij_sp].val = v;
                        bij_pending[bij_sp].is_ne = match_ne;
                        bij_sp++;
                        continue;
                    }
                }
                /* Super-opcodes 5..7: expr * CONST, expr + CONST, expr % CONST (CONST != 0) */
                if (i + 1 < end && toks[i + 1].kind == JTOK_OP) {
                    if (((unsigned)(FIR_SYNTH_SUPER_MASK) & 0x20u) != 0u && jtok_eq(&toks[i + 1], "*")) {
                        VM_OP(FPVM_MUL_IMM);
                        VM_PUSH_ENC_U64_SW(v);
                        i += 1;
                        continue;
                    }
                    if (((unsigned)(FIR_SYNTH_SUPER_MASK) & 0x40u) != 0u && jtok_eq(&toks[i + 1], "+")) {
                        uint64_t _delta = v * fctx->aff_a;
                        VM_OP(FPVM_ADD_IMM_S);
                        VM_PUSH_ENC_U64_SW(_delta);
                        i += 1;
                        continue;
                    }
                    if (((unsigned)(FIR_SYNTH_SUPER_MASK) & 0x80u) != 0u && v != 0ULL && jtok_eq(&toks[i + 1], "%")) {
                        VM_OP(FPVM_MOD_IMM);
                        VM_PUSH_ENC_U64_SW(v);
                        i += 1;
                        continue;
                    }
                }
            }
            if (v == 0ULL) {
                VM_OP(FPVM_PUSH_0);
            } else if (v == 1ULL) {
                VM_OP(FPVM_PUSH_1);
            } else if (fctx) {
                /* Poly-VM v4: pre-encode immediate v into homomorphic affine domain E(v) = v*A + B
                 * BEFORE offset-bound encryption, so plaintext v never exists at runtime! */
                uint64_t ev = fir_poly_vm_enc_u64(fctx, v);
                int useB = (int)(fir_poly_splitmix64(&fctx->rng) & 1ULL);
                if (!useB) {
                    VM_OP(FPVM_PUSH_U64);
                    size_t imm_off = out_bc->len;
                    uint64_t pm = fir_poly_vm_v3_pos_mask(imm_off, fctx->pos_p1, fctx->pos_p2, fctx->pos_p3);
                    uint64_t enc_v = (((ev ^ pm) - fctx->imm_addA) * fir_poly_vm_inv64(fctx->imm_mulA)) ^ pm;
                    if (jvb_push_u64_ex(out_bc, enc_v, fctx != NULL) != 0) VM_FAIL();
                } else {
                    VM_OP(FPVM_PUSH_U64_B);
                    size_t imm_off = out_bc->len;
                    uint64_t pm = fir_poly_vm_v3_pos_mask(imm_off, fctx->pos_p1, fctx->pos_p2, fctx->pos_p3);
                    uint64_t tv = ((ev ^ (pm >> 17)) - fctx->imm_addB) * fir_poly_vm_inv64(fctx->imm_mulB);
                    uint64_t enc_v = fir_poly_vm_rotl64(tv, fctx->imm_rB) ^ fctx->imm_kB ^ pm;
                    if (jvb_push_u64_ex(out_bc, enc_v, fctx != NULL) != 0) VM_FAIL();
                }
            } else {
                VM_OP(FPVM_PUSH_U64);
                if (jvb_push_u64_ex(out_bc, v, fctx != NULL) != 0) VM_FAIL();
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
                if (li < 0 || li >= max_locals) VM_FAIL();
                if (fctx) {
                    /* Super-opcode 1: loc + 1 -> loc (FPVM_LOC_INC) */
                    if (((unsigned)(FIR_SYNTH_SUPER_MASK) & 0x01u) != 0u &&
                        i + 4 < end &&
                        toks[i + 1].kind == JTOK_NUM && (toks[i + 1].num & word_mask) == 1ULL &&
                        toks[i + 2].kind == JTOK_OP && jtok_eq(&toks[i + 2], "+") &&
                        toks[i + 3].kind == JTOK_ARROW &&
                        toks[i + 4].kind == JTOK_IDENT &&
                        jns_find(locals, toks[i + 4].ptr, toks[i + 4].len) == li) {
                        VM_OP(FPVM_LOC_INC);
                        if (jvb_push(out_bc, (uint8_t)((uint8_t)li ^ fctx->loc_mA)) != 0) VM_FAIL();
                        i += 4;
                        continue;
                    }
                    /* Super-opcode 2: if loc <= CONST { ... } (FPVM_LOC_LE_IMM_JZ) */
                    if (((unsigned)(FIR_SYNTH_SUPER_MASK) & 0x08u) != 0u &&
                        i + 3 < end &&
                        toks[i + 1].kind == JTOK_NUM &&
                        toks[i + 2].kind == JTOK_OP && jtok_eq(&toks[i + 2], "<=") &&
                        toks[i + 3].kind == JTOK_QBRACE) {
                        if (blk_sp >= 128) VM_FAIL();
                        uint64_t ceff = toks[i + 1].num & word_mask;
                        size_t p_off = 0u;
                        VM_OP(FPVM_LOC_LE_IMM_JZ);
                        if (((unsigned)(FIR_SYNTH_OP_SWAP) & 2u) == 0u) {
                            if (jvb_push(out_bc, (uint8_t)((uint8_t)li ^ fctx->loc_mA)) != 0) VM_FAIL();
                            VM_PUSH_ENC_U64(ceff);
                            p_off = out_bc->len;
                            if (jvb_push_u32_ex(out_bc, 0u, fctx != NULL) != 0) VM_FAIL();
                        } else {
                            p_off = out_bc->len;
                            if (jvb_push_u32_ex(out_bc, 0u, fctx != NULL) != 0) VM_FAIL();
                            VM_PUSH_ENC_U64(ceff);
                            if (jvb_push(out_bc, (uint8_t)((uint8_t)li ^ fctx->loc_mA)) != 0) VM_FAIL();
                        }
                        blk_kind[blk_sp] = 1;
                        blk_has_else[blk_sp] = 0;
                        blk_patch1[blk_sp] = p_off;
                        blk_patch1_enc[blk_sp] = 1u;
                        blk_patch2[blk_sp] = 0;
                        blk_body_pc[blk_sp] = 0;
                        blk_sp++;
                        i += 3;
                        continue;
                    }
                    /* Super-opcode 3: if/while loc_a < loc_b { ... } (FPVM_LOC_LT_LOC_JZ) */
                    if (((unsigned)(FIR_SYNTH_SUPER_MASK) & 0x10u) != 0u &&
                        i + 3 < end &&
                        toks[i + 1].kind == JTOK_IDENT &&
                        !jtok_eq(&toks[i + 1], "true") && !jtok_eq(&toks[i + 1], "false") &&
                        toks[i + 2].kind == JTOK_OP && jtok_eq(&toks[i + 2], "<") &&
                        toks[i + 3].kind == JTOK_QBRACE) {
                        int lb = jns_find(locals, toks[i + 1].ptr, toks[i + 1].len);
                        if (lb >= 0 && lb < max_locals) {
                            if (blk_sp >= 128) VM_FAIL();
                            size_t p_off = 0u;
                            VM_OP(FPVM_LOC_LT_LOC_JZ);
                            if (((unsigned)(FIR_SYNTH_OP_SWAP) & 4u) == 0u) {
                                if (jvb_push(out_bc, (uint8_t)((uint8_t)li ^ fctx->loc_mA)) != 0) VM_FAIL();
                                if (jvb_push(out_bc, (uint8_t)((uint8_t)lb ^ fctx->loc_mB)) != 0) VM_FAIL();
                                p_off = out_bc->len;
                                if (jvb_push_u32_ex(out_bc, 0u, fctx != NULL) != 0) VM_FAIL();
                            } else {
                                p_off = out_bc->len;
                                if (jvb_push_u32_ex(out_bc, 0u, fctx != NULL) != 0) VM_FAIL();
                                if (jvb_push(out_bc, (uint8_t)((uint8_t)lb ^ fctx->loc_mB)) != 0) VM_FAIL();
                                if (jvb_push(out_bc, (uint8_t)((uint8_t)li ^ fctx->loc_mA)) != 0) VM_FAIL();
                            }
                            blk_kind[blk_sp] = 1;
                            blk_has_else[blk_sp] = 0;
                            blk_patch1[blk_sp] = p_off;
                            blk_patch1_enc[blk_sp] = 1u;
                            blk_patch2[blk_sp] = 0;
                            blk_body_pc[blk_sp] = 0;
                            blk_sp++;
                            i += 3;
                            continue;
                        }
                    }
                    /* Super-opcode 4: loc + CONST (FPVM_LOC_ADD_IMM) */
                    if (((unsigned)(FIR_SYNTH_SUPER_MASK) & 0x02u) != 0u &&
                        i + 2 < end &&
                        toks[i + 1].kind == JTOK_NUM &&
                        toks[i + 2].kind == JTOK_OP && jtok_eq(&toks[i + 2], "+")) {
                        VM_EMIT_LOC_IMM_ARITH(FPVM_LOC_ADD_IMM, li, toks[i + 1].num);
                        i += 2;
                        continue;
                    }
                    /* Super-opcode 5: loc - CONST (FPVM_LOC_SUB_IMM) */
                    if (((unsigned)(FIR_SYNTH_SUPER_MASK) & 0x04u) != 0u &&
                        i + 2 < end &&
                        toks[i + 1].kind == JTOK_NUM &&
                        toks[i + 2].kind == JTOK_OP && jtok_eq(&toks[i + 2], "-")) {
                        VM_EMIT_LOC_IMM_ARITH(FPVM_LOC_SUB_IMM, li, toks[i + 1].num);
                        i += 2;
                        continue;
                    }
                    int useB = (int)(fir_poly_splitmix64(&fctx->rng) & 1ULL);
                    VM_OP(useB ? FPVM_LOAD_LOC_B : FPVM_LOAD_LOC);
                    uint8_t m = useB ? fctx->loc_mB : fctx->loc_mA;
                    if (jvb_push(out_bc, (uint8_t)((uint8_t)li ^ m)) != 0) VM_FAIL();
                } else {
                    VM_OP(FPVM_LOAD_LOC);
                    if (jvb_push(out_bc, (uint8_t)li) != 0) VM_FAIL();
                }
            }
            continue;
        }
        if (t->kind == JTOK_LBRACK) {
            if (i + 2 < end && toks[i + 1].kind == JTOK_IDENT && toks[i + 2].kind == JTOK_DCOLON) {
                int li = jns_find(locals, toks[i + 1].ptr, toks[i + 1].len);
                if (li < 0 || li >= max_locals) VM_FAIL();
                /* Super-opcode: [loc:: loc 1 +] or [loc:: 1 loc +] -> FPVM_LOC_INC */
                if (fctx && ((unsigned)(FIR_SYNTH_SUPER_MASK) & 0x01u) != 0u &&
                    i + 6 < end &&
                    toks[i + 5].kind == JTOK_OP && jtok_eq(&toks[i + 5], "+") &&
                    toks[i + 6].kind == JTOK_RBRACK) {
                    int m_fwd = (toks[i + 3].kind == JTOK_IDENT &&
                                 jns_find(locals, toks[i + 3].ptr, toks[i + 3].len) == li &&
                                 toks[i + 4].kind == JTOK_NUM && (toks[i + 4].num & word_mask) == 1ULL);
                    int m_rev = (toks[i + 3].kind == JTOK_NUM && (toks[i + 3].num & word_mask) == 1ULL &&
                                 toks[i + 4].kind == JTOK_IDENT &&
                                 jns_find(locals, toks[i + 4].ptr, toks[i + 4].len) == li);
                    if (m_fwd || m_rev) {
                        VM_OP(FPVM_LOC_INC);
                        if (jvb_push(out_bc, (uint8_t)((uint8_t)li ^ fctx->loc_mA)) != 0) VM_FAIL();
                        i += 6;
                        continue;
                    }
                }
                if (let_sp >= 64) VM_FAIL();
                let_idx[let_sp++] = li;
                i += 2;
                continue;
            }
            VM_FAIL();
        }
        if (t->kind == JTOK_RBRACK) {
            if (let_sp <= 0) VM_FAIL();
            int li = let_idx[--let_sp];
            if (fctx) {
                int useB = (int)(fir_poly_splitmix64(&fctx->rng) & 1ULL);
                VM_OP(useB ? FPVM_STORE_LOC_B : FPVM_STORE_LOC);
                uint8_t m = useB ? fctx->loc_mB : fctx->loc_mA;
                if (jvb_push(out_bc, (uint8_t)((uint8_t)li ^ m)) != 0) VM_FAIL();
            } else {
                VM_OP(FPVM_STORE_LOC);
                if (jvb_push(out_bc, (uint8_t)li) != 0) VM_FAIL();
            }
            continue;
        }
        if (t->kind == JTOK_ARROW) {
            if (i + 1 >= end || toks[i + 1].kind != JTOK_IDENT) VM_FAIL();
            i++;
            int li = jns_find(locals, toks[i].ptr, toks[i].len);
            if (li < 0 || li >= max_locals) VM_FAIL();
            if (fctx) {
                int useB = (int)(fir_poly_splitmix64(&fctx->rng) & 1ULL);
                VM_OP(useB ? FPVM_STORE_LOC_B : FPVM_STORE_LOC);
                uint8_t m = useB ? fctx->loc_mB : fctx->loc_mA;
                if (jvb_push(out_bc, (uint8_t)((uint8_t)li ^ m)) != 0) VM_FAIL();
            } else {
                VM_OP(FPVM_STORE_LOC);
                if (jvb_push(out_bc, (uint8_t)li) != 0) VM_FAIL();
            }
            continue;
        }
        if (t->kind == JTOK_QBRACE) {
            if (blk_sp >= 128) VM_FAIL();
            VM_OP(FPVM_JZ);
            blk_kind[blk_sp] = 1;
            blk_has_else[blk_sp] = 0;
            blk_patch1[blk_sp] = out_bc->len;
            blk_patch1_enc[blk_sp] = 0u;
            blk_patch2[blk_sp] = 0;
            blk_body_pc[blk_sp] = 0;
            if (jvb_push_u32_ex(out_bc, 0u, fctx != NULL) != 0) VM_FAIL();
            blk_sp++;
            continue;
        }
        if (t->kind == JTOK_EBRACE) {
            if (blk_sp <= 0 || blk_kind[blk_sp - 1] != 1 || blk_has_else[blk_sp - 1]) VM_FAIL();
            VM_OP(FPVM_JMP);
            blk_patch2[blk_sp - 1] = out_bc->len;
            if (jvb_push_u32_ex(out_bc, 0u, fctx != NULL) != 0) VM_FAIL();
            uint32_t pv = (uint32_t)out_bc->len;
            if (fctx && blk_patch1_enc[blk_sp - 1]) {
                pv ^= (uint32_t)fir_poly_vm_v3_pos_mask(blk_patch1[blk_sp - 1], fctx->pos_p1, fctx->pos_p2, fctx->pos_p3);
            }
            jvb_patch_u32_ex(out_bc, blk_patch1[blk_sp - 1], pv, fctx != NULL);
            blk_has_else[blk_sp - 1] = 1;
            continue;
        }
        if (t->kind == JTOK_HBRACE) {
            if (blk_sp >= 128) VM_FAIL();
            has_loop = 1;
            VM_OP(FPVM_LOOP_BEGIN);
            blk_kind[blk_sp] = 2;
            blk_has_else[blk_sp] = 0;
            blk_patch1[blk_sp] = out_bc->len;
            blk_patch1_enc[blk_sp] = 0u;
            blk_patch2[blk_sp] = 0;
            if (jvb_push_u32_ex(out_bc, 0u, fctx != NULL) != 0) VM_FAIL();
            blk_body_pc[blk_sp] = out_bc->len;
            blk_sp++;
            continue;
        }
        if (t->kind == JTOK_RBRACE) {
            if (blk_sp <= 0) VM_FAIL();
            int bi = --blk_sp;
            if (blk_kind[bi] == 1) {
                uint32_t pv = (uint32_t)out_bc->len;
                if (!blk_has_else[bi] && fctx && blk_patch1_enc[bi]) {
                    pv ^= (uint32_t)fir_poly_vm_v3_pos_mask(blk_patch1[bi], fctx->pos_p1, fctx->pos_p2, fctx->pos_p3);
                }
                jvb_patch_u32_ex(out_bc, blk_has_else[bi] ? blk_patch2[bi] : blk_patch1[bi], pv, fctx != NULL);
            } else {
                has_loop = 1;
                size_t next_pc = out_bc->len;
                VM_OP(FPVM_LOOP_NEXT);
                if (jvb_push_u32_ex(out_bc, (uint32_t)blk_body_pc[bi], fctx != NULL) != 0) VM_FAIL();
                size_t end_pc = out_bc->len;
                jvb_patch_u32_ex(out_bc, blk_patch1[bi], (uint32_t)end_pc, fctx != NULL);
                for (int fi = 0; fi < n_fixups; fi++) {
                    if (fixups[fi].blk_idx == bi) {
                        jvb_patch_u32_ex(out_bc, fixups[fi].patch_off, (uint32_t)(fixups[fi].is_continue ? next_pc : end_pc), fctx != NULL);
                        fixups[fi].blk_idx = -1;
                    }
                }
            }
            continue;
        }
        if (t->kind == JTOK_STR) {
            if (!fctx || !out_strs) VM_FAIL();
            if (jud_sb_append_decoded_str(NULL, t) != 0) VM_FAIL();
            uint32_t sidx = 0u;
            if (jvst_push(out_strs, t, &sidx) != 0) VM_FAIL();
            VM_OP(FPVM_STR);
            if (jvb_push_u32_ex(out_bc, sidx, fctx != NULL) != 0) VM_FAIL();
            continue;
        }
        if (t->kind == JTOK_HC) {
            if (!fctx || t->hc_argc > 5u) VM_FAIL();
            if (t->hc_argc == 2u && t->hc_id == 20u) { VM_OP(FPVM_F64_ADD); continue; }
            if (t->hc_argc == 2u && t->hc_id == 21u) { VM_OP(FPVM_F64_SUB); continue; }
            if (t->hc_argc == 2u && t->hc_id == 22u) { VM_OP(FPVM_F64_MUL); continue; }
            if (t->hc_argc == 2u && t->hc_id == 23u) { VM_OP(FPVM_F64_DIV); continue; }
            VM_OP(FPVM_HOSTCALL);
            if (jvb_push_u16_ex(out_bc, (uint16_t)t->hc_id, fctx != NULL) != 0 ||
                jvb_push(out_bc, (uint8_t)t->hc_argc) != 0) VM_FAIL();
            continue;
        }
        if (t->kind == JTOK_OP) {
            if (jtok_eq(t, "!")) {
                if (!fctx) VM_FAIL();
                VM_OP(FPVM_PRINT);
            }
            else if (jtok_eq(t, "+"))  { VM_OP_ALIAS(FPVM_ADD, FPVM_ADD_B); VM_MASK_CANON(); }
            else if (jtok_eq(t, "-"))  { VM_OP_ALIAS(FPVM_SUB, FPVM_SUB_B); VM_MASK_CANON(); }
            else if (jtok_eq(t, "*"))  { VM_OP_ALIAS(FPVM_MUL, FPVM_MUL_B); VM_MASK_CANON(); }
            else if (jtok_eq(t, "/"))  { VM_OP(FPVM_DIV); VM_MASK_CANON(); }
            else if (jtok_eq(t, "%"))  { VM_OP(FPVM_MOD); VM_MASK_CANON(); }
            else if (jtok_eq(t, "&"))  { VM_OP(FPVM_AND); VM_MASK_CANON(); }
            else if (jtok_eq(t, "|"))  { VM_OP(FPVM_OR);  VM_MASK_CANON(); }
            else if (jtok_eq(t, "^"))  { VM_OP_ALIAS(FPVM_XOR, FPVM_XOR_B); VM_MASK_CANON(); }
            else if (jtok_eq(t, "<<")) { VM_OP(FPVM_SHL); VM_MASK_CANON(); }
            else if (jtok_eq(t, ">>")) { VM_OP(FPVM_SHR); VM_MASK_CANON(); }
            else if (jtok_eq(t, "=")) {
                if (fctx && bij_sp > 0 && bij_pending[bij_sp - 1].pos == i) {
                    bij_sp--;
                    VM_EMIT_BIJ_CMP(bij_pending[bij_sp].val, bij_pending[bij_sp].is_ne);
                } else {
                    VM_OP(FPVM_EQ);
                }
            }
            else if (jtok_eq(t, "!=")) {
                if (fctx && bij_sp > 0 && bij_pending[bij_sp - 1].pos == i) {
                    bij_sp--;
                    VM_EMIT_BIJ_CMP(bij_pending[bij_sp].val, bij_pending[bij_sp].is_ne);
                } else {
                    VM_OP(FPVM_NE);
                }
            }
            else if (jtok_eq(t, "<"))  VM_OP(FPVM_LT);
            else if (jtok_eq(t, "<=")) VM_OP(FPVM_LE);
            else if (jtok_eq(t, ">"))  VM_OP(FPVM_GT);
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
            else if (jtok_eq(t, "print_str")) { if (!fctx) VM_FAIL(); VM_OP(FPVM_PRINT_STR); }
            else if (jtok_eq(t, "print_i64")) { if (!fctx) VM_FAIL(); VM_OP(FPVM_PRINT_I64); }
            else if (jtok_eq(t, "print_f64")) { if (!fctx) VM_FAIL(); VM_OP(FPVM_PRINT_F64); }
            else if (jtok_eq(t, "__fir_assert")) { if (!fctx) VM_FAIL(); VM_OP(FPVM_ASSERT); }
            else if (jtok_eq(t, "bytes_new_u16")) { if (!fctx) VM_FAIL(); VM_OP(FPVM_BYTES_NEW); }
            else if (jtok_eq(t, "bytes_get_u16")) { if (!fctx) VM_FAIL(); VM_OP(FPVM_BYTES_GET); }
            else if (jtok_eq(t, "bytes_set_u16")) { if (!fctx) VM_FAIL(); VM_OP(FPVM_BYTES_SET); }
            else if (jtok_eq(t, "bytes_len_u16")) { if (!fctx) VM_FAIL(); VM_OP(FPVM_BYTES_LEN); }
            else if (jtok_eq(t, "bytes_free")) { if (!fctx) VM_FAIL(); VM_OP(FPVM_BYTES_FREE); }
            else if (jtok_eq(t, "i64_lt")) { if (!fctx) VM_FAIL(); VM_OP(FPVM_I64_LT); }
            else if (jtok_eq(t, "i64_le")) { if (!fctx) VM_FAIL(); VM_OP(FPVM_I64_LE); }
            else if (jtok_eq(t, "i64_gt")) { if (!fctx) VM_FAIL(); VM_OP(FPVM_I64_GT); }
            else if (jtok_eq(t, "i64_ge")) { if (!fctx) VM_FAIL(); VM_OP(FPVM_I64_GE); }
            else if (jtok_eq(t, "i64_div")) { if (!fctx) VM_FAIL(); VM_OP(FPVM_I64_DIV); }
            else if (jtok_eq(t, "i64_mod")) { if (!fctx) VM_FAIL(); VM_OP(FPVM_I64_MOD); }
            else if (jtok_eq(t, "i64_shr")) { if (!fctx) VM_FAIL(); VM_OP(FPVM_I64_SHR); }
            else if (jtok_eq(t, "f64_add")) { if (!fctx) VM_FAIL(); VM_OP(FPVM_F64_ADD); }
            else if (jtok_eq(t, "f64_sub")) { if (!fctx) VM_FAIL(); VM_OP(FPVM_F64_SUB); }
            else if (jtok_eq(t, "f64_mul")) { if (!fctx) VM_FAIL(); VM_OP(FPVM_F64_MUL); }
            else if (jtok_eq(t, "f64_div")) { if (!fctx) VM_FAIL(); VM_OP(FPVM_F64_DIV); }
            else if (jtok_eq(t, "f64_neg")) { if (!fctx) VM_FAIL(); VM_OP(FPVM_F64_NEG); }
            else if (jtok_eq(t, "f64_eq")) { if (!fctx) VM_FAIL(); VM_OP(FPVM_F64_EQ); }
            else if (jtok_eq(t, "f64_ne")) { if (!fctx) VM_FAIL(); VM_OP(FPVM_F64_NE); }
            else if (jtok_eq(t, "f64_lt")) { if (!fctx) VM_FAIL(); VM_OP(FPVM_F64_LT); }
            else if (jtok_eq(t, "f64_le")) { if (!fctx) VM_FAIL(); VM_OP(FPVM_F64_LE); }
            else if (jtok_eq(t, "f64_gt")) { if (!fctx) VM_FAIL(); VM_OP(FPVM_F64_GT); }
            else if (jtok_eq(t, "f64_ge")) { if (!fctx) VM_FAIL(); VM_OP(FPVM_F64_GE); }
            else if (jtok_eq(t, "i64_to_f64")) { if (!fctx) VM_FAIL(); VM_OP(FPVM_I64_TO_F64); }
            else if (jtok_eq(t, "u64_to_f64")) { if (!fctx) VM_FAIL(); VM_OP(FPVM_U64_TO_F64); }
            else if (jtok_eq(t, "f64_to_i64")) { if (!fctx) VM_FAIL(); VM_OP(FPVM_F64_TO_I64); }
            else if (jtok_eq(t, "f64_to_u64")) { if (!fctx) VM_FAIL(); VM_OP(FPVM_F64_TO_U64); }
            else if (jtok_eq(t, "return")) VM_OP(has_ret ? FPVM_RET : FPVM_RET_VOID);
            else if (jtok_eq(t, "break") || jtok_eq(t, "continue")) {
                int is_cont = jtok_eq(t, "continue");
                int target_bi = -1;
                for (int bi = blk_sp - 1; bi >= 0; bi--) {
                    if (blk_kind[bi] == 2) { target_bi = bi; break; }
                }
                if (target_bi < 0 || n_fixups >= 512) VM_FAIL();
                VM_OP(is_cont ? FPVM_JMP : FPVM_LOOP_BREAK);
                fixups[n_fixups].blk_idx = target_bi;
                fixups[n_fixups].patch_off = out_bc->len;
                fixups[n_fixups].is_continue = is_cont;
                n_fixups++;
                if (jvb_push_u32_ex(out_bc, 0u, fctx != NULL) != 0) VM_FAIL();
            } else {
                int found = -1;
                for (int fi = 0; fi < n_fns; fi++) {
                    if (strlen(fns[fi].name) == t->len && memcmp(fns[fi].name, t->ptr, t->len) == 0) {
                        found = fi;
                        break;
                    }
                }
                if (found < 0 || fns[found].argc > max_call_args) VM_FAIL();
                if (called_fns) called_fns[found] = 1u;
                if (fctx && (uint32_t)found == fctx->fn_id) has_self_rec = 1;
                VM_OP(FPVM_CALL_USER);
                if (jvb_push_u16_ex(out_bc, (uint16_t)found, fctx != NULL) != 0 ||
                    jvb_push(out_bc, (uint8_t)fns[found].argc) != 0 ||
                    jvb_push(out_bc, (uint8_t)(fns[found].has_ret ? 1u : 0u)) != 0) VM_FAIL();
            }
            continue;
        }
        VM_FAIL();
    }
    if (blk_sp != 0 || let_sp != 0 || bij_sp != 0) VM_FAIL();
    if (fctx) {
        /* Always terminate valid fall-through paths with FPVM_RET / FPVM_RET_VOID so _ret_ok == 1,
         * then append the encrypted end-of-bytecode sentinel at index _blen. */
        VM_OP(has_ret ? FPVM_RET : FPVM_RET_VOID);
        if (jvb_push(out_bc, fir_bc_frame_op_enc(fctx->enc_op[FPVM_V2_OP_COUNT], 1)) != 0) VM_FAIL();
        fir_poly_vm_fn_crypt(fctx, out_bc->data, out_bc->len);
        if (tardos_out && tardos_out->count == FIR_TARDOS_BITS) {
            for (uint32_t ti = 0u; ti < FIR_TARDOS_BITS; ti++) {
                size_t tpos = (size_t)tardos_out->off[ti];
                uint8_t ks = fir_poly_vm_v4_ks_byte(fctx->ks_seed, fctx->ks_k1, tpos);
                tardos_out->b0[ti] ^= ks;
                tardos_out->b1[ti] ^= ks;
                if (tardos_out->b0[ti] == tardos_out->b1[ti] ||
                    tpos >= out_bc->len ||
                    out_bc->data[tpos] != tardos_out->b0[ti]) {
                    VM_FAIL();
                }
            }
        }
        if (out_bc_chk) {
            *out_bc_chk = fir_poly_vm_fnv1a64(out_bc->data, out_bc->len);
        }
    } else {
        if (out_bc->len == 0) VM_OP(FPVM_NOP);
    }

    if (out_has_loop) *out_has_loop = has_loop;
    if (out_has_self_rec) *out_has_self_rec = has_self_rec;
    if (out_n_insns) *out_n_insns = n_insns;
    #undef VM_EMIT_LOC_IMM_ARITH
    #undef VM_EMIT_BIJ_CMP
    #undef VM_PUSH_ENC_U64_SW
    #undef VM_PUSH_ENC_U64
    #undef VM_MASK_CANON
    #undef VM_OP_ALIAS
    #undef VM_OP
    #undef VM_FAIL
    return 1;
}

static int jud_try_compile_body_vm(
    const JTok *toks,
    size_t start,
    size_t end,
    const JFnInfo *fns,
    int n_fns,
    const JNameSet *locals,
    uint64_t word_mask,
    int has_ret,
    FirPolyVmFnCtx *fctx,
    JVmBuf *out_bc,
    JVmStrTab *out_strs,
    uint64_t *out_bc_chk,
    uint8_t *called_fns,
    int *out_has_loop,
    int *out_has_self_rec,
    uint32_t *out_n_insns
) {
    return jud_try_compile_body_vm_ex(toks, start, end, fns, n_fns, locals,
                                      word_mask, has_ret, fctx, out_bc, out_strs,
                                      out_bc_chk, called_fns, out_has_loop,
                                      out_has_self_rec, out_n_insns, NULL);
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

/* Emit a per-function specialized direct-threaded polymorphic VM v4 runner `_fv_run_<fn_id>`:
 *  - ZERO writable plaintext bytecode buffer in RAM: fast on-the-fly decryption from .rodata
 *  - Homomorphic affine stack & locals E(v) = (v * A + B) mod 2^64 (eliminates static XOR _sk)
 *  - PUSH_U64/B decrypt directly to E(v); ADD/SUB(u64)/EQ/NE/JZ/JNZ/LAND/LOR/LNOT operate homomorphically
 *  - Out-of-line cold guard `_fv_guard_<fn_id>`: raw SYS_openat("/proc/self/status") TracerPid check +
 *    FNV-1a-64 integrity scan over const `_fv_bc_<fn_id>`; runs immediately on call #0 and every 4096th call,
 *    permanently poisoning `g_fir_ok_seal` on tamper/debugger while eliminating per-call syscall & 2KB stack cost
 *  - Loop/recursion-aware keystream & stack frame: loop or self-recursive functions build `_kp[264]` once
 *    with full `_st[FIR_STACK_CAP]`; straight-line functions compute `_FV_KB(pos)` on-the-fly with compact `_st[128]`
 *  - VM-internal encoded self-recursion (v1.4.14): self-calls stay 100% inside Poly-VM v4 up to depth 64
 *    with zero plaintext C-ABI crossings, periodic raw-syscall TracerPid + FNV-1a guard every 16,384 calls,
 *    frame-base `_fb` isolation, seamless C-stack fallback beyond depth 64, and volatile frame scrub on exit
 *  - `_ret_ok` sentinel guard + 64-entry randomized opcode permutation & direct-threaded jump table */
static void jud_emit_vm_v2_fn_runner(
    StrBuf *out,
    FirPolyVmFnCtx *fctx,
    uint64_t bc_chk,
    uint64_t k_ok,
    size_t bc_total_len,
    int nlocals,
    uint64_t word_mask,
    const JVmStrTab *strs,
    int has_loop,
    int has_self_rec,
    int self_argc,
    uint32_t n_insns,
    int uses_bytes
) {
    int use_mask = (word_mask != 0xFFFFFFFFFFFFFFFFULL);
    int use_kp = (has_loop || has_self_rec);
    int wrap_every = fir_wrap_every_op_enabled();
    size_t bc_len = (bc_total_len > 0u) ? (bc_total_len - 1u) : 0u;
    int use_vm_fast = fir_vm_fast_enabled() &&
                      (n_insns > 0u) && ((size_t)n_insns + 1u <= 1024u) &&
                      (bc_len > 0u) && (bc_len <= 8192u);
    size_t dt_cap = (size_t)n_insns + 1u;
    const char *msuf = use_mask ? " & _wm" : "";

    /* Out-of-line cold guard helper `_fv_guard_<fn_id>(void)`:
     * runs raw x86-64 SYS_openat("/proc/self/status") TracerPid check + FNV-1a-64 over `_fv_bc_<fn_id>[]`.
     * Returns 0 when clean, non-zero on debugger or bytecode tamper. */
    static const char proc_status_str[18] = "/proc/self/status";
    sb_appendf(out,
        "#if defined(__GNUC__) || defined(__clang__)\n"
        "static __attribute__((noinline, cold)) uint64_t _fv_guard_%u(void) {\n"
        "#else\n"
        "static uint64_t _fv_guard_%u(void) {\n"
        "#endif\n"
        "    const size_t _blen = %zuu;\n"
        "    uint64_t _tp_taint = 0ULL;\n"
        "#if defined(__linux__)\n"
        "    {\n"
        "        _tp_taint = ",
        (unsigned)fctx->fn_id, (unsigned)fctx->fn_id, bc_len);
    jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->tp_bad, 0);
    sb_appendf(out, ";\n        static const uint8_t _pe_%u[18] = {", (unsigned)fctx->fn_id);
    for (size_t pi = 0; pi < 18u; pi++) {
        uint8_t encb = (uint8_t)((uint8_t)proc_status_str[pi] ^ fctx->proc_mask);
        sb_appendf(out, "%s0x%02xu", (pi == 0u) ? " " : ", ", (unsigned)encb);
    }
    sb_appendf(out,
        " };\n"
        "        char _pp[18];\n"
        "        for (size_t _pi = 0; _pi < 18u; _pi++) _pp[_pi] = (char)(_pe_%u[_pi] ^ 0x%02xu);\n"
        "        long _sfd = fir_raw_openat(AT_FDCWD, _pp, O_RDONLY | O_CLOEXEC, 0);\n"
        "        if (_sfd >= 0) {\n"
        "            char _sb[2048];\n"
        "            size_t _sg = 0;\n"
        "            while (_sg + 1u < sizeof(_sb)) {\n"
        "                long _sr = fir_raw_read((int)_sfd, _sb + _sg, sizeof(_sb) - 1u - _sg);\n"
        "                if (_sr == -4L) continue;\n"
        "                if (_sr < 0) { _sg = 0; break; }\n"
        "                if (_sr == 0) break;\n"
        "                _sg += (size_t)_sr;\n"
        "            }\n"
        "            (void)fir_raw_close((int)_sfd);\n"
        "            _sb[_sg] = '\\0';\n"
        "            for (size_t _i = 0; _i < _sg; ) {\n"
        "                size_t _ls = _i;\n"
        "                while (_i < _sg && _sb[_i] != '\\n') _i++;\n"
        "                if (_i - _ls >= 10u &&\n"
        "                    _sb[_ls] == 'T' && _sb[_ls + 1] == 'r' && _sb[_ls + 2] == 'a' &&\n"
        "                    _sb[_ls + 3] == 'c' && _sb[_ls + 4] == 'e' && _sb[_ls + 5] == 'r' &&\n"
        "                    _sb[_ls + 6] == 'P' && _sb[_ls + 7] == 'i' && _sb[_ls + 8] == 'd' &&\n"
        "                    _sb[_ls + 9] == ':') {\n"
        "                    const char *_p = _sb + _ls + 10;\n"
        "                    while (_p < _sb + _i && (*_p == ' ' || *_p == '\\t')) _p++;\n"
        "                    if (_p < _sb + _i && *_p == '0' &&\n"
        "                        (_p + 1 >= _sb + _i || _p[1] < '0' || _p[1] > '9')) {\n"
        "                        _tp_taint = 0ULL;\n"
        "                    }\n"
        "                    break;\n"
        "                }\n"
        "                if (_i < _sg && _sb[_i] == '\\n') _i++;\n"
        "            }\n"
        "        }\n"
        "    }\n"
        "#elif defined(_WIN32)\n"
        "    {\n"
        "        BOOL _rdbg = FALSE;\n"
        "        if (IsDebuggerPresent() || (CheckRemoteDebuggerPresent(GetCurrentProcess(), &_rdbg) && _rdbg)) {\n"
        "            _tp_taint = ",
        (unsigned)fctx->fn_id, (unsigned)fctx->proc_mask);
    jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->tp_bad, 0);
    sb_append_cstr(out,
        ";\n"
        "        }\n"
        "    }\n"
        "#endif\n");

    if (fir_anti_step_enabled()) {
        uint64_t as_init = fir_poly_splitmix64(&fctx->rng) | 1ULL;
        uint64_t as_taint = fir_poly_splitmix64(&fctx->rng) | 1ULL;
        sb_appendf(out,
            "#if defined(__linux__)\n"
            "    {\n"
            "        struct { int64_t tv_sec; int64_t tv_nsec; } _t0 = {0, 0}, _t1 = {0, 0};\n"
            "        if (fir_raw_clock_gettime(1L, &_t0) == 0L) {\n"
            "            volatile uint64_t _am = 0x%016llxULL;\n"
            "            for (unsigned _ai = 0u; _ai < 64u; _ai++) {\n"
            "                _am = (_am ^ (_am >> 30)) * 0xBF58476D1CE4E5B9ULL + (uint64_t)_ai;\n"
            "            }\n"
            "            (void)_am;\n"
            "            if (fir_raw_clock_gettime(1L, &_t1) == 0L) {\n"
            "                int64_t _ds = _t1.tv_sec - _t0.tv_sec;\n"
            "                int64_t _dn = _t1.tv_nsec - _t0.tv_nsec;\n"
            "                if (_ds > 1LL || (_ds >= 0LL && (_ds * 1000000000LL + _dn) > 250000000LL)) {\n"
            "                    _tp_taint |= ",
            (unsigned long long)as_init);
        jud_sb_append_masked_u64_rng(out, &fctx->rng, as_taint, 0);
        sb_appendf(out,
            ";\n"
            "                }\n"
            "            }\n"
            "        }\n"
            "    }\n"
            "#elif defined(_WIN32)\n"
            "    {\n"
            "        LARGE_INTEGER _qf, _q0, _q1;\n"
            "        if (QueryPerformanceFrequency(&_qf) && _qf.QuadPart > 0 && QueryPerformanceCounter(&_q0)) {\n"
            "            volatile uint64_t _am = 0x%016llxULL;\n"
            "            for (unsigned _ai = 0u; _ai < 64u; _ai++) {\n"
            "                _am = (_am ^ (_am >> 30)) * 0xBF58476D1CE4E5B9ULL + (uint64_t)_ai;\n"
            "            }\n"
            "            (void)_am;\n"
            "            if (QueryPerformanceCounter(&_q1)) {\n"
            "                int64_t _dt = (int64_t)(_q1.QuadPart - _q0.QuadPart);\n"
            "                int64_t _lim = (int64_t)(_qf.QuadPart / 4LL);\n"
            "                if (_lim < 1LL) _lim = 1LL;\n"
            "                if (_dt > _lim) {\n"
            "                    _tp_taint |= ",
            (unsigned long long)as_init);
        jud_sb_append_masked_u64_rng(out, &fctx->rng, as_taint, 0);
        sb_append_cstr(out,
            ";\n"
            "                }\n"
            "            }\n"
            "        }\n"
            "    }\n"
            "#endif\n");
    }

    sb_append_cstr(out, "    uint64_t _chk = ");
    jud_sb_append_masked_u64_rng(out, &fctx->rng, 0xCBF29CE484222325ULL, 0);
    sb_append_cstr(out, ";\n    const uint64_t _fnvp = ");
    jud_sb_append_masked_u64_rng(out, &fctx->rng, 0x100000001B3ULL, 0);
    sb_appendf(out,
        ";\n"
        "    for (size_t _i = 0; _i <= _blen; _i++) {\n"
        "        _chk ^= (uint64_t)_fv_bc_%u[_i];\n"
        "        _chk *= _fnvp;\n"
        "    }\n"
        "    return (_chk ^ ",
        (unsigned)fctx->fn_id);
    jud_sb_append_masked_u64_rng(out, &fctx->rng, bc_chk, 0);
    sb_append_cstr(out, ") | _tp_taint;\n}\n\n");

    uint32_t init_cnt = ((uint32_t)fir_poly_splitmix64(&fctx->rng) & ~4095u);
    sb_appendf(out,
        "#if defined(__GNUC__) && !defined(__clang__)\n"
        "static __attribute__((noinline, optimize(\"no-crossjumping\"))) uint64_t _fv_run_%u(const uint64_t *args, int nargs) {\n"
        "#elif defined(__clang__)\n"
        "static __attribute__((noinline)) uint64_t _fv_run_%u(const uint64_t *args, int nargs) {\n"
        "#else\n"
        "static uint64_t _fv_run_%u(const uint64_t *args, int nargs) {\n"
        "#endif\n",
        (unsigned)fctx->fn_id, (unsigned)fctx->fn_id, (unsigned)fctx->fn_id);

    sb_appendf(out,
        "    const size_t _blen = %zuu;\n"
        "    const uint8_t *_bc = _fv_bc_%u;\n"
        "#if defined(__GNUC__) || defined(__clang__)\n"
        "    __asm__(\"\" : \"+r\"(_bc));\n"
        "#endif\n"
        "    const uint64_t _k_ok = ",
        bc_len, (unsigned)fctx->fn_id);
    jud_sb_append_masked_u64_rng(out, &fctx->rng, k_ok, 0);
    sb_appendf(out,
        ";\n"
        "    static uint32_t _tp_cnt = 0x%08xu;\n"
        "    uint64_t _tp_err = 0ULL;\n"
        "#if defined(__GNUC__) || defined(__clang__)\n"
        "    if (__builtin_expect(((_tp_cnt++) & 4095u) == 0u, 0)) {\n"
        "#else\n"
        "    if (((_tp_cnt++) & 4095u) == 0u) {\n"
        "#endif\n"
        "        _tp_err = _fv_guard_%u();\n"
        "        if (_tp_err != 0ULL) g_fir_ok_seal = _k_ok ^ _tp_err;\n"
        "    }\n"
        "    uint64_t _sd = (g_fir_ok_seal ^ _k_ok) | _tp_err;\n"
        "    uint64_t _sd_mix = (_sd ^ (_sd >> 30)) * 0xBF58476D1CE4E5B9ULL;\n"
        "    _sd_mix = (_sd_mix ^ (_sd_mix >> 27)) * 0x94D049BB133111EBULL;\n"
        "    _sd_mix ^= (_sd_mix >> 31);\n",
        (unsigned)init_cnt, (unsigned)fctx->fn_id);

    /* Reconstruct per-function fast stream, cold keys struct (frees ~10 GPRs), and homomorphic affine keys.
     * Under --vm-fast (v1.5.2), cache keys + pre-decoded _dt[] sealed with g_fir_ok_seal on call #0! */
    int small_bc = (bc_total_len <= 256u);
    sb_append_cstr(out, "    struct _fv_ck_t { uint64_t p1, p2, p3, imA, iaA, imB, iaB, ikB, mc; uint8_t lmA, lmB; };\n");
    if (use_vm_fast) {
        sb_appendf(out,
            "    typedef struct { uintptr_t h; uint64_t imm; uint64_t imm2; uint32_t meta; uint32_t aux; } _fv_dt_t;\n"
            "    static struct {\n"
            "        uint64_t ks0, ks1, A, Ai, B, X, wm, imask, pm_ptr;\n"
            "        struct _fv_ck_t ck;\n"
            "        _fv_dt_t dt[%zu];\n"
            "        uint8_t kp[264];\n"
            "        size_t ni;\n"
            "    } _fc;\n"
            "    static int _fc_ready = 0;\n"
            "    static int _fc_lock = 0;\n"
            "    struct _fv_ck_t _ck;\n"
            "    uint64_t _ks0 = 0ULL, _ks1 = 0ULL, _A = 0ULL, _Ai = 0ULL, _B = 0ULL;\n",
            dt_cap);
#if FIR_SYNTH_WRAP_N > 0
        sb_append_cstr(out, "    uint64_t _X = 0ULL; (void)_X;\n");
#endif
        if (use_mask) sb_append_cstr(out, "    uint64_t _wm = 0ULL;\n");
        sb_append_cstr(out,
            "    int _fc_hit = 0;\n"
            "#if defined(__GNUC__) || defined(__clang__)\n"
            "    if (__builtin_expect(__atomic_load_n(&_fc_ready, __ATOMIC_ACQUIRE) && _sd == 0ULL, 1)) {\n"
            "#else\n"
            "    if (_fc_ready && _sd == 0ULL) {\n"
            "#endif\n"
            "        uint64_t _gs = g_fir_ok_seal;\n"
            "        _ks0 = _fc.ks0 ^ _gs; _ks1 = _fc.ks1 ^ _gs;\n"
            "        _A = _fc.A ^ _gs; _Ai = _fc.Ai ^ _gs; _B = _fc.B ^ _gs;\n");
#if FIR_SYNTH_WRAP_N > 0
        sb_append_cstr(out, "        _X = _fc.X ^ _gs;\n");
#endif
        if (use_mask) sb_append_cstr(out, "        _wm = _fc.wm ^ _gs;\n");
        sb_append_cstr(out,
            "        _ck.p1 = _fc.ck.p1 ^ _gs; _ck.p2 = _fc.ck.p2 ^ _gs; _ck.p3 = _fc.ck.p3 ^ _gs;\n"
            "        _ck.imA = _fc.ck.imA ^ _gs; _ck.iaA = _fc.ck.iaA ^ _gs;\n"
            "        _ck.imB = _fc.ck.imB ^ _gs; _ck.iaB = _fc.ck.iaB ^ _gs;\n"
            "        _ck.ikB = _fc.ck.ikB ^ _gs; _ck.mc = _fc.ck.mc ^ _gs;\n"
            "        _ck.lmA = (uint8_t)(_fc.ck.lmA ^ (uint8_t)_gs);\n"
            "        _ck.lmB = (uint8_t)(_fc.ck.lmB ^ (uint8_t)_gs);\n"
            "        _fc_hit = 1;\n"
            "    } else {\n"
            "        _ks0 = ");
        jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->ks_seed, 0);
        sb_append_cstr(out, " ^ _sd_mix;\n        _ks1 = ");
        jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->ks_k1, 0);
        sb_append_cstr(out, " ^ (_sd_mix << 1);\n        _ck.p1 = ");
        jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->pos_p1, 0);
        sb_append_cstr(out, ";\n        _ck.p2 = ");
        jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->pos_p2, 0);
        sb_append_cstr(out, " ^ _sd_mix;\n        _ck.p3 = ");
        jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->pos_p3, 0);
        sb_append_cstr(out, ";\n        _A = ");
        jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->aff_a, 0);
        sb_append_cstr(out, " ^ (_sd_mix << 1);\n        _Ai = ");
        jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->aff_a_inv, 0);
        sb_append_cstr(out, " ^ (_sd_mix << 1);\n        _B = ");
        jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->aff_b, 0);
        sb_append_cstr(out, " ^ _sd_mix;\n");
#if FIR_SYNTH_WRAP_N > 0
        sb_append_cstr(out, "        _X = ");
        jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->enc_xmask, 0);
        sb_append_cstr(out, " ^ _sd_mix;\n");
#endif
        sb_append_cstr(out, "        _ck.imA = ");
        jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->imm_mulA, 0);
        sb_append_cstr(out, ";\n        _ck.iaA = ");
        jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->imm_addA, 0);
        sb_append_cstr(out, " ^ _sd_mix;\n        _ck.imB = ");
        jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->imm_mulB, 0);
        sb_append_cstr(out, ";\n        _ck.iaB = ");
        jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->imm_addB, 0);
        sb_append_cstr(out, ";\n        _ck.ikB = ");
        jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->imm_kB, 0);
        sb_append_cstr(out, " ^ _sd_mix;\n        _ck.mc = ");
        jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->mul_cB, 0);
        sb_append_cstr(out, ";\n        _ck.lmA = (uint8_t)(");
        jud_sb_append_masked_u64_rng(out, &fctx->rng, (uint64_t)fctx->loc_mA, 0);
        sb_append_cstr(out, ");\n        _ck.lmB = (uint8_t)(");
        jud_sb_append_masked_u64_rng(out, &fctx->rng, (uint64_t)fctx->loc_mB, 0);
        sb_append_cstr(out, ");\n");
        if (use_mask) {
            sb_append_cstr(out, "        _wm = ");
            jud_sb_append_masked_u64_rng(out, &fctx->rng, word_mask, 0);
            sb_append_cstr(out, ";\n");
        }
        sb_append_cstr(out,
            "        if (_sd != 0ULL) return (_ks0 ^ _ks1) + (_A ^ _B);\n"
            "    }\n"
            "    (void)_ck; (void)_fc_lock;\n");
    } else {
        sb_append_cstr(out, "    struct _fv_ck_t _ck;\n    const uint64_t _ks0 = ");
        jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->ks_seed, 0);
        sb_append_cstr(out, " ^ _sd_mix;\n    const uint64_t _ks1 = ");
        jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->ks_k1, 0);
        sb_append_cstr(out, " ^ (_sd_mix << 1);\n    _ck.p1 = ");
        jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->pos_p1, 0);
        sb_append_cstr(out, ";\n    _ck.p2 = ");
        jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->pos_p2, 0);
        sb_append_cstr(out, " ^ _sd_mix;\n    _ck.p3 = ");
        jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->pos_p3, 0);
        sb_append_cstr(out, ";\n    uint64_t _A = ");
        jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->aff_a, 0);
        sb_append_cstr(out, " ^ (_sd_mix << 1);\n    const uint64_t _Ai = ");
        jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->aff_a_inv, 0);
        sb_append_cstr(out, " ^ (_sd_mix << 1);\n    uint64_t _B = ");
        jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->aff_b, 0);
        sb_append_cstr(out, " ^ _sd_mix;\n");
#if FIR_SYNTH_WRAP_N > 0
        sb_append_cstr(out, "    const uint64_t _X = ");
        jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->enc_xmask, 0);
        sb_append_cstr(out, " ^ _sd_mix; (void)_X;\n");
#endif
        sb_append_cstr(out, "    _ck.imA = ");
        jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->imm_mulA, 0);
        sb_append_cstr(out, ";\n    _ck.iaA = ");
        jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->imm_addA, 0);
        sb_append_cstr(out, " ^ _sd_mix;\n    _ck.imB = ");
        jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->imm_mulB, 0);
        sb_append_cstr(out, ";\n    _ck.iaB = ");
        jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->imm_addB, 0);
        sb_append_cstr(out, ";\n    _ck.ikB = ");
        jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->imm_kB, 0);
        sb_append_cstr(out, " ^ _sd_mix;\n    _ck.mc = ");
        jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->mul_cB, 0);
        sb_append_cstr(out, ";\n    _ck.lmA = (uint8_t)(");
        jud_sb_append_masked_u64_rng(out, &fctx->rng, (uint64_t)fctx->loc_mA, 0);
        sb_append_cstr(out, ");\n    _ck.lmB = (uint8_t)(");
        jud_sb_append_masked_u64_rng(out, &fctx->rng, (uint64_t)fctx->loc_mB, 0);
        sb_append_cstr(out, ");\n    (void)_ck;\n");
        if (use_mask) {
            sb_append_cstr(out, "    const uint64_t _wm = ");
            jud_sb_append_masked_u64_rng(out, &fctx->rng, word_mask, 0);
            sb_append_cstr(out, ";\n");
        }
    }

    sb_append_cstr(out,
        "#if defined(__linux__)\n"
        "    #define _FV_ABORT() fir_raw_exit_group(1)\n"
        "#elif defined(_WIN32)\n"
        "    #define _FV_ABORT() ExitProcess(1)\n"
        "#else\n"
        "    #define _FV_ABORT() _exit(1)\n"
        "#endif\n"
        "#if defined(__GNUC__) || defined(__clang__)\n"
        "    #define _FV_LIKELY(x) __builtin_expect(!!(x), 1)\n"
        "    #define _FV_UNLIKELY(x) __builtin_expect(!!(x), 0)\n"
        "#else\n"
        "    #define _FV_LIKELY(x) (x)\n"
        "    #define _FV_UNLIKELY(x) (x)\n"
        "#endif\n");

#if FIR_FORGE_KS_FAMILY == 1
    sb_appendf(out, "    #define _FV_PG_BASE(hi) ((uint8_t)(((hi) * 0x%llxULL) ^ ((hi) >> 3)))\n",
               (unsigned long long)(FIR_FORGE_KS_C2));
#elif FIR_FORGE_KS_FAMILY == 2
    sb_appendf(out, "    #define _FV_PG_BASE(hi) ((uint8_t)(((hi) * 0x%llxULL) + (((hi) & 15ULL) * 3ULL)))\n",
               (unsigned long long)(FIR_FORGE_KS_C2));
#elif FIR_FORGE_KS_FAMILY == 3
    sb_appendf(out, "    #define _FV_PG_BASE(hi) ((uint8_t)(((hi) * 0x%llxULL) ^ ((hi) * (hi))))\n",
               (unsigned long long)(FIR_FORGE_KS_C1));
#else
    sb_appendf(out, "    #define _FV_PG_BASE(hi) ((uint8_t)((hi) * 0x%llxULL))\n",
               (unsigned long long)(FIR_FORGE_KS_C2));
#endif
#if FIR_FORGE_PROFILE_ACTIVE
    sb_append_cstr(out, "    #define _FV_PG(hi) _fv_pg_mix(_FV_PG_BASE(hi), (hi))\n");
#else
    sb_append_cstr(out, "    #define _FV_PG(hi) _FV_PG_BASE(hi)\n");
#endif

    if (use_kp) {
        /* Loop-heavy or self-recursive functions: build 264-byte keystream pad once (cached in _fc.kp under --vm-fast) */
        if (use_vm_fast) {
            sb_append_cstr(out,
                "    uint8_t *const _kp = _fc.kp;\n"
                "    if (_FV_UNLIKELY(!_fc_hit)) {\n"
                "    for (size_t _ki = 0u; _ki < 256u; _ki++) {\n");
        } else {
            sb_append_cstr(out,
                "    uint8_t _kp[264];\n"
                "    for (size_t _ki = 0u; _ki < 256u; _ki++) {\n");
        }
#if FIR_FORGE_KS_FAMILY == 1
        sb_appendf(out,
            "        uint8_t _kv = (uint8_t)((_fv_rotr(_ks0 ^ ((uint64_t)_ki * _ks1), %uu) >> 16) + ((uint64_t)_ki * 0x%llxULL));\n",
            (unsigned)(FIR_FORGE_KS_ROT), (unsigned long long)(FIR_FORGE_KS_C1));
#elif FIR_FORGE_KS_FAMILY == 2
        sb_appendf(out,
            "        uint8_t _kv = (uint8_t)((_fv_rotl(_ks0 - ((uint64_t)_ki * _ks1), %uu) >> 24) ^ (((uint64_t)_ki * 0x%llxULL) + ((uint64_t)_ki >> 2)));\n",
            (unsigned)(FIR_FORGE_KS_ROT), (unsigned long long)(FIR_FORGE_KS_C1));
#elif FIR_FORGE_KS_FAMILY == 3
        sb_appendf(out,
            "        uint8_t _kv = (uint8_t)((((_ks0 ^ ((uint64_t)_ki * 0x%llxULL)) * _ks1 + ((uint64_t)_ki * 0x101ULL)) >> 32) ^ ((uint64_t)_ki * 0x%llxULL));\n",
            (unsigned long long)(FIR_FORGE_KS_C1), (unsigned long long)(FIR_FORGE_KS_C2));
#else
        sb_appendf(out,
            "        uint8_t _kv = (uint8_t)(((_ks0 + (uint64_t)_ki * _ks1) >> 24) ^ ((uint64_t)_ki * 0x%llxULL));\n",
            (unsigned long long)(FIR_FORGE_KS_C1));
#endif
#if FIR_FORGE_PROFILE_ACTIVE
        sb_append_cstr(out, "        _kp[_ki] = _fv_ks_mix(_kv, (uint64_t)_ki);\n");
#else
        sb_append_cstr(out, "        _kp[_ki] = _kv;\n");
#endif
        sb_append_cstr(out,
            "    }\n"
            "    for (size_t _ki = 0u; _ki < 8u; _ki++) _kp[256u + _ki] = _kp[_ki];\n");
        if (use_vm_fast) sb_append_cstr(out, "    }\n");
        sb_append_cstr(out,
            "    #define _FV_KP_BASE(lo) _kp[(lo)]\n"
            "    #define _FV_KP(lo) _kp[(lo)]\n");
        if (small_bc) {
            sb_append_cstr(out,
                "    #define _FV_KB(pos) _kp[(pos)]\n"
                "    #define _FV_B(pos) ((uint8_t)(_bc[(pos)] ^ _kp[(pos)]))\n");
        } else {
            sb_append_cstr(out,
                "    #define _FV_KB(pos) ((uint8_t)(_kp[(pos) & 255u] ^ _FV_PG((uint64_t)((pos) >> 8))))\n"
                "    #define _FV_B(pos) ((uint8_t)(_bc[(pos)] ^ _FV_KB(pos)))\n");
        }
    } else {
        /* Straight-line functions: compute keystream byte on-the-fly (0 stack pad setup cost!) */
#if FIR_FORGE_KS_FAMILY == 1
        sb_appendf(out,
            "    #define _FV_KP_BASE(lo) ((uint8_t)((_fv_rotr(_ks0 ^ ((lo) * _ks1), %uu) >> 16) + ((lo) * 0x%llxULL)))\n",
            (unsigned)(FIR_FORGE_KS_ROT), (unsigned long long)(FIR_FORGE_KS_C1));
#elif FIR_FORGE_KS_FAMILY == 2
        sb_appendf(out,
            "    #define _FV_KP_BASE(lo) ((uint8_t)((_fv_rotl(_ks0 - ((lo) * _ks1), %uu) >> 24) ^ (((lo) * 0x%llxULL) + ((lo) >> 2))))\n",
            (unsigned)(FIR_FORGE_KS_ROT), (unsigned long long)(FIR_FORGE_KS_C1));
#elif FIR_FORGE_KS_FAMILY == 3
        sb_appendf(out,
            "    #define _FV_KP_BASE(lo) ((uint8_t)((((_ks0 ^ ((lo) * 0x%llxULL)) * _ks1 + ((lo) * 0x101ULL)) >> 32) ^ ((lo) * 0x%llxULL)))\n",
            (unsigned long long)(FIR_FORGE_KS_C1), (unsigned long long)(FIR_FORGE_KS_C2));
#else
        sb_appendf(out,
            "    #define _FV_KP_BASE(lo) ((uint8_t)(((_ks0 + (lo) * _ks1) >> 24) ^ ((lo) * 0x%llxULL)))\n",
            (unsigned long long)(FIR_FORGE_KS_C1));
#endif
#if FIR_FORGE_PROFILE_ACTIVE
        sb_append_cstr(out, "    #define _FV_KP(lo) _fv_ks_mix(_FV_KP_BASE(lo), (lo))\n");
#else
        sb_append_cstr(out, "    #define _FV_KP(lo) _FV_KP_BASE(lo)\n");
#endif
        if (small_bc) {
            sb_append_cstr(out,
                "    #define _FV_KB(pos) _FV_KP((uint64_t)(pos))\n");
        } else {
            sb_append_cstr(out,
                "    #define _FV_KB(pos) ((uint8_t)(_FV_KP((uint64_t)((pos) & 255u)) ^ _FV_PG((uint64_t)((pos) >> 8))))\n");
        }
        sb_append_cstr(out,
            "    #define _FV_B(pos) ((uint8_t)(_bc[(pos)] ^ _FV_KB(pos)))\n");
    }

    sb_append_cstr(out,
        "    #define _FV_PM(off) (((((uint64_t)(off) * _ck.p1 + _ck.p2) ^ ((((uint64_t)(off) * _ck.p1 + _ck.p2)) >> 29))) * _ck.p3)\n");
#if FIR_SYNTH_WRAP_N > 0
    if (wrap_every) {
        sb_append_cstr(out,
            "    #define _WRAP(u) _fv_wrap((uint64_t)(u), _X)\n"
            "    #define _UNWRAP(e) _fv_unwrap((uint64_t)(e), _X)\n"
            "    #define _B_WRAP(u) ((uint64_t)(u))\n"
            "    #define _B_UNWRAP(e) ((uint64_t)(e))\n"
            "    #define _ENC(x) _WRAP((((uint64_t)(x)) * _A) + _B)\n"
            "    #define _DEC(x) ((_UNWRAP(x) - _B) * _Ai)\n"
            "    #define _B_ENC(x) _ENC(x)\n"
            "    #define _B_DEC(x) _DEC(x)\n");
    } else {
        sb_append_cstr(out,
            "    #define _WRAP(u) ((uint64_t)(u))\n"
            "    #define _UNWRAP(e) ((uint64_t)(e))\n"
            "    #define _B_WRAP(u) _fv_wrap((uint64_t)(u), _X)\n"
            "    #define _B_UNWRAP(e) _fv_unwrap((uint64_t)(e), _X)\n"
            "    #define _ENC(x) ((((uint64_t)(x)) * _A) + _B)\n"
            "    #define _DEC(x) (((uint64_t)(x) - _B) * _Ai)\n"
            "    #define _B_ENC(x) _fv_bpass((((uint64_t)(x)) * _A) + _B, _X)\n"
            "    #define _B_DEC(x) ((_fv_bpass((uint64_t)(x), _X) - _B) * _Ai)\n");
    }
#else
    (void)wrap_every;
    sb_append_cstr(out,
        "    #define _WRAP(u) ((uint64_t)(u))\n"
        "    #define _UNWRAP(e) ((uint64_t)(e))\n"
        "    #define _B_WRAP(u) ((uint64_t)(u))\n"
        "    #define _B_UNWRAP(e) ((uint64_t)(e))\n"
        "    #define _ENC(x) ((((uint64_t)(x)) * _A) + _B)\n"
        "    #define _DEC(x) (((uint64_t)(x) - _B) * _Ai)\n"
        "    #define _B_ENC(x) _ENC(x)\n"
        "    #define _B_DEC(x) _DEC(x)\n");
#endif
    sb_append_cstr(out,
        "    const uint64_t _enc0 = _WRAP(_B);\n"
        "    const uint64_t _enc1 = _WRAP(_A + _B);\n");

    /* _fv_dt_t already declared above when use_vm_fast == 1 */

    /* 2-slot _enc0 guard pad below _st enables provably safe branchless binary/unary ops */
    if (use_kp) {
        sb_append_cstr(out,
            "    uint64_t _st_raw[2 + FIR_STACK_CAP];\n"
            "    _st_raw[0] = _enc0; _st_raw[1] = _enc0;\n"
            "    uint64_t *const _st = _st_raw + 2;\n"
            "    uint64_t *_sp = _st;\n");
    } else {
        sb_append_cstr(out,
            "    uint64_t _st_raw[2 + 128];\n"
            "    _st_raw[0] = _enc0; _st_raw[1] = _enc0;\n"
            "    uint64_t *const _st = _st_raw + 2;\n"
            "    uint64_t *_sp = _st;\n");
    }
    if (has_loop) {
        sb_append_cstr(out,
            "    uint64_t _lrem[128];\n"
            "    uint64_t *_lp = _lrem;\n"
            "    uint64_t *const _lp_end = _lrem + 128;\n");
    }
    if (has_self_rec) {
        sb_append_cstr(out,
            "    #define _FIR_SELF_MAX 64u\n"
            "    #define _SB _fb\n"
            "    uint64_t *_fb = _st;\n");
        if (use_vm_fast) {
            sb_append_cstr(out, "    const _fv_dt_t *_fr_ip[_FIR_SELF_MAX];\n");
        } else {
            sb_append_cstr(out, "    size_t _fr_pc[_FIR_SELF_MAX];\n");
        }
        sb_append_cstr(out,
            "    uint64_t *_fr_fb[_FIR_SELF_MAX];\n"
            "    uint8_t _fr_hr[_FIR_SELF_MAX];\n"
            "    uint32_t _fr_depth = 0u;\n"
            "    uint32_t _rcnt = 1u;\n");
        if (has_loop) {
            sb_append_cstr(out, "    uint64_t *_fr_lp[_FIR_SELF_MAX];\n");
        }
        if (nlocals > 0) {
            sb_appendf(out,
                "    uint64_t _fr_loc[_FIR_SELF_MAX][%d];\n"
                "    uint32_t _fr_max = 0u;\n",
                nlocals);
        }
    } else {
        sb_append_cstr(out, "    #define _SB _st\n");
    }
    sb_append_cstr(out,
        "    size_t _pc = 0u;\n"
        "    int _ret_ok = 0;\n"
        "    uint64_t _ret = 0ULL;\n");

    if (nlocals > 0) {
        sb_appendf(out,
            "    uint64_t _loc[%d];\n"
            "    int _na_i = (args && nargs > 0) ? (nargs < %d ? nargs : %d) : 0;\n"
            "    for (int _i = 0; _i < _na_i; _i++) _loc[_i] = _B_ENC(args[_i]);\n"
            "    for (int _i = _na_i; _i < %d; _i++) _loc[_i] = _enc0;\n",
            nlocals, nlocals, nlocals, nlocals);
    } else {
        sb_append_cstr(out, "    (void)args; (void)nargs;\n");
    }

    sb_appendf(out, "    #define _ST_END (_st + %s)\n", use_kp ? "FIR_STACK_CAP" : "128");
#if FIR_VAR_VM_TOPOLOGY == 3
    sb_append_cstr(out,
        "    uint64_t _tos = _enc0;\n"
        "    int _ht = 0;\n"
        "    (void)_tos; (void)_ht;\n"
        "    #define _TOS_SPILL() do { if (_ht) { if (_sp >= _ST_END) _FV_ABORT(); *_sp++ = _tos; _ht = 0; } } while (0)\n"
        "    #define _TOS_CLEAR() do { _ht = 0; } while (0)\n"
        "    #define _VM_PUSH_RAW(v) do { uint64_t _pv_tmp = (uint64_t)(v); if (_ht) { if (_sp >= _ST_END) _FV_ABORT(); *_sp++ = _tos; } _tos = _pv_tmp; _ht = 1; } while (0)\n"
        "    #define _RAW_POP() (_ht ? (_ht = 0, _tos) : (_sp > _SB ? *--_sp : _enc0))\n"
        "    #define _DEC_POP() (_ht ? (_ht = 0, _DEC(_tos)) : (_sp > _SB ? _DEC(*--_sp) : 0ULL))\n"
        "    #define _VM_DROP() do { if (_ht) _ht = 0; else if (_sp > _SB) --_sp; } while (0)\n"
        "    #define _VM_DUP() do { if (_ht) { if (_sp >= _ST_END) _FV_ABORT(); *_sp++ = _tos; } else if (_sp > _SB) { _tos = _sp[-1]; _ht = 1; } else { _tos = _enc0; _ht = 1; } } while (0)\n"
        "    #define _VM_SWAP() do { if (_ht && _sp > _SB) { uint64_t _t = _tos; _tos = _sp[-1]; _sp[-1] = _t; } else { _TOS_SPILL(); if (_sp >= _SB + 2) { uint64_t _t = _sp[-1]; _sp[-1] = _sp[-2]; _sp[-2] = _t; } } } while (0)\n"
        "    #define _VM_OVER() do { _TOS_SPILL(); _VM_PUSH_RAW(_sp >= _SB + 2 ? _sp[-2] : _enc0); } while (0)\n"
        "    #define _VM_STMT_CAP() do { if (_ht) { _sp = _SB; } else if (_sp > _SB) { _tos = _sp[-1]; _ht = 1; _sp = _SB; } } while (0)\n"
        "    #define _VM_ROT() do { _TOS_SPILL(); if (_sp >= _SB + 3) { uint64_t _c = _sp[-1]; _sp[-1] = _sp[-3]; _sp[-3] = _sp[-2]; _sp[-2] = _c; } } while (0)\n"
        "    #define _BIN_PREP_RAW(ea_v, eb_v) uint64_t eb_v, ea_v; if (_FV_LIKELY(_ht != 0)) { eb_v = _tos; ea_v = _sp[-1]; if (_sp > _SB) --_sp; } else { eb_v = _sp[-1]; ea_v = _sp[-2]; _sp = (_sp >= _SB + 2) ? (_sp - 2) : _SB; _ht = 1; }\n"
        "    #define _BIN_SET_TOP(v) (_tos = (v))\n"
        "    #define _UNA_PREP_RAW(ea_v) uint64_t ea_v; if (_FV_LIKELY(_ht != 0)) { ea_v = _tos; } else { ea_v = _sp[-1]; if (_sp > _SB) --_sp; _ht = 1; }\n"
        "    #define _UNA_SET_TOP(v) (_tos = (v))\n");
#else
    sb_append_cstr(out,
        "    #define _TOS_SPILL() do {} while (0)\n"
        "    #define _TOS_CLEAR() do {} while (0)\n"
        "    #define _VM_PUSH_RAW(v) do { uint64_t _pv_tmp = (uint64_t)(v); if (_sp >= _ST_END) _FV_ABORT(); *_sp++ = _pv_tmp; } while (0)\n"
        "    #define _RAW_POP() (_sp > _SB ? *--_sp : _enc0)\n"
        "    #define _DEC_POP() (_sp > _SB ? _DEC(*--_sp) : 0ULL)\n"
        "    #define _VM_DROP() do { if (_sp > _SB) --_sp; } while (0)\n"
        "    #define _VM_DUP() do { _VM_PUSH_RAW(_sp > _SB ? _sp[-1] : _enc0); } while (0)\n"
        "    #define _VM_SWAP() do { if (_sp >= _SB + 2) { uint64_t _t = _sp[-1]; _sp[-1] = _sp[-2]; _sp[-2] = _t; } } while (0)\n"
        "    #define _VM_OVER() do { _VM_PUSH_RAW(_sp >= _SB + 2 ? _sp[-2] : _enc0); } while (0)\n"
        "    #define _VM_STMT_CAP() do { if (_sp > _SB + 1) { _SB[0] = _sp[-1]; _sp = _SB + 1; } } while (0)\n"
        "    #define _VM_ROT() do { if (_sp >= _SB + 3) { uint64_t _c = _sp[-1]; _sp[-1] = _sp[-3]; _sp[-3] = _sp[-2]; _sp[-2] = _c; } } while (0)\n"
        "    #define _BIN_PREP_RAW(ea_v, eb_v) uint64_t eb_v = _sp[-1], ea_v = _sp[-2]; _sp = (_sp > _SB + 1) ? (_sp - 1) : (_SB + 1)\n"
        "    #define _BIN_SET_TOP(v) (_sp[-1] = (v))\n"
        "    #define _UNA_PREP_RAW(ea_v) uint64_t ea_v = _sp[-1]; _sp = (_sp > _SB) ? _sp : (_SB + 1)\n"
        "    #define _UNA_SET_TOP(v) (_sp[-1] = (v))\n");
#endif
    sb_append_cstr(out,
        "    #define _BIN_PREP_DEC(a_v, b_v) _BIN_PREP_RAW(_bdr_ea, _bdr_eb); uint64_t a_v = _DEC(_bdr_ea), b_v = _DEC(_bdr_eb)\n"
        "    #define _BIN_PREP_BDEC(a_v, b_v) _BIN_PREP_RAW(_bdr_ea, _bdr_eb); uint64_t a_v = _B_DEC(_bdr_ea), b_v = _B_DEC(_bdr_eb)\n"
        "    #define _BIN_PREP_RD(ea_v, b_v) _BIN_PREP_RAW(ea_v, _bdr_eb); uint64_t b_v = _DEC(_bdr_eb)\n"
        "    #define _VM_PUSH(v) _VM_PUSH_RAW(_ENC(v))\n"
        "    #define _VM_RD8(d) do { if (_pc >= _blen) goto _L_sentinel; (d) = _FV_B(_pc); _pc++; } while (0)\n"
        "    #define _VM_RD16_LE(d) do { if (_pc + 2u > _blen) goto _L_sentinel; uint16_t _v16 = (uint16_t)_FV_B(_pc) | ((uint16_t)_FV_B(_pc + 1u) << 8); _pc += 2u; (d) = _v16; } while (0)\n");
    if (!use_kp) {
        sb_append_cstr(out,
            "    #define _VM_RD32_LE(d) do { if (_pc + 4u > _blen) goto _L_sentinel; uint32_t _v32 = (uint32_t)_FV_B(_pc) | ((uint32_t)_FV_B(_pc + 1u) << 8) | ((uint32_t)_FV_B(_pc + 2u) << 16) | ((uint32_t)_FV_B(_pc + 3u) << 24); _pc += 4u; (d) = _v32; } while (0)\n"
            "    #define _VM_RD64_LE(d) do { if (_pc + 8u > _blen) goto _L_sentinel; uint64_t _v64 = (uint64_t)_FV_B(_pc) | ((uint64_t)_FV_B(_pc + 1u) << 8) | ((uint64_t)_FV_B(_pc + 2u) << 16) | ((uint64_t)_FV_B(_pc + 3u) << 24) | ((uint64_t)_FV_B(_pc + 4u) << 32) | ((uint64_t)_FV_B(_pc + 5u) << 40) | ((uint64_t)_FV_B(_pc + 6u) << 48) | ((uint64_t)_FV_B(_pc + 7u) << 56); _pc += 8u; (d) = _v64; } while (0)\n");
    } else if (small_bc) {
        sb_append_cstr(out,
            "#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)\n"
            "    #define _VM_RD32_LE(d) do { if (_pc + 4u > _blen) goto _L_sentinel; uint32_t _rw, _km; memcpy(&_rw, _bc + _pc, 4u); memcpy(&_km, _kp + (_pc & 255u), 4u); _pc += 4u; (d) = _rw ^ _km; } while (0)\n"
            "    #define _VM_RD64_LE(d) do { if (_pc + 8u > _blen) goto _L_sentinel; uint64_t _rw, _km; memcpy(&_rw, _bc + _pc, 8u); memcpy(&_km, _kp + (_pc & 255u), 8u); _pc += 8u; (d) = _rw ^ _km; } while (0)\n"
            "#else\n"
            "    #define _VM_RD32_LE(d) do { if (_pc + 4u > _blen) goto _L_sentinel; uint32_t _v32 = (uint32_t)_FV_B(_pc) | ((uint32_t)_FV_B(_pc + 1u) << 8) | ((uint32_t)_FV_B(_pc + 2u) << 16) | ((uint32_t)_FV_B(_pc + 3u) << 24); _pc += 4u; (d) = _v32; } while (0)\n"
            "    #define _VM_RD64_LE(d) do { if (_pc + 8u > _blen) goto _L_sentinel; uint64_t _v64 = 0ULL; for (unsigned _j = 0u; _j < 8u; _j++) _v64 |= ((uint64_t)_FV_B(_pc + _j) << (_j * 8u)); _pc += 8u; (d) = _v64; } while (0)\n"
            "#endif\n");
    } else {
        sb_append_cstr(out,
            "#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)\n"
            "    #define _VM_RD32_LE(d) do { if (_pc + 4u > _blen) goto _L_sentinel; if ((_pc & 255u) <= 252u) { uint32_t _rw, _km; memcpy(&_rw, _bc + _pc, 4u); memcpy(&_km, _kp + (_pc & 255u), 4u); uint32_t _pg = (uint32_t)_FV_PG((uint64_t)(_pc >> 8)) * 0x01010101u; _pc += 4u; (d) = _rw ^ _km ^ _pg; } else { uint32_t _v32 = (uint32_t)_FV_B(_pc) | ((uint32_t)_FV_B(_pc + 1u) << 8) | ((uint32_t)_FV_B(_pc + 2u) << 16) | ((uint32_t)_FV_B(_pc + 3u) << 24); _pc += 4u; (d) = _v32; } } while (0)\n"
            "    #define _VM_RD64_LE(d) do { if (_pc + 8u > _blen) goto _L_sentinel; if ((_pc & 255u) <= 248u) { uint64_t _rw, _km; memcpy(&_rw, _bc + _pc, 8u); memcpy(&_km, _kp + (_pc & 255u), 8u); uint64_t _pg = (uint64_t)_FV_PG((uint64_t)(_pc >> 8)) * 0x0101010101010101ULL; _pc += 8u; (d) = _rw ^ _km ^ _pg; } else { uint64_t _v64 = 0ULL; for (unsigned _j = 0u; _j < 8u; _j++) _v64 |= ((uint64_t)_FV_B(_pc + _j) << (_j * 8u)); _pc += 8u; (d) = _v64; } } while (0)\n"
            "#else\n"
            "    #define _VM_RD32_LE(d) do { if (_pc + 4u > _blen) goto _L_sentinel; uint32_t _v32 = (uint32_t)_FV_B(_pc) | ((uint32_t)_FV_B(_pc + 1u) << 8) | ((uint32_t)_FV_B(_pc + 2u) << 16) | ((uint32_t)_FV_B(_pc + 3u) << 24); _pc += 4u; (d) = _v32; } while (0)\n"
            "    #define _VM_RD64_LE(d) do { if (_pc + 8u > _blen) goto _L_sentinel; uint64_t _v64 = 0ULL; for (unsigned _j = 0u; _j < 8u; _j++) _v64 |= ((uint64_t)_FV_B(_pc + _j) << (_j * 8u)); _pc += 8u; (d) = _v64; } while (0)\n"
            "#endif\n");
    }
#if FIR_VAR_BC_FRAMING == 1
    sb_appendf(out,
        "    #define _VM_RD16(d) do { size_t _fo = _pc; uint16_t _ft; _VM_RD16_LE(_ft); (d) = (uint16_t)(_ft ^ (uint16_t)(((uint64_t)_fo * 0x9E37ULL) ^ 0x%016llxULL)); } while (0)\n"
        "    #define _VM_RD32(d) do { size_t _fo = _pc; uint32_t _ft; _VM_RD32_LE(_ft); (d) = (uint32_t)(_ft ^ (uint32_t)(((uint64_t)_fo * 0x9E3779B9ULL) ^ 0x%016llxULL)); } while (0)\n"
        "    #define _VM_RD64(d) do { size_t _fo = _pc; uint64_t _ft; _VM_RD64_LE(_ft); (d) = (uint64_t)(_ft ^ (((uint64_t)_fo * 0x9E3779B97F4A7C15ULL) ^ 0x%016llxULL)); } while (0)\n",
        (unsigned long long)(FIR_VAR_BC_SALT),
        (unsigned long long)(FIR_VAR_BC_SALT),
        (unsigned long long)(FIR_VAR_BC_SALT));
#elif FIR_VAR_BC_FRAMING == 2
    {
        unsigned _r16 = (unsigned)(FIR_VAR_BC_ROT16) & 15u; if (_r16 == 0u) _r16 = 5u;
        unsigned _r32 = (unsigned)(FIR_VAR_BC_ROT32) & 31u; if (_r32 == 0u) _r32 = 11u;
        unsigned _r64 = (unsigned)(FIR_VAR_BC_ROT64) & 63u; if (_r64 == 0u) _r64 = 19u;
        sb_appendf(out,
            "    #define _VM_RD16(d) do { uint16_t _ft; _VM_RD16_LE(_ft); uint16_t _be = (uint16_t)((_ft >> 8) | (_ft << 8)); (d) = (uint16_t)((_be >> %uu) | (_be << %uu)); } while (0)\n"
            "    #define _VM_RD32(d) do { uint32_t _ft; _VM_RD32_LE(_ft); (d) = _fv_rotr32(_fv_bswap32(_ft), %uu); } while (0)\n"
            "    #define _VM_RD64(d) do { uint64_t _ft; _VM_RD64_LE(_ft); (d) = _fv_rotr(_fv_bswap64(_ft), %uu); } while (0)\n",
            _r16, 16u - _r16, _r32, _r64);
    }
#else
    sb_append_cstr(out,
        "    #define _VM_RD16(d) _VM_RD16_LE(d)\n"
        "    #define _VM_RD32(d) _VM_RD32_LE(d)\n"
        "    #define _VM_RD64(d) _VM_RD64_LE(d)\n");
#endif
    if (((unsigned)(FIR_SYNTH_OP_SWAP) & 1u) == 0u) {
        sb_append_cstr(out,
            "    #define _VM_DEC_U64_SW(ev_v, pm_v) (((((ev_v) ^ (pm_v)) * _ck.imA) + _ck.iaA) ^ (pm_v))\n");
    } else {
        sb_appendf(out,
            "    #define _VM_DEC_U64_SW(ev_v, pm_v) (((_fv_rotr((ev_v) ^ _ck.ikB ^ (pm_v), %uu) * _ck.imB) + _ck.iaB) ^ ((pm_v) >> 17))\n",
            fctx->imm_rB);
    }

    uint32_t _t1_sw_k = (uint32_t)(fir_poly_splitmix64(&fctx->rng) & 127ULL);
    uint32_t _t1_sw_m = (uint32_t)((fir_poly_splitmix64(&fctx->rng) & 126ULL) | 1ULL);
    if (_t1_sw_m == 1u) _t1_sw_m = 37u;
    (void)_t1_sw_k; (void)_t1_sw_m;

    /* Helper macro: compute T1 switch label for a physical slot */
    #define _T1_SW_FOR(sl) ((((uint32_t)(sl) ^ _t1_sw_k) * _t1_sw_m) & 127u)

    if (use_vm_fast) {
        /* Sealed Once-Init Pre-Decoded Direct-Threaded VM (v1.5.2 --vm-fast):
         * Decrypts bytecode ONCE on call #0 into sealed `_fc.dt[dt_cap]` (masked by `_pm_ptr`,
         * `_dt_imask`, affine E(v)=v*A+B, and coupled to g_fir_ok_seal). Calls #1..N execute directly! */
        sb_append_cstr(out,
            "    _fv_dt_t *const _dt = _fc.dt;\n"
            "    uintptr_t _pm_ptr = 0u;\n"
            "    uint64_t _dt_imask = 0ULL;\n"
            "    size_t _ni = 0u;\n"
            "    (void)_pm_ptr; (void)_dt_imask;\n");

#if FIR_VAR_VM_TOPOLOGY == 1
        sb_appendf(out,
            "    const uint32_t _sw_k = %uu, _sw_m = %uu;\n",
            (unsigned)_t1_sw_k, (unsigned)_t1_sw_m);
#elif FIR_VAR_VM_TOPOLOGY == 2
        {
            uint8_t _ph[8] = {0,1,2,3,4,5,6,7};
            uint8_t _pl[16] = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15};
            for (int _i = 7; _i > 0; _i--) {
                int _j = (int)(fir_poly_splitmix64(&fctx->rng) % (uint64_t)(_i + 1));
                uint8_t _t = _ph[_i]; _ph[_i] = _ph[_j]; _ph[_j] = _t;
            }
            for (int _i = 15; _i > 0; _i--) {
                int _j = (int)(fir_poly_splitmix64(&fctx->rng) % (uint64_t)(_i + 1));
                uint8_t _t = _pl[_i]; _pl[_i] = _pl[_j]; _pl[_j] = _t;
            }
            uint8_t _m1 = (uint8_t)(fir_poly_splitmix64(&fctx->rng) & 127ULL);
            uint8_t _m2 = (uint8_t)(fir_poly_splitmix64(&fctx->rng) & 127ULL);
            uint8_t _hi_t[8], _lo_t[16];
            int _slot_for_idx[128];
            for (int _i = 0; _i < 8; _i++) _hi_t[_i] = (uint8_t)(((_ph[_i] << 4) ^ _m1) & 127u);
            for (int _i = 0; _i < 16; _i++) _lo_t[_i] = (uint8_t)((_pl[_i] ^ _m2) & 127u);
            for (int _s = 0; _s < 128; _s++) {
                int _idx = (int)((_hi_t[(_s >> 4) & 7] ^ _lo_t[_s & 15]) & 127u);
                _slot_for_idx[_idx] = _s;
            }
            sb_appendf(out,
                "    static const uint8_t _jt_hi[8] = {%u,%u,%u,%u,%u,%u,%u,%u};\n"
                "    static const uint8_t _jt_lo[16] = {%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u};\n"
                "    (void)_jt_hi; (void)_jt_lo;\n",
                _hi_t[0], _hi_t[1], _hi_t[2], _hi_t[3], _hi_t[4], _hi_t[5], _hi_t[6], _hi_t[7],
                _lo_t[0], _lo_t[1], _lo_t[2], _lo_t[3], _lo_t[4], _lo_t[5], _lo_t[6], _lo_t[7],
                _lo_t[8], _lo_t[9], _lo_t[10], _lo_t[11], _lo_t[12], _lo_t[13], _lo_t[14], _lo_t[15]);
            sb_append_cstr(out,
                "#if defined(__GNUC__) || defined(__clang__)\n"
                "    __extension__ static const void *const _jt[128] = {\n");
            for (int _idx = 0; _idx < 128; _idx++) {
                int _s = _slot_for_idx[_idx];
                int _lop = (int)fctx->dec_op[_s];
                if ((_idx & 7) == 0) sb_append_cstr(out, "        ");
                if (_lop <= FPVM_V2_OP_COUNT) sb_appendf(out, "&&_L%d", _s);
                else sb_appendf(out, "&&_L_dc%d", _lop & 7);
                sb_append_cstr(out, (_idx == 127) ? "\n" : (((_idx & 7) == 7) ? ",\n" : ", "));
            }
            sb_append_cstr(out,
                "    };\n"
                "    const void *const *_jtp = _jt;\n"
                "    __asm__(\"\" : \"+r\"(_jtp));\n"
                "#endif\n");
        }
#else
        sb_append_cstr(out,
            "#if defined(__GNUC__) || defined(__clang__)\n"
            "    __extension__ static const void *const _jt[128] = {\n");
        for (int _s = 0; _s < FIR_POLY_VM_V2_SLOTS; _s++) {
            int _lop = (int)fctx->dec_op[_s];
            if ((_s & 7) == 0) sb_append_cstr(out, "        ");
            if (_lop <= FPVM_V2_OP_COUNT) sb_appendf(out, "&&_L%d", _s);
            else sb_appendf(out, "&&_L_dc%d", _lop & 7);
            sb_append_cstr(out, (_s == 127) ? "\n" : (((_s & 7) == 7) ? ",\n" : ", "));
        }
        sb_append_cstr(out,
            "    };\n"
            "    const void *const *_jtp = _jt;\n"
            "    __asm__(\"\" : \"+r\"(_jtp));\n"
            "#endif\n");
#endif

        /* Pass 1: Sealed once-init pre-decode into _fc.dt[] */
        sb_appendf(out,
            "    if (_FV_LIKELY(_fc_hit)) {\n"
            "        uint64_t _gs = g_fir_ok_seal;\n"
            "        _pm_ptr = (uintptr_t)(_fc.pm_ptr ^ _gs);\n"
            "        _dt_imask = _fc.imask ^ _gs;\n"
            "        _ni = _fc.ni;\n"
            "    } else {\n"
            "#if defined(__GNUC__) || defined(__clang__)\n"
            "        while (__atomic_exchange_n(&_fc_lock, 1, __ATOMIC_ACQUIRE)) {}\n"
            "        if (__atomic_load_n(&_fc_ready, __ATOMIC_ACQUIRE)) {\n"
            "            __atomic_store_n(&_fc_lock, 0, __ATOMIC_RELEASE);\n"
            "            uint64_t _gs = g_fir_ok_seal;\n"
            "            _pm_ptr = (uintptr_t)(_fc.pm_ptr ^ _gs);\n"
            "            _dt_imask = _fc.imask ^ _gs;\n"
            "            _ni = _fc.ni;\n"
            "        } else {\n"
            "#endif\n"
            "        uint16_t _pc2i[%zu];\n"
            "        uint32_t _jraw[%zu];\n"
            "        uint8_t _jkind[%zu];\n"
            "        _pm_ptr = (uintptr_t)((_ks0 ^ _ks1 ^ ((uint64_t)(uintptr_t)_dt * 0x9E3779B97F4A7C15ULL)) | 1ULL);\n"
            "        _dt_imask = (_ks0 + _ks1) ^ ((uint64_t)(uintptr_t)_dt * 0xBF58476D1CE4E5B9ULL) ^ _A;\n"
            "        for (size_t _pi = 0u; _pi <= _blen; _pi++) _pc2i[_pi] = 0xFFFFu;\n",
            bc_len + 1u, dt_cap, dt_cap);
        sb_appendf(out,
            "    while (_pc < _blen) {\n"
            "        if (_ni >= %zuu) _FV_ABORT();\n"
            "        _pc2i[_pc] = (uint16_t)_ni;\n"
            "        uint8_t _op = _fv_dec_op(_FV_B(_pc));\n"
            "        _pc++;\n"
            "        _dt[_ni].imm = 0ULL;\n"
            "        _dt[_ni].imm2 = 0ULL;\n"
            "        _dt[_ni].meta = 0u;\n"
            "        _jkind[_ni] = 0u;\n"
            "        _jraw[_ni] = 0u;\n",
            dt_cap - 1u);
#if FIR_VAR_VM_TOPOLOGY == 1
        sb_append_cstr(out,
            "        uint32_t _dsw = ((((uint32_t)(_op & 127u) ^ _sw_k) * _sw_m)) & 127u;\n"
            "        _dt[_ni].h = 0u;\n"
            "        _dt[_ni].aux = _dsw;\n"
            "        switch (_dsw) {\n");
#elif FIR_VAR_VM_TOPOLOGY == 2
        sb_append_cstr(out,
            "        uint32_t _dsl = (uint32_t)(_op & 127u);\n"
            "#if defined(__GNUC__) || defined(__clang__)\n"
            "        uint32_t _didx = (uint32_t)(_jt_hi[(_op >> 4) & 7u] ^ _jt_lo[_op & 15u]) & 127u;\n"
            "        _dt[_ni].h = (uintptr_t)_jtp[_didx] ^ _pm_ptr;\n"
            "#else\n"
            "        _dt[_ni].h = 0u;\n"
            "#endif\n"
            "        _dt[_ni].aux = _dsl;\n"
            "        switch (_dsl) {\n");
#else
        sb_append_cstr(out,
            "        uint32_t _dsl = (uint32_t)(_op & 127u);\n"
            "#if defined(__GNUC__) || defined(__clang__)\n"
            "        _dt[_ni].h = (uintptr_t)_jtp[_dsl] ^ _pm_ptr;\n"
            "#else\n"
            "        _dt[_ni].h = 0u;\n"
            "#endif\n"
            "        _dt[_ni].aux = _dsl;\n"
            "        switch (_dsl) {\n");
#endif
        /* Emit Pass 1 operand decoders for all operand-bearing opcodes */
        for (int slot = 0; slot < FIR_POLY_VM_V2_SLOTS; slot++) {
            int op = (int)fctx->dec_op[slot];
            unsigned lbl_val;
#if FIR_VAR_VM_TOPOLOGY == 1
            lbl_val = (unsigned)_T1_SW_FOR(slot);
#else
            lbl_val = (unsigned)slot;
#endif
            switch (op) {
                case FPVM_PUSH_U64:
                    sb_appendf(out,
                        "            case %uu: { size_t _off = _pc; uint64_t _v; _VM_RD64(_v); uint64_t _pm = _FV_PM(_off); "
                        "_dt[_ni].imm = _B_UNWRAP(((((_v ^ _pm) * _ck.imA) + _ck.iaA) ^ _pm)); } break;\n",
                        lbl_val);
                    break;
                case FPVM_PUSH_U64_B:
                    sb_appendf(out,
                        "            case %uu: { size_t _off = _pc; uint64_t _v; _VM_RD64(_v); uint64_t _pm = _FV_PM(_off); "
                        "_dt[_ni].imm = _B_UNWRAP(((_fv_rotr(_v ^ _ck.ikB ^ _pm, %uu) * _ck.imB) + _ck.iaB) ^ (_pm >> 17)); } break;\n",
                        lbl_val, fctx->imm_rB);
                    break;
                case FPVM_PUSH_U8:
                    sb_appendf(out,
                        "            case %uu: { uint8_t _b; _VM_RD8(_b); _dt[_ni].imm = _B_ENC((uint64_t)_b); } break;\n",
                        lbl_val);
                    break;
                case FPVM_LOAD_LOC:
                case FPVM_STORE_LOC:
                case FPVM_LOC_INC:
                    if (nlocals > 0) {
                        sb_appendf(out,
                            "            case %uu: { uint8_t _ri; _VM_RD8(_ri); uint8_t _li = (uint8_t)(_ri ^ _ck.lmA); "
                            "if ((int)_li >= %d) _FV_ABORT(); _dt[_ni].meta = (uint32_t)_li; } break;\n",
                            lbl_val, nlocals);
                    } else {
                        sb_appendf(out,
                            "            case %uu: { uint8_t _ri; _VM_RD8(_ri); (void)(_ri ^ _ck.lmA); } break;\n",
                            lbl_val);
                    }
                    break;
                case FPVM_LOAD_LOC_B:
                case FPVM_STORE_LOC_B:
                    if (nlocals > 0) {
                        sb_appendf(out,
                            "            case %uu: { uint8_t _ri; _VM_RD8(_ri); uint8_t _li = (uint8_t)(_ri ^ _ck.lmB); "
                            "if ((int)_li >= %d) _FV_ABORT(); _dt[_ni].meta = (uint32_t)_li; } break;\n",
                            lbl_val, nlocals);
                    } else {
                        sb_appendf(out,
                            "            case %uu: { uint8_t _ri; _VM_RD8(_ri); (void)(_ri ^ _ck.lmB); } break;\n",
                            lbl_val);
                    }
                    break;
                case FPVM_JMP:
                case FPVM_JZ:
                case FPVM_JNZ:
                case FPVM_LOOP_BEGIN:
                case FPVM_LOOP_NEXT:
                case FPVM_LOOP_BREAK:
                    sb_appendf(out,
                        "            case %uu: { uint32_t _tg; _VM_RD32(_tg); _jkind[_ni] = 1u; _jraw[_ni] = _tg; } break;\n",
                        lbl_val);
                    break;
                case FPVM_CALL_USER:
                    sb_appendf(out,
                        "            case %uu: { uint16_t _fi; uint8_t _na, _hr; _VM_RD16(_fi); _VM_RD8(_na); _VM_RD8(_hr); "
                        "if (_na > 16u) _FV_ABORT(); _dt[_ni].meta = ((uint32_t)_fi << 16) | ((uint32_t)_na << 8) | (uint32_t)_hr; } break;\n",
                        lbl_val);
                    break;
                case FPVM_STR:
                    sb_appendf(out,
                        "            case %uu: { uint32_t _si; _VM_RD32(_si); _dt[_ni].meta = _si; } break;\n",
                        lbl_val);
                    break;
                case FPVM_HOSTCALL:
                    sb_appendf(out,
                        "            case %uu: { uint16_t _hid; uint8_t _na; _VM_RD16(_hid); _VM_RD8(_na); "
                        "if (_na > 5u) _FV_ABORT(); _dt[_ni].meta = ((uint32_t)_hid << 8) | (uint32_t)_na; } break;\n",
                        lbl_val);
                    break;
                case FPVM_BIJ_EQ:
                case FPVM_BIJ_NE:
                    sb_appendf(out,
                        "            case %uu: { if (_pc + 24u > _blen) goto _L_sentinel; _dt[_ni].meta = (uint32_t)_pc; _pc += 24u; } break;\n",
                        lbl_val);
                    break;
                case FPVM_LOC_ADD_IMM:
                case FPVM_LOC_SUB_IMM: {
                    const char *rd_hdr = (((unsigned)(FIR_SYNTH_OP_SWAP) & 1u) == 0u)
                        ? "uint8_t _ri; _VM_RD8(_ri); size_t _off = _pc; uint64_t _ev; _VM_RD64(_ev);"
                        : "size_t _off = _pc; uint64_t _ev; _VM_RD64(_ev); uint8_t _ri; _VM_RD8(_ri);";
                    if (nlocals > 0) {
                        sb_appendf(out,
                            "            case %uu: { %s uint64_t _pm = _FV_PM(_off); "
                            "uint8_t _li = (uint8_t)(_ri ^ _ck.lmA); if ((int)_li >= %d) _FV_ABORT(); "
                            "_dt[_ni].meta = (uint32_t)_li; "
                            "_dt[_ni].imm = ((((_ev ^ _pm) * _ck.imA) + _ck.iaA) ^ _pm); } break;\n",
                            lbl_val, rd_hdr, nlocals);
                    } else {
                        sb_appendf(out,
                            "            case %uu: { %s (void)_off; (void)_ev; (void)(_ri ^ _ck.lmA); } break;\n",
                            lbl_val, rd_hdr);
                    }
                    break;
                }
                case FPVM_LOC_LE_IMM_JZ: {
                    const char *rd_hdr = (((unsigned)(FIR_SYNTH_OP_SWAP) & 2u) == 0u)
                        ? "uint8_t _ri; _VM_RD8(_ri); size_t _coff = _pc; uint64_t _ec; _VM_RD64(_ec); size_t _poff = _pc; uint32_t _tg; _VM_RD32(_tg);"
                        : "size_t _poff = _pc; uint32_t _tg; _VM_RD32(_tg); size_t _coff = _pc; uint64_t _ec; _VM_RD64(_ec); uint8_t _ri; _VM_RD8(_ri);";
                    if (nlocals > 0) {
                        sb_appendf(out,
                            "            case %uu: { %s uint64_t _pm = _FV_PM(_coff); "
                            "uint64_t _c = ((((_ec ^ _pm) * _ck.imA) + _ck.iaA) ^ _pm); "
                            "uint8_t _li = (uint8_t)(_ri ^ _ck.lmA); if ((int)_li >= %d) _FV_ABORT(); "
                            "_dt[_ni].meta = (uint32_t)_li; _dt[_ni].imm = _c ^ _dt_imask; "
                            "_jkind[_ni] = 2u; _jraw[_ni] = _tg ^ (uint32_t)_FV_PM(_poff); } break;\n",
                            lbl_val, rd_hdr, nlocals);
                    } else {
                        sb_appendf(out,
                            "            case %uu: { %s (void)_coff; (void)_ec; (void)_poff; (void)_tg; (void)(_ri ^ _ck.lmA); } break;\n",
                            lbl_val, rd_hdr);
                    }
                    break;
                }
                case FPVM_LOC_LT_LOC_JZ: {
                    const char *rd_hdr = (((unsigned)(FIR_SYNTH_OP_SWAP) & 4u) == 0u)
                        ? "uint8_t _ra, _rb; _VM_RD8(_ra); _VM_RD8(_rb); size_t _poff = _pc; uint32_t _tg; _VM_RD32(_tg);"
                        : "size_t _poff = _pc; uint32_t _tg; _VM_RD32(_tg); uint8_t _rb, _ra; _VM_RD8(_rb); _VM_RD8(_ra);";
                    if (nlocals > 0) {
                        sb_appendf(out,
                            "            case %uu: { %s uint8_t _la = (uint8_t)(_ra ^ _ck.lmA), _lb = (uint8_t)(_rb ^ _ck.lmB); "
                            "if ((int)_la >= %d || (int)_lb >= %d) _FV_ABORT(); "
                            "_dt[_ni].meta = ((uint32_t)_lb << 8) | (uint32_t)_la; "
                            "_jkind[_ni] = 2u; _jraw[_ni] = _tg ^ (uint32_t)_FV_PM(_poff); } break;\n",
                            lbl_val, rd_hdr, nlocals, nlocals);
                    } else {
                        sb_appendf(out,
                            "            case %uu: { %s (void)(_ra ^ _ck.lmA); (void)(_rb ^ _ck.lmB); "
                            "_jkind[_ni] = 2u; _jraw[_ni] = _tg ^ (uint32_t)_FV_PM(_poff); } break;\n",
                            lbl_val, rd_hdr);
                    }
                    break;
                }
                case FPVM_MUL_IMM:
                    sb_appendf(out,
                        "            case %uu: { size_t _off = _pc; uint64_t _ev; _VM_RD64(_ev); uint64_t _pm = _FV_PM(_off); "
                        "_dt[_ni].imm = _VM_DEC_U64_SW(_ev, _pm) ^ _dt_imask; } break;\n",
                        lbl_val);
                    break;
                case FPVM_MOD_IMM:
                    sb_appendf(out,
                        "            case %uu: { size_t _off = _pc; uint64_t _ev; _VM_RD64(_ev); uint64_t _pm = _FV_PM(_off); "
                        "uint64_t _mc = _VM_DEC_U64_SW(_ev, _pm); _dt[_ni].imm = _mc ^ _dt_imask; "
                        "if (_mc == 0ULL) { _dt[_ni].meta = 0xFEu; _dt[_ni].imm2 = _dt_imask; } "
                        "else if ((_mc & (_mc - 1ULL)) == 0ULL) { _dt[_ni].meta = 0xFFu; _dt[_ni].imm2 = (_mc - 1ULL) ^ _dt_imask; } "
                        "else { unsigned _l = 0u; uint64_t _tmp = _mc; while (_tmp > 1ULL) { _tmp >>= 1; _l++; } "
                        "uint64_t _diff = (_l == 63u) ? (0ULL - _mc) : (((uint64_t)1ULL << (_l + 1u)) - _mc); "
                        "uint64_t _rem = _diff, _q = 0ULL; "
                        "for (unsigned _bi = 0u; _bi < 64u; _bi++) { int _cy = (_rem >> 63) != 0ULL; _rem <<= 1; _q <<= 1; if (_cy || _rem >= _mc) { _rem -= _mc; _q |= 1ULL; } } "
                        "_dt[_ni].meta = _l; _dt[_ni].imm2 = (_q + 1ULL) ^ _dt_imask; } } break;\n",
                        lbl_val);
                    break;
                case FPVM_ADD_IMM_S:
                    sb_appendf(out,
                        "            case %uu: { size_t _off = _pc; uint64_t _ev; _VM_RD64(_ev); uint64_t _pm = _FV_PM(_off); "
                        "_dt[_ni].imm = _VM_DEC_U64_SW(_ev, _pm); } break;\n",
                        lbl_val);
                    break;
                default:
                    break;
            }
        }
        sb_append_cstr(out,
            "            default: break;\n"
            "        }\n"
            "        _ni++;\n"
            "    }\n"
            "    if (_pc != _blen) _FV_ABORT();\n"
            "    _pc2i[_blen] = (uint16_t)_ni;\n"
            "    {\n"
            "        uint8_t _sop = _fv_dec_op(_FV_B(_blen));\n");
#if FIR_VAR_VM_TOPOLOGY == 1
        sb_append_cstr(out,
            "        _dt[_ni].h = 0u;\n"
            "        _dt[_ni].aux = ((((uint32_t)(_sop & 127u) ^ _sw_k) * _sw_m)) & 127u;\n");
#elif FIR_VAR_VM_TOPOLOGY == 2
        sb_append_cstr(out,
            "#if defined(__GNUC__) || defined(__clang__)\n"
            "        _dt[_ni].h = (uintptr_t)_jtp[(uint32_t)(_jt_hi[(_sop >> 4) & 7u] ^ _jt_lo[_sop & 15u]) & 127u] ^ _pm_ptr;\n"
            "#else\n"
            "        _dt[_ni].h = 0u;\n"
            "#endif\n"
            "        _dt[_ni].aux = (uint32_t)(_sop & 127u);\n");
#else
        sb_append_cstr(out,
            "#if defined(__GNUC__) || defined(__clang__)\n"
            "        _dt[_ni].h = (uintptr_t)_jtp[_sop & 127u] ^ _pm_ptr;\n"
            "#else\n"
            "        _dt[_ni].h = 0u;\n"
            "#endif\n"
            "        _dt[_ni].aux = (uint32_t)(_sop & 127u);\n");
#endif
        sb_append_cstr(out,
            "        _dt[_ni].imm = 0ULL;\n"
            "        _dt[_ni].imm2 = 0ULL;\n"
            "        _dt[_ni].meta = 0u;\n"
            "    }\n"
            "    for (size_t _ji = 0u; _ji < _ni; _ji++) {\n"
            "        uint8_t _jk = _jkind[_ji];\n"
            "        if (_jk != 0u) {\n"
            "            uint32_t _rp = _jraw[_ji];\n"
            "            if ((size_t)_rp > _blen) _FV_ABORT();\n"
            "            uint16_t _ti = _pc2i[_rp];\n"
            "            if (_ti == 0xFFFFu) _FV_ABORT();\n"
            "            if (_jk == 1u) _dt[_ji].meta = (uint32_t)_ti;\n"
            "            else _dt[_ji].meta |= ((uint32_t)_ti << 16);\n"
            "        }\n"
            "    }\n"
            "        {\n"
            "            uint64_t _gs = g_fir_ok_seal;\n"
            "            _fc.ks0 = _ks0 ^ _gs; _fc.ks1 = _ks1 ^ _gs;\n"
            "            _fc.A = _A ^ _gs; _fc.Ai = _Ai ^ _gs; _fc.B = _B ^ _gs;\n"
#if FIR_SYNTH_WRAP_N > 0
            "            _fc.X = _X ^ _gs;\n"
#else
            "            _fc.X = 0ULL;\n"
#endif
            "            _fc.ck.p1 = _ck.p1 ^ _gs; _fc.ck.p2 = _ck.p2 ^ _gs; _fc.ck.p3 = _ck.p3 ^ _gs;\n"
            "            _fc.ck.imA = _ck.imA ^ _gs; _fc.ck.iaA = _ck.iaA ^ _gs;\n"
            "            _fc.ck.imB = _ck.imB ^ _gs; _fc.ck.iaB = _ck.iaB ^ _gs;\n"
            "            _fc.ck.ikB = _ck.ikB ^ _gs; _fc.ck.mc = _ck.mc ^ _gs;\n"
            "            _fc.ck.lmA = (uint8_t)(_ck.lmA ^ (uint8_t)_gs);\n"
            "            _fc.ck.lmB = (uint8_t)(_ck.lmB ^ (uint8_t)_gs);\n"
            "            _fc.pm_ptr = (uint64_t)_pm_ptr ^ _gs;\n"
            "            _fc.imask = _dt_imask ^ _gs;\n"
            "            _fc.ni = _ni;\n");
        if (use_mask) sb_append_cstr(out, "            _fc.wm = _wm ^ _gs;\n");
        else sb_append_cstr(out, "            _fc.wm = 0ULL;\n");
        sb_append_cstr(out,
            "        }\n"
            "#if defined(__GNUC__) || defined(__clang__)\n"
            "        __atomic_store_n(&_fc_ready, 1, __ATOMIC_RELEASE);\n"
            "        __atomic_store_n(&_fc_lock, 0, __ATOMIC_RELEASE);\n"
            "        }\n"
            "#else\n"
            "        _fc_ready = 1;\n"
            "#endif\n"
            "    }\n"
            "    const _fv_dt_t *_ip = _dt;\n"
            "    const _fv_dt_t *_cur = _dt;\n");
#if FIR_VAR_VM_TOPOLOGY == 1
        sb_append_cstr(out,
            "    #define _VM_OP_LBL(n) case n##u:\n"
            "    #define _VM_NEXT() break\n"
            "    for (;;) {\n"
            "        _cur = _ip++;\n"
            "        switch (_cur->aux) {\n");
#else
        sb_append_cstr(out,
            "#if defined(__GNUC__) || defined(__clang__)\n"
            "    #define _VM_OP_LBL(n) _L##n:\n"
            "    #define _VM_NEXT() do { _cur = _ip++; goto *(void *)(_cur->h ^ _pm_ptr); } while (0)\n"
            "    _VM_NEXT();\n"
            "#else\n"
            "    #define _VM_OP_LBL(n) case n##u:\n"
            "    #define _VM_NEXT() break\n"
            "    for (;;) {\n"
            "        _cur = _ip++;\n"
            "        switch (_cur->aux) {\n"
            "#endif\n");
#endif
    } else {
        /* Standard byte-stream dispatch (128 randomized slots across T0..T3) */
#if FIR_VAR_VM_TOPOLOGY == 1
        sb_appendf(out,
            "    const uint32_t _sw_k = %uu, _sw_m = %uu;\n"
            "    #define _VM_OP_LBL(n) case n##u:\n"
            "    #define _VM_NEXT() break\n"
            "    for (;;) {\n"
            "        uint8_t _op = _fv_dec_op(_FV_B(_pc));\n"
            "        _pc++;\n"
            "        switch (((((uint32_t)(_op & 127u) ^ _sw_k) * _sw_m)) & 127u) {\n",
            (unsigned)_t1_sw_k, (unsigned)_t1_sw_m);
#elif FIR_VAR_VM_TOPOLOGY == 2
        {
            uint8_t _ph[8] = {0,1,2,3,4,5,6,7};
            uint8_t _pl[16] = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15};
            for (int _i = 7; _i > 0; _i--) {
                int _j = (int)(fir_poly_splitmix64(&fctx->rng) % (uint64_t)(_i + 1));
                uint8_t _t = _ph[_i]; _ph[_i] = _ph[_j]; _ph[_j] = _t;
            }
            for (int _i = 15; _i > 0; _i--) {
                int _j = (int)(fir_poly_splitmix64(&fctx->rng) % (uint64_t)(_i + 1));
                uint8_t _t = _pl[_i]; _pl[_i] = _pl[_j]; _pl[_j] = _t;
            }
            uint8_t _m1 = (uint8_t)(fir_poly_splitmix64(&fctx->rng) & 127ULL);
            uint8_t _m2 = (uint8_t)(fir_poly_splitmix64(&fctx->rng) & 127ULL);
            uint8_t _hi_t[8], _lo_t[16];
            int _slot_for_idx[128];
            for (int _i = 0; _i < 8; _i++) _hi_t[_i] = (uint8_t)(((_ph[_i] << 4) ^ _m1) & 127u);
            for (int _i = 0; _i < 16; _i++) _lo_t[_i] = (uint8_t)((_pl[_i] ^ _m2) & 127u);
            for (int _s = 0; _s < 128; _s++) {
                int _idx = (int)((_hi_t[(_s >> 4) & 7] ^ _lo_t[_s & 15]) & 127u);
                _slot_for_idx[_idx] = _s;
            }
            sb_appendf(out,
                "    static const uint8_t _jt_hi[8] = {%u,%u,%u,%u,%u,%u,%u,%u};\n"
                "    static const uint8_t _jt_lo[16] = {%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u};\n",
                _hi_t[0], _hi_t[1], _hi_t[2], _hi_t[3], _hi_t[4], _hi_t[5], _hi_t[6], _hi_t[7],
                _lo_t[0], _lo_t[1], _lo_t[2], _lo_t[3], _lo_t[4], _lo_t[5], _lo_t[6], _lo_t[7],
                _lo_t[8], _lo_t[9], _lo_t[10], _lo_t[11], _lo_t[12], _lo_t[13], _lo_t[14], _lo_t[15]);
            sb_append_cstr(out,
                "#if defined(__GNUC__) || defined(__clang__)\n"
                "    __extension__ static const void *const _jt[128] = {\n");
            for (int _idx = 0; _idx < 128; _idx++) {
                int _s = _slot_for_idx[_idx];
                int _lop = (int)fctx->dec_op[_s];
                if ((_idx & 7) == 0) sb_append_cstr(out, "        ");
                if (_lop <= FPVM_V2_OP_COUNT) sb_appendf(out, "&&_L%d", _s);
                else sb_appendf(out, "&&_L_dc%d", _lop & 7);
                sb_append_cstr(out, (_idx == 127) ? "\n" : (((_idx & 7) == 7) ? ",\n" : ", "));
            }
            sb_append_cstr(out,
                "    };\n"
                "    const void *const *_jtp = _jt;\n"
                "    __asm__(\"\" : \"+r\"(_jtp));\n"
                "    #define _VM_OP_LBL(n) _L##n:\n"
                "    #define _VM_NEXT() do { uint8_t _op = _fv_dec_op(_FV_B(_pc)); _pc++; uint32_t _idx = (uint32_t)(_jt_hi[(_op >> 4) & 7u] ^ _jt_lo[_op & 15u]); goto *_jtp[_idx & 127u]; } while (0)\n"
                "    _VM_NEXT();\n"
                "#else\n"
                "    #define _VM_OP_LBL(n) case n##u:\n"
                "    #define _VM_NEXT() break\n"
                "    for (;;) {\n"
                "        uint8_t _op = _fv_dec_op(_FV_B(_pc));\n"
                "        _pc++;\n"
                "        switch (_op & 127u) {\n"
                "#endif\n");
        }
#else
        sb_append_cstr(out,
            "#if defined(__GNUC__) || defined(__clang__)\n"
            "    __extension__ static const void *const _jt[128] = {\n");
        for (int s = 0; s < FIR_POLY_VM_V2_SLOTS; s++) {
            int _lop = (int)fctx->dec_op[s];
            if ((s & 7) == 0) sb_append_cstr(out, "        ");
            if (_lop <= FPVM_V2_OP_COUNT) sb_appendf(out, "&&_L%d", s);
            else sb_appendf(out, "&&_L_dc%d", _lop & 7);
            sb_append_cstr(out, (s == 127) ? "\n" : (((s & 7) == 7) ? ",\n" : ", "));
        }
        sb_append_cstr(out,
            "    };\n"
            "    const void *const *_jtp = _jt;\n"
            "    __asm__(\"\" : \"+r\"(_jtp));\n"
            "    #define _VM_OP_LBL(n) _L##n:\n"
            "    #define _VM_NEXT() do { uint8_t _op = _fv_dec_op(_FV_B(_pc)); _pc++; goto *_jtp[_op & 127u]; } while (0)\n"
            "    _VM_NEXT();\n"
            "#else\n"
            "    #define _VM_OP_LBL(n) case n##u:\n"
            "    #define _VM_NEXT() break\n"
            "    for (;;) {\n"
            "        uint8_t _op = _fv_dec_op(_FV_B(_pc));\n"
            "        _pc++;\n"
            "        switch (_op & 127u) {\n"
            "#endif\n");
#endif
    }

    /* Emit handlers for all active opcodes (0..FPVM_V2_OP_COUNT) */
    for (int slot = 0; slot < FIR_POLY_VM_V2_SLOTS; slot++) {
        int op = (int)fctx->dec_op[slot];
        if (op > FPVM_V2_OP_COUNT) continue;
#if FIR_VAR_VM_TOPOLOGY == 1
        sb_appendf(out, "        _VM_OP_LBL(%u) ", (unsigned)_T1_SW_FOR(slot));
#else
        sb_appendf(out, "        _VM_OP_LBL(%d) ", slot);
#endif
        switch (op) {
            case FPVM_NOP:
                sb_append_cstr(out, "{ _B ^= _sd_mix; } _VM_NEXT();\n");
                break;
            case FPVM_PUSH_U64:
                if (use_vm_fast) {
                    sb_append_cstr(out, "{ _VM_PUSH_RAW(_cur->imm); } _VM_NEXT();\n");
                } else {
                    sb_append_cstr(out, "{ size_t _off = _pc; uint64_t _v; _VM_RD64(_v); uint64_t _pm = _FV_PM(_off); _VM_PUSH_RAW(_B_UNWRAP(((((_v ^ _pm) * _ck.imA) + _ck.iaA) ^ _pm))); } _VM_NEXT();\n");
                }
                break;
            case FPVM_PUSH_U64_B:
                if (use_vm_fast) {
                    sb_append_cstr(out, "{ _VM_PUSH_RAW(_cur->imm); } _VM_NEXT();\n");
                } else {
                    sb_appendf(out, "{ size_t _off = _pc; uint64_t _v; _VM_RD64(_v); uint64_t _pm = _FV_PM(_off); _VM_PUSH_RAW(_B_UNWRAP(((_fv_rotr(_v ^ _ck.ikB ^ _pm, %uu) * _ck.imB) + _ck.iaB) ^ (_pm >> 17))); } _VM_NEXT();\n",
                               fctx->imm_rB);
                }
                break;
            case FPVM_PUSH_U8:
                if (use_vm_fast) {
                    sb_append_cstr(out, "{ _VM_PUSH_RAW(_cur->imm); } _VM_NEXT();\n");
                } else {
                    sb_append_cstr(out, "{ uint8_t _b; _VM_RD8(_b); _VM_PUSH_RAW(_B_ENC((uint64_t)_b)); } _VM_NEXT();\n");
                }
                break;
            case FPVM_PUSH_0:
                sb_append_cstr(out, "{ _VM_PUSH_RAW(_enc0); } _VM_NEXT();\n");
                break;
            case FPVM_PUSH_1:
                sb_append_cstr(out, "{ _VM_PUSH_RAW(_enc1); } _VM_NEXT();\n");
                break;
            case FPVM_LOAD_LOC:
                if (use_vm_fast) {
                    if (nlocals > 0) sb_append_cstr(out, "{ _VM_PUSH_RAW(_loc[_cur->meta]); } _VM_NEXT();\n");
                    else sb_append_cstr(out, "{ _VM_PUSH_RAW(_enc0); } _VM_NEXT();\n");
                } else if (nlocals > 0) {
                    sb_appendf(out, "{ uint8_t _ri; _VM_RD8(_ri); uint8_t _li = (uint8_t)(_ri ^ _ck.lmA); _VM_PUSH_RAW((int)_li < %d ? _loc[_li] : _enc0); } _VM_NEXT();\n", nlocals);
                } else {
                    sb_append_cstr(out, "{ uint8_t _ri; _VM_RD8(_ri); (void)(_ri ^ _ck.lmA); _VM_PUSH_RAW(_enc0); } _VM_NEXT();\n");
                }
                break;
            case FPVM_LOAD_LOC_B:
                if (use_vm_fast) {
                    if (nlocals > 0) sb_append_cstr(out, "{ _VM_PUSH_RAW(_loc[_cur->meta]); } _VM_NEXT();\n");
                    else sb_append_cstr(out, "{ _VM_PUSH_RAW(_enc0); } _VM_NEXT();\n");
                } else if (nlocals > 0) {
                    sb_appendf(out, "{ uint8_t _ri; _VM_RD8(_ri); uint8_t _li = (uint8_t)(_ri ^ _ck.lmB); _VM_PUSH_RAW((int)_li < %d ? _loc[_li] : _enc0); } _VM_NEXT();\n", nlocals);
                } else {
                    sb_append_cstr(out, "{ uint8_t _ri; _VM_RD8(_ri); (void)(_ri ^ _ck.lmB); _VM_PUSH_RAW(_enc0); } _VM_NEXT();\n");
                }
                break;
            case FPVM_STORE_LOC:
                if (use_vm_fast) {
                    if (nlocals > 0) sb_append_cstr(out, "{ _loc[_cur->meta] = _RAW_POP(); } _VM_NEXT();\n");
                    else sb_append_cstr(out, "{ _VM_DROP(); } _VM_NEXT();\n");
                } else if (nlocals > 0) {
                    sb_appendf(out, "{ uint8_t _ri; _VM_RD8(_ri); uint8_t _li = (uint8_t)(_ri ^ _ck.lmA); uint64_t _sv = _RAW_POP(); if ((int)_li < %d) _loc[_li] = _sv; } _VM_NEXT();\n", nlocals);
                } else {
                    sb_append_cstr(out, "{ uint8_t _ri; _VM_RD8(_ri); (void)(_ri ^ _ck.lmA); _VM_DROP(); } _VM_NEXT();\n");
                }
                break;
            case FPVM_STORE_LOC_B:
                if (use_vm_fast) {
                    if (nlocals > 0) sb_append_cstr(out, "{ _loc[_cur->meta] = _RAW_POP(); } _VM_NEXT();\n");
                    else sb_append_cstr(out, "{ _VM_DROP(); } _VM_NEXT();\n");
                } else if (nlocals > 0) {
                    sb_appendf(out, "{ uint8_t _ri; _VM_RD8(_ri); uint8_t _li = (uint8_t)(_ri ^ _ck.lmB); uint64_t _sv = _RAW_POP(); if ((int)_li < %d) _loc[_li] = _sv; } _VM_NEXT();\n", nlocals);
                } else {
                    sb_append_cstr(out, "{ uint8_t _ri; _VM_RD8(_ri); (void)(_ri ^ _ck.lmB); _VM_DROP(); } _VM_NEXT();\n");
                }
                break;
            case FPVM_POP:
                sb_append_cstr(out, "{ _VM_DROP(); } _VM_NEXT();\n");
                break;
            case FPVM_DUP:
                sb_append_cstr(out, "{ _VM_DUP(); } _VM_NEXT();\n");
                break;
            case FPVM_SWAP:
                sb_append_cstr(out, "{ _VM_SWAP(); } _VM_NEXT();\n");
                break;
            case FPVM_OVER:
                sb_append_cstr(out, "{ _VM_OVER(); } _VM_NEXT();\n");
                break;
            case FPVM_STMT_CAP:
                sb_append_cstr(out, "{ _VM_STMT_CAP(); } _VM_NEXT();\n");
                break;
            case FPVM_ADD:
                if (!use_mask) {
                    sb_append_cstr(out, "{ _BIN_PREP_RAW(_ea, _eb); _BIN_SET_TOP(_WRAP(_UNWRAP(_ea) + _UNWRAP(_eb) - _B)); } _VM_NEXT();\n");
                } else {
                    sb_append_cstr(out, "{ _BIN_PREP_DEC(_a, _b); _BIN_SET_TOP(_ENC((_a + _b) & _wm)); } _VM_NEXT();\n");
                }
                break;
            case FPVM_ADD_B:
                if (!use_mask) {
#if FIR_FORGE_MBA_FAMILY == 1 || FIR_FORGE_MBA_FAMILY == 3
                    sb_append_cstr(out, "{ _BIN_PREP_RAW(_ea, _eb); _BIN_SET_TOP(_WRAP(_UNWRAP(_eb) + (_UNWRAP(_ea) - _B))); } _VM_NEXT();\n");
#else
                    sb_append_cstr(out, "{ _BIN_PREP_RAW(_ea, _eb); _BIN_SET_TOP(_WRAP((_UNWRAP(_ea) - _B) + _UNWRAP(_eb))); } _VM_NEXT();\n");
#endif
                } else {
#if FIR_FORGE_MBA_FAMILY == 1
                    sb_append_cstr(out, "{ _BIN_PREP_DEC(_a, _b); uint64_t _t1 = (_a ^ _b); _FV_BARRIER(_t1); _BIN_SET_TOP(_ENC((_t1 + ((_a & _b) << 1)) & _wm)); } _VM_NEXT();\n");
#elif FIR_FORGE_MBA_FAMILY == 2
                    sb_append_cstr(out, "{ _BIN_PREP_DEC(_a, _b); uint64_t _t1 = (_a | _b); _FV_BARRIER(_t1); _BIN_SET_TOP(_ENC((_t1 + (_a & _b)) & _wm)); } _VM_NEXT();\n");
#elif FIR_FORGE_MBA_FAMILY == 3
                    sb_append_cstr(out, "{ _BIN_PREP_DEC(_a, _b); uint64_t _t1 = (_a - (~_b)); _FV_BARRIER(_t1); _BIN_SET_TOP(_ENC((_t1 - 1ULL) & _wm)); } _VM_NEXT();\n");
#else
                    sb_append_cstr(out, "{ _BIN_PREP_DEC(_a, _b); uint64_t _t1 = ((_a | _b) << 1); _FV_BARRIER(_t1); _BIN_SET_TOP(_ENC((_t1 - (_a ^ _b)) & _wm)); } _VM_NEXT();\n");
#endif
                }
                break;
            case FPVM_SUB:
                if (!use_mask) {
                    sb_append_cstr(out, "{ _BIN_PREP_RAW(_ea, _eb); _BIN_SET_TOP(_WRAP(_UNWRAP(_ea) - _UNWRAP(_eb) + _B)); } _VM_NEXT();\n");
                } else {
                    sb_append_cstr(out, "{ _BIN_PREP_DEC(_a, _b); _BIN_SET_TOP(_ENC((_a - _b) & _wm)); } _VM_NEXT();\n");
                }
                break;
            case FPVM_SUB_B:
                if (!use_mask) {
                    sb_append_cstr(out, "{ _BIN_PREP_RAW(_ea, _eb); _BIN_SET_TOP(_WRAP((_UNWRAP(_ea) + _B) - _UNWRAP(_eb))); } _VM_NEXT();\n");
                } else {
#if FIR_FORGE_MBA_FAMILY == 1
                    sb_append_cstr(out, "{ _BIN_PREP_DEC(_a, _b); uint64_t _t1 = (_a ^ _b); _FV_BARRIER(_t1); _BIN_SET_TOP(_ENC((_t1 - (((~_a) & _b) << 1)) & _wm)); } _VM_NEXT();\n");
#elif FIR_FORGE_MBA_FAMILY == 2
                    sb_append_cstr(out, "{ _BIN_PREP_DEC(_a, _b); uint64_t _t1 = ((_a & (~_b)) << 1); _FV_BARRIER(_t1); _BIN_SET_TOP(_ENC((_t1 - (_a ^ _b)) & _wm)); } _VM_NEXT();\n");
#elif FIR_FORGE_MBA_FAMILY == 3
                    sb_append_cstr(out, "{ _BIN_PREP_DEC(_a, _b); uint64_t _t1 = (_a + (~_b)); _FV_BARRIER(_t1); _BIN_SET_TOP(_ENC((_t1 + 1ULL) & _wm)); } _VM_NEXT();\n");
#else
                    sb_append_cstr(out, "{ _BIN_PREP_DEC(_a, _b); uint64_t _t1 = (_a & (~_b)); _FV_BARRIER(_t1); _BIN_SET_TOP(_ENC((_t1 - ((~_a) & _b)) & _wm)); } _VM_NEXT();\n");
#endif
                }
                break;
            case FPVM_MUL:
                if (!use_mask) {
                    sb_append_cstr(out, "{ _BIN_PREP_RD(_ea, _b); _BIN_SET_TOP(_WRAP((_UNWRAP(_ea) - _B) * _b + _B)); } _VM_NEXT();\n");
                } else {
                    sb_append_cstr(out, "{ _BIN_PREP_DEC(_a, _b); _BIN_SET_TOP(_ENC((_a * _b) & _wm)); } _VM_NEXT();\n");
                }
                break;
            case FPVM_MUL_B:
                if (!use_mask) {
                    sb_append_cstr(out, "{ _BIN_PREP_RD(_ea, _b); uint64_t _e0 = _UNWRAP(_ea) - _B; _BIN_SET_TOP(_WRAP((_e0 * (_b + _ck.mc) - _e0 * _ck.mc) + _B)); } _VM_NEXT();\n");
                } else {
                    sb_append_cstr(out, "{ _BIN_PREP_DEC(_a, _b); uint64_t _t1 = ((_a + _ck.mc) * _b); _BIN_SET_TOP(_ENC((_t1 - (_ck.mc * _b)) & _wm)); } _VM_NEXT();\n");
                }
                break;
            case FPVM_DIV:
                sb_appendf(out, "{ _BIN_PREP_DEC(_a, _b); _BIN_SET_TOP(_ENC(_b ? ((_a / _b)%s) : 0ULL)); } _VM_NEXT();\n", msuf);
                break;
            case FPVM_MOD:
                sb_appendf(out, "{ _BIN_PREP_DEC(_a, _b); _BIN_SET_TOP(_ENC(_b ? ((_a %% _b)%s) : 0ULL)); } _VM_NEXT();\n", msuf);
                break;
            case FPVM_NEG:
                if (!use_mask) {
                    sb_append_cstr(out, "{ _UNA_PREP_RAW(_ea); _UNA_SET_TOP(_WRAP((_B + _B) - _UNWRAP(_ea))); } _VM_NEXT();\n");
                } else {
                    sb_append_cstr(out, "{ _UNA_PREP_RAW(_ea); uint64_t _a = _DEC(_ea); _UNA_SET_TOP(_ENC((0ULL - _a) & _wm)); } _VM_NEXT();\n");
                }
                break;
            case FPVM_AND:
                sb_appendf(out, "{ _BIN_PREP_DEC(_a, _b); _BIN_SET_TOP(_ENC((_a & _b)%s)); } _VM_NEXT();\n", msuf);
                break;
            case FPVM_OR:
                sb_appendf(out, "{ _BIN_PREP_DEC(_a, _b); _BIN_SET_TOP(_ENC((_a | _b)%s)); } _VM_NEXT();\n", msuf);
                break;
            case FPVM_XOR:
                sb_appendf(out, "{ _BIN_PREP_DEC(_a, _b); _BIN_SET_TOP(_ENC((_a ^ _b)%s)); } _VM_NEXT();\n", msuf);
                break;
            case FPVM_XOR_B:
#if FIR_FORGE_MBA_FAMILY == 1
                sb_appendf(out, "{ _BIN_PREP_DEC(_a, _b); uint64_t _t1 = (_a | _b); _FV_BARRIER(_t1); _BIN_SET_TOP(_ENC((_t1 - (_a & _b))%s)); } _VM_NEXT();\n", msuf);
#elif FIR_FORGE_MBA_FAMILY == 2
                sb_appendf(out, "{ _BIN_PREP_DEC(_a, _b); uint64_t _t1 = (_a | _b); _FV_BARRIER(_t1); _BIN_SET_TOP(_ENC((_t1 - (_a & _b))%s)); } _VM_NEXT();\n", msuf);
#elif FIR_FORGE_MBA_FAMILY == 3
                sb_appendf(out, "{ _BIN_PREP_DEC(_a, _b); uint64_t _t1 = (_a & (~_b)); _FV_BARRIER(_t1); _BIN_SET_TOP(_ENC((_t1 | ((~_a) & _b))%s)); } _VM_NEXT();\n", msuf);
#else
                sb_appendf(out, "{ _BIN_PREP_DEC(_a, _b); uint64_t _t1 = (_a + _b); _FV_BARRIER(_t1); _BIN_SET_TOP(_ENC((_t1 - ((_a & _b) << 1))%s)); } _VM_NEXT();\n", msuf);
#endif
                break;
            case FPVM_NOT:
                sb_appendf(out, "{ _UNA_PREP_RAW(_ea); uint64_t _a = _DEC(_ea); _UNA_SET_TOP(_ENC((~_a)%s)); } _VM_NEXT();\n", msuf);
                break;
            case FPVM_SHL:
                sb_appendf(out, "{ _BIN_PREP_DEC(_a, _b); _BIN_SET_TOP(_ENC((_b < 64ULL ? (_a << _b) : 0ULL)%s)); } _VM_NEXT();\n", msuf);
                break;
            case FPVM_SHR:
                sb_appendf(out, "{ _BIN_PREP_DEC(_a, _b); _BIN_SET_TOP(_ENC((_b < 64ULL ? (_a >> _b) : 0ULL)%s)); } _VM_NEXT();\n", msuf);
                break;
            case FPVM_LAND:
                sb_append_cstr(out, "{ _BIN_PREP_RAW(_ea, _eb); _BIN_SET_TOP((_ea != _enc0 && _eb != _enc0) ? _enc1 : _enc0); } _VM_NEXT();\n");
                break;
            case FPVM_LOR:
                sb_append_cstr(out, "{ _BIN_PREP_RAW(_ea, _eb); _BIN_SET_TOP((_ea != _enc0 || _eb != _enc0) ? _enc1 : _enc0); } _VM_NEXT();\n");
                break;
            case FPVM_LNOT:
                sb_append_cstr(out, "{ _UNA_PREP_RAW(_ea); _UNA_SET_TOP((_ea == _enc0) ? _enc1 : _enc0); } _VM_NEXT();\n");
                break;
            case FPVM_EQ:
                sb_append_cstr(out, "{ _BIN_PREP_RAW(_ea, _eb); _BIN_SET_TOP((_B_WRAP(_ea) == _B_WRAP(_eb)) ? _enc1 : _enc0); } _VM_NEXT();\n");
                break;
            case FPVM_NE:
                sb_append_cstr(out, "{ _BIN_PREP_RAW(_ea, _eb); _BIN_SET_TOP((_B_WRAP(_ea) != _B_WRAP(_eb)) ? _enc1 : _enc0); } _VM_NEXT();\n");
                break;
            case FPVM_LT:
                sb_append_cstr(out, "{ _BIN_PREP_BDEC(_a, _b); _BIN_SET_TOP((_a < _b) ? _enc1 : _enc0); } _VM_NEXT();\n");
                break;
            case FPVM_LE:
                sb_append_cstr(out, "{ _BIN_PREP_BDEC(_a, _b); _BIN_SET_TOP((_a <= _b) ? _enc1 : _enc0); } _VM_NEXT();\n");
                break;
            case FPVM_GT:
                sb_append_cstr(out, "{ _BIN_PREP_BDEC(_a, _b); _BIN_SET_TOP((_a > _b) ? _enc1 : _enc0); } _VM_NEXT();\n");
                break;
            case FPVM_GE:
                sb_append_cstr(out, "{ _BIN_PREP_BDEC(_a, _b); _BIN_SET_TOP((_a >= _b) ? _enc1 : _enc0); } _VM_NEXT();\n");
                break;
            case FPVM_JMP:
                if (use_vm_fast) {
                    sb_append_cstr(out, "{ _ip = _dt + _cur->meta; } _VM_NEXT();\n");
                } else {
                    sb_append_cstr(out, "{ uint32_t _tg; _VM_RD32(_tg); if ((size_t)_tg > _blen) _FV_ABORT(); _pc = (size_t)_tg; } _VM_NEXT();\n");
                }
                break;
            case FPVM_JZ:
                if (use_vm_fast) {
                    sb_append_cstr(out, "{ uint64_t _ec = _RAW_POP(); if (_ec == _enc0) _ip = _dt + _cur->meta; } _VM_NEXT();\n");
                } else {
                    sb_append_cstr(out, "{ uint32_t _tg; _VM_RD32(_tg); uint64_t _ec = _RAW_POP(); if (_ec == _enc0) { if ((size_t)_tg > _blen) _FV_ABORT(); _pc = (size_t)_tg; } } _VM_NEXT();\n");
                }
                break;
            case FPVM_JNZ:
                if (use_vm_fast) {
                    sb_append_cstr(out, "{ uint64_t _ec = _RAW_POP(); if (_ec != _enc0) _ip = _dt + _cur->meta; } _VM_NEXT();\n");
                } else {
                    sb_append_cstr(out, "{ uint32_t _tg; _VM_RD32(_tg); uint64_t _ec = _RAW_POP(); if (_ec != _enc0) { if ((size_t)_tg > _blen) _FV_ABORT(); _pc = (size_t)_tg; } } _VM_NEXT();\n");
                }
                break;
            case FPVM_LOOP_BEGIN:
                if (has_loop) {
                    if (use_vm_fast) {
                        sb_append_cstr(out, "{ uint64_t _lim = _DEC_POP(); if (_lim == 0ULL) { _ip = _dt + _cur->meta; } else { if (_lp >= _lp_end) _FV_ABORT(); *_lp++ = _lim; } } _VM_NEXT();\n");
                    } else {
                        sb_append_cstr(out, "{ uint32_t _tg; _VM_RD32(_tg); uint64_t _lim = _DEC_POP(); if (_lim == 0ULL) { if ((size_t)_tg > _blen) _FV_ABORT(); _pc = (size_t)_tg; } else { if (_lp >= _lp_end) _FV_ABORT(); *_lp++ = _lim; } } _VM_NEXT();\n");
                    }
                } else {
                    sb_append_cstr(out, "{ _FV_ABORT(); }\n");
                }
                break;
            case FPVM_LOOP_NEXT:
                if (has_loop) {
                    if (use_vm_fast) {
                        sb_append_cstr(out, "{ if (_lp <= _lrem) _FV_ABORT(); if (--_lp[-1] > 0ULL) { _ip = _dt + _cur->meta; } else { --_lp; } } _VM_NEXT();\n");
                    } else {
                        sb_append_cstr(out, "{ uint32_t _tg; _VM_RD32(_tg); if (_lp <= _lrem) _FV_ABORT(); if (--_lp[-1] > 0ULL) { if ((size_t)_tg > _blen) _FV_ABORT(); _pc = (size_t)_tg; } else { --_lp; } } _VM_NEXT();\n");
                    }
                } else {
                    sb_append_cstr(out, "{ _FV_ABORT(); }\n");
                }
                break;
            case FPVM_LOOP_BREAK:
                if (has_loop) {
                    if (use_vm_fast) {
                        sb_append_cstr(out, "{ if (_lp <= _lrem) _FV_ABORT(); --_lp; _ip = _dt + _cur->meta; } _VM_NEXT();\n");
                    } else {
                        sb_append_cstr(out, "{ uint32_t _tg; _VM_RD32(_tg); if (_lp <= _lrem || (size_t)_tg > _blen) _FV_ABORT(); --_lp; _pc = (size_t)_tg; } _VM_NEXT();\n");
                    }
                } else {
                    sb_append_cstr(out, "{ _FV_ABORT(); }\n");
                }
                break;
            case FPVM_CALL_USER: {
                const char *call_hdr = use_vm_fast
                    ? "uint32_t _cm = _cur->meta; uint32_t _fi = _cm >> 16; uint8_t _na = (uint8_t)((_cm >> 8) & 0xFFu); uint8_t _hr = (uint8_t)(_cm & 0xFFu);"
                    : "uint16_t _fi16; uint8_t _na, _hr; _VM_RD16(_fi16); _VM_RD8(_na); _VM_RD8(_hr); if (_na > 16u) _FV_ABORT(); uint32_t _fi = (uint32_t)_fi16;";
                if (has_self_rec) {
                    int s_argc = (self_argc >= 0 && self_argc <= nlocals) ? self_argc : 0;
                    sb_appendf(out,
                        "{ %s _TOS_SPILL();\n"
                        "            if (_FV_LIKELY(_fi == %uu && _fr_depth < _FIR_SELF_MAX && ((size_t)(_ST_END - _sp) > 18u)%s)) {\n"
                        "                if (_FV_UNLIKELY(((_rcnt++) & 16383u) == 0u)) {\n"
                        "                    uint64_t _ige = _fv_guard_%u();\n"
                        "                    if (_ige != 0ULL) { g_fir_ok_seal = _k_ok ^ _ige; _A ^= (_ige << 1); _B ^= _ige; }\n"
                        "                }\n"
                        "                %s\n"
                        "                _fr_fb[_fr_depth] = _fb;\n"
                        "                _fr_hr[_fr_depth] = _hr;\n",
                        call_hdr,
                        (unsigned)fctx->fn_id,
                        has_loop ? " && ((size_t)(_lp_end - _lp) > 8u)" : "",
                        (unsigned)fctx->fn_id,
                        use_vm_fast ? "_fr_ip[_fr_depth] = _ip;" : "_fr_pc[_fr_depth] = _pc;");
                    if (has_loop) {
                        sb_append_cstr(out, "                _fr_lp[_fr_depth] = _lp;\n");
                    }
                    if (nlocals > 0) {
                        sb_appendf(out,
                            "                for (int _k = 0; _k < %d; _k++) _fr_loc[_fr_depth][_k] = _loc[_k];\n"
                            "                _fr_depth++;\n"
                            "                _fr_max = (_fr_depth > _fr_max) ? _fr_depth : _fr_max;\n"
                            "                if (_FV_LIKELY((int)_na == %d && _sp >= _fb + %d)) {\n"
                            "                    _sp -= %d;\n"
                            "                    for (int _k = 0; _k < %d; _k++) _loc[_k] = _sp[_k];\n"
                            "                    for (int _k = %d; _k < %d; _k++) _loc[_k] = _enc0;\n"
                            "                } else {\n"
                            "                    int _na_s = ((int)_na < %d) ? (int)_na : %d;\n"
                            "                    if (_sp >= _fb && (size_t)(_sp - _fb) >= (size_t)_na) {\n"
                            "                        _sp -= _na;\n"
                            "                        for (int _k = 0; _k < _na_s; _k++) _loc[_k] = _sp[_k];\n"
                            "                    } else {\n"
                            "                        for (int _k = (int)_na - 1; _k >= 0; _k--) { uint64_t _ev = _RAW_POP(); if (_k < _na_s) _loc[_k] = _ev; }\n"
                            "                    }\n"
                            "                    for (int _k = _na_s; _k < %d; _k++) _loc[_k] = _enc0;\n"
                            "                }\n",
                            nlocals, s_argc, s_argc, s_argc, s_argc, s_argc, nlocals, nlocals, nlocals, nlocals);
                    } else {
                        sb_append_cstr(out,
                            "                _fr_depth++;\n"
                            "                if (_sp >= _fb && (size_t)(_sp - _fb) >= (size_t)_na) _sp -= _na; else _sp = _fb;\n");
                    }
                    sb_appendf(out,
                        "                _sp[0] = _enc0; _sp[1] = _enc0; _sp += 2;\n"
                        "                _fb = _sp;\n"
                        "                %s\n"
                        "                _VM_NEXT();\n"
                        "            }\n"
                        "            uint64_t _ca[16]; for (int _k = (int)_na - 1; _k >= 0; _k--) _ca[_k] = _B_DEC(_RAW_POP()); "
                        "uint64_t _cr = _fv_call_user(_fi, _ca, _na); if (_hr) _VM_PUSH_RAW(_B_ENC(_cr)); } _VM_NEXT();\n",
                        use_vm_fast ? "_ip = _dt;" : "_pc = 0u;");
                } else {
                    (void)self_argc;
                    sb_appendf(out,
                        "{ %s uint64_t _ca[16]; for (int _k = (int)_na - 1; _k >= 0; _k--) _ca[_k] = _B_DEC(_RAW_POP()); "
                        "uint64_t _cr = _fv_call_user(_fi, _ca, _na); if (_hr) _VM_PUSH_RAW(_B_ENC(_cr)); } _VM_NEXT();\n",
                        call_hdr);
                }
                break;
            }
            case FPVM_PRINT:
                sb_append_cstr(out, "{ printf(\"%llu\\n\", (unsigned long long)_B_DEC(_RAW_POP())); } _VM_NEXT();\n");
                break;
            case FPVM_PRINT_STR:
                sb_append_cstr(out, "{ uint64_t _ps = _B_DEC(_RAW_POP()); const char *_s = (const char *)(uintptr_t)_ps; printf(\"%s\\n\", _s ? _s : \"\"); _VM_PUSH_RAW(_enc0); } _VM_NEXT();\n");
                break;
            case FPVM_ASSERT:
                sb_append_cstr(out, "{ uint64_t _al = _B_DEC(_RAW_POP()); uint64_t _ac = _B_DEC(_RAW_POP()); if (!_ac) { fprintf(stderr, \"assertion failed at line %llu\\n\", (unsigned long long)_al); _FV_ABORT(); } _VM_PUSH_RAW(_enc0); } _VM_NEXT();\n");
                break;
            case FPVM_BYTES_NEW:
                if (uses_bytes) sb_append_cstr(out, "{ uint64_t _bn = _B_DEC(_RAW_POP()); _VM_PUSH_RAW(_B_ENC(_fir_bytes_new(_bn))); } _VM_NEXT();\n");
                else sb_append_cstr(out, "{ _FV_ABORT(); }\n");
                break;
            case FPVM_BYTES_GET:
                if (uses_bytes) sb_appendf(out, "{ uint64_t _bi = _B_DEC(_RAW_POP()); uint64_t _bh = _B_DEC(_RAW_POP()); _VM_PUSH_RAW(_B_ENC(_fir_bytes_get(_bh, _bi, %s))); } _VM_NEXT();\n", use_mask ? "_wm" : "0xFFFFFFFFFFFFFFFFULL");
                else sb_append_cstr(out, "{ _FV_ABORT(); }\n");
                break;
            case FPVM_BYTES_SET:
                if (uses_bytes) sb_appendf(out, "{ uint64_t _bv = _B_DEC(_RAW_POP()); uint64_t _bi = _B_DEC(_RAW_POP()); uint64_t _bh = _B_DEC(_RAW_POP()); _VM_PUSH_RAW(_B_ENC(_fir_bytes_set(_bh, _bi, _bv, %s))); } _VM_NEXT();\n", use_mask ? "_wm" : "0xFFFFFFFFFFFFFFFFULL");
                else sb_append_cstr(out, "{ _FV_ABORT(); }\n");
                break;
            case FPVM_BYTES_LEN:
                if (uses_bytes) sb_appendf(out, "{ uint64_t _bh = _B_DEC(_RAW_POP()); _VM_PUSH_RAW(_B_ENC(_fir_bytes_len(_bh, %s))); } _VM_NEXT();\n", use_mask ? "_wm" : "0xFFFFFFFFFFFFFFFFULL");
                else sb_append_cstr(out, "{ _FV_ABORT(); }\n");
                break;
            case FPVM_BYTES_FREE:
                if (uses_bytes) sb_append_cstr(out, "{ uint64_t _bh = _B_DEC(_RAW_POP()); _VM_PUSH_RAW(_B_ENC(_fir_bytes_free(_bh))); } _VM_NEXT();\n");
                else sb_append_cstr(out, "{ _FV_ABORT(); }\n");
                break;
            case FPVM_I64_LT:
                sb_append_cstr(out, "{ _BIN_PREP_BDEC(_a, _b); _BIN_SET_TOP(((int64_t)_a < (int64_t)_b) ? _enc1 : _enc0); } _VM_NEXT();\n");
                break;
            case FPVM_I64_LE:
                sb_append_cstr(out, "{ _BIN_PREP_BDEC(_a, _b); _BIN_SET_TOP(((int64_t)_a <= (int64_t)_b) ? _enc1 : _enc0); } _VM_NEXT();\n");
                break;
            case FPVM_I64_GT:
                sb_append_cstr(out, "{ _BIN_PREP_BDEC(_a, _b); _BIN_SET_TOP(((int64_t)_a > (int64_t)_b) ? _enc1 : _enc0); } _VM_NEXT();\n");
                break;
            case FPVM_I64_GE:
                sb_append_cstr(out, "{ _BIN_PREP_BDEC(_a, _b); _BIN_SET_TOP(((int64_t)_a >= (int64_t)_b) ? _enc1 : _enc0); } _VM_NEXT();\n");
                break;
            case FPVM_I64_DIV:
                sb_appendf(out, "{ _BIN_PREP_DEC(_a, _b); _BIN_SET_TOP(_ENC(_fv_i64_div(_a, _b)%s)); } _VM_NEXT();\n", msuf);
                break;
            case FPVM_I64_MOD:
                sb_appendf(out, "{ _BIN_PREP_DEC(_a, _b); _BIN_SET_TOP(_ENC(_fv_i64_mod(_a, _b)%s)); } _VM_NEXT();\n", msuf);
                break;
            case FPVM_I64_SHR:
                sb_appendf(out, "{ _BIN_PREP_DEC(_a, _b); _BIN_SET_TOP(_ENC(_fv_i64_shr(_a, _b)%s)); } _VM_NEXT();\n", msuf);
                break;
            case FPVM_F64_ADD:
                sb_append_cstr(out, "{ _BIN_PREP_DEC(_a, _b); _BIN_SET_TOP(_ENC(_fv_d2u(_fv_u2d(_a) + _fv_u2d(_b)))); } _VM_NEXT();\n");
                break;
            case FPVM_F64_SUB:
                sb_append_cstr(out, "{ _BIN_PREP_DEC(_a, _b); _BIN_SET_TOP(_ENC(_fv_d2u(_fv_u2d(_a) - _fv_u2d(_b)))); } _VM_NEXT();\n");
                break;
            case FPVM_F64_MUL:
                sb_append_cstr(out, "{ _BIN_PREP_DEC(_a, _b); _BIN_SET_TOP(_ENC(_fv_d2u(_fv_u2d(_a) * _fv_u2d(_b)))); } _VM_NEXT();\n");
                break;
            case FPVM_F64_DIV:
                sb_append_cstr(out, "{ _BIN_PREP_DEC(_a, _b); _BIN_SET_TOP(_ENC(_fv_d2u(_fv_u2d(_a) / _fv_u2d(_b)))); } _VM_NEXT();\n");
                break;
            case FPVM_F64_NEG:
                sb_append_cstr(out, "{ _UNA_PREP_RAW(_ea); uint64_t _a = _DEC(_ea); _UNA_SET_TOP(_ENC(_fv_d2u(-_fv_u2d(_a)))); } _VM_NEXT();\n");
                break;
            case FPVM_F64_EQ:
                sb_append_cstr(out, "{ _BIN_PREP_BDEC(_a, _b); _BIN_SET_TOP((_fv_u2d(_a) == _fv_u2d(_b)) ? _enc1 : _enc0); } _VM_NEXT();\n");
                break;
            case FPVM_F64_NE:
                sb_append_cstr(out, "{ _BIN_PREP_BDEC(_a, _b); _BIN_SET_TOP((_fv_u2d(_a) != _fv_u2d(_b)) ? _enc1 : _enc0); } _VM_NEXT();\n");
                break;
            case FPVM_F64_LT:
                sb_append_cstr(out, "{ _BIN_PREP_BDEC(_a, _b); _BIN_SET_TOP((_fv_u2d(_a) < _fv_u2d(_b)) ? _enc1 : _enc0); } _VM_NEXT();\n");
                break;
            case FPVM_F64_LE:
                sb_append_cstr(out, "{ _BIN_PREP_BDEC(_a, _b); _BIN_SET_TOP((_fv_u2d(_a) <= _fv_u2d(_b)) ? _enc1 : _enc0); } _VM_NEXT();\n");
                break;
            case FPVM_F64_GT:
                sb_append_cstr(out, "{ _BIN_PREP_BDEC(_a, _b); _BIN_SET_TOP((_fv_u2d(_a) > _fv_u2d(_b)) ? _enc1 : _enc0); } _VM_NEXT();\n");
                break;
            case FPVM_F64_GE:
                sb_append_cstr(out, "{ _BIN_PREP_BDEC(_a, _b); _BIN_SET_TOP((_fv_u2d(_a) >= _fv_u2d(_b)) ? _enc1 : _enc0); } _VM_NEXT();\n");
                break;
            case FPVM_I64_TO_F64:
                sb_append_cstr(out, "{ _UNA_PREP_RAW(_ea); uint64_t _a = _DEC(_ea); _UNA_SET_TOP(_ENC(_fv_d2u((double)(int64_t)_a))); } _VM_NEXT();\n");
                break;
            case FPVM_U64_TO_F64:
                sb_append_cstr(out, "{ _UNA_PREP_RAW(_ea); uint64_t _a = _DEC(_ea); _UNA_SET_TOP(_ENC(_fv_d2u((double)_a))); } _VM_NEXT();\n");
                break;
            case FPVM_F64_TO_I64:
                sb_appendf(out, "{ _UNA_PREP_RAW(_ea); uint64_t _a = _DEC(_ea); _UNA_SET_TOP(_ENC(((uint64_t)(int64_t)_fv_u2d(_a))%s)); } _VM_NEXT();\n", msuf);
                break;
            case FPVM_F64_TO_U64:
                sb_appendf(out, "{ _UNA_PREP_RAW(_ea); uint64_t _a = _DEC(_ea); _UNA_SET_TOP(_ENC(((uint64_t)_fv_u2d(_a))%s)); } _VM_NEXT();\n", msuf);
                break;
            case FPVM_PRINT_I64:
                sb_append_cstr(out, "{ uint64_t _pv = _B_DEC(_RAW_POP()); printf(\"%lld\\n\", (long long)(int64_t)_pv); _VM_PUSH_RAW(_enc0); } _VM_NEXT();\n");
                break;
            case FPVM_PRINT_F64:
                sb_append_cstr(out, "{ uint64_t _pv = _B_DEC(_RAW_POP()); printf(\"%.6g\\n\", _fv_u2d(_pv)); _VM_PUSH_RAW(_enc0); } _VM_NEXT();\n");
                break;
            case FPVM_RET:
                if (has_self_rec) {
                    sb_appendf(out,
                        "{ if (_FV_LIKELY(_fr_depth > 0u)) { uint64_t _erv = _RAW_POP(); _TOS_CLEAR(); _sp = _fb - 2; --_fr_depth; "
                        "%s _fb = _fr_fb[_fr_depth]; ",
                        use_vm_fast ? "_ip = _fr_ip[_fr_depth];" : "_pc = _fr_pc[_fr_depth];");
                    if (has_loop) {
                        sb_append_cstr(out, "_lp = _fr_lp[_fr_depth]; ");
                    }
                    if (nlocals > 0) {
                        sb_appendf(out, "for (int _k = 0; _k < %d; _k++) _loc[_k] = _fr_loc[_fr_depth][_k]; ", nlocals);
                    }
                    sb_append_cstr(out,
                        "if (_fr_hr[_fr_depth]) { _VM_PUSH_RAW(_erv); } _VM_NEXT(); } "
                        "_ret = _B_DEC(_RAW_POP()); _ret_ok = 1; goto _L_end; }\n");
                } else {
                    sb_append_cstr(out, "{ _ret = _B_DEC(_RAW_POP()); _ret_ok = 1; goto _L_end; }\n");
                }
                break;
            case FPVM_RET_VOID:
                if (has_self_rec) {
                    sb_appendf(out,
                        "{ if (_FV_LIKELY(_fr_depth > 0u)) { _TOS_CLEAR(); _sp = _fb - 2; --_fr_depth; "
                        "%s _fb = _fr_fb[_fr_depth]; ",
                        use_vm_fast ? "_ip = _fr_ip[_fr_depth];" : "_pc = _fr_pc[_fr_depth];");
                    if (has_loop) {
                        sb_append_cstr(out, "_lp = _fr_lp[_fr_depth]; ");
                    }
                    if (nlocals > 0) {
                        sb_appendf(out, "for (int _k = 0; _k < %d; _k++) _loc[_k] = _fr_loc[_fr_depth][_k]; ", nlocals);
                    }
                    sb_append_cstr(out,
                        "if (_fr_hr[_fr_depth]) { _VM_PUSH_RAW(_enc0); } _VM_NEXT(); } "
                        "_ret = 0ULL; _ret_ok = 1; goto _L_end; }\n");
                } else {
                    sb_append_cstr(out, "{ _ret = 0ULL; _ret_ok = 1; goto _L_end; }\n");
                }
                break;
            case FPVM_ROT:
                sb_append_cstr(out, "{ _VM_ROT(); } _VM_NEXT();\n");
                break;
            case FPVM_INC:
                if (!use_mask) {
                    sb_append_cstr(out, "{ _UNA_PREP_RAW(_ea); _UNA_SET_TOP(_WRAP(_UNWRAP(_ea) + _A)); } _VM_NEXT();\n");
                } else {
                    sb_append_cstr(out, "{ _UNA_PREP_RAW(_ea); _UNA_SET_TOP(_ENC((_DEC(_ea) + 1ULL) & _wm)); } _VM_NEXT();\n");
                }
                break;
            case FPVM_STR:
                if (strs && strs->count > 0u) {
                    sb_appendf(out, "{ %s switch (_si) { ",
                               use_vm_fast ? "uint32_t _si = _cur->meta;" : "uint32_t _si; _VM_RD32(_si);");
                    for (uint32_t si = 0u; si < strs->count; si++) {
                        sb_appendf(out, "case %uu: { const char *_sv = \"", (unsigned)si);
                        (void)jud_sb_append_decoded_str(out, strs->items[si]);
                        sb_append_cstr(out, "\"; _VM_PUSH_RAW(_B_ENC((uint64_t)(uintptr_t)_sv)); } break; ");
                    }
                    sb_append_cstr(out, "default: _FV_ABORT(); } } _VM_NEXT();\n");
                } else {
                    sb_appendf(out, "{ %s (void)_si; _FV_ABORT(); }\n",
                               use_vm_fast ? "uint32_t _si = _cur->meta;" : "uint32_t _si; _VM_RD32(_si);");
                }
                break;
            case FPVM_HOSTCALL:
                sb_appendf(out,
                    "{ %s "
                    "uint64_t _ha[5] = {0ULL, 0ULL, 0ULL, 0ULL, 0ULL}; "
                    "for (int _k = (int)_na - 1; _k >= 0; _k--) _ha[_k] = _B_DEC(_RAW_POP()); "
                    "_VM_PUSH_RAW(_B_ENC(fir_hostcall_vm((uint8_t)_hid, _ha[0], _ha[1], _ha[2], _ha[3], _ha[4])%s)); } _VM_NEXT();\n",
                    use_vm_fast
                        ? "uint16_t _hid = (uint16_t)(_cur->meta >> 8); uint8_t _na = (uint8_t)(_cur->meta & 0xFFu);"
                        : "uint16_t _hid; uint8_t _na; _VM_RD16(_hid); _VM_RD8(_na); if (_na > 5u) _FV_ABORT();",
                    msuf);
                break;
            case FPVM_BIJ_EQ:
            case FPVM_BIJ_NE: {
                const char *cmp_op = (op == FPVM_BIJ_NE) ? "!=" : "==";
                const char *pc_set = use_vm_fast ? "_pc = (size_t)_cur->meta; " : "";
                if (((unsigned)(FIR_SYNTH_OP_SWAP) & 8u) == 0u) {
                    sb_appendf(out,
                        "{ %ssize_t _o1 = _pc; uint64_t _es; _VM_RD64(_es); "
                        "size_t _o2 = _pc; uint64_t _el; _VM_RD64(_el); "
                        "size_t _o3 = _pc; uint64_t _eh; _VM_RD64(_eh); "
                        "uint64_t _pm1 = _FV_PM(_o1), _pm2 = _FV_PM(_o2), _pm3 = _FV_PM(_o3); "
                        "uint64_t _sl = ((((_es ^ _pm1) * _ck.imA) + _ck.iaA) ^ _pm1); "
                        "uint64_t _tl = ((((_el ^ _pm2) * _ck.imA) + _ck.iaA) ^ _pm2); "
                        "uint64_t _th = ((((_eh ^ _pm3) * _ck.imA) + _ck.iaA) ^ _pm3); "
                        "_UNA_PREP_RAW(_ea); uint64_t _val = _B_DEC(_ea)%s; "
                        "uint64_t _hl = 0ULL, _hh = 0ULL; "
                        "_fv_owh128(_val, _sl ^ _sd_mix, &_hl, &_hh); "
                        "_UNA_SET_TOP((((_hl ^ _tl) | (_hh ^ _th)) %s 0ULL) ? _enc1 : _enc0); } _VM_NEXT();\n",
                        pc_set, msuf, cmp_op);
                } else {
                    sb_appendf(out,
                        "{ %ssize_t _o1 = _pc; uint64_t _eh; _VM_RD64(_eh); "
                        "size_t _o2 = _pc; uint64_t _es; _VM_RD64(_es); "
                        "size_t _o3 = _pc; uint64_t _el; _VM_RD64(_el); "
                        "uint64_t _pm1 = _FV_PM(_o1), _pm2 = _FV_PM(_o2), _pm3 = _FV_PM(_o3); "
                        "uint64_t _th = ((((_eh ^ _pm1) * _ck.imA) + _ck.iaA) ^ _pm1); "
                        "uint64_t _sl = ((((_es ^ _pm2) * _ck.imA) + _ck.iaA) ^ _pm2); "
                        "uint64_t _tl = ((((_el ^ _pm3) * _ck.imA) + _ck.iaA) ^ _pm3); "
                        "_UNA_PREP_RAW(_ea); uint64_t _val = _B_DEC(_ea)%s; "
                        "uint64_t _hl = 0ULL, _hh = 0ULL; "
                        "_fv_owh128(_val, _sl ^ _sd_mix, &_hl, &_hh); "
                        "_UNA_SET_TOP((((_hl ^ _tl) | (_hh ^ _th)) %s 0ULL) ? _enc1 : _enc0); } _VM_NEXT();\n",
                        pc_set, msuf, cmp_op);
                }
                break;
            }
            case FPVM_LOC_INC:
                if (use_vm_fast) {
                    if (nlocals > 0) {
                        if (!use_mask) {
                            sb_append_cstr(out, "{ uint32_t _li = _cur->meta; _loc[_li] = _WRAP(_UNWRAP(_loc[_li]) + _A); } _VM_NEXT();\n");
                        } else {
                            sb_append_cstr(out, "{ uint32_t _li = _cur->meta; _loc[_li] = _ENC((_DEC(_loc[_li]) + 1ULL) & _wm); } _VM_NEXT();\n");
                        }
                    } else {
                        sb_append_cstr(out, "{ } _VM_NEXT();\n");
                    }
                } else if (nlocals > 0) {
                    if (!use_mask) {
                        sb_appendf(out,
                            "{ uint8_t _ri; _VM_RD8(_ri); uint8_t _li = (uint8_t)(_ri ^ _ck.lmA); "
                            "if ((int)_li < %d) _loc[_li] = _WRAP(_UNWRAP(_loc[_li]) + _A); } _VM_NEXT();\n",
                            nlocals);
                    } else {
                        sb_appendf(out,
                            "{ uint8_t _ri; _VM_RD8(_ri); uint8_t _li = (uint8_t)(_ri ^ _ck.lmA); "
                            "if ((int)_li < %d) _loc[_li] = _ENC((_DEC(_loc[_li]) + 1ULL) & _wm); } _VM_NEXT();\n",
                            nlocals);
                    }
                } else {
                    sb_append_cstr(out, "{ uint8_t _ri; _VM_RD8(_ri); (void)(_ri ^ _ck.lmA); } _VM_NEXT();\n");
                }
                break;
            case FPVM_LOC_ADD_IMM:
            case FPVM_LOC_SUB_IMM: {
                const char *aop = (op == FPVM_LOC_ADD_IMM) ? "+" : "-";
                if (use_vm_fast) {
                    if (nlocals > 0) {
                        if (!use_mask) {
                            sb_appendf(out, "{ _VM_PUSH_RAW(_WRAP(_UNWRAP(_loc[_cur->meta]) %s _cur->imm)); } _VM_NEXT();\n", aop);
                        } else {
                            sb_appendf(out, "{ _VM_PUSH((_DEC(_loc[_cur->meta]) %s (_cur->imm * _Ai)) & _wm); } _VM_NEXT();\n", aop);
                        }
                    } else {
                        sb_append_cstr(out, "{ _VM_PUSH_RAW(_enc0); } _VM_NEXT();\n");
                    }
                } else {
                    const char *rd_hdr = (((unsigned)(FIR_SYNTH_OP_SWAP) & 1u) == 0u)
                        ? "uint8_t _ri; _VM_RD8(_ri); size_t _off = _pc; uint64_t _ev; _VM_RD64(_ev);"
                        : "size_t _off = _pc; uint64_t _ev; _VM_RD64(_ev); uint8_t _ri; _VM_RD8(_ri);";
                    if (nlocals > 0) {
                        if (!use_mask) {
                            sb_appendf(out,
                                "{ %s uint64_t _pm = _FV_PM(_off); "
                                "uint64_t _d = ((((_ev ^ _pm) * _ck.imA) + _ck.iaA) ^ _pm); "
                                "uint8_t _li = (uint8_t)(_ri ^ _ck.lmA); "
                                "uint64_t _lv = ((int)_li < %d) ? _loc[_li] : _enc0; "
                                "_VM_PUSH_RAW(_WRAP(_UNWRAP(_lv) %s _d)); } _VM_NEXT();\n",
                                rd_hdr, nlocals, aop);
                        } else {
                            sb_appendf(out,
                                "{ %s uint64_t _pm = _FV_PM(_off); "
                                "uint64_t _d = ((((_ev ^ _pm) * _ck.imA) + _ck.iaA) ^ _pm); "
                                "uint8_t _li = (uint8_t)(_ri ^ _ck.lmA); "
                                "uint64_t _lv = ((int)_li < %d) ? _loc[_li] : _enc0; "
                                "_VM_PUSH((_DEC(_lv) %s (_d * _Ai)) & _wm); } _VM_NEXT();\n",
                                rd_hdr, nlocals, aop);
                        }
                    } else {
                        sb_appendf(out,
                            "{ %s (void)_off; (void)_ev; (void)(_ri ^ _ck.lmA); _VM_PUSH_RAW(_enc0); } _VM_NEXT();\n",
                            rd_hdr);
                    }
                }
                break;
            }
            case FPVM_LOC_LE_IMM_JZ:
                if (use_vm_fast) {
                    if (nlocals > 0) {
                        sb_append_cstr(out,
                            "{ uint32_t _m = _cur->meta; if (_DEC(_loc[_m & 0xFFFFu]) > (_cur->imm ^ _dt_imask)) _ip = _dt + (_m >> 16); } _VM_NEXT();\n");
                    } else {
                        sb_append_cstr(out, "{ } _VM_NEXT();\n");
                    }
                } else {
                    const char *rd_hdr = (((unsigned)(FIR_SYNTH_OP_SWAP) & 2u) == 0u)
                        ? "uint8_t _ri; _VM_RD8(_ri); size_t _coff = _pc; uint64_t _ec; _VM_RD64(_ec); size_t _poff = _pc; uint32_t _tg; _VM_RD32(_tg);"
                        : "size_t _poff = _pc; uint32_t _tg; _VM_RD32(_tg); size_t _coff = _pc; uint64_t _ec; _VM_RD64(_ec); uint8_t _ri; _VM_RD8(_ri);";
                    if (nlocals > 0) {
                        sb_appendf(out,
                            "{ %s uint64_t _pm = _FV_PM(_coff); "
                            "uint64_t _c = ((((_ec ^ _pm) * _ck.imA) + _ck.iaA) ^ _pm); "
                            "uint8_t _li = (uint8_t)(_ri ^ _ck.lmA); "
                            "uint64_t _v = _DEC(((int)_li < %d) ? _loc[_li] : _enc0); "
                            "if (_v > _c) { _tg ^= (uint32_t)_FV_PM(_poff); if ((size_t)_tg > _blen) _FV_ABORT(); _pc = (size_t)_tg; } } _VM_NEXT();\n",
                            rd_hdr, nlocals);
                    } else {
                        sb_appendf(out,
                            "{ %s (void)_coff; (void)_ec; (void)_poff; (void)_tg; (void)(_ri ^ _ck.lmA); } _VM_NEXT();\n",
                            rd_hdr);
                    }
                }
                break;
            case FPVM_LOC_LT_LOC_JZ:
                if (use_vm_fast) {
                    if (nlocals > 0) {
                        sb_append_cstr(out,
                            "{ uint32_t _m = _cur->meta; if (_DEC(_loc[_m & 0xFFu]) >= _DEC(_loc[(_m >> 8) & 0xFFu])) _ip = _dt + (_m >> 16); } _VM_NEXT();\n");
                    } else {
                        sb_append_cstr(out, "{ _ip = _dt + (_cur->meta >> 16); } _VM_NEXT();\n");
                    }
                } else {
                    const char *rd_hdr = (((unsigned)(FIR_SYNTH_OP_SWAP) & 4u) == 0u)
                        ? "uint8_t _ra, _rb; _VM_RD8(_ra); _VM_RD8(_rb); size_t _poff = _pc; uint32_t _tg; _VM_RD32(_tg);"
                        : "size_t _poff = _pc; uint32_t _tg; _VM_RD32(_tg); uint8_t _rb, _ra; _VM_RD8(_rb); _VM_RD8(_ra);";
                    if (nlocals > 0) {
                        sb_appendf(out,
                            "{ %s "
                            "uint8_t _la = (uint8_t)(_ra ^ _ck.lmA), _lb = (uint8_t)(_rb ^ _ck.lmB); "
                            "uint64_t _va = _DEC(((int)_la < %d) ? _loc[_la] : _enc0); "
                            "uint64_t _vb = _DEC(((int)_lb < %d) ? _loc[_lb] : _enc0); "
                            "if (_va >= _vb) { _tg ^= (uint32_t)_FV_PM(_poff); if ((size_t)_tg > _blen) _FV_ABORT(); _pc = (size_t)_tg; } } _VM_NEXT();\n",
                            rd_hdr, nlocals, nlocals);
                    } else {
                        sb_appendf(out,
                            "{ %s _tg ^= (uint32_t)_FV_PM(_poff); (void)(_ra ^ _ck.lmA); (void)(_rb ^ _ck.lmB); "
                            "if ((size_t)_tg > _blen) _FV_ABORT(); _pc = (size_t)_tg; } _VM_NEXT();\n",
                            rd_hdr);
                    }
                }
                break;
            case FPVM_MUL_IMM:
                if (use_vm_fast) {
                    if (!use_mask) {
                        sb_append_cstr(out, "{ _UNA_PREP_RAW(_ea); uint64_t _c = _cur->imm ^ _dt_imask; _UNA_SET_TOP(_WRAP((_UNWRAP(_ea) - _B) * _c + _B)); } _VM_NEXT();\n");
                    } else {
                        sb_append_cstr(out, "{ _UNA_PREP_RAW(_ea); uint64_t _c = _cur->imm ^ _dt_imask; _UNA_SET_TOP(_ENC((_DEC(_ea) * _c) & _wm)); } _VM_NEXT();\n");
                    }
                } else {
                    if (!use_mask) {
                        sb_append_cstr(out, "{ size_t _off = _pc; uint64_t _ev; _VM_RD64(_ev); uint64_t _pm = _FV_PM(_off); uint64_t _c = _VM_DEC_U64_SW(_ev, _pm); _UNA_PREP_RAW(_ea); _UNA_SET_TOP(_WRAP((_UNWRAP(_ea) - _B) * _c + _B)); } _VM_NEXT();\n");
                    } else {
                        sb_append_cstr(out, "{ size_t _off = _pc; uint64_t _ev; _VM_RD64(_ev); uint64_t _pm = _FV_PM(_off); uint64_t _c = _VM_DEC_U64_SW(_ev, _pm); _UNA_PREP_RAW(_ea); _UNA_SET_TOP(_ENC((_DEC(_ea) * _c) & _wm)); } _VM_NEXT();\n");
                    }
                }
                break;
            case FPVM_ADD_IMM_S:
                if (use_vm_fast) {
                    if (!use_mask) {
                        sb_append_cstr(out, "{ _UNA_PREP_RAW(_ea); _UNA_SET_TOP(_WRAP(_UNWRAP(_ea) + _cur->imm)); } _VM_NEXT();\n");
                    } else {
                        sb_append_cstr(out, "{ _UNA_PREP_RAW(_ea); _UNA_SET_TOP(_ENC((_DEC(_ea) + (_cur->imm * _Ai)) & _wm)); } _VM_NEXT();\n");
                    }
                } else {
                    if (!use_mask) {
                        sb_append_cstr(out, "{ size_t _off = _pc; uint64_t _ev; _VM_RD64(_ev); uint64_t _pm = _FV_PM(_off); uint64_t _d = _VM_DEC_U64_SW(_ev, _pm); _UNA_PREP_RAW(_ea); _UNA_SET_TOP(_WRAP(_UNWRAP(_ea) + _d)); } _VM_NEXT();\n");
                    } else {
                        sb_append_cstr(out, "{ size_t _off = _pc; uint64_t _ev; _VM_RD64(_ev); uint64_t _pm = _FV_PM(_off); uint64_t _d = _VM_DEC_U64_SW(_ev, _pm); _UNA_PREP_RAW(_ea); _UNA_SET_TOP(_ENC((_DEC(_ea) + (_d * _Ai)) & _wm)); } _VM_NEXT();\n");
                    }
                }
                break;
            case FPVM_MOD_IMM:
                if (use_vm_fast) {
                    sb_appendf(out,
                        "{ _UNA_PREP_RAW(_ea); uint64_t _a = _DEC(_ea); uint32_t _ml = _cur->meta; uint64_t _r; "
                        "if (_FV_LIKELY(_ml < 64u)) {\n"
                        "#if defined(__SIZEOF_INT128__)\n"
                        "__extension__ typedef unsigned __int128 _fv_u128_t;\n"
                        "uint64_t _c = _cur->imm ^ _dt_imask; uint64_t _m = _cur->imm2 ^ _dt_imask;\n"
                        "uint64_t _t = (uint64_t)(((_fv_u128_t)_a * (_fv_u128_t)_m) >> 64);\n"
                        "uint64_t _q = (_t + ((_a - _t) >> 1)) >> _ml; _r = _a - _q * _c;\n"
                        "#else\n"
                        "uint64_t _c = _cur->imm ^ _dt_imask; _r = _a %% _c;\n"
                        "#endif\n"
                        "} else if (_ml == 0xFFu) { _r = _a & (_cur->imm2 ^ _dt_imask); } else { _r = 0ULL; } "
                        "_UNA_SET_TOP(_ENC(_r%s)); } _VM_NEXT();\n", msuf);
                } else {
                    sb_appendf(out, "{ size_t _off = _pc; uint64_t _ev; _VM_RD64(_ev); uint64_t _pm = _FV_PM(_off); uint64_t _c = _VM_DEC_U64_SW(_ev, _pm); _UNA_PREP_RAW(_ea); uint64_t _a = _DEC(_ea); uint64_t _r = _c ? (((_c & (_c - 1ULL)) == 0ULL) ? (_a & (_c - 1ULL)) : (_a %% _c)) : 0ULL; _UNA_SET_TOP(_ENC(_r%s)); } _VM_NEXT();\n", msuf);
                }
                break;
            case FPVM_V2_OP_COUNT:
                if (use_vm_fast) {
                    sb_append_cstr(out, "{ if (_cur == _dt + _ni) goto _L_sentinel; _FV_ABORT(); }\n");
                } else {
                    sb_append_cstr(out, "{ if (_pc > _blen) goto _L_sentinel; _FV_ABORT(); }\n");
                }
                break;
            default: {
                uint64_t dk = fir_poly_splitmix64(&fctx->rng);
                sb_appendf(out, "{ _B = (_B ^ 0x%016llxULL) + _A; _FV_ABORT(); }\n", (unsigned long long)dk);
                break;
            }
        }
    }

#if FIR_VAR_VM_TOPOLOGY == 1
    sb_append_cstr(out,
        "        default: _FV_ABORT();\n"
        "        }\n"
        "    }\n"
        "    _L_sentinel:\n");
#else
    sb_append_cstr(out, "#if defined(__GNUC__) || defined(__clang__)\n");
    for (int dc = 0; dc < 8; dc++) {
        uint64_t dk = fir_poly_splitmix64(&fctx->rng);
        sb_appendf(out, "        _L_dc%d: { _B = (_B ^ 0x%016llxULL) + _A; _FV_ABORT(); }\n", dc, (unsigned long long)dk);
    }
    sb_append_cstr(out,
        "    _L_sentinel:\n"
        "#else\n"
        "        default: _FV_ABORT();\n"
        "        }\n"
        "    }\n"
        "    _L_sentinel:\n"
        "#endif\n");
#endif
    sb_append_cstr(out,
        "    _ret = (_ks0 ^ _ks1) + (_A ^ _B);\n");
    if (use_vm_fast) {
        sb_append_cstr(out,
            "#if defined(__GNUC__) || defined(__clang__)\n"
            "    __atomic_store_n(&_fc_lock, 0, __ATOMIC_RELEASE);\n"
            "#endif\n");
    } else if (use_kp) {
        sb_append_cstr(out, "    for (size_t _wi = 0u; _wi < 264u; _wi++) ((volatile uint8_t *)_kp)[_wi] = 0u;\n");
    }
    if (has_self_rec && nlocals > 0) {
        sb_appendf(out,
            "    for (uint32_t _fd = 0u; _fd < _fr_max; _fd++) {\n"
            "        for (int _fk = 0; _fk < %d; _fk++) ((volatile uint64_t *)_fr_loc[_fd])[_fk] = 0ULL;\n"
            "    }\n",
            nlocals);
    }
    sb_append_cstr(out,
        "    return _ret;\n"
        "    _L_end:\n"
        "    if (!_ret_ok) {\n"
        "        _ret = (_ks0 ^ _ks1) + (_A ^ _B);\n"
        "    }\n");
    if (!use_vm_fast && use_kp) {
        sb_append_cstr(out, "    for (size_t _wi = 0u; _wi < 264u; _wi++) ((volatile uint8_t *)_kp)[_wi] = 0u;\n");
    }
    if (has_self_rec && nlocals > 0) {
        sb_appendf(out,
            "    for (uint32_t _fd = 0u; _fd < _fr_max; _fd++) {\n"
            "        for (int _fk = 0; _fk < %d; _fk++) ((volatile uint64_t *)_fr_loc[_fd])[_fk] = 0ULL;\n"
            "    }\n",
            nlocals);
    }
    if (has_self_rec) {
        sb_append_cstr(out, "    #undef _FIR_SELF_MAX\n");
    }
    sb_append_cstr(out,
        "    #undef _SB\n"
        "    #undef _FV_ABORT\n"
        "    #undef _FV_LIKELY\n"
        "    #undef _FV_UNLIKELY\n"
        "    #undef _VM_OP_LBL\n"
        "    #undef _VM_NEXT\n"
        "    #undef _ST_END\n"
        "    #undef _TOS_SPILL\n"
        "    #undef _TOS_CLEAR\n"
        "    #undef _VM_DROP\n"
        "    #undef _VM_DUP\n"
        "    #undef _VM_SWAP\n"
        "    #undef _VM_OVER\n"
        "    #undef _VM_STMT_CAP\n"
        "    #undef _VM_ROT\n"
        "    #undef _BIN_PREP_RAW\n"
        "    #undef _BIN_PREP_DEC\n"
        "    #undef _BIN_PREP_BDEC\n"
        "    #undef _BIN_PREP_RD\n"
        "    #undef _BIN_SET_TOP\n"
        "    #undef _UNA_PREP_RAW\n"
        "    #undef _UNA_SET_TOP\n"
        "    #undef _VM_RD8\n"
        "    #undef _VM_RD16_LE\n"
        "    #undef _VM_RD32_LE\n"
        "    #undef _VM_RD64_LE\n"
        "    #undef _VM_RD16\n"
        "    #undef _VM_RD32\n"
        "    #undef _VM_RD64\n"
        "    #undef _VM_DEC_U64_SW\n"
        "    #undef _VM_PUSH_RAW\n"
        "    #undef _VM_PUSH\n"
        "    #undef _RAW_POP\n"
        "    #undef _DEC_POP\n"
        "    #undef _ENC\n"
        "    #undef _DEC\n"
        "    #undef _B_ENC\n"
        "    #undef _B_DEC\n"
        "    #undef _WRAP\n"
        "    #undef _UNWRAP\n"
        "    #undef _B_WRAP\n"
        "    #undef _B_UNWRAP\n"
        "    #undef _FV_PG_BASE\n"
        "    #undef _FV_PG\n"
        "    #undef _FV_KP_BASE\n"
        "    #undef _FV_KP\n"
        "    #undef _FV_KB\n"
        "    #undef _FV_B\n"
        "    #undef _FV_PM\n"
        "    return _ret;\n"
        "}\n");
    #undef _T1_SW_FOR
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
    FirPolyVmV2Ctx *shield,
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
            int is_loop_bound = (i + 1 < end && toks[i + 1].kind == JTOK_HBRACE);
            uint64_t v = is_loop_bound ? t->num : (t->num & word_mask);
            if (shield) {
                sb_append_cstr(out, "    FIR_PUSH(");
                jud_sb_append_masked_u64(out, shield, v);
                sb_append_cstr(out, ");\n");
            } else if (is_loop_bound) {
                sb_appendf(out, "    FIR_PUSH(0x%llxULL);\n",
                           (unsigned long long)v);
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
            if (t->hc_argc == 2 && (t->hc_id >= 20 && t->hc_id <= 23)) {
                char fop = (t->hc_id == 20) ? '+' : (t->hc_id == 21 ? '-' : (t->hc_id == 22 ? '*' : '/'));
                sb_appendf(out, "    { uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH(_fv_d2u(_fv_u2d(_a) %c _fv_u2d(_b))); }\n", fop);
                continue;
            }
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
            } else if (jtok_eq(t, "print_str")) {
                sb_append_cstr(out, "    { uint64_t _ps = FIR_POP(); const char *_s = (const char *)(uintptr_t)_ps; printf(\"%s\\n\", _s ? _s : \"\"); FIR_PUSH(0ULL); }\n");
            } else if (jtok_eq(t, "print_i64")) {
                sb_append_cstr(out, "    { uint64_t _pv = FIR_POP(); printf(\"%lld\\n\", (long long)(int64_t)_pv); FIR_PUSH(0ULL); }\n");
            } else if (jtok_eq(t, "print_f64")) {
                sb_append_cstr(out, "    { uint64_t _pv = FIR_POP(); printf(\"%.6g\\n\", _fv_u2d(_pv)); FIR_PUSH(0ULL); }\n");
            } else if (jtok_eq(t, "__fir_assert")) {
                sb_append_cstr(out, "    { uint64_t _al = FIR_POP(), _ac = FIR_POP(); if (!_ac) { fprintf(stderr, \"assertion failed at line %llu\\n\", (unsigned long long)_al); FIR_EXIT_NOW(1); } FIR_PUSH(0ULL); }\n");
            } else if (jtok_eq(t, "i64_lt")) {
                sb_append_cstr(out, "    { uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH(((int64_t)_a < (int64_t)_b) ? 1ULL : 0ULL); }\n");
            } else if (jtok_eq(t, "i64_le")) {
                sb_append_cstr(out, "    { uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH(((int64_t)_a <= (int64_t)_b) ? 1ULL : 0ULL); }\n");
            } else if (jtok_eq(t, "i64_gt")) {
                sb_append_cstr(out, "    { uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH(((int64_t)_a > (int64_t)_b) ? 1ULL : 0ULL); }\n");
            } else if (jtok_eq(t, "i64_ge")) {
                sb_append_cstr(out, "    { uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH(((int64_t)_a >= (int64_t)_b) ? 1ULL : 0ULL); }\n");
            } else if (jtok_eq(t, "i64_div")) {
                sb_appendf(out, "    { uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH(_fv_i64_div(_a, _b) & 0x%llxULL); }\n", (unsigned long long)word_mask);
            } else if (jtok_eq(t, "i64_mod")) {
                sb_appendf(out, "    { uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH(_fv_i64_mod(_a, _b) & 0x%llxULL); }\n", (unsigned long long)word_mask);
            } else if (jtok_eq(t, "i64_shr")) {
                sb_appendf(out, "    { uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH(_fv_i64_shr(_a, _b) & 0x%llxULL); }\n", (unsigned long long)word_mask);
            } else if (jtok_eq(t, "f64_add")) {
                sb_append_cstr(out, "    { uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH(_fv_d2u(_fv_u2d(_a) + _fv_u2d(_b))); }\n");
            } else if (jtok_eq(t, "f64_sub")) {
                sb_append_cstr(out, "    { uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH(_fv_d2u(_fv_u2d(_a) - _fv_u2d(_b))); }\n");
            } else if (jtok_eq(t, "f64_mul")) {
                sb_append_cstr(out, "    { uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH(_fv_d2u(_fv_u2d(_a) * _fv_u2d(_b))); }\n");
            } else if (jtok_eq(t, "f64_div")) {
                sb_append_cstr(out, "    { uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH(_fv_d2u(_fv_u2d(_a) / _fv_u2d(_b))); }\n");
            } else if (jtok_eq(t, "f64_neg")) {
                sb_append_cstr(out, "    { uint64_t _a = FIR_POP(); FIR_PUSH(_fv_d2u(-_fv_u2d(_a))); }\n");
            } else if (jtok_eq(t, "f64_eq")) {
                sb_append_cstr(out, "    { uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH((_fv_u2d(_a) == _fv_u2d(_b)) ? 1ULL : 0ULL); }\n");
            } else if (jtok_eq(t, "f64_ne")) {
                sb_append_cstr(out, "    { uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH((_fv_u2d(_a) != _fv_u2d(_b)) ? 1ULL : 0ULL); }\n");
            } else if (jtok_eq(t, "f64_lt")) {
                sb_append_cstr(out, "    { uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH((_fv_u2d(_a) < _fv_u2d(_b)) ? 1ULL : 0ULL); }\n");
            } else if (jtok_eq(t, "f64_le")) {
                sb_append_cstr(out, "    { uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH((_fv_u2d(_a) <= _fv_u2d(_b)) ? 1ULL : 0ULL); }\n");
            } else if (jtok_eq(t, "f64_gt")) {
                sb_append_cstr(out, "    { uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH((_fv_u2d(_a) > _fv_u2d(_b)) ? 1ULL : 0ULL); }\n");
            } else if (jtok_eq(t, "f64_ge")) {
                sb_append_cstr(out, "    { uint64_t _b = FIR_POP(), _a = FIR_POP(); FIR_PUSH((_fv_u2d(_a) >= _fv_u2d(_b)) ? 1ULL : 0ULL); }\n");
            } else if (jtok_eq(t, "i64_to_f64")) {
                sb_append_cstr(out, "    { uint64_t _a = FIR_POP(); FIR_PUSH(_fv_d2u((double)(int64_t)_a)); }\n");
            } else if (jtok_eq(t, "u64_to_f64")) {
                sb_append_cstr(out, "    { uint64_t _a = FIR_POP(); FIR_PUSH(_fv_d2u((double)_a)); }\n");
            } else if (jtok_eq(t, "f64_to_i64")) {
                sb_appendf(out, "    { uint64_t _a = FIR_POP(); FIR_PUSH(((uint64_t)(int64_t)_fv_u2d(_a)) & 0x%llxULL); }\n", (unsigned long long)word_mask);
            } else if (jtok_eq(t, "f64_to_u64")) {
                sb_appendf(out, "    { uint64_t _a = FIR_POP(); FIR_PUSH(((uint64_t)_fv_u2d(_a)) & 0x%llxULL); }\n", (unsigned long long)word_mask);
            } else if (jtok_eq(t, "bytes_new_u16")) {
                sb_append_cstr(out, "    { uint64_t _bn = FIR_POP(); FIR_PUSH(_fir_bytes_new(_bn)); }\n");
            } else if (jtok_eq(t, "bytes_get_u16")) {
                sb_appendf(out, "    { uint64_t _bi = FIR_POP(), _bh = FIR_POP(); FIR_PUSH(_fir_bytes_get(_bh, _bi, 0x%llxULL)); }\n", (unsigned long long)word_mask);
            } else if (jtok_eq(t, "bytes_set_u16")) {
                sb_appendf(out, "    { uint64_t _bv = FIR_POP(), _bi = FIR_POP(), _bh = FIR_POP(); FIR_PUSH(_fir_bytes_set(_bh, _bi, _bv, 0x%llxULL)); }\n", (unsigned long long)word_mask);
            } else if (jtok_eq(t, "bytes_len_u16")) {
                sb_appendf(out, "    { uint64_t _bh = FIR_POP(); FIR_PUSH(_fir_bytes_len(_bh, 0x%llxULL)); }\n", (unsigned long long)word_mask);
            } else if (jtok_eq(t, "bytes_free")) {
                sb_append_cstr(out, "    { uint64_t _bh = FIR_POP(); FIR_PUSH(_fir_bytes_free(_bh)); }\n");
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

    JFnInfo fns[512];
    int n_fns = 0;
    size_t top_start = 0, top_end = 0;

    while (pos < tv.count && tv.items[pos].kind != JTOK_EOF) {
        if (tv.items[pos].kind == JTOK_COLON_IDENT &&
            pos + 1 < tv.count && tv.items[pos + 1].kind == JTOK_OP &&
            jtok_eq(&tv.items[pos + 1], "<")) {
            if (n_fns >= 512) { free(tv.items); return 1; }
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

    int has_top = (top_end > top_start);
    uint8_t fn_shield[512];
    uint8_t top_shield = 0u;
    memset(fn_shield, 0, sizeof(fn_shield));

    FirPolyVmV2Ctx sctx;
    FirPolyVmV2Ctx *shield = NULL;
    uint64_t shield_guard_seed = isa_seed;
    uint64_t shield_k_ok = 0ULL;
    if (g_fir_shield_guard_on) {
        if (fir_shield_ensure_seed() != 0) {
            free(tv.items);
            return 1;
        }
        shield_guard_seed = isa_seed ^ fir_poly_vm_seed_from_bytes(g_fir_shield_seed);
        shield_k_ok = fir_shield_expected_seal(shield_guard_seed);
        fir_poly_vm_v2_ctx_init(&sctx, g_fir_shield_seed, (const uint8_t *)jud_src, jud_len);
        shield = &sctx;

        if (g_fir_only_csv && g_fir_exclude_csv) {
            fprintf(stderr, "error: --fir-only and --fir-exclude are mutually exclusive\n");
            free(tv.items);
            return 1;
        }
        if (g_fir_only_csv || g_fir_exclude_csv) {
            int is_only = (g_fir_only_csv != NULL);
            const char *csv = is_only ? g_fir_only_csv : g_fir_exclude_csv;
            const char *flag = is_only ? "--fir-only" : "--fir-exclude";
            if (!is_only) {
                for (int fi = 0; fi < n_fns; fi++) fn_shield[fi] = 1u;
                top_shield = has_top ? 1u : 0u;
            }
            const char *p = csv;
            for (;;) {
                const char *comma = strchr(p, ',');
                const char *s = p;
                const char *e = comma ? comma : (p + strlen(p));
                while (s < e && (*s == ' ' || *s == '\t')) s++;
                while (e > s && (e[-1] == ' ' || e[-1] == '\t')) e--;
                size_t tok_len = (size_t)(e - s);
                if (tok_len == 0u || tok_len >= 128u) {
                    fprintf(stderr, "error: %s contains an invalid or empty function name\n", flag);
                    free(tv.items);
                    return 1;
                }
                char name_buf[128];
                memcpy(name_buf, s, tok_len);
                name_buf[tok_len] = '\0';
                int matched = 0;
                for (int fi = 0; fi < n_fns; fi++) {
                    if (strcmp(fns[fi].name, name_buf) == 0) {
                        fn_shield[fi] = is_only ? 1u : 0u;
                        matched = 1;
                        break;
                    }
                }
                if (!matched && has_top && strcmp(name_buf, "__top") == 0) {
                    top_shield = is_only ? 1u : 0u;
                    matched = 1;
                }
                if (!matched) {
                    fprintf(stderr, "error: %s function '%s' not found in module\n", flag, name_buf);
                    free(tv.items);
                    return 1;
                }
                if (!comma) break;
                p = comma + 1;
            }
            int n_protected = top_shield ? 1 : 0;
            for (int fi = 0; fi < n_fns; fi++) {
                if (fn_shield[fi]) n_protected++;
            }
            if (n_protected == 0) {
                fprintf(stderr, "error: selective shielding leaves 0 functions protected\n");
                free(tv.items);
                return 1;
            }
        } else {
            for (int fi = 0; fi < n_fns; fi++) fn_shield[fi] = 1u;
            top_shield = has_top ? 1u : 0u;
        }
    }

#if FIR_VARIANT_ACTIVE
    sb_append_cstr(out, "/* Generated AOT module */\n#if defined(__linux__)\n#ifndef _GNU_SOURCE\n#define _GNU_SOURCE\n#endif\n#endif\n#ifndef _POSIX_C_SOURCE\n#define _POSIX_C_SOURCE 200809L\n#endif\n#ifndef _DEFAULT_SOURCE\n#define _DEFAULT_SOURCE\n#endif\n");
#else
    sb_append_cstr(out, "/* Generated by judecca-selfhost (Zero Rust AOT) */\n#if defined(__linux__)\n#ifndef _GNU_SOURCE\n#define _GNU_SOURCE\n#endif\n#endif\n#ifndef _POSIX_C_SOURCE\n#define _POSIX_C_SOURCE 200809L\n#endif\n#ifndef _DEFAULT_SOURCE\n#define _DEFAULT_SOURCE\n#endif\n");
#endif
    sb_append_cstr(out,
        "#include <stdint.h>\n"
        "#include <stdio.h>\n"
        "#include <stdlib.h>\n"
        "#include <string.h>\n"
        "#ifdef _WIN32\n"
        "#ifndef WIN32_LEAN_AND_MEAN\n"
        "#define WIN32_LEAN_AND_MEAN\n"
        "#endif\n"
        "#include <windows.h>\n"
        "#define FIR_EXIT_NOW(c) exit(c)\n"
        "#else\n"
        "#include <unistd.h>\n"
        "#define FIR_EXIT_NOW(c) _exit(c)\n"
        "#endif\n\n");
    sb_append_cstr(out,
        "#define FIR_STACK_CAP 1024\n"
        "#define FIR_PUSH(v) do { if (_sp >= FIR_STACK_CAP) { fprintf(stderr, \"fir: operand stack overflow\\n\"); FIR_EXIT_NOW(1); } _st[_sp++] = (uint64_t)(v); } while (0)\n"
        "#define FIR_POP() (_sp > 0 ? _st[--_sp] : 0ULL)\n\n");
    jud_emit_i64_f64_helpers_c(out, 0);

    int uses_bytes = 0;
    for (size_t ti = 0u; ti < tv.count; ti++) {
        if (tv.items[ti].kind == JTOK_COLON_IDENT &&
            (jtok_eq(&tv.items[ti], "bytes_new_u16") || jtok_eq(&tv.items[ti], "bytes_get_u16") ||
             jtok_eq(&tv.items[ti], "bytes_set_u16") || jtok_eq(&tv.items[ti], "bytes_len_u16") ||
             jtok_eq(&tv.items[ti], "bytes_free"))) {
            uses_bytes = 1;
            break;
        }
    }
    if (uses_bytes) {
        jud_emit_builtin_bytes_rt(out);
    }

    if (shield) {
        jud_emit_shield_preamble(out, shield_guard_seed, &shield->rng);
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
            "#if defined(__GNUC__) || defined(__clang__)\n"
            "__attribute__((unused))\n"
            "#endif\n"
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

    /* Verify compile-time call arities across all functions before codegen */
    for (int fi = 0; fi < n_fns; fi++) {
        if (jud_verify_call_arities(tv.items, fns[fi].body_start, fns[fi].body_end, fns, n_fns, fns[fi].name) != 0) {
            free(tv.items);
            return 1;
        }
    }
    if (has_top) {
        if (jud_verify_call_arities(tv.items, top_start, top_end, fns, n_fns, "__top") != 0) {
            free(tv.items);
            return 1;
        }
    }

    /* Identify shielded leaf helpers eligible for --vm-fast token-level inlining */
    uint8_t is_leaf_helper[512];
    memset(is_leaf_helper, 0, sizeof(is_leaf_helper));
    if (shield && fir_vm_fast_enabled()) {
        for (int gi = 0; gi < n_fns; gi++) {
            if (jud_fn_is_inlinable_leaf(tv.items, fns, n_fns, gi, fn_shield, entry_fn)) {
                is_leaf_helper[gi] = 1u;
            }
        }
    }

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
        JVmStrTab vmstrs;
        memset(&vmbc, 0, sizeof(vmbc));
        memset(&vmstrs, 0, sizeof(vmstrs));
        FirPolyVmFnCtx fctx;
        uint64_t bc_chk = 0ULL;
        int compiled_vm = 0;
        int fn_has_loop = 0;
        int fn_has_self_rec = 0;
        uint32_t fn_n_insns = 0u;
        int want_shield = (shield != NULL && fn_shield[fi] != 0u);
        JTokVec inl_tv;
        JStrArena inl_arena;
        memset(&inl_tv, 0, sizeof(inl_tv));
        memset(&inl_arena, 0, sizeof(inl_arena));
        if (want_shield) {
            fir_poly_vm_fn_ctx_init(&fctx, shield, (uint32_t)fi);
            if (fir_vm_fast_enabled()) {
                JNameSet inl_locals = locals;
                int did_inl = jud_inline_body_tokens(tv.items, fn->body_start, fn->body_end,
                                                     fns, n_fns, is_leaf_helper, &inl_locals,
                                                     &inl_tv, &inl_arena);
                if (did_inl) {
                    compiled_vm = jud_try_compile_body_vm(inl_tv.items, 0u, inl_tv.count,
                                                          fns, n_fns, &inl_locals, word_mask,
                                                          fn->has_ret, &fctx, &vmbc, &vmstrs, &bc_chk, NULL,
                                                          &fn_has_loop, &fn_has_self_rec, &fn_n_insns);
                    if (compiled_vm) locals = inl_locals;
                }
                if (!compiled_vm) {
                    free(inl_tv.items); inl_tv.items = NULL; inl_tv.count = 0u; inl_tv.cap = 0u;
                    jarena_free(&inl_arena);
                }
            }
            if (!compiled_vm) {
                fir_poly_vm_fn_ctx_init(&fctx, shield, (uint32_t)fi);
                compiled_vm = jud_try_compile_body_vm(tv.items, fn->body_start, fn->body_end,
                                                      fns, n_fns, &locals, word_mask,
                                                      fn->has_ret, &fctx, &vmbc, &vmstrs, &bc_chk, NULL,
                                                      &fn_has_loop, &fn_has_self_rec, &fn_n_insns);
            }
        }
        if (compiled_vm) {
            any_vm = 1;
            jud_emit_vm_bc_array(fdef_out, (uint32_t)fi, &vmbc);
            jud_emit_vm_v2_fn_runner(fdef_out, &fctx, bc_chk, shield_k_ok, vmbc.len, locals.count, word_mask, &vmstrs, fn_has_loop, fn_has_self_rec, fn->argc, fn_n_insns, uses_bytes);
            free(vmbc.data);
            free(vmstrs.items);
            free(inl_tv.items);
            jarena_free(&inl_arena);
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
                sb_appendf(fdef_out, "    %s_fv_run_%u(_va, %d);\n",
                           fn->has_ret ? "return " : "(void)",
                           (unsigned)fi, fn->argc);
            } else {
                sb_appendf(fdef_out, "    %s_fv_run_%u(NULL, 0);\n",
                           fn->has_ret ? "return " : "(void)",
                           (unsigned)fi);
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
        if (jud_emit_body_c99(tv.items, fn->body_start, fn->body_end, fns, n_fns, &locals, with_stdlib, word_mask, fn->has_ret, want_shield ? shield : NULL, fdef_out) != 0) {
            free(fn_defs.data);
            free(tv.items);
            return 1;
        }
        if (fn->has_ret) {
            sb_append_cstr(fdef_out, "    return (_sp > 0) ? _st[_sp - 1] : 0ULL;\n");
        }
        sb_append_cstr(fdef_out, "}\n\n");
    }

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
        JVmStrTab vmstrs;
        memset(&vmbc, 0, sizeof(vmbc));
        memset(&vmstrs, 0, sizeof(vmstrs));
        FirPolyVmFnCtx fctx;
        uint64_t bc_chk = 0ULL;
        int compiled_vm = 0;
        int top_has_loop = 0;
        int top_has_self_rec = 0;
        uint32_t top_n_insns = 0u;
        int want_top_shield = (shield != NULL && top_shield != 0u);
        if (want_top_shield) {
            fir_poly_vm_fn_ctx_init(&fctx, shield, (uint32_t)n_fns);
            compiled_vm = jud_try_compile_body_vm(tv.items, top_start, top_end,
                                                  fns, n_fns, &locals, word_mask,
                                                  1, &fctx, &vmbc, &vmstrs, &bc_chk, NULL,
                                                  &top_has_loop, &top_has_self_rec, &top_n_insns);
        }
        if (compiled_vm) {
            any_vm = 1;
            jud_emit_vm_bc_array(fdef_out, (uint32_t)n_fns, &vmbc);
            jud_emit_vm_v2_fn_runner(fdef_out, &fctx, bc_chk, shield_k_ok, vmbc.len, locals.count, word_mask, &vmstrs, top_has_loop, top_has_self_rec, 0, top_n_insns, uses_bytes);
            free(vmbc.data);
            free(vmstrs.items);
            sb_appendf(fdef_out,
                       "static uint64_t jfn___top(void) {\n"
                       "    return _fv_run_%u(NULL, 0);\n"
                       "}\n\n",
                       (unsigned)n_fns);
        } else {
            sb_append_cstr(fdef_out, "static uint64_t jfn___top(void) {\n    uint64_t _st[FIR_STACK_CAP];\n    int _sp = 0;\n");
            for (int k = 0; k < locals.count; k++) {
                sb_appendf(fdef_out, "    uint64_t v_%s = 0;\n", locals.names[k]);
            }
            if (jud_emit_body_c99(tv.items, top_start, top_end, fns, n_fns, &locals, with_stdlib, word_mask, 1, want_top_shield ? shield : NULL, fdef_out) != 0) {
                free(fn_defs.data);
                free(tv.items);
                return 1;
            }
            sb_append_cstr(fdef_out, "    return (_sp > 0) ? _st[_sp - 1] : 0ULL;\n}\n\n");
        }
    }

    if (shield) {
        if (any_vm) {
            jud_emit_shield_call_user(out, fns, n_fns);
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
static int g_fir_vm_fast_on = 0;
static int g_fir_wrap_every_op_on = 0;
static int g_fir_anti_step = 0;
static const char *g_fir_only_csv = NULL;
static const char *g_fir_exclude_csv = NULL;
static uint8_t g_fir_shield_seed[32];
static int g_fir_shield_seed_set = 0;

FIR_SM_MAYBE_UNUSED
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

FIR_SM_MAYBE_UNUSED
static int jud_requires_surface_norm(const char *in_path, const uint8_t *src, size_t len) {
#if FIR_VARIANT_ACTIVE
    if (jud_has_ext_ci(in_path, FIR_VAR_EXT) || jud_has_ext_ci(in_path, FIR_VAR_WASM_EXT) ||
        jud_has_ext_ci(in_path, FIR_VAR_SEAL_EXT)) {
        return 1;
    }
#endif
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
    }

    uint8_t *jud = NULL;
    size_t jud_len = 0;
    {
        FirSurfaceDiag sdiag;
        if (fir_surface_normalize_to_jud_any_size(in_path, src, src_len, &jud, &jud_len, &sdiag) != 0) {
            fir_surface_print_diag(in_path, &sdiag);
            free(src);
            return 1;
        }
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

/* =========================================================================
 * Enclave Compiler (`--fir-enclave`):
 *   Packs all pure zero-syscall functions into a `.firsrv` enclave bundle
 *   (canonical FirPolyVmOp 0..45 bytecode) and emits a standalone C11 client
 *   (`libc.so.6` only) with ZERO bytes of enclaved code/constants that executes
 *   enclaved functions remotely over the V3 binary X25519 AEAD RPC protocol.
 * ========================================================================= */

static int fir_enclave_host_is_safe(const char *host) {
    if (!host || !host[0]) return 0;
    for (const char *p = host; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (c < 0x21u || c >= 0x7Fu || c == '"' || c == '\\') return 0;
    }
    return 1;
}

static void fir_enclave_emit_u8_array(StrBuf *sb, const char *name, const uint8_t *data, size_t len) {
    sb_appendf(sb, "static const uint8_t %s[%zu] = {\n", name, len);
    for (size_t i = 0; i < len; i++) {
        if ((i & 7u) == 0u) sb_append_cstr(sb, "    ");
        sb_appendf(sb, "0x%02xu%s", (unsigned)data[i],
                   (i + 1u == len) ? "\n" : (((i & 7u) == 7u) ? ",\n" : ", "));
    }
    sb_append_cstr(sb, "};\n");
}

FIR_X25519_MAYBE_UNUSED
static int fir_compile_enclave_bundle(
    const char *in_path,
    const char *out_firsrv,
    const char *out_client_c,
    const uint8_t bin_id[32],
    const char *server_host,
    int server_port,
    const uint8_t server_pub[32],
    int print_result,
    const char *export_csv,
    const uint8_t *sign_key
) {
    if (!in_path || !in_path[0] || !out_firsrv || !out_firsrv[0] ||
        !out_client_c || !out_client_c[0] || !bin_id || !server_pub ||
        !fir_enclave_host_is_safe(server_host) ||
        server_port < 1 || server_port > 65535) {
        fprintf(stderr, "fir-enclave: invalid arguments\n");
        return -1;
    }

    size_t src_len = 0;
    uint8_t *src = read_entire_file(in_path, &src_len);
    if (!src) {
        fprintf(stderr, "fir-enclave: failed to read %s\n", in_path);
        return -1;
    }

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
    }

    uint8_t *jud = NULL;
    size_t jud_len = 0;
    {
        FirSurfaceDiag sdiag;
        if (fir_surface_normalize_to_jud_any_size(in_path, src, src_len, &jud, &jud_len, &sdiag) != 0) {
            fir_surface_print_diag(in_path, &sdiag);
            free(src);
            return -1;
        }
    }
    free(src);

    JTokVec tv;
    if (jud_tokenize((const char *)jud, jud_len, &tv) != 0) {
        fprintf(stderr, "fir-enclave: tokenization failed for %s\n", in_path);
        free(jud);
        return -1;
    }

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

    JFnInfo fns[512];
    int n_fns = 0;
    size_t top_start = 0, top_end = 0;

    while (pos < tv.count && tv.items[pos].kind != JTOK_EOF) {
        if (tv.items[pos].kind == JTOK_COLON_IDENT &&
            pos + 1 < tv.count && tv.items[pos + 1].kind == JTOK_OP &&
            jtok_eq(&tv.items[pos + 1], "<")) {
            if (n_fns >= 512) {
                fprintf(stderr, "fir-enclave: too many functions (max 512)\n");
                free(tv.items);
                free(jud);
                return -1;
            }
            JFnInfo *fn = &fns[n_fns++];
            memset(fn, 0, sizeof(*fn));
            size_t nl = tv.items[pos].len < 127 ? tv.items[pos].len : 127;
            memcpy(fn->name, tv.items[pos].ptr, nl);
            fn->name[nl] = '\0';
            pos += 2;
            while (pos < tv.count && !(tv.items[pos].kind == JTOK_OP && jtok_eq(&tv.items[pos], ">"))) {
                if (tv.items[pos].kind == JTOK_IDENT) {
                    if (fn->argc >= 16) {
                        fprintf(stderr, "fir-enclave: function '%s' exceeds max 16 parameters\n", fn->name);
                        free(tv.items);
                        free(jud);
                        return -1;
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
                fprintf(stderr, "fir-enclave: expected '{' for function %s\n", fn->name);
                free(tv.items);
                free(jud);
                return -1;
            }
            pos++;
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

    int has_top = (top_end > top_start);
    int total_slots = n_fns + (has_top ? 1 : 0);

    JNameSet *slot_locals = (JNameSet *)calloc((size_t)(total_slots ? total_slots : 1), sizeof(JNameSet));
    JVmBuf *slot_bc = (JVmBuf *)calloc((size_t)(total_slots ? total_slots : 1), sizeof(JVmBuf));
    uint8_t *slot_called = (uint8_t *)calloc((size_t)(total_slots ? total_slots : 1) * 128u, sizeof(uint8_t));
    uint8_t slot_elig[129];
    memset(slot_elig, 0, sizeof(slot_elig));
    int rc = -1;
    uint8_t *bc_blob = NULL;
    StrBuf client_tail;
    sb_init(&client_tail);

    if (!slot_locals || !slot_bc || !slot_called) {
        fprintf(stderr, "fir-enclave: out of memory\n");
        goto cleanup;
    }

    /* Collect locals and attempt canonical pure-VM compilation for every function */
    for (int fi = 0; fi < total_slots; fi++) {
        int is_top = (fi == n_fns);
        size_t bstart = is_top ? top_start : fns[fi].body_start;
        size_t bend = is_top ? top_end : fns[fi].body_end;
        int argc = is_top ? 0 : fns[fi].argc;
        int has_ret = is_top ? 1 : fns[fi].has_ret;

        if (!is_top) {
            for (int k = 0; k < fns[fi].argc; k++) {
                if (jns_add(&slot_locals[fi], fns[fi].params[k], strlen(fns[fi].params[k])) != 0) {
                    fprintf(stderr, "fir-enclave: too many locals in function %s\n", fns[fi].name);
                    goto cleanup;
                }
            }
        }
        for (size_t i = bstart; i + 2 < bend; i++) {
            if (tv.items[i].kind == JTOK_LBRACK &&
                tv.items[i + 1].kind == JTOK_IDENT &&
                tv.items[i + 2].kind == JTOK_DCOLON) {
                if (jns_add(&slot_locals[fi], tv.items[i + 1].ptr, tv.items[i + 1].len) != 0) {
                    fprintf(stderr, "fir-enclave: too many locals\n");
                    goto cleanup;
                }
            }
        }

        if (argc <= (int)FIR_ENCLAVE_MAX_ARGS &&
            slot_locals[fi].count <= (int)FIR_ENCLAVE_MAX_LOCALS) {
            if (jud_try_compile_body_vm(tv.items, bstart, bend, fns, n_fns,
                                        &slot_locals[fi], word_mask, has_ret,
                                        NULL, &slot_bc[fi], NULL, NULL,
                                        slot_called + (size_t)fi * 128u, NULL, NULL, NULL)) {
                slot_elig[fi] = 1u;
            }
        }
    }

    /* Fixed-point pruning: an enclaved function may only call other enclaved functions */
    for (;;) {
        int changed = 0;
        for (int fi = 0; fi < total_slots; fi++) {
            if (!slot_elig[fi]) continue;
            const uint8_t *callees = slot_called + (size_t)fi * 128u;
            for (int cj = 0; cj < n_fns; cj++) {
                if (callees[cj] && !slot_elig[cj]) {
                    slot_elig[fi] = 0u;
                    changed = 1;
                    break;
                }
            }
        }
        if (!changed) break;
    }

    FirEnclaveFn enc_fns[129];
    memset(enc_fns, 0, sizeof(enc_fns));
    uint32_t enc_count = 0u;
    size_t bc_total = 0u;
    for (int fi = 0; fi < total_slots; fi++) {
        if (!slot_elig[fi]) continue;
        if (bc_total > FIR_ENCLAVE_MAX_FILE_SIZE ||
            slot_bc[fi].len > FIR_ENCLAVE_MAX_FILE_SIZE - bc_total) {
            fprintf(stderr, "fir-enclave: enclave bytecode exceeds size limit\n");
            goto cleanup;
        }
        int is_top = (fi == n_fns);
        enc_fns[enc_count].fn_id = (uint32_t)fi;
        enc_fns[enc_count].nargs = (uint16_t)(is_top ? 0 : fns[fi].argc);
        enc_fns[enc_count].nlocals = (uint16_t)slot_locals[fi].count;
        enc_fns[enc_count].bc_off = (uint32_t)bc_total;
        enc_fns[enc_count].bc_len = (uint32_t)slot_bc[fi].len;
        enc_fns[enc_count].flags = 0u;
        bc_total += slot_bc[fi].len;
        enc_count++;
    }

    if (enc_count == 0u) {
        fprintf(stderr, "fir-enclave: no pure enclave-eligible functions found in %s\n", in_path);
        goto cleanup;
    }

    /* Assign public export allowlist flags (all functions start private: flags = 0) */
    if (export_csv != NULL && export_csv[0] != '\0') {
        const char *p = export_csv;
        while (*p != '\0') {
            const char *seg_start = p;
            while (*p != '\0' && *p != ',') p++;
            const char *seg_end = p;
            if (*p == ',') p++;

            while (seg_start < seg_end &&
                   (*seg_start == ' ' || *seg_start == '\t' ||
                    *seg_start == '\r' || *seg_start == '\n')) {
                seg_start++;
            }
            while (seg_end > seg_start &&
                   (seg_end[-1] == ' ' || seg_end[-1] == '\t' ||
                    seg_end[-1] == '\r' || seg_end[-1] == '\n')) {
                seg_end--;
            }
            size_t nlen = (size_t)(seg_end - seg_start);
            if (nlen == 0u) continue;

            int matched = 0;
            for (uint32_t k = 0; k < enc_count; k++) {
                uint32_t fi = enc_fns[k].fn_id;
                const char *fname = (fi == (uint32_t)n_fns) ? "__top" : fns[fi].name;
                if (strlen(fname) == nlen && memcmp(fname, seg_start, nlen) == 0) {
                    enc_fns[k].flags |= FIR_ENCLAVE_FLAG_PUBLIC;
                    matched = 1;
                    break;
                }
            }
            if (!matched) {
                fprintf(stderr, "fir-enclave: export function '%.*s' is not an enclaved function\n",
                        (int)nlen, seg_start);
                goto cleanup;
            }
        }
    } else {
        int main_idx = -1;
        for (int fi = 0; fi < n_fns; fi++) {
            if (strcmp(fns[fi].name, "main") == 0) {
                main_idx = fi;
                break;
            }
        }
        int main_elig = (main_idx >= 0 && slot_elig[main_idx]) ? 1 : 0;
        int top_elig = (has_top && slot_elig[n_fns]) ? 1 : 0;

        if ((has_top && top_elig) || (!has_top && main_elig)) {
            for (uint32_t k = 0; k < enc_count; k++) {
                uint32_t fi = enc_fns[k].fn_id;
                if ((top_elig && fi == (uint32_t)n_fns) ||
                    (main_elig && fi == (uint32_t)main_idx)) {
                    enc_fns[k].flags |= FIR_ENCLAVE_FLAG_PUBLIC;
                }
            }
        } else {
            uint8_t client_called[129];
            memset(client_called, 0, sizeof(client_called));
            for (int fi = 0; fi < total_slots; fi++) {
                if (slot_elig[fi]) continue;
                int is_top = (fi == n_fns);
                size_t bstart = is_top ? top_start : fns[fi].body_start;
                size_t bend = is_top ? top_end : fns[fi].body_end;
                for (size_t ti = bstart; ti < bend; ti++) {
                    const JTok *tok = &tv.items[ti];
                    if (tok->kind != JTOK_COLON_IDENT) continue;
                    if (jtok_eq(tok, "and") || jtok_eq(tok, "or") || jtok_eq(tok, "not") ||
                        jtok_eq(tok, "drop") || jtok_eq(tok, "dup") || jtok_eq(tok, "swap") ||
                        jtok_eq(tok, "break") || jtok_eq(tok, "continue") || jtok_eq(tok, "return")) {
                        continue;
                    }
                    for (int cj = 0; cj < n_fns; cj++) {
                        if (strlen(fns[cj].name) == tok->len &&
                            memcmp(fns[cj].name, tok->ptr, tok->len) == 0) {
                            if (slot_elig[cj]) client_called[cj] = 1u;
                            break;
                        }
                    }
                }
            }
            uint32_t marked = 0u;
            for (uint32_t k = 0; k < enc_count; k++) {
                uint32_t fi = enc_fns[k].fn_id;
                if (fi < (uint32_t)n_fns && client_called[fi]) {
                    enc_fns[k].flags |= FIR_ENCLAVE_FLAG_PUBLIC;
                    marked++;
                }
            }
            if (marked == 0u && !has_top && main_idx < 0 && n_fns > 0 && slot_elig[n_fns - 1]) {
                for (uint32_t k = 0; k < enc_count; k++) {
                    if (enc_fns[k].fn_id == (uint32_t)(n_fns - 1)) {
                        enc_fns[k].flags |= FIR_ENCLAVE_FLAG_PUBLIC;
                        break;
                    }
                }
            }
        }
    }

    uint32_t pub_count = 0u;
    for (uint32_t k = 0; k < enc_count; k++) {
        if ((enc_fns[k].flags & FIR_ENCLAVE_FLAG_PUBLIC) != 0u) pub_count++;
    }
    if (export_csv != NULL && export_csv[0] != '\0' && pub_count == 0u) {
        fprintf(stderr, "fir-enclave: export list selected no public functions\n");
        goto cleanup;
    }

    bc_blob = (uint8_t *)malloc(bc_total ? bc_total : 1u);
    if (!bc_blob) {
        fprintf(stderr, "fir-enclave: out of memory allocating bytecode blob\n");
        goto cleanup;
    }
    for (uint32_t k = 0; k < enc_count; k++) {
        uint32_t fi = enc_fns[k].fn_id;
        if (slot_bc[fi].len > 0u) {
            memcpy(bc_blob + enc_fns[k].bc_off, slot_bc[fi].data, slot_bc[fi].len);
        }
    }

    if (fir_enclave_write_file(out_firsrv, bin_id, enc_fns, enc_count, bc_blob, bc_total, sign_key) != 0) {
        fprintf(stderr, "fir-enclave: failed writing enclave bundle %s\n", out_firsrv);
        goto cleanup;
    }

    char bin_id_hex[65];
    static const char hex_digits[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        bin_id_hex[i * 2]     = hex_digits[(bin_id[i] >> 4) & 0xFu];
        bin_id_hex[i * 2 + 1] = hex_digits[bin_id[i] & 0xFu];
    }
    bin_id_hex[64] = '\0';
    fprintf(stderr, "enclave bundle: %s (%u functions, %u public, %s, bin_id=%s)\n",
            out_firsrv, (unsigned)enc_count, (unsigned)pub_count,
            sign_key ? "signed=v3" : "unsigned=v2", bin_id_hex);

    /* Build standalone C11 client tail (after fir_emit_x25519_aead_c) */
    sb_append_cstr(&client_tail, "\n");
    fir_enclave_emit_u8_array(&client_tail, "_FIR_ENC_BIN_ID", bin_id, 32u);
    fir_enclave_emit_u8_array(&client_tail, "_FIR_ENC_SRV_PUB", server_pub, 32u);
    sb_appendf(&client_tail, "static const char _FIR_ENC_HOST[] = \"%s\";\n", server_host);
    sb_appendf(&client_tail, "static const int _FIR_ENC_PORT = %d;\n\n", server_port);

    sb_append_cstr(&client_tail,
        "static int _fir_enc_write_all(int fd, const uint8_t *buf, size_t len) {\n"
        "    size_t sent = 0u;\n"
        "    while (sent < len) {\n"
        "        ssize_t n = send(fd, buf + sent, len - sent, 0);\n"
        "        if (n < 0) {\n"
        "            if (errno == EINTR) continue;\n"
        "            return -1;\n"
        "        }\n"
        "        if (n == 0) return -1;\n"
        "        sent += (size_t)n;\n"
        "    }\n"
        "    return 0;\n"
        "}\n\n"
        "static int _fir_enc_read_all(int fd, uint8_t *buf, size_t len) {\n"
        "    size_t got = 0u;\n"
        "    while (got < len) {\n"
        "        ssize_t n = recv(fd, buf + got, len - got, 0);\n"
        "        if (n < 0) {\n"
        "            if (errno == EINTR) continue;\n"
        "            return -1;\n"
        "        }\n"
        "        if (n == 0) return -1;\n"
        "        got += (size_t)n;\n"
        "    }\n"
        "    return 0;\n"
        "}\n\n"
        "static int _fir_enc_connect(void) {\n"
        "    char port_s[16];\n"
        "    snprintf(port_s, sizeof(port_s), \"%d\", _FIR_ENC_PORT);\n"
        "    struct addrinfo hints;\n"
        "    memset(&hints, 0, sizeof(hints));\n"
        "    hints.ai_family = AF_UNSPEC;\n"
        "    hints.ai_socktype = SOCK_STREAM;\n"
        "    struct addrinfo *res = NULL;\n"
        "    if (getaddrinfo(_FIR_ENC_HOST, port_s, &hints, &res) != 0 || !res) {\n"
        "        return -1;\n"
        "    }\n"
        "    int fd = -1;\n"
        "    for (struct addrinfo *rp = res; rp != NULL; rp = rp->ai_next) {\n"
        "        fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);\n"
        "        if (fd < 0) continue;\n"
        "        struct timeval tv;\n"
        "        tv.tv_sec = 5;\n"
        "        tv.tv_usec = 0;\n"
        "        (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));\n"
        "        (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));\n"
        "        if (connect(fd, rp->ai_addr, rp->ai_addrlen) == 0) break;\n"
        "        close(fd);\n"
        "        fd = -1;\n"
        "    }\n"
        "    freeaddrinfo(res);\n"
        "    return fd;\n"
        "}\n\n"
        "static uint64_t _fir_enclave_rpc(uint32_t fn_id, const uint64_t *args, uint32_t nargs) {\n"
        "    const char *tok = getenv(\"FIR_USER_TOKEN\");\n"
        "    if (!tok || tok[0] == '\\0') {\n"
        "        fprintf(stderr, \"fir-enclave: FIR_USER_TOKEN is not set\\n\");\n"
        "        _exit(5);\n"
        "    }\n"
        "    size_t tok_len = strlen(tok);\n"
        "    if (tok_len > 256u) {\n"
        "        fprintf(stderr, \"fir-enclave: FIR_USER_TOKEN exceeds 256 bytes\\n\");\n"
        "        _exit(5);\n"
        "    }\n"
        "    if (nargs > 8u || (nargs > 0u && !args)) {\n"
        "        fprintf(stderr, \"fir-enclave: invalid RPC argument count\\n\");\n"
        "        _exit(5);\n"
        "    }\n"
        "    int fd = _fir_enc_connect();\n"
        "    if (fd < 0) {\n"
        "        fprintf(stderr, \"fir-enclave: failed to connect to enclave server %s:%d\\n\", _FIR_ENC_HOST, _FIR_ENC_PORT);\n"
        "        _exit(5);\n"
        "    }\n"
        "    uint8_t e_priv[32], e_pub[32], ss[32], okm[64], nonce[12];\n"
        "    uint8_t info[80], aad_req[37], aad_rsp[37];\n"
        "    uint8_t pt[512], ct[512], tag[32], frame[640];\n"
        "    uint8_t rhdr[4], rbuf[512], rpt[512];\n"
        "    memset(e_priv, 0, sizeof(e_priv));\n"
        "    memset(e_pub, 0, sizeof(e_pub));\n"
        "    memset(ss, 0, sizeof(ss));\n"
        "    memset(okm, 0, sizeof(okm));\n"
        "    memset(nonce, 0, sizeof(nonce));\n"
        "    memset(pt, 0, sizeof(pt));\n"
        "    memset(rpt, 0, sizeof(rpt));\n"
        "    int ok = 0;\n"
        "    uint64_t ret = 0ULL;\n"
        "    do {\n"
        "        if (_fx_urandom(e_priv, 32u) != 0) break;\n"
        "        _fx_x25519_public(e_pub, e_priv);\n"
        "        _fx_x25519(ss, e_priv, _FIR_ENC_SRV_PUB);\n"
        "        if (_fx_x25519_is_zero(ss)) break;\n"
    );
    {
        uint8_t _vl[16];
        fir_var_link_v3_label(_vl);
        sb_appendf(&client_tail,
            "        static const uint8_t v3_lbl[16] = { %u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u };\n",
            _vl[0],_vl[1],_vl[2],_vl[3],_vl[4],_vl[5],_vl[6],_vl[7],
            _vl[8],_vl[9],_vl[10],_vl[11],_vl[12],_vl[13],_vl[14],_vl[15]);
    }
    sb_append_cstr(&client_tail,
        "        memcpy(info, v3_lbl, 16u);\n"
        "        memcpy(info + 16u, e_pub, 32u);\n"
        "        memcpy(info + 48u, _FIR_ENC_SRV_PUB, 32u);\n"
        "        _fx_hkdf(ss, 32u, NULL, 0u, info, 80u, okm, 64u);\n"
        "        size_t off = 0u;\n"
        "        pt[off++] = 0x02u;\n"
        "        memcpy(pt + off, _FIR_ENC_BIN_ID, 32u); off += 32u;\n"
        "        pt[off++] = (uint8_t)(tok_len & 0xFFu);\n"
        "        pt[off++] = (uint8_t)((tok_len >> 8) & 0xFFu);\n"
        "        memcpy(pt + off, tok, tok_len); off += tok_len;\n"
        "        pt[off++] = (uint8_t)(fn_id & 0xFFu);\n"
        "        pt[off++] = (uint8_t)((fn_id >> 8) & 0xFFu);\n"
        "        pt[off++] = (uint8_t)((fn_id >> 16) & 0xFFu);\n"
        "        pt[off++] = (uint8_t)((fn_id >> 24) & 0xFFu);\n"
        "        pt[off++] = (uint8_t)nargs;\n"
        "        for (uint32_t i = 0; i < nargs; i++) {\n"
        "            uint64_t v = args[i];\n"
        "            for (unsigned b = 0; b < 8u; b++) {\n"
        "                pt[off++] = (uint8_t)((v >> (b * 8u)) & 0xFFu);\n"
        "            }\n"
        "        }\n"
        "        size_t pt_len = off;\n"
        "        if (_fx_urandom(nonce, 12u) != 0) break;\n"
        "        memcpy(aad_req, \"F3REQ\", 5u);\n"
        "        memcpy(aad_req + 5u, e_pub, 32u);\n"
        "        if (_fx_aead_seal(okm, nonce, aad_req, 37u, pt, pt_len, ct, tag) != 0) break;\n"
        "        size_t body_len = 32u + 12u + pt_len + 32u;\n"
        "        if (body_len > 65535u || 4u + body_len > sizeof(frame)) break;\n"
        "        frame[0] = (uint8_t)'F';\n"
        "        frame[1] = (uint8_t)'3';\n"
        "        frame[2] = (uint8_t)((body_len >> 8) & 0xFFu);\n"
        "        frame[3] = (uint8_t)(body_len & 0xFFu);\n"
        "        memcpy(frame + 4u, e_pub, 32u);\n"
        "        memcpy(frame + 36u, nonce, 12u);\n"
        "        memcpy(frame + 48u, ct, pt_len);\n"
        "        memcpy(frame + 48u + pt_len, tag, 32u);\n"
        "        if (_fir_enc_write_all(fd, frame, 4u + body_len) != 0) break;\n"
        "        if (_fir_enc_read_all(fd, rhdr, 4u) != 0) break;\n"
        "        if (rhdr[0] != (uint8_t)'F' || rhdr[1] != (uint8_t)'3') break;\n"
        "        size_t rlen = ((size_t)rhdr[2] << 8) | (size_t)rhdr[3];\n"
        "        if (rlen < 44u || rlen > sizeof(rbuf)) break;\n"
        "        if (_fir_enc_read_all(fd, rbuf, rlen) != 0) break;\n"
        "        const uint8_t *rnonce = rbuf;\n"
        "        size_t rct_len = rlen - 44u;\n"
        "        const uint8_t *rct = rbuf + 12u;\n"
        "        const uint8_t *rtag = rbuf + 12u + rct_len;\n"
        "        memcpy(aad_rsp, \"F3RSP\", 5u);\n"
        "        memcpy(aad_rsp + 5u, e_pub, 32u);\n"
        "        if (_fx_aead_open(okm + 32u, rnonce, aad_rsp, 37u, rct, rct_len, rtag, rpt) != 0) break;\n"
        "        if (rct_len != 9u || rpt[0] != 0x00u) break;\n"
        "        ret = 0ULL;\n"
        "        for (unsigned b = 0; b < 8u; b++) {\n"
        "            ret |= ((uint64_t)rpt[1u + b] << (b * 8u));\n"
        "        }\n"
        "        ok = 1;\n"
        "    } while (0);\n"
        "    _fx_memzero(e_priv, sizeof(e_priv));\n"
        "    _fx_memzero(ss, sizeof(ss));\n"
        "    _fx_memzero(okm, sizeof(okm));\n"
        "    _fx_memzero(pt, sizeof(pt));\n"
        "    _fx_memzero(rpt, sizeof(rpt));\n"
        "    _fx_memzero(info, sizeof(info));\n"
        "    _fx_memzero(aad_req, sizeof(aad_req));\n"
        "    _fx_memzero(aad_rsp, sizeof(aad_rsp));\n"
        "    close(fd);\n"
        "    if (!ok) {\n"
        "        fprintf(stderr, \"fir-enclave: enclave RPC failed or unauthorized\\n\");\n"
        "        _exit(5);\n"
        "    }\n"
        "    return ret;\n"
        "}\n\n"
        "#define FIR_STACK_CAP 1024\n"
        "#define FIR_PUSH(v) do { if (_sp >= FIR_STACK_CAP) { fprintf(stderr, \"fir: operand stack overflow\\n\"); _exit(1); } _st[_sp++] = (uint64_t)(v); } while (0)\n"
        "#define FIR_POP() (_sp > 0 ? _st[--_sp] : 0ULL)\n\n"
        "_FX_UNUSED static uint64_t fir_hostcall_vm(uint8_t id, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4) {\n"
        "    (void)id; (void)a0; (void)a1; (void)a2; (void)a3; (void)a4; return 0ULL;\n"
        "}\n\n");

    /* Forward declarations */
    for (int fi = 0; fi < n_fns; fi++) {
        const JFnInfo *fn = &fns[fi];
        sb_appendf(&client_tail, "_FX_UNUSED static %s jfn_%s(", fn->has_ret ? "uint64_t" : "void", fn->name);
        if (fn->argc == 0) sb_append_cstr(&client_tail, "void");
        for (int k = 0; k < fn->argc; k++) {
            if (k > 0) sb_append_cstr(&client_tail, ", ");
            sb_appendf(&client_tail, "uint64_t v_%s", fn->params[k]);
        }
        sb_append_cstr(&client_tail, ");\n");
    }
    if (has_top) {
        sb_append_cstr(&client_tail, "_FX_UNUSED static uint64_t jfn___top(void);\n");
    }
    sb_append_cstr(&client_tail, "\n");

    /* Emit RPC wrappers for enclaved functions, and plain C99 bodies for non-enclaved functions */
    for (int fi = 0; fi < n_fns; fi++) {
        const JFnInfo *fn = &fns[fi];
        sb_appendf(&client_tail, "_FX_UNUSED static %s jfn_%s(", fn->has_ret ? "uint64_t" : "void", fn->name);
        if (fn->argc == 0) sb_append_cstr(&client_tail, "void");
        for (int k = 0; k < fn->argc; k++) {
            if (k > 0) sb_append_cstr(&client_tail, ", ");
            sb_appendf(&client_tail, "uint64_t v_%s", fn->params[k]);
        }
        sb_append_cstr(&client_tail, ") {\n");

        if (slot_elig[fi]) {
            if (fn->argc > 0) {
                sb_appendf(&client_tail, "    const uint64_t _ea[%d] = { ", fn->argc);
                for (int k = 0; k < fn->argc; k++) {
                    if (k > 0) sb_append_cstr(&client_tail, ", ");
                    sb_appendf(&client_tail, "v_%s", fn->params[k]);
                }
                sb_append_cstr(&client_tail, " };\n");
                sb_appendf(&client_tail, "    %s_fir_enclave_rpc(%uu, _ea, %uu);\n",
                           fn->has_ret ? "return " : "(void)",
                           (unsigned)fi, (unsigned)fn->argc);
            } else {
                sb_appendf(&client_tail, "    %s_fir_enclave_rpc(%uu, NULL, 0u);\n",
                           fn->has_ret ? "return " : "(void)",
                           (unsigned)fi);
            }
            sb_append_cstr(&client_tail, "}\n\n");
        } else {
            sb_append_cstr(&client_tail, "    uint64_t _st[FIR_STACK_CAP];\n    int _sp = 0;\n");
            for (int k = fn->argc; k < slot_locals[fi].count; k++) {
                sb_appendf(&client_tail, "    uint64_t v_%s = 0;\n", slot_locals[fi].names[k]);
            }
            if (jud_emit_body_c99(tv.items, fn->body_start, fn->body_end,
                                  fns, n_fns, &slot_locals[fi], 0, word_mask,
                                  fn->has_ret, NULL, &client_tail) != 0) {
                fprintf(stderr, "fir-enclave: failed emitting non-enclaved function %s\n", fn->name);
                goto cleanup;
            }
            if (fn->has_ret) {
                sb_append_cstr(&client_tail, "    return (_sp > 0) ? _st[_sp - 1] : 0ULL;\n");
            }
            sb_append_cstr(&client_tail, "}\n\n");
        }
    }

    if (has_top) {
        sb_append_cstr(&client_tail, "_FX_UNUSED static uint64_t jfn___top(void) {\n");
        if (slot_elig[n_fns]) {
            sb_appendf(&client_tail, "    return _fir_enclave_rpc(%uu, NULL, 0u);\n}\n\n", (unsigned)n_fns);
        } else {
            sb_append_cstr(&client_tail, "    uint64_t _st[FIR_STACK_CAP];\n    int _sp = 0;\n");
            for (int k = 0; k < slot_locals[n_fns].count; k++) {
                sb_appendf(&client_tail, "    uint64_t v_%s = 0;\n", slot_locals[n_fns].names[k]);
            }
            if (jud_emit_body_c99(tv.items, top_start, top_end,
                                  fns, n_fns, &slot_locals[n_fns], 0, word_mask,
                                  1, NULL, &client_tail) != 0) {
                fprintf(stderr, "fir-enclave: failed emitting top-level body\n");
                goto cleanup;
            }
            sb_append_cstr(&client_tail, "    return (_sp > 0) ? _st[_sp - 1] : 0ULL;\n}\n\n");
        }
    }

    /* Resolve entry function */
    int chosen_idx = -1;
    const char *chosen_name = NULL;
    int chosen_has_ret = 1;
    if (has_top) {
        chosen_idx = n_fns;
        chosen_name = "__top";
        chosen_has_ret = 1;
    } else {
        for (int fi = 0; fi < n_fns; fi++) {
            if (strcmp(fns[fi].name, "main") == 0) {
                chosen_idx = fi;
                chosen_name = fns[fi].name;
                chosen_has_ret = fns[fi].has_ret;
                break;
            }
        }
        if (chosen_idx < 0 && n_fns > 0) {
            chosen_idx = n_fns - 1;
            chosen_name = fns[chosen_idx].name;
            chosen_has_ret = fns[chosen_idx].has_ret;
        }
    }

    sb_append_cstr(&client_tail, "int main(void) {\n");
    if (chosen_idx >= 0) {
        if (slot_elig[chosen_idx]) {
            if (chosen_has_ret) {
                sb_appendf(&client_tail, "    uint64_t ret = _fir_enclave_rpc(%uu, NULL, 0u);\n", (unsigned)chosen_idx);
                if (print_result) {
                    sb_append_cstr(&client_tail, "    printf(\"%llu\\n\", (unsigned long long)ret);\n    return 0;\n");
                } else {
                    sb_append_cstr(&client_tail, "    return (int)(ret & 0xFFULL);\n");
                }
            } else {
                sb_appendf(&client_tail, "    (void)_fir_enclave_rpc(%uu, NULL, 0u);\n    return 0;\n", (unsigned)chosen_idx);
            }
        } else {
            if (chosen_has_ret) {
                sb_appendf(&client_tail, "    uint64_t ret = jfn_%s();\n", chosen_name);
                if (print_result) {
                    sb_append_cstr(&client_tail, "    printf(\"%llu\\n\", (unsigned long long)ret);\n    return 0;\n");
                } else {
                    sb_append_cstr(&client_tail, "    return (int)(ret & 0xFFULL);\n");
                }
            } else {
                sb_appendf(&client_tail, "    jfn_%s();\n    return 0;\n", chosen_name);
            }
        }
    } else {
        sb_append_cstr(&client_tail, "    return 0;\n");
    }
    sb_append_cstr(&client_tail, "}\n");

    int cfd = open(out_client_c, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (cfd < 0) {
        fprintf(stderr, "fir-enclave: open(%s) failed: %s\n", out_client_c, strerror(errno));
        goto cleanup;
    }
    FILE *cfp = fdopen(cfd, "wb");
    if (!cfp) {
        close(cfd);
        fprintf(stderr, "fir-enclave: fdopen(%s) failed\n", out_client_c);
        goto cleanup;
    }
    int werr = 0;
    const char *client_hdr =
#if FIR_VARIANT_ACTIVE
        "/* Generated Enclave Thin Client */\n"
#else
        "/* Generated by JUDECCA-FIR Enclave Compiler (V3 X25519 AEAD Thin Client) */\n"
#endif
        "#ifndef _POSIX_C_SOURCE\n"
        "#define _POSIX_C_SOURCE 200809L\n"
        "#endif\n"
        "#ifndef _DEFAULT_SOURCE\n"
        "#define _DEFAULT_SOURCE\n"
        "#endif\n"
        "#include <arpa/inet.h>\n"
        "#include <errno.h>\n"
        "#include <netdb.h>\n"
        "#include <netinet/in.h>\n"
        "#include <stdint.h>\n"
        "#include <stdio.h>\n"
        "#include <stdlib.h>\n"
        "#include <string.h>\n"
        "#include <sys/socket.h>\n"
        "#include <sys/time.h>\n"
        "#include <unistd.h>\n\n";
    if (fputs(client_hdr, cfp) == EOF) werr = 1;
    if (!werr && fir_emit_x25519_aead_c(cfp) != 0) werr = 1;
    if (!werr && client_tail.len > 0u &&
        fwrite(client_tail.data, 1u, client_tail.len, cfp) != client_tail.len) werr = 1;
    if (!werr && fflush(cfp) != 0) werr = 1;
    if (fclose(cfp) != 0) werr = 1;
    if (werr) {
        fprintf(stderr, "fir-enclave: failed writing client C %s\n", out_client_c);
        goto cleanup;
    }

    rc = 0;

cleanup:
    free(client_tail.data);
    free(bc_blob);
    if (slot_bc) {
        for (int fi = 0; fi < total_slots; fi++) free(slot_bc[fi].data);
        free(slot_bc);
    }
    free(slot_locals);
    free(slot_called);
    free(tv.items);
    free(jud);
    return rc;
}

/* =========================================================================
 * Freestanding PIC Poly-VM v4 Flat Blob Compiler (`fir_compile_pic_polyvm_blob`):
 *   Compiles pure `.jud` functions into a zero-relocation, zero-libc flat
 *   x86-64 PIC binary blob with:
 *     - Packed `.rodata` `_fv_vault { uint64_t hdr[10]; uint8_t bc[TOTAL_BC]; }`
 *     - Homomorphic affine stack E(v) = v*A + B & fast 2-op stream + watermark mask
 *     - Runtime FNV-1a-64 + watermark slot invariant coupling into A, A_inv, B, ks0
 *     - Deterministic `FirWmMeta` extraction with compile-time marker scrubbed
 * ========================================================================= */

static void fir_pic_wipe_unlink(const char *path) {
    if (!path || !path[0]) return;
    int fd = open(path, O_RDWR | O_NOFOLLOW | O_CLOEXEC);
    if (fd >= 0) {
        struct stat st;
        if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0) {
            uint8_t z[4096];
            memset(z, 0, sizeof(z));
            size_t rem = (size_t)st.st_size;
            while (rem > 0u) {
                size_t chunk = rem < sizeof(z) ? rem : sizeof(z);
                ssize_t w = write(fd, z, chunk);
                if (w <= 0) break;
                rem -= (size_t)w;
            }
        }
        close(fd);
    }
    unlink(path);
}

static int fir_pic_write_file_0600(const char *path, const void *data, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    int rc = 0;
    if (fchmod(fd, 0600) != 0) rc = -1;
    if (rc == 0 && len > 0u && fir_enclave_write_all(fd, (const uint8_t *)data, len) != 0) rc = -1;
    if (close(fd) != 0) rc = -1;
    return rc;
}

static void jud_emit_pic_vm_fn_runner(
    StrBuf *out,
    FirPolyVmFnCtx *fctx,
    size_t fn_bc_off,
    size_t bc_total_len,
    int nlocals,
    uint64_t word_mask,
    int has_loop,
    int has_self_rec,
    uint32_t n_insns
) {
    int use_mask = (word_mask != 0xFFFFFFFFFFFFFFFFULL);
    int wrap_every = fir_wrap_every_op_enabled();
    size_t bc_len = (bc_total_len > 0u) ? (bc_total_len - 1u) : 0u;
    int use_vm_fast = fir_vm_fast_enabled() && (has_loop || has_self_rec) &&
                      (n_insns > 0u) && ((size_t)n_insns + 1u <= 1024u) &&
                      (bc_len > 0u) && (bc_len <= 4096u);
    size_t dt_cap = (size_t)n_insns + 1u;
    const char *msuf = use_mask ? " & _wm" : "";

    sb_appendf(out,
        "static __attribute__((noinline)) uint64_t _fv_pic_run_%u(\n"
        "    const uint64_t *args, int nargs, const uint8_t *_bcp, uint64_t _wm_mask, uint64_t _wm_taint\n"
        ") {\n"
        "    const size_t _blen = %zuu;\n"
        "    uint64_t _sd_mix = (_wm_taint ^ (_wm_taint >> 30)) * 0xBF58476D1CE4E5B9ULL;\n"
        "    _sd_mix = (_sd_mix ^ (_sd_mix >> 27)) * 0x94D049BB133111EBULL;\n"
        "    _sd_mix ^= (_sd_mix >> 31);\n",
        (unsigned)fctx->fn_id, bc_len);

    sb_append_cstr(out, "    const uint64_t _ks0 = ");
    jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->ks_seed, 0);
    sb_append_cstr(out, " ^ _sd_mix;\n    const uint64_t _ks1 = ");
    jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->ks_k1, 0);
    sb_append_cstr(out, " ^ (_sd_mix << 1);\n    const uint64_t _p1 = ");
    jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->pos_p1, 0);
    sb_append_cstr(out, ";\n    const uint64_t _p2 = ");
    jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->pos_p2, 0);
    sb_append_cstr(out, " ^ _sd_mix;\n    const uint64_t _p3 = ");
    jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->pos_p3, 0);
    sb_append_cstr(out, ";\n    uint64_t _A = ");
    jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->aff_a, 0);
    sb_append_cstr(out, " ^ (_sd_mix << 1);\n    const uint64_t _Ai = ");
    jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->aff_a_inv, 0);
    sb_append_cstr(out, " ^ (_sd_mix << 1);\n    uint64_t _B = ");
    jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->aff_b, 0);
    sb_append_cstr(out, " ^ _sd_mix;\n");
#if FIR_SYNTH_WRAP_N > 0
    sb_append_cstr(out, "    const uint64_t _X = ");
    jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->enc_xmask, 0);
    sb_append_cstr(out, " ^ _sd_mix; (void)_X;\n");
#endif
    sb_append_cstr(out, "    const uint64_t _imA = ");
    jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->imm_mulA, 0);
    sb_append_cstr(out, ";\n    const uint64_t _iaA = ");
    jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->imm_addA, 0);
    sb_append_cstr(out, " ^ _sd_mix;\n    const uint64_t _imB = ");
    jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->imm_mulB, 0);
    sb_append_cstr(out, ";\n    const uint64_t _iaB = ");
    jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->imm_addB, 0);
    sb_append_cstr(out, ";\n    const uint64_t _ikB = ");
    jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->imm_kB, 0);
    sb_append_cstr(out, " ^ _sd_mix;\n    const uint64_t _mc = ");
    jud_sb_append_masked_u64_rng(out, &fctx->rng, fctx->mul_cB, 0);
    sb_append_cstr(out, ";\n    const uint8_t _lmA = (uint8_t)(");
    jud_sb_append_masked_u64_rng(out, &fctx->rng, (uint64_t)fctx->loc_mA, 0);
    sb_append_cstr(out, ");\n    const uint8_t _lmB = (uint8_t)(");
    jud_sb_append_masked_u64_rng(out, &fctx->rng, (uint64_t)fctx->loc_mB, 0);
    sb_append_cstr(out, ");\n    (void)_p1; (void)_p2; (void)_p3; (void)_imA; (void)_iaA; (void)_imB; (void)_iaB; (void)_ikB; (void)_mc; (void)_lmA; (void)_lmB;\n");
    if (use_mask) {
        sb_append_cstr(out, "    const uint64_t _wm = ");
        jud_sb_append_masked_u64_rng(out, &fctx->rng, word_mask, 0);
        sb_append_cstr(out, ";\n");
    }

    sb_append_cstr(out,
        "    #define _FV_LO(p) ((uint64_t)((p) & 255u))\n"
        "    #define _FV_HI(p) ((uint64_t)((p) >> 8))\n"
        "#if defined(__GNUC__) || defined(__clang__)\n"
        "    #define _FV_LIKELY(x) __builtin_expect(!!(x), 1)\n"
        "#else\n"
        "    #define _FV_LIKELY(x) (x)\n"
        "#endif\n");
#if FIR_FORGE_KS_FAMILY == 1
    sb_appendf(out,
        "    #define _FV_KP_BASE(lo) ((uint8_t)((_fv_rotr(_ks0 ^ ((lo) * _ks1), %uu) >> 16) + ((lo) * 0x%llxULL)))\n"
        "    #define _FV_PG_BASE(hi) ((uint8_t)(((hi) * 0x%llxULL) ^ ((hi) >> 3)))\n",
        (unsigned)(FIR_FORGE_KS_ROT), (unsigned long long)(FIR_FORGE_KS_C1), (unsigned long long)(FIR_FORGE_KS_C2));
#elif FIR_FORGE_KS_FAMILY == 2
    sb_appendf(out,
        "    #define _FV_KP_BASE(lo) ((uint8_t)((_fv_rotl(_ks0 - ((lo) * _ks1), %uu) >> 24) ^ (((lo) * 0x%llxULL) + ((lo) >> 2))))\n"
        "    #define _FV_PG_BASE(hi) ((uint8_t)(((hi) * 0x%llxULL) + (((hi) & 15ULL) * 3ULL)))\n",
        (unsigned)(FIR_FORGE_KS_ROT), (unsigned long long)(FIR_FORGE_KS_C1), (unsigned long long)(FIR_FORGE_KS_C2));
#elif FIR_FORGE_KS_FAMILY == 3
    sb_appendf(out,
        "    #define _FV_KP_BASE(lo) ((uint8_t)((((_ks0 ^ ((lo) * 0x%llxULL)) * _ks1 + ((lo) * 0x101ULL)) >> 32) ^ ((lo) * 0x%llxULL)))\n"
        "    #define _FV_PG_BASE(hi) ((uint8_t)(((hi) * 0x%llxULL) ^ ((hi) * (hi))))\n",
        (unsigned long long)(FIR_FORGE_KS_C1), (unsigned long long)(FIR_FORGE_KS_C2), (unsigned long long)(FIR_FORGE_KS_C1));
#else
    sb_appendf(out,
        "    #define _FV_KP_BASE(lo) ((uint8_t)(((_ks0 + (lo) * _ks1) >> 24) ^ ((lo) * 0x%llxULL)))\n"
        "    #define _FV_PG_BASE(hi) ((uint8_t)((hi) * 0x%llxULL))\n",
        (unsigned long long)(FIR_FORGE_KS_C1), (unsigned long long)(FIR_FORGE_KS_C2));
#endif
#if FIR_FORGE_PROFILE_ACTIVE
    sb_append_cstr(out,
        "    #define _FV_KP(lo) _fv_ks_mix(_FV_KP_BASE(lo), (lo))\n"
        "    #define _FV_PG(hi) _fv_pg_mix(_FV_PG_BASE(hi), (hi))\n");
#else
    sb_append_cstr(out,
        "    #define _FV_KP(lo) _FV_KP_BASE(lo)\n"
        "    #define _FV_PG(hi) _FV_PG_BASE(hi)\n");
#endif
    sb_appendf(out,
        "    #define _FV_B(pos) ((uint8_t)(_bcp[(%zuu) + (pos)] ^ (uint8_t)(_wm_mask >> ((((%zuu) + (pos)) & 7u) * 8u)) ^ _FV_KP(_FV_LO(pos)) ^ _FV_PG(_FV_HI(pos))))\n"
        "    #define _FV_PM(off) (((((uint64_t)(off) * _p1 + _p2) ^ ((((uint64_t)(off) * _p1 + _p2)) >> 29))) * _p3)\n",
        fn_bc_off, fn_bc_off);
#if FIR_SYNTH_WRAP_N > 0
    if (wrap_every) {
        sb_append_cstr(out,
            "    #define _WRAP(u) _fv_wrap((uint64_t)(u), _X)\n"
            "    #define _UNWRAP(e) _fv_unwrap((uint64_t)(e), _X)\n"
            "    #define _B_WRAP(u) ((uint64_t)(u))\n"
            "    #define _B_UNWRAP(e) ((uint64_t)(e))\n"
            "    #define _ENC(x) _WRAP((((uint64_t)(x)) * _A) + _B)\n"
            "    #define _DEC(x) ((_UNWRAP(x) - _B) * _Ai)\n"
            "    #define _B_ENC(x) _ENC(x)\n"
            "    #define _B_DEC(x) _DEC(x)\n");
    } else {
        sb_append_cstr(out,
            "    #define _WRAP(u) ((uint64_t)(u))\n"
            "    #define _UNWRAP(e) ((uint64_t)(e))\n"
            "    #define _B_WRAP(u) _fv_wrap((uint64_t)(u), _X)\n"
            "    #define _B_UNWRAP(e) _fv_unwrap((uint64_t)(e), _X)\n"
            "    #define _ENC(x) ((((uint64_t)(x)) * _A) + _B)\n"
            "    #define _DEC(x) (((uint64_t)(x) - _B) * _Ai)\n"
            "    #define _B_ENC(x) _fv_bpass((((uint64_t)(x)) * _A) + _B, _X)\n"
            "    #define _B_DEC(x) ((_fv_bpass((uint64_t)(x), _X) - _B) * _Ai)\n");
    }
#else
    (void)wrap_every;
    sb_append_cstr(out,
        "    #define _WRAP(u) ((uint64_t)(u))\n"
        "    #define _UNWRAP(e) ((uint64_t)(e))\n"
        "    #define _B_WRAP(u) ((uint64_t)(u))\n"
        "    #define _B_UNWRAP(e) ((uint64_t)(e))\n"
        "    #define _ENC(x) ((((uint64_t)(x)) * _A) + _B)\n"
        "    #define _DEC(x) (((uint64_t)(x) - _B) * _Ai)\n"
        "    #define _B_ENC(x) _ENC(x)\n"
        "    #define _B_DEC(x) _DEC(x)\n");
#endif
    unsigned st_cap = has_self_rec ? 512u : 256u;
    sb_appendf(out,
        "    const uint64_t _enc0 = _WRAP(_B);\n"
        "    const uint64_t _enc1 = _WRAP(_A + _B);\n"
        "    uint64_t _st_raw[%u];\n"
        "    _st_raw[0] = _enc0; _st_raw[1] = _enc0;\n"
        "    uint64_t *const _st = _st_raw + 2;\n"
        "    uint64_t *_sp = _st;\n"
        "    uint64_t *const _st_end = _st + %u;\n"
        "    uint64_t _lrem[64];\n"
        "    uint64_t *_lp = _lrem;\n"
        "    uint64_t *const _lp_end = _lrem + 64;\n",
        st_cap + 2u, st_cap);
    if (use_vm_fast) {
        sb_append_cstr(out,
            "    typedef struct { uint64_t imm; uint64_t imm2; uint32_t meta; uint32_t op; } _fv_dt_t;\n");
    }
    if (has_self_rec) {
        sb_append_cstr(out,
            "    #define _FIR_SELF_MAX 64u\n"
            "    #define _SB _fb\n"
            "    uint64_t *_fb = _st;\n");
        if (use_vm_fast) {
            sb_append_cstr(out, "    const _fv_dt_t *_fr_ip[_FIR_SELF_MAX];\n");
        } else {
            sb_append_cstr(out, "    size_t _fr_pc[_FIR_SELF_MAX];\n");
        }
        sb_append_cstr(out,
            "    uint64_t *_fr_fb[_FIR_SELF_MAX];\n"
            "    uint64_t *_fr_lp[_FIR_SELF_MAX];\n"
            "    uint8_t _fr_hr[_FIR_SELF_MAX];\n"
            "    uint32_t _fr_depth = 0u;\n");
        if (nlocals > 0) {
            sb_appendf(out,
                "    uint64_t _fr_loc[_FIR_SELF_MAX][%d];\n"
                "    uint32_t _fr_max = 0u;\n",
                nlocals);
        }
    } else {
        sb_append_cstr(out, "    #define _SB _st\n");
    }
    sb_append_cstr(out,
        "    size_t _pc = 0u;\n"
        "    int _ret_ok = 0;\n"
        "    uint64_t _ret = 0ULL;\n");

    if (nlocals > 0) {
        sb_appendf(out,
            "    uint64_t _loc[%d];\n"
            "    for (int _i = 0; _i < %d; _i++) _loc[_i] = _enc0;\n"
            "    if (args) {\n"
            "        for (int _i = 0; _i < nargs && _i < %d; _i++) _loc[_i] = _B_ENC(args[_i]);\n"
            "    }\n",
            nlocals, nlocals, nlocals);
    } else {
        sb_append_cstr(out, "    (void)args; (void)nargs;\n");
    }

    sb_append_cstr(out,
        "    #define _ST_END _st_end\n"
        "    #define _FV_ABORT() goto _L_sentinel\n");
#if FIR_VAR_VM_TOPOLOGY == 3
    sb_append_cstr(out,
        "    uint64_t _tos = _enc0;\n"
        "    int _ht = 0;\n"
        "    (void)_tos; (void)_ht;\n"
        "    #define _TOS_SPILL() do { if (_ht) { if (_sp >= _ST_END) _FV_ABORT(); *_sp++ = _tos; _ht = 0; } } while (0)\n"
        "    #define _TOS_CLEAR() do { _ht = 0; } while (0)\n"
        "    #define _VM_PUSH_RAW(v) do { uint64_t _pv_tmp = (uint64_t)(v); if (_ht) { if (_sp >= _ST_END) _FV_ABORT(); *_sp++ = _tos; } _tos = _pv_tmp; _ht = 1; } while (0)\n"
        "    #define _RAW_POP() (_ht ? (_ht = 0, _tos) : (_sp > _SB ? *--_sp : _enc0))\n"
        "    #define _DEC_POP() (_ht ? (_ht = 0, _DEC(_tos)) : (_sp > _SB ? _DEC(*--_sp) : 0ULL))\n"
        "    #define _VM_DROP() do { if (_ht) _ht = 0; else if (_sp > _SB) --_sp; } while (0)\n"
        "    #define _VM_DUP() do { if (_ht) { if (_sp >= _ST_END) _FV_ABORT(); *_sp++ = _tos; } else if (_sp > _SB) { _tos = _sp[-1]; _ht = 1; } else { _tos = _enc0; _ht = 1; } } while (0)\n"
        "    #define _VM_SWAP() do { if (_ht && _sp > _SB) { uint64_t _t = _tos; _tos = _sp[-1]; _sp[-1] = _t; } else { _TOS_SPILL(); if (_sp >= _SB + 2) { uint64_t _t = _sp[-1]; _sp[-1] = _sp[-2]; _sp[-2] = _t; } } } while (0)\n"
        "    #define _VM_OVER() do { _TOS_SPILL(); _VM_PUSH_RAW(_sp >= _SB + 2 ? _sp[-2] : _enc0); } while (0)\n"
        "    #define _VM_STMT_CAP() do { if (_ht) { _sp = _SB; } else if (_sp > _SB) { _tos = _sp[-1]; _ht = 1; _sp = _SB; } } while (0)\n"
        "    #define _VM_ROT() do { _TOS_SPILL(); if (_sp >= _SB + 3) { uint64_t _c = _sp[-1]; _sp[-1] = _sp[-3]; _sp[-3] = _sp[-2]; _sp[-2] = _c; } } while (0)\n"
        "    #define _BIN_PREP_RAW(ea_v, eb_v) uint64_t eb_v, ea_v; if (_FV_LIKELY(_ht != 0)) { eb_v = _tos; ea_v = _sp[-1]; if (_sp > _SB) --_sp; } else { eb_v = _sp[-1]; ea_v = _sp[-2]; _sp = (_sp >= _SB + 2) ? (_sp - 2) : _SB; _ht = 1; }\n"
        "    #define _BIN_SET_TOP(v) (_tos = (v))\n"
        "    #define _UNA_PREP_RAW(ea_v) uint64_t ea_v; if (_FV_LIKELY(_ht != 0)) { ea_v = _tos; } else { ea_v = _sp[-1]; if (_sp > _SB) --_sp; _ht = 1; }\n"
        "    #define _UNA_SET_TOP(v) (_tos = (v))\n");
#else
    sb_append_cstr(out,
        "    #define _TOS_SPILL() do {} while (0)\n"
        "    #define _TOS_CLEAR() do {} while (0)\n"
        "    #define _VM_PUSH_RAW(v) do { uint64_t _pv_tmp = (uint64_t)(v); if (_sp >= _ST_END) _FV_ABORT(); *_sp++ = _pv_tmp; } while (0)\n"
        "    #define _RAW_POP() (_sp > _SB ? *--_sp : _enc0)\n"
        "    #define _DEC_POP() (_sp > _SB ? _DEC(*--_sp) : 0ULL)\n"
        "    #define _VM_DROP() do { if (_sp > _SB) --_sp; } while (0)\n"
        "    #define _VM_DUP() do { _VM_PUSH_RAW(_sp > _SB ? _sp[-1] : _enc0); } while (0)\n"
        "    #define _VM_SWAP() do { if (_sp >= _SB + 2) { uint64_t _t = _sp[-1]; _sp[-1] = _sp[-2]; _sp[-2] = _t; } } while (0)\n"
        "    #define _VM_OVER() do { _VM_PUSH_RAW(_sp >= _SB + 2 ? _sp[-2] : _enc0); } while (0)\n"
        "    #define _VM_STMT_CAP() do { if (_sp > _SB + 1) { _SB[0] = _sp[-1]; _sp = _SB + 1; } } while (0)\n"
        "    #define _VM_ROT() do { if (_sp >= _SB + 3) { uint64_t _c = _sp[-1]; _sp[-1] = _sp[-3]; _sp[-3] = _sp[-2]; _sp[-2] = _c; } } while (0)\n"
        "    #define _BIN_PREP_RAW(ea_v, eb_v) uint64_t eb_v = _sp[-1], ea_v = _sp[-2]; _sp = (_sp > _SB + 1) ? (_sp - 1) : (_SB + 1)\n"
        "    #define _BIN_SET_TOP(v) (_sp[-1] = (v))\n"
        "    #define _UNA_PREP_RAW(ea_v) uint64_t ea_v = _sp[-1]; _sp = (_sp > _SB) ? _sp : (_SB + 1)\n"
        "    #define _UNA_SET_TOP(v) (_sp[-1] = (v))\n");
#endif
    sb_append_cstr(out,
        "    #define _BIN_PREP_DEC(a_v, b_v) _BIN_PREP_RAW(_bdr_ea, _bdr_eb); uint64_t a_v = _DEC(_bdr_ea), b_v = _DEC(_bdr_eb)\n"
        "    #define _BIN_PREP_BDEC(a_v, b_v) _BIN_PREP_RAW(_bdr_ea, _bdr_eb); uint64_t a_v = _B_DEC(_bdr_ea), b_v = _B_DEC(_bdr_eb)\n"
        "    #define _BIN_PREP_RD(ea_v, b_v) _BIN_PREP_RAW(ea_v, _bdr_eb); uint64_t b_v = _DEC(_bdr_eb)\n"
        "    #define _VM_PUSH(v) _VM_PUSH_RAW(_ENC(v))\n"
        "    #define _VM_RD8(d) do { if (_pc >= _blen) goto _L_sentinel; (d) = _FV_B(_pc); _pc++; } while (0)\n"
        "    #define _VM_RD16_LE(d) do { if (_pc + 2u > _blen) goto _L_sentinel; uint16_t _v16 = (uint16_t)_FV_B(_pc) | ((uint16_t)_FV_B(_pc + 1u) << 8); _pc += 2u; (d) = _v16; } while (0)\n"
        "    #define _VM_RD32_LE(d) do { if (_pc + 4u > _blen) goto _L_sentinel; uint32_t _v32 = (uint32_t)_FV_B(_pc) | ((uint32_t)_FV_B(_pc + 1u) << 8) | ((uint32_t)_FV_B(_pc + 2u) << 16) | ((uint32_t)_FV_B(_pc + 3u) << 24); _pc += 4u; (d) = _v32; } while (0)\n"
        "    #define _VM_RD64_LE(d) do { if (_pc + 8u > _blen) goto _L_sentinel; uint64_t _v64 = (uint64_t)_FV_B(_pc) | ((uint64_t)_FV_B(_pc + 1u) << 8) | ((uint64_t)_FV_B(_pc + 2u) << 16) | ((uint64_t)_FV_B(_pc + 3u) << 24) | ((uint64_t)_FV_B(_pc + 4u) << 32) | ((uint64_t)_FV_B(_pc + 5u) << 40) | ((uint64_t)_FV_B(_pc + 6u) << 48) | ((uint64_t)_FV_B(_pc + 7u) << 56); _pc += 8u; (d) = _v64; } while (0)\n");
#if FIR_VAR_BC_FRAMING == 1
    sb_appendf(out,
        "    #define _VM_RD16(d) do { size_t _fo = _pc; uint16_t _ft; _VM_RD16_LE(_ft); (d) = (uint16_t)(_ft ^ (uint16_t)(((uint64_t)_fo * 0x9E37ULL) ^ 0x%016llxULL)); } while (0)\n"
        "    #define _VM_RD32(d) do { size_t _fo = _pc; uint32_t _ft; _VM_RD32_LE(_ft); (d) = (uint32_t)(_ft ^ (uint32_t)(((uint64_t)_fo * 0x9E3779B9ULL) ^ 0x%016llxULL)); } while (0)\n"
        "    #define _VM_RD64(d) do { size_t _fo = _pc; uint64_t _ft; _VM_RD64_LE(_ft); (d) = (uint64_t)(_ft ^ (((uint64_t)_fo * 0x9E3779B97F4A7C15ULL) ^ 0x%016llxULL)); } while (0)\n",
        (unsigned long long)(FIR_VAR_BC_SALT),
        (unsigned long long)(FIR_VAR_BC_SALT),
        (unsigned long long)(FIR_VAR_BC_SALT));
#elif FIR_VAR_BC_FRAMING == 2
    {
        unsigned _r16 = (unsigned)(FIR_VAR_BC_ROT16) & 15u; if (_r16 == 0u) _r16 = 5u;
        unsigned _r32 = (unsigned)(FIR_VAR_BC_ROT32) & 31u; if (_r32 == 0u) _r32 = 11u;
        unsigned _r64 = (unsigned)(FIR_VAR_BC_ROT64) & 63u; if (_r64 == 0u) _r64 = 19u;
        sb_appendf(out,
            "    #define _VM_RD16(d) do { uint16_t _ft; _VM_RD16_LE(_ft); uint16_t _be = (uint16_t)((_ft >> 8) | (_ft << 8)); (d) = (uint16_t)((_be >> %uu) | (_be << %uu)); } while (0)\n"
            "    #define _VM_RD32(d) do { uint32_t _ft; _VM_RD32_LE(_ft); (d) = _fv_rotr32(_fv_bswap32(_ft), %uu); } while (0)\n"
            "    #define _VM_RD64(d) do { uint64_t _ft; _VM_RD64_LE(_ft); (d) = _fv_rotr(_fv_bswap64(_ft), %uu); } while (0)\n",
            _r16, 16u - _r16, _r32, _r64);
    }
#else
    sb_append_cstr(out,
        "    #define _VM_RD16(d) _VM_RD16_LE(d)\n"
        "    #define _VM_RD32(d) _VM_RD32_LE(d)\n"
        "    #define _VM_RD64(d) _VM_RD64_LE(d)\n");
#endif
    if (((unsigned)(FIR_SYNTH_OP_SWAP) & 1u) == 0u) {
        sb_append_cstr(out,
            "    #define _VM_DEC_U64_SW(ev_v, pm_v) (((((ev_v) ^ (pm_v)) * _imA) + _iaA) ^ (pm_v))\n");
    } else {
        sb_appendf(out,
            "    #define _VM_DEC_U64_SW(ev_v, pm_v) (((_fv_rotr((ev_v) ^ _ikB ^ (pm_v), %uu) * _imB) + _iaB) ^ ((pm_v) >> 17))\n",
            fctx->imm_rB);
    }

    uint32_t _t2_sw_k = (uint32_t)(fir_poly_splitmix64(&fctx->rng) & 127ULL);
    uint32_t _t2_sw_m = (uint32_t)((fir_poly_splitmix64(&fctx->rng) & 126ULL) | 1ULL);
    if (_t2_sw_m == 1u) _t2_sw_m = 37u;
    (void)_t2_sw_k; (void)_t2_sw_m;
    uint8_t _t2_hi[8] = {0,16,32,48,64,80,96,112};
    uint8_t _t2_lo[16] = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15};
    (void)_t2_hi; (void)_t2_lo;
#if FIR_VAR_VM_TOPOLOGY == 2
    {
        uint8_t _ph[8] = {0,1,2,3,4,5,6,7};
        uint8_t _pl[16] = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15};
        for (int _i = 7; _i > 0; _i--) {
            int _j = (int)(fir_poly_splitmix64(&fctx->rng) % (uint64_t)(_i + 1));
            uint8_t _t = _ph[_i]; _ph[_i] = _ph[_j]; _ph[_j] = _t;
        }
        for (int _i = 15; _i > 0; _i--) {
            int _j = (int)(fir_poly_splitmix64(&fctx->rng) % (uint64_t)(_i + 1));
            uint8_t _t = _pl[_i]; _pl[_i] = _pl[_j]; _pl[_j] = _t;
        }
        uint8_t _m1 = (uint8_t)(fir_poly_splitmix64(&fctx->rng) & 127ULL);
        uint8_t _m2 = (uint8_t)(fir_poly_splitmix64(&fctx->rng) & 127ULL);
        for (int _i = 0; _i < 8; _i++) _t2_hi[_i] = (uint8_t)(((_ph[_i] << 4) ^ _m1) & 127u);
        for (int _i = 0; _i < 16; _i++) _t2_lo[_i] = (uint8_t)((_pl[_i] ^ _m2) & 127u);
        sb_appendf(out,
            "    static const uint8_t _jt_hi[8] = {%u,%u,%u,%u,%u,%u,%u,%u};\n"
            "    static const uint8_t _jt_lo[16] = {%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u};\n",
            _t2_hi[0], _t2_hi[1], _t2_hi[2], _t2_hi[3], _t2_hi[4], _t2_hi[5], _t2_hi[6], _t2_hi[7],
            _t2_lo[0], _t2_lo[1], _t2_lo[2], _t2_lo[3], _t2_lo[4], _t2_lo[5], _t2_lo[6], _t2_lo[7],
            _t2_lo[8], _t2_lo[9], _t2_lo[10], _t2_lo[11], _t2_lo[12], _t2_lo[13], _t2_lo[14], _t2_lo[15]);
    }
#elif FIR_VAR_VM_TOPOLOGY == 1
    sb_appendf(out, "    const uint32_t _sw_k = %uu, _sw_m = %uu;\n", (unsigned)_t2_sw_k, (unsigned)_t2_sw_m);
#endif

    #if FIR_VAR_VM_TOPOLOGY == 1
        #define _PIC_CASE_FOR(sl) ((((uint32_t)(sl) ^ _t2_sw_k) * _t2_sw_m) & 127u)
    #elif FIR_VAR_VM_TOPOLOGY == 2
        #define _PIC_CASE_FOR(sl) (((uint32_t)(_t2_hi[((sl) >> 4) & 7] ^ _t2_lo[(sl) & 15])) & 127u)
    #else
        #define _PIC_CASE_FOR(sl) ((uint32_t)(sl))
    #endif

    if (use_vm_fast) {
        sb_appendf(out,
            "    _fv_dt_t _dt[%zu];\n"
            "    uint16_t _pc2i[%zu];\n"
            "    uint32_t _jraw[%zu];\n"
            "    uint8_t _jkind[%zu];\n"
            "    const uint64_t _dt_imask = (_ks0 + _ks1) ^ ((uint64_t)(uintptr_t)_dt * 0xBF58476D1CE4E5B9ULL) ^ _A;\n"
            "    (void)_dt_imask;\n"
            "    for (size_t _pi = 0u; _pi <= _blen; _pi++) _pc2i[_pi] = 0xFFFFu;\n"
            "    size_t _ni = 0u;\n"
            "    while (_pc < _blen) {\n"
            "        if (_ni >= %zuu) goto _L_sentinel;\n"
            "        _pc2i[_pc] = (uint16_t)_ni;\n"
            "        uint8_t _op = _fv_dec_op(_FV_B(_pc));\n"
            "        _pc++;\n"
            "        _dt[_ni].imm = 0ULL;\n"
            "        _dt[_ni].imm2 = 0ULL;\n"
            "        _dt[_ni].meta = 0u;\n"
            "        _jkind[_ni] = 0u;\n"
            "        _jraw[_ni] = 0u;\n",
            dt_cap, bc_len + 1u, dt_cap, dt_cap, dt_cap - 1u);
#if FIR_VAR_VM_TOPOLOGY == 1
        sb_append_cstr(out,
            "        uint32_t _dop = ((((uint32_t)(_op & 127u) ^ _sw_k) * _sw_m)) & 127u;\n");
#elif FIR_VAR_VM_TOPOLOGY == 2
        sb_append_cstr(out,
            "        uint32_t _dop = (uint32_t)(_jt_hi[(_op >> 4) & 7u] ^ _jt_lo[_op & 15u]) & 127u;\n");
#else
        sb_append_cstr(out,
            "        uint32_t _dop = (uint32_t)(_op & 127u);\n");
#endif
        sb_append_cstr(out,
            "        _dt[_ni].op = _dop;\n"
            "        switch (_dop) {\n");
        for (int slot = 0; slot < FIR_POLY_VM_V2_SLOTS; slot++) {
            int op = (int)fctx->dec_op[slot];
            unsigned lbl_val = (unsigned)_PIC_CASE_FOR(slot);
            switch (op) {
                case FPVM_PUSH_U64:
                    sb_appendf(out,
                        "            case %uu: { size_t _off = _pc; uint64_t _v; _VM_RD64(_v); uint64_t _pm = _FV_PM(_off); "
                        "_dt[_ni].imm = _B_UNWRAP(((((_v ^ _pm) * _imA) + _iaA) ^ _pm)); } break;\n",
                        lbl_val);
                    break;
                case FPVM_PUSH_U64_B:
                    sb_appendf(out,
                        "            case %uu: { size_t _off = _pc; uint64_t _v; _VM_RD64(_v); uint64_t _pm = _FV_PM(_off); "
                        "_dt[_ni].imm = _B_UNWRAP(((_fv_rotr(_v ^ _ikB ^ _pm, %uu) * _imB) + _iaB) ^ (_pm >> 17)); } break;\n",
                        lbl_val, fctx->imm_rB);
                    break;
                case FPVM_PUSH_U8:
                    sb_appendf(out,
                        "            case %uu: { uint8_t _b; _VM_RD8(_b); _dt[_ni].imm = _B_ENC((uint64_t)_b); } break;\n",
                        lbl_val);
                    break;
                case FPVM_LOAD_LOC:
                case FPVM_STORE_LOC:
                case FPVM_LOC_INC:
                    if (nlocals > 0) {
                        sb_appendf(out,
                            "            case %uu: { uint8_t _ri; _VM_RD8(_ri); uint8_t _li = (uint8_t)(_ri ^ _lmA); "
                            "if ((int)_li >= %d) goto _L_sentinel; _dt[_ni].meta = (uint32_t)_li; } break;\n",
                            lbl_val, nlocals);
                    } else {
                        sb_appendf(out, "            case %uu: { uint8_t _ri; _VM_RD8(_ri); (void)(_ri ^ _lmA); } break;\n", lbl_val);
                    }
                    break;
                case FPVM_LOAD_LOC_B:
                case FPVM_STORE_LOC_B:
                    if (nlocals > 0) {
                        sb_appendf(out,
                            "            case %uu: { uint8_t _ri; _VM_RD8(_ri); uint8_t _li = (uint8_t)(_ri ^ _lmB); "
                            "if ((int)_li >= %d) goto _L_sentinel; _dt[_ni].meta = (uint32_t)_li; } break;\n",
                            lbl_val, nlocals);
                    } else {
                        sb_appendf(out, "            case %uu: { uint8_t _ri; _VM_RD8(_ri); (void)(_ri ^ _lmB); } break;\n", lbl_val);
                    }
                    break;
                case FPVM_JMP:
                case FPVM_JZ:
                case FPVM_JNZ:
                case FPVM_LOOP_BEGIN:
                case FPVM_LOOP_NEXT:
                case FPVM_LOOP_BREAK:
                    sb_appendf(out,
                        "            case %uu: { uint32_t _tg; _VM_RD32(_tg); _jkind[_ni] = 1u; _jraw[_ni] = _tg; } break;\n",
                        lbl_val);
                    break;
                case FPVM_CALL_USER:
                    sb_appendf(out,
                        "            case %uu: { uint16_t _fi; uint8_t _na, _hr; _VM_RD16(_fi); _VM_RD8(_na); _VM_RD8(_hr); "
                        "if (_na > 16u) goto _L_sentinel; _dt[_ni].meta = ((uint32_t)_fi << 16) | ((uint32_t)_na << 8) | (uint32_t)_hr; } break;\n",
                        lbl_val);
                    break;
                case FPVM_BIJ_EQ:
                case FPVM_BIJ_NE:
                    sb_appendf(out,
                        "            case %uu: { if (_pc + 24u > _blen) goto _L_sentinel; _dt[_ni].meta = (uint32_t)_pc; _pc += 24u; } break;\n",
                        lbl_val);
                    break;
                case FPVM_LOC_ADD_IMM:
                case FPVM_LOC_SUB_IMM: {
                    const char *rd_hdr = (((unsigned)(FIR_SYNTH_OP_SWAP) & 1u) == 0u)
                        ? "uint8_t _ri; _VM_RD8(_ri); size_t _off = _pc; uint64_t _ev; _VM_RD64(_ev);"
                        : "size_t _off = _pc; uint64_t _ev; _VM_RD64(_ev); uint8_t _ri; _VM_RD8(_ri);";
                    if (nlocals > 0) {
                        sb_appendf(out,
                            "            case %uu: { %s uint64_t _pm = _FV_PM(_off); "
                            "uint8_t _li = (uint8_t)(_ri ^ _lmA); if ((int)_li >= %d) goto _L_sentinel; "
                            "_dt[_ni].meta = (uint32_t)_li; _dt[_ni].imm = ((((_ev ^ _pm) * _imA) + _iaA) ^ _pm); } break;\n",
                            lbl_val, rd_hdr, nlocals);
                    } else {
                        sb_appendf(out, "            case %uu: { %s (void)_off; (void)_ev; (void)(_ri ^ _lmA); } break;\n", lbl_val, rd_hdr);
                    }
                    break;
                }
                case FPVM_LOC_LE_IMM_JZ: {
                    const char *rd_hdr = (((unsigned)(FIR_SYNTH_OP_SWAP) & 2u) == 0u)
                        ? "uint8_t _ri; _VM_RD8(_ri); size_t _coff = _pc; uint64_t _ec; _VM_RD64(_ec); size_t _poff = _pc; uint32_t _tg; _VM_RD32(_tg);"
                        : "size_t _poff = _pc; uint32_t _tg; _VM_RD32(_tg); size_t _coff = _pc; uint64_t _ec; _VM_RD64(_ec); uint8_t _ri; _VM_RD8(_ri);";
                    if (nlocals > 0) {
                        sb_appendf(out,
                            "            case %uu: { %s uint64_t _pm = _FV_PM(_coff); "
                            "uint64_t _c = ((((_ec ^ _pm) * _imA) + _iaA) ^ _pm); "
                            "uint8_t _li = (uint8_t)(_ri ^ _lmA); if ((int)_li >= %d) goto _L_sentinel; "
                            "_dt[_ni].meta = (uint32_t)_li; _dt[_ni].imm = _c ^ _dt_imask; "
                            "_jkind[_ni] = 2u; _jraw[_ni] = _tg ^ (uint32_t)_FV_PM(_poff); } break;\n",
                            lbl_val, rd_hdr, nlocals);
                    } else {
                        sb_appendf(out, "            case %uu: { %s (void)_coff; (void)_ec; (void)_poff; (void)_tg; (void)(_ri ^ _lmA); } break;\n", lbl_val, rd_hdr);
                    }
                    break;
                }
                case FPVM_LOC_LT_LOC_JZ: {
                    const char *rd_hdr = (((unsigned)(FIR_SYNTH_OP_SWAP) & 4u) == 0u)
                        ? "uint8_t _ra, _rb; _VM_RD8(_ra); _VM_RD8(_rb); size_t _poff = _pc; uint32_t _tg; _VM_RD32(_tg);"
                        : "size_t _poff = _pc; uint32_t _tg; _VM_RD32(_tg); uint8_t _rb, _ra; _VM_RD8(_rb); _VM_RD8(_ra);";
                    if (nlocals > 0) {
                        sb_appendf(out,
                            "            case %uu: { %s uint8_t _la = (uint8_t)(_ra ^ _lmA), _lb = (uint8_t)(_rb ^ _lmB); "
                            "if ((int)_la >= %d || (int)_lb >= %d) goto _L_sentinel; "
                            "_dt[_ni].meta = ((uint32_t)_lb << 8) | (uint32_t)_la; "
                            "_jkind[_ni] = 2u; _jraw[_ni] = _tg ^ (uint32_t)_FV_PM(_poff); } break;\n",
                            lbl_val, rd_hdr, nlocals, nlocals);
                    } else {
                        sb_appendf(out, "            case %uu: { %s (void)(_ra ^ _lmA); (void)(_rb ^ _lmB); _jkind[_ni] = 2u; _jraw[_ni] = _tg ^ (uint32_t)_FV_PM(_poff); } break;\n", lbl_val, rd_hdr);
                    }
                    break;
                }
                case FPVM_MUL_IMM:
                    sb_appendf(out,
                        "            case %uu: { size_t _off = _pc; uint64_t _ev; _VM_RD64(_ev); uint64_t _pm = _FV_PM(_off); "
                        "_dt[_ni].imm = _VM_DEC_U64_SW(_ev, _pm) ^ _dt_imask; } break;\n",
                        lbl_val);
                    break;
                case FPVM_MOD_IMM:
                    sb_appendf(out,
                        "            case %uu: { size_t _off = _pc; uint64_t _ev; _VM_RD64(_ev); uint64_t _pm = _FV_PM(_off); "
                        "uint64_t _mc = _VM_DEC_U64_SW(_ev, _pm); _dt[_ni].imm = _mc ^ _dt_imask; "
                        "if (_mc == 0ULL) { _dt[_ni].meta = 0xFEu; _dt[_ni].imm2 = _dt_imask; } "
                        "else if ((_mc & (_mc - 1ULL)) == 0ULL) { _dt[_ni].meta = 0xFFu; _dt[_ni].imm2 = (_mc - 1ULL) ^ _dt_imask; } "
                        "else { unsigned _l = 0u; uint64_t _tmp = _mc; while (_tmp > 1ULL) { _tmp >>= 1; _l++; } "
                        "uint64_t _diff = (_l == 63u) ? (0ULL - _mc) : (((uint64_t)1ULL << (_l + 1u)) - _mc); "
                        "uint64_t _rem = _diff, _q = 0ULL; "
                        "for (unsigned _bi = 0u; _bi < 64u; _bi++) { int _cy = (_rem >> 63) != 0ULL; _rem <<= 1; _q <<= 1; if (_cy || _rem >= _mc) { _rem -= _mc; _q |= 1ULL; } } "
                        "_dt[_ni].meta = _l; _dt[_ni].imm2 = (_q + 1ULL) ^ _dt_imask; } } break;\n",
                        lbl_val);
                    break;
                case FPVM_ADD_IMM_S:
                    sb_appendf(out,
                        "            case %uu: { size_t _off = _pc; uint64_t _ev; _VM_RD64(_ev); uint64_t _pm = _FV_PM(_off); "
                        "_dt[_ni].imm = _VM_DEC_U64_SW(_ev, _pm); } break;\n",
                        lbl_val);
                    break;
                default:
                    break;
            }
        }
        sb_append_cstr(out,
            "            default: break;\n"
            "        }\n"
            "        _ni++;\n"
            "    }\n"
            "    if (_pc != _blen) goto _L_sentinel;\n"
            "    _pc2i[_blen] = (uint16_t)_ni;\n"
            "    {\n"
            "        uint8_t _sop = _fv_dec_op(_FV_B(_blen));\n");
#if FIR_VAR_VM_TOPOLOGY == 1
        sb_append_cstr(out, "        _dt[_ni].op = ((((uint32_t)(_sop & 127u) ^ _sw_k) * _sw_m)) & 127u;\n");
#elif FIR_VAR_VM_TOPOLOGY == 2
        sb_append_cstr(out, "        _dt[_ni].op = (uint32_t)(_jt_hi[(_sop >> 4) & 7u] ^ _jt_lo[_sop & 15u]) & 127u;\n");
#else
        sb_append_cstr(out, "        _dt[_ni].op = (uint32_t)(_sop & 127u);\n");
#endif
        sb_append_cstr(out,
            "        _dt[_ni].imm = 0ULL;\n"
            "        _dt[_ni].imm2 = 0ULL;\n"
            "        _dt[_ni].meta = 0u;\n"
            "    }\n"
            "    for (size_t _ji = 0u; _ji < _ni; _ji++) {\n"
            "        uint8_t _jk = _jkind[_ji];\n"
            "        if (_jk != 0u) {\n"
            "            uint32_t _rp = _jraw[_ji];\n"
            "            if ((size_t)_rp > _blen) goto _L_sentinel;\n"
            "            uint16_t _ti = _pc2i[_rp];\n"
            "            if (_ti == 0xFFFFu) goto _L_sentinel;\n"
            "            if (_jk == 1u) _dt[_ji].meta = (uint32_t)_ti;\n"
            "            else _dt[_ji].meta |= ((uint32_t)_ti << 16);\n"
            "        }\n"
            "    }\n"
            "    const _fv_dt_t *_ip = _dt;\n"
            "    for (;;) {\n"
            "        const _fv_dt_t *_cur = _ip++;\n"
            "        switch (_cur->op) {\n");
    } else {
        sb_append_cstr(out,
            "    for (;;) {\n"
            "        uint8_t _op = _fv_dec_op(_FV_B(_pc));\n"
            "        _pc++;\n");
#if FIR_VAR_VM_TOPOLOGY == 1
        sb_append_cstr(out, "        switch (((((uint32_t)(_op & 127u) ^ _sw_k) * _sw_m)) & 127u) {\n");
#elif FIR_VAR_VM_TOPOLOGY == 2
        sb_append_cstr(out,
            "        uint32_t _idx = (uint32_t)(_jt_hi[(_op >> 4) & 7u] ^ _jt_lo[_op & 15u]);\n"
            "        switch (_idx & 127u) {\n");
#else
        sb_append_cstr(out, "        switch (_op & 127u) {\n");
#endif
    }

    for (int slot = 0; slot < FIR_POLY_VM_V2_SLOTS; slot++) {
        int op = (int)fctx->dec_op[slot];
        if (op > FPVM_V2_OP_COUNT + 8) continue;
        sb_appendf(out, "        case %uu: ", (unsigned)_PIC_CASE_FOR(slot));
        switch (op) {
            case FPVM_NOP:
                sb_append_cstr(out, "{ _B ^= _sd_mix; } break;\n");
                break;
            case FPVM_PUSH_U64:
                if (use_vm_fast) {
                    sb_append_cstr(out, "{ _VM_PUSH_RAW(_cur->imm); } break;\n");
                } else {
                    sb_append_cstr(out, "{ size_t _off = _pc; uint64_t _v; _VM_RD64(_v); uint64_t _pm = _FV_PM(_off); _VM_PUSH_RAW(_B_UNWRAP(((((_v ^ _pm) * _imA) + _iaA) ^ _pm))); } break;\n");
                }
                break;
            case FPVM_PUSH_U64_B:
                if (use_vm_fast) {
                    sb_append_cstr(out, "{ _VM_PUSH_RAW(_cur->imm); } break;\n");
                } else {
                    sb_appendf(out, "{ size_t _off = _pc; uint64_t _v; _VM_RD64(_v); uint64_t _pm = _FV_PM(_off); _VM_PUSH_RAW(_B_UNWRAP(((_fv_rotr(_v ^ _ikB ^ _pm, %uu) * _imB) + _iaB) ^ (_pm >> 17))); } break;\n",
                               fctx->imm_rB);
                }
                break;
            case FPVM_PUSH_U8:
                if (use_vm_fast) {
                    sb_append_cstr(out, "{ _VM_PUSH_RAW(_cur->imm); } break;\n");
                } else {
                    sb_append_cstr(out, "{ uint8_t _b; _VM_RD8(_b); _VM_PUSH_RAW(_B_ENC((uint64_t)_b)); } break;\n");
                }
                break;
            case FPVM_PUSH_0:
                sb_append_cstr(out, "{ _VM_PUSH_RAW(_enc0); } break;\n");
                break;
            case FPVM_PUSH_1:
                sb_append_cstr(out, "{ _VM_PUSH_RAW(_enc1); } break;\n");
                break;
            case FPVM_LOAD_LOC:
                if (use_vm_fast) {
                    if (nlocals > 0) sb_append_cstr(out, "{ _VM_PUSH_RAW(_loc[_cur->meta]); } break;\n");
                    else sb_append_cstr(out, "{ _VM_PUSH_RAW(_enc0); } break;\n");
                } else if (nlocals > 0) {
                    sb_appendf(out, "{ uint8_t _ri; _VM_RD8(_ri); uint8_t _li = (uint8_t)(_ri ^ _lmA); _VM_PUSH_RAW((int)_li < %d ? _loc[_li] : _enc0); } break;\n", nlocals);
                } else {
                    sb_append_cstr(out, "{ uint8_t _ri; _VM_RD8(_ri); (void)(_ri ^ _lmA); _VM_PUSH_RAW(_enc0); } break;\n");
                }
                break;
            case FPVM_LOAD_LOC_B:
                if (use_vm_fast) {
                    if (nlocals > 0) sb_append_cstr(out, "{ _VM_PUSH_RAW(_loc[_cur->meta]); } break;\n");
                    else sb_append_cstr(out, "{ _VM_PUSH_RAW(_enc0); } break;\n");
                } else if (nlocals > 0) {
                    sb_appendf(out, "{ uint8_t _ri; _VM_RD8(_ri); uint8_t _li = (uint8_t)(_ri ^ _lmB); _VM_PUSH_RAW((int)_li < %d ? _loc[_li] : _enc0); } break;\n", nlocals);
                } else {
                    sb_append_cstr(out, "{ uint8_t _ri; _VM_RD8(_ri); (void)(_ri ^ _lmB); _VM_PUSH_RAW(_enc0); } break;\n");
                }
                break;
            case FPVM_STORE_LOC:
                if (use_vm_fast) {
                    if (nlocals > 0) sb_append_cstr(out, "{ _loc[_cur->meta] = _RAW_POP(); } break;\n");
                    else sb_append_cstr(out, "{ _VM_DROP(); } break;\n");
                } else if (nlocals > 0) {
                    sb_appendf(out, "{ uint8_t _ri; _VM_RD8(_ri); uint8_t _li = (uint8_t)(_ri ^ _lmA); uint64_t _sv = _RAW_POP(); if ((int)_li < %d) _loc[_li] = _sv; } break;\n", nlocals);
                } else {
                    sb_append_cstr(out, "{ uint8_t _ri; _VM_RD8(_ri); (void)(_ri ^ _lmA); _VM_DROP(); } break;\n");
                }
                break;
            case FPVM_STORE_LOC_B:
                if (use_vm_fast) {
                    if (nlocals > 0) sb_append_cstr(out, "{ _loc[_cur->meta] = _RAW_POP(); } break;\n");
                    else sb_append_cstr(out, "{ _VM_DROP(); } break;\n");
                } else if (nlocals > 0) {
                    sb_appendf(out, "{ uint8_t _ri; _VM_RD8(_ri); uint8_t _li = (uint8_t)(_ri ^ _lmB); uint64_t _sv = _RAW_POP(); if ((int)_li < %d) _loc[_li] = _sv; } break;\n", nlocals);
                } else {
                    sb_append_cstr(out, "{ uint8_t _ri; _VM_RD8(_ri); (void)(_ri ^ _lmB); _VM_DROP(); } break;\n");
                }
                break;
            case FPVM_POP:
                sb_append_cstr(out, "{ _VM_DROP(); } break;\n");
                break;
            case FPVM_DUP:
                sb_append_cstr(out, "{ _VM_DUP(); } break;\n");
                break;
            case FPVM_SWAP:
                sb_append_cstr(out, "{ _VM_SWAP(); } break;\n");
                break;
            case FPVM_OVER:
                sb_append_cstr(out, "{ _VM_OVER(); } break;\n");
                break;
            case FPVM_STMT_CAP:
                sb_append_cstr(out, "{ _VM_STMT_CAP(); } break;\n");
                break;
            case FPVM_ADD:
                if (!use_mask) {
                    sb_append_cstr(out, "{ _BIN_PREP_RAW(_ea, _eb); _BIN_SET_TOP(_WRAP(_UNWRAP(_ea) + _UNWRAP(_eb) - _B)); } break;\n");
                } else {
                    sb_append_cstr(out, "{ _BIN_PREP_DEC(_a, _b); _BIN_SET_TOP(_ENC((_a + _b) & _wm)); } break;\n");
                }
                break;
            case FPVM_ADD_B:
                if (!use_mask) {
#if FIR_FORGE_MBA_FAMILY == 1 || FIR_FORGE_MBA_FAMILY == 3
                    sb_append_cstr(out, "{ _BIN_PREP_RAW(_ea, _eb); _BIN_SET_TOP(_WRAP(_UNWRAP(_eb) + (_UNWRAP(_ea) - _B))); } break;\n");
#else
                    sb_append_cstr(out, "{ _BIN_PREP_RAW(_ea, _eb); _BIN_SET_TOP(_WRAP((_UNWRAP(_ea) - _B) + _UNWRAP(_eb))); } break;\n");
#endif
                } else {
#if FIR_FORGE_MBA_FAMILY == 1
                    sb_append_cstr(out, "{ _BIN_PREP_DEC(_a, _b); uint64_t _t1 = (_a ^ _b); _FV_BARRIER(_t1); _BIN_SET_TOP(_ENC((_t1 + ((_a & _b) << 1)) & _wm)); } break;\n");
#elif FIR_FORGE_MBA_FAMILY == 2
                    sb_append_cstr(out, "{ _BIN_PREP_DEC(_a, _b); uint64_t _t1 = (_a | _b); _FV_BARRIER(_t1); _BIN_SET_TOP(_ENC((_t1 + (_a & _b)) & _wm)); } break;\n");
#elif FIR_FORGE_MBA_FAMILY == 3
                    sb_append_cstr(out, "{ _BIN_PREP_DEC(_a, _b); uint64_t _t1 = (_a - (~_b)); _FV_BARRIER(_t1); _BIN_SET_TOP(_ENC((_t1 - 1ULL) & _wm)); } break;\n");
#else
                    sb_append_cstr(out, "{ _BIN_PREP_DEC(_a, _b); uint64_t _t1 = ((_a | _b) << 1); _FV_BARRIER(_t1); _BIN_SET_TOP(_ENC((_t1 - (_a ^ _b)) & _wm)); } break;\n");
#endif
                }
                break;
            case FPVM_SUB:
                if (!use_mask) {
                    sb_append_cstr(out, "{ _BIN_PREP_RAW(_ea, _eb); _BIN_SET_TOP(_WRAP(_UNWRAP(_ea) - _UNWRAP(_eb) + _B)); } break;\n");
                } else {
                    sb_append_cstr(out, "{ _BIN_PREP_DEC(_a, _b); _BIN_SET_TOP(_ENC((_a - _b) & _wm)); } break;\n");
                }
                break;
            case FPVM_SUB_B:
                if (!use_mask) {
                    sb_append_cstr(out, "{ _BIN_PREP_RAW(_ea, _eb); _BIN_SET_TOP(_WRAP((_UNWRAP(_ea) + _B) - _UNWRAP(_eb))); } break;\n");
                } else {
#if FIR_FORGE_MBA_FAMILY == 1
                    sb_append_cstr(out, "{ _BIN_PREP_DEC(_a, _b); uint64_t _t1 = (_a ^ _b); _FV_BARRIER(_t1); _BIN_SET_TOP(_ENC((_t1 - (((~_a) & _b) << 1)) & _wm)); } break;\n");
#elif FIR_FORGE_MBA_FAMILY == 2
                    sb_append_cstr(out, "{ _BIN_PREP_DEC(_a, _b); uint64_t _t1 = ((_a & (~_b)) << 1); _FV_BARRIER(_t1); _BIN_SET_TOP(_ENC((_t1 - (_a ^ _b)) & _wm)); } break;\n");
#elif FIR_FORGE_MBA_FAMILY == 3
                    sb_append_cstr(out, "{ _BIN_PREP_DEC(_a, _b); uint64_t _t1 = (_a + (~_b)); _FV_BARRIER(_t1); _BIN_SET_TOP(_ENC((_t1 + 1ULL) & _wm)); } break;\n");
#else
                    sb_append_cstr(out, "{ _BIN_PREP_DEC(_a, _b); uint64_t _t1 = (_a & (~_b)); _FV_BARRIER(_t1); _BIN_SET_TOP(_ENC((_t1 - ((~_a) & _b)) & _wm)); } break;\n");
#endif
                }
                break;
            case FPVM_MUL:
                if (!use_mask) {
                    sb_append_cstr(out, "{ _BIN_PREP_RD(_ea, _b); _BIN_SET_TOP(_WRAP((_UNWRAP(_ea) - _B) * _b + _B)); } break;\n");
                } else {
                    sb_append_cstr(out, "{ _BIN_PREP_DEC(_a, _b); _BIN_SET_TOP(_ENC((_a * _b) & _wm)); } break;\n");
                }
                break;
            case FPVM_MUL_B:
                if (!use_mask) {
                    sb_append_cstr(out, "{ _BIN_PREP_RD(_ea, _b); uint64_t _e0 = _UNWRAP(_ea) - _B; _BIN_SET_TOP(_WRAP((_e0 * (_b + _mc) - _e0 * _mc) + _B)); } break;\n");
                } else {
                    sb_append_cstr(out, "{ _BIN_PREP_DEC(_a, _b); uint64_t _t1 = ((_a + _mc) * _b); _BIN_SET_TOP(_ENC((_t1 - (_mc * _b)) & _wm)); } break;\n");
                }
                break;
            case FPVM_DIV:
                sb_appendf(out, "{ _BIN_PREP_DEC(_a, _b); _BIN_SET_TOP(_ENC(_b ? ((_a / _b)%s) : 0ULL)); } break;\n", msuf);
                break;
            case FPVM_MOD:
                sb_appendf(out, "{ _BIN_PREP_DEC(_a, _b); _BIN_SET_TOP(_ENC(_b ? ((_a %% _b)%s) : 0ULL)); } break;\n", msuf);
                break;
            case FPVM_NEG:
                if (!use_mask) {
                    sb_append_cstr(out, "{ _UNA_PREP_RAW(_ea); _UNA_SET_TOP(_WRAP((_B + _B) - _UNWRAP(_ea))); } break;\n");
                } else {
                    sb_append_cstr(out, "{ _UNA_PREP_RAW(_ea); uint64_t _a = _DEC(_ea); _UNA_SET_TOP(_ENC((0ULL - _a) & _wm)); } break;\n");
                }
                break;
            case FPVM_AND:
                sb_appendf(out, "{ _BIN_PREP_DEC(_a, _b); _BIN_SET_TOP(_ENC((_a & _b)%s)); } break;\n", msuf);
                break;
            case FPVM_OR:
                sb_appendf(out, "{ _BIN_PREP_DEC(_a, _b); _BIN_SET_TOP(_ENC((_a | _b)%s)); } break;\n", msuf);
                break;
            case FPVM_XOR:
                sb_appendf(out, "{ _BIN_PREP_DEC(_a, _b); _BIN_SET_TOP(_ENC((_a ^ _b)%s)); } break;\n", msuf);
                break;
            case FPVM_XOR_B:
#if FIR_FORGE_MBA_FAMILY == 1
                sb_appendf(out, "{ _BIN_PREP_DEC(_a, _b); uint64_t _t1 = (_a | _b); _FV_BARRIER(_t1); _BIN_SET_TOP(_ENC((_t1 - (_a & _b))%s)); } break;\n", msuf);
#elif FIR_FORGE_MBA_FAMILY == 2
                sb_appendf(out, "{ _BIN_PREP_DEC(_a, _b); uint64_t _t1 = (_a | _b); _FV_BARRIER(_t1); _BIN_SET_TOP(_ENC((_t1 - (_a & _b))%s)); } break;\n", msuf);
#elif FIR_FORGE_MBA_FAMILY == 3
                sb_appendf(out, "{ _BIN_PREP_DEC(_a, _b); uint64_t _t1 = (_a & (~_b)); _FV_BARRIER(_t1); _BIN_SET_TOP(_ENC((_t1 | ((~_a) & _b))%s)); } break;\n", msuf);
#else
                sb_appendf(out, "{ _BIN_PREP_DEC(_a, _b); uint64_t _t1 = (_a + _b); _FV_BARRIER(_t1); _BIN_SET_TOP(_ENC((_t1 - ((_a & _b) << 1))%s)); } break;\n", msuf);
#endif
                break;
            case FPVM_NOT:
                sb_appendf(out, "{ _UNA_PREP_RAW(_ea); uint64_t _a = _DEC(_ea); _UNA_SET_TOP(_ENC((~_a)%s)); } break;\n", msuf);
                break;
            case FPVM_SHL:
                sb_appendf(out, "{ _BIN_PREP_DEC(_a, _b); _BIN_SET_TOP(_ENC((_b < 64ULL ? (_a << _b) : 0ULL)%s)); } break;\n", msuf);
                break;
            case FPVM_SHR:
                sb_appendf(out, "{ _BIN_PREP_DEC(_a, _b); _BIN_SET_TOP(_ENC((_b < 64ULL ? (_a >> _b) : 0ULL)%s)); } break;\n", msuf);
                break;
            case FPVM_LAND:
                sb_append_cstr(out, "{ _BIN_PREP_RAW(_ea, _eb); _BIN_SET_TOP((_ea != _enc0 && _eb != _enc0) ? _enc1 : _enc0); } break;\n");
                break;
            case FPVM_LOR:
                sb_append_cstr(out, "{ _BIN_PREP_RAW(_ea, _eb); _BIN_SET_TOP((_ea != _enc0 || _eb != _enc0) ? _enc1 : _enc0); } break;\n");
                break;
            case FPVM_LNOT:
                sb_append_cstr(out, "{ _UNA_PREP_RAW(_ea); _UNA_SET_TOP((_ea == _enc0) ? _enc1 : _enc0); } break;\n");
                break;
            case FPVM_EQ:
                sb_append_cstr(out, "{ _BIN_PREP_RAW(_ea, _eb); _BIN_SET_TOP((_B_WRAP(_ea) == _B_WRAP(_eb)) ? _enc1 : _enc0); } break;\n");
                break;
            case FPVM_NE:
                sb_append_cstr(out, "{ _BIN_PREP_RAW(_ea, _eb); _BIN_SET_TOP((_B_WRAP(_ea) != _B_WRAP(_eb)) ? _enc1 : _enc0); } break;\n");
                break;
            case FPVM_LT:
                sb_append_cstr(out, "{ _BIN_PREP_BDEC(_a, _b); _BIN_SET_TOP((_a < _b) ? _enc1 : _enc0); } break;\n");
                break;
            case FPVM_LE:
                sb_append_cstr(out, "{ _BIN_PREP_BDEC(_a, _b); _BIN_SET_TOP((_a <= _b) ? _enc1 : _enc0); } break;\n");
                break;
            case FPVM_GT:
                sb_append_cstr(out, "{ _BIN_PREP_BDEC(_a, _b); _BIN_SET_TOP((_a > _b) ? _enc1 : _enc0); } break;\n");
                break;
            case FPVM_GE:
                sb_append_cstr(out, "{ _BIN_PREP_BDEC(_a, _b); _BIN_SET_TOP((_a >= _b) ? _enc1 : _enc0); } break;\n");
                break;
            case FPVM_JMP:
                if (use_vm_fast) {
                    sb_append_cstr(out, "{ _ip = _dt + _cur->meta; } break;\n");
                } else {
                    sb_append_cstr(out, "{ uint32_t _tg; _VM_RD32(_tg); if ((size_t)_tg > _blen) goto _L_sentinel; _pc = (size_t)_tg; } break;\n");
                }
                break;
            case FPVM_JZ:
                if (use_vm_fast) {
                    sb_append_cstr(out, "{ uint64_t _ec = _RAW_POP(); if (_ec == _enc0) _ip = _dt + _cur->meta; } break;\n");
                } else {
                    sb_append_cstr(out, "{ uint32_t _tg; _VM_RD32(_tg); uint64_t _ec = _RAW_POP(); if (_ec == _enc0) { if ((size_t)_tg > _blen) goto _L_sentinel; _pc = (size_t)_tg; } } break;\n");
                }
                break;
            case FPVM_JNZ:
                if (use_vm_fast) {
                    sb_append_cstr(out, "{ uint64_t _ec = _RAW_POP(); if (_ec != _enc0) _ip = _dt + _cur->meta; } break;\n");
                } else {
                    sb_append_cstr(out, "{ uint32_t _tg; _VM_RD32(_tg); uint64_t _ec = _RAW_POP(); if (_ec != _enc0) { if ((size_t)_tg > _blen) goto _L_sentinel; _pc = (size_t)_tg; } } break;\n");
                }
                break;
            case FPVM_LOOP_BEGIN:
                if (use_vm_fast) {
                    sb_append_cstr(out, "{ uint64_t _lim = _DEC_POP(); if (_lim == 0ULL) { _ip = _dt + _cur->meta; } else { if (_lp >= _lp_end) goto _L_sentinel; *_lp++ = _lim; } } break;\n");
                } else {
                    sb_append_cstr(out, "{ uint32_t _tg; _VM_RD32(_tg); uint64_t _lim = _DEC_POP(); if (_lim == 0ULL) { if ((size_t)_tg > _blen) goto _L_sentinel; _pc = (size_t)_tg; } else { if (_lp >= _lp_end) goto _L_sentinel; *_lp++ = _lim; } } break;\n");
                }
                break;
            case FPVM_LOOP_NEXT:
                if (use_vm_fast) {
                    sb_append_cstr(out, "{ if (_lp <= _lrem) goto _L_sentinel; if (--_lp[-1] > 0ULL) { _ip = _dt + _cur->meta; } else { --_lp; } } break;\n");
                } else {
                    sb_append_cstr(out, "{ uint32_t _tg; _VM_RD32(_tg); if (_lp <= _lrem) goto _L_sentinel; if (--_lp[-1] > 0ULL) { if ((size_t)_tg > _blen) goto _L_sentinel; _pc = (size_t)_tg; } else { --_lp; } } break;\n");
                }
                break;
            case FPVM_LOOP_BREAK:
                if (use_vm_fast) {
                    sb_append_cstr(out, "{ if (_lp <= _lrem) goto _L_sentinel; --_lp; _ip = _dt + _cur->meta; } break;\n");
                } else {
                    sb_append_cstr(out, "{ uint32_t _tg; _VM_RD32(_tg); if (_lp <= _lrem || (size_t)_tg > _blen) goto _L_sentinel; --_lp; _pc = (size_t)_tg; } break;\n");
                }
                break;
            case FPVM_CALL_USER: {
                const char *call_hdr = use_vm_fast
                    ? "uint32_t _cm = _cur->meta; uint32_t _fi = _cm >> 16; uint8_t _na = (uint8_t)((_cm >> 8) & 0xFFu); uint8_t _hr = (uint8_t)(_cm & 0xFFu);"
                    : "uint16_t _fi16; uint8_t _na, _hr; _VM_RD16(_fi16); _VM_RD8(_na); _VM_RD8(_hr); if (_na > 16u) goto _L_sentinel; uint32_t _fi = (uint32_t)_fi16;";
                if (has_self_rec) {
                    sb_appendf(out,
                        "{ %s _TOS_SPILL(); "
                        "if (_fi == %uu && _fr_depth < _FIR_SELF_MAX && ((size_t)(_st_end - _sp) > 18u) && ((size_t)(_lp_end - _lp) > 8u)) { "
                        "%s _fr_fb[_fr_depth] = _fb; _fr_lp[_fr_depth] = _lp; _fr_hr[_fr_depth] = _hr; ",
                        call_hdr, (unsigned)fctx->fn_id,
                        use_vm_fast ? "_fr_ip[_fr_depth] = _ip;" : "_fr_pc[_fr_depth] = _pc;");
                    if (nlocals > 0) {
                        sb_appendf(out,
                            "for (int _k = 0; _k < %d; _k++) _fr_loc[_fr_depth][_k] = _loc[_k]; "
                            "_fr_depth++; if (_fr_depth > _fr_max) _fr_max = _fr_depth; "
                            "int _na_s = ((int)_na < %d) ? (int)_na : %d; "
                            "if (_sp >= _fb && (size_t)(_sp - _fb) >= (size_t)_na) { _sp -= _na; for (int _k = 0; _k < _na_s; _k++) _loc[_k] = _sp[_k]; } "
                            "else { for (int _k = (int)_na - 1; _k >= 0; _k--) { uint64_t _ev = _RAW_POP(); if (_k < _na_s) _loc[_k] = _ev; } } "
                            "for (int _k = _na_s; _k < %d; _k++) _loc[_k] = _enc0; ",
                            nlocals, nlocals, nlocals, nlocals);
                    } else {
                        sb_append_cstr(out,
                            "_fr_depth++; if (_sp >= _fb && (size_t)(_sp - _fb) >= (size_t)_na) _sp -= _na; else _sp = _fb; ");
                    }
                    sb_appendf(out,
                        "_sp[0] = _enc0; _sp[1] = _enc0; _sp += 2; _fb = _sp; %s break; } "
                        "uint64_t _ca[16]; for (int _k = (int)_na - 1; _k >= 0; _k--) _ca[_k] = _B_DEC(_RAW_POP()); "
                        "uint64_t _cr = _fv_pic_call_user(_fi, _ca, (int)_na, _bcp, _wm_mask, _wm_taint); if (_hr) _VM_PUSH_RAW(_B_ENC(_cr)); } break;\n",
                        use_vm_fast ? "_ip = _dt;" : "_pc = 0u;");
                } else {
                    sb_appendf(out,
                        "{ %s uint64_t _ca[16]; for (int _k = (int)_na - 1; _k >= 0; _k--) _ca[_k] = _B_DEC(_RAW_POP()); "
                        "uint64_t _cr = _fv_pic_call_user(_fi, _ca, (int)_na, _bcp, _wm_mask, _wm_taint); if (_hr) _VM_PUSH_RAW(_B_ENC(_cr)); } break;\n",
                        call_hdr);
                }
                break;
            }
            case FPVM_RET:
                if (has_self_rec) {
                    sb_appendf(out,
                        "{ if (_fr_depth > 0u) { uint64_t _erv = _RAW_POP(); _TOS_CLEAR(); _sp = _fb - 2; --_fr_depth; "
                        "%s _fb = _fr_fb[_fr_depth]; _lp = _fr_lp[_fr_depth]; ",
                        use_vm_fast ? "_ip = _fr_ip[_fr_depth];" : "_pc = _fr_pc[_fr_depth];");
                    if (nlocals > 0) {
                        sb_appendf(out, "for (int _k = 0; _k < %d; _k++) _loc[_k] = _fr_loc[_fr_depth][_k]; ", nlocals);
                    }
                    sb_append_cstr(out,
                        "if (_fr_hr[_fr_depth]) { _VM_PUSH_RAW(_erv); } break; } "
                        "_ret = _B_DEC(_RAW_POP()); _ret_ok = 1; goto _L_end; }\n");
                } else {
                    sb_append_cstr(out, "{ _ret = _B_DEC(_RAW_POP()); _ret_ok = 1; goto _L_end; }\n");
                }
                break;
            case FPVM_RET_VOID:
                if (has_self_rec) {
                    sb_appendf(out,
                        "{ if (_fr_depth > 0u) { _TOS_CLEAR(); _sp = _fb - 2; --_fr_depth; "
                        "%s _fb = _fr_fb[_fr_depth]; _lp = _fr_lp[_fr_depth]; ",
                        use_vm_fast ? "_ip = _fr_ip[_fr_depth];" : "_pc = _fr_pc[_fr_depth];");
                    if (nlocals > 0) {
                        sb_appendf(out, "for (int _k = 0; _k < %d; _k++) _loc[_k] = _fr_loc[_fr_depth][_k]; ", nlocals);
                    }
                    sb_append_cstr(out,
                        "if (_fr_hr[_fr_depth]) { _VM_PUSH_RAW(_enc0); } break; } "
                        "_ret = 0ULL; _ret_ok = 1; goto _L_end; }\n");
                } else {
                    sb_append_cstr(out, "{ _ret = 0ULL; _ret_ok = 1; goto _L_end; }\n");
                }
                break;
            case FPVM_ROT:
                sb_append_cstr(out, "{ _VM_ROT(); } break;\n");
                break;
            case FPVM_INC:
                if (!use_mask) {
                    sb_append_cstr(out, "{ _UNA_PREP_RAW(_ea); _UNA_SET_TOP(_WRAP(_UNWRAP(_ea) + _A)); } break;\n");
                } else {
                    sb_append_cstr(out, "{ _UNA_PREP_RAW(_ea); _UNA_SET_TOP(_ENC((_DEC(_ea) + 1ULL) & _wm)); } break;\n");
                }
                break;
            case FPVM_ASSERT:
                sb_append_cstr(out, "{ uint64_t _al = _B_DEC(_RAW_POP()); uint64_t _ac = _B_DEC(_RAW_POP()); (void)_al; if (!_ac) goto _L_sentinel; _VM_PUSH_RAW(_enc0); } break;\n");
                break;
            case FPVM_I64_LT:
                sb_append_cstr(out, "{ _BIN_PREP_BDEC(_a, _b); _BIN_SET_TOP(((int64_t)_a < (int64_t)_b) ? _enc1 : _enc0); } break;\n");
                break;
            case FPVM_I64_LE:
                sb_append_cstr(out, "{ _BIN_PREP_BDEC(_a, _b); _BIN_SET_TOP(((int64_t)_a <= (int64_t)_b) ? _enc1 : _enc0); } break;\n");
                break;
            case FPVM_I64_GT:
                sb_append_cstr(out, "{ _BIN_PREP_BDEC(_a, _b); _BIN_SET_TOP(((int64_t)_a > (int64_t)_b) ? _enc1 : _enc0); } break;\n");
                break;
            case FPVM_I64_GE:
                sb_append_cstr(out, "{ _BIN_PREP_BDEC(_a, _b); _BIN_SET_TOP(((int64_t)_a >= (int64_t)_b) ? _enc1 : _enc0); } break;\n");
                break;
            case FPVM_I64_DIV:
                sb_appendf(out, "{ _BIN_PREP_DEC(_a, _b); _BIN_SET_TOP(_ENC(_fv_i64_div(_a, _b)%s)); } break;\n", msuf);
                break;
            case FPVM_I64_MOD:
                sb_appendf(out, "{ _BIN_PREP_DEC(_a, _b); _BIN_SET_TOP(_ENC(_fv_i64_mod(_a, _b)%s)); } break;\n", msuf);
                break;
            case FPVM_I64_SHR:
                sb_appendf(out, "{ _BIN_PREP_DEC(_a, _b); _BIN_SET_TOP(_ENC(_fv_i64_shr(_a, _b)%s)); } break;\n", msuf);
                break;
            case FPVM_F64_ADD:
                sb_append_cstr(out, "{ _BIN_PREP_DEC(_a, _b); _BIN_SET_TOP(_ENC(_fv_d2u(_fv_u2d(_a) + _fv_u2d(_b)))); } break;\n");
                break;
            case FPVM_F64_SUB:
                sb_append_cstr(out, "{ _BIN_PREP_DEC(_a, _b); _BIN_SET_TOP(_ENC(_fv_d2u(_fv_u2d(_a) - _fv_u2d(_b)))); } break;\n");
                break;
            case FPVM_F64_MUL:
                sb_append_cstr(out, "{ _BIN_PREP_DEC(_a, _b); _BIN_SET_TOP(_ENC(_fv_d2u(_fv_u2d(_a) * _fv_u2d(_b)))); } break;\n");
                break;
            case FPVM_F64_DIV:
                sb_append_cstr(out, "{ _BIN_PREP_DEC(_a, _b); _BIN_SET_TOP(_ENC(_fv_d2u(_fv_u2d(_a) / _fv_u2d(_b)))); } break;\n");
                break;
            case FPVM_F64_NEG:
                sb_append_cstr(out, "{ _UNA_PREP_RAW(_ea); uint64_t _a = _DEC(_ea); _UNA_SET_TOP(_ENC(_fv_d2u(-_fv_u2d(_a)))); } break;\n");
                break;
            case FPVM_F64_EQ:
                sb_append_cstr(out, "{ _BIN_PREP_BDEC(_a, _b); _BIN_SET_TOP((_fv_u2d(_a) == _fv_u2d(_b)) ? _enc1 : _enc0); } break;\n");
                break;
            case FPVM_F64_NE:
                sb_append_cstr(out, "{ _BIN_PREP_BDEC(_a, _b); _BIN_SET_TOP((_fv_u2d(_a) != _fv_u2d(_b)) ? _enc1 : _enc0); } break;\n");
                break;
            case FPVM_F64_LT:
                sb_append_cstr(out, "{ _BIN_PREP_BDEC(_a, _b); _BIN_SET_TOP((_fv_u2d(_a) < _fv_u2d(_b)) ? _enc1 : _enc0); } break;\n");
                break;
            case FPVM_F64_LE:
                sb_append_cstr(out, "{ _BIN_PREP_BDEC(_a, _b); _BIN_SET_TOP((_fv_u2d(_a) <= _fv_u2d(_b)) ? _enc1 : _enc0); } break;\n");
                break;
            case FPVM_F64_GT:
                sb_append_cstr(out, "{ _BIN_PREP_BDEC(_a, _b); _BIN_SET_TOP((_fv_u2d(_a) > _fv_u2d(_b)) ? _enc1 : _enc0); } break;\n");
                break;
            case FPVM_F64_GE:
                sb_append_cstr(out, "{ _BIN_PREP_BDEC(_a, _b); _BIN_SET_TOP((_fv_u2d(_a) >= _fv_u2d(_b)) ? _enc1 : _enc0); } break;\n");
                break;
            case FPVM_I64_TO_F64:
                sb_append_cstr(out, "{ _UNA_PREP_RAW(_ea); uint64_t _a = _DEC(_ea); _UNA_SET_TOP(_ENC(_fv_d2u((double)(int64_t)_a))); } break;\n");
                break;
            case FPVM_U64_TO_F64:
                sb_append_cstr(out, "{ _UNA_PREP_RAW(_ea); uint64_t _a = _DEC(_ea); _UNA_SET_TOP(_ENC(_fv_d2u((double)_a))); } break;\n");
                break;
            case FPVM_F64_TO_I64:
                sb_appendf(out, "{ _UNA_PREP_RAW(_ea); uint64_t _a = _DEC(_ea); _UNA_SET_TOP(_ENC(((uint64_t)(int64_t)_fv_u2d(_a))%s)); } break;\n", msuf);
                break;
            case FPVM_F64_TO_U64:
                sb_appendf(out, "{ _UNA_PREP_RAW(_ea); uint64_t _a = _DEC(_ea); _UNA_SET_TOP(_ENC(((uint64_t)_fv_u2d(_a))%s)); } break;\n", msuf);
                break;
            case FPVM_PRINT_STR:
            case FPVM_PRINT_I64:
            case FPVM_PRINT_F64:
            case FPVM_BYTES_NEW:
            case FPVM_BYTES_GET:
            case FPVM_BYTES_SET:
            case FPVM_BYTES_LEN:
            case FPVM_BYTES_FREE:
                sb_append_cstr(out, "{ goto _L_sentinel; }\n");
                break;
            case FPVM_BIJ_EQ:
            case FPVM_BIJ_NE: {
                const char *cmp_op = (op == FPVM_BIJ_NE) ? "!=" : "==";
                const char *pc_set = use_vm_fast ? "_pc = (size_t)_cur->meta; " : "";
                if (((unsigned)(FIR_SYNTH_OP_SWAP) & 8u) == 0u) {
                    sb_appendf(out,
                        "{ %ssize_t _o1 = _pc; uint64_t _es; _VM_RD64(_es); "
                        "size_t _o2 = _pc; uint64_t _el; _VM_RD64(_el); "
                        "size_t _o3 = _pc; uint64_t _eh; _VM_RD64(_eh); "
                        "uint64_t _pm1 = _FV_PM(_o1), _pm2 = _FV_PM(_o2), _pm3 = _FV_PM(_o3); "
                        "uint64_t _sl = ((((_es ^ _pm1) * _imA) + _iaA) ^ _pm1); "
                        "uint64_t _tl = ((((_el ^ _pm2) * _imA) + _iaA) ^ _pm2); "
                        "uint64_t _th = ((((_eh ^ _pm3) * _imA) + _iaA) ^ _pm3); "
                        "_UNA_PREP_RAW(_ea); uint64_t _val = _B_DEC(_ea)%s; "
                        "uint64_t _hl = 0ULL, _hh = 0ULL; "
                        "_fv_owh128(_val, _sl ^ _sd_mix, &_hl, &_hh); "
                        "_UNA_SET_TOP((((_hl ^ _tl) | (_hh ^ _th)) %s 0ULL) ? _enc1 : _enc0); } break;\n",
                        pc_set, msuf, cmp_op);
                } else {
                    sb_appendf(out,
                        "{ %ssize_t _o1 = _pc; uint64_t _eh; _VM_RD64(_eh); "
                        "size_t _o2 = _pc; uint64_t _es; _VM_RD64(_es); "
                        "size_t _o3 = _pc; uint64_t _el; _VM_RD64(_el); "
                        "uint64_t _pm1 = _FV_PM(_o1), _pm2 = _FV_PM(_o2), _pm3 = _FV_PM(_o3); "
                        "uint64_t _th = ((((_eh ^ _pm1) * _imA) + _iaA) ^ _pm1); "
                        "uint64_t _sl = ((((_es ^ _pm2) * _imA) + _iaA) ^ _pm2); "
                        "uint64_t _tl = ((((_el ^ _pm3) * _imA) + _iaA) ^ _pm3); "
                        "_UNA_PREP_RAW(_ea); uint64_t _val = _B_DEC(_ea)%s; "
                        "uint64_t _hl = 0ULL, _hh = 0ULL; "
                        "_fv_owh128(_val, _sl ^ _sd_mix, &_hl, &_hh); "
                        "_UNA_SET_TOP((((_hl ^ _tl) | (_hh ^ _th)) %s 0ULL) ? _enc1 : _enc0); } break;\n",
                        pc_set, msuf, cmp_op);
                }
                break;
            }
            case FPVM_LOC_INC:
                if (use_vm_fast) {
                    if (nlocals > 0) {
                        if (!use_mask) sb_append_cstr(out, "{ uint32_t _li = _cur->meta; _loc[_li] = _WRAP(_UNWRAP(_loc[_li]) + _A); } break;\n");
                        else sb_append_cstr(out, "{ uint32_t _li = _cur->meta; _loc[_li] = _ENC((_DEC(_loc[_li]) + 1ULL) & _wm); } break;\n");
                    } else {
                        sb_append_cstr(out, "{ } break;\n");
                    }
                } else if (nlocals > 0) {
                    if (!use_mask) {
                        sb_appendf(out,
                            "{ uint8_t _ri; _VM_RD8(_ri); uint8_t _li = (uint8_t)(_ri ^ _lmA); "
                            "if ((int)_li < %d) _loc[_li] = _WRAP(_UNWRAP(_loc[_li]) + _A); } break;\n",
                            nlocals);
                    } else {
                        sb_appendf(out,
                            "{ uint8_t _ri; _VM_RD8(_ri); uint8_t _li = (uint8_t)(_ri ^ _lmA); "
                            "if ((int)_li < %d) _loc[_li] = _ENC((_DEC(_loc[_li]) + 1ULL) & _wm); } break;\n",
                            nlocals);
                    }
                } else {
                    sb_append_cstr(out, "{ uint8_t _ri; _VM_RD8(_ri); (void)(_ri ^ _lmA); } break;\n");
                }
                break;
            case FPVM_LOC_ADD_IMM:
            case FPVM_LOC_SUB_IMM: {
                const char *aop = (op == FPVM_LOC_ADD_IMM) ? "+" : "-";
                if (use_vm_fast) {
                    if (nlocals > 0) {
                        if (!use_mask) sb_appendf(out, "{ _VM_PUSH_RAW(_WRAP(_UNWRAP(_loc[_cur->meta]) %s _cur->imm)); } break;\n", aop);
                        else sb_appendf(out, "{ _VM_PUSH((_DEC(_loc[_cur->meta]) %s (_cur->imm * _Ai)) & _wm); } break;\n", aop);
                    } else {
                        sb_append_cstr(out, "{ _VM_PUSH_RAW(_enc0); } break;\n");
                    }
                } else {
                    const char *rd_hdr = (((unsigned)(FIR_SYNTH_OP_SWAP) & 1u) == 0u)
                        ? "uint8_t _ri; _VM_RD8(_ri); size_t _off = _pc; uint64_t _ev; _VM_RD64(_ev);"
                        : "size_t _off = _pc; uint64_t _ev; _VM_RD64(_ev); uint8_t _ri; _VM_RD8(_ri);";
                    if (nlocals > 0) {
                        if (!use_mask) {
                            sb_appendf(out,
                                "{ %s uint64_t _pm = _FV_PM(_off); "
                                "uint64_t _d = ((((_ev ^ _pm) * _imA) + _iaA) ^ _pm); "
                                "uint8_t _li = (uint8_t)(_ri ^ _lmA); "
                                "uint64_t _lv = ((int)_li < %d) ? _loc[_li] : _enc0; "
                                "_VM_PUSH_RAW(_WRAP(_UNWRAP(_lv) %s _d)); } break;\n",
                                rd_hdr, nlocals, aop);
                        } else {
                            sb_appendf(out,
                                "{ %s uint64_t _pm = _FV_PM(_off); "
                                "uint64_t _d = ((((_ev ^ _pm) * _imA) + _iaA) ^ _pm); "
                                "uint8_t _li = (uint8_t)(_ri ^ _lmA); "
                                "uint64_t _lv = ((int)_li < %d) ? _loc[_li] : _enc0; "
                                "_VM_PUSH((_DEC(_lv) %s (_d * _Ai)) & _wm); } break;\n",
                                rd_hdr, nlocals, aop);
                        }
                    } else {
                        sb_appendf(out, "{ %s (void)_off; (void)_ev; (void)(_ri ^ _lmA); _VM_PUSH_RAW(_enc0); } break;\n", rd_hdr);
                    }
                }
                break;
            }
            case FPVM_LOC_LE_IMM_JZ:
                if (use_vm_fast) {
                    if (nlocals > 0) sb_append_cstr(out, "{ uint32_t _m = _cur->meta; if (_DEC(_loc[_m & 0xFFFFu]) > (_cur->imm ^ _dt_imask)) _ip = _dt + (_m >> 16); } break;\n");
                    else sb_append_cstr(out, "{ } break;\n");
                } else {
                    const char *rd_hdr = (((unsigned)(FIR_SYNTH_OP_SWAP) & 2u) == 0u)
                        ? "uint8_t _ri; _VM_RD8(_ri); size_t _coff = _pc; uint64_t _ec; _VM_RD64(_ec); size_t _poff = _pc; uint32_t _tg; _VM_RD32(_tg);"
                        : "size_t _poff = _pc; uint32_t _tg; _VM_RD32(_tg); size_t _coff = _pc; uint64_t _ec; _VM_RD64(_ec); uint8_t _ri; _VM_RD8(_ri);";
                    if (nlocals > 0) {
                        sb_appendf(out,
                            "{ %s uint64_t _pm = _FV_PM(_coff); "
                            "uint64_t _c = ((((_ec ^ _pm) * _imA) + _iaA) ^ _pm); "
                            "uint8_t _li = (uint8_t)(_ri ^ _lmA); "
                            "uint64_t _v = _DEC(((int)_li < %d) ? _loc[_li] : _enc0); "
                            "if (_v > _c) { _tg ^= (uint32_t)_FV_PM(_poff); if ((size_t)_tg > _blen) goto _L_sentinel; _pc = (size_t)_tg; } } break;\n",
                            rd_hdr, nlocals);
                    } else {
                        sb_appendf(out, "{ %s (void)_coff; (void)_ec; (void)_poff; (void)_tg; (void)(_ri ^ _lmA); } break;\n", rd_hdr);
                    }
                }
                break;
            case FPVM_LOC_LT_LOC_JZ:
                if (use_vm_fast) {
                    if (nlocals > 0) sb_append_cstr(out, "{ uint32_t _m = _cur->meta; if (_DEC(_loc[_m & 0xFFu]) >= _DEC(_loc[(_m >> 8) & 0xFFu])) _ip = _dt + (_m >> 16); } break;\n");
                    else sb_append_cstr(out, "{ _ip = _dt + (_cur->meta >> 16); } break;\n");
                } else {
                    const char *rd_hdr = (((unsigned)(FIR_SYNTH_OP_SWAP) & 4u) == 0u)
                        ? "uint8_t _ra, _rb; _VM_RD8(_ra); _VM_RD8(_rb); size_t _poff = _pc; uint32_t _tg; _VM_RD32(_tg);"
                        : "size_t _poff = _pc; uint32_t _tg; _VM_RD32(_tg); uint8_t _rb, _ra; _VM_RD8(_rb); _VM_RD8(_ra);";
                    if (nlocals > 0) {
                        sb_appendf(out,
                            "{ %s "
                            "uint8_t _la = (uint8_t)(_ra ^ _lmA), _lb = (uint8_t)(_rb ^ _lmB); "
                            "uint64_t _va = _DEC(((int)_la < %d) ? _loc[_la] : _enc0); "
                            "uint64_t _vb = _DEC(((int)_lb < %d) ? _loc[_lb] : _enc0); "
                            "if (_va >= _vb) { _tg ^= (uint32_t)_FV_PM(_poff); if ((size_t)_tg > _blen) goto _L_sentinel; _pc = (size_t)_tg; } } break;\n",
                            rd_hdr, nlocals, nlocals);
                    } else {
                        sb_appendf(out,
                            "{ %s _tg ^= (uint32_t)_FV_PM(_poff); (void)(_ra ^ _lmA); (void)(_rb ^ _lmB); "
                            "if ((size_t)_tg > _blen) goto _L_sentinel; _pc = (size_t)_tg; } break;\n",
                            rd_hdr);
                    }
                }
                break;
            case FPVM_MUL_IMM:
                if (use_vm_fast) {
                    if (!use_mask) sb_append_cstr(out, "{ _UNA_PREP_RAW(_ea); uint64_t _c = _cur->imm ^ _dt_imask; _UNA_SET_TOP(_WRAP((_UNWRAP(_ea) - _B) * _c + _B)); } break;\n");
                    else sb_append_cstr(out, "{ _UNA_PREP_RAW(_ea); uint64_t _c = _cur->imm ^ _dt_imask; _UNA_SET_TOP(_ENC((_DEC(_ea) * _c) & _wm)); } break;\n");
                } else {
                    if (!use_mask) sb_append_cstr(out, "{ size_t _off = _pc; uint64_t _ev; _VM_RD64(_ev); uint64_t _pm = _FV_PM(_off); uint64_t _c = _VM_DEC_U64_SW(_ev, _pm); _UNA_PREP_RAW(_ea); _UNA_SET_TOP(_WRAP((_UNWRAP(_ea) - _B) * _c + _B)); } break;\n");
                    else sb_append_cstr(out, "{ size_t _off = _pc; uint64_t _ev; _VM_RD64(_ev); uint64_t _pm = _FV_PM(_off); uint64_t _c = _VM_DEC_U64_SW(_ev, _pm); _UNA_PREP_RAW(_ea); _UNA_SET_TOP(_ENC((_DEC(_ea) * _c) & _wm)); } break;\n");
                }
                break;
            case FPVM_ADD_IMM_S:
                if (use_vm_fast) {
                    if (!use_mask) sb_append_cstr(out, "{ _UNA_PREP_RAW(_ea); _UNA_SET_TOP(_WRAP(_UNWRAP(_ea) + _cur->imm)); } break;\n");
                    else sb_append_cstr(out, "{ _UNA_PREP_RAW(_ea); _UNA_SET_TOP(_ENC((_DEC(_ea) + (_cur->imm * _Ai)) & _wm)); } break;\n");
                } else {
                    if (!use_mask) sb_append_cstr(out, "{ size_t _off = _pc; uint64_t _ev; _VM_RD64(_ev); uint64_t _pm = _FV_PM(_off); uint64_t _d = _VM_DEC_U64_SW(_ev, _pm); _UNA_PREP_RAW(_ea); _UNA_SET_TOP(_WRAP(_UNWRAP(_ea) + _d)); } break;\n");
                    else sb_append_cstr(out, "{ size_t _off = _pc; uint64_t _ev; _VM_RD64(_ev); uint64_t _pm = _FV_PM(_off); uint64_t _d = _VM_DEC_U64_SW(_ev, _pm); _UNA_PREP_RAW(_ea); _UNA_SET_TOP(_ENC((_DEC(_ea) + (_d * _Ai)) & _wm)); } break;\n");
                }
                break;
            case FPVM_MOD_IMM:
                if (use_vm_fast) {
                    sb_appendf(out,
                        "{ _UNA_PREP_RAW(_ea); uint64_t _a = _DEC(_ea); uint32_t _ml = _cur->meta; uint64_t _r; "
                        "if (_FV_LIKELY(_ml < 64u)) {\n"
                        "#if defined(__SIZEOF_INT128__)\n"
                        "__extension__ typedef unsigned __int128 _fv_u128_t;\n"
                        "uint64_t _c = _cur->imm ^ _dt_imask; uint64_t _m = _cur->imm2 ^ _dt_imask;\n"
                        "uint64_t _t = (uint64_t)(((_fv_u128_t)_a * (_fv_u128_t)_m) >> 64);\n"
                        "uint64_t _q = (_t + ((_a - _t) >> 1)) >> _ml; _r = _a - _q * _c;\n"
                        "#else\n"
                        "uint64_t _c = _cur->imm ^ _dt_imask; _r = _a %% _c;\n"
                        "#endif\n"
                        "} else if (_ml == 0xFFu) { _r = _a & (_cur->imm2 ^ _dt_imask); } else { _r = 0ULL; } "
                        "_UNA_SET_TOP(_ENC(_r%s)); } break;\n", msuf);
                } else {
                    sb_appendf(out, "{ size_t _off = _pc; uint64_t _ev; _VM_RD64(_ev); uint64_t _pm = _FV_PM(_off); uint64_t _c = _VM_DEC_U64_SW(_ev, _pm); _UNA_PREP_RAW(_ea); uint64_t _a = _DEC(_ea); uint64_t _r = _c ? (((_c & (_c - 1ULL)) == 0ULL) ? (_a & (_c - 1ULL)) : (_a %% _c)) : 0ULL; _UNA_SET_TOP(_ENC(_r%s)); } break;\n", msuf);
                }
                break;
            case FPVM_V2_OP_COUNT:
                sb_append_cstr(out, "goto _L_sentinel;\n");
                break;
            default: {
                uint64_t dk = fir_poly_splitmix64(&fctx->rng);
                sb_appendf(out, "{ _B = (_B ^ 0x%016llxULL) + _A; goto _L_sentinel; }\n", (unsigned long long)dk);
                break;
            }
        }
    }

    sb_append_cstr(out,
        "        default: goto _L_sentinel;\n"
        "        }\n"
        "    }\n"
        "    _L_sentinel:\n"
        "    _ret = (_ks0 ^ _ks1) + (_A ^ _B);\n");
    if (use_vm_fast) {
        sb_append_cstr(out,
            "    { volatile unsigned char *_dz = (volatile unsigned char *)_dt; for (size_t _wi = 0u; _wi < sizeof(_dt); _wi++) _dz[_wi] = 0u; }\n");
    }
    if (has_self_rec && nlocals > 0) {
        sb_appendf(out,
            "    for (uint32_t _fd = 0u; _fd < _fr_max; _fd++) {\n"
            "        for (int _fk = 0; _fk < %d; _fk++) ((volatile uint64_t *)_fr_loc[_fd])[_fk] = 0ULL;\n"
            "    }\n",
            nlocals);
    }
    sb_append_cstr(out,
        "    return _ret;\n"
        "    _L_end:\n"
        "    if (!_ret_ok) {\n"
        "        _ret = (_ks0 ^ _ks1) + (_A ^ _B);\n"
        "    }\n");
    if (use_vm_fast) {
        sb_append_cstr(out,
            "    { volatile unsigned char *_dz = (volatile unsigned char *)_dt; for (size_t _wi = 0u; _wi < sizeof(_dt); _wi++) _dz[_wi] = 0u; }\n");
    }
    if (has_self_rec && nlocals > 0) {
        sb_appendf(out,
            "    for (uint32_t _fd = 0u; _fd < _fr_max; _fd++) {\n"
            "        for (int _fk = 0; _fk < %d; _fk++) ((volatile uint64_t *)_fr_loc[_fd])[_fk] = 0ULL;\n"
            "    }\n",
            nlocals);
    }
    if (has_self_rec) {
        sb_append_cstr(out, "    #undef _FIR_SELF_MAX\n");
    }
    sb_append_cstr(out,
        "    #undef _SB\n"
        "    #undef _ST_END\n"
        "    #undef _FV_ABORT\n"
        "    #undef _FV_LIKELY\n"
        "    #undef _TOS_SPILL\n"
        "    #undef _TOS_CLEAR\n"
        "    #undef _VM_DROP\n"
        "    #undef _VM_DUP\n"
        "    #undef _VM_SWAP\n"
        "    #undef _VM_OVER\n"
        "    #undef _VM_STMT_CAP\n"
        "    #undef _VM_ROT\n"
        "    #undef _BIN_PREP_RAW\n"
        "    #undef _BIN_PREP_DEC\n"
        "    #undef _BIN_PREP_BDEC\n"
        "    #undef _BIN_PREP_RD\n"
        "    #undef _BIN_SET_TOP\n"
        "    #undef _UNA_PREP_RAW\n"
        "    #undef _UNA_SET_TOP\n"
        "    #undef _VM_RD8\n"
        "    #undef _VM_RD16_LE\n"
        "    #undef _VM_RD32_LE\n"
        "    #undef _VM_RD64_LE\n"
        "    #undef _VM_RD16\n"
        "    #undef _VM_RD32\n"
        "    #undef _VM_RD64\n"
        "    #undef _VM_DEC_U64_SW\n"
        "    #undef _VM_PUSH_RAW\n"
        "    #undef _VM_PUSH\n"
        "    #undef _RAW_POP\n"
        "    #undef _DEC_POP\n"
        "    #undef _ENC\n"
        "    #undef _DEC\n"
        "    #undef _B_ENC\n"
        "    #undef _B_DEC\n"
        "    #undef _WRAP\n"
        "    #undef _UNWRAP\n"
        "    #undef _B_WRAP\n"
        "    #undef _B_UNWRAP\n"
        "    #undef _FV_LO\n"
        "    #undef _FV_HI\n"
        "    #undef _FV_KP_BASE\n"
        "    #undef _FV_KP\n"
        "    #undef _FV_PG_BASE\n"
        "    #undef _FV_PG\n"
        "    #undef _FV_B\n"
        "    #undef _FV_PM\n"
        "    return _ret;\n"
        "}\n");
    #undef _PIC_CASE_FOR
}


FIR_X25519_MAYBE_UNUSED
static int fir_compile_pic_polyvm_blob(
    const char *jud_src,
    size_t jud_len,
    const uint8_t seed32[32],
    uint8_t **blob_out,
    size_t *blob_len_out,
    FirWmMeta *wm_out
) {
    if (!jud_src || jud_len == 0u || !seed32 || !blob_out || !blob_len_out || !wm_out) {
        return -1;
    }
    *blob_out = NULL;
    *blob_len_out = 0u;
    memset(wm_out, 0, sizeof(*wm_out));

    JTokVec tv;
    if (jud_tokenize(jud_src, jud_len, &tv) != 0) {
        return -1;
    }

    size_t pos = 0u;
    uint64_t word_mask = 0xFFULL;
    if (pos + 2u < tv.count && tv.items[pos].kind == JTOK_PERCENT &&
        tv.items[pos + 1u].kind == JTOK_IDENT && tv.items[pos + 2u].kind == JTOK_SEMI) {
        if (jtok_eq(&tv.items[pos + 1u], "u8")) word_mask = 0xFFULL;
        else if (jtok_eq(&tv.items[pos + 1u], "u16")) word_mask = 0xFFFFULL;
        else if (jtok_eq(&tv.items[pos + 1u], "u32")) word_mask = 0xFFFFFFFFULL;
        else if (jtok_eq(&tv.items[pos + 1u], "u64")) word_mask = 0xFFFFFFFFFFFFFFFFULL;
        pos += 3u;
    }

    JFnInfo fns[512];
    int n_fns = 0;
    size_t top_start = 0u, top_end = 0u;

    while (pos < tv.count && tv.items[pos].kind != JTOK_EOF) {
        if (tv.items[pos].kind == JTOK_COLON_IDENT &&
            pos + 1u < tv.count && tv.items[pos + 1u].kind == JTOK_OP &&
            jtok_eq(&tv.items[pos + 1u], "<")) {
            if (n_fns >= 512) {
                free(tv.items);
                return -1;
            }
            JFnInfo *fn = &fns[n_fns++];
            memset(fn, 0, sizeof(*fn));
            fn->has_ret = 1;
            size_t nl = tv.items[pos].len < sizeof(fn->name) - 1u ? tv.items[pos].len : sizeof(fn->name) - 1u;
            memcpy(fn->name, tv.items[pos].ptr, nl);
            fn->name[nl] = '\0';
            pos += 2u;
            while (pos < tv.count && !(tv.items[pos].kind == JTOK_OP && jtok_eq(&tv.items[pos], ">"))) {
                if (tv.items[pos].kind == JTOK_IDENT) {
                    if (fn->argc >= 16) {
                        free(tv.items);
                        return -1;
                    }
                    size_t pl = tv.items[pos].len < 63u ? tv.items[pos].len : 63u;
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
                free(tv.items);
                return -1;
            }
            pos++;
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

    int has_top = (top_end > top_start);
    int total_slots = n_fns + (has_top ? 1 : 0);
    if (total_slots <= 0 || total_slots > 129) {
        free(tv.items);
        return -1;
    }

    int entry_slot = -1;
    if (has_top) {
        entry_slot = n_fns;
    } else {
        for (int fi = 0; fi < n_fns; fi++) {
            if (strcmp(fns[fi].name, "main") == 0) {
                entry_slot = fi;
                break;
            }
        }
        if (entry_slot < 0 && n_fns > 0) entry_slot = n_fns - 1;
    }
    if (entry_slot < 0) {
        free(tv.items);
        return -1;
    }

    FirPolyVmV2Ctx pctx;
    fir_poly_vm_v2_ctx_init(&pctx, seed32, (const uint8_t *)jud_src, jud_len);

    FirPolyVmFnCtx *fctxs = (FirPolyVmFnCtx *)calloc((size_t)total_slots, sizeof(FirPolyVmFnCtx));
    JVmBuf *vmbcs = (JVmBuf *)calloc((size_t)total_slots, sizeof(JVmBuf));
    int *fn_nlocals = (int *)calloc((size_t)total_slots, sizeof(int));
    int *fn_has_loop = (int *)calloc((size_t)total_slots, sizeof(int));
    int *fn_has_self_rec = (int *)calloc((size_t)total_slots, sizeof(int));
    uint32_t *fn_n_insns = (uint32_t *)calloc((size_t)total_slots, sizeof(uint32_t));
    size_t *fn_bc_off = (size_t *)calloc((size_t)total_slots, sizeof(size_t));
    uint8_t *bc_pool = NULL;
    StrBuf csrc;
    sb_init(&csrc);
    int ret_rc = -1;

    if (!fctxs || !vmbcs || !fn_nlocals || !fn_has_loop || !fn_has_self_rec || !fn_n_insns || !fn_bc_off) {
        goto cleanup;
    }

    /* Identify shielded leaf helpers eligible for --vm-fast inlining in Tier 2 PIC */
    uint8_t pic_leaf[512];
    memset(pic_leaf, 0, sizeof(pic_leaf));
    if (fir_vm_fast_enabled()) {
        for (int gi = 0; gi < n_fns; gi++) {
            if (gi != entry_slot && jud_fn_is_inlinable_leaf(tv.items, fns, n_fns, gi, NULL, NULL)) {
                pic_leaf[gi] = 1u;
            }
        }
    }

    FirPicTardosSlots tardos_emit;
    memset(&tardos_emit, 0, sizeof(tardos_emit));
    size_t total_bc = 0u;
    for (int fi = 0; fi < total_slots; fi++) {
        int is_top = (fi == n_fns);
        size_t bstart = is_top ? top_start : fns[fi].body_start;
        size_t bend = is_top ? top_end : fns[fi].body_end;
        int has_ret = is_top ? 1 : fns[fi].has_ret;

        /* Freestanding PIC blob rejects strings, non-f64 hostcalls, print, and heap bytes */
        for (size_t ti = bstart; ti < bend; ti++) {
            const JTok *tok = &tv.items[ti];
            int is_inline_f64_hc = (tok->kind == JTOK_HC && tok->hc_argc == 2u &&
                                    tok->hc_id >= 20u && tok->hc_id <= 23u);
            if ((tok->kind == JTOK_HC && !is_inline_f64_hc) || tok->kind == JTOK_STR ||
                (tok->kind == JTOK_OP && jtok_eq(tok, "!")) ||
                (tok->kind == JTOK_COLON_IDENT &&
                 (jtok_eq(tok, "print_str") || jtok_eq(tok, "print_i64") || jtok_eq(tok, "print_f64") ||
                  jtok_eq(tok, "bytes_new_u16") ||
                  jtok_eq(tok, "bytes_get_u16") || jtok_eq(tok, "bytes_set_u16") ||
                  jtok_eq(tok, "bytes_len_u16") || jtok_eq(tok, "bytes_free")))) {
                goto cleanup;
            }
        }
        if (jud_verify_call_arities(tv.items, bstart, bend, fns, n_fns, is_top ? "__top" : fns[fi].name) != 0) {
            goto cleanup;
        }

        JNameSet locals;
        memset(&locals, 0, sizeof(locals));
        if (!is_top) {
            for (int k = 0; k < fns[fi].argc; k++) {
                if (jns_add(&locals, fns[fi].params[k], strlen(fns[fi].params[k])) != 0) {
                    goto cleanup;
                }
            }
        }
        for (size_t ti = bstart; ti + 2u < bend; ti++) {
            if (tv.items[ti].kind == JTOK_LBRACK &&
                tv.items[ti + 1u].kind == JTOK_IDENT &&
                tv.items[ti + 2u].kind == JTOK_DCOLON) {
                if (jns_add(&locals, tv.items[ti + 1u].ptr, tv.items[ti + 1u].len) != 0) {
                    goto cleanup;
                }
            }
        }

        JVmStrTab vmstrs;
        memset(&vmstrs, 0, sizeof(vmstrs));
        uint64_t fn_chk = 0ULL;
        int ok = 0;
        if (fir_vm_fast_enabled()) {
            JTokVec inl_tv;
            JStrArena inl_arena;
            JNameSet inl_locals = locals;
            int did_inl = jud_inline_body_tokens(tv.items, bstart, bend, fns, n_fns,
                                                 pic_leaf, &inl_locals, &inl_tv, &inl_arena);
            if (did_inl) {
                fir_poly_vm_fn_ctx_init(&fctxs[fi], &pctx, (uint32_t)fi);
                ok = jud_try_compile_body_vm_ex(inl_tv.items, 0u, inl_tv.count, fns, n_fns, &inl_locals,
                                                word_mask, has_ret, &fctxs[fi], &vmbcs[fi],
                                                &vmstrs, &fn_chk, NULL, &fn_has_loop[fi],
                                                &fn_has_self_rec[fi], &fn_n_insns[fi],
                                                (fi == entry_slot) ? &tardos_emit : NULL);
                if (ok) locals = inl_locals;
            }
            free(inl_tv.items);
            jarena_free(&inl_arena);
        }
        if (!ok) {
            fir_poly_vm_fn_ctx_init(&fctxs[fi], &pctx, (uint32_t)fi);
            ok = jud_try_compile_body_vm_ex(tv.items, bstart, bend, fns, n_fns, &locals,
                                            word_mask, has_ret, &fctxs[fi], &vmbcs[fi],
                                            &vmstrs, &fn_chk, NULL, &fn_has_loop[fi],
                                            &fn_has_self_rec[fi], &fn_n_insns[fi],
                                            (fi == entry_slot) ? &tardos_emit : NULL);
        }
        fn_nlocals[fi] = locals.count;
        free(vmstrs.items);
        if (!ok || vmbcs[fi].len == 0u) {
            goto cleanup;
        }
        fn_bc_off[fi] = total_bc;
        total_bc += vmbcs[fi].len;
    }

    if (total_bc == 0u || total_bc > (4u * 1024u * 1024u)) {
        goto cleanup;
    }

    bc_pool = (uint8_t *)malloc(total_bc);
    if (!bc_pool) goto cleanup;
    for (int fi = 0; fi < total_slots; fi++) {
        memcpy(bc_pool + fn_bc_off[fi], vmbcs[fi].data, vmbcs[fi].len);
    }

    /* Generate unique 80-byte random compile-time marker & watermark secrets */
    uint64_t marker_u64[10];
    uint8_t marker_bytes[80];
    if (fir_2fa_urandom(marker_bytes, sizeof(marker_bytes)) != 0) {
        goto cleanup;
    }
    for (int i = 0; i < 10; i++) {
        marker_u64[i] = fir_x25519_load_le64(marker_bytes + (size_t)i * 8u);
    }

    uint64_t base_inv[4];
    uint64_t slot_pad[4];
    for (int i = 0; i < 4; i++) {
        base_inv[i] = fir_poly_splitmix64(&pctx.rng);
        if (base_inv[i] == 0ULL) base_inv[i] = 0xA5A5A5A5A5A5A5A5ULL ^ (uint64_t)(i + 1);
        slot_pad[i] = fir_poly_splitmix64(&pctx.rng);
    }

    /* Emit freestanding PIC Poly-VM v4 C source */
    sb_append_cstr(&csrc,
        "#include <stddef.h>\n"
        "#include <stdint.h>\n\n"
        "#if defined(__GNUC__) || defined(__clang__)\n"
        "#define _FV_UNUSED __attribute__((unused))\n"
        "#define _FV_BARRIER(x) __asm__(\"\" : \"+r\"(x))\n"
        "#define _FV_M(v) (__extension__ ({ uint64_t _mv = (uint64_t)(v); __asm__(\"\" : \"+r\"(_mv)); _mv; }))\n"
        "#else\n"
        "#define _FV_UNUSED\n"
        "#define _FV_BARRIER(x) do { (void)(x); } while (0)\n"
        "#define _FV_M(v) (*(volatile uint64_t[]){ (uint64_t)(v) })\n"
        "#endif\n"
        "_FV_UNUSED static inline uint64_t _fv_rotr(uint64_t x, unsigned r) {\n"
        "    r &= 63u; return r ? ((x >> r) | (x << (64u - r))) : x;\n"
        "}\n"
        "_FV_UNUSED static inline uint64_t _fv_rotl(uint64_t x, unsigned r) {\n"
        "    r &= 63u; return r ? ((x << r) | (x >> (64u - r))) : x;\n"
        "}\n"
        "_FV_UNUSED static inline uint64_t _fv_bswap64(uint64_t x) {\n"
        "#if defined(__GNUC__) || defined(__clang__)\n"
        "    return __builtin_bswap64(x);\n"
        "#else\n"
        "    return ((x & 0x00000000000000FFULL) << 56) | ((x & 0x000000000000FF00ULL) << 40) |\n"
        "           ((x & 0x0000000000FF0000ULL) << 24) | ((x & 0x00000000FF000000ULL) << 8)  |\n"
        "           ((x & 0x000000FF00000000ULL) >> 8)  | ((x & 0x0000FF0000000000ULL) >> 24) |\n"
        "           ((x & 0x00FF000000000000ULL) >> 40) | ((x & 0xFF00000000000000ULL) >> 56);\n"
        "#endif\n"
        "}\n");
    fir_synth_emit_wrap_c(&csrc);
    sb_append_cstr(&csrc,
        "_FV_UNUSED static inline uint64_t _fv_bpass(uint64_t u, uint64_t xm) {\n"
        "    uint64_t w = _fv_wrap(u, xm);\n"
        "    _FV_BARRIER(w);\n"
        "    return _fv_unwrap(w, xm);\n"
        "}\n");
    fir_synth_emit_owh_c(&csrc);
    fir_synth_emit_ks_mix_c(&csrc);
    fir_synth_emit_bc_helpers_c(&csrc);
    jud_emit_i64_f64_helpers_c(&csrc, 1);
    sb_append_cstr(&csrc, "\n");

    /* Aligned .rodata vault: hdr[10] (80 bytes) immediately followed by bc[TOTAL_BC] (0 padding) */
    sb_appendf(&csrc,
        "typedef struct __attribute__((aligned(8))) {\n"
        "    uint64_t hdr[10];\n"
        "    uint8_t bc[%zu];\n"
        "} _fv_vault_t;\n"
        "_Static_assert(offsetof(_fv_vault_t, bc) == 80u, \"vault bc offset\");\n"
        "static const _fv_vault_t _fv_vault = {\n"
        "    {\n",
        total_bc);
    for (int i = 0; i < 10; i++) {
        sb_appendf(&csrc, "        0x%016llxULL%s\n",
                   (unsigned long long)marker_u64[i], (i == 9) ? "" : ",");
    }
    sb_append_cstr(&csrc, "    },\n    {\n");
    for (size_t i = 0u; i < total_bc; i++) {
        if ((i & 15u) == 0u) sb_append_cstr(&csrc, "        ");
        sb_appendf(&csrc, "0x%02xu%s", (unsigned)bc_pool[i],
                   (i + 1u == total_bc) ? "\n" : (((i & 15u) == 15u) ? ",\n" : ", "));
    }
    sb_append_cstr(&csrc, "    }\n};\n\n");

    /* Forward declaration of inter-function dispatcher */
    sb_append_cstr(&csrc,
        "static uint64_t _fv_pic_call_user(uint32_t idx, const uint64_t *a, int nargs, "
        "const uint8_t *_bcp, uint64_t _wm_mask, uint64_t _wm_taint);\n\n");

    for (int fi = 0; fi < total_slots; fi++) {
        jud_emit_pic_vm_fn_runner(&csrc, &fctxs[fi], fn_bc_off[fi], vmbcs[fi].len, fn_nlocals[fi], word_mask, fn_has_loop[fi], fn_has_self_rec[fi], fn_n_insns[fi]);
    }

    sb_append_cstr(&csrc,
        "static uint64_t _fv_pic_call_user(uint32_t idx, const uint64_t *a, int nargs, "
        "const uint8_t *_bcp, uint64_t _wm_mask, uint64_t _wm_taint) {\n"
        "    (void)a; (void)nargs; (void)_bcp; (void)_wm_mask; (void)_wm_taint;\n"
        "    switch (idx) {\n");
    for (int fi = 0; fi < n_fns; fi++) {
        sb_appendf(&csrc,
            "        case %uu: return _fv_pic_run_%u(a, nargs, _bcp, _wm_mask, _wm_taint);\n",
            (unsigned)fi, (unsigned)fi);
    }
    sb_append_cstr(&csrc,
        "        default: return 0ULL;\n"
        "    }\n"
        "}\n\n");

    /* Entry point placed at offset 0 via .text.entry */
    sb_append_cstr(&csrc,
        "__attribute__((section(\".text.entry\"), used))\n"
        "uint64_t fir_entry(void) {\n"
        "    const volatile uint64_t *_vp = _fv_vault.hdr;\n"
        "    __asm__ volatile(\"\" : \"+r\"(_vp) : : \"memory\");\n"
        "    const uint8_t *_bcp = _fv_vault.bc;\n"
        "    __asm__ volatile(\"\" : \"+r\"(_bcp) : : \"memory\");\n"
        "    uint64_t _wm_mask = _vp[0];\n"
        "    uint64_t _fnv = ");
    jud_sb_append_masked_u64_rng(&csrc, &pctx.rng, 0xCBF29CE484222325ULL, 0);
    sb_append_cstr(&csrc, ";\n    const uint64_t _fnvp = ");
    jud_sb_append_masked_u64_rng(&csrc, &pctx.rng, 0x100000001B3ULL, 0);
    sb_appendf(&csrc,
        ";\n"
        "    for (size_t _i = 0u; _i < %zuu; _i++) {\n"
        "        _fnv ^= (uint64_t)_bcp[_i];\n"
        "        _fnv *= _fnvp;\n"
        "    }\n",
        total_bc);
    for (int i = 0; i < 4; i++) {
        sb_appendf(&csrc, "    const uint64_t _inv%d = ", i);
        jud_sb_append_masked_u64_rng(&csrc, &pctx.rng, base_inv[i], 0);
        sb_append_cstr(&csrc, ";\n");
    }
    sb_appendf(&csrc,
        "    uint64_t _wm_taint = (_fnv ^ _vp[9])\n"
        "                       | (_vp[1] ^ _vp[2] ^ _inv0)\n"
        "                       | (_vp[3] ^ _vp[4] ^ _inv1)\n"
        "                       | (_vp[5] ^ _vp[6] ^ _inv2)\n"
        "                       | (_vp[7] ^ _vp[8] ^ _inv3);\n"
        "    return _fv_pic_run_%u((const uint64_t *)0, 0, _bcp, _wm_mask, _wm_taint);\n"
        "}\n",
        (unsigned)entry_slot);

    /* Compile temp C -> flat PIC binary blob in 0700 temp dir */
    char tmp_dir[] = "/tmp/judecca_pic_XXXXXX";
    if (!mkdtemp(tmp_dir)) {
        goto cleanup;
    }
    char c_path[4096];
    char ld_path[4096];
    char blob_path[4096];
    snprintf(c_path, sizeof(c_path), "%s/pic.c", tmp_dir);
    snprintf(ld_path, sizeof(ld_path), "%s/pic.ld", tmp_dir);
    snprintf(blob_path, sizeof(blob_path), "%s/pic.bin", tmp_dir);

    static const char ld_script[] =
        "ENTRY(fir_entry)\n"
        "SECTIONS {\n"
        "    . = 0;\n"
        "    .text : { *(.text.entry) *(.text*) }\n"
        "    .rodata : ALIGN(16) { *(.rodata*) }\n"
        "    /DISCARD/ : { *(.eh_frame*) *(.comment*) *(.note*) *(.gnu*) }\n"
        "}\n";

    if (fir_pic_write_file_0600(c_path, csrc.data, csrc.len) != 0 ||
        fir_pic_write_file_0600(ld_path, ld_script, sizeof(ld_script) - 1u) != 0) {
        fir_pic_wipe_unlink(c_path);
        fir_pic_wipe_unlink(ld_path);
        rmdir(tmp_dir);
        goto cleanup;
    }

    char wl_arg[4200];
    snprintf(wl_arg, sizeof(wl_arg), "-Wl,-T,%s,--build-id=none,--oformat=binary", ld_path);
    char *cc_argv[20];
    int ci = 0;
    cc_argv[ci++] = "cc";
    cc_argv[ci++] = "-std=c11";
    cc_argv[ci++] = "-O2";
    cc_argv[ci++] = "-fPIC";
    cc_argv[ci++] = "-fno-plt";
    cc_argv[ci++] = "-ffreestanding";
    cc_argv[ci++] = "-fno-stack-protector";
    cc_argv[ci++] = "-fno-asynchronous-unwind-tables";
    cc_argv[ci++] = "-fno-jump-tables";
    cc_argv[ci++] = "-fno-ident";
    cc_argv[ci++] = "-fno-tree-loop-distribute-patterns";
    cc_argv[ci++] = "-nostdlib";
    cc_argv[ci++] = wl_arg;
    cc_argv[ci++] = "-o";
    cc_argv[ci++] = blob_path;
    cc_argv[ci++] = c_path;
    cc_argv[ci] = NULL;

    int cc_rc = run_process(cc_argv);
    fir_pic_wipe_unlink(c_path);
    fir_pic_wipe_unlink(ld_path);
    if (cc_rc != 0) {
        fir_pic_wipe_unlink(blob_path);
        rmdir(tmp_dir);
        goto cleanup;
    }

    size_t blob_len = 0u;
    uint8_t *blob = read_entire_file(blob_path, &blob_len);
    fir_pic_wipe_unlink(blob_path);
    rmdir(tmp_dir);
    if (!blob || blob_len < 80u + total_bc) {
        free(blob);
        goto cleanup;
    }

    /* Locate the unique 80-byte compile-time marker and verify adjacent bc_pool */
    size_t found_off = 0u;
    int found_cnt = 0;
    for (size_t off = 0u; off + 80u + total_bc <= blob_len; off++) {
        if (blob[off] == marker_bytes[0] &&
            memcmp(blob + off, marker_bytes, 80u) == 0 &&
            memcmp(blob + off + 80u, bc_pool, total_bc) == 0) {
            found_off = off;
            found_cnt++;
        }
    }
    fir_2fa_memzero(marker_bytes, sizeof(marker_bytes));
    fir_2fa_memzero(marker_u64, sizeof(marker_u64));

    if (found_cnt != 1 || found_off > 0xFFFFFFFFu || found_off + 80u > 0xFFFFFFFFu) {
        fir_2fa_memzero(blob, blob_len);
        free(blob);
        goto cleanup;
    }

    FirWmMeta meta;
    memset(&meta, 0, sizeof(meta));
    meta.valid = 1u;
    meta.wm_hdr_off = (uint32_t)found_off;
    meta.bc_count = 1u;
    meta.bc_off[0] = (uint32_t)(found_off + 80u);
    meta.bc_len[0] = (uint32_t)total_bc;
    for (int i = 0; i < 4; i++) {
        meta.base_inv[i] = base_inv[i];
        meta.slot_pad[i] = slot_pad[i];
    }
    if (tardos_emit.count != FIR_TARDOS_BITS) {
        fir_2fa_memzero(&tardos_emit, sizeof(tardos_emit));
        fir_2fa_memzero(blob, blob_len);
        free(blob);
        goto cleanup;
    }
    meta.tardos_count = FIR_TARDOS_BITS;
    for (uint32_t ti = 0u; ti < FIR_TARDOS_BITS; ti++) {
        size_t pool_off = fn_bc_off[entry_slot] + (size_t)tardos_emit.off[ti];
        if (pool_off >= total_bc || pool_off > 0xFFFFFFFFu ||
            tardos_emit.b0[ti] == tardos_emit.b1[ti] ||
            bc_pool[pool_off] != tardos_emit.b0[ti]) {
            fir_2fa_memzero(&tardos_emit, sizeof(tardos_emit));
            fir_2fa_memzero(blob, blob_len);
            free(blob);
            goto cleanup;
        }
        meta.tardos_off[ti] = (uint32_t)pool_off;
        meta.tardos_b0[ti] = tardos_emit.b0[ti];
        meta.tardos_b1[ti] = tardos_emit.b1[ti];
    }
    fir_2fa_memzero(&tardos_emit, sizeof(tardos_emit));

    /* Overwrite compile-time marker with valid initial wm_hdr (mask=0, valid w_a/w_b, valid FNV-1a) */
    memset(blob + found_off, 0, 80u);
    uint8_t zero_tag[32];
    memset(zero_tag, 0, sizeof(zero_tag));
    if (fir_wm_stamp_native_blob(blob, blob_len, &meta, zero_tag) != 0) {
        fir_2fa_memzero(blob, blob_len);
        free(blob);
        goto cleanup;
    }

    *blob_out = blob;
    *blob_len_out = blob_len;
    *wm_out = meta;
    ret_rc = 0;

cleanup:
    if (csrc.data) {
        fir_2fa_memzero(csrc.data, csrc.len);
        free(csrc.data);
    }
    if (bc_pool) {
        fir_2fa_memzero(bc_pool, total_bc);
        free(bc_pool);
    }
    if (vmbcs) {
        for (int fi = 0; fi < total_slots; fi++) {
            free(vmbcs[fi].data);
        }
        free(vmbcs);
    }
    free(fctxs);
    free(fn_nlocals);
    free(fn_has_loop);
    free(fn_has_self_rec);
    free(fn_n_insns);
    free(fn_bc_off);
    free(tv.items);
    return ret_rc;
}
