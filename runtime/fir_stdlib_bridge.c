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
            sb_appendf(out, "    FIR_PUSH((0x%llxULL & 0x%llxULL));\n",
                       (unsigned long long)t->num, (unsigned long long)word_mask);
            continue;
        }
        if (t->kind == JTOK_IDENT) {
            if (jtok_eq(t, "true")) {
                sb_append_cstr(out, "    FIR_PUSH(1ULL);\n");
            } else if (jtok_eq(t, "false")) {
                sb_append_cstr(out, "    FIR_PUSH(0ULL);\n");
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
            sb_appendf(out, "FIR_PUSH((fir_hostcall_vm(%u, _ha[0], _ha[1], _ha[2], _ha[3], _ha[4]) & 0x%llxULL)); }\n",
                       (unsigned)t->hc_id, (unsigned long long)word_mask);
            continue;
        }
        if (t->kind == JTOK_OP) {
            if (jtok_eq(t, "!")) {
                sb_append_cstr(out, "    printf(\"%llu\\n\", (unsigned long long)FIR_POP());\n");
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

    sb_append_cstr(out, "/* Generated by judecca-selfhost (Zero Rust AOT) */\n#ifndef _POSIX_C_SOURCE\n#define _POSIX_C_SOURCE 200809L\n#endif\n#ifndef _DEFAULT_SOURCE\n#define _DEFAULT_SOURCE\n#endif\n");
    sb_append_cstr(out, "#include <stdint.h>\n#include <stdio.h>\n#include <stdlib.h>\n#include <unistd.h>\n\n");
    sb_append_cstr(out,
        "#define FIR_STACK_CAP 1024\n"
        "#define FIR_PUSH(v) do { if (_sp >= FIR_STACK_CAP) { fprintf(stderr, \"fir: operand stack overflow\\n\"); _exit(1); } _st[_sp++] = (uint64_t)(v); } while (0)\n"
        "#define FIR_POP() (_sp > 0 ? _st[--_sp] : 0ULL)\n\n");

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

    /* Function definitions */
    for (int fi = 0; fi < n_fns; fi++) {
        const JFnInfo *fn = &fns[fi];
        sb_appendf(out, "static %s jfn_%s(", fn->has_ret ? "uint64_t" : "void", fn->name);
        if (fn->argc == 0) sb_append_cstr(out, "void");
        for (int k = 0; k < fn->argc; k++) {
            if (k > 0) sb_append_cstr(out, ", ");
            sb_appendf(out, "uint64_t v_%s", fn->params[k]);
        }
        sb_append_cstr(out, ") {\n    uint64_t _st[FIR_STACK_CAP];\n    int _sp = 0;\n");

        JNameSet locals;
        memset(&locals, 0, sizeof(locals));
        for (int k = 0; k < fn->argc; k++) {
            if (jns_add(&locals, fn->params[k], strlen(fn->params[k])) != 0) {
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
                    free(tv.items);
                    return 1;
                }
            }
        }
        for (int k = param_cnt; k < locals.count; k++) {
            sb_appendf(out, "    uint64_t v_%s = 0;\n", locals.names[k]);
        }
        if (jud_emit_body_c99(tv.items, fn->body_start, fn->body_end, fns, n_fns, &locals, with_stdlib, word_mask, fn->has_ret, out) != 0) {
            free(tv.items);
            return 1;
        }
        if (fn->has_ret) {
            sb_append_cstr(out, "    return (_sp > 0) ? _st[_sp - 1] : 0ULL;\n");
        }
        sb_append_cstr(out, "}\n\n");
    }

    int has_top = (top_end > top_start);
    if (has_top) {
        sb_append_cstr(out, "static uint64_t jfn___top(void) {\n    uint64_t _st[FIR_STACK_CAP];\n    int _sp = 0;\n");
        JNameSet locals;
        memset(&locals, 0, sizeof(locals));
        for (size_t i = top_start; i + 2 < top_end; i++) {
            if (tv.items[i].kind == JTOK_LBRACK &&
                tv.items[i + 1].kind == JTOK_IDENT &&
                tv.items[i + 2].kind == JTOK_DCOLON) {
                if (jns_add(&locals, tv.items[i + 1].ptr, tv.items[i + 1].len) != 0) {
                    free(tv.items);
                    return 1;
                }
            }
        }
        for (int k = 0; k < locals.count; k++) {
            sb_appendf(out, "    uint64_t v_%s = 0;\n", locals.names[k]);
        }
        if (jud_emit_body_c99(tv.items, top_start, top_end, fns, n_fns, &locals, with_stdlib, word_mask, 1, out) != 0) {
            free(tv.items);
            return 1;
        }
        sb_append_cstr(out, "    return (_sp > 0) ? _st[_sp - 1] : 0ULL;\n}\n\n");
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
        if (fir_enc_strings_c_file(tmp_c, isa_seed) != 0) {
            fprintf(stderr, "judecca-selfhost: --enc-strings failed\n");
            unlink(tmp_c);
            rmdir(tmp_dir);
            return 1;
        }
    }
    if (g_fir_shield_guard_on) {
        if (fir_shield_emit_guard_c(tmp_c, isa_seed) != 0) {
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
