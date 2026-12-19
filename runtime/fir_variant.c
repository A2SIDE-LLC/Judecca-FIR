/*
 * fir_variant.c — JUDECCA FIR v1.5.0: Judecca Variant Forge
 *   Mode A: Drop-in Security Variant (--variant <file.jvar>, dialect=none)
 *   Mode B: Full Derivative Language / Dialect Spawn (spawn-variant, dialect=custom)
 *
 * Strictly declarative, memory-safe, zero-shell-eval, zero-C-injection .jvar engine.
 * Self-contained C11, zero external libraries (libc only).
 * Included by runtime/selfhost_driver.c right after fir_shield_max.c.
 */
#ifndef FIR_VARIANT_C_INCLUDED
#define FIR_VARIANT_C_INCLUDED

#include <ctype.h>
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

#if defined(__GNUC__) || defined(__clang__)
#define FIR_VAR_MAYBE_UNUSED __attribute__((unused))
#else
#define FIR_VAR_MAYBE_UNUSED
#endif

#ifndef FIR_VARIANT_ACTIVE
#define FIR_VARIANT_ACTIVE          0
#define FIR_VAR_NAME                "judeccaFIR"
#define FIR_VAR_EXT                 ".jds"
#define FIR_VAR_WASM_EXT            ".jjs"
#define FIR_VAR_SEAL_EXT            ".j9"
#define FIR_VAR_FP_STR              "official"
#define FIR_VAR_VM_TOPOLOGY         0
#define FIR_VAR_HASH_FAMILY         0
#define FIR_VAR_BC_FRAMING          0
#define FIR_VAR_BC_SALT             0ULL
#define FIR_VAR_BC_ROT16            5u
#define FIR_VAR_BC_ROT32            11u
#define FIR_VAR_BC_ROT64            19u
#define FIR_VAR_BC_OP_ROT           3u
#define FIR_VAR_MAGIC_FBN           0x46424E35u /* "FBN5" */
#define FIR_VAR_MAGIC_FWM           0x46574D35u /* "FWM5" */
#define FIR_VAR_MAGIC_FIR           0x46495233u /* "FIR3" */
#define FIR_VAR_MAGIC_SEAL          0x4A395331u /* "J9S1" */
#define FIR_VAR_HDR_PERM            0
#define FIR_VAR_MIX_N               0
#define FIR_VAR_MIX_OP0             0
#define FIR_VAR_MIX_OP1             0
#define FIR_VAR_MIX_OP2             0
#define FIR_VAR_MIX_OP3             0
#define FIR_VAR_MIX_OP4             0
#define FIR_VAR_MIX_OP5             0
#define FIR_VAR_MIX_OP6             0
#define FIR_VAR_MIX_OP7             0
#define FIR_VAR_MIX_P0              0ULL
#define FIR_VAR_MIX_P1              0ULL
#define FIR_VAR_MIX_P2              0ULL
#define FIR_VAR_MIX_P3              0ULL
#define FIR_VAR_MIX_P4              0ULL
#define FIR_VAR_MIX_P5              0ULL
#define FIR_VAR_MIX_P6              0ULL
#define FIR_VAR_MIX_P7              0ULL
#define FIR_VAR_B2S_PERM0           0
#define FIR_VAR_B2S_PERM1           1
#define FIR_VAR_B2S_PERM2           2
#define FIR_VAR_B2S_PERM3           3
#define FIR_VAR_B2S_PERM4           4
#define FIR_VAR_B2S_PERM5           5
#define FIR_VAR_B2S_PERM6           6
#define FIR_VAR_B2S_PERM7           7
#define FIR_VAR_B2S_PERM8           8
#define FIR_VAR_B2S_PERM9           9
#define FIR_VAR_B2S_COL_ROT         0u
#define FIR_VAR_CHACHA_ROT_SET      0
#define FIR_VAR_DIALECT_ACTIVE      0
#define FIR_VAR_STRICT_DIALECT      0
#define FIR_VAR_KW_0                "fn"
#define FIR_VAR_KW_1                "let"
#define FIR_VAR_KW_2                "if"
#define FIR_VAR_KW_3                "else"
#define FIR_VAR_KW_4                "while"
#define FIR_VAR_KW_5                "return"
#define FIR_VAR_KW_6                "for"
#define FIR_VAR_KW_7                "break"
#define FIR_VAR_KW_8                "continue"
#define FIR_VAR_KW_9                "true"
#define FIR_VAR_KW_10               "false"
#define FIR_VAR_KW_11               "u64"
#define FIR_VAR_KW_12               "u8"
#define FIR_VAR_KW_13               "i64"
#define FIR_VAR_KW_14               "bool"
#define FIR_VAR_KW_15               "str"
#endif

#define FIR_VAR_MAX_WRAP 8
#define FIR_VAR_MAX_MIX  8
#define FIR_VAR_KW_COUNT 16

/* Runtime compatibility override (--compat-jds CLI flag or FIR_COMPAT_JDS=1 env) */
static int g_fir_compat_jds = 0;

static const char *const FIR_VAR_KW_KEYS[FIR_VAR_KW_COUNT] = {
    "kw_fn", "kw_let", "kw_if", "kw_else",
    "kw_while", "kw_return", "kw_for", "kw_break",
    "kw_continue", "kw_true", "kw_false", "kw_u64",
    "kw_u8", "kw_i64", "kw_bool", "kw_str"
};

static const char *const FIR_VAR_KW_CANON[FIR_VAR_KW_COUNT] = {
    "fn", "let", "if", "else",
    "while", "return", "for", "break",
    "continue", "true", "false", "u64",
    "u8", "i64", "bool", "str"
};

static const char *const FIR_VAR_KW_ACTIVE[FIR_VAR_KW_COUNT] = {
    FIR_VAR_KW_0, FIR_VAR_KW_1, FIR_VAR_KW_2, FIR_VAR_KW_3,
    FIR_VAR_KW_4, FIR_VAR_KW_5, FIR_VAR_KW_6, FIR_VAR_KW_7,
    FIR_VAR_KW_8, FIR_VAR_KW_9, FIR_VAR_KW_10, FIR_VAR_KW_11,
    FIR_VAR_KW_12, FIR_VAR_KW_13, FIR_VAR_KW_14, FIR_VAR_KW_15
};

/* Disjoint readable keyword pools for --dialect auto (8^16 = 2^48 distinct dialects). */
static const char *const FIR_VAR_KW_POOLS[FIR_VAR_KW_COUNT][8] = {
    { "defn", "func", "proc", "subr", "fun", "fnct", "declfn", "routine" },
    { "bind", "varb", "local", "slot", "decl", "allocv", "mutv", "hold" },
    { "when", "cond", "iff", "caseof", "guard", "branch", "ifso", "given" },
    { "otherwise", "alt", "orelse", "fallback", "elsewise", "els", "otherw", "altern" },
    { "loop", "until", "aslong", "whilst", "cycle", "during", "repeatw", "spinw" },
    { "yield", "emit", "retv", "reply", "give", "ret", "rtrn", "deliver" },
    { "each", "iter", "sweep", "foreach", "walk", "loopfor", "over", "across" },
    { "halt", "stop", "breakout", "leave", "cease", "cutloop", "bail", "escape" },
    { "nextiter", "skip", "again", "resume", "redo", "cont", "proceed", "stepnext" },
    { "affirm", "truth", "aye", "verum", "tval", "boolt", "yesv", "truev" },
    { "deny", "falsum", "nay", "fval", "boolf", "nov", "falsev", "negv" },
    { "w64", "qword", "uint64", "nat64", "u64t", "ulong", "quad", "num64" },
    { "octet", "uint8", "nat8", "u8t", "uchar", "ch8", "num8", "b8" },
    { "int64", "sint64", "i64t", "slong", "signed64", "s64", "intg", "numi" },
    { "flag", "truthy", "logic", "bval", "pred", "condt", "bln", "flagt" },
    { "text", "utf8", "chars", "rope", "sbuf", "strt", "txt", "mesg" }
};

typedef struct {
    int version;
    char name[36];
    char ext[16];
    char wasm_ext[16];
    char seal_ext[16];
    uint8_t seed[32];
    int has_seed;
    int vm_topology;
    int hash_family;
    int wrap_n;
    int wrap_op[FIR_VAR_MAX_WRAP];
    uint64_t wrap_p[FIR_VAR_MAX_WRAP];
    uint64_t wrap_ip[FIR_VAR_MAX_WRAP];
    int mix_n;
    int mix_op[FIR_VAR_MAX_MIX];
    uint64_t mix_p[FIR_VAR_MAX_MIX];
    int bc_framing;
    uint32_t magic_fbn;
    uint32_t magic_fwm;
    uint32_t magic_fir;
    uint32_t magic_seal;
    int hdr_perm;
    int dialect_custom;
    int strict_dialect;
    char kw[FIR_VAR_KW_COUNT][28];
} FirVariantBlueprint;

/* =========================================================================
 * 1. Magic Bytes, Protocol Labels & Extension Helpers
 * ========================================================================= */

FIR_VAR_MAYBE_UNUSED
static void fir_var_unpack_magic4(uint32_t m, char out[4]) {
    out[0] = (char)((m >> 24) & 0xFFu);
    out[1] = (char)((m >> 16) & 0xFFu);
    out[2] = (char)((m >> 8) & 0xFFu);
    out[3] = (char)(m & 0xFFu);
}

FIR_VAR_MAYBE_UNUSED
static void fir_var_magic_fbn(char out[4]) {
#if FIR_VARIANT_ACTIVE
    fir_var_unpack_magic4((uint32_t)(FIR_VAR_MAGIC_FBN), out);
#else
    memcpy(out, "FBN5", 4u);
#endif
}

FIR_VAR_MAYBE_UNUSED
static void fir_var_magic_fwm(char out[4]) {
#if FIR_VARIANT_ACTIVE
    fir_var_unpack_magic4((uint32_t)(FIR_VAR_MAGIC_FWM), out);
#else
    memcpy(out, "FWM5", 4u);
#endif
}

FIR_VAR_MAYBE_UNUSED
static void fir_var_magic_fir(char out[4]) {
#if FIR_VARIANT_ACTIVE
    fir_var_unpack_magic4((uint32_t)(FIR_VAR_MAGIC_FIR), out);
#else
    memcpy(out, "FIR3", 4u);
#endif
}

FIR_VAR_MAYBE_UNUSED
static void fir_var_magic_seal(char out[4]) {
#if FIR_VARIANT_ACTIVE
    fir_var_unpack_magic4((uint32_t)(FIR_VAR_MAGIC_SEAL), out);
#else
    memcpy(out, "J9S1", 4u);
#endif
}

/* 20-byte AEAD subkey domain labels (19 printable chars + NUL).
 * Official build keeps stock "JUDECCA-AEAD-ENC-V3"/"JUDECCA-AEAD-MAC-V3".
 * Variant build uses unique zero-stock-fingerprint labels derived from FIR_VAR_MAGIC_FIR. */
FIR_VAR_MAYBE_UNUSED
static void fir_var_aead_labels(uint8_t enc_out[20], uint8_t mac_out[20]) {
#if FIR_VARIANT_ACTIVE
    char eb[24], mb[24];
    snprintf(eb, sizeof(eb), "V%08X-AEAD-ENC3", (unsigned)(FIR_VAR_MAGIC_FIR));
    snprintf(mb, sizeof(mb), "V%08X-AEAD-MAC3", (unsigned)(FIR_VAR_MAGIC_FIR));
    /* Format above is 1+8+10 = 19 chars + NUL = 20 bytes */
    memcpy(enc_out, eb, 20u);
    memcpy(mac_out, mb, 20u);
#else
    static const uint8_t el[20] = "JUDECCA-AEAD-ENC-V3";
    static const uint8_t ml[20] = "JUDECCA-AEAD-MAC-V3";
    memcpy(enc_out, el, 20u);
    memcpy(mac_out, ml, 20u);
#endif
}

/* 16-byte X25519 lease/stream handshake HKDF label (15 chars + NUL). */
FIR_VAR_MAYBE_UNUSED
static void fir_var_link_v3_label(uint8_t out[16]) {
#if FIR_VARIANT_ACTIVE
    char lb[20];
    snprintf(lb, sizeof(lb), "V%08X-LNK-3", (unsigned)(FIR_VAR_MAGIC_FIR));
    /* 1+8+6 = 15 chars + NUL = 16 bytes */
    memcpy(out, lb, 16u);
#else
    static const uint8_t lbl[16] = "JUDECCA-FIRL-V3";
    memcpy(out, lbl, 16u);
#endif
}

/* 25-byte stream bundle v5 HMAC domain (24 chars + NUL). */
FIR_VAR_MAYBE_UNUSED
static void fir_var_stream_mac_domain_v5(char out[25]) {
#if FIR_VARIANT_ACTIVE
    char db[32];
    snprintf(db, sizeof(db), "V%08X-STRM-BNDL-%04X",
             (unsigned)(FIR_VAR_MAGIC_FIR),
             (unsigned)((uint32_t)(FIR_VAR_MAGIC_FBN) & 0xFFFFu));
    /* 1+8+11+4 = 24 chars + NUL = 25 bytes */
    memcpy(out, db, 25u);
#else
    memcpy(out, "JUDECCA-STREAM-BUNDLE-V5", 25u);
#endif
}

FIR_VAR_MAYBE_UNUSED
static int fir_var_has_ext_ci(const char *path, const char *ext) {
    if (!path || !ext || !ext[0]) return 0;
    size_t pl = strlen(path);
    size_t el = strlen(ext);
    if (pl < el) return 0;
    const char *p = path + (pl - el);
    for (size_t i = 0; i < el; i++) {
        unsigned char a = (unsigned char)p[i];
        unsigned char b = (unsigned char)ext[i];
        if (tolower(a) != tolower(b)) return 0;
    }
    return 1;
}

/* =========================================================================
 * 2. Strict Declarative Validators (Zero C-Injection / Zero Shell-Eval)
 * ========================================================================= */

static int fir_var_valid_name(const char *s) {
    if (!s || !s[0]) return 0;
    size_t n = strlen(s);
    if (n < 1u || n > 32u) return 0;
    unsigned char c0 = (unsigned char)s[0];
    if (!((c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z'))) return 0;
    for (size_t i = 1u; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '-')) {
            return 0;
        }
    }
    return 1;
}

static int fir_var_valid_ext(const char *s) {
    if (!s || s[0] != '.') return 0;
    size_t n = strlen(s);
    if (n < 2u || n > 13u) return 0;
    for (size_t i = 1u; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))) {
            return 0;
        }
    }
    return 1;
}

static int fir_var_valid_kw_ident(const char *s) {
    if (!s || !s[0]) return 0;
    size_t n = strlen(s);
    if (n < 1u || n > 24u) return 0;
    unsigned char c0 = (unsigned char)s[0];
    if (!((c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z') || c0 == '_')) return 0;
    for (size_t i = 1u; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_')) {
            return 0;
        }
    }
    return 1;
}

static int fir_var_is_reserved_non_slot_kw(const char *s) {
    static const char *const reserved[] = {
        "main", "void", "u16", "u32", "i8", "i16", "i32",
        "print", "println", "struct", "enum", "import", "export",
        "pub", "async", "match", "in", "as", "const", "function", "word", "mut", "max", "repeat"
    };
    for (size_t i = 0; i < sizeof(reserved) / sizeof(reserved[0]); i++) {
        if (strcmp(s, reserved[i]) == 0) return 1;
    }
    return 0;
}

static int fir_var_valid_magic_u32(uint32_t m) {
    for (int sh = 24; sh >= 0; sh -= 8) {
        uint8_t b = (uint8_t)((m >> sh) & 0xFFu);
        if (b < 0x21u || b > 0x7Eu) return 0;
        if (b == '"' || b == '\\' || b == '\'') return 0;
    }
    return 1;
}

static int fir_var_parse_hex_u32(const char *s, uint32_t *out) {
    if (!s || !out) return -1;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
    size_t n = strlen(s);
    if (n != 8u) return -1;
    uint32_t v = 0u;
    for (size_t i = 0; i < 8u; i++) {
        unsigned char c = (unsigned char)s[i];
        uint32_t d;
        if (c >= '0' && c <= '9') d = (uint32_t)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (uint32_t)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') d = (uint32_t)(c - 'A' + 10);
        else return -1;
        v = (v << 4) | d;
    }
    *out = v;
    return 0;
}

static int fir_var_parse_u64_strict(const char *s, uint64_t *out) {
    if (!s || !s[0] || !out) return -1;
    int base = 10;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        base = 16;
        s += 2;
        if (!s[0]) return -1;
    }
    uint64_t v = 0ULL;
    size_t digits = 0u;
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        uint64_t d;
        if (c >= '0' && c <= '9') d = (uint64_t)(c - '0');
        else if (base == 16 && c >= 'a' && c <= 'f') d = (uint64_t)(c - 'a' + 10);
        else if (base == 16 && c >= 'A' && c <= 'F') d = (uint64_t)(c - 'A' + 10);
        else return -1;
        if (base == 16 && digits >= 16u) return -1;
        if (base == 10 && (v > (UINT64_MAX - d) / 10ULL)) return -1;
        v = v * (uint64_t)base + d;
        digits++;
    }
    if (digits == 0u) return -1;
    *out = v;
    return 0;
}

static int fir_var_parse_int_range(const char *s, int lo, int hi, int *out) {
    uint64_t u = 0ULL;
    if (!s || s[0] == '-' || (s[0] == '0' && (s[1] == 'x' || s[1] == 'X'))) return -1;
    if (fir_var_parse_u64_strict(s, &u) != 0) return -1;
    if (u < (uint64_t)lo || u > (uint64_t)hi) return -1;
    *out = (int)u;
    return 0;
}

static void fir_var_trim_inplace(char *s) {
    size_t n = strlen(s);
    while (n > 0u && (s[n - 1u] == ' ' || s[n - 1u] == '\t' || s[n - 1u] == '\r' || s[n - 1u] == '\n')) {
        s[--n] = '\0';
    }
    size_t st = 0u;
    while (s[st] == ' ' || s[st] == '\t') st++;
    if (st > 0u) memmove(s, s + st, n - st + 1u);
}

static int fir_var_write_0600_excl(const char *path, const uint8_t *data, size_t len, int force) {
    if (!path || !path[0] || (!data && len > 0u)) return -1;
    if (force) {
        (void)unlink(path);
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        (void)unlink(path);
        return -1;
    }
    size_t off = 0u;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            close(fd);
            (void)unlink(path);
            return -1;
        }
        if (w == 0) {
            close(fd);
            (void)unlink(path);
            return -1;
        }
        off += (size_t)w;
    }
    if (close(fd) != 0) {
        (void)unlink(path);
        return -1;
    }
    return 0;
}

static int fir_var_mkdir_p_local(const char *path) {
    char tmp[4096];
    size_t len = strlen(path);
    if (len == 0u || len >= sizeof(tmp)) return -1;
    memcpy(tmp, path, len + 1u);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
            *p = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
    return 0;
}

static int fir_var_ensure_parent_dir(const char *file_path) {
    const char *slash = strrchr(file_path, '/');
    if (!slash || slash == file_path) return 0;
    size_t n = (size_t)(slash - file_path);
    if (n >= 4096u) return -1;
    char dir[4096];
    memcpy(dir, file_path, n);
    dir[n] = '\0';
    return fir_var_mkdir_p_local(dir);
}

static const char *fir_var_wrap_op_name(int op) {
    switch (op) {
        case 0: return "rotl";
        case 1: return "xor";
        case 2: return "add";
        case 3: return "xsh";
        case 4: return "bswap";
        case 5: return "mul";
        case 6: return "rotr";
        case 7: return "feistel";
        default: return "xor";
    }
}

static const char *fir_var_mix_op_name(int op) {
    switch (op) {
        case 0: return "arx";
        case 1: return "feistel";
        case 2: return "mul";
        case 3: return "rxor";
        default: return "arx";
    }
}

static int fir_var_parse_wrap_chain(const char *val, FirVariantBlueprint *bp, char *err, size_t err_cap) {
    char buf[1024];
    size_t vl = strlen(val);
    if (vl == 0u || vl >= sizeof(buf)) {
        snprintf(err, err_cap, "wrap_chain empty or too long");
        return -1;
    }
    memcpy(buf, val, vl + 1u);
    int cnt = 0;
    char *p = buf;
    while (*p) {
        char *comma = strchr(p, ',');
        if (comma) *comma = '\0';
        fir_var_trim_inplace(p);
        if (!*p) {
            snprintf(err, err_cap, "empty stage in wrap_chain");
            return -1;
        }
        if (cnt >= FIR_VAR_MAX_WRAP) {
            snprintf(err, err_cap, "wrap_chain exceeds max %d stages", FIR_VAR_MAX_WRAP);
            return -1;
        }
        char *colon = strchr(p, ':');
        char *op_s = p;
        char *arg_s = NULL;
        if (colon) {
            *colon = '\0';
            arg_s = colon + 1;
            fir_var_trim_inplace(op_s);
            fir_var_trim_inplace(arg_s);
        }
        int op = -1;
        uint64_t param = 0ULL;
        uint64_t iparam = 0ULL;
        if (strcmp(op_s, "rotl") == 0) {
            op = 0;
            if (!arg_s || fir_var_parse_u64_strict(arg_s, &param) != 0 || param < 1ULL || param > 63ULL) {
                snprintf(err, err_cap, "wrap_chain rotl requires shift in 1..63");
                return -1;
            }
            iparam = param;
        } else if (strcmp(op_s, "xor") == 0) {
            op = 1;
            if (!arg_s || fir_var_parse_u64_strict(arg_s, &param) != 0) {
                snprintf(err, err_cap, "wrap_chain xor requires valid u64 param");
                return -1;
            }
            iparam = param;
        } else if (strcmp(op_s, "add") == 0) {
            op = 2;
            if (!arg_s || fir_var_parse_u64_strict(arg_s, &param) != 0) {
                snprintf(err, err_cap, "wrap_chain add requires valid u64 param");
                return -1;
            }
            iparam = param;
        } else if (strcmp(op_s, "xsh") == 0) {
            op = 3;
            if (!arg_s || fir_var_parse_u64_strict(arg_s, &param) != 0 || param < 1ULL || param > 63ULL) {
                snprintf(err, err_cap, "wrap_chain xsh requires shift in 1..63");
                return -1;
            }
            iparam = param;
        } else if (strcmp(op_s, "bswap") == 0) {
            op = 4;
            param = 0ULL;
            iparam = 0ULL;
        } else if (strcmp(op_s, "mul") == 0) {
            op = 5;
            if (!arg_s || fir_var_parse_u64_strict(arg_s, &param) != 0 || (param & 1ULL) == 0ULL) {
                snprintf(err, err_cap, "wrap_chain mul requires odd u64 multiplier");
                return -1;
            }
            iparam = fir_poly_vm_inv64(param);
        } else if (strcmp(op_s, "rotr") == 0) {
            op = 6;
            if (!arg_s || fir_var_parse_u64_strict(arg_s, &param) != 0 || param < 1ULL || param > 63ULL) {
                snprintf(err, err_cap, "wrap_chain rotr requires shift in 1..63");
                return -1;
            }
            iparam = param;
        } else if (strcmp(op_s, "feistel") == 0) {
            op = 7;
            if (!arg_s || fir_var_parse_u64_strict(arg_s, &param) != 0) {
                snprintf(err, err_cap, "wrap_chain feistel requires valid u64 param");
                return -1;
            }
            param |= 0x0000000100000000ULL;
            iparam = param;
        } else {
            snprintf(err, err_cap, "unknown wrap_chain op '%.48s'", op_s);
            return -1;
        }
        bp->wrap_op[cnt] = op;
        bp->wrap_p[cnt] = param;
        bp->wrap_ip[cnt] = iparam;
        cnt++;
        if (!comma) break;
        p = comma + 1;
    }
    if (cnt < 4 || cnt > FIR_VAR_MAX_WRAP) {
        snprintf(err, err_cap, "wrap_chain must have 4..8 stages (got %d)", cnt);
        return -1;
    }
    bp->wrap_n = cnt;
    return 0;
}

static int fir_var_parse_mix_chain(const char *val, FirVariantBlueprint *bp, char *err, size_t err_cap) {
    char buf[1024];
    size_t vl = strlen(val);
    if (vl == 0u || vl >= sizeof(buf)) {
        snprintf(err, err_cap, "mix_chain empty or too long");
        return -1;
    }
    memcpy(buf, val, vl + 1u);
    int cnt = 0;
    char *p = buf;
    while (*p) {
        char *comma = strchr(p, ',');
        if (comma) *comma = '\0';
        fir_var_trim_inplace(p);
        if (!*p) {
            snprintf(err, err_cap, "empty stage in mix_chain");
            return -1;
        }
        if (cnt >= FIR_VAR_MAX_MIX) {
            snprintf(err, err_cap, "mix_chain exceeds max %d rounds", FIR_VAR_MAX_MIX);
            return -1;
        }
        char *colon = strchr(p, ':');
        if (!colon) {
            snprintf(err, err_cap, "mix_chain entry '%.48s' missing ':param'", p);
            return -1;
        }
        *colon = '\0';
        char *op_s = p;
        char *arg_s = colon + 1;
        fir_var_trim_inplace(op_s);
        fir_var_trim_inplace(arg_s);
        uint64_t param = 0ULL;
        if (fir_var_parse_u64_strict(arg_s, &param) != 0) {
            snprintf(err, err_cap, "mix_chain op '%.48s' invalid u64 param", op_s);
            return -1;
        }
        int op = -1;
        if (strcmp(op_s, "arx") == 0 || strcmp(op_s, "add") == 0) op = 0;
        else if (strcmp(op_s, "feistel") == 0) op = 1;
        else if (strcmp(op_s, "mul") == 0) { op = 2; param |= 1ULL; }
        else if (strcmp(op_s, "rxor") == 0 || strcmp(op_s, "rotl") == 0 || strcmp(op_s, "xor") == 0) op = 3;
        else {
            snprintf(err, err_cap, "unknown mix_chain op '%.48s'", op_s);
            return -1;
        }
        bp->mix_op[cnt] = op;
        bp->mix_p[cnt] = param;
        cnt++;
        if (!comma) break;
        p = comma + 1;
    }
    if (cnt < 2 || cnt > FIR_VAR_MAX_MIX) {
        snprintf(err, err_cap, "mix_chain must have 2..8 rounds (got %d)", cnt);
        return -1;
    }
    bp->mix_n = cnt;
    return 0;
}

static int fir_var_validate_blueprint(const FirVariantBlueprint *bp, char *err, size_t err_cap) {
    if (bp->version != 1) {
        snprintf(err, err_cap, "version must be 1");
        return -1;
    }
    if (!fir_var_valid_name(bp->name)) {
        snprintf(err, err_cap, "invalid variant name '%s'", bp->name);
        return -1;
    }
    if (!fir_var_valid_ext(bp->ext) || !fir_var_valid_ext(bp->wasm_ext) || !fir_var_valid_ext(bp->seal_ext)) {
        snprintf(err, err_cap, "invalid extension(s): ext=%s wasm_ext=%s seal_ext=%s",
                 bp->ext, bp->wasm_ext, bp->seal_ext);
        return -1;
    }
    if (strcmp(bp->ext, bp->wasm_ext) == 0 || strcmp(bp->ext, bp->seal_ext) == 0 ||
        strcmp(bp->wasm_ext, bp->seal_ext) == 0) {
        snprintf(err, err_cap, "ext, wasm_ext, and seal_ext must be pairwise distinct");
        return -1;
    }
    if (!bp->has_seed) {
        snprintf(err, err_cap, "missing required 64-hex seed");
        return -1;
    }
    if (bp->vm_topology < 0 || bp->vm_topology > 3) {
        snprintf(err, err_cap, "vm_topology out of range 0..3");
        return -1;
    }
    if (bp->hash_family < 0 || bp->hash_family > 2) {
        snprintf(err, err_cap, "hash_family out of range 0..2");
        return -1;
    }
    if (bp->bc_framing < 0 || bp->bc_framing > 3) {
        snprintf(err, err_cap, "bc_framing out of range 0..3");
        return -1;
    }
    if (bp->hdr_perm < 0 || bp->hdr_perm > 5) {
        snprintf(err, err_cap, "hdr_perm out of range 0..5");
        return -1;
    }
    if (bp->wrap_n < 4 || bp->wrap_n > FIR_VAR_MAX_WRAP) {
        snprintf(err, err_cap, "wrap_chain must have 4..8 stages");
        return -1;
    }
    if (bp->mix_n < 2 || bp->mix_n > FIR_VAR_MAX_MIX) {
        snprintf(err, err_cap, "mix_chain must have 2..8 rounds");
        return -1;
    }
    if (!fir_var_valid_magic_u32(bp->magic_fbn) || !fir_var_valid_magic_u32(bp->magic_fwm) ||
        !fir_var_valid_magic_u32(bp->magic_fir) || !fir_var_valid_magic_u32(bp->magic_seal)) {
        snprintf(err, err_cap, "magic_* fields must be 4 printable non-quote ASCII bytes");
        return -1;
    }
    if (bp->magic_fbn == bp->magic_fwm || bp->magic_fbn == bp->magic_fir || bp->magic_fwm == bp->magic_fir) {
        snprintf(err, err_cap, "magic_fbn, magic_fwm, and magic_fir must be pairwise distinct");
        return -1;
    }
    {
        static const uint32_t STOCK_MAGICS[6] = {
            0x46424E35u, /* FBN5 */
            0x46574D35u, /* FWM5 */
            0x46424E34u, /* FBN4 */
            0x46574D34u, /* FWM4 */
            0x46495233u, /* FIR3 */
            0x46495232u  /* FIR2 */
        };
        uint32_t ms[4] = { bp->magic_fbn, bp->magic_fwm, bp->magic_fir, bp->magic_seal };
        for (int a = 0; a < 4; a++) {
            for (int b = 0; b < 6; b++) {
                if (ms[a] == STOCK_MAGICS[b]) {
                    snprintf(err, err_cap, "magic_* cannot reuse stock Judecca magic (FBN4/5, FWM4/5, FIR2/3)");
                    return -1;
                }
            }
        }
    }
    /* Validate all 16 keyword slots strictly + reject duplicates and cross-slot collisions */
    for (int i = 0; i < FIR_VAR_KW_COUNT; i++) {
        if (!fir_var_valid_kw_ident(bp->kw[i])) {
            snprintf(err, err_cap, "invalid identifier for %s: '%s'", FIR_VAR_KW_KEYS[i], bp->kw[i]);
            return -1;
        }
        if (fir_var_is_reserved_non_slot_kw(bp->kw[i])) {
            snprintf(err, err_cap, "%s='%s' collides with reserved surface keyword", FIR_VAR_KW_KEYS[i], bp->kw[i]);
            return -1;
        }
        for (int j = 0; j < i; j++) {
            if (strcmp(bp->kw[i], bp->kw[j]) == 0) {
                snprintf(err, err_cap, "duplicate dialect keyword '%s' for %s and %s",
                         bp->kw[i], FIR_VAR_KW_KEYS[j], FIR_VAR_KW_KEYS[i]);
                return -1;
            }
        }
        for (int j = 0; j < FIR_VAR_KW_COUNT; j++) {
            if (j != i && strcmp(bp->kw[i], FIR_VAR_KW_CANON[j]) == 0) {
                snprintf(err, err_cap, "%s='%s' collides with canonical keyword for %s",
                         FIR_VAR_KW_KEYS[i], bp->kw[i], FIR_VAR_KW_KEYS[j]);
                return -1;
            }
        }
    }
    return 0;
}

static uint32_t fir_var_gen_magic(uint64_t *st, const char *name, char tag_ch,
                                  const uint32_t *avoid, size_t n_avoid) {
    static const char ALNUM[] = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; /* 32 chars, no I/O/0/1 */
    static const uint32_t STOCK_BAD[6] = {
        0x46424E35u, /* FBN5 */
        0x46574D35u, /* FWM5 */
        0x46424E34u, /* FBN4 */
        0x46574D34u, /* FWM4 */
        0x46495233u, /* FIR3 */
        0x46495232u  /* FIR2 */
    };
    char p0 = (name && isalpha((unsigned char)name[0])) ? (char)toupper((unsigned char)name[0]) : 'V';
    for (int tries = 0; tries < 128; tries++) {
        uint64_t r = fir_poly_splitmix64(st);
        uint8_t b0 = (tries == 0 && p0 != 'F') ? (uint8_t)p0 : (uint8_t)ALNUM[r & 31ULL];
        uint8_t b1 = (uint8_t)ALNUM[(r >> 8) & 31ULL];
        uint8_t b2 = (uint8_t)ALNUM[(r >> 16) & 31ULL];
        uint8_t b3 = (uint8_t)tag_ch;
        if (b0 == 'F' && (b1 == 'B' || b1 == 'W' || b1 == 'I')) b0 = 'V';
        uint32_t m = ((uint32_t)b0 << 24) | ((uint32_t)b1 << 16) | ((uint32_t)b2 << 8) | (uint32_t)b3;
        int bad = 0;
        for (size_t i = 0; i < 6u; i++) {
            if (m == STOCK_BAD[i]) bad = 1;
        }
        for (size_t i = 0; i < n_avoid; i++) {
            if (m == avoid[i]) bad = 1;
        }
        if (!bad && fir_var_valid_magic_u32(m)) return m;
    }
    return 0x56583030u | ((uint32_t)(uint8_t)tag_ch);
}

FIR_VAR_MAYBE_UNUSED
static void fir_var_blueprint_generate(
    FirVariantBlueprint *bp,
    const uint8_t seed32[32],
    const char *name,
    const char *ext,
    const char *wasm_ext,
    const char *seal_ext,
    int dialect_custom,
    int strict_dialect,
    int topology_opt,
    int hash_opt,
    int framing_opt,
    int hdr_perm_opt,
    int wrap_steps,
    int mix_rounds
) {
    memset(bp, 0, sizeof(*bp));
    bp->version = 1;
    snprintf(bp->name, sizeof(bp->name), "%s", (name && name[0]) ? name : "judeccaFIR");
    snprintf(bp->ext, sizeof(bp->ext), "%s", (ext && ext[0]) ? ext : ".jds");
    if (wasm_ext && wasm_ext[0]) {
        snprintf(bp->wasm_ext, sizeof(bp->wasm_ext), "%s", wasm_ext);
    } else if (strcmp(bp->ext, ".jds") == 0) {
        snprintf(bp->wasm_ext, sizeof(bp->wasm_ext), ".jjs");
    } else {
        snprintf(bp->wasm_ext, sizeof(bp->wasm_ext), "%.11sj", bp->ext);
    }
    if (seal_ext && seal_ext[0]) {
        snprintf(bp->seal_ext, sizeof(bp->seal_ext), "%s", seal_ext);
    } else if (strcmp(bp->ext, ".jds") == 0) {
        snprintf(bp->seal_ext, sizeof(bp->seal_ext), ".j9");
    } else {
        snprintf(bp->seal_ext, sizeof(bp->seal_ext), "%.11s9", bp->ext);
    }

    memcpy(bp->seed, seed32, 32u);
    bp->has_seed = 1;

    uint8_t der[32];
    static const uint8_t LBL_GEN[24] = "JUDECCA-VARIANT-GEN-V15";
    fir_2fa_hmac_sha256(seed32, 32u, LBL_GEN, sizeof(LBL_GEN), der);
    uint64_t st = fir_poly_vm_seed_from_bytes(der);
    fir_2fa_memzero(der, sizeof(der));

    bp->vm_topology = (topology_opt >= 0 && topology_opt <= 3) ? topology_opt : (int)(fir_poly_splitmix64(&st) & 3ULL);
    bp->hash_family = (hash_opt >= 0 && hash_opt <= 2) ? hash_opt : (int)(fir_poly_splitmix64(&st) % 3ULL);
    bp->bc_framing  = (framing_opt >= 0 && framing_opt <= 3) ? framing_opt : (int)(fir_poly_splitmix64(&st) & 3ULL);
    bp->hdr_perm    = (hdr_perm_opt >= 0 && hdr_perm_opt <= 5) ? hdr_perm_opt : (int)(fir_poly_splitmix64(&st) % 6ULL);
    if (wrap_steps < 4 || wrap_steps > FIR_VAR_MAX_WRAP) wrap_steps = 6;
    if (mix_rounds < 2 || mix_rounds > FIR_VAR_MAX_MIX) mix_rounds = 4;
    bp->wrap_n = wrap_steps;
    bp->mix_n = mix_rounds;

    /* Synthesize invertible wrap_chain (ensuring at least 1 xor-xmask stage & 1 non-linear feistel/mul) */
    int has_xor = 0, has_feistel = 0;
    for (int k = 0; k < bp->wrap_n; k++) {
        int op = (int)(fir_poly_splitmix64(&st) & 7ULL);
        if (k > 0 && op == bp->wrap_op[k - 1]) op = (op + 1) & 7;
        bp->wrap_op[k] = op;
        if (op == 1) has_xor = 1;
        if (op == 7) has_feistel = 1;
    }
    if (!has_xor) bp->wrap_op[0] = 1;
    if (!has_feistel) bp->wrap_op[bp->wrap_n / 2] = 7;
    for (int k = 0; k < bp->wrap_n; k++) {
        uint64_t r = fir_poly_splitmix64(&st);
        switch (bp->wrap_op[k]) {
            case 0: /* rotl */
            case 6: /* rotr */
                bp->wrap_p[k] = 5ULL + (r % 55ULL);
                bp->wrap_ip[k] = bp->wrap_p[k];
                break;
            case 1: /* xor */
                bp->wrap_p[k] = r | 0x0100010001000101ULL;
                bp->wrap_ip[k] = bp->wrap_p[k];
                break;
            case 2: /* add */
                bp->wrap_p[k] = r | 1ULL;
                bp->wrap_ip[k] = bp->wrap_p[k];
                break;
            case 3: /* xsh (32..57 -> 1-step involution) */
                bp->wrap_p[k] = 32ULL + (r % 25ULL);
                bp->wrap_ip[k] = bp->wrap_p[k];
                break;
            case 4: /* bswap */
                bp->wrap_p[k] = 0ULL;
                bp->wrap_ip[k] = 0ULL;
                break;
            case 5: /* mul (odd) */ {
                uint64_t odd = r | 1ULL;
                if (odd == 1ULL || odd == 0xFFFFFFFFFFFFFFFFULL) odd ^= 0x9E3779B97F4A7C14ULL;
                bp->wrap_p[k] = odd;
                bp->wrap_ip[k] = fir_poly_vm_inv64(odd);
                break;
            }
            case 7: /* feistel */
            default:
                bp->wrap_op[k] = 7;
                bp->wrap_p[k] = (r | 0x0000000100000001ULL);
                bp->wrap_ip[k] = bp->wrap_p[k];
                break;
        }
    }

    /* Synthesize mix_chain */
    for (int k = 0; k < bp->mix_n; k++) {
        int op = (int)(fir_poly_splitmix64(&st) & 3ULL);
        if (k > 0 && op == bp->mix_op[k - 1]) op = (op + 1) & 3;
        bp->mix_op[k] = op;
        bp->mix_p[k] = fir_poly_splitmix64(&st) | 1ULL;
    }

    /* Synthesize distinct custom 4-byte ASCII magics */
    uint32_t avoid[4] = { 0u, 0u, 0u, 0u };
    bp->magic_fbn  = fir_var_gen_magic(&st, bp->name, '5', avoid, 0u); avoid[0] = bp->magic_fbn;
    bp->magic_fwm  = fir_var_gen_magic(&st, bp->name, 'W', avoid, 1u); avoid[1] = bp->magic_fwm;
    bp->magic_fir  = fir_var_gen_magic(&st, bp->name, '3', avoid, 2u); avoid[2] = bp->magic_fir;
    bp->magic_seal = fir_var_gen_magic(&st, bp->name, '9', avoid, 3u);

    bp->dialect_custom = dialect_custom ? 1 : 0;
    bp->strict_dialect = (dialect_custom && strict_dialect) ? 1 : 0;
    for (int i = 0; i < FIR_VAR_KW_COUNT; i++) {
        if (bp->dialect_custom) {
            unsigned pick = (unsigned)(fir_poly_splitmix64(&st) & 7ULL);
            snprintf(bp->kw[i], sizeof(bp->kw[i]), "%s", FIR_VAR_KW_POOLS[i][pick]);
        } else {
            snprintf(bp->kw[i], sizeof(bp->kw[i]), "%s", FIR_VAR_KW_CANON[i]);
        }
    }
}

FIR_VAR_MAYBE_UNUSED
static void fir_var_compute_fp(const FirVariantBlueprint *bp, char fp_hex_out[9]) {
    uint8_t msg[128];
    size_t pos = 0u;
    static const uint8_t LBL_FP[21] = "JUDECCA-VARIANT-FP15";
    memcpy(msg + pos, LBL_FP, sizeof(LBL_FP)); pos += sizeof(LBL_FP);
    msg[pos++] = (uint8_t)(bp->vm_topology & 3);
    msg[pos++] = (uint8_t)(bp->hash_family & 3);
    msg[pos++] = (uint8_t)(bp->bc_framing & 3);
    msg[pos++] = (uint8_t)(bp->hdr_perm & 7);
    msg[pos++] = (uint8_t)(bp->wrap_n & 15);
    msg[pos++] = (uint8_t)(bp->mix_n & 15);
    msg[pos++] = (uint8_t)(bp->dialect_custom ? 1 : 0);
    msg[pos++] = (uint8_t)(bp->strict_dialect ? 1 : 0);
    uint32_t mags[4] = { bp->magic_fbn, bp->magic_fwm, bp->magic_fir, bp->magic_seal };
    for (int i = 0; i < 4; i++) {
        msg[pos++] = (uint8_t)((mags[i] >> 24) & 0xFFu);
        msg[pos++] = (uint8_t)((mags[i] >> 16) & 0xFFu);
        msg[pos++] = (uint8_t)((mags[i] >> 8) & 0xFFu);
        msg[pos++] = (uint8_t)(mags[i] & 0xFFu);
    }
    size_t nl = strlen(bp->name);
    if (nl > 32u) nl = 32u;
    memcpy(msg + pos, bp->name, nl); pos += nl;
    uint8_t fp_bytes[32];
    fir_2fa_hmac_sha256(bp->seed, 32u, msg, pos, fp_bytes);
    snprintf(fp_hex_out, 9u, "%02x%02x%02x%02x",
             (unsigned)fp_bytes[0], (unsigned)fp_bytes[1],
             (unsigned)fp_bytes[2], (unsigned)fp_bytes[3]);
    fir_2fa_memzero(fp_bytes, sizeof(fp_bytes));
    fir_2fa_memzero(msg, sizeof(msg));
}

FIR_VAR_MAYBE_UNUSED
static int fir_var_save_jvar(const char *path, const FirVariantBlueprint *bp, int force) {
    char buf[8192];
    size_t pos = 0u;
    char seed_hex[65];
    static const char HEX[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        seed_hex[i * 2]     = HEX[(bp->seed[i] >> 4) & 0xFu];
        seed_hex[i * 2 + 1] = HEX[bp->seed[i] & 0xFu];
    }
    seed_hex[64] = '\0';

    int n = snprintf(buf + pos, sizeof(buf) - pos,
        "# Judecca FIR v1.5.0 Variant Blueprint (.jvar) — KEEP PRIVATE (mode 0600)\n"
        "version = %d\n"
        "name = %s\n"
        "ext = %s\n"
        "wasm_ext = %s\n"
        "seal_ext = %s\n"
        "seed = %s\n"
        "vm_topology = %d\n"
        "hash_family = %d\n"
        "wrap_chain = ",
        bp->version, bp->name, bp->ext, bp->wasm_ext, bp->seal_ext,
        seed_hex, bp->vm_topology, bp->hash_family);
    fir_2fa_memzero(seed_hex, sizeof(seed_hex));
    if (n < 0 || (size_t)n >= sizeof(buf) - pos) { fir_2fa_memzero(buf, sizeof(buf)); return -1; }
    pos += (size_t)n;

    for (int k = 0; k < bp->wrap_n; k++) {
        const char *oname = fir_var_wrap_op_name(bp->wrap_op[k]);
        if (bp->wrap_op[k] == 4) {
            n = snprintf(buf + pos, sizeof(buf) - pos, "%s%s:0", (k > 0) ? "," : "", oname);
        } else if (bp->wrap_op[k] == 0 || bp->wrap_op[k] == 3 || bp->wrap_op[k] == 6) {
            n = snprintf(buf + pos, sizeof(buf) - pos, "%s%s:%llu",
                         (k > 0) ? "," : "", oname, (unsigned long long)bp->wrap_p[k]);
        } else {
            n = snprintf(buf + pos, sizeof(buf) - pos, "%s%s:0x%016llx",
                         (k > 0) ? "," : "", oname, (unsigned long long)bp->wrap_p[k]);
        }
        if (n < 0 || (size_t)n >= sizeof(buf) - pos) { fir_2fa_memzero(buf, sizeof(buf)); return -1; }
        pos += (size_t)n;
    }

    n = snprintf(buf + pos, sizeof(buf) - pos, "\nmix_chain = ");
    if (n < 0 || (size_t)n >= sizeof(buf) - pos) { fir_2fa_memzero(buf, sizeof(buf)); return -1; }
    pos += (size_t)n;

    for (int k = 0; k < bp->mix_n; k++) {
        n = snprintf(buf + pos, sizeof(buf) - pos, "%s%s:0x%016llx",
                     (k > 0) ? "," : "",
                     fir_var_mix_op_name(bp->mix_op[k]),
                     (unsigned long long)bp->mix_p[k]);
        if (n < 0 || (size_t)n >= sizeof(buf) - pos) { fir_2fa_memzero(buf, sizeof(buf)); return -1; }
        pos += (size_t)n;
    }

    n = snprintf(buf + pos, sizeof(buf) - pos,
        "\nbc_framing = %d\n"
        "magic_fbn = %08x\n"
        "magic_fwm = %08x\n"
        "magic_fir = %08x\n"
        "magic_seal = %08x\n"
        "hdr_perm = %d\n"
        "dialect = %s\n"
        "strict_dialect = %d\n",
        bp->bc_framing,
        (unsigned)bp->magic_fbn,
        (unsigned)bp->magic_fwm,
        (unsigned)bp->magic_fir,
        (unsigned)bp->magic_seal,
        bp->hdr_perm,
        bp->dialect_custom ? "custom" : "none",
        bp->strict_dialect ? 1 : 0);
    if (n < 0 || (size_t)n >= sizeof(buf) - pos) { fir_2fa_memzero(buf, sizeof(buf)); return -1; }
    pos += (size_t)n;

    for (int i = 0; i < FIR_VAR_KW_COUNT; i++) {
        n = snprintf(buf + pos, sizeof(buf) - pos, "%s = %s\n", FIR_VAR_KW_KEYS[i], bp->kw[i]);
        if (n < 0 || (size_t)n >= sizeof(buf) - pos) { fir_2fa_memzero(buf, sizeof(buf)); return -1; }
        pos += (size_t)n;
    }

    int rc = fir_var_ensure_parent_dir(path);
    if (rc == 0) {
        rc = fir_var_write_0600_excl(path, (const uint8_t *)buf, pos, force);
    }
    fir_2fa_memzero(buf, sizeof(buf));
    return rc;
}

FIR_VAR_MAYBE_UNUSED
static int fir_var_load_jvar(const char *path, FirVariantBlueprint *bp, char *err, size_t err_cap) {
    memset(bp, 0, sizeof(*bp));
    snprintf(bp->name, sizeof(bp->name), "judeccaFIR");
    snprintf(bp->ext, sizeof(bp->ext), ".jds");
    snprintf(bp->wasm_ext, sizeof(bp->wasm_ext), ".jjs");
    snprintf(bp->seal_ext, sizeof(bp->seal_ext), ".j9");
    for (int i = 0; i < FIR_VAR_KW_COUNT; i++) {
        snprintf(bp->kw[i], sizeof(bp->kw[i]), "%s", FIR_VAR_KW_CANON[i]);
    }

    size_t len = 0u;
    uint8_t *raw = read_entire_file(path, &len);
    if (!raw) {
        snprintf(err, err_cap, "failed to read blueprint '%.128s'", path);
        return -1;
    }
    if (len == 0u || len > 65536u) {
        fir_2fa_memzero(raw, len);
        free(raw);
        snprintf(err, err_cap, "blueprint '%.128s' empty or exceeds 64KB", path);
        return -1;
    }
    for (size_t i = 0u; i < len; i++) {
        if (raw[i] == 0u) {
            fir_2fa_memzero(raw, len);
            free(raw);
            snprintf(err, err_cap, "blueprint contains NUL byte");
            return -1;
        }
    }

    uint64_t seen_mask = 0ULL;
    size_t pos = 0u;
    unsigned lineno = 0u;
    while (pos < len) {
        lineno++;
        size_t eol = pos;
        while (eol < len && raw[eol] != '\n') eol++;
        size_t llen = eol - pos;
        if (llen >= 1024u) {
            fir_2fa_memzero(raw, len);
            free(raw);
            snprintf(err, err_cap, "line %u exceeds 1023 bytes", lineno);
            return -1;
        }
        char line[1024];
        memcpy(line, raw + pos, llen);
        line[llen] = '\0';
        pos = (eol < len) ? (eol + 1u) : len;

        fir_var_trim_inplace(line);
        if (!line[0] || line[0] == '#') continue;

        char *eq = strchr(line, '=');
        if (!eq) {
            fir_2fa_memzero(line, sizeof(line));
            fir_2fa_memzero(raw, len);
            free(raw);
            snprintf(err, err_cap, "line %u missing '='", lineno);
            return -1;
        }
        *eq = '\0';
        char *key = line;
        char *val = eq + 1;
        fir_var_trim_inplace(key);
        fir_var_trim_inplace(val);

        int bit = -1;
        int parse_rc = 0;
        if (strcmp(key, "version") == 0) {
            bit = 0;
            parse_rc = fir_var_parse_int_range(val, 1, 1, &bp->version);
        } else if (strcmp(key, "name") == 0) {
            bit = 1;
            if (!fir_var_valid_name(val)) parse_rc = -1;
            else snprintf(bp->name, sizeof(bp->name), "%s", val);
        } else if (strcmp(key, "ext") == 0) {
            bit = 2;
            if (!fir_var_valid_ext(val)) parse_rc = -1;
            else snprintf(bp->ext, sizeof(bp->ext), "%s", val);
        } else if (strcmp(key, "wasm_ext") == 0) {
            bit = 3;
            if (!fir_var_valid_ext(val)) parse_rc = -1;
            else snprintf(bp->wasm_ext, sizeof(bp->wasm_ext), "%s", val);
        } else if (strcmp(key, "seal_ext") == 0) {
            bit = 4;
            if (!fir_var_valid_ext(val)) parse_rc = -1;
            else snprintf(bp->seal_ext, sizeof(bp->seal_ext), "%s", val);
        } else if (strcmp(key, "seed") == 0) {
            bit = 5;
            if (!fir_2fa_is_valid_hex64(val) || parse_seed32_hex(val, bp->seed) != 0) parse_rc = -1;
            else bp->has_seed = 1;
        } else if (strcmp(key, "vm_topology") == 0) {
            bit = 6;
            parse_rc = fir_var_parse_int_range(val, 0, 3, &bp->vm_topology);
        } else if (strcmp(key, "hash_family") == 0) {
            bit = 7;
            parse_rc = fir_var_parse_int_range(val, 0, 2, &bp->hash_family);
        } else if (strcmp(key, "wrap_chain") == 0) {
            bit = 8;
            parse_rc = fir_var_parse_wrap_chain(val, bp, err, err_cap);
        } else if (strcmp(key, "mix_chain") == 0) {
            bit = 9;
            parse_rc = fir_var_parse_mix_chain(val, bp, err, err_cap);
        } else if (strcmp(key, "bc_framing") == 0) {
            bit = 10;
            parse_rc = fir_var_parse_int_range(val, 0, 3, &bp->bc_framing);
        } else if (strcmp(key, "magic_fbn") == 0) {
            bit = 11;
            parse_rc = fir_var_parse_hex_u32(val, &bp->magic_fbn);
        } else if (strcmp(key, "magic_fwm") == 0) {
            bit = 12;
            parse_rc = fir_var_parse_hex_u32(val, &bp->magic_fwm);
        } else if (strcmp(key, "magic_fir") == 0) {
            bit = 13;
            parse_rc = fir_var_parse_hex_u32(val, &bp->magic_fir);
        } else if (strcmp(key, "magic_seal") == 0) {
            bit = 14;
            parse_rc = fir_var_parse_hex_u32(val, &bp->magic_seal);
        } else if (strcmp(key, "hdr_perm") == 0) {
            bit = 15;
            parse_rc = fir_var_parse_int_range(val, 0, 5, &bp->hdr_perm);
        } else if (strcmp(key, "dialect") == 0) {
            bit = 16;
            if (strcmp(val, "none") == 0) bp->dialect_custom = 0;
            else if (strcmp(val, "custom") == 0) bp->dialect_custom = 1;
            else parse_rc = -1;
        } else if (strcmp(key, "strict_dialect") == 0) {
            bit = 17;
            parse_rc = fir_var_parse_int_range(val, 0, 1, &bp->strict_dialect);
        } else {
            for (int k = 0; k < FIR_VAR_KW_COUNT; k++) {
                if (strcmp(key, FIR_VAR_KW_KEYS[k]) == 0) {
                    bit = 20 + k;
                    if (!fir_var_valid_kw_ident(val)) parse_rc = -1;
                    else snprintf(bp->kw[k], sizeof(bp->kw[k]), "%s", val);
                    break;
                }
            }
            if (bit < 0) {
                snprintf(err, err_cap, "unknown blueprint key '%.64s' at line %u", key, lineno);
                fir_2fa_memzero(line, sizeof(line));
                fir_2fa_memzero(raw, len);
                free(raw);
                return -1;
            }
        }
        if ((seen_mask & (1ULL << (unsigned)bit)) != 0ULL) {
            snprintf(err, err_cap, "duplicate blueprint key '%.64s' at line %u", key, lineno);
            fir_2fa_memzero(line, sizeof(line));
            fir_2fa_memzero(raw, len);
            free(raw);
            return -1;
        }
        seen_mask |= (1ULL << (unsigned)bit);
        if (parse_rc != 0) {
            if (!err[0]) {
                snprintf(err, err_cap, "invalid value for '%.64s' at line %u", key, lineno);
            }
            fir_2fa_memzero(line, sizeof(line));
            fir_2fa_memzero(raw, len);
            free(raw);
            return -1;
        }
        fir_2fa_memzero(line, sizeof(line));
    }
    fir_2fa_memzero(raw, len);
    free(raw);

    if (fir_var_validate_blueprint(bp, err, err_cap) != 0) {
        fir_2fa_memzero(bp->seed, sizeof(bp->seed));
        return -1;
    }
    return 0;
}

/* =========================================================================
 * 3. Declarative variant_profile.h Generator (mode 0600)
 * ========================================================================= */

FIR_VAR_MAYBE_UNUSED
static int fir_var_write_profile_h(const char *hdr_path, const FirVariantBlueprint *bp, int force,
                                   char fp_hex_out[9]) {
    char err[256];
    err[0] = '\0';
    if (fir_var_validate_blueprint(bp, err, sizeof(err)) != 0) {
        fprintf(stderr, "variant blueprint validation failed: %s\n", err);
        return -1;
    }

    char fp_hex[9];
    fir_var_compute_fp(bp, fp_hex);
    if (fp_hex_out) memcpy(fp_hex_out, fp_hex, 9u);

    uint8_t salt_bytes[32], d[32], synth_bytes[32];
    static const uint8_t LBL_SALT[24]   = "JUDECCA-VAR-SALT-V15";
    static const uint8_t LBL_STRUCT[26] = "JUDECCA-VAR-STRUCT-V15";
    static const uint8_t LBL_SYNTH[25]  = "JUDECCA-VAR-SYNTH-V15";

    uint8_t dom_msg[64];
    size_t dpos = 0u;
    memcpy(dom_msg + dpos, LBL_SALT, 20u); dpos += 20u;
    dom_msg[dpos++] = (uint8_t)((bp->magic_seal >> 24) & 0xFFu);
    dom_msg[dpos++] = (uint8_t)((bp->magic_seal >> 16) & 0xFFu);
    dom_msg[dpos++] = (uint8_t)((bp->magic_seal >> 8) & 0xFFu);
    dom_msg[dpos++] = (uint8_t)(bp->magic_seal & 0xFFu);
    size_t nl = strlen(bp->name);
    if (nl > 32u) nl = 32u;
    memcpy(dom_msg + dpos, bp->name, nl); dpos += nl;

    fir_2fa_hmac_sha256(bp->seed, 32u, dom_msg, dpos, salt_bytes);
    fir_2fa_hmac_sha256(bp->seed, 32u, LBL_STRUCT, 22u, d);
    fir_2fa_hmac_sha256(bp->seed, 32u, LBL_SYNTH, 21u, synth_bytes);
    fir_2fa_memzero(dom_msg, sizeof(dom_msg));

    uint64_t salt0 = 0ULL, salt1 = 0ULL, salt2 = 0ULL, salt3 = 0ULL;
    for (int b = 0; b < 8; b++) {
        salt0 |= ((uint64_t)salt_bytes[0 + b]) << (b * 8);
        salt1 |= ((uint64_t)salt_bytes[8 + b]) << (b * 8);
        salt2 |= ((uint64_t)salt_bytes[16 + b]) << (b * 8);
        salt3 |= ((uint64_t)salt_bytes[24 + b]) << (b * 8);
    }

    int enc_family   = (int)(d[0] & 3u);
    unsigned enc_rot = 7u + (((unsigned)d[1] % 25u) * 2u);
    int ks_family    = (int)(d[2] & 3u);
    uint64_t ks_c1   = ((uint64_t)d[3] | 1ULL) | 0x40ULL;
    uint64_t ks_c2   = ((uint64_t)d[4] | 1ULL) | 0x20ULL;
    unsigned ks_rot  = 5u + ((unsigned)d[5] % 53u);
    int mba_family   = (int)(d[6] & 3u);
    int seal_family  = (int)(d[7] & 3u);
    int guard_order  = (int)(d[8] % 6u);
    int wasm_family  = (int)(d[9] % 3u);
    uint64_t enc_xmask = 0ULL, wasm_salt = 0ULL;
    for (int b = 0; b < 8; b++) {
        enc_xmask |= ((uint64_t)d[10 + b]) << (b * 8);
        wasm_salt |= ((uint64_t)d[18 + b]) << (b * 8);
    }
    enc_xmask |= 0x0101010101010101ULL;
    wasm_salt |= 0x0100010001000101ULL;

    uint64_t synth_st = fir_poly_vm_seed_from_bytes(synth_bytes);
    static const uint32_t std_bad_consts[12] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
        0x61707865u, 0x3320646eu, 0x79622d32u, 0x6b206574u
    };
    uint32_t owh_iv[8], owh_k[4];
    for (int k = 0; k < 8; k++) {
        uint32_t v = (uint32_t)fir_poly_splitmix64(&synth_st);
        if (v == 0u) v = 0x5A3C96A5u ^ (uint32_t)(k * 0x13579BDFu);
        for (int b = 0; b < 12; b++) {
            if (v == std_bad_consts[b]) v ^= 0xA55A3C69u;
        }
        owh_iv[k] = v;
    }
    for (int k = 0; k < 4; k++) {
        uint32_t v = (uint32_t)fir_poly_splitmix64(&synth_st);
        if (v == 0u) v = 0x5A3C96A5u ^ (uint32_t)(k * 0x11111111u);
        for (int b = 0; b < 12; b++) {
            if (v == std_bad_consts[b]) v ^= 0x3C69A55Au;
        }
        owh_k[k] = v;
    }
    uint32_t owh_kmask = (uint32_t)fir_poly_splitmix64(&synth_st);
    for (int tries = 0; tries < 16; tries++) {
        int bad = (owh_kmask == 0u);
        for (int r = 0; !bad && r < 64; r++) {
            uint32_t mk = fir_synth_owh_sha256_k[r] ^ owh_kmask;
            if (mk == 0x428a2f98u || mk == 0x71374491u || mk == 0x6a09e667u ||
                mk == 0x61707865u || mk == 0x3320646eu) {
                bad = 1;
            }
        }
        if (!bad) break;
        owh_kmask = (uint32_t)fir_poly_splitmix64(&synth_st) | 1u;
    }
    if (owh_kmask == 0u) owh_kmask = 0x9E3779B9u;

    int synth_ks_op = (int)(fir_poly_splitmix64(&synth_st) & 3ULL);
    uint64_t synth_ks_c3 = fir_poly_splitmix64(&synth_st) | 0x01010101ULL;
    unsigned synth_ks_sh = 1u + (unsigned)(fir_poly_splitmix64(&synth_st) % 5ULL);
    /* Preserve all 8 hot fused super-opcodes (INC/ADD_IMM/SUB_IMM/LE_JZ/LT_JZ/MUL_IMM/ADD_IMM_S/MOD_IMM) while randomizing operand order */
    unsigned sop_mask = 0xFFu;
    unsigned synth_op_swap = (unsigned)(fir_poly_splitmix64(&synth_st) & 0x0Fu);

    /* Bytecode framing parameters */
    uint64_t bc_salt = fir_poly_splitmix64(&synth_st) | 0x0101010101010101ULL;
    unsigned bc_rot16 = 1u + (unsigned)(fir_poly_splitmix64(&synth_st) % 15ULL);
    unsigned bc_rot32 = 1u + (unsigned)(fir_poly_splitmix64(&synth_st) % 31ULL);
    unsigned bc_rot64 = 1u + (unsigned)(fir_poly_splitmix64(&synth_st) % 63ULL);
    unsigned bc_op_rot = (unsigned)(((fir_poly_splitmix64(&synth_st) & 3ULL) * 2ULL) + 1ULL); /* 1,3,5,7 */

    /* BLAKE2s custom sigma row permutation (0..9) + column offset (1..15) */
    int b2s_perm[10] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9 };
    for (int i = 9; i > 0; i--) {
        int j = (int)(fir_poly_splitmix64(&synth_st) % (uint64_t)(i + 1));
        int tmp = b2s_perm[i]; b2s_perm[i] = b2s_perm[j]; b2s_perm[j] = tmp;
    }
    unsigned b2s_col_rot = 1u + (unsigned)(fir_poly_splitmix64(&synth_st) % 15ULL);
    int chacha_rot_set = (int)(fir_poly_splitmix64(&synth_st) % 3ULL);

    fir_2fa_memzero(salt_bytes, sizeof(salt_bytes));
    fir_2fa_memzero(d, sizeof(d));
    fir_2fa_memzero(synth_bytes, sizeof(synth_bytes));

    char hdr[16384];
    size_t pos = 0u;
    int n = snprintf(hdr + pos, sizeof(hdr) - pos,
        "/* Auto-generated variant profile (mode 0600, DO NOT COMMIT OR SHARE) */\n"
        "#define FIR_VARIANT_ACTIVE          1\n"
        "#define FIR_FORGE_PROFILE_ACTIVE    1\n"
        "#define FIR_FORGE_FP_STR            \"%s\"\n"
        "#define FIR_VAR_FP_STR              \"%s\"\n"
        "#define FIR_VAR_NAME                \"%s\"\n"
        "#define FIR_VAR_EXT                 \"%s\"\n"
        "#define FIR_VAR_WASM_EXT            \"%s\"\n"
        "#define FIR_VAR_SEAL_EXT            \"%s\"\n"
        "#define FIR_FORGE_SALT_0            0x%016llxULL\n"
        "#define FIR_FORGE_SALT_1            0x%016llxULL\n"
        "#define FIR_FORGE_SALT_2            0x%016llxULL\n"
        "#define FIR_FORGE_SALT_3            0x%016llxULL\n"
        "#define FIR_FORGE_ENC_FAMILY        %d\n"
        "#define FIR_FORGE_ENC_ROT           %uu\n"
        "#define FIR_FORGE_ENC_XMASK         0x%016llxULL\n"
        "#define FIR_FORGE_KS_FAMILY         %d\n"
        "#define FIR_FORGE_KS_C1             0x%016llxULL\n"
        "#define FIR_FORGE_KS_C2             0x%016llxULL\n"
        "#define FIR_FORGE_KS_ROT            %uu\n"
        "#define FIR_FORGE_MBA_FAMILY        %d\n"
        "#define FIR_FORGE_SEAL_FAMILY       %d\n"
        "#define FIR_FORGE_GUARD_ORDER       %d\n"
        "#define FIR_FORGE_WASM_SPLIT_FAMILY %d\n"
        "#define FIR_FORGE_WASM_SALT         0x%016llxULL\n"
        "#define FIR_SYNTH_WRAP_N            %d\n",
        fp_hex, fp_hex, bp->name, bp->ext, bp->wasm_ext, bp->seal_ext,
        (unsigned long long)salt0, (unsigned long long)salt1,
        (unsigned long long)salt2, (unsigned long long)salt3,
        enc_family, enc_rot, (unsigned long long)enc_xmask,
        ks_family, (unsigned long long)ks_c1, (unsigned long long)ks_c2, ks_rot,
        mba_family, seal_family, guard_order, wasm_family, (unsigned long long)wasm_salt,
        bp->wrap_n);
    if (n < 0 || (size_t)n >= sizeof(hdr) - pos) { fir_2fa_memzero(hdr, sizeof(hdr)); return -1; }
    pos += (size_t)n;

    for (int k = 0; k < FIR_VAR_MAX_WRAP; k++) {
        int op = (k < bp->wrap_n) ? bp->wrap_op[k] : 0;
        uint64_t p = (k < bp->wrap_n) ? bp->wrap_p[k] : 0ULL;
        uint64_t ip = (k < bp->wrap_n) ? bp->wrap_ip[k] : 0ULL;
        n = snprintf(hdr + pos, sizeof(hdr) - pos,
            "#define FIR_SYNTH_WRAP_OP%d          %d\n"
            "#define FIR_SYNTH_WRAP_P%d           0x%016llxULL\n"
            "#define FIR_SYNTH_WRAP_IP%d          0x%016llxULL\n",
            k, op, k, (unsigned long long)p, k, (unsigned long long)ip);
        if (n < 0 || (size_t)n >= sizeof(hdr) - pos) { fir_2fa_memzero(hdr, sizeof(hdr)); return -1; }
        pos += (size_t)n;
    }

    n = snprintf(hdr + pos, sizeof(hdr) - pos,
        "#define FIR_SYNTH_OWH_IV0           0x%08xu\n"
        "#define FIR_SYNTH_OWH_IV1           0x%08xu\n"
        "#define FIR_SYNTH_OWH_IV2           0x%08xu\n"
        "#define FIR_SYNTH_OWH_IV3           0x%08xu\n"
        "#define FIR_SYNTH_OWH_IV4           0x%08xu\n"
        "#define FIR_SYNTH_OWH_IV5           0x%08xu\n"
        "#define FIR_SYNTH_OWH_IV6           0x%08xu\n"
        "#define FIR_SYNTH_OWH_IV7           0x%08xu\n"
        "#define FIR_SYNTH_OWH_K0            0x%08xu\n"
        "#define FIR_SYNTH_OWH_K1            0x%08xu\n"
        "#define FIR_SYNTH_OWH_K2            0x%08xu\n"
        "#define FIR_SYNTH_OWH_K3            0x%08xu\n"
        "#define FIR_SYNTH_OWH_KMASK         0x%08xu\n"
        "#define FIR_SYNTH_KS_OP             %d\n"
        "#define FIR_SYNTH_KS_C3             0x%016llxULL\n"
        "#define FIR_SYNTH_KS_SH             %uu\n"
        "#define FIR_SYNTH_SUPER_MASK        0x%02xu\n"
        "#define FIR_SYNTH_OP_SWAP           0x%xu\n"
        "#define FIR_VAR_VM_TOPOLOGY         %d\n"
        "#define FIR_VAR_HASH_FAMILY         %d\n"
        "#define FIR_VAR_BC_FRAMING          %d\n"
        "#define FIR_VAR_BC_SALT             0x%016llxULL\n"
        "#define FIR_VAR_BC_ROT16            %uu\n"
        "#define FIR_VAR_BC_ROT32            %uu\n"
        "#define FIR_VAR_BC_ROT64            %uu\n"
        "#define FIR_VAR_BC_OP_ROT           %uu\n"
        "#define FIR_VAR_MAGIC_FBN           0x%08xu\n"
        "#define FIR_VAR_MAGIC_FWM           0x%08xu\n"
        "#define FIR_VAR_MAGIC_FIR           0x%08xu\n"
        "#define FIR_VAR_MAGIC_SEAL          0x%08xu\n"
        "#define FIR_VAR_HDR_PERM            %d\n"
        "#define FIR_VAR_MIX_N               %d\n",
        owh_iv[0], owh_iv[1], owh_iv[2], owh_iv[3],
        owh_iv[4], owh_iv[5], owh_iv[6], owh_iv[7],
        owh_k[0], owh_k[1], owh_k[2], owh_k[3], owh_kmask,
        synth_ks_op, (unsigned long long)synth_ks_c3, synth_ks_sh,
        sop_mask, synth_op_swap,
        bp->vm_topology, bp->hash_family, bp->bc_framing,
        (unsigned long long)bc_salt, bc_rot16, bc_rot32, bc_rot64, bc_op_rot,
        (unsigned)bp->magic_fbn, (unsigned)bp->magic_fwm,
        (unsigned)bp->magic_fir, (unsigned)bp->magic_seal,
        bp->hdr_perm, bp->mix_n);
    if (n < 0 || (size_t)n >= sizeof(hdr) - pos) { fir_2fa_memzero(hdr, sizeof(hdr)); return -1; }
    pos += (size_t)n;

    for (int k = 0; k < FIR_VAR_MAX_MIX; k++) {
        int op = (k < bp->mix_n) ? bp->mix_op[k] : 0;
        uint64_t p = (k < bp->mix_n) ? bp->mix_p[k] : 0ULL;
        n = snprintf(hdr + pos, sizeof(hdr) - pos,
            "#define FIR_VAR_MIX_OP%d             %d\n"
            "#define FIR_VAR_MIX_P%d              0x%016llxULL\n",
            k, op, k, (unsigned long long)p);
        if (n < 0 || (size_t)n >= sizeof(hdr) - pos) { fir_2fa_memzero(hdr, sizeof(hdr)); return -1; }
        pos += (size_t)n;
    }

    for (int i = 0; i < 10; i++) {
        n = snprintf(hdr + pos, sizeof(hdr) - pos, "#define FIR_VAR_B2S_PERM%d           %d\n", i, b2s_perm[i]);
        if (n < 0 || (size_t)n >= sizeof(hdr) - pos) { fir_2fa_memzero(hdr, sizeof(hdr)); return -1; }
        pos += (size_t)n;
    }

    n = snprintf(hdr + pos, sizeof(hdr) - pos,
        "#define FIR_VAR_B2S_COL_ROT         %uu\n"
        "#define FIR_VAR_CHACHA_ROT_SET      %d\n"
        "#define FIR_VAR_DIALECT_ACTIVE      %d\n"
        "#define FIR_VAR_STRICT_DIALECT      %d\n",
        b2s_col_rot, chacha_rot_set, bp->dialect_custom, bp->strict_dialect);
    if (n < 0 || (size_t)n >= sizeof(hdr) - pos) { fir_2fa_memzero(hdr, sizeof(hdr)); return -1; }
    pos += (size_t)n;

    for (int i = 0; i < FIR_VAR_KW_COUNT; i++) {
        n = snprintf(hdr + pos, sizeof(hdr) - pos, "#define FIR_VAR_KW_%d                \"%s\"\n", i, bp->kw[i]);
        if (n < 0 || (size_t)n >= sizeof(hdr) - pos) { fir_2fa_memzero(hdr, sizeof(hdr)); return -1; }
        pos += (size_t)n;
    }

    int wrc = fir_var_write_0600_excl(hdr_path, (const uint8_t *)hdr, pos, force);
    fir_2fa_memzero(hdr, sizeof(hdr));
    return wrc;
}

/* =========================================================================
 * 4. Lexical Dialect Preprocessor & `migrate` Token Rewriter
 * ========================================================================= */

static int fir_var_is_ident_start(unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

static int fir_var_is_ident_cont(unsigned char c) {
    return fir_var_is_ident_start(c) || (c >= '0' && c <= '9');
}

static int fir_var_is_canonical_jud_buf(const uint8_t *src, size_t len) {
    size_t i = 0u;
    while (i < len) {
        while (i < len && (src[i] == ' ' || src[i] == '\t' || src[i] == '\r' || src[i] == '\n')) i++;
        if (i + 1u < len && src[i] == '/' && src[i + 1u] == '/') {
            i += 2u;
            while (i < len && src[i] != '\n') i++;
            continue;
        }
        if (i + 1u < len && src[i] == '/' && src[i + 1u] == '*') {
            i += 2u;
            while (i + 1u < len && !(src[i] == '*' && src[i + 1u] == '/')) i++;
            i = (i + 1u < len) ? (i + 2u) : len;
            continue;
        }
        break;
    }
    if (i >= len) return 0;
    if (src[i] == '%' || src[i] == ':') return 1;
    return 0;
}

/* Comment- and string-literal-aware lexical token rewriter.
 * to_dialect == 0: variant dialect -> canonical .jds (enforces strict_mode if set)
 * to_dialect == 1: canonical .jds  -> variant dialect */
FIR_VAR_MAYBE_UNUSED
static int fir_var_rewrite_tokens(
    const char *in_path,
    const uint8_t *src,
    size_t src_len,
    const char *const kw_map[FIR_VAR_KW_COUNT],
    const char *var_name,
    int to_dialect,
    int strict_mode,
    uint8_t **out_buf,
    size_t *out_len
) {
    *out_buf = NULL;
    *out_len = 0u;

    size_t cap = src_len + (src_len / 4u) + 64u;
    uint8_t *out = (uint8_t *)malloc(cap);
    if (!out) return -1;
    size_t olen = 0u;

    #define FV_APPEND(ptr, nbytes) do { \
        size_t _nb = (size_t)(nbytes); \
        if (olen + _nb + 1u > cap) { \
            size_t _ncap = (cap * 2u) + _nb + 64u; \
            uint8_t *_no = (uint8_t *)realloc(out, _ncap); \
            if (!_no) { free(out); return -1; } \
            out = _no; cap = _ncap; \
        } \
        if (_nb > 0u) { memcpy(out + olen, (ptr), _nb); olen += _nb; } \
    } while (0)

    size_t i = 0u;
    unsigned line = 1u, col = 1u;
    unsigned char prev_nonspace = 0u;
    while (i < src_len) {
        unsigned char c = src[i];
        /* Line comment */
        if (c == '/' && i + 1u < src_len && src[i + 1u] == '/') {
            size_t start = i;
            i += 2u; col += 2u;
            while (i < src_len && src[i] != '\n') { i++; col++; }
            FV_APPEND(src + start, i - start);
            continue;
        }
        /* Block comment */
        if (c == '/' && i + 1u < src_len && src[i + 1u] == '*') {
            size_t start = i;
            i += 2u; col += 2u;
            while (i + 1u < src_len && !(src[i] == '*' && src[i + 1u] == '/')) {
                if (src[i] == '\n') { line++; col = 1u; } else { col++; }
                i++;
            }
            if (i + 1u < src_len) { i += 2u; col += 2u; } else { i = src_len; }
            FV_APPEND(src + start, i - start);
            continue;
        }
        /* Double-quoted or single-quoted literal */
        if (c == '"' || c == '\'') {
            unsigned char q = c;
            size_t start = i;
            i++; col++;
            while (i < src_len && src[i] != q) {
                if (src[i] == '\\' && i + 1u < src_len) {
                    if (src[i + 1u] == '\n') { line++; col = 1u; } else { col += 2u; }
                    i += 2u;
                } else {
                    if (src[i] == '\n') { line++; col = 1u; } else { col++; }
                    i++;
                }
            }
            if (i < src_len) { i++; col++; }
            FV_APPEND(src + start, i - start);
            prev_nonspace = q;
            continue;
        }
        /* $hostcall — never rewrite identifier after '$' */
        if (c == '$' && i + 1u < src_len && fir_var_is_ident_start(src[i + 1u])) {
            size_t start = i;
            i++; col++;
            while (i < src_len && fir_var_is_ident_cont(src[i])) { i++; col++; }
            FV_APPEND(src + start, i - start);
            prev_nonspace = 'a';
            continue;
        }
        /* Identifier token */
        if (fir_var_is_ident_start(c)) {
            size_t start = i;
            unsigned tok_line = line, tok_col = col;
            while (i < src_len && fir_var_is_ident_cont(src[i])) { i++; col++; }
            size_t tlen = i - start;

            /* Skip .field access and .jud :fn<...> headers */
            int skip_rw = 0;
            if (prev_nonspace == '.') {
                skip_rw = 1;
            } else if (prev_nonspace == ':' && start > 0u && src[start - 1u] == ':' &&
                       i < src_len && src[i] == '<') {
                skip_rw = 1;
            }

            if (!skip_rw) {
                int replaced = 0;
                if (!to_dialect) {
                    /* Dialect -> canonical */
                    for (int k = 0; k < FIR_VAR_KW_COUNT; k++) {
                        size_t kl = strlen(kw_map[k]);
                        if (tlen == kl && memcmp(src + start, kw_map[k], tlen) == 0) {
                            const char *rep = FIR_VAR_KW_CANON[k];
                            FV_APPEND(rep, strlen(rep));
                            replaced = 1;
                            break;
                        }
                    }
                    if (!replaced && strict_mode) {
                        for (int k = 0; k < FIR_VAR_KW_COUNT; k++) {
                            size_t cl = strlen(FIR_VAR_KW_CANON[k]);
                            if (tlen == cl && memcmp(src + start, FIR_VAR_KW_CANON[k], tlen) == 0 &&
                                strcmp(kw_map[k], FIR_VAR_KW_CANON[k]) != 0) {
                                fprintf(stderr,
                                    "error: %s strict dialect rejects stock keyword '%.*s' at %s:%u:%u "
                                    "(expected '%s'; pass --compat-jds or run '%s migrate')\n",
                                    var_name ? var_name : "variant",
                                    (int)tlen, (const char *)(src + start),
                                    in_path ? in_path : "<input>", tok_line, tok_col,
                                    kw_map[k], var_name ? var_name : "variant");
                                free(out);
                                return -1;
                            }
                        }
                    }
                } else {
                    /* Canonical -> dialect */
                    for (int k = 0; k < FIR_VAR_KW_COUNT; k++) {
                        size_t cl = strlen(FIR_VAR_KW_CANON[k]);
                        if (tlen == cl && memcmp(src + start, FIR_VAR_KW_CANON[k], tlen) == 0) {
                            const char *rep = kw_map[k];
                            FV_APPEND(rep, strlen(rep));
                            replaced = 1;
                            break;
                        }
                    }
                    if (!replaced) {
                        for (int k = 0; k < FIR_VAR_KW_COUNT; k++) {
                            size_t kl = strlen(kw_map[k]);
                            if (strcmp(kw_map[k], FIR_VAR_KW_CANON[k]) != 0 &&
                                tlen == kl && memcmp(src + start, kw_map[k], tlen) == 0) {
                                fprintf(stderr,
                                    "warning: %s:%u:%u: identifier '%.*s' collides with %s dialect keyword for '%s'\n",
                                    in_path ? in_path : "<input>", tok_line, tok_col,
                                    (int)tlen, (const char *)(src + start),
                                    var_name ? var_name : "variant", FIR_VAR_KW_CANON[k]);
                                break;
                            }
                        }
                    }
                }
                if (!replaced) {
                    FV_APPEND(src + start, tlen);
                }
            } else {
                FV_APPEND(src + start, tlen);
            }
            prev_nonspace = 'a';
            continue;
        }
        /* Any other byte */
        FV_APPEND(src + i, 1u);
        if (c == '\n') { line++; col = 1u; } else { col++; }
        if (c != ' ' && c != '\t' && c != '\r' && c != '\n') prev_nonspace = c;
        i++;
    }

    #undef FV_APPEND
    out[olen] = '\0';
    *out_buf = out;
    *out_len = olen;
    return 0;
}

/* Preprocess user surface source from variant dialect to canonical .jds.
 * Returns:
 *   0  -> no-op (*out_buf == NULL) OR rewritten (*out_buf != NULL, caller must free)
 *  -1  -> error (strict dialect violation or OOM)
 * NEVER runs on compiler-self/ .jud or canonical .jud files! */
FIR_VAR_MAYBE_UNUSED
static int fir_variant_preprocess_surface(
    const char *in_path,
    const uint8_t *src,
    size_t src_len,
    uint8_t **out_buf,
    size_t *out_len
) {
    *out_buf = NULL;
    *out_len = 0u;
#if FIR_VARIANT_ACTIVE && FIR_VAR_DIALECT_ACTIVE
    if (!src || src_len == 0u) return 0;
    if (in_path && fir_var_has_ext_ci(in_path, ".jud")) return 0;
    if (fir_var_is_canonical_jud_buf(src, src_len)) return 0;

    int strict = FIR_VAR_STRICT_DIALECT ? 1 : 0;
    if (g_fir_compat_jds) strict = 0;
    const char *env_compat = getenv("FIR_COMPAT_JDS");
    if (env_compat && strcmp(env_compat, "1") == 0) strict = 0;

    return fir_var_rewrite_tokens(
        in_path, src, src_len, FIR_VAR_KW_ACTIVE, FIR_VAR_NAME,
        0 /* dialect -> canon */, strict, out_buf, out_len);
#else
    (void)in_path; (void)src; (void)src_len;
    return 0;
#endif
}

/* Post-process formatted canonical .jds back into active variant dialect (for `fmt`). */
FIR_VAR_MAYBE_UNUSED
static int fir_variant_postprocess_to_dialect(
    const char *in_path,
    const uint8_t *src,
    size_t src_len,
    uint8_t **out_buf,
    size_t *out_len
) {
    *out_buf = NULL;
    *out_len = 0u;
#if FIR_VARIANT_ACTIVE && FIR_VAR_DIALECT_ACTIVE
    if (!src || src_len == 0u) return 0;
    if (in_path && fir_var_has_ext_ci(in_path, ".jud")) return 0;
    if (fir_var_is_canonical_jud_buf(src, src_len)) return 0;
    return fir_var_rewrite_tokens(
        in_path, src, src_len, FIR_VAR_KW_ACTIVE, FIR_VAR_NAME,
        1 /* canon -> dialect */, 0, out_buf, out_len);
#else
    (void)in_path; (void)src; (void)src_len;
    return 0;
#endif
}

/* =========================================================================
 * 5. Detached Source Export & Starter Example Helpers (Mode B)
 * ========================================================================= */

static int fir_var_copy_file(const char *src_path, const char *dst_path, mode_t mode) {
    size_t len = 0u;
    uint8_t *buf = read_entire_file(src_path, &len);
    if (!buf) return -1;
    int fd = open(dst_path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, mode);
    if (fd < 0) { free(buf); return -1; }
    size_t off = 0u;
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            close(fd); free(buf); return -1;
        }
        if (w == 0) { close(fd); free(buf); return -1; }
        off += (size_t)w;
    }
    free(buf);
    if (close(fd) != 0) return -1;
    (void)chmod(dst_path, mode);
    return 0;
}

static int fir_var_copy_dir_ext(const char *src_dir, const char *dst_dir, const char *ext) {
    if (fir_var_mkdir_p_local(dst_dir) != 0) return -1;
    DIR *d = opendir(src_dir);
    if (!d) return -1;
    struct dirent *ent;
    int copied = 0;
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] == '.') continue;
        if (ext && !fir_var_has_ext_ci(ent->d_name, ext)) continue;
        char sp[4096], dp[4096];
        int sn = snprintf(sp, sizeof(sp), "%s/%s", src_dir, ent->d_name);
        int dn = snprintf(dp, sizeof(dp), "%s/%s", dst_dir, ent->d_name);
        if (sn < 0 || (size_t)sn >= sizeof(sp) || dn < 0 || (size_t)dn >= sizeof(dp)) {
            closedir(d);
            return -1;
        }
        struct stat st;
        if (stat(sp, &st) != 0 || !S_ISREG(st.st_mode)) continue;
        if (fir_var_copy_file(sp, dp, 0644) != 0) {
            closedir(d);
            return -1;
        }
        copied++;
    }
    closedir(d);
    return (copied > 0) ? 0 : -1;
}

FIR_VAR_MAYBE_UNUSED
static int fir_var_export_detached_src(
    const char *out_dir,
    const char *self_dir,
    const char *driver_c,
    const FirVariantBlueprint *bp
) {
    /* Resolve runtime_dir from driver_c (dirname of runtime/selfhost_driver.c) */
    char rt_dir[4096];
    const char *sl = strrchr(driver_c, '/');
    if (sl && sl > driver_c) {
        size_t n = (size_t)(sl - driver_c);
        if (n >= sizeof(rt_dir)) return -1;
        memcpy(rt_dir, driver_c, n);
        rt_dir[n] = '\0';
    } else {
        snprintf(rt_dir, sizeof(rt_dir), "runtime");
    }

    char dst_self[4200], dst_rt[4200], dst_prof[4300], dst_sh[4200];
    snprintf(dst_self, sizeof(dst_self), "%s/src/compiler-self", out_dir);
    snprintf(dst_rt, sizeof(dst_rt), "%s/src/runtime", out_dir);
    snprintf(dst_prof, sizeof(dst_prof), "%s/src/runtime/variant_profile.h", out_dir);
    snprintf(dst_sh, sizeof(dst_sh), "%s/src/build.sh", out_dir);

    if (fir_var_copy_dir_ext(self_dir, dst_self, ".jud") != 0) {
        fprintf(stderr, "spawn-variant: failed to copy compiler-self/ .jud to %s\n", dst_self);
        return -1;
    }
    if (fir_var_copy_dir_ext(rt_dir, dst_rt, ".c") != 0) {
        fprintf(stderr, "spawn-variant: failed to copy runtime/*.c to %s\n", dst_rt);
        return -1;
    }
    if (fir_var_write_profile_h(dst_prof, bp, 1, NULL) != 0) {
        fprintf(stderr, "spawn-variant: failed to write %s\n", dst_prof);
        return -1;
    }

    char sh_buf[4096];
    int sn = snprintf(sh_buf, sizeof(sh_buf),
        "#!/usr/bin/env bash\n"
        "# Detached standalone self-rebuild script for %s (B1 == B2 fixed-point verified)\n"
        "set -euo pipefail\n"
        "SRC_DIR=\"$(cd \"$(dirname \"$0\")\" && pwd)\"\n"
        "BOOT=\"${1:-$SRC_DIR/../%s}\"\n"
        "OUT=\"${2:-$SRC_DIR/../%s}\"\n"
        "WORK=\"$(mktemp -d /tmp/%s_rebuild_XXXXXX)\"\n"
        "chmod 700 \"$WORK\"\n"
        "trap 'rm -rf \"$WORK\"' EXIT\n"
        "(cd \"$SRC_DIR\" && cc -std=c11 -O2 -Wall -Wextra -Iruntime -include runtime/variant_profile.h \\\n"
        "   -c runtime/selfhost_driver.c -o \"$WORK/driver.o\")\n"
        "\"$BOOT\" compile-self \"$SRC_DIR/compiler-self\" \"$WORK/b1\" --driver-obj \"$WORK/driver.o\" --out-exe \"$WORK/B1\"\n"
        "\"$WORK/B1\" compile-self \"$SRC_DIR/compiler-self\" \"$WORK/b2\" --driver-obj \"$WORK/driver.o\" --out-exe \"$WORK/B2\"\n"
        "cmp -s \"$WORK/b1/compiler.o\" \"$WORK/b2/compiler.o\"\n"
        "cmp -s \"$WORK/B1\" \"$WORK/B2\"\n"
        "\"$WORK/B2\" compile-modules \"$WORK/ext\" \"$WORK/ext.o\" \\\n"
        "  \"$SRC_DIR/compiler-self/fir_surface_5tier.jud\" \\\n"
        "  \"$SRC_DIR/compiler-self/fir_forge_self.jud\" \\\n"
        "  \"$SRC_DIR/compiler-self/fir_shield_self.jud\" \\\n"
        "  \"$SRC_DIR/compiler-self/fir_stdlib_self.jud\" \\\n"
        "  \"$SRC_DIR/compiler-self/fir_pe_self.jud\" \\\n"
        "  \"$SRC_DIR/compiler-self/fir_cli_tools_self.jud\" \\\n"
        "  \"$SRC_DIR/compiler-self/fir_pkg_self.jud\" \\\n"
        "  \"$SRC_DIR/compiler-self/fir_sync_self.jud\" \\\n"
        "  \"$SRC_DIR/compiler-self/fir_json_http_self.jud\" \\\n"
        "  \"$SRC_DIR/compiler-self/fir_arm64_self.jud\"\n"
        "cc -Wl,--build-id=none -o \"$OUT\" \"$WORK/driver.o\" \"$WORK/b2/compiler.o\" \"$WORK/ext.o\"\n"
        "echo \"rebuilt %s standalone OK: $OUT (B1==B2 verified)\"\n",
        bp->name, bp->name, bp->name, bp->name, bp->name);
    if (sn < 0 || (size_t)sn >= sizeof(sh_buf)) return -1;
    if (write_entire_file(dst_sh, (const uint8_t *)sh_buf, (size_t)sn) != 0) return -1;
    (void)chmod(dst_sh, 0755);
    return 0;
}

FIR_VAR_MAYBE_UNUSED
static int fir_var_write_hello_example(const char *out_dir, const FirVariantBlueprint *bp) {
    char p[4200];
    snprintf(p, sizeof(p), "%s/hello%s", out_dir, bp->ext);
    char src[2048];
    int n = snprintf(src, sizeof(src),
        "// Starter program for %s (%s)\n"
        "word %s;\n\n"
        "%s check_val(x: %s) -> %s {\n"
        "    %s acc = x + 35;\n"
        "    %s acc == 77 {\n"
        "        %s 77;\n"
        "    } %s {\n"
        "        %s 13;\n"
        "    }\n"
        "}\n\n"
        "%s main() -> %s {\n"
        "    %s seed = 42;\n"
        "    %s check_val(seed);\n"
        "}\n",
        bp->name, bp->ext,
        bp->kw[11],                        /* u64 */
        bp->kw[0], bp->kw[11], bp->kw[11], /* fn, u64, u64 */
        bp->kw[1],                         /* let */
        bp->kw[2],                         /* if */
        bp->kw[5],                         /* return */
        bp->kw[3],                         /* else */
        bp->kw[5],                         /* return */
        bp->kw[0], bp->kw[11],             /* fn, u64 */
        bp->kw[1],                         /* let */
        bp->kw[5]                          /* return */
    );
    if (n < 0 || (size_t)n >= sizeof(src)) return -1;
    return write_entire_file(p, (const uint8_t *)src, (size_t)n);
}

/* =========================================================================
 * 6. CLI Commands: `variant-init` & `migrate`
 * ========================================================================= */

FIR_VAR_MAYBE_UNUSED
static int cmd_variant_init(int argc, char **argv) {
    if (argc < 1) {
        fprintf(stderr,
            "Usage: %s variant-init <out.jvar> [--name <id>] [--ext <.ext>] [--wasm-ext <.ext>] [--seal-ext <.ext>] "
            "[--dialect auto|none] [--compat-jds] [--topology 0..3|auto] [--hash 0..2|auto] "
            "[--bc-framing 0..3|auto] [--hdr-perm 0..5|auto] [--wrap-steps 4..8] [--mix-rounds 2..8] "
            "[--seed <64hex>] [--force]\n",
            FIR_VAR_NAME);
        return 2;
    }

    const char *out_path = argv[0];
    const char *name = "judeccaFIR";
    const char *ext = ".jds";
    const char *wasm_ext = NULL;
    const char *seal_ext = NULL;
    int dialect_custom = 0;
    int compat_jds = 0;
    int topology_opt = -1;
    int hash_opt = -1;
    int framing_opt = -1;
    int hdr_perm_opt = -1;
    int wrap_steps = 6;
    int mix_rounds = 4;
    int force = 0;
    char seed_hex[128];
    int has_seed = 0;
    memset(seed_hex, 0, sizeof(seed_hex));

    for (int i = 1; i < argc; ) {
        if (strcmp(argv[i], "--compat-jds") == 0) {
            compat_jds = 1; i++; continue;
        }
        if (strcmp(argv[i], "--force") == 0) {
            force = 1; i++; continue;
        }
        if (i + 1 >= argc) {
            fir_2fa_memzero(seed_hex, sizeof(seed_hex));
            fprintf(stderr, "variant-init: missing value for %s\n", argv[i]);
            return 2;
        }
        const char *opt = argv[i];
        char *val = argv[i + 1];
        i += 2;
        if (strcmp(opt, "--name") == 0) {
            name = val;
        } else if (strcmp(opt, "--ext") == 0) {
            ext = val;
        } else if (strcmp(opt, "--wasm-ext") == 0) {
            wasm_ext = val;
        } else if (strcmp(opt, "--seal-ext") == 0) {
            seal_ext = val;
        } else if (strcmp(opt, "--dialect") == 0) {
            if (strcmp(val, "auto") == 0) dialect_custom = 1;
            else if (strcmp(val, "none") == 0) dialect_custom = 0;
            else {
                fir_2fa_memzero(seed_hex, sizeof(seed_hex));
                fprintf(stderr, "variant-init: --dialect must be 'auto' or 'none'\n");
                return 2;
            }
        } else if (strcmp(opt, "--topology") == 0) {
            if (strcmp(val, "auto") == 0) topology_opt = -1;
            else if (fir_var_parse_int_range(val, 0, 3, &topology_opt) != 0) {
                fir_2fa_memzero(seed_hex, sizeof(seed_hex));
                fprintf(stderr, "variant-init: --topology must be 0..3 or 'auto'\n");
                return 2;
            }
        } else if (strcmp(opt, "--hash") == 0) {
            if (strcmp(val, "auto") == 0) hash_opt = -1;
            else if (fir_var_parse_int_range(val, 0, 2, &hash_opt) != 0) {
                fir_2fa_memzero(seed_hex, sizeof(seed_hex));
                fprintf(stderr, "variant-init: --hash must be 0..2 or 'auto'\n");
                return 2;
            }
        } else if (strcmp(opt, "--bc-framing") == 0) {
            if (strcmp(val, "auto") == 0) framing_opt = -1;
            else if (fir_var_parse_int_range(val, 0, 3, &framing_opt) != 0) {
                fir_2fa_memzero(seed_hex, sizeof(seed_hex));
                fprintf(stderr, "variant-init: --bc-framing must be 0..3 or 'auto'\n");
                return 2;
            }
        } else if (strcmp(opt, "--hdr-perm") == 0) {
            if (strcmp(val, "auto") == 0) hdr_perm_opt = -1;
            else if (fir_var_parse_int_range(val, 0, 5, &hdr_perm_opt) != 0) {
                fir_2fa_memzero(seed_hex, sizeof(seed_hex));
                fprintf(stderr, "variant-init: --hdr-perm must be 0..5 or 'auto'\n");
                return 2;
            }
        } else if (strcmp(opt, "--wrap-steps") == 0) {
            if (fir_var_parse_int_range(val, 4, 8, &wrap_steps) != 0) {
                fir_2fa_memzero(seed_hex, sizeof(seed_hex));
                fprintf(stderr, "variant-init: --wrap-steps must be 4..8\n");
                return 2;
            }
        } else if (strcmp(opt, "--mix-rounds") == 0) {
            if (fir_var_parse_int_range(val, 2, 8, &mix_rounds) != 0) {
                fir_2fa_memzero(seed_hex, sizeof(seed_hex));
                fprintf(stderr, "variant-init: --mix-rounds must be 2..8\n");
                return 2;
            }
        } else if (strcmp(opt, "--seed") == 0) {
            size_t sl = strlen(val);
            if (sl < sizeof(seed_hex)) {
                memcpy(seed_hex, val, sl + 1u);
                has_seed = 1;
            } else {
                fir_2fa_memzero(val, sl);
                fir_2fa_memzero(seed_hex, sizeof(seed_hex));
                fprintf(stderr, "variant-init: --seed must be 64 hex characters\n");
                return 2;
            }
            fir_2fa_memzero(val, sl);
        } else {
            fir_2fa_memzero(seed_hex, sizeof(seed_hex));
            fprintf(stderr, "variant-init: unknown option '%s'\n", opt);
            return 2;
        }
    }

    if (!fir_var_valid_name(name)) {
        fir_2fa_memzero(seed_hex, sizeof(seed_hex));
        fprintf(stderr, "variant-init: invalid --name '%s' (must match [a-zA-Z][a-zA-Z0-9_-]{0,31})\n", name);
        return 2;
    }
    if (!fir_var_valid_ext(ext)) {
        fir_2fa_memzero(seed_hex, sizeof(seed_hex));
        fprintf(stderr, "variant-init: invalid --ext '%s' (must start with '.' + 1..12 alnum chars)\n", ext);
        return 2;
    }
    if (wasm_ext && !fir_var_valid_ext(wasm_ext)) {
        fir_2fa_memzero(seed_hex, sizeof(seed_hex));
        fprintf(stderr, "variant-init: invalid --wasm-ext '%s'\n", wasm_ext);
        return 2;
    }
    if (seal_ext && !fir_var_valid_ext(seal_ext)) {
        fir_2fa_memzero(seed_hex, sizeof(seed_hex));
        fprintf(stderr, "variant-init: invalid --seal-ext '%s'\n", seal_ext);
        return 2;
    }

    uint8_t seed32[32];
    memset(seed32, 0, sizeof(seed32));
    if (has_seed) {
        if (!fir_2fa_is_valid_hex64(seed_hex) || parse_seed32_hex(seed_hex, seed32) != 0) {
            fir_2fa_memzero(seed_hex, sizeof(seed_hex));
            fir_2fa_memzero(seed32, sizeof(seed32));
            fprintf(stderr, "variant-init: --seed must be 64 hex characters\n");
            return 2;
        }
        fir_2fa_memzero(seed_hex, sizeof(seed_hex));
    } else {
        if (fir_2fa_urandom(seed32, sizeof(seed32)) != 0) {
            fprintf(stderr, "variant-init: failed to read random bytes from /dev/urandom\n");
            return 1;
        }
    }

    FirVariantBlueprint bp;
    fir_var_blueprint_generate(&bp, seed32, name, ext, wasm_ext, seal_ext,
                               dialect_custom, compat_jds ? 0 : 1,
                               topology_opt, hash_opt, framing_opt, hdr_perm_opt,
                               wrap_steps, mix_rounds);
    fir_2fa_memzero(seed32, sizeof(seed32));

    char err[256];
    err[0] = '\0';
    if (fir_var_validate_blueprint(&bp, err, sizeof(err)) != 0) {
        fir_2fa_memzero(&bp, sizeof(bp));
        fprintf(stderr, "variant-init: generated invalid blueprint: %s\n", err);
        return 1;
    }

    if (fir_var_save_jvar(out_path, &bp, force) != 0) {
        fir_2fa_memzero(&bp, sizeof(bp));
        fprintf(stderr, "variant-init: failed to write '%s' (exists? use --force): %s\n",
                out_path, strerror(errno));
        return 1;
    }

    char fp_hex[9];
    fir_var_compute_fp(&bp, fp_hex);
    printf("variant-init OK: %s (mode 0600, fp=%s, name=%s, ext=%s/%s/%s, T%d/H%d/BC%d/HP%d, wrap=%d, mix=%d, dialect=%s%s)\n",
           out_path, fp_hex, bp.name, bp.ext, bp.wasm_ext, bp.seal_ext,
           bp.vm_topology, bp.hash_family, bp.bc_framing, bp.hdr_perm,
           bp.wrap_n, bp.mix_n,
           bp.dialect_custom ? "custom" : "none",
           (bp.dialect_custom && !bp.strict_dialect) ? "+compat-jds" : "");
    fir_2fa_memzero(&bp, sizeof(bp));
    return 0;
}

FIR_VAR_MAYBE_UNUSED
static int cmd_variant_migrate(int argc, char **argv) {
    const char *in_path = NULL;
    const char *out_path = NULL;
    const char *jvar_path = NULL;
    int reverse = 0;

    for (int i = 0; i < argc; ) {
        if (strcmp(argv[i], "--reverse") == 0) {
            reverse = 1; i++;
        } else if (strcmp(argv[i], "-o") == 0 || strcmp(argv[i], "--output") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "migrate: missing path after %s\n", argv[i]); return 2; }
            out_path = argv[i + 1]; i += 2;
        } else if (strcmp(argv[i], "--variant") == 0) {
            if (i + 1 >= argc) { fprintf(stderr, "migrate: missing path after --variant\n"); return 2; }
            jvar_path = argv[i + 1]; i += 2;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "migrate: unknown option '%s'\n", argv[i]);
            return 2;
        } else if (!in_path) {
            in_path = argv[i]; i++;
        } else {
            fprintf(stderr, "migrate: unexpected argument '%s'\n", argv[i]);
            return 2;
        }
    }

    if (!in_path || !out_path) {
        fprintf(stderr, "Usage: %s migrate <in> -o <out> [--reverse] [--variant <file.jvar>]\n", FIR_VAR_NAME);
        return 2;
    }

    FirVariantBlueprint bp;
    memset(&bp, 0, sizeof(bp));
    const char *kw_ptrs[FIR_VAR_KW_COUNT];
    const char *vname = FIR_VAR_NAME;
    int have_dialect = 0;

    if (jvar_path) {
        char err[256];
        err[0] = '\0';
        if (fir_var_load_jvar(jvar_path, &bp, err, sizeof(err)) != 0) {
            fprintf(stderr, "migrate: failed to load variant '%s': %s\n", jvar_path, err);
            return 1;
        }
        for (int k = 0; k < FIR_VAR_KW_COUNT; k++) kw_ptrs[k] = bp.kw[k];
        vname = bp.name;
        have_dialect = bp.dialect_custom;
    } else {
#if FIR_VARIANT_ACTIVE && FIR_VAR_DIALECT_ACTIVE
        for (int k = 0; k < FIR_VAR_KW_COUNT; k++) kw_ptrs[k] = FIR_VAR_KW_ACTIVE[k];
        have_dialect = 1;
#else
        fprintf(stderr, "migrate: official compiler has no baked dialect; specify --variant <file.jvar>\n");
        return 2;
#endif
    }

    size_t src_len = 0u;
    uint8_t *src = read_entire_file(in_path, &src_len);
    if (!src) {
        fir_2fa_memzero(&bp, sizeof(bp));
        return 1;
    }

    uint8_t *out = NULL;
    size_t out_len = 0u;
    int rc = 0;
    if (have_dialect) {
        rc = fir_var_rewrite_tokens(in_path, src, src_len, kw_ptrs, vname,
                                    reverse ? 0 : 1, 0 /* non-strict in migrate */,
                                    &out, &out_len);
    } else {
        out = (uint8_t *)malloc(src_len + 1u);
        if (!out) rc = -1;
        else {
            if (src_len > 0u) memcpy(out, src, src_len);
            out[src_len] = '\0';
            out_len = src_len;
        }
    }
    free(src);
    fir_2fa_memzero(&bp, sizeof(bp));
    if (rc != 0 || !out) {
        free(out);
        fprintf(stderr, "migrate: rewrite failed for '%s'\n", in_path);
        return 1;
    }
    if (write_entire_file(out_path, out, out_len) != 0) {
        free(out);
        return 1;
    }
    free(out);
    printf("migrate OK: %s -> %s (%s, %zuB)\n",
           in_path, out_path, reverse ? "dialect->jds" : "jds->dialect", out_len);
    return 0;
}

#endif /* FIR_VARIANT_C_INCLUDED */
