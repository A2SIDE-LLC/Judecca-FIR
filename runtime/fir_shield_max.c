/*
 * fir_shield_max.c — JUDECCA v1.3.0 Lane 3:
 *   1. Runtime Anti-Tamper / INT3 (0xCC) & Debugger Silent-Decoy Guard
 *   2. Polymorphic VM Seed-Derived 46-Opcode Permutation Table (SplitMix64 + Fisher-Yates)
 *   3. C Header Auto-FFI Binding Generator (`judeccaFIR bindgen`)
 *
 * Self-contained C99, zero external dependencies, header-guarded for direct #include.
 */
#ifndef FIR_SHIELD_MAX_C_INCLUDED
#define FIR_SHIELD_MAX_C_INCLUDED

#include <ctype.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef FIR_2FA_C_INCLUDED
#include "fir_2fa.c"
#endif

#if defined(__GNUC__) || defined(__clang__)
#define FIR_SM_MAYBE_UNUSED __attribute__((unused))
#else
#define FIR_SM_MAYBE_UNUSED
#endif

#define FIR_SHIELD_MAX_FILE_BYTES (8u * 1024u * 1024u)
#define FIR_POLY_VM_OP_COUNT      46
#define FIR_POLY_VM_V2_SLOTS      64
#define FIR_BINDGEN_MAX_FUNCS     512
#define FIR_BINDGEN_NAME_LEN      96
#define FIR_BINDGEN_TYPE_LEN      128

/* =========================================================================
 * 1. Runtime Anti-Tamper / Breakpoint (0xCC) & Debugger Silent-Decoy Guard
 * ========================================================================= */

static int fir_sm_is_ident_char(unsigned char c) {
    return isalnum(c) || c == '_';
}

/*
 * Locate `int main(...) {` outside comments and string/char literals.
 * Sets *out_main_start to the index of `int` (line/decl start) and
 * *out_brace_pos to the index of the opening `{` of `main`.
 * Returns 1 if found, 0 otherwise.
 */
static int fir_sm_find_main_def(const char *src, size_t len,
                                size_t *out_main_start, size_t *out_brace_pos) {
    size_t i = 0;
    while (i < len) {
        /* Skip line comments */
        if (src[i] == '/' && i + 1 < len && src[i + 1] == '/') {
            i += 2;
            while (i < len && src[i] != '\n') i++;
            continue;
        }
        /* Skip block comments */
        if (src[i] == '/' && i + 1 < len && src[i + 1] == '*') {
            i += 2;
            while (i + 1 < len && !(src[i] == '*' && src[i + 1] == '/')) i++;
            if (i + 1 < len) i += 2;
            continue;
        }
        /* Skip string literals */
        if (src[i] == '"') {
            i++;
            while (i < len && src[i] != '"') {
                if (src[i] == '\\' && i + 1 < len) i++;
                i++;
            }
            if (i < len) i++;
            continue;
        }
        /* Skip char literals */
        if (src[i] == '\'') {
            i++;
            while (i < len && src[i] != '\'') {
                if (src[i] == '\\' && i + 1 < len) i++;
                i++;
            }
            if (i < len) i++;
            continue;
        }

        /* Match keyword `int` followed by whitespace + `main` + `(` ... `)` + `{` */
        if (i + 3 <= len && memcmp(src + i, "int", 3) == 0 &&
            (i == 0 || !fir_sm_is_ident_char((unsigned char)src[i - 1])) &&
            (i + 3 < len && !fir_sm_is_ident_char((unsigned char)src[i + 3]))) {
            size_t j = i + 3;
            while (j < len && isspace((unsigned char)src[j])) j++;
            if (j + 4 <= len && memcmp(src + j, "main", 4) == 0 &&
                (j + 4 == len || !fir_sm_is_ident_char((unsigned char)src[j + 4]))) {
                size_t k = j + 4;
                while (k < len && isspace((unsigned char)src[k])) k++;
                if (k < len && src[k] == '(') {
                    int depth = 1;
                    k++;
                    while (k < len && depth > 0) {
                        if (src[k] == '(') depth++;
                        else if (src[k] == ')') depth--;
                        k++;
                    }
                    if (depth == 0) {
                        while (k < len && isspace((unsigned char)src[k])) k++;
                        if (k < len && src[k] == '{') {
                            *out_main_start = i;
                            *out_brace_pos = k;
                            return 1;
                        }
                    }
                }
            }
        }
        i++;
    }
    return 0;
}

static uint64_t fir_poly_splitmix64(uint64_t *state) {
    uint64_t z = (*state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

static void fir_shield_derive_seal_keys(uint64_t seed,
                                        uint64_t *out_seed_a,
                                        uint64_t *out_seed_b,
                                        uint64_t *out_seed_c,
                                        uint64_t *out_k_ok) {
    uint64_t st = seed ^ 0x91E10DA5C79E7B1DULL;
    uint64_t sa = fir_poly_splitmix64(&st) | 1ULL;
    uint64_t sb = fir_poly_splitmix64(&st) | 1ULL;
    uint64_t sc = fir_poly_splitmix64(&st) | 1ULL;
    if (sb == sc) sc ^= 0xA5A5A5A5A5A5A5A6ULL;
    uint64_t k_ok = sa ^ sb ^ sc;
    if (k_ok == 0ULL) {
        sc ^= 0x5A5A5A5A5A5A5A5AULL;
        k_ok = sa ^ sb ^ sc;
    }
    if (out_seed_a) *out_seed_a = sa;
    if (out_seed_b) *out_seed_b = sb;
    if (out_seed_c) *out_seed_c = sc;
    if (out_k_ok)   *out_k_ok   = k_ok;
}

uint64_t fir_shield_expected_seal(uint64_t seed) {
    uint64_t k_ok = 0ULL;
    fir_shield_derive_seal_keys(seed, NULL, NULL, NULL, &k_ok);
    return k_ok;
}

uint64_t fir_shield_init_seal(uint64_t seed) {
    uint64_t sa = 0ULL;
    fir_shield_derive_seal_keys(seed, &sa, NULL, NULL, NULL);
    return sa;
}

/*
 * Injects a lightweight, self-contained C99 runtime integrity guard (V3)
 * with non-zero expected seal `g_fir_ok_seal` and ptrace + TracerPid + 0xCC
 * checks into generated C executables.
 *
 * Returns 0 on success, -1 on error.
 */
int fir_shield_emit_guard_c(const char *c_path, uint64_t seed) {
    if (!c_path || !c_path[0]) return -1;

    FILE *fp = fopen(c_path, "rb");
    if (!fp) return -1;
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return -1;
    }
    long fsz = ftell(fp);
    if (fsz < 0 || (unsigned long)fsz > FIR_SHIELD_MAX_FILE_BYTES) {
        fclose(fp);
        return -1;
    }
    rewind(fp);

    size_t len = (size_t)fsz;
    char *src = (char *)malloc(len + 1u);
    if (!src) {
        fclose(fp);
        return -1;
    }
    size_t nread = fread(src, 1u, len, fp);
    fclose(fp);
    src[nread] = '\0';
    len = nread;

    /* Idempotent: check V3 header sentinel at offset 0 (never strstr over user string literals) */
    const char *sentinel = "/* @JUDECCA_SHIELD_GUARD_V3@ */";
    size_t sentinel_len = strlen(sentinel);
    if (len >= sentinel_len && strncmp(src, sentinel, sentinel_len) == 0) {
        free(src);
        return 0;
    }

    size_t main_start = 0;
    size_t brace_pos = 0;
    if (!fir_sm_find_main_def(src, len, &main_start, &brace_pos)) {
        free(src);
        return -1;
    }

    uint64_t decoy_val = (seed ^ 0x4040ULL) & 0x7FFFULL;
    uint64_t seed_a = 0ULL, seed_b = 0ULL, seed_c = 0ULL, k_ok = 0ULL;
    fir_shield_derive_seal_keys(seed, &seed_a, &seed_b, &seed_c, &k_ok);
    (void)k_ok;

    const char *top_preamble =
        "/* @JUDECCA_SHIELD_GUARD_V3@ */\n"
        "#if defined(__linux__)\n"
        "#ifndef _GNU_SOURCE\n"
        "#define _GNU_SOURCE\n"
        "#endif\n"
        "#ifndef _DEFAULT_SOURCE\n"
        "#define _DEFAULT_SOURCE\n"
        "#endif\n"
        "#endif\n";
    size_t pre_len = strlen(top_preamble);

    char guard_block[8192];
    int gn = snprintf(
        guard_block, sizeof(guard_block),
        "\n/* === JUDECCA FIR Runtime Anti-Tamper Expected-Seal Guard V3 === */\n"
        "#include <stddef.h>\n"
        "#include <stdint.h>\n"
        "#include <stdio.h>\n"
        "#include <stdlib.h>\n"
        "#if defined(__linux__)\n"
        "#include <errno.h>\n"
        "#include <fcntl.h>\n"
        "#include <signal.h>\n"
        "#include <unistd.h>\n"
        "#include <sys/prctl.h>\n"
        "#include <sys/ptrace.h>\n"
        "#include <sys/resource.h>\n"
        "#include <sys/syscall.h>\n"
        "#include <sys/wait.h>\n"
        "#ifndef PR_SET_DUMPABLE\n"
        "#define PR_SET_DUMPABLE 4\n"
        "#endif\n"
        "#ifndef PR_SET_PTRACER\n"
        "#define PR_SET_PTRACER 0x59616d61\n"
        "#endif\n"
        "#ifndef PR_SET_PTRACER_ANY\n"
        "#define PR_SET_PTRACER_ANY ((unsigned long)-1)\n"
        "#endif\n"
        "#ifndef PTRACE_ATTACH\n"
        "#define PTRACE_ATTACH 16\n"
        "#endif\n"
        "#ifndef PTRACE_DETACH\n"
        "#define PTRACE_DETACH 17\n"
        "#endif\n"
        "#ifndef AT_FDCWD\n"
        "#define AT_FDCWD -100\n"
        "#endif\n"
        "#ifndef O_CLOEXEC\n"
        "#define O_CLOEXEC 02000000\n"
        "#endif\n"
        "#endif\n"
        "#ifndef FIR_HAS_OK_SEAL\n"
        "static volatile uint64_t g_fir_ok_seal = 0x%016llxULL;\n"
        "#if defined(__GNUC__) || defined(__clang__)\n"
        "__attribute__((noinline, unused))\n"
        "#endif\n"
        "static int fir_runtime_decoy_result(void) {\n"
        "    volatile uint64_t _d = 0x%016llxULL;\n"
        "    return (int)(((_d & 0x7Fu) | 1u));\n"
        "}\n"
        "#endif\n"
        "#if defined(__GNUC__) || defined(__clang__)\n"
        "__attribute__((noinline))\n"
        "#endif\n"
        "static int fir_runtime_tracer_pid_zero(void) {\n"
        "#if defined(__linux__)\n"
        "    long _sfd = syscall(SYS_openat, AT_FDCWD, \"/proc/self/status\", O_RDONLY | O_CLOEXEC, 0);\n"
        "    if (_sfd < 0) return 0;\n"
        "    char _sbuf[4096];\n"
        "    size_t _sgot = 0;\n"
        "    while (_sgot + 1u < sizeof(_sbuf)) {\n"
        "        long _sr = syscall(SYS_read, (int)_sfd, _sbuf + _sgot, sizeof(_sbuf) - 1u - _sgot);\n"
        "        if (_sr < 0) {\n"
        "            (void)syscall(SYS_close, (int)_sfd);\n"
        "            return 0;\n"
        "        }\n"
        "        if (_sr == 0) break;\n"
        "        _sgot += (size_t)_sr;\n"
        "    }\n"
        "    (void)syscall(SYS_close, (int)_sfd);\n"
        "    _sbuf[_sgot] = '\\0';\n"
        "    for (size_t _i = 0; _i < _sgot; ) {\n"
        "        size_t _ls = _i;\n"
        "        while (_i < _sgot && _sbuf[_i] != '\\n') _i++;\n"
        "        if (_i - _ls >= 10u &&\n"
        "            _sbuf[_ls] == 'T' && _sbuf[_ls + 1] == 'r' && _sbuf[_ls + 2] == 'a' &&\n"
        "            _sbuf[_ls + 3] == 'c' && _sbuf[_ls + 4] == 'e' && _sbuf[_ls + 5] == 'r' &&\n"
        "            _sbuf[_ls + 6] == 'P' && _sbuf[_ls + 7] == 'i' && _sbuf[_ls + 8] == 'd' &&\n"
        "            _sbuf[_ls + 9] == ':') {\n"
        "            const char *_p = _sbuf + _ls + 10;\n"
        "            while (_p < _sbuf + _i && (*_p == ' ' || *_p == '\\t')) _p++;\n"
        "            if (_p >= _sbuf + _i || *_p != '0' || (_p + 1 < _sbuf + _i && _p[1] >= '0' && _p[1] <= '9')) {\n"
        "                return 0;\n"
        "            }\n"
        "            return 1;\n"
        "        }\n"
        "        if (_i < _sgot && _sbuf[_i] == '\\n') _i++;\n"
        "    }\n"
        "    return 0;\n"
        "#else\n"
        "    return 1;\n"
        "#endif\n"
        "}\n"
        "#if defined(__linux__)\n"
        "#if defined(__GNUC__) || defined(__clang__)\n"
        "__attribute__((noinline))\n"
        "#endif\n"
        "static int fir_runtime_ptrace_self_ok(void) {\n"
        "    if (!fir_runtime_tracer_pid_zero()) return 0;\n"
        "    int _pfd[2];\n"
        "    if (pipe(_pfd) != 0) return 0;\n"
        "    pid_t _parent = getpid();\n"
        "    (void)prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);\n"
        "    pid_t _cpid = fork();\n"
        "    if (_cpid < 0) {\n"
        "        (void)prctl(PR_SET_PTRACER, 0, 0, 0, 0);\n"
        "        close(_pfd[0]);\n"
        "        close(_pfd[1]);\n"
        "        return 0;\n"
        "    }\n"
        "    if (_cpid == 0) {\n"
        "        close(_pfd[0]);\n"
        "        char _okb = '0';\n"
        "        long _pr = syscall(SYS_ptrace, (long)PTRACE_ATTACH, (long)_parent, 0L, 0L);\n"
        "        if (_pr == 0) {\n"
        "            int _cst = 0;\n"
        "            while (waitpid(_parent, &_cst, 0) < 0 && errno == EINTR) {}\n"
        "            int _dsig = (WIFSTOPPED(_cst) && WSTOPSIG(_cst) != SIGSTOP) ? WSTOPSIG(_cst) : 0;\n"
        "            (void)syscall(SYS_ptrace, (long)PTRACE_DETACH, (long)_parent, 0L, (long)_dsig);\n"
        "            _okb = '1';\n"
        "        }\n"
        "        ssize_t _wr = write(_pfd[1], &_okb, 1u);\n"
        "        (void)_wr;\n"
        "        close(_pfd[1]);\n"
        "        _exit(0);\n"
        "    }\n"
        "    close(_pfd[1]);\n"
        "    char _res = '0';\n"
        "    ssize_t _rr = 0;\n"
        "    while ((_rr = read(_pfd[0], &_res, 1u)) < 0 && errno == EINTR) {}\n"
        "    close(_pfd[0]);\n"
        "    int _pst = 0;\n"
        "    while (waitpid(_cpid, &_pst, 0) < 0 && errno == EINTR) {}\n"
        "    (void)prctl(PR_SET_PTRACER, 0, 0, 0, 0);\n"
        "    return (_rr == 1 && _res == '1') ? 1 : 0;\n"
        "}\n"
        "#if defined(__GNUC__) || defined(__clang__)\n"
        "__attribute__((constructor))\n"
        "#endif\n"
        "static void fir_runtime_shield_ctor(void) {\n"
        "    if (fir_runtime_ptrace_self_ok()) {\n"
        "        g_fir_ok_seal ^= 0x%016llxULL;\n"
        "    }\n"
        "    (void)prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);\n"
        "    (void)setrlimit(RLIMIT_CORE, &(struct rlimit){0, 0});\n"
        "}\n"
        "#else\n"
        "#if defined(__GNUC__) || defined(__clang__)\n"
        "__attribute__((constructor))\n"
        "#endif\n"
        "static void fir_runtime_shield_ctor(void) {\n"
        "    g_fir_ok_seal ^= 0x%016llxULL;\n"
        "}\n"
        "#endif\n"
        "#if defined(__GNUC__) || defined(__clang__)\n"
        "__attribute__((noinline))\n"
        "#endif\n"
        "static int fir_runtime_integrity_ok(uintptr_t entry_addr) {\n"
        "    const char *_ldp = getenv(\"LD_PRELOAD\");\n"
        "    if (_ldp && _ldp[0] != '\\0') return 0;\n"
        "    const char *_lda = getenv(\"LD_AUDIT\");\n"
        "    if (_lda && _lda[0] != '\\0') return 0;\n"
        "    if (!fir_runtime_tracer_pid_zero()) return 0;\n"
        "#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__)\n"
        "    if (entry_addr != (uintptr_t)0) {\n"
        "        const volatile unsigned char *_code = (const volatile unsigned char *)entry_addr;\n"
        "        unsigned char _bp = (unsigned char)(0x66u << 1);\n"
        "        if (_code[0] == _bp) return 0;\n"
        "        if (_code[0] == 0xF3u && _code[1] == 0x0Fu && _code[2] == 0x1Eu && _code[3] == 0xFAu) {\n"
        "            if (_code[4] == _bp) return 0;\n"
        "        }\n"
        "    }\n"
        "#else\n"
        "    (void)entry_addr;\n"
        "#endif\n"
        "    return 1;\n"
        "}\n\n",
        (unsigned long long)seed_a,
        (unsigned long long)decoy_val,
        (unsigned long long)seed_c,
        (unsigned long long)seed_c);

    if (gn < 0 || (size_t)gn >= sizeof(guard_block)) {
        free(src);
        return -1;
    }

    char entry_check[512];
    int ecn = snprintf(
        entry_check, sizeof(entry_check),
        "\n#ifdef FIR_HAS_OK_SEAL\n"
        "    {\n"
        "        static int _fir_main_sealed = 0;\n"
        "        if (!_fir_main_sealed) {\n"
        "            _fir_main_sealed = 1;\n"
        "            if (fir_runtime_integrity_ok((uintptr_t)&main)) { g_fir_ok_seal ^= 0x%016llxULL; }\n"
        "        }\n"
        "    }\n"
        "#else\n"
        "    if (!fir_runtime_integrity_ok((uintptr_t)&main) || g_fir_ok_seal != 0x%016llxULL) { return fir_runtime_decoy_result(); }\n"
        "    g_fir_ok_seal ^= 0x%016llxULL;\n"
        "#endif\n",
        (unsigned long long)seed_b,
        (unsigned long long)(seed_a ^ seed_c),
        (unsigned long long)seed_b);
    if (ecn < 0 || (size_t)ecn >= sizeof(entry_check)) {
        free(src);
        return -1;
    }

    FILE *out = fopen(c_path, "wb");
    if (!out) {
        free(src);
        return -1;
    }

    int ok = 1;
    if (fwrite(top_preamble, 1u, pre_len, out) != pre_len) ok = 0;
    if (ok && main_start > 0 && fwrite(src, 1u, main_start, out) != main_start) ok = 0;
    if (ok && fwrite(guard_block, 1u, (size_t)gn, out) != (size_t)gn) ok = 0;
    size_t sig_len = (brace_pos + 1u) - main_start;
    if (ok && fwrite(src + main_start, 1u, sig_len, out) != sig_len) ok = 0;
    size_t chk_len = strlen(entry_check);
    if (ok && fwrite(entry_check, 1u, chk_len, out) != chk_len) ok = 0;
    size_t tail_len = len - (brace_pos + 1u);
    if (ok && tail_len > 0 && fwrite(src + brace_pos + 1u, 1u, tail_len, out) != tail_len) ok = 0;

    if (fclose(out) != 0) ok = 0;
    free(src);
    return ok ? 0 : -1;
}

/* =========================================================================
 * 2. Polymorphic VM Seed-Derived Opcode Permutation Table (46 opcodes)
 * ========================================================================= */

void fir_poly_vm_build_map(uint64_t seed, uint8_t enc_op[46], uint8_t dec_op[46]) {
    if (!enc_op) return;
    int i;
    for (i = 0; i < FIR_POLY_VM_OP_COUNT; i++) {
        enc_op[i] = (uint8_t)i;
    }
    uint64_t st = seed ^ 0xF1A5C0DE1337BEEFULL;
    for (i = FIR_POLY_VM_OP_COUNT - 1; i > 0; i--) {
        uint64_t r = fir_poly_splitmix64(&st);
        int j = (int)(r % (uint64_t)(i + 1));
        uint8_t tmp = enc_op[i];
        enc_op[i] = enc_op[j];
        enc_op[j] = tmp;
    }
    if (dec_op) {
        for (i = 0; i < FIR_POLY_VM_OP_COUNT; i++) {
            dec_op[enc_op[i]] = (uint8_t)i;
        }
    }
}

int fir_poly_vm_print_fingerprint(uint64_t seed) {
    uint8_t enc_op[FIR_POLY_VM_OP_COUNT];
    uint8_t dec_op[FIR_POLY_VM_OP_COUNT];
    fir_poly_vm_build_map(seed, enc_op, dec_op);
    printf("poly-vm: 46-op Fisher-Yates permutation, first8=[%u,%u,%u,%u,%u,%u,%u,%u]\n",
           (unsigned)enc_op[0], (unsigned)enc_op[1], (unsigned)enc_op[2], (unsigned)enc_op[3],
           (unsigned)enc_op[4], (unsigned)enc_op[5], (unsigned)enc_op[6], (unsigned)enc_op[7]);
    return 0;
}

/* Logical 46-opcode ISA for the polymorphic stack VM (permuted via fir_poly_vm_build_map). */
typedef enum {
    FPVM_NOP        = 0,
    FPVM_PUSH_U64   = 1,  /* u64 LE */
    FPVM_PUSH_U8    = 2,  /* u8 */
    FPVM_PUSH_0     = 3,
    FPVM_PUSH_1     = 4,
    FPVM_LOAD_LOC   = 5,  /* u8 idx */
    FPVM_STORE_LOC  = 6,  /* u8 idx */
    FPVM_POP        = 7,
    FPVM_DUP        = 8,
    FPVM_SWAP       = 9,
    FPVM_OVER       = 10,
    FPVM_STMT_CAP   = 11,
    FPVM_ADD        = 12,
    FPVM_SUB        = 13,
    FPVM_MUL        = 14,
    FPVM_DIV        = 15,
    FPVM_MOD        = 16,
    FPVM_NEG        = 17,
    FPVM_AND        = 18,
    FPVM_OR         = 19,
    FPVM_XOR        = 20,
    FPVM_NOT        = 21,
    FPVM_SHL        = 22,
    FPVM_SHR        = 23,
    FPVM_LAND       = 24,
    FPVM_LOR        = 25,
    FPVM_LNOT       = 26,
    FPVM_EQ         = 27,
    FPVM_NE         = 28,
    FPVM_LT         = 29,
    FPVM_LE         = 30,
    FPVM_GT         = 31,
    FPVM_GE         = 32,
    FPVM_JMP        = 33, /* u32 LE target pc */
    FPVM_JZ         = 34, /* u32 LE target pc */
    FPVM_JNZ        = 35, /* u32 LE target pc */
    FPVM_LOOP_BEGIN = 36, /* u32 LE end pc */
    FPVM_LOOP_NEXT  = 37, /* u32 LE body pc */
    FPVM_LOOP_BREAK = 38, /* u32 LE end pc */
    FPVM_CALL_USER  = 39, /* u16 LE fn_idx, u8 argc, u8 has_ret */
    FPVM_PRINT      = 40,
    FPVM_RET        = 41,
    FPVM_RET_VOID   = 42,
    FPVM_ROT        = 43,
    FPVM_INC        = 44,
    FPVM_TRAP       = 45
} FirPolyVmOp;

typedef char fir_poly_vm_op_count_assert[(FPVM_TRAP + 1 == FIR_POLY_VM_OP_COUNT) ? 1 : -1];

/* Extended VM v2 logical opcodes (0..45 match FirPolyVmOp; 46..54 add STR, HOSTCALL & hot-op aliases). */
enum {
    FPVM_STR          = 46, /* u32 LE str_idx */
    FPVM_HOSTCALL     = 47, /* u16 LE hc_id, u8 nargs */
    FPVM_ADD_B        = 48, /* alias B: ((a | b) << 1) - (a ^ b) */
    FPVM_SUB_B        = 49, /* alias B: (a & (~b)) - ((~a) & b) */
    FPVM_XOR_B        = 50, /* alias B: (a + b) - ((a & b) << 1) */
    FPVM_MUL_B        = 51, /* alias B: ((a + c) * b) - (c * b) */
    FPVM_PUSH_U64_B   = 52, /* alias B: u64 LE rotl64(val, imm_rB) ^ imm_kB */
    FPVM_LOAD_LOC_B   = 53, /* alias B: u8 (idx ^ loc_mB) */
    FPVM_STORE_LOC_B  = 54, /* alias B: u8 (idx ^ loc_mB) */
    FPVM_V2_OP_COUNT  = 55
};

typedef char fir_poly_vm_v2_slots_assert[(FPVM_V2_OP_COUNT <= FIR_POLY_VM_V2_SLOTS) ? 1 : -1];

typedef struct {
    uint8_t master_seed[32];
    uint8_t src_hash[32];
    uint64_t rng;
} FirPolyVmV2Ctx;

typedef struct {
    uint32_t fn_id;
    uint8_t fn_key[32];
    uint64_t rng;
    uint64_t ks_seed;
    uint64_t ks_k1;
    uint64_t ks_k2;
    unsigned ks_rot;
    uint64_t pos_p1;
    uint64_t pos_p2;
    uint64_t pos_p3;
    uint64_t sk;
    uint64_t sa;
    uint64_t imm_mulA;
    uint64_t imm_addA;
    uint64_t imm_mulB;
    uint64_t imm_addB;
    uint64_t imm_kB;
    unsigned imm_rB;
    uint64_t mul_cB;
    uint64_t tp_bad;
    uint8_t proc_mask;
    uint8_t loc_mA;
    uint8_t loc_mB;
    uint8_t enc_op[FIR_POLY_VM_V2_SLOTS];
    uint8_t dec_op[FIR_POLY_VM_V2_SLOTS];
} FirPolyVmFnCtx;

FIR_SM_MAYBE_UNUSED
static uint64_t fir_poly_vm_rotl64(uint64_t x, unsigned r) {
    r &= 63u;
    return r ? ((x << r) | (x >> (64u - r))) : x;
}

FIR_SM_MAYBE_UNUSED
static uint64_t fir_poly_vm_inv64(uint64_t a) {
    /* Newton-Raphson multiplicative inverse modulo 2^64 (requires odd a). */
    uint64_t x = a;
    x *= 2ULL - a * x;
    x *= 2ULL - a * x;
    x *= 2ULL - a * x;
    x *= 2ULL - a * x;
    x *= 2ULL - a * x;
    return x;
}

FIR_SM_MAYBE_UNUSED
static inline uint8_t fir_poly_vm_v3_ks_byte(uint64_t ks_seed,
                                             uint64_t ks_k1,
                                             uint64_t ks_k2,
                                             size_t pos) {
    uint64_t p = (uint64_t)pos;
    return (uint8_t)((((p * ks_k1 + ks_seed) ^ ((p * ks_k2) >> 7)) >> 24) & 0xFFu);
}

FIR_SM_MAYBE_UNUSED
static inline uint64_t fir_poly_vm_v3_pos_mask(size_t imm_off,
                                               uint64_t p1,
                                               uint64_t p2,
                                               uint64_t p3) {
    uint64_t z = (uint64_t)imm_off * p1 + p2;
    return (z ^ (z >> 29)) * p3;
}

FIR_SM_MAYBE_UNUSED
static uint64_t fir_poly_vm_read_le64(const uint8_t *p) {
    return ((uint64_t)p[0])       | ((uint64_t)p[1] << 8)  |
           ((uint64_t)p[2] << 16) | ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}

FIR_SM_MAYBE_UNUSED
static uint64_t fir_poly_vm_seed_from_bytes(const uint8_t seed32[32]) {
    uint64_t w0 = fir_poly_vm_read_le64(seed32 + 0);
    uint64_t w1 = fir_poly_vm_read_le64(seed32 + 8);
    uint64_t w2 = fir_poly_vm_read_le64(seed32 + 16);
    uint64_t w3 = fir_poly_vm_read_le64(seed32 + 24);
    uint64_t st = w0 ^ 0x243F6A8885A308D3ULL;
    st = fir_poly_splitmix64(&st) ^ w1;
    st = fir_poly_splitmix64(&st) ^ w2;
    st = fir_poly_splitmix64(&st) ^ w3;
    return fir_poly_splitmix64(&st);
}

FIR_SM_MAYBE_UNUSED
static uint64_t fir_poly_vm_fnv1a64(const uint8_t *data, size_t len) {
    uint64_t h = 0xCBF29CE484222325ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)data[i];
        h *= 0x100000001B3ULL;
    }
    return h;
}

FIR_SM_MAYBE_UNUSED
static void fir_poly_vm_v2_ctx_init(FirPolyVmV2Ctx *ctx,
                                    const uint8_t seed32[32],
                                    const uint8_t *norm_src,
                                    size_t norm_len) {
    memset(ctx, 0, sizeof(*ctx));
    memcpy(ctx->master_seed, seed32, 32u);
    fir_2fa_sha256_ctx sc;
    fir_2fa_sha256_init(&sc);
    if (norm_src && norm_len > 0u) {
        fir_2fa_sha256_update(&sc, norm_src, norm_len);
    }
    fir_2fa_sha256_final(&sc, ctx->src_hash);

    uint8_t msg[11 + 32];
    memcpy(msg, "GLOB-VM-V3\0", 11u);
    memcpy(msg + 11u, ctx->src_hash, 32u);
    uint8_t glob_key[32];
    fir_2fa_hmac_sha256(ctx->master_seed, 32u, msg, sizeof(msg), glob_key);
    ctx->rng = fir_poly_vm_seed_from_bytes(glob_key);
    fir_2fa_memzero(glob_key, sizeof(glob_key));
}

FIR_SM_MAYBE_UNUSED
static void fir_poly_vm_fn_ctx_init(FirPolyVmFnCtx *fctx,
                                    const FirPolyVmV2Ctx *gctx,
                                    uint32_t fn_id) {
    memset(fctx, 0, sizeof(*fctx));
    fctx->fn_id = fn_id;

    uint8_t msg[9 + 32 + 4];
    memcpy(msg, "FN-VM-V3\0", 9u);
    memcpy(msg + 9u, gctx->src_hash, 32u);
    msg[41] = (uint8_t)(fn_id & 0xFFu);
    msg[42] = (uint8_t)((fn_id >> 8) & 0xFFu);
    msg[43] = (uint8_t)((fn_id >> 16) & 0xFFu);
    msg[44] = (uint8_t)((fn_id >> 24) & 0xFFu);
    fir_2fa_hmac_sha256(gctx->master_seed, 32u, msg, sizeof(msg), fctx->fn_key);

    uint64_t st = fir_poly_vm_seed_from_bytes(fctx->fn_key);
    fctx->ks_seed   = fir_poly_splitmix64(&st);
    fctx->ks_k1     = fir_poly_splitmix64(&st) | 1ULL;
    fctx->ks_k2     = fir_poly_splitmix64(&st) | 1ULL;
    fctx->ks_rot    = 1u + (unsigned)(fir_poly_splitmix64(&st) % 63u);
    fctx->pos_p1    = fir_poly_splitmix64(&st) | 1ULL;
    fctx->pos_p2    = fir_poly_splitmix64(&st);
    fctx->pos_p3    = fir_poly_splitmix64(&st) | 1ULL;
    fctx->sk        = fir_poly_splitmix64(&st);
    fctx->sa        = fir_poly_splitmix64(&st);
    fctx->imm_mulA  = fir_poly_splitmix64(&st) | 1ULL;
    fctx->imm_addA  = fir_poly_splitmix64(&st);
    fctx->imm_mulB  = fir_poly_splitmix64(&st) | 1ULL;
    fctx->imm_addB  = fir_poly_splitmix64(&st);
    fctx->imm_kB    = fir_poly_splitmix64(&st);
    fctx->imm_rB    = 1u + (unsigned)(fir_poly_splitmix64(&st) % 63u);
    fctx->mul_cB    = fir_poly_splitmix64(&st) | 1ULL;
    fctx->tp_bad    = fir_poly_splitmix64(&st) | 1ULL;
    fctx->proc_mask = (uint8_t)((fir_poly_splitmix64(&st) & 0xFFu) | 1u);
    fctx->loc_mA    = (uint8_t)(fir_poly_splitmix64(&st) & 0xFFu);
    fctx->loc_mB    = (uint8_t)(fir_poly_splitmix64(&st) & 0xFFu);
    if (fctx->loc_mB == fctx->loc_mA) fctx->loc_mB ^= 0x5Au;

    for (int i = 0; i < FIR_POLY_VM_V2_SLOTS; i++) {
        fctx->enc_op[i] = (uint8_t)i;
    }
    for (int i = FIR_POLY_VM_V2_SLOTS - 1; i > 0; i--) {
        int j = (int)(fir_poly_splitmix64(&st) % (uint64_t)(i + 1));
        uint8_t tmp = fctx->enc_op[i];
        fctx->enc_op[i] = fctx->enc_op[j];
        fctx->enc_op[j] = tmp;
    }
    for (int i = 0; i < FIR_POLY_VM_V2_SLOTS; i++) {
        fctx->dec_op[fctx->enc_op[i]] = (uint8_t)i;
    }
    fctx->rng = fir_poly_splitmix64(&st);
}

FIR_SM_MAYBE_UNUSED
static void fir_poly_vm_fn_crypt(const FirPolyVmFnCtx *fctx, uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        buf[i] ^= fir_poly_vm_v3_ks_byte(fctx->ks_seed, fctx->ks_k1, fctx->ks_k2, i);
    }
}

/* =========================================================================
 * 3. C Header Auto-FFI Binding Generator (`judeccaFIR bindgen`)
 * ========================================================================= */

typedef struct {
    char name[FIR_BINDGEN_NAME_LEN];
    char sig_comment[256];
    int ret_is_double;
    int arity;
    char param_names[4][FIR_BINDGEN_NAME_LEN];
    int param_is_double[4];
} fir_bg_func_t;

static void fir_bg_trim(const char *s, size_t len, const char **out_p, size_t *out_len) {
    while (len > 0 && isspace((unsigned char)*s)) {
        s++;
        len--;
    }
    while (len > 0 && isspace((unsigned char)s[len - 1u])) {
        len--;
    }
    *out_p = s;
    *out_len = len;
}

static int fir_bg_contains_word(const char *s, size_t len, const char *word) {
    size_t wlen = strlen(word);
    if (wlen == 0 || wlen > len) return 0;
    size_t i;
    for (i = 0; i + wlen <= len; i++) {
        if (memcmp(s + i, word, wlen) == 0) {
            int left_ok = (i == 0) || !fir_sm_is_ident_char((unsigned char)s[i - 1u]);
            int right_ok = (i + wlen == len) || !fir_sm_is_ident_char((unsigned char)s[i + wlen]);
            if (left_ok && right_ok) return 1;
        }
    }
    return 0;
}

static int fir_bg_has_char(const char *s, size_t len, char ch) {
    size_t i;
    for (i = 0; i < len; i++) {
        if (s[i] == ch) return 1;
    }
    return 0;
}

static int fir_bg_is_c_type_kw(const char *w) {
    static const char *const kws[] = {
        "void", "char", "short", "int", "long", "float", "double",
        "signed", "unsigned", "const", "volatile", "restrict", "struct",
        "enum", "union", "size_t", "ssize_t", "int8_t", "uint8_t",
        "int16_t", "uint16_t", "int32_t", "uint32_t", "int64_t", "uint64_t",
        "intptr_t", "uintptr_t", "bool", "_Bool", NULL
    };
    int i;
    for (i = 0; kws[i]; i++) {
        if (strcmp(w, kws[i]) == 0) return 1;
    }
    return 0;
}

static int fir_bg_is_jds_kw(const char *w) {
    static const char *const kws[] = {
        "fn", "function", "let", "mut", "const", "var", "word",
        "if", "else", "while", "for", "in", "break", "continue",
        "max", "return", "true", "false", "lib", "sym",
        "import", "export", "pub", "async", NULL
    };
    int i;
    for (i = 0; kws[i]; i++) {
        if (strcmp(w, kws[i]) == 0) return 1;
    }
    return 0;
}

/* Preprocess header text: strip comments and `#...` directives into a flat buffer while preserving string/char literals. */
static char *fir_bg_strip_header(const char *src, size_t len, size_t *out_len) {
    char *buf = (char *)malloc(len + 1u);
    if (!buf) return NULL;
    size_t i = 0, o = 0;
    int at_line_start = 1;
    while (i < len) {
        if (at_line_start) {
            size_t j = i;
            while (j < len && (src[j] == ' ' || src[j] == '\t')) j++;
            if (j < len && src[j] == '#') {
                /* Skip preprocessor line (including backslash continuations) */
                i = j;
                while (i < len) {
                    if (src[i] == '\\' && i + 1 < len && src[i + 1] == '\n') {
                        i += 2;
                        continue;
                    }
                    if (src[i] == '\\' && i + 2 < len && src[i + 1] == '\r' && src[i + 2] == '\n') {
                        i += 3;
                        continue;
                    }
                    if (src[i] == '\n') {
                        i++;
                        break;
                    }
                    i++;
                }
                buf[o++] = '\n';
                at_line_start = 1;
                continue;
            }
        }
        /* String or character literal: skip without misinterpreting comments or # inside */
        if (src[i] == '"' || src[i] == '\'') {
            char q = src[i];
            buf[o++] = src[i++];
            at_line_start = 0;
            while (i < len) {
                char sc = src[i++];
                buf[o++] = sc;
                if (sc == '\\' && i < len) {
                    char nc = src[i++];
                    buf[o++] = nc;
                    if (nc == '\n') at_line_start = 1;
                    continue;
                }
                if (sc == q) break;
                if (sc == '\n') {
                    at_line_start = 1;
                    break;
                }
            }
            continue;
        }
        /* Line comment */
        if (src[i] == '/' && i + 1 < len && src[i + 1] == '/') {
            i += 2;
            while (i < len && src[i] != '\n') i++;
            buf[o++] = ' ';
            continue;
        }
        /* Block comment */
        if (src[i] == '/' && i + 1 < len && src[i + 1] == '*') {
            i += 2;
            while (i + 1 < len && !(src[i] == '*' && src[i + 1] == '/')) i++;
            if (i + 1 < len) i += 2;
            else i = len;
            buf[o++] = ' ';
            continue;
        }
        char c = src[i++];
        buf[o++] = c;
        if (c == '\n') at_line_start = 1;
        else if (c != ' ' && c != '\t' && c != '\r') at_line_start = 0;
    }
    buf[o] = '\0';
    *out_len = o;
    return buf;
}

static int fir_bg_parse_decl(const char *decl, size_t dlen, fir_bg_func_t *fn) {
    const char *p = NULL;
    size_t plen = 0;
    fir_bg_trim(decl, dlen, &p, &plen);
    if (plen < 4) return 0;

    /* Skip typedef / struct / union / enum / extern "C" */
    if (fir_bg_contains_word(p, plen, "typedef") ||
        fir_bg_has_char(p, plen, '{') ||
        fir_bg_has_char(p, plen, '}') ||
        fir_bg_has_char(p, plen, '"')) {
        return 0;
    }

    /* Find parameter list `(` ... `)` */
    const char *lp = (const char *)memchr(p, '(', plen);
    if (!lp) return 0;
    const char *rp = NULL;
    int depth = 0;
    const char *q;
    for (q = lp; q < p + plen; q++) {
        if (*q == '(') depth++;
        else if (*q == ')') {
            depth--;
            if (depth == 0) {
                rp = q;
                break;
            }
        }
    }
    if (!rp) return 0;

    /* Left side of `(`: return type + function name */
    const char *left = NULL;
    size_t left_len = 0;
    fir_bg_trim(p, (size_t)(lp - p), &left, &left_len);
    if (left_len == 0) return 0;

    /* Extract last identifier as function name */
    size_t name_end = left_len;
    while (name_end > 0 && isspace((unsigned char)left[name_end - 1u])) name_end--;
    size_t name_start = name_end;
    while (name_start > 0 && fir_sm_is_ident_char((unsigned char)left[name_start - 1u])) {
        name_start--;
    }
    size_t name_len = name_end - name_start;
    if (name_len == 0 || name_len >= FIR_BINDGEN_NAME_LEN) return 0;
    if (!isalpha((unsigned char)left[name_start]) && left[name_start] != '_') return 0;

    /* Return type is everything before name_start */
    const char *ret_s = NULL;
    size_t ret_len = 0;
    fir_bg_trim(left, name_start, &ret_s, &ret_len);
    if (ret_len == 0) return 0;

    memset(fn, 0, sizeof(*fn));
    memcpy(fn->name, left + name_start, name_len);
    fn->name[name_len] = '\0';
    if (fir_bg_is_c_type_kw(fn->name)) return 0;

    /* `double` return (and not `double *`) */
    fn->ret_is_double = (fir_bg_contains_word(ret_s, ret_len, "double") &&
                         !fir_bg_has_char(ret_s, ret_len, '*')) ? 1 : 0;

    /* Parse parameters inside `(` ... `)` */
    const char *params_s = NULL;
    size_t params_len = 0;
    fir_bg_trim(lp + 1, (size_t)(rp - (lp + 1)), &params_s, &params_len);

    if (params_len == 0 || (params_len == 4 && memcmp(params_s, "void", 4) == 0)) {
        fn->arity = 0;
    } else {
        int arity = 0;
        const char *cur = params_s;
        const char *end = params_s + params_len;
        while (cur < end) {
            const char *comma = cur;
            int pdepth = 0;
            while (comma < end) {
                if (*comma == '(') pdepth++;
                else if (*comma == ')') pdepth--;
                else if (*comma == ',' && pdepth == 0) break;
                comma++;
            }
            const char *arg = NULL;
            size_t arg_len = 0;
            fir_bg_trim(cur, (size_t)(comma - cur), &arg, &arg_len);
            if (arg_len == 0) return 0;
            /* Reject variadic `...` or > 4 parameters */
            if (arg_len >= 3 && memcmp(arg, "...", 3) == 0) return 0;
            if (arity >= 4) return 0;

            int is_dbl = (fir_bg_contains_word(arg, arg_len, "double") &&
                          !fir_bg_has_char(arg, arg_len, '*')) ? 1 : 0;
            fn->param_is_double[arity] = is_dbl;

            /* Extract optional trailing parameter identifier */
            size_t ae = arg_len;
            while (ae > 0 && (isspace((unsigned char)arg[ae - 1u]) ||
                              arg[ae - 1u] == '[' || arg[ae - 1u] == ']')) {
                ae--;
            }
            size_t as = ae;
            while (as > 0 && fir_sm_is_ident_char((unsigned char)arg[as - 1u])) as--;
            size_t al = ae - as;

            char pname[FIR_BINDGEN_NAME_LEN];
            int have_name = 0;
            if (al > 0 && al < FIR_BINDGEN_NAME_LEN - 4 &&
                (isalpha((unsigned char)arg[as]) || arg[as] == '_')) {
                memcpy(pname, arg + as, al);
                pname[al] = '\0';
                /* Only accept as parameter name if preceded by a type and not a type keyword */
                if (!fir_bg_is_c_type_kw(pname) && as > 0) {
                    if (fir_bg_is_jds_kw(pname)) {
                        snprintf(fn->param_names[arity], FIR_BINDGEN_NAME_LEN, "p_%.90s", pname);
                    } else {
                        snprintf(fn->param_names[arity], FIR_BINDGEN_NAME_LEN, "%s", pname);
                    }
                    have_name = 1;
                }
            }
            if (!have_name) {
                snprintf(fn->param_names[arity], FIR_BINDGEN_NAME_LEN, "a%d", arity);
            }
            arity++;
            cur = (comma < end) ? (comma + 1) : end;
        }
        fn->arity = arity;
    }

    /* Save clean single-line signature comment (strip control chars < 0x20 and 0x7F) */
    size_t cpos = 0;
    size_t slen = (size_t)(rp + 1 - p);
    size_t k;
    int prev_ws = 0;
    for (k = 0; k < slen && cpos + 1 < sizeof(fn->sig_comment); k++) {
        unsigned char uch = (unsigned char)p[k];
        if (uch == ' ' || uch == '\t' || uch == '\n' || uch == '\r') {
            if (!prev_ws && cpos > 0) fn->sig_comment[cpos++] = ' ';
            prev_ws = 1;
        } else if (uch < 0x20u || uch == 0x7Fu) {
            continue;
        } else {
            fn->sig_comment[cpos++] = (char)uch;
            prev_ws = 0;
        }
    }
    fn->sig_comment[cpos] = '\0';
    return 1;
}

/*
 * Parse C function declarations from `header_path` and emit idiomatic JUDECCA
 * `.jds` FFI wrappers to `out_jds_path` (or stdout if NULL/empty/"-").
 *
 * Returns 0 on success, -1 on error.
 */
int fir_cmd_bindgen(const char *header_path, const char *lib_name, const char *out_jds_path) {
    if (!header_path || !header_path[0]) return -1;

    const char *eff_lib = (lib_name && lib_name[0]) ? lib_name : "libc.so.6";
    for (const char *lp = eff_lib; *lp; lp++) {
        unsigned char c = (unsigned char)*lp;
        if (c < 0x20u || c == '"' || c == '\\') {
            fprintf(stderr, "error: invalid character in bindgen library name\n");
            return -1;
        }
    }
    char safe_hdr[512];
    {
        size_t si = 0;
        for (const char *hp = header_path; *hp && si + 1 < sizeof(safe_hdr); hp++) {
            unsigned char c = (unsigned char)*hp;
            if (c == '\r' || c == '\n' || c < 0x20u) continue;
            safe_hdr[si++] = (char)c;
        }
        safe_hdr[si] = '\0';
    }

    FILE *fp = fopen(header_path, "rb");
    if (!fp) return -1;
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return -1;
    }
    long fsz = ftell(fp);
    if (fsz < 0 || (unsigned long)fsz > FIR_SHIELD_MAX_FILE_BYTES) {
        fclose(fp);
        return -1;
    }
    rewind(fp);

    size_t raw_len = (size_t)fsz;
    char *raw = (char *)malloc(raw_len + 1u);
    if (!raw) {
        fclose(fp);
        return -1;
    }
    size_t nread = fread(raw, 1u, raw_len, fp);
    fclose(fp);
    raw[nread] = '\0';

    size_t clean_len = 0;
    char *clean = fir_bg_strip_header(raw, nread, &clean_len);
    free(raw);
    if (!clean) return -1;

    fir_bg_func_t *funcs = (fir_bg_func_t *)calloc(FIR_BINDGEN_MAX_FUNCS, sizeof(fir_bg_func_t));
    if (!funcs) {
        free(clean);
        return -1;
    }

    int count = 0;
    int brace_depth = 0;
    size_t stmt_start = 0;
    size_t i;
    for (i = 0; i < clean_len; i++) {
        char c = clean[i];
        if (c == '{') {
            brace_depth++;
        } else if (c == '}') {
            if (brace_depth > 0) brace_depth--;
            if (brace_depth == 0) stmt_start = i + 1u;
        } else if (c == ';' && brace_depth == 0) {
            if (count < FIR_BINDGEN_MAX_FUNCS) {
                fir_bg_func_t cand;
                if (fir_bg_parse_decl(clean + stmt_start, i - stmt_start, &cand)) {
                    int dup = 0;
                    int d;
                    for (d = 0; d < count; d++) {
                        if (strcmp(funcs[d].name, cand.name) == 0) {
                            dup = 1;
                            break;
                        }
                    }
                    if (!dup) {
                        funcs[count++] = cand;
                    }
                }
            }
            stmt_start = i + 1u;
        }
    }
    free(clean);

    int to_stdout = (!out_jds_path || !out_jds_path[0] || strcmp(out_jds_path, "-") == 0);
    FILE *out = to_stdout ? stdout : fopen(out_jds_path, "wb");
    if (!out) {
        free(funcs);
        return -1;
    }

    fprintf(out, "word u64;\n\n");
    fprintf(out, "// Auto-generated by JUDECCA FIR bindgen\n");
    fprintf(out, "// Header: %s\n", safe_hdr);
    fprintf(out, "// Library: %s\n", eff_lib);
    fprintf(out, "// Note: `double` wrappers use fixed-point milli scaling (1000 == 1.0)\n\n");

    int f;
    for (f = 0; f < count; f++) {
        const fir_bg_func_t *fn = &funcs[f];
        int is_f64_1 = (fn->ret_is_double && fn->arity == 1 && fn->param_is_double[0]);
        int is_f64_2 = (fn->ret_is_double && fn->arity == 2 &&
                        fn->param_is_double[0] && fn->param_is_double[1]);

        char jds_fn_name[FIR_BINDGEN_NAME_LEN + 4];
        if (fir_bg_is_jds_kw(fn->name)) {
            snprintf(jds_fn_name, sizeof(jds_fn_name), "c_%s", fn->name);
        } else {
            snprintf(jds_fn_name, sizeof(jds_fn_name), "%s", fn->name);
        }

        fprintf(out, "// C: %s\n", fn->sig_comment);
        fprintf(out, "fn %s(", jds_fn_name);
        int a;
        for (a = 0; a < fn->arity; a++) {
            if (a > 0) fprintf(out, ", ");
            fprintf(out, "%s: word", fn->param_names[a]);
        }
        fprintf(out, ") -> word {\n");
        fprintf(out, "    let lib = ffi_open(\"%s\");\n", eff_lib);
        fprintf(out, "    let sym = ffi_sym(lib, \"%s\");\n", fn->name);

        if (is_f64_1) {
            fprintf(out, "    let a0_f64 = ffi_f64_from_milli(%s);\n", fn->param_names[0]);
            fprintf(out, "    let r_f64 = ffi_call_f64_1(sym, a0_f64);\n");
            fprintf(out, "    ffi_f64_to_milli(r_f64)\n");
        } else if (is_f64_2) {
            fprintf(out, "    let a0_f64 = ffi_f64_from_milli(%s);\n", fn->param_names[0]);
            fprintf(out, "    let a1_f64 = ffi_f64_from_milli(%s);\n", fn->param_names[1]);
            fprintf(out, "    let r_f64 = ffi_call_f64_2(sym, a0_f64, a1_f64);\n");
            fprintf(out, "    ffi_f64_to_milli(r_f64)\n");
        } else if (fn->arity == 0) {
            fprintf(out, "    ffi_call0(sym)\n");
        } else {
            fprintf(out, "    ffi_call%d(sym", fn->arity);
            for (a = 0; a < fn->arity; a++) {
                fprintf(out, ", %s", fn->param_names[a]);
            }
            fprintf(out, ")\n");
        }
        fprintf(out, "}\n\n");
    }

    if (!to_stdout) {
        if (fclose(out) != 0) {
            free(funcs);
            return -1;
        }
    }

    printf("bindgen: generated %d JUDECCA FFI binding(s) from %s -> %s (lib=%s)\n",
           count, header_path, to_stdout ? "<stdout>" : out_jds_path, eff_lib);

    free(funcs);
    return 0;
}

#endif /* FIR_SHIELD_MAX_C_INCLUDED */
