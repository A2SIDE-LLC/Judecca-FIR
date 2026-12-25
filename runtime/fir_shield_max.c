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
#define FIR_POLY_VM_V2_SLOTS      128
#define FIR_BINDGEN_MAX_FUNCS     512
#define FIR_BINDGEN_NAME_LEN      96
#define FIR_BINDGEN_TYPE_LEN      128

#ifndef FIR_FORGE_PROFILE_ACTIVE
#define FIR_FORGE_PROFILE_ACTIVE    0
#define FIR_FORGE_FP_STR            "official"
#define FIR_FORGE_SALT_0            0ULL
#define FIR_FORGE_SALT_1            0ULL
#define FIR_FORGE_SALT_2            0ULL
#define FIR_FORGE_SALT_3            0ULL
#define FIR_FORGE_ENC_FAMILY        0   /* 0=affine, 1=rotl-affine, 2=xor-sandwich, 3=bswap-xor-affine */
#define FIR_FORGE_ENC_ROT           13u /* odd rotation 7..57 */
#define FIR_FORGE_ENC_XMASK         0ULL
#define FIR_FORGE_KS_FAMILY         0   /* 0..3 distinct bytecode stream formulas */
#define FIR_FORGE_KS_C1             0x9dULL
#define FIR_FORGE_KS_C2             0x6bULL
#define FIR_FORGE_KS_ROT            19u
#define FIR_FORGE_MBA_FAMILY        0   /* 0..3 distinct MBA identity sets */
#define FIR_FORGE_SEAL_FAMILY       0   /* 0..3 distinct g_fir_ok_seal derivation formulas */
#define FIR_FORGE_GUARD_ORDER       0   /* 0..5 all 6 permutations of {environ, status, ptrace} */
#define FIR_FORGE_WASM_SPLIT_FAMILY 0   /* 0=xor, 1=add/sub, 2=xor+add */
#define FIR_FORGE_WASM_SALT         0ULL
#endif

/* v1.4.15 Procedural Code Synthesis defaults (canonical deterministic on official build,
 * completely unique per --forge-seed in forge_profile.h). */
#ifndef FIR_SYNTH_WRAP_N
#define FIR_SYNTH_WRAP_N            0   /* 0=canonical fast F0 affine, 4=4-stage synthesized pipeline */
#define FIR_SYNTH_WRAP_OP0          0
#define FIR_SYNTH_WRAP_OP1          1
#define FIR_SYNTH_WRAP_OP2          2
#define FIR_SYNTH_WRAP_OP3          3
#define FIR_SYNTH_WRAP_P0           13ULL
#define FIR_SYNTH_WRAP_P1           0ULL
#define FIR_SYNTH_WRAP_P2           0ULL
#define FIR_SYNTH_WRAP_P3           33ULL
#define FIR_SYNTH_WRAP_IP0          13ULL
#define FIR_SYNTH_WRAP_IP1          0ULL
#define FIR_SYNTH_WRAP_IP2          0ULL
#define FIR_SYNTH_WRAP_IP3          33ULL
#endif

#ifndef FIR_SYNTH_WRAP_OP4
#define FIR_SYNTH_WRAP_OP4 0
#define FIR_SYNTH_WRAP_P4  0ULL
#define FIR_SYNTH_WRAP_IP4 0ULL
#endif
#ifndef FIR_SYNTH_WRAP_OP5
#define FIR_SYNTH_WRAP_OP5 0
#define FIR_SYNTH_WRAP_P5  0ULL
#define FIR_SYNTH_WRAP_IP5 0ULL
#endif
#ifndef FIR_SYNTH_WRAP_OP6
#define FIR_SYNTH_WRAP_OP6 0
#define FIR_SYNTH_WRAP_P6  0ULL
#define FIR_SYNTH_WRAP_IP6 0ULL
#endif
#ifndef FIR_SYNTH_WRAP_OP7
#define FIR_SYNTH_WRAP_OP7 0
#define FIR_SYNTH_WRAP_P7  0ULL
#define FIR_SYNTH_WRAP_IP7 0ULL
#endif

#ifndef FIR_VARIANT_ACTIVE
#define FIR_VARIANT_ACTIVE          0
#define FIR_VAR_VM_TOPOLOGY         0
#define FIR_VAR_HASH_FAMILY         0
#define FIR_VAR_BC_FRAMING          0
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
#endif

#ifndef FIR_SYNTH_OWH_IV0
/* Canonical non-standard Custom-IV 64-round SHA-256 one-way constant hash defaults
 * (deterministic on official build, uniquely synthesized per --forge-seed in forge_profile.h). */
#define FIR_SYNTH_OWH_IV0           0x243F6A88u
#define FIR_SYNTH_OWH_IV1           0x85A308D3u
#define FIR_SYNTH_OWH_IV2           0x13198A2Eu
#define FIR_SYNTH_OWH_IV3           0x03707344u
#define FIR_SYNTH_OWH_IV4           0xA4093822u
#define FIR_SYNTH_OWH_IV5           0x299F31D0u
#define FIR_SYNTH_OWH_IV6           0x082EFA98u
#define FIR_SYNTH_OWH_IV7           0xEC4E6C89u
#define FIR_SYNTH_OWH_K0            0x452821E6u
#define FIR_SYNTH_OWH_K1            0x38D01377u
#define FIR_SYNTH_OWH_K2            0xBE5466CFu
#define FIR_SYNTH_OWH_K3            0x34E90C6Cu
#define FIR_SYNTH_OWH_KMASK         0x9E3779B9u
#endif

#ifndef FIR_SYNTH_KS_OP
#define FIR_SYNTH_KS_OP             0
#define FIR_SYNTH_KS_C3             0ULL
#define FIR_SYNTH_KS_SH             3u
#endif

#ifndef FIR_SYNTH_SUPER_MASK
#define FIR_SYNTH_SUPER_MASK        0xFFu /* bit0:INC, bit1:ADD_IMM, bit2:SUB_IMM, bit3:LE_JZ, bit4:LT_JZ, bit5:MUL_IMM, bit6:ADD_IMM_S, bit7:MOD_IMM */
#endif

#ifndef FIR_SYNTH_OP_SWAP
#define FIR_SYNTH_OP_SWAP           0u    /* bit0:ADD/SUB, bit1:LE_JZ, bit2:LT_JZ, bit3:BIJ_EQ/NE */
#endif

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

static void fir_shield_derive_seal_keys_ex(uint64_t seed,
                                           uint64_t *out_seed_a,
                                           uint64_t *out_seed_b,
                                           uint64_t *out_seed_c,
                                           uint64_t *out_mid,
                                           uint64_t *out_k_ok) {
#if FIR_FORGE_PROFILE_ACTIVE
    uint64_t st = seed ^ 0x91E10DA5C79E7B1DULL ^ (uint64_t)FIR_FORGE_SALT_0 ^ (uint64_t)FIR_FORGE_SALT_1;
#else
    uint64_t st = seed ^ 0x91E10DA5C79E7B1DULL;
#endif
    uint64_t sa = fir_poly_splitmix64(&st) | 1ULL;
    uint64_t sb = fir_poly_splitmix64(&st) | 1ULL;
    uint64_t sc = fir_poly_splitmix64(&st) | 1ULL;
    if (sb == sc) sc ^= 0xA5A5A5A5A5A5A5A6ULL;
#if FIR_FORGE_SEAL_FAMILY == 1
    uint64_t mid = sa + sc;
    uint64_t k_ok = mid ^ sb;
    if (k_ok == 0ULL || k_ok == sa) {
        sb ^= 0x5A5A5A5A5A5A5A5AULL;
        k_ok = mid ^ sb;
    }
    if (k_ok == 0ULL || k_ok == sa) {
        sb ^= 0x3C3C3C3C3C3C3C3CULL;
        k_ok = mid ^ sb;
    }
#elif FIR_FORGE_SEAL_FAMILY == 2
    uint64_t mid = sa ^ sc;
    uint64_t k_ok = mid - sb;
    if (k_ok == 0ULL || k_ok == sa) {
        sb ^= 0x5A5A5A5A5A5A5A5AULL;
        k_ok = mid - sb;
    }
    if (k_ok == 0ULL || k_ok == sa) {
        sb ^= 0x3C3C3C3C3C3C3C3CULL;
        k_ok = mid - sb;
    }
#elif FIR_FORGE_SEAL_FAMILY == 3
    if (sc == 1ULL || sc == 0xFFFFFFFFFFFFFFFFULL) sc ^= 0xA5A5A5A5A5A5A5A4ULL;
    uint64_t mid = sa * sc;
    uint64_t k_ok = mid + sb;
    if (k_ok == 0ULL || k_ok == sa) {
        sb ^= 0x5A5A5A5A5A5A5A5AULL;
        k_ok = mid + sb;
    }
    if (k_ok == 0ULL || k_ok == sa) {
        sb ^= 0x3C3C3C3C3C3C3C3CULL;
        k_ok = mid + sb;
    }
#else
    uint64_t mid = sa ^ sc;
    uint64_t k_ok = sa ^ sb ^ sc;
    if (k_ok == 0ULL) {
        sc ^= 0x5A5A5A5A5A5A5A5AULL;
        mid = sa ^ sc;
        k_ok = sa ^ sb ^ sc;
    }
#endif
    if (out_seed_a) *out_seed_a = sa;
    if (out_seed_b) *out_seed_b = sb;
    if (out_seed_c) *out_seed_c = sc;
    if (out_mid)    *out_mid    = mid;
    if (out_k_ok)   *out_k_ok   = k_ok;
}

uint64_t fir_shield_expected_seal(uint64_t seed) {
    uint64_t k_ok = 0ULL;
    fir_shield_derive_seal_keys_ex(seed, NULL, NULL, NULL, NULL, &k_ok);
    return k_ok;
}

uint64_t fir_shield_init_seal(uint64_t seed) {
    uint64_t sa = 0ULL;
    fir_shield_derive_seal_keys_ex(seed, &sa, NULL, NULL, NULL, NULL);
    return sa;
}

/*
 * Shared raw inline x86-64 syscall wrappers (with clean libc fallback for non-x86_64 Linux).
 * Included into generated C files by both jud_emit_shield_preamble and fir_shield_emit_guard_c,
 * guarded by FIR_RAW_SYSCALLS_DEFINED so both can coexist in the same translation unit.
 */
FIR_SM_MAYBE_UNUSED
static const char *fir_shield_raw_syscalls_c(void) {
    return
        "#ifndef FIR_RAW_SYSCALLS_DEFINED\n"
        "#define FIR_RAW_SYSCALLS_DEFINED 1\n"
        "#if defined(__linux__) && defined(__x86_64__)\n"
        "#define FIR_SYS_read       0L\n"
        "#define FIR_SYS_close      3L\n"
        "#define FIR_SYS_getpid     39L\n"
        "#define FIR_SYS_fork       57L\n"
        "#define FIR_SYS_wait4      61L\n"
        "#define FIR_SYS_ptrace     101L\n"
        "#define FIR_SYS_prctl      157L\n"
        "#define FIR_SYS_setrlimit  160L\n"
        "#define FIR_SYS_clock_gettime 228L\n"
        "#define FIR_SYS_exit_group 231L\n"
        "#define FIR_SYS_openat     257L\n"
        "static inline long fir_sys0(long _n) {\n"
        "    long _ret;\n"
        "    __asm__ volatile(\"syscall\" : \"=a\"(_ret) : \"a\"(_n) : \"rcx\", \"r11\", \"memory\");\n"
        "    return _ret;\n"
        "}\n"
        "static inline long fir_sys1(long _n, long _a1) {\n"
        "    long _ret;\n"
        "    __asm__ volatile(\"syscall\" : \"=a\"(_ret) : \"a\"(_n), \"D\"(_a1) : \"rcx\", \"r11\", \"memory\");\n"
        "    return _ret;\n"
        "}\n"
        "static inline long fir_sys2(long _n, long _a1, long _a2) {\n"
        "    long _ret;\n"
        "    __asm__ volatile(\"syscall\" : \"=a\"(_ret) : \"a\"(_n), \"D\"(_a1), \"S\"(_a2) : \"rcx\", \"r11\", \"memory\");\n"
        "    return _ret;\n"
        "}\n"
        "static inline long fir_sys3(long _n, long _a1, long _a2, long _a3) {\n"
        "    long _ret;\n"
        "    __asm__ volatile(\"syscall\" : \"=a\"(_ret) : \"a\"(_n), \"D\"(_a1), \"S\"(_a2), \"d\"(_a3) : \"rcx\", \"r11\", \"memory\");\n"
        "    return _ret;\n"
        "}\n"
        "static inline long fir_sys4(long _n, long _a1, long _a2, long _a3, long _a4) {\n"
        "    long _ret;\n"
        "    register long _r10 __asm__(\"r10\") = _a4;\n"
        "    __asm__ volatile(\"syscall\" : \"=a\"(_ret) : \"a\"(_n), \"D\"(_a1), \"S\"(_a2), \"d\"(_a3), \"r\"(_r10) : \"rcx\", \"r11\", \"memory\");\n"
        "    return _ret;\n"
        "}\n"
        "static inline long fir_sys5(long _n, long _a1, long _a2, long _a3, long _a4, long _a5) {\n"
        "    long _ret;\n"
        "    register long _r10 __asm__(\"r10\") = _a4;\n"
        "    register long _r8  __asm__(\"r8\")  = _a5;\n"
        "    __asm__ volatile(\"syscall\" : \"=a\"(_ret) : \"a\"(_n), \"D\"(_a1), \"S\"(_a2), \"d\"(_a3), \"r\"(_r10), \"r\"(_r8) : \"rcx\", \"r11\", \"memory\");\n"
        "    return _ret;\n"
        "}\n"
        "static inline long fir_sys6(long _n, long _a1, long _a2, long _a3, long _a4, long _a5, long _a6) {\n"
        "    long _ret;\n"
        "    register long _r10 __asm__(\"r10\") = _a4;\n"
        "    register long _r8  __asm__(\"r8\")  = _a5;\n"
        "    register long _r9  __asm__(\"r9\")  = _a6;\n"
        "    __asm__ volatile(\"syscall\" : \"=a\"(_ret) : \"a\"(_n), \"D\"(_a1), \"S\"(_a2), \"d\"(_a3), \"r\"(_r10), \"r\"(_r8), \"r\"(_r9) : \"rcx\", \"r11\", \"memory\");\n"
        "    return _ret;\n"
        "}\n"
        "static inline long fir_raw_openat(int _dfd, const char *_p, int _fl, int _md) {\n"
        "    return fir_sys4(FIR_SYS_openat, (long)_dfd, (long)(uintptr_t)_p, (long)_fl, (long)_md);\n"
        "}\n"
        "static inline long fir_raw_read(int _fd, void *_buf, size_t _cnt) {\n"
        "    return fir_sys3(FIR_SYS_read, (long)_fd, (long)(uintptr_t)_buf, (long)_cnt);\n"
        "}\n"
        "static inline long fir_raw_close(int _fd) {\n"
        "    return fir_sys1(FIR_SYS_close, (long)_fd);\n"
        "}\n"
        "static inline long fir_raw_ptrace(long _req, long _pid, long _addr, long _data) {\n"
        "    return fir_sys4(FIR_SYS_ptrace, _req, _pid, _addr, _data);\n"
        "}\n"
        "static inline long fir_raw_prctl(long _opt, long _a2, long _a3, long _a4, long _a5) {\n"
        "    return fir_sys5(FIR_SYS_prctl, _opt, _a2, _a3, _a4, _a5);\n"
        "}\n"
        "static inline long fir_raw_setrlimit(long _res, const void *_rl) {\n"
        "    return fir_sys2(FIR_SYS_setrlimit, _res, (long)(uintptr_t)_rl);\n"
        "}\n"
        "static inline long fir_raw_fork(void) {\n"
        "    return fir_sys0(FIR_SYS_fork);\n"
        "}\n"
        "static inline long fir_raw_wait4(long _pid, int *_st, long _opts, void *_ru) {\n"
        "    return fir_sys4(FIR_SYS_wait4, _pid, (long)(uintptr_t)_st, _opts, (long)(uintptr_t)_ru);\n"
        "}\n"
        "static inline long fir_raw_getpid(void) {\n"
        "    return fir_sys0(FIR_SYS_getpid);\n"
        "}\n"
        "static inline long fir_raw_clock_gettime(long _clk, void *_ts) {\n"
        "    return fir_sys2(FIR_SYS_clock_gettime, _clk, (long)(uintptr_t)_ts);\n"
        "}\n"
        "static inline void fir_raw_exit_group(int _code) {\n"
        "    (void)fir_sys1(FIR_SYS_exit_group, (long)_code);\n"
        "    for (;;) { __asm__ volatile(\"ud2\"); }\n"
        "}\n"
        "#elif defined(__linux__) && defined(__aarch64__)\n"
        "#include <errno.h>\n"
        "#include <unistd.h>\n"
        "#define FIR_SYS_openat        56L\n"
        "#define FIR_SYS_close         57L\n"
        "#define FIR_SYS_read          63L\n"
        "#define FIR_SYS_exit_group    94L\n"
        "#define FIR_SYS_clock_gettime 113L\n"
        "#define FIR_SYS_ptrace        117L\n"
        "#define FIR_SYS_prctl         167L\n"
        "#define FIR_SYS_getpid        172L\n"
        "#define FIR_SYS_wait4         260L\n"
        "#define FIR_SYS_prlimit64     261L\n"
        "static inline long fir_sys0(long _n) {\n"
        "    register long _x8 __asm__(\"x8\") = _n;\n"
        "    register long _x0 __asm__(\"x0\");\n"
        "    __asm__ volatile(\"svc #0\" : \"=r\"(_x0) : \"r\"(_x8) : \"memory\", \"cc\");\n"
        "    return _x0;\n"
        "}\n"
        "static inline long fir_sys1(long _n, long _a1) {\n"
        "    register long _x8 __asm__(\"x8\") = _n;\n"
        "    register long _x0 __asm__(\"x0\") = _a1;\n"
        "    __asm__ volatile(\"svc #0\" : \"+r\"(_x0) : \"r\"(_x8) : \"memory\", \"cc\");\n"
        "    return _x0;\n"
        "}\n"
        "static inline long fir_sys2(long _n, long _a1, long _a2) {\n"
        "    register long _x8 __asm__(\"x8\") = _n;\n"
        "    register long _x0 __asm__(\"x0\") = _a1;\n"
        "    register long _x1 __asm__(\"x1\") = _a2;\n"
        "    __asm__ volatile(\"svc #0\" : \"+r\"(_x0) : \"r\"(_x8), \"r\"(_x1) : \"memory\", \"cc\");\n"
        "    return _x0;\n"
        "}\n"
        "static inline long fir_sys3(long _n, long _a1, long _a2, long _a3) {\n"
        "    register long _x8 __asm__(\"x8\") = _n;\n"
        "    register long _x0 __asm__(\"x0\") = _a1;\n"
        "    register long _x1 __asm__(\"x1\") = _a2;\n"
        "    register long _x2 __asm__(\"x2\") = _a3;\n"
        "    __asm__ volatile(\"svc #0\" : \"+r\"(_x0) : \"r\"(_x8), \"r\"(_x1), \"r\"(_x2) : \"memory\", \"cc\");\n"
        "    return _x0;\n"
        "}\n"
        "static inline long fir_sys4(long _n, long _a1, long _a2, long _a3, long _a4) {\n"
        "    register long _x8 __asm__(\"x8\") = _n;\n"
        "    register long _x0 __asm__(\"x0\") = _a1;\n"
        "    register long _x1 __asm__(\"x1\") = _a2;\n"
        "    register long _x2 __asm__(\"x2\") = _a3;\n"
        "    register long _x3 __asm__(\"x3\") = _a4;\n"
        "    __asm__ volatile(\"svc #0\" : \"+r\"(_x0) : \"r\"(_x8), \"r\"(_x1), \"r\"(_x2), \"r\"(_x3) : \"memory\", \"cc\");\n"
        "    return _x0;\n"
        "}\n"
        "static inline long fir_sys5(long _n, long _a1, long _a2, long _a3, long _a4, long _a5) {\n"
        "    register long _x8 __asm__(\"x8\") = _n;\n"
        "    register long _x0 __asm__(\"x0\") = _a1;\n"
        "    register long _x1 __asm__(\"x1\") = _a2;\n"
        "    register long _x2 __asm__(\"x2\") = _a3;\n"
        "    register long _x3 __asm__(\"x3\") = _a4;\n"
        "    register long _x4 __asm__(\"x4\") = _a5;\n"
        "    __asm__ volatile(\"svc #0\" : \"+r\"(_x0) : \"r\"(_x8), \"r\"(_x1), \"r\"(_x2), \"r\"(_x3), \"r\"(_x4) : \"memory\", \"cc\");\n"
        "    return _x0;\n"
        "}\n"
        "static inline long fir_raw_openat(int _dfd, const char *_p, int _fl, int _md) {\n"
        "    return fir_sys4(FIR_SYS_openat, (long)_dfd, (long)(uintptr_t)_p, (long)_fl, (long)_md);\n"
        "}\n"
        "static inline long fir_raw_read(int _fd, void *_buf, size_t _cnt) {\n"
        "    return fir_sys3(FIR_SYS_read, (long)_fd, (long)(uintptr_t)_buf, (long)_cnt);\n"
        "}\n"
        "static inline long fir_raw_close(int _fd) {\n"
        "    return fir_sys1(FIR_SYS_close, (long)_fd);\n"
        "}\n"
        "static inline long fir_raw_ptrace(long _req, long _pid, long _addr, long _data) {\n"
        "    return fir_sys4(FIR_SYS_ptrace, _req, _pid, _addr, _data);\n"
        "}\n"
        "static inline long fir_raw_prctl(long _opt, long _a2, long _a3, long _a4, long _a5) {\n"
        "    return fir_sys5(FIR_SYS_prctl, _opt, _a2, _a3, _a4, _a5);\n"
        "}\n"
        "static inline long fir_raw_setrlimit(long _res, const void *_rl) {\n"
        "    return fir_sys4(FIR_SYS_prlimit64, 0L, _res, (long)(uintptr_t)_rl, 0L);\n"
        "}\n"
        "static inline long fir_raw_fork(void) {\n"
        "    pid_t _r = fork(); return (_r < 0) ? -errno : (long)_r;\n"
        "}\n"
        "static inline long fir_raw_wait4(long _pid, int *_st, long _opts, void *_ru) {\n"
        "    return fir_sys4(FIR_SYS_wait4, _pid, (long)(uintptr_t)_st, _opts, (long)(uintptr_t)_ru);\n"
        "}\n"
        "static inline long fir_raw_getpid(void) {\n"
        "    return fir_sys0(FIR_SYS_getpid);\n"
        "}\n"
        "static inline long fir_raw_clock_gettime(long _clk, void *_ts) {\n"
        "    return fir_sys2(FIR_SYS_clock_gettime, _clk, (long)(uintptr_t)_ts);\n"
        "}\n"
        "static inline void fir_raw_exit_group(int _code) {\n"
        "    (void)fir_sys1(FIR_SYS_exit_group, (long)_code);\n"
        "    for (;;) { __asm__ volatile(\"brk #0\"); }\n"
        "}\n"
        "#elif defined(__linux__)\n"
        "#include <errno.h>\n"
        "#include <fcntl.h>\n"
        "#include <unistd.h>\n"
        "#include <sys/prctl.h>\n"
        "#include <sys/ptrace.h>\n"
        "#include <sys/resource.h>\n"
        "#include <sys/syscall.h>\n"
        "#include <sys/wait.h>\n"
        "static inline long fir_raw_openat(int _dfd, const char *_p, int _fl, int _md) {\n"
        "    long _r = syscall(SYS_openat, _dfd, _p, _fl, _md); return (_r < 0) ? -errno : _r;\n"
        "}\n"
        "static inline long fir_raw_read(int _fd, void *_buf, size_t _cnt) {\n"
        "    ssize_t _r = read(_fd, _buf, _cnt); return (_r < 0) ? -errno : (long)_r;\n"
        "}\n"
        "static inline long fir_raw_close(int _fd) {\n"
        "    int _r = close(_fd); return (_r < 0) ? -errno : 0L;\n"
        "}\n"
        "static inline long fir_raw_ptrace(long _req, long _pid, long _addr, long _data) {\n"
        "    long _r = syscall(SYS_ptrace, _req, _pid, _addr, _data); return (_r < 0) ? -errno : _r;\n"
        "}\n"
        "static inline long fir_raw_prctl(long _opt, long _a2, long _a3, long _a4, long _a5) {\n"
        "    int _r = prctl((int)_opt, (unsigned long)_a2, (unsigned long)_a3, (unsigned long)_a4, (unsigned long)_a5);\n"
        "    return (_r < 0) ? -errno : (long)_r;\n"
        "}\n"
        "static inline long fir_raw_setrlimit(long _res, const void *_rl) {\n"
        "    int _r = setrlimit((int)_res, (const struct rlimit *)_rl); return (_r < 0) ? -errno : 0L;\n"
        "}\n"
        "static inline long fir_raw_fork(void) {\n"
        "    pid_t _r = fork(); return (_r < 0) ? -errno : (long)_r;\n"
        "}\n"
        "static inline long fir_raw_wait4(long _pid, int *_st, long _opts, void *_ru) {\n"
        "    (void)_ru; pid_t _r = waitpid((pid_t)_pid, _st, (int)_opts); return (_r < 0) ? -errno : (long)_r;\n"
        "}\n"
        "static inline long fir_raw_getpid(void) {\n"
        "    return (long)getpid();\n"
        "}\n"
        "static inline long fir_raw_clock_gettime(long _clk, void *_ts) {\n"
        "    long _r = syscall(SYS_clock_gettime, _clk, _ts); return (_r < 0) ? -errno : _r;\n"
        "}\n"
        "static inline void fir_raw_exit_group(int _code) {\n"
        "    _exit(_code);\n"
        "}\n"
        "#elif defined(_WIN32)\n"
        "#ifndef WIN32_LEAN_AND_MEAN\n"
        "#define WIN32_LEAN_AND_MEAN\n"
        "#endif\n"
        "#include <windows.h>\n"
        "#endif\n"
        "#endif\n";
}

/*
 * Injects a lightweight, self-contained C99/C11 runtime integrity guard (V4)
 * with raw inline x86-64 syscalls (zero libc anti-debug calls), non-zero
 * expected seal `g_fir_ok_seal`, `/proc/self/environ` LD_PRELOAD/LD_AUDIT check,
 * fork+ptrace self-probe, TracerPid check, and anti-debug probe code integrity.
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

    /* Idempotent: check V4 header sentinel at offset 0 (never strstr over user string literals) */
#if FIR_VARIANT_ACTIVE
    const char *sentinel = "/* @_FV_GUARD_V4@ */";
#else
    const char *sentinel = "/* @JUDECCA_SHIELD_GUARD_V4@ */";
#endif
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
    uint64_t seed_a = 0ULL, seed_b = 0ULL, seed_c = 0ULL, mid_seal = 0ULL, k_ok = 0ULL;
    fir_shield_derive_seal_keys_ex(seed, &seed_a, &seed_b, &seed_c, &mid_seal, &k_ok);
    (void)k_ok;

#if FIR_FORGE_SEAL_FAMILY == 1
    const char *ctor_seal_op = "+=";
    const char *main_seal_op = "^=";
#elif FIR_FORGE_SEAL_FAMILY == 2
    const char *ctor_seal_op = "^=";
    const char *main_seal_op = "-=";
#elif FIR_FORGE_SEAL_FAMILY == 3
    const char *ctor_seal_op = "*=";
    const char *main_seal_op = "+=";
#else
    const char *ctor_seal_op = "^=";
    const char *main_seal_op = "^=";
#endif

    static const char *const guard_checks[3] = {
        "fir_runtime_environ_clean(0)",
        "fir_runtime_tracer_pid_zero()",
        "fir_runtime_ptrace_self_ok()"
    };
    static const int guard_perms[6][3] = {
        { 0, 1, 2 },
        { 0, 2, 1 },
        { 1, 0, 2 },
        { 1, 2, 0 },
        { 2, 0, 1 },
        { 2, 1, 0 }
    };
    int gperm_idx = ((int)(FIR_FORGE_GUARD_ORDER)) % 6;
    if (gperm_idx < 0) gperm_idx = 0;
    const char *gchk0 = guard_checks[guard_perms[gperm_idx][0]];
    const char *gchk1 = guard_checks[guard_perms[gperm_idx][1]];
    const char *gchk2 = guard_checks[guard_perms[gperm_idx][2]];

    /* Per-build path XOR masks for /proc/self/status and /proc/self/environ */
#if FIR_FORGE_PROFILE_ACTIVE
    uint64_t pst = seed ^ 0x517CC1B727220A95ULL ^ (uint64_t)FIR_FORGE_SALT_2 ^ (uint64_t)FIR_FORGE_SALT_3;
#else
    uint64_t pst = seed ^ 0x517CC1B727220A95ULL;
#endif
    uint8_t st_mask = (uint8_t)((fir_poly_splitmix64(&pst) & 0xFFu) | 1u);
    uint8_t ev_mask = (uint8_t)((fir_poly_splitmix64(&pst) & 0xFFu) | 1u);
    static const char s_status_path[18]  = "/proc/self/status";
    static const char s_environ_path[19] = "/proc/self/environ";
    char st_arr[256];
    char ev_arr[256];
    {
        size_t pos = 0;
        for (size_t i = 0; i < 18u; i++) {
            int n = snprintf(st_arr + pos, sizeof(st_arr) - pos, "%s0x%02xu",
                             i ? ", " : "", (unsigned)((uint8_t)s_status_path[i] ^ st_mask));
            if (n < 0 || (size_t)n >= sizeof(st_arr) - pos) { free(src); return -1; }
            pos += (size_t)n;
        }
        pos = 0;
        for (size_t i = 0; i < 19u; i++) {
            int n = snprintf(ev_arr + pos, sizeof(ev_arr) - pos, "%s0x%02xu",
                             i ? ", " : "", (unsigned)((uint8_t)s_environ_path[i] ^ ev_mask));
            if (n < 0 || (size_t)n >= sizeof(ev_arr) - pos) { free(src); return -1; }
            pos += (size_t)n;
        }
    }

    const char *top_preamble =
#if FIR_VARIANT_ACTIVE
        "/* @_FV_GUARD_V4@ */\n"
#else
        "/* @JUDECCA_SHIELD_GUARD_V4@ */\n"
#endif
        "#if defined(__linux__)\n"
        "#ifndef _GNU_SOURCE\n"
        "#define _GNU_SOURCE\n"
        "#endif\n"
        "#ifndef _DEFAULT_SOURCE\n"
        "#define _DEFAULT_SOURCE\n"
        "#endif\n"
        "#endif\n";
    size_t pre_len = strlen(top_preamble);

    size_t gb_cap = 32768u;
    char *guard_block = (char *)malloc(gb_cap);
    if (!guard_block) {
        free(src);
        return -1;
    }

    int gn = snprintf(
        guard_block, gb_cap,
#if FIR_VARIANT_ACTIVE
        "\n/* === Runtime Anti-Tamper Raw-Syscall Guard V4 === */\n"
#else
        "\n/* === JUDECCA FIR Runtime Anti-Tamper Raw-Syscall Guard V4 === */\n"
#endif
        "#include <stddef.h>\n"
        "#include <stdint.h>\n"
        "#include <stdio.h>\n"
        "#include <stdlib.h>\n"
        "#if defined(__linux__)\n"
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
        "#ifndef O_RDONLY\n"
        "#define O_RDONLY 0\n"
        "#endif\n"
        "#ifndef O_CLOEXEC\n"
        "#define O_CLOEXEC 02000000\n"
        "#endif\n"
        "#ifndef RLIMIT_CORE\n"
        "#define RLIMIT_CORE 4\n"
        "#endif\n"
        "#endif\n"
        "%s"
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
        "__attribute__((noinline, unused))\n"
        "#endif\n"
        "static int fir_runtime_code_ok(uintptr_t _addr, int _need_sys) {\n"
        "#if defined(__x86_64__) || defined(_M_X64)\n"
        "    if (_addr == (uintptr_t)0) return 0;\n"
        "    const volatile unsigned char *_c = (const volatile unsigned char *)_addr;\n"
        "    unsigned char _bp = (unsigned char)(0x66u << 1);\n"
        "    unsigned char _rt = (unsigned char)(0xC2u + 1u);\n"
        "    if (_c[0] == _bp || _c[0] == _rt) return 0;\n"
        "    size_t _off = 0u;\n"
        "    if (_c[0] == 0xF3u && _c[1] == 0x0Fu && _c[2] == 0x1Eu && _c[3] == 0xFAu) {\n"
        "        _off = 4u;\n"
        "        if (_c[4] == _bp || _c[4] == _rt) return 0;\n"
        "    }\n"
        "    if (_need_sys) {\n"
        "#if defined(__linux__) && defined(__x86_64__)\n"
        "        int _found = 0;\n"
        "        for (size_t _i = _off; _i < _off + 256u; _i++) {\n"
        "            if (_c[_i] == 0x0Fu && _c[_i + 1u] == 0x05u) { _found = 1; break; }\n"
        "        }\n"
        "        if (!_found) return 0;\n"
        "#else\n"
        "        (void)_off;\n"
        "#endif\n"
        "    }\n"
        "    return 1;\n"
        "#else\n"
        "    (void)_addr; (void)_need_sys;\n"
        "    return 1;\n"
        "#endif\n"
        "}\n"
        "#if defined(__GNUC__) || defined(__clang__)\n"
        "__attribute__((noinline))\n"
        "#endif\n"
        "static int fir_runtime_tracer_pid_zero(void) {\n"
        "#if defined(__linux__)\n"
        "    static const uint8_t _spe[18] = { %s };\n"
        "    char _spp[18];\n"
        "    for (size_t _k = 0; _k < 18u; _k++) _spp[_k] = (char)(_spe[_k] ^ 0x%02xu);\n"
        "    long _sfd = fir_raw_openat(AT_FDCWD, _spp, O_RDONLY | O_CLOEXEC, 0);\n"
        "    if (_sfd < 0) return 0;\n"
        "    char _sbuf[4096];\n"
        "    size_t _sgot = 0;\n"
        "    while (_sgot + 1u < sizeof(_sbuf)) {\n"
        "        long _sr = fir_raw_read((int)_sfd, _sbuf + _sgot, sizeof(_sbuf) - 1u - _sgot);\n"
        "        if (_sr == -4L) continue;\n"
        "        if (_sr < 0) {\n"
        "            (void)fir_raw_close((int)_sfd);\n"
        "            return 0;\n"
        "        }\n"
        "        if (_sr == 0) break;\n"
        "        _sgot += (size_t)_sr;\n"
        "    }\n"
        "    (void)fir_raw_close((int)_sfd);\n"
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
        "#elif defined(_WIN32)\n"
        "    BOOL _rdbg = FALSE;\n"
        "    if (IsDebuggerPresent()) return 0;\n"
        "    if (CheckRemoteDebuggerPresent(GetCurrentProcess(), &_rdbg) && _rdbg) return 0;\n"
        "    return 1;\n"
        "#else\n"
        "    return 1;\n"
        "#endif\n"
        "}\n"
        "#if defined(__GNUC__) || defined(__clang__)\n"
        "__attribute__((noinline))\n"
        "#endif\n"
        "static int fir_runtime_environ_clean(int _allow_eacces) {\n"
        "#if defined(__linux__)\n"
        "    static const uint8_t _epe[19] = { %s };\n"
        "    char _epp[19];\n"
        "    for (size_t _k = 0; _k < 19u; _k++) _epp[_k] = (char)(_epe[_k] ^ 0x%02xu);\n"
        "    long _efd = fir_raw_openat(AT_FDCWD, _epp, O_RDONLY | O_CLOEXEC, 0);\n"
        "    if (_efd < 0) {\n"
        "        return (_allow_eacces && _efd == -13L) ? 1 : 0;\n"
        "    }\n"
        "    char _ebuf[4096];\n"
        "    char _pfx[12];\n"
        "    size_t _plen = 0u;\n"
        "    size_t _tot = 0u;\n"
        "    int _clean = 1;\n"
        "    while (_tot < 65536u && _clean) {\n"
        "        size_t _want = 65536u - _tot;\n"
        "        if (_want > sizeof(_ebuf)) _want = sizeof(_ebuf);\n"
        "        long _er = fir_raw_read((int)_efd, _ebuf, _want);\n"
        "        if (_er == -4L) continue;\n"
        "        if (_er < 0) { _clean = 0; break; }\n"
        "        if (_er == 0) break;\n"
        "        _tot += (size_t)_er;\n"
        "        for (size_t _i = 0u; _i < (size_t)_er; _i++) {\n"
        "            char _ch = _ebuf[_i];\n"
        "            if (_ch == '\\0') {\n"
        "                _plen = 0u;\n"
        "            } else {\n"
        "                if (_plen < 12u) {\n"
        "                    _pfx[_plen++] = _ch;\n"
        "                    if (_plen == 10u &&\n"
        "                        _pfx[0] == 'L' && _pfx[1] == 'D' && _pfx[2] == '_' &&\n"
        "                        _pfx[3] == 'A' && _pfx[4] == 'U' && _pfx[5] == 'D' &&\n"
        "                        _pfx[6] == 'I' && _pfx[7] == 'T' && _pfx[8] == '=') {\n"
        "                        _clean = 0; break;\n"
        "                    }\n"
        "                    if (_plen == 12u &&\n"
        "                        _pfx[0] == 'L' && _pfx[1] == 'D' && _pfx[2] == '_' &&\n"
        "                        _pfx[3] == 'P' && _pfx[4] == 'R' && _pfx[5] == 'E' &&\n"
        "                        _pfx[6] == 'L' && _pfx[7] == 'O' && _pfx[8] == 'A' &&\n"
        "                        _pfx[9] == 'D' && _pfx[10] == '=') {\n"
        "                        _clean = 0; break;\n"
        "                    }\n"
        "                }\n"
        "            }\n"
        "        }\n"
        "    }\n"
        "    (void)fir_raw_close((int)_efd);\n"
        "    return _clean;\n"
        "#else\n"
        "    (void)_allow_eacces;\n"
        "    return 1;\n"
        "#endif\n"
        "}\n"
        "#if defined(__linux__)\n"
        "#if defined(__GNUC__) || defined(__clang__)\n"
        "__attribute__((noinline))\n"
        "#endif\n"
        "static int fir_runtime_ptrace_self_ok(void) {\n"
        "    if (!fir_runtime_tracer_pid_zero()) return 0;\n"
        "    long _parent = fir_raw_getpid();\n"
        "    if (_parent <= 0L) return 0;\n"
        "    (void)fir_raw_prctl((long)PR_SET_PTRACER, (long)PR_SET_PTRACER_ANY, 0L, 0L, 0L);\n"
        "    long _cpid = fir_raw_fork();\n"
        "    if (_cpid < 0L) {\n"
        "        (void)fir_raw_prctl((long)PR_SET_PTRACER, 0L, 0L, 0L, 0L);\n"
        "        return 0;\n"
        "    }\n"
        "    if (_cpid == 0L) {\n"
        "        long _pr = fir_raw_ptrace((long)PTRACE_ATTACH, _parent, 0L, 0L);\n"
        "        if (_pr == 0L) {\n"
        "            int _cst = 0;\n"
        "            while (fir_raw_wait4(_parent, &_cst, 0L, (void *)0) == -4L) {}\n"
        "            int _dsig = (((_cst & 0x7f) == 0x7f) && (((_cst >> 8) & 0xff) != 19)) ? ((_cst >> 8) & 0xff) : 0;\n"
        "            (void)fir_raw_ptrace((long)PTRACE_DETACH, _parent, 0L, (long)_dsig);\n"
        "            fir_raw_exit_group(42);\n"
        "        }\n"
        "        fir_raw_exit_group(1);\n"
        "    }\n"
        "    int _pst = 0;\n"
        "    long _wr = 0L;\n"
        "    while ((_wr = fir_raw_wait4(_cpid, &_pst, 0L, (void *)0)) == -4L) {}\n"
        "    (void)fir_raw_prctl((long)PR_SET_PTRACER, 0L, 0L, 0L, 0L);\n"
        "    return (_wr == _cpid && (_pst & 0x7f) == 0 && ((_pst >> 8) & 0xff) == 42) ? 1 : 0;\n"
        "}\n"
        "#if defined(__GNUC__) || defined(__clang__)\n"
        "__attribute__((constructor, noinline))\n"
        "#endif\n"
        "static void fir_runtime_shield_ctor(void) {\n"
        "    int _ok = %s\n"
        "           && %s\n"
        "           && %s\n"
        "           && fir_runtime_code_ok((uintptr_t)&fir_runtime_tracer_pid_zero, 1)\n"
        "           && fir_runtime_code_ok((uintptr_t)&fir_runtime_environ_clean, 1)\n"
        "           && fir_runtime_code_ok((uintptr_t)&fir_runtime_ptrace_self_ok, 1)\n"
        "           && fir_runtime_code_ok((uintptr_t)&fir_runtime_shield_ctor, 0);\n"
        "    if (_ok) {\n"
        "        g_fir_ok_seal %s 0x%016llxULL;\n"
        "    }\n"
        "    (void)fir_raw_prctl((long)PR_SET_DUMPABLE, 0L, 0L, 0L, 0L);\n"
        "    struct { uint64_t rlim_cur; uint64_t rlim_max; } _rl = { 0ULL, 0ULL };\n"
        "    (void)fir_raw_setrlimit((long)RLIMIT_CORE, &_rl);\n"
        "}\n"
        "#else\n"
        "#if defined(__GNUC__) || defined(__clang__)\n"
        "__attribute__((constructor, noinline))\n"
        "#endif\n"
        "static void fir_runtime_shield_ctor(void) {\n"
        "    g_fir_ok_seal %s 0x%016llxULL;\n"
        "}\n"
        "#endif\n"
        "#if defined(__GNUC__) || defined(__clang__)\n"
        "__attribute__((noinline))\n"
        "#endif\n"
        "static int fir_runtime_integrity_ok(uintptr_t entry_addr) {\n"
        "    if (!%s) return 0;\n"
        "    if (!%s) return 0;\n"
        "    if (!fir_runtime_code_ok(entry_addr, 0)) return 0;\n"
        "    if (!fir_runtime_code_ok((uintptr_t)&fir_runtime_shield_ctor, 0)) return 0;\n"
        "    if (!fir_runtime_code_ok((uintptr_t)&fir_runtime_tracer_pid_zero, 1)) return 0;\n"
        "#if defined(__linux__)\n"
        "    if (!fir_runtime_code_ok((uintptr_t)&fir_runtime_ptrace_self_ok, 1)) return 0;\n"
        "#endif\n"
        "    return 1;\n"
        "}\n\n",
        fir_shield_raw_syscalls_c(),
        (unsigned long long)seed_a,
        (unsigned long long)decoy_val,
        st_arr, (unsigned)st_mask,
        ev_arr, (unsigned)ev_mask,
        gchk0, gchk1, gchk2,
        ctor_seal_op, (unsigned long long)seed_c,
        ctor_seal_op, (unsigned long long)seed_c,
        (gperm_idx & 1) ? "fir_runtime_environ_clean(1)" : "fir_runtime_tracer_pid_zero()",
        (gperm_idx & 1) ? "fir_runtime_tracer_pid_zero()" : "fir_runtime_environ_clean(1)");

    if (gn < 0 || (size_t)gn >= gb_cap) {
        free(guard_block);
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
        "            if (fir_runtime_integrity_ok((uintptr_t)&main)) { g_fir_ok_seal %s 0x%016llxULL; }\n"
        "        }\n"
        "    }\n"
        "#else\n"
        "    if (!fir_runtime_integrity_ok((uintptr_t)&main) || g_fir_ok_seal != 0x%016llxULL) { return fir_runtime_decoy_result(); }\n"
        "    g_fir_ok_seal %s 0x%016llxULL;\n"
        "#endif\n",
        main_seal_op, (unsigned long long)seed_b,
        (unsigned long long)mid_seal,
        main_seal_op, (unsigned long long)seed_b);
    if (ecn < 0 || (size_t)ecn >= sizeof(entry_check)) {
        free(guard_block);
        free(src);
        return -1;
    }

    FILE *out = fopen(c_path, "wb");
    if (!out) {
        free(guard_block);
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
    free(guard_block);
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
#if FIR_FORGE_PROFILE_ACTIVE
    uint64_t st = seed ^ 0xF1A5C0DE1337BEEFULL ^ (uint64_t)FIR_FORGE_SALT_0 ^ (uint64_t)FIR_FORGE_SALT_2;
#else
    uint64_t st = seed ^ 0xF1A5C0DE1337BEEFULL;
#endif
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

/* Extended VM v2 logical opcodes (0..45 match FirPolyVmOp; 46..54 add STR, HOSTCALL & hot-op aliases;
 * 55..61 add v1.4.15 6-round non-linear bijective constant compares & fused speed super-opcodes). */
enum {
    FPVM_STR            = 46, /* u32 LE str_idx */
    FPVM_HOSTCALL       = 47, /* u16 LE hc_id, u8 nargs */
    FPVM_ADD_B          = 48, /* alias B: ((a | b) << 1) - (a ^ b) */
    FPVM_SUB_B          = 49, /* alias B: (a & (~b)) - ((~a) & b) */
    FPVM_XOR_B          = 50, /* alias B: (a + b) - ((a & b) << 1) */
    FPVM_MUL_B          = 51, /* alias B: ((a + c) * b) - (c * b) */
    FPVM_PUSH_U64_B     = 52, /* alias B: u64 LE rotl64(val, imm_rB) ^ imm_kB */
    FPVM_LOAD_LOC_B     = 53, /* alias B: u8 (idx ^ loc_mB) */
    FPVM_STORE_LOC_B    = 54, /* alias B: u8 (idx ^ loc_mB) */
    FPVM_BIJ_EQ         = 55, /* 128-bit Custom-IV 64-round SHA-256 const ==: [enc_salt, enc_t_lo, enc_t_hi] */
    FPVM_BIJ_NE         = 56, /* 128-bit Custom-IV 64-round SHA-256 const !=: [enc_salt, enc_t_lo, enc_t_hi] */
    FPVM_LOC_INC        = 57, /* fused loc = loc + 1: [masked_loc] */
    FPVM_LOC_ADD_IMM    = 58, /* fused loc + CONST: [masked_loc, enc_delta] (swappable) */
    FPVM_LOC_SUB_IMM    = 59, /* fused loc - CONST: [masked_loc, enc_delta] (swappable) */
    FPVM_LOC_LE_IMM_JZ  = 60, /* fused if loc <= CONST: [masked_loc, enc_const, enc_pc] (swappable) */
    FPVM_LOC_LT_LOC_JZ  = 61, /* fused if/while a < b: [masked_a, masked_b, enc_pc] (swappable) */
    FPVM_MUL_IMM        = 62, /* fused TOS * CONST: [enc_const] (swappable encA/encB) */
    FPVM_ADD_IMM_S      = 63, /* fused TOS + CONST: [enc_delta] homomorphic (swappable encA/encB) */
    FPVM_MOD_IMM        = 64, /* fused TOS % CONST (CONST != 0): [enc_const] (swappable encA/encB) */
    FPVM_PRINT_STR      = 65, /* print NUL-terminated string ptr on TOS */
    FPVM_ASSERT         = 66, /* pop line, pop cond; abort if cond == 0; push 0 */
    FPVM_BYTES_NEW      = 67, /* pop len; alloc handle; push handle */
    FPVM_BYTES_GET      = 68, /* pop idx, pop handle; push val & word_mask */
    FPVM_BYTES_SET      = 69, /* pop val, pop idx, pop handle; store & word_mask; push 0 */
    FPVM_BYTES_LEN      = 70, /* pop handle; push len & word_mask */
    FPVM_BYTES_FREE     = 71, /* pop handle; free; push 0 */
    /* v1.6.0: First-class signed i64 & IEEE-754 f64 builtins */
    FPVM_I64_LT         = 72, /* signed (int64_t)a < (int64_t)b */
    FPVM_I64_LE         = 73, /* signed (int64_t)a <= (int64_t)b */
    FPVM_I64_GT         = 74, /* signed (int64_t)a > (int64_t)b */
    FPVM_I64_GE         = 75, /* signed (int64_t)a >= (int64_t)b */
    FPVM_I64_DIV        = 76, /* safe signed a / b (b==0 -> 0, INT64_MIN/-1 -> INT64_MIN) */
    FPVM_I64_MOD        = 77, /* safe signed a % b (b==0 -> 0, INT64_MIN%-1 -> 0) */
    FPVM_I64_SHR        = 78, /* arithmetic shift right (int64_t)a >> (b & 63) */
    FPVM_F64_ADD        = 79, /* IEEE-754 double a + b */
    FPVM_F64_SUB        = 80, /* IEEE-754 double a - b */
    FPVM_F64_MUL        = 81, /* IEEE-754 double a * b */
    FPVM_F64_DIV        = 82, /* IEEE-754 double a / b */
    FPVM_F64_NEG        = 83, /* IEEE-754 double -a */
    FPVM_F64_EQ         = 84, /* IEEE-754 double a == b */
    FPVM_F64_NE         = 85, /* IEEE-754 double a != b */
    FPVM_F64_LT         = 86, /* IEEE-754 double a < b */
    FPVM_F64_LE         = 87, /* IEEE-754 double a <= b */
    FPVM_F64_GT         = 88, /* IEEE-754 double a > b */
    FPVM_F64_GE         = 89, /* IEEE-754 double a >= b */
    FPVM_I64_TO_F64     = 90, /* (double)(int64_t)a -> u64 bits */
    FPVM_U64_TO_F64     = 91, /* (double)(uint64_t)a -> u64 bits */
    FPVM_F64_TO_I64     = 92, /* (uint64_t)(int64_t)_fv_u2d(a) */
    FPVM_F64_TO_U64     = 93, /* (uint64_t)_fv_u2d(a) */
    FPVM_PRINT_I64      = 94, /* printf("%lld\n", (long long)(int64_t)v); push 0 */
    FPVM_PRINT_F64      = 95, /* printf("%.6g\n", _fv_u2d(v)); push 0 */
    FPVM_V2_OP_COUNT    = 96  /* slot 96 = end-of-bytecode sentinel; slots 97..127 = decoy traps */
};

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(FPVM_V2_OP_COUNT < FIR_POLY_VM_V2_SLOTS, "FPVM_V2_OP_COUNT + sentinel must fit in 128 slots");
#endif
typedef char fir_poly_vm_v2_slots_assert[(FPVM_V2_OP_COUNT < FIR_POLY_VM_V2_SLOTS) ? 1 : -1];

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
    unsigned ks_rot;
    uint64_t pos_p1;
    uint64_t pos_p2;
    uint64_t pos_p3;
    uint64_t aff_a;     /* odd 64-bit multiplier A for homomorphic E(v) = v * A + B */
    uint64_t aff_a_inv; /* A^{-1} mod 2^64 */
    uint64_t aff_b;     /* secret additive offset B */
    uint64_t enc_xmask; /* per-function XOR sandwich mask for ENC_FAMILY 2/3 */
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
static uint64_t fir_poly_vm_rotr64(uint64_t x, unsigned r) {
    r &= 63u;
    return r ? ((x >> r) | (x << (64u - r))) : x;
}

FIR_SM_MAYBE_UNUSED
static uint64_t fir_poly_vm_bswap64(uint64_t x) {
#if defined(__GNUC__) || defined(__clang__)
    return __builtin_bswap64(x);
#else
    return ((x & 0x00000000000000FFULL) << 56) |
           ((x & 0x000000000000FF00ULL) << 40) |
           ((x & 0x0000000000FF0000ULL) << 24) |
           ((x & 0x00000000FF000000ULL) << 8)  |
           ((x & 0x000000FF00000000ULL) >> 8)  |
           ((x & 0x0000FF0000000000ULL) >> 24) |
           ((x & 0x00FF000000000000ULL) >> 40) |
           ((x & 0xFF00000000000000ULL) >> 56);
#endif
}

/* =========================================================================
 * 2b. Procedural Code Synthesis: 8-Stage Invertible WRAP/UNWRAP,
 *     Custom mix_chain & 3-Family One-Way Hash (SHA-256 / BLAKE2s / ChaCha-DM)
 * ========================================================================= */

static inline uint32_t fir_synth_rotr32(uint32_t x, unsigned r) {
    return (x >> r) | (x << (32u - r));
}

static inline uint32_t fir_synth_rotl32(uint32_t x, unsigned r) {
    return (x << r) | (x >> (32u - r));
}

FIR_SM_MAYBE_UNUSED
static inline uint64_t fir_synth_wrap_step_fwd(uint64_t u, int op, uint64_t p, uint64_t xm) {
    switch (op) {
        case 0: return fir_poly_vm_rotl64(u, (unsigned)(p & 63ULL));
        case 1: return u ^ (p ^ xm);
        case 2: return u + p;
        case 3: return u ^ (u >> (unsigned)(p & 63ULL));
        case 4: return fir_poly_vm_bswap64(u);
        case 5: return u * p;
        case 6: return fir_poly_vm_rotr64(u, (unsigned)(p & 63ULL));
        case 7: {
            uint32_t fl = (uint32_t)(u >> 32);
            uint32_t fr = (uint32_t)u;
            uint32_t k0 = (uint32_t)p;
            uint32_t k1 = (uint32_t)(p >> 32) | 1u;
            uint32_t f = (fr ^ k0) * k1;
            f ^= (f >> 16);
            return ((uint64_t)fr << 32) | (uint64_t)(fl ^ f);
        }
        default: return u;
    }
}

FIR_SM_MAYBE_UNUSED
static inline uint64_t fir_synth_wrap_step_inv(uint64_t e, int op, uint64_t ip, uint64_t xm) {
    switch (op) {
        case 0: return fir_poly_vm_rotr64(e, (unsigned)(ip & 63ULL));
        case 1: return e ^ (ip ^ xm);
        case 2: return e - ip;
        case 3: {
            unsigned sh = (unsigned)(ip & 63ULL);
            if (sh > 0u) {
                for (unsigned s = sh; s < 64u; s <<= 1u) {
                    e ^= (e >> s);
                }
            }
            return e;
        }
        case 4: return fir_poly_vm_bswap64(e);
        case 5: return e * ip;
        case 6: return fir_poly_vm_rotl64(e, (unsigned)(ip & 63ULL));
        case 7: {
            uint32_t fl = (uint32_t)(e >> 32);
            uint32_t fr = (uint32_t)e;
            uint32_t k0 = (uint32_t)ip;
            uint32_t k1 = (uint32_t)(ip >> 32) | 1u;
            uint32_t f = (fl ^ k0) * k1;
            f ^= (f >> 16);
            return ((uint64_t)(fr ^ f) << 32) | (uint64_t)fl;
        }
        default: return e;
    }
}

FIR_SM_MAYBE_UNUSED
static uint64_t fir_synth_wrap_u64(uint64_t u, uint64_t xmask) {
#if FIR_SYNTH_WRAP_N > 0
    static const int ops[8] = {
        FIR_SYNTH_WRAP_OP0, FIR_SYNTH_WRAP_OP1, FIR_SYNTH_WRAP_OP2, FIR_SYNTH_WRAP_OP3,
        FIR_SYNTH_WRAP_OP4, FIR_SYNTH_WRAP_OP5, FIR_SYNTH_WRAP_OP6, FIR_SYNTH_WRAP_OP7
    };
    static const uint64_t ps[8] = {
        (uint64_t)FIR_SYNTH_WRAP_P0, (uint64_t)FIR_SYNTH_WRAP_P1,
        (uint64_t)FIR_SYNTH_WRAP_P2, (uint64_t)FIR_SYNTH_WRAP_P3,
        (uint64_t)FIR_SYNTH_WRAP_P4, (uint64_t)FIR_SYNTH_WRAP_P5,
        (uint64_t)FIR_SYNTH_WRAP_P6, (uint64_t)FIR_SYNTH_WRAP_P7
    };
    int n = (FIR_SYNTH_WRAP_N < 8) ? FIR_SYNTH_WRAP_N : 8;
    for (int k = 0; k < n; k++) {
        u = fir_synth_wrap_step_fwd(u, ops[k], ps[k], xmask);
    }
    return u;
#else
    (void)xmask;
    return u;
#endif
}

FIR_SM_MAYBE_UNUSED
static uint64_t fir_synth_unwrap_u64(uint64_t e, uint64_t xmask) {
#if FIR_SYNTH_WRAP_N > 0
    static const int ops[8] = {
        FIR_SYNTH_WRAP_OP0, FIR_SYNTH_WRAP_OP1, FIR_SYNTH_WRAP_OP2, FIR_SYNTH_WRAP_OP3,
        FIR_SYNTH_WRAP_OP4, FIR_SYNTH_WRAP_OP5, FIR_SYNTH_WRAP_OP6, FIR_SYNTH_WRAP_OP7
    };
    static const uint64_t ips[8] = {
        (uint64_t)FIR_SYNTH_WRAP_IP0, (uint64_t)FIR_SYNTH_WRAP_IP1,
        (uint64_t)FIR_SYNTH_WRAP_IP2, (uint64_t)FIR_SYNTH_WRAP_IP3,
        (uint64_t)FIR_SYNTH_WRAP_IP4, (uint64_t)FIR_SYNTH_WRAP_IP5,
        (uint64_t)FIR_SYNTH_WRAP_IP6, (uint64_t)FIR_SYNTH_WRAP_IP7
    };
    int n = (FIR_SYNTH_WRAP_N < 8) ? FIR_SYNTH_WRAP_N : 8;
    for (int k = n - 1; k >= 0; k--) {
        e = fir_synth_wrap_step_inv(e, ops[k], ips[k], xmask);
    }
    return e;
#else
    (void)xmask;
    return e;
#endif
}

FIR_SM_MAYBE_UNUSED
static int fir_synth_format_wrap_c(char *buf, size_t cap) {
    size_t pos = 0u;
    int n;
    n = snprintf(buf + pos, cap - pos,
        "_FV_UNUSED static inline uint64_t _fv_wrap(uint64_t u, uint64_t xm) {\n"
        "    (void)xm;\n");
    if (n < 0 || (size_t)n >= cap - pos) return -1;
    pos += (size_t)n;
#if FIR_SYNTH_WRAP_N > 0
    {
        static const int ops[8] = {
            FIR_SYNTH_WRAP_OP0, FIR_SYNTH_WRAP_OP1, FIR_SYNTH_WRAP_OP2, FIR_SYNTH_WRAP_OP3,
            FIR_SYNTH_WRAP_OP4, FIR_SYNTH_WRAP_OP5, FIR_SYNTH_WRAP_OP6, FIR_SYNTH_WRAP_OP7
        };
        static const uint64_t ps[8] = {
            (uint64_t)FIR_SYNTH_WRAP_P0, (uint64_t)FIR_SYNTH_WRAP_P1,
            (uint64_t)FIR_SYNTH_WRAP_P2, (uint64_t)FIR_SYNTH_WRAP_P3,
            (uint64_t)FIR_SYNTH_WRAP_P4, (uint64_t)FIR_SYNTH_WRAP_P5,
            (uint64_t)FIR_SYNTH_WRAP_P6, (uint64_t)FIR_SYNTH_WRAP_P7
        };
        int wn = (FIR_SYNTH_WRAP_N < 8) ? FIR_SYNTH_WRAP_N : 8;
        for (int k = 0; k < wn; k++) {
            switch (ops[k]) {
                case 0: n = snprintf(buf + pos, cap - pos, "    u = _fv_rotl(u, %uu);\n", (unsigned)(ps[k] & 63ULL)); break;
                case 1: n = snprintf(buf + pos, cap - pos, "    u ^= (0x%016llxULL ^ xm);\n", (unsigned long long)ps[k]); break;
                case 2: n = snprintf(buf + pos, cap - pos, "    u += 0x%016llxULL;\n", (unsigned long long)ps[k]); break;
                case 3: n = snprintf(buf + pos, cap - pos, "    u ^= (u >> %uu);\n", (unsigned)(ps[k] & 63ULL)); break;
                case 4: n = snprintf(buf + pos, cap - pos, "    u = _fv_bswap64(u);\n"); break;
                case 5: n = snprintf(buf + pos, cap - pos, "    u *= 0x%016llxULL;\n", (unsigned long long)ps[k]); break;
                case 6: n = snprintf(buf + pos, cap - pos, "    u = _fv_rotr(u, %uu);\n", (unsigned)(ps[k] & 63ULL)); break;
                case 7: n = snprintf(buf + pos, cap - pos,
                    "    { uint32_t _fl = (uint32_t)(u >> 32), _fr = (uint32_t)u; "
                    "uint32_t _ff = (_fr ^ 0x%08xu) * 0x%08xu; _ff ^= (_ff >> 16); "
                    "u = ((uint64_t)_fr << 32) | (uint64_t)(_fl ^ _ff); }\n",
                    (uint32_t)ps[k], (uint32_t)(ps[k] >> 32) | 1u); break;
                default: n = 0; break;
            }
            if (n < 0 || (size_t)n >= cap - pos) return -1;
            pos += (size_t)n;
        }
    }
#endif
    n = snprintf(buf + pos, cap - pos,
        "    return u;\n"
        "}\n"
        "_FV_UNUSED static inline uint64_t _fv_unwrap(uint64_t e, uint64_t xm) {\n"
        "    (void)xm;\n");
    if (n < 0 || (size_t)n >= cap - pos) return -1;
    pos += (size_t)n;
#if FIR_SYNTH_WRAP_N > 0
    {
        static const int ops[8] = {
            FIR_SYNTH_WRAP_OP0, FIR_SYNTH_WRAP_OP1, FIR_SYNTH_WRAP_OP2, FIR_SYNTH_WRAP_OP3,
            FIR_SYNTH_WRAP_OP4, FIR_SYNTH_WRAP_OP5, FIR_SYNTH_WRAP_OP6, FIR_SYNTH_WRAP_OP7
        };
        static const uint64_t ips[8] = {
            (uint64_t)FIR_SYNTH_WRAP_IP0, (uint64_t)FIR_SYNTH_WRAP_IP1,
            (uint64_t)FIR_SYNTH_WRAP_IP2, (uint64_t)FIR_SYNTH_WRAP_IP3,
            (uint64_t)FIR_SYNTH_WRAP_IP4, (uint64_t)FIR_SYNTH_WRAP_IP5,
            (uint64_t)FIR_SYNTH_WRAP_IP6, (uint64_t)FIR_SYNTH_WRAP_IP7
        };
        int wn = (FIR_SYNTH_WRAP_N < 8) ? FIR_SYNTH_WRAP_N : 8;
        for (int k = wn - 1; k >= 0; k--) {
            switch (ops[k]) {
                case 0: n = snprintf(buf + pos, cap - pos, "    e = _fv_rotr(e, %uu);\n", (unsigned)(ips[k] & 63ULL)); break;
                case 1: n = snprintf(buf + pos, cap - pos, "    e ^= (0x%016llxULL ^ xm);\n", (unsigned long long)ips[k]); break;
                case 2: n = snprintf(buf + pos, cap - pos, "    e -= 0x%016llxULL;\n", (unsigned long long)ips[k]); break;
                case 3: {
                    unsigned sh = (unsigned)(ips[k] & 63ULL);
                    n = 0;
                    for (unsigned s = sh; s > 0u && s < 64u; s <<= 1u) {
                        int m = snprintf(buf + pos, cap - pos, "    e ^= (e >> %uu);\n", s);
                        if (m < 0 || (size_t)m >= cap - pos) return -1;
                        pos += (size_t)m;
                    }
                    break;
                }
                case 4: n = snprintf(buf + pos, cap - pos, "    e = _fv_bswap64(e);\n"); break;
                case 5: n = snprintf(buf + pos, cap - pos, "    e *= 0x%016llxULL;\n", (unsigned long long)ips[k]); break;
                case 6: n = snprintf(buf + pos, cap - pos, "    e = _fv_rotl(e, %uu);\n", (unsigned)(ips[k] & 63ULL)); break;
                case 7: n = snprintf(buf + pos, cap - pos,
                    "    { uint32_t _fl = (uint32_t)(e >> 32), _fr = (uint32_t)e; "
                    "uint32_t _ff = (_fl ^ 0x%08xu) * 0x%08xu; _ff ^= (_ff >> 16); "
                    "e = ((uint64_t)(_fr ^ _ff) << 32) | (uint64_t)_fl; }\n",
                    (uint32_t)ips[k], (uint32_t)(ips[k] >> 32) | 1u); break;
                default: n = 0; break;
            }
            if (n < 0 || (size_t)n >= cap - pos) return -1;
            pos += (size_t)n;
        }
    }
#endif
    n = snprintf(buf + pos, cap - pos,
        "    return e;\n"
        "}\n");
    if (n < 0 || (size_t)n >= cap - pos) return -1;
    pos += (size_t)n;
    return (int)pos;
}

FIR_SM_MAYBE_UNUSED
static const uint32_t fir_synth_owh_sha256_k[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

FIR_SM_MAYBE_UNUSED
static const uint8_t fir_synth_b2s_sigma_base[10][16] = {
    {  0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15 },
    { 14, 10,  4,  8,  9, 15, 13,  6,  1, 12,  0,  2, 11,  7,  5,  3 },
    { 11,  8, 12,  0,  5,  2, 15, 13, 10, 14,  3,  6,  7,  1,  9,  4 },
    {  7,  9,  3,  1, 13, 12, 11, 14,  2,  6,  5, 10,  4,  0, 15,  8 },
    {  9,  0,  5,  7,  2,  4, 10, 15, 14,  1, 11, 12,  6,  8,  3, 13 },
    {  2, 12,  6, 10,  0, 11,  8,  3,  4, 13,  7,  5, 15, 14,  1,  9 },
    { 12,  5,  1, 15, 14, 13,  4, 10,  0,  7,  6,  3,  9,  2,  8, 11 },
    { 13, 11,  7, 14, 12,  1,  3,  9,  5,  0, 15,  4,  8,  6,  2, 10 },
    {  6, 15, 14,  9, 11,  3,  0,  8, 12,  2, 13,  7,  1,  4, 10,  5 },
    { 10,  2,  8,  4,  7,  6,  1,  5, 15, 11,  9, 14,  3, 12, 13,  0 }
};

FIR_SM_MAYBE_UNUSED
static void fir_synth_mix_apply_host(uint64_t *a, uint64_t *b, int is_post) {
#if FIR_VAR_MIX_N > 0
    static const int mops[8] = {
        FIR_VAR_MIX_OP0, FIR_VAR_MIX_OP1, FIR_VAR_MIX_OP2, FIR_VAR_MIX_OP3,
        FIR_VAR_MIX_OP4, FIR_VAR_MIX_OP5, FIR_VAR_MIX_OP6, FIR_VAR_MIX_OP7
    };
    static const uint64_t mps[8] = {
        (uint64_t)FIR_VAR_MIX_P0, (uint64_t)FIR_VAR_MIX_P1,
        (uint64_t)FIR_VAR_MIX_P2, (uint64_t)FIR_VAR_MIX_P3,
        (uint64_t)FIR_VAR_MIX_P4, (uint64_t)FIR_VAR_MIX_P5,
        (uint64_t)FIR_VAR_MIX_P6, (uint64_t)FIR_VAR_MIX_P7
    };
    uint64_t tweak = is_post ? 0x9E3779B97F4A7C15ULL : 0ULL;
    int mn = (FIR_VAR_MIX_N < 8) ? FIR_VAR_MIX_N : 8;
    uint64_t va = *a, vb = *b;
    for (int k = 0; k < mn; k++) {
        uint64_t mp = mps[k] ^ tweak;
        switch (mops[k]) {
            case 0: { /* arx */
                unsigned r = (unsigned)((mp & 31ULL) + 13ULL);
                va += vb;
                vb = fir_poly_vm_rotl64(vb, r) ^ va ^ mp;
                break;
            }
            case 1: { /* feistel */
                uint64_t t = va;
                va = vb;
                vb = t ^ (((vb ^ mp) * (mp | 1ULL)) ^ (vb >> 29));
                break;
            }
            case 2: { /* odd-mul */
                uint64_t m1 = mp | 1ULL;
                uint64_t m2 = (mp ^ 0x517CC1B727220A95ULL) | 1ULL;
                va = (va * m1) ^ (vb >> 17);
                vb = (vb * m2) ^ (va >> 23);
                break;
            }
            default: { /* rxor */
                unsigned r = (unsigned)((mp & 31ULL) + 7ULL);
                va = fir_poly_vm_rotl64(va ^ mp, r) + vb;
                vb = fir_poly_vm_rotr64(vb ^ va, 64u - r) ^ mp;
                break;
            }
        }
    }
    *a = va;
    *b = vb;
#else
    (void)a; (void)b; (void)is_post;
#endif
}

FIR_SM_MAYBE_UNUSED
static int fir_synth_format_mix_c(char *buf, size_t cap, const char *va, const char *vb, int is_post) {
#if FIR_VAR_MIX_N > 0
    static const int mops[8] = {
        FIR_VAR_MIX_OP0, FIR_VAR_MIX_OP1, FIR_VAR_MIX_OP2, FIR_VAR_MIX_OP3,
        FIR_VAR_MIX_OP4, FIR_VAR_MIX_OP5, FIR_VAR_MIX_OP6, FIR_VAR_MIX_OP7
    };
    static const uint64_t mps[8] = {
        (uint64_t)FIR_VAR_MIX_P0, (uint64_t)FIR_VAR_MIX_P1,
        (uint64_t)FIR_VAR_MIX_P2, (uint64_t)FIR_VAR_MIX_P3,
        (uint64_t)FIR_VAR_MIX_P4, (uint64_t)FIR_VAR_MIX_P5,
        (uint64_t)FIR_VAR_MIX_P6, (uint64_t)FIR_VAR_MIX_P7
    };
    uint64_t tweak = is_post ? 0x9E3779B97F4A7C15ULL : 0ULL;
    int mn = (FIR_VAR_MIX_N < 8) ? FIR_VAR_MIX_N : 8;
    size_t pos = 0u;
    for (int k = 0; k < mn; k++) {
        uint64_t mp = mps[k] ^ tweak;
        int n = 0;
        switch (mops[k]) {
            case 0: {
                unsigned r = (unsigned)((mp & 31ULL) + 13ULL);
                n = snprintf(buf + pos, cap - pos,
                    "    %s += %s; %s = _fv_rotl(%s, %uu) ^ %s ^ 0x%016llxULL;\n",
                    va, vb, vb, vb, r, va, (unsigned long long)mp);
                break;
            }
            case 1:
                n = snprintf(buf + pos, cap - pos,
                    "    { uint64_t _mt = %s; %s = %s; %s = _mt ^ (((%s ^ 0x%016llxULL) * 0x%016llxULL) ^ (%s >> 29)); }\n",
                    va, va, vb, vb, vb, (unsigned long long)mp, (unsigned long long)(mp | 1ULL), vb);
                break;
            case 2:
                n = snprintf(buf + pos, cap - pos,
                    "    %s = (%s * 0x%016llxULL) ^ (%s >> 17); %s = (%s * 0x%016llxULL) ^ (%s >> 23);\n",
                    va, va, (unsigned long long)(mp | 1ULL), vb,
                    vb, vb, (unsigned long long)((mp ^ 0x517CC1B727220A95ULL) | 1ULL), va);
                break;
            default: {
                unsigned r = (unsigned)((mp & 31ULL) + 7ULL);
                n = snprintf(buf + pos, cap - pos,
                    "    %s = _fv_rotl(%s ^ 0x%016llxULL, %uu) + %s; %s = _fv_rotr(%s ^ %s, %uu) ^ 0x%016llxULL;\n",
                    va, va, (unsigned long long)mp, r, vb,
                    vb, vb, va, 64u - r, (unsigned long long)mp);
                break;
            }
        }
        if (n < 0 || (size_t)n >= cap - pos) return -1;
        pos += (size_t)n;
    }
    return (int)pos;
#else
    (void)buf; (void)cap; (void)va; (void)vb; (void)is_post;
    return 0;
#endif
}

/* 128-bit One-Way Hash for constant comparisons:
 *   Family 0: Custom-IV 64-round Davies-Meyer SHA-256
 *   Family 1: Custom-IV 12-round BLAKE2s-256 (custom sigma perm + col rot, truncated 128-bit)
 *   Family 2: Custom-IV 20-round ChaCha/ARX Davies-Meyer (custom rotation triple, 128-bit)
 * Wrapped with custom pre-mix and post-mix rounds (FIR_VAR_MIX_N). */
FIR_SM_MAYBE_UNUSED
static void fir_synth_owh128_u64(uint64_t x, uint64_t salt, uint64_t *out_lo, uint64_t *out_hi) {
    fir_synth_mix_apply_host(&x, &salt, 0);
    uint64_t lo = 0ULL, hi = 0ULL;
#if FIR_VAR_HASH_FAMILY == 1
    {
        static const int perm[10] = {
            FIR_VAR_B2S_PERM0, FIR_VAR_B2S_PERM1, FIR_VAR_B2S_PERM2, FIR_VAR_B2S_PERM3, FIR_VAR_B2S_PERM4,
            FIR_VAR_B2S_PERM5, FIR_VAR_B2S_PERM6, FIR_VAR_B2S_PERM7, FIR_VAR_B2S_PERM8, FIR_VAR_B2S_PERM9
        };
        uint32_t iv[8] = {
            (uint32_t)FIR_SYNTH_OWH_IV0, (uint32_t)FIR_SYNTH_OWH_IV1,
            (uint32_t)FIR_SYNTH_OWH_IV2, (uint32_t)FIR_SYNTH_OWH_IV3,
            (uint32_t)FIR_SYNTH_OWH_IV4, (uint32_t)FIR_SYNTH_OWH_IV5,
            (uint32_t)FIR_SYNTH_OWH_IV6, (uint32_t)FIR_SYNTH_OWH_IV7
        };
        uint32_t km = (uint32_t)FIR_SYNTH_OWH_KMASK;
        if (km == 0u) km = 0x9E3779B9u;
        uint32_t m[16];
        m[0] = (uint32_t)x;
        m[1] = (uint32_t)(x >> 32);
        m[2] = (uint32_t)salt;
        m[3] = (uint32_t)(salt >> 32);
        m[4] = (uint32_t)FIR_SYNTH_OWH_K0;
        m[5] = (uint32_t)FIR_SYNTH_OWH_K1;
        m[6] = (uint32_t)FIR_SYNTH_OWH_K2;
        m[7] = (uint32_t)FIR_SYNTH_OWH_K3;
        for (int i = 0; i < 8; i++) m[8 + i] = m[4 + (i & 3)] ^ iv[i];
        uint32_t v[16];
        for (int i = 0; i < 8; i++) { v[i] = iv[i]; v[8 + i] = iv[i]; }
        v[0] ^= km;
        v[12] ^= 32u;
        v[14] ^= 0xFFFFFFFFu;
        #define _B2G(a, b, c, d, mx, my) do { \
            v[a] += v[b] + (mx); v[d] = fir_synth_rotr32(v[d] ^ v[a], 16u); \
            v[c] += v[d];        v[b] = fir_synth_rotr32(v[b] ^ v[c], 12u); \
            v[a] += v[b] + (my); v[d] = fir_synth_rotr32(v[d] ^ v[a], 8u);  \
            v[c] += v[d];        v[b] = fir_synth_rotr32(v[b] ^ v[c], 7u);  \
        } while (0)
        for (int r = 0; r < 12; r++) {
            const uint8_t *sr = fir_synth_b2s_sigma_base[perm[r % 10] % 10];
            unsigned cr = (unsigned)(FIR_VAR_B2S_COL_ROT) & 15u;
            _B2G(0, 4,  8, 12, m[sr[(0u + cr) & 15u]],  m[sr[(1u + cr) & 15u]]);
            _B2G(1, 5,  9, 13, m[sr[(2u + cr) & 15u]],  m[sr[(3u + cr) & 15u]]);
            _B2G(2, 6, 10, 14, m[sr[(4u + cr) & 15u]],  m[sr[(5u + cr) & 15u]]);
            _B2G(3, 7, 11, 15, m[sr[(6u + cr) & 15u]],  m[sr[(7u + cr) & 15u]]);
            _B2G(0, 5, 10, 15, m[sr[(8u + cr) & 15u]],  m[sr[(9u + cr) & 15u]]);
            _B2G(1, 6, 11, 12, m[sr[(10u + cr) & 15u]], m[sr[(11u + cr) & 15u]]);
            _B2G(2, 7,  8, 13, m[sr[(12u + cr) & 15u]], m[sr[(13u + cr) & 15u]]);
            _B2G(3, 4,  9, 14, m[sr[(14u + cr) & 15u]], m[sr[(15u + cr) & 15u]]);
        }
        #undef _B2G
        uint32_t h[8];
        for (int i = 0; i < 8; i++) h[i] = iv[i] ^ v[i] ^ v[8 + i];
        lo = ((uint64_t)(h[0] ^ h[4]) << 32) | (uint64_t)(h[1] ^ h[5]);
        hi = ((uint64_t)(h[2] ^ h[6]) << 32) | (uint64_t)(h[3] ^ h[7]);
    }
#elif FIR_VAR_HASH_FAMILY == 2
    {
        static const unsigned rot_sets[3][4] = {
            { 16u, 12u, 8u, 7u },
            { 13u, 11u, 9u, 7u },
            { 15u, 10u, 6u, 5u }
        };
        int rs = (int)(FIR_VAR_CHACHA_ROT_SET);
        if (rs < 0 || rs > 2) rs = 0;
        unsigned r0 = rot_sets[rs][0], r1 = rot_sets[rs][1], r2 = rot_sets[rs][2], r3 = rot_sets[rs][3];
        uint32_t km = (uint32_t)FIR_SYNTH_OWH_KMASK;
        if (km == 0u) km = 0x9E3779B9u;
        uint32_t init[16];
        init[0]  = (uint32_t)FIR_SYNTH_OWH_IV0 ^ km;
        init[1]  = (uint32_t)FIR_SYNTH_OWH_IV1 ^ km;
        init[2]  = (uint32_t)FIR_SYNTH_OWH_IV2 ^ km;
        init[3]  = (uint32_t)FIR_SYNTH_OWH_IV3 ^ km;
        init[4]  = (uint32_t)FIR_SYNTH_OWH_K0;
        init[5]  = (uint32_t)FIR_SYNTH_OWH_K1;
        init[6]  = (uint32_t)FIR_SYNTH_OWH_K2;
        init[7]  = (uint32_t)FIR_SYNTH_OWH_K3;
        init[8]  = (uint32_t)FIR_SYNTH_OWH_IV4;
        init[9]  = (uint32_t)FIR_SYNTH_OWH_IV5;
        init[10] = (uint32_t)FIR_SYNTH_OWH_IV6;
        init[11] = (uint32_t)FIR_SYNTH_OWH_IV7;
        init[12] = (uint32_t)x;
        init[13] = (uint32_t)(x >> 32);
        init[14] = (uint32_t)salt;
        init[15] = (uint32_t)(salt >> 32);
        uint32_t s[16];
        for (int i = 0; i < 16; i++) s[i] = init[i];
        #define _CQR(a, b, c, d) do { \
            s[a] += s[b]; s[d] ^= s[a]; s[d] = fir_synth_rotl32(s[d], r0); \
            s[c] += s[d]; s[b] ^= s[c]; s[b] = fir_synth_rotl32(s[b], r1); \
            s[a] += s[b]; s[d] ^= s[a]; s[d] = fir_synth_rotl32(s[d], r2); \
            s[c] += s[d]; s[b] ^= s[c]; s[b] = fir_synth_rotl32(s[b], r3); \
        } while (0)
        for (int r = 0; r < 10; r++) {
            _CQR(0, 4,  8, 12); _CQR(1, 5,  9, 13); _CQR(2, 6, 10, 14); _CQR(3, 7, 11, 15);
            _CQR(0, 5, 10, 15); _CQR(1, 6, 11, 12); _CQR(2, 7,  8, 13); _CQR(3, 4,  9, 14);
        }
        #undef _CQR
        for (int i = 0; i < 16; i++) s[i] += init[i];
        uint32_t w0 = s[0] ^ s[4] ^ s[8]  ^ s[12];
        uint32_t w1 = s[1] ^ s[5] ^ s[9]  ^ s[13];
        uint32_t w2 = s[2] ^ s[6] ^ s[10] ^ s[14];
        uint32_t w3 = s[3] ^ s[7] ^ s[11] ^ s[15];
        lo = ((uint64_t)w0 << 32) | (uint64_t)w1;
        hi = ((uint64_t)w2 << 32) | (uint64_t)w3;
    }
#else
    {
        uint32_t w[64];
        w[0] = (uint32_t)x;
        w[1] = (uint32_t)(x >> 32);
        w[2] = (uint32_t)salt;
        w[3] = (uint32_t)(salt >> 32);
        w[4] = (uint32_t)FIR_SYNTH_OWH_K0;
        w[5] = (uint32_t)FIR_SYNTH_OWH_K1;
        w[6] = (uint32_t)FIR_SYNTH_OWH_K2;
        w[7] = (uint32_t)FIR_SYNTH_OWH_K3;
        w[8] = 0x80000000u;
        w[9] = 0u; w[10] = 0u; w[11] = 0u; w[12] = 0u; w[13] = 0u; w[14] = 0u;
        w[15] = 256u;
        for (int i = 16; i < 64; i++) {
            uint32_t s0 = fir_synth_rotr32(w[i - 15], 7u) ^ fir_synth_rotr32(w[i - 15], 18u) ^ (w[i - 15] >> 3);
            uint32_t s1 = fir_synth_rotr32(w[i - 2], 17u) ^ fir_synth_rotr32(w[i - 2], 19u) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t h0 = (uint32_t)FIR_SYNTH_OWH_IV0;
        uint32_t h1 = (uint32_t)FIR_SYNTH_OWH_IV1;
        uint32_t h2 = (uint32_t)FIR_SYNTH_OWH_IV2;
        uint32_t h3 = (uint32_t)FIR_SYNTH_OWH_IV3;
        uint32_t h4 = (uint32_t)FIR_SYNTH_OWH_IV4;
        uint32_t h5 = (uint32_t)FIR_SYNTH_OWH_IV5;
        uint32_t h6 = (uint32_t)FIR_SYNTH_OWH_IV6;
        uint32_t h7 = (uint32_t)FIR_SYNTH_OWH_IV7;
        uint32_t a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
        for (int i = 0; i < 64; i++) {
            uint32_t S1 = fir_synth_rotr32(e, 6u) ^ fir_synth_rotr32(e, 11u) ^ fir_synth_rotr32(e, 25u);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t t1 = h + S1 + ch + fir_synth_owh_sha256_k[i] + w[i];
            uint32_t S0 = fir_synth_rotr32(a, 2u) ^ fir_synth_rotr32(a, 13u) ^ fir_synth_rotr32(a, 22u);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            h = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        h0 += a; h1 += b; h2 += c; h3 += d;
        h4 += e; h5 += f; h6 += g; h7 += h;
        lo = ((uint64_t)h0 << 32) | (uint64_t)h1;
        hi = ((uint64_t)h2 << 32) | (uint64_t)h3;
        (void)h4; (void)h5; (void)h6; (void)h7;
    }
#endif
    fir_synth_mix_apply_host(&lo, &hi, 1);
    *out_lo = lo;
    *out_hi = hi;
}

FIR_SM_MAYBE_UNUSED
static int fir_synth_format_owh_c(char *buf, size_t cap) {
    uint32_t kmask = (uint32_t)FIR_SYNTH_OWH_KMASK;
    if (kmask == 0u) kmask = 0x9E3779B9u;
    size_t pos = 0u;
    int n = snprintf(buf + pos, cap - pos,
        "#if defined(__GNUC__) || defined(__clang__)\n"
        "_FV_UNUSED static __attribute__((noinline)) void _fv_owh128(\n"
        "#else\n"
        "_FV_UNUSED static void _fv_owh128(\n"
        "#endif\n"
        "    uint64_t x, uint64_t salt, uint64_t *out_lo, uint64_t *out_hi\n"
        ") {\n");
    if (n < 0 || (size_t)n >= cap - pos) return -1;
    pos += (size_t)n;

    n = fir_synth_format_mix_c(buf + pos, cap - pos, "x", "salt", 0);
    if (n < 0 || (size_t)n >= cap - pos) return -1;
    pos += (size_t)n;

#if FIR_VAR_HASH_FAMILY == 1
    {
        static const int perm[10] = {
            FIR_VAR_B2S_PERM0, FIR_VAR_B2S_PERM1, FIR_VAR_B2S_PERM2, FIR_VAR_B2S_PERM3, FIR_VAR_B2S_PERM4,
            FIR_VAR_B2S_PERM5, FIR_VAR_B2S_PERM6, FIR_VAR_B2S_PERM7, FIR_VAR_B2S_PERM8, FIR_VAR_B2S_PERM9
        };
        unsigned cr = (unsigned)(FIR_VAR_B2S_COL_ROT) & 15u;
        n = snprintf(buf + pos, cap - pos, "    static const uint8_t _bs[12][16] = {\n");
        if (n < 0 || (size_t)n >= cap - pos) return -1;
        pos += (size_t)n;
        for (int r = 0; r < 12; r++) {
            const uint8_t *sr = fir_synth_b2s_sigma_base[perm[r % 10] % 10];
            n = snprintf(buf + pos, cap - pos, "        {");
            if (n < 0 || (size_t)n >= cap - pos) return -1;
            pos += (size_t)n;
            for (unsigned c = 0u; c < 16u; c++) {
                n = snprintf(buf + pos, cap - pos, "%u%s",
                             (unsigned)sr[(c + cr) & 15u], (c == 15u) ? "" : ",");
                if (n < 0 || (size_t)n >= cap - pos) return -1;
                pos += (size_t)n;
            }
            n = snprintf(buf + pos, cap - pos, "}%s\n", (r == 11) ? "" : ",");
            if (n < 0 || (size_t)n >= cap - pos) return -1;
            pos += (size_t)n;
        }
        n = snprintf(buf + pos, cap - pos,
            "    };\n"
            "    uint32_t _iv[8] = { 0x%08xu, 0x%08xu, 0x%08xu, 0x%08xu, 0x%08xu, 0x%08xu, 0x%08xu, 0x%08xu };\n"
            "    uint32_t _km = 0x%08xu;\n"
            "#if defined(__GNUC__) || defined(__clang__)\n"
            "    __asm__(\"\" : \"+r\"(_km));\n"
            "#endif\n"
            "    uint32_t _m[16];\n"
            "    _m[0] = (uint32_t)x; _m[1] = (uint32_t)(x >> 32);\n"
            "    _m[2] = (uint32_t)salt; _m[3] = (uint32_t)(salt >> 32);\n"
            "    _m[4] = 0x%08xu; _m[5] = 0x%08xu; _m[6] = 0x%08xu; _m[7] = 0x%08xu;\n"
            "    for (int i = 0; i < 8; i++) _m[8 + i] = _m[4 + (i & 3)] ^ _iv[i];\n"
            "    uint32_t _v[16];\n"
            "    for (int i = 0; i < 8; i++) { _v[i] = _iv[i]; _v[8 + i] = _iv[i]; }\n"
            "    _v[0] ^= _km; _v[12] ^= 32u; _v[14] ^= 0xFFFFFFFFu;\n"
            "    #define _BG(a,b,c,d,mx,my) do { \\\n"
            "        _v[a] += _v[b] + (mx); _v[d] = ((_v[d]^_v[a])>>16)|((_v[d]^_v[a])<<16); \\\n"
            "        _v[c] += _v[d]; _v[b] = ((_v[b]^_v[c])>>12)|((_v[b]^_v[c])<<20); \\\n"
            "        _v[a] += _v[b] + (my); _v[d] = ((_v[d]^_v[a])>>8)|((_v[d]^_v[a])<<24); \\\n"
            "        _v[c] += _v[d]; _v[b] = ((_v[b]^_v[c])>>7)|((_v[b]^_v[c])<<25); \\\n"
            "    } while (0)\n"
            "    for (int r = 0; r < 12; r++) {\n"
            "        _BG(0,4, 8,12,_m[_bs[r][0]], _m[_bs[r][1]]); _BG(1,5, 9,13,_m[_bs[r][2]], _m[_bs[r][3]]);\n"
            "        _BG(2,6,10,14,_m[_bs[r][4]], _m[_bs[r][5]]); _BG(3,7,11,15,_m[_bs[r][6]], _m[_bs[r][7]]);\n"
            "        _BG(0,5,10,15,_m[_bs[r][8]], _m[_bs[r][9]]); _BG(1,6,11,12,_m[_bs[r][10]],_m[_bs[r][11]]);\n"
            "        _BG(2,7, 8,13,_m[_bs[r][12]],_m[_bs[r][13]]); _BG(3,4, 9,14,_m[_bs[r][14]],_m[_bs[r][15]]);\n"
            "    }\n"
            "    #undef _BG\n"
            "    uint32_t _h[8];\n"
            "    for (int i = 0; i < 8; i++) _h[i] = _iv[i] ^ _v[i] ^ _v[8 + i];\n"
            "    uint64_t _olo = ((uint64_t)(_h[0] ^ _h[4]) << 32) | (uint64_t)(_h[1] ^ _h[5]);\n"
            "    uint64_t _ohi = ((uint64_t)(_h[2] ^ _h[6]) << 32) | (uint64_t)(_h[3] ^ _h[7]);\n",
            (uint32_t)FIR_SYNTH_OWH_IV0, (uint32_t)FIR_SYNTH_OWH_IV1,
            (uint32_t)FIR_SYNTH_OWH_IV2, (uint32_t)FIR_SYNTH_OWH_IV3,
            (uint32_t)FIR_SYNTH_OWH_IV4, (uint32_t)FIR_SYNTH_OWH_IV5,
            (uint32_t)FIR_SYNTH_OWH_IV6, (uint32_t)FIR_SYNTH_OWH_IV7,
            kmask,
            (uint32_t)FIR_SYNTH_OWH_K0, (uint32_t)FIR_SYNTH_OWH_K1,
            (uint32_t)FIR_SYNTH_OWH_K2, (uint32_t)FIR_SYNTH_OWH_K3);
        if (n < 0 || (size_t)n >= cap - pos) return -1;
        pos += (size_t)n;
    }
#elif FIR_VAR_HASH_FAMILY == 2
    {
        static const unsigned rot_sets[3][4] = {
            { 16u, 12u, 8u, 7u },
            { 13u, 11u, 9u, 7u },
            { 15u, 10u, 6u, 5u }
        };
        int rs = (int)(FIR_VAR_CHACHA_ROT_SET);
        if (rs < 0 || rs > 2) rs = 0;
        unsigned r0 = rot_sets[rs][0], r1 = rot_sets[rs][1], r2 = rot_sets[rs][2], r3 = rot_sets[rs][3];
        n = snprintf(buf + pos, cap - pos,
            "    uint32_t _km = 0x%08xu;\n"
            "#if defined(__GNUC__) || defined(__clang__)\n"
            "    __asm__(\"\" : \"+r\"(_km));\n"
            "#endif\n"
            "    uint32_t _in[16] = {\n"
            "        0x%08xu ^ _km, 0x%08xu ^ _km, 0x%08xu ^ _km, 0x%08xu ^ _km,\n"
            "        0x%08xu, 0x%08xu, 0x%08xu, 0x%08xu,\n"
            "        0x%08xu, 0x%08xu, 0x%08xu, 0x%08xu,\n"
            "        (uint32_t)x, (uint32_t)(x >> 32), (uint32_t)salt, (uint32_t)(salt >> 32)\n"
            "    };\n"
            "    uint32_t _s[16];\n"
            "    for (int i = 0; i < 16; i++) _s[i] = _in[i];\n"
            "    #define _CQ(a,b,c,d) do { \\\n"
            "        _s[a] += _s[b]; _s[d] ^= _s[a]; _s[d] = (_s[d]<<%uu)|(_s[d]>>%uu); \\\n"
            "        _s[c] += _s[d]; _s[b] ^= _s[c]; _s[b] = (_s[b]<<%uu)|(_s[b]>>%uu); \\\n"
            "        _s[a] += _s[b]; _s[d] ^= _s[a]; _s[d] = (_s[d]<<%uu)|(_s[d]>>%uu); \\\n"
            "        _s[c] += _s[d]; _s[b] ^= _s[c]; _s[b] = (_s[b]<<%uu)|(_s[b]>>%uu); \\\n"
            "    } while (0)\n"
            "    for (int r = 0; r < 10; r++) {\n"
            "        _CQ(0,4, 8,12); _CQ(1,5, 9,13); _CQ(2,6,10,14); _CQ(3,7,11,15);\n"
            "        _CQ(0,5,10,15); _CQ(1,6,11,12); _CQ(2,7, 8,13); _CQ(3,4, 9,14);\n"
            "    }\n"
            "    #undef _CQ\n"
            "    for (int i = 0; i < 16; i++) _s[i] += _in[i];\n"
            "    uint32_t _w0 = _s[0] ^ _s[4] ^ _s[8]  ^ _s[12];\n"
            "    uint32_t _w1 = _s[1] ^ _s[5] ^ _s[9]  ^ _s[13];\n"
            "    uint32_t _w2 = _s[2] ^ _s[6] ^ _s[10] ^ _s[14];\n"
            "    uint32_t _w3 = _s[3] ^ _s[7] ^ _s[11] ^ _s[15];\n"
            "    uint64_t _olo = ((uint64_t)_w0 << 32) | (uint64_t)_w1;\n"
            "    uint64_t _ohi = ((uint64_t)_w2 << 32) | (uint64_t)_w3;\n",
            kmask,
            (uint32_t)FIR_SYNTH_OWH_IV0, (uint32_t)FIR_SYNTH_OWH_IV1,
            (uint32_t)FIR_SYNTH_OWH_IV2, (uint32_t)FIR_SYNTH_OWH_IV3,
            (uint32_t)FIR_SYNTH_OWH_K0, (uint32_t)FIR_SYNTH_OWH_K1,
            (uint32_t)FIR_SYNTH_OWH_K2, (uint32_t)FIR_SYNTH_OWH_K3,
            (uint32_t)FIR_SYNTH_OWH_IV4, (uint32_t)FIR_SYNTH_OWH_IV5,
            (uint32_t)FIR_SYNTH_OWH_IV6, (uint32_t)FIR_SYNTH_OWH_IV7,
            r0, 32u - r0, r1, 32u - r1, r2, 32u - r2, r3, 32u - r3);
        if (n < 0 || (size_t)n >= cap - pos) return -1;
        pos += (size_t)n;
    }
#else
    {
        n = snprintf(buf + pos, cap - pos, "    static const uint32_t _ok[64] = {\n");
        if (n < 0 || (size_t)n >= cap - pos) return -1;
        pos += (size_t)n;
        for (int i = 0; i < 64; i++) {
            uint32_t mk = fir_synth_owh_sha256_k[i] ^ kmask;
            if ((i & 7) == 0) {
                n = snprintf(buf + pos, cap - pos, "        ");
                if (n < 0 || (size_t)n >= cap - pos) return -1;
                pos += (size_t)n;
            }
            n = snprintf(buf + pos, cap - pos, "0x%08xu%s",
                         mk, (i == 63) ? "\n" : (((i & 7) == 7) ? ",\n" : ", "));
            if (n < 0 || (size_t)n >= cap - pos) return -1;
            pos += (size_t)n;
        }
        n = snprintf(buf + pos, cap - pos,
            "    };\n"
            "    uint32_t _km = 0x%08xu;\n"
            "#if defined(__GNUC__) || defined(__clang__)\n"
            "    __asm__(\"\" : \"+r\"(_km));\n"
            "#endif\n"
            "    uint32_t w[64];\n"
            "    w[0] = (uint32_t)x;\n"
            "    w[1] = (uint32_t)(x >> 32);\n"
            "    w[2] = (uint32_t)salt;\n"
            "    w[3] = (uint32_t)(salt >> 32);\n"
            "    w[4] = 0x%08xu; w[5] = 0x%08xu; w[6] = 0x%08xu; w[7] = 0x%08xu;\n"
            "    w[8] = 0x80000000u;\n"
            "    w[9] = 0u; w[10] = 0u; w[11] = 0u; w[12] = 0u; w[13] = 0u; w[14] = 0u;\n"
            "    w[15] = 256u;\n"
            "    for (int i = 16; i < 64; i++) {\n"
            "        uint32_t s0 = ((w[i-15] >> 7) | (w[i-15] << 25)) ^ ((w[i-15] >> 18) | (w[i-15] << 14)) ^ (w[i-15] >> 3);\n"
            "        uint32_t s1 = ((w[i-2] >> 17) | (w[i-2] << 15)) ^ ((w[i-2] >> 19) | (w[i-2] << 13)) ^ (w[i-2] >> 10);\n"
            "        w[i] = w[i-16] + s0 + w[i-7] + s1;\n"
            "    }\n"
            "    uint32_t h0 = 0x%08xu, h1 = 0x%08xu, h2 = 0x%08xu, h3 = 0x%08xu;\n"
            "    uint32_t h4 = 0x%08xu, h5 = 0x%08xu, h6 = 0x%08xu, h7 = 0x%08xu;\n"
            "    uint32_t a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;\n"
            "    for (int i = 0; i < 64; i++) {\n"
            "        uint32_t S1 = ((e >> 6) | (e << 26)) ^ ((e >> 11) | (e << 21)) ^ ((e >> 25) | (e << 7));\n"
            "        uint32_t ch = (e & f) ^ ((~e) & g);\n"
            "        uint32_t t1 = h + S1 + ch + (_ok[i] ^ _km) + w[i];\n"
            "        uint32_t S0 = ((a >> 2) | (a << 30)) ^ ((a >> 13) | (a << 19)) ^ ((a >> 22) | (a << 10));\n"
            "        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);\n"
            "        uint32_t t2 = S0 + maj;\n"
            "        h = g; g = f; f = e; e = d + t1;\n"
            "        d = c; c = b; b = a; a = t1 + t2;\n"
            "    }\n"
            "    h0 += a; h1 += b; h2 += c; h3 += d;\n"
            "    h4 += e; h5 += f; h6 += g; h7 += h;\n"
            "    uint64_t _olo = ((uint64_t)h0 << 32) | (uint64_t)h1;\n"
            "    uint64_t _ohi = ((uint64_t)h2 << 32) | (uint64_t)h3;\n"
            "    (void)h4; (void)h5; (void)h6; (void)h7;\n",
            kmask,
            (uint32_t)FIR_SYNTH_OWH_K0, (uint32_t)FIR_SYNTH_OWH_K1,
            (uint32_t)FIR_SYNTH_OWH_K2, (uint32_t)FIR_SYNTH_OWH_K3,
            (uint32_t)FIR_SYNTH_OWH_IV0, (uint32_t)FIR_SYNTH_OWH_IV1,
            (uint32_t)FIR_SYNTH_OWH_IV2, (uint32_t)FIR_SYNTH_OWH_IV3,
            (uint32_t)FIR_SYNTH_OWH_IV4, (uint32_t)FIR_SYNTH_OWH_IV5,
            (uint32_t)FIR_SYNTH_OWH_IV6, (uint32_t)FIR_SYNTH_OWH_IV7);
        if (n < 0 || (size_t)n >= cap - pos) return -1;
        pos += (size_t)n;
    }
#endif

    n = fir_synth_format_mix_c(buf + pos, cap - pos, "_olo", "_ohi", 1);
    if (n < 0 || (size_t)n >= cap - pos) return -1;
    pos += (size_t)n;

    n = snprintf(buf + pos, cap - pos,
        "    *out_lo = _olo;\n"
        "    *out_hi = _ohi;\n"
        "}\n");
    if (n < 0 || (size_t)n >= cap - pos) return -1;
    pos += (size_t)n;
    return (int)pos;
}
FIR_SM_MAYBE_UNUSED
static uint64_t fir_poly_vm_enc_u64(const FirPolyVmFnCtx *fctx, uint64_t v) {
    uint64_t u = v * fctx->aff_a + fctx->aff_b;
    return fir_synth_wrap_u64(u, fctx->enc_xmask);
}

FIR_SM_MAYBE_UNUSED
static uint64_t fir_poly_vm_dec_u64(const FirPolyVmFnCtx *fctx, uint64_t e) {
    return (fir_synth_unwrap_u64(e, fctx->enc_xmask) - fctx->aff_b) * fctx->aff_a_inv;
}

FIR_SM_MAYBE_UNUSED
static inline uint8_t fir_poly_vm_v4_ks_byte(uint64_t ks0,
                                             uint64_t ks1,
                                             size_t pos) {
    uint64_t lo = (uint64_t)(pos & 255u);
    uint64_t hi = (uint64_t)(pos >> 8);
#if FIR_FORGE_KS_FAMILY == 1
    uint8_t kp = (uint8_t)((fir_poly_vm_rotr64(ks0 ^ (lo * ks1), (unsigned)(FIR_FORGE_KS_ROT)) >> 16) + (lo * (uint64_t)(FIR_FORGE_KS_C1)));
    uint8_t pg = (uint8_t)((hi * (uint64_t)(FIR_FORGE_KS_C2)) ^ (hi >> 3));
#elif FIR_FORGE_KS_FAMILY == 2
    uint8_t kp = (uint8_t)((fir_poly_vm_rotl64(ks0 - (lo * ks1), (unsigned)(FIR_FORGE_KS_ROT)) >> 24) ^ ((lo * (uint64_t)(FIR_FORGE_KS_C1)) + (lo >> 2)));
    uint8_t pg = (uint8_t)((hi * (uint64_t)(FIR_FORGE_KS_C2)) + ((hi & 15ULL) * 3ULL));
#elif FIR_FORGE_KS_FAMILY == 3
    uint8_t kp = (uint8_t)((((ks0 ^ (lo * (uint64_t)(FIR_FORGE_KS_C1))) * ks1 + (lo * 0x101ULL)) >> 32) ^ (lo * (uint64_t)(FIR_FORGE_KS_C2)));
    uint8_t pg = (uint8_t)((hi * (uint64_t)(FIR_FORGE_KS_C1)) ^ (hi * hi));
#else
    uint8_t kp = (uint8_t)((((ks0 + lo * ks1) >> 24) ^ (lo * (uint64_t)(FIR_FORGE_KS_C1))));
    uint8_t pg = (uint8_t)(hi * (uint64_t)(FIR_FORGE_KS_C2));
#endif
#if FIR_FORGE_PROFILE_ACTIVE
#if FIR_SYNTH_KS_OP == 1
    kp = (uint8_t)((kp + (uint8_t)((uint64_t)(FIR_SYNTH_KS_C3) & 0xFFu)) ^ (uint8_t)((lo * ((uint64_t)(FIR_SYNTH_KS_C3) >> 8)) >> (unsigned)(FIR_SYNTH_KS_SH)));
#elif FIR_SYNTH_KS_OP == 2
    kp = (uint8_t)((uint8_t)((kp << (unsigned)(FIR_SYNTH_KS_SH)) | (kp >> (8u - (unsigned)(FIR_SYNTH_KS_SH)))) ^ (uint8_t)((uint64_t)(FIR_SYNTH_KS_C3) & 0xFFu));
#elif FIR_SYNTH_KS_OP == 3
    kp = (uint8_t)((kp * (uint8_t)(((uint64_t)(FIR_SYNTH_KS_C3) & 0xFEu) | 1u)) ^ (uint8_t)(((uint64_t)(FIR_SYNTH_KS_C3) >> 8) & 0xFFu));
#else
    kp = (uint8_t)((kp ^ (uint8_t)((uint64_t)(FIR_SYNTH_KS_C3) & 0xFFu)) + (uint8_t)((lo * ((uint64_t)(FIR_SYNTH_KS_C3) >> 8)) >> (unsigned)(FIR_SYNTH_KS_SH)));
#endif
    pg = (uint8_t)(pg ^ (uint8_t)((hi * (((uint64_t)(FIR_SYNTH_KS_C3) >> 16) | 1ULL)) >> (unsigned)(FIR_SYNTH_KS_SH)));
#endif
    return (uint8_t)(kp ^ pg);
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
#if FIR_FORGE_PROFILE_ACTIVE
    {
        uint8_t forge_salt[32];
        const uint64_t fs[4] = {
            (uint64_t)FIR_FORGE_SALT_0,
            (uint64_t)FIR_FORGE_SALT_1,
            (uint64_t)FIR_FORGE_SALT_2,
            (uint64_t)FIR_FORGE_SALT_3
        };
        for (int i = 0; i < 4; i++) {
            for (int b = 0; b < 8; b++) {
                forge_salt[i * 8 + b] = (uint8_t)((fs[i] >> (b * 8)) & 0xFFu);
            }
        }
        uint8_t mmsg[24 + 32];
        memcpy(mmsg, "FORGE-VM-MASTER-V2\0", 19u);
        mmsg[19] = (uint8_t)(((FIR_FORGE_ENC_FAMILY & 3) << 6) |
                             ((FIR_FORGE_KS_FAMILY & 3) << 4) |
                             ((FIR_FORGE_MBA_FAMILY & 3) << 2) |
                             (FIR_FORGE_SEAL_FAMILY & 3));
        mmsg[20] = (uint8_t)(((FIR_SYNTH_WRAP_OP0 & 7) << 5) | ((FIR_SYNTH_WRAP_OP1 & 7) << 2) | (FIR_SYNTH_WRAP_OP2 & 3));
        mmsg[21] = (uint8_t)(((FIR_SYNTH_WRAP_OP3 & 7) << 5) | ((unsigned)(FIR_SYNTH_OWH_KMASK) & 0x1Fu));
        mmsg[22] = (uint8_t)(FIR_SYNTH_SUPER_MASK & 0xFFu);
        mmsg[23] = (uint8_t)(((FIR_SYNTH_OP_SWAP & 0x0Fu) << 4) | ((FIR_SYNTH_KS_OP & 3u) << 2) | (FIR_SYNTH_KS_SH & 3u));
#if FIR_VARIANT_ACTIVE
        mmsg[20] ^= (uint8_t)(((FIR_VAR_VM_TOPOLOGY & 3) << 6) | ((FIR_VAR_HASH_FAMILY & 3) << 4) | ((FIR_VAR_BC_FRAMING & 3) << 2) | (FIR_SYNTH_WRAP_N & 3));
        mmsg[21] ^= (uint8_t)((FIR_VAR_MIX_N & 15) | ((FIR_SYNTH_WRAP_OP4 & 7) << 4));
#endif
        memcpy(mmsg + 24u, seed32, 32u);
        fir_2fa_hmac_sha256(forge_salt, 32u, mmsg, sizeof(mmsg), ctx->master_seed);
        fir_2fa_memzero(forge_salt, sizeof(forge_salt));
        fir_2fa_memzero(mmsg, sizeof(mmsg));
    }
#else
    memcpy(ctx->master_seed, seed32, 32u);
#endif
    fir_2fa_sha256_ctx sc;
    fir_2fa_sha256_init(&sc);
    if (norm_src && norm_len > 0u) {
        fir_2fa_sha256_update(&sc, norm_src, norm_len);
    }
    fir_2fa_sha256_final(&sc, ctx->src_hash);

    uint8_t msg[11 + 32];
    memcpy(msg, "GLOB-VM-V4\0", 11u);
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
    memcpy(msg, "FN-VM-V4\0", 9u);
    memcpy(msg + 9u, gctx->src_hash, 32u);
    msg[41] = (uint8_t)(fn_id & 0xFFu);
    msg[42] = (uint8_t)((fn_id >> 8) & 0xFFu);
    msg[43] = (uint8_t)((fn_id >> 16) & 0xFFu);
    msg[44] = (uint8_t)((fn_id >> 24) & 0xFFu);
    fir_2fa_hmac_sha256(gctx->master_seed, 32u, msg, sizeof(msg), fctx->fn_key);

    uint64_t st = fir_poly_vm_seed_from_bytes(fctx->fn_key);
    fctx->ks_seed   = fir_poly_splitmix64(&st);
    fctx->ks_k1     = fir_poly_splitmix64(&st) | 1ULL;
    fctx->ks_rot    = 1u + (unsigned)(fir_poly_splitmix64(&st) % 63u);
    fctx->pos_p1    = fir_poly_splitmix64(&st) | 1ULL;
    fctx->pos_p2    = fir_poly_splitmix64(&st);
    fctx->pos_p3    = fir_poly_splitmix64(&st) | 1ULL;
    fctx->aff_a     = fir_poly_splitmix64(&st) | 1ULL;
    if (fctx->aff_a == 1ULL || fctx->aff_a == 0xFFFFFFFFFFFFFFFFULL) {
        fctx->aff_a ^= 0xA5A5A5A5A5A5A5A4ULL;
    }
    fctx->aff_a_inv = fir_poly_vm_inv64(fctx->aff_a);
    fctx->aff_b     = fir_poly_splitmix64(&st);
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
#if FIR_FORGE_PROFILE_ACTIVE
    fctx->enc_xmask = (uint64_t)FIR_FORGE_ENC_XMASK ^ fir_poly_splitmix64(&st);
    if (fctx->enc_xmask == 0ULL) fctx->enc_xmask = 0xA55AA55A5AA55AA5ULL;
#else
    fctx->enc_xmask = 0ULL;
#endif
}

FIR_SM_MAYBE_UNUSED
static void fir_poly_vm_fn_crypt(const FirPolyVmFnCtx *fctx, uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        buf[i] ^= fir_poly_vm_v4_ks_byte(fctx->ks_seed, fctx->ks_k1, i);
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
