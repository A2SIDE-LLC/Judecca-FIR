/*
 * fir_sym_dict.c — Neutral, user-supplied internal symbol dictionary remapper
 * (--sym-dict <dict_file>).
 *
 * Rewrites declared internal function names (excluding entrypoints & stdlib
 * prefixes) to 1:1 identifiers derived from user-supplied dictionary words,
 * preserving comments, string literals, and runtime behavior 100%.
 */
#ifndef FIR_SYM_DICT_C_INCLUDED
#define FIR_SYM_DICT_C_INCLUDED

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include <ctype.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif

#define FIR_SYMDICT_MAX_WORDS 256
#define FIR_SYMDICT_MAX_MAP   256
#define FIR_SYMDICT_WORD_LEN  48
#define FIR_SYMDICT_MAX_FILE  (2 * 1024 * 1024)

static int fir_sd_is_ident_start(unsigned char c) {
    return isalpha(c) || c == '_';
}
static int fir_sd_is_ident_cont(unsigned char c) {
    return isalnum(c) || c == '_';
}

static uint32_t fir_sd_fnv32(const char *s, size_t n) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; i++) {
        h ^= (unsigned char)s[i];
        h *= 16777619u;
    }
    return h;
}

static int fir_sd_is_reserved(const char *name) {
    if (strcmp(name, "main") == 0 ||
        strcmp(name, "fir_entry") == 0 ||
        strcmp(name, "fir_frame") == 0 ||
        strcmp(name, "fir_forge_id") == 0 ||
        strcmp(name, "fir_shield_exec") == 0 ||
        strcmp(name, "prv_entry") == 0 ||
        strcmp(name, "prv_frame") == 0 ||
        strcmp(name, "prv_forge_id") == 0 ||
        strcmp(name, "prv_shield_exec") == 0) {
        return 1;
    }
    if (strncmp(name, "fir_", 4) == 0 ||
        strncmp(name, "prv_", 4) == 0 ||
        strncmp(name, "web_", 4) == 0 ||
        strncmp(name, "ffi_", 4) == 0 ||
        strncmp(name, "vk_", 3) == 0 ||
        strncmp(name, "vk3d_", 5) == 0 ||
        strncmp(name, "gl3d_", 5) == 0) {
        return 1;
    }
    return 0;
}

static char *fir_sd_read_file(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long sz = ftell(f);
    if (sz < 0 || sz > FIR_SYMDICT_MAX_FILE) { fclose(f); return NULL; }
    rewind(f);
    char *buf = (char *)malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return NULL; }
    size_t rd = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    buf[rd] = '\0';
    *out_len = rd;
    return buf;
}

static int fir_sd_load_words(const char *dict_path, char words[FIR_SYMDICT_MAX_WORDS][FIR_SYMDICT_WORD_LEN]) {
    size_t dlen = 0;
    char *dbuf = fir_sd_read_file(dict_path, &dlen);
    if (!dbuf) return -1;
    int count = 0;
    size_t i = 0;
    while (i < dlen && count < FIR_SYMDICT_MAX_WORDS) {
        while (i < dlen && (dbuf[i] == '\r' || dbuf[i] == '\n' || dbuf[i] == ' ' || dbuf[i] == '\t')) i++;
        if (i >= dlen) break;
        size_t start = i;
        while (i < dlen && dbuf[i] != '\r' && dbuf[i] != '\n') i++;
        /* Sanitize line into a clean C/ELF identifier */
        char clean[FIR_SYMDICT_WORD_LEN];
        size_t cl = 0;
        for (size_t k = start; k < i && cl + 2 < FIR_SYMDICT_WORD_LEN; k++) {
            unsigned char ch = (unsigned char)dbuf[k];
            if (isalnum(ch) || ch == '_') {
                if (cl == 0 && isdigit(ch)) clean[cl++] = '_';
                clean[cl++] = (char)ch;
            } else if ((ch == ' ' || ch == '-' || ch == '.') && cl > 0 && clean[cl - 1] != '_') {
                clean[cl++] = '_';
            }
        }
        while (cl > 0 && clean[cl - 1] == '_') cl--;
        clean[cl] = '\0';
        if (cl > 0) {
            memcpy(words[count], clean, cl + 1);
            count++;
        }
    }
    free(dbuf);
    return count;
}

static int fir_sd_ident_exists_in_src(const char *src, size_t slen, const char *cand) {
    if (!src || !cand) return 0;
    size_t clen = strlen(cand);
    if (clen == 0 || clen > slen) return 0;
    for (size_t pos = 0; pos + clen <= slen; pos++) {
        if (src[pos] == cand[0] && memcmp(src + pos, cand, clen) == 0) {
            int left_ok = (pos == 0) || !fir_sd_is_ident_cont((unsigned char)src[pos - 1]);
            int right_ok = (pos + clen == slen) || !fir_sd_is_ident_cont((unsigned char)src[pos + clen]);
            if (left_ok && right_ok) return 1;
        }
    }
    return 0;
}

static int fir_sym_dict_rewrite_file(const char *in_path, const char *dict_path,
                                     char *out_tmp_path, size_t out_tmp_cap) {
    if (!in_path || !dict_path || !out_tmp_path || out_tmp_cap < 64) return -1;

    char words[FIR_SYMDICT_MAX_WORDS][FIR_SYMDICT_WORD_LEN];
    int nwords = fir_sd_load_words(dict_path, words);
    if (nwords <= 0) return -1;

    size_t slen = 0;
    char *src = fir_sd_read_file(in_path, &slen);
    if (!src) return -1;

    char orig_names[FIR_SYMDICT_MAX_MAP][64];
    char mapped_names[FIR_SYMDICT_MAX_MAP][80];
    int nmap = 0;

    /* Pass 1: collect internal fn/function declarations outside comments & strings */
    size_t i = 0;
    while (i < slen) {
        if (src[i] == '/' && i + 1 < slen && src[i + 1] == '/') {
            i += 2;
            while (i < slen && src[i] != '\n') i++;
            continue;
        }
        if (src[i] == '/' && i + 1 < slen && src[i + 1] == '*') {
            i += 2;
            while (i + 1 < slen && !(src[i] == '*' && src[i + 1] == '/')) i++;
            if (i + 1 < slen) i += 2;
            continue;
        }
        if (src[i] == '"' || src[i] == '\'') {
            char q = src[i++];
            while (i < slen && src[i] != q) {
                if (q == '\'' && (src[i] == '\n' || src[i] == '\r')) break;
                if (src[i] == '\\' && i + 1 < slen) {
                    if (q == '\'' && (src[i + 1] == '\n' || src[i + 1] == '\r')) { i++; break; }
                    i += 2;
                } else {
                    i++;
                }
            }
            if (i < slen && src[i] == q) i++;
            continue;
        }
        if (fir_sd_is_ident_start((unsigned char)src[i])) {
            size_t ts = i;
            while (i < slen && fir_sd_is_ident_cont((unsigned char)src[i])) i++;
            size_t tl = i - ts;
            if ((tl == 2 && memcmp(src + ts, "fn", 2) == 0) ||
                (tl == 8 && memcmp(src + ts, "function", 8) == 0)) {
                size_t j = i;
                while (j < slen && (src[j] == ' ' || src[j] == '\t')) j++;
                if (j < slen && fir_sd_is_ident_start((unsigned char)src[j])) {
                    size_t ns = j;
                    while (j < slen && fir_sd_is_ident_cont((unsigned char)src[j])) j++;
                    size_t nl = j - ns;
                    size_t k = j;
                    while (k < slen && (src[k] == ' ' || src[k] == '\t')) k++;
                    if (k < slen && src[k] == '(' && nl > 0 && nl < 63 && nmap < FIR_SYMDICT_MAX_MAP) {
                        char nm[64];
                        memcpy(nm, src + ns, nl);
                        nm[nl] = '\0';
                        if (!fir_sd_is_reserved(nm)) {
                            int dup = 0;
                            for (int m = 0; m < nmap; m++) {
                                if (strcmp(orig_names[m], nm) == 0) { dup = 1; break; }
                            }
                            if (!dup) {
                                uint32_t h = fir_sd_fnv32(nm, nl) & 0xFFFFu;
                                memcpy(orig_names[nmap], nm, nl + 1);
                                int salt_seq = 0;
                                for (;;) {
                                    if (salt_seq == 0) {
                                        snprintf(mapped_names[nmap], sizeof(mapped_names[nmap]),
                                                 "%s_%04x_%d", words[nmap % nwords], (unsigned)h, nmap);
                                    } else {
                                        uint32_t h2 = (h ^ ((uint32_t)salt_seq * 0x9e37u)) & 0xFFFFu;
                                        snprintf(mapped_names[nmap], sizeof(mapped_names[nmap]),
                                                 "%s_%04x_%d_%d",
                                                 words[(nmap + salt_seq) % nwords], (unsigned)h2, nmap, salt_seq);
                                    }
                                    int collision = fir_sd_is_reserved(mapped_names[nmap]) ||
                                                    fir_sd_ident_exists_in_src(src, slen, mapped_names[nmap]);
                                    if (!collision) {
                                        for (int prev = 0; prev < nmap; prev++) {
                                            if (strcmp(mapped_names[prev], mapped_names[nmap]) == 0) {
                                                collision = 1;
                                                break;
                                            }
                                        }
                                    }
                                    if (!collision) break;
                                    salt_seq++;
                                }
                                nmap++;
                            }
                        }
                    }
                }
            }
            continue;
        }
        i++;
    }

    /* Preserve original extension (.jds / .jud / .jjs) on temp output file */
    const char *base = strrchr(in_path, '/');
    base = base ? (base + 1) : in_path;
    const char *ext = strrchr(base, '.');
    if (!ext || strlen(ext) > 8) ext = ".jds";
    char dir_tmpl[] = "/tmp/judecca_symdict_XXXXXX";
    char *tdir = mkdtemp(dir_tmpl);
    if (!tdir) { free(src); return -1; }
    snprintf(out_tmp_path, out_tmp_cap, "%s/src%s", tdir, ext);

    int ofd = open(out_tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (ofd < 0) { rmdir(tdir); free(src); return -1; }
    FILE *out = fdopen(ofd, "wb");
    if (!out) { close(ofd); unlink(out_tmp_path); rmdir(tdir); free(src); return -1; }

    /* Pass 2: rewrite whole-identifier occurrences outside comments & strings */
    i = 0;
    while (i < slen) {
        if (src[i] == '/' && i + 1 < slen && src[i + 1] == '/') {
            size_t s0 = i;
            i += 2;
            while (i < slen && src[i] != '\n') i++;
            fwrite(src + s0, 1, i - s0, out);
            continue;
        }
        if (src[i] == '/' && i + 1 < slen && src[i + 1] == '*') {
            size_t s0 = i;
            i += 2;
            while (i + 1 < slen && !(src[i] == '*' && src[i + 1] == '/')) i++;
            if (i + 1 < slen) i += 2;
            fwrite(src + s0, 1, i - s0, out);
            continue;
        }
        if (src[i] == '"' || src[i] == '\'') {
            size_t s0 = i;
            char q = src[i++];
            while (i < slen && src[i] != q) {
                if (q == '\'' && (src[i] == '\n' || src[i] == '\r')) break;
                if (src[i] == '\\' && i + 1 < slen) {
                    if (q == '\'' && (src[i + 1] == '\n' || src[i + 1] == '\r')) { i++; break; }
                    i += 2;
                } else {
                    i++;
                }
            }
            if (i < slen && src[i] == q) i++;
            fwrite(src + s0, 1, i - s0, out);
            continue;
        }
        if (fir_sd_is_ident_start((unsigned char)src[i])) {
            size_t ts = i;
            while (i < slen && fir_sd_is_ident_cont((unsigned char)src[i])) i++;
            size_t tl = i - ts;
            int preceded_by_dot = (ts > 0 && src[ts - 1] == '.');
            int replaced = 0;
            if (!preceded_by_dot) {
                for (int m = 0; m < nmap; m++) {
                    if (strlen(orig_names[m]) == tl && memcmp(orig_names[m], src + ts, tl) == 0) {
                        fputs(mapped_names[m], out);
                        replaced = 1;
                        break;
                    }
                }
            }
            if (!replaced) fwrite(src + ts, 1, tl, out);
            continue;
        }
        fputc((unsigned char)src[i++], out);
    }

    fclose(out);
    free(src);
    return 0;
}

#endif /* FIR_SYM_DICT_C_INCLUDED */
