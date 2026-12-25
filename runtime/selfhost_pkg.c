/*
 * JUDECCA Zero-Rust Package Manager (`judecca-selfhost pkg`).
 *
 * Included by runtime/selfhost_driver.c (inside #ifndef JUDECCA_RUNTIME_ONLY).
 * Uses streaming SHA-256 (`fir_2fa_sha256_*`) for lockfiles (`version = 2`),
 * tarball `X-Judecca-Digest` headers, and `.users` token digests, and delegates
 * package-name validation & dependency-line parsing to `compiler-self/fir_pkg_self.jud`.
 */

extern void judecca_fn_pkg_validate_name(void) __attribute__((weak));
extern void judecca_fn_pkg_hash_bytes(void) __attribute__((weak));
extern void judecca_fn_pkg_hash_update(void) __attribute__((weak));
extern void judecca_fn_pkg_parse_dep_line(void) __attribute__((weak));

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/wait.h>
#include <time.h>

#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif
#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif

#define PKG_TAR_MAX_UNCOMPRESSED (64U * 1024U * 1024U)
#define PKG_TAR_MAX_ENTRIES      2048
#define PKG_MAX_USERS            4096
#define PKG_REGISTER_MAX_BODY    512U
#define PKG_SERVE_MAX_CLIENTS    128
#define PKG_SERVE_MAX_CHILDREN   PKG_SERVE_MAX_CLIENTS
#define PKG_SERVE_MAX_PER_IP     4
#define PKG_SERVE_MAX_PER_SUBNET 8
#define PKG_SERVE_HDR_TIMEOUT_S  2
#define PKG_SERVE_EVICT_IDLE_S   0.5

static int g_pkg_allow_unsigned = 0;
static int g_pkg_has_pin_pubkey = 0;
static char g_pkg_pin_pubkey[65] = {0};
static int g_pkg_has_pin_sha256 = 0;
static char g_pkg_pin_sha256[65] = {0};
static int g_pkg_require_pinned_key = 0;
static int g_pkg_last_fetch_pin_satisfied = 0;
static char g_pkg_last_fetch_archive_sha[65] = {0};

static void pkg_sha256_bytes(const uint8_t *data, size_t len, uint8_t out_digest[32]) {
    fir_2fa_sha256_ctx ctx;
    fir_2fa_sha256_init(&ctx);
    if (data && len > 0) fir_2fa_sha256_update(&ctx, data, len);
    fir_2fa_sha256_final(&ctx, out_digest);
}

static void pkg_sha256_hex(const uint8_t *data, size_t len, char out_hex[65]) {
    uint8_t digest[32];
    pkg_sha256_bytes(data, len, digest);
    fir_2fa_hex_encode(digest, sizeof(digest), out_hex, 65);
    fir_2fa_memzero(digest, sizeof(digest));
}

static int pkg_is_valid_hex_n(const char *s, size_t expected_len) {
    if (!s) return 0;
    size_t n = strlen(s);
    if (n != expected_len) return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        int ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!ok) return 0;
    }
    return 1;
}

static int pkg_is_valid_sha256_hex(const char *s) {
    return pkg_is_valid_hex_n(s, 64u);
}

static void pkg_normalize_hex64(const char *in, char out_lower[65]) {
    for (size_t i = 0; i < 64u; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c >= 'A' && c <= 'F') c = (unsigned char)(c - 'A' + 'a');
        out_lower[i] = (char)c;
    }
    out_lower[64] = '\0';
}

/* Constant-time comparison of two 64-hex SHA-256 strings via fir_2fa_ct_eq. */
static int pkg_ct_sha256_hex_eq(const char *a, const char *b) {
    if (!pkg_is_valid_sha256_hex(a) || !pkg_is_valid_sha256_hex(b)) return 0;
    char na[65], nb[65];
    pkg_normalize_hex64(a, na);
    pkg_normalize_hex64(b, nb);
    int eq = fir_2fa_ct_eq((const uint8_t *)na, (const uint8_t *)nb, 64u);
    fir_2fa_memzero(na, sizeof(na));
    fir_2fa_memzero(nb, sizeof(nb));
    return eq;
}

/* Constant-time secret token equality by comparing SHA-256(a) == SHA-256(b) via fir_2fa_ct_eq. */
static int pkg_ct_token_sha256_eq(const char *a, const char *b) {
    if (!a || !b || a[0] == '\0' || b[0] == '\0') return 0;
    uint8_t da[32], db[32];
    pkg_sha256_bytes((const uint8_t *)a, strlen(a), da);
    pkg_sha256_bytes((const uint8_t *)b, strlen(b), db);
    int eq = fir_2fa_ct_eq(da, db, 32u);
    fir_2fa_memzero(da, sizeof(da));
    fir_2fa_memzero(db, sizeof(db));
    return eq;
}

/* Validate relative path (no leading '/' or '-', no '\', no '..', no control chars). */
static int pkg_validate_rel_path(const char *p) {
    if (!p || p[0] == '\0') return 0;
    if (p[0] == '/' || p[0] == '\\' || p[0] == '-') return 0;
    size_t plen = strlen(p);
    if (plen >= 512u || p[plen - 1] == '/') return 0;
    const char *seg = p;
    for (const char *q = p; ; q++) {
        unsigned char c = (unsigned char)*q;
        if (c == '\0' || c == '/') {
            size_t slen = (size_t)(q - seg);
            if (slen == 0u) return 0;
            if (slen == 2u && seg[0] == '.' && seg[1] == '.') return 0;
            if (slen == 17u && memcmp(seg, ".judecca_packages", 17u) == 0) return 0;
            if (c == '\0') break;
            seg = q + 1;
        } else if (c == '\\' || c < 0x20u || c == 0x7fu) {
            return 0;
        }
    }
    return 1;
}

/* Ensure no intermediate directory component of a relative path is a symlink. */
static int pkg_check_rel_no_symlink_dirs(const char *rel_path) {
    char tmp[1024];
    size_t n = strlen(rel_path);
    if (n >= sizeof(tmp)) return -1;
    memcpy(tmp, rel_path, n + 1);
    for (size_t i = 0; i < n; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (tmp[0] != '\0' && strcmp(tmp, ".") != 0) {
                struct stat st;
                if (lstat(tmp, &st) != 0 || !S_ISDIR(st.st_mode)) return -1;
            }
            tmp[i] = '/';
        }
    }
    return 0;
}

/* Read an entire regular file using open(O_RDONLY | O_NOFOLLOW) + fstat(S_ISREG). */
static uint8_t *pkg_read_regular_nofollow(const char *path, size_t max_bytes, size_t *out_len) {
    if (out_len) *out_len = 0;
    if (!path || path[0] == '\0') return NULL;
    struct stat lst;
    if (lstat(path, &lst) != 0 || !S_ISREG(lst.st_mode)) return NULL;
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
        close(fd);
        return NULL;
    }
    uint64_t fsz = (uint64_t)st.st_size;
    if (fsz > (uint64_t)max_bytes) {
        close(fd);
        return NULL;
    }
    size_t target = (size_t)fsz;
    uint8_t *buf = (uint8_t *)malloc(target + 1u);
    if (!buf) {
        close(fd);
        return NULL;
    }
    size_t got = 0;
    while (got < target) {
        ssize_t r = read(fd, buf + got, target - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            free(buf);
            close(fd);
            return NULL;
        }
        if (r == 0) break;
        got += (size_t)r;
    }
    /* Reject if file grew concurrently past st_size */
    uint8_t extra_byte = 0;
    ssize_t extra_r = read(fd, &extra_byte, 1);
    close(fd);
    if (got != target || extra_r > 0) {
        free(buf);
        return NULL;
    }
    buf[got] = '\0';
    if (out_len) *out_len = got;
    return buf;
}

/* Atomically write a 0600 regular file via O_CREAT|O_EXCL|O_NOFOLLOW temp file + rename(),
 * refusing to clobber a symlink/non-regular file at final_path.
 */
static int pkg_write_atomic_0600(const char *final_path, const uint8_t *data, size_t len) {
    if (!final_path || final_path[0] == '\0' || (!data && len > 0)) return -1;
    struct stat dst_st;
    if (lstat(final_path, &dst_st) == 0 && !S_ISREG(dst_st.st_mode)) {
        return -1;
    }
    char dir_buf[4608];
    const char *slash = strrchr(final_path, '/');
    if (slash) {
        size_t dlen = (size_t)(slash - final_path);
        if (dlen == 0) {
            snprintf(dir_buf, sizeof(dir_buf), "/");
        } else if (dlen < sizeof(dir_buf)) {
            memcpy(dir_buf, final_path, dlen);
            dir_buf[dlen] = '\0';
        } else {
            return -1;
        }
    } else {
        snprintf(dir_buf, sizeof(dir_buf), ".");
    }
    struct stat dir_st;
    if (lstat(dir_buf, &dir_st) != 0 || !S_ISDIR(dir_st.st_mode)) {
        return -1;
    }

    uint8_t rnd[8];
    if (fir_2fa_urandom(rnd, sizeof(rnd)) != 0) return -1;
    char rhex[17];
    fir_2fa_hex_encode(rnd, sizeof(rnd), rhex, sizeof(rhex));

    char tmp_path[4800];
    int tn = snprintf(tmp_path, sizeof(tmp_path), "%s/.judecca_tmp_%d_%s",
                      dir_buf, (int)getpid(), rhex);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp_path)) return -1;

    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0) return -1;
    (void)fchmod(fd, 0600);

    size_t written = 0;
    while (written < len) {
        ssize_t w = write(fd, data + written, len - written);
        if (w < 0) {
            if (errno == EINTR) continue;
            close(fd);
            (void)unlink(tmp_path);
            return -1;
        }
        written += (size_t)w;
    }
    if (close(fd) != 0) {
        (void)unlink(tmp_path);
        return -1;
    }
    if (lstat(final_path, &dst_st) == 0 && !S_ISREG(dst_st.st_mode)) {
        (void)unlink(tmp_path);
        return -1;
    }
    if (rename(tmp_path, final_path) != 0) {
        (void)unlink(tmp_path);
        return -1;
    }
    return 0;
}

static double pkg_monotonic_sec(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0.0;
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

#define PKG_MAX_DEPS 128
#define PKG_HASH_CHUNK 32768

typedef struct {
    char name[128];
    char spec[1024];
} PkgEntry;

typedef struct {
    char name[128];
    char version[64];
    char entry[512];
    PkgEntry deps[PKG_MAX_DEPS];
    int dep_count;
} PkgManifest;

typedef struct {
    PkgEntry entries[PKG_MAX_DEPS];
    int count;
} PkgLock;

typedef struct {
    char **items;
    size_t len;
    size_t cap;
} PkgStrList;

static void pkg_strlist_init(PkgStrList *l) {
    l->items = NULL;
    l->len = 0;
    l->cap = 0;
}

static void pkg_strlist_push(PkgStrList *l, const char *s) {
    if (l->len + 1 > l->cap) {
        size_t ncap = l->cap == 0 ? 16 : l->cap * 2;
        char **ni = (char **)realloc(l->items, ncap * sizeof(char *));
        if (!ni) { perror("realloc"); exit(1); }
        l->items = ni;
        l->cap = ncap;
    }
    l->items[l->len++] = xstrndup(s, strlen(s));
}

static void pkg_strlist_free(PkgStrList *l) {
    for (size_t i = 0; i < l->len; i++) free(l->items[i]);
    free(l->items);
    l->items = NULL;
    l->len = 0;
    l->cap = 0;
}

static void pkg_copy_str(char *dst, size_t cap, const char *src) {
    if (cap == 0) return;
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static int pkg_cmp_strptr(const void *a, const void *b) {
    const char *sa = *(const char *const *)a;
    const char *sb = *(const char *const *)b;
    return strcmp(sa, sb);
}

static int pkg_ensure_jud_linked(void) {
    if (judecca_fn_pkg_validate_name == NULL ||
        judecca_fn_pkg_parse_dep_line == NULL) {
        fprintf(stderr, "E5000: pure-JUDECCA pkg module (fir_pkg_self) is not linked in this binary\n");
        return -1;
    }
    return 0;
}

static int pkg_validate_name_jud(const char *name) {
    if (!name) return 0;
    size_t len = strlen(name);
    if (len == 0 || len > 64) return 0;
    unsigned char c0 = (unsigned char)name[0];
    if (!((c0 >= 'a' && c0 <= 'z') || (c0 >= '0' && c0 <= '9'))) return 0;
    if (pkg_ensure_jud_linked() != 0) return 0;
    NativeMemoryContext ctx;
    ctx_init(&ctx);
    uint64_t ok = call_selfc_word((void *)judecca_fn_pkg_validate_name, &ctx, (const uint8_t *)name, len);
    ctx_destroy(&ctx);
    return ok == 1 ? 1 : 0;
}

static int pkg_parse_dep_line_jud(
    const char *line,
    size_t len,
    char *out_name,
    size_t name_cap,
    char *out_spec,
    size_t spec_cap
) {
    if (len == 0 || len > 4096) return 0;
    if (pkg_ensure_jud_linked() != 0) return 0;
    NativeMemoryContext ctx;
    ctx_init(&ctx);
    size_t res_len = 0;
    uint8_t *res = call_selfc_bytes((void *)judecca_fn_pkg_parse_dep_line, &ctx, (const uint8_t *)line, len, &res_len);
    ctx_destroy(&ctx);
    if (!res || res_len == 0) {
        free(res);
        return 0;
    }
    uint8_t *tab = (uint8_t *)memchr(res, '\t', res_len);
    if (!tab) {
        free(res);
        return 0;
    }
    size_t nlen = (size_t)(tab - res);
    size_t slen = res_len - nlen - 1;
    if (nlen == 0 || slen == 0 || nlen >= name_cap || slen >= spec_cap) {
        free(res);
        return 0;
    }
    memcpy(out_name, res, nlen);
    out_name[nlen] = '\0';
    memcpy(out_spec, tab + 1, slen);
    out_spec[slen] = '\0';
    free(res);
    return 1;
}

static int pkg_is_section_header(const char *line, size_t len, const char *sec_name) {
    size_t i = 0;
    while (i < len && (line[i] == ' ' || line[i] == '\t')) i++;
    size_t j = len;
    while (j > i && (line[j - 1] == ' ' || line[j - 1] == '\t' || line[j - 1] == '\r' || line[j - 1] == '\n')) j--;
    size_t slen = strlen(sec_name);
    if (j - i != slen + 2) return 0;
    return line[i] == '[' && line[j - 1] == ']' && memcmp(line + i + 1, sec_name, slen) == 0;
}

static int pkg_line_starts_section(const char *line, size_t len) {
    size_t i = 0;
    while (i < len && (line[i] == ' ' || line[i] == '\t')) i++;
    return (i < len && line[i] == '[');
}

static int pkg_manifest_load(const char *path, PkgManifest *m) {
    memset(m, 0, sizeof(*m));
    snprintf(m->name, sizeof(m->name), "judecca-app");
    snprintf(m->version, sizeof(m->version), "0.1.0");
    snprintf(m->entry, sizeof(m->entry), "src/main.jds");

    size_t len = 0;
    uint8_t *buf = pkg_read_regular_nofollow(path, 1024U * 1024U, &len);
    if (!buf) return -1;

    int section = 0; /* 0=none, 1=package, 2=dependencies, 3=other */
    size_t pos = 0;
    while (pos < len) {
        size_t start = pos;
        while (pos < len && buf[pos] != '\n') pos++;
        size_t line_len = pos - start;
        if (pos < len && buf[pos] == '\n') pos++;

        const char *line = (const char *)(buf + start);
        if (pkg_line_starts_section(line, line_len)) {
            if (pkg_is_section_header(line, line_len, "package")) section = 1;
            else if (pkg_is_section_header(line, line_len, "dependencies")) section = 2;
            else section = 3;
            continue;
        }
        char k[128], v[1024];
        if (!pkg_parse_dep_line_jud(line, line_len, k, sizeof(k), v, sizeof(v))) {
            continue;
        }
        if (section == 1) {
            if (strcmp(k, "name") == 0) pkg_copy_str(m->name, sizeof(m->name), v);
            else if (strcmp(k, "version") == 0) pkg_copy_str(m->version, sizeof(m->version), v);
            else if (strcmp(k, "entry") == 0) pkg_copy_str(m->entry, sizeof(m->entry), v);
        } else if (section == 2) {
            int found = -1;
            for (int i = 0; i < m->dep_count; i++) {
                if (strcmp(m->deps[i].name, k) == 0) { found = i; break; }
            }
            if (found >= 0) {
                snprintf(m->deps[found].spec, sizeof(m->deps[found].spec), "%s", v);
            } else if (m->dep_count < PKG_MAX_DEPS) {
                snprintf(m->deps[m->dep_count].name, sizeof(m->deps[m->dep_count].name), "%s", k);
                snprintf(m->deps[m->dep_count].spec, sizeof(m->deps[m->dep_count].spec), "%s", v);
                m->dep_count++;
            }
        }
    }
    free(buf);
    if (!pkg_validate_rel_path(m->entry)) {
        fprintf(stderr, "E5005: invalid package entry path '%s' in %s (must be relative, no '..', no leading '/' or '-')\n",
                m->entry, path);
        return -1;
    }
    return 0;
}

static int pkg_manifest_save(const char *path, const PkgManifest *m) {
    StrBuf sb;
    sb_init(&sb);
    sb_append_cstr(&sb, "[package]\n");
    sb_append_cstr(&sb, "name = \"");
    sb_append_cstr(&sb, m->name);
    sb_append_cstr(&sb, "\"\nversion = \"");
    sb_append_cstr(&sb, m->version);
    sb_append_cstr(&sb, "\"\nentry = \"");
    sb_append_cstr(&sb, m->entry);
    sb_append_cstr(&sb, "\"\n\n[dependencies]\n");
    for (int i = 0; i < m->dep_count; i++) {
        sb_append_cstr(&sb, m->deps[i].name);
        sb_append_cstr(&sb, " = \"");
        sb_append_cstr(&sb, m->deps[i].spec);
        sb_append_cstr(&sb, "\"\n");
    }
    int rc = write_entire_file(path, (const uint8_t *)sb.data, sb.len);
    free(sb.data);
    return rc;
}

static int pkg_lock_exists(const char *path) {
    struct stat st;
    return lstat(path, &st) == 0 && S_ISREG(st.st_mode);
}

static int pkg_lock_load(const char *path, PkgLock *lk) {
    memset(lk, 0, sizeof(*lk));
    struct stat lst;
    if (lstat(path, &lst) != 0) return -1;
    if (!S_ISREG(lst.st_mode)) {
        fprintf(stderr, "E5002: refusing non-regular lockfile '%s'\n", path);
        return -1;
    }
    size_t len = 0;
    uint8_t *buf = pkg_read_regular_nofollow(path, 1024U * 1024U, &len);
    if (!buf) return -1;

    int in_pkgs = 0;
    int saw_section = 0;
    int lock_version = 0;
    size_t pos = 0;
    while (pos < len) {
        size_t start = pos;
        while (pos < len && buf[pos] != '\n') pos++;
        size_t line_len = pos - start;
        if (pos < len && buf[pos] == '\n') pos++;

        const char *line = (const char *)(buf + start);
        if (pkg_line_starts_section(line, line_len)) {
            saw_section = 1;
            in_pkgs = pkg_is_section_header(line, line_len, "packages");
            continue;
        }
        if (!saw_section) {
            /* Parse top-level `version = 2` (unquoted or quoted) */
            size_t i = 0;
            while (i < line_len && (line[i] == ' ' || line[i] == '\t')) i++;
            if (i < line_len && line[i] != '#') {
                if (line_len - i >= 7 && strncmp(line + i, "version", 7) == 0) {
                    size_t j = i + 7;
                    while (j < line_len && (line[j] == ' ' || line[j] == '\t')) j++;
                    if (j < line_len && line[j] == '=') {
                        j++;
                        while (j < line_len && (line[j] == ' ' || line[j] == '\t' || line[j] == '"')) j++;
                        lock_version = atoi(line + j);
                    }
                }
            }
            continue;
        }
        if (!in_pkgs) continue;
        char k[128], v[1024];
        if (!pkg_parse_dep_line_jud(line, line_len, k, sizeof(k), v, sizeof(v))) {
            continue;
        }
        if (pkg_is_valid_hex_n(v, 16u)) {
            free(buf);
            fprintf(stderr,
                "E5002: legacy 16-hex FNV-1a v1 lockfile '%s' detected (entry '%s'); "
                "re-run `styx install --update-lock` to upgrade judecca.lock to SHA-256 v2\n",
                path, k);
            return -2;
        }
        if (!pkg_is_valid_sha256_hex(v)) {
            free(buf);
            fprintf(stderr, "E5002: invalid SHA-256 digest for '%s' in '%s'\n", k, path);
            return -1;
        }
        char norm[65];
        pkg_normalize_hex64(v, norm);
        int found = -1;
        for (int i = 0; i < lk->count; i++) {
            if (strcmp(lk->entries[i].name, k) == 0) { found = i; break; }
        }
        if (found >= 0) {
            snprintf(lk->entries[found].spec, sizeof(lk->entries[found].spec), "%s", norm);
        } else if (lk->count < PKG_MAX_DEPS) {
            snprintf(lk->entries[lk->count].name, sizeof(lk->entries[lk->count].name), "%s", k);
            snprintf(lk->entries[lk->count].spec, sizeof(lk->entries[lk->count].spec), "%s", norm);
            lk->count++;
        }
    }
    free(buf);
    if (lock_version == 1) {
        fprintf(stderr,
            "E5002: legacy v1 lockfile '%s' detected; "
            "re-run `styx install --update-lock` to upgrade judecca.lock to SHA-256 v2\n",
            path);
        return -2;
    }
    if (lock_version != 2) {
        fprintf(stderr, "E5002: unsupported or missing lockfile version in '%s' (expected version = 2)\n", path);
        return -1;
    }
    return 0;
}

static int pkg_lock_save(const char *path, const PkgLock *lk) {
    StrBuf sb;
    sb_init(&sb);
    sb_append_cstr(&sb, "# JUDECCA lockfile (auto-generated by judecca-selfhost pkg)\n");
    sb_append_cstr(&sb, "version = 2\n\n[packages]\n");
    for (int i = 0; i < lk->count; i++) {
        sb_append_cstr(&sb, lk->entries[i].name);
        sb_append_cstr(&sb, " = \"");
        sb_append_cstr(&sb, lk->entries[i].spec);
        sb_append_cstr(&sb, "\"\n");
    }
    int rc = pkg_write_atomic_0600(path, (const uint8_t *)sb.data, sb.len);
    free(sb.data);
    return rc;
}

static const char *pkg_lock_find(const PkgLock *lk, const char *name) {
    for (int i = 0; i < lk->count; i++) {
        if (strcmp(lk->entries[i].name, name) == 0) return lk->entries[i].spec;
    }
    return NULL;
}

static void pkg_lock_set(PkgLock *lk, const char *name, const char *digest) {
    for (int i = 0; i < lk->count; i++) {
        if (strcmp(lk->entries[i].name, name) == 0) {
            snprintf(lk->entries[i].spec, sizeof(lk->entries[i].spec), "%s", digest);
            return;
        }
    }
    if (lk->count < PKG_MAX_DEPS) {
        snprintf(lk->entries[lk->count].name, sizeof(lk->entries[lk->count].name), "%s", name);
        snprintf(lk->entries[lk->count].spec, sizeof(lk->entries[lk->count].spec), "%s", digest);
        lk->count++;
    }
}

static void pkg_lock_remove(PkgLock *lk, const char *name) {
    for (int i = 0; i < lk->count; i++) {
        if (strcmp(lk->entries[i].name, name) == 0) {
            for (int j = i; j + 1 < lk->count; j++) {
                lk->entries[j] = lk->entries[j + 1];
            }
            lk->count--;
            return;
        }
    }
}

static int pkg_skip_dir_entry(const char *dname) {
    return strcmp(dname, ".") == 0 ||
           strcmp(dname, "..") == 0 ||
           strcmp(dname, ".git") == 0 ||
           strcmp(dname, ".judecca_packages") == 0 ||
           strcmp(dname, "judecca.lock") == 0;
}

static int pkg_copy_dir_recursive_depth(const char *src_dir, const char *dst_dir, int depth) {
    if (depth > 32) return -1;
    struct stat sst;
    if (lstat(src_dir, &sst) != 0 || !S_ISDIR(sst.st_mode)) {
        fprintf(stderr, "E5004: refusing non-directory or symlink package source %s\n", src_dir);
        return -1;
    }
    if (cli_mkdir_p(dst_dir) != 0) {
        fprintf(stderr, "E5004: failed to create directory %s\n", dst_dir);
        return -1;
    }
    DIR *d = opendir(src_dir);
    if (!d) {
        fprintf(stderr, "E5004: failed to open directory %s: %s\n", src_dir, strerror(errno));
        return -1;
    }
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
        if (depth == 0 && pkg_skip_dir_entry(ent->d_name)) continue;
        if (strcmp(ent->d_name, ".judecca_packages") == 0) {
            fprintf(stderr, "E5004: rejected nested .judecca_packages inside %s\n", src_dir);
            closedir(d);
            return -1;
        }
        char src_child[4608];
        char dst_child[4608];
        int sn = snprintf(src_child, sizeof(src_child), "%s/%s", src_dir, ent->d_name);
        int dn = snprintf(dst_child, sizeof(dst_child), "%s/%s", dst_dir, ent->d_name);
        if (sn <= 0 || (size_t)sn >= sizeof(src_child) || dn <= 0 || (size_t)dn >= sizeof(dst_child)) {
            closedir(d);
            return -1;
        }

        struct stat st;
        if (lstat(src_child, &st) != 0) {
            closedir(d);
            return -1;
        }
        if (S_ISDIR(st.st_mode)) {
            if (pkg_copy_dir_recursive_depth(src_child, dst_child, depth + 1) != 0) {
                closedir(d);
                return -1;
            }
        } else if (S_ISREG(st.st_mode)) {
            size_t flen = 0;
            uint8_t *fbuf = pkg_read_regular_nofollow(src_child, PKG_TAR_MAX_UNCOMPRESSED, &flen);
            if (!fbuf) {
                closedir(d);
                return -1;
            }
            int wrc = pkg_write_atomic_0600(dst_child, fbuf, flen);
            free(fbuf);
            if (wrc != 0) {
                closedir(d);
                return -1;
            }
        } else {
            fprintf(stderr, "E5004: rejected non-regular file (symlink/FIFO/device) %s\n", src_child);
            closedir(d);
            return -1;
        }
    }
    closedir(d);
    return 0;
}

static int pkg_copy_dir_recursive(const char *src_dir, const char *dst_dir) {
    return pkg_copy_dir_recursive_depth(src_dir, dst_dir, 0);
}

/* Post-fetch tree audit: fail closed (-1) if any entry is not S_ISREG or S_ISDIR,
 * or if a nested `.judecca_packages` directory/file is present.
 */
static int pkg_reject_nonregular_tree_depth(const char *dir_path, int depth) {
    if (!dir_path || dir_path[0] == '\0' || depth > 32) return -1;
    struct stat root_st;
    if (lstat(dir_path, &root_st) != 0 || !S_ISDIR(root_st.st_mode)) {
        return -1;
    }
    DIR *d = opendir(dir_path);
    if (!d) return -1;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
        if (strcmp(ent->d_name, ".judecca_packages") == 0) {
            fprintf(stderr, "E5003: rejected nested .judecca_packages inside '%s'\n", dir_path);
            closedir(d);
            return -1;
        }
        char child[4608];
        int cn = snprintf(child, sizeof(child), "%s/%s", dir_path, ent->d_name);
        if (cn <= 0 || (size_t)cn >= sizeof(child)) {
            closedir(d);
            return -1;
        }
        struct stat st;
        if (lstat(child, &st) != 0) {
            closedir(d);
            return -1;
        }
        if (S_ISDIR(st.st_mode)) {
            if (pkg_reject_nonregular_tree_depth(child, depth + 1) != 0) {
                closedir(d);
                return -1;
            }
        } else if (!S_ISREG(st.st_mode)) {
            fprintf(stderr, "E5003: rejected non-regular entry (symlink/device/FIFO) '%s'\n", child);
            closedir(d);
            return -1;
        }
    }
    closedir(d);
    return 0;
}

static int pkg_reject_nonregular_tree(const char *dir_path) {
    return pkg_reject_nonregular_tree_depth(dir_path, 0);
}

static int pkg_collect_files_recursive_depth(
    const char *root_dir,
    const char *rel_prefix,
    PkgStrList *out,
    int depth
) {
    if (depth > 32) return -1;
    char cur_dir[4608];
    int cn;
    if (rel_prefix[0] == '\0') {
        cn = snprintf(cur_dir, sizeof(cur_dir), "%s", root_dir);
    } else {
        cn = snprintf(cur_dir, sizeof(cur_dir), "%s/%s", root_dir, rel_prefix);
    }
    if (cn <= 0 || (size_t)cn >= sizeof(cur_dir)) return -1;

    struct stat dir_st;
    if (lstat(cur_dir, &dir_st) != 0 || !S_ISDIR(dir_st.st_mode)) return -1;

    DIR *d = opendir(cur_dir);
    if (!d) return -1;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
        if (strcmp(ent->d_name, ".judecca_packages") == 0) {
            fprintf(stderr, "E5003: rejected nested .judecca_packages inside '%s'\n", cur_dir);
            closedir(d);
            return -1;
        }
        if (strcmp(ent->d_name, ".git") == 0 || strcmp(ent->d_name, "judecca.lock") == 0) {
            char chk[4864];
            int kn = snprintf(chk, sizeof(chk), "%s/%s", cur_dir, ent->d_name);
            struct stat kst;
            if (kn <= 0 || (size_t)kn >= sizeof(chk) || lstat(chk, &kst) != 0 ||
                (!S_ISREG(kst.st_mode) && !S_ISDIR(kst.st_mode))) {
                closedir(d);
                return -1;
            }
            if (depth == 0) continue;
        }

        char rel[4096];
        char full[8704];
        int rn;
        if (rel_prefix[0] == '\0') {
            rn = snprintf(rel, sizeof(rel), "%s", ent->d_name);
        } else {
            rn = snprintf(rel, sizeof(rel), "%s/%s", rel_prefix, ent->d_name);
        }
        if (rn <= 0 || (size_t)rn >= sizeof(rel)) {
            closedir(d);
            return -1;
        }
        int fn = snprintf(full, sizeof(full), "%s/%s", root_dir, rel);
        if (fn <= 0 || (size_t)fn >= sizeof(full)) {
            closedir(d);
            return -1;
        }

        struct stat st;
        if (lstat(full, &st) != 0) {
            closedir(d);
            return -1;
        }
        if (S_ISDIR(st.st_mode)) {
            if (pkg_collect_files_recursive_depth(root_dir, rel, out, depth + 1) != 0) {
                closedir(d);
                return -1;
            }
        } else if (S_ISREG(st.st_mode)) {
            pkg_strlist_push(out, rel);
        } else {
            fprintf(stderr, "E5003: rejected non-regular file (symlink/FIFO/device) '%s'\n", full);
            closedir(d);
            return -1;
        }
    }
    closedir(d);
    return 0;
}

static int pkg_collect_files_recursive(const char *root_dir, const char *rel_prefix, PkgStrList *out) {
    return pkg_collect_files_recursive_depth(root_dir, rel_prefix, out, 0);
}

/* Streaming SHA-256 directory digest (judecca.lock v2):
 * Domain-separates each entry with length prefixes:
 *   "judecca-pkg-sha256-v2\0" || u64_be(path_len) || rel_path || u64_be(file_len) || content
 */
static int pkg_hash_directory(const char *dir_path, char out_hex[65]) {
    if (pkg_reject_nonregular_tree(dir_path) != 0) {
        return -1;
    }
    PkgStrList files;
    pkg_strlist_init(&files);
    if (pkg_collect_files_recursive(dir_path, "", &files) != 0) {
        pkg_strlist_free(&files);
        return -1;
    }
    if (files.len > 1) {
        qsort(files.items, files.len, sizeof(char *), pkg_cmp_strptr);
    }

    fir_2fa_sha256_ctx ctx;
    fir_2fa_sha256_init(&ctx);
    static const uint8_t DOMAIN_TAG[22] = "judecca-pkg-sha256-v2"; /* includes trailing '\0' */
    uint8_t chunk[PKG_HASH_CHUNK];

    fir_2fa_sha256_update(&ctx, DOMAIN_TAG, sizeof(DOMAIN_TAG));

    for (size_t i = 0; i < files.len; i++) {
        const char *rel = files.items[i];
        size_t plen = strlen(rel);

        char full[8704];
        int fn = snprintf(full, sizeof(full), "%s/%s", dir_path, rel);
        if (fn <= 0 || (size_t)fn >= sizeof(full)) {
            fir_2fa_memzero(&ctx, sizeof(ctx));
            pkg_strlist_free(&files);
            return -1;
        }
        int fd = open(full, O_RDONLY | O_NOFOLLOW);
        if (fd < 0) {
            fir_2fa_memzero(&ctx, sizeof(ctx));
            pkg_strlist_free(&files);
            return -1;
        }
        struct stat st;
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
            close(fd);
            fir_2fa_memzero(&ctx, sizeof(ctx));
            pkg_strlist_free(&files);
            return -1;
        }
        uint64_t flen = (uint64_t)st.st_size;
        uint8_t be_plen[8];
        uint8_t be_flen[8];
        fir_2fa_store_be64(be_plen, (uint64_t)plen);
        fir_2fa_store_be64(be_flen, flen);

        fir_2fa_sha256_update(&ctx, DOMAIN_TAG, sizeof(DOMAIN_TAG));
        fir_2fa_sha256_update(&ctx, be_plen, sizeof(be_plen));
        if (plen > 0) {
            fir_2fa_sha256_update(&ctx, (const uint8_t *)rel, plen);
        }
        fir_2fa_sha256_update(&ctx, be_flen, sizeof(be_flen));

        uint64_t rem = flen;
        while (rem > 0) {
            size_t want = (rem > (uint64_t)sizeof(chunk)) ? sizeof(chunk) : (size_t)rem;
            ssize_t r = read(fd, chunk, want);
            if (r < 0) {
                if (errno == EINTR) continue;
                close(fd);
                fir_2fa_memzero(&ctx, sizeof(ctx));
                pkg_strlist_free(&files);
                return -1;
            }
            if (r == 0) break;
            fir_2fa_sha256_update(&ctx, chunk, (size_t)r);
            rem -= (uint64_t)r;
        }
        uint8_t extra = 0;
        ssize_t extra_r = read(fd, &extra, 1);
        close(fd);
        if (rem != 0 || extra_r > 0) {
            fir_2fa_memzero(&ctx, sizeof(ctx));
            pkg_strlist_free(&files);
            return -1;
        }
    }
    pkg_strlist_free(&files);

    uint8_t digest[32];
    fir_2fa_sha256_final(&ctx, digest);
    fir_2fa_hex_encode(digest, sizeof(digest), out_hex, 65);
    fir_2fa_memzero(digest, sizeof(digest));
    return 0;
}


/* =========================================================================
 * Zero-Rust Package Registry (HTTP/1.1 Server + Client)
 * ========================================================================= */

#define PKG_HTTP_MAX_HEADERS 16384
#define PKG_HTTP_MAX_BODY    (64U * 1024U * 1024U)

typedef struct {
    int status_code;
    char digest[128];
    char version[64];
    char styx_sig[160];
    char styx_pubkey[80];
    char content_type[128];
    uint8_t *body;
    size_t body_len;
} PkgHttpResponse;

static int pkg_ascii_tolower(int c) {
    if (c >= 'A' && c <= 'Z') return c - 'A' + 'a';
    return c;
}

static int pkg_ascii_strncasecmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        int ca = pkg_ascii_tolower((unsigned char)a[i]);
        int cb = pkg_ascii_tolower((unsigned char)b[i]);
        if (ca != cb) return ca - cb;
        if (ca == 0) return 0;
    }
    return 0;
}

static int pkg_contains_ci(const char *haystack, const char *needle) {
    if (!needle || needle[0] == '\0') return 1;
    size_t hlen = strlen(haystack);
    size_t nlen = strlen(needle);
    if (nlen > hlen) return 0;
    for (size_t i = 0; i + nlen <= hlen; i++) {
        if (pkg_ascii_strncasecmp(haystack + i, needle, nlen) == 0) return 1;
    }
    return 0;
}

static void pkg_sanitize_version(const char *in, char *out, size_t cap) {
    if (cap == 0) return;
    size_t j = 0;
    if (in) {
        for (size_t i = 0; in[i] != '\0' && j + 1 < cap && j < 48; i++) {
            unsigned char c = (unsigned char)in[i];
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' || c == '+') {
                out[j++] = (char)c;
            }
        }
    }
    out[j] = '\0';
    if (j == 0) pkg_copy_str(out, cap, "0.1.0");
}

static int pkg_hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void pkg_url_decode(const char *src, char *dst, size_t cap) {
    if (cap == 0) return;
    size_t j = 0;
    for (size_t i = 0; src[i] != '\0' && j + 1 < cap; i++) {
        if (src[i] == '+') {
            dst[j++] = ' ';
        } else if (src[i] == '%' && src[i + 1] != '\0' && src[i + 2] != '\0') {
            int hi = pkg_hex_val(src[i + 1]);
            int lo = pkg_hex_val(src[i + 2]);
            if (hi >= 0 && lo >= 0) {
                dst[j++] = (char)((hi << 4) | lo);
                i += 2;
                continue;
            }
            dst[j++] = src[i];
        } else {
            dst[j++] = src[i];
        }
    }
    dst[j] = '\0';
}

static void pkg_url_encode(const char *src, char *dst, size_t cap) {
    static const char HEX[] = "0123456789ABCDEF";
    if (cap == 0) return;
    size_t j = 0;
    for (size_t i = 0; src[i] != '\0'; i++) {
        unsigned char c = (unsigned char)src[i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~') {
            if (j + 1 >= cap) break;
            dst[j++] = (char)c;
        } else {
            if (j + 3 >= cap) break;
            dst[j++] = '%';
            dst[j++] = HEX[(c >> 4) & 0x0F];
            dst[j++] = HEX[c & 0x0F];
        }
    }
    dst[j] = '\0';
}

static int pkg_send_all(int fd, const uint8_t *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        sent += (size_t)n;
    }
    return 0;
}

static int pkg_parse_http_url(
    const char *url,
    char *host,
    size_t host_cap,
    int *out_port,
    char *base_path,
    size_t path_cap
) {
    if (!url || strncmp(url, "http://", 7) != 0) return -1;
    const char *p = url + 7;
    const char *slash = strchr(p, '/');
    const char *host_end = slash ? slash : p + strlen(p);

    const char *colon = NULL;
    for (const char *q = p; q < host_end; q++) {
        if (*q == ':') colon = q;
    }

    size_t hlen = colon ? (size_t)(colon - p) : (size_t)(host_end - p);
    if (hlen == 0 || hlen >= host_cap) return -1;
    memcpy(host, p, hlen);
    host[hlen] = '\0';

    int port = 80;
    if (colon) {
        char pbuf[16];
        size_t plen = (size_t)(host_end - (colon + 1));
        if (plen == 0 || plen >= sizeof(pbuf)) return -1;
        memcpy(pbuf, colon + 1, plen);
        pbuf[plen] = '\0';
        port = atoi(pbuf);
        if (port <= 0 || port > 65535) return -1;
    }
    *out_port = port;

    if (slash) {
        size_t blen = strlen(slash);
        while (blen > 0 && slash[blen - 1] == '/') blen--;
        if (blen >= path_cap) return -1;
        memcpy(base_path, slash, blen);
        base_path[blen] = '\0';
    } else {
        if (path_cap > 0) base_path[0] = '\0';
    }
    return 0;
}

#define PKG_DEFAULT_REGISTRY_URL "https://jud.a2side.com"

static int pkg_json_extract_str(const char *obj, size_t obj_len, const char *key, char *out, size_t cap) {
    char pat[128];
    int pn = snprintf(pat, sizeof(pat), "\"%s\"", key);
    if (pn <= 0 || (size_t)pn >= sizeof(pat)) {
        if (cap > 0) out[0] = '\0';
        return 0;
    }
    size_t pat_len = (size_t)pn;
    for (size_t i = 0; i + pat_len < obj_len; i++) {
        if (memcmp(obj + i, pat, pat_len) != 0) continue;
        size_t p = i + pat_len;
        while (p < obj_len && (obj[p] == ' ' || obj[p] == '\t' || obj[p] == '\r' || obj[p] == '\n')) p++;
        if (p >= obj_len || obj[p] != ':') continue;
        p++;
        while (p < obj_len && (obj[p] == ' ' || obj[p] == '\t' || obj[p] == '\r' || obj[p] == '\n')) p++;
        if (p >= obj_len || obj[p] != '"') continue;
        p++;
        size_t s = p;
        size_t e = s;
        while (e < obj_len && obj[e] != '"') {
            if (obj[e] == '\\' && e + 1 < obj_len) { e += 2; continue; }
            e++;
        }
        size_t n = e - s;
        if (n >= cap) n = cap - 1;
        memcpy(out, obj + s, n);
        out[n] = '\0';
        return 1;
    }
    if (cap > 0) out[0] = '\0';
    return 0;
}

static size_t pkg_json_extract_size(const char *obj, size_t obj_len, const char *key) {
    char pat[128];
    int pn = snprintf(pat, sizeof(pat), "\"%s\"", key);
    if (pn <= 0 || (size_t)pn >= sizeof(pat)) return 0;
    size_t pat_len = (size_t)pn;
    for (size_t i = 0; i + pat_len < obj_len; i++) {
        if (memcmp(obj + i, pat, pat_len) != 0) continue;
        size_t p = i + pat_len;
        while (p < obj_len && (obj[p] == ' ' || obj[p] == '\t')) p++;
        if (p >= obj_len || obj[p] != ':') continue;
        p++;
        while (p < obj_len && (obj[p] == ' ' || obj[p] == '\t')) p++;
        return (size_t)strtoull(obj + p, NULL, 10);
    }
    return 0;
}

static int pkg_validate_handle(const char *handle) {
    if (!handle) return 0;
    size_t len = strlen(handle);
    if (len < 2 || len > 32) return 0;
    return pkg_validate_name_jud(handle);
}

static void pkg_sanitize_owner(const char *in, char *out, size_t cap) {
    if (cap == 0) return;
    if (!in || in[0] == '\0') {
        out[0] = '\0';
        return;
    }
    size_t j = 0;
    for (size_t i = 0; in[i] != '\0' && j + 1 < cap; i++) {
        unsigned char c = (unsigned char)in[i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == ':' || c == '_' || c == '-' || c == '.' || c == '@') {
            out[j++] = (char)c;
        }
    }
    out[j] = '\0';
}

static int pkg_credentials_path(char *out, size_t cap) {
    const char *home = getenv("HOME");
    if (!home || home[0] == '\0') return -1;
    int n = snprintf(out, cap, "%s/.judecca/credentials", home);
    if (n <= 0 || (size_t)n >= cap) return -1;
    return 0;
}

static int pkg_credentials_save(const char *token) {
    const char *home = getenv("HOME");
    if (!home || home[0] == '\0' || !token || token[0] == '\0') return -1;
    char dir_path[4096];
    int dn = snprintf(dir_path, sizeof(dir_path), "%s/.judecca", home);
    if (dn <= 0 || (size_t)dn >= sizeof(dir_path)) return -1;
    if (cli_mkdir_p(dir_path) != 0) return -1;
    struct stat dst;
    if (lstat(dir_path, &dst) != 0 || !S_ISDIR(dst.st_mode)) return -1;
    (void)chmod(dir_path, 0700);

    char cred_path[4200];
    if (pkg_credentials_path(cred_path, sizeof(cred_path)) != 0) return -1;

    char buf[512];
    int bn = snprintf(buf, sizeof(buf), "token=%s\n", token);
    if (bn <= 0 || (size_t)bn >= sizeof(buf)) {
        fir_2fa_memzero(buf, sizeof(buf));
        return -1;
    }
    int rc = pkg_write_atomic_0600(cred_path, (const uint8_t *)buf, (size_t)bn);
    fir_2fa_memzero(buf, sizeof(buf));
    return rc;
}

static int pkg_credentials_load(char *out, size_t cap) {
    if (cap > 0) out[0] = '\0';
    char cred_path[4200];
    if (pkg_credentials_path(cred_path, sizeof(cred_path)) != 0) return -1;
    size_t len = 0;
    uint8_t *buf = pkg_read_regular_nofollow(cred_path, 65536U, &len);
    if (!buf) return -1;

    int found = 0;
    size_t pos = 0;
    while (pos < len) {
        size_t start = pos;
        while (pos < len && buf[pos] != '\n') pos++;
        size_t llen = pos - start;
        if (llen > 0 && buf[start + llen - 1] == '\r') llen--;
        if (pos < len && buf[pos] == '\n') pos++;

        const char *line = (const char *)(buf + start);
        if (llen > 6 && strncmp(line, "token=", 6) == 0) {
            const char *val = line + 6;
            size_t vlen = llen - 6;
            while (vlen > 0 && (val[vlen - 1] == ' ' || val[vlen - 1] == '\t')) vlen--;
            if (vlen > 0) {
                size_t cpy = vlen < cap - 1 ? vlen : cap - 1;
                memcpy(out, val, cpy);
                out[cpy] = '\0';
                found = 1;
                break;
            }
        }
    }
    fir_2fa_memzero(buf, len);
    free(buf);
    return found ? 0 : -1;
}

/* =========================================================================
 * H8: Local TOFU & Explicit Trust Store ($HOME/.styx/trusted_keys, 0600)
 *   Entries:
 *     registry <registry_url> <64-hex-ed25519-pubkey>
 *     pkg <pkg_name>@<version> <64-hex-sha256>
 * ========================================================================= */

static int pkg_trust_store_path(char *out, size_t cap) {
    const char *home = getenv("HOME");
    if (!home || home[0] == '\0') return -1;
    int n = snprintf(out, cap, "%s/.styx/trusted_keys", home);
    if (n <= 0 || (size_t)n >= cap) return -1;
    return 0;
}

static int pkg_trust_key_is_safe(const char *s) {
    if (!s || s[0] == '\0') return 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p <= 0x20u || *p >= 0x7fu) return 0;
    }
    return 1;
}

/* Returns 1 if found (normalized 64-hex in out_hex), 0 if not found, -1 on error. */
static int pkg_trust_lookup(const char *kind, const char *key, char out_hex[65]) {
    if (out_hex) out_hex[0] = '\0';
    if (!kind || !key || !key[0] || !out_hex) return -1;

    char path[4200];
    if (pkg_trust_store_path(path, sizeof(path)) != 0) return 0;

    struct stat st;
    if (lstat(path, &st) != 0) {
        return (errno == ENOENT) ? 0 : -1;
    }
    if (!S_ISREG(st.st_mode)) return -1;

    size_t len = 0;
    uint8_t *buf = pkg_read_regular_nofollow(path, 1048576U, &len);
    if (!buf) return -1;

    int found = 0;
    size_t pos = 0;
    while (pos < len) {
        size_t start = pos;
        while (pos < len && buf[pos] != '\n') pos++;
        size_t llen = pos - start;
        if (llen > 0 && buf[start + llen - 1] == '\r') llen--;
        if (pos < len && buf[pos] == '\n') pos++;

        const char *line = (const char *)(buf + start);
        while (llen > 0 && (*line == ' ' || *line == '\t')) { line++; llen--; }
        while (llen > 0 && (line[llen - 1] == ' ' || line[llen - 1] == '\t')) llen--;
        if (llen == 0 || line[0] == '#') continue;

        /* Tokenize up to 3 whitespace-separated tokens */
        char tok[3][1024];
        int ntok = 0;
        size_t p = 0;
        while (p < llen && ntok < 3) {
            while (p < llen && (line[p] == ' ' || line[p] == '\t')) p++;
            if (p >= llen) break;
            size_t ts = p;
            while (p < llen && line[p] != ' ' && line[p] != '\t') p++;
            size_t tl = p - ts;
            if (tl >= sizeof(tok[0])) { ntok = 0; break; }
            memcpy(tok[ntok], line + ts, tl);
            tok[ntok][tl] = '\0';
            ntok++;
        }
        if (ntok == 3 && strcmp(tok[0], kind) == 0 && strcmp(tok[1], key) == 0 &&
            pkg_is_valid_sha256_hex(tok[2])) {
            pkg_normalize_hex64(tok[2], out_hex);
            found = 1;
            break;
        }
        if (ntok == 2 && strcmp(tok[0], key) == 0 && pkg_is_valid_sha256_hex(tok[1])) {
            pkg_normalize_hex64(tok[1], out_hex);
            found = 1;
            break;
        }
    }
    free(buf);
    return found;
}

/* Records (kind, key, hex64) atomically in $HOME/.styx/trusted_keys (0600).
 * Never silently overwrites a conflicting existing entry (returns -1 on conflict). */
static int pkg_trust_record(const char *kind, const char *key, const char *hex64) {
    if (!kind || !pkg_trust_key_is_safe(kind) || !pkg_trust_key_is_safe(key) ||
        !pkg_is_valid_sha256_hex(hex64)) {
        return -1;
    }
    char norm[65];
    pkg_normalize_hex64(hex64, norm);

    char existing[65];
    int lrc = pkg_trust_lookup(kind, key, existing);
    if (lrc < 0) return -1;
    if (lrc == 1) {
        return pkg_ct_sha256_hex_eq(existing, norm) ? 0 : -1;
    }

    const char *home = getenv("HOME");
    if (!home || home[0] == '\0') return -1;
    char dir_path[4096];
    int dn = snprintf(dir_path, sizeof(dir_path), "%s/.styx", home);
    if (dn <= 0 || (size_t)dn >= sizeof(dir_path)) return -1;
    if (cli_mkdir_p(dir_path) != 0) return -1;
    struct stat dst;
    if (lstat(dir_path, &dst) != 0 || !S_ISDIR(dst.st_mode)) return -1;
    (void)chmod(dir_path, 0700);

    char path[4200];
    if (pkg_trust_store_path(path, sizeof(path)) != 0) return -1;

    StrBuf sb;
    sb_init(&sb);
    size_t old_len = 0;
    uint8_t *old_buf = pkg_read_regular_nofollow(path, 1048576U, &old_len);
    if (old_buf) {
        if (old_len > 0) {
            sb_append(&sb, (const char *)old_buf, old_len);
            if (old_buf[old_len - 1] != '\n') sb_append_cstr(&sb, "\n");
        }
        free(old_buf);
    }
    sb_appendf(&sb, "%s %s %s\n", kind, key, norm);
    int rc = pkg_write_atomic_0600(path, (const uint8_t *)sb.data, sb.len);
    free(sb.data);
    return rc;
}

static void pkg_normalize_hex_n(const char *in, size_t n, char *out) {
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c >= 'A' && c <= 'F') c = (unsigned char)(c - 'A' + 'a');
        out[i] = (char)c;
    }
    out[n] = '\0';
}

static int pkg_resolve_registry_url(const char *explicit_url, char *out, size_t cap) {
    const char *raw = (explicit_url && explicit_url[0] != '\0')
                          ? explicit_url
                          : getenv("JUDECCA_REGISTRY");
    if (!raw || raw[0] == '\0') {
        raw = PKG_DEFAULT_REGISTRY_URL;
    }
    size_t len = strlen(raw);
    while (len > 0 && raw[len - 1] == '/') len--;
    if (len == 0 || len >= cap) {
        fprintf(stderr, "E5010: invalid registry URL\n");
        return -1;
    }
    memcpy(out, raw, len);
    out[len] = '\0';
    if (strncmp(out, "http://", 7) != 0 && strncmp(out, "https://", 8) != 0) {
        fprintf(stderr, "E5010: registry URL must start with http:// or https:// (got '%s')\n", out);
        return -1;
    }
    return 0;
}

static void pkg_http_response_free(PkgHttpResponse *r) {
    free(r->body);
    memset(r, 0, sizeof(*r));
}

static void pkg_wipe_and_unlink_file(const char *path) {
    if (!path || path[0] == '\0') return;
    int fd = open(path, O_WRONLY | O_NOFOLLOW);
    if (fd >= 0) {
        struct stat st;
        if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0 && st.st_size <= 65536) {
            uint8_t zeros[1024];
            memset(zeros, 0, sizeof(zeros));
            size_t rem = (size_t)st.st_size;
            while (rem > 0) {
                size_t chunk = rem > sizeof(zeros) ? sizeof(zeros) : rem;
                ssize_t w = write(fd, zeros, chunk);
                if (w <= 0) break;
                rem -= (size_t)w;
            }
        }
        close(fd);
    }
    (void)unlink(path);
}

static int pkg_https_request_curl(
    const char *method,
    const char *registry_url,
    const char *req_path,
    const char *token,
    const char *extra_headers,
    const uint8_t *body,
    size_t body_len,
    PkgHttpResponse *out_resp
) {
    char full_url[2048];
    int ulen = snprintf(full_url, sizeof(full_url), "%s%s", registry_url, req_path ? req_path : "");
    if (ulen <= 0 || (size_t)ulen >= sizeof(full_url)) {
        fprintf(stderr, "E5011: HTTPS URL too long\n");
        return -1;
    }
    if (strncmp(full_url, "https://", 8) != 0) {
        fprintf(stderr, "E5011: HTTPS curl transport requires https:// URL\n");
        return -1;
    }
    for (int i = 0; i < ulen; i++) {
        unsigned char uc = (unsigned char)full_url[i];
        if (uc <= 0x20u || uc == 0x7fu) {
            fprintf(stderr, "E5011: rejected control/whitespace character in HTTPS URL\n");
            return -1;
        }
    }

    char tmp_dir[] = "/tmp/judecca_pkg_XXXXXX";
    if (!mkdtemp(tmp_dir)) {
        fprintf(stderr, "E5011: failed to create private temp dir\n");
        return -1;
    }
    (void)chmod(tmp_dir, 0700);

    char hdr_tmp[256];
    char body_tmp[256];
    char req_tmp[256];
    char cfg_tmp[256];
    snprintf(hdr_tmp, sizeof(hdr_tmp), "%s/curl_hdr.tmp", tmp_dir);
    snprintf(body_tmp, sizeof(body_tmp), "%s/curl_body.tmp", tmp_dir);
    snprintf(req_tmp, sizeof(req_tmp), "%s/curl_req.tmp", tmp_dir);
    snprintf(cfg_tmp, sizeof(cfg_tmp), "%s/curl_auth.cfg", tmp_dir);

    int has_body = (body && body_len > 0);
    if (has_body) {
        if (pkg_write_atomic_0600(req_tmp, body, body_len) != 0) {
            cli_rm_rf(tmp_dir);
            fprintf(stderr, "E5011: failed to stage HTTPS request body\n");
            return -1;
        }
    }

    int has_auth_cfg = 0;
    if (token && token[0] != '\0') {
        for (const char *tp = token; *tp != '\0'; tp++) {
            unsigned char tc = (unsigned char)*tp;
            if (tc < 0x20u || tc == 0x7fu || tc == '"' || tc == '\\') {
                if (has_body) (void)unlink(req_tmp);
                cli_rm_rf(tmp_dir);
                fprintf(stderr, "E5011: rejected unsafe character in bearer token\n");
                return -1;
            }
        }
        char cfg_line[700];
        int cn = snprintf(cfg_line, sizeof(cfg_line), "header = \"Authorization: Bearer %s\"\n", token);
        if (cn <= 0 || (size_t)cn >= sizeof(cfg_line)) {
            fir_2fa_memzero(cfg_line, sizeof(cfg_line));
            if (has_body) (void)unlink(req_tmp);
            cli_rm_rf(tmp_dir);
            fprintf(stderr, "E5011: bearer token too long\n");
            return -1;
        }
        int cfd = open(cfg_tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
        if (cfd < 0) {
            fir_2fa_memzero(cfg_line, sizeof(cfg_line));
            if (has_body) (void)unlink(req_tmp);
            cli_rm_rf(tmp_dir);
            fprintf(stderr, "E5011: failed to create private curl auth config\n");
            return -1;
        }
        (void)fchmod(cfd, 0600);
        size_t cwritten = 0;
        while (cwritten < (size_t)cn) {
            ssize_t w = write(cfd, cfg_line + cwritten, (size_t)cn - cwritten);
            if (w < 0) {
                if (errno == EINTR) continue;
                break;
            }
            cwritten += (size_t)w;
        }
        fir_2fa_memzero(cfg_line, sizeof(cfg_line));
        if (close(cfd) != 0 || cwritten != (size_t)cn) {
            pkg_wipe_and_unlink_file(cfg_tmp);
            if (has_body) (void)unlink(req_tmp);
            cli_rm_rf(tmp_dir);
            fprintf(stderr, "E5011: failed to write private curl auth config\n");
            return -1;
        }
        has_auth_cfg = 1;
    }

    char extra_lines[8][256];
    int extra_count = 0;
    if (extra_headers && extra_headers[0] != '\0') {
        const char *p = extra_headers;
        while (*p != '\0' && extra_count < 8) {
            const char *eol = strchr(p, '\n');
            size_t llen = eol ? (size_t)(eol - p) : strlen(p);
            while (llen > 0 && (p[llen - 1] == '\r' || p[llen - 1] == '\n')) llen--;
            if (llen > 0) {
                size_t cpy = llen < sizeof(extra_lines[0]) - 1 ? llen : sizeof(extra_lines[0]) - 1;
                memcpy(extra_lines[extra_count], p, cpy);
                extra_lines[extra_count][cpy] = '\0';
                extra_count++;
            }
            if (!eol) break;
            p = eol + 1;
        }
    }

    char data_arg[300];
    char *argv[64];
    int argc = 0;
    argv[argc++] = "curl";
    argv[argc++] = "-q"; /* MUST be argv[1] to disable .curlrc */
    argv[argc++] = "-sS";
    argv[argc++] = "-g";
    argv[argc++] = "--proto";
    argv[argc++] = "=https";
    argv[argc++] = "--proto-redir";
    argv[argc++] = "=https";
    argv[argc++] = "--max-redirs";
    argv[argc++] = "0";
    argv[argc++] = "--max-filesize";
    argv[argc++] = "67108864";
    argv[argc++] = "--max-time";
    argv[argc++] = "30";
    argv[argc++] = "-X";
    argv[argc++] = (char *)method;
    argv[argc++] = "-A";
    argv[argc++] = "styx/1.6.0";
    argv[argc++] = "-D";
    argv[argc++] = hdr_tmp;
    argv[argc++] = "-o";
    argv[argc++] = body_tmp;
    if (has_auth_cfg) {
        argv[argc++] = "-K";
        argv[argc++] = cfg_tmp;
    }
    for (int i = 0; i < extra_count; i++) {
        argv[argc++] = "-H";
        argv[argc++] = extra_lines[i];
    }
    if (has_body) {
        snprintf(data_arg, sizeof(data_arg), "@%s", req_tmp);
        argv[argc++] = "--data-binary";
        argv[argc++] = data_arg;
    }
    argv[argc++] = "--";
    argv[argc++] = full_url;
    argv[argc] = NULL;

    int rc = run_process(argv);
    if (has_auth_cfg) pkg_wipe_and_unlink_file(cfg_tmp);
    if (has_body) (void)unlink(req_tmp);
    if (rc != 0) {
        cli_rm_rf(tmp_dir);
        fprintf(stderr, "E5011: HTTPS request to %s failed (curl exit %d)\n", full_url, rc);
        return -1;
    }

    size_t hlen = 0;
    uint8_t *hbuf = read_entire_file(hdr_tmp, &hlen);
    unlink(hdr_tmp);
    if (!hbuf || hlen == 0) {
        free(hbuf);
        cli_rm_rf(tmp_dir);
        fprintf(stderr, "E5011: empty HTTPS response headers from %s\n", full_url);
        return -1;
    }

    /* Find the last HTTP/ status block (handles 100 Continue or redirects) */
    size_t block_start = 0;
    for (size_t i = 0; i + 5 < hlen; i++) {
        if ((i == 0 || hbuf[i - 1] == '\n') && memcmp(hbuf + i, "HTTP/", 5) == 0) {
            block_start = i;
        }
    }

    const char *sline = (const char *)(hbuf + block_start);
    const char *sp1 = (const char *)memchr(sline, ' ', hlen - block_start);
    if (!sp1) {
        free(hbuf);
        cli_rm_rf(tmp_dir);
        fprintf(stderr, "E5011: malformed HTTPS status line\n");
        return -1;
    }
    out_resp->status_code = atoi(sp1 + 1);

    size_t pos = block_start;
    while (pos < hlen) {
        size_t lstart = pos;
        while (pos < hlen && hbuf[pos] != '\n') pos++;
        size_t llen = pos - lstart;
        if (llen > 0 && hbuf[lstart + llen - 1] == '\r') llen--;
        if (pos < hlen && hbuf[pos] == '\n') pos++;
        if (llen == 0) continue;

        const char *h = (const char *)(hbuf + lstart);
        const char *col = (const char *)memchr(h, ':', llen);
        if (!col) continue;
        size_t klen = (size_t)(col - h);
        const char *val = col + 1;
        size_t vlen = llen - klen - 1;
        while (vlen > 0 && (*val == ' ' || *val == '\t')) { val++; vlen--; }

        if (klen == 16 && pkg_ascii_strncasecmp(h, "X-Judecca-Digest", 16) == 0) {
            while (vlen > 0 && (val[vlen - 1] == ' ' || val[vlen - 1] == '\t' || val[vlen - 1] == '\r')) vlen--;
            size_t cpy = vlen < sizeof(out_resp->digest) - 1 ? vlen : sizeof(out_resp->digest) - 1;
            memcpy(out_resp->digest, val, cpy);
            out_resp->digest[cpy] = '\0';
                } else if (klen == 17 && pkg_ascii_strncasecmp(h, "X-Judecca-Version", 17) == 0) {
            while (vlen > 0 && (val[vlen - 1] == ' ' || val[vlen - 1] == '\t' || val[vlen - 1] == '\r')) vlen--;
            size_t cpy = vlen < sizeof(out_resp->version) - 1 ? vlen : sizeof(out_resp->version) - 1;
            memcpy(out_resp->version, val, cpy);
            out_resp->version[cpy] = '\0';
        } else if (klen == 10 && pkg_ascii_strncasecmp(h, "X-Styx-Sig", 10) == 0) {
            while (vlen > 0 && (val[vlen - 1] == ' ' || val[vlen - 1] == '\t' || val[vlen - 1] == '\r')) vlen--;
            size_t cpy = vlen < sizeof(out_resp->styx_sig) - 1 ? vlen : sizeof(out_resp->styx_sig) - 1;
            memcpy(out_resp->styx_sig, val, cpy);
            out_resp->styx_sig[cpy] = '\0';
        } else if (klen == 13 && pkg_ascii_strncasecmp(h, "X-Styx-Pubkey", 13) == 0) {
            while (vlen > 0 && (val[vlen - 1] == ' ' || val[vlen - 1] == '\t' || val[vlen - 1] == '\r')) vlen--;
            size_t cpy = vlen < sizeof(out_resp->styx_pubkey) - 1 ? vlen : sizeof(out_resp->styx_pubkey) - 1;
            memcpy(out_resp->styx_pubkey, val, cpy);
            out_resp->styx_pubkey[cpy] = '\0';
        } else if (klen == 12 && pkg_ascii_strncasecmp(h, "Content-Type", 12) == 0) {
            size_t cpy = vlen < sizeof(out_resp->content_type) - 1 ? vlen : sizeof(out_resp->content_type) - 1;
            memcpy(out_resp->content_type, val, cpy);
            out_resp->content_type[cpy] = '\0';
        }
    }
    free(hbuf);

    size_t blen = 0;
    uint8_t *bbuf = NULL;
    struct stat bst;
    if (lstat(body_tmp, &bst) == 0) {
        if (!S_ISREG(bst.st_mode) || bst.st_size < 0 ||
            (uint64_t)bst.st_size > (uint64_t)PKG_HTTP_MAX_BODY) {
            cli_rm_rf(tmp_dir);
            fprintf(stderr, "E5011: HTTPS response body exceeds %u-byte limit\n", (unsigned)PKG_HTTP_MAX_BODY);
            return -1;
        }
        bbuf = pkg_read_regular_nofollow(body_tmp, PKG_HTTP_MAX_BODY, &blen);
        if (!bbuf) {
            cli_rm_rf(tmp_dir);
            fprintf(stderr, "E5011: failed to read HTTPS response body\n");
            return -1;
        }
    } else if (errno != ENOENT) {
        cli_rm_rf(tmp_dir);
        fprintf(stderr, "E5011: failed to stat HTTPS response body\n");
        return -1;
    }
    cli_rm_rf(tmp_dir);
    out_resp->body = (uint8_t *)malloc(blen + 1);
    if (!out_resp->body) {
        free(bbuf);
        return -1;
    }
    if (bbuf && blen > 0) memcpy(out_resp->body, bbuf, blen);
    out_resp->body[blen] = '\0';
    out_resp->body_len = blen;
    free(bbuf);
    return 0;
}

static int pkg_has_crlf(const char *s) {
    if (!s) return 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p == '\r' || *p == '\n') return 1;
    }
    return 0;
}

static int pkg_http_request(
    const char *method,
    const char *registry_url,
    const char *req_path,
    const char *token,
    const char *extra_headers,
    const uint8_t *body,
    size_t body_len,
    PkgHttpResponse *out_resp
) {
    memset(out_resp, 0, sizeof(*out_resp));
    if (pkg_has_crlf(method) || pkg_has_crlf(registry_url) ||
        pkg_has_crlf(req_path) || pkg_has_crlf(token)) {
        fprintf(stderr, "E5011: rejected CR/LF in HTTP request parameter\n");
        return -1;
    }
    if (registry_url && strncmp(registry_url, "https://", 8) == 0) {
        return pkg_https_request_curl(method, registry_url, req_path, token, extra_headers, body, body_len, out_resp);
    }
    char host[256];
    char base_path[512];
    int port = 80;
    if (pkg_parse_http_url(registry_url, host, sizeof(host), &port, base_path, sizeof(base_path)) != 0) {
        fprintf(stderr, "E5011: invalid registry URL '%s'\n", registry_url);
        return -1;
    }
    if (pkg_has_crlf(host) || pkg_has_crlf(base_path)) {
        fprintf(stderr, "E5011: rejected CR/LF in registry host/path\n");
        return -1;
    }

    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%d", port);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo *res = NULL;
    int gai = getaddrinfo(host, port_str, &hints, &res);
    if (gai != 0 || !res) {
        fprintf(stderr, "E5011: failed to resolve registry host '%s:%d'\n", host, port);
        return -1;
    }

    int fd = -1;
    for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        struct timeval tv;
        tv.tv_sec = 30;
        tv.tv_usec = 0;
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) {
            break;
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);

    if (fd < 0) {
        fprintf(stderr, "E5011: failed to connect to registry %s:%d: %s\n", host, port, strerror(errno));
        return -1;
    }

    char full_path[1536];
    snprintf(full_path, sizeof(full_path), "%s%s", base_path, req_path);

    StrBuf req;
    sb_init(&req);
    char line[2048];
    snprintf(line, sizeof(line),
             "%s %s HTTP/1.1\r\n"
             "Host: %s:%d\r\n"
             "User-Agent: styx/1.6.0\r\n"
             "Connection: close\r\n",
             method, full_path, host, port);
    sb_append_cstr(&req, line);

    if (token && token[0] != '\0') {
        sb_append_cstr(&req, "Authorization: Bearer ");
        sb_append_cstr(&req, token);
        sb_append_cstr(&req, "\r\n");
    }
    if (extra_headers && extra_headers[0] != '\0') {
        sb_append_cstr(&req, extra_headers);
    }
    if (body && body_len > 0) {
        snprintf(line, sizeof(line), "Content-Length: %zu\r\n", body_len);
        sb_append_cstr(&req, line);
    }
    sb_append_cstr(&req, "\r\n");

    int send_rc = pkg_send_all(fd, (const uint8_t *)req.data, req.len);
    free(req.data);
    if (send_rc != 0) {
        close(fd);
        fprintf(stderr, "E5011: failed to send HTTP request to %s\n", registry_url);
        return -1;
    }
    if (body && body_len > 0) {
        if (pkg_send_all(fd, body, body_len) != 0) {
            close(fd);
            fprintf(stderr, "E5011: failed to send HTTP request body to %s\n", registry_url);
            return -1;
        }
    }

    size_t cap = 4096;
    size_t len = 0;
    uint8_t *raw = (uint8_t *)malloc(cap);
    if (!raw) {
        close(fd);
        return -1;
    }
    for (;;) {
        if (len + 4096 > cap) {
            if (cap > PKG_HTTP_MAX_BODY + PKG_HTTP_MAX_HEADERS) {
                free(raw);
                close(fd);
                fprintf(stderr, "E5011: HTTP response too large\n");
                return -1;
            }
            cap *= 2;
            uint8_t *nraw = (uint8_t *)realloc(raw, cap);
            if (!nraw) {
                free(raw);
                close(fd);
                return -1;
            }
            raw = nraw;
        }
        ssize_t n = recv(fd, raw + len, cap - len, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            free(raw);
            close(fd);
            fprintf(stderr, "E5011: failed to read HTTP response: %s\n", strerror(errno));
            return -1;
        }
        if (n == 0) break;
        len += (size_t)n;
    }
    close(fd);

    /* Find \r\n\r\n separator */
    size_t hdr_end = 0;
    int found_sep = 0;
    for (size_t i = 0; i + 3 < len; i++) {
        if (raw[i] == '\r' && raw[i + 1] == '\n' && raw[i + 2] == '\r' && raw[i + 3] == '\n') {
            hdr_end = i;
            found_sep = 1;
            break;
        }
    }
    if (!found_sep) {
        free(raw);
        fprintf(stderr, "E5011: malformed HTTP response from %s\n", registry_url);
        return -1;
    }

    /* Parse status line */
    const char *sline = (const char *)raw;
    const char *sp1 = memchr(sline, ' ', hdr_end);
    if (!sp1) {
        free(raw);
        fprintf(stderr, "E5011: malformed HTTP status line\n");
        return -1;
    }
    out_resp->status_code = atoi(sp1 + 1);

    /* Parse response headers */
    size_t pos = 0;
    while (pos < hdr_end) {
        size_t lstart = pos;
        while (pos < hdr_end && raw[pos] != '\n') pos++;
        size_t llen = pos - lstart;
        if (llen > 0 && raw[lstart + llen - 1] == '\r') llen--;
        if (pos < hdr_end && raw[pos] == '\n') pos++;

        const char *h = (const char *)(raw + lstart);
        const char *col = (const char *)memchr(h, ':', llen);
        if (!col) continue;
        size_t klen = (size_t)(col - h);
        const char *val = col + 1;
        size_t vlen = llen - klen - 1;
        while (vlen > 0 && (*val == ' ' || *val == '\t')) { val++; vlen--; }

        if (klen == 16 && pkg_ascii_strncasecmp(h, "X-Judecca-Digest", 16) == 0) {
            while (vlen > 0 && (val[vlen - 1] == ' ' || val[vlen - 1] == '\t' || val[vlen - 1] == '\r')) vlen--;
            size_t cpy = vlen < sizeof(out_resp->digest) - 1 ? vlen : sizeof(out_resp->digest) - 1;
            memcpy(out_resp->digest, val, cpy);
            out_resp->digest[cpy] = '\0';
                } else if (klen == 17 && pkg_ascii_strncasecmp(h, "X-Judecca-Version", 17) == 0) {
            while (vlen > 0 && (val[vlen - 1] == ' ' || val[vlen - 1] == '\t' || val[vlen - 1] == '\r')) vlen--;
            size_t cpy = vlen < sizeof(out_resp->version) - 1 ? vlen : sizeof(out_resp->version) - 1;
            memcpy(out_resp->version, val, cpy);
            out_resp->version[cpy] = '\0';
        } else if (klen == 10 && pkg_ascii_strncasecmp(h, "X-Styx-Sig", 10) == 0) {
            while (vlen > 0 && (val[vlen - 1] == ' ' || val[vlen - 1] == '\t' || val[vlen - 1] == '\r')) vlen--;
            size_t cpy = vlen < sizeof(out_resp->styx_sig) - 1 ? vlen : sizeof(out_resp->styx_sig) - 1;
            memcpy(out_resp->styx_sig, val, cpy);
            out_resp->styx_sig[cpy] = '\0';
        } else if (klen == 13 && pkg_ascii_strncasecmp(h, "X-Styx-Pubkey", 13) == 0) {
            while (vlen > 0 && (val[vlen - 1] == ' ' || val[vlen - 1] == '\t' || val[vlen - 1] == '\r')) vlen--;
            size_t cpy = vlen < sizeof(out_resp->styx_pubkey) - 1 ? vlen : sizeof(out_resp->styx_pubkey) - 1;
            memcpy(out_resp->styx_pubkey, val, cpy);
            out_resp->styx_pubkey[cpy] = '\0';
        } else if (klen == 12 && pkg_ascii_strncasecmp(h, "Content-Type", 12) == 0) {
            size_t cpy = vlen < sizeof(out_resp->content_type) - 1 ? vlen : sizeof(out_resp->content_type) - 1;
            memcpy(out_resp->content_type, val, cpy);
            out_resp->content_type[cpy] = '\0';
        }
    }

    size_t body_off = hdr_end + 4;
    size_t blen = len - body_off;
    out_resp->body = (uint8_t *)malloc(blen + 1);
    if (!out_resp->body) {
        free(raw);
        return -1;
    }
    if (blen > 0) memcpy(out_resp->body, raw + body_off, blen);
    out_resp->body[blen] = '\0';
    out_resp->body_len = blen;
    free(raw);
    return 0;
}

static int pkg_versions_contains(const char *reg_dir, const char *pkg_name, const char *ver) {
    if (!reg_dir || !pkg_name || !ver || ver[0] == '\0') return 0;
    char vpath[4608];
    int vn = snprintf(vpath, sizeof(vpath), "%s/%s.versions", reg_dir, pkg_name);
    if (vn <= 0 || (size_t)vn >= sizeof(vpath)) return -1;
    int fd = open(vpath, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return (errno == ENOENT) ? 0 : -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }
    FILE *fp = fdopen(fd, "rb");
    if (!fp) {
        close(fd);
        return -1;
    }
    size_t vlen = strlen(ver);
    int found = 0;
    char line[256];
    while (fgets(line, sizeof(line), fp) != NULL) {
        size_t llen = strlen(line);
        int has_nl = (llen > 0 && line[llen - 1] == '\n');
        if (!has_nl) {
            int ch = fgetc(fp);
            if (ch != EOF && ch != '\n') {
                while ((ch = fgetc(fp)) != EOF && ch != '\n') {}
                continue;
            }
        }
        if (has_nl) llen--;
        if (llen > 0 && line[llen - 1] == '\r') llen--;
        if (llen == vlen && memcmp(line, ver, vlen) == 0) {
            found = 1;
            break;
        }
    }
    int had_err = ferror(fp);
    fclose(fp);
    if (had_err && !found) return -1;
    return found;
}

static int pkg_versions_append(const char *reg_dir, const char *pkg_name, const char *ver) {
    if (!reg_dir || !pkg_name || !ver || ver[0] == '\0') return 0;
    int contains = pkg_versions_contains(reg_dir, pkg_name, ver);
    if (contains < 0) return -1;
    if (contains > 0) return 0;
    char vpath[4608];
    int vn = snprintf(vpath, sizeof(vpath), "%s/%s.versions", reg_dir, pkg_name);
    if (vn <= 0 || (size_t)vn >= sizeof(vpath)) return -1;
    int fd = open(vpath, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW, 0600);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }
    FILE *fp = fdopen(fd, "ab");
    if (!fp) {
        close(fd);
        return -1;
    }
    int ok = (fprintf(fp, "%s\n", ver) > 0 && fflush(fp) == 0 && fsync(fileno(fp)) == 0);
    if (fclose(fp) != 0) ok = 0;
    return ok ? 0 : -1;
}

static int pkg_meta_write_ex(
    const char *meta_path,
    const char *version,
    const char *digest,
    size_t size,
    const char *owner,
    const char *styx_pubkey,
    const char *styx_sig
) {
    char safe_owner[128];
    pkg_sanitize_owner(owner, safe_owner, sizeof(safe_owner));
    char buf[1280];
    int n = snprintf(buf, sizeof(buf),
                     "version = \"%s\"\n"
                     "digest = \"%s\"\n"
                     "size = \"%zu\"\n",
                     version, digest, size);
    if (n < 0 || (size_t)n >= sizeof(buf)) return -1;
    size_t off = (size_t)n;
    if (safe_owner[0] != '\0') {
        n = snprintf(buf + off, sizeof(buf) - off, "owner = \"%s\"\n", safe_owner);
        if (n < 0 || off + (size_t)n >= sizeof(buf)) return -1;
        off += (size_t)n;
    }
    if (styx_pubkey && styx_sig &&
        pkg_is_valid_hex_n(styx_pubkey, 64u) && pkg_is_valid_hex_n(styx_sig, 128u)) {
        char norm_pk[65], norm_sig[129];
        pkg_normalize_hex_n(styx_pubkey, 64u, norm_pk);
        pkg_normalize_hex_n(styx_sig, 128u, norm_sig);
        n = snprintf(buf + off, sizeof(buf) - off,
                     "pubkey = \"%s\"\n"
                     "sig = \"%s\"\n",
                     norm_pk, norm_sig);
        if (n < 0 || off + (size_t)n >= sizeof(buf)) return -1;
        off += (size_t)n;
    }
    return pkg_write_atomic_0600(meta_path, (const uint8_t *)buf, off);
}

static int pkg_meta_read_ex(
    const char *meta_path,
    char *out_version,
    size_t vcap,
    char *out_digest,
    size_t dcap,
    size_t *out_size,
    char *out_owner,
    size_t ocap,
    char *out_pubkey,
    size_t pkcap,
    char *out_sig,
    size_t scap
) {
    pkg_copy_str(out_version, vcap, "0.1.0");
    if (dcap > 0) out_digest[0] = '\0';
    if (out_size) *out_size = 0;
    if (out_owner && ocap > 0) out_owner[0] = '\0';
    if (out_pubkey && pkcap > 0) out_pubkey[0] = '\0';
    if (out_sig && scap > 0) out_sig[0] = '\0';

    size_t len = 0;
    uint8_t *buf = pkg_read_regular_nofollow(meta_path, 65536U, &len);
    if (!buf) return -1;

    size_t pos = 0;
    while (pos < len) {
        size_t start = pos;
        while (pos < len && buf[pos] != '\n') pos++;
        size_t llen = pos - start;
        if (llen > 0 && buf[start + llen - 1] == '\r') llen--;
        if (pos < len && buf[pos] == '\n') pos++;

        const char *line = (const char *)(buf + start);
        char k[128], v[512];
        if (pkg_parse_dep_line_jud(line, llen, k, sizeof(k), v, sizeof(v))) {
            if (strcmp(k, "version") == 0) {
                pkg_sanitize_version(v, out_version, vcap);
            } else if (strcmp(k, "digest") == 0) {
                pkg_copy_str(out_digest, dcap, v);
            } else if (strcmp(k, "size") == 0 && out_size) {
                *out_size = (size_t)strtoull(v, NULL, 10);
            } else if (strcmp(k, "owner") == 0 && out_owner) {
                pkg_sanitize_owner(v, out_owner, ocap);
            } else if (strcmp(k, "pubkey") == 0 && out_pubkey) {
                if (pkg_is_valid_hex_n(v, 64u)) pkg_copy_str(out_pubkey, pkcap, v);
            } else if (strcmp(k, "sig") == 0 && out_sig) {
                if (pkg_is_valid_hex_n(v, 128u)) pkg_copy_str(out_sig, scap, v);
            }
        } else if (out_owner && llen > 6 && strncmp(line, "owner=", 6) == 0) {
            char raw_owner[128];
            size_t rlen = llen - 6;
            if (rlen >= sizeof(raw_owner)) rlen = sizeof(raw_owner) - 1;
            memcpy(raw_owner, line + 6, rlen);
            raw_owner[rlen] = '\0';
            pkg_sanitize_owner(raw_owner, out_owner, ocap);
        }
    }
    free(buf);
    return 0;
}

static int pkg_meta_read(
    const char *meta_path,
    char *out_version,
    size_t vcap,
    char *out_digest,
    size_t dcap,
    size_t *out_size,
    char *out_owner,
    size_t ocap
) {
    return pkg_meta_read_ex(meta_path, out_version, vcap, out_digest, dcap,
                            out_size, out_owner, ocap, NULL, 0, NULL, 0);
}

static int pkg_build_index_json(const char *reg_dir, const char *query, StrBuf *out_json) {
    DIR *d = opendir(reg_dir);
    if (!d) return -1;

    PkgStrList names;
    pkg_strlist_init(&names);
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        const char *fn = ent->d_name;
        size_t fnlen = strlen(fn);
        if (fnlen <= 7 || strcmp(fn + fnlen - 7, ".tar.gz") != 0) continue;
        char pname[128];
        size_t nlen = fnlen - 7;
        if (nlen == 0 || nlen >= sizeof(pname)) continue;
        memcpy(pname, fn, nlen);
        pname[nlen] = '\0';
        if (!pkg_validate_name_jud(pname)) continue;
        if (query && query[0] != '\0' && !pkg_contains_ci(pname, query)) continue;
        pkg_strlist_push(&names, pname);
    }
    closedir(d);

    if (names.len > 1) {
        qsort(names.items, names.len, sizeof(char *), pkg_cmp_strptr);
    }

    sb_append_char(out_json, '[');
    for (size_t i = 0; i < names.len; i++) {
        const char *name = names.items[i];
        char tar_path[4608];
        char meta_path[4608];
        snprintf(tar_path, sizeof(tar_path), "%s/%s.tar.gz", reg_dir, name);
        snprintf(meta_path, sizeof(meta_path), "%s/%s.meta", reg_dir, name);

        char ver[64];
        char dig[128];
        char owner[128];
        size_t sz = 0;
        int has_meta = (pkg_meta_read(meta_path, ver, sizeof(ver), dig, sizeof(dig), &sz, owner, sizeof(owner)) == 0);
        if (!has_meta || !pkg_is_valid_sha256_hex(dig) || sz == 0) {
            size_t tlen = 0;
            uint8_t *tbuf = pkg_read_regular_nofollow(tar_path, PKG_HTTP_MAX_BODY, &tlen);
            if (tbuf) {
                sz = tlen;
                if (!pkg_is_valid_sha256_hex(dig)) {
                    pkg_sha256_hex(tbuf, tlen, dig);
                }
                free(tbuf);
            }
        }
        if (i > 0) sb_append_char(out_json, ',');
        char item[768];
        snprintf(item, sizeof(item),
                 "{\"name\":\"%s\",\"version\":\"%s\",\"digest\":\"%s\",\"size\":%zu,\"owner\":\"%s\"}",
                 name, ver, dig, sz, owner);
        sb_append_cstr(out_json, item);
    }
    sb_append_char(out_json, ']');
    pkg_strlist_free(&names);
    return 0;
}

static void pkg_serve_send_response(
    int client_fd,
    int status_code,
    const char *reason,
    const char *content_type,
    const char *extra_headers,
    const uint8_t *body,
    size_t body_len
) {
    char hdr[2048];
    int n = snprintf(hdr, sizeof(hdr),
                     "HTTP/1.1 %d %s\r\n"
                     "Content-Type: %s\r\n"
                     "Content-Length: %zu\r\n"
                     "%s"
                     "Connection: close\r\n"
                     "\r\n",
                     status_code, reason, content_type, body_len,
                     extra_headers ? extra_headers : "");
    if (n > 0 && (size_t)n < sizeof(hdr)) {
        if (pkg_send_all(client_fd, (const uint8_t *)hdr, (size_t)n) == 0 && body && body_len > 0) {
            pkg_send_all(client_fd, body, body_len);
        }
    }
}

static void pkg_serve_send_json(int client_fd, int code, const char *reason, const char *json) {
    pkg_serve_send_response(client_fd, code, reason, "application/json", NULL,
                            (const uint8_t *)json, strlen(json));
}

static int pkg_users_handle_exists(const char *reg_dir, const char *handle, int *out_count) {
    if (out_count) *out_count = 0;
    char users_path[4608];
    snprintf(users_path, sizeof(users_path), "%s/.users", reg_dir);
    struct stat ust;
    if (lstat(users_path, &ust) != 0) {
        return (errno == ENOENT) ? 0 : -1;
    }
    if (!S_ISREG(ust.st_mode)) return -1;
    size_t len = 0;
    uint8_t *buf = pkg_read_regular_nofollow(users_path, 4U * 1024U * 1024U, &len);
    if (!buf) return -1;

    int found = 0;
    int count = 0;
    size_t pos = 0;
    while (pos < len) {
        size_t start = pos;
        while (pos < len && buf[pos] != '\n') pos++;
        size_t llen = pos - start;
        if (llen > 0 && buf[start + llen - 1] == '\r') llen--;
        if (pos < len && buf[pos] == '\n') pos++;
        if (llen == 0) continue;

        char line[256];
        size_t cpy = llen < sizeof(line) - 1 ? llen : sizeof(line) - 1;
        memcpy(line, buf + start, cpy);
        line[cpy] = '\0';

        char h[64] = {0};
        char d[128] = {0};
        if (sscanf(line, "%63s %127s", h, d) == 2) {
            count++;
            if (strcmp(h, handle) == 0) {
                found = 1;
            }
        }
    }
    free(buf);
    if (out_count) *out_count = count;
    return found;
}

static int pkg_users_lookup_digest(const char *reg_dir, const char *digest, char *out_handle, size_t cap) {
    if (cap > 0) out_handle[0] = '\0';
    if (!pkg_is_valid_sha256_hex(digest)) return 0;
    char users_path[4608];
    snprintf(users_path, sizeof(users_path), "%s/.users", reg_dir);
    struct stat ust;
    if (lstat(users_path, &ust) != 0 || !S_ISREG(ust.st_mode)) return 0;
    size_t len = 0;
    uint8_t *buf = pkg_read_regular_nofollow(users_path, 4U * 1024U * 1024U, &len);
    if (!buf) return 0;

    int found = 0;
    size_t pos = 0;
    while (pos < len) {
        size_t start = pos;
        while (pos < len && buf[pos] != '\n') pos++;
        size_t llen = pos - start;
        if (llen > 0 && buf[start + llen - 1] == '\r') llen--;
        if (pos < len && buf[pos] == '\n') pos++;
        if (llen == 0) continue;

        char line[256];
        size_t cpy = llen < sizeof(line) - 1 ? llen : sizeof(line) - 1;
        memcpy(line, buf + start, cpy);
        line[cpy] = '\0';

        char h[64] = {0};
        char d[128] = {0};
        if (sscanf(line, "%63s %127s", h, d) == 2 &&
            pkg_validate_handle(h) &&
            pkg_is_valid_sha256_hex(d) &&
            pkg_ct_sha256_hex_eq(d, digest)) {
            if (!found) {
                pkg_copy_str(out_handle, cap, h);
                found = 1;
            }
        }
    }
    free(buf);
    return found;
}

/* Returns 0 on success, -2 if PKG_MAX_USERS (4096) cap reached, -1 on I/O or format error. */
static int pkg_users_append(const char *reg_dir, const char *handle, const char *digest) {
    if (!pkg_validate_handle(handle) || !pkg_is_valid_sha256_hex(digest)) return -1;
    char norm_dig[65];
    pkg_normalize_hex64(digest, norm_dig);

    char users_path[4608];
    snprintf(users_path, sizeof(users_path), "%s/.users", reg_dir);

    size_t old_len = 0;
    uint8_t *old_buf = NULL;
    struct stat ust;
    if (lstat(users_path, &ust) == 0) {
        if (!S_ISREG(ust.st_mode)) return -1;
        old_buf = pkg_read_regular_nofollow(users_path, 4U * 1024U * 1024U, &old_len);
        if (!old_buf) return -1;
    } else if (errno != ENOENT) {
        return -1;
    }

    int user_count = 0;
    if (old_buf && old_len > 0) {
        size_t pos = 0;
        while (pos < old_len) {
            size_t start = pos;
            while (pos < old_len && old_buf[pos] != '\n') pos++;
            size_t llen = pos - start;
            if (llen > 0 && old_buf[start + llen - 1] == '\r') llen--;
            if (pos < old_len && old_buf[pos] == '\n') pos++;
            if (llen > 0) user_count++;
        }
    }
    if (user_count >= PKG_MAX_USERS) {
        free(old_buf);
        return -2;
    }

    char entry_line[160];
    int elen = snprintf(entry_line, sizeof(entry_line), "%s %s\n", handle, norm_dig);
    if (elen <= 0 || (size_t)elen >= sizeof(entry_line)) {
        free(old_buf);
        return -1;
    }

    int need_nl = (old_len > 0 && old_buf[old_len - 1] != '\n') ? 1 : 0;
    size_t new_len = old_len + (size_t)need_nl + (size_t)elen;
    uint8_t *new_buf = (uint8_t *)malloc(new_len + 1u);
    if (!new_buf) {
        free(old_buf);
        return -1;
    }
    size_t off = 0;
    if (old_len > 0) {
        memcpy(new_buf, old_buf, old_len);
        off += old_len;
        if (need_nl) new_buf[off++] = '\n';
    }
    memcpy(new_buf + off, entry_line, (size_t)elen);
    off += (size_t)elen;
    free(old_buf);

    int rc = pkg_write_atomic_0600(users_path, new_buf, off);
    free(new_buf);
    return rc;
}

static int pkg_generate_reg_token(char out_tok[64]) {
    uint8_t rnd[24];
    FILE *fp = fopen("/dev/urandom", "rb");
    if (!fp) return -1;
    size_t got = fread(rnd, 1, sizeof(rnd), fp);
    fclose(fp);
    if (got != sizeof(rnd)) return -1;

    static const char HEX[] = "0123456789abcdef";
    memcpy(out_tok, "jreg_", 5);
    for (size_t i = 0; i < sizeof(rnd); i++) {
        out_tok[5 + i * 2] = HEX[(rnd[i] >> 4) & 0xf];
        out_tok[5 + i * 2 + 1] = HEX[rnd[i] & 0xf];
    }
    out_tok[5 + sizeof(rnd) * 2] = '\0';
    return 0;
}

static int pkg_extract_register_handle(const uint8_t *body, size_t body_len, char *out, size_t cap) {
    if (cap > 0) out[0] = '\0';
    if (!body || body_len == 0) return 0;

    if (memchr(body, '{', body_len) != NULL) {
        if (pkg_json_extract_str((const char *)body, body_len, "handle", out, cap) && out[0] != '\0') {
            return 1;
        }
    }

    /* Form-encoded fallback: handle=<name> */
    char tmp[512];
    size_t cpy = body_len < sizeof(tmp) - 1 ? body_len : sizeof(tmp) - 1;
    memcpy(tmp, body, cpy);
    tmp[cpy] = '\0';

    const char *p = NULL;
    if (strncmp(tmp, "handle=", 7) == 0) {
        p = tmp + 7;
    } else {
        const char *f = strstr(tmp, "&handle=");
        if (f) p = f + 8;
    }
    if (!p) return 0;

    char raw[128];
    size_t rlen = 0;
    while (p[rlen] != '\0' && p[rlen] != '&' && p[rlen] != '\r' && p[rlen] != '\n' &&
           p[rlen] != ' ' && p[rlen] != '\t' && rlen + 1 < sizeof(raw)) {
        raw[rlen] = p[rlen];
        rlen++;
    }
    raw[rlen] = '\0';
    pkg_url_decode(raw, out, cap);
    return out[0] != '\0' ? 1 : 0;
}

static int pkg_resolve_caller_identity(
    const char *reg_dir,
    const char *admin_token,
    const char *a2id_url,
    const char *auth_hdr,
    char *out_id,
    size_t id_cap
) {
    if (id_cap > 0) out_id[0] = '\0';
    if (!auth_hdr || pkg_ascii_strncasecmp(auth_hdr, "Bearer ", 7) != 0) {
        return -1;
    }
    const char *raw_tok = auth_hdr + 7;
    while (*raw_tok == ' ' || *raw_tok == '\t') raw_tok++;
    char bearer[512];
    pkg_copy_str(bearer, sizeof(bearer), raw_tok);
    size_t blen = strlen(bearer);
    while (blen > 0 && (bearer[blen - 1] == ' ' || bearer[blen - 1] == '\t' ||
                        bearer[blen - 1] == '\r' || bearer[blen - 1] == '\n')) {
        bearer[--blen] = '\0';
    }
    if (blen == 0 || pkg_has_crlf(bearer)) return -1;

    /* 1. Admin token: compare SHA-256(bearer) == SHA-256(admin_token) via fir_2fa_ct_eq */
    if (admin_token && admin_token[0] != '\0' && pkg_ct_token_sha256_eq(bearer, admin_token)) {
        fir_2fa_memzero(bearer, sizeof(bearer));
        pkg_copy_str(out_id, id_cap, "admin");
        return 0;
    }

    /* 2. Self-registered user token in <reg_dir>/.users (64-hex SHA-256 + fir_2fa_ct_eq) */
    char dig[65];
    pkg_sha256_hex((const uint8_t *)bearer, blen, dig);
    char handle[64];
    if (pkg_users_lookup_digest(reg_dir, dig, handle, sizeof(handle))) {
        fir_2fa_memzero(bearer, sizeof(bearer));
        fir_2fa_memzero(dig, sizeof(dig));
        snprintf(out_id, id_cap, "user:%s", handle);
        return 0;
    }
    fir_2fa_memzero(dig, sizeof(dig));

    /* 3. OIDC userinfo verification via --a2id-url */
    if (a2id_url && a2id_url[0] != '\0') {
        PkgHttpResponse resp;
        if (pkg_http_request("GET", a2id_url, "", bearer, NULL, NULL, 0, &resp) == 0) {
            int ok = 0;
            if (resp.status_code == 200 && resp.body && resp.body_len > 0) {
                char uname[128] = {0};
                if (!pkg_json_extract_str((const char *)resp.body, resp.body_len, "preferred_username", uname, sizeof(uname)) ||
                    uname[0] == '\0') {
                    pkg_json_extract_str((const char *)resp.body, resp.body_len, "sub", uname, sizeof(uname));
                }
                char safe_u[96];
                pkg_sanitize_owner(uname, safe_u, sizeof(safe_u));
                if (safe_u[0] != '\0') {
                    snprintf(out_id, id_cap, "a2id:%s", safe_u);
                    ok = 1;
                }
            }
            pkg_http_response_free(&resp);
            if (ok) return 0;
        }
    }

    fir_2fa_memzero(bearer, sizeof(bearer));
    return -1;
}

/* Forward declaration so server PUT /pkg/<name> can run the C USTAR tar validator before publishing. */
static int pkg_validate_tar_archive(const char *tgz_path);

static int pkg_serve_lock_acquire(const char *reg_dir) {
    char lock_path[4608];
    int ln = snprintf(lock_path, sizeof(lock_path), "%s/.registry.lock", reg_dir);
    if (ln <= 0 || (size_t)ln >= sizeof(lock_path)) return -1;
    int lfd = open(lock_path, O_CREAT | O_RDWR | O_NOFOLLOW, 0600);
    if (lfd < 0) return -1;
    while (flock(lfd, LOCK_EX) < 0) {
        if (errno != EINTR) {
            close(lfd);
            return -1;
        }
    }
    return lfd;
}

static void pkg_serve_lock_release(int lfd) {
    if (lfd >= 0) {
        (void)flock(lfd, LOCK_UN);
        close(lfd);
    }
}

static void pkg_serve_handle_client(
    int client_fd,
    const char *reg_dir,
    const char *token,
    const char *a2id_url,
    int disable_register,
    const uint8_t *server_sign_sk,
    const uint8_t *pre_hdr,
    size_t pre_len,
    size_t pre_hdr_end
) {
    (void)server_sign_sk;
    double now_sec = pkg_monotonic_sec();
    double hdr_deadline = now_sec + (double)PKG_SERVE_HDR_TIMEOUT_S;
    double deadline = now_sec + 10.0;
    struct timeval tv;
    tv.tv_sec = PKG_SERVE_HDR_TIMEOUT_S;
    tv.tv_usec = 0;
    setsockopt(client_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(client_fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    uint8_t hdr_buf[PKG_HTTP_MAX_HEADERS + 1];
    size_t received = 0;
    size_t hdr_end = 0;
    int found_sep = 0;

    if (pre_hdr && pre_len > 0 && pre_len <= PKG_HTTP_MAX_HEADERS) {
        memcpy(hdr_buf, pre_hdr, pre_len);
        received = pre_len;
        hdr_end = pre_hdr_end;
        found_sep = 1;
    }

    while (!found_sep && received < PKG_HTTP_MAX_HEADERS) {
        if (pkg_monotonic_sec() > hdr_deadline) {
            pkg_serve_send_json(client_fd, 408, "Request Timeout", "{\"error\":\"request deadline exceeded\"}");
            return;
        }
        ssize_t n = recv(client_fd, hdr_buf + received, PKG_HTTP_MAX_HEADERS - received, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                pkg_serve_send_json(client_fd, 408, "Request Timeout", "{\"error\":\"request deadline exceeded\"}");
            }
            return;
        }
        if (n == 0) break;
        received += (size_t)n;
        for (size_t i = 0; i + 3 < received; i++) {
            if (hdr_buf[i] == '\r' && hdr_buf[i + 1] == '\n' &&
                hdr_buf[i + 2] == '\r' && hdr_buf[i + 3] == '\n') {
                hdr_end = i;
                found_sep = 1;
                break;
            }
        }
        if (found_sep) break;
    }
    if (!found_sep) {
        pkg_serve_send_json(client_fd, 400, "Bad Request", "{\"error\":\"malformed http request\"}");
        return;
    }
    hdr_buf[hdr_end] = '\0';

    /* Parse request line: METHOD TARGET HTTP/1.x */
    char *first_eol = strstr((char *)hdr_buf, "\r\n");
    size_t rline_len = first_eol ? (size_t)(first_eol - (char *)hdr_buf) : hdr_end;
    char rline[2048];
    if (rline_len >= sizeof(rline)) {
        pkg_serve_send_json(client_fd, 400, "Bad Request", "{\"error\":\"request line too long\"}");
        return;
    }
    memcpy(rline, hdr_buf, rline_len);
    rline[rline_len] = '\0';

    char method[16] = {0};
    char target[1024] = {0};
    if (sscanf(rline, "%15s %1023s", method, target) != 2) {
        pkg_serve_send_json(client_fd, 400, "Bad Request", "{\"error\":\"invalid request line\"}");
        return;
    }

    /* Parse headers strictly (before any body allocation) */
    size_t content_length = 0;
    int seen_cl = 0;
    int seen_auth = 0;
    int seen_dig = 0;
    int seen_ver = 0;
    int seen_styx_sig = 0;
    int seen_styx_pk = 0;
    char auth_hdr[512] = {0};
    char ver_hdr[64] = {0};
    char dig_hdr[128] = {0};
    char styx_sig_hdr[160] = {0};
    char styx_pk_hdr[80] = {0};
    int expect_continue = 0;

    size_t pos = first_eol ? (size_t)(first_eol - (char *)hdr_buf) + 2 : hdr_end;
    while (pos < hdr_end) {
        size_t lstart = pos;
        while (pos < hdr_end && hdr_buf[pos] != '\n') pos++;
        size_t llen = pos - lstart;
        if (llen > 0 && hdr_buf[lstart + llen - 1] == '\r') llen--;
        if (pos < hdr_end && hdr_buf[pos] == '\n') pos++;

        const char *h = (const char *)(hdr_buf + lstart);
        const char *col = (const char *)memchr(h, ':', llen);
        if (!col) continue;
        size_t klen = (size_t)(col - h);
        const char *val = col + 1;
        size_t vlen = llen - klen - 1;
        while (vlen > 0 && (*val == ' ' || *val == '\t')) { val++; vlen--; }
        while (vlen > 0 && (val[vlen - 1] == ' ' || val[vlen - 1] == '\t')) vlen--;

        if (klen == 14 && pkg_ascii_strncasecmp(h, "Content-Length", 14) == 0) {
            if (seen_cl) {
                fir_2fa_memzero(auth_hdr, sizeof(auth_hdr));
                pkg_serve_send_json(client_fd, 400, "Bad Request", "{\"error\":\"duplicate Content-Length header\"}");
                return;
            }
            seen_cl = 1;
            if (vlen == 0 || vlen >= 32) {
                fir_2fa_memzero(auth_hdr, sizeof(auth_hdr));
                pkg_serve_send_json(client_fd, 400, "Bad Request", "{\"error\":\"invalid Content-Length header\"}");
                return;
            }
            for (size_t di = 0; di < vlen; di++) {
                if (val[di] < '0' || val[di] > '9') {
                    fir_2fa_memzero(auth_hdr, sizeof(auth_hdr));
                    pkg_serve_send_json(client_fd, 400, "Bad Request", "{\"error\":\"invalid Content-Length header\"}");
                    return;
                }
            }
            char clbuf[32];
            memcpy(clbuf, val, vlen);
            clbuf[vlen] = '\0';
            errno = 0;
            char *endptr = NULL;
            unsigned long long cl_val = strtoull(clbuf, &endptr, 10);
            if (errno != 0 || endptr == clbuf || *endptr != '\0') {
                fir_2fa_memzero(auth_hdr, sizeof(auth_hdr));
                pkg_serve_send_json(client_fd, 400, "Bad Request", "{\"error\":\"invalid Content-Length header\"}");
                return;
            }
            if (cl_val > (unsigned long long)PKG_HTTP_MAX_BODY) {
                fir_2fa_memzero(auth_hdr, sizeof(auth_hdr));
                pkg_serve_send_json(client_fd, 413, "Payload Too Large", "{\"error\":\"payload too large\"}");
                return;
            }
            content_length = (size_t)cl_val;
        } else if (klen == 17 && pkg_ascii_strncasecmp(h, "Transfer-Encoding", 17) == 0) {
            fir_2fa_memzero(auth_hdr, sizeof(auth_hdr));
            pkg_serve_send_json(client_fd, 400, "Bad Request", "{\"error\":\"Transfer-Encoding not supported\"}");
            return;
        } else if (klen == 13 && pkg_ascii_strncasecmp(h, "Authorization", 13) == 0) {
            if (seen_auth || vlen >= sizeof(auth_hdr)) {
                fir_2fa_memzero(auth_hdr, sizeof(auth_hdr));
                pkg_serve_send_json(client_fd, 400, "Bad Request", "{\"error\":\"invalid or duplicate Authorization header\"}");
                return;
            }
            seen_auth = 1;
            memcpy(auth_hdr, val, vlen);
            auth_hdr[vlen] = '\0';
        } else if (klen == 17 && pkg_ascii_strncasecmp(h, "X-Judecca-Version", 17) == 0) {
            if (seen_ver) {
                fir_2fa_memzero(auth_hdr, sizeof(auth_hdr));
                pkg_serve_send_json(client_fd, 400, "Bad Request", "{\"error\":\"duplicate X-Judecca-Version header\"}");
                return;
            }
            seen_ver = 1;
            size_t cpy = vlen < sizeof(ver_hdr) - 1 ? vlen : sizeof(ver_hdr) - 1;
            memcpy(ver_hdr, val, cpy);
            ver_hdr[cpy] = '\0';
        } else if (klen == 16 && pkg_ascii_strncasecmp(h, "X-Judecca-Digest", 16) == 0) {
            if (seen_dig || vlen >= sizeof(dig_hdr)) {
                fir_2fa_memzero(auth_hdr, sizeof(auth_hdr));
                pkg_serve_send_json(client_fd, 400, "Bad Request", "{\"error\":\"invalid or duplicate X-Judecca-Digest header\"}");
                return;
            }
            seen_dig = 1;
            memcpy(dig_hdr, val, vlen);
            dig_hdr[vlen] = '\0';
        } else if (klen == 10 && pkg_ascii_strncasecmp(h, "X-Styx-Sig", 10) == 0) {
            if (seen_styx_sig || vlen >= sizeof(styx_sig_hdr)) {
                fir_2fa_memzero(auth_hdr, sizeof(auth_hdr));
                pkg_serve_send_json(client_fd, 400, "Bad Request", "{\"error\":\"invalid or duplicate X-Styx-Sig header\"}");
                return;
            }
            seen_styx_sig = 1;
            memcpy(styx_sig_hdr, val, vlen);
            styx_sig_hdr[vlen] = '\0';
        } else if (klen == 13 && pkg_ascii_strncasecmp(h, "X-Styx-Pubkey", 13) == 0) {
            if (seen_styx_pk || vlen >= sizeof(styx_pk_hdr)) {
                fir_2fa_memzero(auth_hdr, sizeof(auth_hdr));
                pkg_serve_send_json(client_fd, 400, "Bad Request", "{\"error\":\"invalid or duplicate X-Styx-Pubkey header\"}");
                return;
            }
            seen_styx_pk = 1;
            memcpy(styx_pk_hdr, val, vlen);
            styx_pk_hdr[vlen] = '\0';
        } else if (klen == 6 && pkg_ascii_strncasecmp(h, "Expect", 6) == 0) {
            if (vlen >= 12 && pkg_ascii_strncasecmp(val, "100-continue", 12) == 0) {
                expect_continue = 1;
            }
        }
    }

    /* Split target into path and query BEFORE allocating any request body */
    char path_only[1024];
    char query_only[512] = {0};
    const char *qmark = strchr(target, '?');
    if (qmark) {
        size_t plen = (size_t)(qmark - target);
        if (plen >= sizeof(path_only)) plen = sizeof(path_only) - 1;
        memcpy(path_only, target, plen);
        path_only[plen] = '\0';
        pkg_copy_str(query_only, sizeof(query_only), qmark + 1);
    } else {
        pkg_copy_str(path_only, sizeof(path_only), target);
    }

    /* GET requests MUST reject Content-Length > 0 immediately */
    if (strcmp(method, "GET") == 0 && content_length > 0) {
        fir_2fa_memzero(auth_hdr, sizeof(auth_hdr));
        pkg_serve_send_json(client_fd, 400, "Bad Request", "{\"error\":\"GET request must not carry a body\"}");
        return;
    }

    /* Pre-body route, method, auth, ownership, and per-route Content-Length checks */
    enum {
        PKG_ROUTE_INDEX = 1,
        PKG_ROUTE_SEARCH = 2,
        PKG_ROUTE_REGISTER = 3,
        PKG_ROUTE_PKG_GET = 4,
        PKG_ROUTE_PKG_PUT = 5
    };
    int route = 0;
    const char *pkg_name = NULL;
    char caller_id[128] = {0};
    char existing_owner[128] = {0};
    int has_existing_meta = 0;

    if (strcmp(path_only, "/index.json") == 0) {
        if (strcmp(method, "GET") != 0) {
            fir_2fa_memzero(auth_hdr, sizeof(auth_hdr));
            pkg_serve_send_json(client_fd, 405, "Method Not Allowed", "{\"error\":\"method not allowed\"}");
            return;
        }
        route = PKG_ROUTE_INDEX;
    } else if (strcmp(path_only, "/search") == 0) {
        if (strcmp(method, "GET") != 0) {
            fir_2fa_memzero(auth_hdr, sizeof(auth_hdr));
            pkg_serve_send_json(client_fd, 405, "Method Not Allowed", "{\"error\":\"method not allowed\"}");
            return;
        }
        route = PKG_ROUTE_SEARCH;
    } else if (strcmp(path_only, "/register") == 0) {
        if (strcmp(method, "POST") != 0) {
            fir_2fa_memzero(auth_hdr, sizeof(auth_hdr));
            pkg_serve_send_json(client_fd, 405, "Method Not Allowed", "{\"error\":\"method not allowed\"}");
            return;
        }
        if (disable_register) {
            fir_2fa_memzero(auth_hdr, sizeof(auth_hdr));
            pkg_serve_send_json(client_fd, 403, "Forbidden", "{\"ok\":false,\"error\":\"self-registration is disabled\"}");
            return;
        }
        if (content_length == 0) {
            fir_2fa_memzero(auth_hdr, sizeof(auth_hdr));
            pkg_serve_send_json(client_fd, 400, "Bad Request", "{\"ok\":false,\"error\":\"empty registration body\"}");
            return;
        }
        if (content_length > PKG_REGISTER_MAX_BODY) {
            fir_2fa_memzero(auth_hdr, sizeof(auth_hdr));
            pkg_serve_send_json(client_fd, 413, "Payload Too Large", "{\"ok\":false,\"error\":\"register payload exceeds 512 bytes\"}");
            return;
        }
        route = PKG_ROUTE_REGISTER;
    } else if (strncmp(path_only, "/pkg/", 5) == 0) {
        pkg_name = path_only + 5;
        if (!pkg_validate_name_jud(pkg_name)) {
            fir_2fa_memzero(auth_hdr, sizeof(auth_hdr));
            pkg_serve_send_json(client_fd, 400, "Bad Request", "{\"error\":\"invalid package name\"}");
            return;
        }
        if (strcmp(method, "GET") == 0) {
            route = PKG_ROUTE_PKG_GET;
        } else if (strcmp(method, "PUT") == 0) {
            /* Authenticate BEFORE reading/allocating large Content-Length */
            if (pkg_resolve_caller_identity(reg_dir, token, a2id_url, auth_hdr, caller_id, sizeof(caller_id)) != 0) {
                fir_2fa_memzero(auth_hdr, sizeof(auth_hdr));
                pkg_serve_send_json(client_fd, 401, "Unauthorized", "{\"ok\":false,\"error\":\"unauthorized\"}");
                return;
            }
            if (content_length == 0) {
                fir_2fa_memzero(auth_hdr, sizeof(auth_hdr));
                pkg_serve_send_json(client_fd, 400, "Bad Request", "{\"error\":\"empty package archive\"}");
                return;
            }
            /* Require non-empty valid 64-hex X-Judecca-Digest header (400 if missing/invalid) */
            if (!pkg_is_valid_sha256_hex(dig_hdr)) {
                fir_2fa_memzero(auth_hdr, sizeof(auth_hdr));
                pkg_serve_send_json(client_fd, 400, "Bad Request",
                                    "{\"error\":\"missing or invalid 64-hex X-Judecca-Digest header\"}");
                return;
            }
            /* Check existing package ownership BEFORE reading large body;
             * restrict ownerless .tar.gz (missing .meta or empty owner) strictly to admin!
             */
            char tar_path[4608];
            char meta_path[4608];
            snprintf(tar_path, sizeof(tar_path), "%s/%s.tar.gz", reg_dir, pkg_name);
            snprintf(meta_path, sizeof(meta_path), "%s/%s.meta", reg_dir, pkg_name);
            struct stat tst;
            int tar_exists = (lstat(tar_path, &tst) == 0);
            if (tar_exists && !S_ISREG(tst.st_mode)) {
                fir_2fa_memzero(auth_hdr, sizeof(auth_hdr));
                pkg_serve_send_json(client_fd, 500, "Internal Server Error", "{\"error\":\"corrupt package storage\"}");
                return;
            }
            char existing_ver[64];
            char existing_dig[128];
            size_t existing_sz = 0;
            has_existing_meta = (pkg_meta_read(meta_path, existing_ver, sizeof(existing_ver),
                                               existing_dig, sizeof(existing_dig), &existing_sz,
                                               existing_owner, sizeof(existing_owner)) == 0);
            if (tar_exists && (!has_existing_meta || existing_owner[0] == '\0')) {
                if (strcmp(caller_id, "admin") != 0) {
                    fir_2fa_memzero(auth_hdr, sizeof(auth_hdr));
                    pkg_serve_send_json(client_fd, 403, "Forbidden",
                                        "{\"ok\":false,\"error\":\"ownerless package restricted to admin\"}");
                    return;
                }
            } else if (has_existing_meta && existing_owner[0] != '\0' &&
                       strcmp(caller_id, "admin") != 0 && strcmp(caller_id, existing_owner) != 0) {
                fir_2fa_memzero(auth_hdr, sizeof(auth_hdr));
                pkg_serve_send_json(client_fd, 403, "Forbidden",
                                    "{\"ok\":false,\"error\":\"package owned by another publisher\"}");
                return;
            }
            char req_ver[64];
            pkg_sanitize_version(ver_hdr, req_ver, sizeof(req_ver));
            int ver_rc = pkg_versions_contains(reg_dir, pkg_name, req_ver);
            if (ver_rc < 0) {
                fir_2fa_memzero(auth_hdr, sizeof(auth_hdr));
                pkg_serve_send_json(client_fd, 500, "Internal Server Error",
                                    "{\"ok\":false,\"error\":\"failed to read version history\"}");
                return;
            }
            if (ver_rc > 0 ||
                (tar_exists && has_existing_meta && strcmp(existing_ver, req_ver) == 0)) {
                fir_2fa_memzero(auth_hdr, sizeof(auth_hdr));
                pkg_serve_send_json(client_fd, 409, "Conflict",
                                    "{\"ok\":false,\"error\":\"version already published; overwrite is forbidden\"}");
                return;
            }
            route = PKG_ROUTE_PKG_PUT;
        } else {
            fir_2fa_memzero(auth_hdr, sizeof(auth_hdr));
            pkg_serve_send_json(client_fd, 405, "Method Not Allowed", "{\"error\":\"method not allowed\"}");
            return;
        }
    } else {
        fir_2fa_memzero(auth_hdr, sizeof(auth_hdr));
        pkg_serve_send_json(client_fd, 404, "Not Found", "{\"error\":\"not found\"}");
        return;
    }

    fir_2fa_memzero(auth_hdr, sizeof(auth_hdr));

    /* Now safe to allocate & read body for authorized POST /register (<=512B) or PUT /pkg/<name> (<=64MiB) */
    uint8_t *body = NULL;
    size_t body_len = 0;
    if (content_length > 0) {
        if (expect_continue) {
            static const char CONT[] = "HTTP/1.1 100 Continue\r\n\r\n";
            pkg_send_all(client_fd, (const uint8_t *)CONT, sizeof(CONT) - 1);
        }
        body = (uint8_t *)malloc(content_length);
        if (!body) {
            pkg_serve_send_json(client_fd, 500, "Internal Server Error", "{\"error\":\"out of memory\"}");
            return;
        }
        size_t already = received - (hdr_end + 4);
        if (already > content_length) already = content_length;
        if (already > 0) {
            memcpy(body, hdr_buf + hdr_end + 4, already);
            body_len = already;
        }
        while (body_len < content_length) {
            if (pkg_monotonic_sec() > deadline) {
                free(body);
                pkg_serve_send_json(client_fd, 408, "Request Timeout", "{\"error\":\"request deadline exceeded\"}");
                return;
            }
            ssize_t n = recv(client_fd, body + body_len, content_length - body_len, 0);
            if (n < 0) {
                if (errno == EINTR) continue;
                free(body);
                return;
            }
            if (n == 0) break;
            body_len += (size_t)n;
        }
        if (body_len < content_length) {
            free(body);
            pkg_serve_send_json(client_fd, 400, "Bad Request", "{\"error\":\"incomplete request body\"}");
            return;
        }
    }

    /* Dispatch pre-validated route */
    if (route == PKG_ROUTE_INDEX) {
        StrBuf json;
        sb_init(&json);
        if (pkg_build_index_json(reg_dir, NULL, &json) != 0) {
            free(json.data);
            pkg_serve_send_json(client_fd, 500, "Internal Server Error", "{\"error\":\"failed to read registry\"}");
        } else {
            pkg_serve_send_response(client_fd, 200, "OK", "application/json", NULL,
                                    (const uint8_t *)json.data, json.len);
            free(json.data);
        }
    } else if (route == PKG_ROUTE_SEARCH) {
        char qval[256] = {0};
        if (strncmp(query_only, "q=", 2) == 0) {
            const char *amp = strchr(query_only + 2, '&');
            char raw_q[256];
            size_t rlen = amp ? (size_t)(amp - (query_only + 2)) : strlen(query_only + 2);
            if (rlen >= sizeof(raw_q)) rlen = sizeof(raw_q) - 1;
            memcpy(raw_q, query_only + 2, rlen);
            raw_q[rlen] = '\0';
            pkg_url_decode(raw_q, qval, sizeof(qval));
        }
        StrBuf json;
        sb_init(&json);
        if (pkg_build_index_json(reg_dir, qval, &json) != 0) {
            free(json.data);
            pkg_serve_send_json(client_fd, 500, "Internal Server Error", "{\"error\":\"failed to search registry\"}");
        } else {
            pkg_serve_send_response(client_fd, 200, "OK", "application/json", NULL,
                                    (const uint8_t *)json.data, json.len);
            free(json.data);
        }
    } else if (route == PKG_ROUTE_REGISTER) {
        char handle[64] = {0};
        int existing_users = 0;
        int hexists = 0;
        int rlock = pkg_serve_lock_acquire(reg_dir);
        if (rlock < 0) {
            pkg_serve_send_json(client_fd, 500, "Internal Server Error",
                                "{\"ok\":false,\"error\":\"failed to lock registry\"}");
        } else if (!pkg_extract_register_handle(body, body_len, handle, sizeof(handle)) || !pkg_validate_handle(handle)) {
            pkg_serve_send_json(client_fd, 400, "Bad Request",
                                "{\"ok\":false,\"error\":\"invalid handle (2..32 chars of [a-z0-9_-])\"}");
        } else if ((hexists = pkg_users_handle_exists(reg_dir, handle, &existing_users)) < 0) {
            pkg_serve_send_json(client_fd, 500, "Internal Server Error",
                                "{\"ok\":false,\"error\":\"failed to inspect users store\"}");
        } else if (hexists > 0) {
            pkg_serve_send_json(client_fd, 409, "Conflict",
                                "{\"ok\":false,\"error\":\"handle already taken\"}");
        } else if (existing_users >= PKG_MAX_USERS) {
            pkg_serve_send_json(client_fd, 403, "Forbidden",
                                "{\"ok\":false,\"error\":\"registry user limit (4096) reached\"}");
        } else {
            char new_tok[64];
            if (pkg_generate_reg_token(new_tok) != 0) {
                pkg_serve_send_json(client_fd, 500, "Internal Server Error",
                                    "{\"ok\":false,\"error\":\"failed to generate token\"}");
            } else {
                char tok_dig[65];
                pkg_sha256_hex((const uint8_t *)new_tok, strlen(new_tok), tok_dig);
                int arc = pkg_users_append(reg_dir, handle, tok_dig);
                if (arc == -2) {
                    fir_2fa_memzero(new_tok, sizeof(new_tok));
                    pkg_serve_send_json(client_fd, 403, "Forbidden",
                                        "{\"ok\":false,\"error\":\"registry user limit (4096) reached\"}");
                } else if (arc != 0) {
                    fir_2fa_memzero(new_tok, sizeof(new_tok));
                    pkg_serve_send_json(client_fd, 500, "Internal Server Error",
                                        "{\"ok\":false,\"error\":\"failed to save user\"}");
                } else {
                    char resp_json[256];
                    snprintf(resp_json, sizeof(resp_json),
                             "{\"ok\":true,\"handle\":\"%s\",\"token\":\"%s\"}",
                             handle, new_tok);
                    fir_2fa_memzero(new_tok, sizeof(new_tok));
                    pkg_serve_send_json(client_fd, 201, "Created", resp_json);
                    fir_2fa_memzero(resp_json, sizeof(resp_json));
                }
            }
        }
        pkg_serve_lock_release(rlock);
    } else if (route == PKG_ROUTE_PKG_GET) {
        char tar_path[4608];
        char meta_path[4608];
        snprintf(tar_path, sizeof(tar_path), "%s/%s.tar.gz", reg_dir, pkg_name);
        snprintf(meta_path, sizeof(meta_path), "%s/%s.meta", reg_dir, pkg_name);

        size_t tlen = 0;
        uint8_t *tbuf = pkg_read_regular_nofollow(tar_path, PKG_HTTP_MAX_BODY, &tlen);
        if (!tbuf) {
            pkg_serve_send_json(client_fd, 404, "Not Found", "{\"error\":\"package not found\"}");
        } else {
            char ver[64];
            char dig[128];
            char pk_hex[80];
            char sig_hex[160];
            size_t msz = 0;
            pk_hex[0] = '\0';
            sig_hex[0] = '\0';
            if (pkg_meta_read_ex(meta_path, ver, sizeof(ver), dig, sizeof(dig), &msz,
                                 NULL, 0, pk_hex, sizeof(pk_hex), sig_hex, sizeof(sig_hex)) != 0 ||
                !pkg_is_valid_sha256_hex(dig)) {
                pkg_sha256_hex(tbuf, tlen, dig);
            }
#ifdef FIR_ED25519_C_INCLUDED
            if ((pk_hex[0] == '\0' || sig_hex[0] == '\0') && server_sign_sk != NULL) {
                uint8_t sha_b[32], pk_b[32], sig_b[64], msg_b[47];
                pkg_sha256_bytes(tbuf, tlen, sha_b);
                fir_ed25519_pubkey(pk_b, server_sign_sk);
                fir_ed25519_build_v1_msg(msg_b, sha_b);
                fir_ed25519_sign(sig_b, msg_b, sizeof(msg_b), server_sign_sk, pk_b);
                (void)fir_2fa_hex_encode(pk_b, 32u, pk_hex, sizeof(pk_hex));
                (void)fir_2fa_hex_encode(sig_b, 64u, sig_hex, sizeof(sig_hex));
            }
#endif
            char extra[640];
            if (pkg_is_valid_hex_n(pk_hex, 64u) && pkg_is_valid_hex_n(sig_hex, 128u)) {
                snprintf(extra, sizeof(extra),
                         "X-Judecca-Digest: %s\r\n"
                         "X-Judecca-Version: %s\r\n"
                         "X-Styx-Pubkey: %s\r\n"
                         "X-Styx-Sig: %s\r\n",
                         dig, ver, pk_hex, sig_hex);
            } else {
                snprintf(extra, sizeof(extra),
                         "X-Judecca-Digest: %s\r\n"
                         "X-Judecca-Version: %s\r\n",
                         dig, ver);
            }
            pkg_serve_send_response(client_fd, 200, "OK", "application/gzip", extra, tbuf, tlen);
            free(tbuf);
        }
    } else if (route == PKG_ROUTE_PKG_PUT) {
        uint8_t computed_sha_bytes[32];
        char computed_dig[65];
        pkg_sha256_bytes(body, body_len, computed_sha_bytes);
        fir_2fa_hex_encode(computed_sha_bytes, sizeof(computed_sha_bytes), computed_dig, sizeof(computed_dig));

        if (!pkg_ct_sha256_hex_eq(dig_hdr, computed_dig)) {
            pkg_serve_send_json(client_fd, 400, "Bad Request", "{\"error\":\"digest mismatch\"}");
            free(body);
            return;
        }

        if (seen_styx_sig != seen_styx_pk) {
            pkg_serve_send_json(client_fd, 400, "Bad Request",
                                "{\"error\":\"X-Styx-Pubkey and X-Styx-Sig must be provided together\"}");
            free(body);
            return;
        }
        if (seen_styx_sig) {
            if (!pkg_is_valid_hex_n(styx_pk_hdr, 64u) || !pkg_is_valid_hex_n(styx_sig_hdr, 128u)) {
                pkg_serve_send_json(client_fd, 400, "Bad Request",
                                    "{\"error\":\"invalid hex in X-Styx-Pubkey or X-Styx-Sig\"}");
                free(body);
                return;
            }
#ifdef FIR_ED25519_C_INCLUDED
            uint8_t pub_b[32], sig_b[64], msg_b[47];
            if (fir_ed25519_parse_hex(styx_pk_hdr, 32u, pub_b) != 0 ||
                fir_ed25519_parse_hex(styx_sig_hdr, 64u, sig_b) != 0) {
                pkg_serve_send_json(client_fd, 400, "Bad Request",
                                    "{\"error\":\"malformed Ed25519 header bytes\"}");
                free(body);
                return;
            }
            fir_ed25519_build_v1_msg(msg_b, computed_sha_bytes);
            if (fir_ed25519_verify(sig_b, msg_b, sizeof(msg_b), pub_b) != 0) {
                pkg_serve_send_json(client_fd, 400, "Bad Request",
                                    "{\"error\":\"invalid Ed25519 signature in X-Styx-Sig\"}");
                free(body);
                return;
            }
#endif
        }

        char tar_path[4608];
        char meta_path[4608];
        snprintf(tar_path, sizeof(tar_path), "%s/%s.tar.gz", reg_dir, pkg_name);
        snprintf(meta_path, sizeof(meta_path), "%s/%s.meta", reg_dir, pkg_name);

        struct stat dst_st;
        if (lstat(tar_path, &dst_st) == 0 && !S_ISREG(dst_st.st_mode)) {
            pkg_serve_send_json(client_fd, 500, "Internal Server Error", "{\"error\":\"corrupt package storage\"}");
            free(body);
            return;
        }

        uint8_t rnd[8];
        if (fir_2fa_urandom(rnd, sizeof(rnd)) != 0) {
            pkg_serve_send_json(client_fd, 500, "Internal Server Error", "{\"error\":\"urandom failed\"}");
            free(body);
            return;
        }
        char rhex[17];
        fir_2fa_hex_encode(rnd, sizeof(rnd), rhex, sizeof(rhex));

        char staged_tar[4800];
        int sn = snprintf(staged_tar, sizeof(staged_tar), "%s/.pkg_stage_%d_%s.tar.gz",
                          reg_dir, (int)getpid(), rhex);
        if (sn <= 0 || (size_t)sn >= sizeof(staged_tar)) {
            pkg_serve_send_json(client_fd, 500, "Internal Server Error", "{\"error\":\"path too long\"}");
            free(body);
            return;
        }
        int sfd = open(staged_tar, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
        if (sfd < 0) {
            pkg_serve_send_json(client_fd, 500, "Internal Server Error", "{\"error\":\"failed to stage archive\"}");
            free(body);
            return;
        }
        (void)fchmod(sfd, 0600);
        size_t sw = 0;
        while (sw < body_len) {
            ssize_t w = write(sfd, body + sw, body_len - sw);
            if (w < 0) {
                if (errno == EINTR) continue;
                break;
            }
            sw += (size_t)w;
        }
        if (close(sfd) != 0 || sw != body_len) {
            (void)unlink(staged_tar);
            pkg_serve_send_json(client_fd, 500, "Internal Server Error", "{\"error\":\"failed to write staged archive\"}");
            free(body);
            return;
        }

        if (pkg_validate_tar_archive(staged_tar) != 0) {
            (void)unlink(staged_tar);
            pkg_serve_send_json(client_fd, 400, "Bad Request",
                                "{\"error\":\"rejected unsafe or malformed tar.gz archive\"}");
            free(body);
            return;
        }

        int plock = pkg_serve_lock_acquire(reg_dir);
        if (plock < 0) {
            (void)unlink(staged_tar);
            pkg_serve_send_json(client_fd, 500, "Internal Server Error", "{\"error\":\"failed to lock registry\"}");
            free(body);
            return;
        }
        char safe_ver[64];
        pkg_sanitize_version(ver_hdr, safe_ver, sizeof(safe_ver));
        int dst_exists = (lstat(tar_path, &dst_st) == 0);
        if (dst_exists && !S_ISREG(dst_st.st_mode)) {
            pkg_serve_lock_release(plock);
            (void)unlink(staged_tar);
            pkg_serve_send_json(client_fd, 500, "Internal Server Error", "{\"error\":\"corrupt package storage\"}");
            free(body);
            return;
        }
        char cur_ver[64], cur_dig[128], cur_owner[128];
        size_t cur_sz = 0;
        int cur_has_meta = (pkg_meta_read(meta_path, cur_ver, sizeof(cur_ver),
                                          cur_dig, sizeof(cur_dig), &cur_sz,
                                          cur_owner, sizeof(cur_owner)) == 0);
        int ver_rc = pkg_versions_contains(reg_dir, pkg_name, safe_ver);
        if (ver_rc < 0) {
            pkg_serve_lock_release(plock);
            (void)unlink(staged_tar);
            pkg_serve_send_json(client_fd, 500, "Internal Server Error",
                                "{\"ok\":false,\"error\":\"failed to read version history\"}");
            free(body);
            return;
        }
        if (ver_rc > 0 ||
            (dst_exists && cur_has_meta && strcmp(cur_ver, safe_ver) == 0)) {
            pkg_serve_lock_release(plock);
            (void)unlink(staged_tar);
            pkg_serve_send_json(client_fd, 409, "Conflict",
                                "{\"ok\":false,\"error\":\"version already published; overwrite is forbidden\"}");
            free(body);
            return;
        }
        if (rename(staged_tar, tar_path) != 0) {
            pkg_serve_lock_release(plock);
            (void)unlink(staged_tar);
            pkg_serve_send_json(client_fd, 500, "Internal Server Error", "{\"error\":\"failed to store package\"}");
            free(body);
            return;
        }
        if (cur_has_meta && cur_ver[0] != '\0') {
            (void)pkg_versions_append(reg_dir, pkg_name, cur_ver);
        }
        if (pkg_versions_append(reg_dir, pkg_name, safe_ver) != 0) {
            pkg_serve_lock_release(plock);
            pkg_serve_send_json(client_fd, 500, "Internal Server Error", "{\"error\":\"failed to store version history\"}");
            free(body);
            return;
        }

        const char *stored_owner = caller_id;
        if (cur_has_meta && cur_owner[0] != '\0' && strcmp(caller_id, "admin") == 0) {
            stored_owner = cur_owner;
        } else if (has_existing_meta && existing_owner[0] != '\0' && strcmp(caller_id, "admin") == 0) {
            stored_owner = existing_owner;
        }

        if (pkg_meta_write_ex(meta_path, safe_ver, computed_dig, body_len, stored_owner,
                              seen_styx_pk ? styx_pk_hdr : NULL,
                              seen_styx_sig ? styx_sig_hdr : NULL) != 0) {
            pkg_serve_lock_release(plock);
            pkg_serve_send_json(client_fd, 500, "Internal Server Error", "{\"error\":\"failed to store metadata\"}");
            free(body);
            return;
        }
        pkg_serve_lock_release(plock);

        char resp_json[512];
        snprintf(resp_json, sizeof(resp_json),
                 "{\"ok\":true,\"name\":\"%.64s\",\"digest\":\"%.64s\",\"owner\":\"%.128s\"}",
                 pkg_name, computed_dig, stored_owner);
        pkg_serve_send_json(client_fd, 201, "Created", resp_json);
    }

    free(body);
}

static int pkg_tar_entry_path_is_safe(const char *entry_path) {
    if (!entry_path || entry_path[0] == '\0') return 0;
    if (entry_path[0] == '/' || entry_path[0] == '\\' || entry_path[0] == '-') return 0;
    for (const char *q = entry_path; *q != '\0'; q++) {
        unsigned char c = (unsigned char)*q;
        if (c == '\\' || c < 0x20u || c == 0x7fu) return 0;
    }
    const char *p = entry_path;
    int has_real_segment = 0;
    while (*p != '\0') {
        const char *slash = strchr(p, '/');
        size_t clen = slash ? (size_t)(slash - p) : strlen(p);
        if (clen == 0) {
            /* Only allow a single trailing '/' for directory entries, never '//' */
            if (slash && slash[1] == '\0' && has_real_segment) break;
            return 0;
        }
        if (clen == 2 && p[0] == '.' && p[1] == '.') return 0;
        if (clen == 17 && memcmp(p, ".judecca_packages", 17) == 0) return 0;
        if (clen == 4 && memcmp(p, ".git", 4) == 0) return 0;
        if (!(clen == 1 && p[0] == '.')) {
            has_real_segment = 1;
        }
        if (!slash) break;
        p = slash + 1;
    }
    return has_real_segment;
}

static int pkg_tar_block_is_zero(const uint8_t blk[512]) {
    uint8_t acc = 0;
    for (size_t i = 0; i < 512u; i++) acc |= blk[i];
    return acc == 0;
}

static int pkg_tar_parse_octal(const uint8_t *field, size_t len, uint64_t *out_val) {
    /* Reject GNU base-256 binary extension (high bit set) */
    if (len == 0 || (field[0] & 0x80u) != 0) return -1;
    size_t i = 0;
    while (i < len && field[i] == ' ') i++;
    uint64_t val = 0;
    int digits = 0;
    while (i < len && field[i] >= '0' && field[i] <= '7') {
        uint64_t d = (uint64_t)(field[i] - '0');
        if (val > (UINT64_MAX >> 3)) return -1;
        val = (val << 3) | d;
        digits++;
        i++;
    }
    if (digits == 0) return -1;
    while (i < len) {
        if (field[i] != ' ' && field[i] != '\0') return -1;
        i++;
    }
    *out_val = val;
    return 0;
}

/* Read an exact 512-byte tar block: returns 1 if 512 bytes read, 0 on clean EOF, -1 on error/partial block. */
static int pkg_tar_read_block(int fd, uint8_t blk[512]) {
    size_t got = 0;
    while (got < 512u) {
        ssize_t r = read(fd, blk + got, 512u - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) {
            return (got == 0) ? 0 : -1;
        }
        got += (size_t)r;
    }
    return 1;
}

/* Pure-C 512-byte USTAR tar block validator piping `gzip -dc -- <tgz_path>`:
 * - Enforces hard 64 MiB uncompressed cap & 2048 entry cap.
 * - Verifies USTAR header checksum.
 * - Allows ONLY typeflag '0' / '\0' (regular file) and '5' (directory).
 * - Rejects symlinks ('2'), hardlinks ('1'), devices/FIFOs, PAX/GNU overrides ('x','g','L','K'),
 *   non-empty linkname, '.judecca_packages', '..', leading '/' or '-', and control chars.
 */
static int pkg_validate_tar_archive(const char *tgz_path) {
    if (!tgz_path || tgz_path[0] == '\0' || tgz_path[0] == '-') return -1;
    struct stat tst;
    if (lstat(tgz_path, &tst) != 0 || !S_ISREG(tst.st_mode) ||
        tst.st_size <= 0 || (uint64_t)tst.st_size > (uint64_t)PKG_HTTP_MAX_BODY) {
        return -1;
    }

    int pfd[2];
    if (pipe(pfd) != 0) return -1;
    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return -1;
    }
    if (pid == 0) {
        close(pfd[0]);
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            (void)dup2(devnull, STDIN_FILENO);
            (void)dup2(devnull, STDERR_FILENO);
        }
        if (dup2(pfd[1], STDOUT_FILENO) < 0) _exit(127);
        if (devnull > 2) close(devnull);
        close(pfd[1]);
        char *argv[5];
        argv[0] = "gzip";
        argv[1] = "-dc";
        argv[2] = "--";
        argv[3] = (char *)tgz_path;
        argv[4] = NULL;
        execvp("gzip", argv);
        _exit(127);
    }
    close(pfd[1]);

    size_t total_uncompressed = 0;
    int entry_count = 0;
    int saw_eof_zero = 0;
    int valid = 1;
    uint8_t blk[512];

    for (;;) {
        int rr = pkg_tar_read_block(pfd[0], blk);
        if (rr < 0) {
            valid = 0;
            break;
        }
        if (rr == 0) {
            break;
        }
        if (total_uncompressed > PKG_TAR_MAX_UNCOMPRESSED - 512u) {
            valid = 0;
            break;
        }
        total_uncompressed += 512u;

        if (pkg_tar_block_is_zero(blk)) {
            saw_eof_zero = 1;
            continue;
        }
        if (saw_eof_zero) {
            valid = 0;
            break;
        }
        if (++entry_count > PKG_TAR_MAX_ENTRIES) {
            valid = 0;
            break;
        }

        /* 1. Verify 512-byte USTAR header checksum (offset 148, 8 bytes) */
        uint64_t expected_sum = 0;
        if (pkg_tar_parse_octal(blk + 148, 8u, &expected_sum) != 0) {
            valid = 0;
            break;
        }
        uint64_t unsigned_sum = 0;
        int64_t signed_sum = 0;
        for (size_t i = 0; i < 512u; i++) {
            uint8_t b = (i >= 148u && i < 156u) ? (uint8_t)' ' : blk[i];
            unsigned_sum += (uint64_t)b;
            signed_sum += (int64_t)(int8_t)b;
        }
        if (expected_sum != unsigned_sum &&
            !(signed_sum >= 0 && expected_sum == (uint64_t)signed_sum)) {
            valid = 0;
            break;
        }

        /* 2. Strict typeflag allowlist: ONLY '0'/'\0' (regular file) and '5' (directory) */
        uint8_t typeflag = blk[156];
        if (typeflag != '0' && typeflag != '\0' && typeflag != '5') {
            valid = 0;
            break;
        }

        /* 3. Regular files and directories must never carry a linkname (offset 157, 100 bytes) */
        for (size_t i = 157u; i < 257u; i++) {
            if (blk[i] != '\0') {
                valid = 0;
                break;
            }
        }
        if (!valid) break;

        /* 4. Reconstruct & validate entry path (USTAR prefix[155] @ 345 + name[100] @ 0) */
        size_t nlen = 0;
        while (nlen < 100u && blk[nlen] != '\0') nlen++;
        size_t plen = 0;
        while (plen < 155u && blk[345u + plen] != '\0') plen++;
        if (nlen == 0) {
            valid = 0;
            break;
        }

        char name_part[104];
        memcpy(name_part, blk, nlen);
        name_part[nlen] = '\0';

        char full_path[264];
        if (plen > 0) {
            char prefix_part[160];
            memcpy(prefix_part, blk + 345u, plen);
            prefix_part[plen] = '\0';
            if (!pkg_tar_entry_path_is_safe(prefix_part)) {
                valid = 0;
                break;
            }
            snprintf(full_path, sizeof(full_path), "%s/%s", prefix_part, name_part);
        } else {
            snprintf(full_path, sizeof(full_path), "%s", name_part);
        }
        int is_dot_root_dir = (typeflag == '5' &&
                               (strcmp(full_path, ".") == 0 || strcmp(full_path, "./") == 0));
        if (!is_dot_root_dir && !pkg_tar_entry_path_is_safe(full_path)) {
            valid = 0;
            break;
        }

        /* 5. Parse octal file size (offset 124, 12 bytes) and skip exact 512-byte data blocks */
        uint64_t fsize = 0;
        if (pkg_tar_parse_octal(blk + 124, 12u, &fsize) != 0) {
            valid = 0;
            break;
        }
        if (typeflag == '5' && fsize != 0) {
            valid = 0;
            break;
        }
        if (fsize > (uint64_t)PKG_TAR_MAX_UNCOMPRESSED) {
            valid = 0;
            break;
        }
        uint64_t data_blocks = (fsize + 511ULL) / 512ULL;
        if (data_blocks * 512ULL > (uint64_t)(PKG_TAR_MAX_UNCOMPRESSED - total_uncompressed)) {
            valid = 0;
            break;
        }
        for (uint64_t bi = 0; bi < data_blocks; bi++) {
            if (pkg_tar_read_block(pfd[0], blk) != 1) {
                valid = 0;
                break;
            }
            total_uncompressed += 512u;
        }
        if (!valid) break;
    }

    if (!valid) {
        (void)kill(pid, SIGKILL);
    }
    close(pfd[0]);

    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) return -1;
    }
    if (!valid || !WIFEXITED(status) || WEXITSTATUS(status) != 0 || entry_count <= 0) {
        return -1;
    }
    return 0;
}

static int pkg_fetch_from_registry(const char *spec, const char *out_dir) {
    /* spec format: registry:http://host:port[/prefix]/<name> */
    const char *rest = spec + 9;
    const char *last_slash = strrchr(rest, '/');
    if (!last_slash || last_slash == rest || last_slash[1] == '\0') {
        fprintf(stderr, "E5013: malformed registry dependency spec '%s'\n", spec);
        return -1;
    }
    char reg_url[1024];
    size_t ulen = (size_t)(last_slash - rest);
    if (ulen >= sizeof(reg_url)) {
        fprintf(stderr, "E5013: registry URL too long in '%s'\n", spec);
        return -1;
    }
    memcpy(reg_url, rest, ulen);
    reg_url[ulen] = '\0';

    const char *pkg_name = last_slash + 1;
    if (!pkg_validate_name_jud(pkg_name)) {
        fprintf(stderr, "E5001: invalid package name '%s' in registry spec\n", pkg_name);
        return -1;
    }

    char req_path[256];
    snprintf(req_path, sizeof(req_path), "/pkg/%s", pkg_name);

    PkgHttpResponse resp;
    if (pkg_http_request("GET", reg_url, req_path, NULL, NULL, NULL, 0, &resp) != 0) {
        return -1;
    }
    if (resp.status_code != 200 || !resp.body || resp.body_len == 0) {
        fprintf(stderr, "E5013: registry GET %s%s failed (HTTP %d)\n", reg_url, req_path, resp.status_code);
        pkg_http_response_free(&resp);
        return -1;
    }

    /* Verify tarball digest via SHA-256 + constant-time fir_2fa_ct_eq (required unless --allow-unsigned) */
    uint8_t computed_sha_bytes[32];
    char computed_dig[65];
    pkg_sha256_bytes(resp.body, resp.body_len, computed_sha_bytes);
    fir_2fa_hex_encode(computed_sha_bytes, sizeof(computed_sha_bytes), computed_dig, sizeof(computed_dig));
    memcpy(g_pkg_last_fetch_archive_sha, computed_dig, 65u);

    if (resp.digest[0] == '\0') {
        if (!g_pkg_allow_unsigned) {
            fprintf(stderr, "E5013: registry response for '%s' missing required X-Judecca-Digest header (use --allow-unsigned to override)\n",
                    pkg_name);
            pkg_http_response_free(&resp);
            return -1;
        }
    } else if (!pkg_ct_sha256_hex_eq(resp.digest, computed_dig)) {
        fprintf(stderr, "E5013: registry download SHA-256 digest mismatch for '%s' (header %s, computed %s)\n",
                pkg_name, resp.digest, computed_dig);
        pkg_http_response_free(&resp);
        return -1;
    }

    /* H8: Ed25519 publisher/registry signature verification + TOFU & explicit pinning */
    int has_sig_hdr = (resp.styx_sig[0] != '\0' || resp.styx_pubkey[0] != '\0');
    int sig_verified = 0;
    char norm_resp_pk[65];
    norm_resp_pk[0] = '\0';

    if (has_sig_hdr) {
        if (!pkg_is_valid_hex_n(resp.styx_pubkey, 64u) || !pkg_is_valid_hex_n(resp.styx_sig, 128u)) {
            fprintf(stderr, "E5031: malformed X-Styx-Pubkey or X-Styx-Sig header for '%s'\n", pkg_name);
            pkg_http_response_free(&resp);
            return -1;
        }
        pkg_normalize_hex64(resp.styx_pubkey, norm_resp_pk);
#ifdef FIR_ED25519_C_INCLUDED
        {
            uint8_t pk_b[32], sig_b[64], msg_b[47];
            if (fir_ed25519_parse_hex(resp.styx_pubkey, 32u, pk_b) != 0 ||
                fir_ed25519_parse_hex(resp.styx_sig, 64u, sig_b) != 0) {
                fprintf(stderr, "E5031: failed to decode Ed25519 signature headers for '%s'\n", pkg_name);
                pkg_http_response_free(&resp);
                return -1;
            }
            fir_ed25519_build_v1_msg(msg_b, computed_sha_bytes);
            if (fir_ed25519_verify(sig_b, msg_b, sizeof(msg_b), pk_b) != 0) {
                fprintf(stderr, "E5031: invalid Ed25519 signature for '%s' (pubkey=%s)\n",
                        pkg_name, norm_resp_pk);
                pkg_http_response_free(&resp);
                return -1;
            }
            sig_verified = 1;
        }
#else
        if (g_pkg_has_pin_pubkey) {
            fprintf(stderr, "E5031: Ed25519 verification is not enabled in this build\n");
            pkg_http_response_free(&resp);
            return -1;
        }
#endif
    }

    char pkg_ver[64];
    if (resp.version[0] != '\0') {
        pkg_sanitize_version(resp.version, pkg_ver, sizeof(pkg_ver));
    } else {
        pkg_copy_str(pkg_ver, sizeof(pkg_ver), "latest");
    }
    char pkg_trust_key[256];
    snprintf(pkg_trust_key, sizeof(pkg_trust_key), "%s@%s", pkg_name, pkg_ver);

    char pinned_reg_pk[65];
    char pinned_pkg_sha[65];
    int has_pinned_reg_pk = pkg_trust_lookup("registry", reg_url, pinned_reg_pk);
    int has_pinned_pkg_sha = pkg_trust_lookup("pkg", pkg_trust_key, pinned_pkg_sha);
    if (has_pinned_reg_pk < 0 || has_pinned_pkg_sha < 0) {
        fprintf(stderr, "E5032: failed to read ~/.styx/trusted_keys safely\n");
        pkg_http_response_free(&resp);
        return -1;
    }

    /* Check explicit --pin-pubkey (E5031) */
    if (g_pkg_has_pin_pubkey) {
        if (!sig_verified || !pkg_ct_sha256_hex_eq(norm_resp_pk, g_pkg_pin_pubkey)) {
            fprintf(stderr,
                    "E5031: --pin-pubkey verification failed for '%s' (expected %s, got %s)\n",
                    pkg_name, g_pkg_pin_pubkey,
                    sig_verified ? norm_resp_pk : "<unsigned>");
            pkg_http_response_free(&resp);
            return -1;
        }
    }

    /* Check TOFU pinned registry pubkey for key rotation / MITM (E5032) */
    if (has_pinned_reg_pk == 1) {
        if (!has_sig_hdr || !sig_verified) {
            fprintf(stderr,
                    "E5032: key downgrade / MITM alert for registry '%s' (pinned pubkey %s, but response is unsigned)\n",
                    reg_url, pinned_reg_pk);
            pkg_http_response_free(&resp);
            return -1;
        }
        if (!pkg_ct_sha256_hex_eq(norm_resp_pk, pinned_reg_pk)) {
            fprintf(stderr,
                    "E5032: key rotation / MITM alert for registry '%s' (pinned pubkey %s, received %s)\n",
                    reg_url, pinned_reg_pk, norm_resp_pk);
            pkg_http_response_free(&resp);
            return -1;
        }
    }

    /* Check TOFU pinned package digest for unexpected silent tampering (E5032) */
    if (has_pinned_pkg_sha == 1) {
        int explicitly_overridden = (g_pkg_has_pin_sha256 && pkg_ct_sha256_hex_eq(computed_dig, g_pkg_pin_sha256));
        if (!explicitly_overridden && !pkg_ct_sha256_hex_eq(computed_dig, pinned_pkg_sha)) {
            fprintf(stderr,
                    "E5032: pinned package digest mismatch for '%s' (trusted_keys=%s, received=%s)\n",
                    pkg_trust_key, pinned_pkg_sha, computed_dig);
            pkg_http_response_free(&resp);
            return -1;
        }
    }

    int archive_sha_pinned_ok = (g_pkg_has_pin_sha256 && pkg_ct_sha256_hex_eq(computed_dig, g_pkg_pin_sha256));
    g_pkg_last_fetch_pin_satisfied = archive_sha_pinned_ok;

    /* Check --require-pinned-key / STYX_REQUIRE_PINNED=1 (E5033) */
    {
        int has_trust_anchor = g_pkg_has_pin_pubkey || g_pkg_has_pin_sha256 ||
                               (has_pinned_reg_pk == 1 && sig_verified) ||
                               (has_pinned_pkg_sha == 1);
        if (g_pkg_require_pinned_key && !has_trust_anchor) {
            fprintf(stderr,
                    "E5033: refusing unpinned first install of '%s' from '%s' (--require-pinned-key / STYX_REQUIRE_PINNED=1); "
                    "pass --pin-pubkey, --pin-sha256, or pre-pin in ~/.styx/trusted_keys\n",
                    pkg_name, reg_url);
            pkg_http_response_free(&resp);
            return -1;
        }
    }

    char tmp_dir[] = "/tmp/judecca_pkg_XXXXXX";
    if (!mkdtemp(tmp_dir)) {
        fprintf(stderr, "E5013: failed to create private temp dir\n");
        pkg_http_response_free(&resp);
        return -1;
    }
    (void)chmod(tmp_dir, 0700);
    char tmp_tar[4096];
    snprintf(tmp_tar, sizeof(tmp_tar), "%s/pkg.tar.gz", tmp_dir);
    if (pkg_write_atomic_0600(tmp_tar, resp.body, resp.body_len) != 0) {
        cli_rm_rf(tmp_dir);
        fprintf(stderr, "E5013: failed to write temporary archive %s\n", tmp_tar);
        pkg_http_response_free(&resp);
        return -1;
    }
    pkg_http_response_free(&resp);

    if (pkg_validate_tar_archive(tmp_tar) != 0) {
        cli_rm_rf(tmp_dir);
        fprintf(stderr, "E5013: rejected unsafe or malformed archive entry in package '%s'\n", pkg_name);
        return -1;
    }

    if (cli_mkdir_p(out_dir) != 0) {
        cli_rm_rf(tmp_dir);
        fprintf(stderr, "E5004: failed to create directory %s\n", out_dir);
        return -1;
    }

    char *tar_argv[10];
    int ti = 0;
    tar_argv[ti++] = "tar";
    tar_argv[ti++] = "--no-same-owner";
    tar_argv[ti++] = "--no-same-permissions";
    tar_argv[ti++] = "--no-overwrite-dir";
    tar_argv[ti++] = "-xzf";
    tar_argv[ti++] = tmp_tar;
    tar_argv[ti++] = "-C";
    tar_argv[ti++] = (char *)out_dir;
    tar_argv[ti]   = NULL;
    int trc = run_process(tar_argv);
    cli_rm_rf(tmp_dir);
    if (trc != 0) {
        cli_rm_rf(out_dir);
        fprintf(stderr, "E5013: failed to extract package archive for '%s'\n", pkg_name);
        return -1;
    }
    if (pkg_reject_nonregular_tree(out_dir) != 0) {
        cli_rm_rf(out_dir);
        return -1;
    }

    /* If --pin-sha256 did not match archive SHA-256, check extracted tree SHA-256 before failing closed (E5030). */
    if (g_pkg_has_pin_sha256 && !archive_sha_pinned_ok) {
        char tree_dig[65];
        if (pkg_hash_directory(out_dir, tree_dig) != 0 ||
            !pkg_ct_sha256_hex_eq(tree_dig, g_pkg_pin_sha256)) {
            cli_rm_rf(out_dir);
            fprintf(stderr,
                    "E5030: --pin-sha256 mismatch for '%s' (expected %s, archive %s)\n",
                    pkg_name, g_pkg_pin_sha256, computed_dig);
            return -1;
        }
        g_pkg_last_fetch_pin_satisfied = 1;
    }

    /* Record TOFU entries cleanly after all verification & extraction checks pass */
    if (has_pinned_reg_pk == 0 && sig_verified) {
        (void)pkg_trust_record("registry", reg_url, norm_resp_pk);
    }
    if (has_pinned_pkg_sha == 0) {
        (void)pkg_trust_record("pkg", pkg_trust_key, computed_dig);
    }
    if (has_pinned_reg_pk == 0 && has_pinned_pkg_sha == 0 &&
        !g_pkg_has_pin_pubkey && !g_pkg_has_pin_sha256) {
        char tpath[4200];
        if (pkg_trust_store_path(tpath, sizeof(tpath)) != 0) {
            pkg_copy_str(tpath, sizeof(tpath), "~/.styx/trusted_keys");
        }
        if (sig_verified) {
            fprintf(stderr,
                    "[styx TOFU] first install of '%s' from %s (sha256=%s, pubkey=%s) -- pinned in %s\n",
                    pkg_trust_key, reg_url, computed_dig, norm_resp_pk, tpath);
        } else {
            fprintf(stderr,
                    "[styx TOFU] first install of '%s' from %s (sha256=%s) -- recorded in %s\n",
                    pkg_trust_key, reg_url, computed_dig, tpath);
        }
        fflush(stderr);
    }
    return 0;
}

static int pkg_is_git_url(const char *spec) {
    return strncmp(spec, "http://", 7) == 0 ||
           strncmp(spec, "https://", 8) == 0 ||
           strncmp(spec, "git@", 4) == 0;
}

static int pkg_fetch_dep(const char *name, const char *spec, char *out_dir, size_t out_cap) {
    if (!pkg_validate_name_jud(name)) {
        fprintf(stderr, "E5001: invalid dependency name '%s'\n", name);
        return -1;
    }
    if (cli_mkdir_p(".judecca_packages") != 0) {
        fprintf(stderr, "E5004: failed to create .judecca_packages\n");
        return -1;
    }
    struct stat pst;
    if (lstat(".judecca_packages", &pst) != 0 || !S_ISDIR(pst.st_mode)) {
        fprintf(stderr, "E5004: .judecca_packages is not a real directory\n");
        return -1;
    }
    snprintf(out_dir, out_cap, ".judecca_packages/%s", name);
    cli_rm_rf(out_dir);

    if (strncmp(spec, "file://", 7) == 0) {
        fprintf(stderr, "E5004: file:// git URLs are disabled ('%s'); use a local directory path or https:// URL\n", spec);
        return -1;
    }

    if (strncmp(spec, "registry:", 9) == 0) {
        return pkg_fetch_from_registry(spec, out_dir);
    }

    if (pkg_is_git_url(spec)) {
        if (spec[0] == '-' || strncmp(spec, "git@-", 5) == 0) {
            fprintf(stderr, "E5004: rejected unsafe git URL '%s'\n", spec);
            return -1;
        }
        char *git_argv[16];
        int gi = 0;
        git_argv[gi++] = "git";
        git_argv[gi++] = "-c";
        git_argv[gi++] = "core.symlinks=false";
        git_argv[gi++] = "-c";
        git_argv[gi++] = "protocol.file.allow=never";
        git_argv[gi++] = "clone";
        git_argv[gi++] = "--depth";
        git_argv[gi++] = "1";
        git_argv[gi++] = "--no-tags";
        git_argv[gi++] = "--";
        git_argv[gi++] = (char *)spec;
        git_argv[gi++] = out_dir;
        git_argv[gi]   = NULL;
        if (run_process(git_argv) != 0) {
            cli_rm_rf(out_dir);
            fprintf(stderr, "E5004: git clone failed for %s (%s)\n", name, spec);
            return -1;
        }
        char git_dir[4608];
        snprintf(git_dir, sizeof(git_dir), "%s/.git", out_dir);
        cli_rm_rf(git_dir);
        if (pkg_reject_nonregular_tree(out_dir) != 0) {
            cli_rm_rf(out_dir);
            return -1;
        }
        return 0;
    }

    struct stat st;
    if (lstat(spec, &st) != 0 || !S_ISDIR(st.st_mode)) {
        fprintf(stderr, "E5004: local package path not found or not a real directory: %s\n", spec);
        return -1;
    }
    if (pkg_copy_dir_recursive(spec, out_dir) != 0) {
        cli_rm_rf(out_dir);
        return -1;
    }
    if (pkg_reject_nonregular_tree(out_dir) != 0) {
        cli_rm_rf(out_dir);
        return -1;
    }
    return 0;
}

static int pkg_is_word_header_line(const char *line, size_t len) {
    size_t i = 0;
    while (i < len && (line[i] == ' ' || line[i] == '\t')) i++;
    size_t j = len;
    while (j > i && (line[j - 1] == ' ' || line[j - 1] == '\t' || line[j - 1] == '\r' || line[j - 1] == '\n')) j--;
    size_t n = j - i;
    const char *s = line + i;
    return (n == 8 && memcmp(s, "word u8;", 8) == 0) ||
           (n == 9 && memcmp(s, "word u16;", 9) == 0) ||
           (n == 9 && memcmp(s, "word u32;", 9) == 0) ||
           (n == 9 && memcmp(s, "word u64;", 9) == 0) ||
           (n == 4 && memcmp(s, "%u8;", 4) == 0) ||
           (n == 5 && memcmp(s, "%u16;", 5) == 0) ||
           (n == 5 && memcmp(s, "%u32;", 5) == 0) ||
           (n == 5 && memcmp(s, "%u64;", 5) == 0);
}

static void pkg_extract_header_line(const uint8_t *buf, size_t len, char *out_hdr, size_t cap) {
    snprintf(out_hdr, cap, "word u8;");
    size_t pos = 0;
    while (pos < len) {
        size_t start = pos;
        while (pos < len && buf[pos] != '\n') pos++;
        size_t llen = pos - start;
        if (pos < len && buf[pos] == '\n') pos++;
        const char *line = (const char *)(buf + start);
        if (pkg_is_word_header_line(line, llen)) {
            size_t i = 0;
            while (i < llen && (line[i] == ' ' || line[i] == '\t')) i++;
            size_t j = llen;
            while (j > i && (line[j - 1] == ' ' || line[j - 1] == '\t' || line[j - 1] == '\r' || line[j - 1] == '\n')) j--;
            size_t n = j - i;
            if (n < cap) {
                memcpy(out_hdr, line + i, n);
                out_hdr[n] = '\0';
            }
            return;
        }
    }
}

static void pkg_append_source_stripped(StrBuf *sb, const uint8_t *buf, size_t len) {
    size_t pos = 0;
    while (pos < len) {
        size_t start = pos;
        while (pos < len && buf[pos] != '\n') pos++;
        size_t llen = pos - start;
        int had_nl = (pos < len && buf[pos] == '\n');
        if (had_nl) pos++;

        const char *line = (const char *)(buf + start);
        if (pkg_is_word_header_line(line, llen)) {
            continue;
        }
        sb_append(sb, line, llen);
        sb_append_char(sb, '\n');
    }
    sb_append_char(sb, '\n');
}

static int pkg_has_suffix(const char *s, const char *suf) {
    size_t slen = strlen(s);
    size_t suflen = strlen(suf);
    return slen >= suflen && strcmp(s + slen - suflen, suf) == 0;
}

static int pkg_bundle_sources(const PkgManifest *m, const char *out_bundle_path) {
    if (!pkg_validate_rel_path(m->entry) || pkg_check_rel_no_symlink_dirs(m->entry) != 0) {
        fprintf(stderr, "E5005: rejected unsafe or symlinked entry path '%s'\n", m->entry);
        return -1;
    }
    size_t entry_len = 0;
    uint8_t *entry_buf = pkg_read_regular_nofollow(m->entry, PKG_TAR_MAX_UNCOMPRESSED, &entry_len);
    if (!entry_buf) {
        fprintf(stderr, "E5005: failed to read regular entry file %s\n", m->entry);
        return -1;
    }

    char header[32];
    pkg_extract_header_line(entry_buf, entry_len, header, sizeof(header));

    StrBuf sb;
    sb_init(&sb);
    sb_append_cstr(&sb, header);
    sb_append_cstr(&sb, "\n\n");

    for (int i = 0; i < m->dep_count; i++) {
        if (!pkg_validate_name_jud(m->deps[i].name)) {
            fprintf(stderr, "E5001: invalid dependency name '%s'\n", m->deps[i].name);
            free(sb.data);
            free(entry_buf);
            return -1;
        }
        char dep_root_dir[4608];
        snprintf(dep_root_dir, sizeof(dep_root_dir), ".judecca_packages/%s", m->deps[i].name);
        if (pkg_reject_nonregular_tree(dep_root_dir) != 0) {
            fprintf(stderr, "E5005: dependency '%s' missing or contains unsafe non-regular entries\n",
                    m->deps[i].name);
            free(sb.data);
            free(entry_buf);
            return -1;
        }
        char dep_src_dir[4608];
        snprintf(dep_src_dir, sizeof(dep_src_dir), ".judecca_packages/%s/src", m->deps[i].name);
        DIR *d = opendir(dep_src_dir);
        if (!d) {
            fprintf(stderr, "E5005: dependency '%s' is not installed (missing %s; run `pkg install`)\n",
                    m->deps[i].name, dep_src_dir);
            free(sb.data);
            free(entry_buf);
            return -1;
        }

        PkgStrList dep_files;
        pkg_strlist_init(&dep_files);
        int has_non_main = 0;
        struct dirent *ent;
        while ((ent = readdir(d)) != NULL) {
            if (pkg_has_suffix(ent->d_name, ".jds") || pkg_has_suffix(ent->d_name, ".jud")) {
                if (strcmp(ent->d_name, "main.jds") != 0 && strcmp(ent->d_name, "main.jud") != 0) {
                    has_non_main = 1;
                }
                pkg_strlist_push(&dep_files, ent->d_name);
            }
        }
        closedir(d);

        if (dep_files.len > 1) {
            qsort(dep_files.items, dep_files.len, sizeof(char *), pkg_cmp_strptr);
        }

        for (size_t fi = 0; fi < dep_files.len; fi++) {
            const char *fname = dep_files.items[fi];
            if (has_non_main && (strcmp(fname, "main.jds") == 0 || strcmp(fname, "main.jud") == 0)) {
                continue;
            }
            if (!pkg_validate_rel_path(fname) || strchr(fname, '/') != NULL) {
                pkg_strlist_free(&dep_files);
                free(sb.data);
                free(entry_buf);
                return -1;
            }
            char fpath[4800];
            snprintf(fpath, sizeof(fpath), "%s/%s", dep_src_dir, fname);
            size_t flen = 0;
            uint8_t *fbuf = pkg_read_regular_nofollow(fpath, PKG_TAR_MAX_UNCOMPRESSED, &flen);
            if (!fbuf) {
                pkg_strlist_free(&dep_files);
                free(sb.data);
                free(entry_buf);
                return -1;
            }
            pkg_append_source_stripped(&sb, fbuf, flen);
            free(fbuf);
        }
        pkg_strlist_free(&dep_files);
    }

    pkg_append_source_stripped(&sb, entry_buf, entry_len);
    free(entry_buf);

    int wrc = write_entire_file(out_bundle_path, (const uint8_t *)sb.data, sb.len);
    free(sb.data);
    return wrc;
}

static int pkg_exec_exit_code(const char *exe_path) {
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return 1;
    }
    if (pid == 0) {
        char *run_argv[2];
        run_argv[0] = (char *)exe_path;
        run_argv[1] = NULL;
        execv(exe_path, run_argv);
        perror(exe_path);
        _exit(127);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) {
        perror("waitpid");
        return 1;
    }
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return 1;
}

static void pkg_derive_cwd_name(char *out, size_t cap) {
    char cwd[4096];
    if (!getcwd(cwd, sizeof(cwd))) {
        snprintf(out, cap, "judecca-app");
        return;
    }
    const char *base = strrchr(cwd, '/');
    base = base ? base + 1 : cwd;
    size_t j = 0;
    for (size_t i = 0; base[i] != '\0' && j + 1 < cap && j < 64; i++) {
        unsigned char c = (unsigned char)base[i];
        if (c >= 'A' && c <= 'Z') c = (unsigned char)(c - 'A' + 'a');
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
            out[j++] = (char)c;
        } else {
            out[j++] = '-';
        }
    }
    out[j] = '\0';
    if (j == 0) snprintf(out, cap, "judecca-app");
}

static int cmd_pkg_init(int argc, char **argv) {
    char pkg_name[128];
    if (argc >= 4) {
        if (!pkg_validate_name_jud(argv[3])) {
            fprintf(stderr, "E5001: invalid package name '%s' (must be 1..64 chars of [a-z0-9_-])\n", argv[3]);
            return 1;
        }
        snprintf(pkg_name, sizeof(pkg_name), "%s", argv[3]);
    } else {
        pkg_derive_cwd_name(pkg_name, sizeof(pkg_name));
    }

    if (cli_mkdir_p("src") != 0 || cli_mkdir_p(".judecca_packages") != 0) {
        fprintf(stderr, "E5004: failed to create project directories\n");
        return 1;
    }

    PkgManifest m;
    memset(&m, 0, sizeof(m));
    snprintf(m.name, sizeof(m.name), "%s", pkg_name);
    snprintf(m.version, sizeof(m.version), "0.1.0");
    snprintf(m.entry, sizeof(m.entry), "src/main.jds");
    m.dep_count = 0;

    if (pkg_manifest_save("judecca.toml", &m) != 0) {
        fprintf(stderr, "E5004: failed to write judecca.toml\n");
        return 1;
    }

    static const char *MAIN_TEMPLATE =
        "word u8;\n"
        "\n"
        "fn main() -> word {\n"
        "    return 0;\n"
        "}\n";

    struct stat st;
    if (stat("src/main.jds", &st) != 0) {
        if (write_entire_file("src/main.jds", (const uint8_t *)MAIN_TEMPLATE, strlen(MAIN_TEMPLATE)) != 0) {
            fprintf(stderr, "E5004: failed to write src/main.jds\n");
            return 1;
        }
    }

    printf("Initialized JUDECCA package '%s' (judecca.toml, src/main.jds, .judecca_packages/)\n", pkg_name);
    return 0;
}

static int cmd_pkg_add(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "Usage: %s styx add <name> [<path_or_git_url>] [--registry <url>]\n", argv[0]);
        return 2;
    }
    const char *name = argv[3];
    const char *spec = NULL;
    const char *reg_arg = NULL;
    char reg_spec_buf[1024];

    g_pkg_allow_unsigned = 0;
    for (int i = 4; i < argc; i++) {
        if (strcmp(argv[i], "--registry") == 0 && i + 1 < argc) {
            reg_arg = argv[++i];
        } else if (strcmp(argv[i], "--allow-unsigned") == 0) {
            g_pkg_allow_unsigned = 1;
        } else if (spec == NULL && argv[i][0] != '-') {
            spec = argv[i];
        } else {
            fprintf(stderr, "Unknown pkg add option: %s\n", argv[i]);
            return 2;
        }
    }

    if (!pkg_validate_name_jud(name)) {
        fprintf(stderr, "E5001: invalid package name '%s' (must be 1..64 chars of [a-z0-9_-])\n", name);
        return 1;
    }

    if (spec == NULL) {
        char reg_url[900];
        if (pkg_resolve_registry_url(reg_arg, reg_url, sizeof(reg_url)) != 0) {
            return 1;
        }
        snprintf(reg_spec_buf, sizeof(reg_spec_buf), "registry:%.900s/%.64s", reg_url, name);
        spec = reg_spec_buf;
    }

    PkgManifest m;
    if (pkg_manifest_load("judecca.toml", &m) != 0) {
        fprintf(stderr, "E5004: judecca.toml not found in current directory\n");
        return 1;
    }

    char dep_dir[4608];
    if (pkg_fetch_dep(name, spec, dep_dir, sizeof(dep_dir)) != 0) {
        return 1;
    }

    char digest[65];
    if (pkg_hash_directory(dep_dir, digest) != 0) {
        fprintf(stderr, "E5003: failed to compute SHA-256 digest for %s\n", name);
        return 1;
    }

    int found = -1;
    for (int i = 0; i < m.dep_count; i++) {
        if (strcmp(m.deps[i].name, name) == 0) { found = i; break; }
    }
    if (found >= 0) {
        snprintf(m.deps[found].spec, sizeof(m.deps[found].spec), "%s", spec);
    } else if (m.dep_count < PKG_MAX_DEPS) {
        snprintf(m.deps[m.dep_count].name, sizeof(m.deps[m.dep_count].name), "%s", name);
        snprintf(m.deps[m.dep_count].spec, sizeof(m.deps[m.dep_count].spec), "%s", spec);
        m.dep_count++;
    } else {
        fprintf(stderr, "E5004: maximum dependency limit (%d) reached\n", PKG_MAX_DEPS);
        return 1;
    }

    if (pkg_manifest_save("judecca.toml", &m) != 0) {
        fprintf(stderr, "E5004: failed to update judecca.toml\n");
        return 1;
    }

    PkgLock lk;
    memset(&lk, 0, sizeof(lk));
    if (pkg_lock_exists("judecca.lock")) {
        int lrc = pkg_lock_load("judecca.lock", &lk);
        if (lrc != 0) {
            return 1;
        }
    }
    pkg_lock_set(&lk, name, digest);
    if (pkg_lock_save("judecca.lock", &lk) != 0) {
        fprintf(stderr, "E5004: failed to write judecca.lock\n");
        return 1;
    }

    printf("Added dependency '%s' (%s) [digest: %s]\n", name, spec, digest);
    return 0;
}

static int cmd_pkg_remove(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "Usage: %s styx remove <name>\n", argv[0]);
        return 2;
    }
    const char *name = argv[3];
    if (!pkg_validate_name_jud(name)) {
        fprintf(stderr, "E5001: invalid package name '%s'\n", name);
        return 1;
    }

    PkgManifest m;
    if (pkg_manifest_load("judecca.toml", &m) != 0) {
        fprintf(stderr, "E5004: judecca.toml not found in current directory\n");
        return 1;
    }

    int found = -1;
    for (int i = 0; i < m.dep_count; i++) {
        if (strcmp(m.deps[i].name, name) == 0) { found = i; break; }
    }
    if (found < 0) {
        fprintf(stderr, "E5004: dependency '%s' not found in judecca.toml\n", name);
        return 1;
    }

    for (int j = found; j + 1 < m.dep_count; j++) {
        m.deps[j] = m.deps[j + 1];
    }
    m.dep_count--;

    if (pkg_manifest_save("judecca.toml", &m) != 0) {
        fprintf(stderr, "E5004: failed to update judecca.toml\n");
        return 1;
    }

    char dep_dir[4608];
    snprintf(dep_dir, sizeof(dep_dir), ".judecca_packages/%s", name);
    cli_rm_rf(dep_dir);

    if (pkg_lock_exists("judecca.lock")) {
        PkgLock lk;
        if (pkg_lock_load("judecca.lock", &lk) == 0) {
            pkg_lock_remove(&lk, name);
            pkg_lock_save("judecca.lock", &lk);
        }
    }

    printf("Removed dependency '%s'\n", name);
    return 0;
}

static int cmd_pkg_install(int argc, char **argv) {
    int update_lock = 0;
    g_pkg_allow_unsigned = 0;
    g_pkg_has_pin_pubkey = 0;
    g_pkg_pin_pubkey[0] = '\0';
    g_pkg_has_pin_sha256 = 0;
    g_pkg_pin_sha256[0] = '\0';
    g_pkg_require_pinned_key = 0;
    {
        const char *env_req = getenv("STYX_REQUIRE_PINNED");
        if (env_req && strcmp(env_req, "1") == 0) {
            g_pkg_require_pinned_key = 1;
        }
    }
    for (int i = 3; i < argc; i++) {
        if (strcmp(argv[i], "--update-lock") == 0) {
            update_lock = 1;
        } else if (strcmp(argv[i], "--allow-unsigned") == 0) {
            g_pkg_allow_unsigned = 1;
        } else if (strcmp(argv[i], "--pin-pubkey") == 0 && i + 1 < argc) {
            const char *pk = argv[++i];
            if (!pkg_is_valid_sha256_hex(pk)) {
                fprintf(stderr, "E5031: --pin-pubkey must be 64 hex characters\n");
                return 2;
            }
            pkg_normalize_hex64(pk, g_pkg_pin_pubkey);
            g_pkg_has_pin_pubkey = 1;
        } else if (strcmp(argv[i], "--pin-sha256") == 0 && i + 1 < argc) {
            const char *sh = argv[++i];
            if (!pkg_is_valid_sha256_hex(sh)) {
                fprintf(stderr, "E5030: --pin-sha256 must be 64 hex characters\n");
                return 2;
            }
            pkg_normalize_hex64(sh, g_pkg_pin_sha256);
            g_pkg_has_pin_sha256 = 1;
        } else if (strcmp(argv[i], "--require-pinned-key") == 0) {
            g_pkg_require_pinned_key = 1;
        } else {
            fprintf(stderr, "Unknown pkg install option: %s\n", argv[i]);
            return 2;
        }
    }

    PkgManifest m;
    if (pkg_manifest_load("judecca.toml", &m) != 0) {
        fprintf(stderr, "E5004: judecca.toml not found in current directory\n");
        return 1;
    }

    int has_lock = pkg_lock_exists("judecca.lock");
    PkgLock existing_lk;
    memset(&existing_lk, 0, sizeof(existing_lk));
    if (has_lock && !update_lock) {
        if (pkg_lock_load("judecca.lock", &existing_lk) != 0) {
            fprintf(stderr, "E5002: failed to parse judecca.lock\n");
            return 1;
        }
    }

    PkgLock new_lk;
    memset(&new_lk, 0, sizeof(new_lk));

    if (cli_mkdir_p(".judecca_packages") != 0) {
        fprintf(stderr, "E5004: failed to create .judecca_packages\n");
        return 1;
    }

    for (int i = 0; i < m.dep_count; i++) {
        const char *name = m.deps[i].name;
        const char *spec = m.deps[i].spec;
        if (!pkg_validate_name_jud(name)) {
            fprintf(stderr, "E5001: invalid dependency name '%s' in judecca.toml\n", name);
            return 1;
        }
        char dep_dir[4608];
        g_pkg_last_fetch_pin_satisfied = 0;
        g_pkg_last_fetch_archive_sha[0] = '\0';
        if (pkg_fetch_dep(name, spec, dep_dir, sizeof(dep_dir)) != 0) {
            return 1;
        }
        char digest[65];
        if (pkg_hash_directory(dep_dir, digest) != 0) {
            fprintf(stderr, "E5003: failed to compute SHA-256 digest for '%s'\n", name);
            return 1;
        }
        if (g_pkg_has_pin_sha256 && !g_pkg_last_fetch_pin_satisfied) {
            if (!pkg_ct_sha256_hex_eq(digest, g_pkg_pin_sha256)) {
                cli_rm_rf(dep_dir);
                fprintf(stderr,
                        "E5030: --pin-sha256 mismatch for '%s' (expected %s, got %s)\n",
                        name, g_pkg_pin_sha256, digest);
                return 1;
            }
        }
        if (has_lock && !update_lock) {
            const char *expected = pkg_lock_find(&existing_lk, name);
            if (!expected || !pkg_ct_sha256_hex_eq(expected, digest)) {
                fprintf(stderr,
                    "E5002: lockfile SHA-256 digest mismatch for '%s' (expected %s, got %s)\n",
                    name, expected ? expected : "<missing>", digest);
                return 1;
            }
        }
        pkg_lock_set(&new_lk, name, digest);
        printf("  installed %-20s %s [%s]\n", name, spec, digest);
    }

    if (!has_lock || update_lock) {
        if (pkg_lock_save("judecca.lock", &new_lk) != 0) {
            fprintf(stderr, "E5004: failed to write judecca.lock\n");
            return 1;
        }
    }

    printf("Installed %d package(s) for '%s'%s\n",
           m.dep_count, m.name,
           (has_lock && !update_lock) ? " (lockfile verified)" : "");
    return 0;
}

static int cmd_pkg_list(void) {
    PkgManifest m;
    if (pkg_manifest_load("judecca.toml", &m) != 0) {
        fprintf(stderr, "E5004: judecca.toml not found in current directory\n");
        return 1;
    }

    PkgLock lk;
    memset(&lk, 0, sizeof(lk));
    int has_lock = (pkg_lock_load("judecca.lock", &lk) == 0);

    printf("Package: %s v%s (entry: %s)\n", m.name, m.version, m.entry);
    if (m.dep_count == 0) {
        printf("Dependencies: (none)\n");
        return 0;
    }
    printf("Dependencies (%d):\n", m.dep_count);
    for (int i = 0; i < m.dep_count; i++) {
        const char *digest = has_lock ? pkg_lock_find(&lk, m.deps[i].name) : NULL;
        printf("  - %-20s %s  [lock: %s]\n",
               m.deps[i].name,
               m.deps[i].spec,
               digest ? digest : "unlocked");
    }
    return 0;
}

/* Verify installed .judecca_packages/<dep> trees against judecca.lock (v2 SHA-256) whenever judecca.lock exists. */
static int pkg_verify_installed_against_lock(const PkgManifest *m) {
    struct stat lst;
    if (lstat("judecca.lock", &lst) != 0) {
        if (errno == ENOENT) return 0;
        fprintf(stderr, "E5002: failed to inspect judecca.lock: %s\n", strerror(errno));
        return -1;
    }
    if (!S_ISREG(lst.st_mode)) {
        fprintf(stderr, "E5002: refusing non-regular judecca.lock\n");
        return -1;
    }
    PkgLock lk;
    if (pkg_lock_load("judecca.lock", &lk) != 0) {
        return -1;
    }
    for (int i = 0; i < m->dep_count; i++) {
        const char *name = m->deps[i].name;
        if (!pkg_validate_name_jud(name)) {
            fprintf(stderr, "E5001: invalid dependency name '%s' in judecca.toml\n", name);
            return -1;
        }
        const char *expected = pkg_lock_find(&lk, name);
        if (!expected || !pkg_is_valid_sha256_hex(expected)) {
            fprintf(stderr, "E5002: dependency '%s' missing valid SHA-256 entry in judecca.lock (run `styx install`)\n",
                    name);
            return -1;
        }
        char dep_dir[4608];
        snprintf(dep_dir, sizeof(dep_dir), ".judecca_packages/%s", name);
        char actual[65];
        if (pkg_hash_directory(dep_dir, actual) != 0) {
            fprintf(stderr, "E5002: failed to verify installed dependency '%s' against judecca.lock (run `styx install`)\n",
                    name);
            return -1;
        }
        if (!pkg_ct_sha256_hex_eq(expected, actual)) {
            fprintf(stderr, "E5002: lockfile SHA-256 mismatch for installed '%s' (expected %s, got %s)\n",
                    name, expected, actual);
            return -1;
        }
    }
    return 0;
}

static int pkg_do_build(
    const char *prog_argv0,
    const PkgManifest *m,
    const char *out_path,
    int use_fir,
    int with_stdlib,
    int print_result,
    const char *target
) {
    if (pkg_verify_installed_against_lock(m) != 0) {
        return 1;
    }
    char tmp_dir[] = "/tmp/judecca_pkg_XXXXXX";
    if (!mkdtemp(tmp_dir)) {
        fprintf(stderr, "E5004: failed to create private temp dir\n");
        return 1;
    }
    char bundle_path[4096];
    snprintf(bundle_path, sizeof(bundle_path), "%s/bundle.jds", tmp_dir);
    if (pkg_bundle_sources(m, bundle_path) != 0) {
        cli_rm_rf(tmp_dir);
        return 1;
    }

    int rc = 0;
    if (use_fir || target != NULL) {
        char *b_argv[12];
        int bi = 0;
        b_argv[bi++] = (char *)prog_argv0;
        b_argv[bi++] = "build";
        b_argv[bi++] = bundle_path;
        b_argv[bi++] = "-o";
        b_argv[bi++] = (char *)out_path;
        if (use_fir) b_argv[bi++] = "--fir";
        if (with_stdlib) b_argv[bi++] = "--with-stdlib";
        if (print_result) b_argv[bi++] = "--print-result";
        if (target != NULL) {
            b_argv[bi++] = "--target";
            b_argv[bi++] = (char *)target;
        }
        b_argv[bi] = NULL;
        rc = cmd_build_fir(bi, b_argv);
    } else {
        rc = cmd_build_or_run(0, bundle_path, out_path, with_stdlib, NULL, print_result, 0, 0);
    }

    cli_rm_rf(tmp_dir);
    return rc;
}

static int cmd_pkg_build(int argc, char **argv) {
    const char *out_path = NULL;
    const char *target = NULL;
    int use_fir = 0;
    int with_stdlib = 0;
    int print_result = 0;

    for (int i = 3; i < argc; i++) {
        if ((strcmp(argv[i], "-o") == 0 || strcmp(argv[i], "--output") == 0) && i + 1 < argc) {
            out_path = argv[++i];
        } else if (strcmp(argv[i], "--fir") == 0) {
            use_fir = 1;
        } else if (strcmp(argv[i], "--with-stdlib") == 0) {
            with_stdlib = 1;
        } else if (strcmp(argv[i], "--print-result") == 0) {
            print_result = 1;
        } else if (strcmp(argv[i], "--target") == 0 && i + 1 < argc) {
            target = argv[++i];
        } else {
            fprintf(stderr, "Unknown pkg build option: %s\n", argv[i]);
            return 2;
        }
    }

    PkgManifest m;
    if (pkg_manifest_load("judecca.toml", &m) != 0) {
        fprintf(stderr, "E5004: judecca.toml not found in current directory\n");
        return 1;
    }

    char default_out[256];
    if (!out_path) {
        snprintf(default_out, sizeof(default_out), "./%s", m.name);
        out_path = default_out;
    }

    return pkg_do_build(argv[0], &m, out_path, use_fir, with_stdlib, print_result, target);
}

static int cmd_pkg_run(int argc, char **argv) {
    int use_fir = -1;
    int with_stdlib = 0;
    int print_result = 0;

    for (int i = 3; i < argc; i++) {
        if (strcmp(argv[i], "--fir") == 0) {
            use_fir = 1;
        } else if (strcmp(argv[i], "--with-stdlib") == 0) {
            with_stdlib = 1;
            if (use_fir < 0) use_fir = 0;
        } else if (strcmp(argv[i], "--print-result") == 0) {
            print_result = 1;
        } else {
            fprintf(stderr, "Unknown pkg run option: %s\n", argv[i]);
            return 2;
        }
    }
    if (use_fir < 0) use_fir = 1;

    PkgManifest m;
    if (pkg_manifest_load("judecca.toml", &m) != 0) {
        fprintf(stderr, "E5004: judecca.toml not found in current directory\n");
        return 1;
    }

    char tmp_dir[] = "/tmp/judecca_pkg_XXXXXX";
    if (!mkdtemp(tmp_dir)) {
        fprintf(stderr, "E5004: failed to create private temp dir\n");
        return 1;
    }
    char tmp_exe[4096];
    snprintf(tmp_exe, sizeof(tmp_exe), "%s/run_bin", tmp_dir);
    int brc = pkg_do_build(argv[0], &m, tmp_exe, use_fir, with_stdlib, print_result, NULL);
    if (brc != 0) {
        cli_rm_rf(tmp_dir);
        return brc;
    }

    int rrc = pkg_exec_exit_code(tmp_exe);
    cli_rm_rf(tmp_dir);
    return rrc;
}


typedef struct {
    pid_t pid;
    uint32_t peer_ip;
} PkgChildSlot;

typedef struct {
    int fd;
    uint32_t peer_ip;
    double connected_at;
    double last_activity;
    uint8_t *hdr_buf;
    size_t received;
} PkgPendingConn;

static int pkg_fd_set_nonblock(int fd, int enable) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -1;
    if (enable) flags |= O_NONBLOCK;
    else flags &= ~O_NONBLOCK;
    return fcntl(fd, F_SETFL, flags);
}

static void pkg_send_best_effort(int fd, const char *data, size_t len) {
    if (fd < 0 || !data || len == 0) return;
    int sflags = 0;
#ifdef MSG_NOSIGNAL
    sflags |= MSG_NOSIGNAL;
#endif
#ifdef MSG_DONTWAIT
    sflags |= MSG_DONTWAIT;
#endif
    (void)send(fd, data, len, sflags);
}

static void pkg_pending_close(PkgPendingConn *p, int *active_pending, const char *opt_resp) {
    if (!p || p->fd < 0) return;
    if (opt_resp) {
        pkg_send_best_effort(p->fd, opt_resp, strlen(opt_resp));
    }
    close(p->fd);
    free(p->hdr_buf);
    p->hdr_buf = NULL;
    p->fd = -1;
    p->peer_ip = 0;
    p->received = 0;
    p->connected_at = 0.0;
    p->last_activity = 0.0;
    if (active_pending && *active_pending > 0) (*active_pending)--;
}

static void pkg_reap_children(PkgChildSlot *children, int *active) {
    pid_t done;
    while ((done = waitpid(-1, NULL, WNOHANG)) > 0) {
        for (int i = 0; i < PKG_SERVE_MAX_CLIENTS; i++) {
            if (children[i].pid == done) {
                children[i].pid = 0;
                children[i].peer_ip = 0;
                if (*active > 0) (*active)--;
                break;
            }
        }
    }
}

static uint32_t pkg_sockaddr_peer_ip(const struct sockaddr_storage *ss) {
    if (ss->ss_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)ss;
        return ntohl(sin->sin_addr.s_addr);
    }
    if (ss->ss_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)ss;
        uint32_t h = 2166136261u;
        for (size_t i = 0; i < 16; i++) {
            h ^= (uint32_t)sin6->sin6_addr.s6_addr[i];
            h *= 16777619u;
        }
        return h;
    }
    return 0;
}

static void pkg_serve_count_peer(
    const PkgPendingConn *pending,
    const PkgChildSlot *children,
    uint32_t peer_ip,
    int *out_per_ip,
    int *out_per_subnet,
    int *out_total
) {
    int ip_cnt = 0;
    int sub_cnt = 0;
    int tot = 0;
    uint32_t prefix24 = peer_ip & 0xFFFFFF00u;
    for (int i = 0; i < PKG_SERVE_MAX_CLIENTS; i++) {
        if (pending[i].fd >= 0) {
            tot++;
            if (pending[i].peer_ip == peer_ip) ip_cnt++;
            if ((pending[i].peer_ip & 0xFFFFFF00u) == prefix24) sub_cnt++;
        }
        if (children[i].pid != 0) {
            tot++;
            if (children[i].peer_ip == peer_ip) ip_cnt++;
            if ((children[i].peer_ip & 0xFFFFFF00u) == prefix24) sub_cnt++;
        }
    }
    if (out_per_ip) *out_per_ip = ip_cnt;
    if (out_per_subnet) *out_per_subnet = sub_cnt;
    if (out_total) *out_total = tot;
}

/* Evicts the oldest incomplete-header pending connection older than min_age_s.
 * If filter_subnet != 0, restricts candidates to subnet_prefix (/24).
 * If exclude_ip != 0, skips connections matching exclude_ip.
 * Returns 1 if a connection was evicted, 0 otherwise. */
static int pkg_serve_evict_oldest_slow(
    PkgPendingConn *pending,
    int *active_pending,
    double now,
    double min_age_s,
    int filter_subnet,
    uint32_t subnet_prefix,
    uint32_t exclude_ip
) {
    static const char TIMEOUT_408[] =
        "HTTP/1.1 408 Request Timeout\r\n"
        "Content-Type: application/json\r\n"
        "Connection: close\r\n\r\n"
        "{\"ok\":false,\"error\":\"slow request header evicted\"}\n";
    int victim = -1;
    double oldest_ts = 0.0;
    for (int i = 0; i < PKG_SERVE_MAX_CLIENTS; i++) {
        if (pending[i].fd < 0) continue;
        if (filter_subnet && (pending[i].peer_ip & 0xFFFFFF00u) != subnet_prefix) continue;
        if (exclude_ip != 0u && pending[i].peer_ip == exclude_ip) continue;
        double age = now - pending[i].connected_at;
        if (age < min_age_s) continue;
        if (victim < 0 || pending[i].connected_at < oldest_ts) {
            victim = i;
            oldest_ts = pending[i].connected_at;
        }
    }
    if (victim >= 0) {
        pkg_pending_close(&pending[victim], active_pending, TIMEOUT_408);
        return 1;
    }
    return 0;
}

static int cmd_pkg_serve(int argc, char **argv) {
    const char *bind_addr = "127.0.0.1:8080";
    const char *reg_dir = ".judecca_registry";
    char token_buf[512];
    memset(token_buf, 0, sizeof(token_buf));
    int has_token = 0;
    const char *a2id_url = NULL;
    int max_requests = 0;
    int disable_register = 0;
    int max_per_subnet = PKG_SERVE_MAX_PER_SUBNET;
    const char *sign_key_path = NULL;
    uint8_t server_sign_sk[32];
    memset(server_sign_sk, 0, sizeof(server_sign_sk));
    int has_sign_key = 0;

    for (int i = 3; i < argc; i++) {
        if (strcmp(argv[i], "--bind") == 0 && i + 1 < argc) {
            bind_addr = argv[++i];
        } else if (strcmp(argv[i], "--dir") == 0 && i + 1 < argc) {
            reg_dir = argv[++i];
        } else if (strcmp(argv[i], "--token") == 0 && i + 1 < argc) {
            char *raw_tok = argv[++i];
            pkg_copy_str(token_buf, sizeof(token_buf), raw_tok);
            fir_2fa_memzero(raw_tok, strlen(raw_tok));
            has_token = (token_buf[0] != '\0');
        } else if (strcmp(argv[i], "--a2id-url") == 0 && i + 1 < argc) {
            a2id_url = argv[++i];
        } else if (strcmp(argv[i], "--max-requests") == 0 && i + 1 < argc) {
            max_requests = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--max-per-subnet") == 0 && i + 1 < argc) {
            max_per_subnet = atoi(argv[++i]);
            if (max_per_subnet < 0) max_per_subnet = 0;
        } else if (strcmp(argv[i], "--sign-key") == 0 && i + 1 < argc) {
            sign_key_path = argv[++i];
        } else if (strcmp(argv[i], "--disable-register") == 0) {
            disable_register = 1;
        } else {
            fir_2fa_memzero(token_buf, sizeof(token_buf));
            fprintf(stderr, "Unknown pkg serve option: %s\n", argv[i]);
            return 2;
        }
    }
    if (!has_token) {
        const char *env_tok = getenv("JUDECCA_REG_TOKEN");
        if (!env_tok || env_tok[0] == '\0') {
            env_tok = getenv("JUDECCA_REGISTRY_TOKEN");
        }
        if (env_tok && env_tok[0] != '\0') {
            pkg_copy_str(token_buf, sizeof(token_buf), env_tok);
            has_token = 1;
        }
    }
    if (sign_key_path) {
#ifdef FIR_ED25519_C_INCLUDED
        if (fir_ed25519_read_hex_file(sign_key_path, 32u, server_sign_sk) != 0) {
            fir_2fa_memzero(token_buf, sizeof(token_buf));
            fir_2fa_memzero(server_sign_sk, sizeof(server_sign_sk));
            fprintf(stderr, "E5010: failed to read Ed25519 signing key from '%s'\n", sign_key_path);
            return 2;
        }
        has_sign_key = 1;
#else
        fir_2fa_memzero(token_buf, sizeof(token_buf));
        fprintf(stderr, "E5010: --sign-key requires Ed25519 support compiled in\n");
        return 2;
#endif
    }
    const char *token = has_token ? token_buf : NULL;

    const char *colon = strrchr(bind_addr, ':');
    if (!colon || colon == bind_addr || colon[1] == '\0') {
        fir_2fa_memzero(token_buf, sizeof(token_buf));
        fir_2fa_memzero(server_sign_sk, sizeof(server_sign_sk));
        fprintf(stderr, "E5010: --bind must be <addr:port> (got '%s')\n", bind_addr);
        return 2;
    }
    char host[256];
    size_t hlen = (size_t)(colon - bind_addr);
    if (hlen >= sizeof(host)) {
        fir_2fa_memzero(token_buf, sizeof(token_buf));
        fir_2fa_memzero(server_sign_sk, sizeof(server_sign_sk));
        fprintf(stderr, "E5010: bind address too long\n");
        return 2;
    }
    memcpy(host, bind_addr, hlen);
    host[hlen] = '\0';
    const char *port_str = colon + 1;
    int port = atoi(port_str);
    if (port <= 0 || port > 65535) {
        fir_2fa_memzero(token_buf, sizeof(token_buf));
        fir_2fa_memzero(server_sign_sk, sizeof(server_sign_sk));
        fprintf(stderr, "E5010: invalid port in --bind '%s'\n", bind_addr);
        return 2;
    }

    if (cli_mkdir_p(reg_dir) != 0) {
        fir_2fa_memzero(token_buf, sizeof(token_buf));
        fir_2fa_memzero(server_sign_sk, sizeof(server_sign_sk));
        fprintf(stderr, "E5004: failed to create registry directory %s\n", reg_dir);
        return 1;
    }

    signal(SIGPIPE, SIG_IGN);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;

    struct addrinfo *res = NULL;
    if (getaddrinfo(host, port_str, &hints, &res) != 0 || !res) {
        fir_2fa_memzero(token_buf, sizeof(token_buf));
        fir_2fa_memzero(server_sign_sk, sizeof(server_sign_sk));
        fprintf(stderr, "E5011: failed to resolve bind address '%s'\n", bind_addr);
        return 1;
    }

    int listen_fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (listen_fd < 0) {
        perror("socket");
        freeaddrinfo(res);
        fir_2fa_memzero(token_buf, sizeof(token_buf));
        fir_2fa_memzero(server_sign_sk, sizeof(server_sign_sk));
        return 1;
    }
    int yes = 1;
    setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

    if (bind(listen_fd, res->ai_addr, res->ai_addrlen) != 0) {
        fprintf(stderr, "E5011: failed to bind %s: %s\n", bind_addr, strerror(errno));
        close(listen_fd);
        freeaddrinfo(res);
        fir_2fa_memzero(token_buf, sizeof(token_buf));
        fir_2fa_memzero(server_sign_sk, sizeof(server_sign_sk));
        return 1;
    }
    freeaddrinfo(res);

    if (listen(listen_fd, 256) != 0 || pkg_fd_set_nonblock(listen_fd, 1) != 0) {
        perror("listen");
        close(listen_fd);
        fir_2fa_memzero(token_buf, sizeof(token_buf));
        fir_2fa_memzero(server_sign_sk, sizeof(server_sign_sk));
        return 1;
    }

    PkgPendingConn *pending = (PkgPendingConn *)calloc(PKG_SERVE_MAX_CLIENTS, sizeof(PkgPendingConn));
    if (!pending) {
        close(listen_fd);
        fir_2fa_memzero(token_buf, sizeof(token_buf));
        fir_2fa_memzero(server_sign_sk, sizeof(server_sign_sk));
        return 1;
    }
    for (int i = 0; i < PKG_SERVE_MAX_CLIENTS; i++) pending[i].fd = -1;

    printf("judeccaFIR styx registry listening on http://%s (dir: %s)\n", bind_addr, reg_dir);
    fflush(stdout);

    static const char TIMEOUT_408_HDR[] =
        "HTTP/1.1 408 Request Timeout\r\n"
        "Content-Type: application/json\r\n"
        "Connection: close\r\n\r\n"
        "{\"error\":\"request deadline exceeded\"}\n";
    static const char BAD_400_HDR[] =
        "HTTP/1.1 400 Bad Request\r\n"
        "Content-Type: application/json\r\n"
        "Connection: close\r\n\r\n"
        "{\"error\":\"malformed http request\"}\n";
    static const char TOO_MANY_IP[] =
        "HTTP/1.1 429 Too Many Requests\r\n"
        "Content-Type: application/json\r\n"
        "Connection: close\r\n\r\n"
        "{\"ok\":false,\"error\":\"too many concurrent connections from this IP\"}\n";
    static const char TOO_MANY_SUBNET[] =
        "HTTP/1.1 429 Too Many Requests\r\n"
        "Content-Type: application/json\r\n"
        "Connection: close\r\n\r\n"
        "{\"ok\":false,\"error\":\"too many concurrent connections from this /24 subnet\"}\n";
    static const char BUSY_503[] =
        "HTTP/1.1 503 Service Unavailable\r\n"
        "Content-Type: application/json\r\n"
        "Connection: close\r\n\r\n"
        "{\"error\":\"too many concurrent connections\"}\n";

    int handled = 0;
    PkgChildSlot children[PKG_SERVE_MAX_CLIENTS];
    memset(children, 0, sizeof(children));
    int active_children = 0;
    int active_pending = 0;
    const int high_water = (PKG_SERVE_MAX_CLIENTS * 3) / 4;

    while (max_requests <= 0 || handled < max_requests) {
        pkg_reap_children(children, &active_children);
        double now = pkg_monotonic_sec();

        /* 1. Timeout any pending connection exceeding 2.0s without completing HTTP headers */
        for (int i = 0; i < PKG_SERVE_MAX_CLIENTS; i++) {
            if (pending[i].fd >= 0 && (now - pending[i].connected_at) >= (double)PKG_SERVE_HDR_TIMEOUT_S) {
                pkg_pending_close(&pending[i], &active_pending, TIMEOUT_408_HDR);
            }
        }

        /* 2. High-water (>=75%) proactive slow-header eviction (>0.5s incomplete headers) */
        while ((active_pending + active_children) >= high_water) {
            if (!pkg_serve_evict_oldest_slow(pending, &active_pending, now,
                                             PKG_SERVE_EVICT_IDLE_S, 0, 0u, 0u)) {
                break;
            }
        }

        struct pollfd pfds[1 + PKG_SERVE_MAX_CLIENTS];
        int pmap[1 + PKG_SERVE_MAX_CLIENTS];
        nfds_t nfds = 0;
        pfds[nfds].fd = listen_fd;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        pmap[nfds] = -1;
        nfds++;

        for (int i = 0; i < PKG_SERVE_MAX_CLIENTS; i++) {
            if (pending[i].fd >= 0) {
                pfds[nfds].fd = pending[i].fd;
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                pmap[nfds] = i;
                nfds++;
            }
        }

        int prc = poll(pfds, nfds, 100);
        if (prc < 0) {
            if (errno == EINTR) continue;
            perror("poll");
            break;
        }

        pkg_reap_children(children, &active_children);
        now = pkg_monotonic_sec();

        /* 3. Drain readable pending connections FIRST so fast clients never wait */
        for (nfds_t pi = 1; pi < nfds && (max_requests <= 0 || handled < max_requests); pi++) {
            if (pfds[pi].revents == 0) continue;
            int idx = pmap[pi];
            PkgPendingConn *p = &pending[idx];
            if (p->fd < 0) continue;

            if (pfds[pi].revents & (POLLERR | POLLNVAL)) {
                pkg_pending_close(p, &active_pending, NULL);
                continue;
            }
            if (pfds[pi].revents & (POLLIN | POLLHUP)) {
                ssize_t n = recv(p->fd, p->hdr_buf + p->received,
                                 PKG_HTTP_MAX_HEADERS - p->received, 0);
                if (n < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) continue;
                    pkg_pending_close(p, &active_pending, NULL);
                    continue;
                }
                if (n == 0) {
                    pkg_pending_close(p, &active_pending, p->received > 0 ? BAD_400_HDR : NULL);
                    continue;
                }
                p->received += (size_t)n;
                p->last_activity = now;

                size_t hdr_end = 0;
                int found_sep = 0;
                for (size_t k = 0; k + 3 < p->received; k++) {
                    if (p->hdr_buf[k] == '\r' && p->hdr_buf[k + 1] == '\n' &&
                        p->hdr_buf[k + 2] == '\r' && p->hdr_buf[k + 3] == '\n') {
                        hdr_end = k;
                        found_sep = 1;
                        break;
                    }
                }
                if (!found_sep) {
                    if (p->received >= PKG_HTTP_MAX_HEADERS) {
                        pkg_pending_close(p, &active_pending, BAD_400_HDR);
                    }
                    continue;
                }

                /* Complete HTTP headers received -> switch fd blocking & dispatch to child */
                (void)pkg_fd_set_nonblock(p->fd, 0);
                uint32_t c_peer_ip = p->peer_ip;
                int c_fd = p->fd;
                uint8_t *c_hdr = p->hdr_buf;
                size_t c_len = p->received;

                pid_t pid = fork();
                if (pid < 0) {
                    pkg_pending_close(p, &active_pending, BUSY_503);
                    continue;
                }
                if (pid == 0) {
                    close(listen_fd);
                    for (int j = 0; j < PKG_SERVE_MAX_CLIENTS; j++) {
                        if (j != idx && pending[j].fd >= 0) {
                            close(pending[j].fd);
                        }
                    }
                    pkg_serve_handle_client(c_fd, reg_dir, token, a2id_url, disable_register,
                                            has_sign_key ? server_sign_sk : NULL,
                                            c_hdr, c_len, hdr_end);
                    close(c_fd);
                    fir_2fa_memzero(token_buf, sizeof(token_buf));
                    fir_2fa_memzero(server_sign_sk, sizeof(server_sign_sk));
                    _exit(0);
                }

                /* Parent: clear pending slot and track child */
                close(c_fd);
                free(c_hdr);
                p->hdr_buf = NULL;
                p->fd = -1;
                p->peer_ip = 0;
                p->received = 0;
                p->connected_at = 0.0;
                p->last_activity = 0.0;
                if (active_pending > 0) active_pending--;

                for (int j = 0; j < PKG_SERVE_MAX_CLIENTS; j++) {
                    if (children[j].pid == 0) {
                        children[j].pid = pid;
                        children[j].peer_ip = c_peer_ip;
                        break;
                    }
                }
                active_children++;
                handled++;
            }
        }

        /* 4. Accept new connections */
        if ((pfds[0].revents & POLLIN) && (max_requests <= 0 || handled < max_requests)) {
            for (int acc_n = 0; acc_n < 32 && (max_requests <= 0 || handled < max_requests); acc_n++) {
                struct sockaddr_storage cli_addr;
                socklen_t cli_len = sizeof(cli_addr);
                memset(&cli_addr, 0, sizeof(cli_addr));
                int client_fd = accept(listen_fd, (struct sockaddr *)&cli_addr, &cli_len);
                if (client_fd < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) break;
                    perror("accept");
                    break;
                }
                pkg_reap_children(children, &active_children);
                now = pkg_monotonic_sec();
                uint32_t peer_ip = pkg_sockaddr_peer_ip(&cli_addr);
                uint32_t prefix24 = peer_ip & 0xFFFFFF00u;

                int per_ip = 0, per_subnet = 0, total = 0;
                pkg_serve_count_peer(pending, children, peer_ip, &per_ip, &per_subnet, &total);

                if (per_ip >= PKG_SERVE_MAX_PER_IP) {
                    pkg_send_best_effort(client_fd, TOO_MANY_IP, sizeof(TOO_MANY_IP) - 1);
                    close(client_fd);
                    continue;
                }

                if (max_per_subnet > 0 && per_subnet >= max_per_subnet) {
                    /* Evict stale slow-header connection in the same /24 subnet if available */
                    (void)pkg_serve_evict_oldest_slow(pending, &active_pending, now,
                                                      PKG_SERVE_EVICT_IDLE_S, 1, prefix24, 0u);
                    pkg_serve_count_peer(pending, children, peer_ip, &per_ip, &per_subnet, &total);
                    /* On loopback 127.0.0.1, never let sibling 127.0.0.x slowloris starve 127.0.0.1 */
                    if (per_subnet >= max_per_subnet && peer_ip == 0x7F000001u && per_ip < PKG_SERVE_MAX_PER_IP) {
                        (void)pkg_serve_evict_oldest_slow(pending, &active_pending, now,
                                                          0.0, 1, prefix24, 0x7F000001u);
                        pkg_serve_count_peer(pending, children, peer_ip, &per_ip, &per_subnet, &total);
                    }
                    if (per_subnet >= max_per_subnet) {
                        pkg_send_best_effort(client_fd, TOO_MANY_SUBNET, sizeof(TOO_MANY_SUBNET) - 1);
                        close(client_fd);
                        continue;
                    }
                }

                if (total >= high_water) {
                    while (total >= high_water) {
                        if (!pkg_serve_evict_oldest_slow(pending, &active_pending, now,
                                                         PKG_SERVE_EVICT_IDLE_S, 0, 0u, 0u)) {
                            break;
                        }
                        total--;
                    }
                }
                if (total >= PKG_SERVE_MAX_CLIENTS) {
                    pkg_send_best_effort(client_fd, BUSY_503, sizeof(BUSY_503) - 1);
                    close(client_fd);
                    continue;
                }

                int slot = -1;
                for (int j = 0; j < PKG_SERVE_MAX_CLIENTS; j++) {
                    if (pending[j].fd < 0) {
                        slot = j;
                        break;
                    }
                }
                if (slot < 0) {
                    pkg_send_best_effort(client_fd, BUSY_503, sizeof(BUSY_503) - 1);
                    close(client_fd);
                    continue;
                }
                uint8_t *hbuf = (uint8_t *)malloc(PKG_HTTP_MAX_HEADERS + 1);
                if (!hbuf || pkg_fd_set_nonblock(client_fd, 1) != 0) {
                    free(hbuf);
                    pkg_send_best_effort(client_fd, BUSY_503, sizeof(BUSY_503) - 1);
                    close(client_fd);
                    continue;
                }
                pending[slot].fd = client_fd;
                pending[slot].peer_ip = peer_ip;
                pending[slot].connected_at = now;
                pending[slot].last_activity = now;
                pending[slot].hdr_buf = hbuf;
                pending[slot].received = 0;
                active_pending++;
            }
        }
    }

    for (int i = 0; i < PKG_SERVE_MAX_CLIENTS; i++) {
        if (pending[i].fd >= 0) {
            pkg_pending_close(&pending[i], &active_pending, NULL);
        }
    }
    free(pending);

    while (active_children > 0) {
        if (waitpid(-1, NULL, 0) > 0) {
            active_children--;
        } else if (errno != EINTR) {
            break;
        }
    }

    close(listen_fd);
    fir_2fa_memzero(token_buf, sizeof(token_buf));
    fir_2fa_memzero(server_sign_sk, sizeof(server_sign_sk));
    return 0;
}

static int cmd_pkg_publish(int argc, char **argv) {
    const char *reg_arg = NULL;
    const char *sign_key_path = NULL;
    char cli_token[512];
    memset(cli_token, 0, sizeof(cli_token));
    const char *token = NULL;

    for (int i = 3; i < argc; i++) {
        if (strcmp(argv[i], "--registry") == 0 && i + 1 < argc) {
            reg_arg = argv[++i];
        } else if (strcmp(argv[i], "--sign-key") == 0 && i + 1 < argc) {
            sign_key_path = argv[++i];
        } else if (strcmp(argv[i], "--token") == 0 && i + 1 < argc) {
            char *raw_tok = argv[++i];
            pkg_copy_str(cli_token, sizeof(cli_token), raw_tok);
            fir_2fa_memzero(raw_tok, strlen(raw_tok));
            token = cli_token;
        } else {
            fir_2fa_memzero(cli_token, sizeof(cli_token));
            fprintf(stderr, "Unknown pkg publish option: %s\n", argv[i]);
            return 2;
        }
    }
    char saved_token[256] = {0};
    if (!token || token[0] == '\0') {
        token = getenv("JUDECCA_TOKEN");
    }
    if (!token || token[0] == '\0') {
        token = getenv("JUDECCA_REG_TOKEN");
    }
    if (!token || token[0] == '\0') {
        token = getenv("JUDECCA_REGISTRY_TOKEN");
    }
    if (!token || token[0] == '\0') {
        if (pkg_credentials_load(saved_token, sizeof(saved_token)) == 0 && saved_token[0] != '\0') {
            token = saved_token;
        }
    }

    char reg_url[1024];
    if (pkg_resolve_registry_url(reg_arg, reg_url, sizeof(reg_url)) != 0) {
        fir_2fa_memzero(cli_token, sizeof(cli_token));
        fir_2fa_memzero(saved_token, sizeof(saved_token));
        return 1;
    }

    PkgManifest m;
    if (pkg_manifest_load("judecca.toml", &m) != 0) {
        fir_2fa_memzero(cli_token, sizeof(cli_token));
        fir_2fa_memzero(saved_token, sizeof(saved_token));
        fprintf(stderr, "E5004: judecca.toml not found or invalid in current directory\n");
        return 1;
    }
    if (!pkg_validate_name_jud(m.name)) {
        fir_2fa_memzero(cli_token, sizeof(cli_token));
        fir_2fa_memzero(saved_token, sizeof(saved_token));
        fprintf(stderr, "E5001: invalid package name '%s' in judecca.toml\n", m.name);
        return 1;
    }
    struct stat st;
    if (lstat("src", &st) != 0 || !S_ISDIR(st.st_mode) || pkg_reject_nonregular_tree("src") != 0) {
        fir_2fa_memzero(cli_token, sizeof(cli_token));
        fir_2fa_memzero(saved_token, sizeof(saved_token));
        fprintf(stderr, "E5004: src/ directory missing or contains unsafe non-regular files\n");
        return 1;
    }

    char tmp_dir[] = "/tmp/judecca_pkg_XXXXXX";
    if (!mkdtemp(tmp_dir)) {
        fir_2fa_memzero(cli_token, sizeof(cli_token));
        fir_2fa_memzero(saved_token, sizeof(saved_token));
        fprintf(stderr, "E5012: failed to create private temp dir\n");
        return 1;
    }
    (void)chmod(tmp_dir, 0700);
    char tmp_tar[4096];
    snprintf(tmp_tar, sizeof(tmp_tar), "%s/pub.tar.gz", tmp_dir);

    char *tar_argv[6];
    tar_argv[0] = "tar";
    tar_argv[1] = "-czf";
    tar_argv[2] = tmp_tar;
    tar_argv[3] = "judecca.toml";
    tar_argv[4] = "src";
    tar_argv[5] = NULL;
    if (run_process(tar_argv) != 0) {
        cli_rm_rf(tmp_dir);
        fir_2fa_memzero(cli_token, sizeof(cli_token));
        fir_2fa_memzero(saved_token, sizeof(saved_token));
        fprintf(stderr, "E5012: failed to pack project archive with tar\n");
        return 1;
    }

    size_t tar_len = 0;
    uint8_t *tar_buf = pkg_read_regular_nofollow(tmp_tar, PKG_HTTP_MAX_BODY, &tar_len);
    cli_rm_rf(tmp_dir);
    if (!tar_buf || tar_len == 0) {
        free(tar_buf);
        fir_2fa_memzero(cli_token, sizeof(cli_token));
        fir_2fa_memzero(saved_token, sizeof(saved_token));
        fprintf(stderr, "E5012: failed to read packed archive\n");
        return 1;
    }

    uint8_t tar_sha[32];
    char digest[65];
    pkg_sha256_bytes(tar_buf, tar_len, tar_sha);
    fir_2fa_hex_encode(tar_sha, sizeof(tar_sha), digest, sizeof(digest));

    if (!sign_key_path) {
        const char *env_sk = getenv("STYX_SIGN_KEY");
        if (env_sk && env_sk[0] != '\0') sign_key_path = env_sk;
    }

    char pub_pk_hex[65] = {0};
    char pub_sig_hex[129] = {0};
    if (sign_key_path) {
#ifdef FIR_ED25519_C_INCLUDED
        uint8_t sk[32], pk[32], sig[64], msg[47];
        memset(sk, 0, sizeof(sk));
        if (fir_ed25519_read_hex_file(sign_key_path, 32u, sk) != 0) {
            fir_2fa_memzero(sk, sizeof(sk));
            fir_2fa_memzero(cli_token, sizeof(cli_token));
            fir_2fa_memzero(saved_token, sizeof(saved_token));
            free(tar_buf);
            fprintf(stderr, "E5012: failed to read Ed25519 --sign-key from '%s'\n", sign_key_path);
            return 1;
        }
        fir_ed25519_pubkey(pk, sk);
        fir_ed25519_build_v1_msg(msg, tar_sha);
        fir_ed25519_sign(sig, msg, sizeof(msg), sk, pk);
        fir_2fa_memzero(sk, sizeof(sk));
        (void)fir_2fa_hex_encode(pk, 32u, pub_pk_hex, sizeof(pub_pk_hex));
        (void)fir_2fa_hex_encode(sig, 64u, pub_sig_hex, sizeof(pub_sig_hex));
#else
        fir_2fa_memzero(cli_token, sizeof(cli_token));
        fir_2fa_memzero(saved_token, sizeof(saved_token));
        free(tar_buf);
        fprintf(stderr, "E5012: --sign-key requires Ed25519 support compiled in\n");
        return 1;
#endif
    }

    char safe_ver[64];
    pkg_sanitize_version(m.version, safe_ver, sizeof(safe_ver));

    char req_path[256];
    snprintf(req_path, sizeof(req_path), "/pkg/%s", m.name);

    char extra[700];
    if (pub_pk_hex[0] != '\0' && pub_sig_hex[0] != '\0') {
        snprintf(extra, sizeof(extra),
                 "Content-Type: application/gzip\r\n"
                 "X-Judecca-Version: %s\r\n"
                 "X-Judecca-Digest: %s\r\n"
                 "X-Styx-Pubkey: %s\r\n"
                 "X-Styx-Sig: %s\r\n",
                 safe_ver, digest, pub_pk_hex, pub_sig_hex);
    } else {
        snprintf(extra, sizeof(extra),
                 "Content-Type: application/gzip\r\n"
                 "X-Judecca-Version: %s\r\n"
                 "X-Judecca-Digest: %s\r\n",
                 safe_ver, digest);
    }

    PkgHttpResponse resp;
    int hrc = pkg_http_request("PUT", reg_url, req_path, token, extra, tar_buf, tar_len, &resp);
    fir_2fa_memzero(cli_token, sizeof(cli_token));
    fir_2fa_memzero(saved_token, sizeof(saved_token));
    free(tar_buf);
    if (hrc != 0) {
        return 1;
    }

    if (resp.status_code == 401) {
        fprintf(stderr, "E5012: registry rejected publish (HTTP 401 Unauthorized)\n");
        pkg_http_response_free(&resp);
        return 1;
    }
    if (resp.status_code == 403) {
        fprintf(stderr, "E5013: package owned by another publisher (HTTP 403 Forbidden)\n");
        pkg_http_response_free(&resp);
        return 1;
    }
    if (resp.status_code == 409) {
        fprintf(stderr, "E5015: version already published (HTTP 409 Conflict)\n");
        pkg_http_response_free(&resp);
        return 1;
    }
    if (resp.status_code != 200 && resp.status_code != 201) {
        fprintf(stderr, "E5012: publish failed (HTTP %d): %s\n",
                resp.status_code, resp.body ? (const char *)resp.body : "");
        pkg_http_response_free(&resp);
        return 1;
    }

    pkg_http_response_free(&resp);
    printf("Published '%s' v%s to %s [digest: %s] (%zu bytes)\n",
           m.name, safe_ver, reg_url, digest, tar_len);
    return 0;
}

static int cmd_pkg_register(int argc, char **argv) {
    const char *handle = NULL;
    const char *reg_arg = NULL;

    for (int i = 3; i < argc; i++) {
        if (strcmp(argv[i], "--registry") == 0 && i + 1 < argc) {
            reg_arg = argv[++i];
        } else if (handle == NULL && argv[i][0] != '-') {
            handle = argv[i];
        } else {
            fprintf(stderr, "Unknown pkg register option: %s\n", argv[i]);
            return 2;
        }
    }
    if (!handle || handle[0] == '\0') {
        fprintf(stderr, "Usage: %s styx register <handle> [--registry <url>]\n", argv[0]);
        return 2;
    }
    if (!pkg_validate_handle(handle)) {
        fprintf(stderr, "E5014: invalid handle '%s' (must be 2..32 chars of [a-z0-9_-])\n", handle);
        return 1;
    }

    char reg_url[1024];
    if (pkg_resolve_registry_url(reg_arg, reg_url, sizeof(reg_url)) != 0) {
        return 1;
    }

    char req_body[128];
    int blen = snprintf(req_body, sizeof(req_body), "{\"handle\":\"%s\"}", handle);
    if (blen <= 0 || (size_t)blen >= sizeof(req_body)) return 1;

    PkgHttpResponse resp;
    if (pkg_http_request("POST", reg_url, "/register", NULL,
                         "Content-Type: application/json\r\n",
                         (const uint8_t *)req_body, (size_t)blen, &resp) != 0) {
        return 1;
    }

    if (resp.status_code == 409) {
        fprintf(stderr, "E5014: handle '%s' is already taken (HTTP 409 Conflict)\n", handle);
        pkg_http_response_free(&resp);
        return 1;
    }
    if (resp.status_code != 200 && resp.status_code != 201) {
        fprintf(stderr, "E5014: registration failed (HTTP %d): %s\n",
                resp.status_code, resp.body ? (const char *)resp.body : "");
        pkg_http_response_free(&resp);
        return 1;
    }

    char tok[256] = {0};
    if (!resp.body || !pkg_json_extract_str((const char *)resp.body, resp.body_len, "token", tok, sizeof(tok)) || tok[0] == '\0') {
        fprintf(stderr, "E5014: registry did not return a token\n");
        pkg_http_response_free(&resp);
        return 1;
    }
    pkg_http_response_free(&resp);

    if (pkg_credentials_save(tok) != 0) {
        fprintf(stderr, "E5014: failed to save credentials to ~/.judecca/credentials\n");
        return 1;
    }

    char cred_path[4200];
    pkg_credentials_path(cred_path, sizeof(cred_path));
    printf("Registered handle '%s' on %s (credentials saved to %s)\n", handle, reg_url, cred_path);
    return 0;
}

static int cmd_pkg_search(int argc, char **argv) {
    const char *query = NULL;
    const char *reg_arg = NULL;

    for (int i = 3; i < argc; i++) {
        if (strcmp(argv[i], "--registry") == 0 && i + 1 < argc) {
            reg_arg = argv[++i];
        } else if (query == NULL && argv[i][0] != '-') {
            query = argv[i];
        } else {
            fprintf(stderr, "Unknown pkg search option: %s\n", argv[i]);
            return 2;
        }
    }

    char reg_url[1024];
    if (pkg_resolve_registry_url(reg_arg, reg_url, sizeof(reg_url)) != 0) {
        return 1;
    }

    char req_path[512];
    if (query && query[0] != '\0') {
        char enc[384];
        pkg_url_encode(query, enc, sizeof(enc));
        snprintf(req_path, sizeof(req_path), "/search?q=%s", enc);
    } else {
        snprintf(req_path, sizeof(req_path), "/index.json");
    }

    PkgHttpResponse resp;
    if (pkg_http_request("GET", reg_url, req_path, NULL, NULL, NULL, 0, &resp) != 0) {
        return 1;
    }
    if (resp.status_code != 200 || !resp.body) {
        fprintf(stderr, "E5013: registry search failed (HTTP %d)\n", resp.status_code);
        pkg_http_response_free(&resp);
        return 1;
    }

    const char *js = (const char *)resp.body;
    size_t jlen = resp.body_len;
    int count = 0;

    size_t pos = 0;
    while (pos < jlen) {
        const char *lbrace = (const char *)memchr(js + pos, '{', jlen - pos);
        if (!lbrace) break;
        size_t ostart = (size_t)(lbrace - js);
        const char *rbrace = (const char *)memchr(js + ostart, '}', jlen - ostart);
        if (!rbrace) break;
        size_t olen = (size_t)(rbrace - lbrace) + 1;

        char name[128], ver[64], dig[128], owner[128];
        if (pkg_json_extract_str(lbrace, olen, "name", name, sizeof(name))) {
            pkg_json_extract_str(lbrace, olen, "version", ver, sizeof(ver));
            pkg_json_extract_str(lbrace, olen, "digest", dig, sizeof(dig));
            pkg_json_extract_str(lbrace, olen, "owner", owner, sizeof(owner));
            size_t sz = pkg_json_extract_size(lbrace, olen, "size");
            if (count == 0) {
                printf("Registry %s:\n", reg_url);
            }
            printf("  %-20s v%-10s [owner: %-16s] [digest: %s] (%zu bytes)\n",
                   name, ver[0] ? ver : "0.1.0", owner[0] ? owner : "-", dig[0] ? dig : "-", sz);
            count++;
        }
        pos = ostart + olen;
    }

    if (count == 0) {
        if (query && query[0]) {
            printf("No packages found in %s matching '%s'\n", reg_url, query);
        } else {
            printf("No packages found in %s\n", reg_url);
        }
    }
    pkg_http_response_free(&resp);
    return 0;
}

static int cmd_pkg(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr,
            "Usage:\n"
            "  %s styx init [name]\n"
            "  %s styx add <name> [<path_or_git_url>] [--registry <url>]\n"
            "  %s styx remove <name>\n"
            "  %s styx install [--update-lock]\n"
            "  %s styx list\n"
            "  %s styx search [query] [--registry <url>]\n"
            "  %s styx publish [--registry <url>] [--token <secret>]\n"
            "  %s styx register <handle> [--registry <url>]\n"
            "  %s styx serve [--bind <addr:port>] [--dir <registry_dir>] [--token <secret>] [--a2id-url <url>] [--disable-register] [--max-requests N]\n"
            "  %s styx build [-o <out>] [--fir] [--with-stdlib] [--target linux-x86_64|windows-x86_64]\n"
            "  %s styx run [--fir] [--with-stdlib] [--print-result]\n",
            argv[0], argv[0], argv[0], argv[0], argv[0],
            argv[0], argv[0], argv[0], argv[0], argv[0], argv[0]);
        return 2;
    }
    if (pkg_ensure_jud_linked() != 0) return 1;

    const char *sub = argv[2];
    if (strcmp(sub, "init") == 0) return cmd_pkg_init(argc, argv);
    if (strcmp(sub, "add") == 0) return cmd_pkg_add(argc, argv);
    if (strcmp(sub, "remove") == 0) return cmd_pkg_remove(argc, argv);
    if (strcmp(sub, "install") == 0) return cmd_pkg_install(argc, argv);
    if (strcmp(sub, "list") == 0) return cmd_pkg_list();
    if (strcmp(sub, "search") == 0) return cmd_pkg_search(argc, argv);
    if (strcmp(sub, "publish") == 0) return cmd_pkg_publish(argc, argv);
    if (strcmp(sub, "register") == 0) return cmd_pkg_register(argc, argv);
    if (strcmp(sub, "serve") == 0) return cmd_pkg_serve(argc, argv);
    if (strcmp(sub, "build") == 0) return cmd_pkg_build(argc, argv);
    if (strcmp(sub, "run") == 0) return cmd_pkg_run(argc, argv);

    fprintf(stderr, "Unknown pkg subcommand: %s\n", sub);
    return 2;
}
