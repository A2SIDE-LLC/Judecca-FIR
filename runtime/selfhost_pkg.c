/*
 * JUDECCA Zero-Rust Package Manager (`judecca-selfhost pkg`).
 *
 * Included by runtime/selfhost_driver.c (inside #ifndef JUDECCA_RUNTIME_ONLY).
 * Delegates package-name validation, 64-bit FNV-1a content hashing, and
 * dependency-line parsing to pure-JUDECCA functions in compiler-self/fir_pkg_self.jud:
 *   - judecca_fn_pkg_validate_name
 *   - judecca_fn_pkg_hash_bytes
 *   - judecca_fn_pkg_hash_update
 *   - judecca_fn_pkg_parse_dep_line
 */

extern void judecca_fn_pkg_validate_name(void) __attribute__((weak));
extern void judecca_fn_pkg_hash_bytes(void) __attribute__((weak));
extern void judecca_fn_pkg_hash_update(void) __attribute__((weak));
extern void judecca_fn_pkg_parse_dep_line(void) __attribute__((weak));

#define PKG_MAX_DEPS 128
#define PKG_HASH_CHUNK 32768
#define PKG_FNV1A_BASIS 0xcbf29ce484222325ULL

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
        judecca_fn_pkg_hash_bytes == NULL ||
        judecca_fn_pkg_hash_update == NULL ||
        judecca_fn_pkg_parse_dep_line == NULL) {
        fprintf(stderr, "E5000: pure-JUDECCA pkg module (fir_pkg_self) is not linked in this binary\n");
        return -1;
    }
    return 0;
}

static int pkg_validate_name_jud(const char *name) {
    if (!name) return 0;
    size_t len = strlen(name);
    if (len == 0 || len > 255) return 0;
    if (pkg_ensure_jud_linked() != 0) return 0;
    NativeMemoryContext ctx;
    ctx_init(&ctx);
    uint64_t ok = call_selfc_word((void *)judecca_fn_pkg_validate_name, &ctx, (const uint8_t *)name, len);
    ctx_destroy(&ctx);
    return ok == 1 ? 1 : 0;
}

static uint64_t pkg_hash_update_jud(uint64_t h0, const uint8_t *data, size_t len) {
    if (pkg_ensure_jud_linked() != 0) exit(1);
    NativeMemoryContext ctx;
    ctx_init(&ctx);
    uint64_t h = h0;
    size_t off = 0;
    while (off < len) {
        size_t chunk = len - off;
        if (chunk > PKG_HASH_CHUNK) chunk = PKG_HASH_CHUNK;
        ctx_reset(&ctx);
        uint64_t handle = ctx_alloc_bytes(&ctx, data + off, chunk);
        if (handle == UINT64_MAX) {
            fprintf(stderr, "E5003: pkg_hash_update alloc failed\n");
            ctx_destroy(&ctx);
            exit(1);
        }
        JudeccaRet r = call_judecca_2((void *)judecca_fn_pkg_hash_update, &ctx, h, handle);
        if (r.rdx != 0) {
            fprintf(stderr, "E5003: pkg_hash_update trapped: rdx=0x%llx\n", (unsigned long long)r.rdx);
            ctx_destroy(&ctx);
            exit(1);
        }
        h = r.rax;
        off += chunk;
    }
    ctx_destroy(&ctx);
    return h;
}

static uint64_t pkg_hash_bytes_jud(const uint8_t *data, size_t len) {
    if (pkg_ensure_jud_linked() != 0) exit(1);
    if (len <= PKG_HASH_CHUNK) {
        NativeMemoryContext ctx;
        ctx_init(&ctx);
        uint64_t h = call_selfc_word((void *)judecca_fn_pkg_hash_bytes, &ctx, data, len);
        ctx_destroy(&ctx);
        return h;
    }
    return pkg_hash_update_jud(PKG_FNV1A_BASIS, data, len);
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
    uint8_t *buf = read_entire_file(path, &len);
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
    return stat(path, &st) == 0 && S_ISREG(st.st_mode);
}

static int pkg_lock_load(const char *path, PkgLock *lk) {
    memset(lk, 0, sizeof(*lk));
    if (!pkg_lock_exists(path)) return -1;
    size_t len = 0;
    uint8_t *buf = read_entire_file(path, &len);
    if (!buf) return -1;

    int in_pkgs = 0;
    size_t pos = 0;
    while (pos < len) {
        size_t start = pos;
        while (pos < len && buf[pos] != '\n') pos++;
        size_t line_len = pos - start;
        if (pos < len && buf[pos] == '\n') pos++;

        const char *line = (const char *)(buf + start);
        if (pkg_line_starts_section(line, line_len)) {
            in_pkgs = pkg_is_section_header(line, line_len, "packages");
            continue;
        }
        if (!in_pkgs) continue;
        char k[128], v[1024];
        if (!pkg_parse_dep_line_jud(line, line_len, k, sizeof(k), v, sizeof(v))) {
            continue;
        }
        int found = -1;
        for (int i = 0; i < lk->count; i++) {
            if (strcmp(lk->entries[i].name, k) == 0) { found = i; break; }
        }
        if (found >= 0) {
            snprintf(lk->entries[found].spec, sizeof(lk->entries[found].spec), "%s", v);
        } else if (lk->count < PKG_MAX_DEPS) {
            snprintf(lk->entries[lk->count].name, sizeof(lk->entries[lk->count].name), "%s", k);
            snprintf(lk->entries[lk->count].spec, sizeof(lk->entries[lk->count].spec), "%s", v);
            lk->count++;
        }
    }
    free(buf);
    return 0;
}

static int pkg_lock_save(const char *path, const PkgLock *lk) {
    StrBuf sb;
    sb_init(&sb);
    sb_append_cstr(&sb, "# JUDECCA lockfile (auto-generated by judecca-selfhost pkg)\n");
    sb_append_cstr(&sb, "version = 1\n\n[packages]\n");
    for (int i = 0; i < lk->count; i++) {
        sb_append_cstr(&sb, lk->entries[i].name);
        sb_append_cstr(&sb, " = \"");
        sb_append_cstr(&sb, lk->entries[i].spec);
        sb_append_cstr(&sb, "\"\n");
    }
    int rc = write_entire_file(path, (const uint8_t *)sb.data, sb.len);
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

static int pkg_copy_dir_recursive(const char *src_dir, const char *dst_dir) {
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
        if (pkg_skip_dir_entry(ent->d_name)) continue;
        char src_child[4608];
        char dst_child[4608];
        snprintf(src_child, sizeof(src_child), "%s/%s", src_dir, ent->d_name);
        snprintf(dst_child, sizeof(dst_child), "%s/%s", dst_dir, ent->d_name);

        struct stat st;
        if (lstat(src_child, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            if (pkg_copy_dir_recursive(src_child, dst_child) != 0) {
                closedir(d);
                return -1;
            }
        } else if (S_ISREG(st.st_mode)) {
            size_t flen = 0;
            uint8_t *fbuf = read_entire_file(src_child, &flen);
            if (!fbuf) {
                closedir(d);
                return -1;
            }
            int wrc = write_entire_file(dst_child, fbuf, flen);
            free(fbuf);
            if (wrc != 0) {
                closedir(d);
                return -1;
            }
        }
    }
    closedir(d);
    return 0;
}

static void pkg_collect_files_recursive(const char *root_dir, const char *rel_prefix, PkgStrList *out) {
    char cur_dir[4608];
    if (rel_prefix[0] == '\0') {
        snprintf(cur_dir, sizeof(cur_dir), "%s", root_dir);
    } else {
        snprintf(cur_dir, sizeof(cur_dir), "%s/%s", root_dir, rel_prefix);
    }
    DIR *d = opendir(cur_dir);
    if (!d) return;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (pkg_skip_dir_entry(ent->d_name)) continue;
        char rel[4096];
        char full[8704];
        if (rel_prefix[0] == '\0') {
            pkg_copy_str(rel, sizeof(rel), ent->d_name);
        } else {
            snprintf(rel, sizeof(rel), "%.3800s/%.255s", rel_prefix, ent->d_name);
        }
        snprintf(full, sizeof(full), "%.4095s/%.4095s", root_dir, rel);

        struct stat st;
        if (lstat(full, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            pkg_collect_files_recursive(root_dir, rel, out);
        } else if (S_ISREG(st.st_mode)) {
            pkg_strlist_push(out, rel);
        }
    }
    closedir(d);
}

static int pkg_hash_directory(const char *dir_path, char out_hex[17]) {
    PkgStrList files;
    pkg_strlist_init(&files);
    pkg_collect_files_recursive(dir_path, "", &files);
    if (files.len > 1) {
        qsort(files.items, files.len, sizeof(char *), pkg_cmp_strptr);
    }

    uint64_t h = pkg_hash_bytes_jud((const uint8_t *)"judecca-pkg-v1", 14);
    uint8_t nul = 0;
    for (size_t i = 0; i < files.len; i++) {
        const char *rel = files.items[i];
        h = pkg_hash_update_jud(h, (const uint8_t *)rel, strlen(rel));
        h = pkg_hash_update_jud(h, &nul, 1);

        char full[4608];
        snprintf(full, sizeof(full), "%s/%s", dir_path, rel);
        size_t flen = 0;
        uint8_t *fbuf = read_entire_file(full, &flen);
        if (!fbuf) {
            pkg_strlist_free(&files);
            return -1;
        }
        if (flen > 0) {
            h = pkg_hash_update_jud(h, fbuf, flen);
        }
        free(fbuf);
        h = pkg_hash_update_jud(h, &nul, 1);
    }
    pkg_strlist_free(&files);
    snprintf(out_hex, 17, "%016llx", (unsigned long long)h);
    return 0;
}

static int pkg_is_git_url(const char *spec) {
    return strncmp(spec, "http://", 7) == 0 ||
           strncmp(spec, "https://", 8) == 0 ||
           strncmp(spec, "git@", 4) == 0 ||
           strncmp(spec, "file://", 7) == 0;
}

static int pkg_fetch_dep(const char *name, const char *spec, char *out_dir, size_t out_cap) {
    if (cli_mkdir_p(".judecca_packages") != 0) {
        fprintf(stderr, "E5004: failed to create .judecca_packages\n");
        return -1;
    }
    snprintf(out_dir, out_cap, ".judecca_packages/%s", name);
    cli_rm_rf(out_dir);

    if (pkg_is_git_url(spec)) {
        char *git_argv[7];
        git_argv[0] = "git";
        git_argv[1] = "clone";
        git_argv[2] = "--depth";
        git_argv[3] = "1";
        git_argv[4] = (char *)spec;
        git_argv[5] = out_dir;
        git_argv[6] = NULL;
        if (run_process(git_argv) != 0) {
            fprintf(stderr, "E5004: git clone failed for %s (%s)\n", name, spec);
            return -1;
        }
        char git_dir[4608];
        snprintf(git_dir, sizeof(git_dir), "%s/.git", out_dir);
        cli_rm_rf(git_dir);
        return 0;
    }

    struct stat st;
    if (stat(spec, &st) != 0 || !S_ISDIR(st.st_mode)) {
        fprintf(stderr, "E5004: local package path not found or not a directory: %s\n", spec);
        return -1;
    }
    return pkg_copy_dir_recursive(spec, out_dir);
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
    size_t entry_len = 0;
    uint8_t *entry_buf = read_entire_file(m->entry, &entry_len);
    if (!entry_buf) {
        fprintf(stderr, "E5005: failed to read entry file %s\n", m->entry);
        return -1;
    }

    char header[32];
    pkg_extract_header_line(entry_buf, entry_len, header, sizeof(header));

    StrBuf sb;
    sb_init(&sb);
    sb_append_cstr(&sb, header);
    sb_append_cstr(&sb, "\n\n");

    for (int i = 0; i < m->dep_count; i++) {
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
            char fpath[4800];
            snprintf(fpath, sizeof(fpath), "%s/%s", dep_src_dir, fname);
            size_t flen = 0;
            uint8_t *fbuf = read_entire_file(fpath, &flen);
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
    if (argc < 5) {
        fprintf(stderr, "Usage: %s pkg add <name> <path_or_git_url>\n", argv[0]);
        return 2;
    }
    const char *name = argv[3];
    const char *spec = argv[4];

    if (!pkg_validate_name_jud(name)) {
        fprintf(stderr, "E5001: invalid package name '%s' (must be 1..64 chars of [a-z0-9_-])\n", name);
        return 1;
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

    char digest[17];
    if (pkg_hash_directory(dep_dir, digest) != 0) {
        fprintf(stderr, "E5003: failed to compute digest for %s\n", name);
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
    pkg_lock_load("judecca.lock", &lk);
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
        fprintf(stderr, "Usage: %s pkg remove <name>\n", argv[0]);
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
    for (int i = 3; i < argc; i++) {
        if (strcmp(argv[i], "--update-lock") == 0) {
            update_lock = 1;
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
        if (pkg_fetch_dep(name, spec, dep_dir, sizeof(dep_dir)) != 0) {
            return 1;
        }
        char digest[17];
        if (pkg_hash_directory(dep_dir, digest) != 0) {
            fprintf(stderr, "E5003: failed to compute digest for '%s'\n", name);
            return 1;
        }
        if (has_lock && !update_lock) {
            const char *expected = pkg_lock_find(&existing_lk, name);
            if (!expected || strcmp(expected, digest) != 0) {
                fprintf(stderr,
                    "E5002: lockfile digest mismatch for '%s' (expected %s, got %s)\n",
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

static int pkg_do_build(
    const char *prog_argv0,
    const PkgManifest *m,
    const char *out_path,
    int use_fir,
    int with_stdlib,
    int print_result,
    const char *target
) {
    char bundle_path[4096];
    snprintf(bundle_path, sizeof(bundle_path), "/tmp/judecca_pkg_bundle_%llu.jds",
             (unsigned long long)getpid());
    if (pkg_bundle_sources(m, bundle_path) != 0) {
        unlink(bundle_path);
        return 1;
    }

    int rc = 0;
    if (use_fir || target != NULL) {
        char *b_argv[10];
        int bi = 0;
        b_argv[bi++] = (char *)prog_argv0;
        b_argv[bi++] = "build";
        b_argv[bi++] = bundle_path;
        b_argv[bi++] = "-o";
        b_argv[bi++] = (char *)out_path;
        if (use_fir) b_argv[bi++] = "--fir";
        if (target != NULL) {
            b_argv[bi++] = "--target";
            b_argv[bi++] = (char *)target;
        }
        b_argv[bi] = NULL;
        rc = cmd_build_fir(bi, b_argv);
    } else {
        rc = cmd_build_or_run(0, bundle_path, out_path, with_stdlib, NULL, print_result, 0, 0);
    }

    unlink(bundle_path);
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

    char tmp_exe[4096];
    snprintf(tmp_exe, sizeof(tmp_exe), "/tmp/judecca_pkg_run_%llu", (unsigned long long)getpid());
    int brc = pkg_do_build(argv[0], &m, tmp_exe, use_fir, with_stdlib, print_result, NULL);
    if (brc != 0) {
        unlink(tmp_exe);
        return brc;
    }

    int rrc = pkg_exec_exit_code(tmp_exe);
    unlink(tmp_exe);
    return rrc;
}

static int cmd_pkg(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr,
            "Usage:\n"
            "  %s pkg init [name]\n"
            "  %s pkg add <name> <path_or_git_url>\n"
            "  %s pkg remove <name>\n"
            "  %s pkg install [--update-lock]\n"
            "  %s pkg list\n"
            "  %s pkg build [-o <out>] [--fir] [--with-stdlib] [--target linux-x86_64|windows-x86_64]\n"
            "  %s pkg run [--fir] [--with-stdlib] [--print-result]\n",
            argv[0], argv[0], argv[0], argv[0], argv[0], argv[0], argv[0]);
        return 2;
    }
    if (pkg_ensure_jud_linked() != 0) return 1;

    const char *sub = argv[2];
    if (strcmp(sub, "init") == 0) return cmd_pkg_init(argc, argv);
    if (strcmp(sub, "add") == 0) return cmd_pkg_add(argc, argv);
    if (strcmp(sub, "remove") == 0) return cmd_pkg_remove(argc, argv);
    if (strcmp(sub, "install") == 0) return cmd_pkg_install(argc, argv);
    if (strcmp(sub, "list") == 0) return cmd_pkg_list();
    if (strcmp(sub, "build") == 0) return cmd_pkg_build(argc, argv);
    if (strcmp(sub, "run") == 0) return cmd_pkg_run(argc, argv);

    fprintf(stderr, "Unknown pkg subcommand: %s\n", sub);
    return 2;
}
