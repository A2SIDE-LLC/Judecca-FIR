/*
 * JUDECCA self-hosted developer CLI tools & Rust-free standalone self-rebuild.
 *
 * Included by runtime/selfhost_driver.c (inside #ifndef JUDECCA_RUNTIME_ONLY).
 * Implements:
 *   - version / --version / -V
 *   - check <file> [--json]
 *   - fmt <file> [-w|--write]
 *   - init <dir>
 *   - selfc build-standalone <output> [--self-dir <dir>] [--driver-c <file>] [--work-dir <dir>]
 */

#include <dirent.h>

#define JUDECCA_SELFHOST_VERSION "1.5.2"

/* Weak symbols from compiler-self/fir_cli_tools_self.jud */
extern void judecca_fn_cli_fmt_jds(void) __attribute__((weak));
extern void judecca_fn_cli_json_escape(void) __attribute__((weak));
extern void judecca_fn_cli_diag_ok_json(void) __attribute__((weak));
extern void judecca_fn_cli_diag_err_json(void) __attribute__((weak));

static int cli_mkdir_p(const char *path) {
    char tmp[4096];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(tmp)) return -1;
    memcpy(tmp, path, len + 1);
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

static int cli_ensure_parent_dir(const char *file_path) {
    const char *slash = strrchr(file_path, '/');
    if (!slash || slash == file_path) return 0;
    size_t n = (size_t)(slash - file_path);
    if (n >= 4096) return -1;
    char dir[4096];
    memcpy(dir, file_path, n);
    dir[n] = '\0';
    return cli_mkdir_p(dir);
}

static void cli_rm_rf(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        if (d) {
            struct dirent *ent;
            while ((ent = readdir(d)) != NULL) {
                if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
                char child[4608];
                snprintf(child, sizeof(child), "%s/%s", path, ent->d_name);
                cli_rm_rf(child);
            }
            closedir(d);
        }
        rmdir(path);
    } else {
        unlink(path);
    }
}

static uint64_t cli_fnv1a_64(const uint8_t *data, size_t len) {
    uint64_t h = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)data[i];
        h *= 0x100000001b3ULL;
    }
    return h;
}

/* Heuristic 1-based (line, col) scanner for syntax diagnostics when compilation fails. */
static void cli_locate_syntax_error(
    const uint8_t *src,
    size_t len,
    uint16_t *out_line,
    uint16_t *out_col
) {
    uint16_t line = 1;
    uint16_t col = 1;
    int brace_depth = 0;
    int paren_depth = 0;
    uint16_t last_open_brace_line = 1, last_open_brace_col = 1;
    uint16_t last_open_paren_line = 1, last_open_paren_col = 1;
    int in_str = 0;
    int in_comment = 0;

    for (size_t i = 0; i < len; i++) {
        uint8_t c = src[i];
        if (c == '\n') {
            in_comment = 0;
            line++;
            col = 1;
            continue;
        }
        if (in_comment) {
            col++;
            continue;
        }
        if (in_str) {
            if (c == '\\' && i + 1 < len) {
                i++;
                col += 2;
                continue;
            }
            if (c == '"') in_str = 0;
            col++;
            continue;
        }
        if (c == '"') {
            in_str = 1;
        } else if (c == '/' && i + 1 < len && src[i + 1] == '/') {
            in_comment = 1;
        } else if (c == '{') {
            brace_depth++;
            last_open_brace_line = line;
            last_open_brace_col = col;
        } else if (c == '}') {
            if (brace_depth == 0) {
                *out_line = line;
                *out_col = col;
                return;
            }
            brace_depth--;
        } else if (c == '(') {
            paren_depth++;
            last_open_paren_line = line;
            last_open_paren_col = col;
        } else if (c == ')') {
            if (paren_depth == 0) {
                *out_line = line;
                *out_col = col;
                return;
            }
            paren_depth--;
        }
        col++;
    }

    if (brace_depth > 0) {
        *out_line = last_open_brace_line;
        *out_col = last_open_brace_col;
        return;
    }
    if (paren_depth > 0) {
        *out_line = last_open_paren_line;
        *out_col = last_open_paren_col;
        return;
    }
    *out_line = 1;
    *out_col = 1;
}

static size_t cli_extract_jud_functions(const uint8_t *jud, size_t jud_len, StrBuf *out_names) {
    size_t count = 0;
    size_t i = 0;
    while (i < jud_len) {
        size_t lstart = i;
        while (i < jud_len && jud[i] != '\n') i++;
        size_t lend = i;
        if (i < jud_len && jud[i] == '\n') i++;

        size_t p = lstart;
        while (p < lend && (jud[p] == ' ' || jud[p] == '\t' || jud[p] == '\r')) p++;
        if (p < lend && jud[p] == ':') {
            p++;
            size_t nstart = p;
            while (p < lend && (isalnum((unsigned char)jud[p]) || jud[p] == '_')) p++;
            size_t nlen = p - nstart;
            if (nlen > 0 && p < lend && jud[p] == '<') {
                sb_append(out_names, (const char *)(jud + nstart), nlen);
                sb_append_char(out_names, '\n');
                count++;
            }
        }
    }
    return count;
}

static void cli_emit_err_diag(
    const char *in_path,
    int json_mode,
    const char *code,
    uint16_t line,
    uint16_t col,
    const char *msg
) {
    if (!json_mode) {
        fprintf(stderr, "error[%s] %s:%u:%u: %s\n",
                code, in_path, (unsigned)line, (unsigned)col, msg);
        return;
    }
    if (judecca_fn_cli_diag_err_json != NULL) {
        NativeMemoryContext ctx;
        ctx_init(&ctx);
        uint64_t h_code = ctx_alloc_bytes(&ctx, (const uint8_t *)code, strlen(code));
        uint64_t h_msg = ctx_alloc_bytes(&ctx, (const uint8_t *)msg, strlen(msg));
        if (h_code != UINT64_MAX && h_msg != UINT64_MAX) {
            JudeccaRet r = call_judecca_4(
                (void *)judecca_fn_cli_diag_err_json,
                &ctx,
                h_code,
                (uint64_t)line,
                (uint64_t)col,
                h_msg
            );
            if (r.rdx == 0) {
                MemSlot *res = ctx_resolve(&ctx, r.rax);
                if (res && res->len > 0) {
                    fwrite(res->data, 1, (size_t)res->len, stdout);
                    fputc('\n', stdout);
                    ctx_destroy(&ctx);
                    return;
                }
            }
        }
        ctx_destroy(&ctx);
    }
    printf("{\"ok\":false,\"code\":\"%s\",\"line\":%u,\"col\":%u,\"message\":\"%s\"}\n",
           code, (unsigned)line, (unsigned)col, msg);
}

static int cmd_version(void) {
#if FIR_VARIANT_ACTIVE
    printf("%s %s (variant=%s, ext=%s, T%d/H%d/BC%d/HP%d, wrap=W%d, mix=M%d, dialect=%s)\n",
           FIR_VAR_NAME,
           JUDECCA_SELFHOST_VERSION,
           FIR_VAR_FP_STR,
           FIR_VAR_EXT,
           (int)(FIR_VAR_VM_TOPOLOGY),
           (int)(FIR_VAR_HASH_FAMILY),
           (int)(FIR_VAR_BC_FRAMING),
           (int)(FIR_VAR_HDR_PERM),
           (int)(FIR_SYNTH_WRAP_N),
           (int)(FIR_VAR_MIX_N),
           FIR_VAR_DIALECT_ACTIVE ? (FIR_VAR_STRICT_DIALECT ? "custom/strict" : "custom/compat") : "none");
#elif FIR_FORGE_PROFILE_ACTIVE
    printf("judeccaFIR %s (forge=%s, synth=W%dH128, ks=F%d, mba=F%d, guard=P%d, sop=0x%02x)\n",
           JUDECCA_SELFHOST_VERSION,
           FIR_FORGE_FP_STR,
           (int)(FIR_SYNTH_WRAP_N),
           (int)(FIR_FORGE_KS_FAMILY),
           (int)(FIR_FORGE_MBA_FAMILY),
           (int)(FIR_FORGE_GUARD_ORDER),
           (unsigned)(FIR_SYNTH_SUPER_MASK));
#else
    printf("judeccaFIR %s\n", JUDECCA_SELFHOST_VERSION);
#endif
    return 0;
}

static int cmd_check(const char *in_path, int json_mode) {
    size_t orig_len = 0;
    uint8_t *orig = read_entire_file(in_path, &orig_len);
    if (!orig) {
        cli_emit_err_diag(in_path, json_mode, "E4001", 1, 1, "failed to read source file");
        return 1;
    }

    {
        uint8_t *vsrc = NULL;
        size_t vlen = 0u;
        if (fir_variant_preprocess_surface(in_path, orig, orig_len, &vsrc, &vlen) != 0) {
            free(orig);
            cli_emit_err_diag(in_path, json_mode, "E2001", 1, 1, "variant dialect check failed");
            return 1;
        }
        if (vsrc) {
            free(orig);
            orig = vsrc;
            orig_len = vlen;
        }
        uint8_t *dsrc = NULL;
        size_t dlen = 0u;
        FirSurfaceDiag sdiag;
        if (fir_surface_desugar_jds(in_path, orig, orig_len, &dsrc, &dlen, &sdiag) != 0) {
            free(orig);
            cli_emit_err_diag(
                in_path, json_mode,
                sdiag.code[0] ? sdiag.code : "E2001",
                (uint16_t)(sdiag.line > 65535u ? 65535u : (sdiag.line ? sdiag.line : 1u)),
                (uint16_t)(sdiag.col > 65535u ? 65535u : (sdiag.col ? sdiag.col : 1u)),
                sdiag.msg[0] ? sdiag.msg : "surface check failed"
            );
            return 1;
        }
        if (dsrc) {
            free(orig);
            orig = dsrc;
            orig_len = dlen;
        }
    }

    uint8_t *jud = NULL;
    size_t jud_len = 0;
    if (judecca_fn_surface_normalize_to_jud != NULL && orig_len > 0 && orig_len < 65535) {
        if (compile_source_bytes(
                (void *)judecca_fn_surface_normalize_to_jud,
                orig, orig_len, &jud, &jud_len) != 0 || jud_len == 0) {
            uint16_t line = 1, col = 1;
            cli_locate_syntax_error(orig, orig_len, &line, &col);
            free(orig);
            free(jud);
            cli_emit_err_diag(in_path, json_mode, "E2001", line, col, "surface normalization failed");
            return 1;
        }
    } else {
        jud = (uint8_t *)malloc(orig_len ? orig_len : 1);
        if (!jud) {
            free(orig);
            cli_emit_err_diag(in_path, json_mode, "E6001", 1, 1, "out of memory");
            return 1;
        }
        if (orig_len > 0) memcpy(jud, orig, orig_len);
        jud_len = orig_len;
    }

    uint8_t *obj = NULL;
    size_t obj_len = 0;
    int rc = compile_source_bytes(
        (void *)judecca_fn_compile_program_symbol_object,
        jud, jud_len, &obj, &obj_len
    );
    if (rc != 0 || obj_len == 0) {
        free(obj);
        obj = NULL;
        obj_len = 0;
        uint8_t *adapted = NULL;
        size_t adapted_len = 0;
        if (fir_adapt_jud_for_core(jud, jud_len, &adapted, &adapted_len) == 0) {
            rc = compile_source_bytes(
                (void *)judecca_fn_compile_program_symbol_object,
                adapted, adapted_len, &obj, &obj_len
            );
            free(adapted);
        }
    }
    uint64_t digest_val = 0;
    if (rc == 0 && obj_len > 0) {
        digest_val = cli_fnv1a_64(obj, obj_len);
    } else {
        /* Fallback validation via C99/stdlib lowering for .jds programs using u64/hostcalls/strings */
        StrBuf c99_check;
        sb_init(&c99_check);
        uint16_t dummy_hc[24];
        memset(dummy_hc, 0, sizeof(dummy_hc));
        if (jud_compile_to_c99((const char *)jud, jud_len, 0, 0ULL, dummy_hc, "", NULL, 0, &c99_check) == 0 &&
            c99_check.len > 0) {
            digest_val = cli_fnv1a_64((const uint8_t *)c99_check.data, c99_check.len);
            free(c99_check.data);
            rc = 0;
        } else {
            free(c99_check.data);
            uint16_t line = 1, col = 1;
            cli_locate_syntax_error(orig, orig_len, &line, &col);
            free(orig);
            free(jud);
            free(obj);
            cli_emit_err_diag(in_path, json_mode, "E2002", line, col, "compilation check failed");
            return 1;
        }
    }

    StrBuf fn_names;
    sb_init(&fn_names);
    size_t fn_count = cli_extract_jud_functions(jud, jud_len, &fn_names);
    char digest_hex[17];
    snprintf(digest_hex, sizeof(digest_hex), "%016llx",
             (unsigned long long)digest_val);

    if (json_mode) {
        int emitted = 0;
        if (judecca_fn_cli_diag_ok_json != NULL) {
            NativeMemoryContext ctx;
            ctx_init(&ctx);
            uint64_t h_path = ctx_alloc_bytes(&ctx, (const uint8_t *)in_path, strlen(in_path));
            uint64_t h_fns = ctx_alloc_bytes(
                &ctx,
                (const uint8_t *)(fn_names.data ? fn_names.data : ""),
                fn_names.len
            );
            uint64_t h_dig = ctx_alloc_bytes(&ctx, (const uint8_t *)digest_hex, strlen(digest_hex));
            if (h_path != UINT64_MAX && h_fns != UINT64_MAX && h_dig != UINT64_MAX) {
                JudeccaRet r = call_judecca_4(
                    (void *)judecca_fn_cli_diag_ok_json,
                    &ctx,
                    h_path,
                    h_fns,
                    h_dig,
                    0
                );
                if (r.rdx == 0) {
                    MemSlot *res = ctx_resolve(&ctx, r.rax);
                    if (res && res->len > 0) {
                        fwrite(res->data, 1, (size_t)res->len, stdout);
                        fputc('\n', stdout);
                        emitted = 1;
                    }
                }
            }
            ctx_destroy(&ctx);
        }
        if (!emitted) {
            printf("{\"ok\":true,\"path\":\"%s\",\"functions\":[],\"digest\":\"%s\"}\n",
                   in_path, digest_hex);
        }
    } else {
        printf("OK %s functions=%zu digest=%s\n", in_path, fn_count, digest_hex);
    }

    free(fn_names.data);
    free(orig);
    free(jud);
    free(obj);
    return 0;
}

static int cmd_fmt(const char *in_path, int write_in_place) {
    if (judecca_fn_cli_fmt_jds == NULL) {
        fprintf(stderr, "fmt is not linked in this binary\n");
        return 1;
    }
    size_t src_len = 0;
    uint8_t *src = read_entire_file(in_path, &src_len);
    if (!src) return 1;

    int did_dialect = 0;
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
            did_dialect = 1;
        }
    }

    uint8_t *formatted = NULL;
    size_t fmt_len = 0;
    int rc = compile_source_bytes(
        (void *)judecca_fn_cli_fmt_jds,
        src, src_len, &formatted, &fmt_len
    );
    free(src);
    if (rc != 0) {
        fprintf(stderr, "fmt failed for %s\n", in_path);
        return 1;
    }
    if (did_dialect) {
        uint8_t *dfmt = NULL;
        size_t dlen = 0u;
        if (fir_variant_postprocess_to_dialect(in_path, formatted, fmt_len, &dfmt, &dlen) == 0 && dfmt) {
            free(formatted);
            formatted = dfmt;
            fmt_len = dlen;
        }
    }

    int status = 0;
    if (write_in_place) {
        if (write_entire_file(in_path, formatted, fmt_len) != 0) {
            status = 1;
        }
    } else {
        if (fmt_len > 0 && fwrite(formatted, 1, fmt_len, stdout) != fmt_len) {
            perror("fwrite");
            status = 1;
        }
    }
    free(formatted);
    return status;
}

static int cmd_init(const char *dir) {
    char src_dir[4096];
    char main_jds[4200];
    char manifest[4200];
    snprintf(src_dir, sizeof(src_dir), "%s/src", dir);
    snprintf(main_jds, sizeof(main_jds), "%s/src/main.jds", dir);
    snprintf(manifest, sizeof(manifest), "%s/judecca.toml", dir);

    if (cli_mkdir_p(src_dir) != 0) {
        fprintf(stderr, "failed to create project directory %s\n", src_dir);
        return 1;
    }

    static const char *STARTER_JDS =
        "word u8;\n"
        "\n"
        "fn add(a: word, b: word) -> word {\n"
        "    let sum = a + b;\n"
        "    return sum;\n"
        "}\n"
        "\n"
        "print(add(19, 23));\n";

    static const char *STARTER_TOML =
        "[package]\n"
        "name = \"judecca-app\"\n"
        "version = \"0.1.0\"\n"
        "entry = \"src/main.jds\"\n";

    if (write_entire_file(main_jds, (const uint8_t *)STARTER_JDS, strlen(STARTER_JDS)) != 0) {
        return 1;
    }
    if (write_entire_file(manifest, (const uint8_t *)STARTER_TOML, strlen(STARTER_TOML)) != 0) {
        return 1;
    }

    printf("Initialized Judecca FIR project in %s\n", dir);
    return 0;
}

static int cli_files_identical(const char *path_a, const char *path_b, size_t *out_size) {
    size_t len_a = 0, len_b = 0;
    uint8_t *a = read_entire_file(path_a, &len_a);
    uint8_t *b = read_entire_file(path_b, &len_b);
    if (!a || !b) {
        free(a);
        free(b);
        return 0;
    }
    int eq = (len_a == len_b) && (len_a == 0 || memcmp(a, b, len_a) == 0);
    if (out_size) *out_size = len_a;
    free(a);
    free(b);
    return eq;
}

static void cli_wipe_and_unlink(const char *path) {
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
                if (w < 0) {
                    if (errno == EINTR) continue;
                    break;
                }
                if (w == 0) break;
                rem -= (size_t)w;
            }
        }
        close(fd);
    }
    unlink(path);
}

static int cli_write_file_0600_excl(const char *path, const uint8_t *data, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    if (fchmod(fd, 0600) != 0) {
        close(fd);
        unlink(path);
        return -1;
    }
    size_t off = 0u;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            close(fd);
            cli_wipe_and_unlink(path);
            return -1;
        }
        if (w == 0) {
            close(fd);
            cli_wipe_and_unlink(path);
            return -1;
        }
        off += (size_t)w;
    }
    if (close(fd) != 0) {
        cli_wipe_and_unlink(path);
        return -1;
    }
    return 0;
}

static int cmd_selfc_build_standalone(int argc, char **argv) {
    if (argc < 1) {
        fprintf(stderr,
            "Usage: judecca-selfhost selfc build-standalone <output> "
            "[--self-dir <dir>] [--driver-c <file>] [--work-dir <dir>] "
            "[--forge-seed <64-hex|auto>] [--key-out <path>] [--print-key-unsafe]\n");
        return 2;
    }

    const char *out_bin = argv[0];
    const char *self_dir = "compiler-self";
    const char *driver_c = "runtime/selfhost_driver.c";
    const char *work_dir_arg = NULL;
    const char *key_out_path = NULL;
    const char *variant_jvar_path = NULL;
    int print_key_unsafe = 0;
    char forge_seed_arg[128];
    int have_forge_arg = 0;
    int forge_arg_overflow = 0;
    memset(forge_seed_arg, 0, sizeof(forge_seed_arg));

    for (int i = 1; i < argc; ) {
        if (strcmp(argv[i], "--print-key-unsafe") == 0) {
            print_key_unsafe = 1;
            i += 1;
            continue;
        }
        if (i + 1 >= argc) {
            fir_2fa_memzero(forge_seed_arg, sizeof(forge_seed_arg));
            fprintf(stderr, "missing value for option: %s\n", argv[i]);
            return 2;
        }
        if (strcmp(argv[i], "--self-dir") == 0) {
            self_dir = argv[i + 1];
            i += 2;
        } else if (strcmp(argv[i], "--driver-c") == 0) {
            driver_c = argv[i + 1];
            i += 2;
        } else if (strcmp(argv[i], "--work-dir") == 0) {
            work_dir_arg = argv[i + 1];
            i += 2;
        } else if (strcmp(argv[i], "--key-out") == 0) {
            key_out_path = argv[i + 1];
            i += 2;
        } else if (strcmp(argv[i], "--variant") == 0) {
            variant_jvar_path = argv[i + 1];
            i += 2;
        } else if (strcmp(argv[i], "--forge-seed") == 0) {
            char *sarg = argv[i + 1];
            size_t slen = strlen(sarg);
            if (slen < sizeof(forge_seed_arg)) {
                memcpy(forge_seed_arg, sarg, slen + 1u);
                forge_arg_overflow = 0;
            } else {
                forge_seed_arg[0] = '\0';
                forge_arg_overflow = 1;
            }
            fir_2fa_memzero(sarg, slen);
            have_forge_arg = 1;
            i += 2;
        } else {
            fir_2fa_memzero(forge_seed_arg, sizeof(forge_seed_arg));
            fprintf(stderr, "unknown selfc build-standalone option: %s\n", argv[i]);
            return 2;
        }
    }

    if (forge_arg_overflow) {
        fir_2fa_memzero(forge_seed_arg, sizeof(forge_seed_arg));
        fprintf(stderr, "error: --forge-seed exceeds maximum length\n");
        return 2;
    }

    if (variant_jvar_path && have_forge_arg) {
        fir_2fa_memzero(forge_seed_arg, sizeof(forge_seed_arg));
        fprintf(stderr, "error: --variant and --forge-seed are mutually exclusive\n");
        return 2;
    }

    FirVariantBlueprint var_bp;
    memset(&var_bp, 0, sizeof(var_bp));
    int use_variant = 0;
    if (variant_jvar_path && variant_jvar_path[0]) {
        char verr[256];
        verr[0] = '\0';
        if (fir_var_load_jvar(variant_jvar_path, &var_bp, verr, sizeof(verr)) != 0) {
            fir_2fa_memzero(forge_seed_arg, sizeof(forge_seed_arg));
            fprintf(stderr, "error: invalid --variant blueprint '%s': %s\n", variant_jvar_path, verr);
            return 2;
        }
        use_variant = 1;
    }

    const char *forge_seed_src = (!use_variant && have_forge_arg) ? forge_seed_arg : NULL;
    if (!use_variant && (!forge_seed_src || !forge_seed_src[0])) {
        const char *env_fs = getenv("JUDECCA_FORGE_COMPILER_SEED");
        if (env_fs && env_fs[0]) {
            forge_seed_src = env_fs;
        }
    }

    int use_forge = 0;
    int forge_auto = 0;
    uint8_t forge_seed32[32];
    char forge_seed_hex[65];
    memset(forge_seed32, 0, sizeof(forge_seed32));
    memset(forge_seed_hex, 0, sizeof(forge_seed_hex));

    if (forge_seed_src && forge_seed_src[0]) {
        use_forge = 1;
        if (strcmp(forge_seed_src, "auto") == 0) {
            forge_auto = 1;
            if ((!key_out_path || !key_out_path[0]) && !print_key_unsafe) {
                fir_2fa_memzero(forge_seed_arg, sizeof(forge_seed_arg));
                fprintf(stderr,
                    "error: --forge-seed auto requires --key-out <path> (mode 0600) "
                    "or explicit --print-key-unsafe\n");
                return 2;
            }
            if (fir_2fa_urandom(forge_seed32, sizeof(forge_seed32)) != 0) {
                fir_2fa_memzero(forge_seed_arg, sizeof(forge_seed_arg));
                fprintf(stderr, "error: failed to read random forge seed from /dev/urandom\n");
                return 1;
            }
        } else {
            if (!fir_2fa_is_valid_hex64(forge_seed_src) ||
                parse_seed32_hex(forge_seed_src, forge_seed32) != 0) {
                fir_2fa_memzero(forge_seed_arg, sizeof(forge_seed_arg));
                fir_2fa_memzero(forge_seed32, sizeof(forge_seed32));
                fprintf(stderr, "error: --forge-seed must be 64 hex characters or 'auto'\n");
                return 2;
            }
        }
        static const char HEX[] = "0123456789abcdef";
        for (int i = 0; i < 32; i++) {
            forge_seed_hex[i * 2]     = HEX[(forge_seed32[i] >> 4) & 0xFu];
            forge_seed_hex[i * 2 + 1] = HEX[forge_seed32[i] & 0xFu];
        }
        forge_seed_hex[64] = '\0';
    }
    fir_2fa_memzero(forge_seed_arg, sizeof(forge_seed_arg));

    char temp_work[4096];
    int owned_temp = 0;
    const char *work = work_dir_arg;
    if (!work) {
        snprintf(temp_work, sizeof(temp_work), "/tmp/judecca_selfhost_XXXXXX");
        if (!mkdtemp(temp_work)) {
            fir_2fa_memzero(forge_seed32, sizeof(forge_seed32));
            fir_2fa_memzero(forge_seed_hex, sizeof(forge_seed_hex));
            fprintf(stderr, "failed to create temporary work directory via mkdtemp\n");
            return 1;
        }
        (void)chmod(temp_work, 0700);
        work = temp_work;
        owned_temp = 1;
    } else if (cli_mkdir_p(work) != 0) {
        fir_2fa_memzero(forge_seed32, sizeof(forge_seed32));
        fir_2fa_memzero(forge_seed_hex, sizeof(forge_seed_hex));
        fprintf(stderr, "failed to create work directory %s\n", work);
        return 1;
    }

    char driver_o[4200];
    char forge_hdr_path[4200];
    char b1_dir[4200];
    char b1_o[4300];
    char b1_exe[4200];
    char b2_dir[4200];
    char b2_o[4300];
    char b2_exe[4200];
    char ext_dir[4200];
    char ext_o[4200];

    snprintf(driver_o, sizeof(driver_o), "%s/driver.o", work);
    snprintf(forge_hdr_path, sizeof(forge_hdr_path), "%s/%s", work, use_variant ? "variant_profile.h" : "forge_profile.h");
    snprintf(b1_dir, sizeof(b1_dir), "%s/b1", work);
    snprintf(b1_o, sizeof(b1_o), "%s/b1/compiler.o", work);
    snprintf(b1_exe, sizeof(b1_exe), "%s/B1", work);
    snprintf(b2_dir, sizeof(b2_dir), "%s/b2", work);
    snprintf(b2_o, sizeof(b2_o), "%s/b2/compiler.o", work);
    snprintf(b2_exe, sizeof(b2_exe), "%s/B2", work);
    snprintf(ext_dir, sizeof(ext_dir), "%s/ext", work);
    snprintf(ext_o, sizeof(ext_o), "%s/ext.o", work);

    char forge_fp_hex[9];
    memset(forge_fp_hex, 0, sizeof(forge_fp_hex));
    int fp_enc_family = 0, fp_ks_family = 0, fp_mba_family = 0;
    int fp_seal_family = 0, fp_guard_order = 0, fp_wasm_family = 0;
    unsigned fp_sop_mask = 0xFFu;

    if (use_variant) {
        if (fir_var_write_profile_h(forge_hdr_path, &var_bp, 0, forge_fp_hex) != 0) {
            fir_2fa_memzero(&var_bp, sizeof(var_bp));
            cli_wipe_and_unlink(forge_hdr_path);
            if (owned_temp) cli_rm_rf(work);
            fprintf(stderr, "failed to write ephemeral variant_profile.h\n");
            return 1;
        }
    } else if (use_forge) {
        uint8_t salt_bytes[32];
        uint8_t d[32];
        uint8_t fp_bytes[32];
        uint8_t synth_bytes[32];
        static const uint8_t LBL_SALT[22]   = "JUDECCA-FORGE-SALT-V1";
        static const uint8_t LBL_STRUCT[24] = "JUDECCA-FORGE-STRUCT-V1";
        static const uint8_t LBL_FP[20]     = "JUDECCA-FORGE-FP-V1";
        static const uint8_t LBL_SYNTH[23]  = "JUDECCA-FORGE-SYNTH-V2";
        fir_2fa_hmac_sha256(forge_seed32, 32u, LBL_SALT, sizeof(LBL_SALT), salt_bytes);
        fir_2fa_hmac_sha256(forge_seed32, 32u, LBL_STRUCT, sizeof(LBL_STRUCT), d);
        fir_2fa_hmac_sha256(forge_seed32, 32u, LBL_FP, sizeof(LBL_FP), fp_bytes);
        fir_2fa_hmac_sha256(forge_seed32, 32u, LBL_SYNTH, sizeof(LBL_SYNTH), synth_bytes);
        fir_2fa_memzero(forge_seed32, sizeof(forge_seed32));

        uint64_t salt0 = fir_poly_vm_read_le64(salt_bytes + 0u);
        uint64_t salt1 = fir_poly_vm_read_le64(salt_bytes + 8u);
        uint64_t salt2 = fir_poly_vm_read_le64(salt_bytes + 16u);
        uint64_t salt3 = fir_poly_vm_read_le64(salt_bytes + 24u);

        fp_enc_family = (int)(d[0] & 3u);
        unsigned enc_rot = 7u + ((unsigned)(d[1] % 25u) * 2u);
        uint64_t enc_xmask = fir_poly_vm_read_le64(d + 2u) | 0x0100010001000101ULL;
        fp_ks_family = (int)(d[10] & 3u);
        uint64_t ks_c1 = (uint64_t)(d[11] | 1u);
        if (ks_c1 == 0x9dULL) ks_c1 = 0x9fULL;
        uint64_t ks_c2 = (uint64_t)(d[12] | 1u);
        if (ks_c2 == 0x6bULL) ks_c2 = 0x6dULL;
        unsigned ks_rot = 5u + (unsigned)(d[13] % 53u);
        fp_mba_family = (int)(d[14] & 3u);
        fp_seal_family = (int)(d[15] & 3u);
        fp_guard_order = (int)(d[16] % 6u);
        fp_wasm_family = (int)(d[17] % 3u);
        uint64_t wasm_salt = fir_poly_vm_read_le64(d + 18u);

        /* Procedural Code Synthesis: 4-stage invertible WRAP/UNWRAP + 6-round bijection + KS + SOP */
        uint64_t synth_st = fir_poly_vm_seed_from_bytes(synth_bytes);
        int wrap_op[4];
        uint64_t wrap_p[4];
        uint64_t wrap_ip[4];
        int has_xmask_stage = 0;
        for (int k = 0; k < 4; k++) {
            int op = (int)(fir_poly_splitmix64(&synth_st) % 6ULL);
            if (k > 0 && op == wrap_op[k - 1]) {
                op = (op + 1 + (int)(fir_poly_splitmix64(&synth_st) % 5ULL)) % 6;
            }
            wrap_op[k] = op;
            if (op == 1) has_xmask_stage = 1;
        }
        if (!has_xmask_stage) {
            int slot = (int)(fir_poly_splitmix64(&synth_st) & 3ULL);
            wrap_op[slot] = 1;
        }
        for (int k = 0; k < 4; k++) {
            uint64_t r = fir_poly_splitmix64(&synth_st);
            switch (wrap_op[k]) {
                case 0: {
                    uint64_t rot = 5ULL + (r % 55ULL);
                    wrap_p[k] = rot;
                    wrap_ip[k] = rot;
                    break;
                }
                case 1: {
                    uint64_t xm = r | 0x0100010001000101ULL;
                    wrap_p[k] = xm;
                    wrap_ip[k] = xm;
                    break;
                }
                case 2: {
                    uint64_t c = r | 1ULL;
                    wrap_p[k] = c;
                    wrap_ip[k] = c;
                    break;
                }
                case 3: {
                    uint64_t sh = 32ULL + (r % 16ULL);
                    wrap_p[k] = sh;
                    wrap_ip[k] = sh;
                    break;
                }
                case 4:
                    wrap_p[k] = 0ULL;
                    wrap_ip[k] = 0ULL;
                    break;
                case 5:
                default: {
                    uint64_t odd = r | 1ULL;
                    if (odd == 1ULL || odd == 0xFFFFFFFFFFFFFFFFULL) odd ^= 0x9E3779B97F4A7C14ULL;
                    wrap_p[k] = odd;
                    wrap_ip[k] = fir_poly_vm_inv64(odd);
                    break;
                }
            }
        }

        static const uint32_t std_sha_iv[8] = {
            0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
            0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
        };
        uint32_t owh_iv[8];
        uint32_t owh_k[4];
        for (int k = 0; k < 8; k++) {
            uint32_t v = (uint32_t)fir_poly_splitmix64(&synth_st);
            if (v == 0u || v == std_sha_iv[k]) v ^= 0xA55A3C69u;
            owh_iv[k] = v;
        }
        for (int k = 0; k < 4; k++) {
            uint32_t v = (uint32_t)fir_poly_splitmix64(&synth_st);
            if (v == 0u) v = 0x5A3C96A5u ^ (uint32_t)(k * 0x11111111u);
            owh_k[k] = v;
        }
        uint32_t owh_kmask = (uint32_t)fir_poly_splitmix64(&synth_st);
        for (int tries = 0; tries < 16; tries++) {
            int bad = (owh_kmask == 0u);
            for (int r = 0; !bad && r < 64; r++) {
                uint32_t mk = fir_synth_owh_sha256_k[r] ^ owh_kmask;
                if (mk == 0x428a2f98u || mk == 0x71374491u || mk == 0x6a09e667u) {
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
        unsigned sop_low = (unsigned)(fir_poly_splitmix64(&synth_st) & 0x1Fu);
        if (sop_low == 0u) sop_low = 0x15u;
        fp_sop_mask = 0xE0u | sop_low;
        unsigned synth_op_swap = (unsigned)(fir_poly_splitmix64(&synth_st) & 0x0Fu);

        snprintf(forge_fp_hex, sizeof(forge_fp_hex), "%02x%02x%02x%02x",
                 (unsigned)fp_bytes[0], (unsigned)fp_bytes[1],
                 (unsigned)fp_bytes[2], (unsigned)fp_bytes[3]);

        fir_2fa_memzero(salt_bytes, sizeof(salt_bytes));
        fir_2fa_memzero(d, sizeof(d));
        fir_2fa_memzero(fp_bytes, sizeof(fp_bytes));
        fir_2fa_memzero(synth_bytes, sizeof(synth_bytes));

        char hdr_buf[8192];
        int hn = snprintf(
            hdr_buf, sizeof(hdr_buf),
            "/* Auto-generated ephemeral procedural forge profile (0600, wiped after driver.o) */\n"
            "#define FIR_FORGE_PROFILE_ACTIVE    1\n"
            "#define FIR_FORGE_FP_STR            \"%s\"\n"
            "#define FIR_FORGE_SALT_0            0x%016llxULL\n"
            "#define FIR_FORGE_SALT_1            0x%016llxULL\n"
            "#define FIR_FORGE_SALT_2            0x%016llxULL\n"
            "#define FIR_FORGE_SALT_3            0x%016llxULL\n"
            "#define FIR_FORGE_ENC_FAMILY        %d\n"
            "#define FIR_FORGE_ENC_ROT           %uu\n"
            "#define FIR_FORGE_ENC_XMASK         0x%016llxULL\n"
            "#define FIR_FORGE_KS_FAMILY         %d\n"
            "#define FIR_FORGE_KS_C1             0x%02llxULL\n"
            "#define FIR_FORGE_KS_C2             0x%02llxULL\n"
            "#define FIR_FORGE_KS_ROT            %uu\n"
            "#define FIR_FORGE_MBA_FAMILY        %d\n"
            "#define FIR_FORGE_SEAL_FAMILY       %d\n"
            "#define FIR_FORGE_GUARD_ORDER       %d\n"
            "#define FIR_FORGE_WASM_SPLIT_FAMILY %d\n"
            "#define FIR_FORGE_WASM_SALT         0x%016llxULL\n"
            "#define FIR_SYNTH_WRAP_N            4\n"
            "#define FIR_SYNTH_WRAP_OP0          %d\n"
            "#define FIR_SYNTH_WRAP_OP1          %d\n"
            "#define FIR_SYNTH_WRAP_OP2          %d\n"
            "#define FIR_SYNTH_WRAP_OP3          %d\n"
            "#define FIR_SYNTH_WRAP_P0           0x%016llxULL\n"
            "#define FIR_SYNTH_WRAP_P1           0x%016llxULL\n"
            "#define FIR_SYNTH_WRAP_P2           0x%016llxULL\n"
            "#define FIR_SYNTH_WRAP_P3           0x%016llxULL\n"
            "#define FIR_SYNTH_WRAP_IP0          0x%016llxULL\n"
            "#define FIR_SYNTH_WRAP_IP1          0x%016llxULL\n"
            "#define FIR_SYNTH_WRAP_IP2          0x%016llxULL\n"
            "#define FIR_SYNTH_WRAP_IP3          0x%016llxULL\n"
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
            "#define FIR_SYNTH_OP_SWAP           0x%xu\n",
            forge_fp_hex,
            (unsigned long long)salt0,
            (unsigned long long)salt1,
            (unsigned long long)salt2,
            (unsigned long long)salt3,
            fp_enc_family,
            enc_rot,
            (unsigned long long)enc_xmask,
            fp_ks_family,
            (unsigned long long)ks_c1,
            (unsigned long long)ks_c2,
            ks_rot,
            fp_mba_family,
            fp_seal_family,
            fp_guard_order,
            fp_wasm_family,
            (unsigned long long)wasm_salt,
            wrap_op[0], wrap_op[1], wrap_op[2], wrap_op[3],
            (unsigned long long)wrap_p[0], (unsigned long long)wrap_p[1],
            (unsigned long long)wrap_p[2], (unsigned long long)wrap_p[3],
            (unsigned long long)wrap_ip[0], (unsigned long long)wrap_ip[1],
            (unsigned long long)wrap_ip[2], (unsigned long long)wrap_ip[3],
            owh_iv[0], owh_iv[1], owh_iv[2], owh_iv[3],
            owh_iv[4], owh_iv[5], owh_iv[6], owh_iv[7],
            owh_k[0], owh_k[1], owh_k[2], owh_k[3], owh_kmask,
            synth_ks_op, (unsigned long long)synth_ks_c3, synth_ks_sh,
            fp_sop_mask, synth_op_swap);
        if (hn <= 0 || (size_t)hn >= sizeof(hdr_buf) ||
            cli_write_file_0600_excl(forge_hdr_path, (const uint8_t *)hdr_buf, (size_t)hn) != 0) {
            fir_2fa_memzero(hdr_buf, sizeof(hdr_buf));
            fir_2fa_memzero(forge_seed_hex, sizeof(forge_seed_hex));
            cli_wipe_and_unlink(forge_hdr_path);
            if (owned_temp) cli_rm_rf(work);
            fprintf(stderr, "failed to write ephemeral forge profile header\n");
            return 1;
        }
        fir_2fa_memzero(hdr_buf, sizeof(hdr_buf));
    }

    /* 1. Compile host driver C into driver.o */
    {
        char *cc_argv[12];
        int ci = 0;
        char *cc_argv_ex[14];
        cc_argv_ex[ci++] = "cc";
        cc_argv_ex[ci++] = "-std=c11";
        cc_argv_ex[ci++] = "-O2";
        cc_argv_ex[ci++] = "-Wall";
        cc_argv_ex[ci++] = "-Wextra";
        if (use_forge || use_variant) {
            cc_argv_ex[ci++] = "-include";
            cc_argv_ex[ci++] = forge_hdr_path;
        }
        cc_argv_ex[ci++] = "-c";
        cc_argv_ex[ci++] = (char *)driver_c;
        cc_argv_ex[ci++] = "-o";
        cc_argv_ex[ci++] = driver_o;
        cc_argv_ex[ci] = NULL;
        (void)cc_argv;
        int cc_rc = run_process(cc_argv_ex);
        if (use_forge || use_variant) {
            cli_wipe_and_unlink(forge_hdr_path);
        }
        if (cc_rc != 0) {
            fir_2fa_memzero(forge_seed_hex, sizeof(forge_seed_hex));
            if (owned_temp) cli_rm_rf(work);
            return 1;
        }
    }

    /* 2. Self-compile core 9 modules into B1.o and link B1 (0% Rust) */
    if (cmd_compile_self(self_dir, b1_dir, driver_o, b1_exe) != 0) {
        fir_2fa_memzero(forge_seed_hex, sizeof(forge_seed_hex));
        if (owned_temp) cli_rm_rf(work);
        return 1;
    }

    /* 3. Run B1 to compile B2.o and link B2 */
    {
        char *b1_argv[9];
        b1_argv[0] = b1_exe;
        b1_argv[1] = "compile-self";
        b1_argv[2] = (char *)self_dir;
        b1_argv[3] = b2_dir;
        b1_argv[4] = "--driver-obj";
        b1_argv[5] = driver_o;
        b1_argv[6] = "--out-exe";
        b1_argv[7] = b2_exe;
        b1_argv[8] = NULL;
        if (run_process(b1_argv) != 0) {
            fir_2fa_memzero(forge_seed_hex, sizeof(forge_seed_hex));
            if (owned_temp) cli_rm_rf(work);
            return 1;
        }
    }

    /* 4. Verify fixed point: B1.o == B2.o and B1 == B2 */
    size_t obj_size = 0;
    if (!cli_files_identical(b1_o, b2_o, &obj_size)) {
        fir_2fa_memzero(forge_seed_hex, sizeof(forge_seed_hex));
        fprintf(stderr, "selfc build-standalone fixed-point mismatch: B1.o != B2.o\n");
        if (owned_temp) cli_rm_rf(work);
        return 1;
    }
    size_t exe_size = 0;
    if (!cli_files_identical(b1_exe, b2_exe, &exe_size)) {
        fir_2fa_memzero(forge_seed_hex, sizeof(forge_seed_hex));
        fprintf(stderr, "selfc build-standalone fixed-point mismatch: B1 != B2\n");
        if (owned_temp) cli_rm_rf(work);
        return 1;
    }

    /* 5. Run B2 compile-modules on extension modules -> ext.o */
    {
        static const char *EXT_MODS[] = {
            "fir_surface_5tier",
            "fir_forge_self",
            "fir_shield_self",
            "fir_stdlib_self",
            "fir_pe_self",
            "fir_cli_tools_self",
            "fir_pkg_self",
            "fir_sync_self",
            "fir_json_http_self",
            "fir_arm64_self"
        };
        enum { N_EXT_MODS = (int)(sizeof(EXT_MODS) / sizeof(EXT_MODS[0])) };
        char mod_paths[N_EXT_MODS][4200];
        char *mod_argv[4 + N_EXT_MODS + 1];
        mod_argv[0] = b2_exe;
        mod_argv[1] = "compile-modules";
        mod_argv[2] = ext_dir;
        mod_argv[3] = ext_o;
        for (int i = 0; i < N_EXT_MODS; i++) {
            snprintf(mod_paths[i], sizeof(mod_paths[i]), "%s/%s.jud", self_dir, EXT_MODS[i]);
            mod_argv[4 + i] = mod_paths[i];
        }
        mod_argv[4 + N_EXT_MODS] = NULL;
        if (run_process(mod_argv) != 0) {
            fir_2fa_memzero(forge_seed_hex, sizeof(forge_seed_hex));
            if (owned_temp) cli_rm_rf(work);
            return 1;
        }
    }

    /* 6. Link final standalone judecca-selfhost binary */
    if (cli_ensure_parent_dir(out_bin) != 0) {
        fir_2fa_memzero(forge_seed_hex, sizeof(forge_seed_hex));
        fprintf(stderr, "failed to create parent directory for %s\n", out_bin);
        if (owned_temp) cli_rm_rf(work);
        return 1;
    }
    {
        char *link_argv[8];
        link_argv[0] = "cc";
        link_argv[1] = "-Wl,--build-id=none";
        link_argv[2] = "-o";
        link_argv[3] = (char *)out_bin;
        link_argv[4] = driver_o;
        link_argv[5] = b2_o;
        link_argv[6] = ext_o;
        link_argv[7] = NULL;
        if (run_process(link_argv) != 0) {
            fir_2fa_memzero(forge_seed_hex, sizeof(forge_seed_hex));
            if (owned_temp) cli_rm_rf(work);
            return 1;
        }
    }

    /* Defer secret key persistence until AFTER B1 == B2 and final link succeed */
    if (use_forge && key_out_path && key_out_path[0]) {
        if (cli_ensure_parent_dir(key_out_path) != 0 ||
            firl_write_secret_file(key_out_path, "JUDECCA_FORGE_COMPILER_SEED", forge_seed_hex) != 0) {
            fir_2fa_memzero(forge_seed_hex, sizeof(forge_seed_hex));
            if (forge_auto) unlink(out_bin);
            if (owned_temp) cli_rm_rf(work);
            return 1;
        }
    }
    if (use_forge && forge_auto && print_key_unsafe) {
        fprintf(stderr,
                "WARNING: --print-key-unsafe exposes your forge compiler seed on stderr!\n"
                "JUDECCA_FORGE_COMPILER_SEED=%s\n",
                forge_seed_hex);
        fflush(stderr);
    }
    fir_2fa_memzero(forge_seed_hex, sizeof(forge_seed_hex));

    struct stat out_st;
    unsigned long long bin_bytes = 0;
    if (stat(out_bin, &out_st) == 0) {
        bin_bytes = (unsigned long long)out_st.st_size;
    }
    printf("selfc build-standalone OK: %s (%lluB, B1.o==B2.o=%zuB, B1==B2=%zuB)\n",
           out_bin, bin_bytes, obj_size, exe_size);
    if (use_variant) {
        printf("variant compiler built: name=%s fp=%s (ext=%s, T%d/H%d/BC%d/HP%d, wrap=W%d, mix=M%d, dialect=%s)\n",
               var_bp.name, forge_fp_hex, var_bp.ext,
               var_bp.vm_topology, var_bp.hash_family, var_bp.bc_framing, var_bp.hdr_perm,
               var_bp.wrap_n, var_bp.mix_n,
               var_bp.dialect_custom ? (var_bp.strict_dialect ? "custom/strict" : "custom/compat") : "none");
        fir_2fa_memzero(&var_bp, sizeof(var_bp));
    } else if (use_forge) {
        printf("forged unique compiler: fp=%s (synth=W4H128, ks=F%d, mba=F%d, seal=F%d, guard=P%d, wasm=F%d, sop=0x%02x)\n",
               forge_fp_hex, fp_ks_family, fp_mba_family,
               fp_seal_family, fp_guard_order, fp_wasm_family, fp_sop_mask);
        printf("note: keep this forged compiler binary private; it embeds your structural forge profile.\n");
    }

    if (owned_temp) cli_rm_rf(work);
    return 0;
}

static int cmd_spawn_variant(int argc, char **argv) {
    const char *out_dir = NULL;
    const char *variant_path = NULL;
    const char *name = NULL;
    const char *ext = NULL;
    const char *wasm_ext = NULL;
    const char *seal_ext = NULL;
    const char *self_dir = "compiler-self";
    const char *driver_c = "runtime/selfhost_driver.c";
    int dialect_custom = 1;
    int compat_jds = 0;
    int topology_opt = -1;
    int hash_opt = -1;
    int framing_opt = -1;
    int hdr_perm_opt = -1;
    int wrap_steps = 6;
    int mix_rounds = 4;
    int no_source_export = 0;
    char seed_hex[128];
    int has_seed = 0;
    memset(seed_hex, 0, sizeof(seed_hex));

    for (int i = 0; i < argc; ) {
        if (strcmp(argv[i], "--compat-jds") == 0) {
            compat_jds = 1; i++; continue;
        }
        if (strcmp(argv[i], "--no-source-export") == 0) {
            no_source_export = 1; i++; continue;
        }
        if (i + 1 >= argc) {
            fir_2fa_memzero(seed_hex, sizeof(seed_hex));
            fprintf(stderr, "spawn-variant: missing value for %s\n", argv[i]);
            return 2;
        }
        const char *opt = argv[i];
        char *val = argv[i + 1];
        i += 2;
        if (strcmp(opt, "--out-dir") == 0) out_dir = val;
        else if (strcmp(opt, "--variant") == 0) variant_path = val;
        else if (strcmp(opt, "--name") == 0) name = val;
        else if (strcmp(opt, "--ext") == 0) ext = val;
        else if (strcmp(opt, "--wasm-ext") == 0) wasm_ext = val;
        else if (strcmp(opt, "--seal-ext") == 0) seal_ext = val;
        else if (strcmp(opt, "--self-dir") == 0) self_dir = val;
        else if (strcmp(opt, "--driver-c") == 0) driver_c = val;
        else if (strcmp(opt, "--dialect") == 0) {
            if (strcmp(val, "auto") == 0) dialect_custom = 1;
            else if (strcmp(val, "none") == 0) dialect_custom = 0;
            else {
                fir_2fa_memzero(seed_hex, sizeof(seed_hex));
                fprintf(stderr, "spawn-variant: --dialect must be 'auto' or 'none'\n");
                return 2;
            }
        } else if (strcmp(opt, "--topology") == 0) {
            if (strcmp(val, "auto") == 0) topology_opt = -1;
            else if (fir_var_parse_int_range(val, 0, 3, &topology_opt) != 0) {
                fir_2fa_memzero(seed_hex, sizeof(seed_hex));
                fprintf(stderr, "spawn-variant: --topology must be 0..3 or 'auto'\n");
                return 2;
            }
        } else if (strcmp(opt, "--hash") == 0) {
            if (strcmp(val, "auto") == 0) hash_opt = -1;
            else if (fir_var_parse_int_range(val, 0, 2, &hash_opt) != 0) {
                fir_2fa_memzero(seed_hex, sizeof(seed_hex));
                fprintf(stderr, "spawn-variant: --hash must be 0..2 or 'auto'\n");
                return 2;
            }
        } else if (strcmp(opt, "--bc-framing") == 0) {
            if (strcmp(val, "auto") == 0) framing_opt = -1;
            else if (fir_var_parse_int_range(val, 0, 3, &framing_opt) != 0) {
                fir_2fa_memzero(seed_hex, sizeof(seed_hex));
                fprintf(stderr, "spawn-variant: --bc-framing must be 0..3 or 'auto'\n");
                return 2;
            }
        } else if (strcmp(opt, "--hdr-perm") == 0) {
            if (strcmp(val, "auto") == 0) hdr_perm_opt = -1;
            else if (fir_var_parse_int_range(val, 0, 5, &hdr_perm_opt) != 0) {
                fir_2fa_memzero(seed_hex, sizeof(seed_hex));
                fprintf(stderr, "spawn-variant: --hdr-perm must be 0..5 or 'auto'\n");
                return 2;
            }
        } else if (strcmp(opt, "--wrap-steps") == 0) {
            if (fir_var_parse_int_range(val, 4, 8, &wrap_steps) != 0) {
                fir_2fa_memzero(seed_hex, sizeof(seed_hex));
                fprintf(stderr, "spawn-variant: --wrap-steps must be 4..8\n");
                return 2;
            }
        } else if (strcmp(opt, "--mix-rounds") == 0) {
            if (fir_var_parse_int_range(val, 2, 8, &mix_rounds) != 0) {
                fir_2fa_memzero(seed_hex, sizeof(seed_hex));
                fprintf(stderr, "spawn-variant: --mix-rounds must be 2..8\n");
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
                fprintf(stderr, "spawn-variant: --seed must be 64 hex characters\n");
                return 2;
            }
            fir_2fa_memzero(val, sl);
        } else {
            fir_2fa_memzero(seed_hex, sizeof(seed_hex));
            fprintf(stderr, "spawn-variant: unknown option '%s'\n", opt);
            return 2;
        }
    }

    if (!out_dir || !out_dir[0]) {
        fir_2fa_memzero(seed_hex, sizeof(seed_hex));
        fprintf(stderr,
            "Usage: %s spawn-variant --out-dir <dir> [--variant <file.jvar>] [--name <id>] [--ext <.ext>] "
            "[--dialect auto|none] [--compat-jds] [--topology 0..3|auto] [--hash 0..2|auto] "
            "[--bc-framing 0..3|auto] [--self-dir <dir>] [--driver-c <file>] [--no-source-export]\n",
            FIR_VAR_NAME);
        return 2;
    }

    if (cli_mkdir_p(out_dir) != 0) {
        fir_2fa_memzero(seed_hex, sizeof(seed_hex));
        fprintf(stderr, "spawn-variant: failed to create output directory '%s'\n", out_dir);
        return 1;
    }

    FirVariantBlueprint bp;
    memset(&bp, 0, sizeof(bp));
    char jvar_file[4200];
    jvar_file[0] = '\0';

    if (variant_path && variant_path[0]) {
        fir_2fa_memzero(seed_hex, sizeof(seed_hex));
        char err[256];
        err[0] = '\0';
        if (fir_var_load_jvar(variant_path, &bp, err, sizeof(err)) != 0) {
            fprintf(stderr, "spawn-variant: failed to load '%s': %s\n", variant_path, err);
            return 1;
        }
        snprintf(jvar_file, sizeof(jvar_file), "%s", variant_path);
    } else {
        const char *eff_name = (name && name[0]) ? name : "variant";
        const char *eff_ext = (ext && ext[0]) ? ext : ".vds";
        if (!fir_var_valid_name(eff_name) || !fir_var_valid_ext(eff_ext)) {
            fir_2fa_memzero(seed_hex, sizeof(seed_hex));
            fprintf(stderr, "spawn-variant: invalid --name '%s' or --ext '%s'\n", eff_name, eff_ext);
            return 2;
        }
        uint8_t seed32[32];
        memset(seed32, 0, sizeof(seed32));
        if (has_seed) {
            if (!fir_2fa_is_valid_hex64(seed_hex) || parse_seed32_hex(seed_hex, seed32) != 0) {
                fir_2fa_memzero(seed_hex, sizeof(seed_hex));
                fprintf(stderr, "spawn-variant: --seed must be 64 hex characters\n");
                return 2;
            }
            fir_2fa_memzero(seed_hex, sizeof(seed_hex));
        } else if (fir_2fa_urandom(seed32, sizeof(seed32)) != 0) {
            fprintf(stderr, "spawn-variant: failed to read random bytes from /dev/urandom\n");
            return 1;
        }
        fir_var_blueprint_generate(&bp, seed32, eff_name, eff_ext, wasm_ext, seal_ext,
                                   dialect_custom, compat_jds ? 0 : 1,
                                   topology_opt, hash_opt, framing_opt, hdr_perm_opt,
                                   wrap_steps, mix_rounds);
        fir_2fa_memzero(seed32, sizeof(seed32));
        snprintf(jvar_file, sizeof(jvar_file), "%s/%s.jvar", out_dir, bp.name);
        if (fir_var_save_jvar(jvar_file, &bp, 1) != 0) {
            fir_2fa_memzero(&bp, sizeof(bp));
            fprintf(stderr, "spawn-variant: failed to write blueprint '%s'\n", jvar_file);
            return 1;
        }
    }

    char out_bin[4200];
    snprintf(out_bin, sizeof(out_bin), "%s/%s", out_dir, bp.name);

    char *bs_argv[8];
    bs_argv[0] = out_bin;
    bs_argv[1] = "--self-dir";
    bs_argv[2] = (char *)self_dir;
    bs_argv[3] = "--driver-c";
    bs_argv[4] = (char *)driver_c;
    bs_argv[5] = "--variant";
    bs_argv[6] = jvar_file;
    bs_argv[7] = NULL;
    int brc = cmd_selfc_build_standalone(7, bs_argv);
    if (brc != 0) {
        fir_2fa_memzero(&bp, sizeof(bp));
        return brc;
    }

    if (!no_source_export) {
        if (fir_var_export_detached_src(out_dir, self_dir, driver_c, &bp) != 0) {
            fir_2fa_memzero(&bp, sizeof(bp));
            return 1;
        }
    }
    if (fir_var_write_hello_example(out_dir, &bp) != 0) {
        fir_2fa_memzero(&bp, sizeof(bp));
        fprintf(stderr, "spawn-variant: failed to write starter example\n");
        return 1;
    }

    char fp_hex[9];
    fir_var_compute_fp(&bp, fp_hex);
    printf("spawn-variant OK: %s (fp=%s, bin=%s, blueprint=%s, example=%s/hello%s%s)\n",
           out_dir, fp_hex, out_bin, jvar_file, out_dir, bp.ext,
           no_source_export ? "" : ", detached-src=src/build.sh");
    fir_2fa_memzero(&bp, sizeof(bp));
    return 0;
}

static int dispatch_cli_tools(int argc, char **argv) {
    if (strcmp(argv[1], "--version") == 0 ||
        strcmp(argv[1], "-V") == 0 ||
        strcmp(argv[1], "version") == 0) {
        return cmd_version();
    }
    if (strcmp(argv[1], "check") == 0 && argc >= 3) {
        int json_mode = 0;
        const char *in_path = NULL;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) {
                json_mode = 1;
            } else if (argv[i][0] == '-') {
                fprintf(stderr, "unknown check option: %s\n", argv[i]);
                return 2;
            } else if (!in_path) {
                in_path = argv[i];
            } else {
                fprintf(stderr, "unexpected check argument: %s\n", argv[i]);
                return 2;
            }
        }
        if (!in_path) {
            fprintf(stderr, "missing input file for check\n");
            return 2;
        }
        return cmd_check(in_path, json_mode);
    }
    if (strcmp(argv[1], "fmt") == 0 && argc >= 3) {
        int write_in_place = 0;
        for (int i = 3; i < argc; i++) {
            if (strcmp(argv[i], "-w") == 0 || strcmp(argv[i], "--write") == 0) {
                write_in_place = 1;
            } else {
                fprintf(stderr, "unknown fmt option: %s\n", argv[i]);
                return 2;
            }
        }
        return cmd_fmt(argv[2], write_in_place);
    }
    if (strcmp(argv[1], "init") == 0 && argc == 3) {
        return cmd_init(argv[2]);
    }
    if (strcmp(argv[1], "selfc") == 0 && argc >= 3 &&
        strcmp(argv[2], "build-standalone") == 0) {
        return cmd_selfc_build_standalone(argc - 3, &argv[3]);
    }
    if (strcmp(argv[1], "variant-init") == 0) {
        return cmd_variant_init(argc - 2, &argv[2]);
    }
    if (strcmp(argv[1], "spawn-variant") == 0) {
        return cmd_spawn_variant(argc - 2, &argv[2]);
    }
    if (strcmp(argv[1], "migrate") == 0) {
        return cmd_variant_migrate(argc - 2, &argv[2]);
    }
    return -1;
}
