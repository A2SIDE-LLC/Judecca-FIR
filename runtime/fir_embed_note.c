/* JUDECCA FIR Generic Binary Metadata / Note Embedder (C99)
 * Embeds caller-supplied UTF-8/binary metadata into compiled outputs:
 *   - WebAssembly (\0asm): appends a valid W3C Custom Section named "judecca.note"
 *   - ELF / PE / Mach-O:   appends a length-prefixed "JNOTE1\0\0" trailer record
 *                          safely after the binary image without breaking execution.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define FIR_EMBED_NOTE_MAX_LEN   65536U
#define FIR_MACHO_LC_CODE_SIG    0x1dU

static size_t fir_embed_encode_uleb128(uint32_t val, uint8_t out[5]) {
    size_t n = 0U;
    do {
        uint8_t byte = (uint8_t)(val & 0x7FU);
        val >>= 7U;
        if (val != 0U) {
            byte |= 0x80U;
        }
        out[n++] = byte;
    } while (val != 0U && n < 5U);
    return n;
}

static int fir_embed_is_wasm(const uint8_t m[4]) {
    return (m[0] == 0x00U && m[1] == 0x61U && m[2] == 0x73U && m[3] == 0x6DU);
}

static int fir_embed_is_native_bin(const uint8_t m[4]) {
    /* ELF: 7F 'E' 'L' 'F' */
    if (m[0] == 0x7FU && m[1] == 0x45U && m[2] == 0x4CU && m[3] == 0x46U) {
        return 1;
    }
    /* PE / DOS MZ: 'M' 'Z' */
    if (m[0] == 0x4DU && m[1] == 0x5AU) {
        return 1;
    }
    /* Mach-O (32/64-bit, big/little endian, fat universal 32/64) */
    uint32_t be = ((uint32_t)m[0] << 24U) | ((uint32_t)m[1] << 16U) |
                  ((uint32_t)m[2] << 8U)  | (uint32_t)m[3];
    if (be == 0xFEEDFACEU || be == 0xFEEDFACFU ||
        be == 0xCEFAEDFEU || be == 0xCFFAEDFEU ||
        be == 0xCAFEBABEU || be == 0xCAFEBABFU ||
        be == 0xBEBAFECAU || be == 0xBFBAFECAU) {
        return 1;
    }
    return 0;
}

static uint32_t fir_embed_u32_be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24U) | ((uint32_t)p[1] << 16U) |
           ((uint32_t)p[2] << 8U)  | (uint32_t)p[3];
}

static uint32_t fir_embed_u32_le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8U) |
           ((uint32_t)p[2] << 16U) | ((uint32_t)p[3] << 24U);
}

static uint64_t fir_embed_u64_be(const uint8_t *p) {
    return ((uint64_t)fir_embed_u32_be(p) << 32U) | (uint64_t)fir_embed_u32_be(p + 4);
}

static int fir_embed_pread_exact(int fd, void *buf, size_t len, off_t off) {
    uint8_t *dst = (uint8_t *)buf;
    size_t got = 0U;
    while (got < len) {
        ssize_t r = pread(fd, dst + got, len - got, off + (off_t)got);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return -1;
        got += (size_t)r;
    }
    return 0;
}

static int fir_embed_write_exact(int fd, const void *buf, size_t len) {
    const uint8_t *src = (const uint8_t *)buf;
    size_t sent = 0U;
    while (sent < len) {
        ssize_t w = write(fd, src + sent, len - sent);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (w == 0) return -1;
        sent += (size_t)w;
    }
    return 0;
}

/* Inspect a single-arch Mach-O slice at [slice_off .. slice_off + slice_sz).
 * Returns: 1 if LC_CODE_SIGNATURE (0x1d) is present, 0 if clean, -1 if malformed. */
static int fir_embed_macho_slice_has_codesig(int fd, uint64_t slice_off, uint64_t slice_sz) {
    if (slice_sz < 28ULL) return -1;
    uint8_t hdr[32];
    size_t hdr_read = (slice_sz >= 32ULL) ? 32U : 28U;
    if (fir_embed_pread_exact(fd, hdr, hdr_read, (off_t)slice_off) != 0) return -1;

    uint32_t be = fir_embed_u32_be(hdr);
    int is_64 = 0;
    int is_le = 0;
    if (be == 0xCFFAEDFEU)      { is_64 = 1; is_le = 1; } /* MH_MAGIC_64 LE (Apple Silicon / x86_64) */
    else if (be == 0xFEEDFACFU) { is_64 = 1; is_le = 0; } /* MH_CIGAM_64 BE */
    else if (be == 0xCEFAEDFEU) { is_64 = 0; is_le = 1; } /* MH_MAGIC LE */
    else if (be == 0xFEEDFACEU) { is_64 = 0; is_le = 0; } /* MH_CIGAM BE */
    else return 0;

    size_t hdr_sz = is_64 ? 32U : 28U;
    if (slice_sz < (uint64_t)hdr_sz) return -1;

    uint32_t ncmds      = is_le ? fir_embed_u32_le(hdr + 16) : fir_embed_u32_be(hdr + 16);
    uint32_t sizeofcmds = is_le ? fir_embed_u32_le(hdr + 20) : fir_embed_u32_be(hdr + 20);

    if (ncmds == 0U && sizeofcmds == 0U) return 0;
    if (ncmds > 65536U || sizeofcmds > (16U * 1024U * 1024U)) return -1;
    if ((uint64_t)hdr_sz + (uint64_t)sizeofcmds > slice_sz) return -1;

    uint8_t *cmds = (uint8_t *)malloc((size_t)sizeofcmds);
    if (!cmds) return -1;
    if (fir_embed_pread_exact(fd, cmds, (size_t)sizeofcmds, (off_t)(slice_off + (uint64_t)hdr_sz)) != 0) {
        free(cmds);
        return -1;
    }

    size_t pos = 0U;
    for (uint32_t i = 0U; i < ncmds; i++) {
        if (pos + 8U > (size_t)sizeofcmds) {
            free(cmds);
            return -1;
        }
        uint32_t cmd     = is_le ? fir_embed_u32_le(cmds + pos)     : fir_embed_u32_be(cmds + pos);
        uint32_t cmdsize = is_le ? fir_embed_u32_le(cmds + pos + 4) : fir_embed_u32_be(cmds + pos + 4);
        if (cmdsize < 8U || (size_t)cmdsize > (size_t)sizeofcmds - pos) {
            free(cmds);
            return -1;
        }
        if (cmd == FIR_MACHO_LC_CODE_SIG) {
            free(cmds);
            return 1;
        }
        pos += (size_t)cmdsize;
    }

    free(cmds);
    return 0;
}

/* Check if file is a signed Mach-O (single-arch or Fat/Universal2).
 * Returns: 1 if signed (LC_CODE_SIGNATURE 0x1d found), 0 if unsigned/non-Mach-O, -1 on malformed Mach-O. */
static int fir_embed_macho_has_codesig(int fd, const uint8_t magic[4], uint64_t file_sz) {
    uint32_t be = fir_embed_u32_be(magic);
    if (be == 0xCFFAEDFEU || be == 0xFEEDFACFU ||
        be == 0xCEFAEDFEU || be == 0xFEEDFACEU) {
        return fir_embed_macho_slice_has_codesig(fd, 0ULL, file_sz);
    }
    if (be == 0xCAFEBABEU || be == 0xCAFEBABFU) {
        if (file_sz < 8ULL) return -1;
        uint8_t fhdr[8];
        if (fir_embed_pread_exact(fd, fhdr, 8U, 0) != 0) return -1;
        uint32_t narch = fir_embed_u32_be(fhdr + 4);
        if (narch == 0U || narch > 32U) return -1;
        int is_fat64 = (be == 0xCAFEBABFU);
        size_t ent_sz = is_fat64 ? 32U : 20U;
        if (8ULL + (uint64_t)narch * (uint64_t)ent_sz > file_sz) return -1;
        for (uint32_t a = 0U; a < narch; a++) {
            uint8_t ent[32];
            if (fir_embed_pread_exact(fd, ent, ent_sz, (off_t)(8ULL + (uint64_t)a * (uint64_t)ent_sz)) != 0) {
                return -1;
            }
            uint64_t soff = is_fat64 ? fir_embed_u64_be(ent + 8)  : (uint64_t)fir_embed_u32_be(ent + 8);
            uint64_t ssz  = is_fat64 ? fir_embed_u64_be(ent + 16) : (uint64_t)fir_embed_u32_be(ent + 12);
            if (soff > file_sz || ssz > file_sz - soff) return -1;
            int sr = fir_embed_macho_slice_has_codesig(fd, soff, ssz);
            if (sr != 0) return sr;
        }
    }
    return 0;
}

int fir_embed_note_into_file(const char *bin_path, const char *note_text, size_t note_len) {
    if (!bin_path || bin_path[0] == '\0' || !note_text) {
        return -1;
    }
    if (note_len == 0U || note_len > (size_t)FIR_EMBED_NOTE_MAX_LEN) {
        return -1;
    }

#ifdef O_NOFOLLOW
    int bfd = open(bin_path, O_RDWR | O_NOFOLLOW);
#else
    int bfd = open(bin_path, O_RDWR);
#endif
    if (bfd < 0) {
        return -1;
    }
    struct stat bst;
    if (fstat(bfd, &bst) != 0 || !S_ISREG(bst.st_mode) || bst.st_size < 4) {
        close(bfd);
        return -1;
    }

    uint8_t magic[4] = {0U, 0U, 0U, 0U};
    if (fir_embed_pread_exact(bfd, magic, 4U, 0) != 0) {
        close(bfd);
        return -1;
    }

    int sig_state = fir_embed_macho_has_codesig(bfd, magic, (uint64_t)bst.st_size);
    if (sig_state > 0) {
        fprintf(stderr,
                "fir_embed_note: refusing to append note to signed Mach-O binary '%s' "
                "(LC_CODE_SIGNATURE 0x1d detected; strip signature or re-sign after embedding)\n",
                bin_path);
        close(bfd);
        return -1;
    }
    if (sig_state < 0) {
        fprintf(stderr, "fir_embed_note: malformed Mach-O header in '%s'\n", bin_path);
        close(bfd);
        return -1;
    }

    if (lseek(bfd, bst.st_size, SEEK_SET) != bst.st_size) {
        close(bfd);
        return -1;
    }

    int ok = 0;
    if (fir_embed_is_wasm(magic)) {
        static const char sec_name[] = "judecca.note";
        const uint32_t name_len = (uint32_t)(sizeof(sec_name) - 1U);
        uint8_t name_leb[5];
        uint8_t payload_leb[5];
        size_t name_leb_len = fir_embed_encode_uleb128(name_len, name_leb);
        uint32_t payload_len = (uint32_t)(name_leb_len + (size_t)name_len + note_len);
        size_t payload_leb_len = fir_embed_encode_uleb128(payload_len, payload_leb);
        uint8_t sec_id = 0x00U;

        ok = (fir_embed_write_exact(bfd, &sec_id, 1U) == 0) &&
             (fir_embed_write_exact(bfd, payload_leb, payload_leb_len) == 0) &&
             (fir_embed_write_exact(bfd, name_leb, name_leb_len) == 0) &&
             (fir_embed_write_exact(bfd, sec_name, (size_t)name_len) == 0) &&
             (fir_embed_write_exact(bfd, note_text, note_len) == 0);
    } else if (fir_embed_is_native_bin(magic)) {
        static const uint8_t trailer_magic[8] = { 'J', 'N', 'O', 'T', 'E', '1', '\0', '\0' };
        uint32_t len32 = (uint32_t)note_len;
        uint8_t len_le[4];
        len_le[0] = (uint8_t)(len32 & 0xFFU);
        len_le[1] = (uint8_t)((len32 >> 8U) & 0xFFU);
        len_le[2] = (uint8_t)((len32 >> 16U) & 0xFFU);
        len_le[3] = (uint8_t)((len32 >> 24U) & 0xFFU);
        uint8_t nul = 0x00U;

        ok = (fir_embed_write_exact(bfd, trailer_magic, 8U) == 0) &&
             (fir_embed_write_exact(bfd, len_le, 4U) == 0) &&
             (fir_embed_write_exact(bfd, note_text, note_len) == 0) &&
             (fir_embed_write_exact(bfd, &nul, 1U) == 0);
    } else {
        close(bfd);
        return -1;
    }

    if (!ok) {
        if (ftruncate(bfd, bst.st_size) != 0) {
            /* best-effort rollback to original pre-write length */
        }
        close(bfd);
        return -1;
    }
    if (close(bfd) != 0) {
        return -1;
    }
    return 0;
}

int fir_embed_note_from_file(const char *bin_path, const char *note_file_path) {
    if (!bin_path || bin_path[0] == '\0' || !note_file_path || note_file_path[0] == '\0') {
        return -1;
    }

#ifdef O_NOFOLLOW
    int nfd = open(note_file_path, O_RDONLY | O_NOFOLLOW);
#else
    int nfd = open(note_file_path, O_RDONLY);
#endif
    if (nfd < 0) {
        return -1;
    }
    struct stat nst;
    if (fstat(nfd, &nst) != 0 || !S_ISREG(nst.st_mode)) {
        close(nfd);
        return -1;
    }
    FILE *fp = fdopen(nfd, "rb");
    if (!fp) {
        close(nfd);
        return -1;
    }

    char *buf = (char *)malloc((size_t)FIR_EMBED_NOTE_MAX_LEN + 1U);
    if (!buf) {
        fclose(fp);
        return -1;
    }

    size_t n = fread(buf, 1U, (size_t)FIR_EMBED_NOTE_MAX_LEN + 1U, fp);
    int had_err = ferror(fp);
    fclose(fp);

    if (had_err || n == 0U || n > (size_t)FIR_EMBED_NOTE_MAX_LEN) {
        free(buf);
        return -1;
    }

    int rc = fir_embed_note_into_file(bin_path, buf, n);
    free(buf);
    return rc;
}
