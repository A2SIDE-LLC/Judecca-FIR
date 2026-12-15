/* JUDECCA FIR Generic Binary Metadata / Note Embedder (C99)
 * Embeds caller-supplied UTF-8/binary metadata into compiled outputs:
 *   - WebAssembly (\0asm): appends a valid W3C Custom Section named "judecca.note"
 *   - ELF / PE / Mach-O:   appends a length-prefixed "JNOTE1\0\0" trailer record
 *                          safely after the binary image without breaking execution.
 */

#include <fcntl.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define FIR_EMBED_NOTE_MAX_LEN 65536U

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
    /* Mach-O (32/64-bit, big/little endian, fat universal) */
    uint32_t be = ((uint32_t)m[0] << 24U) | ((uint32_t)m[1] << 16U) |
                  ((uint32_t)m[2] << 8U)  | (uint32_t)m[3];
    if (be == 0xFEEDFACEU || be == 0xFEEDFACFU ||
        be == 0xCEFAEDFEU || be == 0xCFFAEDFEU ||
        be == 0xCAFEBABEU || be == 0xBEBAFECAU) {
        return 1;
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
    if (fstat(bfd, &bst) != 0 || !S_ISREG(bst.st_mode)) {
        close(bfd);
        return -1;
    }
    FILE *fp = fdopen(bfd, "r+b");
    if (!fp) {
        close(bfd);
        return -1;
    }

    uint8_t magic[4] = {0U, 0U, 0U, 0U};
    if (fread(magic, 1U, 4U, fp) != 4U) {
        fclose(fp);
        return -1;
    }

    if (fseek(fp, 0L, SEEK_END) != 0) {
        fclose(fp);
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

        ok = (fwrite(&sec_id, 1U, 1U, fp) == 1U) &&
             (fwrite(payload_leb, 1U, payload_leb_len, fp) == payload_leb_len) &&
             (fwrite(name_leb, 1U, name_leb_len, fp) == name_leb_len) &&
             (fwrite(sec_name, 1U, (size_t)name_len, fp) == (size_t)name_len) &&
             (fwrite(note_text, 1U, note_len, fp) == note_len);
    } else if (fir_embed_is_native_bin(magic)) {
        static const uint8_t trailer_magic[8] = { 'J', 'N', 'O', 'T', 'E', '1', '\0', '\0' };
        uint32_t len32 = (uint32_t)note_len;
        uint8_t len_le[4];
        len_le[0] = (uint8_t)(len32 & 0xFFU);
        len_le[1] = (uint8_t)((len32 >> 8U) & 0xFFU);
        len_le[2] = (uint8_t)((len32 >> 16U) & 0xFFU);
        len_le[3] = (uint8_t)((len32 >> 24U) & 0xFFU);
        uint8_t nul = 0x00U;

        ok = (fwrite(trailer_magic, 1U, 8U, fp) == 8U) &&
             (fwrite(len_le, 1U, 4U, fp) == 4U) &&
             (fwrite(note_text, 1U, note_len, fp) == note_len) &&
             (fwrite(&nul, 1U, 1U, fp) == 1U);
    } else {
        fclose(fp);
        return -1;
    }

    if (!ok || fflush(fp) != 0) {
        fclose(fp);
        return -1;
    }
    if (fclose(fp) != 0) {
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
