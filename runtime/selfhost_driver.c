/*
 * JUDECCA standalone self-hosted compiler host driver & native runtime.
 *
 * Linked with a self-hosted compiler object (`B1.o` / `B2.o` / `B3.o`,
 * containing all 601 compiled `judecca_fn_*` functions) to form a standalone
 * Linux x86-64 executable (`B1`, `B2`, `B3`) that compiles `.jud` units and
 * the entire `compiler-self/` tree into the next-generation standalone binary.
 */

#define _POSIX_C_SOURCE 200809L

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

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
#define FIR_VAR_MAGIC_FBN           0x46424E35u
#define FIR_VAR_MAGIC_FWM           0x46574D35u
#define FIR_VAR_MAGIC_FIR           0x46495233u
#define FIR_VAR_MAGIC_SEAL          0x4A395331u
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

#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif

/* =========================================================================
 * 1. Native Memory Runtime (34 C-ABI symbols matching src/native_runtime.rs)
 * ========================================================================= */

#define ERR_HANDLE_BOUNDS 0x3101ULL
#define ERR_ARITH_WIDTH   0x3001ULL
#define ERR_RESOURCE      0x6001ULL
#define MAX_LOGICAL_HEAP  (64ULL * 1024ULL * 1024ULL)
#define MAX_OUTPUT        65536U

typedef struct {
    uint8_t *data;
    uint64_t len;
    uint32_t gen;
    uint32_t alive;
    uint64_t _pad;
} MemSlot;

typedef struct {
    MemSlot *slots;
    uint64_t count;
    uint64_t last_error;
    size_t cap;
    size_t live_bytes;
    uint32_t next_gen;
    uint8_t *output_buf;
    size_t output_len;
    size_t output_cap;
} NativeMemoryContext;

_Static_assert(sizeof(MemSlot) == 32, "MemSlot stride must be 32 bytes for inline codegen");
_Static_assert(offsetof(MemSlot, data) == 0, "MemSlot.data must be at offset 0");
_Static_assert(offsetof(MemSlot, len) == 8, "MemSlot.len must be at offset 8");
_Static_assert(offsetof(MemSlot, gen) == 16, "MemSlot.gen must be at offset 16");
_Static_assert(offsetof(NativeMemoryContext, slots) == 0, "ctx.slots must be at offset 0");
_Static_assert(offsetof(NativeMemoryContext, count) == 8, "ctx.count must be at offset 8");
_Static_assert(offsetof(NativeMemoryContext, last_error) == 16, "ctx.last_error must be at offset 16");

static void ctx_init(NativeMemoryContext *ctx) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->next_gen = 1;
}

static void ctx_destroy(NativeMemoryContext *ctx) {
    for (size_t i = 0; i < ctx->count; i++) {
        if (ctx->slots[i].alive) {
            free(ctx->slots[i].data);
        }
    }
    free(ctx->slots);
    free(ctx->output_buf);
    memset(ctx, 0, sizeof(*ctx));
}

static void ctx_reset(NativeMemoryContext *ctx) {
    for (size_t i = 0; i < ctx->count; i++) {
        if (ctx->slots[i].alive) {
            free(ctx->slots[i].data);
            ctx->slots[i].data = NULL;
            ctx->slots[i].len = 0;
            ctx->slots[i].gen = 0;
            ctx->slots[i].alive = 0;
        }
    }
    ctx->count = 0;
    ctx->live_bytes = 0;
    ctx->last_error = 0;
    ctx->output_len = 0;
}

static MemSlot *ctx_resolve(NativeMemoryContext *ctx, uint64_t handle) {
    if (handle == UINT64_MAX) {
        ctx->last_error = ERR_HANDLE_BOUNDS;
        return NULL;
    }
    uint32_t gen = (uint32_t)(handle >> 32);
    uint32_t idx = (uint32_t)(handle & 0xFFFFFFFFULL);
    if (gen == 0 || (size_t)idx >= ctx->count) {
        ctx->last_error = ERR_HANDLE_BOUNDS;
        return NULL;
    }
    MemSlot *s = &ctx->slots[idx];
    if (!s->alive || s->gen != gen) {
        ctx->last_error = ERR_HANDLE_BOUNDS;
        return NULL;
    }
    return s;
}

static uint64_t ctx_alloc_bytes(NativeMemoryContext *ctx, const uint8_t *init, size_t len) {
    if (len > MAX_LOGICAL_HEAP || ctx->live_bytes + len > MAX_LOGICAL_HEAP) {
        ctx->last_error = ERR_RESOURCE;
        return UINT64_MAX;
    }
    size_t idx = ctx->count;
    if (idx == ctx->cap) {
        size_t new_cap = ctx->cap == 0 ? 256 : ctx->cap * 2;
        MemSlot *ns = (MemSlot *)realloc(ctx->slots, new_cap * sizeof(MemSlot));
        if (!ns) {
            ctx->last_error = ERR_RESOURCE;
            return UINT64_MAX;
        }
        ctx->slots = ns;
        ctx->cap = new_cap;
    }
    uint8_t *buf = (uint8_t *)calloc(len == 0 ? 1 : len, 1);
    if (!buf) {
        ctx->last_error = ERR_RESOURCE;
        return UINT64_MAX;
    }
    if (init && len > 0) {
        memcpy(buf, init, len);
    }
    uint32_t gen = ctx->next_gen++;
    if (ctx->next_gen == 0) {
        ctx->next_gen = 1;
    }
    ctx->slots[idx].data = buf;
    ctx->slots[idx].len = (uint64_t)len;
    ctx->slots[idx].gen = gen;
    ctx->slots[idx].alive = 1;
    ctx->slots[idx]._pad = 0;
    ctx->count++;
    ctx->live_bytes += len;
    return ((uint64_t)gen << 32) | (uint64_t)(uint32_t)idx;
}

uint64_t judecca_native_last_error(NativeMemoryContext *ctx) {
    if (!ctx) return ERR_HANDLE_BOUNDS;
    return ctx->last_error;
}

uint64_t judecca_native_output(NativeMemoryContext *ctx, uint64_t value) {
    if (!ctx) return UINT64_MAX;
    if (ctx->output_len >= MAX_OUTPUT) {
        ctx->last_error = ERR_RESOURCE;
        return UINT64_MAX;
    }
    if (value > 255ULL) {
        ctx->last_error = ERR_HANDLE_BOUNDS;
        return UINT64_MAX;
    }
    if (ctx->output_len == ctx->output_cap) {
        size_t nc = ctx->output_cap == 0 ? 256 : ctx->output_cap * 2;
        uint8_t *nb = (uint8_t *)realloc(ctx->output_buf, nc);
        if (!nb) {
            ctx->last_error = ERR_RESOURCE;
            return UINT64_MAX;
        }
        ctx->output_buf = nb;
        ctx->output_cap = nc;
    }
    ctx->output_buf[ctx->output_len++] = (uint8_t)value;
    return 0;
}

uint64_t judecca_native_bytes_new(NativeMemoryContext *ctx, uint64_t length) {
    if (!ctx) return UINT64_MAX;
    if (length > MAX_LOGICAL_HEAP) {
        ctx->last_error = ERR_RESOURCE;
        return UINT64_MAX;
    }
    return ctx_alloc_bytes(ctx, NULL, (size_t)length);
}

uint64_t judecca_native_bytes_len(NativeMemoryContext *ctx, uint64_t h) {
    if (!ctx) return UINT64_MAX;
    MemSlot *s = ctx_resolve(ctx, h);
    if (!s) return UINT64_MAX;
    return (uint64_t)s->len;
}

uint64_t judecca_native_bytes_len_u16(NativeMemoryContext *ctx, uint64_t h) {
    if (!ctx) return UINT64_MAX;
    MemSlot *s = ctx_resolve(ctx, h);
    if (!s) return UINT64_MAX;
    if (s->len > 65535U) {
        ctx->last_error = ERR_RESOURCE;
        return UINT64_MAX;
    }
    return (uint64_t)s->len;
}

uint64_t judecca_native_bytes_get(NativeMemoryContext *ctx, uint64_t h, uint64_t index) {
    if (!ctx) return UINT64_MAX;
    MemSlot *s = ctx_resolve(ctx, h);
    if (!s) return UINT64_MAX;
    if (index >= (uint64_t)s->len) {
        ctx->last_error = ERR_HANDLE_BOUNDS;
        return UINT64_MAX;
    }
    return (uint64_t)s->data[index];
}

uint64_t judecca_native_bytes_set(NativeMemoryContext *ctx, uint64_t h, uint64_t index, uint64_t value) {
    if (!ctx) return UINT64_MAX;
    if (value > 255ULL) {
        ctx->last_error = ERR_HANDLE_BOUNDS;
        return UINT64_MAX;
    }
    MemSlot *s = ctx_resolve(ctx, h);
    if (!s) return UINT64_MAX;
    if (index >= (uint64_t)s->len) {
        ctx->last_error = ERR_HANDLE_BOUNDS;
        return UINT64_MAX;
    }
    s->data[index] = (uint8_t)value;
    return 0;
}

uint64_t judecca_native_bytes_free(NativeMemoryContext *ctx, uint64_t h) {
    if (!ctx) return UINT64_MAX;
    MemSlot *s = ctx_resolve(ctx, h);
    if (!s) return UINT64_MAX;
    free(s->data);
    s->data = NULL;
    ctx->live_bytes -= (size_t)s->len;
    s->len = 0;
    s->gen = 0;
    s->alive = 0;
    return 0;
}

uint64_t judecca_native_array_new(NativeMemoryContext *ctx, uint64_t length) {
    return judecca_native_bytes_new(ctx, length);
}
uint64_t judecca_native_array_len(NativeMemoryContext *ctx, uint64_t h) {
    return judecca_native_bytes_len(ctx, h);
}
uint64_t judecca_native_array_get(NativeMemoryContext *ctx, uint64_t h, uint64_t index) {
    return judecca_native_bytes_get(ctx, h, index);
}
uint64_t judecca_native_array_set(NativeMemoryContext *ctx, uint64_t h, uint64_t index, uint64_t value) {
    return judecca_native_bytes_set(ctx, h, index, value);
}
uint64_t judecca_native_array_free(NativeMemoryContext *ctx, uint64_t h) {
    return judecca_native_bytes_free(ctx, h);
}

static uint64_t typed_arr_new(NativeMemoryContext *ctx, uint64_t length, size_t width) {
    if (!ctx) return UINT64_MAX;
    if (length > MAX_LOGICAL_HEAP / width) {
        ctx->last_error = ERR_RESOURCE;
        return UINT64_MAX;
    }
    return ctx_alloc_bytes(ctx, NULL, (size_t)length * width);
}

static uint64_t typed_arr_len(NativeMemoryContext *ctx, uint64_t h, size_t width) {
    if (!ctx) return UINT64_MAX;
    MemSlot *s = ctx_resolve(ctx, h);
    if (!s) return UINT64_MAX;
    if (s->len % width != 0) {
        ctx->last_error = ERR_HANDLE_BOUNDS;
        return UINT64_MAX;
    }
    return (uint64_t)(s->len / width);
}

static uint64_t typed_arr_get(NativeMemoryContext *ctx, uint64_t h, uint64_t index, size_t width) {
    if (!ctx) return UINT64_MAX;
    MemSlot *s = ctx_resolve(ctx, h);
    if (!s) return UINT64_MAX;
    if (index > (uint64_t)(s->len / width) || (size_t)index * width + width > s->len) {
        ctx->last_error = ERR_HANDLE_BOUNDS;
        return UINT64_MAX;
    }
    size_t off = (size_t)index * width;
    uint64_t v = 0;
    for (size_t i = 0; i < width; i++) {
        v |= ((uint64_t)s->data[off + i]) << (8 * i);
    }
    return v;
}

static uint64_t typed_arr_set(NativeMemoryContext *ctx, uint64_t h, uint64_t index, uint64_t value, size_t width, uint64_t max_val) {
    if (!ctx) return UINT64_MAX;
    if (value > max_val) {
        ctx->last_error = ERR_HANDLE_BOUNDS;
        return UINT64_MAX;
    }
    MemSlot *s = ctx_resolve(ctx, h);
    if (!s) return UINT64_MAX;
    if (index > (uint64_t)(s->len / width) || (size_t)index * width + width > s->len) {
        ctx->last_error = ERR_HANDLE_BOUNDS;
        return UINT64_MAX;
    }
    size_t off = (size_t)index * width;
    for (size_t i = 0; i < width; i++) {
        s->data[off + i] = (uint8_t)((value >> (8 * i)) & 0xFFULL);
    }
    return 0;
}

uint64_t judecca_native_array_u16_new(NativeMemoryContext *ctx, uint64_t n) { return typed_arr_new(ctx, n, 2); }
uint64_t judecca_native_array_u16_len(NativeMemoryContext *ctx, uint64_t h) { return typed_arr_len(ctx, h, 2); }
uint64_t judecca_native_array_u16_get(NativeMemoryContext *ctx, uint64_t h, uint64_t i) { return typed_arr_get(ctx, h, i, 2); }
uint64_t judecca_native_array_u16_set(NativeMemoryContext *ctx, uint64_t h, uint64_t i, uint64_t v) { return typed_arr_set(ctx, h, i, v, 2, 0xFFFFULL); }
uint64_t judecca_native_array_u16_free(NativeMemoryContext *ctx, uint64_t h) { return judecca_native_bytes_free(ctx, h); }

uint64_t judecca_native_array_u32_new(NativeMemoryContext *ctx, uint64_t n) { return typed_arr_new(ctx, n, 4); }
uint64_t judecca_native_array_u32_len(NativeMemoryContext *ctx, uint64_t h) { return typed_arr_len(ctx, h, 4); }
uint64_t judecca_native_array_u32_get(NativeMemoryContext *ctx, uint64_t h, uint64_t i) { return typed_arr_get(ctx, h, i, 4); }
uint64_t judecca_native_array_u32_set(NativeMemoryContext *ctx, uint64_t h, uint64_t i, uint64_t v) { return typed_arr_set(ctx, h, i, v, 4, 0xFFFFFFFFULL); }
uint64_t judecca_native_array_u32_free(NativeMemoryContext *ctx, uint64_t h) { return judecca_native_bytes_free(ctx, h); }

uint64_t judecca_native_array_u64_new(NativeMemoryContext *ctx, uint64_t n) { return typed_arr_new(ctx, n, 8); }
uint64_t judecca_native_array_u64_len(NativeMemoryContext *ctx, uint64_t h) { return typed_arr_len(ctx, h, 8); }
uint64_t judecca_native_array_u64_get(NativeMemoryContext *ctx, uint64_t h, uint64_t i) { return typed_arr_get(ctx, h, i, 8); }
uint64_t judecca_native_array_u64_set(NativeMemoryContext *ctx, uint64_t h, uint64_t i, uint64_t v) { return typed_arr_set(ctx, h, i, v, 8, UINT64_MAX); }
uint64_t judecca_native_array_u64_free(NativeMemoryContext *ctx, uint64_t h) { return judecca_native_bytes_free(ctx, h); }

static uint64_t fixed_to_bytes(NativeMemoryContext *ctx, uint64_t value, size_t width, uint64_t max_val) {
    if (!ctx) return UINT64_MAX;
    if (value > max_val) {
        ctx->last_error = ERR_ARITH_WIDTH;
        return UINT64_MAX;
    }
    uint8_t tmp[8];
    for (size_t i = 0; i < width; i++) {
        tmp[i] = (uint8_t)((value >> (8 * i)) & 0xFFULL);
    }
    return ctx_alloc_bytes(ctx, tmp, width);
}

static uint64_t fixed_from_bytes(NativeMemoryContext *ctx, uint64_t h, size_t width) {
    if (!ctx) return UINT64_MAX;
    MemSlot *s = ctx_resolve(ctx, h);
    if (!s) return UINT64_MAX;
    if (s->len != width) {
        ctx->last_error = ERR_ARITH_WIDTH;
        return UINT64_MAX;
    }
    uint64_t v = 0;
    for (size_t i = 0; i < width; i++) {
        v |= ((uint64_t)s->data[i]) << (8 * i);
    }
    return v;
}

uint64_t judecca_native_u16_to_bytes(NativeMemoryContext *ctx, uint64_t v) { return fixed_to_bytes(ctx, v, 2, 0xFFFFULL); }
uint64_t judecca_native_u32_to_bytes(NativeMemoryContext *ctx, uint64_t v) { return fixed_to_bytes(ctx, v, 4, 0xFFFFFFFFULL); }
uint64_t judecca_native_u64_to_bytes(NativeMemoryContext *ctx, uint64_t v) { return fixed_to_bytes(ctx, v, 8, UINT64_MAX); }
uint64_t judecca_native_u16_from_bytes(NativeMemoryContext *ctx, uint64_t h) { return fixed_from_bytes(ctx, h, 2); }
uint64_t judecca_native_u32_from_bytes(NativeMemoryContext *ctx, uint64_t h) { return fixed_from_bytes(ctx, h, 4); }
uint64_t judecca_native_u64_from_bytes(NativeMemoryContext *ctx, uint64_t h) { return fixed_from_bytes(ctx, h, 8); }

static int utf8_validate_and_count(const uint8_t *data, size_t len, size_t *out_scalars) {
    size_t i = 0;
    size_t count = 0;
    while (i < len) {
        uint8_t b0 = data[i];
        if (b0 < 0x80) {
            i += 1;
        } else if ((b0 & 0xE0) == 0xC0) {
            if (i + 1 >= len) return 0;
            uint8_t b1 = data[i + 1];
            if ((b1 & 0xC0) != 0x80) return 0;
            uint32_t cp = ((uint32_t)(b0 & 0x1F) << 6) | (uint32_t)(b1 & 0x3F);
            if (cp < 0x80) return 0;
            i += 2;
        } else if ((b0 & 0xF0) == 0xE0) {
            if (i + 2 >= len) return 0;
            uint8_t b1 = data[i + 1], b2 = data[i + 2];
            if ((b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80) return 0;
            uint32_t cp = ((uint32_t)(b0 & 0x0F) << 12) | ((uint32_t)(b1 & 0x3F) << 6) | (uint32_t)(b2 & 0x3F);
            if (cp < 0x800 || (cp >= 0xD800 && cp <= 0xDFFF)) return 0;
            i += 3;
        } else if ((b0 & 0xF8) == 0xF0) {
            if (i + 3 >= len) return 0;
            uint8_t b1 = data[i + 1], b2 = data[i + 2], b3 = data[i + 3];
            if ((b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80 || (b3 & 0xC0) != 0x80) return 0;
            uint32_t cp = ((uint32_t)(b0 & 0x07) << 18) | ((uint32_t)(b1 & 0x3F) << 12)
                        | ((uint32_t)(b2 & 0x3F) << 6) | (uint32_t)(b3 & 0x3F);
            if (cp < 0x10000 || cp > 0x10FFFF) return 0;
            i += 4;
        } else {
            return 0;
        }
        count++;
    }
    if (out_scalars) *out_scalars = count;
    return 1;
}

uint64_t judecca_native_utf8_valid(NativeMemoryContext *ctx, uint64_t h) {
    if (!ctx) return UINT64_MAX;
    MemSlot *s = ctx_resolve(ctx, h);
    if (!s) return UINT64_MAX;
    return utf8_validate_and_count(s->data, s->len, NULL) ? 1ULL : 0ULL;
}

uint64_t judecca_native_utf8_from_bytes(NativeMemoryContext *ctx, uint64_t h) {
    if (!ctx) return UINT64_MAX;
    MemSlot *s = ctx_resolve(ctx, h);
    if (!s) return UINT64_MAX;
    if (!utf8_validate_and_count(s->data, s->len, NULL)) {
        ctx->last_error = ERR_ARITH_WIDTH;
        return UINT64_MAX;
    }
    size_t n = s->len;
    uint8_t *copy = n ? (uint8_t *)malloc(n) : NULL;
    if (n && !copy) {
        ctx->last_error = ERR_RESOURCE;
        return UINT64_MAX;
    }
    if (n) memcpy(copy, s->data, n);
    uint64_t out_h = ctx_alloc_bytes(ctx, copy, n);
    free(copy);
    return out_h;
}

uint64_t judecca_native_utf8_len(NativeMemoryContext *ctx, uint64_t h) {
    if (!ctx) return UINT64_MAX;
    MemSlot *s = ctx_resolve(ctx, h);
    if (!s) return UINT64_MAX;
    size_t scalars = 0;
    if (!utf8_validate_and_count(s->data, s->len, &scalars)) {
        ctx->last_error = ERR_ARITH_WIDTH;
        return UINT64_MAX;
    }
    if (scalars > 255) {
        ctx->last_error = ERR_RESOURCE;
        return UINT64_MAX;
    }
    return (uint64_t)scalars;
}

uint64_t judecca_native_utf8_byte_len(NativeMemoryContext *ctx, uint64_t h) {
    if (!ctx) return UINT64_MAX;
    MemSlot *s = ctx_resolve(ctx, h);
    if (!s) return UINT64_MAX;
    if (s->len > 255) {
        ctx->last_error = ERR_RESOURCE;
        return UINT64_MAX;
    }
    return (uint64_t)s->len;
}

uint64_t judecca_native_utf8_to_bytes(NativeMemoryContext *ctx, uint64_t h) {
    if (!ctx) return UINT64_MAX;
    MemSlot *s = ctx_resolve(ctx, h);
    if (!s) return UINT64_MAX;
    size_t n = s->len;
    uint8_t *copy = n ? (uint8_t *)malloc(n) : NULL;
    if (n && !copy) {
        ctx->last_error = ERR_RESOURCE;
        return UINT64_MAX;
    }
    if (n) memcpy(copy, s->data, n);
    uint64_t out_h = ctx_alloc_bytes(ctx, copy, n);
    free(copy);
    return out_h;
}

uint64_t judecca_native_utf8_free(NativeMemoryContext *ctx, uint64_t h) {
    return judecca_native_bytes_free(ctx, h);
}

#ifndef JUDECCA_RUNTIME_ONLY
/* =========================================================================
 * 2. Self-hosted Compiler Entrypoints (linked from B1.o / B2.o / B3.o)
 * ========================================================================= */

extern void judecca_fn_compile_unit_symbol_object(void);
extern void judecca_fn_compile_program_symbol_object(void);
extern void judecca_fn_classify_module_line(void);
extern void judecca_fn_extract_fn_proto(void);
extern void judecca_fn_extract_fn_callees(void);

/* Optional extended self-hosted entrypoints (linked in standalone judecca-selfhost). */
extern void judecca_fn_surface_normalize_to_jud(void) __attribute__((weak));
extern void judecca_fn_j9_encode_from_jud(void) __attribute__((weak));
extern void judecca_fn_ghost_encode_from_jud(void) __attribute__((weak));
extern void judecca_fn_fir_forge_seal_vs(void) __attribute__((weak));
extern void judecca_fn_fir_forge_unseal_vs(void) __attribute__((weak));

typedef struct {
    uint64_t rax;
    uint64_t rdx;
} JudeccaRet;

static JudeccaRet call_judecca_1(void *fn, NativeMemoryContext *ctx, uint64_t arg0) {
    JudeccaRet ret;
    __asm__ volatile(
        "mov %[ctx], %%r12\n\t"
        "mov %[arg0], %%rdi\n\t"
        "call *%[fn]\n\t"
        : "=a"(ret.rax), "=d"(ret.rdx)
        : [fn] "r"(fn), [ctx] "r"(ctx), [arg0] "r"(arg0)
        : "rcx", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "memory", "cc"
    );
    return ret;
}

static JudeccaRet call_judecca_2(
    void *fn,
    NativeMemoryContext *ctx,
    uint64_t arg0,
    uint64_t arg1
) {
    JudeccaRet ret;
    register uint64_t r_fn __asm__("r10") = (uint64_t)(uintptr_t)fn;
    register uint64_t r_ctx __asm__("r11") = (uint64_t)(uintptr_t)ctx;
    __asm__ volatile(
        "mov %%r11, %%r12\n\t"
        "call *%%r10\n\t"
        : "=a"(ret.rax), "=d"(ret.rdx), "+D"(arg0), "+S"(arg1), "+r"(r_fn), "+r"(r_ctx)
        :
        : "rcx", "r8", "r9", "r12", "memory", "cc"
    );
    return ret;
}

static JudeccaRet call_judecca_4(
    void *fn,
    NativeMemoryContext *ctx,
    uint64_t arg0,
    uint64_t arg1,
    uint64_t arg2,
    uint64_t arg3
) {
    JudeccaRet ret;
    register uint64_t r_fn __asm__("r10") = (uint64_t)(uintptr_t)fn;
    register uint64_t r_ctx __asm__("r11") = (uint64_t)(uintptr_t)ctx;
    uint64_t rdx_io = arg2;
    __asm__ volatile(
        "mov %%r11, %%r12\n\t"
        "call *%%r10\n\t"
        : "=a"(ret.rax), "+d"(rdx_io), "+D"(arg0), "+S"(arg1), "+c"(arg3), "+r"(r_fn), "+r"(r_ctx)
        :
        : "r8", "r9", "r12", "memory", "cc"
    );
    ret.rdx = rdx_io;
    return ret;
}

static int compile_source_bytes(
    void *fn,
    const uint8_t *src,
    size_t src_len,
    uint8_t **out_buf,
    size_t *out_len
) {
    NativeMemoryContext ctx;
    ctx_init(&ctx);
    uint64_t h = ctx_alloc_bytes(&ctx, src, src_len);
    if (h == UINT64_MAX) {
        ctx_destroy(&ctx);
        return -1;
    }
    JudeccaRet r = call_judecca_1(fn, &ctx, h);
    if (r.rdx != 0) {
        fprintf(stderr, "selfhost compiler trapped: rdx=0x%llx\n", (unsigned long long)r.rdx);
        ctx_destroy(&ctx);
        return -1;
    }
    MemSlot *res = ctx_resolve(&ctx, r.rax);
    if (!res || res->len == 0) {
        ctx_destroy(&ctx);
        return -1;
    }
    uint8_t *copy = (uint8_t *)malloc(res->len);
    if (!copy) {
        ctx_destroy(&ctx);
        return -1;
    }
    memcpy(copy, res->data, res->len);
    *out_buf = copy;
    *out_len = res->len;
    ctx_destroy(&ctx);
    return 0;
}

/* =========================================================================
 * 3. File I/O, Module Splitting, Unit Assembly, and Linker Invocation
 * ========================================================================= */

typedef struct {
    char *data;
    size_t len;
    size_t cap;
} StrBuf;

static void sb_init(StrBuf *sb) {
    sb->data = NULL;
    sb->len = 0;
    sb->cap = 0;
}

static void sb_append(StrBuf *sb, const char *s, size_t n) {
    if (sb->len + n + 1 > sb->cap) {
        size_t nc = sb->cap == 0 ? 256 : sb->cap;
        while (nc < sb->len + n + 1) nc *= 2;
        sb->data = (char *)realloc(sb->data, nc);
        if (!sb->data) { perror("realloc"); exit(1); }
        sb->cap = nc;
    }
    memcpy(sb->data + sb->len, s, n);
    sb->len += n;
    sb->data[sb->len] = '\0';
}

static void sb_append_cstr(StrBuf *sb, const char *s) {
    sb_append(sb, s, strlen(s));
}

static void sb_append_char(StrBuf *sb, char c) {
    sb_append(sb, &c, 1);
}

static uint8_t *read_entire_file(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) {
        fprintf(stderr, "failed to open %s: %s\n", path, strerror(errno));
        return NULL;
    }
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long sz = ftell(f);
    if (sz < 0) { fclose(f); return NULL; }
    if (fseek(f, 0, SEEK_SET) != 0) { fclose(f); return NULL; }
    uint8_t *buf = (uint8_t *)malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return NULL; }
    if (sz > 0 && fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
        free(buf);
        fclose(f);
        return NULL;
    }
    buf[sz] = '\0';
    fclose(f);
    *out_len = (size_t)sz;
    return buf;
}

static int write_entire_file(const char *path, const uint8_t *buf, size_t len) {
    if (!path || !path[0]) return -1;
    int is_tmp = (strncmp(path, "/tmp/", 5) == 0);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, is_tmp ? 0600 : 0644);
    if (fd < 0) {
        fprintf(stderr, "failed to write %s: %s\n", path, strerror(errno));
        return -1;
    }
    if (is_tmp) {
        (void)fchmod(fd, 0600);
    }
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            fprintf(stderr, "failed to write %s: %s\n", path, strerror(errno));
            close(fd);
            return -1;
        }
        if (w == 0) {
            close(fd);
            return -1;
        }
        off += (size_t)w;
    }
    if (close(fd) != 0) return -1;
    return 0;
}

static uint8_t *call_selfc_bytes(void *fn, NativeMemoryContext *ctx, const uint8_t *in_buf, size_t in_len, size_t *out_len) {
    ctx_reset(ctx);
    uint64_t h = ctx_alloc_bytes(ctx, in_buf, in_len);
    if (h == UINT64_MAX) { fprintf(stderr, "selfc alloc failed\n"); exit(1); }
    JudeccaRet r = call_judecca_1(fn, ctx, h);
    if (r.rdx != 0) { fprintf(stderr, "selfc helper trap: rdx=0x%llx\n", (unsigned long long)r.rdx); exit(1); }
    MemSlot *res = ctx_resolve(ctx, r.rax);
    if (!res) { fprintf(stderr, "selfc helper invalid handle\n"); exit(1); }
    uint8_t *copy = (uint8_t *)malloc(res->len + 1);
    if (!copy) { perror("malloc"); exit(1); }
    if (res->len > 0) memcpy(copy, res->data, res->len);
    copy[res->len] = '\0';
    *out_len = res->len;
    return copy;
}

static uint64_t call_selfc_word(void *fn, NativeMemoryContext *ctx, const uint8_t *in_buf, size_t in_len) {
    ctx_reset(ctx);
    uint64_t h = ctx_alloc_bytes(ctx, in_buf, in_len);
    if (h == UINT64_MAX) { fprintf(stderr, "selfc alloc failed\n"); exit(1); }
    JudeccaRet r = call_judecca_1(fn, ctx, h);
    if (r.rdx != 0) { fprintf(stderr, "selfc helper trap: rdx=0x%llx\n", (unsigned long long)r.rdx); exit(1); }
    return r.rax;
}

typedef struct {
    char *name;
    char *proto;
    char *body;
} FnDef;

static void strip_leading_ws(const char **p, size_t *len) {
    while (*len > 0 && (**p == ' ' || **p == '\t' || **p == '\r' || **p == '\n')) {
        (*p)++;
        (*len)--;
    }
}

static void strip_trailing_ws(const char *p, size_t *len) {
    while (*len > 0 && (p[*len - 1] == ' ' || p[*len - 1] == '\t' || p[*len - 1] == '\r' || p[*len - 1] == '\n')) {
        (*len)--;
    }
}

static char *xstrndup(const char *s, size_t n) {
    char *r = (char *)malloc(n + 1);
    if (!r) { perror("malloc"); exit(1); }
    memcpy(r, s, n);
    r[n] = '\0';
    return r;
}

/* Load module lines delegating JUDECCA line classification and proto extraction to compiler.jud */
static void load_module_units(
    NativeMemoryContext *ctx,
    const char *src,
    StrBuf *records_out,
    FnDef **defs_io,
    size_t *defs_count_io,
    size_t *defs_cap_io
) {
    StrBuf cur_fn;
    sb_init(&cur_fn);
    char *cur_name = NULL;
    int in_fn = 0;

    const char *p = src;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t line_len = nl ? (size_t)(nl - p) : strlen(p);
        const char *t = p;
        size_t tlen = line_len;
        strip_leading_ws(&t, &tlen);
        strip_trailing_ws(t, &tlen);

        uint64_t cls = (tlen > 0)
            ? call_selfc_word((void *)judecca_fn_classify_module_line, ctx, (const uint8_t *)t, tlen)
            : 0;
        if (cls == 1) {
            if (in_fn && cur_name) {
                if (*defs_count_io == *defs_cap_io) {
                    size_t nc = *defs_cap_io == 0 ? 128 : (*defs_cap_io) * 2;
                    FnDef *nd = (FnDef *)realloc(*defs_io, nc * sizeof(FnDef));
                    if (!nd) { perror("realloc"); exit(1); }
                    *defs_io = nd;
                    *defs_cap_io = nc;
                }
                size_t plen = 0;
                uint8_t *proto = call_selfc_bytes((void *)judecca_fn_extract_fn_proto, ctx,
                                                  (const uint8_t *)cur_fn.data, cur_fn.len, &plen);
                (*defs_io)[*defs_count_io].name = cur_name;
                (*defs_io)[*defs_count_io].proto = (char *)proto;
                (*defs_io)[*defs_count_io].body = xstrndup(cur_fn.data, cur_fn.len);
                (*defs_count_io)++;
            }
            const char *lt = (tlen > 1) ? (const char *)memchr(t + 1, '<', tlen - 1) : NULL;
            if (!lt) {
                fprintf(stderr, "malformed module function header (missing '<')\n");
                exit(1);
            }
            cur_name = xstrndup(t + 1, (size_t)(lt - (t + 1)));
            cur_fn.len = 0;
            if (cur_fn.data) cur_fn.data[0] = '\0';
            sb_append(&cur_fn, t, tlen);
            sb_append_char(&cur_fn, '\n');
            in_fn = 1;
        } else if (cls == 2) {
            if (in_fn) {
                sb_append(&cur_fn, t, tlen);
                sb_append_char(&cur_fn, '\n');
            } else {
                sb_append(records_out, t, tlen);
                sb_append_char(records_out, '\n');
            }
        }

        if (!nl) break;
        p = nl + 1;
    }

    if (in_fn && cur_name) {
        if (*defs_count_io == *defs_cap_io) {
            size_t nc = *defs_cap_io == 0 ? 128 : (*defs_cap_io) * 2;
            FnDef *nd = (FnDef *)realloc(*defs_io, nc * sizeof(FnDef));
            if (!nd) { perror("realloc"); exit(1); }
            *defs_io = nd;
            *defs_cap_io = nc;
        }
        size_t plen = 0;
        uint8_t *proto = call_selfc_bytes((void *)judecca_fn_extract_fn_proto, ctx,
                                          (const uint8_t *)cur_fn.data, cur_fn.len, &plen);
        (*defs_io)[*defs_count_io].name = cur_name;
        (*defs_io)[*defs_count_io].proto = (char *)proto;
        (*defs_io)[*defs_count_io].body = xstrndup(cur_fn.data, cur_fn.len);
        (*defs_count_io)++;
    }
    free(cur_fn.data);
}

static int find_fn_index(const FnDef *defs, size_t n, const char *name, size_t name_len) {
    for (size_t i = 0; i < n; i++) {
        if (strlen(defs[i].name) == name_len && memcmp(defs[i].name, name, name_len) == 0) {
            return (int)i;
        }
    }
    return -1;
}

static void assemble_unit_source(
    NativeMemoryContext *ctx,
    const FnDef *defs,
    size_t n_defs,
    size_t idx,
    const char *records,
    StrBuf *out
) {
    sb_append_cstr(out, "%u8;\n");
    if (records && records[0] != '\0') {
        sb_append_cstr(out, records);
    }
    const char *body = defs[idx].body;
    size_t clen = 0;
    uint8_t *callees = call_selfc_bytes((void *)judecca_fn_extract_fn_callees, ctx,
                                        (const uint8_t *)body, strlen(body), &clen);
    int *seen = (int *)calloc(n_defs, sizeof(int));
    if (!seen) { perror("calloc"); exit(1); }
    seen[idx] = 1;

    const char *q = (const char *)callees;
    while (*q) {
        const char *nl = strchr(q, '\n');
        size_t len = nl ? (size_t)(nl - q) : strlen(q);
        if (len > 0) {
            int ci = find_fn_index(defs, n_defs, q, len);
            if (ci >= 0 && !seen[ci]) {
                seen[ci] = 1;
                sb_append_cstr(out, defs[ci].proto);
                sb_append_char(out, '\n');
            }
        }
        if (!nl) break;
        q = nl + 1;
    }
    free(callees);
    free(seen);
    sb_append_cstr(out, body);
}

static int run_process(char *const argv[]) {
    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return -1;
    }
    if (pid == 0) {
        execvp(argv[0], argv);
        perror(argv[0]);
        _exit(127);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) {
        perror("waitpid");
        return -1;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "command %s failed (status=%d)\n", argv[0], status);
        return -1;
    }
    return 0;
}

static void ensure_dir(const char *path) {
    if (mkdir(path, 0755) != 0 && errno != EEXIST) {
        fprintf(stderr, "mkdir(%s) failed: %s\n", path, strerror(errno));
        exit(1);
    }
}

static int hex_nibble(char c) {
    if (c >= 48 && c <= 57) return c - 48;
    if (c >= 97 && c <= 102) return 10 + (c - 97);
    if (c >= 65 && c <= 70) return 10 + (c - 65);
    return -1;
}

static int parse_seed32_hex(const char *hex, uint8_t out[32]) {
    if (!hex || strlen(hex) != 64) {
        fprintf(stderr, "seed must be exactly 64 hex characters (32 bytes)\n");
        return -1;
    }
    for (int i = 0; i < 32; i++) {
        int hi = hex_nibble(hex[i * 2]);
        int lo = hex_nibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) {
            fprintf(stderr, "invalid hex character in seed\n");
            return -1;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static void fir_2fa_memzero(void *ptr, size_t len);
static void fir_2fa_hmac_sha256(const uint8_t *key, size_t key_len,
                                const uint8_t *msg, size_t msg_len,
                                uint8_t out[32]);

static int derive_forge_nonce64(
    const uint8_t seed[32],
    const uint8_t *real_buf,
    size_t real_len,
    const uint8_t *decoy_buf,
    size_t decoy_len,
    uint64_t *out_nonce64
) {
    static const uint8_t dom[23] = "JUDECCA-FORGE-NONCE-V2";
    const size_t fixed_len = 23u + 8u + 1u + 8u;
    if (!seed || !out_nonce64) return -1;
    if (real_len > 0 && !real_buf) return -1;
    if (decoy_len > 0 && !decoy_buf) return -1;
    if (real_len > SIZE_MAX - fixed_len) return -1;
    if (decoy_len > SIZE_MAX - (fixed_len + real_len)) return -1;
    size_t msg_len = fixed_len + real_len + decoy_len;
    uint8_t *msg = (uint8_t *)malloc(msg_len);
    if (!msg) return -1;

    size_t off = 0;
    memcpy(msg + off, dom, 23u);
    off += 23u;
    for (int i = 0; i < 8; i++) {
        msg[off++] = (uint8_t)(((uint64_t)real_len >> (i * 8)) & 0xffu);
    }
    if (real_len > 0) {
        memcpy(msg + off, real_buf, real_len);
        off += real_len;
    }
    msg[off++] = 0xffu;
    for (int i = 0; i < 8; i++) {
        msg[off++] = (uint8_t)(((uint64_t)decoy_len >> (i * 8)) & 0xffu);
    }
    if (decoy_len > 0) {
        memcpy(msg + off, decoy_buf, decoy_len);
        off += decoy_len;
    }

    uint8_t mac[32];
    fir_2fa_hmac_sha256(seed, 32u, msg, off, mac);
    fir_2fa_memzero(msg, msg_len);
    free(msg);

    uint64_t h = 0;
    for (int i = 0; i < 8; i++) {
        h |= ((uint64_t)mac[i]) << (i * 8);
    }
    fir_2fa_memzero(mac, sizeof(mac));
    *out_nonce64 = (h == 0) ? 0x4a55444543434131ULL : h;
    return 0;
}

static int fir_variant_preprocess_surface(
    const char *in_path,
    const uint8_t *src,
    size_t src_len,
    uint8_t **out_buf,
    size_t *out_len
);

typedef struct {
    char code[16];
    uint32_t line;
    uint32_t col;
    char msg[256];
} FirSurfaceDiag;

static void fir_surface_print_diag(const char *in_path, const FirSurfaceDiag *diag);
static int fir_surface_desugar_jds(
    const char *in_path,
    const uint8_t *src,
    size_t src_len,
    uint8_t **out_buf,
    size_t *out_len,
    FirSurfaceDiag *diag
);
static int fir_surface_normalize_to_jud_any_size(
    const char *in_path,
    const uint8_t *src,
    size_t src_len,
    uint8_t **out_jud,
    size_t *out_len,
    FirSurfaceDiag *diag
);

__attribute__((unused)) static int fir_driver_ext_eq_ci(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return 0;
        a++; b++;
    }
    return (*a == '\0' && *b == '\0');
}

__attribute__((unused)) static int fir_driver_is_surface_ext(const char *path) {
    if (!path) return 0;
    const char *base = strrchr(path, '/');
    const char *base_bs = strrchr(path, '\\');
    if (base_bs && (!base || base_bs > base)) base = base_bs;
    base = base ? (base + 1) : path;
    const char *ext = strrchr(base, '.');
    if (!ext) return 0;
#if FIR_VARIANT_ACTIVE
    if (fir_driver_ext_eq_ci(ext, FIR_VAR_EXT) || fir_driver_ext_eq_ci(ext, FIR_VAR_WASM_EXT)) {
        return 1;
    }
#endif
    if (fir_driver_ext_eq_ci(ext, ".jds") || fir_driver_ext_eq_ci(ext, ".jjs")) {
        return 1;
    }
    return 0;
}

static int cmd_compile_single(void *fn, const char *in_path, const char *out_path, int auto_normalize) {
    size_t src_len = 0;
    uint8_t *src = read_entire_file(in_path, &src_len);
    if (!src) return 1;
    if (auto_normalize && src_len > 0u) {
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
        }
        if (judecca_fn_surface_normalize_to_jud != NULL) {
            uint8_t *norm = NULL;
            size_t norm_len = 0u;
            FirSurfaceDiag sdiag;
            if (fir_surface_normalize_to_jud_any_size(in_path, src, src_len, &norm, &norm_len, &sdiag) != 0) {
                fir_surface_print_diag(in_path, &sdiag);
                free(src);
                return 1;
            }
            free(src);
            src = norm;
            src_len = norm_len;
        }
    }
    uint8_t *obj = NULL;
    size_t obj_len = 0;
    int rc = compile_source_bytes(fn, src, src_len, &obj, &obj_len);
    free(src);
    if (rc != 0) {
        fprintf(stderr, "compilation failed for %s\n", in_path);
        return 1;
    }
    if (write_entire_file(out_path, obj, obj_len) != 0) {
        free(obj);
        return 1;
    }
    free(obj);
    return 0;
}

static int cmd_normalize(const char *in_path, const char *out_path) {
    if (judecca_fn_surface_normalize_to_jud == NULL) {
        fprintf(stderr, "normalize is not linked in this binary\n");
        return 1;
    }
    size_t src_len = 0;
    uint8_t *src = read_entire_file(in_path, &src_len);
    if (!src) return 1;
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
        }
    }
    uint8_t *jud = NULL;
    size_t jud_len = 0;
    FirSurfaceDiag sdiag;
    int rc = fir_surface_normalize_to_jud_any_size(in_path, src, src_len, &jud, &jud_len, &sdiag);
    free(src);
    if (rc != 0) {
        fir_surface_print_diag(in_path, &sdiag);
        return 1;
    }
    int wr = write_entire_file(out_path, jud, jud_len);
    free(jud);
    return wr == 0 ? 0 : 1;
}

static int cmd_transpile(const char *in_path, const char *target, const char *out_path) {
    if (judecca_fn_surface_normalize_to_jud == NULL) {
        fprintf(stderr, "transpile is not linked in this binary\n");
        return 1;
    }
    size_t src_len = 0;
    uint8_t *src = read_entire_file(in_path, &src_len);
    if (!src) return 1;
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
        }
    }
    uint8_t *jud = NULL;
    size_t jud_len = 0;
    FirSurfaceDiag sdiag;
    int rc = fir_surface_normalize_to_jud_any_size(in_path, src, src_len, &jud, &jud_len, &sdiag);
    free(src);
    if (rc != 0) {
        fir_surface_print_diag(in_path, &sdiag);
        return 1;
    }

    if (strcmp(target, "jud") == 0) {
        int wr = write_entire_file(out_path, jud, jud_len);
        free(jud);
        return wr == 0 ? 0 : 1;
    }

    void *enc_fn = NULL;
    if (strcmp(target, "j9") == 0) {
        enc_fn = (void *)judecca_fn_j9_encode_from_jud;
    } else if (strcmp(target, "ghost") == 0) {
        enc_fn = (void *)judecca_fn_ghost_encode_from_jud;
    } else {
        fprintf(stderr, "unknown transpile target: %s (expected jud, j9, or ghost)\n", target);
        free(jud);
        return 2;
    }
    if (enc_fn == NULL) {
        fprintf(stderr, "transpile target %s is not linked in this binary\n", target);
        free(jud);
        return 1;
    }

    uint8_t *out_buf = NULL;
    size_t out_len = 0;
    rc = compile_source_bytes(enc_fn, jud, jud_len, &out_buf, &out_len);
    free(jud);
    if (rc != 0) {
        fprintf(stderr, "transpile encode (%s) failed for %s\n", target, in_path);
        return 1;
    }
    int wr = write_entire_file(out_path, out_buf, out_len);
    free(out_buf);
    return wr == 0 ? 0 : 1;
}

static int cmd_forge_seal(
    const char *real_path,
    const char *decoy_path,
    const char *seed_hex,
    const char *out_path
) {
    if (judecca_fn_fir_forge_seal_vs == NULL) {
        fprintf(stderr, "forge-seal is not linked in this binary\n");
        return 1;
    }
    uint8_t seed[32];
    if (parse_seed32_hex(seed_hex, seed) != 0) return 2;

    size_t real_len = 0, decoy_len = 0;
    uint8_t *real_buf = read_entire_file(real_path, &real_len);
    if (!real_buf) return 1;
    uint8_t *decoy_buf = read_entire_file(decoy_path, &decoy_len);
    if (!decoy_buf) { free(real_buf); return 1; }

    uint64_t nonce64 = 0;
    if (derive_forge_nonce64(seed, real_buf, real_len, decoy_buf, decoy_len, &nonce64) != 0) {
        fprintf(stderr, "forge-seal nonce derivation failed\n");
        fir_2fa_memzero(seed, sizeof(seed));
        free(real_buf);
        free(decoy_buf);
        return 1;
    }

    NativeMemoryContext ctx;
    ctx_init(&ctx);
    uint64_t h_real = ctx_alloc_bytes(&ctx, real_buf, real_len);
    uint64_t h_decoy = ctx_alloc_bytes(&ctx, decoy_buf, decoy_len);
    uint64_t h_seed = ctx_alloc_bytes(&ctx, seed, 32);
    fir_2fa_memzero(seed, sizeof(seed));
    free(real_buf);
    free(decoy_buf);
    if (h_real == UINT64_MAX || h_decoy == UINT64_MAX || h_seed == UINT64_MAX) {
        fprintf(stderr, "forge-seal allocation failed\n");
        ctx_destroy(&ctx);
        return 1;
    }

    JudeccaRet r = call_judecca_4((void *)judecca_fn_fir_forge_seal_vs, &ctx, h_real, h_decoy, h_seed, nonce64);
    if (r.rdx != 0) {
        fprintf(stderr, "forge-seal trapped: rdx=0x%llx\n", (unsigned long long)r.rdx);
        ctx_destroy(&ctx);
        return 1;
    }
    MemSlot *res = ctx_resolve(&ctx, r.rax);
    if (!res || res->len == 0) {
        fprintf(stderr, "forge-seal returned empty output\n");
        ctx_destroy(&ctx);
        return 1;
    }
    int wr = write_entire_file(out_path, res->data, res->len);
    ctx_destroy(&ctx);
    return wr == 0 ? 0 : 1;
}

static int cmd_forge_unseal(
    const char *sealed_path,
    const char *seed_hex,
    const char *out_path
) {
    if (judecca_fn_fir_forge_unseal_vs == NULL) {
        fprintf(stderr, "forge-unseal is not linked in this binary\n");
        return 1;
    }
    uint8_t seed[32];
    if (parse_seed32_hex(seed_hex, seed) != 0) return 2;

    size_t sealed_len = 0;
    uint8_t *sealed_buf = read_entire_file(sealed_path, &sealed_len);
    if (!sealed_buf) return 1;

    NativeMemoryContext ctx;
    ctx_init(&ctx);
    uint64_t h_sealed = ctx_alloc_bytes(&ctx, sealed_buf, sealed_len);
    uint64_t h_seed = ctx_alloc_bytes(&ctx, seed, 32);
    free(sealed_buf);
    if (h_sealed == UINT64_MAX || h_seed == UINT64_MAX) {
        fprintf(stderr, "forge-unseal allocation failed\n");
        ctx_destroy(&ctx);
        return 1;
    }

    JudeccaRet r = call_judecca_2((void *)judecca_fn_fir_forge_unseal_vs, &ctx, h_sealed, h_seed);
    if (r.rdx != 0) {
        fprintf(stderr, "forge-unseal trapped: rdx=0x%llx\n", (unsigned long long)r.rdx);
        ctx_destroy(&ctx);
        return 1;
    }
    MemSlot *res = ctx_resolve(&ctx, r.rax);
    if (!res) {
        fprintf(stderr, "forge-unseal invalid handle\n");
        ctx_destroy(&ctx);
        return 1;
    }
    int wr = write_entire_file(out_path, res->data, res->len);
    ctx_destroy(&ctx);
    return wr == 0 ? 0 : 1;
}

static int cmd_compile_modules(
    const char *out_dir,
    const char *out_obj,
    int n_mods,
    char **mod_paths
) {
    StrBuf records;
    sb_init(&records);
    FnDef *defs = NULL;
    size_t n_defs = 0;
    size_t cap_defs = 0;

    NativeMemoryContext ctx;
    ctx_init(&ctx);

    for (int m = 0; m < n_mods; m++) {
        size_t len = 0;
        uint8_t *data = read_entire_file(mod_paths[m], &len);
        if (!data) { ctx_destroy(&ctx); return 1; }
        load_module_units(&ctx, (const char *)data, &records, &defs, &n_defs, &cap_defs);
        free(data);
    }

    ensure_dir(out_dir);
    char units_dir[4096];
    snprintf(units_dir, sizeof(units_dir), "%s/units", out_dir);
    ensure_dir(units_dir);

    char **obj_paths = (char **)calloc(n_defs, sizeof(char *));
    if (!obj_paths) { perror("calloc"); ctx_destroy(&ctx); return 1; }

    for (size_t i = 0; i < n_defs; i++) {
        StrBuf unit_src;
        sb_init(&unit_src);
        assemble_unit_source(&ctx, defs, n_defs, i, records.data, &unit_src);

        ctx_reset(&ctx);
        uint64_t h = ctx_alloc_bytes(&ctx, (const uint8_t *)unit_src.data, unit_src.len);
        if (h == UINT64_MAX) {
            fprintf(stderr, "alloc failed for module unit %zu (%s)\n", i, defs[i].name);
            return 1;
        }
        JudeccaRet r = call_judecca_1((void *)judecca_fn_compile_unit_symbol_object, &ctx, h);
        if (r.rdx != 0) {
            fprintf(stderr, "trap compiling module unit %zu (%s): rdx=0x%llx\n",
                    i, defs[i].name, (unsigned long long)r.rdx);
            return 1;
        }
        MemSlot *res = ctx_resolve(&ctx, r.rax);
        if (!res || res->len == 0) {
            fprintf(stderr, "empty object compiling module unit %zu (%s, unitB=%zu)\n",
                    i, defs[i].name, unit_src.len);
            return 1;
        }
        char opath[4608];
        snprintf(opath, sizeof(opath), "%s/%04u_%s.o", units_dir, (unsigned)i, defs[i].name);
        if (write_entire_file(opath, res->data, res->len) != 0) {
            return 1;
        }
        obj_paths[i] = xstrndup(opath, strlen(opath));
        free(unit_src.data);
    }
    ctx_destroy(&ctx);

    char **ld_argv = (char **)calloc(n_defs + 5, sizeof(char *));
    ld_argv[0] = "ld";
    ld_argv[1] = "-r";
    ld_argv[2] = "-o";
    ld_argv[3] = (char *)out_obj;
    for (size_t i = 0; i < n_defs; i++) {
        ld_argv[4 + i] = obj_paths[i];
    }
    ld_argv[4 + n_defs] = NULL;
    if (run_process(ld_argv) != 0) {
        return 1;
    }
    free(ld_argv);

    printf("selfhost compiled %zu module functions -> %s\n", n_defs, out_obj);

    for (size_t i = 0; i < n_defs; i++) {
        free(obj_paths[i]);
        free(defs[i].name);
        free(defs[i].proto);
        free(defs[i].body);
    }
    free(obj_paths);
    free(defs);
    free(records.data);
    return 0;
}

static int cmd_compile_self(
    const char *self_dir,
    const char *out_dir,
    const char *driver_obj,
    const char *out_exe
) {
    static const char *MODULES[9] = {
        "lexer", "parser", "ir", "optimizer", "dynamic",
        "codegen", "object", "bytecode", "compiler"
    };

    StrBuf records;
    sb_init(&records);
    FnDef *defs = NULL;
    size_t n_defs = 0;
    size_t cap_defs = 0;

    NativeMemoryContext ctx;
    ctx_init(&ctx);

    for (int m = 0; m < 9; m++) {
        char path[4096];
        snprintf(path, sizeof(path), "%s/%s.jud", self_dir, MODULES[m]);
        size_t len = 0;
        uint8_t *data = read_entire_file(path, &len);
        if (!data) { ctx_destroy(&ctx); return 1; }
        load_module_units(&ctx, (const char *)data, &records, &defs, &n_defs, &cap_defs);
        free(data);
    }

    ensure_dir(out_dir);
    char units_dir[4096];
    snprintf(units_dir, sizeof(units_dir), "%s/units", out_dir);
    ensure_dir(units_dir);

    char **obj_paths = (char **)calloc(n_defs, sizeof(char *));
    if (!obj_paths) { perror("calloc"); ctx_destroy(&ctx); return 1; }

    for (size_t i = 0; i < n_defs; i++) {
        StrBuf unit_src;
        sb_init(&unit_src);
        assemble_unit_source(&ctx, defs, n_defs, i, records.data, &unit_src);

        ctx_reset(&ctx);
        uint64_t h = ctx_alloc_bytes(&ctx, (const uint8_t *)unit_src.data, unit_src.len);
        if (h == UINT64_MAX) {
            fprintf(stderr, "alloc failed for unit %zu (%s)\n", i, defs[i].name);
            return 1;
        }
        JudeccaRet r = call_judecca_1((void *)judecca_fn_compile_unit_symbol_object, &ctx, h);
        if (r.rdx != 0) {
            fprintf(stderr, "trap compiling unit %zu (%s): rdx=0x%llx\n",
                    i, defs[i].name, (unsigned long long)r.rdx);
            return 1;
        }
        MemSlot *res = ctx_resolve(&ctx, r.rax);
        if (!res || res->len == 0) {
            fprintf(stderr, "empty object compiling unit %zu (%s, unitB=%zu)\n",
                    i, defs[i].name, unit_src.len);
            return 1;
        }
        char opath[4608];
        snprintf(opath, sizeof(opath), "%s/%04u_%s.o", units_dir, (unsigned)i, defs[i].name);
        if (write_entire_file(opath, res->data, res->len) != 0) {
            return 1;
        }
        obj_paths[i] = xstrndup(opath, strlen(opath));
        free(unit_src.data);
    }
    ctx_destroy(&ctx);

    char linked_o[4096];
    snprintf(linked_o, sizeof(linked_o), "%s/compiler.o", out_dir);

    /* ld -r -o <out_dir>/compiler.o <units...> */
    char **ld_argv = (char **)calloc(n_defs + 5, sizeof(char *));
    ld_argv[0] = "ld";
    ld_argv[1] = "-r";
    ld_argv[2] = "-o";
    ld_argv[3] = linked_o;
    for (size_t i = 0; i < n_defs; i++) {
        ld_argv[4 + i] = obj_paths[i];
    }
    ld_argv[4 + n_defs] = NULL;
    if (run_process(ld_argv) != 0) {
        return 1;
    }
    free(ld_argv);

    if (driver_obj && out_exe) {
        char *cc_argv[8];
        cc_argv[0] = "cc";
        cc_argv[1] = "-Wl,--build-id=none";
        cc_argv[2] = "-o";
        cc_argv[3] = (char *)out_exe;
        cc_argv[4] = (char *)driver_obj;
        cc_argv[5] = linked_o;
        cc_argv[6] = NULL;
        if (run_process(cc_argv) != 0) {
            return 1;
        }
    }

    printf("selfhost compiled %zu functions -> %s", n_defs, linked_o);
    if (driver_obj && out_exe) {
        printf(" -> %s", out_exe);
    }
    printf("\n");

    for (size_t i = 0; i < n_defs; i++) {
        free(obj_paths[i]);
        free(defs[i].name);
        free(defs[i].proto);
        free(defs[i].body);
    }
    free(obj_paths);
    free(defs);
    free(records.data);
    return 0;
}

#include "fir_forge_bind.c"
#include "fir_2fa.c"
#include "fir_gui_server.c"
#include "fir_native_gui.c"
#include "fir_tui_wizard.c"
#include "fir_shield_max.c"
#include "fir_variant.c"
#include "fir_surface_desugar.c"
#include "fir_x25519.c"
#include "fir_ed25519.c"
#include "fir_stdlib_bridge.c"
#include "fir_wasm_emit.c"
#include "selfhost_firl_web.c"
#include "fir_embed_note.c"
#include "fir_sym_dict.c"

#include "selfhost_firl.c"
#include "selfhost_cli_tools.c"
#include "selfhost_pkg.c"
#include "selfhost_lsp.c"

static char g_active_fbind_tmp[512];
static char g_active_fbind_dir[512];
static char g_active_sym_dict_tmp[512];
static char g_active_sym_dict_dir[512];
static char g_active_j9_tmp[512];
static char g_active_j9_dir[512];

static void fir_wipe_and_unlink_async_safe(const char *file_path) {
    if (!file_path || !file_path[0]) return;
    int fd = open(file_path, O_WRONLY | O_NOFOLLOW);
    if (fd >= 0) {
        struct stat st;
        if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0 && st.st_size <= (16L << 20)) {
            uint8_t zbuf[512];
            memset(zbuf, 0, sizeof(zbuf));
            off_t rem = st.st_size;
            while (rem > 0) {
                size_t chunk = (rem > (off_t)sizeof(zbuf)) ? sizeof(zbuf) : (size_t)rem;
                ssize_t w = write(fd, zbuf, chunk);
                if (w <= 0) break;
                rem -= (off_t)w;
            }
        }
        close(fd);
    }
    unlink(file_path);
}

static void fir_cleanup_active_tmps(void) {
    if (g_active_sym_dict_tmp[0]) {
        fir_wipe_and_unlink_async_safe(g_active_sym_dict_tmp);
        g_active_sym_dict_tmp[0] = '\0';
    }
    if (g_active_sym_dict_dir[0]) {
        rmdir(g_active_sym_dict_dir);
        g_active_sym_dict_dir[0] = '\0';
    }
    if (g_active_fbind_tmp[0]) {
        fir_wipe_and_unlink_async_safe(g_active_fbind_tmp);
        g_active_fbind_tmp[0] = '\0';
    }
    if (g_active_fbind_dir[0]) {
        rmdir(g_active_fbind_dir);
        g_active_fbind_dir[0] = '\0';
    }
    if (g_active_j9_tmp[0]) {
        fir_wipe_and_unlink_async_safe(g_active_j9_tmp);
        g_active_j9_tmp[0] = '\0';
    }
    if (g_active_j9_dir[0]) {
        rmdir(g_active_j9_dir);
        g_active_j9_dir[0] = '\0';
    }
}

static void fir_driver_atexit_cleanup(void) {
    fir_cleanup_active_tmps();
    fir_2fa_memzero(g_fir_wasm_forge_seed, sizeof(g_fir_wasm_forge_seed));
    fir_2fa_memzero(g_fir_shield_seed, sizeof(g_fir_shield_seed));
    g_fir_shield_seed_set = 0;
    g_fir_driver_isa_seed = 0;
    g_fir_driver_has_isa_seed = 0;
}

static void fir_driver_signal_cleanup(int sig) {
    fir_cleanup_active_tmps();
    signal(sig, SIG_DFL);
    raise(sig);
    _exit(128 + sig);
}

static void fir_register_active_tmp(const char *tmp_file, const char *explicit_dir,
                                    char *dst_file, size_t dst_file_cap,
                                    char *dst_dir, size_t dst_dir_cap) {
    if (!tmp_file || !tmp_file[0]) return;
    size_t flen = strlen(tmp_file);
    if (flen < dst_file_cap) {
        memcpy(dst_file, tmp_file, flen + 1u);
    }
    if (explicit_dir && explicit_dir[0]) {
        size_t dlen = strlen(explicit_dir);
        if (dlen < dst_dir_cap) {
            memcpy(dst_dir, explicit_dir, dlen + 1u);
        }
        return;
    }
    const char *slash = strrchr(tmp_file, '/');
    if (slash && slash > tmp_file) {
        size_t dlen = (size_t)(slash - tmp_file);
        if (dlen < dst_dir_cap) {
            memcpy(dst_dir, tmp_file, dlen);
            dst_dir[dlen] = '\0';
        }
    }
}

static void fir_cleanup_tmp_file_and_dir(char *path) {
    if (path && path[0]) {
        fir_wipe_and_unlink_async_safe(path);
        char *slash = strrchr(path, '/');
        if (slash && slash > path) {
            *slash = '\0';
            rmdir(path);
        }
        path[0] = '\0';
    }
    fir_cleanup_active_tmps();
}

static int fir_file_is_forge_bound_hdr(const char *path) {
    if (!path || !path[0]) return 0;
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    char hdr[23];
    size_t got = 0;
    while (got < sizeof(hdr)) {
        ssize_t r = read(fd, hdr + got, sizeof(hdr) - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (r == 0) break;
        got += (size_t)r;
    }
    close(fd);
    return (got == 23u && memcmp(hdr, "// @judecca-forge-bound", 23u) == 0) ? 1 : 0;
}

static int fir_buf_has_j9_vs_marker(const uint8_t *buf, size_t len) {
    if (!buf || len < 150u) return 0;
    size_t start = len;
    for (size_t i = 0; i + 2u < len; i++) {
        if (buf[i] == 0xE2u && buf[i + 1u] == 0x81u && buf[i + 2u] == 0xA0u) {
            start = i;
            break;
        }
    }
    if (start == len || start + 3u >= len) return 0;
    size_t inner_start = start + 3u;
    size_t end = len;
    for (size_t i = inner_start; i + 2u < len; i++) {
        if (buf[i] == 0xE2u && buf[i + 1u] == 0x81u && buf[i + 2u] == 0xA0u) {
            end = i;
            break;
        }
    }
    if (end == len) return 0;
    size_t inner_len = end - inner_start;
    if (inner_len < 144u || (inner_len % 6u) != 0) return 0;
    for (size_t i = inner_start; i < end; i += 3u) {
        if (buf[i] != 0xEFu || buf[i + 1u] != 0xB8u || (buf[i + 2u] & 0xF0u) != 0x80u) {
            return 0;
        }
    }
    return 1;
}

/* Auto-unseals a VS-sealed .j9 file into a private 0700 temp directory.
 * Returns 0 if not a VS-sealed .j9 file, 1 if unsealed into out_file, -1 on error. */
static int fir_j9_unseal_to_temp(
    const char *in_path,
    const uint8_t seed[32],
    char *out_file,
    size_t out_file_cap,
    char *out_dir,
    size_t out_dir_cap
) {
    int is_seal_ext = (in_path && jud_has_ext_ci(in_path, ".j9"));
#if FIR_VARIANT_ACTIVE
    if (!is_seal_ext && in_path && jud_has_ext_ci(in_path, FIR_VAR_SEAL_EXT)) is_seal_ext = 1;
#endif
    if (!is_seal_ext) return 0;
    size_t sealed_len = 0;
    uint8_t *sealed_buf = read_entire_file(in_path, &sealed_len);
    if (!sealed_buf) return 0;
    if (!fir_buf_has_j9_vs_marker(sealed_buf, sealed_len)) {
        free(sealed_buf);
        return 0;
    }
    if (judecca_fn_fir_forge_unseal_vs == NULL) {
        fprintf(stderr, "error: forge-unseal is not linked in this binary\n");
        free(sealed_buf);
        return -1;
    }

    NativeMemoryContext ctx;
    ctx_init(&ctx);
    uint64_t h_sealed = ctx_alloc_bytes(&ctx, sealed_buf, sealed_len);
    uint64_t h_seed = ctx_alloc_bytes(&ctx, seed, 32u);
    free(sealed_buf);
    if (h_sealed == UINT64_MAX || h_seed == UINT64_MAX) {
        fprintf(stderr, "error: forge-unseal allocation failed\n");
        ctx_destroy(&ctx);
        return -1;
    }

    JudeccaRet r = call_judecca_2((void *)judecca_fn_fir_forge_unseal_vs, &ctx, h_sealed, h_seed);
    if (r.rdx != 0) {
        fprintf(stderr, "error: forge-unseal trapped: rdx=0x%llx\n", (unsigned long long)r.rdx);
        ctx_destroy(&ctx);
        return -1;
    }
    MemSlot *res = ctx_resolve(&ctx, r.rax);
    if (!res) {
        fprintf(stderr, "error: forge-unseal invalid handle\n");
        ctx_destroy(&ctx);
        return -1;
    }

    const char *ext = fir_var_is_canonical_jud_buf(res->data, (size_t)res->len) ? ".jud" : FIR_VAR_EXT;
    char dir_tmpl[] = "/tmp/jud_j9_XXXXXX";
    char *tdir = mkdtemp(dir_tmpl);
    if (!tdir) {
        fprintf(stderr, "error: mkdtemp failed for .j9 unseal: %s\n", strerror(errno));
        if (res->data && res->len > 0) fir_2fa_memzero(res->data, (size_t)res->len);
        ctx_destroy(&ctx);
        return -1;
    }
    int dn = snprintf(out_dir, out_dir_cap, "%s", tdir);
    int fn = snprintf(out_file, out_file_cap, "%s/unsealed%s", tdir, ext);
    if (dn < 0 || (size_t)dn >= out_dir_cap || fn < 0 || (size_t)fn >= out_file_cap) {
        rmdir(tdir);
        out_dir[0] = '\0';
        out_file[0] = '\0';
        if (res->data && res->len > 0) fir_2fa_memzero(res->data, (size_t)res->len);
        ctx_destroy(&ctx);
        fprintf(stderr, "error: .j9 temp path overflow\n");
        return -1;
    }

    fir_register_active_tmp(out_file, out_dir,
                            g_active_j9_tmp, sizeof(g_active_j9_tmp),
                            g_active_j9_dir, sizeof(g_active_j9_dir));
    int wr = write_entire_file(out_file, res->data, (size_t)res->len);
    if (res->data && res->len > 0) fir_2fa_memzero(res->data, (size_t)res->len);
    ctx_destroy(&ctx);
    if (wr != 0) {
        fir_wipe_and_unlink_async_safe(out_file);
        rmdir(out_dir);
        out_file[0] = '\0';
        out_dir[0] = '\0';
        g_active_j9_tmp[0] = '\0';
        g_active_j9_dir[0] = '\0';
        return -1;
    }
    return 1;
}

static int fir_is_valid_hex16(const char *s) {
    if (!s || strlen(s) != 16u) return 0;
    for (size_t i = 0; i < 16u; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
            return 0;
        }
    }
    return 1;
}

static int fir_valid_totp_6digits(const char *s) {
    if (!s || strlen(s) != 6) return 0;
    for (int i = 0; i < 6; i++) {
        if (s[i] < '0' || s[i] > '9') return 0;
    }
    return 1;
}

static void fir_apply_compiler_domain_seed32(const uint8_t raw_seed32[32],
                                             int standard_domain,
                                             uint8_t out_seed32[32]) {
#if FIR_FORGE_PROFILE_ACTIVE
    if (!standard_domain) {
        uint8_t baked_salt[32];
        const uint64_t fs[4] = {
            (uint64_t)FIR_FORGE_SALT_0,
            (uint64_t)FIR_FORGE_SALT_1,
            (uint64_t)FIR_FORGE_SALT_2,
            (uint64_t)FIR_FORGE_SALT_3
        };
        for (int i = 0; i < 4; i++) {
            for (int b = 0; b < 8; b++) {
                baked_salt[i * 8 + b] = (uint8_t)((fs[i] >> (b * 8)) & 0xFFu);
            }
        }
        static const uint8_t DOM[27] = "JUDECCA-COMPILER-DOMAIN-V1";
#if FIR_VARIANT_ACTIVE
        uint8_t msg[27 + 4 + 32];
        memcpy(msg, DOM, 27u);
        msg[27] = (uint8_t)(((uint32_t)(FIR_VAR_MAGIC_SEAL) >> 24) & 0xFFu);
        msg[28] = (uint8_t)(((uint32_t)(FIR_VAR_MAGIC_SEAL) >> 16) & 0xFFu);
        msg[29] = (uint8_t)(((uint32_t)(FIR_VAR_MAGIC_SEAL) >> 8) & 0xFFu);
        msg[30] = (uint8_t)((uint32_t)(FIR_VAR_MAGIC_SEAL) & 0xFFu);
        memcpy(msg + 31u, raw_seed32, 32u);
        fir_2fa_hmac_sha256(baked_salt, 32u, msg, sizeof(msg), out_seed32);
#else
        uint8_t msg[27 + 32];
        memcpy(msg, DOM, 27u); /* includes trailing NUL byte */
        memcpy(msg + 27u, raw_seed32, 32u);
        fir_2fa_hmac_sha256(baked_salt, 32u, msg, sizeof(msg), out_seed32);
#endif
        fir_2fa_memzero(baked_salt, sizeof(baked_salt));
        fir_2fa_memzero(msg, sizeof(msg));
        return;
    }
#else
    (void)standard_domain;
#endif
    if (out_seed32 != raw_seed32) {
        memcpy(out_seed32, raw_seed32, 32u);
    }
}

static int fir_apply_compiler_domain_hex64(const char *raw_hex64,
                                           int standard_domain,
                                           char out_hex64[65]) {
    if (!raw_hex64 || !out_hex64) return -1;
#if FIR_FORGE_PROFILE_ACTIVE
    if (!standard_domain) {
        uint8_t raw32[32];
        uint8_t eff32[32];
        if (parse_seed32_hex(raw_hex64, raw32) != 0) {
            fir_2fa_memzero(raw32, sizeof(raw32));
            return -1;
        }
        fir_apply_compiler_domain_seed32(raw32, 0, eff32);
        fir_2fa_memzero(raw32, sizeof(raw32));
        static const char HEX[] = "0123456789abcdef";
        for (int i = 0; i < 32; i++) {
            out_hex64[i * 2]     = HEX[(eff32[i] >> 4) & 0xFu];
            out_hex64[i * 2 + 1] = HEX[eff32[i] & 0xFu];
        }
        out_hex64[64] = '\0';
        fir_2fa_memzero(eff32, sizeof(eff32));
        return 0;
    }
#else
    (void)standard_domain;
#endif
    size_t len = strlen(raw_hex64);
    if (len != 64u) return -1;
    memcpy(out_hex64, raw_hex64, 65u);
    return 0;
}

static void print_usage(FILE *out, const char *prog) {
    fprintf(out,
        "Usage:\n"
        "  %s compile-unit <in.jud> <out.o>\n"
        "  %s compile-program <in> <out.o>\n"
        "  %s compile-self <compiler-self-dir> <out-dir> [--driver-obj <driver.o> --out-exe <exe>]\n"
        "  %s compile-modules <out-dir> <out.o> <mod1.jud> [mod2.jud ...]\n"
        "  %s normalize <in> <out.jud>\n"
        "  %s transpile <in> <jud|j9|ghost> <out>\n"
        "  %s forge-seal <real> <decoy> <seed64hex> <out.j9> [--standard-domain]\n"
        "  %s forge-unseal <sealed.j9> <seed64hex> <out> [--standard-domain]\n"
        "  %s forge-bind <in> <out> --seed <64-hex> [--standard-domain]\n"
        "  %s forge-unbind <in> <out> --seed <64-hex> [--standard-domain]\n"
        "  %s forge-2fa-init <vault_path> --pin <pin> [--label <name>]\n"
        "  %s build <in> [--with-stdlib] [--function <name>] [--print-result] [--seed <64-hex>] [--enc-strings] [--shield=max] [--vm-fast] [--wrap-every-op] [--anti-step] [--strict-secret-entropy] [--fir-only <fn1,fn2,...> | --fir-exclude <fn1,fn2,...>] -o <out>\n"
        "  %s build <in> -o <out> --fir [--with-stdlib] [--print-result] [--vm-fast] [--wrap-every-op] [--anti-step] [--strict-secret-entropy] [--fir-only <fn1,fn2,...> | --fir-exclude <fn1,fn2,...>] [--external-key [--key-out <path>]] [--fir-lease <host:port> --server-pub-hex <64-hex> --fir-key-hex <64-hex> [--lease-bundle-out <path.firbin>]] [--fir-enclave [<host:port>] [--server-pub-hex <64-hex>] --enclave-out <path.firsrv> [--enclave-export <fn1,fn2,...>] [--enclave-sign-key-hex <64-hex>] [--key-out <path>]] [--target linux-x86_64|windows-x86_64|aarch64-linux|aarch64-macos|wasm32] [--web-out <dir>] [--wasm-bundle-out <path.firwasm>] [--2fa-local <vault> --pin <pin> --totp <6-digit> | --2fa-discord <host:port>] [--enc-strings] [--shield=max]\n"
        "  %s run <in> [--with-stdlib] [--function <name>] [--print-result] [--seed <64-hex>] [--shield=max] [--vm-fast] [--wrap-every-op] [--anti-step] [--strict-secret-entropy] [--fir-only <fn,...> | --fir-exclude <fn,...>]\n"
        "  %s stdlib-table <seed-hex>\n"
        "  %s firl-keygen\n"
        "  %s firl-serve --bind <addr:port> [--key-hex <64-hex>] [--server-key-hex <64-hex>] (--user-token <tok@bin_id> | --user-tokens-file <path>) [--allow-unbound-tokens] [--allow-fn <u32> (restrict RPC to listed fn_id(s), intersection with public exports)] [--lease-bundle <file.firbin>] [--lease-dir <dir>] [--allow-static-key-lease] [--enclave <file.firsrv>] [--enclave-dir <dir>] [--enclave-sign-key-hex <64-hex>] [--allow-unsigned-enclave] [--max-requests N] [--rpc-rate-limit N] [--enclave-probe-limit N]\n"
        "  %s firl-trace-watermark --bundle <app.firbin|app.firwasm> --key-hex <64-hex> [--enclave-sign-key-hex <64-hex>] [--tokens-file <path>] [--user <id1,id2,...>] <leaked_file>\n"
        "  %s check <file> [--json]\n"
        "  %s fmt <file> [-w|--write]\n"
        "  %s init <dir>\n"
        "  %s selfc build-standalone <out> [--self-dir <dir>] [--driver-c <file>] [--variant <file.jvar> | --forge-seed <64-hex|auto>] [--key-out <path>]\n"
        "  %s variant-init <out.jvar> [--name <id>] [--ext <.ext>] [--dialect auto|none] [--topology 0..3|auto] [--hash 0..2|auto] [--bc-framing 0..3|auto]\n"
        "  %s spawn-variant --out-dir <dir> [--variant <file.jvar>] [--name <id>] [--ext <.ext>] [--dialect auto|none] [--no-source-export]\n"
        "  %s migrate <in> -o <out> [--reverse] [--variant <file.jvar>]\n"
        "  %s sig-keygen --priv-out <key.ed25519> --pub-out <key.pub>\n"
        "  %s sig-sign <file> --key <key.ed25519> -o <file.sig>\n"
        "  %s sig-verify <file> <file.sig> --pub <key.pub|64-hex>\n"
        "  %s security-audit <in.jds> [--json] [--strict-secret-entropy]\n"
        "  %s pkg <init|add|remove|install|list|search|publish|register|serve|build|run> ...\n"
        "  %s lsp\n"
        "  %s gui [--web] [--port <port>] [--lang ko|en|ja]\n"
        "  %s wizard\n"
        "  %s --help | -h | help\n"
        "  %s --version\n",
        prog, prog, prog, prog, prog, prog, prog, prog,
        prog, prog, prog, prog, prog, prog, prog, prog,
        prog, prog, prog, prog, prog, prog, prog, prog, prog, prog, prog,
        prog, prog, prog, prog, prog, prog, prog, prog);
}

int main(int argc, char **argv) {
    atexit(fir_driver_atexit_cleanup);
    {
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = fir_driver_signal_cleanup;
        sigemptyset(&sa.sa_mask);
        (void)sigaction(SIGINT, &sa, NULL);
        (void)sigaction(SIGTERM, &sa, NULL);
    }
    const char *prog = (argc > 0 && argv && argv[0]) ? argv[0] : FIR_VAR_NAME;
    if (argc < 2) {
        if (isatty(STDIN_FILENO) && isatty(STDOUT_FILENO)) {
            return fir_cmd_wizard(prog);
        }
        print_usage(stderr, prog);
        return 2;
    }
    if (strcmp(argv[1], "--help") == 0 ||
        strcmp(argv[1], "-h") == 0 ||
        strcmp(argv[1], "help") == 0) {
        print_usage(stdout, prog);
        return 0;
    }
    if (strcmp(argv[1], "styx") == 0 || strcmp(argv[1], "pkg") == 0) {
        return cmd_pkg(argc, argv);
    }
    if (strcmp(argv[1], "lsp") == 0) {
        return cmd_lsp(argc, argv);
    }
    if (strcmp(argv[1], "sig-keygen") == 0) {
        return cmd_sig_keygen(argc, argv);
    }
    if (strcmp(argv[1], "sig-sign") == 0) {
        return cmd_sig_sign(argc, argv);
    }
    if (strcmp(argv[1], "sig-verify") == 0) {
        return cmd_sig_verify(argc, argv);
    }
    if (strcmp(argv[1], "security-audit") == 0 || strcmp(argv[1], "audit") == 0) {
        const char *in_p = NULL;
        int json_m = 0;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) {
                json_m = 1;
            } else if (strcmp(argv[i], "--strict-secret-entropy") == 0) {
                g_fir_strict_secret_entropy = 1;
            } else if (argv[i][0] == '-') {
                fprintf(stderr, "unknown option for security-audit: %s\n", argv[i]);
                g_fir_strict_secret_entropy = 0;
                return 2;
            } else if (!in_p) {
                in_p = argv[i];
            } else {
                fprintf(stderr, "unexpected argument for security-audit: %s\n", argv[i]);
                g_fir_strict_secret_entropy = 0;
                return 2;
            }
        }
        if (!in_p) {
            fprintf(stderr, "usage: %s security-audit <in.jds> [--json] [--strict-secret-entropy]\n", prog);
            g_fir_strict_secret_entropy = 0;
            return 2;
        }
        int arc = fir_surface_security_audit(in_p, json_m);
        g_fir_strict_secret_entropy = 0;
        return arc;
    }
    {
        int cli_rc = dispatch_cli_tools(argc, argv);
        if (cli_rc >= 0) return cli_rc;
    }
    if (strcmp(argv[1], "compile-unit") == 0 && argc == 4) {
        return cmd_compile_single((void *)judecca_fn_compile_unit_symbol_object, argv[2], argv[3], 0);
    }
    if (strcmp(argv[1], "compile-program") == 0 && argc == 4) {
        return cmd_compile_single((void *)judecca_fn_compile_program_symbol_object, argv[2], argv[3], 1);
    }
    if (strcmp(argv[1], "normalize") == 0 && argc == 4) {
        return cmd_normalize(argv[2], argv[3]);
    }
    if (strcmp(argv[1], "transpile") == 0 && argc == 5) {
        return cmd_transpile(argv[2], argv[3], argv[4]);
    }
    if (strcmp(argv[1], "forge-seal") == 0 && argc >= 5) {
        char sbuf[128];
        char eff_sbuf[65];
        memset(sbuf, 0, sizeof(sbuf));
        memset(eff_sbuf, 0, sizeof(eff_sbuf));
        int have_seed_flag = 0;
        int seed_overflow = 0;
        int std_dom = 0;
        char *pos_args[4];
        int n_pos = 0;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--standard-domain") == 0) {
                std_dom = 1;
            } else if (strcmp(argv[i], "--seed") == 0) {
                if (i + 1 >= argc) {
                    fir_2fa_memzero(sbuf, sizeof(sbuf));
                    fprintf(stderr, "error: --seed requires a 64-hex argument\n");
                    return 2;
                }
                char *sarg = argv[++i];
                size_t slen = strlen(sarg);
                if (slen < sizeof(sbuf)) {
                    memcpy(sbuf, sarg, slen + 1u);
                    seed_overflow = 0;
                } else {
                    sbuf[0] = '\0';
                    seed_overflow = 1;
                }
                fir_2fa_memzero(sarg, slen);
                have_seed_flag = 1;
            } else if (argv[i][0] == '-') {
                fir_2fa_memzero(sbuf, sizeof(sbuf));
                fprintf(stderr, "unknown forge-seal option: %s\n", argv[i]);
                return 2;
            } else if (n_pos < 4) {
                pos_args[n_pos++] = argv[i];
            } else {
                fir_2fa_memzero(sbuf, sizeof(sbuf));
                fprintf(stderr, "unexpected forge-seal argument: %s\n", argv[i]);
                return 2;
            }
        }
        const char *real_p = NULL, *decoy_p = NULL, *out_p = NULL;
        if (have_seed_flag && n_pos == 3) {
            real_p = pos_args[0];
            decoy_p = pos_args[1];
            out_p = pos_args[2];
        } else if (!have_seed_flag && n_pos == 4) {
            real_p = pos_args[0];
            decoy_p = pos_args[1];
            size_t slen = strlen(pos_args[2]);
            if (slen < sizeof(sbuf)) {
                memcpy(sbuf, pos_args[2], slen + 1u);
            } else {
                seed_overflow = 1;
            }
            fir_2fa_memzero(pos_args[2], slen);
            out_p = pos_args[3];
        } else {
            fir_2fa_memzero(sbuf, sizeof(sbuf));
            fprintf(stderr, "usage: %s forge-seal <real> <decoy> <seed64hex> <out.j9> [--standard-domain]\n", prog);
            return 2;
        }
        if (seed_overflow || fir_apply_compiler_domain_hex64(sbuf, std_dom, eff_sbuf) != 0) {
            fir_2fa_memzero(sbuf, sizeof(sbuf));
            fir_2fa_memzero(eff_sbuf, sizeof(eff_sbuf));
            fprintf(stderr, "invalid 64-char hex seed\n");
            return 2;
        }
        fir_2fa_memzero(sbuf, sizeof(sbuf));
        int rc = cmd_forge_seal(real_p, decoy_p, eff_sbuf, out_p);
        fir_2fa_memzero(eff_sbuf, sizeof(eff_sbuf));
        return rc;
    }
    if (strcmp(argv[1], "forge-unseal") == 0 && argc >= 4) {
        char sbuf[128];
        char eff_sbuf[65];
        memset(sbuf, 0, sizeof(sbuf));
        memset(eff_sbuf, 0, sizeof(eff_sbuf));
        int have_seed_flag = 0;
        int seed_overflow = 0;
        int std_dom = 0;
        char *pos_args[3];
        int n_pos = 0;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--standard-domain") == 0) {
                std_dom = 1;
            } else if (strcmp(argv[i], "--seed") == 0) {
                if (i + 1 >= argc) {
                    fir_2fa_memzero(sbuf, sizeof(sbuf));
                    fprintf(stderr, "error: --seed requires a 64-hex argument\n");
                    return 2;
                }
                char *sarg = argv[++i];
                size_t slen = strlen(sarg);
                if (slen < sizeof(sbuf)) {
                    memcpy(sbuf, sarg, slen + 1u);
                    seed_overflow = 0;
                } else {
                    sbuf[0] = '\0';
                    seed_overflow = 1;
                }
                fir_2fa_memzero(sarg, slen);
                have_seed_flag = 1;
            } else if (argv[i][0] == '-') {
                fir_2fa_memzero(sbuf, sizeof(sbuf));
                fprintf(stderr, "unknown forge-unseal option: %s\n", argv[i]);
                return 2;
            } else if (n_pos < 3) {
                pos_args[n_pos++] = argv[i];
            } else {
                fir_2fa_memzero(sbuf, sizeof(sbuf));
                fprintf(stderr, "unexpected forge-unseal argument: %s\n", argv[i]);
                return 2;
            }
        }
        const char *sealed_p = NULL, *out_p = NULL;
        if (have_seed_flag && n_pos == 2) {
            sealed_p = pos_args[0];
            out_p = pos_args[1];
        } else if (!have_seed_flag && n_pos == 3) {
            sealed_p = pos_args[0];
            size_t slen = strlen(pos_args[1]);
            if (slen < sizeof(sbuf)) {
                memcpy(sbuf, pos_args[1], slen + 1u);
            } else {
                seed_overflow = 1;
            }
            fir_2fa_memzero(pos_args[1], slen);
            out_p = pos_args[2];
        } else {
            fir_2fa_memzero(sbuf, sizeof(sbuf));
            fprintf(stderr, "usage: %s forge-unseal <sealed.j9> <seed64hex> <out> [--standard-domain]\n", prog);
            return 2;
        }
        if (seed_overflow || fir_apply_compiler_domain_hex64(sbuf, std_dom, eff_sbuf) != 0) {
            fir_2fa_memzero(sbuf, sizeof(sbuf));
            fir_2fa_memzero(eff_sbuf, sizeof(eff_sbuf));
            fprintf(stderr, "invalid 64-char hex seed\n");
            return 2;
        }
        fir_2fa_memzero(sbuf, sizeof(sbuf));
        int rc = cmd_forge_unseal(sealed_p, eff_sbuf, out_p);
        fir_2fa_memzero(eff_sbuf, sizeof(eff_sbuf));
        return rc;
    }
    const char *embed_note_text = NULL;
    const char *embed_note_file = NULL;
    const char *sym_dict_file = NULL;
    const char *embed_web_out = NULL;
    const char *embed_out_path = NULL;
    const char *tfa_vault = NULL;
    const char *tfa_pin = NULL;
    const char *tfa_totp_str = NULL;
    const char *tfa_discord = NULL;
    const char *seed_str_opt = NULL;
    int seed_from_env = 0;
    int standard_domain = 0;
    int tfa_timeout = 60;
    uint64_t resolved_isa_seed = 0;
    int has_resolved_isa_seed = 0;
    char tfa_pin_buf[256];
    char tfa_totp_buf[64];
    char cli_seed_buf[128];
    char cli_fir_key_buf[256];
    char cli_enclave_sign_key_buf[256];
    int cli_secret_overflow = 0;
    memset(tfa_pin_buf, 0, sizeof(tfa_pin_buf));
    memset(tfa_totp_buf, 0, sizeof(tfa_totp_buf));
    memset(cli_seed_buf, 0, sizeof(cli_seed_buf));
    memset(cli_fir_key_buf, 0, sizeof(cli_fir_key_buf));
    memset(cli_enclave_sign_key_buf, 0, sizeof(cli_enclave_sign_key_buf));
    char sym_dict_tmp[512];
    char fbind_tmp[512];
    char fbind_dir[512];
    char j9_tmp[512];
    char j9_dir[512];
    char tfa_seed_hex[128];
    sym_dict_tmp[0] = '\0';
    fbind_tmp[0] = '\0';
    fbind_dir[0] = '\0';
    j9_tmp[0] = '\0';
    j9_dir[0] = '\0';
    tfa_seed_hex[0] = '\0';
    char *filtered_argv[128];
    int is_build_or_run_cmd = (strcmp(argv[1], "build") == 0 || strcmp(argv[1], "run") == 0);
    if (is_build_or_run_cmd && argc >= 128) {
        fprintf(stderr, "error: too many arguments\n");
        return 2;
    }
    if (is_build_or_run_cmd && argc < 128) {
        int fa = 0;
        int input_arg_idx = -1;
        filtered_argv[fa++] = argv[0];
        filtered_argv[fa++] = argv[1];
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--embed-note") == 0 && i + 1 < argc) {
                embed_note_text = argv[++i];
            } else if (strcmp(argv[i], "--embed-note-file") == 0 && i + 1 < argc) {
                embed_note_file = argv[++i];
            } else if (strcmp(argv[i], "--sym-dict") == 0 && i + 1 < argc) {
                sym_dict_file = argv[++i];
            } else if (strcmp(argv[i], "--standard-domain") == 0) {
                standard_domain = 1;
            } else if (strcmp(argv[i], "--compat-jds") == 0) {
                g_fir_compat_jds = 1;
            } else if (strcmp(argv[i], "--enc-strings") == 0) {
                g_fir_enc_strings_on = 1;
            } else if (strcmp(argv[i], "--shield=max") == 0 || strcmp(argv[i], "--shield=stealth") == 0) {
                g_fir_enc_strings_on = 1;
                g_fir_shield_guard_on = 1;
            } else if (strcmp(argv[i], "--vm-fast") == 0) {
                g_fir_vm_fast_on = 1;
            } else if (strcmp(argv[i], "--wrap-every-op") == 0) {
                g_fir_wrap_every_op_on = 1;
            } else if (strcmp(argv[i], "--anti-step") == 0) {
                g_fir_anti_step = 1;
            } else if (strcmp(argv[i], "--strict-secret-entropy") == 0) {
                g_fir_strict_secret_entropy = 1;
            } else if (strcmp(argv[i], "--fir-only") == 0 || strncmp(argv[i], "--fir-only=", 11) == 0) {
                const char *val = (argv[i][10] == '=') ? (argv[i] + 11) : ((i + 1 < argc) ? argv[++i] : NULL);
                if (!val || val[0] == '\0') {
                    fprintf(stderr, "error: --fir-only requires a comma-separated function list\n");
                    return 2;
                }
                if (g_fir_only_csv) {
                    fprintf(stderr, "error: duplicate --fir-only\n");
                    return 2;
                }
                g_fir_only_csv = val;
            } else if (strcmp(argv[i], "--fir-exclude") == 0 || strncmp(argv[i], "--fir-exclude=", 14) == 0) {
                const char *val = (argv[i][13] == '=') ? (argv[i] + 14) : ((i + 1 < argc) ? argv[++i] : NULL);
                if (!val || val[0] == '\0') {
                    fprintf(stderr, "error: --fir-exclude requires a comma-separated function list\n");
                    return 2;
                }
                if (g_fir_exclude_csv) {
                    fprintf(stderr, "error: duplicate --fir-exclude\n");
                    return 2;
                }
                g_fir_exclude_csv = val;
            } else if (strcmp(argv[i], "--2fa-local") == 0 && i + 1 < argc) {
                tfa_vault = argv[++i];
            } else if (strcmp(argv[i], "--pin") == 0 && i + 1 < argc) {
                char *parg = argv[++i];
                size_t plen = strlen(parg);
                if (plen < sizeof(tfa_pin_buf)) {
                    memcpy(tfa_pin_buf, parg, plen + 1u);
                } else {
                    cli_secret_overflow = 1;
                }
                fir_2fa_memzero(parg, plen);
                tfa_pin = tfa_pin_buf;
            } else if (strcmp(argv[i], "--totp") == 0 && i + 1 < argc) {
                char *targ = argv[++i];
                size_t tlen = strlen(targ);
                if (tlen < sizeof(tfa_totp_buf)) {
                    memcpy(tfa_totp_buf, targ, tlen + 1u);
                } else {
                    cli_secret_overflow = 1;
                }
                fir_2fa_memzero(targ, tlen);
                tfa_totp_str = tfa_totp_buf;
            } else if (strcmp(argv[i], "--2fa-discord") == 0 && i + 1 < argc) {
                tfa_discord = argv[++i];
            } else if (strcmp(argv[i], "--2fa-timeout") == 0 && i + 1 < argc) {
                tfa_timeout = atoi(argv[++i]);
                if (tfa_timeout < 5) tfa_timeout = 5;
            } else if (strcmp(argv[i], "--seed") == 0) {
                if (i + 1 >= argc) {
                    fir_2fa_memzero(tfa_pin_buf, sizeof(tfa_pin_buf));
                    fir_2fa_memzero(tfa_totp_buf, sizeof(tfa_totp_buf));
                    fir_2fa_memzero(cli_seed_buf, sizeof(cli_seed_buf));
                    fir_2fa_memzero(cli_fir_key_buf, sizeof(cli_fir_key_buf));
                    fir_2fa_memzero(cli_enclave_sign_key_buf, sizeof(cli_enclave_sign_key_buf));
                    fprintf(stderr, "error: --seed requires a 64-hex argument\n");
                    return 2;
                }
                char *sarg = argv[++i];
                size_t slen = strlen(sarg);
                if (slen < sizeof(cli_seed_buf)) {
                    memcpy(cli_seed_buf, sarg, slen + 1u);
                } else {
                    cli_secret_overflow = 1;
                }
                fir_2fa_memzero(sarg, slen);
                seed_str_opt = cli_seed_buf;
            } else if ((strcmp(argv[i], "--fir-key-hex") == 0 || strcmp(argv[i], "--key-hex") == 0) && i + 1 < argc) {
                char *flag_arg = argv[i++];
                char *karg = argv[i];
                size_t klen = strlen(karg);
                if (klen < sizeof(cli_fir_key_buf)) {
                    memcpy(cli_fir_key_buf, karg, klen + 1u);
                } else {
                    cli_secret_overflow = 1;
                }
                fir_2fa_memzero(karg, klen);
                filtered_argv[fa++] = flag_arg;
                filtered_argv[fa++] = cli_fir_key_buf;
            } else if (strcmp(argv[i], "--enclave-sign-key-hex") == 0 && i + 1 < argc) {
                char *flag_arg = argv[i++];
                char *karg = argv[i];
                size_t klen = strlen(karg);
                if (klen < sizeof(cli_enclave_sign_key_buf)) {
                    memcpy(cli_enclave_sign_key_buf, karg, klen + 1u);
                } else {
                    cli_secret_overflow = 1;
                }
                fir_2fa_memzero(karg, klen);
                filtered_argv[fa++] = flag_arg;
                filtered_argv[fa++] = cli_enclave_sign_key_buf;
            } else {
                if ((strcmp(argv[i], "-o") == 0 || strcmp(argv[i], "--output") == 0) && i + 1 < argc) {
                    embed_out_path = argv[i + 1];
                    filtered_argv[fa++] = argv[i++];
                    filtered_argv[fa++] = argv[i];
                    continue;
                } else if (strcmp(argv[i], "--web-out") == 0 && i + 1 < argc) {
                    embed_web_out = argv[i + 1];
                    filtered_argv[fa++] = argv[i++];
                    filtered_argv[fa++] = argv[i];
                    continue;
                } else if (strcmp(argv[i], "--fir-enclave") == 0) {
                    filtered_argv[fa++] = argv[i];
                    if (i + 1 < argc && argv[i + 1][0] != '-' && strchr(argv[i + 1], ':') != NULL) {
                        filtered_argv[fa++] = argv[++i];
                    }
                    continue;
                } else if ((strcmp(argv[i], "--target") == 0 || strcmp(argv[i], "--function") == 0 ||
                            strcmp(argv[i], "--fir-lease") == 0 || strcmp(argv[i], "--key-out") == 0 ||
                            strcmp(argv[i], "--lease-bundle-out") == 0 || strcmp(argv[i], "--wasm-bundle-out") == 0 ||
                            strcmp(argv[i], "--server-pub-hex") == 0 || strcmp(argv[i], "--enclave-out") == 0 ||
                            strcmp(argv[i], "--enclave-export") == 0) &&
                           i + 1 < argc) {
                    filtered_argv[fa++] = argv[i++];
                    filtered_argv[fa++] = argv[i];
                    continue;
                }
                if (argv[i][0] != '-' && input_arg_idx < 0) input_arg_idx = fa;
                filtered_argv[fa++] = argv[i];
            }
        }
        if (cli_secret_overflow) {
            fir_2fa_memzero(tfa_pin_buf, sizeof(tfa_pin_buf));
            fir_2fa_memzero(tfa_totp_buf, sizeof(tfa_totp_buf));
            fir_2fa_memzero(cli_seed_buf, sizeof(cli_seed_buf));
            fir_2fa_memzero(cli_fir_key_buf, sizeof(cli_fir_key_buf));
            fir_2fa_memzero(cli_enclave_sign_key_buf, sizeof(cli_enclave_sign_key_buf));
            fprintf(stderr, "error: CLI secret argument exceeds maximum length\n");
            return 2;
        }
        if (tfa_vault && tfa_discord) {
            fir_2fa_memzero(tfa_pin_buf, sizeof(tfa_pin_buf));
            fir_2fa_memzero(tfa_totp_buf, sizeof(tfa_totp_buf));
            fir_2fa_memzero(cli_seed_buf, sizeof(cli_seed_buf));
            fir_2fa_memzero(cli_fir_key_buf, sizeof(cli_fir_key_buf));
            fir_2fa_memzero(cli_enclave_sign_key_buf, sizeof(cli_enclave_sign_key_buf));
            fprintf(stderr, "error: --2fa-local and --2fa-discord cannot be used together\n");
            return 2;
        }
        if (!seed_str_opt && !tfa_vault && !tfa_discord) {
            const char *env_seed = getenv("JUDECCA_FORGE_SEED");
            if (!env_seed || !env_seed[0]) {
                env_seed = getenv("FIR_SEED");
            }
            if (env_seed && env_seed[0]) {
                seed_str_opt = env_seed;
                seed_from_env = 1;
            }
        }
        int is_fbound = (input_arg_idx >= 2) ? fir_file_is_forge_bound_hdr(filtered_argv[input_arg_idx]) : 0;
        if (is_fbound && !seed_str_opt && !tfa_vault && !tfa_discord) {
            fir_2fa_memzero(tfa_pin_buf, sizeof(tfa_pin_buf));
            fir_2fa_memzero(tfa_totp_buf, sizeof(tfa_totp_buf));
            fir_2fa_memzero(cli_seed_buf, sizeof(cli_seed_buf));
            fir_2fa_memzero(cli_fir_key_buf, sizeof(cli_fir_key_buf));
            fir_2fa_memzero(cli_enclave_sign_key_buf, sizeof(cli_enclave_sign_key_buf));
            fprintf(stderr, "error: input is @judecca-forge-bound; supply --seed, --2fa-local, or --2fa-discord\n");
            return 1;
        }
        if (seed_str_opt) {
            int ok64 = fir_2fa_is_valid_hex64(seed_str_opt);
            int ok16 = (!is_fbound && !seed_from_env && fir_is_valid_hex16(seed_str_opt));
            if (!ok64 && !ok16) {
                fir_2fa_memzero(tfa_pin_buf, sizeof(tfa_pin_buf));
                fir_2fa_memzero(tfa_totp_buf, sizeof(tfa_totp_buf));
                fir_2fa_memzero(cli_seed_buf, sizeof(cli_seed_buf));
                fir_2fa_memzero(cli_fir_key_buf, sizeof(cli_fir_key_buf));
                fir_2fa_memzero(cli_enclave_sign_key_buf, sizeof(cli_enclave_sign_key_buf));
                fprintf(stderr, "error: --seed / JUDECCA_FORGE_SEED must be 64 hex characters\n");
                return 2;
            }
        }
        if (tfa_vault) {
            if (!tfa_pin || !tfa_pin[0]) {
                tfa_pin = getenv("JUDECCA_2FA_PIN");
            }
            if (!tfa_pin || !tfa_pin[0] || !tfa_totp_str) {
                fir_2fa_memzero(tfa_pin_buf, sizeof(tfa_pin_buf));
                fir_2fa_memzero(tfa_totp_buf, sizeof(tfa_totp_buf));
                fir_2fa_memzero(cli_seed_buf, sizeof(cli_seed_buf));
                fir_2fa_memzero(cli_fir_key_buf, sizeof(cli_fir_key_buf));
                fir_2fa_memzero(cli_enclave_sign_key_buf, sizeof(cli_enclave_sign_key_buf));
                fprintf(stderr, "error: --2fa-local requires --pin <pin> (or JUDECCA_2FA_PIN) --totp <6-digit>\n");
                return 1;
            }
            if (!fir_valid_totp_6digits(tfa_totp_str)) {
                fir_2fa_memzero(tfa_pin_buf, sizeof(tfa_pin_buf));
                fir_2fa_memzero(tfa_totp_buf, sizeof(tfa_totp_buf));
                fir_2fa_memzero(cli_seed_buf, sizeof(cli_seed_buf));
                fir_2fa_memzero(cli_fir_key_buf, sizeof(cli_fir_key_buf));
                fir_2fa_memzero(cli_enclave_sign_key_buf, sizeof(cli_enclave_sign_key_buf));
                fprintf(stderr, "error: --totp must be exactly 6 ASCII digits\n");
                return 1;
            }
            uint32_t code = (uint32_t)strtoul(tfa_totp_str, NULL, 10);
            fir_2fa_memzero(tfa_totp_buf, sizeof(tfa_totp_buf));
            int urc = fir_2fa_unlock_local(tfa_vault, tfa_pin, code, (uint64_t)time(NULL),
                                           tfa_seed_hex, sizeof(tfa_seed_hex));
            fir_2fa_memzero(tfa_pin_buf, sizeof(tfa_pin_buf));
            if (urc != 0) {
                fir_2fa_memzero(tfa_seed_hex, sizeof(tfa_seed_hex));
                fir_2fa_memzero(cli_seed_buf, sizeof(cli_seed_buf));
                fir_2fa_memzero(cli_fir_key_buf, sizeof(cli_fir_key_buf));
                fir_2fa_memzero(cli_enclave_sign_key_buf, sizeof(cli_enclave_sign_key_buf));
                fprintf(stderr, "error: local 2FA verification failed (invalid PIN or TOTP)\n");
                return 1;
            }
            seed_str_opt = tfa_seed_hex;
        }
        fir_2fa_memzero(tfa_pin_buf, sizeof(tfa_pin_buf));
        fir_2fa_memzero(tfa_totp_buf, sizeof(tfa_totp_buf));
        if (tfa_discord) {
            const char *lbl = (input_arg_idx >= 2) ? filtered_argv[input_arg_idx] : "judecca";
            if (fir_2fa_request_discord(tfa_discord, lbl, tfa_seed_hex, sizeof(tfa_seed_hex), tfa_timeout) != 0) {
                fir_2fa_memzero(tfa_seed_hex, sizeof(tfa_seed_hex));
                fir_2fa_memzero(cli_seed_buf, sizeof(cli_seed_buf));
                fir_2fa_memzero(cli_fir_key_buf, sizeof(cli_fir_key_buf));
                fir_2fa_memzero(cli_enclave_sign_key_buf, sizeof(cli_enclave_sign_key_buf));
                fprintf(stderr, "error: Discord 2FA approval denied or timed out\n");
                return 1;
            }
            seed_str_opt = tfa_seed_hex;
        }
        if (is_fbound && (!seed_str_opt || !seed_str_opt[0])) {
            fir_2fa_memzero(tfa_seed_hex, sizeof(tfa_seed_hex));
            fir_2fa_memzero(cli_seed_buf, sizeof(cli_seed_buf));
            fir_2fa_memzero(cli_fir_key_buf, sizeof(cli_fir_key_buf));
            fir_2fa_memzero(cli_enclave_sign_key_buf, sizeof(cli_enclave_sign_key_buf));
            fprintf(stderr, "error: input is @judecca-forge-bound; supply --seed, --2fa-local, or --2fa-discord\n");
            return 1;
        }
        char eff_seed_hex[65];
        memset(eff_seed_hex, 0, sizeof(eff_seed_hex));
        int have_eff_hex64 = 0;
        {
            uint8_t raw_seed32[32];
            uint8_t active_seed32[32];
            memset(raw_seed32, 0, sizeof(raw_seed32));
            memset(active_seed32, 0, sizeof(active_seed32));
            if (seed_str_opt && seed_str_opt[0] && fir_2fa_is_valid_hex64(seed_str_opt)) {
                if (parse_seed32_hex(seed_str_opt, raw_seed32) == 0) {
                    fir_apply_compiler_domain_seed32(raw_seed32, standard_domain, active_seed32);
                    fir_2fa_memzero(raw_seed32, sizeof(raw_seed32));
                    memcpy(g_fir_shield_seed, active_seed32, 32u);
                    g_fir_shield_seed_set = 1;
                    if (fir_apply_compiler_domain_hex64(seed_str_opt, standard_domain, eff_seed_hex) == 0) {
                        have_eff_hex64 = 1;
                    }
                }
            }
            if (input_arg_idx >= 2) {
                int j9_rc = fir_j9_unseal_to_temp(filtered_argv[input_arg_idx], active_seed32,
                                                  j9_tmp, sizeof(j9_tmp),
                                                  j9_dir, sizeof(j9_dir));
                fir_2fa_memzero(active_seed32, sizeof(active_seed32));
                if (j9_rc < 0) {
                    fir_2fa_memzero(eff_seed_hex, sizeof(eff_seed_hex));
                    fir_2fa_memzero(tfa_seed_hex, sizeof(tfa_seed_hex));
                    fir_2fa_memzero(cli_seed_buf, sizeof(cli_seed_buf));
                    fir_2fa_memzero(cli_fir_key_buf, sizeof(cli_fir_key_buf));
                    fir_2fa_memzero(cli_enclave_sign_key_buf, sizeof(cli_enclave_sign_key_buf));
                    fir_cleanup_tmp_file_and_dir(j9_tmp);
                    return 1;
                }
                if (j9_rc == 1) {
                    filtered_argv[input_arg_idx] = j9_tmp;
                }
            } else {
                fir_2fa_memzero(active_seed32, sizeof(active_seed32));
            }
        }
        if (seed_str_opt && seed_str_opt[0]) {
            const char *eff_str = have_eff_hex64 ? eff_seed_hex : seed_str_opt;
            snprintf(g_fir_wasm_forge_seed, sizeof(g_fir_wasm_forge_seed), "%s", eff_str);
            if (have_eff_hex64) {
                resolved_isa_seed = fir_forge_derive_fp(eff_seed_hex);
                has_resolved_isa_seed = 1;
                if (input_arg_idx >= 2) {
                    int ub = fir_forge_unbind_to_temp_auto(filtered_argv[input_arg_idx], eff_seed_hex,
                                                           fbind_tmp, sizeof(fbind_tmp),
                                                           fbind_dir, sizeof(fbind_dir));
                    fir_register_active_tmp(fbind_tmp, fbind_dir,
                                            g_active_fbind_tmp, sizeof(g_active_fbind_tmp),
                                            g_active_fbind_dir, sizeof(g_active_fbind_dir));
                    if (ub < 0 || (is_fbound && ub != 1)) {
                        fir_2fa_memzero(eff_seed_hex, sizeof(eff_seed_hex));
                        fir_2fa_memzero(tfa_seed_hex, sizeof(tfa_seed_hex));
                        fir_2fa_memzero(cli_seed_buf, sizeof(cli_seed_buf));
                        fir_2fa_memzero(cli_fir_key_buf, sizeof(cli_fir_key_buf));
                        fir_2fa_memzero(cli_enclave_sign_key_buf, sizeof(cli_enclave_sign_key_buf));
                        fir_cleanup_tmp_file_and_dir(fbind_tmp);
                        fprintf(stderr, "error: forge-unbind failed\n");
                        return 1;
                    }
                    if (ub == 1) {
                        filtered_argv[input_arg_idx] = fbind_tmp;
                    }
                }
            } else {
                resolved_isa_seed = strtoull(seed_str_opt, NULL, 16);
                has_resolved_isa_seed = 1;
            }
        }
        fir_2fa_memzero(eff_seed_hex, sizeof(eff_seed_hex));
        fir_2fa_memzero(tfa_seed_hex, sizeof(tfa_seed_hex));
        fir_2fa_memzero(cli_seed_buf, sizeof(cli_seed_buf));

        if (sym_dict_file && input_arg_idx >= 2) {
            if (fir_sym_dict_rewrite_file(filtered_argv[input_arg_idx], sym_dict_file,
                                          sym_dict_tmp, sizeof(sym_dict_tmp)) != 0) {
                fir_2fa_memzero(cli_fir_key_buf, sizeof(cli_fir_key_buf));
                fir_2fa_memzero(cli_enclave_sign_key_buf, sizeof(cli_enclave_sign_key_buf));
                fir_cleanup_tmp_file_and_dir(fbind_tmp);
                fir_cleanup_tmp_file_and_dir(sym_dict_tmp);
                fprintf(stderr, "error: failed to apply --sym-dict %s\n", sym_dict_file);
                return 1;
            }
            fir_register_active_tmp(sym_dict_tmp, NULL,
                                    g_active_sym_dict_tmp, sizeof(g_active_sym_dict_tmp),
                                    g_active_sym_dict_dir, sizeof(g_active_sym_dict_dir));
            filtered_argv[input_arg_idx] = sym_dict_tmp;
        }
        filtered_argv[fa] = NULL;
        argc = fa;
        argv = filtered_argv;
        if (g_fir_only_csv && g_fir_exclude_csv) {
            fprintf(stderr, "error: --fir-only and --fir-exclude are mutually exclusive\n");
            fir_cleanup_tmp_file_and_dir(fbind_tmp);
            fir_cleanup_tmp_file_and_dir(sym_dict_tmp);
            return 2;
        }
    }
    if (strcmp(argv[1], "build") == 0 && argc >= 4) {
        int is_fir_mode = 0;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--fir") == 0 || strcmp(argv[i], "--target") == 0 ||
                strcmp(argv[i], "--fir-lease") == 0 || strcmp(argv[i], "--fir-key-hex") == 0 ||
                strcmp(argv[i], "--key-hex") == 0 || strcmp(argv[i], "--external-key") == 0 ||
                strcmp(argv[i], "--fir-enclave") == 0 || strcmp(argv[i], "--server-pub-hex") == 0 ||
                strcmp(argv[i], "--enclave-out") == 0 || strcmp(argv[i], "--enclave-export") == 0 ||
                strcmp(argv[i], "--enclave-sign-key-hex") == 0 || strcmp(argv[i], "--key-out") == 0 ||
                strcmp(argv[i], "--lease-bundle-out") == 0 || strcmp(argv[i], "--wasm-bundle-out") == 0 ||
                strcmp(argv[i], "--print-key-unsafe") == 0) {
                is_fir_mode = 1;
                break;
            }
        }
        if (is_fir_mode) {
            g_fir_driver_isa_seed = resolved_isa_seed;
            g_fir_driver_has_isa_seed = has_resolved_isa_seed;
            int frc = cmd_build_fir(argc, argv);
            g_fir_driver_isa_seed = 0;
            g_fir_driver_has_isa_seed = 0;
            fir_2fa_memzero(g_fir_wasm_forge_seed, sizeof(g_fir_wasm_forge_seed));
            fir_2fa_memzero(g_fir_shield_seed, sizeof(g_fir_shield_seed));
            g_fir_shield_seed_set = 0;
            g_fir_vm_fast_on = 0;
            g_fir_wrap_every_op_on = 0;
            g_fir_anti_step = 0;
            g_fir_strict_secret_entropy = 0;
            g_fir_only_csv = NULL;
            g_fir_exclude_csv = NULL;
            fir_2fa_memzero(cli_fir_key_buf, sizeof(cli_fir_key_buf));
            fir_2fa_memzero(cli_enclave_sign_key_buf, sizeof(cli_enclave_sign_key_buf));
            if (frc == 0 && (embed_note_text || embed_note_file)) {
                char web_wasm_path[512];
                const char *target_bin = embed_out_path;
                if (!target_bin && embed_web_out) {
                    snprintf(web_wasm_path, sizeof(web_wasm_path), "%s/app.wasm", embed_web_out);
                    target_bin = web_wasm_path;
                }
                if (target_bin) {
                    int erc = embed_note_file
                        ? fir_embed_note_from_file(target_bin, embed_note_file)
                        : fir_embed_note_into_file(target_bin, embed_note_text, strlen(embed_note_text));
                    if (erc != 0) {
                        fprintf(stderr, "error: failed to embed note into %s\n", target_bin);
                        fir_cleanup_tmp_file_and_dir(fbind_tmp);
                        fir_cleanup_tmp_file_and_dir(sym_dict_tmp);
                        return 1;
                    }
                }
            }
            fir_cleanup_tmp_file_and_dir(fbind_tmp);
            fir_cleanup_tmp_file_and_dir(sym_dict_tmp);
            return frc;
        }
    }
    fir_2fa_memzero(g_fir_wasm_forge_seed, sizeof(g_fir_wasm_forge_seed));
    fir_2fa_memzero(cli_fir_key_buf, sizeof(cli_fir_key_buf));
    fir_2fa_memzero(cli_enclave_sign_key_buf, sizeof(cli_enclave_sign_key_buf));
    if (strcmp(argv[1], "firl-web-serve") == 0 && argc >= 2) {
        return cmd_firl_web_serve(argc, argv);
    }
    if (strcmp(argv[1], "firl-keygen") == 0 && argc >= 2) {
        return cmd_firl_keygen(argc, argv);
    }
    if (strcmp(argv[1], "firl-serve") == 0 && argc >= 2) {
        return cmd_firl_serve(argc, argv);
    }
    if (strcmp(argv[1], "firl-trace-watermark") == 0 && argc >= 2) {
        return cmd_firl_trace_watermark(argc, argv);
    }
    if (strcmp(argv[1], "compile-modules") == 0 && argc >= 5) {
        return cmd_compile_modules(argv[2], argv[3], argc - 4, &argv[4]);
    }
    if (strcmp(argv[1], "compile-self") == 0 && argc >= 4) {
        const char *driver_obj = NULL;
        const char *out_exe = NULL;
        for (int i = 4; i + 1 < argc; i += 2) {
            if (strcmp(argv[i], "--driver-obj") == 0) driver_obj = argv[i + 1];
            else if (strcmp(argv[i], "--out-exe") == 0) out_exe = argv[i + 1];
            else {
                fprintf(stderr, "unknown option: %s\n", argv[i]);
                return 2;
            }
        }
        return cmd_compile_self(argv[2], argv[3], driver_obj, out_exe);
    }
    if ((strcmp(argv[1], "forge-bind") == 0 || strcmp(argv[1], "forge-unbind") == 0) && argc >= 4) {
        int do_unbind = (strcmp(argv[1], "forge-unbind") == 0);
        const char *in_p = argv[2], *out_p = argv[3];
        char fb_seed_buf[128];
        memset(fb_seed_buf, 0, sizeof(fb_seed_buf));
        int have_fb_seed = 0;
        int fb_seed_overflow = 0;
        int fb_standard_domain = 0;
        if (!in_p || !in_p[0] || in_p[0] == '-' || !out_p || !out_p[0] || out_p[0] == '-') {
            fprintf(stderr, "error: invalid file path (must not start with '-')\n");
            return 2;
        }
        for (int i = 4; i < argc; i++) {
            if (strcmp(argv[i], "--standard-domain") == 0) {
                fb_standard_domain = 1;
            } else if (strcmp(argv[i], "--seed") == 0 && i + 1 < argc) {
                char *sarg = argv[++i];
                size_t slen = strlen(sarg);
                if (slen < sizeof(fb_seed_buf)) {
                    memcpy(fb_seed_buf, sarg, slen + 1u);
                    fb_seed_overflow = 0;
                } else {
                    fb_seed_buf[0] = '\0';
                    fb_seed_overflow = 1;
                }
                fir_2fa_memzero(sarg, slen);
                have_fb_seed = 1;
            } else {
                fir_2fa_memzero(fb_seed_buf, sizeof(fb_seed_buf));
                fprintf(stderr, "unknown %s option: %s\n", argv[1], argv[i]);
                return 2;
            }
        }
        if (fb_seed_overflow) {
            fir_2fa_memzero(fb_seed_buf, sizeof(fb_seed_buf));
            fprintf(stderr, "error: --seed must be 64 hex characters\n");
            return 2;
        }
        const char *seed_hex = have_fb_seed ? fb_seed_buf : NULL;
        if (!seed_hex || !seed_hex[0]) {
            const char *env_seed = getenv("JUDECCA_FORGE_SEED");
            if (env_seed && env_seed[0]) seed_hex = env_seed;
        }
        if (!seed_hex) {
            fir_2fa_memzero(fb_seed_buf, sizeof(fb_seed_buf));
            fprintf(stderr, "usage: %s %s <in> <out> --seed <64-hex> [--standard-domain]\n", prog, argv[1]);
            return 2;
        }
        if (!fir_2fa_is_valid_hex64(seed_hex)) {
            fir_2fa_memzero(fb_seed_buf, sizeof(fb_seed_buf));
            fprintf(stderr, "error: --seed must be 64 hex characters\n");
            return 2;
        }
        char eff_fb_seed[65];
        memset(eff_fb_seed, 0, sizeof(eff_fb_seed));
        if (fir_apply_compiler_domain_hex64(seed_hex, fb_standard_domain, eff_fb_seed) != 0) {
            fir_2fa_memzero(fb_seed_buf, sizeof(fb_seed_buf));
            fir_2fa_memzero(eff_fb_seed, sizeof(eff_fb_seed));
            fprintf(stderr, "error: --seed must be 64 hex characters\n");
            return 2;
        }
        fir_2fa_memzero(fb_seed_buf, sizeof(fb_seed_buf));
        /* Compute non-secret public ID: SHA256("JUDECCA-FORGE-PUBID" || eff_fb_seed)[0..8] */
        fir_2fa_sha256_ctx pctx;
        uint8_t pdig[32];
        fir_2fa_sha256_init(&pctx);
        fir_2fa_sha256_update(&pctx, (const uint8_t *)"JUDECCA-FORGE-PUBID", 19u);
        fir_2fa_sha256_update(&pctx, (const uint8_t *)eff_fb_seed, strlen(eff_fb_seed));
        fir_2fa_sha256_final(&pctx, pdig);
        fir_2fa_memzero(&pctx, sizeof(pctx));
        uint64_t pub_id = 0;
        for (int k = 0; k < 8; k++) {
            pub_id = (pub_id << 8) | (uint64_t)pdig[k];
        }
        fir_2fa_memzero(pdig, sizeof(pdig));

        int rc = do_unbind
            ? fir_forge_unbind_file_auto(in_p, out_p, eff_fb_seed)
            : fir_forge_bind_file_v2(in_p, out_p, eff_fb_seed, NULL);
        fir_2fa_memzero(eff_fb_seed, sizeof(eff_fb_seed));
        if (rc != 0) {
            fprintf(stderr, "%s failed\n", argv[1]);
            return 1;
        }
        printf("%s OK: %s -> %s (pub_id=0x%016llx)\n", argv[1], in_p, out_p, (unsigned long long)pub_id);
        return 0;
    }
    if (strcmp(argv[1], "forge-2fa-init") == 0 && argc >= 3) {
        const char *vpath = argv[2], *label = "judecca";
        char init_pin_buf[256];
        memset(init_pin_buf, 0, sizeof(init_pin_buf));
        int have_pin = 0;
        int pin_overflow = 0;
        int print_seed = 0;
        if (!vpath || !vpath[0] || vpath[0] == '-') {
            fprintf(stderr, "error: invalid vault path (must not start with '-')\n");
            return 2;
        }
        for (int i = 3; i < argc; i++) {
            if (strcmp(argv[i], "--pin") == 0 && i + 1 < argc) {
                char *parg = argv[++i];
                size_t plen = strlen(parg);
                if (plen < sizeof(init_pin_buf)) {
                    memcpy(init_pin_buf, parg, plen + 1u);
                    pin_overflow = 0;
                } else {
                    init_pin_buf[0] = '\0';
                    pin_overflow = 1;
                }
                fir_2fa_memzero(parg, plen);
                have_pin = 1;
            } else if (strcmp(argv[i], "--label") == 0 && i + 1 < argc) {
                label = argv[++i];
            } else if (strcmp(argv[i], "--print-seed") == 0) {
                print_seed = 1;
            } else {
                fir_2fa_memzero(init_pin_buf, sizeof(init_pin_buf));
                fprintf(stderr, "unknown forge-2fa-init option: %s\n", argv[i]);
                return 2;
            }
        }
        if (pin_overflow) {
            fir_2fa_memzero(init_pin_buf, sizeof(init_pin_buf));
            fprintf(stderr, "error: --pin exceeds maximum length\n");
            return 2;
        }
        const char *pin = have_pin ? init_pin_buf : getenv("JUDECCA_2FA_PIN");
        if (!pin || !pin[0]) {
            fir_2fa_memzero(init_pin_buf, sizeof(init_pin_buf));
            fprintf(stderr, "usage: %s forge-2fa-init <vault_path> --pin <pin> [--label <name>] [--print-seed] (or JUDECCA_2FA_PIN)\n", prog);
            return 2;
        }
        char uri[512], seed_hex[128];
        int irc = fir_2fa_init_vault(vpath, label, pin, uri, sizeof(uri), seed_hex, sizeof(seed_hex));
        fir_2fa_memzero(init_pin_buf, sizeof(init_pin_buf));
        if (irc != 0) {
            fir_2fa_memzero(uri, sizeof(uri));
            fir_2fa_memzero(seed_hex, sizeof(seed_hex));
            fprintf(stderr, "forge-2fa-init failed\n");
            return 1;
        }
        if (print_seed) {
            printf("vault=%s\nuri=%s\nseed=%s\n", vpath, uri, seed_hex);
        } else {
            printf("vault=%s\nuri=%s\n", vpath, uri);
        }
        fir_2fa_memzero(uri, sizeof(uri));
        fir_2fa_memzero(seed_hex, sizeof(seed_hex));
        return 0;
    }
    if (strcmp(argv[1], "gui") == 0) {
        return fir_cmd_native_gui(argc, argv, prog);
    }
    if (strcmp(argv[1], "wizard") == 0 || strcmp(argv[1], "tui") == 0) {
        return fir_cmd_wizard(prog);
    }
    if (strcmp(argv[1], "bindgen") == 0 && argc >= 4) {
        const char *hdr = argv[2], *lib = argv[3], *out_p = NULL;
        for (int i = 4; i + 1 < argc; i++) {
            if (strcmp(argv[i], "-o") == 0 || strcmp(argv[i], "--output") == 0) out_p = argv[++i];
        }
        return fir_cmd_bindgen(hdr, lib, out_p) == 0 ? 0 : 1;
    }
    if (strcmp(argv[1], "poly-vm") == 0 && argc == 3) {
        char sbuf[128];
        size_t slen = strlen(argv[2]);
        if (slen >= sizeof(sbuf)) {
            fir_2fa_memzero(argv[2], slen);
            fprintf(stderr, "error: invalid seed\n");
            return 2;
        }
        memcpy(sbuf, argv[2], slen + 1u);
        fir_2fa_memzero(argv[2], slen);
        uint64_t fp = fir_forge_derive_fp(sbuf);
        fir_2fa_memzero(sbuf, sizeof(sbuf));
        return fir_poly_vm_print_fingerprint(fp) == 0 ? 0 : 1;
    }
    if (strcmp(argv[1], "stdlib-table") == 0 && argc == 3) {
        char sbuf[128];
        size_t slen = strlen(argv[2]);
        if (slen >= sizeof(sbuf)) {
            fir_2fa_memzero(argv[2], slen);
            fprintf(stderr, "error: invalid seed\n");
            return 2;
        }
        memcpy(sbuf, argv[2], slen + 1u);
        fir_2fa_memzero(argv[2], slen);
        int rc = cmd_stdlib_table(sbuf);
        fir_2fa_memzero(sbuf, sizeof(sbuf));
        return rc;
    }
    if ((strcmp(argv[1], "build") == 0 || strcmp(argv[1], "run") == 0) && argc >= 3) {
        int do_run = (strcmp(argv[1], "run") == 0);
        const char *in_path = NULL;
        const char *out_path = NULL;
        const char *entry_fn = NULL;
        int with_stdlib = 0;
        int print_result = 0;
        uint64_t explicit_seed = 0;
        int has_explicit_seed = 0;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--with-stdlib") == 0) {
                with_stdlib = 1;
            } else if (strcmp(argv[i], "--print-result") == 0) {
                print_result = 1;
            } else if ((strcmp(argv[i], "-o") == 0 || strcmp(argv[i], "--output") == 0) && i + 1 < argc) {
                out_path = argv[++i];
            } else if (strcmp(argv[i], "--function") == 0 && i + 1 < argc) {
                entry_fn = argv[++i];
            } else if (strcmp(argv[i], "--seed") == 0 && i + 1 < argc) {
                explicit_seed = strtoull(argv[++i], NULL, 16);
                has_explicit_seed = 1;
            } else if (argv[i][0] == '-') {
                fprintf(stderr, "unknown option: %s\n", argv[i]);
                fir_cleanup_tmp_file_and_dir(fbind_tmp);
                fir_cleanup_tmp_file_and_dir(sym_dict_tmp);
                return 2;
            } else if (!in_path) {
                in_path = argv[i];
            } else {
                fprintf(stderr, "unexpected argument: %s\n", argv[i]);
                fir_cleanup_tmp_file_and_dir(fbind_tmp);
                fir_cleanup_tmp_file_and_dir(sym_dict_tmp);
                return 2;
            }
        }
        if (!has_explicit_seed && has_resolved_isa_seed) {
            explicit_seed = resolved_isa_seed;
            has_explicit_seed = 1;
        }
        if ((g_fir_only_csv || g_fir_exclude_csv) && !g_fir_shield_guard_on) {
            fprintf(stderr, "error: %s requires --fir or --shield=max\n",
                    g_fir_only_csv ? "--fir-only" : "--fir-exclude");
            fir_cleanup_tmp_file_and_dir(fbind_tmp);
            fir_cleanup_tmp_file_and_dir(sym_dict_tmp);
            return 2;
        }
        if (!in_path || (!do_run && !out_path)) {
            fprintf(stderr, "build/run requires input path (and -o <out> for build)\n");
            fir_cleanup_tmp_file_and_dir(fbind_tmp);
            fir_cleanup_tmp_file_and_dir(sym_dict_tmp);
            return 2;
        }
        if (fir_file_is_forge_bound_hdr(in_path)) {
            fprintf(stderr, "error: input is @judecca-forge-bound; supply --seed, --2fa-local, or --2fa-discord\n");
            fir_cleanup_tmp_file_and_dir(fbind_tmp);
            fir_cleanup_tmp_file_and_dir(sym_dict_tmp);
            return 1;
        }
        int brc = cmd_build_or_run(do_run, in_path, out_path, with_stdlib, entry_fn, print_result, explicit_seed, has_explicit_seed);
        fir_2fa_memzero(g_fir_shield_seed, sizeof(g_fir_shield_seed));
        g_fir_shield_seed_set = 0;
        g_fir_vm_fast_on = 0;
        g_fir_wrap_every_op_on = 0;
        g_fir_anti_step = 0;
        g_fir_strict_secret_entropy = 0;
        g_fir_only_csv = NULL;
        g_fir_exclude_csv = NULL;
        if (brc == 0 && !do_run && out_path && (embed_note_text || embed_note_file)) {
            int erc = embed_note_file
                ? fir_embed_note_from_file(out_path, embed_note_file)
                : fir_embed_note_into_file(out_path, embed_note_text, strlen(embed_note_text));
            if (erc != 0) {
                fprintf(stderr, "error: failed to embed note into %s\n", out_path);
                fir_cleanup_tmp_file_and_dir(fbind_tmp);
                fir_cleanup_tmp_file_and_dir(sym_dict_tmp);
                return 1;
            }
        }
        fir_cleanup_tmp_file_and_dir(fbind_tmp);
        fir_cleanup_tmp_file_and_dir(sym_dict_tmp);
        return brc;
    }
    fprintf(stderr, "invalid arguments\n");
    return 2;
}
#endif /* JUDECCA_RUNTIME_ONLY */
