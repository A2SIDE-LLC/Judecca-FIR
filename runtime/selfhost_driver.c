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
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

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
    FILE *f = fopen(path, "wb");
    if (!f) {
        fprintf(stderr, "failed to write %s: %s\n", path, strerror(errno));
        return -1;
    }
    if (len > 0 && fwrite(buf, 1, len, f) != len) {
        fclose(f);
        return -1;
    }
    if (fclose(f) != 0) return -1;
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
                    *defs_io = (FnDef *)realloc(*defs_io, nc * sizeof(FnDef));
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
            const char *lt = (const char *)memchr(t + 1, '<', tlen - 1);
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
            *defs_io = (FnDef *)realloc(*defs_io, nc * sizeof(FnDef));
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

static int cmd_compile_single(void *fn, const char *in_path, const char *out_path) {
    size_t src_len = 0;
    uint8_t *src = read_entire_file(in_path, &src_len);
    if (!src) return 1;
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

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr,
            "Usage:\n"
            "  %s compile-unit <in.jud> <out.o>\n"
            "  %s compile-program <in.jud> <out.o>\n"
            "  %s compile-self <compiler-self-dir> <out-dir> [--driver-obj <driver.o> --out-exe <exe>]\n",
            argv[0], argv[0], argv[0]);
        return 2;
    }
    if (strcmp(argv[1], "compile-unit") == 0 && argc == 4) {
        return cmd_compile_single((void *)judecca_fn_compile_unit_symbol_object, argv[2], argv[3]);
    }
    if (strcmp(argv[1], "compile-program") == 0 && argc == 4) {
        return cmd_compile_single((void *)judecca_fn_compile_program_symbol_object, argv[2], argv[3]);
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
    fprintf(stderr, "invalid arguments\n");
    return 2;
}
#endif /* JUDECCA_RUNTIME_ONLY */
