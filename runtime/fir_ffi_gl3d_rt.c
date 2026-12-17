/* JUDECCA FIR Native Dynamic FFI + Hardware-Accelerated OpenGL 3D Runtime
 * Zero static link dependency on libGL or libSDL2 (pure POSIX dlopen/dlsym).
 * Includes a full 3D perspective triangle-rasterizer + per-pixel float Z-buffer
 * software fallback when running headless (FIR_GUI_HEADLESS=1 or no display/GL).
 */

#include <math.h>
#include <float.h>
#ifndef _WIN32
#include <pthread.h>
#include <time.h>
static pthread_mutex_t g_fir_ffi_mu = PTHREAD_MUTEX_INITIALIZER;
#define FIR_FFI_LOCK()   pthread_mutex_lock(&g_fir_ffi_mu)
#define FIR_FFI_UNLOCK() pthread_mutex_unlock(&g_fir_ffi_mu)
#else
#define FIR_FFI_LOCK()   ((void)0)
#define FIR_FFI_UNLOCK() ((void)0)
#endif

/* =========================================================================
 * Part A: Native Dynamic C-ABI FFI (ffi_open / ffi_sym / ffi_call0..4 / ffi_close)
 * 16-bit generation-tagged handles: ((uint64_t)gen << 16) | (uint64_t)(slot + 1U)
 * with inflight reference pinning & drain condition variable before dlclose().
 * ========================================================================= */

#define FIR_FFI_MAX_LIBS 64U
#define FIR_FFI_MAX_SYMS 256U

typedef struct {
    void *dl;
    int used;
    int closing;
    uint32_t inflight;
    uint16_t gen;
#ifndef _WIN32
    int cv_inited;
    pthread_cond_t drain_cv;
#endif
} FirFfiLibEntry;

typedef struct {
    void *fn;
    uint32_t lib_idx;
    uint16_t lib_gen;
    uint16_t gen;
    int used;
} FirFfiSymEntry;

static FirFfiLibEntry g_ffi_libs[FIR_FFI_MAX_LIBS];
static FirFfiSymEntry g_ffi_syms[FIR_FFI_MAX_SYMS];

static uint16_t fir_ffi_next_gen(uint16_t prev) {
    uint16_t g = (uint16_t)(prev + 1U);
    return (g == 0U) ? 1U : g;
}

static uint64_t fir_ffi_pack_handle(uint32_t slot, uint16_t gen) {
    return ((uint64_t)gen << 16) | (uint64_t)(slot + 1U);
}

static int fir_ffi_unpack_handle(uint64_t h, uint32_t max_slots, uint32_t *out_idx, uint16_t *out_gen) {
    if ((h >> 32) != 0ULL) return -1;
    uint16_t gen = (uint16_t)((h >> 16) & 0xFFFFULL);
    uint32_t raw_slot = (uint32_t)(h & 0xFFFFULL);
    if (gen == 0U || raw_slot < 1U || raw_slot > max_slots) return -1;
    *out_idx = raw_slot - 1U;
    *out_gen = gen;
    return 0;
}

uint64_t fir_ffi_open(uint64_t lib_name_ptr) {
    if (lib_name_ptr < 0x10000ULL) return 0ULL;
    const char *name = (const char *)(uintptr_t)lib_name_ptr;
    if (!name || name[0] == '\0') return 0ULL;
#ifdef _WIN32
    HMODULE h_raw = LoadLibraryA(name);
    if (!h_raw) return 0ULL;
    void *h = (void *)h_raw;
#else
    void *h = dlopen(name, RTLD_LAZY);
    if (!h) return 0ULL;
#endif
    FIR_FFI_LOCK();
    uint32_t slot = FIR_FFI_MAX_LIBS;
    for (uint32_t i = 0; i < FIR_FFI_MAX_LIBS; i++) {
        if (!g_ffi_libs[i].used && !g_ffi_libs[i].closing && g_ffi_libs[i].inflight == 0U) {
            slot = i;
            break;
        }
    }
    if (slot >= FIR_FFI_MAX_LIBS) {
        FIR_FFI_UNLOCK();
#ifdef _WIN32
        FreeLibrary((HMODULE)h);
#else
        dlclose(h);
#endif
        return 0ULL;
    }
#ifndef _WIN32
    if (!g_ffi_libs[slot].cv_inited) {
        pthread_cond_init(&g_ffi_libs[slot].drain_cv, NULL);
        g_ffi_libs[slot].cv_inited = 1;
    }
#endif
    uint16_t gen = fir_ffi_next_gen(g_ffi_libs[slot].gen);
    g_ffi_libs[slot].dl = h;
    g_ffi_libs[slot].used = 1;
    g_ffi_libs[slot].closing = 0;
    g_ffi_libs[slot].inflight = 0U;
    g_ffi_libs[slot].gen = gen;
    FIR_FFI_UNLOCK();
    return fir_ffi_pack_handle(slot, gen);
}

uint64_t fir_ffi_sym(uint64_t lib_handle, uint64_t sym_name_ptr) {
    if (sym_name_ptr < 0x10000ULL) return 0ULL;
    const char *sym = (const char *)(uintptr_t)sym_name_ptr;
    if (!sym || sym[0] == '\0') return 0ULL;
    uint32_t lib_idx = 0U;
    uint16_t lib_gen = 0U;
    if (fir_ffi_unpack_handle(lib_handle, FIR_FFI_MAX_LIBS, &lib_idx, &lib_gen) != 0) {
        return 0ULL;
    }
    FIR_FFI_LOCK();
    if (!g_ffi_libs[lib_idx].used || g_ffi_libs[lib_idx].closing ||
        g_ffi_libs[lib_idx].gen != lib_gen || !g_ffi_libs[lib_idx].dl) {
        FIR_FFI_UNLOCK();
        return 0ULL;
    }
    uint32_t slot = FIR_FFI_MAX_SYMS;
    for (uint32_t s = 0; s < FIR_FFI_MAX_SYMS; s++) {
        if (!g_ffi_syms[s].used) {
            slot = s;
            break;
        }
    }
    if (slot >= FIR_FFI_MAX_SYMS) {
        FIR_FFI_UNLOCK();
        return 0ULL;
    }
#ifdef _WIN32
    void *p = (void *)GetProcAddress((HMODULE)g_ffi_libs[lib_idx].dl, sym);
#else
    void *p = dlsym(g_ffi_libs[lib_idx].dl, sym);
#endif
    if (!p) {
        FIR_FFI_UNLOCK();
        return 0ULL;
    }
    uint16_t sym_gen = fir_ffi_next_gen(g_ffi_syms[slot].gen);
    g_ffi_syms[slot].fn = p;
    g_ffi_syms[slot].lib_idx = lib_idx;
    g_ffi_syms[slot].lib_gen = lib_gen;
    g_ffi_syms[slot].gen = sym_gen;
    g_ffi_syms[slot].used = 1;
    FIR_FFI_UNLOCK();
    return fir_ffi_pack_handle(slot, sym_gen);
}

typedef uint64_t (*fir_ffi_fn0_t)(void);
typedef uint64_t (*fir_ffi_fn1_t)(uint64_t);
typedef uint64_t (*fir_ffi_fn2_t)(uint64_t, uint64_t);
typedef uint64_t (*fir_ffi_fn3_t)(uint64_t, uint64_t, uint64_t);
typedef uint64_t (*fir_ffi_fn4_t)(uint64_t, uint64_t, uint64_t, uint64_t);

static void *fir_ffi_pin_sym(uint64_t sym_handle, uint32_t *out_lib_idx) {
    uint32_t idx = 0U;
    uint16_t sym_gen = 0U;
    if (fir_ffi_unpack_handle(sym_handle, FIR_FFI_MAX_SYMS, &idx, &sym_gen) != 0) {
        return NULL;
    }
    void *fn = NULL;
    FIR_FFI_LOCK();
    if (g_ffi_syms[idx].used && g_ffi_syms[idx].gen == sym_gen && g_ffi_syms[idx].fn) {
        uint32_t lib_idx = g_ffi_syms[idx].lib_idx;
        if (lib_idx < FIR_FFI_MAX_LIBS &&
            g_ffi_libs[lib_idx].used &&
            !g_ffi_libs[lib_idx].closing &&
            g_ffi_libs[lib_idx].gen == g_ffi_syms[idx].lib_gen &&
            g_ffi_libs[lib_idx].inflight < UINT32_MAX) {
            g_ffi_libs[lib_idx].inflight++;
            *out_lib_idx = lib_idx;
            fn = g_ffi_syms[idx].fn;
        }
    }
    FIR_FFI_UNLOCK();
    return fn;
}

static void fir_ffi_unpin_lib(uint32_t lib_idx) {
    if (lib_idx >= FIR_FFI_MAX_LIBS) return;
    FIR_FFI_LOCK();
    if (g_ffi_libs[lib_idx].inflight > 0U) {
        g_ffi_libs[lib_idx].inflight--;
#ifndef _WIN32
        if (g_ffi_libs[lib_idx].closing && g_ffi_libs[lib_idx].inflight == 0U &&
            g_ffi_libs[lib_idx].cv_inited) {
            pthread_cond_broadcast(&g_ffi_libs[lib_idx].drain_cv);
        }
#endif
    }
    FIR_FFI_UNLOCK();
}

uint64_t fir_ffi_call0(uint64_t sym_handle) {
    uint32_t lib_idx = 0U;
    void *p = fir_ffi_pin_sym(sym_handle, &lib_idx);
    if (!p) return 0ULL;
    fir_ffi_fn0_t fn;
    memcpy(&fn, &p, sizeof(fn));
    uint64_t ret = fn();
    fir_ffi_unpin_lib(lib_idx);
    return ret;
}

uint64_t fir_ffi_call1(uint64_t sym_handle, uint64_t a0) {
    uint32_t lib_idx = 0U;
    void *p = fir_ffi_pin_sym(sym_handle, &lib_idx);
    if (!p) return 0ULL;
    fir_ffi_fn1_t fn;
    memcpy(&fn, &p, sizeof(fn));
    uint64_t ret = fn(a0);
    fir_ffi_unpin_lib(lib_idx);
    return ret;
}

uint64_t fir_ffi_call2(uint64_t sym_handle, uint64_t a0, uint64_t a1) {
    uint32_t lib_idx = 0U;
    void *p = fir_ffi_pin_sym(sym_handle, &lib_idx);
    if (!p) return 0ULL;
    fir_ffi_fn2_t fn;
    memcpy(&fn, &p, sizeof(fn));
    uint64_t ret = fn(a0, a1);
    fir_ffi_unpin_lib(lib_idx);
    return ret;
}

uint64_t fir_ffi_call3(uint64_t sym_handle, uint64_t a0, uint64_t a1, uint64_t a2) {
    uint32_t lib_idx = 0U;
    void *p = fir_ffi_pin_sym(sym_handle, &lib_idx);
    if (!p) return 0ULL;
    fir_ffi_fn3_t fn;
    memcpy(&fn, &p, sizeof(fn));
    uint64_t ret = fn(a0, a1, a2);
    fir_ffi_unpin_lib(lib_idx);
    return ret;
}

uint64_t fir_ffi_call4(uint64_t sym_handle, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {
    uint32_t lib_idx = 0U;
    void *p = fir_ffi_pin_sym(sym_handle, &lib_idx);
    if (!p) return 0ULL;
    fir_ffi_fn4_t fn;
    memcpy(&fn, &p, sizeof(fn));
    uint64_t ret = fn(a0, a1, a2, a3);
    fir_ffi_unpin_lib(lib_idx);
    return ret;
}

uint64_t fir_ffi_close(uint64_t lib_handle) {
    uint32_t lib_idx = 0U;
    uint16_t lib_gen = 0U;
    if (fir_ffi_unpack_handle(lib_handle, FIR_FFI_MAX_LIBS, &lib_idx, &lib_gen) != 0) {
        return 0ULL;
    }
    void *dl = NULL;
    FIR_FFI_LOCK();
    if (!g_ffi_libs[lib_idx].used || g_ffi_libs[lib_idx].closing ||
        g_ffi_libs[lib_idx].gen != lib_gen) {
        FIR_FFI_UNLOCK();
        return 0ULL;
    }
    g_ffi_libs[lib_idx].closing = 1;
    for (uint32_t s = 0; s < FIR_FFI_MAX_SYMS; s++) {
        if (g_ffi_syms[s].used &&
            g_ffi_syms[s].lib_idx == lib_idx &&
            g_ffi_syms[s].lib_gen == lib_gen) {
            g_ffi_syms[s].fn = NULL;
            g_ffi_syms[s].lib_idx = 0U;
            g_ffi_syms[s].lib_gen = 0U;
            g_ffi_syms[s].used = 0;
        }
    }
#ifndef _WIN32
    while (g_ffi_libs[lib_idx].inflight > 0U) {
        pthread_cond_wait(&g_ffi_libs[lib_idx].drain_cv, &g_fir_ffi_mu);
    }
#endif
    dl = g_ffi_libs[lib_idx].dl;
    g_ffi_libs[lib_idx].dl = NULL;
    g_ffi_libs[lib_idx].used = 0;
    g_ffi_libs[lib_idx].closing = 0;
    FIR_FFI_UNLOCK();
    if (!dl) return 0ULL;
#ifdef _WIN32
    return FreeLibrary((HMODULE)dl) ? 0ULL : (uint64_t)(int64_t)-1;
#else
    return (uint64_t)(int64_t)dlclose(dl);
#endif
}

/* --- IEEE-754 f64 FFI Calling Conventions & Fixed-Point Milli Helpers --- */

typedef double (*fir_ffi_f64_fn1_t)(double);
typedef double (*fir_ffi_f64_fn2_t)(double, double);

int64_t fir_ffi_call_f64_1(int64_t sym_h, int64_t a0_bits) {
    if (sym_h < 1) return 0;
    uint32_t lib_idx = 0U;
    void *p = fir_ffi_pin_sym((uint64_t)sym_h, &lib_idx);
    if (!p) return 0;
    fir_ffi_f64_fn1_t fn;
    memcpy(&fn, &p, sizeof(fn));
    union { int64_t i; double d; } u0, ur;
    u0.i = a0_bits;
    ur.d = fn(u0.d);
    fir_ffi_unpin_lib(lib_idx);
    return ur.i;
}

int64_t fir_ffi_call_f64_2(int64_t sym_h, int64_t a0_bits, int64_t a1_bits) {
    if (sym_h < 1) return 0;
    uint32_t lib_idx = 0U;
    void *p = fir_ffi_pin_sym((uint64_t)sym_h, &lib_idx);
    if (!p) return 0;
    fir_ffi_f64_fn2_t fn;
    memcpy(&fn, &p, sizeof(fn));
    union { int64_t i; double d; } u0, u1, ur;
    u0.i = a0_bits;
    u1.i = a1_bits;
    ur.d = fn(u0.d, u1.d);
    fir_ffi_unpin_lib(lib_idx);
    return ur.i;
}

int64_t fir_ffi_f64_from_milli(int64_t milli) {
    union { int64_t i; double d; } u;
    u.d = (double)milli / 1000.0;
    return u.i;
}

int64_t fir_ffi_f64_to_milli(int64_t f64_bits) {
    union { int64_t i; double d; } u;
    u.i = f64_bits;
    if (!isfinite(u.d)) return 0;
    double scaled = u.d * 1000.0;
    if (scaled >= 9.0e18) return INT64_MAX;
    if (scaled <= -9.0e18) return INT64_MIN;
    return (int64_t)(scaled >= 0.0 ? (scaled + 0.5) : (scaled - 0.5));
}

/* --- Opaque C Struct/Buffer Handle Table (max 256 live buffers, generation-tagged) --- */

#define FIR_FFI_MAX_BUFS     256U
#define FIR_FFI_MAX_BUF_SIZE 16777216U

typedef struct {
    uint8_t *data;
    size_t size;
    uint16_t gen;
    int used;
} FirFfiBufEntry;

static FirFfiBufEntry g_ffi_bufs[FIR_FFI_MAX_BUFS];

static FirFfiBufEntry *fir_ffi_resolve_buf(int64_t buf_h) {
    if (buf_h < 1) return NULL;
    uint32_t idx = 0U;
    uint16_t gen = 0U;
    if (fir_ffi_unpack_handle((uint64_t)buf_h, FIR_FFI_MAX_BUFS, &idx, &gen) != 0) {
        return NULL;
    }
    if (!g_ffi_bufs[idx].used || g_ffi_bufs[idx].gen != gen || !g_ffi_bufs[idx].data) {
        return NULL;
    }
    return &g_ffi_bufs[idx];
}

int64_t fir_ffi_buf_alloc(int64_t size) {
    if (size < 1) size = 1;
    if (size > (int64_t)FIR_FFI_MAX_BUF_SIZE) size = (int64_t)FIR_FFI_MAX_BUF_SIZE;
    uint8_t *mem = (uint8_t *)calloc(1U, (size_t)size);
    if (!mem) return 0;
    FIR_FFI_LOCK();
    uint32_t slot = FIR_FFI_MAX_BUFS;
    for (uint32_t i = 0; i < FIR_FFI_MAX_BUFS; i++) {
        if (!g_ffi_bufs[i].used) {
            slot = i;
            break;
        }
    }
    if (slot >= FIR_FFI_MAX_BUFS) {
        FIR_FFI_UNLOCK();
        free(mem);
        return 0;
    }
    uint16_t gen = fir_ffi_next_gen(g_ffi_bufs[slot].gen);
    g_ffi_bufs[slot].data = mem;
    g_ffi_bufs[slot].size = (size_t)size;
    g_ffi_bufs[slot].gen = gen;
    g_ffi_bufs[slot].used = 1;
    FIR_FFI_UNLOCK();
    return (int64_t)fir_ffi_pack_handle(slot, gen);
}

int64_t fir_ffi_buf_free(int64_t buf_h) {
    if (buf_h < 1) return 0;
    uint32_t idx = 0U;
    uint16_t gen = 0U;
    if (fir_ffi_unpack_handle((uint64_t)buf_h, FIR_FFI_MAX_BUFS, &idx, &gen) != 0) {
        return 0;
    }
    uint8_t *data = NULL;
    size_t sz = 0U;
    FIR_FFI_LOCK();
    if (!g_ffi_bufs[idx].used || g_ffi_bufs[idx].gen != gen) {
        FIR_FFI_UNLOCK();
        return 0;
    }
    data = g_ffi_bufs[idx].data;
    sz = g_ffi_bufs[idx].size;
    g_ffi_bufs[idx].data = NULL;
    g_ffi_bufs[idx].size = 0U;
    g_ffi_bufs[idx].used = 0;
    FIR_FFI_UNLOCK();
    if (data) {
        memset(data, 0, sz);
        free(data);
    }
    return 1;
}

int64_t fir_ffi_buf_ptr(int64_t buf_h) {
    int64_t ptr = 0;
    FIR_FFI_LOCK();
    FirFfiBufEntry *b = fir_ffi_resolve_buf(buf_h);
    if (b) ptr = (int64_t)(uintptr_t)b->data;
    FIR_FFI_UNLOCK();
    return ptr;
}

int64_t fir_ffi_buf_write_i64(int64_t buf_h, int64_t byte_off, int64_t val) {
    if (byte_off < 0) return 0;
    int64_t ok = 0;
    FIR_FFI_LOCK();
    FirFfiBufEntry *b = fir_ffi_resolve_buf(buf_h);
    if (b) {
        size_t off = (size_t)byte_off;
        if (off <= b->size && (b->size - off) >= sizeof(int64_t)) {
            memcpy(b->data + off, &val, sizeof(int64_t));
            ok = 1;
        }
    }
    FIR_FFI_UNLOCK();
    return ok;
}

int64_t fir_ffi_buf_read_i64(int64_t buf_h, int64_t byte_off) {
    if (byte_off < 0) return 0;
    int64_t val = 0;
    FIR_FFI_LOCK();
    FirFfiBufEntry *b = fir_ffi_resolve_buf(buf_h);
    if (b) {
        size_t off = (size_t)byte_off;
        if (off <= b->size && (b->size - off) >= sizeof(int64_t)) {
            memcpy(&val, b->data + off, sizeof(int64_t));
        }
    }
    FIR_FFI_UNLOCK();
    return val;
}

int64_t fir_ffi_buf_write_str(int64_t buf_h, int64_t byte_off, const char *s) {
    if (!s || (uintptr_t)s < 0x10000U || byte_off < 0) return -1;
    int64_t res = -1;
    FIR_FFI_LOCK();
    FirFfiBufEntry *b = fir_ffi_resolve_buf(buf_h);
    if (b) {
        size_t off = (size_t)byte_off;
        if (off < b->size) {
            size_t avail = b->size - off;
            size_t slen = strlen(s);
            size_t n = (slen < (avail - 1U)) ? slen : (avail - 1U);
            if (n > 0U) {
                memcpy(b->data + off, s, n);
            }
            b->data[off + n] = '\0';
            res = (int64_t)n;
        }
    }
    FIR_FFI_UNLOCK();
    return res;
}

/* =========================================================================
 * Part B: Hardware-Accelerated OpenGL 3D (gl3d_*) + Software 3D Z-Buffer
 * ========================================================================= */

#define FIR_GL_DEPTH_BUFFER_BIT     0x00000100u
#define FIR_GL_COLOR_BUFFER_BIT     0x00004000u
#define FIR_GL_LINES                0x0001u
#define FIR_GL_TRIANGLES            0x0004u
#define FIR_GL_QUADS                0x0007u
#define FIR_GL_FRONT_AND_BACK       0x0408u
#define FIR_GL_LINE                 0x1B01u
#define FIR_GL_FILL                 0x1B02u
#define FIR_GL_DEPTH_TEST           0x0B71u
#define FIR_GL_CULL_FACE            0x0B44u
#define FIR_GL_BLEND                0x0BE2u
#define FIR_GL_SRC_ALPHA            0x0302u
#define FIR_GL_ONE_MINUS_SRC_ALPHA  0x0303u
#define FIR_GL_TEXTURE_2D           0x0DE1u
#define FIR_GL_RGBA                 0x1908u
#define FIR_GL_UNSIGNED_BYTE        0x1401u
#define FIR_GL_TEXTURE_MAG_FILTER   0x2800u
#define FIR_GL_TEXTURE_MIN_FILTER   0x2801u
#define FIR_GL_TEXTURE_WRAP_S       0x2802u
#define FIR_GL_TEXTURE_WRAP_T       0x2803u
#define FIR_GL_LINEAR               0x2601u
#define FIR_GL_REPEAT               0x2901u
#define FIR_GL_MODELVIEW            0x1700u
#define FIR_GL_PROJECTION           0x1701u

#define FIR_SDL_INIT_VIDEO          0x00000020u
#define FIR_SDL_WIN_OPENGL          0x00000002u
#define FIR_SDL_WIN_SHOWN           0x00000004u
#define FIR_SDL_WIN_RESIZABLE       0x00000020u
#define FIR_SDL_WINPOS_CENTERED     0x2FFF0000

#define FIR_SDL_EVENT_QUIT            0x0100u
#define FIR_SDL_EVENT_WINDOWEVENT     0x0200u
#define FIR_SDL_EVENT_MOUSEMOTION     0x0400u
#define FIR_SDL_EVENT_MOUSEBUTTONDOWN 0x0401u
#define FIR_SDL_EVENT_MOUSEBUTTONUP   0x0402u
#define FIR_SDL_WINDOWEVENT_RESIZED      5u
#define FIR_SDL_WINDOWEVENT_SIZE_CHANGED 6u
#define FIR_SDL_WINDOWEVENT_CLOSE        14u

#define FIR_GL3D_MAX_TEXTURES 32
#define FIR_GL3D_MAX_MESHES   32
#define FIR_GL3D_MAX_TEX_DIM   2048U
#define FIR_GL3D_MAX_MESH_TRIS 65536U
#define FIR_GL3D_MAX_MESH_VERTS 262144U

typedef struct {
    int used;
    uint32_t gl_id;
    uint32_t w;
    uint32_t h;
    uint8_t *rgba;
} FirGl3dTexSlot;

typedef struct {
    float p[3][3];
    float uv[3][2];
    float n[3][3];
} FirGl3dMeshTri;

typedef struct {
    int used;
    FirGl3dMeshTri *tris;
    uint32_t tri_count;
} FirGl3dMeshSlot;

typedef struct {
    int inited;
    int hw_gl;
    int w;
    int h;
    int quit;
    int in_2d_hud;

    /* Camera state (world units, degrees) */
    float cam_x, cam_y, cam_z;
    float yaw_deg, pitch_deg;
    float cos_y, sin_y, cos_p, sin_p;
    float fov_deg;
    float fov_scale_x, fov_scale_y;
    float znear, zfar;
    uint32_t sky_rgb;

    /* Distance fog + wireframe state */
    int fog_enabled;
    float fog_start, fog_end;
    uint8_t fog_r, fog_g, fog_b;
    int wireframe_enabled;

    /* Directional light + blending + textures + meshes */
    float light_x, light_y, light_z;
    int blend_enabled;
    int bound_tex;
    FirGl3dTexSlot textures[FIR_GL3D_MAX_TEXTURES];
    FirGl3dMeshSlot meshes[FIR_GL3D_MAX_MESHES];

    /* Mouse input state */
    int32_t mouse_x;
    int32_t mouse_y;
    uint32_t mouse_btn;

    /* Software 3D framebuffer + float Z-buffer */
    uint8_t *rgb_buf;
    float *z_buf;

    /* Rolling FPS tracking */
    uint64_t fps_window_start_ns;
    uint64_t fps_window_frames;
    uint64_t fps_current;

#ifndef _WIN32
    /* Dynamic SDL2 + OpenGL handles */
    void *sdl_lib;
    void *gl_lib;
    void *sdl_win;
    void *gl_ctx;

    int (*sdl_init)(uint32_t);
    void (*sdl_quit)(void);
    void *(*sdl_create_win)(const char *, int, int, int, int, uint32_t);
    void (*sdl_destroy_win)(void *);
    void *(*sdl_gl_create_ctx)(void *);
    void (*sdl_gl_delete_ctx)(void *);
    void (*sdl_gl_swap_win)(void *);
    int (*sdl_gl_set_swap_interval)(int);
    int (*sdl_poll_event)(void *);
    const uint8_t *(*sdl_get_kbd)(int *);

    void (*gl_viewport)(int, int, int, int);
    void (*gl_clear_color)(float, float, float, float);
    void (*gl_clear)(uint32_t);
    void (*gl_enable)(uint32_t);
    void (*gl_disable)(uint32_t);
    void (*gl_matrix_mode)(uint32_t);
    void (*gl_load_identity)(void);
    void (*gl_frustum)(double, double, double, double, double, double);
    void (*gl_ortho)(double, double, double, double, double, double);
    void (*gl_rotatef)(float, float, float, float);
    void (*gl_translatef)(float, float, float);
    void (*gl_begin)(uint32_t);
    void (*gl_end)(void);
    void (*gl_color3ub)(uint8_t, uint8_t, uint8_t);
    void (*gl_color4ub)(uint8_t, uint8_t, uint8_t, uint8_t);
    void (*gl_tex_coord2f)(float, float);
    void (*gl_vertex3f)(float, float, float);
    void (*gl_vertex2f)(float, float);
    void (*gl_gen_textures)(int, uint32_t *);
    void (*gl_bind_texture)(uint32_t, uint32_t);
    void (*gl_tex_image_2d)(uint32_t, int, int, int, int, int, uint32_t, uint32_t, const void *);
    void (*gl_tex_parameteri)(uint32_t, uint32_t, int);
    void (*gl_delete_textures)(int, const uint32_t *);
    void (*gl_blend_func)(uint32_t, uint32_t);
    void (*gl_polygon_mode)(uint32_t, uint32_t);
#endif
} FirGl3dState;

static FirGl3dState fir_gl3d;

static uint32_t fir_gl3d_shade_rgb(uint32_t rgb, int num, int den) {
    int r = (int)((rgb >> 16) & 0xFFu) * num / den;
    int g = (int)((rgb >> 8) & 0xFFu) * num / den;
    int b = (int)(rgb & 0xFFu) * num / den;
    if (r > 255) r = 255;
    if (g > 255) g = 255;
    if (b > 255) b = 255;
    if (r < 0) r = 0;
    if (g < 0) g = 0;
    if (b < 0) b = 0;
    return ((uint32_t)r << 16) | ((uint32_t)g << 8) | (uint32_t)b;
}

static void fir_gl3d_light_color(float nx, float ny, float nz, uint32_t rgb, uint8_t *out_r, uint8_t *out_g, uint8_t *out_b) {
    float ndotl = nx * fir_gl3d.light_x + ny * fir_gl3d.light_y + nz * fir_gl3d.light_z;
    if (ndotl < 0.0f) ndotl = 0.0f;
    float intensity = 0.28f + 0.72f * ndotl;
    if (intensity > 1.0f) intensity = 1.0f;
    int r = (int)((float)((rgb >> 16) & 0xFFu) * intensity + 0.5f);
    int g = (int)((float)((rgb >> 8) & 0xFFu) * intensity + 0.5f);
    int b = (int)((float)(rgb & 0xFFu) * intensity + 0.5f);
    if (r > 255) r = 255;
    if (g > 255) g = 255;
    if (b > 255) b = 255;
    if (r < 0) r = 0;
    if (g < 0) g = 0;
    if (b < 0) b = 0;
    *out_r = (uint8_t)r;
    *out_g = (uint8_t)g;
    *out_b = (uint8_t)b;
}

static void fir_gl3d_apply_fog_rgb(float wx, float wy, float wz, uint8_t *r, uint8_t *g, uint8_t *b) {
    if (!fir_gl3d.fog_enabled) return;
    float dx = wx - fir_gl3d.cam_x;
    float dy = wy - fir_gl3d.cam_y;
    float dz = wz - fir_gl3d.cam_z;
    float dist = sqrtf(dx * dx + dy * dy + dz * dz);
    float f = 0.0f;
    if (fir_gl3d.fog_end > fir_gl3d.fog_start) {
        f = (dist - fir_gl3d.fog_start) / (fir_gl3d.fog_end - fir_gl3d.fog_start);
    } else {
        f = (dist >= fir_gl3d.fog_start) ? 1.0f : 0.0f;
    }
    if (f <= 0.0f) return;
    if (f > 1.0f) f = 1.0f;
    float inv_f = 1.0f - f;
    int nr = (int)((float)(*r) * inv_f + (float)fir_gl3d.fog_r * f + 0.5f);
    int ng = (int)((float)(*g) * inv_f + (float)fir_gl3d.fog_g * f + 0.5f);
    int nb = (int)((float)(*b) * inv_f + (float)fir_gl3d.fog_b * f + 0.5f);
    if (nr < 0) nr = 0; else if (nr > 255) nr = 255;
    if (ng < 0) ng = 0; else if (ng > 255) ng = 255;
    if (nb < 0) nb = 0; else if (nb > 255) nb = 255;
    *r = (uint8_t)nr;
    *g = (uint8_t)ng;
    *b = (uint8_t)nb;
}

static uint32_t fir_gl3d_apply_fog_u32(float wx, float wy, float wz, uint32_t rgb) {
    if (!fir_gl3d.fog_enabled) return rgb;
    uint8_t r = (uint8_t)((rgb >> 16) & 0xFFu);
    uint8_t g = (uint8_t)((rgb >> 8) & 0xFFu);
    uint8_t b = (uint8_t)(rgb & 0xFFu);
    fir_gl3d_apply_fog_rgb(wx, wy, wz, &r, &g, &b);
    return ((uint32_t)r << 16) | ((uint32_t)g << 8) | (uint32_t)b;
}

static void fir_gl3d_emit_color(uint8_t r, uint8_t g, uint8_t b) {
#ifndef _WIN32
    if (fir_gl3d.blend_enabled && fir_gl3d.gl_color4ub) {
        fir_gl3d.gl_color4ub(r, g, b, 178u);
    } else if (fir_gl3d.gl_color3ub) {
        fir_gl3d.gl_color3ub(r, g, b);
    }
#else
    (void)r; (void)g; (void)b;
#endif
}

static void fir_gl3d_apply_3d_projection(void) {
#ifndef _WIN32
    if (!fir_gl3d.hw_gl || !fir_gl3d.gl_frustum) return;
    fir_gl3d.gl_viewport(0, 0, fir_gl3d.w, fir_gl3d.h);
    fir_gl3d.gl_enable(FIR_GL_DEPTH_TEST);
    if (fir_gl3d.gl_polygon_mode) {
        fir_gl3d.gl_polygon_mode(FIR_GL_FRONT_AND_BACK,
            fir_gl3d.wireframe_enabled ? FIR_GL_LINE : FIR_GL_FILL);
    }
    fir_gl3d.gl_matrix_mode(FIR_GL_PROJECTION);
    fir_gl3d.gl_load_identity();
    double aspect = (double)fir_gl3d.w / (double)(fir_gl3d.h > 0 ? fir_gl3d.h : 1);
    double fov = (double)(fir_gl3d.fov_deg >= 30.0f && fir_gl3d.fov_deg <= 120.0f ? fir_gl3d.fov_deg : 60.0f);
    double top = (double)fir_gl3d.znear * tan(fov * (3.14159265358979323846 / 360.0));
    double right = top * aspect;
    fir_gl3d.gl_frustum(-right, right, -top, top, (double)fir_gl3d.znear, (double)fir_gl3d.zfar);
    fir_gl3d.gl_matrix_mode(FIR_GL_MODELVIEW);
    fir_gl3d.gl_load_identity();
    fir_gl3d.gl_rotatef(-fir_gl3d.pitch_deg, 1.0f, 0.0f, 0.0f);
    fir_gl3d.gl_rotatef(fir_gl3d.yaw_deg, 0.0f, 1.0f, 0.0f);
    fir_gl3d.gl_translatef(-fir_gl3d.cam_x, -fir_gl3d.cam_y, -fir_gl3d.cam_z);
#endif
}

static void fir_gl3d_ensure_3d_mode(void) {
#ifndef _WIN32
    if (fir_gl3d.hw_gl && fir_gl3d.in_2d_hud) {
        fir_gl3d.in_2d_hud = 0;
        fir_gl3d_apply_3d_projection();
        if (fir_gl3d.bound_tex >= 1 && fir_gl3d.bound_tex <= FIR_GL3D_MAX_TEXTURES &&
            fir_gl3d.textures[fir_gl3d.bound_tex - 1].used && fir_gl3d.gl_bind_texture) {
            fir_gl3d.gl_enable(FIR_GL_TEXTURE_2D);
            fir_gl3d.gl_bind_texture(FIR_GL_TEXTURE_2D, fir_gl3d.textures[fir_gl3d.bound_tex - 1].gl_id);
        }
    }
#endif
}

static void fir_gl3d_update_cam_trig(void) {
    const float deg2rad = 3.14159265358979323846f / 180.0f;
    float yr = fir_gl3d.yaw_deg * deg2rad;
    float pr = (-fir_gl3d.pitch_deg) * deg2rad;
    fir_gl3d.cos_y = cosf(yr);
    fir_gl3d.sin_y = sinf(yr);
    fir_gl3d.cos_p = cosf(pr);
    fir_gl3d.sin_p = sinf(pr);
}

typedef struct {
    float x, y, z; /* view-space coords; visible when z < -znear */
} FirVec3;

static FirVec3 fir_gl3d_to_view(float wx, float wy, float wz) {
    float dx = wx - fir_gl3d.cam_x;
    float dy = wy - fir_gl3d.cam_y;
    float dz = wz - fir_gl3d.cam_z;
    /* Rotate around +Y by +yaw_deg */
    float x1 = dx * fir_gl3d.cos_y + dz * fir_gl3d.sin_y;
    float y1 = dy;
    float z1 = -dx * fir_gl3d.sin_y + dz * fir_gl3d.cos_y;
    /* Rotate around +X by -pitch_deg */
    FirVec3 v;
    v.x = x1;
    v.y = y1 * fir_gl3d.cos_p - z1 * fir_gl3d.sin_p;
    v.z = y1 * fir_gl3d.sin_p + z1 * fir_gl3d.cos_p;
    return v;
}

static void fir_gl3d_sw_raster_tri_view(FirVec3 v0, FirVec3 v1, FirVec3 v2, uint32_t rgb) {
    /* All three vertices are guaranteed to have z <= -znear */
    float d0 = -v0.z, d1 = -v1.z, d2 = -v2.z;
    float inv0 = 1.0f / d0, inv1 = 1.0f / d1, inv2 = 1.0f / d2;
    float hw = 0.5f * (float)fir_gl3d.w;
    float hh = 0.5f * (float)fir_gl3d.h;

    float sx0 = hw + (v0.x * inv0) * fir_gl3d.fov_scale_x * hw;
    float sy0 = hh - (v0.y * inv0) * fir_gl3d.fov_scale_y * hh;
    float sx1 = hw + (v1.x * inv1) * fir_gl3d.fov_scale_x * hw;
    float sy1 = hh - (v1.y * inv1) * fir_gl3d.fov_scale_y * hh;
    float sx2 = hw + (v2.x * inv2) * fir_gl3d.fov_scale_x * hw;
    float sy2 = hh - (v2.y * inv2) * fir_gl3d.fov_scale_y * hh;

    /* Screen-space signed area (CCW in world -> area < 0 in top-down screen coords) */
    float area = (sx1 - sx0) * (sy2 - sy0) - (sy1 - sy0) * (sx2 - sx0);
    if (area >= -1e-4f) return; /* Backface cull or degenerate */
    float inv_area = 1.0f / area;

    int min_x = (int)floorf(fminf(sx0, fminf(sx1, sx2)));
    int max_x = (int)ceilf(fmaxf(sx0, fmaxf(sx1, sx2)));
    int min_y = (int)floorf(fminf(sy0, fminf(sy1, sy2)));
    int max_y = (int)ceilf(fmaxf(sy0, fmaxf(sy1, sy2)));

    if (min_x < 0) min_x = 0;
    if (min_y < 0) min_y = 0;
    if (max_x >= fir_gl3d.w) max_x = fir_gl3d.w - 1;
    if (max_y >= fir_gl3d.h) max_y = fir_gl3d.h - 1;
    if (min_x > max_x || min_y > max_y) return;

    uint8_t cr = (uint8_t)((rgb >> 16) & 0xFFu);
    uint8_t cg = (uint8_t)((rgb >> 8) & 0xFFu);
    uint8_t cb = (uint8_t)(rgb & 0xFFu);

    /* Subtle atmospheric distance fog for far blocks (> 26 units) */
    float avg_d = (d0 + d1 + d2) * 0.3333333f;
    if (avg_d > 26.0f) {
        float fog = (avg_d - 26.0f) / 34.0f;
        if (fog > 0.65f) fog = 0.65f;
        float sr = (float)((fir_gl3d.sky_rgb >> 16) & 0xFFu);
        float sg = (float)((fir_gl3d.sky_rgb >> 8) & 0xFFu);
        float sb = (float)(fir_gl3d.sky_rgb & 0xFFu);
        cr = (uint8_t)((float)cr * (1.0f - fog) + sr * fog);
        cg = (uint8_t)((float)cg * (1.0f - fog) + sg * fog);
        cb = (uint8_t)((float)cb * (1.0f - fog) + sb * fog);
    }

    int W = fir_gl3d.w;
    for (int py = min_y; py <= max_y; py++) {
        float y = (float)py + 0.5f;
        int row = py * W;
        for (int px = min_x; px <= max_x; px++) {
            float x = (float)px + 0.5f;
            float w0 = (sx2 - sx1) * (y - sy1) - (sy2 - sy1) * (x - sx1);
            float w1 = (sx0 - sx2) * (y - sy2) - (sy0 - sy2) * (x - sx2);
            float w2 = (sx1 - sx0) * (y - sy0) - (sy1 - sy0) * (x - sx0);
            if (w0 <= 0.0f && w1 <= 0.0f && w2 <= 0.0f) {
                float b0 = w0 * inv_area;
                float b1 = w1 * inv_area;
                float b2 = w2 * inv_area;
                float inv_z = b0 * inv0 + b1 * inv1 + b2 * inv2;
                float depth = 1.0f / inv_z;
                int idx = row + px;
                if (depth < fir_gl3d.z_buf[idx]) {
                    fir_gl3d.z_buf[idx] = depth;
                    uint8_t *p = &fir_gl3d.rgb_buf[idx * 3];
                    p[0] = cr;
                    p[1] = cg;
                    p[2] = cb;
                }
            }
        }
    }
}

static void fir_gl3d_sw_clip_and_raster(FirVec3 v0, FirVec3 v1, FirVec3 v2, uint32_t rgb) {
    float zn = -fir_gl3d.znear;
    FirVec3 in_pts[3] = { v0, v1, v2 };
    FirVec3 out_pts[4];
    int out_n = 0;

    for (int i = 0; i < 3; i++) {
        FirVec3 cur = in_pts[i];
        FirVec3 nxt = in_pts[(i + 1) % 3];
        int cur_in = (cur.z <= zn);
        int nxt_in = (nxt.z <= zn);
        if (cur_in) {
            out_pts[out_n++] = cur;
        }
        if (cur_in != nxt_in) {
            float t = (zn - cur.z) / (nxt.z - cur.z);
            FirVec3 mid;
            mid.x = cur.x + t * (nxt.x - cur.x);
            mid.y = cur.y + t * (nxt.y - cur.y);
            mid.z = zn;
            out_pts[out_n++] = mid;
        }
    }
    if (out_n == 3) {
        fir_gl3d_sw_raster_tri_view(out_pts[0], out_pts[1], out_pts[2], rgb);
    } else if (out_n == 4) {
        fir_gl3d_sw_raster_tri_view(out_pts[0], out_pts[1], out_pts[2], rgb);
        fir_gl3d_sw_raster_tri_view(out_pts[0], out_pts[2], out_pts[3], rgb);
    }
}

static void fir_gl3d_sw_quad(FirVec3 a, FirVec3 b, FirVec3 c, FirVec3 d, uint32_t rgb) {
    fir_gl3d_sw_clip_and_raster(a, b, c, rgb);
    fir_gl3d_sw_clip_and_raster(a, c, d, rgb);
}

static void fir_gl3d_draw_prism(
    float cx, float cy, float cz,
    float hx, float hy, float hz,
    uint32_t top_rgb, uint32_t side_rgb, uint32_t bot_rgb
) {
    if (!fir_gl3d.inited) return;

    float x0 = cx - hx, x1 = cx + hx;
    float y0 = cy - hy, y1 = cy + hy;
    float z0 = cz - hz, z1 = cz + hz;

    uint32_t c_top   = fir_gl3d_apply_fog_u32(cx, y1, cz, top_rgb & 0xFFFFFFu);
    uint32_t c_bot   = fir_gl3d_apply_fog_u32(cx, y0, cz, bot_rgb & 0xFFFFFFu);
    uint32_t c_front = fir_gl3d_apply_fog_u32(cx, cy, z1, side_rgb & 0xFFFFFFu);                  /* +Z */
    uint32_t c_back  = fir_gl3d_apply_fog_u32(cx, cy, z0, fir_gl3d_shade_rgb(side_rgb, 88, 100)); /* -Z */
    uint32_t c_right = fir_gl3d_apply_fog_u32(x1, cy, cz, fir_gl3d_shade_rgb(side_rgb, 78, 100)); /* +X */
    uint32_t c_left  = fir_gl3d_apply_fog_u32(x0, cy, cz, fir_gl3d_shade_rgb(side_rgb, 68, 100)); /* -X */

#ifndef _WIN32
    if (fir_gl3d.hw_gl && fir_gl3d.gl_begin) {
        fir_gl3d_ensure_3d_mode();
        fir_gl3d.gl_begin(FIR_GL_QUADS);
        /* Top (+Y) CCW when viewed from +Y */
        fir_gl3d_emit_color((uint8_t)(c_top >> 16), (uint8_t)(c_top >> 8), (uint8_t)c_top);
        if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(0.0f, 0.0f);
        fir_gl3d.gl_vertex3f(x0, y1, z1);
        if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(1.0f, 0.0f);
        fir_gl3d.gl_vertex3f(x1, y1, z1);
        if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(1.0f, 1.0f);
        fir_gl3d.gl_vertex3f(x1, y1, z0);
        if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(0.0f, 1.0f);
        fir_gl3d.gl_vertex3f(x0, y1, z0);
        /* Bottom (-Y) CCW when viewed from -Y */
        fir_gl3d_emit_color((uint8_t)(c_bot >> 16), (uint8_t)(c_bot >> 8), (uint8_t)c_bot);
        if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(0.0f, 0.0f);
        fir_gl3d.gl_vertex3f(x0, y0, z0);
        if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(1.0f, 0.0f);
        fir_gl3d.gl_vertex3f(x1, y0, z0);
        if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(1.0f, 1.0f);
        fir_gl3d.gl_vertex3f(x1, y0, z1);
        if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(0.0f, 1.0f);
        fir_gl3d.gl_vertex3f(x0, y0, z1);
        /* Front (+Z) CCW when viewed from +Z */
        fir_gl3d_emit_color((uint8_t)(c_front >> 16), (uint8_t)(c_front >> 8), (uint8_t)c_front);
        if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(0.0f, 0.0f);
        fir_gl3d.gl_vertex3f(x0, y0, z1);
        if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(1.0f, 0.0f);
        fir_gl3d.gl_vertex3f(x1, y0, z1);
        if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(1.0f, 1.0f);
        fir_gl3d.gl_vertex3f(x1, y1, z1);
        if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(0.0f, 1.0f);
        fir_gl3d.gl_vertex3f(x0, y1, z1);
        /* Back (-Z) CCW when viewed from -Z */
        fir_gl3d_emit_color((uint8_t)(c_back >> 16), (uint8_t)(c_back >> 8), (uint8_t)c_back);
        if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(0.0f, 0.0f);
        fir_gl3d.gl_vertex3f(x1, y0, z0);
        if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(1.0f, 0.0f);
        fir_gl3d.gl_vertex3f(x0, y0, z0);
        if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(1.0f, 1.0f);
        fir_gl3d.gl_vertex3f(x0, y1, z0);
        if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(0.0f, 1.0f);
        fir_gl3d.gl_vertex3f(x1, y1, z0);
        /* Right (+X) CCW when viewed from +X */
        fir_gl3d_emit_color((uint8_t)(c_right >> 16), (uint8_t)(c_right >> 8), (uint8_t)c_right);
        if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(0.0f, 0.0f);
        fir_gl3d.gl_vertex3f(x1, y0, z1);
        if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(1.0f, 0.0f);
        fir_gl3d.gl_vertex3f(x1, y0, z0);
        if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(1.0f, 1.0f);
        fir_gl3d.gl_vertex3f(x1, y1, z0);
        if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(0.0f, 1.0f);
        fir_gl3d.gl_vertex3f(x1, y1, z1);
        /* Left (-X) CCW when viewed from -X */
        fir_gl3d_emit_color((uint8_t)(c_left >> 16), (uint8_t)(c_left >> 8), (uint8_t)c_left);
        if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(0.0f, 0.0f);
        fir_gl3d.gl_vertex3f(x0, y0, z0);
        if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(1.0f, 0.0f);
        fir_gl3d.gl_vertex3f(x0, y0, z1);
        if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(1.0f, 1.0f);
        fir_gl3d.gl_vertex3f(x0, y1, z1);
        if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(0.0f, 1.0f);
        fir_gl3d.gl_vertex3f(x0, y1, z0);
        fir_gl3d.gl_end();
        return;
    }
#endif

    if (!fir_gl3d.rgb_buf || !fir_gl3d.z_buf) return;

    /* Quick frustum-behind-camera reject for the prism center */
    FirVec3 vc = fir_gl3d_to_view(cx, cy, cz);
    float rad = hx + hy + hz;
    if (vc.z - rad > -fir_gl3d.znear) return;
    if (-vc.z - rad > fir_gl3d.zfar) return;

    /* Transform 8 corners to view space */
    FirVec3 p000 = fir_gl3d_to_view(x0, y0, z0);
    FirVec3 p100 = fir_gl3d_to_view(x1, y0, z0);
    FirVec3 p010 = fir_gl3d_to_view(x0, y1, z0);
    FirVec3 p110 = fir_gl3d_to_view(x1, y1, z0);
    FirVec3 p001 = fir_gl3d_to_view(x0, y0, z1);
    FirVec3 p101 = fir_gl3d_to_view(x1, y0, z1);
    FirVec3 p011 = fir_gl3d_to_view(x0, y1, z1);
    FirVec3 p111 = fir_gl3d_to_view(x1, y1, z1);

    /* 6 CCW faces */
    fir_gl3d_sw_quad(p011, p111, p110, p010, c_top);    /* Top +Y */
    fir_gl3d_sw_quad(p000, p100, p101, p001, c_bot);    /* Bottom -Y */
    fir_gl3d_sw_quad(p001, p101, p111, p011, c_front);  /* Front +Z */
    fir_gl3d_sw_quad(p100, p000, p010, p110, c_back);   /* Back -Z */
    fir_gl3d_sw_quad(p101, p100, p110, p111, c_right);  /* Right +X */
    fir_gl3d_sw_quad(p000, p001, p011, p010, c_left);   /* Left -X */
}

static void fir_gl3d_sw_save_ppm(const char *path) {
    if (!path || !path[0] || path[0] == '-' || !fir_gl3d.rgb_buf || fir_gl3d.w <= 0 || fir_gl3d.h <= 0) return;
#ifndef _WIN32
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    if (fd < 0) return;
    FILE *f = fdopen(fd, "wb");
    if (!f) { close(fd); return; }
#else
    FILE *f = fopen(path, "wb");
    if (!f) return;
#endif
    fprintf(f, "P6\n%d %d\n255\n", fir_gl3d.w, fir_gl3d.h);
    (void)fwrite(fir_gl3d.rgb_buf, 1, (size_t)fir_gl3d.w * (size_t)fir_gl3d.h * 3u, f);
    fclose(f);
}

static void fir_gl3d_enter_2d_hud(void) {
#ifndef _WIN32
    if (fir_gl3d.hw_gl && !fir_gl3d.in_2d_hud && fir_gl3d.gl_ortho) {
        fir_gl3d.in_2d_hud = 1;
        fir_gl3d.gl_disable(FIR_GL_DEPTH_TEST);
        fir_gl3d.gl_disable(FIR_GL_TEXTURE_2D);
        if (fir_gl3d.wireframe_enabled && fir_gl3d.gl_polygon_mode) {
            fir_gl3d.gl_polygon_mode(FIR_GL_FRONT_AND_BACK, FIR_GL_FILL);
        }
        fir_gl3d.gl_matrix_mode(FIR_GL_PROJECTION);
        fir_gl3d.gl_load_identity();
        fir_gl3d.gl_ortho(0.0, (double)fir_gl3d.w, (double)fir_gl3d.h, 0.0, -1.0, 1.0);
        fir_gl3d.gl_matrix_mode(FIR_GL_MODELVIEW);
        fir_gl3d.gl_load_identity();
    }
#endif
}

uint64_t fir_gl3d_close(void);

uint64_t fir_gl3d_open(uint64_t w_arg, uint64_t h_arg) {
    if (fir_gl3d.inited) {
        (void)fir_gl3d_close();
    }
    memset(&fir_gl3d, 0, sizeof(fir_gl3d));
    int w = (int)(int64_t)w_arg;
    int h = (int)(int64_t)h_arg;
    if (w <= 0 || w > 4096) w = 640;
    if (h <= 0 || h > 4096) h = 480;

    fir_gl3d.w = w;
    fir_gl3d.h = h;
    fir_gl3d.znear = 0.15f;
    fir_gl3d.zfar = 96.0f;
    fir_gl3d.fov_deg = 60.0f;
    fir_gl3d.fog_enabled = 0;
    fir_gl3d.fog_start = 10.0f;
    fir_gl3d.fog_end = 50.0f;
    fir_gl3d.wireframe_enabled = 0;
    float aspect = (float)w / (float)h;
    fir_gl3d.fov_scale_y = (float)(1.0 / tan(60.0 * (3.14159265358979323846 / 360.0)));
    fir_gl3d.fov_scale_x = fir_gl3d.fov_scale_y / aspect;
    /* Default directional light (normalized) */
    {
        float lx = 0.45f, ly = 0.80f, lz = 0.40f;
        float ll = sqrtf(lx * lx + ly * ly + lz * lz);
        fir_gl3d.light_x = lx / ll;
        fir_gl3d.light_y = ly / ll;
        fir_gl3d.light_z = lz / ll;
    }
    fir_gl3d_update_cam_trig();

    int force_headless = fir_gui_is_headless() || (fir_vm_headless_ppm_path() != NULL);

#ifndef _WIN32
    if (!force_headless) {
        void *slib = dlopen("libSDL2-2.0.so.0", RTLD_LAZY);
        void *glib = dlopen("libGL.so.1", RTLD_LAZY);
        if (slib && glib) {
            fir_gl3d.sdl_init = (int (*)(uint32_t))dlsym(slib, "SDL_Init");
            fir_gl3d.sdl_quit = (void (*)(void))dlsym(slib, "SDL_Quit");
            fir_gl3d.sdl_create_win = (void *(*)(const char *, int, int, int, int, uint32_t))dlsym(slib, "SDL_CreateWindow");
            fir_gl3d.sdl_destroy_win = (void (*)(void *))dlsym(slib, "SDL_DestroyWindow");
            fir_gl3d.sdl_gl_create_ctx = (void *(*)(void *))dlsym(slib, "SDL_GL_CreateContext");
            fir_gl3d.sdl_gl_delete_ctx = (void (*)(void *))dlsym(slib, "SDL_GL_DeleteContext");
            fir_gl3d.sdl_gl_swap_win = (void (*)(void *))dlsym(slib, "SDL_GL_SwapWindow");
            fir_gl3d.sdl_gl_set_swap_interval = (int (*)(int))dlsym(slib, "SDL_GL_SetSwapInterval");
            fir_gl3d.sdl_poll_event = (int (*)(void *))dlsym(slib, "SDL_PollEvent");
            fir_gl3d.sdl_get_kbd = (const uint8_t *(*)(int *))dlsym(slib, "SDL_GetKeyboardState");

            fir_gl3d.gl_viewport = (void (*)(int, int, int, int))dlsym(glib, "glViewport");
            fir_gl3d.gl_clear_color = (void (*)(float, float, float, float))dlsym(glib, "glClearColor");
            fir_gl3d.gl_clear = (void (*)(uint32_t))dlsym(glib, "glClear");
            fir_gl3d.gl_enable = (void (*)(uint32_t))dlsym(glib, "glEnable");
            fir_gl3d.gl_disable = (void (*)(uint32_t))dlsym(glib, "glDisable");
            fir_gl3d.gl_matrix_mode = (void (*)(uint32_t))dlsym(glib, "glMatrixMode");
            fir_gl3d.gl_load_identity = (void (*)(void))dlsym(glib, "glLoadIdentity");
            fir_gl3d.gl_frustum = (void (*)(double, double, double, double, double, double))dlsym(glib, "glFrustum");
            fir_gl3d.gl_ortho = (void (*)(double, double, double, double, double, double))dlsym(glib, "glOrtho");
            fir_gl3d.gl_rotatef = (void (*)(float, float, float, float))dlsym(glib, "glRotatef");
            fir_gl3d.gl_translatef = (void (*)(float, float, float))dlsym(glib, "glTranslatef");
            fir_gl3d.gl_begin = (void (*)(uint32_t))dlsym(glib, "glBegin");
            fir_gl3d.gl_end = (void (*)(void))dlsym(glib, "glEnd");
            fir_gl3d.gl_color3ub = (void (*)(uint8_t, uint8_t, uint8_t))dlsym(glib, "glColor3ub");
            fir_gl3d.gl_color4ub = (void (*)(uint8_t, uint8_t, uint8_t, uint8_t))dlsym(glib, "glColor4ub");
            fir_gl3d.gl_tex_coord2f = (void (*)(float, float))dlsym(glib, "glTexCoord2f");
            fir_gl3d.gl_vertex3f = (void (*)(float, float, float))dlsym(glib, "glVertex3f");
            fir_gl3d.gl_vertex2f = (void (*)(float, float))dlsym(glib, "glVertex2f");
            fir_gl3d.gl_gen_textures = (void (*)(int, uint32_t *))dlsym(glib, "glGenTextures");
            fir_gl3d.gl_bind_texture = (void (*)(uint32_t, uint32_t))dlsym(glib, "glBindTexture");
            fir_gl3d.gl_tex_image_2d = (void (*)(uint32_t, int, int, int, int, int, uint32_t, uint32_t, const void *))dlsym(glib, "glTexImage2D");
            fir_gl3d.gl_tex_parameteri = (void (*)(uint32_t, uint32_t, int))dlsym(glib, "glTexParameteri");
            fir_gl3d.gl_delete_textures = (void (*)(int, const uint32_t *))dlsym(glib, "glDeleteTextures");
            fir_gl3d.gl_blend_func = (void (*)(uint32_t, uint32_t))dlsym(glib, "glBlendFunc");
            fir_gl3d.gl_polygon_mode = (void (*)(uint32_t, uint32_t))dlsym(glib, "glPolygonMode");

            if (fir_gl3d.sdl_init && fir_gl3d.sdl_create_win && fir_gl3d.sdl_gl_create_ctx &&
                fir_gl3d.sdl_gl_swap_win && fir_gl3d.gl_viewport && fir_gl3d.gl_clear_color &&
                fir_gl3d.gl_clear && fir_gl3d.gl_enable && fir_gl3d.gl_disable &&
                fir_gl3d.gl_matrix_mode && fir_gl3d.gl_load_identity && fir_gl3d.gl_frustum &&
                fir_gl3d.gl_ortho && fir_gl3d.gl_rotatef && fir_gl3d.gl_translatef &&
                fir_gl3d.gl_begin && fir_gl3d.gl_end && fir_gl3d.gl_color3ub &&
                fir_gl3d.gl_vertex3f && fir_gl3d.gl_vertex2f &&
                fir_gl3d.sdl_init(FIR_SDL_INIT_VIDEO) == 0) {
                fir_gl3d.sdl_win = fir_gl3d.sdl_create_win(
                    "JUDECCA FIR OpenGL 3D",
                    FIR_SDL_WINPOS_CENTERED, FIR_SDL_WINPOS_CENTERED,
                    w, h, FIR_SDL_WIN_OPENGL | FIR_SDL_WIN_SHOWN | FIR_SDL_WIN_RESIZABLE
                );
                if (fir_gl3d.sdl_win) {
                    fir_gl3d.gl_ctx = fir_gl3d.sdl_gl_create_ctx(fir_gl3d.sdl_win);
                }
                if (fir_gl3d.gl_ctx) {
                    fir_gl3d.sdl_lib = slib;
                    fir_gl3d.gl_lib = glib;
                    fir_gl3d.hw_gl = 1;
                    if (fir_gl3d.sdl_gl_set_swap_interval) fir_gl3d.sdl_gl_set_swap_interval(1);
                    fir_gl3d.gl_viewport(0, 0, w, h);
                    fir_gl3d.gl_enable(FIR_GL_DEPTH_TEST);
                    fir_gl3d.gl_enable(FIR_GL_CULL_FACE);
                } else {
                    if (fir_gl3d.sdl_win && fir_gl3d.sdl_destroy_win) fir_gl3d.sdl_destroy_win(fir_gl3d.sdl_win);
                    if (fir_gl3d.sdl_quit) fir_gl3d.sdl_quit();
                    fir_gl3d.sdl_win = NULL;
                }
            }
        }
        if (!fir_gl3d.hw_gl) {
            if (slib) dlclose(slib);
            if (glib) dlclose(glib);
        }
    }
#endif

    if (!fir_gl3d.hw_gl) {
        size_t npix = (size_t)w * (size_t)h;
        fir_gl3d.rgb_buf = (uint8_t *)calloc(npix, 3u);
        fir_gl3d.z_buf = (float *)malloc(npix * sizeof(float));
        if (!fir_gl3d.rgb_buf || !fir_gl3d.z_buf) {
            free(fir_gl3d.rgb_buf);
            free(fir_gl3d.z_buf);
            fir_gl3d.rgb_buf = NULL;
            fir_gl3d.z_buf = NULL;
            return 0ULL;
        }
        for (size_t i = 0; i < npix; i++) fir_gl3d.z_buf[i] = 1e30f;
    }

    fir_gl3d.inited = 1;
    return 1ULL;
}

uint64_t fir_gl3d_begin(uint64_t sky_rgb) {
    if (!fir_gl3d.inited) return 0ULL;
    fir_gl3d.sky_rgb = (uint32_t)(sky_rgb & 0xFFFFFFu);
    fir_gl3d.in_2d_hud = 0;

    uint8_t r = (uint8_t)((fir_gl3d.sky_rgb >> 16) & 0xFFu);
    uint8_t g = (uint8_t)((fir_gl3d.sky_rgb >> 8) & 0xFFu);
    uint8_t b = (uint8_t)(fir_gl3d.sky_rgb & 0xFFu);

#ifndef _WIN32
    if (fir_gl3d.hw_gl && fir_gl3d.gl_clear) {
        fir_gl3d.gl_viewport(0, 0, fir_gl3d.w, fir_gl3d.h);
        fir_gl3d.gl_clear_color((float)r / 255.0f, (float)g / 255.0f, (float)b / 255.0f, 1.0f);
        fir_gl3d.gl_clear(FIR_GL_COLOR_BUFFER_BIT | FIR_GL_DEPTH_BUFFER_BIT);
        fir_gl3d.gl_enable(FIR_GL_DEPTH_TEST);
        fir_gl3d.gl_enable(FIR_GL_CULL_FACE);
        if (fir_gl3d.gl_polygon_mode) {
            fir_gl3d.gl_polygon_mode(FIR_GL_FRONT_AND_BACK,
                fir_gl3d.wireframe_enabled ? FIR_GL_LINE : FIR_GL_FILL);
        }
        if (fir_gl3d.bound_tex >= 1 && fir_gl3d.bound_tex <= FIR_GL3D_MAX_TEXTURES &&
            fir_gl3d.textures[fir_gl3d.bound_tex - 1].used && fir_gl3d.gl_bind_texture) {
            fir_gl3d.gl_enable(FIR_GL_TEXTURE_2D);
            fir_gl3d.gl_bind_texture(FIR_GL_TEXTURE_2D, fir_gl3d.textures[fir_gl3d.bound_tex - 1].gl_id);
        } else {
            fir_gl3d.gl_disable(FIR_GL_TEXTURE_2D);
        }
        return 1ULL;
    }
#endif

    if (fir_gl3d.rgb_buf && fir_gl3d.z_buf) {
        int W = fir_gl3d.w;
        int H = fir_gl3d.h;
        for (int y = 0; y < H; y++) {
            /* Gentle horizon gradient for rich sky depth */
            float t = (float)y / (float)(H > 1 ? H - 1 : 1);
            int gr = (int)r + (int)(t * 28.0f);
            int gg = (int)g + (int)(t * 24.0f);
            int gb = (int)b + (int)(t * 14.0f);
            if (gr > 255) gr = 255;
            if (gg > 255) gg = 255;
            if (gb > 255) gb = 255;
            uint8_t *row = &fir_gl3d.rgb_buf[(size_t)y * (size_t)W * 3u];
            float *zrow = &fir_gl3d.z_buf[(size_t)y * (size_t)W];
            for (int x = 0; x < W; x++) {
                row[x * 3 + 0] = (uint8_t)gr;
                row[x * 3 + 1] = (uint8_t)gg;
                row[x * 3 + 2] = (uint8_t)gb;
                zrow[x] = 1e30f;
            }
        }
    }
    return 1ULL;
}

uint64_t fir_gl3d_camera(uint64_t x100, uint64_t y100, uint64_t z100, uint64_t yaw10, uint64_t pitch10) {
    if (!fir_gl3d.inited) return 0ULL;
    fir_gl3d.cam_x = (float)((double)(int64_t)x100 * 0.01);
    fir_gl3d.cam_y = (float)((double)(int64_t)y100 * 0.01);
    fir_gl3d.cam_z = (float)((double)(int64_t)z100 * 0.01);
    fir_gl3d.yaw_deg = (float)((double)(int64_t)yaw10 * 0.1);
    fir_gl3d.pitch_deg = (float)((double)(int64_t)pitch10 * 0.1);
    if (fir_gl3d.pitch_deg > 85.0f) fir_gl3d.pitch_deg = 85.0f;
    if (fir_gl3d.pitch_deg < -85.0f) fir_gl3d.pitch_deg = -85.0f;
    fir_gl3d_update_cam_trig();
    fir_gl3d.in_2d_hud = 0;

    fir_gl3d_apply_3d_projection();
    return 1ULL;
}

uint64_t fir_gl3d_cube(
    uint64_t x100, uint64_t y100, uint64_t z100, uint64_t size100,
    uint64_t top_rgb, uint64_t side_rgb, uint64_t bot_rgb
) {
    float cx = (float)((double)(int64_t)x100 * 0.01);
    float cy = (float)((double)(int64_t)y100 * 0.01);
    float cz = (float)((double)(int64_t)z100 * 0.01);
    float h  = (float)((double)(int64_t)size100 * 0.005);
    if (h <= 0.0f) return 0ULL;
    fir_gl3d_draw_prism(cx, cy, cz, h, h, h,
        (uint32_t)(top_rgb & 0xFFFFFFu),
        (uint32_t)(side_rgb & 0xFFFFFFu),
        (uint32_t)(bot_rgb & 0xFFFFFFu));
    return 1ULL;
}

uint64_t fir_gl3d_box(
    uint64_t x100, uint64_t y100, uint64_t z100,
    uint64_t sx100, uint64_t sy100, uint64_t sz100,
    uint64_t top_rgb, uint64_t side_rgb
) {
    float cx = (float)((double)(int64_t)x100 * 0.01);
    float cy = (float)((double)(int64_t)y100 * 0.01);
    float cz = (float)((double)(int64_t)z100 * 0.01);
    float hx = (float)((double)(int64_t)sx100 * 0.005);
    float hy = (float)((double)(int64_t)sy100 * 0.005);
    float hz = (float)((double)(int64_t)sz100 * 0.005);
    if (hx <= 0.0f || hy <= 0.0f || hz <= 0.0f) return 0ULL;
    uint32_t bot_rgb = fir_gl3d_shade_rgb((uint32_t)(side_rgb & 0xFFFFFFu), 55, 100);
    fir_gl3d_draw_prism(cx, cy, cz, hx, hy, hz,
        (uint32_t)(top_rgb & 0xFFFFFFu),
        (uint32_t)(side_rgb & 0xFFFFFFu),
        bot_rgb);
    return 1ULL;
}

uint64_t fir_gl3d_hud_rect(uint64_t x_arg, uint64_t y_arg, uint64_t w_arg, uint64_t h_arg, uint64_t rgb_arg) {
    if (!fir_gl3d.inited) return 0ULL;
    int x = (int)(int64_t)x_arg;
    int y = (int)(int64_t)y_arg;
    int w = (int)(int64_t)w_arg;
    int h = (int)(int64_t)h_arg;
    if (w <= 0 || h <= 0) return 0ULL;

    uint32_t rgb = (uint32_t)(rgb_arg & 0xFFFFFFu);
    uint8_t cr = (uint8_t)((rgb >> 16) & 0xFFu);
    uint8_t cg = (uint8_t)((rgb >> 8) & 0xFFu);
    uint8_t cb = (uint8_t)(rgb & 0xFFu);

#ifndef _WIN32
    if (fir_gl3d.hw_gl && fir_gl3d.gl_begin) {
        fir_gl3d_enter_2d_hud();
        fir_gl3d.gl_begin(FIR_GL_QUADS);
        fir_gl3d.gl_color3ub(cr, cg, cb);
        fir_gl3d.gl_vertex2f((float)x, (float)y);
        fir_gl3d.gl_vertex2f((float)((int64_t)x + (int64_t)w), (float)y);
        fir_gl3d.gl_vertex2f((float)((int64_t)x + (int64_t)w), (float)((int64_t)y + (int64_t)h));
        fir_gl3d.gl_vertex2f((float)x, (float)((int64_t)y + (int64_t)h));
        fir_gl3d.gl_end();
        return 1ULL;
    }
#endif

    if (!fir_gl3d.rgb_buf) return 0ULL;
    int64_t x0_64 = (int64_t)x;
    int64_t y0_64 = (int64_t)y;
    int64_t x1_64 = (int64_t)x + (int64_t)w;
    int64_t y1_64 = (int64_t)y + (int64_t)h;
    if (x0_64 < 0) x0_64 = 0;
    if (y0_64 < 0) y0_64 = 0;
    if (x0_64 > (int64_t)fir_gl3d.w) x0_64 = (int64_t)fir_gl3d.w;
    if (y0_64 > (int64_t)fir_gl3d.h) y0_64 = (int64_t)fir_gl3d.h;
    if (x1_64 < 0) x1_64 = 0;
    if (y1_64 < 0) y1_64 = 0;
    if (x1_64 > (int64_t)fir_gl3d.w) x1_64 = (int64_t)fir_gl3d.w;
    if (y1_64 > (int64_t)fir_gl3d.h) y1_64 = (int64_t)fir_gl3d.h;
    int x0 = (int)x0_64;
    int y0 = (int)y0_64;
    int x1 = (int)x1_64;
    int y1 = (int)y1_64;
    for (int py = y0; py < y1; py++) {
        uint8_t *row = &fir_gl3d.rgb_buf[(size_t)py * (size_t)fir_gl3d.w * 3u];
        for (int px = x0; px < x1; px++) {
            row[px * 3 + 0] = cr;
            row[px * 3 + 1] = cg;
            row[px * 3 + 2] = cb;
        }
    }
    return 1ULL;
}

uint64_t fir_gl3d_hud_num(uint64_t x_arg, uint64_t y_arg, uint64_t val, uint64_t rgb_arg) {
    if (!fir_gl3d.inited) return 0ULL;
    int32_t x = (int32_t)(int64_t)x_arg;
    int32_t y = (int32_t)(int64_t)y_arg;
    int digits[20];
    int n = 0;
    if (val == 0) {
        digits[n++] = 0;
    } else {
        uint64_t v = val;
        while (v > 0 && n < 20) {
            digits[n++] = (int)(v % 10ULL);
            v /= 10ULL;
        }
    }
    int32_t cx = x;
    for (int i = n - 1; i >= 0; i--) {
        int d = digits[i];
        if (d >= 0 && d <= 9) {
            for (int r = 0; r < 7; r++) {
                uint8_t bits = FIR_FONT_5X7[d][r];
                for (int col = 0; col < 5; col++) {
                    if (bits & (1u << (4 - col))) {
                        (void)fir_gl3d_hud_rect(
                            (uint64_t)(int64_t)(cx + col * 2),
                            (uint64_t)(int64_t)(y + r * 2),
                            2ULL, 2ULL, rgb_arg
                        );
                    }
                }
            }
        }
        cx += 12;
    }
    return 1ULL;
}

static uint64_t fir_gl3d_now_ns(void) {
#ifdef _WIN32
    return (uint64_t)GetTickCount64() * 1000000ULL;
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0ULL;
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
#endif
}

static void fir_gl3d_tick_fps(void) {
    uint64_t now_ns = fir_gl3d_now_ns();
    if (fir_gl3d.fps_window_start_ns == 0ULL) {
        fir_gl3d.fps_window_start_ns = now_ns;
        fir_gl3d.fps_window_frames = 1ULL;
        return;
    }
    fir_gl3d.fps_window_frames++;
    uint64_t elapsed_ns = (now_ns >= fir_gl3d.fps_window_start_ns)
        ? (now_ns - fir_gl3d.fps_window_start_ns) : 0ULL;
    if (elapsed_ns >= 250000000ULL) {
        uint64_t fps = (fir_gl3d.fps_window_frames * 1000000000ULL + elapsed_ns / 2ULL) / elapsed_ns;
        if (fps == 0ULL && fir_gl3d.fps_window_frames > 0ULL) fps = 1ULL;
        fir_gl3d.fps_current = fps;
        fir_gl3d.fps_window_start_ns = now_ns;
        fir_gl3d.fps_window_frames = 0ULL;
    } else if (fir_gl3d.fps_current == 0ULL && elapsed_ns > 0ULL) {
        uint64_t fps = (fir_gl3d.fps_window_frames * 1000000000ULL + elapsed_ns / 2ULL) / elapsed_ns;
        if (fps == 0ULL) fps = 1ULL;
        fir_gl3d.fps_current = fps;
    }
}

uint64_t fir_gl3d_fps(void) {
    if (!fir_gl3d.inited) return 0ULL;
    return fir_gl3d.fps_current;
}

uint64_t fir_gl3d_present(void) {
    if (!fir_gl3d.inited) return 1ULL;
    const char *ppm = fir_vm_headless_ppm_path();
    if (!fir_gl3d.hw_gl) {
        if (ppm) fir_gl3d_sw_save_ppm(ppm);
        fir_gl3d_tick_fps();
        return (uint64_t)fir_gl3d.quit;
    }
#ifndef _WIN32
    if (fir_gl3d.sdl_poll_event) {
        uint8_t ev[64];
        while (fir_gl3d.sdl_poll_event(ev)) {
            uint32_t ev_type = 0;
            memcpy(&ev_type, ev, sizeof(ev_type));
            if (ev_type == FIR_SDL_EVENT_QUIT) {
                fir_gl3d.quit = 1;
            } else if (ev_type == FIR_SDL_EVENT_WINDOWEVENT) {
                uint8_t wev = ev[12];
                if (wev == FIR_SDL_WINDOWEVENT_CLOSE) {
                    fir_gl3d.quit = 1;
                } else if (wev == FIR_SDL_WINDOWEVENT_RESIZED || wev == FIR_SDL_WINDOWEVENT_SIZE_CHANGED) {
                    int32_t nw = 0, nh = 0;
                    memcpy(&nw, ev + 16, sizeof(nw));
                    memcpy(&nh, ev + 20, sizeof(nh));
                    if (nw > 0 && nw <= 8192 && nh > 0 && nh <= 8192) {
                        fir_gl3d.w = nw;
                        fir_gl3d.h = nh;
                        fir_gl3d.fov_scale_x = fir_gl3d.fov_scale_y / ((float)nw / (float)nh);
                        if (fir_gl3d.gl_viewport) {
                            fir_gl3d.gl_viewport(0, 0, nw, nh);
                        }
                        if (!fir_gl3d.in_2d_hud) {
                            fir_gl3d_apply_3d_projection();
                        }
                    }
                }
            } else if (ev_type == FIR_SDL_EVENT_MOUSEMOTION) {
                uint32_t state = 0;
                int32_t mx = 0, my = 0;
                memcpy(&state, ev + 16, sizeof(state));
                memcpy(&mx, ev + 20, sizeof(mx));
                memcpy(&my, ev + 24, sizeof(my));
                fir_gl3d.mouse_btn = state;
                fir_gl3d.mouse_x = mx;
                fir_gl3d.mouse_y = my;
            } else if (ev_type == FIR_SDL_EVENT_MOUSEBUTTONDOWN || ev_type == FIR_SDL_EVENT_MOUSEBUTTONUP) {
                uint8_t btn = ev[16];
                int32_t mx = 0, my = 0;
                memcpy(&mx, ev + 20, sizeof(mx));
                memcpy(&my, ev + 24, sizeof(my));
                fir_gl3d.mouse_x = mx;
                fir_gl3d.mouse_y = my;
                if (btn >= 1u && btn <= 31u) {
                    uint32_t mask = 1u << (btn - 1u);
                    if (ev_type == FIR_SDL_EVENT_MOUSEBUTTONDOWN) {
                        fir_gl3d.mouse_btn |= mask;
                    } else {
                        fir_gl3d.mouse_btn &= ~mask;
                    }
                }
            }
        }
    }
    if (fir_gl3d.sdl_gl_swap_win && fir_gl3d.sdl_win) {
        fir_gl3d.sdl_gl_swap_win(fir_gl3d.sdl_win);
    }
#endif
    fir_gl3d_tick_fps();
    return (uint64_t)fir_gl3d.quit;
}

uint64_t fir_gl3d_key(uint64_t scancode) {
    if (scancode == 255ULL) return (uint64_t)(fir_gl3d.quit ? 1ULL : 0ULL);
    if (scancode == 254ULL) return (!fir_gl3d.hw_gl || fir_gui_is_headless()) ? 1ULL : 0ULL;
#ifndef _WIN32
    if (fir_gl3d.hw_gl && fir_gl3d.sdl_get_kbd) {
        int numkeys = 0;
        const uint8_t *st = fir_gl3d.sdl_get_kbd(&numkeys);
        if (st && scancode < (uint64_t)numkeys) {
            return st[scancode] ? 1ULL : 0ULL;
        }
    }
#endif
    return 0ULL;
}

uint64_t fir_gl3d_close(void) {
    if (!fir_gl3d.inited) {
        free(fir_gl3d.rgb_buf);
        free(fir_gl3d.z_buf);
        memset(&fir_gl3d, 0, sizeof(fir_gl3d));
        return 0ULL;
    }
    const char *ppm = fir_vm_headless_ppm_path();
    if (!fir_gl3d.hw_gl && ppm) {
        fir_gl3d_sw_save_ppm(ppm);
    }
    for (int i = 0; i < FIR_GL3D_MAX_TEXTURES; i++) {
        if (fir_gl3d.textures[i].used) {
#ifndef _WIN32
            if (fir_gl3d.hw_gl && fir_gl3d.textures[i].gl_id && fir_gl3d.gl_delete_textures) {
                uint32_t tid = fir_gl3d.textures[i].gl_id;
                fir_gl3d.gl_delete_textures(1, &tid);
            }
#endif
            free(fir_gl3d.textures[i].rgba);
            fir_gl3d.textures[i].rgba = NULL;
            fir_gl3d.textures[i].gl_id = 0;
            fir_gl3d.textures[i].used = 0;
        }
    }
    for (int i = 0; i < FIR_GL3D_MAX_MESHES; i++) {
        if (fir_gl3d.meshes[i].used) {
            free(fir_gl3d.meshes[i].tris);
            fir_gl3d.meshes[i].tris = NULL;
            fir_gl3d.meshes[i].tri_count = 0;
            fir_gl3d.meshes[i].used = 0;
        }
    }
#ifndef _WIN32
    if (fir_gl3d.hw_gl) {
        if (fir_gl3d.gl_ctx && fir_gl3d.sdl_gl_delete_ctx) fir_gl3d.sdl_gl_delete_ctx(fir_gl3d.gl_ctx);
        if (fir_gl3d.sdl_win && fir_gl3d.sdl_destroy_win) fir_gl3d.sdl_destroy_win(fir_gl3d.sdl_win);
        if (fir_gl3d.sdl_quit) fir_gl3d.sdl_quit();
        if (fir_gl3d.gl_lib) dlclose(fir_gl3d.gl_lib);
        if (fir_gl3d.sdl_lib) dlclose(fir_gl3d.sdl_lib);
    }
#endif
    free(fir_gl3d.rgb_buf);
    free(fir_gl3d.z_buf);
    memset(&fir_gl3d, 0, sizeof(fir_gl3d));
    return 0ULL;
}


/* =========================================================================
 * Part C: OpenGL 3D v1.6.0 Parity — Queries, Input, Textures, Primitives,
 *         Wavefront .obj Mesh Loader, Lighting, Blending & 5x7 HUD Text
 * ========================================================================= */

uint64_t fir_gl3d_width(void) {
    return fir_gl3d.inited ? (uint64_t)fir_gl3d.w : 0ULL;
}

uint64_t fir_gl3d_height(void) {
    return fir_gl3d.inited ? (uint64_t)fir_gl3d.h : 0ULL;
}

int64_t fir_gl3d_key_down(int64_t scancode) {
    if (!fir_gl3d.inited || scancode < 0) return 0;
#ifndef _WIN32
    if (fir_gl3d.hw_gl && fir_gl3d.sdl_get_kbd) {
        int numkeys = 0;
        const uint8_t *st = fir_gl3d.sdl_get_kbd(&numkeys);
        if (st && scancode < (int64_t)numkeys) {
            return st[scancode] ? 1 : 0;
        }
    }
#endif
    return 0;
}

int64_t fir_gl3d_mouse_x(void) {
    return fir_gl3d.inited ? (int64_t)fir_gl3d.mouse_x : 0;
}

int64_t fir_gl3d_mouse_y(void) {
    return fir_gl3d.inited ? (int64_t)fir_gl3d.mouse_y : 0;
}

int64_t fir_gl3d_mouse_btn(void) {
    return fir_gl3d.inited ? (int64_t)fir_gl3d.mouse_btn : 0;
}

/* --- Safe Path Validation & File Reader (O_NOFOLLOW, rejects .. and leading -) --- */

static int fir_gl3d_path_is_safe(const char *path) {
    if (!path || path[0] == '\0' || path[0] == '-') return 0;
    size_t len = strlen(path);
    if (len > 4096U) return 0;
    if (strcmp(path, "..") == 0) return 0;
    if (strncmp(path, "../", 3U) == 0 || strncmp(path, "..\\", 3U) == 0) return 0;
    if (strstr(path, "/../") != NULL || strstr(path, "\\..\\") != NULL) return 0;
    if (len >= 3U && (strcmp(path + len - 3U, "/..") == 0 || strcmp(path + len - 3U, "\\..") == 0)) return 0;
    return 1;
}

static uint8_t *fir_gl3d_read_file_safe(const char *path, size_t max_bytes, size_t *out_len) {
    if (!fir_gl3d_path_is_safe(path) || !out_len) return NULL;
    *out_len = 0U;
#ifdef _WIN32
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long sz = ftell(f);
    if (sz <= 0 || (size_t)sz > max_bytes) { fclose(f); return NULL; }
    if (fseek(f, 0, SEEK_SET) != 0) { fclose(f); return NULL; }
    uint8_t *buf = (uint8_t *)malloc((size_t)sz + 1U);
    if (!buf) { fclose(f); return NULL; }
    size_t got = fread(buf, 1U, (size_t)sz, f);
    fclose(f);
    if (got != (size_t)sz) { free(buf); return NULL; }
    buf[got] = 0;
    *out_len = got;
    return buf;
#else
    int flags = O_RDONLY;
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
    int fd = open(path, flags);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || (size_t)st.st_size > max_bytes) {
        close(fd);
        return NULL;
    }
    size_t total = (size_t)st.st_size;
    uint8_t *buf = (uint8_t *)malloc(total + 1U);
    if (!buf) {
        close(fd);
        return NULL;
    }
    size_t off = 0U;
    while (off < total) {
        ssize_t r = read(fd, buf + off, total - off);
        if (r <= 0) {
            if (r < 0 && errno == EINTR) continue;
            free(buf);
            close(fd);
            return NULL;
        }
        off += (size_t)r;
    }
    close(fd);
    buf[total] = 0;
    *out_len = total;
    return buf;
#endif
}

/* --- Pure C99 Image Decoders (PPM P6, BMP 24/32, TGA 24/32) + dlopen libpng16 --- */

static uint16_t fir_gl3d_le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t fir_gl3d_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static int fir_gl3d_ppm_next_u32(const uint8_t *buf, size_t len, size_t *pos, uint32_t *out) {
    size_t i = *pos;
    while (i < len) {
        if (buf[i] == '#') {
            while (i < len && buf[i] != '\n') i++;
        } else if (buf[i] == ' ' || buf[i] == '\t' || buf[i] == '\r' || buf[i] == '\n') {
            i++;
        } else {
            break;
        }
    }
    if (i >= len || buf[i] < '0' || buf[i] > '9') return 0;
    uint64_t v = 0;
    while (i < len && buf[i] >= '0' && buf[i] <= '9') {
        v = v * 10ULL + (uint64_t)(buf[i] - '0');
        if (v > 0xFFFFFFFFULL) return 0;
        i++;
    }
    *pos = i;
    *out = (uint32_t)v;
    return 1;
}

#ifndef _WIN32
typedef struct {
    void *opaque;
    uint32_t version;
    uint32_t width;
    uint32_t height;
    uint32_t format;
    uint32_t flags;
    uint32_t colormap_entries;
    uint32_t warning_or_error;
    char message[64];
} FirGl3dPngImage;

static int fir_gl3d_safe_rgba_bytes(uint32_t w, uint32_t h, size_t *out_bytes) {
    if (w == 0U || h == 0U || w > FIR_GL3D_MAX_TEX_DIM || h > FIR_GL3D_MAX_TEX_DIM) return 0;
    size_t sw = (size_t)w;
    size_t sh = (size_t)h;
    if (sw > SIZE_MAX / 4U || sh > (SIZE_MAX / 4U) / sw) return 0;
    if (out_bytes) *out_bytes = sw * sh * 4U;
    return 1;
}

static uint8_t *fir_gl3d_decode_png_dlopen(const uint8_t *buf, size_t len, uint32_t *out_w, uint32_t *out_h) {
    if (len < 8U || memcmp(buf, "\x89PNG\r\n\x1a\n", 8U) != 0) return NULL;
    void *plib = dlopen("libpng16.so.16", RTLD_LAZY | RTLD_LOCAL);
    if (!plib) plib = dlopen("libpng.so", RTLD_LAZY | RTLD_LOCAL);
    if (!plib) return NULL;
    int (*fn_begin)(FirGl3dPngImage *, const void *, size_t) = NULL;
    int (*fn_finish)(FirGl3dPngImage *, const void *, void *, int32_t, void *) = NULL;
    void (*fn_free)(FirGl3dPngImage *) = NULL;
    void *sym_begin  = dlsym(plib, "png_image_begin_read_from_memory");
    void *sym_finish = dlsym(plib, "png_image_finish_read");
    void *sym_free   = dlsym(plib, "png_image_free");
    if (sym_begin)  memcpy(&fn_begin,  &sym_begin,  sizeof(fn_begin));
    if (sym_finish) memcpy(&fn_finish, &sym_finish, sizeof(fn_finish));
    if (sym_free)   memcpy(&fn_free,   &sym_free,   sizeof(fn_free));
    if (!fn_begin || !fn_finish || !fn_free) {
        dlclose(plib);
        return NULL;
    }
    FirGl3dPngImage img;
    memset(&img, 0, sizeof(img));
    img.version = 1U; /* PNG_IMAGE_VERSION */
    if (!fn_begin(&img, buf, len)) {
        fn_free(&img);
        dlclose(plib);
        return NULL;
    }
    size_t rgba_bytes = 0U;
    if (!fir_gl3d_safe_rgba_bytes(img.width, img.height, &rgba_bytes)) {
        fn_free(&img);
        dlclose(plib);
        return NULL;
    }
    img.format = 3U; /* PNG_FORMAT_RGBA */
    uint8_t *rgba = (uint8_t *)malloc(rgba_bytes);
    if (!rgba) {
        fn_free(&img);
        dlclose(plib);
        return NULL;
    }
    int ok = fn_finish(&img, NULL, rgba, 0, NULL);
    fn_free(&img);
    dlclose(plib);
    if (!ok) {
        free(rgba);
        return NULL;
    }
    *out_w = img.width;
    *out_h = img.height;
    return rgba;
}
#endif

static uint8_t *fir_gl3d_decode_image_rgba(const uint8_t *buf, size_t len, uint32_t *out_w, uint32_t *out_h) {
    if (!buf || len < 12U || !out_w || !out_h) return NULL;

    /* 1. PPM P6 */
    if (buf[0] == 'P' && buf[1] == '6' &&
        (buf[2] == ' ' || buf[2] == '\t' || buf[2] == '\r' || buf[2] == '\n' || buf[2] == '#')) {
        size_t pos = 2U;
        uint32_t w = 0, h = 0, maxv = 0;
        if (!fir_gl3d_ppm_next_u32(buf, len, &pos, &w) ||
            !fir_gl3d_ppm_next_u32(buf, len, &pos, &h) ||
            !fir_gl3d_ppm_next_u32(buf, len, &pos, &maxv)) {
            return NULL;
        }
        size_t rgba_bytes = 0U;
        if (!fir_gl3d_safe_rgba_bytes(w, h, &rgba_bytes) || maxv != 255U) {
            return NULL;
        }
        if (pos >= len) return NULL;
        pos++;
        size_t npix = (size_t)w * (size_t)h;
        if (npix > (len - pos) / 3U) return NULL;
        uint8_t *rgba = (uint8_t *)malloc(rgba_bytes);
        if (!rgba) return NULL;
        for (size_t i = 0; i < npix; i++) {
            rgba[i * 4U + 0U] = buf[pos + i * 3U + 0U];
            rgba[i * 4U + 1U] = buf[pos + i * 3U + 1U];
            rgba[i * 4U + 2U] = buf[pos + i * 3U + 2U];
            rgba[i * 4U + 3U] = 255U;
        }
        *out_w = w;
        *out_h = h;
        return rgba;
    }

    /* 2. Uncompressed BMP 24/32 */
    if (len >= 54U && buf[0] == 'B' && buf[1] == 'M') {
        uint32_t px_off = fir_gl3d_le32(buf + 10);
        uint32_t dib_sz = fir_gl3d_le32(buf + 14);
        int32_t  bw     = (int32_t)fir_gl3d_le32(buf + 18);
        int32_t  bh     = (int32_t)fir_gl3d_le32(buf + 22);
        uint16_t bpp    = fir_gl3d_le16(buf + 28);
        uint32_t comp   = fir_gl3d_le32(buf + 30);
        if (dib_sz >= 40U && bw > 0 && bh != 0 && bh != INT32_MIN && (bpp == 24U || bpp == 32U) && comp == 0U) {
            int top_down = (bh < 0);
            uint32_t w = (uint32_t)bw;
            uint32_t h = (uint32_t)(top_down ? -bh : bh);
            size_t rgba_bytes = 0U;
            if (fir_gl3d_safe_rgba_bytes(w, h, &rgba_bytes)) {
                size_t bpp_bytes = (size_t)(bpp / 8U);
                size_t row_stride = ((size_t)w * bpp_bytes + 3U) & ~(size_t)3U;
                if ((size_t)px_off <= len && row_stride > 0U && row_stride <= (len - (size_t)px_off) / (size_t)h) {
                    uint8_t *rgba = (uint8_t *)malloc(rgba_bytes);
                    if (!rgba) return NULL;
                    for (uint32_t y = 0; y < h; y++) {
                        uint32_t sy = top_down ? y : (h - 1U - y);
                        const uint8_t *src = buf + px_off + (size_t)sy * row_stride;
                        uint8_t *dst = rgba + (size_t)y * (size_t)w * 4U;
                        for (uint32_t x = 0; x < w; x++) {
                            dst[x * 4U + 0U] = src[x * bpp_bytes + 2U];
                            dst[x * 4U + 1U] = src[x * bpp_bytes + 1U];
                            dst[x * 4U + 2U] = src[x * bpp_bytes + 0U];
                            dst[x * 4U + 3U] = (bpp == 32U) ? src[x * 4U + 3U] : 255U;
                        }
                    }
                    *out_w = w;
                    *out_h = h;
                    return rgba;
                }
            }
        }
        return NULL;
    }

    /* 3. PNG via optional dlopen("libpng16.so.16") */
#ifndef _WIN32
    if (len >= 8U && memcmp(buf, "\x89PNG\r\n\x1a\n", 8U) == 0) {
        return fir_gl3d_decode_png_dlopen(buf, len, out_w, out_h);
    }
#endif

    /* 4. TGA 24/32 (uncompressed type 2 or RLE type 10) */
    if (len >= 18U) {
        uint8_t id_len   = buf[0];
        uint8_t cmap_typ = buf[1];
        uint8_t img_typ  = buf[2];
        uint16_t w       = fir_gl3d_le16(buf + 12);
        uint16_t h       = fir_gl3d_le16(buf + 14);
        uint8_t bpp      = buf[16];
        uint8_t desc     = buf[17];
        size_t rgba_bytes = 0U;
        if (cmap_typ == 0U && (img_typ == 2U || img_typ == 10U) &&
            (bpp == 24U || bpp == 32U) &&
            fir_gl3d_safe_rgba_bytes((uint32_t)w, (uint32_t)h, &rgba_bytes)) {
            size_t pos = 18U + (size_t)id_len;
            size_t bpp_bytes = (size_t)(bpp / 8U);
            size_t npix = (size_t)w * (size_t)h;
            if (pos >= len) return NULL;
            uint8_t *raw = (uint8_t *)malloc(rgba_bytes);
            if (!raw) return NULL;
            if (img_typ == 2U) {
                if (npix > (len - pos) / bpp_bytes) { free(raw); return NULL; }
                for (size_t i = 0; i < npix; i++) {
                    const uint8_t *p = buf + pos + i * bpp_bytes;
                    raw[i * 4U + 0U] = p[2];
                    raw[i * 4U + 1U] = p[1];
                    raw[i * 4U + 2U] = p[0];
                    raw[i * 4U + 3U] = (bpp == 32U) ? p[3] : 255U;
                }
            } else {
                size_t i = 0;
                while (i < npix) {
                    if (pos >= len) { free(raw); return NULL; }
                    uint8_t hdr = buf[pos++];
                    size_t cnt = (size_t)(hdr & 0x7FU) + 1U;
                    if (i + cnt > npix) { free(raw); return NULL; }
                    if (hdr & 0x80U) {
                        if (pos + bpp_bytes > len) { free(raw); return NULL; }
                        uint8_t r = buf[pos + 2], g = buf[pos + 1], b = buf[pos + 0];
                        uint8_t a = (bpp == 32U) ? buf[pos + 3] : 255U;
                        pos += bpp_bytes;
                        for (size_t k = 0; k < cnt; k++, i++) {
                            raw[i * 4U + 0U] = r;
                            raw[i * 4U + 1U] = g;
                            raw[i * 4U + 2U] = b;
                            raw[i * 4U + 3U] = a;
                        }
                    } else {
                        if (pos + cnt * bpp_bytes > len) { free(raw); return NULL; }
                        for (size_t k = 0; k < cnt; k++, i++) {
                            const uint8_t *p = buf + pos;
                            raw[i * 4U + 0U] = p[2];
                            raw[i * 4U + 1U] = p[1];
                            raw[i * 4U + 2U] = p[0];
                            raw[i * 4U + 3U] = (bpp == 32U) ? p[3] : 255U;
                            pos += bpp_bytes;
                        }
                    }
                }
            }
            /* Flip vertically if bottom-left origin (bit 5 of descriptor == 0) */
            if ((desc & 0x20U) == 0U) {
                size_t row_bytes = (size_t)w * 4U;
                uint8_t *tmp = (uint8_t *)malloc(row_bytes);
                if (!tmp) {
                    free(raw);
                    return NULL;
                }
                for (uint32_t y = 0; y < (uint32_t)h / 2U; y++) {
                    uint8_t *r0 = raw + (size_t)y * row_bytes;
                    uint8_t *r1 = raw + (size_t)(h - 1U - y) * row_bytes;
                    memcpy(tmp, r0, row_bytes);
                    memcpy(r0, r1, row_bytes);
                    memcpy(r1, tmp, row_bytes);
                }
                free(tmp);
            }
            *out_w = (uint32_t)w;
            *out_h = (uint32_t)h;
            return raw;
        }
    }

    return NULL;
}

static int64_t fir_gl3d_upload_rgba_texture(uint8_t *rgba, uint32_t w, uint32_t h) {
    if (!fir_gl3d.inited || !rgba || !fir_gl3d_safe_rgba_bytes(w, h, NULL)) {
        free(rgba);
        return 0;
    }
    int slot = -1;
    for (int i = 0; i < FIR_GL3D_MAX_TEXTURES; i++) {
        if (!fir_gl3d.textures[i].used) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        free(rgba);
        return 0;
    }

    uint32_t gl_id = 0U;
#ifndef _WIN32
    if (fir_gl3d.hw_gl && fir_gl3d.gl_gen_textures && fir_gl3d.gl_bind_texture &&
        fir_gl3d.gl_tex_image_2d && fir_gl3d.gl_tex_parameteri) {
        fir_gl3d.gl_gen_textures(1, &gl_id);
        if (gl_id != 0U) {
            fir_gl3d.gl_bind_texture(FIR_GL_TEXTURE_2D, gl_id);
            fir_gl3d.gl_tex_parameteri(FIR_GL_TEXTURE_2D, FIR_GL_TEXTURE_MIN_FILTER, (int)FIR_GL_LINEAR);
            fir_gl3d.gl_tex_parameteri(FIR_GL_TEXTURE_2D, FIR_GL_TEXTURE_MAG_FILTER, (int)FIR_GL_LINEAR);
            fir_gl3d.gl_tex_parameteri(FIR_GL_TEXTURE_2D, FIR_GL_TEXTURE_WRAP_S, (int)FIR_GL_REPEAT);
            fir_gl3d.gl_tex_parameteri(FIR_GL_TEXTURE_2D, FIR_GL_TEXTURE_WRAP_T, (int)FIR_GL_REPEAT);
            fir_gl3d.gl_tex_image_2d(
                FIR_GL_TEXTURE_2D, 0, (int)FIR_GL_RGBA,
                (int)w, (int)h, 0,
                FIR_GL_RGBA, FIR_GL_UNSIGNED_BYTE, rgba
            );
            /* Restore previously bound texture */
            if (fir_gl3d.bound_tex >= 1 && fir_gl3d.bound_tex <= FIR_GL3D_MAX_TEXTURES &&
                fir_gl3d.textures[fir_gl3d.bound_tex - 1].used) {
                fir_gl3d.gl_bind_texture(FIR_GL_TEXTURE_2D, fir_gl3d.textures[fir_gl3d.bound_tex - 1].gl_id);
            } else {
                fir_gl3d.gl_bind_texture(FIR_GL_TEXTURE_2D, 0U);
            }
        }
    }
#endif

    fir_gl3d.textures[slot].used = 1;
    fir_gl3d.textures[slot].gl_id = gl_id;
    fir_gl3d.textures[slot].w = w;
    fir_gl3d.textures[slot].h = h;
    fir_gl3d.textures[slot].rgba = rgba;
    return (int64_t)(slot + 1);
}

int64_t fir_gl3d_tex_checker(int64_t size, int64_t rgb1, int64_t rgb2) {
    if (!fir_gl3d.inited) return 0;
    int sz = (int)size;
    if (sz <= 0) sz = 64;
    if (sz < 8) sz = 8;
    if (sz > 512) sz = 512;

    uint32_t c1 = (uint32_t)((uint64_t)rgb1 & 0xFFFFFFU);
    uint32_t c2 = (uint32_t)((uint64_t)rgb2 & 0xFFFFFFU);
    uint8_t *rgba = (uint8_t *)malloc((size_t)sz * (size_t)sz * 4U);
    if (!rgba) return 0;

    int cell = sz / 8;
    if (cell < 1) cell = 1;
    for (int y = 0; y < sz; y++) {
        for (int x = 0; x < sz; x++) {
            uint32_t c = (((x / cell) + (y / cell)) & 1) ? c2 : c1;
            size_t idx = ((size_t)y * (size_t)sz + (size_t)x) * 4U;
            rgba[idx + 0U] = (uint8_t)((c >> 16) & 0xFFU);
            rgba[idx + 1U] = (uint8_t)((c >> 8) & 0xFFU);
            rgba[idx + 2U] = (uint8_t)(c & 0xFFU);
            rgba[idx + 3U] = 255U;
        }
    }
    return fir_gl3d_upload_rgba_texture(rgba, (uint32_t)sz, (uint32_t)sz);
}

int64_t fir_gl3d_tex_load(const char *path) {
    if (!fir_gl3d.inited || !path) return 0;
    size_t len = 0U;
    uint8_t *file_buf = fir_gl3d_read_file_safe(path, 32U * 1024U * 1024U, &len);
    if (!file_buf) return 0;
    uint32_t w = 0, h = 0;
    uint8_t *rgba = fir_gl3d_decode_image_rgba(file_buf, len, &w, &h);
    free(file_buf);
    if (!rgba) return 0;
    if (!fir_gl3d_safe_rgba_bytes(w, h, NULL)) {
        free(rgba);
        return 0;
    }
    return fir_gl3d_upload_rgba_texture(rgba, w, h);
}

int64_t fir_gl3d_tex_bind(int64_t handle) {
    if (!fir_gl3d.inited) return 0;
    if (handle == 0) {
        fir_gl3d.bound_tex = 0;
#ifndef _WIN32
        if (fir_gl3d.hw_gl && fir_gl3d.gl_disable && fir_gl3d.gl_bind_texture) {
            fir_gl3d.gl_disable(FIR_GL_TEXTURE_2D);
            fir_gl3d.gl_bind_texture(FIR_GL_TEXTURE_2D, 0U);
        }
#endif
        return 1;
    }
    if (handle < 1 || handle > FIR_GL3D_MAX_TEXTURES) return 0;
    FirGl3dTexSlot *slot = &fir_gl3d.textures[handle - 1];
    if (!slot->used) return 0;
    fir_gl3d.bound_tex = (int)handle;
#ifndef _WIN32
    if (fir_gl3d.hw_gl && !fir_gl3d.in_2d_hud && fir_gl3d.gl_enable && fir_gl3d.gl_bind_texture) {
        fir_gl3d.gl_enable(FIR_GL_TEXTURE_2D);
        fir_gl3d.gl_bind_texture(FIR_GL_TEXTURE_2D, slot->gl_id);
    }
#endif
    return 1;
}

int64_t fir_gl3d_tex_free(int64_t handle) {
    if (!fir_gl3d.inited || handle < 1 || handle > FIR_GL3D_MAX_TEXTURES) return 0;
    FirGl3dTexSlot *slot = &fir_gl3d.textures[handle - 1];
    if (!slot->used) return 0;
    if (fir_gl3d.bound_tex == (int)handle) {
        (void)fir_gl3d_tex_bind(0);
    }
#ifndef _WIN32
    if (fir_gl3d.hw_gl && slot->gl_id && fir_gl3d.gl_delete_textures) {
        uint32_t tid = slot->gl_id;
        fir_gl3d.gl_delete_textures(1, &tid);
    }
#endif
    free(slot->rgba);
    slot->rgba = NULL;
    slot->gl_id = 0U;
    slot->w = 0U;
    slot->h = 0U;
    slot->used = 0;
    return 1;
}

/* --- Lighting, Blending, and 3D Primitives --- */

int64_t fir_gl3d_light(int64_t x, int64_t y, int64_t z) {
    if (!fir_gl3d.inited) return 0;
    float lx = (float)((double)x * 0.001);
    float ly = (float)((double)y * 0.001);
    float lz = (float)((double)z * 0.001);
    float len = sqrtf(lx * lx + ly * ly + lz * lz);
    if (len > 1e-6f) {
        fir_gl3d.light_x = lx / len;
        fir_gl3d.light_y = ly / len;
        fir_gl3d.light_z = lz / len;
    } else {
        fir_gl3d.light_x = 0.0f;
        fir_gl3d.light_y = 1.0f;
        fir_gl3d.light_z = 0.0f;
    }
    return 1;
}

int64_t fir_gl3d_blend(int64_t enable) {
    if (!fir_gl3d.inited) return 0;
    fir_gl3d.blend_enabled = enable ? 1 : 0;
#ifndef _WIN32
    if (fir_gl3d.hw_gl && fir_gl3d.gl_enable && fir_gl3d.gl_disable) {
        if (fir_gl3d.blend_enabled) {
            fir_gl3d.gl_enable(FIR_GL_BLEND);
            if (fir_gl3d.gl_blend_func) {
                fir_gl3d.gl_blend_func(FIR_GL_SRC_ALPHA, FIR_GL_ONE_MINUS_SRC_ALPHA);
            }
        } else {
            fir_gl3d.gl_disable(FIR_GL_BLEND);
        }
    }
#endif
    return 1;
}

int64_t fir_gl3d_tri(
    int64_t x1, int64_t y1, int64_t z1,
    int64_t x2, int64_t y2, int64_t z2,
    int64_t x3, int64_t y3, int64_t z3,
    int64_t rgb
) {
    if (!fir_gl3d.inited) return 0;
    float p1x = (float)((double)x1 * 0.001);
    float p1y = (float)((double)y1 * 0.001);
    float p1z = (float)((double)z1 * 0.001);
    float p2x = (float)((double)x2 * 0.001);
    float p2y = (float)((double)y2 * 0.001);
    float p2z = (float)((double)z2 * 0.001);
    float p3x = (float)((double)x3 * 0.001);
    float p3y = (float)((double)y3 * 0.001);
    float p3z = (float)((double)z3 * 0.001);

    float e1x = p2x - p1x, e1y = p2y - p1y, e1z = p2z - p1z;
    float e2x = p3x - p1x, e2y = p3y - p1y, e2z = p3z - p1z;
    float nx = e1y * e2z - e1z * e2y;
    float ny = e1z * e2x - e1x * e2z;
    float nz = e1x * e2y - e1y * e2x;
    float nl = sqrtf(nx * nx + ny * ny + nz * nz);
    if (nl > 1e-7f) { nx /= nl; ny /= nl; nz /= nl; }
    else { nx = 0.0f; ny = 1.0f; nz = 0.0f; }

    uint8_t cr = 0, cg = 0, cb = 0;
    fir_gl3d_light_color(nx, ny, nz, (uint32_t)((uint64_t)rgb & 0xFFFFFFU), &cr, &cg, &cb);

#ifndef _WIN32
    if (fir_gl3d.hw_gl && fir_gl3d.gl_begin) {
        uint8_t r1 = cr, g1 = cg, b1 = cb;
        uint8_t r2 = cr, g2 = cg, b2 = cb;
        uint8_t r3 = cr, g3 = cg, b3 = cb;
        fir_gl3d_apply_fog_rgb(p1x, p1y, p1z, &r1, &g1, &b1);
        fir_gl3d_apply_fog_rgb(p2x, p2y, p2z, &r2, &g2, &b2);
        fir_gl3d_apply_fog_rgb(p3x, p3y, p3z, &r3, &g3, &b3);
        fir_gl3d_ensure_3d_mode();
        fir_gl3d.gl_begin(FIR_GL_TRIANGLES);
        fir_gl3d_emit_color(r1, g1, b1);
        if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(0.0f, 0.0f);
        fir_gl3d.gl_vertex3f(p1x, p1y, p1z);
        fir_gl3d_emit_color(r2, g2, b2);
        if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(1.0f, 0.0f);
        fir_gl3d.gl_vertex3f(p2x, p2y, p2z);
        fir_gl3d_emit_color(r3, g3, b3);
        if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(0.5f, 1.0f);
        fir_gl3d.gl_vertex3f(p3x, p3y, p3z);
        fir_gl3d.gl_end();
        return 1;
    }
#endif

    if (fir_gl3d.rgb_buf && fir_gl3d.z_buf) {
        fir_gl3d_apply_fog_rgb((p1x + p2x + p3x) / 3.0f, (p1y + p2y + p3y) / 3.0f, (p1z + p2z + p3z) / 3.0f, &cr, &cg, &cb);
        uint32_t lit_rgb = ((uint32_t)cr << 16) | ((uint32_t)cg << 8) | (uint32_t)cb;
        fir_gl3d_sw_clip_and_raster(
            fir_gl3d_to_view(p1x, p1y, p1z),
            fir_gl3d_to_view(p2x, p2y, p2z),
            fir_gl3d_to_view(p3x, p3y, p3z),
            lit_rgb
        );
    }
    return 1;
}

int64_t fir_gl3d_sphere(
    int64_t x, int64_t y, int64_t z,
    int64_t radius_milli, int64_t segments, int64_t rgb
) {
    if (!fir_gl3d.inited) return 0;
    float cx = (float)((double)x * 0.001);
    float cy = (float)((double)y * 0.001);
    float cz = (float)((double)z * 0.001);
    float rad = (float)((double)radius_milli * 0.001);
    if (rad <= 0.0f) return 0;

    int slices = (int)segments;
    if (slices < 6) slices = 6;
    if (slices > 48) slices = 48;
    int stacks = slices / 2;
    if (stacks < 4) stacks = 4;

    uint32_t base_rgb = (uint32_t)((uint64_t)rgb & 0xFFFFFFU);
    const float pi = 3.14159265358979323846f;

#ifndef _WIN32
    if (fir_gl3d.hw_gl && fir_gl3d.gl_begin) {
        fir_gl3d_ensure_3d_mode();
        fir_gl3d.gl_begin(FIR_GL_TRIANGLES);
        for (int i = 0; i < stacks; i++) {
            float v0 = (float)i / (float)stacks;
            float v1 = (float)(i + 1) / (float)stacks;
            float phi0 = pi * v0;
            float phi1 = pi * v1;
            float sp0 = sinf(phi0), cp0 = cosf(phi0);
            float sp1 = sinf(phi1), cp1 = cosf(phi1);

            for (int j = 0; j < slices; j++) {
                float u0 = (float)j / (float)slices;
                float u1 = (float)(j + 1) / (float)slices;
                float th0 = 2.0f * pi * u0;
                float th1 = 2.0f * pi * u1;
                float ct0 = cosf(th0), st0 = sinf(th0);
                float ct1 = cosf(th1), st1 = sinf(th1);

                float n00x = sp0 * ct0, n00y = cp0, n00z = sp0 * st0;
                float n10x = sp1 * ct0, n10y = cp1, n10z = sp1 * st0;
                float n11x = sp1 * ct1, n11y = cp1, n11z = sp1 * st1;
                float n01x = sp0 * ct1, n01y = cp0, n01z = sp0 * st1;

                uint8_t r00, g00, b00, r10, g10, b10, r11, g11, b11, r01, g01, b01;
                fir_gl3d_light_color(n00x, n00y, n00z, base_rgb, &r00, &g00, &b00);
                fir_gl3d_light_color(n10x, n10y, n10z, base_rgb, &r10, &g10, &b10);
                fir_gl3d_light_color(n11x, n11y, n11z, base_rgb, &r11, &g11, &b11);
                fir_gl3d_light_color(n01x, n01y, n01z, base_rgb, &r01, &g01, &b01);
                fir_gl3d_apply_fog_rgb(cx + rad * n00x, cy + rad * n00y, cz + rad * n00z, &r00, &g00, &b00);
                fir_gl3d_apply_fog_rgb(cx + rad * n10x, cy + rad * n10y, cz + rad * n10z, &r10, &g10, &b10);
                fir_gl3d_apply_fog_rgb(cx + rad * n11x, cy + rad * n11y, cz + rad * n11z, &r11, &g11, &b11);
                fir_gl3d_apply_fog_rgb(cx + rad * n01x, cy + rad * n01y, cz + rad * n01z, &r01, &g01, &b01);

                /* Triangle 1 (CCW outward) */
                fir_gl3d_emit_color(r00, g00, b00);
                if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(u0, v0);
                fir_gl3d.gl_vertex3f(cx + rad * n00x, cy + rad * n00y, cz + rad * n00z);

                fir_gl3d_emit_color(r01, g01, b01);
                if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(u1, v0);
                fir_gl3d.gl_vertex3f(cx + rad * n01x, cy + rad * n01y, cz + rad * n01z);

                fir_gl3d_emit_color(r11, g11, b11);
                if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(u1, v1);
                fir_gl3d.gl_vertex3f(cx + rad * n11x, cy + rad * n11y, cz + rad * n11z);

                /* Triangle 2 (CCW outward) */
                fir_gl3d_emit_color(r00, g00, b00);
                if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(u0, v0);
                fir_gl3d.gl_vertex3f(cx + rad * n00x, cy + rad * n00y, cz + rad * n00z);

                fir_gl3d_emit_color(r11, g11, b11);
                if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(u1, v1);
                fir_gl3d.gl_vertex3f(cx + rad * n11x, cy + rad * n11y, cz + rad * n11z);

                fir_gl3d_emit_color(r10, g10, b10);
                if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(u0, v1);
                fir_gl3d.gl_vertex3f(cx + rad * n10x, cy + rad * n10y, cz + rad * n10z);
            }
        }
        fir_gl3d.gl_end();
        return 1;
    }
#endif

    if (fir_gl3d.rgb_buf && fir_gl3d.z_buf) {
        for (int i = 0; i < stacks; i++) {
            float phi0 = pi * (float)i / (float)stacks;
            float phi1 = pi * (float)(i + 1) / (float)stacks;
            float sp0 = sinf(phi0), cp0 = cosf(phi0);
            float sp1 = sinf(phi1), cp1 = cosf(phi1);
            for (int j = 0; j < slices; j++) {
                float th0 = 2.0f * pi * (float)j / (float)slices;
                float th1 = 2.0f * pi * (float)(j + 1) / (float)slices;
                float ct0 = cosf(th0), st0 = sinf(th0);
                float ct1 = cosf(th1), st1 = sinf(th1);

                float n00x = sp0 * ct0, n00y = cp0, n00z = sp0 * st0;
                float n10x = sp1 * ct0, n10y = cp1, n10z = sp1 * st0;
                float n11x = sp1 * ct1, n11y = cp1, n11z = sp1 * st1;
                float n01x = sp0 * ct1, n01y = cp0, n01z = sp0 * st1;

                float mx = 0.25f * (n00x + n10x + n11x + n01x);
                float my = 0.25f * (n00y + n10y + n11y + n01y);
                float mz = 0.25f * (n00z + n10z + n11z + n01z);
                float ml = sqrtf(mx * mx + my * my + mz * mz);
                if (ml > 1e-6f) { mx /= ml; my /= ml; mz /= ml; }
                uint8_t cr = 0, cg = 0, cb = 0;
                fir_gl3d_light_color(mx, my, mz, base_rgb, &cr, &cg, &cb);
                fir_gl3d_apply_fog_rgb(cx + rad * mx, cy + rad * my, cz + rad * mz, &cr, &cg, &cb);
                uint32_t lit = ((uint32_t)cr << 16) | ((uint32_t)cg << 8) | (uint32_t)cb;

                FirVec3 p00 = fir_gl3d_to_view(cx + rad * n00x, cy + rad * n00y, cz + rad * n00z);
                FirVec3 p10 = fir_gl3d_to_view(cx + rad * n10x, cy + rad * n10y, cz + rad * n10z);
                FirVec3 p11 = fir_gl3d_to_view(cx + rad * n11x, cy + rad * n11y, cz + rad * n11z);
                FirVec3 p01 = fir_gl3d_to_view(cx + rad * n01x, cy + rad * n01y, cz + rad * n01z);
                fir_gl3d_sw_clip_and_raster(p00, p01, p11, lit);
                fir_gl3d_sw_clip_and_raster(p00, p11, p10, lit);
            }
        }
    }
    return 1;
}

int64_t fir_gl3d_plane(
    int64_t x, int64_t y, int64_t z,
    int64_t w_milli, int64_t d_milli, int64_t tile_uv, int64_t rgb
) {
    if (!fir_gl3d.inited) return 0;
    float cx = (float)((double)x * 0.001);
    float cy = (float)((double)y * 0.001);
    float cz = (float)((double)z * 0.001);
    float hw = (float)((double)w_milli * 0.0005);
    float hd = (float)((double)d_milli * 0.0005);
    if (hw <= 0.0f || hd <= 0.0f) return 0;
    float tile = (tile_uv > 0) ? (float)tile_uv : 1.0f;

    uint8_t cr = 0, cg = 0, cb = 0;
    fir_gl3d_light_color(0.0f, 1.0f, 0.0f, (uint32_t)((uint64_t)rgb & 0xFFFFFFU), &cr, &cg, &cb);

    float x0 = cx - hw, x1 = cx + hw;
    float z0 = cz - hd, z1 = cz + hd;

    int divs = fir_gl3d.fog_enabled ? 8 : 1;
    float dx = (x1 - x0) / (float)divs;
    float dz = (z1 - z0) / (float)divs;
    float du = tile / (float)divs;

#ifndef _WIN32
    if (fir_gl3d.hw_gl && fir_gl3d.gl_begin) {
        fir_gl3d_ensure_3d_mode();
        fir_gl3d.gl_begin(FIR_GL_QUADS);
        for (int iz = 0; iz < divs; iz++) {
            float za = z0 + dz * (float)iz;
            float zb = z0 + dz * (float)(iz + 1);
            float va = tile - du * (float)iz;
            float vb = tile - du * (float)(iz + 1);
            for (int ix = 0; ix < divs; ix++) {
                float xa = x0 + dx * (float)ix;
                float xb = x0 + dx * (float)(ix + 1);
                float ua = du * (float)ix;
                float ub = du * (float)(ix + 1);

                uint8_t r00 = cr, g00 = cg, b00 = cb;
                uint8_t r10 = cr, g10 = cg, b10 = cb;
                uint8_t r11 = cr, g11 = cg, b11 = cb;
                uint8_t r01 = cr, g01 = cg, b01 = cb;
                fir_gl3d_apply_fog_rgb(xa, cy, zb, &r00, &g00, &b00);
                fir_gl3d_apply_fog_rgb(xb, cy, zb, &r10, &g10, &b10);
                fir_gl3d_apply_fog_rgb(xb, cy, za, &r11, &g11, &b11);
                fir_gl3d_apply_fog_rgb(xa, cy, za, &r01, &g01, &b01);

                fir_gl3d_emit_color(r00, g00, b00);
                if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(ua, vb);
                fir_gl3d.gl_vertex3f(xa, cy, zb);
                fir_gl3d_emit_color(r10, g10, b10);
                if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(ub, vb);
                fir_gl3d.gl_vertex3f(xb, cy, zb);
                fir_gl3d_emit_color(r11, g11, b11);
                if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(ub, va);
                fir_gl3d.gl_vertex3f(xb, cy, za);
                fir_gl3d_emit_color(r01, g01, b01);
                if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(ua, va);
                fir_gl3d.gl_vertex3f(xa, cy, za);
            }
        }
        fir_gl3d.gl_end();
        return 1;
    }
#endif

    if (fir_gl3d.rgb_buf && fir_gl3d.z_buf) {
        for (int iz = 0; iz < divs; iz++) {
            float za = z0 + dz * (float)iz;
            float zb = z0 + dz * (float)(iz + 1);
            for (int ix = 0; ix < divs; ix++) {
                float xa = x0 + dx * (float)ix;
                float xb = x0 + dx * (float)(ix + 1);
                uint8_t mr = cr, mg = cg, mb = cb;
                fir_gl3d_apply_fog_rgb(0.5f * (xa + xb), cy, 0.5f * (za + zb), &mr, &mg, &mb);
                uint32_t lit = ((uint32_t)mr << 16) | ((uint32_t)mg << 8) | (uint32_t)mb;
                fir_gl3d_sw_quad(
                    fir_gl3d_to_view(xa, cy, zb),
                    fir_gl3d_to_view(xb, cy, zb),
                    fir_gl3d_to_view(xb, cy, za),
                    fir_gl3d_to_view(xa, cy, za),
                    lit
                );
            }
        }
    }
    return 1;
}

/* --- Pure C99 Wavefront .obj Mesh Loader / Renderer --- */

static int fir_gl3d_obj_parse_idx(const char *tok, int count) {
    if (!tok || *tok == '\0') return -1;
    char *end = NULL;
    errno = 0;
    long v = strtol(tok, &end, 10);
    if (errno == ERANGE || !end || end == tok || *end != '\0') return -1;
    if (v < -10000000L || v > 10000000L) return -1;
    long idx = 0;
    if (v > 0) idx = v - 1;
    else if (v < 0) idx = (long)count + v;
    else return -1;
    if (idx < 0 || idx >= (long)count) return -1;
    return (int)idx;
}

int64_t fir_gl3d_mesh_load(const char *path) {
    if (!fir_gl3d.inited || !path) return 0;
    int slot = -1;
    for (int i = 0; i < FIR_GL3D_MAX_MESHES; i++) {
        if (!fir_gl3d.meshes[i].used) {
            slot = i;
            break;
        }
    }
    if (slot < 0) return 0;

    size_t flen = 0U;
    uint8_t *fbuf = fir_gl3d_read_file_safe(path, 16U * 1024U * 1024U, &flen);
    if (!fbuf) return 0;

    size_t v_cap = 256, vt_cap = 256, vn_cap = 256, tri_cap = 256;
    size_t v_cnt = 0, vt_cnt = 0, vn_cnt = 0, tri_cnt = 0;
    float *vs = (float *)malloc(v_cap * 3U * sizeof(float));
    float *vts = (float *)malloc(vt_cap * 2U * sizeof(float));
    float *vns = (float *)malloc(vn_cap * 3U * sizeof(float));
    FirGl3dMeshTri *tris = (FirGl3dMeshTri *)malloc(tri_cap * sizeof(FirGl3dMeshTri));
    if (!vs || !vts || !vns || !tris) {
        free(vs); free(vts); free(vns); free(tris); free(fbuf);
        return 0;
    }

    int load_err = 0;
    char *p = (char *)fbuf;
    char *end = (char *)fbuf + flen;
    while (p < end && !load_err) {
        char *line = p;
        while (p < end && *p != '\n' && *p != '\r') p++;
        if (p < end) {
            *p++ = '\0';
            while (p < end && (*p == '\n' || *p == '\r')) p++;
        }
        while (*line == ' ' || *line == '\t') line++;
        if (*line == '\0' || *line == '#') continue;

        if (line[0] == 'v' && (line[1] == ' ' || line[1] == '\t')) {
            float x = 0.0f, y = 0.0f, z = 0.0f;
            if (sscanf(line + 2, "%f %f %f", &x, &y, &z) == 3) {
                if (v_cnt >= FIR_GL3D_MAX_MESH_VERTS) { load_err = 1; break; }
                if (v_cnt >= v_cap) {
                    size_t ncap = v_cap * 2U;
                    if (ncap > FIR_GL3D_MAX_MESH_VERTS) ncap = FIR_GL3D_MAX_MESH_VERTS;
                    if (ncap <= v_cap || ncap > SIZE_MAX / (3U * sizeof(float))) { load_err = 1; break; }
                    float *nv = (float *)realloc(vs, ncap * 3U * sizeof(float));
                    if (!nv) { load_err = 1; break; }
                    vs = nv; v_cap = ncap;
                }
                vs[v_cnt * 3U + 0U] = x;
                vs[v_cnt * 3U + 1U] = y;
                vs[v_cnt * 3U + 2U] = z;
                v_cnt++;
            }
        } else if (line[0] == 'v' && line[1] == 't' && (line[2] == ' ' || line[2] == '\t')) {
            float u = 0.0f, v = 0.0f;
            if (sscanf(line + 3, "%f %f", &u, &v) >= 2) {
                if (vt_cnt >= FIR_GL3D_MAX_MESH_VERTS) { load_err = 1; break; }
                if (vt_cnt >= vt_cap) {
                    size_t ncap = vt_cap * 2U;
                    if (ncap > FIR_GL3D_MAX_MESH_VERTS) ncap = FIR_GL3D_MAX_MESH_VERTS;
                    if (ncap <= vt_cap || ncap > SIZE_MAX / (2U * sizeof(float))) { load_err = 1; break; }
                    float *nvt = (float *)realloc(vts, ncap * 2U * sizeof(float));
                    if (!nvt) { load_err = 1; break; }
                    vts = nvt; vt_cap = ncap;
                }
                vts[vt_cnt * 2U + 0U] = u;
                vts[vt_cnt * 2U + 1U] = v;
                vt_cnt++;
            }
        } else if (line[0] == 'v' && line[1] == 'n' && (line[2] == ' ' || line[2] == '\t')) {
            float nx = 0.0f, ny = 1.0f, nz = 0.0f;
            if (sscanf(line + 3, "%f %f %f", &nx, &ny, &nz) == 3) {
                if (vn_cnt >= FIR_GL3D_MAX_MESH_VERTS) { load_err = 1; break; }
                if (vn_cnt >= vn_cap) {
                    size_t ncap = vn_cap * 2U;
                    if (ncap > FIR_GL3D_MAX_MESH_VERTS) ncap = FIR_GL3D_MAX_MESH_VERTS;
                    if (ncap <= vn_cap || ncap > SIZE_MAX / (3U * sizeof(float))) { load_err = 1; break; }
                    float *nvn = (float *)realloc(vns, ncap * 3U * sizeof(float));
                    if (!nvn) { load_err = 1; break; }
                    vns = nvn; vn_cap = ncap;
                }
                vns[vn_cnt * 3U + 0U] = nx;
                vns[vn_cnt * 3U + 1U] = ny;
                vns[vn_cnt * 3U + 2U] = nz;
                vn_cnt++;
            }
        } else if (line[0] == 'f' && (line[1] == ' ' || line[1] == '\t')) {
            int fvi[64], fvti[64], fvni[64];
            int fcnt = 0;
            char *q = line + 2;
            while (*q && fcnt < 64) {
                while (*q == ' ' || *q == '\t') q++;
                if (*q == '\0') break;
                char *tok = q;
                while (*q && *q != ' ' && *q != '\t') q++;
                if (*q) *q++ = '\0';

                char *s1 = strchr(tok, '/');
                char *s2 = s1 ? strchr(s1 + 1, '/') : NULL;
                if (s1) *s1 = '\0';
                if (s2) *s2 = '\0';

                int vi  = fir_gl3d_obj_parse_idx(tok, (int)v_cnt);
                int vti = (s1 && s1[1] != '\0') ? fir_gl3d_obj_parse_idx(s1 + 1, (int)vt_cnt) : -1;
                int vni = (s2 && s2[1] != '\0') ? fir_gl3d_obj_parse_idx(s2 + 1, (int)vn_cnt) : -1;
                if (vi >= 0) {
                    fvi[fcnt]  = vi;
                    fvti[fcnt] = vti;
                    fvni[fcnt] = vni;
                    fcnt++;
                }
            }
            for (int k = 1; k + 1 < fcnt && tri_cnt < FIR_GL3D_MAX_MESH_TRIS; k++) {
                if (tri_cnt >= tri_cap) {
                    size_t ncap = tri_cap * 2U;
                    if (ncap > FIR_GL3D_MAX_MESH_TRIS) ncap = FIR_GL3D_MAX_MESH_TRIS;
                    if (ncap <= tri_cap || ncap > SIZE_MAX / sizeof(FirGl3dMeshTri)) { load_err = 1; break; }
                    FirGl3dMeshTri *nt = (FirGl3dMeshTri *)realloc(tris, ncap * sizeof(FirGl3dMeshTri));
                    if (!nt) { load_err = 1; break; }
                    tris = nt; tri_cap = ncap;
                }
                int idx[3] = { 0, k, k + 1 };
                FirGl3dMeshTri *t = &tris[tri_cnt];
                int has_all_n = 1;
                for (int c = 0; c < 3; c++) {
                    int vi  = fvi[idx[c]];
                    int vti = fvti[idx[c]];
                    int vni = fvni[idx[c]];
                    t->p[c][0] = vs[vi * 3 + 0];
                    t->p[c][1] = vs[vi * 3 + 1];
                    t->p[c][2] = vs[vi * 3 + 2];
                    if (vti >= 0) {
                        t->uv[c][0] = vts[vti * 2 + 0];
                        t->uv[c][1] = vts[vti * 2 + 1];
                    } else {
                        t->uv[c][0] = (c == 1) ? 1.0f : (c == 2 ? 0.5f : 0.0f);
                        t->uv[c][1] = (c == 2) ? 1.0f : 0.0f;
                    }
                    if (vni >= 0) {
                        t->n[c][0] = vns[vni * 3 + 0];
                        t->n[c][1] = vns[vni * 3 + 1];
                        t->n[c][2] = vns[vni * 3 + 2];
                    } else {
                        has_all_n = 0;
                    }
                }
                if (!has_all_n) {
                    float e1x = t->p[1][0] - t->p[0][0];
                    float e1y = t->p[1][1] - t->p[0][1];
                    float e1z = t->p[1][2] - t->p[0][2];
                    float e2x = t->p[2][0] - t->p[0][0];
                    float e2y = t->p[2][1] - t->p[0][1];
                    float e2z = t->p[2][2] - t->p[0][2];
                    float nx = e1y * e2z - e1z * e2y;
                    float ny = e1z * e2x - e1x * e2z;
                    float nz = e1x * e2y - e1y * e2x;
                    float nl = sqrtf(nx * nx + ny * ny + nz * nz);
                    if (nl > 1e-7f) { nx /= nl; ny /= nl; nz /= nl; }
                    else { nx = 0.0f; ny = 1.0f; nz = 0.0f; }
                    for (int c = 0; c < 3; c++) {
                        t->n[c][0] = nx;
                        t->n[c][1] = ny;
                        t->n[c][2] = nz;
                    }
                }
                tri_cnt++;
            }
        }
    }

    free(vs);
    free(vts);
    free(vns);
    free(fbuf);

    if (load_err || tri_cnt == 0U) {
        free(tris);
        return 0;
    }

    fir_gl3d.meshes[slot].used = 1;
    fir_gl3d.meshes[slot].tris = tris;
    fir_gl3d.meshes[slot].tri_count = (uint32_t)tri_cnt;
    return (int64_t)(slot + 1);
}

int64_t fir_gl3d_mesh_draw(
    int64_t handle,
    int64_t x, int64_t y, int64_t z,
    int64_t rx, int64_t ry, int64_t rz,
    int64_t scale, int64_t rgb
) {
    if (!fir_gl3d.inited || handle < 1 || handle > FIR_GL3D_MAX_MESHES) return 0;
    const FirGl3dMeshSlot *m = &fir_gl3d.meshes[handle - 1];
    if (!m->used || !m->tris || m->tri_count == 0U) return 0;

    float sc = (float)((double)scale * 0.001);
    if (sc <= 0.0f) return 0;
    float tx = (float)((double)x * 0.001);
    float ty = (float)((double)y * 0.001);
    float tz = (float)((double)z * 0.001);

    const double deg2rad = 3.14159265358979323846 / 180.0;
    float arx = (float)((double)rx * deg2rad);
    float ary = (float)((double)ry * deg2rad);
    float arz = (float)((double)rz * deg2rad);
    float cx = cosf(arx), sx = sinf(arx);
    float cy = cosf(ary), sy = sinf(ary);
    float cz = cosf(arz), sz = sinf(arz);

    /* R = Rz * Ry * Rx */
    float r00 = cz * cy;
    float r01 = cz * sy * sx - sz * cx;
    float r02 = cz * sy * cx + sz * sx;
    float r10 = sz * cy;
    float r11 = sz * sy * sx + cz * cx;
    float r12 = sz * sy * cx - cz * sx;
    float r20 = -sy;
    float r21 = cy * sx;
    float r22 = cy * cx;

    uint32_t base_rgb = (uint32_t)((uint64_t)rgb & 0xFFFFFFU);

#ifndef _WIN32
    if (fir_gl3d.hw_gl && fir_gl3d.gl_begin) {
        fir_gl3d_ensure_3d_mode();
        fir_gl3d.gl_begin(FIR_GL_TRIANGLES);
        for (uint32_t ti = 0; ti < m->tri_count; ti++) {
            const FirGl3dMeshTri *t = &m->tris[ti];
            for (int c = 0; c < 3; c++) {
                float lx = t->p[c][0] * sc;
                float ly = t->p[c][1] * sc;
                float lz = t->p[c][2] * sc;
                float wx = r00 * lx + r01 * ly + r02 * lz + tx;
                float wy = r10 * lx + r11 * ly + r12 * lz + ty;
                float wz = r20 * lx + r21 * ly + r22 * lz + tz;

                float nx = r00 * t->n[c][0] + r01 * t->n[c][1] + r02 * t->n[c][2];
                float ny = r10 * t->n[c][0] + r11 * t->n[c][1] + r12 * t->n[c][2];
                float nz = r20 * t->n[c][0] + r21 * t->n[c][1] + r22 * t->n[c][2];
                float nl = sqrtf(nx * nx + ny * ny + nz * nz);
                if (nl > 1e-7f) { nx /= nl; ny /= nl; nz /= nl; }
                else { nx = 0.0f; ny = 1.0f; nz = 0.0f; }

                uint8_t cr = 0, cg = 0, cb = 0;
                fir_gl3d_light_color(nx, ny, nz, base_rgb, &cr, &cg, &cb);
                fir_gl3d_apply_fog_rgb(wx, wy, wz, &cr, &cg, &cb);
                fir_gl3d_emit_color(cr, cg, cb);
                if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(t->uv[c][0], t->uv[c][1]);
                fir_gl3d.gl_vertex3f(wx, wy, wz);
            }
        }
        fir_gl3d.gl_end();
        return 1;
    }
#endif

    if (fir_gl3d.rgb_buf && fir_gl3d.z_buf) {
        for (uint32_t ti = 0; ti < m->tri_count; ti++) {
            const FirGl3dMeshTri *t = &m->tris[ti];
            FirVec3 v[3];
            float anx = 0.0f, any = 0.0f, anz = 0.0f;
            float mwx = 0.0f, mwy = 0.0f, mwz = 0.0f;
            for (int c = 0; c < 3; c++) {
                float lx = t->p[c][0] * sc;
                float ly = t->p[c][1] * sc;
                float lz = t->p[c][2] * sc;
                float wx = r00 * lx + r01 * ly + r02 * lz + tx;
                float wy = r10 * lx + r11 * ly + r12 * lz + ty;
                float wz = r20 * lx + r21 * ly + r22 * lz + tz;
                mwx += wx; mwy += wy; mwz += wz;
                v[c] = fir_gl3d_to_view(wx, wy, wz);
                anx += r00 * t->n[c][0] + r01 * t->n[c][1] + r02 * t->n[c][2];
                any += r10 * t->n[c][0] + r11 * t->n[c][1] + r12 * t->n[c][2];
                anz += r20 * t->n[c][0] + r21 * t->n[c][1] + r22 * t->n[c][2];
            }
            float nl = sqrtf(anx * anx + any * any + anz * anz);
            if (nl > 1e-7f) { anx /= nl; any /= nl; anz /= nl; }
            else { anx = 0.0f; any = 1.0f; anz = 0.0f; }
            uint8_t cr = 0, cg = 0, cb = 0;
            fir_gl3d_light_color(anx, any, anz, base_rgb, &cr, &cg, &cb);
            fir_gl3d_apply_fog_rgb(mwx / 3.0f, mwy / 3.0f, mwz / 3.0f, &cr, &cg, &cb);
            uint32_t lit = ((uint32_t)cr << 16) | ((uint32_t)cg << 8) | (uint32_t)cb;
            fir_gl3d_sw_clip_and_raster(v[0], v[1], v[2], lit);
        }
    }
    return 1;
}

int64_t fir_gl3d_mesh_free(int64_t handle) {
    if (!fir_gl3d.inited || handle < 1 || handle > FIR_GL3D_MAX_MESHES) return 0;
    FirGl3dMeshSlot *m = &fir_gl3d.meshes[handle - 1];
    if (!m->used) return 0;
    free(m->tris);
    m->tris = NULL;
    m->tri_count = 0U;
    m->used = 0;
    return 1;
}

/* --- Crisp 5x7 ASCII Bitmap Font (0x20..0x7E) & OpenGL 2D HUD Text --- */

static const uint8_t FIR_GL3D_FONT_5X7[95][7] = {
    {0x00,0x00,0x00,0x00,0x00,0x00,0x00}, /* ' ' */
    {0x04,0x04,0x04,0x04,0x04,0x00,0x04}, /* '!' */
    {0x0A,0x0A,0x00,0x00,0x00,0x00,0x00}, /* '"' */
    {0x0A,0x1F,0x0A,0x0A,0x1F,0x0A,0x00}, /* '#' */
    {0x04,0x0F,0x14,0x0E,0x05,0x1E,0x04}, /* '$' */
    {0x19,0x19,0x02,0x04,0x08,0x13,0x13}, /* '%' */
    {0x0C,0x12,0x14,0x08,0x15,0x12,0x0D}, /* '&' */
    {0x04,0x04,0x00,0x00,0x00,0x00,0x00}, /* ''' */
    {0x02,0x04,0x08,0x08,0x08,0x04,0x02}, /* '(' */
    {0x08,0x04,0x02,0x02,0x02,0x04,0x08}, /* ')' */
    {0x00,0x04,0x15,0x0E,0x15,0x04,0x00}, /* '*' */
    {0x00,0x04,0x04,0x1F,0x04,0x04,0x00}, /* '+' */
    {0x00,0x00,0x00,0x00,0x04,0x04,0x08}, /* ',' */
    {0x00,0x00,0x00,0x1F,0x00,0x00,0x00}, /* '-' */
    {0x00,0x00,0x00,0x00,0x00,0x0C,0x0C}, /* '.' */
    {0x01,0x01,0x02,0x04,0x08,0x10,0x10}, /* '/' */
    {0x0E,0x11,0x13,0x15,0x19,0x11,0x0E}, /* '0' */
    {0x04,0x0C,0x04,0x04,0x04,0x04,0x0E}, /* '1' */
    {0x0E,0x11,0x01,0x06,0x08,0x10,0x1F}, /* '2' */
    {0x1F,0x02,0x04,0x06,0x01,0x11,0x0E}, /* '3' */
    {0x02,0x06,0x0A,0x12,0x1F,0x02,0x02}, /* '4' */
    {0x1F,0x10,0x1E,0x01,0x01,0x11,0x0E}, /* '5' */
    {0x06,0x08,0x10,0x1E,0x11,0x11,0x0E}, /* '6' */
    {0x1F,0x01,0x02,0x04,0x08,0x08,0x08}, /* '7' */
    {0x0E,0x11,0x11,0x0E,0x11,0x11,0x0E}, /* '8' */
    {0x0E,0x11,0x11,0x0F,0x01,0x02,0x0C}, /* '9' */
    {0x00,0x0C,0x0C,0x00,0x0C,0x0C,0x00}, /* ':' */
    {0x00,0x0C,0x0C,0x00,0x0C,0x04,0x08}, /* ';' */
    {0x02,0x04,0x08,0x10,0x08,0x04,0x02}, /* '<' */
    {0x00,0x00,0x1F,0x00,0x1F,0x00,0x00}, /* '=' */
    {0x08,0x04,0x02,0x01,0x02,0x04,0x08}, /* '>' */
    {0x0E,0x11,0x01,0x02,0x04,0x00,0x04}, /* '?' */
    {0x0E,0x11,0x17,0x15,0x17,0x10,0x0E}, /* '@' */
    {0x0E,0x11,0x11,0x1F,0x11,0x11,0x11}, /* 'A' */
    {0x1E,0x11,0x11,0x1E,0x11,0x11,0x1E}, /* 'B' */
    {0x0E,0x11,0x10,0x10,0x10,0x11,0x0E}, /* 'C' */
    {0x1C,0x12,0x11,0x11,0x11,0x12,0x1C}, /* 'D' */
    {0x1F,0x10,0x10,0x1E,0x10,0x10,0x1F}, /* 'E' */
    {0x1F,0x10,0x10,0x1E,0x10,0x10,0x10}, /* 'F' */
    {0x0E,0x11,0x10,0x17,0x11,0x11,0x0F}, /* 'G' */
    {0x11,0x11,0x11,0x1F,0x11,0x11,0x11}, /* 'H' */
    {0x0E,0x04,0x04,0x04,0x04,0x04,0x0E}, /* 'I' */
    {0x07,0x02,0x02,0x02,0x02,0x12,0x0C}, /* 'J' */
    {0x11,0x12,0x14,0x18,0x14,0x12,0x11}, /* 'K' */
    {0x10,0x10,0x10,0x10,0x10,0x10,0x1F}, /* 'L' */
    {0x11,0x1B,0x15,0x15,0x11,0x11,0x11}, /* 'M' */
    {0x11,0x11,0x19,0x15,0x13,0x11,0x11}, /* 'N' */
    {0x0E,0x11,0x11,0x11,0x11,0x11,0x0E}, /* 'O' */
    {0x1E,0x11,0x11,0x1E,0x10,0x10,0x10}, /* 'P' */
    {0x0E,0x11,0x11,0x11,0x15,0x12,0x0D}, /* 'Q' */
    {0x1E,0x11,0x11,0x1E,0x14,0x12,0x11}, /* 'R' */
    {0x0F,0x10,0x10,0x0E,0x01,0x01,0x1E}, /* 'S' */
    {0x1F,0x04,0x04,0x04,0x04,0x04,0x04}, /* 'T' */
    {0x11,0x11,0x11,0x11,0x11,0x11,0x0E}, /* 'U' */
    {0x11,0x11,0x11,0x11,0x11,0x0A,0x04}, /* 'V' */
    {0x11,0x11,0x11,0x15,0x15,0x1B,0x11}, /* 'W' */
    {0x11,0x11,0x0A,0x04,0x0A,0x11,0x11}, /* 'X' */
    {0x11,0x11,0x0A,0x04,0x04,0x04,0x04}, /* 'Y' */
    {0x1F,0x01,0x02,0x04,0x08,0x10,0x1F}, /* 'Z' */
    {0x0E,0x08,0x08,0x08,0x08,0x08,0x0E}, /* '[' */
    {0x10,0x10,0x08,0x04,0x02,0x01,0x01}, /* '\' */
    {0x0E,0x02,0x02,0x02,0x02,0x02,0x0E}, /* ']' */
    {0x04,0x0A,0x11,0x00,0x00,0x00,0x00}, /* '^' */
    {0x00,0x00,0x00,0x00,0x00,0x00,0x1F}, /* '_' */
    {0x08,0x04,0x00,0x00,0x00,0x00,0x00}, /* '`' */
    {0x00,0x00,0x0E,0x01,0x0F,0x11,0x0F}, /* 'a' */
    {0x10,0x10,0x1E,0x11,0x11,0x11,0x1E}, /* 'b' */
    {0x00,0x00,0x0E,0x10,0x10,0x10,0x0E}, /* 'c' */
    {0x01,0x01,0x0F,0x11,0x11,0x11,0x0F}, /* 'd' */
    {0x00,0x00,0x0E,0x11,0x1F,0x10,0x0E}, /* 'e' */
    {0x06,0x08,0x1C,0x08,0x08,0x08,0x08}, /* 'f' */
    {0x00,0x00,0x0F,0x11,0x0F,0x01,0x0E}, /* 'g' */
    {0x10,0x10,0x1E,0x11,0x11,0x11,0x11}, /* 'h' */
    {0x04,0x00,0x0C,0x04,0x04,0x04,0x0E}, /* 'i' */
    {0x02,0x00,0x06,0x02,0x02,0x12,0x0C}, /* 'j' */
    {0x10,0x10,0x12,0x14,0x18,0x14,0x12}, /* 'k' */
    {0x0C,0x04,0x04,0x04,0x04,0x04,0x0E}, /* 'l' */
    {0x00,0x00,0x1A,0x15,0x15,0x11,0x11}, /* 'm' */
    {0x00,0x00,0x1E,0x11,0x11,0x11,0x11}, /* 'n' */
    {0x00,0x00,0x0E,0x11,0x11,0x11,0x0E}, /* 'o' */
    {0x00,0x00,0x1E,0x11,0x1E,0x10,0x10}, /* 'p' */
    {0x00,0x00,0x0F,0x11,0x0F,0x01,0x01}, /* 'q' */
    {0x00,0x00,0x16,0x19,0x10,0x10,0x10}, /* 'r' */
    {0x00,0x00,0x0F,0x10,0x0E,0x01,0x1E}, /* 's' */
    {0x08,0x08,0x1C,0x08,0x08,0x09,0x06}, /* 't' */
    {0x00,0x00,0x11,0x11,0x11,0x13,0x0D}, /* 'u' */
    {0x00,0x00,0x11,0x11,0x11,0x0A,0x04}, /* 'v' */
    {0x00,0x00,0x11,0x11,0x15,0x15,0x0A}, /* 'w' */
    {0x00,0x00,0x11,0x0A,0x04,0x0A,0x11}, /* 'x' */
    {0x00,0x00,0x11,0x11,0x0F,0x01,0x0E}, /* 'y' */
    {0x00,0x00,0x1F,0x02,0x04,0x08,0x1F}, /* 'z' */
    {0x02,0x04,0x04,0x08,0x04,0x04,0x02}, /* '{' */
    {0x04,0x04,0x04,0x04,0x04,0x04,0x04}, /* '|' */
    {0x08,0x04,0x04,0x02,0x04,0x04,0x08}, /* '}' */
    {0x00,0x08,0x15,0x02,0x00,0x00,0x00}  /* '~' */
};

int64_t fir_gl3d_hud_text(int64_t x, int64_t y, const char *text, int64_t scale, int64_t rgb) {
    if (!fir_gl3d.inited || !text) return 0;
    int sc = (int)scale;
    if (sc <= 0) sc = 2;
    if (sc > 16) sc = 16;

    uint32_t col = (uint32_t)((uint64_t)rgb & 0xFFFFFFU);
    uint8_t cr = (uint8_t)((col >> 16) & 0xFFU);
    uint8_t cg = (uint8_t)((col >> 8) & 0xFFU);
    uint8_t cb = (uint8_t)(col & 0xFFU);

    int32_t sx0 = (int32_t)x;
    int32_t cx = sx0;
    int32_t cy = (int32_t)y;

#ifndef _WIN32
    if (fir_gl3d.hw_gl && fir_gl3d.gl_begin) {
        fir_gl3d_enter_2d_hud();
        fir_gl3d.gl_begin(FIR_GL_QUADS);
        fir_gl3d.gl_color3ub(cr, cg, cb);
        for (const unsigned char *p = (const unsigned char *)text; *p != '\0'; p++) {
            unsigned char ch = *p;
            if (ch == '\n') {
                cx = sx0;
                cy += 8 * sc;
                continue;
            }
            if (ch >= 32U && ch <= 126U) {
                const uint8_t *glyph = FIR_GL3D_FONT_5X7[ch - 32U];
                for (int r = 0; r < 7; r++) {
                    uint8_t bits = glyph[r];
                    if (!bits) continue;
                    float py0 = (float)(cy + r * sc);
                    float py1 = (float)(cy + (r + 1) * sc);
                    for (int c = 0; c < 5; c++) {
                        if (bits & (1u << (4 - c))) {
                            float px0 = (float)(cx + c * sc);
                            float px1 = (float)(cx + (c + 1) * sc);
                            fir_gl3d.gl_vertex2f(px0, py0);
                            fir_gl3d.gl_vertex2f(px1, py0);
                            fir_gl3d.gl_vertex2f(px1, py1);
                            fir_gl3d.gl_vertex2f(px0, py1);
                        }
                    }
                }
            }
            cx += 6 * sc;
        }
        fir_gl3d.gl_end();
        return 1;
    }
#endif

    for (const unsigned char *p = (const unsigned char *)text; *p != '\0'; p++) {
        unsigned char ch = *p;
        if (ch == '\n') {
            cx = sx0;
            cy += 8 * sc;
            continue;
        }
        if (ch >= 32U && ch <= 126U) {
            const uint8_t *glyph = FIR_GL3D_FONT_5X7[ch - 32U];
            for (int r = 0; r < 7; r++) {
                uint8_t bits = glyph[r];
                if (!bits) continue;
                for (int c = 0; c < 5; c++) {
                    if (bits & (1u << (4 - c))) {
                        (void)fir_gl3d_hud_rect(
                            (uint64_t)(int64_t)(cx + c * sc),
                            (uint64_t)(int64_t)(cy + r * sc),
                            (uint64_t)sc, (uint64_t)sc, (uint64_t)col
                        );
                    }
                }
            }
        }
        cx += 6 * sc;
    }
    return 1;
}


/* =========================================================================
 * Part D: OpenGL 3D Camera / World / Debug Parity (FOV, LookAt, Fog,
 *         Cylinder, 3D Line, Ground Grid, Wireframe)
 * ========================================================================= */

int64_t fir_gl3d_fov(int64_t deg) {
    if (!fir_gl3d.inited) return 0;
    int64_t d = deg;
    if (d < 30) d = 30;
    if (d > 120) d = 120;
    fir_gl3d.fov_deg = (float)d;
    double half_rad = (double)fir_gl3d.fov_deg * (3.14159265358979323846 / 360.0);
    double tan_half = tan(half_rad);
    if (tan_half > 1e-6) {
        float aspect = (float)fir_gl3d.w / (float)(fir_gl3d.h > 0 ? fir_gl3d.h : 1);
        fir_gl3d.fov_scale_y = (float)(1.0 / tan_half);
        fir_gl3d.fov_scale_x = fir_gl3d.fov_scale_y / aspect;
    }
    if (!fir_gl3d.in_2d_hud) {
        fir_gl3d_apply_3d_projection();
    }
    return 1;
}

int64_t fir_gl3d_look_at(
    int64_t ex, int64_t ey, int64_t ez,
    int64_t tx, int64_t ty, int64_t tz
) {
    if (!fir_gl3d.inited) return 0;
    float fex = (float)((double)ex * 0.001);
    float fey = (float)((double)ey * 0.001);
    float fez = (float)((double)ez * 0.001);
    float ftx = (float)((double)tx * 0.001);
    float fty = (float)((double)ty * 0.001);
    float ftz = (float)((double)tz * 0.001);

    fir_gl3d.cam_x = fex;
    fir_gl3d.cam_y = fey;
    fir_gl3d.cam_z = fez;

    float dx = ftx - fex;
    float dy = fty - fey;
    float dz = ftz - fez;
    float horiz = sqrtf(dx * dx + dz * dz);
    if (horiz > 1e-6f || fabsf(dy) > 1e-6f) {
        const float rad2deg = 180.0f / 3.14159265358979323846f;
        fir_gl3d.yaw_deg = atan2f(dx, -dz) * rad2deg;
        fir_gl3d.pitch_deg = atan2f(dy, horiz) * rad2deg;
        if (fir_gl3d.pitch_deg > 85.0f) fir_gl3d.pitch_deg = 85.0f;
        if (fir_gl3d.pitch_deg < -85.0f) fir_gl3d.pitch_deg = -85.0f;
    }

    fir_gl3d_update_cam_trig();
    fir_gl3d.in_2d_hud = 0;
    fir_gl3d_apply_3d_projection();
    return 1;
}

int64_t fir_gl3d_fog(int64_t enabled, int64_t start_milli, int64_t end_milli, int64_t rgb) {
    if (!fir_gl3d.inited) return 0;
    fir_gl3d.fog_enabled = (enabled != 0) ? 1 : 0;
    float s = (float)((double)start_milli * 0.001);
    float e = (float)((double)end_milli * 0.001);
    if (s < 0.0f) s = 0.0f;
    if (e <= s) e = s + 0.001f;
    fir_gl3d.fog_start = s;
    fir_gl3d.fog_end = e;
    uint32_t c = (uint32_t)((uint64_t)rgb & 0xFFFFFFu);
    fir_gl3d.fog_r = (uint8_t)((c >> 16) & 0xFFu);
    fir_gl3d.fog_g = (uint8_t)((c >> 8) & 0xFFu);
    fir_gl3d.fog_b = (uint8_t)(c & 0xFFu);
    return 1;
}

int64_t fir_gl3d_cylinder(
    int64_t x, int64_t y, int64_t z,
    int64_t radius_milli, int64_t height_milli, int64_t segments, int64_t rgb
) {
    if (!fir_gl3d.inited) return 0;
    float cx = (float)((double)x * 0.001);
    float cy = (float)((double)y * 0.001);
    float cz = (float)((double)z * 0.001);
    float rad = (float)((double)radius_milli * 0.001);
    float h = (float)((double)height_milli * 0.001);
    if (rad <= 0.0f || h <= 0.0f) return 0;

    int segs = (int)segments;
    if (segs < 6) segs = 6;
    if (segs > 64) segs = 64;

    float y_bot = cy - 0.5f * h;
    float y_top = cy + 0.5f * h;
    uint32_t base_rgb = (uint32_t)((uint64_t)rgb & 0xFFFFFFu);
    const float pi2 = 6.28318530717958647692f;

    uint8_t top_r = 0, top_g = 0, top_b = 0;
    uint8_t bot_r = 0, bot_g = 0, bot_b = 0;
    fir_gl3d_light_color(0.0f, 1.0f, 0.0f, base_rgb, &top_r, &top_g, &top_b);
    fir_gl3d_light_color(0.0f, -1.0f, 0.0f, base_rgb, &bot_r, &bot_g, &bot_b);

#ifndef _WIN32
    if (fir_gl3d.hw_gl && fir_gl3d.gl_begin) {
        fir_gl3d_ensure_3d_mode();
        fir_gl3d.gl_begin(FIR_GL_TRIANGLES);
        uint8_t tc_r = top_r, tc_g = top_g, tc_b = top_b;
        uint8_t bc_r = bot_r, bc_g = bot_g, bc_b = bot_b;
        fir_gl3d_apply_fog_rgb(cx, y_top, cz, &tc_r, &tc_g, &tc_b);
        fir_gl3d_apply_fog_rgb(cx, y_bot, cz, &bc_r, &bc_g, &bc_b);

        for (int i = 0; i < segs; i++) {
            float u0 = (float)i / (float)segs;
            float u1 = (float)(i + 1) / (float)segs;
            float a0 = pi2 * u0;
            float a1 = pi2 * u1;
            float c0 = cosf(a0), s0 = sinf(a0);
            float c1 = cosf(a1), s1 = sinf(a1);

            float x0 = cx + rad * c0, z0 = cz + rad * s0;
            float x1 = cx + rad * c1, z1 = cz + rad * s1;

            uint8_t sb0_r, sb0_g, sb0_b, st0_r, st0_g, st0_b;
            uint8_t sb1_r, sb1_g, sb1_b, st1_r, st1_g, st1_b;
            fir_gl3d_light_color(c0, 0.0f, s0, base_rgb, &sb0_r, &sb0_g, &sb0_b);
            st0_r = sb0_r; st0_g = sb0_g; st0_b = sb0_b;
            fir_gl3d_light_color(c1, 0.0f, s1, base_rgb, &sb1_r, &sb1_g, &sb1_b);
            st1_r = sb1_r; st1_g = sb1_g; st1_b = sb1_b;

            fir_gl3d_apply_fog_rgb(x0, y_bot, z0, &sb0_r, &sb0_g, &sb0_b);
            fir_gl3d_apply_fog_rgb(x0, y_top, z0, &st0_r, &st0_g, &st0_b);
            fir_gl3d_apply_fog_rgb(x1, y_bot, z1, &sb1_r, &sb1_g, &sb1_b);
            fir_gl3d_apply_fog_rgb(x1, y_top, z1, &st1_r, &st1_g, &st1_b);

            /* Side quad (2 CCW outward triangles) */
            fir_gl3d_emit_color(sb0_r, sb0_g, sb0_b);
            if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(u0, 0.0f);
            fir_gl3d.gl_vertex3f(x0, y_bot, z0);

            fir_gl3d_emit_color(st0_r, st0_g, st0_b);
            if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(u0, 1.0f);
            fir_gl3d.gl_vertex3f(x0, y_top, z0);

            fir_gl3d_emit_color(st1_r, st1_g, st1_b);
            if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(u1, 1.0f);
            fir_gl3d.gl_vertex3f(x1, y_top, z1);

            fir_gl3d_emit_color(sb0_r, sb0_g, sb0_b);
            if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(u0, 0.0f);
            fir_gl3d.gl_vertex3f(x0, y_bot, z0);

            fir_gl3d_emit_color(st1_r, st1_g, st1_b);
            if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(u1, 1.0f);
            fir_gl3d.gl_vertex3f(x1, y_top, z1);

            fir_gl3d_emit_color(sb1_r, sb1_g, sb1_b);
            if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(u1, 0.0f);
            fir_gl3d.gl_vertex3f(x1, y_bot, z1);

            /* Top cap (CCW looking from +Y) */
            uint8_t t0_r = top_r, t0_g = top_g, t0_b = top_b;
            uint8_t t1_r = top_r, t1_g = top_g, t1_b = top_b;
            fir_gl3d_apply_fog_rgb(x0, y_top, z0, &t0_r, &t0_g, &t0_b);
            fir_gl3d_apply_fog_rgb(x1, y_top, z1, &t1_r, &t1_g, &t1_b);

            fir_gl3d_emit_color(tc_r, tc_g, tc_b);
            if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(0.5f, 0.5f);
            fir_gl3d.gl_vertex3f(cx, y_top, cz);

            fir_gl3d_emit_color(t1_r, t1_g, t1_b);
            if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(0.5f + 0.5f * c1, 0.5f + 0.5f * s1);
            fir_gl3d.gl_vertex3f(x1, y_top, z1);

            fir_gl3d_emit_color(t0_r, t0_g, t0_b);
            if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(0.5f + 0.5f * c0, 0.5f + 0.5f * s0);
            fir_gl3d.gl_vertex3f(x0, y_top, z0);

            /* Bottom cap (CCW looking from -Y) */
            uint8_t b0_r = bot_r, b0_g = bot_g, b0_b = bot_b;
            uint8_t b1_r = bot_r, b1_g = bot_g, b1_b = bot_b;
            fir_gl3d_apply_fog_rgb(x0, y_bot, z0, &b0_r, &b0_g, &b0_b);
            fir_gl3d_apply_fog_rgb(x1, y_bot, z1, &b1_r, &b1_g, &b1_b);

            fir_gl3d_emit_color(bc_r, bc_g, bc_b);
            if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(0.5f, 0.5f);
            fir_gl3d.gl_vertex3f(cx, y_bot, cz);

            fir_gl3d_emit_color(b0_r, b0_g, b0_b);
            if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(0.5f + 0.5f * c0, 0.5f + 0.5f * s0);
            fir_gl3d.gl_vertex3f(x0, y_bot, z0);

            fir_gl3d_emit_color(b1_r, b1_g, b1_b);
            if (fir_gl3d.gl_tex_coord2f) fir_gl3d.gl_tex_coord2f(0.5f + 0.5f * c1, 0.5f + 0.5f * s1);
            fir_gl3d.gl_vertex3f(x1, y_bot, z1);
        }
        fir_gl3d.gl_end();
        return 1;
    }
#endif

    if (fir_gl3d.rgb_buf && fir_gl3d.z_buf) {
        FirVec3 v_tc = fir_gl3d_to_view(cx, y_top, cz);
        FirVec3 v_bc = fir_gl3d_to_view(cx, y_bot, cz);
        uint32_t lit_top = fir_gl3d_apply_fog_u32(cx, y_top, cz,
            ((uint32_t)top_r << 16) | ((uint32_t)top_g << 8) | (uint32_t)top_b);
        uint32_t lit_bot = fir_gl3d_apply_fog_u32(cx, y_bot, cz,
            ((uint32_t)bot_r << 16) | ((uint32_t)bot_g << 8) | (uint32_t)bot_b);

        for (int i = 0; i < segs; i++) {
            float a0 = pi2 * (float)i / (float)segs;
            float a1 = pi2 * (float)(i + 1) / (float)segs;
            float c0 = cosf(a0), s0 = sinf(a0);
            float c1 = cosf(a1), s1 = sinf(a1);
            float x0 = cx + rad * c0, z0 = cz + rad * s0;
            float x1 = cx + rad * c1, z1 = cz + rad * s1;

            float mx = 0.5f * (c0 + c1), mz = 0.5f * (s0 + s1);
            float ml = sqrtf(mx * mx + mz * mz);
            if (ml > 1e-6f) { mx /= ml; mz /= ml; }
            uint8_t sr = 0, sg = 0, sb = 0;
            fir_gl3d_light_color(mx, 0.0f, mz, base_rgb, &sr, &sg, &sb);
            fir_gl3d_apply_fog_rgb(0.5f * (x0 + x1), cy, 0.5f * (z0 + z1), &sr, &sg, &sb);
            uint32_t lit_side = ((uint32_t)sr << 16) | ((uint32_t)sg << 8) | (uint32_t)sb;

            FirVec3 vb0 = fir_gl3d_to_view(x0, y_bot, z0);
            FirVec3 vt0 = fir_gl3d_to_view(x0, y_top, z0);
            FirVec3 vt1 = fir_gl3d_to_view(x1, y_top, z1);
            FirVec3 vb1 = fir_gl3d_to_view(x1, y_bot, z1);

            fir_gl3d_sw_clip_and_raster(vb0, vt0, vt1, lit_side);
            fir_gl3d_sw_clip_and_raster(vb0, vt1, vb1, lit_side);
            fir_gl3d_sw_clip_and_raster(v_tc, vt1, vt0, lit_top);
            fir_gl3d_sw_clip_and_raster(v_bc, vb0, vb1, lit_bot);
        }
    }
    return 1;
}

int64_t fir_gl3d_line(
    int64_t x1, int64_t y1, int64_t z1,
    int64_t x2, int64_t y2, int64_t z2,
    int64_t rgb
) {
    if (!fir_gl3d.inited) return 0;
    float p1x = (float)((double)x1 * 0.001);
    float p1y = (float)((double)y1 * 0.001);
    float p1z = (float)((double)z1 * 0.001);
    float p2x = (float)((double)x2 * 0.001);
    float p2y = (float)((double)y2 * 0.001);
    float p2z = (float)((double)z2 * 0.001);

    uint32_t c = (uint32_t)((uint64_t)rgb & 0xFFFFFFu);
    uint8_t r1 = (uint8_t)((c >> 16) & 0xFFu);
    uint8_t g1 = (uint8_t)((c >> 8) & 0xFFu);
    uint8_t b1 = (uint8_t)(c & 0xFFu);
    uint8_t r2 = r1, g2 = g1, b2 = b1;
    fir_gl3d_apply_fog_rgb(p1x, p1y, p1z, &r1, &g1, &b1);
    fir_gl3d_apply_fog_rgb(p2x, p2y, p2z, &r2, &g2, &b2);

#ifndef _WIN32
    if (fir_gl3d.hw_gl && fir_gl3d.gl_begin) {
        fir_gl3d_ensure_3d_mode();
        int had_tex = (fir_gl3d.bound_tex >= 1 && fir_gl3d.bound_tex <= FIR_GL3D_MAX_TEXTURES &&
                       fir_gl3d.textures[fir_gl3d.bound_tex - 1].used);
        if (had_tex && fir_gl3d.gl_disable) {
            fir_gl3d.gl_disable(FIR_GL_TEXTURE_2D);
        }
        fir_gl3d.gl_begin(FIR_GL_LINES);
        fir_gl3d_emit_color(r1, g1, b1);
        fir_gl3d.gl_vertex3f(p1x, p1y, p1z);
        fir_gl3d_emit_color(r2, g2, b2);
        fir_gl3d.gl_vertex3f(p2x, p2y, p2z);
        fir_gl3d.gl_end();
        if (had_tex && fir_gl3d.gl_enable) {
            fir_gl3d.gl_enable(FIR_GL_TEXTURE_2D);
        }
        return 1;
    }
#endif

    if (fir_gl3d.rgb_buf && fir_gl3d.z_buf) {
        FirVec3 a = fir_gl3d_to_view(p1x, p1y, p1z);
        FirVec3 b = fir_gl3d_to_view(p2x, p2y, p2z);
        float znear = -fir_gl3d.znear;
        if (a.z > znear && b.z > znear) return 1;
        if (a.z > znear) {
            float t = (znear - a.z) / (b.z - a.z);
            a.x += t * (b.x - a.x);
            a.y += t * (b.y - a.y);
            a.z = znear;
        } else if (b.z > znear) {
            float t = (znear - b.z) / (a.z - b.z);
            b.x += t * (a.x - b.x);
            b.y += t * (a.y - b.y);
            b.z = znear;
        }
        float d0 = -a.z, d1 = -b.z;
        float hw = 0.5f * (float)fir_gl3d.w;
        float hh = 0.5f * (float)fir_gl3d.h;
        float sx0 = hw + (a.x / d0) * fir_gl3d.fov_scale_x * hw;
        float sy0 = hh - (a.y / d0) * fir_gl3d.fov_scale_y * hh;
        float sx1 = hw + (b.x / d1) * fir_gl3d.fov_scale_x * hw;
        float sy1 = hh - (b.y / d1) * fir_gl3d.fov_scale_y * hh;

        float ldx = sx1 - sx0;
        float ldy = sy1 - sy0;
        int steps = (int)(fabsf(ldx) > fabsf(ldy) ? fabsf(ldx) : fabsf(ldy));
        if (steps < 1) steps = 1;
        if (steps > 4096) steps = 4096;
        int W = fir_gl3d.w, H = fir_gl3d.h;
        for (int s = 0; s <= steps; s++) {
            float t = (float)s / (float)steps;
            int px = (int)(sx0 + ldx * t + 0.5f);
            int py = (int)(sy0 + ldy * t + 0.5f);
            if (px < 0 || px >= W || py < 0 || py >= H) continue;
            float invz = (1.0f - t) / d0 + t / d1;
            float depth = (invz > 1e-7f) ? (1.0f / invz) : 1e30f;
            size_t idx = (size_t)py * (size_t)W + (size_t)px;
            if (depth <= fir_gl3d.z_buf[idx]) {
                fir_gl3d.z_buf[idx] = depth;
                fir_gl3d.rgb_buf[idx * 3u + 0u] = (uint8_t)((float)r1 * (1.0f - t) + (float)r2 * t + 0.5f);
                fir_gl3d.rgb_buf[idx * 3u + 1u] = (uint8_t)((float)g1 * (1.0f - t) + (float)g2 * t + 0.5f);
                fir_gl3d.rgb_buf[idx * 3u + 2u] = (uint8_t)((float)b1 * (1.0f - t) + (float)b2 * t + 0.5f);
            }
        }
    }
    return 1;
}

int64_t fir_gl3d_grid(int64_t half_extent_milli, int64_t step_milli, int64_t y_milli, int64_t rgb) {
    if (!fir_gl3d.inited || half_extent_milli <= 0 || step_milli <= 0) return 0;
    int64_t eff_step = step_milli;
    int64_t half_steps = half_extent_milli / eff_step;
    if (half_steps > 31) {
        eff_step = (half_extent_milli + 30) / 31;
        if (eff_step < 1) eff_step = 1;
        half_steps = half_extent_milli / eff_step;
        if (half_steps > 31) half_steps = 31;
    }
    int64_t extent = half_steps * eff_step;
    if (extent <= 0) return 0;

    for (int64_t i = -half_steps; i <= half_steps; i++) {
        int64_t pos = i * eff_step;
        (void)fir_gl3d_line(pos, y_milli, -extent, pos, y_milli, extent, rgb);
        (void)fir_gl3d_line(-extent, y_milli, pos, extent, y_milli, pos, rgb);
    }
    return 1;
}

int64_t fir_gl3d_wireframe(int64_t enable) {
    if (!fir_gl3d.inited) return 0;
    fir_gl3d.wireframe_enabled = (enable != 0) ? 1 : 0;
#ifndef _WIN32
    if (fir_gl3d.hw_gl && fir_gl3d.gl_polygon_mode && !fir_gl3d.in_2d_hud) {
        fir_gl3d.gl_polygon_mode(FIR_GL_FRONT_AND_BACK,
            fir_gl3d.wireframe_enabled ? FIR_GL_LINE : FIR_GL_FILL);
    }
#endif
    return 1;
}
