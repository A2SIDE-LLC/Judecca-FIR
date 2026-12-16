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
 * ========================================================================= */

#define FIR_FFI_MAX_LIBS 64U
#define FIR_FFI_MAX_SYMS 256U

typedef struct {
    void *dl;
    int used;
} FirFfiLibEntry;

typedef struct {
    void *fn;
    uint32_t lib_idx;
    int used;
} FirFfiSymEntry;

static FirFfiLibEntry g_ffi_libs[FIR_FFI_MAX_LIBS];
static FirFfiSymEntry g_ffi_syms[FIR_FFI_MAX_SYMS];

uint64_t fir_ffi_open(uint64_t lib_name_ptr) {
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
        if (!g_ffi_libs[i].used) {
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
    g_ffi_libs[slot].dl = h;
    g_ffi_libs[slot].used = 1;
    FIR_FFI_UNLOCK();
    return (uint64_t)(slot + 1U);
}

uint64_t fir_ffi_sym(uint64_t lib_handle, uint64_t sym_name_ptr) {
    const char *sym = (const char *)(uintptr_t)sym_name_ptr;
    if (!sym || sym[0] == '\0') return 0ULL;
    if (lib_handle < 1ULL || lib_handle > (uint64_t)FIR_FFI_MAX_LIBS) return 0ULL;
    uint32_t lib_idx = (uint32_t)(lib_handle - 1ULL);
    FIR_FFI_LOCK();
    if (!g_ffi_libs[lib_idx].used || !g_ffi_libs[lib_idx].dl) {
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
    g_ffi_syms[slot].fn = p;
    g_ffi_syms[slot].lib_idx = lib_idx;
    g_ffi_syms[slot].used = 1;
    FIR_FFI_UNLOCK();
    return (uint64_t)(slot + 1U);
}

typedef uint64_t (*fir_ffi_fn0_t)(void);
typedef uint64_t (*fir_ffi_fn1_t)(uint64_t);
typedef uint64_t (*fir_ffi_fn2_t)(uint64_t, uint64_t);
typedef uint64_t (*fir_ffi_fn3_t)(uint64_t, uint64_t, uint64_t);
typedef uint64_t (*fir_ffi_fn4_t)(uint64_t, uint64_t, uint64_t, uint64_t);

static void *fir_ffi_resolve_sym(uint64_t sym_handle) {
    if (sym_handle < 1ULL || sym_handle > (uint64_t)FIR_FFI_MAX_SYMS) return NULL;
    uint32_t idx = (uint32_t)(sym_handle - 1ULL);
    void *fn = NULL;
    FIR_FFI_LOCK();
    if (g_ffi_syms[idx].used && g_ffi_syms[idx].fn) {
        uint32_t lib_idx = g_ffi_syms[idx].lib_idx;
        if (lib_idx < FIR_FFI_MAX_LIBS && g_ffi_libs[lib_idx].used) {
            fn = g_ffi_syms[idx].fn;
        }
    }
    FIR_FFI_UNLOCK();
    return fn;
}

uint64_t fir_ffi_call0(uint64_t sym_handle) {
    void *p = fir_ffi_resolve_sym(sym_handle);
    if (!p) return 0ULL;
    fir_ffi_fn0_t fn;
    memcpy(&fn, &p, sizeof(fn));
    return fn();
}

uint64_t fir_ffi_call1(uint64_t sym_handle, uint64_t a0) {
    void *p = fir_ffi_resolve_sym(sym_handle);
    if (!p) return 0ULL;
    fir_ffi_fn1_t fn;
    memcpy(&fn, &p, sizeof(fn));
    return fn(a0);
}

uint64_t fir_ffi_call2(uint64_t sym_handle, uint64_t a0, uint64_t a1) {
    void *p = fir_ffi_resolve_sym(sym_handle);
    if (!p) return 0ULL;
    fir_ffi_fn2_t fn;
    memcpy(&fn, &p, sizeof(fn));
    return fn(a0, a1);
}

uint64_t fir_ffi_call3(uint64_t sym_handle, uint64_t a0, uint64_t a1, uint64_t a2) {
    void *p = fir_ffi_resolve_sym(sym_handle);
    if (!p) return 0ULL;
    fir_ffi_fn3_t fn;
    memcpy(&fn, &p, sizeof(fn));
    return fn(a0, a1, a2);
}

uint64_t fir_ffi_call4(uint64_t sym_handle, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3) {
    void *p = fir_ffi_resolve_sym(sym_handle);
    if (!p) return 0ULL;
    fir_ffi_fn4_t fn;
    memcpy(&fn, &p, sizeof(fn));
    return fn(a0, a1, a2, a3);
}

uint64_t fir_ffi_close(uint64_t lib_handle) {
    if (lib_handle < 1ULL || lib_handle > (uint64_t)FIR_FFI_MAX_LIBS) return 0ULL;
    uint32_t lib_idx = (uint32_t)(lib_handle - 1ULL);
    void *dl = NULL;
    FIR_FFI_LOCK();
    if (!g_ffi_libs[lib_idx].used) {
        FIR_FFI_UNLOCK();
        return 0ULL;
    }
    for (uint32_t s = 0; s < FIR_FFI_MAX_SYMS; s++) {
        if (g_ffi_syms[s].used && g_ffi_syms[s].lib_idx == lib_idx) {
            g_ffi_syms[s].fn = NULL;
            g_ffi_syms[s].lib_idx = 0U;
            g_ffi_syms[s].used = 0;
        }
    }
    dl = g_ffi_libs[lib_idx].dl;
    g_ffi_libs[lib_idx].dl = NULL;
    g_ffi_libs[lib_idx].used = 0;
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
    void *p = fir_ffi_resolve_sym((uint64_t)sym_h);
    if (!p) return 0;
    fir_ffi_f64_fn1_t fn;
    memcpy(&fn, &p, sizeof(fn));
    union { int64_t i; double d; } u0, ur;
    u0.i = a0_bits;
    ur.d = fn(u0.d);
    return ur.i;
}

int64_t fir_ffi_call_f64_2(int64_t sym_h, int64_t a0_bits, int64_t a1_bits) {
    if (sym_h < 1) return 0;
    void *p = fir_ffi_resolve_sym((uint64_t)sym_h);
    if (!p) return 0;
    fir_ffi_f64_fn2_t fn;
    memcpy(&fn, &p, sizeof(fn));
    union { int64_t i; double d; } u0, u1, ur;
    u0.i = a0_bits;
    u1.i = a1_bits;
    ur.d = fn(u0.d, u1.d);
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

/* --- Opaque C Struct/Buffer Handle Table (max 256 live buffers, bounds-checked) --- */

#define FIR_FFI_MAX_BUFS     256U
#define FIR_FFI_MAX_BUF_SIZE 16777216U

typedef struct {
    uint8_t *data;
    size_t size;
    int used;
} FirFfiBufEntry;

static FirFfiBufEntry g_ffi_bufs[FIR_FFI_MAX_BUFS];

static FirFfiBufEntry *fir_ffi_resolve_buf(int64_t buf_h) {
    if (buf_h < 1 || buf_h > (int64_t)FIR_FFI_MAX_BUFS) return NULL;
    uint32_t idx = (uint32_t)(buf_h - 1);
    if (!g_ffi_bufs[idx].used || !g_ffi_bufs[idx].data) return NULL;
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
    g_ffi_bufs[slot].data = mem;
    g_ffi_bufs[slot].size = (size_t)size;
    g_ffi_bufs[slot].used = 1;
    FIR_FFI_UNLOCK();
    return (int64_t)(slot + 1U);
}

int64_t fir_ffi_buf_free(int64_t buf_h) {
    if (buf_h < 1 || buf_h > (int64_t)FIR_FFI_MAX_BUFS) return 0;
    uint32_t idx = (uint32_t)(buf_h - 1);
    uint8_t *data = NULL;
    size_t sz = 0U;
    FIR_FFI_LOCK();
    if (!g_ffi_bufs[idx].used) {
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
    if (!s || byte_off < 0) return -1;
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

#define FIR_GL_DEPTH_BUFFER_BIT 0x00000100u
#define FIR_GL_COLOR_BUFFER_BIT 0x00004000u
#define FIR_GL_TRIANGLES        0x0004u
#define FIR_GL_QUADS            0x0007u
#define FIR_GL_DEPTH_TEST       0x0B71u
#define FIR_GL_CULL_FACE        0x0B44u
#define FIR_GL_MODELVIEW        0x1700u
#define FIR_GL_PROJECTION       0x1701u

#define FIR_SDL_INIT_VIDEO      0x00000020u
#define FIR_SDL_WIN_OPENGL      0x00000002u
#define FIR_SDL_WIN_SHOWN       0x00000004u
#define FIR_SDL_WINPOS_CENTERED 0x2FFF0000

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
    float fov_scale_x, fov_scale_y;
    float znear, zfar;
    uint32_t sky_rgb;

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
    void (*gl_vertex3f)(float, float, float);
    void (*gl_vertex2f)(float, float);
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

    uint32_t c_top   = top_rgb & 0xFFFFFFu;
    uint32_t c_bot   = bot_rgb & 0xFFFFFFu;
    uint32_t c_front = side_rgb & 0xFFFFFFu;                        /* +Z */
    uint32_t c_back  = fir_gl3d_shade_rgb(side_rgb, 88, 100);       /* -Z */
    uint32_t c_right = fir_gl3d_shade_rgb(side_rgb, 78, 100);       /* +X */
    uint32_t c_left  = fir_gl3d_shade_rgb(side_rgb, 68, 100);       /* -X */

#ifndef _WIN32
    if (fir_gl3d.hw_gl && fir_gl3d.gl_begin) {
        if (fir_gl3d.in_2d_hud) {
            fir_gl3d.in_2d_hud = 0;
            fir_gl3d.gl_enable(FIR_GL_DEPTH_TEST);
            fir_gl3d.gl_matrix_mode(FIR_GL_PROJECTION);
            fir_gl3d.gl_load_identity();
            double aspect = (double)fir_gl3d.w / (double)(fir_gl3d.h > 0 ? fir_gl3d.h : 1);
            double top = (double)fir_gl3d.znear * 0.62;
            double right = top * aspect;
            fir_gl3d.gl_frustum(-right, right, -top, top, (double)fir_gl3d.znear, (double)fir_gl3d.zfar);
            fir_gl3d.gl_matrix_mode(FIR_GL_MODELVIEW);
            fir_gl3d.gl_load_identity();
            fir_gl3d.gl_rotatef(-fir_gl3d.pitch_deg, 1.0f, 0.0f, 0.0f);
            fir_gl3d.gl_rotatef(fir_gl3d.yaw_deg, 0.0f, 1.0f, 0.0f);
            fir_gl3d.gl_translatef(-fir_gl3d.cam_x, -fir_gl3d.cam_y, -fir_gl3d.cam_z);
        }
        fir_gl3d.gl_begin(FIR_GL_QUADS);
        /* Top (+Y) CCW when viewed from +Y */
        fir_gl3d.gl_color3ub((uint8_t)(c_top >> 16), (uint8_t)(c_top >> 8), (uint8_t)c_top);
        fir_gl3d.gl_vertex3f(x0, y1, z1);
        fir_gl3d.gl_vertex3f(x1, y1, z1);
        fir_gl3d.gl_vertex3f(x1, y1, z0);
        fir_gl3d.gl_vertex3f(x0, y1, z0);
        /* Bottom (-Y) CCW when viewed from -Y */
        fir_gl3d.gl_color3ub((uint8_t)(c_bot >> 16), (uint8_t)(c_bot >> 8), (uint8_t)c_bot);
        fir_gl3d.gl_vertex3f(x0, y0, z0);
        fir_gl3d.gl_vertex3f(x1, y0, z0);
        fir_gl3d.gl_vertex3f(x1, y0, z1);
        fir_gl3d.gl_vertex3f(x0, y0, z1);
        /* Front (+Z) CCW when viewed from +Z */
        fir_gl3d.gl_color3ub((uint8_t)(c_front >> 16), (uint8_t)(c_front >> 8), (uint8_t)c_front);
        fir_gl3d.gl_vertex3f(x0, y0, z1);
        fir_gl3d.gl_vertex3f(x1, y0, z1);
        fir_gl3d.gl_vertex3f(x1, y1, z1);
        fir_gl3d.gl_vertex3f(x0, y1, z1);
        /* Back (-Z) CCW when viewed from -Z */
        fir_gl3d.gl_color3ub((uint8_t)(c_back >> 16), (uint8_t)(c_back >> 8), (uint8_t)c_back);
        fir_gl3d.gl_vertex3f(x1, y0, z0);
        fir_gl3d.gl_vertex3f(x0, y0, z0);
        fir_gl3d.gl_vertex3f(x0, y1, z0);
        fir_gl3d.gl_vertex3f(x1, y1, z0);
        /* Right (+X) CCW when viewed from +X */
        fir_gl3d.gl_color3ub((uint8_t)(c_right >> 16), (uint8_t)(c_right >> 8), (uint8_t)c_right);
        fir_gl3d.gl_vertex3f(x1, y0, z1);
        fir_gl3d.gl_vertex3f(x1, y0, z0);
        fir_gl3d.gl_vertex3f(x1, y1, z0);
        fir_gl3d.gl_vertex3f(x1, y1, z1);
        /* Left (-X) CCW when viewed from -X */
        fir_gl3d.gl_color3ub((uint8_t)(c_left >> 16), (uint8_t)(c_left >> 8), (uint8_t)c_left);
        fir_gl3d.gl_vertex3f(x0, y0, z0);
        fir_gl3d.gl_vertex3f(x0, y0, z1);
        fir_gl3d.gl_vertex3f(x0, y1, z1);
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
    if (!path || !fir_gl3d.rgb_buf || fir_gl3d.w <= 0 || fir_gl3d.h <= 0) return;
    FILE *f = fopen(path, "wb");
    if (!f) return;
    fprintf(f, "P6\n%d %d\n255\n", fir_gl3d.w, fir_gl3d.h);
    (void)fwrite(fir_gl3d.rgb_buf, 1, (size_t)fir_gl3d.w * (size_t)fir_gl3d.h * 3u, f);
    fclose(f);
}

static void fir_gl3d_enter_2d_hud(void) {
#ifndef _WIN32
    if (fir_gl3d.hw_gl && !fir_gl3d.in_2d_hud && fir_gl3d.gl_ortho) {
        fir_gl3d.in_2d_hud = 1;
        fir_gl3d.gl_disable(FIR_GL_DEPTH_TEST);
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
    float aspect = (float)w / (float)h;
    fir_gl3d.fov_scale_y = 1.0f / 0.62f; /* ~63.6 deg vertical FOV */
    fir_gl3d.fov_scale_x = fir_gl3d.fov_scale_y / aspect;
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
            fir_gl3d.gl_vertex3f = (void (*)(float, float, float))dlsym(glib, "glVertex3f");
            fir_gl3d.gl_vertex2f = (void (*)(float, float))dlsym(glib, "glVertex2f");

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
                    w, h, FIR_SDL_WIN_OPENGL | FIR_SDL_WIN_SHOWN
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

#ifndef _WIN32
    if (fir_gl3d.hw_gl && fir_gl3d.gl_frustum) {
        fir_gl3d.gl_enable(FIR_GL_DEPTH_TEST);
        fir_gl3d.gl_matrix_mode(FIR_GL_PROJECTION);
        fir_gl3d.gl_load_identity();
        double aspect = (double)fir_gl3d.w / (double)(fir_gl3d.h > 0 ? fir_gl3d.h : 1);
        double top = (double)fir_gl3d.znear * 0.62;
        double right = top * aspect;
        fir_gl3d.gl_frustum(-right, right, -top, top, (double)fir_gl3d.znear, (double)fir_gl3d.zfar);

        fir_gl3d.gl_matrix_mode(FIR_GL_MODELVIEW);
        fir_gl3d.gl_load_identity();
        fir_gl3d.gl_rotatef(-fir_gl3d.pitch_deg, 1.0f, 0.0f, 0.0f);
        fir_gl3d.gl_rotatef(fir_gl3d.yaw_deg, 0.0f, 1.0f, 0.0f);
        fir_gl3d.gl_translatef(-fir_gl3d.cam_x, -fir_gl3d.cam_y, -fir_gl3d.cam_z);
    }
#endif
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
            if (ev_type == 0x100u) fir_gl3d.quit = 1;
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
