/*
 * JUDECCA FIR — Native OS Desktop Studio GUI (`./judeccaFIR gui`)
 *
 * Pure C99 Responsive Swiss-Industrial Dark Native Studio (default 1120x720).
 * ZERO static GUI library dependencies: dynamically loads `libX11.so.6`,
 * `libcairo.so.2`, `libpangocairo-1.0.so.0`, `libpango-1.0.so.0`, and
 * `libgobject-2.0.so.0` via dlopen(3) at runtime (with graceful fallback to
 * the embedded 8x8 bitmap renderer on minimal systems), keeping
 * `ldd judeccaFIR` strictly libc.so.6 only!
 *
 * Included by selfhost_driver.c after fir_gui_server.c (or compiled standalone
 * with -DFIR_NATIVE_GUI_STANDALONE for testing).
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif

#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
extern char *realpath(const char *path, char *resolved_path);
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifdef FIR_NATIVE_GUI_STANDALONE
static int fir_cmd_gui(int argc, char **argv, const char *self_exe) {
    (void)argc; (void)argv; (void)self_exe;
    fprintf(stderr, "[JUDECCA GUI] Web GUI fallback (standalone stub)\n");
    return 1;
}
static int fir_2fa_unlock_local(const char *vault_path, const char *pin,
                                uint32_t totp_code, uint64_t now,
                                char *out_seed_hex, size_t seed_cap) {
    (void)vault_path; (void)pin; (void)totp_code; (void)now;
    if (out_seed_hex && seed_cap > 0) out_seed_hex[0] = '\0';
    return -1;
}
#endif

#ifndef FIR_2FA_C_INCLUDED
static void fir_2fa_memzero(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0;
    }
}
static int fir_2fa_ct_eq(const uint8_t *a, const uint8_t *b, size_t len) {
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0 ? 1 : 0;
}
#ifndef FIR_NATIVE_GUI_STANDALONE
int fir_2fa_unlock_local(const char *vault_path, const char *pin,
                         uint32_t totp_code, uint64_t now,
                         char *out_seed_hex, size_t seed_cap);
#endif
#endif

#if !defined(FIR_GUI_MAX_PENDING) && !defined(FIR_NATIVE_GUI_STANDALONE)
extern int fir_cmd_gui(int argc, char **argv, const char *self_exe);
#endif

/* =========================================================================
 * 1. Constants & Swiss-Industrial Dark Palette
 * ========================================================================= */

#define NGUI_DEFAULT_W 1200
#define NGUI_DEFAULT_H 760
#define NGUI_MIN_W     640
#define NGUI_MAX_W     3840
#define NGUI_MIN_H     480
#define NGUI_MAX_H     2160
#define NGUI_PI 3.14159265358979323846

#define NG_BG            0x090B10U
#define NG_SIDEBAR       0x0D1017U
#define NG_DIVIDER       0x1B202CU
#define NG_CARD          0x11151FU
#define NG_CARD_HOV      0x161B28U
#define NG_CODE_BG       0x080A0EU
#define NG_CODE_BORDER   0x1A1F2CU
#define NG_BORDER        0x1F2533U
#define NG_BORDER_HOV    0x2D3548U
#define NG_CRIMSON       0xD1242FU
#define NG_CRIMSON_HOV   0xE3343FU
#define NG_CRIMSON_TINT  0x221216U
#define NG_GREEN         0x22C55EU
#define NG_GREEN_HOV     0x2DD46CU
#define NG_GREEN_TINT    0x0F2419U
#define NG_AMBER         0xF59E0BU
#define NG_ROSE          0xFB7185U
#define NG_CYAN          0x38BDF8U
#define NG_LINE_HL       0x111722U
#define NG_TEXT          0xF3F4F6U
#define NG_TEXT_SEC      0x9CA3AFU
#define NG_MUTED         0x64748BU
#define NG_WHITE         0xFFFFFFU
#define NG_BLACK         0x000000U

#define NGUI_LANG_KO     0
#define NGUI_LANG_EN     1
#define NGUI_LANG_JA     2

#define NGUI_MAX_PENDING 16
#define NGUI_MAX_HISTORY 16
#define NGUI_MAX_FILES   128
#define NGUI_MAX_HITS    256
#define NGUI_HTTP_BUF    8192
#define NGUI_ED_CAP      65536

/* =========================================================================
 * 2. Minimal ABI-Compatible X11 Declarations (Zero Header Dependency)
 * ========================================================================= */

typedef void          NguiDisplay;
typedef void          NguiVisual;
typedef void         *NguiGC;
typedef unsigned long NguiWindow;
typedef unsigned long NguiDrawable;
typedef unsigned long NguiAtom;
typedef unsigned long NguiKeySym;

#define NG_KEY_PRESS_MASK       (1L << 0)
#define NG_BUTTON_PRESS_MASK    (1L << 2)
#define NG_POINTER_MOTION_MASK  (1L << 6)
#define NG_EXPOSURE_MASK        (1L << 15)
#define NG_STRUCTURE_MASK       (1L << 17)

#define NG_EV_KEY_PRESS         2
#define NG_EV_BUTTON_PRESS      4
#define NG_EV_MOTION_NOTIFY     6
#define NG_EV_EXPOSE            12
#define NG_EV_CONFIGURE_NOTIFY  22
#define NG_EV_CLIENT_MESSAGE    33

#define NG_ZPIXMAP              2
#define NG_CTRL_MASK            (1U << 2)
#define NG_XK_BACKSPACE         0xFF08UL
#define NG_XK_TAB               0xFF09UL
#define NG_XK_RETURN            0xFF0DUL
#define NG_XK_ESCAPE            0xFF1BUL
#define NG_XK_HOME              0xFF50UL
#define NG_XK_LEFT              0xFF51UL
#define NG_XK_UP                0xFF52UL
#define NG_XK_RIGHT             0xFF53UL
#define NG_XK_DOWN              0xFF54UL
#define NG_XK_PAGE_UP           0xFF55UL
#define NG_XK_PAGE_DOWN         0xFF56UL
#define NG_XK_END               0xFF57UL
#define NG_XK_DELETE            0xFFFFUL

typedef struct {
    int type;
    unsigned long serial;
    int send_event;
    NguiDisplay *display;
    NguiWindow window;
    NguiWindow root;
    NguiWindow subwindow;
    unsigned long time;
    int x, y;
    int x_root, y_root;
    unsigned int state;
    unsigned int keycode;
    int same_screen;
} NguiXKeyEvent;

typedef struct {
    int type;
    unsigned long serial;
    int send_event;
    NguiDisplay *display;
    NguiWindow window;
    NguiWindow root;
    NguiWindow subwindow;
    unsigned long time;
    int x, y;
    int x_root, y_root;
    unsigned int state;
    unsigned int button;
    int same_screen;
} NguiXButtonEvent;

typedef struct {
    int type;
    unsigned long serial;
    int send_event;
    NguiDisplay *display;
    NguiWindow window;
    NguiWindow root;
    NguiWindow subwindow;
    unsigned long time;
    int x, y;
    int x_root, y_root;
    unsigned int state;
    char is_hint;
    int same_screen;
} NguiXMotionEvent;

typedef struct {
    int type;
    unsigned long serial;
    int send_event;
    void *display;
    unsigned long event;
    unsigned long window;
    int x, y;
    int width, height;
    int border_width;
    unsigned long above;
    int override_redirect;
} NG_XConfigureEvent;

typedef struct {
    int type;
    unsigned long serial;
    int send_event;
    NguiDisplay *display;
    NguiWindow window;
    NguiAtom message_type;
    int format;
    union {
        char b[20];
        short s[10];
        long l[5];
    } data;
} NguiXClientMessageEvent;

typedef union {
    int type;
    NguiXKeyEvent xkey;
    NguiXButtonEvent xbutton;
    NguiXMotionEvent xmotion;
    NG_XConfigureEvent xconfigure;
    NguiXClientMessageEvent xclient;
    long pad[24];
} NguiXEvent;

typedef struct NguiXImage {
    int width, height;
    int xoffset;
    int format;
    char *data;
    int byte_order;
    int bitmap_unit;
    int bitmap_bit_order;
    int bitmap_pad;
    int depth;
    int bytes_per_line;
    int bits_per_pixel;
    unsigned long red_mask;
    unsigned long green_mask;
    unsigned long blue_mask;
    void *obdata;
    struct {
        struct NguiXImage *(*create_image)(void);
        int (*destroy_image)(struct NguiXImage *);
        unsigned long (*get_pixel)(struct NguiXImage *, int, int);
        int (*put_pixel)(struct NguiXImage *, int, int, unsigned long);
        struct NguiXImage *(*sub_image)(struct NguiXImage *, int, int, unsigned int, unsigned int);
        int (*add_pixel)(struct NguiXImage *, long);
    } f;
} NguiXImage;

static void ngui_destroy_ximage(NguiXImage *ximg) {
    if (!ximg) return;
    ximg->data = NULL;
    if (ximg->f.destroy_image) {
        (void)ximg->f.destroy_image(ximg);
    }
}

typedef struct {
    void *handle;
    NguiDisplay *(*XOpenDisplay)(const char *);
    int (*XDefaultScreen)(NguiDisplay *);
    NguiWindow (*XRootWindow)(NguiDisplay *, int);
    unsigned long (*XBlackPixel)(NguiDisplay *, int);
    NguiWindow (*XCreateSimpleWindow)(NguiDisplay *, NguiWindow, int, int,
                                      unsigned int, unsigned int, unsigned int,
                                      unsigned long, unsigned long);
    int (*XStoreName)(NguiDisplay *, NguiWindow, const char *);
    int (*XSelectInput)(NguiDisplay *, NguiWindow, long);
    NguiAtom (*XInternAtom)(NguiDisplay *, const char *, int);
    int (*XSetWMProtocols)(NguiDisplay *, NguiWindow, NguiAtom *, int);
    int (*XMapWindow)(NguiDisplay *, NguiWindow);
    NguiGC (*XDefaultGC)(NguiDisplay *, int);
    NguiVisual *(*XDefaultVisual)(NguiDisplay *, int);
    int (*XDefaultDepth)(NguiDisplay *, int);
    NguiXImage *(*XCreateImage)(NguiDisplay *, NguiVisual *, unsigned int, int, int,
                                char *, unsigned int, unsigned int, int, int);
    int (*XPutImage)(NguiDisplay *, NguiDrawable, NguiGC, NguiXImage *,
                     int, int, int, int, unsigned int, unsigned int);
    int (*XNextEvent)(NguiDisplay *, NguiXEvent *);
    int (*XPending)(NguiDisplay *);
    int (*XLookupString)(NguiXKeyEvent *, char *, int, NguiKeySym *, void *);
    int (*XDestroyWindow)(NguiDisplay *, NguiWindow);
    int (*XCloseDisplay)(NguiDisplay *);
    int (*XFlush)(NguiDisplay *);
    int (*XResizeWindow)(NguiDisplay *, NguiWindow, unsigned int, unsigned int);
    int (*XFree)(void *);
} NguiX11;

static int ngui_load_x11(NguiX11 *x) {
    memset(x, 0, sizeof(*x));
    x->handle = dlopen("libX11.so.6", RTLD_LAZY);
    if (!x->handle) return -1;

#define NGUI_SYM(name) do { \
        *(void **)(&x->name) = dlsym(x->handle, #name); \
        if (!x->name) { dlclose(x->handle); x->handle = NULL; return -1; } \
    } while (0)

    NGUI_SYM(XOpenDisplay);
    NGUI_SYM(XDefaultScreen);
    NGUI_SYM(XRootWindow);
    NGUI_SYM(XBlackPixel);
    NGUI_SYM(XCreateSimpleWindow);
    NGUI_SYM(XStoreName);
    NGUI_SYM(XSelectInput);
    NGUI_SYM(XInternAtom);
    NGUI_SYM(XSetWMProtocols);
    NGUI_SYM(XMapWindow);
    NGUI_SYM(XDefaultGC);
    NGUI_SYM(XDefaultVisual);
    NGUI_SYM(XDefaultDepth);
    NGUI_SYM(XCreateImage);
    NGUI_SYM(XPutImage);
    NGUI_SYM(XNextEvent);
    NGUI_SYM(XPending);
    NGUI_SYM(XLookupString);
    NGUI_SYM(XDestroyWindow);
    NGUI_SYM(XCloseDisplay);
    NGUI_SYM(XFlush);
    NGUI_SYM(XResizeWindow);
    NGUI_SYM(XFree);
#undef NGUI_SYM
    return 0;
}

/* =========================================================================
 * 2b. Minimal ABI-Compatible Cairo + PangoCairo Declarations (Zero Headers)
 * ========================================================================= */

typedef void ngui_cairo_surface_t;
typedef void ngui_cairo_t;
typedef void ngui_pango_layout_t;
typedef void ngui_pango_font_desc_t;

#define NGUI_CAIRO_FORMAT_ARGB32 0
#define NGUI_PANGO_SCALE         1024
#define NGUI_PANGO_ELLIPSIZE_NONE 0
#define NGUI_PANGO_ELLIPSIZE_END  3

typedef struct {
    void *h_cairo;
    void *h_pangocairo;
    void *h_pango;
    void *h_gobject;

    /* Cairo */
    ngui_cairo_surface_t *(*cairo_image_surface_create_for_data)(
        unsigned char *data, int format, int width, int height, int stride);
    ngui_cairo_t *(*cairo_create)(ngui_cairo_surface_t *target);
    void (*cairo_destroy)(ngui_cairo_t *cr);
    void (*cairo_surface_destroy)(ngui_cairo_surface_t *surface);
    void (*cairo_surface_flush)(ngui_cairo_surface_t *surface);
    void (*cairo_set_source_rgba)(ngui_cairo_t *cr, double r, double g, double b, double a);
    void (*cairo_rectangle)(ngui_cairo_t *cr, double x, double y, double w, double h);
    void (*cairo_fill)(ngui_cairo_t *cr);
    void (*cairo_stroke)(ngui_cairo_t *cr);
    void (*cairo_set_line_width)(ngui_cairo_t *cr, double width);
    void (*cairo_move_to)(ngui_cairo_t *cr, double x, double y);
    void (*cairo_line_to)(ngui_cairo_t *cr, double x, double y);
    void (*cairo_arc)(ngui_cairo_t *cr, double xc, double yc, double radius, double a1, double a2);
    void (*cairo_new_sub_path)(ngui_cairo_t *cr);
    void (*cairo_close_path)(ngui_cairo_t *cr);
    void (*cairo_save)(ngui_cairo_t *cr);
    void (*cairo_restore)(ngui_cairo_t *cr);
    void (*cairo_clip)(ngui_cairo_t *cr);

    /* Pango / PangoCairo / GObject */
    ngui_pango_layout_t *(*pango_cairo_create_layout)(ngui_cairo_t *cr);
    void (*pango_cairo_show_layout)(ngui_cairo_t *cr, ngui_pango_layout_t *layout);
    void (*pango_layout_set_text)(ngui_pango_layout_t *layout, const char *text, int length);
    void (*pango_layout_set_font_description)(ngui_pango_layout_t *layout,
                                              const ngui_pango_font_desc_t *desc);
    void (*pango_layout_set_width)(ngui_pango_layout_t *layout, int width);
    void (*pango_layout_set_ellipsize)(ngui_pango_layout_t *layout, int ellipsize);
    void (*pango_layout_get_pixel_size)(ngui_pango_layout_t *layout, int *width, int *height);
    ngui_pango_font_desc_t *(*pango_font_description_from_string)(const char *str);
    void (*pango_font_description_free)(ngui_pango_font_desc_t *desc);
    void (*g_object_unref)(void *object);
} NguiCairo;

static void ngui_unload_cairo(NguiCairo *c) {
    if (!c) return;
    if (c->h_pangocairo) dlclose(c->h_pangocairo);
    if (c->h_pango) dlclose(c->h_pango);
    if (c->h_gobject) dlclose(c->h_gobject);
    if (c->h_cairo) dlclose(c->h_cairo);
    memset(c, 0, sizeof(*c));
}

static int ngui_load_cairo(NguiCairo *c) {
    memset(c, 0, sizeof(*c));
    c->h_cairo      = dlopen("libcairo.so.2", RTLD_LAZY);
    c->h_pango      = dlopen("libpango-1.0.so.0", RTLD_LAZY);
    c->h_pangocairo = dlopen("libpangocairo-1.0.so.0", RTLD_LAZY);
    c->h_gobject    = dlopen("libgobject-2.0.so.0", RTLD_LAZY);
    if (!c->h_cairo || !c->h_pango || !c->h_pangocairo || !c->h_gobject) {
        ngui_unload_cairo(c);
        return -1;
    }

#define NGUI_CSYM(h, name) do { \
        *(void **)(&c->name) = dlsym((h), #name); \
        if (!c->name) { ngui_unload_cairo(c); return -1; } \
    } while (0)

    NGUI_CSYM(c->h_cairo, cairo_image_surface_create_for_data);
    NGUI_CSYM(c->h_cairo, cairo_create);
    NGUI_CSYM(c->h_cairo, cairo_destroy);
    NGUI_CSYM(c->h_cairo, cairo_surface_destroy);
    NGUI_CSYM(c->h_cairo, cairo_surface_flush);
    NGUI_CSYM(c->h_cairo, cairo_set_source_rgba);
    NGUI_CSYM(c->h_cairo, cairo_rectangle);
    NGUI_CSYM(c->h_cairo, cairo_fill);
    NGUI_CSYM(c->h_cairo, cairo_stroke);
    NGUI_CSYM(c->h_cairo, cairo_set_line_width);
    NGUI_CSYM(c->h_cairo, cairo_move_to);
    NGUI_CSYM(c->h_cairo, cairo_line_to);
    NGUI_CSYM(c->h_cairo, cairo_arc);
    NGUI_CSYM(c->h_cairo, cairo_new_sub_path);
    NGUI_CSYM(c->h_cairo, cairo_close_path);
    NGUI_CSYM(c->h_cairo, cairo_save);
    NGUI_CSYM(c->h_cairo, cairo_restore);
    NGUI_CSYM(c->h_cairo, cairo_clip);

    NGUI_CSYM(c->h_pangocairo, pango_cairo_create_layout);
    NGUI_CSYM(c->h_pangocairo, pango_cairo_show_layout);

    NGUI_CSYM(c->h_pango, pango_layout_set_text);
    NGUI_CSYM(c->h_pango, pango_layout_set_font_description);
    NGUI_CSYM(c->h_pango, pango_layout_set_width);
    NGUI_CSYM(c->h_pango, pango_layout_set_ellipsize);
    NGUI_CSYM(c->h_pango, pango_layout_get_pixel_size);
    NGUI_CSYM(c->h_pango, pango_font_description_from_string);
    NGUI_CSYM(c->h_pango, pango_font_description_free);

    NGUI_CSYM(c->h_gobject, g_object_unref);
#undef NGUI_CSYM
    return 0;
}

/* =========================================================================
 * 3. Embedded 8x8 ASCII Bitmap Font (0x20..0x7E, MSB = leftmost pixel)
 * ========================================================================= */

static const uint8_t ngui_font8x8[95][8] = {
    /* 0x20 ' ' */ {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00},
    /* 0x21 '!' */ {0x18,0x3C,0x3C,0x18,0x18,0x00,0x18,0x00},
    /* 0x22 '"' */ {0x66,0x66,0x24,0x00,0x00,0x00,0x00,0x00},
    /* 0x23 '#' */ {0x6C,0x6C,0xFE,0x6C,0xFE,0x6C,0x6C,0x00},
    /* 0x24 '$' */ {0x18,0x7E,0xC0,0x7C,0x06,0xFC,0x18,0x00},
    /* 0x25 '%' */ {0x00,0xC6,0xCC,0x18,0x30,0x66,0xC6,0x00},
    /* 0x26 '&' */ {0x38,0x6C,0x38,0x76,0xDC,0xCC,0x76,0x00},
    /* 0x27 ''' */ {0x18,0x18,0x30,0x00,0x00,0x00,0x00,0x00},
    /* 0x28 '(' */ {0x0C,0x18,0x30,0x30,0x30,0x18,0x0C,0x00},
    /* 0x29 ')' */ {0x30,0x18,0x0C,0x0C,0x0C,0x18,0x30,0x00},
    /* 0x2A '*' */ {0x00,0x66,0x3C,0xFF,0x3C,0x66,0x00,0x00},
    /* 0x2B '+' */ {0x00,0x18,0x18,0x7E,0x18,0x18,0x00,0x00},
    /* 0x2C ',' */ {0x00,0x00,0x00,0x00,0x00,0x18,0x18,0x30},
    /* 0x2D '-' */ {0x00,0x00,0x00,0x7E,0x00,0x00,0x00,0x00},
    /* 0x2E '.' */ {0x00,0x00,0x00,0x00,0x00,0x18,0x18,0x00},
    /* 0x2F '/' */ {0x06,0x0C,0x18,0x30,0x60,0xC0,0x80,0x00},
    /* 0x30 '0' */ {0x7C,0xC6,0xCE,0xDE,0xF6,0xE6,0x7C,0x00},
    /* 0x31 '1' */ {0x18,0x38,0x18,0x18,0x18,0x18,0x7E,0x00},
    /* 0x32 '2' */ {0x7C,0xC6,0x06,0x1C,0x30,0x60,0xFE,0x00},
    /* 0x33 '3' */ {0x7C,0xC6,0x06,0x3C,0x06,0xC6,0x7C,0x00},
    /* 0x34 '4' */ {0x1C,0x3C,0x6C,0xCC,0xFE,0x0C,0x0C,0x00},
    /* 0x35 '5' */ {0xFE,0xC0,0xFC,0x06,0x06,0xC6,0x7C,0x00},
    /* 0x36 '6' */ {0x38,0x60,0xC0,0xFC,0xC6,0xC6,0x7C,0x00},
    /* 0x37 '7' */ {0xFE,0xC6,0x0C,0x18,0x30,0x30,0x30,0x00},
    /* 0x38 '8' */ {0x7C,0xC6,0xC6,0x7C,0xC6,0xC6,0x7C,0x00},
    /* 0x39 '9' */ {0x7C,0xC6,0xC6,0x7E,0x06,0x0C,0x78,0x00},
    /* 0x3A ':' */ {0x00,0x18,0x18,0x00,0x18,0x18,0x00,0x00},
    /* 0x3B ';' */ {0x00,0x18,0x18,0x00,0x18,0x18,0x30,0x00},
    /* 0x3C '<' */ {0x0C,0x18,0x30,0x60,0x30,0x18,0x0C,0x00},
    /* 0x3D '=' */ {0x00,0x00,0x7E,0x00,0x7E,0x00,0x00,0x00},
    /* 0x3E '>' */ {0x60,0x30,0x18,0x0C,0x18,0x30,0x60,0x00},
    /* 0x3F '?' */ {0x7C,0xC6,0x0C,0x18,0x18,0x00,0x18,0x00},
    /* 0x40 '@' */ {0x7C,0xC6,0xDE,0xDE,0xDC,0xC0,0x7C,0x00},
    /* 0x41 'A' */ {0x38,0x6C,0xC6,0xFE,0xC6,0xC6,0xC6,0x00},
    /* 0x42 'B' */ {0xFC,0x66,0x66,0x7C,0x66,0x66,0xFC,0x00},
    /* 0x43 'C' */ {0x3C,0x66,0xC0,0xC0,0xC0,0x66,0x3C,0x00},
    /* 0x44 'D' */ {0xF8,0x6C,0x66,0x66,0x66,0x6C,0xF8,0x00},
    /* 0x45 'E' */ {0xFE,0x62,0x68,0x78,0x68,0x62,0xFE,0x00},
    /* 0x46 'F' */ {0xFE,0x62,0x68,0x78,0x68,0x60,0xF0,0x00},
    /* 0x47 'G' */ {0x3C,0x66,0xC0,0xC0,0xCE,0x66,0x3E,0x00},
    /* 0x48 'H' */ {0xC6,0xC6,0xC6,0xFE,0xC6,0xC6,0xC6,0x00},
    /* 0x49 'I' */ {0x3C,0x18,0x18,0x18,0x18,0x18,0x3C,0x00},
    /* 0x4A 'J' */ {0x1E,0x0C,0x0C,0x0C,0xCC,0xCC,0x78,0x00},
    /* 0x4B 'K' */ {0xE6,0x66,0x6C,0x78,0x6C,0x66,0xE6,0x00},
    /* 0x4C 'L' */ {0xF0,0x60,0x60,0x60,0x62,0x66,0xFE,0x00},
    /* 0x4D 'M' */ {0xC6,0xEE,0xFE,0xD6,0xC6,0xC6,0xC6,0x00},
    /* 0x4E 'N' */ {0xC6,0xE6,0xF6,0xDE,0xCE,0xC6,0xC6,0x00},
    /* 0x4F 'O' */ {0x7C,0xC6,0xC6,0xC6,0xC6,0xC6,0x7C,0x00},
    /* 0x50 'P' */ {0xFC,0x66,0x66,0x7C,0x60,0x60,0xF0,0x00},
    /* 0x51 'Q' */ {0x7C,0xC6,0xC6,0xC6,0xD6,0xDE,0x7C,0x06},
    /* 0x52 'R' */ {0xFC,0x66,0x66,0x7C,0x6C,0x66,0xE6,0x00},
    /* 0x53 'S' */ {0x7C,0xC6,0x60,0x38,0x0C,0xC6,0x7C,0x00},
    /* 0x54 'T' */ {0x7E,0x5A,0x18,0x18,0x18,0x18,0x3C,0x00},
    /* 0x55 'U' */ {0xC6,0xC6,0xC6,0xC6,0xC6,0xC6,0x7C,0x00},
    /* 0x56 'V' */ {0xC6,0xC6,0xC6,0xC6,0x6C,0x38,0x10,0x00},
    /* 0x57 'W' */ {0xC6,0xC6,0xC6,0xD6,0xFE,0xEE,0xC6,0x00},
    /* 0x58 'X' */ {0xC6,0x6C,0x38,0x38,0x6C,0xC6,0xC6,0x00},
    /* 0x59 'Y' */ {0x66,0x66,0x66,0x3C,0x18,0x18,0x3C,0x00},
    /* 0x5A 'Z' */ {0xFE,0xC6,0x8C,0x18,0x32,0x66,0xFE,0x00},
    /* 0x5B '[' */ {0x3C,0x30,0x30,0x30,0x30,0x30,0x3C,0x00},
    /* 0x5C '\' */ {0xC0,0x60,0x30,0x18,0x0C,0x06,0x02,0x00},
    /* 0x5D ']' */ {0x3C,0x0C,0x0C,0x0C,0x0C,0x0C,0x3C,0x00},
    /* 0x5E '^' */ {0x10,0x38,0x6C,0xC6,0x00,0x00,0x00,0x00},
    /* 0x5F '_' */ {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xFF},
    /* 0x60 '`' */ {0x30,0x18,0x0C,0x00,0x00,0x00,0x00,0x00},
    /* 0x61 'a' */ {0x00,0x00,0x78,0x0C,0x7C,0xCC,0x76,0x00},
    /* 0x62 'b' */ {0xE0,0x60,0x7C,0x66,0x66,0x66,0xDC,0x00},
    /* 0x63 'c' */ {0x00,0x00,0x7C,0xC6,0xC0,0xC6,0x7C,0x00},
    /* 0x64 'd' */ {0x1C,0x0C,0x7C,0xCC,0xCC,0xCC,0x76,0x00},
    /* 0x65 'e' */ {0x00,0x00,0x7C,0xC6,0xFE,0xC0,0x7C,0x00},
    /* 0x66 'f' */ {0x3C,0x66,0x60,0xF8,0x60,0x60,0xF0,0x00},
    /* 0x67 'g' */ {0x00,0x00,0x76,0xCC,0xCC,0x7C,0x0C,0x78},
    /* 0x68 'h' */ {0xE0,0x60,0x6C,0x76,0x66,0x66,0xE6,0x00},
    /* 0x69 'i' */ {0x18,0x00,0x38,0x18,0x18,0x18,0x3C,0x00},
    /* 0x6A 'j' */ {0x06,0x00,0x0E,0x06,0x06,0x66,0x66,0x3C},
    /* 0x6B 'k' */ {0xE0,0x60,0x66,0x6C,0x78,0x6C,0xE6,0x00},
    /* 0x6C 'l' */ {0x38,0x18,0x18,0x18,0x18,0x18,0x3C,0x00},
    /* 0x6D 'm' */ {0x00,0x00,0xCC,0xFE,0xD6,0xC6,0xC6,0x00},
    /* 0x6E 'n' */ {0x00,0x00,0xDC,0x66,0x66,0x66,0x66,0x00},
    /* 0x6F 'o' */ {0x00,0x00,0x7C,0xC6,0xC6,0xC6,0x7C,0x00},
    /* 0x70 'p' */ {0x00,0x00,0xDC,0x66,0x66,0x7C,0x60,0xF0},
    /* 0x71 'q' */ {0x00,0x00,0x76,0xCC,0xCC,0x7C,0x0C,0x1E},
    /* 0x72 'r' */ {0x00,0x00,0xDC,0x76,0x60,0x60,0xF0,0x00},
    /* 0x73 's' */ {0x00,0x00,0x7C,0xC0,0x7C,0x06,0xFC,0x00},
    /* 0x74 't' */ {0x30,0x30,0xFC,0x30,0x30,0x36,0x1C,0x00},
    /* 0x75 'u' */ {0x00,0x00,0xCC,0xCC,0xCC,0xCC,0x76,0x00},
    /* 0x76 'v' */ {0x00,0x00,0xC6,0xC6,0xC6,0x6C,0x38,0x00},
    /* 0x77 'w' */ {0x00,0x00,0xC6,0xC6,0xD6,0xFE,0x6C,0x00},
    /* 0x78 'x' */ {0x00,0x00,0xC6,0x6C,0x38,0x6C,0xC6,0x00},
    /* 0x79 'y' */ {0x00,0x00,0xC6,0xC6,0xC6,0x7E,0x06,0x7C},
    /* 0x7A 'z' */ {0x00,0x00,0xFE,0x8C,0x18,0x32,0xFE,0x00},
    /* 0x7B '{' */ {0x0E,0x18,0x18,0x70,0x18,0x18,0x0E,0x00},
    /* 0x7C '|' */ {0x18,0x18,0x18,0x00,0x18,0x18,0x18,0x00},
    /* 0x7D '}' */ {0x70,0x18,0x18,0x0E,0x18,0x18,0x70,0x00},
    /* 0x7E '~' */ {0x76,0xDC,0x00,0x00,0x00,0x00,0x00,0x00}
};

/* =========================================================================
 * 4. 2D Software Framebuffer Primitives
 * ========================================================================= */

static void ngui_fb_rect_fill(uint32_t *fb, int fb_w, int fb_h,
                              int x, int y, int w, int h, uint32_t col) {
    int x0 = x < 0 ? 0 : x;
    int y0 = y < 0 ? 0 : y;
    int x1 = x + w > fb_w ? fb_w : x + w;
    int y1 = y + h > fb_h ? fb_h : y + h;
    for (int py = y0; py < y1; py++) {
        uint32_t *row = fb + py * fb_w;
        for (int px = x0; px < x1; px++) {
            row[px] = col;
        }
    }
}

static void ngui_fb_hline(uint32_t *fb, int fb_w, int fb_h,
                          int x, int y, int w, uint32_t col) {
    ngui_fb_rect_fill(fb, fb_w, fb_h, x, y, w, 1, col);
}

static void ngui_fb_rect_border(uint32_t *fb, int fb_w, int fb_h,
                                int x, int y, int w, int h, uint32_t col) {
    if (w <= 0 || h <= 0) return;
    ngui_fb_rect_fill(fb, fb_w, fb_h, x, y, w, 1, col);
    ngui_fb_rect_fill(fb, fb_w, fb_h, x, y + h - 1, w, 1, col);
    ngui_fb_rect_fill(fb, fb_w, fb_h, x, y, 1, h, col);
    ngui_fb_rect_fill(fb, fb_w, fb_h, x + w - 1, y, 1, h, col);
}

static void ngui_fb_text(uint32_t *fb, int fb_w, int fb_h,
                         int x, int y, const char *str, uint32_t col, int scale) {
    if (!str || scale <= 0) return;
    int cx = x;
    for (const unsigned char *p = (const unsigned char *)str; *p; p++) {
        unsigned char ch = *p;
        if (ch == '\n') {
            cx = x;
            y += 10 * scale;
            continue;
        }
        if (ch < 0x20 || ch > 0x7E) ch = '?';
        const uint8_t *glyph = ngui_font8x8[ch - 0x20];
        for (int gy = 0; gy < 8; gy++) {
            uint8_t bits = glyph[gy];
            if (!bits) continue;
            for (int gx = 0; gx < 8; gx++) {
                if (bits & (0x80U >> gx)) {
                    ngui_fb_rect_fill(fb, fb_w, fb_h,
                                      cx + gx * scale, y + gy * scale, scale, scale, col);
                }
            }
        }
        cx += 8 * scale;
    }
}

static void ngui_fb_text_clipped(uint32_t *fb, int fb_w, int fb_h,
                                 int x, int y, int max_chars,
                                 const char *str, uint32_t col, int scale) {
    if (!str || max_chars <= 0) return;
    char buf[256];
    int n = 0;
    while (str[n] && n < max_chars && n < (int)sizeof(buf) - 1) {
        buf[n] = (str[n] == '\r' || str[n] == '\n' || str[n] == '\t') ? ' ' : str[n];
        n++;
    }
    buf[n] = '\0';
    ngui_fb_text(fb, fb_w, fb_h, x, y, buf, col, scale);
}

static int ngui_write_ppm(const uint32_t *fb, int w, int h, const char *path) {
    if (!path || !path[0] || path[0] == '-') return -1;
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    if (fd < 0) return -1;
    FILE *f = fdopen(fd, "wb");
    if (!f) {
        close(fd);
        return -1;
    }
    uint8_t *row = (uint8_t *)malloc((size_t)w * 3);
    if (!row) {
        fclose(f);
        return -1;
    }
    if (fprintf(f, "P6\n%d %d\n255\n", w, h) < 0) {
        free(row);
        fclose(f);
        return -1;
    }
    for (int y = 0; y < h; y++) {
        const uint32_t *src = fb + (size_t)y * (size_t)w;
        for (int x = 0; x < w; x++) {
            uint32_t px = src[x];
            row[x * 3 + 0] = (uint8_t)((px >> 16) & 0xFFU);
            row[x * 3 + 1] = (uint8_t)((px >> 8) & 0xFFU);
            row[x * 3 + 2] = (uint8_t)(px & 0xFFU);
        }
        if (fwrite(row, 1, (size_t)w * 3, f) != (size_t)w * 3) {
            free(row);
            fclose(f);
            return -1;
        }
    }
    free(row);
    if (fclose(f) != 0) return -1;
    return 0;
}

/* =========================================================================
 * 5. ISO/IEC 18004 QR Code Encoder (Versions 1..8, Byte Mode, EC Level L)
 * ========================================================================= */

typedef struct {
    int size; /* 0 if empty, else 21..49 */
    uint8_t modules[50 * 50];
} NguiQR;

typedef struct {
    int ver;
    int size;
    int blocks;
    int data_cw_per_block;
    int ec_cw_per_block;
    int max_bytes;
} NguiQRSpec;

static const NguiQRSpec ngui_qr_specs[8] = {
    {1, 21, 1,  19,  7,  17},
    {2, 25, 1,  34, 10,  32},
    {3, 29, 1,  55, 15,  53},
    {4, 33, 1,  80, 20,  78},
    {5, 37, 1, 108, 26, 106},
    {6, 41, 2,  68, 18, 134},
    {7, 45, 2,  78, 20, 154},
    {8, 49, 2,  97, 24, 192}
};

static uint8_t ngui_gf_mul(uint8_t a, uint8_t b) {
    uint8_t r = 0;
    for (int i = 0; i < 8; i++) {
        if (b & 1U) r ^= a;
        int hi = (a & 0x80U) != 0;
        a <<= 1;
        if (hi) a ^= 0x1DU;
        b >>= 1;
    }
    return r;
}

static void ngui_rs_compute(const uint8_t *data, int data_len, int ec_len, uint8_t *out_ec) {
    uint8_t gen[32];
    memset(gen, 0, sizeof(gen));
    gen[0] = 1;
    uint8_t root = 1;
    for (int i = 0; i < ec_len; i++) {
        for (int j = i + 1; j >= 1; j--) {
            gen[j] = (uint8_t)(gen[j] ^ ngui_gf_mul(gen[j - 1], root));
        }
        root = ngui_gf_mul(root, 2);
    }
    memset(out_ec, 0, (size_t)ec_len);
    for (int i = 0; i < data_len; i++) {
        uint8_t factor = (uint8_t)(data[i] ^ out_ec[0]);
        memmove(out_ec, out_ec + 1, (size_t)(ec_len - 1));
        out_ec[ec_len - 1] = 0;
        for (int j = 0; j < ec_len; j++) {
            out_ec[j] ^= ngui_gf_mul(gen[j + 1], factor);
        }
    }
}

static void ngui_qr_set_func(uint8_t *mod, uint8_t *is_fn, int sz, int x, int y, int dark) {
    if (x < 0 || y < 0 || x >= sz || y >= sz) return;
    mod[y * sz + x] = (uint8_t)(dark ? 1 : 0);
    is_fn[y * sz + x] = 1;
}

static void ngui_qr_draw_finder(uint8_t *mod, uint8_t *is_fn, int sz, int cx, int cy) {
    for (int dy = -4; dy <= 4; dy++) {
        for (int dx = -4; dx <= 4; dx++) {
            int adx = dx < 0 ? -dx : dx;
            int ady = dy < 0 ? -dy : dy;
            int d = adx > ady ? adx : ady;
            int dark = (d != 2 && d != 4);
            ngui_qr_set_func(mod, is_fn, sz, cx + dx, cy + dy, dark);
        }
    }
}

static void ngui_qr_draw_align(uint8_t *mod, uint8_t *is_fn, int sz, int cx, int cy) {
    for (int dy = -2; dy <= 2; dy++) {
        for (int dx = -2; dx <= 2; dx++) {
            int adx = dx < 0 ? -dx : dx;
            int ady = dy < 0 ? -dy : dy;
            int d = adx > ady ? adx : ady;
            ngui_qr_set_func(mod, is_fn, sz, cx + dx, cy + dy, d != 1);
        }
    }
}

static void ngui_qr_draw_format(uint8_t *mod, uint8_t *is_fn, int sz, int mask) {
    /* Precomputed ISO/IEC 18004 format bits for EC Level L (01) and masks 0..7 */
    static const uint16_t fmt_l[8] = {
        0x77C4U, 0x72F3U, 0x7DAAU, 0x789DU,
        0x662FU, 0x6318U, 0x6C41U, 0x6976U
    };
    uint16_t bits = fmt_l[mask & 7];
    for (int i = 0; i <= 5; i++) ngui_qr_set_func(mod, is_fn, sz, 8, i, (bits >> i) & 1);
    ngui_qr_set_func(mod, is_fn, sz, 8, 7, (bits >> 6) & 1);
    ngui_qr_set_func(mod, is_fn, sz, 8, 8, (bits >> 7) & 1);
    ngui_qr_set_func(mod, is_fn, sz, 7, 8, (bits >> 8) & 1);
    for (int i = 9; i < 15; i++) ngui_qr_set_func(mod, is_fn, sz, 14 - i, 8, (bits >> i) & 1);

    for (int i = 0; i < 8; i++) ngui_qr_set_func(mod, is_fn, sz, sz - 1 - i, 8, (bits >> i) & 1);
    for (int i = 8; i < 15; i++) ngui_qr_set_func(mod, is_fn, sz, 8, sz - 15 + i, (bits >> i) & 1);
    ngui_qr_set_func(mod, is_fn, sz, 8, sz - 8, 1); /* dark module */
}

static void ngui_qr_draw_version(uint8_t *mod, uint8_t *is_fn, int sz, int ver) {
    if (ver < 7) return;
    uint32_t bits = (ver == 7) ? 0x07C94U : 0x085BCU;
    for (int i = 0; i < 18; i++) {
        int dark = (int)((bits >> i) & 1U);
        int a = sz - 11 + (i % 3);
        int b = i / 3;
        ngui_qr_set_func(mod, is_fn, sz, a, b, dark);
        ngui_qr_set_func(mod, is_fn, sz, b, a, dark);
    }
}

static int ngui_qr_mask_bit(int mask, int x, int y) {
    switch (mask) {
        case 0: return ((x + y) % 2) == 0;
        case 1: return (y % 2) == 0;
        case 2: return (x % 3) == 0;
        case 3: return ((x + y) % 3) == 0;
        case 4: return (((y / 2) + (x / 3)) % 2) == 0;
        case 5: return ((x * y) % 2 + (x * y) % 3) == 0;
        case 6: return ((((x * y) % 2) + ((x * y) % 3)) % 2) == 0;
        case 7: return ((((x + y) % 2) + ((x * y) % 3)) % 2) == 0;
        default: return 0;
    }
}

static int ngui_qr_penalty(const uint8_t *mod, int sz) {
    int pen = 0;
    /* Rule 1: horizontal & vertical runs >= 5 */
    for (int y = 0; y < sz; y++) {
        int run = 1;
        for (int x = 1; x < sz; x++) {
            if (mod[y * sz + x] == mod[y * sz + x - 1]) {
                run++;
            } else {
                if (run >= 5) pen += run - 2;
                run = 1;
            }
        }
        if (run >= 5) pen += run - 2;
    }
    for (int x = 0; x < sz; x++) {
        int run = 1;
        for (int y = 1; y < sz; y++) {
            if (mod[y * sz + x] == mod[(y - 1) * sz + x]) {
                run++;
            } else {
                if (run >= 5) pen += run - 2;
                run = 1;
            }
        }
        if (run >= 5) pen += run - 2;
    }
    /* Rule 2: 2x2 blocks of same color */
    for (int y = 0; y < sz - 1; y++) {
        for (int x = 0; x < sz - 1; x++) {
            uint8_t c = mod[y * sz + x];
            if (c == mod[y * sz + x + 1] && c == mod[(y + 1) * sz + x] && c == mod[(y + 1) * sz + x + 1]) {
                pen += 3;
            }
        }
    }
    /* Rule 4: dark ratio balance */
    int dark = 0;
    for (int i = 0; i < sz * sz; i++) dark += mod[i] ? 1 : 0;
    int pct = (dark * 100) / (sz * sz);
    int diff = pct - 50;
    if (diff < 0) diff = -diff;
    pen += (diff / 5) * 10;
    return pen;
}

static int ngui_qr_encode(const char *text, NguiQR *qr) {
    memset(qr, 0, sizeof(*qr));
    if (!text) return -1;
    int len = (int)strlen(text);
    const NguiQRSpec *sp = NULL;
    for (int i = 0; i < 8; i++) {
        if (len <= ngui_qr_specs[i].max_bytes) {
            sp = &ngui_qr_specs[i];
            break;
        }
    }
    if (!sp) return -1;

    int total_data = sp->blocks * sp->data_cw_per_block;
    uint8_t data_cw[256];
    memset(data_cw, 0, sizeof(data_cw));

    /* Bitstream: 4-bit mode (0100 = Byte), 8-bit length, data bytes, 4-bit terminator */
    int bitpos = 0;
#define QR_PUSH_BITS(val, nbits) do { \
        for (int _b = (nbits) - 1; _b >= 0; _b--) { \
            if (((val) >> _b) & 1) data_cw[bitpos >> 3] |= (uint8_t)(0x80U >> (bitpos & 7)); \
            bitpos++; \
        } \
    } while (0)

    QR_PUSH_BITS(0x4, 4);
    QR_PUSH_BITS(len, 8);
    for (int i = 0; i < len; i++) {
        QR_PUSH_BITS((unsigned char)text[i], 8);
    }
    int term = total_data * 8 - bitpos;
    if (term > 4) term = 4;
    if (term > 0) QR_PUSH_BITS(0, term);
    while (bitpos & 7) bitpos++;
#undef QR_PUSH_BITS

    int cw_idx = bitpos >> 3;
    uint8_t pad = 0xEC;
    while (cw_idx < total_data) {
        data_cw[cw_idx++] = pad;
        pad = (pad == 0xEC) ? 0x11 : 0xEC;
    }

    /* Compute EC per block and interleave */
    uint8_t ec_buf[2][32];
    for (int b = 0; b < sp->blocks; b++) {
        ngui_rs_compute(data_cw + b * sp->data_cw_per_block,
                        sp->data_cw_per_block, sp->ec_cw_per_block, ec_buf[b]);
    }
    uint8_t final_cw[300];
    int fc = 0;
    for (int i = 0; i < sp->data_cw_per_block; i++) {
        for (int b = 0; b < sp->blocks; b++) {
            final_cw[fc++] = data_cw[b * sp->data_cw_per_block + i];
        }
    }
    for (int i = 0; i < sp->ec_cw_per_block; i++) {
        for (int b = 0; b < sp->blocks; b++) {
            final_cw[fc++] = ec_buf[b][i];
        }
    }

    int sz = sp->size;
    uint8_t base_mod[50 * 50];
    uint8_t is_fn[50 * 50];
    memset(base_mod, 0, sizeof(base_mod));
    memset(is_fn, 0, sizeof(is_fn));

    /* Timing patterns */
    for (int i = 0; i < sz; i++) {
        ngui_qr_set_func(base_mod, is_fn, sz, 6, i, (i & 1) == 0);
        ngui_qr_set_func(base_mod, is_fn, sz, i, 6, (i & 1) == 0);
    }
    /* Finders */
    ngui_qr_draw_finder(base_mod, is_fn, sz, 3, 3);
    ngui_qr_draw_finder(base_mod, is_fn, sz, sz - 4, 3);
    ngui_qr_draw_finder(base_mod, is_fn, sz, 3, sz - 4);

    /* Alignment patterns */
    int apos[3] = {0, 0, 0};
    int acnt = 0;
    if (sp->ver >= 2 && sp->ver <= 6) {
        apos[0] = 6;
        apos[1] = sz - 7;
        acnt = 2;
    } else if (sp->ver == 7) {
        apos[0] = 6; apos[1] = 22; apos[2] = 38; acnt = 3;
    } else if (sp->ver == 8) {
        apos[0] = 6; apos[1] = 24; apos[2] = 42; acnt = 3;
    }
    for (int i = 0; i < acnt; i++) {
        for (int j = 0; j < acnt; j++) {
            if ((i == 0 && j == 0) || (i == 0 && j == acnt - 1) || (i == acnt - 1 && j == 0)) {
                continue;
            }
            ngui_qr_draw_align(base_mod, is_fn, sz, apos[i], apos[j]);
        }
    }

    /* Reserve format + version areas */
    ngui_qr_draw_format(base_mod, is_fn, sz, 0);
    ngui_qr_draw_version(base_mod, is_fn, sz, sp->ver);

    /* Place interleaved data bits in zigzag */
    int bi = 0;
    int total_bits = fc * 8;
    for (int right = sz - 1; right >= 1; right -= 2) {
        if (right == 6) right = 5;
        for (int vert = 0; vert < sz; vert++) {
            int y = (((right + 1) & 2) == 0) ? (sz - 1 - vert) : vert;
            for (int j = 0; j < 2; j++) {
                int x = right - j;
                if (!is_fn[y * sz + x]) {
                    int dark = 0;
                    if (bi < total_bits) {
                        dark = (final_cw[bi >> 3] >> (7 - (bi & 7))) & 1;
                        bi++;
                    }
                    base_mod[y * sz + x] = (uint8_t)dark;
                }
            }
        }
    }

    /* Pick best mask 0..7 */
    int best_mask = 0;
    int best_pen = 1000000000;
    uint8_t cand[50 * 50];
    uint8_t dummy_fn[50 * 50];
    for (int m = 0; m < 8; m++) {
        memcpy(cand, base_mod, (size_t)(sz * sz));
        memcpy(dummy_fn, is_fn, (size_t)(sz * sz));
        for (int y = 0; y < sz; y++) {
            for (int x = 0; x < sz; x++) {
                if (!is_fn[y * sz + x] && ngui_qr_mask_bit(m, x, y)) {
                    cand[y * sz + x] ^= 1U;
                }
            }
        }
        ngui_qr_draw_format(cand, dummy_fn, sz, m);
        int pen = ngui_qr_penalty(cand, sz);
        if (pen < best_pen) {
            best_pen = pen;
            best_mask = m;
            memcpy(qr->modules, cand, (size_t)(sz * sz));
        }
    }
    (void)best_mask;
    qr->size = sz;
    return 0;
}

/* =========================================================================
 * 6. Application State, Helpers & Subprocess Execution (fork+execv ONLY)
 * ========================================================================= */

typedef struct {
    int used;
    int state; /* 0 = pending, 1 = approved, 2 = denied */
    char id[32];
    char poll_secret[33];
    char peer_ip[64];
    char project[64];
    char host[64];
    time_t created;
    time_t expires;
} NguiPending;

typedef struct {
    char id[32];
    char project[64];
    char host[64];
    char action[16];
    time_t ts;
} NguiHistory;

typedef struct {
    char name[128];
    int is_dir; /* 0 = source file, 1 = subdirectory, 2 = parent ".." */
} NguiDirEntry;

typedef struct {
    int x, y, w, h;
} NguiRect;

enum {
    NG_FOCUS_NONE = 0,
    NG_FOCUS_EDITOR,
    NG_FOCUS_OUT_PATH,
    NG_FOCUS_TPL_FNAME,
    NG_FOCUS_VAULT_PATH,
    NG_FOCUS_VAULT_LABEL,
    NG_FOCUS_VAULT_PIN,
    NG_FOCUS_OTP_CODE
};

enum {
    NG_ACT_NONE = 0,
    NG_ACT_TAB,
    NG_ACT_LANG,

    /* Tab 0: Workspace (File Tree + Code Editor + Build Config) */
    NG_ACT_TREE_CLICK,
    NG_ACT_FILE_NEW,
    NG_ACT_FILE_REFRESH,
    NG_ACT_EDITOR_CLICK,
    NG_ACT_TARGET,
    NG_ACT_PRESET,
    NG_ACT_OPT_TOGGLE,     /* param: 0=print-result, 1=forge-bind, 2=enc-strings, 3=shield-max, 4=fir */
    NG_ACT_FOCUS_INPUT,    /* param: NG_FOCUS_* */
    NG_ACT_ED_SAVE,
    NG_ACT_ED_CHECK,
    NG_ACT_ED_BUILD,
    NG_ACT_ED_RUN,

    /* Tab 1: Templates & Quick Start */
    NG_ACT_TPL_SELECT,
    NG_ACT_TPL_CREATE,
    NG_ACT_TPL_QUICK_RUN,

    /* Tab 2: Live 2FA Approvals */
    NG_ACT_2FA_TEST,
    NG_ACT_2FA_APPROVE,
    NG_ACT_2FA_DENY,
    NG_ACT_REGEN_SEED,

    /* Tab 3: OTP Vault & QR */
    NG_ACT_VAULT_GEN,
    NG_ACT_OTP_VERIFY
};

typedef struct {
    int x, y, w, h;
    int action;
    int param;
} NguiHitBox;

typedef struct {
    char self_exe[512];
    int port;
    char share_hex[72];
    int tab; /* 0=Workspace, 1=Templates, 2=2FA, 3=OTP Vault */

    /* Unified keyboard focus */
    int focus_id;

    /* Tab 0: Directory & File Browser */
    char cwd[512];
    NguiDirEntry entries[NGUI_MAX_FILES];
    int entry_count;
    int tree_scroll;

    /* Tab 0: Real Code Editor */
    char *ed_buf;       /* NGUI_ED_CAP heap buffer */
    int ed_len;
    int ed_cursor;
    int ed_scroll;
    int ed_dirty;
    char active_file[256];
    int ed_code_x, ed_code_y, ed_line_h, ed_vis_lines;
    double ed_char_w;

    /* Tab 0: Build & Cross-Compile Configuration */
    int target_idx;     /* 0=linux-x86_64, 1=windows-x86_64, 2=aarch64-linux, 3=aarch64-macos, 4=wasm32 */
    int preset_idx;     /* 0=Fast, 1=Standard, 2=Max Shield */
    int opt_print_result;
    int opt_forge_bind;
    int opt_enc_strings;
    int opt_shield_max;
    int opt_fir;
    char out_path[256];
    char last_built_bin[256];
    int last_built_target;
    int build_dirty;

    /* Scrollable Console Output (Tabs 0 & 1) */
    char cmd_line[512];
    char console_out[8192];
    int console_status; /* 0=READY, 1=OK, -1=ERROR */
    int con_scroll;

    /* Tab 1: Templates & Quick Start */
    int tpl_idx;        /* 0..3 */
    char tpl_filename[128];

    /* Tab 2: 2FA Listener (mutex-protected) */
    pthread_mutex_t mu;
    int server_fd;
    int server_online;
    volatile int stop_server;
    char request_token[129];
    int allow_open_requests;
    int dirty;
    NguiPending pending[NGUI_MAX_PENDING];
    NguiHistory history[NGUI_MAX_HISTORY];
    int history_count;

    /* Tab 3: OTP Vault & QR */
    char vault_path[160];
    char vault_label[64];
    char pin[40];
    char otp_uri[512];
    char vault_status[256];
    int vault_ok;
    NguiQR qr;
    char otp_code[12];
    int otp_verify_state; /* 0=none, 1=VALID, -1=INVALID */
    char otp_verify_msg[128];

    /* Scrollable pane bounding rects (updated each frame) */
    NguiRect rect_tree;
    NguiRect rect_editor;
    NguiRect rect_console;

    /* Interactive UI state */
    int win_w, win_h;
    uint32_t *fb;
    int lang; /* 0=KO, 1=EN, 2=JA */
    int has_cairo;
    NguiCairo cairo;
    int mouse_x, mouse_y;
    NguiHitBox hits[NGUI_MAX_HITS];
    int hit_count;
} NguiState;

static const char *ngui_target_ids[5] = {
    "linux-x86_64", "windows-x86_64", "aarch64-linux", "aarch64-macos", "wasm32"
};

static const char *ngui_target_labels[5] = {
    "Linux x64", "Win .exe", "ARM64", "macOS", "WASM"
};

static const char *ngui_target_exts[5] = {
    "", ".exe", ".arm64", ".macos", ".wasm"
};

static const char *ngui_tpl_code[4] = {
    "// Minimal JUDECCA FIR program\n"
    "fn main() -> u64 {\n"
    "    return 42;\n"
    "}\n",

    "// Protected proprietary formula\n"
    "fn compute(x: u64) -> u64 {\n"
    "    return x * 10 + 234;\n"
    "}\n"
    "\n"
    "fn main() -> u64 {\n"
    "    return compute(100);\n"
    "}\n",

    "// Loop sum: 1..100 = 5050\n"
    "fn main() -> u64 {\n"
    "    let acc: u64 = 0;\n"
    "    let i: u64 = 1;\n"
    "    while i <= 100 {\n"
    "        acc = acc + i;\n"
    "        i = i + 1;\n"
    "    }\n"
    "    return acc;\n"
    "}\n",

    "// WebAssembly module (.jjs)\n"
    "fn add(a: u64, b: u64) -> u64 {\n"
    "    return a + b;\n"
    "}\n"
    "\n"
    "fn main() -> u64 {\n"
    "    return add(20, 22);\n"
    "}\n"
};

static const char *ngui_tpl_def_names[4] = {
    "hello.jds", "secret_formula.jds", "loop_sum.jds", "wasm_mod.jjs"
};

static int ngui_detect_lang(void) {
    const char *e = getenv("LC_ALL");
    if (!e || !e[0]) e = getenv("LC_MESSAGES");
    if (!e || !e[0]) e = getenv("LANG");
    if (e) {
        if (strncmp(e, "ko", 2) == 0 || strncmp(e, "KO", 2) == 0) return NGUI_LANG_KO;
        if (strncmp(e, "ja", 2) == 0 || strncmp(e, "JA", 2) == 0) return NGUI_LANG_JA;
    }
    return NGUI_LANG_EN;
}

static void ngui_sleep_ms(int ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
}

static int64_t ngui_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000 + (int64_t)(ts.tv_nsec / 1000000);
}

static void ngui_mark_dirty(NguiState *st) {
    pthread_mutex_lock(&st->mu);
    st->dirty = 1;
    pthread_mutex_unlock(&st->mu);
}

static int ngui_should_stop(NguiState *st) {
    pthread_mutex_lock(&st->mu);
    int s = st->stop_server;
    pthread_mutex_unlock(&st->mu);
    return s;
}

static void ngui_set_stop(NguiState *st, int val) {
    pthread_mutex_lock(&st->mu);
    st->stop_server = val;
    pthread_mutex_unlock(&st->mu);
}

static void ngui_copy_share(NguiState *st, char *dst, size_t cap) {
    pthread_mutex_lock(&st->mu);
    snprintf(dst, cap, "%.64s", st->share_hex);
    pthread_mutex_unlock(&st->mu);
}

static int ngui_rand_hex(char *out, size_t nbytes) {
    static const char hex[] = "0123456789abcdef";
    uint8_t buf[64];
    if (nbytes > sizeof(buf)) return -1;
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return -1;
    size_t got = 0;
    while (got < nbytes) {
        ssize_t r = read(fd, buf + got, nbytes - got);
        if (r <= 0) {
            if (r < 0 && errno == EINTR) continue;
            close(fd);
            fir_2fa_memzero(buf, sizeof(buf));
            return -1;
        }
        got += (size_t)r;
    }
    close(fd);
    for (size_t i = 0; i < nbytes; i++) {
        out[i * 2 + 0] = hex[(buf[i] >> 4) & 0xFU];
        out[i * 2 + 1] = hex[buf[i] & 0xFU];
    }
    out[nbytes * 2] = '\0';
    fir_2fa_memzero(buf, sizeof(buf));
    return 0;
}

static int ngui_validate_user_path(const char *p) {
    if (!p || p[0] == '\0' || p[0] == '-') return 0;
    if (strstr(p, "..") != NULL) return 0;
    const char *seg = p;
    for (const char *q = p; ; q++) {
        unsigned char c = (unsigned char)*q;
        if (c == '\0' || c == '/' || c == '\\') {
            size_t slen = (size_t)(q - seg);
            if (slen == 2u && seg[0] == '.' && seg[1] == '.') return 0;
            if (c == '\0') break;
            seg = q + 1;
        } else if (c < 0x20u || c == 0x7fu) {
            return 0;
        }
    }
    return 1;
}

static void ngui_close_extra_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (d) {
        int dfd = dirfd(d);
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            const char *s = de->d_name;
            if (s[0] < '0' || s[0] > '9') continue;
            char *end = NULL;
            long fd = strtol(s, &end, 10);
            if (end && *end == '\0' && fd >= 3 && fd < 2147483647L && (int)fd != dfd) {
                close((int)fd);
            }
        }
        closedir(d);
        return;
    }
    for (int fd = 3; fd < 1024; fd++) {
        close(fd);
    }
}

static int ngui_run_proc(const char *exe, char *const argv[], const char *env_key,
                         const char *env_val, int timeout_sec, char *out, size_t out_cap) {
    if (out && out_cap > 0) out[0] = '\0';
    int pfd[2];
    if (pipe(pfd) != 0) {
        if (out && out_cap > 0) snprintf(out, out_cap, "pipe() failed: %s", strerror(errno));
        return -1;
    }
    (void)fcntl(pfd[0], F_SETFD, FD_CLOEXEC);
    (void)fcntl(pfd[1], F_SETFD, FD_CLOEXEC);
    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        if (out && out_cap > 0) snprintf(out, out_cap, "fork() failed: %s", strerror(errno));
        return -1;
    }
    if (pid == 0) {
        (void)setpgid(0, 0);
        {
            int devnull = open("/dev/null", O_RDONLY);
            if (devnull >= 0) {
                (void)dup2(devnull, STDIN_FILENO);
                if (devnull > 2) close(devnull);
            }
        }
        (void)dup2(pfd[1], STDOUT_FILENO);
        (void)dup2(pfd[1], STDERR_FILENO);
        ngui_close_extra_fds();
        if (!env_key || strcmp(env_key, "JUDECCA_FORGE_SEED") != 0) {
            (void)unsetenv("JUDECCA_FORGE_SEED");
        }
        if (env_key && env_val) {
            (void)setenv(env_key, env_val, 1);
        }
        execv(exe, argv);
        _exit(127);
    }
    close(pfd[1]);
    (void)setpgid(pid, pid);

    int flags = fcntl(pfd[0], F_GETFL, 0);
    if (flags >= 0) (void)fcntl(pfd[0], F_SETFL, flags | O_NONBLOCK);

    size_t len = 0;
    int64_t deadline = (timeout_sec > 0) ? (ngui_now_ms() + (int64_t)timeout_sec * 1000) : 0;
    int timed_out = 0;
    int eof = 0;

    while (!eof) {
        struct pollfd pf;
        pf.fd = pfd[0];
        pf.events = POLLIN | POLLHUP;
        pf.revents = 0;
        int pr = poll(&pf, 1, 100);
        if (pr > 0) {
            char tmp[512];
            ssize_t r = read(pfd[0], tmp, sizeof(tmp));
            if (r > 0) {
                if (out && out_cap > 1 && len + 1 < out_cap) {
                    size_t avail = out_cap - 1 - len;
                    size_t take = (size_t)r < avail ? (size_t)r : avail;
                    memcpy(out + len, tmp, take);
                    len += take;
                    out[len] = '\0';
                }
            } else if (r == 0) {
                eof = 1;
            } else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                eof = 1;
            }
        }
        if (timeout_sec > 0 && ngui_now_ms() >= deadline) {
            timed_out = 1;
            (void)kill(-pid, SIGKILL);
            break;
        }
    }
    close(pfd[0]);

    int wstatus = 0;
    if (timed_out) {
        while (waitpid(pid, &wstatus, 0) < 0 && errno == EINTR) {}
        if (out && out_cap > len + 32) {
            snprintf(out + len, out_cap - len, "\n[TIMEOUT after %ds]", timeout_sec);
        }
        return 124;
    }
    for (;;) {
        pid_t w = waitpid(pid, &wstatus, WNOHANG);
        if (w < 0) {
            if (errno == EINTR) continue;
            return 128;
        }
        if (w == pid) break;
        if (timeout_sec > 0 && ngui_now_ms() >= deadline) {
            (void)kill(-pid, SIGKILL);
            while (waitpid(pid, &wstatus, 0) < 0 && errno == EINTR) {}
            if (out && out_cap > len + 32) {
                snprintf(out + len, out_cap - len, "\n[TIMEOUT after %ds]", timeout_sec);
            }
            return 124;
        }
        ngui_sleep_ms(10);
    }
    if (WIFEXITED(wstatus)) return WEXITSTATUS(wstatus);
    if (WIFSIGNALED(wstatus)) return 128 + WTERMSIG(wstatus);
    return 128;
}

static int ngui_cmp_entry(const void *a, const void *b) {
    const NguiDirEntry *ea = (const NguiDirEntry *)a;
    const NguiDirEntry *eb = (const NguiDirEntry *)b;
    return strcmp(ea->name, eb->name);
}

static int ngui_has_source_ext(const char *name) {
    size_t n = strlen(name);
    if (n < 5) return 0;
    return strcmp(name + n - 4, ".jds") == 0 ||
           strcmp(name + n - 4, ".jjs") == 0 ||
           strcmp(name + n - 4, ".jud") == 0;
}

static void ngui_strip_target_ext(char *path) {
    size_t n = strlen(path);
    for (int i = 1; i < 5; i++) {
        size_t elen = strlen(ngui_target_exts[i]);
        if (n > elen && strcmp(path + n - elen, ngui_target_exts[i]) == 0) {
            path[n - elen] = '\0';
            return;
        }
    }
}

static void ngui_set_target_ext(NguiState *st) {
    if (!st->out_path[0]) {
        snprintf(st->out_path, sizeof(st->out_path), "./out%s", ngui_target_exts[st->target_idx]);
        return;
    }
    ngui_strip_target_ext(st->out_path);
    const char *ext = ngui_target_exts[st->target_idx];
    size_t cur = strlen(st->out_path);
    if (cur + strlen(ext) + 1 < sizeof(st->out_path)) {
        strcat(st->out_path, ext);
    }
}

static void ngui_sync_out_path_from_file(NguiState *st, const char *fname) {
    char stem[192];
    const char *base = fname ? strrchr(fname, '/') : NULL;
    base = base ? (base + 1) : (fname && fname[0] ? fname : "app");
    snprintf(stem, sizeof(stem), "%.180s", base);
    size_t n = strlen(stem);
    if (n > 4 && ngui_has_source_ext(stem)) {
        stem[n - 4] = '\0';
    }
    snprintf(st->out_path, sizeof(st->out_path), "./%s%s",
             stem[0] ? stem : "app", ngui_target_exts[st->target_idx]);
}

static void ngui_scan_files(NguiState *st) {
    if (!getcwd(st->cwd, sizeof(st->cwd))) {
        snprintf(st->cwd, sizeof(st->cwd), ".");
    }
    st->entry_count = 0;
    snprintf(st->entries[0].name, sizeof(st->entries[0].name), "..");
    st->entries[0].is_dir = 2;
    st->entry_count = 1;

    NguiDirEntry dirs[NGUI_MAX_FILES];
    NguiDirEntry files[NGUI_MAX_FILES];
    int dc = 0, fc = 0;

    DIR *d = opendir(".");
    if (d) {
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (de->d_name[0] == '.') continue;
            struct stat sb;
            if (stat(de->d_name, &sb) != 0) continue;
            if (S_ISDIR(sb.st_mode)) {
                if (dc < NGUI_MAX_FILES) {
                    snprintf(dirs[dc].name, sizeof(dirs[dc].name), "%.127s", de->d_name);
                    dirs[dc].is_dir = 1;
                    dc++;
                }
            } else if (S_ISREG(sb.st_mode) && ngui_has_source_ext(de->d_name)) {
                if (fc < NGUI_MAX_FILES) {
                    snprintf(files[fc].name, sizeof(files[fc].name), "%.127s", de->d_name);
                    files[fc].is_dir = 0;
                    fc++;
                }
            }
        }
        closedir(d);
    }
    if (dc > 1) qsort(dirs, (size_t)dc, sizeof(dirs[0]), ngui_cmp_entry);
    if (fc > 1) qsort(files, (size_t)fc, sizeof(files[0]), ngui_cmp_entry);

    for (int i = 0; i < dc && st->entry_count < NGUI_MAX_FILES; i++) {
        st->entries[st->entry_count++] = dirs[i];
    }
    for (int i = 0; i < fc && st->entry_count < NGUI_MAX_FILES; i++) {
        st->entries[st->entry_count++] = files[i];
    }
    if (st->tree_scroll >= st->entry_count) st->tree_scroll = 0;
}

/* =========================================================================
 * 6b. Real Code Editor Buffer Operations
 * ========================================================================= */

static void ngui_ed_clamp_cursor(NguiState *st) {
    if (st->ed_len < 0) st->ed_len = 0;
    if (st->ed_len >= NGUI_ED_CAP) st->ed_len = NGUI_ED_CAP - 1;
    if (st->ed_cursor < 0) st->ed_cursor = 0;
    if (st->ed_cursor > st->ed_len) st->ed_cursor = st->ed_len;
}

static void ngui_ed_get_line_col(const NguiState *st, int *out_line, int *out_col) {
    int ln = 0, col = 0;
    int lim = st->ed_cursor;
    if (lim < 0) lim = 0;
    if (lim > st->ed_len) lim = st->ed_len;
    for (int i = 0; i < lim; i++) {
        if (st->ed_buf[i] == '\n') {
            ln++;
            col = 0;
        } else {
            col++;
        }
    }
    if (out_line) *out_line = ln;
    if (out_col) *out_col = col;
}

static int ngui_ed_total_lines(const NguiState *st) {
    int lines = 1;
    for (int i = 0; i < st->ed_len; i++) {
        if (st->ed_buf[i] == '\n') lines++;
    }
    return lines;
}

static void ngui_ed_ensure_visible(NguiState *st) {
    ngui_ed_clamp_cursor(st);
    int vis = st->ed_vis_lines > 0 ? st->ed_vis_lines : 16;
    int ln = 0;
    ngui_ed_get_line_col(st, &ln, NULL);
    if (ln < st->ed_scroll) st->ed_scroll = ln;
    if (ln >= st->ed_scroll + vis) st->ed_scroll = ln - vis + 1;
    if (st->ed_scroll < 0) st->ed_scroll = 0;
}

static void ngui_ed_set_line_col(NguiState *st, int target_ln, int target_col) {
    ngui_ed_clamp_cursor(st);
    if (target_ln < 0) target_ln = 0;
    if (target_col < 0) target_col = 0;
    int ln = 0, i = 0;
    while (i < st->ed_len && ln < target_ln) {
        if (st->ed_buf[i] == '\n') ln++;
        i++;
    }
    int c = 0;
    while (i < st->ed_len && st->ed_buf[i] != '\n' && c < target_col) {
        i++;
        c++;
    }
    st->ed_cursor = i;
    ngui_ed_ensure_visible(st);
}

static void ngui_ed_insert_bytes(NguiState *st, const char *s, int n) {
    ngui_ed_clamp_cursor(st);
    if (!s || n <= 0) return;
    if (st->ed_len + n >= NGUI_ED_CAP) return;
    memmove(st->ed_buf + st->ed_cursor + n,
            st->ed_buf + st->ed_cursor,
            (size_t)(st->ed_len - st->ed_cursor + 1));
    memcpy(st->ed_buf + st->ed_cursor, s, (size_t)n);
    st->ed_len += n;
    st->ed_cursor += n;
    st->ed_buf[st->ed_len] = '\0';
    st->ed_dirty = 1;
    st->build_dirty = 1;
    ngui_ed_ensure_visible(st);
}

static void ngui_ed_backspace(NguiState *st) {
    ngui_ed_clamp_cursor(st);
    if (st->ed_cursor <= 0) return;
    memmove(st->ed_buf + st->ed_cursor - 1,
            st->ed_buf + st->ed_cursor,
            (size_t)(st->ed_len - st->ed_cursor + 1));
    st->ed_len--;
    st->ed_cursor--;
    st->ed_buf[st->ed_len] = '\0';
    st->ed_dirty = 1;
    st->build_dirty = 1;
    ngui_ed_ensure_visible(st);
}

static void ngui_ed_delete(NguiState *st) {
    ngui_ed_clamp_cursor(st);
    if (st->ed_cursor >= st->ed_len) return;
    memmove(st->ed_buf + st->ed_cursor,
            st->ed_buf + st->ed_cursor + 1,
            (size_t)(st->ed_len - st->ed_cursor));
    st->ed_len--;
    st->ed_buf[st->ed_len] = '\0';
    st->ed_dirty = 1;
    st->build_dirty = 1;
}

static void ngui_ed_newline_indent(NguiState *st) {
    ngui_ed_clamp_cursor(st);
    int ls = st->ed_cursor;
    while (ls > 0 && st->ed_buf[ls - 1] != '\n') ls--;
    int spaces = 0;
    while (ls + spaces < st->ed_cursor && st->ed_buf[ls + spaces] == ' ' && spaces < 32) {
        spaces++;
    }
    char ins[40];
    ins[0] = '\n';
    for (int i = 0; i < spaces; i++) ins[1 + i] = ' ';
    ngui_ed_insert_bytes(st, ins, 1 + spaces);
}

static void ngui_ed_home(NguiState *st) {
    ngui_ed_clamp_cursor(st);
    while (st->ed_cursor > 0 && st->ed_buf[st->ed_cursor - 1] != '\n') {
        st->ed_cursor--;
    }
}

static void ngui_ed_end(NguiState *st) {
    ngui_ed_clamp_cursor(st);
    while (st->ed_cursor < st->ed_len && st->ed_buf[st->ed_cursor] != '\n') {
        st->ed_cursor++;
    }
}

static int ngui_ed_load_file(NguiState *st, const char *path) {
    if (!path || !path[0] || path[0] == '-') {
        snprintf(st->console_out, sizeof(st->console_out),
                 "Invalid file path (empty or starts with '-')");
        st->console_status = -1;
        st->con_scroll = 0;
        return -1;
    }
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) {
        snprintf(st->console_out, sizeof(st->console_out),
                 "Failed to open %s: %s", path, strerror(errno));
        st->console_status = -1;
        st->con_scroll = 0;
        return -1;
    }
    struct stat sb;
    if (fstat(fd, &sb) != 0 || !S_ISREG(sb.st_mode)) {
        close(fd);
        snprintf(st->console_out, sizeof(st->console_out),
                 "Refused to open %s: not a regular file", path);
        st->console_status = -1;
        st->con_scroll = 0;
        return -1;
    }
    if (sb.st_size > (off_t)(NGUI_ED_CAP - 1)) {
        close(fd);
        snprintf(st->console_out, sizeof(st->console_out),
                 "Refused to open %s: file too large (%lld bytes > %d max editor capacity)",
                 path, (long long)sb.st_size, NGUI_ED_CAP - 1);
        st->console_status = -1;
        st->con_scroll = 0;
        return -1;
    }
    FILE *f = fdopen(fd, "rb");
    if (!f) {
        int saved_err = errno;
        close(fd);
        snprintf(st->console_out, sizeof(st->console_out),
                 "Failed to open %s: %s", path, strerror(saved_err));
        st->console_status = -1;
        st->con_scroll = 0;
        return -1;
    }
    char *raw = (char *)malloc(NGUI_ED_CAP);
    if (!raw) {
        fclose(f);
        return -1;
    }
    size_t n = fread(raw, 1, NGUI_ED_CAP - 1, f);
    int more = (n == (size_t)(NGUI_ED_CAP - 1) && fgetc(f) != EOF);
    fclose(f);
    if (more) {
        free(raw);
        snprintf(st->console_out, sizeof(st->console_out),
                 "Refused to open %s: exceeds %d-byte editor limit (would truncate)",
                 path, NGUI_ED_CAP - 1);
        st->console_status = -1;
        st->con_scroll = 0;
        return -1;
    }

    int out_n = 0;
    int truncated = 0;
    for (size_t i = 0; i < n; i++) {
        if (raw[i] == '\r' || raw[i] == '\0') continue;
        if (raw[i] == '\t') {
            if (out_n + 4 >= NGUI_ED_CAP) { truncated = 1; break; }
            for (int t = 0; t < 4; t++) {
                st->ed_buf[out_n++] = ' ';
            }
        } else {
            if (out_n + 1 >= NGUI_ED_CAP) { truncated = 1; break; }
            st->ed_buf[out_n++] = raw[i];
        }
    }
    free(raw);
    if (truncated) {
        snprintf(st->console_out, sizeof(st->console_out),
                 "Refused to open %s: expanded tabs exceed %d-byte editor limit",
                 path, NGUI_ED_CAP - 1);
        st->console_status = -1;
        st->con_scroll = 0;
        return -1;
    }
    st->ed_buf[out_n] = '\0';
    st->ed_len = out_n;
    st->ed_cursor = 0;
    st->ed_scroll = 0;
    st->ed_dirty = 0;
    st->build_dirty = 1;
    snprintf(st->active_file, sizeof(st->active_file), "%.255s", path);
    ngui_sync_out_path_from_file(st, path);
    return 0;
}

static int ngui_ed_save_file(NguiState *st) {
    if (!st->active_file[0]) {
        snprintf(st->active_file, sizeof(st->active_file), "untitled.jds");
        ngui_sync_out_path_from_file(st, st->active_file);
    }
    if (!ngui_validate_user_path(st->active_file)) {
        snprintf(st->console_out, sizeof(st->console_out),
                 "SAVE FAILED: invalid filename (rejects '-', '..', and control chars)");
        st->console_status = -1;
        st->con_scroll = 0;
        return -1;
    }
    int fd = open(st->active_file, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        snprintf(st->console_out, sizeof(st->console_out),
                 "SAVE FAILED (%s): %s", st->active_file, strerror(errno));
        st->console_status = -1;
        st->con_scroll = 0;
        return -1;
    }
    FILE *f = fdopen(fd, "wb");
    if (!f) {
        int saved = errno;
        close(fd);
        snprintf(st->console_out, sizeof(st->console_out),
                 "SAVE FAILED (%s): %s", st->active_file, strerror(saved));
        st->console_status = -1;
        st->con_scroll = 0;
        return -1;
    }
    int write_err = 0;
    if (st->ed_len > 0) {
        if (fwrite(st->ed_buf, 1, (size_t)st->ed_len, f) != (size_t)st->ed_len) {
            write_err = 1;
        }
    }
    if (fclose(f) != 0 || write_err) {
        snprintf(st->console_out, sizeof(st->console_out),
                 "SAVE FAILED (%s): write error", st->active_file);
        st->console_status = -1;
        st->con_scroll = 0;
        return -1;
    }
    st->ed_dirty = 0;
    st->build_dirty = 1;
    snprintf(st->cmd_line, sizeof(st->cmd_line), "save %s (%d bytes)", st->active_file, st->ed_len);
    snprintf(st->console_out, sizeof(st->console_out), "Saved %s (%d bytes)", st->active_file, st->ed_len);
    st->console_status = 1;
    st->con_scroll = 0;
    ngui_scan_files(st);
    return 0;
}

static void ngui_action_new_file(NguiState *st) {
    char name[128];
    struct stat sb;
    snprintf(name, sizeof(name), "untitled.jds");
    for (int n = 2; lstat(name, &sb) == 0 && n < 1000; n++) {
        snprintf(name, sizeof(name), "untitled_%d.jds", n);
    }
    static const char *starter =
        "fn main() -> u64 {\n"
        "    return 0;\n"
        "}\n";
    int fd = open(name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0) {
        snprintf(st->console_out, sizeof(st->console_out),
                 "Failed to create %s: %s", name, strerror(errno));
        st->console_status = -1;
        st->con_scroll = 0;
        return;
    }
    FILE *f = fdopen(fd, "wb");
    if (!f) {
        int saved = errno;
        close(fd);
        snprintf(st->console_out, sizeof(st->console_out),
                 "Failed to create %s: %s", name, strerror(saved));
        st->console_status = -1;
        st->con_scroll = 0;
        return;
    }
    size_t slen = strlen(starter);
    int werr = (fwrite(starter, 1, slen, f) != slen);
    if (fclose(f) != 0 || werr) {
        snprintf(st->console_out, sizeof(st->console_out),
                 "Failed to write %s", name);
        st->console_status = -1;
        st->con_scroll = 0;
        return;
    }
    ngui_scan_files(st);
    ngui_ed_load_file(st, name);
    st->focus_id = NG_FOCUS_EDITOR;
    snprintf(st->cmd_line, sizeof(st->cmd_line), "new %s", name);
    snprintf(st->console_out, sizeof(st->console_out), "Created and opened %s", name);
    st->console_status = 1;
    st->con_scroll = 0;
}

/* =========================================================================
 * 7. Background 2FA Approval HTTP Server Thread (--2fa-discord Protocol)
 * ========================================================================= */

static void ngui_push_history_locked(NguiState *st, const char *id, const char *proj,
                                     const char *host, const char *act) {
    if (st->history_count >= NGUI_MAX_HISTORY) {
        memmove(&st->history[1], &st->history[0],
                sizeof(NguiHistory) * (size_t)(NGUI_MAX_HISTORY - 1));
    } else {
        if (st->history_count > 0) {
            memmove(&st->history[1], &st->history[0],
                    sizeof(NguiHistory) * (size_t)st->history_count);
        }
        st->history_count++;
    }
    NguiHistory *h = &st->history[0];
    memset(h, 0, sizeof(*h));
    snprintf(h->id, sizeof(h->id), "%s", id);
    snprintf(h->project, sizeof(h->project), "%s", proj);
    snprintf(h->host, sizeof(h->host), "%s", host);
    snprintf(h->action, sizeof(h->action), "%s", act);
    h->ts = time(NULL);
}

static void ngui_prune_expired_locked(NguiState *st) {
    time_t now = time(NULL);
    for (int i = 0; i < NGUI_MAX_PENDING; i++) {
        NguiPending *p = &st->pending[i];
        if (p->used && p->state == 0 && p->expires <= now) {
            ngui_push_history_locked(st, p->id, p->project, p->host, "EXPIRED");
            memset(p, 0, sizeof(*p));
            st->dirty = 1;
        }
    }
}

static int ngui_strcasecmp_n(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned char ca = (unsigned char)tolower((unsigned char)a[i]);
        unsigned char cb = (unsigned char)tolower((unsigned char)b[i]);
        if (ca != cb) return (int)ca - (int)cb;
        if (ca == 0) return 0;
    }
    return 0;
}

static int ngui_strcasecmp(const char *a, const char *b) {
    while (*a && *b) {
        int ca = tolower((unsigned char)*a++);
        int cb = tolower((unsigned char)*b++);
        if (ca != cb) return ca - cb;
    }
    return tolower((unsigned char)*a) - tolower((unsigned char)*b);
}

static const char *ngui_json_skip_ws(const char *p) {
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    return p;
}

static const char *ngui_json_skip_string(const char *p) {
    if (*p != '"') return NULL;
    p++;
    while (*p) {
        if (*p == '\\') {
            p++;
            if (!*p) return NULL;
            p++;
            continue;
        }
        if (*p == '"') return p + 1;
        p++;
    }
    return NULL;
}

static const char *ngui_json_skip_value(const char *p, int depth) {
    if (!p || depth > 16) return NULL;
    p = ngui_json_skip_ws(p);
    if (*p == '"') return ngui_json_skip_string(p);
    if (*p == '{') {
        p = ngui_json_skip_ws(p + 1);
        if (*p == '}') return p + 1;
        for (;;) {
            p = ngui_json_skip_string(p);
            if (!p) return NULL;
            p = ngui_json_skip_ws(p);
            if (*p != ':') return NULL;
            p = ngui_json_skip_value(p + 1, depth + 1);
            if (!p) return NULL;
            p = ngui_json_skip_ws(p);
            if (*p == ',') { p = ngui_json_skip_ws(p + 1); continue; }
            if (*p == '}') return p + 1;
            return NULL;
        }
    }
    if (*p == '[') {
        p = ngui_json_skip_ws(p + 1);
        if (*p == ']') return p + 1;
        for (;;) {
            p = ngui_json_skip_value(p, depth + 1);
            if (!p) return NULL;
            p = ngui_json_skip_ws(p);
            if (*p == ',') { p = ngui_json_skip_ws(p + 1); continue; }
            if (*p == ']') return p + 1;
            return NULL;
        }
    }
    while (*p && *p != ',' && *p != '}' && *p != ']' &&
           *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') {
        p++;
    }
    return p;
}

static int ngui_json_parse_string(const char **pp, char *out, size_t cap) {
    const char *p = *pp;
    if (*p != '"') return -1;
    p++;
    size_t i = 0;
    while (*p && *p != '"') {
        char ch = *p++;
        if (ch == '\\') {
            if (!*p) return -1;
            char esc = *p++;
            if (esc == '"' || esc == '\\' || esc == '/') ch = esc;
            else if (esc == 'n') ch = '\n';
            else if (esc == 'r') ch = '\r';
            else if (esc == 't') ch = '\t';
            else ch = esc;
        }
        if (out && cap > 0 && i + 1 < cap) {
            out[i++] = ch;
        }
    }
    if (*p != '"') return -1;
    if (out && cap > 0) out[i] = '\0';
    *pp = p + 1;
    return 0;
}

static int ngui_json_get_str(const char *json, const char *key, char *out, size_t cap) {
    if (!json || !key || !out || cap == 0) return -1;
    out[0] = '\0';
    const char *p = ngui_json_skip_ws(json);
    if (*p != '{') return -1;
    p = ngui_json_skip_ws(p + 1);
    if (*p == '}') return -1;
    for (;;) {
        char kbuf[64];
        if (*p != '"') return -1;
        if (ngui_json_parse_string(&p, kbuf, sizeof(kbuf)) != 0) return -1;
        p = ngui_json_skip_ws(p);
        if (*p != ':') return -1;
        p = ngui_json_skip_ws(p + 1);
        if (strcmp(kbuf, key) == 0) {
            if (*p != '"') return -1;
            return ngui_json_parse_string(&p, out, cap);
        }
        p = ngui_json_skip_value(p, 0);
        if (!p) return -1;
        p = ngui_json_skip_ws(p);
        if (*p == ',') {
            p = ngui_json_skip_ws(p + 1);
            continue;
        }
        break;
    }
    return -1;
}

static int ngui_query_get(const char *query, const char *key, char *out, size_t cap) {
    if (!query || !key || !out || cap == 0) return -1;
    size_t klen = strlen(key);
    const char *p = query;
    while (*p) {
        if (strncmp(p, key, klen) == 0 && p[klen] == '=') {
            p += klen + 1;
            size_t i = 0;
            while (*p && *p != '&' && i + 1 < cap) {
                out[i++] = *p++;
            }
            out[i] = '\0';
            return 0;
        }
        p = strchr(p, '&');
        if (!p) break;
        p++;
    }
    return -1;
}

static int ngui_is_lower_hex(const char *s) {
    if (!s || !s[0]) return 0;
    for (size_t i = 0; s[i]; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return 0;
    }
    return 1;
}

static int ngui_send_all(int fd, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    size_t sent = 0;
    int flags = 0;
#ifdef MSG_NOSIGNAL
    flags = MSG_NOSIGNAL;
#endif
    while (sent < len) {
        ssize_t n = send(fd, p + sent, len - sent, flags);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        sent += (size_t)n;
    }
    return 0;
}

static void ngui_http_send_json(int fd, int code, const char *reason, const char *body) {
    char hdr[384];
    size_t blen = strlen(body);
    int hlen = snprintf(hdr, sizeof(hdr),
                        "HTTP/1.1 %d %s\r\n"
                        "Content-Type: application/json\r\n"
                        "Cache-Control: no-store\r\n"
                        "X-Content-Type-Options: nosniff\r\n"
                        "Content-Length: %zu\r\n"
                        "Connection: close\r\n\r\n",
                        code, reason, blen);
    if (hlen > 0 && (size_t)hlen < sizeof(hdr)) {
        if (ngui_send_all(fd, hdr, (size_t)hlen) == 0) {
            (void)ngui_send_all(fd, body, blen);
        }
    }
}

/* Case-insensitive HTTP header lookup over [hdrs, hdrs + hdr_len).
 * Returns 1 if found, 0 if absent, -2 if value exceeds out_cap. */
static int ngui_http_get_header(const char *hdrs, size_t hdr_len, const char *name,
                                char *out, size_t out_cap) {
    size_t nlen = strlen(name);
    const char *p = hdrs;
    const char *end = hdrs + hdr_len;
    /* Skip request line */
    const char *nl = strstr(p, "\r\n");
    if (!nl || nl >= end) return 0;
    p = nl + 2;
    while (p < end) {
        const char *line_end = strstr(p, "\r\n");
        if (!line_end || line_end > end) line_end = end;
        if (line_end == p) break;
        if ((size_t)(line_end - p) > nlen &&
            ngui_strcasecmp_n(p, name, nlen) == 0 &&
            p[nlen] == ':') {
            const char *v = p + nlen + 1;
            while (v < line_end && (*v == ' ' || *v == '\t')) v++;
            const char *ve = line_end;
            while (ve > v && (ve[-1] == ' ' || ve[-1] == '\t')) ve--;
            if (out && out_cap > 0) {
                size_t vlen = (size_t)(ve - v);
                if (vlen >= out_cap) return -2;
                memcpy(out, v, vlen);
                out[vlen] = '\0';
            }
            return 1;
        }
        p = line_end + 2;
    }
    return 0;
}

static int ngui_http_count_header(const char *hdrs, size_t hdr_len, const char *name) {
    size_t nlen = strlen(name);
    const char *p = hdrs;
    const char *end = hdrs + hdr_len;
    const char *nl = strstr(p, "\r\n");
    if (!nl || nl >= end) return 0;
    p = nl + 2;
    int count = 0;
    while (p < end) {
        const char *line_end = strstr(p, "\r\n");
        if (!line_end || line_end > end) line_end = end;
        if (line_end == p) break;
        if ((size_t)(line_end - p) > nlen &&
            ngui_strcasecmp_n(p, name, nlen) == 0 &&
            p[nlen] == ':') {
            count++;
        }
        p = line_end + 2;
    }
    return count;
}

static void ngui_add_pending_locked(NguiState *st, const char *proj, const char *host,
                                    const char *peer_ip,
                                    char *out_id, size_t out_id_cap,
                                    char *out_secret, size_t out_secret_cap) {
    if (out_id && out_id_cap > 0) out_id[0] = '\0';
    if (out_secret && out_secret_cap > 0) out_secret[0] = '\0';
    ngui_prune_expired_locked(st);
    int slot = -1;
    for (int i = 0; i < NGUI_MAX_PENDING; i++) {
        if (!st->pending[i].used) { slot = i; break; }
    }
    if (slot < 0) {
        return;
    }
    NguiPending *p = &st->pending[slot];
    memset(p, 0, sizeof(*p));
    if (ngui_rand_hex(p->id, 8) != 0 || ngui_rand_hex(p->poll_secret, 16) != 0) {
        fir_2fa_memzero(p, sizeof(*p));
        return;
    }
    snprintf(p->peer_ip, sizeof(p->peer_ip), "%s", (peer_ip && peer_ip[0]) ? peer_ip : "unknown");
    snprintf(p->project, sizeof(p->project), "%s", (proj && proj[0]) ? proj : "judecca");
    snprintf(p->host, sizeof(p->host), "%s", (host && host[0]) ? host : "localhost");
    p->used = 1;
    p->state = 0;
    p->created = time(NULL);
    p->expires = p->created + 120;
    st->dirty = 1;
    if (out_id && out_id_cap > 0) {
        snprintf(out_id, out_id_cap, "%s", p->id);
    }
    if (out_secret && out_secret_cap > 0) {
        snprintf(out_secret, out_secret_cap, "%s", p->poll_secret);
    }
}

static void ngui_handle_http_client(int cfd, NguiState *st, const char *peer_ip) {
    struct timeval tv;
    tv.tv_sec = 3;
    tv.tv_usec = 0;
    (void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    int64_t deadline = ngui_now_ms() + 3000;
    char buf[NGUI_HTTP_BUF];
    size_t len = 0;
    char *hdr_end = NULL;
    size_t content_len = 0;
    int has_content_len = 0;

    while (len + 1 < sizeof(buf)) {
        int64_t rem = deadline - ngui_now_ms();
        if (rem <= 0) return;
        struct pollfd pf;
        pf.fd = cfd;
        pf.events = POLLIN;
        pf.revents = 0;
        int pr = poll(&pf, 1, (int)rem);
        if (pr < 0) {
            if (errno == EINTR) continue;
            return;
        }
        if (pr == 0) return; /* Slowloris wall-clock deadline expired */
        ssize_t n = recv(cfd, buf + len, sizeof(buf) - 1 - len, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        if (memchr(buf + len, '\0', (size_t)n) != NULL) {
            ngui_http_send_json(cfd, 400, "Bad Request", "{\"error\":\"bad_request\"}");
            return;
        }
        len += (size_t)n;
        buf[len] = '\0';
        if (!hdr_end) {
            hdr_end = strstr(buf, "\r\n\r\n");
            if (hdr_end) {
                size_t scan_hdr_len = (size_t)(hdr_end - buf + 2);
                if (ngui_http_count_header(buf, scan_hdr_len, "Content-Length") > 1) {
                    ngui_http_send_json(cfd, 400, "Bad Request", "{\"error\":\"duplicate_content_length\"}");
                    return;
                }
                char cl_val[64];
                int cl_rc = ngui_http_get_header(buf, scan_hdr_len,
                                                 "Content-Length", cl_val, sizeof(cl_val));
                if (cl_rc == -2) {
                    ngui_http_send_json(cfd, 431, "Request Header Fields Too Large", "{\"error\":\"header_too_large\"}");
                    return;
                }
                if (cl_rc == 1) {
                    if (!cl_val[0]) {
                        ngui_http_send_json(cfd, 400, "Bad Request", "{\"error\":\"bad_content_length\"}");
                        return;
                    }
                    for (size_t ci = 0; cl_val[ci]; ci++) {
                        if (cl_val[ci] < '0' || cl_val[ci] > '9') {
                            ngui_http_send_json(cfd, 400, "Bad Request", "{\"error\":\"bad_content_length\"}");
                            return;
                        }
                    }
                    errno = 0;
                    unsigned long parsed_cl = strtoul(cl_val, NULL, 10);
                    if (errno == ERANGE || parsed_cl > sizeof(buf) - 256) {
                        ngui_http_send_json(cfd, 413, "Payload Too Large", "{\"error\":\"payload_too_large\"}");
                        return;
                    }
                    content_len = (size_t)parsed_cl;
                    has_content_len = 1;
                }
            }
        }
        if (hdr_end) {
            size_t body_got = len - (size_t)(hdr_end + 4 - buf);
            if (body_got >= content_len) break;
        }
    }
    if (len == 0) return;
    if (!hdr_end) {
        if (len + 1 >= sizeof(buf)) {
            ngui_http_send_json(cfd, 413, "Payload Too Large", "{\"error\":\"payload_too_large\"}");
        } else {
            ngui_http_send_json(cfd, 400, "Bad Request", "{\"error\":\"bad_request\"}");
        }
        return;
    }
    {
        size_t body_got = len - (size_t)(hdr_end + 4 - buf);
        if (has_content_len && body_got < content_len) {
            ngui_http_send_json(cfd, 400, "Bad Request", "{\"error\":\"truncated_body\"}");
            return;
        }
    }

    size_t hdr_len = (size_t)(hdr_end - buf + 2);

    /* Strict Host validation against 127.0.0.1:<port> or localhost:<port> */
    {
        char host_hdr[128];
        char exp1[64], exp2[64];
        snprintf(exp1, sizeof(exp1), "127.0.0.1:%d", st->port);
        snprintf(exp2, sizeof(exp2), "localhost:%d", st->port);
        int hrc = ngui_http_get_header(buf, hdr_len, "Host", host_hdr, sizeof(host_hdr));
        if (hrc == -2) {
            ngui_http_send_json(cfd, 431, "Request Header Fields Too Large", "{\"error\":\"header_too_large\"}");
            return;
        }
        if (hrc != 1 ||
            (ngui_strcasecmp(host_hdr, exp1) != 0 && ngui_strcasecmp(host_hdr, exp2) != 0)) {
            ngui_http_send_json(cfd, 403, "Forbidden", "{\"error\":\"forbidden_host\"}");
            return;
        }
    }

    /* Block browser cross-origin / CSRF requests */
    if (ngui_http_get_header(buf, hdr_len, "Origin", NULL, 0) > 0) {
        ngui_http_send_json(cfd, 403, "Forbidden", "{\"error\":\"forbidden_origin\"}");
        return;
    }
    {
        char sfs[64];
        int sfs_rc = ngui_http_get_header(buf, hdr_len, "Sec-Fetch-Site", sfs, sizeof(sfs));
        if (sfs_rc == -2) {
            ngui_http_send_json(cfd, 431, "Request Header Fields Too Large", "{\"error\":\"header_too_large\"}");
            return;
        }
        if (sfs_rc == 1) {
            if (ngui_strcasecmp(sfs, "none") != 0 && ngui_strcasecmp(sfs, "same-origin") != 0) {
                ngui_http_send_json(cfd, 403, "Forbidden", "{\"error\":\"forbidden_fetch_site\"}");
                return;
            }
        }
    }

    char method[16] = {0}, target[256] = {0};
    if (sscanf(buf, "%15s %255s", method, target) != 2) {
        ngui_http_send_json(cfd, 400, "Bad Request", "{\"error\":\"bad_request\"}");
        return;
    }
    char *qmark = strchr(target, '?');
    const char *query = "";
    if (qmark) { *qmark = '\0'; query = qmark + 1; }
    size_t body_off = (size_t)(hdr_end + 4 - buf);
    if (has_content_len && (hdr_len + content_len >= sizeof(buf) || body_off + content_len >= sizeof(buf))) {
        ngui_http_send_json(cfd, 413, "Payload Too Large", "{\"error\":\"payload_too_large\"}");
        return;
    }
    char *body = hdr_end + 4;
    if (has_content_len) {
        body[content_len] = '\0';
    }

    /* Approvals and denials happen strictly via local GUI button clicks */
    if (strcmp(target, "/approve") == 0 || strcmp(target, "/deny") == 0) {
        ngui_http_send_json(cfd, 403, "Forbidden", "{\"error\":\"gui_only_approval\"}");
        return;
    }

    if (strcmp(method, "POST") == 0 && strcmp(target, "/request") == 0) {
        if (!(st->allow_open_requests && st->request_token[0] == '\0')) {
            char req_tok[129];
            req_tok[0] = '\0';
            int tok_ok = 0;
            size_t exp_len = strlen(st->request_token);
            if (exp_len > 0 &&
                ngui_http_get_header(buf, hdr_len, "X-Request-Token", req_tok, sizeof(req_tok)) == 1 &&
                strlen(req_tok) == exp_len &&
                fir_2fa_ct_eq((const uint8_t *)req_tok, (const uint8_t *)st->request_token, exp_len)) {
                tok_ok = 1;
            }
            fir_2fa_memzero(req_tok, sizeof(req_tok));
            if (!tok_ok) {
                ngui_http_send_json(cfd, 401, "Unauthorized", "{\"error\":\"unauthorized\"}");
                return;
            }
        }
        char ct[128];
        int ct_rc = ngui_http_get_header(buf, hdr_len, "Content-Type", ct, sizeof(ct));
        if (ct_rc == -2) {
            ngui_http_send_json(cfd, 431, "Request Header Fields Too Large", "{\"error\":\"header_too_large\"}");
            return;
        }
        if (ct_rc != 1 ||
            ngui_strcasecmp_n(ct, "application/json", 16) != 0 ||
            (ct[16] != '\0' && ct[16] != ';' && ct[16] != ' ' && ct[16] != '\t')) {
            ngui_http_send_json(cfd, 415, "Unsupported Media Type", "{\"error\":\"unsupported_media_type\"}");
            return;
        }
        char proj[64] = {0}, host[64] = {0}, id[32] = {0}, poll_secret[33] = {0};
        (void)ngui_json_get_str(body, "project", proj, sizeof(proj));
        (void)ngui_json_get_str(body, "host", host, sizeof(host));
        pthread_mutex_lock(&st->mu);
        ngui_add_pending_locked(st, proj, host, peer_ip, id, sizeof(id), poll_secret, sizeof(poll_secret));
        pthread_mutex_unlock(&st->mu);
        if (!id[0]) {
            fir_2fa_memzero(poll_secret, sizeof(poll_secret));
            ngui_http_send_json(cfd, 429, "Too Many Requests", "{\"error\":\"too_many_pending\"}");
        } else {
            char eip[128];
            fir_gui_json_escape_ml((peer_ip && peer_ip[0]) ? peer_ip : "unknown", eip, sizeof(eip));
            char resp[256];
            snprintf(resp, sizeof(resp),
                     "{\"id\":\"%s\",\"poll_secret\":\"%s\",\"peer_ip\":\"%s\",\"ttl\":120}",
                     id, poll_secret, eip);
            fir_2fa_memzero(poll_secret, sizeof(poll_secret));
            ngui_http_send_json(cfd, 200, "OK", resp);
            fir_2fa_memzero(resp, sizeof(resp));
        }
        return;
    }

    if (strcmp(method, "GET") == 0 && strcmp(target, "/poll") == 0) {
        char id[64] = {0};
        if (ngui_query_get(query, "id", id, sizeof(id)) != 0 || !ngui_is_lower_hex(id)) {
            ngui_http_send_json(cfd, 400, "Bad Request", "{\"status\":\"bad_request\"}");
            return;
        }
        char poll_secret[128];
        poll_secret[0] = '\0';
        int has_secret = (ngui_query_get(query, "poll_secret", poll_secret, sizeof(poll_secret)) == 0 &&
                          poll_secret[0] != '\0');
        if (!has_secret) {
            has_secret = (ngui_http_get_header(buf, hdr_len, "X-Poll-Secret", poll_secret, sizeof(poll_secret)) == 1 &&
                          poll_secret[0] != '\0');
        }
        size_t sec_len = strlen(poll_secret);
        int code = 404;
        const char *reason = "Not Found";
        char resp[192];
        snprintf(resp, sizeof(resp), "{\"status\":\"not_found\"}");

        pthread_mutex_lock(&st->mu);
        ngui_prune_expired_locked(st);
        size_t id_len = strlen(id);
        for (int i = 0; i < NGUI_MAX_PENDING; i++) {
            NguiPending *p = &st->pending[i];
            size_t pid_len = strlen(p->id);
            if (p->used && pid_len == id_len &&
                fir_2fa_ct_eq((const uint8_t *)p->id, (const uint8_t *)id, id_len)) {
                size_t psec_len = strlen(p->poll_secret);
                if (!has_secret || psec_len == 0 || psec_len != sec_len ||
                    !fir_2fa_ct_eq((const uint8_t *)p->poll_secret, (const uint8_t *)poll_secret, psec_len)) {
                    code = 403; reason = "Forbidden";
                    snprintf(resp, sizeof(resp), "{\"status\":\"forbidden\"}");
                    break;
                }
                if (p->state == 0) {
                    code = 202; reason = "Accepted";
                    snprintf(resp, sizeof(resp), "{\"status\":\"pending\"}");
                } else if (p->state == 1) {
                    code = 200; reason = "OK";
                    snprintf(resp, sizeof(resp), "{\"status\":\"approved\",\"share\":\"%.64s\"}", st->share_hex);
                    fir_2fa_memzero(p, sizeof(*p));
                    st->dirty = 1;
                } else {
                    code = 403; reason = "Forbidden";
                    snprintf(resp, sizeof(resp), "{\"status\":\"denied\"}");
                    fir_2fa_memzero(p, sizeof(*p));
                    st->dirty = 1;
                }
                break;
            }
        }
        pthread_mutex_unlock(&st->mu);
        fir_2fa_memzero(poll_secret, sizeof(poll_secret));
        ngui_http_send_json(cfd, code, reason, resp);
        fir_2fa_memzero(resp, sizeof(resp));
        return;
    }

    ngui_http_send_json(cfd, 404, "Not Found", "{\"error\":\"unknown_route\"}");
}

static void *ngui_2fa_thread(void *arg) {
    NguiState *st = (NguiState *)arg;
    while (!ngui_should_stop(st)) {
        struct pollfd pf;
        pf.fd = st->server_fd;
        pf.events = POLLIN;
        pf.revents = 0;
        int r = poll(&pf, 1, 200);
        if (r > 0 && (pf.revents & POLLIN)) {
            struct sockaddr_in cli;
            socklen_t clen = sizeof(cli);
            int cfd = accept(st->server_fd, (struct sockaddr *)&cli, &clen);
            if (cfd >= 0) {
                char peer_ip[64];
                if (!inet_ntop(AF_INET, &cli.sin_addr, peer_ip, sizeof(peer_ip))) {
                    snprintf(peer_ip, sizeof(peer_ip), "unknown");
                }
                (void)fcntl(cfd, F_SETFD, FD_CLOEXEC);
                ngui_handle_http_client(cfd, st, peer_ip);
                close(cfd);
            }
        }
    }
    return NULL;
}

static int ngui_start_2fa_server(NguiState *st) {
    if (st->request_token[0] == '\0') {
        const char *env_req_tok = getenv("JUDECCA_2FA_REQ_TOKEN");
        if (env_req_tok && env_req_tok[0] != '\0' && strlen(env_req_tok) <= 128) {
            snprintf(st->request_token, sizeof(st->request_token), "%s", env_req_tok);
        } else if (st->allow_open_requests) {
            fprintf(stderr, "[2fa-gui] warning: --allow-open-requests enabled; POST /request does not require X-Request-Token\n");
        } else {
            if (ngui_rand_hex(st->request_token, 16) != 0) {
                fprintf(stderr, "[2fa-gui] error: failed to read /dev/urandom for request token; 2FA bridge disabled\n");
                return -1;
            }
            fprintf(stderr, "[2fa-gui] request token: %s (set JUDECCA_2FA_REQ_TOKEN on clients)\n", st->request_token);
        }
    }
    int sock_type = SOCK_STREAM;
#ifdef SOCK_CLOEXEC
    sock_type |= SOCK_CLOEXEC;
#endif
    int fd = socket(AF_INET, sock_type, 0);
    if (fd < 0) return -1;
    (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)st->port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(fd, 16) != 0) {
        close(fd);
        return -1;
    }
    st->server_fd = fd;
    st->server_online = 1;
    return 0;
}

/* =========================================================================
 * 8. Action Execution Handlers (Check, Build, Run, Templates, Vault, OTP)
 * ========================================================================= */

static void ngui_apply_preset(NguiState *st, int preset) {
    st->preset_idx = preset;
    if (preset == 0) {
        st->opt_forge_bind = 0;
        st->opt_enc_strings = 0;
        st->opt_shield_max = 0;
    } else if (preset == 1) {
        st->opt_forge_bind = 1;
        st->opt_enc_strings = 1;
        st->opt_shield_max = 0;
    } else {
        st->opt_forge_bind = 1;
        st->opt_enc_strings = 1;
        st->opt_shield_max = 1;
    }
    st->build_dirty = 1;
}

static void ngui_action_check(NguiState *st) {
    if (st->ed_dirty || !st->active_file[0]) {
        if (ngui_ed_save_file(st) != 0) return;
    }
    if (!ngui_validate_user_path(st->active_file)) {
        snprintf(st->console_out, sizeof(st->console_out),
                 "CHECK FAILED: invalid filename (rejects '-', '..', and control chars)");
        st->console_status = -1;
        st->con_scroll = 0;
        return;
    }
    char *argv[] = { st->self_exe, (char *)"check", st->active_file, NULL };
    snprintf(st->cmd_line, sizeof(st->cmd_line), "%.120s check %.200s",
             st->self_exe, st->active_file);
    char out[4096];
    int rc = ngui_run_proc(st->self_exe, argv, NULL, NULL, 15, out, sizeof(out));
    snprintf(st->console_out, sizeof(st->console_out), "%s",
             out[0] ? out : (rc == 0 ? "CHECK OK: 0 errors." : "CHECK FAILED"));
    st->console_status = (rc == 0) ? 1 : -1;
    st->con_scroll = 0;
}

static int ngui_exec_build(NguiState *st, const char *in_file, const char *out_bin,
                           int tgt_idx, int do_run) {
    char bound_path[320];
    const char *compile_in = in_file;
    const char *tgt_id = ngui_target_ids[tgt_idx];
    const char *safe_out = (out_bin && out_bin[0]) ? out_bin : "./out";

    if (!ngui_validate_user_path(in_file)) {
        snprintf(st->console_out, sizeof(st->console_out),
                 "BUILD FAILED: invalid input filename (rejects '-', '..', and control chars)");
        st->console_status = -1;
        st->con_scroll = 0;
        return -1;
    }
    if (!ngui_validate_user_path(safe_out)) {
        snprintf(st->console_out, sizeof(st->console_out),
                 "BUILD FAILED: invalid output path (rejects '-', '..', and control chars)");
        st->console_status = -1;
        st->con_scroll = 0;
        return -1;
    }

    char share_copy[72];
    ngui_copy_share(st, share_copy, sizeof(share_copy));

    if (st->opt_forge_bind) {
        snprintf(bound_path, sizeof(bound_path), "%s.bound.jds", in_file);
        char *bargv[] = {
            st->self_exe, (char *)"forge-bind", (char *)in_file,
            bound_path, NULL
        };
        char bout[1024];
        int brc = ngui_run_proc(st->self_exe, bargv, "JUDECCA_FORGE_SEED", share_copy,
                                10, bout, sizeof(bout));
        if (brc != 0) {
            fir_2fa_memzero(share_copy, sizeof(share_copy));
            snprintf(st->cmd_line, sizeof(st->cmd_line),
                     "JUDECCA_FORGE_SEED=<64hex> %.100s forge-bind %.120s %.120s",
                     st->self_exe, in_file, bound_path);
            snprintf(st->console_out, sizeof(st->console_out),
                     "forge-bind failed (rc=%d):\n%s", brc, bout);
            st->console_status = -1;
            st->con_scroll = 0;
            return -1;
        }
        compile_in = bound_path;
    }

    int use_fir_target = (tgt_idx != 0 || st->opt_fir);
    int use_print_result = (st->opt_print_result && !use_fir_target);
    int need_seed = (st->opt_forge_bind || st->opt_enc_strings || st->opt_shield_max);

    char *argv[20];
    int ac = 0;
    argv[ac++] = st->self_exe;
    argv[ac++] = (char *)"build";
    argv[ac++] = (char *)compile_in;
    if (use_fir_target) {
        argv[ac++] = (char *)"--target";
        argv[ac++] = (char *)tgt_id;
    }
    if (st->opt_fir) {
        argv[ac++] = (char *)"--fir";
    }
    if (st->opt_enc_strings) {
        argv[ac++] = (char *)"--enc-strings";
    }
    if (st->opt_shield_max) {
        argv[ac++] = (char *)"--shield=max";
    }
    if (use_print_result) {
        argv[ac++] = (char *)"--print-result";
    }
    argv[ac++] = (char *)"-o";
    argv[ac++] = (char *)safe_out;
    argv[ac] = NULL;

    snprintf(st->cmd_line, sizeof(st->cmd_line),
             "%s%.80s build %.100s%s%s%s%s%s%s -o %.100s",
             need_seed ? "JUDECCA_FORGE_SEED=<64hex> " : "",
             st->self_exe, compile_in,
             use_fir_target ? " --target " : "",
             use_fir_target ? tgt_id : "",
             st->opt_fir ? " --fir" : "",
             st->opt_enc_strings ? " --enc-strings" : "",
             st->opt_shield_max ? " --shield=max" : "",
             use_print_result ? " --print-result" : "",
             safe_out);

    char build_out[4096];
    int rc = ngui_run_proc(st->self_exe, argv,
                           need_seed ? "JUDECCA_FORGE_SEED" : NULL,
                           need_seed ? share_copy : NULL,
                           30, build_out, sizeof(build_out));
    fir_2fa_memzero(share_copy, sizeof(share_copy));
    if (rc != 0) {
        snprintf(st->console_out, sizeof(st->console_out),
                 "BUILD FAILED (rc=%d):\n%s", rc, build_out);
        st->console_status = -1;
        st->con_scroll = 0;
        return -1;
    }

    snprintf(st->last_built_bin, sizeof(st->last_built_bin), "%.255s", safe_out);
    st->last_built_target = tgt_idx;

    struct stat sb;
    long long fsize = (stat(safe_out, &sb) == 0) ? (long long)sb.st_size : -1LL;

    if (!do_run) {
        if (fsize >= 0) {
            snprintf(st->console_out, sizeof(st->console_out),
                     "BUILD OK -> %s (%lld bytes, target=%s)\n%s",
                     safe_out, fsize, tgt_id, build_out);
        } else {
            snprintf(st->console_out, sizeof(st->console_out),
                     "BUILD OK -> %s (target=%s)\n%s", safe_out, tgt_id, build_out);
        }
        st->console_status = 1;
        st->con_scroll = 0;
        return 0;
    }

    if (tgt_idx != 0) {
        snprintf(st->console_out, sizeof(st->console_out),
                 "Cross-compiled artifact ready (not directly runnable on Linux x64):\n"
                 "  Target : %s\n"
                 "  Output : %s\n"
                 "  Size   : %lld bytes\n%s",
                 tgt_id, safe_out, fsize >= 0 ? fsize : 0LL, build_out);
        st->console_status = 1;
        st->con_scroll = 0;
        return 0;
    }

    char *rargv[] = { (char *)safe_out, NULL };
    char run_out[3072];
    int rrc = ngui_run_proc(safe_out, rargv, NULL, NULL, 5, run_out, sizeof(run_out));
    snprintf(st->console_out, sizeof(st->console_out),
             "BUILD OK -> %s (%lld bytes)\nRUN EXIT=%d:\n%s",
             safe_out, fsize >= 0 ? fsize : 0LL, rrc,
             run_out[0] ? run_out : "(no stdout)");
    st->console_status = (rrc >= 0 && rrc < 128 && rrc != 127 && rrc != 124) ? 1 : -1;
    st->con_scroll = 0;
    return 0;
}

static void ngui_action_ed_build(NguiState *st, int do_run) {
    if (st->ed_dirty || !st->active_file[0]) {
        if (ngui_ed_save_file(st) != 0) return;
    }
    if (ngui_exec_build(st, st->active_file, st->out_path, st->target_idx, do_run) == 0) {
        st->build_dirty = 0;
    }
}

static void ngui_action_ed_run(NguiState *st) {
    const char *bin = st->out_path[0] ? st->out_path : st->last_built_bin;
    struct stat sb;
    if (st->ed_dirty || st->build_dirty || !bin[0] ||
        st->last_built_target != st->target_idx || stat(bin, &sb) != 0) {
        ngui_action_ed_build(st, 1);
        return;
    }
    if (!ngui_validate_user_path(bin)) {
        snprintf(st->console_out, sizeof(st->console_out),
                 "RUN FAILED: invalid binary path (rejects '-', '..', and control chars)");
        st->console_status = -1;
        st->con_scroll = 0;
        return;
    }
    if (st->target_idx != 0) {
        snprintf(st->cmd_line, sizeof(st->cmd_line), "stat %s (%s)",
                 bin, ngui_target_ids[st->target_idx]);
        snprintf(st->console_out, sizeof(st->console_out),
                 "Cross-compiled artifact ready:\n"
                 "  Target : %s\n"
                 "  Output : %s\n"
                 "  Size   : %lld bytes",
                 ngui_target_ids[st->target_idx], bin, (long long)sb.st_size);
        st->console_status = 1;
        st->con_scroll = 0;
        return;
    }
    snprintf(st->cmd_line, sizeof(st->cmd_line), "%s", bin);
    char *rargv[] = { (char *)bin, NULL };
    char run_out[4096];
    int rrc = ngui_run_proc(bin, rargv, NULL, NULL, 5, run_out, sizeof(run_out));
    snprintf(st->console_out, sizeof(st->console_out),
             "RUN %s -> EXIT=%d:\n%s",
             bin, rrc, run_out[0] ? run_out : "(no stdout)");
    st->console_status = (rrc >= 0 && rrc < 128 && rrc != 127 && rrc != 124) ? 1 : -1;
    st->con_scroll = 0;
}

static void ngui_action_tpl_create(NguiState *st) {
    const char *fname = st->tpl_filename[0] ? st->tpl_filename : ngui_tpl_def_names[st->tpl_idx % 4];
    if (!ngui_validate_user_path(fname)) {
        snprintf(st->console_out, sizeof(st->console_out),
                 "Failed to write: invalid filename (rejects '-', '..', and control chars)");
        st->console_status = -1;
        st->con_scroll = 0;
        return;
    }
    int fd = open(fname, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        snprintf(st->console_out, sizeof(st->console_out),
                 "Failed to write %s: %s", fname, strerror(errno));
        st->console_status = -1;
        st->con_scroll = 0;
        return;
    }
    FILE *f = fdopen(fd, "wb");
    if (!f) {
        int saved = errno;
        close(fd);
        snprintf(st->console_out, sizeof(st->console_out),
                 "Failed to write %s: %s", fname, strerror(saved));
        st->console_status = -1;
        st->con_scroll = 0;
        return;
    }
    const char *code = ngui_tpl_code[st->tpl_idx % 4];
    size_t clen = strlen(code);
    int werr = (fwrite(code, 1, clen, f) != clen);
    if (fclose(f) != 0 || werr) {
        snprintf(st->console_out, sizeof(st->console_out),
                 "Failed to write %s: write error", fname);
        st->console_status = -1;
        st->con_scroll = 0;
        return;
    }
    ngui_scan_files(st);
    ngui_ed_load_file(st, fname);
    if (st->tpl_idx == 3) {
        st->target_idx = 4; /* wasm32 */
        ngui_sync_out_path_from_file(st, fname);
    }
    st->build_dirty = 1;
    st->tab = 0;
    st->focus_id = NG_FOCUS_EDITOR;
    snprintf(st->cmd_line, sizeof(st->cmd_line), "create %s", fname);
    snprintf(st->console_out, sizeof(st->console_out),
             "Created %s from template and opened in Workspace Editor.", fname);
    st->console_status = 1;
    st->con_scroll = 0;
}

static void ngui_action_tpl_quick_run(NguiState *st) {
    char tmpdir[] = "/tmp/judecca_quick_XXXXXX";
    if (!mkdtemp(tmpdir)) {
        snprintf(st->console_out, sizeof(st->console_out),
                 "Failed to create temp directory: %s", strerror(errno));
        st->console_status = -1;
        st->con_scroll = 0;
        return;
    }
    int is_wasm = (st->tpl_idx == 3);
    char src_path[128];
    char bound_path[160];
    char bin_path[128];
    snprintf(src_path, sizeof(src_path), "%s/%s", tmpdir, is_wasm ? "quick.jjs" : "quick.jds");
    snprintf(bound_path, sizeof(bound_path), "%s.bound.jds", src_path);
    snprintf(bin_path, sizeof(bin_path), "%s/%s", tmpdir, is_wasm ? "quick.wasm" : "quick_bin");

    int fd = open(src_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0) {
        snprintf(st->console_out, sizeof(st->console_out),
                 "Failed to create %s: %s", src_path, strerror(errno));
        st->console_status = -1;
        st->con_scroll = 0;
        (void)rmdir(tmpdir);
        return;
    }
    FILE *f = fdopen(fd, "wb");
    if (!f) {
        int saved = errno;
        close(fd);
        (void)unlink(src_path);
        (void)rmdir(tmpdir);
        snprintf(st->console_out, sizeof(st->console_out),
                 "Failed to write %s: %s", src_path, strerror(saved));
        st->console_status = -1;
        st->con_scroll = 0;
        return;
    }
    const char *code = ngui_tpl_code[st->tpl_idx % 4];
    size_t clen = strlen(code);
    int werr = (fwrite(code, 1, clen, f) != clen);
    if (fclose(f) != 0 || werr) {
        (void)unlink(src_path);
        (void)rmdir(tmpdir);
        snprintf(st->console_out, sizeof(st->console_out),
                 "Failed to write %s: write error", src_path);
        st->console_status = -1;
        st->con_scroll = 0;
        return;
    }

    int saved_tgt = st->last_built_target;
    char saved_bin[256];
    snprintf(saved_bin, sizeof(saved_bin), "%.255s", st->last_built_bin);
    (void)ngui_exec_build(st, src_path, bin_path, is_wasm ? 4 : 0, is_wasm ? 0 : 1);
    st->last_built_target = saved_tgt;
    snprintf(st->last_built_bin, sizeof(st->last_built_bin), "%.255s", saved_bin);

    (void)unlink(src_path);
    (void)unlink(bound_path);
    (void)unlink(bin_path);
    (void)rmdir(tmpdir);
}

static void ngui_action_regen_seed(NguiState *st) {
    char fresh[72];
    if (ngui_rand_hex(fresh, 32) == 0) {
        pthread_mutex_lock(&st->mu);
        snprintf(st->share_hex, sizeof(st->share_hex), "%.64s", fresh);
        st->dirty = 1;
        pthread_mutex_unlock(&st->mu);
    }
    fir_2fa_memzero(fresh, sizeof(fresh));
}

static void ngui_action_vault_gen(NguiState *st) {
    if (!st->pin[0] || st->pin[0] == '-') {
        snprintf(st->vault_status, sizeof(st->vault_status), "ERROR: PIN cannot be empty or start with '-'");
        st->vault_ok = -1;
        return;
    }
    if (!st->vault_path[0]) {
        snprintf(st->vault_path, sizeof(st->vault_path), "./judecca.vault");
    }
    if (!st->vault_label[0]) {
        snprintf(st->vault_label, sizeof(st->vault_label), "judecca-prod");
    }
    if (!ngui_validate_user_path(st->vault_path) || st->vault_label[0] == '-') {
        snprintf(st->vault_status, sizeof(st->vault_status),
                 "ERROR: invalid vault path or label (rejects '-', '..', and control chars)");
        st->vault_ok = -1;
        return;
    }
    char *argv[] = {
        st->self_exe, (char *)"forge-2fa-init", st->vault_path,
        (char *)"--label", st->vault_label, NULL
    };
    char out[2048];
    int rc = ngui_run_proc(st->self_exe, argv, "JUDECCA_2FA_PIN", st->pin, 10, out, sizeof(out));
    if (rc != 0) {
        snprintf(st->vault_status, sizeof(st->vault_status),
                 "forge-2fa-init failed (rc=%d): %.120s", rc, out);
        fir_2fa_memzero(out, sizeof(out));
        st->vault_ok = -1;
        return;
    }
    const char *u = strstr(out, "uri=");
    if (!u) {
        fir_2fa_memzero(out, sizeof(out));
        snprintf(st->vault_status, sizeof(st->vault_status), "OTP key created, but uri= not found");
        st->vault_ok = -1;
        return;
    }
    u += 4;
    size_t i = 0;
    while (u[i] && u[i] != '\n' && u[i] != '\r' && i + 1 < sizeof(st->otp_uri)) {
        st->otp_uri[i] = u[i];
        i++;
    }
    st->otp_uri[i] = '\0';
    fir_2fa_memzero(out, sizeof(out));

    st->otp_verify_state = 0;
    st->otp_verify_msg[0] = '\0';

    if (ngui_qr_encode(st->otp_uri, &st->qr) == 0) {
        snprintf(st->vault_status, sizeof(st->vault_status),
                 "OK: OTP key saved to %.128s (label=%.48s, QR %dx%d)",
                 st->vault_path, st->vault_label, st->qr.size, st->qr.size);
        st->vault_ok = 1;
    } else {
        snprintf(st->vault_status, sizeof(st->vault_status),
                 "OTP key saved, but URI too long for QR (%zu bytes)", strlen(st->otp_uri));
        st->vault_ok = -1;
    }
}

static void ngui_action_otp_verify(NguiState *st) {
    if (!ngui_validate_user_path(st->vault_path)) {
        st->otp_verify_state = -1;
        snprintf(st->otp_verify_msg, sizeof(st->otp_verify_msg), "INVALID vault path");
        return;
    }
    if (strlen(st->otp_code) != 6) {
        st->otp_verify_state = -1;
        snprintf(st->otp_verify_msg, sizeof(st->otp_verify_msg), "INVALID (enter 6 digits)");
        return;
    }
    for (int k = 0; k < 6; k++) {
        if (st->otp_code[k] < '0' || st->otp_code[k] > '9') {
            st->otp_verify_state = -1;
            snprintf(st->otp_verify_msg, sizeof(st->otp_verify_msg), "INVALID (6 digits only)");
            return;
        }
    }
    uint32_t code = (uint32_t)strtoul(st->otp_code, NULL, 10);
    int rc = fir_2fa_verify_vault_code_readonly(st->vault_path, st->pin, code, (uint64_t)time(NULL));
    if (rc == 0) {
        st->otp_verify_state = 1;
        snprintf(st->otp_verify_msg, sizeof(st->otp_verify_msg), "VALID");
    } else {
        st->otp_verify_state = -1;
        snprintf(st->otp_verify_msg, sizeof(st->otp_verify_msg), "INVALID");
    }
}

/* =========================================================================
 * 9. Modern Cairo + PangoCairo Renderer (with 8x8 Bitmap Fallback) & i18n
 * ========================================================================= */

#define NG_FONT_H1      "IBM Plex Sans KR, Noto Sans CJK KR, Sans Bold 15.5"
#define NG_FONT_BRAND   "IBM Plex Sans KR, Noto Sans CJK KR, Sans Bold 12"
#define NG_FONT_CARD_H  "IBM Plex Sans KR, Noto Sans CJK KR, Sans Bold 10"
#define NG_FONT_BTN_LG  "IBM Plex Sans KR, Noto Sans CJK KR, Sans Bold 10"
#define NG_FONT_BTN     "IBM Plex Sans KR, Noto Sans CJK KR, Sans Medium 9"
#define NG_FONT_NAV     "IBM Plex Sans KR, Noto Sans CJK KR, Sans Medium 9.5"
#define NG_FONT_BODY    "IBM Plex Sans KR, Noto Sans CJK KR, Sans 9.5"
#define NG_FONT_SUB     "IBM Plex Sans KR, Noto Sans CJK KR, Sans 8.8"
#define NG_FONT_SMALL   "IBM Plex Sans KR, Noto Sans CJK KR, Sans 8.2"
#define NG_FONT_BADGE   "IBM Plex Sans KR, Noto Sans CJK KR, Sans Bold 8.2"
#define NG_FONT_MONO    "JetBrains Mono, Noto Sans Mono, Monospace 9.5"
#define NG_FONT_MONO_SM "JetBrains Mono, Noto Sans Mono, Monospace 8.3"
#define NG_FONT_MONO_LG "JetBrains Mono, Noto Sans Mono, Monospace 11"

typedef struct {
    uint32_t *fb;
    int w, h;
    NguiCairo *c;
    ngui_cairo_t *cr;
    int lang; /* active render lang (forced EN if no Cairo) */
} NguiCtx;

static void ngui_set_col(NguiCtx *ctx, uint32_t hex_rgb, double alpha) {
    double r = (double)((hex_rgb >> 16) & 0xFFU) / 255.0;
    double g = (double)((hex_rgb >> 8) & 0xFFU) / 255.0;
    double b = (double)(hex_rgb & 0xFFU) / 255.0;
    ctx->c->cairo_set_source_rgba(ctx->cr, r, g, b, alpha);
}

static void ngui_draw_round_rect(NguiCtx *ctx, double x, double y,
                                 double w, double h, double r) {
    NguiCairo *c = ctx->c;
    ngui_cairo_t *cr = ctx->cr;
    if (r <= 0.0) {
        c->cairo_rectangle(cr, x, y, w, h);
        return;
    }
    if (r > w * 0.5) r = w * 0.5;
    if (r > h * 0.5) r = h * 0.5;
    c->cairo_new_sub_path(cr);
    c->cairo_arc(cr, x + w - r, y + r,     r, -NGUI_PI * 0.5, 0.0);
    c->cairo_arc(cr, x + w - r, y + h - r, r, 0.0,            NGUI_PI * 0.5);
    c->cairo_arc(cr, x + r,     y + h - r, r, NGUI_PI * 0.5,  NGUI_PI);
    c->cairo_arc(cr, x + r,     y + r,     r, NGUI_PI,        NGUI_PI * 1.5);
    c->cairo_close_path(cr);
}

static void ngui_fill_rect(NguiCtx *ctx, int x, int y, int w, int h, uint32_t col) {
    if (ctx->cr) {
        ngui_set_col(ctx, col, 1.0);
        ctx->c->cairo_rectangle(ctx->cr, (double)x, (double)y, (double)w, (double)h);
        ctx->c->cairo_fill(ctx->cr);
    } else {
        ngui_fb_rect_fill(ctx->fb, ctx->w, ctx->h, x, y, w, h, col);
    }
}

static void ngui_hline(NguiCtx *ctx, int x, int y, int w, uint32_t col) {
    if (ctx->cr) {
        ngui_set_col(ctx, col, 1.0);
        ctx->c->cairo_rectangle(ctx->cr, (double)x, (double)y, (double)w, 1.0);
        ctx->c->cairo_fill(ctx->cr);
    } else {
        ngui_fb_hline(ctx->fb, ctx->w, ctx->h, x, y, w, col);
    }
}

static void ngui_fill_rrect(NguiCtx *ctx, int x, int y, int w, int h,
                            double r, uint32_t col) {
    if (ctx->cr) {
        ngui_set_col(ctx, col, 1.0);
        ngui_draw_round_rect(ctx, (double)x, (double)y, (double)w, (double)h, r);
        ctx->c->cairo_fill(ctx->cr);
    } else {
        ngui_fb_rect_fill(ctx->fb, ctx->w, ctx->h, x, y, w, h, col);
    }
}

static void ngui_stroke_rrect(NguiCtx *ctx, int x, int y, int w, int h,
                              double r, double lw, uint32_t col) {
    if (ctx->cr) {
        ngui_set_col(ctx, col, 1.0);
        ctx->c->cairo_set_line_width(ctx->cr, lw);
        ngui_draw_round_rect(ctx, (double)x + 0.5, (double)y + 0.5,
                             (double)w - 1.0, (double)h - 1.0, r);
        ctx->c->cairo_stroke(ctx->cr);
    } else {
        ngui_fb_rect_border(ctx->fb, ctx->w, ctx->h, x, y, w, h, col);
    }
}

static void ngui_card(NguiCtx *ctx, int x, int y, int w, int h,
                      uint32_t fill_col, uint32_t border_col) {
    ngui_fill_rrect(ctx, x, y, w, h, 4.0, fill_col);
    ngui_stroke_rrect(ctx, x, y, w, h, 4.0, 1.0, border_col);
}

static int ngui_measure_text_w(NguiCtx *ctx, const char *text, int len, const char *font_str) {
    if (!text || len == 0) return 0;
    if (ctx->cr) {
        NguiCairo *c = ctx->c;
        ngui_pango_layout_t *layout = c->pango_cairo_create_layout(ctx->cr);
        ngui_pango_font_desc_t *desc = c->pango_font_description_from_string(font_str);
        c->pango_layout_set_font_description(layout, desc);
        c->pango_layout_set_text(layout, text, len);
        int pw = 0, ph = 0;
        c->pango_layout_get_pixel_size(layout, &pw, &ph);
        (void)ph;
        c->pango_font_description_free(desc);
        c->g_object_unref(layout);
        return pw;
    }
    return (len < 0 ? (int)strlen(text) : len) * 8;
}

static void ngui_pango_text(NguiCtx *ctx, int x, int y, const char *text,
                            const char *font_str, uint32_t hex_rgb, int max_w) {
    if (!text || !text[0]) return;
    if (ctx->cr) {
        NguiCairo *c = ctx->c;
        ngui_pango_layout_t *layout = c->pango_cairo_create_layout(ctx->cr);
        ngui_pango_font_desc_t *desc = c->pango_font_description_from_string(font_str);
        c->pango_layout_set_font_description(layout, desc);
        c->pango_layout_set_text(layout, text, -1);
        if (max_w > 0) {
            c->pango_layout_set_width(layout, max_w * NGUI_PANGO_SCALE);
            c->pango_layout_set_ellipsize(layout, NGUI_PANGO_ELLIPSIZE_END);
        }
        ngui_set_col(ctx, hex_rgb, 1.0);
        c->cairo_move_to(ctx->cr, (double)x, (double)y);
        c->pango_cairo_show_layout(ctx->cr, layout);
        c->pango_font_description_free(desc);
        c->g_object_unref(layout);
    } else {
        int max_c = (max_w > 0) ? (max_w / 8) : 120;
        if (max_c < 1) max_c = 1;
        ngui_fb_text_clipped(ctx->fb, ctx->w, ctx->h, x, y + 2, max_c, text, hex_rgb, 1);
    }
}

static void ngui_pango_text_vcenter(NguiCtx *ctx, int x, int y, int h, const char *text,
                                    const char *font_str, uint32_t hex_rgb, int max_w) {
    if (!text || !text[0]) return;
    if (ctx->cr) {
        NguiCairo *c = ctx->c;
        ngui_pango_layout_t *layout = c->pango_cairo_create_layout(ctx->cr);
        ngui_pango_font_desc_t *desc = c->pango_font_description_from_string(font_str);
        c->pango_layout_set_font_description(layout, desc);
        c->pango_layout_set_text(layout, text, -1);
        if (max_w > 0) {
            c->pango_layout_set_width(layout, max_w * NGUI_PANGO_SCALE);
            c->pango_layout_set_ellipsize(layout, NGUI_PANGO_ELLIPSIZE_END);
        }
        int pw = 0, ph = 0;
        c->pango_layout_get_pixel_size(layout, &pw, &ph);
        (void)pw;
        ngui_set_col(ctx, hex_rgb, 1.0);
        c->cairo_move_to(ctx->cr, (double)x, (double)y + (double)(h - ph) * 0.5);
        c->pango_cairo_show_layout(ctx->cr, layout);
        c->pango_font_description_free(desc);
        c->g_object_unref(layout);
    } else {
        int max_c = (max_w > 0) ? (max_w / 8) : 120;
        if (max_c < 1) max_c = 1;
        ngui_fb_text_clipped(ctx->fb, ctx->w, ctx->h, x, y + (h - 8) / 2, max_c, text, hex_rgb, 1);
    }
}

static void ngui_pango_text_centered(NguiCtx *ctx, int x, int y, int w, int h,
                                     const char *text, const char *font_str,
                                     uint32_t hex_rgb) {
    if (!text || !text[0]) return;
    if (ctx->cr) {
        NguiCairo *c = ctx->c;
        ngui_pango_layout_t *layout = c->pango_cairo_create_layout(ctx->cr);
        ngui_pango_font_desc_t *desc = c->pango_font_description_from_string(font_str);
        c->pango_layout_set_font_description(layout, desc);
        c->pango_layout_set_text(layout, text, -1);
        int pw = 0, ph = 0;
        c->pango_layout_get_pixel_size(layout, &pw, &ph);
        if (pw > w - 6 && w > 10) {
            c->pango_layout_set_width(layout, (w - 6) * NGUI_PANGO_SCALE);
            c->pango_layout_set_ellipsize(layout, NGUI_PANGO_ELLIPSIZE_END);
            c->pango_layout_get_pixel_size(layout, &pw, &ph);
        }
        ngui_set_col(ctx, hex_rgb, 1.0);
        c->cairo_move_to(ctx->cr,
                         (double)x + (double)(w - pw) * 0.5,
                         (double)y + (double)(h - ph) * 0.5);
        c->pango_cairo_show_layout(ctx->cr, layout);
        c->pango_font_description_free(desc);
        c->g_object_unref(layout);
    } else {
        int tw = (int)strlen(text) * 8;
        int tx = x + (w - tw) / 2;
        if (tx < x + 4) tx = x + 4;
        ngui_fb_text_clipped(ctx->fb, ctx->w, ctx->h, tx, y + (h - 8) / 2, (w - 8) / 8, text, hex_rgb, 1);
    }
}

static void ngui_pango_text_wrap(NguiCtx *ctx, int x, int y, int max_w, int max_h,
                                 const char *text, const char *font_str, uint32_t hex_rgb) {
    if (!text || !text[0]) return;
    if (ctx->cr) {
        NguiCairo *c = ctx->c;
        c->cairo_save(ctx->cr);
        c->cairo_rectangle(ctx->cr, (double)x, (double)y, (double)max_w, (double)max_h);
        c->cairo_clip(ctx->cr);
        ngui_pango_layout_t *layout = c->pango_cairo_create_layout(ctx->cr);
        ngui_pango_font_desc_t *desc = c->pango_font_description_from_string(font_str);
        c->pango_layout_set_font_description(layout, desc);
        c->pango_layout_set_width(layout, max_w * NGUI_PANGO_SCALE);
        c->pango_layout_set_ellipsize(layout, NGUI_PANGO_ELLIPSIZE_NONE);
        c->pango_layout_set_text(layout, text, -1);
        ngui_set_col(ctx, hex_rgb, 1.0);
        c->cairo_move_to(ctx->cr, (double)x, (double)y);
        c->pango_cairo_show_layout(ctx->cr, layout);
        c->pango_font_description_free(desc);
        c->g_object_unref(layout);
        c->cairo_restore(ctx->cr);
    } else {
        int cols = max_w / 8;
        if (cols < 8) cols = 8;
        int len = (int)strlen(text);
        int rows = max_h / 14;
        for (int r = 0; r < rows && r * cols < len; r++) {
            ngui_fb_text_clipped(ctx->fb, ctx->w, ctx->h, x, y + r * 14, cols, text + r * cols, hex_rgb, 1);
        }
    }
}

static void ngui_draw_hex_emblem(NguiCtx *ctx, double cx, double cy, double rad) {
    if (ctx->cr) {
        NguiCairo *c = ctx->c;
        ngui_cairo_t *cr = ctx->cr;
        static const double hx[6] = { 0.0, 0.8660254038, 0.8660254038, 0.0, -0.8660254038, -0.8660254038 };
        static const double hy[6] = { -1.0, -0.5, 0.5, 1.0, 0.5, -0.5 };
        c->cairo_new_sub_path(cr);
        for (int i = 0; i < 6; i++) {
            double px = cx + rad * hx[i];
            double py = cy + rad * hy[i];
            if (i == 0) c->cairo_move_to(cr, px, py);
            else        c->cairo_line_to(cr, px, py);
        }
        c->cairo_close_path(cr);
        ngui_set_col(ctx, NG_CRIMSON_TINT, 1.0);
        c->cairo_fill(cr);

        c->cairo_new_sub_path(cr);
        for (int i = 0; i < 6; i++) {
            double px = cx + rad * hx[i];
            double py = cy + rad * hy[i];
            if (i == 0) c->cairo_move_to(cr, px, py);
            else        c->cairo_line_to(cr, px, py);
        }
        c->cairo_close_path(cr);
        ngui_set_col(ctx, NG_CRIMSON, 1.0);
        c->cairo_set_line_width(cr, 1.6);
        c->cairo_stroke(cr);

        ngui_pango_text_centered(ctx, (int)(cx - rad), (int)(cy - rad),
                                 (int)(rad * 2.0), (int)(rad * 2.0),
                                 "IX", "IBM Plex Sans KR, Noto Sans CJK KR, Sans Bold 9",
                                 NG_TEXT);
    } else {
        int ix = (int)(cx - rad), iy = (int)(cy - rad), sz = (int)(rad * 2.0);
        ngui_fb_rect_fill(ctx->fb, ctx->w, ctx->h, ix, iy, sz, sz, NG_CRIMSON_TINT);
        ngui_fb_rect_border(ctx->fb, ctx->w, ctx->h, ix, iy, sz, sz, NG_CRIMSON);
        ngui_fb_text(ctx->fb, ctx->w, ctx->h, (int)cx - 8, (int)cy - 4, "IX", NG_TEXT, 1);
    }
}

static int ngui_is_kw(const char *s, int len) {
    static const char *kws[] = {
        "fn", "return", "let", "mut", "while", "for", "if", "else",
        "break", "continue", "u64", "i64", "u32", "i32", "bool", "str",
        "export", "extern", "pub", "struct", "true", "false"
    };
    for (size_t i = 0; i < sizeof(kws) / sizeof(kws[0]); i++) {
        if ((int)strlen(kws[i]) == len && memcmp(s, kws[i], (size_t)len) == 0) return 1;
    }
    return 0;
}

static void ngui_draw_code_line(NguiCtx *ctx, int x, int y, const char *line, int max_w) {
    if (max_w <= 4) return;
    if (!ctx->cr) {
        uint32_t col = (strncmp(line, "//", 2) == 0) ? NG_GREEN : NG_TEXT;
        ngui_fb_text_clipped(ctx->fb, ctx->w, ctx->h, x, y + 3, max_w / 8, line, col, 1);
        return;
    }
    NguiCairo *c = ctx->c;
    c->cairo_save(ctx->cr);
    c->cairo_rectangle(ctx->cr, (double)x, (double)y, (double)max_w, 22.0);
    c->cairo_clip(ctx->cr);

    ngui_pango_font_desc_t *desc = c->pango_font_description_from_string(NG_FONT_MONO);
    ngui_pango_layout_t *layout = c->pango_cairo_create_layout(ctx->cr);
    c->pango_layout_set_font_description(layout, desc);

    double cx = (double)x;
    const char *p = line;
    while (*p && cx < (double)(x + max_w)) {
        uint32_t col = NG_TEXT;
        int tlen = 1;
        if (p[0] == '/' && p[1] == '/') {
            col = NG_GREEN;
            tlen = (int)strlen(p);
        } else if (p[0] == '"') {
            col = NG_CYAN;
            tlen = 1;
            while (p[tlen] && p[tlen] != '"') {
                if (p[tlen] == '\\' && p[tlen + 1]) tlen += 2;
                else tlen++;
            }
            if (p[tlen] == '"') tlen++;
        } else if (isalpha((unsigned char)*p) || *p == '_') {
            tlen = 0;
            while (isalnum((unsigned char)p[tlen]) || p[tlen] == '_') tlen++;
            col = ngui_is_kw(p, tlen) ? NG_ROSE : NG_TEXT;
        } else if (isdigit((unsigned char)*p)) {
            tlen = 0;
            while (isdigit((unsigned char)p[tlen]) || p[tlen] == 'x' || p[tlen] == 'X') tlen++;
            col = NG_AMBER;
        } else {
            col = (*p == '-' || *p == '>' || *p == ':' || *p == ';' ||
                   *p == '{' || *p == '}' || *p == '(' || *p == ')' ||
                   *p == '=' || *p == '+' || *p == '*' || *p == '<' || *p == ',')
                  ? NG_TEXT_SEC : NG_TEXT;
            tlen = 1;
        }
        c->pango_layout_set_text(layout, p, tlen);
        int pw = 0, ph = 0;
        c->pango_layout_get_pixel_size(layout, &pw, &ph);
        (void)ph;
        ngui_set_col(ctx, col, 1.0);
        c->cairo_move_to(ctx->cr, cx, (double)y);
        c->pango_cairo_show_layout(ctx->cr, layout);
        cx += (double)pw;
        p += tlen;
    }

    c->pango_font_description_free(desc);
    c->g_object_unref(layout);
    c->cairo_restore(ctx->cr);
}

/* =========================================================================
 * 9b. Localized UI Copy (KO = 0, EN = 1, JA = 2)
 * ========================================================================= */

static const char *ngui_nav_labels[3][4] = {
    { "작업 공간",      "템플릿",          "2FA 승인",       "OTP 인증" },
    { "Workspace",      "Templates",      "2FA Approvals",  "OTP & QR" },
    { "ワークスペース",  "テンプレート",    "2FA 承認",       "OTP 認証" }
};

static const char *ngui_page_titles[3][4] = {
    { "작업 공간",              "새 프로젝트 & 템플릿",       "실시간 2FA 승인",       "OTP 인증 & QR" },
    { "Workspace",              "Templates & Quick Start",    "Live 2FA Approvals",    "OTP Auth & QR" },
    { "ワークスペース",          "新規 & テンプレート",         "リアルタイム 2FA 承認",  "OTP 認証 & QR" }
};

static const char *ngui_page_subs[3][4] = {
    {
        "파일 탐색, 코드 편집(Ctrl+S/B/R), 빌드 대상과 보호 옵션을 한 화면에서 관리합니다.",
        "스타터 템플릿으로 새 파일을 만들고, 에디터에서 바로 편집하거나 즉시 실행하세요.",
        "--2fa-discord 빌드 승인 요청을 실시간으로 처리하고 Forge 시드를 관리합니다.",
        "PIN으로 암호화된 로컬 OTP 키를 생성하고, QR 스캔 후 6자리 코드로 즉시 검증합니다."
    },
    {
        "Browse files, edit .jds/.jjs/.jud code (Ctrl+S/B/R), and configure build targets and protection.",
        "Create a new source file from a starter template, or build and run it in one click.",
        "Approve or deny --2fa-discord build requests in real time and rotate your Forge Share seed.",
        "Generate a PIN-encrypted local OTP key, scan the QR code, and verify 6-digit TOTP codes."
    },
    {
        "ファイル探索・コード編集(Ctrl+S/B/R)・ビルド対象と保護設定をまとめて操作します。",
        "テンプレートから新規ファイルを作成し、エディタで編集またはワンクリックで実行できます。",
        "--2fa-discord 経由のビルド承認リクエストを処理し、Forge シードを管理します。",
        "PIN 暗号化されたローカル OTP 鍵を作成し、QR スキャンと 6 桁コード検証を行います。"
    }
};

static const char *ngui_tpl_labels[3][4] = {
    { "Hello (42)", "비밀 공식",       "반복 합계",  "WASM 모듈 (.jjs)" },
    { "Hello (42)", "Secret Formula",  "Loop Sum",   "WASM Module (.jjs)" },
    { "Hello (42)", "秘密の計算",       "ループ合計", "WASM モジュール (.jjs)" }
};

static const char *ngui_preset_short[3][3] = {
    { "일반", "표준 보호", "최고 보안" },
    { "Fast", "Standard",  "Max"       },
    { "通常", "標準保護",   "最高保護"  }
};

static const char *ngui_preset_titles[3][3] = {
    { "일반 빌드", "표준 보호", "최고 보안" },
    { "Fast Build", "Standard Protection", "Max Shield" },
    { "通常ビルド", "標準保護", "最高保護" }
};

static const char *ngui_preset_descs[3][3] = {
    {
        "빠른 네이티브 컴파일 (개발·테스트용)",
        "Forge-Bind 소스 바인딩 + 문자열 암호화",
        "Forge-Bind + --shield=max + 문자열 암호화"
    },
    {
        "Fast native compile for development & testing",
        "Forge-Bind source binding + encrypted strings",
        "Forge-Bind + --shield=max + encrypted strings"
    },
    {
        "高速ネイティブコンパイル（開発・テスト用）",
        "Forge-Bind ソース保護 + 文字列暗号化",
        "Forge-Bind + --shield=max + 文字列暗号化"
    }
};

static const char *ngui_tr(int lang, const char *ko, const char *en, const char *ja) {
    if (lang == NGUI_LANG_KO) return ko;
    if (lang == NGUI_LANG_JA) return ja;
    return en;
}

static int ngui_in_rect(int mx, int my, int x, int y, int w, int h) {
    return mx >= x && mx < x + w && my >= y && my < y + h;
}

static int ngui_in_nrect(int mx, int my, const NguiRect *r) {
    return r->w > 0 && r->h > 0 && ngui_in_rect(mx, my, r->x, r->y, r->w, r->h);
}

static void ngui_add_hit(NguiState *st, int x, int y, int w, int h, int action, int param) {
    if (st->hit_count >= NGUI_MAX_HITS) return;
    NguiHitBox *hb = &st->hits[st->hit_count++];
    hb->x = x; hb->y = y; hb->w = w; hb->h = h;
    hb->action = action; hb->param = param;
}

static void ngui_draw_button(NguiCtx *ctx, NguiState *st, int x, int y, int w, int h,
                             const char *label, const char *font_str,
                             uint32_t bg, uint32_t bg_hov,
                             uint32_t border, uint32_t border_hov,
                             uint32_t txt, int action, int param) {
    int hov = ngui_in_rect(st->mouse_x, st->mouse_y, x, y, w, h);
    ngui_fill_rrect(ctx, x, y, w, h, 4.0, hov ? bg_hov : bg);
    ngui_stroke_rrect(ctx, x, y, w, h, 4.0, 1.0, hov ? border_hov : border);
    ngui_pango_text_centered(ctx, x, y, w, h, label, font_str, txt);
    ngui_add_hit(st, x, y, w, h, action, param);
}

static void ngui_draw_input_box(NguiCtx *ctx, NguiState *st, int x, int y, int w, int h,
                                const char *val, const char *placeholder,
                                const char *font_str, int focus_target) {
    int foc = (st->focus_id == focus_target);
    int hov = ngui_in_rect(st->mouse_x, st->mouse_y, x, y, w, h);
    ngui_card(ctx, x, y, w, h, NG_CODE_BG,
              foc ? NG_CRIMSON : (hov ? NG_BORDER_HOV : NG_BORDER));
    char disp[300];
    if (val[0] || foc) {
        snprintf(disp, sizeof(disp), "%.280s%s", val, foc ? "|" : "");
        ngui_pango_text_vcenter(ctx, x + 10, y, h, disp, font_str, NG_TEXT, w - 18);
    } else if (placeholder && placeholder[0]) {
        ngui_pango_text_vcenter(ctx, x + 10, y, h, placeholder, font_str, NG_MUTED, w - 18);
    }
    ngui_add_hit(st, x, y, w, h, NG_ACT_FOCUS_INPUT, focus_target);
}

static void ngui_draw_checkbox(NguiCtx *ctx, NguiState *st, int x, int y, int w, int h,
                               const char *label, int checked, int opt_id) {
    int hov = ngui_in_rect(st->mouse_x, st->mouse_y, x, y, w, h);
    if (hov) {
        ngui_fill_rrect(ctx, x, y, w, h, 3.0, NG_CARD_HOV);
    }
    int bx = x + 4;
    int by = y + (h - 14) / 2;
    ngui_fill_rrect(ctx, bx, by, 14, 14, 2.5, checked ? NG_CRIMSON : NG_CODE_BG);
    ngui_stroke_rrect(ctx, bx, by, 14, 14, 2.5, 1.0, checked ? NG_CRIMSON : NG_BORDER_HOV);
    if (checked) {
        ngui_pango_text_centered(ctx, bx, by, 14, 14, "v", NG_FONT_MONO_SM, NG_WHITE);
    }
    ngui_pango_text_vcenter(ctx, bx + 20, y, h, label, NG_FONT_MONO_SM,
                            checked ? NG_TEXT : NG_TEXT_SEC, w - 26);
    ngui_add_hit(st, x, y, w, h, NG_ACT_OPT_TOGGLE, opt_id);
}

typedef struct {
    int win_w, win_h;
    int sb_w;
    int mx, mw;
    int pad, pad_y;
    int hdr_h;
    int cx, cw;
    int gap;
    int col_w, rcol_w;
    int lx, rx;
    int top_y, bot_y;
} NguiLayout;

static void ngui_compute_layout(const NguiState *st, NguiLayout *lo) {
    lo->win_w  = st->win_w;
    lo->win_h  = st->win_h;
    lo->sb_w   = (st->win_w < 980) ? 176 : 216;
    lo->mx     = lo->sb_w;
    lo->mw     = st->win_w - lo->sb_w;
    lo->pad    = (lo->mw < 760) ? 14 : 20;
    lo->pad_y  = (st->win_h < 620) ? 14 : lo->pad;
    lo->hdr_h  = (st->win_h < 620) ? 48 : 76;
    lo->cx     = lo->mx + lo->pad;
    lo->cw     = lo->mw - lo->pad * 2;
    lo->gap    = (lo->mw < 760) ? 10 : 12;
    lo->col_w  = (lo->cw - lo->gap) / 2;
    lo->rcol_w = lo->cw - lo->col_w - lo->gap;
    lo->lx     = lo->cx;
    lo->rx     = lo->cx + lo->col_w + lo->gap;
    lo->top_y  = (st->win_h < 620) ? (lo->hdr_h + 8) : 92;
    lo->bot_y  = st->win_h - lo->pad_y;
}

static void ngui_draw_console(NguiCtx *ctx, NguiState *st, int x, int y, int w, int h) {
    int L = ctx->lang;
    st->rect_console.x = x; st->rect_console.y = y;
    st->rect_console.w = w; st->rect_console.h = h;

    int chdr = (h < 100) ? 24 : 30;
    ngui_card(ctx, x, y, w, h, NG_CODE_BG, NG_CODE_BORDER);
    ngui_fill_rrect(ctx, x + 1, y + 1, w - 2, chdr, 3.0, NG_CARD);
    ngui_hline(ctx, x + 1, y + chdr + 1, w - 2, NG_BORDER);

    ngui_pango_text_vcenter(ctx, x + 14, y + 1, chdr,
                            ngui_tr(L, "콘솔 출력", "Console Output", "コンソール出力"),
                            NG_FONT_CARD_H, NG_TEXT, 180);

    const char *st_lbl = st->console_status > 0 ? "OK"
                       : (st->console_status < 0 ? "ERR" : "READY");
    uint32_t st_bg = st->console_status > 0 ? NG_GREEN_TINT
                   : (st->console_status < 0 ? NG_CRIMSON_TINT : NG_CODE_BG);
    uint32_t st_bd = st->console_status > 0 ? NG_GREEN
                   : (st->console_status < 0 ? NG_CRIMSON : NG_BORDER);
    uint32_t st_fg = st->console_status > 0 ? NG_GREEN
                   : (st->console_status < 0 ? NG_CRIMSON : NG_MUTED);
    int bdg_h = (chdr < 28) ? 18 : 20;
    int bdg_y = y + 1 + (chdr - bdg_h) / 2;
    ngui_fill_rrect(ctx, x + w - 72, bdg_y, 58, bdg_h, 3.0, st_bg);
    ngui_stroke_rrect(ctx, x + w - 72, bdg_y, 58, bdg_h, 3.0, 1.0, st_bd);
    ngui_pango_text_centered(ctx, x + w - 72, bdg_y, 58, bdg_h, st_lbl, NG_FONT_BADGE, st_fg);

    int ly = y + chdr + 6;
    if (st->cmd_line[0]) {
        char cl[540];
        snprintf(cl, sizeof(cl), "$ %s", st->cmd_line);
        ngui_pango_text(ctx, x + 14, ly, cl, NG_FONT_MONO_SM, NG_MUTED, w - 28);
        ly += (h < 100) ? 16 : 19;
    }

    int line_h = (h < 100) ? 15 : 17;
    int max_y = y + h - 8;
    const char *p = st->console_out;
    int skip = st->con_scroll;
    while (*p && skip > 0) {
        const char *nl = strchr(p, '\n');
        if (!nl) { p += strlen(p); break; }
        p = nl + 1;
        skip--;
    }
    while (*p && ly + 12 < max_y) {
        const char *nl = strchr(p, '\n');
        int line_len = nl ? (int)(nl - p) : (int)strlen(p);
        char line[256];
        int copy_n = line_len < (int)sizeof(line) - 1 ? line_len : (int)sizeof(line) - 1;
        memcpy(line, p, (size_t)copy_n);
        line[copy_n] = '\0';
        ngui_pango_text(ctx, x + 14, ly, line, NG_FONT_MONO_SM, NG_TEXT, w - 28);
        ly += line_h;
        if (!nl) break;
        p = nl + 1;
    }
}

static void ngui_render_page_header(NguiCtx *ctx, const NguiLayout *lo, int tab) {
    int L = ctx->lang;
    if (lo->win_h < 620) {
        ngui_pango_text(ctx, lo->cx, 6, ngui_page_titles[L][tab], NG_FONT_BRAND, NG_TEXT, lo->cw);
        ngui_pango_text(ctx, lo->cx, 26, ngui_page_subs[L][tab], NG_FONT_SMALL, NG_MUTED, lo->cw);
        ngui_hline(ctx, lo->cx, lo->hdr_h, lo->cw, NG_DIVIDER);
    } else {
        ngui_pango_text(ctx, lo->cx, 18, ngui_page_titles[L][tab], NG_FONT_H1, NG_TEXT, lo->cw);
        ngui_pango_text(ctx, lo->cx, 48, ngui_page_subs[L][tab], NG_FONT_SUB, NG_MUTED, lo->cw);
        ngui_hline(ctx, lo->cx, lo->hdr_h, lo->cw, NG_DIVIDER);
    }
}

/* =========================================================================
 * Tab 0: Workspace (File Browser + Real Code Editor + Build Config + Console)
 * ========================================================================= */

static void ngui_render_tab0(NguiCtx *ctx, NguiState *st, const NguiLayout *lo) {
    int L = ctx->lang;
    ngui_render_page_header(ctx, lo, 0);

    int avail_h = lo->bot_y - lo->top_y;
    int vgap = (lo->win_h < 620) ? 10 : 12;
    int con_h;
    if (lo->win_h < 620) {
        con_h = lo->win_h / 6;
        if (con_h < 76) con_h = 76;
    } else {
        con_h = (avail_h * 25) / 100;
        if (con_h < 120) con_h = 120;
        if (con_h > 220) con_h = 220;
    }
    int pane_h = avail_h - con_h - vgap;
    if (pane_h < 220) {
        pane_h = 220;
        con_h = avail_h - pane_h - vgap;
        if (con_h < 60) con_h = 60;
    }
    int compact_v = (pane_h < 420);
    int phdr_h = compact_v ? 24 : 30;

    /* Responsive 3-pane widths */
    int tree_w = (lo->mw < 760) ? 168 : 200;
    int cfg_w  = (lo->mw < 760) ? 220 : 256;
    int gap    = lo->gap;
    int ed_w   = lo->cw - tree_w - cfg_w - gap * 2;
    if (ed_w < 180) ed_w = 180;

    int tree_x = lo->cx;
    int ed_x   = tree_x + tree_w + gap;
    int cfg_x  = ed_x + ed_w + gap;
    int py     = lo->top_y;

    /* ---- LEFT PANE: Directory & File Browser ---- */
    st->rect_tree.x = tree_x; st->rect_tree.y = py;
    st->rect_tree.w = tree_w; st->rect_tree.h = pane_h;

    ngui_card(ctx, tree_x, py, tree_w, pane_h, NG_CARD, NG_BORDER);
    ngui_fill_rrect(ctx, tree_x + 1, py + 1, tree_w - 2, phdr_h, 3.0, NG_SIDEBAR);
    ngui_hline(ctx, tree_x + 1, py + phdr_h + 1, tree_w - 2, NG_BORDER);

    /* Display basename of cwd */
    const char *cwd_disp = strrchr(st->cwd, '/');
    cwd_disp = (cwd_disp && cwd_disp[1]) ? (cwd_disp + 1) : st->cwd;
    char dir_hdr[160];
    snprintf(dir_hdr, sizeof(dir_hdr), "/%.150s", cwd_disp);
    ngui_pango_text_vcenter(ctx, tree_x + 10, py + 1, phdr_h, dir_hdr, NG_FONT_MONO_SM, NG_TEXT, tree_w - 20);

    /* + New & Refresh buttons */
    int tb_y = py + phdr_h + 6;
    int tb_gap = 6;
    int new_w = (tree_w - 16 - tb_gap) * 58 / 100;
    int ref_w = (tree_w - 16 - tb_gap) - new_w;
    ngui_draw_button(ctx, st, tree_x + 8, tb_y, new_w, 26,
                     ngui_tr(L, "+ 새 파일", "+ New", "+ 新規"), NG_FONT_SMALL,
                     NG_CRIMSON_TINT, NG_CRIMSON, NG_CRIMSON, NG_CRIMSON_HOV, NG_WHITE,
                     NG_ACT_FILE_NEW, 0);
    ngui_draw_button(ctx, st, tree_x + 8 + new_w + tb_gap, tb_y, ref_w, 26,
                     ngui_tr(L, "새로고침", "Refresh", "更新"), NG_FONT_SMALL,
                     NG_CODE_BG, NG_CARD_HOV, NG_BORDER, NG_BORDER_HOV, NG_TEXT_SEC,
                     NG_ACT_FILE_REFRESH, 0);

    int list_y = tb_y + 34;
    int list_h = (py + pane_h - 8) - list_y;
    ngui_card(ctx, tree_x + 8, list_y, tree_w - 16, list_h, NG_CODE_BG, NG_CODE_BORDER);

    int row_h = 26;
    int max_rows = (list_h - 8) / row_h;
    if (max_rows < 1) max_rows = 1;
    if (st->tree_scroll > st->entry_count - max_rows) {
        st->tree_scroll = st->entry_count - max_rows;
    }
    if (st->tree_scroll < 0) st->tree_scroll = 0;

    for (int i = 0; i < max_rows && (st->tree_scroll + i) < st->entry_count; i++) {
        int idx = st->tree_scroll + i;
        const NguiDirEntry *e = &st->entries[idx];
        int ry = list_y + 4 + i * row_h;
        int rx = tree_x + 12;
        int rw = tree_w - 24;
        int is_act = (e->is_dir == 0 && strcmp(e->name, st->active_file) == 0);
        int hov = ngui_in_rect(st->mouse_x, st->mouse_y, rx, ry, rw, row_h - 2);

        if (is_act) {
            ngui_fill_rrect(ctx, rx, ry, rw, row_h - 2, 3.0, NG_CRIMSON_TINT);
            ngui_fill_rect(ctx, rx, ry + 3, 3, row_h - 8, NG_CRIMSON);
        } else if (hov) {
            ngui_fill_rrect(ctx, rx, ry, rw, row_h - 2, 3.0, NG_CARD_HOV);
        }

        char lbl[160];
        uint32_t col = NG_TEXT;
        if (e->is_dir == 2) {
            snprintf(lbl, sizeof(lbl), "%s", ngui_tr(L, "[..] 상위 폴더", "[..] Parent", "[..] 親フォルダ"));
            col = NG_MUTED;
        } else if (e->is_dir == 1) {
            snprintf(lbl, sizeof(lbl), "[DIR] %.120s/", e->name);
            col = NG_AMBER;
        } else {
            snprintf(lbl, sizeof(lbl), "%.127s", e->name);
            col = is_act ? NG_WHITE : NG_TEXT;
        }
        ngui_pango_text_vcenter(ctx, rx + 8, ry, row_h - 2, lbl, NG_FONT_MONO_SM, col, rw - 12);
        ngui_add_hit(st, rx, ry, rw, row_h - 2, NG_ACT_TREE_CLICK, idx);
    }

    /* ---- CENTER PANE: Real Editable Code Editor ---- */
    st->rect_editor.x = ed_x; st->rect_editor.y = py;
    st->rect_editor.w = ed_w; st->rect_editor.h = pane_h;

    int ed_foc = (st->focus_id == NG_FOCUS_EDITOR);
    ngui_card(ctx, ed_x, py, ed_w, pane_h, NG_CODE_BG, ed_foc ? NG_CRIMSON : NG_BORDER);
    ngui_fill_rrect(ctx, ed_x + 1, py + 1, ed_w - 2, phdr_h, 3.0, NG_CARD);
    ngui_hline(ctx, ed_x + 1, py + phdr_h + 1, ed_w - 2, ed_foc ? NG_CRIMSON : NG_BORDER);

    char fname_hdr[280];
    snprintf(fname_hdr, sizeof(fname_hdr), "%s%s",
             st->active_file[0] ? st->active_file : "untitled.jds",
             st->ed_dirty ? " *" : "");
    ngui_pango_text_vcenter(ctx, ed_x + 12, py + 1, phdr_h, fname_hdr, NG_FONT_MONO_SM,
                            st->ed_dirty ? NG_AMBER : NG_TEXT, ed_w - 110);

    int cur_ln = 0, cur_col = 0;
    ngui_ed_get_line_col(st, &cur_ln, &cur_col);
    char pos_lbl[48];
    snprintf(pos_lbl, sizeof(pos_lbl), "Ln %d, Col %d", cur_ln + 1, cur_col + 1);
    ngui_pango_text_vcenter(ctx, ed_x + ed_w - 98, py + 1, phdr_h, pos_lbl, NG_FONT_MONO_SM, NG_MUTED, 90);

    int gut_w = 36;
    int code_x = ed_x + gut_w + 6;
    int code_y = py + phdr_h + 6;
    int code_w = ed_w - gut_w - 12;
    int code_h = pane_h - (phdr_h + 12);
    int line_h = compact_v ? 18 : 20;
    int vis_lines = code_h / line_h;
    if (vis_lines < 1) vis_lines = 1;

    st->ed_code_x = code_x;
    st->ed_code_y = code_y;
    st->ed_line_h = line_h;
    st->ed_vis_lines = vis_lines;
    int m10 = ngui_measure_text_w(ctx, "MMMMMMMMMM", 10, NG_FONT_MONO);
    st->ed_char_w = (m10 > 0) ? ((double)m10 / 10.0) : 8.0;

    /* Gutter separator */
    ngui_fill_rect(ctx, ed_x + gut_w, py + phdr_h + 2, 1, pane_h - phdr_h - 3, NG_CODE_BORDER);

    /* Render visible lines */
    int tot_lines = ngui_ed_total_lines(st);
    if (st->ed_scroll > tot_lines - 1) st->ed_scroll = tot_lines - 1;
    if (st->ed_scroll < 0) st->ed_scroll = 0;

    const char *p = st->ed_buf;
    int ln_idx = 0;
    while (*p && ln_idx < st->ed_scroll) {
        const char *nl = strchr(p, '\n');
        if (!nl) { p += strlen(p); ln_idx++; break; }
        p = nl + 1;
        ln_idx++;
    }

    for (int row = 0; row < vis_lines; row++) {
        int abs_ln = st->ed_scroll + row;
        int ry = code_y + row * line_h;
        if (abs_ln >= tot_lines) break;

        if (abs_ln == cur_ln) {
            ngui_fill_rect(ctx, ed_x + gut_w + 1, ry, ed_w - gut_w - 2, line_h, NG_LINE_HL);
        }

        char lnum[16];
        snprintf(lnum, sizeof(lnum), "%3d", abs_ln + 1);
        ngui_pango_text(ctx, ed_x + 4, ry + 2, lnum, NG_FONT_MONO_SM,
                        (abs_ln == cur_ln) ? NG_TEXT : NG_MUTED, gut_w - 6);

        const char *nl = strchr(p, '\n');
        int llen = nl ? (int)(nl - p) : (int)strlen(p);
        char line_buf[512];
        int cn = llen < (int)sizeof(line_buf) - 1 ? llen : (int)sizeof(line_buf) - 1;
        memcpy(line_buf, p, (size_t)cn);
        line_buf[cn] = '\0';

        ngui_draw_code_line(ctx, code_x, ry + 1, line_buf, code_w);

        /* Draw visible crimson caret on active line */
        if (abs_ln == cur_ln) {
            int cc = cur_col < cn ? cur_col : cn;
            int caret_dx = ngui_measure_text_w(ctx, line_buf, cc, NG_FONT_MONO);
            int cx_px = code_x + caret_dx;
            if (cx_px < ed_x + ed_w - 4) {
                ngui_fill_rect(ctx, cx_px, ry + 1, 2, line_h - 2,
                               ed_foc ? NG_CRIMSON : NG_MUTED);
            }
        }

        if (!nl) break;
        p = nl + 1;
    }

    ngui_add_hit(st, ed_x + 1, py + phdr_h + 2, ed_w - 2, pane_h - phdr_h - 3, NG_ACT_EDITOR_CLICK, 0);

    /* ---- RIGHT PANE: Build & Cross-Compile Configuration ---- */
    ngui_card(ctx, cfg_x, py, cfg_w, pane_h, NG_CARD, NG_BORDER);
    ngui_fill_rrect(ctx, cfg_x + 1, py + 1, cfg_w - 2, phdr_h, 3.0, NG_SIDEBAR);
    ngui_hline(ctx, cfg_x + 1, py + phdr_h + 1, cfg_w - 2, NG_BORDER);
    ngui_pango_text_vcenter(ctx, cfg_x + 12, py + 1, phdr_h,
                            ngui_tr(L, "빌드 설정", "Build Config", "ビルド設定"),
                            NG_FONT_CARD_H, NG_TEXT, cfg_w - 24);

    int ultra_v = (pane_h < 350);
    int ip = compact_v ? 8 : 10;
    int ix = cfg_x + ip;
    int iw = cfg_w - ip * 2;
    int cy = py + phdr_h + (compact_v ? 5 : 8);

    int lbl_h = compact_v ? 14 : 17;
    int tgt_h = ultra_v ? 22 : (compact_v ? 24 : 26);
    int pre_h = ultra_v ? 22 : (compact_v ? 24 : 25);
    int chk_h = ultra_v ? 18 : (compact_v ? 19 : 22);
    int out_h = ultra_v ? 24 : (compact_v ? 26 : 28);
    int sec_gap = compact_v ? 4 : 6;

    /* 5 Real Targets (2 rows) */
    ngui_pango_text(ctx, ix, cy, ngui_tr(L, "빌드 대상", "Target Platform", "ビルド対象"),
                    NG_FONT_SMALL, NG_MUTED, iw);
    cy += lbl_h;
    int tg = 4;
    int tw3 = (iw - tg * 2) / 3;
    for (int i = 0; i < 3; i++) {
        int bx = ix + i * (tw3 + tg);
        int bw = (i == 2) ? (iw - 2 * (tw3 + tg)) : tw3;
        int act = (st->target_idx == i);
        ngui_draw_button(ctx, st, bx, cy, bw, tgt_h, ngui_target_labels[i], NG_FONT_SMALL,
                         act ? NG_CRIMSON_TINT : NG_CODE_BG,
                         act ? NG_CRIMSON_TINT : NG_CARD_HOV,
                         act ? NG_CRIMSON : NG_BORDER,
                         act ? NG_CRIMSON : NG_BORDER_HOV,
                         act ? NG_WHITE : NG_TEXT_SEC,
                         NG_ACT_TARGET, i);
    }
    cy += tgt_h + 4;
    int tw2 = (iw - tg) / 2;
    for (int i = 0; i < 2; i++) {
        int ti = 3 + i;
        int bx = ix + i * (tw2 + tg);
        int bw = (i == 1) ? (iw - tw2 - tg) : tw2;
        int act = (st->target_idx == ti);
        ngui_draw_button(ctx, st, bx, cy, bw, tgt_h, ngui_target_labels[ti], NG_FONT_SMALL,
                         act ? NG_CRIMSON_TINT : NG_CODE_BG,
                         act ? NG_CRIMSON_TINT : NG_CARD_HOV,
                         act ? NG_CRIMSON : NG_BORDER,
                         act ? NG_CRIMSON : NG_BORDER_HOV,
                         act ? NG_WHITE : NG_TEXT_SEC,
                         NG_ACT_TARGET, ti);
    }
    cy += tgt_h + sec_gap;

    /* Quick Security Presets (3 pills) */
    ngui_pango_text(ctx, ix, cy, ngui_tr(L, "보호 수준", "Protection Level", "保護レベル"),
                    NG_FONT_SMALL, NG_MUTED, iw);
    cy += lbl_h;
    for (int i = 0; i < 3; i++) {
        int bx = ix + i * (tw3 + tg);
        int bw = (i == 2) ? (iw - 2 * (tw3 + tg)) : tw3;
        int act = (st->preset_idx == i);
        ngui_draw_button(ctx, st, bx, cy, bw, pre_h, ngui_preset_short[L][i], NG_FONT_SMALL,
                         act ? NG_CRIMSON_TINT : NG_CODE_BG,
                         act ? NG_CRIMSON_TINT : NG_CARD_HOV,
                         act ? NG_CRIMSON : NG_BORDER,
                         act ? NG_CRIMSON : NG_BORDER_HOV,
                         act ? NG_WHITE : NG_TEXT_SEC,
                         NG_ACT_PRESET, i);
    }
    cy += pre_h + sec_gap;

    /* 5 Individual Clickable Checkboxes */
    ngui_draw_checkbox(ctx, st, ix, cy, iw, chk_h, "--print-result", st->opt_print_result, 0); cy += chk_h;
    ngui_draw_checkbox(ctx, st, ix, cy, iw, chk_h, "forge-bind",     st->opt_forge_bind,   1); cy += chk_h;
    ngui_draw_checkbox(ctx, st, ix, cy, iw, chk_h, "--enc-strings",  st->opt_enc_strings,  2); cy += chk_h;
    ngui_draw_checkbox(ctx, st, ix, cy, iw, chk_h, "--shield=max",   st->opt_shield_max,   3); cy += chk_h;
    ngui_draw_checkbox(ctx, st, ix, cy, iw, chk_h, "--fir",          st->opt_fir,          4); cy += chk_h + 3;

    /* Editable Output Path */
    ngui_pango_text(ctx, ix, cy, ngui_tr(L, "출력 경로 (-o)", "Output Path (-o)", "出力パス (-o)"),
                    NG_FONT_SMALL, NG_MUTED, iw);
    cy += lbl_h;
    ngui_draw_input_box(ctx, st, ix, cy, iw, out_h, st->out_path, "./out", NG_FONT_MONO_SM, NG_FOCUS_OUT_PATH);
    cy += out_h + (compact_v ? 5 : 8);

    /* 4 Real Action Buttons: strictly top-down (never overlapping Output Path!) */
    int rem_btn_h = (py + pane_h - ip) - cy;
    int btn_gap = compact_v ? 4 : 6;
    if (rem_btn_h < 52) {
        /* Ultra-short tile: single 4-button row fits cleanly inside remaining height */
        int bh1 = rem_btn_h;
        if (bh1 > 28) bh1 = 28;
        if (bh1 < 22) bh1 = 22;
        int bg4 = 4;
        int bw4 = (iw - bg4 * 3) / 4;
        int bw4_last = iw - (bw4 + bg4) * 3;
        ngui_draw_button(ctx, st, ix, cy, bw4, bh1,
                         ngui_tr(L, "저장", "Save", "保存"), NG_FONT_SMALL,
                         NG_CODE_BG, NG_CARD_HOV, NG_BORDER, NG_BORDER_HOV, NG_TEXT,
                         NG_ACT_ED_SAVE, 0);
        ngui_draw_button(ctx, st, ix + (bw4 + bg4), cy, bw4, bh1,
                         ngui_tr(L, "검사", "Check", "検査"), NG_FONT_SMALL,
                         NG_CODE_BG, NG_CARD_HOV, NG_BORDER, NG_BORDER_HOV, NG_TEXT,
                         NG_ACT_ED_CHECK, 0);
        ngui_draw_button(ctx, st, ix + (bw4 + bg4) * 2, cy, bw4, bh1,
                         ngui_tr(L, "빌드", "Build", "ビルド"), NG_FONT_SMALL,
                         NG_CRIMSON, NG_CRIMSON_HOV, NG_CRIMSON, NG_CRIMSON_HOV, NG_WHITE,
                         NG_ACT_ED_BUILD, 0);
        ngui_draw_button(ctx, st, ix + (bw4 + bg4) * 3, cy, bw4_last, bh1,
                         ngui_tr(L, "실행", "Run", "実行"), NG_FONT_SMALL,
                         NG_GREEN_TINT, NG_GREEN, NG_GREEN, NG_GREEN_HOV, NG_WHITE,
                         NG_ACT_ED_RUN, 0);
    } else {
        int btn_h = compact_v ? 28 : 32;
        if (btn_h * 2 + btn_gap > rem_btn_h) {
            btn_h = (rem_btn_h - btn_gap) / 2;
        }
        int grid_y = py + pane_h - ip - btn_h * 2 - btn_gap;
        if (grid_y < cy) grid_y = cy;
        int bw_half = (iw - btn_gap) / 2;
        int bw_r = iw - bw_half - btn_gap;

        ngui_draw_button(ctx, st, ix, grid_y, bw_half, btn_h,
                         ngui_tr(L, "저장", "Save", "保存"), NG_FONT_BTN,
                         NG_CODE_BG, NG_CARD_HOV, NG_BORDER, NG_BORDER_HOV, NG_TEXT,
                         NG_ACT_ED_SAVE, 0);
        ngui_draw_button(ctx, st, ix + bw_half + btn_gap, grid_y, bw_r, btn_h,
                         ngui_tr(L, "검사", "Check", "検査"), NG_FONT_BTN,
                         NG_CODE_BG, NG_CARD_HOV, NG_BORDER, NG_BORDER_HOV, NG_TEXT,
                         NG_ACT_ED_CHECK, 0);

        int row2_y = grid_y + btn_h + btn_gap;
        ngui_draw_button(ctx, st, ix, row2_y, bw_half, btn_h,
                         ngui_tr(L, "빌드", "Build", "ビルド"), NG_FONT_BTN,
                         NG_CRIMSON, NG_CRIMSON_HOV, NG_CRIMSON, NG_CRIMSON_HOV, NG_WHITE,
                         NG_ACT_ED_BUILD, 0);
        ngui_draw_button(ctx, st, ix + bw_half + btn_gap, row2_y, bw_r, btn_h,
                         ngui_tr(L, "실행", "Run", "実行"), NG_FONT_BTN,
                         NG_GREEN_TINT, NG_GREEN, NG_GREEN, NG_GREEN_HOV, NG_WHITE,
                         NG_ACT_ED_RUN, 0);
    }

    /* ---- BOTTOM PANE: Scrollable Console Output ---- */
    int con_y = py + pane_h + vgap;
    int actual_con_h = lo->bot_y - con_y;
    if (actual_con_h < 60) actual_con_h = 60;
    ngui_draw_console(ctx, st, lo->cx, con_y, lo->cw, actual_con_h);
}

/* =========================================================================
 * Tab 1: Templates & Quick Start
 * ========================================================================= */

static void ngui_draw_preset_cards_compact(NguiCtx *ctx, NguiState *st,
                                           int x, int y, int w, int avail_h) {
    int L = ctx->lang;
    const char *act_lbl = ngui_tr(L, "선택됨", "ACTIVE", "選択中");
    int badge_w = 56;
    int pgap = 6;
    int ch = (avail_h - pgap * 2) / 3;
    if (ch > 60) ch = 60;
    if (ch < 22) ch = 22;
    int one_line = (ch < 46);
    for (int i = 0; i < 3; i++) {
        int cy = y + i * (ch + pgap);
        int active = (st->preset_idx == i);
        int hov = ngui_in_rect(st->mouse_x, st->mouse_y, x, cy, w, ch);
        uint32_t bg = active ? NG_CRIMSON_TINT : (hov ? NG_CARD_HOV : NG_CODE_BG);
        uint32_t bd = active ? NG_CRIMSON : (hov ? NG_BORDER_HOV : NG_BORDER);
        ngui_card(ctx, x, cy, w, ch, bg, bd);
        if (active) {
            ngui_fill_rect(ctx, x, cy + 4, 3, ch - 8, NG_CRIMSON);
        }
        int title_max_w = active ? (w - badge_w - 28) : (w - 24);
        if (title_max_w < 60) title_max_w = 60;
        if (one_line) {
            ngui_pango_text_vcenter(ctx, x + 12, cy, ch, ngui_preset_titles[L][i],
                                    NG_FONT_CARD_H, NG_TEXT, title_max_w);
            if (active) {
                int bx = x + w - badge_w - 10;
                int bh = (ch < 26) ? (ch - 4) : 18;
                int by = cy + (ch - bh) / 2;
                ngui_fill_rrect(ctx, bx, by, badge_w, bh, 3.0, NG_CRIMSON);
                ngui_pango_text_centered(ctx, bx, by, badge_w, bh, act_lbl, NG_FONT_BADGE, NG_WHITE);
            }
        } else {
            int ty = cy + (ch < 52 ? 5 : 8);
            ngui_pango_text(ctx, x + 12, ty, ngui_preset_titles[L][i],
                            NG_FONT_CARD_H, NG_TEXT, title_max_w);
            if (active) {
                int bx = x + w - badge_w - 10;
                ngui_fill_rrect(ctx, bx, ty, badge_w, 18, 3.0, NG_CRIMSON);
                ngui_pango_text_centered(ctx, bx, ty, badge_w, 18, act_lbl, NG_FONT_BADGE, NG_WHITE);
            }
            ngui_pango_text(ctx, x + 12, cy + ch - 21, ngui_preset_descs[L][i],
                            NG_FONT_SMALL, NG_TEXT_SEC, w - 24);
        }
        ngui_add_hit(st, x, cy, w, ch, NG_ACT_PRESET, i);
    }
}

static void ngui_render_tab1(NguiCtx *ctx, NguiState *st, const NguiLayout *lo) {
    int L = ctx->lang;
    ngui_render_page_header(ctx, lo, 1);

    int avail_h = lo->bot_y - lo->top_y;
    int vgap = (lo->win_h < 620) ? 10 : 12;
    int con_h;
    if (lo->win_h < 620) {
        con_h = lo->win_h / 6;
        if (con_h < 76) con_h = 76;
    } else {
        con_h = (avail_h * 25) / 100;
        if (con_h < 120) con_h = 120;
        if (con_h > 220) con_h = 220;
    }
    int card_h = avail_h - con_h - vgap;
    if (lo->win_h >= 620 && card_h > 420) card_h = 420;
    if (card_h < 220) card_h = 220;

    int compact_v = (card_h < 360);
    int ip = compact_v ? 10 : 14;
    int lw = lo->col_w - ip * 2;
    int rw = lo->rcol_w - ip * 2;

    /* Left Card: 4 Real Starter Templates + Syntax-Highlighted Preview */
    ngui_card(ctx, lo->lx, lo->top_y, lo->col_w, card_h, NG_CARD, NG_BORDER);
    ngui_pango_text(ctx, lo->lx + ip, lo->top_y + (compact_v ? 8 : 12),
                    ngui_tr(L, "1. 스타터 템플릿 선택", "1. Starter Templates", "1. テンプレートを選択"),
                    NG_FONT_CARD_H, NG_TEXT, lw);

    int bgap = 6;
    int bw2 = (lw - bgap) / 2;
    int tpl_btn_h = compact_v ? 26 : 30;
    int tpl_y0 = lo->top_y + (compact_v ? 28 : 38);
    int tpl_step = tpl_btn_h + (compact_v ? 5 : 6);
    for (int i = 0; i < 4; i++) {
        int col = i % 2;
        int row = i / 2;
        int bx = lo->lx + ip + col * (bw2 + bgap);
        int by = tpl_y0 + row * tpl_step;
        int cur_w = (col == 1) ? (lw - bw2 - bgap) : bw2;
        int act = (st->tpl_idx == i);
        ngui_draw_button(ctx, st, bx, by, cur_w, tpl_btn_h,
                         ngui_tpl_labels[L][i], NG_FONT_BTN,
                         act ? NG_CRIMSON_TINT : NG_CODE_BG,
                         act ? NG_CRIMSON_TINT : NG_CARD_HOV,
                         act ? NG_CRIMSON : NG_BORDER,
                         act ? NG_CRIMSON : NG_BORDER_HOV,
                         act ? NG_WHITE : NG_TEXT_SEC,
                         NG_ACT_TPL_SELECT, i);
    }

    int code_y = tpl_y0 + tpl_step * 2 + 4;
    int code_h = (lo->top_y + card_h - ip) - code_y;
    if (code_h < 60) code_h = 60;
    ngui_card(ctx, lo->lx + ip, code_y, lw, code_h, NG_CODE_BG, NG_CODE_BORDER);
    ngui_fill_rect(ctx, lo->lx + ip + 34, code_y + 1, 1, code_h - 2, NG_CODE_BORDER);

    const char *p = ngui_tpl_code[st->tpl_idx % 4];
    int line_h = compact_v ? 17 : 20;
    int cy = code_y + (compact_v ? 6 : 10);
    int max_cy = code_y + code_h - line_h - 2;
    int lno = 1;
    while (*p && cy <= max_cy) {
        const char *nl = strchr(p, '\n');
        int len = nl ? (int)(nl - p) : (int)strlen(p);
        char num[16];
        snprintf(num, sizeof(num), "%2d", lno++);
        ngui_pango_text(ctx, lo->lx + ip + 6, cy, num, NG_FONT_MONO_SM, NG_MUTED, 24);
        char line[128];
        int cn = len < (int)sizeof(line) - 1 ? len : (int)sizeof(line) - 1;
        memcpy(line, p, (size_t)cn);
        line[cn] = '\0';
        ngui_draw_code_line(ctx, lo->lx + ip + 42, cy, line, lw - 50);
        cy += line_h;
        if (!nl) break;
        p = nl + 1;
    }

    /* Right Card: New Filename + Presets + Create & Open + Instant Build & Run */
    ngui_card(ctx, lo->rx, lo->top_y, lo->rcol_w, card_h, NG_CARD, NG_BORDER);
    ngui_pango_text(ctx, lo->rx + ip, lo->top_y + (compact_v ? 8 : 12),
                    ngui_tr(L, "2. 새 파일 이름 (작업 폴더에 생성)",
                            "2. New Filename (saved in workspace)",
                            "2. 新規ファイル名（作業フォルダに作成）"),
                    NG_FONT_CARD_H, NG_TEXT, rw);

    int fn_y = lo->top_y + (compact_v ? 28 : 38);
    int fn_h = compact_v ? 28 : 34;
    ngui_draw_input_box(ctx, st, lo->rx + ip, fn_y, rw, fn_h,
                        st->tpl_filename, "my_app.jds", NG_FONT_MONO, NG_FOCUS_TPL_FNAME);

    /* Reserve bottom button area first, then divide exact remaining height across 3 presets */
    int btn_h = compact_v ? 28 : 34;
    int btn_gap = 6;
    int two_btns_h = btn_h * 2 + btn_gap + ip;
    int card_bot = lo->top_y + card_h;
    int btn2_y = card_bot - ip - btn_h;
    int btn1_y = btn2_y - btn_gap - btn_h;

    int presets_top = fn_y + fn_h + 8;
    int avail_p = (card_bot - two_btns_h - 8) - presets_top;
    if (avail_p < 78) avail_p = 78;
    ngui_draw_preset_cards_compact(ctx, st, lo->rx + ip, presets_top, rw, avail_p);

    ngui_draw_button(ctx, st, lo->rx + ip, btn1_y, rw, btn_h,
                     ngui_tr(L, "파일 생성 후 에디터로 열기",
                             "Create & Open in Editor",
                             "作成してエディタで開く"),
                     compact_v ? NG_FONT_BTN : NG_FONT_BTN_LG,
                     NG_CRIMSON, NG_CRIMSON_HOV, NG_CRIMSON, NG_CRIMSON_HOV, NG_WHITE,
                     NG_ACT_TPL_CREATE, 0);
    ngui_draw_button(ctx, st, lo->rx + ip, btn2_y, rw, btn_h,
                     ngui_tr(L, "바로 빌드 & 실행",
                             "Instant Build & Run",
                             "今すぐビルド & 実行"),
                     NG_FONT_BTN,
                     NG_GREEN_TINT, NG_GREEN, NG_GREEN, NG_GREEN_HOV, NG_WHITE,
                     NG_ACT_TPL_QUICK_RUN, 0);

    int con_y = lo->top_y + card_h + vgap;
    int actual_con_h = lo->bot_y - con_y;
    if (actual_con_h < 60) actual_con_h = 60;
    ngui_draw_console(ctx, st, lo->cx, con_y, lo->cw, actual_con_h);
}

/* =========================================================================
 * Tab 2: Live 2FA Approvals + Active Forge Share Seed Rotation
 * ========================================================================= */

static void ngui_render_tab2(NguiCtx *ctx, NguiState *st, const NguiLayout *lo) {
    int L = ctx->lang;
    ngui_render_page_header(ctx, lo, 2);

    int short_v = (lo->win_h < 600);
    int bar_h = short_v ? 34 : 48;
    int bar_in_pad = short_v ? 5 : 8;
    int bar_in_h = bar_h - bar_in_pad * 2;
    int bar_gap = short_v ? 6 : 8;

    /* Top Action Bar: --2fa-discord command + Send Test Request */
    int bar_y = lo->top_y;
    int btn_w = (lo->cw < 720) ? 148 : 172;
    int cmd_w = lo->cw - btn_w - 34;
    if (cmd_w < 160) cmd_w = 160;
    ngui_card(ctx, lo->cx, bar_y, lo->cw, bar_h, NG_CARD, NG_BORDER);
    ngui_card(ctx, lo->cx + 10, bar_y + bar_in_pad, cmd_w, bar_in_h, NG_CODE_BG, NG_CODE_BORDER);
    char flag_txt[160];
    snprintf(flag_txt, sizeof(flag_txt),
             "./judeccaFIR build app.jds --2fa-discord 127.0.0.1:%d", st->port);
    ngui_pango_text_vcenter(ctx, lo->cx + 20, bar_y + bar_in_pad, bar_in_h, flag_txt, NG_FONT_MONO_SM, NG_TEXT_SEC, cmd_w - 18);
    ngui_draw_button(ctx, st, lo->cx + lo->cw - btn_w - 10, bar_y + bar_in_pad, btn_w, bar_in_h,
                     ngui_tr(L, "테스트 요청 보내기", "Send Test Request", "テスト要求を送信"),
                     short_v ? NG_FONT_SMALL : NG_FONT_BTN,
                     NG_CRIMSON, NG_CRIMSON_HOV, NG_CRIMSON, NG_CRIMSON_HOV, NG_WHITE,
                     NG_ACT_2FA_TEST, 0);

    /* Second Bar: Active Forge Share (64-hex) + Regenerate Seed */
    int seed_y = bar_y + bar_h + bar_gap;
    ngui_card(ctx, lo->cx, seed_y, lo->cw, bar_h, NG_CARD, NG_BORDER);
    ngui_card(ctx, lo->cx + 10, seed_y + bar_in_pad, cmd_w, bar_in_h, NG_CODE_BG, NG_CODE_BORDER);
    char seed_snap[72];
    ngui_copy_share(st, seed_snap, sizeof(seed_snap));
    char seed_lbl[160];
    snprintf(seed_lbl, sizeof(seed_lbl), "%s: %s",
             ngui_tr(L, "활성 Forge 시드", "Active Forge Share", "現在の Forge シード"),
             seed_snap);
    fir_2fa_memzero(seed_snap, sizeof(seed_snap));
    ngui_pango_text_vcenter(ctx, lo->cx + 20, seed_y + bar_in_pad, bar_in_h, seed_lbl, NG_FONT_MONO_SM, NG_AMBER, cmd_w - 18);
    fir_2fa_memzero(seed_lbl, sizeof(seed_lbl));
    ngui_draw_button(ctx, st, lo->cx + lo->cw - btn_w - 10, seed_y + bar_in_pad, btn_w, bar_in_h,
                     ngui_tr(L, "새 시드 생성", "Regenerate Seed", "シード再生成"),
                     short_v ? NG_FONT_SMALL : NG_FONT_BTN,
                     NG_CODE_BG, NG_CARD_HOV, NG_BORDER, NG_BORDER_HOV, NG_TEXT,
                     NG_ACT_REGEN_SEED, 0);

    /* Snapshot pending + history under mutex */
    NguiPending pend_snap[NGUI_MAX_PENDING];
    NguiHistory hist_snap[NGUI_MAX_HISTORY];
    int hist_n = 0;
    pthread_mutex_lock(&st->mu);
    ngui_prune_expired_locked(st);
    memcpy(pend_snap, st->pending, sizeof(pend_snap));
    memcpy(hist_snap, st->history, sizeof(hist_snap));
    hist_n = st->history_count;
    pthread_mutex_unlock(&st->mu);

    int pend_y = seed_y + bar_h + (short_v ? 8 : 10);
    int vgap = short_v ? 8 : 12;
    int avail_v = lo->bot_y - pend_y;
    if (avail_v < 148) avail_v = 148;
    int pend_h = ((avail_v - vgap) * 60) / 100;
    int hist_h = avail_v - vgap - pend_h;
    if (hist_h < 70 && avail_v - vgap >= 140) {
        hist_h = 70;
        pend_h = avail_v - vgap - hist_h;
    }
    if (pend_h < 70) pend_h = 70;
    int hist_y = pend_y + pend_h + vgap;

    int tx = lo->cx + 12;
    int tw = lo->cw - 24;
    int c0_x = tx + 10;              int c0_w = (tw * 14) / 100 - 12;
    int c1_x = tx + (tw * 14) / 100; int c1_w = (tw * 26) / 100 - 10;
    int c2_x = tx + (tw * 40) / 100; int c2_w = (tw * 24) / 100 - 10;
    int c3_x = tx + (tw * 64) / 100; int c3_w = (tw * 12) / 100 - 8;
    int c4_x = tx + (tw * 76) / 100; int c4_w = tw - (tw * 76) / 100 - 8;

    int chdr_h = short_v ? 28 : 36;
    int col_h  = short_v ? 20 : 24;
    int col_y  = pend_y + chdr_h + 1;
    int rows_y = col_y + col_h + 4;

    /* Pending Requests Card */
    ngui_card(ctx, lo->cx, pend_y, lo->cw, pend_h, NG_CARD, NG_BORDER);
    ngui_pango_text_vcenter(ctx, lo->cx + 16, pend_y, chdr_h,
                            ngui_tr(L, "대기 중인 승인 요청", "Pending Approval Requests", "承認待ちリクエスト"),
                            NG_FONT_CARD_H, NG_TEXT, lo->cw - 32);
    ngui_hline(ctx, lo->cx + 1, pend_y + chdr_h, lo->cw - 2, NG_BORDER);

    ngui_pango_text_vcenter(ctx, c0_x, col_y, col_h, "ID", NG_FONT_SMALL, NG_MUTED, c0_w);
    ngui_pango_text_vcenter(ctx, c1_x, col_y, col_h, ngui_tr(L, "프로젝트", "PROJECT", "プロジェクト"),
                            NG_FONT_SMALL, NG_MUTED, c1_w);
    ngui_pango_text_vcenter(ctx, c2_x, col_y, col_h, ngui_tr(L, "호스트", "HOST", "ホスト"),
                            NG_FONT_SMALL, NG_MUTED, c2_w);
    ngui_pango_text_vcenter(ctx, c3_x, col_y, col_h, "TTL", NG_FONT_SMALL, NG_MUTED, c3_w);
    ngui_pango_text_vcenter(ctx, c4_x, col_y, col_h, ngui_tr(L, "처리", "ACTION", "操作"),
                            NG_FONT_SMALL, NG_MUTED, c4_w);
    ngui_hline(ctx, lo->cx + 1, col_y + col_h, lo->cw - 2, NG_BORDER);

    time_t now = time(NULL);
    int prow_h = short_v ? 28 : 32;
    int prow_step = prow_h + (short_v ? 4 : 6);
    int max_pend_rows = (pend_y + pend_h - 4 - rows_y) / prow_step;
    if (max_pend_rows < 0) max_pend_rows = 0;
    int ab_gap = 6;
    int ab_w = (c4_w - ab_gap) / 2;
    if (ab_w < 44) ab_w = 44;
    int row = 0;
    for (int i = 0; i < NGUI_MAX_PENDING && row < max_pend_rows; i++) {
        if (!pend_snap[i].used || pend_snap[i].state != 0) continue;
        int ry = rows_y + row * prow_step;
        ngui_card(ctx, tx, ry, tw, prow_h, NG_CODE_BG, NG_CODE_BORDER);
        ngui_pango_text_vcenter(ctx, c0_x, ry, prow_h, pend_snap[i].id, NG_FONT_MONO_SM, NG_TEXT, c0_w);
        ngui_pango_text_vcenter(ctx, c1_x, ry, prow_h, pend_snap[i].project, NG_FONT_MONO_SM, NG_TEXT, c1_w);
        char host_disp[140];
        if (pend_snap[i].peer_ip[0] != '\0') {
            snprintf(host_disp, sizeof(host_disp), "%s (%s)", pend_snap[i].host, pend_snap[i].peer_ip);
        } else {
            snprintf(host_disp, sizeof(host_disp), "%s", pend_snap[i].host);
        }
        ngui_pango_text_vcenter(ctx, c2_x, ry, prow_h, host_disp, NG_FONT_MONO_SM, NG_MUTED, c2_w);

        long left = (long)(pend_snap[i].expires - now);
        if (left < 0) left = 0;
        char ttl_s[32];
        snprintf(ttl_s, sizeof(ttl_s), "%lds", left);
        ngui_pango_text_vcenter(ctx, c3_x, ry, prow_h, ttl_s, NG_FONT_MONO_SM, NG_AMBER, c3_w);

        ngui_draw_button(ctx, st, c4_x, ry + 3, ab_w, prow_h - 6,
                         ngui_tr(L, "승인", "Approve", "承認"), NG_FONT_BADGE,
                         NG_GREEN_TINT, NG_GREEN, NG_GREEN, NG_GREEN_HOV, NG_WHITE,
                         NG_ACT_2FA_APPROVE, i);
        ngui_draw_button(ctx, st, c4_x + ab_w + ab_gap, ry + 3, ab_w, prow_h - 6,
                         ngui_tr(L, "거부", "Deny", "拒否"), NG_FONT_BADGE,
                         NG_CRIMSON_TINT, NG_CRIMSON, NG_CRIMSON, NG_CRIMSON_HOV, NG_WHITE,
                         NG_ACT_2FA_DENY, i);
        row++;
    }
    if (row == 0) {
        int emp_h = (pend_y + pend_h - 4) - rows_y;
        if (emp_h > 14) {
            ngui_pango_text_centered(ctx, lo->cx + 16, rows_y, lo->cw - 32, emp_h,
                                     ngui_tr(L, "대기 중인 승인 요청이 없습니다. '테스트 요청 보내기'로 바로 확인해 보세요.",
                                             "No pending requests. Click 'Send Test Request' or build with --2fa-discord.",
                                             "承認待ちのリクエストはありません。「テスト要求を送信」で動作を確認できます。"),
                                     short_v ? NG_FONT_SMALL : NG_FONT_BODY, NG_MUTED);
        }
    }

    /* Recent History Card */
    ngui_card(ctx, lo->cx, hist_y, lo->cw, hist_h, NG_CARD, NG_BORDER);
    ngui_pango_text_vcenter(ctx, lo->cx + 16, hist_y, chdr_h,
                            ngui_tr(L, "최근 승인 기록", "Recent History", "最近の承認履歴"),
                            NG_FONT_CARD_H, NG_TEXT, lo->cw - 32);
    ngui_hline(ctx, lo->cx + 1, hist_y + chdr_h, lo->cw - 2, NG_BORDER);

    int hbody_y = hist_y + chdr_h + 4;
    int hbody_h = (hist_y + hist_h - 4) - hbody_y;
    if (hist_n == 0) {
        if (hbody_h > 14) {
            ngui_pango_text_centered(ctx, lo->cx + 16, hbody_y, lo->cw - 32, hbody_h,
                                     ngui_tr(L, "아직 처리된 승인 기록이 없습니다.",
                                             "No approval history yet.",
                                             "承認履歴はまだありません。"),
                                     short_v ? NG_FONT_SMALL : NG_FONT_SUB, NG_MUTED);
        }
    } else {
        int h0_x = tx + 6;               int h0_w = (tw * 12) / 100 - 8;
        int h1_x = tx + (tw * 12) / 100; int h1_w = (tw * 16) / 100 - 8;
        int h2_x = tx + (tw * 28) / 100; int h2_w = (tw * 32) / 100 - 8;
        int h3_x = tx + (tw * 60) / 100; int h3_w = (tw * 22) / 100 - 8;
        int h4_x = tx + (tw * 82) / 100; int h4_w = tw - (tw * 82) / 100 - 8;
        int hrow_h = short_v ? 19 : 22;
        int max_hist = hbody_h / hrow_h;
        if (max_hist < 0) max_hist = 0;
        int show = hist_n < max_hist ? hist_n : max_hist;
        for (int i = 0; i < show; i++) {
            int hy = hbody_y + i * hrow_h;
            struct tm tmv;
            localtime_r(&hist_snap[i].ts, &tmv);
            char ts_s[16];
            snprintf(ts_s, sizeof(ts_s), "%02d:%02d:%02d",
                     tmv.tm_hour, tmv.tm_min, tmv.tm_sec);
            ngui_pango_text_vcenter(ctx, h0_x, hy, hrow_h - 2, ts_s, NG_FONT_MONO_SM, NG_MUTED, h0_w);
            ngui_pango_text_vcenter(ctx, h1_x, hy, hrow_h - 2, hist_snap[i].id, NG_FONT_MONO_SM, NG_TEXT, h1_w);
            ngui_pango_text_vcenter(ctx, h2_x, hy, hrow_h - 2, hist_snap[i].project, NG_FONT_MONO_SM, NG_TEXT, h2_w);
            ngui_pango_text_vcenter(ctx, h3_x, hy, hrow_h - 2, hist_snap[i].host, NG_FONT_MONO_SM, NG_MUTED, h3_w);
            uint32_t acol = strcmp(hist_snap[i].action, "APPROVED") == 0 ? NG_GREEN
                          : (strcmp(hist_snap[i].action, "DENIED") == 0 ? NG_CRIMSON : NG_MUTED);
            ngui_pango_text_vcenter(ctx, h4_x, hy, hrow_h - 2, hist_snap[i].action, NG_FONT_BADGE, acol, h4_w);
        }
    }
}

/* =========================================================================
 * Tab 3: OTP Vault & QR + Editable Path/Label/PIN + 6-Digit TOTP Tester
 * ========================================================================= */

static void ngui_render_tab3(NguiCtx *ctx, NguiState *st, const NguiLayout *lo) {
    int L = ctx->lang;
    ngui_render_page_header(ctx, lo, 3);

    int card_h = lo->bot_y - lo->top_y;
    if (card_h < 240) card_h = 240;
    int short_v = (lo->win_h < 600);
    int ip = short_v ? 10 : 14;
    int lw = lo->col_w - ip * 2;
    int rw = lo->rcol_w - ip * 2;

    /* ---- LEFT CARD: Guide + Vault Path + Label + PIN + Generate + Status ---- */
    ngui_card(ctx, lo->lx, lo->top_y, lo->col_w, card_h, NG_CARD, NG_BORDER);

    int cy = lo->top_y + ip;
    if (short_v) {
        /* Compact 1-line guide banner (32px) */
        ngui_card(ctx, lo->lx + ip, cy, lw, 32, NG_CODE_BG, NG_CODE_BORDER);
        ngui_fill_rect(ctx, lo->lx + ip, cy + 4, 3, 24, NG_CRIMSON);
        ngui_pango_text_vcenter(ctx, lo->lx + ip + 12, cy, 32,
                                ngui_tr(L, "1. 키 생성  |  2. 오른쪽 QR 스캔  |  3. 6자리 OTP 검증",
                                        "1. Generate Key  |  2. Scan QR  |  3. Verify 6-digit OTP",
                                        "1. 鍵を生成  |  2. QR スキャン  |  3. 6桁 OTP 検証"),
                                NG_FONT_SMALL, NG_TEXT_SEC, lw - 18);
        cy += 40;
    } else {
        ngui_card(ctx, lo->lx + ip, cy, lw, 92, NG_CODE_BG, NG_CODE_BORDER);
        ngui_fill_rect(ctx, lo->lx + ip, cy + 4, 3, 84, NG_CRIMSON);
        ngui_pango_text(ctx, lo->lx + ip + 14, cy + 8,
                        ngui_tr(L, "OTP 2단계 인증 설정", "OTP 2FA Setup", "OTP 2段階認証の設定"),
                        NG_FONT_CARD_H, NG_TEXT, lw - 22);
        ngui_pango_text(ctx, lo->lx + ip + 14, cy + 30,
                        ngui_tr(L, "1. 경로·라벨·PIN을 입력하고 'OTP 키 & QR 생성' 클릭",
                                "1. Set path, label, and PIN, then click Generate OTP Key & QR",
                                "1. パス・ラベル・PIN を入力し「OTP 鍵 & QR を生成」をクリック"),
                        NG_FONT_SMALL, NG_TEXT_SEC, lw - 22);
        ngui_pango_text(ctx, lo->lx + ip + 14, cy + 49,
                        ngui_tr(L, "2. Google Authenticator·Authy 앱으로 오른쪽 QR 스캔",
                                "2. Scan the QR code on the right with your Authenticator app",
                                "2. 認証アプリ（Google / Authy 等）で右側の QR をスキャン"),
                        NG_FONT_SMALL, NG_TEXT_SEC, lw - 22);
        ngui_pango_text(ctx, lo->lx + ip + 14, cy + 68,
                        ngui_tr(L, "3. 앱에 표시된 6자리 OTP 코드를 입력해 즉시 검증",
                                "3. Enter the 6-digit code from the app to verify",
                                "3. アプリの 6 桁コードを入力してすぐに検証できます"),
                        NG_FONT_SMALL, NG_TEXT_SEC, lw - 22);
        cy += 104;
    }

    int lbl_h = short_v ? 15 : 18;
    int inp_h = short_v ? 28 : 34;
    int inp_gap = short_v ? 8 : 10;

    /* Editable Key File Path */
    ngui_pango_text(ctx, lo->lx + ip, cy,
                    ngui_tr(L, "키 파일 경로", "Key File Path", "鍵ファイルパス"),
                    NG_FONT_SMALL, NG_TEXT, lw);
    cy += lbl_h;
    ngui_draw_input_box(ctx, st, lo->lx + ip, cy, lw, inp_h,
                        st->vault_path, "./judecca.vault", NG_FONT_MONO, NG_FOCUS_VAULT_PATH);
    cy += inp_h + inp_gap;

    /* Editable Label + PIN side-by-side */
    int half_g = 10;
    int half_w = (lw - half_g) / 2;
    int half_r = lw - half_w - half_g;
    ngui_pango_text(ctx, lo->lx + ip, cy,
                    ngui_tr(L, "라벨", "Label", "ラベル"),
                    NG_FONT_SMALL, NG_TEXT, half_w);
    ngui_pango_text(ctx, lo->lx + ip + half_w + half_g, cy,
                    ngui_tr(L, "암호 PIN", "PIN", "PIN コード"),
                    NG_FONT_SMALL, NG_TEXT, half_r);
    cy += lbl_h;
    ngui_draw_input_box(ctx, st, lo->lx + ip, cy, half_w, inp_h,
                        st->vault_label, "judecca-prod", NG_FONT_MONO, NG_FOCUS_VAULT_LABEL);
    {
        char masked_pin[40];
        size_t plen = strlen(st->pin);
        if (plen >= sizeof(masked_pin)) plen = sizeof(masked_pin) - 1;
        memset(masked_pin, '*', plen);
        masked_pin[plen] = '\0';
        ngui_draw_input_box(ctx, st, lo->lx + ip + half_w + half_g, cy, half_r, inp_h,
                            masked_pin, "****", NG_FONT_MONO, NG_FOCUS_VAULT_PIN);
        fir_2fa_memzero(masked_pin, sizeof(masked_pin));
    }
    cy += inp_h + (short_v ? 10 : 12);

    /* Generate Button */
    int gen_h = short_v ? 34 : 42;
    ngui_draw_button(ctx, st, lo->lx + ip, cy, lw, gen_h,
                     ngui_tr(L, "OTP 키 & QR 생성",
                             "Generate OTP Key & QR",
                             "OTP 鍵 & QR を生成"),
                     short_v ? NG_FONT_BTN : NG_FONT_BTN_LG,
                     NG_CRIMSON, NG_CRIMSON_HOV, NG_CRIMSON, NG_CRIMSON_HOV, NG_WHITE,
                     NG_ACT_VAULT_GEN, 0);
    cy += gen_h + (short_v ? 10 : 12);

    /* Status Box stretches strictly to bottom of Left Card */
    int st_h = (lo->top_y + card_h - ip) - cy;
    if (st_h >= 44) {
        int st_hdr = short_v ? 24 : 32;
        ngui_card(ctx, lo->lx + ip, cy, lw, st_h, NG_CODE_BG, NG_CODE_BORDER);
        ngui_pango_text_vcenter(ctx, lo->lx + ip + 12, cy, st_hdr,
                                ngui_tr(L, "인증 키 상태", "KEY STATUS", "認証鍵の状態"),
                                NG_FONT_SMALL, NG_MUTED, lw - 24);
        ngui_hline(ctx, lo->lx + ip + 1, cy + st_hdr, lw - 2, NG_CODE_BORDER);
        uint32_t scol = st->vault_ok > 0 ? NG_GREEN : (st->vault_ok < 0 ? NG_CRIMSON : NG_TEXT_SEC);
        const char *msg = st->vault_status[0]
            ? st->vault_status
            : ngui_tr(L, "준비 완료 — 'OTP 키 & QR 생성'을 눌러 인증 키를 만드세요.",
                      "Ready — click 'Generate OTP Key & QR' to initialize.",
                      "準備完了 —「OTP 鍵 & QR を生成」を押して作成してください。");
        ngui_pango_text_wrap(ctx, lo->lx + ip + 12, cy + st_hdr + 6, lw - 24, st_h - st_hdr - 12,
                             msg, NG_FONT_MONO_SM, scol);
    }

    /* ---- RIGHT CARD: QR Code + 6-Digit OTP Verifier + OTPAUTH URI ---- */
    ngui_card(ctx, lo->rx, lo->top_y, lo->rcol_w, card_h, NG_CARD, NG_BORDER);
    ngui_pango_text(ctx, lo->rx + ip, lo->top_y + (short_v ? 8 : 14),
                    ngui_tr(L, "인증 앱 QR 코드 (ISO/IEC 18004)",
                            "Authenticator QR Code (ISO/IEC 18004)",
                            "認証アプリ用 QR コード (ISO/IEC 18004)"),
                    NG_FONT_CARD_H, NG_TEXT, rw);

    /* Reserve bottom OTPAUTH URI + Verify TOTP Code first */
    int uri_h = short_v ? 48 : 96;
    int otp_h = short_v ? 58 : 84;
    int box_gap = short_v ? 6 : 10;
    int uri_y = lo->top_y + card_h - ip - uri_h;
    int otp_y = uri_y - box_gap - otp_h;

    int qr_top = lo->top_y + (short_v ? 30 : 42);
    int qr_avail_h = (otp_y - (short_v ? 8 : 10)) - qr_top;
    int qr_avail_w = lo->rcol_w - 36;
    int qbox_s = qr_avail_w < qr_avail_h ? qr_avail_w : qr_avail_h;
    if (qbox_s < 48) qbox_s = 48;
    if (qbox_s > qr_avail_h && qr_avail_h > 0) qbox_s = qr_avail_h;
    int qbox_x = lo->rx + (lo->rcol_w - qbox_s) / 2;
    int qbox_y = qr_top + (qr_avail_h - qbox_s) / 2;

    if (st->qr.size <= 0) {
        ngui_card(ctx, qbox_x, qbox_y, qbox_s, qbox_s, NG_CODE_BG, NG_CODE_BORDER);
        ngui_pango_text_centered(ctx, qbox_x + 8, qbox_y, qbox_s - 16, qbox_s,
                                 ngui_tr(L, "키를 생성하면 QR이 표시됩니다",
                                         "Generate a key to display QR",
                                         "鍵を生成すると QR を表示"),
                                 short_v ? NG_FONT_SMALL : NG_FONT_SUB, NG_MUTED);
    } else {
        int qsz = st->qr.size;
        int total_mod = qsz + 8;
        int mod_px = qbox_s / total_mod;
        if (mod_px < 1) mod_px = 1;
        int draw_s = total_mod * mod_px;
        int ox = qbox_x + (qbox_s - draw_s) / 2;
        int oy = qbox_y + (qbox_s - draw_s) / 2;
        ngui_fill_rect(ctx, ox, oy, draw_s, draw_s, NG_WHITE);
        for (int my = 0; my < qsz; my++) {
            for (int mx = 0; mx < qsz; mx++) {
                if (st->qr.modules[my * qsz + mx]) {
                    ngui_fill_rect(ctx, ox + (mx + 4) * mod_px, oy + (my + 4) * mod_px,
                                   mod_px, mod_px, NG_BLACK);
                }
            }
        }
    }

    /* 6-Digit OTP Test Box */
    ngui_card(ctx, lo->rx + ip, otp_y, rw, otp_h, NG_CODE_BG, NG_CODE_BORDER);
    ngui_pango_text(ctx, lo->rx + ip + 10, otp_y + (short_v ? 5 : 8),
                    ngui_tr(L, "6자리 OTP 코드 검증",
                            "Verify 6-Digit OTP",
                            "6桁 OTP コード検証"),
                    NG_FONT_SMALL, NG_TEXT, rw - 130);

    if (st->otp_verify_state != 0) {
        int ok = (st->otp_verify_state > 0);
        const char *fallback_lbl = ok ? ngui_tr(L, "인증 성공", "VALID", "認証成功")
                                      : ngui_tr(L, "코드 불일치", "INVALID", "不一致");
        const char *vlbl = st->otp_verify_msg[0] ? st->otp_verify_msg : fallback_lbl;
        int bw = (strlen(vlbl) > 10) ? 184 : 114;
        if (bw > rw - 140) bw = rw - 140;
        if (bw < 90) bw = 90;
        int bx = lo->rx + ip + rw - bw - 10;
        int bh = short_v ? 17 : 20;
        ngui_fill_rrect(ctx, bx, otp_y + 4, bw, bh, 3.0, ok ? NG_GREEN_TINT : NG_CRIMSON_TINT);
        ngui_stroke_rrect(ctx, bx, otp_y + 4, bw, bh, 3.0, 1.0, ok ? NG_GREEN : NG_CRIMSON);
        ngui_pango_text_centered(ctx, bx, otp_y + 4, bw, bh, vlbl, NG_FONT_BADGE,
                                 ok ? NG_GREEN : NG_CRIMSON);
    }

    int vbtn_w = 88;
    int obox_w = rw - vbtn_w - 28;
    if (obox_w < 100) obox_w = 100;
    int oinp_y = otp_y + (short_v ? 24 : 34);
    int oinp_h = short_v ? 28 : 36;
    ngui_draw_input_box(ctx, st, lo->rx + ip + 10, oinp_y, obox_w, oinp_h,
                        st->otp_code,
                        ngui_tr(L, "6자리 코드 입력", "6-digit code", "6桁コード"),
                        short_v ? NG_FONT_MONO : NG_FONT_MONO_LG, NG_FOCUS_OTP_CODE);
    ngui_draw_button(ctx, st, lo->rx + ip + rw - vbtn_w - 10, oinp_y, vbtn_w, oinp_h,
                     ngui_tr(L, "검증", "Verify", "検証"), NG_FONT_BTN,
                     NG_GREEN_TINT, NG_GREEN, NG_GREEN, NG_GREEN_HOV, NG_WHITE,
                     NG_ACT_OTP_VERIFY, 0);

    /* OTPAUTH URI Box */
    int uhdr = short_v ? 20 : 28;
    ngui_card(ctx, lo->rx + ip, uri_y, rw, uri_h, NG_CODE_BG, NG_CODE_BORDER);
    ngui_pango_text_vcenter(ctx, lo->rx + ip + 10, uri_y, uhdr, "OTPAUTH URI", NG_FONT_SMALL, NG_MUTED, rw - 20);
    ngui_hline(ctx, lo->rx + ip + 1, uri_y + uhdr, rw - 2, NG_CODE_BORDER);
    if (st->otp_uri[0]) {
        ngui_pango_text_wrap(ctx, lo->rx + ip + 10, uri_y + uhdr + 3, rw - 20, uri_h - uhdr - 6,
                             st->otp_uri, NG_FONT_MONO_SM, NG_TEXT);
    } else {
        ngui_pango_text_vcenter(ctx, lo->rx + ip + 10, uri_y + uhdr, uri_h - uhdr,
                                ngui_tr(L, "(아직 생성되지 않음)", "(not generated yet)", "(未生成)"),
                                NG_FONT_MONO_SM, NG_MUTED, rw - 20);
    }
}

/* =========================================================================
 * Sidebar & Frame Compositor
 * ========================================================================= */

static void ngui_render_sidebar(NguiCtx *ctx, NguiState *st, const NguiLayout *lo, int pend_cnt) {
    int L = ctx->lang;
    int sb_w = lo->sb_w;
    int win_h = lo->win_h;
    int compact = (sb_w < 200);
    int nav_x = compact ? 8 : 12;
    int nav_w = sb_w - nav_x * 2;

    ngui_fill_rect(ctx, 0, 0, sb_w, win_h, NG_SIDEBAR);
    ngui_fill_rect(ctx, sb_w, 0, 1, win_h, NG_DIVIDER);

    int short_sb = (win_h < 560);
    int div_y = short_sb ? 60 : 76;
    if (compact) {
        ngui_draw_hex_emblem(ctx, 26.0, short_sb ? 32.0 : 42.0, short_sb ? 12.0 : 14.0);
        ngui_pango_text(ctx, 46, short_sb ? 14 : 25, "JUDECCA FIR", NG_FONT_BRAND, NG_TEXT, sb_w - 52);
        ngui_pango_text(ctx, 46, short_sb ? 34 : 46, "v1.4.15 · Studio", NG_FONT_SMALL, NG_MUTED, sb_w - 52);
    } else {
        ngui_draw_hex_emblem(ctx, 34.0, short_sb ? 32.0 : 42.0, short_sb ? 14.0 : 17.0);
        ngui_pango_text(ctx, 60, short_sb ? 14 : 24, "JUDECCA FIR", NG_FONT_BRAND, NG_TEXT, sb_w - 70);
        ngui_pango_text(ctx, 60, short_sb ? 34 : 46, "v1.4.15 · Native Studio", NG_FONT_SMALL, NG_MUTED, sb_w - 70);
    }
    ngui_hline(ctx, nav_x, div_y, nav_w, NG_DIVIDER);

    static const char *nums[4] = { "01", "02", "03", "04" };
    int num_x = nav_x + (compact ? 8 : 12);
    int lbl_x = nav_x + (compact ? 30 : 38);
    int nav_y0 = short_sb ? (div_y + 10) : 92;
    int rh = short_sb ? 36 : 42;
    int rstep = short_sb ? 42 : 50;
    for (int i = 0; i < 4; i++) {
        int ry = nav_y0 + i * rstep;
        int act = (st->tab == i);
        int hov = ngui_in_rect(st->mouse_x, st->mouse_y, nav_x, ry, nav_w, rh);

        if (act) {
            ngui_card(ctx, nav_x, ry, nav_w, rh, NG_CRIMSON_TINT, NG_CRIMSON);
            ngui_fill_rect(ctx, nav_x, ry + 5, 3, rh - 10, NG_CRIMSON);
        } else if (hov) {
            ngui_card(ctx, nav_x, ry, nav_w, rh, NG_CARD, NG_BORDER);
        }

        ngui_pango_text_vcenter(ctx, num_x, ry, rh, nums[i], NG_FONT_MONO_SM,
                                act ? NG_CRIMSON : NG_MUTED, 22);
        int has_badge = (i == 2 && pend_cnt > 0);
        int label_max_w = nav_w - (lbl_x - nav_x) - (has_badge ? 32 : 6);
        ngui_pango_text_vcenter(ctx, lbl_x, ry, rh, ngui_nav_labels[L][i], NG_FONT_NAV,
                                act ? NG_TEXT : (hov ? NG_TEXT : NG_TEXT_SEC), label_max_w);

        if (has_badge) {
            char cnt_s[16];
            snprintf(cnt_s, sizeof(cnt_s), "%d", pend_cnt);
            int bx = nav_x + nav_w - 28;
            int by = ry + (rh - 20) / 2;
            ngui_fill_rrect(ctx, bx, by, 22, 20, 3.0, NG_CRIMSON);
            ngui_pango_text_centered(ctx, bx, by, 22, 20, cnt_s, NG_FONT_BADGE, NG_WHITE);
        }
        ngui_add_hit(st, nav_x, ry, nav_w, rh, NG_ACT_TAB, i);
    }

    int st_card_h = short_sb ? 34 : 40;
    int lang_h = short_sb ? 28 : 32;
    int lang_gap = short_sb ? 8 : 10;
    int status_y = win_h - (short_sb ? 14 : 22) - lang_h - lang_gap - st_card_h;
    ngui_hline(ctx, nav_x, status_y - (short_sb ? 8 : 12), nav_w, NG_DIVIDER);

    ngui_card(ctx, nav_x, status_y, nav_w, st_card_h, NG_CARD, NG_BORDER);
    ngui_fill_rect(ctx, nav_x + 10, status_y + (st_card_h - 8) / 2, 8, 8, st->server_online ? NG_GREEN : NG_CRIMSON);
    char status_s[48];
    snprintf(status_s, sizeof(status_s), "2FA :%d %s",
             st->port, st->server_online ? "ONLINE" : "OFFLINE");
    ngui_pango_text_vcenter(ctx, nav_x + 24, status_y, st_card_h, status_s, NG_FONT_MONO_SM,
                            st->server_online ? NG_GREEN : NG_CRIMSON, nav_w - 28);

    static const char *lang_codes[3] = { "KO", "EN", "JA" };
    int lgap = 5;
    int lw = (nav_w - lgap * 2) / 3;
    int lang_y = status_y + st_card_h + lang_gap;
    for (int i = 0; i < 3; i++) {
        int lx = nav_x + i * (lw + lgap);
        int cur_w = (i == 2) ? (nav_w - 2 * (lw + lgap)) : lw;
        int act = (st->lang == i);
        ngui_draw_button(ctx, st, lx, lang_y, cur_w, lang_h,
                         lang_codes[i], act ? NG_FONT_BADGE : NG_FONT_SMALL,
                         act ? NG_CRIMSON_TINT : NG_CARD,
                         act ? NG_CRIMSON_TINT : NG_CARD_HOV,
                         act ? NG_CRIMSON : NG_BORDER,
                         act ? NG_CRIMSON : NG_BORDER_HOV,
                         act ? NG_TEXT : NG_MUTED,
                         NG_ACT_LANG, i);
    }
}

static void ngui_render_frame(uint32_t *fb, NguiState *st) {
    st->hit_count = 0;
    memset(&st->rect_tree, 0, sizeof(st->rect_tree));
    memset(&st->rect_editor, 0, sizeof(st->rect_editor));
    memset(&st->rect_console, 0, sizeof(st->rect_console));

    NguiLayout lo;
    ngui_compute_layout(st, &lo);

    NguiCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.fb = fb;
    ctx.w = st->win_w;
    ctx.h = st->win_h;
    ctx.lang = st->has_cairo ? st->lang : NGUI_LANG_EN;

    ngui_cairo_surface_t *surf = NULL;
    if (st->has_cairo) {
        ctx.c = &st->cairo;
        surf = ctx.c->cairo_image_surface_create_for_data(
            (unsigned char *)fb, NGUI_CAIRO_FORMAT_ARGB32, st->win_w, st->win_h, st->win_w * 4);
        if (surf) {
            ctx.cr = ctx.c->cairo_create(surf);
        }
    }

    ngui_fill_rect(&ctx, 0, 0, st->win_w, st->win_h, NG_BG);

    int pend_cnt = 0;
    pthread_mutex_lock(&st->mu);
    for (int i = 0; i < NGUI_MAX_PENDING; i++) {
        if (st->pending[i].used && st->pending[i].state == 0) pend_cnt++;
    }
    pthread_mutex_unlock(&st->mu);

    ngui_render_sidebar(&ctx, st, &lo, pend_cnt);

    switch (st->tab) {
        case 0: ngui_render_tab0(&ctx, st, &lo); break;
        case 1: ngui_render_tab1(&ctx, st, &lo); break;
        case 2: ngui_render_tab2(&ctx, st, &lo); break;
        case 3: ngui_render_tab3(&ctx, st, &lo); break;
        default: ngui_render_tab0(&ctx, st, &lo); break;
    }

    if (ctx.cr) ctx.c->cairo_destroy(ctx.cr);
    if (surf) {
        ctx.c->cairo_surface_flush(surf);
        ctx.c->cairo_surface_destroy(surf);
    }
}

/* =========================================================================
 * 9c. Click, Wheel & Keyboard Event Handlers
 * ========================================================================= */

static void ngui_handle_wheel(NguiState *st, int mx, int my, int dir) {
    /* dir: -1 = up, +1 = down */
    if (ngui_in_nrect(mx, my, &st->rect_editor)) {
        st->ed_scroll += dir * 3;
        int max_s = ngui_ed_total_lines(st) - 1;
        if (st->ed_scroll > max_s) st->ed_scroll = max_s;
        if (st->ed_scroll < 0) st->ed_scroll = 0;
        ngui_mark_dirty(st);
    } else if (ngui_in_nrect(mx, my, &st->rect_tree)) {
        st->tree_scroll += dir * 2;
        if (st->tree_scroll < 0) st->tree_scroll = 0;
        ngui_mark_dirty(st);
    } else if (ngui_in_nrect(mx, my, &st->rect_console)) {
        st->con_scroll += dir * 3;
        if (st->con_scroll < 0) st->con_scroll = 0;
        ngui_mark_dirty(st);
    }
}

static void ngui_handle_click(NguiState *st, int mx, int my) {
    st->focus_id = NG_FOCUS_NONE;
    for (int i = st->hit_count - 1; i >= 0; i--) {
        NguiHitBox *hb = &st->hits[i];
        if (!ngui_in_rect(mx, my, hb->x, hb->y, hb->w, hb->h)) continue;
        switch (hb->action) {
            case NG_ACT_TAB:
                st->tab = hb->param;
                if (st->tab == 0) ngui_scan_files(st);
                break;
            case NG_ACT_LANG:
                if (hb->param >= 0 && hb->param <= 2) st->lang = hb->param;
                break;
            case NG_ACT_TREE_CLICK: {
                int idx = hb->param;
                if (idx >= 0 && idx < st->entry_count) {
                    NguiDirEntry e = st->entries[idx];
                    if (e.is_dir == 2) {
                        if (chdir("..") == 0) {
                            st->tree_scroll = 0;
                            ngui_scan_files(st);
                        }
                    } else if (e.is_dir == 1) {
                        if (chdir(e.name) == 0) {
                            st->tree_scroll = 0;
                            ngui_scan_files(st);
                        }
                    } else {
                        ngui_ed_load_file(st, e.name);
                        st->focus_id = NG_FOCUS_EDITOR;
                    }
                }
                break;
            }
            case NG_ACT_FILE_NEW:
                ngui_action_new_file(st);
                break;
            case NG_ACT_FILE_REFRESH:
                ngui_scan_files(st);
                break;
            case NG_ACT_EDITOR_CLICK: {
                st->focus_id = NG_FOCUS_EDITOR;
                int lh = st->ed_line_h > 0 ? st->ed_line_h : 20;
                double cw = st->ed_char_w > 1.0 ? st->ed_char_w : 8.0;
                int ln = st->ed_scroll + (my - st->ed_code_y) / lh;
                int col = (int)(((double)(mx - st->ed_code_x) + cw * 0.5) / cw);
                if (col < 0) col = 0;
                ngui_ed_set_line_col(st, ln, col);
                break;
            }
            case NG_ACT_TARGET:
                if (hb->param >= 0 && hb->param < 5) {
                    st->target_idx = hb->param;
                    ngui_set_target_ext(st);
                    st->build_dirty = 1;
                }
                break;
            case NG_ACT_PRESET:
                if (hb->param >= 0 && hb->param < 3) {
                    ngui_apply_preset(st, hb->param);
                }
                break;
            case NG_ACT_OPT_TOGGLE:
                switch (hb->param) {
                    case 0: st->opt_print_result = !st->opt_print_result; break;
                    case 1: st->opt_forge_bind   = !st->opt_forge_bind;   break;
                    case 2: st->opt_enc_strings  = !st->opt_enc_strings;  break;
                    case 3: st->opt_shield_max   = !st->opt_shield_max;   break;
                    case 4: st->opt_fir          = !st->opt_fir;          break;
                    default: break;
                }
                st->build_dirty = 1;
                break;
            case NG_ACT_FOCUS_INPUT:
                st->focus_id = hb->param;
                break;
            case NG_ACT_ED_SAVE:
                (void)ngui_ed_save_file(st);
                break;
            case NG_ACT_ED_CHECK:
                ngui_action_check(st);
                break;
            case NG_ACT_ED_BUILD:
                ngui_action_ed_build(st, 0);
                break;
            case NG_ACT_ED_RUN:
                ngui_action_ed_run(st);
                break;
            case NG_ACT_TPL_SELECT:
                if (hb->param >= 0 && hb->param < 4) {
                    st->tpl_idx = hb->param;
                    snprintf(st->tpl_filename, sizeof(st->tpl_filename), "%s",
                             ngui_tpl_def_names[st->tpl_idx]);
                }
                break;
            case NG_ACT_TPL_CREATE:
                ngui_action_tpl_create(st);
                break;
            case NG_ACT_TPL_QUICK_RUN:
                ngui_action_tpl_quick_run(st);
                break;
            case NG_ACT_2FA_TEST:
                pthread_mutex_lock(&st->mu);
                ngui_add_pending_locked(st, "test-demo.jds", "local-gui", "127.0.0.1", NULL, 0, NULL, 0);
                pthread_mutex_unlock(&st->mu);
                break;
            case NG_ACT_2FA_APPROVE:
            case NG_ACT_2FA_DENY: {
                int idx = hb->param;
                int approve = (hb->action == NG_ACT_2FA_APPROVE);
                pthread_mutex_lock(&st->mu);
                if (idx >= 0 && idx < NGUI_MAX_PENDING &&
                    st->pending[idx].used && st->pending[idx].state == 0) {
                    st->pending[idx].state = approve ? 1 : 2;
                    ngui_push_history_locked(st, st->pending[idx].id,
                                             st->pending[idx].project,
                                             st->pending[idx].host,
                                             approve ? "APPROVED" : "DENIED");
                    if (strcmp(st->pending[idx].host, "local-gui") == 0) {
                        memset(&st->pending[idx], 0, sizeof(st->pending[idx]));
                    }
                    st->dirty = 1;
                }
                pthread_mutex_unlock(&st->mu);
                break;
            }
            case NG_ACT_REGEN_SEED:
                ngui_action_regen_seed(st);
                break;
            case NG_ACT_VAULT_GEN:
                ngui_action_vault_gen(st);
                break;
            case NG_ACT_OTP_VERIFY:
                ngui_action_otp_verify(st);
                break;
            default:
                break;
        }
        ngui_mark_dirty(st);
        return;
    }
    ngui_mark_dirty(st);
}

static int ngui_edit_single_line(char *buf, size_t cap, int max_len, int digits_only,
                                 NguiKeySym ks, const char *kbuf, int kn) {
    size_t len = strlen(buf);
    if (ks == NG_XK_BACKSPACE || (kn == 1 && (kbuf[0] == 0x08 || kbuf[0] == 0x7F))) {
        if (len > 0) buf[len - 1] = '\0';
        return 1;
    }
    if (kn == 1 && kbuf[0] >= 0x20 && kbuf[0] <= 0x7E) {
        if (digits_only && (kbuf[0] < '0' || kbuf[0] > '9')) return 0;
        if (len + 1 < cap && (max_len <= 0 || (int)len < max_len)) {
            buf[len] = kbuf[0];
            buf[len + 1] = '\0';
            return 1;
        }
    }
    return 0;
}

static void ngui_handle_key(NguiState *st, unsigned int state, NguiKeySym ks,
                            const char *kbuf, int kn, int *running) {
    int ctrl = (state & NG_CTRL_MASK) != 0;

    if (ks == NG_XK_ESCAPE || (kn == 1 && kbuf[0] == 0x1B)) {
        if (st->focus_id != NG_FOCUS_NONE) {
            st->focus_id = NG_FOCUS_NONE;
            ngui_mark_dirty(st);
        } else {
            *running = 0;
        }
        return;
    }

    /* Ctrl+S / Ctrl+B / Ctrl+R shortcuts on Workspace tab */
    if (ctrl && st->tab == 0) {
        if (ks == 's' || ks == 'S' || (kn == 1 && kbuf[0] == 0x13)) {
            (void)ngui_ed_save_file(st);
            ngui_mark_dirty(st);
            return;
        }
        if (ks == 'b' || ks == 'B' || (kn == 1 && kbuf[0] == 0x02)) {
            ngui_action_ed_build(st, 0);
            ngui_mark_dirty(st);
            return;
        }
        if (ks == 'r' || ks == 'R' || (kn == 1 && kbuf[0] == 0x12)) {
            ngui_action_ed_build(st, 1);
            ngui_mark_dirty(st);
            return;
        }
    }

    /* Code Editor Keyboard Handling */
    if (st->tab == 0 && st->focus_id == NG_FOCUS_EDITOR) {
        if (ks == NG_XK_BACKSPACE || (kn == 1 && (kbuf[0] == 0x08 || kbuf[0] == 0x7F))) {
            ngui_ed_backspace(st);
        } else if (ks == NG_XK_DELETE) {
            ngui_ed_delete(st);
        } else if (ks == NG_XK_RETURN || (kn == 1 && (kbuf[0] == '\r' || kbuf[0] == '\n'))) {
            ngui_ed_newline_indent(st);
        } else if (ks == NG_XK_TAB || (kn == 1 && kbuf[0] == '\t')) {
            ngui_ed_insert_bytes(st, "    ", 4);
        } else if (ks == NG_XK_LEFT) {
            if (st->ed_cursor > 0) st->ed_cursor--;
            ngui_ed_ensure_visible(st);
        } else if (ks == NG_XK_RIGHT) {
            if (st->ed_cursor < st->ed_len) st->ed_cursor++;
            ngui_ed_ensure_visible(st);
        } else if (ks == NG_XK_UP) {
            int ln = 0, col = 0;
            ngui_ed_get_line_col(st, &ln, &col);
            if (ln > 0) ngui_ed_set_line_col(st, ln - 1, col);
        } else if (ks == NG_XK_DOWN) {
            int ln = 0, col = 0;
            ngui_ed_get_line_col(st, &ln, &col);
            ngui_ed_set_line_col(st, ln + 1, col);
        } else if (ks == NG_XK_HOME) {
            ngui_ed_home(st);
        } else if (ks == NG_XK_END) {
            ngui_ed_end(st);
        } else if (ks == NG_XK_PAGE_UP) {
            int ln = 0, col = 0;
            ngui_ed_get_line_col(st, &ln, &col);
            ngui_ed_set_line_col(st, ln - 12, col);
        } else if (ks == NG_XK_PAGE_DOWN) {
            int ln = 0, col = 0;
            ngui_ed_get_line_col(st, &ln, &col);
            ngui_ed_set_line_col(st, ln + 12, col);
        } else if (!ctrl && kn == 1 && kbuf[0] >= 0x20 && kbuf[0] <= 0x7E) {
            ngui_ed_insert_bytes(st, kbuf, 1);
        }
        ngui_mark_dirty(st);
        return;
    }

    /* Single-line text inputs */
    int is_enter = (ks == NG_XK_RETURN || (kn == 1 && (kbuf[0] == '\r' || kbuf[0] == '\n')));
    if (st->focus_id == NG_FOCUS_OUT_PATH) {
        if (is_enter) st->focus_id = NG_FOCUS_NONE;
        else if (ngui_edit_single_line(st->out_path, sizeof(st->out_path), 0, 0, ks, kbuf, kn)) {
            st->build_dirty = 1;
        }
        ngui_mark_dirty(st);
        return;
    }
    if (st->focus_id == NG_FOCUS_TPL_FNAME) {
        if (is_enter) ngui_action_tpl_create(st);
        else (void)ngui_edit_single_line(st->tpl_filename, sizeof(st->tpl_filename), 0, 0, ks, kbuf, kn);
        ngui_mark_dirty(st);
        return;
    }
    if (st->focus_id == NG_FOCUS_VAULT_PATH) {
        if (is_enter) st->focus_id = NG_FOCUS_VAULT_LABEL;
        else (void)ngui_edit_single_line(st->vault_path, sizeof(st->vault_path), 0, 0, ks, kbuf, kn);
        ngui_mark_dirty(st);
        return;
    }
    if (st->focus_id == NG_FOCUS_VAULT_LABEL) {
        if (is_enter) st->focus_id = NG_FOCUS_VAULT_PIN;
        else (void)ngui_edit_single_line(st->vault_label, sizeof(st->vault_label), 0, 0, ks, kbuf, kn);
        ngui_mark_dirty(st);
        return;
    }
    if (st->focus_id == NG_FOCUS_VAULT_PIN) {
        if (is_enter) ngui_action_vault_gen(st);
        else (void)ngui_edit_single_line(st->pin, sizeof(st->pin), 0, 0, ks, kbuf, kn);
        ngui_mark_dirty(st);
        return;
    }
    if (st->focus_id == NG_FOCUS_OTP_CODE) {
        if (is_enter) ngui_action_otp_verify(st);
        else (void)ngui_edit_single_line(st->otp_code, sizeof(st->otp_code), 6, 1, ks, kbuf, kn);
        ngui_mark_dirty(st);
        return;
    }

    /* Unfocused global tab switching (1..4) */
    if (kn == 1 && kbuf[0] >= '1' && kbuf[0] <= '4') {
        st->tab = kbuf[0] - '1';
        if (st->tab == 0) ngui_scan_files(st);
        ngui_mark_dirty(st);
    }
}

/* =========================================================================
 * 10. Public Entrypoint: fir_cmd_native_gui
 * ========================================================================= */

static void ngui_zeroize_state(NguiState *st) {
    if (!st) return;
    fir_2fa_memzero(st->pin, sizeof(st->pin));
    fir_2fa_memzero(st->share_hex, sizeof(st->share_hex));
    fir_2fa_memzero(st->otp_uri, sizeof(st->otp_uri));
    fir_2fa_memzero(st->otp_code, sizeof(st->otp_code));
    fir_2fa_memzero(st->request_token, sizeof(st->request_token));
    fir_2fa_memzero(st->pending, sizeof(st->pending));
}

static int ngui_delegate_web_gui(int argc, char **argv, const char *self_exe) {
    char *web_argv[64];
    int wc = 0;
    if (argc > 0) web_argv[wc++] = argv[0];
    if (argc > 1) web_argv[wc++] = argv[1];
    for (int i = 2; i < argc && wc < 63; i++) {
        if (strcmp(argv[i], "--web") == 0) {
            continue;
        }
        if (strcmp(argv[i], "--lang") == 0 ||
            strcmp(argv[i], "--tab") == 0 ||
            strcmp(argv[i], "--size") == 0 ||
            strcmp(argv[i], "--dump-ppm") == 0) {
            if (i + 1 < argc) i++;
            continue;
        }
        web_argv[wc++] = argv[i];
    }
    web_argv[wc] = NULL;
    return fir_cmd_gui(wc, web_argv, self_exe);
}

static void ngui_print_help(const char *prog) {
    printf("Usage: %s gui [options]\n"
           "\n"
           "Options:\n"
           "  -h, --help             Show this help message and exit\n"
           "  --web                  Run built-in headless Web GUI instead of native X11 Studio\n"
           "  --port <port>          Local 2FA approval listener port (default: 19455)\n"
           "  --share-hex <hex>      Initial 64-hex Forge share seed\n"
           "  --lang <ko|en|ja>      UI language override\n"
           "  --tab <0..3>           Initial tab (0=Workspace, 1=Templates, 2=2FA, 3=Vault)\n"
           "  --size <WxH>           Initial window dimensions (e.g. 1200x760)\n"
           "  --allow-open-requests  Allow unauthenticated POST /request without X-Request-Token\n"
           "  --dump-ppm <path>      Render one headless frame to a PPM file and exit\n",
           (prog && prog[0]) ? prog : "./judeccaFIR");
}

int fir_cmd_native_gui(int argc, char **argv, const char *self_exe) {
    int port = 19455;
    int init_tab = 0;
    int lang_override = -1;
    int init_w = NGUI_DEFAULT_W;
    int init_h = NGUI_DEFAULT_H;
    char *share_arg = NULL;
    const char *dump_ppm = NULL;
    int want_web = 0;
    int allow_open_requests = 0;

    (void)signal(SIGPIPE, SIG_IGN);

    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            ngui_print_help((argc > 0 && argv[0]) ? argv[0] : self_exe);
            return 0;
        } else if (strcmp(argv[i], "--web") == 0) {
            want_web = 1;
        } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            port = atoi(argv[++i]);
            if (port <= 0 || port > 65535) port = 19455;
        } else if (strcmp(argv[i], "--share-hex") == 0 && i + 1 < argc) {
            share_arg = argv[++i];
        } else if (strcmp(argv[i], "--tab") == 0 && i + 1 < argc) {
            init_tab = atoi(argv[++i]);
            if (init_tab < 0 || init_tab > 3) init_tab = 0;
        } else if (strcmp(argv[i], "--lang") == 0 && i + 1 < argc) {
            const char *la = argv[++i];
            if (strncmp(la, "ko", 2) == 0 || strncmp(la, "KO", 2) == 0) lang_override = NGUI_LANG_KO;
            else if (strncmp(la, "ja", 2) == 0 || strncmp(la, "JA", 2) == 0) lang_override = NGUI_LANG_JA;
            else lang_override = NGUI_LANG_EN;
        } else if (strcmp(argv[i], "--size") == 0 && i + 1 < argc) {
            const char *sz = argv[++i];
            int pw = 0, ph = 0;
            if (sscanf(sz, "%dx%d", &pw, &ph) == 2 ||
                sscanf(sz, "%dX%d", &pw, &ph) == 2) {
                if (pw < NGUI_MIN_W) pw = NGUI_MIN_W;
                if (pw > NGUI_MAX_W) pw = NGUI_MAX_W;
                if (ph < NGUI_MIN_H) ph = NGUI_MIN_H;
                if (ph > NGUI_MAX_H) ph = NGUI_MAX_H;
                init_w = pw;
                init_h = ph;
            }
        } else if (strcmp(argv[i], "--allow-open-requests") == 0) {
            allow_open_requests = 1;
        } else if (strcmp(argv[i], "--dump-ppm") == 0 && i + 1 < argc) {
            dump_ppm = argv[++i];
        }
    }

    if (want_web) {
        return ngui_delegate_web_gui(argc, argv, self_exe);
    }

    NguiState *st = (NguiState *)calloc(1, sizeof(NguiState));
    if (!st) return 1;
    st->ed_buf = (char *)calloc(1, NGUI_ED_CAP);
    if (!st->ed_buf) {
        free(st);
        return 1;
    }

    pthread_mutex_init(&st->mu, NULL);
    {
        char *canon = realpath("/proc/self/exe", NULL);
        if (!canon && self_exe && self_exe[0]) {
            canon = realpath(self_exe, NULL);
        }
        if (canon) {
            snprintf(st->self_exe, sizeof(st->self_exe), "%s", canon);
            free(canon);
        } else {
            snprintf(st->self_exe, sizeof(st->self_exe), "%s",
                     (self_exe && self_exe[0]) ? self_exe : "./judeccaFIR");
        }
    }
    st->port = port;
    st->allow_open_requests = allow_open_requests;
    st->tab = init_tab;
    st->win_w = init_w;
    st->win_h = init_h;
    st->lang = (lang_override >= 0) ? lang_override : ngui_detect_lang();
    st->has_cairo = (ngui_load_cairo(&st->cairo) == 0) ? 1 : 0;
    st->server_fd = -1;
    st->opt_print_result = 1;
    st->build_dirty = 1;
    st->ed_char_w = 8.0;
    snprintf(st->out_path, sizeof(st->out_path), "./demo");
    snprintf(st->tpl_filename, sizeof(st->tpl_filename), "my_app.jds");
    snprintf(st->vault_path, sizeof(st->vault_path), "./judecca.vault");
    snprintf(st->vault_label, sizeof(st->vault_label), "judecca-prod");
    snprintf(st->pin, sizeof(st->pin), "1234");
    snprintf(st->console_out, sizeof(st->console_out), "%s",
             ngui_tr(st->has_cairo ? st->lang : NGUI_LANG_EN,
                     "준비 완료 — 파일을 선택해 편집하거나 '+ 새 파일'로 시작하세요. (Ctrl+S 저장 · Ctrl+B 빌드 · Ctrl+R 실행)",
                     "Ready — select a file to edit or click '+ New' to begin. (Ctrl+S Save · Ctrl+B Build · Ctrl+R Run)",
                     "準備完了 — ファイルを選択して編集するか「+ 新規」で始めてください。(Ctrl+S 保存 · Ctrl+B ビルド · Ctrl+R 実行)"));

    if (share_arg && strlen(share_arg) >= 16) {
        snprintf(st->share_hex, sizeof(st->share_hex), "%.64s", share_arg);
        fir_2fa_memzero(share_arg, strlen(share_arg));
    } else if (ngui_rand_hex(st->share_hex, 32) != 0) {
        fprintf(stderr, "[JUDECCA GUI] FATAL: failed to generate cryptographically random Forge seed\n");
        ngui_unload_cairo(&st->cairo);
        pthread_mutex_destroy(&st->mu);
        ngui_zeroize_state(st);
        free(st->ed_buf);
        free(st);
        return 1;
    }

    ngui_scan_files(st);

    /* Auto-load first source file in cwd, or load clean starter buffer */
    int loaded = 0;
    for (int i = 0; i < st->entry_count; i++) {
        if (st->entries[i].is_dir == 0) {
            if (ngui_ed_load_file(st, st->entries[i].name) == 0) {
                loaded = 1;
                break;
            }
        }
    }
    if (!loaded) {
        const char *init_code = ngui_tpl_code[0];
        snprintf(st->ed_buf, NGUI_ED_CAP, "%s", init_code);
        st->ed_len = (int)strlen(st->ed_buf);
        snprintf(st->active_file, sizeof(st->active_file), "demo.jds");
        ngui_sync_out_path_from_file(st, st->active_file);
    }

    st->fb = (uint32_t *)malloc((size_t)st->win_w * (size_t)st->win_h * sizeof(uint32_t));
    if (!st->fb) {
        ngui_unload_cairo(&st->cairo);
        pthread_mutex_destroy(&st->mu);
        ngui_zeroize_state(st);
        free(st->ed_buf);
        free(st);
        return 1;
    }

    /* Headless PPM snapshot mode for automated visual QA */
    if (dump_ppm) {
        st->server_online = 1;
        ngui_render_frame(st->fb, st);
        int wrc = ngui_write_ppm(st->fb, st->win_w, st->win_h, dump_ppm);
        free(st->fb);
        ngui_unload_cairo(&st->cairo);
        pthread_mutex_destroy(&st->mu);
        ngui_zeroize_state(st);
        free(st->ed_buf);
        free(st);
        if (wrc != 0) {
            fprintf(stderr, "[JUDECCA GUI] Failed to write PPM: %s\n", dump_ppm);
            return 1;
        }
        return 0;
    }

    /* Check DISPLAY & dynamically load libX11.so.6 */
    const char *disp_env = getenv("DISPLAY");
    NguiX11 x11;
    if (!disp_env || !disp_env[0] || ngui_load_x11(&x11) != 0) {
        fprintf(stderr,
                "[JUDECCA GUI] Native X11 unavailable (%s) -- falling back to web GUI.\n",
                (!disp_env || !disp_env[0]) ? "DISPLAY unset" : "libX11.so.6 not found");
        free(st->fb);
        ngui_unload_cairo(&st->cairo);
        pthread_mutex_destroy(&st->mu);
        ngui_zeroize_state(st);
        free(st->ed_buf);
        free(st);
        return ngui_delegate_web_gui(argc, argv, self_exe);
    }

    NguiDisplay *dpy = x11.XOpenDisplay(NULL);
    if (!dpy) {
        fprintf(stderr,
                "[JUDECCA GUI] Cannot connect to X11 display '%s' -- falling back to web GUI.\n",
                disp_env);
        dlclose(x11.handle);
        free(st->fb);
        ngui_unload_cairo(&st->cairo);
        pthread_mutex_destroy(&st->mu);
        ngui_zeroize_state(st);
        free(st->ed_buf);
        free(st);
        return ngui_delegate_web_gui(argc, argv, self_exe);
    }

    /* Start background 2FA approval listener thread */
    pthread_t srv_tid;
    int srv_started = 0;
    if (ngui_start_2fa_server(st) == 0) {
        if (pthread_create(&srv_tid, NULL, ngui_2fa_thread, st) == 0) {
            srv_started = 1;
        } else {
            close(st->server_fd);
            st->server_fd = -1;
            st->server_online = 0;
        }
    }

    int scr = x11.XDefaultScreen(dpy);
    NguiWindow root = x11.XRootWindow(dpy, scr);
    unsigned long black = x11.XBlackPixel(dpy, scr);
    NguiWindow win = x11.XCreateSimpleWindow(dpy, root, 80, 60,
                                             (unsigned int)st->win_w, (unsigned int)st->win_h,
                                             0, black, black);
    x11.XStoreName(dpy, win, "JUDECCA FIR v1.4.15 -- Native Studio");
    x11.XSelectInput(dpy, win,
                     NG_EXPOSURE_MASK | NG_BUTTON_PRESS_MASK |
                     NG_POINTER_MOTION_MASK | NG_KEY_PRESS_MASK | NG_STRUCTURE_MASK);

    NguiAtom wm_delete = x11.XInternAtom(dpy, "WM_DELETE_WINDOW", 0);
    x11.XSetWMProtocols(dpy, win, &wm_delete, 1);
    x11.XMapWindow(dpy, win);
    x11.XFlush(dpy);

    NguiGC gc = x11.XDefaultGC(dpy, scr);
    NguiVisual *vis = x11.XDefaultVisual(dpy, scr);
    int depth = x11.XDefaultDepth(dpy, scr);
    NguiXImage *ximg = NULL;
    if (depth == 24 || depth == 32) {
        ximg = x11.XCreateImage(dpy, vis, (unsigned int)depth, NG_ZPIXMAP, 0,
                                (char *)st->fb,
                                (unsigned int)st->win_w, (unsigned int)st->win_h,
                                32, st->win_w * 4);
    }
    if (!ximg) {
        fprintf(stderr,
                "[JUDECCA GUI] Unsupported X11 visual depth (%d) or XCreateImage failed.\n",
                depth);
        if (srv_started) {
            ngui_set_stop(st, 1);
            pthread_join(srv_tid, NULL);
        }
        if (st->server_fd >= 0) close(st->server_fd);
        free(st->fb);
        x11.XDestroyWindow(dpy, win);
        x11.XCloseDisplay(dpy);
        dlclose(x11.handle);
        ngui_unload_cairo(&st->cairo);
        pthread_mutex_destroy(&st->mu);
        ngui_zeroize_state(st);
        free(st->ed_buf);
        free(st);
        return 1;
    }

    ngui_mark_dirty(st);
    int running = 1;
    int tick = 0;

    while (running) {
        int req_w = st->win_w;
        int req_h = st->win_h;
        int resized = 0;
        while (x11.XPending(dpy) > 0) {
            NguiXEvent ev;
            x11.XNextEvent(dpy, &ev);
            if (ev.type == NG_EV_EXPOSE) {
                ngui_mark_dirty(st);
            } else if (ev.type == NG_EV_CONFIGURE_NOTIFY) {
                req_w = ev.xconfigure.width;
                req_h = ev.xconfigure.height;
                resized = 1;
            } else if (ev.type == NG_EV_MOTION_NOTIFY) {
                st->mouse_x = ev.xmotion.x;
                st->mouse_y = ev.xmotion.y;
                ngui_mark_dirty(st);
            } else if (ev.type == NG_EV_BUTTON_PRESS) {
                st->mouse_x = ev.xbutton.x;
                st->mouse_y = ev.xbutton.y;
                if (ev.xbutton.button == 1) {
                    ngui_handle_click(st, ev.xbutton.x, ev.xbutton.y);
                } else if (ev.xbutton.button == 4) {
                    ngui_handle_wheel(st, ev.xbutton.x, ev.xbutton.y, -1);
                } else if (ev.xbutton.button == 5) {
                    ngui_handle_wheel(st, ev.xbutton.x, ev.xbutton.y, 1);
                }
            } else if (ev.type == NG_EV_KEY_PRESS) {
                char kbuf[16];
                NguiKeySym ks = 0;
                int kn = x11.XLookupString(&ev.xkey, kbuf, (int)sizeof(kbuf) - 1, &ks, NULL);
                if (kn >= 0) kbuf[kn] = '\0';
                ngui_handle_key(st, ev.xkey.state, ks, kbuf, kn, &running);
            } else if (ev.type == NG_EV_CLIENT_MESSAGE) {
                if ((NguiAtom)ev.xclient.data.l[0] == wm_delete) {
                    running = 0;
                }
            }
        }

        if (resized) {
            if (req_w < NGUI_MIN_W) req_w = NGUI_MIN_W;
            if (req_w > NGUI_MAX_W) req_w = NGUI_MAX_W;
            if (req_h < NGUI_MIN_H) req_h = NGUI_MIN_H;
            if (req_h > NGUI_MAX_H) req_h = NGUI_MAX_H;
            if (req_w != st->win_w || req_h != st->win_h) {
                uint32_t *nfb = (uint32_t *)malloc((size_t)req_w * (size_t)req_h * sizeof(uint32_t));
                if (nfb) {
                    NguiXImage *nximg = x11.XCreateImage(dpy, vis, (unsigned int)depth, NG_ZPIXMAP, 0,
                                                         (char *)nfb,
                                                         (unsigned int)req_w, (unsigned int)req_h,
                                                         32, req_w * 4);
                    if (nximg) {
                        ngui_destroy_ximage(ximg);
                        free(st->fb);
                        st->fb = nfb;
                        ximg = nximg;
                        st->win_w = req_w;
                        st->win_h = req_h;
                        ngui_mark_dirty(st);
                    } else {
                        free(nfb);
                    }
                }
            }
        }

        if (st->tab == 2 && (++tick >= 60)) {
            tick = 0;
            ngui_mark_dirty(st);
        }

        int need_draw = 0;
        pthread_mutex_lock(&st->mu);
        if (st->dirty) {
            need_draw = 1;
            st->dirty = 0;
        }
        pthread_mutex_unlock(&st->mu);

        if (need_draw && ximg) {
            ngui_render_frame(st->fb, st);
            x11.XPutImage(dpy, win, gc, ximg, 0, 0, 0, 0,
                          (unsigned int)st->win_w, (unsigned int)st->win_h);
            x11.XFlush(dpy);
        }
        ngui_sleep_ms(16);
    }

    if (srv_started) {
        ngui_set_stop(st, 1);
        pthread_join(srv_tid, NULL);
    }
    if (st->server_fd >= 0) close(st->server_fd);
    ngui_destroy_ximage(ximg);
    free(st->fb);
    x11.XDestroyWindow(dpy, win);
    x11.XCloseDisplay(dpy);
    dlclose(x11.handle);
    ngui_unload_cairo(&st->cairo);
    pthread_mutex_destroy(&st->mu);
    ngui_zeroize_state(st);
    free(st->ed_buf);
    free(st);
    return 0;
}

#ifdef FIR_NATIVE_GUI_STANDALONE
int main(int argc, char **argv) {
    return fir_cmd_native_gui(argc, argv, "./judeccaFIR");
}
#endif
