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
#endif

/* =========================================================================
 * 1. Constants & Swiss-Industrial Dark Palette
 * ========================================================================= */

#define NGUI_DEFAULT_W 1120
#define NGUI_DEFAULT_H 720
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
#define NGUI_MAX_FILES   64
#define NGUI_MAX_HITS    80
#define NGUI_HTTP_BUF    8192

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
#define NG_XK_BACKSPACE         0xFF08UL
#define NG_XK_RETURN            0xFF0DUL
#define NG_XK_ESCAPE            0xFF1BUL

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
    void *(*XCreateImage)(NguiDisplay *, NguiVisual *, unsigned int, int, int,
                          char *, unsigned int, unsigned int, int, int);
    int (*XPutImage)(NguiDisplay *, NguiDrawable, NguiGC, void *,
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
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    uint8_t *row = (uint8_t *)malloc((size_t)w * 3);
    if (!row) {
        fclose(f);
        return -1;
    }
    fprintf(f, "P6\n%d %d\n255\n", w, h);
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
    fclose(f);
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

enum {
    NG_ACT_NONE = 0,
    NG_ACT_TAB,
    NG_ACT_SAMPLE,
    NG_ACT_PRESET,
    NG_ACT_QUICK_RUN,
    NG_ACT_FILE_SELECT,
    NG_ACT_FILE_REFRESH,
    NG_ACT_FILE_BIND,
    NG_ACT_FILE_BUILD,
    NG_ACT_FILE_RUN,
    NG_ACT_2FA_TEST,
    NG_ACT_2FA_APPROVE,
    NG_ACT_2FA_DENY,
    NG_ACT_PIN_FOCUS,
    NG_ACT_VAULT_GEN,
    NG_ACT_LANG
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
    int tab;
    int sample_idx;
    int preset_idx; /* 0=FAST, 1=STANDARD, 2=MAX SHIELD */

    /* Console output (Tabs 0 & 1) */
    char cmd_line[512];
    char console_out[4096];
    int console_status; /* 0=READY, 1=OK, -1=ERROR */

    /* Tab 1: File browser */
    char files[NGUI_MAX_FILES][128];
    int file_count;
    int file_selected;
    char last_built_bin[256];

    /* Tab 2: 2FA Listener (mutex-protected) */
    pthread_mutex_t mu;
    int server_fd;
    int server_online;
    volatile int stop_server;
    int dirty;
    NguiPending pending[NGUI_MAX_PENDING];
    NguiHistory history[NGUI_MAX_HISTORY];
    int history_count;

    /* Tab 3: OTP Vault & QR */
    char pin[40];
    int pin_focused;
    char vault_path[128];
    char otp_uri[512];
    char vault_status[256];
    int vault_ok;
    NguiQR qr;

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

static const char *ngui_sample_code[3] = {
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
    "}\n"
};

static void ngui_sleep_ms(int ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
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
    return 0;
}

static int ngui_run_proc(const char *exe, char *const argv[], const char *env_key,
                         const char *env_val, int timeout_sec, char *out, size_t out_cap) {
    if (out && out_cap > 0) out[0] = '\0';
    int pfd[2];
    if (pipe(pfd) != 0) {
        if (out && out_cap > 0) snprintf(out, out_cap, "pipe() failed: %s", strerror(errno));
        return -1;
    }
    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        if (out && out_cap > 0) snprintf(out, out_cap, "fork() failed: %s", strerror(errno));
        return -1;
    }
    if (pid == 0) {
        close(pfd[0]);
        (void)dup2(pfd[1], STDOUT_FILENO);
        (void)dup2(pfd[1], STDERR_FILENO);
        close(pfd[1]);
        if (env_key && env_val) {
            (void)setenv(env_key, env_val, 1);
        }
        execv(exe, argv);
        _exit(127);
    }
    close(pfd[1]);

    int flags = fcntl(pfd[0], F_GETFL, 0);
    if (flags >= 0) (void)fcntl(pfd[0], F_SETFL, flags | O_NONBLOCK);

    size_t len = 0;
    time_t start = time(NULL);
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
        if (timeout_sec > 0 && (int)(time(NULL) - start) >= timeout_sec) {
            timed_out = 1;
            kill(pid, SIGKILL);
            break;
        }
    }
    close(pfd[0]);

    int wstatus = 0;
    while (waitpid(pid, &wstatus, 0) < 0 && errno == EINTR) {}
    if (timed_out) {
        if (out && out_cap > len + 32) {
            snprintf(out + len, out_cap - len, "\n[TIMEOUT after %ds]", timeout_sec);
        }
        return 124;
    }
    if (WIFEXITED(wstatus)) return WEXITSTATUS(wstatus);
    return 128;
}

static int ngui_cmp_str(const void *a, const void *b) {
    return strcmp((const char *)a, (const char *)b);
}

static int ngui_has_source_ext(const char *name) {
    size_t n = strlen(name);
    if (n < 5) return 0;
    return strcmp(name + n - 4, ".jds") == 0 ||
           strcmp(name + n - 4, ".jjs") == 0 ||
           strcmp(name + n - 4, ".jud") == 0;
}

static void ngui_scan_files(NguiState *st) {
    st->file_count = 0;
    DIR *d = opendir(".");
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL && st->file_count < NGUI_MAX_FILES) {
        if (de->d_name[0] == '.') continue;
        if (ngui_has_source_ext(de->d_name)) {
            snprintf(st->files[st->file_count], sizeof(st->files[0]), "%.127s", de->d_name);
            st->file_count++;
        }
    }
    closedir(d);
    if (st->file_count > 1) {
        qsort(st->files, (size_t)st->file_count, sizeof(st->files[0]), ngui_cmp_str);
    }
    if (st->file_selected >= st->file_count) {
        st->file_selected = st->file_count > 0 ? 0 : -1;
    }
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

static int ngui_json_get_str(const char *json, const char *key, char *out, size_t cap) {
    if (!json || !key || !out || cap == 0) return -1;
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return -1;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t' || *p == ':') p++;
    if (*p != '"') return -1;
    p++;
    size_t i = 0;
    while (*p && *p != '"' && i + 1 < cap) {
        if (*p == '\\' && p[1]) p++;
        out[i++] = *p++;
    }
    out[i] = '\0';
    return 0;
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

static void ngui_http_send_json(int fd, int code, const char *reason, const char *body) {
    char hdr[256];
    size_t blen = strlen(body);
    int hlen = snprintf(hdr, sizeof(hdr),
                        "HTTP/1.1 %d %s\r\n"
                        "Content-Type: application/json\r\n"
                        "Content-Length: %zu\r\n"
                        "Connection: close\r\n\r\n",
                        code, reason, blen);
    if (hlen > 0) {
        (void)send(fd, hdr, (size_t)hlen, 0);
        (void)send(fd, body, blen, 0);
    }
}

static void ngui_add_pending_locked(NguiState *st, const char *proj, const char *host,
                                    char *out_id, size_t out_id_cap) {
    ngui_prune_expired_locked(st);
    int slot = -1;
    for (int i = 0; i < NGUI_MAX_PENDING; i++) {
        if (!st->pending[i].used) { slot = i; break; }
    }
    if (slot < 0) {
        if (out_id && out_id_cap > 0) out_id[0] = '\0';
        return;
    }
    NguiPending *p = &st->pending[slot];
    memset(p, 0, sizeof(*p));
    if (ngui_rand_hex(p->id, 8) != 0) {
        snprintf(p->id, sizeof(p->id), "%08lx%04x", (unsigned long)time(NULL), slot);
    }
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
}

static void ngui_handle_http_client(int cfd, NguiState *st) {
    struct timeval tv;
    tv.tv_sec = 3;
    tv.tv_usec = 0;
    (void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    char buf[NGUI_HTTP_BUF];
    size_t len = 0;
    char *hdr_end = NULL;
    size_t content_len = 0;

    while (len + 1 < sizeof(buf)) {
        ssize_t n = recv(cfd, buf + len, sizeof(buf) - 1 - len, 0);
        if (n <= 0) break;
        len += (size_t)n;
        buf[len] = '\0';
        if (!hdr_end) {
            hdr_end = strstr(buf, "\r\n\r\n");
            if (hdr_end) {
                const char *cl = strstr(buf, "Content-Length:");
                if (!cl) cl = strstr(buf, "content-length:");
                if (cl && cl < hdr_end) content_len = (size_t)strtoul(cl + 15, NULL, 10);
            }
        }
        if (hdr_end && (len - (size_t)(hdr_end + 4 - buf)) >= content_len) break;
    }
    if (len == 0) return;

    char method[16] = {0}, target[256] = {0};
    if (sscanf(buf, "%15s %255s", method, target) != 2) {
        ngui_http_send_json(cfd, 400, "Bad Request", "{\"error\":\"bad_request\"}");
        return;
    }
    char *qmark = strchr(target, '?');
    const char *query = "";
    if (qmark) { *qmark = '\0'; query = qmark + 1; }
    const char *body = hdr_end ? (hdr_end + 4) : "";

    if (strcmp(method, "POST") == 0 && strcmp(target, "/request") == 0) {
        char proj[64] = {0}, host[64] = {0}, id[32] = {0};
        (void)ngui_json_get_str(body, "project", proj, sizeof(proj));
        (void)ngui_json_get_str(body, "host", host, sizeof(host));
        pthread_mutex_lock(&st->mu);
        ngui_add_pending_locked(st, proj, host, id, sizeof(id));
        pthread_mutex_unlock(&st->mu);
        if (!id[0]) {
            ngui_http_send_json(cfd, 429, "Too Many Requests", "{\"error\":\"too_many_pending\"}");
        } else {
            char resp[128];
            snprintf(resp, sizeof(resp), "{\"id\":\"%s\",\"ttl\":120}", id);
            ngui_http_send_json(cfd, 200, "OK", resp);
        }
        return;
    }

    if (strcmp(method, "GET") == 0 && strcmp(target, "/poll") == 0) {
        char id[64] = {0};
        if (ngui_query_get(query, "id", id, sizeof(id)) != 0) {
            ngui_http_send_json(cfd, 400, "Bad Request", "{\"status\":\"bad_request\"}");
            return;
        }
        int code = 404;
        const char *reason = "Not Found";
        char resp[192];
        snprintf(resp, sizeof(resp), "{\"status\":\"not_found\"}");

        pthread_mutex_lock(&st->mu);
        ngui_prune_expired_locked(st);
        for (int i = 0; i < NGUI_MAX_PENDING; i++) {
            NguiPending *p = &st->pending[i];
            if (p->used && strcmp(p->id, id) == 0) {
                if (p->state == 0) {
                    code = 202; reason = "Accepted";
                    snprintf(resp, sizeof(resp), "{\"status\":\"pending\"}");
                } else if (p->state == 1) {
                    code = 200; reason = "OK";
                    snprintf(resp, sizeof(resp), "{\"status\":\"approved\",\"share\":\"%s\"}", st->share_hex);
                    memset(p, 0, sizeof(*p));
                    st->dirty = 1;
                } else {
                    code = 403; reason = "Forbidden";
                    snprintf(resp, sizeof(resp), "{\"status\":\"denied\"}");
                    memset(p, 0, sizeof(*p));
                    st->dirty = 1;
                }
                break;
            }
        }
        pthread_mutex_unlock(&st->mu);
        ngui_http_send_json(cfd, code, reason, resp);
        return;
    }

    if (strcmp(method, "POST") == 0 &&
        (strcmp(target, "/approve") == 0 || strcmp(target, "/deny") == 0)) {
        int approve = (strcmp(target, "/approve") == 0);
        char id[64] = {0};
        if (ngui_query_get(query, "id", id, sizeof(id)) != 0) {
            ngui_http_send_json(cfd, 400, "Bad Request", "{\"error\":\"missing_id\"}");
            return;
        }
        int found = 0;
        pthread_mutex_lock(&st->mu);
        ngui_prune_expired_locked(st);
        for (int i = 0; i < NGUI_MAX_PENDING; i++) {
            NguiPending *p = &st->pending[i];
            if (p->used && p->state == 0 && strcmp(p->id, id) == 0) {
                p->state = approve ? 1 : 2;
                ngui_push_history_locked(st, p->id, p->project, p->host,
                                         approve ? "APPROVED" : "DENIED");
                st->dirty = 1;
                found = 1;
                break;
            }
        }
        pthread_mutex_unlock(&st->mu);
        if (found) {
            char resp[128];
            snprintf(resp, sizeof(resp), "{\"ok\":true,\"status\":\"%s\",\"id\":\"%s\"}",
                     approve ? "approved" : "denied", id);
            ngui_http_send_json(cfd, 200, "OK", resp);
        } else {
            ngui_http_send_json(cfd, 404, "Not Found", "{\"error\":\"not_found\"}");
        }
        return;
    }

    ngui_http_send_json(cfd, 404, "Not Found", "{\"error\":\"unknown_route\"}");
}

static void *ngui_2fa_thread(void *arg) {
    NguiState *st = (NguiState *)arg;
    while (!st->stop_server) {
        struct pollfd pf;
        pf.fd = st->server_fd;
        pf.events = POLLIN;
        pf.revents = 0;
        int r = poll(&pf, 1, 200);
        if (r > 0 && (pf.revents & POLLIN)) {
            int cfd = accept(st->server_fd, NULL, NULL);
            if (cfd >= 0) {
                ngui_handle_http_client(cfd, st);
                close(cfd);
            }
        }
    }
    return NULL;
}

static int ngui_start_2fa_server(NguiState *st) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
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
 * 8. Action Execution Handlers (Build, Run, Forge-Bind, Vault QR)
 * ========================================================================= */

static void ngui_exec_build_pipeline(NguiState *st, const char *in_file,
                                     const char *out_bin, int do_run) {
    char bound_path[300];
    const char *compile_in = in_file;

    if (st->preset_idx >= 1) {
        snprintf(bound_path, sizeof(bound_path), "%s.bound.jds", in_file);
        char *bargv[] = {
            st->self_exe, (char *)"forge-bind", (char *)in_file,
            bound_path, (char *)"--seed", st->share_hex, NULL
        };
        char bout[512];
        int brc = ngui_run_proc(st->self_exe, bargv, NULL, NULL, 10, bout, sizeof(bout));
        if (brc != 0) {
            snprintf(st->cmd_line, sizeof(st->cmd_line),
                     "%.120s forge-bind %.120s %.120s --seed <64hex>", st->self_exe, in_file, bound_path);
            snprintf(st->console_out, sizeof(st->console_out),
                     "forge-bind failed (rc=%d):\n%s", brc, bout);
            st->console_status = -1;
            return;
        }
        compile_in = bound_path;
    }

    char *argv[16];
    int ac = 0;
    argv[ac++] = st->self_exe;
    argv[ac++] = (char *)"build";
    argv[ac++] = (char *)compile_in;
    argv[ac++] = (char *)"-o";
    argv[ac++] = (char *)out_bin;
    if (st->preset_idx >= 1) {
        argv[ac++] = (char *)"--seed";
        argv[ac++] = st->share_hex;
        argv[ac++] = (char *)"--enc-strings";
    }
    if (st->preset_idx >= 2) {
        argv[ac++] = (char *)"--shield=max";
    }
    argv[ac++] = (char *)"--print-result";
    argv[ac] = NULL;

    snprintf(st->cmd_line, sizeof(st->cmd_line),
             "%.120s build %.120s -o %.120s%s%s --print-result",
             st->self_exe, compile_in, out_bin,
             st->preset_idx >= 1 ? " --seed <64hex> --enc-strings" : "",
             st->preset_idx >= 2 ? " --shield=max" : "");

    char build_out[2048];
    int rc = ngui_run_proc(st->self_exe, argv, NULL, NULL, 30, build_out, sizeof(build_out));
    if (rc != 0) {
        snprintf(st->console_out, sizeof(st->console_out),
                 "BUILD FAILED (rc=%d):\n%s", rc, build_out);
        st->console_status = -1;
        return;
    }
    snprintf(st->last_built_bin, sizeof(st->last_built_bin), "%s", out_bin);

    if (!do_run) {
        snprintf(st->console_out, sizeof(st->console_out),
                 "BUILD OK -> %s\n%s", out_bin, build_out);
        st->console_status = 1;
        return;
    }

    char *rargv[] = { (char *)out_bin, NULL };
    char run_out[1536];
    int rrc = ngui_run_proc(out_bin, rargv, NULL, NULL, 5, run_out, sizeof(run_out));
    snprintf(st->console_out, sizeof(st->console_out),
             "BUILD OK -> %s\nRUN EXIT=%d:\n%s",
             out_bin, rrc, run_out[0] ? run_out : "(no stdout)");
    st->console_status = (rrc == 0 || rrc == 42) ? 1 : -1;
}

static void ngui_action_quick_run(NguiState *st) {
    const char *src_path = "/tmp/judecca_quick.jds";
    const char *bin_path = "/tmp/judecca_quick_bin";
    FILE *f = fopen(src_path, "wb");
    if (!f) {
        snprintf(st->console_out, sizeof(st->console_out),
                 "Failed to write %s: %s", src_path, strerror(errno));
        st->console_status = -1;
        return;
    }
    const char *code = ngui_sample_code[st->sample_idx % 3];
    fwrite(code, 1, strlen(code), f);
    fclose(f);
    ngui_exec_build_pipeline(st, src_path, bin_path, 1);
}

static void ngui_action_file_bind(NguiState *st) {
    if (st->file_selected < 0 || st->file_selected >= st->file_count) {
        snprintf(st->console_out, sizeof(st->console_out), "No source file selected.");
        st->console_status = -1;
        return;
    }
    const char *in_f = st->files[st->file_selected];
    char out_f[192];
    snprintf(out_f, sizeof(out_f), "%s.bound", in_f);
    char *argv[] = {
        st->self_exe, (char *)"forge-bind", (char *)in_f,
        out_f, (char *)"--seed", st->share_hex, NULL
    };
    snprintf(st->cmd_line, sizeof(st->cmd_line),
             "%.120s forge-bind %.120s %.120s --seed <64hex>", st->self_exe, in_f, out_f);
    char out[1024];
    int rc = ngui_run_proc(st->self_exe, argv, NULL, NULL, 10, out, sizeof(out));
    snprintf(st->console_out, sizeof(st->console_out), "%s", out[0] ? out : (rc == 0 ? "OK" : "FAILED"));
    st->console_status = (rc == 0) ? 1 : -1;
}

static void ngui_action_file_build(NguiState *st) {
    if (st->file_selected < 0 || st->file_selected >= st->file_count) {
        snprintf(st->console_out, sizeof(st->console_out), "No source file selected.");
        st->console_status = -1;
        return;
    }
    const char *in_f = st->files[st->file_selected];
    ngui_exec_build_pipeline(st, in_f, "/tmp/judecca_file_bin", 0);
}

static void ngui_action_file_run(NguiState *st) {
    if (!st->last_built_bin[0]) {
        snprintf(st->console_out, sizeof(st->console_out), "Build a binary first.");
        st->console_status = -1;
        return;
    }
    snprintf(st->cmd_line, sizeof(st->cmd_line), "%s", st->last_built_bin);
    char *argv[] = { st->last_built_bin, NULL };
    char out[2048];
    int rc = ngui_run_proc(st->last_built_bin, argv, NULL, NULL, 5, out, sizeof(out));
    snprintf(st->console_out, sizeof(st->console_out),
             "RUN %s -> EXIT=%d:\n%s", st->last_built_bin, rc, out[0] ? out : "(no stdout)");
    st->console_status = (rc == 0) ? 1 : -1;
}

static void ngui_action_vault_gen(NguiState *st) {
    if (!st->pin[0]) {
        snprintf(st->vault_status, sizeof(st->vault_status), "ERROR: PIN cannot be empty");
        st->vault_ok = -1;
        return;
    }
    char *argv[] = {
        st->self_exe, (char *)"forge-2fa-init", st->vault_path,
        (char *)"--label", (char *)"judecca", NULL
    };
    char out[2048];
    int rc = ngui_run_proc(st->self_exe, argv, "JUDECCA_2FA_PIN", st->pin, 10, out, sizeof(out));
    if (rc != 0) {
        snprintf(st->vault_status, sizeof(st->vault_status),
                 "forge-2fa-init failed (rc=%d): %.120s", rc, out);
        st->vault_ok = -1;
        return;
    }
    const char *u = strstr(out, "uri=");
    if (!u) {
        snprintf(st->vault_status, sizeof(st->vault_status), "Vault created, but uri= not found");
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

    if (ngui_qr_encode(st->otp_uri, &st->qr) == 0) {
        snprintf(st->vault_status, sizeof(st->vault_status),
                 "OK: Vault saved to %s (QR %dx%d)", st->vault_path, st->qr.size, st->qr.size);
        st->vault_ok = 1;
    } else {
        snprintf(st->vault_status, sizeof(st->vault_status),
                 "Vault saved, but URI too long for QR (%zu bytes)", strlen(st->otp_uri));
        st->vault_ok = -1;
    }
}

/* =========================================================================
 * 9. Modern Cairo + PangoCairo Renderer (with 8x8 Bitmap Fallback) & i18n
 * ========================================================================= */

#define NG_FONT_H1      "IBM Plex Sans KR, Noto Sans CJK KR, Sans Bold 16"
#define NG_FONT_BRAND   "IBM Plex Sans KR, Noto Sans CJK KR, Sans Bold 12.5"
#define NG_FONT_CARD_H  "IBM Plex Sans KR, Noto Sans CJK KR, Sans Bold 10.5"
#define NG_FONT_BTN_LG  "IBM Plex Sans KR, Noto Sans CJK KR, Sans Bold 10.5"
#define NG_FONT_BTN     "IBM Plex Sans KR, Noto Sans CJK KR, Sans Medium 9.5"
#define NG_FONT_NAV     "IBM Plex Sans KR, Noto Sans CJK KR, Sans Medium 10"
#define NG_FONT_BODY    "IBM Plex Sans KR, Noto Sans CJK KR, Sans 10"
#define NG_FONT_SUB     "IBM Plex Sans KR, Noto Sans CJK KR, Sans 9"
#define NG_FONT_SMALL   "IBM Plex Sans KR, Noto Sans CJK KR, Sans 8.5"
#define NG_FONT_BADGE   "IBM Plex Sans KR, Noto Sans CJK KR, Sans Bold 8.5"
#define NG_FONT_MONO    "JetBrains Mono, Noto Sans Mono, Monospace 9.5"
#define NG_FONT_MONO_SM "JetBrains Mono, Noto Sans Mono, Monospace 8.5"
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
        if (pw > w - 8 && w > 12) {
            c->pango_layout_set_width(layout, (w - 8) * NGUI_PANGO_SCALE);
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
        c->cairo_new_sub_path(cr);
        for (int i = 0; i < 6; i++) {
            double ang = (NGUI_PI / 3.0) * (double)i - NGUI_PI * 0.5;
            /* Pure C99 sin/cos approximations? No, use exact precomputed unit hex vertices! */
            static const double hx[6] = { 0.0, 0.8660254038, 0.8660254038, 0.0, -0.8660254038, -0.8660254038 };
            static const double hy[6] = { -1.0, -0.5, 0.5, 1.0, 0.5, -0.5 };
            (void)ang;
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
            static const double hx[6] = { 0.0, 0.8660254038, 0.8660254038, 0.0, -0.8660254038, -0.8660254038 };
            static const double hy[6] = { -1.0, -0.5, 0.5, 1.0, 0.5, -0.5 };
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
                                 "IX", "IBM Plex Sans KR, Noto Sans CJK KR, Sans Bold 9.5",
                                 NG_TEXT);
    } else {
        int ix = (int)(cx - rad), iy = (int)(cy - rad), sz = (int)(rad * 2.0);
        ngui_fb_rect_fill(ctx->fb, ctx->w, ctx->h, ix, iy, sz, sz, NG_CRIMSON_TINT);
        ngui_fb_rect_border(ctx->fb, ctx->w, ctx->h, ix, iy, sz, sz, NG_CRIMSON);
        ngui_fb_text(ctx->fb, ctx->w, ctx->h, (int)cx - 8, (int)cy - 4, "IX", NG_TEXT, 1);
    }
}

static int ngui_is_kw(const char *s, int len) {
    static const char *kws[] = { "fn", "return", "let", "while", "if", "else", "u64", "i64", "bool" };
    for (size_t i = 0; i < sizeof(kws) / sizeof(kws[0]); i++) {
        if ((int)strlen(kws[i]) == len && memcmp(s, kws[i], (size_t)len) == 0) return 1;
    }
    return 0;
}

static void ngui_draw_code_line(NguiCtx *ctx, int x, int y, const char *line, int max_w) {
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
        } else if (isalpha((unsigned char)*p) || *p == '_') {
            tlen = 0;
            while (isalnum((unsigned char)p[tlen]) || p[tlen] == '_') tlen++;
            col = ngui_is_kw(p, tlen) ? NG_ROSE : NG_TEXT;
        } else if (isdigit((unsigned char)*p)) {
            tlen = 0;
            while (isdigit((unsigned char)p[tlen])) tlen++;
            col = NG_AMBER;
        } else {
            col = (*p == '-' || *p == '>' || *p == ':' || *p == ';' ||
                   *p == '{' || *p == '}' || *p == '(' || *p == ')' ||
                   *p == '=' || *p == '+' || *p == '*' || *p == '<')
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
    { "빠른 시작",      "파일 빌드",     "2FA 승인",       "OTP 금고 & QR" },
    { "Quick Start",    "Build File",    "2FA Approvals",  "OTP Vault & QR" },
    { "クイックスタート", "ファイルビルド", "2FA 承認",       "OTP ボールト" }
};

static const char *ngui_page_titles[3][4] = {
    {
        "빠른 시작",
        "파일 빌드",
        "실시간 2FA 승인",
        "OTP 금고 & QR"
    },
    {
        "Quick Start",
        "Build File",
        "2FA Approvals",
        "OTP Vault & QR"
    },
    {
        "クイックスタート",
        "ファイルビルド",
        "リアルタイム 2FA 承認",
        "OTP ボールト & QR"
    }
};

static const char *ngui_page_subs[3][4] = {
    {
        "샘플 코드를 고르고 보호 수준을 선택한 뒤, 버튼 한 번으로 네이티브 빌드와 실행을 체험하세요.",
        "현재 폴더의 .jds / .jjs / .jud 소스 파일을 선택해 소스 잠금(Forge-Bind), 보호 빌드, 실행을 수행합니다.",
        "빌드 시 --2fa-discord 플래그로 들어오는 실시간 승인 요청을 확인하고 원클릭으로 승인하거나 거부합니다.",
        "PIN으로 암호화된 TOTP 2FA 금고를 생성하고 스마트폰 인증 앱으로 스캔할 QR 코드를 발급합니다."
    },
    {
        "Pick a sample program and protection preset, then compile and run a protected native binary in one click.",
        "Select a .jds / .jjs / .jud source file from the current folder to Forge-Bind, build, and execute.",
        "Review incoming --2fa-discord build requests in real time and approve or deny them with one click.",
        "Generate a PIN-encrypted TOTP 2FA vault and scan the ISO/IEC 18004 QR code with your authenticator app."
    },
    {
        "サンプルコードと保護レベルを選び、ワンクリックでネイティブビルドと実行を体験できます。",
        "現在のフォルダ内の .jds / .jjs / .jud ファイルを選択し、ソース保護・ビルド・実行を行います。",
        "--2fa-discord 経由で届くビルド承認リクエストをリアルタイムで確認し、承認または拒否します。",
        "PIN で暗号化された TOTP 2FA ボールトを作成し、認証アプリ用の QR コードを発行します。"
    }
};

static const char *ngui_sample_labels[3][3] = {
    { "Hello 42", "비밀 공식", "반복 합계" },
    { "Hello 42", "Secret Formula", "Loop Sum" },
    { "Hello 42", "秘密の計算", "ループ合計" }
};

static const char *ngui_preset_titles[3][3] = {
    { "일반 빌드", "표준 보호", "최강 실드" },
    { "Fast Build", "Standard Protection", "Max Shield" },
    { "通常ビルド", "標準保護", "最強シールド" }
};

static const char *ngui_preset_descs[3][3] = {
    {
        "빠른 네이티브 컴파일 (개발·테스트용)",
        "Forge-Bind 소스 잠금 + 문자열 암호화",
        "Forge-Bind + --shield=max + 문자열 암호화"
    },
    {
        "Fast native compile for testing & iteration",
        "Forge-Bind source lock + Encrypted Strings",
        "Forge-Bind + --shield=max + Encrypted Strings"
    },
    {
        "高速ネイティブコンパイル（テスト用）",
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

typedef struct {
    int win_w, win_h;
    int sb_w;
    int mx, mw;
    int pad;
    int cx, cw;
    int gap;
    int col_w, rcol_w;
    int lx, rx;
    int top_y, bot_y;
} NguiLayout;

static void ngui_compute_layout(const NguiState *st, NguiLayout *lo) {
    lo->win_w  = st->win_w;
    lo->win_h  = st->win_h;
    lo->sb_w   = (st->win_w < 980) ? 188 : 228;
    lo->mx     = lo->sb_w;
    lo->mw     = st->win_w - lo->sb_w;
    lo->pad    = (lo->mw < 760) ? 18 : 26;
    lo->cx     = lo->mx + lo->pad;
    lo->cw     = lo->mw - lo->pad * 2;
    lo->gap    = 14;
    lo->col_w  = (lo->cw - lo->gap) / 2;
    lo->rcol_w = lo->cw - lo->col_w - lo->gap;
    lo->lx     = lo->cx;
    lo->rx     = lo->cx + lo->col_w + lo->gap;
    lo->top_y  = 104;
    lo->bot_y  = st->win_h - lo->pad;
}

static void ngui_draw_preset_cards(NguiCtx *ctx, NguiState *st, int x, int y, int w) {
    int L = ctx->lang;
    const char *act_lbl = ngui_tr(L, "선택됨", "ACTIVE", "選択中");
    int badge_w = 60;
    for (int i = 0; i < 3; i++) {
        int cy = y + i * 82;
        int ch = 72;
        int active = (st->preset_idx == i);
        int hov = ngui_in_rect(st->mouse_x, st->mouse_y, x, cy, w, ch);
        uint32_t bg = active ? NG_CRIMSON_TINT : (hov ? NG_CARD_HOV : NG_CODE_BG);
        uint32_t bd = active ? NG_CRIMSON : (hov ? NG_BORDER_HOV : NG_BORDER);
        ngui_card(ctx, x, cy, w, ch, bg, bd);
        if (active) {
            ngui_fill_rect(ctx, x, cy + 4, 3, ch - 8, NG_CRIMSON);
        }
        int title_max_w = active ? (w - badge_w - 32) : (w - 28);
        if (title_max_w < 60) title_max_w = 60;
        ngui_pango_text(ctx, x + 14, cy + 12, ngui_preset_titles[L][i],
                        NG_FONT_CARD_H, NG_TEXT, title_max_w);
        if (active) {
            int bx = x + w - badge_w - 12;
            ngui_fill_rrect(ctx, bx, cy + 12, badge_w, 20, 3.0, NG_CRIMSON);
            ngui_pango_text_centered(ctx, bx, cy + 12, badge_w, 20,
                                     act_lbl, NG_FONT_BADGE, NG_WHITE);
        }
        ngui_pango_text(ctx, x + 14, cy + 39, ngui_preset_descs[L][i],
                        NG_FONT_SUB, NG_TEXT_SEC, w - 28);
        ngui_add_hit(st, x, cy, w, ch, NG_ACT_PRESET, i);
    }
}

static void ngui_draw_console(NguiCtx *ctx, const NguiState *st, int x, int y, int w, int h) {
    int L = ctx->lang;
    ngui_card(ctx, x, y, w, h, NG_CODE_BG, NG_CODE_BORDER);
    ngui_fill_rrect(ctx, x + 1, y + 1, w - 2, 34, 3.0, NG_CARD);
    ngui_hline(ctx, x + 1, y + 35, w - 2, NG_BORDER);

    ngui_pango_text_vcenter(ctx, x + 16, y + 1, 34,
                            ngui_tr(L, "콘솔 출력", "Console Output", "コンソール出力"),
                            NG_FONT_CARD_H, NG_TEXT, 220);

    const char *st_lbl = st->console_status > 0 ? "OK"
                       : (st->console_status < 0 ? "ERR" : "READY");
    uint32_t st_bg = st->console_status > 0 ? NG_GREEN_TINT
                   : (st->console_status < 0 ? NG_CRIMSON_TINT : NG_CODE_BG);
    uint32_t st_bd = st->console_status > 0 ? NG_GREEN
                   : (st->console_status < 0 ? NG_CRIMSON : NG_BORDER);
    uint32_t st_fg = st->console_status > 0 ? NG_GREEN
                   : (st->console_status < 0 ? NG_CRIMSON : NG_MUTED);
    ngui_fill_rrect(ctx, x + w - 78, y + 7, 64, 22, 3.0, st_bg);
    ngui_stroke_rrect(ctx, x + w - 78, y + 7, 64, 22, 3.0, 1.0, st_bd);
    ngui_pango_text_centered(ctx, x + w - 78, y + 7, 64, 22, st_lbl, NG_FONT_BADGE, st_fg);

    int ly = y + 46;
    if (st->cmd_line[0]) {
        char cl[540];
        snprintf(cl, sizeof(cl), "$ %s", st->cmd_line);
        ngui_pango_text(ctx, x + 16, ly, cl, NG_FONT_MONO_SM, NG_MUTED, w - 32);
        ly += 22;
    }

    const char *p = st->console_out;
    int max_y = y + h - 18;
    while (*p && ly < max_y) {
        const char *nl = strchr(p, '\n');
        int line_len = nl ? (int)(nl - p) : (int)strlen(p);
        char line[256];
        int copy_n = line_len < (int)sizeof(line) - 1 ? line_len : (int)sizeof(line) - 1;
        memcpy(line, p, (size_t)copy_n);
        line[copy_n] = '\0';
        ngui_pango_text(ctx, x + 16, ly, line, NG_FONT_MONO, NG_TEXT, w - 32);
        ly += 19;
        if (!nl) break;
        p = nl + 1;
    }
}

static void ngui_render_page_header(NguiCtx *ctx, const NguiLayout *lo, int tab) {
    int L = ctx->lang;
    ngui_pango_text(ctx, lo->cx, 22, ngui_page_titles[L][tab], NG_FONT_H1, NG_TEXT, lo->cw);
    ngui_pango_text(ctx, lo->cx, 54, ngui_page_subs[L][tab], NG_FONT_BODY, NG_MUTED, lo->cw);
    ngui_hline(ctx, lo->cx, 86, lo->cw, NG_DIVIDER);
}

static void ngui_render_tab0(NguiCtx *ctx, NguiState *st, const NguiLayout *lo) {
    int L = ctx->lang;
    ngui_render_page_header(ctx, lo, 0);

    int avail_h = lo->bot_y - lo->top_y;
    int card_h = 392;
    if (avail_h < 512) card_h = avail_h - 120;
    if (card_h < 330) card_h = 330;
    int ip = 14;
    int lw = lo->col_w - ip * 2;
    int rw = lo->rcol_w - ip * 2;

    /* Left Card: Sample Picker + Syntax-Highlighted .jds Preview */
    ngui_card(ctx, lo->lx, lo->top_y, lo->col_w, card_h, NG_CARD, NG_BORDER);
    ngui_pango_text(ctx, lo->lx + ip, lo->top_y + 14,
                    ngui_tr(L, "1. 샘플 코드 (.jds)", "1. Sample Program (.jds)", "1. サンプルコード (.jds)"),
                    NG_FONT_CARD_H, NG_TEXT, lw);

    int bgap = 6;
    int bw = (lw - bgap * 2) / 3;
    for (int i = 0; i < 3; i++) {
        int bx = lo->lx + ip + i * (bw + bgap);
        int cur_w = (i == 2) ? (lw - 2 * (bw + bgap)) : bw;
        int act = (st->sample_idx == i);
        ngui_draw_button(ctx, st, bx, lo->top_y + 44, cur_w, 34,
                         ngui_sample_labels[L][i], NG_FONT_BTN,
                         act ? NG_CRIMSON_TINT : NG_CODE_BG,
                         act ? NG_CRIMSON_TINT : NG_CARD_HOV,
                         act ? NG_CRIMSON : NG_BORDER,
                         act ? NG_CRIMSON : NG_BORDER_HOV,
                         act ? NG_TEXT : NG_TEXT_SEC,
                         NG_ACT_SAMPLE, i);
    }

    /* Code preview box */
    int code_y = lo->top_y + 90;
    int code_h = card_h - 104;
    if (code_h < 120) code_h = 120;
    ngui_card(ctx, lo->lx + ip, code_y, lw, code_h, NG_CODE_BG, NG_CODE_BORDER);
    ngui_fill_rect(ctx, lo->lx + ip + 34, code_y + 1, 1, code_h - 2, NG_CODE_BORDER);

    const char *p = ngui_sample_code[st->sample_idx % 3];
    int cy = code_y + 12;
    int max_cy = code_y + code_h - 22;
    int lno = 1;
    while (*p && cy < max_cy) {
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
        cy += 21;
        if (!nl) break;
        p = nl + 1;
    }

    /* Right Card: Protection Presets + Build & Run */
    ngui_card(ctx, lo->rx, lo->top_y, lo->rcol_w, card_h, NG_CARD, NG_BORDER);
    ngui_pango_text(ctx, lo->rx + ip, lo->top_y + 14,
                    ngui_tr(L, "2. 보호 수준 프리셋", "2. Protection Preset", "2. 保護プリセット"),
                    NG_FONT_CARD_H, NG_TEXT, rw);
    ngui_draw_preset_cards(ctx, st, lo->rx + ip, lo->top_y + 44, rw);

    ngui_draw_button(ctx, st, lo->rx + ip, lo->top_y + card_h - 68, rw, 52,
                     ngui_tr(L, "빌드 및 실행 (Build & Run)", "Build & Run", "ビルドして実行 (Build & Run)"),
                     NG_FONT_BTN_LG,
                     NG_CRIMSON, NG_CRIMSON_HOV, NG_CRIMSON, NG_CRIMSON_HOV, NG_WHITE,
                     NG_ACT_QUICK_RUN, 0);

    /* Bottom Console stretches cleanly to win_h - pad */
    int con_y = lo->top_y + card_h + 14;
    int con_h = lo->bot_y - con_y;
    if (con_h < 80) con_h = 80;
    ngui_draw_console(ctx, st, lo->cx, con_y, lo->cw, con_h);
}

static void ngui_render_tab1(NguiCtx *ctx, NguiState *st, const NguiLayout *lo) {
    int L = ctx->lang;
    ngui_render_page_header(ctx, lo, 1);

    int avail_h = lo->bot_y - lo->top_y;
    int card_h = 392;
    if (avail_h < 512) card_h = avail_h - 120;
    if (card_h < 330) card_h = 330;
    int ip = 14;
    int lw = lo->col_w - ip * 2;
    int rw = lo->rcol_w - ip * 2;

    /* Left Card: Workspace File List */
    ngui_card(ctx, lo->lx, lo->top_y, lo->col_w, card_h, NG_CARD, NG_BORDER);
    int ref_w = 78;
    ngui_pango_text(ctx, lo->lx + ip, lo->top_y + 14,
                    ngui_tr(L, "작업 폴더 (.jds / .jjs / .jud)",
                            "Workspace Files (.jds / .jjs / .jud)",
                            "作業フォルダ (.jds / .jjs / .jud)"),
                    NG_FONT_CARD_H, NG_TEXT, lw - ref_w - 8);
    ngui_draw_button(ctx, st, lo->lx + lo->col_w - ip - ref_w, lo->top_y + 8, ref_w, 28,
                     ngui_tr(L, "새로고침", "Refresh", "更新"),
                     NG_FONT_SMALL,
                     NG_CODE_BG, NG_CARD_HOV, NG_BORDER, NG_BORDER_HOV, NG_TEXT,
                     NG_ACT_FILE_REFRESH, 0);

    int list_y = lo->top_y + 48;
    int list_h = card_h - 62;
    ngui_card(ctx, lo->lx + ip, list_y, lw, list_h, NG_CODE_BG, NG_CODE_BORDER);
    if (st->file_count == 0) {
        ngui_pango_text_centered(ctx, lo->lx + ip, list_y, lw, list_h,
                                 ngui_tr(L, "현재 폴더에 .jds / .jjs / .jud 파일이 없습니다",
                                         "No .jds / .jjs / .jud files in current folder",
                                         "現在のフォルダにソースファイルがありません"),
                                 NG_FONT_SUB, NG_MUTED);
    } else {
        int max_rows = (list_h - 12) / 32;
        if (max_rows < 1) max_rows = 1;
        int show = st->file_count < max_rows ? st->file_count : max_rows;
        for (int i = 0; i < show; i++) {
            int ry = list_y + 6 + i * 32;
            int row_x = lo->lx + ip + 6;
            int row_w = lw - 12;
            int sel = (st->file_selected == i);
            int hov = ngui_in_rect(st->mouse_x, st->mouse_y, row_x, ry, row_w, 28);
            if (sel) {
                ngui_card(ctx, row_x, ry, row_w, 28, NG_CRIMSON_TINT, NG_CRIMSON);
                ngui_fill_rect(ctx, row_x, ry + 3, 3, 22, NG_CRIMSON);
            } else if (hov) {
                ngui_fill_rrect(ctx, row_x, ry, row_w, 28, 4.0, NG_CARD_HOV);
            }
            ngui_pango_text_vcenter(ctx, row_x + 12, ry, 28, st->files[i],
                                    NG_FONT_MONO, sel ? NG_WHITE : NG_TEXT, row_w - 20);
            ngui_add_hit(st, row_x, ry, row_w, 28, NG_ACT_FILE_SELECT, i);
        }
    }

    /* Right Card: Selected File + Presets + Actions */
    ngui_card(ctx, lo->rx, lo->top_y, lo->rcol_w, card_h, NG_CARD, NG_BORDER);
    char sel_lbl[192];
    snprintf(sel_lbl, sizeof(sel_lbl), "%s: %s",
             ngui_tr(L, "선택된 파일", "Selected", "選択ファイル"),
             (st->file_selected >= 0 && st->file_selected < st->file_count)
                 ? st->files[st->file_selected]
                 : ngui_tr(L, "(없음)", "(none)", "(なし)"));
    ngui_pango_text(ctx, lo->rx + ip, lo->top_y + 14, sel_lbl, NG_FONT_CARD_H, NG_TEXT, rw);

    ngui_draw_preset_cards(ctx, st, lo->rx + ip, lo->top_y + 44, rw);

    int btn_y = lo->top_y + card_h - 84;
    int bgap = 8;
    int bw = (rw - bgap * 2) / 3;
    int bw2 = rw - 2 * (bw + bgap);
    ngui_draw_button(ctx, st, lo->rx + ip, btn_y, bw, 40,
                     ngui_tr(L, "소스 잠금", "Forge-Bind", "ソース保護"),
                     NG_FONT_BTN,
                     NG_CODE_BG, NG_CARD_HOV, NG_BORDER, NG_BORDER_HOV, NG_TEXT,
                     NG_ACT_FILE_BIND, 0);
    ngui_draw_button(ctx, st, lo->rx + ip + bw + bgap, btn_y, bw, 40,
                     ngui_tr(L, "빌드", "Build", "ビルド"),
                     NG_FONT_BTN,
                     NG_CRIMSON, NG_CRIMSON_HOV, NG_CRIMSON, NG_CRIMSON_HOV, NG_WHITE,
                     NG_ACT_FILE_BUILD, 0);
    ngui_draw_button(ctx, st, lo->rx + ip + 2 * (bw + bgap), btn_y, bw2, 40,
                     ngui_tr(L, "실행", "Run", "実行"),
                     NG_FONT_BTN,
                     NG_GREEN_TINT, NG_GREEN, NG_GREEN, NG_GREEN_HOV, NG_TEXT,
                     NG_ACT_FILE_RUN, 0);

    ngui_pango_text(ctx, lo->rx + ip, lo->top_y + card_h - 32,
                    ngui_tr(L, "출력 경로: /tmp/judecca_file_bin",
                            "Output: /tmp/judecca_file_bin",
                            "出力先: /tmp/judecca_file_bin"),
                    NG_FONT_MONO_SM, NG_MUTED, rw);

    /* Bottom Console stretches cleanly to win_h - pad */
    int con_y = lo->top_y + card_h + 14;
    int con_h = lo->bot_y - con_y;
    if (con_h < 80) con_h = 80;
    ngui_draw_console(ctx, st, lo->cx, con_y, lo->cw, con_h);
}

static void ngui_render_tab2(NguiCtx *ctx, NguiState *st, const NguiLayout *lo) {
    int L = ctx->lang;
    ngui_render_page_header(ctx, lo, 2);

    /* Top Action Bar */
    int bar_y = lo->top_y;
    int btn_w = (lo->cw < 720) ? 152 : 174;
    int cmd_w = lo->cw - btn_w - 36;
    if (cmd_w < 160) cmd_w = 160;
    ngui_card(ctx, lo->cx, bar_y, lo->cw, 54, NG_CARD, NG_BORDER);
    ngui_card(ctx, lo->cx + 12, bar_y + 10, cmd_w, 34, NG_CODE_BG, NG_CODE_BORDER);
    char flag_txt[160];
    snprintf(flag_txt, sizeof(flag_txt),
             "./judeccaFIR build app.jds --2fa-discord 127.0.0.1:%d", st->port);
    ngui_pango_text_vcenter(ctx, lo->cx + 22, bar_y + 10, 34, flag_txt, NG_FONT_MONO, NG_TEXT_SEC, cmd_w - 20);
    ngui_draw_button(ctx, st, lo->cx + lo->cw - btn_w - 12, bar_y + 9, btn_w, 36,
                     ngui_tr(L, "테스트 요청 보내기", "Send Test Request", "テスト要求を送信"),
                     NG_FONT_BTN,
                     NG_CRIMSON, NG_CRIMSON_HOV, NG_CRIMSON, NG_CRIMSON_HOV, NG_WHITE,
                     NG_ACT_2FA_TEST, 0);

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

    /* Share vertical space cleanly between Pending and History */
    int pend_y = bar_y + 68;
    int vgap = 14;
    int avail_v = lo->bot_y - pend_y;
    if (avail_v < 260) avail_v = 260;
    int pend_h = ((avail_v - vgap) * 56) / 100;
    int hist_y = pend_y + pend_h + vgap;
    int hist_h = lo->bot_y - hist_y;
    if (hist_h < 100) hist_h = 100;

    /* Proportional table columns (0.14, 0.26, 0.24, 0.12, 0.24 of inner width) */
    int tx = lo->cx + 12;
    int tw = lo->cw - 24;
    int c0_x = tx + 10;              int c0_w = (tw * 14) / 100 - 12;
    int c1_x = tx + (tw * 14) / 100; int c1_w = (tw * 26) / 100 - 10;
    int c2_x = tx + (tw * 40) / 100; int c2_w = (tw * 24) / 100 - 10;
    int c3_x = tx + (tw * 64) / 100; int c3_w = (tw * 12) / 100 - 8;
    int c4_x = tx + (tw * 76) / 100; int c4_w = tw - (tw * 76) / 100 - 8;

    /* Pending Requests Card */
    ngui_card(ctx, lo->cx, pend_y, lo->cw, pend_h, NG_CARD, NG_BORDER);
    ngui_pango_text(ctx, lo->cx + 16, pend_y + 12,
                    ngui_tr(L, "대기 중인 승인 요청", "Pending Approval Requests", "承認待ちリクエスト"),
                    NG_FONT_CARD_H, NG_TEXT, lo->cw - 32);
    ngui_hline(ctx, lo->cx + 1, pend_y + 40, lo->cw - 2, NG_BORDER);

    ngui_pango_text_vcenter(ctx, c0_x, pend_y + 42, 26, "ID", NG_FONT_SMALL, NG_MUTED, c0_w);
    ngui_pango_text_vcenter(ctx, c1_x, pend_y + 42, 26, ngui_tr(L, "프로젝트", "PROJECT", "プロジェクト"),
                            NG_FONT_SMALL, NG_MUTED, c1_w);
    ngui_pango_text_vcenter(ctx, c2_x, pend_y + 42, 26, ngui_tr(L, "호스트", "HOST", "ホスト"),
                            NG_FONT_SMALL, NG_MUTED, c2_w);
    ngui_pango_text_vcenter(ctx, c3_x, pend_y + 42, 26, "TTL", NG_FONT_SMALL, NG_MUTED, c3_w);
    ngui_pango_text_vcenter(ctx, c4_x, pend_y + 42, 26, ngui_tr(L, "처리", "DECISION", "操作"),
                            NG_FONT_SMALL, NG_MUTED, c4_w);
    ngui_hline(ctx, lo->cx + 1, pend_y + 68, lo->cw - 2, NG_BORDER);

    time_t now = time(NULL);
    int max_pend_rows = (pend_h - 76) / 40;
    if (max_pend_rows < 1) max_pend_rows = 1;
    int ab_gap = 6;
    int ab_w = (c4_w - ab_gap) / 2;
    if (ab_w < 44) ab_w = 44;
    int row = 0;
    for (int i = 0; i < NGUI_MAX_PENDING && row < max_pend_rows; i++) {
        if (!pend_snap[i].used || pend_snap[i].state != 0) continue;
        int ry = pend_y + 76 + row * 40;
        ngui_card(ctx, tx, ry, tw, 34, NG_CODE_BG, NG_CODE_BORDER);
        ngui_pango_text_vcenter(ctx, c0_x, ry, 34, pend_snap[i].id, NG_FONT_MONO_SM, NG_TEXT, c0_w);
        ngui_pango_text_vcenter(ctx, c1_x, ry, 34, pend_snap[i].project, NG_FONT_MONO, NG_TEXT, c1_w);
        ngui_pango_text_vcenter(ctx, c2_x, ry, 34, pend_snap[i].host, NG_FONT_MONO_SM, NG_MUTED, c2_w);

        long left = (long)(pend_snap[i].expires - now);
        if (left < 0) left = 0;
        char ttl_s[32];
        snprintf(ttl_s, sizeof(ttl_s), "%lds", left);
        ngui_pango_text_vcenter(ctx, c3_x, ry, 34, ttl_s, NG_FONT_MONO, NG_AMBER, c3_w);

        ngui_draw_button(ctx, st, c4_x, ry + 4, ab_w, 26,
                         ngui_tr(L, "승인", "Approve", "承認"), NG_FONT_BADGE,
                         NG_GREEN_TINT, NG_GREEN, NG_GREEN, NG_GREEN_HOV, NG_WHITE,
                         NG_ACT_2FA_APPROVE, i);
        ngui_draw_button(ctx, st, c4_x + ab_w + ab_gap, ry + 4, ab_w, 26,
                         ngui_tr(L, "거부", "Deny", "拒否"), NG_FONT_BADGE,
                         NG_CRIMSON_TINT, NG_CRIMSON, NG_CRIMSON, NG_CRIMSON_HOV, NG_WHITE,
                         NG_ACT_2FA_DENY, i);
        row++;
    }
    if (row == 0) {
        ngui_pango_text_centered(ctx, lo->cx + 16, pend_y + 72, lo->cw - 32, pend_h - 76,
                                 ngui_tr(L, "대기 중인 요청이 없습니다. '테스트 요청 보내기'를 눌러 동작을 확인해 보세요.",
                                         "No pending requests. Click 'Send Test Request' or run with --2fa-discord.",
                                         "承認待ちのリクエストはありません。「テスト要求を送信」で確認できます。"),
                                 NG_FONT_BODY, NG_MUTED);
    }

    /* Recent History Card */
    ngui_card(ctx, lo->cx, hist_y, lo->cw, hist_h, NG_CARD, NG_BORDER);
    ngui_pango_text(ctx, lo->cx + 16, hist_y + 12,
                    ngui_tr(L, "최근 승인 기록", "Recent History", "最近の履歴"),
                    NG_FONT_CARD_H, NG_TEXT, lo->cw - 32);
    ngui_hline(ctx, lo->cx + 1, hist_y + 40, lo->cw - 2, NG_BORDER);

    if (hist_n == 0) {
        ngui_pango_text_centered(ctx, lo->cx + 16, hist_y + 44, lo->cw - 32, hist_h - 48,
                                 ngui_tr(L, "아직 처리된 승인 기록이 없습니다.",
                                         "No approval decisions recorded yet.",
                                         "まだ処理された履歴はありません。"),
                                 NG_FONT_SUB, NG_MUTED);
    } else {
        int h0_x = tx + 6;               int h0_w = (tw * 12) / 100 - 8;
        int h1_x = tx + (tw * 12) / 100; int h1_w = (tw * 16) / 100 - 8;
        int h2_x = tx + (tw * 28) / 100; int h2_w = (tw * 32) / 100 - 8;
        int h3_x = tx + (tw * 60) / 100; int h3_w = (tw * 22) / 100 - 8;
        int h4_x = tx + (tw * 82) / 100; int h4_w = tw - (tw * 82) / 100 - 8;
        int max_hist = (hist_h - 52) / 24;
        if (max_hist < 1) max_hist = 1;
        int show = hist_n < max_hist ? hist_n : max_hist;
        for (int i = 0; i < show; i++) {
            int hy = hist_y + 48 + i * 24;
            struct tm tmv;
            localtime_r(&hist_snap[i].ts, &tmv);
            char ts_s[16];
            snprintf(ts_s, sizeof(ts_s), "%02d:%02d:%02d",
                     tmv.tm_hour, tmv.tm_min, tmv.tm_sec);
            ngui_pango_text_vcenter(ctx, h0_x, hy, 22, ts_s, NG_FONT_MONO_SM, NG_MUTED, h0_w);
            ngui_pango_text_vcenter(ctx, h1_x, hy, 22, hist_snap[i].id, NG_FONT_MONO_SM, NG_TEXT, h1_w);
            ngui_pango_text_vcenter(ctx, h2_x, hy, 22, hist_snap[i].project, NG_FONT_MONO_SM, NG_TEXT, h2_w);
            ngui_pango_text_vcenter(ctx, h3_x, hy, 22, hist_snap[i].host, NG_FONT_MONO_SM, NG_MUTED, h3_w);
            uint32_t acol = strcmp(hist_snap[i].action, "APPROVED") == 0 ? NG_GREEN
                          : (strcmp(hist_snap[i].action, "DENIED") == 0 ? NG_CRIMSON : NG_MUTED);
            ngui_pango_text_vcenter(ctx, h4_x, hy, 22, hist_snap[i].action, NG_FONT_BADGE, acol, h4_w);
        }
    }
}

static void ngui_render_tab3(NguiCtx *ctx, NguiState *st, const NguiLayout *lo) {
    int L = ctx->lang;
    ngui_render_page_header(ctx, lo, 3);

    int card_h = lo->bot_y - lo->top_y;
    if (card_h < 420) card_h = 420;
    int ip = 14;
    int lw = lo->col_w - ip * 2;
    int rw = lo->rcol_w - ip * 2;

    /* Left Card: 1-2-3 Guide + PIN + Vault Path + Generate + Status */
    ngui_card(ctx, lo->lx, lo->top_y, lo->col_w, card_h, NG_CARD, NG_BORDER);

    /* 1-2-3 Beginner Steps Box */
    int guide_y = lo->top_y + 16;
    ngui_card(ctx, lo->lx + ip, guide_y, lw, 114, NG_CODE_BG, NG_CODE_BORDER);
    ngui_fill_rect(ctx, lo->lx + ip, guide_y + 4, 3, 106, NG_CRIMSON);
    ngui_pango_text(ctx, lo->lx + ip + 16, guide_y + 10,
                    ngui_tr(L, "TOTP 2FA 금고 설정 방법", "How to Set Up TOTP 2FA Vault", "TOTP 2FA ボールト設定手順"),
                    NG_FONT_CARD_H, NG_TEXT, lw - 24);
    ngui_pango_text(ctx, lo->lx + ip + 16, guide_y + 36,
                    ngui_tr(L, "1. 아래 입력란에 금고 PIN을 입력하세요 (기본: 1234)",
                            "1. Enter a Vault PIN below (default: 1234)",
                            "1. 下の欄にボールト PIN を入力します（初期値: 1234）"),
                    NG_FONT_SUB, NG_TEXT_SEC, lw - 24);
    ngui_pango_text(ctx, lo->lx + ip + 16, guide_y + 58,
                    ngui_tr(L, "2. '금고 및 QR 생성' 버튼을 클릭하세요",
                            "2. Click 'Generate Vault & QR'",
                            "2. 「ボールト & QR 生成」をクリックします"),
                    NG_FONT_SUB, NG_TEXT_SEC, lw - 24);
    ngui_pango_text(ctx, lo->lx + ip + 16, guide_y + 80,
                    ngui_tr(L, "3. Google/Authy 등 인증 앱으로 QR을 스캔하세요",
                            "3. Scan the QR code with your Authenticator app",
                            "3. 認証アプリで右側の QR コードを読み取ります"),
                    NG_FONT_SUB, NG_TEXT_SEC, lw - 24);

    /* PIN Input */
    int pin_lbl_y = guide_y + 130;
    int pin_box_y = pin_lbl_y + 24;
    ngui_pango_text(ctx, lo->lx + ip, pin_lbl_y,
                    ngui_tr(L, "금고 PIN (클릭하여 입력)", "Vault PIN (click to edit)", "ボールト PIN（クリックして入力）"),
                    NG_FONT_SUB, NG_TEXT, lw);
    int pin_hov = ngui_in_rect(st->mouse_x, st->mouse_y, lo->lx + ip, pin_box_y, lw, 42);
    ngui_card(ctx, lo->lx + ip, pin_box_y, lw, 42, NG_CODE_BG,
              st->pin_focused ? NG_CRIMSON : (pin_hov ? NG_BORDER_HOV : NG_BORDER));
    char pin_disp[48];
    snprintf(pin_disp, sizeof(pin_disp), "%s%s", st->pin, st->pin_focused ? "|" : "");
    ngui_pango_text_vcenter(ctx, lo->lx + ip + 14, pin_box_y, 42, pin_disp, NG_FONT_MONO_LG, NG_TEXT, lw - 28);
    ngui_add_hit(st, lo->lx + ip, pin_box_y, lw, 42, NG_ACT_PIN_FOCUS, 0);

    /* Vault Path */
    int vp_lbl_y = pin_box_y + 58;
    int vp_box_y = vp_lbl_y + 22;
    ngui_pango_text(ctx, lo->lx + ip, vp_lbl_y,
                    ngui_tr(L, "금고 저장 경로", "Vault File Path", "ボールト保存パス"),
                    NG_FONT_SUB, NG_TEXT, lw);
    ngui_card(ctx, lo->lx + ip, vp_box_y, lw, 40, NG_CODE_BG, NG_CODE_BORDER);
    ngui_pango_text_vcenter(ctx, lo->lx + ip + 14, vp_box_y, 40, st->vault_path, NG_FONT_MONO, NG_TEXT_SEC, lw - 28);

    /* Generate Button */
    int gen_y = vp_box_y + 58;
    ngui_draw_button(ctx, st, lo->lx + ip, gen_y, lw, 48,
                     ngui_tr(L, "금고 및 QR 생성", "Generate Vault & QR", "ボールト & QR 生成"),
                     NG_FONT_BTN_LG,
                     NG_CRIMSON, NG_CRIMSON_HOV, NG_CRIMSON, NG_CRIMSON_HOV, NG_WHITE,
                     NG_ACT_VAULT_GEN, 0);

    /* Status Box stretches to bottom of Left Card */
    int st_y = gen_y + 66;
    int st_h = (lo->top_y + card_h - 14) - st_y;
    if (st_h < 72) st_h = 72;
    ngui_card(ctx, lo->lx + ip, st_y, lw, st_h, NG_CODE_BG, NG_CODE_BORDER);
    ngui_pango_text(ctx, lo->lx + ip + 14, st_y + 14,
                    ngui_tr(L, "금고 상태", "VAULT STATUS", "ボールト状態"),
                    NG_FONT_SMALL, NG_MUTED, lw - 28);
    ngui_hline(ctx, lo->lx + ip + 1, st_y + 38, lw - 2, NG_CODE_BORDER);
    uint32_t scol = st->vault_ok > 0 ? NG_GREEN : (st->vault_ok < 0 ? NG_CRIMSON : NG_TEXT_SEC);
    const char *msg = st->vault_status[0]
        ? st->vault_status
        : ngui_tr(L, "준비됨. '금고 및 QR 생성'을 눌러 초기화하세요.",
                  "Ready. Click 'Generate Vault & QR' to initialize.",
                  "準備完了。「ボールト & QR 生成」を押してください。");
    ngui_pango_text_wrap(ctx, lo->lx + ip + 14, st_y + 50, lw - 28, st_h - 58, msg, NG_FONT_MONO_SM, scol);

    /* Right Card: ISO/IEC 18004 QR Code + OTPAUTH URI */
    ngui_card(ctx, lo->rx, lo->top_y, lo->rcol_w, card_h, NG_CARD, NG_BORDER);
    ngui_pango_text(ctx, lo->rx + ip, lo->top_y + 16,
                    ngui_tr(L, "인증 앱 QR 코드 (ISO/IEC 18004)",
                            "Authenticator QR Code (ISO/IEC 18004)",
                            "認証アプリ QR コード (ISO/IEC 18004)"),
                    NG_FONT_CARD_H, NG_TEXT, rw);

    /* OTPAUTH URI box anchored to bottom of Right Card */
    int uri_h = (card_h > 640) ? 160 : 136;
    int uri_y = lo->top_y + card_h - 14 - uri_h;
    int qr_top = lo->top_y + 48;
    int qr_avail_h = (uri_y - 14) - qr_top;
    int qr_avail_w = lo->rcol_w - 40;
    int qbox_s = qr_avail_w < qr_avail_h ? qr_avail_w : qr_avail_h;
    if (qbox_s < 120) qbox_s = 120;
    int qbox_x = lo->rx + (lo->rcol_w - qbox_s) / 2;
    int qbox_y = qr_top + (qr_avail_h - qbox_s) / 2;

    if (st->qr.size <= 0) {
        ngui_card(ctx, qbox_x, qbox_y, qbox_s, qbox_s, NG_CODE_BG, NG_CODE_BORDER);
        ngui_pango_text_centered(ctx, qbox_x + 8, qbox_y, qbox_s - 16, qbox_s,
                                 ngui_tr(L, "생성 버튼을 누르면 QR 코드가 표시됩니다",
                                         "Click Generate to create QR code",
                                         "生成ボタンを押すと QR が表示されます"),
                                 NG_FONT_SUB, NG_MUTED);
    } else {
        int qsz = st->qr.size;
        int total_mod = qsz + 8; /* 4-module quiet zone each side */
        int mod_px = qbox_s / total_mod;
        if (mod_px < 2) mod_px = 2;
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

    ngui_card(ctx, lo->rx + ip, uri_y, rw, uri_h, NG_CODE_BG, NG_CODE_BORDER);
    ngui_pango_text(ctx, lo->rx + ip + 14, uri_y + 12, "OTPAUTH URI", NG_FONT_SMALL, NG_MUTED, rw - 28);
    ngui_hline(ctx, lo->rx + ip + 1, uri_y + 34, rw - 2, NG_CODE_BORDER);
    if (st->otp_uri[0]) {
        ngui_pango_text_wrap(ctx, lo->rx + ip + 14, uri_y + 44, rw - 28, uri_h - 52, st->otp_uri, NG_FONT_MONO_SM, NG_TEXT);
    } else {
        ngui_pango_text(ctx, lo->rx + ip + 14, uri_y + 48,
                        ngui_tr(L, "(아직 생성되지 않음)", "(not generated yet)", "(未生成)"),
                        NG_FONT_MONO_SM, NG_MUTED, rw - 28);
    }
}

static void ngui_render_sidebar(NguiCtx *ctx, NguiState *st, const NguiLayout *lo, int pend_cnt) {
    int L = ctx->lang;
    int sb_w = lo->sb_w;
    int win_h = lo->win_h;
    int compact = (sb_w < 210);
    int nav_x = compact ? 10 : 14;
    int nav_w = sb_w - nav_x * 2;

    /* Sidebar background + crisp 1px vertical divider */
    ngui_fill_rect(ctx, 0, 0, sb_w, win_h, NG_SIDEBAR);
    ngui_fill_rect(ctx, sb_w, 0, 1, win_h, NG_DIVIDER);

    /* Top Brand Block */
    if (compact) {
        ngui_draw_hex_emblem(ctx, 28.0, 44.0, 15.0);
        ngui_pango_text(ctx, 50, 26, "JUDECCA FIR", NG_FONT_BRAND, NG_TEXT, sb_w - 58);
        ngui_pango_text(ctx, 50, 48, "v1.3.6 · Studio", NG_FONT_SMALL, NG_MUTED, sb_w - 58);
    } else {
        ngui_draw_hex_emblem(ctx, 38.0, 44.0, 18.0);
        ngui_pango_text(ctx, 66, 25, "JUDECCA FIR", NG_FONT_BRAND, NG_TEXT, sb_w - 80);
        ngui_pango_text(ctx, 66, 48, "v1.3.6 · Native Studio", NG_FONT_SMALL, NG_MUTED, sb_w - 80);
    }
    ngui_hline(ctx, nav_x, 84, nav_w, NG_DIVIDER);

    /* Navigation Items (4 rows, 44px height, 4px radius, 3px crimson left bar when active) */
    static const char *nums[4] = { "01", "02", "03", "04" };
    int num_x = nav_x + (compact ? 10 : 14);
    int lbl_x = nav_x + (compact ? 34 : 42);
    for (int i = 0; i < 4; i++) {
        int ry = 104 + i * 52;
        int rh = 44;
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
        int label_max_w = nav_w - (lbl_x - nav_x) - (has_badge ? 34 : 8);
        ngui_pango_text_vcenter(ctx, lbl_x, ry, rh, ngui_nav_labels[L][i], NG_FONT_NAV,
                                act ? NG_TEXT : (hov ? NG_TEXT : NG_TEXT_SEC), label_max_w);

        if (has_badge) {
            char cnt_s[16];
            snprintf(cnt_s, sizeof(cnt_s), "%d", pend_cnt);
            int bx = nav_x + nav_w - 30;
            ngui_fill_rrect(ctx, bx, ry + 12, 24, 20, 3.0, NG_CRIMSON);
            ngui_pango_text_centered(ctx, bx, ry + 12, 24, 20, cnt_s, NG_FONT_BADGE, NG_WHITE);
        }
        ngui_add_hit(st, nav_x, ry, nav_w, rh, NG_ACT_TAB, i);
    }

    /* Bottom Status Card + Language Switcher anchored to win_h - 108 */
    int status_y = win_h - 108;
    ngui_hline(ctx, nav_x, status_y - 14, nav_w, NG_DIVIDER);

    ngui_card(ctx, nav_x, status_y, nav_w, 42, NG_CARD, NG_BORDER);
    ngui_fill_rect(ctx, nav_x + 10, status_y + 17, 8, 8, st->server_online ? NG_GREEN : NG_CRIMSON);
    char status_s[48];
    snprintf(status_s, sizeof(status_s), "2FA :%d %s",
             st->port, st->server_online ? "ONLINE" : "OFFLINE");
    ngui_pango_text_vcenter(ctx, nav_x + 24, status_y, 42, status_s, NG_FONT_MONO_SM,
                            st->server_online ? NG_GREEN : NG_CRIMSON, nav_w - 30);

    static const char *lang_codes[3] = { "KO", "EN", "JA" };
    int lgap = 6;
    int lw = (nav_w - lgap * 2) / 3;
    int lang_y = status_y + 52;
    for (int i = 0; i < 3; i++) {
        int lx = nav_x + i * (lw + lgap);
        int cur_w = (i == 2) ? (nav_w - 2 * (lw + lgap)) : lw;
        int act = (st->lang == i);
        ngui_draw_button(ctx, st, lx, lang_y, cur_w, 34,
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

    /* Main workspace background */
    ngui_fill_rect(&ctx, 0, 0, st->win_w, st->win_h, NG_BG);

    /* Count active pending 2FA requests for sidebar badge */
    int pend_cnt = 0;
    pthread_mutex_lock(&st->mu);
    for (int i = 0; i < NGUI_MAX_PENDING; i++) {
        if (st->pending[i].used && st->pending[i].state == 0) pend_cnt++;
    }
    pthread_mutex_unlock(&st->mu);

    ngui_render_sidebar(&ctx, st, &lo, pend_cnt);

    /* Active Tab Workspace */
    switch (st->tab) {
        case 0: ngui_render_tab0(&ctx, st, &lo); break;
        case 1: ngui_render_tab1(&ctx, st, &lo); break;
        case 2: ngui_render_tab2(&ctx, st, &lo); break;
        case 3: ngui_render_tab3(&ctx, st, &lo); break;
        default: ngui_render_tab0(&ctx, st, &lo); break;
    }

    if (ctx.cr) {
        ctx.c->cairo_destroy(ctx.cr);
    }
    if (surf) {
        ctx.c->cairo_surface_flush(surf);
        ctx.c->cairo_surface_destroy(surf);
    }
}

static void ngui_handle_click(NguiState *st, int mx, int my) {
    st->pin_focused = 0;
    for (int i = st->hit_count - 1; i >= 0; i--) {
        NguiHitBox *hb = &st->hits[i];
        if (!ngui_in_rect(mx, my, hb->x, hb->y, hb->w, hb->h)) continue;
        switch (hb->action) {
            case NG_ACT_TAB:
                st->tab = hb->param;
                if (st->tab == 1) ngui_scan_files(st);
                break;
            case NG_ACT_LANG:
                if (hb->param >= 0 && hb->param <= 2) {
                    st->lang = hb->param;
                }
                break;
            case NG_ACT_SAMPLE:
                st->sample_idx = hb->param;
                break;
            case NG_ACT_PRESET:
                st->preset_idx = hb->param;
                break;
            case NG_ACT_QUICK_RUN:
                ngui_action_quick_run(st);
                break;
            case NG_ACT_FILE_SELECT:
                st->file_selected = hb->param;
                break;
            case NG_ACT_FILE_REFRESH:
                ngui_scan_files(st);
                break;
            case NG_ACT_FILE_BIND:
                ngui_action_file_bind(st);
                break;
            case NG_ACT_FILE_BUILD:
                ngui_action_file_build(st);
                break;
            case NG_ACT_FILE_RUN:
                ngui_action_file_run(st);
                break;
            case NG_ACT_2FA_TEST:
                pthread_mutex_lock(&st->mu);
                ngui_add_pending_locked(st, "test-demo.jds", "local-gui", NULL, 0);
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
                    /* If it's a local test request, clear it from pending immediately */
                    if (strcmp(st->pending[idx].host, "local-gui") == 0) {
                        memset(&st->pending[idx], 0, sizeof(st->pending[idx]));
                    }
                    st->dirty = 1;
                }
                pthread_mutex_unlock(&st->mu);
                break;
            }
            case NG_ACT_PIN_FOCUS:
                st->pin_focused = 1;
                break;
            case NG_ACT_VAULT_GEN:
                ngui_action_vault_gen(st);
                break;
            default:
                break;
        }
        st->dirty = 1;
        return;
    }
    st->dirty = 1;
}

/* =========================================================================
 * 10. Public Entrypoint: fir_cmd_native_gui
 * ========================================================================= */

int fir_cmd_native_gui(int argc, char **argv, const char *self_exe) {
    int port = 19455;
    int init_tab = 0;
    int lang_override = -1;
    int init_w = NGUI_DEFAULT_W;
    int init_h = NGUI_DEFAULT_H;
    const char *share_arg = NULL;
    const char *dump_ppm = NULL;

    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--web") == 0) {
            return fir_cmd_gui(argc, argv, self_exe);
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
        } else if (strcmp(argv[i], "--dump-ppm") == 0 && i + 1 < argc) {
            dump_ppm = argv[++i];
        }
    }

    NguiState *st = (NguiState *)calloc(1, sizeof(NguiState));
    if (!st) return 1;
    pthread_mutex_init(&st->mu, NULL);
    snprintf(st->self_exe, sizeof(st->self_exe), "%s",
             (self_exe && self_exe[0]) ? self_exe : "./judeccaFIR");
    st->port = port;
    st->tab = init_tab;
    st->win_w = init_w;
    st->win_h = init_h;
    st->lang = (lang_override >= 0) ? lang_override : ngui_detect_lang();
    st->has_cairo = (ngui_load_cairo(&st->cairo) == 0) ? 1 : 0;
    st->file_selected = -1;
    st->server_fd = -1;
    snprintf(st->pin, sizeof(st->pin), "1234");
    snprintf(st->vault_path, sizeof(st->vault_path), "./judecca.vault");
    snprintf(st->console_out, sizeof(st->console_out), "%s",
             ngui_tr(st->has_cairo ? st->lang : NGUI_LANG_EN,
                     "샘플과 보호 프리셋을 선택한 뒤 '빌드 및 실행'을 클릭하세요.",
                     "Select a sample & protection preset, then click Build & Run.",
                     "サンプルと保護プリセットを選び、「ビルドして実行」を押してください。"));

    if (share_arg && strlen(share_arg) >= 16) {
        snprintf(st->share_hex, sizeof(st->share_hex), "%.64s", share_arg);
    } else if (ngui_rand_hex(st->share_hex, 32) != 0) {
        snprintf(st->share_hex, sizeof(st->share_hex),
                 "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    }

    ngui_scan_files(st);

    st->fb = (uint32_t *)malloc((size_t)st->win_w * (size_t)st->win_h * sizeof(uint32_t));
    if (!st->fb) {
        ngui_unload_cairo(&st->cairo);
        pthread_mutex_destroy(&st->mu);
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
        free(st);
        return fir_cmd_gui(argc, argv, self_exe);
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
        free(st);
        return fir_cmd_gui(argc, argv, self_exe);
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
    x11.XStoreName(dpy, win, "JUDECCA FIR v1.3.6 -- Native Studio");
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
    void *ximg = x11.XCreateImage(dpy, vis, (unsigned int)depth, NG_ZPIXMAP, 0,
                                  (char *)st->fb,
                                  (unsigned int)st->win_w, (unsigned int)st->win_h,
                                  32, st->win_w * 4);

    st->dirty = 1;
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
                st->dirty = 1;
            } else if (ev.type == NG_EV_CONFIGURE_NOTIFY) {
                req_w = ev.xconfigure.width;
                req_h = ev.xconfigure.height;
                resized = 1;
            } else if (ev.type == NG_EV_MOTION_NOTIFY) {
                st->mouse_x = ev.xmotion.x;
                st->mouse_y = ev.xmotion.y;
                st->dirty = 1;
            } else if (ev.type == NG_EV_BUTTON_PRESS) {
                if (ev.xbutton.button == 1) {
                    st->mouse_x = ev.xbutton.x;
                    st->mouse_y = ev.xbutton.y;
                    ngui_handle_click(st, ev.xbutton.x, ev.xbutton.y);
                }
            } else if (ev.type == NG_EV_KEY_PRESS) {
                char kbuf[16];
                NguiKeySym ks = 0;
                int kn = x11.XLookupString(&ev.xkey, kbuf, (int)sizeof(kbuf) - 1, &ks, NULL);
                if (kn >= 0) kbuf[kn] = '\0';
                if (ks == NG_XK_ESCAPE || (kn == 1 && kbuf[0] == 0x1B)) {
                    running = 0;
                } else if (st->tab == 3 && st->pin_focused) {
                    size_t plen = strlen(st->pin);
                    if (ks == NG_XK_BACKSPACE || (kn == 1 && (kbuf[0] == 0x08 || kbuf[0] == 0x7F))) {
                        if (plen > 0) st->pin[plen - 1] = '\0';
                        st->dirty = 1;
                    } else if (ks == NG_XK_RETURN || (kn == 1 && (kbuf[0] == '\r' || kbuf[0] == '\n'))) {
                        ngui_action_vault_gen(st);
                        st->dirty = 1;
                    } else if (kn == 1 && kbuf[0] >= 0x20 && kbuf[0] <= 0x7E && plen + 1 < sizeof(st->pin)) {
                        st->pin[plen] = kbuf[0];
                        st->pin[plen + 1] = '\0';
                        st->dirty = 1;
                    }
                } else if (kn == 1 && kbuf[0] >= '1' && kbuf[0] <= '4') {
                    st->tab = kbuf[0] - '1';
                    if (st->tab == 1) ngui_scan_files(st);
                    st->dirty = 1;
                }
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
                    void *nximg = x11.XCreateImage(dpy, vis, (unsigned int)depth, NG_ZPIXMAP, 0,
                                                   (char *)nfb,
                                                   (unsigned int)req_w, (unsigned int)req_h,
                                                   32, req_w * 4);
                    if (nximg) {
                        if (ximg) x11.XFree(ximg);
                        free(st->fb);
                        st->fb = nfb;
                        ximg = nximg;
                        st->win_w = req_w;
                        st->win_h = req_h;
                        st->dirty = 1;
                    } else {
                        free(nfb);
                    }
                }
            }
        }

        /* Periodic 1s refresh on Tab 2 so TTL countdown ticks live */
        if (st->tab == 2 && (++tick >= 60)) {
            tick = 0;
            st->dirty = 1;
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
        st->stop_server = 1;
        pthread_join(srv_tid, NULL);
    }
    if (st->server_fd >= 0) close(st->server_fd);
    if (ximg) x11.XFree(ximg);
    x11.XDestroyWindow(dpy, win);
    x11.XCloseDisplay(dpy);
    dlclose(x11.handle);

    free(st->fb);
    ngui_unload_cairo(&st->cairo);
    pthread_mutex_destroy(&st->mu);
    free(st);
    return 0;
}

#ifdef FIR_NATIVE_GUI_STANDALONE
int main(int argc, char **argv) {
    return fir_cmd_native_gui(argc, argv, argv[0]);
}
#endif
