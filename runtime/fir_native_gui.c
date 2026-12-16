/*
 * JUDECCA FIR — Native OS Desktop Window GUI (`./judeccaFIR gui`)
 *
 * Pure C99 software-rendered 960x640 Swiss-Industrial Dark Control Center.
 * ZERO static GUI library dependencies: dynamically loads `libX11.so.6` via
 * dlopen(3) at runtime on Linux/Xwayland, keeping `ldd judeccaFIR` strictly
 * libc / libm / libdl / libpthread.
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

#define NGUI_W 960
#define NGUI_H 640

#define NG_BG            0x08090CU
#define NG_PANEL         0x10131AU
#define NG_PANEL_ALT     0x151923U
#define NG_INPUT         0x0A0C10U
#define NG_CODE_BG       0x06070AU
#define NG_BORDER        0x252A36U
#define NG_BORDER_HOV    0x3D4559U
#define NG_CRIMSON       0xD1242FU
#define NG_CRIMSON_HOV   0xE1303BU
#define NG_CRIMSON_DIM   0x4A1217U
#define NG_GREEN         0x22C55EU
#define NG_GREEN_HOV     0x2DD46CU
#define NG_GREEN_DIM     0x0E331CU
#define NG_RED_DIM       0x361216U
#define NG_TEXT          0xF4F5F7U
#define NG_MUTED         0x8B93A6U
#define NG_WHITE         0xFFFFFFU
#define NG_BLACK         0x000000U

#define NGUI_MAX_PENDING 16
#define NGUI_MAX_HISTORY 16
#define NGUI_MAX_FILES   64
#define NGUI_MAX_HITS    64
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

static void ngui_fb_rect_fill(uint32_t *fb, int x, int y, int w, int h, uint32_t col) {
    int x0 = x < 0 ? 0 : x;
    int y0 = y < 0 ? 0 : y;
    int x1 = x + w > NGUI_W ? NGUI_W : x + w;
    int y1 = y + h > NGUI_H ? NGUI_H : y + h;
    for (int py = y0; py < y1; py++) {
        uint32_t *row = fb + py * NGUI_W;
        for (int px = x0; px < x1; px++) {
            row[px] = col;
        }
    }
}

static void ngui_fb_hline(uint32_t *fb, int x, int y, int w, uint32_t col) {
    ngui_fb_rect_fill(fb, x, y, w, 1, col);
}

static void ngui_fb_rect_border(uint32_t *fb, int x, int y, int w, int h, uint32_t col) {
    if (w <= 0 || h <= 0) return;
    ngui_fb_rect_fill(fb, x, y, w, 1, col);
    ngui_fb_rect_fill(fb, x, y + h - 1, w, 1, col);
    ngui_fb_rect_fill(fb, x, y, 1, h, col);
    ngui_fb_rect_fill(fb, x + w - 1, y, 1, h, col);
}

static void ngui_fb_text(uint32_t *fb, int x, int y, const char *str, uint32_t col, int scale) {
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
                    ngui_fb_rect_fill(fb, cx + gx * scale, y + gy * scale, scale, scale, col);
                }
            }
        }
        cx += 8 * scale;
    }
}

static void ngui_fb_text_clipped(uint32_t *fb, int x, int y, int max_chars,
                                 const char *str, uint32_t col, int scale) {
    if (!str || max_chars <= 0) return;
    char buf[256];
    int n = 0;
    while (str[n] && n < max_chars && n < (int)sizeof(buf) - 1) {
        buf[n] = (str[n] == '\r' || str[n] == '\n' || str[n] == '\t') ? ' ' : str[n];
        n++;
    }
    buf[n] = '\0';
    ngui_fb_text(fb, x, y, buf, col, scale);
}

static int ngui_write_ppm(const uint32_t *fb, const char *path) {
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    fprintf(f, "P6\n%d %d\n255\n", NGUI_W, NGUI_H);
    uint8_t row[NGUI_W * 3];
    for (int y = 0; y < NGUI_H; y++) {
        const uint32_t *src = fb + y * NGUI_W;
        for (int x = 0; x < NGUI_W; x++) {
            uint32_t px = src[x];
            row[x * 3 + 0] = (uint8_t)((px >> 16) & 0xFFU);
            row[x * 3 + 1] = (uint8_t)((px >> 8) & 0xFFU);
            row[x * 3 + 2] = (uint8_t)(px & 0xFFU);
        }
        if (fwrite(row, 1, sizeof(row), f) != sizeof(row)) {
            fclose(f);
            return -1;
        }
    }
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
    NG_ACT_VAULT_GEN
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
    int mouse_x, mouse_y;
    NguiHitBox hits[NGUI_MAX_HITS];
    int hit_count;
} NguiState;

static const char *ngui_sample_names[3] = {
    "HELLO (42)",
    "SECRET FORMULA",
    "LOOP SUM"
};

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
 * 9. UI Rendering (4 Tabs + Header + Hitbox Registration)
 * ========================================================================= */

static int ngui_in_rect(int mx, int my, int x, int y, int w, int h) {
    return mx >= x && mx < x + w && my >= y && my < y + h;
}

static void ngui_add_hit(NguiState *st, int x, int y, int w, int h, int action, int param) {
    if (st->hit_count >= NGUI_MAX_HITS) return;
    NguiHitBox *hb = &st->hits[st->hit_count++];
    hb->x = x; hb->y = y; hb->w = w; hb->h = h;
    hb->action = action; hb->param = param;
}

static void ngui_draw_button(uint32_t *fb, NguiState *st, int x, int y, int w, int h,
                             const char *label, uint32_t bg, uint32_t bg_hov,
                             uint32_t border, uint32_t txt, int action, int param) {
    int hov = ngui_in_rect(st->mouse_x, st->mouse_y, x, y, w, h);
    ngui_fb_rect_fill(fb, x, y, w, h, hov ? bg_hov : bg);
    ngui_fb_rect_border(fb, x, y, w, h, hov ? NG_TEXT : border);
    int tw = (int)strlen(label) * 8;
    int tx = x + (w - tw) / 2;
    int ty = y + (h - 8) / 2;
    ngui_fb_text(fb, tx, ty, label, txt, 1);
    ngui_add_hit(st, x, y, w, h, action, param);
}

static void ngui_draw_preset_cards(uint32_t *fb, NguiState *st, int x, int y, int w) {
    static const char *titles[3] = { "FAST", "STANDARD", "MAX SHIELD" };
    static const char *descs[3] = {
        "Normal native compile (fastest, for testing)",
        "Forge-Bind + Encrypted Strings",
        "Forge-Bind + --shield=max + Enc Strings"
    };
    for (int i = 0; i < 3; i++) {
        int cy = y + i * 64;
        int ch = 56;
        int active = (st->preset_idx == i);
        int hov = ngui_in_rect(st->mouse_x, st->mouse_y, x, cy, w, ch);
        uint32_t bg = active ? NG_PANEL_ALT : (hov ? NG_PANEL_ALT : NG_PANEL);
        uint32_t bd = active ? NG_CRIMSON : (hov ? NG_BORDER_HOV : NG_BORDER);
        ngui_fb_rect_fill(fb, x, cy, w, ch, bg);
        ngui_fb_rect_border(fb, x, cy, w, ch, bd);
        if (active) {
            ngui_fb_rect_fill(fb, x, cy, 4, ch, NG_CRIMSON);
        }
        ngui_fb_text(fb, x + 14, cy + 12, titles[i], active ? NG_TEXT : NG_TEXT, 1);
        if (active) {
            ngui_fb_text(fb, x + w - 76, cy + 12, "[ACTIVE]", NG_CRIMSON, 1);
        }
        ngui_fb_text_clipped(fb, x + 14, cy + 32, (w - 24) / 8, descs[i], NG_MUTED, 1);
        ngui_add_hit(st, x, cy, w, ch, NG_ACT_PRESET, i);
    }
}

static void ngui_draw_console(uint32_t *fb, const NguiState *st, int x, int y, int w, int h) {
    ngui_fb_rect_fill(fb, x, y, w, h, NG_CODE_BG);
    ngui_fb_rect_border(fb, x, y, w, h, NG_BORDER);
    ngui_fb_rect_fill(fb, x + 1, y + 1, w - 2, 24, NG_PANEL);
    ngui_fb_hline(fb, x, y + 25, w, NG_BORDER);

    ngui_fb_text(fb, x + 12, y + 9, "CONSOLE OUTPUT", NG_TEXT, 1);
    const char *st_lbl = st->console_status > 0 ? "STATUS: OK"
                       : (st->console_status < 0 ? "STATUS: ERROR" : "STATUS: READY");
    uint32_t st_col = st->console_status > 0 ? NG_GREEN
                    : (st->console_status < 0 ? NG_CRIMSON : NG_MUTED);
    ngui_fb_text(fb, x + w - (int)strlen(st_lbl) * 8 - 12, y + 9, st_lbl, st_col, 1);

    int max_cols = (w - 24) / 8;
    int ly = y + 34;
    if (st->cmd_line[0]) {
        char cl[540];
        snprintf(cl, sizeof(cl), "$ %s", st->cmd_line);
        ngui_fb_text_clipped(fb, x + 12, ly, max_cols, cl, NG_MUTED, 1);
        ly += 14;
    }

    const char *p = st->console_out;
    int max_y = y + h - 12;
    while (*p && ly < max_y) {
        const char *nl = strchr(p, '\n');
        int line_len = nl ? (int)(nl - p) : (int)strlen(p);
        char line[160];
        int copy_n = line_len < max_cols ? line_len : max_cols;
        if (copy_n >= (int)sizeof(line)) copy_n = (int)sizeof(line) - 1;
        memcpy(line, p, (size_t)copy_n);
        line[copy_n] = '\0';
        ngui_fb_text(fb, x + 12, ly, line, NG_TEXT, 1);
        ly += 12;
        if (!nl) break;
        p = nl + 1;
    }
}

static void ngui_render_tab0(uint32_t *fb, NguiState *st) {
    /* Step guide banner */
    ngui_fb_rect_fill(fb, 16, 100, 928, 30, NG_PANEL);
    ngui_fb_rect_border(fb, 16, 100, 928, 30, NG_BORDER);
    ngui_fb_rect_fill(fb, 16, 100, 4, 30, NG_CRIMSON);
    ngui_fb_text(fb, 30, 111,
                 "STEP 1: PICK SAMPLE   ->   STEP 2: PICK SECURITY   ->   STEP 3: CLICK BUILD & RUN",
                 NG_TEXT, 1);

    /* Left Column: Sample Picker + Source Preview */
    ngui_fb_rect_fill(fb, 16, 142, 452, 280, NG_PANEL);
    ngui_fb_rect_border(fb, 16, 142, 452, 280, NG_BORDER);
    ngui_fb_text(fb, 28, 154, "1. SAMPLE PROGRAM (.JDS)", NG_TEXT, 1);

    int bx = 28;
    int bw = 138;
    for (int i = 0; i < 3; i++) {
        int act = (st->sample_idx == i);
        ngui_draw_button(fb, st, bx + i * (bw + 7), 172, bw, 28,
                         ngui_sample_names[i],
                         act ? NG_CRIMSON_DIM : NG_INPUT,
                         act ? NG_CRIMSON_DIM : NG_PANEL_ALT,
                         act ? NG_CRIMSON : NG_BORDER,
                         act ? NG_TEXT : NG_MUTED,
                         NG_ACT_SAMPLE, i);
    }

    /* Code preview box */
    ngui_fb_rect_fill(fb, 28, 208, 428, 202, NG_CODE_BG);
    ngui_fb_rect_border(fb, 28, 208, 428, 202, NG_BORDER);
    const char *p = ngui_sample_code[st->sample_idx % 3];
    int cy = 218;
    int lno = 1;
    while (*p && cy < 398) {
        const char *nl = strchr(p, '\n');
        int len = nl ? (int)(nl - p) : (int)strlen(p);
        char num[16];
        snprintf(num, sizeof(num), "%2d", lno++);
        ngui_fb_text(fb, 36, cy, num, NG_MUTED, 1);
        char line[64];
        int cn = len < 46 ? len : 46;
        memcpy(line, p, (size_t)cn);
        line[cn] = '\0';
        uint32_t col = (strncmp(line, "//", 2) == 0) ? NG_GREEN : NG_TEXT;
        ngui_fb_text(fb, 62, cy, line, col, 1);
        cy += 14;
        if (!nl) break;
        p = nl + 1;
    }

    /* Right Column: Security Presets + Build & Run */
    ngui_fb_rect_fill(fb, 484, 142, 460, 280, NG_PANEL);
    ngui_fb_rect_border(fb, 484, 142, 460, 280, NG_BORDER);
    ngui_fb_text(fb, 496, 154, "2. SECURITY PRESET", NG_TEXT, 1);
    ngui_draw_preset_cards(fb, st, 496, 172, 436);

    ngui_draw_button(fb, st, 496, 368, 436, 42, "BUILD & RUN NOW",
                     NG_CRIMSON, NG_CRIMSON_HOV, NG_CRIMSON, NG_WHITE,
                     NG_ACT_QUICK_RUN, 0);

    /* Bottom Console */
    ngui_draw_console(fb, st, 16, 434, 928, 190);
}

static void ngui_render_tab1(uint32_t *fb, NguiState *st) {
    /* Left Column: File List */
    ngui_fb_rect_fill(fb, 16, 100, 452, 322, NG_PANEL);
    ngui_fb_rect_border(fb, 16, 100, 452, 322, NG_BORDER);
    ngui_fb_text(fb, 28, 114, "WORKSPACE FILES (.JDS / .JJS / .JUD)", NG_TEXT, 1);
    ngui_draw_button(fb, st, 376, 107, 80, 22, "REFRESH",
                     NG_INPUT, NG_PANEL_ALT, NG_BORDER, NG_TEXT,
                     NG_ACT_FILE_REFRESH, 0);

    ngui_fb_rect_fill(fb, 28, 138, 428, 272, NG_INPUT);
    ngui_fb_rect_border(fb, 28, 138, 428, 272, NG_BORDER);
    if (st->file_count == 0) {
        ngui_fb_text(fb, 68, 260, "NO .JDS / .JJS / .JUD FILES IN CURRENT DIR", NG_MUTED, 1);
    } else {
        int show = st->file_count < 10 ? st->file_count : 10;
        for (int i = 0; i < show; i++) {
            int ry = 142 + i * 26;
            int sel = (st->file_selected == i);
            int hov = ngui_in_rect(st->mouse_x, st->mouse_y, 32, ry, 420, 24);
            if (sel) {
                ngui_fb_rect_fill(fb, 32, ry, 420, 24, NG_CRIMSON_DIM);
                ngui_fb_rect_border(fb, 32, ry, 420, 24, NG_CRIMSON);
            } else if (hov) {
                ngui_fb_rect_fill(fb, 32, ry, 420, 24, NG_PANEL_ALT);
            }
            ngui_fb_text_clipped(fb, 42, ry + 8, 48, st->files[i],
                                 sel ? NG_WHITE : NG_TEXT, 1);
            ngui_add_hit(st, 32, ry, 420, 24, NG_ACT_FILE_SELECT, i);
        }
    }

    /* Right Column: Selected File + Presets + Action Buttons */
    ngui_fb_rect_fill(fb, 484, 100, 460, 322, NG_PANEL);
    ngui_fb_rect_border(fb, 484, 100, 460, 322, NG_BORDER);
    char sel_lbl[160];
    snprintf(sel_lbl, sizeof(sel_lbl), "SELECTED: %s",
             (st->file_selected >= 0 && st->file_selected < st->file_count)
                 ? st->files[st->file_selected] : "(NONE)");
    ngui_fb_text_clipped(fb, 496, 114, 54, sel_lbl, NG_TEXT, 1);

    ngui_draw_preset_cards(fb, st, 496, 138, 436);

    ngui_draw_button(fb, st, 496, 336, 152, 36, "FORGE-BIND ONLY",
                     NG_INPUT, NG_PANEL_ALT, NG_BORDER, NG_TEXT,
                     NG_ACT_FILE_BIND, 0);
    ngui_draw_button(fb, st, 656, 336, 132, 36, "BUILD",
                     NG_CRIMSON, NG_CRIMSON_HOV, NG_CRIMSON, NG_WHITE,
                     NG_ACT_FILE_BUILD, 0);
    ngui_draw_button(fb, st, 796, 336, 136, 36, "RUN BINARY",
                     NG_GREEN_DIM, NG_GREEN, NG_GREEN, NG_WHITE,
                     NG_ACT_FILE_RUN, 0);

    ngui_fb_text(fb, 496, 388, "OUTPUT BINARY: /tmp/judecca_file_bin", NG_MUTED, 1);

    /* Bottom Console */
    ngui_draw_console(fb, st, 16, 434, 928, 190);
}

static void ngui_render_tab2(uint32_t *fb, NguiState *st) {
    /* Top Bar: CLI Flag Hint + Test Button */
    ngui_fb_rect_fill(fb, 16, 100, 928, 44, NG_PANEL);
    ngui_fb_rect_border(fb, 16, 100, 928, 44, NG_BORDER);
    char flag_txt[128];
    snprintf(flag_txt, sizeof(flag_txt),
             "CLI FLAG:  ./judeccaFIR build app.jds -o app --2fa-discord 127.0.0.1:%d",
             st->port);
    ngui_fb_text(fb, 28, 118, flag_txt, NG_TEXT, 1);
    ngui_draw_button(fb, st, 756, 108, 176, 28, "SEND TEST REQUEST",
                     NG_CRIMSON, NG_CRIMSON_HOV, NG_CRIMSON, NG_WHITE,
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

    /* Pending Requests Panel */
    ngui_fb_rect_fill(fb, 16, 156, 928, 248, NG_PANEL);
    ngui_fb_rect_border(fb, 16, 156, 928, 248, NG_BORDER);
    ngui_fb_text(fb, 28, 168, "PENDING APPROVAL REQUESTS", NG_TEXT, 1);
    ngui_fb_hline(fb, 16, 188, 928, NG_BORDER);

    ngui_fb_text(fb, 28, 196, "REQ ID", NG_MUTED, 1);
    ngui_fb_text(fb, 180, 196, "PROJECT", NG_MUTED, 1);
    ngui_fb_text(fb, 420, 196, "HOST", NG_MUTED, 1);
    ngui_fb_text(fb, 600, 196, "TTL", NG_MUTED, 1);
    ngui_fb_text(fb, 730, 196, "DECISION", NG_MUTED, 1);
    ngui_fb_hline(fb, 16, 210, 928, NG_BORDER);

    time_t now = time(NULL);
    int row = 0;
    for (int i = 0; i < NGUI_MAX_PENDING && row < 5; i++) {
        if (!pend_snap[i].used || pend_snap[i].state != 0) continue;
        int ry = 218 + row * 34;
        ngui_fb_rect_fill(fb, 24, ry, 912, 30, NG_INPUT);
        ngui_fb_rect_border(fb, 24, ry, 912, 30, NG_BORDER);

        ngui_fb_text_clipped(fb, 32, ry + 11, 16, pend_snap[i].id, NG_TEXT, 1);
        ngui_fb_text_clipped(fb, 180, ry + 11, 28, pend_snap[i].project, NG_TEXT, 1);
        ngui_fb_text_clipped(fb, 420, ry + 11, 20, pend_snap[i].host, NG_MUTED, 1);

        long left = (long)(pend_snap[i].expires - now);
        if (left < 0) left = 0;
        char ttl_s[32];
        snprintf(ttl_s, sizeof(ttl_s), "%lds", left);
        ngui_fb_text(fb, 600, ry + 11, ttl_s, NG_TEXT, 1);

        ngui_draw_button(fb, st, 720, ry + 3, 96, 24, "APPROVE",
                         NG_GREEN_DIM, NG_GREEN, NG_GREEN, NG_WHITE,
                         NG_ACT_2FA_APPROVE, i);
        ngui_draw_button(fb, st, 826, ry + 3, 96, 24, "DENY",
                         NG_RED_DIM, NG_CRIMSON, NG_CRIMSON, NG_WHITE,
                         NG_ACT_2FA_DENY, i);
        row++;
    }
    if (row == 0) {
        ngui_fb_text(fb, 164, 290,
                     "NO PENDING REQUESTS - CLICK 'SEND TEST REQUEST' OR RUN --2fa-discord",
                     NG_MUTED, 1);
    }

    /* Recent History Panel */
    ngui_fb_rect_fill(fb, 16, 416, 928, 208, NG_PANEL);
    ngui_fb_rect_border(fb, 16, 416, 928, 208, NG_BORDER);
    ngui_fb_text(fb, 28, 428, "RECENT HISTORY", NG_TEXT, 1);
    ngui_fb_hline(fb, 16, 446, 928, NG_BORDER);

    if (hist_n == 0) {
        ngui_fb_text(fb, 28, 464, "No approval decisions recorded yet.", NG_MUTED, 1);
    } else {
        int show = hist_n < 8 ? hist_n : 8;
        for (int i = 0; i < show; i++) {
            int hy = 456 + i * 20;
            struct tm tmv;
            localtime_r(&hist_snap[i].ts, &tmv);
            char ts_s[16];
            snprintf(ts_s, sizeof(ts_s), "%02d:%02d:%02d",
                     tmv.tm_hour, tmv.tm_min, tmv.tm_sec);
            ngui_fb_text(fb, 28, hy, ts_s, NG_MUTED, 1);
            ngui_fb_text_clipped(fb, 112, hy, 16, hist_snap[i].id, NG_TEXT, 1);
            ngui_fb_text_clipped(fb, 260, hy, 28, hist_snap[i].project, NG_TEXT, 1);
            ngui_fb_text_clipped(fb, 520, hy, 22, hist_snap[i].host, NG_MUTED, 1);
            uint32_t acol = strcmp(hist_snap[i].action, "APPROVED") == 0 ? NG_GREEN
                          : (strcmp(hist_snap[i].action, "DENIED") == 0 ? NG_CRIMSON : NG_MUTED);
            ngui_fb_text(fb, 760, hy, hist_snap[i].action, acol, 1);
        }
    }
}

static void ngui_render_tab3(uint32_t *fb, NguiState *st) {
    /* Left Column: Step Guide + PIN + Vault Path + Generate */
    ngui_fb_rect_fill(fb, 16, 100, 452, 524, NG_PANEL);
    ngui_fb_rect_border(fb, 16, 100, 452, 524, NG_BORDER);

    /* Step-by-step guide box */
    ngui_fb_rect_fill(fb, 28, 114, 428, 96, NG_INPUT);
    ngui_fb_rect_border(fb, 28, 114, 428, 96, NG_BORDER);
    ngui_fb_rect_fill(fb, 28, 114, 4, 96, NG_CRIMSON);
    ngui_fb_text(fb, 42, 126, "HOW TO SET UP TOTP 2FA VAULT", NG_TEXT, 1);
    ngui_fb_text(fb, 42, 148, "1. Type PIN below (default: 1234)", NG_MUTED, 1);
    ngui_fb_text(fb, 42, 166, "2. Click GENERATE VAULT & QR", NG_MUTED, 1);
    ngui_fb_text(fb, 42, 184, "3. Scan QR with Phone Authenticator App", NG_MUTED, 1);

    /* PIN input */
    ngui_fb_text(fb, 28, 230, "VAULT PIN (CLICK BOX TO TYPE)", NG_TEXT, 1);
    int pin_hov = ngui_in_rect(st->mouse_x, st->mouse_y, 28, 248, 428, 38);
    ngui_fb_rect_fill(fb, 28, 248, 428, 38, NG_INPUT);
    ngui_fb_rect_border(fb, 28, 248, 428, 38,
                        st->pin_focused ? NG_CRIMSON : (pin_hov ? NG_BORDER_HOV : NG_BORDER));
    char pin_disp[48];
    snprintf(pin_disp, sizeof(pin_disp), "%s%s", st->pin, st->pin_focused ? "_" : "");
    ngui_fb_text(fb, 40, 263, pin_disp, NG_TEXT, 1);
    ngui_add_hit(st, 28, 248, 428, 38, NG_ACT_PIN_FOCUS, 0);

    /* Vault path display */
    ngui_fb_text(fb, 28, 306, "VAULT FILE PATH", NG_TEXT, 1);
    ngui_fb_rect_fill(fb, 28, 324, 428, 36, NG_INPUT);
    ngui_fb_rect_border(fb, 28, 324, 428, 36, NG_BORDER);
    ngui_fb_text(fb, 40, 338, st->vault_path, NG_MUTED, 1);

    /* Big Generate button */
    ngui_draw_button(fb, st, 28, 384, 428, 46, "GENERATE VAULT & QR",
                     NG_CRIMSON, NG_CRIMSON_HOV, NG_CRIMSON, NG_WHITE,
                     NG_ACT_VAULT_GEN, 0);

    /* Status box */
    ngui_fb_rect_fill(fb, 28, 450, 428, 158, NG_CODE_BG);
    ngui_fb_rect_border(fb, 28, 450, 428, 158, NG_BORDER);
    ngui_fb_text(fb, 40, 464, "VAULT STATUS", NG_MUTED, 1);
    uint32_t scol = st->vault_ok > 0 ? NG_GREEN : (st->vault_ok < 0 ? NG_CRIMSON : NG_MUTED);
    const char *msg = st->vault_status[0] ? st->vault_status : "Ready. Click Generate to initialize vault.";
    /* Wrap status across 3 lines */
    int mlen = (int)strlen(msg);
    for (int line = 0; line < 3 && line * 48 < mlen; line++) {
        ngui_fb_text_clipped(fb, 40, 488 + line * 16, 48, msg + line * 48, scol, 1);
    }

    /* Right Column: QR Code Renderer */
    ngui_fb_rect_fill(fb, 484, 100, 460, 524, NG_PANEL);
    ngui_fb_rect_border(fb, 484, 100, 460, 524, NG_BORDER);
    ngui_fb_text(fb, 496, 114, "AUTHENTICATOR QR CODE (ISO/IEC 18004)", NG_TEXT, 1);

    int qbox_x = 544, qbox_y = 140, qbox_s = 340;
    if (st->qr.size <= 0) {
        ngui_fb_rect_fill(fb, qbox_x, qbox_y, qbox_s, qbox_s, NG_CODE_BG);
        ngui_fb_rect_border(fb, qbox_x, qbox_y, qbox_s, qbox_s, NG_BORDER);
        ngui_fb_text(fb, qbox_x + 58, qbox_y + 162, "CLICK GENERATE TO CREATE QR", NG_MUTED, 1);
    } else {
        int qsz = st->qr.size;
        int total_mod = qsz + 8; /* 4-module quiet zone each side */
        int mod_px = qbox_s / total_mod;
        if (mod_px < 2) mod_px = 2;
        int draw_s = total_mod * mod_px;
        int ox = qbox_x + (qbox_s - draw_s) / 2;
        int oy = qbox_y + (qbox_s - draw_s) / 2;
        ngui_fb_rect_fill(fb, ox, oy, draw_s, draw_s, NG_WHITE);
        for (int my = 0; my < qsz; my++) {
            for (int mx = 0; mx < qsz; mx++) {
                if (st->qr.modules[my * qsz + mx]) {
                    ngui_fb_rect_fill(fb, ox + (mx + 4) * mod_px, oy + (my + 4) * mod_px,
                                      mod_px, mod_px, NG_BLACK);
                }
            }
        }
    }

    /* OTPAUTH URI box below QR */
    ngui_fb_rect_fill(fb, 496, 496, 436, 112, NG_CODE_BG);
    ngui_fb_rect_border(fb, 496, 496, 436, 112, NG_BORDER);
    ngui_fb_text(fb, 508, 508, "OTPAUTH URI", NG_MUTED, 1);
    if (st->otp_uri[0]) {
        int ulen = (int)strlen(st->otp_uri);
        for (int l = 0; l < 4 && l * 50 < ulen; l++) {
            ngui_fb_text_clipped(fb, 508, 528 + l * 16, 50, st->otp_uri + l * 50, NG_TEXT, 1);
        }
    } else {
        ngui_fb_text(fb, 508, 532, "(not generated yet)", NG_MUTED, 1);
    }
}

static void ngui_render_frame(uint32_t *fb, NguiState *st) {
    st->hit_count = 0;
    ngui_fb_rect_fill(fb, 0, 0, NGUI_W, NGUI_H, NG_BG);

    /* Header Bar (48px) */
    ngui_fb_rect_fill(fb, 0, 0, NGUI_W, 48, NG_PANEL);
    ngui_fb_hline(fb, 0, 47, NGUI_W, NG_BORDER);
    ngui_fb_rect_fill(fb, 16, 14, 10, 20, NG_CRIMSON);
    ngui_fb_text(fb, 36, 16, "JUDECCA FIR v1.3.4", NG_TEXT, 2);
    ngui_fb_text(fb, 344, 21, "NATIVE CONTROL CENTER", NG_MUTED, 1);

    /* Right-aligned 2FA status */
    char status_s[48];
    snprintf(status_s, sizeof(status_s), "2FA :%d %s",
             st->port, st->server_online ? "ONLINE" : "OFFLINE");
    int sw = (int)strlen(status_s) * 8;
    int sx = NGUI_W - sw - 20;
    ngui_fb_rect_fill(fb, sx - 16, 20, 8, 8, st->server_online ? NG_GREEN : NG_CRIMSON);
    ngui_fb_text(fb, sx, 20, status_s, st->server_online ? NG_GREEN : NG_CRIMSON, 1);

    /* Count active pending 2FA requests for tab badge */
    int pend_cnt = 0;
    pthread_mutex_lock(&st->mu);
    for (int i = 0; i < NGUI_MAX_PENDING; i++) {
        if (st->pending[i].used && st->pending[i].state == 0) pend_cnt++;
    }
    pthread_mutex_unlock(&st->mu);

    /* Tab Strip (40px, y=48..87) */
    ngui_fb_rect_fill(fb, 0, 48, NGUI_W, 40, NG_PANEL);
    ngui_fb_hline(fb, 0, 87, NGUI_W, NG_BORDER);
    char tab2_lbl[32];
    if (pend_cnt > 0) snprintf(tab2_lbl, sizeof(tab2_lbl), "03 2FA APPROVALS [%d]", pend_cnt);
    else snprintf(tab2_lbl, sizeof(tab2_lbl), "03 2FA APPROVALS");
    const char *tab_labels[4] = {
        "01 QUICK START",
        "02 BUILD FILE",
        tab2_lbl,
        "04 OTP VAULT & QR"
    };
    int tw = NGUI_W / 4;
    for (int i = 0; i < 4; i++) {
        int tx = i * tw;
        int act = (st->tab == i);
        int hov = ngui_in_rect(st->mouse_x, st->mouse_y, tx, 48, tw, 40);
        ngui_fb_rect_fill(fb, tx, 48, tw, 39, act ? NG_BG : (hov ? NG_PANEL_ALT : NG_PANEL));
        if (i > 0) ngui_fb_rect_fill(fb, tx, 48, 1, 39, NG_BORDER);
        if (act) ngui_fb_rect_fill(fb, tx, 85, tw, 3, NG_CRIMSON);
        int lw = (int)strlen(tab_labels[i]) * 8;
        ngui_fb_text(fb, tx + (tw - lw) / 2, 64, tab_labels[i],
                     act ? NG_TEXT : (hov ? NG_TEXT : NG_MUTED), 1);
        ngui_add_hit(st, tx, 48, tw, 40, NG_ACT_TAB, i);
    }

    /* Active Tab Workspace */
    switch (st->tab) {
        case 0: ngui_render_tab0(fb, st); break;
        case 1: ngui_render_tab1(fb, st); break;
        case 2: ngui_render_tab2(fb, st); break;
        case 3: ngui_render_tab3(fb, st); break;
        default: ngui_render_tab0(fb, st); break;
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
    st->file_selected = -1;
    st->server_fd = -1;
    snprintf(st->pin, sizeof(st->pin), "1234");
    snprintf(st->vault_path, sizeof(st->vault_path), "./judecca.vault");
    snprintf(st->console_out, sizeof(st->console_out),
             "Select a sample & security preset, then click BUILD & RUN NOW.");

    if (share_arg && strlen(share_arg) >= 16) {
        snprintf(st->share_hex, sizeof(st->share_hex), "%.64s", share_arg);
    } else if (ngui_rand_hex(st->share_hex, 32) != 0) {
        snprintf(st->share_hex, sizeof(st->share_hex),
                 "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    }

    ngui_scan_files(st);

    uint32_t *fb = (uint32_t *)malloc((size_t)NGUI_W * (size_t)NGUI_H * sizeof(uint32_t));
    if (!fb) {
        pthread_mutex_destroy(&st->mu);
        free(st);
        return 1;
    }

    /* Headless PPM snapshot mode for automated visual QA */
    if (dump_ppm) {
        st->server_online = 1;
        ngui_render_frame(fb, st);
        int wrc = ngui_write_ppm(fb, dump_ppm);
        free(fb);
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
        free(fb);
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
        free(fb);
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
    NguiWindow win = x11.XCreateSimpleWindow(dpy, root, 80, 60, NGUI_W, NGUI_H, 0, black, black);
    x11.XStoreName(dpy, win, "JUDECCA FIR v1.3.4 -- Native Control Center");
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
                                  (char *)fb, NGUI_W, NGUI_H, 32, NGUI_W * 4);

    st->dirty = 1;
    int running = 1;
    int tick = 0;

    while (running) {
        while (x11.XPending(dpy) > 0) {
            NguiXEvent ev;
            x11.XNextEvent(dpy, &ev);
            if (ev.type == NG_EV_EXPOSE) {
                st->dirty = 1;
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
            ngui_render_frame(fb, st);
            x11.XPutImage(dpy, win, gc, ximg, 0, 0, 0, 0, NGUI_W, NGUI_H);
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

    free(fb);
    pthread_mutex_destroy(&st->mu);
    free(st);
    return 0;
}

#ifdef FIR_NATIVE_GUI_STANDALONE
int main(int argc, char **argv) {
    return fir_cmd_native_gui(argc, argv, argv[0]);
}
#endif
