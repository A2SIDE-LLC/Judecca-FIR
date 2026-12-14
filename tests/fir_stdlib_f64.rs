use std::fs;
use std::path::PathBuf;
use std::process::Command;

use judecca::fir_stdlib::{emit_fir_stdlib_c, speck128_mask_f64, FirHostcallTable};

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_judecca"))
}

#[test]
fn fir_stdlib_f64_fs_net_gui_real_execution() {
    let dir = std::env::temp_dir().join(format!(
        "judecca_fir_stdlib_e2e_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let seed_a: u64 = 0x1357_9bdf_2468_ace0;
    let seed_b: u64 = 0xfedc_ba98_7654_3210;

    let table_a = FirHostcallTable::from_seed(seed_a);
    let table_b = FirHostcallTable::from_seed(seed_b);
    assert_ne!(
        table_a.f64_add, table_b.f64_add,
        "different isa_seed must assign different hostcall IDs"
    );
    assert_ne!(
        table_a.all_ids(),
        table_b.all_ids(),
        "hostcall tables for different isa_seed must differ"
    );

    // Prepare Speck128-masked IEEE-754 constants for seed_a
    let mask_key: [u64; 2] = [0x0123_4567_89ab_cdef, 0xf0e1_d2c3_b4a5_9687];
    let pi_val: f64 = 3.141_592_653_589_793;
    let neg_val: f64 = -42.75;
    let masked_pi = speck128_mask_f64(pi_val, mask_key, 7, seed_a);
    let masked_neg = speck128_mask_f64(neg_val, mask_key, 19, seed_a);
    assert_ne!(masked_pi, pi_val.to_bits());
    assert_ne!(masked_neg, neg_val.to_bits());

    // Emit C99 runtime for seed_a
    let stdlib_c = dir.join("fir_stdlib.c");
    fs::write(&stdlib_c, emit_fir_stdlib_c(seed_a)).unwrap();

    let fs_file = dir.join("sample.txt");
    let ppm_file = dir.join("canvas.ppm");

    // Write C99 test harness exercising all 4 subsystems: f64, FS, TCP socket, GUI PPM
    let harness_c = dir.join("harness.c");
    let harness_src = format!(
        r#"#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <math.h>
#include <pthread.h>

extern uint64_t fir_hostcall(uint16_t hc_id, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5);
extern uint64_t fir_f64_add(uint64_t a, uint64_t b);
extern uint64_t fir_f64_sub(uint64_t a, uint64_t b);
extern uint64_t fir_f64_mul(uint64_t a, uint64_t b);
extern uint64_t fir_f64_div(uint64_t a, uint64_t b);
extern uint64_t fir_f64_sqrt(uint64_t a);
extern int64_t  fir_f64_ftoi(uint64_t a);
extern uint64_t fir_f64_itof(int64_t v);
extern int64_t  fir_f64_cmp(uint64_t a, uint64_t b);
extern uint64_t fir_f64_unmask(uint64_t masked_bits, uint64_t k0, uint64_t k1, uint64_t slot);

extern int64_t fir_fs_read(const char *path, void *buf, size_t max_len);
extern int64_t fir_fs_write(const char *path, const void *buf, size_t len);
extern int64_t fir_fs_exists(const char *path);
extern int64_t fir_fs_size(const char *path);

extern int64_t fir_net_listen(const char *bind_ip, uint16_t port, int backlog);
extern int64_t fir_net_accept(int64_t listen_fd);
extern int64_t fir_net_connect(const char *ip, uint16_t port);
extern int64_t fir_net_send(int64_t fd, const void *buf, size_t len);
extern int64_t fir_net_recv(int64_t fd, void *buf, size_t max_len);
extern int64_t fir_net_close(int64_t fd);
extern int32_t fir_net_local_port(int64_t fd);

extern int64_t fir_gui_open(int32_t width, int32_t height, const char *title);
extern int64_t fir_gui_pixel(int64_t id, int32_t x, int32_t y, uint32_t rgba);
extern int64_t fir_gui_rect(int64_t id, int32_t x, int32_t y, int32_t w, int32_t h, uint32_t rgba);
extern int64_t fir_gui_save_ppm(int64_t id, const char *path);
extern int64_t fir_gui_close(int64_t id);

static uint64_t to_bits(double v) {{ uint64_t b; memcpy(&b, &v, 8); return b; }}
static double from_bits(uint64_t b) {{ double v; memcpy(&v, &b, 8); return v; }}

typedef struct {{
    int64_t listen_fd;
    int ok;
}} ServerCtx;

static void *server_thread(void *arg) {{
    ServerCtx *ctx = (ServerCtx *)arg;
    int64_t cfd = fir_net_accept(ctx->listen_fd);
    if (cfd < 0) {{ ctx->ok = 0; return NULL; }}
    char buf[64];
    memset(buf, 0, sizeof(buf));
    int64_t n = fir_net_recv(cfd, buf, sizeof(buf) - 1);
    if (n != 13 || memcmp(buf, "PING_FIR_STD!", 13) != 0) {{
        fir_net_close(cfd);
        ctx->ok = 0;
        return NULL;
    }}
    const char *reply = "PONG_FIR_ACK!";
    int64_t s = fir_net_send(cfd, reply, 13);
    fir_net_close(cfd);
    ctx->ok = (s == 13);
    return NULL;
}}

int main(void) {{
    /* 1) f64 AOT: sqrt(3*3 + 4*4) == 5.0, 12.5 * 3.2 - 1.0 == 39.0, Speck128 unmask */
    uint64_t b3 = fir_f64_itof(3);
    uint64_t b4 = fir_f64_itof(4);
    uint64_t hyp = fir_f64_sqrt(fir_f64_add(fir_f64_mul(b3, b3), fir_f64_mul(b4, b4)));
    if (fir_f64_cmp(hyp, to_bits(5.0)) != 0 || fir_f64_ftoi(hyp) != 5) {{
        fprintf(stderr, "f64 hypot failed: %f\n", from_bits(hyp));
        return 10;
    }}
    uint64_t expr = fir_f64_sub(fir_f64_mul(to_bits(12.5), to_bits(3.2)), to_bits(1.0));
    if (fir_f64_cmp(expr, to_bits(39.0)) != 0 || fir_f64_ftoi(expr) != 39) {{
        fprintf(stderr, "f64 expr failed: %f\n", from_bits(expr));
        return 11;
    }}
    uint64_t div_res = fir_f64_div(expr, to_bits(2.0));
    if (fir_f64_cmp(div_res, to_bits(19.5)) != 0) {{
        fprintf(stderr, "f64 div failed: %f\n", from_bits(div_res));
        return 12;
    }}
    uint64_t unmasked_pi = fir_f64_unmask(0x{masked_pi:016x}ULL, 0x{k0:016x}ULL, 0x{k1:016x}ULL, 7ULL);
    uint64_t unmasked_neg = fir_f64_unmask(0x{masked_neg:016x}ULL, 0x{k0:016x}ULL, 0x{k1:016x}ULL, 19ULL);
    if (unmasked_pi != 0x{pi_bits:016x}ULL || unmasked_neg != 0x{neg_bits:016x}ULL) {{
        fprintf(stderr, "f64 unmask mismatch\n");
        return 13;
    }}
    /* Foreign seed hostcall ID must not match seed_a's f64_add */
    uint64_t wrong = fir_hostcall(0x{foreign_add:04x}u, to_bits(3.0), to_bits(4.0), 0, 0, 0, 0);
    if (wrong == to_bits(7.0)) {{
        fprintf(stderr, "foreign hostcall ID unexpectedly succeeded as f64_add\n");
        return 14;
    }}

    /* 2) Filesystem: write -> exists -> size -> read */
    const char *fs_path = "{fs_path}";
    const char *payload = "Judecca FIR stdlib filesystem verification 0123456789";
    size_t plen = strlen(payload);
    if (fir_fs_write(fs_path, payload, plen) != (int64_t)plen) return 20;
    if (fir_fs_exists(fs_path) != 1) return 21;
    if (fir_fs_size(fs_path) != (int64_t)plen) return 22;
    char rbuf[128];
    memset(rbuf, 0, sizeof(rbuf));
    if (fir_fs_read(fs_path, rbuf, sizeof(rbuf)) != (int64_t)plen) return 23;
    if (memcmp(rbuf, payload, plen) != 0) return 24;

    /* 3) TCP Socket loopback: server thread + client connect/send/recv */
    int64_t lfd = fir_net_listen("127.0.0.1", 0, 4);
    if (lfd < 0) return 30;
    int32_t port = fir_net_local_port(lfd);
    if (port <= 0) {{ fir_net_close(lfd); return 31; }}
    ServerCtx sctx = {{ lfd, 0 }};
    pthread_t tid;
    if (pthread_create(&tid, NULL, server_thread, &sctx) != 0) {{
        fir_net_close(lfd);
        return 32;
    }}
    int64_t sfd = fir_net_connect("127.0.0.1", (uint16_t)port);
    if (sfd < 0) {{ fir_net_close(lfd); return 33; }}
    if (fir_net_send(sfd, "PING_FIR_STD!", 13) != 13) {{
        fir_net_close(sfd); fir_net_close(lfd); return 34;
    }}
    char sbuf[32];
    memset(sbuf, 0, sizeof(sbuf));
    if (fir_net_recv(sfd, sbuf, sizeof(sbuf) - 1) != 13) {{
        fir_net_close(sfd); fir_net_close(lfd); return 35;
    }}
    fir_net_close(sfd);
    pthread_join(tid, NULL);
    fir_net_close(lfd);
    if (!sctx.ok || memcmp(sbuf, "PONG_FIR_ACK!", 13) != 0) return 36;

    /* 4) GUI Canvas: 64x64 software RGBA framebuffer -> P6 PPM */
    int64_t cid = fir_gui_open(64, 64, "FIR Test Canvas");
    if (cid < 1) return 40;
    if (fir_gui_rect(cid, 8, 8, 16, 12, 0x2080e0ffU) != 0) return 41;
    if (fir_gui_pixel(cid, 3, 5, 0xff4010ffU) != 0) return 42;
    int64_t ppm_written = fir_gui_save_ppm(cid, "{ppm_path}");
    if (ppm_written <= 0) return 43;
    if (fir_gui_close(cid) != 0) return 44;

    puts("ALL_4_OK");
    return 0;
}}
"#,
        masked_pi = masked_pi,
        masked_neg = masked_neg,
        k0 = mask_key[0],
        k1 = mask_key[1],
        pi_bits = pi_val.to_bits(),
        neg_bits = neg_val.to_bits(),
        foreign_add = table_b.f64_add,
        fs_path = fs_file.to_str().unwrap(),
        ppm_path = ppm_file.to_str().unwrap(),
    );
    fs::write(&harness_c, harness_src).unwrap();

    // Compile with cc -O2 -Wall -Wextra -std=c99 ... -lm -pthread
    let exe = dir.join("fir_stdlib_harness");
    let cc = Command::new("cc")
        .args([
            "-O2",
            "-Wall",
            "-Wextra",
            "-std=c99",
            "-o",
            exe.to_str().unwrap(),
            harness_c.to_str().unwrap(),
            stdlib_c.to_str().unwrap(),
            "-lm",
            "-pthread",
        ])
        .output()
        .unwrap();
    assert!(
        cc.status.success(),
        "C99 compile failed:\n{}",
        String::from_utf8_lossy(&cc.stderr)
    );

    // Execute in headless mode
    let run = Command::new(&exe)
        .env("FIR_GUI_HEADLESS", "1")
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "harness exited with {:?}: stderr={}",
        run.status.code(),
        String::from_utf8_lossy(&run.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&run.stdout).trim(), "ALL_4_OK");

    // Validate generated P6 PPM image header & pixel data
    let ppm = fs::read(&ppm_file).unwrap();
    let header = b"P6\n64 64\n255\n";
    assert!(ppm.starts_with(header), "invalid PPM P6 header");
    let pixels = &ppm[header.len()..];
    assert_eq!(pixels.len(), 64 * 64 * 3, "unexpected PPM RGB byte count");
    // Pixel (0, 0): background black
    assert_eq!(&pixels[0..3], &[0x00, 0x00, 0x00]);
    // Pixel (3, 5): 0xff4010ff -> RGB (0xff, 0x40, 0x10)
    let p_idx = (5 * 64 + 3) * 3;
    assert_eq!(&pixels[p_idx..p_idx + 3], &[0xff, 0x40, 0x10]);
    // Inside rect (8..24, 8..20), e.g. (10, 10): 0x2080e0ff -> RGB (0x20, 0x80, 0xe0)
    let r_idx = (10 * 64 + 10) * 3;
    assert_eq!(&pixels[r_idx..r_idx + 3], &[0x20, 0x80, 0xe0]);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_fir_stdlib_emit_and_build_with_stdlib() {
    let dir = std::env::temp_dir().join(format!(
        "judecca_fir_stdlib_cli_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // 1) `judecca fir-stdlib-emit -o <path.c>`
    let emitted = dir.join("emitted_stdlib.c");
    let emit_out = Command::new(bin())
        .args(["fir-stdlib-emit", "-o", emitted.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        emit_out.status.success(),
        "fir-stdlib-emit failed: {}",
        String::from_utf8_lossy(&emit_out.stderr)
    );
    let emitted_src = fs::read_to_string(&emitted).unwrap();
    assert!(emitted_src.contains("enum FIR_HOSTCALL"));
    assert!(emitted_src.contains("fir_hostcall("));
    assert!(emitted_src.contains("fir_f64_unmask("));

    // 2) `judecca build <src.jud> --fir --with-stdlib -o <elf>`
    let src = dir.join("demo.jud");
    fs::write(
        &src,
        "%u8;\n:main_fn<a:word b:word> -> word { a b +; };\n",
    )
    .unwrap();
    let elf = dir.join("demo_with_stdlib");
    let build_out = Command::new(bin())
        .args([
            "build",
            src.to_str().unwrap(),
            "--fir",
            "--with-stdlib",
            "--function",
            "main_fn",
            "--argument",
            "19",
            "--argument",
            "23",
            "--print-result",
            "-o",
            elf.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        build_out.status.success(),
        "build --fir --with-stdlib failed: {}",
        String::from_utf8_lossy(&build_out.stderr)
    );
    let run = Command::new(&elf).output().unwrap();
    assert!(run.status.success());
    assert_eq!(String::from_utf8_lossy(&run.stdout).trim(), "42");

    let _ = fs::remove_dir_all(&dir);
}
