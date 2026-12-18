/*
 * fir_tui_wizard.c — Beginner-friendly, zero-dependency, pure-C99 Interactive
 * Terminal Wizard (TUI) for JUDECCA FIR v1.4.11 (`judeccaFIR` / `judeccaFIR wizard`).
 *
 * Designed to be included directly into runtime/selfhost_driver.c or compiled
 * standalone. Uses only POSIX fork()/execv() — zero system() or popen() calls.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef FIR_2FA_C_INCLUDED
static void fir_2fa_memzero(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0;
    }
}
#endif

extern int fir_cmd_native_gui(int argc, char **argv, const char *self_exe);

/* ANSI styles */
#define FIR_WIZ_CRIMSON "\033[31m"
#define FIR_WIZ_GREEN   "\033[32m"
#define FIR_WIZ_YELLOW  "\033[33m"
#define FIR_WIZ_CYAN    "\033[36m"
#define FIR_WIZ_DIM     "\033[90m"
#define FIR_WIZ_BOLD    "\033[1m"
#define FIR_WIZ_RESET   "\033[0m"

#define FIR_WIZ_VERSION   "v1.4.11"
#define FIR_WIZ_MAX_FILES 64
#define FIR_WIZ_PATH_MAX  256

typedef enum {
    FIR_WIZ_LANG_KO = 0,
    FIR_WIZ_LANG_EN = 1,
    FIR_WIZ_LANG_JA = 2
} FirWizLang;

typedef struct {
    const char *lang_code;
    const char *subtitle;
    const char *cwd_label;
    const char *menu_title;
    const char *opt_1;
    const char *opt_2;
    const char *opt_3;
    const char *opt_4;
    const char *opt_5;
    const char *opt_6;
    const char *opt_l;
    const char *opt_0;
    const char *prompt_choice;
    const char *invalid_choice;
    const char *press_enter;
    const char *goodbye;

    /* Quick Start */
    const char *qs_title;
    const char *qs_creating;
    const char *qs_building;
    const char *qs_running;
    const char *qs_done;
    const char *qs_write_err;
    const char *qs_build_err;

    /* File picker & Build */
    const char *build_title;
    const char *scan_found;
    const char *scan_none;
    const char *pick_prompt;
    const char *invalid_path;
    const char *preset_title;
    const char *preset_1;
    const char *preset_2;
    const char *preset_3;
    const char *preset_prompt;
    const char *cmd_used;
    const char *build_ok;
    const char *build_fail;
    const char *ask_run_now;
    const char *run_output;
    const char *exit_code_fmt;
    const char *cancelled;

    /* Forge-bind */
    const char *bind_title;
    const char *bind_seed_prompt;
    const char *bind_seed_auto;
    const char *bind_seed_invalid;
    const char *bind_seed_err;
    const char *bind_ok;
    const char *bind_save_seed;
    const char *bind_fail;

    /* 2FA Setup */
    const char *tfa_title;
    const char *tfa_opt_1;
    const char *tfa_opt_2;
    const char *tfa_opt_0;
    const char *tfa_vault_prompt;
    const char *tfa_pin_prompt;
    const char *tfa_pin_invalid;
    const char *tfa_ok;
    const char *tfa_uri_label;
    const char *tfa_fail;
    const char *tfa_launch_gui;
    const char *tfa_launch_web;

    /* Native GUI & Help */
    const char *gui_launching;
    const char *help_title;
} FirWizStrings;

static const FirWizStrings k_fir_wiz_str[3] = {
    /* KO */
    {
        "KO",
        "대화형 터미널 마법사",
        "작업 폴더",
        "원하는 작업을 선택하세요:",
        "빠른 시작          — 샘플(hello_judecca.jds) 생성 → 빌드 → 바로 실행",
        "내 파일 빌드       — 현재 폴더의 .jds/.jjs/.jud 파일 선택 및 보호 빌드",
        "소스 보호          — forge-bind로 소스 바인딩 및 시드 자동 생성",
        "2FA 보안 설정      — 로컬 OTP 키 생성 또는 실시간 승인 창 열기",
        "네이티브 GUI 열기  — 데스크톱 스튜디오 창 실행",
        "전체 CLI 도움말    — 모든 명령어와 옵션 보기 (--help)",
        "언어 전환          — KO / EN / JA 전환",
        "종료",
        "번호를 입력하세요",
        "올바르지 않은 선택입니다. 다시 입력해 주세요.",
        "계속하려면 Enter 키를 누르세요...",
        "JUDECCA FIR 마법사를 종료합니다.",

        "빠른 시작",
        "샘플 소스 생성 중",
        "네이티브 바이너리 빌드 중...",
        "빌드된 바이너리 실행 중...",
        "빠른 시작 완료!",
        "샘플 파일을 쓰지 못했습니다.",
        "빌드에 실패했습니다.",

        "내 파일 빌드",
        "현재 폴더에서 발견한 소스 파일:",
        "현재 폴더에 .jds/.jjs/.jud 파일이 없습니다.",
        "번호 선택 또는 파일 경로 직접 입력 (0: 취소)",
        "유효하지 않은 파일 경로입니다 ('..' 또는 '-' 시작 불가).",
        "보호 수준을 선택하세요:",
        "일반 빌드          — 빠른 네이티브 컴파일 (개발·테스트용)",
        "표준 보호          — forge-bind 소스 바인딩 + 문자열 암호화 (--enc-strings)",
        "최고 보안          — forge-bind + --shield=max + --enc-strings",
        "보호 수준 선택 [1-3, 기본 1]",
        "실행한 CLI 명령",
        "빌드 성공!",
        "빌드 실패",
        "지금 빌드된 바이너리를 실행할까요? [Y/n]",
        "실행 결과:",
        "프로그램 종료 코드",
        "취소되었습니다.",

        "소스 보호 (forge-bind)",
        "64자리 16진수 시드 입력 (Enter = 자동 생성)",
        "자동 생성된 64-hex 시드",
        "유효하지 않은 시드입니다 (16진수만 허용, '-' 시작 불가).",
        "/dev/urandom에서 시드를 생성하지 못했습니다.",
        "소스 보호 완료!",
        "중요: 아래 시드를 안전한 곳에 보관하세요 (빌드/복호화에 필요):",
        "forge-bind 실패.",

        "OTP 2단계 인증 설정",
        "로컬 OTP 키 생성 (forge-2fa-init)",
        "실시간 2FA 승인 창 열기 (GUI / 헤드리스 --web)",
        "메인 메뉴로 돌아가기",
        "키 파일 경로 [기본: ./judecca.vault]",
        "암호 PIN 입력 (필수)",
        "PIN을 입력해야 하며 '-'로 시작할 수 없습니다.",
        "OTP 인증 키 생성 완료!",
        "인증 앱 등록 URI (otpauth)",
        "forge-2fa-init 실패.",
        "네이티브 GUI를 2FA 승인 탭으로 실행합니다...",
        "디스플레이(DISPLAY)가 없어 헤드리스 웹 모드(--web)로 실행합니다...",

        "네이티브 스튜디오 창을 여는 중...",
        "전체 CLI 도움말 (--help)"
    },
    /* EN */
    {
        "EN",
        "Interactive Terminal Wizard",
        "Directory",
        "What would you like to do?",
        "Quick Start          — Create sample (hello_judecca.jds), build & run",
        "Build My File        — Pick .jds/.jjs/.jud in CWD with protection level",
        "Protect Source       — Bind source with forge-bind & auto-generate seed",
        "2FA Setup            — Generate local OTP key or open Live Approvals",
        "Open Native GUI      — Launch Native Studio desktop window",
        "Show Full CLI Help   — Display all CLI commands and flags (--help)",
        "Switch Language      — Cycle KO / EN / JA",
        "Exit",
        "Select an option",
        "Invalid choice. Please try again.",
        "Press Enter to continue...",
        "Goodbye from JUDECCA FIR Wizard.",

        "Quick Start",
        "Creating sample source",
        "Building native binary...",
        "Running compiled binary...",
        "Quick Start complete!",
        "Failed to write sample file.",
        "Build failed.",

        "Build My File",
        "Source files found in current directory:",
        "No .jds/.jjs/.jud files found in current directory.",
        "Enter number or type a file path (0 to cancel)",
        "Invalid filename/path ('..' and leading '-' are rejected).",
        "Choose a protection level:",
        "Fast Build           — Standard native compile (dev & testing)",
        "Standard Protection  — forge-bind source binding + encrypted strings (--enc-strings)",
        "Max Shield           — forge-bind + --shield=max + --enc-strings",
        "Protection level [1-3, default 1]",
        "Exact CLI command",
        "Build succeeded!",
        "Build failed",
        "Run the compiled binary now? [Y/n]",
        "Program output:",
        "Program exit code",
        "Cancelled.",

        "Protect Source (forge-bind)",
        "Enter 64-hex seed (press Enter to auto-generate)",
        "Auto-generated 64-hex seed",
        "Invalid seed (hex characters only, no leading '-').",
        "Failed to generate random seed from /dev/urandom.",
        "Source protection complete!",
        "IMPORTANT: Save this seed safely (required for build/unbind):",
        "forge-bind failed.",

        "OTP 2FA Setup",
        "Generate local OTP key (forge-2fa-init)",
        "Open Live 2FA Approvals (GUI / headless --web)",
        "Back to main menu",
        "Key file path [default: ./judecca.vault]",
        "Enter PIN (required)",
        "PIN cannot be empty or start with '-'.",
        "OTP key created!",
        "Authenticator URI (otpauth)",
        "forge-2fa-init failed.",
        "Launching Native GUI on 2FA Approvals tab...",
        "No DISPLAY detected; launching headless web mode (--web)...",

        "Launching Native Studio GUI...",
        "Full CLI Help (--help)"
    },
    /* JA */
    {
        "JA",
        "対話型ターミナルウィザード",
        "作業フォルダ",
        "実行する操作を選択してください:",
        "クイックスタート     — サンプル(hello_judecca.jds)作成 → ビルド → 実行",
        "ファイルをビルド     — 現在のフォルダから .jds/.jjs/.jud を選んでビルド",
        "ソース保護           — forge-bind でソース保護とシード自動生成",
        "2FA セキュリティ設定 — ローカル OTP 鍵の作成 / リアルタイム承認画面を起動",
        "ネイティブ GUI 起動  — デスクトップ Studio ウィンドウを開く",
        "CLI ヘルプ表示       — すべてのコマンドとオプションを表示 (--help)",
        "言語切替             — KO / EN / JA を切り替え",
        "終了",
        "番号を入力してください",
        "無効な選択です。もう一度入力してください。",
        "Enter キーを押して続行...",
        "JUDECCA FIR ウィザードを終了します。",

        "クイックスタート",
        "サンプルソースを作成中",
        "ネイティブバイナリをビルド中...",
        "ビルドしたバイナリを実行中...",
        "クイックスタート完了！",
        "サンプルファイルの書き込みに失敗しました。",
        "ビルドに失敗しました。",

        "ファイルをビルド",
        "現在のフォルダで見つかったソースファイル:",
        "現在のフォルダに .jds/.jjs/.jud ファイルが見つかりません。",
        "番号を選択するかファイルパスを入力 (0: キャンセル)",
        "無効なファイルパスです ('..' や先頭 '-' は使用できません)。",
        "保護レベルを選択してください:",
        "通常ビルド — 高速ネイティブコンパイル（開発・テスト用）",
        "標準保護   — forge-bind ソース保護 + 文字列暗号化 (--enc-strings)",
        "最高保護   — forge-bind + --shield=max + --enc-strings",
        "保護レベル [1-3, 既定 1]",
        "実行した CLI コマンド",
        "ビルド成功！",
        "ビルド失敗",
        "今すぐビルドしたバイナリを実行しますか？ [Y/n]",
        "実行結果:",
        "プログラム終了コード",
        "キャンセルしました。",

        "ソース保護 (forge-bind)",
        "64桁の16進シードを入力 (Enter で自動生成)",
        "自動生成された 64-hex シード",
        "無効なシードです (16進文字のみ、先頭 '-' 不可)。",
        "/dev/urandom からシードを生成できませんでした。",
        "ソース保護が完了しました！",
        "重要: このシードを安全な場所に保存してください (ビルド/解除に必要):",
        "forge-bind に失敗しました。",

        "OTP 2段階認証の設定",
        "ローカル OTP 鍵を作成 (forge-2fa-init)",
        "リアルタイム 2FA 承認画面を開く (GUI / ヘッドレス --web)",
        "メインメニューに戻る",
        "鍵ファイルパス [既定: ./judecca.vault]",
        "PIN コードを入力 (必須)",
        "PIN が空か、'-' で始めることはできません。",
        "OTP 認証鍵の作成が完了しました！",
        "認証アプリ登録用 URI (otpauth)",
        "forge-2fa-init に失敗しました。",
        "ネイティブ GUI を 2FA 承認タブで起動します...",
        "DISPLAY が無いためヘッドレス Web モード (--web) で起動します...",

        "ネイティブ Studio ウィンドウを起動中...",
        "CLI ヘルプ (--help)"
    }
};

static int fir_wiz_contains_ci(const char *haystack, const char *needle) {
    size_t nlen;
    if (!haystack || !needle || !needle[0]) return 0;
    nlen = strlen(needle);
    for (const char *h = haystack; *h; h++) {
        size_t i = 0;
        while (i < nlen && h[i] &&
               tolower((unsigned char)h[i]) == tolower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nlen) return 1;
    }
    return 0;
}

static FirWizLang fir_wiz_detect_lang(void) {
    const char *lc = getenv("LC_ALL");
    const char *lang = getenv("LANG");
    const char *v = (lc && lc[0]) ? lc : lang;
    if (v && v[0]) {
        if (fir_wiz_contains_ci(v, "ko")) return FIR_WIZ_LANG_KO;
        if (fir_wiz_contains_ci(v, "ja")) return FIR_WIZ_LANG_JA;
    }
    return FIR_WIZ_LANG_EN;
}

/* Returns trimmed length >= 0, or -1 on EOF. */
static int fir_wiz_read_line(char *buf, size_t cap) {
    size_t len;
    char *start;
    if (!buf || cap < 2) return -1;
    if (!fgets(buf, (int)cap, stdin)) {
        buf[0] = '\0';
        return -1;
    }
    len = strlen(buf);
    if (len > 0 && buf[len - 1] != '\n') {
        int ch;
        while ((ch = getchar()) != '\n' && ch != EOF) {
            /* drain remainder of overlong line */
        }
    }
    while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r' ||
                       buf[len - 1] == ' '  || buf[len - 1] == '\t')) {
        buf[--len] = '\0';
    }
    start = buf;
    while (*start == ' ' || *start == '\t') {
        start++;
    }
    if (start != buf) {
        len = strlen(start);
        memmove(buf, start, len + 1);
    }
    return (int)len;
}

/* Returns 1 on success, 0 on EOF. */
static int fir_wiz_pause(FirWizLang lang) {
    char dummy[32];
    printf("\n" FIR_WIZ_DIM "%s" FIR_WIZ_RESET " ", k_fir_wiz_str[lang].press_enter);
    fflush(stdout);
    return fir_wiz_read_line(dummy, sizeof(dummy)) >= 0;
}

/* Reject empty, leading '-', leading '/', '..', control chars, or overly long paths. */
static int fir_wiz_valid_path(const char *path) {
    size_t len;
    if (!path || !path[0]) return 0;
    if (path[0] == '-' || path[0] == '/') return 0;
    if (strstr(path, "..") != NULL) return 0;
    len = strlen(path);
    if (len >= FIR_WIZ_PATH_MAX - 24) return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)path[i];
        if (c < 0x20 || c == 0x7f) return 0;
    }
    return 1;
}

static int fir_wiz_valid_hex(const char *s) {
    size_t len;
    if (!s || !s[0] || s[0] == '-') return 0;
    len = strlen(s);
    if (len > 128) return 0;
    for (size_t i = 0; i < len; i++) {
        if (!isxdigit((unsigned char)s[i])) return 0;
    }
    return 1;
}

static int fir_wiz_gen_seed64(char out[65]) {
    static const char hex[] = "0123456789abcdef";
    unsigned char raw[32];
    size_t got = 0;
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return -1;
    while (got < sizeof(raw)) {
        ssize_t r = read(fd, raw + got, sizeof(raw) - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            close(fd);
            fir_2fa_memzero(raw, sizeof(raw));
            return -1;
        }
        if (r == 0) {
            close(fd);
            fir_2fa_memzero(raw, sizeof(raw));
            return -1;
        }
        got += (size_t)r;
    }
    close(fd);
    for (size_t i = 0; i < sizeof(raw); i++) {
        out[i * 2]     = hex[(raw[i] >> 4) & 0x0f];
        out[i * 2 + 1] = hex[raw[i] & 0x0f];
    }
    out[64] = '\0';
    fir_2fa_memzero(raw, sizeof(raw));
    return 0;
}

static int fir_wiz_has_jds_ext(const char *name) {
    size_t len;
    const char *ext;
    if (!name) return 0;
    len = strlen(name);
    if (len < 5) return 0;
    ext = name + (len - 4);
    return (strcmp(ext, ".jds") == 0 ||
            strcmp(ext, ".jjs") == 0 ||
            strcmp(ext, ".jud") == 0);
}

static int fir_wiz_scan_sources(char files[][FIR_WIZ_PATH_MAX], int max_files) {
    DIR *dir = opendir(".");
    struct dirent *ent;
    int count = 0;
    if (!dir) return 0;
    while ((ent = readdir(dir)) != NULL && count < max_files) {
        const char *name = ent->d_name;
        struct stat sb;
        if (name[0] == '.' || name[0] == '-') continue;
        if (!fir_wiz_has_jds_ext(name)) continue;
        if (!fir_wiz_valid_path(name)) continue;
        if (lstat(name, &sb) != 0 || !S_ISREG(sb.st_mode)) continue;
        snprintf(files[count], FIR_WIZ_PATH_MAX, "%s", name);
        count++;
    }
    closedir(dir);

    /* Insertion sort for clean deterministic ordering */
    for (int i = 1; i < count; i++) {
        char key[FIR_WIZ_PATH_MAX];
        int j = i - 1;
        memcpy(key, files[i], FIR_WIZ_PATH_MAX);
        while (j >= 0 && strcmp(files[j], key) > 0) {
            memcpy(files[j + 1], files[j], FIR_WIZ_PATH_MAX);
            j--;
        }
        memcpy(files[j + 1], key, FIR_WIZ_PATH_MAX);
    }
    return count;
}

static void fir_wiz_make_stem(const char *path, char *stem, size_t cap) {
    const char *slash = strrchr(path, '/');
    const char *base = slash ? slash + 1 : path;
    const char *dot = strrchr(base, '.');
    size_t len = dot && dot > base ? (size_t)(dot - base) : strlen(base);
    if (len == 0) {
        snprintf(stem, cap, "output");
        return;
    }
    if (len >= cap) len = cap - 1;
    memcpy(stem, base, len);
    stem[len] = '\0';
}

static void fir_wiz_print_cmd(FirWizLang lang, char *const argv[]) {
    printf(FIR_WIZ_DIM "  $ %s: " FIR_WIZ_RESET FIR_WIZ_CYAN, k_fir_wiz_str[lang].cmd_used);
    for (int i = 0; argv[i] != NULL; i++) {
        int need_quote = (strchr(argv[i], ' ') != NULL || argv[i][0] == '\0');
        if (i > 0) putchar(' ');
        if (need_quote) printf("\"%s\"", argv[i]);
        else fputs(argv[i], stdout);
    }
    printf(FIR_WIZ_RESET "\n");
    fflush(stdout);
}

static int64_t fir_wiz_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000 + (int64_t)(ts.tv_nsec / 1000000);
}

#define FIR_WIZ_EXEC_TIMEOUT_MS 30000

static void fir_wiz_close_extra_fds(void) {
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

/* Execute a child process strictly with fork() + execv() — zero system()/popen(). */
static int fir_wiz_run_exec_env(const char *exe, char *const argv[],
                                const char *env_key, const char *env_val) {
    pid_t pid;
    int status = 0;
    int64_t deadline;
    fflush(stdout);
    fflush(stderr);
    pid = fork();
    if (pid < 0) {
        perror("fork");
        return 127;
    }
    if (pid == 0) {
        (void)setpgid(0, 0);
        fir_wiz_close_extra_fds();
        if (!env_key || strcmp(env_key, "JUDECCA_FORGE_SEED") != 0) {
            (void)unsetenv("JUDECCA_FORGE_SEED");
        }
        if (env_key && env_key[0] && env_val) {
            if (setenv(env_key, env_val, 1) != 0) {
                _exit(127);
            }
        }
        execv(exe, argv);
        perror("execv");
        _exit(127);
    }
    (void)setpgid(pid, pid);
    deadline = fir_wiz_now_ms() + FIR_WIZ_EXEC_TIMEOUT_MS;
    for (;;) {
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w < 0) {
            if (errno == EINTR) continue;
            return 127;
        }
        if (w == pid) break;
        if (fir_wiz_now_ms() >= deadline) {
            (void)kill(-pid, SIGKILL);
            while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
            return 124;
        }
        {
            struct timespec slp;
            slp.tv_sec = 0;
            slp.tv_nsec = 20000000L; /* 20ms */
            nanosleep(&slp, NULL);
        }
    }
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return 1;
}

static int fir_wiz_run_exec(const char *exe, char *const argv[]) {
    return fir_wiz_run_exec_env(exe, argv, NULL, NULL);
}

/* Execute via pipe() + fork() + execv() and capture stdout into out_buf. */
static int fir_wiz_run_exec_capture(const char *exe, char *const argv[],
                                    const char *env_key, const char *env_val,
                                    char *out_buf, size_t out_cap) {
    int pfd[2];
    pid_t pid;
    int status = 0;
    size_t used = 0;
    int64_t deadline;
    int timed_out = 0;

    if (out_buf && out_cap > 0) out_buf[0] = '\0';
    if (pipe(pfd) != 0) {
        perror("pipe");
        return 127;
    }
    (void)fcntl(pfd[0], F_SETFD, FD_CLOEXEC);
    (void)fcntl(pfd[1], F_SETFD, FD_CLOEXEC);
    fflush(stdout);
    fflush(stderr);
    pid = fork();
    if (pid < 0) {
        perror("fork");
        close(pfd[0]);
        close(pfd[1]);
        return 127;
    }
    if (pid == 0) {
        (void)setpgid(0, 0);
        if (dup2(pfd[1], STDOUT_FILENO) < 0) {
            _exit(127);
        }
        fir_wiz_close_extra_fds();
        if (!env_key || strcmp(env_key, "JUDECCA_FORGE_SEED") != 0) {
            (void)unsetenv("JUDECCA_FORGE_SEED");
        }
        if (env_key && env_key[0] && env_val) {
            if (setenv(env_key, env_val, 1) != 0) {
                _exit(127);
            }
        }
        execv(exe, argv);
        perror("execv");
        _exit(127);
    }
    close(pfd[1]);
    (void)setpgid(pid, pid);
    deadline = fir_wiz_now_ms() + FIR_WIZ_EXEC_TIMEOUT_MS;
    for (;;) {
        int64_t rem = deadline - fir_wiz_now_ms();
        struct pollfd pf;
        int pr;
        if (rem <= 0) {
            timed_out = 1;
            break;
        }
        pf.fd = pfd[0];
        pf.events = POLLIN;
        pf.revents = 0;
        pr = poll(&pf, 1, (int)(rem > 500 ? 500 : rem));
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) continue;
        if (pf.revents & (POLLIN | POLLHUP | POLLERR)) {
            char tmp[512];
            ssize_t r = read(pfd[0], tmp, sizeof(tmp));
            if (r < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (r == 0) break;
            if (out_buf && out_cap > 1 && used + 1 < out_cap) {
                size_t avail = out_cap - 1 - used;
                size_t take = (size_t)r < avail ? (size_t)r : avail;
                memcpy(out_buf + used, tmp, take);
                used += take;
                out_buf[used] = '\0';
            }
        }
    }
    close(pfd[0]);
    if (timed_out) {
        (void)kill(-pid, SIGKILL);
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
        return 124;
    }
    for (;;) {
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w < 0) {
            if (errno == EINTR) continue;
            return 127;
        }
        if (w == pid) break;
        if (fir_wiz_now_ms() >= deadline) {
            (void)kill(-pid, SIGKILL);
            while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
            return 124;
        }
        {
            struct timespec slp;
            slp.tv_sec = 0;
            slp.tv_nsec = 20000000L;
            nanosleep(&slp, NULL);
        }
    }
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return 1;
}

static void fir_wiz_print_section(const char *title) {
    printf("\n" FIR_WIZ_CRIMSON FIR_WIZ_BOLD
           "┌──────────────────────────────────────────────────────────────┐\n"
           "│  %s\n"
           "└──────────────────────────────────────────────────────────────┘"
           FIR_WIZ_RESET "\n\n",
           title);
}

static void fir_wiz_print_header(FirWizLang lang) {
    char cwd[512];
    const FirWizStrings *s = &k_fir_wiz_str[lang];
    if (!getcwd(cwd, sizeof(cwd))) {
        snprintf(cwd, sizeof(cwd), ".");
    }
    printf("\n");
    printf(FIR_WIZ_CRIMSON FIR_WIZ_BOLD
           "┌──────────────────────────────────────────────────────────────┐\n"
           "│  JUDECCA FIR %s   " FIR_WIZ_RESET FIR_WIZ_DIM "[%s]" FIR_WIZ_RESET "\n"
           FIR_WIZ_CRIMSON FIR_WIZ_BOLD "│  " FIR_WIZ_RESET "%s\n"
           FIR_WIZ_CRIMSON FIR_WIZ_BOLD "│  " FIR_WIZ_DIM "%s: %s" FIR_WIZ_RESET "\n"
           FIR_WIZ_CRIMSON FIR_WIZ_BOLD
           "└──────────────────────────────────────────────────────────────┘"
           FIR_WIZ_RESET "\n\n",
           FIR_WIZ_VERSION, s->lang_code, s->subtitle, s->cwd_label, cwd);

    printf("  " FIR_WIZ_BOLD "%s" FIR_WIZ_RESET "\n\n", s->menu_title);
    printf("  " FIR_WIZ_CRIMSON FIR_WIZ_BOLD "[1]" FIR_WIZ_RESET " %s\n", s->opt_1);
    printf("  " FIR_WIZ_CRIMSON FIR_WIZ_BOLD "[2]" FIR_WIZ_RESET " %s\n", s->opt_2);
    printf("  " FIR_WIZ_CRIMSON FIR_WIZ_BOLD "[3]" FIR_WIZ_RESET " %s\n", s->opt_3);
    printf("  " FIR_WIZ_CRIMSON FIR_WIZ_BOLD "[4]" FIR_WIZ_RESET " %s\n", s->opt_4);
    printf("  " FIR_WIZ_CRIMSON FIR_WIZ_BOLD "[5]" FIR_WIZ_RESET " %s\n", s->opt_5);
    printf("  " FIR_WIZ_CRIMSON FIR_WIZ_BOLD "[6]" FIR_WIZ_RESET " %s\n", s->opt_6);
    printf("  " FIR_WIZ_DIM "──────────────────────────────────────────────────────────────" FIR_WIZ_RESET "\n");
    printf("  " FIR_WIZ_CYAN    FIR_WIZ_BOLD "[L]" FIR_WIZ_RESET " %s\n", s->opt_l);
    printf("  " FIR_WIZ_DIM     FIR_WIZ_BOLD "[0]" FIR_WIZ_RESET " %s\n\n", s->opt_0);
}

/* Returns: 1 = file chosen, 0 = cancelled, -1 = EOF. */
static int fir_wiz_pick_file(FirWizLang lang, char out_path[FIR_WIZ_PATH_MAX]) {
    const FirWizStrings *s = &k_fir_wiz_str[lang];
    char files[FIR_WIZ_MAX_FILES][FIR_WIZ_PATH_MAX];
    char input[FIR_WIZ_PATH_MAX];
    int count = fir_wiz_scan_sources(files, FIR_WIZ_MAX_FILES);

    if (count > 0) {
        printf("  " FIR_WIZ_BOLD "%s" FIR_WIZ_RESET "\n", s->scan_found);
        for (int i = 0; i < count; i++) {
            printf("    " FIR_WIZ_GREEN "[%d]" FIR_WIZ_RESET " %s\n", i + 1, files[i]);
        }
        printf("\n");
    } else {
        printf("  " FIR_WIZ_DIM "%s" FIR_WIZ_RESET "\n\n", s->scan_none);
    }

    for (;;) {
        printf("  %s: ", s->pick_prompt);
        fflush(stdout);
        if (fir_wiz_read_line(input, sizeof(input)) < 0) return -1;
        if (input[0] == '\0' || strcmp(input, "0") == 0) {
            printf("  " FIR_WIZ_DIM "%s" FIR_WIZ_RESET "\n", s->cancelled);
            return 0;
        }
        /* Check if pure positive integer matching scanned list */
        {
            char *endp = NULL;
            long idx = strtol(input, &endp, 10);
            if (endp && *endp == '\0' && idx >= 1 && idx <= count) {
                snprintf(out_path, FIR_WIZ_PATH_MAX, "%s", files[idx - 1]);
                return 1;
            }
        }
        if (!fir_wiz_valid_path(input)) {
            printf("  " FIR_WIZ_CRIMSON "%s" FIR_WIZ_RESET "\n", s->invalid_path);
            continue;
        }
        snprintf(out_path, FIR_WIZ_PATH_MAX, "%s", input);
        return 1;
    }
}

/* [1] Quick Start */
static int fir_wiz_action_quick_start(FirWizLang lang, const char *self_exe) {
    const FirWizStrings *s = &k_fir_wiz_str[lang];
    const char *sample_src = "hello_judecca.jds";
    const char *sample_bin = "./hello_judecca";
    char exe_buf[512];
    FILE *fp;
    int rc;

    fir_wiz_print_section(s->qs_title);
    snprintf(exe_buf, sizeof(exe_buf), "%s", self_exe);

    printf("  " FIR_WIZ_GREEN "1." FIR_WIZ_RESET " %s: %s\n", s->qs_creating, sample_src);
    {
        int sfd = open(sample_src, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
        if (sfd < 0) {
            printf("  " FIR_WIZ_CRIMSON "%s (%s)" FIR_WIZ_RESET "\n", s->qs_write_err, strerror(errno));
            return fir_wiz_pause(lang) ? 0 : -1;
        }
        fp = fdopen(sfd, "w");
        if (!fp) {
            int saved = errno;
            close(sfd);
            printf("  " FIR_WIZ_CRIMSON "%s (%s)" FIR_WIZ_RESET "\n", s->qs_write_err, strerror(saved));
            return fir_wiz_pause(lang) ? 0 : -1;
        }
    }
    if (fputs("// JUDECCA FIR Quick Start Sample\n"
              "fn add(a: u64, b: u64) -> u64 {\n"
              "    return a + b;\n"
              "}\n"
              "\n"
              "fn main() -> u64 {\n"
              "    return add(19, 23);\n"
              "}\n", fp) == EOF || fclose(fp) != 0) {
        printf("  " FIR_WIZ_CRIMSON "%s (%s)" FIR_WIZ_RESET "\n", s->qs_write_err, strerror(errno));
        return fir_wiz_pause(lang) ? 0 : -1;
    }

    printf("  " FIR_WIZ_GREEN "2." FIR_WIZ_RESET " %s\n", s->qs_building);
    {
        char arg_build[] = "build";
        char arg_in[]    = "hello_judecca.jds";
        char arg_pr[]    = "--print-result";
        char arg_o[]     = "-o";
        char arg_out[]   = "./hello_judecca";
        char *bargv[]    = { exe_buf, arg_build, arg_in, arg_pr, arg_o, arg_out, NULL };
        fir_wiz_print_cmd(lang, bargv);
        rc = fir_wiz_run_exec(exe_buf, bargv);
    }
    if (rc != 0) {
        printf("  " FIR_WIZ_CRIMSON "%s (%s: %d)" FIR_WIZ_RESET "\n",
               s->qs_build_err, s->exit_code_fmt, rc);
        return fir_wiz_pause(lang) ? 0 : -1;
    }

    printf("\n  " FIR_WIZ_GREEN "3." FIR_WIZ_RESET " %s\n", s->qs_running);
    {
        char bin_buf[64];
        char *rargv[2];
        snprintf(bin_buf, sizeof(bin_buf), "%s", sample_bin);
        rargv[0] = bin_buf;
        rargv[1] = NULL;
        fir_wiz_print_cmd(lang, rargv);
        printf("  " FIR_WIZ_DIM "──── %s ────" FIR_WIZ_RESET "\n", s->run_output);
        rc = fir_wiz_run_exec(bin_buf, rargv);
        printf("  " FIR_WIZ_DIM "────────────────────────────────" FIR_WIZ_RESET "\n");
        printf("  %s: %d\n", s->exit_code_fmt, rc);
    }

    printf("\n  " FIR_WIZ_GREEN FIR_WIZ_BOLD "✓ %s" FIR_WIZ_RESET "\n", s->qs_done);
    return fir_wiz_pause(lang) ? 0 : -1;
}

/* [2] Build My File */
static int fir_wiz_action_build(FirWizLang lang, const char *self_exe) {
    const FirWizStrings *s = &k_fir_wiz_str[lang];
    char in_path[FIR_WIZ_PATH_MAX];
    char stem[192];
    char bound_path[256];
    char out_bin[256];
    char exe_buf[512];
    char seed_hex[65];
    char line[64];
    int pick_rc;
    int preset = 1;
    int rc;

    fir_wiz_print_section(s->build_title);
    snprintf(exe_buf, sizeof(exe_buf), "%s", self_exe);

    pick_rc = fir_wiz_pick_file(lang, in_path);
    if (pick_rc < 0) return -1;
    if (pick_rc == 0) return fir_wiz_pause(lang) ? 0 : -1;

    printf("\n  " FIR_WIZ_BOLD "%s" FIR_WIZ_RESET "\n", s->preset_title);
    printf("    " FIR_WIZ_GREEN "[1]" FIR_WIZ_RESET " %s\n", s->preset_1);
    printf("    " FIR_WIZ_YELLOW "[2]" FIR_WIZ_RESET " %s\n", s->preset_2);
    printf("    " FIR_WIZ_CRIMSON "[3]" FIR_WIZ_RESET " %s\n\n", s->preset_3);

    printf("  %s: ", s->preset_prompt);
    fflush(stdout);
    if (fir_wiz_read_line(line, sizeof(line)) < 0) return -1;
    if (line[0] == '2') preset = 2;
    else if (line[0] == '3') preset = 3;
    else preset = 1;

    fir_wiz_make_stem(in_path, stem, sizeof(stem));
    snprintf(out_bin, sizeof(out_bin), "./%s", stem);
    seed_hex[0] = '\0';

    if (preset >= 2) {
        if (fir_wiz_gen_seed64(seed_hex) != 0) {
            printf("  " FIR_WIZ_CRIMSON "%s" FIR_WIZ_RESET "\n", s->bind_seed_err);
            return fir_wiz_pause(lang) ? 0 : -1;
        }
        snprintf(bound_path, sizeof(bound_path), "%s_bound.jds", stem);
        printf("\n  " FIR_WIZ_YELLOW "%s:" FIR_WIZ_RESET " %s\n", s->bind_seed_auto, seed_hex);
        {
            char arg_fb[] = "forge-bind";
            char *fargv[] = { exe_buf, arg_fb, in_path, bound_path, NULL };
            fir_wiz_print_cmd(lang, fargv);
            rc = fir_wiz_run_exec_env(exe_buf, fargv, "JUDECCA_FORGE_SEED", seed_hex);
        }
        if (rc != 0) {
            fir_2fa_memzero(seed_hex, sizeof(seed_hex));
            printf("  " FIR_WIZ_CRIMSON "%s (%d)" FIR_WIZ_RESET "\n", s->bind_fail, rc);
            return fir_wiz_pause(lang) ? 0 : -1;
        }
    }

    printf("\n");
    {
        char arg_build[]  = "build";
        char arg_enc[]    = "--enc-strings";
        char arg_shield[] = "--shield=max";
        char arg_pr[]     = "--print-result";
        char arg_o[]      = "-o";
        char *bargv[12];
        int k = 0;

        bargv[k++] = exe_buf;
        bargv[k++] = arg_build;
        bargv[k++] = (preset >= 2) ? bound_path : in_path;
        if (preset == 3) {
            bargv[k++] = arg_shield;
        }
        if (preset >= 2) {
            bargv[k++] = arg_enc;
        }
        bargv[k++] = arg_pr;
        bargv[k++] = arg_o;
        bargv[k++] = out_bin;
        bargv[k]   = NULL;

        fir_wiz_print_cmd(lang, bargv);
        rc = fir_wiz_run_exec_env(exe_buf, bargv,
                                  (preset >= 2) ? "JUDECCA_FORGE_SEED" : NULL,
                                  (preset >= 2) ? seed_hex : NULL);
    }

    if (preset >= 2) {
        fir_2fa_memzero(seed_hex, sizeof(seed_hex));
    }

    if (rc != 0) {
        printf("\n  " FIR_WIZ_CRIMSON "%s (%s: %d)" FIR_WIZ_RESET "\n", s->build_fail, s->exit_code_fmt, rc);
        return fir_wiz_pause(lang) ? 0 : -1;
    }

    printf("\n  " FIR_WIZ_GREEN FIR_WIZ_BOLD "✓ %s" FIR_WIZ_RESET " (%s)\n\n", s->build_ok, out_bin);
    printf("  %s: ", s->ask_run_now);
    fflush(stdout);
    if (fir_wiz_read_line(line, sizeof(line)) < 0) return -1;

    if (line[0] == '\0' || line[0] == 'y' || line[0] == 'Y') {
        char *rargv[2];
        rargv[0] = out_bin;
        rargv[1] = NULL;
        fir_wiz_print_cmd(lang, rargv);
        printf("  " FIR_WIZ_DIM "──── %s ────" FIR_WIZ_RESET "\n", s->run_output);
        rc = fir_wiz_run_exec(out_bin, rargv);
        printf("  " FIR_WIZ_DIM "────────────────────────────────" FIR_WIZ_RESET "\n");
        printf("  %s: %d\n", s->exit_code_fmt, rc);
    }

    return fir_wiz_pause(lang) ? 0 : -1;
}

/* [3] Protect Source (forge-bind) */
static int fir_wiz_action_forge_bind(FirWizLang lang, const char *self_exe) {
    const FirWizStrings *s = &k_fir_wiz_str[lang];
    char in_path[FIR_WIZ_PATH_MAX];
    char stem[192];
    char out_path[256];
    char exe_buf[512];
    char seed_hex[144];
    int pick_rc;
    int rc;

    fir_wiz_print_section(s->bind_title);
    snprintf(exe_buf, sizeof(exe_buf), "%s", self_exe);

    pick_rc = fir_wiz_pick_file(lang, in_path);
    if (pick_rc < 0) return -1;
    if (pick_rc == 0) return fir_wiz_pause(lang) ? 0 : -1;

    for (;;) {
        printf("\n  %s: ", s->bind_seed_prompt);
        fflush(stdout);
        if (fir_wiz_read_line(seed_hex, sizeof(seed_hex)) < 0) {
            fir_2fa_memzero(seed_hex, sizeof(seed_hex));
            return -1;
        }
        if (seed_hex[0] == '\0') {
            char gen[65];
            if (fir_wiz_gen_seed64(gen) != 0) {
                printf("  " FIR_WIZ_CRIMSON "%s" FIR_WIZ_RESET "\n", s->bind_seed_err);
                return fir_wiz_pause(lang) ? 0 : -1;
            }
            snprintf(seed_hex, sizeof(seed_hex), "%s", gen);
            fir_2fa_memzero(gen, sizeof(gen));
            printf("  " FIR_WIZ_YELLOW "%s:" FIR_WIZ_RESET " %s\n", s->bind_seed_auto, seed_hex);
            break;
        }
        if (!fir_wiz_valid_hex(seed_hex)) {
            printf("  " FIR_WIZ_CRIMSON "%s" FIR_WIZ_RESET "\n", s->bind_seed_invalid);
            continue;
        }
        break;
    }

    fir_wiz_make_stem(in_path, stem, sizeof(stem));
    snprintf(out_path, sizeof(out_path), "%s_bound.jds", stem);

    printf("\n");
    {
        char arg_fb[] = "forge-bind";
        char *fargv[] = { exe_buf, arg_fb, in_path, out_path, NULL };
        fir_wiz_print_cmd(lang, fargv);
        rc = fir_wiz_run_exec_env(exe_buf, fargv, "JUDECCA_FORGE_SEED", seed_hex);
    }

    if (rc != 0) {
        fir_2fa_memzero(seed_hex, sizeof(seed_hex));
        printf("\n  " FIR_WIZ_CRIMSON "%s (%d)" FIR_WIZ_RESET "\n", s->bind_fail, rc);
        return fir_wiz_pause(lang) ? 0 : -1;
    }

    printf("\n  " FIR_WIZ_GREEN FIR_WIZ_BOLD "✓ %s" FIR_WIZ_RESET " -> %s\n", s->bind_ok, out_path);
    printf("  " FIR_WIZ_YELLOW FIR_WIZ_BOLD "%s" FIR_WIZ_RESET "\n", s->bind_save_seed);
    printf("    " FIR_WIZ_BOLD "%s" FIR_WIZ_RESET "\n", seed_hex);
    fir_2fa_memzero(seed_hex, sizeof(seed_hex));

    return fir_wiz_pause(lang) ? 0 : -1;
}

/* [4] 2FA Setup */
static int fir_wiz_action_2fa(FirWizLang lang, const char *self_exe) {
    const FirWizStrings *s = &k_fir_wiz_str[lang];
    char exe_buf[512];
    char choice[32];

    fir_wiz_print_section(s->tfa_title);
    snprintf(exe_buf, sizeof(exe_buf), "%s", self_exe);

    printf("  " FIR_WIZ_GREEN "[1]" FIR_WIZ_RESET " %s\n", s->tfa_opt_1);
    printf("  " FIR_WIZ_CYAN  "[2]" FIR_WIZ_RESET " %s\n", s->tfa_opt_2);
    printf("  " FIR_WIZ_DIM   "[0]" FIR_WIZ_RESET " %s\n\n", s->tfa_opt_0);
    printf("  %s: ", s->prompt_choice);
    fflush(stdout);

    if (fir_wiz_read_line(choice, sizeof(choice)) < 0) return -1;

    if (strcmp(choice, "1") == 0) {
        char vault_path[FIR_WIZ_PATH_MAX];
        char pin[128];
        char out_buf[2048];
        int rc;

        for (;;) {
            printf("\n  %s: ", s->tfa_vault_prompt);
            fflush(stdout);
            if (fir_wiz_read_line(vault_path, sizeof(vault_path)) < 0) return -1;
            if (vault_path[0] == '\0') {
                snprintf(vault_path, sizeof(vault_path), "./judecca.vault");
                break;
            }
            if (!fir_wiz_valid_path(vault_path)) {
                printf("  " FIR_WIZ_CRIMSON "%s" FIR_WIZ_RESET "\n", s->invalid_path);
                continue;
            }
            break;
        }

        memset(pin, 0, sizeof(pin));
        for (;;) {
            printf("  %s: ", s->tfa_pin_prompt);
            fflush(stdout);
            if (fir_wiz_read_line(pin, sizeof(pin)) < 0) {
                fir_2fa_memzero(pin, sizeof(pin));
                return -1;
            }
            if (pin[0] == '\0' || pin[0] == '-') {
                fir_2fa_memzero(pin, sizeof(pin));
                printf("  " FIR_WIZ_CRIMSON "%s" FIR_WIZ_RESET "\n", s->tfa_pin_invalid);
                continue;
            }
            break;
        }

        printf("\n");
        {
            char arg_cmd[] = "forge-2fa-init";
            char *targv[]  = { exe_buf, arg_cmd, vault_path, NULL };
            fir_wiz_print_cmd(lang, targv);
            rc = fir_wiz_run_exec_capture(exe_buf, targv, "JUDECCA_2FA_PIN", pin,
                                          out_buf, sizeof(out_buf));
        }
        fir_2fa_memzero(pin, sizeof(pin));

        if (rc != 0) {
            fir_2fa_memzero(out_buf, sizeof(out_buf));
            printf("\n  " FIR_WIZ_CRIMSON "%s (%d)" FIR_WIZ_RESET "\n", s->tfa_fail, rc);
            return fir_wiz_pause(lang) ? 0 : -1;
        }

        printf("\n  " FIR_WIZ_GREEN FIR_WIZ_BOLD "✓ %s" FIR_WIZ_RESET "\n", s->tfa_ok);
        {
            const char *uri = strstr(out_buf, "otpauth://");
            if (uri) {
                const char *eol = strpbrk(uri, "\r\n");
                size_t ulen = eol ? (size_t)(eol - uri) : strlen(uri);
                printf("\n  " FIR_WIZ_YELLOW FIR_WIZ_BOLD "%s:" FIR_WIZ_RESET "\n", s->tfa_uri_label);
                printf("    " FIR_WIZ_GREEN "%.*s" FIR_WIZ_RESET "\n\n", (int)ulen, uri);
            }
            printf(FIR_WIZ_DIM "%s" FIR_WIZ_RESET "\n", out_buf);
        }
        fir_2fa_memzero(out_buf, sizeof(out_buf));
        return fir_wiz_pause(lang) ? 0 : -1;
    }

    if (strcmp(choice, "2") == 0) {
        const char *disp = getenv("DISPLAY");
        const char *wl   = getenv("WAYLAND_DISPLAY");
        int has_gui = (disp && disp[0]) || (wl && wl[0]);
        char arg_gui[] = "gui";
        char arg_web[] = "--web";
        char arg_tab[] = "--tab";
        char arg_app[] = "2";

        if (has_gui) {
            char *gargv[] = { exe_buf, arg_gui, arg_tab, arg_app, NULL };
            printf("\n  " FIR_WIZ_CYAN "%s" FIR_WIZ_RESET "\n", s->tfa_launch_gui);
            fir_wiz_print_cmd(lang, gargv);
            (void)fir_cmd_native_gui(4, gargv, exe_buf);
        } else {
            char *wargv[] = { exe_buf, arg_gui, arg_web, arg_tab, arg_app, NULL };
            printf("\n  " FIR_WIZ_YELLOW "%s" FIR_WIZ_RESET "\n", s->tfa_launch_web);
            fir_wiz_print_cmd(lang, wargv);
            (void)fir_cmd_native_gui(5, wargv, exe_buf);
        }
        return fir_wiz_pause(lang) ? 0 : -1;
    }

    return 0;
}

/* [5] Open Native OS GUI Window */
static int fir_wiz_action_native_gui(FirWizLang lang, const char *self_exe) {
    const FirWizStrings *s = &k_fir_wiz_str[lang];
    char exe_buf[512];
    char arg_gui[] = "gui";
    char *gargv[]  = { exe_buf, arg_gui, NULL };

    snprintf(exe_buf, sizeof(exe_buf), "%s", self_exe);
    printf("\n  " FIR_WIZ_CYAN "%s" FIR_WIZ_RESET "\n", s->gui_launching);
    fir_wiz_print_cmd(lang, gargv);
    (void)fir_cmd_native_gui(2, gargv, exe_buf);
    return fir_wiz_pause(lang) ? 0 : -1;
}

/* [6] Show Full CLI Help */
static int fir_wiz_action_help(FirWizLang lang, const char *self_exe) {
    const FirWizStrings *s = &k_fir_wiz_str[lang];
    char exe_buf[512];
    char arg_help[] = "--help";
    char *hargv[]   = { exe_buf, arg_help, NULL };

    fir_wiz_print_section(s->help_title);
    snprintf(exe_buf, sizeof(exe_buf), "%s", self_exe);
    fir_wiz_print_cmd(lang, hargv);
    printf("\n");
    (void)fir_wiz_run_exec(exe_buf, hargv);
    return fir_wiz_pause(lang) ? 0 : -1;
}

/* Public entry point */
int fir_cmd_wizard(const char *self_exe) {
    FirWizLang lang = fir_wiz_detect_lang();
    const char *exe = (self_exe && self_exe[0]) ? self_exe : "./judeccaFIR";
    char choice[32];

    for (;;) {
        const FirWizStrings *s = &k_fir_wiz_str[lang];
        fir_wiz_print_header(lang);
        printf("  " FIR_WIZ_BOLD "%s [0-6, L]: " FIR_WIZ_RESET, s->prompt_choice);
        fflush(stdout);

        if (fir_wiz_read_line(choice, sizeof(choice)) < 0) {
            printf("\n");
            return 0;
        }

        if (strcmp(choice, "0") == 0 || strcmp(choice, "q") == 0 || strcmp(choice, "Q") == 0) {
            printf("\n  " FIR_WIZ_DIM "%s" FIR_WIZ_RESET "\n\n", s->goodbye);
            return 0;
        } else if (strcmp(choice, "l") == 0 || strcmp(choice, "L") == 0) {
            lang = (FirWizLang)((lang + 1) % 3);
        } else if (strcmp(choice, "1") == 0) {
            if (fir_wiz_action_quick_start(lang, exe) < 0) return 0;
        } else if (strcmp(choice, "2") == 0) {
            if (fir_wiz_action_build(lang, exe) < 0) return 0;
        } else if (strcmp(choice, "3") == 0) {
            if (fir_wiz_action_forge_bind(lang, exe) < 0) return 0;
        } else if (strcmp(choice, "4") == 0) {
            if (fir_wiz_action_2fa(lang, exe) < 0) return 0;
        } else if (strcmp(choice, "5") == 0) {
            if (fir_wiz_action_native_gui(lang, exe) < 0) return 0;
        } else if (strcmp(choice, "6") == 0) {
            if (fir_wiz_action_help(lang, exe) < 0) return 0;
        } else if (choice[0] != '\0') {
            printf("\n  " FIR_WIZ_CRIMSON "%s" FIR_WIZ_RESET "\n", s->invalid_choice);
        }
    }
}
