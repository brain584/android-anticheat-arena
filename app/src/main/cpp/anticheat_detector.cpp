//
// CRC_test 靶场 —— 反调试 / 反挂起检测器
//
// 目标：检测到「被外部 ptrace 附加」或「进程被挂起」时立即上报，
// 由 Kotlin 侧弹出「检测到作弊 + 封号原因」对话框并自杀进程。
//
// 两个能力的物理边界（务必理解，否则会写出以为能实时告警的错代码）：
//   * ptrace 附加：可以实时发现。每 300ms 读一次 /proc/self/status 的
//     TracerPid，非 0 即被抓。
//   * 进程被挂起（SIGSTOP / cgroup freezer）：**不可能实时发现**。
//     进程一旦被 SIGSTOP，本进程内所有线程（包括这个看门狗）都停止
//     调度，没人能执行代码、也没人能弹窗。所以只能等恢复调度后，靠
//     「墙上时钟跳变」倒推出「刚才被冻结了多久」，属于事后发现。
//     唯一能实时生效的手段是内核/信号层面的（timer_create 的 SIGEV_THREAD_ID
//     + 挂起时仍计时的 POSIX timer），但那同样要等调度恢复才能投递信号——
//     本实现不追求这个，直接把边界写清楚。
//
#include <jni.h>
#include <android/log.h>
#include <cstdarg>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <errno.h>
#include <dirent.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/mman.h>
#include <ucontext.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <atomic>
#include <set>
#include <string>
#include <thread>
#include <mutex>
#include <chrono>
#include "crc_engine.h"
#include "ac_freeze.h"
#include "page_canary.h"
#include "perf.h"
#include "javamethod_guard.h"
#include "relro_guard.h"
#include "watchdog.h"

#define LOG_TAG "ACDetector"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, LOG_TAG, __VA_ARGS__)

namespace {

// 上报的原因码（与 Kotlin 侧 constants 一一对应）
constexpr jint kReasonNone      = 0;
constexpr jint kReasonPtrace    = 1;   // 被外部 ptrace 附加
constexpr jint kReasonSuspended = 2;   // 进程被挂起（冻结）
constexpr jint kReasonSearch    = 3;   // 有人读过缺页诱饵（内存搜索）
constexpr jint kReasonData      = 4;   // 游戏数值被改（编码/冗余/CRC 不符）
constexpr jint kReasonHeartbeat = 5;   // 总心跳或反作弊任务心跳停了
constexpr jint kReasonWatchdog  = 6;   // 看门狗判定（状态被改 / 心跳超时）
constexpr jint kReasonTiming    = 7;   // 关键函数耗时异常（单步 / 插桩）
constexpr jint kReasonCross     = 8;   // Java 与 native 互校失败
constexpr jint kReasonStack     = 9;   // 调用栈出现匿名可执行地址
constexpr jint kReasonCrc       = 10;  // 本库独立复核 CRC 失败（不依赖 crc_checker 那条链）
constexpr jint kReasonJava      = 11;  // Java 侧结论不符 / 不再回传
constexpr jint kReasonRelro     = 12;  // RELRO/GOT 被改（data-only 注入）
constexpr jint kReasonArt       = 13;  // Java 方法被 ART 层 hook（ArtMethod 被替换）
constexpr jint kReasonAuto      = 14;  // 操作时序像脚本（间隔过于规律 / 补弹紧跟射击）
constexpr jint kReasonOrigin    = 15;  // 游戏函数被直接调用（没经过 View 的点击链）
// 16/17 是从原来的 reason=1 里拆出来的：maps 痕迹与 ptrace 无关，
// 以前一律报 1 → 弹窗写"检测到附加"、还打"附加者 PID: 0"，属于归因错误。
constexpr jint kReasonMaps      = 16;  // 注入痕迹：新增可执行映射 / 私有目录 .so / 匿名 RWX
constexpr jint kReasonAnonPage  = 17;  // 新增匿名可执行页（trampoline / JIT / shellcode）

// 轮询间隔与判据阈值（靶场用，集中在这里方便做攻防对照实验）
// ptrace 轮询：**全速自旋**（不 sleep），拼采样密度抓短 attach。
// 注意：原来的 `kPollMs/50` 写成 sleep 分片时整除为 0 -> 从未真正 sleep，
// 但当时心跳日志按轮询次数触发，于是自旋把 logcat 冲爆、证据被挤掉。
// 现在心跳按时间节流，kPollMs 仅作为「设计意图」的记录保留。
constexpr int kPollMs          = 0;     // 0 = 全速自旋

// 判定作弊后先断数据，再卡死整个进程（原因见 ac_freeze.h）。
// 这个宽限只影响"多久 SIGSTOP"，不影响数据停止时机 —— 抖动点是立刻置位的。
constexpr int kFreezeGraceMs   = 800;
constexpr long long kPauseWarnMs   = 800;    // 前台「未调度」多久算被挂起
constexpr long long kPauseReportMs = 800;    // 达到即上报（挂起期间无法执行，只能恢复后发现）

// 诊断计数：用于回答「轮询到底跑了多少次 / 见过几次非 0 tracer」。
// 没有它就只能靠猜——GG 是否走了 ptrace 这个问题必须靠数据回答。
std::atomic<unsigned long long> g_poll_count{0};
std::atomic<unsigned long long> g_tracer_seen_count{0};
std::atomic<jint>               g_last_tracer{0};

std::atomic<jint>      g_reason{kReasonNone};
std::atomic<long long> g_pause_ms{0};
std::atomic<bool>      g_stop{false};
std::atomic<bool>      g_started{false};

// 前台开关与代际计数：见 nativeResumeMonitor/nativePauseMonitor 的注释。
// 目的：把「应用切后台被系统冻结」和「前台被作弊工具挂起」区分开，
// 否则任何应用切后台超过阈值都会被误封。
std::atomic<bool>        g_monitor_on{false};
std::atomic<unsigned long long> g_gen{0};

// 抓取窗口进行中：常规判定让位（取证模式，不弹窗不自杀）
std::atomic<bool>        g_burst_active{false};

// ── 心跳（2026-11-22）──
// 总心跳：独立线程 1s 一次；Java 侧每 500ms 读年龄，>2s 判作弊。
// 反作弊心跳：检测循环每 500ms 完成一轮任务 +1，用来发现"任务不再被调度"。
std::atomic<unsigned>  g_master_hb{0};
std::atomic<unsigned>  g_task_hb{0};
std::atomic<long long> g_last_master_ms{0};
std::atomic<int>       g_wd_started{0};

// Java 侧回传心跳：前台每 500ms 一次；2s 不来 = Java 的判定逻辑被摘
std::atomic<long long> g_java_last_ms{0};
std::atomic<bool>      g_java_seen{false};

// Java↔native 互校的两个常量（Kotlin 侧必须一模一样）
constexpr uint32_t kCrossKJava   = 0x6A4E2C31u;
constexpr uint32_t kCrossKNative = 0x3F19B7E5u;

inline uint32_t cross_token(uint32_t seq, uint32_t k) {
    return crcm::crc32_of(&seq, 4) ^ k;
}

std::mutex             g_mutex;

// "为什么判的"——写进弹窗，用户截图就能定位，不需要 logcat/电脑
std::mutex g_detail_mu;
char       g_detail[256] = "无";

// 上次运行是不是被看门狗杀的（子进程落盘，启动时读出来，读一次就删）
std::string g_boot_kill_report;      // 只给首次弹窗（取一次就清）
std::string g_last_kill_text;        // 诊断屏常驻（不清）

void set_detail(const char* fmt, ...) {
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    std::lock_guard<std::mutex> lk(g_detail_mu);
    snprintf(g_detail, sizeof(g_detail), "%s", buf);
}
std::thread            g_thread;

inline long long now_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now().time_since_epoch()).count();
}

void* gc_sym(const char* name);   // 定义在下面

void report(jint reason) {
    jint expected = kReasonNone;
    if (g_reason.compare_exchange_strong(expected, reason)) {
        LOGW("作弊检测触发: reason=%d pause_ms=%lld", (int)reason, (long long)g_pause_ms.load());
    }
    // 不管 Java 那侧会不会处理，native 自己先把数据断掉、再卡死进程。
    // 注意：这里必须把看门狗的 paused 清掉，否则"后台被冻结"的门控会让
    // 看门狗以为我们是正常切后台，不去收尾。
    if (g_wd_started.load()) {
        uint32_t c_shots = 0, c_reloads = 0, c_ammo = 100, c_since = 0, c_clicks = 0;
        {
            typedef void (*CntFn)(uint32_t*, uint32_t*, uint32_t*, uint32_t*, uint32_t*);
            static CntFn cnt = reinterpret_cast<CntFn>(gc_sym("gc_counters"));
            if (cnt) cnt(&c_shots, &c_reloads, &c_ammo, &c_since, &c_clicks);
        }
        // tamper=1：让看门狗立刻补刀，不等我们自己的 800ms+3s 冻结链
        wd::beat(g_master_hb.load(), g_task_hb.load(), 0,
                 c_shots, c_reloads, c_ammo, c_since, c_clicks, 1);
    }
    // 冻结链最后是 SIGKILL（acfreeze 里的定时器），也落一条，便于事后分析
    wd::write_kill_note("cheat", 0, wd::g_st ? wd::g_st->seq : 0,
                        g_master_hb.load(), g_task_hb.load(), 0);
    acfreeze::trigger(kFreezeGraceMs);
}

// ── 从本库调 game_core 的导出（数值校验 / 诱饵地址 / 耗时统计）──
void* gc_sym(const char* name) {
    void* h = dlopen("libgame_core.so", RTLD_NOW | RTLD_NOLOAD);
    if (!h) {
        char full[256];
        if (crcm::loaded_name("libgame_core.so", full, sizeof(full)))
            h = dlopen(full, RTLD_NOW | RTLD_NOLOAD);
    }
    return h ? dlsym(h, name) : nullptr;
}

int gc_check_data_call() {
    typedef int (*Fn)(void);
    static Fn fn = nullptr;
    static bool tried = false;
    if (!tried) { tried = true; fn = reinterpret_cast<Fn>(gc_sym("gc_check_data")); }
    return fn ? fn() : -1;
}

int gc_perf_bad_call() {
    typedef int (*Fn)(void);
    static Fn fn = nullptr;
    static bool tried = false;
    if (!tried) { tried = true; fn = reinterpret_cast<Fn>(gc_sym("gc_perf_bad")); }
    return fn ? fn() : -1;
}

// 自家三个库的可执行段必须是 r-x（绝不能可写）。
// 这条抓的是"先 mprotect 成可写、改完再改回来"的手法：不用比内容，改权限本身就露。
int scan_own_text_perm() {
    FILE* f = fopen("/proc/self/maps", "re");
    if (!f) return 0;
    char line[512];
    int bad = 0;
    while (fgets(line, sizeof(line), f)) {
        char perm[8] = {0};
        if (sscanf(line, "%*llx-%*llx %7s", perm) != 1) continue;
        if (perm[2] != 'x' || perm[1] != 'w') continue;
        for (int i = 0; i < crcm::kMods; ++i) {
            if (strstr(line, crcm::mod_name(i))) { bad = 1; break; }
        }
        if (bad) break;
    }
    fclose(f);
    return bad;
}

// 问另一个库的 crcm_verify（每个库一份引擎副本，绕开"只改 crc_checker"这一手）
int verify_crc_peer(const char* soname, char* d, int cap) {
    void* h = dlopen(soname, RTLD_NOW | RTLD_NOLOAD);
    if (!h) {
        char full[256];
        if (crcm::loaded_name(soname, full, sizeof(full)))
            h = dlopen(full, RTLD_NOW | RTLD_NOLOAD);
    }
    if (!h) return -1;
    typedef int (*Fn)(char*, int);
    Fn fn = reinterpret_cast<Fn>(dlsym(h, "crcm_verify"));
    return fn ? fn(d, cap) : -2;
}

// crc_checker 的结论（1 完整 / 0 失败 / -1 拿不到）
int crc_checker_ok() {
    typedef int (*Fn)(void);
    static Fn fn = nullptr;
    static bool tried = false;
    if (!tried) {
        tried = true;
        void* h = dlopen("libcrc_checker.so", RTLD_NOW | RTLD_NOLOAD);
        if (!h) {
            char full[256];
            if (crcm::loaded_name("libcrc_checker.so", full, sizeof(full)))
                h = dlopen(full, RTLD_NOW | RTLD_NOLOAD);
        }
        if (h) fn = reinterpret_cast<Fn>(dlsym(h, "crc_check_ok"));
    }
    return fn ? fn() : -1;
}

// 【已删除】原来这里有一个周期性"调用栈检查"：在自己的检测线程里走自己的帧链，
// 找匿名可执行返回地址。它结构上就不可能抓到"外部主动 call 我们的函数"——
// 因为那一刻检测线程并不在调用现场。实测确实从未命中，已改成
// game_core 里的"入口可信度"（tid == pid + 每秒调用次数上限），见 game_core.cpp。

// ── 主动自保的相关全局（2026-10-11）──
// 【为什么定义在这里（这么靠前）】下面的 scan_thread_tracers / 检测循环都要用
// 「这个 TracerPid 是不是我们自己的」这个判据，而 C++ 要求先声明后使用。
// 自保的完整说明见文件后面的 "主动自保" 一节。
std::atomic<int>  g_self_tracer_pid{0};        // 0 = 尚未建立
std::atomic<long long> g_tracer_self_count{0}; // 白名单放行次数（调参用）

// 判断一个 TracerPid 是否是我们自己 fork 出来的 tracer（白名单）。
// 主动自保会让本进程也有 tracer；那不是作弊，是我们自己占住了 tracer 位置。
inline bool tracer_is_ours(int pid) {
    if (pid <= 0) return false;
    const int mine = g_self_tracer_pid.load();
    return mine > 0 && pid == mine;
}

// ── 读 /proc/self/status 的 TracerPid ────────────────────────────────
// 内核维护，不可被普通进程伪造（除非内核被改 / 有更高权限的模块）。
int read_tracer_pid() {
    FILE* f = fopen("/proc/self/status", "re");
    if (!f) return -1;
    char line[256];
    int pid = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "TracerPid:", 10) == 0) {
            pid = atoi(line + 10);
            break;
        }
    }
    fclose(f);
    return pid;
}

// ── 逐个线程读 TracerPid ─────────────────────────────────────────────
//
// 【重要】TracerPid 是**按线程**记录的。GG 之类的工具可以选择只 attach
// 某一个线程（不需要 attach 全部），这时 /proc/self/status（主线程）
// 可能仍然报 0，但 /proc/self/task/<tid>/status 里能看到非 0。
// 只读 /proc/self/status 会漏检——必须遍历所有线程。
//
// 返回：看到的第一个非 0 tracer pid（0 = 所有线程都没有 tracer）。
// 同时把「哪个 tid 被谁 trace 了」打到日志里。
int scan_thread_tracers() {
    DIR* d = opendir("/proc/self/task");
    if (!d) return 0;
    int found = 0;
    struct dirent* e;
    while ((e = readdir(d)) != nullptr) {
        if (e->d_name[0] < '0' || e->d_name[0] > '9') continue;
        char path[96];
        snprintf(path, sizeof(path), "/proc/self/task/%s/status", e->d_name);
        FILE* f = fopen(path, "re");
        if (!f) continue;
        char line[256];
        int tracer = 0;
        while (fgets(line, sizeof(line), f)) {
            if (strncmp(line, "TracerPid:", 10) == 0) {
                tracer = atoi(line + 10);
                break;
            }
        }
        fclose(f);
        if (tracer > 0) {
            // 【白名单】逐线程扫描同样要排除我们自己的 tracer，
            // 否则主动自保一生效，这里就会立刻把「自己」判成作弊。
            if (tracer_is_ours(tracer)) {
                g_tracer_self_count.fetch_add(1, std::memory_order_relaxed);
                continue;
            }
            LOGW("线程级 tracer: tid=%s tracer=%d", e->d_name, tracer);
            if (found == 0) found = tracer;
        }
    }
    closedir(d);
    return found;
}

// 读 /proc/self/status 里指定的字段（用于诊断：确认文件确实读对了）
void read_status_field(const char* field, char* out, size_t n) {
    out[0] = '\0';
    FILE* f = fopen("/proc/self/status", "re");
    if (!f) return;
    const size_t flen = strlen(field);
    char line[256];
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, field, flen) == 0) {
            const char* p = line + flen;
            while (*p == ' ' || *p == '\t') ++p;
            snprintf(out, n, "%s", p);
            break;
        }
    }
    fclose(f);
    size_t len = strlen(out);
    while (len > 0 && (out[len - 1] == '\n' || out[len - 1] == '\r')) out[--len] = '\0';
}

// ── 取某个 pid 的原始进程名（comm，最长 15 字符）────────────────────
void read_comm(int pid, char* out, size_t n) {
    out[0] = '\0';
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/comm", pid);
    FILE* f = fopen(path, "re");
    if (!f) return;
    if (!fgets(out, (int)n, f)) out[0] = '\0';
    fclose(f);
    size_t len = strlen(out);
    while (len > 0 && (out[len - 1] == '\n' || out[len - 1] == '\r')) out[--len] = '\0';
}

// ── SIGSTOP 兜底：正常被 SUSPEND 时本进程收不到信号（要等恢复）──────
// 但如果挂起是靠 SIGSTOP/SIGTSTP 实现的，恢复后信号会排队送达，
// 这里借机记一笔，供上层参考（不单独作为判据）。
std::atomic<bool> g_saw_stop_signal{false};

void stop_signal_handler(int sig) {
    (void)sig;
    g_saw_stop_signal.store(true);
}

// ── 零 ptrace 注入 PoC 的「靶位」─────────────────────────────────────
//
// 覆盖式注入的最后一步是「往目标进程的某个可写地址写一个哨兵值」。
// 这里放一个 64 字节对齐的全局当靶位（对齐方便人肉观察）。
//
// 为什么用独立靶位而不是直接改 `ammo`：ammo 在 libgame_core.so 里，
// 还要额外解析 ELF 符号才能定位；靶位是本库的静态全局，地址由本线程
// 自己打日志报出来，注入器直接拿去用，少一层不确定。
static volatile unsigned long long g_inject_mailbox = 0;

// 心跳线程：用 200ms 的 nanosleep 阻塞，给零 ptrace 注入器提供一个
// 「稳定处于可重启 syscall 中」的目标线程（/proc/<tid>/syscall 能拿到
// 确定的 SP/PC）。注入后这个线程还会继续打印，用来证明「劫持过后线程没坏」。
static std::thread g_beat_thread;
std::atomic<unsigned long long> g_beat_count{0};
std::atomic<int>                g_beat_tid{0};
std::atomic<bool>               g_beat_stop{false};

void start_beat_thread() {
    bool expected = false;
    static std::atomic<bool> started{false};
    if (!started.compare_exchange_strong(expected, true)) return;
    g_beat_thread = std::thread([] {
        try {
            g_beat_tid.store((int)syscall(__NR_gettid));
            unsigned long long n = 0;
            while (!g_beat_stop.load()) {
                struct timespec ts;
                ts.tv_sec = 0;
                ts.tv_nsec = 200 * 1000 * 1000;      // 200ms，与注入器自检一致
                // 【关键，别改回 syscall(__NR_nanosleep)】
                // 零 ptrace 注入实验实测：通用 syscall() 是全进程共享的包装函数，
                // 所有线程从它返回时 pc 是**同一个地址**。注入器要在 pc 处覆盖指令，
                // 结果那个地址被其它线程一起踩到 -> 目标进程直接崩。
                // 用 libc 的 nanosleep() 直接走自己的包装，返回点只属于本线程。
                nanosleep(&ts, nullptr);
                ++n;
                g_beat_count.store(n);
                // 每 ~2s 打一次：tid / 靶位地址 / 靶位当前值 / 心跳计数
                if (n % 10 == 0) {
                    LOGI("靶位心跳: tid=%d mailbox@%p = 0x%llx beat=%llu",
                         (int)g_beat_tid.load(), (const void*)&g_inject_mailbox,
                         (unsigned long long)g_inject_mailbox, n);
                }
            }
        } catch (...) {
            LOGW("靶位心跳线程异常退出（已兜住，不 terminate）");
        }
    });
    g_beat_thread.detach();
    LOGI("靶位线程已启动，等待它报告 tid/mailbox");
};

// ─────────────────────────────────────────────────────────────────────────────
// ─────────────────────────────────────────────────────────────────────────────
//  自保子进程已移除（2026-11-22）
//
//  原来这里 fork 一个子进程做 PTRACE_TRACEME —— 方向是反的：
//  TRACEME 让「子进程被父进程跟踪」，主进程的 TracerPid 仍然是 0，
//  外部 PTRACE_ATTACH 完全不受影响。它只多出一个停在 SIGSTOP 的僵尸子进程，
//  还为了让它能 TRACEME 成功把本进程 dumpable 设成了 1。
//
//  现在 dumpable=1 有明确用途：让**看门狗子进程**能读父进程内存做校验
//  （watchdog.h 的 verify_parent_once：比对 text CRC 和三份 .crcmeta）。
//  进程数从 2 降到 1。
// ─────────────────────────────────────────────────────────────────────────────

std::atomic<bool> g_self_guard_wanted{false};
std::atomic<bool> g_self_guard_installed{false};
std::atomic<int>  g_self_guard_rebuilds{0};
std::atomic<long long> g_self_guard_last_ok_ms{0};

std::mutex  g_guard_msg_mu;
std::string g_guard_last_msg = "自保子进程已移除（改由看门狗子进程校验）";

void guard_set_msg(const char* fmt, ...) {
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    std::lock_guard<std::mutex> lk(g_guard_msg_mu);
    g_guard_last_msg = buf;
}

std::string guard_get_msg() {
    std::lock_guard<std::mutex> lk(g_guard_msg_mu);
    return g_guard_last_msg;
}

// 现在只做一件事：确保 dumpable=1，让校验子进程能读父进程内存
void start_self_guard_thread() {
    if (prctl(PR_SET_DUMPABLE, 1) != 0) {
        guard_set_msg("PR_SET_DUMPABLE(1) 失败 errno=%d：校验子进程将读不到父进程内存", errno);
        LOGW("%s", guard_get_msg().c_str());
        return;
    }
    guard_set_msg("dumpable=1（供校验子进程读内存）；自保子进程已移除");
    LOGI("%s", guard_get_msg().c_str());
}

// ─────────────────────────────────────────────────────────────────────────────
//  ptrace 注入的「持久痕迹」检测（2026-10-11 新增）
//
//  【为什么原来的 TracerPid 检查抓不到 ptrace 注入器】
//  典型注入器的动作是：PTRACE_ATTACH → 远程 mmap → 远程 dlopen → 恢复寄存器 → DETACH。
//  `TracerPid` 是**内核按线程维护的"当前谁在跟踪我"**，detach 后立刻归零。
//  而检测线程是异步轮询的，只要没恰好落在 attach 与 detach 之间那几毫秒，
//  就永远看不到非 0 值 —— 实测用 verify_injector.sh 那个注入器完全抓不到，
//  这不是调参问题，是**检测面选错了**（和当年"只读搜索抓不到"是同一类错误）。
//
//  【正确做法】查**附着结束后依然存在**的痕迹。注入器为了在目标里执行代码，
//  必然要留下这些东西，而且它们不会因为 detach 而消失：
//
//    ① 远程 mmap 出来的可执行页 —— 注入器用 `ptrace_call(mmap, PROT_READ|WRITE|EXEC)`
//       在目标里要一块地，落脚点会一直留在 /proc/self/maps 里。
//    ② 目标从未加载过的 .so —— 远程 dlopen 成功后它就在 maps 里。
//
//  做法：进程启动稳定后拍一张 maps 基线，之后只报告**新增**的内容。
//  这样既不受"启动时本来就有的库"干扰，也不会把 ART 正常的运行时映射误报。
// ─────────────────────────────────────────────────────────────────────────────

// 基线建立前的宽限期：这段时间内不判定，只累积基线。
// 取 2.5 秒：本应用是纯 native 靶场，2.5 秒内所有该加载的库都已加载完。
constexpr long long kMapBaselineDelayMs = 2500;

// 只在这个 pid 上做检测（= 自己）。注入器必然在目标进程里留痕，所以自己查自己足够。
std::mutex          g_map_baseline_mu;

// 匿名可执行页的地址基线。
// 【为什么必须用地址而不是指纹】无名匿名页的指纹全一样（r-xp|0|00:00|0|[anon]），
// 分不出"启动时就存在的那一块"和"后来种进去的那一块"。用地址区间才分得出。
struct AnonExec { unsigned long long s, e; std::string path; };
std::mutex g_anon_mu;
bool g_anon_base_ready = false;
std::vector<AnonExec> g_anon_exec_base;
std::vector<AnonExec> g_anon_exec_pending;   // 上一轮见过、这一轮还在的新增页
std::mutex g_anon_txt_mu;
std::string g_anon_base_text = "(尚未建立)";
int  g_anon_exec_hits = 0;
bool                g_map_baseline_ready = false;
std::atomic<int>    g_inject_suspect_count{0};   // 累计发现的可疑新增映射
std::atomic<long long> g_last_inject_ms{0};      // 最近一次发现的时间（ms，相对 steady clock）
std::atomic<int>    g_whitelist_hits{0};         // 因白名单放行的次数（调参用）

// ── 白名单：进程里"合法存在"的可执行映射 ──
// 【为什么要白名单，而不是只靠"基线比对"】
// 2026-10-11 实测教训：注入脚本会**先重启应用再注入**，注入发生在进程启动后的
// 最初几秒 —— 而"基线比对"要等 2.5 秒才能建立基线，于是**基线还没建立、注入已经完成**，
// 检测必然漏掉。白名单不依赖"之前有什么"，只看"现在有没有不该有的东西"，
// 因此从进程第一毫秒起就能判定。
//
// 白名单之外的**新增可执行映射**一律视为注入痕迹。本靶场是纯 native、
// Java 代码极冷（文档实测 ART JIT 缓存为 0），所以可以严格。
bool map_path_is_whitelisted(const std::string& fp) {
    // 系统库 / APEX / 应用自身的 APK 映射。
    // ⚠️ 2026-10-11 踩过：漏了 /odm/ 导致把 /odm/lib64/libcamx*.so 判成注入 → 靶场自杀。
    // 教训：系统分区必须逐个列全，这个列表宁多勿少（只有漏掉的系统路径才会误杀自己）。
    static const char* kOk[] = {
        // 系统分区（Android 各版本 + 厂商定制都会用到）
        "/system/", "/apex/", "/vendor/", "/system_ext/", "/product/",
        "/odm/", "/odm_dlkm/", "/vendor_dlkm/", "/system_dlkm/",
        "/data/dalvik-cache/", "/data/misc/", "/dev/",
        "/data/app/",          // 安装后的 APK（含我们自己的 base.apk）
        // ART / bionic 的常规匿名区间
        "[anon:dalvik-", "[anon:libc_malloc", "[anon:scudo", "[anon:stack",
        "[anon:thread", "[anon:signal", "[anon:linker", "[anon:art",
        "[anon:jit", "[anon:apex", "[anon:dalvik",
        "[vvar]", "[vdso]", "[vsyscall]", "[anon:chromium",
        nullptr,
    };
    for (int i = 0; kOk[i]; ++i)
        if (fp.find(kOk[i]) != std::string::npos) return true;
    // JIT 相关（/data/user/0/<pkg>/code_cache）
    if (fp.find("/code_cache/") != std::string::npos) return true;
    return false;
}

// 不依赖基线的「固有可疑」判定：只查**只有注入才会产生**的两种特征。
//
// 【为什么把"白名单外的可执行映射"这个判据删掉了】
// 2026-10-11 实测踩坑：app 在正常运行中**合法 dlopen 系统库**是常态
// （拉小窗/展开/弹对话框都可能触发），所以"白名单外的可执行模块"必然误杀。
// 第一版不仅误杀了 /odm/lib64/libcamx*.so，还在用户只是操作界面时就判了作弊。
// 教训：判据必须"只有攻击才满足"，不能是"我没见过"。
//
// 现在只保留两条**注入特有**的特征：
//   ① 匿名 RWX 页：远程 mmap(READ|WRITE|EXEC) 的落脚点。
//      本靶场实测 rwx 段恒为 0；正常 app 也不会持有匿名 RWX（Android W^X）。
//      注意：只认"没有任何文件的匿名段"，带文件的 rwx（如 Dalvik 的 .oat）不算。
//   ② /data/data/ 下的 .so 映射：正常 app 的 native 库只有两种来源 ——
//      /data/app/.../base.apk 内的映射，或 /data/data/<pkg>/code_cache 下的 JIT。
//      把 .so 放在 /data/data/<pkg>/ 根下再 dlopen，是注入器的典型手法。
//      （注意：不能用 /data/user/ 作为判据 —— code_cache 也在其下；已用 /code_cache/ 排除）
// 指纹格式是 "perms|off|dev|inode|path"，取出 path
inline bool fp_path(const std::string& fp, std::string* out) {
    size_t pos = 0;
    for (int i = 0; i < 4; ++i) {
        pos = fp.find('|', pos);
        if (pos == std::string::npos) return false;
        ++pos;
    }
    *out = fp.substr(pos);
    return true;
}

// 合法的"匿名可执行"来源：ART 的 JIT 代码缓存/解释器数据、vdso
inline bool anon_exec_allowed(const std::string& path) {
    // 实测 ART 的 JIT 缓存名字是 "[anon_shmem:dalvik-jit-code-cache]"（注意 shmem 前缀），
    // 所以要认 "dalvik" 这个子串，而不是写死 "[anon:dalvik"。
    return path.find("[vdso]") != std::string::npos ||
           path.find("dalvik") != std::string::npos ||
           path.find("jit-code-cache") != std::string::npos ||
           path.find("[anon:jit") != std::string::npos ||
           path.find("[anon:art") != std::string::npos ||
           path.find("[anon:linker") != std::string::npos;
}

int find_inherent_suspicious(const std::set<std::string>& cur_exec,
                             const std::set<std::string>& cur_all) {
    std::string detail;
    int hits = 0;
    for (const std::string& fp : cur_exec) {
        const bool is_rwx = fp.rfind("rwx", 0) == 0;
        const bool has_file = fp.find('/') != std::string::npos;
        if (is_rwx && !has_file) {
            // 【误报修复】ART 的 JIT 缓存被 mprotect 成 rwx 后同样是"无名 + rwx"，
            // 但名字还是 [anon_shmem:dalvik-jit-code-cache] —— 必须和匿名可执行段
            // 用同一套白名单，否则调试器/ART 自己把页改成 rwx 就判成注入了。
            std::string path;
            fp_path(fp, &path);
            if (anon_exec_allowed(path)) continue;
            detail += "  [匿名 RWX 页] " + fp + "\n";
            ++hits;
        }
    }
    for (const std::string& fp : cur_all) {
        if (fp.find("/data/data/") == std::string::npos) continue;
        if (fp.find(".so") == std::string::npos) continue;
        detail += "  [App 私有目录 .so] " + fp + "\n";
        ++hits;
    }
    if (hits > 0) {
        while (!detail.empty() && detail.back() == '\n') detail.pop_back();
        LOGW("!! 固有可疑 %d 条（只有注入才会出现）:\n%s", hits, detail.c_str());
    }
    return hits;
}
std::set<std::string> g_map_exec_baseline;   // 执行权限段的指纹集合
std::set<std::string> g_map_all_baseline;    // 全部段指纹（用于发现新增 .so）

// 把一条 maps 行归一化成稳定指纹（去掉地址，只留 权限/偏移/dev/inode/路径）。
std::string map_fingerprint(const char* line) {
    const char* sp1 = strchr(line, ' ');
    if (!sp1) return std::string();
    const char* sp2 = strchr(line, '-');           // 防越界
    (void)sp2;
    // 格式：start-end perms offset dev inode path
    unsigned long long s = 0, e = 0, off = 0;
    char perm[8] = {0}, dev[16] = {0};
    unsigned long long ino = 0;
    if (sscanf(line, "%llx-%llx %7s %llx %15s %llu", &s, &e, perm, &off, dev, &ino) < 5)
        return std::string();
    const char* path = strchr(sp1 + 1, ' ');
    // 找到 path 字段（第 6 个字段）
    {
        const char* p = line;
        int fields = 0;
        while (*p && fields < 5) {
            while (*p && *p != ' ') ++p;
            while (*p == ' ') ++p;
            ++fields;
        }
        path = p;
    }
    char buf[512];
    snprintf(buf, sizeof(buf), "%s|%llx|%s|%llu|%s", perm,
             (unsigned long long)off, dev, (unsigned long long)ino,
             (path && *path) ? path : "[anon]");
    std::string s2(buf);
    while (!s2.empty() && (s2.back() == '\n' || s2.back() == '\r' || s2.back() == ' '))
        s2.pop_back();
    return s2;
}

// 扫一遍 maps，与基线比对，报告新增的可执行段 / 新库。
// 返回是否发现可疑项。
bool scan_new_exec_mappings(int tpid, long long now_ms_val, long long det_start) {
    FILE* f = fopen("/proc/self/maps", "re");
    if (!f) return false;
    std::set<std::string> cur_exec, cur_all;
    std::vector<AnonExec> anon_exec;          // 无名、非 ART 白名单的可执行段
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        unsigned long long s = 0, e = 0;
        char perm[8] = {0};
        if (sscanf(line, "%llx-%llx %7s", &s, &e, perm) != 3) continue;
        const std::string fp = map_fingerprint(line);
        if (perm[2] == 'x') {
            cur_exec.insert(fp);
            std::string path;
            if (fp_path(fp, &path)) {
                const bool has_file = path.find('/') != std::string::npos;
                if (!has_file && !anon_exec_allowed(path)) {
                    anon_exec.push_back(AnonExec{s, e, path});
                }
            }
        }
        if (!fp.empty()) cur_all.insert(fp);
    }
    fclose(f);

    std::lock_guard<std::mutex> lk(g_map_baseline_mu);

    // ── 先做「不依赖基线」的固有可疑判定（进程第一毫秒起就有效）──
    // 这一步必须在基线门槛**之前**：实测注入发生在应用重启后的最初几秒，
    // 若等 2.5 秒基线建立，注入早就完成了（2026-10-11 的漏检根因）。
    {
        int inherent = find_inherent_suspicious(cur_exec, cur_all);
        if (inherent > 0) {
            g_inject_suspect_count.fetch_add(inherent, std::memory_order_relaxed);
            g_last_inject_ms.store(now_ms_val, std::memory_order_relaxed);
            LOGW("==> 判定命中（固有可疑 %d 条）: reason=%d", inherent, (int)kReasonMaps);
            report(kReasonMaps);
            return true;
        }
    }

    // ── 匿名可执行页：首轮扫到的地址区间放行，之后新出现的才报 ──
    // 这条抓的是"先写、再 mprotect 成 r-x"的 trampoline / shellcode：
    // 它既不是 rwx（旧判据漏），也没有文件路径（白名单判据漏）。
    {
        std::lock_guard<std::mutex> lk(g_anon_mu);
        if (!g_anon_base_ready) {
            g_anon_base_ready = true;
            g_anon_exec_base = anon_exec;
            {
                char buf[1024];
                size_t off = 0;
                off += (size_t)snprintf(buf + off, sizeof(buf) - off,
                                        "匿名可执行页基线 %zu 块:\n", anon_exec.size());
                for (const AnonExec& r : anon_exec) {
                    if (off + 64 >= sizeof(buf)) break;
                    off += (size_t)snprintf(buf + off, sizeof(buf) - off,
                                            "  %#llx-%#llx %s\n", r.s, r.e,
                                            r.path.empty() ? "(无名)" : r.path.c_str());
                }
                std::lock_guard<std::mutex> l2(g_anon_txt_mu);
                g_anon_base_text = buf;
                LOGI("%s", buf);
            }
        } else {
            std::vector<AnonExec> fresh;
            for (const AnonExec& r : anon_exec) {
                bool known = false;
                for (const AnonExec& b : g_anon_exec_base) {
                    if (r.s < b.e && b.s < r.e) { known = true; break; }
                }
                if (known) continue;
                fresh.push_back(r);
                // 连续两轮（约 1s）都还在才定性：映射在建立过程中可能短暂出现
                bool seen_before = false;
                for (const AnonExec& q : g_anon_exec_pending) {
                    if (r.s < q.e && q.s < r.e) { seen_before = true; break; }
                }
                if (!seen_before) continue;
                ++g_anon_exec_hits;
                set_detail("新增匿名可执行页 %#llx-%#llx %s", r.s, r.e,
                           r.path.empty() ? "(无名)" : r.path.c_str());
                LOGW("!! %s（疑似 trampoline / shellcode）", g_detail);
                report(kReasonAnonPage);
                return true;
            }
            g_anon_exec_pending = fresh;
        }
    }

    if (!g_map_baseline_ready) {
        if (now_ms_val - det_start < kMapBaselineDelayMs) {
            // 宽限期内持续累积（库还在陆续加载）
            g_map_exec_baseline = cur_exec;
            g_map_all_baseline = cur_all;
            return false;
        }
        g_map_baseline_ready = true;
        LOGI("maps 基线已建立: 执行段 %zu 个 / 全部段 %zu 个（此后只报告新增）",
             cur_exec.size(), cur_all.size());
        return false;
    }

    // ① 新增的「可执行」映射 —— 注入器远程 mmap 的落脚点/加载的 so 都在这里。
    //
    // ⚠️ 2026-10-11 实测教训：**必须对系统路径白名单放行**。
    // 之前这里只做"基线差分"，结果 app 在基线建立后**合法 dlopen 系统库**
    // （实测：/system_ext/lib64/libdolphin.so，小米系统库）被当成了注入 → 靶场自杀。
    // 同一个错误此前也发生在 find_inherent_suspicious 里（/odm/lib64/libcamx*.so），
    // 教训是：**凡是"新增可执行映射"的判据，都要过白名单**，不能有两套标准。
    bool suspicious = false;
    for (const std::string& fp : cur_exec) {
        if (g_map_exec_baseline.count(fp)) continue;
        if (map_path_is_whitelisted(fp)) continue;   // 系统分区/APEX/自身 APK：合法
        // 归一化指纹格式：perms|off|dev|inode|path
        const bool is_rwx = fp.rfind("rwx", 0) == 0;
        const bool has_file = fp.find('/') != std::string::npos;
        if (has_file) {
            // 白名单外的"新增可执行模块" = 远程 dlopen 进来的 .so。
            // 注意注入器若紧接着 dlclose，这条映射会消失 —— 所以下面 ② 还要查 RWX。
            LOGW("!! [白名单外] 新增可执行模块（疑似远程 dlopen 注入）: %s", fp.c_str());
            suspicious = true;
        } else if (is_rwx) {
            LOGW("!! [固有可疑] 新增匿名 RWX 页（疑似注入落脚点）: %s", fp.c_str());
            suspicious = true;
        }
    }

    // ② 新增的普通映射（非可执行）里，路径落在 App 私有目录下的也要注意：
    //    正常 App 不会把自己的 .so 放在 /data/data/<自己>/ 下再 dlopen，
    //    而多数注入器就是先把 agent 拷到目标可读目录再 dlopen。
    for (const std::string& fp : cur_all) {
        if (g_map_all_baseline.count(fp)) continue;
        if (fp.find("/data/data/") == std::string::npos &&
            fp.find("/data/user/") == std::string::npos) continue;
        if (fp.find(".so") == std::string::npos && fp.find(".dex") == std::string::npos &&
            fp.find(".apk") == std::string::npos)
            continue;
        LOGW("!! 检测到从 App 私有目录新增映射（疑似注入的 so）: %s", fp.c_str());
        suspicious = true;
    }

    if (suspicious) {
        g_inject_suspect_count.fetch_add(1, std::memory_order_relaxed);
        g_last_inject_ms.store(now_ms_val, std::memory_order_relaxed);
        LOGW("==> 判定为注入痕迹（持久，不依赖 TracerPid）；reason=%d", (int)kReasonMaps);
        report(kReasonMaps);
    }
    return suspicious;
}

// ── 关闭 dumpable：掐断「读 /proc/<pid>/mem」这条最常用的外挂路径 ──
//
// /proc/<pid>/mem 的可读性受目标进程的 dumpable 标志控制。GG 之类的工具
// 在 no-root 路径下正是靠读 /proc/<pid>/mem 搜内存；把 dumpable 关掉后
// 非 root 侧会直接被内核拒绝。
//
// 【实测确认】这个 prctl 的内核语义是把这个进程在 /proc/PID/ 下敏感文件的
// 属主读位一起删掉——`mem` 和 `syscall` 都在其中，**连进程自己都读不了**
// （实测 errno=13 EACCES）。所以它是「自伤式」防御：关掉它之后，
// dlinject 那条路（读 /proc/pid/syscall 拿 PC/SP、写 /proc/pid/mem）
// 在 no-root 场景下直接被堵死。
//
// 验证 dlinject 思路时需要把它关掉，否则测到的是这个守卫的效果而不是真实门槛。
constexpr bool kEnableDumpableGuard = false;   // 做注入验证时设为 false

bool g_dumpable_guard_ok = false;

__attribute__((constructor)) void install_dumpable_guard() {
    if (!kEnableDumpableGuard) {
        LOGI("dumpable 守卫: 已关闭（对照实验模式，/proc/self/mem 与 syscall 可读）");
        return;
    }
    g_dumpable_guard_ok = (prctl(PR_SET_DUMPABLE, 0) == 0);
}

} // namespace

// 供 game_core 调用的"就地判决"入口：任何库发现篡改都能立刻上报，
// 不用等检测线程 500ms 轮询（那条路还被前台门控挡着）。
extern "C" __attribute__((visibility("default")))
void ac_report(jint reason) { report(static_cast<jint>(reason)); }

extern "C" {

/**
 * 启动检测线程（幂等）。由 Activity 在 onCreate 调用。
 *
 * 线程常驻，是否判定由 nativeResumeMonitor/nativePauseMonitor 控制
 * （只在应用处于前台时才判定挂起，避免把系统的后台冻结当成作弊）。
 */
// ── .gcstate 页保护（v33）──
// 这一页平时是 PROT_READ：
//   · 外部 /proc/pid/mem 写 → 内核 GUP 要求 VM_WRITE，直接 EFAULT；
//   · 进程内 CPU 写 → SIGSEGV，这里能从 ucontext 拿到写者 PC。
// 合法写入只有 store_impl，它自己会临时放开再收回。
static void* g_state_page = nullptr;

static void on_state_segv(int sig, siginfo_t* si, void* uc) {
    const uintptr_t a = si ? (uintptr_t)si->si_addr : 0;
    const uintptr_t base = reinterpret_cast<uintptr_t>(g_state_page);
    if (g_state_page && a >= base && a < base + 4096) {
        uintptr_t pc = 0;
        auto* u = reinterpret_cast<ucontext_t*>(uc);
        if (u) pc = (uintptr_t)u->uc_mcontext.pc;
        set_detail("外部写入 .gcstate（PC=%#lx，不在本库写入路径内）",
                   static_cast<unsigned long>(pc));
        LOGW("==> %s", g_detail);
        report(kReasonData);
        // 放开页面让出错指令重试：进程已进入冻结链，活不过接下来这几秒
        mprotect(g_state_page, 4096, PROT_READ | PROT_WRITE);
        return;
    }
    signal(sig, SIG_DFL);
    raise(sig);
}

static void install_state_guard() {
    typedef void* (*Fn)(void);
    Fn fn = reinterpret_cast<Fn>(gc_sym("gc_state_addr"));
    if (!fn) return;
    g_state_page = fn();
    if (!g_state_page) return;
    struct sigaction sa{};
    sa.sa_sigaction = on_state_segv;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGSEGV, &sa, nullptr);
    mprotect(g_state_page, 4096, PROT_READ);
    LOGI("页保护: .gcstate @%p 已置只读", g_state_page);
}

JNIEXPORT void JNICALL
Java_com_example_crc_1test_MainActivity_nativeStartDetector(JNIEnv*, jobject) {
    bool expected = false;
    if (!g_started.compare_exchange_strong(expected, true)) return;

    // 注意：这里**不能**用 PTRACE_TRACEME 做自检。TRACEME 成功会把本进程
    // 置为「被父进程 trace」状态，TracerPid 于是变成父进程 pid，
    // 反而会被下面的 TracerPid 检查判成作弊——正常启动即误封。
    // 检测外部附加只用下面的 TracerPid 就够（内核维护，普通进程改不了）。

    // SIGSTOP/SIGTSTP 无法被捕获（内核特例：不投递给任何 handler），
    // 这里装上 handler 只在「挂起是由其他路径（如 SIGTSTP 被排空）」时有效，
    // 作为辅助信号，不作为主要判据。SIGKILL 拦不住，也不需要。
    install_state_guard();

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = stop_signal_handler;
    sigaction(SIGTSTP, &sa, nullptr);

    std::lock_guard<std::mutex> lk(g_mutex);
    g_thread = std::thread([] {
        long long last = now_ms();
        const long long det_start = last;
        long long last_beat = last;              // 心跳按**时间**节流（见下）
        long long last_map_scan = 0;             // 新增映射检测的限速
        long long last_aux = 0;                  // 500ms 附加检测面的限速
        long long last_crc = 0;                  // 独立 CRC 复核（2s）
        long long last_relro = 0;                // RELRO 基线（500ms）
        long long last_jm = 0;                   // Java 方法 ArtMethod 检查（500ms）
        int       last_child_hb = -1;            // 校验子进程心跳
        long long last_child_verify = 0;         // 反向校验子进程 text/meta 的时间
        long long last_child_ms = 0;
        long long first_hit_ms = 0;
        unsigned long long seen_gen = g_gen.load();
        while (!g_stop.load()) {
            // 【以前这里是 bug】原写法 `for (i = 0; i < kPollMs/50; ...) sleep(50ms)`，
            // kPollMs=5 -> 5/50 整除 == 0 -> **一次都不睡**，即"5ms 轮询"从未生效，
            // 实际是全速自旋。后果不只是 CPU：心跳日志按「轮询次数 %1000」触发，
            // 自旋下几毫秒就打一次 -> **logcat 环形缓冲被冲爆**，
            // 真正的 TracerPid 证据会被后续刷屏挤掉（实测踩过：
            // 注入发生在 17:39，而缓冲区里最老的一行只到 17:40:15，证据已丢）。
            //
            // 现在明确写成：**全速轮询**（最利于抓 1ms 级的短 attach），
            // 日志改成按**时间**节流，保证缓冲区装得下完整时间线。
            // 不必 sleep：目标就是拼采样密度。

            // 只在应用前台、且不在抓取窗口时判定。切后台（onPause）会把
            // g_monitor_on 置 false，期间系统冻结产生的巨大时间跳变因此被
            // 整段丢弃——否则任何应用切后台超过阈值都会被误判成「被挂起」。
            // 子进程的判决：它会在共享页写 child_reason，然后等 2s 补刀。
            // 这里必须**在门控之前**处理，否则后台/切前后台的瞬间收不到。
            {
                const uint32_t cr = wd::child_reason();
                if (cr != 0 && g_reason.load() == kReasonNone) {
                    set_detail("看门狗子进程判定异常（详情见 last_wd_kill.txt）");
                    LOGW("==> %s", g_detail);
                    report(kReasonWatchdog);
                }
            }

            const unsigned long long gen = g_gen.load();
            if (!g_monitor_on.load() || gen != seen_gen || g_burst_active.load()) {
                if (gen != seen_gen) seen_gen = gen;
                last = now_ms();          // 重设基准，丢弃这段（后台）时间
                continue;
            }

            const long long now = now_ms();
            const long long delta = now - last;
            last = now;
            if (delta > g_pause_ms.load()) g_pause_ms.store(delta);

            // 1) ptrace 附加：读主线程 + 全部线程的 TracerPid
            //    （TracerPid 按线程记录，只读 /proc/self/status 会漏检）
            g_poll_count.fetch_add(1, std::memory_order_relaxed);
            const int tracer_main = read_tracer_pid();
            int tracer = tracer_main;
            if (tracer <= 0) tracer = scan_thread_tracers();
            g_last_tracer.store((jint)tracer);

            const unsigned long long polls = g_poll_count.load();

            // 心跳日志：**按时间**（每 5 秒）而不是按轮询次数。
            // 按次数会在自旋下把 logcat 冲爆，反而让证据留不住。
            if (now - last_beat >= 5000) {
                last_beat = now;
                char nm[64], st[32];
                read_status_field("Name:", nm, sizeof(nm));
                read_status_field("State:", st, sizeof(st));
                LOGI("心跳: poll=%llu Name='%s' State='%s' TracerPid=%d(线程级=%d)",
                     polls, nm, st, tracer_main, tracer);
            }

            if (tracer > 0) {
                // 【白名单，必须】主动自保生效后，本进程的 TracerPid 就是我们自己
                // tracer 子进程的 pid。那不是作弊 —— 这正是当年删掉 PTRACE_TRACEME
                // 自检的原因（自己变成被跟踪 → 被自己的检查判成作弊而自杀）。
                if (tracer_is_ours(tracer)) {
                    g_tracer_self_count.fetch_add(1, std::memory_order_relaxed);
                } else {
                    g_tracer_seen_count.fetch_add(1, std::memory_order_relaxed);
                    char comm[64];
                    read_comm(tracer, comm, sizeof(comm));
                    if (first_hit_ms == 0) {
                        first_hit_ms = now;
                        // 首次命中单独打一条醒目标记：给出「检测线程启动后多久抓到」，
                        // 便于和注入器的启动时刻对齐比较（异步 adb 很难对齐墙钟）。
                        LOGW("!! 首次抓到 TracerPid=%d comm='%s' (检测启动后 +%lldms, 第 %llu 次轮询)",
                             tracer, comm, now - det_start, polls);
                    }
                    LOGW("TracerPid=%d comm='%s' (主线程=%d, 第 %llu 次轮询)",
                         tracer, comm, tracer_main, polls);
                    // 这条原因码只表示 ptrace：详情也必须是 ptrace 的，不能留上一轮的 maps 文案
                    set_detail("TracerPid=%d comm='%s'（主线程=%d）", tracer, comm, tracer_main);
                    report(kReasonPtrace);
                }
            }

            // 1.5) 【加强】ptrace 注入的持久痕迹：新增可执行映射 / 新增私有目录 so。
            //      这是本靶场现在唯一能确定性抓到 verify_injector.sh 那类注入器的检测面：
            //      它的 TracerPid 在 detach 后归零，但远程 mmap 的落脚点与 dlopen 进来
            //      的 so 会一直留在 maps 里。
            //      限速 500ms 一次：扫 maps 有文件 IO，不需要跟自旋同频。
            if (now - last_map_scan >= 500) {
                last_map_scan = now;
                scan_new_exec_mappings((int)getpid(), now, det_start);
            }

            // 1.6) 每 500ms：缺页诱饵 / 数值完整性 / 耗时异常 / 调用栈
            if (now - last_aux >= 500) {
                last_aux = now;
                const long long t_aux = now_ms();

                if (pcanary::poll() >= 0) {
                    set_detail("缺页诱饵命中（有人扫描了本进程内存）");
                    LOGW("==> %s；reason=%d", g_detail, (int)kReasonSearch);
                    report(kReasonSearch);
                }
                // Independent-ledger IPC includes scheduler waits. Keep it
                // out of the pre-existing dispatch timing baseline.
                long long data_check_ms = 0;
                {
                    const long long data_start = now_ms();
                    const int gd = gc_check_data_call();
                    data_check_ms = now_ms() - data_start;
                    if (gd == 1) {
                        set_detail("游戏数值校验失败（编码/镜像/独立弹药账本不符，或 setter 被外部调用）");
                        LOGW("==> %s；reason=%d", g_detail, (int)kReasonData);
                        report(kReasonData);
                    } else if (gd == 2) {
                        set_detail("操作时序像脚本：间隔抖动过小，或补弹紧跟射击");
                        LOGW("==> %s；reason=%d", g_detail, (int)kReasonAuto);
                        report(kReasonAuto);
                    } else if (gd == 3) {
                        set_detail("游戏函数被直接调用：调用栈里没有 View 的点击链");
                        LOGW("==> %s；reason=%d", g_detail, (int)kReasonOrigin);
                        report(kReasonOrigin);
                    }
                }
                if (gc_perf_bad_call() == 1) {
                    char pd[192] = {0};
                    {
                        typedef void (*Fn)(char*, int);
                        Fn fn = reinterpret_cast<Fn>(gc_sym("gc_perf_info"));
                        if (fn) fn(pd, sizeof(pd));
                    }
                    set_detail("关键函数耗时异常（超过运行期基线 20 倍）: %s", pd);
                    LOGW("==> %s；reason=%d", g_detail, (int)kReasonTiming);
                    report(kReasonTiming);
                }
                g_task_hb.fetch_add(1, std::memory_order_relaxed);
                const long long dispatch_ms = now_ms() - t_aux - data_check_ms;
                // Millisecond resolution: a zero remainder is not a 1ns baseline.
                if (dispatch_ms > 0)
                    perf::sample(perf::kDispatch,
                                 static_cast<uint64_t>(dispatch_ms) * 1000000ull);
            }

            // 1.7) 独立 CRC 复核：不依赖 crc_checker 那一条链
            if (now - last_crc >= 2000) {
                last_crc = now;
                char cd[192] = {0};
                int rc = crcm::verify(cd, sizeof(cd));
                if (rc == 0) {
                    for (int i = 0; i < crcm::kMods; ++i) {
                        if (strstr(crcm::mod_name(i), "anticheat")) continue;   // 本库
                        char pd[192] = {0};
                        const int pr = verify_crc_peer(crcm::mod_name(i), pd, sizeof(pd));
                        if (pr > 0) {
                            rc = pr;
                            snprintf(cd, sizeof(cd), "%s: %s", crcm::mod_name(i), pd);
                            break;
                        }
                    }
                }
                if (rc != 0) {
                    set_detail("独立 CRC 复核失败 rc=%d %s", rc, cd);
                    LOGW("==> %s", g_detail);
                    report(kReasonCrc);
                }
            }

            // 1.8) RELRO/GOT 基线：抓 data-only 注入
            if (now - last_relro >= 500) {
                last_relro = now;
                const int r = relro::poll();
                if (r == 1) {
                    set_detail("RELRO/GOT 内容被改：%s", relro::detail_text());
                    LOGW("==> %s", g_detail);
                    report(kReasonRelro);
                } else if (r == 2) {
                    set_detail("RELRO 段变成可写：%s", relro::detail_text());
                    LOGW("==> %s", g_detail);
                    report(kReasonRelro);
                }
            }

            // 1.85) Java 方法被 ART hook？（LSPlant 只改堆里的 ArtMethod，别的面都看不到）
            if (now - last_jm >= 1000) {
                last_jm = now;
                const int jr = jmg::poll();
                if (jr != 0) {
                    set_detail("ART hook: %s", jmg::last());
                    LOGW("==> %s", g_detail);
                    report(kReasonArt);
                }
            }

            // 1.88) 自家 text 段权限断言（抓 mprotect 改可写）
            {
                static long long last_perm = 0;
                if (now - last_perm >= 500) {
                    last_perm = now;
                    if (scan_own_text_perm()) {
                        set_detail("自家库的可执行段变成可写（正在被 mprotect 改代码）");
                        LOGW("==> %s", g_detail);
                        report(kReasonRelro);
                    }
                }
            }

            // 1.89) 校验子进程失联？（它被杀 = 跨进程校验被绕过，直接判）
            if (wd::g_child > 0) {
                const int chb = wd::child_hb();
                if (chb != last_child_hb) {
                    last_child_hb = chb;
                    last_child_ms = now;
                } else if (last_child_ms != 0 && now - last_child_ms > 3000) {
                    set_detail("校验子进程 %d 超过 3s 没有心跳（被杀了？）", (int)wd::g_child);
                    LOGW("==> %s", g_detail);
                    report(kReasonWatchdog);
                }
            }

            // 1.895) 反向校验看门狗：子进程的 text/meta 必须和 fork 时刻一致。
            // 它挡的是"只改子进程"——比如把 ammo_rules 改成恒真。
            // 父子互为见证：改父进程被子进程抓，改子进程被父进程抓，两边都改则
            // 两边都和 fork 时刻的 .crcmeta 对不上，照样被抓。
            if (wd::g_child > 0 && now - last_child_verify >= 2000) {
                last_child_verify = now;
                const int vr = wd::verify_peer_once((pid_t)wd::g_child);
                if (vr == 1 || vr == 2) {
                    set_detail("看门狗子进程的 %s 与 fork 时刻不一致（被改）",
                               vr == 1 ? "text" : ".crcmeta");
                    LOGW("==> %s", g_detail);
                    report(kReasonWatchdog);
                }
            }

            // 1.9) Java 侧回传心跳
            if (g_monitor_on.load() && g_java_seen.load() &&
                now - g_java_last_ms.load() > 2000) {
                set_detail("Java 侧 %lldms 没有回传结论（判定逻辑被摘？）",
                           (long long)(now - g_java_last_ms.load()));
                LOGW("==> %s", g_detail);
                report(kReasonJava);
            }

            // 2) 挂起：前台状态下的时间跳变。挂起期间本进程无法执行，
            //    所以只能是「恢复调度后」事后发现。
            if (delta >= kPauseWarnMs) {
                LOGW("检测到 %lld ms 未调度（前台，疑似被挂起）", delta);
                if (delta >= kPauseReportMs || g_saw_stop_signal.load()) {
                    report(kReasonSuspended);
                }
            }
        }
    });
    LOGI("检测线程已启动 (poll=%dms, pause_warn=%lldms，仅前台判定)",
         kPollMs, kPauseWarnMs);

    // 顺便把「零 ptrace 注入靶位」的心跳线程拉起来
    start_beat_thread();

    // 【主动自保】占住 tracer 位置，让外部 ptrace attach 直接失败。
    // 这是本靶场对「attach→干活→detach→清理」型注入器唯一有效的对策：
    // 事后状态检查抓不到它，只能不让它 attach。
    start_self_guard_thread();

    // 缺页诱饵：先让 game_core 初始化（填诱饵页），再挂"库内诱饵页"
    {
        gc_check_data_call();
        typedef void* (*AddrFn)(void);
        static AddrFn decoy_addr = nullptr;
        static bool addr_tried = false;
        if (!addr_tried) {
            addr_tried = true;
            decoy_addr = reinterpret_cast<AddrFn>(gc_sym("gc_decoy_addr"));
        }
        if (pcanary::arm() && decoy_addr) {
            void* p = decoy_addr();
            if (p) pcanary::register_extra(p, 4096, "gcdecoy");
        }
    }

    // 上一次是不是被看门狗杀掉的？
    // 【顺序很重要】落盘路径是在 wd::start() 里解析的，而这段在 start() 之前 ——
    // 所以必须先自己解析一次，否则 g_kill_path 是空的，整段直接跳过（v14 的 bug）。
    wd::resolve_kill_path();
    if (wd::g_kill_path[0]) {
        FILE* kf = fopen(wd::g_kill_path, "re");
        if (kf) {
            char kb[256] = {0};
            size_t kn = fread(kb, 1, sizeof(kb) - 1, kf);
            fclose(kf);
            // 【不再删除】改名保留，方便事后 cat；避免"取值即清空"把线索弄丢
            {
                char seen[300];
                snprintf(seen, sizeof(seen), "%s.seen", wd::g_kill_path);
                rename(wd::g_kill_path, seen);
            }
            if (kn > 0) {
                while (kn > 0 && (kb[kn - 1] == '\n' || kb[kn - 1] == '\r')) kb[--kn] = 0;
                g_boot_kill_report = kb;
                g_last_kill_text = kb;
                LOGI("上次运行被看门狗终止: %s", kb);
            }
        }
    }

    // RELRO/GOT 基线（必须在所有库加载完、重定位做完之后拍）
    LOGI("RELRO 基线: %d 段", relro::arm());

    // 看门狗子进程（2s 高危 / 5s 杀父，前后台门控见 watchdog.h）
    if (wd::start()) g_wd_started.store(1);

    // 总心跳线程：1s 一拍，同时把状态写给看门狗
    static std::atomic<bool> hb_started{false};
    if (!hb_started.exchange(true)) {
        std::thread([] {
            try {
                unsigned last_task = 0;
                int stall = 0;
                for (;;) {
                    if (g_stop.load()) break;
                    g_master_hb.fetch_add(1);
                    g_last_master_ms.store(now_ms());
                    uint32_t c_shots = 0, c_reloads = 0, c_ammo = 100, c_since = 0, c_clicks = 0;
                    {
                        typedef void (*CntFn)(uint32_t*, uint32_t*, uint32_t*, uint32_t*, uint32_t*);
                        static CntFn cnt = reinterpret_cast<CntFn>(gc_sym("gc_counters"));
                        if (cnt) cnt(&c_shots, &c_reloads, &c_ammo, &c_since, &c_clicks);
                    }
                    wd::beat(g_master_hb.load(), g_task_hb.load(), g_monitor_on.load() ? 0 : 1,
                             c_shots, c_reloads, c_ammo, c_since, c_clicks,
                             g_reason.load() != kReasonNone ? 1u : 0u);
                    const unsigned t = g_task_hb.load();
                    if (g_monitor_on.load() && !g_burst_active.load()) {
                        if (t == last_task) {
                            if (++stall >= 2) {
                                set_detail("反作弊任务心跳停了 %d 拍（前台，任务没被调度）", stall);
                                LOGW("==> %s", g_detail);
                                report(kReasonHeartbeat);
                            }
                        } else {
                            stall = 0;
                        }
                    } else {
                        stall = 0;
                    }
                    last_task = t;
                    std::this_thread::sleep_for(std::chrono::milliseconds(1000));
                }
            } catch (...) {
                LOGW("心跳线程异常（已兜住）");
            }
        }).detach();
    }
}

/**
 * 进入前台：开始判定挂起，并递增代际。
 *
 * 代际计数是这里的关键：后台冻结期间看门狗也在睡，恢复后它会看到一个
 * 巨大的 delta。靠「醒来时代际已变」把这类跨生命周期的跳变整段丢弃，
 * 只对「同一前台任期内的暂停」报警。
 */
JNIEXPORT void JNICALL
Java_com_example_crc_1test_MainActivity_nativeResumeMonitor(JNIEnv*, jobject) {
    g_gen.fetch_add(1);
    g_monitor_on.store(true);
    g_last_master_ms.store(now_ms());   // 后台冻结期间的心跳年龄不算
    g_java_last_ms.store(now_ms());     // Java 回传心跳同理
    LOGI("监视开启（前台，gen=%llu）", (unsigned long long)g_gen.load());
}

/** 进入后台：停止判定（此后的时间跳变一律不计）。 */
JNIEXPORT void JNICALL
Java_com_example_crc_1test_MainActivity_nativePauseMonitor(JNIEnv*, jobject) {
    g_monitor_on.store(false);
    LOGI("监视暂停（后台）");
}

/** 当前检测到的原因码（0 = 未检测到）。Kotlin 侧轮询。 */
JNIEXPORT jint JNICALL
Java_com_example_crc_1test_MainActivity_nativePollCheat(JNIEnv*, jobject) {
    return g_reason.load();
}

/** 已记录的最大「未调度」间隔（毫秒），仅用于展示/调试。 */
JNIEXPORT jlong JNICALL
Java_com_example_crc_1test_MainActivity_nativePauseMs(JNIEnv*, jobject) {
    return (jlong)g_pause_ms.load();
}

/** 取走当前 tracer 的 pid（无则 0），用于在弹窗里显示攻击者信息。 */
JNIEXPORT jint JNICALL
Java_com_example_crc_1test_MainActivity_nativeTracerPid(JNIEnv*, jobject) {
    return (jint)read_tracer_pid();
}

// ── 诊断接口（靶场调参用）────────────────────────────────────────────

/** dumpable 守卫是否设置成功（1 = 已关闭 dumpable）。 */
JNIEXPORT jboolean JNICALL
Java_com_example_crc_1test_MainActivity_nativeDumpableGuard(JNIEnv*, jobject) {
    return g_dumpable_guard_ok ? JNI_TRUE : JNI_FALSE;
}

/** 累计轮询次数。 */
JNIEXPORT jlong JNICALL
Java_com_example_crc_1test_MainActivity_nativePollCount(JNIEnv*, jobject) {
    return (jlong)g_poll_count.load();
}

/** 累计「看到非 0 tracer」的次数。为 0 说明整个会话里没有任何 ptrace 附加。 */
JNIEXPORT jlong JNICALL
Java_com_example_crc_1test_MainActivity_nativeTracerSeenCount(JNIEnv*, jobject) {
    return (jlong)g_tracer_seen_count.load();
}

/** 最近一次读到的 TracerPid 原始值。 */
JNIEXPORT jint JNICALL
Java_com_example_crc_1test_MainActivity_nativeLastTracer(JNIEnv*, jobject) {
    return g_last_tracer.load();
}

/** 打印一次诊断汇总，方便用 logcat 一眼确认轮询是否在跑。 */
JNIEXPORT void JNICALL
Java_com_example_crc_1test_MainActivity_nativeDumpDiagnostics(JNIEnv*, jobject) {
    char nm[64], st[32];
    read_status_field("Name:", nm, sizeof(nm));
    read_status_field("State:", st, sizeof(st));
    char cdiag[160];
    pcanary::diag(cdiag, sizeof(cdiag));
    char wdiag[160];
    wd::diag(wdiag, sizeof(wdiag));
    char jdiag[192];
    jmg::diag(jdiag, sizeof(jdiag));
    LOGI("诊断2: %s | %s | %s | master_hb=%u task_hb=%u", cdiag, wdiag, jdiag,
         g_master_hb.load(), g_task_hb.load());
    LOGI("诊断: dumpable_guard=%d poll=%llu tracer_seen=%llu last=%d pause=%lldms main_tracer=%d Name='%s' State='%s'",
         g_dumpable_guard_ok ? 1 : 0,
         (unsigned long long)g_poll_count.load(),
         (unsigned long long)g_tracer_seen_count.load(),
         (int)g_last_tracer.load(),
         (long long)g_pause_ms.load(),
         read_tracer_pid(), nm, st);
}

/**
 * 抓取窗口：接下来 ms 毫秒内以 1ms 间隔狂扫 TracerPid（主线程 + 全部线程），
 * 只要出现非 0 就打日志并上报。
 *
 * 用途：GG 的 attach 窗口可能很短。先用长按开这个窗口，再去 GG 操作，
 * 就能把「到底有没有 ptrace 附加过」这件事钉死，而不是靠默认轮询碰运气。
 */
JNIEXPORT void JNICALL
Java_com_example_crc_1test_MainActivity_nativeBurstCapture(JNIEnv*, jobject, jint ms) {
    int dur = (ms <= 0 || ms > 30000) ? 5000 : (int)ms;
    // 抓取期间关掉常规判定：这是「取证」不是「判定」，
    // 否则一抓到就上报 → 弹窗 → 自杀，诊断还没做完进程就没了。
    g_burst_active.store(true);
    LOGI("抓取窗口开始: %d ms @1ms", dur);
    const long long t0 = now_ms();
    unsigned long long n = 0;
    int hits = 0;
    while (now_ms() - t0 < dur) {
        ++n;
        const int m = read_tracer_pid();
        const int t = (m > 0) ? m : scan_thread_tracers();
        if (t > 0) {
            char comm[64];
            read_comm(t, comm, sizeof(comm));
            LOGW("抓取命中: TracerPid=%d comm='%s' (第 %llu 次, 主线程=%d)",
                 t, comm, n, m);
            ++hits;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    g_burst_active.store(false);
    LOGI("抓取窗口结束: 共扫 %llu 次, 命中 %d 次", n, hits);
}

// ── 可行性探针：dlinject 思路在 Android/ARM64 上能否落地 ─────────────
//
// dlinject 的关键读面是 /proc/<tid>/syscall（免 ptrace 拿到 PC/SP）。
// 它走 PTRACE_MODE_READ_FSCREDS 检查：DAC 侧 root 有 CAP_SYS_PTRACE 可过，
// 但 SELinux 是另一道关。这里把本进程的三个关键读面状态打出来，
// 再配合 shell 侧对「目标进程」的同样读取做对照，就能判断门槛是否成立。

/** /proc/self/syscall 是否可读，并把内容打出来。返回是否可读。 */
JNIEXPORT jboolean JNICALL
Java_com_example_crc_1test_MainActivity_nativeProbeSyscall(JNIEnv*, jobject) {
    FILE* f = fopen("/proc/self/syscall", "re");
    if (!f) {
        LOGW("探针: /proc/self/syscall 打开失败 (errno=%d)", errno);
        return JNI_FALSE;
    }
    char buf[512];
    const char* got = fgets(buf, sizeof(buf), f);
    fclose(f);
    if (!got) {
        LOGW("探针: /proc/self/syscall 读取为空");
        return JNI_FALSE;
    }
    size_t len = strlen(buf);
    while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r')) buf[--len] = '\0';
    LOGI("探针: /proc/self/syscall = '%s'", buf);
    return JNI_TRUE;
}

/** /proc/self/mem 是否可写打开（在目标内自读自写，合法）。 */
JNIEXPORT jboolean JNICALL
Java_com_example_crc_1test_MainActivity_nativeProbeSelfMem(JNIEnv*, jobject) {
    FILE* f = fopen("/proc/self/mem", "r+b");
    if (!f) {
        LOGW("探针: /proc/self/mem 可写打开失败 (errno=%d)", errno);
        return JNI_FALSE;
    }
    fclose(f);
    LOGI("探针: /proc/self/mem 可写打开成功");
    return JNI_TRUE;
}

/**
 * 注入检测状态（2026-10-11 新增）。
 *
 * 返回一行汇总，说明"maps 基线建立没有 / 累计发现几次可疑新增映射"。
 * 用途：验证加强后的检测面到底有没有在工作 —— 只看 TracerPid 是看不出
 * "基线还没建立"还是"建立了但没抓到"的。
 */
JNIEXPORT jstring JNICALL
Java_com_example_crc_1test_MainActivity_nativeInjectDiag(JNIEnv* env, jobject) {
    char buf[512];
    std::string gmsg;
    {
        std::lock_guard<std::mutex> lk(g_map_baseline_mu);
        snprintf(buf, sizeof(buf),
                 "maps 基线=%s 执行段=%zu 全部段=%zu 可疑次数=%d\n"
                 "自保子进程: 已移除（现由看门狗子进程校验 text/meta）",
                 g_map_baseline_ready ? "已建立" : "未建立（宽限期内）",
                 g_map_exec_baseline.size(), g_map_all_baseline.size(),
                 g_inject_suspect_count.load());
    }
    gmsg = guard_get_msg();
    std::string out = std::string(buf) + "\n自保最近一次: " + gmsg;

    // 屏幕诊断：把"要发我定位的信息"全塞进这个弹窗，用户截图即可，不需要电脑
    {
        char cd2[160];
        pcanary::diag(cd2, sizeof(cd2));
        char wd2[160];
        wd::diag(wd2, sizeof(wd2));
        char rd2[160];
        relro::diag(rd2, sizeof(rd2));
        char jd2[200];
        jmg::diag(jd2, sizeof(jd2));
        char pd2[200];
        {
            typedef void (*Fn)(char*, int);
            static Fn fn = nullptr;
            static bool tried = false;
            if (!tried) { tried = true; fn = reinterpret_cast<Fn>(gc_sym("gc_perf_info")); }
            pd2[0] = 0;
            if (fn) fn(pd2, sizeof(pd2));
        }
        out += "\n";
        out += cd2; out += "\n";
        out += wd2; out += "\n";
        out += rd2; out += "\n";
        out += jd2; out += "\n";
        out += "perf: "; out += pd2; out += "\n";
        out += "上次看门狗终止: ";
        out += g_last_kill_text.empty() ? "(无)" : g_last_kill_text;
        out += "\n";
        {
            char kp[300];
            wd::kill_path_diag(kp, sizeof(kp));
            out += kp;
            out += "\n";
        }
        out += "master_hb=" + std::to_string(g_master_hb.load()) +
               " task_hb=" + std::to_string(g_task_hb.load()) + "\n";
        std::string ab;
        { std::lock_guard<std::mutex> lk(g_anon_txt_mu); ab = g_anon_base_text; }
        out += ab;
    }
    LOGI("注入检测状态: %s", out.c_str());
    return env->NewStringUTF(out.c_str());
}

/**
 * 自保自证：fork 一个子进程去 PTRACE_ATTACH 主进程，回报是否被拒。
 *
 * 【为什么需要它】自保是否生效，从进程外部看只能读 TracerPid，而那个值
 * 依赖时序（子进程可能刚被重建）。这里让靶场**自己证自己**：
 *   - attach 失败（EPERM）→ 自保生效，外部 ptrace 注入同样会被挡住；
 *   - attach 成功 → 说明自保没占住位置，需要先看"自保最近一次"的失败原因。
 * 同时这也就是"某个注入器是否用 ptrace"的硬答案：attach 能不能成功。
 */
JNIEXPORT jstring JNICALL
Java_com_example_crc_1test_MainActivity_nativeSelfAttachTest(JNIEnv* env, jobject) {
    // 自保子进程移除后，这个测试会真的 attach 上父进程（TracerPid 短暂非 0）。
    // 测的时候把常规判定让开，否则自己抓自己。
    struct BurstGuard {
        BurstGuard() { g_burst_active.store(true); }
        ~BurstGuard() { g_burst_active.store(false); }
    } bg;
    typedef void (*CloseAuthorityFn)(void);
    const auto close_authority = reinterpret_cast<CloseAuthorityFn>(
        gc_sym("gc_authority_close_in_child"));
    if (!close_authority)
        return env->NewStringUTF("测试失败: 缺少独立弹药账本关闭接口");
    const pid_t me = getpid();
    int pipefd[2];
    if (pipe(pipefd) != 0) return env->NewStringUTF("测试失败: pipe 创建失败");

    pid_t child = fork();
    if (child < 0) {
        close(pipefd[0]); close(pipefd[1]);
        return env->NewStringUTF("测试失败: fork 失败");
    }
    if (child == 0) {
        close_authority();
        close(pipefd[0]);
        // 子进程：尝试附加自己的父进程（= 靶场主进程）
        long r = ptrace(PTRACE_ATTACH, me, nullptr, nullptr);
        char msg[128];
        if (r == 0) {
            // 附加成功，立刻脱离，避免真的把靶场停住
            waitpid(me, nullptr, __WALL);
            ptrace(PTRACE_DETACH, me, nullptr, nullptr);
            snprintf(msg, sizeof(msg), "失败: attach 成功（自保未生效，外部注入可附加）");
        } else {
            snprintf(msg, sizeof(msg), "成功: attach 被拒 errno=%d（自保生效）", errno);
        }
        ssize_t w = write(pipefd[1], msg, strlen(msg));
        (void)w;
        _exit(0);
    }
    close(pipefd[1]);
    char buf[160] = {0};
    ssize_t n = read(pipefd[0], buf, sizeof(buf) - 1);
    close(pipefd[0]);
    int st = 0;
    waitpid(child, &st, 0);
    if (n <= 0) return env->NewStringUTF("测试失败: 子进程无输出");

    // 组装给用户看的结论
    std::string gmsg = guard_get_msg();
    std::string out = std::string("自附加测试: ") + buf +
                      "\n（自保子进程已移除；attach 成功属正常）"
                      "\n最近一次说明: " + gmsg;
    LOGI("自附加测试: %s", out.c_str());
    return env->NewStringUTF(out.c_str());
}

/**
 * 重建 maps 基线并清零计数。
 * 用途：在"先启动检测、再执行注入"的对照实验里手动重置基准，
 * 避免把注入前就存在的段误算成新增。
 */
JNIEXPORT void JNICALL
Java_com_example_crc_1test_MainActivity_nativeInjectResetBaseline(JNIEnv*, jobject) {
    std::lock_guard<std::mutex> lk(g_map_baseline_mu);
    g_map_baseline_ready = false;
    g_map_exec_baseline.clear();
    g_map_all_baseline.clear();
    g_inject_suspect_count.store(0);
    g_last_inject_ms.store(0);
    LOGI("注入检测: 基线已重置，将在宽限期后重建");
}

/**
 * 打印本进程所有可写且可执行的映射段（W^X 落脚点）。
 *
 * dlinject 需要在「PC 所在的那页」写 shellcode，所以目标是找一块
 * 既可写又可执行（rwx / rwxp / rwxS）的区域——Android 上 JIT 运行时
 * （ART、Unity 脚本引擎、V8 等）正常就会持有这种区域。
 */
JNIEXPORT void JNICALL
Java_com_example_crc_1test_MainActivity_nativeProbeWxMaps(JNIEnv*, jobject) {
    FILE* f = fopen("/proc/self/maps", "re");
    if (!f) {
        LOGW("探针: /proc/self/maps 打开失败 (errno=%d)", errno);
        return;
    }
    char line[512];
    int total = 0, wx = 0;
    unsigned long long wx_bytes = 0;
    while (fgets(line, sizeof(line), f)) {
        ++total;
        // 布局：start-end perms offset dev inode path
        const char* sp1 = strchr(line, ' ');
        if (!sp1) continue;
        const char* p = sp1 + 1;
        // perms 形如 "rwxp"：找「可写且可执行」的段作为 shellcode 落脚点
        if (p[0] == 'r' && p[1] == 'w' && p[2] == 'x') {
            const unsigned long long a = strtoull(line, nullptr, 16);
            const char* dash = strchr(line, '-');
            if (dash) {
                const unsigned long long b = strtoull(dash + 1, nullptr, 16);
                if (b > a) wx_bytes += (b - a);
            }
            ++wx;
            LOGI("W^X 段: %s", line);
        }
    }
    fclose(f);
    LOGI("探针: maps 共 %d 行，其中 rwx 段 %d 个，合计 %llu KB",
         total, wx, wx_bytes / 1024);
}

/**
 * 决定性探针：dlinject 思路在 Android 16 上到底能不能落地。
 *
 * dlinject 的核心动作是「把 PC 所在页的那几条指令用 /proc/pid/mem 覆盖成
 * shellcode」。这要求该页**可写**。Android 的 W^X 会拦这种情况。
 *
 * 这里在本进程内做等价测试（不跨进程，所以 DAC/SELinux 不干扰结论）：
 *   1. 找当前 PC（读 /proc/self/syscall 末字段）落在哪个段、什么权限；
 *   2. 找一段 r-x 的 libc，从 /proc/self/mem 读出来备份；
 *   3. 往同一地址写回同样的字节 —— 若失败(EIO)即证明 W^X 拦住了写入；
 *   4. 统计 rw 段 / rwx 段，看有没有现成的可写可执行落脚点。
 */
JNIEXPORT void JNICALL
Java_com_example_crc_1test_MainActivity_nativeProbeDlinject(JNIEnv*, jobject) {
    // ── 1. 当前 PC 落在哪个段 ──
    unsigned long long pc = 0, sp = 0;
    bool have_pc = false;
    {
        FILE* f = fopen("/proc/self/syscall", "re");
        if (f) {
            // arm64 格式：syscallno arg0..arg5 sp pc
            unsigned long long a0 = 0, a1 = 0, a2 = 0, a3 = 0, a4 = 0, a5 = 0;
            if (fscanf(f, "%*d %llx %llx %llx %llx %llx %llx %llx %llx",
                       &a0, &a1, &a2, &a3, &a4, &a5, &sp, &pc) == 8) {
                have_pc = true;
            } else {
                // 可能处于「正在运行」状态，格式只有 syscallno + args
                long sysno = 0;
                if (fscanf(f, "%ld", &sysno) == 1) {
                    LOGI("探针: syscall 处于运行态(无 sp/pc): sysno=%ld", sysno);
                }
            }
            fclose(f);
        }
    }
    if (have_pc) {
        LOGI("探针: 当前 SP=0x%llx PC=0x%llx", sp, pc);
    }

    // ── 2/3. 在 r-x 段上做写测试 ──
    FILE* m = fopen("/proc/self/maps", "re");
    if (!m) {
        LOGW("探针: maps 打开失败 (errno=%d)", errno);
        return;
    }
    char line[512];
    int total = 0, rw = 0, rx = 0, rwx = 0;
    unsigned long long rw_bytes = 0, rwx_bytes = 0;
    char pc_perm[8] = "?";
    unsigned long long pc_base = 0;
    char rx_line[512] = {0};

    while (fgets(line, sizeof(line), m)) {
        ++total;
        unsigned long long s = 0, e = 0;
        char perm[8] = {0};
        if (sscanf(line, "%llx-%llx %7s", &s, &e, perm) != 3) continue;
        const bool W = perm[1] == 'w';
        const bool X = perm[2] == 'x';

        if (W && X) { ++rwx; rwx_bytes += (e - s); }
        if (W && !X) { ++rw;  rw_bytes  += (e - s); }
        if (!W && X) {
            ++rx;
            // 记一段 libc 的 r-x 用于写测试
            if (rx_line[0] == '\0' && strstr(line, "libc.so")) {
                snprintf(rx_line, sizeof(rx_line), "%s", line);
            }
        }
        // 当前 PC 命中哪个段
        if (have_pc && pc >= s && pc < e) {
            snprintf(pc_perm, sizeof(pc_perm), "%s", perm);
            pc_base = s;
        }
    }
    fclose(m);

    LOGI("探针: 段统计 total=%d  rw=%d(%.1fMB)  rx=%d  rwx=%d(%.1fMB)",
         total, rw, rw_bytes / 1048576.0, rx, rwx, rwx_bytes / 1048576.0);
    if (have_pc) {
        LOGI("探针: PC 所在段 0x%llx perm=%s  (可写=%d)",
             pc_base, pc_perm, pc_perm[1] == 'w' ? 1 : 0);
    }

    // ── 真正的写测试：往 r-x 页写回相同内容 ──
    if (rx_line[0] == '\0') {
        LOGW("探针: 未找到 libc 的 r-x 段，跳过写测试");
        return;
    }
    unsigned long long s = 0, e = 0;
    char perm[8] = {0};
    if (sscanf(rx_line, "%llx-%llx %7s", &s, &e, perm) != 3) return;
    if (e - s < 16) return;

    FILE* mem = fopen("/proc/self/mem", "r+b");
    if (!mem) {
        LOGW("探针: /proc/self/mem 打开失败 (errno=%d)", errno);
        return;
    }
    unsigned char buf[16] = {0};
    if (fseek(mem, (long)s, SEEK_SET) != 0) {
        LOGW("探针: fseek 失败 (errno=%d)", errno);
        fclose(mem);
        return;
    }
    size_t n = fread(buf, 1, sizeof(buf), mem);
    LOGI("探针: r-x 段 0x%llx perm=%s 读取 %zu 字节 OK", s, perm, n);
    if (n == sizeof(buf)) {
        fflush(mem);
        if (fseek(mem, (long)s, SEEK_SET) != 0) {
            LOGW("探针: fseek(写) 失败 (errno=%d)", errno);
        } else {
            const size_t w = fwrite(buf, 1, sizeof(buf), mem);
            fflush(mem);
            if (w == sizeof(buf)) {
                LOGW("探针[关键]: 往 r-x 页写入【成功】——W^X 没有拦截，"
                     "dlinject 的覆盖写路径可用");
            } else {
                LOGW("探针[关键]: 往 r-x 页写入【失败】errno=%d —— "
                     "W^X 拦住了，dlinject 的覆盖写路径在此设备不可行", errno);
            }
        }
    }
    fclose(mem);
}


/** 总心跳的年龄（毫秒）。Java 侧每 500ms 读，>2000 判作弊。 */
JNIEXPORT jlong JNICALL
Java_com_example_crc_1test_MainActivity_nativeHeartbeatAge(JNIEnv*, jobject) {
    const long long last = g_last_master_ms.load();
    if (last <= 0) return 0;
    return (jlong)(now_ms() - last);
}

/**
 * Java ↔ native 互校。
 * Java 传 (seq, javaToken)，本侧校验它是否等于 f(seq, kJava)；
 * 同时返回 f(seq, kNative) 让 Java 校验。两边各持两个常量，单边被改就露馅。
 */
JNIEXPORT jint JNICALL
Java_com_example_crc_1test_MainActivity_nativeCrossCheck(JNIEnv*, jobject, jint seq, jint javaToken) {
    const uint32_t s = (uint32_t)seq;
    if ((uint32_t)javaToken != cross_token(s, kCrossKJava)) {
        LOGW("Java↔native 互校失败：Java token 不符（Java 侧被改？）");
        report(kReasonCross);
    }
    return (jint)cross_token(s, kCrossKNative);
}

/** 冻结点位（给 game_core 用：读到非 0 就拒绝一切数值改动）。 */
extern "C" __attribute__((visibility("default")))
int* ac_freeze_flag(void) { return acfreeze::flag_ptr(); }

/**
 * Java 侧每 500ms 回传它看到的结论。native 手里有真值：
 *   - 结论对不上（把判定吞掉 / 伪造"正常"）→ 判 Java 被改
 *   - Java 说 CRC 正常、但 crc_checker 的 verdict 是失败 → 同上
 * 另外 Java 停止回传超过 2s 也会被判（见 1.9）。
 */
JNIEXPORT void JNICALL
Java_com_example_crc_1test_MainActivity_nativeJavaReport(JNIEnv*, jobject,
                                                        jint reason, jboolean crcOk) {
    g_java_last_ms.store(now_ms());
    g_java_seen.store(true);

    const jint truth = g_reason.load();
    if (truth != reason) {
        LOGW("Java 回传结论与 native 真值不一致: java=%d native=%d", (int)reason, (int)truth);
        report(kReasonJava);
        return;
    }
    if (crcOk == JNI_TRUE && crc_checker_ok() == 0) {
        LOGW("Java 说 CRC 正常，但 crc_checker verdict 是失败");
        report(kReasonJava);
    }
}

/**
 * 监视一个 Java 方法的 ArtMethod。
 * method 是 java.lang.reflect.Method；JNI 的 FromReflectedMethod 在 ART 上直接给出
 * ArtMethod*（就是 jmethodID），所以不需要去解析类布局找它。
 * 只应传 non-native 的 Java 方法：native 方法的 data_ 本来就指向我们自己的 .so。
 */
JNIEXPORT void JNICALL
Java_com_example_crc_1test_MainActivity_nativeWatchJavaMethod(JNIEnv* env, jobject,
                                                             jobject method, jstring tag) {
    if (!method) return;
    jmethodID id = env->FromReflectedMethod(method);
    if (!id) { LOGW("监视 Java 方法失败：FromReflectedMethod 返回空"); return; }
    char tbuf[32] = "?";
    if (tag) {
        const char* t = env->GetStringUTFChars(tag, nullptr);
        if (t) {
            snprintf(tbuf, sizeof(tbuf), "%s", t);
            env->ReleaseStringUTFChars(tag, t);
        }
    }
    const bool ok = jmg::add(reinterpret_cast<void*>(id), tbuf);
    LOGI("监视 Java 方法 %s: %s（ArtMethod=%p）", tbuf, ok ? "已挂" : "失败",
         reinterpret_cast<void*>(id));
}

/** 上一条判定详情（弹窗里显示，用户截图即可定位） */
JNIEXPORT jstring JNICALL
Java_com_example_crc_1test_MainActivity_nativeLastDetail(JNIEnv* env, jobject) {
    std::string d;
    {
        std::lock_guard<std::mutex> lk(g_detail_mu);
        d = g_detail;
    }
    return env->NewStringUTF(d.c_str());
}

/** 上次运行被看门狗终止的原因（只返回一次，之后清空）。空串 = 没有。 */
JNIEXPORT jstring JNICALL
Java_com_example_crc_1test_MainActivity_nativeTakeKillReport(JNIEnv* env, jobject) {
    std::string s = g_boot_kill_report;
    g_boot_kill_report.clear();
    return env->NewStringUTF(s.c_str());
}

/** Java 在 onCreate 最开始把 filesDir 传进来，避免猜路径。 */
JNIEXPORT void JNICALL
Java_com_example_crc_1test_MainActivity_nativeSetFilesDir(JNIEnv* env, jobject, jstring dir) {
    if (!dir) return;
    const char* p = env->GetStringUTFChars(dir, nullptr);
    if (p) {
        wd::set_kill_dir(p);
        typedef int (*StartFailedFn)(void);
        const auto start_failed = reinterpret_cast<StartFailedFn>(
            gc_sym("gc_authority_start_failed"));
        if (start_failed && start_failed()) {
            wd::write_kill_note("authority_start", 0, 0, 0, 0, 0);
            LOGW("独立弹药账本启动失败：已写入 authority_start 诊断");
        }
        LOGI("死亡记录落盘目录（来自 Java）: %s", p);
        env->ReleaseStringUTFChars(dir, p);
    }
}

/** 自测：写一条假的死亡记录，下次启动应该弹窗（验证"写→读→弹"这条链）。 */
JNIEXPORT void JNICALL
Java_com_example_crc_1test_MainActivity_nativeWriteTestKillNote(JNIEnv*, jobject) {
    wd::resolve_kill_path();
    wd::write_kill_note("test", 1234, 7, 7, 14, 0);
    LOGI("已写入测试死亡记录: %s", wd::g_kill_path[0] ? wd::g_kill_path : "(路径为空)");
}

} // extern "C"

// ── 完整性校验：本库持有同一份期望值槽位，并参与三方互校 ──
// 数值由 tools/crcmeta_patch.py 在 strip 之后补写，源码里只留 magic/version。
extern "C" __attribute__((used, section(".crcmeta")))
const crcm::CrcMeta kCrcMeta = {
    crcm::kMagic,
    crcm::kVersion,
    {0, 0, 0},
    {0, 0, 0},
    {0, 0, 0},
    0,
    {0, 0, 0, 0},
};

extern "C" __attribute__((visibility("default")))
const crcm::CrcMeta* crcm_meta(void) { return &kCrcMeta; }

extern "C" __attribute__((visibility("default")))
int crcm_verify(char* d, int cap) { return crcm::verify(d, cap > 0 ? (size_t)cap : 0); }
