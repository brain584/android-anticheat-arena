// ============================================================================
// ac_probe.cpp —— ARM64「覆盖式注入（免 ptrace）」可行性探针
//
// 本文件是**独立新增**的探针，不依赖也不修改任何现有业务代码：
//   * 只新增本文件 + 在 CMakeLists.txt 末尾追加一个 target(ac_probe)
//   * 只在 MainActivity.kt 的 onCreate 里追加一次调用
//
// 回答 5 个问题（全部在同一个进程内做，不跨进程）：
//   Q1  从兄弟线程读 /proc/self/task/<V tid>/syscall 行不行（能不能看到 EAGAIN）
//   Q2  arm64 的 /proc/<tid>/syscall 内容解析（syscallno / sp / pc）
//   Q3  pc 是「svc 指令地址」还是「svc 的下一条（返回地址）」——靠反查机器码定论
//   Q4  /proc/self/mem 能不能同时 pread + pwrite（自读自写往返）
//   Q5  决定性实验：把 b 写到「恢复执行地址」上，payload 里 movz + b 回跳，
//       验证「写进去的指令真的会被执行」，随后立刻恢复原字节
//
// 安全设计（硬性要求：App 不许闪退）：
//   * 线程体全部 try/catch（异常逃出 detached 线程 = std::terminate）
//   * payload 只做无害操作（movz x0,#0 / 自增一个探针计数器）+ 立刻跳回
//   * 装一个只针对「线程 V 自己」的 SIGSEGV/SIGBUS/SIGILL 兜底处理器：
//     若 V 因注入而触发信号，用 siglongjmp 把 V 拉回来，App 继续活着
//   * 200ms 后无条件把 pc 处原 4 字节写回，并 pread 校验
//   * 只碰自己起的线程 V，绝不碰其它线程
// ============================================================================

#include <jni.h>
#include <android/log.h>

#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>

#include <dlfcn.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <setjmp.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>
#include <ucontext.h>

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

#define LOG_TAG "ACProbe"
#define PLOG(fmt, ...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, fmt, ##__VA_ARGS__)

// 本实验只在 arm64 上做（真机是 arm64-v8a，机器码/寄存器/syscall 号全是 AArch64 专属）。
// 其它 ABI 留一个空实现，保证 4 个 ABI 都能编过、System.loadLibrary 都能成功。
#if !defined(__aarch64__)

extern "C" JNIEXPORT void JNICALL
Java_com_example_crc_1test_MainActivity_nativeProbeHijack(JNIEnv*, jobject) {
    PLOG("[RESULT] ACProbe: 当前 ABI 不是 aarch64，探针跳过（实验只在 arm64 上做）");
}

#else   // ---------------- 以下全部为 arm64 专用 ----------------

// ---------------------------------------------------------------------------
// 全局状态（探针专属）
// ---------------------------------------------------------------------------

// 受害者线程的「被写目标」：注入实验前后要校验它没被破坏
volatile unsigned long g_scratch[64];

// 受害者线程 tid（Q1 读 /proc/self/task/<tid>/syscall 用）
std::atomic<int> g_v_tid{-1};

static std::atomic<bool> g_v_ready{false};   // V 马上要进第一次 nanosleep
static std::atomic<bool> g_v_alive{false};   // V 在跑循环
static std::atomic<bool> g_v_exited{false};  // V 的线程函数已经返回
static std::atomic<bool> g_stop{false};      // 收工标志（两个线程都看它）

static std::atomic<unsigned long> g_v_iters{0};        // V 完成的 nanosleep 次数
static std::atomic<unsigned long> g_v_ret_nonzero{0};  // nanosleep 返回值 != 0 的次数
static std::atomic<unsigned long> g_v_eintr{0};        // 其中 EINTR 的次数
static std::atomic<unsigned long> g_v_sig_recover{0};  // V 被兜底处理器救回的次数
static std::atomic<long>          g_v_last_ret{0};
static std::atomic<int>           g_v_last_errno{0};

// 注入线程侧记录：注入窗口期间的 V 迭代序号快照
static std::atomic<unsigned long> g_iters_at_inject{0};
static std::atomic<unsigned long> g_iters_at_restore{0};

extern "C" {
// payload 跳回的目标地址（注入线程在注入前填好）
__attribute__((visibility("hidden"))) volatile unsigned long g_ret_target = 0;
// payload 命中计数：只有「被写进内存并被执行」的 payload 才会让它自增。
// 这就是「写到恢复地址上的指令确实被执行」的直接证据。
__attribute__((visibility("hidden"))) volatile unsigned long g_payload_hits = 0;
// 只统计「执行者是 V」的次数（payload 里拿 TPIDR_EL0 和 g_v_tpidr 比一下）
__attribute__((visibility("hidden"))) volatile unsigned long g_payload_hits_v = 0;
// V 自己的 TPIDR_EL0（线程身份指纹）
__attribute__((visibility("hidden"))) volatile unsigned long g_v_tpidr = 0;
// 最后一次执行 payload 的线程的 TPIDR_EL0
__attribute__((visibility("hidden"))) volatile unsigned long g_last_exec_tpidr = 0;
}

// V 的迭代时间线（最多 200 条，单写者 = V，读的时候用原子语义）
static const int kMaxIters = 200;
struct IterRec {
    unsigned long iter;
    long          ret;
    int           err;
    long long     t_ns;   // 相对 V 循环起点
};
static IterRec g_iter_rec[kMaxIters];
static std::atomic<int> g_iter_rec_n{0};

// ---------------------------------------------------------------------------
// 小工具
// ---------------------------------------------------------------------------

static long long now_ns() {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000000000LL + (long long)ts.tv_nsec;
}

// 用 open/read 读一个 /proc 文本文件（不碰 fopen）。返回长度，失败 -1。
static ssize_t read_proc_text(const char* path, char* buf, size_t cap) {
    if (cap == 0) return -1;
    errno = 0;
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        buf[0] = 0;
        return -1;
    }
    size_t total = 0;
    while (total + 1 < cap) {
        errno = 0;
        ssize_t n = read(fd, buf + total, cap - 1 - total);
        if (n > 0) {
            total += (size_t)n;
            continue;
        }
        if (n == 0) break;
        if (errno == EINTR) continue;
        break;
    }
    close(fd);
    buf[total] = 0;
    return (ssize_t)total;
}

// 线程状态字符：/proc/self/task/<tid>/stat 的第 3 个字段（'S' 睡眠 / 'R' 运行...）
static char task_state(int tid) {
    char path[96];
    snprintf(path, sizeof(path), "/proc/self/task/%d/stat", tid);
    char buf[1024];
    if (read_proc_text(path, buf, sizeof(buf)) <= 0) return '?';
    char* rp = strrchr(buf, ')');           // comm 里可能有空格/括号，找最后一个 ')'
    if (!rp || rp[1] != ' ') return '?';
    return rp[2];
}

static void task_comm(int tid, char* out, size_t cap) {
    char path[96];
    snprintf(path, sizeof(path), "/proc/self/task/%d/comm", tid);
    out[0] = 0;
    if (read_proc_text(path, out, cap) > 0) {
        size_t n = strlen(out);
        while (n && (out[n - 1] == '\n' || out[n - 1] == '\r')) out[--n] = 0;
    }
}

// 把地址翻译成「模块名 + 文件偏移 + 权限」（读 /proc/self/maps）
static void describe_addr(unsigned long addr, char* out, size_t cap) {
    static char maps[512 * 1024];
    snprintf(out, cap, "(maps 读取失败)");
    ssize_t n = read_proc_text("/proc/self/maps", maps, sizeof(maps));
    if (n <= 0) return;
    char* p = maps;
    while (p && *p) {
        char* nl = strchr(p, '\n');
        if (nl) *nl = 0;
        unsigned long s = 0, e = 0, ino = 0;
        unsigned long long off = 0;
        char perms[8] = {0}, dev[16] = {0}, path[256] = {0};
        int k = sscanf(p, "%lx-%lx %7s %llx %15s %lu %255[^\n]",
                       &s, &e, perms, &off, dev, &ino, path);
        if (k >= 6 && addr >= s && addr < e) {
            const char* name = path;
            if (path[0] == 0) name = "[anon]";
            const char* base = strrchr(name, '/');
            if (base && base[1]) name = base + 1;
            snprintf(out, cap, "%s+0x%llx (perm=%s)", name,
                     off + (unsigned long long)(addr - s), perms);
            return;
        }
        if (!nl) break;
        p = nl + 1;
    }
}

// /proc/self/mem 的 4 字节读（pread）
static bool mem_read4(int fd, unsigned long addr, uint32_t* out, int* err) {
    *out = 0;
    errno = 0;
    ssize_t n = pread(fd, out, 4, (off_t)addr);
    *err = errno;
    return n == 4;
}

// /proc/self/mem 的 4 字节写（pwrite）
static ssize_t mem_write4(int fd, unsigned long addr, uint32_t val, int* err) {
    errno = 0;
    ssize_t n = pwrite(fd, &val, 4, (off_t)addr);
    *err = errno;
    return n;
}

static const char* err_name(int e) {
    switch (e) {
        case 0:      return "OK";
        case EAGAIN: return "EAGAIN";
        case EACCES: return "EACCES";
        case EPERM:  return "EPERM";
        case ESRCH:  return "ESRCH";
        case EFAULT: return "EFAULT";
        case EINVAL: return "EINVAL";
        case EEXIST: return "EEXIST";
        case EIO:    return "EIO";
        case ENOMEM: return "ENOMEM";
        case EBADF:  return "EBADF";
        default:     return "?";
    }
}

// 去掉行尾的 \n / \r（/proc/<tid>/syscall 的内容自带换行，直接打会把日志切开）
static void strip_eol(char* s) {
    size_t n = strlen(s);
    while (n && (s[n - 1] == '\n' || s[n - 1] == '\r')) s[--n] = 0;
}

// ---------------------------------------------------------------------------
// AArch64 指令编码器（只编我们用到的那几条；编完用 llvm-mc 对过）
// ---------------------------------------------------------------------------

static inline bool is_svc0(uint32_t w) { return (w & 0xFFE0001Fu) == 0xD4000001u; }

// movz Xd, #imm16, lsl #shift（shift = 0/16/32/48）
__attribute__((unused)) static uint32_t enc_movz(int rd, uint16_t imm, int shift) {
    return 0xD2800000u | ((uint32_t)(shift / 16) << 21) | ((uint32_t)imm << 5) | (uint32_t)rd;
}
// movk Xd, #imm16, lsl #shift
__attribute__((unused)) static uint32_t enc_movk(int rd, uint16_t imm, int shift) {
    return 0xF2800000u | ((uint32_t)(shift / 16) << 21) | ((uint32_t)imm << 5) | (uint32_t)rd;
}
// ldr Xt, [Xn, #imm]（imm 必须是 8 的倍数）
__attribute__((unused)) static uint32_t enc_ldr_x(int rt, int rn, int imm) {
    return 0xF9400000u | ((uint32_t)(imm / 8) << 10) | ((uint32_t)rn << 5) | (uint32_t)rt;
}
// str Xt, [Xn, #imm]
__attribute__((unused)) static uint32_t enc_str_x(int rt, int rn, int imm) {
    return 0xF9000000u | ((uint32_t)(imm / 8) << 10) | ((uint32_t)rn << 5) | (uint32_t)rt;
}
// add Xd, Xn, #imm12
__attribute__((unused)) static uint32_t enc_add_imm(int rd, int rn, int imm) {
    return 0x91000000u | ((uint32_t)imm << 10) | ((uint32_t)rn << 5) | (uint32_t)rd;
}
// br Xn（第一段 trampoline 用）
static uint32_t enc_br(int rn) { return 0xD61F0000u | ((uint32_t)rn << 5); }

// ldr Xt, [pc, #imm]（AArch64 的 PC 就是本条指令地址；imm 为字节偏移，4 的倍数）
static uint32_t enc_ldr_literal(int rt, long long off_bytes) {
    long long imm19 = off_bytes / 4;
    return 0x58000000u | ((uint32_t)(imm19 & 0x7FFFF) << 5) | (uint32_t)rt;
}

static inline unsigned long read_tpidr() {
#if defined(__aarch64__)
    unsigned long t;
    __asm__ __volatile__("mrs %0, tpidr_el0" : "=r"(t));
    return t;
#else
    return 0;
#endif
}

// b：imm26 = (target - addr) / 4，范围 ±128MB
static bool enc_b(unsigned long addr, unsigned long target, uint32_t* out) {
    long long d = (long long)target - (long long)addr;
    if (d & 3) return false;
    long long imm = d >> 2;
    if (imm < -(1LL << 25) || imm > ((1LL << 25) - 1)) return false;
    *out = 0x14000000u | (uint32_t)(imm & 0x03FFFFFFLL);
    return true;
}

// 从当前线程刷新 icache（JIT 常用序列；跨线程共享同一 mm，ic ivau 会广播到同簇各核）
static void flush_icache_range(unsigned long addr, size_t len) {
#if defined(__aarch64__)
    unsigned long p = addr & ~63UL;
    unsigned long end = addr + len;
    for (; p < end; p += 64) __asm__ __volatile__("dc cvau, %0" ::"r"(p) : "memory");
    __asm__ __volatile__("dsb ish" ::: "memory");
    for (p = addr & ~63UL; p < end; p += 64) __asm__ __volatile__("ic ivau, %0" ::"r"(p) : "memory");
    __asm__ __volatile__("dsb ish" ::: "memory");
    __asm__ __volatile__("isb" ::: "memory");
#else
    (void)addr;
    (void)len;
#endif
}

// ---------------------------------------------------------------------------
// ac_probe.so 里的「可执行 payload」（Q5 的备用方案：不需要 anon exec 页）
//
// 这两条函数是 naked 的：进去 movz x0,#0（保持和规格 payload 一致的无害语义），
// 然后（hit 版）给 g_payload_hits 自增，最后 br 到 g_ret_target（= pc+4）。
// 不碰 sp、不碰 x30，所以对受害者线程是安全的。
// ---------------------------------------------------------------------------

extern "C" __attribute__((naked, noinline, visibility("hidden")))
void ac_probe_payload_plain(void) {
    __asm__ __volatile__(
        "movz x0, #0\n"
        "adrp x9, g_ret_target\n"
        "add  x9, x9, :lo12:g_ret_target\n"
        "ldr  x9, [x9]\n"
        "br   x9\n");
}

extern "C" __attribute__((naked, noinline, visibility("hidden")))
void ac_probe_payload_hit(void) {
    __asm__ __volatile__(
        "movz x0, #0\n"
        "adrp x9, g_payload_hits\n"
        "add  x9, x9, :lo12:g_payload_hits\n"
        "ldr  x10, [x9]\n"
        "add  x10, x10, #1\n"
        "str  x10, [x9]\n"
        "adrp x9, g_ret_target\n"
        "add  x9, x9, :lo12:g_ret_target\n"
        "ldr  x9, [x9]\n"
        "br   x9\n");
}

// 带「执行者归属」的 payload：除了计数，还把执行者的 TPIDR_EL0 和 V 的比一下，
// 单独统计「确实是 V 自己跑到的」次数（Q5 的决定性证据）。
// 只用 x9/x16/x17（caller-saved 临时寄存器）：不碰 x18（Android 上可能是影子栈指针）、
// 不碰 sp/x30；最后用 `cmn x0,#0x1,lsl#12` 把旗标摆成「syscall 成功」的样子，
// 让 bionic wrapper 后面的 cneg / b.hi 走正常路径。
extern "C" __attribute__((naked, noinline, visibility("hidden")))
void ac_probe_payload_attr(void) {
    __asm__ __volatile__(
        "movz x0, #0\n"
        "mrs  x17, tpidr_el0\n"                 // 当前执行者的 TLS 指针（每个线程唯一）
        "adrp x16, g_v_tpidr\n"
        "add  x16, x16, :lo12:g_v_tpidr\n"
        "ldr  x9, [x16]\n"
        "cmp  x17, x9\n"
        "b.ne .Lacprobe_not_v\n"
        "adrp x16, g_payload_hits_v\n"
        "add  x16, x16, :lo12:g_payload_hits_v\n"
        "ldr  x9, [x16]\n"
        "add  x9, x9, #1\n"
        "str  x9, [x16]\n"
        ".Lacprobe_not_v:\n"
        "adrp x16, g_payload_hits\n"
        "add  x16, x16, :lo12:g_payload_hits\n"
        "ldr  x9, [x16]\n"
        "add  x9, x9, #1\n"
        "str  x9, [x16]\n"
        "adrp x16, g_last_exec_tpidr\n"
        "add  x16, x16, :lo12:g_last_exec_tpidr\n"
        "str  x17, [x16]\n"
        "adrp x9, g_ret_target\n"
        "add  x9, x9, :lo12:g_ret_target\n"
        "ldr  x9, [x9]\n"
        "movz x0, #0\n"
        "cmn  x0, #0x1, lsl #12\n"
        "br   x9\n");
}

// ---------------------------------------------------------------------------
// Q5 用的 payload 位置规划
//
// 三条路，按优先级：
//   kind 0 = 在 pc 的 ±128MB 内 mmap 一块可执行匿名页（规格原方案）
//   kind 2 = 退到 pc 附近的「代码洞」（libc 函数之间的 0x00 padding，
//            本来就在 r-x 映射里，天然可执行，且 b 距离只有几十字节）
//   kind 1 = 直接 b 到 ac_probe.so 里的 naked payload 函数（需要 ±128MB 内）
// ---------------------------------------------------------------------------

struct PayloadPlan {
    bool          ok;
    int           kind;        // 0 = anon 页；2 = 代码洞；1 = .so naked 函数
    unsigned long exec_addr;   // 真正 b 过去的目标
    size_t        cap;         // kind 0/2：载荷区可用字节数
    uint8_t       orig[64];    // kind 0/2：载荷区原字节备份（恢复用）
    size_t        orig_len;    // 备份长度（= 实际写入长度上界）
    void*         page;        // kind 0 的页基址
    size_t        page_size;
    bool          wx_direct;   // kind 0：是否 RWX 直通
    long long     dist;        // exec_addr - pc
    unsigned long cave_start;  // kind 2
    size_t        cave_len;    // kind 2
};

static bool in_b_range(unsigned long from, unsigned long to) {
    long long d = (long long)to - (long long)from;
    if (d & 3) return false;
    return d >= -(128LL * 1024 * 1024) && d <= (128LL * 1024 * 1024 - 4);
}

struct Gap {
    unsigned long start;
    unsigned long len;
};

// 读 /proc/self/maps，在 [lo,hi] 里找「没被任何映射覆盖」的空洞（>=64KB）
static int find_gaps_near(unsigned long lo, unsigned long hi, Gap* out, int max) {
    static char maps[512 * 1024];
    int n = 0;
    if (read_proc_text("/proc/self/maps", maps, sizeof(maps)) <= 0) return 0;
    unsigned long prev_end = lo;
    char* p = maps;
    while (p && *p) {
        char* nl = strchr(p, '\n');
        if (nl) *nl = 0;
        unsigned long s = 0, e = 0;
        if (sscanf(p, "%lx-%lx", &s, &e) == 2) {
            if (s > prev_end && n < max) {
                unsigned long gs = prev_end < lo ? lo : prev_end;
                unsigned long ge = s > hi ? hi : s;
                if (ge > gs && ge - gs >= 64 * 1024) {
                    out[n].start = gs;
                    out[n].len = ge - gs;
                    n++;
                }
            }
            if (e > prev_end) prev_end = e;
        }
        if (!nl) break;
        p = nl + 1;
    }
    if (prev_end < hi && n < max && hi - prev_end >= 64 * 1024) {
        out[n].start = prev_end;
        out[n].len = hi - prev_end;
        n++;
    }
    for (int i = 0; i < n; ++i) {
        for (int j = i + 1; j < n; ++j) {
            if (out[j].len > out[i].len) {
                Gap t = out[i];
                out[i] = out[j];
                out[j] = t;
            }
        }
    }
    return n;
}

// 把 [pc-span, pc+span] 覆盖到的映射逐行打出来（证明 ±128MB 内到底有没有空位）
static void dump_maps_window(unsigned long pc, unsigned long span) {
    static char maps[512 * 1024];
    if (read_proc_text("/proc/self/maps", maps, sizeof(maps)) <= 0) {
        PLOG("[Q5] /proc/self/maps 读取失败");
        return;
    }
    unsigned long lo = (pc > span) ? pc - span : 0;
    unsigned long hi = pc + span;
    PLOG("[Q5] 映射窗口 [0x%lx, 0x%lx]（pc±%lu MB）内已有的映射：", lo, hi, span / (1024 * 1024));
    char* p = maps;
    while (p && *p) {
        char* nl = strchr(p, '\n');
        if (nl) *nl = 0;
        unsigned long s = 0, e = 0;
        if (sscanf(p, "%lx-%lx", &s, &e) == 2 && e > lo && s < hi) {
            PLOG("[Q5]   %s", p);
        }
        if (!nl) break;
        p = nl + 1;
    }
}

// 在 pc 之前找「连续 0x00000000」的代码洞。返回找到的洞（按长度降序打印）。
struct Cave {
    unsigned long start;
    size_t        len;
};

static int find_code_caves(int memfd, unsigned long pc, size_t maxback, Cave* out, int max) {
    int n = 0;
    // 逐 4 字节往回读，统计连续 0 字
    unsigned long run_end = 0;
    size_t run_len = 0;
    for (size_t off = 4; off <= maxback; off += 4) {
        unsigned long a = pc - off;
        uint32_t w = 0;
        int e = 0;
        bool ok = mem_read4(memfd, a, &w, &e);
        if (ok && w == 0) {
            if (run_len == 0) run_end = a + 4;
            run_len += 4;
        } else {
            if (run_len >= 16 && n < max) {
                out[n].start = run_end - run_len;
                out[n].len = run_len;
                n++;
            }
            run_len = 0;
        }
    }
    if (run_len >= 16 && n < max) {
        out[n].start = run_end - run_len;
        out[n].len = run_len;
        n++;
    }
    for (int i = 0; i < n; ++i) {
        for (int j = i + 1; j < n; ++j) {
            if (out[j].len > out[i].len) {
                Cave t = out[i];
                out[i] = out[j];
                out[j] = t;
            }
        }
    }
    return n;
}

// 在 pc 附近找一块**可执行**的 payload 空间
static PayloadPlan plan_payload_near(unsigned long pc, int memfd) {
    PayloadPlan p;
    memset(&p, 0, sizeof(p));
    const size_t SZ = 65536;

    // ---------- 第一优先：规格原方案（带 hint 的 mmap，hint 从 pc-64MB 往外挪） ----------
    PLOG("[Q5] 尝试 1：按规格做带 hint 的 mmap（hint=(pc&~0xFFFF)±64MB 起步，每次外挪 4MB，MAP_FIXED_NOREPLACE）");
    for (int i = 0; i < 20; ++i) {
        long long mag = 64LL * 1024 * 1024 + (long long)i * 4LL * 1024 * 1024;
        int sign = (i % 2 == 0) ? -1 : 1;
        if (sign < 0 && mag > (long long)pc) continue;
        unsigned long hint = ((sign < 0) ? (pc - (unsigned long)mag) : (pc + (unsigned long)mag)) & ~0xFFFFUL;

        errno = 0;
        void* a = mmap((void*)hint, SZ, PROT_READ | PROT_WRITE | PROT_EXEC,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED_NOREPLACE, -1, 0);
        int eA = errno;
        errno = 0;
        void* b = mmap((void*)hint, SZ, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED_NOREPLACE, -1, 0);
        int eB = errno;
        PLOG("[Q5]   hint#%02d 0x%lx : RWX ret=%s errno=%d(%s) | RW ret=%s errno=%d(%s)", i, hint,
             a == MAP_FAILED ? "FAIL" : "ok", eA, err_name(eA), b == MAP_FAILED ? "FAIL" : "ok", eB,
             err_name(eB));
        if (a != MAP_FAILED) {
            if (in_b_range(pc, (unsigned long)a)) {
                p.ok = true; p.kind = 0; p.page = a; p.page_size = SZ; p.exec_addr = (unsigned long)a;
                p.cap = 4096; p.orig_len = 16; p.wx_direct = true; p.dist = (long long)(unsigned long)a - (long long)pc;
                PLOG("[Q5] payload 页选定：RWX anon 0x%lx", (unsigned long)a);
                return p;
            }
            munmap(a, SZ);
        }
        if (b != MAP_FAILED) {
            if (in_b_range(pc, (unsigned long)b)) {
                errno = 0;
                int r = mprotect(b, SZ, PROT_READ | PROT_EXEC);
                if (r == 0) {
                    p.ok = true; p.kind = 0; p.page = b; p.page_size = SZ; p.exec_addr = (unsigned long)b;
                    p.cap = 4096; p.orig_len = 16; p.wx_direct = false; p.dist = (long long)(unsigned long)b - (long long)pc;
                    PLOG("[Q5] payload 页选定：RW+mprotect(RX) anon 0x%lx", (unsigned long)b);
                    return p;
                }
                PLOG("[Q5]   mprotect(RX) 失败 errno=%d(%s)", errno, err_name(errno));
            }
            munmap(b, SZ);
        }
    }
    PLOG("[Q5] 尝试 1 结论：±124MB 内所有 hint 都被占用（EEXIST），拿不到新的匿名可执行页");

    // ---------- 第二优先：扫 maps 找真正的空洞，再试一次 ----------
    unsigned long lo = (pc > 126UL * 1024 * 1024) ? pc - 126UL * 1024 * 1024 : 0;
    unsigned long hi = pc + 126UL * 1024 * 1024;
    dump_maps_window(pc, 160UL * 1024 * 1024);
    Gap gaps[16];
    int ng = find_gaps_near(lo, hi, gaps, 16);
    PLOG("[Q5] 尝试 2：maps 空位扫描 → ±126MB 内 >=64KB 的空洞个数 = %d", ng);
    for (int i = 0; i < ng && i < 8; ++i) {
        PLOG("[Q5]   空洞#%d [0x%lx, 0x%lx) 长度=%lu KB", i, gaps[i].start,
             gaps[i].start + gaps[i].len, gaps[i].len / 1024);
        unsigned long hint = (gaps[i].start + 0xFFFFUL) & ~0xFFFFUL;
        if (hint + SZ > gaps[i].start + gaps[i].len) continue;
        errno = 0;
        void* a = mmap((void*)hint, SZ, PROT_READ | PROT_WRITE | PROT_EXEC,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED_NOREPLACE, -1, 0);
        int eA = errno;
        PLOG("[Q5]   空洞#%d mmap(RWX) @0x%lx ret=%s errno=%d(%s)", i, hint,
             a == MAP_FAILED ? "FAIL" : "ok", eA, err_name(eA));
        if (a != MAP_FAILED) {
            if (in_b_range(pc, (unsigned long)a)) {
                p.ok = true; p.kind = 0; p.page = a; p.page_size = SZ; p.exec_addr = (unsigned long)a;
                p.cap = 4096; p.orig_len = 16; p.wx_direct = true; p.dist = (long long)(unsigned long)a - (long long)pc;
                PLOG("[Q5] payload 页选定（空洞路线）：0x%lx", (unsigned long)a);
                return p;
            }
            munmap(a, SZ);
        }
        errno = 0;
        void* b = mmap((void*)hint, SZ, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED_NOREPLACE, -1, 0);
        int eB = errno;
        if (b != MAP_FAILED) {
            if (in_b_range(pc, (unsigned long)b)) {
                errno = 0;
                int r = mprotect(b, SZ, PROT_READ | PROT_EXEC);
                PLOG("[Q5]   空洞#%d mmap(RW)+mprotect(RX) @0x%lx ret=%d errno=%d(%s)", i, hint, r,
                     errno, err_name(errno));
                if (r == 0) {
                    p.ok = true; p.kind = 0; p.page = b; p.page_size = SZ; p.exec_addr = (unsigned long)b;
                    p.cap = 4096; p.orig_len = 16; p.wx_direct = false; p.dist = (long long)(unsigned long)b - (long long)pc;
                    return p;
                }
            }
            munmap(b, SZ);
        } else {
            PLOG("[Q5]   空洞#%d mmap(RW) 失败 errno=%d(%s)", i, eB, err_name(eB));
        }
    }
    PLOG("[Q5] 尝试 2 结论：±126MB 内没有能落地的空位（Android linker 把这一带整段占住了）");

    // ---------- 第三优先：pc 附近的代码洞（r-x 里的 0x00 padding） ----------
    PLOG("[Q5] 尝试 3：扫 pc 往回的代码洞（r-x 映射里的 0x00 padding，天然可执行、b 距离几十字节）");
    Cave caves[8];
    int nc = find_code_caves(memfd, pc, 256, caves, 8);
    PLOG("[Q5] 找到 %d 段 >=16 字节的连续 0x00 区域：", nc);
    for (int i = 0; i < nc; ++i) {
        char wh[192];
        describe_addr(caves[i].start, wh, sizeof(wh));
        PLOG("[Q5]   代码洞#%d [0x%lx, 0x%lx) 长度=%zu 字节，映射=%s", i, caves[i].start,
             caves[i].start + caves[i].len, caves[i].len, wh);
    }
    if (nc > 0 && caves[0].len >= 16) {
        unsigned long st = caves[0].start;
        if (in_b_range(pc, st)) {
            p.ok = true; p.kind = 2; p.exec_addr = st; p.cap = caves[0].len;
            p.orig_len = 16;
            p.cave_start = st;
            p.cave_len = caves[0].len;
            p.dist = (long long)st - (long long)pc;
            // 备份原字节
            errno = 0;
            ssize_t rd = pread(memfd, p.orig, p.orig_len, (off_t)st);
            PLOG("[Q5]   代码洞备份 pread %zuB ret=%zd errno=%d(%s)", p.orig_len, rd, errno,
                 err_name(errno));
            PLOG("[Q5] payload 选定：libc 代码洞 0x%lx（长度 %zu，距 pc %+lld B）", st, caves[0].len,
                 p.dist);
            return p;
        }
        PLOG("[Q5]   代码洞超 b 范围，弃用");
    } else {
        PLOG("[Q5]   没有 >=16 字节的代码洞");
    }

    // ---------- 最后：.so 里的 naked payload 函数 ----------
    unsigned long f1 = (unsigned long)(void*)&ac_probe_payload_plain;
    unsigned long f2 = (unsigned long)(void*)&ac_probe_payload_hit;
    PLOG("[Q5] 尝试 4：直接 b 到 ac_probe.so payload: plain=0x%lx (距离 %+lld B) hit=0x%lx (距离 %+lld B)",
         f1, (long long)f1 - (long long)pc, f2, (long long)f2 - (long long)pc);
    if (in_b_range(pc, f1)) {
        p.ok = true; p.kind = 1; p.exec_addr = f1; p.dist = (long long)f1 - (long long)pc;
        PLOG("[Q5] payload 选定：.so naked plain");
        return p;
    }
    if (in_b_range(pc, f2)) {
        p.ok = true; p.kind = 1; p.exec_addr = f2; p.dist = (long long)f2 - (long long)pc;
        PLOG("[Q5] payload 选定：.so naked hit");
        return p;
    }
    PLOG("[ERR] Q5 payload 无法放进 pc 的 ±128MB（b 编码不了），本轮不注入");
    return p;
}

// 两段式 trampoline 的第一段（16 字节，纯数据 + 两条指令，手写的编码用 llvm-mc 对过）：
//   ldr x16, [pc, #8]      ; 从紧跟其后的字面量里取绝对地址
//   br  x16                ; 跳过去（这就是「payload 里放绝对地址 + br x16」）
//   .quad <第二段绝对地址>
// 第二段放在 ac_probe.so 里（clang 汇编出来的，不手写机器码）。
static size_t build_stage1(uint8_t* out, unsigned long stage1_addr, unsigned long body_addr) {
    uint32_t w0 = enc_ldr_literal(16, 8);
    uint32_t w1 = enc_br(16);   // 见上面用 asm 更好，这里直接用编码器
    memcpy(out + 0, &w0, 4);
    memcpy(out + 4, &w1, 4);
    memcpy(out + 8, &body_addr, 8);
    (void)stage1_addr;
    return 16;
}



// ---------------------------------------------------------------------------
// 安全网：只针对线程 V 的致命信号兜底（保证 App 不闪退）
// ---------------------------------------------------------------------------

static sigjmp_buf       g_v_jmp;
static std::atomic<bool> g_v_jmp_armed{false};
static std::atomic<int>  g_v_fault_sig{0};
static std::atomic<unsigned long> g_v_fault_pc{0};
static std::atomic<unsigned long> g_v_fault_addr{0};
static struct sigaction  g_old_segv, g_old_bus, g_old_ill;
static std::atomic<bool> g_handlers_installed{false};

static void probe_fault_handler(int sig, siginfo_t* si, void* uc_) {
    ucontext_t* uc = (ucontext_t*)uc_;
    unsigned long pc = (unsigned long)uc->uc_mcontext.pc;
    unsigned long fa = (unsigned long)(si ? si->si_addr : nullptr);
    int tid = (int)syscall(__NR_gettid);

    if (tid == g_v_tid.load() && g_v_jmp_armed.load()) {
        g_v_fault_sig.store(sig);
        g_v_fault_pc.store(pc);
        g_v_fault_addr.store(fa);
        g_v_sig_recover.fetch_add(1);
        __android_log_print(ANDROID_LOG_INFO, LOG_TAG,
                            "[Q5] V 线程踩到信号 sig=%d fault_pc=0x%lx fault_addr=0x%lx -> longjmp 自救",
                            sig, pc, fa);
        siglongjmp(g_v_jmp, 1);
    }

    __android_log_print(ANDROID_LOG_INFO, LOG_TAG,
                        "[Q5] 非 V 线程信号 sig=%d tid=%d（原样转交旧处理器）", sig, tid);
    struct sigaction* old = (sig == SIGSEGV) ? &g_old_segv : (sig == SIGBUS ? &g_old_bus : &g_old_ill);
    if (old->sa_flags & SA_SIGINFO) {
        if (old->sa_sigaction) old->sa_sigaction(sig, si, uc_);
        return;
    }
    if (old->sa_handler == SIG_IGN) return;
    if (old->sa_handler != SIG_DFL) {
        old->sa_handler(sig);
        return;
    }
    signal(sig, SIG_DFL);
    raise(sig);
}

static void install_fault_net() {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = probe_fault_handler;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGSEGV, &sa, &g_old_segv);
    sigaction(SIGBUS, &sa, &g_old_bus);
    sigaction(SIGILL, &sa, &g_old_ill);
    g_handlers_installed.store(true);
    PLOG("[Q5] 致命信号兜底已装（只救 V 自己；其余线程原样转交旧处理器）");
}

static void uninstall_fault_net() {
    if (!g_handlers_installed.load()) return;
    sigaction(SIGSEGV, &g_old_segv, nullptr);
    sigaction(SIGBUS, &g_old_bus, nullptr);
    sigaction(SIGILL, &g_old_ill, nullptr);
    g_handlers_installed.store(false);
}

static void set_thread_name(const char* n) {
    // 规格要求用 pthread_setname_np；它只在 API >= 26 有，所以 dlsym 取一下，
    // 拿不到就退到 prctl(PR_SET_NAME)（内核里它就是同一个实现）。
    typedef int (*setname_t)(pthread_t, const char*);
    setname_t f = (setname_t)dlsym(RTLD_DEFAULT, "pthread_setname_np");
    if (f) {
        f(pthread_self(), n);
    } else {
        syscall(__NR_prctl, PR_SET_NAME, (unsigned long)n, 0, 0, 0);
    }
    syscall(__NR_prctl, PR_SET_NAME, (unsigned long)n, 0, 0, 0);  // 双保险
}

// ---------------------------------------------------------------------------
// 线程 V（受害者）：一直阻塞在 nanosleep 里，并把 g_scratch 当「被写目标」
// ---------------------------------------------------------------------------

static void* victim_main(void*) {
    try {
        int tid = (int)syscall(__NR_gettid);
        g_v_tid.store(tid);
        set_thread_name("hy_victim");

        // 自己的备用信号栈（兜底处理器 SA_ONSTACK 用）
        static char altstack[64 * 1024];
        stack_t ss;
        memset(&ss, 0, sizeof(ss));
        ss.ss_sp = altstack;
        ss.ss_size = sizeof(altstack);
        sigaltstack(&ss, nullptr);

        char comm[64];
        task_comm(tid, comm, sizeof(comm));
        unsigned long tp = read_tpidr();
        g_v_tpidr = tp;
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        PLOG("[V] 受害者线程启动 tid=%d comm='%s'（应显示 hy_victim）TPIDR_EL0=0x%lx", tid, comm, tp);

        // g_scratch 铺已知图案，事后校验有没有被破坏
        for (int i = 0; i < 64; ++i) g_scratch[i] = 0xACEB0000UL + (unsigned long)i;

        g_v_alive.store(true);
        g_v_ready.store(true);   // 告诉注入线程：我马上要睡下去
        g_v_jmp_armed.store(true);

        long long t0 = now_ns();
        if (sigsetjmp(g_v_jmp, 1) == 0) {
            for (int i = 0; i < kMaxIters && !g_stop.load(); ++i) {
                struct timespec ts;
                ts.tv_sec = 0;
                ts.tv_nsec = 30 * 1000 * 1000;   // 30ms
                errno = 0;
                long r = syscall(__NR_nanosleep, &ts, nullptr);
                int e = errno;
                long long t = now_ns() - t0;
                g_iter_rec[i].iter = (unsigned long)i;
                g_iter_rec[i].ret = r;
                g_iter_rec[i].err = e;
                g_iter_rec[i].t_ns = t;
                g_iter_rec_n.store(i + 1);
                g_v_last_ret.store(r);
                g_v_last_errno.store(e);
                g_v_iters.fetch_add(1);
                if (r != 0) {
                    g_v_ret_nonzero.fetch_add(1);
                    if (e == EINTR) g_v_eintr.fetch_add(1);
                }
            }
        } else {
            PLOG("[Q5] V 已被兜底处理器救回（signal=%d fault_pc=0x%lx fault_addr=0x%lx）",
                 g_v_fault_sig.load(), g_v_fault_pc.load(), g_v_fault_addr.load());
        }
        g_v_jmp_armed.store(false);

        g_v_alive.store(false);

        int bad = 0;
        for (int i = 0; i < 64; ++i) {
            if ((unsigned long)g_scratch[i] != 0xACEB0000UL + (unsigned long)i) ++bad;
        }
        PLOG("[V] g_scratch 校验：损坏=%d/64；前8项 = %lx %lx %lx %lx %lx %lx %lx %lx",
             bad, (unsigned long)g_scratch[0], (unsigned long)g_scratch[1],
             (unsigned long)g_scratch[2], (unsigned long)g_scratch[3],
             (unsigned long)g_scratch[4], (unsigned long)g_scratch[5],
             (unsigned long)g_scratch[6], (unsigned long)g_scratch[7]);
        PLOG("[V] 循环结束：iters=%lu ret_nonzero=%lu eintr=%lu 收到信号=%lu last_ret=%ld last_errno=%d",
             g_v_iters.load(), g_v_ret_nonzero.load(), g_v_eintr.load(), g_v_sig_recover.load(),
             g_v_last_ret.load(), g_v_last_errno.load());
    } catch (...) {
        PLOG("[ERR] V 线程体内抛出异常（已捕获，不会 terminate）");
        g_v_alive.store(false);
    }
    g_v_exited.store(true);
    return nullptr;
}

// ---------------------------------------------------------------------------
// 注入线程 I：Q1 ~ Q5
// ---------------------------------------------------------------------------

struct SyscallSnap {
    bool          ok;
    long          nr;
    int           nf;
    unsigned long sp;
    unsigned long pc;
    unsigned long fields[12];
    char          raw[256];
};

static bool parse_syscall_line(const char* line, SyscallSnap* s) {
    memset(s, 0, sizeof(*s));
    snprintf(s->raw, sizeof(s->raw), "%s", line);
    strip_eol(s->raw);
    char tmp[256];
    snprintf(tmp, sizeof(tmp), "%s", line);
    char* save = nullptr;
    int nf = 0;
    for (char* tok = strtok_r(tmp, " \t\r\n", &save); tok && nf < 12;
         tok = strtok_r(nullptr, " \t\r\n", &save)) {
        if (nf == 0) {
            s->nr = strtol(tok, nullptr, 10);
            s->fields[nf] = (unsigned long)strtoull(tok, nullptr, 16);
        } else {
            s->fields[nf] = (unsigned long)strtoull(tok, nullptr, 16);
        }
        ++nf;
    }
    s->nf = nf;
    s->ok = (nf >= 9);
    if (s->ok) {
        s->sp = s->fields[nf - 2];
        s->pc = s->fields[nf - 1];
    }
    return s->ok;
}

// 从兄弟线程读 V 的 /proc/self/task/<tid>/syscall（Q1 的正式统计）
struct Q1Stats {
    int attempts, ok, eagain, eacces, esrch, zero, other;
    char first[3][256];
    int  first_n;
    char last[256];
};

static void q1_sibling_syscall(int vtid, Q1Stats* st) {
    memset(st, 0, sizeof(*st));
    char path[128];
    snprintf(path, sizeof(path), "/proc/self/task/%d/syscall", vtid);
    PLOG("[Q1] 目标路径 %s（从兄弟线程读；本轮 2000 次 open+read 尝试，每次间隔 50us）", path);
    int shown_other = 0;
    for (int i = 0; i < 2000; ++i) {
        if (g_stop.load()) break;
        errno = 0;
        int fd = open(path, O_RDONLY | O_NONBLOCK);
        int eo = errno;
        if (fd < 0) {
            st->attempts++;
            if (eo == EAGAIN) st->eagain++;
            else if (eo == EACCES || eo == EPERM) st->eacces++;
            else if (eo == ESRCH) st->esrch++;
            else {
                st->other++;
                if (shown_other++ < 3) PLOG("[Q1] open 失败 errno=%d(%s)", eo, err_name(eo));
            }
            usleep(50);
            continue;
        }
        char buf[256];
        errno = 0;
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        int e = errno;
        close(fd);
        st->attempts++;
        if (n > 0) {
            buf[n] = 0;
            strip_eol(buf);
            st->ok++;
            if (st->first_n < 3) {
                snprintf(st->first[st->first_n], sizeof(st->first[0]), "%s", buf);
                st->first_n++;
            }
            snprintf(st->last, sizeof(st->last), "%s", buf);
        } else if (n == 0) {
            st->zero++;
        } else {
            if (e == EAGAIN) st->eagain++;
            else if (e == EACCES || e == EPERM) st->eacces++;
            else if (e == ESRCH) st->esrch++;
            else {
                st->other++;
                if (shown_other++ < 3) PLOG("[Q1] read 失败 errno=%d(%s)", e, err_name(e));
            }
        }
        usleep(50);
    }
    for (int i = 0; i < st->first_n; ++i) {
        PLOG("[Q1] 第%d次成功读到原文: '%s'", i + 1, st->first[i]);
    }
    PLOG("[Q1] 统计: attempts=%d 成功=%d EAGAIN=%d EACCES/EPERM=%d ESRCH=%d read=0=%d 其他errno=%d",
         st->attempts, st->ok, st->eagain, st->eacces, st->esrch, st->zero, st->other);
    PLOG("[Q1] 结论: %s",
         st->ok > 0 ? "兄弟线程读别的线程 syscall 可行（拿到完整内容）"
                    : "兄弟线程读别的线程 syscall 不可行/未成功");
}

// 取一份「稳定」快照：syscallno==nanosleep 且 pc-4 是 svc#0 且 pc 自己不是 svc#0
struct StableSnap {
    bool          ok;
    SyscallSnap   s;
    unsigned long svc_addr;      // pc-4
    unsigned long insn_at_pc;
    unsigned long insn_at_svc;
    char          pc_where[192];
    char          svc_where[192];
    int           case_r_seen;   // 见过几次「pc 自己就是 svc#0」的语义
};

static bool snap_once(int vtid, int memfd, SyscallSnap* out) {
    (void)memfd;
    char path[128];
    snprintf(path, sizeof(path), "/proc/self/task/%d/syscall", vtid);
    errno = 0;
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0) return false;
    char buf[256];
    errno = 0;
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return false;
    buf[n] = 0;
    return parse_syscall_line(buf, out);
}

static bool take_stable_snap(int vtid, int memfd, StableSnap* out, int max_try) {
    memset(out, 0, sizeof(*out));
    for (int i = 0; i < max_try; ++i) {
        SyscallSnap s;
        if (!snap_once(vtid, memfd, &s)) {
            usleep(500);
            continue;
        }
        if (s.nr != __NR_nanosleep) {
            usleep(500);
            continue;
        }
        uint32_t wpc = 0, wprev = 0;
        int e1 = 0, e2 = 0;
        bool okpc = mem_read4(memfd, s.pc, &wpc, &e1);
        bool okprev = mem_read4(memfd, s.pc - 4, &wprev, &e2);
        if (!okpc || !okprev) {
            usleep(500);
            continue;
        }
        if (is_svc0(wpc)) {
            out->case_r_seen++;
            if (out->case_r_seen <= 3) {
                PLOG("[Q3] 注意：抽到一次「pc 自己就是 svc#0」的快照 pc=0x%lx（另一种语义），跳过本次注入",
                     s.pc);
            }
            usleep(500);
            continue;
        }
        if (!is_svc0(wprev)) {
            usleep(500);
            continue;
        }
        out->ok = true;
        out->s = s;
        out->svc_addr = s.pc - 4;
        out->insn_at_pc = wpc;
        out->insn_at_svc = wprev;
        describe_addr(s.pc, out->pc_where, sizeof(out->pc_where));
        describe_addr(out->svc_addr, out->svc_where, sizeof(out->svc_where));
        return true;
    }
    return false;
}

// 打印 V 在某个迭代区间内的时间线
static void dump_iter_window(int i0, int i1) {
    int n = g_iter_rec_n.load();
    if (n <= 0) {
        PLOG("[Q5] 迭代时间线：无记录");
        return;
    }
    int a = i0 - 2; if (a < 0) a = 0;
    int b = i1 + 2; if (b > n - 1) b = n - 1;
    PLOG("[Q5] V 迭代时间线（窗口 iter %d..%d，共记录 %d 次）：", i0, i1, n);
    for (int i = a; i <= b && i < kMaxIters; ++i) {
        long long t = g_iter_rec[i].t_ns;
        PLOG("[Q5]   iter=%-3d ret=%-3ld errno=%-2d t=%lld.%03lld ms", i, g_iter_rec[i].ret,
             g_iter_rec[i].err, t / 1000000, (t % 1000000) / 1000);
    }
}

// 单次注入实验：kind 决定 payload 内容（0=规格 payload，1=带计数器的可观测 payload）
struct InjectResult {
    bool          did_inject;
    bool          b_ok;
    long          pwrite_ret_pc;
    int           pwrite_err_pc;
    long          pwrite_ret_restore;
    int           pwrite_err_restore;
    bool          restore_verified;
    bool          payload_restored;
    unsigned long iters_in_window;
    unsigned long ret_nonzero_delta;
    unsigned long hits_delta;
    bool          v_alive_after;
};

static InjectResult run_one_injection(int vtid, int memfd, const PayloadPlan* plan,
                                      unsigned long pc, unsigned long orig4, int variant) {
    InjectResult r;
    memset(&r, 0, sizeof(r));

    // 1) 决定第二段 payload 用哪个（variant 0 = 规格 payload；variant 1 = 带计数/归属的 payload）
    unsigned long body = (variant == 0) ? (unsigned long)(void*)&ac_probe_payload_plain
                                        : (unsigned long)(void*)&ac_probe_payload_attr;
    unsigned long jump_target = plan->exec_addr;
    g_ret_target = pc + 4;   // 第二段回跳目标（body 运行时读取）
    __atomic_thread_fence(__ATOMIC_SEQ_CST);

    if (plan->kind == 1) {
        jump_target = body;   // 直接 b 到 .so 里的函数，不需要第一段
        PLOG("[Q5] 使用 .so naked payload（直接跳）：body=0x%lx g_ret_target=0x%lx variant=%d", body,
             pc + 4, variant);
    } else {
        uint8_t stage1[16];
        size_t n = build_stage1(stage1, plan->exec_addr, body);
        uint32_t w0 = 0, w1 = 0;
        unsigned long lit = 0;
        memcpy(&w0, stage1, 4);
        memcpy(&w1, stage1 + 4, 4);
        memcpy(&lit, stage1 + 8, 8);
        PLOG("[Q5] 第一段 trampoline(16B): ldr x16,[pc,#8]=0x%08x | br x16=0x%08x | .quad body=0x%lx",
             w0, w1, lit);
        errno = 0;
        ssize_t w = pwrite(memfd, stage1, n, (off_t)plan->exec_addr);
        int ew = errno;
        uint8_t back[16];
        errno = 0;
        ssize_t rd = pread(memfd, back, n, (off_t)plan->exec_addr);
        int er = errno;
        bool same = (rd == (ssize_t)n) && memcmp(back, stage1, n) == 0;
        PLOG("[Q5] 第一段写入(/proc/self/mem) addr=0x%lx len=%zu ret=%zd errno=%d(%s)；回读一致=%d errno=%d(%s)",
             plan->exec_addr, n, w, ew, err_name(ew), same ? 1 : 0, er, err_name(er));
        if (w != (ssize_t)n || !same) {
            PLOG("[ERR] 第一段写入/回读不一致，放弃本轮注入");
            return r;
        }
        flush_icache_range(plan->exec_addr, n);
        PLOG("[Q5] 已刷 icache：dc cvau + ic ivau @0x%lx len=%zu", plan->exec_addr, n);
    }

    // 2) 注入前最后确认一次 V 还在同一个 pc 上睡（防止写到一个已经变了的恢复点）
    SyscallSnap chk;
    if (!snap_once(vtid, memfd, &chk) || chk.nr != __NR_nanosleep || chk.pc != pc) {
        PLOG("[ERR] 注入前复核失败（V 的 pc 变了或读不到），放弃本轮注入");
        return r;
    }
    PLOG("[Q5] 注入前复核通过：V 仍阻塞在 nanosleep，pc=0x%lx，state='%c'", pc, task_state(vtid));

    uint32_t b = 0;
    if (!enc_b(pc, jump_target, &b)) {
        PLOG("[ERR] b 编码失败（pc=0x%lx 目标=0x%lx 距离=%+lld）", pc, jump_target,
             (long long)jump_target - (long long)pc);
        return r;
    }
    PLOG("[Q5] 准备写 pc=0x%lx 处 4 字节：原值 0x%08x -> 0x%08x（b 到 0x%lx，偏移 %+lld B）",
         pc, (unsigned)orig4, (unsigned)b, jump_target,
         (long long)jump_target - (long long)pc);

    unsigned long it0 = g_v_iters.load();
    unsigned long rn0 = g_v_ret_nonzero.load();
    unsigned long h0 = (unsigned long)g_payload_hits;
    g_iters_at_inject.store(it0);

    errno = 0;
    ssize_t w1 = pwrite(memfd, &b, 4, (off_t)pc);
    r.pwrite_ret_pc = (long)w1;
    r.pwrite_err_pc = errno;
    PLOG("[Q5] 覆盖写入 pc: pwrite ret=%zd errno=%d(%s)", w1, r.pwrite_err_pc, err_name(r.pwrite_err_pc));
    if (w1 != 4) {
        PLOG("[ERR] 覆盖写入 pc 失败，放弃本轮注入（不改动其它任何字节）");
        return r;
    }
    r.did_inject = true;
    flush_icache_range(pc, 4);
    PLOG("[Q5] 已刷 icache @pc");

    // 3) 让它执行 200ms
    usleep(200 * 1000);

    // 4) 无条件恢复
    unsigned long it1 = g_v_iters.load();
    g_iters_at_restore.store(it1);
    errno = 0;
    ssize_t w2 = pwrite(memfd, &orig4, 4, (off_t)pc);
    r.pwrite_ret_restore = (long)w2;
    r.pwrite_err_restore = errno;
    flush_icache_range(pc, 4);
    PLOG("[Q5] 恢复原 4 字节: pwrite ret=%zd errno=%d(%s)", w2, r.pwrite_err_restore,
         err_name(r.pwrite_err_restore));

    uint32_t now4 = 0;
    int e3 = 0;
    bool okr = mem_read4(memfd, pc, &now4, &e3);
    r.restore_verified = okr && now4 == orig4;
    PLOG("[Q5] 恢复校验: pread pc=0x%lx -> 0x%08x（原值 0x%08x）一致=%d errno=%d(%s)", pc,
         (unsigned)now4, (unsigned)orig4,
         r.restore_verified ? 1 : 0, e3, err_name(e3));

    // 4b) payload 区也恢复原字节（代码洞路线必须做；anon 页路线无害）
    if (plan->kind == 0 || plan->kind == 2) {
        errno = 0;
        ssize_t w3 = pwrite(memfd, plan->orig, plan->orig_len, (off_t)plan->exec_addr);
        int e7 = errno;
        flush_icache_range(plan->exec_addr, plan->orig_len);
        uint8_t back2[64];
        errno = 0;
        ssize_t r3 = pread(memfd, back2, plan->orig_len, (off_t)plan->exec_addr);
        int e8 = errno;
        bool same2 = (r3 == (ssize_t)plan->orig_len) &&
                     memcmp(back2, plan->orig, plan->orig_len) == 0;
        r.payload_restored = same2;
        PLOG("[Q5] payload 区恢复: pwrite %zuB @0x%lx ret=%zd errno=%d(%s)；回读一致=%d errno=%d(%s)",
             plan->orig_len, plan->exec_addr, w3, e7, err_name(e7), same2 ? 1 : 0, e8, err_name(e8));
    } else {
        r.payload_restored = true;
    }

    r.iters_in_window = it1 - it0;
    r.ret_nonzero_delta = g_v_ret_nonzero.load() - rn0;
    r.hits_delta = (unsigned long)g_payload_hits - h0;
    r.v_alive_after = g_v_alive.load();
    PLOG("[Q5] 窗口结果: V 迭代次数=%lu（正常应≈6，200ms/30ms）；nanosleep 返回非0次数=%lu；payload 命中=%lu；V 存活=%d",
         r.iters_in_window, r.ret_nonzero_delta, r.hits_delta, r.v_alive_after ? 1 : 0);
    return r;
}

static void* injector_main(void*) {
    try {
        set_thread_name("hy_injector");
        int mytid = (int)syscall(__NR_gettid);
        PLOG("[I] 注入器线程启动 tid=%d TPIDR_EL0=0x%lx（和 V 不同，用于区分 payload 执行者）",
             mytid, read_tpidr());

        // 等 V 起来并睡下去
        for (int i = 0; i < 500 && !g_v_ready.load(); ++i) usleep(1000);
        usleep(5000);   // 再等 5ms，确保 V 已经进了 nanosleep 内核态
        int vtid = g_v_tid.load();
        if (vtid <= 0) {
            PLOG("[ERR] 拿不到 V 的 tid，放弃");
            return nullptr;
        }
        char comm[64];
        task_comm(vtid, comm, sizeof(comm));
        PLOG("[I] 目标线程 V: tid=%d comm='%s' state='%c'", vtid, comm, task_state(vtid));

        // ---------------- Q1 ----------------
        Q1Stats q1;
        q1_sibling_syscall(vtid, &q1);

        int memfd = open("/proc/self/mem", O_RDWR);
        if (memfd < 0) {
            PLOG("[ERR] open(/proc/self/mem, O_RDWR) 失败 errno=%d(%s)", errno, err_name(errno));
            return nullptr;
        }
        PLOG("[I] open(/proc/self/mem, O_RDWR) 成功 fd=%d", memfd);

        // ---------------- Q2 / Q3：用 Q1 的第一份成功内容 ----------------
        SyscallSnap s2;
        bool have = false;
        if (q1.first_n > 0 && parse_syscall_line(q1.first[0], &s2)) have = true;
        if (!have && q1.ok > 0 && parse_syscall_line(q1.last, &s2)) have = true;
        if (!have) {
            PLOG("[ERR] Q1 没拿到可用快照，Q2/Q3/Q5 无法继续（App 保持存活）");
            return nullptr;
        }

        PLOG("[Q2] 原始内容: '%s'", s2.raw);
        PLOG("[Q2] 字段个数=%d（arm64 实际是 syscallno + arg0..arg5 + sp + pc = 9 个字段）", s2.nf);
        PLOG("[Q2] syscallno=%ld  期望 __NR_nanosleep=%d  → 断言 %s", s2.nr, (int)__NR_nanosleep,
             s2.nr == __NR_nanosleep ? "PASS" : "FAIL");
        PLOG("[Q2] sp=0x%lx  pc=0x%lx", s2.sp, s2.pc);
        for (int i = 1; i < s2.nf; ++i) {
            PLOG("[Q2]   field[%d]=0x%lx", i, s2.fields[i]);
        }

        // ---------------- Q3：从 pc 往回扫 svc #0 ----------------
        unsigned long pc = s2.pc;
        unsigned long base = pc - 64;
        PLOG("[Q3] 扫描区间 [pc-64, pc] = [0x%lx, 0x%lx]", base, pc);
        char where[192];
        describe_addr(pc, where, sizeof(where));
        PLOG("[Q3] pc 所在映射: %s", where);

        // 规格要求：一次 pread 64 字节
        uint8_t bulk[64];
        errno = 0;
        ssize_t bn = pread(memfd, bulk, sizeof(bulk), (off_t)base);
        int eb = errno;
        PLOG("[Q3] pread(/proc/self/mem, 64B @0x%lx) ret=%zd errno=%d(%s)", base, bn, eb, err_name(eb));

        // 逐条 4 字节读（单条失败也能看出是哪一条）
        unsigned long insn[17];
        int read_fail = 0;
        for (int i = 0; i < 17; ++i) {
            unsigned long a = base + (unsigned long)i * 4;
            uint32_t w = 0;
            int e = 0;
            if (mem_read4(memfd, a, &w, &e)) {
                insn[i] = w;
            } else {
                insn[i] = 0;
                read_fail++;
                PLOG("[Q3]   pread 4B @0x%lx 失败 errno=%d(%s)", a, e, err_name(e));
            }
        }
        PLOG("[Q3] 从 pc-64 到 pc 的 16 条指令（每 4 字节一条，十六进制）：");
        for (int i = 0; i < 16; ++i) {
            PLOG("[Q3]   0x%lx : 0x%08lx   %s", base + (unsigned long)i * 4, insn[i],
                 is_svc0((uint32_t)insn[i]) ? "<== svc #0" : "");
        }
        PLOG("[Q3] pc 处那 4 字节: 0x%lx : 0x%08lx  → 是 svc #0 吗？ %s", pc, insn[16],
             is_svc0((uint32_t)insn[16]) ? "是（说明 pc 就是 svc 指令地址）" : "不是");

        int svc_n = 0;
        unsigned long svc_list[17];
        for (int i = 0; i < 17; ++i) {
            if (is_svc0((uint32_t)insn[i])) {
                svc_list[svc_n++] = base + (unsigned long)i * 4;
                long long off = (long long)(base + (unsigned long)i * 4) - (long long)pc;
                PLOG("[Q3] 发现 svc #0 @0x%lx（距 pc %+lld 字节）", base + (unsigned long)i * 4, off);
            }
        }
        if (svc_n == 0) PLOG("[Q3] 在 [pc-64, pc] 内没找到任何 svc #0");
        PLOG("[Q3] 单条 pread 失败数=%d", read_fail);

        unsigned long svc_addr = (svc_n > 0) ? svc_list[svc_n - 1] : 0;
        if (svc_n > 0 && svc_addr == pc - 4) {
            PLOG("[Q3] 判定: svc #0 恰好落在 pc-4 → pc = svc 的下一条 = 【返回地址】语义");
        } else if (is_svc0((uint32_t)insn[16])) {
            PLOG("[Q3] 判定: pc 自己就是 svc #0 → 【直接指向 svc 指令】语义（另一条路径：内核 do_signal 会把 pc 回卷到 svc 上做 syscall 重启）");
        } else {
            PLOG("[Q3] 判定: 不确定（未看到 svc 落在 pc-4，也没看到 pc 是 svc）");
        }
        char svc_where[192] = "(未找到)";
        if (svc_addr) describe_addr(svc_addr, svc_where, sizeof(svc_where));
        PLOG("[Q3] svc 地址所在映射: %s", svc_where);

        // ---------------- Q3+：把回溯范围扩到 256 字节，看 pc 之前有多少 0x00 padding ----------------
        PLOG("[Q3+] 扩展回溯 [pc-256, pc)，统计连续 0x00000000（代码洞/padding）与 svc #0：");
        {
            int zeros = 0, runs = 0, svc_extra = 0;
            size_t run_len = 0;
            unsigned long run_end = 0;
            for (size_t off = 4; off <= 256; off += 4) {
                unsigned long a = pc - off;
                uint32_t w = 0;
                int e = 0;
                bool ok = mem_read4(memfd, a, &w, &e);
                if (!ok) {
                    if (run_len) {
                        PLOG("[Q3+]   0x00 连续区间 [0x%lx, 0x%lx) 长度=%zu 字节",
                             run_end - run_len, run_end, run_len);
                        if (run_len >= 16) runs++;
                        run_len = 0;
                    }
                    continue;
                }
                if (is_svc0(w)) {
                    PLOG("[Q3+]   0x%lx : 0x%08x  <== svc #0（距 pc %+ld）", a, w,
                         -(long)off);
                    svc_extra++;
                }
                if (w == 0) {
                    if (run_len == 0) run_end = a + 4;
                    run_len += 4;
                    zeros++;
                } else {
                    if (run_len) {
                        PLOG("[Q3+]   0x00 连续区间 [0x%lx, 0x%lx) 长度=%zu 字节",
                             run_end - run_len, run_end, run_len);
                        if (run_len >= 16) runs++;
                        run_len = 0;
                    }
                }
            }
            if (run_len) {
                PLOG("[Q3+]   0x00 连续区间 [0x%lx, 0x%lx) 长度=%zu 字节", run_end - run_len, run_end,
                     run_len);
                if (run_len >= 16) runs++;
            }
            PLOG("[Q3+] 小计: 0x00 字=%d 个，>=16 字节的连续 0x00 区间=%d 段，svc #0=%d 个", zeros, runs,
                 svc_extra);
        }

        // ---------------- Q4：/proc/self/mem 的 pread + pwrite ----------------
        PLOG("[Q4] 目标地址（Q3 找到的 svc 地址）=0x%lx", svc_addr ? svc_addr : pc);
        unsigned long q4addr = svc_addr ? svc_addr : pc;
        uint32_t q4val = 0;
        int e4 = 0;
        bool q4rd = mem_read4(memfd, q4addr, &q4val, &e4);
        PLOG("[Q4] pread 4B @0x%lx ret=%s errno=%d(%s) 值=0x%08x", q4addr,
             q4rd ? "4" : "失败/短读", e4, err_name(e4), q4val);
        int e5 = 0;
        ssize_t q4wr = mem_write4(memfd, q4addr, q4val, &e5);
        PLOG("[Q4] pwrite 回写【完全相同】的 4 字节 @0x%lx ret=%zd errno=%d(%s)", q4addr, q4wr, e5,
             err_name(e5));
        int e6 = 0;
        uint32_t q4back = 0;
        bool q4rd2 = mem_read4(memfd, q4addr, &q4back, &e6);
        PLOG("[Q4] 回读校验 @0x%lx ret=%s errno=%d(%s) 值=0x%08x 一致=%d", q4addr,
             q4rd2 ? "4" : "失败", e6, err_name(e6), q4back, (q4back == q4val) ? 1 : 0);

        // 自读自写往返：往自己 mmap 的 RW 页里 pwrite 一个魔数再 pread 回来
        void* rw = mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (rw == MAP_FAILED) {
            int em = errno;
            PLOG("[Q4] mmap RW 页失败 errno=%d(%s)", em, err_name(em));
        } else {
            unsigned long magic = 0x41435052DEADBEEFUL;
            errno = 0;
            ssize_t wm = pwrite(memfd, &magic, 8, (off_t)(unsigned long)rw);
            int em = errno;
            unsigned long back = 0;
            errno = 0;
            ssize_t rm = pread(memfd, &back, 8, (off_t)(unsigned long)rw);
            int er2 = errno;
            PLOG("[Q4] mmap RW 页=0x%lx；pwrite 魔数 0x%lx ret=%zd errno=%d(%s)；pread 回读 ret=%zd errno=%d(%s) 值=0x%lx 往返一致=%d",
                 (unsigned long)rw, magic, wm, em, err_name(em), rm, er2, err_name(er2), back,
                 (back == magic) ? 1 : 0);
            unsigned long direct = *(volatile unsigned long*)rw;
            PLOG("[Q4] 直接读该页(非 /proc) 值=0x%lx（应等于魔数，证明写的是同一块内存）", direct);
            munmap(rw, 4096);
        }
        PLOG("[Q4] 结论: pread=%s pwrite=%s（同一 fd O_RDWR）",
             (q4rd && q4rd2) ? "可用" : "有问题", (q4wr == 4) ? "可用" : "有问题");

        // ---------------- Q5：决定性实验 ----------------
        PLOG("[Q5] ================= 决定性实验开始 =================");
        install_fault_net();

        StableSnap snap;
        int case_r_total = 0;
        bool got = false;
        for (int round = 0; round < 8 && !got && !g_stop.load(); ++round) {
            if (take_stable_snap(vtid, memfd, &snap, 40)) {
                got = true;
                case_r_total += snap.case_r_seen;
            } else {
                case_r_total += snap.case_r_seen;
            }
        }
        if (!got) {
            PLOG("[ERR] Q5 拿不到「pc = svc 的下一条」的稳定快照（见过 pc 直接是 svc#0 的次数=%d），本轮不注入", case_r_total);
            uninstall_fault_net();
            close(memfd);
            return nullptr;
        }
        pc = snap.s.pc;
        PLOG("[Q5] 稳定快照: syscallno=%ld sp=0x%lx pc=0x%lx（svc=0x%lx，svc 处=0x%08lx，pc 处=0x%08lx）",
             snap.s.nr, snap.s.sp, pc, snap.svc_addr, snap.insn_at_svc, snap.insn_at_pc);
        PLOG("[Q5] pc 映射: %s ; svc 映射: %s", snap.pc_where, snap.svc_where);

        // 注入前先记下 pc 处原 4 字节
        uint32_t orig4 = 0;
        int eorig = 0;
        if (!mem_read4(memfd, pc, &orig4, &eorig)) {
            PLOG("[ERR] 读 pc 原指令失败 errno=%d(%s)，放弃", eorig, err_name(eorig));
            uninstall_fault_net();
            close(memfd);
            return nullptr;
        }
        PLOG("[Q5] pc 处原指令 = 0x%08x（已备份）", orig4);

        PayloadPlan plan = plan_payload_near(pc, memfd);
        if (!plan.ok) {
            PLOG("[RESULT] Q5 结论: 通不了 —— 在 pc 的 ±128MB 内拿不到可执行 payload，b 编码不了（详见上面每次 mmap 的地址）");
            PLOG("[RESULT] 两段式 trampoline 可行性: 需要 pc 附近有可执行空间；本轮所有 hint mmap 都失败/超范围，所以『payload 里放绝对地址 + br x16』同样缺第一跳的落点。");
            uninstall_fault_net();
            close(memfd);
            return nullptr;
        }
        PLOG("[Q5] payload 方案: kind=%d（0=anon 页内联码 / 2=libc 代码洞内联码 / 1=.so naked 函数）addr=0x%lx 距离 pc=%+lld B 容量=%zu B",
             plan.kind, plan.exec_addr, plan.dist, plan.cap);
        if (plan.kind == 2) {
            PLOG("[Q5] 代码洞内容(备份, 全 0x00 说明是 padding): ");
            for (size_t i = 0; i < plan.orig_len && i < 64; i += 16) {
                PLOG("[Q5]   +0x%02zx: %02x %02x %02x %02x %02x %02x %02x %02x  %02x %02x %02x %02x %02x %02x %02x %02x",
                     i, plan.orig[i], plan.orig[i + 1], plan.orig[i + 2], plan.orig[i + 3],
                     plan.orig[i + 4], plan.orig[i + 5], plan.orig[i + 6], plan.orig[i + 7],
                     plan.orig[i + 8], plan.orig[i + 9], plan.orig[i + 10], plan.orig[i + 11],
                     plan.orig[i + 12], plan.orig[i + 13], plan.orig[i + 14], plan.orig[i + 15]);
            }
        }

        // 第一轮：规格 payload（movz x0,#0 + b 回 pc+4）
        unsigned long h_begin = (unsigned long)g_payload_hits;
        InjectResult r1 = run_one_injection(vtid, memfd, &plan, pc, orig4, 0);
        if (r1.did_inject) {
            dump_iter_window((int)g_iters_at_inject.load(), (int)g_iters_at_restore.load());
        }

        // 第二轮：可观测 payload（计数器 + 执行者归属）——给出「指令确实被执行、且是 V 自己跑的」硬证据
        InjectResult r2;
        memset(&r2, 0, sizeof(r2));
        unsigned long v_hits_begin = (unsigned long)g_payload_hits_v;
        if (r1.did_inject && r1.restore_verified && g_v_alive.load()) {
            usleep(5000);
            r2 = run_one_injection(vtid, memfd, &plan, pc, orig4, 1);
            if (r2.did_inject) {
                dump_iter_window((int)g_iters_at_inject.load(), (int)g_iters_at_restore.load());
            }
        }
        unsigned long h_end = (unsigned long)g_payload_hits;
        unsigned long v_hits = (unsigned long)g_payload_hits_v - v_hits_begin;
        unsigned long last_exec = (unsigned long)g_last_exec_tpidr;
        unsigned long v_tp = (unsigned long)g_v_tpidr;

        // 结论
        char comm2[64];
        task_comm(vtid, comm2, sizeof(comm2));
        PLOG("[Q5] 注入后状态: V 存活=%d exited=%d state='%c' comm='%s' iters=%lu 信号自救=%lu",
             g_v_alive.load() ? 1 : 0, g_v_exited.load() ? 1 : 0, task_state(vtid), comm2,
             g_v_iters.load(), g_v_sig_recover.load());
        unsigned long hits_total = h_end - h_begin;
        PLOG("[Q5] payload 命中总次数 = %lu（第一轮规格 payload 不应命中；第二轮带计数器的 payload 命中>0 即证明『写进去的指令被执行了』）",
             hits_total);
        PLOG("[Q5] 执行者归属: 总命中=%lu（两轮合计）；第二轮中执行者 TPIDR==V 的次数=%lu；最后一次执行者 TPIDR=0x%lx；V 的 TPIDR=0x%lx → %s",
             hits_total, v_hits, last_exec, v_tp,
             (last_exec == v_tp) ? "最后一次就是 V 自己执行的" : "最后一次不是 V");
        PLOG("[Q5] 第一轮(规格 payload): 迭代=%lu ret非0=%lu 恢复校验=%d pwrite(pc) ret=%ld errno=%d(%s)",
             r1.iters_in_window, r1.ret_nonzero_delta, r1.restore_verified ? 1 : 0, r1.pwrite_ret_pc,
             r1.pwrite_err_pc, err_name(r1.pwrite_err_pc));
        if (r2.did_inject) {
            PLOG("[Q5] 第二轮(可观测 payload): 迭代=%lu ret非0=%lu payload命中=%lu（其中 V 执行=%lu）恢复校验=%d",
                 r2.iters_in_window, r2.ret_nonzero_delta, r2.hits_delta, v_hits,
                 r2.restore_verified ? 1 : 0);
        } else {
            PLOG("[Q5] 第二轮未执行（第一轮失败或 V 已经不在）");
        }

        if (r1.did_inject && r2.did_inject && r2.hits_delta > 0 && v_hits > 0 &&
            r1.restore_verified && g_v_alive.load()) {
            PLOG("[RESULT] Q5 结论: 通 —— 写在恢复地址上的 b 被执行了（且确认是线程 V 自己执行的 %lu 次），payload 执行后成功回跳，V 全程正常，原字节已恢复",
                 v_hits);
            PLOG("[RESULT] 载荷落点 kind=%d（0=±128MB 内 mmap 的匿名可执行页；2=libc 代码洞/0x00 padding；1=ac_probe.so 里的函数）",
                 plan.kind);
        } else if (r1.did_inject && r2.did_inject && r2.hits_delta > 0 && v_hits == 0) {
            PLOG("[RESULT] Q5 结论: 部分成立 —— 写进去的指令被执行了（命中=%lu），但执行者都不是 V（可能是其它线程从同一个 pc 返回），V 自身没走到；不算完全通",
                 r2.hits_delta);
        } else if (r1.did_inject && r2.did_inject && r2.hits_delta == 0) {
            PLOG("[RESULT] Q5 结论: 未观察到 payload 被执行（命中=0），但 V 正常、恢复成功 → 注入链路「写进去了但没跑到」；不能算通");
        } else if (!r1.did_inject || !r2.did_inject) {
            PLOG("[RESULT] Q5 结论: 不成立 —— 注入步骤失败，见上面 errno");
        } else {
            PLOG("[RESULT] Q5 结论: 有副作用（V 不存活或恢复失败），按失败处理");
        }

        if (plan.kind == 0 && plan.page) {
            munmap(plan.page, plan.page_size);
            PLOG("[Q5] anon payload 页已 munmap");
        }
        uninstall_fault_net();
        close(memfd);
        PLOG("[I] 注入器线程结束");
    } catch (...) {
        PLOG("[ERR] 注入器线程体内抛出异常（已捕获，不会 terminate）");
    }
    return nullptr;
}

// ---------------------------------------------------------------------------
// JNI 入口（规格指定名字）
// ---------------------------------------------------------------------------

extern "C" JNIEXPORT void JNICALL
Java_com_example_crc_1test_MainActivity_nativeProbeHijack(JNIEnv* env, jobject thiz) {
    (void)env;
    (void)thiz;
    try {
        PLOG("[RESULT] ================== ACProbe 覆盖式注入探针开始 pid=%d ==================",
             (int)getpid());
        g_stop.store(false);
        g_v_ready.store(false);
        g_v_alive.store(false);
        g_v_exited.store(false);
        g_v_iters.store(0);
        g_v_ret_nonzero.store(0);
        g_v_eintr.store(0);
        g_v_sig_recover.store(0);
        g_iter_rec_n.store(0);
        g_payload_hits = 0;
        g_payload_hits_v = 0;
        g_last_exec_tpidr = 0;
        g_v_tpidr = 0;
        g_ret_target = 0;

        unsigned long plain = (unsigned long)(void*)&ac_probe_payload_plain;
        unsigned long hit = (unsigned long)(void*)&ac_probe_payload_hit;
        PLOG("[RESULT] 探针自身地址: ac_probe_payload_plain=0x%lx ac_probe_payload_hit=0x%lx g_payload_hits=0x%lx g_ret_target=0x%lx",
             plain, hit, (unsigned long)(void*)&g_payload_hits, (unsigned long)(void*)&g_ret_target);
        char w1[192], w2[192];
        describe_addr(plain, w1, sizeof(w1));
        describe_addr((unsigned long)(void*)&g_payload_hits, w2, sizeof(w2));
        PLOG("[RESULT] 自身映射: payload_plain 在 %s ; g_payload_hits 在 %s", w1, w2);

        pthread_t tv, ti;
        int rc1 = pthread_create(&tv, nullptr, victim_main, nullptr);
        if (rc1 != 0) {
            PLOG("[ERR] pthread_create(V) 失败 rc=%d", rc1);
            return;
        }
        int rc2 = pthread_create(&ti, nullptr, injector_main, nullptr);
        if (rc2 != 0) {
            PLOG("[ERR] pthread_create(I) 失败 rc=%d", rc2);
            g_stop.store(true);
            pthread_join(tv, nullptr);
            PLOG("[RESULT] ================== 探针结束（未完成） ==================");
            return;
        }
        pthread_join(ti, nullptr);   // 等注入器把 Q1~Q5 干完
        g_stop.store(true);          // 再让受害者收工
        pthread_join(tv, nullptr);

        int bad = 0;
        for (int i = 0; i < 64; ++i) {
            if ((unsigned long)g_scratch[i] != 0xACEB0000UL + (unsigned long)i) ++bad;
        }
        PLOG("[RESULT] 收尾: V 迭代=%lu ret非0=%lu eintr=%lu 信号自救=%lu g_scratch 损坏=%d/64 payload命中=%lu(其中V执行=%lu) V已退出=%d",
             g_v_iters.load(), g_v_ret_nonzero.load(), g_v_eintr.load(), g_v_sig_recover.load(), bad,
             (unsigned long)g_payload_hits, (unsigned long)g_payload_hits_v,
             g_v_exited.load() ? 1 : 0);
        PLOG("[RESULT] ================== ACProbe 探针结束（两个线程已 join，App 继续运行） ==================");
    } catch (...) {
        g_stop.store(true);
        PLOG("[ERR] nativeProbeHijack 入口抛出异常（已捕获，App 不受影响）");
    }
}

#endif  // __aarch64__
