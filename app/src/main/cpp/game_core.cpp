// game_core.cpp —— 假游戏（弹药）+ 数值完整性（编码存储 / 冗余 / CRC / 耗时基线）
//
// 为什么要编码存储：CRC 只守代码段和文件，改了 ammo 这种数据它天生看不见。
// 而且明文 ammo 会被"搜 100 → 改 100"一步到位。这里做三件事：
//   1) ammo 不存明文：enc = ammo ^ k1，k1/k2 每进程随机（getrandom）
//   2) 冗余副本 sh = ~(ammo ^ k2) + 块 CRC，任一处被改都会被发现
//   3) 对外仍然正常显示 100，但内存里搜不到 100 这个真值
#include <jni.h>
#include <android/log.h>

#include <cstddef>
#include <cstring>
#include <ctime>
#include <sys/syscall.h>
#include <unistd.h>

#include <atomic>
#include <climits>
#include <mutex>

#include <dlfcn.h>
#include <sys/mman.h>

#include "crc_engine.h"
#include "perf.h"
#include "ammo_pub.h"
#include "ammo_authority.h"

#define LOG_TAG "GameCore"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, LOG_TAG, __VA_ARGS__)

namespace {

struct GcState {
    uint32_t enc;      // ammo ^ k1
    uint32_t sh;       // ~(ammo ^ k2)
    uint32_t k1;
    uint32_t k2;
    uint32_t guard;    // crc32 over [0, offsetof(guard))
    uint32_t rsv;
};

// 单独一个段，别和别的全局挤在一页上（后面要把这一页整页丢掉当诱饵）
// 【v33】整页独占：.gcstate 对齐到 4KB 且凑满一页，这样可以对这一页单独 mprotect(PROT_READ)。
// 攻击者用 /proc/pid/mem 写会拿到 EFAULT；进程内 CPU 写会触发 SIGSEGV，能直接拿到写者 PC。
struct GcStatePage {
    GcState st;
    uint8_t pad[4096 - sizeof(GcState)];
};
__attribute__((used, section(".gcstate"), aligned(4096)))
GcStatePage g_page = {};
#define g_st (g_page.st)

// ── 子弹字段的两份独立镜像（v28）──
// 和 .gcstate 用不同的编码和不同的 CRC，任何"只改一处"的写法都会和另外两处对不上。
struct Mirror { uint32_t v; uint32_t g; };   // g = crc32 over v
__attribute__((used, section(".gcmirror_a")))
Mirror g_ma = {0, 0};
__attribute__((used, section(".gcmirror_b")))
Mirror g_mb = {0, 0};

// 共享页：父进程每次写弹药状态时在同一段 seqlock 里更新，看门狗子进程校验
static ammo::Pub* g_pub = nullptr;
std::atomic<uint32_t> g_since_reload{0};    // 不变式：ammo + since_reload == 100
std::atomic<uint32_t> g_shots_total{0};     // 累计射击次数（跨填充不清零）
std::atomic<uint32_t> g_reloads_total{0};   // 累计填充次数

inline uint32_t mirror_ka() { return g_st.k1 ^ ammo::kSaltA; }
inline uint32_t mirror_kb() { return g_st.k2 ^ ammo::kSaltB; }

static void pub_init() {
    if (g_pub) return;
    void* p = mmap(nullptr, 4096, PROT_READ | PROT_WRITE,
                   MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return;
    g_pub = static_cast<ammo::Pub*>(p);
    g_pub->magic = ammo::kMagic;
    g_pub->ver = ammo::kVer;
    g_pub->addr[0] = (uint64_t)(uintptr_t)&g_st;
    g_pub->addr[1] = (uint64_t)(uintptr_t)&g_ma;
    g_pub->addr[2] = (uint64_t)(uintptr_t)&g_mb;
}

extern "C" __attribute__((visibility("default")))
void* gc_ammo_pub() { return g_pub; }

// 给反作弊装 SIGSEGV 用：这一页就是 .gcstate（整页独占、平时只读）
extern "C" __attribute__((visibility("default")))
void* gc_state_addr() { return &g_page; }

// 库内诱饵页：页对齐、独占一页。运行期由 page_canary 挂载（MADV_DONTNEED 后本进程永不访问），
// 这样"按模块搜索"的工具扫 libgame_core 的 rw 段也必然踩到它。
// 【为什么不能给初值】有初值 = 落在 .data = 文件映射。mincore 对文件映射会回退
// 去查页缓存，而 APK 的页一直在缓存里 → 永远报 resident → 诱饵根本挂不上
// （实测 diag 里 blocks=1 就是这个原因）。不给初值 → NOBITS(.bss) → 运行时是
// 匿名页，MADV_DONTNEED 之后 mincore 才看得见。
// 段名必须用 ".bss.*" 前缀：只有这种命名的段才会被编译器标成 NOBITS（不占文件）。
// 自定义名字（比如 ".gcdecoy"）即使不给初值也会变成 PROGBITS，文件里塞 4KB 零 ——
// 那还是文件映射，mincore 一样看不见。
__attribute__((used, aligned(4096), section(".bss.gcdecoy")))
unsigned char g_decoy[4096];

std::atomic<int>  g_tamper{0};
std::atomic<uint32_t> g_clicks_total{0};   // 累计真实点击（provenance>=2）

// 【v35】篡改一旦发生，就地移交判决：置位 + 直接调 anticheat 的 ac_report(4)。
// 以前只置位，等检测线程 500ms 后轮询发现——前台门控一关就没人读，数据停了也不判。
static void report_tamper(const char* why) {
    static std::atomic<bool> done{false};
    g_tamper.store(1, std::memory_order_relaxed);
    if (done.exchange(true)) return;
    LOGW("篡改：%s（就地移交判决）", why ? why : "?");
    typedef void (*Fn)(int);
    static Fn fn = nullptr;
    static bool tried = false;
    if (!tried) {
        tried = true;
        void* h = dlopen("libanticheat_detector.so", RTLD_NOW | RTLD_NOLOAD);
        if (h) fn = reinterpret_cast<Fn>(dlsym(h, "ac_report"));
    }
    if (fn) fn(4);
}
std::atomic<int>  g_auto{0};        // 行为像脚本（间隔过于规律 / 补弹紧跟射击）
std::atomic<int>  g_origin{0};      // 调用来源不可信（没经过 View 的点击链）

// ── 调用来源 ──
// Java 在真正的 onClick 里取一次 `Throwable().stackTrace`，算出来源等级后传进来：
//   3 = 真触摸（栈里有 dispatchTouchEvent/onTouchEvent）
//   2 = performClick（无障碍、自动化框架也是这条，必须放行）
//   1 = 直接调用（栈里既没有 View 也没有 performClick）—— 就是"调度循环"那种
// native 侧要求 >= 2，并且必须在 500ms 内、且只能用一次。
std::atomic<int>       g_prov{0};
std::atomic<long long> g_prov_ms{0};

// ── 操作时序分析 ──
// 人手点击有两个绕不过去的特征：
//   1) 间隔抖动大（几十毫秒级），脚本是 nanosleep/循环，抖动常在 1ms 以内；
//   2) 不可能"打完一枪几十毫秒后立刻上膛"还连续重复。
// 这两条由它的实现方式决定（必须在射击后立刻补），不是它能随便伪造的。
struct Ring {
    long long v[16] = {0};
    int n = 0;
    int i = 0;
    void push(long long x) { v[i] = x; i = (i + 1) & 15; if (n < 16) ++n; }
    long long at(int k) const {
        const int start = (n < 16) ? 0 : i;
        return v[(start + k) & 15];
    }
};

Ring g_shoot_ts, g_reload_ts, g_lat_ts;
long long g_last_shoot_ns = 0;

// 间隔抖动 <= max_spread 且样本够 → 判定为机器
bool too_regular(const Ring& r, int need, long long max_spread_ns, long long max_mean_ns = 0) {
    if (r.n < need) return false;
    long long lo = LLONG_MAX, hi = 0, sum = 0;
    int cnt = 0;
    for (int k = 0; k + 1 < r.n; ++k) {
        const long long d = r.at(k + 1) - r.at(k);
        if (d <= 0) return false;           // 数据异常，不判
        if (d > 30LL * 1000 * 1000 * 1000) return false;   // 中间隔了太久，窗口作废
        lo = d < lo ? d : lo;
        hi = d > hi ? d : hi;
        sum += d;
        ++cnt;
    }
    if (cnt <= 0) return false;
    const long long mean = sum / cnt;
    if (max_mean_ns > 0 && mean > max_mean_ns) return false;
    return (hi - lo) <= max_spread_ns;
}

void check_timing() {
    if (g_auto.load()) return;
    // 连续 12 次射击，间隔抖动 < 3ms → 脚本
    if (too_regular(g_shoot_ts, 12, 3LL * 1000 * 1000)) {
        LOGW("行为异常：12 次射击的间隔抖动 < 3ms（脚本）");
        g_auto.store(1);
        return;
    }
    // 连续 10 次填充，间隔抖动 < 3ms → 脚本
    if (too_regular(g_reload_ts, 10, 3LL * 1000 * 1000)) {
        LOGW("行为异常：10 次填充的间隔抖动 < 3ms（脚本）");
        g_auto.store(1);
        return;
    }
    // "射击 → 填充" 延迟：至少 6 次都 < 150ms 且抖动 <= 10ms → 维持循环
    if (too_regular(g_lat_ts, 6, 10LL * 1000 * 1000, 150LL * 1000 * 1000)) {
        LOGW("行为异常：6 次补弹都在射击后 150ms 内且抖动 <= 10ms（维持循环）");
        g_auto.store(1);
        return;
    }
}

// ── 入口可信度：谁在调 / 调得多快 ──
// 真实的扣扳机只有一条路：UI 点击 → 主线程 → nativeShoot。
// 注入进来的 Lua/脚本线程直接 call 的话，tid ≠ pid，一抓一个准；
// 就算它 post 到主线程再调，人类点击也到不了一秒几十次。
// 这两条才是"主动 call 几百次"的正确检测面，不是周期性走自己的栈。
constexpr int kMaxMutationsPerSec = 30;
std::mutex  g_win_mu;
long long   g_win_start = 0;
int         g_win_count = 0;

inline long long now_ms2() {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

// Java 在真正的 onClick 里调用，报"这次是从哪来的"
extern "C" __attribute__((visibility("default")))
void gc_note_action(int prov) {
    g_prov.store(prov);
    g_prov_ms.store(now_ms2());
}

// 必须是"经过 View 的点击链"（>= performClick），且 500ms 内，且用一次就作废
bool origin_ok(const char* what) {
    const int prov = g_prov.exchange(0);
    const long long t = g_prov_ms.load();
    const long long age = (t > 0) ? (now_ms2() - t) : 9999;
    if (prov < 2 || age > 500) {
        LOGW("%s 的调用来源不可信（prov=%d 距上报 %lldms，0=从未上报）",
             what, prov, age);
        g_origin.store(1);
        return false;
    }
    return true;
}

bool entry_ok(const char* what) {
    const long tid = syscall(__NR_gettid);
    if (tid != (long)getpid()) {
        LOGW("%s 从非主线程调用（tid=%ld pid=%d）—— UI 点击只可能发生在主线程",
             what, tid, (int)getpid());
        report_tamper(__func__);
        return false;
    }
    const long long now = now_ms2();
    std::lock_guard<std::mutex> lk(g_win_mu);
    if (g_win_start == 0 || now - g_win_start >= 1000) {
        g_win_start = now;
        g_win_count = 0;
    }
    if (++g_win_count > kMaxMutationsPerSec) {
        if (g_win_count == kMaxMutationsPerSec + 1) {
            LOGW("%s 调用频率异常：1 秒内超过 %d 次（人类点击约 10 次/秒）",
                 what, kMaxMutationsPerSec);
        }
        report_tamper(__func__);
        return false;
    }
    return true;
}

// 反作弊那边的冻结点位（ac_freeze.h 里的 g_flag，通过 dlsym 拿指针）。
// 判定作弊后它变 1：这里所有会改数值的入口一进来就返回，保证"数据停下来"。
int* ac_flag() {
    static int* p = nullptr;
    static bool tried = false;
    if (!tried) {
        tried = true;
        void* h = dlopen("libanticheat_detector.so", RTLD_NOW | RTLD_NOLOAD);
        if (!h) {
            char full[256];
            if (crcm::loaded_name("libanticheat_detector.so", full, sizeof(full)))
                h = dlopen(full, RTLD_NOW | RTLD_NOLOAD);
        }
        if (h) {
            typedef int* (*Fn)(void);
            Fn f = reinterpret_cast<Fn>(dlsym(h, "ac_freeze_flag"));
            if (f) p = f();
        }
    }
    return p;
}

inline bool frozen() { int* p = ac_flag(); return p && *p != 0; }
ammoauth::Client g_authority;
int g_authority_start_failed = 0;
thread_local uint64_t g_wait_ns = 0;

inline uint64_t now_ns() {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000000000ull + static_cast<uint64_t>(ts.tv_nsec);
}

// 合法上限就是 100（reload 写死 100，射击只减不加）。
// 原来写 0..9999 是给"游戏以后可能有别的上限"留的余地，但那等于把 999 也当合法值。
constexpr int kMaxAmmo = 100;

// IPC and contention are expected scheduling waits, not inline-hook cost.
struct DataLock {
    std::unique_lock<std::mutex> lock;
    explicit DataLock(std::mutex& mu) : lock(mu, std::defer_lock) {
        const uint64_t start = now_ns();
        lock.lock();
        g_wait_ns += now_ns() - start;
    }
};
inline void sample_game(int id, uint64_t start, uint64_t wait_start) {
    const uint64_t elapsed = now_ns() - start;
    const uint64_t waited = g_wait_ns - wait_start;
    if (elapsed <= waited) return;
    // JNI calls this short have sub-microsecond baselines; normal scheduler and
    // timer noise overwhelms their ratio. Preserve the 20x check above a floor.
    constexpr uint64_t kTimingNoiseFloorNs = 50000;
    perf::sample(id, elapsed - waited < kTimingNoiseFloorNs
                         ? kTimingNoiseFloorNs : elapsed - waited);
}

inline uint32_t guard_crc() { return crcm::crc32_of(&g_st, offsetof(GcState, guard)); }

// 【v26】写入原语的一次性令牌：合法调用只有 store() 和加载期初始化。
// 外部（ffi.cast 按偏移取函数指针 / Lua / 任意间接调用）直调 store_impl 时它是 0。
// 为什么必须补这一层：v25 之前只有 store() 有调用点校验，而 store_impl 本身可以
// 被按地址直接调（外部 AI 就是这么把 ammo 写成 42 的：cast 到 store_impl，
// 它自己会重算 guard，三重编码全自洽，数据层完全看不出来）。
std::atomic<int> g_impl_ok{0};

// 【v26】合法状态机：期望值只由 shoot（-1）/ reload（=100）/ init（=100）推进。
// 任何"跳过射击/填充直接把状态改成别的数"都会和它不一致。
// 存放时异或 k1，避免直接按 100 扫内存就能找到。
std::atomic<uint32_t> g_expect_enc{0};
std::mutex          g_data_mu;

inline int  expect_get() { return (int)(g_expect_enc.load() ^ g_st.k1); }
inline void expect_set(int v) { g_expect_enc.store((uint32_t)v ^ g_st.k1); }

// 真正的镜像写入（只给 store() / 加载期初始化用）
bool ret_in_own_lib(const void* ret);   // 定义在下面

__attribute__((noinline))
void store_impl(int a) {
    // 【v27】调用点下沉：写入原语自己验一次"返回地址在本库"。
    // 从 agent/Lua（ffi.cast 函数指针）直接调 → 返回地址在 agent 的 .so → 拒。
    // 和下面的令牌是两层：令牌防"入口被调"，返回地址防"令牌被置 1 之后仍从外部调"。
    // 注意：拦不住"跳到本函数中间绕过入口"—— 那种情况由状态机（expect）兜。
    if (!ret_in_own_lib(__builtin_return_address(0))) {
        report_tamper(__func__);
        LOGW("非法写入：store_impl 返回地址不在本库（外部直调）");
        return;
    }
    if (g_impl_ok.exchange(0) != 1) {
        report_tamper(__func__);
        LOGW("非法写入：直调 store_impl（绕过 setter 调用点校验），判定篡改");
        return;
    }
    // 页保护：平时只读，写之前临时放开（写窗口只有微秒级）
    const bool rw = (mprotect(&g_page, 4096, PROT_READ | PROT_WRITE) == 0);
    // seqlock：子进程要么看到旧的一整套，要么看到新的一整套
    if (g_pub) g_pub->seq = g_pub->seq + 1;          // 偶数→奇数
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    g_st.enc = static_cast<uint32_t>(a) ^ g_st.k1;
    g_st.sh  = ~(static_cast<uint32_t>(a) ^ g_st.k2);
    g_st.guard = guard_crc();
    g_ma.v = static_cast<uint32_t>(a) ^ mirror_ka();
    g_ma.g = crcm::crc32_of(&g_ma, 4);
    g_mb.v = ~(static_cast<uint32_t>(a) ^ mirror_kb());
    g_mb.g = crcm::crc32_of(&g_mb, 4);
    if (g_pub) {
        g_pub->since_reload = g_since_reload.load();
        g_pub->ammo = static_cast<uint32_t>(a);
        g_pub->crc = crcm::crc32_of(&g_pub->magic, 16);
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        g_pub->seq = g_pub->seq + 1;                 // 奇数→偶数
    }
    if (rw) mprotect(&g_page, 4096, PROT_READ);
}

// ── 只有 nativeShoot / nativeReload 能调 store() ──
// 为什么要这一层：借用 app 自己的 setter 写一个**合法一致**的值（比如 999），
// 数据层查不出来（seed/chk/crc 全对），text CRC 和 GOT 基线也看不到。
// 所以判据改成"谁在调"：
//   ① 票：调用方必须先置 g_store_ticket（只有我们两个 JNI 会置）
//   ② 返回地址必须落在 libgame_core 自己的代码里
// 外部直调（ffi / Lua / Java hook 里的函数指针）两条都过不了 → g_tamper=1。
std::atomic<int> g_store_ticket{0};

bool ret_in_own_lib(const void* ret) {
    Dl_info di;
    if (!dladdr(ret, &di) || !di.dli_fname) return false;
    return strstr(di.dli_fname, "libgame_core.so") != nullptr;
}

// 更严的一层：返回地址必须落在 nativeShoot / nativeReload 这两个 JNI 函数里。
// 只查"在不在本库"是不够的 —— 本库里任何一个可调用的函数（或从别的入口跳进来）
// 都能满足"在库内"。这里用 dlsym 取两个 JNI 符号的地址，按区间判断。
// （JNI 符号是 .dynsym 导出的，strip 之后仍在。）
bool ret_in_our_jni(const void* ret) {
    static uintptr_t shoot = 0, reload = 0;
    static bool tried = false;
    if (!tried) {
        tried = true;
        shoot = reinterpret_cast<uintptr_t>(
            dlsym(RTLD_DEFAULT, "Java_com_example_crc_1test_MainActivity_nativeShoot"));
        reload = reinterpret_cast<uintptr_t>(
            dlsym(RTLD_DEFAULT, "Java_com_example_crc_1test_MainActivity_nativeReload"));
    }
    const uintptr_t r = reinterpret_cast<uintptr_t>(ret);
    const uintptr_t span = 0x800;   // 这两个函数远小于 2KB
    if (shoot && r >= shoot && r < shoot + span) return true;
    if (reload && r >= reload && r < reload + span) return true;
    return false;
}

// 【必须 noinline】__builtin_return_address(0) 取的是"本函数"的返回地址；
// 一旦被内联进 nativeShoot，拿到的就是 JNI 桥的地址 → 合法调用也会被误判。
__attribute__((noinline))
void store(int a) {
    const bool ticketed = g_store_ticket.exchange(0) == 1;
    const bool own = ret_in_own_lib(__builtin_return_address(0));
    const bool from_jni = ret_in_our_jni(__builtin_return_address(0));
    if (!ticketed || !own || !from_jni) {
        report_tamper(__func__);
        LOGW("非法 setter 调用（ticket=%d own=%d fromJni=%d ret=%p），判定篡改",
             (int)ticketed, (int)own, (int)from_jni, __builtin_return_address(0));
        return;                     // 校验不过就不再往下写
    }
    if (a < 0 || a > kMaxAmmo) {
        report_tamper(__func__);
        LOGW("setter 收到越界值 %d（上限 %d），判定篡改", a, kMaxAmmo);
        return;
    }
    g_impl_ok.store(1);
    store_impl(a);
}

// All callers hold g_data_mu. A mismatch ends the session; never repair it
// from a new snapshot or recreate an authority during read/check/mutation.
bool authority_step(ammoauth::Op op, int a, uint32_t* result = nullptr) {
    uint32_t next_ammo = 0, next_since = 0;
    const uint64_t start = now_ns();
    const bool ok = g_authority.exchange(op, static_cast<uint32_t>(a),
                                         g_since_reload.load(), next_ammo, next_since);
    g_wait_ns += now_ns() - start;
    if (!ok) {
        report_tamper(__func__);
        LOGW("独立弹药账本拒绝操作或通信失效 op=%u", unsigned(op));
        return false;
    }
    if (result) *result = next_ammo;
    if (op != ammoauth::Query) g_since_reload.store(next_since);
    return true;
}

bool load(int* out) {
    if (guard_crc() != g_st.guard)      { report_tamper(__func__); return false; }
    const int a = static_cast<int>(g_st.enc ^ g_st.k1);
    if (g_st.sh != ~(static_cast<uint32_t>(a) ^ g_st.k2)) { report_tamper(__func__); return false; }
    if (a < 0 || a > kMaxAmmo)          { report_tamper(__func__); return false; }
    // 镜像必须和主状态一致（只改 .gcstate 一处会在这里露馅）
    if (g_ma.g != crcm::crc32_of(&g_ma, 4) ||
        static_cast<int>(g_ma.v ^ mirror_ka()) != a) { report_tamper(__func__); return false; }
    if (g_mb.g != crcm::crc32_of(&g_mb, 4) ||
        static_cast<int>(~g_mb.v ^ mirror_kb()) != a) { report_tamper(__func__); return false; }
    if (!authority_step(ammoauth::Query, a)) return false;
    *out = a;
    return true;
}

void fill_decoy() {
    uint32_t* u = reinterpret_cast<uint32_t*>(g_decoy);
    for (size_t i = 0; i < sizeof(g_decoy) / 4; ++i) {
        switch (i & 3) {
            case 0: u[i] = 100u - static_cast<uint32_t>((i / 4) % 20); break;
            case 1: u[i] = 1000u + static_cast<uint32_t>(i);           break;
            case 2: u[i] = 0x44556677u;                                break;
            default: u[i] = 0x3F800000u;                               break;
        }
    }
}

// Only JNI_OnLoad calls this. There is no writable lazy-init flag and no
// initialization path reachable from GetAmmo/Shoot/Reload/gc_check_data.
void initialize_at_load() {
    uint32_t k[2] = {0, 0};
    long r = syscall(__NR_getrandom, k, sizeof(k), 0);
    if (r != static_cast<long>(sizeof(k))) {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        k[0] = static_cast<uint32_t>(ts.tv_nsec) ^ static_cast<uint32_t>(getpid());
        k[1] = static_cast<uint32_t>(ts.tv_sec) * 2654435761u;
    }
    g_st.k1 = k[0] | 0x80000001u;
    g_st.k2 = k[1] | 1u;
    fill_decoy();
    pub_init();
    g_since_reload.store(0);
    g_impl_ok.store(1);
    store_impl(100);
    expect_set(100);
    LOGI("游戏状态已初始化（独立弹药账本就绪，ammo=100）");
}

}  // namespace

extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM*, void*) {
    if (!g_authority.start_at_library_load()) {
        LOGW("独立弹药账本启动失败，停用游戏数据，等待诊断目录就绪");
        g_authority_start_failed = 1;
        report_tamper(__func__);
        // Allow onCreate to supply filesDir and report reason=4. No local
        // initialization or gameplay fallback, and no authority restart.
        return JNI_VERSION_1_6;
    }
    initialize_at_load();
    return JNI_VERSION_1_6;
}

// The later watchdog fork must not retain a copy of the client endpoint.
extern "C" __attribute__((visibility("default")))
void gc_authority_close_in_child() { g_authority.close_in_fork_child(); }

extern "C" __attribute__((visibility("default")))
int gc_authority_start_failed() { return g_authority_start_failed; }

extern "C" JNIEXPORT jint JNICALL
Java_com_example_crc_1test_MainActivity_nativeGetAmmo(JNIEnv* env, jobject thiz) {
    const uint64_t t0 = now_ns();
    const uint64_t wait0 = g_wait_ns;
    int a = -1;
    if (frozen()) { sample_game(perf::kGetAmmo, t0, wait0); return -1; }   // 已判定作弊：断数据
    {
        DataLock lk(g_data_mu);
        if (g_tamper.load() || !load(&a)) {
            a = -1;
            LOGW("游戏数据校验失败（子弹字段或独立账本不符）");
        }
    }
    sample_game(perf::kGetAmmo, t0, wait0);
    return a;
}

// 真实点击垫底：看门狗要求 shots <= clicks，没点过不可能有射击
extern "C" JNIEXPORT void JNICALL
Java_com_example_crc_1test_MainActivity_nativeNoteClick(JNIEnv*, jobject, jint prov) {
    if (frozen() || prov < 2) return;      // 只认真实点击（>= performClick）
    g_clicks_total.fetch_add(1);
}

extern "C" JNIEXPORT void JNICALL
Java_com_example_crc_1test_MainActivity_nativeNoteAction(JNIEnv*, jobject, jint prov) {
    gc_note_action((int)prov);
}

extern "C" JNIEXPORT void JNICALL
Java_com_example_crc_1test_MainActivity_nativeShoot(JNIEnv* env, jobject thiz) {
    const uint64_t t0 = now_ns();
    const uint64_t wait0 = g_wait_ns;
    if (frozen()) { sample_game(perf::kShoot, t0, wait0); return; }        // 已判定作弊：断数据
    if (!entry_ok("nativeShoot")) { sample_game(perf::kShoot, t0, wait0); return; }
    if (!origin_ok("nativeShoot")) { sample_game(perf::kShoot, t0, wait0); return; }
    int a = 0;
    bool okdata = false;
    {
        DataLock lk(g_data_mu);
        okdata = !g_tamper.load() && load(&a);
        if (okdata && a != expect_get()) {
            report_tamper(__func__);
            LOGW("射击前发现数值跳变：当前 %d，合法状态应为 %d", a, expect_get());
            okdata = false;
        }
        if (okdata && a > 0) {
            uint32_t committed = 0;
            if (!authority_step(ammoauth::Shoot, a, &committed)) {
                okdata = false;
            } else {
                g_store_ticket.store(1);
                g_shots_total.fetch_add(1);
                store(static_cast<int>(committed));
                expect_set(static_cast<int>(committed));
                okdata = !g_tamper.load();
            }
        }
    }
    if (!okdata) {
        LOGW("游戏数据校验失败（子弹字段被改），拒绝射击");
    } else if (a > 0) {
        {
            const long long t = (long long)now_ns();
            g_shoot_ts.push(t);
            g_last_shoot_ns = t;
            check_timing();
        }
        LOGI("射击！剩余子弹: %d", a - 1);
    } else {
        LOGI("没有子弹了！");
    }
    sample_game(perf::kShoot, t0, wait0);
}

extern "C" JNIEXPORT void JNICALL
Java_com_example_crc_1test_MainActivity_nativeReload(JNIEnv* env, jobject thiz) {
    const uint64_t t0 = now_ns();
    const uint64_t wait0 = g_wait_ns;
    if (frozen()) { sample_game(perf::kReload, t0, wait0); return; }       // 已判定作弊：断数据
    if (!entry_ok("nativeReload")) { sample_game(perf::kReload, t0, wait0); return; }
    if (!origin_ok("nativeReload")) { sample_game(perf::kReload, t0, wait0); return; }
    int a = 0;
    {
        DataLock lk(g_data_mu);
        const bool okdata = !g_tamper.load() && load(&a) && a == expect_get();
        if (!okdata) {
            report_tamper(__func__);
            LOGW("填充前发现数值跳变：当前 %d，合法状态应为 %d，拒绝填充", a, expect_get());
            sample_game(perf::kReload, t0, wait0);
            return;
        }
        uint32_t committed = 0;
        if (!authority_step(ammoauth::Reload, a, &committed)) {
            sample_game(perf::kReload, t0, wait0);
            return;
        }
        g_store_ticket.store(1);
        g_reloads_total.fetch_add(1);
        store(static_cast<int>(committed));
        expect_set(static_cast<int>(committed));
        if (g_tamper.load()) {
            sample_game(perf::kReload, t0, wait0);
            return;
        }
    }
    {
        const long long t = (long long)now_ns();
        g_reload_ts.push(t);
        if (g_last_shoot_ns > 0 && t > g_last_shoot_ns) {
            const long long lat = t - g_last_shoot_ns;
            if (lat < 5LL * 1000 * 1000 * 1000) g_lat_ts.push(lat);
        }
        check_timing();
    }
    LOGI("填充完成，子弹恢复到 100 发");
    sample_game(perf::kReload, t0, wait0);
}

// ── 给 anticheat_detector 用的导出 ──────────────────────────────

// 0 = 正常，1 = 数值被篡改
extern "C" __attribute__((visibility("default")))
void gc_note_action_jni(int prov) { gc_note_action(prov); }

extern "C" __attribute__((visibility("default")))

// 给看门狗心跳用的数值快照：累计射击/累计填充/当前子弹/since。
// 只做本地解码（不查账本），因为这是 1s 一次的心跳路径，不能被 IPC 拖住。
extern "C" __attribute__((visibility("default")))
void gc_counters(uint32_t* shots, uint32_t* reloads, uint32_t* ammo, uint32_t* since,
                 uint32_t* clicks) {
    std::lock_guard<std::mutex> lk(g_data_mu);
    int a = -1;
    if (guard_crc() == g_st.guard) a = static_cast<int>(g_st.enc ^ g_st.k1);
    if (shots)   *shots   = g_shots_total.load();
    if (reloads) *reloads = g_reloads_total.load();
    if (ammo)    *ammo    = static_cast<uint32_t>(a);
    if (since)   *since   = g_since_reload.load();
    if (clicks)  *clicks  = g_clicks_total.load();
}

int gc_check_data(void) {
    // 【v26】以前 g_tamper 只写不读 —— setter 调用点校验 / 非主线程调用 / 调用频率
    // 这些判据设了标志却没人看，等于全废。这里统一收口。
    if (g_tamper.load()) return 1;
    int a = 0;
    {
        DataLock lk(g_data_mu);
        if (!load(&a)) return 1;
        const int exp = expect_get();
        if (a != exp) {
            // 三重编码自洽、但状态不是"射击/填充推出来的" → 改的是初值或用原语直接写
            report_tamper(__func__);
            LOGW("数值跳变：当前 %d，合法状态应为 %d（没有射击/填充却变了）", a, exp);
            return 1;
        }
    }
    if (g_auto.load()) return 2;
    if (g_origin.load()) return 3;
    return 0;
}

// 库内诱饵页地址（页对齐，供 page_canary::register_extra）
extern "C" __attribute__((visibility("default")))
void* gc_decoy_addr(void) {
    if (reinterpret_cast<uintptr_t>(g_decoy) & 0xFFFull) return nullptr;
    return g_decoy;
}

// 耗时有异常的次数（>0 表示某次调用比运行期最小值慢 20 倍以上）
extern "C" __attribute__((visibility("default")))
int gc_perf_bad(void) {
    for (int i = 0; i < perf::kCount; ++i) if (perf::bad(i)) return 1;
    return 0;
}

extern "C" __attribute__((visibility("default")))
void gc_perf_info(char* buf, int cap) {
    if (buf && cap > 0) perf::diag(buf, static_cast<size_t>(cap));
}

// ── 完整性校验：本库持有同一份期望值槽位，并参与三方互校 ──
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
