// watchdog.h —— 看门狗子进程 + 心跳共享页
//
// 为什么需要它：进程内检测（ptrace/挂起/maps/CRC）全都跑在"被检测的进程"里，
// 目标一旦被 SIGSTOP 冻住，这些线程一起停摆，检测等于不存在。fork 出来的子进程
// 不受父进程冻结影响，所以它能看到"父进程心跳停了"这件事。
//
// 共享页（fork 前 mmap MAP_SHARED|ANON，父子都看到同一块）：
//   off 0  magic   off 4  ver     off 8  seq(父进程每次 beat 自增)
//   off12  master  off16 task     off20 paused(前后台门控)
//   off24  crc（覆盖 [0,24)）      off28 child_hb（子进程自增，不入 CRC）
//
// 判据：
//   - 子进程每 250ms 校验 crc，不符 = 共享状态被改 → 直接 SIGKILL 父进程
//   - paused==0 时，2s 没有新 seq = 高危（打日志）；5s = 触发反作弊（SIGKILL）
//   - paused==1（进后台，系统会冻结父进程）时不计时，避免误杀
#pragma once

#include <android/log.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <signal.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include <atomic>
#include <cstddef>
#include <cstdint>

#include "crc_engine.h"
#include "ammo_pub.h"

#define WD_TAG "Watchdog"
#define WD_LOGI(...) __android_log_print(ANDROID_LOG_INFO, WD_TAG, __VA_ARGS__)
#define WD_LOGW(...) __android_log_print(ANDROID_LOG_WARN, WD_TAG, __VA_ARGS__)

namespace wd {

// 【布局很关键，别动顺序】crc 只覆盖 [0,20)，**不能**把 seq 包进去：
// seq 是 seqlock 计数器，写的时候先变奇数再变偶数，若被 CRC 覆盖，
// 写完 seq 后 CRC 立刻就对不上 → 子进程每 250ms 判一次"状态被改"→ 直接杀父进程。
// （这个 bug 实测复现过：父进程 fork 后 ~250ms 就被自己杀了，表现为"打开即闪退"。）
struct State {
    uint32_t magic;      //  0
    uint32_t ver;        //  4
    uint32_t master_hb;  //  8
    uint32_t task_hb;    // 12
    uint32_t paused;     // 16
    uint32_t shots;      // 20  累计射击次数
    uint32_t reloads;    // 24  累计填充次数
    uint32_t ammo;       // 28  当前子弹
    uint32_t since;      // 32  自上次填充以来的射击次数
    uint32_t clicks;     // 36  累计真实点击（provenance>=2）
    uint32_t tamper;     // 40  父进程已判定篡改（1 = 让子进程补刀）
    uint32_t crc;        // 44  crc32 over [0,44)
    uint32_t seq;        // 48  seqlock 计数（不进 CRC）
    uint32_t child_hb;   // 52
    uint32_t child_reason; // 56 子进程的判决（让父进程弹窗，不进 CRC）
};

constexpr uint32_t kMagic = 0x57444842u;  // 'WDHB'
constexpr uint32_t kVer   = 1u;

inline State* g_st = nullptr;
inline pid_t  g_child = 0;
inline std::atomic<int> g_kills{0};

inline uint32_t child_reason() { return g_st ? g_st->child_reason : 0u; }

// 【v36】子进程判定之前，先把原因写到共享页，让父进程弹窗；
// 等父进程的 500ms 轮询 + 800ms 冻结宽限走完，再补刀。
// 以前的教训：立刻 SIGKILL 会把弹窗掐死在 500ms 轮询之前，变成"直接闪退"。
inline void child_kill_after(int seconds, uint32_t code) {
    if (g_st) g_st->child_reason = code;
    struct timespec ts{seconds, 0};
    nanosleep(&ts, nullptr);
    kill(getppid(), SIGKILL);
}
inline std::atomic<int> g_high_risk{0};

// ── 被杀原因落盘 ──
// 子进程只能靠 SIGKILL 收尸，父进程来不及弹窗；所以杀之前先把原因写进
// <filesDir>/last_wd_kill.txt，下次启动读出来弹一个普通对话框。
// 注意：fork 之后不能再碰 stdio/malloc（别的线程可能正握着锁），
// 这里只用 open/write + 手写十进制，全在栈上。
// ── 子进程校验父进程（不再额外 fork，复用它）──
// 思路：fork 之前把"三个库的可执行段"和"三份 .crcmeta 的位置"记下来；
// 子进程每 2s 用 /proc/<ppid>/mem 读**父进程**的这些字节，
// 与它自己手里的 meta（fork 时刻的副本，攻击者改父进程改不到它）比对。
// 只验"不会变"的东西（text / meta），不碰会变的状态，避免读到中间态。
struct VSeg {
    uintptr_t addr;
    size_t    len;
    int       mod;
};

inline VSeg      g_vseg[16];
inline int       g_vseg_n = 0;
inline uintptr_t g_vmeta[crcm::kMods] = {0, 0, 0};

inline void prepare_verify() {
    g_vseg_n = 0;
    for (int i = 0; i < crcm::kMods; ++i) g_vmeta[i] = 0;
    dl_iterate_phdr([](struct dl_phdr_info* info, size_t, void*) -> int {
        const char* nm = info->dlpi_name;
        if (!nm || !*nm) return 0;
        for (int i = 0; i < crcm::kMods; ++i) {
            if (!strstr(nm, crcm::mod_name(i))) continue;
            const uintptr_t base = static_cast<uintptr_t>(info->dlpi_addr);
            // 先找 meta（在非/可执行段里按 magic 扫）
            for (int j = 0; j < info->dlpi_phnum; ++j) {
                const ElfW(Phdr)& p = info->dlpi_phdr[j];
                if (p.p_type != PT_LOAD) continue;
                const uint8_t* s = reinterpret_cast<const uint8_t*>(base + p.p_vaddr);
                for (size_t off = 0; off + sizeof(crcm::CrcMeta) <= p.p_filesz; off += 4) {
                    const crcm::CrcMeta* c = reinterpret_cast<const crcm::CrcMeta*>(s + off);
                    if (c->magic == crcm::kMagic && c->version == crcm::kVersion) {
                        if (!g_vmeta[i]) g_vmeta[i] = reinterpret_cast<uintptr_t>(c);
                    }
                }
            }
            // 再把可执行段切成"跳过 meta 64 字节"的片段（与 text_crc 的规则一致）
            for (int j = 0; j < info->dlpi_phnum; ++j) {
                const ElfW(Phdr)& p = info->dlpi_phdr[j];
                if (p.p_type != PT_LOAD || !(p.p_flags & PF_X)) continue;
                uintptr_t a = base + p.p_vaddr;
                size_t len = static_cast<size_t>(p.p_filesz);
                const uintptr_t meta = g_vmeta[i];
                if (meta >= a && meta + sizeof(crcm::CrcMeta) <= a + len) {
                    if (meta > a && g_vseg_n < 16) g_vseg[g_vseg_n++] = VSeg{a, (size_t)(meta - a), i};
                    const uintptr_t after = meta + sizeof(crcm::CrcMeta);
                    if (after < a + len && g_vseg_n < 16)
                        g_vseg[g_vseg_n++] = VSeg{after, (size_t)(a + len - after), i};
                } else if (g_vseg_n < 16) {
                    g_vseg[g_vseg_n++] = VSeg{a, len, i};
                }
            }
        }
        return 0;
    }, nullptr);
}

inline bool remote_read(int fd, uintptr_t addr, void* buf, size_t n) {
    return pread(fd, buf, n, static_cast<off_t>(addr)) == static_cast<ssize_t>(n);
}

// 0 正常 / 1 text 不符 / 2 meta 不符 / -1 读不了（dumpable 关了之类）
// 通用：拿 g_vseg/g_vmeta（fork 之前建好，父子手里是同一份）去校验**任意一个**对端进程。
// 子进程用它验父进程；父进程用它验子进程 —— 双向完整性，谁被单独改了都会被对方抓到。
inline int verify_peer_once(pid_t peer) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/mem", static_cast<int>(peer));
    const int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;

    uint32_t crc[crcm::kMods] = {0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu};
    uint8_t  buf[4096];
    for (int i = 0; i < g_vseg_n; ++i) {
        const VSeg& s = g_vseg[i];
        size_t off = 0;
        while (off < s.len) {
            size_t n = s.len - off;
            if (n > sizeof(buf)) n = sizeof(buf);
            if (!remote_read(fd, s.addr + off, buf, n)) { close(fd); return -1; }
            crc[s.mod] = crcm::crc32_raw(crc[s.mod], buf, n);
            off += n;
        }
    }

    for (int i = 0; i < crcm::kMods; ++i) {
        if (!g_vmeta[i]) continue;
        const crcm::CrcMeta* mine = reinterpret_cast<const crcm::CrcMeta*>(g_vmeta[i]);
        if (~crc[i] != mine->text_crc[i]) { close(fd); return 1; }
        // 父进程那份 meta 必须和子进程手里这份逐字节一致
        uint8_t other[sizeof(crcm::CrcMeta)];
        if (!remote_read(fd, g_vmeta[i], other, sizeof(other))) { close(fd); return -1; }
        if (memcmp(other, mine, sizeof(other)) != 0) { close(fd); return 2; }
    }
    close(fd);
    return 0;
}

inline char g_kill_path[256] = {0};

// Java 侧把 getFilesDir() 传进来最可靠（不用猜 /data/user/0/<pkg>/files 是否存在）
inline std::atomic<bool> g_path_from_java{false};

inline void set_kill_dir(const char* dir) {
    if (!dir || !*dir) return;
    snprintf(g_kill_path, sizeof(g_kill_path), "%s/last_wd_kill.txt", dir);
    g_path_from_java.store(true);
}

inline void resolve_kill_path() {
    if (g_path_from_java.load()) return;   // Java 已经给了，别覆盖
    char cmdbuf[256] = {0};
    FILE* f = fopen("/proc/self/cmdline", "re");
    if (!f) return;
    const size_t n = fread(cmdbuf, 1, sizeof(cmdbuf) - 1, f);
    fclose(f);
    if (n == 0) return;
    std::string pkg(cmdbuf);
    const size_t c = pkg.find(':');
    if (c != std::string::npos) pkg = pkg.substr(0, c);
    // 【关键】files 目录是懒创建的：App 没往 filesDir 写过东西时它根本不存在，
    // access(W_OK) 会失败 → 路径解析不出来 → 子进程不写、父进程不读（v15 就卡在这）。
    // 所以先 mkdir，不行再退回 cache，最后退回数据目录根。
    const char* roots[] = {"/data/user/0/", "/data/data/"};
    for (const char* r : roots) {
        const char* subdirs[] = {"/files", "/cache", ""};
        for (const char* sub : subdirs) {
            char dir[256];
            snprintf(dir, sizeof(dir), "%s%s%s", r, pkg.c_str(), sub);
            const int mk = mkdir(dir, 0700);      // 已存在会返回 -1/EEXIST，忽略
            (void)mk;
            if (access(dir, W_OK) == 0) {
                snprintf(g_kill_path, sizeof(g_kill_path), "%s/last_wd_kill.txt", dir);
                return;
            }
        }
    }
}

// 诊断用：路径 + 文件是否已存在
inline void kill_path_diag(char* out, size_t cap) {
    int exists = 0;
    if (g_kill_path[0]) {
        struct stat st;
        exists = (stat(g_kill_path, &st) == 0) ? 1 : 0;
    }
    snprintf(out, cap, "kill_path=%s exists=%d", g_kill_path[0] ? g_kill_path : "(空)", exists);
}

inline void append_dec(char* buf, size_t cap, size_t& n, unsigned long long v) {
    char tmp[24];
    int k = 0;
    if (v == 0) tmp[k++] = '0';
    while (v > 0 && k < 24) { tmp[k++] = static_cast<char>('0' + (v % 10)); v /= 10; }
    while (k > 0 && n + 1 < cap) buf[n++] = tmp[--k];
}

inline void append_str(char* buf, size_t cap, size_t& n, const char* s) {
    while (s && *s && n + 1 < cap) buf[n++] = *s++;
}

inline void write_kill_note(const char* reason, long long age,
                            unsigned seq, unsigned master, unsigned task, unsigned paused) {
    if (!g_kill_path[0]) return;
    char buf[192];
    size_t n = 0;
    append_str(buf, sizeof(buf), n, "reason=");
    append_str(buf, sizeof(buf), n, reason);
    append_str(buf, sizeof(buf), n, " stalled_ms=");
    append_dec(buf, sizeof(buf), n, (unsigned long long)(age < 0 ? 0 : age));
    append_str(buf, sizeof(buf), n, " seq=");
    append_dec(buf, sizeof(buf), n, seq);
    append_str(buf, sizeof(buf), n, " master_hb=");
    append_dec(buf, sizeof(buf), n, master);
    append_str(buf, sizeof(buf), n, " task_hb=");
    append_dec(buf, sizeof(buf), n, task);
    append_str(buf, sizeof(buf), n, " paused=");
    append_dec(buf, sizeof(buf), n, paused);
    append_str(buf, sizeof(buf), n, "\n");
    const int fd = open(g_kill_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd >= 0) {
        ssize_t w = write(fd, buf, n);
        (void)w;
        close(fd);
    }
}

inline long long now_ms() {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<long long>(ts.tv_sec) * 1000 + ts.tv_nsec / 1000000;
}

inline uint32_t calc_crc(const State* s) {
    return crcm::crc32_of(s, offsetof(State, crc));
}

// ── 子弹字段的跨进程校验（v28）──
// 每 250ms 一次：
//   ① 读共享页快照（seqlock，奇数=父进程正在写 → 本轮跳过）；
//   ② 用 /proc/<ppid>/mem 读父进程里 GcState + 两份镜像的**实际值**；
//   ③ 三处解码必须相同、且等于共享页里的 ammo，共享页 crc 必须正确；
//   ④ 不变式 ammo + since_reload == 100（射击 -1 / 填充归 100，没有第三种合法变化）。
// 连续两轮不满足才杀，避免读到瞬时态。
// 这里只验快照自洽，不能证明操作历史；game_core 另向独立弹药账本核对。
inline void check_ammo_once() {
    typedef void* (*PubFn)(void);
    static PubFn fn = nullptr;
    static bool tried = false;
    if (!tried) {
        tried = true;
        fn = reinterpret_cast<PubFn>(dlsym(RTLD_DEFAULT, "gc_ammo_pub"));
    }
    if (!fn) return;
    auto* p = reinterpret_cast<ammo::Pub*>(fn());
    if (!p || p->magic != ammo::kMagic || p->ver != ammo::kVer) return;

    const uint32_t s1 = p->seq;
    if (s1 == 0 || (s1 & 1u)) return;
    const uint32_t pub_ammo = p->ammo;
    const uint32_t pub_since = p->since_reload;
    const uint32_t pub_crc = p->crc;
    const uint64_t a0 = p->addr[0], a1 = p->addr[1], a2 = p->addr[2];
    __atomic_thread_fence(__ATOMIC_SEQ_CST);

    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/mem", static_cast<int>(getppid()));
    const int fd = open(path, O_RDONLY);
    if (fd < 0) return;                       // dumpable 关了：跳过（另有 text/meta 校验兜底）
    uint32_t st[6] = {0,0,0,0,0,0}, ma[2] = {0,0}, mb[2] = {0,0};
    const bool okr = remote_read(fd, static_cast<uintptr_t>(a0), st, sizeof(st)) &&
                     remote_read(fd, static_cast<uintptr_t>(a1), ma, sizeof(ma)) &&
                     remote_read(fd, static_cast<uintptr_t>(a2), mb, sizeof(mb));
    close(fd);
    if (!okr) return;
    if (p->seq != s1) return;                 // 期间父进程写过 → 本轮作废

    const uint32_t k1 = st[2], k2 = st[3];
    const uint32_t v0 = st[0] ^ k1;
    const bool st_ok = (st[1] == ~(v0 ^ k2)) && (st[4] == crcm::crc32_of(st, 16));
    const uint32_t va = ma[0] ^ (k1 ^ ammo::kSaltA);
    const uint32_t vb = ~mb[0] ^ (k2 ^ ammo::kSaltB);
    const bool ma_ok = (ma[1] == crcm::crc32_of(ma, 4));
    const bool mb_ok = (mb[1] == crcm::crc32_of(mb, 4));
    const bool crc_ok = (pub_crc == crcm::crc32_of(&p->magic, 16));

    const bool good = st_ok && ma_ok && mb_ok && crc_ok &&
                      v0 == pub_ammo && va == pub_ammo && vb == pub_ammo &&
                      pub_ammo <= ammo::kMax &&
                      (pub_ammo + pub_since) == ammo::kMax;

    static int strikes = 0;
    if (good) { strikes = 0; return; }
    if (++strikes < 2) return;
    write_kill_note("ammo", 0, static_cast<unsigned>(p->seq), 0, 0, 0);
    WD_LOGW("看门狗: 子弹字段跨进程校验失败 st=%d ma=%d mb=%d crc=%d pub=%u v0=%u va=%u vb=%u since=%u",
            (int)st_ok, (int)ma_ok, (int)mb_ok, (int)crc_ok,
            pub_ammo, v0, va, vb, pub_since);
    g_kills.fetch_add(1);
    child_kill_after(2, 3);
    _exit(0);
}

// 数值合理性：不仅核"变了要合理"，也核"没变也要合理"。
//   · ammo + since == 100 是游戏规则本身；
//   · 没填充（dr==0）：since 必须正好 +ds，ammo 必须正好 -ds；
//   · 有填充（dr>0）：since 不能超过窗口内射击数，base = shots - since 单调不减；
//   · 计数单调；单拍增量不超过 60（心跳 1s，游戏限速 30/s）。
// 每拍最多 12 枪（人手极限约 10/s），按经过时间缩放，丢拍也不会误伤。
constexpr uint32_t kShotsPerSec = 12;

inline bool ammo_rules(const State& s, State& prev, bool& first, long long elapsed_ms) {
    if (first) {
        first = false;
        if (s.ammo > 100 || s.since > 100 || s.ammo + s.since != 100) return false;
        if (s.reloads == 0 && s.shots != s.since) return false;   // 从没填充过：shots 必须等于 since
        if (s.clicks < s.shots || s.clicks - s.shots > 40) return false;
        prev = s;
        return true;
    }
    if (s.shots < prev.shots || s.reloads < prev.reloads || s.clicks < prev.clicks) return false;
    if (s.ammo > 100 || s.since > 100 || s.ammo + s.since != 100) return false;
    // 点击对账：每一枪都必须有一次真实点击垫底，且不能光点不打
    if (s.clicks < s.shots || s.clicks - s.shots > 40) return false;
    const uint32_t ds = s.shots - prev.shots;
    const uint32_t dr = s.reloads - prev.reloads;
    const long long secs = elapsed_ms / 1000 + 1;
    const uint32_t cap = static_cast<uint32_t>(kShotsPerSec * secs);
    if (ds > cap || dr > cap || (s.clicks - prev.clicks) > cap) return false;
    if (dr == 0) {
        // 没填充：射击几次，since 涨几次，ammo 掉几发 —— 一动不动也要对得上
        if (s.since != prev.since + ds) return false;
        if (s.ammo != prev.ammo - ds) return false;
    } else {
        if (s.since > ds) return false;
        if (s.shots - s.since < prev.shots - prev.since) return false;
    }
    prev = s;
    return true;
}

// 子进程主循环：只碰共享页 + 信号，不做内存分配。
// 读取用 seqlock（seq 奇数=正在写），避免"读到写了一半的状态"误杀父进程。
inline void child_loop() {
    long long last_seq_change = now_ms();
    uint32_t last_seq = g_st->seq;
    int warned = 0;
    for (;;) {
        struct timespec ts{0, 250 * 1000 * 1000};
        nanosleep(&ts, nullptr);

        const uint32_t s1 = g_st->seq;
        if (s1 & 1u) continue;                 // 父进程正在写，下一轮再看
        State snap;
        memcpy(&snap, g_st, sizeof(snap));
        if (g_st->seq != s1) continue;         // 期间被写过，重读

        if (snap.magic != kMagic || snap.ver != kVer) {
            write_kill_note("magic", 0, snap.seq, snap.master_hb, snap.task_hb, snap.paused);
            WD_LOGW("看门狗: 共享页魔数/版本被改，判定作弊");
            child_kill_after(2, 3);
            _exit(0);
        }
        if (snap.crc != calc_crc(&snap)) {
            write_kill_note("crc", 0, snap.seq, snap.master_hb, snap.task_hb, snap.paused);
            WD_LOGW("看门狗: 共享状态 CRC 不符（有人改了心跳数据），判定作弊");
            child_kill_after(2, 3);
            _exit(0);
        }

        g_st->child_hb++;

        // 父进程已经判定篡改：立刻补刀，不等它自己的冻结链
        if (snap.tamper) {
            write_kill_note("tamper", 0, snap.seq, snap.master_hb, snap.task_hb, snap.paused);
            WD_LOGW("看门狗: 父进程已判定篡改（tamper=1），补刀");
            g_kills.fetch_add(1);
            child_kill_after(2, 3);
            _exit(0);
        }

        // 数值合理性：每 250ms 用父进程心跳里带的原始计数核一次。
        // 不再"paused/丢拍就重新对齐"——恒等式和增量关系在恢复后照样成立。
        {
            static bool ammo_first = true;
            static State ammo_prev{};
            static long long ammo_prev_ms = 0;
            const long long t = now_ms();
            const long long elapsed = (ammo_prev_ms == 0) ? 1000 : (t - ammo_prev_ms);
            const uint32_t p_shots = ammo_prev.shots, p_reloads = ammo_prev.reloads;
            const uint32_t p_ammo = ammo_prev.ammo, p_since = ammo_prev.since;
            if (!ammo_rules(snap, ammo_prev, ammo_first, elapsed)) {
                write_kill_note("ammo_logic", 0, snap.seq, snap.master_hb, snap.task_hb, snap.paused);
                WD_LOGW("看门狗: 数值不合理 shots=%u reloads=%u ammo=%u since=%u clicks=%u"
                        "（上一拍 %u/%u/%u/%u）",
                        snap.shots, snap.reloads, snap.ammo, snap.since, snap.clicks,
                        p_shots, p_reloads, p_ammo, p_since);
                g_kills.fetch_add(1);
                child_kill_after(2, 3);
                _exit(0);
            }
            ammo_prev_ms = t;
        }

        // 子弹字段：每拍（250ms）比一次
        check_ammo_once();

        // 每 8 拍（~2s）校验一次父进程的 text 和 meta
        static int tick = 0;
        if (++tick >= 8) {
            tick = 0;
            const int vr = verify_peer_once(getppid());
            if (vr == 1 || vr == 2) {
                write_kill_note(vr == 1 ? "childcrc" : "childmeta",
                                0, snap.seq, snap.master_hb, snap.task_hb, snap.paused);
                WD_LOGW("看门狗: 父进程 %s 校验失败（vr=%d），判定作弊",
                        vr == 1 ? "text" : "meta", vr);
                g_kills.fetch_add(1);
                child_kill_after(2, 3);
                _exit(0);
            }
        }

        const long long now = now_ms();
        if (snap.seq != last_seq) {
            last_seq = snap.seq;
            last_seq_change = now;
            warned = 0;
            continue;
        }
        if (snap.paused) {          // 前后台门控：后台被系统冻结不算
            last_seq_change = now;
            continue;
        }
        const long long age = now - last_seq_change;
        if (age > 5000) {
            write_kill_note("stall", age, snap.seq, snap.master_hb, snap.task_hb, snap.paused);
            WD_LOGW("看门狗: 父进程心跳停了 %lldms（>5000），触发反作弊", age);
            g_kills.fetch_add(1);
            child_kill_after(2, 3);
            _exit(0);
        }
        if (age > 2000 && !warned) {
            warned = 1;
            g_high_risk.fetch_add(1);
            WD_LOGW("看门狗: 父进程心跳 %lldms 未更新（>2000），判高危", age);
        }
    }
}

// 建立共享页并 fork 看门狗。返回是否成功。
inline bool start() {
    if (g_st) return g_child > 0;
    void* p = mmap(nullptr, 4096, PROT_READ | PROT_WRITE,
                   MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) { WD_LOGW("共享页 mmap 失败 errno=%d", errno); return false; }
    g_st = static_cast<State*>(p);
    memset(g_st, 0, sizeof(State));
    g_st->magic = kMagic;
    g_st->ver = kVer;
    g_st->crc = calc_crc(g_st);
    prepare_verify();
    resolve_kill_path();
    (void)crcm::crc_table();      // 先把 CRC 表建好，子进程里不再触发静态初始化

    // Resolve this NEW callback in the parent (existing child checks below
    // still have their original dynamic-loader usage).
    typedef void (*CloseAuthorityFn)(void);
    void* game = dlopen("libgame_core.so", RTLD_NOW | RTLD_NOLOAD);
    if (!game) {
        char full[256];
        if (crcm::loaded_name("libgame_core.so", full, sizeof(full)))
            game = dlopen(full, RTLD_NOW | RTLD_NOLOAD);
    }
    const auto close_authority = game ? reinterpret_cast<CloseAuthorityFn>(
        dlsym(game, "gc_authority_close_in_child")) : nullptr;
    if (game) dlclose(game);
    if (!close_authority) {
        WD_LOGW("缺少独立弹药账本关闭接口，拒绝 fork 看门狗");
        return false;
    }
    const pid_t pid = fork();
    if (pid < 0) { WD_LOGW("看门狗 fork 失败 errno=%d", errno); g_st = nullptr; return false; }
    if (pid == 0) {
        close_authority();
        // 子进程：父进程死了就跟着退出，别留孤儿
        prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
        prctl(PR_SET_NAME, "ACWatchdog", 0, 0, 0);
        child_loop();
        _exit(0);
    }
    g_child = pid;
    WD_LOGI("看门狗已启动 pid=%d（2s 高危 / 5s 杀父）", (int)pid);
    return true;
}

// 父进程心跳：每 1s 调一次
inline void beat(uint32_t master_hb, uint32_t task_hb, int paused,
                 uint32_t shots, uint32_t reloads, uint32_t ammo, uint32_t since,
                 uint32_t clicks, uint32_t tamper) {
    if (!g_st) return;
    const uint32_t s = g_st->seq;
    g_st->seq = s + 1;                 // 奇数 = 正在写（seqlock）
    std::atomic_thread_fence(std::memory_order_seq_cst);
    g_st->master_hb = master_hb;
    g_st->task_hb = task_hb;
    g_st->paused = paused ? 1u : 0u;
    g_st->shots = shots;
    g_st->reloads = reloads;
    g_st->ammo = ammo;
    g_st->since = since;
    g_st->clicks = clicks;
    g_st->tamper = tamper;
    g_st->crc = calc_crc(g_st);
    std::atomic_thread_fence(std::memory_order_seq_cst);
    g_st->seq = s + 2;                 // 偶数 = 写完
}

inline int child_hb() { return g_st ? (int)g_st->child_hb : -1; }

inline void diag(char* out, size_t cap) {
    snprintf(out, cap, "wd=%s pid=%d child_hb=%d high_risk=%d kills=%d",
             g_st ? "on" : "off", (int)g_child, child_hb(),
             g_high_risk.load(), g_kills.load());
}

}  // namespace wd
