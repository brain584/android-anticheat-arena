// perf.h —— "时间对不上就报" 的粗阈值计时器
//
// 说清楚它能抓什么：inline hook 只加微秒级开销，靠耗时不现实。
// 耗时真正能抓到的是 ptrace 单步、重调试器、frida 这种 10~100 倍的拖慢。
// 所以判据故意松：以运行期**最小值**为基线，超过 20 倍、或单次超过 20ms 才记异常，
// 宁可漏也不要误报（误报一次就封号）。
#pragma once

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>

namespace perf {

enum {
    kShoot = 0,
    kGetAmmo,
    kReload,
    kDispatch,
    kCount
};

inline const char* name(int id) {
    static const char* const n[kCount] = {"shoot", "getAmmo", "reload", "dispatch"};
    return (id >= 0 && id < kCount) ? n[id] : "?";
}

inline std::atomic<uint64_t> g_min[kCount];
inline std::atomic<uint64_t> g_cnt[kCount];
inline std::atomic<uint64_t> g_bad[kCount];
inline std::atomic<uint64_t> g_last_bad_ns[kCount];
inline std::atomic<bool>     g_armed[kCount];

constexpr uint64_t kWarmup = 20;
constexpr uint64_t kAbsLimitNs = 20ull * 1000 * 1000;    // 单次 20ms
constexpr uint64_t kRatio = 20;

inline void sample(int id, uint64_t ns) {
    if (id < 0 || id >= kCount) return;
    const uint64_t c = g_cnt[id].fetch_add(1) + 1;
    // 首次采样要把基线从 0 改成 ns，否则 min 永远停在 0、判据失效
    uint64_t zero = 0;
    g_min[id].compare_exchange_strong(zero, ns);
    uint64_t mn = g_min[id].load(std::memory_order_relaxed);
    while (ns < mn && !g_min[id].compare_exchange_weak(mn, ns, std::memory_order_relaxed)) {}
    if (c < kWarmup) return;
    g_armed[id].store(true, std::memory_order_relaxed);
    const uint64_t base = g_min[id].load(std::memory_order_relaxed);
    if (base == 0) return;
    if (ns > base * kRatio || ns > kAbsLimitNs) {
        g_bad[id].fetch_add(1, std::memory_order_relaxed);
        g_last_bad_ns[id].store(ns, std::memory_order_relaxed);
    }
}

inline bool bad(int id) { return id >= 0 && id < kCount && g_bad[id].load() > 0; }

inline void diag(char* out, size_t cap) {
    char buf[64];
    size_t off = 0;
    for (int i = 0; i < kCount; ++i) {
        const int n = snprintf(buf, sizeof(buf), "%s=%llu/%llu ", name(i),
                               (unsigned long long)g_min[i].load(),
                               (unsigned long long)g_bad[i].load());
        if (off + (size_t)n + 1 >= cap) break;
        memcpy(out + off, buf, (size_t)n);
        off += (size_t)n;
    }
    if (cap) out[off < cap ? off : cap - 1] = 0;
}

}  // namespace perf
