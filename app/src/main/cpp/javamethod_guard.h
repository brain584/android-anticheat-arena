// javamethod_guard.h —— 抓 ART 层的 Java 方法 hook（LSPlant 那一类）
//
// 为什么必须做这一层：LSPlant 只改堆里的 ArtMethod（把 entry 指向它自己的
// trampoline），不动 dex、不动 .text、不动 GOT —— 文件 CRC、RELRO 基线、
// Java 回传一致性全都看不见它。
//
// 判据只有一条（**不依赖 ArtMethod 的字段偏移**，避免 ART 版本差异误报）：
//   ArtMethod 里所有"指向可执行内存"的 8 字节槽，必须落在 ART 自己的代码区
//   （libart.so / [anon:dalvik*] / /dalvik-cache/ / /oat/ / memfd:jit）。
//   落在别处（LSPlant 的 anon exec 页、注入器的 .so）→ 判 hook。
//   只比"区域类别"不比地址：解释器 → JIT 是合法迁移，类别还是 ART 的。
//
// 两个稳定性措施（v6 打开就挂的教训）：
//   1) 扫之前先确认 ArtMethod 所在映射，按映射边界裁剪读取长度 —— 不越界读
//   2) 连续 3 次命中才上报；前 10 轮把看到的指针/区域打到 logcat，便于定位
//
// 只挂 non-native 的 Java 方法：native 方法的 data_ 本来就是它的函数指针。
#pragma once

#include <android/log.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>

#include <atomic>
#include <cstdint>

#define JMG_TAG "JavaMethodGuard"
#define JMG_LOGW(...) __android_log_print(ANDROID_LOG_WARN, JMG_TAG, __VA_ARGS__)
#define JMG_LOGI(...) __android_log_print(ANDROID_LOG_INFO, JMG_TAG, __VA_ARGS__)

namespace jmg {

constexpr int kMax = 8;

struct Watch {
    void* am;          // ArtMethod*（== jmethodID）
    char  tag[32];
    bool  used;
};

inline Watch g_w[kMax];
inline int   g_n = 0;
inline int   g_hits[kMax] = {0};
inline std::atomic<int> g_bad{0};
inline std::atomic<int> g_polls{0};
inline char  g_last[192] = "尚未检查";

struct Region {
    bool found = false;
    bool exec = false;
    bool allowed = false;
    char name[80] = {0};
};

inline bool region_allowed(const char* name) {
    if (!name || !*name) return false;                    // 无名 exec（匿名 mmap）= 不允许
    if (strstr(name, "libart.so")) return true;
    // 实测名字是 "[anon_shmem:dalvik-jit-code-cache]"，认 "dalvik" 子串最稳
    if (strstr(name, "dalvik")) return true;
    if (strstr(name, "jit-code-cache")) return true;
    if (strstr(name, "/dalvik-cache/")) return true;      // AOT
    if (strstr(name, "/oat/")) return true;               // AOT odex/vdex
    if (strstr(name, "memfd:jit")) return true;
    return false;
}

// 解析一行 maps 的 path 字段（第 6 段）
inline void maps_path(const char* line, char* out, size_t cap) {
    const char* q = line;
    int fields = 0;
    while (*q && fields < 5) {
        while (*q && *q != ' ') ++q;
        while (*q == ' ') ++q;
        ++fields;
    }
    size_t len = strcspn(q, "\r\n");
    if (len >= cap) len = cap - 1;
    memcpy(out, q, len);
    out[len] = 0;
}

inline Region classify(uintptr_t p) {
    Region r;
    FILE* f = fopen("/proc/self/maps", "re");
    if (!f) return r;
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        unsigned long long s = 0, e = 0;
        char perm[8] = {0};
        if (sscanf(line, "%llx-%llx %7s", &s, &e, perm) != 3) continue;
        if (p < s || p >= e) continue;
        r.found = true;
        r.exec = (perm[2] == 'x');
        maps_path(line, r.name, sizeof(r.name));
        r.allowed = region_allowed(r.name);
        break;
    }
    fclose(f);
    return r;
}

// 取地址所在映射的起止（用于裁剪读取长度，避免越界）
inline bool range_of(uintptr_t p, uintptr_t* start, uintptr_t* end, int* perm_r) {
    FILE* f = fopen("/proc/self/maps", "re");
    if (!f) return false;
    char line[512];
    bool ok = false;
    while (fgets(line, sizeof(line), f)) {
        unsigned long long s = 0, e = 0;
        char perm[8] = {0};
        if (sscanf(line, "%llx-%llx %7s", &s, &e, perm) != 3) continue;
        if (p < s || p >= e) continue;
        *start = s;
        *end = e;
        if (perm_r) *perm_r = (perm[0] == 'r') ? 1 : 0;
        ok = true;
        break;
    }
    fclose(f);
    return ok;
}

inline bool add(void* am, const char* tag) {
    if (!am || g_n >= kMax) return false;
    g_w[g_n].am = am;
    snprintf(g_w[g_n].tag, sizeof(g_w[g_n].tag), "%s", tag ? tag : "?");
    g_w[g_n].used = true;
    ++g_n;
    return true;
}

// 0 正常 / 1 有指针跑出 ART 代码区（连续 3 次才上报）
inline int poll() {
    const int round = g_polls.fetch_add(1) + 1;
    const bool verbose = (round <= 10);
    for (int i = 0; i < g_n; ++i) {
        if (!g_w[i].used) continue;
        const uintptr_t am = reinterpret_cast<uintptr_t>(g_w[i].am);

        uintptr_t ms = 0, me = 0;
        int readable = 0;
        if (!range_of(am, &ms, &me, &readable) || !readable) {
            // ArtMethod 本身都读不了：不判，只记一次
            if (verbose) JMG_LOGI("%s: ArtMethod %p 不在可读映射里，跳过", g_w[i].tag, g_w[i].am);
            g_hits[i] = 0;
            continue;
        }
        const size_t avail = static_cast<size_t>(me - am);
        const size_t scan = (avail < 64 ? avail : 64) & ~static_cast<size_t>(7);

        const uint8_t* base = reinterpret_cast<const uint8_t*>(am);
        bool bad = false;
        char why[160] = {0};
        for (size_t off = 0; off + 8 <= scan; off += 8) {
            uint64_t v = 0;
            memcpy(&v, base + off, 8);
            if (v < 0x10000ull || v > 0x0000FFFFFFFFFFFFull) continue;
            const Region r = classify(static_cast<uintptr_t>(v));
            if (!r.found || !r.exec) continue;
            if (verbose) {
                JMG_LOGI("%s: +%zu -> %#llx [%s]%s", g_w[i].tag, off,
                         (unsigned long long)v, r.name, r.allowed ? "" : "  <-- 非 ART 区域");
            }
            if (!r.allowed) {
                bad = true;
                snprintf(why, sizeof(why), "%s: +%zu -> %s", g_w[i].tag, off, r.name);
                break;
            }
        }

        if (bad) {
            snprintf(g_last, sizeof(g_last), "%s", why);
            if (++g_hits[i] >= 3) {          // 连续 3 次（1.5s）才定性，抖一下不算
                JMG_LOGW("!! Java 方法 %s 的 entry 指向非 ART 代码区: %s", g_w[i].tag, why);
                g_bad.fetch_add(1);
                return 1;
            }
        } else {
            g_hits[i] = 0;
        }
    }
    return 0;
}

inline const char* last() { return g_last; }

inline void diag(char* out, size_t cap) {
    snprintf(out, cap, "javamethods=%d polls=%d bad=%d last=%s",
             g_n, g_polls.load(), g_bad.load(), g_last);
}

}  // namespace jmg
