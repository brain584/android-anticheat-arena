// page_canary.h —— 缺页诱饵（检测"有人读了本进程内存"）
//
// 读内存只有两条路：/proc/pid/mem 和 process_vm_readv，两者遇到不在内存的页都会
// 触发缺页并把页装进来。所以：准备一段本进程永不访问的诱饵 → 把页全部丢掉
// （MADV_DONTNEED，PTE 不存在）→ 轮询 mincore，谁把它读成 resident，就是谁在扫内存。
//
// 它**检测**搜索，不**阻止**搜索。让人搜不到真值是 game_core 里编码存储的活。
//
// 两种承载（arm() 里自检决定）：
//   0 anon  —— 独立匿名页，GG 全量扫描会命中
//   1 file  —— private 文件映射 + fadvise 逐出页缓存，读缺页必须从盘上装真页
// 另外可以 register_extra() 挂"库内诱饵页"（game_core 的 .gcdecoy），
// 让按模块搜索的工具也必然命中。
#pragma once

#include <android/log.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include <atomic>
#include <mutex>
#include <string>
#include <vector>

#define PCAN_TAG "PageCanary"
#define PCAN_LOGI(...) __android_log_print(ANDROID_LOG_INFO, PCAN_TAG, __VA_ARGS__)
#define PCAN_LOGW(...) __android_log_print(ANDROID_LOG_WARN, PCAN_TAG, __VA_ARGS__)

namespace pcanary {

constexpr size_t kPage  = 4096;
constexpr int    kPages = 16;
constexpr size_t kBytes = kPage * kPages;

struct Region {
    unsigned char* p;
    size_t len;
    const char* tag;
};

inline std::vector<Region> g_regions;
inline int            g_mode = -1;      // 0 anon / 1 file / -1 不可用
inline int            g_fd = -1;
inline std::string    g_path;
inline std::atomic<bool> g_ready{false};
inline std::atomic<int>  g_hits{0};
inline std::atomic<int>  g_first{-1};
inline std::atomic<int>  g_selftest{0}; // 0 未做 / 1 通过 / 2 失败
inline std::mutex        g_mu;

inline const char* mode_name() {
    return g_mode == 0 ? "anon" : (g_mode == 1 ? "file" : "unavailable");
}

inline void fill_decoys(unsigned char* p, size_t n) {
    uint32_t* u = reinterpret_cast<uint32_t*>(p);
    for (size_t i = 0; i < n / 4; ++i) {
        switch (i & 3) {
            case 0: u[i] = 100u - static_cast<uint32_t>((i / 4) % 20); break;
            case 1: u[i] = 1000u + static_cast<uint32_t>(i);           break;
            case 2: u[i] = 0x44556677u;                                break;
            default: u[i] = 0x3F800000u;                               break;
        }
    }
}

// 返回第一个 resident 页号；全非 resident 返回 -1；mincore 失败返回 -2
inline int first_resident(const unsigned char* addr, size_t len) {
    if (!addr || len == 0 || len % kPage != 0) return -2;
    unsigned char vec[64];
    const size_t pages = len / kPage;
    if (pages > sizeof(vec)) return -2;
    memset(vec, 0, sizeof(vec));
    if (mincore(const_cast<unsigned char*>(addr), len, vec) != 0) return -2;
    for (size_t i = 0; i < pages; ++i)
        if (vec[i] & 1) return static_cast<int>(i);
    return -1;
}

inline bool try_anon() {
    void* p = mmap(nullptr, kBytes, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return false;
    unsigned char* b = static_cast<unsigned char*>(p);
    fill_decoys(b, kBytes);
    if (madvise(b, kBytes, MADV_DONTNEED) != 0) { munmap(b, kBytes); return false; }
    if (first_resident(b, kBytes) != -1) { munmap(b, kBytes); return false; }

    volatile unsigned char v = b[0];            // 自检：自己读一字节
    (void)v;
    const int hit = first_resident(b, kBytes);
    madvise(b, kPage, MADV_DONTNEED);           // 自检页重新丢掉
    if (hit != 0) { munmap(b, kBytes); return false; }
    if (first_resident(b, kBytes) != -1) { munmap(b, kBytes); return false; }

    g_regions.push_back(Region{b, kBytes, "anon"});
    g_mode = 0;
    return true;
}

inline std::string cache_dir() {
    char buf[256] = {0};
    FILE* f = fopen("/proc/self/cmdline", "re");
    if (!f) return std::string();
    const size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    if (n == 0) return std::string();
    std::string pkg(buf);
    const size_t c = pkg.find(':');
    if (c != std::string::npos) pkg = pkg.substr(0, c);
    const char* roots[] = {"/data/user/0/", "/data/data/"};
    for (const char* r : roots) {
        const std::string d = std::string(r) + pkg + "/cache";
        if (access(d.c_str(), W_OK) == 0) return d;
    }
    return std::string();
}

inline bool try_file() {
    const std::string dir = cache_dir();
    if (dir.empty()) return false;
    const std::string path = dir + "/.pcanary";
    const int fd = open(path.c_str(), O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return false;
    if (ftruncate(fd, static_cast<off_t>(kBytes)) != 0) { close(fd); return false; }
    unsigned char* tmp = static_cast<unsigned char*>(
            mmap(nullptr, kBytes, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0));
    if (tmp == MAP_FAILED) { close(fd); return false; }
    fill_decoys(tmp, kBytes);
    msync(tmp, kBytes, MS_SYNC);
    munmap(tmp, kBytes);
    fsync(fd);
    posix_fadvise(fd, 0, static_cast<off_t>(kBytes), POSIX_FADV_DONTNEED);

    void* p = mmap(nullptr, kBytes, PROT_READ, MAP_PRIVATE, fd, 0);
    if (p == MAP_FAILED) { close(fd); return false; }
    unsigned char* b = static_cast<unsigned char*>(p);
    madvise(b, kBytes, MADV_DONTNEED);
    if (first_resident(b, kBytes) != -1) { munmap(b, kBytes); close(fd); return false; }

    volatile unsigned char v = b[0];
    (void)v;
    const int hit = first_resident(b, kBytes);
    madvise(b, kPage, MADV_DONTNEED);
    if (hit != 0) { munmap(b, kBytes); close(fd); return false; }
    if (first_resident(b, kBytes) != -1) { munmap(b, kBytes); close(fd); return false; }

    g_regions.push_back(Region{b, kBytes, "file"});
    g_fd = fd;
    g_path = path;
    g_mode = 1;
    return true;
}

// 上膛。可以重复调用；返回是否至少有一块可用。
inline bool arm() {
    std::lock_guard<std::mutex> lk(g_mu);
    if (g_ready.load()) return true;
    if (try_anon() || try_file()) {
        g_ready.store(true);
        g_selftest.store(1);
        PCAN_LOGI("缺页诱饵已上膛(%s): %d 页 @ %p", mode_name(), kPages, g_regions[0].p);
        return true;
    }
    g_selftest.store(2);
    PCAN_LOGW("缺页诱饵自检失败（anon/file 都不可用），本检测面关闭");
    return false;
}

// 挂一块外部诱饵页（game_core 的 .gcdecoy）。要求页对齐、未被别的变量共用。
inline bool register_extra(void* addr, size_t len, const char* tag) {
    std::lock_guard<std::mutex> lk(g_mu);
    if (!addr || len < kPage || (reinterpret_cast<uintptr_t>(addr) & (kPage - 1)) != 0) {
        PCAN_LOGW("额外诱饵 %s 不满足页对齐，忽略", tag ? tag : "?");
        return false;
    }
    len = (len / kPage) * kPage;
    if (madvise(addr, len, MADV_DONTNEED) != 0) {
        PCAN_LOGW("额外诱饵 %s madvise 失败 errno=%d", tag ? tag : "?", errno);
        return false;
    }
    if (first_resident(static_cast<unsigned char*>(addr), len) != -1) {
        PCAN_LOGW("额外诱饵 %s 上膛后仍 resident，忽略", tag ? tag : "?");
        return false;
    }
    g_regions.push_back(Region{static_cast<unsigned char*>(addr), len, tag ? tag : "extra"});
    PCAN_LOGI("额外诱饵已挂载: %s @ %p (%zu 字节)", tag ? tag : "?", addr, len);
    return true;
}

// 轮询：返回命中的区块下标（>=0）；-1 无命中；-2 不可用
inline int poll() {
    if (!g_ready.load()) return -2;
    for (size_t i = 0; i < g_regions.size(); ++i) {
        const Region& r = g_regions[i];
        const int pg = first_resident(r.p, r.len);
        if (pg >= 0) {
            g_hits.fetch_add(1);
            int expect = -1;
            g_first.compare_exchange_strong(expect, static_cast<int>(i));
            PCAN_LOGW("!! 缺页诱饵命中: 区块 %zu(%s) 第 %d 页被读 —— 有人扫描了本进程内存",
                      i, r.tag, pg);
            return static_cast<int>(i);
        }
    }
    return -1;
}

inline void diag(char* out, size_t cap) {
    snprintf(out, cap, "canary=%s selftest=%d blocks=%zu hits=%d",
             mode_name(), g_selftest.load(), g_regions.size(), g_hits.load());
}

}  // namespace pcanary
