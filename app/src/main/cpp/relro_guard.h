// relro_guard.h —— PT_GNU_RELRO 段基线守卫（抓 data-only 注入 / GOT 劫持）
//
// 为什么需要它：text_crc 只覆盖 PF_X（代码），file_crc 读的是文件。
// 而 GOT 劫持式注入改的是 **GOT 里的函数指针** —— 不新增映射、不动代码，
// CRC 一律通过，maps 也看不出异常。这是本项目唯一能确定性抓到它的检测面。
//
// 为什么可以整段比对：三个库都是 BIND_NOW（full RELRO，readelf -d 可验），
// 加载完成后 .got / .got.plt / .data.rel.ro / .init_array 都不会再被写。
// 所以启动后拍一次快照，之后逐字节比；改动只能来自外部。
//
// 两条判据：
//   1) 内容变了（memcmp）—— 有人把某个 GOT 槽改指向别处
//   2) 这一段在 /proc/self/maps 里变成可写 —— 说明有人在 mprotect，通常是
//      "先改成可写、改完再改回来"这种手法的中间态
#pragma once

#include <android/log.h>
#include <link.h>
#include <stdio.h>
#include <string.h>

#include <atomic>
#include <cstdint>
#include <vector>

#include "crc_engine.h"

#define RELRO_TAG "RelroGuard"
#define RELRO_LOGW(...) __android_log_print(ANDROID_LOG_WARN, RELRO_TAG, __VA_ARGS__)

namespace relro {

struct ModInfo {
    void* base;
    const ElfW(Phdr)* ph;
    int n;
    char name[64];
};

struct Snap {
    uintptr_t addr;
    size_t len;
    std::vector<uint8_t> bytes;
    bool taken;
};

inline ModInfo g_mods[crcm::kMods];
inline Snap    g_snap[crcm::kMods];
inline int     g_found = 0;
inline std::atomic<int> g_state{0};
inline std::atomic<int> g_bad{0};
inline char g_last_detail[160] = "?";
inline const char* detail_text() { return g_last_detail; }

inline int collect() {
    g_found = 0;
    for (int i = 0; i < crcm::kMods; ++i) {
        g_mods[i].base = nullptr;
        g_mods[i].ph = nullptr;
        g_mods[i].n = 0;
        g_snap[i].taken = false;
    }
    dl_iterate_phdr([](struct dl_phdr_info* info, size_t, void*) -> int {
        const char* nm = info->dlpi_name;
        if (!nm || !*nm) return 0;
        for (int i = 0; i < crcm::kMods; ++i) {
            if (!strstr(nm, crcm::mod_name(i))) continue;
            g_mods[i].base = reinterpret_cast<void*>(info->dlpi_addr);
            g_mods[i].ph = info->dlpi_phdr;
            g_mods[i].n = static_cast<int>(info->dlpi_phnum);
            snprintf(g_mods[i].name, sizeof(g_mods[i].name), "%s", crcm::mod_name(i));
            ++g_found;
        }
        return 0;
    }, nullptr);
    return g_found;
}

inline bool relro_range(const ModInfo& m, uintptr_t* addr, size_t* len) {
    if (!m.base || !m.ph) return false;
    for (int i = 0; i < m.n; ++i) {
        const ElfW(Phdr)& p = m.ph[i];
        if (p.p_type != PT_GNU_RELRO) continue;
        *addr = reinterpret_cast<uintptr_t>(m.base) + p.p_vaddr;
        *len = static_cast<size_t>(p.p_memsz);
        return true;
    }
    return false;
}

struct MapInfo {
    uintptr_t start = 0;
    uintptr_t end = 0;
    bool writable = false;
    bool found = false;
};

// 取地址所在映射的起止与可写位。
// 必须拿 end：PT_GNU_RELRO 的 p_memsz 可能跨到文件尾之后（bss/对齐填充），
// 那段在宿主上读会 SIGBUS，所以快照要按映射边界裁一下。
inline MapInfo map_info(uintptr_t addr) {
    MapInfo mi;
    FILE* f = fopen("/proc/self/maps", "re");
    if (!f) return mi;
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        unsigned long long s = 0, e = 0;
        char perm[8] = {0};
        if (sscanf(line, "%llx-%llx %7s", &s, &e, perm) != 3) continue;
        if (addr >= s && addr < e) {
            mi.start = s;
            mi.end = e;
            mi.writable = (perm[1] == 'w');
            mi.found = true;
            break;
        }
    }
    fclose(f);
    return mi;
}

// 拍快照。返回拍到的段数。
inline int arm() {
    if (g_state.load()) return g_found;
    collect();
    int taken = 0;
    for (int i = 0; i < crcm::kMods; ++i) {
        uintptr_t a = 0;
        size_t l = 0;
        if (!relro_range(g_mods[i], &a, &l) || l == 0) continue;
        const MapInfo mi = map_info(a);
        if (mi.found && mi.end > a && mi.end - a < l) l = mi.end - a;   // 别越界读
        g_snap[i].addr = a;
        g_snap[i].len = l;
        g_snap[i].bytes.assign(reinterpret_cast<const uint8_t*>(a),
                               reinterpret_cast<const uint8_t*>(a) + l);
        g_snap[i].taken = true;
        ++taken;
    }
    g_state.store(1);
    return taken;
}

// 0 正常 / 1 内容被改 / 2 权限变成可写 / -1 未上膛
inline int poll() {
    if (!g_state.load()) return -1;
    for (int i = 0; i < crcm::kMods; ++i) {
        if (!g_snap[i].taken) continue;
        if (map_info(g_snap[i].addr).writable) {
            snprintf(g_last_detail, sizeof(g_last_detail), "%s 段可写 @%#lx",
                     g_mods[i].name, (unsigned long)g_snap[i].addr);
            // 正常情况下这段被 loader mprotect 成只读；变成可写基本只有一种原因
            g_bad.fetch_add(1);
            return 2;
        }
        if (memcmp(reinterpret_cast<const void*>(g_snap[i].addr),
                   g_snap[i].bytes.data(), g_snap[i].len) != 0) {
            snprintf(g_last_detail, sizeof(g_last_detail), "%s 内容被改 @%#lx",
                     g_mods[i].name, (unsigned long)g_snap[i].addr);
            g_bad.fetch_add(1);
            return 1;
        }
    }
    return 0;
}

inline void diag(char* out, size_t cap) {
    size_t total = 0;
    for (int i = 0; i < crcm::kMods; ++i)
        if (g_snap[i].taken) total += g_snap[i].len;
    snprintf(out, cap, "relro=%s segs=%d bytes=%zu bad=%d",
             g_state.load() ? "on" : "off", g_found, total, g_bad.load());
}

}  // namespace relro
