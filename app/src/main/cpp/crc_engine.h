// crc_engine.h —— 三个 native 库共用的完整性校验引擎（header-only）
//
// 设计（与 tools/crcmeta_patch.py 严格对应，改这里必须同步改脚本）：
//   1) 每个库在 .crcmeta 段里放一份 64 字节的 CrcMeta。源码里除 magic/version 外全是 0，
//      真实数值由 tools/crcmeta_patch.py 在 strip 之后补写进 .so 文件。
//      所以「源码常量」不是期望值，期望值在文件里 —— 这是本方案不 TOFU 的关键。
//   2) 三份 CrcMeta 必须逐字节相同（互校）。任何一份不同 = 有库被单点篡改。
//   3) text_crc[i] 覆盖库 i 的 PT_LOAD(PF_X) 段。文件字节与内存字节在这里完全相同
//      （.text 没有重定位），所以一个常量可以同时用来比内存和比文件。
//   4) file_crc[i] 覆盖 [0, file_size) 但【跳过 .crcmeta 那 64 字节】；否则补写常量
//      会改变自己的 CRC，构建时死循环。file_size 也参与比对，防截断/追加。
//   5) anon_crc 覆盖 CrcMeta[0,44)。运行期把这份 meta 复制到匿名页、校验后 mprotect 只读，
//      用来发现「三份 .crcmeta 一起被改」这种绕过常量校验的手法。
//
// 已知天花板（不是 bug，是所有自校验方案的共同上限）：把三个库的校验函数、三份 meta、
// 匿名页内容、比对分支同时改掉，就抓不到。互校的收益是把单点 patch 的成本抬到「多处同时改」。
#pragma once

#include <android/log.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include <atomic>
#include <mutex>
#include <vector>

#ifndef ElfW
#if defined(__LP64__)
#define ElfW(type) Elf64_##type
#else
#define ElfW(type) Elf32_##type
#endif
#endif

#define CRCM_TAG "CrcEngine"
#define CRCM_LOGI(...) __android_log_print(ANDROID_LOG_INFO, CRCM_TAG, __VA_ARGS__)
#define CRCM_LOGW(...) __android_log_print(ANDROID_LOG_WARN, CRCM_TAG, __VA_ARGS__)

namespace crcm {

constexpr uint32_t kMagic     = 0x4352434Du;   // 'CRCM'
constexpr uint32_t kVersion   = 1u;
constexpr int      kMods      = 3;
constexpr size_t   kMetaSize  = 64;
constexpr size_t   kAnonCover = 44;            // anon_crc 覆盖 [0,44)

// 模块顺序是构建脚本与运行期的契约，不能改。
inline const char* mod_name(int i) {
    static const char* const n[kMods] = {
        "libanticheat_detector.so",   // 0
        "libcrc_checker.so",          // 1
        "libgame_core.so",            // 2
    };
    return (i >= 0 && i < kMods) ? n[i] : "?";
}

struct CrcMeta {
    uint32_t magic;              //  0
    uint32_t version;            //  4
    uint32_t text_crc[kMods];    //  8
    uint32_t file_crc[kMods];    // 20
    uint32_t file_size[kMods];   // 32
    uint32_t anon_crc;           // 44  （CRC32 over [0,44)）
    uint32_t reserved[4];        // 48
};
static_assert(sizeof(CrcMeta) == kMetaSize, "CrcMeta 必须是 64 字节，构建脚本按此布局补写");

// ── CRC32 / IEEE 802.3，与 Python zlib.crc32 完全一致 ──
inline const uint32_t* crc_table() {
    static uint32_t tab[256];
    static std::atomic<int> ready{0};
    if (ready.load(std::memory_order_acquire) != 2) {
        for (uint32_t i = 0; i < 256; ++i) {
            uint32_t c = i;
            for (int k = 0; k < 8; ++k) c = (c & 1u) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
            tab[i] = c;
        }
        ready.store(2, std::memory_order_release);
    }
    return tab;
}

inline uint32_t crc32_raw(uint32_t crc, const void* p, size_t n) {
    const uint32_t* t = crc_table();
    const uint8_t* b = static_cast<const uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) crc = t[(crc ^ b[i]) & 0xFFu] ^ (crc >> 8);
    return crc;
}

inline uint32_t crc32_of(const void* p, size_t n) { return ~crc32_raw(0xFFFFFFFFu, p, n); }

// ── 模块视图：dl_iterate_phdr 拿 base/phdr，再在只读段里按 magic 找 meta ──
struct ModView {
    int idx = -1;
    void* base = nullptr;
    const ElfW(Phdr)* ph = nullptr;
    int phnum = 0;
    const CrcMeta* meta = nullptr;
    char path[256] = {0};        // APK 路径（用于读文件字节）
};

inline int collect(ModView v[kMods]) {
    dl_iterate_phdr([](struct dl_phdr_info* info, size_t, void* data) -> int {
        ModView* v = static_cast<ModView*>(data);
        const char* nm = info->dlpi_name;
        if (!nm || !*nm) return 0;
        for (int i = 0; i < kMods; ++i) {
            if (!strstr(nm, mod_name(i))) continue;
            v[i].idx   = i;
            v[i].base  = reinterpret_cast<void*>(info->dlpi_addr);
            v[i].ph    = info->dlpi_phdr;
            v[i].phnum = static_cast<int>(info->dlpi_phnum);
            // unpackaged 的库名字是 "<apk>!/lib/<abi>/libx.so"，切出 APK 路径
            const char* bang = strstr(nm, "!/");
            const size_t n = bang ? static_cast<size_t>(bang - nm) : strlen(nm);
            snprintf(v[i].path, sizeof(v[i].path), "%.*s", static_cast<int>(n), nm);
        }
        return 0;
    }, v);

    int found = 0;
    for (int i = 0; i < kMods; ++i) if (v[i].idx >= 0) ++found;
    return found;
}

// 取某个已加载模块的完整 dlpi_name（dlopen 相对名失败时用它兜底）。
// Android 上 unpackaged 的库名字是 "<apk>!/lib/<abi>/libx.so"，按这个名字
// dlopen 一定能拿到 handle，而按 soname 不一定（取决于命名空间搜索路径）。
inline bool loaded_name(const char* soname, char* out, size_t cap) {
    struct Ctx { const char* key; char* out; size_t cap; bool hit; };
    Ctx c{soname, out, cap, false};
    dl_iterate_phdr([](struct dl_phdr_info* info, size_t, void* data) -> int {
        Ctx* c = static_cast<Ctx*>(data);
        if (info->dlpi_name && strstr(info->dlpi_name, c->key)) {
            snprintf(c->out, c->cap, "%s", info->dlpi_name);
            c->hit = true;
            return 1;                       // 找到就停
        }
        return 0;
    }, &c);
    return c.hit;
}

inline const CrcMeta* scan_meta(const ModView& m) {
    // 所有 PT_LOAD 都要扫：.crcmeta 落在哪个段取决于链接器布局。
    // NDK 默认把 R 和 RX 合成一个段（实测：.rodata/.crcmeta/.text 同段），
    // 所以这里不能跳过可执行段。
    for (int i = 0; i < m.phnum; ++i) {
        const ElfW(Phdr)& p = m.ph[i];
        if (p.p_type != PT_LOAD) continue;
        const uint8_t* s = static_cast<const uint8_t*>(m.base) + p.p_vaddr;
        const size_t n = static_cast<size_t>(p.p_filesz);
        for (size_t off = 0; off + kMetaSize <= n; off += 4) {
            const CrcMeta* c = reinterpret_cast<const CrcMeta*>(s + off);
            if (c->magic == kMagic && c->version == kVersion) return c;
        }
    }
    return nullptr;
}

// 可执行段的 CRC。若 .crcmeta 恰好落在可执行段里（NDK 默认布局就是这样），
// 把这 64 字节从覆盖范围里跳掉——否则常量一补写就把自己的 CRC 改了（自指）。
// 跳掉的 64 字节由三份互校 + 匿名段 CRC 守，不是无保护区域。
inline bool text_crc(const ModView& m, uint32_t* out) {
    const uint64_t skip = reinterpret_cast<uint64_t>(m.meta);
    uint32_t crc = 0xFFFFFFFFu;
    bool any = false;
    for (int i = 0; i < m.phnum; ++i) {
        const ElfW(Phdr)& p = m.ph[i];
        if (p.p_type != PT_LOAD || !(p.p_flags & PF_X)) continue;
        const uint64_t a = reinterpret_cast<uint64_t>(m.base) + p.p_vaddr;
        const uint64_t n = p.p_filesz;
        if (m.meta && skip >= a && skip + kMetaSize <= a + n) {
            crc = crc32_raw(crc, reinterpret_cast<const uint8_t*>(a),
                            static_cast<size_t>(skip - a));
            crc = crc32_raw(crc, reinterpret_cast<const uint8_t*>(skip + kMetaSize),
                            static_cast<size_t>(a + n - (skip + kMetaSize)));
        } else {
            crc = crc32_raw(crc, reinterpret_cast<const uint8_t*>(a), static_cast<size_t>(n));
        }
        any = true;
    }
    if (!any) return false;
    *out = ~crc;
    return true;
}

// ── /proc/self/maps：把内存地址换算成"文件里的绝对偏移" ──
// 为什么需要它：extractNativeLibs=false 时库是**从 base.apk 里映射**的，
// dlpi_name 形如 "<apk>!/lib/arm64-v8a/libx.so"。这时 .so 的 p_offset 并不等于
// 它在 APK 文件里的偏移，必须加上 entry 的 data offset；而这个 offset 可以直接
// 从 maps 的 offset 字段反推，不需要解析 zip 中央目录。
struct MapEnt {
    uint64_t start;
    uint64_t end;
    uint64_t off;
};

// 【为什么用 vector 而不是定长数组】本靶场实测 maps 有 4700+ 行，
// 定长 768 会把靠后的映射截掉 → 找不到自己的库 → 误报。宁可每次读一遍。
inline void read_maps(std::vector<MapEnt>& out) {
    out.clear();
    FILE* f = fopen("/proc/self/maps", "re");
    if (!f) return;
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        unsigned long long s = 0, e = 0, o = 0;
        char perm[8] = {0};
        if (sscanf(line, "%llx-%llx %7s %llx", &s, &e, perm, &o) != 4) continue;
        out.push_back(MapEnt{s, e, o});
    }
    fclose(f);
}

inline bool abs_file_off(uint64_t addr, const std::vector<MapEnt>& maps, uint64_t* out) {
    for (const MapEnt& m : maps) {
        if (addr >= m.start && addr < m.end) {
            *out = m.off + (addr - m.start);
            return true;
        }
    }
    return false;
}

// 模块在它所在文件里的起始偏移：APK 内映射 = zip entry 的 data offset；独立 .so = 0。
inline long long entry_off_of(const ModView& m, const std::vector<MapEnt>& maps) {
    const uint64_t meta = reinterpret_cast<uint64_t>(m.meta);
    for (int i = 0; i < m.phnum; ++i) {
        const ElfW(Phdr)& p = m.ph[i];
        if (p.p_type != PT_LOAD) continue;
        const uint64_t lo = reinterpret_cast<uint64_t>(m.base) + p.p_vaddr;
        if (meta < lo || meta + kMetaSize > lo + p.p_memsz) continue;
        uint64_t abs = 0;
        if (!abs_file_off(lo, maps, &abs)) return -1;
        return static_cast<long long>(abs - p.p_offset);
    }
    return -1;
}

// meta 在文件里的偏移（由所在 PT_LOAD 的 p_offset 推出，不需要解析节表）
inline long long meta_file_off(const ModView& m) {
    if (!m.meta) return -1;
    const uint64_t a = reinterpret_cast<uint64_t>(m.meta);
    for (int i = 0; i < m.phnum; ++i) {
        const ElfW(Phdr)& p = m.ph[i];
        if (p.p_type != PT_LOAD) continue;
        const uint64_t lo = reinterpret_cast<uint64_t>(m.base) + p.p_vaddr;
        if (a >= lo && a + kMetaSize <= lo + p.p_memsz)
            return static_cast<long long>(p.p_offset + (a - lo));
    }
    return -1;
}

// 整文件 CRC：从 base_off 起读 size 字节，跳过 [skip_abs, skip_abs+skip_len)
// （skip_abs 是文件里的绝对偏移 = .crcmeta 的位置）。
// base_off 让这个函数既能读独立 .so（0），也能读 base.apk 里的那个 entry。
inline int file_crc(const char* path, uint64_t base_off, uint64_t size,
                    uint64_t skip_abs, uint64_t skip_len, uint32_t* out) {
    if (!path || !*path) return -10;
    const int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -11;
    struct stat st;
    if (fstat(fd, &st) != 0) { close(fd); return -12; }
    if (base_off + size > static_cast<uint64_t>(st.st_size)) { close(fd); return -13; }

    uint32_t crc = 0xFFFFFFFFu;
    uint8_t buf[64 * 1024];
    uint64_t pos = 0;
    while (pos < size) {
        uint64_t want = size - pos;
        if (want > sizeof(buf)) want = sizeof(buf);
        const uint64_t abs = base_off + pos;
        if (skip_len) {
            const uint64_t s0 = skip_abs, s1 = skip_abs + skip_len;
            if (abs >= s0 && abs < s1) {
                pos = (s1 > base_off) ? (s1 - base_off) : (pos + want);
                continue;
            }
            if (abs < s0 && abs + want > s0) want = s0 - abs;
        }
        const ssize_t r = pread(fd, buf, static_cast<size_t>(want), static_cast<off_t>(abs));
        if (r != static_cast<ssize_t>(want)) { close(fd); return -14; }
        crc = crc32_raw(crc, buf, static_cast<size_t>(want));
        pos += want;
    }
    close(fd);
    *out = ~crc;
    return 0;
}

// 匿名段快照：首次调用把 meta 复制进去，校验后 mprotect 只读；之后每轮只做比对。
inline const void* seal(const CrcMeta* m, int* err) {
    static void* page = nullptr;
    static std::mutex mu;
    std::lock_guard<std::mutex> lk(mu);
    if (!page) {
        void* p = mmap(nullptr, 4096, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) { *err = -1; return nullptr; }
        memcpy(p, m, kMetaSize);
        const uint32_t got = crc32_of(p, kAnonCover);
        if (got != m->anon_crc)
            CRCM_LOGW("匿名段 anon_crc 不符: 算得 0x%08x, meta=0x%08x", got, m->anon_crc);
        if (mprotect(p, 4096, PROT_READ) != 0)
            CRCM_LOGW("匿名段 mprotect(PROT_READ) 失败 errno=%d", errno);
        page = p;
    }
    if (memcmp(page, m, kMetaSize) != 0) { *err = 1; return page; }       // 快照被改
    if (crc32_of(page, kAnonCover) != m->anon_crc) { *err = 2; return page; }
    *err = 0;
    return page;
}

// 返回 0 = 完整；非 0 = 原因码（detail 里带中文说明）
inline int verify(char* detail, size_t cap) {
    if (detail && cap) detail[0] = 0;
    char local[192];
    local[0] = 0;
    if (!detail) { detail = local; cap = sizeof(local); }

    ModView mv[kMods];
    const int found = collect(mv);
    if (found != kMods) {
        snprintf(detail, cap, "只找到 %d/%d 个库（anticheat/crc_checker/game_core 必须全在）",
                 found, kMods);
        return 10;
    }
    for (int i = 0; i < kMods; ++i) {
        mv[i].meta = scan_meta(mv[i]);
        if (!mv[i].meta) {
            snprintf(detail, cap, "%s 里找不到 .crcmeta（构建脚本没跑？）", mod_name(i));
            return 11;
        }
    }

    // 互校：三份 meta 必须逐字节一致
    for (int i = 1; i < kMods; ++i) {
        if (memcmp(mv[0].meta, mv[i].meta, kMetaSize) != 0) {
            snprintf(detail, cap, "三份 .crcmeta 不一致：%s 与 %s 不同（有库被单点改过）",
                     mod_name(0), mod_name(i));
            return 20;
        }
    }
    const CrcMeta* m = mv[0].meta;

    // maps 只读一次：本靶场 4700+ 行，每个模块都读一遍纯属浪费。
    std::vector<MapEnt> maps;
    read_maps(maps);

    // 三个 text_crc 全 0 = 构建脚本没跑（不是攻击，是构建漏了一步）。
    // 仍然判失败：否则"把三份 meta 清零"就成了关闭校验的开关。
    if ((m->text_crc[0] | m->text_crc[1] | m->text_crc[2]) == 0) {
        snprintf(detail, cap,
                 "构建期 .crcmeta 没补写（全 0）：跑 patchCrcMeta / assembleDebug，别装旧 APK");
        return 12;
    }

    // 逐模块：text（内存） + file（APK 内字节）
    for (int i = 0; i < kMods; ++i) {
        uint32_t t = 0;
        if (!text_crc(mv[i], &t)) {
            snprintf(detail, cap, "%s 没有可执行段", mod_name(i));
            return 30;
        }
        if (t != m->text_crc[i]) {
            snprintf(detail, cap,
                     "%s 代码段被改：现算 0x%08x，期望 0x%08x（inline hook / 覆盖写）",
                     mod_name(i), t, m->text_crc[i]);
            return 31;
        }

        const long long mo = meta_file_off(mv[i]);      // .so 内部偏移
        const long long eo = entry_off_of(mv[i], maps); // .so 在文件里的起始偏移
        if (mo < 0 || eo < 0) {
            snprintf(detail, cap, "%s 定位不到 .crcmeta 的文件偏移（mo=%lld eo=%lld）",
                     mod_name(i), mo, eo);
            return 34;
        }
        uint32_t f = 0;
        const int rc = file_crc(mv[i].path, static_cast<uint64_t>(eo), m->file_size[i],
                                static_cast<uint64_t>(eo + mo), kMetaSize, &f);
        if (rc != 0) {
            snprintf(detail, cap, "%s 文件读取失败 rc=%d（entry_off=%lld 路径=%s）",
                     mod_name(i), rc, eo, mv[i].path);
            return 32;
        }
        if (f != m->file_crc[i]) {
            snprintf(detail, cap, "%s 文件被改：现算 0x%08x，期望 0x%08x（重打包/换库）",
                     mod_name(i), f, m->file_crc[i]);
            return 33;
        }
    }

    int ae = 0;
    if (!seal(m, &ae)) {
        snprintf(detail, cap, "匿名段分配失败");
        return 40;
    }
    if (ae != 0) {
        snprintf(detail, cap, "匿名段快照被改动（anon 校验 %d）", ae);
        return 41;
    }
    return 0;
}

}  // namespace crcm
