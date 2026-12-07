// ammo_pub.h —— 子弹字段的跨进程镜像页
//
// 父进程（libgame_core）每次写弹药状态时，在 seqlock 保护下同时更新：
//   · GcState（.gcstate，enc/sh/guard）
//   · 两份独立镜像 mirror_a / mirror_b（不同编码、不同 CRC）
//   · 本页（明文 ammo + since_reload 计数器）
// 看门狗子进程每 250ms 读一次：共享页里的 ammo 必须同时满足
//   ① 和父进程内存里三处解码值一致；
//   ② 满足状态机不变式  ammo + since_reload == 100。
// 任何一处对不上（或不变式被破坏）→ SIGKILL 父进程。
//
// 此页及三份镜像都来自父进程，只能证明快照自洽，无法证明合法操作历史。
// game_core 另向私有弹药账本核对；此页保留用于跨进程镜像诊断。
#pragma once
#include <cstdint>

namespace ammo {

constexpr uint32_t kMagic = 0x4F4D4D41u;   // 'AMMO'
constexpr uint32_t kVer   = 1u;
constexpr uint32_t kMax   = 100u;

// 两份镜像的编码盐（和 game_core 里的 ka()/kb() 必须一致）
constexpr uint32_t kSaltA = 0x9E3779B9u;
constexpr uint32_t kSaltB = 0x85EBCA6Bu;

// 共享页（fork 前 mmap MAP_SHARED|ANON）
struct Pub {
    uint32_t magic;        //  0
    uint32_t ver;          //  4
    uint32_t since_reload; //  8  自上次填充以来打了几枪
    uint32_t ammo;         // 12  明文（仅用于跨进程比对）
    uint32_t crc;          // 16  crc32 over [0,16)
    uint32_t seq;          // 20  seqlock：奇数=父进程正在写
    uint64_t addr[3];      // 24  GcState* / mirror_a* / mirror_b*
};

static_assert(sizeof(Pub) == 48, "Pub layout");

}  // namespace ammo
