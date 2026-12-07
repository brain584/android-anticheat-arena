#!/usr/bin/env python3
# tools/crcmeta_patch.py —— 在 strip 之后给三个 .so 补写 .crcmeta
#
# 用法:  python3 tools/crcmeta_patch.py <目录>
#        目录下会递归找「同时含三个库」的 ABI 目录（stripped_native_libs 里每 ABI 一个）。
#
# 顺序必须是这样，否则构建期自指：
#   1) text_crc = PT_LOAD 且 PF_X 段的文件字节 CRC（内存里同样字节，没有重定位）
#   2) file_crc = [0, 文件大小) 的 CRC，但【跳过 .crcmeta 那 64 字节】——否则补写会改自己
#   3) 拼 64 字节 meta 镜像；anon_crc = CRC32(镜像[0:44])
#   4) 把同一份镜像写进三个库各自的 .crcmeta（三份必须逐字节一致 = 互校）
#   5) 复算一遍确认 1)/2) 没被补写改变；变了就报错（说明 .crcmeta 落进了 text 段）
import os
import struct
import sys
import zlib

MAGIC = 0x4352434D          # 'CRCM'
VERSION = 1
MODS = ["libanticheat_detector.so", "libcrc_checker.so", "libgame_core.so"]
META_SIZE = 64
ANON_COVER = 44
PT_LOAD, PF_X = 1, 1


def die(msg):
    print("[crcmeta] 错误: " + msg, file=sys.stderr)
    sys.exit(1)


def parse(path):
    b = open(path, "rb").read()
    if b[:4] != b"\x7fELF":
        die(path + " 不是 ELF")
    is64 = b[4] == 2
    if is64:
        e_phoff, = struct.unpack_from("<Q", b, 0x20)
        e_shoff, = struct.unpack_from("<Q", b, 0x28)
        e_phentsize, e_phnum = struct.unpack_from("<HH", b, 0x36)
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", b, 0x3A)
    else:
        e_phoff, = struct.unpack_from("<I", b, 0x1C)
        e_shoff, = struct.unpack_from("<I", b, 0x20)
        e_phentsize, e_phnum = struct.unpack_from("<HH", b, 0x2A)
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", b, 0x2E)

    loads = []
    for i in range(e_phnum):
        o = e_phoff + i * e_phentsize
        if is64:
            p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = \
                struct.unpack_from("<IIQQQQQQ", b, o)
        else:
            p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = \
                struct.unpack_from("<8I", b, o)
        if p_type == PT_LOAD:
            loads.append(dict(flags=p_flags, off=p_offset, vaddr=p_vaddr,
                              filesz=p_filesz, memsz=p_memsz))

    secs = []
    for i in range(e_shnum):
        o = e_shoff + i * e_shentsize
        if is64:
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = \
                struct.unpack_from("<IIQQQQ", b, o)
        else:
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = \
                struct.unpack_from("<6I", b, o)
        secs.append(dict(name_off=sh_name, offset=sh_offset, size=sh_size, flags=sh_flags))

    shstr = secs[e_shstrndx]
    strtab = b[shstr["offset"]: shstr["offset"] + shstr["size"]]
    for s in secs:
        s["name"] = strtab[s["name_off"]:].split(b"\x00", 1)[0].decode("utf-8", "replace")
    return b, loads, secs


def crc_of_text(b, loads, skip_off=None, skip_len=0):
    """PT_LOAD 且可执行段的文件字节（= 运行期内存字节）。
    .crcmeta 若落在可执行段里，这 64 字节要跳过（否则补写常量会改自己的 CRC）。"""
    crc = 0
    for L in loads:
        if not (L["flags"] & PF_X):
            continue
        s0, s1 = L["off"], L["off"] + L["filesz"]
        if skip_len and skip_off is not None and s0 <= skip_off and skip_off + skip_len <= s1:
            crc = zlib.crc32(b[s0:skip_off], crc)
            crc = zlib.crc32(b[skip_off + skip_len:s1], crc)
        else:
            crc = zlib.crc32(b[s0:s1], crc)
    return crc & 0xFFFFFFFF


def crc_of_file_skipping(b, skip_off, skip_len):
    """[0, len) 的 CRC，跳过 [skip_off, skip_off+skip_len)"""
    crc = 0
    pos = 0
    n = len(b)
    if skip_len and skip_off < n:
        crc = zlib.crc32(b[pos:skip_off], crc)
        pos = min(n, skip_off + skip_len)
    crc = zlib.crc32(b[pos:n], crc)
    return crc & 0xFFFFFFFF


def find_meta(secs, loads, path):
    for s in secs:
        if s["name"] == ".crcmeta":
            if s["size"] < META_SIZE:
                die("%s 的 .crcmeta 只有 %d 字节，至少 %d（检查 crc_engine.h 里的 CrcMeta）"
                    % (path, s["size"], META_SIZE))
            for L in loads:
                if (L["flags"] & PF_X) and L["off"] <= s["offset"] < L["off"] + L["filesz"]:
                    print("[crcmeta] 提示: %s 的 .crcmeta 在可执行段内，"
                          "已从 text_crc 覆盖范围里跳过那 64 字节" % os.path.basename(path))
                    break
            return s
    return None


def patch_dir(d):
    paths = {m: os.path.join(d, m) for m in MODS}
    parsed = {}
    meta_off = {}
    text = {}
    filec = {}
    size = {}
    for m in MODS:
        b, loads, secs = parse(paths[m])
        s = find_meta(secs, loads, paths[m])
        if s is None:
            die("%s 里没有 .crcmeta 段（kCrcMeta 被优化掉了？）" % paths[m])
        magic, ver = struct.unpack_from("<II", b, s["offset"])
        if magic != MAGIC or ver != VERSION:
            die("%s 的 .crcmeta 占位不对（magic=0x%08x ver=%u）：源码里必须写 crcm::kMagic/kVersion"
                % (paths[m], magic, ver))
        parsed[m] = (b, loads, secs)
        meta_off[m] = s["offset"]
        size[m] = len(b)
        text[m] = crc_of_text(b, loads, s["offset"], META_SIZE)
        filec[m] = crc_of_file_skipping(b, s["offset"], META_SIZE)

    image_wo_anon = struct.pack(
        "<II3I3I3I",
        MAGIC, VERSION,
        text[MODS[0]], text[MODS[1]], text[MODS[2]],
        filec[MODS[0]], filec[MODS[1]], filec[MODS[2]],
        size[MODS[0]], size[MODS[1]], size[MODS[2]],
    )
    anon = zlib.crc32(image_wo_anon) & 0xFFFFFFFF
    image = image_wo_anon + struct.pack("<I4I", anon, 0, 0, 0, 0)
    assert len(image) == META_SIZE

    for m in MODS:
        with open(paths[m], "r+b") as f:
            f.seek(meta_off[m])
            f.write(image)

    # 复算：补写不能改变 text_crc / file_crc，否则说明布局假设不成立
    for m in MODS:
        b, loads, secs = parse(paths[m])
        s = find_meta(secs, loads, paths[m])
        if s["offset"] != meta_off[m]:
            die("%s 补写后 .crcmeta 偏移变了（%d -> %d）" % (paths[m], meta_off[m], s["offset"]))
        if crc_of_text(b, loads, s["offset"], META_SIZE) != text[m]:
            die("%s 补写改变了 text_crc（跳过区间算错了）" % paths[m])
        if crc_of_file_skipping(b, s["offset"], META_SIZE) != filec[m]:
            die("%s 补写改变了 file_crc（跳过区间算错了）" % paths[m])

    print("[crcmeta] %-28s text=[%08x %08x %08x] file=[%08x %08x %08x] size=[%d %d %d] anon=%08x"
          % (os.path.basename(os.path.dirname(d)),
             text[MODS[0]], text[MODS[1]], text[MODS[2]],
             filec[MODS[0]], filec[MODS[1]], filec[MODS[2]],
             size[MODS[0]], size[MODS[1]], size[MODS[2]], anon))


def main():
    if len(sys.argv) < 2:
        die("用法: crcmeta_patch.py <build 目录>")
    root = sys.argv[1]
    if not os.path.isdir(root):
        die("目录不存在: " + root)
    done = 0
    for dirpath, _dirnames, filenames in os.walk(root):
        if all(m in filenames for m in MODS):
            patch_dir(dirpath)
            done += 1
    if done == 0:
        die(root + " 下没有同时含三个库的目录（native 构建没跑完？）")
    print("[crcmeta] 完成 %d 个 ABI 目录" % done)


if __name__ == "__main__":
    main()
