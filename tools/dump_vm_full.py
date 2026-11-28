#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""dump_vm_full.py — 把运行时 ELF 映像整个拉直成文件（代码段 + 数据段）

dump_native.py 是按"映射名"抓段，对 Virbox 的 VM 解释器不够用：解释器是一份
匿名 mmap 的 ELF，代码段、数据段、以及被 mmap 到别的 anon 页的部分分散在不同
段里，中间还隔着 ---p 保护区。要反汇编就得按 ELF 自己的 PH 头把它们拼回一个
连续映像。

做法：
  1. 在所有 anon 可执行段里扫 ELF 魔数，定位映像 base；
  2. 读 PH 头，算 max(p_vaddr + p_memsz)，得到映像总长；
  3. 把 [base, base+total) 与 maps 求交，逐段 dd 读，按 vaddr 落到正确偏移，
     空洞填 0；
  4. 落盘成可直接给 readelf / capstone 的单文件映像。

用法：
    python dump_vm_full.py
    python dump_vm_full.py --pid 1234 --out native_dump
"""
import argparse
import os
import struct
import sys

import adbutil

SCAN_MAX = 0x4000000  # 单个 anon 段最多扫 64MB


def find_elf_image(adb, serial, pid, maps):
    """所有 anon 可执行段里扫 ELF64/AArch64 魔数，返回 (base, 头部数据)。"""
    for m in maps:
        if "x" not in m["perm"]:
            continue
        if m["name"] and not m["name"].startswith("[anon"):
            continue
        size = m["end"] - m["start"]
        if size < 0x10000:
            continue
        data = adbutil.read_range(adb, serial, pid, m["start"], min(size, SCAN_MAX))
        for off in range(0, max(0, len(data) - 64), 0x1000):
            if data[off:off + 4] != b"\x7fELF":
                continue
            if data[off + 4] != 2 or data[off + 5] != 1:      # ELF64 / little-endian
                continue
            if struct.unpack_from("<H", data, off + 0x12)[0] != 0xB7:  # EM_AARCH64
                continue
            print("[+] 命中 %s 段 0x%x-0x%x，ELF 偏移 0x%x" % (m["perm"], m["start"], m["end"], off))
            return m["start"] + off, data[off:]
    return None, None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--adb")
    ap.add_argument("--serial")
    ap.add_argument("--pkg", default="com.nailong.port3")
    ap.add_argument("--pid", type=int, default=0)
    ap.add_argument("--out", default="native_dump")
    ap.add_argument("--name", default="vm_image.bin", help="输出文件名")
    a = ap.parse_args()

    adb = adbutil.resolve_adb(a.adb)
    serial = adbutil.resolve_serial(adb, a.serial)
    pid = a.pid or int(adbutil.main_pid(adb, serial, a.pkg))
    maps = adbutil.parse_maps(adb, serial, pid)
    print("[+] pid=%d，maps %d 条" % (pid, len(maps)))

    base, hdr = find_elf_image(adb, serial, pid, maps)
    if base is None:
        print("[-] 没在 anon 可执行段里找到 ELF64/AArch64 映像")
        return 1
    print("[+] base = 0x%x" % base)

    e_phoff = struct.unpack_from("<Q", hdr, 0x20)[0]
    e_phnum = struct.unpack_from("<H", hdr, 0x38)[0]
    e_phentsize = struct.unpack_from("<H", hdr, 0x36)[0]
    e_entry = struct.unpack_from("<Q", hdr, 0x18)[0]
    print("[+] e_entry=0x%x phnum=%d" % (e_entry, e_phnum))

    spans = []
    for i in range(e_phnum):
        o = e_phoff + i * e_phentsize
        if o + 56 > len(hdr):
            break
        p_type, p_flags, p_off, p_vaddr, _pa, p_filesz, p_memsz, _al = struct.unpack_from(
            "<IIQQQQQQ", hdr, o
        )
        if p_memsz == 0:
            continue
        spans.append((p_vaddr, p_memsz))
        print(
            "    PH%d type=0x%x off=0x%x vaddr=0x%x filesz=0x%x memsz=0x%x flags=%d"
            % (i, p_type, p_off, p_vaddr, p_filesz, p_memsz, p_flags)
        )

    total = max(v + n for v, n in spans)
    total = (total + 0xFFF) & ~0xFFF
    print("[+] 映像长度 0x%x (%d B)" % (total, total))

    img = bytearray(total)
    got = 0
    for m in maps:
        s = max(m["start"], base)
        e = min(m["end"], base + total)
        if s >= e:
            continue
        if "r" not in m["perm"]:
            print("    [跳过不可读] 0x%x-0x%x %s" % (s, e, m["perm"]))
            continue
        data = adbutil.read_range(adb, serial, pid, s, e - s)
        n = min(len(data), e - s)
        if n <= 0:
            print("    [!] 读失败 0x%x-0x%x" % (s, e))
            continue
        img[s - base:s - base + n] = data[:n]
        got += n
        print("    [读] 0x%x-0x%x (+0x%x) %s %s" % (s, e, n, m["perm"], m["name"]))

    os.makedirs(a.out, exist_ok=True)
    path = os.path.join(a.out, a.name)
    with open(path, "wb") as f:
        f.write(img)
    print("[+] 已写 %s  %d B（有效 %d B）" % (path, len(img), got))
    print("[+] magic = %r" % bytes(img[:4]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
