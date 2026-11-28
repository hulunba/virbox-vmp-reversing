#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""dump_data_seg.py — 把 [anon:.bss] 之后所有 rw 匿名段批量 dump 出来

用途是"先捞一大片再慢慢看"：VM 的数据段、运行时重定位后的指针表、以及壳自己
维护的状态都可能在 [anon:.bss] 后面的匿名映射里，但不知道具体在哪一段。批量
落盘之后在本地搜字符串、搜指针、搜魔数都比在设备上反复 dd 舒服。

用法：
    python dump_data_seg.py --maps                       # 只打印完整 maps
    python dump_data_seg.py                              # dump 所有 rw anon 段
    python dump_data_seg.py --start 0x7f00000000 --len 0x40000   # 手动指定一段
"""
import argparse
import os
import sys

import adbutil


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--adb")
    ap.add_argument("--serial")
    ap.add_argument("--pkg", default="com.nailong.port3")
    ap.add_argument("--pid", type=int, default=0)
    ap.add_argument("--out", default="native_dump")
    ap.add_argument("--maps", action="store_true", help="只打印 maps")
    ap.add_argument("--start", help="手动起始地址 0x...")
    ap.add_argument("--len", help="手动长度 0x...")
    ap.add_argument("--min", default="0x1000", help="自动模式下最小段长度")
    a = ap.parse_args()

    adb = adbutil.resolve_adb(a.adb)
    serial = adbutil.resolve_serial(adb, a.serial)
    pid = a.pid or int(adbutil.main_pid(adb, serial, a.pkg))
    maps = adbutil.parse_maps(adb, serial, pid)
    print("[+] pid=%d，maps %d 段" % (pid, len(maps)))

    if a.maps:
        for m in maps:
            print("  %016x-%016x %s foff=%08x %s" % (m["start"], m["end"], m["perm"], m["off"], m["name"]))
        return 0

    os.makedirs(a.out, exist_ok=True)

    if a.start:
        start = int(a.start, 16)
        length = int(a.len, 16) if a.len else 0x40000
        data = adbutil.read_range(adb, serial, pid, start, length)
        fn = os.path.join(a.out, "manual_%x_%x.bin" % (start, length))
        open(fn, "wb").write(data)
        print("[+] -> %s (%d B)" % (fn, len(data)))
        return 0

    bss_end = 0
    for m in maps:
        if "anon:.bss" in m["name"] and "x" in m["perm"]:
            bss_end = max(bss_end, m["end"])
    print("[+] [anon:.bss] 结束于 0x%x，dump 其后所有 rw 匿名段" % bss_end)

    min_len = int(a.min, 16)
    count = 0
    for m in maps:
        if m["start"] < bss_end:
            continue
        if not (m["name"].startswith("[anon") or m["name"] == ""):
            continue
        if "rw" not in m["perm"]:
            continue
        length = m["end"] - m["start"]
        if length < min_len:
            continue
        data = adbutil.read_range(adb, serial, pid, m["start"], length)
        fn = os.path.join(a.out, "anon_%x.bin" % m["start"])
        open(fn, "wb").write(data)
        count += 1
        print("[+] anon_%x: 0x%x B -> %s" % (m["start"], length, fn))
    print("[+] 共 %d 段" % count)
    return 0


if __name__ == "__main__":
    sys.exit(main())
