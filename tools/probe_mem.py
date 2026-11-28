#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe_mem.py — 按 vaddr / 文件偏移探一个点，用来确认 ELF 映像里某段到底在哪

调 shellcode/反汇编的时候经常需要"这个 vaddr 现在映射到哪、内容对不对"。
这个脚本就是干这个：给定 pid 和地址，读 N 字节并以 hex 打印。

用法：
    python probe_mem.py --pid 1234 --addr 0x71e9302000 --len 64
    python probe_mem.py --pid 1234 --base 0x71e9302000 --vaddr 0xbb268
    python probe_mem.py --pid 1234 --base 0x71e9302000 --foff 0xb7268
"""
import argparse
import sys

import adbutil


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--adb")
    ap.add_argument("--serial")
    ap.add_argument("--pkg", default="com.nailong.port3")
    ap.add_argument("--pid", type=int, default=0)
    ap.add_argument("--addr", help="绝对地址，直接读")
    ap.add_argument("--base", help="映像基址，配合 --vaddr/--foff 使用")
    ap.add_argument("--vaddr", help="ELF 虚拟地址偏移")
    ap.add_argument("--foff", help="ELF 文件偏移")
    ap.add_argument("--len", type=int, default=32)
    a = ap.parse_args()

    adb = adbutil.resolve_adb(a.adb)
    serial = adbutil.resolve_serial(adb, a.serial)
    pid = a.pid or int(adbutil.main_pid(adb, serial, a.pkg))

    if a.addr:
        addr = int(a.addr, 16)
    elif a.base:
        base = int(a.base, 16)
        if a.vaddr:
            addr = base + int(a.vaddr, 16)
        elif a.foff:
            # 无段表时 file offset 与 vaddr 的差由调用方自己给出；这里当 vaddr 用
            addr = base + int(a.foff, 16)
        else:
            addr = base
    else:
        print("[-] 需要 --addr，或者 --base 加 --vaddr/--foff")
        return 1

    data = adbutil.read_range(adb, serial, pid, addr, a.len)
    print("pid=%d  0x%x  len=%d" % (pid, addr, len(data)))
    for i in range(0, len(data), 16):
        row = data[i:i + 16]
        print("  +%04x  %-47s  %s" % (i, row.hex(" "),
                                      "".join(chr(c) if 32 <= c < 127 else "." for c in row)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
