#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""dump_strings.py — 从 DEX 字符串池里逐条打印字符串（最省事的那个版本）

注意 header 偏移：string_ids_size 在 0x38，string_ids_off 在 0x3C。
一开始我按 0x34 起连读 12 个 u32，把 size 当成了 off，直接吃了 MemoryError。

用法：
    python dump_strings.py classes.dex            # 打印
    python dump_strings.py classes.dex > out.txt  # 存盘
"""
import argparse
import struct
import sys


def main():
    ap = argparse.ArgumentParser(description="打印 DEX 字符串池")
    ap.add_argument("dex")
    a = ap.parse_args()

    b = open(a.dex, "rb").read()
    if b[:4] != b"dex\n":
        print("[-] 不是 DEX: %s" % a.dex, file=sys.stderr)
        return 1
    n, off = struct.unpack_from("<II", b, 0x38)
    print("# strings=%d" % n, file=sys.stderr)
    for i in range(n):
        o = struct.unpack_from("<I", b, off + 4 * i)[0]
        q = o
        shift = 0
        while True:
            c = b[q]
            q += 1
            shift += 7
            if not c & 0x80:
                break
        end = b.index(b"\x00", q)
        print(i, b[q:end].decode("utf-8", "replace"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
