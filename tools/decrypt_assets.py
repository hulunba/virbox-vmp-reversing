#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""decrypt_assets.py — 解 assets/ 下的自定义流密码

    pt[i] = ct[i] ^ ((0x58 + 0x86 * i) & 0xFF)

这是从已知明文（#! / system / bin / sh）反推出来的等差 keystream，加密与解密
是同一个操作，没有密钥表、没有分组、没有 IV。

一个容易踩的坑：所有 .sh 的前 16 字节密文完全一样（7bff4b99...），看着像固定
头，其实那是同一段 shebang 的密文——明文相同则密文相同。jar / jpg / html 的前缀
互不相同。所以从第 0 字节开始解，不要跳过。

用法：
    python decrypt_assets.py unpacked/assets dec_assets
    python decrypt_assets.py unpacked/assets out --report
"""
import argparse
import os
import sys

HEADER = "7bff4b9909850867e521f673ce09df5a"


def decrypt(data):
    return bytes(c ^ ((0x58 + 0x86 * i) & 0xFF) for i, c in enumerate(data))


def classify(out):
    if out[:4] == b"\x7fELF":
        return "ELF"
    if out[:8] == b"dex\n035\x00" or out[:4] == b"dex\n":
        return "DEX"
    if out[:4] == b"PK\x03\x04":
        return "ZIP"
    if out[:2] == b"\xff\xd8":
        return "JPEG"
    if out[:2] == b"#!":
        return "SHELL"
    head = out[:64].lstrip().lower()
    if head.startswith(b"<!doctype") or head.startswith(b"<html"):
        return "HTML"
    if out[:5] == b"<?xml":
        return "XML"
    # UTF-8 文本里中文的字节都 >= 0x80，按 ASCII 可打印率算会误判成二进制。
    sample = out[:2048]
    printable = sum(1 for b in sample if b in (9, 10, 13) or b >= 32)
    if printable / max(1, len(sample)) > 0.9:
        return "TEXT"
    return "?"


def main():
    ap = argparse.ArgumentParser(description="解 assets/ 流密码")
    ap.add_argument("src", help="解包后的 assets 目录")
    ap.add_argument("dst", nargs="?", default="dec_assets", help="输出目录")
    ap.add_argument("--report", action="store_true", help="打印每个文件的分类结果")
    ap.add_argument("--keep-all", action="store_true",
                    help="连分类不出来的也写出去（默认只写能识别的）")
    a = ap.parse_args()

    if not os.path.isdir(a.src):
        print("[-] 目录不存在: %s" % a.src)
        return 1
    os.makedirs(a.dst, exist_ok=True)

    kept = 0
    for root, _dirs, files in os.walk(a.src):
        for name in sorted(files):
            p = os.path.join(root, name)
            rel = os.path.relpath(p, a.src)
            raw = open(p, "rb").read()
            if raw[:4] == b"\x7fELF":
                if a.report:
                    print("  %-28s %7d  %s" % (rel, len(raw), "未加密(ELF)，跳过"))
                continue
            out = decrypt(raw)
            kind = classify(out)
            if a.report:
                print("  %-28s %7d  -> %-6s %r" % (rel, len(raw), kind, out[:32]))
            if kind == "?" and not a.keep_all:
                continue
            dstp = os.path.join(a.dst, rel)
            os.makedirs(os.path.dirname(dstp) or ".", exist_ok=True)
            open(dstp, "wb").write(out)
            kept += 1

    print("[+] 解出 %d 个文件 -> %s" % (kept, a.dst))
    return 0


if __name__ == "__main__":
    sys.exit(main())
