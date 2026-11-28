#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""unpack_sh.py — 剥掉脚本的自解压壳

壳的形态是固定的：

    #!/system/bin/sh
    ...                     # 正常脚本开头，读 $0 的最后两行
    <倒数第二行>  tag        # 例如 nl_guard
    <最后一行>    payload    # base64(gzip(脚本))，其中 '+'->'.'、'/'->'_'

字母表被替换过，所以直接把末行丢给 base64 -d 是解不出来的，要先换回来。
壳会校验 tag 与 payload 的 cksum，不符就 exit 121/122/123/124——所以壳本身
也不是"随便打乱一下"，改一位就跑不起来。

内层解出来的脚本可能还是同格式的壳（实测有两层），因此这里迭代到没有壳为止，
不假设层数。

用法：
    python unpack_sh.py dec_assets sh_payload
    python unpack_sh.py dec_assets sh_payload --report
"""
import argparse
import base64
import gzip
import os
import sys
import zlib


def _b64(body):
    s = body.strip().replace(".", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    try:
        return base64.b64decode(s, validate=False)
    except Exception:
        return None


def unpack_once(text):
    """剥一层。返回 (payload 或 None)。"""
    lines = text.rstrip("\n").split("\n")
    if not lines:
        return None
    raw = _b64(lines[-1])
    if not raw:
        return None
    if raw[:2] == b"\x1f\x8b":
        try:
            return gzip.decompress(raw)
        except Exception:
            return None
    try:
        return zlib.decompress(raw, -15)
    except Exception:
        return None


def looks_wrapped(text):
    lines = text.rstrip("\n").split("\n")
    if len(lines) < 3:
        return False
    tail = lines[-1].strip()
    return len(tail) > 64 and all(c.isalnum() or c in "._+/=" for c in tail)


def unpack_all(text, max_layers=8):
    """迭代剥壳，返回 (最终内容, 层数)。"""
    layers = 0
    cur = text
    while layers < max_layers and looks_wrapped(cur):
        nxt = unpack_once(cur)
        if nxt is None:
            break
        cur = nxt.decode("utf-8", "replace")
        layers += 1
    return cur, layers


def main():
    ap = argparse.ArgumentParser(description="剥脚本自解压壳")
    ap.add_argument("src", help="解过流密码的脚本目录")
    ap.add_argument("dst", nargs="?", default="sh_payload", help="输出目录")
    ap.add_argument("--report", action="store_true", help="打印每层结果")
    a = ap.parse_args()

    if not os.path.isdir(a.src):
        print("[-] 目录不存在: %s" % a.src)
        return 1
    os.makedirs(a.dst, exist_ok=True)

    plain = 0
    wrapped = 0
    for root, _dirs, files in os.walk(a.src):
        for name in sorted(files):
            p = os.path.join(root, name)
            rel = os.path.relpath(p, a.src)
            try:
                txt = open(p, encoding="utf-8").read()
            except UnicodeDecodeError:
                continue
            if not txt.startswith("#!"):
                continue
            out, layers = unpack_all(txt)
            dstp = os.path.join(a.dst, rel)
            os.makedirs(os.path.dirname(dstp) or ".", exist_ok=True)
            if layers:
                wrapped += 1
                open(dstp, "w", encoding="utf-8", newline="\n").write(out)
                if a.report:
                    print("  %-28s %6d -> %d 层 -> %6d B" % (rel, len(txt), layers, len(out)))
            else:
                # 无壳的本来就是明文脚本，直接留下，别再让人以为漏了文件
                plain += 1
                open(dstp, "w", encoding="utf-8", newline="\n").write(txt)
                if a.report:
                    print("  %-28s %6d 无壳，原样保留" % (rel, len(txt)))

    print("[+] 剥壳 %d 个，无壳 %d 个 -> %s" % (wrapped, plain, a.dst))
    return 0


if __name__ == "__main__":
    sys.exit(main())
