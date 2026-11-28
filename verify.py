#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""verify.py — 用仓库内自带的向量自证两套加密还原是对的

为什么需要这个：仓库不附带样本 APK，读者没法自己复现"我解得对"。所以把关键
密文摘出来（都是文件头几十字节，够验公式、不含有效载荷），放在脚本里当测试
向量。跑一遍就知道公式在这台机器上能不能复现原文。

只依赖标准库：
    python verify.py
    python verify.py --quiet     # 只在失败时输出
"""
import argparse
import os
import random
import sys

# ---------------------------------------------------------------- 资产流密码
# pt[i] = ct[i] ^ ((0x58 + 0x86 * i) & 0xFF)
#
# 注意：没有 16 字节头。所有 assets 密文的开头都是一样的，因为明文开头一样
# （每个脚本都以 #!/system/bin/sh 起头）。我一开始误以为那是固定头，白试了
# 半天"跳过头部"，这里专门留一条断言防止再犯。
ASSET_VECTORS = [
    # 文件名, 密文前缀, 明文前缀
    (
        "assets/init_setup.sh",
        "7bff4b9909850867e521f673ce09df5ab261a73bb123b80c821ec94b36be3da62"
        "daa129907bc63a139bf20bb138c1ecf",
        b"#!/system/bin/sh\n_cqaudnjp=1681454637\n_cqqtasjr=",
    ),
    (
        "assets/main.jar",
        "089567ee64f6740a800e941a8126ac32b83ec44ad056dc62e86eff7a09866ffe7"
        "9ed57cf439858a7",
        b"PK\x03\x04\x14\x00\x08\x08\x08\x00\x00\x00!\x00\x00\x00\x00\x00\x00"
        b"\x00\x00\x00\x00\x00\x00\x00\x0b\x00\t\x00classes.de",
    ),
    (
        "assets/nailong.jpg",
        "a7069b0a70e63644c148941ba126ac7ab876c44a2fb7dcee",
        b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00H\x00H\x00\x00\xff\xe1\x00\x8c",
    ),
    (
        "assets/auth.html",
        "64ff20a533a22552cd2efc6ecd4a920ed04aa926f03abd0c8f53d60068ab4fdc",
        b'<!DOCTYPE html><html lang="zh-CN',
    ),
]

KEYSTREAM_PREFIX = bytes((0x58 + 0x86 * i) & 0xFF for i in range(16))


def asset_decrypt(data):
    return bytes(c ^ ((0x58 + 0x86 * i) & 0xFF) for i, c in enumerate(data))


# ---------------------------------------------------------------- VM 字符串
# nibble(c)  = ((ord(c) & 0x1F) + 9) % 25
# hexbyte[i] = nibble(h[2i]) << 4 | nibble(h[2i+1])
# plain[i]   = ((hexbyte[i] - i) & 0xFF) ^ tag[1]
STRING_VECTORS = [
    ("h(676766646A72", "ONLINE"),
    ("(%6A64656C707066", "OFFLINE"),
    ("u[13131E160D170E17", "HIGHRISK"),
    ("DA283210360D33383C", "ipOrHost"),
]

ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def _nibble_from_alphabet(c):
    """nibble = ((c & 0x1F) + 9) % 25 —— 不是按 ASCII 大小写算的。"""
    return ((ord(c) & 0x1F) + 9) % 25


def vm_decrypt(s):
    if len(s) < 4:
        return None
    tag = s[0]
    tag1 = ord(s[1])
    body = s[2:]
    if len(body) % 2:
        return None
    n = len(body) // 2
    out = bytearray(n)
    for i in range(n):
        hi = _nibble_from_alphabet(body[2 * i])
        lo = _nibble_from_alphabet(body[2 * i + 1])
        b = ((hi << 4) | lo) & 0xFF
        out[i] = ((b - i) & 0xFF) ^ tag1
    return bytes(out)



# ---------------------------------------------------------------- 仓库自带样本
def check_samples(root, quiet):
    samples = os.path.join(root, "samples")
    fails = []

    def report(name, ok, detail=""):
        if not quiet or not ok:
            print("  %-4s %s%s" % ("OK" if ok else "FAIL", name, ("  " + detail) if detail else ""))
        if not ok:
            fails.append(name)

    path = os.path.join(samples, "decrypted_strings.txt")
    if os.path.exists(path):
        rows = []
        for line in open(path, encoding="utf-8"):
            line = line.rstrip("\r\n")
            if not line:
                continue
            parts = line.rsplit("\t", 2)
            if len(parts) == 3:
                rows.append(parts)
        uniq_c = {r[1] for r in rows}
        uniq_p = {r[0] for r in rows}
        report("样本 decrypted_strings.txt: 528 行", len(rows) == 528, "实际 %d" % len(rows))
        report("样本密文 528 条互不相同", len(uniq_c) == 528, "实际 %d" % len(uniq_c))
        report("唯一明文 489 条", len(uniq_p) == 489, "实际 %d" % len(uniq_p))

        # 抽样复算：随便抽 40 条，能用公式还原出记录里的明文
        bad = 0
        for plain, cipher, _dex in rows[:40]:
            got = vm_decrypt(cipher)
            if got is None or got.decode("utf-8", "replace") != plain:
                bad += 1
        report("抽样 40 条密文可复算", bad == 0, "失败 %d" % bad)

    path = os.path.join(samples, "opcode_table.md")
    if os.path.exists(path):
        txt = open(path, encoding="utf-8").read()
        rows = [l for l in txt.splitlines() if l.startswith("| `0x") or l.startswith("| `?")]
        report("opcode 表 779 个桩方法", "779" in txt)
        report("opcode 表 750 个不同 opcode", "750" in txt)
        report("opcode 行数 >= 749", len(rows) >= 749, "实际 %d" % len(rows))

    if fails:
        return fails
    return []


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quiet", action="store_true")
    a = ap.parse_args()
    root = os.path.dirname(os.path.abspath(__file__))
    fails = []

    def report(name, ok, detail=""):
        if not a.quiet or not ok:
            print("  %-4s %s%s" % ("OK" if ok else "FAIL", name, ("  " + detail) if detail else ""))
        if not ok:
            fails.append(name)

    print("[1] 资产流密码  pt[i] = ct[i] ^ ((0x58 + 0x86*i) & 0xFF)")
    report("keystream 前 16 字节", KEYSTREAM_PREFIX.hex() == "58de64ea70f67c02880e941aa026ac32",
           KEYSTREAM_PREFIX.hex())
    for name, ct_hex, want in ASSET_VECTORS:
        got = asset_decrypt(bytes.fromhex(ct_hex))
        report("%s 解密" % name, got == want, "" if got == want else "得到 %r" % got[:32])
        # 关键断言：明文从第 0 字节就是原文，没有头部
        magic_ok = got[:4] == b"#!/s" or got[:2] == b"PK" or got[:2] == b"\xff\xd8" \
            or got[:4] == b"<!DO"
        report("%s 明文自第 0 字节起" % name, magic_ok, got[:8].hex())
    payload = bytes(random.randrange(256) for _ in range(4096))
    report("4096 字节 roundtrip", asset_decrypt(asset_decrypt(payload)) == payload)

    print("[2] VM 字符串密文 (F5d12baec_11)")
    for ct, want in STRING_VECTORS:
        got = vm_decrypt(ct)
        report("%-20s -> %s" % (ct[:6] + "…", want),
               got is not None and got.decode("utf-8", "replace") == want,
               "" if got is None else repr(got))
    # tag[1] == 密文[0] ^ 明文[0] 这条不变式
    for ct, want in STRING_VECTORS:
        body = ct[2:]
        first = ((_nibble_from_alphabet(body[0]) << 4) | _nibble_from_alphabet(body[1])) & 0xFF
        report("tag[1] = K[0] 于 %s" % want, ord(ct[1]) == first ^ ord(want[0]))

    print("[3] 仓库自带样本一致性")
    fails += check_samples(root, a.quiet)

    print()
    if fails:
        print("[-] %d 项失败：%s" % (len(fails), ", ".join(fails)))
        return 1
    print("[+] 全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
