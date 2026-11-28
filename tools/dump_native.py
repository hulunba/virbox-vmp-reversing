#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""dump_native.py — 把壳解密后的 native 库从进程内存里拉出来

背景：Virbox 在启动时把加密的 l5d12baec_*.so 解密后 mmap 到进程里，但磁盘上
files/.ss/l5d12baec.so 仍是原始密文（实测与 APK 内 assets 逐字节相同）。所以
要拿解密后的代码，只能读 /proc/<pid>/mem。

注意这里不需要调试器：dumper 是"应用自己读自己的内存"，不触发 TracerPid /
LD_PRELOAD / ptrace 那套反调试——那些检测的目标是调试器，不是应用自身。

用法：
    python dump_native.py                        # 自动找 pid + 自动找目标库映射
    python dump_native.py --pid 1234 --maps      # 只打印相关映射
    python dump_native.py --lib libcore          # 换一个库名子串
    python dump_native.py --file a.so            # 额外按 file offset 重组一份

设备侧需要 root（读别的进程的 /proc/<pid>/mem 要 ptrace 权限）。
"""
import argparse
import os
import sys

import adbutil


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--adb", help="adb 路径（默认取 $ADB 或 PATH）")
    ap.add_argument("--serial", help="设备序列号（默认取 $ANDROID_SERIAL 或唯一设备）")
    ap.add_argument("--pkg", default="com.nailong.port3", help="目标包名")
    ap.add_argument("--pid", type=int, default=0, help="指定 pid，0 表示自动")
    ap.add_argument("--lib", default="l5d12baec", help="映射名子串，默认 l5d12baec")
    ap.add_argument("--out", default="native_dump", help="输出目录")
    ap.add_argument("--maps", action="store_true", help="只打印映射，不 dump")
    ap.add_argument("--file", default="", help="本地原始 ELF，用于按 file offset 重组")
    a = ap.parse_args()

    adb = adbutil.resolve_adb(a.adb)
    serial = adbutil.resolve_serial(adb, a.serial)
    pid = a.pid or int(adbutil.main_pid(adb, serial, a.pkg))
    print("[+] %s pid=%d" % (serial, pid))

    maps = adbutil.parse_maps(adb, serial, pid)
    segs = [m for m in maps if a.lib in m["name"]]
    if not segs:
        print("[-] 没有名字含 %r 的映射。先确认库已加载（App 已启动到主界面）" % a.lib)
        return 1
    segs.sort(key=lambda m: m["start"])
    print("[+] 命中 %d 段：" % len(segs))
    for m in segs:
        print(
            "    0x%x-0x%x %s foff=0x%x len=0x%x %s"
            % (m["start"], m["end"], m["perm"], m["off"], m["end"] - m["start"], m["name"])
        )
    if a.maps:
        return 0

    os.makedirs(a.out, exist_ok=True)
    for i, m in enumerate(segs):
        data = adbutil.read_range(adb, serial, pid, m["start"], m["end"] - m["start"])
        name = "%s_%02d_foff%x" % (a.lib, i, m["off"])
        path = os.path.join(a.out, name + ".bin")
        with open(path, "wb") as f:
            f.write(data)
        print("[+] %s: %d bytes -> %s" % (name, len(data), path))

    if a.file and os.path.exists(a.file):
        buf = open(a.file, "rb").read()
        recon = bytearray(buf)
        for i, m in enumerate(segs):
            name = "%s_%02d_foff%x" % (a.lib, i, m["off"])
            p = os.path.join(a.out, name + ".bin")
            if not os.path.exists(p):
                continue
            data = open(p, "rb").read()
            end = min(m["off"] + len(data), len(recon))
            recon[m["off"]:end] = data[: end - m["off"]]
        out = os.path.join(a.out, a.lib + "_reconstructed.so")
        open(out, "wb").write(bytes(recon))
        print("[+] 按 file offset 重组 -> %s (%d bytes)" % (out, len(recon)))

    print("[+] 完成。段内容可以直接丢给 capstone / IDA。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
