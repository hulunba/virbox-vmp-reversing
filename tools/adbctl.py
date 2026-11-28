#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""adbctl.py — 起一个 headless 模拟器并等它连上 adb

模拟器只在完全没办法的时候用。这个脚本的用处是省掉"起模拟器 → 等 boot →
adb 一直 unauthorized → 手动点允许"这套来回。

几个踩过的坑写在参数说明里：
  * ANDROID_AVD_HOME 必须指到 AVD 所在目录，否则 emulator 报 Unknown AVD name。
  * 某些镜像配 -skip-adb-auth 也拿不到授权，得再配合 ADB_VENDOR_KEYS 指向
    ~/.android（里面放着 adbkey/adbkey.pub）。
  * 用 -no-snapshot-load 冷启动比恢复快照更稳，快照经常带着旧的 adb 状态。

用法：
    python adbctl.py --avd apkstart
    python adbctl.py --avd apkstart --port 5556 --wait 120
    python adbctl.py --avd apkstart --emulator /path/to/emulator --avd-home /path/to/avd
"""
import argparse
import os
import subprocess
import sys
import time

import adbutil


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--adb", help="adb 路径")
    ap.add_argument("--emulator", help="emulator 可执行文件路径")
    ap.add_argument("--avd", default="apkstart", help="AVD 名字")
    ap.add_argument("--avd-home", help="AVD 根目录（设到 ANDROID_AVD_HOME）")
    ap.add_argument("--port", type=int, default=5554)
    ap.add_argument("--wait", type=int, default=180, help="等待连上的秒数")
    ap.add_argument("--log", default="emulator.log")
    ap.add_argument("--extra", default="", help="追加给 emulator 的参数")
    a = ap.parse_args()

    adb = adbutil.resolve_adb(a.adb)
    emu = a.emulator or os.environ.get("EMULATOR")
    if not emu:
        print("[-] 需要 --emulator 或 $EMULATOR 指向 emulator 可执行文件")
        return 1
    if not os.path.isfile(emu):
        print("[-] emulator 不存在: %s" % emu)
        return 1

    env = dict(os.environ)
    if a.avd_home:
        env["ANDROID_AVD_HOME"] = a.avd_home
    keys = os.path.join(os.path.expanduser("~"), ".android")
    if os.path.isdir(keys):
        env.setdefault("ADB_VENDOR_KEYS", keys)

    cmd = [
        emu, "-avd", a.avd,
        "-port", str(a.port),
        "-no-window", "-no-boot-anim", "-no-audio", "-no-metrics",
        "-no-snapshot-load",
        "-gpu", "swiftshader_indirect",
    ]
    if a.extra:
        cmd += a.extra.split()

    print("[+] %s" % " ".join(cmd))
    log = open(a.log, "wb")
    flags = 0x00000008 if sys.platform == "win32" else 0   # DETACHED_PROCESS
    proc = subprocess.Popen(cmd, stdout=log, stderr=log, stdin=subprocess.DEVNULL,
                            env=env, creationflags=flags)
    print("[+] emulator pid=%d，日志 %s" % (proc.pid, a.log))

    serial = "emulator-%d" % a.port
    t0 = time.time()
    while time.time() - t0 < a.wait:
        out = subprocess.run([adb, "devices"], capture_output=True,
                             stdin=subprocess.DEVNULL,
                             creationflags=adbutil.CREATIONFLAGS,
                             timeout=60).stdout.decode("utf-8", "replace")
        if "%s\tdevice" % serial in out:
            print("[+] %s 已授权（%.1fs）" % (serial, time.time() - t0))
            for _ in range(60):
                boot = subprocess.run(
                    [adb, "-s", serial, "shell", "getprop", "sys.boot_completed"],
                    capture_output=True, stdin=subprocess.DEVNULL,
                    creationflags=adbutil.CREATIONFLAGS, timeout=60
                ).stdout.decode("utf-8", "replace").strip()
                if boot == "1":
                    print("[+] boot_completed=1（%.1fs）" % (time.time() - t0))
                    return 0
                time.sleep(2)
            print("[!] 已连上但 boot 未完成")
            return 0
        time.sleep(1)

    print("[-] %.1fs 内没拿到授权。试 --avd-home / ADB_VENDOR_KEYS，或手动点允许"
          % (time.time() - t0))
    return 1


if __name__ == "__main__":
    sys.exit(main())
