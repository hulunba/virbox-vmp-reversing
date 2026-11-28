#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""adbutil.py — adb 与 /proc/<pid>/mem 读取的公共封装。

为什么单独抽出来：Windows 上从 Git Bash / MSYS 直接调 adb 会让 daemon 继承
stdout 管道，父进程等 EOF 而 daemon 不关，命令挂死 120 秒。所有调用统一走
subprocess + creationflags=DETACHED_PROCESS + stdin=DEVNULL，避免这个坑。

解析顺序（都不命中才报错）：
    adb   : --adb 参数  ->  $ADB  ->  PATH 里的 adb
    serial: --serial   ->  $ANDROID_SERIAL  ->  adb devices 里唯一的 device
"""
import os
import re
import shutil
import subprocess
import sys

CREATIONFLAGS = 0x08000000 if sys.platform == "win32" else 0


def resolve_adb(explicit=None):
    cand = explicit or os.environ.get("ADB")
    if cand:
        if os.path.isfile(cand) or shutil.which(cand):
            return cand
        raise SystemExit("[-] adb 不存在: %s" % cand)
    found = shutil.which("adb")
    if found:
        return found
    raise SystemExit(
        "[-] 找不到 adb。用 --adb 指定绝对路径，或设 ADB 环境变量，"
        "或把 platform-tools 加入 PATH。"
    )


def _devices(adb):
    p = subprocess.run(
        [adb, "devices"],
        capture_output=True,
        stdin=subprocess.DEVNULL,
        creationflags=CREATIONFLAGS,
        timeout=60,
    )
    out = p.stdout.decode("utf-8", "replace")
    devs = []
    for line in out.splitlines()[1:]:
        parts = line.split("\t")
        if len(parts) >= 2 and parts[1].strip() == "device":
            devs.append(parts[0])
    return devs


def resolve_serial(adb, explicit=None):
    serial = explicit or os.environ.get("ANDROID_SERIAL")
    devs = _devices(adb)
    if serial:
        if devs and serial not in devs:
            raise SystemExit(
                "[-] 设备 %s 不在线。当前可用: %s" % (serial, ", ".join(devs) or "无")
            )
        return serial
    if len(devs) == 1:
        return devs[0]
    if not devs:
        raise SystemExit("[-] 没有已授权的设备。检查 USB 调试授权，或先 adb devices。")
    raise SystemExit("[-] 多台设备，用 --serial 指定: " + ", ".join(devs))


def _run(argv, timeout, binary=False):
    p = subprocess.run(
        argv,
        capture_output=True,
        stdin=subprocess.DEVNULL,
        creationflags=CREATIONFLAGS,
        timeout=timeout,
    )
    if binary:
        return p.stdout
    return p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")


def su(adb, serial, cmd, timeout=60):
    """在设备上以 root 执行，返回 (stdout, stderr) 字符串。"""
    return _run([adb, "-s", serial, "shell", "su", "-c", cmd], timeout)


def su_bin(adb, serial, cmd, timeout=180):
    """exec-out + cat，二进制安全地把设备文件读回本地。"""
    return _run([adb, "-s", serial, "exec-out", "su", "-c", cmd], timeout, binary=True)


def pids(adb, serial, package):
    out, _ = su(adb, serial, "pidof %s" % package)
    return out.split()


def main_pid(adb, serial, package):
    got = pids(adb, serial, package)
    if not got:
        raise SystemExit("[-] %s 未运行，先启动 App" % package)
    return got[0]


def parse_maps(adb, serial, pid):
    out, _ = su(adb, serial, "cat /proc/%d/maps" % pid)
    maps = []
    pat = re.compile(
        r"^([0-9a-f]+)-([0-9a-f]+)\s+(\S{4})\s+([0-9a-f]+)\s+(\S+)\s+(\d+)\s*(.*)$"
    )
    for line in out.splitlines():
        m = pat.match(line)
        if not m:
            continue
        maps.append(
            dict(
                start=int(m.group(1), 16),
                end=int(m.group(2), 16),
                perm=m.group(3),
                off=int(m.group(4), 16),
                dev=m.group(5),
                inode=m.group(6),
                name=m.group(7).strip(),
            )
        )
    return maps


def read_range(adb, serial, pid, start, length, timeout=300):
    """从 /proc/<pid>/mem 读 [start, start+length)，按 1MB 分块经 dd 落地再拉回。

    读失败（页未映射）时 dd 会报错但进程继续，返回值可能短于 length，调用方自己判断。
    """
    tmp = "/data/local/tmp/_rea_read.bin"
    chunk = 0x100000
    su(adb, serial, "rm -f %s %s.c" % (tmp, tmp))
    for off in range(0, length, chunk):
        n = min(chunk, length - off)
        pages = n // 4096
        if not pages:
            break
        skip = (start + off) // 4096
        su(
            adb,
            serial,
            "dd if=/proc/%d/mem of=%s.c bs=4096 skip=%d count=%d 2>/dev/null; "
            "cat %s.c >> %s; rm -f %s.c" % (pid, tmp, skip, pages, tmp, tmp, tmp),
            timeout=timeout,
        )
    data = su_bin(adb, serial, "cat %s 2>/dev/null" % tmp)
    su(adb, serial, "rm -f %s %s.c" % (tmp, tmp))
    return data
