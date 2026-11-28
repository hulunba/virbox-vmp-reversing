#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
decrypt_vm_string.py — 还原 Virbox DEX-VMP 字符串加密 (F5d12baec_11)

算法来源：从 root 真机 dump 出的解密后 VM 解释器
(ELF64 AArch64，嵌在 [anon:.bss]) 反汇编得到，函数位于 0x3BF6C。

反汇编关键片段（原生还原依据）：

  0x03BF8C: ldr x8,[x8,#0x540]   ; GetStringLength
  0x03BFB0: ldr x8,[x8,#0x548]   ; GetStringUTFChars
  0x03C018: ldrb w25,[x21,#1]    ; w25 = tag[1]  (密钥)
  0x03C01C: add x23,x21,#2       ; 跳过 2 字节 tag
  0x03C024: bl  #0x10230         ; strlen(hex body)
  0x03C12C: ldurb w12,[x10,#-1]  ; 取一个 hex 字符
  0x03C134: and w12,w12,#0x1f
  0x03C138: add w12,w12,#9
  0x03C148: lsr x14,x14,#0x23    ; /25 (magic 0x51EB851F)
  0x03C14C: msub w12,w14,w11,w12 ; w12 = w12 % 25  -> nibble
  0x03C15C: add w12,w13,w12,lsl #4  ; byte = hi<<4 | lo
  0x03C1EC: sub w10,w10,w9       ; byte - index
  0x03C1F0: eor w10,w10,w25      ; ^ tag[1]
  0x03C210: ldr x8,[x8,#0x538]   ; NewStringUTF

即：
    nibble(c) = ((ord(c) & 0x1F) + 9) % 25
    byte[i]   = nibble(h[2i]) << 4 | nibble(h[2i+1])
    plain[i]  = (byte[i] - i) & 0xFF ^ tag[1]

已验证 4/4：
    'h(' + 676766646A72      -> ONLINE
    '(%' + 6A64656C707066    -> OFFLINE
    'u[' + 13131E160D170E17  -> HIGHRISK
    'DA' + 283210360D33383C  -> ipOrHost

用法：
    python decrypt_vm_string.py <dex 文件...>        # 解密并打印
    python decrypt_vm_string.py --out out.txt <dex>  # 写出 UTF-8 文本
"""
import argparse
import sys, re, struct, os

# ---------- DEX 字符串池解析 ----------
def dex_strings(path):
    d = open(path, 'rb').read()
    if d[:4] != b'dex\n':
        raise ValueError('not a dex: ' + path)
    string_ids_size, string_ids_off = struct.unpack_from('<II', d, 0x38)
    out = []
    for i in range(string_ids_size):
        off = struct.unpack_from('<I', d, string_ids_off + 4 * i)[0]
        # uleb128 utf16 length
        p = off
        n = 0; shift = 0
        while True:
            b = d[p]; p += 1
            n |= (b & 0x7F) << shift
            if not b & 0x80:
                break
            shift += 7
        # MUTF-8 -> UTF-16 code units -> str
        units = []; cnt = 0
        while cnt < n:
            c = d[p]; p += 1
            if c < 0x80:
                units.append(c); cnt += 1
            elif (c & 0xE0) == 0xC0:
                c2 = d[p]; p += 1
                units.append(((c & 0x1F) << 6) | (c2 & 0x3F)); cnt += 1
            elif (c & 0xF0) == 0xE0:
                c2 = d[p]; c3 = d[p+1]; p += 2
                units.append(((c & 0x0F) << 12) | ((c2 & 0x3F) << 6) | (c3 & 0x3F)); cnt += 1
            else:
                p += 3; units.append(0xFFFD); cnt += 1
        out.append(struct.pack('<%dH' % len(units), *units).decode('utf-16-le', 'replace'))
    return out

# ---------- Virbox 字符串解密 ----------
def nibble(c):
    return ((ord(c) & 0x1F) + 9) % 25

def is_ciphertext(s):
    if len(s) < 4 or len(s) % 2 != 0:
        return False
    if not re.fullmatch(r'[0-9A-Fa-f]+', s[2:]):
        return False
    return True

def decrypt(s):
    """s = tag(2 chars) + hex body; 返回明文 str，失败返回 None"""
    if not is_ciphertext(s):
        return None
    tag1 = ord(s[1])
    h = s[2:]
    n = len(h) // 2
    out = bytearray(n)
    try:
        for i in range(n):
            hi = nibble(h[2 * i])
            lo = nibble(h[2 * i + 1])
            b = ((hi << 4) | lo) & 0xFF
            out[i] = ((b - i) & 0xFF) ^ tag1
    except Exception:
        return None
    if b'\x00' in out:
        return None
    try:
        return out.decode('utf-8')
    except UnicodeDecodeError:
        return None

def main():
    ap = argparse.ArgumentParser(description='还原 Virbox DEX-VMP 字符串加密')
    ap.add_argument('dex', nargs='+', help='dump 出来的 DEX 文件')
    ap.add_argument('--out', help='把结果写成 UTF-8 文本')
    a = ap.parse_args()
    paths, outpath = a.dex, a.out

    allpairs = []
    for path in paths:
        if not os.path.exists(path):
            continue
        strs = dex_strings(path)
        hit = 0
        for s in strs:
            p = decrypt(s)
            if p is not None:
                allpairs.append((path, s, p)); hit += 1
        print(f'[+] {os.path.basename(path)}: {len(strs)} 字符串, 命中密文 {hit}')

    # 去重
    seen = {}
    for path, s, p in allpairs:
        seen.setdefault(p, 0)
        seen[p] += 1
    print(f'[+] 合计密文 {len(allpairs)} 条, 唯一明文 {len(seen)} 条')

    lines = [f'{p}\t{s}\t{path}' for path, s, p in allpairs]
    if outpath:
        open(outpath, 'w', encoding='utf-8', newline='\n').write('\n'.join(lines))
        print(f'[+] -> {outpath}')
    else:
        for path, s, p in allpairs:
            print('  %s  ->  %s' % (s, p))
    return 0

if __name__ == '__main__':
    sys.exit(main())
