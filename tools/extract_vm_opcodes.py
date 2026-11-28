#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
extract_vm_opcodes.py — 从 baksmali 产物中提取 Virbox DEX-VMP 的 opcode 表

原理：
  Virbox 把业务方法的字节码抽走，在 DEX 里只留下：
      const vX, <opcode>            # 方法编号
      new-array vY, ...             # 参数数组
      invoke-static {vX, vY}, Lm5d12baec;->F5d12baec_NN(I[Ljava/lang/Object;)Xxx;
  每个 opcode 唯一对应一个原始方法体。把 (opcode, 类, 方法名, 签名) 汇总，
  就得到一张 opcode -> 原始方法 的映射表，等价于还原了 VM 的"指令表"。

用法：
    python extract_vm_opcodes.py smali_out/            # 扫描目录
    python extract_vm_opcodes.py --md opcodes.md smali_out/
"""
import argparse
import sys, os, re, glob, collections

# .method public final foo(I)V
RE_METHOD = re.compile(r'^\.method\s+(.*?)\s+([\w$<>]+)\((.*?)\)(\S+)\s*$')
# invoke-static {v0, v1}, Lm5d12baec;->F5d12baec_05(I[Ljava/lang/Object;)V
RE_DISPATCH = re.compile(r'invoke-static\s+\{[^}]*\},\s*Lm5d12baec;->(F5d12baec_\w+)\((.*?)\)(\S+)')
# const v0, 0x50001
RE_CONST = re.compile(r'^const(?:/high16)?\s+v(\d+),\s*(0x[0-9a-fA-F]+|-?\d+)$')

def scan(root):
    files = glob.glob(os.path.join(root, '**', '*.smali'), recursive=True)
    rows = []
    for fn in files:
        try:
            txt = open(fn, encoding='utf-8', errors='replace').read().splitlines()
        except OSError:
            continue
        cls = None
        cur = None          # 当前方法 (name, params, ret, access)
        pending = []        # 最近若干条 const vX, imm
        for ln in txt:
            s = ln.strip()
            if s.startswith('.class'):
                m = re.search(r'(L[\w/$]+;)', s)
                if m: cls = m.group(1)
                continue
            m = RE_METHOD.match(s)
            if m:
                cur = (m.group(1), m.group(2), m.group(3), m.group(4))
                pending = []
                continue
            if s.startswith('.end method'):
                cur = None; pending = []
                continue
            mc = RE_CONST.match(s)
            if mc:
                pending.append(int(mc.group(2), 0))
                if len(pending) > 6: pending.pop(0)
                continue
            md = RE_DISPATCH.search(s)
            if md and cur:
                rows.append(dict(
                    opcode=pending[-1] if pending else None,
                    dispatch=md.group(1),
                    cls=cls, name=cur[1], params=cur[2], ret=cur[3],
                    access=cur[0], file=fn))
                pending = []
    return rows

def main():
    ap = argparse.ArgumentParser(description='从 baksmali 产物提取 Virbox VM opcode 表')
    ap.add_argument('root', nargs='?', default='smali_out', help='smali 目录')
    ap.add_argument('--md', help='把结果写成 Markdown 表')
    a = ap.parse_args()
    root, mdpath = a.root, a.md
    rows = scan(root)
    if not rows:
        print('[-] 未发现 VM 桩方法'); return 1

    by_op = collections.defaultdict(list)
    for r in rows:
        by_op[r['opcode']].append(r)

    print(f'[+] VM 桩方法 {len(rows)} 个, 不同 opcode {len(by_op)} 个')
    dist = collections.Counter(r['dispatch'] for r in rows)
    for k, v in sorted(dist.items()):
        print(f'    {k}: {v}')

    lines = ['# Virbox DEX-VMP Opcode 表', '',
             f'自动提取自 baksmali 产物，共 **{len(rows)}** 个 VM 桩方法、**{len(by_op)}** 个不同 opcode。', '',
             '## 分派器使用统计', '', '| 分派方法 | 返回类型 | 次数 |', '|---|---|---|']
    for k, v in sorted(dist.items()):
        rets = {r['ret'] for r in rows if r['dispatch'] == k}
        lines.append(f'| `{k}` | `{"/".join(sorted(rets))}` | {v} |')
    lines += ['', '## opcode 映射表', '',
              '| opcode | 类 | 方法 | 参数 | 返回 | 分派器 |', '|---|---|---|---|---|---|']
    for op in sorted(by_op, key=lambda x: (x is None, x)):
        for r in by_op[op]:
            opstr = hex(op) if op is not None else '?'
            cls = (r['cls'] or '').strip('L;').replace('/', '.')
            lines.append(f"| `{opstr}` | `{cls}` | `{r['name']}` | `{r['params']}` | `{r['ret']}` | `{r['dispatch']}` |")

    text = '\n'.join(lines)
    if mdpath:
        open(mdpath, 'w', encoding='utf-8', newline='\n').write(text)
        print(f'[+] -> {mdpath}')
    else:
        print(text)
    return 0

if __name__ == '__main__':
    sys.exit(main())
