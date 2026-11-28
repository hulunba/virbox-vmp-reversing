"""dexstr.py — 自写 DEX 字符串 / 类 / 包统计，不依赖 androguard

用法：
    python dexstr.py classes.dex strings
    python dexstr.py classes.dex classes
    python dexstr.py classes.dex stats
"""
import argparse
import struct, sys

def uleb(b, o):
    r = 0; s = 0
    while True:
        x = b[o]; o += 1
        r |= (x & 0x7f) << s
        if not (x & 0x80): break
        s += 7
    return r, o

def read_mutf8(b, o):
    _, o = uleb(b, o)  # utf16 length
    n, o = uleb(b, o)  # byte length
    return b[o:o+n].decode('utf-8', 'replace')

def main(path):
    d = open(path, 'rb').read()
    assert d[:4] == b'dex\n', d[:4]
    (string_ids_size, string_ids_off, type_ids_size, type_ids_off,
     proto_ids_size, proto_ids_off, field_ids_size, field_ids_off,
     method_ids_size, method_ids_off, class_defs_size, class_defs_off) = \
        struct.unpack_from('<12I', d, 0x38)
    print('#dex magic', d[:8], 'strings', string_ids_size, 'types', type_ids_size,
          'protos', proto_ids_size, 'fields', field_ids_size, 'methods', method_ids_size,
          'classes', class_defs_size, file=sys.stderr)

    strings = []
    for i in range(string_ids_size):
        off, = struct.unpack_from('<I', d, string_ids_off + 4*i)
        try:
            strings.append(read_mutf8(d, off))
        except Exception:
            strings.append('')

    types = []
    for i in range(type_ids_size):
        idx, = struct.unpack_from('<I', d, type_ids_off + 4*i)
        types.append(strings[idx])

    classes = []
    for i in range(class_defs_size):
        o = class_defs_off + 32*i
        cidx, access, sidx, ssrc, isrc, cpoff, campos, cmeth = \
            struct.unpack_from('<IIIIIIII', d, o)
        # skip interfaces etc.
        classes.append((types[cidx], access))

    return strings, types, classes, d, (proto_ids_off, proto_ids_size,
                                       field_ids_off, field_ids_size,
                                       method_ids_off, method_ids_size,
                                       string_ids_off, string_ids_size)

def cli():
    ap = argparse.ArgumentParser(description='DEX 字符串 / 类 / 包统计')
    ap.add_argument('dex')
    ap.add_argument('mode', nargs='?', default='strings', choices=['strings', 'classes', 'stats'])
    a = ap.parse_args()

    s, t, c, d, meta = main(a.dex)
    mode = a.mode
    if mode == 'strings':
        for x in s: print(x)
    elif mode == 'classes':
        for name, acc in c: print('0x%04x' % acc, name)
    elif mode == 'stats':
        import collections
        cnt = collections.Counter()
        for name, acc in c:
            p = name.strip('L').rsplit('/', 1)[0]
            cnt[p] += 1
        for k, v in cnt.most_common(200): print(v, k)


if __name__ == "__main__":
    cli()
