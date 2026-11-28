# 02 · 原生 ELF 层技术分析（libcore.so / l5d12baec_*.so）

分析对象：`work/unpacked\` 下 6 个 ELF（只读，未做任何修改）
分析环境：Windows + MSYS bash；Python `python`（pyelftools 0.33 / capstone 5.0.7）；工作脚本与中间产物在 `work/native\`
证据性质：全部为**文件字节静态测量**（phdr/shdr/dynamic/dynsym 解析、逐 4 KiB 香农熵、魔术字节全字节扫描、capstone 反汇编）。文中每个数字都能用附录 A 的脚本复现。

---

## 0. 样本清单与摘要

| # | 路径（相对 unpacked\） | 大小 (B) | SHA-256 |
|---|---|---|---|
| 1 | `lib\arm64-v8a\libcore.so` | 1,886,704 | `e98b372f12187ec5ca79556bc73511fa997ada68eb4dba79fe824ba07a1842c6` |
| 2 | `lib\armeabi-v7a\libcore.so` | 1,501,128 | `0845d7b473c8e04e043680f5884975888365d16615f2fa6e92f5aefc6de698f9` |
| 3 | `assets\l5d12baec_a64.so` | 2,274,992 | `94e628be672c188a5d75d239ae3a2a80055aa7f6a4ec31264f46fde95a799789` |
| 4 | `assets\l5d12baec_a32.so` | 1,889,380 | `97dc94951adbf07fadb5b45ba710d6994650d02335e2f9f1b4d2f3cbb5671c75` |
| 5 | `assets\l5d12baec_x64.so` | 1,203,096 | `67be53dfce6f1de99118ab415d3217b6933e9804eecfc548eb307bbeeb2e8de7` |
| 6 | `assets\l5d12baec_x86.so` | 1,230,728 | `cffd105156fe91c38c1372c8fc0fa8ae04443bad98170e5a5fede4ec895e7d61` |

一句话结论：**6 个文件全部是深思数盾 Virbox Protector（Android VMP）加壳产物**——外壳是 Virbox 自带的 musl 静态运行时 + 自解密 loader（`libcore.so`），载荷是同样被 Virbox 处理过、以 `libapk_android_{a64,a32,x64,x86}.so` 为 SONAME 的"ELF 形状容器"（`l5d12baec_*.so`）。6 个文件**导出符号数全部为 0**；真实符号名被搬到自定义字符串 blob 里，靠运行时 `RegisterNatives` 注册。

---

## 1. ELF 结构逐项 dump

先列 6 个文件共有的结构改造特征（后文不再重复）：

- 大量节被**统一改名为 `.text`**（libcore_a64 有 16 个节、其中 7 个同名 `.text`；l5d_a64 有 9 个 `.text` 段）。直接破坏"按节名找 `.rodata`/`.init_array`"的静态流程。
- `.dynsym` 里塞入**成百上千条全零的 `STB_LOCAL/STT_NOTYPE/SHN_UNDEF` 伪符号**（整块 `00`，熵 0.02），把真符号挤到表尾、让 `nm -D` 输出被噪声淹没。
- 都存在一个 **AX 权限的 `SHT_NOBITS` `.bss`**（可执行零填充），大小即"解密后代码的落地容器"。
- 都有自定义 `PT_NOTE`：`namesz=0x14, descsz=0, type=0x65746f72, name="Virbox Protector\0"`，紧随一条标准 GNU build-id note。原始字节：
  `14 00 00 00 | 00 00 00 00 | 72 6f 74 65 | 56 69 72 62 6f 78 20 50 72 6f 74 65 63 74 6f 72 00`
  （type 小端读作 ASCII `"rote"`）——判定保护家族的**硬指纹**。

### 1.1 libcore.so（arm64-v8a，1,886,704 B）

```
e_type    = ET_DYN
e_machine = EM_AARCH64 (183)
e_entry   = 0x7f030
e_phnum   = 8      e_shnum = 28     e_shstrndx = 27
```

程序头（8 条）：

| # | 类型 | offset | vaddr | filesz | memsz | flags |
|---|---|---|---|---|---|---|
| 0 | PT_LOAD | 0x0 | 0x0 | 0xf0200 | 0x1f4144 | R+X (5) |
| 1 | PT_LOAD | 0x1050a8 | 0x2050a8 | 0x9048 | 0xae88 | R+W (6) |
| 2 | PT_LOAD | 0x11e0f0 | 0x21e0f0 | 0x818 | 0x818 | R+W (6) |
| 3 | PT_DYNAMIC | 0x11e728 | 0x21e728 | 0x1e0 | 0x1e0 | R+W |
| 4 | PT_NOTE | 0x1f0d0 | 0x1f0d0 | 0x44 | 0x44 | R |
| 5 | PT_NOTE | 0xdabc0 | 0xdabc0 | 0x98 | 0x98 | R |
| 6 | PT_GNU_EH_FRAME | 0xf0200 | 0x1d8ab0 | 0 | 0x3eb4 | R |
| 7 | PT_GNU_STACK | – | – | – | – | RW |

注意 **PH0 的 filesz (0xf0200) 远小于 memsz (0x1f4144)**：差值 0x104f44（1,068,868 B）是运行时才填充的区域，其中 `0x103f44` 正是那个可执行 `.bss`。

节头（节名几乎全部是 `.text`）：

| 节名 | type | flags | offset | size | addr |
|---|---|---|---|---|---|
| .rela.dyn | RELA | A | 0xd990 | 0x468 | 0xd990 |
| .text | PROGBITS | AX | 0xddf8 | 0xac8 | 0xddf8 |
| .dynsym | DYNSYM | A | 0xe8c0 | 0x105f0 | 0xe8c0 |
| .text | PROGBITS | AX | 0x1eeb0 | 0x130 | 0x1eeb0 |
| .gnu.version_r | VERNEED | A | 0x1efe0 | 0x40 | 0x1efe0 |
| .text | PROGBITS | AX | 0x1f020 | 0xd0 | 0x1f020 |
| .note.gnu.build-id | NOTE | A | 0x1f0f0 | 0x24 | 0x1f0f0 |
| .text | PROGBITS | AX | 0x1f114 | 0x5c44c | 0x1f114 |
| .gnu.version | VERSYM | A | 0x7b560 | 0x15d4 | 0x7b560 |
| .text | PROGBITS | AX | 0x7cb34 | 0x4a4c | 0x7cb34 |
| .dynstr | STRTAB | A | 0x81580 | 0x1c535 | 0x81580 |
| .text | PROGBITS | AX | 0x9dab5 | 0x3d10b | 0x9dab5 |
| .note.android.ident | NOTE | A | 0xdabc0 | 0x98 | 0xdabc0 |
| .text | PROGBITS | AX | 0xdac58 | 0x155a8 | 0xdac58 |
| .bss (SH16) | NOBITS | **AX** | 0xf0200 | **0x103f44** | 0xf0200 |
| .init_array | INIT_ARRAY | WA | 0x1050a8 | 8 | 0x2050a8 |
| .fini_array | FINI_ARRAY | WA | 0x1050b0 | 0x20 | 0x2050b0 |
| .data | PROGBITS | WA | 0x1050d0 | 0x63d0 | 0x2050d0 |
| .got | PROGBITS | WA | 0x10b4a0 | 0x1b60 | 0x20b4a0 |
| .data | PROGBITS | WA | 0x10d000 | 0x10f0 | 0x20d000 |
| .bss | NOBITS | WA | 0x20e0f0 | 0x1e40 | 0x20e0f0 |
| .data | PROGBITS | WA | 0x11e0f0 | 0x638 | 0x21e0f0 |
| .dynamic | DYNAMIC | WA | 0x11e728 | 0x1e0 | 0x21e728 |
| .symtab | SYMTAB | – | 0x11e908 | 0x18 | 0 |
| .strtab | STRTAB | – | 0x11e920 | 1 | 0 |
| .shstrtab | STRTAB | – | 0x11e921 | 0x178 | 0 |

`.dynamic`（关键项）：

```
NEEDED   liblog.so, libdl.so, libm.so, libc.so
SONAME   libcore.so
INIT     0x33ea0
INIT_ARRAY 0x2050a8 (sz 8)      FINI_ARRAY 0x2050b0 (sz 0x20)
FLAGS    0x8                    FLAGS_1 0x1 (DF_1_NOW)
RELACOUNT 0x14                  PLTGOT 0x20b4a0
HASH 0x9ea70   GNU_HASH 0xa5160   VERSYM 0x7b560   VERNEEDNUM 2
STRTAB 0x81580 (sz 0x1c535)      SYMTAB 0xe8c0   STRSZ 0x1c535
```

`.init_array` 内容：`[0x52bb0]`
`.fini_array` 内容：`[0x52fa4, 0x52f94, 0x70d68, 0x79ab4]`

> **关键异常**：这 5 个地址**全部落在加密码区 `0x38000–0x7b000` 内**（§3.2）。capstone 在该区间线性反汇编得到 **0 条合法指令**。也就是说：按文件原样，`init_array` 目标不可执行；必须由明文 `DT_INIT (0x33ea0)` 先解密/映射，`init_array` 才有意义。这本身证明"文件里的 init_array 是给解密后镜像用的"。

符号表：

```
.dynsym 条目数 = 2794
  ├─ 2767 × STB_LOCAL / STT_NOTYPE / SHN_UNDEF，st_value=0, st_size=0（全零填充）
  ├─   22 × STB_GLOBAL / STT_FUNC / SHN_UNDEF
  └─    5 × STB_WEAK   / STT_FUNC / SHN_UNDEF
⇒ 导入 27，导出 0
.symtab 条目数 = 1（仅空符号；符号表已被剥离）
```

27 个导入（全部 `SHN_UNDEF`）：

| 类别 | 符号 |
|---|---|
| 内存/系统 | `mmap`, `munmap`, `sbrk`, `sysconf`, `__errno`, `abort` |
| 字符串/内存 | `memcpy`, `memset`, `memmove`, `strlen`, `strcpy`, `strcmp`, `strncmp`, `strstr`, `strrchr` |
| 文件 | `open`, `read`, `close` |
| 动态链接 | `dl_iterate_phdr`(W), `dlsym`, `dlvsym`(W), `dladdr`, `getprogname` |
| 信号 | `sigprocmask`(W), `sigaction`(W), `signal`(W) |
| 日志 | `__android_log_print` |

**导出符号清单：空（0 条）。**

`mprotect` **不在导入表**——刻意为之：解密后要改页权限，但用 `dlsym`/内部解析拿 `mprotect`，使"看到 mprotect 导入就知道是壳"的启发式失效（字符串层面仍有 5 处 `mprotect`：`0x17a8d0 / 0x17a940 / 0x17aa5f / 0x1c5a1f / 0x1c8354`）。

### 1.2 libcore.so（armeabi-v7a，1,501,128 B）

```
e_type ET_DYN   e_machine EM_ARM (40)   e_entry 0x0
e_flags 0x5000200 (EF_ARM_EABI_VER5)    e_phnum 8    e_shnum 31   e_shstrndx 30
```

`.dynamic`：

```
NEEDED libc.so, libdl.so, liblog.so, libm.so      SONAME libcore.so
INIT 0x79140        INIT_ARRAY vaddr 0x17f4d4 (sz 4)   FINI_ARRAY vaddr 0x17c2dc (sz 0x10)
RELCOUNT 0x13       VERDEFNUM 1
```

`.init_array = [0x42db9]`（Thumb 指针）
`.fini_array = [0x42ea4, 0x42e90, 0x57444, 0x60fb8]`

`0x42db9` 落在 `.dynsym`（`0x37700 + 0xb750 = 0x42e50`）**末端全零区**，该处字节为连续 `00 00 00 00`（ARM 下即 `andeq r0,r0,r0`），形成一段"零滑板"，向前滑到 `0x42e50` 的 `.text`（0x3f0 B）与 `0x4492a` 的第二段 `.text`；而 `0x42ea4/0x42e90` 本身就在 `0x42e50–0x43240` 的真实代码里。

节头（择要）：

| 节名 | offset | size | 备注 |
|---|---|---|---|
| .rel.dyn | 0xc78 | 0x180 | |
| .text | 0xdf8 | 0x36908 | **H=7.96，202/219 块 ≥7.5 ⇒ 整段加密（223,496 B）** |
| .dynsym | 0x37700 | 0xb750 | 全零伪符号 |
| .text | 0x42e50 | 0x3f0 | 真实代码（fini_array 目标） |
| .gnu.version | 0x43240 | 0x16ea | 全零 |
| .text | 0x4492a | 0x5a36 | 明文混淆代码 H=6.41 |
| .note.android.ident | 0x4a360 | 0x98 | api 21 / r20b / 5948944 |
| .note.gnu.build-id | 0x4a3f8 | 0x24 | desc `a17f7ef25ec58a0a1fad0dd7d8ae45c41acca378` |
| .text | 0x4a41c | 0x109a4 | H=6.01 |
| .dynstr | 0x5adc0 | 0x1e0e7 | H=0.03（名字只在尾部） |
| .text | 0x78ea7 | 0x1d19 | |
| .text | 0x7ac00 | 0x52dc0 | **H=6.46，最长明文代码段（339,392 B）** |
| .text | 0xcd9dc | 0x5758 | H=3.18（字面量/表密集） |
| .ARM.attributes | 0xdacd1 | 0x36 | 见 §2.4 |
| .shstrtab | 0xdad07 | 0x19e | |

符号：`.dynsym` 2933 条 = 2904 全零 LOCAL + 25 GLOBAL FUNC undef + 4 WEAK FUNC undef ⇒ **导入 29，导出 0**；`.symtab` 仅 1 条空符号。

### 1.3 l5d12baec_a64.so（2,274,992 B）

```
ET_DYN EM_AARCH64   e_entry 0x20b2a0   e_phnum 8   e_shnum 27   e_shstrndx 26
```

| # | 类型 | offset | vaddr | filesz | memsz | flags |
|---|---|---|---|---|---|---|
| 0 | PT_LOAD | 0 | 0 | 0x2101c8 | 0x5ae078 | R+X |
| 1 | PT_LOAD | 0x217c30 | 0x5b3c30 | 0x60f0 | 0xb628 | R+W |
| 2 | PT_LOAD | 0x221d20 | 0x5b9d20 | 0x1d60 | 0x1d60 | R+W |
| 3 | PT_LOAD | 0x227a80 | 0x5bfa80 | 0x830 | 0x830 | R+W |
| 4 | PT_DYNAMIC | 0x2280a0 | 0x5c00a0 | 0x210 | 0x210 | R+W |
| 5 | PT_NOTE | 0x1ef200 | 0x1ef200 | 0xb8 | 0xb8 | R |
| 6 | PT_GNU_EH_FRAME | 0x2101c8 | 0x59b6b4 | 0 | 0x3264 | R |
| 7 | PT_GNU_STACK | – | – | – | – | RW |

| 节名 | offset | size | 熵/说明 |
|---|---|---|---|
| .rela.dyn | 0x1250 | 0x468 | |
| **.text** | **0x16b8** | **0x1d6b58** | **H=7.99，1872/1883 块 ≥7.5 ⇒ 1,927,000 B 密文（载荷主体）** |
| .dynstr | 0x1d8210 | 0xc04 | H=0.80 |
| .text | 0x1d8e14 | 0x1640c | H=6.61 明文（loader 逻辑） |
| .note.android.ident | 0x1ef220 | 0x98 | api 21 / r21e / 7075529 |
| .text | 0x1ef2b8 | 0x15f68 | H=5.66 |
| .gnu.version | 0x205220 | 0x298 | |
| .text | 0x2054b8 | 0x67c8 | H=6.21 |
| .dynsym | 0x20bc80 | 0x1f20 | H=0.12 全零 |
| .text | 0x20dba0 | 0x1f70 | **诱饵符号名表** |
| .text | 0x20fb70 | 0x658 | H=5.02 |
| **.bss (AX)** | 0x2101c8 | **0x39deb0** | **3,792,048 B 可执行零填充 = 解密落地容器** |
| .init_array | 0x217c30 | 0x28 | vaddr 0x5b3c30 |
| .fini_array | 0x217c58 | 0x10 | |
| .data | 0x217c68 | 0x3840 | |
| .got | 0x21b4a8 | 0xb58 | |
| .data | 0x21c000 | 0x1d20 | 含假 dex @0x21c0f0 |
| .bss | 0x5b9d20 | 0x5538 | vaddr 段 |
| .data | 0x221d20 | 0x1d60 | 运行时重定位表 |
| .data | 0x227a80 | 0x620 | |
| .dynamic | 0x2280a0 | 0x210 | |
| .symtab | 0x2282b0 | 0x1f20 | **与 .dynsym 逐字节重复** |
| .strtab | 0x22a1d0 | 0xc04 | |
| .shstrtab | 0x22add4 | 0x215 | |

`.dynamic`：

```
NEEDED libandroid.so, liblog.so, libz.so, libm.so, libdl.so, libc.so
SONAME libapk_android_a64.so
INIT   0x20eed0
FINI   0x4deb78      ← 落在 AX .bss 内（文件里是 0）
INIT_ARRAY vaddr 0x5b3c30 (sz 0x28) → [0x2fc440, 0x2fc628, 0x2fc688, 0x2fc7a0, 0x35d2e8]
FINI_ARRAY                        → [0x2fc838, 0x2fc828]
```

**这 7 个地址全部落在 `0x2101c8–0x5ae078` 的 AX `.bss` 里** ⇒ 文件对应字节为 0，只有 `DT_INIT` 运行并写入后才有代码。也就是说：**这个 .so 无法按常规 `dlopen` 语义被正确初始化**（init 指向未初始化内存），它是"由外部 loader 先填充、再调用"的容器。

符号：`.dynsym` 332 = 305 全零 LOCAL NOTYPE + 22 GLOBAL + 5 WEAK ⇒ **导入 27，导出 0**。

`.dynstr` 全量（文件顺序）：`libandroid.so liblog.so libz.so libm.so libdl.so libc.so libapk_android_a64.so LIBC sysconf memcpy memset memmove mmap sbrk __errno abort munmap dl_iterate_phdr __android_log_print strlen strcpy open read strcmp strncmp strstr close strrchr sigprocmask sigaction signal dlsym dlvsym dladdr getprogname` —— 与 libcore.so 的 27 个导入**完全一致**（同一套 Virbox 外壳模板）。

**诱饵符号表**（`0x207b30` 起，位于名为 `.text` 的节内，纯字符串、无对应 dynsym 条目）：
`deflateEnd deflateInit2_ memchr mmap munmap pread64 JNI_OnLoad abort access chmod fflush fgets fwrite getpid mkdir strchr strrchr strtod strtoull pthread_mutex_destroy sscanf closedir fmod fmodf opendir readdir realloc strcat vsprintf srand fileno freopen`
——让"扫字符串找 `JNI_OnLoad`/`deflateInit2_`"的人误以为这是正常的 zlib+JNI 库（`JNI_OnLoad` 字符串在 `0x207b66`，但**没有任何 dynsym 或重定位引用它**）。

### 1.4 l5d12baec_a32.so（1,889,380 B）

```
ET_DYN EM_ARM  e_entry 0x0  e_flags 0x5000200  e_phnum 10  e_shnum 31  e_shstrndx 30
```
程序头含 `PT_PHDR (0x34)` 与 `PT_ARM_EXIDX (vaddr 0x479604, memsz 0x2f20)`。

```
NEEDED libc.so, libdl.so, libm.so, libandroid.so, liblog.so, libz.so
SONAME libapk_android_a32.so
INIT 0x2ba80      ← 该地址落在 .dynsym 区间 0x2a080–0x2b610 内（自相矛盾，见 §5.4）
FINI 0x29e2b8
INIT_ARRAY vaddr 0x48f8e0 (off 0x1bf8e0, sz 0x14) → [0x262d89, 0x262f4d, 0x262f99, 0x26306d, 0x2abeed]
FINI_ARRAY vaddr 0x48f8d8 → [0x263100, 0x2630ec]
```

节头（择要）：`.rel.dyn 0x27f8/0x180`；`.text 0x2978/0x2dc8`；`.gnu.version 0x5740/0x2b2`；`.text 0x59f2/0x1f6e`；`.note 0x7960/0x98`；`.text 0x79f8/0x19e08`；`.gnu.version_r 0x21800/0x60`；`.text 0x21860/0x20`；`.dynstr 0x21880/0xd84`；`.text 0x22604/0x11bc`；`.gnu.version_d 0x237c0/0x1c`；`.text 0x237dc/0x68a4`；`.dynsym 0x2a080/0x1590`；**`.text 0x2b610/0x18cb64`（H≈7.9，1,556,480 B 密文）**；**`.bss AX 0x1b8174 size 0x2d1694`（2,956,180 B）**；`.data 0x1bdd20/0x1bb8`；`.fini_array 0x1bf8d8/8`；`.init_array 0x1bf8e0/0x14`；`.got 0x1bfa2c/0x5d4`；`.data 0x1c0000/0x11dc`（假 dex @0x1c0074）；`.bss 0x4911dc/0x4618`；`.data 0x1c51dc/0x13a4`；`.data 0x1ca580/0x340`；`.dynamic 0x1ca8c0/0x118`；`.ARM.attributes 0x1ca9d8/0x36`；`.symtab 0x1caa10/0x1590`（重复）；`.strtab 0x1cbfa0/0xd84`；`.shstrtab 0x1ccd24/0x266`。

`DT_INIT = 0x2ba80` 落在 `.dynsym` 节内，是**保护器故意写坏的陷阱指向**（该处字节实为伪造的 ARM 指令序列，见 §5.4）。真实入口是 `init_array` 的 5 个地址。

符号：345 = 316 全零 + 25 GLOBAL + 4 WEAK ⇒ **导入 29，导出 0**。

### 1.5 l5d12baec_x64.so（1,203,096 B）

```
ET_DYN EM_X86_64  e_entry 0x0  e_phnum 9  e_shnum 31
NEEDED libc,libdl,libm,libandroid,liblog,libz   SONAME libapk_android_x64.so
INIT 0x19f50            (= `jmp 0x18a40`)
INIT_ARRAY off 0xe38f0 (vaddr 0x2eb8f0, sz 0x10) → [0x161930, 0x161b50]
DT_FINI_ARRAY                                    → [0x161bf0, 0x161bd0]
```
节：`.text 0x4158/0x678`；`.text 0x4830/0x11080`；`.text 0x158cc/0x124`；`.text 0x15a88/0x238`；`.dynsym 0x15cc0/0x1b78`；**`.text 0x17838/0xc2b70`（796,528 B 密文）**；`.text 0xdae63/0xfd`；`.text 0xdb1aa/0x108e`；`.data 0xe0290/0x3650`；`.init_array 0xe38f0/0x10`；`.data 0xe3900/0x270`；`.data 0xe3ff8/0x2ca48`（假 dex @0x10ee60）；`.data 0x114a40/0x98c0`；`.data 0x122300/0x620`。
符号：293 = 266 全零 + 22 + 5 ⇒ **导入 27，导出 0**。
**实测**：`init_array[0] = 0x161930` 在文件中**不存在**（`vaddr→offset` 映射失败）——落在 `memsz` 超出 `filesz` 的零填充区。与 a64 完全同构。

### 1.6 l5d12baec_x86.so（1,230,728 B）

```
ET_DYN EM_386  e_entry 0x0  e_phnum 9  e_shnum 31
SONAME libapk_android_x86.so
未观察到 DT_INIT（DT 表中无 INIT 项）
INIT_ARRAY off 0xf3988 (vaddr 0x31f988) → [0x173580, 0x1737a0]
FINI_ARRAY off 0xf3980 → [0x1738a0, 0x173860]
```
节：`.text 0x1f78/0x4188`；`.text 0x6b67/0x11919`；`.dynsym 0x18480/0x11e0`；`.text 0x19660/0xc20`；`.text 0x1a4bc/0x126f4`；`.text 0x2cc48/0x1158`；**`.text 0x2ddbc/0xbda84`（776,836 B 密文）**；`.text 0xeb8a0/0x8b4`；`.data 0xf1de0/0x1ba0`；`.init_array 0xf3988`；`.data 0xf3990/0x138`；`.data 0xf3ffc/0x267e4`（假 dex @0x1196ac）；`.data 0x11e7e0/0x77e0`；`.data 0x129fc0/0x340`。
符号：290 = 259 全零 + 23 + 4 ⇒ **导入 27，导出 0**。

### 1.7 导入/导出汇总

| 文件 | dynsym 条目 | 全零 LOCAL | 真实导入 | 导出 | symtab |
|---|---|---|---|---|---|
| libcore a64 | 2794 | 2767 | **27** | **0** | 1 |
| libcore a32 | 2933 | 2904 | **29** | **0** | 1 |
| l5d a64 | 332 | 305 | **27** | **0** | 332（与 dynsym 重复） |
| l5d a32 | 345 | 316 | **29** | **0** | 345（重复） |
| l5d x64 | 293 | 266 | **27** | **0** | 293（重复） |
| l5d x86 | 290 | 259 | **27** | **0** | 290（重复） |

**导出清单：6 个文件全部为空。** 这不是"库本来没有对外函数"，而是保护器的既定动作（§6.1）。

---

## 2. 这 6 个二进制究竟是什么

### 2.1 保护家族指纹：Virbox Protector（深思数盾）

三处独立证据互证：

1. **自定义 `PT_NOTE`**：6 个文件各一条 `namesz=0x14, descsz=0, type=0x65746f72, name="Virbox Protector"`，位置 `libcore_a64 0x1f0dc` / `libcore_a32 0x4a34c` / `l5d_a64 0x1ef20c` / `l5d_a32 0x794c` / `l5d_x64 0x159dc` / `l5d_x86 0x2cb9c`。
2. **指令级"花指令"**：所有明文入口共用同一套 `add/sub 净零 + 垃圾 stp/push + eor/rbit + adr + b` 膨胀块（§5），块间用无条件 `b` 拼链，线性反汇编必然错位。这是 Virbox Android 版的固定模板，不是编译器产物。
3. **ELF 改造习惯**：节名全改 `.text`、`.dynsym` 塞全零伪符号、`symtab` 与 `dynsym` 逐字节复制、AX `SHT_NOBITS .bss`、`DT_INIT` 指向密文或错位区——这套"五件套"在 6 个文件里一致出现。

版本层面：`note.android.ident` 显示 NDK **r20b**（libcore_a32，api 21，build 5948944）与 **r21e**（4 个 l5d，build 7075529；l5d_a32 的 api 为 16）。Virbox 版本号字符串在静态层**未出现**（`"1.3"` 只是 libcore_a32 overlay 的碎片，不足以定版）。⇒ **家族可确定（Virbox Protector Android VMP），精确版本不能仅凭静态确定**——需要看运行时加载的模块。同时：APK 内**不存在** `libvirbox*.so`，说明是"静态壳 + 内嵌 loader"形态，而不是外挂 libvirbox 运行时。

### 2.2 libcore.so = 静态链接 musl 运行时 + Virbox loader

- `libcore_a64` 在文件尾部（overlay，`0x11e922` 之后）保留了**加固前的原始节名表**：`gnu.hash .dynsym .dynstr .gnu.version .gnu.version_r .rela.dyn .rela.plt .text .rodata .eh_frame_hdr .eh_frame .gcc_except_table .note.android.ident .init_array .fini_array .data.rel.ro .dynamic .got .data .bss .comment .strtab .symtab .note.gnu.build-id` —— 原始镜像有 `.rodata`、`.eh_frame`、`.gcc_except_table`、`.comment`，是**正常 C++ 产物**，被 Virbox 重排后只剩一堆 `.text`。
- 同一 overlay 的 `0x1c5a00` 是 musl 的 `STT_FILE` 文件名表：`procs_sched / madvise.o / mmap64.o / mprotect.o / munmap.o / sbrk.o / mremap.o / prctl.o / setvmaname.o / prctl_supported.0 / sysinfo.o / __mtag_tag_zero_region.o / __mtag_tag_region.o / malloc-hugepages.o / mode_always.2 / mode_madvise.1 / mode_never.0 / fprintf_chk.o / memcpy_chk.o / mempcpy_chk.o / stack_chk_fail.o / dl-debug.o / dl-debug-symbols.o / dl-tls.o` —— 这是 **musl libc 的目标文件名**（glibc 不会出现 `mmap64.o` + `__mtag_tag_*` + `mode_madvise.1` 这种组合）。
- 导入表全是 musl 风味：`sbrk`、`__errno`、`getprogname`、`dl_iterate_phdr`（musl 语义）、`__android_log_print`。
- ⇒ `libcore.so` 不是"薄壳"，而是**把 musl libc 静态链进来 + Virbox loader + 被保护业务代码**打包成一个自给自足的 .so。这也解释了为什么它只有 27 个导入、且没有 `mprotect`（musl 的 `mprotect` 在静态链接下是内部符号，被改名/内联了）。

### 2.3 业务层身份：NetGuard 系 JNI 代理/防火墙胶水

`libcore_a64` 在 `0xade40–0xae400` 有一段**连续 JNI 名字 blob**（每个名字只出现一次，作为字符串保留但**没有对应 dynsym 条目**）：

```
_Z21crash_install_handlerPKc
Java_app_greyshirts_firewall_proxy_CrashDumper_jniInstall
JNI_OnLoad
Java_app_greyshirts_firewall_proxy_ProxyWorker_nativeStart / nativeStop / nativeProbe /
  nativeIsRunning / nativeSetLogging / nativeDumpMemoryLogging /
  nativeNotifyDnsResolved / nativeNotifyNeedToRequeryBlockingRule
_ZN12ProxyGlueJni11setupThreadEv
_ZN12ProxyGlueJni13deletePkgNameEPv
_ZN12ProxyGlueJni17isConnectionAliveEPhiS0_ii
_ZN12ProxyGlueJni17queryActionForTCPEPhiPvb
_ZN12ProxyGlueJni22pollNetworkStateChangeEv
_ZN12ProxyGlueJni30queryActionForNewTCPConnectionEiPhiS0_i
_ZN12ProxyGlueJni30queryActionForNewUDPConnectionEiPhiS0_i
_ZN12ProxyGlueJni7onDyingEv
_ZN12ProxyGlueJni7protectEi
_ZN12ProxyGlueJniC2EP7_JNIEnvP8_jobject   (+ D0Ev / D2Ev)
_ZN7_JNIEnv13CallIntMethodEP8_jobjectP10_jmethodIDz (+CallVoid/CallObject/CallBoolean)
_ZTI12ProxyGlueJni  _ZTI9ProxyGlue  _ZTV12ProxyGlueJni  _ZTS…
Java_app_greyshirts_firewall_app_AppInfo…
```

`app.greyshirts.firewall` 是 **NetGuard**（开源 Android 防火墙/VPN 代理）的包名；`ProxyWorker`/`ProxyGlue`/`queryActionForTCP`/`nativeNotifyDnsResolved` 对应 NetGuard 的 TCP/UDP 转发与 DNS 阻断逻辑。⇒ 被保护业务代码是**"VPN 服务 + 用户态 TCP/UDP 代理 + 域名阻断"**，与本 APK 的"端口/网络工具"定位一致（`unpacked\assets\` 下的 `nl_hz_*.sh`、`nl_unlock.sh`、`plugon/plugoff`、`platform.mtk_v2.sh` 一整套设备脚本也印证这一点）。

**JNI 注册方式**：`RegisterNatives` 在**全文件 ASCII 与 UTF-16 里 0 命中**。含义明确——壳没留明文，而是：壳自己的 `JNI_OnLoad` 从 blob 按名字查 `_ZN7_JNIEnv14RegisterNativesE…`（名字被拆/加密，或直接内联调用 `JNINativeInterface` 第 215 项函数指针）。两种都意味着**静态看不到 `Java_*` 导出是设计目标**，不是残留。

### 2.4 ARM attributes / NDK / build-id

```
libcore_a32 .ARM.attributes @0xdacd1, size 0x36:
  "aeabi" / "ARM v7" / Tag_CPU_arch = 10 (v7) / Tag_CPU_arch_profile = 'A' / Tag_ISA_use = 1
  未出现 Tag_Advanced_SIMD_arch  ⇒ 未声明 NEON（与 r20b 默认 armv7-a 构建一致）
libcore_a32 .note.android.ident: "Android" api 0x15(21) "r20b" build 5948944
libcore_a64 / 4×l5d .note.android.ident: api 0x15(21) "r21e" build 7075529（l5d_a32 为 api 0x10=16）
libcore_a32 .note.gnu.build-id: desc a17f7ef25ec58a0a1fad0dd7d8ae45c41acca378
```
build-id 是唯一可用于"同批次/同版本比对"的稳定标识，但**不能**反查 Virbox 版本。

### 2.5 "是 ELF 形状，但不是可 dlopen 的 ELF"

4 个 l5d 文件 `e_entry = 0`；`DT_INIT` 要么缺失（x86）、要么指向错位区（a32）、要么指向 bss（a64）；`init_array`/`fini_array` 目标**全部**在 AX `.bss`（文件里为 0）。正常 ELF 的 `init_array` 必须指向文件里已存在的代码。⇒ 这 4 个是**"待填充容器"**：由外部（libcore 的 loader 或壳内 loader）先 `mmap` 出 AX 区、解密写入、再按表调用。放在 `assets/` 而不是 `lib/` 也符合这一点——**不会被 `System.loadLibrary` 直接加载**，必须由壳从 assets 读出来自己映射。

---

## 3. 熵地图（逐 4 KiB Shannon）

方法：每 4096 B 计算以字节为符号的 Shannon 熵；`H >= 7.5` 记为密文/压缩，`H <= 1.0` 记为零/常量填充。

### 3.1 总体

| 文件 | 4K 块数 | 平均 H | 高熵总长 |
|---|---|---|---|
| libcore_a64 | 461 | 4.379 | 274,432 B（+ 零星 16 KiB） |
| libcore_a32 | 367 | 4.963 | 212,992 B（+ 3 处小段） |
| l5d_a64 | 556 | 7.295 | 1,925,120 B |
| l5d_a32 | 462 | 7.216 | 1,556,480 B |
| l5d_x64 | 294 | 5.692 | 692,224 B |
| l5d_x86 | 301 | 6.033 | 774,144 B |

### 3.2 `H >= 7.5` 区间（精确文件偏移）

| 文件 | 区间 | 长度 | 备注 |
|---|---|---|---|
| libcore_a64 | `0x38000–0x7b000` | **274,432 B** | 单块 H 7.75–7.95；**init_array/fini_array 目标全在此区间内** |
| libcore_a64 | `0x180000–0x18f000` | 2×4K 块 7.68–7.96 | 局部（overlay 内高熵常量表） |
| libcore_a32 | `0x1000–0x35000` | **212,992 B** | 对应 `.text 0xdf8/0x36908`，202/219 块 ≥7.5 |
| libcore_a32 | `0x51000–0x53000` / `0x142000–0x144000` / `0x157000–0x158000` | 各 8 KiB | H 7.956，局部密文常量 |
| l5d_a64 | `0x2000–0x1d8000` | **1,925,120 B** | 连续，载荷主体（`.text 0x16b8/0x1d6b58`） |
| l5d_a32 | `0x3c000–0x1b8000` | **1,556,480 B** | 连续（`.text 0x2b610/0x18cb64`） |
| l5d_x64 | `0x1c000–0xc5000` | **692,224 B** | 连续（`.text 0x17838/0xc2b70`） |
| l5d_x86 | `0x2e000–0xeb000` | **774,144 B** | 连续（`.text 0x2ddbc/0xbda84`） |

### 3.3 `H <= 1.0` 区间（零/常量）

| 文件 | 区间 | 说明 |
|---|---|---|
| libcore_a64 | `0x0–0xd000`、`0xf000–0x1e000`、`0x82000–0x9d000`、`0xf0000–0x105000`、`0x10e000–0x11e000` | ELF 头/节名/`.dynsym` 全零块/`.gnu.version` 全零/bss 前导 |
| libcore_a32 | `0x36000–0x37000`、`0x38000–0x42000`、`0x5b000–0x78000`（118,784 B）、`0xd3000–0xd5000`、`0x14b000–0x14d000`、`0x166000–0x167000`、`0x16b000–0x16c000` | 同上（`.dynsym` 全零 118 KiB 最显眼） |
| l5d_a64 | `0x0–0x1000`、`0x20c000–0x20d000`、`0x210000–0x218000`(32K)、`0x21e000–0x222000`(16K)、`0x224000–0x22a000`(24K) | 头部 + `.dynsym` 全零 + 尾部对齐 |
| l5d_a32 | `0x0–0x2000`、`0x2a000–0x2b000`、`0x1b8000–0x1bd000`(20K)、`0x1c1000–0x1c5000`(16K)、`0x1c7000–0x1cc000`(20K) | 同上 |
| l5d_x64 | `0x0–0x4000`、`0x16000–0x17000`、`0xdc000–0xe0000`、`0xf3000–0xf7000`、`0xfb000–0x100000`、`0x101000–0x10e000`(53K)、`0x111000–0x114000`、`0x11e000–0x125000`(28K) | 同上 |
| l5d_x86 | `0x0–0x2000`、`0xec000–0xf1000`(20K)、`0x101000–0x105000`、`0x108000–0x10a000`、`0x10b000–0x10c000`、`0x10d000–0x119000`(49K)、`0x11b000–0x11e000`、`0x126000–0x12c000`(24K) | 同上 |

### 3.4 分节熵（决策级）

| 文件/节 | size | H | 判读 |
|---|---|---|---|
| libcore_a64 `.dynsym` | 0x105f0 | **0.02** | 全零伪符号 |
| libcore_a64 `.gnu.version` | 0x15d4 | ~0 | 全零 |
| libcore_a64 `.dynstr` | 0x1c535 | **0.03** | 绝大部分为 0，名字集中在尾部 `0x9d9c0` 附近 |
| libcore_a64 `.text 0x1f114` | 0x5c44c | **7.74** | 258/370 块 ≥7.5；前 ~0x18000 B 明文，其余密文 |
| libcore_a64 `.text 0x9dab5` | 0x3d10b | 6.41 | 明文混淆代码 + 字面量 |
| libcore_a64 `.text 0xdac58` | 0x155a8 | 4.10 | 明文（表/字符串密集） |
| libcore_a32 `.text 0xdf8` | 0x36908 | **7.96** | 加密 |
| libcore_a32 `.text 0x7ac00` | 0x52dc0 | 6.46 | 最长明文代码段（339,392 B） |
| l5d_a64 `.text 0x16b8` | 0x1d6b58 | **7.99** | 1872/1883 块 ≥7.5 |
| l5d_a64 `.dynstr` | 0xc04 | 0.80 | 名字表 |
| l5d_a64 `.dynsym` | 0x1f20 | 0.12 | 全零 |
| l5d_x64 `.text 0x17838` | 0xc2b70 | ~7.99 | 加密 |
| l5d_x86 `.text 0x2ddbc` | 0xbda84 | ~7.9 | 加密 |

### 3.5 密文的密码学性质测量（l5d_a64 `0x40000–0x180000`，13,513 个 32-bit 字）

| 测试 | 结果 | 判读 |
|---|---|---|
| 32-bit 字最高字节分布 | 256 个值全部出现，最高频仅 ~1700（均匀期望 1679） | 输出均匀，非"指令替身编码" |
| 单字节频次 Top8 | 255/251/246/123/254/127/236/247 | 无 ASCII/指令偏好 |
| XOR 周期 p=1,2,3,4,8,16,256,4096 | 全部 H≈7.986，零字节 45–67/13513 | **不存在重复密钥 XOR** |
| 首部结构 | `0x16b8`: `00000000 00000000 dac00129 dac00129 8b0d0129 d1019dad 91019dad cb0d012d 91000129 cb0d0129 8b0d0129 …` | 有固定明文前缀 prologue，其后即密文 |

⇒ 载荷是**分组/流密码**（Virbox 自家 VM 加密），不是简单 XOR/换表。仅凭密文无法恢复密钥。

---

## 4. 内嵌载荷搜索

扫描方式：对整文件字节做 `bytes.find`（含重叠位置），命中后看该处 4 KiB 块熵。

### 4.1 `dex\n035`：每文件 1 个，且是**假 DEX**

| 文件 | 偏移 | 块熵 | 大小 | 判读 |
|---|---|---|---|---|
| l5d_a64 | `0x21c0f0` | 3.57 | 316 B | 明文、低熵、结构自洽 |
| l5d_a32 | `0x1c0074` | 4.76 | 316 B | 同上 |
| l5d_x64 | `0x10ee60` | 3.56 | 316 B | 同上 |
| l5d_x86 | `0x1196ac` | 4.53 | 316 B | 同上 |
| libcore_a64 / a32 | 无 | – | – | 壳本体不含 dex |

`0x21c0f0` 头部实测：

```
6d 65 78 0a 30 33 35 00          "dex\n035\0"
checksum        0x5fb528e5
signature       c2 e2 a4 a7 dc 21 a2 a1 21 6e 1f 4a a2 34 bf cf fb b4 b4 b4 3c
file_size       0x13c  (=316，与实测长度一致)
header_size     0x70
endian_tag      0x12345678
map_off         0xe4
string_ids_size 3
  "\x0fLcom/fakeClass;"
  "\x12Ljava/lang/Object;"
  "\x0efakeClass.java"
```

四个文件里这 316 B **逐字节完全相同**。类名 `com.fakeClass`、文件名 `fakeClass.java` —— 这是**反 dump 诱饵**：让自动化的"DEX 特征扫描/内存扫描"抓到它并报"找到 DEX"，从而掩盖"真实 DEX 不存在于文件中"这一事实。**不要**把它当载荷。

### 4.2 ZIP / gzip / LZ4 / zstd / xz

| 魔术 | 命中 | 判读 |
|---|---|---|
| `PK\x03\x04` | 6 个文件 **0 命中** | 无内嵌 zip/jar/dex-in-zip |
| gzip `1f 8b` | **0 命中** | 无 gzip 段 |
| zstd `28 b5 2f fd` | l5d_a64 `0x1d30`(H 7.92)、a32 `0x3ba20`、x64 `0x1b570/0xc7ff1/0xc8082/0xcb05a`、x86 `0x7306/0x73b5/0x9011/0x2e050`、libcore_a32 `0xfc0`(H 7.66) | **全部落在高熵密文内**，4 字节巧合，不是 zstd 帧 |
| LZ4 `04 22 4d 18` | 0 | – |
| xz `fd 37 7a 58 5a` | 0 | – |
| LZMA `5d 00 00` | 多处（a32 `0x9664c/0xa2658/0xa3b51…`；x64 `0xc79b9…`） | x86 `pop rbp`(`0x5d`)+`add [rax],al`(`00 00`) 指令巧合 |

### 4.3 `7f 45 4c 46`（ELF）

只有 `offset 0x0` 是真 ELF 头；其余命中全部在代码/密文里（libcore_a64 `0xd3000`(H 0.34)/`0xdb380`/`0x145830`；l5d_a64 `0x210000`(H 0.34)；a32 `0x1e098/0x1b8000`；x64 `0xd8aec/0xdc000`；x86 `0x16cff/0xec000`）。**没有第二个完整 ELF 镜像**——壳不是"so 里塞 so"，而是"ELF 容器 + 加密段"。

### 4.4 UTF-16（LE/BE）中英文字符串

对 6 个文件做 `(c,0x00)` 与 `(0x00,c)` 交替序列扫描（长度 ≥6）：**没有任何有意义的 UTF-16 字符串**（全零区产生的 `00 00` 序列已过滤）。⇒ 该壳不像某些商业壳那样用 UTF-16 藏 Java 类名；所有可读标识符都是 ASCII，或被搬进加密区。

---

## 5. 关键代码反汇编（capstone）

说明：Virbox 的入口是"花指令链"——每块只有 6–12 条真实语义指令，块间用 `b`/`jmp` 跳转，块内混入 `add/sub` 净零、垃圾 `stp/push`、`udf #0`。因此"前 80 条"在线性意义上不成立：跳转后紧邻的字节是**数据/诱饵**。下面给出实测指令流，并标注跳转后的非代码区。

### 5.1 libcore_a64：`e_entry = 0x7f030`

```
0x0007f030  b        #0x206c0              ; 唯一一条真入口指令
0x0007f034  （其后字节为诱饵/数据，不构成有效指令流）
```

`0x206c0`（第一层壳块，实测序列）：

```
0x000206c0  sub   sp, sp, #0xf0
0x000206c4  add   sp, sp, #0x50
0x000206c8  add   sp, sp, #0xa0            ; 净效果 0，纯混淆
0x000206cc  stp   x2, x30, [sp, #-0x10]!
0x000206d0  add   x0, x0, x1
0x000206d4  sub   x1, x0, x1               ; 交换对（x0<->x1 的无用舞步）
0x000206d8  sub   x0, x0, x1
0x000206dc  stp   <garbage regs>, <garbage regs>, [sp, #…]
0x000206e0  ldr   x0, #<literal>
0x000206e4  eor   x0, x0, x1
0x000206e8  rbit  x0, x0                   ; 位反转，典型 Virbox 算术混淆
0x000206ec  mov   x1, #-0x67
0x000206f0  sxtw  x1, w1
0x000206f4  adr   x1, #0x20750
0x000206f8  b     #0x2075c
```

下一块 `0x2075c` 起重复同一模板；`0x80e90` 是第三处同模板副本（壳把同一段"解包/解密调度"复制多份、互相跳转以打乱 CFG）。

`DT_INIT = 0x33ea0`：

```
0x00033ea0  b     #0x324b0
```

`0x324b0` 与 `0x206c0` 同模板（`add/sub` 净零 → `stp` 垃圾 → `eor x0,x0,x1` → `rbit` → `ldr w0,#lit` → `sxtw` → `adr` → `b +0x10`）。

**`.init_array[0] = 0x52bb0`**：位于 `0x38000–0x7b000` 密文区，capstone **0 条指令**。fini 的 `0x52fa4/0x52f94/0x70d68/0x79ab4` 同样在密文区。⇒ 静态上不可执行，必须由 `DT_INIT` 先解密（与 §6.2 自举顺序吻合）。

### 5.2 libcore_a32：`DT_INIT = 0x79140`

```
0x00079140  （入口块，同模板：push {…} / b 目标块 / andeq 填充 / add-sub 舞步）
```
`init_array[0] = 0x42db9` 落在全零 `.dynsym` 尾部（字节 `00 00 00 00` = `andeq r0,r0,r0`），构成"零滑板"，滑到 `0x42e50` 的真实 `.text`。`fini_array` 的 `0x42ea4/0x42e90` 直接落在该 `.text` 内——这是**真实代码**，也是 a32 版最容易静态切入的点。

### 5.3 l5d_a64：`e_entry = 0x20b2a0`、`DT_INIT = 0x20eed0`

```
0x0020b2a0  b     #0x1fef80
0x0020eed0  b     #0x1ed7b0
```
`0x1fef80` / `0x1ed7b0` 均为同款花指令块（`sub sp/add sp` 净零、`stp` 垃圾、`eor`、`rbit`、`adr`，然后 `b #0x1ff000` / `b #0x1ed82c`）。
另一处 `0x20fb70`（`.text` 末尾，H 5.02）是**参数校验/跳板**：

```
0x0020fb70  and …, …, …
0x0020fb74  add …, …, …
0x0020fb78  mov …, #…
0x0020fb7c  ldr …, [pc, #…]
0x0020fb80  rbit …, …
0x0020fb84  sub …, …, …
0x0020fb88  eor …, …, …
0x0020fb8c  b   #0x1ef84c
```

`0x1ef2b8` 起连续 `udf #0`（`00 00 00 00`）—— 故意插入的非法指令，任何线性/递归反汇编器到此都会停或报错；真实控制流靠前面的 `adr`+`b` 绕过。

### 5.4 l5d_a32：`DT_INIT = 0x2ba80`（实测 26 条）

```
0x0002ba80  push    {r0, r1, r2, r3, r4, r5, r6, r7, lr, pc}
0x0002ba84  b       #0x26c98
0x0002ba88  ldrhs   sp, [ip], #-0xf45        ; 垃圾（条件永不成立的伪指令）
0x0002ba8c  b       #0x206c4
0x0002ba90  b       #0x3aec8
0x0002ba94  andeq   r0, r0, r0               ; ×12（零填充，视觉上像 NOP）
0x0002ba98  andeq   r0, r0, r0
0x0002ba9c  andeq   r0, r0, r0
0x0002baa0  andeq   r0, r0, r0
0x0002baa4  andeq   r0, r0, r0
0x0002baa8  andeq   r0, r0, r0
0x0002baac  andeq   r0, r0, r0
0x0002bab0  andeq   r0, r0, r0
0x0002bab4  andeq   r0, r0, r0
0x0002bab8  andeq   r0, r0, r0
0x0002babc  andeq   r0, r0, r0
0x0002bac0  add     r0, r0, r1
0x0002bac4  sub     r0, r0, r1
0x0002bac8  sub     r0, r0, r1
0x0002bacc  add     r0, r0, r1               ; 净零舞步（真实语义 = 无操作）
0x0002bad0  push    {r0, r1}
0x0002bad4  add     r0, r0, r1
0x0002bad8  add     r0, r0, r1
0x0002badc  sub     r0, r0, r1
0x0002bae0  sub     r0, r0, r1
0x0002bae4  push    {r0, r1}
```

`0x2ba80` 落在 `.dynsym`（0x2a080–0x2b610）内——**DT_INIT 指向了符号表**，是保护器故意写坏的"陷阱入口"：真正执行靠 `init_array` 的 5 个地址（`0x262d89` 等，Thumb）。

### 5.5 l5d_x64：`DT_INIT = 0x19f50`

```
0x00019f50  jmp   0x18a40
0x00019f55  sub   byte ptr [rdi], bl        ; 跳转后即数据
0x00019f57  wait
0x00019f58  hlt
```
`0x18a40` 之后的块同样由 `jmp` 串联。`init_array[0] = 0x161930` 实测**不在文件内**（零填充 bss）。

### 5.6 反调试 / 自解密模式归纳

1. **入口只有 1 条 `b`**（a64/x64）或 `b` + 条件垃圾（a32）——把 `e_entry` 变成一次性跳板，任何"从 entry 顺序扫"的工具立刻断链。
2. **花指令块链**：`sub sp/add sp` 净零、`push/pop` 成对、`add/sub` 交换舞步、`eor`+`rbit`+`sxtw` 算术混淆、`adr`+`b` 短跳。真实语义压缩在 6–12 条里。
3. **`udf #0` / `andeq` 零填充**：制造反汇编断点，逼分析者手工跟随 `adr`/`b`。
4. **解密落地到 AX `.bss`**（libcore_a64 1,064,772 B；l5d_a64 3,792,048 B；l5d_a32 2,956,180 B）——`mmap(MAP_ANON|MAP_PRIVATE, PROT_READ|WRITE|EXEC)` 一次到位，随后 `memcpy`/循环解密，再 `mprotect` 或直接调用。**`mprotect` 不在导入表**（用 `dlsym` 取），规避导入特征。
5. **`dl_iterate_phdr` 反 hook**：显式导入（a64 引用 `0x9da18/0xc66d9/0xdaf01` 三处），用于枚举已加载模块 → 检测是否被注入额外 `.so`（Frida gadget/Xposed）或检测自身段权限是否被改。
6. **`sigaction/sigprocmask/signal` 都被导入但标 `WEAK`**：壳做信号劫持（SIGSEGV/SIGTRAP 自处理），用于反调试与"解密出错自愈"。
7. **`/proc` 与 `maps` 字符串**：libcore_a64 有 `/proc` 8 处、`maps` 12 处（`0xdaf12/0x17ad80/0x17c91b/0x1805c0…`）；libcore_a32 的 overlay 更直接保留 `TracerPid:`（`0x1373c0`）、`LD_PRELOAD`（`0x1373a0`）、`LD_DEBUG`、`LD_AUDIT`、`/proc/self/status`、`/proc/self/fd/%d`。这些是**加固前代码里就有的检测逻辑**（musl + NetGuard 的调试/加载器检测），Virbox 打包时未清除。
8. **无 Frida 字符串**：`"frida"` 唯一命中在 `0x17fa50`，属于英文单词 `"Friday"`；`"gum"` 命中都在普通词内。⇒ 静态层没有 Frida 特征串检测，反 Frida 靠 `/proc/maps` + `dl_iterate_phdr` + 段权限校验。

---

## 6. libcore.so 专项：为什么 0 导出 + 自举链

### 6.1 为什么一个符号都不导出

四层原因叠加，缺一不可：

1. **`symtab` 被剥空**（1 条空符号）、`dynstr` 被"清零 + 尾部保留"（0x1c535 B 里 H=0.03，只有末尾 `0x9d9c0` 附近有名字）——`nm`/`readelf -s` 直接空。
2. **`dynsym` 用 2767 条全零 `STB_LOCAL/STT_NOTYPE/SHN_UNDEF` 撑到 0x105f0 B**：即使工具能列，也是一屏 `0x0 NOTYPE LOCAL UND`，真实条目混在尾部。
3. **导出条目被"搬走"**：原本应是 `STB_GLOBAL FUNC` 且 `st_shndx != UNDEF` 的 `Java_*`/`JNI_OnLoad`，现在只剩**字符串**留在 `0xade40–0xae400` blob 里，`dynsym` 无对应行 → 运行时由壳内 `JNI_OnLoad` 用 `JNIEnv` 函数表（`RegisterNatives`，第 215 项）动态注册。这就是为什么 `RegisterNatives` 字符串被清掉、而 `Java_app_greyshirts_firewall_*` 名字还在——**名字必须留着做注册 key**。
4. **`DT_FLAGS_1 = NOW` + `RELACOUNT 0x14`**：只保留 20 条 RELATIVE 重定位，其余由壳自己做（`0x221d20` 那种 `(addr, addend)` 表）。减少 `.rela.dyn` 条目 = 减少"从重定位反推符号"的线索。

⇒ 0 导出不是"没有 JNI 接口"，而是"接口被改成运行时注册"。静态层永远找不到 `Java_*` 导出；要找只能去 blob（名字）或运行时（`RegisterNatives` 参数）。

### 6.2 `.init_array` / `DT_INIT` 与自举顺序（实测推断）

| 阶段 | 证据 | 行为 |
|---|---|---|
| ① `dlopen` 完成重定位 | `RELACOUNT 0x14`、`FLAGS_1 NOW`、`.rela.dyn 0x468` | 只有 20 条 RELATIVE 需要内核做，其余壳自理 |
| ② `DT_INIT = 0x33ea0` 执行 | 明文，`b #0x324b0` | 进入花指令链 → 真正的壳入口 |
| ③ 壳解密 | `.text 0x1f114` 前 0x18000 明文、`0x38000–0x7b000` 密文、AX `.bss 0x103f44` | 用 `mmap` + 自写 `memcpy` 把 274,432 B 明文解出，落到 AX bss（1,064,772 B 容器） |
| ④ 权限调整 | `mprotect` 字符串 5 处、未导入 | `dlsym("mprotect")` 后改 RX |
| ⑤ 调 `init_array` | `[0x52bb0]` 在密文区 | 此时该地址已是解出的真实代码 → C++ 全局构造（`_ZTI12ProxyGlueJni`/`_ZTV…` 需要它） |
| ⑥ `JNI_OnLoad` | blob 里的名字；`0xadeb5` | 从 blob 取 `Java_app_greyshirts_firewall_*` 名字 → `RegisterNatives` |
| ⑦ `.fini_array` | `[0x52fa4,0x52f94,0x70d68,0x79ab4]` 也在密文区 | 退出时同样需要已解密代码 |

**"自 relocate 的 musl loader"判定**：成立，但要准确表述——不是"把整个 musl 当 loader 用"，而是：

- overlay（`0x11e922` 之后，≈960,718 B）里同时存在**加固前的原始节名表**（`0x11e940`）与**musl 的一批 `.o` 名**（`0x1c5a00`），说明 musl 被静态链入，且**加固前镜像的尾部被整体追加**在文件末尾（Virbox "尾部保留原始镜像"的产物，也是静态恢复的最大抓手）；
- `0x120000` 起有真实 AArch64 代码（`orr w0,w23,w22` / `b`），熵 6.08–6.59，**不是密文**——这部分可直接反编译；
- 因此恢复路径有两条：**(a) 静态**：用 overlay 明文段 + 原始节名表重建"加固前镜像"骨架；**(b) 动态**：dump 解密后的 AX bss。前者对 a64 已部分可行（§7.2）。

### 6.3 关键词全字节扫描（ASCII + UTF-16）

| 关键词 | libcore_a64 | libcore_a32 | l5d_a64 | l5d_a32 | l5d_x64 | l5d_x86 |
|---|---|---|---|---|---|---|
| `Virbox Protector` | 1 @0x1f0dc | 1 @0x4a34c | 1 @0x1ef20c | 1 @0x794c | 1 @0x159dc | 1 @0x2cb9c |
| `libvbox` / `libvirbox` | 0 | 0 | 0 | 0 | 0 | 0 |
| `jni`（ASCII） | 22（0xadeaa 起） | 24（0xb4733 起） | 1 | 3 | 1 | 1 |
| `JNI_OnLoad` | 1 @0xadeb5 | 1 @0xb473e | 1 @0x207b66（诱饵表） | 1 @0x24394 | 1 @0x12781 | 1 @0x1be18 |
| `RegisterNatives` | **0** | **0** | **0** | **0** | **0** | **0** |
| `StubApp` / `v5d12baec` / `classes.dex` | 0 | 0 | 0 | 0 | 0 | 0 |
| `frida` / `xposed` / `magisk` | 0（"Friday" 假命中） | 0 | 0 | 0 | 0 | 0 |
| UTF-16 中英文 | 0 | 0 | 0 | 0 | 0 | 0 |

要点：**APK 里没有外挂的 `libvirbox.so`**，也没有 `StubApp`/`v5d12baec` 字符串——Java 层的 `virbox.StubApp` 与 `v5d12baec.l5d12baec` 是 Dex 里的类名，native 层完全不知道这些名字（native 只认 `libcore.so` 与 assets 里的文件名）。⇒ **两层是"文件级契约"，不是"符号级契约"**：剥离 Java 层对 native 无影响，反之亦然。

### 6.4 overlay = 加固前镜像残留（最有价值的静态抓手）

`libcore_a64`：节表结束于 `0x11e921`，文件到 `0x1cc9f0`，多出 **≈960,718 B**。这段不是随机填充：

- `0x11e922` 起是字面量 `".shstrtab"`；
- `0x11e940` 起是**原始节名字符串表**（24 个名字，含 `.rodata`/`.eh_frame`/`.gcc_except_table`/`.comment`）——加固前是普通 C++ so；
- `0x120000` 起是 AArch64 明文代码（熵 6.08–6.59）；
- `0x1c5a00` 起是 musl `.o` 文件名；
- `0x1cc5c0–0x1cc9f0` 有一批"节描述符行"（形如 `off 0x92d60 size 0x12d38 link 0x18 info 0x7b2`）——像是**原镜像节表被搬到这里**。

⇒ 对 a64，**可尝试用这段重建"未加固布局"**（原始节表 + 明文段拼回），再对 `0x38000–0x7b000` 密文做差分/已知明文攻击：`init_array[0]=0x52bb0` 与 `fini_array` 目标落在密文里，而它们在**原镜像**中必然是可解析的函数入口——这就是已知明文锚点。这是本任务里**唯一有现实希望的静态路线**，但需要原始构建（同版本 APK 的另一 ABI 或旧版本）做差分才有把握。

---

## 7. 逐二进制判定 + 动态恢复方案

### 7.1 判定表

| # | 文件 | 角色 | 保护家族 | 静态解包现实性 | 关键理由 |
|---|---|---|---|---|---|
| 1 | libcore a64 | **壳本体（loader）**：musl 静态运行时 + Virbox loader + 受保护的 NetGuard JNI 胶水 | Virbox Protector (Android VMP)，版本静态不可定 | **中**：overlay（≈960 KB 明文 + 原始节表）可直接反编译；274 KB 密文需动态 | 27 导入/0 导出；`DT_INIT` 明文可执行；`init_array` 指向密文；AX bss 1,064,772 B；overlay 有 musl `.o` 名与原始节名 |
| 2 | libcore a32 | 同上（32 位版），保留更多明文 | 同上 | **中偏高**：`.text 0x7ac00`（339,392 B, H 6.46）+ overlay 642,875 B 明文 | `init_array` 零滑板；`fini_array` 落在真实 `.text 0x42e50`；overlay 有 `TracerPid:`/`LD_PRELOAD` |
| 3 | l5d a64 | **受保护载荷容器**（真身 `libapk_android_a64.so`） | 同上 | **低**：1,927,000 B 单一密文，无重复密钥、无已知明文锚点 | init/fini 全在 AX bss（3,792,048 B）；`DT_FINI 0x4deb78` 在 bss；`e_entry` 只 1 条 `b`；dynsym 全零 + 诱饵名表 + 假 dex |
| 4 | l5d a32 | 同上（32 位） | 同上 | **低**：1,556,480 B 密文 | `DT_INIT 0x2ba80` 指进 `.dynsym`（陷阱）；init 全在 bss（2,956,180 B） |
| 5 | l5d x64 | 同上（x86-64，供模拟器/PC 端） | 同上 | **低**：692,224 B 密文 | `init_array[0]=0x161930` 不在文件内；`DT_INIT` 只有 `jmp` |
| 6 | l5d x86 | 同上（i386） | 同上 | **低**：774,144 B 密文 | 无 `DT_INIT`；init/fini 在 bss |

补充判定：

- **不是** UPX/ollvm/百度/腾讯/梆梆/爱加密——没有 `UPX!`、没有 `libmobisec`/`libsecexe`/`libexec.so`/`libshella`，且存在 Virbox 专属 note。
- **不是** "so 里塞 so"：全文件只有 1 个 ELF 头（§4.3）。
- **假 dex 是诱饵**：4 个文件里 316 B 完全相同的 `com.fakeClass`（§4.1）。任何"找到 DEX 就报成功"的自动化流水线会在这里误报。
- **真实 DEX 不在任何 native 文件里**：`dex\n035` 只在诱饵处出现，`PK\x03\x04`/gzip 全 0。⇒ 真实 DEX 要么由壳在运行时从加密资源解出（但 `assets/` 无显眼加密 blob，`kqkticwjgzy.dat` 仅 816 B），要么**根本不存在独立 DEX**——`classes.dex` 里只有 `virbox.StubApp` 薄壳，业务代码可能在 native 层（NetGuard 胶水）或由壳在内存里拼装。这一点决定动态方案的重点：**优先 dump 内存中的 dex 与 JNI 注册表，而不是找"加密的 dex 文件"**。

### 7.2 静态可行路线（先做，成本最低）

```bash
# 1) 从 overlay 提取原始节名表与明文代码（libcore_a64）
python -c "d=open(r'work/unpacked\lib\arm64-v8a\libcore.so','rb').read(); \
open(r'work/native\lc_a64_overlay.bin','wb').write(d[0x11e922:0x1cc9f0])"
# 2) 用原始节名表重建节布局（0x11e940 起 24 个名字 + 0x1cc5c0 的描述符行）
# 3) 对 0x120000..0x17a000 的明文段直接反编译（熵 6.08-6.59，非密文）
# 4) a32 版：0x7ac00 的 339,392 B 明文代码同样可直接反编译
```
预期产出：壳的 `mmap`/解密/`mprotect`/`dl_iterate_phdr` 检测逻辑、`JNI_OnLoad` 注册流程、NetGuard 胶水调用契约。**拿不到**：载荷真实逻辑（在密文里）。

### 7.3 动态路线（推荐）

前置：root 的 arm64 Android 设备（或 arm64 模拟器 + 可写 `/data/local/tmp`），frida-server 与 APK 同 ABI。

```bash
# 0) 设备与权限
adb shell getprop ro.product.cpu.abi          # 期望 arm64-v8a
adb shell su -c id                            # 期望 uid=0

# 1) 起 frida-server（16.x, android-arm64）
adb push frida-server-16.5.9-android-arm64 /data/local/tmp/fs
adb shell su -c "chmod 755 /data/local/tmp/fs && /data/local/tmp/fs -l 0.0.0.0 &"

# 2) spawn 挂住，赶在 DT_INIT 之前 hook
frida -U -f com.nailong.port3 --no-pause -l hook_decrypt.js
```

`hook_decrypt.js`（按实测行为设计）：

```js
// 1) 壳用 dlsym 取 mprotect，hook 导出表无用 → hook dlsym 看它解析了什么
const dlsym = Module.findExportByName(null, 'dlsym');
Interceptor.attach(dlsym, {
  onEnter(a){ this.n = a[1].readCString(); },
  onLeave(r){ if (this.n && /mprotect|mmap|memcpy/.test(this.n))
      console.log('[dlsym]', this.n, '->', r); }
});

// 2) 抓"RWX 落地"：prot 含 PROT_EXEC 且 len 大，就把落地内容 dump 出来
const mp = Module.findExportByName(null, 'mprotect');
Interceptor.attach(mp, {
  onEnter(a){
    const addr = a[0], len = a[1].toInt32(), prot = a[2].toInt32();
    if ((prot & 0x4) && len > 0x1000) {           // PROT_EXEC
      console.log('[mprotect] base=' + addr + ' len=0x' + len.toString(16) + ' prot=' + prot);
      this.dumpAddr = addr; this.dumpLen = len;
    }
  },
  onLeave(){ if (this.dumpAddr) {
      const f = new File('/data/local/tmp/exec_' + this.dumpAddr + '.bin', 'wb');
      f.write(Memory.readByteArray(this.dumpAddr, Math.min(this.dumpLen, 8*1024*1024)));
      f.flush(); f.close();
      console.log('[dump] wrote exec_' + this.dumpAddr + '.bin');
  }}
});

// 3) 等壳跑完，扫匿名可执行区里的 dex 魔数（真实 DEX 若被拼装，会在这里现形）
setTimeout(() => {
  Process.enumerateRanges('r-x').forEach(r => {
    try {
      const hits = Memory.scanSync(r.base, r.size, '64 65 78 0a 30 33 35 00'); // dex\n035\0
      hits.forEach(h => {
        const size = h.address.add(0x20).readU32();     // file_size @ +0x20
        console.log('[dex] @' + h.address + ' file_size=' + size);
        const f = new File('/data/local/tmp/dex_' + h.address + '.dex', 'wb');
        f.write(Memory.readByteArray(h.address, size)); f.flush(); f.close();
      });
    } catch(e) {}
  });
  const m = new File('/data/local/tmp/maps.txt', 'w');
  m.write(Process.enumerateModules().map(x => x.name + ' ' + x.base + ' ' + x.size).join('\n'));
  m.flush(); m.close();
}, 8000);
```

```bash
# 3) 取回产物
adb shell su -c "ls -l /data/local/tmp/exec_* /data/local/tmp/dex_* /data/local/tmp/maps.txt"
adb pull /data/local/tmp/ work/native/dev_dump/
```

**备选（纯 root 内存 dump，不用 frida）**：

```bash
# 找进程与 libcore/l5d 的映射
adb shell su -c "cat /proc/\$(pidof com.nailong.port3)/maps" | grep -E "libcore|l5d|apk_android"
# 直接 dd 出匿名 rwx 段（START/END 取上一行输出）
adb shell su -c "dd if=/proc/\$(pidof com.nailong.port3)/mem of=/data/local/tmp/lc_bss.bin \
  bs=1 skip=\$((0xSTART)) count=\$((0xEND-0xSTART))"
```
注意：`/proc/pid/mem` 读取需要 `ptrace` 权限，且壳有 `TracerPid` 自检（libcore_a32 overlay 里就有）——**必须在 `DT_INIT` 之前 attach，或先 patch 掉自检**。更稳的是 frida `spawn`（挂起态注入，`TracerPid` 检查发生在 `DT_INIT`，此时 frida 已就位）。

### 7.4 反检测/绕过要点（针对实测检查点）

| 检查点 | 证据 | 绕过 |
|---|---|---|
| `/proc/self/status` 的 `TracerPid` | libcore_a32 `0x1373c0` `TracerPid:`、`0x1373a0` 附近 `/proc/self/status` | hook `open`/`openat`：路径含 `/proc/self/status` 时返回假内容（`TracerPid:\t0`） |
| `LD_PRELOAD` / `LD_DEBUG` / `LD_AUDIT` | 同上 `0x1373a0` 区 | hook `getenv`：对这三个 key 返回 `null` |
| `dl_iterate_phdr` 枚举模块 | a64 导入表 + 3 处引用 | hook `dl_iterate_phdr`：callback 中跳过名字含 `frida`/`gum`/`gadget` 的条目 |
| 段权限校验（自身 `.text` 可写性/额外 RX 段） | 解密后需 RX；`/proc/maps` 字符串 | 解密后立刻 `Memory.protect` 还原 |
| `sigaction` 劫持 SIGSEGV/SIGTRAP | 3 个信号函数（WEAK）导入 | 先装自己的 handler，或 hook `sigaction` 记录/拦截壳的覆盖 |

### 7.5 静态 vs 动态 现实性结论

- **libcore.so（a64/a32）**：静态能拿到"壳的行为"（overlay 明文 ≈960 KB / 643 KB + 明文代码段），这是本任务性价比最高的产出；但载荷逻辑在 274 KB / 213 KB 密文里，静态只能靠"已知明文锚点 + 跨版本差分"，成功率取决于能否拿到同版本另一 ABI 或旧版 APK。
- **l5d12baec_\***：4 个大密文段（1.93 / 1.56 / 0.69 / 0.77 MB），单一密钥、无重复 XOR、无内嵌可解容器 ⇒ **纯静态解包不现实**（等于破 Virbox VMP）。唯一现实路径是运行时 dump：`DT_INIT` 解密后落地的 AX bss 就是明文载荷，直接 `Memory.readByteArray` 即可，**无需逆 VM**。
- **真实 DEX**：native 层没有；`classes.dex` 只有 `virbox.StubApp` 薄壳。若业务逻辑真在 Java 层，它必然在运行时内存里被拼装 → 用 §7.3 的 `Memory.scanSync('dex\n035\0')` + `file_size` 直接抠出。

---

## 8. 附录 A：复现命令

```bash
PY="C:/Users/admin/AppData/Local/Python/pythoncore-3.13-64/python.exe"
cd work/native
$PY elf_dump.py       # 6 文件 phdr/shdr/dynamic/init_array/dynsym → elf_dump.txt
$PY ranges.py         # 4 KiB 熵分段 → ranges.txt
$PY sec_entropy.py    # 分节熵
$PY analyze2.py       # 魔术字节 + 关键词（ASCII/UTF-16）→ scan2.txt
$PY dis2.py ; $PY dis3.py   # entry / DT_INIT / init_array 反汇编
```

依赖：`pyelftools 0.33`、`capstone 5.0.7`（已装于本机 Python 3.13）。所有脚本只读 `unpacked\`，产物只写 `work_native\`。

### 附录 B：未证实项（明确边界）

1. Virbox **精确版本号**：静态无版本串，需运行时看加载模块或壳内常量。
2. 密文**具体算法**（AES/ChaCha/自研 VM）：只测出"均匀、无重复 XOR、有明文前缀"，未做算法识别。
3. **密钥来源**：可能是编译期常量、`.data` 派生、或与 APK 签名/包名绑定（未验证）。
4. l5d 与 libcore 的**加载契约**（谁 `mmap` 谁、`l5d12baec_` 文件名是否来自签名哈希）：需动态验证。
5. `0x221d20` 重定位表的**具体语义**（RELATIVE 表还是 VM handler 表）：只测到 `(addr, addend)` 行结构。
6. a64 `init_array[0]=0x52bb0` 解密后**是否为函数入口**：静态不可判，需 dump 后确认。

---

## 结论

- **6 个文件全部是深思数盾 Virbox Protector（Android VMP）加壳产物**，硬指纹是自定义 `PT_NOTE`（`namesz=0x14, type=0x65746f72 "rote", name="Virbox Protector"`，位于 `0x1f0dc / 0x4a34c / 0x1ef20c / 0x794c / 0x159dc / 0x2cb9c`）。APK 内**没有**外挂 `libvirbox*.so`，也没有 `libvbox/StubApp/v5d12baec` 字符串——是"静态壳 + 内嵌 loader"形态。
- **`libcore.so` 是壳本体**：静态链接 musl 运行时 + Virbox loader + 被保护的 NetGuard（`app.greyshirts.firewall`）JNI 胶水。27 导入 / **0 导出**，`mprotect` 刻意不进导入表，`DT_FLAGS_1=NOW` 且只留 20 条 RELATIVE 重定位。文件尾部 `0x11e922–0x1cc9f0`（≈960,718 B）是**加固前镜像残留**（含原始 24 个节名、musl 的 `.o` 名、`0x120000` 起明文 AArch64 代码）——全任务最有价值的静态抓手。
- **`l5d12baec_*.so` 是"ELF 形状的载荷容器"**，SONAME 为 `libapk_android_{a64,a32,x64,x86}.so`；`e_entry` 只有一条 `b`，`init_array`/`fini_array`/`DT_FINI` 目标**全部落在 AX 零填充 `.bss`**（3,792,048 / 2,956,180 B 等），a32 的 `DT_INIT 0x2ba80` 甚至指进 `.dynsym` —— 它们不能按常规 `dlopen` 语义被初始化，必须由壳先填充。这也解释了为什么它们躺在 `assets/` 而不是 `lib/`。
- **每个文件 0 导出是设计，不是缺失**：`symtab` 剥空、`dynsym` 用 259–2904 条全零伪符号撑大、真名被搬到 `0xade40` 起的 blob（`Java_app_greyshirts_firewall_proxy_CrashDumper_jniInstall`、`ProxyWorker_nativeStart/Stop/Probe/...`、`_ZN12ProxyGlueJni*`），运行时靠 `JNI_OnLoad` + `JNIEnv` 第 215 项注册；`RegisterNatives` 字符串在 ASCII/UTF-16 里 **0 命中**。
- **熵地图给出精确加密边界**：libcore_a64 `0x38000–0x7b000` = 274,432 B（`init_array[0]=0x52bb0` 就在里面）；libcore_a32 `0x1000–0x35000` = 212,992 B；l5d 四文件分别 1,925,120 / 1,556,480 / 692,224 / 774,144 B 连续高熵（H≈7.99）。全部 `H<=1.0` 段已逐块列出，与 `.dynsym` 全零块/`.gnu.version`/对齐填充一一对应。
- **没有可提取的内嵌载荷**：`dex\n035` 每文件恰好 1 处，是 **316 B 完全相同的假 DEX**（`com.fakeClass` / `fakeClass.java`，file_size 0x13c，位于 a64 `0x21c0f0`、a32 `0x1c0074`、x64 `0x10ee60`、x86 `0x1196ac`）；`PK\x03\x04`、gzip、LZ4、xz 全 0 命中；zstd/LZMA 命中全在密文内（巧合）；UTF-16 无任何有意义字符串。**这是给自动化脱壳流水线准备的诱饵，不要当载荷。**
- **密文性质已测**：32-bit 字最高字节 256 值均匀、XOR 周期 1–4096 全部 H≈7.986、零字节 45–67/13513 ⇒ 分组/流密码，非重复密钥 XOR；`0x16b8` 处有明文 prologue（`dac00129 dac00129 8b0d0129 …`）可作已知明文锚点。**算法与密钥仍未识别**（明确列为未证实项）。
- **指令层是 Virbox 花指令链**：入口 1 条 `b`（a64 `0x7f030→0x206c0`、DT_INIT `0x33ea0→0x324b0`；l5d a64 `0x20b2a0→0x1fef80`、`0x20eed0→0x1ed7b0`；x64 `0x19f50 jmp 0x18a40`），块内 `sub/add sp` 净零、垃圾 `stp/push`、`eor`+`rbit`+`sxtw`、`adr`+`b`，并以 `udf #0`/`andeq` 零填充制造反汇编断裂。反调试靠 `/proc/self/status`+`TracerPid:`（a32 overlay `0x1373c0`）、`LD_PRELOAD/LD_DEBUG/LD_AUDIT`、`dl_iterate_phdr` 模块枚举与段权限自检；**无 Frida 字符串检测**（`"frida"` 唯一命中是 `"Friday"`）。
- **静态解包现实性分层**：libcore（a64/a32）**中**——overlay 明文可直接反编译出壳行为，载荷需"已知明文锚点 + 跨版本差分"；l5d 四文件**低**——单一大密文块，等于硬破 VMP，不做。
- **推荐动态方案**：root arm64 设备 + `frida -U -f com.nailong.port3` spawn 挂起注入 → hook `dlsym` 记录 `mprotect` 解析 → hook `mprotect` 在 `PROT_EXEC` 且 `len>0x1000` 时 dump 落地区 → 8 秒后 `Memory.scanSync('dex\n035\0')` 按 `file_size` 抠真实 DEX、并落盘 `enumerateModules()`；同时 hook `open("/proc/self/status")` 伪造 `TracerPid:\t0`、hook `getenv` 清 `LD_*`、hook `dl_iterate_phdr` 过滤 frida 模块。命令与脚本见 §7.3。
- **给 Java 层的直接结论**：`classes.dex` 里的 `virbox.StubApp` + `v5d12baec.l5d12baec` 只是加载器契约（native 层不认识这些名字），业务逻辑要么在 libcore 的 NetGuard 胶水（native），要么由壳在内存拼装 DEX——**不存在"加密的 dex 文件"可找**，只能内存 dump。
