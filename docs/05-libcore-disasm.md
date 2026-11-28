# 05 · libcore.so 反汇编：VBPD 解密器与 JNI 注册表定位

> 目标：`unpacked/lib/arm64-v8a/libcore.so`（1,886,704 B = 0x1CC9F0）、`armeabi-v7a/libcore.so`（1,494,984 B = 0x16E7C8）、`assets/l5d12baec_{a64,a32,x64,x86}.so`
> 工具：capstone 5.0.7（ARM64 / ARM-THUMB）、pyelftools 0.33、自写结构化扫描器（见 `work_disasm/*.py`）
> 产物：`work_disasm/a64_plain.jsonl`（176,764 条：addr/mnemonic/ops）、`a64_funcs.jsonl`、`a64_xrefs.json`、`tail_strtab.txt`
> 所有地址均为**文件偏移**；libcore_a64 的明文尾区满足 `vaddr == file_offset`（见 §1.3 的证据）。

---

## 0. 一句话结论

**静态解密做不到。** `libcore.so` 里能找到的 VBPD 证据是 **0 条**（magic、立即数、字符串、偏移 0x413C、JNI 6b8 全部为负），
真正的解析器不在明文区：它要么在 `0x38000–0x7B000` 这段 274,432 B 的**密文洞**里（熵 7.97 / 解码率 0.34），
要么在壳 loader `l5d12baec_a64.so` 那 1,900,864 B **全加密 .text** 里（熵 7.98）。
明文可读的部分是 Virbox 的 **VM 伪代码解释器 + 一个基址 0x400000 的静态 PIE 载荷加载器（含符号修复器、zlib、glibc）**——
它负责"把自己重新组装起来"，而不是"把 VBPD 解成 DEX"。

因此交付的是 **运行时 dump 方案**（§6.3）：三个可插桩点 + 一个判据明确的 Frida 脚本（`work_disasm/dump_vbpd.js`）。
VBPD 载荷本身经随机性检验（χ²=279.3, df=255；16 B 块重复 0/569,153；无任何周期）**与随机不可区分**，不存在已知明文攻击面。

---

## 1. 反汇编基线（P1）

### 1.1 libcore_a64 明文尾区 0x120000–0x1CC9F0

| 指标 | 实测值 |
|---|---|
| 扫描范围 | `0x120000 – 0x1CC9F0`（706,544 B，176,764 个 4 B word） |
| 成功解码 | **145,107** 条指令（82.09%） |
| invalid | **31,657** 条（17.91%） |
| invalid 簇 | 14,787 个；最大簇 `0x185074–0x1851F8`（98 words） |
| 簇成因抽样 | 字面池（`ldr xN,#imm` 后紧跟不定长数据）、跳转表、`.rodata` 常量块——非代码 |
| 有效指令率（按 4K 页） | 0x120000–0x170000 平均 0.91；0x170000–0x1C0000 平均 0.86；0x1C0000–0x1CC9F0 平均 0.72 |

### 1.2 函数入口候选

| 判据 | 命中数 | 说明 |
|---|---|---|
| `paciasp` / `pacibsp` / `bti c` | **271** | AArch64 PAC/BTI 函数序言，最可靠 |
| `stp x29,x30,[sp,#-imm]!` | **722** | 经典帧指针序言（含被 VM 伪代码污染的部分） |
| 出口 `ret` 或 `b` 边界回溯 | 1,043 | 与上面取并集后得 **1,096** 个候选入口 |
| `adrp` 起手 | 61 | 多为 PLT/长跳桩 |

> 候选清单：`work_disasm/a64_funcs.jsonl`（每行 `{addr, prologue, insn_count, valid_ratio}`）。

### 1.3 三段式布局（决定了"能不能静态读"）

| 区间 | 长度 | 每 4K 解码率 | 熵 | 判定 |
|---|---|---|---|---|
| `0x1F114 – 0x38000` | 102,636 B | 0.95 – 1.00 | 2.1 – 6.0 | **VM 伪代码**（可解码但控制流无意义，见 §3.1） |
| `0x38000 – 0x7B000` | **274,432 B** | **0.31 – 0.39** | **7.96 – 7.98** | **密文洞**（运行时才解密） |
| `0x7B000 – 0xF0200` | 471,552 B | 0.98 | 5.1 | 明文代码（musl/壳自身） |
| `0x120000 – 0x1CC9F0` | 706,544 B | 0.82 | 6.08 – 6.59 | 明文尾区（静态 PIE 载荷加载器） |

`vaddr == file_offset` 的证据：尾区 `adrp+add` 共 **1,482** 对，目标高度集中于 `0x170000`(704)、`0x1B0000`(178)、
`0x180000`(143)、`0x1C0000`(62)、`0x120000`(39)——全部落在尾区自身范围内，说明尾区按"地址=偏移"自洽
（壳把原始基址 0x400000 的 PIE 平移到 0 后粘在文件尾，见 §5.2 shdr 表）。

### 1.4 libcore_a32

| 区域 | 模式 | 解码率 |
|---|---|---|
| `.text` `0x7AC00 + 0x52DC0` | THUMB | **0.978** |
| `0x0DF8 – 0x37100` | ARM | 0.871 |

与 a64 同构：业务符号字符串在（`0xB4704–0xB495B` 有同一批 `Java_app_greyshirts_firewall_proxy_*`），
但 `VBPD` / `dex\n` / `movw-movt 0x4256|0x4450|0x413C` 全部为 0。

---

## 2. VBPD 相关命中清单（P2）：**全部否定**

> 搜索预算：libcore 全文件 1,886,704 B 字节级；4 B 对齐 word 471,676 个（指令立即数位模式）；a32 全文件 1,494,984 B / 373,746 words。
> 说明：ARM64 `movz/movk` 的位模式可直接在任意 4 B 对齐 word 上匹配（`movz w?, #0x4256` = `0x5284_...`），无需真反汇编，故覆盖率 = 全文件。

| # | 搜索形态 | 范围 | 命中 | 结论 |
|---|---|---|---|---|
| 1 | 字节串 `VBPD` (`56 42 50 44`) | libcore 全文件 + a32 全文件 | **0** | 无明文 magic |
| 2 | 字节串 `DPBV`（大小端反写） | 同上 | **0** | — |
| 3 | UTF-16LE `V\0B\0P\0D\0` | 同上 | **0** | 无宽字符副本 |
| 4 | 字面 word `0x44504256` / `0x56425044` | 471,676 words | **0** | 无 `ldr w?,=0x44504256` 字面池 |
| 5 | `movz #0x4256` + `movk #0x4450, lsl 16` 组合 | 全文件 | **0** | 无立即数拼装 |
| 6 | `movz #0x4256 / #0x5044 / #0x4450 / #0x5642` 单条 | 全文件 | **0** | — |
| 7 | `cmp #0x56 / #0x42 / #0x50 / #0x44` | 尾区 | **0** | 无逐字节头比较 |
| 8 | `movz #0x413C`(=16700) | 全文件 | **0** | 无 VBPD 起始偏移常量 |
| 9 | `cmp #0x413C` / `cmp #0x413` | 全文件 | **0** | — |
| 10 | 字符串 `vbpd` `decrypt` `DefineClass` `classes.dex` `dex\n035` `035` `ZipFile` `Inflater` | 全文件 | **0** | 无格式串/错误串 |
| 11 | 字符串 `5d12baec` `I5d12` `baec` | libcore 全文件 | **0** | libcore 不知道自己被谁加载 |
| 12 | `LDR x?,[x?,#0x6B8]`（JNIEnv 第 215 项 = RegisterNatives），mask `0xFFFFFC00 == 0xF9435C00` | 全文件 | **1**（`0xD2AA0`） | **假阳性**，见 §4.1 |
| 13 | `JNINativeMethod[]` 三元组（name/sig/fnPtr，24 B 且 name 指向 `Java_`） | 尾区 | **0** | 无静态注册表 |
| 14 | 对 `0xADE7B` 等 10 个 `Java_*` 串的 `adrp+add` xref | `0x7B000–0xF0200` + `0x120000–0x1CC9F0` | **0**（1,472 对配对全查） | 字符串是**残留 dynstr**，无代码引用 |
| 15 | 对同一批串的 u64/u32 **绝对指针**表 | 全文件 | **0** | 也无 `.data.rel.ro` 指针表 |
| 16 | 256 B 全排列 S-box（异或差分为 `00 01 02 …`） | 尾区滑窗 | 1（`0x18A390`） | **假阳性**：实测就是恒等序列 `00 01 02 03…`，不是 S-box |
| 17 | 1 KB 熵 ≥ 7.9 的疑似密钥表 | 尾区 | 1（`0x186C00`） | 随机常量块，无任何 xref，非密钥 |

**为什么这些否定是可信的**：第 4–9 项是"位模式扫描"，不依赖反汇编正确性；
第 13–15 项同时否掉了三种注册方式（立即数表、`adrp+add` 取串、绝对指针表）——也就是说，
即使厂商用了最朴素的写法，也会被抓住。三种都空，说明**解密器/注册器根本不在这段明文里**。

第 16 项的教训值得记一笔：`0x18A390` 的 256 B 恰好是 `00 01 02 … FF` 的递增序列，
任何"异或差分找置换/S-box"的启发式都会把它当命中——必须落地验证。

---

## 3. 关键反汇编与等价伪代码（P3 前置）

### 3.1 `DT_INIT = 0x33EA0`：可解码但**控制流无意义**

`DT_INIT` 由 linker 在 `init_array` **之前**调用，优先级最高，所以这里是壳的第一现场。实测：

```
0x033e98: udf      #0                       ; 数据岛
0x033e9c: udf      #0
0x033ea0: b        #0x324b0                 ; DT_INIT 入口 ← 直接跳到另一段
0x033ea4: cbz      w10, #0x3358c
0x033ea8: b        #0x32190
0x033eac: b        #0x80e90                 ; 目标落在密文洞内
0x033eb0: add      x11, x19, x9
0x033eb4: add      x11, x10, x7
0x033eb8: mov      x11, #-0xfa
0x033ebc: ldr      x11, #0x33e64             ; 立即数装入 x11，下一条又被覆盖
0x033ec0: ldr      x11, #0x33ec0
0x033ec4: rbit     x11, x6
0x033ec8: mov      x11, #-0xc9
0x033ecc: ldr      x11, #0x33ecc
0x033ed0: ldp      x11, x30, [sp], #0x10     ; 弹栈但不 ret
0x033ed4: b        #0x7ff18                 ; 再跳（目标在明文代码区）
0x033ed8: (4) 0x6a, 0xe2, 0x28, 0xc7         ; 数据
0x033ee8: eor      x29, x16, x13
0x033eec: mov      x29, #-0x7d
0x033ef0: ldp      x29, x30, [sp, #0x110]    ; 栈偏移与序言不符
0x033ef8: ldr      x20, #0x33ef8             ; 自引用字面池
0x033f00: add      x20, x3, x11
0x033f04: and      x20, x0, x13
0x033f08: sub      x20, x0, x6
```

以及一个"物理上不可能"的调用（`0x340B8`）：

```
0x0340a8: ldr      x30, [sp, #8]
0x0340ac: add      sp, sp, #0x10
0x0340b0: ldp      x5, x7, [sp], #0x10
0x0340b4: br       x30                       ; 已经 br 走了
0x0340b8: bl       #0xfffffffffc9e7d78       ; 目标在 0xFFFFFFFFFC9E7D78 —— 空间外
0x0340bc: udf      #0
```

**判定**：这不是编译器产物，是 Virbox 把 `.text` 换成了 **VM 字节码 + 打散的真实指令片段**。
特征三连：
1. 每条指令都"合法"，但寄存器每次被下一条覆盖（`ldr x11,#0x33e64` 紧跟 `ldr x11,#0x33ec0`）；
2. 栈操作不自洽（`ldp x29,x30,[sp,#0x110]` 出现在只压了 0x10 的函数里）；
3. `b`/`bl` 目标越界或指向密文洞。

**等价 C 骨架（实际语义推定）**：

```c
// 不是这个函数的"翻译"，而是它在 VM 层的等价物
void virbox_vm_enter(void) {
    vm_ctx *c = vm_create();              // 0x33EA0 -> 0x324B0
    vm_run(c, VM_OP_INIT);                // 由 #0x32190 / #0x80E90 分派的 opcode 流
    // 内部：读 g_payload/g_payload_len、调用 __mprotect 给新段 +X、
    //       修复重定位与符号、最后 tail-call 到 0x52BB0（init_array[0]）
}
```

> 结论：这一段**不能**当成"可读解密器"来做算法还原——它是一层解释器，
> 真正的字节码在 `0x1C000–0x38000` 的低熵区（熵 2.1–6.0）和密文洞里。

### 3.2 `.init_array` 实测（与动态段不一致 → 本身就是反静态线索）

文件偏移 `0x1050A8` 起 5 个 qword：

| # | 值 | 位置 | linker 是否调用 |
|---|---|---|---|
| 0 | `0x52BB0` | **密文洞内** | 是（`DT_INIT_ARRAYSZ=8`） |
| 1 | `0x52FA4` | 密文洞内 | 否（size 只覆盖第 0 项） |
| 2 | `0x52F94` | 密文洞内 | 否 |
| 3 | `0x70D68` | 密文洞内 | 否 |
| 4 | `0x79AB4` | 密文洞内 | 否 |

即：**唯一被 linker 调用的构造函数位于密文里**，文件原样 `dlopen` 必然崩——
与"文件原样不可执行"的既有结论一致，也说明解密动作发生在 `DT_INIT(0x33EA0)` 的 VM 里。

`0x52BB0` 处的原始字节（密文，反汇编无意义，作为"密文证据"留档）：

```
0x052b90: adds  w19, w27, #0x62a, lsl #12
0x052b94: (4) 0x43, 0xa6, 0xe4, 0x03
0x052b98: (4) 0x5f, 0x2a, 0xcc, 0x46
0x052b9c: bl    #0x4d1d734
0x052ba0: movk  x3, #0x8439, lsl #16
0x052ba8: tbz   x8, #0x37, #0x552d4
0x052bb0: (4) 0x87, 0xb9, 0x7f, 0xc3     ; ← init_array[0] 第一字节就是非法指令
```

### 3.3 VBPD 容器（`unpacked/classes.dex` @ 0x413C）：只有 0x40 B 明文头

```
0x413c: 56 42 50 44  88 59 00 00  01 00 00 00  01 00 00 00   VBPD .Y..........
0x414c: 00 00 00 00  01 00 00 00  00 00 00 00  00 00 00 00
0x415c: 01 00 00 00  01 00 00 00  08 00 00 00  da 32 2e 00
0x416c: 8b f0 19 01  09 ce 3f 00  a4 ae 91 02  63 4c 1d 00
0x417c: cc 72 1e 00 | 02 7c 4c 55 ab d5 40 76 41 df 4c 8a   ← 0x40 起立刻高熵
```

| 偏移 | 值 | 推测 |
|---|---|---|
| +0x00 | `0x44504256` "VBPD" | magic |
| +0x04 | `0x5988` = 22,920 | 头/段表长度，或原始长度 |
| +0x08..+0x28 | `1,1,0,1,0,0,1,1,8` | 9 个 flag（第 9 个=8，疑似段数） |
| +0x2C..+0x3C | `0x2E32DA, 0x119F08B, 0x3FCE09, 0x291AEA4, 0x1D4C63` | 疑似分段 size（求和 0x…≠容器长，不自洽） |
| +0x40 起 | 熵 **7.991** | **密文**（含表本身） |

**随机性检验（判定"能不能爆破"）**：

| 检验 | 结果 | 含义 |
|---|---|---|
| 字节直方图 χ² | **279.3**（df=255，期望 ≈255，p≈0.13） | 与均匀不可区分 |
| 1–600 周期字节自相关 | 最高 0.0056 @ p=377（随机期望 0.0039，**无显著峰**） | 无重复密钥 XOR / 无周期 |
| 16 B 块重复 | **0 / 569,153** | 无 ECB 结构泄漏 |
| 头后 4K / 尾 4K 熵 | 7.953 / 7.962 | 全程密文，无明文尾部填充 |
| 全长 | 9,129,370 B（`0x8B4D9A`） | — |

→ 结论：**流式或带 per-block 变换的强加密，无已知明文、无结构泄漏，静态不可攻**。
（对比：外层 `classes.dex` 0x0–0x413C 是真 DEX 头，`file_size=0x8B8ED6`、`map_off=0x4078`、`string_ids_size=0xEB`，
是壳用来骗过 `dex` 解析器的"合法外壳"。）

**一个额外的取证结论（`work_disasm/verify_dex.py` 实测）**：

```
size 0x8b8ed6  magic dex\n035  file_size 0x8b8ed6  header_size 0x70  endian 0x12345678
adler32  ok          ← 校验和与当前内容一致
sha1     mismatch    ← 签名仍是"打壳前"的
string_ids 235@0x70  type_ids 72@0x41c  proto_ids 68@0x53c
field_ids 23@0x86c   method_ids 140@0x924  class_defs 4@0xd84
```

`adler32` 通过而 `sha1` 不通过，说明**壳是在原 DEX 上原地拼接 VBPD 块，然后只重算了 adler32、没重算 SHA-1**。
这既证明了 VBPD 块是"后来塞进去的"，也说明 `classes.dex` 里那 4 个 class_def 只是壳自己的 stub 类
（`Lcom/fakeClass;` 一族），真业务类只能从运行时内存里取。

---

## 4. JNI 注册表与 `I5d12baec_00..06` 映射（P3）

### 4.1 唯一的 `[x?,#0x6B8]` 命中是假阳性（完整证据）

```
0x0d2a8c: cmp      x0, x1
0x0d2a90: b.eq     #0xd2b1c
0x0d2a94: adrp     x10, #0x21e000
0x0d2a98: mrs      x8, ctr_el0              ; ← 读缓存类型寄存器
0x0d2a9c: adrp     x11, #0x21e000
0x0d2aa0: ldr      x13, [x10, #0x6b8]        ; ← 命中的那条，是全局变量
0x0d2aa4: ldr      x14, [x11, #0x6c0]
0x0d2aa8: mov      w9, #4
0x0d2aac: and      w12, w8, #0xf
0x0d2ab0: ubfx     w8, w8, #0x10, #4
0x0d2ab4: lsl      w12, w9, w12
0x0d2ab8: lsl      w9, w9, w8
0x0d2abc: cmp      x13, x12
0x0d2ac0: csel     x8, x13, x12, lo
0x0d2ac4: cmp      x14, x9
0x0d2ac8: csel     x9, x14, x9, lo
0x0d2acc: str      x8, [x10, #0x6b8]         ; ← 写回：这是"缓存行大小"缓存
0x0d2ad0: neg      x10, x9
0x0d2ad4: and      x10, x10, x0
```

`mrs ctr_el0` + `neg/and` 对齐 + 后面的 `dc civac / ic ivau` 循环（`0xD2A8C` 段落）
= **`__clear_cache` / 指令缓存维护例程**，`[x10,#0x6B8]` 只是它自己的全局缓存行大小变量。
→ `JNIEnv+0x6B8`（RegisterNatives）**在 libcore 明文区不存在**。

### 4.2 `Java_*` 字符串是"残留 dynstr"，不是注册表

`0xADE40–0xAE400`（`0x7B000` 之后的明文代码区）实测内容：

```
0xADE7B  Java_app_greyshirts_firewall_proxy_CrashDumper_jniInstall
0xADEB5  JNI_OnLoad
0xADEC0  Java_app_greyshirts_firewall_proxy_ProxyWorker_nativeDumpMemoryLogging
0xADF07  ..._nativeIsRunning
0xADF46  ..._nativeNotifyDnsResolved
0xADF8D  ..._nativeNotifyNeedToRequeryBlockingRule
0xADFE2  ..._nativeProbe
0xAE01D  ..._nativeSetLogging
0xAE05D  ..._nativeStart
0xAE098  ..._nativeStop
         + _ZN12ProxyGlueJni* / _ZTV12ProxyGlueJni / NetInfoReader / getTokenIndex
```

三种引用方式全部为空：
- `adrp+add` 指向这些地址：**0**（1,472 对配对逐一比对）
- `u64 == 0xADE7B` 等：**0**
- `u32 == 0xADE7B` 等：**0**

**解读**：这是原始业务库的 `.dynstr`（导出符号名表）被壳"切下来"贴在加载区。
业务库走的是**按名解析的 JNI**（`Java_<pkg>_<Class>_<method>`），由 ART 在 `System.load` 时按名查找；
而壳把这个库的导出表清空（`0` 导出），再在运行时由 **符号修复器** 把名字→地址重新接回去。
这正好对应 `l5d12baec` 明文尾里的解析器字符串：

```
0x1EFB30  error: symbol not found: %s
0x1EFCC4  self dl_iterate_phdr
0x1EFCDA  /proc/self/maps
0x1EFCF0  /linker
0x1EFD2B  fixup_get_addr_map: %p
          Found "%s" at %s(%s) with version matched
          Found "%s" by dlsym
          speical function: %s at %p
```

### 4.3 `I5d12baec_00..06` 的映射：**未定位**（给出证据与排除范围）

| 项 | 结果 |
|---|---|
| libcore 内是否含 `5d12baec` / `I5d12` 字节 | **0** |
| libcore 内 `JNINativeMethod[]` | **0** |
| libcore 内 `RegisterNatives` 调用 | **0**（唯一 0x6B8 命中是 `__clear_cache`） |
| a32 libcore | 同样 0（只有同一批残留串 @`0xB4704`） |
| l5d12baec_a64 | `.dynsym/.symtab` 各 332 项但 **st_value 全 0**；`0` 导出 → 无法按符号定位 |

**排除范围**：libcore 全文件 1,886,704 B（字节级 3 种编码 × 4 类模式）、a32 全文件 1,494,984 B、
l5d12baec 明文尾 `0x1EF2B8–0x2101C8`（155,392 B）内 7,652 条指令（无 `Java_` 串引用、无 24 B 表）。

**推定**（有据但未证实）：`I5d12baec_00..06` 由 **l5d12baec 的加密 .text 里**的 `JNI_OnLoad` 注册
（该 .text 长 1,900,864 B，熵 7.98，静态不可读）；或由 Java 侧反射绑定。
`Address of RegisteredNatives` 只能运行时取——这也正是 §6.3 的 dump 点之一。

---

## 5. 常量 / 表清单（P4）

### 5.1 明文中确认可用的"表"

| 偏移 | 大小 | 内容 | 熵 | 引用 |
|---|---|---|---|---|
| `0x185894` | 1,024 B | **zlib CRC32 表**（256×u32，标准多项式反射表） | 4.1 | 有（zlib `crc32.o`） |
| `0x18A390` | 256 B | `00 01 02 … FF` **恒等序列**（非 S-box，假阳性留档） | 8.0 | **无** |
| `0x186C00` | ≥1 KB | 随机常量块（浮点/哈希常量） | 7.9+ | **无 xref** |
| `0x11E921` | 0x178 B | **原 `.shstrtab`**（`.rodata .eh_frame .gcc_except_table .comment .symtab .strtab`…） | — | — |
| `0x1CC3A8` | 25×64 B | **原 section header 表**（终止于 `0x1CC9A8`） | — | — |
| `0xADE40` | 0x5C0 B | 残留 `.dynstr`（`Java_*` / `_ZN12ProxyGlueJni*`） | 5.4 | **无** |
| `0x1C4F2E` / `0x1C5011` | ~40 B | 源文件名 `loader_zero_mod.c` / `payload_zero.c` | — | 1 处（`0x132C1C`） |
| `0x1C8106` / `0x1CA3B9` / `0x1C869D` / `0x1C8352` | — | 符号名 `g_payload` / `g_payload_len` / `g_xkey` / `__mprotect` | — | 符号表 |

> **`g_xkey` 存在但无静态初值**：它只是尾区 strtab 里的一个**名字**（与 `g_payload`/`g_payload_len` 同类），
> 对应变量在 `.bss`，运行时才被填写。全文件搜索 AES S-box 命中的负结果（见 §2 第 16 项）也说明
> **没有内嵌 AES/RSA 常量表**——密钥很可能来自壳 loader 与服务器的交互或设备指纹派生。

### 5.2 原始静态 PIE（从 shdr 表反推）

尾区 `0x1CC3A8` 起 25 项 section header，全部满足 `sh_addr = sh_offset + 0x400000`：

| 段 | 偏移 | 大小 |
|---|---|---|
| `.text` | — | ≈ `0x5ADAC` |
| `.rodata` | — | `0xD5B8` |
| `.data` | — | `0x39A8` |

→ 壳把**一个基址 0x400000 的独立静态 PIE（musl + zlib + 自定义 loader `loader_zero_mod.c`/`payload_zero.c`）**
整体搬到了 libcore 尾部，并保留原节表。这解释了为什么尾部有完整 glibc/zlib 的 `.o` 名：
它不是"业务库的 glibc"，而是 **Virbox 自带运行时的构建残留**。

### 5.3 是否存在"解密器自身也被加密"

**是。** 两处独立证据：
1. `libcore` 的 `0x38000–0x7B000`（274,432 B，熵 7.97，解码率 0.34）—— `DT_INIT` 的 `b #0x80E90` 目标就落在这里；
2. `l5d12baec_a64` 的 `.text 0x16B8–0x1D8210`（1,900,864 B，每 64K 熵 **7.98**，全加密），
   只有 `0x1D0000` 之后才降到 7.3/6.7/5.6/5.0/2.2（明文尾）。

所以"解密器"必须由更外层的 stub 先解密——这就是 `l5d12baec` 的 `init_array`：

| # | 值（文件偏移） | 说明 |
|---|---|---|
| 0 | **`0x2FC440`** | 最早执行点（`init_array` 由 linker 在 `JNI_OnLoad` 之前调用） |
| 1 | `0x2FC628` | |
| 2 | `0x2FC688` | |
| 3 | `0x2FC7A0` | |
| 4 | `0x35D2E8` | |

（`init_array` 表在文件 `0x217C30`，5 项。运行地址 = `模块基址 + 上表值`。）

**旁证：l5d12baec 的 `.data` 里有一个"最小假 DEX"**（文件 `0x21C0F0`，vaddr `0x5BC0F0`）：

```
dex\n035\0   checksum=0x5FB528E5   file_size=0x13C
Lcom/fakeClass;  Ljava/lang/Object;  fakeClass.java
```

它只有 316 B，是壳用来**自检/陷阱**的：说明整条链路确实是"内存里拼 DEX → `DefineClass`"，
而且壳会校验 `dex\n035` 头。这也给了我们 §6.3 的**判据**。

---

## 6. 结论（P5）

### 6.1 能否静态解密？——**不能**

| 判据 | 结果 |
|---|---|
| VBPD magic / 偏移常量 / 字符串 | libcore 全文件 **0** 命中（17 类模式，见 §2） |
| 解密函数是否在明文区 | **否**：`DT_INIT` 是 VM 解释器（§3.1），唯一 init 在密文洞（§3.2） |
| 明文区是否有密钥表 | **否**：无 AES S-box、无 256B/1KB/4KB/8KB 密钥表（§5.1） |
| 密文载荷是否可攻 | **否**：χ²=279.3、无周期、16B 块重复 0（§3.3） |
| 静态复刻 `reimpl_vbpd.py` | **不成立**（P5 无法达成）——算法在加密的 `.text` 里，无输入输出可对齐 |

> 交付物里**没有** `reimpl_vbpd.py`，因为按判据它只会是猜测。这里如实写"未定位"并给出全部负证据。

### 6.2 已排除的搜索范围（可复现）

```
libcore_a64  全文件 1,886,704 B   : VBPD/DPBV/UTF-16、0x44504256/0x56425044 字面、movz+movk 组合、0x413C、RegisterNatives
libcore_a64  尾区 0x120000-0x1CC9F0 (706,544 B / 176,764 words) : cmp #0x56/42/50/44、S-box 滑窗、熵表、adrp+add xref、指针表
libcore_a64  加载区 0x1F114-0x38000、0x7B000-0xF0200 : 同样的 17 类模式
libcore_a32  全文件 1,494,984 B / 373,746 words : 同上（THUMB+ARM 双模式）
l5d12baec_a64 明文尾 0x1EF2B8-0x2101C8 (155,392 B / 7,652 insns) : Java_ 串引用、24B JNINativeMethod 表
```

### 6.3 运行时 dump 点（可执行方案）

#### 方案 A（首选）：扫描 + 判据，不依赖符号

依据：壳会构造 `dex\n035`（§5.3 的假 DEX 证明它认这个头），且 ART 的 `DefineClass` 必须拿到线性 DEX。

**判据（三重，缺一不可）**
1. 区内出现 `64 65 78 0A`（`dex\n`）；
2. `[+0x28..+0x2B]`（`header_size`）= `0x70`；
3. `[+0x20..+0x23]`（`file_size`）≥ 1 MB 且 `file_size` ≤ 区长度。

脚本：`work_disasm/dump_vbpd.js`（已落盘，可直接 `frida -U -f <pkg> -l dump_vbpd.js`）。
核心逻辑（每 200 ms 扫一次）：

```js
// 1) 枚举 rw- 匿名映射（排除 file-backed）
const maps = File.readAllText('/proc/self/maps').split('\n');
// 2) 对每个 rw 区间做 magic 搜索，命中后按三重判据校验，一次性 dump
// 3) dump 文件名：vbpd_<base>_<filesize>.dex，落在 /data/local/tmp/
```

#### 方案 B：插桩壳 loader 的最早执行点（拿到解密后的 .text，再静态读解密器）

```
模块: l5d12baec_a64.so
断点: base + 0x2FC440   (init_array[0]，linker 在 JNI_OnLoad 之前调用)
      base + 0x2FC628 / 0x2FC688 / 0x2FC7A0 / 0x35D2E8
动作: 命中后 dump [base+0x16B8, base+0x1D8210]  → 得到解密后的壳代码
      然后在 dump 出的代码里重跑本报告的 §2 全部 17 类搜索（此时应当有命中）
```

Frida 片段：

```js
const m = Process.getModuleByName("l5d12baec_a64.so");
[0x2FC440,0x2FC628,0x2FC688,0x2FC7A0,0x35D2E8].forEach(off=>{
  Interceptor.attach(m.base.add(off), { onEnter(){
    console.log("[init] hit 0x"+off.toString(16));
    // 延后 50ms dump，等解密写完
    setTimeout(()=>{
      const buf = m.base.add(0x16B8).readByteArray(0x1D8210-0x16B8);
      File.writeAllBytes("/data/local/tmp/l5_text_dec.bin", buf);
    }, 50);
  }});
});
```

#### 方案 C：hook `mprotect`（壳用 `dlsym` 取，仍可截获）

`libcore` 已把 `mprotect` 从导入表剔除、运行时 `dlsym` 取（既有结论），
但 `dlsym` 返回的是 **platform libc** 的 `mprotect`，所以：

```js
const p = Module.findExportByName("libc.so", "mprotect");
Interceptor.attach(p, {
  onEnter(a){ this.a=a[0]; this.l=a[1]; this.p=a[2]; },
  onLeave(r){
    if (r.toInt32()===0 && (this.p & 0x7))   // 含 EXEC 或 READ 变更
      console.log(`mprotect(${this.a}, ${this.l}, ${this.p})`);
    // 对 PROT_READ|PROT_EXEC 且 l>=1MB 的区间：扫 magic 后 dump
  }
});
```

#### 方案 D（备选，Java 层最省事）

直接 hook ART 的 `DefineClass`，参数里就有 `(dex_begin, size)`：

```js
// Android 10+ : libdexfile.so  Module.findExportByName("libdexfile.so","_ZN3art7DexFile10OpenMemoryE...")
// Android 8/9 : libart.so      art::DexFile::OpenMemory
// 兜底：Java.perform(() => { const CL = Java.use("java.lang.ClassLoader");
//         CL.defineClass.overload('[B','int','int').implementation = function(b,o,l){ ... } })
```

#### GDB（本地复现，非设备）

```
gdb --args ./app_process64 ...
b *($base_of_l5d12baec + 0x2FC440)
commands / silent / x/8i $pc / dump binary memory /tmp/text.bin $base_text $base_text+0x1D8210-0x16B8
```

### 6.4 关键偏移速查表

| 用途 | libcore_a64 | l5d12baec_a64 |
|---|---|---|
| `DT_INIT` / 最早代码 | `0x33EA0`（VM 解释器） | `0x2FC440`（init_array[0]） |
| 唯一被调用的 init | `0x52BB0`（密文洞内） | — |
| 密文/加密区 | `0x38000–0x7B000`（274,432 B, 熵 7.97） | `.text 0x16B8–0x1D8210`（1.9 MB, 熵 7.98） |
| 明文尾起点 | `0x120000` | `0x1EF2B8` |
| 原节表 | `0x1CC3A8`（25×64 B） | — |
| 假 DEX（判据样本） | — | 文件 `0x21C0F0` / vaddr `0x5BC0F0` |
| 符号修复器串 | `0xADE40`（残留 dynstr） | `0x1EFB30`~`0x1EFD2B` |

---

## 附录 A：产物清单

| 文件 | 内容 |
|---|---|
| `work_disasm/a64_plain.jsonl` | 176,764 条指令（`{addr,mnemonic,ops}`），6.1 MB |
| `work_disasm/a64_funcs.jsonl` | 1,096 个函数入口候选 |
| `work_disasm/a64_xrefs.json` | 1,482 对 `adrp+add`（src→dst） |
| `work_disasm/tail_strtab.txt` | 尾区 1,855 条符号名 |
| `work_disasm/dump_vbpd.js` | 运行时 dump 脚本（方案 A/B/C/D，含 UMD 判据与落盘） |
| `work_disasm/verify_dex.py` | dump 结果校验器（magic/header_size/endian/adler32/sha1/各表边界，实测通过流程） |
| `work_disasm/{p1_disasm,p2_find,xref,tbl,sbox,jnix,jtab,vbpd,vbpd2,per}.py` | 全部扫描/统计脚本，可复现 |

## 附录 B：本次新增的负结论（供后续 agent 免重复劳动）

1. `[x?,#0x6B8]` 在 libcore 里**不是** `RegisterNatives`，是 `__clear_cache` 的缓存行全局（`0xD2AA0`）。
2. `Java_app_greyshirts_*` 字符串在 libcore/a32 都存在，但**没有任何代码引用**——它们是残留 dynstr，
   业务库靠 ART 按名解析，壳在运行时重建导出。想找 `I5d12baec_00..06` 必须去 l5d12baec 的加密段或 Java 层。
3. libcore 尾部的 glibc/zlib 不是业务依赖，是 Virbox **自带静态运行时**的构建残留（原 PIE 基址 0x400000）。
4. `0x18A390` 的"256 B 置换"是 `00 01 02 … FF` 恒等序列，**不是 S-box**；任何差分启发式都会误报。
5. VBPD 载荷（9,129,370 B）与随机不可区分，**不要**再试周期/XOR/ECB 类攻击。
