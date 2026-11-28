# 08 — Virbox Protector DEX-VMP 解释器定位与字符串解密还原

目标：`com.nailong.port3`（「奶龙端口」网络加速器，目标游戏 `com.tencent.tmgp.codev`）
加固：Virbox Protector（DEX 方法体抽空为 VM 桩 + native 解释器 `l5d12baec_*.so`）
产物状态：**字符串解密算法已 100% 还原并交叉验证；VM 指令集受数据段未 dump 限制，仅还原出解释器骨架。**

---

## 1. 解密后 VM 解释器 ELF 布局

root 真机 dump 的 `[anon:.bss]` 段（`native_dump/anon_bss.bin`，3,792,896 字节）内嵌了解密后的 VM 解释器 ELF：

| 项 | 值 |
|---|---|
| ELF 在 anon_bss.bin 内的偏移 | `0x2eb000` |
| 格式 | ELF64 AArch64，ET_DYN（PIE so） |
| e_entry | `0x10440` |
| PH0（代码段） | off=0x0, vaddr=0x0, filesz=0xb2078（729,208 字节）→ 在 anon_bss.bin 的 `0x2eb000`~`0x39b078` |
| PH1（数据段） | off=0xb3c30, filesz=0x60f0, **vaddr=0xb7c30, memsz=0xb628** |
| section 表 | shoff=0x242d80（在 .bss 之外，不可得），用 PH 表即可 |

**关键缺口**：数据段 PH1 映射地址 `0xb7c30`~`0xc3258` 位于 `[anon:.bss]` 之外，**未 dump**。
因此 `.dynamic / .dynsym / .dynstr / 字符串表 / VM opcode 跳转表 / VM 字节码数据` 全部缺失。
`vm_disasm.txt`（165,918 行）只覆盖代码段：解释器主循环 + helper + JNI 封装，不含任何 opcode 立即数（0x50001/0x60005）或字符串表。

---

## 2. JNI 函数表偏移（从代码语义反推确认）

| offset | JNI 函数 | 依据 |
|---|---|---|
| 0x30 | FindClass | JNI_OnLoad / 多处 `(env, name)` |
| 0x108 | GetMethodID | `(env, class, name, sig)` |
| 0xf8 | GetObjectClass | `(env, obj)` |
| 0xb8 | DeleteLocalRef | 清理局部引用 |
| 0x6b8 | RegisterNatives | `(env, class, methods, count)` |
| **0x538** | **NewStringUTF** | `(env, const char*)` → jstring |
| **0x540** | **GetStringUTFLength** | `(env, jstring)` → jsize |
| **0x548** | **GetStringUTFChars** | `(env, jstring, jboolean*)` → char*（UTF-8） |
| **0x550** | **ReleaseStringUTFChars** | `(env, jstring, const char*)` |
| 0x720 | ExceptionCheck | `bl 0x720; tst w0,#0xff` |

> 注：Android 的 `JNINativeInterface` 与 JDK 顺序不同，0x548 处是 `GetStringUTFChars`（返回 UTF-8 字节），
> 由 0x012104 函数用 8 字节比较 `0x2f7374657373612f`（ASCII `/assets/`）直接印证。

### JNI_OnLoad @ 0x03c4e4

```
GetEnv(JavaVM, JNI_VERSION=0x10002) → env
FindClass(env, className @ 0xbd000+0x9c8) → clazz
RegisterNatives(env, clazz, methods @ 0xbd000+0x9f0, count=12)
```
另有第二个 `RegisterNatives` 调用点 @ `0x0731c4`（共 24 个 native 方法，分两次注册 12+12）。
`methods` 表本体（JNINativeMethod = {name*, sig*, fnPtr}，24 字节/条）在未 dump 数据段 `0xbd9f0`。

---

## 3. 字符串解密算法（F5d12baec_11）——完整还原

### 3.1 函数定位

解密函数入口 `0x03bf60`（`stp x29,x30,[sp,#0x50]` 位于 0x03bf74，0x03bf5c 处 `b #0x3bf60` 尾部调用进入）。
签名 `(JNIEnv* x0, jobject x1, jstring x2) → jstring`，反汇编关键路径：

```
0x03bf8c  ldr x8,[x8,#0x540]     ; GetStringUTFLength(env, str)
0x03bf94  cmp w0,#3 / b.lt fail  ; len < 3 直接返回 null
0x03bfb0  ldr x8,[x8,#0x548]     ; GetStringUTFChars(env, str, &isCopy)
0x03bfd0  bl  #0x102d0           ; malloc(len+1)
0x03bffc  bl  #0x102e0           ; memcpy(buf, cstr, len)
0x03c010  ldr x8,[x8,#0x550]     ; ReleaseStringUTFChars
0x03c018  ldrb w25,[x21,#1]      ; key = tag[1]
0x03c01c  add x23,x21,#2         ; 跳过 2 字节 tag
0x03c024  bl  #0x10230           ; strlen(hex_body)
0x03c034  sbfx x26,x8,#1,#0x1f   ; hex_len / 2  = 明文字节数
0x03c040  bl  #0x102d0           ; malloc(hex_len/2 + 1)
0x03c050  bl  #0x10300           ; memset 清零
```

### 3.2 hex 解码（分支无关，`(c & 0x1F) + 9) % 25`）

标量路径（0x03c12c）与 SIMD 路径（0x03c0a0，`ld2` 交错加载 + 倒数乘法）一致，核心为：

```
nibble(c) = ((c & 0x1F) + 9) % 25     ; 用魔数 0x51EB851F 做 /25
byte[i]   = nibble(hex[2i]) << 4 | nibble(hex[2i+1])
```

验证：`'0'..'9'`(0x30..0x39) → 0..9；`'a'..'f'`/`'A'..'F'`(0x61/0x41 低 5 位同为 0x01..0x06) → 10..15。

### 3.3 解密核心（0x03c1e8 标量 / 0x03c1c8 SIMD）

```
0x03c1e8  ldrb w10,[x20,x9]      ; b = ct[i]
0x03c1ec  sub  w10,w10,w9        ; b -= i          (位置下标)
0x03c1f0  eor  w10,w10,w25       ; b ^= tag[1]
0x03c1f4  strb w10,[x20,x9]      ; pt[i] = b
0x03c1f8  add  x9,x9,#1 / b.lo   ; i++
```

### 3.4 最终算法（伪代码）

```python
def decrypt(ciphertext: str) -> str:
    # ciphertext = tag0 + tag1 + hex_body  （tag0 是 decoy，完全未使用）
    tag1 = ord(ciphertext[1])                 # 真实密钥 = 第 2 个字符
    ct = bytes.fromhex(ciphertext[2:])        # hex 解码
    pt = bytearray(len(ct))
    for i in range(len(ct)):
        pt[i] = ((ct[i] - i) & 0xFF) ^ tag1
    return pt.decode('utf-8')
```

加密（逆过程）：`ct[i] = ((pt[i] ^ tag1) + i) & 0xFF`

**关键结论**：
- 加密不是流密码/PRNG，而是 **XOR 常数密钥 + 位置下标相加** 的线性变换。
- `tag[0]` 是**装饰/干扰字节，解密完全不读**；`tag[1]` 才是唯一密钥字节。
- 这解释了 lead 之前观察到的「tag[0] 相同但 tag[1] 不同」：tag[0] 与密钥无关（随机 decoy）。
- 之前的「keystream 差分全为奇数」是 `(pt^key)+i` 中 `+i` 项与 XOR 交互的假象，并非 PRNG。

---

## 4. VM 解释器 dispatch 骨架（部分还原）

代码段内定位到以下 VM 相关结构（**完整 opcode→handler 表在未 dump 数据段**）：

- **16 位 VM 指令解码** @ 0x03f1b0：
  ```
  ldrh w22,[x8]            ; 读 16 位 VM 指令
  lsr  w8,w22,#0xc         ; 高 4 位 = handler 索引
  add  x8,x21,w8,uxtw #4   ; 查 x21 处 16 字节/条 的 handler 表
  ```
- **CRC32 反篡改** @ 0x03c3e4：标准反射 CRC32（256 项查表，`crc=(crc^byte)→table[]^(crc>>8)`），用于加固自校验。
- **函数指针/JNI 间接调用**：全代码段共 1644 个 `blr`（JNI 接口 + 内部函数指针调用）。

DEX 侧 VM 桩 `const 0x50001 / 0x60005` 是 32 位 jint opcode，经 native `F5d12baec_XX` 分发后，
映射到数据段里的 VM 字节码（16 位指令流）再被解释器执行。两级 opcode 的映射表与字节码均未 dump。

---

## 5. 交叉验证结果（真实明文样本）

`decrypt_vm_string.py` 对 `dex_dump/vbp_real_9284_0..7.dex` 全部 8 个 DEX 字符串池跑批：

| DEX | 字符串数 | 命中密文 |
|---|---|---|
| dex0（Virbox 运行时，34.9MB） | 90519 | 16（多为误报） |
| dex1 | 493 | 0 |
| dex2 | 346 | 33 |
| dex3 | 1282 | 190 |
| dex4 | 964 | 144 |
| dex5 | 1165 | 120 |
| dex6 | 338 | 41 |
| dex7（shell/库，49k 字符串） | 49291 | 2049（大量误报） |

业务 DEX（dex2~6）合计 **528 条** 加密串全部解出合理明文。关键命中：

| 明文 | 密文（tag + hex） |
|---|---|
| `com.tencent.tmgp.codev`（目标游戏） | `>$474C4B0D5446504E49535A155C5651631A585D535567` |
| `nailong_port2`（CH_ID） | `qj040C05090909133C220E222964` |
| `NailongPort`（TAG） | `rt3A161F1B1F1F192B230F0A` |
| `NAILONG PORT` | `M;757B747A787A8222737D737A` |
| `NETWORK PORT ACCELERATOR` | `X'696375736C7A720E7F717F7E13737272737C74887A887E8C` |
| `ONLINE` / `OFFLINE` / `HIGHRISK` | `h(676766646A72` / `(%6A64656C707066` / `u[13131E160D170E17` |
| `ipOrHost` | `DA283210360D33383C` |
| `wsfg_firewall.sh` | `km1A1F0D0D36100A261023160C0D502C14` |
| `offline_mode.sh` / `stop_offline.sh` / `nl_perf_*.sh` / `nl_clear_before.sh` | （见 decrypted_all.txt） |
| `iptables -w 1 -S 2>/dev/null \| grep -E -- 'WSFG_' \| head -n 6` | `)G2E3835292930283B6F733A728274782377868B7B3737477F414B45468358853F5543598A8E278D9192908A3B402E2E4790986D9A63575C5A9FA363A2AD` |
| `M=/data/media/0/nailong_scene_core/main.sh; if [ -f $M ]; then sh $M` | `<G0A7B6A262A382C6F322B2D39327585773937403E3C3E362F4C3D3C443E35424755438A4D4A534F905C58A6925A4E954B979B539A973F9D51B4A06D6A5E66A5736FA8A54DAB` |
| `/data/data/com.nailong.port3/cache/.nlg_rt` | `-G682428362A6D292D3B2F722F34377738363F3D3B3D357F4E404E4D8F844144434F438A8C4D50463F5D5C` |
| `file:///android_asset/liquid_glass_mark.html` | `}2545C605A0C2223245B65604B6968647C6352536A5A3274725B60757189727C7261628F8277657F43826F8989` |
| Kotlin `@Metadata`：`com.nailong.port3.ui.WsfgApp (HomeScreen.kt:101)` 等 ~30 个 | （含源文件/行号） |

样本全部符合「奶龙端口」= iptables WSFG 网络加速器的业务逻辑，交叉验证成立。

---

## 6. 交付脚本

- `vm_tools/decrypt_vm_string.py` — 含 `decrypt(s)`（单串）、`dex_strings(path)`（DEX 字符串池解析，ULEB128 MUTF-8）、批量解密 `main()`。
  用法：
  ```
  python decrypt_vm_string.py --out out.txt dex_dump/vbp_real_9284_*.dex
  ```
- `vm_tools/decrypted_all.txt` — 全量解密结果（`明文\t密文\t来源dex`）。
- `vm_tools/known_plaintext.txt` — lead 提供的 4 个已知明文对（算法还原基准）。

---

## 7. 剩余未知项

1. **VM 指令集语义表**：opcode→handler 映射表、VM 字节码、.dynstr/.dynsym/字符串表全部在未 dump 的 PH1 数据段（vaddr 0xb7c30~0xc3258，约 45KB）。需重连真机补 dump 数据段后才能继续还原 0x5xxxx/0x6xxxx 两个 opcode 段的完整语义。
2. **tag[0] 的真实用途**：解密算法不读 tag[0]，疑为混淆干扰字节；但不排除 Virbox 其它解密变体（`_12/_13/_14` 或 instance 方法）会用 tag[0] 选算法分支，需在其它 native 方法中确认。
3. **误报过滤**：当前 `is_ciphertext` 仅做 `[2字符][hex]` 正则 + UTF-8/NUL 过滤，dex0/dex7（加固库）会产生 `$p10`、`_face2` 之类假阳性；业务 dex2~6 无此问题。若要精确统计可加「tag 两字符均为可打印 ASCII + 明文含语义」的二次过滤。

---

## 11. 补齐数据段之后

`dump_vm_full.py` 把 `[base, base+0xC4000)` 范围内所有已映射片段按 vaddr 拉直成
`native_dump/vm_image.bin`（有效 786,432 B，空洞填 0）。这样才拿到 PH1 数据段和紧随其后的
`rw-p [anon:.bss]`，之前缺的字符串表、符号名、反分析特征全在里面。

### 11.1 native 方法的真名

`0x097CC9`–`0x097E50` 是一段连续字符串区，把 `F5d12baec_00..11` 的真名和签名都列出来了：

| DEX 侧 | native 真名 | 签名 |
|---|---|---|
| `F5d12baec_00` | `vm_void` | `(I[Ljava/lang/Object;)V` |
| `F5d12baec_01` | `vm_boolean` | `(I[Ljava/lang/Object;)Z` |
| `F5d12baec_02` | `vm_byte` | `(I[Ljava/lang/Object;)B` |
| `F5d12baec_03` | `vm_char` | `(I[Ljava/lang/Object;)C` |
| `F5d12baec_04` | `vm_short` | `(I[Ljava/lang/Object;)S` |
| `F5d12baec_05` | `vm_int` | `(I[Ljava/lang/Object;)I` |
| `F5d12baec_06` | `vm_long` | `(I[Ljava/lang/Object;)J` |
| `F5d12baec_07` | `vm_float` | `(I[Ljava/lang/Object;)F` |
| `F5d12baec_08` | `vm_double` | `(I[Ljava/lang/Object;)D` |
| `F5d12baec_09` | `vm_object` | `(I[Ljava/lang/Object;)Ljava/lang/Object;` |
| `F5d12baec_10` | `vm_init` | `(Ljava/lang/Object;)V` |
| `F5d12baec_11` | `vm_str` | `(Ljava/lang/String;)Ljava/lang/String;` |

`_11` 就叫 `vm_str`，跟 §5 解出来的算法对得上。

同一段里还有壳的入口方法：`instance00 (Context)`、`instance01 (Context, Application, String)`、
`instance02 (Activity, Bundle)`、`instance03 (Activity)`、`instance05`、
`instance06 (Network, NetworkCapabilities)`、`instance11 (AssetManager, String)→AssetFileDescriptor`、
`instance12 (Class, String)→InputStream`、`instance13 (ClassLoader, String)→InputStream`，
以及 `instance22`、`instance25`、`instance30`。

### 11.2 之前的判断只对了一半

`0x098FA0`–`0x099040` 这一小块是整个 dump 里最有价值的发现：

```
Invalid arg count in 35mi (5)
Invalid arg count in 35c/35ms/35mi (%d)
Can't decode unexpected format %d (op=%d)
ERROR: unrecognized magic number (%02x %02x %02x %02x)
ERROR: unsupported dex version (%02x %02x %02x %02x)
too short to be a valid .dex
virbox error: unused ins in vm
```

`35c`、`35ms`、`35mi` 是 Dalvik 的 invoke 指令格式。再加上完整的一套 Dalvik 异常语义
（`Index %d out of bounds for length %d`、`divide by zero`、`when fill array data`、
`NegativeArraySizeException`、`ClassCastException`、" cannot be cast to "、
`NoClassDefFoundError`），以及 `dex-vmp: error in %08X. %s(%s) <- %s at 0x%X`
这种带 opcode 的报错格式——被抽走的方法体本身是 Dalvik 指令流，由这个 VM 解释执行。

所以这是两层。方法级是入口（`const opcode + vm_*(opcode, args)`，§7 那 750 条），
字节码级才是真正被虚拟化的东西。opcode 里会同时出现 `0x50001` 这种方法粒度和
`dex-vmp: error in %08X` 这种指令粒度，之前看 smali 只看到前者，所以判断偏了。

### 11.3 反检测特征表

`0x09B3E5`–`0x09B800` 是一块很密的反 Root / 反 Hook / 反调试字符串：

```
lsposed   riru   magisk   frida
gum-js-loop   gmain                       Frida 的关键线程名
/proc/self/mountinfo   /proc/self/mounts   Magisk / KernelSU 挂载点
/proc/net/unix                            frida-server 的抽象 socket
/data/adb/lspd   /data/adb/modules   /data/adb/zygisk
/data/local/tmp/frida-server
/system/framework/XposedBridge.jar
de.robv.android.xposed / XposedBridge / XposedHelpers / XC_MethodHook
org/lsposed/lspd/impl/LSPosedBridge
java/lang/Thread#getStackTrace / getAllStackTraces
/proc/self/task/%s/comm   /proc/self/task/%s/status
```

再加上 `art::SingleRootVisitor`、`art::RootVisitor`、`WeakClassLoaderVisitor`、
`art::IsMarkedVisitor` 这几个 ART visitor 名字，配合 `loadLibrary0` 和 `getSystemClassLoader`，
它是在扫 ART 堆里所有 ClassLoader，找注入进来的 Xposed / LSPosed。

这就解释了为什么 ptrace 那道门之外还有第二道：就算绕过监护进程，栈回溯和线程名检测也会命中 Frida。
root 直读 `/proc/mem` 这条路干净，是因为它不 attach、不注入、也不留线程名。

### 11.4 assets 解密 hook

之前想不通的一件小事——assets 里那些加密的 binary XML 为什么能正常读——也清楚了。
壳用 shadowhook 1.2.7 hook 了 `libandroidfw.so`：

```
shadowhook_init failed errno=%d %s
_ZN7android16_CompressedAsset9getBufferEb      CompressedAsset::getBuffer
_ZN7android16_CompressedAsset4readEPvm         CompressedAsset::read
nativeOpenXmlAsset / (JILjava/lang/String;)J / (JLjava/lang/String;)J
resolved nativeOpenXmlAsset target=%p table=%p base=%p kind=%s
hook %s ok target=%p orig=%p stub=%p
ZIP_PROOF header  tid=%d xml=%s fd=%d apk=%s headerOff=.. nameOff=.. dataOff=.. method=%u
ZIP_PROOF skip decrypt ... alreadyPlain=1
ZIP_PROOF decrypt  ... before64=%s after64=%s
mprotect XML buffer failed data=%p length=%zu errno=%d
```

release 版 linker 不导出 dlopen 相关符号，所以它从 `.symtab` 和 `.gnu_debugdata` 里解析
`__dl__ZL10g_dl_mutex`、`__dl__Z9do_dlopenPKciPK17android_dlextinfoPv`、`__dl__Z8__dlopenPKciPKv`，
再顺着 `JNINativeMethod` 表替换 `nativeOpenXmlAsset` 和 `CompressedAsset::getBuffer/read`。

对每个 asset 的流程：`pread64` 读 zip 中央目录、`mmap64` 映射数据、判断是不是已经明文、
原地解密、`mprotect` 恢复读权限。deflate 条目还会做 exact-size 重压缩，保证压缩后大小
跟原条目完全一致，避免 zip 偏移错乱——这块用内置 miniz 10.2.0。

### 11.5 数据段里的路径

PH1 里字符串只有 14 条，但信息密度很高：

```
Lcom/fakeClass;      Ljava/lang/Object;      fakeClass.java
$#@!DATA_MARK_PTR1!@#$   ...  PTR5
m5d12baec
/data/app/~~d8CSzjQS7y7lmxHQgaTLXg==/com.nailong.port3-tk6_YPmNDktAa72QoNf3UQ==/base.apk
/data/user/0/com.nailong.port3/files/ss
kqkticwjgzy.dat
```

`files/ss` 就是 §4.1 那 8 个解密 DEX 的落盘目录——壳自己把 dump 路径写在数据段里，
这是定位的直接依据，不用去猜。`kqkticwjgzy.dat` 通过 `getAssets().openFd(...)` 读，
签名 `(Ljava/lang/String;)Landroid/content/res/AssetFileDescriptor;`。

另外，`rw-p [anon:.bss]` 那 24 KB 里非零字节只有 573/24576（2%），
里面有一个 `CRC32 = 0x4fac9d25` 加长度 `0x3546`(13,638)，紧跟 `base.apk` 的绝对路径。
这是对 APK 文件的完整性记录，正好对应 §3 的 `0xdead7001`。

### 11.6 跳转表不在这里

本来想顺着 vm-reverse 的线索找 opcode→handler 的跳转表。对 `vm_image.bin` 做 8 字节对齐的
代码指针扫描（目标区间 `[0x10000, 0xB2078)`）：

```
代码指针命中 0
```

数据段里没有。说明 `0x03F1B0` 用的不是静态指针数组，是代码里的 switch
（`cmp/b.eq` 长链或者 `adrp + ldrsw + br`）。要拿这一层只能逐个追 `vm_disasm.txt`，
165,918 条指令已经备好了。
