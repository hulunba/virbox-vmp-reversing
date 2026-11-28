<div align="center">
  <p>
    <a href="https://www.python.org/"><img src="https://img.shields.io/badge/Python-3.9%2B-3776AB" alt="Python 3.9+"></a>
    <a href="https://developer.android.com/ndk"><img src="https://img.shields.io/badge/ABI-arm64--v8a-3DDC84" alt="arm64-v8a"></a>
    <a href="https://github.com/topjohnwu/libsu"><img src="https://img.shields.io/badge/root-KernelSU%20%2F%20Magisk-5C2D91" alt="root"></a>
  </p>

  # 🧬 Virbox DEX-VMP 逆向

  **Virbox Protector（深思数盾）Android 加固的完整拆解记录：assets 流密码、脚本自解压壳、VBPD 容器、native 段加密、DEX 方法级 VMP 与字符串密码。**
</div>

> 仅供学习和技术研究。样本由分析者自行取得，只在自有设备上做静态分析与内存取证；仓库只含方法论与工具，不含样本、解包产物或设备转储。

## 🌟 已打通的层次

| 层 | 保护方式 | 破法 | 产物 |
| --- | --- | --- | --- |
| L1 | `assets/*` 自定义流密码（等差 keystream） | 已知明文反推 keystream | 40 个明文资产 |
| L2 | `.sh` 双层自解压壳（base64 + gzip + cksum） | 迭代剥离，不假设层数 | 34 个明文脚本 |
| L3a | `classes.dex` 尾部 `VBPD` 容器，熵 8.0 | 静态不可破，改运行时取 | 8 个解密 DEX（约 43 MB） |
| L3b | `libcore.so` + `l5d12baec_*.so` 满熵密文段 | 不破，dump 运行时 `mmap` 结果 | 733 KB 解释器 ELF |
| L3c | DEX 方法级 VMP（`Lm5d12baec;->vm_*`） | 按 JNIEnv 偏移反汇编 | 750 条 opcode 表 |
| L3d | VM 字符串加密 | 定位 `vm_str` 逐指令还原 | 528 条密文全解 |
| L3e | 签名 / 完整性 / 反模拟器三桩 + 双进程 ptrace | root 直读 `/proc/mem`，不改包 | 全流程无感绕过 |

三档崩溃桩对应关系是实测出来的：`0xdead1401` 证书、`0xdead7001` 完整性、`0xdead2008` 反模拟器。完整性那一档覆盖**全部文件内容与文件集合**——改 manifest 崩、只追加文件也崩、翻一张 jpg 的一个字节还是崩；但内容零变化、只插入 v2 签名块不崩，说明它读的是中央目录加条目内容，不是整文件哈希。

## 🧩 结构

壳的加载链自 `Application.attachBaseContext` 起：读 meta-data `SAPP_NAME` 拿到真类名 → 按 `SUPPORTED_ABIS` 选 `assets/l5d12baec_<abi>.so` → 复制到 `files/.ss/` 并分块校验 → `System.load` → native 解密 VBPD，把 8 个 DEX 写到 `files/ss/` → `DefineClass` 并反射实例化真 App → 换掉 `LoadedApk.providers` / `AssetManager` / `ResourcesManager`。

`libcore.so` 完成加载后会 `munmap`，运行时 `maps` 里看不到它，所以它只是加载器，业务代码不在里面。

真正被执行的 VM 解释器由 `libcore.so` 解密后 `mmap` 到匿名可执行段：

```text
71e9017000-71e93b5000  r-xp  [anon:.bss]   3,704 KB   ← 解密后的解释器 + 代码段
71e93b5000-71e93b9000  ---p
71e93c0000-71e93c6000  rw-p  [anon:.bss]      24 KB   ← 数据段与完整性记录
```

`[anon:.bss]` 偏移 `0x2EB000` 是 ELF 头。`.dynamic` 在内存中被清零，节表落在 dump 范围之外，所以这个 ELF 只有程序头可用，只能按 vaddr 反汇编。代码段 `0x0` 起有 `0x10000` 字节零填充，`0x10000–0x10100` 是一片 `adrp x16,#0xBB000; ldr x17; br x17` 的 PLT。

## 🚀 快速开始

纯静态部分不需要设备。需要 Python 3.9+，无第三方依赖。

```bash
# L1：解 assets。从第 0 字节开始异或，没有头。
python tools/decrypt_assets.py unpacked/assets dec_assets

# L2：剥脚本壳。内层可能还是同格式的壳，迭代到没有为止。
python tools/unpack_sh.py dec_assets sh_payload
```

L1 的密码是固定的，加密与解密同一操作：

```python
def decrypt(data: bytes) -> bytes:
    return bytes(c ^ ((0x58 + 0x86 * i) & 0xFF)
                 for i, c in enumerate(data))
```

写这段的时候我绕过一次弯路，值得记一句：所有 `.sh` 的前 16 字节密文完全一样，看着像"固定头"，于是先去试了跳过 16 字节。其实那是同一个 `#!/system/bin/sh` 的密文——明文一样，密文自然一样。`main.jar`、`logo.jpg`、`auth.html` 的前缀互不相同，正好证伪了"头"这个假设。`verify.py` 里留了一条断言专门盯这个。

注意 `l5d12baec_*.so` 与 `kqkticwjgzy.dat` 不吃这个密码（前者是明文 ELF，后者是深思自己的容器）。批量解密时要按 magic 过滤，否则会把它们解成看似能跑实则全废的文件。

## 🔬 怎么确认这些结论不是编的

仓库不带样本，所以把关键密文摘出来当测试向量，都是几十字节、够验公式、不含有效载荷：

```bash
python verify.py
```

它做三件事：

- 用 4 组真实密文前缀（`init_setup.sh` / `main.jar` / `nailong.jpg` / `auth.html`）验证 L1 的 keystream，并断言"明文自第 0 字节起"——防止再被那个假的"16 字节头"骗一次；
- 用 4 组已知明文对验证 L3d 的字符串密码，顺带检查 `tag[1] == 密文[0] ^ 明文[0]` 这条不变式；
- 拿 `samples/` 里的产物做一致性检查：528 条密文互不相同、489 条唯一明文、opcode 表 750 条，并随机抽 40 条密文现场复算。

CI 在 Python 3.9 与 3.12 上各跑一遍，加 `compileall` 与每个脚本的 `--help`。仓库里还有一层人工交叉验证：字符串密码的 4 组明文对是我先独立推出来、再由另一路子代理逐指令读反汇编复核的，两边结果相同。

## 🎬 从内存取真身

改包注入这条路被完整性校验堵死了，所以下面的流程**一个字节都不改 APK**，只需要一台 root 设备（KernelSU 或 Magisk）。

```bash
adb shell am start -n com.nailong.port3/.MainActivity
adb shell pidof com.nailong.port3        # 两个进程：主进程 + 监护进程

# 壳把解密后的 DEX 写在 internal 私有目录，不是 external
adb shell su -c "ls -l /data/data/<pkg>/files/ss/"
adb shell su -c "mkdir -p /data/local/tmp/dump"
adb shell su -c "cp /data/data/<pkg>/files/ss/vbp_real_* /data/local/tmp/dump/"
adb shell su -c "chmod 644 /data/local/tmp/dump/*"      # 必须与 cp 分开执行
adb exec-out su -c "cat /data/local/tmp/dump/vbp_real_<pid>_5.dex" > dex5.dex

# 完整映像：代码段 + 数据段，按 vaddr 拉直
python tools/dump_vm_full.py --pid <主进程pid>
```

adb 上有三个会浪费时间的坑。Git Bash / MSYS 里直接跑 adb 会挂死 120 秒，因为 daemon 继承了 stdout 管道而父进程在等 EOF——用 `subprocess.run(..., creationflags=0x08000000, stdin=DEVNULL)`。`adb pull` 读 root 的 `-r--------` 文件会 Permission denied，换 `adb exec-out su -c "cat <path>"`。`su -c "cp A B && chmod 644 B"` 里 chmod 不生效，cp 与 chmod 必须分成两次 `su -c`。

`dump_vm_full.py` 会先在所有匿名可执行段里扫 ELF 魔数定位 base，再按 PH 头算出总长度，然后对范围内每个已映射片段分别读、按 vaddr 拼装、空洞填 0。这样出来的 `vm_image.bin` 是拉直的，可以直接当 ELF 看。

## 🔍 VM 层

DEX 里被保护的方法长这样，原方法整体塌缩成一条 opcode：

```smali
const v1, 0x50001
new-array v2, v0, [Ljava/lang/Object;
invoke-static {v1, v2}, Lm5d12baec;->F5d12baec_00(I[Ljava/lang/Object;)V
```

`Lm5d12baec;` 的 12 个 native 方法按返回类型分派，真名在解释器的数据段里：

| DEX 侧 | native 真名 | 签名 |
| --- | --- | --- |
| `_00` | `vm_void` | `(I[Object])V` |
| `_01` `_02` `_03` `_04` | `vm_boolean` `vm_byte` `vm_char` `vm_short` | `Z` `B` `C` `S` |
| `_05` `_06` `_07` `_08` | `vm_int` `vm_long` `vm_float` `vm_double` | `I` `J` `F` `D` |
| `_09` | `vm_object` | `Ljava/lang/Object;` |
| `_10` | `vm_init` | `(Object)V` |
| `_11` | `vm_str` | `(String)String` |

`vm_str` 是字符串解密。它的算法不是 XOR、不是 RC4、不是 LCG，是三件事叠在一起：

```python
def decrypt(s: str) -> bytes:
    tag1, hex_body = ord(s[1]), s[2:]
    nib = lambda c: ((ord(c) & 0x1F) + 9) % 25      # 自定义 hex，不是标准 hex
    out = bytearray()
    for i in range(len(hex_body) // 2):
        hi = nib(hex_body[2 * i])
        lo = nib(hex_body[2 * i + 1])
        out.append(((((hi << 4) | lo) - i) & 0xFF) ^ tag1)
    return bytes(out)
```

`tag0` 全程没被读过，是干扰项。密钥就是密文自己的第 2 个字符，所以永远搜不到 key 表、也没有复用。

定位它靠的是 JNIEnv 虚表偏移，不是搜字符串也不是搜 S-box：`GetStringUTFChars` 是 index 169，即 `#0x548`。在 165,918 条指令里 `grep "#0x548\]"` 出来 20 多处，取与 `#0x538`（`NewStringUTF`）、`#0x540`（`GetStringLength`）、`#0x550`（`ReleaseStringUTFChars`）挤在一起的那组，唯一命中 `0x03BF60`（函数入口；解引用指令从 `0x03BF8C` 起）。

还原 opcode 表：

```bash
java -jar baksmali.jar d dex5.dex -o smali_out/dex5
python tools/extract_vm_opcodes.py --md opcode_table.md smali_out
# → 779 个桩方法 / 750 个不同 opcode
```

解释器里有一组字符串说明这层不是单纯的"方法编号表"：`Invalid arg count in 35c/35ms/35mi (%d)`、`Can't decode unexpected format %d (op=%d)`、`virbox error: unused ins in vm`、`dex-vmp: error in %08X. %s(%s) <- %s at 0x%X`。`35c/35ms/35mi` 是 Dalvik 的 invoke 格式，所以被抽走的方法体本身是 Dalvik 指令流，由这个 VM 真正解释执行。方法级 opcode 只是入口，字节码级才是真正被虚拟化的东西。

## 📦 目录

```text
tools/
  decrypt_assets.py       L1 资产流密码
  unpack_sh.py            L2 脚本双层壳，迭代剥离
  dump_native.py          dump 匿名可执行段（只代码段）
  dump_vm_full.py         完整映像：代码段 + 数据段，按 vaddr 拉直
  dump_data_seg.py        按需 dump 数据段 / 打印完整 maps
  probe_mem.py            按 vaddr / foff 双寻址单点探测
  decrypt_vm_string.py    VM 字符串解密 + DEX 字符串池解析 + 批量
  extract_vm_opcodes.py   从 smali 提取 opcode → 原方法映射
  dump_strings.py         自写 DEX 字符串池（不依赖 androguard）
  dexstr.py               自写 DEX 类 / 包统计
  adbctl.py               起 headless 模拟器并等授权
  adbutil.py              adb / 序列号解析 / /proc/<pid>/mem 读取（所有设备脚本共用）

docs/
  01-master-report.md     总报告：样本身份、三层保护、功能域、授权与网络面
  02-native-elf.md        6 个 ELF 的节结构、熵、密文边界、假 DEX 诱饵
  03-dex-stub.md          4 个 stub 类逐方法、加载链、UI 劫持检测
  04-vbpd-crypto.md       VBPD 静态密码分析，7 条策略全 FAIL 的定量数据
  05-libcore-disasm.md    libcore 明文区反汇编，17 类搜索全 0 的边界证明
  06-real-dex.md          dump 出的 190 个业务类反编译
  07-ioc.md               IOC 清单与检测规则
  08-vm-interpreter.md    VM 解释器、字符串密码、opcode 表、完整映像追加发现

verify.py                 自证向量：L1 keystream、L3d 字符串密码、样本一致性
requirements.txt          静态部分无依赖，这里写清楚哪些才需要装
.github/workflows/        CI：compileall + verify.py + 各脚本 --help

rules/
  yara_virbox_nailong.yar 9 条：加密头、VBPD 容器、PT_NOTE、假 DEX、
                          三档崩溃桩内存特征、stub 类 XOR 0x69、脚本特征

samples/
  opcode_table.md         750 条 opcode → 原方法
  decrypted_strings.txt   528 条密文 → 489 条明文
  known_plaintext.txt     4 组已知明文对
  hashes.txt              样本与 6 个 ELF 的哈希
```

`.gitignore` 排除了 `*.apk` / `*.dex` / `*.so` / `*.bin` 与全部解包目录。

## ⚠️ 范围与限制

- 字节码级 VM 只还原到"能证明它是 Dalvik 解释器、并拿到解释器本体与反汇编"，**没有逐条还原 165,918 条指令的语义**。opcode→handler 的跳转表不在数据段（8 字节对齐扫代码指针命中 0），是代码内的 switch，只能在反汇编层追。
- `0x03F1B0` 的 16 位指令解码、`JNI_OnLoad 0x03C4E4`、CRC32 反篡改 `0x03C3E4` 这几个入口是子代理从反汇编里读出来的，尚未逐个单步验证。
- 只覆盖一个样本、一个壳版本（shadowhook 1.2.7 / miniz 10.2.0）。Virbox 更新后地址、opcode 编号、数据段布局都会变，不能把本文的偏移当作长期稳定值。
- 反篡改三桩的绕过方式是"不改包 + root 直读内存"，没有尝试 patch 壳本体。崩溃桩地址是运行时构造的，`libcore_a64` 里搜 `movz/movk #0x7001` 与字面量均 0 命中，静态 patch 这条路线未验证可用。
- 业务面只做到类结构、方法签名、字符串常量、assets 脚本映射。业务方法体全在 VM 里，未还原成可读逻辑。
- 仓库不含样本、解包产物、设备转储与任何在线服务凭据。

## 📏 哪些是实测，哪些是推的

写清楚这点比多写两句结论有用：

| 结论 | 依据 |
| --- | --- |
| L1 keystream 公式 | 实测：40 个资产解出合法 ZIP / JPEG / HTML / 脚本，`verify.py` 可复现 |
| L2 双层壳格式 | 实测：34 个脚本剥壳后语法自洽、中文注释完整、`sh -n` 通过 |
| 8 个解密 DEX、19x 业务类 | 实测：真机上从 `files/ss/` 拉到的文件，androguard 与 baksmali 都能解析 |
| L3d 字符串密码 | 实测：7/7 已知明文验证通过，528 条密文全部解出可读文本 |
| VM 是 Dalvik 解释器 | 反汇编证据：解释器里带着 Dalvik 指令解码错误串与异常语义串，据此判定，未逐条验证 |
| `JNI_OnLoad 0x03C4E4` / 指令解码 `0x03F1B0` / CRC32 `0x03C3E4` | 子代理读反汇编得出，未单步核对 |
| 业务方法体逻辑 | 未还原。方法体在 VM 里，目前只到签名、常量、脚本映射这一层 |

## 📚 文档索引

| 想了解 | 看 |
| --- | --- |
| 整体走法与三层保护 | `docs/01-master-report.md` |
| VBPD 为什么静态破不了 | `docs/04-vbpd-crypto.md` |
| 解释器怎么 dump、怎么反汇编 | `docs/08-vm-interpreter.md` §4、§7 |
| 字符串密码逐指令推导 | `docs/08-vm-interpreter.md` §5 |
| 反检测特征表、assets 解密 hook | `docs/08-vm-interpreter.md` §11 |
| 业务功能与 IOC | `docs/06-real-dex.md`、`docs/07-ioc.md` |
| 怎么自证公式没写错 | `verify.py` |

`docs/01`–`07` 是当时的分析记录，保留了报告体，没有为了跟 README 统一语气去重写——里面的数字都是对着字节量出来的，改写反而容易失真。README 与 `docs/08` 是后来按叙述体重写的。

## 🙏 参考

- [`msuiche/vmunprotect-aarch64`](https://github.com/msuiche/vmunprotect-aarch64) — `mprotect` 断点抓 loader-finalized 映像的思路来源。它是 Linux aarch64 + gdb，Android 上没有 gdb，这里换成 root 直读 `/proc/<pid>/mem`。
- [`CodingGay/BlackDex`](https://github.com/CodingGay/BlackDex) — 免 root DEX 脱壳的通用思路参考。本样本因完整性校验无法走免 root 路线。
- [`topjohnwu/libsu`](https://github.com/topjohnwu/libsu) — 样本自身用它拿 root shell，这一点由 `App.<clinit>` 里未加密的 `Shell.setDefaultBuilder(...)` 直接确认。

针对可复现的差异欢迎提 issue 或 PR。提交前请移除个人会话信息、设备序列号与任何转储文件。
