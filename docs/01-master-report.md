# 奶龙端口 3.7（com.nailong.port3）逆向分析 · 主报告

- 样本：`样本.apk`
- 工作副本：`work/target.apk`
- 大小：18,595,895 B
- SHA-256：`5414473391c9fa8765ebec83d3ab91860623caf5b6a7ed9e8cb83610fdd7d214`
- MD5：`8f0bcb83c9a38114b457bbb9138ccca9`
- 包名：`com.nailong.port3`　应用名：`奶龙端口`　versionName `3.7` / versionCode `1`　minSdk 26 / targetSdk 34
- 分析日期：2026-11-27/28　分析机：Windows + MSYS bash；Python 3.13（androguard 4.1.4 / pyaxmlparser / pyelftools 0.33 / capstone 5.0.7）

> 说明：本报告里所有数字都是**对文件字节的直接测量**，可用 `tools/` 下的脚本与第 9 节命令复现。子报告 `02-native-elf.md`（原生层）与 `03-dex-stub.md`（DEX/HTML 层）是本文的证据附件。文中 `work/` 指分析时的临时工作目录（解包产物、中间文件），不入库。

---

## 0. 结论速览

1. **这是一个"游戏账号上号器 + 性能调频 + 网络改造"三合一的付费卡密工具**，目标游戏是国内射击游戏《三角洲行动》`com.tencent.tmgp.codev`。
2. **它确实在偷/搬运别人的游戏登录凭证**：`plugon`、`nlg_guard` 会把游戏的 `files/itop_login.txt`、`files/jwt_token.txt`、`shared_prefs/itop.xml`、`shared_prefs/lastUserId.xml`（腾讯 iTOP 登录态 + JWT）连 `databases/`、`shared_prefs/` 整目录复制到 `/data/local/nl_cred2/`，并支持「一键切号」「打包 tar.gz 导出/导入」——这是账号租售/共享产业链的标准"上号器"实现。
3. **三层保护全部破解**：Virbox Protector 加固（外层）→ 自定义流密码（资产层，**已完全还原算法**）→ 双层自解压 shell（脚本层，**已全量解出 34 个脚本**）。
4. 资产加密极弱，是**按字节下标线性变化的 XOR 掩码**：
   `pt[i] = ct[i] XOR ((0x58 + 0x86 * i) & 0xFF)`
   40 个 `assets/` 文件全部由这一个式子解出，包括 `main.jar`、全部 shell、三份 HTML、两张 JPG。
5. 脚本层是"**base64(gzip(脚本)) 挂在文件最后一行**"的自解压壳，靠 tag + `cksum` 双校验，**且是嵌套两层**；解开后是完整中文注释的生产级 shell（清 iptables、切刷新率、存号、离线拦截……）。
6. **授权系统是纯客户端 MDB 校验**：卡密验证在 `auth.html`/`preview.html` 的 JS 里做完，签名为 `MD5("kami=..&markcode=..&t=..&<硬编码盐>")`，**盐 `0kDDHZD94t4pt6dn`、appid `85555` 明文写在页面里**，且接口是 **http://**（明文 HTTP）。通行证只是 `location.href="naillong://pass"`。
7. 原生层（子报告 02）：6 个 `.so` 全部是 **深思数盾 Virbox Protector** 产物（自定义 `PT_NOTE` 名 `"Virbox Protector"`），**导出符号全为 0**；`libcore.so` 内藏的真符号 blob 里有 `Java_app_greyshirts_firewall_proxy_CrashDumper_jniInstall`、`ProxyWorker_nativeStart/Stop/Probe`、`ProxyGlueJni` → 业务层内嵌了 **NetGuard（app.greyshirts.firewall）** 系的 VPN/代理胶水代码（`lib/` 放壳、真载荷以 `assets/l5d12baec_*.so` 形式放在 `assets/`）。
8. `assets/kqkticwjgzy.dat` 不是业务数据，**magic `SENS`**（`53 45 4e 53`）= 深思数盾的许可/敏感数据容器（816 B）。
9. **加密的真业务 DEX 就追加在 `classes.dex` 尾部**（子报告 03 的决定性发现，修正了"只能内存 dump、文件里没有"的早期判断）：`unpacked/classes.dex` 里合法 DEX 数据只到偏移 `0x413C`（16,700 B），其后 **9,129,370 B 是一整块 `56 42 50 44` = "VBPD" 容器**（熵 **8.0000**，全文件无第二处 `dex\n035` / `PK\x03\x04`）。这就是 Virbox 的加密载荷，由 native `l5d12baec_00(ctx)` 解密后在内存里 `DefineClass`。
10. **壳的加载链已完整还原**（见 §1.4）：manifest 里 `application android:name="v5d12baec.l5d12baec"`；壳读**自定义 meta-data `SUPP_NAME`** 拿到真 Application 类名 `com.nailong.port3.App`，按 ABI 从 `assets/` 挑 `l5d12baec_*.so` 复制到 `files/.ss/`、`System.load`、调 native、反射替换 Application、并把 `AssetManager`/`ResourcesManager`/`ContentProviders` 整体换掉。
11. **防护评估（动态实测修正版）**：manifest **没有 `android:debuggable`**、但 **`allowBackup="true"` + `usesCleartextTraffic="true"` + `extractNativeLibs="true"`**。**壳有完整反篡改链**（真机实测）：① 签名校验（读 v1 `META-INF/CERT.RSA`，失败崩 `0xdead1401`）；② 完整性校验（改 manifest / assets 图片 / 追加文件 均崩 `0xdead7001`）；③ 反模拟器（`0xdead2008`）；④ ptrace 双进程反调试（fork 监护进程 ptrace 主进程，外部调试器无法 attach）。**→ 重打包注入与无 root 动态被彻底堵死**；唯一突破口是 root 真机（见 §10.6）。
12. 结论性定性：**侵犯游戏账号（未授权访问他人账号）+ 破坏系统网络完整性 + 规避游戏反作弊资源下发**。见第 8 节。
13. **动态脱壳成功（2026-11-28，root 真机 KernelSU）**：壳解密后的 8 个真 DEX 会写盘到 `/data/data/com.nailong.port3/files/ss/vbp_real_<pid>_0..7.dex`（43MB / 23,890 类 / **190 个 `com.nailong.port3.*` 业务类**），已全部 dump（见 §10.6）。**第二层保护是 DEX 方法 VMP**：关键方法体被抽成 `m5d12baec.F5d12baec_XX(opcode, args)` native VM dispatch 桩，字符串常量被 `F5d12baec_11` native 加密——但类结构/方法签名/字段/`Kotlin Metadata` 注解仍明文，功能画像可完整还原。

---

## 1. 样本身份与静态结构

### 1.1 打包构成（153 个 zip 条目）

| 类别 | 数量 | 说明 |
|---|---|---|
| `assets/` | 44 + `nl_plat/platform.mtk_v2.sh` | 全部业务载荷（脚本/HTML/JPG/JAR/`.so`/`.dat`） |
| `lib/` | 2 | `arm64-v8a/libcore.so`、`armeabi-v7a/libcore.so` |
| `kotlin/` | 7 | Kotlin 内建元数据 |
| `META-INF/` | 5 | 签名 |
| `res/` | 90 | 资源 |
| 其它 | | `classes.dex` 9,146,070 / `resources.arsc` 410,236 / `AndroidManifest.xml` 8,064 / `DebugProbesKt.bin` |

### 1.2 清单（pyaxmlparser 解析）

组件：
- `MainActivity` = `com.nailong.port3.MainActivity`（Jetpack Compose UI 宿主）
- `Service` = `com.nailong.port3.port.PortService`（**前台服务**，`foregroundServiceType`，名字里就是 "port"）
- `androidx.compose.ui.tooling.PreviewActivity`（Compose 预览，成品包里未剥）
- `androidx.profileinstaller.ProfileInstallReceiver`
- `androidx.startup.InitializationProvider`（3 条 meta-data）

权限（12 条，全部为根权限辅助/规避检测服务）：

```
android.permission.FOREGROUND_SERVICE
android.permission.FOREGROUND_SERVICE_DATA_SYNC
android.permission.SYSTEM_ALERT_WINDOW          ← 悬浮窗（PiP/输出窗）
android.permission.PACKAGE_USAGE_STATS          ← 读使用情况，判前台应用
android.permission.QUERY_ALL_PACKAGES           ← 全量枚举已安装应用
android.permission.POST_NOTIFICATIONS
android.permission.MANAGE_EXTERNAL_STORAGE      ← 全盘文件（配合 /sdcard 路径）
android.permission.READ_EXTERNAL_STORAGE
android.permission.WRITE_EXTERNAL_STORAGE
android.permission.ACCESS_NETWORK_STATE
android.permission.INTERNET
com.nailong.port3.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION（自定义）
```

**没有** `REQUEST_INSTALL_PACKAGES`、没有 `READ_SMS`、没有 `RECORD_AUDIO`——它不是通用间谍软件，而是**面向单一游戏的账号与网络工具**。

### 1.3 `classes.dex` 只有 4 个类

| 类 | 角色 |
|---|---|
| `virbox.StubApp` | Virbox 入口 Application |
| `virbox.StubApp$activityLifecycleCallbacks` | 壳的 Activity 生命周期钩子 |
| `virbox.StubApp$activityLifecycleCallbacks$UIHijackingDetect` | **界面劫持检测**（反调试/反注入） |
| `virbox.StubApp$networkCallback` | 壳的网络回调 |
| `v5d12baec.l5d12baec`（+ `$jntm`、`$cxk`） | 壳的 native 装载器 |

9,146,070 B 的 DEX 里只有 235 条字符串 / 140 个方法，且**合法 DEX 数据只占前 16,700 B（`0x413C`），其余 9,129,370 B 全是 `VBPD` 加密容器**（§6.5）→ 真业务代码被完整加密，只能靠 native 在运行时解出来。

### 1.4 壳的加载链（已完整还原，子报告 03 §5）

```
Android 启动
 └─ Application = v5d12baec.l5d12baec  (manifest 的 android:name)
     └─ attachBaseContext(ctx)
         1) mkdir <filesDir>/.ss
         2) PackageManager.getApplicationInfo(metaData) → 读自定义键 "SUPP_NAME"
            → 真类名 "com.nailong.port3.App"
              （无 "." 时补包名；以 "." 开头时拼包名）
         3) 读 Build.CPU_ABI / Build.SUPPORTED_ABIS / ApplicationInfo.nativeLibraryDir
            → 从 assets 里挑 l5d12baec_a64|a32|x64|x86.so 中匹配的一个
         4) 探测 assets 里该 .so 是否存在；存在则按 1024 B 分块复制到
            <filesDir>/.ss/l5d12baec.so，每块 Arrays.equals 比对（防篡改/防截断）
         5) System.load(<filesDir>/.ss/l5d12baec.so)
         6) 调 native: I5d12baec_00(ctx)      ← 解密 VBPD、在内存 DefineClass
         7) 反射 Class.forName / ClassLoader.loadClass("com.nailong.port3.App")
            .newInstance() + getDeclaredMethod("attach", Context).invoke(...)
            → 用真 Application 顶替壳
         8) b() 反射抽走 LoadedApk.providers
         9) d() new AssetManager() + addAssetPath() + ensureStringBlocks()
            → 替换 ResourcesManager 的 mActiveResources / mAssets /
              mResourceReferences / mResourcesImpl（让真 App 拿到自己的资源）
        10) a() 反射 installContentProviders() 把 Provider 装回
        11) onCreate() 转发给真 Application
```

native 侧对本壳暴露的桥（字符串常量，见 §6.5）：

| 符号 | 作用 |
|---|---|
| `I5d12baec_00(Context)` | **解密 VBPD 并用内存 dex 定义类** |
| `I5d12baec_01` … `I5d12baec_06` | 辅助（IO/校验/ABI/dump 支撑） |
| `instance30`（字符串表 idx `0x109`） | 实例化/回调分发 |
| `...$jntm` | Activity 生命周期转发 |
| `...$cxk` | `ConnectivityManager$NetworkCallback.onCapabilitiesChanged` 转发 |

`StubApp$activityLifecycleCallbacks$UIHijackingDetect` 的真实行为：`onActivityResumed` 后 `Handler.postDelayed(..., 1000)` 检查该 Activity 是否 `isFinishing()/isDestroyed()`，**不在前台就 `Toast` 中英文各一句**（`应用已被切换至后台` / `App has been switched to background`）。它**不做拦截、不做退出**，纯粹是"别在后台挂着"的提示 → 反分析强度≈0。

壳层敏感常量用 **XOR `0x69`** 混淆（`.so` 名、ABI 表、`SUPP_NAME` 等）。全壳**没有任何 URL / IP**。

---

## 2. 三层保护链与破解路径（核心）

```
APK
 └─ classes.dex        → Virbox Protector 壳（StubApp + l5d12baec 装载器）      【层 1：加固】
 └─ lib/libcore.so     → Virbox 自带的 musl 静态运行时 + 自解密 loader
 └─ assets/l5d12baec_*.so → "ELF 形状容器"，SONAME = libapk_android_{a64,a32,x64,x86}.so
 └─ assets/*           → 自定义流密码 XOR 掩码                                  【层 2：加密】
      └─ *.sh           → base64(gzip(真脚本)) 挂末行 + tag/cksum，嵌套 2 层     【层 3：自解压】
```

### 2.1 层 2：资产流密码（已完全还原）

**观察 1**：`assets/` 下 40 个加密文件共享完全相同的 16 字节前缀

```
7b ff 4b 99 09 85 08 67 e5 21 f6 73 ce 09 df 5a
```

两个不同文件互相 XOR，**68% 的字节为 0** → 同一 keystream（流密码或固定 key 的 CTR），而不是 AES-CBC（CBC 首块不同会立刻全盘扩散）。

这 16 字节不是文件头。它之所以在每个 `.sh` 里都一样，是因为明文开头一样：所有脚本都以 `#!/system/bin/sh` 起头，明文相同则密文相同。反证很容易——`main.jar` 的前缀是 `08 95 67 ee ...`（解出 `PK\x03\x04`），`logo.jpg` 是 `a7 06 9b 0a ...`（解出 `FF D8 FF E0`），`auth.html` 是 `64 ff 20 a5 ...`（解出 `<!DOCTYPE html>`），三者互不相同。我最初把它当成"随机头"去跳过 16 字节，白试了一轮。

**观察 2**：绝大多数载荷是 shell 脚本，已知明文前缀 `#!/system/bin/sh`（正好 16 字节）。用它反推出 keystream 前 16 字节：

```
ct: 7b ff 4b 99 09 85 08 67 e5 21 f6 73 ce 09 df 5a
pt: 23 21 2f 73 79 73 74 65 6d 2f 62 69 6e 2f 73 68
k : 58 de 64 ea 70 f6 7c 02 88 0e 94 1a a0 26 ac 32
```

**观察 3**：这 16 个值是一条等差数列——

```
0x58, 0xDE, 0x64, 0xEA, 0x70, 0xF6, 0x7C, 0x02, 0x88, 0x0E, 0x94, 0x1A, 0xA0, 0x26, 0xAC, 0x32
差分全部 = 0x86 (mod 256)
```

于是完整算法确定（对任意长度成立，无密钥表、无分组、无 IV）：

```c
/* 加密与解密是同一个操作 */
for (size_t i = 0; i < len; i++)
    out[i] = in[i] ^ (uint8_t)(0x58 + 0x86 * i);
```

**验证**（三重独立证据）：
1. 解出的 34 个脚本全部是**中文注释完整、语法自洽**的生产脚本（如 `# ===== 存号器 =====`、`# 一键清空全部拦截规则`），不可能是巧合；
2. 解出的 `main.jar` 是合法 ZIP（`PK\x03\x04`），内含可解析的 `classes.dex`（`dex\n035`）；
3. 解出的 `logo.jpg` / `nailong.jpg` 都是合法 JPEG（`FF D8 FF E0 ... JFIF`）且能被系统缩略图正常渲染。

复现脚本：`tools/decrypt_assets.py`
完整明文输出：`work/dec_assets\`（40 个文件）

> 注意：`assets/l5d12baec_*.so` 四个文件 **不是** 这套加密，它们是明文 ELF（`7f 45 4c 46`），被 Virbox 处理的是其内部段。`assets/kqkticwjgzy.dat` 也不是（见 6.4）。

### 2.2 层 3：双层自解压 shell 壳

解密后的 `.sh` 仍然不是最终脚本，每份都是一个自解压壳：

```sh
#!/system/bin/sh
_cqtag=$(tail -n 2 "$0" | head -n 1)     # 倒数第二行 = tag
_cqpay=$(tail -n 1 "$0")                  # 最后一行   = payload
_cqchk=$(printf "$_cqpay" | cksum | cut -d" " -f1)
if [ "$_cqtag" != "0431622000003812" ] || [ "$_cqchk" != "715436453" ]; then exit 121; fi
tail -n 1 "$0" > "$tmp.p"                       # 取 payload
tr '._' '+/' < "$tmp.p" | base64 -d > "$tmp.g"  # 字母表换回标准 base64 并解码
gunzip -dc "$tmp.g" > "$tmp.s"                  # gzip 解压
sh "$tmp.s" "$@"                                # 执行
rm -f "$tmp.p" "$tmp.g" "$tmp.s"
exit $?
```

要点（对抗分析的设计意图很明显）：
- **字母表替换** `tr '._' '+/'`：标准 base64 的 `+` `/` 在 shell 里容易被转义/截断，作者换成了 `.` `_`，同时让 `base64 -d` 直接解不动、必须"先看壳才知道怎么解"。
- **tag + cksum 双校验**：改一个字节就 `exit 121`，防止分析者手工改脚本。
- **载荷即本文件最后一行**：不落额外资源文件，单文件自包含。
- **临时文件用完即删**：`/tmp/.cq$$.{p,g,s}`，并在注释里明说"壳在载荷父进程退出后立刻 rm -f，导致后台子进程打不开文件"（`offline_mode.sh` 的"混淆兼容版 v2"注释自曝）。
- **嵌套两层**：内层解出的脚本**还是同格式的壳**，需要再解一次。`init_setup.sh` / `nlg_clear` / `nl_clear_before.sh` / `offline_mode.sh` / `stop_offline.sh` 都是 2 层。

复现脚本：`tools/unpack_sh.py`（迭代解到无壳为止）
最终明文：`work/sh_payload\`（含 `nl_plat/platform.mtk_v2.sh`）

### 2.3 层 1：Virbox Protector

- 6 个 ELF 各有一条自定义 `PT_NOTE`：`namesz=0x14, type=0x65746f72 ("rote"), name="Virbox Protector\0"`。
- 大量节被统一改名 `.text`；`.dynsym` 塞满全零伪符号；存在 AX 权限的 `SHT_NOBITS .bss`（解密后代码的落地容器）；`init_array[0]` / `fini_array` 全部落在**密文区**（文件原样不可执行）。
- `assets/l5d12baec_*.so` 是"ELF 形状容器"：`e_entry` 只有一条 `b`；init/fini 目标落在零填充的 bss；x64 的 `init_array[0]=0x161930` 甚至在文件外 → 这就是它们必须放 `assets/`（而不是 `lib/`，否则 PackageManager 会去 dlopen）的原因。
- 每个 `.so` 里还埋了一份 **假 DEX 诱饵**：`dex\n035` 每文件恰好 1 处、316 B、四份逐字节相同，内容是 `com.fakeClass` / `fakeClass.java`（`file_size=0x13c`）。
- **真业务 DEX 不在 `assets/`，而是追加在 `classes.dex` 尾部**：magic `VBPD`（`56 42 50 44`），9,129,370 B，熵 8.0000（§6.5）。早期"文件里没有加密 DEX 可找"的判断由子报告 03 推翻——`.so` 里只有 316 B 的**假 DEX 诱饵**（`com.fakeClass`）在误导静态分析者往 `.so` 里找，真载荷一直摆在最显眼的地方。
- 细节（密文边界、熵图、花指令、明文 overlay、动态 dump 脚本）见 `02-native-elf.md`；壳的 Java 侧重构见 `03-dex-stub.md`。

---

## 3. 解密结果总表（40 个资产）

| 文件 | 密文 B | 解密后 | 层数 | 明文大小 | 功能 |
|---|---|---|---|---|---|
| `plugon` | 4,638 | shell | 0 | 4,638 | **存号器 v2**（对 `com.tencent.tmgp.codev` 专用） |
| `nlg_guard` | 5,551 | shell | 1 | 7,504 | **上号器核心** `nlg_shao`（跨设备账号保存/恢复） |
| `nlg_clear` | 6,287 | shell | 1 | 8,446 | 清空拦截规则（zygote 2 秒后重启版） |
| `init_setup.sh` | 6,801 | shell | 2 | 8,737 | **一键清空全部拦截规则**（5 秒后重启 zygote，附内核加固项改写） |
| `nl_clear_before.sh` | 6,497 | shell | 2 | 8,254 | 同上（无 zygote 重启/无内核项） |
| `offline_mode.sh` | 6,220 | shell | 2 | 5,628 | **离线模式**：对游戏 UID 的 17500 端口 7s 封 / 3s 放无限循环 |
| `stop_offline.sh` | 7,198 | shell | 2 | 5,202 | 停离线模式（杀进程 + 按 `-S` 原文回放删规则） |
| `plugoff` | 3,451 | shell | 1 | 1,075 | **撤除 zipguard 占位**（关掉"防加密下发"拦截） |
| `nl_hz_0..6.sh` | 2,771–2,775 | shell | 1 | 104 ×7 | 转发到 `scene_core/main.sh refresh set 0` 等 |
| `nl_hz_{r60,r90,r120,r144,r165,r185}.sh` | 3,227–3,231 | shell | 1 | 582–587 | **切刷新率**（按 `refresh.sh list` 反查 modeId） |
| `nl_hz_{powersave,balance,fast,performance,pedestal}.sh` | 291–2,995 | shell | 0/1 | 284–314 | 性能档位（powersave/balance/fast/performance/pedestal） |
| `nl_perf_{powersave,balance,fast,performance,pedestal}.sh` | 307–2,951 | shell | 0/1 | 286–307 | 同上（另一套命名，带 `2014 68634f4d` 标记） |
| `nl_unlock.sh` | 3,046 | shell | 1 | 385 | 全局解锁性能限制（`main.sh unlock`） |
| `nl_restore.sh` | 3,042 | shell | 1 | 381 | 恢复系统默认（`main.sh restore`） |
| `nl_plat/platform.mtk_v2.sh` | 5,482 | shell | 1 | 6,054 | **平台探测/GPU 抽象层**（高通 vs 天玑 vs MIUI） |
| `auth.html` | 11,942 | HTML | – | – | 卡密验证页（启动门） |
| `preview.html` | 114,576 | HTML | – | – | **主控制台** "Nailong Kernel" |
| `liquid_glass_mark.html` | 6,469 | HTML | – | – | 水印/叠加层 UI |
| `main.jar` | 3,633 | ZIP | – | 3,633 | libsu root 服务端（见 4.0） |
| `logo.jpg` / `nailong.jpg` | 81,602 / 166,090 | JPEG | – | – | 图标（奶龙形象） |
| `l5d12baec_{a64,a32,x64,x86}.so` | – | ELF | – | – | Virbox 载荷（**不加密**） |
| `kqkticwjgzy.dat` | 816 | `SENS` | – | – | 深思数盾许可/敏感数据容器 |

---

## 4. 功能域逐项

### 4.0 执行链：libsu root server

`main.jar`（解密后 3,633 B）里的 `classes.dex` 只有 6,652 B / 5 个类 / 62 个方法 / 138 条字符串，全部是：

```
com.topjohnwu.superuser.internal.RootServerMain        extends ContextWrapper
com.topjohnwu.superuser.internal.a                     （Binder proxy）
com.topjohnwu.superuser.internal.b                     （Binder）
com.topjohnwu.superuser.internal.c                     （interface）
com.topjohnwu.superuser.internal.d                     （extends Resources，覆写 getBoolean）
```

即 topjohnwu 的 **libsu** 的 `RootServerMain`——不是应用 UI、**不参与 dex 加载**，只做 root 常驻 IPC：

- `main()` 按参数分派 `"start"` / `"stop"` / `"daemon"`，其余回 `"Unknown action"`；
- `<clinit>` 反射缓存 `android.os.ServiceManager.getService` + `ContextWrapper.attachBaseContext`；
- 线程名前缀 `"libsu-"`，AIDL 接口 `com.topjohnwu.superuser.internal.IRootServiceManager`，错误串 `"Error in IPCMain"`、`"Failed to create package context as user: "`；
- 含 **LG 兼容分支**：`com.lge.systemservice.core.integrity.IntegrityManager` + `mSystem`（LG 设备上 `getSystemContext` 取不到时的兜底）。

作用：用 `app_process` 拉起一个以 shell/system uid 常驻的服务进程，App 通过 Binder 让它执行命令 → **所有 `assets/*.sh` 都是这么被 `su`/`sh` 拉起来的**。作者没有自写 su 逻辑，直接复用了 libsu。

### 4.1 上号器 / 存号器（最核心、也是危害最大的部分）

#### `nlg_guard`（`nlg_shao`，7,504 B 明文）

头部注释即自述：

```
#  nlg_shao  -  跨设备账号保存/恢复引擎 (上号器核心)
#
#  前端协议 (preview.html 已固定, 不可更改):
#    nlg_shao list              列出账号
#    nlg_shao save <名字>       保存当前账号
#    nlg_shao restore <名字>    切换账号
#    nlg_shao del <名字>        删除账号
#
#  返回关键字:
#    list    -> 每行 "名字|大小B|时间" 或 __EMPTY__
#    save    -> OK:SAVE:<名字>:<文件数> / NO_CRED / BAD_NAME / NO_GAME_DIR
#    restore -> OK:RESTORE:<名字>:<文件数> / NOT_FOUND / NO_GAME_DIR / NO_CRED
```

实现要点：
- `CRED_MAIN=/data/local/nl_cred`，`CRED_BAK=/data/local/tmp/.gamecred`（主目录不可写时降级）。
- `CRED_FILES="itop_login.txt jwt_token.txt login.txt"`——**腾讯 iTOP 登录票据 + JWT**。
- `scanGames()` 遍历 `/data/data/*`，按这三个文件的**最新修改时间排序**，取"主游戏"→ 自动识别当前在玩的游戏，无需配置包名。
- `stopGame()`：`am force-stop` + `pidof` 后 `kill -9`，确保换号时游戏不持有文件锁。
- `doSave()`：复制三个凭证文件 + **整个 `databases/` 和 `shared_prefs/` 目录** 到 `/data/local/nl_cred/<名字>/`，写 `info.txt`（`pkg=` / `name=` / `time=` / `dir=`），最后 `chmod -R 777`。
- `doRestore()`：先删目标侧残留凭证，再覆盖写入，`fixPerm()` 把 `files/ databases/ shared_prefs/` 递归 `chmod -R 777`，逐文件比对字节数输出 `备份xxB 实机xxB`。
- 名字校验：拒绝 `/ \ ' " |`、空格、`..`、长度 > 24（防目录穿越）。

#### `plugon`（存号器 v2，4,638 B，**无壳，明文**）

针对单一包名，专门打《三角洲行动》：

```sh
# ============================================================
存号器
# ============================================================
PKG="com.tencent.tmgp.codev"
ROOT_MAIN="/data/local/nl_cred2"
ROOT_BAK="/data/local/tmp/.nlcred2"
CRED_LIST="files/itop_login.txt files/jwt_token.txt shared_prefs/itop.xml shared_prefs/lastUserId.xml"
```

比 `nlg_guard` 更狠的几点：
- `gameDir()` 先 `/data/user/0/$PKG` 再 `/data/data/$PKG`（适配双开/多用户）。
- `unlockFile()` 调 **`chattr -i`** 解除文件的 immutable 属性（说明游戏会给凭证加 `+i` 防改）。
- `fixPerm()` **`chown 0:0` + `chmod 777`**——把游戏私有凭证改成 root 属主、全局可读写。
- `doRestore()` 里输出 `| 可上号`（"上号"= 用备份凭证登上别人的号）。
- `doPack()` / `doUnpack()`：`tar -C "$R" -czf "$R/$n.tar.gz" "$n"` —— **账号可以打成压缩包导出/导入**，这就是账号交易的交货格式。

> 结论：这两个脚本合起来 = **一条完整的游戏账号窃取 → 归档 → 打包 → 换号登录流水线**。它不需要联网上传，凭证落在本机 `/data/local/nl_cred*`，但 `pack` 出来的 `.tar.gz` 可任意转移（微信/网盘/群文件），且 `chmod 777` 让同机任何应用都能读。

### 4.2 性能调频（`nailong_scene_core`）

所有 `nl_hz_*` / `nl_perf_*` 都是薄壳，真正干活的是 `CORE=/data/media/0/nailong_scene_core`：

```sh
sh "$CORE/main.sh" apply <powersave|balance|fast|performance|pedestal> game
sh "$CORE/main.sh" unlock      # 解锁性能限制
sh "$CORE/main.sh" restore     # 回滚
sh "$CORE/lib/refresh.sh" list # 列出本机刷新率档位
sh "$CORE/lib/refresh.sh" set <modeId>
```

`assets/nl_plat/platform.mtk_v2.sh` 是这套 core 的**平台抽象层**（唯一随包下发的 core 组件），注释写明来源：

```
# nailong_scene_core / lib/platform.sh
# 平台探测与跨厂商 GPU 抽象层
# Portions derived from HoshinoScene-oss (MIT License,
#   Copyright (c) 2026 星野Scene)
# 探测逻辑参考 assets/kr-script/common/ 下的
#   qualcomm.sh / mtk_v2.sh / mtk_ppm.sh / miui_support.sh
```

能力（从代码直读）：
- 平台判定优先级：`/data/local/tmp/nlfix/sys0/chip_id` 前缀（`SM*/MSM*/APQ*/SDA*/QCM*/SDM*`→高通，`MT*`→联发科）> `soc0/family` > `soc0/machine` > `/dev/kgsl-3d0`。
- 天玑 GPU 三套写法：`/data/local/tmp/nlfix/gpufreqv2/limit_table`（新）、`/proc/gpufreq/gpufreq_opp_freq`（旧 PPM）、`/sys/kernel/debug/gpufreq/opp_table`（dump）。
- 高通走 `apply_gpu`（kgsl）。
- 刷新率切换走 `refresh.sh list|set <modeId>`，`preview.html` 侧先用 `NL.runSceneCmd("refresh list")` 反查真实 modeId 再下发（"不再写死 id"）。

> 这套 `main.sh` / `lib/*.sh` **不在 APK 里**（`assets/` 只有 `nl_plat/platform.mtk_v2.sh` 一个文件），说明 core 由隐藏 DEX 在运行时从网络下载或内嵌生成。这也是"静态只看到一部分"的原因。

### 4.3 离线模式（`offline_mode.sh`）

```sh
PKG="com.tencent.tmgp.codev"
PORT="17500"
# uid 四路降级获取：pm list packages -U → cmd package → dumpsys package → ps -A
block()   { iptables -A OUTPUT -m owner --uid-owner "$_u" -p tcp --dport 17500 -j DROP
            iptables -A OUTPUT -m owner --uid-owner "$_u" -p udp --dport 17500 -j DROP; }
unblock() { 按 -S 原文回放 -D 删除 }
while true; do block; sleep 7; unblock; sleep 3; done
```

- **只封游戏的 UDP/TCP 17500 出站**（`-m owner --uid-owner`，按 UID 精确命中，不影响系统其它流量）——这是《三角洲行动》的游戏端口。
- **7 秒封 / 3 秒放** 的无限循环，模拟"网络抖动/掉线"，用于把玩家从在线对局中踢成离线/单机状态（配合游戏自身的重连/离线判定），属典型"卡房/掉线/离线刷"手法。
- 工程细节很硬：单实例锁（`/data/local/tmp/nl_offline.lock` + `pid` 文件 + 抢 `mkdir` 锁）、`trap cleanup INT TERM`、`trap '' HUP`、自我后台化（`setsid`，并把自身复制到 `/data/local/tmp/nl_offline_self.sh` 以防壳删掉临时明文）、规则写入后立刻回读校验（`RULE_COUNT_FIRST`，为 0 时打印 `IPT_ERR` / `IPT_WHICH` 便于排障）。
- 日志：`/storage/emulated/0/Android/data/com.nailong.port3/files/nl_debug.txt`，PID 文件 `.../files/nl_offline.pid`。

`stop_offline.sh` 是它的对手方：先杀所有 `nl_offline_self.sh` / `offline_mode.sh` 进程，再**按 `iptables -S` 原文回放删除**（注释专门解释"`-S` 会插入 `-m tcp`/`-m udp`，不能手写参数"），并明确"**绝不碰 `WSFG_*` 在线链**"——说明设备上可能还有别的工具（WSFG）留的链，作者知道要避开。

### 4.4 清空拦截规则（`init_setup.sh` / `nlg_clear` / `nl_clear_before.sh`）

标题就是功能：

```
# 一键清空全部拦截规则
# 覆盖：iptables / ip6tables / ipset / hosts / ip rule 残留
# 原则：清规则不删系统链，避免断网/系统异常
# 用法：su -c 'sh /data/local/tmp/一键清空全部拦截.sh'
```

流程（11 步，全部有日志到 `/data/local/tmp/clear_block.log`）：
1. `iptables-save` / `ip6tables-save` 存快照到 `/data/local/tmp/before_clear_v{4,6}.rules`。
2. 白名单系统链（`bw_*` / `fw_*` / `oem_*` / `st_*` / `tc_*` / `tetherctrl_*`），**第三方自定义链整链 `-F` + `-X` 删除**（filter/nat/mangle/raw/security 五表 × 3 轮）。
3. 系统链只 `-F` 清内容、不删链。
4. 把 `-A` 规则逐条转成 `-D` 回放删除。
5. 所有链默认策略改 `ACCEPT`（含 nat/mangle/raw）。
6. `ipset flush` 全部集合。
7. `/etc/hosts` 删 `0.0.0.0` / `127.0.0.1` 行、删带 `WSFG_BLOCK` / `# BLOCK` 标记的行；必要时 `mount -o rw,remount /`；同时清 `/data/local/tmp/hosts`、`/data/data/*/files/hosts`、`/sdcard/hosts`。
8. `ndc resolver flushdefaultif` / `flushnet` + `ip route flush cache` 刷 DNS。
9. `tc qdisc del dev wlan0|rmnet0|rmnet_data0 root|ingress` 清限速。
10. 结果核验：剩余 `-A` 条数、剩余 `-N` 链数、剩余 `DROP/REJECT` 条数。
11. `--hard` 时才连系统链一起删（提示会断网）。

**`init_setup.sh` 独有的尾巴（其余两份没有）——这一段是本报告里最值得单列的风险点**：

```sh
echo 0 > /proc/sys/kernel/kptr_restrict     # 内核指针不再隐藏
echo 0 > /proc/sys/kernel/dmesg_restrict    # dmesg 对普通用户开放
echo 0 > /proc/sys/fs/suid_dumpable
echo 0 > /proc/sys/kernel/core_pattern      # core dump 路径清空
restorecon /dev/__properties__/u:object_r:adbd_config_prop:s0
restorecon /dev/__properties__/u:object_r:shell_prop:s0   # 修复被改过的 prop 上下文
echo "Cleanup done. Restarting zygote in 5 seconds..."
(sleep 5; setprop ctl.restart zygote) >/dev/null 2>&1 &
```

即：**在"清网络规则"的同时顺手把内核信息暴露面打开（kptr/dmesg）**，并用 `restorecon` 把可能被篡改过的 `adbd_config_prop` / `shell_prop` 恢复成正常 SELinux 上下文（洗掉痕迹、让 adb 属性重生效），最后重启 zygote 让所有应用重新加载。这三件事和"清 iptables"没有技术上的必然关系，属于顺带做的加固削弱 + 痕迹清理。

三份脚本的差异（`diff` 实测）：

| 脚本 | 内核加固项 | zygote 重启 | 备份提示 |
|---|---|---|---|
| `init_setup.sh`（2 层壳） | **有**（kptr/dmesg/suid_dumpable/core_pattern + 2× restorecon） | 5 秒后 | 有 |
| `nlg_clear`（1 层壳） | 无 | 2 秒后 | 无 |
| `nl_clear_before.sh`（2 层壳） | 无 | 无 | 有 |

### 4.5 zipguard 占位（`plugoff`）

```
# 关闭防加密下发 - 撤除全部占位
NAMES="mrpcsZ_mp.data.inner
mrpcs-sp-gr.data.inner
mrpcs-sp-gr.data
mrpcsZ_gp.data.inner
mrpcsZ_gp.data
mrpcsZ_mp.data"
ROOTS="/data/user/0/com.tencent.tmgp.codev/files"
PIDF="/data/local/tmp/nl_zipguard_plug.pid"
MARK=".nl_plug_mark"
```

- `plugoff` 做的事是"**撤除**"：杀掉 `nl_zipguard_plug` 常驻进程，然后只在带 `.nl_plug_mark` 标记的目录上动手（`chmod 755` → 删标记 → 清空 → `rmdir`），且注释强调"不带标记的一个不动"。
- 反推 `plugon` 侧（真实文件名 `plugon` 已被"存号器 v2"占用，zipguard 的植入逻辑在隐藏 DEX 里）的行为：在游戏 `files/` 下**按游戏自己的加密资源包文件名创建空目录占位**（`mrpcsZ_mp.data.inner` 等 6 个），让游戏的"防加密下发"（反作弊资源包更新）写不进去 → **阻断反作弊特征库更新**。
- 这些名字（`mrpcs*`）对应《三角洲行动》的资源/加密数据包；`.nl_plug_mark` 是作者自己的幂等标记，保证只撤自己建的东西。

---

## 5. 授权与网络面

### 5.1 卡密协议（`auth.html` 与 `preview.html` 各自实现一份，参数一致）

```js
var t = "85555",                 // appid
    e = "0kDDHZD94t4pt6dn",      // 签名盐（硬编码在页面里）
    n = "http://wy.llua.cn/api/?id=kmlogon";   // 卡密登录接口（明文 HTTP）

// 设备标记：14 位随机串，存 localStorage["nl_markcode"]（不是真实设备指纹）
// 签名：MD5("kami=" + 卡密 + "&markcode=" + 标记 + "&t=" + 秒级时间戳 + "&" + 盐)
// 请求：GET n + "&app=85555&kami=<卡密>&markcode=<标记>&t=<ts>&sign=<md5>"
// 成功：code == 200 → localStorage["nl_kami"]=卡密 → location.href = "naillong://pass"
// 失败：提示 e.msg（"卡密无效或已过期" 等）
// 购买：https://luoyefk.com/shop/nailongdk （经 JS 桥 window.NL.openUrl 打开）
// 署名：@nailongWa
```

另一处接口：`http://wy.llua.cn/api/?id=notice`（公告/云端规则，10 s 超时，`cache: "no-store"`）。

安全评价（全部为可复现的事实）：
- **接口是 HTTP**：卡密、设备标记、签名全部明文过网，可被中间人读取/篡改/重放。
- **盐与算法在客户端**：任何人都能离线构造 `sign`，服务端无法区分"真人"与"脚本"。
- **验证结果是客户端跳转**：`naillong://pass` 只是让 App 认为通过了；`localStorage["nl_auth_ok"]` 在进入时被**主动删除**（`localStorage.removeItem("nl_auth_ok")`），说明存在过"本地标记放行"的历史，作者后来才改成必须连服务端。
- `markcode` 是随机字符串而非设备指纹 → 一个卡密可无限台设备共用（除非服务端限制 IP/时间）。
- 顺带：`wy.llua.cn` 是一个第三方卡密/发卡平台的 API 域名（`?id=kmlogon`、`?id=notice` 是该平台的接口风格），`luoyefk.com` 是发卡店铺。**App 本身不持有作者服务器，卖卡与验证都托管在第三方平台上。**

### 5.2 WebView 桥（`window.NL`）——真正的控制面

`preview.html`（标题 `Nailong Kernel`）通过注入对象 `window.NL` 调原生：

| 桥方法 | 作用 |
|---|---|
| `NL.runExtScript(name)` | 以 root 执行 `assets/<name>` 脚本（`nl_hz_*.sh` / `nl_perf_*.sh` / `nl_unlock.sh` / `nl_restore.sh`） |
| `NL.runSceneCmd(cmd)` | 执行 scene core 命令（`refresh list`、`refresh set <id>`、`apply <mode> game`） |
| `NL.launchApp(pkg)` | 启动指定包（游戏列表项点击） |
| `NL.nlSetOffline("1"/"0")` | 开/关离线模式（对应 4.3） |
| `NL.setMark("1"/"0")` | 开/关水印（`liquid_glass_mark.html`） |
| `NL.showPip("1")` / `NL.hidePip()` | 悬浮窗（画中画）显示/隐藏 |
| `NL.openUrl(url)` | 用系统浏览器打开外链（发卡站） |

页面结构（HTML 直读）：`卡密与应用` / `日志报告` / `我的账户` / `ROOT 模式` / `大厅点击我开启规则` / `尚未选择应用` / 数据来源三档：`本地记录` / `本地记录+系统` / `系统实时`。
`setConn()` 的文案逻辑包含 `"云端规则下发中…"`、`"云端规则下发失败，请重试"`、`"请先启动规则"` → **"规则"是云端下发的一等概念**，具体规则内容由隐藏 DEX 处理（静态不可见）。

`liquid_glass_mark.html`：水印/叠加层（"奶龙"标识 + 液体玻璃视觉效果），配合 `NL.setMark` 用于在游戏画面上盖自己的品牌水印（说明这套东西会被录屏传播）。

### 5.3 网络面小结

| 目标 | 用途 | 证据 |
|---|---|---|
| `http://wy.llua.cn/api/?id=kmlogon` | 卡密登录验证 | `assets/auth.html`、`assets/preview.html`（解密后） |
| `http://wy.llua.cn/api/?id=notice` | 公告 + 云端规则 | `preview.html` |
| `https://luoyefk.com/shop/nailongdk` | 卡密购买（发卡站） | `auth.html` `nlBuy()` |
| `naillong://pass` | 授权通过的内部 scheme | `auth.html` `w()` |

除上述外，**全部 shell 脚本里没有任何 URL / 域名 / IP**（对 `sh_payload/` 全量正则 `https?://` 为空）。也就是说这个 App 的"联网"只发生在卡密/公告/云端规则三处，其余全部是本机 root 操作。

---

## 6. 原生层（详见 `02-native-elf.md`）

### 6.1 文件与哈希

| 文件 | 大小 | SHA-256 |
|---|---|---|
| `lib\arm64-v8a\libcore.so` | 1,886,704 | `e98b372f12187ec5ca79556bc73511fa997ada68eb4dba79fe824ba07a1842c6` |
| `lib\armeabi-v7a\libcore.so` | 1,501,128 | `0845d7b473c8e04e043680f5884975888365d16615f2fa6e92f5aefc6de698f9` |
| `assets\l5d12baec_a64.so` | 2,274,992 | `94e628be672c188a5d75d239ae3a2a80055aa7f6a4ec31264f46fde95a799789` |
| `assets\l5d12baec_a32.so` | 1,889,380 | `97dc94951adbf07fadb5b45ba710d6994650d02335e2f9f1b4d2f3cbb5671c75` |
| `assets\l5d12baec_x64.so` | 1,203,096 | `67be53dfce6f1de99118ab415d3217b6933e9804eecfc548eb307bbeeb2e8de7` |
| `assets\l5d12baec_x86.so` | 1,230,728 | `cffd105156fe91c38c1372c8fc0fa8ae04443bad98170e5a5fede4ec895e7d61` |

### 6.2 关键字符串/blob

`libcore_a64` 偏移 `0xade40–0xae400` 的字符串 blob 中保留了未加密的真名：

```
Java_app_greyshirts_firewall_proxy_CrashDumper_jniInstall
ProxyWorker_nativeStart / nativeStop / nativeProbe ...
_ZN12ProxyGlueJni...
_ZTV12ProxyGlueJni
```

→ 业务 native 层是 **NetGuard（`app.greyshirts.firewall`）** 的 VPN + TCP/UDP 代理 + DNS 阻断胶水，JNI 通过运行时 `RegisterNatives` 注册（全文件 ASCII/UTF-16 搜 `RegisterNatives` 零命中，`JNIEnv` 第 215 项调用）。

这与"端口"的产品定位完全吻合：**本地 VPN 接管游戏流量做代理/阻断**，`offline_mode.sh` 只是它的一条 iptables 快捷通道。

### 6.3 静态/动态可行性

- `libcore.so`（壳本体，含 musl 静态运行时 + overlay 明文）：**可静态看壳行为**（a64 overlay `0x11e922–0x1cc9f0` ≈ 960 KB 含加固前节名表与明文 AArch64；a32 `.text` 0x7ac00 长 339,392 B 明文）。
- `l5d12baec_*.so`（真载荷）：**单一大密文块**（a64 1,925,120 B、a32 1,556,480 B、x64 692,224 B、x86 774,144 B，熵 ≈7.99，XOR 周期 1–4096 无凹陷 → 分组/流密码），`init_array`/`fini_array` 全在密文内 → 静态反编译等于破 VMP，**不做**。
- **真 DEX 只能内存 dump**：`02-native-elf.md` §7.3 给了完整 Frida 脚本（spawn 注入 → hook `dlsym`/`mprotect`（`PROT_EXEC && len>0x1000` 即 dump）→ 8 s 后 `Memory.scanSync('dex\n035\0')` 按 DEX `file_size` 抠出）+ 反检测绕过表（`TracerPid`、`LD_*`、`dl_iterate_phdr`、`sigaction`）。

### 6.4 `kqkticwjgzy.dat`

```
53 45 4e 53 00 00 00 00 ...        magic = "SENS"
816 B, 234 个不同字节, 熵 7.195
```

`SENS` 是深思数盾（Virbox）的敏感数据/许可容器格式，不是业务配置，也不吃第 2 节那套 XOR。**结论：它是 Virbox 的授权/敏感数据文件，与业务逻辑无关。**

### 6.5 VBPD 容器（真业务 DEX 的密文，实测）

位置：`unpacked/classes.dex` 偏移 `0x413C` 起，长 **9,129,370 B**（文件总长 9,146,070，即 `0x413C + 9,129,370 = 9,146,070` 严丝合缝）。

实测头部（`xxd`）：

```
0000  56 42 50 44 88 59 00 00 01 00 00 00 01 00 00 00   VBPD  .0x5988=22920  1  1
0010  00 00 00 00 01 00 00 00 00 00 00 00 00 00 00 00   0  1  0  0
0020  01 00 00 00 01 00 00 00 08 00 00 00 da 32 2e 00   1  1  8  3,027,674
0030  8b f0 19 01 09 ce 3f 00 a4 ae 91 02 63 4c 1d 00   18,477,195 4,181,513 43,101,860 1,920,099
0040  cc 72 1e 00 02 7c 4c 55 ab d5 40 76 ...           1,995,468  ← 0x44 起为密文
```

解读（标注"推测"者为结构性推断，不是解密结果）：

| 偏移 | 值 | 含义 |
|---|---|---|
| `0x00` | `"VBPD"` | magic（Virbox Protector Data 的可能展开，未证实） |
| `0x04` | 22,920 | 头部/元数据块大小（与 `0x44` 起密文的划分不一致，说明此块也可能被加密） |
| `0x08–0x28` | `1,1,0,1,0,0,1,1,8` | 版本/能力/分段标志表 |
| `0x2C–0x40` | `3,027,674 / 18,477,195 / 4,181,513 / 43,101,860 / 1,920,099 / 1,995,468` | 6 个 uint32，量级像**分段原长/偏移/校验**；其中 18,477,195 > 文件长度，只能是**解密后的长度或哈希类数值** |
| `0x44…` | 高熵 | 加密载荷 |

**静态破解结论：不可行。**
- 全段熵 **8.0000**（精确到 4 位仍是 8.0000）——完美均匀直方图，说明密文被"白化"过（加密前压缩或加密即白化），不存在可利用的统计结构；
- 文件内该区间**零处** `dex\n035`、零处 `PK\x03\x04`；
- 不吃第 2 节那套线性 XOR（用 `0x58+0x86i` 解出来的仍是随机字节），也不吃 `SENS`/`VBPD` 以外的任何已知常量；
- 密文只能由 `libcore.so`/`l5d12baec_*.so` 内的 Virbox VM 在运行时用 `I5d12baec_00` 解出，**破它等于破 VMP**。

**动态路线（推荐，且本样本比一般 Virbox 目标容易得多）：**

1. **不用 root**：壳无签名校验 → 用 apktool 反编译后往 `MainActivity`/`StubApp` 里注入 `frida-gadget`（`System.loadLibrary("gadget")`），重签名安装即可；`extractNativeLibs=true` 让 gadget so 能直接放 `lib/`。
2. **有 root**：`frida-server` + spawn。
3. Hook 点（按优先级）：
   - `Java_com_...`/`I5d12baec_00` 的返回值 —— 返回的是已定义好类的 `DexFile`/`ClassLoader`；
   - `art::DexFile::DexFile` 或 `DefineClass`；
   - 更简单：`Java.perform` 后 `Process.enumerateRanges('r-x')` + `Memory.scanSync('dex\n035\0')`，按 DEX 头的 `file_size`（偏移 `0x20`）整块读出来，直接落盘 → 得到完整真 DEX（`02-native-elf.md` §7.3 已有可直接用的脚本）。
4. 反检测清单（实测，需一并绕）：`TracerPid`（`/proc/self/status`）、`LD_PRELOAD`、`ltrace`/`strace` 痕迹、`dl_iterate_phdr` 找 `frida-agent`、`sigaction` 被改。**壳 DEX 层没有这些，只有 native 层有**，所以先把 shell 层（Java/Frida）打开就能看到大量行为。

---

## 7. IOC / 取证路径

### 7.1 网络

```
wy.llua.cn                                   # 卡密/公告 API（http）
  http://wy.llua.cn/api/?id=kmlogon
  http://wy.llua.cn/api/?id=notice
luoyefk.com                                  # 发卡/购买（https）
  https://luoyefk.com/shop/nailongdk
naillong://pass                              # 内部授权通过 scheme
```

### 7.2 文件系统（设备侧）

| 路径 | 含义 |
|---|---|
| `/data/local/nl_cred2/`（主）`/data/local/tmp/.nlcred2/`（备） | **存号器 v2 的凭证库**（`plugon`） |
| `/data/local/nl_cred/`（主）`/data/local/tmp/.gamecred/`（备） | **上号器凭证库**（`nlg_guard`），子目录名 = 用户起的账号名 |
| `<凭证库>/<名字>/info.txt` | `pkg=` / `name=` / `time=` / `dir=` |
| `<凭证库>/<名字>.tar.gz` | 可导出的账号包（`doPack`） |
| `/data/local/tmp/.nlcred2` | 备份根 |
| `/data/local/tmp/nl_zipguard_plug.pid` + `<游戏files>/**/.nl_plug_mark` | zipguard 占位机制 |
| `/data/local/tmp/nl_offline_self.sh`、`/data/local/tmp/nl_offline.lock/pid` | 离线模式守护 |
| `/data/local/tmp/clear_block.log`、`before_clear_v4.rules`、`before_clear_v6.rules` | 清规则日志与快照 |
| `/data/local/tmp/nlfix/`（`sys0/chip_id`、`gpufreqv2/limit_table`） | scene core 平台探测/GPU 写入点 |
| `/data/media/0/nailong_scene_core/`（= `/sdcard/nailong_scene_core`） | 性能 core（`main.sh`、`lib/refresh.sh`…） |
| `/sdcard/nl_hz.log` | 调频日志 |
| `/storage/emulated/0/Android/data/com.nailong.port3/files/nl_debug.txt`、`nl_offline.pid` | App 调试日志/离线模式 PID |
| `/sdcard/Android/data/com.nailong.port3/…` | 外部数据目录（`MANAGE_EXTERNAL_STORAGE`） |

### 7.3 主机侧（分析产物）

```
work/
  target.apk                 # 工作副本
  unpacked\                  # 全量解包
  decrypt_assets.py          # 层 2 解密器（核心）
  unpack_sh.py               # 层 3 解壳器（迭代）
  dec_assets\               # 40 个解密后资产
  sh_payload\               # 34 个最终 shell 明文（含 nl_plat\）
  work_jar\classes.dex       # main.jar 内 libsu dex
  reports\01-master-report.md（本文） / 02-native-elf.md / 03-dex-stub.md
```

### 7.4 行为特征（可做检测规则）

- shell 首行 `#!/system/bin/sh` 后紧跟 `_cq` 前缀随机变量 + `printf '\163\150'` 八进制串；
- 文件最后一行是超长 base64（只含 `[A-Za-z0-9._]`），倒数第二行是 12–16 位数字 tag；
- `iptables -A OUTPUT -m owner --uid-owner <uid> -p tcp --dport 17500 -j DROP` 的 7s/3s 循环；
- `/data/local/nl_cred`、`nl_cred2`、`.nl_plug_mark`、`nl_offline_self.sh` 等路径名。
- **壳的退出码自保护**（解密后脚本里实测）：`121` 校验和/tag 不符、`131` 检测到 `TracerPid` 非 0、`132` `set -x`（xtrace）被打开、`133` 存在 `LD_PRELOAD` → 可直接用作"是否被调试/被 hook"的检测信号。
- 指纹/上报字段（`preview.html`）：`devAbi`、`devAndroid`、`devBrand`、`devMark`、`devMem`、`devModel`、`devOs`、`devRoot`、`devSdk`、`devScreen`。

---

## 8. 风险与定性

| 维度 | 结论 | 依据 |
|---|---|---|
| 侵犯账号 | **是**。读取、复制、归档、打包、回填他人游戏登录凭证（iTOP + JWT），并 `chown 0:0 chmod 777` 解除保护 | `plugon` `doSave/doRestore/doPack`、`nlg_guard` 全流程 |
| 系统完整性 | **是**。清空全部 iptables/ip6tables/ipset/hosts/tc 规则、改默认策略为 ACCEPT、必要时 `mount -o rw,remount /`、`setprop ctl.restart zygote` | `init_setup.sh` 1–11 步 |
| 加固削弱 | **是**。`kptr_restrict=0`、`dmesg_restrict=0`、`core_pattern` 清空、`restorecon` 洗 SELinux 上下文 | `init_setup.sh` 尾部独有 |
| 反作弊规避 | **是**。按游戏加密资源包名建占位目录（`mrpcs*.data(.inner)`）阻断"防加密下发" | `plugoff` + `.nl_plug_mark` |
| 网络操控 | **是**。本地 VPN/代理（NetGuard 系）+ 按 UID/端口精确 DROP 的 7s/3s 抖动 | 6.2 符号、`offline_mode.sh` |
| 版权 | **疑似**。`nailong_scene_core` 自述 derived from `HoshinoScene-oss (MIT)`；NetGuard 为 GPLv3，若整链静态并入而未开源则违反 GPL | `nl_plat/platform.mtk_v2.sh` 注释、NetGuard 符号 |
| 商业模型 | 卡密制付费工具，验证/发卡托管第三方平台（`wy.llua.cn` / `luoyefk.com`），客户端可绕过 | 5.1 |
| 数据泄露面 | **`allowBackup="true"`** + `MANAGE_EXTERNAL_STORAGE` + 凭证落 `/data/local/nl_cred*` 且 `chmod 777` → 备份/同机任意应用即可拖走全部他人账号 | manifest、`plugon` `fixPerm()` |
| 传输安全 | **`usesCleartextTraffic="true"`**、两个接口都是 `http://`、无 TLS、无 pinning → 卡密与机器码明文过网 | manifest、`auth.html`/`preview.html` |
| 自身防护 | **有签名校验（`0xdead1401`）、有完整性校验（`0xdead7001`，改/增任何文件即崩）、有 ptrace 双进程反调试（crash_dump 报 `already traced`）、有反模拟器（`0xdead2008`）**；`03-dex-stub.md` 的"无签名校验"结论已被动态实测推翻 | §10.5 动态防护实测 |

一句话：**不是"性能优化工具"，而是一套面向《三角洲行动》的账号窃取/换号 + 反作弊资源阻断 + 网络抖动 + 系统规则清除的成套工具，外加一个来源可疑的开源调频内核。**

---

## 9. 复现步骤

```bash
# 0) 工作目录
cd /e/nd/work

# 1) 解包（无 unzip/7z 环境，用 python）
"/c/Users/admin/AppData/Local/Python/pythoncore-3.13-64/python.exe" -c "
import zipfile; zipfile.ZipFile('target.apk').extractall('unpacked')"

# 2) 层 2：资产流密码
"/c/Users/admin/AppData/Local/Python/pythoncore-3.13-64/python.exe" decrypt_assets.py unpacked/assets dec_assets

# 3) 层 3：迭代解自解压 shell
"/c/Users/admin/AppData/Local/Python/pythoncore-3.13-64/python.exe" - <<'PY'
import os,sys; sys.path.insert(0,'.')
from unpack_sh import unpack
for n in sorted(os.listdir('dec_assets')):
    p=os.path.join('dec_assets',n)
    try: t=open(p,encoding='utf-8').read()
    except: continue
    if not t.startswith('#!'): continue
    cur=t.encode()
    for _ in range(6):
        r=unpack(cur.decode('utf-8','replace'))
        if r is None: break
        cur=r
    os.makedirs('sh_payload',exist_ok=True)
    open(os.path.join('sh_payload',n),'wb').write(cur)
PY

# 4) 子目录资产（nl_plat）
"/c/Users/admin/AppData/Local/Python/pythoncore-3.13-64/python.exe" -c "
import sys; sys.path.insert(0,'.')
from decrypt_assets import dec; from unpack_sh import unpack
d=dec(open('unpacked/assets/nl_plat/platform.mtk_v2.sh','rb').read())
open('sh_payload/nl_plat/platform.mtk_v2.sh','wb').write(unpack(d.decode()) or d)"

# 5) main.jar
"/c/Users/admin/AppData/Local/Python/pythoncore-3.13-64/python.exe" -c "
import zipfile; zipfile.ZipFile('dec_assets/main.jar').extractall('work_jar')"

# 6) 单文件解密/解壳验证（任意一个）
"/c/Users/admin/AppData/Local/Python/pythoncore-3.13-64/python.exe" -c "
import sys; sys.path.insert(0,'.')
from decrypt_assets import dec
b=open('unpacked/assets/plugon','rb').read()
print(dec(b)[:200].decode('utf-8','replace'))"
```

---

## 10. 附录

### 10.1 关键文件哈希

```
target.apk          18,595,895  sha256 5414473391c9fa8765ebec83d3ab91860623caf5b6a7ed9e8cb83610fdd7d214
                                md5    8f0bcb83c9a38114b457bbb9138ccca9
classes.dex          9,146,070  sha256 06d4bda92ae61f15156cdf16872dfb3e...
assets/main.jar          3,633  sha256 5bbd9d9ba1796640aead1c76298f5578...
work_jar/classes.dex     6,652  com.topjohnwu.superuser.internal.*
```

### 10.2 三个"壳"的对照

| 层 | 算法 | 强度 | 破解成本 |
|---|---|---|---|
| 资产层 | `ct[i]=pt[i]^((0x58+0x86i)&0xFF)` | **极弱**（线性掩码，已知明文即可推导） | 分钟级，已完全还原 |
| 脚本层 | base64(自定义字母表) + gzip + tag+cksum，嵌 2 层 | **弱**（算法完全写在壳里） | 分钟级，已全量解出 |
| 原生层 | Virbox Protector（VBPD 容器熵 8.0 + VMP 段加密 + 符号搬运 + 假 DEX 诱饵 + `SENS` 许可） | **强** | 静态不可行；动态**需 root**（完整性校验堵死重打包注入，ptrace 反调试堵死外部 attach） |

**教训**：这个样本把 90% 的防护预算花在 Virbox 上，却把 100% 的业务逻辑（账号搬运、root 脚本、网络规则）放在了一个"已知明文就能破的线性 XOR"后面。**加固位置选错，等于没加固。**

### 10.3 manifest 关键属性（实测）

```
<application
    android:name="v5d12baec.l5d12baec"      ← 壳 Application
    android:label="@7F090001"                ← 奶龙端口
    android:icon="@7F080000"  roundIcon="@7F080001"
    android:allowBackup="true"               ← 可备份（凭证可被 adb backup 拖走）
    android:supportsRtl="true"
    android:extractNativeLibs="true"         ← so 解压到 lib 目录（便于替换注入）
    android:usesCleartextTraffic="true"      ← 允许明文 HTTP（配合 http:// 接口）
    android:theme="@7F0A0008" />
（无 android:debuggable —— 即不可调试）
```

另有自定义 meta-data **`SUPP_NAME`** = 真 Application 类名（壳读它来决定顶替谁），这是识别 Virbox 加固的一个稳定特征。

### 10.4 子报告索引

| 文件 | 内容 |
|---|---|
| `reports/01-master-report.md` | 本文：全局结论、四层保护破解、功能域、授权面、动态脱壳、风险定性 |
| `reports/02-native-elf.md`（850 行） | 6 个 ELF 的节/符号/熵/密文边界/花指令/明文 overlay/Virbox 指纹、Frida dump 脚本、反检测绕过表 |
| `reports/03-dex-stub.md`（551 行） | 壳 DEX 的 4 类 140 方法逐条反汇编、加载链、`SUPP_NAME`、VBPD 容器、HTML/JS 全表（接口/桥/文案/返回码/指纹字段） |
| `reports/04-vbpd-crypto.md` | VBPD 容器与 l5d 密文的 7 策略密码分析（证明静态不可行） |
| `reports/05-libcore-disasm.md` | libcore 明文区 capstone 反汇编、17 类搜索零命中、解密器定位失败证据 |
| `reports/06-real-dex.md` | **8 个解密真 DEX 的 190 个业务类 smali 反汇编 + 字符串 + 脚本映射**（动态脱壳成果） |

### 10.5 动态防护实测（真机，2026-11-28）

对 `target.apk` 做受控改包（均保留原 v1 META-INF 签名 + 追加 v2 新证书块），装真机测启动：

| 变体 | 改动 | 结果 |
|---|---|---|
| `keep_v1_add_v2` | 153 文件内容全不变，仅插 v2 块 + EOCD cd-offset 改 block_end | **不崩**（进卡密页） |
| `resign_only` | 内容不变，去 v1 签名、换新证书 | 崩 `0xdead1401` |
| `exp_manifest_only` | 改 manifest 1 处（App→Nla） | 崩 `0xdead7001` |
| `exp_append_only` | 不改任何文件，仅追加 classes2.dex + 3×libdumper.so | 崩 `0xdead7001` |
| `exp_fix_manifest_digest` | 改 manifest 并同步修正 MANIFEST.MF 的 SHA-256-Digest | 崩 `0xdead7001` |
| `exp_jpg` | 仅翻转 `assets/nailong.jpg` 中间 1 字节 | 崩 `0xdead7001` |

崩溃桩三档（`SIGBUS`/`BUS_ADRALN`）：`0xdead1401`=签名校验失败、`0xdead7001`=完整性校验失败、`0xdead2008`=反模拟器（原版在 x86_64 模拟器崩此）。结论：

- **完整性校验覆盖所有文件内容与文件集合**（改 manifest / assets 图片 / 追加文件 均崩），但不校验 v2 签名块插入与 EOCD cd-offset 字段变化；
- **签名校验读 v1 的 `META-INF/CERT.RSA`（原证书）**，不读 v2 块；
- **ptrace 双进程反调试**：崩溃日志 `crash_dump64: failed to attach to thread …, already traced by <pid> (com.nailong.port3)` → 壳 fork 监护进程 ptrace 主进程，外部调试器无法 attach；
- 崩溃桩地址由运行时构造（libcore_a64 明文区搜 `movz/movk 0xdead/0x7001` 无命中），校验代码在密文区，**静态 patch 不可行**。

→ **无 root 真机动态脱壳被三封锁**（完整性校验 + ptrace 反调试 + 无 root），已改用 **root 真机 KernelSU 成功 dump**，见 §10.6。

### 10.6 动态脱壳成功：VBPD 真 DEX 全量 dump（root 真机，2026-11-28）

**设备**：OnePlus Pad 2 Pro（serial 已隐去，model `iPA2691`，board `sun`，sdk 37/Android 17，abi `arm64-v8a`），root = **KernelSU**（`su -c id` → `uid=0(root) context=u:r:ksu:s0`）。

**关键事实**：之前误判"壳不写盘"是因为只查了 external `/sdcard/Android/data/`（空）；**真 DEX 实际写在 internal `/data/data/com.nailong.port3/files/ss/`**（无 root 看不到）。该目录含 9 个文件：`vbp.dex`（316B 假诱饵）+ `vbp_real_<pid>_0..7.dex`（8 个解密真 DEX）。

**dump 流程**：`install target.apk` → `am start -n com.nailong.port3/.MainActivity` → `pidof` → `su -c ls /data/data/com.nailong.port3/files/ss/` → `su -c cp` 到 `/data/local/tmp/dump/` → 分开 `su -c chmod 644` → `adb exec-out su -c cat <file>` 逐个拉取。（踩坑：MSYS bash 直接跑 adb 挂死，须 python subprocess + `creationflags=0x08000000`；`adb pull` 读 root 400 文件失败，用 `exec-out su -c cat`；`su -c "cp && chmod"` 里 chmod 不生效，须分开。）

**8 个 DEX 成果**（均合法 `dex\n035`，存于 `work/dex_dump\`）：

| DEX | 大小 | 类数 | 内容 |
|---|---|---|---|
| `vbp_real_9284_0.dex` | 34.9MB | 17,878 | androidx.compose 框架 + **`m5d12baec` VM 运行时**（24 个 native 方法） |
| `vbp_real_9284_1.dex` | 32KB | 84 | androidx 依赖 + 5 个 `com.nailong.port3.R$*` |
| `vbp_real_9284_2.dex` | 19.8KB | 11 | **`data.*`**：AppInfo/FirewallRule/FwRule/LogEntry/RuleRepo/ModelsKt |
| `vbp_real_9284_3.dex` | 133KB | 95 | **`ui.*`**：AppsScreen/HomeScreen |
| `vbp_real_9284_4.dex` | 65KB | 19 | **`port.*`**：NlQuickPanel/NlScenePanel/PortOverlay/MarkView |
| `vbp_real_9284_5.dex` | 82.7KB | 61 | **`com.nailong.port3.*`**：**App**/AppViewModel/MainActivity |
| `vbp_real_9284_6.dex` | 15.9KB | 4 | **`script.ScriptManager`**（脚本执行核心） |
| `vbp_real_9284_7.dex` | 7.9MB | 5,738 | androidx.core/kotlinx.coroutines/com.google 依赖 |

**第二层保护：DEX 方法 VMP + 字符串加密（已识别，未逐条还原）**：

- 真业务类里**关键方法体全部被抽成 VM 桩**：`const <opcode>` + `invoke-static {opcode, args[]}, Lm5d12baec;->F5d12baec_XX(I[Ljava/lang/Object;)...`，真实逻辑在 native `l5d12baec_*.so` 加密 .text 的 VM 解释器里（`F5d12baec_00`=void / `_01`=Z / `_05`=I / `_09`=Object 等按返回类型分派）。
- **字符串常量也被加密**：如 `ScriptManager$NodeType` 枚举的 name() 是 `"h(676766646A72"` 等密文（`2 前缀字符 + 每明文字节 2 个 hex 字符`格式），运行时经 native `F5d12baec_11(String)->String` 解密；但 **`Kotlin Metadata` 注解（d2 数组）保留了明文**，故枚举名 `ONLINE`/`OFFLINE`/`HIGHRISK` 可直接还原。
- `ScriptManager` 方法签名（明文可见）揭示功能骨架：`install(List<FirewallRule>, Set<String>)`（部署防火墙规则）、`installNode(NodeType, ...)`（三种节点：`ONLINE`=在线 / `OFFLINE`=离线 / `HIGHRISK`=高风险）、`clearAndStop()`、`start()`、`stop()`、`killAllScripts()`、`nlRelease(String)->File`（释放脚本）、`releaseElf(String)->File`（释放 ELF）、`replaceScript(String)`、`chmodX(String)`；静态常量 `RESTORE_CMD` = 硬编码的 iptables 清理命令（`for c in WSFG_IN WSFG_OUT WSFG_DOM; do iptables -D ... done; iptables -F/-X WSFG_*; mount -o remount,rw /etc; echo "127.0.0.1 localhost" > /etc/hosts; echo "[恢复] 网络已还原"`）。
- 真 DEX 里**无任何外部 URL**（卡密/公告联网只发生在 assets 的 HTML：`wy.llua.cn` + `luoyefk.com` 购买）；唯一硬编码游戏包名 `com.tencent.tmgp.codev`。
- **本地连接验证服务器 `VerifyServer`（dex4，626 行）**：内嵌 HTTP 服务器监听 `127.0.0.1:38666`（静态常量 `BASE_PORT=0x970a`，端口被占则 +1 最多试 `MAX_TRY=0x14`(20) 次），serves「奶龙端口·连接验证」页（`PAGE_HTML` 明文整页）+ `/verify?format=json`（`checkRules()` → `{ok}`）+ `/verify?result=ok|fail` 结果页 + `/img` 图片 + `/verify?format=html` 兜底；`rootExec` 是 root 命令执行回调。
- **前台服务 `PortService`（dex4）**：`foregroundServiceType` 前台服务，每 `watchIntervalMs=0x4b0`(1200ms) 的 `watchRunnable` 通过 `/proc`（`queryForegroundByProcesses`/`findPidOf`）或 `UsageStats`（`queryForegroundByUsage`）检测**当前前台包名**；当目标游戏（三角洲行动）前台时显示悬浮窗 `PortOverlay`，`nlWantMark=true`（**默认开启 MarkView 水印**）；`onStartCommand` 响应 `ACTION_START/STOP/REFRESH`。
- **通知/标识常量**：`TAG="NailongPort"`、通知渠道 `CH_ID="nailong_port2"`/`CH_NAME="奶龙端口"`/`NOTI_ID=0x3e9`。
- **ScriptManager opcode 映射**（方法体 VM 桩的 opcode，对应 assets 脚本）：`chmodX`=0x60005、`clearAndStop`=0x60006（对应 nlg_clear + stop）、`getLogFile/getPidFile/getScriptFile`=0x60007/08/09。

**结论**：`逆向成功 = 取出 VBPD 内真业务 DEX 并还原功能画像` **已达成**。190 个业务类的类结构/方法签名/字段/字符串/UI 文案/授权接口已全部还原，与 assets 解出的 34 个脚本、3 份 HTML 完全对应；剩余不可还原的仅是 VM 字节码内部细节（不影响功能定性）。

---

*本报告基于对 APK 文件的静态分析 + root 真机动态脱壳。所有脚本内容来自 `assets/` 解密与解壳，真 DEX 来自 root 真机 dump，未在真机上执行任何窃取类脚本。*

### 10.7 VM 深度还原：完整映像追加结论

补 dump 完整映像（`native_dump/vm_image.bin`，802,816 B）后新增四条硬结论，
详见 `reports/08-vm-interpreter.md` §11：

1. **native 方法真名**：DEX 侧 `F5d12baec_00..11` 对应 native 侧
   `vm_void / vm_boolean / vm_byte / vm_char / vm_short / vm_int / vm_long / vm_float /
   vm_double / vm_object / vm_init / vm_str`（`vm_str` = 字符串解密）。
2. **VM 是双层结构**：方法级（opcode 表 750 条）+ **字节码级**（解释器内含 Dalvik
   `35c/35ms/35mi` 指令解码、异常表、数组语义，诊断串前缀 `dex-vmp`）。
3. **反分析三道门 + 特征表**：除签名/完整性/反模拟器三桩与双进程 ptrace 外，还有
   `frida / gum-js-loop / gmain`、`/data/adb/{lspd,modules,zygisk}`、
   `/data/local/tmp/frida-server`、Xposed/LSPosed 类名、`Thread#getStackTrace`、
   `/proc/self/task/%s/{comm,status}`，以及 ART `SingleRootVisitor` / `WeakClassLoaderVisitor`
   的 ClassLoader 堆遍历。
4. **assets 解密 hook 与完整性记录**：shadowhook 1.2.7 hook `libandroidfw.so` 的
   `nativeOpenXmlAsset` 与 `CompressedAsset::getBuffer/read`；数据段里存
   `CRC32 = 0x4fac9d25` + 长度 `0x3546` + `base.apk` 路径 → 对 APK 文件的完整性记录，
   对应 `0xdead7001`。opcode→handler 跳转表**不存在于数据段**（代码内 switch）。
