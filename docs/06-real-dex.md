# 06 · 奶龙端口（com.nailong.port3）真实 DEX 逆向分析报告

> 样本：Virbox Protector 脱壳后 dump 出的 8 个明文 DEX（`work/dex_dump\vbp_real_9284_*.dex`）
> 反汇编：baksmali 2.5.2 → `work/smali_out\dex{0..7}\`
> 重点：dex2~dex6 中 190 个 `com.nailong.port3.*` 类
> 目标 App：《三角洲行动》`com.tencent.tmgp.codev` 的「账号窃取/换号 + 性能调频 + 离线模式 + 清空 iptables」工具

---

## 0. 结论速览（TL;DR）

1. **字符串全部被 Virbox VM 加密**：DEX 内所有 URL / 文件路径 / 命令 / 枚举名均为 `[2字符tag][hex密文]`，运行时经 JNI `Lm5d12baec.F5d12baec_11(String)→String`（libm5d12baec.so）解密，静态不可逆（与前序报告 04/05 结论一致）。但 **Kotlin `@Metadata` 注解的 `d2` 数组保留了明文的字段/方法/枚举名**，可据此恢复全部语义；少量静态常量（`TAG="NailongPort"`、`BASE_PORT=38666`、`CH_ID="nailong_port2"`、`CH_NAME="奶龙端口"`、`ACTION_*`、`RESTORE_CMD`、VerifyServer 整页 HTML）保持明文。
2. **换号器/账号窃取 = `plugon` + `nlg_guard` 两个 shell 脚本**：直接拷贝游戏 `files/itop_login.txt`（登录态）+ `files/jwt_token.txt`（JWT 令牌）+ `shared_prefs/*` 到 `/data/local/nl_cred(2)`，支持 save/restore/switch/del/pack/unpack，协议关键字 `OK:SAVE` / `OK:RESTORE` / `NO_ROOT` / `NO_CRED` / `BAD_NAME`。
3. **离线模式 = `offline_mode.sh` 的「7秒拦截 / 3秒放行」死循环**：对游戏 UID 的 tcp+udp 目标端口 **17500** 反复 `iptables -A OUTPUT -m owner --uid-owner $uid --dport 17500 -j DROP`（block 7s）→ 删除（unblock 3s）→ 循环，强制游戏掉线。
4. **清空 iptables = `nlg_clear`**：删第三方链 + flush 系统链 + 全部策略 ACCEPT + 清 ipset + 清 `/etc/hosts` 屏蔽 + 清 tc qdisc + flush DNS；`RESTORE_CMD` 常量 = 恢复 `WSFG_IN/WSFG_OUT/WSFG_DOM` 链 + hosts 还原。
5. **网络面：DEX 无任何外部 URL**。唯一网络 = 本地 `VerifyServer`（127.0.0.1:**38666**）HTTP 服务，serves「奶龙端口·连接验证」页 + `/verify?format=json`（`checkRules()` → `{ok}`）。**卡密验证在 WebView 加载的 HTML 资产里（`wy.llua.cn`），不在 DEX**。

---

## 1. 包结构总览（`com.nailong.port3.*`）

| 子包 / 类 | 来源 DEX | 职责 |
|---|---|---|
| `com.nailong.port3.App` | dex5 | `Application` 入口；`<clinit>` 配置 libsu（superuser）；`onCreate` 全走 native（opcode 0x50001） |
| `com.nailong.port3.AppViewModel` | dex5 | **状态机**（1867 行）；root/安装/运行/节点/应用/规则/日志/自定义脚本 全状态 |
| `com.nailong.port3.JsBridge` | dex5 | **WebView↔App 的 JS 桥**（@JavascriptInterface 方法 13 个） |
| `com.nailong.port3.MainActivity` | dex5 | WebView 宿主；通知/悬浮窗权限申请；syncPortService/openVerifyPage |
| `com.nailong.port3.NlExtScript` | dex5 | **shell/ELF 执行器**（native 封装，libsu Shell$Job） |
| `com.nailong.port3.BuildConfig` | dex5 | 构建常量 |
| `com.nailong.port3.theme.*` | dex5 | Compose 主题 |
| `com.nailong.port3.data.AppInfo` | dex2 | 已装应用模型 {packageName, appName, isSystem} |
| `com.nailong.port3.data.FirewallRule` | dex2 | iptables 规则模型 {id, ipOrHost, port:Integer, enabled} |
| `com.nailong.port3.data.FwRule` | dex2 | 规则分组模型 {ports:List, hosts:List} |
| `com.nailong.port3.data.LogEntry` | dex2 | 日志模型 {time, tag, msg} |
| `com.nailong.port3.data.RuleRepo` | dex2 | **数据层**（Gson + SharedPreferences + 文件），脚本/日志/pid 路径定义处 |
| `com.nailong.port3.data.WorkMode` | dex2 | 枚举，单值 `ROOT_ONLY` |
| `com.nailong.port3.port.PortService` | dex4 | **前台服务**；前台包名监视（1200ms）+ 悬浮窗调度 |
| `com.nailong.port3.port.PortOverlay` | dex4 | 悬浮窗（含 MarkView 水印 / PipAnimationView / NlPanel / NlPipClick / NlPipTouch） |
| `com.nailong.port3.port.NlQuickPanel` | dex4 | 快捷面板悬浮窗 |
| `com.nailong.port3.port.NlScenePanel` | dex4 | 场景面板悬浮窗 |
| `com.nailong.port3.port.VerifyServer` | dex4 | **本地 HTTP 验证服务器**（127.0.0.1:38666） |
| `com.nailong.port3.script.ScriptManager` | dex6 | **脚本管理器**（薄壳，核心 native）；含 `NodeType`(ONLINE/OFFLINE/HIGHRISK)、`RESTORE_CMD` |
| `com.nailong.port3.ui.*`（95 类） | dex3 | Compose UI（AppsScreen/HomeScreen/LogsScreen/SplashScreen） |

---

## 2. 字符串加密机制（关键）

### 2.1 形式

多数字符串字面量被加密为：

```
[2字符tag][hex编码密文]
```

样例（来自 smali `const-string`）：

| 密文字面量 | 解密后（来源） | 上下文 |
|---|---|---|
| `Rd362C2D333F30302F45` | `ROOT_ONLY` | WorkMode 枚举名 |
| `h(676766646A72` | `ONLINE` | NodeType 枚举名 |
| `(%6A64656C707066` | `OFFLINE` | NodeType 枚举名 |
| `u[13131E160D170E17` | `HIGHRISK` | NodeType 枚举名 |
| `|]2A2F3D3D` | (未知，目录名) | RuleRepo.dir |
| `km1A1F0D0D36100A261023160C0D502C14` | (未知，脚本文件名) | RuleRepo.scriptFile |
| `I/004C4C5C0446604A4B` | (未知，**绝对路径**，9 字节) | RuleRepo.logFile |
| `e}0A0F1D1D57121A20` | (未知，pid 文件名) | RuleRepo.pidFile |
| `TJ3D3A2E30193F3E363442` | (未知，SharedPreferences 名) | RuleRepo.prefs |
| `4M05067923247C4445` | (未知，时间格式) | AppViewModel.timeFmt |
| `5\2C3E413A41403F19453A43` / `jQ3022232234413A` | (未知) | JsBridge/UI |

### 2.2 解密入口

所有加密字符串统一经：

```smali
invoke-static {v0}, Lm5d12baec;->F5d12baec_11(Ljava/lang/String;)Ljava/lang/String;
```

`Lm5d12baec` 是 Virbox 注入的 JNI 分发类，`F5d12baec_11` 调 `libm5d12baec.so` 内 native 解密。

### 2.3 部分破解观察（字节级 1:1 映射）

利用 Kotlin `@Metadata` 提供的明文枚举名做已知明文对，确认**密文为字节级等长加密**（明文 N 字节 = hex 体 N 字节），且 **XOR 密钥首字节 = 2 字符 tag 的第二个字符**：

| 明文 | 密文体(bytes) | tag | XOR key[0] | = tag[1]? |
|---|---|---|---|---|
| ROOT_ONLY | 36 2C 2D 33 3F 30 30 2F 45 | `Rd` | 0x64 | `d`=0x64 ✓ |
| ONLINE | 67 67 66 64 6A 72 | `h(` | 0x28 | `(`=0x28 ✓ |
| OFFLINE | 6A 64 65 6C 70 70 66 | `(%` | 0x25 | `%`=0x25 ✓ |
| HIGHRISK | 13 13 1E 16 0D 17 0E 17 | `u[` | 0x5B | `[`=0x5B ✓ |

但 key 逐字节演化（非固定 key、非简单线性），且 tag 首字节参与方式未破，完整逆推需动态还原 libm5d12baec.so 的解密例程（与前序报告「VBPD/l5d 载荷密码静态不可解」一致）。**结论：URL/路径/命令的具体明文无法静态恢复，只能靠动态 hook `F5d12baec_11`。**

### 2.4 保持明文的字符串（高价值证据）

```
# PortService 静态常量
com.nailong.port3.action.REFRESH / START / STOP      # Broadcast Action
nailong_port2                                          # 通知渠道 ID
奶龙端口                                               # 通知渠道名 (\u5976\u9f99\u7aef\u53e3)
0x3e9 (1001)                                           # NOTI_ID
NailongPort                                            # TAG

# VerifyServer 静态常量
0x970a (38666)                                         # BASE_PORT（本地验证服务监听端口）
0x14 (20)                                              # MAX_TRY（端口占用重试上限）
NailongPort                                            # TAG

# ScriptManager$Companion
RESTORE_CMD  = for c in WSFG_IN WSFG_OUT WSFG_DOM; do iptables -w 1 -D INPUT -j $c ...; done;
               ... mount -o remount,rw /etc ...; echo "127.0.0.1 localhost" > /etc/hosts;
               echo "[恢复] 网络已还原"                 # 完整 iptables/hosts 还原命令
```

---

## 3. 核心类 smali 反汇编 + 中文注释

### 3.1 `com.nailong.port3.App`（Application 入口）

```smali
# static constructor <clinit>()V
#   1) 把 libsu 的 verbose 日志开关 = BuildConfig.DEBUG
#   2) 创建 libsu Shell.Builder：flags=0, timeout=0x12c(300ms)，设为默认 builder
#   → 引入 topjohnwu/libsu（Magisk root 标准库）
# public onCreate()V
#   → native F5d12baec_00(0x50001, [p0])，真正的 onCreate 逻辑在 native
```

**解读**：App 启动即初始化 libsu root 执行环境（超时 300ms），`onCreate` 的初始化逻辑被下沉到 native（opcode 0x50001），smali 不可见。

### 3.2 `com.nailong.port3.NlExtScript`（shell/ELF 执行器，Java 类）

字段 `sJob:Lcom/topjohnwu/superuser/Shell$Job`（libsu 后台任务）。全部方法为 native 分发：

| 方法签名 | native opcode | 用途 |
|---|---|---|
| `catch_dbg()` | 0x50108 | 抓调试输出 |
| `chmodX(String)` | 0x50109 | chmod +x（赋可执行权限） |
| `dbg(String)` | 0x5010a | 打调试日志 |
| `execAsynEx(Context, String)` | 0x5010b | 异步执行命令 |
| `execAsync(Context, String)` | 0x5010c | 异步执行命令 |
| `joinLines(List)→String` | 0x5010d | 拼接输出行 |
| `run(Context, String)→bool` | 0x5010e | 同步执行 shell 命令 |
| `runElf(Context, String, String)→String` | 0x5010f | 执行 ELF 二进制 |
| `runElfSync(Context, String, String)→String` | 0x50110 | 同步执行 ELF |
| `runSceneCmd(Context, String)→String` | 0x50111 | **执行「场景」命令（性能调频脚本）** |
| `writeOne(String, String)` | 0x50112 | 写文件（路径, 内容） |

**解读**：NlExtScript 是 root shell/ELF/场景脚本的统一执行入口，`runSceneCmd` 对应 nl_hz_*/nl_perf_* 调频脚本，`runElf` 对应 releaseElf 解出的 native 可执行文件。

### 3.3 `com.nailong.port3.script.ScriptManager`（脚本管理器，517 行）

静态字段：
- `RESTORE_CMD`（明文，见 §2.4）— iptables 恢复命令。

构造器：`new RuleRepo(ctx)` → 取 `scriptFile/logFile/pidFile`。

业务方法全部 native 分发：

| 方法 | native opcode | 推断语义 |
|---|---|---|
| `chmodX(String)` | 0x60005 | 赋可执行权限 |
| `clearAndStop()` | 0x60006 | **清空并停止**（对应 nlg_clear + stop） |
| `getLogFile()/getPidFile()/getScriptFile()` | 0x60007/08/09 | 取日志/pid/脚本文件 |
| `install()` | 0x6000a | **安装**（释放脚本 + init_setup） |
| `installNode(NodeType)` | 0x6000b | 按节点安装（ONLINE/OFFLINE/HIGHRISK） |
| `isInstalled()→bool` | 0x6000c | 是否已安装 |
| `killAllScripts()` | 0x6000d | 杀死全部脚本进程 |
| `nlRelease(String,String)→File` | 0x6000e | **释放资产脚本**（asset 名, 目标路径） |
| `releaseElf(String,String)→File` | 0x6000f | **释放 ELF 二进制** |
| `replaceScript(String)` | 0x60010 | **替换脚本**（自定义脚本） |
| `start()` | 0x60011 | 启动 |
| `stop()` | 0x60012 | 停止 |

嵌套枚举 `NodeType`：`ONLINE`(普通节点) / `OFFLINE`(离线模式) / `HIGHRISK`(高风险)。

**解读**：ScriptManager 是纯薄壳 —— 真正的「释放 assets 脚本 → chmod → 以 root 执行 → 记录 pid/log」逻辑全部在 native（libm5d12baec.so + libsu）。smali 只能看到 opcode 编号，无法看到脚本名/命令。

### 3.4 `com.nailong.port3.AppViewModel`（状态机，1867 行）

字段（Compose MutableState + SnapshotStateList）：
- `hasRoot` / `isInstalled` / `isRunning` / `deployed` / `loadingApps` / `logAllTraffic`（布尔状态）
- `currentNode`（NodeType，默认 **ONLINE**）
- `customScript`（String）
- `installedApps` / `selectedApps`（AppInfo 列表）
- `rules`（FirewallRule 列表）
- `logs`（LogEntry 列表）
- `mode` = `WorkMode.ROOT_ONLY`
- `repo`(RuleRepo) / `script`(ScriptManager) / `pollJob`(Job) / `logOffset`(long) / `timeFmt`(SimpleDateFormat)

构造器：`repo=RuleRepo(ctx)`、`script=ScriptManager(ctx)`、`isInstalled=script.isInstalled()`、`currentNode=ONLINE`、加载 rules/selectedApps/customScript，启动协程 `AppViewModel$1`（pollLog 日志轮询）。

公共 API（→ 底层调用）：

| 方法 | 底层 |
|---|---|
| `fetchInstalledApps()` | 扫描已装应用（识别目标游戏） |
| `install()` | script.install() |
| `start(cb)` | script.start() + pollLog |
| `stop()` / `clearAndStop()` | script.stop()/clearAndStop() |
| `selectNode(NodeType, cb)` | 切换 ONLINE/OFFLINE/HIGHRISK 节点 |
| `replaceScript(String)` / `resetScript()` | 自定义脚本替换/重置 |
| `refreshRoot()` | 重检 root |
| `addRule(ipOrHost, port)` / `removeRule` / `toggleRule` / `clearRules` | iptables 规则增删 |
| `toggleApp(String)` | 选中/取消目标应用 |
| `setLogAll(boolean)` | 全流量日志开关 |
| `addLog(tag, msg)` / `pollLog` | 日志 |
| `exportConfig()` / `importConfig(json)` | 配置导入导出（Gson） |

**解读**：AppViewModel 是「换号 + 调频 + 离线 + 清空规则」的 UI 状态中枢，所有实际动作都转发给 native（ScriptManager）或 RuleRepo（数据持久化）。

### 3.5 `com.nailong.port3.data.RuleRepo`（数据层，552 行，Java）

字段：`dir/logFile/pidFile/scriptFile(File)`、`prefs(SharedPreferences)`、`gson(Gson)`。

构造器（关键 —— 脚本落盘路径）：

```java
dir        = new File(ctx.getFilesDir(),  dec("|]2A2F3D3D"));              // 子目录
scriptFile = new File(dir,              dec("km1A1F0D0D36100A261023160C0D502C14")); // 脚本文件
logFile    = new File(dec("I/004C4C5C0446604A4B"));                        // ★绝对路径（单参 new File）
pidFile    = new File(dir,              dec("e}0A0F1D1D57121A20"));        // pid 文件
prefs      = ctx.getSharedPreferences(dec("TJ3D3A2E30193F3E363442"), 0);
```

方法：`clearCustomScript / export / import(json)→Triple / loadCustomScript / loadRules / loadSelectedApps / saveCustomScript / saveRules / saveSelectedApps`。

**解读**：`logFile` 是**绝对路径**（9 字节，对应 `/sdcard/…` 或 `/data/local/…` 类路径），与资产脚本中的日志路径（`/sdcard/nl_hz.log`、`/storage/emulated/0/Android/data/com.nailong.port3/files/nl_debug.txt`）呼应；规则/选中应用以 Gson 序列化进 SharedPreferences。

### 3.6 `com.nailong.port3.data.*` 数据模型

| 类 | 字段（getter/setter 明文方法名） | gson @SerializedName 值 |
|---|---|---|
| AppInfo | packageName / appName / isSystem | 加密 |
| FirewallRule | id / ipOrHost / port(Integer) / enabled | 加密 |
| FwRule | ports(List) / hosts(List) | 加密 |
| LogEntry | time / tag / msg | 加密 |
| WorkMode | 枚举 ROOT_ONLY | 加密 |

**解读**：FirewallRule(ipOrHost + port + enabled) 是「按 IP/端口封禁」的规则模型；FwRule(ports+hosts) 是规则分组；gson 序列化字段名也全部加密。

### 3.7 `com.nailong.port3.port.PortService`（前台服务，626 行）

静态字段（明文）：
- `ACTION_REFRESH/START/STOP = "com.nailong.port3.action.*"`
- `CH_ID="nailong_port2"`、`CH_NAME="奶龙端口"`、`NOTI_ID=0x3e9`、`TAG="NailongPort"`
- `nlCtx`(Context)、`nlOverlayRef`(PortOverlay)、`nlPanelRef`(NlScenePanel)、`nlWantMark`(bool，**默认 true**)、`running`

实例字段：`handler`、`lastForeground`(String)、`overlay`(PortOverlay)、`pipPlayedThisSession`(bool)、`watchIntervalMs=0x4b0(1200ms)`、`watchRunnable`。

方法（Kotlin Metadata 明文）：`createChannel / currentForegroundPkg / findPidOf(pkg)→Integer / isTargetForegroundByProc / onBind / onCreate / onDestroy / onStartCommand / queryForegroundByProcesses / queryForegroundByUsage / startForegroundCompat / Companion`。

**解读**：PortService 是前台服务，每 1200ms 的 `watchRunnable` 通过 `/proc`（`queryForegroundByProcesses`/`findPidOf`）或 UsageStats（`queryForegroundByUsage`）检测**当前前台包名**；当目标游戏（三角洲行动）前台时显示悬浮窗 `PortOverlay`，`nlWantMark=true` 表示默认开启 **MarkView 水印**。`onStartCommand` 响应 ACTION_START/STOP/REFRESH。

### 3.8 `com.nailong.port3.port.VerifyServer`（本地验证服务器，626 行）

静态字段：`BASE_PORT=0x970a(38666)`、`MAX_TRY=0x14(20)`、`PAGE_HTML`（明文 HTML）、`TAG="NailongPort"`、`rootExec:Function1<String,String>`（root 命令执行回调）、`server:ServerSocket`、`running`。

方法（Kotlin Metadata 明文）：`attach(context, exec) / checkRules→Triple<Boolean,Integer,String> / handle(client) / resultPage(ok,dropCount,detail) / serveAsset(out,name) / serveBytes(out,code,contentType,body) / serveHtml / serveText / serveVerify(rawPath) / start / stop`。

**解读**：
- 这是**内嵌 HTTP 服务器**，监听 `127.0.0.1:38666`（端口被占则 +1，最多试 20 次）。
- `attach(context, exec)` 注入 `rootExec`（root 执行回调，即 `su -c`）。
- `serveVerify` 处理 `/verify`，`checkRules()` 通过 rootExec 执行 iptables 检查，返回 `{ok: bool, dropCount, detail}`。
- `PAGE_HTML` 明文页标题「**奶龙端口 · 连接验证**」，含 `/img`、`/verify?format=json`、`/verify?result=ok|fail`，前端 `fetch('/verify?format=json') → j.ok`。
- 用途：App/WebView 通过本地 URL 展示「奶龙端口已连接」状态并验证 iptables 规则是否生效。

### 3.9 `com.nailong.port3.JsBridge`（WebView JS 桥，1392 行）

字段：`activity(MainActivity) / main(Handler) / web(WebView)`。

`@JavascriptInterface` 方法（Kotlin Metadata 明文）：
`loadApps / loadLogs / onReady / openVerify / pushApps / pushConn / pushLogs / pushTarget / requestRoot / selectNode / start / toast / toggleApp / clearAll`。

**解读**：WebView 加载的 HTML（资产）通过 `window.JsBridge.xxx` 调用这些方法，驱动 App 执行「请求 root / 选择节点 / 启动停止 / 勾选目标应用 / 推送日志与连接状态 / 打开验证页」。这是 HTML UI 与 native 核心之间的胶水。

### 3.10 `com.nailong.port3.MainActivity`（WebView 宿主，531 行）

字段：`bridge(JsBridge) / notiAuth(通知权限 launcher) / overlayAuth(悬浮窗权限 launcher) / vm(AppViewModel) / webView`。

方法：`ensureOverlayPermission / hasOverlayPermission / onConfigurationChanged / onCreate / onDestroy / onResume / openVerifyPage / setupWebView / syncPortService`。

**解读**：MainActivity 申请通知 + 悬浮窗权限，加载 WebView（HTML 资产 UI），`syncPortService` 同步前台服务状态，`openVerifyPage` 打开本地验证页。

---

## 4. assets 脚本 ↔ DEX 调用点映射

明文脚本位于 `work/sh_payload\`，与 DEX 的调用关系如下：

| 资产脚本 | 功能 | 对应 DEX 调用点（native opcode） | 关键证据 |
|---|---|---|---|
| `plugon` | **存号器/换号**（盗取游戏 itop_login.txt + jwt_token.txt + shared_prefs） | ScriptManager.install/start（0x6000a/0x60011）→ nlRelease 释放 | 目标 `com.tencent.tmgp.codev`，凭证存 `/data/local/nl_cred2`、`/data/local/tmp/.nlcred2` |
| `nlg_guard` | **nlg_shao 上号器核心**（save/restore/switch/del） | ScriptManager 同上 | 协议 `OK:SAVE:<名>:<数>` / `OK:RESTORE` / `NO_ROOT` / `NO_CRED` / `BAD_NAME`；凭证存 `/data/local/nl_cred`、`/data/local/tmp/.gamecred`；`scanGames` 扫 `/data/data/*` |
| `plugoff` | **关闭防加密下发/撤除占位**（删 mrpcs 反作弊占位目录） | ScriptManager.stop（0x60012） | 占位标记 `.nl_plug_mark`，pid `/data/local/tmp/nl_zipguard_plug.pid`，目标 `mrpcsZ_mp.data` 等 |
| `nlg_clear` | **一键清空全部拦截规则**（iptables/ip6tables/ipset/hosts/tc） | ScriptManager.clearAndStop（0x60006） | 日志 `/data/local/tmp/clear_block.log`，快照 `before_clear_v4/v6.rules` |
| `offline_mode.sh` | **离线模式**（7秒拦截/3秒放行循环） | ScriptManager.installNode(OFFLINE)（0x6000b） / start | 游戏端口 **17500**，`iptables -A OUTPUT -m owner --uid-owner $uid --dport 17500 -j DROP`；self 落盘 `/data/local/tmp/nl_offline_self.sh`；pid `/storage/emulated/0/Android/data/com.nailong.port3/files/nl_offline.pid` |
| `stop_offline.sh` | 关闭离线模式 + 清 DROP 规则 | ScriptManager.stop / killAllScripts（0x6000d） | 按 pid 文件 + 扫 `/proc/*/cmdline` 杀 offline_mode.sh |
| `init_setup.sh` / `nl_clear_before.sh` | 初始化安装 / 清空前预处理 | ScriptManager.install（0x6000a） | `/data/local/tmp/clear_block.log`、`before_clear_v4.rules`、`hosts.bak` |
| `nl_hz_0..6.sh` / `nl_hz_{balance,fast,pedestal,performance,powersave}.sh` / `nl_hz_r{60,90,120,144,165,185}.sh` | **性能调频场景** | NlExtScript.runSceneCmd（0x50111） | 调 `/data/media/0/nailong_scene_core/main.sh`（apply balance/fast/pedestal/performance/powersave game / refresh set） |
| `nl_perf_{balance,fast,pedestal,performance,powersave}.sh` | 性能模式 | runSceneCmd | 同上 core main.sh |
| `nl_restore.sh` | 恢复系统默认（回滚 unlock） | runSceneCmd | `main.sh restore` |
| `nl_unlock.sh` | 解锁性能限制 | runSceneCmd | `main.sh unlock` |

**映射结论**：
- `ScriptManager` 的 `nlRelease(asset, target)` / `releaseElf(asset, target)` 把 assets 里的脚本/ELF 释放到目标路径，`chmodX` 赋可执行，`install/start/stop/clearAndStop/installNode` 走 native 完成「释放 → root 执行 → 记录 pid/log」。
- `NodeType` 三元组直接对应脚本分档：**ONLINE**（普通/存号）、**OFFLINE**（offline_mode.sh 离线循环）、**HIGHRISK**（高风险，如清空 iptables/nlg_clear）。
- 性能调频走独立的 `NlExtScript.runSceneCmd`（不是 ScriptManager），脚本统一调 `/data/media/0/nailong_scene_core/main.sh`。

---

## 5. 网络面

### 5.1 DEX 内网络端点（唯一）

| 端点 | 位置 | 说明 |
|---|---|---|
| `http://127.0.0.1:38666/` | VerifyServer（BASE_PORT=0x970a） | 本地 HTTP 验证服务 |
| `GET /img` | VerifyServer.serveAsset | 验证页图片 |
| `GET /verify?format=json` | VerifyServer.serveVerify | `checkRules()` → `{ok}` |
| `GET /verify?result=ok\|fail` | VerifyServer.resultPage | 结果页 |
| `GET /verify?format=html` | VerifyServer.serveHtml | 兜底 HTML |

### 5.2 外部 URL

**DEX 中没有任何外部 URL / 域名 / 公网接口**。之前已知的 `http://wy.llua.cn/api/?id=kmlogon`、`http://wy.llua.cn/api/?id=notice`、`https://luoyefk.com/shop/nailongdk` 均位于 **WebView 加载的 HTML 资产**（非 DEX）。

### 5.3 卡密验证归属

**卡密验证由 WebView 加载的 HTML 资产完成（`wy.llua.cn/api/?id=kmlogon`），不在 DEX**。DEX 侧只负责：
- WebView 加载（MainActivity.setupWebView + JsBridge）
- 本地连接验证（VerifyServer，验证 iptables 规则是否生效）
- root 执行回调（VerifyServer.rootExec / NlExtScript / ScriptManager native）

---

## 6. 完整攻击链（组合结论）

1. **启动**：`App.onCreate`(native 0x50001) 初始化 libsu root 环境。
2. **root 授权**：JsBridge.requestRoot → AppViewModel.refreshRoot → native。
3. **安装**：ScriptManager.install → nlRelease 释放 `init_setup.sh` + `plugon`/`nlg_guard` 等到 `/data/data/com.nailong.port3/files/` 下的加密目录名，chmod +x。
4. **换号/窃密**：执行 `plugon`/`nlg_guard` → `am force-stop com.tencent.tmgp.codev` → 拷贝游戏 `files/itop_login.txt`+`files/jwt_token.txt`+`shared_prefs/*` → 存 `/data/local/nl_cred(2)`；restore/switch 时 `chattr -i` 解锁 + `cp` 覆盖 + `chown 0:0`+`chmod 777` 回写。
5. **离线模式**：installNode(OFFLINE) → `offline_mode.sh` 死循环，对游戏 UID 的端口 17500 `iptables -A OUTPUT ... -j DROP`（7s）→ 删除（3s），强制掉线。
6. **清空 iptables**：clearAndStop → `nlg_clear` 一键清空所有拦截规则 + hosts + ipset + tc。
7. **反作弊占位**：plugoff 撤除 mrpcs 系列反作弊数据占位目录。
8. **性能调频**：runSceneCmd → `main.sh`（balance/fast/pedestal/performance/powersave/restore/unlock）。
9. **悬浮窗/水印**：PortService 前台服务监视前台包名，目标游戏前台时显示 PortOverlay（MarkView 水印，nlWantMark 默认开）。
10. **本地验证**：VerifyServer 在 38666 端口提供「奶龙端口连接验证」页 + `/verify` 检查 iptables。

---

*报告生成：dex-analyze（子代理）*
*样本来源：Virbox Protector 脱壳 dump（vbp_real_9284_0..7.dex）*
