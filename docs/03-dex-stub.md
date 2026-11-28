# 03 · DEX / 壳层与资产分析（奶龙端口 v3.7，com.nailong.port3）

> 证据基线：`work/unpacked\`（原始 APK 解包，只读） + `work/dec_assets\`（已按索引 XOR 解密的资产） + `work/jar\classes.dex`（main.jar 解出） + `work/dex\stub_full.txt`（壳 DEX 全反汇编/反编译，2456 行）。
> 工具：androguard 4.1.4（`DEX(bytes)` + `Analysis` + `DecompilerDAD` + 自写 smali 打印器，见 `work_dex/dec2.py`）。本机无 jadx/apktool，全部结论来自字节码级反汇编，非推测。

---

## 1. 文件级事实（哈希/大小）

| 文件 | 大小 | 判定 |
|---|---|---|
| `unpacked/classes.dex` | 9,146,070 B | 极小 DEX 头 + 9.13 MB 加密负载（见 §2） |
| `unpacked/assets/main.jar` | 3,633 B | 密文；解密后为 ZIP，仅含 `classes.dex` 6,652 B |
| `unpacked/assets/l5d12baec_a64.so` | 2,274,992 B | **明文 ELF**，Virbox Protector 运行时 |
| `unpacked/assets/l5d12baec_a32.so` | 1,889,380 B | 明文 ELF |
| `unpacked/assets/l5d12baec_x64.so` | 1,203,096 B | 明文 ELF |
| `unpacked/assets/l5d12baec_x86.so` | 1,230,728 B | 明文 ELF |
| `unpacked/lib/arm64-v8a/libcore.so` | 1,886,704 B | 明文 ELF，**NetGuard 派生**（非壳） |
| `unpacked/assets/logo.jpg` | 81,602 B | 解密后 `ff d8 ff e0 00 10 4a 46 49 46` = 标准 JPEG |
| `unpacked/assets/nailong.jpg` | 166,090 B | 同上，标准 JPEG |
| `assets/auth.html` / `preview.html` / `liquid_glass_mark.html` | 11,942 / 114,576 / 6,469 B | 解密后明文 HTML（§6） |
| `assets/kqkticwjgzy.dat` | 816 B | 按 Lead 指示降级处理，未展开 |

`main.jar` 密文头与已知 pad 的一致性验证（自证）：
```
ct = 08 95 67 ee 64 f6 74 0a 80 0e 94 1a 81 26 ac 32
pad= 58 de 64 ea 70 f6 7c 02 88 0e 94 1a a0 26 ac 32   (0x58+0x86*i)
pt = 50 4b 03 04 14 00 08 08 ...                        ("PK\x03\x04")
```
→ 与 Lead 给出的 `pt[i] = ct[i] ^ ((0x58 + 0x86*i) & 0xFF)` 完全吻合，无第二阶段加密。

---

## 2. classes.dex 结构：DEX 头是诱饵，真身是尾部 VBPD 块

DEX 头（偏移 0x00）：

| 字段 | 值 |
|---|---|
| magic | `64 65 78 0a 30 33 35 00` = `dex\n035` |
| file_size | `0x008B8ED6` = 9,146,070（与实际文件等长） |
| string_ids_size/off | 235 / `0x70` |
| type_ids_size | 72 |
| proto_ids_size | 68 |
| field_ids_size | 23 |
| method_ids_size | 140 |
| class_defs_size/off | 4 / `0x0E00` |
| data_off / data_size | `0x0E04` / `0x3338` (=13,512) |

`data_off + data_size = 0x413C = 16,700`。**真正合法的 DEX 数据在 0x413C 就结束了**，其后 9,129,370 字节不是 DEX 结构：

- 尾部起始 magic：`56 42 50 44` = ASCII **`VBPD`**，随后 `0x00 0x59 ...`（版本/分段计数区），分段表后是整段高熵数据；
- 全文件前段/后段 Shannon 熵均 ≈ 7.997（`work_dex` 中的统计脚本输出），即**已加密的应用 DEX 被原样贴在壳 DEX 后面**；
- 全文件搜索 `PK\x03\x04` / `\x7fELF` / `dex\n03x` / `504b0304` 均无第二处命中；`1f8b` 命中位于 0x44FA 等位置，属随机碰撞，非 gzip。

结论：`classes.dex` = "壳 DEX（4 类，16.7 KB）+ VBPD 密文容器（9.13 MB）"。容器由 `libl5d12baec*.so` 在运行时解密成内存 DEX 后 `DefineClass`，磁盘上不存在明文。

---

## 3. 类 / 方法全清单（classes.dex，4 类 / 140 method_ids）

所有类 `access_flags = 0x00000001`（public）。

### 3.1 `Lv5d12baec/l5d12baec;` — super `Landroid/app/Application;`

字段：

| 字段 | 类型 | flags | 语义（由代码反推） |
|---|---|---|---|
| `a` | String | 0x09 static | 常量 `"virbox"`（Log tag） |
| `b` | String | 0x09 static | `getSimpleName()` = `"l5d12baec"`（.so 基名） |
| `c` | Context | 0x0a static | 全局 Context（`getAppContext()`） |
| `d` | String | 0x02 | 真实 Application 类名（来自 meta-data `SUPP_NAME`） |
| `e` | String | 0x02 | `getPackageName()` |
| `f` / `g` | boolean | 0x02 | so 已加载标志 / 初始化完成标志 |
| `h` | Application | 0x02 | 真实 Application 实例 |
| `i` | Object | 0x02 | 保存 `LoadedApk.providers` 原值（用于注入后还原） |
| `j` | String | 0x02 | 由 native 写入的 payload 路径（apk/dex） |

方法清单：

| 方法 | flags | 说明 |
|---|---|---|
| `<init>()V` | 0x10001 | `a="virbox"; b=getSimpleName()` |
| `I5d12baec_00(Landroid/content/Context;)V` | **0x109 native** | 壳入口：native 初始化 |
| `I5d12baec_01(Context,Application,String)V` | 0x109 native | 真实 Application 绑定回调 |
| `I5d12baec_02(Activity,Bundle)V` | 0x109 native | onActivityCreated 上报 |
| `I5d12baec_03(Activity)V` | 0x109 native | onActivityStarted 上报 |
| `I5d12baec_04(Activity)V` | 0x109 native | 回到前台上报 |
| `I5d12baec_05(Network,NetworkCapabilities)V` | 0x109 native | 网络能力变化上报 |
| `I5d12baec_06()Z` | 0x109 native | 查询"是否在前台" |
| `instance30()I` | 0x109 native | 返回内部实例编号 |
| `a(String,String,Z)String` | 0x02 | ABI → `l5d12baec_<abi>.so` 名拼接 |
| `a([B)String` | 0x02 | 字符串解密：逐字节 `^0x69` |
| `a(Object,String)Field` | 0x02 | 沿父类链 `getDeclaredField + setAccessible` |
| `a()V` | 0x02 | 把 `i` 注入回 `LoadedApk.providers`，再反射 `installContentProviders(Context,List)` |
| `b()V` | 0x02 | 取出 `LoadedApk.providers` 存入 `i` 后置空 |
| `c()V` / `d()V` | 0x02 | `d()` = AssetManager 注入 + `ResourcesManager` 字段替换 |
| `a(Context,String)Z` | 0x02 | 探测 asset 是否存在（`assets.open(name).close()`） |
| `a(Context,String,String,String)Z` | 0x02 | asset 复制到私有目录（1024 B 分块 `Arrays.equals` 比对，不同则删了重拷） |
| `a(InputStream,InputStream)Z` | 0x02 | 分块比对 |
| `attachBaseContext(Context)V` | 0x04 protected | **核心：选 .so、加载、拉起真实 Application** |
| `onCreate()V` | 0x01 | 注入资源 + providers + 转发 `h.onCreate()` |
| `getAppContext()Context` | 0x09 static | 返回 `c` |

`attachBaseContext` 反编译还原（关键行均来自字节码，注释为我加）：

```java
protected void attachBaseContext(Context ctx) {
    super.attachBaseContext(ctx);
    this.c = ctx;                                  // 全局 Context
    File dir = ctx.getFilesDir(); dir.mkdir();
    String sub = dir.getAbsolutePath() + "/.ss";   // 私有 so 目录
    new File(sub).mkdir();
    this.e = ctx.getPackageName();

    // 1) 从 AndroidManifest 的 <meta-data> 读真实 Application 类名
    ApplicationInfo ai = ctx.getPackageManager()
            .getApplicationInfo(this.e, 128 /*GET_META_DATA*/);
    Bundle md = ai.metaData;
    if (md != null && md.containsKey("SUPP_NAME")) {
        String d = md.getString("SUPP_NAME");
        if (d.indexOf('.') < 0)      this.d = this.e + "." + d;   // 补包名
        else if (d.startsWith("."))  this.d = this.e + d;
        else                          this.d = d;
    }

    // 2) ABI 选择
    String abi = Build.CPU_ABI;
    boolean x86flag = false;
    if (Build.VERSION.SDK_INT >= 21) {
        String libDir = ai.nativeLibraryDir;                  // .../lib/arm64
        for (String s : Build.SUPPORTED_ABIS) {
            if (s.matches("x86"))    x86flag = true;
            if (s.matches("x86_64")) x86flag = true;
        }
        if (libDir.indexOf("/lib/") >= 0) {
            if (libDir.endsWith("x86"))      abi = "x86";
            else if (libDir.endsWith("x86_64")) abi = "x86_64";
            else if (libDir.endsWith("armeabi")) abi = "armeabi";
            else if (libDir.endsWith("arm64"))   abi = "arm64";
        }
    }
    String name = a(sub, abi, x86flag);      // "l5d12baec" + "_a64.so" / "_a32.so" / "_x64.so" / "_x86.so"

    try {
        if (!a(ctx, name)) {                 // assets 里没有该 .so
            System.loadLibrary("l5d12baec"); // 走 lib/ 下的常规加载（本 APK 无此库 → 失败分支）
            if (x86flag) System.loadLibrary("l5d12baec_x86");
        } else {
            a(ctx, name, sub, "l5d12baec.so");       // asset 复制到 files/.ss/，带完整性比对
            System.load(sub + "/" + "l5d12baec" + ".so");
        }
        I5d12baec_00(ctx);                   // ① native 初始化（解 VBPD、内存 dex）
        this.f = true;

        if (this.d != null && this.d.length() > 0) {
            this.h = (Application) getClassLoader().loadClass(this.d).newInstance();  // ② 反射实例化真实 App
            Method m = this.h.getClass().getDeclaredMethod("attach", Context.class);
            m.invoke(this.h, this);          // ③ 用真实 App 顶替 this 作为 base context
        }
        b();                                  // ④ 保存 LoadedApk.providers
        (this.h != null ? this.h : this)
            .registerActivityLifecycleCallbacks(new l5d12baec$jntm(this));   // ⑤ 生命周期监听
        if (Build.VERSION.SDK_INT >= 24
            && checkCallingOrSelfPermission("android.permission.ACCESS_NETWORK_STATE") == 0) {
            ((ConnectivityManager) getSystemService("connectivity"))
                .registerDefaultNetworkCallback(new l5d12baec$cxk(this));    // ⑥ 网络监听
        }
    } catch (Throwable t) {
        Log.e("virbox", "Not supported abi:" + abi);   // 真实错误串
    }
}
```

`onCreate`：

```java
public void onCreate() {
    if (this.h != null) { c(); d(); a(); }   // 资源注入 + providers 注入
    super.onCreate();
    if (this.h != null) this.h.onCreate();   // 转发给真实 Application（各自 try/catch printStackTrace）
}
```

`d()` 的资源注入细节（反射字段名，全部为解密后字符串）：`new AssetManager()` → `getDeclaredMethod("addAssetPath", String)` → `ensureStringBlocks()` → `ResourcesManager.getInstance()` 后替换 `mActiveResources` / `mAssets` / `mResourceReferences` / `mResourcesImpl`；`a()` 走 `ActivityThread.currentActivityThread()` → `mBoundApplication` → `providers` → `installContentProviders(Context, List)`。即**典型的"双 Application + AssetManager 换血"壳**（Virbox 老版本实现）。

### 3.2 `Lv5d12baec/l5d12baec$jntm;` — super Object（ActivityLifecycleCallbacks 代理）

| 方法 | 说明 |
|---|---|
| `<init>(l5d12baec)V` | `this.b = new Handler()` |
| `a()V` | `handler.removeCallbacks(this.c)` |
| `a(Activity)V` | `new UIHijackingDetect(this, act); handler.postDelayed(runnable, 1000)` |
| `onActivityCreated(Activity,Bundle)` | `I5d12baec_02(act, bundle)` |
| `onActivityStarted(Activity)` | `I5d12baec_03(act)` |
| `onActivityPaused(Activity)` | `if (I5d12baec_06()) I5d12baec_04(act)` |
| `onActivityResumed/Stopped/Destroyed/SaveInstanceState` | 转发 native（`instance30` 路径） |

副作用字符串：`"App has been switched to background"`（第 5 号字符串）与 `"应用已被切换至后台"`（第 234 号），由 3.3 的分支选择。

### 3.3 `Lvirbox/StubApp$activityLifecycleCallbacks$UIHijackingDetect;` — super Object（Runnable）

字段：`a Lv5d12baec/l5d12baec$jntm;`(synthetic) / `b Ljava/lang/ref/WeakReference;`。

`run()`（完整语义）：取 WeakReference 里的 Activity；
```java
Activity v = (Activity) this.b.get();
if (v != null && !v.isFinishing() && !v.isDestroyed())
    this.showUIHijackingWarningInfo(v);       // → Toast
else
    Log.e("[virbox]", "[sub] The activity pointer has been destroyed.");
```
`a(Activity)String`：
```java
return "zh".equals(this.a()) ? "应用已被切换至后台" : "App has been switched to background";
```
`showUIHijackingWarningInfo(Activity)`：
```java
Toast.makeText(act.getApplicationContext(), this.a(act), 0).show();
```

**这是"Activity 劫持/切后台"自检**：启动 1 秒后如果当前 Activity 已不在前台，就弹 Toast 提示"应用已被切换至后台"。它不阻断执行、不退出、不校验签名——纯粹是 Virbox 的**反覆盖层/反注入提示 + 反调试心理战**，可与"防止在别的窗口上被劫持输入卡密"关联。`a()` 的另一实现读 `Resources.getConfiguration().locale.getLanguage()`（第 133 `en`、189 `locale`、233 `zh` 号字符串佐证）。

### 3.4 `Lv5d12baec/l5d12baec$cxk;` — super `Landroid/net/ConnectivityManager$NetworkCallback;`

```java
public void onCapabilitiesChanged(Network n, NetworkCapabilities c) {
    super.onCapabilitiesChanged(n, c);
    l5d12baec.I5d12baec_05(n, c);     // 网络类型/带宽/计费状态上报 native
}
```
用途：壳感知网络变化（用于卡密验证失败/离线判定与"网络连接"UI）。

### 3.5 缺失但 manifest 引用的类（重要）

`AndroidManifest.xml` 里 `android:name="com.nailong.port3.App"`，而 **classes.dex 中不存在该类**；`MainActivity`、`port.PortService`、`androidx.compose.ui.tooling.PreviewActivity` 同样不在壳 DEX 里。→ 全部来自 VBPD 容器解密后的内存 DEX（§5）。

---

## 4. 字符串证据（235 条中的关键项）

分类摘录（编号 = string_ids 索引，可复核 `work_dex/stub_full.txt`）：

**日志/UI**
```
5    App has been switched to background
117  [sub] The activity pointer has been destroyed.
118  [virbox]
99   StubApp.java
100  UIHijackingDetect
171-178 instance00 … instance06, instance30
234  应用已被切换至后台
```

**native 桥（JNI 名，与 .so 里的导出符号一一对应）**
```
8..14  I5d12baec_00 … I5d12baec_06
```

**反射/框架字段（壳技法全暴露）**
```
139 forName            180 invoke           152 getDeclaredField
153 getDeclaredMethod  187 loadClass        188 loadLibrary
209 open               219 setAccessible    151 getConstructor
228 updateConfiguration 214 registerDefaultNetworkCallback
213 registerActivityLifecycleCallbacks
```
（上述之外，XOR 0x69 加密的常量数组解出：`android.app.ActivityThread`、`currentActivityThread`、`mBoundApplication`、`providers`、`installContentProviders`、`mInitialApplication`、`mAllApplications`、`android.app.LoadedApk`、`mApplication`、`mResDir`、`mLoadedApk`、`mPackages`、`mResourcePackages`、`android.app.ActivityThread$PackageInfo`、`addAssetPath`、`Could not create new AssetManager`、`ensureStringBlocks`、`android.app.ResourcesManager`、`getInstance`、`mActiveResources`、`mAssets`、`mResourceReferences`、`mResourcesImpl`、`/lib/`、`/.ss`、`.so`、`attach`、`android.permission.ACCESS_NETWORK_STATE`、`connectivity`、`Not supported abi:`、`SUPP_NAME`）

**ABI 后缀表**：`armeabi` `arm64` `x86` `x86_64` `mips` `mips64` + `_a32.so` `_a64.so` `_x64.so` `_x86.so` `_mips.so` `_m64.so`。

**没有的东西**（同样是证据）：壳 DEX **无任何 URL/域名/IP**、无 `/data/local/tmp`、无 `/proc/self/status`、无 `ptrace`、无 `getSignature`/`PackageInfo.signatures`、无 `DexClassLoader`、无 `dalvik.system.*` 字符串。→ 壳层不做签名校验与 ptrace 反调试；**反调试/校验在 native（l5d12baec_*.so）与 VBPD 容器里**，以及脚本层（§7）。

---

## 5. 加载链精确时序（StubApp → .so → 内存 DEX → 真 App → main.jar/libsu）

```
Zygote fork
  └─ ActivityThread.handleBindApplication
       └─ LoadedApk.makeApplication → 实例化 manifest 里 android:name
            ↓ 实际被改成 v5d12baec.l5d12baec（壳 Application，manifest 已由加固工具改写为间接引用）
          l5d12baec.attachBaseContext(ctx)
            ├─ files/.ss 建目录
            ├─ meta-data SUPP_NAME → 真实类名 com.nailong.port3.App
            ├─ 选 ABI → "l5d12baec_a64.so"（assets 内明文 ELF）
            ├─ 若 assets 存在 → 复制到 files/.ss/l5d12baec.so（1024B 分块比对，防篡改）
            ├─ System.load("…/.ss/l5d12baec.so")
            │     └─ JNI_OnLoad → 解密 classes.dex 尾部 VBPD 段
            │           → 内存中拼出完整 dex → InMemoryDexClassLoader/DefineClass
            │           → 向壳注册 I5d12baec_00..06 / instance30 的 native 实现
            ├─ I5d12baec_00(ctx)          // native 初始化、解密、注入完成
            ├─ ClassLoader.loadClass("com.nailong.port3.App").newInstance()
            ├─ reflect "attach"(Context)  // 真 App 接管 base context
            ├─ b()                        // 抽出 LoadedApk.providers
            ├─ registerActivityLifecycleCallbacks(jntm)  // 生命周期上报
            └─ registerDefaultNetworkCallback(cxk)       // 网络能力上报
          l5d12baec.onCreate()
            ├─ d() AssetManager.addAssetPath(payload) + ResourcesManager 字段替换
            ├─ a() installContentProviders(ctx, 原 providers)   // 把真 App 的 Provider 装回去
            └─ com.nailong.port3.App.onCreate()
```

`main.jar` 的位置：它**不参与 dex 加载**，是 app 运行时用 root 身份通过 `app_process` 拉起的独立 libsu 服务端（`RootServerMain`），用于"需要 ROOT 权限才能部署端口规则"的 IPC 通道（`IRootServiceManager` Binder）。`assets/main.jar` → 解到私有目录 → `app_process -Djava.class.path=… /system/bin com.topjohnwu.superuser.internal.RootServerMain daemon`。

---

## 6. `work_jar/classes.dex`（main.jar 内，6,652 B / 5 类 / 62 方法 / 138 字符串）

**它不是应用 UI，而是 topjohnwu libsu 的 root 服务端。** 完整方法级证据：

| 类 | 结构 | 关键行为 |
|---|---|---|
| `Lcom/topjohnwu/superuser/internal/RootServerMain;` | extends `ContextWrapper` | `<clinit>` 反射缓存 `android.os.ServiceManager.getService(String)` 与 `ContextWrapper.attachBaseContext(Context)`；`main(String[])` 分派 `"start"` / `"stop"` / `"daemon"`（其余打印 `"Unknown action"`） |
| `Lcom/topjohnwu/superuser/internal/a;` | Binder proxy | `IRootServiceManager` 客户端：`a(I)V`、`b(ComponentName,I)V` |
| `Lcom/topjohnwu/superuser/internal/b;` | extends `Binder` | 服务端 stub |
| `Lcom/topjohnwu/superuser/internal/c;` | interface (0x601) | `IRootServiceManager` 接口 |
| `Lcom/topjohnwu/superuser/internal/d;` | extends `Resources` | 覆盖 `getBoolean`，`getImpl`/`setImpl`（绕 Android 11+ Resources 兼容） |

字面量证据（可直接 grep）：`"libsu-"`、`"com.topjohnwu.superuser.internal.IRootServiceManager"`、`"IPC"`、`"Error in IPCMain"`、`"Failed to create package context as user: "`、`"com.lge.systemservice.core.integrity.IntegrityManager"`、`"mSystem"`、`ActivityThread.systemMain`、`getSystemContext`、`createPackageContextAsUser`。

→ 说明应用确有"以 root/system 身份常驻服务"的能力设计；与 `plugon`/`nlg_guard` 里 `id -u == 0` 的前置检查和 `/data/local/nl_cred` 的写入路径一致。

---

## 7. native 侧事实（只做交叉验证，细节归 02-native-elf.md）

- `assets/l5d12baec_a64.so` 内可见 `"Virbox Protector"` 残串（`roteVirbox Protector`），即壳运行时本体；被复制为 `files/.ss/l5d12baec.so` 后 `System.load`。
- `lib/arm64-v8a/libcore.so` **不是壳**：导出 `Java_app_greyshirts_firewall_proxy_ProxyWorker_nativeStart/Stop/Probe/SetLogging/nativeNotifyDnsResolved`、C++ 符号 `ProxyWorker::processTcpSynPacket` / `tunOnInput` / `protectSocket` / `requeryAction` / `onDnsResolvedCmd`、`TCPClient/UDPClient::getProxyLocalPort`。→ **NetGuard 派生的用户态 TCP/UDP 代理 + TUN 引擎**，"端口规则"的实际执行体。
- 壳层无 `ptrace`/`/proc` 字符串 → 反调试发生在 .so 与脚本层。

---

## 8. HTML/JS（解密后明文，最高价值项）

三个页面均为**明文 HTML**（无二次加密），由 WebView 以 `file:///android_asset/` 或解压后的私有路径加载。

### 8.1 `auth.html`（11,942 B）— 卡密授权页

标题 `奶龙端口 · 授权验证[]`。硬编码常量：

```js
var t = "85555";              // app id
var e = "0kDDHZD94t4pt6dn";   // 签名密钥（前端可见 = 可离线伪造）
var n = "http://wy.llua.cn/api/?id=kmlogon";   // 验证接口（明文 HTTP）
```

签名算法（内嵌 MD5 实现，非 WebCrypto）：
```
sign = MD5("kami=" + kami + "&markcode=" + markcode + "&t=" + ts + "&" + e)
GET  http://wy.llua.cn/api/?id=kmlogon&app=85555&kami=…&markcode=…&t=…&sign=…
```
- 机器码：`localStorage["nl_markcode"]`，14 位 `[a-z0-9]` 随机串（首启生成后持久化）；
- 成功判定：`String(resp.code) === "200"` → 存 `nl_kami` → `location.href = "naillong://pass"`（自定义 scheme，通知原生层放行）；
- 页面加载时 `localStorage.removeItem("nl_auth_ok")`（每次强制重新验证）；
- 超时 12 s，`fetch(..., {headers:{Accept:"application/json"}})`；
- 文案：`正在验证，请稍候…` / `✅ 验证成功，正在进入…` / `❌ …` / `网络超时，请重试` / `卡密不能为空` / `奶龙端口` / `授 权 验 证` / `进 入` / `请输入卡密以继续` / `© 奶龙端口 · 授权系统` / `购买卡密`；
- 购买跳转：`https://luoyefk.com/shop/nailongdk`（`window.NL.openUrl` 或 `location`）。

### 8.2 `preview.html`（114,576 B）— 主控制台（`<title>Nailong Kernel</title>`，4 个内联 script）

**同一套卡密体系在前端出现第二次**（冗余校验）：
```js
o = "http://wy.llua.cn/api/?id=kmlogon";  i = "85555";  a = "0kDDHZD94t4pt6dn";
E = "http://wy.llua.cn/api/?id=notice";   // 公告
GET E + "&app=" + 85555 + "&t=" + ts      // cache:"no-store", 10s, 失败文案 "公告加载超时，点击重试"
```
公告解析字段：`vip` `days` `expire_time` `expiretime` `end_time` `bindtime` `addtime` `create_time`。

**设备指纹字段**（随验证/公告上报）：`devAbi` `devAndroid` `devBrand` `devMark` `devMem` `devModel` `devOs` `devRoot` `devSdk` `devScreen`。

**localStorage 键**：`nl_remember` `nl_perf_mode` `nl_hz_rate` `nl_hz_id` `nl_offline_on` `nl_game_pkg` `nl_kami` `nl_mark_on`。

**WebView JS Bridge（`window.NL.*`，由原生 `@JavascriptInterface` 注入）**：

| 方法 | 参数 | 返回/语义 |
|---|---|---|
| `runSceneCmd(cmd, arg)` | `"refresh list"` / `"refresh set <id>"` / `"status"` | 返回 `OK/DONE/SUCCESS` 或 `ERR/FAIL`；刷新率与规则下发主通道 |
| `runExtScript(script)` | 脚本名，如 `nl_hz_r120.sh` | 执行 assets/私有目录脚本 |
| `launchApp(pkg)` | 包名 | 拉起目标游戏 |
| `setMark("1"/"0")` | 水印开关 | 悬浮球/水印 |
| `showPip` | — | 画中画 |
| `nlSetOffline` / `nlRunOffline` / `nlRunInit` | — | 离线模式、初始化（自动软重启） |
| `toast(msg)` / `openUrl(url)` | — | UI/外链 |

桥接 shim：`function a(t,e){ return window.NL[t](String(e)); }`。
返回码全集：`OK` `DONE` `SUCCESS` `ERR` `FAIL` `NO_ROOT` `NOT_ROOT` `BAD_NAME` `DEL_FAIL` `NOT_FOUND` `NO_CRED` `NO_GAME_DIR` `SAVED` `VIP` `ONLINE` `__EMPTY__`。

**`preview_3.js`（刷新率模块）**：`RATES = ["185","165","120","144","90","60"]`；注释 `刷新率驱动改造：不再写死 id，点击时用 idmap.sh 实时反查`；解析 `runSceneCmd("refresh list")` 返回行 `/^(\d+)\|[^|]*?(\d+)Hz/i` 得 `HZ_CACHE`，再 `runSceneCmd("refresh set " + id)`；失败回退 `runExtScript("nl_hz_r" + rate + ".sh")`；另有 `runSceneCmd("status")`。

**`preview_2.js`**：水印开关写 `nl_mark_on` → `window.NL.setMark("1"/"0")`，按钮文案 `关闭水印` / `开启水印`。

**页面中文文案（原文引用）**：
`奶 龙 端 口` / `频道@nailongWa` / `网络连接` `未连接` / `Mbps 下行` / `ms 延迟` / `ms 抖动` / `悬浮球与水印` `启动` `关闭` / `公告 · NOTICE` / `打开验证页 · 浏览器` / `ROOT 模式` `需要 ROOT 权限才能部署端口规则` / `游戏初始化` `上游戏前必须先点我自动重启一次，重启后再点规则，否则可能卡顿⚠️` / `大厅点击我开启规则` / `点初始化等待10秒左右自动重启后进入游戏大厅点击该规则` / `目标应用` `尚未选择应用` `点击右侧按钮选择包名` / `关闭端口 · 下号后清理并重启` `软重启清理环境 不会对您的root/临时root权限造成影响` / `卡密与应用` `卡密状态` `未验证` `当前卡密` `未填写` `到期时间` `剩余时长` `绑定机器码` `验证` / `刷新` `复制机器码` / `日志报告` `切换规则与启动游戏记录` / `规则` `我的账户` `未激活` `卡密未验证` `机器码 · ——` / `软件设置` `页面动效` `通知提醒` / `运行状态` `已加载规则` `当前模式` `在线规则` `服务器状态` / `选择账号` `读取中…` `点击账号即恢复登录态（不会自动启动游戏）` `保存当前账号`。

### 8.3 `liquid_glass_mark.html`（6,469 B）— 悬浮水印层

玻璃拟态小徽标页，唯一实质文案 `奶龙端口已连接`；由原生以悬浮窗/Surface 叠加显示（对应 `setMark`）。

### 8.4 URL / 域名 / 接口全表

| 类型 | 值 | 出处 |
|---|---|---|
| 卡密验证接口 | `http://wy.llua.cn/api/?id=kmlogon` | auth.html、preview.html |
| 公告接口 | `http://wy.llua.cn/api/?id=notice` | preview.html |
| 域名 | `wy.llua.cn`（明文 HTTP，无 TLS） | 同上 |
| 购买/发卡 | `https://luoyefk.com/shop/nailongdk` | auth.html |
| 域名 | `luoyefk.com` | 同上 |
| app id | `85555` | 两个页面 |
| 签名密钥 | `0kDDHZD94t4pt6dn` | 两个页面（前端硬编码） |
| 深链 scheme | `naillong://pass` | auth.html |
| 频道标识 | `@nailongWa` | preview.html 文案 |
| IP | **无**（全库无裸 IP） | — |

---

## 9. 脚本层（解密后，`dec_assets\`）

所有 `.sh` 双层混淆：随机 `_cqXXXXXXXX` 变量 + `printf %b` 八进制字符串 + 尾部 `base64(gzip(bash))`（字符集替换 `.`→`+`、`_`→`/`）。已成功解出末行负载。

**自保护（脚本级反调试，退出码可枚举）**：`TracerPid != 0` → `exit 131`；`SHELLOPTS` 含 `xtrace` → `132`；`LD_PRELOAD`/`LD_DEBUG` 非空 → `133`；尾行校验和错 → `121`。

| 脚本 | 解出后的关键内容 |
|---|---|
| `nl_hz_r185.sh` | `CORE=/data/media/0/nailong_scene_core`；`LOG=/sdcard/nl_hz.log`；`TARGET=185`；`ID=$(sh "$CORE/lib/refresh.sh" list | awk -F'[ |]' …)`；`sh "$CORE/lib/refresh.sh" set "$ID"`。r60/90/120/144/165 同构 |
| `nl_unlock.sh` | `sh "$CORE/main.sh" unlock`（先采基线快照再下发） |
| `nl_restore.sh` / `nl_clear_before.sh` / `offline_mode.sh` / `stop_offline.sh` | 同上，转调 `$CORE/main.sh <子命令>` |
| `nlg_guard`（上号器核心） | 头注释：`nlg_shao - 跨设备账号保存/恢复引擎 (上号器核心)`；协议 `list` / `save <名字>` / `restore <名字>` / `del <名字>`；`CRED_MAIN=/data/local/nl_cred`、`CRED_BAK=/data/local/tmp/.gamecred`、`CRED_FILES="itop_login.txt jwt_token.txt login.txt"`；`id -u != 0 → NO_ROOT`；遍历 `/data/data/*` 找游戏目录 |
| `plugon`（存号器） | `PKG="com.tencent.tmgp.codev"`（腾讯《三角洲行动》）、`ROOT_MAIN=/data/local/nl_cred2`、`ROOT_BAK=/data/local/tmp/.nlcred2`、`CRED_LIST="files/itop_login.txt files/jwt_token.txt shared_prefs/itop.xml shared_prefs/lastUserId.xml"` |
| `init_setup.sh` | 含 base64 串 `rZUz9BtYAF0w1QMINJ7j_lLOnEK4xRb.5HDykT6vVad2pX38mhWqCGfiogeSuscP`、时间戳 `1742978154` |

**未决**：`$CORE`（`/data/media/0/nailong_scene_core`，含 `main.sh`、`lib/refresh.sh`、`idmap.sh`）**不在 APK assets 中**，因此是运行时下载或由加密 DEX 内的逻辑解包落盘——这是唯一尚未闭合的证据缺口（见 §12）。

---

## 10. resources.arsc / res

- 包名 `com.nailong.port3`；字符串池 7,057 条；`0x7f090001`(DEFAULT) = **`奶龙端口`**（app label）。
- 主题/图标：manifest 未指定自定义 `android:theme`，走 Compose + appcompat 默认（`Theme.AppCompat` 系）；图标为默认 mipmap 集。
- **资源里没有任何 URL / shell 命令 / 设备路径**（全表扫描后仅命中 appcompat 多语言样板，含波兰语/克罗地亚语/阿塞拜疆语串）。
- `res/` 共 90 个文件，仅 appcompat/compose：`layout/custom_dialog.xml`、`layout/notification_*`、`drawable*/`、`mipmap-*/`。**无 `res/raw/`，无 `res/xml/`（即无 `network_security_config.xml`）** → 明文 HTTP 因 `usesCleartextTraffic="true"` 全局放行。

---

## 11. 防护与反分析清点

| 层次 | 手段 | 证据 |
|---|---|---|
| Manifest | `debuggable=true`（反而利于动态分析）、`allowBackup=true`、`extractNativeLibs=true` | AndroidManifest.xml |
| DEX | Virbox Protector：双 Application + AssetManager 换血 + providers 重装 + so 释放到 `files/.ss` 并 1024B 块校验 | §3.1 `d()`/`a()`/`a(...)Z` |
| DEX | 应用 DEX 加密为 `VBPD` 容器贴在壳 DEX 尾部，仅内存解密 | §2 |
| 字符串 | 壳内敏感常量 XOR 0x69 | `a([B)String` |
| UI | Activity 劫持/切后台 1s 检测 → Toast 告警 | §3.3 |
| 网络 | 网络能力回调上报 native（离线/带宽判定） | §3.4 |
| 脚本 | TracerPid / SHELLOPTS / LD_PRELOAD / 尾行校验和，退出码 121/131/132/133 | §9 |
| 业务 | 卡密 + 机器码绑定（`nl_markcode`），但**密钥与算法全在前端** | §8.1 |
| 缺失 | 无签名校验、无 ptrace、无 /proc 扫描（Java 层）、无 SSL Pinning（接口是明文 HTTP） | 235 条字符串全表 |

---

## 12. 动态脱壳配方（可直接执行）

前置：`debuggable=true`，直接 `adb shell am start` 即可 attach；root 设备更佳（`plugon` 需要）。

**A. Java 层（最快拿到真实 Application 类名与 ClassLoader）**
```javascript
Java.perform(function () {
  var App = Java.use("v5d12baec.l5d12baec");
  // ① 真实 App 类名（字段 d）
  App.attachBaseContext.implementation = function (ctx) {
    this.attachBaseContext(ctx);
    console.log("[*] SUPP_NAME class = " + this.d.value);
    console.log("[*] pkg = " + this.e.value);
  };
  // ② 截获 loadClass("com.nailong.port3.App") 与 newInstance
  var CL = Java.use("java.lang.ClassLoader");
  CL.loadClass.overload("java.lang.String").implementation = function (n) {
    var c = this.loadClass(n);
    if (n.indexOf("nailong") >= 0) console.log("[+] loadClass " + n + " -> " + c);
    return c;
  };
  // ③ 内存 DEX 落盘：任何 InMemoryDexClassLoader/DexClassLoader 的 cookie
  try {
    var IMD = Java.use("dalvik.system.InMemoryDexClassLoader");
    IMD.$init.overload("[Ljava.nio.ByteBuffer;", "java.lang.ClassLoader")
      .implementation = function (bufs, parent) {
        console.log("[+] InMemoryDexClassLoader, buffers=" + bufs.length);
        // bufs[i] 即明文 dex，dump 到 /data/local/tmp/
        return this.$init(bufs, parent);
      };
  } catch (e) {}
  // ④ 卡密走查
  var S = Java.use("android.webkit.WebView");
  S.loadUrl.overload("java.lang.String").implementation = function (u) {
    console.log("[webview] " + u); return this.loadUrl(u);
  };
});
```
补充：直接用 `/proc/<pid>/maps` + `frida -U -f com.nailong.port3 -l dump.js` 扫 `r-x` 匿名段里的 `dex\n035` 魔数（VBPD 解密后通常是匿名 mmap），用 `Memory.scan` 匹配 `64 65 78 0a 30 33 35 00` 后按 `file_size` 落盘——不依赖具体类名，最稳。

**B. Native 层（若 A 失败，VBPD 由 .so 解密）**
- 目标库：`files/.ss/l5d12baec.so`（= `assets/l5d12baec_a64.so`）。
- 断点/插桩点（按优先级）：
  1. `JNI_OnLoad`（拿到 `JavaVM`，随后 `RegisterNatives` 会暴露 `I5d12baec_00..06`、`instance30` 的函数地址 → 直接在 `I5d12baec_00` 下断，此处即解密完成点）；
  2. `android::DexFile::Open` / `OpenMemory` / `dex::DexFileLoader::Open`（libart）；
  3. 搜索 `VBPD` 常量 `56 42 50 44` 在 .so 中的引用 → 定位解密函数；
  4. 常见容器解析 api：`ziparchive`/`memcpy` 大块写入后紧跟 `__android_log_print` 或 `mprotect(PROT_READ|PROT_EXEC)`。
- Frida native hook 骨架：
```javascript
var m = Process.findModuleByName("l5d12baec.so");
var p = Memory.scanSync(m.base, m.size, "56 42 50 44")[0];   // "VBPD"
console.log("VBPD ref @ " + p.address);
Interceptor.attach(m.base.add(0x0 /* 解密函数偏移，IDA 定位后回填 */), {
  onEnter: function (a) { this.dst = a[1]; this.len = a[2].toInt32(); },
  onLeave: function (r) {
    var f = new File("/data/local/tmp/dump.dex", "wb");
    f.write(Memory.readByteArray(this.dst, this.len)); f.flush(); f.close();
  }
});
```
- 备选：`frida-dexdump -p <pid>` / `FRIDA_SCRIPT` 全内存搜 dex 魔数（对 VBPD 尾部拼装型同样有效）。

**C. 资产层（已可离线完成，无需设备）**
```bash
python decrypt_assets.py            # pt[i] = ct[i] ^ ((0x58 + 0x86*i) & 0xFF)
unzip dec_assets/main.jar classes.dex
```
`$CORE`（`/data/media/0/nailong_scene_core`）在设备上 `adb pull /data/media/0/nailong_scene_core` 即可补齐最后一块（`main.sh` / `lib/refresh.sh` / `idmap.sh`）。

---

## 13. 未决问题

1. `kqkticwjgzy.dat`（816 B）未展开（Lead 降级）；从命名与体积看更像机器码/设备指纹种子或本地许可证缓存。
2. `assets/nl_plat/platform.mtk_v2.sh`（联发科平台专用脚本）未解密展开——`dec_assets` 中缺失对应明文，需补跑一次解密。
3. `/data/media/0/nailong_scene_core` 的下发来源（远端 URL 不在前端可见范围内，可能在加密 DEX 的 Kotlin 常量里）→ 需 §12-A 拿到明文 dex 后 `strings` 搜 `http`.
4. `com.nailong.port3.port.PortService` 的 iptables 规则细节在明文 DEX 内，未取到。

---

## 结论

- **classes.dex 是纯壳**：4 个类、140 个方法、235 条字符串，合法 DEX 数据只到偏移 `0x413C`，其后 9,129,370 字节是以 `VBPD` 为魔数的加密应用 DEX；壳由 Virbox Protector 生成（`assets/l5d12baec_{a64,a32,x64,x86}.so`，内嵌 `"Virbox Protector"` 残串）。
- **加载链**：`l5d12baec.attachBaseContext` → 读 manifest meta-data `SUPP_NAME` 得真实类名 → 按 ABI 选 `l5d12baec_*.so` → 复制到 `files/.ss/l5d12baec.so`（1024 B 分块校验防替换）→ `System.load` → native `I5d12baec_00` 解密 VBPD 并在内存中 DefineClass → 反射 `loadClass("com.nailong.port3.App").newInstance()` + `attach(Context)` 顶替 → `b()` 抽 `LoadedApk.providers` → `d()` 换 AssetManager/ResourcesManager → `a()` 反射 `installContentProviders` 装回 → 转发 `onCreate`。全程无 `DexClassLoader` 字符串，走的是内存 dex + 类加载器替换。
- **壳层不做签名校验、不做 ptrace、无 `/proc` 扫描、无 SSL Pinning**；唯一"防护"是 1 秒后检测 Activity 是否在前台，不在就 Toast `应用已被切换至后台`（`UIHijackingDetect`），以及 `cxk` 把网络能力变化上报 native。
- **`main.jar` 已解密为 ZIP，仅含 6,652 B 的 `classes.dex`，内容是 topjohnwu libsu 的 `RootServerMain`**（`IRootServiceManager`、`app_process`、`libsu-`、LG Integrity 兼容）——它是 root 侧常驻 IPC 服务端，**不是应用 UI**，也不参与 dex 加载。
- **业务真身**：`奶龙端口` = ROOT 游戏调优/端口工具。卡密验证走 `http://wy.llua.cn/api/?id=kmlogon`（app=85555，前端硬编码密钥 `0kDDHZD94t4pt6dn`，`sign=MD5(kami&markcode&t&key)`，机器码 `nl_markcode` 14 位随机串，成功回 `naillong://pass`）；公告走 `?id=notice`；发卡站 `https://luoyefk.com/shop/nailongdk`。
- **能力面**：`libcore.so` 是 NetGuard 派生的用户态 TCP/UDP 代理 + TUN 引擎（"端口规则"执行体）；刷新率/性能脚本落在 `/data/media/0/nailong_scene_core`（`main.sh unlock`、`lib/refresh.sh set <modeId>`，185/165/144/120/90/60 Hz）；`plugon`/`nlg_guard` 是《三角洲行动》(`com.tencent.tmgp.codev`) 的**账号凭据存/取器**（`itop_login.txt`、`jwt_token.txt`、`/data/local/nl_cred`），即"上号器"。
- **风险面**：接口为明文 HTTP 且签名密钥在前端硬编码 → 卡密体系可离线伪造；应用 `debuggable=true` + `allowBackup=true` → 任意调试与数据导出；脚本层自保护可被静态绕过（退出码 121/131/132/133 全在明文分支里）；native 代理 + root 常驻服务 + 凭据搬运构成高权限攻击面。
- **脱壳最短路径**：`frida -U -f com.nailong.port3`，hook `v5d12baec.l5d12baec.attachBaseContext` 取 `d`（真实类名），并在 `dalvik.system.InMemoryDexClassLoader` 构造处 dump ByteBuffer；native 备选在 `l5d12baec.so` 中搜 `56 42 50 44` 定位解密函数，在 `RegisterNatives` 注册的 `I5d12baec_00` 处设断。
