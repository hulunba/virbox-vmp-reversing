# 奶龙端口 (com.nailong.port3) IOC 与检测清单

> 样本：`样本.apk`（SHA256 `5414473391c9fa8765ebec83d3ab91860623caf5b6a7ed9e8cb83610fdd7d214`，MD5 `8f0bcb83c9a38114b457bbb9138ccca9`）

## 1. 静态 IOC（文件层面）

| 类型 | 值 | 说明 |
|---|---|---|
| 包名 | `com.nailong.port3` | 应用 ID |
| 应用名 | `奶龙端口` | versionName 3.7 / versionCode 1 |
| 加固壳 | Virbox Protector（深思数盾） | stub DEX 类 `virbox.StubApp` / `v5d12baec.l5d12baec` |
| 加密资产头 | `7B FF 4B 99 09 85 08 67 E5 21 F6 73 CE 09 DF 5A` | 流密码 `pt[i]=ct[i]^((0x58+0x86*i)&0xFF)` |
| VBPD 容器 | `56 42 50 44`（"VBPD"） | classes.dex 尾部 0x413C 起 9,129,370B 满熵 |
| ELF PT_NOTE | `name="Virbox Protector\0"`, `type=0x65746f72` | 6 个 so 均带 |
| 假 DEX 诱饵 | 316B，`com.fakeClass`/`fakeClass.java` | l5d12baec_*.so 内 4 处 |
| libcore.so SHA256 | `e98b372f12187ec5ca79556bc73511fa997ada68eb4dba79fe824ba07a1842c6` | 壳本体 |
| 真业务 native | `Java_app_greyshirts_firewall_proxy_*` | NetGuard VPN/代理胶水（残留符号） |

## 2. 运行时 IOC（root 真机脱壳后）

| 类型 | 值 | 说明 |
|---|---|---|
| 解密 DEX 落盘 | `/data/data/com.nailong.port3/files/ss/vbp_real_<pid>_0..7.dex` | 8 个真 DEX |
| 假诱饵 | `/data/data/.../files/ss/vbp.dex`（316B） | 混淆视线 |
| 目标游戏 | `com.tencent.tmgp.codev`（三角洲行动） | ModelsKt.TARGET_PKG 明文 |
| 存号器根目录 | `/data/local/nl_cred2`（主）/ `/data/local/tmp/.nlcred2`（备） | plugon 脚本 |
| 换号器根目录 | `/data/local/nl_cred` / `/data/local/tmp/.gamecred` | nlg_guard 脚本 |
| 被窃凭证文件 | `files/itop_login.txt` + `files/jwt_token.txt` + `shared_prefs/*.xml` | 游戏登录态/JWT |
| 离线模式锁 | `/data/local/tmp/nl_offline.lock` + `nl_offline_self.sh` | offline_mode.sh 单实例 |
| 性能调频核心 | `/data/media/0/nailong_scene_core/main.sh` | 运行时下发（非 APK 内） |

## 3. 网络 IOC

| 类型 | 值 | 说明 |
|---|---|---|
| 卡密验证 | `http://wy.llua.cn/api/?id=kmlogon` | auth.html + preview.html |
| 公告接口 | `http://wy.llua.cn/api/?id=notice` | preview.html |
| 购买页 | `https://luoyefk.com/shop/nailongdk` | auth.html |
| 本地验证服务器 | `127.0.0.1:38666`（BASE_PORT=0x970a） | VerifyServer 内嵌 HTTP |
| 本地验证接口 | `GET /verify?format=json` → `{ok}` | checkRules() |
| 离线模式端口 | 游戏 UID 的 tcp+udp `17500` | iptables DROP 死循环 |

## 4. 命令/行为 IOC

| 类型 | 值 | 说明 |
|---|---|---|
| iptables 链 | `WSFG_IN` / `WSFG_OUT` / `WSFG_DOM` | 端口规则链 |
| 系统链白名单 | `bw_* fw_* oem_* st_* tc_* tetherctrl_*` | init_setup.sh 清空时跳过 |
| hosts 屏蔽标记 | `WSFG_BLOCK` / `# BLOCK` | /etc/hosts 屏蔽行 |
| 内核参数清零 | `echo 0 > /proc/sys/kernel/kptr_restrict` 等 | init_setup.sh 独有 |
| 崩溃桩 | `0xdead1401`(签名) / `0xdead7001`(完整性) / `0xdead2008`(反模拟器) | 内存扫描 |
| 反调试 | fork 监护进程 ptrace 主进程 | `already traced by` |

## 5. 检测规则

- **YARA**：`rules/yara_virbox_nailong.yar`（9 条规则，覆盖加密资产头/VBPD/PT_NOTE/假DEX/存号器/离线模式/清规则/崩溃桩/stub）
- 匹配建议：对 APK 全文件跑 `Virbox_StreamCipher_EncryptedAsset` + `Virbox_VBPD_Container`；对解包 lib 跑 `Virbox_Protector_PTNote_ELF` + `Virbox_FakeDex_Decoy`；对解出脚本跑 `NailongPort_CredStealer_Script` 等。

## 6. 风险定性

- **核心功能**：一款针对《三角洲行动》的 **root 游戏辅助/账号工具**，集「网络端口规则（VPN 式 iptables 防火墙）+ 账号凭证窃取/换号（存号器）+ 离线强掉线 + 一键清空拦截规则 + 性能调频」于一体。
- **最高风险点**：`plugon`/`nlg_guard` 把游戏的 `itop_login.txt`（登录态）+ `jwt_token.txt`（JWT）+ 完整 `shared_prefs`/`databases` 拷贝到 `/data/local/` 全局可读（chmod 777）目录，并支持打包导出（`tar.gz`）——**即账号交易/盗号的完整交付格式**，任何同机 root 进程均可读取。
- **次要风险**：`init_setup.sh` 一键清空所有第三方 iptables 链 + hosts 屏蔽 + 内核参数（kptr_restrict/dmesg_restrict/suid_dumpable/core_pattern 清零）+ 重启 zygote；`offline_mode.sh` 死循环强制游戏掉线。
