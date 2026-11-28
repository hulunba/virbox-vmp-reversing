/*
 * ============================================================
 *  奶龙端口 (com.nailong.port3) / Virbox Protector 检测规则
 * ============================================================
 * 逆向来源：<样本>.apk（SHA256 5414473391c9fa8765ebec83d3ab91860623caf5b6a7ed9e8cb83610fdd7d214）
 * 适用对象：APK / 解包后的 assets / lib 下的 ELF / 内存 dump
 *
 * 关键结论（可复用的 Virbox/奶龙端口 指纹）：
 *   1. 资产加密 = 线性流密码：pt[i] = ct[i] ^ ((0x58 + 0x86*i) & 0xFF)
 *      16 字节文件头固定：7B FF 4B 99 09 85 08 67 E5 21 F6 73 CE 09 DF 5A
 *   2. classes.dex 合法段止于 0x413C，之后是 VBPD 容器（magic "VBPD"，8.0 满熵）
 *   3. ELF PT_NOTE 硬指纹：namesz=0x14, type=0x65746f72("rote"), name="Virbox Protector\0"
 *   4. 崩溃桩地址（运行时构造，出现在内存）：0xdead1401=签名校验 / 0xdead7001=完整性 / 0xdead2008=反模拟器
 *   5. 存号器脚本特征：ROOT_MAIN="/data/local/nl_cred2"、CRED_LIST 含 itop_login.txt/jwt_token.txt
 * ============================================================
 */

/* ---------- 1. Virbox 流密码加密资产（APK 内 assets） ---------- */
rule Virbox_StreamCipher_EncryptedAsset
{
    meta:
        description = "Virbox 线性流密码加密资产，密钥流 k[i]=(0x58+0x86*i)&0xFF"
        author = "coldcoffee / cc-rs-reverse-engineering"
        target  = "奶龙端口 7.8 (com.nailong.port3)"
    strings:
        $head16 = { 7B FF 4B 99 09 85 08 67 E5 21 F6 73 CE 09 DF 5A }
    condition:
        $head16 at 0
}

/* ---------- 2. VBPD 容器（classes.dex 尾部解密后的业务 DEX 载荷） ---------- */
rule Virbox_VBPD_Container
{
    meta:
        description = "Virbox VBPD 加密容器，合法 DEX 之后 8.0 满熵区，magic 'VBPD'"
        author = "coldcoffee"
    strings:
        $vbpd = "VBPD"
    condition:
        $vbpd
}

/* ---------- 3. Virbox Protector ELF PT_NOTE 指纹 ---------- */
rule Virbox_Protector_PTNote_ELF
{
    meta:
        description = "Virbox Protector 加固 ELF 的 PT_NOTE 指纹"
        author = "coldcoffee"
    strings:
        $name = "Virbox Protector"
        $rote = { 72 6F 74 65 }            // "rote" (type 0x65746f72 小端)
        $note = { 14 00 00 00 }             // namesz = 0x14
    condition:
        uint32(0) == 0x464C457F or         // \x7fELF
        ( $name and $rote )
}

/* ---------- 4. 假 DEX 诱饵（l5d12baec_*.so 内 316B 假类） ---------- */
rule Virbox_FakeDex_Decoy
{
    meta:
        description = "Virbox 壳 ELF 内嵌入的 316B 假 DEX 诱饵"
        author = "coldcoffee"
    strings:
        $magic = { 64 65 78 0A 30 33 35 00 }   // "dex\n035\0"
        $fake  = "com.fakeClass"
    condition:
        $magic and $fake
}

/* ---------- 5. 存号器（游戏账号窃取/换号）脚本特征 ---------- */
rule NailongPort_CredStealer_Script
{
    meta:
        description = "奶龙端口存号器/换号器脚本（针对三角洲行动 com.tencent.tmgp.codev 的登录凭证窃取）"
        author = "coldcoffee"
        ref    = "assets/plugon + assets/nlg_guard（解密后）"
    strings:
        $root_main  = "/data/local/nl_cred2"
        $root_bak   = "/data/local/tmp/.nlcred2"
        $cred_list  = "files/itop_login.txt"
        $jwt        = "files/jwt_token.txt"
        $target_pkg = "com.tencent.tmgp.codev"
        $ok_save    = "OK:SAVE:"
        $ok_restore = "OK:RESTORE:"
        $chattr     = "chattr -i"
        $chown777   = "chmod 777"
    condition:
        ( $root_main or $root_bak ) and $target_pkg and ( $ok_save or $ok_restore )
        or ( $cred_list and $jwt and $target_pkg )
}

/* ---------- 6. 离线模式（强制游戏掉线的 iptables 死循环） ---------- */
rule NailongPort_OfflineMode_Script
{
    meta:
        description = "奶龙端口离线模式，iptables 死循环封游戏端口 17500"
        author = "coldcoffee"
        ref    = "assets/offline_mode.sh"
    strings:
        $port    = "17500"
        $dport   = "--dport 17500"
        $owner   = "--uid-owner"
        $lock    = "/data/local/tmp/nl_offline.lock"
        $selfsh  = "nl_offline_self.sh"
    condition:
        $owner and $dport and ( $lock or $selfsh )
}

/* ---------- 7. 清空 iptables / hosts 拦截（一键清规则） ---------- */
rule NailongPort_ClearRules_Script
{
    meta:
        description = "奶龙端口一键清空 iptables/ipset/hosts/tc 拦截规则"
        author = "coldcoffee"
        ref    = "assets/nlg_clear + assets/init_setup.sh（解密后）"
    strings:
        $wsfg_in   = "WSFG_IN"
        $wsfg_out  = "WSFG_OUT"
        $wsfg_dom  = "WSFG_DOM"
        $ipset     = "ipset flush"
        $restore   = "[恢复] 网络已还原"
        $snapshot  = "before_clear_v"
        $zygote    = "setprop ctl.restart zygote"
    condition:
        ( $wsfg_in and $wsfg_out ) and ( $ipset or $restore or $snapshot )
}

/* ---------- 8. 崩溃桩（内存扫描，Virbox 反篡改三档地址） ---------- */
rule Virbox_Tamper_CrashStub_Memory
{
    meta:
        description = "Virbox 反篡改崩溃桩（内存 dump 中检测），0xdead 前缀 + 错误码"
        author = "coldcoffee"
    strings:
        $sig   = { 01 14 AD DE 00 00 00 00 }   // 0xdead1401 小端
        $integ = { 01 70 AD DE 00 00 00 00 }   // 0xdead7001 小端
        $emu   = { 08 20 AD DE 00 00 00 00 }   // 0xdead2008 小端
    condition:
        $sig or $integ or $emu
}

/* ---------- 9. 壳层字符串 XOR 0x69 混淆（Virbox stub DEX） ---------- */
rule Virbox_StubDEX_XOR69
{
    meta:
        description = "Virbox StubApp stub DEX 的敏感常量 XOR 0x69 混淆标记"
        author = "coldcoffee"
    strings:
        $virbox = "[virbox]"
        $stub   = "StubApp.java"
        $uihij  = "UIHijackingDetect"
        $pkg    = "virbox"
    condition:
        $virbox and $stub
}
