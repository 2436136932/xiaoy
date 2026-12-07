# PvZ2 CN 协议逆向工程资料包

《植物大战僵尸2》国服（`com.popcap.pvz2cthdbk` / 拓维信息）客户端与服务器通信协议的逆向分析成果。

**当前状态：传输层已完全破解；业务层的「会话密钥」尚未解出，这是唯一未闭环环节。**

---

## 目录结构

```
crypto/      可直接运行的协议实现与探测脚本
reports/     逆向报告（按时间顺序，最新最全）
captures/    HTTP 抓包原文（每个请求一个 txt）
data/        密钥素材、模板、脱敏示例数据库
toolkit/     安卓设备提权工具（CVE-2020-0069，MTK 平台）
tools/       抓包/分析/重打包等辅助工具
```

---

## 一、目标信息

| 项 | 值 |
|---|---|
| 包名 | `com.popcap.pvz2cthdbk` |
| 主 Activity | `com.popcap.pvz2cthddev.SexyAppActivity` |
| 版本 | 4.2.8 / versionCode 1895 / minSdk 24 |
| 主 so | `lib/arm64-v8a/libSrc.so`（100,514,400 字节） |
| 游戏网关 | `http://cloudpvz2android.ditwan.cn/index.php` |
| 渠道认证 | `https://pvzu.ditwan.cn`（`/user/login`、`/token/refresh`） |
| 资源/配置 | `http://profileintelligent.ditwan.cn` |

---

## 二、传输层加密（已完全破解，可复现）

```python
SALT = "1geh6fvq4r20M02s"                      # libSrc.so @0x1637175

key = MD5(SALT + req).hexdigest().encode()     # 32 字节 ASCII -> AES-256
iv  = MD5(key).hexdigest()[:16].encode()       # 16 字节 ASCII
e   = base64url(AES-CBC-PKCS7(JSON))
      # base64url 变体：'+'->'-'  '/'->'_'  '='->','
```

请求体固定为 multipart，boundary 为 `_{{}}_`，字段顺序 `req` → `e` → `ev`（`ev=3`）：

```
--_{{}}_
Content-Disposition: form-data; name="req"

V303
--_{{}}_
Content-Disposition: form-data; name="e"

<密文>
--_{{}}_
Content-Disposition: form-data; name="ev"

3
--_{{}}_--
```

关键请求头（必须一致）：

```
User-Agent: Dalvik/2.1.0 (Linux; U; Android 7.1.1; vivo Y75 Build/N6F26Q)
Content-Type: multipart/form-data; boundary=_{{}}_
eu: <16字节 base64url + ",,">     # 见第四节
Host: cloudpvz2android.ditwan.cn
Connection: Keep-Alive
Accept-Encoding: gzip
```

响应体为 `{"i":"<req名>","r":0,"e":"<密文>"}`，用同一套 `MD5(SALT+req)` 解密 `e` 即可。

---

## 三、登录流程（V202，可离线复现，不需要手机）

### 3.1 拿渠道 token

`POST https://pvzu.ditwan.cn/user/login`，签名方式：

```python
sign = MD5("x-timestamp=" + ts + "&" + body_json + "6k&h2D0204an").hexdigest()
headers: {"x-timestamp": ts, "x-sign": sign, "User-Agent": "okhttp/4.9.3"}
```

body 关键字段：`account`（手机号）、`password`、`login_type=2`、`app_id=1001`、`channel_id=208`、`device_id`、`sdk_version="4.2.81895"`。

返回 `data.token`（JWT，约 261 字符）。

### 3.2 构造 V202

V202 明文是 644 字节紧凑 JSON，字段：

```
ci, cv, di, ek, head{appId,appVersion,channelId,channelSdkVersion,talkwebSdkVersion},
kr, li, oi, pi, r, s, t, ui
```

其中 `t` 就是上一步的 token。**V202 的 `s` 签名不覆盖 `t` 字段**（已实测），所以可以拿一份真机抓到的 V202 明文当模板，只换 `t`。

加密：把明文按 245/245/154 切三段，每段 RSA-2048 PKCS#1 v1.5（e=65537）加密，拼成 768 字节，再 base64url。公钥在 `libSrc.so` 里（PEM，451 字节，见 `data/origpub.bin`）。

### 3.3 发出去

`POST /index.php`，`req=V202`，`e=<上面那串>`，不带 `eu` 头。服务端返回 `r:0` 和：

```json
{"d": {"ui": "884521967", "sk": "<32hex>", "s": "<32hex>", "st": <ts>, "uk": true, ...}}
```

`sk` 就是会话密钥素材。`crypto/refresh_session.py` 是这条流程的完整实现。

### 3.4 验证

用 `V303` 检查。但注意：**V303 属于"业务请求"，用的是会话密钥而不是 `MD5(SALT+req)`**，所以离线拿到的 `sk` 目前还不能直接用于业务请求（见第五节）。

---

## 四、`eu` 头是什么

对同一个请求名，`eu` 是**固定值**，跨账号、跨会话、跨设备都不变。例如：

```
V303  -> 92PU4UL__HfTCM0NPE1hyw,,
V210  -> VWtecMclIXByZ8KlG0YpSA,,
V922  -> IFehfcpTBMFWTPZghxtxpQ,,
```

base64 解码后正好 16 字节。已排除的假设（全部实测）：

- 不是 AES 的 IV（配 10 种 key 全返回 `20001`）
- 不是会话密钥材料（`eu=b64(sk)` / `eu=sk` / `eu=s` 等全 `20001`）
- 不是 `MD5(salt+req)` 的任何编码变体

**结论：`eu` 只是"路由标记"** —— 它的存在告诉服务端"这条请求走会话密钥分支"。没有 `eu` 时服务端只用 `MD5(SALT+req)` 解密：

- 无 `eu` + 默认密钥 → `r:10306`（解密成功，但没有会话）
- 无 `eu` + 其他密钥 → `r:20001`（解密失败）
- 有 `eu` + 默认密钥 → `r:20001`（服务端换用了会话密钥）

---

## 五、未解环节：会话密钥（唯一卡点）

### 5.1 已定位到代码

`libSrc.so+0x2352c2c` 是密钥派生函数，`libSrc.so+0x2233060` 是包含它的上层函数：

```
x20 = x0（请求上下文对象）
x19 = x1（std::string* 请求名，如 "V303"）
x21 = x2（std::string* 明文载荷）

0x22330e4: 比较 *x19 与 *(x20+0x390)
0x223311c: 不等 -> 0x223316c（AES 分支）；相等 -> 0x223324c（RSA 分支）
0x223319c: A = x20+0x40（std::string，非空才用，否则退回 SALT "1geh6fvq4r20M02s"）
0x2233224: bl 0x2352c2c(out=x8, w1=len(*x21), x2=A, x3=*x19)
```

即：`key = MD5(A + 请求名)`，其中 `A` 来自请求对象的 `+0x40` 字段。

**`A` 是运行时写入的，不是静态常量** —— 这就是为什么静态穷举全部失败。

### 5.2 已排除的假设（全部实测，不是推测）

| 假设 | 结果 |
|---|---|
| `libSrc.so` 全部 113,452 个字符串常量 × 5 种拼接形式 | 无命中 |
| APK 里 dex/so/assets 共 468,300 个字符串 | 无命中 |
| `A = sk / s / ui / di / ud` 单独或两两拼接 | 服务端全 `20001` |
| `key = sk_raw16 / s_raw16 / MD5(sk) / MD5hex(sk)` 直接当 AES key | 解密失败 |
| `iv = eu_raw / 零 / 首块密文 / MD5(key±req)` | 解密失败 |
| `key = MD5(明文JSON)` / `MD5(SALT+明文)` / `MD5(sk+明文)` | `20001` |
| 两段式派生 `MD5(sk + MD5hex(SALT+req))` 等 | 无命中 |
| 真机内存 dump 113 万条字符串里的 25 个 32 位 hex 逐个打服务端 | 全 `20001` |
| `eu` 参与派生（作为 key 或 iv 或拼接前缀） | 全 `20001` |

### 5.3 运行时读取尝试（均失败）

- **ptrace**：能 attach 到全部 56 个线程，但断点判定失灵（一直报 `STOP` 而非 `BP`），拿不到函数参数
- **frida-server**：以 root 拉起后脚本秒退
- **MTK cmdq 内存读**：可用，但每次冷启动只有一次成功窗口（见第六节）

---

## 六、设备提权（CVE-2020-0069，MTK cmdq）

`toolkit/` 是针对 vivo Y75（PD1718 / MT6763 / Android 7.1.1 / kernel 4.4.22）的提权工具。

### 6.1 原理

MTK cmdq 驱动的 `cmdq_ioctl` 缺少对用户传入物理地址的校验，可以任意物理地址读写。

```c
// 内核虚拟地址 -> 物理地址
va >= 0xffffffc000000000:  phys = va - 0xffffffc000000000 + 0x40000000   // 线性映射
否则:                       phys = va - 0xffffff8008080000 + 0x40080000   // 内核镜像
```

内核关键地址（本机型固定）：

```
init_task            0xffffff800936ed30
comm 偏移            0x620
tasks 链表偏移       0x368
selinux_enforcing    0xffffff800967867c   (1 字节，写 0 关闭)
```

### 6.2 硬限制（实测）

**每次冷启动只有头一次 cmdq 事务能成功**，之后固定报：

```
EXEC_COMMAND ioctl ret=-1 errno=14 (Bad address)
```

所以提权必须开机后第一个跑。成功时日志：

```
cmdq ready
patched cred uid=10131
uid now=10131
```

### 6.3 已知坑

- 直接 patch 到 `uid=0` 会让进程在第一次 `open()` 时被杀（没有 oops/avc）。正确做法是 patch 成普通 app uid（如 `10131`）并给全 caps。
- root 下 `fork()` 子进程会静默失败，所以工具都写成单进程内联完成。
- SELinux 必须写 `selinux_enforcing=0` 并读回校验，否则 `/proc/<pid>/mem` 打不开。

---

## 七、抓包要点（重要经验）

**系统 HTTP 代理抓不到业务协议。** `libSrc.so` 自己实现 socket + HTTP（字符串里有 `multipart/form-data; boundary=`、`index.php`、`cloudpvz2android`，但 `http_proxy` 命中 0 次），完全绕过系统代理。

正确做法是 IP 层抓：

1. 装 PCAPdroid，用「TCP 导出器」把 pcap 流推到 PC（`adb reverse tcp:12345 tcp:12345`）
2. PC 端 `crypto/pcap_recv.py` 落盘成 `.pcap`
3. `crypto/pcap_http.py` 解析出 HTTP 明文并自动尝试默认密钥解密

`captures/capture_realdevice.pcap` 和 `capture_vpn.pcap` 是两份真实样本。

---

## 八、错误码对照

| 码 | 含义 |
|---|---|
| `10305` / `10306` | 请求被识别但被拒 / 无会话 |
| `20001` | **解密失败**（服务端有会话，但用了它的密钥解你的密文） |
| `21303` | 签名校验失败（`s` 覆盖的字段被改） |
| `20532` | token 校验失败 |
| `10800` | 需要先登录 / 先发 V202 |
| `20024` | 请求体格式错误 |

调试技巧：`20001` 和 `10306` 的区别是判断"密钥对不对"的现成 oracle ——
`20001` = 服务端有会话但解不开；`10306` = 服务端根本没有会话。

---

## 九、下一步建议

1. **重打包成 debuggable**：改 `AndroidManifest.xml` 加 `android:debuggable="true"`，重签 v1，安装后 `run-as` 可直接读 `/proc/<pid>/mem`。`crypto/repack.py` 已实现 AXML 改写 + v1 签名，但 vivo 安装器对自签名 APK 有额外校验（返回 `-200`），需要绕过或换设备。
2. **在模拟器里跑客户端 + adb 点屏自动化**：完全不碰密钥，用真实客户端执行活动，效果等价于成品服务。
3. **继续啃运行时读取**：模拟器（雷电/BlueStacks）的 ptrace 权限比真机宽松，不需要跟 cmdq 赌运气。

---

## 免责声明

本项目仅用于协议格式研究与安全学习。所有抓包数据、账号信息均来自本人自有账号，`data/` 下的数据库已脱敏（账号、密码、token、sk 全部替换为 `<redacted>`）。请勿用于任何违反服务条款或法律法规的用途。
