# PvZ2 中国版 · 核心解密文档

> 本文档只记录**已验证可用**的技术事实，可直接照着实现。
> 所有结论均有字节级验证或服务器响应验证。
> 最后更新：2026-11-25

---

## 0. 目标应用

| 项 | 值 |
|---|---|
| 包名 | `com.popcap.pvz2cthdbk` |
| Activity | `com.popcap.pvz2cthddev.SexyAppActivity` |
| 引擎 | PopCap Sexy Framework |
| 游戏逻辑 | `lib/arm64-v8a/libSrc.so`（100,514,400 字节，md5 `91ff5bb5d33651045f3b0d62e63f0bed`） |
| 游戏服务器 | `http://cloudpvz2android.ditwan.cn/index.php` |
| 渠道服务器 | `https://pvzu.ditwan.cn` |

---

## 1. 游戏协议加密（e / eu）

### 1.1 算法

```
给定 s1（会话密钥，服务端下发）和明文 plain（UTF-8 JSON）：

key_hex = MD5(s1 + s2).hexdigest().encode()      # 32 字节 ASCII
iv      = MD5(key_hex).hexdigest()[:16].encode() # 16 字节 ASCII
e       = base64url( AES-256-CBC(key_hex, iv, PKCS7(plain)) )
eu      = base64url(iv)

base64url 变换：'+' → '-'，'/' → '_'，'=' → ','
```

**关键点：`iv` 是 `MD5(key_hex).hexdigest()` 的**前 16 个字符**（ASCII），不是二进制前 16 字节。**

**这是 libSrc 的实际行为（`0x2352dc8` 处 `std::string(result, 0, 16)`）。**

### 1.2 验证结果

```
s1    = "sk"
s2    = ""
plain = '{"e":"","ev":"","pi":"","ui":""}'

双方（Python / libSrc）均输出：
e = iji3xfRci7tjuV-DlrV2ym6dvad-wejRo6GA6KBAPVU6z133gjYFhirNMIwAIc0a
```

**字节级完全一致。**

### 1.3 参考实现

```python
import base64, hashlib
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

def b64url(b: bytes) -> str:
    return (base64.b64encode(b).decode()
            .replace('+', '-').replace('/', '_').replace('=', ','))

def b64url_decode(s: str) -> bytes:
    s = s.replace('-', '+').replace('_', '/').replace(',', '=')
    return base64.b64decode(s)

def encrypt(s1: str, s2: str, plain: str):
    key_hex = hashlib.md5((s1 + s2).encode()).hexdigest().encode()
    iv      = hashlib.md5(key_hex).hexdigest()[:16].encode()
    ct = AES.new(key_hex, AES.MODE_CBC, iv).encrypt(pad(plain.encode(), 16))
    return b64url(ct), b64url(iv)

def decrypt(s1: str, s2: str, e: str):
    key_hex = hashlib.md5((s1 + s2).encode()).hexdigest().encode()
    iv_b64  = hashlib.md5(key_hex).hexdigest()[:16]
    ct = b64url_decode(e)
    iv = b64url_decode(iv_b64) if len(iv_b64) == 24 else iv_b64
    pt = AES.new(key_hex, AES.MODE_CBC, iv).decrypt(ct)
    return pt[:-pt[-1]].decode()
```

---

## 2. 请求封装

### 2.1 HTTP 格式

```http
POST http://cloudpvz2android.ditwan.cn/index.php HTTP/1.1
Content-Type: multipart/form-data; boundary=_{{}}_
eu: <base64url(iv)>
User-Agent: <必须是 Android UA，否则 403>

--_{{}}_
Content-Disposition: form-data; name="req"

<req 码，如 V303>
--_{{}}_
Content-Disposition: form-data; name="e"

<加密后的密文>
--_{{}}_
Content-Disposition: form-data; name="ev"

<协议版本号，通常 3>
--_{{}}_--
```

**字段顺序必须是 `req` → `e` → `ev`。**

### 2.2 明文结构

```json
{
  "req": "V303",
  "e": {
    "al": [{"id": 10849, "abi": 0, "type": 1, "config_version": 1}],
    "ci": "93",
    "cs": "0",
    "pack": "com.popcap.pvz2cthdbk",
    "pi": "<pi>",
    "sk": "<sk>",
    "ui": "<ui>",
    "v": "9.9.8"
  },
  "ev": 3
}
```

### 2.3 错误码

| 码 | 含义 |
|---|---|
| `20001` | 解密失败（s1 不对） |
| `20024` | 成功 |
| `20013` | 请求文本过期（需重新抓包） |
| `20023` | 次数超限 |
| `20004` | 参数错误 |
| `20021` | ev 不合法 |
| `10305` | 未知 opcode |
| `10306` | 业务错误 |
| `10308` | e 为空 |

---

## 3. 渠道登录（拿 s1 的唯一途径）

### 3.1 登录服务器

```
https://pvzu.ditwan.cn            正式服
http://pvzu-test.ditwan.cn:18001  测试服（内网，外部不通）
```

### 3.2 登录流程（真机）

```
① 渠道 SDK 登录（官方服 = 账号密码）
        ↓ 得到 loginToken
② 上传到 pvzu → 得到 ek + v202_data（含 ui/sk/pi）
        ↓
③ 用 ek 加密所有后续请求 → 得到 s1
```

### 3.3 登录请求体（官方服 channel_id=10011）

```json
{
  "channel_id": 10011,
  "channelSdkVersion": "dj2.0-4.0.0",
  "pt": {"userid": "<账号>", "password": "<密码>"}
}
```

**注意：`pt` 里是 `userid`/`password`，不是 `account`/`password`。**

**其他渠道用 `pt: {"token": "{\"channelUserInfo\":{\"channelUserId\":\"X\",\"loginToken\":\"Y\"}}"}`**

### 3.4 签名（所有 pvzu 请求都要）

```python
ts   = str(int(time.time()))
sign = hashlib.md5(
    ("x-timestamp=" + ts + "&" + body + APIKEY).encode()
).hexdigest()

headers = {
    "x-timestamp": ts,
    "x-sign": sign,
    "Authorization": "",      # 登录时为空（RequestUtils.token 永远为 null）
    "Content-Type": "application/json; charset=utf-8",
    "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 14; ...)",
}
```

### 3.5 ★ apiKey 的来源

**Java 侧：**
```java
// com.tw.OnLinePaySdk.SdkTW.NativeUtils
static { System.loadLibrary("keyprovider"); }
public native String getApiKey();
```

**JNI 实现（`lib/arm64-v8a/libkeyprovider.so` @ `0xdfdc`）：**
```asm
0xdfdc  Java_..._getApiKey:
  bl 0xdc20          ; PLT → _Z7decryptv
  ... NewStringUTF(env, result)
```

**`decrypt()` @ `0xded8` 就是 XOR：**
```
数据源 = .rodata 0x26820 起 12 字节
密钥   = 0x7b ('{')
循环 12 次: out[i] = data[i] ^ 0x7b
```

**密文与结果：**
```
密文: 4d 10 5d 13 49 3f 4b 49 4b 4f 1a 15
XOR:  36 6b 26 68 32 44 30 32 30 34 61 6e
结果: "6k&h2D0204an"
```

**`APIKEY = "6k&h2D0204an"`**

---

## 4. 关键常量速查

```python
APIKEY              = "6k&h2D0204an"
APP_ID              = 109                    # assets/TwGameSetting.xml TwAppId
CHANNEL_ID          = 208                    # assets/TwGameSetting.xml TwChannelId
CHANNEL_ID_OFFICIAL = 10011                  # 官服渠道
TW_APP_KEY          = "b0b29851-b8a1-4df5-abcb-a8ea158bea20"
SDK_VERSION         = "4.0"
CHANNEL_SDK_VERSION = "dj2.0-4.0.0"
LOGIN_URL           = "https://pvzu.ditwan.cn/user/login"
GAME_URL            = "http://cloudpvz2android.ditwan.cn/index.php"
```

**游戏内置常量（libSrc.so）：**

| 常量 | 地址 | 值 |
|---|---|---|
| master key | `0x16fb920` | `com_popcap_pvz2_magento_product_2013_05_05` |
| salt | `0x1637175` | `1geh6fvq4r20M02s` |
| fixed | `0x15baa20` | `123fef7859EFE` |
| RSA-2048 pubkey | `0x16994f5` | — |

**配置文件（`assets/`）：**

| 文件 | 内容 |
|---|---|
| `TwGameSetting.xml` | TwAppId=109, TwChannelId=208, TwVersion=100001, SdkVerno=4.0 |
| `twOfflinePay.xml` | TwAppKey=b0b29851-..., channelSdkVersion=dj2.0-4.0.0 |
| `twonlinepay.xml` | chanelAppid=109, chanelAppkey=b0b29851-... |
| `payconfig` | 32 字节 |

---

## 5. 网络层：WAF 与出口

### 5.1 现象

```
家庭宽带 112.28.128.250  → 403  X-WAF-Action-Type: Block  ❌
云服务器 47.103.81.212   → 403（初期短暂可通过，大量请求后拉黑）  ❌
手机流量 223.160.x.x（安徽移动）→ 401（WAF 放行）           ✅
```

### 5.2 判断方法

```python
# 403 + X-WAF-Action-Type: Block  → 被 WAF 拦（IP 黑名单）
# 401                              → WAF 放行，业务层鉴权失败
# 400                              → 参数格式问题
# 404                              → 路径不存在（正常）
```

### 5.3 WAF 规则类型

```
X-Rule-Id: cc_1456821 / cc_1456827     ← "cc_" = 计数/频率类
X-WAF-COUNT-KEY: <你的 IP>              ← 按 IP 计数
```

**结论：发请求必须低频。一次失败后要等 30-60 分钟，或换 IP。**

### 5.4 已验证无效的绕过手段

- 2875 个公开免费代理（测 400 个，0 可用）
- 9 个公共 CORS 代理（allorigins/codetabs 返回 522，其余需 key 或限流）
- 17 种路径变体（`//user/login`、`%75ser`、`/./login`、`;x`、`.json`…）→ 全 403
- 10 种伪造 IP header（`X-Forwarded-For`、`True-Client-IP`、`CF-Connecting-IP`…）→ 全 403
- `curl_cffi` 浏览器 TLS 指纹（Chrome/Safari/Edge）→ 反而 403（指纹与 Dalvik UA 矛盾）
- `/user/login%00` → 绕过 WAF 但 nginx 返回 400

---

## 6. 客户端关键类/函数（逆向索引）

### 6.1 登录相关（classes6.dex / classes.dex）

| 类.方法 | 作用 |
|---|---|
| `com.tw.gamesdk.net.RequestUtils.addPublicParams` | 加 6 个公共参数（app_id/channel_id/device_type/device_id/sdk_version/device_name） |
| `com.tw.gamesdk.net.RequestUtils.loginRequest` | POST `BaseURL + "/user/login"` |
| `com.tw.gamesdk.net.RequestUtils.tokenAuthRequest` | POST `BaseURL + "/token/auth"` |
| `com.tw.gamesdk.net.OkHttpClientNet.okHttpPost` | **签名实现**（x-timestamp/x-sign/Authorization） |
| `com.tw.OnLinePaySdk.SdkTW.NativeUtils.getApiKey` | **native，返回 "6k&h2D0204an"** |
| `com.tw.gamesdk.ui.TwGameLoginUtil.getLoginParams` | login_type=1（账号密码） |
| `com.tw.gamesdk.ui.TwgameAccountLoginUtil.getLoginParams` | login_type=2 |
| `com.tw.gamesdk.ui.TwgameLoginQuickUtil.getLoginParams` | login_type=3 |
| `com.tw.gamesdk.oneclicklogin.TwgameOneClickLoginUtil.exchangeToken` | login_type=4（token） |

### 6.2 渠道 SDK（classes.dex）

| 类.方法 | 作用 |
|---|---|
| `com.talkweb.twOfflineSdk.TwOfflineSDK.getRequestHead` | 构造 `{appId, appVersion, channelId, channelSdkVersion, talkwebSdkVersion}` |
| `com.talkweb.twOfflineSdk.TwOfflineSDK.getDeviceId` | → `Tools.genarateDeviceIDnew()` |
| `com.talkweb.twOfflineSdk.tools.Tools.genarateDeviceIDnew` | device_id = android_id 或 OAID（16 hex） |
| `com.talkweb.twOfflineSdk.tools.Tools.getAndroidId` | `Settings.Secure.getString(cr, "android_id")` |
| `com.talkweb.twOfflineSdk.sdk.TwOfflineSDKImpl.getUploadUInfoP` | 构造 URL query（appid/channleid/twuserid/imei/imsi/deviceid/userid/characterid） |
| `com.talkweb.twOfflineSdk.sdk.TwOfflineSDKImpl.loginChannel` | **硬编码桩，return code=3000（失败）** |
| `com.talkweb.secondlock.ui.TwgLockUiUtils.getUrlAddress` | 返回 `https://pvzu.ditwan.cn` 或测试服 |

### 6.3 服务器 URL 常量（dex 字符串）

```
https://pvzu.ditwan.cn
http://pvzu-test.ditwan.cn:18001
http://pvzu-test.ditwan.cn:8899
https://sd.ditwan.cn/api/sdk/upload
http://twuser.talkyun.com.cn/ad-api/user/userlogin      （已下线/超时）
https://adc.ditwan.cn/ad/pay/qd
http://verpay.talkyun.com.cn/109/updateurl/<channelId>.txt
http://cloudpvz2android.ditwan.cn/index.php
```

---

## 7. 三个竞技模式的 req 码索引

**源码位置：`pvz2tool/src/pvz2-tool-main/pvz2_helper.py`**

### 双人对决（pvp）
```
run_fourth_script            双人宗师
run_twelfth_script           双人周任务提前领
run_fortieth_third_script    双人排位奖励领取
run_sixtieth_fourth_script   双人僵尸激活升阶
run_sixtieth_fifth_script    基因一键抽取升级
run_sixtieth_seventh_script  双人胜败信息查看
run_nintieth_second_script   双人转盘一键抽取
```

### 回忆之旅（memory）
```
run_fifth_script             回忆之旅一键
run_fiftieth_script          回忆成就领取
run_seventieth_ninth_script  回忆商店购买
huiyixiaoyouxi               回忆小游戏全通
huiyixiaoyouxichengjiu       回忆小游戏成就领取
```

### 无尽模式（endless）
```
run_fourteenth_script        刷无尽分
run_thirtieth_ninth_script   刷无尽币
run_thirtieth_third_script   无尽商店广告刷新
run_fifteenth_script         无尽挑战每日广告重置
run_fortieth_script          无尽商店循环购买
run_seventieth_script        无尽周任务领取
```

**每个函数内的 `data = {"req": "V###", "e": {...}, "ev": 3}` 就是可直接复用的明文模板。**

---

## 8. 完整参考实现位置

```
pvz2tool/src/pvz2-tool-main/
  pvz2_helper.py       18,294 行，100+ 功能函数，所有 req 明文模板
  docs/BACKEND.md      7 个服务的完整规格（upload/process_text/tx/er/server/info/backend）
  backend/app.py       Flask 骨架（全 TODO，需自己实现）
  server_config.json   （缺失，需从 UPLOAD_URL 反推）
```

**`pvz2_helper.py` 的 7 个服务：**
```
① upload_url    POST /upload        渠道登录 → V202 → ek/ui/sk/pi
② encrypt_urls  POST /process_text  {plain + ek} → {body, headers}
③ tx_url        批量加密
④ er_url        单个加解密
⑤ server_url    用户系统
⑥ info_url      授权查询
⑦ backend_url   用户信息/好友
```

---

## 9. 待续：拿到 ek 之后的实现清单

```
□ 1. 抓包拿到真实 ek / ui / sk / pi
□ 2. 用 s1 = <从 ek 解出的会话密钥> 实现本地加密
□ 3. 实现本地 /process_text（加密引擎已 100% 可用，见第 1 节）
□ 4. 实现本地 /upload（需要 ek，从抓包得到）
□ 5. webapp 切换 upstream → local 模式
□ 6. 按第 7 节的 req 码实现三个竞技模式
```

---

## 10. 未解之谜（记录备查）

1. ~~**`s1` 与 `ek` 的关系未完全确认**~~ —— **已解决（2026-11-26）**：网络层**不使用** `s1`。真实规则是 `key = MD5(SALT + req).hexdigest()`、`iv = MD5(key).hexdigest()[:16]`、`eu` 是「按 req 固定的密钥标签」。详见 `XIAOH_BACKEND_破解报告.md`、代码 `local_pvz2.py`。（此前 1680+ 种 s1 组合全部 20001，是因为方向本身错了。）
2. **`/user/login` 返回 401 的精确原因** —— 已排除：缺 token（RequestUtils.token 永远 null）、密码错（假号真号都 401）、TLS 指纹（伪装反而 403）；最可能是「账号不在 android 正式服」或「必须走渠道 token 而非账号密码」
3. **`twuser.talkyun.com.cn` 已下线** —— 官方账号系统迁移，无法直接调
4. **`TwOfflineSDKImpl.loginChannel` 是硬编码桩** —— 真登录在渠道插件（不在主 APK）

---

## 11. 2026-11-26 重大修正（以本节为准）

网络层加密**与 s1 无关**。已用真机抓包 + 服务器 `r:0` + 字节级比对三重验证：

```
key = MD5("1geh6fvq4r20M02s" + req).hexdigest()   # 32 ASCII → AES-256
iv  = MD5(key).hexdigest()[:16]                   # 16 ASCII
e   = b64url(AES-CBC(pad(JSON(e对象))))           # 无 IV 前缀
头 eu: 该 req 的固定标签（V303 = 92PU4UL__HfTCM0NPE1hyw,,）
响应：同 key/iv 直接解
```

`eu` 是**协议级密钥标签**，不是 IV；发错就 20001。

实现：`local_pvz2.py`（本地客户端）、`xiaoh_backend.py`（只读解密）。
完整证据与 eu 表见 `XIAOH_BACKEND_破解报告.md`。
