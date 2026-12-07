# 协议实现脚本

按用途分组。所有脚本都是 Python 3，依赖：`pycryptodome`、`requests`、`cryptography`。

## 核心实现（能直接跑通）

| 文件 | 作用 |
|---|---|
| `v202.py` | V202 构造 + RSA 加密（`build_plain` / `encrypt_v202`） |
| `refresh_session.py` | 完整离线登录：pvzu 拿 token → 换模板 `t` → RSA → 发 V202 → 拿 `sk` |
| `get_token.py` | 只做 pvzu 登录拿 token |
| `login_pvzu.py` | pvzu 登录的完整封装（含设备指纹字段） |

`refresh_session.py` 的关键逻辑：

```python
SALT = "1geh6fvq4r20M02s"
APIKEY = "6k&h2D0204an"

# 1. pvzu 登录
sign = MD5("x-timestamp=" + ts + "&" + body + APIKEY).hexdigest()

# 2. 换模板里的 t，其余字段原样（因为 s 不覆盖 t）
tpl["t"] = token

# 3. RSA 分段加密（245 字节一段，PKCS#1 v1.5）
for i in range(0, len(plain), 245):
    out += pub.encrypt(plain[i:i+245], PKCS1v15())

# 4. POST，不带 eu 头
# 服务端返回 r:0 + {"d": {"ui": ..., "sk": ...}}
```

## 抓包

| 文件 | 作用 |
|---|---|
| `pcap_recv.py` | pcap-over-ip 接收端，把 PCAPdroid 的 TCP 导出流落盘成 `.pcap` |
| `pcap_http.py` | 从 pcap 里还原 HTTP 明文，自动尝试 `MD5(SALT+req)` 解密 |
| `pcap_full.py` | 同上 + 把响应也解出来 + 自动穷举会话密钥候选 |
| `proxysniff.py` | 透明 HTTP 代理（**注意：抓不到业务协议**，因为客户端绕过系统代理） |

`pcap_http.py` 用法：

```bash
python pcap_http.py capture.pcap --host 103.143.17.145
```

输出会标注每条请求是「默认密钥加密」还是「会话密钥加密」。

## 探测 / 验证

| 文件 | 作用 |
|---|---|
| `probe_seq.py` | 按顺序发一串请求，观察哪些能用默认密钥 |
| `probe_sess2.py` | 会话相关请求的探测 |
| `oracle_test.py` | 把候选串当 `A` 逐个打服务端，看哪个不返回 `20001` |
| `harvest_eu.py` | 批量采集每个请求名的 `eu` 头值 |
| `v202_xiaoh_cipher.py` | 对比 xiaoh 后端产出的密文与自己的密文 |

## 其它

| 文件 | 作用 |
|---|---|
| `repack.py` | APK 重打包成 debuggable（AXML 改写 + v1 签名），见下方说明 |
| `xiaoh_backend.py` | 对 xiaoh 后端接口的分析与复现 |
| `compare_xiaoh_cipher.py` | xiaoh 密文 vs 本地密文的逐字节对比 |

### repack.py

改写二进制 `AndroidManifest.xml`，往 `<application>` 加 `android:debuggable="true"`，
然后重建 zip 并做 v1 签名（MANIFEST.MF / CERT.SF / CERT.RSA，SHA-256 + RSA-2048）。

```bash
# 只改 manifest（调试用）
python repack.py base.apk new_manifest.xml --axml-only

# 完整重打包
python repack.py base.apk patched.apk
```

实现要点（踩过的坑）：

1. AXML 的 string pool 里，字符串偏移是**相对字符串数据起点**（`chunk_off + strstart`），不是相对 chunk 头
2. 新增属性要同时在 `<application>` 元素体和 resource map 里加条目（resId `0x0101000f`）
3. **string pool 的 size 必须是 4 的倍数**，否则 `ResXMLTree::setTo` 会失败，安装报 `INSTALL_PARSE_FAILED_UNEXPECTED_EXCEPTION`

已知问题：vivo 的安装器对自签名 APK 有额外校验，会返回 `-200`（不是标准 Android 行为）。
