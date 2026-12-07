# xiaoh.top 后端解密 —— 破解报告（2026-11-26）

> 目标：把 xiaoh.top 服务端内部的「PvZ2 协议加解密」完整复现到本地。
> 结论：**已完成**。不再需要 xiaoh 的 `/process_text`，也不再需要 `s1`。

---

## 一、最终算法（字节级验证）

```text
SALT = "1geh6fvq4r20M02s"        # libSrc.so @0x1637175

# 每个请求
key = MD5(SALT + req).hexdigest()        # 32 个 ASCII 字符 → AES-256
iv  = MD5(key).hexdigest()[:16]          # 16 个 ASCII 字符
明文 = e 对象的 JSON（不含外层 req / ev）
e    = base64url( AES-256-CBC( PKCS7(明文) ) )
HTTP 头 eu: <该 req 的 session 标签，见下表>

# 响应
同 key / iv，e = base64url(AES-256-CBC(JSON))，无 IV 前缀，直接解
```

**关键点：加密与「会话密钥」无关。** 之前的 `s1 = sk / s / ui / pi / master / fixed`
方向（1680+ 种组合）全是死路，真正规则是 `SALT + req`。

### `eu` 是什么

`eu` 不是 IV，而是**按协议号固定的「密钥标签」**（16 字节的 base64url）。

| req | eu |
|---|---|
| V303 | `92PU4UL__HfTCM0NPE1hyw,,` |
| V210 | `VWtecMclIXByZ8KlG0YpSA,,` |
| V205 | `gpVKoB-xCZAbNOScQhks4A,,` |
| V316 | `-dQ43tkYaaBEuu24wIzjag,,` |
| V206 | `U4n2MXGOZ2_kWAwHI3RKyA,,` |
| V501 | `s_7e7QRx2GaaAd2CLGgB7g,,` |
| V222 | `Mbxgz10GLNlGbT_tyy0COg,,` |

- 发 V303 时带错 eu（哪怕是本应由 key 派生的值）→ 服务器 `20001`。
- 带对 eu → `r: 0` 并返回可解密的响应。
- 真机与 xiaoh 的 V303 eu **完全相同**，说明它是协议级常量，不是会话随机数。

新增协议只要抓一次对应的 eu 即可，无需再逆向。

---

## 二、验证证据链

| # | 验证 | 结果 |
|---|---|---|
| 1 | 真机抓包 `I7 / V1270 / V202 / V245` 响应解密 | 全部成功，V202 解出 `ui/sk/s/st/...` |
| 2 | 服务器错误响应解密 | `md5(salt+V202)` 解出 `{"i":"V202","r":20532,"d":"token check fail"}` |
| 3 | 本地复现 xiaoh 的 V303 密文 | 与 `/process_text` 输出**逐字节一致**（280 字符） |
| 4 | 把 xiaoh 的 body 原样转发游戏服 | `{"i":"V303","r":0,"e":"..."}` |
| 5 | 交叉实验（body×eu 2×2） | **只要 eu 对就成功**，与 body 由谁生成无关 |
| 6 | 纯本地发 V303（不经 xiaoh） | `r:0`，响应解出完整活动数据 |
| 7 | 纯本地发 V245（eu 缺省） | `20001` → 证明 eu 是必需标签 |

真机 V202 明文（解出）：

```json
{"i":"V202","r":0,"d":{"ui":"884521967",
 "sk":"deacf296067a4bc7bee32756c30541c9",
 "s":"a01d9d53de7ddc9215479e0016579660",
 "st":1795655374,"ok":"","nk":"","upis":60,"uk":true,...}}
```

---

## 三、可运行代码

- `local_pvz2.py` —— **本地客户端**：加密任意请求、解密响应，完全脱离 xiaoh。
  ```python
  from local_pvz2 import call, session_e
  j, d = call("V303", session_e("884521967", "<sk>",
                                al=[{"id":10849,"abi":0,"type":1,"config_version":1}]))
  ```
- `xiaoh_backend.py` —— 只读解密器 + 抓包自检（`python xiaoh_backend.py`）。
- `verify_salt_req.py` / `final_verify.py` —— 对 capture.log 全量回归。
- `cmp_cipher.py` —— 与 xiaoh 密文逐字节比对。
- `cross_test.py` —— eu 影响面的 2×2 交叉实验。
- `full_chain.py` —— 自造 V303 + 解响应的一体化验证。

---

## 四、走过的弯路（避免重复）

1. `s1 = sk / s / ui / pi / ek / salt / master / fixed` 及其 md5 派生 —— 全部 `20001`。
2. 把 IV 当成随机数（放在 eu 里）—— `20001`。
3. 把 IV 前置进密文（`IV||CT`）—— `20001`。
4. 认为 V202 请求是 RSA-2048（768B = 3×256）—— 服务器对 256 倍数是走 RSA 分支
   （返回 `20022`），但真机 768B 实际是对称加密，`20022` 是 RSA 试探失败码。
5. `md5(salt+req)` 这条线一度被放弃，因为解 xiaoh 密文时判据写成了 `b'"req"' in pt`
   —— 而明文只有 e 对象，没有 `"req"` 字段。判据改成 `b'"al"'` 后立刻命中。

---

## 五、剩余缺口

| 项 | 状态 | 说明 |
|---|---|---|
| V303 等业务请求/响应 | ✅ 全通 | 本地自造 + 解密 |
| I7 / V1270 / V202 / V245 响应 | ✅ 全通 | salt+req |
| V202 **请求**（768B）加密 | ⚠️ 未解 | 它是唯一还没复现的报文；但 `/upload` 可代劳拿 `sk` |
| 每个新 req 的 eu | ⚠️ 需抓一次 | 抓包或 `/process_text` 的响应头可取 |
| 任务 req 明文模板 | ✅ 已有 | `pvz2tool/.../pvz2_helper.py` 里 100+ 个 |

下一步优先级：
1. 用 `local_pvz2.py` 接管 `project/webapp` 的 upstream（`local` 模式），无需再依赖 xiaoh。
2. 用 `pvz2_helper.py` 的 req 模板批量补 eu（一次抓包批量填充）。
3. 若要连 `/upload` 也本地化：专攻 V202 请求 768B 的加密（目前唯一缺口）。

---

## 六、本地化落地（2026-11-26 已完成）

xiaoh.top 的功能已在 `E:\pvz2\local\` 离线复刻，服务器只用于一次性采集 `eu` 表。

### 6.1 组件

| 文件 | 作用 |
|---|---|
| `local/server.py` | FastAPI:8899，提供 xiaoh 前端所需的 `/upload`、`/api/tasks`、`/api/task/run`、`/api/job/{id}` |
| `local/static/index.html` | xiaoh 前端原版（`const API = location.origin`，直接可用） |
| `local/eu_map.json` | **152 个协议的 `eu` 标签**（`harvest_eu.py` 采集） |
| `local/session.json` | 绑定的 UI / SK，重启自动加载 |
| `project/reverse/helper_runtime.py` | 把 18k 行 `pvz2_helper.py` 载入内存，**用本地加密替换它的服务端调用** |
| `project/reverse/harvest_eu.py` | 增量采集 `eu`（读 `req_list.json`，1.3s/次） |
| `project/reverse/local_pvz2.py` | 最小可复用客户端（加密/解密/发包） |

### 6.2 桥接方式（关键设计）

`helper_runtime` 不修改 helper 源码，只在 `exec` 后覆盖四个函数：

```python
ns["get_encrypted_data"] = local_encrypt   # 本地 AES，返回 (body, headers含eu)
ns["_do_post"]           = local_post      # 直连游戏服 + 全局限速
ns["get_decrypted_data"] = local_decrypt   # 本地解响应
ns["_refresh_ek"]        = lambda: True    # 本地无 ek 概念
```

并注入 `pi_val/sk_val/ui_val/加密/and_url` 等全局，
`input()` 被替换为「首次返回 1，之后 SystemExit」以终止交互式菜单。

### 6.3 实测

| 项 | 结果 |
|---|---|
| 任务清单 | 14 类 / 93 项 |
| `run_nineteenth_script`（存档） | 钻石 30910、UK 1、定向碎片 159、装扮券 2691 |
| `run_sixtieth_seventh_script`（双人战绩） | 总胜 282、连胜 260、胜率 60.71% |
| `_daily_daily`（日常全套） | 30 条请求，**0 个 20001**，业务码 0/46360/21002/45014/10201/29021/29003 |
| 限速 | 全局 1.5s/请求（`XH_INTERVAL` 可调） |

`20001` 归零 = `eu` 表补全 = 加密层与服务器完全对齐。

### 6.4 唯一剩余缺口

V202 **请求**（768B）的加密仍未复现，因此本地不能自建渠道登录，
会话 `sk` 需从真机抓包或 `xiaoh /upload` 取一次。其余全部本地。

---

## 七、V202 请求攻坚记录（2026-11-26，未完成）

### 7.1 libSrc 里 V202 有两条分支

反汇编 `0x22cbcb8`（请求构造主函数）后发现：

| 分支 | 地址 | 行为 |
|---|---|---|
| RSA 分支 | `0x22cc288` → `0x22cc34c` | 取 PEM 公钥(`0x16994f5`,451B) → `0x5756b00` 解析 → `0x5756bc8` 分块加密 → base64url |
| AES 分支 | `0x2352c2c` | 常规 `MD5(s1+s2)` + AES-256-CBC |

RSA 加密函数 `0x5756bc8` 内部：
```
x25 = 模长 - 0xb        ; 256-11 = 245 = PKCS#1 v1.5 单块上限
循环: mbedtls_rsa_pkcs1_encrypt(mode=0, ilen=min(剩余,245)) → 追加 256B
```
明文来源 `0x22cc2b8`：`sprintf("%04d-%02d-%02d, %02d:%02d:%02d")` —— **是一条时间戳字符串**（19~21 字节，加密后 256B）。

### 7.2 服务器 oracle 实测

| 发送内容 | 返回 |
|---|---|
| 随机字节（任意长度） | `20001` |
| RSA(JSON 219B) 单块 256B | `20022`（稳定） |
| RSA(时间串) 256B | `20001` / `20022` 抖动 |
| RSA(JSON) 3×245 补齐 768B | `20022`（稳定） |
| RSA(32B key)+AES(512B) 768B | `20001` |
| 真机 768B 原样重放 | **`20532` token check fail** |

结论：
- `20022` = RSA 分支解密成功但明文不合规（稳定复现）
- 真机 768B 走的是 **AES 分支**，密钥是 **pvzu 登录时下发的 sk**，
  不是游戏服 V202 响应里的 sk —— 所以用 `salt+V202` 永远解不开。

### 7.3 pvzu /user/login 现状

字段顺序已从 `classes6.dex` 反编译确认：

```
login:  account, phone="-1", login_type, token, code, password
公共:   app_id, channel_id, device_type, device_id, sdk_version, device_name
签名:   MD5("x-timestamp="+ts+"&"+body+APIKEY)   # 与已知一致
```

实测响应：

| 请求 | 返回 |
|---|---|
| `POST /user/login` body=`{}` 或签名错 | `400`（参数/签名层） |
| channel 250 / 261 / 10011 + login_type=1 | `401`（账号校验层） |
| channel 215 / 54、login_type=3/4 | `403` |
| 换 xiaoh 的 UA / 加 Accept 头 / 改 sdk、device | `403`（风控升级） |

即：**协议字段对了，卡在 401→403 的服务端风控**（同一 IP 高频尝试后被降权）。

### 7.4 下一步（三种，按成本排序）

1. **换出口 IP 重试 pvzu**：手机热点（运营商 IP 未被风控）跑 `pvzu_probe.py`，
   拿到 `v202_data.d.sk` 后，V202 请求即可用 AES 分支复现 → 真正零依赖。
2. **真机抓一次 pvzu 登录**：mitmproxy 已就绪（`capture.py`/`serve_cert.py`），
   抓到 `/user/login` 的响应体，里面就是 pvzu 的 sk。
3. **继续逆向 RSA 分支的完整明文**：确认 768B 是否 = RSA(时间) + AES(数据)，
   目前 oracle 只验证到「RSA 解出但内容不合规」。
