# 会话密钥素材（脱敏）

原始素材见本目录其它文件。本文件说明各字段的来源和用途。

## v202_template.json

一份**真机抓到的 V202 明文**，用作模板。因为 V202 的 `s` 签名不覆盖 `t` 字段，
所以只要替换 `t` 就能用自己的 token 重新签出合法请求。

```json
{
  "ci": "93",
  "cv": "4.2.8",
  "di": "9edcca03040a913125e3c969dcfd9601",
  "ek": "HHaOmZIYC8NZCsKTA7oOumNXpOH2ZKW3",
  "head": {"appId": "...", "appVersion": "4.2.8", ...},
  "kr": "...",
  "li": "f655257aaf00e9a8138f34ba05382ec9",
  "oi": "109208X160188963",
  "pi": "884521967",
  "r": 1422625485,
  "s": "c2b0066bdc0dcf324f898109f7d70aed",
  "t": "<pvzu token>",
  "ui": "884521967"
}
```

### 字段可变性（实测）

| 字段 | 可变 | 说明 |
|---|---|---|
| `t` | ✅ | token，换掉不影响 `s` |
| `ek` | ✅ | 32 位小写 hex，换新值 `bui` 会变 true |
| `li` | ✅ | 需要新鲜值，否则 `bui:false` |
| `kr` | ✅ | |
| `r` | ❌ | 改了报 `21303 check signature failed` |
| `di` | ❌ | 同上 |

## origpub.bin

官方 RSA-2048 公钥（PEM，451 字节），从 `libSrc.so` 里提取。
用于把 V202 明文加密成 768 字节密文。

## eu_map.json

152 个请求名的 `eu` 头值映射，例如：

```json
{"V303": "92PU4UL__HfTCM0NPE1hyw,,", "V210": "VWtecMclIXByZ8KlG0YpSA,,", ...}
```

`eu` 对同一请求名固定不变，是"走会话密钥分支"的路由标记。

## captured_reqs.json

真机抓到的请求密文样本，含请求名、`e` 值、长度、出现次数。
用于离线验证密钥假设（能解开就是对了）。

## session_example.json

会话文件格式示例（`ui` / `sk` / `ts`），实际值已替换。

## accounts_schema_demo.db

账号库的**结构示例**，账号、密码、token、sk、v202 全部替换为 `<redacted>`。
表结构：

```sql
CREATE TABLE accounts (
  id, account, password, channel, ch_account, ch_token,
  ek, ui, sk, pi, v202, updated_at, created_at
);
CREATE TABLE logs (id, ts, level, msg);
```
