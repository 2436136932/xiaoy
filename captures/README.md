# 抓包样本说明

## capture_realdevice.pcap

真机（vivo Y75）IP 层抓包，DLT_RAW（linktype 101）。
包含登录全过程：`I4 / V245 / I7 / V1270 / V202 / V210 / V437 / V303 / V922 / V206` 等。

解析：

```bash
python ../crypto/pcap_http.py capture_realdevice.pcap --host 103.143.17.145
```

## capture_vpn.pcap

PCAPdroid VPN 模式抓的补充样本，覆盖进入游戏后的业务请求。

## real_device/ 与 batch1/

按请求拆分的原始 HTTP 文本（每个请求一个文件，命名规则 `<序号>_<host>_<方法>.req.txt`）。
**已脱敏**：手机号、密码、JWT token 替换为占位符。

`real_device/` 是较新的一批（49 个请求，覆盖 V202 登录 + 业务请求）；
`batch1/` 是早期批量采集（900+ 个请求，主要用于采集 `eu` 头映射）。

## 如何用这些样本验证密钥假设

`crypto/pcap_full.py` 会：

1. 重组 TCP 流，切出 HTTP 消息
2. 用 `MD5(SALT+req)` 尝试解密每条请求
3. 能解开的打印明文，解不开的标记为「会话密钥加密」
4. 用已知素材（`sk` / `s` / `ui` 等）穷举 `A`，命中就打印

```bash
python ../crypto/pcap_full.py capture_realdevice.pcap
```

判断标准：AES-CBC 解密后能通过 PKCS#7 校验 **且** 能 `json.loads` 成功，才算命中。
只通过 PKCS#7 不算（16 字节块有 1/256 概率误判，实测会出假阳性）。
