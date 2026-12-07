#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
xiaoh.top 后端解密层 —— 已破解部分的可运行实现
================================================

已确证（2026-11-26，真机抓包 + 服务器回放双向验证）

1) 「无会话」协议族（V202 / I7 / V1270 / V245 ...）的响应解密：
       key = MD5(SALT + req) 的 hexdigest 的 32 个 ASCII 字节
       iv  = MD5(key) 的 hexdigest 的前 16 个 ASCII 字节
       e   -> base64url 解码 -> AES-256-CBC -> PKCS#7
   SALT = "1geh6fvq4r20M02s"（libSrc.so @0x1637175）

   证据：真机抓包 4 条全部解出（V202 解出 sk/s/ui/st…）

2) 服务器错误响应同样用该规则：
       md5(salt+"V202") 解开 {"i":"V202","r":20532,"d":"token check fail",...}

3) 「业务」协议族（V303 等）用会话密钥，key 不是 salt+req；
   其 s1 无法从 V202 明文可见字段（sk/s/ui/st）的 ~5.5 万种派生中推出，
   属于服务端私有会话密钥（xiaoh 后端按 ek 索引保存）。

4) V202 请求体 768 字节，libSrc 内置 RSA-2048 公钥（0x16994f5）：
   服务器对 256 字节倍数走 RSA 分支（PKCS#1 v1.5 可被受理，OAEP 不行），
   非 256 倍数走对称分支（返回 20001）。

用法：
    python xiaoh_backend.py            # 自检：解 capture.log 里全部可解响应
    python xiaoh_backend.py V202 <e>   # 手工解一条
"""
import base64
import hashlib
import json
import re
import sys

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

SALT = "1geh6fvq4r20M02s"
GAME = "http://cloudpvz2android.ditwan.cn/index.php"

# 真机抓到的固定 eu（V303 族）
FIXED_EU_V303 = "92PU4UL__HfTCM0NPE1hyw,,"


# ──────────────────────────────────────────────────────────────
# base64url（本协议把 '=' 换成 ','）
# ──────────────────────────────────────────────────────────────
def b64u(b: bytes) -> str:
    return (base64.b64encode(b).decode()
            .replace("+", "-").replace("/", "_").replace("=", ","))


def b64d(s: str) -> bytes:
    s = s.strip().replace("-", "+").replace("_", "/").replace(",", "=")
    return base64.b64decode(s + "=" * (-len(s) % 4))


# ──────────────────────────────────────────────────────────────
# 密钥派生
# ──────────────────────────────────────────────────────────────
def derive_key_iv(s1: str):
    """key = MD5(s1) 的 hexdigest（32 ASCII）；iv = MD5(key) 的 hexdigest[:16]（ASCII）"""
    key = hashlib.md5(s1.encode()).hexdigest().encode()
    iv = hashlib.md5(key).hexdigest()[:16].encode()
    return key, iv


def derive_salt_req(req: str):
    """无会话族：s1 = SALT + req"""
    return derive_key_iv(SALT + req)


def decrypt_e(req: str, e_str: str):
    """按 salt+req 规则解一条响应/请求密文，返回 (bytes|None, 说明)"""
    try:
        ct = b64d(e_str)
    except Exception as ex:
        return None, "base64 失败: %s" % ex
    if len(ct) % 16:
        return None, "长度 %d 不是 16 的倍数" % len(ct)
    key, iv = derive_salt_req(req)
    pt = AES.new(key, AES.MODE_CBC, iv).decrypt(ct)
    try:
        return unpad(pt, 16), "ok"
    except Exception:
        return None, "padding 错（该 req 可能属于会话密钥族）"


def encrypt_payload(req: str, obj, s1: str | None = None, iv: bytes | None = None):
    """构造 {req,e,ev} 密文。s1 缺省用 salt+req。"""
    plain = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode()
    key, div = derive_key_iv((s1 if s1 is not None else SALT + req))
    iv = iv or div
    ct = AES.new(key, AES.MODE_CBC, iv).encrypt(pad(plain, 16))
    return b64u(ct), b64u(iv)


# ──────────────────────────────────────────────────────────────
# 自检：解 capture.log
# ──────────────────────────────────────────────────────────────
def selftest(log=r"E:\pvz2\project\reverse\capture.log"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    raw = open(log, encoding="utf-8", errors="replace").read()
    blocks = re.split(r"={70,}\n\[\d+\] ", raw)
    ok = 0
    seen = []
    for b in blocks:
        m_req = re.search(r'name="req"\s*\r?\n\s*\r?\n\s*([A-Za-z0-9_]+)', b)
        m_res = re.search(r"--- 响应体 ---\s*\r?\n(\{.*?\})\s*\r?\n", b, re.S)
        if not (m_req and m_res):
            continue
        try:
            j = json.loads(m_res.group(1))
        except Exception:
            continue
        if not isinstance(j, dict) or "e" not in j:
            continue
        req = m_req.group(1)
        body, why = decrypt_e(req, j["e"])
        if not body:
            continue
        try:
            body.decode("utf-8")
        except Exception:
            continue          # padding 偶合，丢弃
        if not re.match(rb'\s*\{"i":"', body):
            continue
        ok += 1
        seen.append((req, body))
        print("★ %-6s %d 字节  %s" % (req, len(body),
                                      body[:90].decode("utf-8", "replace")))
    print("\n可解 %d 条（salt+req 族）" % ok)
    return seen


if __name__ == "__main__":
    if len(sys.argv) >= 3:
        body, why = decrypt_e(sys.argv[1], sys.argv[2])
        print(why)
        if body:
            print(body.decode("utf-8", "replace"))
    else:
        selftest()
