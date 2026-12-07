#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
本地会话刷新：完全脱机，不依赖 xiaoh.top，也不需要手机。

原理（2026-11-30 实测）：
  V202 的 s 签名 **不覆盖 t 字段**。
  所以保留一份真机抓到的 V202 明文作为模板，只把 t 换成自己用 pvzu 签发的新 token，
  用官方公钥重新 RSA 加密，服务端就返回 ui + sk。

用法：
  python refresh_session.py            # 刷新并写入 local/session.json
  python refresh_session.py --check    # 刷新后用 V303 验证
"""
import base64
import hashlib
import json
import os
import sys
import time

import requests
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

HERE = os.path.dirname(os.path.abspath(__file__))
SALT = "1geh6fvq4r20M02s"
APIKEY = "6k&h2D0204an"
PVZU = "https://pvzu.ditwan.cn"
GAME = "http://cloudpvz2android.ditwan.cn/index.php"
UA = "Dalvik/2.1.0 (Linux; U; Android 7.1.1; vivo Y75 Build/N6F26Q)"
BOUNDARY = "_{{}}_"
TEMPLATE = os.path.join(HERE, "v202_template.json")     # 真机 V202 明文模板
PUBPEM = os.path.join(HERE, "origpub.bin")              # 官方 RSA 公钥（451B PEM）
ACCOUNT = "13800000000"
PASSWORD = "<PASSWORD>"
SESSION = r"E:\pvz2\local\session.json"


# ---------- 1. pvzu 取 token ----------
def pvzu_login():
    body = {"account": ACCOUNT, "phone": "-1", "login_type": 2,
            "token": "-1", "code": "-1", "password": PASSWORD,
            "app_id": 1001, "channel_id": 208, "device_type": 1,
            "device_id": "<DEVICE_ID>", "sdk_version": "4.2.81895",
            "device_name": "vivo Y75"}
    b = json.dumps(body, separators=(",", ":"), ensure_ascii=False)
    ts = str(int(time.time()))
    sign = hashlib.md5(("x-timestamp=" + ts + "&" + b + APIKEY).encode()).hexdigest()
    h = {"Content-Type": "application/json; charset=utf-8",
         "x-timestamp": ts, "x-sign": sign, "Authorization": "",
         "User-Agent": "okhttp/4.9.3", "Connection": "Keep-Alive"}
    r = requests.post(PVZU + "/user/login", data=b.encode(), headers=h, timeout=30)
    d = (r.json() or {}).get("data") or {}
    if not d.get("token"):
        raise RuntimeError("pvzu 登录失败: " + r.text[:200])
    return d


# ---------- 2. V202 重新封装 ----------
def b64u(b: bytes) -> str:
    return (base64.b64encode(b).decode()
            .replace("+", "-").replace("/", "_").replace("=", ","))


def v202_payload(template: dict, token: str) -> str:
    obj = dict(template)
    obj["t"] = token                      # 只换 token，其余（含 s）原样
    plain = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode()
    if len(plain) > 735:
        raise ValueError("payload 过长: %d" % len(plain))
    pub = serialization.load_pem_public_key(open(PUBPEM, "rb").read())
    out = b""
    for i in range(0, len(plain), 245):
        out += pub.encrypt(plain[i:i + 245], padding.PKCS1v15())
    while len(out) < 768:
        out += pub.encrypt(b"", padding.PKCS1v15())
    return b64u(out)


# ---------- 3. 发 V202 ----------
def post_v202(e: str):
    body = (
        "--%s\r\nContent-Disposition: form-data; name=\"req\"\r\n\r\nV202\r\n"
        "--%s\r\nContent-Disposition: form-data; name=\"e\"\r\n\r\n%s\r\n"
        "--%s\r\nContent-Disposition: form-data; name=\"ev\"\r\n\r\n3\r\n"
        "--%s--\r\n" % (BOUNDARY, BOUNDARY, e, BOUNDARY, BOUNDARY)
    ).encode()
    h = {"User-Agent": UA,
         "Content-Type": "multipart/form-data; boundary=%s" % BOUNDARY,
         "Connection": "keep-alive"}
    r = requests.post(GAME, data=body, headers=h, timeout=30)
    j = json.loads(r.text)
    if not j.get("e"):
        return j, None
    key = hashlib.md5((SALT + "V202").encode()).hexdigest().encode()
    iv = hashlib.md5(key).hexdigest()[:16].encode()
    s = j["e"].replace("-", "+").replace("_", "/").replace(",", "=")
    pt = unpad(AES.new(key, AES.MODE_CBC, iv).decrypt(
        base64.b64decode(s + "=" * (-len(s) % 4))), 16)
    return j, json.loads(pt.decode())


# ---------- 4. V303 验证 ----------
def verify(ui: str, sk: str) -> int:
    obj = {"ci": "93", "cs": "0", "pack": "com.popcap.pvz2cthdbk", "pi": ui,
           "sk": sk, "ui": ui, "v": "9.9.8",
           "al": [{"id": 10849, "abi": 0, "type": 1, "config_version": 1}]}
    key = hashlib.md5((SALT + "V303").encode()).hexdigest().encode()
    iv = hashlib.md5(key).hexdigest()[:16].encode()
    e = b64u(AES.new(key, AES.MODE_CBC, iv).encrypt(
        pad(json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode(), 16)))
    body = (
        "--%s\r\nContent-Disposition: form-data; name=\"req\"\r\n\r\nV303\r\n"
        "--%s\r\nContent-Disposition: form-data; name=\"e\"\r\n\r\n%s\r\n"
        "--%s\r\nContent-Disposition: form-data; name=\"ev\"\r\n\r\n3\r\n"
        "--%s--\r\n" % (BOUNDARY, BOUNDARY, e, BOUNDARY, BOUNDARY)
    ).encode()
    h = {"User-Agent": UA,
         "Content-Type": "multipart/form-data; boundary=%s" % BOUNDARY,
         "Connection": "keep-alive"}
    r = requests.post(GAME, data=body, headers=h, timeout=30)
    try:
        return int(json.loads(r.text).get("r", -1))
    except Exception:
        return -1


def main():
    check = "--check" in sys.argv
    tpl = json.load(open(TEMPLATE, encoding="utf-8"))
    print("模板: oi=%s di=%s s=%s" % (tpl["oi"], tpl["di"], tpl["s"]))

    tk = pvzu_login()
    print("token: %s..." % tk["token"][:40])

    j, inner = post_v202(v202_payload(tpl, tk["token"]))
    print("V202 ->", {k: v for k, v in j.items() if k != "e"})
    if not inner or inner.get("r") != 0:
        print("失败:", inner)
        return 1

    d = inner["d"]
    ui, sk = d["ui"], d["sk"]
    print("拿到会话: ui=%s sk=%s" % (ui, sk))

    os.makedirs(os.path.dirname(SESSION), exist_ok=True)
    json.dump({"ui": ui, "sk": sk, "ts": int(time.time())},
              open(SESSION, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print("已写入", SESSION)

    if check:
        time.sleep(2)
        r = verify(ui, sk)
        print("V303 验证 -> r =", r, "(0 = 完全可用)")
        return 0 if r == 0 else 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
