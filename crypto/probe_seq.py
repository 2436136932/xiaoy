#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
按真机抓到的请求序列，直接重放官方 index.php 链路，验证是否完全不需要 V202。
抓包来源：vivo Y75 真机内存 dump（memsniff），明文用默认密钥 MD5(SALT+req) 解出。
"""
import base64
import hashlib
import json
import sys
import time

import requests
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

SALT = "1geh6fvq4r20M02s"
GAME = "http://cloudpvz2android.ditwan.cn/index.php"
UA = "Dalvik/2.1.0 (Linux; U; Android 7.1.1; vivo Y75 Build/N6F26Q)"
BOUNDARY = "_{{}}_"


def b64u(b: bytes) -> str:
    return (base64.b64encode(b).decode()
            .replace("+", "-").replace("/", "_").replace("=", ","))


def b64d(s: str) -> bytes:
    s = s.strip().replace("-", "+").replace("_", "/").replace(",", "=")
    return base64.b64decode(s + "=" * (-len(s) % 4))


def key_iv(req: str):
    key = hashlib.md5((SALT + req).encode()).hexdigest().encode()
    return key, hashlib.md5(key).hexdigest()[:16].encode()


def enc(req: str, obj) -> str:
    key, iv = key_iv(req)
    plain = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode()
    return b64u(AES.new(key, AES.MODE_CBC, iv).encrypt(pad(plain, 16)))


def dec(req: str, e: str):
    key, iv = key_iv(req)
    try:
        return json.loads(unpad(AES.new(key, AES.MODE_CBC, iv).decrypt(b64d(e)), 16).decode())
    except Exception as ex:
        return {"__decrypt_error": str(ex)}


def call(req: str, obj, label=None):
    e = enc(req, obj)
    body = (
        "--%s\r\nContent-Disposition: form-data; name=\"req\"\r\n\r\n%s\r\n"
        "--%s\r\nContent-Disposition: form-data; name=\"e\"\r\n\r\n%s\r\n"
        "--%s\r\nContent-Disposition: form-data; name=\"ev\"\r\n\r\n3\r\n"
        "--%s--\r\n" % (BOUNDARY, req, BOUNDARY, e, BOUNDARY, BOUNDARY)
    ).encode()
    h = {"User-Agent": UA,
         "Content-Type": "multipart/form-data; boundary=%s" % BOUNDARY,
         "Connection": "keep-alive"}
    r = requests.post(GAME, data=body, headers=h, timeout=30)
    print("--- %s %s (%s) -> HTTP %d, %d bytes" % (label or "", req,
          json.dumps(obj, ensure_ascii=False)[:120], r.status_code, len(r.content)))
    try:
        j = json.loads(r.text)
    except Exception:
        print("    RAW:", r.text[:400])
        return None
    outer = {k: (v[:24] + "..." if isinstance(v, str) and len(v) > 24 else v)
             for k, v in j.items()}
    print("    outer:", json.dumps(outer, ensure_ascii=False)[:300])
    if isinstance(j, dict) and j.get("e"):
        d = dec(req, j["e"])
        print("    inner:", json.dumps(d, ensure_ascii=False)[:700])
        return d
    return None


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    time.sleep(1)

    call("C10001", {"di": "", "ma": "vivo Y75", "mac": "02:00:00:00:00:00",
                    "pack": "com.popcap.pvz2cthdbk", "pi": "", "ui": "", "ver": "4.2.8"},
         "device-init")
    time.sleep(3)

    call("V245", {"c": "93", "pack": "com.popcap.pvz2cthdbk", "pi": "", "pv": "1895",
                  "ui": "", "v": "4.2.8"}, "version-check")
    time.sleep(3)

    call("V1270", {"cv": "4.2.8", "pi": "", "sk": "", "t": "0", "ui": ""}, "session-check")
    time.sleep(3)

    call("I7", {"di": "", "pi": "", "ud": "", "ui": ""}, "device-id")
