#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""V202 生成器：真机明文格式 + 官方公钥（RSA PKCS#1 v1.5，245 字节/块）。"""
import base64
import hashlib
import json
import random
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

PEM_PATH = r"E:\pvz2\project\reverse\origpub.bin"   # 官方公钥（451B PEM，含结尾换行）
BLOCK = 245          # RSA-2048 PKCS#1 v1.5 最大明文
CHUNK_TOTAL = 735    # 3 块

_pub = None


def pub():
    global _pub
    if _pub is None:
        _pub = serialization.load_pem_public_key(open(PEM_PATH, "rb").read())
    return _pub


def rnd_hex(n=32):
    return "".join(random.choice("0123456789abcdef") for _ in range(n))


def rnd_b64ish(n=32):
    # 抓包里 ek 的字符集是 [A-Za-z0-9]
    al = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    return "".join(random.choice(al) for _ in range(n))


HEAD = {"appId": "109", "appVersion": "1.0", "channelId": "208",
        "channelSdkVersion": "dj2.0-4.0.0", "talkwebSdkVersion": "3.0.0"}


def build_plain(oi, token, ui="", di=None, ek=None, li=None, r=None, s=None, pi=""):
    obj = {
        "ci": "93",
        "cv": "4.2.8.1895",
        "di": di or rnd_hex(32),
        "ek": ek or rnd_b64ish(32),
        "head": dict(HEAD),
        "kr": "1",
        "li": li or rnd_hex(32),
        "oi": oi,
        "pi": pi,
        "r": r or str(random.randint(10 ** 9, 2 ** 31 - 1)),
        "s": s or rnd_hex(32),
        "t": token,
        "ui": ui,
    }
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode()


def encrypt_v202(plain: bytes) -> str:
    if len(plain) > CHUNK_TOTAL:
        raise ValueError("plaintext too long: %d" % len(plain))
    k = pub()
    out = b""
    for i in range(0, len(plain), BLOCK):
        out += k.encrypt(plain[i:i + BLOCK], padding.PKCS1v15())
    # 不足 3 块时补齐（服务端按块解析，缺块按空处理）
    while len(out) < 768:
        out += k.encrypt(b"", padding.PKCS1v15())
    return (base64.b64encode(out).decode()
            .replace("+", "-").replace("/", "_").replace("=", ","))


if __name__ == "__main__":
    tok = json.load(open(r"E:\pvz2\project\reverse\own_tokens.json", encoding="utf-8"))
    p = build_plain("109208X" + tok["uid"], tok["token"])
    print("plain len =", len(p))
    print(p.decode()[:400], "...")
    e = encrypt_v202(p)
    print("e len =", len(e))
