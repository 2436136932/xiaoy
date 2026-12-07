#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
取出 xiaoh /process_text 对 V202 的密文，做两件事：
 1) 与本地 salt+V202 复现比对（相等 → 它也用 salt）
 2) 用候选密钥解密，找出它真正用的 key（→ 就是 pvzu 会话密钥）
"""
import base64
import hashlib
import itertools
import json
import re
import sys

import requests
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
API = "https://xiaoh.top"
SALT = "1geh6fvq4r20M02s"
EK = "a059e5f2bccb40a398218cb0db2a30f1"
UI, SK = "884521967", "5299ec6492b54726a191c2da588dd939"
SK = "5295ec6492b54726a191c2da588dd939"

e_obj = {"al": [{"id": 10622, "abi": 0, "type": 1, "config_version": 1}],
         "ci": "93", "cs": "0", "pack": "com.popcap.pvz2cthdbk",
         "pi": UI, "sk": SK, "ui": UI, "v": "9.9.8"}

r = requests.post(API + "/process_text",
                  json={"req": "V202", "e": e_obj, "ev": 3, "ek": EK},
                  headers={"User-Agent": "Mozilla/5.0"}, timeout=30)
j = r.json()
body = j.get("body", "")
eu = (j.get("headers") or {}).get("eu")
m = re.search(r'name="e"\r\n\r\n([^\r]+)', body)
e_x = m.group(1) if m else ""
print("eu:", eu)
print("xiaoh e:", e_x[:90], "len", len(e_x))


def b64d(x):
    x = x.strip().replace("-", "+").replace("_", "/").replace(",", "=")
    return base64.b64decode(x + "=" * (-len(x) % 4))


def b64u(b):
    return base64.b64encode(b).decode().replace("+", "-").replace("/", "_").replace("=", ",")


CT = b64d(e_x)
plain = json.dumps(e_obj, separators=(",", ":"), ensure_ascii=False).encode()

# 1) 本地 salt+V202 复现
k = hashlib.md5((SALT + "V202").encode()).hexdigest().encode()
iv = hashlib.md5(k).hexdigest()[:16].encode()
mine = b64u(AES.new(k, AES.MODE_CBC, iv).encrypt(pad(plain, 16)))
print("\n本地 salt+V202 复现:", mine[:90], "len", len(mine))
print("与 xiaoh 相同?", mine == e_x)

# 2) 用候选解密
ATOMS = [SALT, "V202", UI, SK, "com.popcap.pvz2cthdbk", "9.9.8", "", "0", "3"]
cands = {}
for a in ATOMS:
    cands[a or "empty"] = a
    cands["md5(%r)" % a] = hashlib.md5(a.encode()).hexdigest()
for a, b in itertools.permutations(ATOMS, 2):
    for sep in ("", "_", "|", ":", "-"):
        cands["%s%s%s" % (a, sep, b)] = a + sep + b

hits = 0
for name, s1 in cands.items():
    b = s1.encode()
    h = hashlib.md5(b).hexdigest()
    for kn, kk in (("md5hex", h.encode()), ("md5dig", hashlib.md5(b).digest()),
                   ("md5hex16", h[:16].encode())):
        if len(kk) not in (16, 24, 32):
            continue
        for ivn, ivv in (("md5hex16", hashlib.md5(kk).hexdigest()[:16].encode()),
                         ("md5dig", hashlib.md5(kk).digest()),
                         ("zero", b"\0" * 16),
                         ("eu", b64d(eu) if eu else b"\0" * 16)):
            if len(ivv) != 16:
                continue
            try:
                pt = unpad(AES.new(kk, AES.MODE_CBC, ivv).decrypt(CT), 16)
            except Exception:
                continue
            if b'"al"' in pt or b'"ci"' in pt or b"V202" in pt:
                hits += 1
                print("\n★★ %s / %s / iv=%s" % (name, kn, ivn))
                print(pt[:300])
print("\n解密命中", hits)
