#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""V202 登录后，判定哪个字段才是后续请求所需的会话密钥。"""
import base64
import hashlib
import json
import sys
import time

import requests
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

SALT = "1geh6fvq4r20M02s"
GAME = "http://cloudpvz2android.ditwan.cn/index.php"
UA = "Dalvik/2.1.0 (Linux; U; Android 7.1.1; vivo Y75 Build/N6F26Q)"
B = "_{{}}_"
EU303 = "92PU4UL__HfTCM0NPE1hyw,,"
HERE = r"E:\pvz2\project\reverse"


def kiv(req):
    key = hashlib.md5((SALT + req).encode()).hexdigest().encode()
    return key, hashlib.md5(key).hexdigest()[:16].encode()


def b64u(b):
    return base64.b64encode(b).decode().replace("+", "-").replace("/", "_").replace("=", ",")


def b64d(s):
    s = s.replace("-", "+").replace("_", "/").replace(",", "=")
    return base64.b64decode(s + "=" * (-len(s) % 4))


def aes_enc(req, obj):
    key, iv = kiv(req)
    return b64u(AES.new(key, AES.MODE_CBC, iv).encrypt(
        pad(json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode(), 16)))


def aes_dec(req, e):
    key, iv = kiv(req)
    return json.loads(unpad(AES.new(key, AES.MODE_CBC, iv).decrypt(b64d(e)), 16).decode())


def post(req, e_str, eu):
    body = ("--%s\r\nContent-Disposition: form-data; name=\"req\"\r\n\r\n%s\r\n"
            "--%s\r\nContent-Disposition: form-data; name=\"e\"\r\n\r\n%s\r\n"
            "--%s\r\nContent-Disposition: form-data; name=\"ev\"\r\n\r\n3\r\n"
            "--%s--\r\n" % (B, req, B, e_str, B, B)).encode()
    h = {"User-Agent": UA, "Content-Type": "multipart/form-data; boundary=%s" % B,
         "eu": eu, "Connection": "close"}
    r = requests.post(GAME, data=body, headers=h, timeout=25)
    try:
        j = json.loads(r.text)
        if j.get("e"):
            return j, aes_dec(req, j["e"])
        return j, None
    except Exception:
        return {"raw": r.text[:150]}, None


def v202_e(template, token):
    o = dict(template); o["t"] = token
    plain = json.dumps(o, separators=(",", ":"), ensure_ascii=False).encode()
    pub = serialization.load_pem_public_key(open(HERE + r"\origpub.bin", "rb").read())
    out = b""
    for i in range(0, len(plain), 245):
        out += pub.encrypt(plain[i:i + 245], padding.PKCS1v15())
    while len(out) < 768:
        out += pub.encrypt(b"", padding.PKCS1v15())
    return b64u(out)


def main():
    tpl = json.load(open(HERE + r"\v202_template.json", encoding="utf-8"))
    tok = json.load(open(HERE + r"\own_tokens.json", encoding="utf-8"))["token"]
    j, inner = post("V202", v202_e(tpl, tok), EU303)
    print("V202 outer:", {k: v for k, v in j.items() if k != "e"})
    if not inner or inner.get("r") != 0:
        print("V202 失败:", inner); return 1
    d = inner["d"]
    print("d =", json.dumps(d, ensure_ascii=False))
    UI, R_SK, R_S = d["ui"], d["sk"], d.get("s", "")
    json.dump(d, open(r"E:\pvz2\v202_d.json", "w"), ensure_ascii=False, indent=1)

    base = {"ci": "93", "cs": "0", "pack": "com.popcap.pvz2cthdbk", "pi": UI,
            "ui": UI, "v": "9.9.8",
            "al": [{"id": 10849, "abi": 0, "type": 1, "config_version": 1}]}
    trials = [
        ("sk=R.sk", {"sk": R_SK}),
        ("sk=R.s", {"sk": R_S}),
        ("sk=R.sk+s=R.s", {"sk": R_SK, "s": R_S}),
        ("sk=R.s+s=R.sk", {"sk": R_S, "s": R_SK}),
        ("sk=tpl.ek", {"sk": tpl["ek"]}),
    ]
    for name, extra in trials:
        b = dict(base); b.update(extra)
        _, ri = post("V303", aes_enc("V303", b), EU303)
        print("  V303 %-16s -> %s" % (name, ri if ri else "-"))
        time.sleep(3)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
