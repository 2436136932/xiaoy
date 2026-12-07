#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""用服务端当 oracle：把内存里挖出来的候选串逐个当 A，试 key=MD5(A+req)。"""
import base64
import hashlib
import json
import sys
import time

import requests
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

SALT = "1geh6fvq4r20M02s"
GAME = "http://cloudpvz2android.ditwan.cn/index.php"
UA = "Dalvik/2.1.0 (Linux; U; Android 7.1.1; vivo Y75 Build/N6F26Q)"
B = "_{{}}_"
EU = "92PU4UL__HfTCM0NPE1hyw,,"
UI = "884521967"
OBJ = {"ci": "93", "cs": "0", "pack": "com.popcap.pvz2cthdbk", "v": "9.9.8",
       "al": [{"id": 10849, "abi": 0, "type": 1, "config_version": 1}],
       "pi": UI, "ui": UI}


def b64u(b):
    return base64.b64encode(b).decode().replace("+", "-").replace("_", "/").replace("=", ",")


def post(req, e, eu=EU):
    body = ("--%s\r\nContent-Disposition: form-data; name=\"req\"\r\n\r\n%s\r\n"
            "--%s\r\nContent-Disposition: form-data; name=\"e\"\r\n\r\n%s\r\n"
            "--%s\r\nContent-Disposition: form-data; name=\"ev\"\r\n\r\n3\r\n"
            "--%s--\r\n" % (B, req, B, e, B, B)).encode()
    h = {"User-Agent": UA, "Content-Type": "multipart/form-data; boundary=%s" % B,
         "Connection": "keep-alive", "eu": eu}
    return requests.post(GAME, data=body, headers=h, timeout=25).text.strip()


def try_key(key, iv, plain, req="V303"):
    e = b64u(AES.new(key, AES.MODE_CBC, iv).encrypt(pad(plain, 16)))
    txt = post(req, e)
    try:
        return json.loads(txt).get("r"), txt[:80]
    except Exception:
        return None, txt[:80]


def main():
    cands = [l.strip() for l in open(r"E:\pvz2\local\cand_hex32.txt", encoding="utf-8") if l.strip()]
    print("候选 %d 个" % len(cands))
    plain = json.dumps(OBJ, separators=(",", ":"), ensure_ascii=False).encode()

    def forms(a):
        b = a.encode()
        yield "md5hex(A+req)", hashlib.md5(b + b"V303").hexdigest().encode()
        yield "md5hex(req+A)", hashlib.md5(b"V303" + b).hexdigest().encode()
        yield "md5hex(A)", hashlib.md5(b).hexdigest().encode()
        try:
            yield "raw16", bytes.fromhex(a)
        except Exception:
            pass

    seen = set()
    for a in cands:
        for nm, key in forms(a):
            if len(key) not in (16, 24, 32):
                continue
            iv = hashlib.md5(key).hexdigest()[:16].encode()
            tag = (a, nm)
            if tag in seen:
                continue
            seen.add(tag)
            r, txt = try_key(key, iv, plain)
            if r != 20001:
                print("***** HIT A=%r form=%s -> r=%s %s" % (a, nm, r, txt))
                return 0
            time.sleep(1.0)
    print("全部 20001，A 不在这 25 个里")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
