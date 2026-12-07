#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""在云服务器上跑 pvzu /user/login 探测（urllib，无第三方依赖）。"""
import hashlib
import json
import sys
import time
import urllib.error
import urllib.request

APIKEY = "6k&h2D0204an"
UA = "Dalvik/2.1.0 (Linux; U; Android 16; PKR110 Build/AP3A.240617.008)"
ACCT, PWD = "13800000000", "<PASSWORD>"


def login(channel=10011, login_type=1, token="-1", code="-1",
          device="3f2a1b4c5d6e7f80", sdk="4.0", tag=""):
    b = {"account": ACCT, "phone": "-1", "login_type": login_type,
         "token": token, "code": code, "password": PWD,
         "app_id": 109, "channel_id": channel, "device_type": 1,
         "device_id": device, "sdk_version": sdk, "device_name": "Xiaomi V2366GA"}
    body = json.dumps(b, separators=(",", ":"))
    ts = str(int(time.time()))
    sign = hashlib.md5(("x-timestamp=" + ts + "&" + body + APIKEY).encode()).hexdigest()
    h = {"x-timestamp": ts, "x-sign": sign, "Authorization": "",
         "Content-Type": "application/json; charset=utf-8", "User-Agent": UA}
    req = urllib.request.Request("https://pvzu.ditwan.cn/user/login",
                                 data=body.encode(), headers=h, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=25) as r:
            txt = r.read().decode("utf-8", "replace")
            return r.status, txt
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except Exception as e:
        return -1, str(e)[:120]


if __name__ == "__main__":
    cases = [("默认 10011/type1", dict(channel=10011, login_type=1))]
    if "--matrix" in sys.argv:
        cases = [
            ("10011/type1", dict(channel=10011, login_type=1)),
            ("10011/type2", dict(channel=10011, login_type=2)),
            ("208/type1", dict(channel=208, login_type=1)),
            ("250/type1", dict(channel=250, login_type=1)),
            ("261/type1", dict(channel=261, login_type=1)),
            ("215/type1", dict(channel=215, login_type=1)),
            ("10011/type1 phone=账号", dict(channel=10011, login_type=1)),
        ]
    for tag, kw in cases:
        st, txt = login(**kw)
        print("%-22s -> %s %s" % (tag, st, txt[:300]))
        time.sleep(4)
