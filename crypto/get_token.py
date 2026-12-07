#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""拿一个有效 token（优先 refresh，失败再账号密码），然后试探登录请求是否必须带 V202。"""
import hashlib
import json
import sys
import time

import requests

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

APIKEY = "6k&h2D0204an"
BASE = "https://pvzu.ditwan.cn"
OKHTTP = "okhttp/4.9.3"


def signed_post(path, body_obj, auth="", ua=OKHTTP):
    b = json.dumps(body_obj, separators=(",", ":"), ensure_ascii=False)
    ts = str(int(time.time()))
    sign = hashlib.md5(("x-timestamp=" + ts + "&" + b + APIKEY).encode()).hexdigest()
    h = {"Content-Type": "application/json; charset=utf-8",
         "x-timestamp": ts, "x-sign": sign, "Authorization": auth,
         "User-Agent": ua, "Connection": "Keep-Alive"}
    r = requests.post(BASE + path, data=b.encode(), headers=h, timeout=30)
    return r.status_code, r.text


def try_refresh():
    try:
        olds = json.load(open(r"E:\pvz2\project\reverse\own_tokens.json", encoding="utf-8"))
    except Exception:
        return None
    rt = olds.get("refresh_token")
    if not rt:
        return None
    sc, txt = signed_post("/token/refresh", {}, auth=rt)
    print("refresh ->", sc, txt[:300])
    try:
        j = json.loads(txt)
        d = j.get("data") or {}
        if d.get("token"):
            return d
    except Exception:
        pass
    return None


def try_password():
    body = {"account": "13800000000", "phone": "-1", "login_type": 2,
            "token": "-1", "code": "-1", "password": "<PASSWORD>",
            "app_id": 1001, "channel_id": 208, "device_type": 1,
            "device_id": "<DEVICE_ID>", "sdk_version": "4.2.81895",
            "device_name": "vivo Y75"}
    sc, txt = signed_post("/user/login", body)
    print("login ->", sc, txt[:400])
    try:
        return (json.loads(txt).get("data") or {})
    except Exception:
        return None


if __name__ == "__main__":
    d = try_refresh()
    if not d:
        print("refresh 不可用，改用账号密码")
        time.sleep(2)
        d = try_password()
    if not d or not d.get("token"):
        print("拿不到 token")
        raise SystemExit(1)
    out = {"token": d["token"], "refresh_token": d.get("refresh_token"),
           "uid": d.get("uid"), "ts": int(time.time())}
    open(r"E:\pvz2\project\reverse\own_tokens.json", "w", encoding="utf-8").write(
        json.dumps(out, ensure_ascii=False, indent=2))
    print("\nOK uid=%s token=%s..." % (out["uid"], out["token"][:40]))
