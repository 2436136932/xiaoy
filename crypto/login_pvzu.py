#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
================================================================
 PvZ2 渠道登录 · 一键脚本（单文件 · 仅标准库 · 无外部依赖）
================================================================

用途：向 https://pvzu.ditwan.cn/user/login 完成账号登录，
      拿到游戏会话凭据（含 s1，即后续加密用的会话密钥）。

为什么需要单独跑：
  该服务器有 WAF 按 IP 拦截。家庭宽带 / 部分云服务器会被 403。
  手机移动网络（运营商出口）通常放行。

用法：
  1) 手机开热点，电脑连这个热点（走运营商出口）
  2) python login_pvzu.py
  3) 按提示输入账号密码

或者：把本文件拷到手机上用 Termux 跑（pkg install python）

所有参数均从 APK 逆向得到，硬编码在此，无需再抓包。
================================================================
"""

import hashlib
import json
import ssl
import sys
import time
import urllib.error
import urllib.request

# ─────────────────────────────────────────────────────────────
# 逆向得到的常量
# ─────────────────────────────────────────────────────────────
LOGIN_URL = "https://pvzu.ditwan.cn/user/login"
TEST_URL = "http://pvzu-test.ditwan.cn:8899/user/login"

# libkeyprovider.so: decrypt() = data[i] ^ 0x7b
# 密文 0x26820[:12] = 4d 10 5d 13 49 3f 4b 49 4b 4f 1a 15
_APIKEY_CIPHER = bytes.fromhex("4d105d13493f4b494b4f1a15")
APIKEY = bytes(b ^ 0x7B for b in _APIKEY_CIPHER).decode("ascii")

# assets/TwGameSetting.xml + twOfflinePay.xml + twonlinepay.xml
APP_ID = 109
CHANNEL_ID = 208
SDK_VERSION = "4.0"
CHANNEL_SDK_VERSION = "dj2.0-4.0.0"
TW_APP_KEY = "b0b29851-b8a1-4df5-abcb-a8ea158bea20"

# 模拟设备
DEVICE_ID = "a1b2c3d4e5f60718"
DEVICE_NAME = "Xiaomi M2012K11AC"
USER_AGENT = ("Dalvik/2.1.0 (Linux; U; Android 14; "
              "M2012K11AC Build/UKQ1.230804.001)")

# login_type: 1=账号密码 2=账号 3=快捷 4=一键token
LOGIN_TYPE_PASSWORD = 1


# ─────────────────────────────────────────────────────────────
def build_body(account: str, password: str,
               login_type: int = LOGIN_TYPE_PASSWORD,
               phone: str = "-1", token: str = "-1",
               code: str = "-1") -> str:
    """按 addPublicParams + getLoginParams 的顺序构造请求体"""
    obj = {
        "app_id": APP_ID,
        "channel_id": CHANNEL_ID,
        "device_type": 1,
        "device_id": DEVICE_ID,
        "sdk_version": SDK_VERSION,
        "device_name": DEVICE_NAME,
        "account": account,
        "phone": phone,
        "login_type": login_type,
        "token": token,
        "code": code,
        "password": password,
    }
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False)


def sign(body: str, ts: str) -> str:
    """x-sign = MD5("x-timestamp=" + ts + "&" + body + apiKey)"""
    to_sign = "x-timestamp=" + ts + "&" + body + APIKEY
    return hashlib.md5(to_sign.encode()).hexdigest()


def login(account: str, password: str, url: str = LOGIN_URL,
          timeout: int = 20):
    body = build_body(account, password)
    ts = str(int(time.time()))
    headers = {
        "User-Agent": USER_AGENT,
        "Content-Type": "application/json; charset=utf-8",
        "x-timestamp": ts,
        "x-sign": sign(body, ts),
        "Authorization": "",
    }
    req = urllib.request.Request(
        url, data=body.encode(), method="POST", headers=headers)
    ctx = ssl._create_unverified_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            return resp.status, resp.read().decode("utf-8", "ignore"), \
                   dict(resp.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "ignore"), dict(e.headers)
    except Exception as e:
        return None, "ERR " + str(e), {}


def explain(status, body, hdrs) -> str:
    waf = hdrs.get("X-WAF-Action-Type") or hdrs.get("x-waf-action-type")
    if status == 403:
        if waf:
            ip = hdrs.get("X-WAF-COUNT-KEY", "?")
            return (f"被 WAF 拦截（你的出口 IP = {ip}）。\n"
                    f"   → 换网络：手机开热点让电脑连，或用手机流量\n"
                    f"   → 或等几分钟再试（可能是频率限流）")
        return "403：签名或参数被拒（检查 apiKey / body 是否被改动）"
    if status == 401:
        return "401：缺 x-sign 头（脚本问题，请反馈）"
    if status == 400:
        return "400：参数格式错（缺字段或 JSON 不合法）"
    if status == 404:
        return "404：路径不对（服务端可能改版）"
    if status == 200:
        return "★ 200：登录成功！响应体里应有 ek / v202_data / s1"
    return f"HTTP {status}"


def main():
    print("=" * 62)
    print(" PvZ2 渠道登录（逆向版 · 私有化）")
    print("=" * 62)
    print(f"  apiKey      = {APIKEY!r}")
    print(f"  app_id      = {APP_ID}")
    print(f"  channel_id  = {CHANNEL_ID}")
    print(f"  sdk_version = {SDK_VERSION}")
    print(f"  目标        = {LOGIN_URL}")
    print()

    account = input("账号（手机号）: ").strip()
    if not account:
        print("账号为空，退出")
        return 1
    password = input("密码: ").strip()
    if not password:
        print("密码为空，退出")
        return 1

    print()
    print("正在登录…")
    status, body, hdrs = login(account, password)

    print()
    print("=" * 62)
    print(f"HTTP {status}")
    print("=" * 62)
    print(f"判定: {explain(status, body, hdrs)}")
    print()
    if body:
        print("响应体:")
        try:
            j = json.loads(body)
            print(json.dumps(j, ensure_ascii=False, indent=2)[:4000])
        except Exception:
            print(body[:2000])
    else:
        print("（空响应体）")

    # 保存结果
    if status == 200 and body:
        out = "pvz2_login_result.json"
        try:
            with open(out, "w", encoding="utf-8") as f:
                f.write(body)
            print()
            print(f"已保存到 {out}")
        except Exception as e:
            print(f"保存失败: {e}")

    return 0 if status == 200 else 1


if __name__ == "__main__":
    sys.exit(main())
