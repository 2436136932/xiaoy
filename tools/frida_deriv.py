#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
用 frida 在真机上 hook libSrc.so+0x2352c2c，dump 会话密钥派生的输入输出。
前提：设备上 frida-server 以 root 在跑（127.0.0.1:27042，已 adb forward）。

用法：
  python frida_deriv.py spawn   # 冷启动游戏并挂载（推荐，能抓到登录全过程）
  python frida_deriv.py attach  # 挂到已在运行的游戏
"""
import json
import os
import sys
import time

import frida

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

PKG = "com.popcap.pvz2cthdbk"
HERE = os.path.dirname(os.path.abspath(__file__))
JS = os.path.join(HERE, "hook_deriv.js")
OUT = r"E:\pvz2\local\deriv.jsonl"


def on_message(msg, data):
    if msg.get("type") == "send":
        p = msg.get("payload") or {}
        line = json.dumps(p, ensure_ascii=False)
        print(line, flush=True)
        with open(OUT, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    else:
        print("MSG", json.dumps(msg, ensure_ascii=False)[:400], flush=True)


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "attach"
    dev = frida.get_device_manager().add_remote_device("127.0.0.1:27042")
    src = open(JS, encoding="utf-8").read()

    if mode == "spawn":
        pid = dev.spawn([PKG])
        print("spawned pid=%d" % pid, flush=True)
        session = dev.attach(pid)
        script = session.create_script(src)
        script.on("message", on_message)
        script.load()
        time.sleep(0.5)
        dev.resume(pid)
        print("resumed", flush=True)
    else:
        session = dev.attach(PKG)
        script = session.create_script(src)
        script.on("message", on_message)
        script.load()
        print("attached", flush=True)

    print("logging to %s ; Ctrl-C 结束" % OUT, flush=True)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
