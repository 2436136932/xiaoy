#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""连接阿里云服务器，探测环境与 pvzu 可达性。"""
import sys

import paramiko

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

HOST, USER, PWD = "47.103.81.212", "root", "<PASSWORD>"

c = paramiko.SSHClient()
c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
c.connect(HOST, username=USER, password=PWD, timeout=25, banner_timeout=25)

cmds = [
    ("系统", "uname -a; cat /etc/os-release | head -3"),
    ("python", "which python3 python; python3 -V 2>&1"),
    ("curl", "which curl; curl --version 2>&1 | head -1"),
    ("出口IP", "curl -s --max-time 12 https://myip.ipip.net || curl -s --max-time 12 http://ip-api.com/json/"),
    ("pvzu连通", "curl -s -o /dev/null -w 'pvzu GET / => %{http_code}\\n' --max-time 15 https://pvzu.ditwan.cn/ ; curl -s -o /dev/null -w 'pvzu POST => %{http_code}\\n' --max-time 15 -X POST https://pvzu.ditwan.cn/user/login -H 'Content-Type: application/json' -d '{}'"),
    ("游戏服", "curl -s -o /dev/null -w 'game => %{http_code}\\n' --max-time 15 http://cloudpvz2android.ditwan.cn/index.php"),
]
for tag, cmd in cmds:
    print("\n=== %s ===" % tag)
    _, out, err = c.exec_command(cmd, timeout=60)
    print(out.read().decode("utf-8", "replace").strip()[:800])
    e = err.read().decode("utf-8", "replace").strip()
    if e:
        print("[stderr]", e[:300])
c.close()
