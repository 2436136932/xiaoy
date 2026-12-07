#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
批量采集每个 req 的 eu 标签（一次性，低频）。
来源：xiaoh /process_text 的响应头（它维护着完整的 eu 表）。
产出：E:\\pvz2\\local\\eu_map.json
"""
import json
import os
import sys
import time

import requests

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
API = "https://xiaoh.top"
UA = {"User-Agent": "Mozilla/5.0", "Origin": API, "Referer": API + "/"}
EK = "a059e5f2bccb40a398218cb0db2a30f1"
UI, SK = "884521967", "a909d82e9559422aafb012e15ab421ee"
BASE = {"ci": "93", "cs": "0", "pack": "com.popcap.pvz2cthdbk",
        "pi": UI, "sk": SK, "ui": UI, "v": "9.9.8"}
OUT = r"E:\pvz2\local\eu_map.json"
SLEEP = 1.3

reqs = json.load(open(r"E:\pvz2\project\reverse\req_list.json", encoding="utf-8"))
eu = {}
if os.path.exists(OUT):
    try:
        eu = json.load(open(OUT, encoding="utf-8"))
    except Exception:
        eu = {}

todo = [r for r in reqs if r not in eu]
print("总 %d，已有 %d，待采 %d" % (len(reqs), len(eu), len(todo)))

for i, req in enumerate(todo, 1):
    try:
        r = requests.post(API + "/process_text",
                          json={"req": req, "e": BASE, "ev": 3, "ek": EK},
                          headers=UA, timeout=25)
        if r.status_code == 200:
            v = (r.json().get("headers") or {}).get("eu")
            if v:
                eu[req] = v
                print("[%d/%d] %-6s %s" % (i, len(todo), req, v))
        else:
            print("[%d/%d] %-6s HTTP %s %s" % (i, len(todo), req, r.status_code, r.text[:60]))
    except Exception as ex:
        print("[%d/%d] %-6s ERR %s" % (i, len(todo), req, str(ex)[:60]))
    if i % 10 == 0:
        json.dump(eu, open(OUT, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    time.sleep(SLEEP)

json.dump(eu, open(OUT, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
print("完成，共 %d 个 eu → %s" % (len(eu), OUT))
