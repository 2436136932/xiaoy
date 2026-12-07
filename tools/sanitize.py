#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""推送前脱敏：把手机号/密码/JWT/GitHub token 替换成占位符。"""
import os
import re

ROOT = r"E:\pvz2\push_repo"

RULES = [
    (re.compile(r"13800000000"), "13800000000"),
    (re.compile(r"153\*\*\*\*4682"), "138****0000"),
    (re.compile(r"<PASSWORD>"), "<PASSWORD>"),
    (re.compile(r"ghp_[A-Za-z0-9]{30,}"), "<GITHUB_TOKEN>"),
    (re.compile(r"eyJhbGciOi[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"), "<JWT>"),
    (re.compile(r"\b8add1d0920ddd25c\b"), "<DEVICE_ID>"),
]

changed = []
for dirpath, _, files in os.walk(ROOT):
    for fn in files:
        if fn.endswith((".pcap", ".db", ".so", ".apk", ".zip")):
            continue
        p = os.path.join(dirpath, fn)
        try:
            raw = open(p, "rb").read()
            text = raw.decode("utf-8")
        except Exception:
            continue
        orig = text
        for rx, rep in RULES:
            text = rx.sub(rep, text)
        if text != orig:
            open(p, "w", encoding="utf-8", newline="").write(text)
            changed.append(os.path.relpath(p, ROOT))

print("脱敏文件 %d 个:" % len(changed))
for c in changed:
    print("  ", c)
