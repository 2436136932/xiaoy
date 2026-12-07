#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
把 pcap 里与游戏服务器的所有 HTTP 请求/响应成对列出，并尝试破解会话密钥。

策略：
 1. 按 TCP 方向重组；每个方向按出现顺序切 HTTP 消息。
 2. 请求侧的 multipart 里取 req / e / ev；响应侧按 JSON 里 "i" 取 req 名。
 3. 默认密钥 MD5(SALT+req) 能解开的 -> 明文（拿到 sk/s/ui 等会话串）。
 4. 用第 3 步得到的候选串，穷举 A：key=MD5(A+req)、iv=MD5(key)[:16]，
    去解「解不开」的那些请求密文，PKCS#7 + JSON 通过即命中。
"""
import base64
import hashlib
import json
import struct
import sys
from collections import defaultdict

from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

SALT = "1geh6fvq4r20M02s"
PCAP = r"E:\pvz2\local\capture.pcap"
TARGET = "103.143.17.145"
if len(sys.argv) > 1:
    PCAP = sys.argv[1]


def b64d(s):
    s = s.replace("-", "+").replace("_", "/").replace(",", "=")
    return base64.b64decode(s + "=" * (-len(s) % 4))


def kv(a):
    k = hashlib.md5(a.encode() if isinstance(a, str) else a).hexdigest().encode()
    return k, hashlib.md5(k).hexdigest()[:16].encode()


def parse_pcap(path):
    data = open(path, "rb").read()
    linktype = struct.unpack("<I", data[20:24])[0]
    off, out = 24, []
    while off + 16 <= len(data):
        ts, tu, incl, orig = struct.unpack("<IIII", data[off:off + 16])
        off += 16
        out.append(data[off:off + incl])
        off += incl
    return linktype, out


def ipv4(pkt, lt):
    p = pkt
    if lt == 1:
        p = p[14:]
    elif lt != 101:
        return None
    if not p or (p[0] >> 4) != 4:
        return None
    ihl = (p[0] & 0xF) * 4
    if len(p) < ihl + 4:
        return None
    tot = struct.unpack(">H", p[2:4])[0]
    return (p[9], ".".join(str(x) for x in p[12:16]),
            ".".join(str(x) for x in p[16:20]),
            p[ihl:tot] if 0 < tot <= len(p) else p[ihl:])


def build_streams(path):
    lt, pkts = parse_pcap(path)
    segs = defaultdict(list)
    order = []
    for pkt in pkts:
        info = ipv4(pkt, lt)
        if not info:
            continue
        proto, src, dst, payload = info
        if proto != 6 or len(payload) < 20:
            continue
        sport, dport = struct.unpack(">HH", payload[0:4])
        seq = struct.unpack(">I", payload[4:8])[0]
        data = payload[(payload[12] >> 4) * 4:]
        if not data:
            continue
        k = ((src, sport), (dst, dport))
        if k not in segs:
            order.append(k)
        segs[k].append((seq, data))
    st = {}
    for k in order:
        v = sorted(segs[k])
        st[k] = b"".join(d for _, d in v)
    return st


def msgs(blob):
    res, pos = [], 0
    while True:
        i = blob.find(b"\r\n\r\n", pos)
        if i < 0:
            break
        head = blob[pos:i].decode("latin-1", "replace")
        pos = i + 4
        lines = head.split("\r\n")
        if not lines[0]:
            break
        h = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                h[k.strip().lower()] = v.strip()
        if "content-length" in h:
            n = int(h["content-length"] or 0)
            body = blob[pos:pos + n]
            pos += n
        elif h.get("transfer-encoding", "").lower() == "chunked":
            body = b""
            while True:
                j = blob.find(b"\r\n", pos)
                if j < 0:
                    break
                try:
                    n = int(blob[pos:j].split(b";")[0], 16)
                except Exception:
                    break
                pos = j + 2
                if n == 0:
                    pos += 2
                    break
                body += blob[pos:pos + n]
                pos += n + 2
        else:
            body = b""
        res.append((lines[0], h, body))
        if pos >= len(blob):
            break
    return res


def multipart(body, ctype):
    if "multipart" not in (ctype or "").lower():
        return None
    bnd = None
    for p in ctype.split(";"):
        p = p.strip()
        if p.lower().startswith("boundary="):
            bnd = p[9:].strip('"')
    if not bnd:
        return None
    f = {}
    for chunk in body.split(("--" + bnd).encode()):
        chunk = chunk.strip(b"\r\n")
        if not chunk or chunk == b"--" or b"\r\n\r\n" not in chunk:
            continue
        hd, v = chunk.split(b"\r\n\r\n", 1)
        for ln in hd.split(b"\r\n"):
            if b"name=" in ln:
                s = ln.decode("latin-1")
                f[s[s.index("name=") + 5:].strip().strip('"')] = v.decode("latin-1")
    return f


def main():
    st = build_streams(PCAP)
    reqs, resps = [], []
    for (src, dst), blob in st.items():
        if dst[0] != TARGET and src[0] != TARGET:
            continue
        if blob.startswith((b"POST ", b"GET ")):
            for line, h, body in msgs(blob):
                f = multipart(body, h.get("content-type", "")) or {}
                e = f.get("e")
                name = f.get("req")
                if not name:
                    # 可能是响应流
                    continue
                reqs.append({"name": name, "eu": h.get("eu"), "e": e,
                             "ct": b64d(e) if e else b"",
                             "hdr": h})
        else:
            for line, h, body in msgs(blob):
                try:
                    j = json.loads(body.decode("utf-8"))
                except Exception:
                    continue
                resps.append(j)

    print("请求 %d 个，响应 %d 个" % (len(reqs), len(resps)))
    secrets = {}

    def add(v, tag):
        if isinstance(v, (str, int)) and len(str(v)) >= 6:
            secrets.setdefault(str(v), tag)

    for r in reqs:
        if not r["e"]:
            continue
        key, iv = kv(SALT + r["name"])
        try:
            pt = AES.new(key, AES.MODE_CBC, iv).decrypt(r["ct"])
            j = json.loads(unpad(pt, 16).decode())
            r["plain"] = j
            print("[默认密钥] %-6s eu=%r  %s" % (r["name"], r["eu"], json.dumps(j, ensure_ascii=False)[:200]))
            for k, v in j.items():
                add(v, "%s.%s" % (r["name"], k))
        except Exception:
            r["plain"] = None
            print("[会话密钥] %-6s eu=%r ct=%d" % (r["name"], r["eu"], len(r["ct"])))

    for j in resps:
        i = j.get("i")
        if j.get("e") and i:
            try:
                key, iv = kv(SALT + i)
                pt = AES.new(key, AES.MODE_CBC, iv).decrypt(b64d(j["e"]))
                d = json.loads(unpad(pt, 16).decode())
                print("[响应默认] %-6s %s" % (i, json.dumps(d, ensure_ascii=False)[:400]))
                dd = d.get("d")
                if isinstance(dd, dict):
                    for k, v in dd.items():
                        add(v, "%s.d.%s" % (i, k))
                elif isinstance(dd, str):
                    add(dd, "%s.d" % i)
            except Exception:
                print("[响应非默认] %-6s e=%d" % (i, len(j["e"])))
        elif j.get("r") is not None:
            print("[响应明文] %s %s" % (i, json.dumps(j, ensure_ascii=False)[:160]))

    print("\n候选串 %d 个" % len(secrets))
    for s, tag in list(secrets.items())[:20]:
        print("   %-40s <- %s" % (s[:40], tag))

    # 穷举
    cand = {}
    for s, tag in secrets.items():
        cand[s] = tag
        for s2, tag2 in secrets.items():
            if s2 != s and len(s) < 200 and len(s2) < 200:
                cand[s + s2] = tag + "+" + tag2
    ui = secrets.get("884521967")
    print("组合 %d 个，开始穷举 ..." % len(cand))
    locked = [r for r in reqs if r["e"] and r.get("plain") is None and len(r["ct"]) >= 48]
    hit = 0
    for r in locked[:12]:
        name = r["name"]
        for A, tag in cand.items():
            key, iv = kv(A + name)
            pt = AES.new(key, AES.MODE_CBC, iv).decrypt(r["ct"])
            try:
                j = json.loads(unpad(pt, 16).decode())
                print("***** 命中 req=%s  A=%r(%s)" % (name, A[:60], tag))
                print("      %s" % json.dumps(j, ensure_ascii=False)[:400])
                hit += 1
                break
            except Exception:
                pass
    if not hit:
        print("没有命中；A 不在候选串里（可能来自 eu、时间戳或两步派生）")


if __name__ == "__main__":
    main()
