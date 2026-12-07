#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
从 PCAPdroid 抓到的 pcap（DLT_RAW=101）里还原游戏服务器 HTTP 明文。

- 按 TCP 方向重组（同方向按 seq 排序拼接）
- 解析 HTTP 请求/响应，抽出 multipart 的 req / e / ev 和 eu 头
- 用默认密钥 MD5(SALT+req) 解密：能解开 = 传输密钥；解不开 = 会话密钥

用法：python pcap_http.py [pcap路径] [--host 103.143.17.145]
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
HOSTF = ""
for i, a in enumerate(sys.argv):
    if a == "--host" and i + 1 < len(sys.argv):
        HOSTF = sys.argv[i + 1]
    elif not a.startswith("--") and i > 0 and a.endswith(".pcap"):
        PCAP = a


def b64d(s):
    s = s.replace("-", "+").replace("_", "/").replace(",", "=")
    return base64.b64decode(s + "=" * (-len(s) % 4))


def kv(s1):
    k = hashlib.md5(s1.encode()).hexdigest().encode()
    return k, hashlib.md5(k).hexdigest()[:16].encode()


def parse_pcap(path):
    data = open(path, "rb").read()
    if data[:4] != b"\xd4\xc3\xb2\xa1":
        raise SystemExit("不是 pcap LE: %r" % data[:4])
    linktype = struct.unpack("<I", data[20:24])[0]
    off = 24
    out = []
    while off + 16 <= len(data):
        ts, tu, incl, orig = struct.unpack("<IIII", data[off:off + 16])
        off += 16
        pkt = data[off:off + incl]
        off += incl
        out.append(pkt)
    return linktype, out


def ipv4_info(pkt, linktype):
    p = pkt
    if linktype == 1:
        if len(p) < 14:
            return None
        et = struct.unpack(">H", p[12:14])[0]
        p = p[14:]
        if et == 0x8100:
            p = p[4:]
    elif linktype != 101:
        return None
    if not p or (p[0] >> 4) != 4:
        return None
    ihl = (p[0] & 0xF) * 4
    if len(p) < ihl + 4:
        return None
    proto = p[9]
    src = ".".join(str(b) for b in p[12:16])
    dst = ".".join(str(b) for b in p[16:20])
    tot = struct.unpack(">H", p[2:4])[0]
    payload = p[ihl:tot] if 0 < tot <= len(p) else p[ihl:]
    return proto, src, dst, payload


def streams(path):
    lt, pkts = parse_pcap(path)
    segs = defaultdict(list)
    for pkt in pkts:
        info = ipv4_info(pkt, lt)
        if not info:
            continue
        proto, src, dst, payload = info
        if proto != 6 or len(payload) < 20:
            continue
        sport, dport = struct.unpack(">HH", payload[0:4])
        seq = struct.unpack(">I", payload[4:8])[0]
        doff = (payload[12] >> 4) * 4
        data = payload[doff:]
        if data:
            segs[((src, sport), (dst, dport))].append((seq, data))
    out = {}
    for k, v in segs.items():
        v.sort()
        out[k] = b"".join(d for _, d in v)
    return lt, len(pkts), out


def parse_multipart(body, ctype):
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
        h, v = chunk.split(b"\r\n\r\n", 1)
        for ln in h.split(b"\r\n"):
            if b"name=" in ln:
                s = ln.decode("latin-1")
                f[s[s.index("name=") + 5:].strip().strip('"')] = v.decode("latin-1")
    return f


def http_msgs(blob):
    """把一条字节流切成 HTTP 消息，返回 [(start_line, headers_dict, body)]"""
    res = []
    pos = 0
    while True:
        i = blob.find(b"\r\n\r\n", pos)
        if i < 0:
            break
        head = blob[pos:i].decode("latin-1", "replace")
        pos = i + 4
        lines = head.split("\r\n")
        if not lines or not lines[0]:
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
                    ln = int(blob[pos:j].split(b";")[0], 16)
                except Exception:
                    break
                pos = j + 2
                if ln == 0:
                    pos += 2
                    break
                body += blob[pos:pos + ln]
                pos += ln + 2
        else:
            body = b""
        res.append((lines[0], h, body))
        if pos >= len(blob):
            break
    return res


def main():
    lt, npk, st = streams(PCAP)
    print("linktype=%d packets=%d flows=%d" % (lt, npk, len(st)))
    pairs = []
    for (src, dst), blob in st.items():
        if HOSTF and HOSTF not in dst[0] and HOSTF not in src[0]:
            continue
        if not blob.startswith((b"GET ", b"POST ")):
            continue
        rev = st.get((dst, src), b"")
        pairs.append((src, dst, blob, rev))
    print("http flows=%d" % len(pairs))
    n_req = 0
    for (src, dst, c2s, s2c) in pairs:
        reqs = http_msgs(c2s)
        resps = http_msgs(s2c)
        for idx, (line, h, body) in enumerate(reqs):
            n_req += 1
            print("\n### %s:%d -> %s:%d" % (src[0], src[1], dst[0], dst[1]))
            print("  %s" % line)
            if "eu" in h:
                print("  eu=%r" % h["eu"])
            f = parse_multipart(body, h.get("content-type", ""))
            if f:
                print("  fields=%s" % {k: (v if len(v) < 80 else "<%d bytes>" % len(v)) for k, v in f.items()})
                name = f.get("req")
                e = f.get("e")
                if name and e:
                    try:
                        ct = b64d(e)
                        key, iv = kv(SALT + name)
                        pt = AES.new(key, AES.MODE_CBC, iv).decrypt(ct)
                        try:
                            j = json.loads(unpad(pt, 16).decode())
                            print("  PLAIN(default key): %s" % json.dumps(j, ensure_ascii=False)[:600])
                        except Exception:
                            print("  >> 会话密钥加密 (不是 salt+req)，ct=%d 首块=%s" % (len(ct), pt[:16].hex()))
                    except Exception as ex:
                        print("  e 解码失败 %s" % ex)
            # 对应响应
            for (rline, rh, rbody) in resps:
                if rbody and (b'"i":"' in rbody or b'"r":' in rbody):
                    print("  <= %s  %r" % (rline, rbody[:300].decode("utf-8", "replace")))
                    try:
                        j = json.loads(rbody.decode("utf-8"))
                        if j.get("i") and j.get("e"):
                            key, iv = kv(SALT + j["i"])
                            pt = AES.new(key, AES.MODE_CBC, iv).decrypt(b64d(j["e"]))
                            try:
                                print("     RESP 明文(default): %s" % json.dumps(
                                    json.loads(unpad(pt, 16).decode()), ensure_ascii=False)[:600])
                            except Exception:
                                print("     RESP 非默认密钥 ct=%d" % len(pt))
                    except Exception:
                        pass
                    break
    print("\n共 %d 个请求" % n_req)


if __name__ == "__main__":
    main()
