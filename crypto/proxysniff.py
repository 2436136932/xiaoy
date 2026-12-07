#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
透明 HTTP 记录代理（无 root、无 ptrace、无 cmdq）。

手机把 http_proxy 指到本机 8888：
    adb shell settings put global http_proxy 192.168.133.4:8888
游戏流量是明文 HTTP（cloudpvz2android.ditwan.cn:80），所以这里能拿到
完整请求行/请求头（含 eu）/multipart 原始体（req / e / ev）以及响应体。

输出：
    E:\\pvz2\\local\\proxy\\flows.jsonl   每条请求一条 JSON（含 body base64）
    E:\\pvz2\\local\\proxy\\raw\\*.bin    原始字节（排错用）

用法：
    python proxysniff.py                 # 监听 0.0.0.0:8888
    python proxysniff.py --port 8888
"""
import base64
import json
import os
import socket
import sys
import threading
import time

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

OUT = r"E:\pvz2\local\proxy"
RAW = os.path.join(OUT, "raw")
os.makedirs(RAW, exist_ok=True)
JSONL = os.path.join(OUT, "flows.jsonl")

LOCK = threading.Lock()
SEQ = [0]


def _nu():
    with LOCK:
        SEQ[0] += 1
        return SEQ[0]


def emit(rec):
    with LOCK:
        with open(JSONL, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")


def b64(b):
    return base64.b64encode(b or b"").decode()


def recv_until(sock, delim, buf):
    while delim not in buf:
        c = sock.recv(65536)
        if not c:
            return None, buf
        buf += c
    i = buf.index(delim) + len(delim)
    return buf[:i], buf[i:]


def parse_head(head):
    lines = head.split(b"\r\n")
    start = lines[0].decode("latin-1")
    hdrs = []
    for ln in lines[1:]:
        if not ln:
            continue
        if b":" in ln:
            k, v = ln.split(b":", 1)
            hdrs.append((k.decode("latin-1"), v.decode("latin-1").strip()))
    return start, hdrs


def hget(hdrs, name):
    n = name.lower()
    for k, v in hdrs:
        if k.lower() == n:
            return v
    return None


def read_body(sock, hdrs, buf):
    te = (hget(hdrs, "transfer-encoding") or "").lower()
    if "chunked" in te:
        body = b""
        while True:
            line, buf = recv_until(sock, b"\r\n", buf)
            if line is None:
                return None, buf
            body += line
            try:
                n = int(line.strip().split(b";")[0], 16)
            except Exception:
                return None, buf
            if n == 0:
                while True:
                    l2, buf = recv_until(sock, b"\r\n", buf)
                    if l2 is None:
                        return None, buf
                    body += l2
                    if l2 == b"\r\n":
                        return body, buf
            need = n + 2
            while len(buf) < need:
                c = sock.recv(65536)
                if not c:
                    return body + buf, b""
                buf += c
            body += buf[:need]
            buf = buf[need:]
    cl = hget(hdrs, "content-length")
    if cl is not None:
        try:
            n = int(cl)
        except Exception:
            return b"", buf
        while len(buf) < n:
            c = sock.recv(262144)
            if not c:
                break
            buf += c
        return buf[:n], buf[n:]
    return b"", buf


def dechunk(body):
    """把 chunked 体还原成实体（失败就原样返回）。"""
    if not body:
        return body
    out = b""
    i = 0
    while True:
        j = body.find(b"\r\n", i)
        if j < 0:
            return out or body
        try:
            n = int(body[i:j].split(b";")[0].strip(), 16)
        except Exception:
            return out or body
        if n == 0:
            return out
        start = j + 2
        out += body[start:start + n]
        i = start + n + 2


def multipart_fields(body, ctype):
    """把 multipart 里的普通字段抽成 dict（只有 req/e/ev 这种小字段）。"""
    fields = {}
    if not body or not ctype or "multipart" not in ctype.lower():
        return fields
    bnd = None
    for part in ctype.split(";"):
        part = part.strip()
        if part.lower().startswith("boundary="):
            bnd = part[9:].strip('"')
    if not bnd:
        return fields
    sep = b"--" + bnd.encode()
    for chunk in body.split(sep):
        chunk = chunk.strip(b"\r\n")
        if not chunk or chunk == b"--":
            continue
        if b"\r\n\r\n" not in chunk:
            continue
        h, v = chunk.split(b"\r\n\r\n", 1)
        name = None
        for ln in h.split(b"\r\n"):
            if b"name=" in ln:
                s = ln.decode("latin-1")
                i = s.index("name=")
                name = s[i + 5:].strip().strip('"').strip()
        if name:
            fields[name] = v.decode("latin-1")
    return fields


def handle(conn, addr, up_host, up_port):
    cid = _nu()
    t0 = time.time()
    try:
        conn.settimeout(600)
        head, buf = recv_until(conn, b"\r\n\r\n", b"")
        if head is None:
            return
        start, hdrs = parse_head(head)
        method = start.split(" ")[0].upper()

        # CONNECT：只做透传（HTTPS 不解密），记录字节数
        if method == "CONNECT":
            target = start.split(" ")[1]
            host, _, port = target.partition(":")
            emit({"seq": cid, "t": round(t0, 3), "kind": "connect",
                  "peer": "%s:%s" % addr, "target": target})
            u = socket.create_connection((host, int(port or 80)), timeout=15)
            u.sendall(head)
            done = [0, 0]

            def pump(a, b, idx):
                try:
                    while True:
                        d = a.recv(65536)
                        if not d:
                            break
                        done[idx] += len(d)
                        b.sendall(d)
                except Exception:
                    pass
            th = threading.Thread(target=pump, args=(conn, u, 0), daemon=True)
            th.start()
            pump(u, conn, 1)
            emit({"seq": cid, "kind": "connect_done", "target": target,
                  "c2s": done[0], "s2c": done[1]})
            return

        # 普通 HTTP：循环处理 keep-alive 上的多条请求
        for _ in range(64):
            if not start:
                break
            parts = start.split(" ")
            path = parts[1] if len(parts) > 1 else "/"
            # absolute-form -> origin-form
            if path.startswith("http://"):
                rest = path[7:]
                if "/" in rest:
                    host, _, p = rest.partition("/")
                    path = "/" + p
                else:
                    host = rest
                    path = "/"
            else:
                host = hget(hdrs, "host") or ("%s:%s" % (up_host, up_port))
            h2 = host.split(":")[0]
            p2 = host.split(":")[1] if ":" in host else "80"
            body, buf = read_body(conn, hdrs, buf)
            if body is None:
                return

            # 重建请求头：请求行改回 origin-form，其余原样
            keep = [ln for ln in (head or b"").split(b"\r\n")[1:] if ln]
            out_head = ("%s %s HTTP/1.1\r\n" % (parts[0], path)).encode() + \
                b"\r\n".join(keep) + b"\r\n\r\n"

            fname = os.path.join(RAW, "c%05d_req.bin" % cid)
            try:
                open(fname, "ab").write(out_head + body)
            except Exception:
                pass

            fields = multipart_fields(body, hget(hdrs, "content-type"))
            rec = {
                "seq": cid, "t": round(time.time(), 3), "kind": "req",
                "peer": "%s:%s" % addr, "host": host, "method": parts[0],
                "path": path, "headers": hdrs,
                "eu": hget(hdrs, "eu"),
                "fields_keys": list(fields.keys()),
                "req": fields.get("req"),
                "e": fields.get("e"),
                "ev": fields.get("ev"),
                "body_b64": b64(body) if len(body) < 400000 else None,
                "body_len": len(body),
            }
            emit(rec)
            print("[%d] %s %s%s%s  %s" % (
                cid, parts[0], host, path,
                ("  REQ=" + fields["req"]) if fields.get("req") else "",
                ("  eu=" + (hget(hdrs, "eu") or "")) if hget(hdrs, "eu") else ""),
                flush=True)

            try:
                up = socket.create_connection((h2, int(p2)), timeout=25)
                up.settimeout(300)
            except Exception as ex:
                emit({"seq": cid, "kind": "error", "error": "connect %s" % ex})
                return
            up.sendall(out_head + body)
            rhead, rbuf = recv_until(up, b"\r\n\r\n", b"")
            if rhead is None:
                up.close()
                return
            rstart, rhdrs = parse_head(rhead)
            code = 0
            try:
                code = int(rstart.split(" ")[1])
            except Exception:
                pass
            conn.sendall(rhead)

            # 边转发边记录（大文件下载不能整块缓冲，否则游戏卡在进度条）
            CAP = 262144
            cap_buf = bytearray()
            total = 0

            def cap_add(b):
                room = CAP - len(cap_buf)
                if room > 0:
                    cap_buf.extend(b[:room])

            te = (hget(rhdrs, "transfer-encoding") or "").lower()
            if "chunked" in te:
                while True:
                    line, rbuf = recv_until(up, b"\r\n", rbuf)
                    if line is None:
                        break
                    conn.sendall(line)
                    cap_add(line)
                    total += len(line)
                    try:
                        n = int(line.strip().split(b";")[0], 16)
                    except Exception:
                        break
                    if n == 0:
                        while True:
                            l2, rbuf = recv_until(up, b"\r\n", rbuf)
                            if l2 is None:
                                break
                            conn.sendall(l2)
                            cap_add(l2)
                            total += len(l2)
                            if l2 == b"\r\n":
                                break
                        break
                    need = n
                    while need > 0:
                        if not rbuf:
                            d = up.recv(min(65536, need))
                            if not d:
                                break
                            rbuf = d
                        take = rbuf[:need]
                        rbuf = rbuf[need:]
                        conn.sendall(take)
                        cap_add(take)
                        total += len(take)
                        need -= len(take)
                    while len(rbuf) < 2:
                        d = up.recv(2)
                        if not d:
                            break
                        rbuf += d
                    conn.sendall(rbuf[:2])
                    cap_add(rbuf[:2])
                    total += 2
                    rbuf = rbuf[2:]
            else:
                cl = hget(rhdrs, "content-length")
                try:
                    remain = int(cl) if cl is not None else -1
                except Exception:
                    remain = -1
                while remain != 0:
                    want = 65536 if remain < 0 else min(65536, remain)
                    d = rbuf[:want]
                    rbuf = rbuf[want:]
                    if not d:
                        d = up.recv(want)
                        if not d:
                            break
                    conn.sendall(d)
                    cap_add(d)
                    total += len(d)
                    if remain > 0:
                        remain -= len(d)

            rbody = bytes(cap_buf)
            fname2 = os.path.join(RAW, "c%05d_resp.bin" % cid)
            try:
                open(fname2, "ab").write(rhead + rbody)
            except Exception:
                pass

            emit({"seq": cid, "t": round(time.time(), 3), "kind": "resp",
                  "peer": "%s:%s" % addr, "status": rstart, "code": code,
                  "headers": rhdrs, "body_b64": b64(rbody),
                  "body_dec_b64": b64(dechunk(rbody)),
                  "body_len": total, "captured": len(rbody),
                  "for_req": fields.get("req")})
            print("      <- %s  %d bytes%s" % (
                rstart, total, "" if total <= CAP else "  (只记录前 %d)" % CAP), flush=True)
            up.close()

            close_it = ("close" in (hget(hdrs, "connection") or "").lower()
                        or "close" in (hget(rhdrs, "connection") or "").lower())
            if close_it:
                return
            del buf
            buf = b""
            head, buf = recv_until(conn, b"\r\n\r\n", buf)
            if head is None:
                return
            start, hdrs = parse_head(head)
    except Exception as ex:
        emit({"seq": cid, "kind": "error", "error": str(ex)[:200]})
    finally:
        try:
            conn.close()
        except Exception:
            pass


def main():
    port = 8888
    for i, a in enumerate(sys.argv):
        if a == "--port" and i + 1 < len(sys.argv):
            port = int(sys.argv[i + 1])
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(128)
    print("proxysniff listening 0.0.0.0:%d  -> %s" % (port, JSONL), flush=True)
    while True:
        c, a = srv.accept()
        threading.Thread(target=handle, args=(c, a, "103.143.17.145", 80),
                         daemon=True).start()


if __name__ == "__main__":
    main()
