#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pcAP-over-ip 接收器：把 PCAPdroid 的 TCP 导出流原样写成 .pcap 文件。

用法：
    手机端 PCAPdroid: 流量转储 -> TCP 导出器 -> 127.0.0.1:12345
    PC 端: adb reverse tcp:12345 tcp:12345
           python pcap_recv.py [端口] [输出文件]
"""
import socket
import sys
import time

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 12345
OUT = sys.argv[2] if len(sys.argv) > 2 else r"E:\pvz2\local\capture.pcap"

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", PORT))
srv.listen(4)
print("listening 127.0.0.1:%d -> %s" % (PORT, OUT), flush=True)

f = open(OUT, "wb")
total = 0
t0 = time.time()
srv.settimeout(1.0)
while True:
    try:
        c, a = srv.accept()
    except socket.timeout:
        if time.time() - t0 > 3600:
            break
        continue
    print("connected from %s" % (a,), flush=True)
    c.settimeout(600)
    try:
        while True:
            d = c.recv(262144)
            if not d:
                break
            f.write(d)
            f.flush()
            total += len(d)
    except Exception as ex:
        print("recv stop: %s" % ex, flush=True)
    finally:
        try:
            c.close()
        except Exception:
            pass
        print("connection closed, total %d bytes" % total, flush=True)
    if time.time() - t0 > 3600:
        break

f.close()
print("done, %d bytes -> %s" % (total, OUT), flush=True)
