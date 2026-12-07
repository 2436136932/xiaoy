#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把 PvZ2 APK 重打包成 debuggable 并做 v1 签名。

步骤：改 AXML 加 android:debuggable="true" -> 重建 zip -> v1 签名(MANIFEST.MF/CERT.SF/CERT.RSA)
用法：python repack.py <src.apk> <dst.apk> [--axml-only]
"""
import base64
import datetime
import hashlib
import os
import struct
import sys
import time
import zipfile

from asn1crypto import cms, x509
from cryptography import x509 as cx509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding as apad
from cryptography.x509.oid import NameOID

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

RES_STRING_POOL = 0x0001
RES_XML_RESOURCE_MAP = 0x0180
RES_XML_START_ELEMENT = 0x0102
ATTR_DEBUGGABLE = 0x0101000F
TYPE_INT_BOOLEAN = 0x12

u16 = lambda b, o: struct.unpack_from("<H", b, o)[0]
u32 = lambda b, o: struct.unpack_from("<I", b, o)[0]


def p16(b, o, v):
    struct.pack_into("<H", b, o, v)


def p32(b, o, v):
    struct.pack_into("<I", b, o, v)


def parse_pool(d, off):
    hs, sz = u16(d, off + 2), u32(d, off + 4)
    strcount, flags = u32(d, off + 8), u32(d, off + 16)
    strstart = u32(d, off + 20)
    utf8 = bool(flags & 0x100)
    base = off + hs           # 偏移表位置
    data0 = off + strstart    # 字符串数据起点（相对 chunk 头）
    strs = []
    for i in range(strcount):
        q = data0 + u32(d, base + i * 4)
        if utf8:
            n = d[q]; q += 1
            if n & 0x80:
                n = ((n & 0x7F) << 8) | d[q]; q += 1
            n2 = d[q]; q += 1
            if n2 & 0x80:
                n2 = ((n2 & 0x7F) << 8) | d[q]; q += 1
            strs.append(d[q:q + n2].decode("utf-8", "replace"))
        else:
            n = u16(d, q); q += 2
            if n & 0x8000:
                n = ((n & 0x7FFF) << 16) | u16(d, q); q += 2
            strs.append(d[q:q + n * 2].decode("utf-16-le", "replace"))
    return {"hs": hs, "sz": sz, "count": strcount, "utf8": utf8, "strs": strs}


def build_pool(pl, extra):
    strs = pl["strs"] + extra
    utf8 = pl["utf8"]
    offs, data = [], bytearray()
    for s in strs:
        offs.append(len(data))
        if utf8:
            e = s.encode("utf-8"); n = len(e)
            data += (bytes([0x80 | (n >> 8), n & 0xFF]) if n > 0x7F else bytes([n])) + e + b"\x00"
        else:
            e = s.encode("utf-16-le"); n = len(e) // 2
            data += (struct.pack("<HH", 0x8000 | (n >> 16), n & 0xFFFF) if n > 0x7FFF
                     else struct.pack("<H", n)) + e + b"\x00\x00"
    # 每个 chunk 的 size 必须是 4 的倍数（ResXMLTree::setTo 严格要求）
    while len(data) % 4:
        data += b"\x00"
    hs = 28
    strstart = hs + 4 * len(strs)
    total = strstart + len(data)
    out = bytearray(total)
    p16(out, 0, RES_STRING_POOL); p16(out, 2, hs); p32(out, 4, total)
    p32(out, 8, len(strs)); p32(out, 12, 0)
    p32(out, 16, 0x100 if utf8 else 0); p32(out, 20, strstart); p32(out, 24, 0)
    for i, o in enumerate(offs):
        p32(out, hs + 4 * i, o)
    out[strstart:strstart + len(data)] = data
    return bytes(out)


def split_chunks(d):
    root_hs = u16(d, 2)
    off, items = root_hs, []
    while off < len(d):
        t, hs, sz = u16(d, off), u16(d, off + 2), u32(d, off + 4)
        if sz <= 0 or off + sz > len(d):
            break
        items.append((t, off, sz))
        off += sz
    return items


def patch_axml(raw):
    d = bytearray(raw)
    items = split_chunks(d)
    pool_idx = next(i for i, it in enumerate(items) if it[0] == RES_STRING_POOL)
    pl = parse_pool(d, items[pool_idx][1])
    names = pl["strs"]
    if "debuggable" in names:
        extra, new_idx = [], names.index("debuggable")
    else:
        extra, new_idx = ["debuggable"], len(names)

    app_i = None
    for i, it in enumerate(items):
        if it[0] != RES_XML_START_ELEMENT:
            continue
        nm = u32(d, it[1] + 20)
        if nm < len(names) and names[nm] == "application":
            app_i = i
            break
    if app_i is None:
        raise RuntimeError("找不到 <application>")

    o, sz = items[app_i][1], items[app_i][2]
    attr_start, attr_size, attr_count = u16(d, o + 24), u16(d, o + 26), u16(d, o + 28)
    elem = bytearray(d[o:o + sz])
    attr = (struct.pack("<II", 0xFFFFFFFF, new_idx) + struct.pack("<I", 0xFFFFFFFF) +
            struct.pack("<HBBI", 8, 0, TYPE_INT_BOOLEAN, 1))
    ins = 16 + attr_start + attr_count * attr_size
    elem[ins:ins] = attr
    p16(elem, 28, attr_count + 1)
    p32(elem, 4, sz + 20)

    rm_i = next((i for i, it in enumerate(items) if it[0] == RES_XML_RESOURCE_MAP), None)
    rm_new = None
    if rm_i is not None:
        o2, sz2 = items[rm_i][1], items[rm_i][2]
        rm = bytearray(d[o2:o2 + sz2])
        hdr = u16(rm, 2)
        body = bytearray(rm[hdr:])
        need = new_idx + 1
        if len(body) < 4 * need:
            body += b"\x00" * (4 * need - len(body))
        struct.pack_into("<I", body, 4 * new_idx, ATTR_DEBUGGABLE)
        rm_new = bytearray(struct.pack("<HHI", RES_XML_RESOURCE_MAP, hdr, hdr + len(body)) + body)

    out = bytearray(struct.pack("<HHI", u16(d, 0), u16(d, 2), 0))
    for i, (t, o3, sz3) in enumerate(items):
        if i == pool_idx:
            out += build_pool(pl, extra)
        elif i == app_i:
            out += elem
        elif i == rm_i and rm_new is not None:
            out += rm_new
        else:
            out += d[o3:o3 + sz3]
    p32(out, 4, len(out))
    return bytes(out)


def verify_axml(raw):
    """简单校验：打印 <application> 的属性及 resId。"""
    d = bytearray(raw)
    items = split_chunks(d)
    pool_idx = next(i for i, it in enumerate(items) if it[0] == RES_STRING_POOL)
    pl = parse_pool(d, items[pool_idx][1])
    names = pl["strs"]
    rm_i = next((i for i, it in enumerate(items) if it[0] == RES_XML_RESOURCE_MAP), None)
    rmap = []
    if rm_i is not None:
        o2, sz2 = items[rm_i][1], items[rm_i][2]
        hdr = u16(d, o2 + 2)
        body = bytes(d[o2 + hdr:o2 + sz2])
        rmap = [struct.unpack_from("<I", body, k * 4)[0] for k in range(len(body) // 4)]
    for i, it in enumerate(items):
        if it[0] != RES_XML_START_ELEMENT:
            continue
        nm = u32(d, it[1] + 20)
        if nm >= len(names) or names[nm] != "application":
            continue
        o, sz = it[1], it[2]
        ast, asz, acnt = u16(d, o + 24), u16(d, o + 26), u16(d, o + 28)
        print("application attrs:", acnt)
        for k in range(acnt):
            a = o + 16 + ast + k * asz
            nidx = u32(d, a + 4)
            rid = rmap[nidx] if nidx < len(rmap) else 0
            tv_type = d[a + 15]
            tv_data = u32(d, a + 16)
            nm2 = names[nidx] if nidx < len(names) else "?"
            if k < 3 or rid == ATTR_DEBUGGABLE:
                print("   %-24s resId=0x%08x type=0x%02x data=%d" % (nm2, rid, tv_type, tv_data))
        return True
    return False


# ---------------- 签名 ----------------
def build_signature(entries, key, cert):
    mf = bytearray(b"Manifest-Version: 1.0\r\nCreated-By: 1.0 (Android)\r\n\r\n")
    secs = []
    for name, dg in entries:
        if name.upper() == "META-INF/MANIFEST.MF":
            continue
        sec = ("Name: %s\r\nSHA-256-Digest: %s\r\n\r\n" %
               (name, base64.b64encode(dg).decode())).encode()
        secs.append(sec)
        mf += sec
    mf = bytes(mf)
    sf = bytearray(b"Signature-Version: 1.0\r\nCreated-By: 1.0 (Android)\r\n")
    sf += ("SHA-256-Digest-Manifest: %s\r\n\r\n" %
           base64.b64encode(hashlib.sha256(mf).digest()).decode()).encode()
    for sec in secs:
        nm = sec.split(b"\r\n", 1)[0][6:].decode()
        sf += ("Name: %s\r\nSHA-256-Digest: %s\r\n\r\n" %
               (nm, base64.b64encode(hashlib.sha256(sec).digest()).decode())).encode()
    sf = bytes(sf)

    cert_der = cert.public_bytes(serialization.Encoding.DER)
    sc = x509.Certificate.load(cert_der)
    digest = hashlib.sha256(sf).digest()
    signed_attrs = cms.CMSAttributes([
        cms.CMSAttribute({"type": "content_type", "values": ["data"]}),
        cms.CMSAttribute({"type": "message_digest", "values": [digest]}),
    ])
    sig = key.sign(signed_attrs.dump(), apad.PKCS1v15(), hashes.SHA256())
    sd = cms.SignedData({
        "version": "v1",
        "digest_algorithms": [{"algorithm": "sha256"}],
        "encap_content_info": {"content_type": "data"},
        "certificates": [sc],
        "signer_infos": [{
            "version": "v1",
            "sid": cms.SignerIdentifier({"issuer_and_serial_number": {
                "issuer": sc.issuer,
                "serial_number": sc.serial_number}}),
            "digest_algorithm": {"algorithm": "sha256"},
            "signed_attrs": signed_attrs,
            "signature_algorithm": {"algorithm": "rsassa_pkcs1v15"},
            "signature": sig,
        }],
    })
    ci = cms.ContentInfo({"content_type": "signed_data", "content": sd})
    return mf, sf, ci.dump()


def make_key_cert():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = cx509.Name([
        cx509.NameAttribute(NameOID.COMMON_NAME, "pvz2 local"),
        cx509.NameAttribute(NameOID.ORGANIZATION_NAME, "local"),
    ])
    now = datetime.datetime.utcnow()
    cert = (cx509.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(key.public_key())
            .serial_number(cx509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .sign(key, hashes.SHA256()))
    return key, cert


def main():
    src, dst = sys.argv[1], sys.argv[2]
    axml_only = "--axml-only" in sys.argv
    t0 = time.time()
    zin = zipfile.ZipFile(src)
    man = zin.read("AndroidManifest.xml")
    new_man = patch_axml(man)
    print("manifest %d -> %d" % (len(man), len(new_man)))
    verify_axml(new_man)
    if axml_only:
        open(dst, "wb").write(new_man)
        print("axml written ->", dst)
        return 0

    key, cert = make_key_cert()
    skip = {"META-INF/MANIFEST.MF", "META-INF/CERT.SF", "META-INF/CERT.RSA",
            "META-INF/RELKEY.SF", "META-INF/RELKEY.RSA"}
    digests, n = [], 0
    with zipfile.ZipFile(dst, "w", allowZip64=True) as zout:
        for inf in zin.infolist():
            if inf.filename in skip or inf.filename.endswith("/"):
                continue
            data = new_man if inf.filename == "AndroidManifest.xml" else zin.read(inf.filename)
            ct = zipfile.ZIP_DEFLATED if inf.compress_type == zipfile.ZIP_DEFLATED else zipfile.ZIP_STORED
            zi = zipfile.ZipInfo(inf.filename, date_time=inf.date_time)
            zi.compress_type = ct
            zi.external_attr = inf.external_attr
            zout.writestr(zi, data, compresslevel=1 if ct == zipfile.ZIP_DEFLATED else None)
            digests.append((inf.filename, hashlib.sha256(data).digest()))
            n += 1
            if n % 200 == 0:
                print("  %d entries  %.0fs" % (n, time.time() - t0), flush=True)
        mf, sf, rsa = build_signature(digests, key, cert)
        for nm, blob in (("META-INF/MANIFEST.MF", mf), ("META-INF/CERT.SF", sf),
                         ("META-INF/CERT.RSA", rsa)):
            zi = zipfile.ZipInfo(nm, date_time=(2020, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zout.writestr(zi, blob)
    print("done %d entries + 3 sig, %.0fs" % (n, time.time() - t0))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


