// Hook libSrc.so 的密钥派生函数，把 A / B / 结果全部打出来
// 目标: base+0x2352c2c  签名: void f(char* dst_mem, int w1, std::string* A, std::string* B)  (sret via x8)
'use strict';

function libcppString(p) {
    if (!p || p.isNull()) return null;
    try {
        const flag = p.readU8();
        if (flag & 1) {
            const len = p.add(8).readU64().toNumber();
            const data = p.add(16).readPointer();
            if (len > 4096) return '<len=' + len + '>';
            return data.readUtf8String(len);
        }
        const len = flag >> 1;
        if (len > 22) return '<ssolen=' + len + '>';
        return p.add(1).readUtf8String(len);
    } catch (e) {
        return '<err ' + e + '>';
    }
}

function hexof(p, n) {
    try { return Array.from(p.readByteArray(n) || []).map(b => ('0' + (b & 0xff).toString(16)).slice(-2)).join(''); }
    catch (e) { return '<err>'; }
}

let mod = null;
function findMod() {
    if (mod) return mod;
    mod = Process.findModuleByName('libSrc.so');
    return mod;
}

function main() {
    const m = findMod();
    if (!m) { send({ t: 'nolog', msg: 'libSrc.so 还没加载，等 dlopen' }); return false; }

    const target = m.base.add(0x2352c2c);
    Interceptor.attach(target, {
        onEnter(args) {
            this.a = libcppString(args[2]);
            this.b = libcppString(args[3]);
            this.dst = this.context.x8 ? this.context.x8 : null;
        },
        onLeave(retval) {
            let out = null;
            try { out = libcppString(this.dst); } catch (e) { out = '<err>'; }
            if (this.a !== null || this.b !== null) {
                send({ t: 'deriv', a: this.a, b: this.b, out: out });
            }
        }
    });
    send({ t: 'hooked', base: m.base.toString(), addr: target.toString() });
    return true;
}

if (!main()) {
    // libSrc.so 可能稍后加载：轮询
    const iv = setInterval(() => {
        if (findMod()) { clearInterval(iv); main(); }
    }, 500);
}
