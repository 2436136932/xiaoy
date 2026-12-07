# -*- coding: utf-8 -*-
"""已知明文对比：我们的 encrypt_obj 是否与 xiaoh /process_text 输出一致。"""
import sys, json, base64, hashlib
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
sys.stdout.reconfigure(encoding='utf-8', errors='replace')
sys.path.insert(0, r'E:\pvz2\project\reverse')
from local_pvz2 import encrypt_obj, key_iv, b64d, b64u

S = json.load(open(r'E:\pvz2\project\reverse\xiaoh_process_sample.json', encoding='utf-8'))
plain = S['plain']
xiaoh_e = S['response']['body'].split('name="e"\r\n\r\n')[1].split('\r\n')[0]
print('xiaoh e.len =', len(xiaoh_e))
print('plain.len   =', len(plain))
print('plain       =', plain)

mine = encrypt_obj('V303', json.loads(plain))
print('\n我们 e.len  =', len(mine))
print('密文完全一致?', mine == xiaoh_e)
print('xiaoh:', xiaoh_e[:80])
print('mine :', mine[:80])

# 若不一致，看 padding 后明文长度
p = plain.encode()
print('\nplain bytes =', len(p), ' padded =', len(pad(p, 16)))
ct = b64d(xiaoh_e)
print('xiaoh ct bytes =', len(ct))

# 尝试用已知明文+密文反推：CBC 下 D_k(C_i) = P_i XOR C_{i-1}
# 对候选 key，解密第一块，应等于 P1 XOR IV
P = pad(p, 16)
P1 = P[:16]
C1 = ct[:16]
eur = b64d('92PU4UL__HfTCM0NPE1hyw,,')
EK = S['data']['ek']
SK = S['data']['e']['sk']

import itertools
keys = []
def add(n, k):
    if len(k) in (16, 24, 32) and k not in [x[1] for x in keys]:
        keys.append((n, k))
add('md5(SALT+V303)', hashlib.md5(('1geh6fvq4r20M02s'+'V303').encode()).hexdigest().encode())
for nm, v in [('ek', EK), ('sk', SK)]:
    add(nm+'.ascii', v.encode())
    add(nm+'.bytes', bytes.fromhex(v))
    add(nm+'.md5hex', hashlib.md5(v.encode()).hexdigest().encode())
    add(nm+'.md5raw', hashlib.md5(v.encode()).digest())
add('eur', eur); add('eur*2', eur*2)
add('ek+sk.bytes', bytes.fromhex(EK)+bytes.fromhex(SK))
add('sk+ek.bytes', bytes.fromhex(SK)+bytes.fromhex(EK))
for a,b in itertools.permutations([EK, SK, '1geh6fvq4r20M02s', 'V303'], 2):
    add('md5(pair)', hashlib.md5((a+b).encode()).hexdigest().encode())

ivs = [('eur', eur), ('zero', b'\x00'*16), ('ek.bytes', bytes.fromhex(EK)),
       ('sk.bytes', bytes.fromhex(SK)),
       ('md5(SALT+req)[:16]', hashlib.md5(('1geh6fvq4r20M02s'+'V303').encode()).hexdigest()[:16].encode())]
for n,k in keys:
    ivs.append(('md5(key)', hashlib.md5(k).hexdigest()[:16].encode()))

print('\n=== 已知明文攻击 (D_k(C1) == P1 XOR IV) ===')
hits=[]
for kn,k in keys:
    for ivn,iv in ivs:
        if len(iv)!=16: continue
        d = AES.new(k, AES.MODE_ECB, iv).decrypt(C1) if False else AES.new(k, AES.MODE_CBC, iv).decrypt(C1)
        expect = bytes(a^b for a,b in zip(P1, iv))
        if d == expect:
            hits.append((kn, ivn))
            print(f'  ✅ key={kn} iv={ivn}')
print('命中:', len(hits))
if not hits:
    print('  未命中 —— 打印部分 D_k(C1) 与 expect:')
    for kn,k in keys[:5]:
        iv = hashlib.md5(k).hexdigest()[:16].encode()
        d = AES.new(k, AES.MODE_CBC, iv).decrypt(C1)
        print(f'  {kn}: D={d[:16].hex()} expect={bytes(a^b for a,b in zip(P1,iv)).hex()}')
