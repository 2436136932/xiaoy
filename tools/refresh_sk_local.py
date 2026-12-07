# -*- coding: utf-8 -*-
"""
零依赖 xiaoh 的 SK 刷新器
=========================
原理：雷电模拟器里的游戏每次冷启动都会自动用缓存渠道票据走一遍
      /user/login(login_type=3) -> V202，服务器在 V202 响应里下发新 sk。
      V202 响应用已破解的 MD5(SALT+"V202") 对称算法即可解密。

流程：
  1) 记录 capture.log 当前位置
  2) am force-stop + am start 游戏
  3) 轮询新增日志，抓到 V202 响应即解密取 sk
  4) 立刻 force-stop 游戏（避免它自己再刷 V202 顶掉 sk）
  5) 写入 E:\\pvz2\\local\\session.json

运行前提：mitmdump -s capture.py 已在 8080 监听、模拟器代理已设好。
"""
import sys, os, re, json, time, base64, hashlib, subprocess
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

sys.stdout.reconfigure(encoding='utf-8', errors='replace')
ADB = r'D:\leidian\LDPlayer14\adb.exe'
DEV = '127.0.0.1:5555'
CAP = r'E:\pvz2\project\reverse\capture.log'
SESSION = r'E:\pvz2\local\session.json'
PKG = 'com.popcap.pvz2cthdbk'
ACT = 'com.popcap.pvz2cthddev.SexyAppActivity'
SALT = '1geh6fvq4r20M02s'
UA_GAME = 'Dalvik/2.1.0 (Linux; U; Android 12; V2366GA Build/c04323b.1)'
GAME_URL = 'http://cloudpvz2android.ditwan.cn/index.php'

def sh(cmd, timeout=60):
    p = subprocess.run([ADB, '-s', DEV, 'shell', cmd],
                       capture_output=True, text=True, timeout=timeout)
    return (p.stdout + p.stderr).strip()

def b64d(s):
    s = s.strip().replace('-', '+').replace('_', '/').replace(',', '=')
    s += '=' * (-len(s) % 4)
    return base64.b64decode(s)

def decrypt_v202(e):
    k = hashlib.md5((SALT + 'V202').encode()).hexdigest().encode()
    iv = hashlib.md5(k).hexdigest()[:16].encode()
    return json.loads(unpad(AES.new(k, AES.MODE_CBC, iv).decrypt(b64d(e)), 16).decode())

def main():
    if not os.path.exists(CAP):
        print('capture.log 不存在，先启动 mitmdump'); return 1
    start = os.path.getsize(CAP)
    print(f'起始日志位置 {start}')

    print('1) 强制停止游戏')
    sh(f'am force-stop {PKG}')
    time.sleep(2)
    print('2) 冷启动游戏')
    print(sh(f'am start -n {PKG}/{ACT}'))

    print('3) 等待 V202 ...')
    sk = ui = None
    deadline = time.time() + 150
    while time.time() < deadline:
        time.sleep(5)
        with open(CAP, encoding='utf-8', errors='replace') as f:
            f.seek(start)
            new = f.read()
        m = re.search(r'\{"i":"V202","r":0,"e":"([^"]+)"', new)
        if m:
            try:
                d = decrypt_v202(m.group(1))['d']
                sk, ui = d.get('sk'), d.get('ui')
                print(f'   ✅ 拿到 sk={sk} ui={ui}')
                break
            except Exception as ex:
                print('   解密失败', ex)
        else:
            # 也看看有没有 V202 但 r!=0
            bad = re.search(r'\{"i":"V202","r":(\d+)', new)
            print(f'   ... 等待中 (已抓 {len(new)} 字符, V202 r={bad.group(1) if bad else "-"})')
    if not sk:
        print('超时未拿到 sk'); return 1

    print('4) 停掉游戏，固定该会话')
    sh(f'am force-stop {PKG}')

    with open(SESSION, 'w', encoding='utf-8') as f:
        json.dump({'ui': ui, 'sk': sk, 'ts': int(time.time()),
                   'source': 'local-emulator-v202'}, f, ensure_ascii=False, indent=1)
    print(f'5) 已写入 {SESSION}')

    # 立刻验证 sk 可用（本地算法，不经过 xiaoh）
    import requests
    sys.path.insert(0, r'E:\pvz2\project\reverse')
    from local_pvz2 import encrypt_obj, session_e, BOUNDARY
    e = encrypt_obj('V303', session_e(ui, sk,
        al=[{'id': 10849, 'abi': 0, 'type': 1, 'config_version': 1}]))
    parts = ['--%s\r\nContent-Disposition: form-data; name="%s"\r\n\r\n%s\r\n'
             % (BOUNDARY, n, v) for n, v in (('req', 'V303'), ('e', e), ('ev', '3'))]
    body = ("".join(parts) + '--%s--\r\n' % BOUNDARY).encode()
    h = {'User-Agent': UA_GAME,
         'Content-Type': 'multipart/form-data; boundary=%s' % BOUNDARY,
         'eu': '92PU4UL__HfTCM0NPE1hyw,,', 'Connection': 'close'}
    r = requests.post(GAME_URL, data=body, headers=h, timeout=25)
    print('6) 本地 V303 验证:', r.text[:160])
    return 0 if '"r":0' in r.text else 1

if __name__ == '__main__':
    sys.exit(main())
