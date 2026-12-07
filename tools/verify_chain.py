# -*- coding: utf-8 -*-
"""端到端验证：auto_refresh 写入的 sk 能否直接被本地算法使用。"""
import sys, json
import requests
sys.stdout.reconfigure(encoding='utf-8', errors='replace')
sys.path.insert(0, r'E:\pvz2\project\reverse')
from local_pvz2 import encrypt_obj, session_e, BOUNDARY

j = json.load(open(r'E:\pvz2\local\session.json', encoding='utf-8'))
ui, sk = j['ui'], j['sk']
print('session.json sk =', sk)

def call(req, obj, eu):
    e = encrypt_obj(req, obj)
    parts = ['--%s\r\nContent-Disposition: form-data; name="%s"\r\n\r\n%s\r\n'
             % (BOUNDARY, n, v) for n, v in (('req', req), ('e', e), ('ev', '3'))]
    body = ("".join(parts) + '--%s--\r\n' % BOUNDARY).encode()
    h = {'User-Agent': 'Dalvik/2.1.0 (Linux; U; Android 12; V2366GA Build/c04323b.1)',
         'Content-Type': 'multipart/form-data; boundary=%s' % BOUNDARY,
         'eu': eu, 'Connection': 'close'}
    return requests.post('http://cloudpvz2android.ditwan.cn/index.php',
                         data=body, headers=h, timeout=25).text[:170]

print('V303 ->', call('V303', session_e(ui, sk, al=[{'id': 10849, 'abi': 0,
                        'type': 1, 'config_version': 1}]), '92PU4UL__HfTCM0NPE1hyw,,'))
