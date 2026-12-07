# 本地版小助手（脱离 xiaoh.top）

仿 xiaoh.top 的界面与功能，但**加密、发包、解密全部在本机完成**，
任务逻辑直接复用 `pvz2_helper.py` 的 90+ 个任务函数。

```
浏览器 → local/server.py (FastAPI:8899)
             ├─ 本地加密 (salt+req + eu 标签)
             ├─ 直连 cloudpvz2android.ditwan.cn
             └─ 本地解密 → 日志 / 结果
```

## 启动

```powershell
cd E:\pvz2\local
python server.py
# 打开 http://127.0.0.1:8899/
```

依赖：`fastapi uvicorn requests pycryptodome`（已装）。

## 登录

本地没有渠道登录（`/user/login` 那条链仍未打通），所以登录方式改成**直接绑定会话**：

- 账号框填 **UI**（如 `884521967`）
- 密码框填 **SK**（32 位，如 `a909d82e...`）

两者来源：
1. 真机抓包里的 `V202` 响应（已解密，见 `xiaoh_backend.py`）
2. `POST https://xiaoh.top/upload`（一次性）
3. 本目录 `session.json`（登录成功后自动保存，重启自动加载）

> SK 是会话级的，约 1 小时失效；过期后重新取一次即可。

## 频率

全局节流 **1.5 秒/请求**（`XH_INTERVAL` 可调）：

```powershell
$env:XH_INTERVAL="2.0"; python server.py
```

任务内部的所有请求都经过同一个限速器，不会并发轰炸。

## 任务

`GET /api/tasks` 返回 14 类共 90+ 任务（来自 helper 的 `TASKS` 表）：

```
daily 9 / one_time 8 / pvp 7 / memory 5 / chase 9 / endless 6
secret 9 / garden 3 / dingding 4 / limited 28 / family 3
transgene 3 / save 10 / lingying 2
```

执行：`POST /api/task/run {"task":"run_nineteenth_script"}` → 返回 `job`，
轮询 `GET /api/job/{job}` 拿实时日志。

已验证：`run_nineteenth_script`（查看存档）返回真实数据——
`钻石 30910 / UK 1 / 定向碎片 159 / 装扮券 2691 …`

## eu 标签表（关键）

每个协议号都有一个固定 `eu` 头，缺了就 `20001`。
`eu_map.json` 由 `project/reverse/harvest_eu.py` 一次性采集，
`helper_runtime.py` 启动时自动合并。

补新协议：把 req 加进 `req_list.json` 跑一次 `harvest_eu.py` 即可。

## 接口一览

| 路径 | 说明 |
|---|---|
| `GET /` | 前端页面（xiaoh 前端副本） |
| `POST /upload` | 绑定会话 `{ui, sk}` 或 `{account:ui, password:sk}` |
| `GET /api/tasks` | 任务清单 |
| `POST /api/task/run` | 启动任务，返回 job id |
| `GET /api/job/{id}` | 状态 / 实时日志 / 请求记录 |
| `GET /healthz` | 健康检查 |

## 已知限制

- 交互式任务（要选植物/选项的）只取第一个默认选项，之后自动结束。
- 部分任务依赖多个 req，若日志出现 `20001`，说明该 req 的 eu 还没采到。
- 写操作会真实改存档，第一次建议先在测试号上跑。
