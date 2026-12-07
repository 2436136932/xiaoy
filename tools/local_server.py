#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
本地版「小助手」服务（仿 xiaoh.top 前端，但后端全部本地执行）
================================================================
- 加密/解密：本地算法（salt+req + eu 标签），不经过 xiaoh
- 任务执行：直接复用 pvz2_helper.py 的 80+ 任务函数
- 频率控制：全局 1.5s/请求（可用 XH_INTERVAL 调整）

启动：
    python server.py            # 127.0.0.1:8899
"""
import asyncio
import json
import os
import sys
import threading
import time
import traceback
import uuid

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse

BASE = os.path.dirname(os.path.abspath(__file__))
REV = os.path.join(BASE, "..", "project", "reverse")
sys.path.insert(0, os.path.abspath(REV))

import helper_runtime as HR          # noqa: E402

STATIC = os.path.join(BASE, "static")
PORT = int(os.environ.get("XH_PORT", "8899"))
HOST = os.environ.get("XH_HOST", "127.0.0.1")
INTERVAL = float(os.environ.get("XH_INTERVAL", "1.5"))

app = FastAPI(title="pvz2-local-assistant", version="1.0")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True,
                   allow_methods=["*"], allow_headers=["*"])

# ── 会话 ────────────────────────────────────────────────
_LOCK = threading.Lock()
_RT: HR.HelperRuntime | None = None
_SESS = {"ui": "", "sk": ""}
SESSION_FILE = os.path.join(BASE, "session.json")


def _load_session():
    try:
        with open(SESSION_FILE, encoding="utf-8") as f:
            j = json.load(f)
        if j.get("ui") and j.get("sk"):
            _SESS["ui"], _SESS["sk"] = str(j["ui"]), str(j["sk"])
    except Exception:
        pass


def _save_session():
    try:
        with open(SESSION_FILE, "w", encoding="utf-8") as f:
            json.dump(_SESS, f, ensure_ascii=False, indent=1)
    except Exception:
        pass


_load_session()


def get_rt() -> HR.HelperRuntime:
    """每次调用都重新读 session.json；sk 变了就重建运行时。

    自动刷新守护（auto_refresh.py）会周期性写入新的 sk，
    这里保证任务始终用最新的会话，不会抱着过期 sk 跑到 20013。
    """
    global _RT
    with _LOCK:
        try:
            with open(SESSION_FILE, encoding="utf-8") as f:
                j = json.load(f)
            ui, sk = str(j.get("ui", "")), str(j.get("sk", ""))
        except Exception:
            ui, sk = _SESS["ui"], _SESS["sk"]
        if ui and sk and (ui, sk) != (_SESS["ui"], _SESS["sk"]):
            _SESS["ui"], _SESS["sk"] = ui, sk
            _RT = None
        if _RT is None:
            if not _SESS["ui"] or not _SESS["sk"]:
                raise RuntimeError("尚未登录：请先填写 UI / SK")
            _RT = HR.HelperRuntime(_SESS["ui"], _SESS["sk"], interval=INTERVAL)
        return _RT


# ── 任务表 ──────────────────────────────────────────────
ICON = {"daily": "📅", "one_time": "🎁", "pvp": "⚔️", "memory": "📖", "chase": "🏃",
        "endless": "♾️", "secret": "🗝️", "garden": "🌱", "dingding": "🔔",
        "limited": "⏳", "family": "🧬", "transgene": "🧪", "save": "💾", "lingying": "🏕️"}
SEC = {"daily": 30, "one_time": 20, "pvp": 20, "memory": 60, "chase": 60, "endless": 60,
       "secret": 60, "garden": 30, "dingding": 30, "limited": 20, "family": 20,
       "transgene": 20, "save": 10, "lingying": 30}


def build_task_api():
    rt = get_rt()
    tasks = rt.ns.get("TASKS") or {}
    cats = rt.ns.get("CATEGORIES") or []
    modules = {}
    for key, title in cats:
        items = tasks.get(key) or {}
        out = []
        for tid, info in items.items():
            out.append({
                "id": tid,
                "name": info.get("name") or tid,
                "icon": ICON.get(key, "🌿"),
                "desc": info.get("name") or tid,
                "reward": "",
                "sec": SEC.get(key, 30),
                "cost": max(1, SEC.get(key, 30) // 10),
                "need": "",
                "gated": False,
                "gated_ok": True,
            })
        modules[key] = out
    return {"ok": True, "modules": modules,
            "titles": {k: t for k, t in cats}}


# ── Job ─────────────────────────────────────────────────
JOBS: dict[str, dict] = {}


ANSI = __import__("re").compile(r"\x1b\[[0-9;]*[A-Za-z]")


def _run_job(job_id, tid, fn_name):
    rt = get_rt()
    job = JOBS[job_id]
    job["status"] = "running"
    job.setdefault("logs", []).append("开始执行 %s (%s)" % (tid, fn_name))
    rt.take_calls()
    pend = {"s": ""}

    def sink(s):
        txt = ANSI.sub("", s)
        pend["s"] += txt
        while "\n" in pend["s"]:
            line, pend["s"] = pend["s"].split("\n", 1)
            if line.strip():
                job["logs"].append(line.rstrip())
        if len(job["logs"]) > 800:
            del job["logs"][:200]

    try:
        rt.run_with_sink(fn_name, sink)
        calls = rt.take_calls()
        job["calls"] = calls
        job["logs"].append("请求 %d 条: %s" % (
            len(calls), ", ".join("%s(r=%s)" % (c[0], c[1]) for c in calls[:40])))
        job["status"] = "done"
    except Exception as ex:
        job["logs"].append("执行异常: %s" % ex)
        job["logs"].append(traceback.format_exc()[-1200:])
        job["status"] = "error"
    finally:
        if pend["s"].strip():
            job["logs"].append(pend["s"].strip())
        job["logs"].append("任务结束")
        job["finished"] = time.time()


# ── 路由 ────────────────────────────────────────────────
def _html(name):
    p = os.path.join(STATIC, name)
    if os.path.exists(p):
        with open(p, encoding="utf-8", errors="ignore") as f:
            return f.read()
    return "<h1>缺少 %s</h1>" % name


@app.get("/", response_class=HTMLResponse)
async def index():
    return HTMLResponse(_html("index.html"))


@app.get("/healthz")
async def healthz():
    return {"ok": True, "ts": int(time.time()), "local": True,
            "has_v202": bool(_SESS["sk"]), "interval": INTERVAL}


@app.get("/api/mode")
async def mode():
    return {"ok": True, "mode": "local"}


@app.get("/api/app/version")
async def version(edition: str = "free"):
    return {"ok": True, "version": "1.0", "edition": edition, "notes": "local"}


@app.get("/api/tasks")
async def tasks(device: str = ""):
    try:
        return build_task_api()
    except Exception as ex:
        return JSONResponse({"ok": False, "error": str(ex)}, status_code=400)


# ── 登录（本地：直接用 UI/SK 会话） ─────────────────────
@app.post("/upload")
async def upload(request: Request):
    """两种用法：
      1) {"ui":"...", "sk":"..."} → 直接绑定本地会话
      2) {"account","password"} → 本地无渠道登录能力，提示用 UI/SK
    """
    try:
        j = await request.json()
    except Exception:
        j = {}
    # 兼容前端表单：ui/sk 或 账号/密码 两个框
    ui = str(j.get("ui") or "").strip()
    sk = str(j.get("sk") or "").strip()
    if not ui:
        acc = str(j.get("account") or "").strip()
        if acc.isdigit():
            ui = acc
    if not sk:
        pw = str(j.get("password") or "").strip()
        if len(pw) == 32:          # 形如 sk 的 32 位 hex
            sk = pw
    if not ui or not sk:
        return {"success": False,
                "error": "本地后端：账号框填 UI（数字），密码框填 SK（32 位），或直接传 ui/sk"}
    global _RT
    with _LOCK:
        _SESS["ui"], _SESS["sk"] = ui, sk
        _RT = None
        _save_session()
    try:
        rt = get_rt()
        ok = rt.call("shibie", ui, ui, sk)
        logs = rt.take_logs()
        if "正常" not in logs:
            return {"success": False, "error": "会话校验未通过", "log": logs[-300:],
                    "v202_data": {"d": {"ui": ui, "sk": sk}}}
    except Exception as ex:
        return {"success": False, "error": str(ex)}
    return {"success": True, "ek": "local", "channel": "official",
            "v202_data": {"d": {"ui": ui, "sk": sk}, "i": "V202", "r": 0}}


@app.post("/api/account/relogin")
async def relogin(request: Request):
    return await upload(request)


@app.get("/api/account/capability")
async def capability(account: str = ""):
    return {"ok": True, "account": account, "tasks": list(
        (get_rt().ns.get("TASKS") or {}).keys()), "local": True}


# ── 任务执行 ────────────────────────────────────────────
@app.post("/api/task/run")
async def task_run(request: Request):
    try:
        j = await request.json()
    except Exception:
        j = {}
    tid = str(j.get("task") or "").strip()
    if not tid:
        return {"ok": False, "error": "缺少 task"}
    try:
        rt = get_rt()
    except Exception as ex:
        return {"ok": False, "error": str(ex)}

    tasks = rt.ns.get("TASKS") or {}
    fn_name = None
    for _cat, items in tasks.items():
        if tid in items:
            info = items[tid]
            fn_name = info.get("fn_name") or (info.get("fn").__name__ if hasattr(info.get("fn"), "__name__") else None)
            break
    if tid == "first_script" or tid == "one_tap_daily":
        fn_name = "run_first_script"
    if not fn_name:
        return {"ok": False, "error": "未接入的任务: %s" % tid}

    job_id = "%s-%d" % (tid, int(time.time() * 1000) % 10 ** 8)
    JOBS[job_id] = {"id": job_id, "task": tid, "status": "queued",
                    "logs": [], "result": None, "started": time.time()}
    threading.Thread(target=_run_job, args=(job_id, tid, fn_name), daemon=True).start()
    return {"ok": True, "job": job_id}


@app.get("/api/job/{job_id}")
async def job(job_id: str):
    j = JOBS.get(job_id)
    if not j:
        return {"ok": False, "error": "job 不存在"}
    return {"ok": True, "job": j}


@app.post("/api/task/cancel")
async def job_cancel(request: Request):
    try:
        j = await request.json()
    except Exception:
        j = {}
    jb = JOBS.get(str(j.get("job") or ""))
    if jb:
        jb["status"] = "cancelled"
    return {"ok": True}


# ── 授权/免费额度（本地全开） ───────────────────────────
@app.post("/api/license/verify")
@app.post("/api/license/activate")
async def license_ok(request: Request):
    return {"ok": True, "valid": True, "expire": "2099-12-31",
            "card": "LOCAL", "days": 9999}


@app.get("/api/free/status")
async def free_status(device: str = ""):
    return {"ok": True, "free": True, "unlocked": True, "used": 0,
            "limit": 9999, "remaining": 9999}


@app.post("/api/free/unlock")
async def free_unlock(request: Request):
    return {"ok": True, "unlocked": True}


@app.get("/api/local/accounts")
async def local_accounts():
    return {"ok": True, "accounts": [{"account": _SESS["ui"] or "-",
                                      "ui": _SESS["ui"], "sk": _SESS["sk"]}]}


# ── 兜底 ───────────────────────────────────────────────
@app.api_route("/api/{path:path}", methods=["GET", "POST"])
async def api_fallback(path: str, request: Request):
    return {"ok": True, "local": True, "path": path, "note": "本地后端未实现该接口"}


if __name__ == "__main__":
    import uvicorn
    print("本地小助手: http://%s:%d/  (间隔 %.1fs)" % (HOST, PORT, INTERVAL))
    uvicorn.run(app, host=HOST, port=PORT, log_level="warning")
