# Python 3.11 | Northflank container
import os
import time
import base64
import asyncio
from typing import Optional

import aiohttp
from aiohttp import web

import scanner

REPO = "39ITT/vpn-scanner"

VPN_UUID = os.environ.get("VPN_UUID")                      # اختياري — للـ tunnel فقط
TRIGGER_SECRET = os.environ.get("TRIGGER_SECRET", "")      # إلزامي
TUNNEL_SECRET = os.environ.get("TUNNEL_SECRET")            # اختياري — يقفل /oodi-ws
GH_TOKEN = os.environ.get("GH_TOKEN", "")
BOT_TOKEN = os.environ.get("BOT_TOKEN", "")
ADMIN_ID = os.environ.get("ADMIN_ID", "")
XRAY_URL = os.environ.get("XRAY_URL", "http://127.0.0.1:10000")

scanner_busy = False
busy_since = 0.0
BUSY_TIMEOUT = 900                      # watchdog: فحص عالق أكثر من 15 دقيقة ينفتح القفل
BACKGROUND_TASKS = set()                # مراجع قوية — بدونها المهمة تنكبّس والـ busy يعلق


async def push_state_to_github():
    if not GH_TOKEN:
        return
    files = ["front_domains.json", "cf_pool.json", "stats.json",
             "sub/plain.txt", "sub/base64.txt", "sub/report.json"]
    headers = {"Authorization": f"Bearer {GH_TOKEN}",
               "Accept": "application/vnd.github+json",
               "User-Agent": "oodi-server"}
    async with aiohttp.ClientSession() as s:
        for path in files:
            if not os.path.exists(path):
                continue
            with open(path, "rb") as f:
                content = base64.b64encode(f.read()).decode()
            url = f"https://api.github.com/repos/{REPO}/contents/{path}"
            for attempt in range(3):
                sha = None
                async with s.get(url, headers=headers) as r:
                    if r.status == 200:
                        sha = (await r.json()).get("sha")
                payload = {"message": f"scan state {path} [skip ci]", "content": content}
                if sha:
                    payload["sha"] = sha
                async with s.put(url, headers=headers, json=payload) as r:
                    if r.status in (200, 201):
                        break
                    if r.status == 409:
                        await asyncio.sleep(2)
                        continue
                    print(f"[push] {path} -> {r.status}")
                    break


async def run_scan_bg(mode: str, domain: Optional[str]):
    global scanner_busy
    try:
        scanner.RUN_START = time.time()
        await scanner.main(mode=mode, domain=domain)
        await push_state_to_github()
    except Exception as e:
        print(f"[scan-bg] {type(e).__name__}: {e}")
    finally:
        scanner_busy = False


async def scan_handler(request):
    global scanner_busy, busy_since
    secret = request.headers.get("X-Secret-Key") or request.headers.get("X-Tunnel-Token")
    if not TRIGGER_SECRET or secret != TRIGGER_SECRET:
        return web.json_response({"ok": False, "error": "bad secret"}, status=403)
    if scanner_busy:
        if time.time() - busy_since > BUSY_TIMEOUT:
            print("[watchdog] freeing stuck busy lock")
            scanner_busy = False
        else:
            return web.json_response({"ok": False, "error": "busy"}, status=429)
    body = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    mode = body.get("mode", "seed_only")
    domain = body.get("domain")
    scanner_busy = True
    busy_since = time.time()
    task = asyncio.create_task(run_scan_bg(mode, domain))
    BACKGROUND_TASKS.add(task)
    task.add_done_callback(BACKGROUND_TASKS.discard)
    return web.json_response({"ok": True, "started": True, "mode": mode, "domain": domain})


async def oodi_ws_handler(request):
    if not TUNNEL_SECRET:
        return web.Response(status=404, text="tunnel disabled")
    if request.headers.get("X-Tunnel-Token") != TUNNEL_SECRET:
        return web.Response(status=403, text="bad token")
    ws = web.WebSocketResponse()
    await ws.prepare(request)
    fwd_headers = {k: v for k, v in request.headers.items()
                   if k.lower() not in ("x-tunnel-token", "host", "connection", "upgrade")}
    async with aiohttp.ClientSession() as s:
        async with s.ws_connect(XRAY_URL, headers=fwd_headers,
                                timeout=aiohttp.ClientTimeout(total=60)) as up:
            async def client_to_up():
                async for msg in ws:
                    if msg.type == web.WSMsgType.BINARY:
                        await up.send_bytes(msg.data)
                    elif msg.type == web.WSMsgType.TEXT:
                        await up.send_str(msg.data)
                    else:
                        break
                await up.close()

            async def up_to_client():
                async for msg in up:
                    if msg.type == aiohttp.WSMsgType.BINARY:
                        await ws.send_bytes(msg.data)
                    elif msg.type == aiohttp.WSMsgType.TEXT:
                        await ws.send_str(msg.data)
                    else:
                        break
                await ws.close()

            await asyncio.gather(client_to_up(), up_to_client())
    return ws


async def health_handler(request):
    return web.json_response({
        "status": "ok",
        "busy": scanner_busy,
        "tunnel": "on" if (VPN_UUID and TUNNEL_SECRET) else "off",
    })


app = web.Application()
app.router.add_post("/scan", scan_handler)
app.router.add_get("/oodi-ws", oodi_ws_handler)
app.router.add_get("/health", health_handler)
app.router.add_get("/healthz", health_handler)
app.router.add_get("/", health_handler)

if __name__ == "__main__":
    if not TRIGGER_SECRET:
        raise RuntimeError("TRIGGER_SECRET is required — refusing to start open")
    print(f"[boot] uuid={'set' if VPN_UUID else 'none'} tunnel={'on' if TUNNEL_SECRET else 'off'}")
    web.run_app(app, host="0.0.0.0", port=8080)
