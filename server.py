# server.py — Northflank control node for Oodi scanner
# Runs scanner.py on-demand via HTTP trigger; optionally relays a personal VLESS tunnel.
# Requires: VPN_UUID (mandatory), TRIGGER_SECRET (mandatory for /scan),
#           GH_TOKEN or GH_PUSH_TOKEN (optional, for state sync to GitHub),
#           TUNNEL_SECRET (optional, only if /oodi-ws relay is used).

import os
import stat
import time
import json
import asyncio
import subprocess
import aiohttp
import base64 as _b64
from aiohttp import web

USER_UUID = os.environ.get("VPN_UUID")
if not USER_UUID:
    raise RuntimeError("VPN_UUID is required — refusing to start with default UUID")

TUNNEL_SECRET = (os.environ.get("TUNNEL_SECRET") or "").strip()
TRIGGER_SECRET = (os.environ.get("TRIGGER_SECRET") or "").strip()
if not TRIGGER_SECRET:
    raise RuntimeError("TRIGGER_SECRET is required — /scan would be open to the public")

GH_TOKEN = (os.environ.get("GH_TOKEN") or os.environ.get("GH_PUSH_TOKEN") or "").strip()
GH_REPO = os.environ.get("GH_REPO", "39ITT/vpn-scanner").strip()

TUNNEL_PATH = "/oodi-ws"

IS_RUNNING = False
SCAN_STARTED_AT = 0.0
PERSONAL_XRAY_PROC = None

def resolve_xray_binary():
    candidates = ["/xray/xray", "/usr/local/bin/xray", "./xray"]
    for path in candidates:
        if os.path.isfile(path):
            try:
                st = os.stat(path)
                os.chmod(path, st.st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
            except OSError:
                pass
            if path != "./xray":
                if os.path.islink("./xray"):
                    try: os.unlink("./xray")
                    except OSError: pass
                if not os.path.exists("./xray"):
                    try: os.symlink(path, "./xray")
                    except OSError: pass
            return "./xray" if os.path.isfile("./xray") else path
    return None

def start_personal_xray():
    global PERSONAL_XRAY_PROC
    if not TUNNEL_SECRET:
        print("Personal Xray not started — TUNNEL_SECRET unset.", flush=True)
        return
    try:
        xray_bin = resolve_xray_binary()
        if not xray_bin:
            print("Warning: xray binary not found", flush=True)
            return
        cfg = {
            "log": {"loglevel": "none"},
            "inbounds": [{
                "listen": "127.0.0.1", "port": 18080, "protocol": "vless",
                "settings": {"clients": [{"id": USER_UUID}], "decryption": "none"},
                "streamSettings": {"network": "ws", "wsSettings": {"path": TUNNEL_PATH}}
            }],
            "outbounds": [{"protocol": "freedom"}]
        }
        with open("/tmp/personal_xray.json", "w", encoding="utf-8") as f:
            json.dump(cfg, f)
        PERSONAL_XRAY_PROC = subprocess.Popen([xray_bin, "run", "-config", "/tmp/personal_xray.json"])
        print(f"Personal Xray started using {xray_bin}", flush=True)
    except Exception as e:
        print(f"Warning: could not start personal xray: {e}", flush=True)

async def handle_health(request):
    return web.Response(text="Cloud Scanner & Node Active", status=200)

async def proxy_to_xray(request):
    if request.headers.get("X-Tunnel-Token") != TUNNEL_SECRET:
        return web.Response(status=403, text="Forbidden")
    target_url = f"http://127.0.0.1:18080{request.path_qs}"
    headers = {k: v for k, v in request.headers.items() if k.lower() not in ("host", "x-tunnel-token")}
    try:
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=60)) as session:
            async with session.request(request.method, target_url, headers=headers,
                                       data=request.content, allow_redirects=False) as resp:
                response = web.StreamResponse(status=resp.status,
                    headers={k: v for k, v in resp.headers.items() if k.lower() != "transfer-encoding"})
                await response.prepare(request)
                try:
                    async for chunk in resp.content.iter_chunked(8192):
                        await response.write(chunk)
                    await response.write_eof()
                except (ConnectionResetError, aiohttp.ClientConnectionError):
                    pass
                return response
    except Exception:
        return web.Response(status=502, text="Bad Gateway")

async def push_state_to_github(env_gh_token, repo=GH_REPO):
    if not env_gh_token:
        print("push_state: no token set, skipping", flush=True)
        return
    files = ["front_domains.json", "cf_pool.json", "stats.json"]
    async with aiohttp.ClientSession() as s:
        for path in files:
            if not os.path.exists(path): continue
            with open(path, "rb") as f:
                content_b64 = _b64.b64encode(f.read()).decode()
            api = f"https://api.github.com/repos/{repo}/contents/{path}"
            hdr = {"Authorization": f"Bearer {env_gh_token}", "Accept": "application/vnd.github+json"}
            for attempt in range(3):
                async with s.get(api, headers=hdr) as r:
                    cur = await r.json() if r.status == 200 else {}
                body = {"message": f"nf: update {path} [skip ci]", "content": content_b64, "branch": "main"}
                if cur.get("sha"): body["sha"] = cur["sha"]
                async with s.put(api, headers=hdr, json=body) as r:
                    if r.status in (200, 201): break
                    if r.status == 409 and attempt < 2:
                        await asyncio.sleep(1); continue
                    print(f"push_state: failed {path} -> {r.status}", flush=True)
                    break

async def background_scan(mode, custom_ip):
    global IS_RUNNING, SCAN_STARTED_AT
    try:
        print(f"Starting background scan: mode={mode}", flush=True)
        resolve_xray_binary()
        import scanner
        scanner.MAX_PARALLEL = 3
        scanner.CHUNK_SIZE = 6
        scanner.WALL_BUDGET = 220
        scanner.SCAN_MODE = mode
        scanner.CUSTOM_IP = custom_ip
        scanner.RUN_START = time.time()
        await scanner.run_scanner()
        print("Background scan finished.", flush=True)
        await push_state_to_github(GH_TOKEN)
    except Exception as e:
        print(f"Background scan error: {e}", flush=True)
        try:
            import scanner
            await scanner.send_telegram_arabic(f"❌ خطأ Northflank:\n<code>{e}</code>")
        except Exception:
            pass
    finally:
        IS_RUNNING = False
        SCAN_STARTED_AT = 0.0

async def handle_trigger(request):
    global IS_RUNNING, SCAN_STARTED_AT
    if request.headers.get("X-Secret-Key", "") != TRIGGER_SECRET:
        return web.json_response({"ok": False, "error": "Unauthorized"}, status=401)
    if IS_RUNNING and (time.time() - SCAN_STARTED_AT) < 600:
        return web.json_response({"ok": False, "busy": True, "message": "فحص آخر قيد التنفيذ."})
    try:
        data = await request.json()
    except Exception:
        data = {}
    mode = (data.get("mode") or "three_domains").strip()
    custom_ip = (data.get("custom_ip") or "").strip()
    IS_RUNNING = True
    SCAN_STARTED_AT = time.time()
    asyncio.create_task(background_scan(mode, custom_ip))
    return web.json_response({"ok": True, "started": True}, status=200)

def build_app():
    app = web.Application()
    app.router.add_get("/", handle_health)
    app.router.add_post("/scan", handle_trigger)
    if TUNNEL_SECRET:
        app.router.add_route("*", TUNNEL_PATH + "/{tail:.*}", proxy_to_xray)
        app.router.add_route("*", TUNNEL_PATH, proxy_to_xray)
    return app

async def _on_shutdown(app):
    global PERSONAL_XRAY_PROC
    if PERSONAL_XRAY_PROC and PERSONAL_XRAY_PROC.poll() is None:
        try:
            PERSONAL_XRAY_PROC.terminate()
            PERSONAL_XRAY_PROC.wait(timeout=5)
        except Exception:
            try: PERSONAL_XRAY_PROC.kill()
            except Exception: pass

app = build_app()
app.on_shutdown.append(_on_shutdown)

if __name__ == "__main__":
    start_personal_xray()
    port = int(os.environ.get("PORT", 8080))
    print(f"Starting server on 0.0.0.0:{port}", flush=True)
    web.run_app(app, host="0.0.0.0", port=port)
