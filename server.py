# server.py — Northflank control node + Subscription provider for Oodi scanner
import os
import stat
import time
import json
import asyncio
import aiohttp
from aiohttp import web

TRIGGER_SECRET = (os.environ.get("TRIGGER_SECRET") or "").strip()
if not TRIGGER_SECRET:
    raise RuntimeError("TRIGGER_SECRET is required")

GH_TOKEN = (os.environ.get("GH_TOKEN") or "").strip()
GH_REPO = os.environ.get("GH_REPO", "39ITT/vpn-scanner").strip()
RAW_BASE = f"https://raw.githubusercontent.com/{GH_REPO}/main"

IS_RUNNING = False
SCAN_STARTED_AT = 0.0

SUB_CACHE = {"data": None, "timestamp": 0}
CACHE_TTL = 300  # 5 minutes cache

# --- دالة تأمين وجود Xray ---
def ensure_xray_binary():
    if os.path.exists("./xray"):
        return
    candidates = ["/xray/xray", "/usr/local/bin/xray"]
    for path in candidates:
        if os.path.isfile(path):
            try:
                st = os.stat(path)
                os.chmod(path, st.st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
                os.symlink(path, "./xray")
                print(f"[boot] symlinked {path} -> ./xray", flush=True)
                return
            except Exception as e:
                print(f"[boot] failed to link {path}: {e}", flush=True)
    print("[boot] WARNING: xray binary not found in /xray/ or /usr/local/bin/", flush=True)

# --- الويب هوكس ---

async def handle_sub(request):
    now = time.time()
    if SUB_CACHE["data"] is None or (now - SUB_CACHE["timestamp"]) > CACHE_TTL:
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(f"{RAW_BASE}/sub/base64.txt", timeout=10) as r:
                    if r.status == 200:
                        SUB_CACHE["data"] = await r.text()
                        SUB_CACHE["timestamp"] = now
                    else:
                        if SUB_CACHE["data"] is None:
                            return web.Response(status=502, text="Failed to fetch subscription from GitHub.")
        except Exception as e:
            print(f"Sub fetch error: {e}")
            if SUB_CACHE["data"] is None:
                return web.Response(status=502, text="Failed to fetch subscription (timeout).")

    return web.Response(text=SUB_CACHE["data"], content_type="text/plain")

async def handle_scan(request):
    global IS_RUNNING, SCAN_STARTED_AT
    secret = request.headers.get("X-Secret-Key", "")
    if secret != TRIGGER_SECRET:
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

async def background_scan(mode, custom_ip):
    global IS_RUNNING, SCAN_STARTED_AT
    try:
        ensure_xray_binary() # تأكد من وجود Xray قبل الفحص
        import scanner
        scanner.MAX_PARALLEL = 3
        scanner.CHUNK_SIZE = 6
        scanner.WALL_BUDGET = 220
        scanner.SCAN_MODE = mode
        scanner.CUSTOM_IP = custom_ip
        scanner.RUN_START = time.time()
        
        await scanner.run_scanner()
        print("Background scan finished.", flush=True)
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

async def handle_health(request):
    return web.json_response({"status": "ok", "busy": IS_RUNNING})

def build_app():
    app = web.Application()
    app.router.add_get("/", handle_health)
    app.router.add_get("/sub", handle_sub)
    app.router.add_post("/scan", handle_scan)
    return app

app = build_app()

if __name__ == "__main__":
    ensure_xray_binary() # تشغيلها عند بدء السيرفر
    port = int(os.environ.get("PORT", 8080))
    print(f"Starting server on 0.0.0.0:{port}", flush=True)
    web.run_app(app, host="0.0.0.0", port=port)
