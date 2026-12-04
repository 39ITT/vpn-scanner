import os
import stat
import time
import json
import asyncio
import subprocess
import aiohttp
from aiohttp import web

IS_RUNNING = False
SCAN_STARTED_AT = 0.0
USER_UUID = os.environ.get("VPN_UUID", "d342d11e-d424-4583-b36e-524ab1f0af2f")
TUNNEL_PATH = "/oodi-ws"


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
                    try:
                        os.unlink("./xray")
                    except OSError:
                        pass
                if not os.path.exists("./xray"):
                    try:
                        os.symlink(path, "./xray")
                    except OSError:
                        pass
            return "./xray" if os.path.isfile("./xray") else path
    return None


def start_personal_xray():
    try:
        xray_bin = resolve_xray_binary()
        if not xray_bin:
            print("Warning: xray binary not found at /xray/xray", flush=True)
            return
        cfg = {
            "log": {"loglevel": "none"},
            "inbounds": [{
                "listen": "127.0.0.1",
                "port": 18080,
                "protocol": "vless",
                "settings": {
                    "clients": [{"id": USER_UUID}],
                    "decryption": "none"
                },
                "streamSettings": {
                    "network": "ws",
                    "wsSettings": {"path": TUNNEL_PATH}
                }
            }],
            "outbounds": [{"protocol": "freedom"}]
        }
        with open("/tmp/personal_xray.json", "w", encoding="utf-8") as f:
            json.dump(cfg, f)
        subprocess.Popen([xray_bin, "run", "-config", "/tmp/personal_xray.json"])
        print(f"Personal Xray started using {xray_bin}", flush=True)
    except Exception as e:
        print(f"Warning: could not start personal xray: {e}", flush=True)


async def handle_health(request):
    return web.Response(text="Cloud Scanner & Node Active", status=200)


async def proxy_to_xray(request):
    target_url = f"http://127.0.0.1:18080{request.path_qs}"
    headers = {k: v for k, v in request.headers.items() if k.lower() != "host"}
    try:
        async with aiohttp.ClientSession() as session:
            async with session.request(
                request.method,
                target_url,
                headers=headers,
                data=request.content,
                allow_redirects=False
            ) as resp:
                response = web.StreamResponse(status=resp.status, headers=resp.headers)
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


async def background_scan(mode, custom_ip):
    global IS_RUNNING, SCAN_STARTED_AT
    try:
        print(f"Starting background scan: mode={mode}", flush=True)
        resolve_xray_binary()
        import scanner
        # تقليل التوازي وميزانية الوقت لتناسب ذاكرة 256MB ومعالج 0.1 vCPU
        scanner.MAX_PARALLEL = 3
        scanner.CHUNK_SIZE = 6
        scanner.WALL_BUDGET = 220
        scanner.SCAN_MODE = mode
        scanner.CUSTOM_IP = custom_ip
        await scanner.run_scanner()
        print("Background scan finished successfully.", flush=True)
    except Exception as e:
        print(f"Background scan error: {e}", flush=True)
        try:
            import scanner
            await scanner.send_telegram_arabic(f"❌ خطأ أثناء الفحص على Northflank:\n<code>{e}</code>")
        except Exception:
            pass
    finally:
        IS_RUNNING = False
        SCAN_STARTED_AT = 0.0


async def handle_trigger(request):
    global IS_RUNNING, SCAN_STARTED_AT
    secret = request.headers.get("X-Secret-Key", "")
    expected_secret = os.environ.get("TRIGGER_SECRET", "")
    if not expected_secret or secret != expected_secret:
        return web.json_response({"ok": False, "error": "Unauthorized"}, status=401)

    # تحرير القفل تلقائياً إذا تجاوز الفحص السابق 10 دقائق
    if IS_RUNNING and (time.time() - SCAN_STARTED_AT) < 600:
        return web.json_response({"ok": False, "busy": True, "message": "فحص آخر قيد التنفيذ حالياً."})

    try:
        data = await request.json()
    except Exception:
        data = {}

    mode = (data.get("mode") or "clean_ip").strip()
    custom_ip = (data.get("custom_ip") or "").strip()

    IS_RUNNING = True
    SCAN_STARTED_AT = time.time()
    asyncio.create_task(background_scan(mode, custom_ip))
    return web.json_response({"ok": True, "started": True}, status=200)


app = web.Application()
app.router.add_get("/", handle_health)
app.router.add_post("/scan", handle_trigger)
app.router.add_route("*", TUNNEL_PATH + "/{tail:.*}", proxy_to_xray)
app.router.add_route("*", TUNNEL_PATH, proxy_to_xray)

if __name__ == "__main__":
    start_personal_xray()
    port = int(os.environ.get("PORT", 8080))
    print(f"Starting server on 0.0.0.0:{port}", flush=True)
    web.run_app(app, host="0.0.0.0", port=port)
