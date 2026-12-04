# Python 3.11 | Northflank runtime
import os
import time
import asyncio
import subprocess
import requests
from aiohttp import web

# Environment variables
VPN_UUID = os.environ.get("VPN_UUID")  # optional — للتunnel فقط
TRIGGER_SECRET = os.environ.get("TRIGGER_SECRET", "default_secret")
TUNNEL_SECRET = os.environ.get("TUNNEL_SECRET")  # optional
GH_TOKEN = os.environ.get("GH_TOKEN")
BOT_TOKEN = os.environ.get("BOT_TOKEN")
ADMIN_ID = os.environ.get("ADMIN_ID")
NORTHFLANK_URL = os.environ.get("NORTHFLANK_URL")

scanner_lock = asyncio.Lock()
scanner_busy = False
scanner.RUN_START = 0

async def scan_handler(request):
    global scanner_busy, scanner
    
    # Check secret
    secret = request.headers.get("X-Secret-Key") or request.headers.get("X-Tunnel-Token")
    if secret != TRIGGER_SECRET:
        return web.json_response({"ok": False, "error": "bad secret"}, status=403)
    
    if scanner_busy:
        return web.json_response({"ok": False, "error": "busy"}, status=429)
    
    scanner_busy = True
    try:
        body = await request.json() if request.body_exists else {}
        mode = body.get("mode", "seed_only")
        domain = body.get("domain")
        
        # Reset RUN_START before scan
        scanner.RUN_START = time.time()
        
        # Build command
        cmd = ["python", "scanner.py", "--mode", mode]
        if domain:
            cmd.extend(["--domain", domain])
        
        # Run scanner in subprocess
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=os.getcwd()
        )
        stdout, stderr = await proc.communicate()
        
        # Push state to GitHub after scan
        if GH_TOKEN:
            await push_state_to_github()
        
        if proc.returncode != 0:
            return web.json_response({
                "ok": False, 
                "error": stderr.decode()[:500]
            }, status=500)
        
        return web.json_response({
            "ok": True, 
            "mode": mode, 
            "domain": domain,
            "stdout": stdout.decode()[:200]
        })
    finally:
        scanner_busy = False

async def push_state_to_github():
    """Push scan results to GitHub repo"""
    if not GH_TOKEN:
        return
    
    repo = "39ITT/vpn-scanner"
    files_to_push = [
        "front_domains.json",
        "cf_pool.json", 
        "stats.json",
        "sub/plain.txt",
        "sub/base64.txt",
        "sub/report.json"
    ]
    
    for file_path in files_to_push:
        if not os.path.exists(file_path):
            continue
        
        with open(file_path, 'r') as f:
            content = f.read()
        
        # Get current file SHA
        url = f"https://api.github.com/repos/{repo}/contents/{file_path}"
        headers = {"Authorization": f"token {GH_TOKEN}"}
        
        try:
            resp = requests.get(url, headers=headers)
            sha = resp.json().get("sha") if resp.status_code == 200 else None
            
            # Update file
            data = {
                "message": f"update {file_path} [skip ci]",
                "content": content.encode('utf-8').hex(),
            }
            if sha:
                data["sha"] = sha
            
            for attempt in range(3):
                resp = requests.put(url, headers=headers, json=data)
                if resp.status_code in [200, 201]:
                    break
                elif resp.status_code == 409:
                    time.sleep(2)
                    continue
                else:
                    break
        except Exception as e:
            print(f"[push] Failed {file_path}: {e}")

async def oodi_ws_handler(request):
    if not TUNNEL_SECRET:
        return web.Response(status=404, text="tunnel disabled")
    
    token = request.headers.get("X-Tunnel-Token")
    if token != TUNNEL_SECRET:
        return web.Response(status=403, text="bad token")
    
    # WebSocket tunnel logic here
    ws = web.WebSocketResponse()
    await ws.prepare(request)
    
    async for msg in ws:
        if msg.type == web.WSMsgType.TEXT:
            # Forward to xray or handle tunnel
            pass
    
    return ws

async def health_handler(request):
    return web.json_response({
        "status": "ok",
        "uuid": VPN_UUID[:8] if VPN_UUID else "none",
        "tunnel": "on" if VPN_UUID else "off"
    })

app = web.Application()
app.router.add_post("/scan", scan_handler)
app.router.add_get("/oodi-ws", oodi_ws_handler)
app.router.add_get("/health", health_handler)

if __name__ == "__main__":
    if not TRIGGER_SECRET:
        raise RuntimeError("TRIGGER_SECRET is required")
    
    print(f"[boot] UUID={VPN_UUID[:8] if VPN_UUID else 'none'}... tunnel={'on' if VPN_UUID else 'off'}")
    web.run_app(app, host="0.0.0.0", port=8080)
