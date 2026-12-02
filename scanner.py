import os
import sys
import json
import time
import random
import socket
import asyncio
import aiohttp
import urllib.parse
import subprocess
import re
import base64

# --- الإعدادات الأساسية ---
XRAY_BIN = "./xray"
SPOOF_DOMAINS = [
    "help.twitter.com",
    "web.telegram.org",
    "cres.waze.com",
    "www.snapchat.com",
    "www.pubgmobile.com"
]
BOT_TOKEN = os.environ.get("BOT_TOKEN", "")
CHAT_ID = os.environ.get("CHAT_ID", "")
MODE = os.environ.get("MODE", "clean_ip")

# --- دوال مساعدة ---
def log(msg):
    print(f"[*] {msg}")

def download_xray():
    if not os.path.exists(XRAY_BIN):
        log("جاري تحميل Xray...")
        url = "https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-64.zip"
        os.system(f"wget -q {url} -O xray.zip && unzip -q xray.zip xray && rm xray.zip && chmod +x xray")

def parse_vless(url):
    try:
        parsed = urllib.parse.urlparse(url)
        query = urllib.parse.parse_qs(parsed.query)
        return {
            "uuid": parsed.username,
            "address": parsed.hostname,
            "port": parsed.port,
            "path": query.get("path", ["/"])[0],
            "host": query.get("host", [""])[0],
            "sni": query.get("sni", [""])[0],
        }
    except:
        return None

def build_vless(parts, new_sni, new_host, new_address=None):
    address = new_address if new_address else parts["address"]
    query = {
        "encryption": "none",
        "security": "tls",
        "sni": new_sni,
        "host": new_host,
        "type": "ws",
        "path": parts["path"],
        "allowInsecure": "1" # مهم جداً عشان التمويه
    }
    query_str = urllib.parse.urlencode(query)
    return f"vless://{parts['uuid']}@{address}:{parts['port']}?{query_str}#{new_sni}"

async def test_vless_link(link, index):
    parts = parse_vless(link)
    if not parts: return None

    socks_port = 10000 + index
    config = {
        "log": {"loglevel": "none"},
        "inbounds": [{"port": socks_port, "listen": "127.0.0.1", "protocol": "socks"}],
        "outbounds": [{
            "protocol": "vless",
            "settings": {"vnext": [{"address": parts["address"], "port": parts["port"], "users": [{"id": parts["uuid"], "encryption": "none"}]}]},
            "streamSettings": {
                "network": "ws",
                "security": "tls",
                "tlsSettings": {"serverName": parts["sni"], "allowInsecure": True},
                "wsSettings": {"path": parts["path"], "headers": {"Host": parts["host"]}}
            }
        }]
    }
    
    config_path = f"config_{index}.json"
    with open(config_path, "w") as f:
        json.dump(config, f)
        
    process = subprocess.Popen([XRAY_BIN, "run", "-c", config_path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    await asyncio.sleep(1.5)
    
    try:
        proxy = f"http://127.0.0.1:{socks_port}"
        start_time = time.time()
        async with aiohttp.ClientSession() as session:
            async with session.get("https://cp.cloudflare.com/generate_204", proxy=proxy, timeout=5) as resp:
                if resp.status == 204:
                    ping = int((time.time() - start_time) * 1000)
                    # فحص السرعة لو البنج كويس
                    async with session.get("https://speed.cloudflare.com/__down?bytes=1500000", proxy=proxy, timeout=10) as speed_resp:
                        data = await speed_resp.read()
                        speed_mbps = round((len(data) * 8) / (1024 * 1024) / (time.time() - start_time), 2)
                        return {"link": link, "ping": ping, "speed": speed_mbps}
    except:
        pass
    finally:
        process.terminate()
        os.remove(config_path)
    return None

async def main():
    download_xray()
    log(f"بدء الفحص في وضع: {MODE}")
    
    # قراءة الروابط من المصادر (هنا بتحط كود السحب بتاعك أو تستخدم روابط تجريبية)
    raw_links = [] # <--- ضيف كود سحب الروابط هنا
    
    # فلترة وتوليد الروابط المموهة
    spoofed_links = []
    for link in raw_links:
        parts = parse_vless(link)
        if parts and parts["port"] == 443: # نحتاج بورت 443 لـ TLS
            for domain in SPOOF_DOMAINS:
                new_link = build_vless(parts, domain, domain)
                spoofed_links.append(new_link)
                
    log(f"تم توليد {len(spoofed_links)} رابط مموه. جاري الفحص...")
    
    sem = asyncio.Semaphore(18)
    async def sem_task(link, idx):
        async with sem:
            return await test_vless_link(link, idx)

    tasks = [sem_task(link, i) for i, link in enumerate(spoofed_links[:500])] # نفحص أول 500 عشان الوقت
    results = await asyncio.gather(*tasks)
    
    valid_results = [r for r in results if r is not None]
    valid_results.sort(key=lambda x: x["ping"])
    
    top_5 = valid_results[:5]
    
    if top_5 and BOT_TOKEN and CHAT_ID:
        msg = "🔥 **أفضل 5 سيرفرات مموهة (SNI Spoofing):**\n\n"
        for r in top_5:
            msg += f"📡 البنج: {r['ping']}ms | 🚀 السرعة: {r['speed']} Mbps\n"
            msg += f"`{r['link']}`\n\n"
        
        url = f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage"
        async with aiohttp.ClientSession() as session:
            await session.post(url, json={"chat_id": CHAT_ID, "text": msg, "parse_mode": "Markdown"})

if __name__ == "__main__":
    asyncio.run(main())
