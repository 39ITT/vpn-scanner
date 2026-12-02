import os
import sys
import json
import time
import socket
import asyncio
import aiohttp
import urllib.parse
import subprocess
import base64
import random
import re

# --- الإعدادات الأساسية ---
XRAY_BIN = "./xray"
BOT_TOKEN = os.environ.get("BOT_TOKEN", "")
ADMIN_ID = os.environ.get("ADMIN_ID", "")
SCAN_MODE = os.environ.get("SCAN_MODE", "clean_ip")
CUSTOM_IP = os.environ.get("CUSTOM_IP", "")

OODI_IPS = ["188.114.98.0", "104.21.91.49", "104.26.1.111", "104.18.27.180"]
SPOOF_DOMAINS = ["help.twitter.com", "web.telegram.org", "cres.waze.com", "www.snapchat.com"]

# --- دوال مساعدة ---
def log(msg):
    print(f"[*] {msg}")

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
            "type": query.get("type", ["ws"])[0]
        }
    except:
        return None

def build_vless(parts, new_sni, new_host, new_address):
    query = {
        "encryption": "none",
        "security": "tls",
        "sni": new_sni,
        "host": new_host,
        "type": "ws",
        "path": parts["path"],
        "allowInsecure": "1"
    }
    query_str = urllib.parse.urlencode(query)
    return f"vless://{parts['uuid']}@{new_address}:{parts['port']}?{query_str}#{new_sni}"

# --- دالة الفحص بالـ Xray ---
async def test_link(link, index):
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
                "tlsSettings": {"serverName": parts["sni"] if parts["sni"] else parts["host"], "allowInsecure": True},
                "wsSettings": {"path": parts["path"], "headers": {"Host": parts["host"] if parts["host"] else parts["sni"]}}
            }
        }]
    }
    
    config_path = f"config_{index}.json"
    with open(config_path, "w") as f:
        json.dump(config, f)
        
    process = subprocess.Popen([XRAY_BIN, "run", "-c", config_path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    await asyncio.sleep(1.5) # وقت تحميل Xray
    
    result = None
    try:
        proxy = f"http://127.0.0.1:{socks_port}"
        start_time = time.time()
        async with aiohttp.ClientSession() as session:
            # فحص البنج
            async with session.get("https://cp.cloudflare.com/generate_204", proxy=proxy, timeout=5) as resp:
                if resp.status == 204:
                    ping = int((time.time() - start_time) * 1000)
                    # فحص السرعة
                    async with session.get("https://speed.cloudflare.com/__down?bytes=1500000", proxy=proxy, timeout=10) as speed_resp:
                        data = await speed_resp.read()
                        speed_mbps = round((len(data) * 8) / (1024 * 1024) / (time.time() - start_time), 2)
                        result = {"link": link, "ping": ping, "speed": speed_mbps, "ip": parts["address"]}
    except:
        pass
    finally:
        process.terminate()
        if os.path.exists(config_path):
            os.remove(config_path)
            
    return result

# --- الدالة الرئيسية ---
async def main():
    log(f"بدء الفحص في وضع: {SCAN_MODE}")
    
    # 1. مكان جلب الروابط (حط دالة السحب بتاعتك هنا أو خليها زي ما هي)
    # -------------------------------------------------------------
    raw_links = []
    # مثال: لو بتسحب من مصدر واحد
    # try:
    #     async with aiohttp.ClientSession() as session:
    #         async with session.get("https://raw.githubusercontent.com/...") as r:
    #             raw_links = base64.b64decode(await r.text()).decode().splitlines()
    # except: pass
    # -------------------------------------------------------------
    
    # للتجربة، هحط رابطين عشان الكود يشتغل
    raw_links = [
        "vless://b831381d-6324-4d53-ad4f-8cda48b30811@104.18.27.180:443?encryption=none&security=tls&sni=example.com&type=ws&path=%2F#Test1"
    ]

    target_links = []
    
    # 2. تجهيز الروابط حسب الوضع
    for link in raw_links:
        parts = parse_vless(link)
        if not parts or parts["port"] != 443: continue # نركز على بورت 443
        
        if SCAN_MODE == "clean_ip":
            for ip in OODI_IPS:
                target_links.append(build_vless(parts, parts["sni"], parts["host"], ip))
                
        elif SCAN_MODE == "custom_ip" and CUSTOM_IP:
            target_links.append(build_vless(parts, parts["sni"], parts["host"], CUSTOM_IP))
            
        elif SCAN_MODE == "sni_hunt":
            for domain in SPOOF_DOMAINS:
                # التمويه: تغيير الـ SNI والـ Host مع الحفاظ على IP الأصلي
                target_links.append(build_vless(parts, domain, domain, parts["address"]))

    log(f"تم توليد {len(target_links)} رابط. جاري الفحص...")
    
    # 3. الفحص المتوازي
    sem = asyncio.Semaphore(18)
    async def sem_task(link, idx):
        async with sem:
            return await test_link(link, idx)

    # نفحص أول 200 رابط عشان منستهلكش وقت GitHub Actions كله
    tasks = [sem_task(link, i) for i, link in enumerate(target_links[:200])]
    results = await asyncio.gather(*tasks)
    
    # 4. ترتيب وإرسال النتائج
    valid_results = [r for r in results if r is not None]
    valid_results.sort(key=lambda x: x["ping"])
    top_5 = valid_results[:5]
    
    if top_5 and BOT_TOKEN and ADMIN_ID:
        msg = f"🔥 **أفضل 5 سيرفرات (الوضع: {SCAN_MODE}):**\n\n"
        for r in top_5:
            msg += f"📡 البنج: {r['ping']}ms | 🚀 السرعة: {r['speed']} Mbps\n"
            msg += f"`{r['link']}`\n\n"
        
        url = f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage"
        async with aiohttp.ClientSession() as session:
            await session.post(url, json={"chat_id": ADMIN_ID, "text": msg, "parse_mode": "Markdown"})
        log("تم الإرسال إلى تيليجرام.")
    else:
        log("لم يتم العثور على سيرفرات صالحة أو إعدادات البوت ناقصة.")

if __name__ == "__main__":
    asyncio.run(main())
