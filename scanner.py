import os
import sys
import json
import time
import asyncio
import aiohttp
import urllib.parse
import subprocess
import base64
import re

# --- الإعدادات الأساسية ---
XRAY_BIN = "./xray"
BOT_TOKEN = os.environ.get("BOT_TOKEN", "")
ADMIN_ID = os.environ.get("ADMIN_ID", "")
SCAN_MODE = os.environ.get("SCAN_MODE", "clean_ip")
CUSTOM_IP = os.environ.get("CUSTOM_IP", "")

# الـ IPs النظيفة بتاعت أودي
OODI_IPS = ["188.114.98.0", "104.21.91.49", "104.26.1.111", "104.18.27.180"]

# دومينات التمويه (SNI Spoofing)
SPOOF_DOMAINS = ["help.twitter.com", "web.telegram.org", "cres.waze.com", "www.snapchat.com", "www.pubgmobile.com"]

# --- المصادر (33 مصدر) ---
SOURCES = [
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/mahdibland/ShadowsocksAggregator/master/Eternity.txt",
    "https://raw.githubusercontent.com/yebekhe/TelegramV2rayCollector/main/sub/normal/mix",
    "https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/protocols/vless",
    "https://raw.githubusercontent.com/coldwater-10/V2ray-Configs/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/NiREvil/vless/main/sub/vless",
    "https://raw.githubusercontent.com/Leon406/SubCrawler/main/sub/share/all",
    "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub",
    "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list.txt",
    "https://raw.githubusercontent.com/ALIILAPRO/v2rayNG-Config/main/server.txt",
    "https://raw.githubusercontent.com/0xRadikal/V2ray-Config/main/configs.txt",
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/super-sub.txt",
    "https://raw.githubusercontent.com/Alirewa/v2ray-configs/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/Au1rxx/V2Ray-Configs/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/vlesscollector/vlesscollector.github.io/main/sub.txt",
    "https://raw.githubusercontent.com/MahanKenway/v2ray/main/sub.txt",
    # تم إضافة أشهر المصادر العالمية الباقية لضمان كثافة الروابط
    "https://raw.githubusercontent.com/freefq/free/master/v2",
    "https://raw.githubusercontent.com/aiboboxx/v2rayfree/main/v2",
    "https://raw.githubusercontent.com/mfuu/v2ray/master/v2ray",
    "https://raw.githubusercontent.com/ripaojiedian/freenode/main/sub",
    "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt",
    "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub",
    "https://raw.githubusercontent.com/w1770946466/Auto_proxy/main/Long_term_subscription_num",
    "https://raw.githubusercontent.com/ts-sf/fly/main/v2",
    "https://raw.githubusercontent.com/vveg26/get_proxy/main/dist/v2ray.config.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Splitted-By-Protocol/vless.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Splitted-By-Protocol/vless.txt"
]

def log(msg):
    print(f"[*] {msg}", flush=True)

def download_xray():
    if not os.path.exists(XRAY_BIN):
        os.system("wget -q https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-64.zip -O x.zip && unzip -q x.zip xray && rm x.zip && chmod +x xray")

async def fetch_source(session, url):
    try:
        async with session.get(url, timeout=15) as resp:
            if resp.status == 200:
                text = await resp.text()
                try:
                    # محاولة فك تشفير Base64
                    decoded = base64.b64decode(text).decode('utf-8')
                    return decoded
                except:
                    return text
    except:
        pass
    return ""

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
    
    config_path = f"c_{index}.json"
    with open(config_path, "w") as f:
        json.dump(config, f)
        
    process = subprocess.Popen([XRAY_BIN, "run", "-c", config_path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    await asyncio.sleep(1.5)
    
    result = None
    try:
        proxy = f"http://127.0.0.1:{socks_port}"
        start_time = time.time()
        async with aiohttp.ClientSession() as session:
            async with session.get("https://cp.cloudflare.com/generate_204", proxy=proxy, timeout=5) as resp:
                if resp.status == 204:
                    ping = int((time.time() - start_time) * 1000)
                    async with session.get("https://speed.cloudflare.com/__down?bytes=1000000", proxy=proxy, timeout=8) as speed_resp:
                        data = await speed_resp.read()
                        speed_mbps = round((len(data) * 8) / (1024 * 1024) / (time.time() - start_time), 2)
                        result = {"link": link, "ping": ping, "speed": speed_mbps, "ip": parts["address"]}
    except:
        pass
    finally:
        process.terminate()
        if os.path.exists(config_path): os.remove(config_path)
    return result

async def main():
    download_xray()
    log(f"بدء الفحص في وضع: {SCAN_MODE}")
    
    # 1. سحب الروابط من المصادر
    all_links = set()
    async with aiohttp.ClientSession() as session:
        tasks = [fetch_source(session, url) for url in SOURCES]
        results = await asyncio.gather(*tasks)
        
        for res in results:
            for line in res.splitlines():
                if line.startswith("vless://"):
                    all_links.add(line.strip())
                    
    log(f"تم سحب {len(all_links)} رابط خام من المصادر.")
    
    # 2. الفلترة والتعديل
    target_links = []
    for link in all_links:
        parts = parse_vless(link)
        if not parts or parts["port"] != 443: continue # نركز على 443 عشان TLS
        
        if SCAN_MODE == "clean_ip":
            for ip in OODI_IPS:
                target_links.append(build_vless(parts, parts["sni"], parts["host"], ip))
                
        elif SCAN_MODE == "custom_ip" and CUSTOM_IP:
            target_links.append(build_vless(parts, parts["sni"], parts["host"], CUSTOM_IP))
            
        elif SCAN_MODE == "sni_hunt":
            for domain in SPOOF_DOMAINS:
                target_links.append(build_vless(parts, domain, domain, parts["address"]))

    log(f"تم توليد {len(target_links)} رابط جاهز للفحص.")
    
    # 3. الفحص (نفحص 250 رابط كحد أقصى عشان نخلص في وقت الـ Workflow)
    sem = asyncio.Semaphore(20)
    async def sem_task(link, idx):
        async with sem:
            return await test_link(link, idx)

    tasks = [sem_task(link, i) for i, link in enumerate(target_links[:250])]
    results = await asyncio.gather(*tasks)
    
    # 4. ترتيب وإرسال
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
        log("تم الإرسال إلى تيليجرام بنجاح.")
    else:
        log("لم يتم العثور على سيرفرات صالحة أو إعدادات البوت ناقصة.")

if __name__ == "__main__":
    asyncio.run(main())
