import os
import sys
import json
import time
import asyncio
import aiohttp
import urllib.parse
import subprocess
import base64

XRAY_BIN = "./xray"
BOT_TOKEN = os.environ.get("BOT_TOKEN", "")
ADMIN_ID = os.environ.get("ADMIN_ID", "")
SCAN_MODE = os.environ.get("SCAN_MODE", "clean_ip")
CUSTOM_IP = os.environ.get("CUSTOM_IP", "")

OODI_IPS = ["188.114.98.0", "104.21.91.49", "104.26.1.111", "104.18.27.180"]
CF_PORTS = [443, 2053, 2083, 2087, 2096, 8443]
EXPLOIT_DOMAINS = ["www.waze.com", "accounts.snapchat.com", "web.telegram.org", "www.pubgmobile.com", "help.twitter.com"]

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
    "https://raw.githubusercontent.com/freefq/free/master/v2",
    "https://raw.githubusercontent.com/aiboboxx/v2rayfree/main/v2",
    "https://raw.githubusercontent.com/mfuu/v2ray/master/v2ray",
    "https://raw.githubusercontent.com/ripaojiedian/freenode/main/sub",
    "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt",
    "https://raw.githubusercontent.com/w1770946466/Auto_proxy/main/Long_term_subscription_num",
    "https://raw.githubusercontent.com/ts-sf/fly/main/v2",
    "https://raw.githubusercontent.com/vveg26/get_proxy/main/dist/v2ray.config.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Splitted-By-Protocol/vless.txt"
]

def log(msg): print(f"[*] {msg}", flush=True)

async def send_telegram_msg(text):
    if not BOT_TOKEN or not ADMIN_ID: return
    url = f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage"
    try:
        async with aiohttp.ClientSession() as session:
            await session.post(url, json={"chat_id": ADMIN_ID, "text": text})
    except: pass

def download_xray():
    if not os.path.exists(XRAY_BIN):
        os.system("wget -q https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-64.zip -O x.zip && unzip -q x.zip xray && rm x.zip && chmod +x xray")

async def fetch_source(session, url):
    try:
        async with session.get(url, timeout=15) as resp:
            if resp.status == 200:
                text = await resp.text()
                try: return base64.b64decode(text).decode('utf-8')
                except: return text
    except: pass
    return ""

def parse_vless(url):
    try:
        parsed = urllib.parse.urlparse(url)
        query = urllib.parse.parse_qs(parsed.query)
        return {
            "uuid": parsed.username, "address": parsed.hostname, "port": parsed.port,
            "path": query.get("path", ["/"])[0], "host": query.get("host", [""])[0],
            "sni": query.get("sni", [""])[0], "type": query.get("type", ["ws"])[0],
            "security": query.get("security", ["none"])[0]
        }
    except: return None

async def test_link(link, index):
    parts = parse_vless(link)
    if not parts: return None

    socks_port = 10000 + index
    sni_val = parts["sni"] if parts["sni"] else parts["address"]
    host_val = parts["host"] if parts["host"] else sni_val

    stream = {"network": parts["type"], "security": "tls", "tlsSettings": {"serverName": sni_val, "allowInsecure": True}}
    
    if parts["type"] == "ws":
        stream["wsSettings"] = {"path": parts["path"], "headers": {"Host": host_val}}
    elif parts["type"] == "grpc":
        stream["grpcSettings"] = {"serviceName": parts["path"]}
    elif parts["type"] == "httpupgrade":
        stream["httpupgradeSettings"] = {"path": parts["path"], "host": host_val}
    elif parts["type"] == "xhttp":
         stream["xhttpSettings"] = {"path": parts["path"], "host": host_val}

    config = {
        "log": {"loglevel": "none"},
        "inbounds": [{"port": socks_port, "listen": "127.0.0.1", "protocol": "socks"}],
        "outbounds": [{
            "protocol": "vless",
            "settings": {"vnext": [{"address": parts["address"], "port": parts["port"], "users": [{"id": parts["uuid"], "encryption": "none"}]}]},
            "streamSettings": stream
        }]
    }
    
    config_path = f"c_{index}.json"
    with open(config_path, "w") as f: json.dump(config, f)
        
    process = subprocess.Popen([XRAY_BIN, "run", "-c", config_path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    await asyncio.sleep(1.5)
    
    result = None
    try:
        proxy = f"http://127.0.0.1:{socks_port}"
        start_time = time.time()
        async with aiohttp.ClientSession() as session:
            # فحص البنج (بنستخدم http بدل https لتجنب مشاكل الشهادات)
            async with session.get("http://cp.cloudflare.com/generate_204", proxy=proxy, timeout=6) as resp:
                if resp.status == 204:
                    ping = int((time.time() - start_time) * 1000)
                    async with session.get("https://speed.cloudflare.com/__down?bytes=1000000", proxy=proxy, timeout=8) as speed_resp:
                        data = await speed_resp.read()
                        speed_mbps = round((len(data) * 8) / (1024 * 1024) / (time.time() - start_time), 2)
                        result = {"link": link, "ping": ping, "speed": speed_mbps, "ip": parts["address"]}
    except: pass
    finally:
        process.terminate()
        if os.path.exists(config_path): os.remove(config_path)
    return result

async def main():
    download_xray()
    log(f"بدء الفحص في وضع: {SCAN_MODE}")
    
    all_links = set()
    async with aiohttp.ClientSession() as session:
        tasks = [fetch_source(session, url) for url in SOURCES]
        results = await asyncio.gather(*tasks)
        for res in results:
            for line in res.splitlines():
                if line.startswith("vless://"): all_links.add(line.strip())
                    
    log(f"تم سحب {len(all_links)} رابط خام.")
    target_links = []
    
    for link in all_links:
        parts = parse_vless(link)
        if not parts: continue
        
        # في الوضع الافتراضي، بنختبر الروابط الأصلية زي ما هي
        if SCAN_MODE == "clean_ip" or SCAN_MODE == "normal":
            # نختبر أي رابط VLESS شغال
            target_links.append(link)
                    
        elif SCAN_MODE == "custom_ip" and CUSTOM_IP:
            target_links.append(link.replace(f"@{parts['address']}:", f"@{CUSTOM_IP}:"))
            
        elif SCAN_MODE == "domain_exploit":
            if parts["security"] == "none" or parts["type"] == "ws":
                for domain in EXPLOIT_DOMAINS:
                    new_link = link.replace(f"sni={parts['sni']}", f"sni={domain}").replace(f"host={parts['host']}", f"host={domain}")
                    target_links.append(new_link)

        elif SCAN_MODE == "reality":
            if "reality" in parts["security"]:
                target_links.append(link)

    log(f"تم تجهيز {len(target_links)} رابط للفحص.")
    
    if not target_links:
        await send_telegram_msg(f"⚠️ لم يتم العثور على أي روابط مطابقة للفحص في وضع ({SCAN_MODE}).")
        return

    sem = asyncio.Semaphore(20) # زودنا السرعة شوية
    async def sem_task(link, idx):
        async with sem: return await test_link(link, idx)

    # بنختبر أول 300 رابط
    tasks = [sem_task(link, i) for i, link in enumerate(target_links[:300])]
    results = await asyncio.gather(*tasks)
    
    valid_results = [r for r in results if r is not None]
    valid_results.sort(key=lambda x: x["ping"])
    top_5 = valid_results[:5]
    
    if top_5:
        msg = f"✅ **تم الفحص بنجاح!**\nسحبنا: {len(all_links)} رابط.\nجربنا: 300 رابط.\nنجح: {len(valid_results)} سيرفر.\n\n🔥 أسرع 5 سيرفرات:\n\n"
        for idx, r in enumerate(top_5):
            tag = f"IP_{r['ip']}_{idx}_{r['speed']}Mbps_{r['ping']}ms"
            msg += f"{r['link']}#{tag}\n\n"
        await send_telegram_msg(msg)
    else:
        await send_telegram_msg(f"⚠️ **فشل الفحص!**\nسحبنا: {len(all_links)} رابط.\nجربنا: 300 رابط.\nنجح: 0.\n\nالسبب: سيرفرات GitHub (اللي بيشتغل عليها البوت) محجوبة عن السيرفرات دي، أو الروابط كلها ميتة.")

if __name__ == "__main__":
    asyncio.run(main())
