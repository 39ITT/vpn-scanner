import os
import json
import time
import asyncio
import subprocess
import urllib.parse
import aiohttp

BOT_TOKEN = os.environ["BOT_TOKEN"]
ADMIN_ID = os.environ["ADMIN_ID"]
GITHUB_REPO = os.environ.get("GITHUB_REPOSITORY", "")

# 1. قائمة IPs نظيفة للتبديل التلقائي (يمكنك إضافة المزيد هنا)
CLEAN_IPS = [
    "104.26.1.111",
    "104.26.0.111",
    "104.18.32.47",
    "172.67.106.26",
    "104.21.48.84",
]

# 2. مصادر متعددة ومحدثة باستمرار
CONFIG_SOURCES = [
    "https://raw.githubusercontent.com/pog7x/vpn-configs/master/githubmirror/1.txt",
    "https://raw.githubusercontent.com/pog7x/vpn-configs/master/githubmirror/3.txt",
    "https://raw.githubusercontent.com/pog7x/vpn-configs/master/githubmirror/4.txt",
    "https://raw.githubusercontent.com/pog7x/vpn-configs/master/githubmirror/6.txt",
    "https://raw.githubusercontent.com/pog7x/vpn-configs/master/githubmirror/14.txt",
    "https://raw.githubusercontent.com/pog7x/vpn-configs/master/githubmirror/19.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub1.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/All_Configs_Sub.txt",
]


def replace_ip_in_link(link, new_ip):
    """استبدال الـ IP في الروابط التي تعتمد على WebSocket + TLS"""
    try:
        parsed = urllib.parse.urlparse(link)
        query = urllib.parse.parse_qs(parsed.query)
        net_type = query.get("type", [""])[0]
        security = query.get("security", [""])[0]

        # التعديل يتم فقط للروابط التي تدعم CDN (مثل Cloudflare) وتحتوي على host/sni
        if net_type == "ws" and security == "tls" and ("host" in query or "sni" in query):
            userinfo = parsed.username or ""
            port = parsed.port or 443
            new_netloc = f"{userinfo}@{new_ip}:{port}" if userinfo else f"{new_ip}:{port}"
            new_parsed = parsed._replace(netloc=new_netloc)
            return urllib.parse.urlunparse(new_parsed)
    except Exception:
        pass
    return link


def build_xray_outbound(link):
    """تحويل رابط VLESS إلى إعداد Outbound لنواة Xray للفحص الفعلي"""
    parsed = urllib.parse.urlparse(link)
    if parsed.scheme != "vless":
        return None

    query = urllib.parse.parse_qs(parsed.query)
    if query.get("type", [""])[0] != "ws":
        return None

    host_header = query.get("host", [parsed.hostname])[0]
    sni = query.get("sni", [host_header])[0]
    path = query.get("path", ["/"])[0]
    security = query.get("security", ["none"])[0]

    stream_settings = {
        "network": "ws",
        "security": security,
        "wsSettings": {"path": path, "headers": {"Host": host_header}},
    }
    if security == "tls":
        stream_settings["tlsSettings"] = {"serverName": sni, "allowInsecure": True}

    return {
        "protocol": "vless",
        "settings": {
            "vnext": [
                {
                    "address": parsed.hostname,
                    "port": parsed.port or 443,
                    "users": [{"id": parsed.username, "encryption": "none"}],
                }
            ]
        },
        "streamSettings": stream_settings,
    }


async def test_real_connection(link, local_port, semaphore):
    """فحص حقيقي للرابط عبر تمرير اتصال فعلي خلال Xray"""
    async with semaphore:
        outbound = build_xray_outbound(link)
        if not outbound:
            return None

        config_path = f"/tmp/xray_{local_port}.json"
        xray_cfg = {
            "log": {"loglevel": "none"},
            "inbounds": [{"port": local_port, "listen": "127.0.0.1", "protocol": "http"}],
            "outbounds": [outbound],
        }

        with open(config_path, "w") as f:
            json.dump(xray_cfg, f)

        proc = await asyncio.create_subprocess_exec(
            "./xray", "run", "-c", config_path,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )

        try:
            await asyncio.sleep(0.6)  # انتظار تشغيل النواة
            proxy_url = f"http://127.0.0.1:{local_port}"
            start = time.perf_counter()

            async with aiohttp.ClientSession() as session:
                async with session.get(
                    "http://www.gstatic.com/generate_204",
                    proxy=proxy_url,
                    timeout=aiohttp.ClientTimeout(total=6),
                ) as resp:
                    if resp.status == 204:
                        real_ping = int((time.perf_counter() - start) * 1000)
                        return {"config": link, "ping": real_ping}
        except Exception:
            pass
        finally:
            try:
                proc.terminate()
                await proc.wait()
            except Exception:
                pass
            if os.path.exists(config_path):
                os.remove(config_path)

        return None


async def fetch_all_sources():
    links = set()
    async with aiohttp.ClientSession() as session:
        for url in CONFIG_SOURCES:
            try:
                async with session.get(url, timeout=15) as resp:
                    if resp.status == 200:
                        text = await resp.text()
                        for line in text.splitlines():
                            line = line.strip()
                            if line.startswith("vless://") and "type=ws" in line:
                                links.add(line)
            except Exception:
                continue
    return list(links)


async def send_telegram_with_buttons(text):
    url = f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage"
    keyboard = {
        "inline_keyboard": [
            [
                {
                    "text": "🔄 تشغيل فحص جديد الآن (GitHub)",
                    "url": f"https://github.com/{GITHUB_REPO}/actions",
                }
            ]
        ]
    }
    payload = {
        "chat_id": ADMIN_ID,
        "text": text,
        "parse_mode": "HTML",
        "reply_markup": keyboard,
        "disable_web_page_preview": True,
    }
    async with aiohttp.ClientSession() as session:
        await session.post(url, json=payload)


async def main():
    raw_links = await fetch_all_sources()
    if not raw_links:
        return

    # استبدال الـ IP في عينة من الروابط لتجربتها
    modified_links = []
    for idx, link in enumerate(raw_links[:120]):
        chosen_ip = CLEAN_IPS[idx % len(CLEAN_IPS)]
        modified_links.append(replace_ip_in_link(link, chosen_ip))

    semaphore = asyncio.Semaphore(15)  # فحص 15 رابطاً حقيقياً في نفس الوقت
    tasks = [
        test_real_connection(link, 20000 + i, semaphore)
        for i, link in enumerate(modified_links)
    ]

    results = await asyncio.gather(*tasks)
    valid = [r for r in results if r is not None]
    valid.sort(key=lambda x: x["ping"])

    if not valid:
        await send_telegram_with_buttons("⚠️ لم ينجح أي رابط في اختبار الاتصال الحقيقي هذه الدورة.")
        return

    top = valid[:8]
    lines = [f"✅ <b>أسرع {len(top)} روابط شغالة فعلياً (بعد تبديل الـ IP):</b>\n"]
    for i, item in enumerate(top, 1):
        lines.append(f"{i}. <b>{item['ping']} ms</b>\n<code>{item['config']}</code>\n")

    await send_telegram_with_buttons("\n".join(lines))


if __name__ == "__main__":
    asyncio.run(main())
