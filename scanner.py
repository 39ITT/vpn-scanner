import os
import json
import time
import base64
import asyncio
import subprocess
import urllib.parse
import aiohttp

BOT_TOKEN = os.environ["BOT_TOKEN"]
ADMIN_ID = os.environ["ADMIN_ID"]

# قائمة IPs نظيفة ومجربة على شبكات العراق (زين / أودي)
CLEAN_IPS = [
    "104.26.1.111",
    "104.26.0.111",
    "172.67.106.26",
    "104.18.32.47",
    "104.21.48.84",
    "162.159.135.42",
]

# مصادر متعددة وموثوقة ومحدثة على GitHub
CONFIG_SOURCES = [
    "https://raw.githubusercontent.com/pog7x/vpn-configs/master/githubmirror/1.txt",
    "https://raw.githubusercontent.com/pog7x/vpn-configs/master/githubmirror/3.txt",
    "https://raw.githubusercontent.com/pog7x/vpn-configs/master/githubmirror/4.txt",
    "https://raw.githubusercontent.com/pog7x/vpn-configs/master/githubmirror/5.txt",
    "https://raw.githubusercontent.com/pog7x/vpn-configs/master/githubmirror/6.txt",
    "https://raw.githubusercontent.com/pog7x/vpn-configs/master/githubmirror/14.txt",
    "https://raw.githubusercontent.com/pog7x/vpn-configs/master/githubmirror/15.txt",
    "https://raw.githubusercontent.com/pog7x/vpn-configs/master/githubmirror/19.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub1.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub2.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Splitted-By-Protocol/vless.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Splitted-By-Protocol/trojan.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/vmess.txt",
]


def replace_ip_in_link(link, new_ip):
    """استبدال الـ IP في روابط VLESS/Trojan التي تستخدم WS+TLS"""
    try:
        parsed = urllib.parse.urlparse(link)
        if parsed.scheme not in ("vless", "trojan"):
            return None
        query = urllib.parse.parse_qs(parsed.query)
        net_type = query.get("type", [""])[0]
        security = query.get("security", [""])[0]

        if net_type == "ws" and security == "tls" and ("host" in query or "sni" in query):
            userinfo = parsed.username or ""
            port = parsed.port or 443
            new_netloc = f"{userinfo}@{new_ip}:{port}" if userinfo else f"{new_ip}:{port}"
            return urllib.parse.urlunparse(parsed._replace(netloc=new_netloc))
    except Exception:
        pass
    return None


def parse_to_xray_outbound(link):
    """تحويل VLESS / Trojan / VMess إلى Outbound صالح لنواة Xray"""
    try:
        if link.startswith("vmess://"):
            raw_b64 = link[8:].split("#")[0]
            raw_b64 += "=" * ((4 - len(raw_b64) % 4) % 4)
            data = json.loads(base64.b64decode(raw_b64).decode("utf-8", errors="ignore"))
            net = data.get("net", "tcp")
            tls = data.get("tls", "")
            sni = data.get("sni") or data.get("host") or data.get("add")
            stream = {"network": net, "security": "tls" if tls == "tls" else "none"}
            if net == "ws":
                stream["wsSettings"] = {
                    "path": data.get("path", "/"),
                    "headers": {"Host": data.get("host", sni)},
                }
            if tls == "tls":
                stream["tlsSettings"] = {"serverName": sni, "allowInsecure": True}
            return {
                "protocol": "vmess",
                "settings": {
                    "vnext": [{
                        "address": data["add"],
                        "port": int(data["port"]),
                        "users": [{"id": data["id"], "alterId": int(data.get("aid", 0)), "security": "auto"}],
                    }]
                },
                "streamSettings": stream,
            }

        parsed = urllib.parse.urlparse(link)
        query = urllib.parse.parse_qs(parsed.query)
        net = query.get("type", ["tcp"])[0]
        security = query.get("security", ["none"])[0]
        host_hdr = query.get("host", [parsed.hostname])[0]
        sni = query.get("sni", [host_hdr])[0]
        path = query.get("path", ["/"])[0]

        stream = {"network": net, "security": security}
        if net == "ws":
            stream["wsSettings"] = {"path": path, "headers": {"Host": host_hdr}}
        elif net == "grpc":
            stream["grpcSettings"] = {"serviceName": query.get("serviceName", [""])[0]}

        if security == "tls":
            stream["tlsSettings"] = {"serverName": sni, "allowInsecure": True}
        elif security == "reality":
            stream["realitySettings"] = {
                "serverName": sni,
                "fingerprint": query.get("fp", ["chrome"])[0],
                "publicKey": query.get("pbk", [""])[0],
                "shortId": query.get("sid", [""])[0],
            }

        if parsed.scheme == "vless":
            return {
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": parsed.hostname,
                        "port": parsed.port or 443,
                        "users": [{"id": parsed.username, "encryption": "none"}],
                    }]
                },
                "streamSettings": stream,
            }

        if parsed.scheme == "trojan":
            return {
                "protocol": "trojan",
                "settings": {
                    "servers": [{
                        "address": parsed.hostname,
                        "port": parsed.port or 443,
                        "password": parsed.username,
                    }]
                },
                "streamSettings": stream,
            }
    except Exception:
        return None
    return None


async def test_real_connection(link, local_port, semaphore):
    async with semaphore:
        outbound = parse_to_xray_outbound(link)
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
            await asyncio.sleep(1.3)  # مهلة كافية لاستقرار عملية Xray
            proxy_url = f"http://127.0.0.1:{local_port}"
            start = time.perf_counter()

            async with aiohttp.ClientSession() as session:
                async with session.get(
                    "http://cp.cloudflare.com/generate_204",
                    proxy=proxy_url,
                    timeout=aiohttp.ClientTimeout(total=7),
                ) as resp:
                    if resp.status in (200, 204):
                        ping = int((time.perf_counter() - start) * 1000)
                        return {"config": link, "ping": ping}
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
                            if line.startswith(("vless://", "trojan://", "vmess://")):
                                links.add(line)
            except Exception:
                continue
    return list(links)


async def send_telegram_arabic(text):
    url = f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage"
    # لوحة أزرار عربية تفاعلية (تعمل عبر Webhook)
    keyboard = {
        "inline_keyboard": [
            [
                {"text": "🔄 فحص وتحديث الروابط الآن", "callback_data": "run_scan"},
                {"text": "🌐 فحص مع تغيير IP", "callback_data": "run_scan_ip"},
            ],
            [
                {"text": "📊 حالة التشغيل", "callback_data": "check_status"}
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
        await send_telegram_arabic("⚠️ تعذر جلب الروابط من المصادر حالياً.")
        return

    # مزج الروابط الأصلية مع نسخ معدلة بـ IPs نظيفة
    candidates = []
    for idx, link in enumerate(raw_links[:100]):
        candidates.append(link)
        modified = replace_ip_in_link(link, CLEAN_IPS[idx % len(CLEAN_IPS)])
        if modified and modified != link:
            candidates.append(modified)

    semaphore = asyncio.Semaphore(20)
    tasks = [
        test_real_connection(cfg, 21000 + i, semaphore)
        for i, cfg in enumerate(candidates[:160])
    ]

    results = await asyncio.gather(*tasks)
    valid = [r for r in results if r is not None]
    valid.sort(key=lambda x: x["ping"])

    if not valid:
        await send_telegram_arabic("⚠️ لم ينجح أي رابط في الفحص الحقيقي هذه المرة. اضغط الزر أدناه لإعادة المحاولة.")
        return

    top = valid[:7]
    msg = [f"✅ <b>أسرع {len(top)} روابط شغالة ومفحوصة فعلياً:</b>\n"]
    for i, item in enumerate(top, 1):
        # وضع اسم عربي مختصر في نهاية الرابط
        base_link = item["config"].split("#")[0]
        labeled_link = f"{base_link}#السيرفر_{i}_{item['ping']}ms"
        msg.append(f"{i}. السرعة: <b>{item['ping']} ms</b>\n<code>{labeled_link}</code>\n")

    await send_telegram_arabic("\n".join(msg))


if __name__ == "__main__":
    asyncio.run(main())
