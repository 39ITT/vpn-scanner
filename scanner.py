import os
import json
import time
import random
import base64
import asyncio
import ipaddress
import subprocess
import urllib.parse
import aiohttp

BOT_TOKEN = os.environ["BOT_TOKEN"]
ADMIN_ID = os.environ["ADMIN_ID"]
SCAN_MODE = os.environ.get("SCAN_MODE", "normal")
CUSTOM_IP = os.environ.get("CUSTOM_IP", "").strip()

# نطاقات Cloudflare النظيفة والمناسبة لشبكات العراق (زين، أودي، آسياسيل)
CF_CIDR_RANGES = [
    "104.16.0.0/16",
    "104.17.0.0/16",
    "104.18.0.0/16",
    "104.19.0.0/16",
    "104.21.0.0/16",
    "104.26.0.0/20",
    "172.64.0.0/16",
    "172.67.0.0/16",
    "162.159.128.0/17",
]

# قائمة مصادر ضخمة ومحدثة باستمرار (تشمل روابط مباشرة واشتراكات Base64)
CONFIG_SOURCES = [
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub1.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub2.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub3.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub4.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub5.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Splitted-By-Protocol/vless.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Splitted-By-Protocol/trojan.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Splitted-By-Protocol/vmess.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/vless.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/trojan.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/vmess.txt",
    "https://raw.githubusercontent.com/yebekhe/TelegramV2rayCollector/main/sub/normal/vless",
    "https://raw.githubusercontent.com/yebekhe/TelegramV2rayCollector/main/sub/normal/trojan",
    "https://raw.githubusercontent.com/yebekhe/TelegramV2rayCollector/main/sub/normal/vmess",
    "https://raw.githubusercontent.com/yebekhe/TelegramV2rayCollector/main/sub/normal/reality",
    "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list_raw.txt",
    "https://raw.githubusercontent.com/ts-sf/fly/main/v2",
    "https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/protocols/vless",
    "https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/protocols/trojan",
    "https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/protocols/reality",
    "https://raw.githubusercontent.com/MrPooyaX/VpnsFucking/main/Shenzo.txt",
    "https://raw.githubusercontent.com/MrPooyaX/SansorchiVPN/main/Submitted.txt",
    "https://raw.githubusercontent.com/mfuu/v2ray/master/v2ray",
    "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt",
]


def generate_random_cf_ips(count=40):
    """توليد عناوين IP نظيفة وعشوائية من نطاقات Cloudflare"""
    ips = set()
    if CUSTOM_IP:
        ips.add(CUSTOM_IP)
    while len(ips) < count:
        cidr = random.choice(CF_CIDR_RANGES)
        net = ipaddress.ip_network(cidr)
        rand_int = random.randint(1, net.num_addresses - 2)
        ips.add(str(net.network_address + rand_int))
    return list(ips)


def replace_ip_in_link(link, new_ip):
    """استبدال الـ IP في روابط VLESS و Trojan و VMess التي تعمل خلف CDN"""
    try:
        if link.startswith("vmess://"):
            raw_b64 = link[8:].split("#")[0]
            raw_b64 += "=" * ((4 - len(raw_b64) % 4) % 4)
            data = json.loads(base64.b64decode(raw_b64).decode("utf-8", errors="ignore"))
            if data.get("net") in ("ws", "grpc", "httpupgrade") and (data.get("host") or data.get("sni")):
                if not data.get("host"):
                    data["host"] = data["add"]
                data["add"] = new_ip
                encoded = base64.b64encode(json.dumps(data).encode("utf-8")).decode("utf-8")
                return f"vmess://{encoded}"
            return None

        parsed = urllib.parse.urlparse(link)
        if parsed.scheme not in ("vless", "trojan"):
            return None
        query = urllib.parse.parse_qs(parsed.query)
        net_type = query.get("type", [""])[0]
        security = query.get("security", [""])[0]

        if net_type in ("ws", "grpc", "httpupgrade") and security == "tls":
            if "host" not in query and "sni" not in query:
                query["host"] = [parsed.hostname]
                query["sni"] = [parsed.hostname]
            userinfo = parsed.username or ""
            port = parsed.port or 443
            new_netloc = f"{userinfo}@{new_ip}:{port}" if userinfo else f"{new_ip}:{port}"
            new_query = urllib.parse.urlencode(query, doseq=True)
            return urllib.parse.urlunparse(parsed._replace(netloc=new_netloc, query=new_query))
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
            elif net == "grpc":
                stream["grpcSettings"] = {"serviceName": data.get("path", "")}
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
        elif net == "httpupgrade":
            stream["httpupgradeSettings"] = {"path": path, "host": host_hdr}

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
            user_obj = {"id": parsed.username, "encryption": "none"}
            flow = query.get("flow", [""])[0]
            if flow:
                user_obj["flow"] = flow
            return {
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": parsed.hostname,
                        "port": parsed.port or 443,
                        "users": [user_obj],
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
    """فحص حقيقي بتمرير طلب HTTPS كامل عبر Xray"""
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
            await asyncio.sleep(1.0)
            proxy_url = f"http://127.0.0.1:{local_port}"
            start = time.perf_counter()

            async with aiohttp.ClientSession() as session:
                async with session.get(
                    "https://www.gstatic.com/generate_204",
                    proxy=proxy_url,
                    timeout=aiohttp.ClientTimeout(total=6),
                ) as resp:
                    if resp.status in (200, 204):
                        ping = int((time.perf_counter() - start) * 1000)
                        if ping < 2500:  # استبعاد الروابط البطيئة جداً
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


def decode_subscription_content(text):
    """فك تشفير اشتراكات Base64 تلقائياً إن وجدت"""
    lines = []
    stripped = text.strip()
    if "://" not in stripped[:50]:
        try:
            padded = stripped + "=" * ((4 - len(stripped) % 4) % 4)
            decoded = base64.b64decode(padded).decode("utf-8", errors="ignore")
            if "://" in decoded:
                text = decoded
        except Exception:
            pass

    for line in text.splitlines():
        line = line.strip()
        if line.startswith(("vless://", "trojan://", "vmess://")):
            lines.append(line)
    return lines


async def fetch_all_sources():
    links = set()
    async with aiohttp.ClientSession() as session:
        tasks = [session.get(url, timeout=12) for url in CONFIG_SOURCES]
        responses = await asyncio.gather(*tasks, return_exceptions=True)
        for resp in responses:
            if isinstance(resp, aiohttp.ClientResponse) and resp.status == 200:
                try:
                    text = await resp.text()
                    for link in decode_subscription_content(text):
                        links.add(link)
                except Exception:
                    pass
    return list(links)


async def send_telegram_arabic(text):
    url = f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage"
    keyboard = {
        "inline_keyboard": [
            [
                {"text": "🚀 فحص شامل (جميع البروتوكولات)", "callback_data": "run_scan"},
                {"text": "🛡️ تبديل IP عشوائي (Cloudflare)", "callback_data": "run_scan_ip"},
            ],
            [
                {"text": "⚡ فحص Reality فقط", "callback_data": "run_reality"},
                {"text": "📊 حالة البوت", "callback_data": "check_status"},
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

    random.shuffle(raw_links)
    cf_ips = generate_random_cf_ips(50)
    candidates = []

    if SCAN_MODE == "reality":
        candidates = [l for l in raw_links if "security=reality" in l][:200]
    elif SCAN_MODE in ("clean_ip", "custom_ip"):
        target_ips = [CUSTOM_IP] if (SCAN_MODE == "custom_ip" and CUSTOM_IP) else cf_ips
        for idx, link in enumerate(raw_links):
            modified = replace_ip_in_link(link, target_ips[idx % len(target_ips)])
            if modified:
                candidates.append(modified)
            if len(candidates) >= 220:
                break
    else:
        for idx, link in enumerate(raw_links[:140]):
            candidates.append(link)
            modified = replace_ip_in_link(link, cf_ips[idx % len(cf_ips)])
            if modified and modified != link:
                candidates.append(modified)

    semaphore = asyncio.Semaphore(25)
    tasks = [
        test_real_connection(cfg, 21000 + i, semaphore)
        for i, cfg in enumerate(candidates[:220])
    ]

    results = await asyncio.gather(*tasks)
    valid = [r for r in results if r is not None]
    valid.sort(key=lambda x: x["ping"])

    if not valid:
        await send_telegram_arabic(
            f"⚠️ لم ينجح أي رابط في وضع (<b>{SCAN_MODE}</b>). جرب وضعاً آخر أو أرسل IP نظيفاً مباشرة للبوت."
        )
        return

    top = valid[:8]
    mode_label = f"IP مخصص ({CUSTOM_IP})" if CUSTOM_IP else SCAN_MODE
    msg = [f"✅ <b>أسرع {len(top)} روابط شغالة (الوضع: {mode_label}):</b>\n"]
    for i, item in enumerate(top, 1):
        base_link = item["config"].split("#")[0]
        labeled_link = f"{base_link}#IRQ_{i}_{item['ping']}ms"
        msg.append(f"{i}. التأخير الفعلي: <b>{item['ping']} ms</b>\n<code>{labeled_link}</code>\n")

    await send_telegram_arabic("\n".join(msg))


if __name__ == "__main__":
    asyncio.run(main())
