import os
import re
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

# منافذ HTTPS/TLS المعتمدة رسمياً في شبكة Cloudflare CDN
CF_TLS_PORTS = {443, 2053, 2083, 2087, 2096, 8443}

CF_CIDR_RANGES = [
    "104.26.0.0/20",
    "104.16.0.0/16",
    "104.17.0.0/16",
    "104.18.0.0/16",
    "104.21.0.0/16",
    "172.64.0.0/16",
    "172.67.0.0/16",
    "162.159.128.0/17",
]

CONFIG_SOURCES = [
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Splitted-By-Protocol/vless.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/vless.txt",
    "https://raw.githubusercontent.com/yebekhe/TelegramV2rayCollector/main/sub/normal/vless",
    "https://raw.githubusercontent.com/yebekhe/TelegramV2rayCollector/main/sub/normal/reality",
    "https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/protocols/vless",
    "https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/protocols/reality",
    "https://raw.githubusercontent.com/coldwater-10/V2Ray-Config-Collector/main/vless.txt",
    "https://raw.githubusercontent.com/MrMohebi/xray-proxy-grabber-telegram/master/collected-proxies/row-url/actives.txt",
    "https://raw.githubusercontent.com/NiREvil/vless/main/sub/SSTime",
    "https://raw.githubusercontent.com/Alvin9999/new-pac/master/v2ray/1/config.txt",
    "https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/ua/vless.txt",
    "https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/de/vless.txt",
    "https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/us/vless.txt",
    "https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/nl/vless.txt",
    "https://raw.githubusercontent.com/vxiaov/free_proxies/main/links.txt",
    "https://raw.githubusercontent.com/Leon406/SubCrawler/main/sub/share/vless",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub1.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub2.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub3.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub4.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub5.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub6.txt",
    "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list_raw.txt",
    "https://raw.githubusercontent.com/ts-sf/fly/main/v2",
    "https://raw.githubusercontent.com/mfuu/v2ray/master/v2ray",
    "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt",
    "https://raw.githubusercontent.com/aiboboxx/v2rayfree/main/v2",
    "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub",
    "https://raw.githubusercontent.com/AzadNetCH/Clash/main/AzadNet_iOS.txt",
    "https://raw.githubusercontent.com/freefq/free/master/v2",
    "https://raw.githubusercontent.com/vpei/Free-Node-Merge/main/o/node.txt",
]

DEBUG_ERRORS = []


def is_ip_address(host):
    return bool(re.match(r"^(\d{1,3}\.){3}\d{1,3}$", host or ""))


def generate_random_cf_ips(count=60):
    ips = ["104.26.1.111", "104.26.0.111", "172.67.106.26", "104.18.32.47"]
    if CUSTOM_IP and CUSTOM_IP not in ips:
        ips.insert(0, CUSTOM_IP)
    while len(ips) < count:
        cidr = random.choice(CF_CIDR_RANGES)
        net = ipaddress.ip_network(cidr)
        rand_int = random.randint(1, net.num_addresses - 2)
        candidate = str(net.network_address + rand_int)
        if candidate not in ips:
            ips.append(candidate)
    return ips


def replace_ip_in_vless(link, new_ip):
    """استبدال ذكي للـ IP: يقبل فقط الروابط التي تملك Domain حقيقي ومنفذ Cloudflare مدعوم"""
    try:
        parsed = urllib.parse.urlparse(link)
        if parsed.scheme != "vless":
            return None

        port = parsed.port or 443
        if port not in CF_TLS_PORTS:
            return None

        query = urllib.parse.parse_qs(parsed.query)
        net_type = (query.get("type", [""])[0]).lower()
        security = (query.get("security", [""])[0]).lower()

        if net_type not in ("ws", "grpc", "httpupgrade") or security != "tls":
            return None

        # استخراج الدومين الحقيقي (Host أو SNI أو العنوان الأصلي إذا لم يكن IP)
        host_val = urllib.parse.unquote(query.get("host", [""])[0]).strip()
        sni_val = urllib.parse.unquote(query.get("sni", [""])[0]).strip()
        orig_host = parsed.hostname or ""

        domain = host_val or sni_val or (orig_host if not is_ip_address(orig_host) else "")
        if not domain or is_ip_address(domain) or "." not in domain:
            return None

        query["host"] = [domain]
        query["sni"] = [domain]

        userinfo = parsed.username or ""
        new_netloc = f"{userinfo}@{new_ip}:{port}" if userinfo else f"{new_ip}:{port}"
        new_query = urllib.parse.urlencode(query, doseq=True)
        return urllib.parse.urlunparse(parsed._replace(netloc=new_netloc, query=new_query))
    except Exception:
        pass
    return None


def build_stream_settings(net, security, host_hdr, sni, path, service_name="", fp="chrome", pbk="", sid=""):
    if net not in ("tcp", "raw", "ws", "grpc", "httpupgrade"):
        return None
    if net == "raw":
        net = "tcp"

    stream = {"network": net}
    if net == "ws":
        ws_cfg = {"path": path or "/"}
        if host_hdr:
            ws_cfg["host"] = host_hdr
        stream["wsSettings"] = ws_cfg
    elif net == "grpc":
        stream["grpcSettings"] = {"serviceName": service_name or ""}
    elif net == "httpupgrade":
        hu_cfg = {"path": path or "/"}
        if host_hdr:
            hu_cfg["host"] = host_hdr
        stream["httpupgradeSettings"] = hu_cfg

    if security == "tls":
        stream["security"] = "tls"
        # متوافق مع Xray v26 (تمت إزالة allowInsecure نهائياً)
        stream["tlsSettings"] = {"serverName": sni or host_hdr}
    elif security == "reality":
        if not pbk:
            return None
        stream["security"] = "reality"
        stream["realitySettings"] = {
            "serverName": sni or host_hdr,
            "fingerprint": fp or "chrome",
            "publicKey": pbk,
            "shortId": sid or "",
        }
    return stream


def parse_vless_to_outbound(link):
    try:
        parsed = urllib.parse.urlparse(link)
        if parsed.scheme != "vless" or not parsed.hostname or not parsed.username:
            return None

        query = urllib.parse.parse_qs(parsed.query)
        net = (query.get("type", ["tcp"])[0] or "tcp").lower()
        security = (query.get("security", ["none"])[0] or "none").lower()
        host_hdr = urllib.parse.unquote(query.get("host", [parsed.hostname])[0])
        sni = urllib.parse.unquote(query.get("sni", [host_hdr])[0])
        path = urllib.parse.unquote(query.get("path", ["/"])[0]) or "/"
        service_name = urllib.parse.unquote(query.get("serviceName", [""])[0])
        fp = query.get("fp", ["chrome"])[0]
        pbk = query.get("pbk", [""])[0]
        sid = query.get("sid", [""])[0]

        stream = build_stream_settings(net, security, host_hdr, sni, path, service_name, fp, pbk, sid)
        if not stream:
            return None

        user_obj = {"id": parsed.username, "encryption": "none"}
        flow = query.get("flow", [""])[0]
        if flow:
            user_obj["flow"] = flow

        return {
            "tag": "proxy",
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": parsed.hostname,
                    "port": int(parsed.port or 443),
                    "users": [user_obj],
                }]
            },
            "streamSettings": stream,
        }
    except Exception:
        return None


async def test_real_connection(link, local_port, semaphore):
    async with semaphore:
        outbound = parse_vless_to_outbound(link)
        if not outbound:
            return None

        config_path = f"/tmp/xray_{local_port}.json"
        xray_cfg = {
            "log": {"loglevel": "error"},
            "inbounds": [{
                "tag": "socks-in",
                "port": local_port,
                "listen": "127.0.0.1",
                "protocol": "socks",
                "settings": {"udp": False}
            }],
            "outbounds": [outbound],
        }

        with open(config_path, "w") as f:
            json.dump(xray_cfg, f)

        proc = await asyncio.create_subprocess_exec(
            "./xray", "run", "-config", config_path,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )

        try:
            await asyncio.sleep(1.1)
            if proc.returncode is not None:
                out, err = await proc.communicate()
                msg = (out + err).decode(errors="ignore").strip()
                lines = [l for l in msg.splitlines() if l.strip()]
                last_err = lines[-1] if lines else msg
                if len(DEBUG_ERRORS) < 2:
                    DEBUG_ERRORS.append(last_err[-180:])
                return None

            start = time.perf_counter()
            curl_proc = await asyncio.create_subprocess_exec(
                "curl", "-s", "-k", "-o", "/dev/null", "-w", "%{http_code}",
                "--socks5", f"127.0.0.1:{local_port}",
                "--max-time", "5",
                "http://cp.cloudflare.com/generate_204",
                stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )
            stdout, curl_err = await curl_proc.communicate()
            code = stdout.decode().strip()

            if code in ("200", "204"):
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


def decode_vless_only(text):
    lines = []
    stripped = text.strip()
    if "://" not in stripped[:60]:
        try:
            padded = stripped + "=" * ((4 - len(stripped) % 4) % 4)
            decoded = base64.b64decode(padded).decode("utf-8", errors="ignore")
            if "://" in decoded:
                text = decoded
        except Exception:
            pass

    for line in text.splitlines():
        line = line.strip()
        if line.startswith("vless://"):
            lines.append(line)
    return lines


async def fetch_all_sources():
    links = set()
    headers = {"User-Agent": "Mozilla/5.0"}
    async with aiohttp.ClientSession(headers=headers) as session:
        tasks = [session.get(url, timeout=15) for url in CONFIG_SOURCES]
        responses = await asyncio.gather(*tasks, return_exceptions=True)
        for resp in responses:
            if isinstance(resp, aiohttp.ClientResponse) and resp.status == 200:
                try:
                    text = await resp.text()
                    for link in decode_vless_only(text):
                        links.add(link)
                except Exception:
                    pass
    return list(links)


async def send_telegram_arabic(text):
    url = f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage"
    keyboard = {
        "inline_keyboard": [
            [
                {"text": "🚀 فحص VLESS شامل", "callback_data": "run_scan"},
                {"text": "🛡️ تبديل IP عشوائي", "callback_data": "run_scan_ip"},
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
    if not os.path.exists("./xray"):
        await send_telegram_arabic("❌ ملف <code>./xray</code> غير موجود!")
        return

    raw_links = await fetch_all_sources()
    if not raw_links:
        await send_telegram_arabic("⚠️ تعذر جلب روابط VLESS من المصادر حالياً.")
        return

    random.shuffle(raw_links)
    cf_ips = generate_random_cf_ips(60)
    candidates = []

    if SCAN_MODE == "reality":
        candidates = [l for l in raw_links if "security=reality" in l][:220]
    elif SCAN_MODE in ("clean_ip", "custom_ip"):
        target_ips = [CUSTOM_IP] if (SCAN_MODE == "custom_ip" and CUSTOM_IP) else cf_ips
        for idx, link in enumerate(raw_links):
            modified = replace_ip_in_vless(link, target_ips[idx % len(target_ips)])
            if modified:
                candidates.append(modified)
            if len(candidates) >= 300:
                break
    else:
        for idx, link in enumerate(raw_links[:140]):
            candidates.append(link)
            modified = replace_ip_in_vless(link, cf_ips[idx % len(cf_ips)])
            if modified and modified != link:
                candidates.append(modified)

    semaphore = asyncio.Semaphore(12)
    tasks = [
        test_real_connection(cfg, 21000 + i, semaphore)
        for i, cfg in enumerate(candidates[:300])
    ]

    results = await asyncio.gather(*tasks)
    valid = [r for r in results if r is not None]
    valid.sort(key=lambda x: x["ping"])

    if not valid:
        err_info = "\n".join(DEBUG_ERRORS) if DEBUG_ERRORS else "لا توجد أخطاء برمجية؛ جميع السيرفرات المفحوصة لم تستجب."
        await send_telegram_arabic(
            f"⚠️ تم جمع <b>{len(raw_links)}</b> رابط VLESS وفحص <b>{len(candidates[:300])}</b> منها في وضع (<b>{SCAN_MODE}</b>) دون نجاح أي اتصال.\n\n<b>التشخيص:</b>\n<code>{err_info}</code>"
        )
        return

    top = valid[:8]
    mode_label = f"IP مخصص ({CUSTOM_IP})" if CUSTOM_IP else SCAN_MODE
    msg = [f"✅ <b>أسرع {len(top)} روابط VLESS شغالة من أصل {len(raw_links)} (الوضع: {mode_label}):</b>\n"]
    for i, item in enumerate(top, 1):
        base_link = item["config"].split("#")[0]
        labeled_link = f"{base_link}#VLESS_{i}_{item['ping']}ms"
        msg.append(f"{i}. السرعة: <b>{item['ping']} ms</b>\n<code>{labeled_link}</code>\n")

    await send_telegram_arabic("\n".join(msg))


if __name__ == "__main__":
    asyncio.run(main())
