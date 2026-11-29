import os
import re
import json
import time
import random
import base64
import asyncio
import subprocess
import urllib.parse
import aiohttp

BOT_TOKEN = os.environ["BOT_TOKEN"]
ADMIN_ID = os.environ["ADMIN_ID"]
SCAN_MODE = os.environ.get("SCAN_MODE", "normal")
CUSTOM_IP = os.environ.get("CUSTOM_IP", "").strip()

CF_TLS_PORTS = {443, 2053, 2083, 2087, 2096, 8443}

OODI_CLEAN_IPS = [
    "188.114.98.0",
    "104.21.91.49",
    "104.26.1.111",
    "104.18.27.180",
]

# الروابط الأساسية لثغرات أودي (تيليجرام، تويتر، ويز، سناب شات)
OODI_EXPLOIT_SEEDS = [
    "vless://1b9b157b-0e8d-4694-a247-d66fdcd5e0e2@45.137.43.95:443?allowInsecure=1&encryption=none&fp=chrome&host=web.telegram.org&path=%2Ft.me%2FHMH_75&security=tls&sni=web.telegram.org&type=ws#Oodi_TG_Main",
    "trojan://0ab6c98dae3b48e8b9c4a776b6c9c19a@208.69.78.19:443?allowInsecure=1&security=tls&sni=help.twitter.com&type=tcp#Oodi_X_Main",
    "vless://7d74eae4-8a06-4306-a923-ad686f30bf26@57.129.41.216:80?encryption=none&host=cres.waze.com&path=%2Fvless%2F&security=none&type=ws#Oodi_Waze_Main",
    "vless://1b9b157b-0e8d-4694-a247-d66fdcd5e0e2@45.137.43.95:443?allowInsecure=1&encryption=none&fp=chrome&host=www.snapchat.com&path=%2Ft.me%2FHMH_75&security=tls&sni=www.snapchat.com&type=ws#Oodi_Snap_Main",
]

EXPLOIT_DOMAINS = [
    ("TG", "web.telegram.org"),
    ("X", "help.twitter.com"),
    ("Waze", "cres.waze.com"),
    ("Snap", "www.snapchat.com"),
]

CONFIG_SOURCES = [
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/v2ray-base64.txt",
    "https://raw.githubusercontent.com/mehdirzfx/v2ray-sub/main/sub/vless.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Splitted-By-Protocol/vless.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/vless.txt",
    "https://raw.githubusercontent.com/yebekhe/TelegramV2rayCollector/main/sub/normal/vless",
    "https://raw.githubusercontent.com/yebekhe/TelegramV2rayCollector/main/sub/normal/reality",
    "https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/protocols/vless",
    "https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/protocols/reality",
    "https://raw.githubusercontent.com/coldwater-10/V2Ray-Config-Collector/main/vless.txt",
    "https://raw.githubusercontent.com/MrMohebi/xray-proxy-grabber-telegram/master/collected-proxies/row-url/actives.txt",
    "https://raw.githubusercontent.com/NiREvil/vless/main/sub/SSTime",
    "https://raw.githubusercontent.com/Leon406/SubCrawler/main/sub/share/vless",
    "https://raw.githubusercontent.com/zhuhaiuk/free-nodes/main/nodes.txt",
    "https://raw.githubusercontent.com/crashgfw/free-airport-nodes/main/sub.txt",
    "https://raw.githubusercontent.com/clashv2ray-hub/v2rayfree/main/v2ray",
    "https://raw.githubusercontent.com/shaoyouvip/free/main/v2ray",
    "https://raw.githubusercontent.com/Alvin9999/new-pac/master/v2ray/1/config.txt",
    "https://raw.githubusercontent.com/vxiaov/free_proxies/main/links.txt",
    "https://raw.githubusercontent.com/aiboboxx/v2rayfree/main/v2",
    "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub",
    "https://raw.githubusercontent.com/freefq/free/master/v2",
    "https://raw.githubusercontent.com/vpei/Free-Node-Merge/main/o/node.txt",
    "https://raw.githubusercontent.com/mfuu/v2ray/master/v2ray",
    "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt",
    "https://raw.githubusercontent.com/ts-sf/fly/main/v2",
    "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list_raw.txt",
    "https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/ua/vless.txt",
    "https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/de/vless.txt",
    "https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/us/vless.txt",
    "https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/nl/vless.txt",
    "https://raw.githubusercontent.com/AzadNetCH/Clash/main/AzadNet_iOS.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub1.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub2.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub3.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub4.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub5.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub6.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub7.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub8.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/LalatinaHub/Mineral/master/result/nodes",
    "https://raw.githubusercontent.com/ndsphonemy/proxy-sub/main/speed.txt",
    "https://raw.githubusercontent.com/tbbatbb/Proxy/master/dist/v2ray.config.txt",
    "https://raw.githubusercontent.com/w1770946466/Auto_proxy/main/Long_term_subscription_num",
    "https://raw.githubusercontent.com/Ruk1ng001/freeSub/main/v2ray",
]


def is_ip_address(host):
    return bool(re.match(r"^(\d{1,3}\.){3}\d{1,3}$", host or ""))


def get_target_ips():
    if SCAN_MODE == "custom_ip" and CUSTOM_IP:
        return [CUSTOM_IP]
    ips = list(OODI_CLEAN_IPS)
    if CUSTOM_IP and CUSTOM_IP not in ips:
        ips.insert(0, CUSTOM_IP)
    return ips


def extract_cf_candidate(link, new_ip):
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

        host_val = urllib.parse.unquote(query.get("host", [""])[0]).strip()
        sni_val = urllib.parse.unquote(query.get("sni", [""])[0]).strip()
        orig_host = parsed.hostname or ""

        domain = host_val or sni_val or (orig_host if not is_ip_address(orig_host) else "")
        if not domain or is_ip_address(domain) or "." not in domain:
            return None

        query["host"] = [domain]
        query["sni"] = [domain]
        if net_type == "grpc" and "alpn" not in query:
            query["alpn"] = ["h2"]

        userinfo = parsed.username or ""
        new_netloc = f"{userinfo}@{new_ip}:{port}" if userinfo else f"{new_ip}:{port}"
        new_query = urllib.parse.urlencode(query, doseq=True)
        modified_link = urllib.parse.urlunparse(parsed._replace(netloc=new_netloc, query=new_query))
        return (modified_link, domain.lower(), net_type)
    except Exception:
        return None


def inject_oodi_exploit(link, tag_label, target_domain):
    try:
        parsed = urllib.parse.urlparse(link)
        if parsed.scheme not in ("vless", "trojan") or not parsed.hostname or not parsed.username:
            return None

        if parsed.hostname.startswith(("104.", "172.64.", "172.67.", "188.114.", "162.159.")):
            return None

        query = urllib.parse.parse_qs(parsed.query)
        net_type = (query.get("type", ["tcp"])[0] or "tcp").lower()
        default_sec = "tls" if parsed.scheme == "trojan" else "none"
        security = (query.get("security", [default_sec])[0] or default_sec).lower()

        if int(parsed.port or 443) == 80 and net_type == "ws" and security == "none":
            query["host"] = [target_domain]
            new_query = urllib.parse.urlencode(query, doseq=True)
            mod = urllib.parse.urlunparse(parsed._replace(query=new_query))
            return f"{mod.split('#')[0]}#Oodi_{tag_label}"

        if security == "tls":
            query["sni"] = [target_domain]
            query["allowInsecure"] = ["1"]
            if net_type == "ws":
                query["host"] = [target_domain]
            if parsed.scheme == "vless" and "fp" not in query:
                query["fp"] = ["chrome"]
            new_query = urllib.parse.urlencode(query, doseq=True)
            mod = urllib.parse.urlunparse(parsed._replace(query=new_query))
            return f"{mod.split('#')[0]}#Oodi_{tag_label}"
    except Exception:
        pass
    return None


def build_stream_settings(net, security, host_hdr, sni, path, service_name="", fp="chrome", pbk="", sid="", alpn=None, allow_insecure=False):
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
        tls_cfg = {
            "serverName": sni or host_hdr,
            "allowInsecure": bool(allow_insecure),
        }
        if alpn:
            tls_cfg["alpn"] = alpn
        stream["security"] = "tls"
        stream["tlsSettings"] = tls_cfg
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


def parse_proxy_to_outbound(link):
    try:
        parsed = urllib.parse.urlparse(link)
        scheme = parsed.scheme.lower()
        if scheme not in ("vless", "trojan") or not parsed.hostname or not parsed.username:
            return None

        query = urllib.parse.parse_qs(parsed.query)
        net = (query.get("type", ["tcp"])[0] or "tcp").lower()
        default_sec = "tls" if scheme == "trojan" else "none"
        security = (query.get("security", [default_sec])[0] or default_sec).lower()
        host_hdr = urllib.parse.unquote(query.get("host", [parsed.hostname])[0])
        sni = urllib.parse.unquote(query.get("sni", [host_hdr])[0])
        path = urllib.parse.unquote(query.get("path", ["/"])[0]) or "/"
        service_name = urllib.parse.unquote(query.get("serviceName", [""])[0])
        fp = query.get("fp", ["chrome"])[0]
        pbk = query.get("pbk", [""])[0]
        sid = query.get("sid", [""])[0]
        allow_insecure = query.get("allowInsecure", ["0"])[0] in ("1", "true", "True")
        alpn_raw = query.get("alpn", [""])[0]
        alpn = [a.strip() for a in urllib.parse.unquote(alpn_raw).split(",") if a.strip()] if alpn_raw else None

        stream = build_stream_settings(
            net, security, host_hdr, sni, path, service_name, fp, pbk, sid, alpn, allow_insecure
        )
        if not stream:
            return None

        port = int(parsed.port or 443)
        if scheme == "vless":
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
                        "port": port,
                        "users": [user_obj],
                    }]
                },
                "streamSettings": stream,
            }
        else:
            return {
                "tag": "proxy",
                "protocol": "trojan",
                "settings": {
                    "servers": [{
                        "address": parsed.hostname,
                        "port": port,
                        "password": parsed.username,
                    }]
                },
                "streamSettings": stream,
            }
    except Exception:
        return None


async def test_ping_only(link, local_port, semaphore):
    async with semaphore:
        outbound = parse_proxy_to_outbound(link)
        if not outbound:
            return None

        config_path = f"/tmp/xray_p_{local_port}.json"
        xray_cfg = {
            "log": {"loglevel": "none"},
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
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )

        try:
            await asyncio.sleep(0.9)
            if proc.returncode is not None:
                return None

            start = time.perf_counter()
            curl_proc = await asyncio.create_subprocess_exec(
                "curl", "-s", "-k", "-o", "/dev/null", "-w", "%{http_code}",
                "--socks5", f"127.0.0.1:{local_port}",
                "--max-time", "4",
                "http://cp.cloudflare.com/generate_204",
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
            )
            stdout, _ = await curl_proc.communicate()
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


async def test_download_speed(item, local_port, semaphore):
    async with semaphore:
        link = item["config"]
        outbound = parse_proxy_to_outbound(link)
        if not outbound:
            return None

        config_path = f"/tmp/xray_dl_{local_port}.json"
        xray_cfg = {
            "log": {"loglevel": "none"},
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
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )

        try:
            await asyncio.sleep(1.0)
            if proc.returncode is not None:
                return None

            curl_proc = await asyncio.create_subprocess_exec(
                "curl", "-s", "-k", "-o", "/dev/null",
                "-w", "%{http_code}:%{speed_download}",
                "--socks5", f"127.0.0.1:{local_port}",
                "--max-time", "8",
                "https://speed.cloudflare.com/__down?bytes=2000000",
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
            )
            stdout, _ = await curl_proc.communicate()
            output = stdout.decode().strip()

            if ":" in output:
                code, speed_str = output.split(":", 1)
                speed_bps = float(speed_str)
                speed_mbps = round((speed_bps * 8) / 1_000_000, 2)
                if code == "200" and speed_mbps > 0.1:
                    item["speed_mbps"] = speed_mbps
                    return item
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

        item["speed_mbps"] = 0.0
        return item


def decode_links_only(text):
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
        if line.startswith(("vless://", "trojan://")):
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
                    for link in decode_links_only(text):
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
                {"text": "🎯 فحص IPs أودي (4 فقط)", "callback_data": "run_scan_ip"},
            ],
            [
                {"text": "✈️ ثغرات أودي (TG/X/Waze/Snap)", "callback_data": "run_tg"},
                {"text": "⚡ فحص Reality فقط", "callback_data": "run_reality"},
            ],
            [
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
        if SCAN_MODE == "tg_exploit":
            fallback_msg = ["⚠️ <b>تعذر جلب المصادر، إليك روابط ثغرات أودي الأساسية:</b>\n"]
            for seed in OODI_EXPLOIT_SEEDS:
                fallback_msg.append(f"<code>{seed}</code>\n")
            await send_telegram_arabic("\n".join(fallback_msg))
        else:
            await send_telegram_arabic("⚠️ تعذر جلب روابط VLESS من المصادر حالياً.")
        return

    random.shuffle(raw_links)
    target_ips = get_target_ips()
    candidates = []

    if SCAN_MODE == "tg_exploit":
        candidates.extend(OODI_EXPLOIT_SEEDS)
        for idx, link in enumerate(raw_links):
            tag_label, dom = EXPLOIT_DOMAINS[idx % len(EXPLOIT_DOMAINS)]
            mod = inject_oodi_exploit(link, tag_label, dom)
            if mod:
                candidates.append(mod)
            if len(candidates) >= 360:
                break
    elif SCAN_MODE == "reality":
        candidates = [l for l in raw_links if l.startswith("vless://") and "security=reality" in l][:350]
    elif SCAN_MODE in ("clean_ip", "custom_ip"):
        seen_domains = {}
        grpc_list = []
        ws_list = []
        other_list = []

        for idx, link in enumerate(raw_links):
            chosen_ip = target_ips[idx % len(target_ips)]
            res = extract_cf_candidate(link, chosen_ip)
            if res:
                mod_link, domain, net_type = res
                if seen_domains.get(domain, 0) < 2:
                    seen_domains[domain] = seen_domains.get(domain, 0) + 1
                    if net_type == "grpc":
                        grpc_list.append(mod_link)
                    elif net_type == "ws":
                        ws_list.append(mod_link)
                    else:
                        other_list.append(mod_link)

        interleaved = []
        max_len = max(len(grpc_list), len(ws_list))
        for i in range(max_len):
            if i < len(grpc_list):
                interleaved.append(grpc_list[i])
            if i < len(ws_list):
                interleaved.append(ws_list[i])

        candidates = (interleaved + other_list)[:550]
    else:
        for idx, link in enumerate(raw_links[:220]):
            candidates.append(link)
            res = extract_cf_candidate(link, target_ips[idx % len(target_ips)])
            if res and res[0] != link:
                candidates.append(res[0])
        candidates = candidates[:450]

    ping_sem = asyncio.Semaphore(22)
    ping_tasks = [
        test_ping_only(cfg, 21000 + i, ping_sem)
        for i, cfg in enumerate(candidates)
    ]
    ping_results = await asyncio.gather(*ping_tasks)
    alive_links = [r for r in ping_results if r is not None]

    if not alive_links:
        if SCAN_MODE == "tg_exploit":
            fallback_msg = ["⚠️ <b>لم ينجح الفحص السحابي، إليك روابط ثغرات أودي الأساسية للتجربة المباشرة:</b>\n"]
            for seed in OODI_EXPLOIT_SEEDS:
                fallback_msg.append(f"<code>{seed}</code>\n")
            await send_telegram_arabic("\n".join(fallback_msg))
        else:
            await send_telegram_arabic(
                f"⚠️ تم جمع <b>{len(raw_links)}</b> رابط وفحص <b>{len(candidates)}</b> منها في وضع (<b>{SCAN_MODE}</b>) دون نجاح أي اتصال."
            )
        return

    alive_links.sort(key=lambda x: x["ping"])
    shortlist = alive_links[:20]

    dl_sem = asyncio.Semaphore(4)
    dl_tasks = [
        test_download_speed(item, 23000 + i, dl_sem)
        for i, item in enumerate(shortlist)
    ]
    tested_links = [r for r in await asyncio.gather(*dl_tasks) if r is not None]

    tested_links.sort(key=lambda x: (-x.get("speed_mbps", 0.0), x["ping"]))

    top = tested_links[:5]
    if SCAN_MODE == "tg_exploit":
        mode_label = "ثغرات أودي (TG / X / Waze / Snap)"
        prefix = "OodiEx"
    elif CUSTOM_IP:
        mode_label = f"IP مخصص ({CUSTOM_IP})"
        prefix = "Oodi"
    elif SCAN_MODE == "clean_ip":
        mode_label = "IPs أودي الأربعة"
        prefix = "Oodi"
    else:
        mode_label = SCAN_MODE
        prefix = "Oodi"

    msg = [f"✅ <b>أسرع {len(top)} روابط ({mode_label}):</b>\n"]
    for i, item in enumerate(top, 1):
        base_link = item["config"].split("#")[0]
        dl_speed = item.get("speed_mbps", 0.0)
        labeled_link = f"{base_link}#{prefix}_{i}_{dl_speed}Mbps_{item['ping']}ms"
        msg.append(f"<code>{labeled_link}</code>\n")

    await send_telegram_arabic("\n".join(msg))


if __name__ == "__main__":
    asyncio.run(main())
