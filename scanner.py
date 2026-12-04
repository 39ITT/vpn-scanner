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
SCAN_MODE = (os.environ.get("SCAN_MODE") or "clean_ip").strip()
CUSTOM_IP = (os.environ.get("CUSTOM_IP") or "").strip()

CF_TLS_PORTS = {443, 2053, 2083, 2087, 2096, 8443}

OODI_CLEAN_IPS = [
    ("IP1", "188.114.98.0"),
    ("IP2", "104.21.91.49"),
    ("IP3", "104.26.1.111"),
    ("IP4", "104.18.27.180"),
]

TARGET_FRONT_DOMAINS = [
    ("Twitter", "twitter.com"),
    ("Baly", "adjust-api.food.baly.iq"),
    ("TikTok", "tiktok.edns.space"),
]

CONFIG_SOURCES = [
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/configs_base64.txt",
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/top100.txt",
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/super-sub.txt",
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/all_sub.txt",
    "https://raw.githubusercontent.com/Alirewa/V2ray-Configs/main/config.txt",
    "https://raw.githubusercontent.com/Alirewa/V2ray-Configs/main/sub1.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/v2ray-base64.txt",
    "https://raw.githubusercontent.com/vlesscollector/vlesscollector/main/vless_configs.txt",
    "https://raw.githubusercontent.com/MahanKenway/Freedom-V2Ray/main/configs/vless.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Splitted-By-Protocol/vless.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/vless.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt",
    "https://raw.githubusercontent.com/yebekhe/TelegramV2rayCollector/main/sub/normal/vless",
    "https://raw.githubusercontent.com/yebekhe/TelegramV2rayCollector/main/sub/normal/reality",
    "https://raw.githubusercontent.com/yebekhe/TelegramV2rayCollector/main/sub/base64/vless",
    "https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/protocols/vless",
    "https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/protocols/reality",
    "https://raw.githubusercontent.com/coldwater-10/V2Ray-Config-Collector/main/vless.txt",
    "https://raw.githubusercontent.com/NiREvil/vless/main/sub/SSTime",
    "https://raw.githubusercontent.com/Leon406/SubCrawler/main/sub/share/vless",
    "https://raw.githubusercontent.com/Leon406/SubCrawler/main/sub/share/all",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub1.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub2.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub3.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub",
    "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list_raw.txt",
    "https://raw.githubusercontent.com/ALIILAPRO/v2rayNG-Config/main/sub.txt",
    "https://raw.githubusercontent.com/freefq/free/master/v2",
    "https://raw.githubusercontent.com/mfuu/v2ray/master/v2ray",
    "https://raw.githubusercontent.com/aiboboxx/v2rayfree/main/v2",
    "https://raw.githubusercontent.com/ZDYZ2/Free-V2ray-Config/main/vless.txt",
]


def is_ip_address(host):
    return bool(re.match(r"^(\d{1,3}\.){3}\d{1,3}$", host or ""))


def is_valid_public_host(host):
    if not host:
        return False
    h = host.lower().strip()
    if len(h) > 120 or "@" in h or "/" in h or "?" in h:
        return False
    if h in ("127.0.0.1", "0.0.0.0", "localhost") or h.startswith("127.") or h.startswith("192.168.") or h.startswith("10."):
        return False
    return "." in h


def normalize_link_scheme(link):
    s = link.strip()
    if s.lower().startswith("vless://"):
        return "vless://" + s[8:]
    return s


def get_link_net_type(link):
    try:
        q = urllib.parse.parse_qs(urllib.parse.urlparse(link).query)
        return (q.get("type", ["ws"])[0] or "ws").lower()
    except Exception:
        return "ws"


def build_front_candidate(link, front_address):
    try:
        link = normalize_link_scheme(link)
        if not link.startswith("vless://"):
            return None
        parsed = urllib.parse.urlparse(link)
        if not parsed.username:
            return None

        port = int(parsed.port or 443)
        if port not in CF_TLS_PORTS:
            return None

        query = urllib.parse.parse_qs(parsed.query)
        net_type = (query.get("type", [""])[0]).lower()
        security = (query.get("security", [""])[0]).lower()

        if net_type not in ("xhttp", "ws", "grpc", "httpupgrade") or security != "tls":
            return None

        host_val = urllib.parse.unquote(query.get("host", [""])[0]).strip()
        sni_val = urllib.parse.unquote(query.get("sni", [""])[0]).strip()
        orig_host = parsed.hostname or ""

        real_server_domain = host_val or sni_val or (orig_host if not is_ip_address(orig_host) else "")
        if not real_server_domain or is_ip_address(real_server_domain) or not is_valid_public_host(real_server_domain):
            return None

        raw_path = urllib.parse.unquote(query.get("path", ["/"])[0] or "/")
        if not raw_path.startswith("/"):
            raw_path = "/" + raw_path

        query["host"] = [real_server_domain]
        query["sni"] = [real_server_domain]
        query["path"] = [raw_path]
        query["encryption"] = ["none"]
        if net_type == "grpc" and "alpn" not in query:
            query["alpn"] = ["h2"]

        new_netloc = f"{parsed.username}@{front_address}:{port}"
        new_query = urllib.parse.urlencode(query, doseq=True)
        return urllib.parse.urlunparse(parsed._replace(netloc=new_netloc, query=new_query, fragment=""))
    except Exception:
        return None


def build_stream_settings(net, security, host_hdr, sni, path, service_name="", fp="chrome", alpn=None, allow_insecure=False, mode="auto"):
    if net not in ("xhttp", "ws", "grpc", "httpupgrade") or security != "tls":
        return None

    stream = {"network": net}
    if net == "xhttp":
        xh_cfg = {"path": path or "/", "mode": mode or "auto"}
        if host_hdr:
            xh_cfg["host"] = host_hdr
        stream["xhttpSettings"] = xh_cfg
    elif net == "ws":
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

    tls_cfg = {
        "serverName": sni or host_hdr,
        "allowInsecure": bool(allow_insecure),
    }
    if fp:
        tls_cfg["fingerprint"] = fp
    if alpn:
        tls_cfg["alpn"] = alpn
    stream["security"] = "tls"
    stream["tlsSettings"] = tls_cfg
    return stream


def parse_vless_to_outbound(link):
    try:
        link = normalize_link_scheme(link)
        parsed = urllib.parse.urlparse(link)
        if parsed.scheme != "vless" or not is_valid_public_host(parsed.hostname) or not parsed.username:
            return None

        query = urllib.parse.parse_qs(parsed.query)
        net = (query.get("type", ["ws"])[0] or "ws").lower()
        security = (query.get("security", ["tls"])[0] or "tls").lower()
        host_hdr = urllib.parse.unquote(query.get("host", [""])[0])
        sni = urllib.parse.unquote(query.get("sni", [host_hdr])[0])
        path_raw = urllib.parse.unquote(query.get("path", ["/"])[0] or "/")
        path = path_raw if path_raw.startswith("/") else "/" + path_raw
        service_name = urllib.parse.unquote(query.get("serviceName", [""])[0])
        fp = query.get("fp", ["chrome"])[0]
        mode = query.get("mode", ["auto"])[0]
        allow_insecure = query.get("allowInsecure", ["0"])[0] in ("1", "true", "True")
        alpn_raw = query.get("alpn", [""])[0]
        alpn = [a.strip() for a in urllib.parse.unquote(alpn_raw).split(",") if a.strip()] if alpn_raw else None

        stream = build_stream_settings(
            net, security, host_hdr, sni, path, service_name, fp, alpn, allow_insecure, mode
        )
        if not stream:
            return None

        return {
            "tag": "proxy",
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": parsed.hostname,
                    "port": int(parsed.port or 443),
                    "users": [{"id": parsed.username, "encryption": "none"}],
                }]
            },
            "streamSettings": stream,
        }
    except Exception:
        return None


async def test_ping_only(link, local_port, semaphore):
    async with semaphore:
        outbound = parse_vless_to_outbound(link)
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
            await asyncio.sleep(0.35)
            if proc.returncode is not None:
                return None

            # قياس زمن الاستجابة الفعلي داخل curl نفسه بدلاً من زمن تشغيل العملية
            curl_proc = await asyncio.create_subprocess_exec(
                "curl", "-s", "-k", "-o", "/dev/null",
                "-w", "%{http_code}:%{time_starttransfer}",
                "--socks5", f"127.0.0.1:{local_port}",
                "--connect-timeout", "3",
                "--max-time", "4",
                "http://cp.cloudflare.com/generate_204",
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
            )
            stdout, _ = await curl_proc.communicate()
            out = stdout.decode().strip()

            if ":" in out:
                code, ttfb_str = out.split(":", 1)
                if code in ("200", "204"):
                    ping = int(float(ttfb_str) * 1000)
                    return {"config": link, "ping": ping, "net": get_link_net_type(link)}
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


async def scan_pool_unlimited(pool, max_seconds=240):
    alive = []
    scanned = 0
    start_t = time.time()
    is_render = bool(os.environ.get("RENDER") or os.environ.get("PORT"))
    # تقليل التزامن لمنع اختناق الشبكة وارتفاع البنج الوهمي
    sem = asyncio.Semaphore(5 if is_render else 10)
    chunk_size = 20 if is_render else 40

    for i in range(0, len(pool), chunk_size):
        if (time.time() - start_t) > max_seconds:
            break
        chunk = pool[i:i + chunk_size]
        tasks = [test_ping_only(cfg, 20000 + idx, sem) for idx, cfg in enumerate(chunk)]
        results = await asyncio.gather(*tasks)
        alive.extend([r for r in results if r is not None])
        scanned += len(chunk)

    return alive, scanned


async def test_download_speed(item, local_port):
    """فحص السرعة بشكل تسلسلي (واحد تلو الآخر) للحصول على سرعة تنزيل حقيقية 100%"""
    link = item["config"]
    outbound = parse_vless_to_outbound(link)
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
        await asyncio.sleep(0.4)
        if proc.returncode is not None:
            return None

        # استخدام -L لتتبع التحويلات وزيادة المهلة إلى 8 ثوانٍ لملف 1MB
        curl_proc = await asyncio.create_subprocess_exec(
            "curl", "-s", "-L", "-k", "-o", "/dev/null",
            "-w", "%{http_code}:%{speed_download}:%{size_download}",
            "--socks5", f"127.0.0.1:{local_port}",
            "--connect-timeout", "4",
            "--max-time", "8",
            "https://speed.cloudflare.com/__down?bytes=1000000",
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
        )
        stdout, _ = await curl_proc.communicate()
        output = stdout.decode().strip()

        if output.count(":") == 2:
            code, speed_str, size_str = output.split(":", 2)
            speed_bps = float(speed_str)
            downloaded_bytes = float(size_str)
            speed_mbps = round((speed_bps * 8) / 1_000_000, 2)
            # قبول النتيجة حتى لو اكتمل جزء معتبر من التحميل قبل انتهاء الـ 8 ثوانٍ
            if (code == "200" or downloaded_bytes > 50000) and speed_mbps > 0.05:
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
        line = normalize_link_scheme(line)
        if line.startswith("vless://"):
            lines.append(line)
    return lines


async def fetch_all_sources():
    links = set()
    headers = {"User-Agent": "Mozilla/5.0"}
    async with aiohttp.ClientSession(headers=headers) as session:
        tasks = [session.get(url, timeout=12) for url in CONFIG_SOURCES]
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
            [{"text": "🎯 فحص IPs أودي (4 فقط) [GitHub]", "callback_data": "run_clean_ips"}],
            [{"text": "🌐 فحص الدومينات الثلاثة [GitHub]", "callback_data": "run_domains"}],
            [
                {"text": "⚡ فحص IPs [Render]", "callback_data": "render_ips"},
                {"text": "🔥 فحص الدومينات [Render]", "callback_data": "render_domains"},
            ],
            [{"text": "📊 حالة البوت", "callback_data": "check_status"}],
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


async def run_scanner():
    start_time = time.time()
    if not os.path.exists("./xray"):
        await send_telegram_arabic("❌ ملف <code>./xray</code> غير موجود!")
        return

    raw_links = await fetch_all_sources()
    if not raw_links:
        await send_telegram_arabic("⚠️ تعذر جلب روابط VLESS من المصادر حالياً.")
        return

    random.shuffle(raw_links)
    host_env = "Render" if (os.environ.get("RENDER") or os.environ.get("PORT")) else "GitHub"

    if SCAN_MODE == "custom_ip" and CUSTOM_IP and is_valid_public_host(CUSTOM_IP):
        targets = [("Custom", CUSTOM_IP)]
        mode_title = f"المخصص ({CUSTOM_IP}) [{host_env}]"
        prefix = "OodiCustom"
    elif SCAN_MODE in ("domain_exploit", "three_domains"):
        targets = TARGET_FRONT_DOMAINS
        mode_title = f"الدومينات الثلاثة [{host_env}]"
        prefix = "OodiDom"
    else:
        targets = OODI_CLEAN_IPS
        mode_title = f"IPs أودي الأربعة [{host_env}]"
        prefix = "OodiIP"

    seen_links = set()
    xhttp_candidates = []
    other_candidates = []
    label_map = {addr: tag for tag, addr in targets}

    for link in raw_links:
        for _, front_addr in targets:
            mod_link = build_front_candidate(link, front_addr)
            if mod_link and mod_link not in seen_links:
                seen_links.add(mod_link)
                if get_link_net_type(mod_link) == "xhttp":
                    xhttp_candidates.append(mod_link)
                else:
                    other_candidates.append(mod_link)

    random.shuffle(xhttp_candidates)
    random.shuffle(other_candidates)

    candidates = xhttp_candidates + other_candidates
    total_candidates = len(candidates)

    if not candidates:
        await send_telegram_arabic("⚠️ لم يتم العثور على روابط VLESS + TLS مرشحة في المصادر.")
        return

    alive_links, scanned_count = await scan_pool_unlimited(candidates, max_seconds=240)

    if not alive_links:
        await send_telegram_arabic(
            f"⚠️ <b>تقرير ({mode_title}):</b>\n"
            f"• الإجمالي: <b>{len(raw_links)}</b> | المرشحة: <b>{total_candidates}</b> (XHTTP: <b>{len(xhttp_candidates)}</b>)\n"
            f"• المفحوصة فعلياً: <b>{scanned_count}</b>\n"
            f"• النتيجة: <b>0</b> رابط شغال."
        )
        return

    # ترتيب حسب أقل بنج فعلي أولاً
    alive_links.sort(key=lambda x: (0 if x.get("net") == "xhttp" else 1, x["ping"]))
    shortlist = alive_links[:8]

    # فحص سرعة التحميل واحداً تلو الآخر لمنع تقاسم الباندويث
    tested_links = []
    for i, item in enumerate(shortlist):
        res = await test_download_speed(item, 24000 + i)
        if res is not None:
            tested_links.append(res)

    tested_links.sort(key=lambda x: (-x.get("speed_mbps", 0.0), x["ping"]))

    unique_top = []
    seen_real_hosts = set()
    for item in tested_links:
        q = urllib.parse.parse_qs(urllib.parse.urlparse(item["config"]).query)
        real_h = q.get("host", [""])[0]
        if real_h and real_h not in seen_real_hosts:
            seen_real_hosts.add(real_h)
            unique_top.append(item)
        if len(unique_top) >= 5:
            break
    top = unique_top if unique_top else tested_links[:5]

    elapsed = int(time.time() - start_time)

    msg = [
        f"✅ <b>أسرع {len(top)} روابط ({mode_title}):</b>\n"
        f"📊 الإجمالي: <b>{len(raw_links)}</b> | فُحص: <b>{scanned_count}/{total_candidates}</b> | الشغال: <b>{len(alive_links)}</b> ({elapsed}ث)\n"
    ]
    for i, item in enumerate(top, 1):
        base_link = item["config"].split("#")[0]
        used_addr = urllib.parse.urlparse(base_link).hostname or ""
        tag = used_addr if prefix == "OodiIP" else label_map.get(used_addr, used_addr)
        net_tag = item.get("net", "ws").upper()
        dl_speed = item.get("speed_mbps", 0.0)
        labeled_link = f"{base_link}#{prefix}_{tag}_{net_tag}_{i}_{dl_speed}Mbps_{item['ping']}ms"
        msg.append(f"<code>{labeled_link}</code>\n")

    await send_telegram_arabic("\n".join(msg))


async def main():
    try:
        await run_scanner()
    except Exception as e:
        await send_telegram_arabic(f"❌ حدث خطأ أثناء تشغيل الفحص:\n<code>{str(e)}</code>")


if __name__ == "__main__":
    asyncio.run(main())
