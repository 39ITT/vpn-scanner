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
SCAN_MODE = os.environ.get("SCAN_MODE", "normal").strip()
CUSTOM_IP = os.environ.get("CUSTOM_IP", "").strip()

# الحد الأقصى للوقت المسموح للفحص بالثواني (4 دقائق ونصف لضمان إرسال النتيجة قبل انتهاء مهلة GitHub)
MAX_SCAN_SECONDS = 270
BATCH_SIZE = 50  # عدد الروابط في كل نسخة Xray واحدة

CF_TLS_PORTS = {443, 2053, 2083, 2087, 2096, 8443}

OODI_CLEAN_IPS = [
    "188.114.98.0",
    "104.21.91.49",
    "104.26.1.111",
    "104.18.27.180",
]

EXPLOIT_DOMAINS = [
    ("Waze", "www.waze.com"),
    ("Snap", "accounts.snapchat.com"),
    ("TG", "web.telegram.org"),
    ("PUBG", "www.pubgmobile.com"),
    ("X", "help.twitter.com"),
]

CONFIG_SOURCES = [
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Splitted-By-Protocol/vless.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/vless.txt",
    "https://raw.githubusercontent.com/yebekhe/TelegramV2rayCollector/main/sub/normal/vless",
    "https://raw.githubusercontent.com/yebekhe/TelegramV2rayCollector/main/sub/normal/reality",
    "https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/protocols/vless",
    "https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/protocols/reality",
    "https://raw.githubusercontent.com/coldwater-10/V2Ray-Config-Collector/main/vless.txt",
    "https://raw.githubusercontent.com/NiREvil/vless/main/sub/SSTime",
    "https://raw.githubusercontent.com/Leon406/SubCrawler/main/sub/share/vless",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub1.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub2.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/All_Configs_Sub.txt",
]


def is_ip_address(host):
    return bool(re.match(r"^(\d{1,3}\.){3}\d{1,3}$", host or ""))


def normalize_link_scheme(link):
    s = link.strip()
    if s.lower().startswith("vless://"):
        return "vless://" + s[8:]
    return s


def get_target_ips():
    if SCAN_MODE == "custom_ip" and CUSTOM_IP:
        return [CUSTOM_IP]
    ips = list(OODI_CLEAN_IPS)
    if CUSTOM_IP and CUSTOM_IP not in ips:
        ips.insert(0, CUSTOM_IP)
    return ips


def is_tcp_tls_candidate(link):
    try:
        parsed = urllib.parse.urlparse(normalize_link_scheme(link))
        if parsed.scheme != "vless" or not parsed.hostname or not parsed.username:
            return False
        query = urllib.parse.parse_qs(parsed.query)
        net_type = (query.get("type", ["tcp"])[0] or "tcp").lower()
        security = (query.get("security", ["none"])[0] or "none").lower()
        header_type = (query.get("headerType", ["none"])[0] or "none").lower()
        port = int(parsed.port or 443)

        if net_type in ("tcp", "raw") and security == "tls" and header_type == "none":
            return True
        if net_type == "ws" and port == 80 and security == "none":
            return True
        if net_type == "ws" and security == "tls" and is_ip_address(parsed.hostname):
            return True
        return False
    except Exception:
        return False


def mutate_tcp_tls_with_sni(link, tag_label, target_domain):
    try:
        link = normalize_link_scheme(link)
        parsed = urllib.parse.urlparse(link)
        query = urllib.parse.parse_qs(parsed.query)
        net_type = (query.get("type", ["tcp"])[0] or "tcp").lower()
        security = (query.get("security", ["none"])[0] or "none").lower()
        port = int(parsed.port or 443)

        if net_type in ("tcp", "raw") and security == "tls":
            query["type"] = ["tcp"]
            query["security"] = ["tls"]
            query["sni"] = [target_domain]
            query["allowInsecure"] = ["1"]
            query["encryption"] = ["none"]
            if "fp" not in query:
                query["fp"] = ["chrome"]
            query.pop("host", None)
            query.pop("path", None)
        elif net_type == "ws" and port == 80 and security == "none":
            query["host"] = [target_domain]
        elif net_type == "ws" and security == "tls":
            query["host"] = [target_domain]
            query["sni"] = [target_domain]
            query["allowInsecure"] = ["1"]
            if "fp" not in query:
                query["fp"] = ["chrome"]
        else:
            return None

        new_query = urllib.parse.urlencode(query, doseq=True)
        clean_base = urllib.parse.urlunparse(parsed._replace(query=new_query, fragment=""))
        return f"{clean_base}#{tag_label}"
    except Exception:
        return None


def build_clean_ip_candidate(link, new_ip):
    try:
        link = normalize_link_scheme(link)
        parsed = urllib.parse.urlparse(link)
        if parsed.scheme != "vless" or not parsed.username:
            return None

        port = int(parsed.port or 443)
        if port not in CF_TLS_PORTS:
            return None

        query = urllib.parse.parse_qs(parsed.query)
        net_type = (query.get("type", [""])[0]).lower()
        security = (query.get("security", [""])[0]).lower()

        if net_type not in ("ws", "grpc", "httpupgrade", "xhttp") or security != "tls":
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

        new_netloc = f"{parsed.username}@{new_ip}:{port}"
        new_query = urllib.parse.urlencode(query, doseq=True)
        modified_link = urllib.parse.urlunparse(parsed._replace(netloc=new_netloc, query=new_query, fragment=""))
        return (modified_link, domain.lower())
    except Exception:
        return None


def build_stream_settings(net, security, host_hdr, sni, path, service_name="", fp="chrome", pbk="", sid="", spx="", flow="", alpn=None, allow_insecure=False):
    if net not in ("tcp", "raw", "ws", "grpc", "httpupgrade", "xhttp"):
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
    elif net == "xhttp":
        xh_cfg = {"path": path or "/"}
        if host_hdr:
            xh_cfg["host"] = host_hdr
        stream["xhttpSettings"] = xh_cfg

    if security == "tls":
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
    elif security == "reality":
        if not pbk:
            return None
        reality_cfg = {
            "serverName": sni or host_hdr,
            "fingerprint": fp or "chrome",
            "publicKey": pbk,
            "shortId": sid or "",
        }
        if spx:
            reality_cfg["spiderX"] = spx
        stream["security"] = "reality"
        stream["realitySettings"] = reality_cfg
    return stream


def parse_vless_to_outbound(link, tag="proxy"):
    try:
        link = normalize_link_scheme(link)
        parsed = urllib.parse.urlparse(link)
        if parsed.scheme != "vless" or not parsed.hostname or not parsed.username:
            return None

        query = urllib.parse.parse_qs(parsed.query)
        net = (query.get("type", ["tcp"])[0] or "tcp").lower()
        security = (query.get("security", ["none"])[0] or "none").lower()
        host_hdr = urllib.parse.unquote(query.get("host", [parsed.hostname])[0])
        sni = urllib.parse.unquote(query.get("sni", [host_hdr])[0])
        path_raw = urllib.parse.unquote(query.get("path", ["/"])[0] or "/")
        path = path_raw if path_raw.startswith("/") else "/" + path_raw
        service_name = urllib.parse.unquote(query.get("serviceName", [""])[0])
        fp = query.get("fp", ["chrome"])[0]
        pbk = query.get("pbk", [""])[0]
        sid = query.get("sid", [""])[0]
        spx = urllib.parse.unquote(query.get("spx", [""])[0])
        flow = query.get("flow", [""])[0]
        allow_insecure = query.get("allowInsecure", ["0"])[0] in ("1", "true", "True")
        alpn_raw = query.get("alpn", [""])[0]
        alpn = [a.strip() for a in urllib.parse.unquote(alpn_raw).split(",") if a.strip()] if alpn_raw else None

        stream = build_stream_settings(
            net, security, host_hdr, sni, path, service_name, fp, pbk, sid, spx, flow, alpn, allow_insecure
        )
        if not stream:
            return None

        user_obj = {"id": parsed.username, "encryption": "none"}
        if flow:
            user_obj["flow"] = flow

        return {
            "tag": tag,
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


# ==========================================================
# المرحلة السريعة: فحص TCP المسبق لاستبعاد السيرفرات الميتة فوراً
# ==========================================================
async def check_tcp_open(link, sem):
    async with sem:
        try:
            parsed = urllib.parse.urlparse(normalize_link_scheme(link))
            host = parsed.hostname
            port = int(parsed.port or 443)
            if not host:
                return None
            conn = asyncio.open_connection(host, port)
            reader, writer = await asyncio.wait_for(conn, timeout=1.0)
            writer.close()
            await writer.wait_closed()
            return link
        except Exception:
            return None


async def filter_tcp_reachable(links):
    sem = asyncio.Semaphore(150)  # فحص 150 منفذ بالتوازي بدون أي استهلاك للمعالج
    tasks = [check_tcp_open(l, sem) for l in links]
    results = await asyncio.gather(*tasks)
    return [r for r in results if r is not None]


# ==========================================================
# فحص دفعة كاملة (50 رابط) عبر نسخة Xray واحدة فقط!
# ==========================================================
async def check_single_port_curl(link, port, sem):
    async with sem:
        try:
            start = time.perf_counter()
            curl_proc = await asyncio.create_subprocess_exec(
                "curl", "-s", "-k", "-o", "/dev/null", "-w", "%{http_code}",
                "--socks5", f"127.0.0.1:{port}",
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
        return None


async def test_batch_with_single_xray(batch_links, base_port=25000):
    inbounds = []
    outbounds = []
    rules = []
    valid_items = []

    for idx, link in enumerate(batch_links):
        in_tag = f"in_{idx}"
        out_tag = f"out_{idx}"
        port = base_port + idx
        ob = parse_vless_to_outbound(link, tag=out_tag)
        if not ob:
            continue

        inbounds.append({
            "tag": in_tag,
            "port": port,
            "listen": "127.0.0.1",
            "protocol": "socks",
            "settings": {"udp": False}
        })
        outbounds.append(ob)
        rules.append({
            "type": "field",
            "inboundTag": [in_tag],
            "outboundTag": out_tag
        })
        valid_items.append((link, port))

    if not valid_items:
        return []

    config_path = f"/tmp/xray_batch_{base_port}.json"
    xray_cfg = {
        "log": {"loglevel": "none"},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {"rules": rules}
    }

    with open(config_path, "w") as f:
        json.dump(xray_cfg, f)

    proc = await asyncio.create_subprocess_exec(
        "./xray", "run", "-config", config_path,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )

    results = []
    try:
        await asyncio.sleep(0.8)
        if proc.returncode is not None:
            return []

        curl_sem = asyncio.Semaphore(25)
        tasks = [check_single_port_curl(link, port, curl_sem) for link, port in valid_items]
        raw_res = await asyncio.gather(*tasks)
        results = [r for r in raw_res if r is not None]
    finally:
        try:
            proc.terminate()
            await proc.wait()
        except Exception:
            pass
        if os.path.exists(config_path):
            os.remove(config_path)

    return results


async def scan_all_in_batches(candidates, start_time):
    """يفحص جميع المرشحين على دفعات (50 رابط/دفعة) مع التوقف الآمن قبل انتهاء الوقت"""
    alive = []
    total = len(candidates)
    scanned_count = 0

    for i in range(0, total, BATCH_SIZE):
        if time.time() - start_time > MAX_SCAN_SECONDS:
            break
        batch = candidates[i:i + BATCH_SIZE]
        batch_alive = await test_batch_with_single_xray(batch, base_port=25000)
        alive.extend(batch_alive)
        scanned_count += len(batch)

    return alive, scanned_count


async def test_download_speed(item, local_port, semaphore):
    async with semaphore:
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
            await asyncio.sleep(0.6)
            if proc.returncode is not None:
                return None

            curl_proc = await asyncio.create_subprocess_exec(
                "curl", "-s", "-k", "-o", "/dev/null",
                "-w", "%{http_code}:%{speed_download}",
                "--socks5", f"127.0.0.1:{local_port}",
                "--max-time", "6",
                "https://speed.cloudflare.com/__down?bytes=1500000",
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
            [
                {"text": "🌐 فحص ثغرات الدومينات (شامل)", "callback_data": "run_domains"},
            ],
            [
                {"text": "🎯 فحص IPs أودي (4 فقط)", "callback_data": "run_clean_ips"},
            ],
            [
                {"text": "🚀 فحص VLESS شامل", "callback_data": "run_normal"},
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
    scanned_count = 0

    # ==========================================================
    # 1. وضع ثغرات الدومينات الشامل (يفحص كل المرشحين في المصادر)
    # ==========================================================
    if SCAN_MODE in ("domain_exploit", "tg_exploit"):
        all_pool = [l for l in raw_links if is_tcp_tls_candidate(l)]
        if not all_pool:
            await send_telegram_arabic("⚠️ لم يتم العثور على روابط مرشحة لثغرات الدومينات.")
            return

        # تصفية سريعة للمنافذ المفتوحة فقط قبل تشغيل Xray
        reachable_pool = await filter_tcp_reachable(all_pool)
        alive_stage1, scanned_count = await scan_all_in_batches(reachable_pool, start_time)

        if not alive_stage1:
            await send_telegram_arabic(
                f"⚠️ إجمالي الروابط: <b>{len(raw_links)}</b>\n"
                f"• المرشحة (TCP+TLS/WS): <b>{len(all_pool)}</b>\n"
                f"• المفتوحة (TCP Open): <b>{len(reachable_pool)}</b> (فُحص منها <b>{scanned_count}</b>)\n"
                f"• النتيجة: <b>0</b> سيرفر مستجيب."
            )
            return

        alive_stage1.sort(key=lambda x: x["ping"])
        top_alive = alive_stage1[:30]

        mutated_candidates = []
        for item in top_alive:
            for tag_label, dom in EXPLOIT_DOMAINS:
                mod = mutate_tcp_tls_with_sni(item["config"], tag_label, dom)
                if mod:
                    mutated_candidates.append(mod)

        alive_links, _ = await scan_all_in_batches(mutated_candidates, start_time)

        if not alive_links:
            fallback_top = top_alive[:4]
            report = [
                f"ℹ️ <b>تقرير فحص الدومينات الشامل:</b>",
                f"• المرشحة: <b>{len(all_pool)}</b> | المفتوحة: <b>{len(reachable_pool)}</b> | المفحوصة: <b>{scanned_count}</b>",
                f"• المرحلة 1 (سيرفرات حية): <b>{len(alive_stage1)}</b> سيرفر ✅",
                f"• المرحلة 2 (قبول تغيير SNI/Host): <b>0</b>\n",
                f"💡 <b>أسرع {len(fallback_top)} سيرفرات حية قبل التعديل:</b>\n"
            ]
            for i, item in enumerate(fallback_top, 1):
                base = item["config"].split("#")[0]
                report.append(f"<code>{base}#Alive_{i}_{item['ping']}ms</code>\n")
            await send_telegram_arabic("\n".join(report))
            return

    # ==========================================================
    # 2. وضع الـ 4 IPs النظيفة الشامل
    # ==========================================================
    elif SCAN_MODE in ("clean_ip", "custom_ip"):
        target_ips = get_target_ips()
        seen_domains = {}
        candidates = []
        for idx, link in enumerate(raw_links):
            chosen_ip = target_ips[idx % len(target_ips)]
            res = build_clean_ip_candidate(link, chosen_ip)
            if res:
                mod_link, domain = res
                if seen_domains.get(domain, 0) < 2:
                    seen_domains[domain] = seen_domains.get(domain, 0) + 1
                    candidates.append(mod_link)

        alive_links, scanned_count = await scan_all_in_batches(candidates, start_time)

        if not alive_links:
            await send_telegram_arabic(
                f"⚠️ تم توليد وفحص <b>{scanned_count}</b> من أصل <b>{len(candidates)}</b> رابط على الـ 4 أيبيات دون نجاح أي اتصال."
            )
            return

    # ==========================================================
    # 3. بقية الأوضاع الشاملة (Reality / VLESS)
    # ==========================================================
    else:
        if SCAN_MODE == "reality":
            pool = [l for l in raw_links if "security=reality" in l]
        else:
            pool = raw_links

        reachable_pool = await filter_tcp_reachable(pool)
        alive_links, scanned_count = await scan_all_in_batches(reachable_pool, start_time)

        if not alive_links:
            await send_telegram_arabic(
                f"⚠️ إجمالي الروابط: <b>{len(raw_links)}</b> | المفتوحة: <b>{len(reachable_pool)}</b> | المفحوصة: <b>{scanned_count}</b> دون نجاح أي اتصال."
            )
            return

    # ==========================================================
    # قياس سرعة التحميل الفعلية لأسرع 10 روابط
    # ==========================================================
    alive_links.sort(key=lambda x: x["ping"])
    shortlist = alive_links[:10]

    dl_sem = asyncio.Semaphore(4)
    dl_tasks = [
        test_download_speed(item, 24000 + i, dl_sem)
        for i, item in enumerate(shortlist)
    ]
    tested_links = [r for r in await asyncio.gather(*dl_tasks) if r is not None]
    tested_links.sort(key=lambda x: (-x.get("speed_mbps", 0.0), x["ping"]))

    top = tested_links[:5]
    prefix_map = {
        "domain_exploit": "OodiDomain",
        "tg_exploit": "OodiDomain",
        "clean_ip": "OodiIP",
        "custom_ip": "CustomIP",
        "reality": "Reality",
        "normal": "VLESS",
    }
    prefix = prefix_map.get(SCAN_MODE, "Scan")
    elapsed = int(time.time() - start_time)

    msg = [f"✅ <b>أسرع {len(top)} روابط ({SCAN_MODE})</b> — فُحص <b>{scanned_count}</b> خلال {elapsed}ث:\n"]
    for i, item in enumerate(top, 1):
        parts = item["config"].split("#")
        base_link = parts[0]
        existing_tag = f"_{parts[1]}" if len(parts) > 1 and SCAN_MODE in ("domain_exploit", "tg_exploit") else ""
        dl_speed = item.get("speed_mbps", 0.0)
        labeled_link = f"{base_link}#{prefix}{existing_tag}_{i}_{dl_speed}Mbps_{item['ping']}ms"
        msg.append(f"<code>{labeled_link}</code>\n")

    await send_telegram_arabic("\n".join(msg))


async def main():
    try:
        await run_scanner()
    except Exception as e:
        await send_telegram_arabic(f"❌ حدث خطأ أثناء تشغيل الفحص (<b>{SCAN_MODE}</b>):\n<code>{str(e)}</code>")


if __name__ == "__main__":
    asyncio.run(main())
