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

CF_PREFIXES = (
    "104.", "172.64.", "172.65.", "172.66.", "172.67.",
    "188.114.", "162.158.", "162.159.", "141.101.",
    "108.162.", "190.93.", "197.234.", "198.41."
)

OODI_CLEAN_IPS = [
    "188.114.98.0",
    "104.21.91.49",
    "104.26.1.111",
    "104.18.27.180",
]

EXPLOIT_DOMAINS = [
    ("Snap", "www.snapchat.com"),
    ("Waze", "cres.waze.com"),
    ("TG", "web.telegram.org"),
    ("Twitter", "twitter.com"),
    ("X", "help.twitter.com"),
    ("PUBG", "www.pubgmobile.com"),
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
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Splitted-By-Protocol/vmess.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/vless.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/vmess.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt",
    "https://raw.githubusercontent.com/yebekhe/TelegramV2rayCollector/main/sub/normal/vless",
    "https://raw.githubusercontent.com/yebekhe/TelegramV2rayCollector/main/sub/normal/vmess",
    "https://raw.githubusercontent.com/yebekhe/TelegramV2rayCollector/main/sub/normal/reality",
    "https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/protocols/vless",
    "https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/protocols/vmess",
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
    low = s.lower()
    if low.startswith("vless://"):
        return "vless://" + s[8:]
    if low.startswith("vmess://"):
        return "vmess://" + s[8:]
    return s


def decode_vmess_json(link):
    try:
        raw = link[8:].split("#")[0].strip()
        padded = raw + "=" * ((4 - len(raw) % 4) % 4)
        data = json.loads(base64.b64decode(padded).decode("utf-8", errors="ignore"))
        if isinstance(data, dict) and data.get("add") and data.get("id"):
            return data
    except Exception:
        pass
    return None


def encode_vmess_json(data, tag=""):
    raw = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    b64 = base64.b64encode(raw).decode("utf-8")
    return f"vmess://{b64}"


def extract_link_host(link):
    try:
        if link.startswith("vmess://"):
            data = decode_vmess_json(link)
            return str(data.get("add", "")).strip() if data else ""
        return urllib.parse.urlparse(link).hostname or ""
    except Exception:
        return ""


def get_target_ips():
    if SCAN_MODE == "custom_ip" and CUSTOM_IP:
        return [CUSTOM_IP]
    ips = list(OODI_CLEAN_IPS)
    if CUSTOM_IP and CUSTOM_IP not in ips:
        ips.insert(0, CUSTOM_IP)
    return ips


def is_domain_exploit_candidate(link):
    """يصطاد فقط الروابط القابلة لتعديل SNI/Host فعلياً (بدون flow=vision وبدون نطاقات Cloudflare)"""
    try:
        link = normalize_link_scheme(link)
        if link.startswith("vmess://"):
            data = decode_vmess_json(link)
            if not data:
                return False
            host = str(data.get("add", "")).strip()
            if not is_valid_public_host(host) or host.startswith(CF_PREFIXES) or not is_ip_address(host):
                return False
            net = str(data.get("net", "tcp")).lower()
            tls = str(data.get("tls", "")).lower()
            port = int(data.get("port", 443))
            if net == "ws" and tls in ("", "none") and port in (80, 8080, 8880, 2052, 2082, 2086, 2095):
                return True
            if net in ("ws", "tcp") and tls == "tls":
                return True
            return False

        parsed = urllib.parse.urlparse(link)
        if parsed.scheme != "vless" or not is_valid_public_host(parsed.hostname) or not parsed.username:
            return False
        host = parsed.hostname
        if host.startswith(CF_PREFIXES):
            return False

        query = urllib.parse.parse_qs(parsed.query)
        if query.get("flow", [""])[0]:
            return False

        net_type = (query.get("type", ["tcp"])[0] or "tcp").lower()
        security = (query.get("security", ["none"])[0] or "none").lower()
        header_type = (query.get("headerType", ["none"])[0] or "none").lower()
        port = int(parsed.port or 443)

        if net_type == "ws" and security == "none" and port in (80, 8080, 8880, 2052, 2082, 2086, 2095):
            return True
        if net_type == "ws" and security == "tls" and is_ip_address(host):
            return True
        if net_type in ("tcp", "raw") and security == "tls" and header_type == "none" and is_ip_address(host):
            return True
        return False
    except Exception:
        return False


def mutate_link_with_domain(link, tag_label, target_domain):
    """يحقن دومين الباقة بصيغة قياسية نظيفة متوافقة 100% مع v2rayNG و Dark Tunnel"""
    try:
        link = normalize_link_scheme(link)
        if link.startswith("vmess://"):
            data = decode_vmess_json(link)
            if not data:
                return None
            net = str(data.get("net", "tcp")).lower()
            tls = str(data.get("tls", "")).lower()
            raw_path = str(data.get("path", "/")).strip() or "/"
            if not raw_path.startswith("/"):
                raw_path = "/" + raw_path
            clean_vmess = {
                "v": "2",
                "ps": tag_label,
                "add": str(data.get("add", "")).strip(),
                "port": str(data.get("port", 80)),
                "id": str(data.get("id", "")).strip(),
                "aid": str(data.get("aid", 0)),
                "scy": "auto",
                "net": net,
                "type": "none",
                "host": target_domain if net == "ws" else "",
                "path": raw_path,
                "tls": "tls" if tls == "tls" else "",
                "sni": target_domain if tls == "tls" else "",
            }
            return encode_vmess_json(clean_vmess)

        parsed = urllib.parse.urlparse(link)
        query = urllib.parse.parse_qs(parsed.query)
        net_type = (query.get("type", ["tcp"])[0] or "tcp").lower()
        security = (query.get("security", ["none"])[0] or "none").lower()

        if net_type == "ws" and security == "tls":
            raw_path = urllib.parse.unquote(query.get("path", ["/"])[0] or "/")
            if not raw_path.startswith("/"):
                raw_path = "/" + raw_path
            query["type"] = ["ws"]
            query["security"] = ["tls"]
            query["host"] = [target_domain]
            query["sni"] = [target_domain]
            query["path"] = [raw_path]
            query["allowInsecure"] = ["1"]
            query["encryption"] = ["none"]
            query["fp"] = ["chrome"]
        elif net_type == "ws" and security == "none":
            raw_path = urllib.parse.unquote(query.get("path", ["/"])[0] or "/")
            if not raw_path.startswith("/"):
                raw_path = "/" + raw_path
            query["type"] = ["ws"]
            query["security"] = ["none"]
            query["host"] = [target_domain]
            query["path"] = [raw_path]
            query["encryption"] = ["none"]
        elif net_type in ("tcp", "raw") and security == "tls":
            query["type"] = ["tcp"]
            query["security"] = ["tls"]
            query["sni"] = [target_domain]
            query["allowInsecure"] = ["1"]
            query["encryption"] = ["none"]
            query["fp"] = ["chrome"]
            query.pop("host", None)
            query.pop("path", None)
        else:
            return None

        new_query = urllib.parse.urlencode(query, doseq=True)
        clean_base = urllib.parse.urlunparse(parsed._replace(query=new_query, fragment=""))
        return f"{clean_base}#{tag_label}"
    except Exception:
        return None


def finalize_labeled_link(base_link, full_label):
    """يحدث اسم السيرفر داخل حقل ps لروابط VMess بدون # وفي الوسم # لروابط VLESS"""
    if base_link.startswith("vmess://"):
        data = decode_vmess_json(base_link)
        if data:
            data["ps"] = full_label
            return encode_vmess_json(data)
    return f"{base_link}#{full_label}"


def build_clean_ip_candidate(link, new_ip):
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

        if net_type not in ("ws", "grpc", "httpupgrade", "xhttp") or security != "tls":
            return None

        host_val = urllib.parse.unquote(query.get("host", [""])[0]).strip()
        sni_val = urllib.parse.unquote(query.get("sni", [""])[0]).strip()
        orig_host = parsed.hostname or ""

        domain = host_val or sni_val or (orig_host if not is_ip_address(orig_host) else "")
        if not domain or is_ip_address(domain) or not is_valid_public_host(domain):
            return None

        query["host"] = [domain]
        query["sni"] = [domain]
        query["encryption"] = ["none"]
        if net_type == "grpc" and "alpn" not in query:
            query["alpn"] = ["h2"]

        new_netloc = f"{parsed.username}@{new_ip}:{port}"
        new_query = urllib.parse.urlencode(query, doseq=True)
        modified_link = urllib.parse.urlunparse(parsed._replace(netloc=new_netloc, query=new_query, fragment=""))
        return modified_link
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


def parse_link_to_outbound(link):
    try:
        link = normalize_link_scheme(link)
        if link.startswith("vmess://"):
            data = decode_vmess_json(link)
            if not data:
                return None
            host = str(data.get("add", "")).strip()
            if not is_valid_public_host(host):
                return None
            net = str(data.get("net", "tcp")).lower()
            security = "tls" if str(data.get("tls", "")).lower() == "tls" else "none"
            host_hdr = str(data.get("host", "")).strip()
            sni = str(data.get("sni", host_hdr or host)).strip()
            path = str(data.get("path", "/")).strip() or "/"
            if not path.startswith("/"):
                path = "/" + path
            stream = build_stream_settings(
                net, security, host_hdr, sni, path,
                service_name=path.lstrip("/"),
                fp=str(data.get("fp", "chrome")),
                allow_insecure=True
            )
            if not stream:
                return None
            return {
                "tag": "proxy",
                "protocol": "vmess",
                "settings": {
                    "vnext": [{
                        "address": host,
                        "port": int(data.get("port", 443)),
                        "users": [{
                            "id": str(data.get("id")),
                            "alterId": int(data.get("aid", 0)),
                            "security": str(data.get("scy", "auto")) or "auto",
                        }]
                    }]
                },
                "streamSettings": stream,
            }

        parsed = urllib.parse.urlparse(link)
        if parsed.scheme != "vless" or not is_valid_public_host(parsed.hostname) or not parsed.username:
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


async def test_ping_only(link, local_port, semaphore):
    async with semaphore:
        outbound = parse_link_to_outbound(link)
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
            await asyncio.sleep(0.5)
            if proc.returncode is not None:
                return None

            start = time.perf_counter()
            curl_proc = await asyncio.create_subprocess_exec(
                "curl", "-s", "-k", "-o", "/dev/null", "-w", "%{http_code}",
                "--socks5", f"127.0.0.1:{local_port}",
                "--max-time", "3",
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


async def scan_pool_unlimited(pool, target_alive=None, max_seconds=255):
    alive = []
    scanned = 0
    start_t = time.time()
    sem = asyncio.Semaphore(18)
    chunk_size = 72

    for i in range(0, len(pool), chunk_size):
        if target_alive and len(alive) >= target_alive:
            break
        if (time.time() - start_t) > max_seconds:
            break
        chunk = pool[i:i + chunk_size]
        tasks = [test_ping_only(cfg, 20000 + idx, sem) for idx, cfg in enumerate(chunk)]
        results = await asyncio.gather(*tasks)
        alive.extend([r for r in results if r is not None])
        scanned += len(chunk)

    return alive, scanned


async def test_download_speed(item, local_port, semaphore):
    async with semaphore:
        link = item["config"]
        outbound = parse_link_to_outbound(link)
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
            await asyncio.sleep(0.5)
            if proc.returncode is not None:
                return None

            curl_proc = await asyncio.create_subprocess_exec(
                "curl", "-s", "-k", "-o", "/dev/null",
                "-w", "%{http_code}:%{speed_download}",
                "--socks5", f"127.0.0.1:{local_port}",
                "--max-time", "5",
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


def decode_links_from_text(text):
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
        if line.startswith(("vless://", "vmess://")):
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
                    for link in decode_links_from_text(text):
                        links.add(link)
                except Exception:
                    pass
    return list(links)


async def send_telegram_arabic(text):
    url = f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage"
    keyboard = {
        "inline_keyboard": [
            [
                {"text": "🌐 فحص ثغرات الدومينات (أودي)", "callback_data": "run_domains"},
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
        await send_telegram_arabic("⚠️ تعذر جلب الروابط من المصادر حالياً.")
        return

    random.shuffle(raw_links)
    scanned_count = 0
    total_candidates = 0

    if SCAN_MODE in ("domain_exploit", "tg_exploit"):
        raw_pool = [l for l in raw_links if is_domain_exploit_candidate(l)]
        total_candidates = len(raw_pool)
        if not raw_pool:
            await send_telegram_arabic("⚠️ لم يتم العثور على روابط مرشحة بدون Vision لثغرات الدومينات.")
            return

        direct_mutated = []
        base_map = {}
        for orig in raw_pool:
            mod = mutate_link_with_domain(orig, "Snap", "www.snapchat.com")
            if mod:
                direct_mutated.append(mod)
                base_map[mod] = orig

        alive_stage1, scanned_count = await scan_pool_unlimited(direct_mutated, target_alive=15, max_seconds=180)

        if not alive_stage1:
            await send_telegram_arabic(
                f"ℹ️ <b>تقرير فحص الدومينات الذكي (أودي):</b>\n"
                f"• المرشحة النقية (بدون Vision): <b>{total_candidates}</b>\n"
                f"• المفحوصة مباشرة بحقن الدومين: <b>{scanned_count}</b>\n"
                f"• النتيجة: <b>0</b> سيرفر يقبل تغيير SNI/Host في القوائم المجانية الحالية."
            )
            return

        alive_links = list(alive_stage1)
        for item in alive_stage1[:8]:
            orig = base_map.get(item["config"])
            if not orig:
                continue
            for tag_label, dom in EXPLOIT_DOMAINS[1:]:
                mod = mutate_link_with_domain(orig, tag_label, dom)
                if mod:
                    res = await test_ping_only(mod, 23500, asyncio.Semaphore(4))
                    if res:
                        res["domain_tag"] = tag_label
                        alive_links.append(res)

        for item in alive_stage1:
            item.setdefault("domain_tag", "Snap")

    elif SCAN_MODE in ("clean_ip", "custom_ip"):
        target_ips = get_target_ips()
        seen_links = set()
        candidates = []

        for link in raw_links:
            if not link.startswith("vless://"):
                continue
            for chosen_ip in target_ips:
                mod_link = build_clean_ip_candidate(link, chosen_ip)
                if mod_link and mod_link not in seen_links:
                    seen_links.add(mod_link)
                    candidates.append(mod_link)

        random.shuffle(candidates)
        total_candidates = len(candidates)

        alive_links, scanned_count = await scan_pool_unlimited(candidates, target_alive=None, max_seconds=255)

        if not alive_links:
            await send_telegram_arabic(
                f"⚠️ إجمالي الروابط العالمية: <b>{len(raw_links)}</b>\n"
                f"• المرشحة على الـ 4 IPs: <b>{total_candidates}</b>\n"
                f"• المفحوصة فعلياً: <b>{scanned_count}</b>\n"
                f"• النتيجة: <b>0</b> رابط شغال."
            )
            return

    else:
        vless_only = [l for l in raw_links if l.startswith("vless://")]
        if SCAN_MODE == "reality":
            pool = [l for l in vless_only if "security=reality" in l]
        else:
            pool = vless_only

        total_candidates = len(pool)
        alive_links, scanned_count = await scan_pool_unlimited(pool, target_alive=20, max_seconds=220)

        if not alive_links:
            await send_telegram_arabic(
                f"⚠️ إجمالي الروابط: <b>{len(vless_only)}</b> | المفحوصة: <b>{scanned_count}</b> من <b>{total_candidates}</b> دون نجاح أي اتصال."
            )
            return

    alive_links.sort(key=lambda x: x["ping"])
    shortlist = alive_links[:12]

    dl_sem = asyncio.Semaphore(4)
    dl_tasks = [test_download_speed(item, 24000 + i, dl_sem) for i, item in enumerate(shortlist)]
    tested_links = [r for r in await asyncio.gather(*dl_tasks) if r is not None]
    tested_links.sort(key=lambda x: (-x.get("speed_mbps", 0.0), x["ping"]))

    # منع تكرار نفس عنوان IP في وضع الدومينات لعرض 5 سيرفرات متنوعة
    if SCAN_MODE in ("domain_exploit", "tg_exploit"):
        unique_top = []
        seen_hosts = set()
        for item in tested_links:
            h = extract_link_host(item["config"])
            if h and h not in seen_hosts:
                seen_hosts.add(h)
                unique_top.append(item)
            if len(unique_top) >= 5:
                break
        top = unique_top if unique_top else tested_links[:5]
    else:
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

    msg = [
        f"✅ <b>أسرع {len(top)} روابط ({SCAN_MODE}):</b>\n"
        f"📊 الإجمالي: <b>{len(raw_links)}</b> | فُحص: <b>{scanned_count}/{total_candidates}</b> | الشغال: <b>{len(alive_links)}</b> ({elapsed}ث)\n"
    ]
    for i, item in enumerate(top, 1):
        parts = item["config"].split("#")
        base_link = parts[0]
        used_ip = extract_link_host(base_link)
        ip_tag = f"_{used_ip}" if SCAN_MODE in ("clean_ip", "custom_ip") else ""
        dom_tag = f"_{item['domain_tag']}" if item.get("domain_tag") and SCAN_MODE in ("domain_exploit", "tg_exploit") else ""
        dl_speed = item.get("speed_mbps", 0.0)
        full_label = f"{prefix}{ip_tag}{dom_tag}_{i}_{dl_speed}Mbps_{item['ping']}ms"
        labeled_link = finalize_labeled_link(base_link, full_label)
        msg.append(f"<code>{labeled_link}</code>\n")

    await send_telegram_arabic("\n".join(msg))


async def main():
    try:
        await run_scanner()
    except Exception as e:
        await send_telegram_arabic(f"❌ حدث خطأ أثناء تشغيل الفحص (<b>{SCAN_MODE}</b>):\n<code>{str(e)}</code>")


if __name__ == "__main__":
    asyncio.run(main())
