# scanner.py — Zero-rating & backend-stability scanner for Oodi (Iraqi ISP)
# Python 3.12 · GitHub Actions ubuntu-latest · Xray-core · aiohttp

import os
import re
import json
import time
import random
import base64
import socket
import ipaddress
import asyncio
import subprocess
import urllib.parse
import aiohttp
from datetime import datetime, timezone

BOT_TOKEN = os.environ["BOT_TOKEN"]
ADMIN_ID = os.environ["ADMIN_ID"]
SCAN_MODE = (os.environ.get("SCAN_MODE") or "three_domains").strip()
CUSTOM_IP = (os.environ.get("CUSTOM_IP") or "").strip()

CF_TLS_PORTS = {443, 2053, 2083, 2087, 2096, 8443}
WALL_BUDGET = 480
RUN_START = time.time()

CPU_COUNT = os.cpu_count() or 2
MAX_PARALLEL = CPU_COUNT * 4
CHUNK_SIZE = CPU_COUNT * 8

FRONT_DOMAINS_PATH = "front_domains.json"
CF_POOL_PATH = "cf_pool.json"
STATS_PATH = "stats.json"
SUB_DIR = "sub"

VERDICT_RANK = {"unlimited": 0, "stable": 1, "candidate": 2, "recovering": 3,
                "cut_slow": 4, "cut_early": 5, "unknown": 6, "dead": 7}

CF_NETS = [ipaddress.ip_network(n) for n in (
    "104.16.0.0/13", "172.64.0.0/13", "162.158.0.0/15",
    "188.114.96.0/22", "173.245.48.0/20", "103.21.244.0/22",
    "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
    "108.162.192.0/18", "190.93.240.0/20", "197.234.240.0/22",
    "198.41.128.0/17", "131.0.72.0/22",
)]

CF_RANGES = [
    "188.114.96.0/22", "188.114.98.0/23", "104.16.0.0/13",
    "172.64.0.0/13", "162.158.0.0/15", "173.245.48.0/20",
]

SEED_FRONT_DOMAINS = [
    "gov.iq", "asiacell.com", "korek.net", "zain.iq", "earthlink.iq",
    "fastpay.iq", "zaincash.iq", "amwal.iq",
    "miswag.com", "toters.iq", "foodpanda.iq",
    "rudaw.net", "algardenia.com", "shafaq.com",
    "youtube.com", "instagram.com", "facebook.com",
    "whatsapp.com", "snapchat.com", "tiktok.com",
]

OODI_CLEAN_IPS_DEFAULT = [
    ("IP1", "188.114.98.0"), ("IP2", "104.21.91.49"),
    ("IP3", "104.26.1.111"), ("IP4", "104.18.27.180"),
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


# ---------------------------------------------------------------------------
# Utilities
# ---------------------------------------------------------------------------

def remaining():
    return WALL_BUDGET - (time.time() - RUN_START)


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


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


def link_domain(link):
    try:
        q = urllib.parse.parse_qs(urllib.parse.urlparse(link).query)
        return q.get("sni", [""])[0] or q.get("host", [""])[0] or ""
    except Exception:
        return ""


# ---------------------------------------------------------------------------
# State I/O
# ---------------------------------------------------------------------------

def load_json(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except Exception:
        return default


def save_json(path, data):
    with open(path, "w") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


def load_front_domains():
    data = load_json(FRONT_DOMAINS_PATH, {})
    for d, e in data.items():
        if not e.get("first_seen"):
            e["first_seen"] = now_iso()
        e.setdefault("last_ok", None)
        e.setdefault("verdict", "unknown")
        e.setdefault("success_streak", 0)
        e.setdefault("fail_streak", 0)
        e.setdefault("cut_slow_streak", 0)
        e.setdefault("ports_ok", [])
        e.setdefault("best_peak_mbps", 0.0)
        e.setdefault("best_tail_mbps", 0.0)
        e.setdefault("charging_axis", None)
        e.setdefault("tail_history", [])
    return data


def ensure_front_domain(fd, domain):
    if domain not in fd:
        fd[domain] = {
            "first_seen": now_iso(),
            "last_ok": None,
            "success_streak": 0,
            "fail_streak": 0,
            "cut_slow_streak": 0,
            "ports_ok": [],
            "best_peak_mbps": 0.0,
            "best_tail_mbps": 0.0,
            "verdict": "unknown",
            "charging_axis": None,
            "tail_history": [],
        }
    elif not fd[domain].get("first_seen"):
        fd[domain]["first_seen"] = now_iso()


def load_cf_pool():
    data = load_json(CF_POOL_PATH, None)
    if not data or not isinstance(data, list) or len(data) < 4:
        return [ip for _, ip in OODI_CLEAN_IPS_DEFAULT]
    return data


def sample_cf_ips(n=20):
    picks = []
    per_range = max(1, n // len(CF_RANGES))
    for cidr in CF_RANGES:
        try:
            net = ipaddress.ip_network(cidr)
            for _ in range(per_range):
                idx = random.randint(1, net.num_addresses - 2)
                picks.append(str(net[idx]))
        except Exception:
            pass
    return picks


# ---------------------------------------------------------------------------
# Strict domain-state transitions (single source of truth — fix for point 4)
# ---------------------------------------------------------------------------

def pick_domain_verdict(verdicts_count):
    """Aggregate per-link verdicts into a single domain-level verdict."""
    if not verdicts_count:
        return "dead"
    good = verdicts_count.get("stable", 0) + verdicts_count.get("unlimited", 0)
    bad = sum(c for v, c in verdicts_count.items() if v not in ("stable", "unlimited"))
    if good == 0:
        return max(verdicts_count, key=verdicts_count.get)
    if good >= bad:
        return "unlimited" if verdicts_count.get("unlimited", 0) > 0 else "stable"
    return max(verdicts_count, key=verdicts_count.get)


def update_domain_state(entry, run_verdict, peak_mbps, tail_mbps):
    """Single place that mutates a domain's persistent state. Called once per domain per run."""
    entry["last_ok"] = now_iso()

    prev_tail = entry["tail_history"][-1]["val"] if entry.get("tail_history") else None

    entry.setdefault("tail_history", []).append({"date": now_iso()[:10], "val": round(tail_mbps, 2)})
    entry["tail_history"] = entry["tail_history"][-20:]

    entry["best_peak_mbps"] = round(max(entry.get("best_peak_mbps", 0.0), peak_mbps), 2)
    entry["best_tail_mbps"] = round(max(entry.get("best_tail_mbps", 0.0), tail_mbps), 2)

    if prev_tail and prev_tail > 0 and tail_mbps < prev_tail * 0.3:
        entry["deprecation_alert"] = {
            "date": now_iso(),
            "from_mbps": round(prev_tail, 2),
            "to_mbps": round(tail_mbps, 2),
            "delta_pct": round((1 - tail_mbps / prev_tail) * 100, 1),
        }
    else:
        entry.pop("deprecation_alert", None)

    if run_verdict in ("stable", "unlimited"):
        entry["success_streak"] = entry.get("success_streak", 0) + 1
        entry["fail_streak"] = 0
        entry["cut_slow_streak"] = 0
        if entry["success_streak"] >= 3:
            entry["verdict"] = "unlimited" if run_verdict == "unlimited" else "stable"
        else:
            entry["verdict"] = "candidate"
    elif run_verdict == "cut_slow":
        entry["fail_streak"] = entry.get("fail_streak", 0) + 1
        entry["success_streak"] = 0
        entry["cut_slow_streak"] = entry.get("cut_slow_streak", 0) + 1
        if entry["cut_slow_streak"] >= 5:
            entry["verdict"] = "dead"
        elif entry["cut_slow_streak"] >= 3:
            entry["verdict"] = "recovering"
        else:
            entry["verdict"] = "cut_slow"
    elif run_verdict == "cut_early":
        entry["fail_streak"] = entry.get("fail_streak", 0) + 1
        entry["success_streak"] = 0
        entry["verdict"] = "dead" if entry["fail_streak"] >= 5 else "cut_early"
    else:  # dead / unknown — single failure doesn't degrade a previously-good domain
        entry["fail_streak"] = entry.get("fail_streak", 0) + 1
        entry["success_streak"] = 0
        if entry["fail_streak"] >= 5:
            entry["verdict"] = "dead"
        elif entry.get("verdict") in (None, "", "unknown"):
            entry["verdict"] = "cut_early"


# ---------------------------------------------------------------------------
# Network primitives
# ---------------------------------------------------------------------------

async def tcp_reachable(host, port, timeout=2.0):
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, int(port)), timeout
        )
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True
    except Exception:
        return False


async def resolves_to_cf(domain, timeout=3):
    try:
        loop = asyncio.get_running_loop()
        infos = await asyncio.wait_for(
            loop.getaddrinfo(domain, 443, type=socket.SOCK_STREAM),
            timeout,
        )
        for info in infos:
            ip = ipaddress.ip_address(info[4][0])
            if any(ip in net for net in CF_NETS):
                return True
    except Exception:
        pass
    return False


# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------

def _extract_host(url, out):
    try:
        host = (urllib.parse.urlparse(url).hostname or "").lower()
        if not host:
            return
        if any(host.endswith(x) for x in ("apple.com", "mzstatic.com")):
            return
        if is_valid_public_host(host):
            out.add(host)
    except Exception:
        pass


async def fetch_itunes_domains(session):
    url = "https://itunes.apple.com/iq/rss/topfreeapplications/limit=100/json"
    out = set()
    try:
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=8)) as r:
            if r.status != 200:
                return out
            data = await r.json()
            for entry in (data.get("feed", {}).get("entry") or []):
                for key in ("artistViewUrl", "trackViewUrl"):
                    v = entry.get(key)
                    if isinstance(v, dict):
                        v = v.get("label")
                    if isinstance(v, str):
                        _extract_host(v, out)
                for lnk in (entry.get("link") or []):
                    if isinstance(lnk, dict):
                        attrs = lnk.get("attributes") or {}
                        if attrs.get("rel") == "alternate":
                            h = attrs.get("href")
                            if h:
                                _extract_host(h, out)
    except Exception:
        pass
    return out


async def fetch_crtsh_domains(session):
    url = "https://crt.sh/?q=%25.iq&output=json"
    out = set()
    try:
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=8)) as r:
            if r.status != 200:
                return out
            data = await r.json()
            for entry in data:
                nv = entry.get("name_value", "")
                for name in nv.split("\n"):
                    n = name.strip().lstrip("*.").lower()
                    if is_valid_public_host(n):
                        out.add(n)
    except Exception:
        pass
    return out


async def discover_fronts(front_domains):
    candidates = set(SEED_FRONT_DOMAINS)
    headers = {"User-Agent": "Mozilla/5.0"}
    budget = max(5, min(25, remaining() - 300))
    try:
        async with aiohttp.ClientSession(headers=headers) as session:
            tasks = [
                asyncio.wait_for(fetch_itunes_domains(session), budget),
                asyncio.wait_for(fetch_crtsh_domains(session), budget),
            ]
            results = await asyncio.gather(*tasks, return_exceptions=True)
            for res in results:
                if isinstance(res, set):
                    candidates |= res
    except Exception:
        pass

    cf_domains = []
    sem = asyncio.Semaphore(15)

    async def check(d):
        async with sem:
            if await resolves_to_cf(d):
                cf_domains.append(d)

    await asyncio.gather(*[check(d) for d in candidates])
    for d in cf_domains:
        ensure_front_domain(front_domains, d)
    return cf_domains


# ---------------------------------------------------------------------------
# VLESS parsing & fronting — fixed (point 8)
# ---------------------------------------------------------------------------

def build_front_candidate(link, front_address, charging_axis=None):
    """
    Rewrite a VLESS link so its connection target is `front_address`.

    - front_address is an IP (clean_ip mode): sni=real, host=real.
      Connection goes to the CF IP; SNI is the real domain (CF-hosted) so the
      handshake succeeds. Zero-rating works only if Oodi bills on IP.

    - front_address is a domain (three_domains mode):
        * charging_axis == "sni": sni=front_address, host=real.
          Oodi bills on TLS SNI, so SNI must be the zero-rated front domain
          while Host routes the request to the real origin server.
        * charging_axis == "sni_host" or None: sni=real, host=real.
          Default conservative mode (SNI must match the served cert).
    """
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

        real = host_val or sni_val or (orig_host if not is_ip_address(orig_host) else "")
        if not real or is_ip_address(real) or not is_valid_public_host(real):
            return None

        raw_path = urllib.parse.unquote(query.get("path", ["/"])[0] or "/")
        if not raw_path.startswith("/"):
            raw_path = "/" + raw_path

        front_is_ip = is_ip_address(front_address)

        if front_is_ip:
            query["host"] = [real]
            query["sni"] = [real]
        else:
            if charging_axis == "sni":
                query["host"] = [real]
                query["sni"] = [front_address]
            else:
                query["host"] = [real]
                query["sni"] = [real]

        query["path"] = [raw_path]
        query["encryption"] = ["none"]
        if net_type == "grpc" and "alpn" not in query:
            query["alpn"] = ["h2"]

        new_netloc = f"{parsed.username}@{front_address}:{port}"
        new_query = urllib.parse.urlencode(query, doseq=True)
        return urllib.parse.urlunparse(
            parsed._replace(netloc=new_netloc, query=new_query, fragment="")
        )
    except Exception:
        return None


def build_stream_settings(net, security, host_hdr, sni, path, service_name="",
                          fp="chrome", alpn=None, allow_insecure=False, mode="auto"):
    if net not in ("xhttp", "ws", "grpc", "httpupgrade") or security != "tls":
        return None
    stream = {"network": net}
    if net == "xhttp":
        cfg = {"path": path or "/", "mode": mode or "auto"}
        if host_hdr:
            cfg["host"] = host_hdr
        stream["xhttpSettings"] = cfg
    elif net == "ws":
        cfg = {"path": path or "/"}
        if host_hdr:
            cfg["host"] = host_hdr
        stream["wsSettings"] = cfg
    elif net == "grpc":
        stream["grpcSettings"] = {"serviceName": service_name or ""}
    elif net == "httpupgrade":
        cfg = {"path": path or "/"}
        if host_hdr:
            cfg["host"] = host_hdr
        stream["httpupgradeSettings"] = cfg

    tls = {"serverName": sni or host_hdr, "allowInsecure": bool(allow_insecure)}
    if fp:
        tls["fingerprint"] = fp
    if alpn:
        tls["alpn"] = alpn
    stream["security"] = "tls"
    stream["tlsSettings"] = tls
    return stream


def parse_vless_to_outbound(link):
    try:
        link = normalize_link_scheme(link)
        parsed = urllib.parse.urlparse(link)
        if parsed.scheme != "vless" or not is_valid_public_host(parsed.hostname) or not parsed.username:
            return None

        q = urllib.parse.parse_qs(parsed.query)
        net = (q.get("type", ["ws"])[0] or "ws").lower()
        sec = (q.get("security", ["tls"])[0] or "tls").lower()
        host_hdr = urllib.parse.unquote(q.get("host", [""])[0])
        sni = urllib.parse.unquote(q.get("sni", [host_hdr])[0])
        path_raw = urllib.parse.unquote(q.get("path", ["/"])[0] or "/")
        path = path_raw if path_raw.startswith("/") else "/" + path_raw
        service_name = urllib.parse.unquote(q.get("serviceName", [""])[0])
        fp = q.get("fp", ["chrome"])[0]
        mode = q.get("mode", ["auto"])[0]
        allow_insecure = q.get("allowInsecure", ["0"])[0] in ("1", "true", "True")
        alpn_raw = q.get("alpn", [""])[0]
        alpn = [a.strip() for a in urllib.parse.unquote(alpn_raw).split(",") if a.strip()] if alpn_raw else None

        stream = build_stream_settings(net, sec, host_hdr, sni, path, service_name,
                                       fp, alpn, allow_insecure, mode)
        if not stream:
            return None
        return {
            "tag": "proxy",
            "protocol": "vless",
            "settings": {"vnext": [{
                "address": parsed.hostname,
                "port": int(parsed.port or 443),
                "users": [{"id": parsed.username, "encryption": "none"}],
            }]},
            "streamSettings": stream,
        }
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Testing primitives
# ---------------------------------------------------------------------------

async def test_ping_only(link, local_port, semaphore):
    async with semaphore:
        outbound = parse_vless_to_outbound(link)
        if not outbound:
            return None

        cfg_path = f"/tmp/xray_p_{local_port}.json"
        with open(cfg_path, "w") as f:
            json.dump({
                "log": {"loglevel": "none"},
                "inbounds": [{
                    "tag": "socks-in", "port": local_port, "listen": "127.0.0.1",
                    "protocol": "socks", "settings": {"udp": False},
                }],
                "outbounds": [outbound],
            }, f)

        proc = await asyncio.create_subprocess_exec(
            "./xray", "run", "-config", cfg_path,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            await asyncio.sleep(0.5)
            if proc.returncode is not None:
                return None
            start = time.perf_counter()
            curl = await asyncio.create_subprocess_exec(
                "curl", "-s", "-k", "-o", "/dev/null", "-w", "%{http_code}",
                "--socks5", f"127.0.0.1:{local_port}",
                "--max-time", "3",
                "http://cp.cloudflare.com/generate_204",
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            )
            stdout, _ = await curl.communicate()
            if stdout.decode().strip() in ("200", "204"):
                ping = int((time.perf_counter() - start) * 1000)
                return {"config": link, "ping": ping, "net": get_link_net_type(link)}
        except Exception:
            pass
        finally:
            try:
                proc.terminate()
                await proc.wait()
            except Exception:
                pass
            if os.path.exists(cfg_path):
                os.remove(cfg_path)
        return None


async def sustained_test(link, local_port, semaphore):
    async with semaphore:
        outbound = parse_vless_to_outbound(link)
        if not outbound:
            return None

        cfg_path = f"/tmp/xray_sus_{local_port}.json"
        with open(cfg_path, "w") as f:
            json.dump({
                "log": {"loglevel": "none"},
                "inbounds": [{
                    "tag": "socks-in", "port": local_port, "listen": "127.0.0.1",
                    "protocol": "socks", "settings": {"udp": False},
                }],
                "outbounds": [outbound],
            }, f)

        proc = await asyncio.create_subprocess_exec(
            "./xray", "run", "-config", cfg_path,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        samples = []
        bytes_mb = 0.0
        try:
            await asyncio.sleep(0.6)
            if proc.returncode is not None:
                return None
            for _ in range(12):
                curl = await asyncio.create_subprocess_exec(
                    "curl", "-s", "-L", "-k", "-o", "/dev/null",
                    "-w", "%{http_code}:%{size_download}:%{speed_download}",
                    "--socks5", f"127.0.0.1:{local_port}",
                    "--max-time", "5",
                    "https://speed.cloudflare.com/__down?bytes=5000000",
                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                )
                out, _ = await curl.communicate()
                parts = out.decode().strip().split(":")
                if len(parts) == 3 and parts[0] == "200":
                    try:
                        size_bytes = float(parts[1])
                        speed_bps = float(parts[2])
                        bytes_mb += size_bytes / 1_000_000
                        samples.append(round(speed_bps * 8 / 1_000_000, 2))
                    except ValueError:
                        pass
        except Exception:
            pass
        finally:
            try:
                proc.terminate()
                await proc.wait()
            except Exception:
                pass
            if os.path.exists(cfg_path):
                os.remove(cfg_path)

        if not samples:
            return {"peak_mbps": 0.0, "tail_mbps": 0.0, "bytes_mb": round(bytes_mb, 1),
                    "verdict": "dead", "samples": []}

        peak = max(samples)
        tail = sum(samples[-3:]) / min(3, len(samples))
        if peak <= 0:
            verdict = "dead"
        else:
            ratio = tail / peak
            if ratio < 0.15:
                verdict = "cut_early"
            elif ratio < 0.40:
                verdict = "cut_slow"
            elif bytes_mb > 55:
                verdict = "unlimited"
            else:
                verdict = "stable"

        return {
            "peak_mbps": round(peak, 2),
            "tail_mbps": round(tail, 2),
            "bytes_mb": round(bytes_mb, 1),
            "verdict": verdict,
            "samples": samples,
        }


async def scan_pool_unlimited(pool, max_seconds=None):
    if max_seconds is None:
        max_seconds = min(240, max(60, remaining() - 180))
    alive = []
    scanned = 0
    start_t = time.time()
    sem = asyncio.Semaphore(MAX_PARALLEL)
    for i in range(0, len(pool), CHUNK_SIZE):
        if (time.time() - start_t) > max_seconds or remaining() < 180:
            break
        chunk = pool[i:i + CHUNK_SIZE]
        tasks = [test_ping_only(cfg, 20000 + idx, sem) for idx, cfg in enumerate(chunk)]
        results = await asyncio.gather(*tasks)
        alive.extend([r for r in results if r is not None])
        scanned += len(chunk)
    return alive, scanned


async def measure_jitter(link, local_port):
    times = []
    for _ in range(3):
        r = await test_ping_only(link, local_port, asyncio.Semaphore(1))
        if r:
            times.append(r["ping"])
    if len(times) >= 2:
        return max(times) - min(times)
    return None


# ---------------------------------------------------------------------------
# SNI variant matrix
# ---------------------------------------------------------------------------

def strip_sni_host(link):
    try:
        p = urllib.parse.urlparse(link)
        q = urllib.parse.parse_qs(p.query, keep_blank_values=True)
        q.pop("sni", None)
        q.pop("host", None)
        new_q = urllib.parse.urlencode(q, doseq=True)
        return urllib.parse.urlunparse(p._replace(query=new_q))
    except Exception:
        return link


def build_sni_variants(link, front_domain):
    base = strip_sni_host(link)
    sep = "&" if "?" in base else "?"
    return {
        "canonical": f"{base}{sep}sni={front_domain}&host={front_domain}",
        "sni_only":  f"{base}{sep}sni={front_domain}&host=random.example.com",
    }


async def detect_charging_axis(link, front_domain, local_port):
    variants = build_sni_variants(link, front_domain)
    sem = asyncio.Semaphore(1)
    canonical = await test_ping_only(variants["canonical"], local_port, sem)
    if not canonical:
        return "unreliable"
    sni_only = await test_ping_only(variants["sni_only"], local_port + 1, sem)
    return "sni" if sni_only else "sni_host"


# ---------------------------------------------------------------------------
# Sources
# ---------------------------------------------------------------------------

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
    sources_ok = 0
    headers = {"User-Agent": "Mozilla/5.0"}
    async with aiohttp.ClientSession(headers=headers) as session:
        tasks = [session.get(url, timeout=aiohttp.ClientTimeout(total=12)) for url in CONFIG_SOURCES]
        responses = await asyncio.gather(*tasks, return_exceptions=True)
        for resp in responses:
            if isinstance(resp, aiohttp.ClientResponse) and resp.status == 200:
                sources_ok += 1
                try:
                    text = await resp.text()
                    for link in decode_vless_only(text):
                        links.add(link)
                except Exception:
                    pass
    return list(links), sources_ok


# ---------------------------------------------------------------------------
# Telegram
# ---------------------------------------------------------------------------

async def send_telegram_arabic(text):
    url = f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage"
    keyboard = {
        "inline_keyboard": [
            [{"text": "🎯 فحص IPs أودي [GitHub v2]", "callback_data": "gh_clean_ips"}],
            [{"text": "🌐 فحص الدومينات (60ث) [GitHub v2]", "callback_data": "gh_domains"}],
            [
                {"text": "⚡ فحص IPs [Northflank]", "callback_data": "nf_ips"},
                {"text": "🔥 فحص الدومينات [Northflank]", "callback_data": "nf_domains"},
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
    try:
        async with aiohttp.ClientSession() as session:
            await session.post(url, json=payload, timeout=aiohttp.ClientTimeout(total=15))
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

async def refresh_cf_pool():
    candidates = sample_cf_ips(20)
    live = []
    sem = asyncio.Semaphore(15)

    async def check(ip):
        async with sem:
            if await tcp_reachable(ip, 443, 2):
                live.append(ip)

    await asyncio.gather(*[check(ip) for ip in candidates])
    existing = load_cf_pool()
    merged = list(dict.fromkeys(live + existing))[:20]
    save_json(CF_POOL_PATH, merged)
    return merged


async def run_scanner():
    front_domains = load_front_domains()
    stats = load_json(STATS_PATH, {"runs": []})

    # Phase 1 — discovery
    discovered = await discover_fronts(front_domains)
    new_domains = len(discovered)

    # Phase 2 — refresh CF pool (clean_ip mode)
    cf_pool = await refresh_cf_pool() if SCAN_MODE == "clean_ip" else load_cf_pool()

    if not os.path.exists("./xray"):
        await send_telegram_arabic("❌ ملف <code>./xray</code> غير موجود!")
        return

    # Phase 3 — fetch raw sources
    raw_links, sources_ok = await fetch_all_sources()
    if not raw_links:
        await send_telegram_arabic("⚠️ تعذر جلب روابط VLESS من المصادر حالياً.")
        save_json(FRONT_DOMAINS_PATH, front_domains)
        return
    random.shuffle(raw_links)

    # Phase 4 — target selection
    if SCAN_MODE == "custom_ip" and CUSTOM_IP and is_valid_public_host(CUSTOM_IP):
        targets = [CUSTOM_IP]
        mode_title = f"المخصص ({CUSTOM_IP})"
        prefix = "OodiCustom"
    elif SCAN_MODE in ("domain_exploit", "three_domains"):
        alive = [(d, e) for d, e in front_domains.items() if e.get("verdict") != "dead"]
        alive.sort(key=lambda x: -x[1].get("best_tail_mbps", 0))
        targets = [d for d, _ in alive[:10]]
        if not targets:
            targets = ["twitter.com", "adjust-api.food.baly.iq", "tiktok.edns.space"]
        mode_title = "الدومينات المكتشفة"
        prefix = "OodiDom"
    else:
        targets = cf_pool
        mode_title = "IPs أودي (ديناميكي)"
        prefix = "OodiIP"

    # Phase 5 — target sanity (TCP)
    live_targets = []
    for t in targets:
        ok = await tcp_reachable(t, 443, 2)
        if not ok:
            ok = await tcp_reachable(t, 8443, 2)
        if ok:
            live_targets.append(t)
        elif t in front_domains:
            front_domains[t]["suspect_round"] = now_iso()
    targets = live_targets
    if not targets:
        await send_telegram_arabic("⚠️ لا توجد بوابات فعّالة. تم إنهاء الفحص.")
        save_json(FRONT_DOMAINS_PATH, front_domains)
        return

    # Phase 6 — build candidates
    seen = set()
    xhttp_c = []
    other_c = []
    for link in raw_links:
        for front in targets:
            axis = front_domains.get(front, {}).get("charging_axis")
            mod = build_front_candidate(link, front, charging_axis=axis)
            if mod and mod not in seen:
                seen.add(mod)
                if get_link_net_type(mod) == "xhttp":
                    xhttp_c.append(mod)
                else:
                    other_c.append(mod)
    random.shuffle(xhttp_c)
    random.shuffle(other_c)
    candidates = (xhttp_c + other_c)[:400]
    total_candidates = len(candidates)
    if not candidates:
        await send_telegram_arabic("⚠️ لم يتم العثور على روابط VLESS + TLS مرشحة.")
        save_json(FRONT_DOMAINS_PATH, front_domains)
        return

    # Phase 7 — Xray ping pool
    alive_links, scanned_count = await scan_pool_unlimited(candidates)
    xray_pass = len(alive_links)

    if not alive_links:
        await send_telegram_arabic(
            f"⚠️ <b>تقرير ({mode_title}):</b>\n"
            f"• الإجمالي: <b>{len(raw_links)}</b> | بوابات فعّالة: <b>{len(targets)}</b>\n"
            f"• مرشحين: <b>{total_candidates}</b> | عبروا Xray: <b>0</b>"
        )
        save_json(FRONT_DOMAINS_PATH, front_domains)
        return

    # Phase 8 — shortlist + sustained
    alive_links.sort(key=lambda x: x["ping"])
    shortlist = alive_links[:6]
    sus_sem = asyncio.Semaphore(3)
    sus_results = await asyncio.gather(*[
        sustained_test(item["config"], 24000 + i, sus_sem)
        for i, item in enumerate(shortlist)
    ])

    tested = []
    for item, sus in zip(shortlist, sus_results):
        if sus is None:
            continue
        item.update({
            "peak_mbps": sus["peak_mbps"],
            "tail_mbps": sus["tail_mbps"],
            "bytes_mb": sus["bytes_mb"],
            "verdict": sus["verdict"],
            "samples": sus["samples"],
            "jitter_ms": None,
        })
        item["suspicious"] = (
            item.get("ping", 999) < 5
            or item.get("peak_mbps", 0) > 500
        )
        tested.append(item)

    # Phase 9 — aggregate per domain (once per domain, strict transitions)
    domain_results = {}
    for item in tested:
        domain = link_domain(item["config"])
        if not domain:
            continue
        bucket = domain_results.setdefault(domain, {
            "tested": 0, "alive": 0, "peak": 0.0, "tail": 0.0, "verdicts": {},
        })
        bucket["tested"] += 1
        if item.get("peak_mbps", 0) > 0:
            bucket["alive"] += 1
            bucket["peak"] = max(bucket["peak"], item["peak_mbps"])
            bucket["tail"] = max(bucket["tail"], item["tail_mbps"])
        v = item.get("verdict", "dead")
        bucket["verdicts"][v] = bucket["verdicts"].get(v, 0) + 1

    for domain, agg in domain_results.items():
        ensure_front_domain(front_domains, domain)
        entry = front_domains[domain]
        run_verdict = pick_domain_verdict(agg["verdicts"])
        update_domain_state(entry, run_verdict, agg["peak"], agg["tail"])

    # Phase 10 — charging axis for top domains (only if time remains)
    if remaining() > 120:
        for domain in list(domain_results.keys())[:3]:
            if front_domains[domain].get("charging_axis"):
                continue
            for item in tested:
                if link_domain(item["config"]) == domain:
                    try:
                        axis = await detect_charging_axis(item["config"], domain, 27000 + abs(hash(domain)) % 100)
                        front_domains[domain]["charging_axis"] = axis
                    except Exception:
                        pass
                    break

    # Phase 11 — jitter for top 3
    if remaining() > 90:
        for i, item in enumerate(tested[:3]):
            try:
                j = await measure_jitter(item["config"], 28000 + i)
                item["jitter_ms"] = j
                if j == 0:
                    item["suspicious"] = True
            except Exception:
                pass

    # Phase 12 — sort
    tested.sort(key=lambda x: (
        VERDICT_RANK.get(x.get("verdict", ""), 9),
        -x.get("tail_mbps", 0),
        x.get("ping", 999),
    ))
    top = tested[:5]

    # Phase 13 — subscription artifacts
    links_out = []
    for item in top:
        base = item["config"].split("#")[0]
        domain = link_domain(base) or "unknown"
        tag = f"{prefix}_{domain.replace('.', '_')}_{item.get('tail_mbps', 0)}Mbps_{item.get('ping', 0)}ms"
        links_out.append(f"{base}#{tag}")
    plain = "\n".join(links_out) + ("\n" if links_out else "")
    b64 = base64.b64encode(plain.encode()).decode() if plain else ""

    os.makedirs(SUB_DIR, exist_ok=True)
    with open(os.path.join(SUB_DIR, "plain.txt"), "w") as f:
        f.write(plain)
    with open(os.path.join(SUB_DIR, "base64.txt"), "w") as f:
        f.write(b64)

    # Phase 14 — append stats, compute run_number
    stats["runs"].append({
        "ts": now_iso(),
        "sources_ok": sources_ok,
        "sources_total": len(CONFIG_SOURCES),
        "raw_links": len(raw_links),
        "candidates": total_candidates,
        "xray_pass": xray_pass,
        "sustained_pass": len(tested),
        "new_domains": new_domains,
        "deaths_this_week": sum(1 for e in front_domains.values() if e.get("verdict") == "dead"),
        "wall_seconds": int(time.time() - RUN_START),
    })
    run_number = len(stats["runs"])
    save_json(STATS_PATH, stats)

    # Phase 15 — report.json
    report = {
        "generated_at": now_iso(),
        "run_number": run_number,
        "domains": front_domains,
        "top_links": [
            {
                "link": it["config"],
                "domain": link_domain(it["config"]),
                "verdict": it.get("verdict", ""),
                "peak_mbps": it.get("peak_mbps", 0),
                "tail_mbps": it.get("tail_mbps", 0),
                "ping": it.get("ping", 0),
                "charging_axis": front_domains.get(link_domain(it["config"]), {}).get("charging_axis"),
            } for it in top
        ],
        "stats": {
            "raw_links": len(raw_links),
            "candidates": total_candidates,
            "xray_pass": xray_pass,
            "sustained_pass": len(tested),
        },
    }
    with open(os.path.join(SUB_DIR, "report.json"), "w") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)

    # Phase 16 — save state
    save_json(FRONT_DOMAINS_PATH, front_domains)

    # Phase 17 — Telegram report
    lines = []
    alerts = []
    for d, e in front_domains.items():
        al = e.get("deprecation_alert")
        if al:
            alerts.append(
                f"⚠️ تنبيه: {d} انخفض tail من {al['from_mbps']}Mbps إلى {al['to_mbps']}Mbps."
            )
    for a in alerts:
        lines.append(a)
    if alerts:
        lines.append("")

    lines.append(f"✅ <b>أسرع {len(top)} روابط ({mode_title}):</b>")
    lines.append(
        f"📊 إجمالي: <b>{len(raw_links)}</b> | مرشحين: <b>{total_candidates}</b> | "
        f"Xray: <b>{xray_pass}</b> | مستقر: <b>{len(tested)}</b> "
        f"({int(time.time() - RUN_START)}ث)"
    )
    lines.append("")

    for item in top:
        base = item["config"].split("#")[0]
        domain = link_domain(base) or "?"
        v = item.get("verdict", "?")
        flag = "⚠️" if item.get("suspicious") else ("✅" if v in ("stable", "unlimited") else "🔸")
        tag = f"{prefix}_{domain.replace('.', '_')}_{item.get('tail_mbps', 0)}Mbps"
        lines.append(f"{flag} <code>{base}#{tag}</code>")

    lines.append("")
    lines.append("📊 <b>حالة الدومينات (60ث):</b>")
    for d, b in sorted(domain_results.items(), key=lambda x: -x[1]["tail"]):
        worst = max(b["verdicts"].keys(), key=lambda v: VERDICT_RANK.get(v, 9)) if b["verdicts"] else "?"
        emoji = "✅" if worst in ("stable", "unlimited") else ("🔸" if worst == "recovering" else "⚠️")
        lines.append(
            f"• {d} — {b['alive']}/{b['tested']} {emoji} peak {b['peak']}Mbps tail {b['tail']}Mbps ({worst})"
        )

    lines.append("")
    stable_doms = [d for d, e in front_domains.items() if e.get("verdict") in ("stable", "unlimited")]
    if stable_doms:
        best = max(stable_doms, key=lambda d: front_domains[d].get("best_tail_mbps", 0))
        lines.append(
            f"🔄 توصية الاستخدام: هذا الأسبوع استخدم <b>{best}</b> — أفضل tail "
            f"{front_domains[best].get('best_tail_mbps', 0)}Mbps. بدّل بين الروابط الثلاثة الأولى يومياً."
        )
    else:
        lines.append(
            "🔄 توصية الاستخدام: كل الدومينات الحالية تحاسب تدريجياً. "
            "استخدم للتصفح الخفيف فقط، وبدّل بين الروابط الثلاثة الأولى يومياً."
        )

    await send_telegram_arabic("\n".join(lines))


async def main():
    try:
        await run_scanner()
    except Exception as e:
        try:
            await send_telegram_arabic(f"❌ حدث خطأ أثناء تشغيل الفحص:\n<code>{str(e)}</code>")
        except Exception:
            pass


if __name__ == "__main__":
    asyncio.run(main())
