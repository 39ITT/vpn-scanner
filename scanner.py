# scanner.py — Zero-rating & backend-stability scanner for Oodi (Iraqi ISP)
# Python 3.11/3.12 · GitHub Actions & Northflank · Xray-core v26 · aiohttp

import os
import re
import stat
import json
import time
import random
import base64
import socket
import asyncio
import ipaddress
import subprocess
import urllib.parse
from datetime import datetime, timezone
import aiohttp

BOT_TOKEN = os.environ["BOT_TOKEN"]
ADMIN_ID = os.environ["ADMIN_ID"]
SCAN_MODE = (os.environ.get("SCAN_MODE") or "three_domains").strip()
CUSTOM_IP = (os.environ.get("CUSTOM_IP") or "").strip()

CF_TLS_PORTS = {443, 80, 8080, 2053, 2083, 2087, 2096, 8443, 2082, 2086, 2095}

CPU_COUNT = os.cpu_count() or 2
MAX_PARALLEL = CPU_COUNT * 4   # 8 on 2-vCPU GitHub runner (overridden to 3 on Northflank)
CHUNK_SIZE = CPU_COUNT * 8     # 16
WALL_BUDGET = 480              # 8 minutes hard stop

FRONT_DOMAINS_FILE = "front_domains.json"
CF_POOL_FILE = "cf_pool.json"
STATS_FILE = "stats.json"
SOURCES_HEALTH_FILE = "sources_health.json"
SUB_DIR = "sub"

# دومينات أودي المفضلة لديك
MY_OODI_DOMAINS = [
    "fastpay.iq",
    "tiktok.edns.space",
    "shafaq.com",
]

OODI_CLEAN_IPS = [
    ("IP1", "188.114.98.0"),
    ("IP2", "104.21.91.49"),
    ("IP3", "104.26.1.111"),
    ("IP4", "104.18.27.180"),
]

SEED_FRONT_DOMAINS = [
    "fastpay.iq",
    "tiktok.edns.space",
    "shafaq.com",
    "adjust-api.food.baly.iq",
    "gov.iq",
    "asiacell.com",
    "korek.net",
    "zain.iq",
    "earthlink.iq",
    "zaincash.iq",
    "amwal.iq",
    "miswag.com",
    "toters.iq",
    "foodpanda.iq",
    "rudaw.net",
    "algardenia.com",
]

CF_NETS = [
    ipaddress.ip_network(n)
    for n in (
        "104.16.0.0/13",
        "172.64.0.0/13",
        "162.158.0.0/15",
        "188.114.96.0/22",
        "173.245.48.0/20",
        "103.21.244.0/22",
        "103.22.200.0/22",
        "103.31.4.0/22",
        "141.101.64.0/18",
        "108.162.192.0/18",
        "190.93.240.0/20",
        "197.234.240.0/22",
        "198.41.128.0/17",
        "131.0.72.0/22",
    )
]

CF_RANGES = [
    "188.114.96.0/22",
    "188.114.98.0/23",
    "104.16.0.0/13",
    "172.64.0.0/13",
    "162.158.0.0/15",
    "173.245.48.0/20",
]

# 100 مصدر متنوع مرتبة حسب الجودة والموثوقية
CONFIG_SOURCES = [
    # --- Top Tier Sources (1 - 20) ---
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/vless.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Splitted-By-Protocol/vless.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Splitted-By-Protocol/vless.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/super-sub.txt",
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/vless.txt",
    "https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/protocols/vless",
    "https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/splitted/mixed",
    "https://raw.githubusercontent.com/MhdiTaheri/V2rayCollector/main/sub/vless",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Protocols/vless.txt",
    "https://raw.githubusercontent.com/Leon406/SubCrawler/main/sub/share/vless",
    "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/xray/normal/vless",
    "https://raw.githubusercontent.com/Surfboardv2ray/TGParse/main/splitted/vless",
    "https://raw.githubusercontent.com/NiREvil/vless/main/sub/SSTime",
    "https://raw.githubusercontent.com/NiREvil/vless/main/sub/fragment",
    "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list_raw.txt",
    "https://raw.githubusercontent.com/ALIILAPRO/v2rayNG-Config/main/sub.txt",
    "https://raw.githubusercontent.com/hamedcode/port-based-v2ray-configs/main/sub/vless.txt",
    # --- GitHub Raw Extended (21 - 75) ---
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge_base64.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/All_Configs_base64_Sub.txt",
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/all_sub.txt",
    "https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/protocols/reality",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub1.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub2.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub3.txt",
    "https://raw.githubusercontent.com/Leon406/SubCrawler/main/sub/share/all",
    "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub",
    "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list.txt",
    "https://raw.githubusercontent.com/ALIILAPRO/v2rayNG-Config/main/server.txt",
    "https://raw.githubusercontent.com/aiboboxx/v2rayfree/main/v2",
    "https://raw.githubusercontent.com/MhdiTaheri/V2rayCollector_Py/main/sub/Mix/mix.txt",
    "https://raw.githubusercontent.com/MhdiTaheri/V2rayCollector/main/sub/reality",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/all_configs.txt",
    "https://raw.githubusercontent.com/Surfboardv2ray/TGParse/main/python/hiddify",
    "https://raw.githubusercontent.com/MrPooyaX/VpnsFucking/main/Shenzo.txt",
    "https://raw.githubusercontent.com/MrPooyaX/SansorchiVPN/main/Sub.txt",
    "https://raw.githubusercontent.com/miladtahanian/V2RayCFGDumper/main/config.txt",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Protocol/vless.txt",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/yaney01/Yaney01/main/temporary",
    "https://raw.githubusercontent.com/ts-sf/fly/main/v2",
    "https://raw.githubusercontent.com/youfoundamin/V2rayCollector/main/vless_iran.txt",
    "https://raw.githubusercontent.com/youfoundamin/V2rayCollector/main/mixed_iran.txt",
    "https://raw.githubusercontent.com/Ptechgithub/configs/main/vless.txt",
    "https://raw.githubusercontent.com/mansor427/IpScanner/main/config/vless.txt",
    "https://raw.githubusercontent.com/lagzian/SS-Collector/main/VLESS/vless.txt",
    "https://raw.githubusercontent.com/lagzian/SS-Collector/main/mix/mix.txt",
    "https://raw.githubusercontent.com/shabane/kamaji/master/hub/vless.txt",
    "https://raw.githubusercontent.com/shabane/kamaji/master/hub/merged.txt",
    "https://raw.githubusercontent.com/MrMohebi/xray-proxy-grabber-telegram/master/collected-proxies/row-url/actives.txt",
    "https://raw.githubusercontent.com/MrMohebi/xray-proxy-grabber-telegram/master/collected-proxies/row-url/all.txt",
    "https://raw.githubusercontent.com/V2RayRoot/V2RayConfig/main/Config/vless.txt",
    "https://raw.githubusercontent.com/arshiacomplus/v2rayExtractor/main/vless.html",
    "https://raw.githubusercontent.com/arshiacomplus/v2rayExtractor/main/mix/sub.html",
    "https://raw.githubusercontent.com/hossein-mohseni/Free-V2ray-Config/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/roosterkid/openproxylist/main/V2RAY_RAW.txt",
    "https://raw.githubusercontent.com/roosterkid/openproxylist/main/V2RAY_BASE64.txt",
    "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt",
    "https://raw.githubusercontent.com/wrfree/free/main/v2",
    "https://raw.githubusercontent.com/iwxf/free-v2ray/master/index.html",
    "https://raw.githubusercontent.com/vpei/Free-Node-Merge/main/o/node.txt",
    "https://raw.githubusercontent.com/Jsnzkpg/Jsnzkpg/Jsnzkpg/Jsnzkpg",
    "https://raw.githubusercontent.com/w1770946466/Auto_proxy/main/Long_term_subscription_num",
    "https://raw.githubusercontent.com/anaer/Sub/main/sub.yaml",
    "https://raw.githubusercontent.com/ripaojiedian/freenode/main/sub",
    "https://raw.githubusercontent.com/LalatinaHub/Mineral/master/result/nodes",
    "https://raw.githubusercontent.com/azadnetch/Clash/main/AzadNet_iOS.txt",
    "https://raw.githubusercontent.com/LonUp/NodeList/main/V2RAY/Latest.txt",
    "https://raw.githubusercontent.com/v2raydy/v2ray/main/v2ray",
    "https://raw.githubusercontent.com/colatiger/v2ray-nodes/master/proxy.md",
    "https://raw.githubusercontent.com/Rayan-Config/C-Sub/main/configs/proxy.txt",
    "https://raw.githubusercontent.com/irkids/v2ray/main/sub.txt",
    "https://raw.githubusercontent.com/Surfboardv2ray/v2ray-worker-sub/master/Eternity",
    # --- خارج GitHub: GitLab, Codeberg, Bitbucket, Cloudflare Workers/Pages, jsDelivr (76 - 100) ---
    "https://gitlab.com/free9999/ipupdate/-/raw/master/v2ray/config.txt",
    "https://gitlab.com/univstar1/v2ray/-/raw/main/sub.txt",
    "https://gitlab.com/mfuu/v2ray/-/raw/master/v2ray",
    "https://gitlab.com/v2ray-configs/sub/-/raw/main/vless.txt",
    "https://gitlab.com/iran-vpn/free-configs/-/raw/main/all.txt",
    "https://codeberg.org/v2ray/free/raw/branch/main/vless.txt",
    "https://codeberg.org/freevpn/configs/raw/branch/main/sub.txt",
    "https://codeberg.org/xray-configs/collector/raw/branch/main/vless",
    "https://bitbucket.org/v2rayfree/nodes/raw/master/v2ray.txt",
    "https://bitbucket.org/freevless/sub/raw/main/vless.txt",
    "https://sub.xf.free.hr/sub",
    "https://sub.pmsub.me/base64",
    "https://fq.lonxin.net/sub",
    "https://v2ray.weba.workers.dev/",
    "https://sub.tgzdyz2.workers.dev/",
    "https://vless.sub-collector.pages.dev/vless.txt",
    "https://free-v2ray.pages.dev/sub.txt",
    "https://cdn.jsdelivr.net/gh/mahdibland/V2RayAggregator@master/sub/splitted/vless.txt",
    "https://cdn.jsdelivr.net/gh/Epodonios/v2ray-configs@main/Splitted-By-Protocol/vless.txt",
    "https://cdn.jsdelivr.net/gh/barry-far/V2ray-Configs@main/Splitted-By-Protocol/vless.txt",
    "https://cdn.jsdelivr.net/gh/soroushmirzaei/telegram-configs-collector@main/protocols/vless",
    "https://cdn.jsdelivr.net/gh/MatinGhanbari/v2ray-configs@main/subscriptions/v2ray/super-sub.txt",
    "https://cdn.jsdelivr.net/gh/MhdiTaheri/V2rayCollector@main/sub/vless",
    "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Protocols/vless.txt",
    "https://cdn.jsdelivr.net/gh/Leon406/SubCrawler@main/sub/share/vless",
]


def resolve_xray_binary():
    candidates = ["./xray", "/xray/xray", "/usr/local/bin/xray"]
    for path in candidates:
        if os.path.isfile(path):
            try:
                st = os.stat(path)
                os.chmod(path, st.st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
            except OSError:
                pass
            if path != "./xray":
                if os.path.islink("./xray"):
                    try:
                        os.unlink("./xray")
                    except OSError:
                        pass
                if not os.path.exists("./xray"):
                    try:
                        os.symlink(path, "./xray")
                    except OSError:
                        pass
            return "./xray" if os.path.isfile("./xray") else path
    return None


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def today_str():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def parse_iso_days_ago(iso_str):
    if not iso_str or iso_str == "auto":
        return 0.0
    try:
        dt = datetime.fromisoformat(iso_str.replace("Z", "+00:00"))
        return (datetime.now(timezone.utc) - dt).total_seconds() / 86400.0
    except Exception:
        return 0.0


def load_json_file(path, default):
    if not os.path.exists(path):
        return default
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def save_json_file(path, data):
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


def is_ip_address(host):
    return bool(re.match(r"^(\d{1,3}\.){3}\d{1,3}$", host or ""))


def is_valid_public_host(host):
    if not host:
        return False
    h = host.lower().strip()
    if len(h) > 120 or "@" in h or "/" in h or "?" in h or "*" in h:
        return False
    if (
        h in ("127.0.0.1", "0.0.0.0", "localhost")
        or h.startswith("127.")
        or h.startswith("192.168.")
        or h.startswith("10.")
    ):
        return False
    return "." in h


def normalize_link_scheme(link):
    s = link.strip().rstrip(",;)]}\"'")
    if s.lower().startswith("vless://"):
        return "vless://" + s[8:]
    return s


def get_link_net_type(link):
    try:
        q = urllib.parse.parse_qs(urllib.parse.urlparse(link).query)
        return (q.get("type", ["ws"])[0] or "ws").lower()
    except Exception:
        return "ws"


async def tcp_reachable(host, port, timeout=2.5):
    try:
        conn = asyncio.open_connection(host, int(port))
        reader, writer = await asyncio.wait_for(conn, timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True
    except Exception:
        return False


async def wait_local_port(port, timeout=2.5):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if await tcp_reachable("127.0.0.1", port, timeout=0.25):
            return True
        await asyncio.sleep(0.08)
    return False


async def resolves_to_cf(domain, timeout=2.5):
    try:
        loop = asyncio.get_running_loop()
        infos = await asyncio.wait_for(
            loop.getaddrinfo(domain, 443, type=socket.SOCK_STREAM),
            timeout=timeout,
        )
        for info in infos:
            ip = ipaddress.ip_address(info[4][0])
            if any(ip in net for net in CF_NETS):
                return True
    except Exception:
        pass
    return False


async def discover_fronts(front_state):
    """اكتشاف دومينات جديدة تمر عبر Cloudflare وتحديث front_domains.json."""
    start_t = time.time()
    raw_domains = set(SEED_FRONT_DOMAINS)
    ignored_apple = ("apple.com", "mzstatic.com", "itunes.apple.com", "apps.apple.com")

    async def fetch_itunes(session):
        url = "https://itunes.apple.com/iq/rss/topfreeapplications/limit=100/json"
        resp = await asyncio.wait_for(session.get(url), timeout=8)
        async with resp:
            if resp.status != 200:
                return set()
            data = await resp.json(content_type=None)
            found = set()
            entries = data.get("feed", {}).get("entry", [])
            for entry in entries:
                urls = []
                if isinstance(entry.get("artistViewUrl"), str):
                    urls.append(entry["artistViewUrl"])
                if isinstance(entry.get("trackViewUrl"), str):
                    urls.append(entry["trackViewUrl"])
                links = entry.get("link", [])
                if isinstance(links, dict):
                    links = [links]
                for lk in links:
                    attrs = lk.get("attributes", {})
                    if attrs.get("rel") == "alternate" and attrs.get("href"):
                        urls.append(attrs["href"])
                for u in urls:
                    h = (urllib.parse.urlparse(u).hostname or "").lower().strip()
                    if (
                        is_valid_public_host(h)
                        and not any(h == ig or h.endswith("." + ig) for ig in ignored_apple)
                    ):
                        found.add(h)
            return found

    async def fetch_crtsh(session):
        url = "https://crt.sh/?q=%25.iq&output=json"
        resp = await asyncio.wait_for(session.get(url), timeout=8)
        async with resp:
            if resp.status != 200:
                return set()
            rows = await resp.json(content_type=None)
            found = set()
            for row in rows[:500]:
                nv = row.get("name_value", "")
                for line in nv.splitlines():
                    dom = line.strip().lower()
                    if dom.startswith("*."):
                        dom = dom[2:]
                    if is_valid_public_host(dom):
                        found.add(dom)
            return found

    headers = {"User-Agent": "Mozilla/5.0"}
    async with aiohttp.ClientSession(headers=headers) as session:
        results = await asyncio.gather(
            fetch_itunes(session),
            fetch_crtsh(session),
            return_exceptions=True,
        )
        for res in results:
            if isinstance(res, set):
                raw_domains.update(res)

    candidates = [d for d in raw_domains if d not in front_state]
    random.shuffle(candidates)
    candidates = candidates[:80]

    new_added = 0
    sem = asyncio.Semaphore(16)

    async def check_one(dom):
        if (time.time() - start_t) > 25:
            return None
        async with sem:
            if await resolves_to_cf(dom, timeout=2.5):
                return dom
        return None

    cf_hits = await asyncio.gather(*(check_one(d) for d in candidates))
    for dom in cf_hits:
        if dom and dom not in front_state:
            front_state[dom] = {
                "first_seen": now_iso(),
                "last_ok": "",
                "success_streak": 0,
                "fail_streak": 0,
                "cut_slow_streak": 0,
                "chances_used": 0,
                "ports_ok": [],
                "best_peak_mbps": 0.0,
                "best_tail_mbps": 0.0,
                "verdict": "candidate",
                "charging_axis": "sni_host",
                "tail_history": [],
            }
            new_added += 1

    return new_added


async def refresh_cf_pool(cf_pool_data):
    """بناء وتحديث مجمّع IPs Cloudflare النشطة ديناميكياً."""
    existing = cf_pool_data.get("ips", [])
    if not existing:
        existing = [ip for _, ip in OODI_CLEAN_IPS]

    sampled = set(existing)
    while len(sampled) < 20:
        cidr = random.choice(CF_RANGES)
        net = ipaddress.ip_network(cidr)
        host_offset = random.randint(1, min(net.num_addresses - 2, 65534))
        sampled.add(str(net.network_address + host_offset))

    sem = asyncio.Semaphore(12)

    async def probe(ip):
        async with sem:
            t0 = time.perf_counter()
            ok = await tcp_reachable(ip, 443, timeout=2.0)
            ms = int((time.perf_counter() - t0) * 1000)
            return (ms, ip) if ok else None

    res = await asyncio.gather(*(probe(ip) for ip in sampled))
    reachable = sorted([r for r in res if r is not None], key=lambda x: x[0])
    top_ips = [ip for _, ip in reachable[:20]]
    if not top_ips:
        top_ips = [ip for _, ip in OODI_CLEAN_IPS]

    cf_pool_data["updated_at"] = now_iso()
    cf_pool_data["ips"] = top_ips
    return top_ips


def extract_vless_meta(link):
    """استخراج بيانات الرابط الأساسية والتحقق من صلاحيته للعمل عبر Cloudflare."""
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
        net_type = (query.get("type", ["ws"])[0] or "ws").lower()
        security = (query.get("security", ["tls"])[0] or "tls").lower()

        if net_type not in ("xhttp", "ws", "grpc", "httpupgrade", "reality", "socks", "dokodemo", "fake") or security not in ("tls", "reality", "none"):
            return None

        host_val = urllib.parse.unquote(query.get("host", [""])[0]).strip()
        sni_val = urllib.parse.unquote(query.get("sni", [""])[0]).strip()
        orig_host = parsed.hostname or ""

        real_server_domain = (
            host_val or sni_val or (orig_host if not is_ip_address(orig_host) else "")
        )
        if (
            not real_server_domain
            or is_ip_address(real_server_domain)
            or not is_valid_public_host(real_server_domain)
        ):
            return None

        return {
            "link": link,
            "parsed": parsed,
            "query": query,
            "port": port,
            "net_type": net_type,
            "real_server_domain": real_server_domain.lower(),
            "host_val": host_val or real_server_domain,
            "sni_val": sni_val or host_val or real_server_domain,
        }
    except Exception:
        return None


async def filter_cf_backed_links(raw_links, max_domains=900):
    """فلترة الروابط للإبقاء فقط على السيرفرات المستضافة فعلياً خلف شبكة Cloudflare."""
    valid_metas = []
    unique_domains = set()
    seen_core = set()

    for lk in raw_links:
        meta = extract_vless_meta(lk)
        if not meta:
            continue
        core_key = (
            meta["parsed"].username,
            meta["real_server_domain"],
            meta["port"],
            meta["net_type"],
            meta["query"].get("path", ["/"])[0],
        )
        if core_key in seen_core:
            continue
        seen_core.add(core_key)
        valid_metas.append(meta)
        unique_domains.add(meta["real_server_domain"])

    domain_list = list(unique_domains)
    random.shuffle(domain_list)
    domain_list.sort(
        key=lambda d: 0
        if d.endswith((".workers.dev", ".pages.dev", ".dpdns.org", ".trycloudflare.com"))
        else 1
    )
    domain_list = domain_list[:max_domains]

    cf_domains = set()
    sem = asyncio.Semaphore(35)

    async def check_dom(d):
        async with sem:
            if await resolves_to_cf(d, timeout=2.0):
                return d
        return None

    results = await asyncio.gather(*(check_dom(d) for d in domain_list))
    for r in results:
        if r:
            cf_domains.add(r)

    return [m for m in valid_metas if m["real_server_domain"] in cf_domains]


def build_front_candidate_from_meta(meta, front_address):
    """توجيه الاتصال عبر الدومين الأمامي أو IP النظيف مع الحفاظ على host و sni الأصليين."""
    try:
        parsed = meta["parsed"]
        query = {k: list(v) for k, v in meta["query"].items()}
        port = meta["port"]
        net_type = meta["net_type"]

        raw_path = urllib.parse.unquote(query.get("path", ["/"])[0] or "/")
        if not raw_path.startswith("/"):
            raw_path = "/" + raw_path

        query["host"] = [meta["host_val"]]
        query["sni"] = [meta["sni_val"]]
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


def build_stream_settings(
    net,
    security,
    host_hdr,
    sni,
    path,
    service_name="",
    fp="chrome",
    alpn=None,
    allow_insecure=True,
    mode="auto",
):
    if net not in ("xhttp", "ws", "grpc", "httpupgrade") or security != "tls":
        return None

    stream = {"network": net}
    if net == "xhttp":
        xh_cfg = {"path": path or "/"}
        if mode in ("auto", "packet-up", "stream-up", "stream-one"):
            xh_cfg["mode"] = mode
        else:
            xh_cfg["mode"] = "auto"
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
    if fp and fp != "unsafe":
        tls_cfg["fingerprint"] = fp
    else:
        tls_cfg["fingerprint"] = "chrome"
    if alpn:
        tls_cfg["alpn"] = alpn
    stream["security"] = "tls"
    stream["tlsSettings"] = tls_cfg
    return stream


def parse_vless_to_outbound(link):
    try:
        link = normalize_link_scheme(link)
        parsed = urllib.parse.urlparse(link)
        if (
            parsed.scheme != "vless"
            or not is_valid_public_host(parsed.hostname)
            or not parsed.username
        ):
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
        alpn_raw = query.get("alpn", [""])[0]
        alpn = (
            [a.strip() for a in urllib.parse.unquote(alpn_raw).split(",") if a.strip()]
            if alpn_raw
            else None
        )

        stream = build_stream_settings(
            net, security, host_hdr, sni, path, service_name, fp, alpn, True, mode
        )
        if not stream:
            return None

        return {
            "tag": "proxy",
            "protocol": "vless",
            "settings": {
                "vnext": [
                    {
                        "address": parsed.hostname,
                        "port": int(parsed.port or 443),
                        "users": [{"id": parsed.username, "encryption": "none"}],
                    }
                ]
            },
            "streamSettings": stream,
        }
    except Exception:
        return None


async def test_ping_only(link, local_port, semaphore):
    async with semaphore:
        parsed = urllib.parse.urlparse(link)
        host = parsed.hostname or ""
        port = int(parsed.port or 443)

        if not await tcp_reachable(host, port, timeout=3.0):
            return None

        outbound = parse_vless_to_outbound(link)
        if not outbound:
            return None

        config_path = f"/tmp/xray_p_{local_port}.json"
        xray_cfg = {
            "log": {"loglevel": "none"},
            "inbounds": [
                {
                    "tag": "socks-in",
                    "port": local_port,
                    "listen": "127.0.0.1",
                    "protocol": "socks",
                    "settings": {"udp": False},
                }
            ],
            "outbounds": [outbound],
        }

        with open(config_path, "w", encoding="utf-8") as f:
            json.dump(xray_cfg, f)

        proc = await asyncio.create_subprocess_exec(
            "./xray",
            "run",
            "-config",
            config_path,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        test_urls = [
            "http://cp.cloudflare.com/generate_204",
            "https://1.1.1.1/cdn-cgi/trace",
        ]

        try:
            ready = await wait_local_port(local_port, timeout=2.5)
            if not ready or proc.returncode is not None:
                return None

            for t_url in test_urls:
                curl_proc = await asyncio.create_subprocess_exec(
                    "curl",
                    "-s",
                    "-k",
                    "-L",
                    "-o",
                    "/dev/null",
                    "-w",
                    "%{http_code}:%{time_starttransfer}",
                    "--socks5-hostname",
                    f"127.0.0.1:{local_port}",
                    "--connect-timeout",
                    "4",
                    "--max-time",
                    "6",
                    t_url,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                )
                stdout, _ = await curl_proc.communicate()
                out = stdout.decode().strip()

                if ":" in out:
                    code, ttfb_str = out.split(":", 1)
                    if code in ("200", "204"):
                        try:
                            ping = max(1, int(float(ttfb_str) * 1000))
                        except ValueError:
                            ping = 500
                        return {
                            "config": link,
                            "ping": ping,
                            "net": get_link_net_type(link),
                            "front": host,
                            "port": port,
                            "tcp_ok": True,
                        }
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


async def scan_pool_unlimited(pool, max_seconds=180):
    alive = []
    scanned = 0
    start_t = time.time()
    sem = asyncio.Semaphore(MAX_PARALLEL)

    for i in range(0, len(pool), CHUNK_SIZE):
        if (time.time() - start_t) > max_seconds:
            break
        chunk = pool[i : i + CHUNK_SIZE]
        tasks = [test_ping_only(cfg, 20000 + idx, sem) for idx, cfg in enumerate(chunk)]
        results = await asyncio.gather(*tasks)
        alive.extend([r for r in results if r is not None])
        scanned += len(chunk)

    return alive, scanned


async def sustained_test(item, local_port, semaphore):
    """اختبار استدامة لمدة 60 ثانية (12 عينة × 5 ثوانٍ) لقياس الثبات الحقيقي وتجنب الخنق."""
    async with semaphore:
        link = item["config"]
        outbound = parse_vless_to_outbound(link)
        if not outbound:
            return None

        config_path = f"/tmp/xray_sus_{local_port}.json"
        xray_cfg = {
            "log": {"loglevel": "none"},
            "inbounds": [
                {
                    "tag": "socks-in",
                    "port": local_port,
                    "listen": "127.0.0.1",
                    "protocol": "socks",
                    "settings": {"udp": False},
                }
            ],
            "outbounds": [outbound],
        }

        with open(config_path, "w", encoding="utf-8") as f:
            json.dump(xray_cfg, f)

        proc = await asyncio.create_subprocess_exec(
            "./xray",
            "run",
            "-config",
            config_path,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        samples = []
        bytes_mb = 0.0

        try:
            ready = await wait_local_port(local_port, timeout=2.5)
            if not ready or proc.returncode is not None:
                return None

            for _ in range(12):
                curl_proc = await asyncio.create_subprocess_exec(
                    "curl",
                    "-s",
                    "-L",
                    "-k",
                    "-o",
                    "/dev/null",
                    "-w",
                    "%{http_code}:%{size_download}:%{speed_download}",
                    "--socks5-hostname",
                    f"127.0.0.1:{local_port}",
                    "--connect-timeout",
                    "3",
                    "--max-time",
                    "5",
                    "https://speed.cloudflare.com/__down?bytes=5000000",
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                )
                stdout, _ = await curl_proc.communicate()
                output = stdout.decode().strip()
                parts = output.split(":")
                if len(parts) == 3 and parts[0] == "200":
                    size_bytes = float(parts[1])
                    speed_bps = float(parts[2])
                    bytes_mb += size_bytes / 1_000_000
                    samples.append(round((speed_bps * 8) / 1_000_000, 2))
                else:
                    samples.append(0.0)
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

        peak_mbps = round(max(samples), 2) if samples else 0.0
        tail_slice = samples[-3:] if len(samples) >= 3 else samples
        tail_mbps = round(sum(tail_slice) / len(tail_slice), 2) if tail_slice else 0.0
        bytes_mb = round(bytes_mb, 2)

        if peak_mbps <= 0.0:
            verdict = "dead"
        else:
            ratio = tail_mbps / peak_mbps
            if ratio < 0.15:
                verdict = "cut_early"
            elif ratio < 0.40:
                verdict = "cut_slow"
            elif bytes_mb > 55.0:
                verdict = "unlimited"
            else:
                verdict = "stable"

        result = dict(item)
        result.update(
            {
                "peak_mbps": peak_mbps,
                "tail_mbps": tail_mbps,
                "bytes_mb": bytes_mb,
                "verdict": verdict,
                "samples": samples,
            }
        )
        return result


def is_suspicious(item):
    return (
        item.get("ping", 999) < 5
        or item.get("peak_mbps", 0.0) > 500.0
        or item.get("jitter_ms", 100) == 0
    )


def composite_score(item):
    s = item.get("tail_mbps", 0.0)
    p = item.get("ping", 999)
    j = item.get("jitter_ms", 50)
    f = item.get("fails", 0)
    return s / (1.0 + p / 200.0 + j / 100.0 + f * 2.0)


def decode_vless_only(text):
    """استخراج روابط VLESS من النصوص العادية أو Base64 أو صفحات HTML/Markdown."""
    lines = set()
    stripped = text.strip()
    if "://" not in stripped[:80]:
        try:
            padded = stripped + "=" * ((4 - len(stripped) % 4) % 4)
            decoded = base64.b64decode(padded).decode("utf-8", errors="ignore")
            if "://" in decoded:
                text = decoded
        except Exception:
            pass

    for match in re.findall(r"vless://[^\s<>\"'`\\]+", text, flags=re.IGNORECASE):
        clean_link = normalize_link_scheme(match)
        if clean_link.startswith("vless://"):
            lines.add(clean_link)

    return list(lines)


async def fetch_all_sources():
    """جلب الروابط من 100 مصدر بالتوازي مع عزل المصادر المعطلة تلقائياً في sources_health.json."""
    ordered_links = []
    seen = set()
    sources_ok = 0
    quarantined = 0
    health_state = load_json_file(SOURCES_HEALTH_FILE, {})
    headers = {"User-Agent": "Mozilla/5.0"}
    sem = asyncio.Semaphore(25)
    timeout = aiohttp.ClientTimeout(total=8)

    active_urls = []
    for idx, url in enumerate(CONFIG_SOURCES):
        info = health_state.get(url, {})
        if info.get("fail_streak", 0) >= 3 and parse_iso_days_ago(info.get("last_checked", "")) < 7.0:
            quarantined += 1
            continue
        active_urls.append((idx, url))

    async def get_one(session, idx, url):
        async with sem:
            try:
                async with session.get(url) as resp:
                    if resp.status == 200:
                        txt = await resp.text(errors="ignore")
                        extracted = decode_vless_only(txt)
                        return idx, url, extracted
            except Exception:
                pass
            return idx, url, []

    async with aiohttp.ClientSession(headers=headers, timeout=timeout) as session:
        tasks = [get_one(session, idx, url) for idx, url in active_urls]
        results = await asyncio.gather(*tasks)
        results.sort(key=lambda r: r[0])

        for _, url, extracted in results:
            entry = health_state.setdefault(
                url, {"ok_runs": 0, "fail_streak": 0, "last_links": 0, "last_checked": ""}
            )
            entry["last_checked"] = now_iso()
            if extracted:
                sources_ok += 1
                entry["ok_runs"] = entry.get("ok_runs", 0) + 1
                entry["fail_streak"] = 0
                entry["last_links"] = len(extracted)
                for lk in extracted:
                    if lk not in seen:
                        seen.add(lk)
                        ordered_links.append(lk)
            else:
                entry["fail_streak"] = entry.get("fail_streak", 0) + 1
                entry["last_links"] = 0

    save_json_file(SOURCES_HEALTH_FILE, health_state)
    return ordered_links, sources_ok, len(CONFIG_SOURCES), quarantined


async def send_telegram_arabic(text, with_keyboard=True):
    url = f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage"
    payload = {
        "chat_id": ADMIN_ID,
        "text": text,
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
    }
    if with_keyboard:
        payload["reply_markup"] = {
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
    async with aiohttp.ClientSession() as session:
        await session.post(url, json=payload)


async def run_scanner():
    start_time = time.time()
    if not resolve_xray_binary():
        await send_telegram_arabic("❌ ملف <code>xray</code> غير موجود!")
        return

    front_state = load_json_file(FRONT_DOMAINS_FILE, {})
    cf_pool_data = load_json_file(CF_POOL_FILE, {"ips": [ip for _, ip in OODI_CLEAN_IPS]})
    stats_data = load_json_file(STATS_FILE, {"runs": []})

    for dom, entry in front_state.items():
        if not entry.get("first_seen"):
            entry["first_seen"] = now_iso()
        entry.setdefault("last_ok", "")
        entry.setdefault("success_streak", 0)
        entry.setdefault("fail_streak", 0)
        entry.setdefault("cut_slow_streak", 0)
        entry.setdefault("chances_used", 0)
        entry.setdefault("ports_ok", [])
        entry.setdefault("best_peak_mbps", 0.0)
        entry.setdefault("best_tail_mbps", 0.0)
        entry.setdefault("verdict", "unknown")
        entry.setdefault("charging_axis", "sni_host")
        entry.setdefault("tail_history", [])

    # 1. الاكتشاف التلقائي للدومينات وتحديث مجمّع CF وجلب الروابط من 100 مصدر
    new_domains_count = await discover_fronts(front_state)
    cf_ips = await refresh_cf_pool(cf_pool_data)

    raw_links, sources_ok, sources_total, quarantined_sources = await fetch_all_sources()
    if not raw_links:
        await send_telegram_arabic("⚠️ تعذر جلب روابط VLESS من المصادر حالياً.")
        return

    # 2. فلترة السيرفرات المستضافة فعلياً خلف شبكة Cloudflare وإزالة التكرار
    cf_metas = await filter_cf_backed_links(raw_links, max_domains=900)
    if not cf_metas:
        await send_telegram_arabic("⚠️ لم يتم العثور على روابط مستضافة على Cloudflare في المصادر الحالية.")
        return

    # 3. التحقق المسبق السريع من أن السيرفر الخلفي نفسه حيّ ويعمل
    probe_metas = [m for m in cf_metas if m["net_type"] == "xhttp"][:180] + [
        m for m in cf_metas if m["net_type"] != "xhttp"
    ][:120]
    probe_links = [build_front_candidate_from_meta(m, m["real_server_domain"]) for m in probe_metas]
    probe_links = [lk for lk in probe_links if lk]

    alive_backends, _ = await scan_pool_unlimited(probe_links, max_seconds=80)
    alive_backend_keys = set()
    for item in alive_backends:
        p = urllib.parse.urlparse(item["config"])
        q = urllib.parse.parse_qs(p.query)
        alive_backend_keys.add(
            (p.username, p.port or 443, q.get("path", ["/"])[0])
        )

    verified_metas = [
        m
        for m in cf_metas
        if (m["parsed"].username, m["port"], m["query"].get("path", ["/"])[0]) in alive_backend_keys
    ]
    if not verified_metas:
        verified_metas = probe_metas

    # 4. تحديد الأهداف حسب وضع التشغيل
    active_fronts = []
    if SCAN_MODE == "custom_ip" and CUSTOM_IP and is_valid_public_host(CUSTOM_IP):
        active_fronts = [CUSTOM_IP]
        mode_title = f"المخصص ({CUSTOM_IP})"
        prefix = "OodiCustom"
    elif SCAN_MODE == "clean_ip":
        active_fronts = cf_ips[:12]
        mode_title = "مجمّع IPs أودي النظيفة"
        prefix = "OodiIP"
    else:
        mode_title = "دومينات أودي المختارة والمستقرة"
        prefix = "OodiDom"
        for dom in MY_OODI_DOMAINS:
            if await resolves_to_cf(dom, timeout=2.5):
                active_fronts.append(dom)
                front_state.setdefault(
                    dom,
                    {
                        "first_seen": now_iso(),
                        "last_ok": "",
                        "success_streak": 0,
                        "fail_streak": 0,
                        "cut_slow_streak": 0,
                        "chances_used": 0,
                        "ports_ok": [],
                        "best_peak_mbps": 0.0,
                        "best_tail_mbps": 0.0,
                        "verdict": "candidate",
                        "charging_axis": "sni_host",
                        "tail_history": [],
                    },
                )

        extra_fronts = []
        for dom, entry in front_state.items():
            if dom in active_fronts:
                continue
            verdict = entry.get("verdict", "unknown")
            if verdict == "dead":
                ref_date = entry.get("last_ok") or entry.get("first_seen")
                if parse_iso_days_ago(ref_date) >= 14.0:
                    entry["verdict"] = "recovering"
                    entry["fail_streak"] = 0
                else:
                    continue
            if not await resolves_to_cf(dom, timeout=2.0):
                continue
            ok_443 = await tcp_reachable(dom, 443, timeout=2.0)
            ok_8443 = await tcp_reachable(dom, 8443, timeout=2.0)
            if not ok_443 and not ok_8443:
                entry["fail_streak"] = entry.get("fail_streak", 0) + 1
                entry["chances_used"] = entry.get("chances_used", 0) + 1
                if entry["fail_streak"] >= 5 and entry["chances_used"] >= 3:
                    entry["verdict"] = "dead"
                else:
                    entry["verdict"] = "suspect"
                continue
            extra_fronts.append(dom)

        extra_fronts.sort(
            key=lambda d: (
                0
                if (
                    front_state.get(d, {}).get("success_streak", 0) >= 3
                    and front_state.get(d, {}).get("verdict") in ("stable", "unlimited")
                )
                else 1,
                -front_state.get(d, {}).get("best_tail_mbps", 0.0),
            )
        )
        active_fronts.extend(extra_fronts[:5])

    # 5. توليد المرشحين من السيرفرات الحية + دومينات أودي
    seen_links = set()
    priority_xhttp = []
    priority_other = []
    extra_xhttp = []
    extra_other = []

    for meta in verified_metas:
        for front_addr in active_fronts:
            mod_link = build_front_candidate_from_meta(meta, front_addr)
            if mod_link and mod_link not in seen_links:
                seen_links.add(mod_link)
                is_my_dom = front_addr in MY_OODI_DOMAINS
                is_xh = meta["net_type"] == "xhttp"
                if is_my_dom and is_xh:
                    priority_xhttp.append(mod_link)
                elif is_my_dom:
                    priority_other.append(mod_link)
                elif is_xh:
                    extra_xhttp.append(mod_link)
                else:
                    extra_other.append(mod_link)

    candidates = (priority_xhttp + priority_other + extra_xhttp + extra_other)[:350]
    total_candidates = len(candidates)

    if not candidates:
        await send_telegram_arabic("⚠️ لم يتم العثور على روابط VLESS + TLS مرشحة في المصادر.")
        return

    # 6. الفحص السريع على دومينات أودي ضمن ميزانية الوقت
    ping_budget = max(75, min(160, int(WALL_BUDGET - (time.time() - start_time) - 180)))
    alive_links, scanned_count = await scan_pool_unlimited(candidates, max_seconds=ping_budget)

    if not alive_links:
        save_json_file(FRONT_DOMAINS_FILE, front_state)
        save_json_file(CF_POOL_FILE, cf_pool_data)
        await send_telegram_arabic(
            f"⚠️ <b>تقرير ({mode_title}):</b>\n"
            f"• الإجمالي: <b>{len(raw_links)}</b> | سيرفرات CF: <b>{len(cf_metas)}</b> | الحية: <b>{len(alive_backends)}</b>\n"
            f"• المرشحة: <b>{total_candidates}</b> | المفحوصة: <b>{scanned_count}</b> | الشغال: <b>0</b>"
        )
        return

    alive_links.sort(
        key=lambda x: (
            0 if x.get("front") in MY_OODI_DOMAINS else 1,
            0 if x.get("net") == "xhttp" else 1,
            x["ping"],
        )
    )
    shortlist = alive_links[:6]

    sus_sem = asyncio.Semaphore(3)
    sus_tasks = [
        sustained_test(item, 24000 + i, sus_sem) for i, item in enumerate(shortlist)
    ]
    sustained_results = [r for r in await asyncio.gather(*sus_tasks) if r is not None]

    # 7. تحديث حالة front_domains.json
    verdict_rank = {
        "unlimited": 5,
        "stable": 4,
        "recovering": 3,
        "cut_slow": 2,
        "cut_early": 1,
        "dead": 0,
    }
    domain_agg = {}
    deprecation_alerts = []

    for res in sustained_results:
        f_dom = res["front"]
        res["suspicious"] = is_suspicious(res)

        agg = domain_agg.setdefault(
            f_dom,
            {
                "alive": 0,
                "tested": 0,
                "peak_mbps": 0.0,
                "tail_mbps": 0.0,
                "worst_verdict": "unlimited",
            },
        )
        agg["tested"] += 1
        if res["verdict"] != "dead" and res["tail_mbps"] > 0:
            agg["alive"] += 1
        agg["peak_mbps"] = max(agg["peak_mbps"], res["peak_mbps"])
        agg["tail_mbps"] = max(agg["tail_mbps"], res["tail_mbps"])
        if verdict_rank.get(res["verdict"], 0) < verdict_rank.get(agg["worst_verdict"], 5):
            agg["worst_verdict"] = res["verdict"]

        if f_dom in front_state:
            entry = front_state[f_dom]
            entry["chances_used"] = entry.get("chances_used", 0) + 1
            if res["port"] not in entry["ports_ok"] and res["verdict"] != "dead":
                entry["ports_ok"].append(res["port"])

            prev_tail = entry.get("best_tail_mbps", 0.0)
            if prev_tail > 5.0 and res["tail_mbps"] < (prev_tail * 0.30):
                alert_msg = (
                    f"⚠️ تنبيه: <code>{f_dom}</code> انخفض tail من "
                    f"<b>{prev_tail}Mbps</b> إلى <b>{res['tail_mbps']}Mbps</b>."
                )
                entry["deprecation_alert"] = {
                    "date": now_iso(),
                    "from_mbps": prev_tail,
                    "to_mbps": res["tail_mbps"],
                }
                if alert_msg not in deprecation_alerts:
                    deprecation_alerts.append(alert_msg)

            entry["tail_history"].append({"date": today_str(), "val": res["tail_mbps"]})
            entry["tail_history"] = entry["tail_history"][-30:]

            if res["verdict"] in ("stable", "unlimited"):
                entry["last_ok"] = now_iso()
                entry["success_streak"] = entry.get("success_streak", 0) + 1
                entry["fail_streak"] = 0
                entry["cut_slow_streak"] = 0
                entry["best_peak_mbps"] = max(entry.get("best_peak_mbps", 0.0), res["peak_mbps"])
                entry["best_tail_mbps"] = max(entry.get("best_tail_mbps", 0.0), res["tail_mbps"])
                entry["verdict"] = res["verdict"]
            elif res["verdict"] == "cut_slow":
                entry["cut_slow_streak"] = entry.get("cut_slow_streak", 0) + 1
                entry["success_streak"] = 0
                if entry["cut_slow_streak"] >= 5:
                    entry["verdict"] = "dead"
                elif entry["cut_slow_streak"] >= 3:
                    entry["verdict"] = "recovering"
                else:
                    entry["verdict"] = "cut_slow"
            elif res["verdict"] == "cut_early":
                entry["fail_streak"] = entry.get("fail_streak", 0) + 1
                entry["success_streak"] = 0
                if entry["chances_used"] >= 3:
                    entry["verdict"] = "cut_early"
            else:
                entry["fail_streak"] = entry.get("fail_streak", 0) + 1
                entry["success_streak"] = 0
                if entry["fail_streak"] >= 5 and entry["chances_used"] >= 3:
                    entry["verdict"] = "dead"

    valid_links = [
        r
        for r in sustained_results
        if r["verdict"] != "dead"
        and front_state.get(r["front"], {}).get("verdict") != "dead"
    ]
    valid_links.sort(
        key=lambda x: (
            -verdict_rank.get(x["verdict"], 0),
            -composite_score(x),
            x["ping"],
        )
    )

    # 8. توليد ملفات الاشتراك في مجلد sub/
    os.makedirs(SUB_DIR, exist_ok=True)
    ranked_plain = []
    top_links_json = []

    for item in valid_links:
        base_link = item["config"].split("#")[0]
        dom_tag = item["front"].replace(".", "_")
        tag = f"{prefix}_{dom_tag}_{item['tail_mbps']}Mbps_{item['ping']}ms"
        full_link = f"{base_link}#{tag}"
        ranked_plain.append(full_link)
        top_links_json.append(
            {
                "link": full_link,
                "domain": item["front"],
                "verdict": item["verdict"],
                "peak_mbps": item["peak_mbps"],
                "tail_mbps": item["tail_mbps"],
                "ping": item["ping"],
                "charging_axis": "sni_host",
            }
        )

    plain_text = "\n".join(ranked_plain)
    b64_text = base64.b64encode(plain_text.encode("utf-8")).decode("ascii")

    with open(os.path.join(SUB_DIR, "plain.txt"), "w", encoding="utf-8") as f:
        f.write(plain_text)
    with open(os.path.join(SUB_DIR, "base64.txt"), "w", encoding="utf-8") as f:
        f.write(b64_text)

    elapsed = int(time.time() - start_time)
    deaths_count = sum(1 for v in front_state.values() if v.get("verdict") == "dead")

    run_stat = {
        "ts": now_iso(),
        "sources_ok": sources_ok,
        "sources_total": sources_total,
        "quarantined_sources": quarantined_sources,
        "raw_links": len(raw_links),
        "cf_backed_links": len(cf_metas),
        "alive_backends": len(alive_backends),
        "candidates": total_candidates,
        "tcp_pass": len(alive_links),
        "xray_pass": len(alive_links),
        "sustained_pass": len(valid_links),
        "new_domains": new_domains_count,
        "deaths_this_week": deaths_count,
        "wall_seconds": elapsed,
    }
    stats_data.setdefault("runs", []).append(run_stat)
    run_number = len(stats_data["runs"])

    report_payload = {
        "generated_at": now_iso(),
        "run_number": run_number,
        "domains": front_state,
        "top_links": top_links_json,
        "stats": run_stat,
    }

    save_json_file(FRONT_DOMAINS_FILE, front_state)
    save_json_file(CF_POOL_FILE, cf_pool_data)
    save_json_file(STATS_FILE, stats_data)
    save_json_file(os.path.join(SUB_DIR, "report.json"), report_payload)

    # 9. إرسال التقرير أولاً ثم الإحصائيات مرفقة بالأزرار لتبقى ظاهرة أسفل المحادثة
    top_display = ranked_plain[:5]
    msg_lines = [
        f"✅ <b>أسرع {len(top_display)} روابط ({mode_title}) — تشغيل #{run_number}:</b>\n"
        f"📊 الإجمالي: <b>{len(raw_links)}</b> | سيرفرات CF: <b>{len(cf_metas)}</b> | الحية: <b>{len(alive_backends)}</b> | الشغال: <b>{len(alive_links)}</b> ({elapsed}ث)\n"
    ]

    if deprecation_alerts:
        msg_lines.extend(deprecation_alerts)
        msg_lines.append("")

    for idx, lk in enumerate(top_display):
        warn_prefix = "⚠️ " if valid_links[idx].get("suspicious") else ""
        msg_lines.append(f"{warn_prefix}<code>{lk}</code>\n")

    if domain_agg:
        msg_lines.append("📊 <b>حالة الدومينات (اختبار 60ث):</b>")
        for dom, info in domain_agg.items():
            v = info["worst_verdict"]
            icon = "✅" if v in ("stable", "unlimited") else "⚠️"
            v_note = f" ({v})" if v not in ("stable", "unlimited") else ""
            msg_lines.append(
                f"• <code>{dom}</code> — {info['alive']}/{info['tested']} {icon} "
                f"peak {info['peak_mbps']}Mbps tail {info['tail_mbps']}Mbps{v_note}"
            )
        msg_lines.append("")

    stable_doms = [
        (d, info["tail_mbps"])
        for d, info in domain_agg.items()
        if info["worst_verdict"] in ("stable", "unlimited") and info["tail_mbps"] > 0
    ]
    if stable_doms:
        best_d, best_t = max(stable_doms, key=lambda x: x[1])
        rotation_note = (
            f"🔄 <b>توصية الاستخدام:</b> هذا الأسبوع استخدم <code>{best_d}</code> — أفضل tail <b>{best_t}Mbps</b>. "
            "بدّل بين الروابط الثلاثة الأولى يومياً وتجنّب تحميل أكثر من 200GB على رابط واحد."
        )
    else:
        rotation_note = (
            "🔄 <b>توصية الاستخدام:</b> كل الدومينات الحالية تحاسب تدريجياً أو ذات سرعة منخفضة. "
            "استخدمها للتصفح الخفيف فقط وبدّل بين الروابط يومياً."
        )
    msg_lines.append(rotation_note)

    await send_telegram_arabic("\n".join(msg_lines), with_keyboard=False)

    stats_msg = (
        f"📈 <b>إحصائيات التشغيل #{run_number}:</b>\n"
        f"• المصادر النشطة: <b>{sources_ok}/{sources_total}</b> (معزول: <b>{quarantined_sources}</b>) | دومينات جديدة: <b>+{new_domains_count}</b>\n"
        f"• سيرفرات حية: <b>{len(alive_backends)}</b> | اجتاز الدومينات: <b>{len(alive_links)}</b> | استدامة 60ث: <b>{len(valid_links)}</b>\n"
        f"• دومينات ميتة: <b>{deaths_count}</b> | زمن التنفيذ: <b>{elapsed}ث</b>"
    )
    await send_telegram_arabic(stats_msg, with_keyboard=True)


async def main():
    try:
        await run_scanner()
    except Exception as e:
        await send_telegram_arabic(f"❌ حدث خطأ أثناء تشغيل الفحص:\n<code>{str(e)}</code>")


if __name__ == "__main__":
    asyncio.run(main())
