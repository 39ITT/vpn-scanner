# scanner.py — Oodi Scanner v4.5 (Xray 26.12.22 flat outbound + probe diagnostics)
import os, re, json, time, random, base64, socket, ipaddress, asyncio, subprocess, urllib.parse, html, sys, traceback, statistics, shutil, aiohttp
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

def _env_int(name, default):
    try: return int(os.environ.get(name) or default)
    except ValueError: return default

def _env_float(name, default):
    try: return float(os.environ.get(name) or default)
    except ValueError: return default

BOT_TOKEN = (os.environ.get("BOT_TOKEN") or "").strip()
ADMIN_ID = (os.environ.get("ADMIN_ID") or "").strip()
GH_TOKEN = (os.environ.get("GH_TOKEN") or "").strip()
SCAN_MODE = (os.environ.get("SCAN_MODE") or "three_domains").strip()
CUSTOM_IP = (os.environ.get("CUSTOM_IP") or "").strip()
DIGEST_HOURS = _env_float("DIGEST_HOURS", 1.5)
FORCE_NOTIFY = _env_int("FORCE_NOTIFY", 0) == 1

MIN_SPEED_MBPS = _env_float("MIN_SPEED_MBPS", 1.5)
GOOD_SPEED_MBPS = _env_float("GOOD_SPEED_MBPS", 4.0)
SCREEN_BYTES = _env_int("SCREEN_BYTES", 262144)
VERIFY_BYTES = _env_int("VERIFY_BYTES", 786432)
SPEED_ROUNDS = _env_int("SPEED_ROUNDS", 3)
PROBE_BATCH_SIZE = _env_int("PROBE_BATCH_SIZE", 96)
PROBE_CONC_P1 = _env_int("PROBE_CONC_P1", 64)
PROBE_CONC_P2 = _env_int("PROBE_CONC_P2", 8)
FRONT_ATTEMPTS = _env_int("FRONT_ATTEMPTS", 4)
ENABLE_FRAGMENT = _env_int("ENABLE_FRAGMENT", 0) == 1
PUBLISH_FRAGMENT = _env_int("PUBLISH_FRAGMENT", 0) == 1
ALLOW_DEGRADED_PUBLISH = _env_int("ALLOW_DEGRADED_PUBLISH", 0) == 1
TARGET_PUBLISH = _env_int("TARGET_PUBLISH", 8)

CF_TRACE_URL = "https://speed.cloudflare.com/cdn-cgi/trace"
CF_DOH_URL = "https://cloudflare-dns.com/dns-query?name=example.com&type=A"
CF_DOWN_URL = "https://speed.cloudflare.com/__down?bytes={n}"

MAX_PER_HOST = _env_int("MAX_PER_HOST", 2)
MAX_PER_UUID = _env_int("MAX_PER_UUID", 5)
SHAPED_HOST_RATIO = _env_float("SHAPED_HOST_RATIO", 0.6)
HOST_LOW_SPEED_MBPS = _env_float("HOST_LOW_SPEED_MBPS", 2.0)
HOST_LOW_STREAK_BLOCK = _env_int("HOST_LOW_STREAK_BLOCK", 3)
HOST_BLOCK_HOURS = _env_float("HOST_BLOCK_HOURS", 6.0)

PAGES_FRESH_HOURS = _env_int("PAGES_FRESH_HOURS", 12)
PAGES_MAX_PROBE = _env_int("PAGES_MAX_PROBE", 40)
PAGES_KEEP_HOURS = _env_int("PAGES_KEEP_HOURS", 96)

PUBLISHABLE = ("stable", "unlimited", "candidate", "recovering")
WALL_BUDGET = max(_env_int("WALL_BUDGET", 720), 1500)  # floor: 720 starved front #2
RUN_START = time.time()
CF_TLS_PORTS = {443, 2053, 2083, 2087, 2096, 8443}

XRAY_BIN = os.environ.get("XRAY_BIN") or ("./xray" if os.path.exists("./xray") else "xray")

# Per-run probe diagnostics. A zero-result round must say *where* every
# candidate died (Xray would not start / trace / DoH / download), otherwise
# an infrastructure break looks exactly like "all links are dead" — which
# is how the Xray 26.12.22 vnext removal hid for eight days.
PROBE_DIAGNOSTICS = {}
def _diag(key, n=1):
    PROBE_DIAGNOSTICS[key] = PROBE_DIAGNOSTICS.get(key, 0) + n

FRONT_DOMAINS_PATH = "front_domains.json"
CF_POOL_PATH = "cf_pool.json"
STATS_PATH = "stats.json"
SOURCES_STATE_PATH = "sources_discovered.json"
SUB_DIR = "sub"
CUSTOM_REMARK = "Oodi"

STICKY_BONUS = 1.15
CF_PREFILTER_SECONDS = _env_int("CF_PREFILTER_SECONDS", 90)
STATS_KEEP_RUNS = 300
SOURCES_DEAD_REVIVE_DAYS = _env_int("SOURCES_DEAD_REVIVE_DAYS", 14)
SOURCES_DEAD_FAIL_STREAK = _env_int("SOURCES_DEAD_FAIL_STREAK", 5)
SOURCES_MAX_ACTIVE = _env_int("SOURCES_MAX_ACTIVE", 60)

SOURCES_DISCOVERY_INTERVAL_HOURS = _env_float("SOURCES_DISCOVERY_INTERVAL_HOURS", 6.0)
CACHE_DIR = "cache"
REPO_CACHE_PATH = os.path.join(CACHE_DIR, "repo_files.json")
CHANNEL_CACHE_PATH = os.path.join(CACHE_DIR, "channels.json")
REPO_CACHE_TTL = 86400
CHANNEL_CACHE_TTL = 21600

SOURCE_REPOS = [
    ("SoliSpirit", "v2ray-configs", "main"), ("xiaoji235", "airport-free", "main"),
    ("MatinGhanbari", "v2ray-configs", "main"), ("MahanKenway", "Freedom-V2Ray", "main"),
    ("V2RayRoot", "V2RayConfig", "main"), ("roosterkid", "openproxylist", "main"),
    ("ermaozi", "get_subscribe", "main"), ("Leon406", "SubCrawler", "main"),
    ("ALIILAPRO", "v2rayNG-Config", "main"), ("Barabama", "FreeNodes", "main"),
    ("MohammadBahemmat", "V2ray-Collector", "main"), ("looomix", "Node-Configs", "main"),
    ("barry-far", "V2ray-Configs", "main"), ("Epodonios", "v2ray-configs", "main"),
    ("mahdibland", "V2RayAggregator", "master"), ("soroushmirzaei", "telegram-configs-collector", "main"),
    ("mfuu", "v2ray", "master"), ("swileran", "v2ray-config-collector", "main"),
    ("miladtahanian", "Config-Collector", "main"), ("wuqb2i4f", "xray-config-toolkit", "main"),
    ("gfpcom", "free-proxy-list", "main"), ("ebrasha", "free-v2ray-public-list", "main"),
    ("LalatinaHub", "Mineral", "master"), ("Surfboardv2ray", "TGParse", "main"),
    ("MhdiTaheri", "V2rayCollector", "main"),
]
TELEGRAM_SEED = [
    "VPNFreeConfig", "V2rayCollector", "freev2rayconfig", "v2ray_configs", "V2Ray_Configs",
    "FreeV2RayLink", "v2rayProxy", "V2rayNodesFree", "v2raynodes", "v2rayfree", "V2RayNGConfig",
    "V2rayConfigChannel", "FreeProxyConfig", "V2RayNodes", "v2ray_link", "V2RAY_Config",
    "v2ray_config", "V2_Config", "FreeV2rayConfig", "FreeV2RayConfig", "V2cnf", "duovpn",
]

# تطبيقات باقة Oodi — زين العراق (القائمة الصحيحة من صاحب المستودع، 2026-12-30)
# ملاحظة: هذه القائمة مرجعية حالياً؛ الفحص الفعلي للتوافقات في oodi_hunter.py
BASE_TARGETS = [
    "baly.iq",                    # ✅ CF + HTTP 200 (فحص مؤكد)
    "adjust-api.food.baly.iq",    # 🆕 subdomain من baly.iq (متوقع CF)
    "twitter.com",                # ✅ CF + HTTP 301 (فحص مؤكد)
    "anghami.com",                # ✅ CF + HTTP 301 (فحص مؤكد)
]
# الأيبيات الذهبية النظيفة على شبكة زين العراق
OODI_CLEAN_IPS_DEFAULT = [
    ("IP1", "104.16.0.1"),      # 3 SNIs: Baly + Anghami + Twitter
    ("IP2", "188.114.99.86"),   # 3 SNIs: Baly + Anghami + Twitter
    ("IP3", "188.114.98.0"),    # 3 SNIs: Baly + Anghami + Twitter
    ("IP4", "104.21.91.49"),    # 3 SNIs: Baly + Anghami + Twitter
    ("IP5", "173.245.59.114"),  # Twitter فقط — الأسرع (78.5ms)
    ("IP6", "108.162.192.1"),   # Twitter فقط — 79.3ms
]

CONFIG_SOURCES = [
    "https://raw.githubusercontent.com/Leon406/SubCrawler/main/sub/share/vless",
    "https://raw.githubusercontent.com/LalatinaHub/Mineral/master/result/nodes",
    "https://raw.githubusercontent.com/Surfboardv2ray/TGParse/main/splitted/vless",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Protocols/vless.txt",
    "https://raw.githubusercontent.com/xiaoji235/airport-free/main/v2ray.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/all_configs.txt",
    "https://raw.githubusercontent.com/looomix/Node-Configs/main/configs/protocols/Vless.txt",
    "https://raw.githubusercontent.com/Barabama/FreeNodes/main/nodes/nodev2ray.txt",
    "https://raw.githubusercontent.com/MohammadBahemmat/V2ray-Collector/main/servers/vless_servers.txt",
    "https://raw.githubusercontent.com/MhdiTaheri/V2rayCollector/main/sub/vless",
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/light/configs.txt",
    "https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/light/configs.txt",
    "https://raw.githubusercontent.com/ALIILAPRO/v2rayNG-Config/main/sub.txt",
    "https://raw.githubusercontent.com/V2RayRoot/V2RayConfig/main/Config/vless.txt",
    "https://raw.githubusercontent.com/iboxz/free-v2ray-collector/main/main/vless",
    "https://cdn.jsdelivr.net/gh/iboxz/free-v2ray-collector@main/main/vless",
    "https://raw.githubusercontent.com/iboxz/free-v2ray-collector/main/main/vless.txt",
    "https://cdn.jsdelivr.net/gh/iboxz/free-v2ray-collector@main/main/vless.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Subscriptions/Sub19.txt",
    "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Subscriptions/Sub19.txt",
    "https://raw.githubusercontent.com/MahanKenway/Freedom-V2Ray/main/configs/vless.txt",
    "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt",
    "https://cdn.jsdelivr.net/gh/splatedk-web/vless-splate-configs-country@main/subscriptions/vless.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Subscriptions/Sub1.txt",
    "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Subscriptions/Sub1.txt",
    "https://cdn.jsdelivr.net/gh/penij/v2ray@main/PenVPNAll.txt",
    "https://raw.githubusercontent.com/Andrejewild/happ-v2rayng-configs/main/sub.txt",
    "https://cdn.jsdelivr.net/gh/Andrejewild/happ-v2rayng-configs@main/sub.txt",
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/all_sub.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Iraq.txt",
    "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/Countries/Iraq.txt",
    "https://raw.githubusercontent.com/roosterkid/openproxylist/main/V2RAY_RAW.txt",
    "https://cdn.jsdelivr.net/gh/rzashakeri/v2ray-configs@main/configs/countries/GB.txt",
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/super-sub.txt",
    "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub",
    "https://cdn.jsdelivr.net/gh/rzashakeri/v2ray-configs@main/configs/countries/FI.txt",
    "https://cdn.jsdelivr.net/gh/SoliSpirit/SolVPN@main/Countrys/Iraq.txt",
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/archive/all_broken_base64.txt",
    "https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/archive/all_broken_base64.txt",
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/archive/all_broken.txt",
    "https://cdn.jsdelivr.net/gh/0xRadikal/Free-v2ray-Configs@main/archive/all_broken.txt",
    "https://cdn.jsdelivr.net/gh/SoliSpirit/SolVPN@main/Subscribes/sub3.txt",
    "https://cdn.jsdelivr.net/gh/SoliSpirit/SolVPN@main/Subscribes/sub1.txt",
]

MIRROR_HOSTS = [
    "https://cdn.jsdelivr.net/gh/{owner}/{repo}@{branch}/{path}",
    "https://fastly.jsdelivr.net/gh/{owner}/{repo}@{branch}/{path}",
    "https://gcore.jsdelivr.net/gh/{owner}/{repo}@{branch}/{path}",
    "https://raw.githack.com/{owner}/{repo}/{branch}/{path}",
]
MIRROR_PROXIES = ["https://ghproxy.net/", "https://gh-proxy.com/", "https://ghfast.top/"]
VLESS_RE = re.compile(r"vless://[^\s<>]+")
B64_RE = re.compile(r"[A-Za-z0-9+/]{200,}={0,2}")
PAGES_HOST_RE = re.compile(r"\b([a-z0-9][a-z0-9-]{1,60}\.pages\.dev)\b", re.I)

VERDICT_RANK = {"unlimited": 0, "stable": 1, "candidate": 2, "recovering": 3,
                "cut_slow": 4, "cut_early": 5, "unknown": 6, "dead": 7, "rejected": 8}

BLOCKED_ASNS = {
    "58224", "16322", "24631", "12880", "44244", "31549",
    "197207", "57218", "48309", "39501", "48434", "61173",
    "210631", "16247", "205647", "212216", "48551", "56402", "6736",
    "49666", "51074", "43754", "25184",
}

BLOCKED_BACKEND_SUFFIXES = (
    ".kdns.fr", ".cfd.tel", ".customers.00-01.net",
    ".ir", ".ru", ".cn", ".netvia.ir",
    ".ccwu.cc", ".0x.cc", ".loca.lt", ".serveo.net", ".trycloudflare.com", ".ngrok.io",
    ".check-looks.space",
)
THROWAWAY_TLDS = (
    ".xyz", ".tk", ".ml", ".ga", ".cf", ".gq",
    ".top", ".icu", ".cfd", ".sbs", ".site", ".online",
)
_ASN_CACHE = {}
_HOST_IP_CACHE = {}

def is_throwaway_domain(host):
    h = (host or "").lower().strip().rstrip(".")
    if not h: return False
    if not any(h.endswith(t) for t in THROWAWAY_TLDS): return False
    parts = h.split(".")
    if len(parts) < 2: return False
    sld = parts[-2]
    return (sld.isdigit() and len(sld) >= 4) or (parts[0].isdigit() and len(parts[0]) >= 6)

def is_bad_backend(host):
    h = (host or "").lower().strip().rstrip(".")
    if not h: return True
    for pat in BLOCKED_BACKEND_SUFFIXES:
        if h == pat.lstrip(".") or h.endswith(pat): return True
    if is_throwaway_domain(h): return True
    return False

def remaining(): return WALL_BUDGET - (time.time() - RUN_START)
def now_iso(): return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
def is_ip_address(host): return bool(re.match(r"^(\d{1,3}\.){3}\d{1,3}$", host or ""))

def is_valid_public_host(host):
    if not host: return False
    h = host.lower().strip()
    if len(h) > 120 or "@" in h or "/" in h or "?" in h: return False
    if "." not in h: return False
    if h in ("127.0.0.1", "0.0.0.0", "localhost"): return False
    if is_ip_address(h):
        try: ip = ipaddress.ip_address(h)
        except ValueError: return False
        return bool(ip.is_global)
    if h.startswith(("127.", "192.168.", "10.")): return False
    if h.endswith((".local", ".internal", ".localhost")): return False
    return True

def normalize_link_scheme(link):
    s = link.strip()
    return "vless://" + s[8:] if s.lower().startswith("vless://") else s

def get_link_net_type(link):
    try:
        q = urllib.parse.parse_qs(urllib.parse.urlparse(link).query)
        return (q.get("type", ["ws"])[0] or "ws").lower()
    except Exception: return "ws"

def link_domain(link):
    try:
        q = urllib.parse.parse_qs(urllib.parse.urlparse(link).query)
        return q.get("sni", [""])[0] or q.get("host", [""])[0] or ""
    except Exception: return ""

def raw_backend(link):
    try:
        parsed = urllib.parse.urlparse(normalize_link_scheme(link))
        q = urllib.parse.parse_qs(parsed.query)
        host_val = urllib.parse.unquote(q.get("host", [""])[0]).strip()
        sni_val = urllib.parse.unquote(q.get("sni", [""])[0]).strip()
        orig = parsed.hostname or ""
        real = host_val or sni_val or (orig if not is_ip_address(orig) else "")
        return real.lower()
    except Exception: return ""

def host_key(link): return raw_backend(link).rstrip(".")

def backend_id(link):
    try:
        p = urllib.parse.urlparse(normalize_link_scheme(link))
        q = urllib.parse.parse_qs(p.query)
        path = urllib.parse.unquote(q.get("path", ["/"])[0] or "/").lower()
        svc = urllib.parse.unquote(q.get("serviceName", [""])[0]).lower()
        return (host_key(link), path or svc, (p.username or "").lower())
    except Exception: return ("", "", "")

def front_host(link):
    try: return (urllib.parse.urlparse(normalize_link_scheme(link)).hostname or "").lower()
    except Exception: return ""

def load_json(path, default):
    try:
        with open(path) as f: return json.load(f)
    except Exception: return default

def save_json(path, data):
    with open(path, "w") as f: json.dump(data, f, indent=2, ensure_ascii=False)

def cache_load(path, ttl):
    try:
        with open(path) as f: d = json.load(f)
        if time.time() - d.get("ts", 0) < ttl: return d.get("v")
    except Exception: pass
    return None

def cache_save(path, value):
    try:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "w") as f: json.dump({"ts": time.time(), "v": value}, f)
    except Exception: pass

def _pick_repo_file(f, size=0):
    low = f.lower(); base = low.rsplit("/", 1)[-1]
    if base.startswith("."): return False
    if "/archive/" in low or "/test/" in low or low.endswith("/test"): return False
    if "iraq" in low: return True
    if size and size > 3_000_000 and "iraq" not in low: return False
    if base in ("vless", "sub", "v2ray", "all", "config", "all_configs"): return True
    if base.endswith((".txt", ".json", ".yaml", ".yml")) and any(k in low for k in ("vless", "sub", "config", "all")): return True
    return False

async def fetch_text(session, url, timeout=25, retries=1):
    for attempt in range(retries + 1):
        try:
            async with session.get(url, timeout=aiohttp.ClientTimeout(total=timeout)) as r:
                if r.status == 200: return await r.text()
        except Exception: pass
        if attempt < retries: await asyncio.sleep(0.4 * (attempt + 1))
    return None

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0 Safari/537.36"

async def repo_file_urls(session, owner, repo, branch, limit=5):
    key = f"{owner}/{repo}@{branch}"
    cached = cache_load(REPO_CACHE_PATH, REPO_CACHE_TTL) or {}
    files = cached.get(key)
    if files is None:
        txt = await fetch_text(session, f"https://data.jsdelivr.com/v1/packages/gh/{owner}/{repo}@{branch}", timeout=20)
        files = []
        if txt:
            try:
                def walk(node, prefix=""):
                    for f in node.get("files", []):
                        p = prefix + f.get("name", "")
                        if f.get("type") == "directory": walk(f, p + "/")
                        else: files.append([p, f.get("size", 0) or 0])
                walk(json.loads(txt))
            except Exception: pass
        cached = cache_load(REPO_CACHE_PATH, REPO_CACHE_TTL) or {}
        cached[key] = files
        cache_save(REPO_CACHE_PATH, cached)
    entries = []
    for f in files:
        if isinstance(f, (list, tuple)): entries.append((f[0], f[1] if len(f) > 1 else 0))
        elif isinstance(f, dict): entries.append((f.get("name", ""), f.get("size", 0) or 0))
        else: entries.append((f, 0))
    picked = [e for e in entries if _pick_repo_file(e[0], e[1])]
    picked.sort(key=lambda e: (0 if "iraq" in e[0].lower() else 1, e[1]))
    urls = []
    for path, _size in picked[:limit]:
        enc = urllib.parse.quote(path)
        urls.append(f"https://cdn.jsdelivr.net/gh/{owner}/{repo}@{branch}/{enc}")
        urls.append(f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{enc}")
    return urls

async def discover_github_sources(session, gh_token, existing_urls, budget_s=30):
    headers = {"User-Agent": "Mozilla/5.0 (Oodi Scanner)", "Accept": "application/vnd.github+json"}
    if gh_token: headers["Authorization"] = f"Bearer {gh_token}"
    queries = [
        "v2ray-configs in:name sort:updated",
        "free-v2ray in:name sort:updated",
        "vless-configs in:name sort:updated",
        "v2ray config in:description sort:updated",
    ]
    existing_set = set(existing_urls)
    discovered = set()
    start = time.time()
    seen_repos = set()
    for q in queries:
        if time.time() - start > budget_s: break
        try:
            url = f"https://api.github.com/search/repositories?q={urllib.parse.quote(q)}&per_page=8"
            async with session.get(url, headers=headers, timeout=aiohttp.ClientTimeout(total=10)) as r:
                if r.status != 200: continue
                data = await r.json()
        except Exception: continue
        for repo in (data.get("items") or [])[:6]:
            if time.time() - start > budget_s: break
            owner = (repo.get("owner") or {}).get("login")
            name = repo.get("name")
            branch = repo.get("default_branch", "main")
            if not owner or not name: continue
            repo_key = f"{owner}/{name}"
            if repo_key in seen_repos: continue
            seen_repos.add(repo_key)
            try:
                urls = await repo_file_urls(session, owner, name, branch, limit=3)
            except Exception: continue
            for u in urls:
                if u not in existing_set: discovered.add(u)
    return list(discovered)

async def discover_channels(session, base=None, expand=40, min_links=5):
    base = base or TELEGRAM_SEED
    cached = cache_load(CHANNEL_CACHE_PATH, CHANNEL_CACHE_TTL)
    if cached: return cached
    pages = []
    async def page(ch):
        t = await fetch_text(session, "https://t.me/s/" + ch, timeout=15)
        if not t: return None
        pages.append((ch, t)); return t
    await asyncio.gather(*[page(c) for c in base], return_exceptions=True)
    sibs = set()
    for ch, t in pages:
        for m in re.findall(r'(?:https?://)?t\.me/(?![+])(\w{4,32})', html.unescape(t)):
            if m.lower() != ch.lower() and not m.lower().endswith("bot"): sibs.add(m)
    sibs = [s for s in sibs if s.lower() not in {b.lower() for b in base}][:expand]
    async def count(ch):
        t = await fetch_text(session, "https://t.me/s/" + ch, timeout=15)
        if not t: return ch, 0
        return ch, len(re.findall(r"vless://", html.unescape(t)))
    found = []
    for ch, n in await asyncio.gather(*[count(c) for c in sibs]):
        if n >= min_links: found.append(ch)
    channels = sorted(set(list(base) + found))
    cache_save(CHANNEL_CACHE_PATH, channels)
    return channels

def needs_discovery(sources_state, min_hours=6.0):
    last = sources_state.get("last_discovery")
    if not last: return True
    try:
        dt = datetime.strptime(last, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        age_hours = (datetime.now(timezone.utc) - dt).total_seconds() / 3600
        return age_hours >= min_hours
    except Exception:
        return True

def load_sources_state():
    state = load_json(SOURCES_STATE_PATH, None)
    if not state or not isinstance(state, dict):
        return {"sources": {}, "discovery_runs": 0, "last_discovery": None}
    state.setdefault("sources", {})
    state.setdefault("discovery_runs", 0)
    state.setdefault("last_discovery", None)
    return state

def save_sources_state(state):
    try: save_json(SOURCES_STATE_PATH, state)
    except Exception as e: print(f"[sources] save failed: {e}", file=sys.stderr)

def update_source_health(state, url, links_count):
    s = state["sources"].setdefault(url, {})
    s.setdefault("first_seen", now_iso()); s.setdefault("ok_runs", 0)
    s.setdefault("fail_streak", 0); s.setdefault("links_last", 0)
    s["last_check"] = now_iso()
    if links_count > 0:
        s["ok_runs"] = s.get("ok_runs", 0) + 1; s["fail_streak"] = 0
        s["links_last"] = links_count; s["last_ok"] = now_iso()
        s["verdict"] = "active" if s["ok_runs"] >= 2 else "candidate"
    else:
        s["fail_streak"] = s.get("fail_streak", 0) + 1; s["links_last"] = 0
        if s["fail_streak"] >= SOURCES_DEAD_FAIL_STREAK: s["verdict"] = "dead"
        elif s.get("verdict") == "active": s["verdict"] = "candidate"
    return s

def pick_active_sources(state):
    static_set = set(CONFIG_SOURCES)
    active = set(static_set)
    revived = 0; skipped_dead = 0; discovered_active = 0
    now = datetime.now(timezone.utc)
    for url, info in (state.get("sources") or {}).items():
        if url in static_set: continue
        v = info.get("verdict", "unknown")
        if v == "dead":
            last_ok = info.get("last_ok")
            revived_flag = False
            if last_ok:
                try:
                    dt = datetime.strptime(last_ok, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
                    if (now - dt).days > SOURCES_DEAD_REVIVE_DAYS:
                        info["verdict"] = "candidate"; info["fail_streak"] = 0
                        revived_flag = True; revived += 1
                except Exception: pass
            if not revived_flag:
                skipped_dead += 1; continue
        if v in ("active", "candidate"): discovered_active += 1
        active.add(url)
    result = sorted(active)
    if len(result) > SOURCES_MAX_ACTIVE:
        static_list = [u for u in result if u in static_set]
        disc_list = [u for u in result if u not in static_set]
        disc_list.sort(key=lambda u: -(state["sources"].get(u, {}).get("ok_runs", 0)))
        result = static_list + disc_list[:max(0, SOURCES_MAX_ACTIVE - len(static_list))]
    stats = {"static": len(static_set), "discovered_active": discovered_active,
             "skipped_dead": skipped_dead, "revived": revived, "total": len(result)}
    return result, stats

async def run_discovery(sources_state, stats):
    print(f"[discovery] Starting discovery cycle")
    added_sources = 0; added_channels = 0; t0 = time.time()
    async with aiohttp.ClientSession(headers={"User-Agent": UA}) as session:
        try:
            existing = list(sources_state.get("sources", {}).keys())
            new_urls = await discover_github_sources(session, GH_TOKEN, existing, budget_s=30)
            for u in new_urls:
                if u not in sources_state["sources"]:
                    update_source_health(sources_state, u, 0)
                    added_sources += 1
            print(f"[discovery] GitHub: {len(new_urls)} URLs, +{added_sources} new")
        except Exception as e:
            print(f"[discovery] GitHub error: {e}", file=sys.stderr)
        try:
            existing_channels = set(stats.get("telegram_channels", []))
            seed = list(TELEGRAM_SEED) + list(existing_channels)
            channels = await discover_channels(session, base=seed, expand=40, min_links=5)
            new_channels = [c for c in channels if c not in TELEGRAM_SEED]
            old_count = len(stats.get("telegram_channels", []))
            stats["telegram_channels"] = new_channels[:30]
            added_channels = max(0, len(stats["telegram_channels"]) - old_count)
            print(f"[discovery] Telegram: {len(new_channels)} discovered, +{added_channels} new")
        except Exception as e:
            print(f"[discovery] Telegram error: {e}", file=sys.stderr)
    sources_state["discovery_runs"] = int(sources_state.get("discovery_runs", 0)) + 1
    sources_state["last_discovery"] = now_iso()
    print(f"[discovery] Done in {time.time() - t0:.1f}s")
    return added_sources, added_channels

CF_NETS = [ipaddress.ip_network(n) for n in (
    "104.16.0.0/13", "172.64.0.0/13", "162.158.0.0/15", "188.114.96.0/22",
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "197.234.240.0/22",
    "198.41.128.0/17", "131.0.72.0/22",
)]
CF_RANGES = ["188.114.96.0/22", "188.114.98.0/23", "104.16.0.0/13", "172.64.0.0/13", "162.158.0.0/15", "173.245.48.0/20"]

async def resolve_ips(host, timeout=3):
    if host in _HOST_IP_CACHE: return _HOST_IP_CACHE[host]
    out = []
    try:
        loop = asyncio.get_running_loop()
        infos = await asyncio.wait_for(loop.getaddrinfo(host, 443, type=socket.SOCK_STREAM), timeout)
        for info in infos:
            ip = info[4][0]
            if ip not in out: out.append(ip)
    except Exception: out = []
    if out: _HOST_IP_CACHE[host] = out
    return out

async def lookup_asn_for_ip(ip, session, timeout=3):
    if ip in _ASN_CACHE: return _ASN_CACHE[ip]
    asn = None
    try:
        parts = ip.split(".")
        if len(parts) == 4:
            q = f"{parts[3]}.{parts[2]}.{parts[1]}.{parts[0]}.origin.asn.cymru.com"
            async with session.get("https://cloudflare-dns.com/dns-query",
                params={"name": q, "type": "TXT"}, headers={"Accept": "application/dns-json"},
                timeout=aiohttp.ClientTimeout(total=timeout)) as r:
                if r.status == 200:
                    data = await r.json()
                    answers = data.get("Answer") or []
                    if answers:
                        txt = str(answers[0].get("data", "")).strip().strip('"')
                        cand = txt.split("|")[0].strip()
                        if cand.isdigit(): asn = cand
    except Exception: asn = None
    _ASN_CACHE[ip] = asn
    return asn

async def lookup_asn(host, session, timeout=3, max_ips=3):
    ips = await resolve_ips(host, timeout)
    for ip in ips[:max_ips]:
        asn = await lookup_asn_for_ip(ip, session, timeout)
        if asn and asn in BLOCKED_ASNS: return asn
    return None

async def resolves_to_cf(domain, timeout=3):
    try:
        ips = await resolve_ips(domain, timeout)
        for ip in ips:
            try:
                if any(ipaddress.ip_address(ip) in net for net in CF_NETS): return True
            except ValueError: continue
    except Exception: pass
    return False

def dedupe_backends(cf_links, front_domains, old_set):
    groups = {}
    for l in cf_links:
        bid = backend_id(l)
        if not bid[0]: continue
        groups.setdefault(bid, []).append(l)
    def rank(l):
        f = front_host(l); st = front_domains.get(f, {})
        return (0 if l.split("#")[0] in old_set else 1,
                VERDICT_PRIOR.get(st.get("verdict", "unknown"), 2))
    out = []
    for bid, ls in groups.items():
        ls.sort(key=rank)
        out.append({"link": ls[0], "backend_id": bid, "host": bid[0]})
    def host_rank(b):
        st = front_domains.get(b["host"], {})
        return (0 if b["link"].split("#")[0] in old_set else 1,
                VERDICT_PRIOR.get(st.get("verdict", "unknown"), 2),
                -float(st.get("best_tail_mbps", 0) or 0))
    out.sort(key=host_rank)
    by_host = {}
    for b in out: by_host.setdefault(b["host"], []).append(b)
    hosts = sorted(by_host, key=lambda h: host_rank(by_host[h][0]))
    interleaved = []
    while len(interleaved) < len(out):
        for h in hosts:
            if by_host[h]: interleaved.append(by_host[h].pop(0))
    return interleaved

VERDICT_PRIOR = {"unlimited": 0, "stable": 0, "candidate": 1, "recovering": 1,
                 "unknown": 2, "cut_slow": 3, "cut_early": 4, "dead": 5}

async def filter_cf_backends(raw_links, front_domains, session, budget_s=None):
    if budget_s is None: budget_s = CF_PREFILTER_SECONDS
    start = time.time(); cache = {}; kept = []; checked = 0; asn_rejected = 0
    truncated = False
    def prio(link):
        return 0 if front_domains.get(raw_backend(link), {}).get("verdict") in (
            "stable", "unlimited", "candidate", "recovering") else 1
    ordered = sorted(raw_links, key=prio)
    sem = asyncio.Semaphore(32); asn_sem = asyncio.Semaphore(8)
    async def check(link):
        nonlocal asn_rejected
        b = raw_backend(link)
        if not b or is_ip_address(b) or not is_valid_public_host(b): return None
        if is_bad_backend(b): return None
        if b not in cache:
            async with sem:
                if b not in cache:
                    ok = await resolves_to_cf(b, timeout=2)
                    if ok:
                        async with asn_sem: asn = await lookup_asn(b, session)
                        if asn and asn in BLOCKED_ASNS: ok = False; asn_rejected += 1
                    cache[b] = ok
        return link if cache[b] else None
    for i in range(0, len(ordered), 500):
        if time.time() - start > budget_s: truncated = True; break
        chunk = ordered[i:i + 500]
        res = await asyncio.gather(*[check(l) for l in chunk])
        checked += len(chunk); kept.extend(r for r in res if r)
    if truncated: print(f"[cf_filter] budget exceeded after {checked}", file=sys.stderr)
    return kept, {"checked": checked, "kept": len(kept), "hosts": len(cache),
                  "asn_rejected": asn_rejected, "truncated": truncated}

def build_stream_settings(net, security, host_hdr, sni, path, service_name="",
                          fp="chrome", alpn=None, allow_insecure=False, mode="auto", pcs=""):
    if net not in ("xhttp", "ws", "grpc", "httpupgrade") or security != "tls": return None
    stream = {"network": net}
    if net == "xhttp":
        cfg = {"path": path or "/", "mode": mode or "auto"}
        if host_hdr: cfg["host"] = host_hdr
        stream["xhttpSettings"] = cfg
    elif net == "ws":
        cfg = {"path": path or "/"}
        if host_hdr: cfg["host"] = host_hdr
        stream["wsSettings"] = cfg
    elif net == "grpc": stream["grpcSettings"] = {"serviceName": service_name or ""}
    elif net == "httpupgrade":
        cfg = {"path": path or "/"}
        if host_hdr: cfg["host"] = host_hdr
        stream["httpupgradeSettings"] = cfg
    tls = {"serverName": sni or host_hdr}
    if fp: tls["fingerprint"] = fp
    if alpn: tls["alpn"] = alpn
    if pcs: tls["pinnedPeerCertSha256"] = pcs
    stream["security"] = "tls"; stream["tlsSettings"] = tls
    return stream

def link_outbound(link, tag="proxy"):
    try:
        link = normalize_link_scheme(link); parsed = urllib.parse.urlparse(link)
        if parsed.scheme != "vless" or not is_valid_public_host(parsed.hostname) or not parsed.username: return None
        q = urllib.parse.parse_qs(parsed.query)
        net = (q.get("type", ["ws"])[0] or "ws").lower()
        sec = (q.get("security", ["tls"])[0] or "tls").lower()
        host_hdr = urllib.parse.unquote(q.get("host", [""])[0])
        sni = urllib.parse.unquote(q.get("sni", [host_hdr])[0])
        path_raw = urllib.parse.unquote(q.get("path", ["/"])[0] or "/")
        path = path_raw if path_raw.startswith("/") else "/" + path_raw
        service_name = urllib.parse.unquote(q.get("serviceName", [""])[0])
        fp = q.get("fp", ["chrome"])[0]; mode = q.get("mode", ["auto"])[0]
        pcs = q.get("pcs", [""])[0].strip()
        flow = urllib.parse.unquote(q.get("flow", [""])[0]).strip()
        alpn_raw = q.get("alpn", [""])[0]
        alpn = [a.strip() for a in urllib.parse.unquote(alpn_raw).split(",") if a.strip()] if alpn_raw else None
        if fp not in ("chrome", "firefox", "safari"): fp = "chrome"
        stream = build_stream_settings(net, sec, host_hdr, sni, path, service_name, fp, alpn, False, mode, pcs)
        if not stream: return None
        # Xray >= 26.12.22 removed settings.vnext; flat settings is also
        # accepted by 26.11.9, so emit the new form unconditionally.
        settings = {"address": parsed.hostname, "port": int(parsed.port or 443),
                    "id": parsed.username, "encryption": "none"}
        if flow: settings["flow"] = flow
        if ENABLE_FRAGMENT: stream["sockopt"] = {"dialerProxy": "frag-out"}
        return {"tag": tag, "protocol": "vless",
                "settings": settings,
                "streamSettings": stream}
    except Exception: return None

def build_batch_config(cands, base_port):
    inbounds, outbounds, rules, valid = [], [], [], []
    for i, c in enumerate(cands):
        link = c["link"] if isinstance(c, dict) else c
        ob = link_outbound(link, f"out{i}")
        if not ob: continue
        inbounds.append({"tag": f"in{i}", "listen": "127.0.0.1", "port": base_port + i,
                         "protocol": "socks", "settings": {"auth": "noauth", "udp": False}})
        outbounds.append(ob)
        rules.append({"type": "field", "inboundTag": [f"in{i}"], "outboundTag": f"out{i}"})
        valid.append((base_port + i, c))
    cfg = {"log": {"loglevel": "none"}, "inbounds": inbounds,
           "outbounds": outbounds + [{"tag": "direct", "protocol": "freedom"}],
           "routing": {"domainStrategy": "AsIs", "rules": rules}}
    if ENABLE_FRAGMENT:
        cfg["outbounds"].append({"tag": "frag-out", "protocol": "freedom",
            "settings": {"fragment": {"packets": "tlshello", "length": "50-100", "interval": "10-20"}}})
    return cfg, valid

async def _wait_ports(ports, timeout=6.0):
    pending = set(ports); deadline = time.time() + timeout
    while pending and time.time() < deadline:
        for p in list(pending):
            try:
                r, w = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", p), 0.3)
                w.close()
                pending.discard(p)
            except Exception: pass
        if pending: await asyncio.sleep(0.1)
    return not pending

async def _curl(args, timeout):
    try:
        p = await asyncio.create_subprocess_exec("curl", *args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        out, _ = await asyncio.wait_for(p.communicate(), timeout)
        return out.decode("utf-8", "ignore"), p.returncode
    except Exception:
        return "", -1

async def _curl_socks(port, url, max_time=6, write_out=None, headers=None, follow=False):
    args = ["-s", "-k", "-A", UA, "--socks5-hostname", f"127.0.0.1:{port}", "--max-time", str(max_time)]
    if follow: args.append("-L")
    for h in (headers or []): args += ["-H", h]
    if write_out: args += ["-o", "/dev/null", "-w", write_out]
    args.append(url)
    return await _curl(args, max_time + 3)

async def get_direct_ip():
    try:
        out, rc = await _curl(["-s", "--max-time", "6", CF_TRACE_URL], 9)
        m = re.search(r"^ip=([0-9a-fA-F:.]+)\s*$", out, re.M)
        return m.group(1) if m else ""
    except Exception: return ""

async def _probe_trace(port):
    t0 = time.perf_counter()
    body, rc = await _curl_socks(port, CF_TRACE_URL, max_time=4)
    ttfb = int((time.perf_counter() - t0) * 1000)
    if rc != 0 or not body: return None
    if "h=speed.cloudflare.com" not in body or "colo=" not in body: return None
    m = re.search(r"^ip=([0-9a-fA-F:.]+)\s*$", body, re.M)
    if not m: return None
    warp_on = bool(re.search(r"^warp=on\s*$", body, re.M))
    return m.group(1), ttfb, warp_on

async def _probe_speed(port, direct_ip, exit_ip, warp_on=False):
    if not exit_ip:
        _diag("speed_no_exit_ip"); return None
    if not warp_on and exit_ip == direct_ip:
        _diag("speed_exit_equals_direct"); return None
    body, rc = await _curl_socks(port, CF_DOH_URL, max_time=7, headers=["accept: application/dns-json"])
    if rc != 0:
        _diag("doh_curl_fail"); return None
    try: j = json.loads(body)
    except Exception:
        _diag("doh_bad_response"); return None
    if j.get("Status") != 0 or not j.get("Answer"):
        _diag("doh_bad_response"); return None
    _diag("doh_pass")
    samples = []
    plan = [SCREEN_BYTES] + [VERIFY_BYTES] * max(0, SPEED_ROUNDS - 1)
    for n in plan:
        out, rc = await _curl_socks(port, CF_DOWN_URL.format(n=n), max_time=10,
                                    write_out="%{http_code}:%{size_download}:%{speed_download}", follow=True)
        parts = out.strip().split(":")
        if len(parts) != 3 or parts[0] not in ("200", "206"):
            _diag("down_http_" + (parts[0] if parts and parts[0].isdigit() else "curl_fail")); break
        try:
            got = float(parts[1]); spd = float(parts[2]) * 8 / 1_000_000
        except ValueError: break
        if got < n * 0.8:
            _diag("down_short"); break
        samples.append(round(spd, 2))
        await asyncio.sleep(0.25)
    if len(samples) < max(2, len(plan) - 1):
        _diag("speed_samples_low"); return None
    _diag("speed_pass")
    a, b, c = samples[0], samples[1], samples[-1]
    shaped = (a > 3 * max(b, 0.01)) and (c < 0.5 * max(b, 0.01))
    med = statistics.median(samples[1:])
    return {"speed_mbps": round(med, 2), "samples": samples, "shaped": bool(shaped)}

def probe_score(r):
    sp = max(r.get("speed_mbps", 0), 0.01)
    s = 10.0 * (sp / (sp + 2.0))
    s -= min(r.get("ttfb_ms", 0), 3000) / 600.0
    if r.get("shaped"): s -= 4.0
    if sp < MIN_SPEED_MBPS: s -= 3.0
    return round(s, 3)

async def probe_batch(cands, direct_ip, base_port=20000):
    results = []
    for start in range(0, len(cands), PROBE_BATCH_SIZE):
        if remaining() < 90: break
        chunk = cands[start:start + PROBE_BATCH_SIZE]
        cfg, valid = build_batch_config(chunk, base_port)
        if not valid: continue
        cfg_path = f"/tmp/xray_batch_{base_port}_{start}.json"
        err_path = cfg_path + ".err"
        with open(cfg_path, "w") as f: json.dump(cfg, f)
        _diag("batches"); _diag("candidates_tested", len(valid))
        err_file = open(err_path, "wb")
        proc = await asyncio.create_subprocess_exec(XRAY_BIN, "run", "-config", cfg_path,
                                                     stdout=subprocess.DEVNULL, stderr=err_file)
        try:
            if not await _wait_ports([p for p, _ in valid]):
                _diag("xray_start_failures")
                err_file.flush()
                try:
                    tail = open(err_path, encoding="utf-8", errors="ignore").read()[-500:].strip()
                except Exception: tail = ""
                print(f"[probe] xray ports failed (batch {start}) rc={proc.returncode}: {tail}", file=sys.stderr)
                continue
            sem1 = asyncio.Semaphore(PROBE_CONC_P1)
            async def p1(port, c):
                async with sem1:
                    tr = await _probe_trace(port)
                    _diag("trace_pass" if tr else "trace_fail")
                    return (port, c, tr) if tr else None
            alive = [x for x in await asyncio.gather(*[p1(p, c) for p, c in valid]) if x]
            sem2 = asyncio.Semaphore(PROBE_CONC_P2)
            async def p2(item):
                port, c, tr = item
                exit_ip, ttfb, warp_on = tr
                async with sem2:
                    sp = await _probe_speed(port, direct_ip, exit_ip, warp_on)
                    if not sp: return None
                    r = {"link": c["link"], "backend_id": c.get("backend_id"),
                         "host": c.get("host") or host_key(c["link"]),
                         "front": front_host(c["link"]), "exit_ip": exit_ip,
                         "ttfb_ms": ttfb, "speed_mbps": sp["speed_mbps"],
                         "samples": sp["samples"], "shaped": sp["shaped"]}
                    r["score"] = probe_score(r)
                    r["verdict"] = "stable" if (not r["shaped"] and r["speed_mbps"] >= GOOD_SPEED_MBPS) else "candidate"
                    return r
            results += [x for x in await asyncio.gather(*[p2(x) for x in alive]) if x]
        finally:
            try:
                proc.terminate()
                await asyncio.wait_for(proc.wait(), 3)
            except Exception:
                try: proc.kill()
                except Exception: pass
            err_file.close()
            if os.path.exists(cfg_path): os.remove(cfg_path)
            if os.path.exists(err_path): os.remove(err_path)
    return results

def _front_age_days(st):
    ts = st.get("last_ok") or ""
    try:
        dt = datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        return max(0.0, (datetime.now(timezone.utc) - dt).total_seconds() / 86400)
    except Exception:
        return 999.0

def choose_fronts(front_domains, cf_ips, old_links):
    # Multi-front hunting (pre-v4.3 behaviour): several gateways rotate per
    # round instead of two fronts frozen on early-December history.
    # Ranking decays with age: a domain whose last success is >14 days old
    # drops behind recently-live hosts regardless of historical speed.
    fronts = []
    for l in old_links:
        f = front_host(l)
        if f: fronts.append(f)
    ranked = sorted(front_domains.items(),
                    key=lambda kv: (VERDICT_PRIOR.get(kv[1].get("verdict", "unknown"), 2)
                                    + (2 if _front_age_days(kv[1]) > 14 else 0),
                                    -float(kv[1].get("best_tail_mbps", 0) or 0)))
    domains = [d for d, _ in ranked[:8]]
    ips = list(cf_ips or [])
    # Interleave domains and fast CF IPs so IPs always reach a front slot.
    for i in range(max(len(domains), len(ips))):
        if i < len(domains): fronts.append(domains[i])
        if i < len(ips): fronts.append(ips[i])
    out = []
    for f in fronts:
        if f and f not in out: out.append(f)
    return out[:max(FRONT_ATTEMPTS + 4, 8)]

async def verify_backends(backends, fronts, direct_ip):
    PROBE_DIAGNOSTICS.clear()
    results = []
    pending = list(backends)
    fronts = fronts[:FRONT_ATTEMPTS]
    block = 480
    for start in range(0, len(backends), block):
        chunk_ids = {tuple(b["backend_id"]) for b in backends[start:start + block]}
        for front in fronts:
            todo = [b for b in pending if tuple(b["backend_id"]) in chunk_ids]
            if not todo or remaining() < 120: break
            cands = []
            for b in todo:
                link = build_front_candidate(b["link"], front)
                if not link: continue
                cands.append({"link": link, "backend_id": b["backend_id"], "host": b["host"]})
            if not cands: continue
            res = await probe_batch(cands, direct_ip, base_port=20000)
            for r in res: r["front"] = front
            results += res
            done = {tuple(r["backend_id"]) for r in results if r.get("backend_id")}
            pending = [b for b in pending if tuple(b["backend_id"]) not in done]
            print(f"[verify] front={front} block={start // block} tested={len(cands)} passed={len(res)} pending={len(pending)}")
        if not pending or remaining() < 120: break
    return results

def build_front_candidate(link, front_address, charging_axis=None):
    try:
        link = normalize_link_scheme(link)
        if not link.startswith("vless://"): return None
        parsed = urllib.parse.urlparse(link)
        if not parsed.username: return None
        port = int(parsed.port or 443)
        if port not in CF_TLS_PORTS: return None
        query = urllib.parse.parse_qs(parsed.query)
        net_type = (query.get("type", [""])[0]).lower()
        security = (query.get("security", [""])[0]).lower()
        if net_type not in ("xhttp", "ws", "grpc", "httpupgrade") or security != "tls": return None
        host_val = urllib.parse.unquote(query.get("host", [""])[0]).strip()
        sni_val = urllib.parse.unquote(query.get("sni", [""])[0]).strip()
        orig_host = parsed.hostname or ""
        real = host_val or sni_val or (orig_host if not is_ip_address(orig_host) else "")
        if not real or is_ip_address(real) or not is_valid_public_host(real): return None
        raw_path = urllib.parse.unquote(query.get("path", ["/"])[0] or "/")
        if not raw_path.startswith("/"): raw_path = "/" + raw_path
        if is_ip_address(front_address):
            query["host"] = [real]; query["sni"] = [real]
        else:
            if charging_axis == "sni":
                query["host"] = [real]; query["sni"] = [front_address]
            else:
                query["host"] = [real]; query["sni"] = [real]
        query["path"] = [raw_path]; query["encryption"] = ["none"]
        for bad_param in ("allowInsecure", "fm", "dialMode", "cs", "pcs"):
            query.pop(bad_param, None)
        if (query.get("fp") or [""])[0] in ("unsafe", "hellochrome_120", ""): query["fp"] = ["chrome"]
        if net_type == "grpc" and "alpn" not in query: query["alpn"] = ["h2"]
        return urllib.parse.urlunparse(parsed._replace(
            netloc=f"{parsed.username}@{front_address}:{port}",
            query=urllib.parse.urlencode(query, doseq=True), fragment=""))
    except Exception: return None

def update_hosts_state(stats, results):
    hosts = stats.setdefault("hosts", {})
    now = time.time()
    by = {}
    for r in results: by.setdefault(r["host"], []).append(r)
    for h, ls in by.items():
        st = hosts.setdefault(h, {"ewma": 0.0, "low": 0, "runs": 0, "blocked_until": 0,
                                   "first_seen": now_iso(), "last_ok": None})
        best = max(x["speed_mbps"] for x in ls)
        st["runs"] = int(st.get("runs", 0)) + 1
        st["last_seen"] = now
        st["ewma"] = round(0.6 * best + 0.4 * float(st.get("ewma") or 0), 2) if st.get("ewma") else round(best, 2)
        if best < HOST_LOW_SPEED_MBPS or all(x.get("shaped") for x in ls):
            st["low"] = int(st.get("low", 0)) + 1
        else:
            st["low"] = 0; st["last_ok"] = now_iso()
        if st["low"] >= HOST_LOW_STREAK_BLOCK:
            st["blocked_until"] = now + HOST_BLOCK_HOURS * 3600
            st["low"] = 0

def select_publish(results, stats, old_set, target=TARGET_PUBLISH):
    now = time.time()
    hosts_state = stats.setdefault("hosts", {})
    def blocked(h): return float(hosts_state.get(h, {}).get("blocked_until", 0)) > now
    by_host = {}
    for r in results: by_host.setdefault(r["host"], []).append(r)
    sat = set()
    for h, ls in by_host.items():
        if len(ls) >= 3:
            shaped_ratio = sum(1 for x in ls if x.get("shaped")) / len(ls)
            best = max(x["speed_mbps"] for x in ls)
            if shaped_ratio >= SHAPED_HOST_RATIO and best < GOOD_SPEED_MBPS: sat.add(h)
    pool = []
    for r in results:
        if r["host"] in sat or blocked(r["host"]): continue
        if r.get("shaped"): continue
        if r["speed_mbps"] < MIN_SPEED_MBPS: continue
        base = r["link"].split("#")[0]
        sc = r["score"] * (STICKY_BONUS if base in old_set else 1.0)
        pe = stats.get("pages", {}).get(r["host"])
        if pe and (now - float(pe.get("first_seen", 0))) <= PAGES_FRESH_HOURS * 3600:
            sc += 0.5
        r["final_score"] = round(sc, 3)
        pool.append(r)
    pool.sort(key=lambda r: -r["final_score"])
    if not pool: return [], "nothing_passed"
    n_hosts = len({r["host"] for r in pool})
    cap_host = 1 if n_hosts >= target else 2
    picked = []; used_host = {}; used_uuid = {}; used_backend = set(); used_front = {}
    for r in pool:
        if len(picked) >= target: break
        h = r["host"]
        bid = tuple(r["backend_id"]) if r.get("backend_id") else (h, "", "")
        uid = urllib.parse.urlparse(r["link"]).username or ""
        f = r["front"]
        if used_host.get(h, 0) >= cap_host: continue
        if bid in used_backend: continue
        if used_uuid.get(uid, 0) >= MAX_PER_UUID: continue
        if used_front.get(f, 0) >= 4: continue
        used_host[h] = used_host.get(h, 0) + 1
        used_backend.add(bid)
        used_uuid[uid] = used_uuid.get(uid, 0) + 1
        used_front[f] = used_front.get(f, 0) + 1
        picked.append(r)
    if not picked: return [], "nothing_picked"
    degraded = None
    if len(picked) < target: degraded = f"few_links_{len(picked)}_of_{target}"
    if len({r["host"] for r in picked}) == 1: degraded = "single_host"
    return picked, degraded

def decode_vless_only(text):
    lines = []; stripped = text.strip()
    if "://" not in stripped[:60]:
        try:
            padded = stripped + "=" * ((4 - len(stripped) % 4) % 4)
            decoded = base64.b64decode(padded).decode("utf-8", errors="ignore")
            if "://" in decoded: text = decoded
        except Exception: pass
    for line in text.splitlines():
        line = normalize_link_scheme(line)
        if line.startswith("vless://"): lines.append(line)
    return lines

def is_html(text):
    head = (text or "")[:300].lower()
    return "<html" in head or "<!doctype" in head or "<body" in head

def extract_vless(text):
    out = []
    if not text: return out
    for m in VLESS_RE.finditer(html.unescape(text)):
        link = m.group(0).rstrip("\"';)")
        if len(link) > 12: out.append(link)
    return out

def extract_b64_vless(text):
    out = []
    if not text: return out
    for x in B64_RE.findall(html.unescape(text))[:20]:
        try:
            d = base64.b64decode(x + "=" * ((4 - len(x) % 4) % 4)).decode("utf-8", "ignore")
        except Exception: continue
        if "vless://" in d: out += [l.strip() for l in d.splitlines() if l.strip().startswith("vless://")]
    return out

def mirror_urls(url):
    m = re.match(r"https://raw\.githubusercontent\.com/([^/]+)/([^/]+)/([^/]+)/(.*)$", url)
    if not m: return []
    owner, repo, branch, path = m.groups()
    out = [tpl.format(owner=owner, repo=repo, branch=branch, path=path) for tpl in MIRROR_HOSTS]
    out += [pre + url for pre in MIRROR_PROXIES]
    return out

def source_label(url):
    m = re.match(r"https://raw\.githubusercontent\.com/([^/]+)/([^/]+)/([^/]+)/(.*)$", url)
    if m: return f"{m.group(1)}/{m.group(2)}@{m.group(3)}/{m.group(4)}"
    m = re.match(r"https://cdn\.jsdelivr\.net/gh/([^/]+)/([^/]+)@([^/]+)/(.*)$", url)
    if m: return f"{m.group(1)}/{m.group(2)}@{m.group(3)}/{m.group(4)}"
    return url.rsplit("/", 1)[-1] or url

async def fetch_telegram(session, channel, pages=2):
    links = set(); url = "https://t.me/s/" + channel
    for _ in range(pages):
        try:
            async with session.get(url, timeout=aiohttp.ClientTimeout(total=15)) as r:
                if r.status != 200: break
                text = await r.text()
        except Exception: break
        found = extract_vless(text)
        if found: links.update(found)
        links.update(extract_b64_vless(text))
        ids = [int(x) for x in re.findall(r'data-post="' + re.escape(channel) + r'/(\d+)"', text)]
        if not ids: break
        url = "https://t.me/s/" + channel + "?before=" + str(min(ids))
    return links

async def hunt_pages_dev(session, stats, extra_hosts=None):
    pages = stats.setdefault("pages", {})
    now = time.time()
    candidates = set(extra_hosts or [])
    try:
        headers = {"User-Agent": "Mozilla/5.0", "Accept": "application/vnd.github+json"}
        if GH_TOKEN: headers["Authorization"] = f"Bearer {GH_TOKEN}"
        for q in ['pages.dev vless', '"pages.dev" "vless://"']:
            try:
                url = "https://api.github.com/search/code?q=" + urllib.parse.quote(q) + "&sort=indexed&order=desc&per_page=20"
                async with session.get(url, headers=headers, timeout=aiohttp.ClientTimeout(total=12)) as r:
                    if r.status != 200: continue
                    data = await r.json()
                for item in (data.get("items") or []):
                    raw = (item.get("html_url") or "").replace("github.com", "raw.githubusercontent.com").replace("/blob/", "/")
                    if not raw: continue
                    txt = await fetch_text(session, raw, timeout=12)
                    if txt: candidates.update(PAGES_HOST_RE.findall(html.unescape(txt)))
            except Exception: continue
    except Exception: pass
    fresh = []
    for h in candidates:
        h = (h or "").lower().strip()
        if not h.endswith(".pages.dev"): continue
        e = pages.setdefault(h, {"first_seen": now, "last_probe": 0, "ok": 0, "fails": 0})
        if e.get("last_probe") and now - e["last_probe"] < 3600: continue
        if e.get("fails", 0) >= 6 and now - float(e.get("first_seen", now)) > PAGES_KEEP_HOURS * 3600: continue
        fresh.append(h)
    fresh.sort(key=lambda h: float(pages[h].get("first_seen", now)), reverse=True)
    fresh = fresh[:PAGES_MAX_PROBE]
    links = set(); sem = asyncio.Semaphore(8)
    async def probe(h):
        async with sem:
            pages[h]["last_probe"] = now
            found = []
            for p in ["/", "/sub", "/vless", "/?ed=2048"]:
                try:
                    async with session.get(f"https://{h}{p}", timeout=aiohttp.ClientTimeout(total=6),
                                            allow_redirects=True, headers={"User-Agent": UA}) as r:
                        if r.status != 200: continue
                        body = await r.text(errors="ignore")
                        found = extract_vless(body)
                        if not found:
                            try:
                                dec = base64.b64decode(body.strip() + "===").decode("utf-8", "ignore")
                                found = extract_vless(dec)
                            except Exception: pass
                        if found: break
                except Exception: continue
            if found:
                pages[h]["ok"] = int(pages[h].get("ok", 0)) + 1
                pages[h]["fails"] = 0
            else:
                pages[h]["fails"] = int(pages[h].get("fails", 0)) + 1
            return found
    res = await asyncio.gather(*[probe(h) for h in fresh], return_exceptions=True)
    for r in res:
        if isinstance(r, list): links.update(r)
    return links

async def fetch_all_sources(active_sources, sources_state, stats=None):
    links = set(); per_source = {}
    ok_sources = set(); tg_ok = 0; extra_ok = 0
    headers = {"User-Agent": UA}; sem = asyncio.Semaphore(24)
    failed = []; recovered = set(); pages_hosts = set()
    def harvest(txt):
        if txt: pages_hosts.update(PAGES_HOST_RE.findall(html.unescape(txt)))
    async with aiohttp.ClientSession(headers=headers) as session:
        async def get_links(url):
            async with sem:
                txt = await fetch_text(session, url, timeout=30)
            if txt is None: return None
            harvest(txt)
            if is_html(txt): return extract_vless(txt)
            found = decode_vless_only(txt)
            return found if found else extract_vless(txt)
        results = await asyncio.gather(*[get_links(u) for u in active_sources], return_exceptions=True)
        dead_repos = set()
        for url, res in zip(active_sources, results):
            links_count = len(res) if isinstance(res, list) else 0
            update_source_health(sources_state, url, links_count)
            if links_count > 0:
                links.update(res); ok_sources.add(url)
                per_source[source_label(url)] = links_count
            else:
                failed.append(url)
                m = re.match(r"https://raw\.githubusercontent\.com/([^/]+)/([^/]+)/", url)
                if m: dead_repos.add((m.group(1), m.group(2)))
        channels = list(TELEGRAM_SEED)
        if stats is not None:
            extra_channels = stats.get("telegram_channels", [])
            if extra_channels:
                channels = list(dict.fromkeys(channels + extra_channels))
        tg = await asyncio.gather(*[fetch_telegram(session, c) for c in channels], return_exceptions=True)
        for c, res in zip(channels, tg):
            if isinstance(res, set) and res:
                links.update(res); tg_ok += 1
                per_source["tg:" + c] = len(res)
        jobs = []
        for u in failed:
            for m in mirror_urls(u): jobs.append((u, m))
        if jobs:
            res2 = await asyncio.gather(*[get_links(m) for _, m in jobs], return_exceptions=True)
            for (orig, _), r in zip(jobs, res2):
                if orig in recovered: continue
                if isinstance(r, list) and r:
                    links.update(r); ok_sources.add(orig); recovered.add(orig)
                    update_source_health(sources_state, orig, len(r))
        if remaining() > 240:
            repo_urls = []
            for owner, repo, branch in SOURCE_REPOS:
                if (owner, repo) not in dead_repos: continue
                repo_urls += await repo_file_urls(session, owner, repo, branch)
            if repo_urls:
                res3 = await asyncio.gather(*[get_links(u) for u in repo_urls], return_exceptions=True)
                for u, r in zip(repo_urls, res3):
                    if isinstance(r, list) and r:
                        links.update(r); extra_ok += 1
                        per_source[source_label(u)] = len(r)
        if stats is not None:
            hunted = await hunt_pages_dev(session, stats, pages_hosts)
            links.update(hunted)
    sources_ok = min(len(ok_sources), len(active_sources))
    return list(links), sources_ok, per_source, {"failed": failed, "mirror_ok": len(recovered),
                                                  "tg_ok": tg_ok, "extra_ok": extra_ok}

def split_message(text, limit=3800):
    parts, cur = [], ""
    for line in text.split("\n"):
        while len(line) > limit:
            if cur: parts.append(cur); cur = ""
            parts.append(line[:limit]); line = line[limit:]
        if cur and len(cur) + len(line) + 1 > limit:
            parts.append(cur); cur = ""
        cur = f"{cur}\n{line}" if cur else line
    if cur: parts.append(cur)
    return parts or [""]

def _escape_code_blocks(text):
    def rep(m): return "<code>" + html.escape(m.group(1), quote=False) + "</code>"
    return re.sub(r"<code>(.*?)</code>", rep, text, flags=re.DOTALL)

async def send_telegram_arabic(text):
    if not BOT_TOKEN or not ADMIN_ID: return False
    html_text = _escape_code_blocks(text)
    url = f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage"
    keyboard = {"inline_keyboard": [[{"text": "🎯 فحص الشبكة (Mix)", "callback_data": "gh_domains"}],
                                     [{"text": "📊 حالة البوت", "callback_data": "check_status"}]]}
    chunks = split_message(html_text); ok_all = True
    try:
        async with aiohttp.ClientSession() as session:
            for i, part in enumerate(chunks):
                payload = {"chat_id": ADMIN_ID, "text": part, "parse_mode": "HTML", "disable_web_page_preview": True}
                if i == len(chunks) - 1: payload["reply_markup"] = keyboard
                async with session.post(url, json=payload, timeout=aiohttp.ClientTimeout(total=15)) as r:
                    if r.status != 200: ok_all = False
    except Exception as e:
        print(f"[telegram] failed: {e}", file=sys.stderr); ok_all = False
    return ok_all

async def pick_fast_cf_ips(count=12, sample=80):
    candidates = [ip for _, ip in OODI_CLEAN_IPS_DEFAULT]
    candidates += [str(ipaddress.ip_network(cidr)[random.randint(1, ipaddress.ip_network(cidr).num_addresses - 2)])
                   for cidr in CF_RANGES for _ in range(max(1, sample // len(CF_RANGES)))]
    candidates = list(dict.fromkeys(candidates))
    tested = []; sem = asyncio.Semaphore(30)
    async def probe(ip):
        async with sem:
            start = time.perf_counter()
            if await tcp_reachable(ip, 443, 2):
                tested.append((ip, round((time.perf_counter() - start) * 1000, 1)))
    await asyncio.gather(*[probe(ip) for ip in candidates])
    tested.sort(key=lambda x: x[1])
    best = [ip for ip, _ in tested[:count]]
    return best if best else [ip for _, ip in OODI_CLEAN_IPS_DEFAULT]

async def tcp_reachable(host, port, timeout=2.0):
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(host, int(port)), timeout)
        writer.close(); await writer.wait_closed(); return True
    except Exception: return False

def load_previous_links(path=None):
    path = path or os.path.join(SUB_DIR, "plain.txt")
    try:
        with open(path, "r", encoding="utf-8") as f:
            return [l.strip() for l in f if l.strip().startswith("vless://")]
    except Exception: return []

def make_link_name(speed, ping):
    return f"{int(round(speed))}mps/{int(round(ping))}ms"

def load_front_domains():
    data = load_json(FRONT_DOMAINS_PATH, {})
    for d, e in data.items():
        if not e.get("first_seen"): e["first_seen"] = now_iso()
        e.setdefault("last_ok", None); e.setdefault("verdict", "unknown")
        e.setdefault("success_streak", 0); e.setdefault("fail_streak", 0)
        e.setdefault("best_peak_mbps", 0.0); e.setdefault("best_tail_mbps", 0.0)
    return data

def ensure_front_domain(fd, domain):
    if domain not in fd:
        fd[domain] = {"first_seen": now_iso(), "last_ok": None, "success_streak": 0,
                       "fail_streak": 0, "best_peak_mbps": 0.0, "best_tail_mbps": 0.0,
                       "verdict": "unknown"}

def update_domain_state(entry, run_verdict, peak_mbps, tail_mbps):
    entry["last_ok"] = now_iso()
    entry["best_peak_mbps"] = round(max(entry.get("best_peak_mbps", 0.0), peak_mbps), 2)
    entry["best_tail_mbps"] = round(max(entry.get("best_tail_mbps", 0.0), tail_mbps), 2)
    if run_verdict in ("stable", "unlimited"):
        entry["success_streak"] = entry.get("success_streak", 0) + 1
        entry["fail_streak"] = 0
        entry["verdict"] = "unlimited" if run_verdict == "unlimited" else "stable" if entry["success_streak"] >= 3 else "candidate"
    else:
        entry["fail_streak"] = entry.get("fail_streak", 0) + 1
        entry["success_streak"] = 0
        if entry["fail_streak"] >= 5: entry["verdict"] = "dead"

async def run_scanner():
    asyncio.get_running_loop().set_default_executor(ThreadPoolExecutor(max_workers=64))
    front_domains = load_front_domains()
    stats = load_json(STATS_PATH, {"runs": []})
    stats.setdefault("runs", []); stats.setdefault("counter", 0)
    stats.setdefault("hosts", {}); stats.setdefault("pages", {})
    stats.setdefault("telegram_channels", [])
    sources_state = load_sources_state()

    discovery_added_sources = 0; discovery_added_channels = 0; discovery_ran = False
    if needs_discovery(sources_state, SOURCES_DISCOVERY_INTERVAL_HOURS):
        print(f"[discovery] Trigger: interval={SOURCES_DISCOVERY_INTERVAL_HOURS}h")
        try:
            discovery_added_sources, discovery_added_channels = await run_discovery(sources_state, stats)
            discovery_ran = True
            save_sources_state(sources_state)
            save_json(STATS_PATH, stats)
        except Exception as e:
            print(f"[discovery] failed: {e}", file=sys.stderr)

    active_sources, src_stats = pick_active_sources(sources_state)
    print(f"[sources] static={src_stats['static']} discovered_active={src_stats['discovered_active']} "
          f"revived={src_stats['revived']} skipped_dead={src_stats['skipped_dead']} total={src_stats['total']}")

    if not os.path.exists(XRAY_BIN) and not shutil.which(XRAY_BIN):
        await send_telegram_arabic("❌ xray binary missing!")
        raise RuntimeError("Missing xray binary")

    raw_links, sources_ok, per_source, src_info = await fetch_all_sources(active_sources, sources_state, stats)
    save_sources_state(sources_state)

    if not raw_links:
        await send_telegram_arabic("⚠️ تعذر جلب روابط VLESS.")
        save_json(FRONT_DOMAINS_PATH, front_domains); save_json(STATS_PATH, stats)
        return
    random.shuffle(raw_links)

    old_links = load_previous_links()
    old_set = {l.split("#")[0] for l in old_links}

    async with aiohttp.ClientSession() as _cf_session:
        cf_links, cf_stats = await filter_cf_backends(raw_links, front_domains, _cf_session)
        if not cf_links:
            await send_telegram_arabic(f"⚠️ <b>لا مرشحين:</b> ({len(raw_links)}) ليست خلف Cloudflare.")
            save_json(FRONT_DOMAINS_PATH, front_domains); save_json(STATS_PATH, stats)
            return

        backends = dedupe_backends(cf_links, front_domains, old_set)
        print(f"[scan] raw={len(raw_links)} cf_kept={cf_stats['kept']} backends={len(backends)}")

        cf_ips = await pick_fast_cf_ips(count=12, sample=80)
        fronts = choose_fronts(front_domains, cf_ips, old_links)
        live_fronts = [f for f in fronts if await tcp_reachable(f, 443, 2)]
        fronts = live_fronts[:FRONT_ATTEMPTS] or cf_ips[:1]

        direct_ip = await get_direct_ip()
        print(f"[scan] direct_ip={direct_ip} fronts={fronts}")

        results = await verify_backends(backends, fronts, direct_ip)
        print(f"[scan] verified={len(results)} (wall {int(time.time() - RUN_START)}s)")

        update_hosts_state(stats, results)

        host_results = {}
        for r in results: host_results.setdefault(r["host"], []).append(r)
        domain_results = {}
        for h, ls in host_results.items():
            ensure_front_domain(front_domains, h)
            best = max(x["speed_mbps"] for x in ls)
            all_shaped = all(x.get("shaped") for x in ls)
            v = "stable" if (best >= MIN_SPEED_MBPS and not all_shaped) else "cut_slow"
            update_domain_state(front_domains[h], v, best, best)
            domain_results[h] = {"tested": len(ls), "alive": sum(1 for x in ls if x["speed_mbps"] > 0),
                                  "peak": best, "tail": best, "pings": [x["ttfb_ms"] for x in ls]}

        picked, degraded = select_publish(results, stats, old_set, TARGET_PUBLISH)

        if not picked and ALLOW_DEGRADED_PUBLISH:
            weak = [r for r in results if not r.get("shaped") and r["speed_mbps"] > 0]
            weak.sort(key=lambda r: -r["speed_mbps"])
            picked = weak[:2]; degraded = "weak_unverified" if picked else None

        prev_bar = stats["runs"][-1].get("published_best_tail_mbps", 0) if stats["runs"] else 0.0

        if not picked:
            stats["counter"] = int(stats.get("counter", 0)) + 1
            stats["runs"].append({"ts": now_iso(), "sources_ok": sources_ok,
                "sources_total": len(active_sources), "raw_links": len(raw_links),
                "candidates": len(backends), "xray_pass": len(results),
                "sustained_pass": 0, "wall_seconds": int(time.time() - RUN_START),
                "best_tail_mbps": 0, "published": False,
                "published_best_tail_mbps": prev_bar, "notified": True,
                "failed_sources": len(src_info["failed"]),
                "probe_diagnostics": dict(PROBE_DIAGNOSTICS),
                "discovery_ran": discovery_ran,
                "discovery_added_sources": discovery_added_sources,
                "discovery_added_channels": discovery_added_channels})
            stats["runs"] = stats["runs"][-STATS_KEEP_RUNS:]
            save_json(STATS_PATH, stats); save_json(FRONT_DOMAINS_PATH, front_domains)
            disc_note = f"\n🔍 اكتشاف: +{discovery_added_sources} مصدر | +{discovery_added_channels} قناة" if discovery_ran else ""
            d = PROBE_DIAGNOSTICS
            down_fails = ", ".join(f"{k}={v}" for k, v in sorted(d.items()) if k.startswith("down_"))
            diag_note = (f"\n🔬 تشخيص: Xray فشل بدء <b>{d.get('xray_start_failures', 0)}/{d.get('batches', 0)}</b> دفعة | "
                         f"trace نجح <b>{d.get('trace_pass', 0)}</b> وفشل <b>{d.get('trace_fail', 0)}</b> | "
                         f"DoH نجح <b>{d.get('doh_pass', 0)}</b> | سرعة نجح <b>{d.get('speed_pass', 0)}</b>"
                         + (f" | تنزيل: {down_fails}" if down_fails else ""))
            headline = ("❌ <b>Xray ما اشتغل أصلاً هالجولة — عطل بنية تحتية، مو موت روابط.</b>"
                        if d.get("xray_start_failures") and not d.get("trace_pass")
                        else "⚠️ <b>لا روابط اجتازت الفحص الحقيقي هالجولة.</b>")
            await send_telegram_arabic(
                f"{headline}\n"
                f"خام: <b>{len(raw_links)}</b> | CF: <b>{cf_stats['kept']}</b> | "
                f"backends: <b>{len(backends)}</b> | trace+DoH+سرعة: <b>{len(results)}</b> | مقبول: <b>0</b>"
                f"{diag_note}\n"
                f"🛡️ الاشتراك السابق محفوظ.{disc_note}")
            return

        entries = []
        for r in picked:
            base = r["link"].split("#")[0]
            if PUBLISH_FRAGMENT: base += "&fragment=1,50-100,10-20,tlshello"
            entries.append([r["speed_mbps"], r["ttfb_ms"],
                            f"{base}#{make_link_name(r['speed_mbps'], r['ttfb_ms'])}",
                            r.get("verdict", "candidate")])
        entries = entries[:TARGET_PUBLISH]

        links_out = [e[2] for e in entries]
        best_speed = max(e[0] for e in entries)

        plain = "\n".join(links_out) + ("\n" if links_out else "")
        b64 = base64.b64encode(plain.encode()).decode() if plain else ""
        os.makedirs(SUB_DIR, exist_ok=True)
        with open(os.path.join(SUB_DIR, "plain.txt"), "w") as f: f.write(plain)
        with open(os.path.join(SUB_DIR, "base64.txt"), "w") as f: f.write(b64)

        stats["counter"] = int(stats.get("counter", 0)) + 1
        run_number = stats["counter"]
        stats["runs"].append({"ts": now_iso(), "sources_ok": sources_ok,
            "sources_total": len(active_sources), "raw_links": len(raw_links),
            "candidates": len(backends), "xray_pass": len(results),
            "sustained_pass": len(entries), "wall_seconds": int(time.time() - RUN_START),
            "best_tail_mbps": round(best_speed, 2), "published": True,
            "published_best_tail_mbps": round(best_speed, 2), "notified": True,
            "failed_sources": len(src_info["failed"]), "probe_diagnostics": dict(PROBE_DIAGNOSTICS),
            "cf_checked": cf_stats["checked"],
            "cf_kept": cf_stats["kept"], "cf_asn_rejected": cf_stats.get("asn_rejected", 0),
            "discovery_ran": discovery_ran,
            "discovery_added_sources": discovery_added_sources,
            "discovery_added_channels": discovery_added_channels})
        stats["runs"] = stats["runs"][-STATS_KEEP_RUNS:]
        save_json(STATS_PATH, stats)
        save_json(FRONT_DOMAINS_PATH, front_domains)

        lines = []
        if best_speed < 10.0:
            lines.append(f"⚠️ <b>تنبيه:</b> أفضل سرعة {best_speed}Mbps فقط.\n")
        if degraded: lines.append(f"⚠️ <b>وضع منقوص:</b> {degraded}\n")
        if discovery_ran:
            lines.append(f"🔍 <b>اكتشاف:</b> +{discovery_added_sources} مصدر | +{discovery_added_channels} قناة\n")
        lines.append(f"✅ <b>أسرع {len(entries)} روابط (فحص حقيقي — {SCAN_MODE}):</b>")
        lines.append(f"📊 نجح <b>{sources_ok}</b> من <b>{len(active_sources)}</b> مصدر | "
                     f"خام: <b>{len(raw_links)}</b> | CF: <b>{cf_stats['kept']}</b> | "
                     f"backends: <b>{len(backends)}</b> | trace+DoH+سرعة: <b>{len(results)}</b> | "
                     f"منشور: <b>{len(entries)}</b> ({int(time.time() - RUN_START)}ث)\n")
        for i, (sp, pn, link, v) in enumerate(entries):
            name = link.split("#")[-1]
            flag = "✅" if v in ("stable", "unlimited") else "🔸"
            crown = " 🥇" if i == 0 else ""
            lines.append(f"{flag} <b>{name}</b> — ⬇️ {sp}Mbps | ⏱️ {pn}ms | {v}{crown}")
            lines.append(f"   <code>{link}</code>")
        lines.append("\nℹ️ السرعات مقيسة من GitHub عبر WARP + trace + DoH + 1.8MB حقيقية.")

        await send_telegram_arabic("\n".join(lines))

async def main():
    try: await run_scanner()
    except Exception as e:
        traceback.print_exc(file=sys.stderr)
        try: await send_telegram_arabic(f"❌ خطأ: <code>{type(e).__name__}: {str(e)}</code>")
        except Exception: pass
        sys.exit(1)

if __name__ == "__main__":
    asyncio.run(main())
