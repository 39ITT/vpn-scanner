# scanner.py — Oodi Scanner v3.7.1
# (+ fix cap_mb math, remove [:15] from merge, sanitize fm/dialMode/cs/pcs in candidate,
#    expand throwaway TLDs, filter old bad backends from plain.txt)
import os, re, json, time, random, base64, socket, ipaddress, asyncio, subprocess, urllib.parse, html, sys, traceback, aiohttp
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone


def _env_int(name, default):
    try:
        return int(os.environ.get(name) or default)
    except ValueError:
        return default


def _env_float(name, default):
    try:
        return float(os.environ.get(name) or default)
    except ValueError:
        return default


BOT_TOKEN = (os.environ.get("BOT_TOKEN") or "").strip()
ADMIN_ID = (os.environ.get("ADMIN_ID") or "").strip()
GH_TOKEN = (os.environ.get("GH_TOKEN") or "").strip()
SCAN_MODE = (os.environ.get("SCAN_MODE") or "three_domains").strip()
CUSTOM_IP = (os.environ.get("CUSTOM_IP") or "").strip()
DIGEST_HOURS = _env_float("DIGEST_HOURS", 1.5)
FORCE_NOTIFY = _env_int("FORCE_NOTIFY", 0) == 1

MIN_SPEED_MBPS = 0.5
NO_DEGRADE_RATIO = 0.5
PUBLISHABLE = ("stable", "unlimited", "candidate", "recovering")

WALL_BUDGET = _env_int("WALL_BUDGET", 720)
RUN_START = time.time()
CF_TLS_PORTS = {443, 2053, 2083, 2087, 2096, 8443}

CPU_COUNT = os.cpu_count() or 2
MAX_PARALLEL = CPU_COUNT * 4
CHUNK_SIZE = CPU_COUNT * 8

FRONT_DOMAINS_PATH = "front_domains.json"
CF_POOL_PATH = "cf_pool.json"
STATS_PATH = "stats.json"
SOURCES_STATE_PATH = "sources_discovered.json"
SUB_DIR = "sub"
CUSTOM_REMARK = "Oodi"

STICKY_BONUS = 1.15
MAX_GH_PING_MS = _env_int("MAX_GH_PING_MS", 600)
CF_PREFILTER_SECONDS = _env_int("CF_PREFILTER_SECONDS", 120)
STATS_KEEP_RUNS = 300
SOURCES_DISCOVERY_INTERVAL = _env_int("SOURCES_DISCOVERY_INTERVAL", 6)
SOURCES_DEAD_REVIVE_DAYS = _env_int("SOURCES_DEAD_REVIVE_DAYS", 14)
SOURCES_DEAD_FAIL_STREAK = _env_int("SOURCES_DEAD_FAIL_STREAK", 5)
SOURCES_MAX_ACTIVE = _env_int("SOURCES_MAX_ACTIVE", 60)

FINAL_PING_SLOW_MS = _env_int("FINAL_PING_SLOW_MS", 3200)

MAX_PER_BACKEND = _env_int("MAX_PER_BACKEND", 2)
MAX_PER_UUID = _env_int("MAX_PER_UUID", 2)

STALE_LINK_HOURS = _env_int("STALE_LINK_HOURS", 36)
LINK_HEALTH_KEEP_DAYS = _env_int("LINK_HEALTH_KEEP_DAYS", 7)

SPEED_TEST_URLS = [
    "https://ash-speed.hetzner.com/100MB.bin",
    "https://fsn1-speed.hetzner.com/100MB.bin",
    "https://proof.ovh.net/files/10Mb.dat",
    "https://cachefly.cachefly.net/10mb.test",
]

PING_CHECK_URLS = (
    "http://cp.cloudflare.com/generate_204",
    "http://www.gstatic.com/generate_204",
    "http://connectivitycheck.gstatic.com/generate_204",
)

BASE_TARGETS = [
    "fastpay.iq", "shafaq.com", "switch.iq", "adjust-api.food.baly.iq",
    "parliament.iq", "baly.iq", "zaincash.iq", "earthlink.iq",
    "twitter.com", "anghami.com",
]

OODI_CLEAN_IPS_DEFAULT = [
    ("IP1", "104.16.0.1"), ("IP2", "108.162.192.1"),
    ("IP3", "188.114.98.0"), ("IP4", "173.245.59.114"),
]

CONFIG_SOURCES = [
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Splitted-By-Protocol/vless.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Protocols/vless.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/all_configs.txt",
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/all_sub.txt",
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/super-sub.txt",
    "https://raw.githubusercontent.com/MahanKenway/Freedom-V2Ray/main/configs/vless.txt",
    "https://raw.githubusercontent.com/MahanKenway/Freedom-V2Ray/main/configs/reality.txt",
    "https://raw.githubusercontent.com/V2RayRoot/V2RayConfig/main/Config/vless.txt",
    "https://raw.githubusercontent.com/roosterkid/openproxylist/main/V2RAY_RAW.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub1.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/vless.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt",
    "https://raw.githubusercontent.com/yebekhe/TelegramV2rayCollector/main/sub/normal/vless",
    "https://raw.githubusercontent.com/yebekhe/TelegramV2rayCollector/main/sub/base64/vless",
    "https://raw.githubusercontent.com/Leon406/SubCrawler/main/sub/share/vless",
    "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt",
    "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub",
    "https://raw.githubusercontent.com/ALIILAPRO/v2rayNG-Config/main/sub.txt",
    "https://raw.githubusercontent.com/mfuu/v2ray/master/v2ray",
    "https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/protocols/vless",
    "https://raw.githubusercontent.com/Barabama/FreeNodes/main/nodes/nodev2ray.txt",
    "https://raw.githubusercontent.com/Barabama/FreeNodes/main/nodes/nodefree.txt",
    "https://raw.githubusercontent.com/MohammadBahemmat/V2ray-Collector/main/servers/vless_servers.txt",
    "https://raw.githubusercontent.com/NiREvil/vless/main/sub/SSTime",
    "https://raw.githubusercontent.com/xiaoji235/airport-free/main/v2ray.txt",
    "https://raw.githubusercontent.com/wuqb2i4f/xray-config-toolkit/main/output/vless.txt",
    "https://raw.githubusercontent.com/swileran/v2ray-config-collector/main/output/vless.txt",
    "https://raw.githubusercontent.com/miladtahanian/Config-Collector/main/vless.txt",
    "https://raw.githubusercontent.com/looomix/Node-Configs/main/configs/protocols/Vless.txt",
    "https://raw.githubusercontent.com/ebrasha/free-v2ray-public-list/main/vless_configs.txt",
    "https://raw.githubusercontent.com/LalatinaHub/Mineral/master/result/nodes",
    "https://raw.githubusercontent.com/Surfboardv2ray/TGParse/main/splitted/vless",
    "https://raw.githubusercontent.com/MhdiTaheri/V2rayCollector/main/sub/vless",
]

MIRROR_HOSTS = [
    "https://cdn.jsdelivr.net/gh/{owner}/{repo}@{branch}/{path}",
    "https://fastly.jsdelivr.net/gh/{owner}/{repo}@{branch}/{path}",
    "https://gcore.jsdelivr.net/gh/{owner}/{repo}@{branch}/{path}",
    "https://raw.githack.com/{owner}/{repo}/{branch}/{path}",
]
MIRROR_PROXIES = [
    "https://ghproxy.net/",
    "https://gh-proxy.com/",
    "https://ghfast.top/",
    "https://wget.la/",
]
VLESS_RE = re.compile(r"vless://[^\s<>]+")
B64_RE = re.compile(r"[A-Za-z0-9+/]{200,}={0,2}")

VERDICT_RANK = {"unlimited": 0, "stable": 1, "candidate": 2, "recovering": 3,
                "cut_slow": 4, "cut_early": 5, "unknown": 6, "dead": 7, "rejected": 8}

BLOCKED_ASNS = {
    "58224", "16322", "24631", "12880", "44244", "31549",
    "197207", "57218", "48309", "39501", "48434", "61173",
    "210631", "16247", "205647", "212216", "48551", "56402", "6736",
    "49666", "51074", "43754", "25184",
}

BLOCKED_BACKEND_SUFFIXES = (
    ".workers.dev",
    ".kdns.fr",
    ".cfd.tel",
    ".customers.00-01.net",
    ".ir",
    ".ru",
    ".cn",
    ".netvia.ir",
    ".pages.dev",
)

# [FIX#4] توسيع قائمة TLDs الرخيصة/المؤقتة
THROWAWAY_TLDS = (
    ".xyz", ".tk", ".ml", ".ga", ".cf", ".gq",
    ".top", ".icu", ".cfd", ".sbs", ".site", ".online",
)

_ASN_CACHE = {}
_HOST_IP_CACHE = {}


def is_throwaway_domain(host):
    """نطاق يشبه 585456.xyz أو oracle.585456.top — عمره قصير."""
    h = (host or "").lower().strip().rstrip(".")
    if not h:
        return False
    if not any(h.endswith(t) for t in THROWAWAY_TLDS):
        return False
    parts = h.split(".")
    if len(parts) < 2:
        return False
    sld = parts[-2]
    if sld.isdigit() and len(sld) >= 4:
        return True
    if parts[0].isdigit() and len(parts[0]) >= 6:
        return True
    return False


def is_bad_backend(host):
    h = (host or "").lower().strip().rstrip(".")
    if not h:
        return True
    for pat in BLOCKED_BACKEND_SUFFIXES:
        if h == pat.lstrip(".") or h.endswith(pat):
            return True
    if is_throwaway_domain(h):
        return True
    return False


async def resolve_ips(host, timeout=3):
    if host in _HOST_IP_CACHE:
        return _HOST_IP_CACHE[host]
    out = []
    try:
        loop = asyncio.get_running_loop()
        infos = await asyncio.wait_for(
            loop.getaddrinfo(host, 443, type=socket.SOCK_STREAM), timeout)
        for info in infos:
            ip = info[4][0]
            if ip not in out:
                out.append(ip)
    except Exception:
        out = []
    if out:
        _HOST_IP_CACHE[host] = out
    return out


async def lookup_asn_for_ip(ip, session, timeout=3):
    if ip in _ASN_CACHE:
        return _ASN_CACHE[ip]
    asn = None
    try:
        parts = ip.split(".")
        if len(parts) == 4:
            q = f"{parts[3]}.{parts[2]}.{parts[1]}.{parts[0]}.origin.asn.cymru.com"
            async with session.get(
                "https://cloudflare-dns.com/dns-query",
                params={"name": q, "type": "TXT"},
                headers={"Accept": "application/dns-json"},
                timeout=aiohttp.ClientTimeout(total=timeout)) as r:
                if r.status == 200:
                    data = await r.json()
                    answers = data.get("Answer") or []
                    if answers:
                        txt = str(answers[0].get("data", "")).strip().strip('"')
                        cand = txt.split("|")[0].strip()
                        if cand.isdigit():
                            asn = cand
    except Exception:
        asn = None
    _ASN_CACHE[ip] = asn
    return asn


async def lookup_asn(host, session, timeout=3, max_ips=3):
    ips = await resolve_ips(host, timeout)
    for ip in ips[:max_ips]:
        asn = await lookup_asn_for_ip(ip, session, timeout)
        if asn and asn in BLOCKED_ASNS:
            return asn
    return None


CF_NETS = [ipaddress.ip_network(n) for n in (
    "104.16.0.0/13", "172.64.0.0/13", "162.158.0.0/15", "188.114.96.0/22",
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "197.234.240.0/22",
    "198.41.128.0/17", "131.0.72.0/22",
)]

CF_RANGES = ["188.114.96.0/22", "188.114.98.0/23", "104.16.0.0/13", "172.64.0.0/13", "162.158.0.0/15", "173.245.48.0/20"]

SEED_FRONT_DOMAINS = [
    "gov.iq", "asiacell.com", "korek.net", "zain.iq", "earthlink.iq",
    "fastpay.iq", "zaincash.iq", "amwal.iq", "miswag.com", "toters.iq",
    "foodpanda.iq", "rudaw.net", "algardenia.com", "shafaq.com",
    "youtube.com", "instagram.com", "facebook.com", "whatsapp.com", "snapchat.com", "tiktok.com",
]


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
        try:
            ip = ipaddress.ip_address(h)
        except ValueError:
            return False
        return bool(ip.is_global)
    if h.startswith("127.") or h.startswith("192.168.") or h.startswith("10."): return False
    if h.endswith(".local") or h.endswith(".internal") or h.endswith(".localhost"): return False
    return True


def normalize_link_scheme(link):
    s = link.strip()
    if s.lower().startswith("vless://"): return "vless://" + s[8:]
    return s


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


def source_label(url):
    m = re.match(r"https://raw\.githubusercontent\.com/([^/]+)/([^/]+)/([^/]+)/(.*)$", url)
    if m:
        owner, repo, branch, path = m.groups()
        return f"{owner}/{repo}@{branch}/{path}"
    m = re.match(r"https://cdn\.jsdelivr\.net/gh/([^/]+)/([^/]+)@([^/]+)/(.*)$", url)
    if m:
        owner, repo, branch, path = m.groups()
        return f"{owner}/{repo}@{branch}/{path}"
    return url.rsplit("/", 1)[-1] or url


def load_json(path, default):
    try:
        with open(path) as f: return json.load(f)
    except Exception: return default


def save_json(path, data):
    with open(path, "w") as f: json.dump(data, f, indent=2, ensure_ascii=False)


def load_sources_state():
    state = load_json(SOURCES_STATE_PATH, None)
    if not state or not isinstance(state, dict):
        return {"sources": {}, "discovery_runs": 0, "last_discovery": None}
    state.setdefault("sources", {})
    state.setdefault("discovery_runs", 0)
    state.setdefault("last_discovery", None)
    return state


def save_sources_state(state):
    try:
        save_json(SOURCES_STATE_PATH, state)
    except Exception as e:
        print(f"[sources] save failed: {e}", file=sys.stderr)


def update_source_health(state, url, links_count):
    s = state["sources"].setdefault(url, {})
    s.setdefault("first_seen", now_iso())
    s.setdefault("ok_runs", 0)
    s.setdefault("fail_streak", 0)
    s.setdefault("links_last", 0)
    s["last_check"] = now_iso()
    if links_count > 0:
        s["ok_runs"] = s.get("ok_runs", 0) + 1
        s["fail_streak"] = 0
        s["links_last"] = links_count
        s["last_ok"] = now_iso()
        s["verdict"] = "active" if s["ok_runs"] >= 2 else "candidate"
    else:
        s["fail_streak"] = s.get("fail_streak", 0) + 1
        s["links_last"] = 0
        if s["fail_streak"] >= SOURCES_DEAD_FAIL_STREAK:
            s["verdict"] = "dead"
        elif s.get("verdict") == "active":
            s["verdict"] = "candidate"
    return s


def pick_active_sources(state):
    static_set = set(CONFIG_SOURCES)
    active = set(static_set)
    revived = 0; skipped_dead = 0; discovered_active = 0
    now = datetime.now(timezone.utc)
    for url, info in (state.get("sources") or {}).items():
        if url in static_set:
            continue
        v = info.get("verdict", "unknown")
        if v == "dead":
            last_ok = info.get("last_ok")
            revived_flag = False
            if last_ok:
                try:
                    dt = datetime.strptime(last_ok, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
                    if (now - dt).days > SOURCES_DEAD_REVIVE_DAYS:
                        info["verdict"] = "candidate"
                        info["fail_streak"] = 0
                        revived_flag = True
                        revived += 1
                except Exception:
                    pass
            if not revived_flag:
                skipped_dead += 1
                continue
        if v in ("active", "candidate"):
            discovered_active += 1
        active.add(url)
    result = sorted(active)
    if len(result) > SOURCES_MAX_ACTIVE:
        static_list = [u for u in result if u in static_set]
        disc_list = [u for u in result if u not in static_set]
        disc_list.sort(key=lambda u: -(state["sources"].get(u, {}).get("ok_runs", 0)))
        result = static_list + disc_list[:max(0, SOURCES_MAX_ACTIVE - len(static_list))]
    stats = {
        "static": len(static_set),
        "discovered_active": discovered_active,
        "skipped_dead": skipped_dead,
        "revived": revived,
        "total": len(result),
    }
    return result, stats


async def discover_github_sources(session, gh_token, existing_urls, budget_s=25):
    headers = {"User-Agent": "Mozilla/5.0 (Oodi Scanner)", "Accept": "application/vnd.github+json"}
    if gh_token:
        headers["Authorization"] = f"Bearer {gh_token}"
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
        if time.time() - start > budget_s:
            break
        try:
            url = f"https://api.github.com/search/repositories?q={urllib.parse.quote(q)}&per_page=8"
            async with session.get(url, headers=headers, timeout=aiohttp.ClientTimeout(total=10)) as r:
                if r.status != 200:
                    print(f"[discovery] {q}: HTTP {r.status}", file=sys.stderr)
                    continue
                data = await r.json()
        except Exception as e:
            print(f"[discovery] {q}: {type(e).__name__}", file=sys.stderr)
            continue
        for repo in (data.get("items") or [])[:6]:
            if time.time() - start > budget_s:
                break
            owner = (repo.get("owner") or {}).get("login")
            name = repo.get("name")
            branch = repo.get("default_branch", "main")
            if not owner or not name:
                continue
            repo_key = f"{owner}/{name}"
            if repo_key in seen_repos:
                continue
            seen_repos.add(repo_key)
            try:
                urls = await repo_file_urls(session, owner, name, branch, limit=3)
            except Exception:
                continue
            for u in urls:
                if u not in existing_set:
                    discovered.add(u)
    return list(discovered)


def load_front_domains():
    data = load_json(FRONT_DOMAINS_PATH, {})
    for d, e in data.items():
        if not e.get("first_seen"): e["first_seen"] = now_iso()
        e.setdefault("last_ok", None); e.setdefault("verdict", "unknown")
        e.setdefault("success_streak", 0); e.setdefault("fail_streak", 0)
        e.setdefault("cut_slow_streak", 0); e.setdefault("ports_ok", [])
        e.setdefault("best_peak_mbps", 0.0); e.setdefault("best_tail_mbps", 0.0)
        e.setdefault("charging_axis", None); e.setdefault("tail_history", [])
    return data


def ensure_front_domain(fd, domain):
    if domain not in fd:
        fd[domain] = {"first_seen": now_iso(), "last_ok": None, "success_streak": 0, "fail_streak": 0, "cut_slow_streak": 0, "ports_ok": [], "best_peak_mbps": 0.0, "best_tail_mbps": 0.0, "verdict": "unknown", "charging_axis": None, "tail_history": []}
    elif not fd[domain].get("first_seen"): fd[domain]["first_seen"] = now_iso()


def load_cf_pool():
    data = load_json(CF_POOL_PATH, None)
    if not data or not isinstance(data, list) or len(data) < 4: return [ip for _, ip in OODI_CLEAN_IPS_DEFAULT]
    return data


def sample_cf_ips(n=20):
    picks = []; per_range = max(1, n // len(CF_RANGES))
    for cidr in CF_RANGES:
        try:
            net = ipaddress.ip_network(cidr)
            for _ in range(per_range): picks.append(str(net[random.randint(1, net.num_addresses - 2)]))
        except Exception: pass
    return picks


def pick_domain_verdict(verdicts_count):
    if not verdicts_count: return "dead"
    good = verdicts_count.get("stable", 0) + verdicts_count.get("unlimited", 0)
    bad = sum(c for v, c in verdicts_count.items() if v not in ("stable", "unlimited"))
    if good == 0: return max(verdicts_count, key=verdicts_count.get)
    if good >= bad: return "unlimited" if verdicts_count.get("unlimited", 0) > 0 else "stable"
    return max(verdicts_count, key=verdicts_count.get)


def update_domain_state(entry, run_verdict, peak_mbps, tail_mbps):
    entry["last_ok"] = now_iso()
    prev_tail = entry["tail_history"][-1]["val"] if entry.get("tail_history") else None
    entry.setdefault("tail_history", []).append({"date": now_iso()[:10], "val": round(tail_mbps, 2)})
    entry["tail_history"] = entry["tail_history"][-20:]
    entry["best_peak_mbps"] = round(max(entry.get("best_peak_mbps", 0.0), peak_mbps), 2)
    entry["best_tail_mbps"] = round(max(entry.get("best_tail_mbps", 0.0), tail_mbps), 2)
    if prev_tail and prev_tail > 0 and tail_mbps < prev_tail * 0.3:
        entry["deprecation_alert"] = {"date": now_iso(), "from_mbps": round(prev_tail, 2), "to_mbps": round(tail_mbps, 2), "delta_pct": round((1 - tail_mbps / prev_tail) * 100, 1)}
    else: entry.pop("deprecation_alert", None)
    if run_verdict in ("stable", "unlimited"):
        entry["success_streak"] = entry.get("success_streak", 0) + 1
        entry["fail_streak"] = 0; entry["cut_slow_streak"] = 0
        if entry["success_streak"] >= 3: entry["verdict"] = "unlimited" if run_verdict == "unlimited" else "stable"
        else: entry["verdict"] = "candidate"
    elif run_verdict == "cut_slow":
        entry["fail_streak"] = entry.get("fail_streak", 0) + 1
        entry["success_streak"] = 0
        entry["cut_slow_streak"] = entry.get("cut_slow_streak", 0) + 1
        if entry["cut_slow_streak"] >= 5: entry["verdict"] = "dead"
        elif entry["cut_slow_streak"] >= 3: entry["verdict"] = "recovering"
        else: entry["verdict"] = "cut_slow"
    elif run_verdict == "cut_early":
        entry["fail_streak"] = entry.get("fail_streak", 0) + 1
        entry["success_streak"] = 0
        entry["verdict"] = "dead" if entry["fail_streak"] >= 5 else "cut_early"
    else:
        entry["fail_streak"] = entry.get("fail_streak", 0) + 1
        entry["success_streak"] = 0
        if entry["fail_streak"] >= 5: entry["verdict"] = "dead"
        elif entry.get("verdict") in (None, "", "unknown"): entry["verdict"] = "cut_early"


async def tcp_reachable(host, port, timeout=2.0):
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(host, int(port)), timeout)
        writer.close()
        try: await writer.wait_closed()
        except Exception: pass
        return True
    except Exception: return False


async def resolves_to_cf(domain, timeout=3):
    try:
        ips = await resolve_ips(domain, timeout)
        for ip in ips:
            try:
                if any(ipaddress.ip_address(ip) in net for net in CF_NETS): return True
            except ValueError:
                continue
    except Exception: pass
    return False


async def fetch_itunes_domains(session):
    url = "https://itunes.apple.com/iq/rss/topfreeapplications/limit=100/json"
    out = set()
    try:
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=8)) as r:
            if r.status != 200: return out
            data = await r.json()
            for entry in (data.get("feed", {}).get("entry") or []):
                for key in ("artistViewUrl", "trackViewUrl"):
                    v = entry.get(key)
                    if isinstance(v, dict): v = v.get("label")
                    if isinstance(v, str):
                        host = urllib.parse.urlparse(v).hostname
                        if host and is_valid_public_host(host): out.add(host.lower())
    except Exception: pass
    return out


async def fetch_crtsh_domains(session):
    url = "https://crt.sh/?q=%25.iq&output=json"
    out = set()
    try:
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=8)) as r:
            if r.status != 200: return out
            data = await r.json()
            for entry in data:
                for name in (entry.get("name_value", "") or "").split("\n"):
                    n = name.strip().lstrip("*.").lower()
                    if is_valid_public_host(n): out.add(n)
    except Exception: pass
    return out


async def discover_fronts(front_domains):
    candidates = set(SEED_FRONT_DOMAINS); headers = {"User-Agent": "Mozilla/5.0"}
    budget = max(5, min(25, remaining() - 300))
    try:
        async with aiohttp.ClientSession(headers=headers) as session:
            tasks = [asyncio.wait_for(fetch_itunes_domains(session), budget), asyncio.wait_for(fetch_crtsh_domains(session), budget)]
            results = await asyncio.gather(*tasks, return_exceptions=True)
            for res in results:
                if isinstance(res, set): candidates |= res
    except Exception: pass
    cf_domains = []; sem = asyncio.Semaphore(15)
    async def check(d):
        async with sem:
            if await resolves_to_cf(d): cf_domains.append(d)
    await asyncio.gather(*[check(d) for d in candidates])
    for d in cf_domains: ensure_front_domain(front_domains, d)
    return cf_domains


def build_front_candidate(link, front_address, charging_axis=None):
    try:
        link = normalize_link_scheme(link)
        if not link.startswith("vless://"): return None
        parsed = urllib.parse.urlparse(link)
        if not parsed.username: return None
        port = int(parsed.port or 443)
        if port not in CF_TLS_PORTS: return None
        query = urllib.parse.parse_qs(parsed.query)
        net_type = (query.get("type", [""])[0]).lower(); security = (query.get("security", [""])[0]).lower()
        if net_type not in ("xhttp", "ws", "grpc", "httpupgrade") or security != "tls": return None
        host_val = urllib.parse.unquote(query.get("host", [""])[0]).strip(); sni_val = urllib.parse.unquote(query.get("sni", [""])[0]).strip()
        orig_host = parsed.hostname or ""
        real = host_val or sni_val or (orig_host if not is_ip_address(orig_host) else "")
        if not real or is_ip_address(real) or not is_valid_public_host(real): return None
        raw_path = urllib.parse.unquote(query.get("path", ["/"])[0] or "/")
        if not raw_path.startswith("/"): raw_path = "/" + raw_path
        if is_ip_address(front_address):
            query["host"] = [real]; query["sni"] = [real]
        else:
            if charging_axis == "sni": query["host"] = [real]; query["sni"] = [front_address]
            else: query["host"] = [real]; query["sni"] = [real]
        query["path"] = [raw_path]; query["encryption"] = ["none"]
        # [FIX#3] تطهير المعاملات: نضمن أن ما نختبره على GitHub = ما يطبّقه الهاتف
        for bad_param in ("allowInsecure", "fm", "dialMode", "cs", "pcs"):
            query.pop(bad_param, None)
        if (query.get("fp") or [""])[0] in ("unsafe", "hellochrome_120", ""):
            query["fp"] = ["chrome"]
        if net_type == "grpc" and "alpn" not in query: query["alpn"] = ["h2"]
        return urllib.parse.urlunparse(parsed._replace(netloc=f"{parsed.username}@{front_address}:{port}", query=urllib.parse.urlencode(query, doseq=True), fragment=""))
    except Exception: return None


def raw_backend(link):
    try:
        parsed = urllib.parse.urlparse(normalize_link_scheme(link))
        q = urllib.parse.parse_qs(parsed.query)
        host_val = urllib.parse.unquote(q.get("host", [""])[0]).strip()
        sni_val = urllib.parse.unquote(q.get("sni", [""])[0]).strip()
        orig = parsed.hostname or ""
        real = host_val or sni_val or (orig if not is_ip_address(orig) else "")
        return real.lower()
    except Exception:
        return ""


async def filter_cf_backends(raw_links, front_domains, session, budget_s=None, resolver=None):
    if budget_s is None: budget_s = CF_PREFILTER_SECONDS
    resolver = resolver or resolves_to_cf
    start = time.time(); cache = {}; kept = []; checked = 0; asn_rejected = 0
    truncated = False
    good_verdicts = ("stable", "unlimited", "candidate", "recovering")
    def prio(link):
        return 0 if front_domains.get(raw_backend(link), {}).get("verdict") in good_verdicts else 1
    ordered = sorted(raw_links, key=prio)
    sem = asyncio.Semaphore(32)
    asn_sem = asyncio.Semaphore(8)
    async def check(link):
        nonlocal asn_rejected
        b = raw_backend(link)
        if not b or is_ip_address(b) or not is_valid_public_host(b): return None
        if is_bad_backend(b): return None
        if b not in cache:
            async with sem:
                if b not in cache:
                    ok = await resolver(b, timeout=2)
                    if ok:
                        async with asn_sem:
                            asn = await lookup_asn(b, session)
                        if asn and asn in BLOCKED_ASNS:
                            ok = False
                            asn_rejected += 1
                    cache[b] = ok
        return link if cache[b] else None
    for i in range(0, len(ordered), 500):
        if time.time() - start > budget_s:
            truncated = True
            break
        chunk = ordered[i:i + 500]
        res = await asyncio.gather(*[check(l) for l in chunk])
        checked += len(chunk); kept.extend(r for r in res if r)
    if truncated:
        print(f"[cf_filter] تجاوز الميزانية بعد {checked} رابط — الباقي لم يُفحص", file=sys.stderr)
    return kept, {"checked": checked, "kept": len(kept), "hosts": len(cache), "asn_rejected": asn_rejected, "truncated": truncated}


VERDICT_PRIOR = {"unlimited": 0, "stable": 0, "candidate": 1, "recovering": 1, "unknown": 2, "cut_slow": 3, "cut_early": 4, "dead": 5}


def load_front_scores(stats, proven_fronts=None):
    scores = {}
    def slot(g):
        return scores.setdefault(g, {"tested": 0, "alive": 0, "unlimited": 0, "best_tail": 0.0, "proven": False})
    for run in (stats.get("runs") or [])[-15:]:
        for g, info in (run.get("gates") or {}).items():
            s = slot(g)
            s["tested"] += info.get("tested", 0); s["alive"] += info.get("alive", 0)
            s["unlimited"] += info.get("unlimited", 0)
            s["best_tail"] = max(s["best_tail"], info.get("best_tail", 0))
    for g in (proven_fronts or []):
        slot(g)["proven"] = True
    for g, s in scores.items():
        if s["unlimited"] > 0: s["verdict"] = "unlimited"
        elif s["proven"] or (s["alive"] >= 2 and s["alive"] * 2 >= s["tested"]): s["verdict"] = "stable"
        elif s["alive"] > 0: s["verdict"] = "candidate"
        else: s["verdict"] = "dead"
    return scores


def prioritize_candidates(seen, front_domains, cap=1200, explore_ratio=0.2, front_scores=None):
    front_scores = front_scores or {}
    tiers = {}
    for mod in seen:
        try:
            p = urllib.parse.urlparse(mod); q = urllib.parse.parse_qs(p.query)
            backend = urllib.parse.unquote(q.get("host", [""])[0] or q.get("sni", [""])[0] or p.hostname)
            front = p.hostname or ""
            bt = VERDICT_PRIOR.get(front_domains.get(backend, {}).get("verdict", "unknown"), 2)
            ft = VERDICT_PRIOR.get(front_scores.get(front, {}).get("verdict", "unknown"), 2)
        except Exception:
            bt, ft = 2, 2
        tiers.setdefault((bt, ft), []).append(mod)
    known = []; fresh = []
    for key in sorted(tiers):
        random.shuffle(tiers[key])
        (known if key[0] <= 1 else fresh).extend(tiers[key])
    explore_n = min(len(fresh), int(cap * explore_ratio))
    picked = fresh[:explore_n]; picked_set = set(picked)
    for m in known:
        if len(picked) >= cap: break
        if m not in picked_set: picked.append(m); picked_set.add(m)
    for m in fresh:
        if len(picked) >= cap: break
        if m not in picked_set: picked.append(m); picked_set.add(m)
    random.shuffle(picked)
    return picked[:cap]


def parse_link_name(frag):
    m = re.match(r"(\d+)mps/(\d+)ms", (frag or "").strip())
    if m: return float(m.group(1)), int(m.group(2))
    return 0.0, 0


def make_link_name(link, tail, ping):
    return f"{int(round(tail))}mps/{int(round(ping))}ms"


def load_previous_links(path=None):
    path = path or os.path.join(SUB_DIR, "plain.txt")
    try:
        with open(path, "r", encoding="utf-8") as f:
            return [l.strip() for l in f if l.strip().startswith("vless://")]
    except Exception:
        return []


def build_shortlist(alive_links, old_set, limit):
    alive = sorted(alive_links, key=lambda x: x["ping"])
    prev_alive = [x for x in alive if x["config"].split("#")[0] in old_set]
    others = [x for x in alive if x["config"].split("#")[0] not in old_set]
    return (prev_alive + others)[:max(limit, len(prev_alive))]


def pick_final(ranked_items, old_set, n_final, extra_cap=4):
    final = ranked_items[:n_final]
    extra = [x for x in ranked_items[n_final:] if x["config"].split("#")[0] in old_set][:extra_cap]
    return final + extra


def rank_for_publish(tested, old_set):
    def key(x):
        bonus = STICKY_BONUS if x["config"].split("#")[0] in old_set else 1.0
        return (-(x.get("tail_mbps", 0) * bonus), VERDICT_RANK.get(x.get("verdict", ""), 9), x.get("ping", 999))
    return sorted(tested, key=key)


def build_entries(top):
    entries = []
    for item in top:
        base = item["config"].split("#")[0]
        name = make_link_name(item["config"], item.get("tail_mbps", 0), item.get("ping", 0))
        entries.append([item.get("tail_mbps", 0), item.get("ping", 0), f"{base}#{name}", item.get("verdict", "")])
    return entries


def diversify_backends(entries, max_per_backend=None, limit=10):
    if not entries: return []
    if max_per_backend is None: max_per_backend = MAX_PER_BACKEND
    out = []; counts = {}
    for e in entries:
        try:
            base = e[2].split("#")[0]
            backend = raw_backend(base) or "unknown"
        except Exception:
            backend = "unknown"
        if counts.get(backend, 0) >= max_per_backend:
            continue
        counts[backend] = counts.get(backend, 0) + 1
        out.append(e)
        if len(out) >= limit:
            break
    return out if out else entries[:limit]


def diversify_uuids(entries, max_per_uuid=None, limit=10):
    if not entries: return []
    if max_per_uuid is None: max_per_uuid = MAX_PER_UUID
    out = []; counts = {}
    for e in entries:
        try:
            u = urllib.parse.urlparse(e[2]).username or "unknown"
        except Exception:
            u = "unknown"
        if counts.get(u, 0) >= max_per_uuid:
            continue
        counts[u] = counts.get(u, 0) + 1
        out.append(e)
        if len(out) >= limit:
            break
    return out if out else entries[:limit]


def update_link_health(stats, alive_bases, now_ts=None):
    now_ts = now_ts or now_iso()
    lh = stats.setdefault("link_health", {})
    for b in alive_bases:
        lh[b] = {"last_ok": now_ts}
    try:
        now_dt = datetime.strptime(now_ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        to_del = []
        for b, h in lh.items():
            try:
                t = datetime.strptime(h.get("last_ok", ""), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
                if (now_dt - t).days > LINK_HEALTH_KEEP_DAYS:
                    to_del.append(b)
            except Exception:
                to_del.append(b)
        for b in to_del: lh.pop(b, None)
    except Exception:
        pass
    return lh


def filter_stale_links(links, stats, max_age_hours):
    lh = stats.get("link_health", {})
    if not lh:
        return links
    now = datetime.now(timezone.utc)
    out = []
    for l in links:
        base = l.split("#")[0]
        h = lh.get(base)
        if not h:
            continue
        try:
            t = datetime.strptime(h.get("last_ok", ""), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
            if (now - t).total_seconds() / 3600 <= max_age_hours:
                out.append(l)
        except Exception:
            continue
    return out


def merge_with_old(new_entries, old_links, checked_bases=None, stats=None):
    checked_bases = checked_bases or set()
    if stats is not None:
        old_links = filter_stale_links(old_links, stats, STALE_LINK_HOURS)
    old_map = {}
    for l in old_links:
        base = l.split("#")[0]
        if base in checked_bases:
            continue
        # [FIX#4] طرد الروابط القديمة لـ backends محظورة فوراً (لا تنتظر STALE_LINK_HOURS)
        if is_bad_backend(raw_backend(l)):
            continue
        sp, pn = parse_link_name(l.split("#")[-1])
        old_map[base] = [sp, pn, l, ""]
    merged = dict(old_map)
    for e in new_entries:
        base = e[2].split("#")[0]
        merged[base] = e
    # [FIX#2] بدون [:15] هنا — diversify_backends/diversify_uuids يتوليان الحد النهائي
    return sorted(merged.values(), key=lambda x: -x[0])


def hours_since_last_notify(runs, now=None):
    now = now or datetime.now(timezone.utc)
    for run in reversed((runs or [])[-12:]):
        if run.get("notified"):
            try:
                t = datetime.strptime(run.get("ts", ""), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
                return (now - t).total_seconds() / 3600
            except Exception:
                pass
            break
    return 99.0


def build_stream_settings(net, security, host_hdr, sni, path, service_name="", fp="chrome", alpn=None, allow_insecure=False, mode="auto", pcs=""):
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


def parse_vless_to_outbounds(link):
    try:
        link = normalize_link_scheme(link); parsed = urllib.parse.urlparse(link)
        if parsed.scheme != "vless" or not is_valid_public_host(parsed.hostname) or not parsed.username: return None
        q = urllib.parse.parse_qs(parsed.query)
        net = (q.get("type", ["ws"])[0] or "ws").lower(); sec = (q.get("security", ["tls"])[0] or "tls").lower()
        host_hdr = urllib.parse.unquote(q.get("host", [""])[0]); sni = urllib.parse.unquote(q.get("sni", [host_hdr])[0])
        path_raw = urllib.parse.unquote(q.get("path", ["/"])[0] or "/"); path = path_raw if path_raw.startswith("/") else "/" + path_raw
        service_name = urllib.parse.unquote(q.get("serviceName", [""])[0]); fp = q.get("fp", ["chrome"])[0]; mode = q.get("mode", ["auto"])[0]
        allow_insecure = False
        pcs = q.get("pcs", [""])[0].strip()
        flow = urllib.parse.unquote(q.get("flow", [""])[0]).strip()
        alpn_raw = q.get("alpn", [""])[0]; alpn = [a.strip() for a in urllib.parse.unquote(alpn_raw).split(",") if a.strip()] if alpn_raw else None
        stream = build_stream_settings(net, sec, host_hdr, sni, path, service_name, fp, alpn, allow_insecure, mode, pcs)
        if not stream: return None
        user = {"id": parsed.username, "encryption": "none"}
        if flow: user["flow"] = flow
        outbound = {"tag": "proxy", "protocol": "vless", "settings": {"vnext": [{"address": parsed.hostname, "port": int(parsed.port or 443), "users": [user]}]}, "streamSettings": stream}
        extra_outbounds = []
        fm_raw = q.get("fm", [""])[0]
        if fm_raw:
            try:
                fm_obj = json.loads(urllib.parse.unquote(fm_raw))
                tcp_rules = fm_obj.get("tcp") or []
                for rule in tcp_rules:
                    if rule.get("type") == "fragment":
                        st = rule.get("settings") or {}
                        lengths = st.get("lengths") or []
                        delays = st.get("delays") or []
                        frag_cfg = {"packets": st.get("packets", "tlshello")}
                        if len(lengths) >= 2: frag_cfg["length"] = f"{lengths[0]}-{lengths[1]}"
                        if len(delays) >= 2: frag_cfg["interval"] = f"{delays[0]}-{delays[1]}"
                        elif len(delays) == 1: frag_cfg["interval"] = str(delays[0])
                        outbound["streamSettings"]["sockopt"] = {"dialerProxy": "frag-out"}
                        extra_outbounds.append({"tag": "frag-out", "protocol": "freedom", "settings": {"fragment": frag_cfg}})
                        break
            except Exception:
                pass
        return [outbound] + extra_outbounds
    except Exception: return None


async def test_ping_only(link, local_port, semaphore):
    async with semaphore:
        outbounds = parse_vless_to_outbounds(link)
        if not outbounds:
            return {"ok": False, "reason": "parse"}
        cfg_path = f"/tmp/xray_p_{local_port}.json"
        with open(cfg_path, "w") as f:
            json.dump({"log": {"loglevel": "none"}, "inbounds": [{"tag": "socks-in", "port": local_port, "listen": "127.0.0.1", "protocol": "socks", "settings": {"udp": False}}], "outbounds": outbounds}, f)
        proc = await asyncio.create_subprocess_exec("./xray", "run", "-config", cfg_path, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            await asyncio.sleep(0.8)
            if proc.returncode is not None:
                err = (await proc.stderr.read()).decode(errors="ignore").strip()
                if err and not getattr(test_ping_only, "_logged_err", False):
                    test_ping_only._logged_err = True
                    print(f"[xray-err] {err[:300]}", file=sys.stderr)
                return {"ok": False, "reason": "xray_crash"}
            pings = []
            last_code = None
            for test_url in PING_CHECK_URLS:
                start = time.perf_counter()
                try:
                    curl = await asyncio.create_subprocess_exec(
                        "curl", "-s", "-k", "-o", "/dev/null", "-w", "%{http_code}",
                        "--socks5-hostname", f"127.0.0.1:{local_port}", "--max-time", "7", test_url,
                        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
                    stdout, _ = await curl.communicate()
                    code = stdout.decode().strip()
                    last_code = code
                    if code in ("200", "204"):
                        pings.append(int((time.perf_counter() - start) * 1000))
                except Exception:
                    continue
            if pings:
                return {"ok": True, "config": link, "ping": min(pings), "net": get_link_net_type(link)}
            return {"ok": False, "reason": f"http_{last_code or 'noresp'}"}
        except Exception:
            return {"ok": False, "reason": "exception"}
        finally:
            try: proc.terminate(); await proc.wait()
            except Exception: pass
            if os.path.exists(cfg_path): os.remove(cfg_path)


CURL_EARLY_CLOSE_CODES = (0, 18, 52, 56)
CURL_TIMEOUT_CODE = 28


def detect_cap(rc, got, expected):
    if expected <= 0 or got >= expected * 0.9:
        return False, False
    if rc == CURL_TIMEOUT_CODE:
        return False, True
    if rc in CURL_EARLY_CLOSE_CODES:
        return True, False
    return False, False


def classify_result(speeds, bytes_mb, cap_mb, ping_measured=None, early_closes=0):
    if not speeds:
        return "rejected"
    peak = max(speeds)
    tail = sum(speeds[-3:]) / min(3, len(speeds))
    if peak <= 0:
        return "dead"
    if tail < MIN_SPEED_MBPS:
        return "rejected"
    if cap_mb is not None and cap_mb < 2.5 and early_closes >= 2:
        return "cut_early"
    if ping_measured is not None and ping_measured > FINAL_PING_SLOW_MS:
        return "cut_slow"
    ratio = tail / peak
    if ratio < 0.15 and tail < 2.0:
        return "cut_early"
    if ratio < 0.25 and tail < 3.0:
        return "cut_slow"
    if bytes_mb > 65:
        return "unlimited"
    return "stable"


async def sustained_test(link, local_port, semaphore, samples_n=8, chunk_mb=6):
    async with semaphore:
        outbounds = parse_vless_to_outbounds(link)
        if not outbounds:
            return None
        cfg_path = f"/tmp/xray_sus_{local_port}.json"
        with open(cfg_path, "w") as f:
            json.dump({
                "log": {"loglevel": "none"},
                "inbounds": [{"tag": "socks-in", "port": local_port, "listen": "127.0.0.1", "protocol": "socks", "settings": {"udp": False}}],
                "outbounds": outbounds
            }, f)
        proc = await asyncio.create_subprocess_exec("./xray", "run", "-config", cfg_path, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        speeds = []; bytes_mb = 0.0; timeouts = 0; early_closes = 0; ping_measured = None
        early_close_at = []
        try:
            await asyncio.sleep(0.6)
            if proc.returncode is not None:
                return None
            try:
                curl_ping = await asyncio.create_subprocess_exec(
                    "curl", "-s", "-k", "-A", UA, "-o", "/dev/null", "-w", "%{time_total}",
                    "--socks5-hostname", f"127.0.0.1:{local_port}", "--max-time", "4",
                    "http://cp.cloudflare.com/generate_204",
                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
                out_ping, _ = await curl_ping.communicate()
                if out_ping:
                    try:
                        ping_measured = int(float(out_ping.decode().strip()) * 1000)
                    except ValueError:
                        pass
            except Exception:
                pass

            expected = chunk_mb * 1_000_000
            for idx in range(samples_n):
                url = SPEED_TEST_URLS[(local_port + idx) % len(SPEED_TEST_URLS)]
                curl = await asyncio.create_subprocess_exec(
                    "curl", "-s", "-L", "-k", "-A", UA,
                    "-H", f"Range: bytes=0-{expected - 1}",
                    "-o", "/dev/null", "-w", "%{http_code}:%{size_download}:%{speed_download}",
                    "--socks5-hostname", f"127.0.0.1:{local_port}", "--max-time", "10", url,
                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
                out, _ = await curl.communicate()
                rc = curl.returncode
                parts = out.decode().strip().split(":")
                if len(parts) == 3 and parts[0] in ("200", "206"):
                    try:
                        got = float(parts[1])
                        speed = round(float(parts[2]) * 8 / 1_000_000, 2)
                        bytes_mb += got / 1_000_000
                        if speed > 0:
                            speeds.append(speed)
                        is_cap, is_timeout = detect_cap(rc, got, expected)
                        if is_timeout:
                            timeouts += 1
                        elif is_cap:
                            early_closes += 1
                            # [FIX#1] نسجّل حجم البيانات في العيّنة المنقطعة نفسها (got) لا المجموع التراكمي
                            early_close_at.append(round(got / 1_000_000, 1))
                    except ValueError:
                        pass
        except Exception:
            pass
        finally:
            try:
                proc.terminate(); await proc.wait()
            except Exception:
                pass
            if os.path.exists(cfg_path):
                os.remove(cfg_path)

        # تأكيد cap_mb: يجب أن يتكرر القطع عند نفس حجم العيّنة مرتين على الأقل
        cap_mb = None
        if len(early_close_at) >= 2:
            base = early_close_at[0]
            if all(abs(x - base) < 1.0 for x in early_close_at[1:]):
                cap_mb = base

        verdict = classify_result(speeds, bytes_mb, cap_mb, ping_measured, early_closes=early_closes)
        peak = max(speeds) if speeds else 0.0
        tail = (sum(speeds[-3:]) / min(3, len(speeds))) if speeds else 0.0
        return {
            "peak_mbps": round(peak, 2),
            "tail_mbps": round(tail, 2),
            "bytes_mb": round(bytes_mb, 1),
            "verdict": verdict,
            "samples": speeds,
            "cap_mb": cap_mb,
            "timeouts": timeouts,
            "early_closes": early_closes,
            "ping_measured": ping_measured,
        }


async def quick_speed_test(link, local_port, semaphore):
    return await sustained_test(link, local_port, semaphore, samples_n=2, chunk_mb=3)


async def scan_pool_unlimited(pool, max_seconds=None):
    if max_seconds is None: max_seconds = min(240, max(60, remaining() - 180))
    alive = []; scanned = 0; start_t = time.time(); sem = asyncio.Semaphore(MAX_PARALLEL)
    fail_reasons = {}
    for i in range(0, len(pool), CHUNK_SIZE):
        if (time.time() - start_t) > max_seconds or remaining() < 180: break
        chunk = pool[i:i + CHUNK_SIZE]
        results = await asyncio.gather(*[test_ping_only(cfg, 20000 + idx, sem) for idx, cfg in enumerate(chunk)])
        for r in results:
            if r and r.get("ok"):
                alive.append(r)
            elif r and r.get("reason"):
                fail_reasons[r["reason"]] = fail_reasons.get(r["reason"], 0) + 1
        scanned += len(chunk)
    if fail_reasons:
        print(f"[xray-stats] failures: {dict(sorted(fail_reasons.items(), key=lambda x: -x[1]))}")
    return alive, scanned, fail_reasons


async def measure_jitter(link, local_port):
    times = []
    for _ in range(3):
        r = await test_ping_only(link, local_port, asyncio.Semaphore(1))
        if r and r.get("ok"): times.append(r["ping"])
    return max(times) - min(times) if len(times) >= 2 else None


def strip_sni_host(link):
    try:
        p = urllib.parse.urlparse(link); q = urllib.parse.parse_qs(p.query, keep_blank_values=True)
        q.pop("sni", None); q.pop("host", None)
        return urllib.parse.urlunparse(p._replace(query=urllib.parse.urlencode(q, doseq=True)))
    except Exception: return link


def build_sni_variants(link, front_domain):
    base = strip_sni_host(link); sep = "&" if "?" in base else "?"
    return {"canonical": f"{base}{sep}sni={front_domain}&host={front_domain}", "sni_only": f"{base}{sep}sni={front_domain}&host=random.example.com"}


async def detect_charging_axis(link, front_domain, local_port):
    v = build_sni_variants(link, front_domain); sem = asyncio.Semaphore(1)
    r1 = await test_ping_only(v["canonical"], local_port, sem)
    if not (r1 and r1.get("ok")): return "unreliable"
    r2 = await test_ping_only(v["sni_only"], local_port + 1, sem)
    return "sni" if (r2 and r2.get("ok")) else "sni_host"


def decode_vless_only(text):
    lines = []; stripped = text.strip()
    if "://" not in stripped[:60]:
        try:
            padded = stripped + "=" * ((4 - len(stripped) % 4) % 4); decoded = base64.b64decode(padded).decode("utf-8", errors="ignore")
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
        except Exception:
            continue
        if "vless://" in d:
            out += [l.strip() for l in d.splitlines() if l.strip().startswith("vless://")]
    return out


def mirror_urls(url):
    m = re.match(r"https://raw\.githubusercontent\.com/([^/]+)/([^/]+)/([^/]+)/(.*)$", url)
    if not m: return []
    owner, repo, branch, path = m.groups()
    out = [tpl.format(owner=owner, repo=repo, branch=branch, path=path) for tpl in MIRROR_HOSTS]
    out += [pre + url for pre in MIRROR_PROXIES]
    return out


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


SOURCE_REPOS = [
    ("SoliSpirit", "v2ray-configs", "main"),
    ("xiaoji235", "airport-free", "main"),
    ("MatinGhanbari", "v2ray-configs", "main"),
    ("MahanKenway", "Freedom-V2Ray", "main"),
    ("V2RayRoot", "V2RayConfig", "main"),
    ("roosterkid", "openproxylist", "main"),
    ("ermaozi", "get_subscribe", "main"),
    ("Leon406", "SubCrawler", "main"),
    ("ALIILAPRO", "v2rayNG-Config", "main"),
    ("Barabama", "FreeNodes", "main"),
    ("MohammadBahemmat", "V2ray-Collector", "main"),
    ("looomix", "Node-Configs", "main"),
    ("barry-far", "V2ray-Configs", "main"),
    ("Epodonios", "v2ray-configs", "main"),
    ("mahdibland", "V2RayAggregator", "master"),
    ("soroushmirzaei", "telegram-configs-collector", "main"),
    ("mfuu", "v2ray", "master"),
    ("swileran", "v2ray-config-collector", "main"),
    ("miladtahanian", "Config-Collector", "main"),
    ("wuqb2i4f", "xray-config-toolkit", "main"),
    ("gfpcom", "free-proxy-list", "main"),
    ("ebrasha", "free-v2ray-public-list", "main"),
    ("LalatinaHub", "Mineral", "master"),
    ("Surfboardv2ray", "TGParse", "main"),
    ("MhdiTaheri", "V2rayCollector", "main"),
]
TELEGRAM_SEED = [
    "VPNFreeConfig", "V2rayCollector", "freev2rayconfig", "v2ray_configs", "V2Ray_Configs",
    "FreeV2RayLink", "v2rayProxy", "V2rayNodesFree", "v2raynodes", "v2rayfree", "V2RayNGConfig",
    "V2rayConfigChannel", "FreeProxyConfig", "V2RayNodes", "v2ray_link", "V2RAY_Config",
    "v2ray_config", "V2Ray_Config", "FreeV2rayConfig", "FreeV2RayConfig", "V2cnf", "duovpn",
]
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0 Safari/537.36"
CACHE_DIR = "cache"
REPO_CACHE_PATH = os.path.join(CACHE_DIR, "repo_files.json")
CHANNEL_CACHE_PATH = os.path.join(CACHE_DIR, "channels.json")
REPO_CACHE_TTL = 86400
CHANNEL_CACHE_TTL = 21600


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


async def fetch_text(session, url, timeout=25, retries=1):
    for attempt in range(retries + 1):
        try:
            async with session.get(url, timeout=aiohttp.ClientTimeout(total=timeout)) as r:
                if r.status == 200: return await r.text()
        except Exception: pass
        if attempt < retries: await asyncio.sleep(0.4 * (attempt + 1))
    return None


def _pick_repo_file(f, size=0):
    low = f.lower(); base = low.rsplit("/", 1)[-1]
    if base.startswith("."): return False
    if "/archive/" in low or "/test/" in low or low.endswith("/test"): return False
    if "iraq" in low: return True
    if size and size > 3_000_000 and "iraq" not in low: return False
    if base in ("vless", "sub", "v2ray", "all", "config", "all_configs"): return True
    if base.endswith((".txt", ".json", ".yaml", ".yml")) and any(k in low for k in ("vless", "sub", "config", "all")): return True
    return False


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
        cached[key] = files; cache_save(REPO_CACHE_PATH, cached)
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


async def fetch_all_sources(active_sources, sources_state):
    links = set(); sources_ok = 0; per_source = {}
    headers = {"User-Agent": UA}
    sem = asyncio.Semaphore(24)
    failed = []; recovered = set()
    async with aiohttp.ClientSession(headers=headers) as session:
        async def get_links(url):
            async with sem:
                txt = await fetch_text(session, url, timeout=30)
            if txt is None: return None
            if is_html(txt): return extract_vless(txt)
            found = decode_vless_only(txt)
            return found if found else extract_vless(txt)

        results = await asyncio.gather(*[get_links(u) for u in active_sources], return_exceptions=True)
        dead_repos = set()
        for url, res in zip(active_sources, results):
            links_count = len(res) if isinstance(res, list) else 0
            update_source_health(sources_state, url, links_count)
            if links_count > 0:
                links.update(res); sources_ok += 1
                per_source[source_label(url)] = links_count
            else:
                failed.append(url)
                m = re.match(r"https://raw\.githubusercontent\.com/([^/]+)/([^/]+)/", url)
                if m: dead_repos.add((m.group(1), m.group(2)))

        channels = await discover_channels(session)
        tg = await asyncio.gather(*[fetch_telegram(session, c) for c in channels], return_exceptions=True)
        for c, res in zip(channels, tg):
            if isinstance(res, set) and res:
                links.update(res); sources_ok += 1
                per_source["tg:" + c] = len(res)

        jobs = []
        for u in failed:
            for m in mirror_urls(u): jobs.append((u, m))
        if jobs:
            res2 = await asyncio.gather(*[get_links(m) for _, m in jobs], return_exceptions=True)
            for (orig, _), r in zip(jobs, res2):
                if orig in recovered: continue
                if isinstance(r, list) and r:
                    links.update(r); sources_ok += 1; recovered.add(orig)
                    update_source_health(sources_state, orig, len(r))

        repo_urls = []
        if remaining() > 240:
            for owner, repo, branch in SOURCE_REPOS:
                if (owner, repo) not in dead_repos: continue
                repo_urls += await repo_file_urls(session, owner, repo, branch)
        if repo_urls:
            res3 = await asyncio.gather(*[get_links(u) for u in repo_urls], return_exceptions=True)
            for u, r in zip(repo_urls, res3):
                if isinstance(r, list) and r:
                    links.update(r); sources_ok += 1
                    per_source[source_label(u)] = len(r)

    return list(links), sources_ok, per_source, {"failed": failed, "mirror_ok": len(recovered)}


def _yaml_quote(s):
    return '"' + str(s).replace("\\", "\\\\").replace('"', '\\"') + '"'


def generate_clash(links):
    out = ["proxies:"]
    for i, link in enumerate(links):
        try:
            p = urllib.parse.urlparse(link)
            q = urllib.parse.parse_qs(p.query)
            net = (q.get("type", ["ws"])[0] or "ws").lower()
            sni = urllib.parse.unquote(q.get("sni", [""])[0]) or urllib.parse.unquote(q.get("host", [""])[0])
            ws_path = urllib.parse.unquote(q.get("path", ["/"])[0] or "/")
            host = urllib.parse.unquote(q.get("host", [""])[0])
            service = urllib.parse.unquote(q.get("serviceName", [""])[0])
            mode = q.get("mode", ["auto"])[0]
            alpn_raw = q.get("alpn", [""])[0]
            fp = q.get("fp", ["chrome"])[0]
            uuid = p.username
            if not uuid: continue
            lines = []
            lines.append(f'  - name: "Oodi_{i+1}"')
            lines.append("    type: vless")
            lines.append(f"    server: {p.hostname}")
            lines.append(f"    port: {p.port or 443}")
            lines.append(f"    uuid: {uuid}")
            lines.append("    tls: true")
            lines.append("    udp: true")
            lines.append("    skip-cert-verify: true")
            if sni: lines.append(f"    servername: {_yaml_quote(sni)}")
            if fp: lines.append(f"    client-fingerprint: {fp}")
            al = [a.strip() for a in urllib.parse.unquote(alpn_raw).split(",") if a.strip()]
            if al: lines.append("    alpn: [" + ", ".join(al) + "]")
            if net == "ws":
                lines.append("    network: ws")
                lines.append("    ws-opts:")
                lines.append(f"      path: {_yaml_quote(ws_path)}")
                if host:
                    lines.append("      headers:")
                    lines.append(f"        Host: {_yaml_quote(host)}")
            elif net == "httpupgrade":
                lines.append("    network: httpupgrade")
                lines.append("    http-upgrade-opts:")
                lines.append(f"      path: {_yaml_quote(ws_path)}")
                if host:
                    lines.append("      headers:")
                    lines.append(f"        Host: {_yaml_quote(host)}")
            elif net == "grpc":
                lines.append("    network: grpc")
                lines.append("    grpc-opts:")
                lines.append(f"      grpc-service-name: {_yaml_quote(service)}")
            elif net == "xhttp":
                lines.append("    network: xhttp")
                lines.append("    xhttp-opts:")
                lines.append(f"      path: {_yaml_quote(ws_path)}")
                lines.append(f"      mode: {mode}")
                if host: lines.append(f"      host: {_yaml_quote(host)}")
            else:
                continue
            out.extend(lines)
        except Exception:
            pass
    return "\n".join(out) + "\n"


def generate_singbox(links):
    outbounds = []
    for i, link in enumerate(links):
        try:
            p = urllib.parse.urlparse(link)
            q = urllib.parse.parse_qs(p.query)
            net = (q.get("type", ["ws"])[0] or "ws").lower()
            sni = urllib.parse.unquote(q.get("sni", [""])[0]) or urllib.parse.unquote(q.get("host", [""])[0])
            ws_path = urllib.parse.unquote(q.get("path", ["/"])[0] or "/")
            host = urllib.parse.unquote(q.get("host", [""])[0])
            service = urllib.parse.unquote(q.get("serviceName", [""])[0])
            mode = q.get("mode", ["auto"])[0]
            flow = urllib.parse.unquote(q.get("flow", [""])[0]).strip()
            allow_insecure = q.get("allowInsecure", ["0"])[0] in ("1", "true", "True")
            uuid = p.username
            if not uuid: continue
            outbound = {"type": "vless", "tag": f"Oodi_{i+1}", "server": p.hostname, "server_port": int(p.port or 443), "uuid": uuid,
                        "tls": {"enabled": True, "server_name": sni or host, "insecure": bool(allow_insecure)}}
            if flow: outbound["flow"] = flow
            if net == "ws":
                outbound["transport"] = {"type": "ws", "path": ws_path}
                if host: outbound["transport"]["headers"] = {"Host": host}
            elif net == "httpupgrade":
                outbound["transport"] = {"type": "httpupgrade", "path": ws_path}
                if host: outbound["transport"]["headers"] = {"Host": host}
            elif net == "grpc":
                outbound["transport"] = {"type": "grpc", "service_name": service}
            elif net == "xhttp":
                outbound["transport"] = {"type": "xhttp", "path": ws_path, "mode": mode}
                if host: outbound["transport"]["host"] = host
            else:
                continue
            outbounds.append(outbound)
        except Exception:
            pass
    return json.dumps({"outbounds": outbounds}, indent=2)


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
    def rep(m):
        return "<code>" + html.escape(m.group(1), quote=False) + "</code>"
    return re.sub(r"<code>(.*?)</code>", rep, text, flags=re.DOTALL)


async def send_telegram_arabic(text):
    if not BOT_TOKEN or not ADMIN_ID:
        print("[telegram] ERROR: BOT_TOKEN or ADMIN_ID is empty!", file=sys.stderr)
        return False
    html_text = _escape_code_blocks(text)
    url = f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage"
    keyboard = {"inline_keyboard": [[{"text": "🎯 فحص الشبكة (Mix)", "callback_data": "gh_domains"}], [{"text": "📊 حالة البوت", "callback_data": "check_status"}]]}
    chunks = split_message(html_text)
    ok_all = True
    try:
        async with aiohttp.ClientSession() as session:
            for i, part in enumerate(chunks):
                payload = {"chat_id": ADMIN_ID, "text": part, "parse_mode": "HTML", "disable_web_page_preview": True}
                if i == len(chunks) - 1: payload["reply_markup"] = keyboard
                async with session.post(url, json=payload, timeout=aiohttp.ClientTimeout(total=15)) as r:
                    if r.status != 200:
                        err_body = (await r.text())[:300]
                        print(f"[telegram] HTTP {r.status}: {err_body}", file=sys.stderr)
                        fallback_text = re.sub(r"<[^>]+>", "", part)
                        fb_payload = {"chat_id": ADMIN_ID, "text": fallback_text or "…", "disable_web_page_preview": True}
                        if i == len(chunks) - 1: fb_payload["reply_markup"] = keyboard
                        async with session.post(url, json=fb_payload, timeout=aiohttp.ClientTimeout(total=15)) as r2:
                            if r2.status != 200:
                                print(f"[telegram] Fallback HTTP {r2.status}: {(await r2.text())[:300]}", file=sys.stderr)
                                ok_all = False
    except Exception as e:
        print(f"[telegram] send failed: {type(e).__name__}: {e}", file=sys.stderr)
        ok_all = False
    return ok_all


async def pick_fast_cf_ips(count=12, sample=80):
    candidates = [ip for _, ip in OODI_CLEAN_IPS_DEFAULT]
    candidates += sample_cf_ips(sample)
    candidates += [ip for ip in load_cf_pool() if ip not in candidates]
    candidates = list(dict.fromkeys(candidates))
    tested = []
    sem = asyncio.Semaphore(30)
    async def probe(ip):
        async with sem:
            start = time.perf_counter()
            if await tcp_reachable(ip, 443, 2):
                tested.append((ip, round((time.perf_counter() - start) * 1000, 1)))
    await asyncio.gather(*[probe(ip) for ip in candidates])
    tested.sort(key=lambda x: x[1])
    best = [ip for ip, _ in tested[:count]]
    print(f"[cf_ips] عينة {len(candidates)} → حي {len(tested)} → أفضل {len(best)}: {best[:5]}")
    return best if best else [ip for _, ip in OODI_CLEAN_IPS_DEFAULT]


async def run_scanner():
    asyncio.get_running_loop().set_default_executor(ThreadPoolExecutor(max_workers=64))
    front_domains = load_front_domains(); stats = load_json(STATS_PATH, {"runs": []})
    stats.setdefault("runs", [])
    stats.setdefault("counter", 0)
    stats.setdefault("link_health", {})
    sources_state = load_sources_state()

    counter_before = int(stats.get("counter", 0))
    if counter_before > 0 and counter_before % SOURCES_DISCOVERY_INTERVAL == 0:
        print(f"[discovery] round {counter_before}: بدء البحث عن مصادر جديدة...")
        try:
            existing, _ = pick_active_sources(sources_state)
            async with aiohttp.ClientSession(headers={"User-Agent": UA}) as _s:
                new_urls = await discover_github_sources(_s, GH_TOKEN, existing, budget_s=25)
            added = 0
            for u in new_urls:
                if u not in sources_state["sources"]:
                    update_source_health(sources_state, u, 0)
                    added += 1
            sources_state["discovery_runs"] = int(sources_state.get("discovery_runs", 0)) + 1
            sources_state["last_discovery"] = now_iso()
            save_sources_state(sources_state)
            print(f"[discovery] أضيف {added} مصدر جديد (candidate)")
        except Exception as e:
            print(f"[discovery] فشل: {type(e).__name__}: {e}", file=sys.stderr)

    active_sources, src_stats = pick_active_sources(sources_state)
    print(f"[sources] static={src_stats['static']} discovered_active={src_stats['discovered_active']} "
          f"revived={src_stats['revived']} skipped_dead={src_stats['skipped_dead']} total={src_stats['total']}")

    discovered = await discover_fronts(front_domains); new_domains = len(discovered)
    cf_ips = await pick_fast_cf_ips(count=12, sample=80)
    save_json(CF_POOL_PATH, cf_ips)

    if not os.path.exists("./xray"):
        await send_telegram_arabic("❌ ملف <code>./xray</code> غير موجود!")
        raise RuntimeError("Missing ./xray binary")
    raw_links, sources_ok, per_source, src_info = await fetch_all_sources(active_sources, sources_state)
    save_sources_state(sources_state)

    if not raw_links:
        await send_telegram_arabic("⚠️ تعذر جلب روابط VLESS.")
        save_json(FRONT_DOMAINS_PATH, front_domains)
        save_json(STATS_PATH, stats)
        return
    random.shuffle(raw_links)

    if SCAN_MODE == "custom_ip" and CUSTOM_IP and is_valid_public_host(CUSTOM_IP):
        targets = [CUSTOM_IP]; mode_title = f"المخصص ({CUSTOM_IP})"
    elif SCAN_MODE in ("domain_exploit", "three_domains"):
        targets = list(BASE_TARGETS) + cf_ips
        targets = list(dict.fromkeys(targets))
        extra_fronts = sorted(discovered, key=lambda d: VERDICT_PRIOR.get(front_domains.get(d, {}).get("verdict", "unknown"), 2))[:6]
        targets = list(dict.fromkeys(targets + extra_fronts))
        mode_title = f"الشبكة الموحدة ({len(targets)} بوابة)"
    else:
        targets = cf_ips
        mode_title = f"IPs ديناميكية ({len(cf_ips)})"

    async def probe_target(t):
        if await tcp_reachable(t, 443, 2): return t
        if await tcp_reachable(t, 8443, 2): return t
        return None
    probe_res = await asyncio.gather(*[probe_target(t) for t in targets], return_exceptions=True)
    live_targets = []
    for t, r in zip(targets, probe_res):
        if isinstance(r, str): live_targets.append(r)
        elif r is None and t in front_domains: front_domains[t]["suspect_round"] = now_iso()
    targets = live_targets

    if not targets:
        await send_telegram_arabic("⚠️ لا توجد بوابات فعّالة.")
        save_json(FRONT_DOMAINS_PATH, front_domains)
        save_json(STATS_PATH, stats)
        return

    async with aiohttp.ClientSession() as _cf_session:
        cf_links, cf_stats = await filter_cf_backends(raw_links, front_domains, _cf_session)
        if not cf_links:
            await send_telegram_arabic(f"⚠️ <b>لا مرشحين:</b> كل السيرفرات ({len(raw_links)}) مو خلف كلاودفلير.\nفحصنا <b>{cf_stats['checked']}</b> سيرفر، <b>0</b> مؤهل.")
            save_json(FRONT_DOMAINS_PATH, front_domains)
            save_json(STATS_PATH, stats)
            return

        seen = set()
        for link in cf_links:
            for front in targets:
                axis = front_domains.get(front, {}).get("charging_axis")
                mod = build_front_candidate(link, front, charging_axis=axis)
                if mod: seen.add(mod)

        proven_fronts = []
        pub_path = os.path.join(SUB_DIR, "plain.txt")
        if os.path.exists(pub_path):
            try:
                with open(pub_path, "r", encoding="utf-8") as f:
                    for line in f:
                        h = urllib.parse.urlparse(line.strip()).hostname
                        if h: proven_fronts.append(h)
            except Exception: pass
        candidates = prioritize_candidates(seen, front_domains, 1200, front_scores=load_front_scores(stats, proven_fronts))

        old_links = load_previous_links()
        old_bases = [l.split("#")[0] for l in old_links]
        old_set = set(old_bases)
        cand_set = set(candidates)
        candidates = [b for b in old_bases if b not in cand_set] + candidates
        total_candidates = len(candidates)

        if not candidates:
            await send_telegram_arabic("⚠️ لم يتم العثور على روابط.")
            save_json(FRONT_DOMAINS_PATH, front_domains)
            save_json(STATS_PATH, stats)
            return

        alive_links, scanned_count, xray_fail_stats = await scan_pool_unlimited(candidates)
        xray_pass = len(alive_links)
        scanned_bases = set(candidates[:scanned_count])

        alive_bases = {x["config"].split("#")[0] for x in alive_links}
        update_link_health(stats, alive_bases)
        save_json(STATS_PATH, stats)

        if not alive_links:
            await send_telegram_arabic(
                f"⚠️ <b>تقرير ({mode_title}):</b>\n"
                f"• الإجمالي: <b>{len(raw_links)}</b> | بوابات: <b>{len(targets)}</b>\n"
                f"• مرشحين: <b>{total_candidates}</b> | Xray: <b>0</b>\n"
                f"🛡️ الاشتراك السابق محفوظ (لم يُمسّ)."
            )
            save_json(FRONT_DOMAINS_PATH, front_domains)
            return

        if MAX_GH_PING_MS > 0:
            alive_links = [x for x in alive_links if x["ping"] <= MAX_GH_PING_MS or x["config"].split("#")[0] in old_set] or alive_links[:2]
        sus_sem = asyncio.Semaphore(6)
        shortlist = build_shortlist(alive_links, old_set, 40 if remaining() > 200 else 20)

        quick = await asyncio.gather(*[quick_speed_test(item["config"], 24000 + i, sus_sem) for i, item in enumerate(shortlist)], return_exceptions=True)
        ranked = [(q, it) for q, it in zip(quick, shortlist) if isinstance(q, dict) and max(q.get("peak_mbps", 0), q.get("tail_mbps", 0)) >= MIN_SPEED_MBPS]
        ranked.sort(key=lambda x: -max(x[0].get("peak_mbps", 0), x[0].get("tail_mbps", 0)))
        n_final = 12 if remaining() > 190 else (8 if remaining() > 130 else 4)
        final = pick_final([it for _, it in ranked], old_set, n_final)
        if not final: final = shortlist[:6]

        sus_results = await asyncio.gather(*[sustained_test(item["config"], 25000 + i, sus_sem) for i, item in enumerate(final)], return_exceptions=True)

        tested = []
        for item, sus in zip(final, sus_results):
            if not isinstance(sus, dict) or sus["verdict"] == "rejected": continue
            item.update({"peak_mbps": sus["peak_mbps"], "tail_mbps": sus["tail_mbps"], "bytes_mb": sus["bytes_mb"], "verdict": sus["verdict"], "samples": sus["samples"], "cap_mb": sus.get("cap_mb"), "jitter_ms": None, "timeouts": sus.get("timeouts", 0), "early_closes": sus.get("early_closes", 0), "ping_measured": sus.get("ping_measured")})
            item["suspicious"] = item.get("ping", 999) < 5 or item.get("peak_mbps", 0) > 500
            tested.append(item)

        tested = [x for x in tested if x.get("verdict") in PUBLISHABLE]

        prev_bar = stats["runs"][-1].get("published_best_tail_mbps", 0) if stats["runs"] else 0.0
        failed_n = len(src_info["failed"])

        if not tested:
            stats["counter"] = int(stats.get("counter", 0)) + 1
            stats["runs"].append({"ts": now_iso(), "sources_ok": sources_ok, "sources_total": len(active_sources), "raw_links": len(raw_links), "candidates": total_candidates, "xray_pass": xray_pass, "sustained_pass": 0, "wall_seconds": int(time.time() - RUN_START), "best_tail_mbps": 0, "published": False, "published_best_tail_mbps": prev_bar, "notified": True, "failed_sources": failed_n})
            stats["runs"] = stats["runs"][-STATS_KEEP_RUNS:]
            save_json(STATS_PATH, stats); save_json(FRONT_DOMAINS_PATH, front_domains)
            await send_telegram_arabic(f"⚠️ <b>لا روابط مستقرة هالجولة.</b>\nXray: <b>{xray_pass}</b> | مقبول: <b>0</b>\n🛡️ الاشتراك السابق محفوظ.")
            return

        late_asn_rejected = []
        if remaining() > 60:
            unique_backends = set()
            for item in tested:
                b = raw_backend(item["config"])
                if b and b not in _ASN_CACHE:
                    unique_backends.add(b)
            if unique_backends:
                print(f"[asn-late] فحص {len(unique_backends)} backend لم يُفحص بعد", file=sys.stderr)
                for b in unique_backends:
                    try:
                        asn = await lookup_asn(b, _cf_session)
                        if asn and asn in BLOCKED_ASNS:
                            late_asn_rejected.append(b)
                            print(f"[asn-late] رفض {b} (AS{asn})", file=sys.stderr)
                    except Exception:
                        pass
            if late_asn_rejected:
                tested = [x for x in tested if raw_backend(x["config"]) not in late_asn_rejected]
                if not tested:
                    await send_telegram_arabic(f"⚠️ <b>كل الروابط مرفوضة ASN.</b>\nمرفوض: {len(late_asn_rejected)} backend")
                    save_json(FRONT_DOMAINS_PATH, front_domains)
                    save_json(STATS_PATH, stats)
                    return

        domain_results = {}
        for item in tested:
            domain = link_domain(item["config"])
            if not domain: continue
            bucket = domain_results.setdefault(domain, {"tested": 0, "alive": 0, "peak": 0.0, "tail": 0.0, "verdicts": {}, "pings": []})
            bucket["tested"] += 1
            if item.get("peak_mbps", 0) > 0:
                bucket["alive"] += 1; bucket["peak"] = max(bucket["peak"], item["peak_mbps"]); bucket["tail"] = max(bucket["tail"], item["tail_mbps"])
                if item.get("ping"): bucket["pings"].append(item["ping"])
            v = item.get("verdict", "dead"); bucket["verdicts"][v] = bucket["verdicts"].get(v, 0) + 1

        for domain, agg in domain_results.items():
            ensure_front_domain(front_domains, domain)
            update_domain_state(front_domains[domain], pick_domain_verdict(agg["verdicts"]), agg["peak"], agg["tail"])

        gate_results = {}
        for item in tested:
            gate = urllib.parse.urlparse(item["config"]).hostname or "?"
            b = gate_results.setdefault(gate, {"tested": 0, "alive": 0, "best_tail": 0.0, "unlimited": 0, "verdicts": {}})
            b["tested"] += 1
            if item.get("peak_mbps", 0) > 0:
                b["alive"] += 1
                b["best_tail"] = max(b["best_tail"], item.get("tail_mbps", 0))
                if item.get("verdict") == "unlimited": b["unlimited"] += 1
            v = item.get("verdict", "dead"); b["verdicts"][v] = b["verdicts"].get(v, 0) + 1

        if remaining() > 120:
            for domain in list(domain_results.keys())[:3]:
                if front_domains[domain].get("charging_axis"): continue
                for item in tested:
                    if link_domain(item["config"]) == domain:
                        try: front_domains[domain]["charging_axis"] = await detect_charging_axis(item["config"], domain, 27000 + abs(hash(domain)) % 100)
                        except Exception: pass
                        break

        if remaining() > 90:
            for i, item in enumerate(tested[:3]):
                try:
                    j = await measure_jitter(item["config"], 28000 + i); item["jitter_ms"] = j
                    if j == 0: item["suspicious"] = True
                except Exception: pass

        top = rank_for_publish(tested, old_set)[:10]
        best_tail = max([it.get("tail_mbps", 0) for it in top]) if top else 0.0

        new_entries_raw = build_entries(top)

        if not new_entries_raw:
            await send_telegram_arabic(f"⚠️ <b>كل المرشحين مرفوضون في التنويع</b>.\nلن يُحدَّث الاشتراك.")
            stats["counter"] = int(stats.get("counter", 0)) + 1
            stats["runs"].append({"ts": now_iso(), "sources_ok": sources_ok, "sources_total": len(active_sources), "raw_links": len(raw_links), "candidates": total_candidates, "xray_pass": xray_pass, "sustained_pass": len(tested), "wall_seconds": int(time.time() - RUN_START), "best_tail_mbps": round(best_tail, 2), "published": False, "published_best_tail_mbps": prev_bar, "notified": True, "failed_sources": failed_n})
            stats["runs"] = stats["runs"][-STATS_KEEP_RUNS:]
            save_json(STATS_PATH, stats); save_json(FRONT_DOMAINS_PATH, front_domains)
            return

        checked_bases = scanned_bases | {it["config"].split("#")[0] for it in final}
        merged = merge_with_old(new_entries_raw, old_links, checked_bases=checked_bases, stats=stats)

        merged = diversify_backends(merged, max_per_backend=MAX_PER_BACKEND, limit=10)
        merged = diversify_uuids(merged, max_per_uuid=MAX_PER_UUID, limit=10)

        if not merged:
            await send_telegram_arabic(f"⚠️ <b>كل المرشحين مرفوضون في التنويع</b> (backend/UUID واحد؟).\nلن يُحدَّث الاشتراك.")
            stats["counter"] = int(stats.get("counter", 0)) + 1
            stats["runs"].append({"ts": now_iso(), "sources_ok": sources_ok, "sources_total": len(active_sources), "raw_links": len(raw_links), "candidates": total_candidates, "xray_pass": xray_pass, "sustained_pass": len(tested), "wall_seconds": int(time.time() - RUN_START), "best_tail_mbps": round(best_tail, 2), "published": False, "published_best_tail_mbps": prev_bar, "notified": True, "failed_sources": failed_n})
            stats["runs"] = stats["runs"][-STATS_KEEP_RUNS:]
            save_json(STATS_PATH, stats); save_json(FRONT_DOMAINS_PATH, front_domains)
            return

        links_out = [e[2] for e in merged]
        published = merged

        new_bases = {x[2].split("#")[0] for x in new_entries_raw}
        alive_old_best = max([e[0] for e in merged if e[2].split("#")[0] not in new_bases], default=0.0)
        if alive_old_best > 0 and best_tail < alive_old_best * NO_DEGRADE_RATIO:
            await send_telegram_arabic(f"⚠️ <b>لا تحديث:</b> أفضل جديد ({best_tail:.0f}Mbps) أقل من نصف الأفضل الحي ({alive_old_best:.0f}Mbps). الاشتراك الحي محفوظ.")
            stats["counter"] = int(stats.get("counter", 0)) + 1
            stats["runs"].append({"ts": now_iso(), "sources_ok": sources_ok, "sources_total": len(active_sources), "raw_links": len(raw_links), "candidates": total_candidates, "xray_pass": xray_pass, "sustained_pass": len(tested), "wall_seconds": int(time.time() - RUN_START), "best_tail_mbps": round(best_tail, 2), "published": False, "published_best_tail_mbps": prev_bar, "notified": True, "failed_sources": failed_n})
            stats["runs"] = stats["runs"][-STATS_KEEP_RUNS:]
            save_json(STATS_PATH, stats); save_json(FRONT_DOMAINS_PATH, front_domains)
            return

        plain = "\n".join(links_out) + ("\n" if links_out else ""); b64 = base64.b64encode(plain.encode()).decode() if plain else ""
        os.makedirs(SUB_DIR, exist_ok=True)
        with open(os.path.join(SUB_DIR, "plain.txt"), "w") as f: f.write(plain)
        with open(os.path.join(SUB_DIR, "base64.txt"), "w") as f: f.write(b64)
        with open(os.path.join(SUB_DIR, "clash.yaml"), "w") as f: f.write(generate_clash(links_out))
        with open(os.path.join(SUB_DIR, "singbox.json"), "w") as f: f.write(generate_singbox(links_out))
        new_bar = round(best_tail, 2)
        hours_since = hours_since_last_notify(stats["runs"])
        notify = FORCE_NOTIFY or (hours_since >= DIGEST_HOURS)

        stats["counter"] = int(stats.get("counter", 0)) + 1
        run_number = stats["counter"]
        stats["runs"].append({"ts": now_iso(), "sources_ok": sources_ok, "sources_total": len(active_sources), "raw_links": len(raw_links), "candidates": total_candidates, "xray_pass": xray_pass, "sustained_pass": len(tested), "new_domains": new_domains, "deaths_this_week": sum(1 for e in front_domains.values() if e.get("verdict") == "dead"), "wall_seconds": int(time.time() - RUN_START), "best_tail_mbps": round(best_tail, 2), "published": True, "published_best_tail_mbps": new_bar, "notified": notify, "failed_sources": failed_n, "cf_checked": cf_stats["checked"], "cf_kept": cf_stats["kept"], "cf_asn_rejected": cf_stats.get("asn_rejected", 0), "cf_truncated": cf_stats.get("truncated", False), "discovery_runs": sources_state.get("discovery_runs", 0), "late_asn_rejected": len(late_asn_rejected), "gates": {g: {"tested": b["tested"], "alive": b["alive"], "best_tail": round(b["best_tail"], 2), "unlimited": b["unlimited"]} for g, b in gate_results.items()}, "top_sources": dict(sorted(per_source.items(), key=lambda x: -x[1])[:12])})
        stats["runs"] = stats["runs"][-STATS_KEEP_RUNS:]
        save_json(STATS_PATH, stats)

        report = {"generated_at": now_iso(), "run_number": run_number, "domains": front_domains, "top_links": [{"link": it["config"], "domain": link_domain(it["config"]), "verdict": it.get("verdict", ""), "peak_mbps": it.get("peak_mbps", 0), "tail_mbps": it.get("tail_mbps", 0), "ping": it.get("ping", 0), "ping_measured": it.get("ping_measured"), "cap_mb": it.get("cap_mb"), "timeouts": it.get("timeouts", 0), "charging_axis": front_domains.get(link_domain(it["config"]), {}).get("charging_axis")} for it in top], "stats": {"raw_links": len(raw_links), "candidates": total_candidates, "xray_pass": xray_pass, "sustained_pass": len(tested), "best_tail_mbps": round(best_tail, 2), "published": True, "sources_ok": sources_ok, "sources_total": len(active_sources)}, "gates": {g: {"tested": b["tested"], "alive": b["alive"], "best_tail": round(b["best_tail"], 2), "unlimited": b["unlimited"]} for g, b in gate_results.items()}, "sources": dict(sorted(per_source.items(), key=lambda x: -x[1])[:20]), "sources_state_stats": src_stats, "cf_asn_rejected": cf_stats.get("asn_rejected", 0), "failed_sources": src_info["failed"], "xray_fail_stats": xray_fail_stats}
        with open(os.path.join(SUB_DIR, "report.json"), "w") as f: json.dump(report, f, indent=2, ensure_ascii=False)
        save_json(FRONT_DOMAINS_PATH, front_domains)

        lines = []
        for d, e in front_domains.items():
            al = e.get("deprecation_alert")
            if al: lines.append(f"⚠️ تنبيه: {d} انخفض tail من {al['from_mbps']}Mbps إلى {al['to_mbps']}Mbps.")
        if lines: lines.append("")

        max_tail = best_tail
        if max_tail < 10.0:
            lines.append(f"⚠️ <b>تنبيه:</b> أفضل سيرفر حالياً سرعته {max_tail}Mbps فقط.\n")

        lines.append(f"✅ <b>أسرع {len(published)} روابط ({mode_title}):</b>")
        lines.append(f"📊 نجح <b>{sources_ok}</b> من <b>{len(active_sources)}</b> مصدر | خام: <b>{len(raw_links)}</b> | CF: <b>{cf_stats['kept']}</b> | ASN مرفوض: <b>{cf_stats.get('asn_rejected', 0)}</b> | مرشحين: <b>{total_candidates}</b> | Xray: <b>{xray_pass}</b> | مقبول: <b>{len(tested)}</b> | منشور: <b>{len(links_out)}</b> ({int(time.time() - RUN_START)}ث)\n")
        for i, (sp, pn, link, v) in enumerate(published):
            name = link.split("#")[-1]
            flag = "✅" if v in ("stable", "unlimited") else ("🔸" if v else "⚪")
            crown = " 🥇" if i == 0 else ""
            vt = f" | {v}" if v else ""
            lines.append(f"{flag} <b>{name}</b> — ⬇️ {sp}Mbps | ⏱️ {pn}ms{vt}{crown}")
            lines.append(f"   <code>{link}</code>")

        lines.append("\n📊 <b>حالة البوابات:</b>")
        for d, b in sorted(domain_results.items(), key=lambda x: -x[1]["tail"]):
            worst = max(b["verdicts"].keys(), key=lambda v: VERDICT_RANK.get(v, 9)) if b["verdicts"] else "?"
            emoji = "✅" if worst in ("stable", "unlimited") else ("🔸" if worst == "recovering" else "⚠️")
            avg_ping = int(sum(b.get("pings", [])) / len(b["pings"])) if b.get("pings") else 0
            lines.append(f"• {d} — {b['alive']}/{b['tested']} {emoji} tail {b['tail']}Mbps ping {avg_ping}ms")

        silent_gates = [g for g in targets if g not in gate_results]
        if silent_gates:
            preview = ", ".join(silent_gates[:6])
            suffix = "..." if len(silent_gates) > 6 else ""
            lines.append(f"\n🔇 <b>بوابات بلا مخرجات</b> ({len(silent_gates)}): {preview}{suffix}")

        zero_gates = sorted([(g, b) for g, b in gate_results.items() if b["unlimited"] > 0], key=lambda x: -x[1]["best_tail"])
        if zero_gates:
            lines.append("\n🟢 <b>بوابات بدون قطع ظاهر:</b>")
            for g, b in zero_gates[:5]:
                lines.append(f"• {g} — {b['unlimited']}/{b['tested']} | أفضل {b['best_tail']}Mbps")
        cap_links = [it for it in tested if it.get("cap_mb")]
        if cap_links:
            lines.append("\n🧱 <b>سيرفرات لها حد بيانات:</b>")
            for it in cap_links[:3]:
                lines.append(f"• {link_domain(it['config'])} — الحد ~{it['cap_mb']}MB | {it.get('tail_mbps', 0)}Mbps")

        lines.append("")
        stable_doms = [d for d, e in front_domains.items() if e.get("verdict") in ("stable", "unlimited")]
        if stable_doms:
            best = max(stable_doms, key=lambda d: front_domains[d].get("best_tail_mbps", 0))
            lines.append(f"🔄 أفضل بوابة: <b>{best}</b> (أفضل سرعة {front_domains[best].get('best_tail_mbps', 0)}Mbps).")

        lines.append("")
        lines.append(f"📚 المصادر: محمي <b>{src_stats['static']}</b> | مكتشف نشط <b>{src_stats['discovered_active']}</b> | مستبعد <b>{src_stats['skipped_dead']}</b> | إحياء <b>{src_stats['revived']}</b>")
        lines.append(f"🧩 مصادر فاشلة هالجولة: <b>{failed_n}</b> (تعوّض بالمرايا: <b>{src_info['mirror_ok']}</b>)")
        if late_asn_rejected:
            lines.append(f"🛡️ رفض ASN متأخر: <b>{len(late_asn_rejected)}</b>")
        if xray_fail_stats:
            top_fail = dict(sorted(xray_fail_stats.items(), key=lambda x: -x[1])[:4])
            lines.append(f"🔧 أسباب فشل Xray: {top_fail}")
        lines.append("ℹ️ الفحص من GitHub: يقيس ثبات السيرفر، <b>مو</b> احتساب الرصيد. البينج من GitHub مو من العراق.")

        if notify:
            await send_telegram_arabic("\n".join(lines))
        else:
            print(f"[notify] تم التخطي (آخر إشعار {hours_since:.1f}س < DIGEST_HOURS={DIGEST_HOURS})")


async def selftest():
    print("=== فحص المصادر ===")
    t0 = time.time()
    sources_state = load_sources_state()
    active_sources, src_stats = pick_active_sources(sources_state)
    print(f"محمي={src_stats['static']} | مكتشف نشط={src_stats['discovered_active']} | إجمالي={len(active_sources)}")
    if len(sys.argv) > 2 and sys.argv[2] == "--discover":
        print("تشغيل الاكتشاف الآن...")
        async with aiohttp.ClientSession(headers={"User-Agent": UA}) as _s:
            new_urls = await discover_github_sources(_s, GH_TOKEN, set(active_sources), budget_s=25)
        for u in new_urls:
            update_source_health(sources_state, u, 0)
        save_sources_state(sources_state)
        print(f"أضيف {len(new_urls)} مصدر جديد")
        return
    links, ok, per_source, info = await fetch_all_sources(active_sources, sources_state)
    save_sources_state(sources_state)
    print(f"مصادر ناجحة: {ok} | روابط VLESS: {len(links)} | {time.time() - t0:.1f}s")
    print(f"مسارات مباشرة فاشلة: {len(info['failed'])} | عوّضتها المرايا: {info['mirror_ok']}\n")
    for u in info["failed"]: print("  ✗", u)
    print()
    for k, v in sorted(per_source.items(), key=lambda x: -x[1])[:25]:
        print(f"  {v:7}  {k}")


async def main():
    try:
        await run_scanner()
    except Exception as e:
        traceback.print_exc(file=sys.stderr)
        try:
            await send_telegram_arabic(f"❌ حدث خطأ في الماسح:\n<code>{type(e).__name__}: {str(e)}</code>")
        except Exception:
            pass
        sys.exit(1)


if __name__ == "__main__":
    if "--selftest" in sys.argv: asyncio.run(selftest())
    else: asyncio.run(main())
