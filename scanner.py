# scanner.py — ماسح أودي الإصدار 3 (مُرشِّح الاشتباك/صندوق الغناء + التوزيع العشوائي + فلتر ASN)
استيراد os، re، json، time، random، base64، socket، ipaddress، asyncio، subprocess، urllib.parse، html، aiohttp
من datetime استورد datetime و timezone

BOT_TOKEN = os.environ["BOT_TOKEN"]
ADMIN_ID = os.environ["ADMIN_ID"]
SCAN_MODE = (os.environ.get("SCAN_MODE") or "three_domains").strip()
CUSTOM_IP = (os.environ.get("CUSTOM_IP") or "").strip()

الحد الأدنى للسرعة (ميغابايت في الثانية) = 0.5
ميزانية الجدار = 480
RUN_START = time.time()
CF_TLS_PORTS = {443, 2053, 2083, 2087, 2096, 8443}

عدد_وحدات_المعالج = os.cpu_count() أو 2
الحد الأقصى للتوازي = عدد وحدات المعالجة المركزية * 4
حجم_القطعة = عدد_وحدات_المعالجة * 8

FRONT_DOMAINS_PATH = "front_domains.json"
CF_POOL_PATH = "cf_pool.json"
STATS_PATH = "stats.json"
SUB_DIR = "sub"
CUSTOM_REMARK = "Oodi"

# --- تصفية الشركات ---
BLOCKED_ASNS = {"58224", "16322", "24631", "12880", "44244", "31549", "197207", "57218", "48309", "39501"}
PREFERRED_ASNS = {"24940"، "16276"، "20473"، "14061"، "16509"، "15169"، "63949"، "31898"، "51167"، "60781"}

BASE_TARGETS = [
    "fastpay.iq"، "shafaq.com"، "switch.iq"، "adjust-api.food.baly.iq"،
    "parliament.iq"، "baly.iq"، "zaincash.iq"، "earthlink.iq"،
    "twitter.com"، "anghami.com"،
]

OODI_CLEAN_IPS_DEFAULT = [
    ("IP1"، "104.16.0.1")، ("IP2"، "108.162.192.1")،
    ("IP3"، "188.114.98.0")، ("IP4"، "173.245.59.114")،
]

مصادر التكوين = [
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/all/configs.txt",
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/top100.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/Splitted-By-Protocol/vless.txt",
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/all_sub.txt",
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/super-sub.txt",
    "https://raw.githubusercontent.com/MahanKenway/Freedom-V2Ray/main/configs/vless.txt",
    "https://raw.githubusercontent.com/MahanKenway/Freedom-V2Ray/main/configs/reality.txt",
    "https://raw.githubusercontent.com/V2RayRoot/V2RayConfig/main/Config/vless.txt",
    "https://raw.githubusercontent.com/roosterkid/openproxylist/main/V2RAY_RAW.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub1.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Protocols/vless.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/all_configs.txt",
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
]

# --- مصادر خارجية GitHub: مرايا CDN + قنوات تيليجرام العامة (بدون API) ---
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
قنوات تيليجرام = [
    "VPNFreeConfig"، "V2rayCollector"، "V2Ray_Configs"، "v2ray_configs"،
    "freev2rayconfig", "FreeV2RayConfig", "FreeV2rayConfig", "v2rayfree",
    "V2RayNGConfig", "V2RAY_Config", "v2ray_config", "V2Ray_Config",
    "V2rayConfigChannel"، "FreeProxyConfig"، "V2RayNodes"، "v2ray_link"،
]
VLESS_RE = re.compile(r"vless://[^\s<>]+")
B64_RE = re.compile(r"[A-Za-z0-9+/]{200,}={0,2}")

VERDICT_RANK = {"غير محدود": 0، "مستقر": 1، "مرشح": 2، "يتعافى": 3،
                "cut_slow": 4، "cut_early": 5، "unknown": 6، "dead": 7، "rejected": 8}

CF_NETS = [ipaddress.ip_network(n) for n in (
    "104.16.0.0/13"، "172.64.0.0/13"، "162.158.0.0/15"، "188.114.96.0/22"،
    "173.245.48.0/20"، "103.21.244.0/22"، "103.22.200.0/22"، "103.31.4.0/22"،
    "141.101.64.0/18"، "108.162.192.0/18"، "190.93.240.0/20"، "197.234.240.0/22"،
    "198.41.128.0/17", "131.0.72.0/22",
)]

CF_RANGES = ["188.114.96.0/22", "188.114.98.0/23", "104.16.0.0/13", "172.64.0.0/13", "162.158.0.0/15", "173.245.48.0/20"]

SEED_FRONT_DOMAINS = [
    "gov.iq"، "asiacell.com"، "korek.net"، "zain.iq"، "earthlink.iq"،
    "fastpay.iq"، "zaincash.iq"، "amwal.iq"، "miswag.com"، "toters.iq"،
    "foodpanda.iq"، "rudaw.net"، "algardenia.com"، "shafaq.com"،
    "youtube.com"، "instagram.com"، "facebook.com"، "whatsapp.com"، "snapchat.com"، "tiktok.com"،
]

def remaining(): return WALL_BUDGET - (time.time() - RUN_START)
دالة now_iso(): تُرجع التاريخ والوقت الحاليين (المنطقة الزمنية UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
دالة `is_ip_address(host)`: تُرجع قيمة منطقية (`re.match(r"^(\d{1,3}\.){3}\d{1,3}$", host or ""))`).

def is_valid_public_host(host):
    إذا لم يكن المضيف موجودًا: أرجع خطأ
    h = host.lower().strip()
    إذا كان طول h أكبر من 120 أو يحتوي على "@" أو "/" أو "؟"، فأرجع خطأ.
    إذا كان h من بين ("127.0.0.1"، "0.0.0.0"، "localhost") أو يبدأ بـ ("127.")، أو يبدأ بـ ("192.168.")، أو يبدأ بـ ("10."): أرجع خطأ.
    إرجاع "." في h

def normalize_link_scheme(link):
    s = link.strip()
    إذا كانت s.lower().startswith("vless://"): أرجع "vless://" + s[8:]
    إرجاع s

def get_link_net_type(link):
    حاول:
        q = urllib.parse.parse_qs(urllib.parse.urlparse(link).query)
        return (q.get("type", ["ws"])[0] or "ws").lower()
    باستثناء الاستثناء: أعد "ws"

def link_domain(link):
    حاول:
        q = urllib.parse.parse_qs(urllib.parse.urlparse(link).query)
        أعد q.get("sni", [""])[0] أو q.get("host", [""])[0] أو ""
    باستثناء الاستثناء: أعد ""

def load_json(path, default):
    حاول:
        باستخدام الدالة `open(path)`، يتم استدعاء الدالة `json.load(f)` لتحميل الملف `f`.
    باستثناء الاستثناء: أعد القيمة الافتراضية

def save_json(path, data):
    باستخدام الأمر `with open(path, "w") as f: json.dump(data, f, indent=2, ensure_ascii=False)`

def load_front_domains():
    data = load_json(FRONT_DOMAINS_PATH, {})
    for d, e in data.items():
        إذا لم يكن e.get("first_seen"): e["first_seen"] = now_iso()
        e.setdefault("last_ok", None); e.setdefault("verdict", "unknown")
        e.setdefault("success_streak", 0); e.setdefault("fail_streak", 0)
        e.setdefault("cut_slow_streak", 0); e.setdefault("ports_ok", [])
        e.setdefault("best_peak_mbps", 0.0); e.setdefault("best_tail_mbps", 0.0)
        e.setdefault("charging_axis", None); e.setdefault("tail_history", [])
    إرجاع البيانات

def ensure_front_domain(fd, domain):
    إذا لم يكن النطاق موجودًا في fd:
        fd[domain] = {"first_seen": now_iso(), "last_ok": None, "success_streak": 0, "fail_streak": 0, "cut_slow_streak": 0, "ports_ok": [], "best_peak_mbps": 0.0, "best_tail_mbps": 0.0, "verdict": "unknown", "charging_axis": None, "tail_history": []}
    وإذا لم يكن fd[domain].get("first_seen"): fd[domain]["first_seen"] = now_iso()

def load_cf_pool():
    data = load_json(CF_POOL_PATH, None)
    إذا لم تكن البيانات موجودة أو لم تكن من نوع قائمة أو كان طول البيانات أقل من 4: أرجع [ip for _, ip in OODI_CLEAN_IPS_DEFAULT]
    إرجاع البيانات

def sample_cf_ips(n=20):
    picks = []; per_range = max(1, n // len(CF_RANGES))
    for cidr in CF_RANGES:
        حاول:
            net = ipaddress.ip_network(cidr)
            for _ in range(per_range): picks.append(str(net[random.randint(1, net.num_addresses - 2)]))
        باستثناء الاستثناء: تمرير
    إرجاع الاختيارات

def pick_domain_verdict(verdicts_count):
    إذا لم يكن عدد الأحكام صحيحًا: فأرجع "ميت".
    جيد = عدد الأحكام المستقرة، 0 + عدد الأحكام غير المحدودة، 0
    bad = sum(c for v, c in verdicts_count.items() if v not in ("stable", "unlimited"))
    إذا كانت قيمة `good` تساوي صفرًا: أرجع القيمة القصوى لـ `verdicts_count`، باستخدام المفتاح `verdicts_count.get`.
    إذا كان جيد ≥ سيئ: أرجع "غير محدود" إذا كان عدد الأحكام "غير محدود"، 0 > 0 وإلا "مستقر".
    إرجاع الحد الأقصى (عدد_النتائج، المفتاح=عدد_النتائج.الحصول)

دالة تحديث_حالة_النطاق(المدخل، نتيجة_التشغيل، ذروة_ميغابت في الثانية، ذيل_ميغابت في الثانية):
    entry["last_ok"] = now_iso()
    prev_tail = entry["tail_history"][-1]["val"] if entry.get("tail_history") else None
    entry.setdefault("tail_history", []).append({"date": now_iso()[:10], "val": round(tail_mbps, 2)})
    entry["tail_history"] = entry["tail_history"][-20:]
    entry["best_peak_mbps"] = round(max(entry.get("best_peak_mbps", 0.0), peak_mbps), 2)
    entry["best_tail_mbps"] = round(max(entry.get("best_tail_mbps", 0.0), tail_mbps), 2)
    إذا كانت قيمة prev_tail و prev_tail > 0 و tail_mbps < prev_tail * 0.3:
        entry["deprecation_alert"] = {"date": now_iso(), "from_mbps": round(prev_tail, 2), "to_mbps": round(tail_mbps, 2), "delta_pct": round((1 - tail_mbps / prev_tail) * 100, 1)}
    وإلا: entry.pop("deprecation_alert", None)
    إذا كانت قيمة run_verdict هي "مستقرة" أو "غير محدودة":
        entry["success_streak"] = entry.get("success_streak", 0) + 1
        entry["fail_streak"] = 0; entry["cut_slow_streak"] = 0
        إذا كان عدد مرات نجاح العملية أكبر من أو يساوي 3، فسيتم تعيين قيمة "النتيجة" إلى "غير محدود" إذا كانت نتيجة التشغيل تساوي "غير محدود"، وإلا فسيتم تعيينها إلى "مستقر".
        وإلا: entry["verdict"] = "candidate"
    elif run_verdict == "cut_slow":
        entry["fail_streak"] = entry.get("fail_streak", 0) + 1
        entry["success_streak"] = 0
        entry["cut_slow_streak"] = entry.get("cut_slow_streak", 0) + 1
        إذا كان رقم الإدخال ["cut_slow_streak"] أكبر من أو يساوي 5: فإن رقم الإدخال ["verdict"] يساوي "dead"
        وإذا كان رقم الإدخال ["cut_slow_streak"] أكبر من أو يساوي 3: فإن رقم الإدخال ["verdict"] يساوي "recovering"
        وإلا: entry["verdict"] = "cut_slow"
    elif run_verdict == "cut_early":
        entry["fail_streak"] = entry.get("fail_streak", 0) + 1
        entry["success_streak"] = 0
        entry["verdict"] = "dead" if entry["fail_streak"] >= 5 else "cut_early"
    وإلا:
        entry["fail_streak"] = entry.get("fail_streak", 0) + 1
        entry["success_streak"] = 0
        إذا كان رقم الإدخال["fail_streak"] أكبر من أو يساوي 5: رقم الإدخال["verdict"] = "dead"
        elif entry.get("verdict") in (None, "", "unknown"): entry["verdict"] = "cut_early"

async def tcp_reachable(host, port, timeout=2.0):
    حاول:
        _, writer = await asyncio.wait_for(asyncio.open_connection(host, int(port)), timeout)
        writer.close()
        حاول: انتظر writer.wait_closed()
        باستثناء الاستثناء: تمرير
        إرجاع صحيح
    باستثناء الاستثناء: أرجع خطأ

async def resolves_to_cf(domain, timeout=3):
    حاول:
        loop = asyncio.get_running_loop()
        infos = await asyncio.wait_for(loop.getaddrinfo(domain, 443, type=socket.SOCK_STREAM), timeout)
        للمزيد من المعلومات، انظر قسم المعلومات:
            إذا كان أي عنوان IP موجودًا في الشبكة (لكل شبكة في CF_NETS): أرجع صحيحًا
    باستثناء الاستثناء: تمرير
    إرجاع خطأ

async def fetch_itunes_domains(session):
    url = "https://itunes.apple.com/iq/rss/topfreeapplications/limit=100/json"
    out = set()
    حاول:
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=8)) as r:
            إذا كانت حالة r لا تساوي 200: فارجع إلى
            data = await r.json()
            for entry in (data.get("feed", {}).get("entry") or []):
                for key in ("artistViewUrl", "trackViewUrl"):
                    v = entry.get(key)
                    إذا كان v من نوع قاموس: v = v.get("label")
                    إذا كان نوع v هو سلسلة نصية:
                        host = urllib.parse.urlparse(v).hostname
                        إذا كان المضيف صالحًا و is_valid_public_host(host): أضف (host.lower()) إلى out.
    باستثناء الاستثناء: تمرير
    العودة للخارج

async def fetch_crtsh_domains(session):
    url = "https://crt.sh/?q=%25.iq&output=json"
    out = set()
    حاول:
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=8)) as r:
            إذا كانت حالة r لا تساوي 200: فارجع إلى
            data = await r.json()
            لإدخال البيانات:
                for name in (entry.get("name_value", "") or "").split("\n"):
                    n = name.strip().lstrip("*.").lower()
                    إذا كان المضيف العام صالحًا (n): out.add(n)
    باستثناء الاستثناء: تمرير
    العودة للخارج

async def discover_fronts(front_domains):
    candidates = set(SEED_FRONT_DOMAINS); headers = {"User-Agent": "Mozilla/5.0"}
    الميزانية = الحد الأقصى (5، الحد الأدنى (25، المتبقي() - 300))
    حاول:
        async with aiohttp.ClientSession(headers=headers) as session:
            المهام = [asyncio.wait_for(fetch_itunes_domains(session), budget), asyncio.wait_for(fetch_crtsh_domains(session), budget)]
            results = await asyncio.gather(*tasks, return_exceptions=True)
            for res in results:
                إذا كانت النتيجة من نوع مجموعة: المرشحون |= النتيجة
    باستثناء الاستثناء: تمرير
    cf_domains = []; sem = asyncio.Semaphore(15)
    async def check(d):
        async with sem:
            إذا تم حل الدالة `resoles_to_cf(d)`، فسيتم إضافة `d` إلى قائمة `cf_domains`.
    await asyncio.gather(*[check(d) for d in candidates])
    for d in cf_domains: ensure_front_domain(front_domains, d)
    إرجاع cf_domains

def build_front_candidate(link, front_address, Charging_axis=None):
    حاول:
        link = normalize_link_scheme(link)
        إذا لم يبدأ الرابط بـ "vless://": أرجع None
        parsed = urllib.parse.urlparse(link)
        إذا لم يتم تحليل اسم المستخدم: أرجع None
        port = int(parsed.port or 443)
        إذا لم يكن المنفذ موجودًا في CF_TLS_PORTS: أرجع None
        query = urllib.parse.parse_qs(parsed.query)
        net_type = (query.get("type", [""])[0]).lower(); security = (query.get("security", [""])[0]).lower()
        إذا لم يكن نوع الشبكة من بين (xhttp، أو ws، أو grpc، أو httpupgrade) أو لم يكن الأمان يساوي "tls": فأرجع None
        host_val = urllib.parse.unquote(query.get("host", [""])[0]).strip(); sni_val = urllib.parse.unquote(query.get("sni", [""])[0]).strip()
        orig_host = parsed.hostname or ""
        real = host_val or sni_val or (orig_host if not is_ip_address(orig_host) else "")
        إذا لم يكن حقيقيًا أو كان عنوان IP الخاص به هو عنوان IP أو لم يكن المضيف العام صالحًا: أرجع لا شيء
        raw_path = urllib.parse.unquote(query.get("path", ["/"])[0] or "/")
        إذا لم يبدأ المسار الخام بـ "/": فإن المسار الخام = "/" + المسار الخام
        إذا كان عنوان IP هو (عنوان الواجهة الأمامية):
            query["host"] = [real]; query["sni"] = [real]
        وإلا:
            إذا كان محور الشحن يساوي "sni": استعلام["host"] = [real]؛ استعلام["sni"] = [front_address]
            وإلا: query["host"] = [real]; query["sni"] = [real]
        query["path"] = [raw_path]; query["encryption"] = ["none"]
        إذا كان نوع الشبكة يساوي "grpc" ولم يكن "alpn" موجودًا في الاستعلام: query["alpn"] = ["h2"]
        return urllib.parse.urlunparse(parsed._replace(netloc=f"{parsed.username}@{front_address}:{port}", query=urllib.parse.urlencode(query, doseq=True), fragment=""))
    باستثناء الاستثناء: أرجع لا شيء

# --- الترتيب تماما بالأولوية: الدومينات اللي بالكامل سابقا (من front_domains.json) الجديدة ---
VERDICT_PRIOR = {"unlimited": 0, "stable": 0, "candidate": 1, "recovering": 1, "unknown": 2, "cut_slow": 3, "cut_early": 4, "dead": 5}

def priority_candidates(seen, front_domains, cap=1200, explore_ratio=0.2):
    """ الترتيب: الدومينات المجرية السابقة + استكشاف لسيرفرات جديدة"""
    tiers = {}
    for mod in seen:
        حاول:
            p = urllib.parse.urlparse(mod); q = urllib.parse.parse_qs(p.query)
            backend = urllib.parse.unquote(q.get("host", [""])[0] or q.get("sni", [""])[0] or p.hostname)
            v = front_domains.get(backend, {}).get("verdict", "unknown")
        باستثناء الاستثناء:
            v = "غير معروف"
        tiers.setdefault(VERDICT_PRIOR.get(v, 2), []).append(mod)
    معروف = []; جديد = []
    for t in sorted(tiers):
        random.shuffle(tiers[t])
        (معروف إذا كان t <= 1 وإلا طازج).extend(tiers[t])
    explore_n = min(len(fresh), int(cap * explore_ratio))
    تم اختيار = fresh[:explore_n]; مجموعة_الاختيار = مجموعة(تم_اختياره)
    لكل m في المعروف:
        إذا كان طول (picked) أكبر من أو يساوي الحد الأقصى: توقف
        إذا لم يكن m موجودًا في picked_set: picked.append(m); picked_set.add(m)
    for m in fresh:
        إذا كان طول (picked) أكبر من أو يساوي الحد الأقصى: توقف
        إذا لم يكن m موجودًا في picked_set: picked.append(m); picked_set.add(m)
    random.shuffle(picked)
    إرجاع selected[:cap]

def build_stream_settings(net, security, host_hdr, sni, path, service_name="", fp="chrome", alpn=None, allow_insecure=False, mode="auto"):
    إذا لم تكن الشبكة من بين (xhttp أو ws أو grpc أو httpupgrade) أو لم يكن الأمان يساوي tls: أرجع لا شيء
    stream = {"network": net}
    إذا كانت الشبكة تساوي "xhttp":
        cfg = {"path": path or "/", "mode": mode or "auto"}
        إذا كان host_hdr: cfg["host"] = host_hdr
        stream["xhttpSettings"] = cfg
    elif net == "ws":
        cfg = {"path": path or "/"}
        إذا كان host_hdr: cfg["host"] = host_hdr
        stream["wsSettings"] = cfg
    elif net == "grpc": stream["grpcSettings"] = {"serviceName": service_name or ""}
    elif net == "httpupgrade":
        cfg = {"path": path or "/"}
        إذا كان host_hdr: cfg["host"] = host_hdr
        stream["httpupgradeSettings"] = cfg
    tls = {"serverName": sni or host_hdr, "allowInsecure": bool(allow_insecure)}
    إذا كان fp: tls["fingerprint"] = fp
    إذا كان alpn: tls["alpn"] = alpn
    stream["security"] = "tls"; stream["tlsSettings"] = tls
    دفق الإرجاع

def parse_vless_to_outbound(link):
    حاول:
        link = normalize_link_scheme(link); parsed = urllib.parse.urlparse(link)
        إذا لم يكن parsed.scheme يساوي "vless" أو لم يكن is_valid_public_host(parsed.hostname) أو لم يكن parsed.username صحيحًا: أرجع None
        q = urllib.parse.parse_qs(parsed.query)
        net = (q.get("type", ["ws"])[0] or "ws").lower(); sec = (q.get("security", ["tls"])[0] or "tls").lower()
        host_hdr = urllib.parse.unquote(q.get("host", [""])[0]); sni = urllib.parse.unquote(q.get("sni", [host_hdr])[0])
        path_raw = urllib.parse.unquote(q.get("path", ["/"])[0] or "/"); path = path_raw if path_raw.startswith("/") else "/" + path_raw
        service_name = urllib.parse.unquote(q.get("serviceName", [""])[0]); fp = q.get("fp", ["chrome"])[0]; mode = q.get("mode", ["auto"])[0]
        allow_insecure = q.get("allowInsecure", ["0"])[0] in ("1", "true", "True")
        alpn_raw = q.get("alpn", [""])[0]; alpn = [a.strip() for a in urllib.parse.unquote(alpn_raw).split(",") if a.strip()] if alpn_raw else None
        stream = build_stream_settings(net, sec, host_hdr, sni, path, service_name, fp, alpn, allow_insecure, mode)
        إذا لم يكن هناك دفق بيانات: أرجع لا شيء
        return {"tag": "proxy", "protocol": "vless", "settings": {"vnext": [{"address": parsed.hostname, "port": int(parsed.port or 443), "users": [{"id": parsed.username, "encryption": "none"}]}]}, "streamSettings": stream}
    باستثناء الاستثناء: أرجع لا شيء

async def test_ping_only(link, local_port, semaphore):
    غير متزامن مع إشارة المرور:
        outbound = parse_vless_to_outbound(link)
        إذا لم يكن صادرًا: أرجع لا شيء
        cfg_path = f"/tmp/xray_p_{local_port}.json"
        with open(cfg_path, "w") as f:
            json.dump({"log": {"loglevel": "none"}, "inbounds": [{"tag": "socks-in", "port": local_port, "listen": "127.0.0.1", "protocol": "socks", "settings": {"udp": False}}], "outbounds": [outbound]}, f)
        proc = await asyncio.create_subprocess_exec("./xray", "run", "-config", cfg_path, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        حاول:
            await asyncio.sleep(0.5)
            إذا لم يكن رمز إرجاع الإجراء هو None: أرجع None
            start = time.perf_counter()
            curl = await asyncio.create_subprocess_exec("curl", "-s", "-k", "-o", "/dev/null", "-w", "%{http_code}", "--socks5", f"127.0.0.1:{local_port}", "--max-time", "3", "http://cp.cloudflare.com/generate_204", stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            stdout, _ = await curl.communicate()
            إذا كان stdout.decode().strip() يحتوي على ("200", "204"): إرجاع {"config": link, "ping": int((time.perf_counter() - start) * 1000), "net": get_link_net_type(link)}
        باستثناء الاستثناء: تمرير
        أخيرًا:
            حاول: proc.terminate(); انتظر proc.wait()
            باستثناء الاستثناء: تمرير
            إذا كان os.path.exists(cfg_path): os.remove(cfg_path)
        إرجاع لا شيء

async def sustainable_test(link, local_port, semaphore):
    غير متزامن مع إشارة المرور:
        outbound = parse_vless_to_outbound(link)
        إذا لم يكن صادرًا: أرجع لا شيء
        cfg_path = f"/tmp/xray_sus_{local_port}.json"
        with open(cfg_path, "w") as f:
            json.dump({"log": {"loglevel": "none"}, "inbounds": [{"tag": "socks-in", "port": local_port, "listen": "127.0.0.1", "protocol": "socks", "settings": {"udp": False}}], "outbounds": [outbound]}, f)
        proc = await asyncio.create_subprocess_exec("./xray", "run", "-config", cfg_path, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        العينات = []; بايت_ميغابايت = 0.0
        حاول:
            await asyncio.sleep(0.6)
            إذا لم يكن رمز إرجاع الإجراء هو None: أرجع None
            for _ in range(12):
                curl = await asyncio.create_subprocess_exec("curl", "-s", "-L", "-k", "-o", "/dev/null", "-w", "%{http_code}:%{size_download}:%{speed_download}", "--socks5", f"127.0.0.1:{local_port}", "--max-time", "5", "https://speed.cloudflare.com/__down?bytes=10000000", stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
                out, _ = await curl.communicate()
                parts = out.decode().strip().split(":")
                إذا كان طول (الأجزاء) يساوي 3 والجزء[0] يساوي "200":
                    حاول: bytes_mb += float(parts[1]) / 1_000_000; samples.append(round(float(parts[2]) * 8 / 1_000_000, 2))
                    باستثناء ValueError: pass
        باستثناء الاستثناء: تمرير
        أخيرًا:
            حاول: proc.terminate(); انتظر proc.wait()
            باستثناء الاستثناء: تمرير
            إذا كان os.path.exists(cfg_path): os.remove(cfg_path)
        
        إذا لم تكن هناك عينات: أرجع {"peak_mbps": 0.0, "tail_mbps": 0.0, "bytes_mb": round(bytes_mb, 1), "verdict": "rejected", "samples": []}
        
        الذروة = الحد الأقصى (العينات)؛ الذيل = مجموع (العينات[-3:]) / الحد الأدنى (3، طول (العينات))
        إذا كانت الذروة أقل من أو تساوي صفرًا: النتيجة = "ميت"
        elif tail < MIN_SPEED_MBPS: verdict = "rejected"
        وإلا:
            النسبة = الذيل / الذروة
            إذا كانت النسبة < 0.15: النتيجة = "cut_early"
            وإذا كانت النسبة أقل من 0.40: فإن النتيجة = "cut_slow"
            elif bytes_mb > 110: verdict = "unlimited"
            وإلا: النتيجة = "مستقر"
        return {"peak_mbps": round(peak, 2), "tail_mbps": round(tail, 2), "bytes_mb": round(bytes_mb, 1), "verdict": verdict, "samples": samples}

async def scan_pool_unlimited(pool, max_seconds=None):
    إذا كانت قيمة max_seconds تساوي None: max_seconds = min(240, max(60, remaining() - 180))
    alive = []; scanned = 0; start_t = time.time(); sem = asyncio.Semaphore(MAX_PARALLEL)
    for i in range(0, len(pool), CHUNK_SIZE):
        إذا كان (الوقت.الوقت() - وقت_البدء) > الحد الأقصى_للثواني أو المتبقي() < 180: توقف
        chunk = pool[i:i + CHUNK_SIZE]
        results = await asyncio.gather(*[test_ping_only(cfg, 20000 + idx, sem) for idx, cfg in enumerate(chunk)])
        alive.extend([r for r in results if r is not None]); scanned += len(chunk)
    العودة إلى الحياة، تم مسحها ضوئيًا

async def measure_jitter(link, local_port):
    مرات = []
    for _ in range(3):
        r = await test_ping_only(link, local_port, asyncio.Semaphore(1))
        إذا كان r: times.append(r["ping"])
    أرجع الفرق بين أقصى عدد مرات (times) وأدنى عدد مرات (times) إذا كان طول (times) أكبر من أو يساوي 2، وإلا فلا شيء.

def strip_sni_host(link):
    حاول:
        p = urllib.parse.urlparse(link); q = urllib.parse.parse_qs(p.query, keep_blank_values=True)
        q.pop("sni", None); q.pop("host", None)
        return urllib.parse.urlunparse(p._replace(query=urllib.parse.urlencode(q, doseq=True)))
    باستثناء الاستثناء: إرجاع الرابط

def build_sni_variants(link, front_domain):
    base = strip_sni_host(link); sep = "&" if "?" in base else "?"
    return {"canonical": f"{base}{sep}sni={front_domain}&host={front_domain}", "sni_only": f"{base}{sep}sni={front_domain}&host=random.example.com"}

async def detect_charging_axis(link, front_domain, local_port):
    v = build_sni_variants(link, front_domain); sem = asyncio.Semaphore(1)
    إذا لم يكن await test_ping_only(v["canonical"], local_port, sem): return "unreliable"
    أعد "sni" إذا تم استدعاء الدالة test_ping_only(v["sni_only"], local_port + 1, sem) وإلا فأعد "sni_host".

def decode_vless_only(text):
    lines = []; stripped = text.strip()
    إذا لم يكن "://" موجودًا في stripped[:60]:
        حاول:
            padded = stripped + "=" * ((4 - len(stripped) % 4) % 4); decoded = base64.b64decode(padded).decode("utf-8", errors="ignore")
            إذا كان النص المفكك يحتوي على "://": النص = النص المفكك
        باستثناء الاستثناء: تمرير
    for line in text.splitlines():
        line = normalize_link_scheme(line)
        إذا بدأ السطر بـ "vless://": lines.append(line)
    إرجاع الأسطر

# --- روابط VLESS من HTML/نص (تيليجرام + مرايا) ---
def is_html(text):
    head = (text or "")[:300].lower()
    أعد "<html" في رأس الصفحة أو "<!doctype" في رأس الصفحة أو "<body" في رأس الصفحة

def extract_vless(text):
    out = []
    إذا لم يكن هناك نص: ارجع
    for m in VLESS_RE.finditer(html.unescape(text)):
        link = m.group(0).rstrip("\"';,)))
        إذا كان طول (link) أكبر من 12: أضف (link) إلى الناتج
    العودة للخارج

# --- روابط من كتل base64 المنشورة داخل الصفحة ---
def extract_b64_vless(text):
    out = []
    إذا لم يكن هناك نص: ارجع
    for x in B64_RE.findall(html.unescape(text))[:20]:
        حاول:
            d = base64.b64decode(x + "=" * ((4 - len(x) % 4) % 4)).decode("utf-8", "ignore")
        باستثناء الاستثناء:
            تابع
        إذا كان "vless://" موجودًا في d:
            out += [l.strip() for l in d.splitlines() if l.strip().startswith("vless://")]
    العودة للخارج

# --- توليد المرايا وبعضها المصدر ---
def mirror_urls(url):
    m = re.match(r"https://raw\.githubusercontent\.com/([^/]+)/([^/]+)/([^/]+)/(.*)$", url)
    إذا لم يكن m: أرجع []
    المالك، المستودع، الفرع، المسار = m.groups()
    out = [tpl.format(owner=owner, repo=repo, branch=branch, path=path) for tpl in MIRROR_HOSTS]
    out += [pre + url for pre in MIRROR_PROXIES]
    العودة للخارج

# --- قناة تيليجرام العامة: معاينة عامة بدون API ---
async def fetch_telegram(session, channel, pages=2):
    الروابط = مجموعة(); عنوان URL = "https://t.me/s/" + القناة
    for _ in range(pages):
        حاول:
            async with session.get(url, timeout=aiohttp.ClientTimeout(total=15)) as r:
                إذا كانت حالة r لا تساوي 200: توقف
                text = await r.text()
        باستثناء الاستثناء: توقف
        تم العثور عليه = استخراج_النص(نص)
        إذا تم العثور عليه: links.update(found)
        links.update(extract_b64_vless(text))
        ids = [int(x) for x in re.findall(r'data-post="' + re.escape(channel) + r'/(\d+)"', text)]
        إذا لم تكن هناك معرّفات: توقف
        url = "https://t.me/s/" + channel + "?before=" + str(min(ids))
    روابط الإرجاع

async def fetch_all_sources():
    links = set(); sources_ok = 0
    headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0 Safari/537.36"}
    sem = asyncio.Semaphore(30)
    async with aiohttp.ClientSession(headers=headers) as session:
        async def get_links(url):
            حاول:
                async with sem:
                    async with session.get(url, timeout=aiohttp.ClientTimeout(total=15)) as r:
                        إذا كانت حالة r لا تساوي 200: أرجع None
                        text = await r.text()
            باستثناء الاستثناء:
                إرجاع لا شيء
            إذا كان النص HTML: فقم باستخراج القيمة منه.
            تم العثور عليه = فك تشفير النص فقط
            أعد القيمة "تم العثور عليه" إذا تم العثور عليه، وإلا فاستخرج النص بدون قيمة.

        # 1) المصادر الأساسية (GitHub Raw)
        results = await asyncio.gather(*[get_links(u) for u in CONFIG_SOURCES], return_exceptions=True)
        فشل = []
        for url, res in zip(CONFIG_SOURCES, results):
            إذا كانت `res` من نوع قائمة و`res`:
                links.update(res); sources_ok += 1
            وإلا:
                failed.append(url)

        #2)مصادر خارجية GitHub:قنوات تيليجرام العامة
        tg = await asyncio.gather(*[fetch_telegram(session, c) for c in TELEGRAM_CHANNELS], return_exceptions=True)
        for res in tg:
            إذا كانت `res` من نوع `set` وكانت `res`:
                links.update(res); sources_ok += 1

        #3) مرايا خارجية للمصادر التي بالتأكيد
        jobs = []
        بالنسبة لك في فشل:
            for m in mirror_urls(u): jobs.append((u, m))
        إذا كانت الوظائف:
            res2 = await asyncio.gather(*[get_links(m) for _, m in jobs], return_exceptions=True)
            تم = تعيين()
            for (orig, _), r in zip(jobs, res2):
                إذا تم الانتهاء من الأصل: تابع
                إذا كان r من نوع قائمة وكان r:
                    links.update(r); sources_ok += 1; done.add(orig)

    إرجاع قائمة (الروابط)، مصادر_موافقة

# --- دالة فحص ASN (الشركة المالكة) ---
async def check_asn(host, session):
    حاول:
        ip = socket.gethostbyname(host)
        async with session.get(f"http://ip-api.com/json/{ip}?fields=as", timeout=3) as r:
            إذا كانت قيمة r.status تساوي 200:
                data = await r.json()
                asn_str = data.get("as", "")
                match = re.search(r"AS(\d+)", asn_str)
                إذا تطابق:
                    asn = match.group(1)
                    إذا كان asn في BLOCKED_ASNS: ارجع -1 # مرفوض
                    إذا كان asn في PREFERRED_ASNS: قم بإرجاع 1 # ممتاز
                    إرجاع 0 رئيسي
    باستثناء الاستثناء: تمرير
    إرجاع 0

# --- محولات Clash و Sing-box ---
def generate_clash(links):
    yaml_str = "proxies:\n"
    for i, link in enumerate(links):
        حاول:
            p = urllib.parse.urlparse(link)
            q = urllib.parse.parse_qs(p.query)
            net = q.get("type", ["ws"])[0]
            sni = q.get("sni", [""])[0] or q.get("host", [""])[0]
            ws_path = q.get("path", ["/"])[0]
            host = q.get("host", [""])[0]
            uuid = p.username
            
            yaml_str += f" - name: \"Oodi_{i+1}\"\n"
            yaml_str += f" type: vless\n"
            yaml_str += f" server: {p.hostname}\n"
            yaml_str += f" port: {p.port or 443}\n"
            yaml_str += f" uuid: {uuid}\n"
            yaml_str += f" tls: true\n"
            yaml_str += f" udp: true\n"
            إذا كان sni: yaml_str += f" اسم الخادم: {sni}\n"
            إذا كانت الشبكة تساوي "ws":
                yaml_str += f" network: ws\n"
                yaml_str += f" ws-opts:\n"
                yaml_str += f" المسار: {ws_path}\n"
                إذا كان المضيف:
                    yaml_str += f" headers:\n"
                    yaml_str += f" Host: {host}\n"
        باستثناء: تمرير
    إرجاع yaml_str

def generate_singbox(links):
    outbounds = []
    for i, link in enumerate(links):
        حاول:
            p = urllib.parse.urlparse(link)
            q = urllib.parse.parse_qs(p.query)
            net = q.get("type", ["ws"])[0]
            sni = q.get("sni", [""])[0] or q.get("host", [""])[0]
            ws_path = q.get("path", ["/"])[0]
            host = q.get("host", [""])[0]
            uuid = p.username
            
            outbound = {
                "النوع": "بدون"،
                "tag": f"Oodi_{i+1}",
                "server": p.hostname,
                "server_port": int(p.port or 443),
                "uuid": uuid,
                "tls": {
                    "مُمكّن": صحيح،
                    "server_name": sni,
                    "غير آمن": صحيح
                }
            }
            إذا كانت الشبكة تساوي "ws":
                outbound["transport"] = {
                    "النوع": "ws",
                    "path": ws_path,
                    "headers": {"Host": host}
                }
            outbounds.append(outbound)
        باستثناء: تمرير
    return json.dumps({"outbounds": outbounds}, indent=2)

async def send_telegram_arabic(text):
    url = f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage"
    Keyboard = {"inline_keyboard": [[{"text": "🎯 فحص الشبكة (Mix)", "callback_data": "gh_domains"}], [{"text": "📊 حالة البوت", "callback_data": "check_status"}]]}
    payload = {"chat_id": ADMIN_ID, "text": text, "parse_mode": "HTML", "reply_markup": keyboard, "disable_web_page_preview": True}
    حاول:
        async with aiohttp.ClientSession() as session: await session.post(url, json=payload, timeout=aiohttp.ClientTimeout(total=15))
    باستثناء الاستثناء: تمرير

async def refresh_cf_pool():
    candidates = sample_cf_ips(50); live_ips = []; sem = asyncio.Semaphore(20)
    async def check_latency(ip):
        async with sem:
            start = time.perf_counter()
            إذا كان await tcp_reachable(ip, 443, 2):
                ping = (time.perf_counter() - start) * 1000
                live_ips.append((ip, ping))
    await asyncio.gather(*[check_latency(ip) for ip in candidates])
    live_ips.sort(key=lambda x: x[1])
    best_ips = [ip for ip, ping in live_ips[:20]]
    إذا لم تكن أفضل عناوين IP موجودة: أفضل عناوين IP = تحميل مجموعة عناوين CF()
    save_json(CF_POOL_PATH, best_ips)
    إرجاع أفضل عناوين IP

async def run_scanner():
    front_domains = load_front_domains(); stats = load_json(STATS_PATH, {"runs": []})
    تم اكتشافها = انتظر اكتشاف_الواجهات(النطاقات_الواجهة)؛ النطاقات_الجديدة = طول(تم_اكتشافها)
    cf_pool = await refresh_cf_pool() if SCAN_MODE == "clean_ip" else load_cf_pool()

    إذا لم يكن os.path.exists("./xray"): انتظار send_telegram_arabic("❌ ملف <code>./xray</code> غير موجود!"); يعود
    raw_links, sources_ok = await fetch_all_sources()
    إذا لم تكن الروابط الخام موجودة: انتظر إرسال رسالة تيليجرام عربية ("⚠️ تعذر الجائزة بدل VLESS.")؛ احفظ ملف JSON (مسار النطاقات الأمامية، النطاقات الأمامية)؛ أعد
    random.shuffle(raw_links)

    إذا كان SCAN_MODE يساوي "custom_ip" وكان CUSTOM_IP و is_valid_public_host(CUSTOM_IP):
        الأهداف = [CUSTOM_IP]؛ عنوان الوضع = f"المخصص ({CUSTOM_IP})"؛ البادئة = "OodiCustom"
    elif SCAN_MODE in ("domain_exploit", "three_domains"):
        targets = list(BASE_TARGETS) + [ip for _, ip in OODI_CLEAN_IPS_DEFAULT]
        targets = list(dict.fromkeys(targets))
        mode_title = f"الشبكة الموحدة ({len(targets)} بوابة)"; البادئة = "ميكس"
    وإلا:
        الأهداف = [ip for _, ip in OODI_CLEAN_IPS_DEFAULT]; عنوان الوضع = "عناوين IP الخاصة بـ أودي (4 أيبيات)"; البادئة = "OodiIP"

    live_targets = []
    for t in targets:
        إذا كان الاتصال متاحًا عبر TCP على المنفذ 443 (t, 443, 2) أو على المنفذ 8443 (t, 8443, 2): أضف t إلى قائمة الأهداف الحية (live_targets).
        وإذا كان t موجودًا في front_domains: front_domains[t]["suspect_round"] = now_iso()
    الأهداف = أهداف_مباشرة

    إذا لم تكن مستهدفة: انتظر send_telegram_arabic("⚠️ لا توجد بوابات فّعالة."); save_json(FRONT_DOMAINS_PATH, front_domains); يعود

    # --- تصفية ASN قبل بناءها ---
    unique_backends = set()
    for link in raw_links:
        حاول:
            p = urllib.parse.urlparse(normalize_link_scheme(link))
            q = urllib.parse.parse_qs(p.query)
            backend = q.get("host", [""])[0] or q.get("sni", [""])[0] or p.hostname
            إذا كان الخادم الخلفي و is_valid_public_host(الخادم الخلفي) وليس is_ip_address(الخادم الخلفي):
                unique_backends.add(backend)
        باستثناء: تمرير

    bad_backends = set()
    async with aiohttp.ClientSession() as session:
        async def filter_backend(backend):
            النتيجة = انتظر التحقق من رقم ASN (الخادم، الجلسة)
            إذا كانت النتيجة تساوي -1: أضف الواجهة الخلفية إلى قائمة الواجهات الخلفية السيئة.
        
        sample_backends = list(unique_backends)[:500]
        asn_sem = asyncio.Semaphore(20)
        async def filtered_check(b):
            async with asn_sem: await filter_backend(b)
            
        await asyncio.gather(*[filtered_check(b) for b in sample_backends])

    seen = set()
    for link in raw_links:
        حاول:
            p = urllib.parse.urlparse(normalize_link_scheme(link))
            q = urllib.parse.parse_qs(p.query)
            backend = q.get("host", [""])[0] or q.get("sni", [""])[0] or p.hostname
            إذا كان الخادم الخلفي ضمن الخوادم الخلفية السيئة: تابع
        باستثناء: تمرير
        
        للأهداف الأمامية:
            axis = front_domains.get(front, {}).get("charging_axis")
            mod = build_front_candidate(link, front, Charging_axis=axis)
            إذا كان mod: seen.add(mod)

    candidates = priority_candidates(seen, front_domains, 1200); total_candidates = len(candidates)

    إذا لم يكن هناك مرشحين: انتظر send_telegram_arabic("⚠️ لم يتم العثور على روابط."); save_json(FRONT_DOMAINS_PATH, front_domains); يعود

    alive_links, _ = await scan_pool_unlimited(candidates); xray_pass = len(alive_links)
    إذا لم تكن الروابط حية:
        بانتظار send_telegram_arabic(f"⚠️ <b>تقرير ({mode_title}):</b>\n• إخطار: <b>{len(raw_links)</b> | بوابات: <b>{len(targets)</b>\n• مرشحين: <b>{total_candidates</b> | Xray: <b>0</b>"); save_json(FRONT_DOMAINS_PATH, front_domains); يعود

    alive_links = [x for x in alive_links if x["ping"] <= 350] or alive_links[:5]
    alive_links.sort(key=lambda x: x["ping"]); shortlist = alive_links[:25]; sus_sem = asyncio.Semaphore(3)
    sus_results = await asyncio.gather(*[sustained_test(item["config"], 24000 + i, sus_sem) for i, item in enumerate(shortlist)])

    تم اختباره = []
    for item, sus in zip(shortlist, sus_results):
        إذا كانت قيمة sus تساوي None أو كانت قيمة sus["verdict"] تساوي "rejected": استمر
        item.update({"peak_mbps": sus["peak_mbps"], "tail_mbps": sus["tail_mbps"], "bytes_mb": sus["bytes_mb"], "verdict": sus["verdict"], "samples": sus["samples"], "jitter_ms": None})
        item["suspicious"] = item.get("ping", 999) < 5 or item.get("peak_mbps", 0) > 500
        تم اختباره. أضف(العنصر)

    إذا لم يتم اختباره:
        بانتظار send_telegram_arabic(f"⚠️ <b>تقرير ({mode_title}):</b>\n• مرشحين: <b>{total_candidates</b> | Xray: <b>{xray_pass}</b>\n• النتيجة: <b>0 سيرفر التجاوز {MIN_SPEED_MBPS}Mbps</b>. جرب وقت آخر."); يعود

    domain_results = {}
    بالنسبة للعنصر الذي تم اختباره:
        domain = link_domain(item["config"])
        إذا لم يكن نطاقًا: تابع
        bucket = domain_results.setdefault(domain, {"tested": 0, "alive": 0, "peak": 0.0, "tail": 0.0, "verdicts": {}, "pings": []})
        bucket["tested"] += 1
        إذا كانت قيمة "peak_mbps" في العنصر أكبر من 0:
            bucket["alive"] += 1; bucket["peak"] = max(bucket["peak"], item["peak_mbps"]); bucket["tail"] = max(bucket["tail"], item["tail_mbps"])
            إذا كان العنصر.get("ping"): bucket["pings"].append(item["ping"])
        v = item.get("verdict", "dead"); bucket["verdicts"][v] = bucket["verdicts"].get(v, 0) + 1

    for domain, agg in domain_results.items():
        ensure_front_domain(front_domains, domain)
        تحديث_حالة_النطاق(النطاقات_الأمامية[النطاق]، اختيار_حكم_النطاق(التجميع["الحكم"])، التجميع["الذروة"]، التجميع["الذيل"])

    إذا كان المتبقي أكبر من 120:
        for domain in list(domain_results.keys())[:3]:
            إذا كان front_domains[domain].get("charging_axis"): استمر
            بالنسبة للعنصر الذي تم اختباره:
                إذا كان link_domain(item["config"]) == domain:
                    حاول: front_domains[domain]["charging_axis"] = await detect_charging_axis(item["config"], domain, 27000 + abs(hash(domain)) % 100)
                    باستثناء الاستثناء: تمرير
                    فاصل

    إذا كان المتبقي أكبر من 90:
        for i, item in enumerate(tested[:3]):
            حاول:
                j = await measure_jitter(item["config"], 28000 + i); item["jitter_ms"] = j
                إذا كانت قيمة j تساوي 0: item["suspicious"] = True
            باستثناء الاستثناء: تمرير

    تم اختبارها. فرز(المفتاح=lambda x: (VERDICT_RANK.get(x.get("verdict", ""), 9), -x.get("tail_mbps", 0), x.get("ping", 999)))
    أعلى = تم اختباره[:10]

    links_out = []
    plain_path = os.path.join(SUB_DIR, "plain.txt")
    old_links = []
    إذا كان os.path.exists(plain_path):
        with open(plain_path, "r", encoding="utf-8") as f:
            old_links = [l.strip() for l in f if l.strip()][:5]
    links_out.extend(old_links)

    العداد = 1
    للعنصر الموجود في الأعلى:
        base = item["config"].split("#")[0]
        new_link = f"{base}#{CUSTOM_REMARK}_{counter}"
        إذا لم يكن أي من (l.split("#")[0] يساوي الأساس لـ l في links_out):
            links_out.append(new_link)
            العداد += 1

    # --- الخلط العشوائي ---
    random.shuffle(links_out)

    plain = "\n".join(links_out) + ("\n" if links_out else ""); b64 = base64.b64encode(plain.encode()).decode() if plain else ""
    os.makedirs(SUB_DIR, exist_ok=True)
    باستخدام الدالة `with open(os.path.join(SUB_DIR, "plain.txt"), "w") as f: f.write(plain)`
    باستخدام فتح الملف (os.path.join(SUB_DIR, "base64.txt"), "w") كـ f: f.write(b64)
    
    # --- إنتاج ملفات Clash و Sing-box ---
    clash_yaml = generate_clash(links_out)
    باستخدام الدالة `with open(os.path.join(SUB_DIR, "clash.yaml"), "w") as f: f.write(clash_yaml)`
    
    singbox_json = generate_singbox(links_out)
    with open(os.path.join(SUB_DIR, "singbox.json"), "w") as f: f.write(singbox_json)

    stats["runs"].append({"ts": now_iso(), "sources_ok": sources_ok, "sources_total": len(CONFIG_SOURCES) + len(TELEGRAM_CHANNELS), "raw_links": len(raw_links), "candidates": total_candidates, "xray_pass": xray_pass, "sustained_pass": len(tested), "new_domains": new_domains, "deaths_this_week": sum(1 for e in front_domains.values() if e.get("verdict") == "dead"), "wall_seconds": int(time.time() - RUN_START)})
    run_number = len(stats["runs"]); save_json(STATS_PATH, stats)

    التقرير = {"generated_at": now_iso(), "run_number": run_number, "domains": front_domains, "top_links": [{"link": it["config"], "domain": link_domain(it["config"]), "verdict": it.get("verdict", ""), "peak_mbps": it.get("peak_mbps", 0), "tail_mbps": it.get("tail_mbps", 0), "ping": it.get("ping", 0), "charging_axis": front_domains.get(link_domain(it["config"]), {}).get("charging_axis")} for it in top], "stats": {"raw_links": len(raw_links), "candidates": total_candidates, "xray_pass": xray_pass, "sustained_pass": len(tested)}}
    باستخدام الدالة `with open(os.path.join(SUB_DIR, "report.json"), "w") as f: json.dump(report, f, indent=2, ensure_ascii=False)`
    save_json(FRONT_DOMAINS_PATH, front_domains)

    lines = []
    for d, e in front_domains.items():
        al = e.get("deprecation_alert")
        if al:lines.append(f"⚠️ تنبيه: {d} طويل الذيل من {al['from_mbps']}Mbps إلى {al['to_mbps']}Mbps.")
    إذا كانت الأسطر: lines.append("")

    max_tail = max([item.get("tail_mbps", 0) for item in top]) if top else 0
    إذا كانت قيمة max_tail أقل من 10.0:
        lines.append(f"⚠️ <b>تنبيه:</b> أفضل سيرفر حاليا سرعةته {max_tail}Mbps فقط. المصدر العام لديها حاليا.\n")

    lines.append(f"✔ <b>أسرع {len(top)} روابط ({mode_title}):</b>")
    lines.append(f"📊 مرشحين: <b>{total_candidates</b> | الأشعة السينية: <b>{xray_pass}</b> | مقبول: <b>{len(tested)}</b> | إجمالي الروابط: <b>{len(links_out)}</b> ({int(time.time() - RUN_START)}ث)\n")
    للعنصر الموجود في الأعلى:
        base = item["config"].split("#")[0]; v = item.get("verdict", "?")
        flag = "⚠️" if item.get("suspicious") else ("✅" if v in ("stable", "unlimited") else "🔸")
        tag = f"{CUSTOM_REMARK}_{top.index(item) + 1}"
        lines.append(f"{flag} <code>{base}#{tag}</code>")

    lines.append("\n📊 <b>حمل البوابات:</b>")
    for d, b in sorted(domain_results.items(), key=lambda x: -x[1]["tail"]):
        أسوأ = max(b["verdicts"].keys(), key=lambda v: VERDICT_RANK.get(v, 9)) إذا كان b["verdicts"] وإلا "؟"
        رمز تعبيري = "✅" إذا كان الأسوأ في ("مستقر"، "غير محدود") وإلا ("🔸" إذا كان الأسوأ == "يتعافى" وإلا "⚠️").
        متوسط ​​زمن الاستجابة = int(sum(b.get("pings", [])) / len(b["pings"])) إذا كان b.get("pings") موجودًا، وإلا 0
        lines.append(f"• {d} — {b['alive']}/{b['tested']} {emoji} tail {b['tail']}Mbps ping {avg_ping}ms")

    lines.append("")
    stable_doms = [d for d, e in front_domains.items() if e.get("verdict") in ("stable", "unlimited")]
    إذا كانت stable_doms:
        أفضل = الحد الأقصى (النطاقات_المستقرة، المفتاح = لامدا د: النطاقات_الأمامية[د].الحصول على("أفضل_ذيل_ميغابت في الثانية", 0))
        lines.append(f"🔄 أفضل بوابة: <b>{best}</b> (أفضل سرعة {front_domains[best].get('best_tail_mbps', 0)}Mbps).")
    
    await send_telegram_arabic("\n".join(lines))

async def main():
    حاول: انتظر تشغيل الماسح الضوئي()
    باستثناء الاستثناء كـ e:
        حاول: في انتظار send_telegram_arabic(f"❌ حدث خطأ:\n<code>{str(e)}</code>")
        باستثناء الاستثناء: تمرير

إذا كان __name__ == "__main__":
    asyncio.run(main())
