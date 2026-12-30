#!/usr/bin/env python3
# oodi_hunter.py — صياد تطبيقات باقة Oodi (زين العراق) — نسخة حقيقية
#
# الفرق عن app_hunter_v3.py القديم:
#   القديم كان يعتبر أي رد HTTP نجاحاً — حتى صفحة خطأ 403 من Cloudflare
#   عندما يكون الـ SNI غير مخدوم أصلاً على حافة Cloudflare. يعني أغلب
#   "النجاحات" كانت وهمية (telegram.org مثلاً ليس خلف Cloudflare).
#   هذه النسخة تتحقق فعلياً من:
#     1) شهادة TLS صالحة باسم دومين التطبيق نفسه (تحقق كامل، لا CERT_NONE)
#     2) أن الدومين يحلّ DNS إلى نطاقات Cloudflare (عبر DoH)
#     3) كود HTTP حقيقي من الأصل، لا أكواد أخطاء Cloudflare (403/421/52x/530)
#     4) تكرار القياس وحساب الوسيط ونسبة النجاح، لا محاولة واحدة
#     5) اختيارياً: اختبار الـ fronting الحقيقي (SNI = التطبيق، Host = الباك-إند)
#
# الاستخدام:
#   python3 oodi_hunter.py                      # فحص كل التطبيقات × كل الأيبيات
#   python3 oodi_hunter.py --apps baly,anghami  # تطبيقات محددة
#   python3 oodi_hunter.py --rounds 5 --json out.json
#   python3 oodi_hunter.py --backend your-worker.example.com --path /ws
#
# ملاحظة مهمة: شغّله على خط Oodi نفسه وبدون VPN. من شبكة أخرى النتائج
# تثبت أن Cloudflare يخدم الدومين، لكنها لا تثبت أن زين لا يحسب البيانات —
# إثبات عدم الاحتساب يكون بمراقبة عدّاد الاستهلاك في تطبيق Oodi قبل/بعد
# تحميل فعلي عبر التوافق الناجح.

import sys as _sys
print("oodi_hunter: بدء التشغيل...", flush=True)

import argparse
import concurrent.futures
import ipaddress
import json
import socket
import ssl
import statistics
import sys
import time
import urllib.request
import functools
print = functools.partial(print, flush=True)

# الأيبيات الذهبية (نظيفة على شبكة زين العراق)
CF_IPS = [
    "104.16.0.1", "108.162.192.1", "188.114.99.86",
    "173.245.59.114", "104.21.91.49", "188.114.98.0",
]

# تطبيقات باقة Oodi — زين العراق
APPS = [
    ("Baly (بلي)", "baly.iq"),
    ("Telegram (تلكرام)", "telegram.org"),
    ("Instagram (انستغرام)", "instagram.com"),
    ("WhatsApp (واتساب)", "whatsapp.net"),
    ("TikTok (تيك توك)", "tiktok.com"),
    ("YouTube (يوتيوب)", "youtube.com"),
    ("Shahid (شاهد)", "shahid.mbc.net"),
    ("OSN+", "osn.com"),
    ("Twitter/X (تويتر)", "twitter.com"),
    ("Snapchat (سناب شات)", "snapchat.com"),
    ("Viber (فايبر)", "viber.com"),
    ("Busuu", "busuu.com"),
    ("Facebook (فيسبوك)", "facebook.com"),
    ("PUBG (بجي)", "pubgmobile.com"),
    ("EA Sports", "ea.com"),
    ("Spotify (سبوتيفاي)", "spotify.com"),
    ("EdX (تعليم)", "edx.org"),
    ("Anghami (انغمي)", "anghami.com"),
    ("Weyyak (ويز)", "weyyak.com"),
]

CF_NETS = [ipaddress.ip_network(n) for n in (
    "104.16.0.0/13", "172.64.0.0/13", "162.158.0.0/15", "188.114.96.0/22",
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "197.234.240.0/22",
    "198.41.128.0/17", "131.0.72.0/22",
)]

# أكواد تعني أن حافة Cloudflare رفضت الـ SNI أو لم تصل للأصل — ليست نجاحاً
CF_ERROR_CODES = {403, 421, 525, 526, 530} | set(range(520, 528))
UA = ("Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/122.0 Mobile Safari/537.36")


def doh_resolve(domain, timeout=5):
    """حلّ DNS عبر DoH حتى لا تخدعنا DNS الشبكة المحلية."""
    try:
        url = f"https://cloudflare-dns.com/dns-query?name={domain}&type=A"
        req = urllib.request.Request(url, headers={"Accept": "application/dns-json"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = json.load(r)
        return [a["data"] for a in data.get("Answer", []) if a.get("type") == 1]
    except Exception:
        try:
            return sorted({i[4][0] for i in socket.getaddrinfo(domain, 443, type=socket.SOCK_STREAM)})
        except Exception:
            return []


def is_cf_ip(ip):
    try:
        addr = ipaddress.ip_address(ip)
        return any(addr in net for net in CF_NETS)
    except ValueError:
        return False


def probe_once(ip, sni, host, path="/", timeout=4, ws_upgrade=False):
    """محاولة واحدة: TCP إلى ip، TLS بـ SNI، ثم طلب HTTP بـ Host.

    يرجع dict فيه ok=True فقط إذا الشهادة صالحة باسم sni والرد HTTP حقيقي
    من الأصل (لا صفحة خطأ Cloudflare)."""
    ctx = ssl.create_default_context()  # تحقق كامل من الشهادة والاسم
    ctx.set_alpn_protocols(["http/1.1"])
    t0 = time.perf_counter()
    try:
        sock = socket.create_connection((ip, 443), timeout=timeout)
    except Exception as e:
        return {"ok": False, "stage": "tcp", "error": type(e).__name__}
    tcp_ms = (time.perf_counter() - t0) * 1000
    try:
        sock.settimeout(timeout)
        ssock = ctx.wrap_socket(sock, server_hostname=sni)
    except ssl.SSLCertVerificationError:
        sock.close()
        return {"ok": False, "stage": "tls_cert", "error": "cert mismatch"}
    except Exception as e:
        sock.close()
        return {"ok": False, "stage": "tls", "error": type(e).__name__}
    tls_ms = (time.perf_counter() - t0) * 1000
    try:
        lines = [
            f"GET {path} HTTP/1.1", f"Host: {host}", f"User-Agent: {UA}",
            "Accept: */*", "Connection: close",
        ]
        if ws_upgrade:
            lines += ["Upgrade: websocket", "Connection: Upgrade",
                      "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
                      "Sec-WebSocket-Version: 13"]
        ssock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
        raw = b""
        while b"\r\n\r\n" not in raw and len(raw) < 16384:
            chunk = ssock.recv(4096)
            if not chunk:
                break
            raw += chunk
    except Exception as e:
        return {"ok": False, "stage": "http", "error": type(e).__name__}
    finally:
        try:
            ssock.close()
        except Exception:
            pass
    head = raw.decode("utf-8", "ignore")
    first = head.splitlines()[0] if head else ""
    parts = first.split()
    if len(parts) < 2 or not parts[0].startswith("HTTP/") or not parts[1].isdigit():
        return {"ok": False, "stage": "http", "error": "no http response"}
    code = int(parts[1])
    headers = {}
    for line in head.splitlines()[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    if code in CF_ERROR_CODES and "cf-ray" in headers:
        return {"ok": False, "stage": "cf_reject", "error": f"http {code}",
                "code": code, "cf_ray": headers.get("cf-ray", "")}
    return {"ok": True, "code": code, "tcp_ms": round(tcp_ms, 1),
            "tls_ms": round(tls_ms, 1), "server": headers.get("server", ""),
            "cf_ray": headers.get("cf-ray", ""), "location": headers.get("location", "")}


def test_combo(ip, app_name, domain, rounds, timeout, backend=None, path="/"):
    tries = [probe_once(ip, domain, domain, timeout=timeout) for _ in range(rounds)]
    good = [t for t in tries if t["ok"]]
    res = {
        "ip": ip, "app": app_name, "domain": domain,
        "success_rate": f"{len(good)}/{rounds}",
        "ok": bool(good),
    }
    if good:
        res["ping_ms"] = round(statistics.median(t["tls_ms"] for t in good), 1)
        res["code"] = good[0]["code"]
        res["server"] = good[0]["server"]
    else:
        stages = {}
        for t in tries:
            stages[t["stage"]] = stages.get(t["stage"], 0) + 1
        res["fail_stage"] = max(stages, key=stages.get)
        res["fail_error"] = tries[0].get("error", "")
    if backend and good:
        # اختبار fronting حقيقي: SNI = دومين التطبيق، Host = الباك-إند
        f = probe_once(ip, domain, backend, path=path, timeout=timeout, ws_upgrade=True)
        res["fronting_ok"] = bool(f["ok"] and f.get("code") in (101, 200, 400, 426))
        res["fronting_code"] = f.get("code", f.get("error", ""))
    return res


def main():
    ap = argparse.ArgumentParser(description="صياد تطبيقات Oodi — فحص حقيقي IP × SNI")
    ap.add_argument("--apps", help="أسماء جزئية مفصولة بفاصلة، مثال: baly,anghami")
    ap.add_argument("--ips", help="أيبيات مفصولة بفاصلة بدل الافتراضية")
    ap.add_argument("--rounds", type=int, default=3, help="محاولات لكل توافق (افتراضي 3)")
    ap.add_argument("--timeout", type=float, default=4)
    ap.add_argument("--workers", type=int, default=20)
    ap.add_argument("--backend", help="دومين الباك-إند لاختبار fronting (SNI=التطبيق، Host=الباك-إند)")
    ap.add_argument("--path", default="/", help="مسار الباك-إند مع --backend")
    ap.add_argument("--json", help="حفظ النتائج JSON في هذا الملف")
    args = ap.parse_args()

    apps = APPS
    if args.apps:
        wanted = [w.strip().lower() for w in args.apps.split(",") if w.strip()]
        apps = [a for a in APPS if any(w in a[0].lower() or w in a[1] for w in wanted)]
    ips = [i.strip() for i in args.ips.split(",")] if args.ips else CF_IPS

    print("=" * 72)
    print(f" 🚀 صياد Oodi الحقيقي ({len(apps)} تطبيق × {len(ips)} IP × {args.rounds} محاولات)")
    print("=" * 72)

    # أي التطبيقات خلف Cloudflare أصلاً؟ بدون هذا الـ SNI لن يُخدم على الحافة
    print("\n🔍 فحص DNS (DoH): أي دومين خلف Cloudflare؟")
    cf_fronted = {}
    for name, domain in apps:
        resolved = doh_resolve(domain)
        behind = any(is_cf_ip(ip) for ip in resolved)
        cf_fronted[domain] = behind
        mark = "☁️ خلف Cloudflare" if behind else "✖ ليس خلف Cloudflare"
        print(f"  {name:<22} {domain:<20} {mark}  {resolved[:2]}")

    print("\n⏳ فحص التوافقات (شهادة صالحة + رد أصل حقيقي)...\n")
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = [ex.submit(test_combo, ip, name, domain, args.rounds,
                          args.timeout, args.backend, args.path)
                for ip in ips for name, domain in apps]
        for fut in concurrent.futures.as_completed(futs):
            r = fut.result()
            r["cf_fronted"] = cf_fronted.get(r["domain"], False)
            results.append(r)
            if r["ok"]:
                extra = ""
                if args.backend:
                    extra = f" | fronting: {'✅' if r.get('fronting_ok') else '✖'} ({r.get('fronting_code')})"
                print(f" ✅ {r['app']:<22} | {r['ip']:<15} | {r['ping_ms']:>6}ms | "
                      f"HTTP {r['code']} | نجاح {r['success_rate']}{extra}")

    good = sorted([r for r in results if r["ok"]], key=lambda r: r["ping_ms"])
    print("\n" + "=" * 72)
    print(f" 🏆 توافقات حقيقية: {len(good)} من {len(results)}")
    print("=" * 72)
    if not good:
        print("❌ لا توافق حقيقي. الأسباب الغالبة:")
        stages = {}
        for r in results:
            stages[r.get("fail_stage", "?")] = stages.get(r.get("fail_stage", "?"), 0) + 1
        for stage, n in sorted(stages.items(), key=lambda kv: -kv[1]):
            print(f"   {stage}: {n}")
        print("   (tls_cert/cf_reject = الدومين غير مخدوم على Cloudflare بهذا الـ SNI)")
    for i, r in enumerate(good[:20], 1):
        print(f" {i:>2}. {r['app']:<22} | IP: {r['ip']:<15} | SNI/Host: {r['domain']:<20} "
              f"| بينج: {r['ping_ms']}ms | نجاح {r['success_rate']}")

    if good:
        print("\n📋 مقطع جاهز للصق في scanner.py:")
        print("BASE_TARGETS = [")
        seen = []
        for r in good:
            if r["domain"] not in seen:
                seen.append(r["domain"])
        for i in range(0, len(seen), 4):
            print("    " + ", ".join(f'"{d}"' for d in seen[i:i + 4]) + ",")
        print("]\nOODI_CLEAN_IPS_DEFAULT = [")
        seen_ips = []
        for r in good:
            if r["ip"] not in seen_ips:
                seen_ips.append(r["ip"])
        for i, ip in enumerate(seen_ips, 1):
            print(f'    ("IP{i}", "{ip}"),')
        print("]")

    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(results, f, ensure_ascii=False, indent=2)
        print(f"\n💾 حُفظت النتائج في {args.json}")
    return 0 if good else 1


try:
    _code = main()
except Exception:
    import traceback
    traceback.print_exc()
    _code = 1
print("\n[انتهى الفحص]")
try:
    if sys.stdin.isatty():
        input("اضغط Enter للإغلاق...")
except Exception:
    pass
sys.exit(_code)
