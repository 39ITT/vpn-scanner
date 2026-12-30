#!/usr/bin/env python3
# oodi_hunter_pydroid.py - Oodi (Zain Iraq) real IP x SNI checker
# ASCII-only version for Pydroid 3 (Arabic comments break its editor indent).
# Run it on the Oodi line itself, without VPN.
print("oodi_hunter: starting...", flush=True)

import concurrent.futures
import ipaddress
import json
import socket
import ssl
import statistics
import time
import urllib.request

CF_IPS = [
    "104.16.0.1", "108.162.192.1", "188.114.99.86",
    "173.245.59.114", "104.21.91.49", "188.114.98.0",
]

APPS = [
    ("Baly", "baly.iq"),
    ("Telegram", "telegram.org"),
    ("Instagram", "instagram.com"),
    ("WhatsApp", "whatsapp.net"),
    ("TikTok", "tiktok.com"),
    ("YouTube", "youtube.com"),
    ("Shahid", "shahid.mbc.net"),
    ("OSN+", "osn.com"),
    ("Twitter/X", "twitter.com"),
    ("Snapchat", "snapchat.com"),
    ("Viber", "viber.com"),
    ("Busuu", "busuu.com"),
    ("Facebook", "facebook.com"),
    ("PUBG", "pubgmobile.com"),
    ("EA Sports", "ea.com"),
    ("Spotify", "spotify.com"),
    ("EdX", "edx.org"),
    ("Anghami", "anghami.com"),
    ("Weyyak", "weyyak.com"),
]

CF_NETS = [ipaddress.ip_network(n) for n in (
    "104.16.0.0/13", "172.64.0.0/13", "162.158.0.0/15", "188.114.96.0/22",
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "131.0.72.0/22",
)]

CF_ERROR_CODES = {403, 421, 525, 526, 530} | set(range(520, 528))
ROUNDS = 3
TIMEOUT = 4
UA = ("Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/122.0 Mobile Safari/537.36")


def doh_resolve(domain):
    try:
        url = "https://cloudflare-dns.com/dns-query?name=" + domain + "&type=A"
        req = urllib.request.Request(url, headers={"Accept": "application/dns-json"})
        with urllib.request.urlopen(req, timeout=5) as r:
            data = json.load(r)
        return [a["data"] for a in data.get("Answer", []) if a.get("type") == 1]
    except Exception:
        try:
            infos = socket.getaddrinfo(domain, 443, type=socket.SOCK_STREAM)
            return sorted({i[4][0] for i in infos})
        except Exception:
            return []


def is_cf_ip(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in CF_NETS)


def probe_once(ip, domain):
    ctx = ssl.create_default_context()
    ctx.set_alpn_protocols(["http/1.1"])
    t0 = time.perf_counter()
    try:
        sock = socket.create_connection((ip, 443), timeout=TIMEOUT)
    except Exception as e:
        return {"ok": False, "stage": "tcp", "error": type(e).__name__}
    try:
        sock.settimeout(TIMEOUT)
        ssock = ctx.wrap_socket(sock, server_hostname=domain)
    except ssl.SSLCertVerificationError:
        sock.close()
        return {"ok": False, "stage": "tls_cert", "error": "cert mismatch"}
    except Exception as e:
        sock.close()
        return {"ok": False, "stage": "tls", "error": type(e).__name__}
    tls_ms = (time.perf_counter() - t0) * 1000
    try:
        req = ("GET / HTTP/1.1\r\nHost: " + domain + "\r\nUser-Agent: " + UA +
               "\r\nAccept: */*\r\nConnection: close\r\n\r\n")
        ssock.sendall(req.encode())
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
        return {"ok": False, "stage": "cf_reject", "error": "http " + str(code)}
    return {"ok": True, "code": code, "tls_ms": round(tls_ms, 1),
            "server": headers.get("server", "")}


def test_combo(ip, name, domain):
    tries = [probe_once(ip, domain) for _ in range(ROUNDS)]
    good = [t for t in tries if t["ok"]]
    res = {"ip": ip, "app": name, "domain": domain, "ok": bool(good),
           "rate": str(len(good)) + "/" + str(ROUNDS)}
    if good:
        res["ping"] = round(statistics.median(t["tls_ms"] for t in good), 1)
        res["code"] = good[0]["code"]
    else:
        stages = {}
        for t in tries:
            stages[t["stage"]] = stages.get(t["stage"], 0) + 1
        res["stage"] = max(stages, key=stages.get)
        res["error"] = tries[0].get("error", "")
    return res


def main():
    print("=" * 64, flush=True)
    print(" Oodi hunter (%d apps x %d IPs x %d rounds)" % (len(APPS), len(CF_IPS), ROUNDS), flush=True)
    print("=" * 64, flush=True)
    print("\nDNS check (DoH): which domains are behind Cloudflare?", flush=True)
    for name, domain in APPS:
        resolved = doh_resolve(domain)
        behind = any(is_cf_ip(ip) for ip in resolved)
        mark = "CF  " if behind else "----"
        print("  %-12s %-20s %s %s" % (name, domain, mark, resolved[:2]), flush=True)
    print("\nTesting combos (valid cert + real origin reply)...\n", flush=True)
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
        futs = [ex.submit(test_combo, ip, name, domain)
                for ip in CF_IPS for name, domain in APPS]
        for fut in concurrent.futures.as_completed(futs):
            r = fut.result()
            results.append(r)
            if r["ok"]:
                print(" OK  %-12s | %-15s | %6sms | HTTP %s | %s" %
                      (r["app"], r["ip"], r["ping"], r["code"], r["rate"]), flush=True)
    good = sorted([r for r in results if r["ok"]], key=lambda r: r["ping"])
    print("\n" + "=" * 64, flush=True)
    print(" Real combos: %d of %d" % (len(good), len(results)), flush=True)
    print("=" * 64, flush=True)
    if not good:
        stages = {}
        for r in results:
            stages[r.get("stage", "?")] = stages.get(r.get("stage", "?"), 0) + 1
        for stage, n in sorted(stages.items(), key=lambda kv: -kv[1]):
            print("   %s: %d" % (stage, n), flush=True)
        print("   tls_cert/cf_reject = domain not served by Cloudflare with this SNI", flush=True)
    for i, r in enumerate(good[:20], 1):
        print(" %2d. %-12s | IP: %-15s | SNI: %-20s | %sms | %s" %
              (i, r["app"], r["ip"], r["domain"], r["ping"], r["rate"]), flush=True)
    print("\nDone. Screenshot this result and send it.", flush=True)


try:
    main()
except Exception:
    import traceback
    traceback.print_exc()
try:
    input("Press Enter to close...")
except Exception:
    pass
