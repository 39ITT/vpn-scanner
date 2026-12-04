# Python 3.11 | GitHub Actions ubuntu-latest / Northflank container
# Oodi Scanner v2 — seed-only fronting scanner
import os
import sys
import json
import time
import base64
import asyncio
import argparse
import traceback
from typing import Dict, Optional

import aiohttp

# ── config ───────────────────────────────────────────────────
WALL_BUDGET = 480
MAX_PARALLEL = 4
CHUNK_SIZE = 32
SAMPLES = 6
SAMPLE_GAP = 5
SCAN_MODE = os.environ.get("SCAN_MODE", "seed_only")

VPN_UUID  = os.environ.get("VPN_UUID", "d342d11e-d424-4583-b36e-524ab1f0af2f")
BOT_TOKEN = os.environ.get("BOT_TOKEN", "")
ADMIN_ID  = os.environ.get("ADMIN_ID", "")
GH_TOKEN  = os.environ.get("GH_TOKEN", "")

SEED_DOMAINS = [
    "twitter.com",
    "tiktok.edns.space",
    "adjust-api.food.baly.iq",
]

SEED_IPS = [
    "188.114.98.0",
    "104.21.91.49",
    "104.18.27.180",
    "104.26.1.111",
]

RUN_START = 0.0

DEFAULT_STATE = {
    "first_seen": "",
    "verdict": "unknown",
    "success_streak": 0,
    "fail_streak": 0,
    "cut_early_streak": 0,
    "cut_slow_streak": 0,
}

VERDICT_AR = {
    "stable": "مستقر",
    "cut_early": "قطع مبكر",
    "cut_slow": "تدهور بطيء",
    "cf_reject": "CF رفض المضيف",
    "unlimited": "بلا حد",
    "dead": "ميت",
    "recovering": "يتعافى",
    "unknown": "غير محدد",
}

MENU_KEYBOARD = {"inline_keyboard": [
    [{"text": "twitter.com", "callback_data": "scan_twitter"}],
    [{"text": "tiktok.edns.space", "callback_data": "scan_tiktok"}],
    [{"text": "baly.iq", "callback_data": "scan_baly"}],
    [{"text": "GH Clean IPs", "callback_data": "gh_clean_ips"}, {"text": "GH Domains", "callback_data": "gh_domains"}],
    [{"text": "NF IPs", "callback_data": "nf_ips"}, {"text": "NF Domains", "callback_data": "nf_domains"}],
    [{"text": "Check Status", "callback_data": "check_status"}],
]}


def budget_left() -> float:
    return WALL_BUDGET - (time.time() - RUN_START)


def save_json(path: str, obj):
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False)


def load_json(path: str, fallback):
    if not os.path.exists(path):
        return fallback
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return fallback


# ── state ───────────────────────────────────────────────────
def normalize_state(st) -> Dict:
    if not isinstance(st, dict):
        st = {}
    for k, v in DEFAULT_STATE.items():
        st.setdefault(k, v)
    for k in ("success_streak", "fail_streak", "cut_early_streak", "cut_slow_streak"):
        try:
            st[k] = int(st[k])
        except (TypeError, ValueError):
            st[k] = 0
    if not isinstance(st.get("verdict"), str):
        st["verdict"] = "unknown"
    if not isinstance(st.get("first_seen"), str):
        st["first_seen"] = ""
    return st


def load_front_domains() -> Dict:
    data = load_json("front_domains.json", {})
    if not isinstance(data, dict):
        data = {}
    for d in list(data.keys()):
        data[d] = normalize_state(data[d])
    for d in SEED_DOMAINS:
        data.setdefault(d, dict(DEFAULT_STATE))
    return data


def update_domain_state(domain: str, verdict: str, data: Dict):
    st = normalize_state(data.get(domain))
    data[domain] = st
    if not st["first_seen"]:
        st["first_seen"] = time.strftime("%Y-%m-%d")
    if verdict in ("stable", "unlimited"):
        st["success_streak"] += 1
        st["fail_streak"] = 0
        st["cut_early_streak"] = 0
        st["cut_slow_streak"] = 0
    else:
        st["fail_streak"] += 1
        st["success_streak"] = 0
        if verdict == "cut_early":
            st["cut_early_streak"] += 1
            st["cut_slow_streak"] = 0
        elif verdict == "cut_slow":
            st["cut_slow_streak"] += 1
            st["cut_early_streak"] = 0
    if st["cut_slow_streak"] >= 5:
        st["verdict"] = "dead"
    elif st["verdict"] == "dead" and 1 <= st["success_streak"] <= 2:
        st["verdict"] = "recovering"
    elif st["success_streak"] >= 3:
        st["verdict"] = "stable"
    else:
        st["verdict"] = verdict


# ── measurement ─────────────────────────────────────────────
async def fetch_sample(session, front: str, sni: str, kind: str) -> Dict:
    """عينة وحدة. kind=ip: اتصال بالـ IP مع SNI=دومين الشحن وTLS متساهل
    (شهادة CF ما راح تطابق دومين الشحن — هذا متوقع مو فشل)"""
    t0 = time.time()
    try:
        if kind == "ip":
            kwargs = {"server_hostname": sni, "headers": {"Host": sni}, "ssl": False}
        else:
            kwargs = {}
        async with session.get(f"https://{front}/", timeout=aiohttp.ClientTimeout(total=6), **kwargs) as resp:
            data = await resp.read()
            dt = max(time.time() - t0, 0.001)
            return {"tls": True, "status": resp.status, "mbps": len(data) / dt / (1024 * 1024)}
    except Exception:
        return {"tls": False, "status": 0, "mbps": 0.0}


async def _sustained(session, sem, front: str, sni: str, kind: str, samples: int = SAMPLES) -> Dict:
    got = []
    for _ in range(samples):
        if budget_left() < 10:
            break
        async with sem:
            got.append(await fetch_sample(session, front, sni, kind))
        await asyncio.sleep(SAMPLE_GAP)
    tls_ok = [g for g in got if g["tls"]]
    http_ok = [g for g in tls_ok if g["status"] < 400]
    n = len(got) or 1
    if not tls_ok:
        verdict = "cut_early"
    elif len(tls_ok) < n:
        verdict = "cut_slow"
    elif not http_ok:
        verdict = "cf_reject"
    elif len(http_ok) < n:
        verdict = "cut_slow"
    else:
        drop = (http_ok[0]["mbps"] - http_ok[-1]["mbps"]) / http_ok[0]["mbps"] if http_ok[0]["mbps"] > 0 else 0.0
        verdict = "stable" if drop < 0.25 else "cut_slow"
    mbps = sum(g["mbps"] for g in http_ok) / len(http_ok) if http_ok else 0.0
    return {
        "verdict": verdict,
        "mbps": round(mbps, 2),
        "ok": verdict == "stable",
        "samples": n,
        "hits": len(tls_ok),
        "http_hits": len(http_ok),
    }


async def sustained_test(session_or_url, sem_or_duration=None, front=None, sni=None, kind="ip", samples=SAMPLES):
    if isinstance(session_or_url, str):
        url = session_or_url
        duration = float(sem_or_duration or 60)
        host = url.split("://", 1)[-1].split("/", 1)[0]
        async with aiohttp.ClientSession() as s:
            return await _sustained(s, asyncio.Semaphore(1), host, host, "domain",
                                    samples=max(2, int(duration // 5)))
    return await _sustained(session_or_url, sem_or_duration, front, sni, kind, samples)


def build_combos(domains) -> list:
    combos = [{"domain": d, "front": d, "sni": d, "kind": "domain", "key": f"{d}@direct"} for d in domains]
    for d in domains:
        for ip in SEED_IPS:
            combos.append({"domain": d, "front": ip, "sni": d, "kind": "ip", "key": f"{d}@{ip}"})
    return combos


async def run_scan(domains) -> Dict[str, Dict]:
    sem = asyncio.Semaphore(MAX_PARALLEL)
    results: Dict[str, Dict] = {}
    async with aiohttp.ClientSession() as session:
        pending = [
            (c, asyncio.create_task(_sustained(session, sem, c["front"], c["sni"], c["kind"])))
            for c in build_combos(domains)
        ]
        for c, task in pending:
            r = await task
            r["domain"] = c["domain"]
            r["front"] = c["front"]
            results[c["key"]] = r
            print(f"[scan] {c['key']} -> {r['verdict']} {r['mbps']} MB/s (tls {r['hits']}/{r['samples']}, http {r['http_hits']})")
    return results


def aggregate_per_domain(results: Dict[str, Dict]) -> Dict[str, Dict]:
    out: Dict[str, Dict] = {}
    for key, r in results.items():
        if key.endswith("@direct"):
            continue
        d = r["domain"]
        cur = out.get(d)
        if cur is None or (r["ok"] and not cur["ok"]) or (r["ok"] == cur["ok"] and r["mbps"] > cur["mbps"]):
            out[d] = r
    return out


# ── compat surface ──────────────────────────────────────────
async def discover_fronts():
    return list(SEED_DOMAINS)


def pick_domain_verdict(results: Dict[str, Dict]) -> Dict[str, str]:
    return {d: r["verdict"] for d, r in aggregate_per_domain(results).items()}


def detect_charging_axis(domain: str) -> str:
    return "canonical"


def build_front_candidate(link: str, front_address: str, charging_axis=None) -> str:
    rest = link.split("://", 1)[-1]
    path = "/" + rest.split("/", 1)[1] if "/" in rest else "/"
    return f"https://{front_address}{path}"


# ── outputs ─────────────────────────────────────────────────
def write_subs(results: Dict[str, Dict], domain_results: Dict[str, Dict]):
    links = []
    for key, r in results.items():
        if not r["ok"] or key.endswith("@direct"):
            continue
        d, front = r["domain"], r["front"]
        links.append(f"vless://{VPN_UUID}@{front}:443?security=tls&sni={d}&host={d}&type=ws&path=/#{d}-{front}")
    os.makedirs("sub", exist_ok=True)
    with open("sub/plain.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(links) + ("\n" if links else ""))
    with open("sub/base64.txt", "w", encoding="utf-8") as f:
        f.write(base64.b64encode("\n".join(links).encode()).decode())
    save_json("sub/report.json", {"raw": results, "domains": domain_results})


def write_stats(mode: str, domain_results: Dict[str, Dict], run_seconds: float):
    stats = load_json("stats.json", {"runs": []})
    if not isinstance(stats, dict):
        stats = {"runs": []}
    stats.setdefault("runs", []).append({
        "ts": int(time.time()),
        "mode": mode,
        "seconds": round(run_seconds, 1),
        "domains": {d: r["verdict"] for d, r in domain_results.items()},
    })
    stats["runs"] = stats["runs"][-50:]
    save_json("stats.json", stats)


def build_report_message(domain_results: Dict[str, Dict], results: Dict[str, Dict], run_seconds: float) -> str:
    lines = [f"Oodi Scan — {run_seconds:.0f}s", ""]
    for d, r in sorted(domain_results.items(), key=lambda kv: kv[1]["mbps"], reverse=True):
        speed = f"{r['mbps']:.1f} MB/s" if r["mbps"] > 0 else "—"
        lines.append(f"- {d} : {VERDICT_AR.get(r['verdict'], r['verdict'])} : {speed} : front={r['front']}")
    lines.append("")
    ctrl = [f"{k.rsplit('@', 1)[0]}={r['mbps']:.1f}" for k, r in results.items() if k.endswith("@direct") and r["mbps"] > 0]
    if ctrl:
        lines.append("kontrol direct: " + ", ".join(ctrl))
    ok_fronts = sorted({r["front"] for r in results.values() if r["ok"] and r["front"] != r["domain"]})
    rej = sum(1 for r in results.values() if r["verdict"] == "cf_reject")
    lines.append(f"fronts shaghala: {len(ok_fronts)}/{len(SEED_IPS)}" + (f" ({', '.join(ok_fronts)})" if ok_fronts else ""))
    if rej:
        lines.append(f"CF رفض المضيف: {rej} مسار — هذا رفض Cloudflare مو قطع أودي.")
    lines.append("الحكم النهائي على الزيرو-ريتينج من شريحة أودي: رصيد قبل / بعد ~200MB.")
    return "\n".join(lines)


async def send_telegram(text: str, keyboard=MENU_KEYBOARD):
    if not (BOT_TOKEN and ADMIN_ID):
        return
    url = f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage"
    payload = {"chat_id": ADMIN_ID, "text": text}
    if keyboard:
        payload["reply_markup"] = keyboard
    try:
        async with aiohttp.ClientSession() as session:
            async with session.post(url, json=payload, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                if resp.status != 200:
                    print(f"[tg] send failed: {resp.status}")
    except Exception as e:
        print(f"[tg] send error: {e}")


# ── main ────────────────────────────────────────────────────
async def main(mode=None, domain=None) -> Dict:
    global RUN_START
    RUN_START = time.time()
    mode = mode or SCAN_MODE
    domains = [domain] if domain else list(SEED_DOMAINS)
    results: Dict[str, Dict] = {}
    try:
        results = await run_scan(domains)
        domain_results = aggregate_per_domain(results)

        data = load_front_domains()
        for d, r in domain_results.items():
            update_domain_state(d, r["verdict"], data)
        save_json("front_domains.json", data)

        write_subs(results, domain_results)
        secs = time.time() - RUN_START
        write_stats(mode, domain_results, secs)

        msg = build_report_message(domain_results, results, secs)
        print(msg)
        await send_telegram(msg)
        return {"ok": True, "raw": results, "domains": domain_results, "seconds": secs}
    except Exception as e:
        traceback.print_exc()
        secs = time.time() - RUN_START
        if results:
            try:
                dr = aggregate_per_domain(results)
                data = load_front_domains()
                for d, r in dr.items():
                    update_domain_state(d, r["verdict"], data)
                save_json("front_domains.json", data)
                write_subs(results, dr)
                write_stats(mode, dr, secs)
            except Exception:
                traceback.print_exc()
        await send_telegram(f"Oodi scan failed after {secs:.0f}s: {type(e).__name__}: {e}")
        return {"ok": False, "error": f"{type(e).__name__}: {e}", "seconds": secs}


async def run_full_scan(mode=None):
    return await main(mode=mode or SCAN_MODE)


async def scan_single_domain(domain: str):
    return await main(mode="single", domain=domain)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", default=SCAN_MODE)
    ap.add_argument("--domain", default=None)
    args = ap.parse_args()
    out = asyncio.run(main(mode=args.mode, domain=args.domain))
    sys.exit(0)
