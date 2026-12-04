# Python 3.11 | GitHub Actions ubuntu-latest / Northflank container
import os
import json
import time
import base64
import asyncio
import argparse
import aiohttp
from typing import Dict, Optional

# ── config ──────────────────────────────────────────────────
WALL_BUDGET = 480          # سقف ميزانية الفحص بالثواني
MAX_PARALLEL = 4           # توازي العينات
SAMPLES = 6                # عدد العينات لكل رابط
SAMPLE_GAP = 5             # ثانية بين العينة والعينة

# متغيرات البيئة — تُقرأ مرة وحدة عند البدء (هنا كان الـ NameError)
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


def budget_left() -> float:
    return WALL_BUDGET - (time.time() - RUN_START)


async def fetch_sample(session, front: str, sni: str, kind: str) -> Optional[float]:
    """عينة وحدة: تنزيل الجسم وقياس MB/s. kind=ip يعني اتصال مباشر بالـ IP مع SNI=الدومين"""
    t0 = time.time()
    try:
        if kind == "ip":
            kwargs = {"server_hostname": sni, "headers": {"Host": sni}}
        else:
            kwargs = {}
        url = f"https://{front}/"
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=6), **kwargs) as resp:
            if resp.status >= 400:
                return None
            data = await resp.read()
            dt = max(time.time() - t0, 0.001)
            return len(data) / dt / (1024 * 1024)
    except Exception:
        return None


async def sustained_test(session, sem, front: str, sni: str, kind: str) -> Dict:
    """فحص مستدام: عينات متباعدة وحكم على الثبات"""
    samples = []
    for _ in range(SAMPLES):
        if budget_left() < 10:
            break
        async with sem:
            samples.append(await fetch_sample(session, front, sni, kind))
        await asyncio.sleep(SAMPLE_GAP)
    ok = [m for m in samples if m is not None and m > 0.01]
    n = len(samples) or 1
    ratio = len(ok) / n
    mbps = sum(ok) / len(ok) if ok else 0.0
    if ratio == 0.0:
        verdict = "cut_early"
    elif ratio < 1.0:
        verdict = "cut_slow"
    else:
        drop = (ok[0] - ok[-1]) / ok[0] if ok[0] > 0 else 1.0
        verdict = "stable" if drop < 0.25 else "cut_slow"
    return {
        "verdict": verdict,
        "mbps": round(mbps, 2),
        "ok": verdict == "stable",
        "samples": n,
        "hits": len(ok),
    }


def build_combos(domains) -> list:
    """لكل دومين: kontrol مباشر + أربعة fronts بالـ IPs"""
    combos = [{"domain": d, "front": d, "sni": d, "kind": "domain", "key": f"{d}@direct"} for d in domains]
    for d in domains:
        for ip in SEED_IPS:
            combos.append({"domain": d, "front": ip, "sni": d, "kind": "ip", "key": f"{d}@{ip}"})
    return combos


async def run_scan(domains) -> Dict[str, Dict]:
    sem = asyncio.Semaphore(MAX_PARALLEL)
    combos = build_combos(domains)
    results: Dict[str, Dict] = {}
    async with aiohttp.ClientSession() as session:
        pending = [(c, asyncio.ensure_future(sustained_test(session, sem, c["front"], c["sni"], c["kind"]))) for c in combos]
        for c, task in pending:
            r = await task
            r["domain"] = c["domain"]
            r["front"] = c["front"]
            results[c["key"]] = r
    return results


def aggregate_per_domain(results: Dict[str, Dict]) -> Dict[str, Dict]:
    """أفضل front لكل دومين: شغال يغلب مو شغال، والأسرع يغلب الأبطأ"""
    out: Dict[str, Dict] = {}
    for key, r in results.items():
        if key.endswith("@direct"):
            continue
        d = r["domain"]
        cur = out.get(d)
        if cur is None or (r["ok"] and not cur["ok"]) or (r["ok"] == cur["ok"] and r["mbps"] > cur["mbps"]):
            out[d] = r
    return out


def load_front_domains() -> Dict:
    path = "front_domains.json"
    data = {}
    if os.path.exists(path):
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
        except Exception:
            data = {}
    for d in SEED_DOMAINS:
        if d not in data:
            data[d] = {
                "first_seen": "", "verdict": "unknown",
                "success_streak": 0, "fail_streak": 0,
                "cut_early_streak": 0, "cut_slow_streak": 0,
            }
    return data


def update_domain_state(domain: str, verdict: str, data: Dict):
    st = data.setdefault(domain, {
        "first_seen": "", "verdict": "unknown",
        "success_streak": 0, "fail_streak": 0,
        "cut_early_streak": 0, "cut_slow_streak": 0,
    })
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


VERDICT_AR = {
    "stable": "مستقر",
    "cut_early": "قطع مبكر",
    "cut_slow": "تدهور بطيء",
    "unlimited": "بلا حد",
    "dead": "ميت",
    "recovering": "يتعافى",
    "unknown": "غير محدد",
}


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
    lines.append(f"fronts shaghala: {len(ok_fronts)}/{len(SEED_IPS)}" + (f" ({', '.join(ok_fronts)})" if ok_fronts else ""))
    return "\n".join(lines)


def write_subs(results: Dict[str, Dict]):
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
    with open("sub/report.json", "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)


def write_stats(mode: str, domain_results: Dict[str, Dict], run_seconds: float):
    stats = {"runs": []}
    if os.path.exists("stats.json"):
        try:
            with open("stats.json", encoding="utf-8") as f:
                stats = json.load(f)
        except Exception:
            stats = {"runs": []}
    stats.setdefault("runs", []).append({
        "ts": int(time.time()),
        "mode": mode,
        "seconds": round(run_seconds, 1),
        "domains": {d: r["verdict"] for d, r in domain_results.items()},
    })
    stats["runs"] = stats["runs"][-50:]
    with open("stats.json", "w", encoding="utf-8") as f:
        json.dump(stats, f, indent=2, ensure_ascii=False)


async def send_telegram(text: str):
    if not (BOT_TOKEN and ADMIN_ID):
        return
    url = f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage"
    payload = {"chat_id": ADMIN_ID, "text": text}
    try:
        async with aiohttp.ClientSession() as session:
            async with session.post(url, json=payload, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                if resp.status != 200:
                    print(f"[tg] send failed: {resp.status}")
    except Exception as e:
        print(f"[tg] send error: {e}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", default="seed_only")
    ap.add_argument("--domain", default=None)
    args = ap.parse_args()
    RUN_START = time.time()

    domains = [args.domain] if args.domain else list(SEED_DOMAINS)
    results = asyncio.run(run_scan(domains))
    domain_results = aggregate_per_domain(results)

    data = load_front_domains()
    for d, r in domain_results.items():
        update_domain_state(d, r["verdict"], data)
    with open("front_domains.json", "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)

    write_subs(results)
    run_seconds = time.time() - RUN_START
    write_stats(args.mode, domain_results, run_seconds)

    msg = build_report_message(domain_results, results, run_seconds)
    print(msg)
    asyncio.run(send_telegram(msg))
