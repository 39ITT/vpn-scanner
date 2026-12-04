#!/usr/bin/env python3
"""Oodi Scanner v2 — Cloudflare Fronting + Zero-Rating Detection"""

import os
import sys
import json
import time
import asyncio
import argparse
import aiohttp
from pathlib import Path
from typing import Dict, List, Optional

# ===== CONSTANTS =====
SEED_DOMAINS = [
    "twitter.com",
    "tiktok.edns.space",
    "adjust-api.food.baly.iq"
]
SEED_IPS = [
    "188.114.98.0",
    "104.21.91.49",
    "104.18.27.180",
    "104.26.1.111"
]

WALL_BUDGET = 480  # seconds max runtime
RUN_START = time.time()
MAX_PARALLEL = 4 * os.cpu_count() if os.cpu_count() else 16
CHUNK_SIZE = 8 * os.cpu_count() if os.cpu_count() else 32

# ===== TELEGRAM =====
BOT_TOKEN = os.environ.get("BOT_TOKEN")
ADMIN_ID = os.environ.get("ADMIN_ID")

async def send_telegram(msg: str):
    """يرسل رسالة للتليجرام — يتجاهل الفشل بصمت"""
    if not BOT_TOKEN or not ADMIN_ID:
        print(f"[tg] skipped (no token): {msg[:100]}")
        return
    url = f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage"
    data = {
        "chat_id": ADMIN_ID,
        "text": msg,
        "parse_mode": "Markdown",
        "disable_web_page_preview": True
    }
    try:
        async with aiohttp.ClientSession() as session:
            async with session.post(url, json=data, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                if resp.status == 200:
                    print("[tg] ✓ sent")
                else:
                    print(f"[tg] ✗ failed: {resp.status}")
    except Exception as e:
        print(f"[tg] ✗ error: {e}")

# ===== DOMAIN STATE MANAGEMENT =====
def load_front_domains() -> Dict:
    """يقرأ front_domains.json — يضيف seed domains الناقصة"""
    path = Path("front_domains.json")
    data = {}
    if path.exists():
        with open(path) as f:
            data = json.load(f)
    
    # ضيف أي seed domain ناقص
    for domain in SEED_DOMAINS:
        if domain not in data:
            data[domain] = {
                "first_seen": time.strftime("%Y-%m-%d"),
                "verdict": "unknown",
                "success_streak": 0,
                "fail_streak": 0,
                "cut_early_streak": 0,
                "cut_slow_streak": 0
            }
    
    with open(path, "w") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    return data

def update_domain_state(domains: Dict, domain: str, verdict: str):
    """يحدث حالة الدومين — مصدر واحد للانتقالات"""
    if domain not in domains:
        domains[domain] = {
            "first_seen": time.strftime("%Y-%m-%d"),
            "verdict": "unknown",
            "success_streak": 0,
            "fail_streak": 0,
            "cut_early_streak": 0,
            "cut_slow_streak": 0
        }
    
    state = domains[domain]
    
    # Reset streaks based on verdict
    if verdict == "stable":
        state["success_streak"] += 1
        state["fail_streak"] = 0
        state["cut_early_streak"] = 0
        state["cut_slow_streak"] = 0
    elif verdict == "cut_early":
        state["cut_early_streak"] += 1
        state["success_streak"] = 0
    elif verdict == "cut_slow":
        state["cut_slow_streak"] += 1
        state["success_streak"] = 0
    elif verdict in ["unlimited", "unknown"]:
        state["fail_streak"] += 1
        state["success_streak"] = 0
    
    # Strict verdict transitions
    if state["success_streak"] >= 3:
        state["verdict"] = "stable"
    elif state["cut_slow_streak"] >= 5:
        state["verdict"] = "dead"
    elif state["fail_streak"] >= 5:
        state["verdict"] = "dead"
    elif state["verdict"] == "dead" and state["success_streak"] >= 3:
        state["verdict"] = "recovering"
    else:
        state["verdict"] = verdict

# ===== FRONT DOMAIN DISCOVERY =====
async def discover_fronts() -> List[str]:
    """يرجع seed domains فقط — بحث ديناميكي معطّل"""
    print(f"[discover] returning {len(SEED_DOMAINS)} seed domains")
    return SEED_DOMAINS

# ===== SUSTAINED TEST =====
async def sustained_test(domain: str, results: Dict):
    """يفحص دومين واحد — 12 عينة × 5 ثواني"""
    print(f"[test] starting {domain}")
    
    samples = []
    total_bytes = 0
    total_time = 0
    
    url = f"https://{domain}/"
    
    for i in range(12):
        if time.time() - RUN_START > WALL_BUDGET:
            print(f"[test] wall budget exceeded at sample {i}")
            break
        
        start = time.time()
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(url, timeout=aiohttp.ClientTimeout(total=10)) as resp:
                    data = await resp.read()
                    elapsed = time.time() - start
                    bytes_read = len(data)
                    
                    samples.append({
                        "bytes": bytes_read,
                        "time": elapsed,
                        "status": resp.status
                    })
                    
                    total_bytes += bytes_read
                    total_time += elapsed
                    
                    mbps = (bytes_read * 8) / (elapsed * 1_000_000) if elapsed > 0 else 0
                    print(f"[test] sample {i+1}/12: {bytes_read} bytes, {elapsed:.2f}s, {mbps:.1f} Mbps")
                    
                    await asyncio.sleep(1)  # gap between samples
        
        except asyncio.TimeoutError:
            print(f"[test] sample {i+1}/12: timeout")
            samples.append({"bytes": 0, "time": 10, "status": 0})
        except Exception as e:
            print(f"[test] sample {i+1}/12: error — {e}")
            samples.append({"bytes": 0, "time": 10, "status": 0})
    
    # Analyze verdict
    if not samples:
        verdict = "unknown"
        mbps = 0
    else:
        successful = [s for s in samples if s["status"] == 200 and s["bytes"] > 0]
        
        if len(successful) < 3:
            verdict = "cut_early"
            mbps = 0
        else:
            avg_mbps = (total_bytes * 8) / (total_time * 1_000_000) if total_time > 0 else 0
            
            # Check for degradation (cut_slow)
            first_half = successful[:len(successful)//2]
            second_half = successful[len(successful)//2:]
            
            if first_half and second_half:
                first_avg = sum(s["bytes"] for s in first_half) / len(first_half)
                second_avg = sum(s["bytes"] for s in second_half) / len(second_half)
                
                if second_avg < first_avg * 0.5:
                    verdict = "cut_slow"
                else:
                    verdict = "stable"
            else:
                verdict = "stable"
            
            mbps = avg_mbps
    
    results[domain] = {
        "verdict": verdict,
        "mbps": mbps,
        "samples": len(samples),
        "successful": len([s for s in samples if s["status"] == 200]),
        "ok": verdict in ["stable", "unlimited"]
    }
    
    print(f"[test] {domain}: {verdict} @ {mbps:.1f} Mbps")

# ===== REPORT BUILDING =====
def build_report_message(results: Dict, run_seconds: float) -> str:
    """يبني رسالة Telegram بتنسيق واضح"""
    lines = [f"🔍 **Oodi Scan** — {run_seconds:.0f}s"]
    lines.append("")
    
    sorted_results = sorted(results.items(), key=lambda x: x[1].get("mbps", 0), reverse=True)
    
    for domain, r in sorted_results:
        mbps = r.get("mbps", 0)
        verdict = r.get("verdict", "unknown")
        
        verdict_ar = {
            "stable": "✅ مستقر",
            "cut_early": "❌ قطع مبكر",
            "cut_slow": "⚠️ تدهور بطيء",
            "unlimited": "♾️ بلا حد",
            "dead": "💀 ميت",
            "unknown": "❓ غير محدد"
        }.get(verdict, verdict)
        
        speed_str = f"{mbps:.1f} Mbps" if mbps > 0 else "—"
        samples_str = f"{r.get('successful', 0)}/{r.get('samples', 0)}"
        
        lines.append(f"• **{domain}** — {verdict_ar} — {speed_str} ({samples_str})")
    
    lines.append("")
    
    ok_count = len([r for r in results.values() if r.get("ok")])
    lines.append(f"📦 شغالة: {ok_count}/{len(results)}")
    
    return "\n".join(lines)

# ===== MAIN SCAN FUNCTIONS =====
async def scan_single_domain(domain: str):
    """يفحص دومين واحد فقط"""
    print(f"[single] scanning {domain}")
    
    front_domains = load_front_domains()
    results = {}
    
    await sustained_test(domain, results)
    
    # Update state
    verdict = results[domain]["verdict"]
    update_domain_state(front_domains, domain, verdict)
    
    # Save
    with open("front_domains.json", "w") as f:
        json.dump(front_domains, f, indent=2, ensure_ascii=False)
    
    # Send report
    msg = build_report_message(results, time.time() - RUN_START)
    await send_telegram(msg)
    
    print(f"[single] done")

async def run_full_scan(mode: str = "three_domains"):
    """يفحص كل seed domains"""
    print(f"[full] mode={mode}")
    
    front_domains = load_front_domains()
    results = {}
    
    # Test all seed domains
    for domain in SEED_DOMAINS:
        if time.time() - RUN_START > WALL_BUDGET:
            print("[full] wall budget exceeded")
            break
        
        await sustained_test(domain, results)
    
    # Update states
    for domain, r in results.items():
        verdict = r["verdict"]
        update_domain_state(front_domains, domain, verdict)
    
    # Save
    with open("front_domains.json", "w") as f:
        json.dump(front_domains, f, indent=2, ensure_ascii=False)
    
    # Send report
    msg = build_report_message(results, time.time() - RUN_START)
    await send_telegram(msg)
    
    print(f"[full] done")

# ===== ENTRY POINT =====
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Oodi Scanner v2")
    parser.add_argument("--mode", default="three_domains", help="scan mode")
    parser.add_argument("--domain", default=None, help="single domain to scan")
    args = parser.parse_args()
    
    print(f"[boot] mode={args.mode}, domain={args.domain}")
    print(f"[boot] seed_domains={SEED_DOMAINS}")
    print(f"[boot] seed_ips={SEED_IPS}")
    
    if args.domain:
        asyncio.run(scan_single_domain(args.domain))
    else:
        asyncio.run(run_full_scan(args.mode))
