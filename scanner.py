# Python 3.11 | GitHub Actions ubuntu-latest
import os
import json
import time
import asyncio
import aiohttp
import argparse
from typing import Dict, List, Optional

# Configuration
WALL_BUDGET = 480  # seconds
MAX_PARALLEL = 16
CHUNK_SIZE = 32
SCAN_MODE = "seed_only"

# Seed domains for Oodi ISP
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

RUN_START = 0

async def sustained_test(url: str, duration: int = 60) -> Dict:
    """Test connection stability over time"""
    samples = []
    start = time.time()
    
    async with aiohttp.ClientSession() as session:
        while time.time() - start < duration:
            try:
                async with session.get(url, timeout=aiohttp.ClientTimeout(total=5)) as resp:
                    if resp.status == 200:
                        content = await resp.read()
                        mbps = len(content) / (1024 * 1024) / 5  # MB/s over 5s sample
                        samples.append({
                            "status": "ok",
                            "mbps": mbps,
                            "time": time.time() - start
                        })
                    else:
                        samples.append({"status": "error", "time": time.time() - start})
            except Exception as e:
                samples.append({"status": "error", "time": time.time() - start})
            
            await asyncio.sleep(5)
    
    # Determine verdict
    if not samples:
        return {"verdict": "unknown", "mbps": 0}
    
    ok_count = sum(1 for s in samples if s["status"] == "ok")
    total = len(samples)
    
    if ok_count == 0:
        return {"verdict": "cut_early", "mbps": 0}
    elif ok_count < total * 0.5:
        return {"verdict": "cut_slow", "mbps": 0}
    elif ok_count == total:
        avg_mbps = sum(s.get("mbps", 0) for s in samples if s["status"] == "ok") / ok_count
        return {"verdict": "stable", "mbps": avg_mbps}
    else:
        avg_mbps = sum(s.get("mbps", 0) for s in samples if s["status"] == "ok") / ok_count
        return {"verdict": "unlimited", "mbps": avg_mbps}

def build_front_candidate(link: str, front_address: str, charging_axis: Optional[str] = None) -> str:
    """Build Cloudflare fronted URL"""
    if not link.startswith(("http://", "https://")):
        link = "https://" + link
    
    parts = link.split("://", 1)
    if len(parts) != 2:
        return link
    
    proto, rest = parts
    path_start = rest.find("/")
    if path_start == -1:
        host = rest
        path = "/"
    else:
        host = rest[:path_start]
        path = rest[path_start:]
    
    # Determine SNI and Host based on axis
    if charging_axis == "sni":
        sni = front_address
        real_host = host
    elif charging_axis in ["sni_host", None]:
        sni = host
        real_host = host
    else:
        sni = host
        real_host = host
    
    # Build URL with SNI
    return f"{proto}://{real_host}{path}?sni={sni}"

def detect_charging_axis(domain: str) -> Optional[str]:
    """Detect if domain uses canonical or sni_only"""
    # Simplified detection
    return "canonical"

def load_front_domains() -> Dict:
    """Load or initialize front_domains.json"""
    path = "front_domains.json"
    data = {}
    
    if os.path.exists(path):
        with open(path, 'r') as f:
            data = json.load(f)
    
    # Add missing seed domains
    for d in SEED_DOMAINS:
        if d not in data:
            data[d] = {
                "first_seen": "",
                "verdict": "unknown",
                "success_streak": 0,
                "fail_streak": 0,
                "cut_early_streak": 0,
                "cut_slow_streak": 0
            }
    
    with open(path, 'w') as f:
        json.dump(data, f, indent=2)
    
    return data

async def discover_fronts() -> List[str]:
    """Return seed domains only"""
    return SEED_DOMAINS

def update_domain_state(domain: str, verdict: str, data: Dict):
    """Update domain state based on verdict"""
    if domain not in data:
        data[domain] = {
            "first_seen": "",
            "verdict": "unknown",
            "success_streak": 0,
            "fail_streak": 0,
            "cut_early_streak": 0,
            "cut_slow_streak": 0
        }
    
    state = data[domain]
    
    if not state["first_seen"]:
        state["first_seen"] = time.strftime("%Y-%m-%d")
    
    # Reset streaks based on new verdict
    if verdict == "stable":
        state["success_streak"] += 1
        state["fail_streak"] = 0
        state["cut_early_streak"] = 0
        state["cut_slow_streak"] = 0
    elif verdict in ["cut_early", "cut_slow"]:
        state["fail_streak"] += 1
        state["success_streak"] = 0
        if verdict == "cut_early":
            state["cut_early_streak"] += 1
        else:
            state["cut_slow_streak"] += 1
    elif verdict == "unlimited":
        state["success_streak"] += 1
        state["fail_streak"] = 0
    
    # Strict state transitions
    if state["success_streak"] >= 3:
        state["verdict"] = "stable"
    elif state["cut_slow_streak"] >= 5:
        state["verdict"] = "dead"
    elif state["success_streak"] in [3, 4] and state["fail_streak"] > 0:
        state["verdict"] = "recovering"
    else:
        state["verdict"] = verdict

def pick_domain_verdict(results: Dict[str, Dict]) -> Dict[str, str]:
    """Aggregate verdicts for all domains"""
    verdicts = {}
    for domain, r in results.items():
        verdicts[domain] = r.get("verdict", "unknown")
    return verdicts

def build_report_message(results: Dict[str, Dict], run_seconds: float) -> str:
    """Build Telegram report message with throughput"""
    lines = [f"🔍 **Oodi Scan** — {run_seconds:.0f}s"]
    lines.append("")
    
    for domain, r in sorted(results.items(), key=lambda x: x[1].get("mbps", 0), reverse=True):
        mbps = r.get("mbps", 0)
        verdict = r.get("verdict", "unknown")
        
        verdict_ar = {
            "stable": "✅ مستقر",
            "cut_early": "❌ قطع مبكر",
            "cut_slow": "⚠️ تدهور بطيء",
            "unlimited": "♾️ بلا حد",
            "unknown": "❓ غير محدد",
            "dead": "💀 ميت"
        }.get(verdict, verdict)
        
        speed_str = f"{mbps:.1f} Mbps" if mbps > 0 else "—"
        lines.append(f"• **{domain}** — {verdict_ar} — {speed_str}")
    
    lines.append("")
    ok_count = len([r for r in results.values() if r.get("ok")])
    lines.append(f"📦 IPs شغالة: {ok_count}/{len(results)}")
    
    return "\n".join(lines)

async def scan_single_domain(domain: str):
    """Scan a single domain"""
    print(f"[scan] Testing {domain}...")
    
    # Test each IP
    results = {}
    for ip in SEED_IPS:
        url = build_front_candidate(domain, ip, charging_axis="sni")
        test_result = await sustained_test(url, duration=10)
        
        key = f"{domain}@{ip}"
        results[key] = {
            "domain": domain,
            "ip": ip,
            "verdict": test_result["verdict"],
            "mbps": test_result["mbps"],
            "ok": test_result["verdict"] in ["stable", "unlimited"]
        }
    
    # Update state
    data = load_front_domains()
    verdicts = pick_domain_verdict(results)
    for d, v in verdicts.items():
        update_domain_state(d, v, data)
    
    with open("front_domains.json", 'w') as f:
        json.dump(data, f, indent=2)
    
    # Send Telegram message
    run_seconds = time.time() - RUN_START
    message = build_report_message(results, run_seconds)
    
    if BOT_TOKEN and ADMIN_ID:
        url = f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage"
        payload = {
            "chat_id": ADMIN_ID,
            "text": message,
            "parse_mode": "Markdown"
        }
        async with aiohttp.ClientSession() as session:
            await session.post(url, json=payload)
    
    print("[scan] Complete")

async def run_full_scan(mode: str):
    """Run full scan of all seed domains"""
    print(f"[scan] Full scan mode: {mode}")
    
    results = {}
    for domain in SEED_DOMAINS:
        for ip in SEED_IPS:
            url = build_front_candidate(domain, ip, charging_axis="sni")
            test_result = await sustained_test(url, duration=10)
            
            key = f"{domain}@{ip}"
            results[key] = {
                "domain": domain,
                "ip": ip,
                "verdict": test_result["verdict"],
                "mbps": test_result["mbps"],
                "ok": test_result["verdict"] in ["stable", "unlimited"]
            }
    
    # Update state
    data = load_front_domains()
    verdicts = pick_domain_verdict(results)
    for d, v in verdicts.items():
        update_domain_state(d, v, data)
    
    with open("front_domains.json", 'w') as f:
        json.dump(data, f, indent=2)
    
    # Save subscriptions
    os.makedirs("sub", exist_ok=True)
    
    working_links = []
    for key, r in results.items():
        if r["ok"]:
            domain = r["domain"]
            ip = r["ip"]
            link = f"vless://{VPN_UUID or 'd342d11e-d424-4583-b36e-524ab1f0af2f'}@{ip}:443?security=tls&sni={domain}&type=ws&path=/#{domain}"
            working_links.append(link)
    
    with open("sub/plain.txt", 'w') as f:
        f.write("\n".join(working_links))
    
    import base64
    with open("sub/base64.txt", 'w') as f:
        f.write(base64.b64encode("\n".join(working_links).encode()).decode())
    
    with open("sub/report.json", 'w') as f:
        json.dump(results, f, indent=2)
    
    # Send Telegram message
    run_seconds = time.time() - RUN_START
    message = build_report_message(results, run_seconds)
    
    if BOT_TOKEN and ADMIN_ID:
        url = f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage"
        payload = {
            "chat_id": ADMIN_ID,
            "text": message,
            "parse_mode": "Markdown"
        }
        async with aiohttp.ClientSession() as session:
            await session.post(url, json=payload)
    
    print("[scan] Complete")

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", default="seed_only")
    parser.add_argument("--domain", default=None)
    args = parser.parse_args()
    
    RUN_START = time.time()
    
    if args.domain:
        asyncio.run(scan_single_domain(args.domain))
    else:
        asyncio.run(run_full_scan(args.mode))
