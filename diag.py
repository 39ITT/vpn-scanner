import asyncio, aiohttp, time, subprocess, os, json

# رابط اختبار كلاودفلير المباشر (بدون Xray)
TEST_URL = "http://cp.cloudflare.com/generate_204"

async def test_direct_cloudflare():
    print("\n--- [1] اختبار الاتصال المباشر بكلاودفلير من GitHub (بدون Xray) ---")
    async with aiohttp.ClientSession() as session:
        start = time.time()
        try:
            async with session.get(TEST_URL, timeout=10) as r:
                elapsed = int((time.time() - start) * 1000)
                print(f"✅ رد كلاودفلير: {r.status} | الوقت: {elapsed}ms")
        except Exception as e:
            print(f"❌ فشل الاتصال بكلاودفلير: {type(e).__name__} - {e}")

async def test_curl_direct():
    print("\n--- [2] اختبار curl مباشر لكلاودفلير ---")
    proc = await asyncio.create_subprocess_exec(
        "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}:%{time_total}", "--max-time", "10", TEST_URL,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    out, _ = await proc.communicate()
    print(f"نتيجة curl: {out.decode().strip()} (كود:زمن)")

async def test_xray_isolated():
    print("\n--- [3] اختبار Xray بسيرفر معروف (تشخيص السلوك) ---")
    # سنستخدم إعداد VLESS وهمي (فقط لاختبار هل Xray يقلع أم لا)
    cfg = {
        "log": {"loglevel": "debug"},
        "inbounds": [{"port": 10808, "listen": "127.0.0.1", "protocol": "socks"}],
        "outbounds": [{
            "protocol": "vless",
            "settings": {"vnext": [{"address": "104.16.0.1", "port": 443, "users": [{"id": "4fd74e20-2a1d-4b9b-9f79-25dc03bf5d98", "encryption": "none"}]}]},
            "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": "parliament.iq"}}
        }]
    }
    with open("xray_test.json", "w") as f:
        json.dump(cfg, f)

    proc = await asyncio.create_subprocess_exec(
        "./xray", "run", "-config", "xray_test.json",
        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    
    await asyncio.sleep(2) # انتظر اقلاع Xray
    if proc.returncode is not None:
        print(f"❌ Xray crashed: {(await proc.stderr.read()).decode()[:300]}")
        return

    print("✅ Xray يعمل الآن. جاري الاختبار عبر curl...")
    
    # اختبار عبر بروكسي Xray
    curl = await asyncio.create_subprocess_exec(
        "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}:%{time_total}",
        "--socks5-hostname", "127.0.0.1:10808", "--max-time", "10", TEST_URL,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    out, _ = await curl.communicate()
    print(f"نتيجة عبر Xray: {out.decode().strip()} (كود:زمن)")

    proc.terminate()
    await proc.wait()
    if os.path.exists("xray_test.json"):
        os.remove("xray_test.json")

async def main():
    await test_direct_cloudflare()
    await test_curl_direct()
    await test_xray_isolated()

if __name__ == "__main__":
    asyncio.run(main())
