import os
import asyncio
import time
import urllib.parse
import aiohttp

BOT_TOKEN = os.environ["BOT_TOKEN"]
ADMIN_ID = os.environ["ADMIN_ID"]

CONFIG_SOURCES = [
    "https://raw.githubusercontent.com/pog7x/vpn-configs/master/githubmirror/1.txt",
    "https://raw.githubusercontent.com/pog7x/vpn-configs/master/githubmirror/4.txt",
    "https://raw.githubusercontent.com/pog7x/vpn-configs/master/githubmirror/14.txt",
]

async def fetch_configs(session, url):
    try:
        async with session.get(url, timeout=15) as resp:
            if resp.status == 200:
                text = await resp.text()
                return [
                    line.strip()
                    for line in text.splitlines()
                    if line.strip().startswith(("vless://", "vmess://", "trojan://"))
                ]
    except Exception:
        pass
    return []

async def check_tcp_latency(config_line, semaphore):
    async with semaphore:
        try:
            parsed = urllib.parse.urlparse(config_line)
            host = parsed.hostname
            port = parsed.port or 443
            if not host:
                return None

            start = time.perf_counter()
            conn = asyncio.open_connection(host, port)
            reader, writer = await asyncio.wait_for(conn, timeout=4.0)
            latency = int((time.perf_counter() - start) * 1000)
            writer.close()
            await writer.wait_closed()

            return {"config": config_line, "latency": latency}
        except Exception:
            return None

async def send_telegram_message(session, text):
    url = f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage"
    payload = {"chat_id": ADMIN_ID, "text": text, "parse_mode": "HTML"}
    async with session.post(url, json=payload) as resp:
        return resp.status

async def main():
    async with aiohttp.ClientSession() as session:
        tasks = [fetch_configs(session, url) for url in CONFIG_SOURCES]
        results = await asyncio.gather(*tasks)

        unique_configs = list({cfg for sublist in results for cfg in sublist})
        if not unique_configs:
            return

        semaphore = asyncio.Semaphore(50)
        test_tasks = [check_tcp_latency(cfg, semaphore) for cfg in unique_configs[:300]]
        tested = await asyncio.gather(*test_tasks)

        valid = [item for item in tested if item is not None]
        valid.sort(key=lambda x: x["latency"])

        if not valid:
            return

        top_configs = valid[:10]
        msg_lines = [f"🚀 <b>تحديث تلقائي - أسرع {len(top_configs)} روابط:</b>\n"]
        for idx, item in enumerate(top_configs, 1):
            msg_lines.append(f"{idx}. <b>{item['latency']} ms</b> | <code>{item['config']}</code>\n")

        await send_telegram_message(session, "\n".join(msg_lines))

if __name__ == "__main__":
    asyncio.run(main())
