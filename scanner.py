    if not alive_links:
        if SCAN_MODE == "tg_exploit":
            fallback_msg = ["⚠️ <b>لم ينجح الفحص السحابي، إليك روابط ثغرات أودي الأساسية للتجربة المباشرة:</b>\n"]
            for seed in OODI_EXPLOIT_SEEDS:
                fallback_msg.append(f"<code>{seed}</code>\n")
            await send_telegram_arabic("\n".join(fallback_msg))
        else:
            await send_telegram_arabic(
                f"⚠️ تم جمع <b>{len(raw_links)}</b> رابط وفحص <b>{len(candidates)}</b> منها في وضع (<b>{SCAN_MODE}</b>) دون نجاح أي اتصال."
            )
        return
