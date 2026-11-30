export default {
  async fetch(request, env, ctx) {
    const BOT_TOKEN = (env.BOT_TOKEN || "").trim();
    const ADMIN_ID = String((env.ADMIN_ID || "").trim());
    const GITHUB_TOKEN = (env.GITHUB_TOKEN || "").trim();
    const GITHUB_REPO = (env.GITHUB_REPO || "39ITT/vpn-scanner").trim();
    const WORKFLOW_FILE = (env.WORKFLOW_FILE || "run.yml").trim();
    const GITHUB_REF = (env.GITHUB_REF || "main").trim();

    if (!BOT_TOKEN) {
      return new Response("BOT_TOKEN missing in Worker variables", { status: 200 });
    }

    const urlObj = new URL(request.url);

    if (request.method === "GET") {
      const webhookUrl = `${urlObj.origin}${urlObj.pathname}`;
      const res = await fetch(
        `https://api.telegram.org/bot${BOT_TOKEN}/setWebhook?url=${encodeURIComponent(webhookUrl)}`
      );
      const hookResult = await res.json().catch(() => ({}));
      return new Response(
        JSON.stringify(
          {
            ok: true,
            webhook_url: webhookUrl,
            setWebhook: hookResult,
            has_admin_id: Boolean(ADMIN_ID),
            has_github_token: Boolean(GITHUB_TOKEN),
            repo: GITHUB_REPO,
            workflow: WORKFLOW_FILE,
            branch: GITHUB_REF,
          },
          null,
          2
        ),
        { status: 200, headers: { "Content-Type": "application/json; charset=utf-8" } }
      );
    }

    if (request.method !== "POST") {
      return new Response("Bot Worker is Active", { status: 200 });
    }

    let update;
    try {
      update = await request.json();
    } catch {
      return new Response("Invalid JSON", { status: 400 });
    }

    const sendTelegram = async (chatId, text, keyboard = null) => {
      const payload = {
        chat_id: chatId,
        text,
        parse_mode: "HTML",
        disable_web_page_preview: true,
      };
      if (keyboard) payload.reply_markup = keyboard;

      await fetch(`https://api.telegram.org/bot${BOT_TOKEN}/sendMessage`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
    };

    const answerCallback = async (callbackQueryId, text = "تم الاستلام") => {
      if (!callbackQueryId) return;
      await fetch(`https://api.telegram.org/bot${BOT_TOKEN}/answerCallbackQuery`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          callback_query_id: callbackQueryId,
          text,
          show_alert: false,
        }),
      });
    };

    const triggerGithubWorkflow = async (mode, customIp = "") => {
      if (!GITHUB_TOKEN) {
        return { ok: false, reason: "GITHUB_TOKEN غير مضاف في متغيرات Worker" };
      }

      const apiUrl = `https://api.github.com/repos/${GITHUB_REPO}/actions/workflows/${encodeURIComponent(WORKFLOW_FILE)}/dispatches`;
      const res = await fetch(apiUrl, {
        method: "POST",
        headers: {
          "Authorization": `Bearer ${GITHUB_TOKEN}`,
          "Accept": "application/vnd.github+json",
          "X-GitHub-Api-Version": "2022-11-28",
          "User-Agent": "Cloudflare-Worker-Telegram-Bot",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          ref: GITHUB_REF,
          inputs: {
            mode: String(mode),
            custom_ip: String(customIp),
          },
        }),
      });

      if (res.status === 204) {
        return { ok: true, reason: "تم إرسال أمر التشغيل إلى GitHub Actions بنجاح ✅" };
      }

      const errText = await res.text().catch(() => "");
      return { ok: false, reason: `HTTP ${res.status}: ${errText || "فشل الطلب"}` };
    };

    const mainKeyboard = {
      inline_keyboard: [
        [
          { text: "🚀 فحص VLESS شامل", callback_data: "run_scan" },
          { text: "🎯 فحص IPs أودي (4 فقط)", callback_data: "run_scan_ip" },
        ],
        [
          { text: "✈️ ثغرات أودي (TG/X/Waze/Snap)", callback_data: "run_tg" },
          { text: "⚡ فحص Reality فقط", callback_data: "run_reality" },
        ],
        [
          { text: "📊 حالة البوت", callback_data: "check_status" },
        ],
      ],
    };

    const handleUpdate = async () => {
      if (update.message) {
        const chatId = String(update.message.chat.id);
        const text = (update.message.text || "").trim();

        if (ADMIN_ID && chatId !== ADMIN_ID) {
          await sendTelegram(
            chatId,
            `⛔ هذا الحساب غير مسجل كأدمن.\nمعرف حسابك (Chat ID): <code>${chatId}</code>`
          );
          return;
        }

        const ipRegex = /^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$/;
        if (ipRegex.test(text)) {
          const out = await triggerGithubWorkflow("custom_ip", text);
          await sendTelegram(
            chatId,
            `${out.ok ? "⏳" : "❌"} IP مخصص: <code>${text}</code>\n${out.reason}`,
            mainKeyboard
          );
          return;
        }

        await sendTelegram(
          chatId,
          "👋 <b>اختر وضع الفحص أو أرسل أي IP مباشرة:</b>",
          mainKeyboard
        );
        return;
      }

      if (update.callback_query) {
        const cb = update.callback_query;
        const chatId = String(cb.message?.chat?.id || "");
        const action = cb.data || "";

        await answerCallback(cb.id, "جاري التنفيذ...");

        if (ADMIN_ID && chatId !== ADMIN_ID) {
          return;
        }

        if (action === "check_status") {
          await sendTelegram(
            chatId,
            `📊 <b>حالة الربط:</b>\n• المستودع: <code>${GITHUB_REPO}</code>\n• الورك فلو: <code>${WORKFLOW_FILE}</code>\n• الفرع: <code>${GITHUB_REF}</code>\n• حالة التوكن: ${GITHUB_TOKEN ? "مضاف ✅" : "غير مضاف ❌"}`,
            mainKeyboard
          );
          return;
        }

        const modeMap = {
          run_scan: "normal",
          run_scan_ip: "clean_ip",
          run_reality: "reality",
          run_tg: "tg_exploit",
        };
        const mode = modeMap[action] || "normal";
        const out = await triggerGithubWorkflow(mode);

        await sendTelegram(
          chatId,
          `${out.ok ? "⏳" : "❌"} الوضع: <b>${mode}</b>\n${out.reason}`,
          mainKeyboard
        );
      }
    };

    ctx.waitUntil(handleUpdate());
    return new Response("OK", { status: 200 });
  },
};
