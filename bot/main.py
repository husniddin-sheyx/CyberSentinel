"""CyberSentinel SOC Telegram Bot (python-telegram-bot v22+ async)."""
import os
import httpx
from telegram import Update
from telegram.ext import Application, CommandHandler, ContextTypes

BACKEND_URL = os.getenv("BACKEND_BASE_URL", "http://127.0.0.1:8000")
BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "")


async def cmd_start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text(
        "CyberSentinel SOC Monitoring Bot.\n"
        "Web platformadagi /link kodini ulash uchun:\n"
        "/link <KOD>\n\n"
        "Buyruqlar: /alerts, /ack <alert_id>, /status, /help"
    )


async def cmd_help(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text(
        "/start - Botni ishga tushirish\n"
        "/link <KOD> - SOC operator akkauntini ulash\n"
        "/alerts - Yuqori severity ochiq alertlar\n"
        "/ack <alert_id> - Alertni tasdiqlash (acknowledge)\n"
        "/status - Tizim holatini tekshirish"
    )


async def cmd_link(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not context.args:
        await update.message.reply_text("Foydalanish: /link CS-XXXXXX")
        return
    code = context.args[0].strip().upper()
    chat_id = str(update.effective_chat.id)
    async with httpx.AsyncClient(timeout=10) as client:
        r = await client.post(
            f"{BACKEND_URL}/api/v1/bot/verify-link",
            json={"link_code": code, "telegram_chat_id": chat_id},
        )
    if r.status_code == 200:
        data = r.json()
        await update.message.reply_text(f"Akkaunt ulandi: {data['username']} ({data['role']})")
    else:
        await update.message.reply_text(f"Xatolik: {r.json().get('detail', r.text)}")


async def cmd_alerts(update: Update, context: ContextTypes.DEFAULT_TYPE):
    chat_id = str(update.effective_chat.id)
    async with httpx.AsyncClient(timeout=10) as client:
        r = await client.get(f"{BACKEND_URL}/api/v1/bot/high-alerts", params={"telegram_chat_id": chat_id})
    if r.status_code == 403:
        await update.message.reply_text("Ruxsat yo'q. Avval /link <KOD> orqali akkauntni ulang.")
        return
    alerts = r.json()
    if not alerts:
        await update.message.reply_text("Hozircha yuqori severity ochiq alertlar yo'q.")
        return
    lines = ["Yuqori Severity Alertlar:"]
    for a in alerts:
        lines.append(
            f"#{a['id']} [{a['severity'].upper()}] {a['threat_type']} | "
            f"{a['src_ip']} -> {a['dst_ip']}:{a['dst_port']} (hits: {a['hit_count']}, case #{a['case_id']})"
        )
    await update.message.reply_text("\n".join(lines))


async def cmd_ack(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not context.args:
        await update.message.reply_text("Foydalanish: /ack <alert_id>")
        return
    alert_id = context.args[0]
    chat_id = str(update.effective_chat.id)
    async with httpx.AsyncClient(timeout=10) as client:
        r = await client.post(
            f"{BACKEND_URL}/api/v1/bot/ack/{alert_id}",
            params={"telegram_chat_id": chat_id},
        )
    if r.status_code == 200:
        await update.message.reply_text(f"Alert #{alert_id} acknowledged holatiga o'tkazildi.")
    else:
        await update.message.reply_text(f"Xatolik: {r.json().get('detail', r.text)}")


async def cmd_status(update: Update, context: ContextTypes.DEFAULT_TYPE):
    async with httpx.AsyncClient(timeout=10) as client:
        r = await client.get(f"{BACKEND_URL}/api/v1/health")
    if r.status_code == 200:
        d = r.json()
        await update.message.reply_text(f"CyberSentinel: {d['status']} | Model yuklangan: {d['model_loaded']}")
    else:
        await update.message.reply_text("Backend bilan aloqa yo'q.")


def main():
    if not BOT_TOKEN:
        print("TELEGRAM_BOT_TOKEN o'rnatilmagan (.env faylini tekshiring).")
        return
    app = Application.builder().token(BOT_TOKEN).build()
    app.add_handler(CommandHandler("start", cmd_start))
    app.add_handler(CommandHandler("help", cmd_help))
    app.add_handler(CommandHandler("link", cmd_link))
    app.add_handler(CommandHandler("alerts", cmd_alerts))
    app.add_handler(CommandHandler("ack", cmd_ack))
    app.add_handler(CommandHandler("status", cmd_status))
    print("CyberSentinel Telegram Bot ishga tushdi...")
    app.run_polling()


if __name__ == "__main__":
    main()
