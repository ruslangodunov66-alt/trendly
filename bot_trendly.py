"""TRENDLY Telegram Mini App bot.

The bot is the Telegram entry point; business logic and CJ credentials live in
trendly_backend.py. Never put CJ_API_KEY in this file or in Telegram messages.
"""
from __future__ import annotations

import logging
import os
import sys
from pathlib import Path

try:
    from dotenv import load_dotenv
    load_dotenv(Path(__file__).resolve().parent / ".env")
except ImportError:
    pass

from telegram import (
    BotCommand,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    MenuButtonWebApp,
    Update,
    WebAppInfo,
)
from telegram.ext import Application, CommandHandler, ContextTypes

TOKEN = os.getenv("TRENDLY_BOT_TOKEN", "").strip()
WEBAPP_URL = os.getenv("TRENDLY_WEBAPP_URL", "").strip()
APP_NAME = os.getenv("TRENDLY_APP_NAME", "TRENDLY")

logging.basicConfig(
    level=os.getenv("TRENDLY_LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)
logger = logging.getLogger("trendly.bot")


def app_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        [[InlineKeyboardButton("Открыть TRENDLY", web_app=WebAppInfo(url=WEBAPP_URL))]]
    )


def is_ready() -> bool:
    return WEBAPP_URL.startswith("https://")


async def start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    message = update.effective_message
    if not message:
        return
    if not is_ready():
        await message.reply_text(
            "TRENDLY пока не опубликован. Администратору нужно указать публичный HTTPS-адрес "
            "в TRENDLY_WEBAPP_URL и перезапустить бота."
        )
        return
    first_name = (update.effective_user.first_name if update.effective_user else "").strip()
    greeting = f"Привет, {first_name}!" if first_name else "Привет!"
    await message.reply_text(
        f"{greeting}\n\n"
        "TRENDLY — рабочая платформа товарного бизнеса.\n\n"
        "Находи товары в дропшиппинг-каталоге, изучай рыночные сигналы, проверяй экономику, "
        "готовь карточки для площадок и отслеживай заказы в одном месте.\n\n"
        "Данные о поставщике, цене, остатках и доставке проверяй перед каждым заказом.",
        reply_markup=app_keyboard(),
        disable_web_page_preview=True,
    )


async def open_app(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await start(update, context)


async def catalog(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.effective_message:
        return
    if not is_ready():
        await update.effective_message.reply_text("Каталог появится после публикации Mini App по HTTPS.")
        return
    await update.effective_message.reply_text(
        "Товарная лента находится внутри TRENDLY. Открой приложение, выбери «Дропшиппинг» "
        "и посмотри доступные позиции поставщиков.",
        reply_markup=app_keyboard(),
    )


async def help_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if update.effective_message:
        await update.effective_message.reply_text(
            "Команды TRENDLY:\n"
            "/start — приветствие и запуск приложения\n"
            "/app — открыть Mini App\n"
            "/catalog — перейти к товарной ленте\n"
            "/help — список команд\n\n"
            "Публикация объявлений, передача заказов и доставка зависят от API и правил "
            "соответствующих площадок и поставщиков."
        )


async def post_init(application: Application) -> None:
    try:
        await application.bot.set_my_commands(
            [
                BotCommand("start", "Запустить TRENDLY"),
                BotCommand("app", "Открыть приложение"),
                BotCommand("catalog", "Товарная лента"),
                BotCommand("help", "Помощь"),
            ]
        )
        if is_ready():
            await application.bot.set_chat_menu_button(
                menu_button=MenuButtonWebApp(text=APP_NAME[:64], web_app=WebAppInfo(url=WEBAPP_URL))
            )
            logger.info("Telegram Mini App menu button configured")
        else:
            logger.warning("TRENDLY_WEBAPP_URL is missing or is not HTTPS; menu button was not configured")
    except Exception:
        logger.exception("Could not configure Telegram bot menu")


async def error_handler(update: object, context: ContextTypes.DEFAULT_TYPE) -> None:
    logger.error("Telegram update failed", exc_info=context.error)


def main() -> None:
    if not TOKEN:
        print(
            "Не задан TRENDLY_BOT_TOKEN. Получи токен у @BotFather и добавь его в .env.",
            file=sys.stderr,
        )
        raise SystemExit(2)
    if not WEBAPP_URL:
        logger.warning("TRENDLY_WEBAPP_URL is empty; /start will show configuration instructions")
    application = Application.builder().token(TOKEN).post_init(post_init).build()
    application.add_handler(CommandHandler("start", start))
    application.add_handler(CommandHandler("app", open_app))
    application.add_handler(CommandHandler("catalog", catalog))
    application.add_handler(CommandHandler("help", help_command))
    application.add_error_handler(error_handler)
    logger.info("TRENDLY bot polling started")
    application.run_polling(allowed_updates=Update.ALL_TYPES, drop_pending_updates=False)


if __name__ == "__main__":
    main()
