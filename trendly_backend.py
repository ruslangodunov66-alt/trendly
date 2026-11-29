"""TRENDLY backend — Telegram Mini App + standalone web/PWA MVP.

Development:
    pip install -r requirements.txt
    python trendly_backend.py

Production environment:
    TRENDLY_DEV_MODE=0
    TRENDLY_BOT_TOKEN=<Telegram bot token>
    TRENDLY_ADMIN_IDS=123456789,987654321
    TRENDLY_DB_PATH=/var/lib/trendly/trendly.sqlite3
    uvicorn trendly_backend:app --host 0.0.0.0 --port 8000

The development identity headers are disabled when TRENDLY_DEV_MODE=0.
All trend records are tagged with source/date/type. Category-level growth is
never presented as proof of SKU-level demand or profitability.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from html import unescape
from pathlib import Path
from typing import Any, Optional
from urllib.parse import parse_qsl
from uuid import uuid4

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator

BASE_DIR = Path(__file__).resolve().parent
try:
    from dotenv import load_dotenv
    load_dotenv(BASE_DIR / ".env")
except ImportError:
    pass

from integrations.cj_dropshipping import cj_client, CJError, CJNotConfigured

HTML_FILE = BASE_DIR / "trendly.html"
DB_PATH = Path(os.getenv("TRENDLY_DB_PATH", str(BASE_DIR / "trendly.sqlite3")))
BOT_TOKEN = os.getenv("TRENDLY_BOT_TOKEN", "").strip()
DEV_MODE = os.getenv("TRENDLY_DEV_MODE", "0").strip().lower() in {"1", "true", "yes", "on"}
DEV_ADMIN = os.getenv("TRENDLY_DEV_ADMIN", "1").strip().lower() in {"1", "true", "yes", "on"}
ADMIN_IDS = {x.strip() for x in os.getenv("TRENDLY_ADMIN_IDS", "").split(",") if x.strip()}
MAX_INIT_DATA_AGE = int(os.getenv("TRENDLY_INIT_DATA_MAX_AGE", "86400"))
STATIC_DIR = BASE_DIR / "static"
APP_VERSION = "2.1.0-cj-network"
CJ_AUTO_SYNC_MINUTES = max(0, int(os.getenv("TRENDLY_CJ_AUTO_SYNC_MINUTES", "360")))
_CJ_SYNC_THREAD: threading.Thread | None = None
_CJ_SYNC_LOCK = threading.Lock()

app = FastAPI(title="TRENDLY API", version=APP_VERSION, docs_url="/api/docs", redoc_url=None)
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
app.add_middleware(
    CORSMiddleware,
    allow_origins=[x.strip() for x in os.getenv("TRENDLY_ALLOWED_ORIGINS", "*").split(",") if x.strip()],
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Demo-User"],
)


# ------------------------------ Database ----------------------------------

@contextmanager
def db_conn():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=20)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def row_dict(row: Optional[sqlite3.Row]) -> Optional[dict[str, Any]]:
    return dict(row) if row is not None else None


def init_db() -> None:
    with db_conn() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            telegram_id TEXT NOT NULL UNIQUE,
            username TEXT NOT NULL DEFAULT '',
            first_name TEXT NOT NULL DEFAULT 'Пользователь',
            photo_url TEXT NOT NULL DEFAULT '',
            role TEXT NOT NULL DEFAULT 'user',
            plan TEXT NOT NULL DEFAULT 'free',
            created_at TEXT NOT NULL,
            last_seen_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS trends (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            category TEXT NOT NULL,
            summary TEXT NOT NULL DEFAULT '',
            growth_pct REAL,
            market_share_pct REAL,
            period TEXT NOT NULL DEFAULT '',
            source_name TEXT NOT NULL DEFAULT '',
            source_url TEXT NOT NULL DEFAULT '',
            source_date TEXT NOT NULL DEFAULT '',
            data_type TEXT NOT NULL DEFAULT 'hypothesis',
            status TEXT NOT NULL DEFAULT 'published',
            tags TEXT NOT NULL DEFAULT '[]',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS watchlist (
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            trend_id INTEGER NOT NULL REFERENCES trends(id) ON DELETE CASCADE,
            created_at TEXT NOT NULL,
            PRIMARY KEY (user_id, trend_id)
        );
        CREATE TABLE IF NOT EXISTS suppliers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            category TEXT NOT NULL DEFAULT '',
            city TEXT NOT NULL DEFAULT '',
            description TEXT NOT NULL DEFAULT '',
            min_order TEXT NOT NULL DEFAULT '',
            delivery TEXT NOT NULL DEFAULT '',
            contact TEXT NOT NULL DEFAULT '',
            website TEXT NOT NULL DEFAULT '',
            verified INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL DEFAULT 'pending',
            created_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS posts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            title TEXT NOT NULL,
            body TEXT NOT NULL,
            category TEXT NOT NULL DEFAULT 'Общее',
            created_at TEXT NOT NULL,
            is_pinned INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS comments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            body TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS chat_messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            room TEXT NOT NULL,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            body TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS products (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            title TEXT NOT NULL,
            category TEXT NOT NULL DEFAULT '',
            channel TEXT NOT NULL DEFAULT 'Другое',
            unit_cost REAL NOT NULL DEFAULT 0,
            price REAL NOT NULL DEFAULT 0,
            logistics REAL NOT NULL DEFAULT 0,
            commission_pct REAL NOT NULL DEFAULT 0,
            ads_per_unit REAL NOT NULL DEFAULT 0,
            tax_pct REAL NOT NULL DEFAULT 0,
            returns_pct REAL NOT NULL DEFAULT 0,
            stock INTEGER NOT NULL DEFAULT 0,
            units_sold INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_trends_status ON trends(status, data_type);
        CREATE INDEX IF NOT EXISTS idx_chat_room_id ON chat_messages(room, id);
        CREATE INDEX IF NOT EXISTS idx_posts_created ON posts(created_at);
        CREATE INDEX IF NOT EXISTS idx_products_user ON products(user_id, created_at);

        CREATE TABLE IF NOT EXISTS catalog_products (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            provider TEXT NOT NULL DEFAULT 'cj',
            provider_product_id TEXT NOT NULL UNIQUE,
            source_sku TEXT NOT NULL DEFAULT '',
            title TEXT NOT NULL,
            category TEXT NOT NULL DEFAULT '',
            description TEXT NOT NULL DEFAULT '',
            image_url TEXT NOT NULL DEFAULT '',
            video_urls TEXT NOT NULL DEFAULT '[]',
            price_usd REAL NOT NULL DEFAULT 0,
            stock_count INTEGER NOT NULL DEFAULT 0,
            stock_country TEXT NOT NULL DEFAULT '',
            verified_warehouse INTEGER NOT NULL DEFAULT 0,
            provider_url TEXT NOT NULL DEFAULT '',
            raw_json TEXT NOT NULL DEFAULT '{}',
            synced_at TEXT NOT NULL,
            active INTEGER NOT NULL DEFAULT 1
        );
        CREATE INDEX IF NOT EXISTS idx_catalog_active ON catalog_products(active, category, synced_at);

        CREATE TABLE IF NOT EXISTS seller_listings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            catalog_product_id INTEGER NOT NULL REFERENCES catalog_products(id) ON DELETE CASCADE,
            channel TEXT NOT NULL DEFAULT 'Avito',
            selling_price REAL NOT NULL DEFAULT 0,
            title_override TEXT NOT NULL DEFAULT '',
            listing_url TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE(user_id, catalog_product_id, channel)
        );
        CREATE INDEX IF NOT EXISTS idx_seller_listings_user ON seller_listings(user_id, created_at);

        CREATE TABLE IF NOT EXISTS dropship_orders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            order_number TEXT NOT NULL UNIQUE,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            seller_listing_id INTEGER NOT NULL REFERENCES seller_listings(id) ON DELETE RESTRICT,
            catalog_product_id INTEGER NOT NULL REFERENCES catalog_products(id) ON DELETE RESTRICT,
            external_order_ref TEXT NOT NULL DEFAULT '',
            marketplace_listing_url TEXT NOT NULL DEFAULT '',
            variant_id TEXT NOT NULL,
            variant_sku TEXT NOT NULL DEFAULT '',
            variant_name TEXT NOT NULL DEFAULT '',
            quantity INTEGER NOT NULL DEFAULT 1,
            sale_price REAL NOT NULL DEFAULT 0,
            sale_currency TEXT NOT NULL DEFAULT 'RUB',
            supplier_cost_usd REAL NOT NULL DEFAULT 0,
            shipping_cost_usd REAL NOT NULL DEFAULT 0,
            logistic_name TEXT NOT NULL DEFAULT '',
            origin_country TEXT NOT NULL DEFAULT 'CN',
            destination_country TEXT NOT NULL DEFAULT '',
            buyer_name TEXT NOT NULL,
            buyer_email TEXT NOT NULL DEFAULT '',
            buyer_phone TEXT NOT NULL DEFAULT '',
            buyer_zip TEXT NOT NULL DEFAULT '',
            buyer_province TEXT NOT NULL DEFAULT '',
            buyer_city TEXT NOT NULL,
            buyer_county TEXT NOT NULL DEFAULT '',
            buyer_address TEXT NOT NULL,
            buyer_address2 TEXT NOT NULL DEFAULT '',
            buyer_data_consent INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL DEFAULT 'awaiting_review',
            cj_order_id TEXT NOT NULL DEFAULT '',
            cj_pay_url TEXT NOT NULL DEFAULT '',
            cj_status TEXT NOT NULL DEFAULT '',
            tracking_number TEXT NOT NULL DEFAULT '',
            provider_payload TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_dropship_orders_user ON dropship_orders(user_id, created_at);
        CREATE INDEX IF NOT EXISTS idx_dropship_orders_status ON dropship_orders(status, created_at);

        CREATE TABLE IF NOT EXISTS provider_sync_state (
            provider TEXT PRIMARY KEY,
            last_sync_at TEXT NOT NULL DEFAULT '',
            last_error TEXT NOT NULL DEFAULT '',
            products_count INTEGER NOT NULL DEFAULT 0
        );
        """)
        # Additive migrations keep existing TRENDLY databases usable.
        order_columns = {r[1] for r in db.execute("PRAGMA table_info(dropship_orders)").fetchall()}
        if "sale_currency" not in order_columns:
            db.execute("ALTER TABLE dropship_orders ADD COLUMN sale_currency TEXT NOT NULL DEFAULT 'RUB'")
        if "buyer_data_consent" not in order_columns:
            db.execute("ALTER TABLE dropship_orders ADD COLUMN buyer_data_consent INTEGER NOT NULL DEFAULT 0")
        db.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_dropship_external_ref ON dropship_orders(user_id, external_order_ref) WHERE external_order_ref <> ''")

        # Trusted, sourced category-level signals from AKIT's 9M 2026 release.
        if db.execute("SELECT COUNT(*) FROM trends").fetchone()[0] == 0:
            source = "АКИТ / Retail.ru, 12.11.2026"
            source_url = "https://www.retail.ru/news/akit-za-9-mesyatsev-2026-goda-obem-internet-torgovli-sostavil-10-85-trln-rubley-12-noyabrya-2026-284375/"
            sourced_rows = [
                ("Цифровые товары", "Цифровые товары", "Самая высокая динамика среди упомянутых АКИТ категорий. Это рост объёма онлайн-продаж категории, не оценка маржи конкретного товара.", 38.6, None, "январь–сентябрь 2026 к аналогичному периоду 2025", source, source_url, "12.11.2026", "category_stat", "[\"рост категории\",\"АКИТ\"]"),
                ("Аптеки", "Аптеки и здоровье", "Категория показала сильный рост онлайн-оборота. Фармацевтика регулируется отдельно: запись не является рекомендацией закупать лекарства.", 33.0, None, "январь–сентябрь 2026 к аналогичному периоду 2025", source, source_url, "12.11.2026", "category_stat", "[\"рост категории\",\"регулируемая категория\"]"),
                ("Зоотовары", "Зоотовары", "Онлайн-оборот зоомагазинов вырос. Для проверки SKU отдельно оценивайте конкуренцию, повторные покупки, логистику и возвраты.", 26.8, None, "январь–сентябрь 2026 к аналогичному периоду 2025", source, source_url, "12.11.2026", "category_stat", "[\"рост категории\",\"АКИТ\"]"),
                ("Товары для творчества", "Творчество и хобби", "Категория показала положительную динамику. Проверяйте сезонность, комплектность и стоимость привлечения покупателя.", 23.9, None, "январь–сентябрь 2026 к аналогичному периоду 2025", source, source_url, "12.11.2026", "category_stat", "[\"рост категории\",\"АКИТ\"]"),
                ("Мебель и товары для дома", "Дом и интерьер", "Крупнейшая категория по доле онлайн-продаж в отчёте за девять месяцев 2026 года.", None, 15.7, "доля в объёме интернет-торговли за январь–сентябрь 2026", source, source_url, "12.11.2026", "category_stat", "[\"крупная категория\",\"АКИТ\"]"),
                ("Продукты питания", "Продукты питания", "Одна из крупнейших категорий онлайн-торговли. Учитывайте сроки годности, хранение и требования к обороту пищевой продукции.", None, 14.7, "доля в объёме интернет-торговли за январь–сентябрь 2026", source, source_url, "12.11.2026", "category_stat", "[\"крупная категория\",\"особые требования\"]"),
                ("Одежда и обувь", "Одежда и обувь", "Одна из крупнейших категорий по объёму онлайн-покупок. Для SKU особенно важны размерная сетка и доля возвратов.", None, 14.7, "доля в объёме интернет-торговли за январь–сентябрь 2026", source, source_url, "12.11.2026", "category_stat", "[\"крупная категория\",\"возвраты\"]"),
                ("Цифровая и бытовая техника", "Электроника", "Входит в число крупнейших категорий по объёму онлайн-продаж; оценка товара требует проверки гарантийных и сервисных расходов.", None, 13.3, "доля в объёме интернет-торговли за январь–сентябрь 2026", source, source_url, "12.11.2026", "category_stat", "[\"крупная категория\",\"АКИТ\"]"),
                ("Красота и здоровье", "Красота и уход", "Крупная категория с заметной долей онлайна. Для отдельных товаров могут действовать требования к маркировке и документам.", None, 6.5, "доля в объёме интернет-торговли за январь–сентябрь 2026", source, source_url, "12.11.2026", "category_stat", "[\"категория\",\"маркировка\"]"),
            ]
            now = utc_now()
            db.executemany("""INSERT INTO trends
                (title,category,summary,growth_pct,market_share_pct,period,source_name,source_url,source_date,data_type,status,tags,created_at,updated_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,'published',?,?,?)""",
                [r[:10] + (r[10], now, now) for r in sourced_rows])

            hypothesis_rows = [
                ("Органайзеры для хранения", "Дом и интерьер", "Гипотеза для проверки: сравните спрос на разные размеры, материалы, стоимость доставки и конкуренцию в выдаче.", "[\"гипотеза\",\"дом\"]"),
                ("Наборы для творчества", "Творчество и хобби", "Гипотеза для проверки: оцените повторный спрос, возрастную аудиторию, комплектацию и сезонность.", "[\"гипотеза\",\"хобби\"]"),
                ("Аксессуары для ухода за питомцами", "Зоотовары", "Гипотеза для проверки: изучите отзывы, безопасность материалов, размерный ряд и повторные покупки.", "[\"гипотеза\",\"зоотовары\"]"),
                ("Автомобильные органайзеры", "Автоаксессуары", "Гипотеза для проверки: сравните универсальность креплений, качество материалов и стоимость доставки.", "[\"гипотеза\",\"авто\"]"),
                ("Дорожные аксессуары для хранения", "Путешествия", "Гипотеза для проверки: проверьте сезонность, компактность и конкуренцию по ключевым запросам.", "[\"гипотеза\",\"путешествия\"]"),
            ]
            db.executemany("""INSERT INTO trends
                (title,category,summary,data_type,status,tags,source_name,source_date,created_at,updated_at)
                VALUES (?,?,?,'hypothesis','published',?,'Редакционная гипотеза — проверить спрос','29.11.2026',?,?)""",
                [(a,b,c,d,now,now) for a,b,c,d in hypothesis_rows])

        # Bootstrap official account for system announcements and starter posts.
        system_user = db.execute("SELECT id FROM users WHERE telegram_id='system:trendly'").fetchone()
        if not system_user:
            cur = db.execute("""INSERT INTO users(telegram_id,username,first_name,role,plan,created_at,last_seen_at)
                              VALUES('system:trendly','trendly','TRENDLY','admin','business',?,?)""", (utc_now(), utc_now()))
            system_id = cur.lastrowid
            db.executemany("INSERT INTO posts(user_id,title,body,category,created_at,is_pinned) VALUES(?,?,?,?,?,1)", [
                (system_id, "Добро пожаловать в TRENDLY", "Это рабочее сообщество товарного бизнеса. Делитесь опытом, задавайте вопросы и проверяйте гипотезы до закупки больших партий. Не публикуйте непроверенные обещания доходности.", "Объявления", utc_now()),
                (system_id, "Как пользоваться разделом «Тренды»", "Показатели АКИТ отражают динамику целых категорий. Перед закупкой отдельного SKU дополнительно проверяйте поисковый спрос, выдачу, конкуренцию, возвраты, комиссии и реальную цену поставщика.", "Аналитика", utc_now()),
                (system_id, "Правила сообщества", "Запрещены спам, мошеннические схемы, поддельные отзывы и публикация чужих контактов без согласия. Поставщики проходят модерацию, отметка проверки не гарантирует качество каждой партии.", "Объявления", utc_now()),
            ])
        if db.execute("SELECT COUNT(*) FROM chat_messages").fetchone()[0] == 0:
            sys_id = db.execute("SELECT id FROM users WHERE telegram_id='system:trendly'").fetchone()[0]
            for room, body in [
                ("general", "Добро пожаловать в общий чат TRENDLY. Начните с короткого знакомства: категория, канал продаж и ваш опыт."),
                ("marketplaces", "В этом чате обсуждаем Wildberries, Ozon и экономику работы с площадками."),
                ("sourcing", "Здесь обсуждаем оптовые закупки, логистику, документы и проверку поставщиков."),
                ("avito", "Здесь обсуждаем продажи через Avito, Telegram и собственные магазины."),
            ]:
                db.execute("INSERT INTO chat_messages(room,user_id,body,created_at) VALUES(?,?,?,?)", (room, sys_id, body, utc_now()))


# ------------------------------ Auth --------------------------------------

def validate_telegram_init_data(init_data: str) -> dict[str, Any]:
    if not BOT_TOKEN:
        raise HTTPException(status_code=503, detail="На сервере не настроен TRENDLY_BOT_TOKEN")
    try:
        pairs = dict(parse_qsl(init_data, keep_blank_values=True))
        supplied_hash = pairs.pop("hash", "")
        if not supplied_hash:
            raise ValueError("missing hash")
        auth_date = int(pairs.get("auth_date", "0"))
        if auth_date <= 0 or abs(int(time.time()) - auth_date) > MAX_INIT_DATA_AGE:
            raise ValueError("expired auth data")
        data_check_string = "\n".join(f"{k}={v}" for k, v in sorted(pairs.items()))
        secret_key = hmac.new(b"WebAppData", BOT_TOKEN.encode(), hashlib.sha256).digest()
        calculated_hash = hmac.new(secret_key, data_check_string.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(calculated_hash, supplied_hash):
            raise ValueError("invalid hash")
        user_data = json.loads(pairs.get("user", "{}"))
        if not user_data.get("id"):
            raise ValueError("missing user id")
        return user_data
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=401, detail="Не удалось подтвердить Telegram-пользователя")


def get_current_user(authorization: Optional[str] = Header(default=None), x_demo_user: Optional[str] = Header(default=None)) -> dict[str, Any]:
    telegram_user: dict[str, Any]
    if authorization and authorization.startswith("tma "):
        telegram_user = validate_telegram_init_data(authorization[4:].strip())
        telegram_id = str(telegram_user["id"])
        username = str(telegram_user.get("username") or "")[:64]
        first_name = str(telegram_user.get("first_name") or "Пользователь")[:80]
        photo_url = str(telegram_user.get("photo_url") or "")[:500]
    elif DEV_MODE and x_demo_user:
        demo_name = re.sub(r"[^\wА-Яа-яЁё.-]", "", x_demo_user.strip(), flags=re.UNICODE)[:40] or "demo"
        telegram_id = f"dev:{demo_name.lower()}"
        username = demo_name.lower()
        first_name = "Администратор" if demo_name.lower() == "admin" else "Демо-пользователь"
        photo_url = ""
    else:
        raise HTTPException(status_code=401, detail="Откройте TRENDLY через Telegram")

    role = "admin" if telegram_id in ADMIN_IDS or (DEV_MODE and DEV_ADMIN and telegram_id == "dev:admin") else "user"
    now = utc_now()
    with db_conn() as db:
        db.execute("""INSERT INTO users(telegram_id,username,first_name,photo_url,role,created_at,last_seen_at)
                      VALUES(?,?,?,?,?,?,?)
                      ON CONFLICT(telegram_id) DO UPDATE SET
                      username=excluded.username, first_name=excluded.first_name,
                      photo_url=excluded.photo_url, role=excluded.role,
                      last_seen_at=excluded.last_seen_at""",
                   (telegram_id, username, first_name, photo_url, role, now, now))
        user = row_dict(db.execute("SELECT * FROM users WHERE telegram_id=?", (telegram_id,)).fetchone())
    return user or {}


def require_admin(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Недостаточно прав")
    return user


def public_user(user: dict[str, Any]) -> dict[str, Any]:
    return {"id": user["id"], "telegram_id": user["telegram_id"], "username": user["username"],
            "first_name": user["first_name"], "photo_url": user["photo_url"], "role": user["role"], "plan": user["plan"]}


# ------------------------------ Schemas -----------------------------------

class TrendCreate(BaseModel):
    title: str = Field(min_length=2, max_length=120)
    category: str = Field(min_length=2, max_length=80)
    summary: str = Field(min_length=5, max_length=1200)
    growth_pct: Optional[float] = Field(default=None, ge=-100, le=10000)
    market_share_pct: Optional[float] = Field(default=None, ge=0, le=100)
    period: str = Field(default="", max_length=160)
    source_name: str = Field(min_length=2, max_length=160)
    source_url: str = Field(default="", max_length=500)
    source_date: str = Field(min_length=8, max_length=30)
    data_type: str = Field(default="hypothesis", pattern="^(category_stat|hypothesis|sku_signal)$")
    status: str = Field(default="published", pattern="^(published|draft)$")
    tags: list[str] = Field(default_factory=list, max_length=12)

    @field_validator("source_url")
    @classmethod
    def valid_url(cls, value: str) -> str:
        if value and not value.startswith(("https://", "http://")):
            raise ValueError("Ссылка должна начинаться с http:// или https://")
        return value


class SupplierCreate(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    category: str = Field(default="", max_length=80)
    city: str = Field(default="", max_length=80)
    description: str = Field(default="", max_length=1000)
    min_order: str = Field(default="", max_length=120)
    delivery: str = Field(default="", max_length=160)
    contact: str = Field(default="", max_length=160)
    website: str = Field(default="", max_length=300)

    @field_validator("website")
    @classmethod
    def valid_website(cls, value: str) -> str:
        if value and not value.startswith(("https://", "http://")):
            raise ValueError("Ссылка должна начинаться с http:// или https://")
        return value


class PostCreate(BaseModel):
    title: str = Field(min_length=4, max_length=140)
    body: str = Field(min_length=5, max_length=3000)
    category: str = Field(default="Общее", max_length=60)


class CommentCreate(BaseModel):
    body: str = Field(min_length=2, max_length=1500)


class MessageCreate(BaseModel):
    room: str = Field(pattern="^(general|marketplaces|sourcing|avito)$")
    body: str = Field(min_length=1, max_length=1500)


class ProductCreate(BaseModel):
    title: str = Field(min_length=2, max_length=120)
    category: str = Field(default="", max_length=80)
    channel: str = Field(default="Другое", max_length=60)
    unit_cost: float = Field(ge=0, le=100000000)
    price: float = Field(gt=0, le=100000000)
    logistics: float = Field(default=0, ge=0, le=100000000)
    commission_pct: float = Field(default=0, ge=0, le=100)
    ads_per_unit: float = Field(default=0, ge=0, le=100000000)
    tax_pct: float = Field(default=0, ge=0, le=100)
    returns_pct: float = Field(default=0, ge=0, le=100)
    stock: int = Field(default=0, ge=0, le=100000000)
    units_sold: int = Field(default=0, ge=0, le=100000000)


class GenerateCopy(BaseModel):
    mode: str = Field(default="listing", pattern="^(listing|title|reply|offer)$")
    product: str = Field(min_length=2, max_length=120)
    audience: str = Field(default="", max_length=180)
    features: str = Field(default="", max_length=600)
    tone: str = Field(default="Уверенный и понятный", max_length=80)
    platform: str = Field(default="Avito", max_length=50)


class DropshipListingCreate(BaseModel):
    catalog_product_id: int = Field(gt=0)
    channel: str = Field(default="Avito", pattern="^(Avito|Telegram|Wildberries|Ozon|Свой магазин)$")
    selling_price: float = Field(default=0, ge=0, le=100000000)
    title_override: str = Field(default="", max_length=140)


class DropshipOrderCreate(BaseModel):
    listing_id: int = Field(gt=0)
    external_order_ref: str = Field(min_length=2, max_length=100)
    marketplace_listing_url: str = Field(default="", max_length=500)
    variant_id: str = Field(min_length=5, max_length=100)
    variant_sku: str = Field(default="", max_length=100)
    variant_name: str = Field(default="", max_length=150)
    quantity: int = Field(default=1, ge=1, le=100)
    sale_price: float = Field(gt=0, le=100000000)
    sale_currency: str = Field(default="RUB", pattern="^[A-Z]{3}$")
    shipping_cost_usd: float = Field(default=0, ge=0, le=100000)
    logistic_name: str = Field(min_length=2, max_length=100)
    origin_country: str = Field(default="CN", min_length=2, max_length=2)
    destination_country: str = Field(min_length=2, max_length=2)
    buyer_name: str = Field(min_length=2, max_length=100)
    buyer_email: str = Field(default="", max_length=120)
    buyer_phone: str = Field(default="", max_length=40)
    buyer_zip: str = Field(default="", max_length=30)
    buyer_province: str = Field(default="", max_length=100)
    buyer_city: str = Field(min_length=2, max_length=100)
    buyer_county: str = Field(default="", max_length=100)
    buyer_address: str = Field(min_length=4, max_length=200)
    buyer_address2: str = Field(default="", max_length=200)
    buyer_data_consent: bool = Field(default=False)

    @field_validator("marketplace_listing_url")
    @classmethod
    def valid_listing_url(cls, value: str) -> str:
        if value and not value.startswith(("https://", "http://")):
            raise ValueError("Ссылка на объявление должна начинаться с http:// или https://")
        return value


# ------------------------------ Helpers -----------------------------------

def trend_payload(row: sqlite3.Row, saved: bool = False) -> dict[str, Any]:
    result = dict(row)
    try:
        result["tags"] = json.loads(result.get("tags") or "[]")
    except Exception:
        result["tags"] = []
    result["saved"] = saved
    result["growth_pct"] = round(result["growth_pct"], 1) if result.get("growth_pct") is not None else None
    result["market_share_pct"] = round(result["market_share_pct"], 1) if result.get("market_share_pct") is not None else None
    result["data_label"] = {"category_stat": "Статистика категории", "hypothesis": "Гипотеза для проверки", "sku_signal": "Сигнал по товару"}.get(result.get("data_type"), "Данные")
    return result


def product_payload(row: sqlite3.Row) -> dict[str, Any]:
    item = dict(row)
    p = float(item["price"])
    variable = (p * float(item["commission_pct"]) / 100) + (p * float(item["tax_pct"]) / 100) + (p * float(item["returns_pct"]) / 100)
    costs = float(item["unit_cost"]) + float(item["logistics"]) + float(item["ads_per_unit"])
    unit_profit = p - variable - costs
    item["unit_profit"] = round(unit_profit, 2)
    item["margin_pct"] = round(unit_profit / p * 100, 1) if p else 0
    item["estimated_stock_value"] = round(float(item["unit_cost"]) * int(item["stock"]), 2)
    item["total_sales_estimate"] = round(p * int(item["units_sold"]), 2)
    item["total_profit_estimate"] = round(unit_profit * int(item["units_sold"]), 2)
    return item


def clean_text(value: str) -> str:
    return value.strip()


# ------------------------------ API ---------------------------------------

@app.get("/api/health")
def health() -> dict[str, Any]:
    return {"ok": True, "app": "TRENDLY", "version": APP_VERSION, "time": utc_now(), "dev_mode": DEV_MODE}


@app.get("/api/me")
def me(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    return {"user": public_user(user), "dev_mode": DEV_MODE}


@app.get("/api/dashboard")
def dashboard(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    with db_conn() as db:
        trend_count = db.execute("SELECT COUNT(*) FROM trends WHERE status='published'").fetchone()[0]
        saved_count = db.execute("SELECT COUNT(*) FROM watchlist WHERE user_id=?", (user["id"],)).fetchone()[0]
        product_count = db.execute("SELECT COUNT(*) FROM products WHERE user_id=?", (user["id"],)).fetchone()[0]
        post_count = db.execute("SELECT COUNT(*) FROM posts").fetchone()[0]
        trends = db.execute("SELECT * FROM trends WHERE status='published' ORDER BY CASE data_type WHEN 'category_stat' THEN 0 ELSE 1 END, COALESCE(growth_pct,0) DESC LIMIT 6").fetchall()
        saved_ids = {r[0] for r in db.execute("SELECT trend_id FROM watchlist WHERE user_id=?", (user["id"],)).fetchall()}
        products = db.execute("SELECT * FROM products WHERE user_id=? ORDER BY created_at DESC LIMIT 6", (user["id"],)).fetchall()
    return {"stats": {"trend_count": trend_count, "saved_count": saved_count, "product_count": product_count, "community_posts": post_count},
            "trends": [trend_payload(r, r["id"] in saved_ids) for r in trends],
            "products": [product_payload(r) for r in products]}


@app.get("/api/trends")
def get_trends(q: str = "", category: str = "Все", kind: str = "all", user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    sql = "SELECT * FROM trends WHERE status='published'"
    args: list[Any] = []
    if q.strip():
        sql += " AND (title LIKE ? OR category LIKE ? OR summary LIKE ? OR tags LIKE ?)"
        like = f"%{q.strip()[:80]}%"
        args += [like, like, like, like]
    if category and category != "Все":
        sql += " AND category=?"
        args.append(category)
    if kind == "verified":
        sql += " AND data_type='category_stat'"
    elif kind == "ideas":
        sql += " AND data_type='hypothesis'"
    sql += " ORDER BY CASE data_type WHEN 'category_stat' THEN 0 WHEN 'sku_signal' THEN 1 ELSE 2 END, COALESCE(growth_pct,0) DESC, id DESC"
    with db_conn() as db:
        rows = db.execute(sql, args).fetchall()
        saved_ids = {r[0] for r in db.execute("SELECT trend_id FROM watchlist WHERE user_id=?", (user["id"],)).fetchall()}
        categories = [r[0] for r in db.execute("SELECT DISTINCT category FROM trends WHERE status='published' ORDER BY category").fetchall()]
    return {"items": [trend_payload(r, r["id"] in saved_ids) for r in rows], "categories": categories}


@app.post("/api/watchlist/{trend_id}")
def toggle_watchlist(trend_id: int, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    with db_conn() as db:
        exists = db.execute("SELECT 1 FROM trends WHERE id=? AND status='published'", (trend_id,)).fetchone()
        if not exists:
            raise HTTPException(status_code=404, detail="Карточка не найдена")
        saved = db.execute("SELECT 1 FROM watchlist WHERE user_id=? AND trend_id=?", (user["id"], trend_id)).fetchone()
        if saved:
            db.execute("DELETE FROM watchlist WHERE user_id=? AND trend_id=?", (user["id"], trend_id))
            is_saved = False
        else:
            db.execute("INSERT INTO watchlist(user_id,trend_id,created_at) VALUES(?,?,?)", (user["id"], trend_id, utc_now()))
            is_saved = True
    return {"saved": is_saved}


@app.get("/api/watchlist")
def get_watchlist(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    with db_conn() as db:
        rows = db.execute("SELECT t.* FROM trends t JOIN watchlist w ON w.trend_id=t.id WHERE w.user_id=? ORDER BY w.created_at DESC", (user["id"],)).fetchall()
    return {"items": [trend_payload(r, True) for r in rows]}


@app.get("/api/suppliers")
def get_suppliers(q: str = "", user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    with db_conn() as db:
        if q.strip():
            like = f"%{q.strip()[:80]}%"
            rows = db.execute("SELECT * FROM suppliers WHERE status='approved' AND (name LIKE ? OR category LIKE ? OR city LIKE ?) ORDER BY verified DESC,id DESC", (like, like, like)).fetchall()
        else:
            rows = db.execute("SELECT * FROM suppliers WHERE status='approved' ORDER BY verified DESC,id DESC").fetchall()
    return {"items": [dict(r) for r in rows], "note": "Публикуются только поставщики, прошедшие модерацию TRENDLY. Проверка не гарантирует качество каждой поставки."}


@app.post("/api/suppliers", status_code=201)
def submit_supplier(payload: SupplierCreate, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    with db_conn() as db:
        cur = db.execute("""INSERT INTO suppliers(name,category,city,description,min_order,delivery,contact,website,verified,status,created_by,created_at)
            VALUES(?,?,?,?,?,?,?,?,0,'pending',?,?)""",
            (payload.name, payload.category, payload.city, payload.description, payload.min_order, payload.delivery, payload.contact, payload.website, user["id"], utc_now()))
        supplier_id = cur.lastrowid
    return {"ok": True, "id": supplier_id, "status": "pending", "message": "Поставщик отправлен на модерацию"}


@app.get("/api/posts")
def get_posts(q: str = "", user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    with db_conn() as db:
        if q.strip():
            like = f"%{q.strip()[:80]}%"
            rows = db.execute("""SELECT p.*,u.first_name,u.username,u.role,(SELECT COUNT(*) FROM comments c WHERE c.post_id=p.id) comments_count
                FROM posts p JOIN users u ON u.id=p.user_id WHERE p.title LIKE ? OR p.body LIKE ? OR p.category LIKE ?
                ORDER BY p.is_pinned DESC,p.created_at DESC LIMIT 80""", (like, like, like)).fetchall()
        else:
            rows = db.execute("""SELECT p.*,u.first_name,u.username,u.role,(SELECT COUNT(*) FROM comments c WHERE c.post_id=p.id) comments_count
                FROM posts p JOIN users u ON u.id=p.user_id ORDER BY p.is_pinned DESC,p.created_at DESC LIMIT 80""").fetchall()
        items = [dict(r) for r in rows]
    return {"items": items}


@app.post("/api/posts", status_code=201)
def create_post(payload: PostCreate, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    with db_conn() as db:
        cur = db.execute("INSERT INTO posts(user_id,title,body,category,created_at) VALUES(?,?,?,?,?)",
                         (user["id"], clean_text(payload.title), clean_text(payload.body), payload.category, utc_now()))
        post_id = cur.lastrowid
    return {"ok": True, "id": post_id}


@app.get("/api/posts/{post_id}/comments")
def get_comments(post_id: int, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    with db_conn() as db:
        exists = db.execute("SELECT 1 FROM posts WHERE id=?", (post_id,)).fetchone()
        if not exists:
            raise HTTPException(status_code=404, detail="Обсуждение не найдено")
        rows = db.execute("""SELECT c.*,u.first_name,u.username,u.role FROM comments c JOIN users u ON u.id=c.user_id
                             WHERE c.post_id=? ORDER BY c.created_at ASC LIMIT 150""", (post_id,)).fetchall()
    return {"items": [dict(r) for r in rows]}


@app.post("/api/posts/{post_id}/comments", status_code=201)
def create_comment(post_id: int, payload: CommentCreate, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    with db_conn() as db:
        if not db.execute("SELECT 1 FROM posts WHERE id=?", (post_id,)).fetchone():
            raise HTTPException(status_code=404, detail="Обсуждение не найдено")
        cur = db.execute("INSERT INTO comments(post_id,user_id,body,created_at) VALUES(?,?,?,?)", (post_id, user["id"], clean_text(payload.body), utc_now()))
    return {"ok": True, "id": cur.lastrowid}


ROOMS = [
    {"id": "general", "title": "Общий", "description": "Знакомства и любые вопросы"},
    {"id": "marketplaces", "title": "WB / Ozon", "description": "Маркетплейсы и алгоритмы"},
    {"id": "sourcing", "title": "Закупки", "description": "Поставщики и логистика"},
    {"id": "avito", "title": "Avito / Telegram", "description": "Продажи вне маркетплейсов"},
]


@app.get("/api/chat/rooms")
def chat_rooms(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    with db_conn() as db:
        counts = {r[0]: r[1] for r in db.execute("SELECT room,COUNT(*) FROM chat_messages GROUP BY room").fetchall()}
    return {"items": [{**r, "messages": counts.get(r["id"], 0)} for r in ROOMS]}


@app.get("/api/chat/messages")
def get_messages(room: str = "general", after_id: int = 0, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    if room not in {r["id"] for r in ROOMS}:
        raise HTTPException(status_code=400, detail="Неизвестная комната")
    with db_conn() as db:
        rows = db.execute("""SELECT m.*,u.first_name,u.username,u.role FROM chat_messages m JOIN users u ON u.id=m.user_id
                            WHERE m.room=? AND m.id>? ORDER BY m.id DESC LIMIT 100""", (room, after_id)).fetchall()
    return {"items": [dict(r) for r in reversed(rows)]}


@app.post("/api/chat/messages", status_code=201)
def send_message(payload: MessageCreate, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    body = clean_text(payload.body)
    if not body:
        raise HTTPException(status_code=400, detail="Сообщение пустое")
    with db_conn() as db:
        cur = db.execute("INSERT INTO chat_messages(room,user_id,body,created_at) VALUES(?,?,?,?)", (payload.room, user["id"], body, utc_now()))
    return {"ok": True, "id": cur.lastrowid}


@app.get("/api/products")
def get_products(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    with db_conn() as db:
        rows = db.execute("SELECT * FROM products WHERE user_id=? ORDER BY created_at DESC", (user["id"],)).fetchall()
    items = [product_payload(r) for r in rows]
    return {"items": items, "totals": {"stock_value": round(sum(i["estimated_stock_value"] for i in items), 2),
                                         "sales_estimate": round(sum(i["total_sales_estimate"] for i in items), 2),
                                         "profit_estimate": round(sum(i["total_profit_estimate"] for i in items), 2)}}


@app.post("/api/products", status_code=201)
def create_product(payload: ProductCreate, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    if payload.commission_pct + payload.tax_pct + payload.returns_pct > 100:
        raise HTTPException(status_code=400, detail="Сумма комиссий, налога и возвратов не может превышать 100%")
    with db_conn() as db:
        cur = db.execute("""INSERT INTO products(user_id,title,category,channel,unit_cost,price,logistics,commission_pct,ads_per_unit,tax_pct,returns_pct,stock,units_sold,created_at)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (user["id"], payload.title, payload.category, payload.channel, payload.unit_cost, payload.price, payload.logistics,
             payload.commission_pct, payload.ads_per_unit, payload.tax_pct, payload.returns_pct, payload.stock, payload.units_sold, utc_now()))
        row = db.execute("SELECT * FROM products WHERE id=?", (cur.lastrowid,)).fetchone()
    return {"ok": True, "item": product_payload(row)}


@app.patch("/api/products/{product_id}")
def update_product(product_id: int, payload: ProductCreate, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    if payload.commission_pct + payload.tax_pct + payload.returns_pct > 100:
        raise HTTPException(status_code=400, detail="Сумма комиссий, налога и возвратов не может превышать 100%")
    with db_conn() as db:
        cur = db.execute("""UPDATE products SET title=?,category=?,channel=?,unit_cost=?,price=?,logistics=?,commission_pct=?,ads_per_unit=?,tax_pct=?,returns_pct=?,stock=?,units_sold=?
                           WHERE id=? AND user_id=?""",
            (payload.title, payload.category, payload.channel, payload.unit_cost, payload.price, payload.logistics,
             payload.commission_pct, payload.ads_per_unit, payload.tax_pct, payload.returns_pct, payload.stock, payload.units_sold,
             product_id, user["id"]))
        if not cur.rowcount:
            raise HTTPException(status_code=404, detail="Товар не найден")
        row = db.execute("SELECT * FROM products WHERE id=?", (product_id,)).fetchone()
    return {"ok": True, "item": product_payload(row)}


@app.delete("/api/products/{product_id}")
def delete_product(product_id: int, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    with db_conn() as db:
        cur = db.execute("DELETE FROM products WHERE id=? AND user_id=?", (product_id, user["id"]))
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Товар не найден")
    return {"ok": True}


@app.post("/api/tools/generate-copy")
def generate_copy(payload: GenerateCopy, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    """Rule-based copy helper. It does not pretend to be an LLM/API integration."""
    product = clean_text(payload.product)
    audience = clean_text(payload.audience) or "покупателей, которым важны качество и удобство"
    features = clean_text(payload.features)
    platform = clean_text(payload.platform)
    tone = clean_text(payload.tone)
    facts = features if features else "практичность, понятные характеристики и удобство использования"
    if payload.mode == "title":
        text = f"{product} — {facts.split(',')[0].strip().capitalize()}"
        text = text[:110]
    elif payload.mode == "reply":
        text = (f"Здравствуйте! Спасибо за интерес к товару «{product}». "
                f"Готовы уточнить характеристики, наличие и условия доставки. "
                "Напишите, пожалуйста, что именно важно для вас — поможем подобрать подходящий вариант.")
    elif payload.mode == "offer":
        text = (f"Предложение для {audience}: «{product}». "
                f"Основные преимущества: {facts}. "
                "Перед публикацией добавьте точные характеристики, комплектность, гарантию и реальные условия доставки.")
    else:
        text = (f"{product}\n\nПодойдёт тем, кто ищет {audience}.\n\n"
                f"Что стоит отметить: {facts}.\n\n"
                "Перед размещением проверьте комплектацию, материалы, размеры и условия гарантии. "
                "Не добавляйте характеристики, которых нет у поставщика.\n\n"
                f"Площадка: {platform}. Тон: {tone}.")
    return {"text": text, "mode": payload.mode, "engine": "template", "notice": "Это шаблонный конструктор, а не подключённая генеративная нейросеть. Проверьте все характеристики перед публикацией."}


# ------------------------------ Admin --------------------------------------

@app.get("/api/admin/overview")
def admin_overview(admin: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    with db_conn() as db:
        stats = {
            "users": db.execute("SELECT COUNT(*) FROM users WHERE telegram_id NOT LIKE 'system:%'").fetchone()[0],
            "trends": db.execute("SELECT COUNT(*) FROM trends WHERE status='published'").fetchone()[0],
            "drafts": db.execute("SELECT COUNT(*) FROM trends WHERE status='draft'").fetchone()[0],
            "pending_suppliers": db.execute("SELECT COUNT(*) FROM suppliers WHERE status='pending'").fetchone()[0],
            "posts": db.execute("SELECT COUNT(*) FROM posts").fetchone()[0],
            "messages": db.execute("SELECT COUNT(*) FROM chat_messages").fetchone()[0],
        }
        pending = [dict(r) for r in db.execute("SELECT * FROM suppliers WHERE status='pending' ORDER BY created_at DESC LIMIT 100").fetchall()]
        drafts = [trend_payload(r) for r in db.execute("SELECT * FROM trends WHERE status='draft' ORDER BY created_at DESC LIMIT 50").fetchall()]
    return {"stats": stats, "pending_suppliers": pending, "drafts": drafts}


@app.post("/api/admin/trends", status_code=201)
def admin_create_trend(payload: TrendCreate, admin: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    if payload.data_type == "category_stat" and not payload.source_url:
        raise HTTPException(status_code=400, detail="Для статистики категории добавьте ссылку на источник")
    with db_conn() as db:
        cur = db.execute("""INSERT INTO trends(title,category,summary,growth_pct,market_share_pct,period,source_name,source_url,source_date,data_type,status,tags,created_at,updated_at)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (payload.title, payload.category, payload.summary, payload.growth_pct, payload.market_share_pct, payload.period,
             payload.source_name, payload.source_url, payload.source_date, payload.data_type, payload.status,
             json.dumps(payload.tags, ensure_ascii=False), utc_now(), utc_now()))
        row = db.execute("SELECT * FROM trends WHERE id=?", (cur.lastrowid,)).fetchone()
    return {"ok": True, "item": trend_payload(row)}


@app.patch("/api/admin/trends/{trend_id}/status")
def admin_trend_status(trend_id: int, status: str = Query(pattern="^(published|draft)$"), admin: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    with db_conn() as db:
        cur = db.execute("UPDATE trends SET status=?,updated_at=? WHERE id=?", (status, utc_now(), trend_id))
        if not cur.rowcount:
            raise HTTPException(status_code=404, detail="Карточка не найдена")
    return {"ok": True, "status": status}


@app.delete("/api/admin/trends/{trend_id}")
def admin_delete_trend(trend_id: int, admin: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    with db_conn() as db:
        db.execute("DELETE FROM watchlist WHERE trend_id=?", (trend_id,))
        cur = db.execute("DELETE FROM trends WHERE id=?", (trend_id,))
        if not cur.rowcount:
            raise HTTPException(status_code=404, detail="Карточка не найдена")
    return {"ok": True}


@app.patch("/api/admin/suppliers/{supplier_id}/verify")
def admin_verify_supplier(supplier_id: int, verified: bool = True, admin: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    with db_conn() as db:
        cur = db.execute("UPDATE suppliers SET status='approved',verified=? WHERE id=?", (1 if verified else 0, supplier_id))
        if not cur.rowcount:
            raise HTTPException(status_code=404, detail="Поставщик не найден")
    return {"ok": True, "verified": verified}


@app.delete("/api/admin/suppliers/{supplier_id}")
def admin_delete_supplier(supplier_id: int, admin: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    with db_conn() as db:
        cur = db.execute("DELETE FROM suppliers WHERE id=?", (supplier_id,))
        if not cur.rowcount:
            raise HTTPException(status_code=404, detail="Поставщик не найден")
    return {"ok": True}


@app.delete("/api/admin/posts/{post_id}")
def admin_delete_post(post_id: int, admin: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    with db_conn() as db:
        cur = db.execute("DELETE FROM posts WHERE id=?", (post_id,))
        if not cur.rowcount:
            raise HTTPException(status_code=404, detail="Обсуждение не найдено")
    return {"ok": True}


# ------------------------------ Static app --------------------------------

# ------------------------ Dropshipping / CJ connector ---------------------

def _flatten_cj_products(data: Any) -> list[dict[str, Any]]:
    if isinstance(data, list):
        return [x for x in data if isinstance(x, dict)]
    if not isinstance(data, dict):
        return []
    content = data.get("content") or data.get("list") or []
    result: list[dict[str, Any]] = []
    if isinstance(content, list):
        for group in content:
            if isinstance(group, dict) and isinstance(group.get("productList"), list):
                result.extend(x for x in group["productList"] if isinstance(x, dict))
            elif isinstance(group, dict) and (group.get("id") or group.get("pid")):
                result.append(group)
    if not result and isinstance(data.get("productList"), list):
        result = [x for x in data["productList"] if isinstance(x, dict)]
    return result


def _catalog_product_payload(row: sqlite3.Row) -> dict[str, Any]:
    item = dict(row)
    try:
        item["video_urls"] = json.loads(item.get("video_urls") or "[]")
    except Exception:
        item["video_urls"] = []
    try:
        raw = json.loads(item.get("raw_json") or "{}")
    except Exception:
        raw = {}
    attribute_keys = {
        "brandName": "Бренд", "material": "Материал", "productWeight": "Вес",
        "weight": "Вес", "productLength": "Длина", "productWidth": "Ширина",
        "productHeight": "Высота", "originCountry": "Страна происхождения",
        "packageSize": "Размер упаковки", "productModel": "Модель",
    }
    item["attributes"] = [{"label": label, "value": str(raw[key])[:180]}
                           for key, label in attribute_keys.items()
                           if isinstance(raw, dict) and raw.get(key) not in (None, "", [], {})]
    item.pop("raw_json", None)
    item["provider_label"] = "CJdropshipping" if item.get("provider") == "cj" else item.get("provider", "")
    item["is_live"] = bool(item.get("provider") == "cj" and item.get("active"))
    return item


def _safe_https_url(value: Any) -> str:
    value = str(value or "").strip()
    return value if value.startswith("https://") else ""


def _extract_variant_list(data: Any) -> list[dict[str, Any]]:
    if isinstance(data, list):
        return [x for x in data if isinstance(x, dict)]
    if isinstance(data, dict):
        for key in ("variants", "variantList", "list", "content"):
            if isinstance(data.get(key), list):
                return [x for x in data[key] if isinstance(x, dict)]
    return []


def _extract_logistics_rows(data: Any) -> list[dict[str, Any]]:
    if isinstance(data, list):
        return [x for x in data if isinstance(x, dict)]
    if isinstance(data, dict):
        for key in ("list", "freightList", "logisticList", "logistics", "content", "shippingList"):
            if isinstance(data.get(key), list):
                return [x for x in data[key] if isinstance(x, dict)]
    return []


def _logistic_name(item: dict[str, Any]) -> str:
    option = item.get("option") if isinstance(item.get("option"), dict) else {}
    channel = item.get("channel") if isinstance(item.get("channel"), dict) else {}
    return str(item.get("logisticName") or option.get("enName") or channel.get("enName") or "").strip()


def _logistic_price(item: dict[str, Any]) -> float:
    for key in ("totalPostageFee", "wrapPostage", "logisticPrice", "postage", "price", "cost"):
        value = item.get(key)
        if value is not None:
            try:
                return max(0.0, float(str(value).replace("$", "").strip()))
            except (TypeError, ValueError):
                continue
    return 0.0


def _extract_inventory_for_variant(data: Any, variant_id: str, variant_sku: str = "") -> int | None:
    """Return a fresh provider inventory value when the response identifies the variant."""
    quantity_keys = ("availableInventory", "availableStock", "inventoryNum", "totalInventory",
                     "totalVerifiedInventory", "warehouseInventoryNum", "stockCount", "stock", "quantity")
    id_keys = ("vid", "variantId", "variant_id", "variantID")
    sku_keys = ("variantSku", "sku", "variantSKU")
    if isinstance(data, list):
        for item in data:
            value = _extract_inventory_for_variant(item, variant_id, variant_sku)
            if value is not None:
                return value
        return None
    if not isinstance(data, dict):
        return None
    item_id = next((str(data.get(k) or "") for k in id_keys if data.get(k) is not None), "")
    item_sku = next((str(data.get(k) or "") for k in sku_keys if data.get(k) is not None), "")
    matches = (item_id and item_id == variant_id) or (variant_sku and item_sku and item_sku == variant_sku)
    if matches:
        for key in quantity_keys:
            if data.get(key) is not None:
                try:
                    return max(0, int(float(data[key])))
                except (TypeError, ValueError):
                    pass
    # Some CJ responses return a single product-wide inventory counter.
    if not item_id and not item_sku:
        for key in quantity_keys:
            if data.get(key) is not None:
                try:
                    return max(0, int(float(data[key])))
                except (TypeError, ValueError):
                    pass
    for key in ("data", "list", "content", "inventoryList", "variants", "variantList", "warehouseInventory"):
        if key in data:
            value = _extract_inventory_for_variant(data[key], variant_id, variant_sku)
            if value is not None:
                return value
    return None


def _cj_error(exc: CJError) -> HTTPException:
    detail = str(exc)
    if exc.code:
        detail += f" (код CJ: {exc.code})"
    if exc.request_id:
        detail += f" · запрос: {exc.request_id}"
    return HTTPException(status_code=503 if isinstance(exc, CJNotConfigured) else 502, detail=detail)


@app.get("/api/dropship/status")
def dropship_status(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    with db_conn() as db:
        count = db.execute("SELECT COUNT(*) FROM catalog_products WHERE active=1 AND provider='cj'").fetchone()[0]
        state_row = db.execute("SELECT * FROM provider_sync_state WHERE provider='cj'").fetchone()
    state_data = dict(state_row) if state_row else {}
    return {
        "provider": "CJdropshipping",
        "configured": cj_client.configured,
        "connected": bool(cj_client.configured and count > 0),
        "products_count": count,
        "last_sync_at": state_data.get("last_sync_at") or "",
        "auto_sync_minutes": CJ_AUTO_SYNC_MINUTES,
        "last_error": state_data.get("last_error") or "",
        "api_docs": "https://developers.cjdropshipping.com/",
        "note": "Каталог обновляется с официального CJ API. Остатки и стоимость могут меняться; проверка перед отправкой заказа обязательна.",
    }


@app.get("/api/dropship/products")
def dropship_products(q: str = "", category: str = "Все", page: int = 1,
                     limit: int = 30, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    page = max(1, min(page, 1000)); limit = max(1, min(limit, 60))
    where = ["active=1", "provider='cj'"]
    args: list[Any] = []
    if q.strip():
        like = f"%{q.strip()[:80]}%"
        where.append("(title LIKE ? OR source_sku LIKE ? OR category LIKE ? OR description LIKE ?)")
        args.extend([like, like, like, like])
    if category and category != "Все":
        where.append("category=?"); args.append(category)
    clause = " AND ".join(where)
    with db_conn() as db:
        total = db.execute(f"SELECT COUNT(*) FROM catalog_products WHERE {clause}", args).fetchone()[0]
        rows = db.execute(f"SELECT * FROM catalog_products WHERE {clause} ORDER BY stock_count DESC, synced_at DESC LIMIT ? OFFSET ?",
                          args + [limit, (page-1)*limit]).fetchall()
        categories = [r[0] for r in db.execute("SELECT DISTINCT category FROM catalog_products WHERE active=1 AND provider='cj' AND category<>'' ORDER BY category").fetchall()]
    return {"items": [_catalog_product_payload(r) for r in rows], "total": total, "page": page,
            "pages": (total + limit - 1) // limit, "categories": categories}


@app.get("/api/dropship/products/{product_id}/variants")
def dropship_variants(product_id: int, country_code: str = "", user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    with db_conn() as db:
        product = db.execute("SELECT * FROM catalog_products WHERE id=? AND active=1 AND provider='cj'", (product_id,)).fetchone()
    if not product:
        raise HTTPException(status_code=404, detail="Товар не найден в каталоге TRENDLY")
    try:
        data = cj_client.variants(product["provider_product_id"], country_code.upper() if country_code else "")
        variants = _extract_variant_list(data)
        return {"items": [{
            "variant_id": str(v.get("vid") or v.get("variantId") or ""),
            "sku": str(v.get("variantSku") or v.get("sku") or ""),
            "name": str(v.get("variantNameEn") or v.get("variantName") or v.get("variantKey") or "Вариант"),
            "image_url": _safe_https_url(v.get("variantImage")),
            "price_usd": float(v.get("variantSellPrice") or v.get("sellPrice") or product["price_usd"] or 0),
            "weight": v.get("variantWeight"),
        } for v in variants if v.get("vid") or v.get("variantId")]}
    except CJError as exc:
        raise _cj_error(exc)


@app.get("/api/dropship/products/{product_id}/shipping-options")
def dropship_shipping_options(product_id: int, variant_id: str, quantity: int = 1,
                             to_country: str = "RU", from_country: str = "CN", zip_code: str = "",
                             user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    if quantity < 1 or quantity > 100:
        raise HTTPException(status_code=422, detail="Количество должно быть от 1 до 100")
    with db_conn() as db:
        product = db.execute("SELECT provider_product_id FROM catalog_products WHERE id=? AND active=1 AND provider='cj'", (product_id,)).fetchone()
    if not product:
        raise HTTPException(status_code=404, detail="Товар не найден")
    try:
        valid_variants = _extract_variant_list(cj_client.variants(product["provider_product_id"], from_country.upper()))
        if not any(str(v.get("vid") or v.get("variantId") or "") == variant_id for v in valid_variants):
            raise HTTPException(status_code=422, detail="Выбранный вариант не найден для указанного склада")
        data = cj_client.shipping_options(variant_id=variant_id, quantity=quantity,
                                          from_country=from_country, to_country=to_country, zip_code=zip_code)
        rows = _extract_logistics_rows(data)
        return {"items": [{
            "name": _logistic_name(x) or "Доставка CJ",
            "price_usd": _logistic_price(x),
            "delivery_days": str(x.get("logisticAging") or x.get("arrivalTime") or "Уточняется"),
            "warning": str(x.get("message") or ""),
        } for x in rows if not x.get("error")], "currency": "USD"}
    except HTTPException:
        raise
    except CJError as exc:
        raise _cj_error(exc)


@app.post("/api/dropship/listings", status_code=201)
def create_dropship_listing(payload: DropshipListingCreate, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    with db_conn() as db:
        product = db.execute("SELECT * FROM catalog_products WHERE id=? AND active=1 AND provider='cj'", (payload.catalog_product_id,)).fetchone()
        if not product:
            raise HTTPException(status_code=404, detail="Эта позиция недоступна для дропшиппинга")
        now = utc_now()
        db.execute("""INSERT INTO seller_listings(user_id,catalog_product_id,channel,selling_price,title_override,created_at,updated_at)
                      VALUES(?,?,?,?,?,?,?) ON CONFLICT(user_id,catalog_product_id,channel) DO UPDATE SET
                      selling_price=excluded.selling_price,title_override=excluded.title_override,updated_at=excluded.updated_at""",
                   (user["id"], payload.catalog_product_id, payload.channel, payload.selling_price, payload.title_override, now, now))
        row = db.execute("SELECT * FROM seller_listings WHERE user_id=? AND catalog_product_id=? AND channel=?",
                         (user["id"], payload.catalog_product_id, payload.channel)).fetchone()
    return {"ok": True, "listing": dict(row), "message": "Товар добавлен в твой каталог. Перед публикацией проверь цену, варианты и правила площадки."}


@app.get("/api/dropship/listings")
def get_dropship_listings(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    with db_conn() as db:
        rows = db.execute("""SELECT l.*,p.title,p.category,p.image_url,p.price_usd,p.source_sku,p.stock_count,p.synced_at,p.provider_product_id
                            FROM seller_listings l JOIN catalog_products p ON p.id=l.catalog_product_id
                            WHERE l.user_id=? ORDER BY l.updated_at DESC""", (user["id"],)).fetchall()
    return {"items": [dict(r) for r in rows]}


@app.get("/api/dropship/listings/{listing_id}/export")
def export_dropship_listing(listing_id: int, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    with db_conn() as db:
        row = db.execute("""SELECT l.*,p.title AS source_title,p.description,p.image_url,p.video_urls,p.price_usd,p.source_sku,p.provider_url,p.synced_at
                            FROM seller_listings l JOIN catalog_products p ON p.id=l.catalog_product_id
                            WHERE l.id=? AND l.user_id=?""", (listing_id, user["id"])).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Твоя товарная карточка не найдена")
    item = dict(row)
    title = item["title_override"] or item["source_title"]
    description = (item.get("description") or "").strip()
    if description:
        description = re.sub(r"<(script|style)\b[^>]*>.*?</\1>", " ", description, flags=re.I | re.S)
        description = re.sub(r"<br\s*/?>|</p\s*>|</li\s*>|</div\s*>", "\n", description, flags=re.I)
        description = unescape(re.sub(r"<[^>]+>", " ", description))
        description = re.sub(r"[ \t]+", " ", description)
        description = re.sub(r"\n[ \t]*\n[ \t]*\n+", "\n\n", description).strip()
    if not description:
        description = f"{title}\n\nХарактеристики и комплектацию уточняйте перед оформлением заказа."
    description += "\n\nПеред публикацией проверь характеристики, наличие и сроки доставки у поставщика. Не используй неподтверждённые обещания."
    try:
        videos = json.loads(item.get("video_urls") or "[]")
    except Exception:
        videos = []
    raw_product = {}
    with db_conn() as db:
        raw_row = db.execute("SELECT raw_json FROM catalog_products WHERE id=?", (item["catalog_product_id"],)).fetchone()
    try:
        raw_product = json.loads(raw_row["raw_json"] or "{}") if raw_row else {}
    except Exception:
        raw_product = {}
    attribute_keys = {"brandName":"Бренд", "material":"Материал", "productWeight":"Вес",
                      "weight":"Вес", "productLength":"Длина", "productWidth":"Ширина",
                      "productHeight":"Высота", "originCountry":"Страна происхождения",
                      "packageSize":"Размер упаковки", "productModel":"Модель"}
    attributes = [{"label": label, "value": str(raw_product[key])[:180]}
                  for key, label in attribute_keys.items()
                  if isinstance(raw_product, dict) and raw_product.get(key) not in (None, "", [], {})]
    return {"title": title, "description": description, "image_url": item.get("image_url") or "",
            "video_urls": videos, "attributes": attributes, "source_sku": item.get("source_sku") or "", "supplier_price_usd": item.get("price_usd"),
            "suggested_price": item.get("selling_price") or None, "channel": item.get("channel"),
            "provider_link": item.get("provider_url") or "", "source_updated_at": item.get("synced_at"),
            "notice": "Это экспортный набор карточки. TRENDLY не публикует объявление автоматически без официального доступа API площадки. Проверь права на фото/видео, товарные документы и правила выбранного канала."}


@app.post("/api/dropship/orders", status_code=201)
def create_dropship_order(payload: DropshipOrderCreate, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    with db_conn() as db:
        listing = db.execute("""SELECT l.*,p.provider,p.provider_product_id,p.price_usd,p.title AS product_title
                                FROM seller_listings l JOIN catalog_products p ON p.id=l.catalog_product_id
                                WHERE l.id=? AND l.user_id=? AND p.active=1""", (payload.listing_id, user["id"])).fetchone()
    if not listing:
        raise HTTPException(status_code=404, detail="Товар не найден в твоём каталоге")
    if listing["provider"] != "cj":
        raise HTTPException(status_code=422, detail="Этот поставщик пока не поддерживает автоматическую передачу заказа")
    if not payload.buyer_data_consent:
        raise HTTPException(status_code=422, detail="Нужно подтвердить законное основание передачи данных получателя поставщику")
    if not cj_client.configured:
        raise HTTPException(status_code=503, detail="CJ API не подключён на сервере. Заказ пока нельзя передать поставщику.")
    try:
        variants = _extract_variant_list(cj_client.variants(listing["provider_product_id"], payload.origin_country.upper()))
    except CJError as exc:
        raise _cj_error(exc)
    selected = next((v for v in variants if str(v.get("vid") or v.get("variantId") or "") == payload.variant_id), None)
    if not selected:
        raise HTTPException(status_code=422, detail="Вариант не совпадает с выбранным товаром или недоступен на складе")
    variant_sku = payload.variant_sku or str(selected.get("variantSku") or "")
    try:
        stock_snapshot = cj_client.stock(listing["provider_product_id"])
    except CJError as exc:
        raise _cj_error(exc)
    available_stock = _extract_inventory_for_variant(stock_snapshot, payload.variant_id, variant_sku)
    if available_stock is not None and available_stock < payload.quantity:
        raise HTTPException(status_code=409, detail=f"У CJ сейчас доступно только {available_stock} шт. выбранного варианта")
    try:
        shipping_snapshot = cj_client.shipping_options(
            variant_id=payload.variant_id, quantity=payload.quantity,
            from_country=payload.origin_country.upper(), to_country=payload.destination_country.upper(),
            zip_code=payload.buyer_zip)
    except CJError as exc:
        raise _cj_error(exc)
    shipping_choices = _extract_logistics_rows(shipping_snapshot)
    selected_logistic = next((x for x in shipping_choices if _logistic_name(x).casefold() == payload.logistic_name.strip().casefold()), None)
    if not selected_logistic:
        raise HTTPException(status_code=409, detail="Способ доставки больше не доступен для этого маршрута. Обнови тарифы и выбери другой.")
    verified_shipping_cost_usd = _logistic_price(selected_logistic)
    variant_name = payload.variant_name or str(selected.get("variantNameEn") or selected.get("variantKey") or "")
    order_number = "TRD-" + datetime.now(timezone.utc).strftime("%y%m%d") + "-" + uuid4().hex[:8].upper()
    now = utc_now()
    with db_conn() as db:
        try:
            cur = db.execute("""INSERT INTO dropship_orders(
            order_number,user_id,seller_listing_id,catalog_product_id,external_order_ref,marketplace_listing_url,
            variant_id,variant_sku,variant_name,quantity,sale_price,sale_currency,supplier_cost_usd,shipping_cost_usd,
            logistic_name,origin_country,destination_country,buyer_name,buyer_email,buyer_phone,buyer_zip,
            buyer_province,buyer_city,buyer_county,buyer_address,buyer_address2,buyer_data_consent,status,created_at,updated_at)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'awaiting_review',?,?)""",
            (order_number,user["id"],payload.listing_id,listing["catalog_product_id"],payload.external_order_ref,
             payload.marketplace_listing_url,payload.variant_id,variant_sku,variant_name,payload.quantity,payload.sale_price,payload.sale_currency,
             float(selected.get("variantSellPrice") or listing["price_usd"] or 0),verified_shipping_cost_usd,
             payload.logistic_name,payload.origin_country.upper(),payload.destination_country.upper(),payload.buyer_name,
             payload.buyer_email,payload.buyer_phone,payload.buyer_zip,payload.buyer_province,payload.buyer_city,
             payload.buyer_county,payload.buyer_address,payload.buyer_address2,1,now,now))
        except sqlite3.IntegrityError as exc:
            raise HTTPException(status_code=409, detail="Заказ с таким внешним номером уже зарегистрирован") from exc
        order_id = cur.lastrowid
    return {"ok": True, "id": order_id, "order_number": order_number, "status": "awaiting_review",
            "message": "Заказ зарегистрирован в TRENDLY и отправлен на проверку. Поставщик ещё не получил заказ и оплата ещё не произведена."}


@app.get("/api/dropship/orders")
def get_dropship_orders(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    with db_conn() as db:
        rows = db.execute("""SELECT o.id,o.order_number,o.external_order_ref,o.variant_name,o.variant_sku,o.quantity,
                            o.sale_price,o.sale_currency,o.cj_pay_url,o.status,o.cj_status,o.tracking_number,o.created_at,o.updated_at,
                            p.title AS product_title,l.channel
                            FROM dropship_orders o JOIN catalog_products p ON p.id=o.catalog_product_id
                            JOIN seller_listings l ON l.id=o.seller_listing_id WHERE o.user_id=? ORDER BY o.created_at DESC""",
                          (user["id"],)).fetchall()
    return {"items": [dict(r) for r in rows]}


@app.get("/api/admin/dropship/orders")
def admin_dropship_orders(admin: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    with db_conn() as db:
        rows = db.execute("""SELECT o.*,p.title AS product_title,u.first_name,u.username,u.telegram_id,l.channel
                            FROM dropship_orders o JOIN catalog_products p ON p.id=o.catalog_product_id
                            JOIN users u ON u.id=o.user_id JOIN seller_listings l ON l.id=o.seller_listing_id
                            ORDER BY CASE o.status WHEN 'awaiting_review' THEN 0 WHEN 'awaiting_cj_payment' THEN 1 ELSE 2 END,o.created_at DESC
                            LIMIT 250""").fetchall()
    return {"items": [dict(r) for r in rows]}


def sync_cj_catalog(keyword: str = "", country_code: str = "CN", page: int = 1,
                   size: int = 60, pages: int = 1) -> dict[str, Any]:
    """Fetch a bounded range of official CJ catalog pages and upsert them."""
    try:
        products: list[dict[str, Any]] = []
        page_count = max(1, min(pages, 10))
        size = max(1, min(size, 100))
        for page_number in range(max(1, min(page, 1000)), max(1, min(page, 1000)) + page_count):
            data = cj_client.search_products(keyword=keyword, page=page_number, size=size,
                                             country_code=country_code, verified_warehouse=1)
            batch = _flatten_cj_products(data)
            if not batch:
                break
            products.extend(batch)
        now = utc_now()
        imported = 0
        with db_conn() as db:
            for item in products:
                pid = str(item.get("id") or item.get("pid") or item.get("productId") or "").strip()
                if not pid:
                    continue
                title = str(item.get("nameEn") or item.get("productNameEn") or item.get("name") or item.get("productName") or "CJ product")[:200]
                sku = str(item.get("sku") or item.get("spu") or item.get("productSku") or "")[:100]
                price_value = item.get("nowPrice") or item.get("discountPrice") or item.get("sellPrice") or item.get("productPrice") or 0
                try:
                    price_usd = max(0.0, float(str(price_value).replace("$", "").strip()))
                except (TypeError, ValueError):
                    price_usd = 0.0
                stock = item.get("totalVerifiedInventory") or item.get("warehouseInventoryNum") or item.get("totalInventory") or 0
                try:
                    stock_count = max(0, int(float(stock)))
                except (TypeError, ValueError):
                    stock_count = 0
                category = str(item.get("threeCategoryName") or item.get("twoCategoryName") or item.get("oneCategoryName") or item.get("categoryName") or "")[:100]
                videos = item.get("videoList") if isinstance(item.get("videoList"), list) else []
                video_urls = []
                for video in videos:
                    if isinstance(video, str) and video.startswith("https://"):
                        video_urls.append(video)
                    elif isinstance(video, dict):
                        candidate = video.get("url") or video.get("videoUrl")
                        if isinstance(candidate, str) and candidate.startswith("https://"):
                            video_urls.append(candidate)
                image_url = _safe_https_url(item.get("bigImage") or item.get("productImage") or item.get("imageUrl"))
                description = str(item.get("description") or item.get("descriptionEn") or "")[:5000]
                db.execute("""INSERT INTO catalog_products(provider,provider_product_id,source_sku,title,category,description,
                            image_url,video_urls,price_usd,stock_count,stock_country,verified_warehouse,provider_url,raw_json,synced_at,active)
                            VALUES('cj',?,?,?,?,?,?,?,?,?,?,?,?,?,?,1)
                            ON CONFLICT(provider_product_id) DO UPDATE SET source_sku=excluded.source_sku,title=excluded.title,
                            category=excluded.category,description=excluded.description,image_url=excluded.image_url,
                            video_urls=excluded.video_urls,price_usd=excluded.price_usd,stock_count=excluded.stock_count,
                            stock_country=excluded.stock_country,verified_warehouse=excluded.verified_warehouse,
                            raw_json=excluded.raw_json,synced_at=excluded.synced_at,active=1""",
                           (pid, sku, title, category, description, image_url, json.dumps(video_urls, ensure_ascii=False),
                            price_usd, stock_count, country_code.upper(), int(bool(item.get("verifiedWarehouse"))),
                            str(item.get("productUrl") or item.get("productLink") or ""),
                            json.dumps(item, ensure_ascii=False)[:20000], now))
                imported += 1
            db.execute("""INSERT INTO provider_sync_state(provider,last_sync_at,last_error,products_count) VALUES('cj',?,'',?)
                          ON CONFLICT(provider) DO UPDATE SET last_sync_at=excluded.last_sync_at,last_error='',products_count=excluded.products_count""",
                       (now, imported))
        return {"ok": True, "imported": imported, "pages_requested": page_count,
                "last_sync_at": now,
                "message": f"Синхронизация завершена. Обработано позиций: {imported} за {page_count} страниц(ы)."}
    except CJError as exc:
        with db_conn() as db:
            db.execute("""INSERT INTO provider_sync_state(provider,last_error) VALUES('cj',?)
                          ON CONFLICT(provider) DO UPDATE SET last_error=excluded.last_error""", (str(exc)[:500],))
        raise


@app.post("/api/admin/dropship/sync")
def admin_sync_cj(keyword: str = "", country_code: str = "CN", page: int = 1, size: int = 60, pages: int = 3,
                  admin: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    if not _CJ_SYNC_LOCK.acquire(blocking=False):
        raise HTTPException(status_code=409, detail="Синхронизация уже выполняется")
    try:
        return sync_cj_catalog(keyword=keyword, country_code=country_code, page=page, size=size, pages=pages)
    except CJError as exc:
        raise _cj_error(exc)
    finally:
        _CJ_SYNC_LOCK.release()


@app.get("/api/admin/integrations")
def admin_integrations(admin: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    with db_conn() as db:
        sync_row = db.execute("SELECT * FROM provider_sync_state WHERE provider='cj'").fetchone()
        product_count = db.execute("SELECT COUNT(*) FROM catalog_products WHERE provider='cj' AND active=1").fetchone()[0]
        order_count = db.execute("SELECT COUNT(*) FROM dropship_orders").fetchone()[0]
    sync = dict(sync_row) if sync_row else {}
    return {"cj": {"configured": cj_client.configured,"last_sync_at":sync.get("last_sync_at", ""),
                    "last_error":sync.get("last_error", ""),"products_count":product_count,"orders_count":order_count,
                    "docs_url":"https://developers.cjdropshipping.com/"}}


@app.post("/api/admin/integrations/cj/test")
def admin_test_cj(admin: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    try:
        return cj_client.test_connection()
    except CJError as exc:
        raise _cj_error(exc)


@app.post("/api/admin/dropship/orders/{order_id}/send-cj")
def admin_send_order_to_cj(order_id: int, admin: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    with db_conn() as db:
        order = db.execute("""SELECT o.*,p.provider_product_id,p.title AS product_title
                              FROM dropship_orders o JOIN catalog_products p ON p.id=o.catalog_product_id
                              WHERE o.id=?""", (order_id,)).fetchone()
    if not order:
        raise HTTPException(status_code=404, detail="Заказ не найден")
    if order["status"] != "awaiting_review":
        raise HTTPException(status_code=409, detail="Этот заказ уже обработан или находится в другом статусе")
    if not order["logistic_name"]:
        raise HTTPException(status_code=422, detail="Не указан способ доставки CJ")
    payload = {
        "orderNumber": order["order_number"],
        "shippingZip": order["buyer_zip"],
        "shippingCountry": order["destination_country"],
        "shippingCountryCode": order["destination_country"],
        "shippingProvince": order["buyer_province"],
        "shippingCity": order["buyer_city"],
        "shippingCounty": order["buyer_county"],
        "shippingPhone": order["buyer_phone"],
        "shippingCustomerName": order["buyer_name"],
        "shippingAddress": order["buyer_address"],
        "shippingAddress2": order["buyer_address2"],
        "email": order["buyer_email"],
        "remark": f"TRENDLY order {order['order_number']} | Marketplace ref: {order['external_order_ref']}",
        "payType": 1,
        "isSandbox": 1 if os.getenv("CJ_SANDBOX", "0").lower() in {"1","true","yes"} else 0,
        "logisticName": order["logistic_name"],
        "fromCountryCode": order["origin_country"],
        "shopLogisticsType": 2,
        "platform": "api",
        "orderFlow": 1,
        "products": [{"vid": order["variant_id"], "quantity": order["quantity"],
                      "storeLineItemId": f"{order['order_number']}-1"}],
    }
    try:
        result = cj_client.create_order(payload)
        if not isinstance(result, dict):
            result = {"data": result}
        data = result.get("data", result)
        if not isinstance(data, dict):
            data = {}
        cj_order_id = str(data.get("orderId") or data.get("shipmentOrderId") or "")
        pay_url = _safe_https_url(data.get("cjPayUrl"))
        cj_status = str(data.get("orderStatus") or "created")
        new_status = "awaiting_cj_payment" if pay_url else "sent_to_cj"
        now = utc_now()
        with db_conn() as db:
            db.execute("""UPDATE dropship_orders SET status=?,cj_order_id=?,cj_pay_url=?,cj_status=?,provider_payload=?,updated_at=? WHERE id=?""",
                       (new_status,cj_order_id,pay_url,cj_status,json.dumps(result,ensure_ascii=False)[:30000],now,order_id))
        return {"ok": True,"status":new_status,"cj_order_id":cj_order_id,"payment_url":pay_url,
                "message": "CJ создал заказ. Перейди по ссылке оплаты и проверь сумму/доставку в кабинете CJ." if pay_url else "CJ принял запрос на создание заказа; проверь статус и оплату в кабинете CJ."}
    except CJError as exc:
        raise _cj_error(exc)


@app.post("/api/admin/dropship/orders/{order_id}/refresh-cj")
def admin_refresh_cj_order(order_id: int, admin: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    with db_conn() as db:
        order = db.execute("SELECT cj_order_id,status FROM dropship_orders WHERE id=?", (order_id,)).fetchone()
    if not order:
        raise HTTPException(status_code=404, detail="Заказ не найден")
    if not order["cj_order_id"]:
        raise HTTPException(status_code=409, detail="У заказа ещё нет CJ order ID")
    try:
        data = cj_client.order_details(order["cj_order_id"])
        if not isinstance(data, dict):
            data = {"data": data}
        inner = data.get("data", data)
        if not isinstance(inner, dict):
            inner = {}
        tracking = str(inner.get("trackNumber") or inner.get("trackingNumber") or "")
        status_raw = str(inner.get("orderStatus") or inner.get("status") or "")
        new_status = "shipped" if tracking else order["status"]
        with db_conn() as db:
            db.execute("UPDATE dropship_orders SET tracking_number=?,cj_status=?,provider_payload=?,status=?,updated_at=? WHERE id=?",
                       (tracking,status_raw,json.dumps(data,ensure_ascii=False)[:30000],new_status,utc_now(),order_id))
        return {"ok": True,"status": new_status,"cj_status":status_raw,"tracking_number":tracking,
                "message":"Данные CJ обновлены. Статус оплаты/доставки сверяй по данным поставщика."}
    except CJError as exc:
        raise _cj_error(exc)


@app.get("/", response_class=HTMLResponse)
def index() -> Any:
    if not HTML_FILE.exists():
        return HTMLResponse("<h1>TRENDLY</h1><p>Файл trendly.html не найден рядом с backend.</p>", status_code=404)
    return FileResponse(HTML_FILE, media_type="text/html")


@app.get("/trendly.html", response_class=HTMLResponse)
def trendly_html() -> Any:
    if not HTML_FILE.exists():
        raise HTTPException(status_code=404, detail="trendly.html не найден")
    return FileResponse(HTML_FILE, media_type="text/html")


@app.get("/manifest.json")
def pwa_manifest() -> Any:
    manifest_file = BASE_DIR / "manifest.json"
    if not manifest_file.exists():
        raise HTTPException(status_code=404, detail="manifest.json не найден")
    return FileResponse(manifest_file, media_type="application/manifest+json")


@app.get("/sw.js")
def service_worker() -> Any:
    worker_file = BASE_DIR / "sw.js"
    if not worker_file.exists():
        raise HTTPException(status_code=404, detail="sw.js не найден")
    return FileResponse(worker_file, media_type="application/javascript", headers={"Service-Worker-Allowed": "/"})


def _cj_sync_worker() -> None:
    # Wait until the API is ready before the first sync. 0 disables auto-sync.
    time.sleep(20)
    while True:
        try:
            if CJ_AUTO_SYNC_MINUTES > 0 and cj_client.configured:
                if _CJ_SYNC_LOCK.acquire(blocking=False):
                    try:
                        sync_cj_catalog(country_code=os.getenv("TRENDLY_CJ_WAREHOUSE_COUNTRY", "CN"), page=1, size=60, pages=3)
                    finally:
                        _CJ_SYNC_LOCK.release()
        except Exception as exc:
            # Keep the server alive; the error is surfaced in admin integration status.
            with db_conn() as db:
                db.execute("""INSERT INTO provider_sync_state(provider,last_error) VALUES('cj',?)
                              ON CONFLICT(provider) DO UPDATE SET last_error=excluded.last_error""", (str(exc)[:500],))
        time.sleep(max(15, CJ_AUTO_SYNC_MINUTES * 60))


@app.on_event("startup")
def on_startup() -> None:
    global _CJ_SYNC_THREAD
    init_db()
    if cj_client.configured and CJ_AUTO_SYNC_MINUTES > 0 and (_CJ_SYNC_THREAD is None or not _CJ_SYNC_THREAD.is_alive()):
        _CJ_SYNC_THREAD = threading.Thread(target=_cj_sync_worker, name="trendly-cj-sync", daemon=True)
        _CJ_SYNC_THREAD.start()


if __name__ == "__main__":
    import uvicorn
    print("TRENDLY is starting at http://127.0.0.1:8000")
    print(f"Development mode: {DEV_MODE}. Set TRENDLY_DEV_MODE=0 for production.")
    uvicorn.run("trendly_backend:app", host=os.getenv("HOST", "127.0.0.1"), port=int(os.getenv("PORT", "8000")), reload=False)
