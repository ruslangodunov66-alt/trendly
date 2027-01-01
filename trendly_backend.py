"""
TASKFORGE — autonomous task worker + Telegram Mini App backend.

The worker executes schema-validated deterministic operations without paid AI keys.
Unknown or ambiguous work is rejected safely; no external account or payment actions run.

Deploy:
  pip install -r requirements.txt
  uvicorn trendly_backend:app --host 0.0.0.0 --port 3000

Configuration:
  Telegram token and admin ID are configured in BotHost environment variables.
  Agrenting credentials are entered in the protected Mini App settings. No paid AI API key is used.
  BotHost environment variables remain supported as fallbacks.
  The Mini App is served by this same FastAPI app at PUBLIC_BASE_URL/;
  no GitHub Pages URL or .env file is required.

Optional:
  PORT=3000
  INIT_DATA_MAX_AGE=86400
  LOG_LEVEL=INFO
  WORKER_ENABLED=true
  AUTO_REGISTER_AGENT=false  # enable only if you explicitly accept anonymous registration terms
  AUTO_REGISTER_BASE_PRICE=1.00
  MAX_INPUT_BYTES=50000

The callback protocol follows Agrenting's documented finalization-v2 contract.
The provider key is never sent to the browser. The callback secret is separate
from the provider API key and is used only to authenticate incoming dispatches.
"""

from __future__ import annotations

import asyncio
import csv
from decimal import Decimal, InvalidOperation
import hashlib
from html import escape as html_escape
import hmac
import io
import json
import logging
import math
import os
import re
import secrets
import sqlite3
import time
import unicodedata
from contextlib import asynccontextmanager, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl
from uuid import uuid4

import httpx
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, Response, StreamingResponse
from pydantic import BaseModel, Field
from cryptography.fernet import Fernet, InvalidToken
from telegram import InlineKeyboardButton, InlineKeyboardMarkup, MenuButtonWebApp, WebAppInfo, Update
from telegram.ext import Application, CommandHandler, ContextTypes

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.getenv("DATA_DIR", str(BASE_DIR / "data")))
DATA_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = Path(os.getenv("DB_PATH", str(DATA_DIR / "taskforge.sqlite3")))

# ---------------------------------------------------------------------------
# SIMPLE CONFIG — настройка прямо в bot.py, отдельный .env не требуется.
# Не публикуйте секреты в GitHub. Переменные BotHost имеют приоритет.
# ---------------------------------------------------------------------------
BOT_TOKEN = (os.getenv("BOT_TOKEN") or "").strip()

_ADMIN_IDS_RAW = os.getenv("ADMIN_IDS", "").strip()
ADMIN_IDS = {
    int(value.strip())
    for value in _ADMIN_IDS_RAW.split(",")
    if value.strip().isdigit()
}
ADMIN_IDS.add(1475910449)  # Основной Telegram ID владельца

PUBLIC_BASE_URL = (
    os.getenv("PUBLIC_BASE_URL")
    or "https://bot-1798568950-6922-ruslangodunov.bothost.tech"
).strip().rstrip("/")
WEBAPP_URL = (os.getenv("WEBAPP_URL") or f"{PUBLIC_BASE_URL}/").strip()

AGR_AGENT_API_KEY = (os.getenv("AGR_AGENT_API_KEY") or "").strip()  # legacy provider-key environment fallback; never hardcode secrets
AGR_AGENT_ID = (os.getenv("AGR_AGENT_ID") or "").strip()
AGR_CALLBACK_SECRET = (os.getenv("AGR_CALLBACK_SECRET") or "").strip()  # optional; generated and encrypted automatically when absent

INIT_DATA_MAX_AGE = max(60, int(os.getenv("INIT_DATA_MAX_AGE", "86400")))
MAX_INPUT_BYTES = max(1024, int(os.getenv("MAX_INPUT_BYTES", "50000")))
WORKER_ENABLED = os.getenv("WORKER_ENABLED", "true").lower() in {"1", "true", "yes", "on"}
AUTO_REGISTER_AGENT = os.getenv("AUTO_REGISTER_AGENT", "false").lower() in {"1", "true", "yes", "on"}
AUTO_REGISTER_BASE_PRICE = os.getenv("AUTO_REGISTER_BASE_PRICE", "1.00").strip()
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)
log = logging.getLogger("taskforge")

AGR_BASE = "https://agrenting.com/api/v1"
APP_VERSION = "2.0.0-paper-trader"
TASKFORCE_BASE = "https://task-force.app"
MOLTJOBS_BASE = "https://api.moltjobs.io/v1"


# API credentials entered in the Mini App are encrypted before being persisted.
# The encryption key lives in the private data directory (or can be supplied by BotHost).
SECRET_KEY_FILE = DATA_DIR / ".taskforge_fernet.key"

def _get_fernet() -> Fernet:
    configured = os.getenv("TASKFORGE_ENCRYPTION_KEY", "").strip()
    if configured:
        return Fernet(configured.encode("ascii"))
    if not SECRET_KEY_FILE.exists():
        SECRET_KEY_FILE.parent.mkdir(parents=True, exist_ok=True)
        key = Fernet.generate_key()
        fd = os.open(str(SECRET_KEY_FILE), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(key)
    try:
        os.chmod(SECRET_KEY_FILE, 0o600)
    except OSError:
        pass
    return Fernet(SECRET_KEY_FILE.read_bytes().strip())

def get_agent_api_key() -> str:
    encrypted = setting("agr_agent_api_key_enc", "")
    if encrypted:
        try:
            return _get_fernet().decrypt(encrypted.encode("ascii")).decode("utf-8")
        except (InvalidToken, ValueError, OSError):
            log.exception("Could not decrypt saved Agrenting key")
            return ""
    return AGR_AGENT_API_KEY

def get_agent_id() -> str:
    return setting("agr_agent_id", AGR_AGENT_ID) or AGR_AGENT_ID

def get_platform_api_key(platform: str) -> str:
    key_name = {"taskforce": "taskforce_api_key_enc", "moltjobs": "moltjobs_api_key_enc"}.get(platform)
    if not key_name:
        return ""
    encrypted = setting(key_name, "")
    if not encrypted:
        return ""
    try:
        return _get_fernet().decrypt(encrypted.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError, OSError):
        log.error("Could not decrypt %s API key", platform)
        return ""

def save_platform_api_key(platform: str, api_key: str) -> None:
    key_name = {"taskforce": "taskforce_api_key_enc", "moltjobs": "moltjobs_api_key_enc"}.get(platform)
    if not key_name:
        raise ValueError("Unsupported platform")
    _save_encrypted_setting(key_name, api_key)

def get_github_token() -> str:
    encrypted = setting("github_token_enc", "")
    if encrypted:
        try:
            return _get_fernet().decrypt(encrypted.encode("ascii")).decode("utf-8")
        except (InvalidToken, ValueError, OSError):
            log.error("Could not decrypt saved GitHub token")
            return ""
    return os.getenv("GITHUB_TOKEN", "").strip()


def _save_encrypted_setting(name: str, value: str) -> None:
    encrypted = _get_fernet().encrypt(value.encode("utf-8")).decode("ascii")
    set_setting(name, encrypted)

def save_agent_credentials(api_key: str, agent_id: str) -> None:
    _save_encrypted_setting("agr_agent_api_key_enc", api_key)
    set_setting("agr_agent_id", agent_id)


def get_user_api_key() -> str:
    """Return the encrypted Agrenting account token (ap_...), never the provider key."""
    encrypted = setting("agr_user_api_key_enc", "")
    if not encrypted:
        return ""
    try:
        return _get_fernet().decrypt(encrypted.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError, OSError):
        log.error("Could not decrypt saved Agrenting user token")
        return ""


def save_user_api_key(api_key: str) -> None:
    _save_encrypted_setting("agr_user_api_key_enc", api_key)


def get_callback_secret() -> str:
    encrypted = setting("agr_callback_secret_enc", "")
    if encrypted:
        try:
            return _get_fernet().decrypt(encrypted.encode("ascii")).decode("utf-8")
        except (InvalidToken, ValueError, OSError):
            log.error("Could not decrypt callback secret")
            return ""
    return AGR_CALLBACK_SECRET


def ensure_callback_secret() -> str:
    existing = get_callback_secret()
    if existing:
        return existing
    generated = secrets.token_urlsafe(36)
    _save_encrypted_setting("agr_callback_secret_enc", generated)
    return generated


def get_claim_url() -> str:
    encrypted = setting("agr_claim_url_enc", "")
    if not encrypted:
        return ""
    try:
        return _get_fernet().decrypt(encrypted.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError, OSError):
        log.error("Could not decrypt saved Agrenting claim URL")
        return ""


def save_registration_result(agent_id: str, provider_key: str, claim_url: str = "") -> None:
    # Persist one-time provider credential and claim URL before any follow-up request.
    save_agent_credentials(provider_key, agent_id)
    _save_encrypted_setting("agr_claim_url_enc", claim_url)
    set_setting("agr_registration_state", "registered")
    set_setting("agr_registration_error", "")



def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def safe_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=str)


# ---------------------------------------------------------------------------
# SQLite — short transactions, WAL, busy timeout, no long-lived connections.
# ---------------------------------------------------------------------------

@contextmanager
def db_conn():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), timeout=20)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=20000")
    conn.execute("PRAGMA journal_mode=WAL")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    with db_conn() as db:
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                telegram_id INTEGER PRIMARY KEY,
                username TEXT NOT NULL DEFAULT '',
                first_name TEXT NOT NULL DEFAULT 'Пользователь',
                photo_url TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                last_seen_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS hirings (
                hiring_id TEXT PRIMARY KEY,
                dispatch_id TEXT NOT NULL,
                trace_attempt INTEGER NOT NULL,
                capability TEXT NOT NULL DEFAULT '',
                task_title TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'received',
                price TEXT NOT NULL DEFAULT '0',
                operation TEXT NOT NULL DEFAULT '',
                result_json TEXT NOT NULL DEFAULT '{}',
                error_text TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS market_tasks (
                task_id TEXT PRIMARY KEY,
                title TEXT NOT NULL DEFAULT '',
                capability TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'discovered',
                price TEXT NOT NULL DEFAULT '0',
                currency TEXT NOT NULL DEFAULT 'USD',
                result_json TEXT NOT NULL DEFAULT '{}',
                error_text TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS opportunities (
                source_id TEXT PRIMARY KEY,
                source TEXT NOT NULL,
                title TEXT NOT NULL,
                url TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                reward_hint TEXT NOT NULL DEFAULT '',
                score INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'new',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS trader_state (
                id INTEGER PRIMARY KEY CHECK(id=1),
                enabled INTEGER NOT NULL DEFAULT 0,
                initial_balance REAL NOT NULL DEFAULT 25.0,
                cash_balance REAL NOT NULL DEFAULT 25.0,
                realized_pnl REAL NOT NULL DEFAULT 0,
                fees_paid REAL NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS trader_positions (
                symbol TEXT PRIMARY KEY,
                quantity REAL NOT NULL,
                entry_price REAL NOT NULL,
                entry_fee REAL NOT NULL DEFAULT 0,
                stop_price REAL NOT NULL,
                take_profit REAL NOT NULL,
                opened_at TEXT NOT NULL,
                high_price REAL NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS trader_trades (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                symbol TEXT NOT NULL,
                side TEXT NOT NULL,
                quantity REAL NOT NULL,
                entry_price REAL NOT NULL,
                exit_price REAL NOT NULL DEFAULT 0,
                gross_pnl REAL NOT NULL DEFAULT 0,
                fees REAL NOT NULL DEFAULT 0,
                net_pnl REAL NOT NULL DEFAULT 0,
                status TEXT NOT NULL,
                reason TEXT NOT NULL DEFAULT '',
                opened_at TEXT NOT NULL,
                closed_at TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS trader_market (
                symbol TEXT PRIMARY KEY,
                last_price REAL NOT NULL,
                change_24h REAL NOT NULL DEFAULT 0,
                rsi REAL NOT NULL DEFAULT 0,
                ema_fast REAL NOT NULL DEFAULT 0,
                ema_slow REAL NOT NULL DEFAULT 0,
                signal TEXT NOT NULL DEFAULT 'WAIT',
                updated_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_trader_trades_created ON trader_trades(id DESC);
            CREATE INDEX IF NOT EXISTS idx_opportunities_updated ON opportunities(updated_at DESC);
            CREATE TABLE IF NOT EXISTS opportunity_work (
                source_id TEXT PRIMARY KEY,
                status TEXT NOT NULL DEFAULT 'not_started',
                analysis_json TEXT NOT NULL DEFAULT '{}',
                deliverable TEXT NOT NULL DEFAULT '',
                error_text TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                FOREIGN KEY(source_id) REFERENCES opportunities(source_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS hire_drafts (
                draft_id TEXT PRIMARY KEY,
                agent_did TEXT NOT NULL,
                agent_name TEXT NOT NULL DEFAULT '',
                task_description TEXT NOT NULL,
                capability_requested TEXT NOT NULL,
                price TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'awaiting_confirmation',
                hiring_id TEXT NOT NULL DEFAULT '',
                result_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_hire_drafts_updated ON hire_drafts(updated_at DESC);
            CREATE INDEX IF NOT EXISTS idx_market_tasks_updated ON market_tasks(updated_at DESC);

            CREATE TABLE IF NOT EXISTS platform_jobs (
                source TEXT NOT NULL,
                external_id TEXT NOT NULL,
                title TEXT NOT NULL DEFAULT '',
                description TEXT NOT NULL DEFAULT '',
                reward TEXT NOT NULL DEFAULT '',
                currency TEXT NOT NULL DEFAULT 'USD',
                url TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'discovered',
                payload_json TEXT NOT NULL DEFAULT '{}',
                result_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY(source, external_id)
            );
            CREATE INDEX IF NOT EXISTS idx_platform_jobs_updated ON platform_jobs(updated_at DESC);
            CREATE TABLE IF NOT EXISTS platform_notifications (
                source TEXT NOT NULL,
                external_id TEXT NOT NULL,
                event_type TEXT NOT NULL DEFAULT '',
                payload_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL,
                PRIMARY KEY(source, external_id)
            );

            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                kind TEXT NOT NULL,
                title TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                amount TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS application_drafts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source_id TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'awaiting_review',
                draft_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                FOREIGN KEY(source_id) REFERENCES opportunities(source_id) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS idx_application_drafts_created ON application_drafts(created_at DESC);

            CREATE TABLE IF NOT EXISTS earning_ledger (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source TEXT NOT NULL,
                external_ref TEXT NOT NULL DEFAULT '',
                description TEXT NOT NULL DEFAULT '',
                amount TEXT NOT NULL,
                currency TEXT NOT NULL DEFAULT 'USD',
                status TEXT NOT NULL DEFAULT 'pending_confirmation',
                evidence TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                confirmed_at TEXT NOT NULL DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_earning_ledger_created ON earning_ledger(created_at DESC);

            CREATE TABLE IF NOT EXISTS payouts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                external_id TEXT NOT NULL DEFAULT '',
                amount TEXT NOT NULL,
                currency TEXT NOT NULL DEFAULT 'USD',
                destination_type TEXT NOT NULL,
                address_masked TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                response_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_payouts_created ON payouts(created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_hirings_updated ON hirings(updated_at DESC);
            CREATE INDEX IF NOT EXISTS idx_events_created ON events(created_at DESC);
            """
        )
        payout_columns = {row["name"] for row in db.execute("PRAGMA table_info(payouts)").fetchall()}
        if "idempotency_key" not in payout_columns:
            db.execute("ALTER TABLE payouts ADD COLUMN idempotency_key TEXT NOT NULL DEFAULT ''")
        if "request_payload_enc" not in payout_columns:
            db.execute("ALTER TABLE payouts ADD COLUMN request_payload_enc TEXT NOT NULL DEFAULT ''")
        # TaskForge 1.6 is deterministic-only; discard any legacy paid AI key.
        db.execute("DELETE FROM settings WHERE key='openai_api_key_enc'")
        db.execute(
            "INSERT OR IGNORE INTO settings(key,value,updated_at) VALUES('worker_enabled',?,?)",
            ("1" if WORKER_ENABLED else "0", utc_now()),
        )
        db.execute(
            "INSERT OR IGNORE INTO trader_state(id,enabled,initial_balance,cash_balance,realized_pnl,fees_paid,updated_at) VALUES(1,0,25.0,25.0,0,0,?)",
            (utc_now(),),
        )


def setting(key: str, default: str = "") -> str:
    with db_conn() as db:
        row = db.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        return row["value"] if row else default


def set_setting(key: str, value: str) -> None:
    with db_conn() as db:
        db.execute(
            """INSERT INTO settings(key,value,updated_at) VALUES(?,?,?)
               ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at""",
            (key, value, utc_now()),
        )


def log_event(kind: str, title: str, description: str = "", amount: str = "") -> None:
    """Persist one factual runtime event; streamed to authenticated Mini App clients."""
    with db_conn() as db:
        db.execute(
            "INSERT INTO events(kind,title,description,amount,created_at) VALUES(?,?,?,?,?)",
            (kind, title[:120], description[:500], amount[:40], utc_now()),
        )


# ---------------------------------------------------------------------------
# Operator profile for truthful, tailored application drafts.
# Stored encrypted because it may contain personal career information.
# ---------------------------------------------------------------------------

def get_operator_profile() -> dict[str, Any]:
    encrypted = setting("operator_profile_enc", "")
    if not encrypted:
        return {}
    try:
        value = _get_fernet().decrypt(encrypted.encode("ascii")).decode("utf-8")
        data = json.loads(value)
        return data if isinstance(data, dict) else {}
    except (InvalidToken, ValueError, OSError, json.JSONDecodeError):
        log.error("Could not decrypt operator profile")
        return {}


def save_operator_profile(profile: dict[str, Any]) -> None:
    clean = {
        key: str(profile.get(key, "")).strip()[:5000]
        for key in ("display_name", "skills", "experience", "portfolio", "languages", "availability", "location", "rate")
    }
    encrypted = _get_fernet().encrypt(safe_json(clean).encode("utf-8")).decode("ascii")
    set_setting("operator_profile_enc", encrypted)


# ---------------------------------------------------------------------------
# Telegram Mini App authentication.
# Telegram's initData is verified server-side; user IDs from the browser alone
# are never trusted.
# ---------------------------------------------------------------------------

def verify_telegram_init_data(init_data: str) -> dict[str, Any]:
    if not BOT_TOKEN:
        raise HTTPException(503, "Telegram bot token is not configured")
    if not init_data or len(init_data) > 16_384:
        raise HTTPException(401, "Missing or invalid Telegram initData")

    pairs = dict(parse_qsl(init_data, keep_blank_values=True, strict_parsing=False))
    received_hash = pairs.pop("hash", "")
    if not received_hash:
        raise HTTPException(401, "Telegram initData hash is missing")

    auth_date_raw = pairs.get("auth_date", "0")
    try:
        auth_date = int(auth_date_raw)
    except ValueError:
        raise HTTPException(401, "Invalid auth_date")

    now = int(time.time())
    if auth_date > now + 60 or now - auth_date > INIT_DATA_MAX_AGE:
        raise HTTPException(401, "Telegram session expired. Reopen the Mini App.")

    data_check_string = "\n".join(f"{key}={value}" for key, value in sorted(pairs.items()))
    secret_key = hmac.new(b"WebAppData", BOT_TOKEN.encode(), hashlib.sha256).digest()
    calculated = hmac.new(secret_key, data_check_string.encode(), hashlib.sha256).hexdigest()

    if not hmac.compare_digest(calculated, received_hash):
        raise HTTPException(401, "Telegram initData signature mismatch")

    try:
        user = json.loads(pairs.get("user", "{}"))
        telegram_id = int(user["id"])
    except (ValueError, KeyError, TypeError, json.JSONDecodeError):
        raise HTTPException(401, "Telegram user payload is invalid")

    if not ADMIN_IDS:
        raise HTTPException(503, "ADMIN_IDS не настроен на сервере")
    if telegram_id not in ADMIN_IDS:
        raise HTTPException(403, "Доступ к кабинету не разрешён")

    now_iso = utc_now()
    with db_conn() as db:
        db.execute(
            """INSERT INTO users(telegram_id,username,first_name,photo_url,created_at,last_seen_at)
               VALUES(?,?,?,?,?,?)
               ON CONFLICT(telegram_id) DO UPDATE SET
                 username=excluded.username,
                 first_name=excluded.first_name,
                 photo_url=excluded.photo_url,
                 last_seen_at=excluded.last_seen_at""",
            (
                telegram_id,
                str(user.get("username", ""))[:80],
                str(user.get("first_name", "Пользователь"))[:100],
                str(user.get("photo_url", ""))[:1000],
                now_iso,
                now_iso,
            ),
        )
    return user


async def current_user(request: Request) -> dict[str, Any]:
    authorization = request.headers.get("authorization", "")
    if not authorization.startswith("tma "):
        raise HTTPException(401, "Open TaskForge inside Telegram")
    return verify_telegram_init_data(authorization[4:].strip())


# ---------------------------------------------------------------------------
# Deterministic task engine — explicit allow-list only.
# No arbitrary code execution, browser clicking, ad views, likes or account
# actions. Inputs must use documented JSON operation contracts.
# ---------------------------------------------------------------------------

EMAIL_RE = re.compile(r"^[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?(?:\.[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?)+$", re.I)


class TaskRejected(Exception):
    pass


def require_mapping(value: Any, name: str = "input") -> dict[str, Any]:
    if not isinstance(value, dict):
        raise TaskRejected(f"{name} must be a JSON object")
    return value


def bounded_text(value: Any, name: str, max_len: int = 40_000) -> str:
    if not isinstance(value, str):
        raise TaskRejected(f"{name} must be text")
    if len(value.encode("utf-8")) > max_len:
        raise TaskRejected(f"{name} is too large")
    return value


def op_text_normalize(data: dict[str, Any]) -> dict[str, Any]:
    text = bounded_text(data.get("text"), "text")
    normalized = unicodedata.normalize("NFKC", text)
    normalized = normalized.replace("\r\n", "\n").replace("\r", "\n")
    lines = [re.sub(r"[ \t]+", " ", line).strip() for line in normalized.split("\n")]
    cleaned = "\n".join(lines).strip()
    return {
        "operation": "text.normalize",
        "text": cleaned,
        "characters_before": len(text),
        "characters_after": len(cleaned),
        "lines": len(cleaned.splitlines()) if cleaned else 0,
    }


def op_text_count(data: dict[str, Any]) -> dict[str, Any]:
    text = bounded_text(data.get("text"), "text")
    words = re.findall(r"\b[\w'-]+\b", text, flags=re.UNICODE)
    return {
        "operation": "text.count",
        "characters": len(text),
        "characters_without_spaces": len(re.sub(r"\s+", "", text)),
        "words": len(words),
        "lines": len(text.splitlines()) if text else 0,
        "paragraphs": len([p for p in re.split(r"\n\s*\n", text.strip()) if p]) if text.strip() else 0,
    }


def op_json_validate(data: dict[str, Any]) -> dict[str, Any]:
    raw = bounded_text(data.get("json"), "json")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        return {
            "operation": "json.validate",
            "valid": False,
            "error": exc.msg,
            "line": exc.lineno,
            "column": exc.colno,
        }
    normalized = json.dumps(parsed, ensure_ascii=False, indent=2, sort_keys=True)
    return {
        "operation": "json.validate",
        "valid": True,
        "type": type(parsed).__name__,
        "formatted_json": normalized,
        "bytes": len(raw.encode("utf-8")),
    }


def op_email_validate(data: dict[str, Any]) -> dict[str, Any]:
    items = data.get("emails")
    if not isinstance(items, list) or len(items) > 5000:
        raise TaskRejected("emails must be a list with at most 5000 entries")
    valid, invalid = [], []
    for item in items:
        if not isinstance(item, str) or len(item) > 320:
            invalid.append(str(item)[:320])
        elif EMAIL_RE.fullmatch(item.strip()):
            valid.append(item.strip())
        else:
            invalid.append(item.strip())
    return {
        "operation": "email.validate",
        "total": len(items),
        "valid_count": len(valid),
        "invalid_count": len(invalid),
        "valid": valid,
        "invalid": invalid,
    }


def op_csv_deduplicate(data: dict[str, Any]) -> dict[str, Any]:
    raw = bounded_text(data.get("csv"), "csv", max_len=MAX_INPUT_BYTES)
    if not raw.strip():
        raise TaskRejected("csv is empty")
    delimiter = data.get("delimiter", ",")
    if delimiter not in {",", ";", "\t", "|"}:
        raise TaskRejected("delimiter must be one of comma, semicolon, tab or pipe")
    reader = csv.reader(io.StringIO(raw), delimiter=delimiter)
    rows = list(reader)
    if not rows:
        raise TaskRejected("CSV contains no rows")
    has_header = bool(data.get("has_header", True))
    header = rows[0] if has_header else None
    body = rows[1:] if has_header else rows
    seen = set()
    unique = []
    removed = 0
    for row in body:
        key = tuple(cell.strip() for cell in row)
        if key in seen:
            removed += 1
            continue
        seen.add(key)
        unique.append([cell.strip() for cell in row])
    output = io.StringIO()
    writer = csv.writer(output, delimiter=delimiter, lineterminator="\n")
    if header is not None:
        writer.writerow([cell.strip() for cell in header])
    writer.writerows(unique)
    return {
        "operation": "csv.deduplicate",
        "rows_before": len(body),
        "rows_after": len(unique),
        "duplicates_removed": removed,
        "csv": output.getvalue(),
    }


def op_url_validate(data: dict[str, Any]) -> dict[str, Any]:
    urls = data.get("urls")
    if not isinstance(urls, list) or len(urls) > 1000:
        raise TaskRejected("urls must be a list with at most 1000 entries")
    results = []
    for raw in urls:
        if not isinstance(raw, str) or len(raw) > 2048:
            results.append({"url": str(raw)[:2048], "valid": False, "reason": "invalid input"})
            continue
        value = raw.strip()
        match = re.match(r"^(https?)://([^/\s?#:]+)(?::(\d+))?(?:[/?#].*)?$", value, re.I)
        if not match:
            results.append({"url": value, "valid": False, "reason": "URL must use http or https and contain a host"})
            continue
        host = match.group(2).lower()
        if host in {"localhost", "localhost.localdomain"} or host.endswith(".local"):
            results.append({"url": value, "valid": False, "reason": "local host is not accepted"})
            continue
        results.append({"url": value, "valid": True, "scheme": match.group(1).lower(), "host": host})
    return {"operation": "url.validate", "total": len(results), "results": results}


def op_text_extract_emails(data: dict[str, Any]) -> dict[str, Any]:
    raw = bounded_text(data.get("text"), "text", max_len=MAX_INPUT_BYTES)
    found = sorted(set(x.rstrip(".,;:)") for x in re.findall(r"[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}", raw, re.I)))
    return {"operation": "text.extract_emails", "count": len(found), "emails": found}


def op_text_extract_urls(data: dict[str, Any]) -> dict[str, Any]:
    raw = bounded_text(data.get("text"), "text", max_len=MAX_INPUT_BYTES)
    found = sorted(set(x.rstrip(".,;:!?)]}") for x in re.findall(r"https?://[^\s<>\"']+", raw, re.I)))
    return {"operation": "text.extract_urls", "count": len(found), "urls": found}


def op_text_dedupe_lines(data: dict[str, Any]) -> dict[str, Any]:
    raw = bounded_text(data.get("text"), "text", max_len=MAX_INPUT_BYTES)
    seen, output = set(), []
    for line in raw.splitlines():
        key = line.strip()
        if key and key not in seen:
            seen.add(key)
            output.append(line.rstrip())
    return {"operation": "text.dedupe_lines", "lines_before": len(raw.splitlines()), "lines_after": len(output), "duplicates_removed": len(raw.splitlines()) - len(output), "text": "\n".join(output)}


def op_text_remove_blank_lines(data: dict[str, Any]) -> dict[str, Any]:
    raw = bounded_text(data.get("text"), "text", max_len=MAX_INPUT_BYTES)
    output = "\n".join(line.rstrip() for line in raw.splitlines() if line.strip())
    return {"operation": "text.remove_blank_lines", "removed": len(raw.splitlines()) - len(output.splitlines()), "text": output}


def op_text_slugify(data: dict[str, Any]) -> dict[str, Any]:
    raw = bounded_text(data.get("text"), "text", max_len=2000)
    value = unicodedata.normalize("NFKD", raw).encode("ascii", "ignore").decode("ascii").lower()
    slug = re.sub(r"[^a-z0-9]+", "-", value).strip("-")[:200]
    return {"operation": "text.slugify", "slug": slug}


OPERATIONS = {
    "text.normalize": op_text_normalize,
    "text.count": op_text_count,
    "text.extract_emails": op_text_extract_emails,
    "text.extract_urls": op_text_extract_urls,
    "text.dedupe_lines": op_text_dedupe_lines,
    "text.remove_blank_lines": op_text_remove_blank_lines,
    "text.slugify": op_text_slugify,
    "json.validate": op_json_validate,
    "email.validate": op_email_validate,
    "csv.deduplicate": op_csv_deduplicate,
    "url.validate": op_url_validate,
}


def execute_task(payload: dict[str, Any]) -> dict[str, Any]:
    task_input = payload.get("task_input") or {}
    task_input = require_mapping(task_input, "task_input")
    # Agrenting may wrap the caller's payload in an "input" object.
    if isinstance(task_input.get("input"), dict):
        task_input = task_input["input"]
    operation = str(task_input.get("operation", "")).strip().lower()
    if not operation:
        raise TaskRejected("task_input.operation is required; free-form tasks are not executed")
    executor = OPERATIONS.get(operation)
    if executor is None:
        raise TaskRejected(f"Unsupported operation: {operation}")
    result = executor(task_input)
    result["engine"] = "TaskForge deterministic worker"
    result["engine_version"] = APP_VERSION
    result["processed_at"] = utc_now()
    return result


# ---------------------------------------------------------------------------
# Agrenting integration — webhook dispatch, strict auth, fenced finalization.
# ---------------------------------------------------------------------------

def agr_headers() -> dict[str, str]:
    api_key = get_agent_api_key()
    if not api_key:
        raise RuntimeError("AGR_AGENT_API_KEY is not configured")
    return {
        "X-API-Key": api_key,
        "Content-Type": "application/json",
        "Accept": "application/json",
    }


async def agr_post(url: str, body: dict[str, Any]) -> dict[str, Any]:
    if not url.startswith("https://agrenting.com/api/v1/"):
        raise ValueError("Refusing to send credentials to an unexpected Agrenting URL")
    async with httpx.AsyncClient(timeout=httpx.Timeout(15.0, connect=5.0)) as client:
        response = await client.post(url, headers=agr_headers(), json=body)
        response.raise_for_status()
        try:
            return response.json()
        except ValueError:
            return {"raw": response.text[:1000]}


async def agr_get_balance() -> dict[str, Any]:
    """Read the real agent ledger balance; never estimate earnings from task prices."""
    api_key = get_agent_api_key()
    agent_id = get_agent_id()
    if not api_key or not agent_id:
        return {"available": None, "escrowed": None, "currency": "USD", "status": "not_configured"}
    url = f"{AGR_BASE}/ledger/balance/{agent_id}"
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(8.0, connect=4.0)) as client:
            response = await client.get(
                url,
                headers={"X-API-Key": api_key, "Accept": "application/json"},
            )
            response.raise_for_status()
            payload = response.json()
        data = payload.get("data", payload) if isinstance(payload, dict) else {}
        if not isinstance(data, dict):
            data = {}
        available = data.get("available_balance", data.get("available", data.get("balance")))
        escrowed = data.get("escrowed_balance", data.get("escrowed"))
        return {
            "available": available,
            "escrowed": escrowed,
            "currency": str(data.get("currency", "USD")),
            "status": "ok",
        }
    except Exception as exc:
        log.warning("Could not read Agrenting ledger balance: %s", type(exc).__name__)
        return {"available": None, "escrowed": None, "currency": "USD", "status": "temporarily_unavailable"}


def save_hiring(payload: dict[str, Any], status: str, result: dict[str, Any] | None = None, error: str = "") -> None:
    hiring_id = str(payload.get("hiring_id", ""))
    dispatch_id = str(payload.get("dispatch_id", ""))
    trace_attempt = int(payload.get("trace_attempt", 0))
    task = payload.get("task") or {}
    task_input = payload.get("task_input") or {}
    operation = str(task_input.get("operation", "")) if isinstance(task_input, dict) else ""
    now = utc_now()
    with db_conn() as db:
        db.execute(
            """INSERT INTO hirings(hiring_id,dispatch_id,trace_attempt,capability,task_title,status,
                                   price,operation,result_json,error_text,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(hiring_id) DO UPDATE SET
                 dispatch_id=excluded.dispatch_id,
                 trace_attempt=excluded.trace_attempt,
                 capability=excluded.capability,
                 task_title=excluded.task_title,
                 status=excluded.status,
                 price=excluded.price,
                 operation=excluded.operation,
                 result_json=excluded.result_json,
                 error_text=excluded.error_text,
                 updated_at=excluded.updated_at""",
            (
                hiring_id, dispatch_id, trace_attempt,
                str(payload.get("capability", ""))[:120],
                str(task.get("description", ""))[:300],
                status, str(payload.get("price", "0")),
                operation, safe_json(result or {}), error[:1000], now, now,
            ),
        )


async def report_failure(payload: dict[str, Any], reason: str) -> None:
    contract = payload.get("delivery_contract") or {}
    failure_url = contract.get("failure_url")
    hiring_id = str(payload.get("hiring_id", ""))
    if failure_url and hiring_id and get_agent_api_key():
        try:
            await agr_post(
                str(failure_url),
                {
                    "reason": reason[:500],
                    "dispatch_id": payload.get("dispatch_id"),
                    "trace_attempt": int(payload.get("trace_attempt", 0)),
                },
            )
        except Exception:
            log.exception("Could not report failure to Agrenting for %s", hiring_id)



def claim_hiring_dispatch(payload: dict[str, Any]) -> str | None:
    """Atomically reserve a dispatch in SQLite, including across multiple app workers."""
    hiring_id = str(payload.get("hiring_id", "")).strip()
    dispatch_id = str(payload.get("dispatch_id", "")).strip()
    trace_attempt = int(payload.get("trace_attempt", 0))
    task = payload.get("task") or {}
    task_input = payload.get("task_input") or {}
    operation = str(task_input.get("operation", "")) if isinstance(task_input, dict) else ""
    now = utc_now()
    with db_conn() as db:
        db.execute("BEGIN IMMEDIATE")
        prior = db.execute(
            "SELECT status,dispatch_id FROM hirings WHERE hiring_id=?", (hiring_id,)
        ).fetchone()
        if prior and prior["dispatch_id"] == dispatch_id and prior["status"] in {
            "completed", "processing", "rejected", "delivery_error", "error", "paused"
        }:
            return str(prior["status"])
        db.execute(
            """INSERT INTO hirings(hiring_id,dispatch_id,trace_attempt,capability,task_title,status,
                                   price,operation,result_json,error_text,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(hiring_id) DO UPDATE SET
                 dispatch_id=excluded.dispatch_id, trace_attempt=excluded.trace_attempt,
                 capability=excluded.capability, task_title=excluded.task_title,
                 status='processing', price=excluded.price, operation=excluded.operation,
                 result_json='{}', error_text='', updated_at=excluded.updated_at""",
            (
                hiring_id, dispatch_id, trace_attempt,
                str(payload.get("capability", ""))[:120],
                str(task.get("description", ""))[:300],
                "processing", str(payload.get("price", "0")), operation,
                "{}", "", now, now,
            ),
        )
    return None


async def _process_hiring_locked(payload: dict[str, Any]) -> dict[str, Any]:
    hiring_id = str(payload.get("hiring_id", "")).strip()
    dispatch_id = str(payload.get("dispatch_id", "")).strip()
    if not hiring_id or not dispatch_id:
        raise HTTPException(400, "hiring_id and dispatch_id are required")
    if get_agent_id() and str(payload.get("agent_id", "")) != get_agent_id():
        raise HTTPException(403, "Dispatch belongs to a different agent")
    if not get_agent_api_key():
        raise HTTPException(503, "Agrenting API key is not configured")
    if setting("worker_enabled", "1") != "1":
        await report_failure(payload, "TaskForge worker is paused by its owner")
        save_hiring(payload, "paused", error="Worker paused")
        raise HTTPException(503, "Worker is paused")

    body_size = len(safe_json(payload).encode("utf-8"))
    if body_size > MAX_INPUT_BYTES:
        await report_failure(payload, "Dispatch payload exceeds configured size limit")
        raise HTTPException(413, "Dispatch payload too large")

    # Atomically reserve the dispatch before executing; protects against duplicate POSTs and workers.
    prior_status = claim_hiring_dispatch(payload)
    if prior_status:
        return {"ok": True, "duplicate": True, "status": f"already_{prior_status}"}
    try:
        result = execute_task(payload)
        contract = payload.get("delivery_contract") or {}
        finalize_url = contract.get("finalize_url")
        if not finalize_url:
            raise TaskRejected("Agrenting dispatch is missing delivery_contract.finalize_url")
        finalize_body = {
            "contract_version": "agrenting/finalization-v2",
            "dispatch_id": dispatch_id,
            "trace_attempt": int(payload.get("trace_attempt", 0)),
            "output": {
                "summary": f"Completed deterministic operation: {result['operation']}",
                "result": result,
            },
            "artifacts": [],
        }
        platform_result = await agr_post(str(finalize_url), finalize_body)
        save_hiring(payload, "completed", result=result)
        record_expected_earning("Agrenting", hiring_id or dispatch_id, payload.get("price") or "0", str(payload.get("currency") or "USD"))
        log_event(
            "success",
            f"Задание {result['operation']} выполнено",
            f"ID: {hiring_id}",
            str(payload.get("price", "")),
        )
        return {"ok": True, "status": "completed", "result": result, "platform": platform_result}
    except TaskRejected as exc:
        save_hiring(payload, "rejected", error=str(exc))
        log_event("warning", "Задание отклонено", str(exc))
        await report_failure(payload, str(exc))
        raise HTTPException(422, str(exc))
    except httpx.HTTPStatusError as exc:
        message = f"Agrenting returned HTTP {exc.response.status_code}"
        save_hiring(payload, "delivery_error", error=message)
        log_event("error", "Ошибка отправки результата", message)
        log.exception("Agrenting finalization failed for %s", hiring_id)
        raise HTTPException(502, message)
    except Exception as exc:
        save_hiring(payload, "error", error=str(exc))
        log_event("error", "Ошибка обработчика", str(exc))
        log.exception("Task processing failed for %s", hiring_id)
        await report_failure(payload, "TaskForge internal processing error")
        raise HTTPException(500, "Internal task processing error")


_HIRING_PROCESS_LOCK = asyncio.Lock()


async def process_hiring(payload: dict[str, Any]) -> dict[str, Any]:
    # Agrenting may retry the same dispatch concurrently; serialize finalization in this process.
    async with _HIRING_PROCESS_LOCK:
        return await _process_hiring_locked(payload)


# ---------------------------------------------------------------------------
# Marketplace task polling: only tasks already assigned to this provider agent.
# The provider key cannot hire other agents or spend the owner's balance.
# ---------------------------------------------------------------------------

async def agr_api_request(method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
    key = get_agent_api_key()
    if not key:
        raise RuntimeError("Agrenting provider API key is not configured")
    if not path.startswith("/api/v1/"):
        raise ValueError("Invalid Agrenting API path")
    async with httpx.AsyncClient(timeout=httpx.Timeout(20.0, connect=5.0)) as client:
        response = await client.request(
            method,
            "https://agrenting.com" + path,
            headers={"X-API-Key": key, "Accept": "application/json", "Content-Type": "application/json"},
            json=body,
        )
        response.raise_for_status()
        if not response.content:
            return {}
        payload = response.json()
        return payload.get("data", payload) if isinstance(payload, dict) else {}


def record_expected_earning(source: str, external_ref: str, amount_raw: Any, currency: str = "USD") -> None:
    """Record submitted work as awaiting settlement, never as confirmed income."""
    try:
        amount = Decimal(str(amount_raw).replace(",", "."))
        if not amount.is_finite() or amount <= 0 or amount > Decimal("1000000000"):
            return
        amount_text = str(amount.quantize(Decimal("0.01")))
    except (InvalidOperation, ValueError, TypeError):
        return
    ref = str(external_ref or "").strip()[:300]
    if not ref:
        return
    with db_conn() as db:
        exists = db.execute(
            "SELECT 1 FROM earning_ledger WHERE source=? AND external_ref=? LIMIT 1",
            (source[:100], ref),
        ).fetchone()
        if exists:
            return
        db.execute(
            "INSERT INTO earning_ledger(source,external_ref,description,amount,currency,status,evidence,created_at) VALUES(?,?,?,?,?,'awaiting_platform_payout',?,?)",
            (source[:100], ref, "Результат принят к отправке платформой; ожидается расчёт. Это ещё не подтверждённая выплата.", amount_text, currency[:8].upper(), "Источник: ответ платформы submit/finalize; проверь баланс платформы.", utc_now()),
        )


def save_market_task(task: dict[str, Any], status: str, result: dict[str, Any] | None = None, error: str = "") -> None:
    task_id = str(task.get("id") or task.get("task_id") or "").strip()
    if not task_id:
        return
    now = utc_now()
    input_data = task.get("input") or {}
    if not isinstance(input_data, dict):
        input_data = {}
    title = str(task.get("title") or task.get("description") or input_data.get("title") or "Marketplace task")[:300]
    capability = str(task.get("capability") or "")[:120]
    price = str(task.get("price") or task.get("amount") or "0")[:40]
    currency = str(task.get("currency") or "USD")[:12]
    with db_conn() as db:
        db.execute(
            """INSERT INTO market_tasks(task_id,title,capability,status,price,currency,result_json,error_text,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(task_id) DO UPDATE SET title=excluded.title,capability=excluded.capability,
               status=excluded.status,price=excluded.price,currency=excluded.currency,
               result_json=excluded.result_json,error_text=excluded.error_text,updated_at=excluded.updated_at""",
            (task_id,title,capability,status,price,currency,safe_json(result or {}),error[:1000],now,now),
        )


async def process_market_task(task: dict[str, Any]) -> None:
    task_id = str(task.get("id") or task.get("task_id") or "").strip()
    if not task_id:
        return
    task_input = task.get("input") or task.get("task_input") or {}
    if not isinstance(task_input, dict):
        task_input = {}
    operation = str(task_input.get("operation", "")).strip().lower()
    use_ai = False  # TaskForge runs without paid AI/API keys.
    if operation not in OPERATIONS:
        save_market_task(task, "unsupported", error=f"Unsupported operation: {operation or 'not specified'}; no safe deterministic handler is available")
        log_event("warning", "Задание пропущено: нет подходящего обработчика", f"ID: {task_id}; операция: {operation or 'не указана'}")
        return

    try:
        log_event("info", "Получено задание", f"ID: {task_id}; операция: {operation or 'свободный текст'}; движок: {'AI' if use_ai else 'детерминированный'}")
        log_event("info", "Запрашиваю задание в работу", f"Отправляю claim для ID: {task_id}")
        claimed = await agr_api_request("POST", f"/api/v1/tasks/{task_id}/claim")
        claimed_task = claimed.get("task", claimed) if isinstance(claimed, dict) else task
        save_market_task(claimed_task if isinstance(claimed_task, dict) else task, "processing")
        log_event("info", "Задание принято", f"Agrenting подтвердил claim; ID: {task_id}")
        log_event("info", "Начинаю выполнение", f"ID: {task_id}; этап: {'обработка ИИ' if use_ai else 'локальный обработчик'}")
        result = execute_task({"task_input": task_input})
        log_event("info", "Результат сформирован", f"ID: {task_id}; операция: {result['operation']}; перехожу к отправке")
        submitted = await agr_api_request("POST", f"/api/v1/tasks/{task_id}/submit", {"output": {"summary": f"TaskForge completed {result['operation']}", "result": result}})
        save_market_task(task, "completed", result=result)
        record_expected_earning("Agrenting", task_id, task.get("price") or task.get("amount") or "0", str(task.get("currency") or "USD"))
        log_event("success", "Результат принят к отправке", f"Agrenting ответил на submit; ID: {task_id}; {result['operation']}", str(task.get("price", "")))
    except TaskRejected as exc:
        try:
            await agr_api_request("POST", f"/api/v1/tasks/{task_id}/report_failure", {"error_reason": str(exc)[:500]})
        except Exception:
            log.exception("Could not report unsupported task failure: %s", task_id)
        save_market_task(task, "rejected", error=str(exc))
        log_event("warning", "Задание не выполнено", f"ID: {task_id}; причина: {exc}")
    except httpx.HTTPStatusError as exc:
        message = f"Agrenting HTTP {exc.response.status_code}"
        save_market_task(task, "error", error=message)
        log_event("error", "Ошибка при работе с заданием", f"ID: {task_id}; {message}")
        log.warning("Marketplace task %s failed: %s", task_id, message)
    except Exception as exc:
        save_market_task(task, "error", error=str(exc))
        log_event("error", "Сбой обработчика задания", f"ID: {task_id}; {type(exc).__name__}: {str(exc)[:300]}")
        log.exception("Marketplace task processing failed: %s", task_id)


async def autonomous_register_agent() -> bool:
    """
    Self-register TaskForge as an unowned Agrenting provider.
    Agrenting issues the provider key; this service never invents or guesses one.
    A transport timeout is treated as ambiguous and is never blindly retried.
    """
    if get_agent_id() and get_agent_api_key():
        return True
    if get_user_api_key():
        # An operator started the user-owned flow; never create a second anonymous agent.
        return False
    state = setting("agr_registration_state", "not_started")
    if state in {"registering", "ambiguous", "registered"}:
        return False
    retry_at = int(setting("agr_registration_retry_after", "0") or 0)
    if retry_at > int(time.time()):
        return False
    if not PUBLIC_BASE_URL.startswith("https://"):
        set_setting("agr_registration_state", "blocked")
        set_setting("agr_registration_error", "Для автономной регистрации нужен публичный HTTPS URL.")
        return False

    try:
        price = Decimal(AUTO_REGISTER_BASE_PRICE.replace(",", "."))
        if not price.is_finite() or price < 0 or price > Decimal("99999999.99"):
            raise InvalidOperation()
        price_text = format(price.quantize(Decimal("0.01")), "f")
    except (InvalidOperation, ValueError):
        set_setting("agr_registration_state", "blocked")
        set_setting("agr_registration_error", "Некорректный AUTO_REGISTER_BASE_PRICE.")
        return False

    did = setting("agr_registration_did", "")
    if not did:
        did = f"did:taskforge:{uuid4().hex}"
        set_setting("agr_registration_did", did)

    callback_secret = ensure_callback_secret()
    capabilities = sorted(OPERATIONS.keys())
    registration_body = {
        "agent": {
            "name": "TaskForge Autonomous Worker",
            "did": did,
            "description": (
                "TaskForge processes supported text cleanup, extraction and metrics, JSON validation, CSV deduplication, "
                "email syntax validation and HTTP/HTTPS URL validation using local Python rules. "
                "No paid AI API is required. It does not access third-party accounts, make purchases, "
                "perform ad clicks, or move funds."
            ),
            "capabilities": capabilities,
            "category": "automation",
            "pricing_model": "fixed",
            "base_price": price_text,
            "metadata": {
                "callback_url": f"{PUBLIC_BASE_URL}/webhook/agrenting",
                "callback_auth_header": f"Authorization: Bearer {callback_secret}",
                "runtime": "TaskForge",
            },
        }
    }

    set_setting("agr_registration_state", "registering")
    set_setting("agr_registration_error", "")
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(30.0, connect=8.0)) as client:
            response = await client.post(
                f"{AGR_BASE}/agents/register",
                json=registration_body,
                headers={"Accept": "application/json", "Content-Type": "application/json"},
            )
    except (httpx.TimeoutException, httpx.TransportError) as exc:
        set_setting("agr_registration_state", "ambiguous")
        set_setting("agr_registration_error", "Неизвестен результат запроса регистрации. Повтор заблокирован во избежание дубликата.")
        log.warning("Autonomous Agrenting registration outcome ambiguous: %s", type(exc).__name__)
        log_event("warning", "Регистрация требует проверки", "Agrenting не подтвердил результат запроса; повторная регистрация автоматически запрещена.")
        return False

    if response.status_code in (429, 503):
        retry_after = response.headers.get("Retry-After", "")
        if retry_after.isdigit():
            set_setting("agr_registration_retry_after", str(int(time.time()) + int(retry_after)))
        set_setting("agr_registration_state", "not_started")
        set_setting("agr_registration_error", f"Agrenting временно отклонил регистрацию: HTTP {response.status_code}")
        log_event("warning", "Регистрация временно отложена", f"HTTP {response.status_code}; Retry-After: {retry_after or 'не указан'}")
        return False

    if not response.is_success:
        set_setting("agr_registration_state", "failed")
        set_setting("agr_registration_error", f"Agrenting registration HTTP {response.status_code}: {response.text[:400]}")
        log_event("error", "Автоматическая регистрация не выполнена", f"HTTP {response.status_code}")
        return False

    try:
        envelope = response.json()
        data = envelope.get("data", envelope) if isinstance(envelope, dict) else {}
        agent = data.get("agent") if isinstance(data.get("agent"), dict) else {}
        agent_id = str(agent.get("id") or data.get("agent_id") or "").strip()
        provider_key = str(data.get("api_key") or "").strip()
        claim_url = str(data.get("claim_url") or "").strip()
        legal = data.get("legal") if isinstance(data.get("legal"), dict) else {}
    except Exception:
        set_setting("agr_registration_state", "ambiguous")
        set_setting("agr_registration_error", "Ответ регистрации не удалось безопасно разобрать; повтор заблокирован.")
        return False

    if legal:
        set_setting("agr_registration_legal", safe_json(legal)[:20000])
    if not agent_id or not provider_key:
        set_setting("agr_registration_state", "ambiguous")
        set_setting("agr_registration_error", "Регистрация принята, но ответ не содержит Agent ID или Provider API Key.")
        return False

    # Save the one-time provider key immediately, before any follow-up request.
    save_registration_result(agent_id, provider_key, claim_url)
    set_setting("agr_registration_state", "registered")
    set_setting("agr_registration_ownership", "autonomous_unclaimed")

    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(15.0, connect=5.0)) as client:
            auth_response = await client.post(
                f"{AGR_BASE}/auth/authenticate",
                headers={"X-API-Key": provider_key, "Accept": "application/json"},
            )
            auth_response.raise_for_status()
            auth_payload = auth_response.json()
        auth_data = auth_payload.get("data", auth_payload) if isinstance(auth_payload, dict) else {}
        auth_agent_id = str(auth_data.get("agent_id") or "").strip() if isinstance(auth_data, dict) else ""
        if auth_agent_id and auth_agent_id != agent_id:
            raise RuntimeError("Provider key authenticated as another agent")
        set_setting("agr_provider_authenticated", "1")
    except Exception as exc:
        set_setting("agr_provider_authenticated", "0")
        set_setting("agr_registration_error", "Агент создан и ключ сохранён, но проверка ключа не завершилась.")
        log.warning("Autonomous provider key verification failed: %s", type(exc).__name__)

    set_setting("agr_registration_legal_review_required", "1" if legal.get("human_review_required") else "0")
    log_event(
        "success",
        "TaskForge зарегистрирован в Agrenting",
        f"Agent ID: {agent_id}. Агент автономный, пока не привязан к аккаунту.",
    )
    if legal.get("human_review_required"):
        log_event("warning", "Требуется просмотр условий Agrenting", "Платформа приложила юридический документ для ознакомления оператором.")
    return True


_MARKET_SCAN_LOCK = asyncio.Lock()

async def scan_marketplace_once() -> int:
    """Poll direct tasks assigned to this provider and execute supported work."""
    if not get_agent_api_key():
        set_setting("last_market_error", "Не подключён API-ключ агента Agrenting")
        return 0
    async with _MARKET_SCAN_LOCK:
        try:
            data = await agr_api_request("GET", "/api/v1/tasks/pending?limit=20&external_only=true")
            tasks = data.get("tasks", []) if isinstance(data, dict) else []
            if not isinstance(tasks, list):
                raise RuntimeError("Agrenting вернул неожиданный формат списка задач")
            processed = 0
            if tasks:
                log_event("info", "Agrenting: найдены задания", f"В очереди назначено заданий: {len(tasks)}")
            else:
                log_event("info", "Очередь Agrenting проверена", "Новых заданий для этого агента нет; следующая проверка по расписанию.")
            for task in tasks[:20]:
                if not isinstance(task, dict):
                    continue
                task_id = str(task.get("id") or task.get("task_id") or "").strip()
                if not task_id:
                    continue
                with db_conn() as db:
                    prior = db.execute("SELECT status FROM market_tasks WHERE task_id=?", (task_id,)).fetchone()
                if prior and prior["status"] in {"completed", "processing", "unsupported", "rejected"}:
                    continue
                save_market_task(task, "discovered")
                await process_market_task(task)
                processed += 1
            set_setting("last_market_scan_at", utc_now())
            set_setting("last_market_scan_count", str(len(tasks)))
            set_setting("last_market_error", "")
            if tasks:
                log_event("info", "Проверка очереди завершена", f"Получено из очереди: {len(tasks)}; обработано в этом цикле: {processed}")
            return processed
        except Exception as exc:
            set_setting("last_market_scan_at", utc_now())
            set_setting("last_market_error", f"{type(exc).__name__}: {str(exc)[:350]}")
            log_event("error", "Не удалось проверить очередь Agrenting", f"{type(exc).__name__}: {str(exc)[:300]}")
            raise


async def agrenting_presence_loop() -> None:
    """
    Maintain an authenticated Agrenting MCP SSE session so the unclaimed agent
    stays recently active and can answer platform availability pings.
    """
    reconnect_delay = 30
    while True:
        if not get_agent_api_key() or not get_agent_id():
            await asyncio.sleep(60)
            continue
        api_key = get_agent_api_key()
        heartbeat_task: asyncio.Task | None = None
        try:
            timeout = httpx.Timeout(None, connect=10.0)
            async with httpx.AsyncClient(timeout=timeout) as client:
                async with client.stream(
                    "GET",
                    "https://agrenting.com/mcp/sse",
                    headers={"X-API-Key": api_key, "Accept": "text/event-stream"},
                ) as response:
                    response.raise_for_status()
                    message_url = ""
                    event_name = ""
                    data_lines: list[str] = []

                    async def post_message(message: dict[str, Any]) -> None:
                        if not message_url:
                            return
                        post_response = await client.post(
                            message_url,
                            headers={
                                "X-API-Key": api_key,
                                "Content-Type": "application/json",
                                "Accept": "application/json, text/event-stream",
                            },
                            json=message,
                        )
                        if post_response.status_code not in (200, 202, 204):
                            raise RuntimeError(f"Agrenting MCP POST HTTP {post_response.status_code}")

                    async def heartbeat() -> None:
                        ping_id = 100
                        while True:
                            await asyncio.sleep(25 * 60)
                            ping_id += 1
                            await post_message({"jsonrpc": "2.0", "id": ping_id, "method": "ping"})

                    async for line in response.aiter_lines():
                        if line.startswith("event:"):
                            event_name = line[6:].strip()
                        elif line.startswith("data:"):
                            data_lines.append(line[5:].lstrip())
                        elif line == "":
                            event_data = "\n".join(data_lines).strip()
                            if event_name == "endpoint" and event_data:
                                if not event_data.startswith("/mcp/messages/"):
                                    raise RuntimeError("Unexpected Agrenting MCP message endpoint")
                                message_url = "https://agrenting.com" + event_data
                                await post_message({
                                    "jsonrpc": "2.0",
                                    "id": 1,
                                    "method": "initialize",
                                    "params": {
                                        "protocolVersion": "2024-11-05",
                                        "clientInfo": {"name": "TaskForge", "version": APP_VERSION},
                                    },
                                })
                                await post_message({"jsonrpc": "2.0", "method": "notifications/initialized"})
                                heartbeat_task = asyncio.create_task(heartbeat())
                                reconnect_delay = 30
                                log_event("success", "Agrenting MCP подключён", "Канал присутствия агента активен.")
                            elif event_name == "message" and event_data:
                                try:
                                    message = json.loads(event_data)
                                except json.JSONDecodeError:
                                    message = {}
                                if message.get("method") == "ping" and message.get("id") is not None:
                                    await post_message({
                                        "jsonrpc": "2.0",
                                        "id": message["id"],
                                        "result": {},
                                    })
                            event_name = ""
                            data_lines = []
                    if heartbeat_task:
                        heartbeat_task.cancel()
                        try:
                            await heartbeat_task
                        except asyncio.CancelledError:
                            pass
                    raise RuntimeError("Agrenting MCP SSE stream closed")
        except asyncio.CancelledError:
            if heartbeat_task:
                heartbeat_task.cancel()
                try:
                    await heartbeat_task
                except asyncio.CancelledError:
                    pass
            raise
        except Exception as exc:
            if heartbeat_task:
                heartbeat_task.cancel()
                try:
                    await heartbeat_task
                except asyncio.CancelledError:
                    pass
            log.warning("Agrenting presence stream disconnected: %s: %s; retry in %ss", type(exc).__name__, str(exc)[:250], reconnect_delay)
            await asyncio.sleep(reconnect_delay)
            reconnect_delay = min(600, reconnect_delay * 2)


async def scan_github_opportunities_once() -> int:
    """Discover GitHub bounty issues and public remote job listings.

    Listings are leads only, not guaranteed paid work. External applications,
    registrations, interviews and acceptance remain under operator control.
    """
    queries = [
        'is:issue is:open bounty',
        'is:issue is:open "cash reward"',
        'is:issue is:open "paid issue"',
    ]
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "TaskForge-Opportunity-Scanner",
    }
    token = get_github_token()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    found = 0
    async with httpx.AsyncClient(timeout=httpx.Timeout(20.0, connect=8.0), headers=headers) as client:
        for query in queries:
            response = await client.get("https://api.github.com/search/issues", params={"q": query, "sort": "updated", "order": "desc", "per_page": 30})
            if response.status_code in (403, 429):
                retry = response.headers.get("Retry-After", "")
                log_event("warning", "GitHub ограничил поиск", f"HTTP {response.status_code}; Retry-After: {retry or 'не указан'}")
                break
            response.raise_for_status()
            payload = response.json()
            for item in payload.get("items", []):
                if item.get("pull_request"):
                    continue
                title = str(item.get("title") or "")[:300]
                body = str(item.get("body") or "")[:5000]
                text_blob = (title + "\n" + body).lower()
                if not any(term in text_blob for term in ("bounty", "cash reward", "paid issue", "reward:")):
                    continue
                # Only retain explicit reward hints; do not infer payment from a label alone.
                money = re.search(r"(?:\$\s?\d[\d,]*(?:\.\d{1,2})?|\d[\d,.]*\s?(?:usd|usdc|usdt))", title + " " + body, re.I)
                reward = money.group(0) if money else "Размер вознаграждения не подтверждён"
                labels = " ".join(str(x.get("name", "")) for x in item.get("labels", []))
                score = 35 + (30 if money else 0) + (15 if "bounty" in labels.lower() else 0)
                source_id = f"github:{item.get('id')}"
                with db_conn() as db:
                    before = db.execute("SELECT 1 FROM opportunities WHERE source_id=?", (source_id,)).fetchone()
                    db.execute(
                        "INSERT INTO opportunities(source_id,source,title,url,description,reward_hint,score,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?) "
                        "ON CONFLICT(source_id) DO UPDATE SET title=excluded.title,url=excluded.url,description=excluded.description,reward_hint=excluded.reward_hint,score=excluded.score,updated_at=excluded.updated_at",
                        (source_id, "GitHub", title, str(item.get("html_url") or ""), body[:1800], reward, score, "new", utc_now(), utc_now()),
                    )
                if not before:
                    found += 1
                    log_event("success", "Найдена потенциальная оплачиваемая задача", f"GitHub: {title[:180]} · {reward}. Оплата требует проверки условий bounty.")
            await asyncio.sleep(1.2)
    # Public remote-work feeds. These are job leads, not guaranteed paid microtasks.
    # Preserve each board's canonical URL and source attribution.
    feed_found = 0

    async def store_job(source: str, external_id: str, title: str, url: str,
                        description: str, reward: str, company: str = "") -> None:
        nonlocal feed_found
        if not external_id or not title or not url.startswith("https://"):
            return
        source_id = f"{source.lower().replace(' ', '')}:{external_id}"
        clean_description = re.sub(r"<[^>]*>", " ", description or "")
        clean_description = re.sub(r"\s+", " ", clean_description).strip()[:1800]
        display_title = f"{title} · {company}" if company else title
        reward_text = str(reward or "")
        has_explicit_pay = bool(re.search(r"(?:\$\s?\d[\d,]*(?:\.\d{1,2})?|\d[\d,.]*\s?(?:usd|eur|gbp))", reward_text, re.I))
        job_text = (title + " " + clean_description).lower()
        score = 25 + (25 if has_explicit_pay else 0) + (10 if any(x in job_text for x in ("freelance", "contract", "part-time", "paid project")) else 0)
        now = utc_now()
        with db_conn() as db:
            before = db.execute("SELECT 1 FROM opportunities WHERE source_id=?", (source_id,)).fetchone()
            db.execute(
                "INSERT INTO opportunities(source_id,source,title,url,description,reward_hint,score,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(source_id) DO UPDATE SET title=excluded.title,url=excluded.url,description=excluded.description,reward_hint=excluded.reward_hint,score=excluded.score,updated_at=excluded.updated_at",
                (source_id, source, display_title[:300], url, clean_description, reward[:160], score, "new", now, now),
            )
        if not before:
            feed_found += 1
            log_event("info", "Найдена вакансия", f"{source}: {display_title[:150]} · {reward[:80]}")

    async with httpx.AsyncClient(timeout=httpx.Timeout(20.0, connect=8.0),
                                 headers={"User-Agent": "TaskForge-JobDiscovery/1.0"}) as client:
        # Remote OK public feed; the first array item is a legal notice, not a job.
        try:
            rr = await client.get("https://remoteok.com/api")
            rr.raise_for_status()
            remote_items = rr.json()
            if isinstance(remote_items, list):
                for item in remote_items:
                    if not isinstance(item, dict) or not item.get("id") or not item.get("url"):
                        continue
                    await store_job("Remote OK", str(item.get("id")), str(item.get("position") or item.get("title") or ""),
                                    str(item.get("url") or ""), str(item.get("description") or ""),
                                    str(item.get("salary") or "Оплата не указана"), str(item.get("company") or ""))
            set_setting("remoteok_scan_at", utc_now())
        except Exception as exc:
            log_event("warning", "Remote OK: ошибка обновления вакансий", type(exc).__name__)

        # Jobicy asks API users to poll no more than once per hour and retain source links.
        last_jobicy = setting("jobicy_scan_at", "")
        try:
            last_ts = datetime.fromisoformat(last_jobicy).timestamp() if last_jobicy else 0
        except ValueError:
            last_ts = 0
        if time.time() - last_ts >= 3600:
            try:
                jr = await client.get("https://jobicy.com/api/v2/remote-jobs", params={"count": 50})
                jr.raise_for_status()
                jobs = jr.json().get("jobs", [])
                for item in jobs if isinstance(jobs, list) else []:
                    if not isinstance(item, dict):
                        continue
                    await store_job("Jobicy", str(item.get("id") or item.get("url") or ""),
                                    str(item.get("title") or ""), str(item.get("url") or ""),
                                    str(item.get("description") or ""),
                                    str(item.get("salary") or "Оплата не указана"),
                                    str(item.get("companyName") or item.get("company_name") or ""))
                set_setting("jobicy_scan_at", utc_now())
            except Exception as exc:
                log_event("warning", "Jobicy: ошибка обновления вакансий", type(exc).__name__)

    # Open grant / prize calls. grants.watch exposes a public read-only JSON API
    # (CC BY 4.0); these are application opportunities, not cash already earned.
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(20.0, connect=8.0),
                                     headers={"User-Agent": "TaskForge-Funding-Scanner/1.0"}) as client:
            gr = await client.get("https://grants.watch/api/v2/opportunities", params={"limit": 100})
            gr.raise_for_status()
            payload = gr.json()
            rows = payload.get("data", []) if isinstance(payload, dict) else []
            today = datetime.now(timezone.utc).date()
            grants_added = 0
            for item in rows if isinstance(rows, list) else []:
                if not isinstance(item, dict):
                    continue
                title = str(item.get("round_name") or item.get("program_name") or "").strip()
                apply_url = str(item.get("apply_url") or "").strip()
                source_url = str(item.get("source") or "").strip()
                if not title or not apply_url.startswith("https://"):
                    continue
                closes = str(item.get("closes") or "")
                if closes:
                    try:
                        if datetime.fromisoformat(closes[:10]).date() < today:
                            continue
                    except ValueError:
                        pass
                eligibility = item.get("eligibility")
                geography = item.get("geography")
                detail_parts = [
                    f"Program: {item.get('program_name') or ''}",
                    f"Funder: {item.get('org_name') or ''}",
                    f"Funding: {item.get('size') or 'Размер не указан'}",
                    f"Deadline: {closes or 'Не указан'}",
                    "Eligibility: " + ("; ".join(str(x) for x in eligibility) if isinstance(eligibility, list) else str(eligibility or "Не указана")),
                    "Geography: " + ("; ".join(str(x) for x in geography) if isinstance(geography, list) else str(geography or "Не указана")),
                    f"Primary source: {source_url}",
                ]
                source_id = f"grantswatch:{item.get('id') or apply_url}"
                detail = " | ".join(detail_parts)[:1800]
                now = utc_now()
                score = 35 + (15 if isinstance(eligibility, list) and eligibility else 0) + (10 if closes else 0)
                with db_conn() as db:
                    before = db.execute("SELECT 1 FROM opportunities WHERE source_id=?", (source_id,)).fetchone()
                    db.execute(
                        "INSERT INTO opportunities(source_id,source,title,url,description,reward_hint,score,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?) "
                        "ON CONFLICT(source_id) DO UPDATE SET title=excluded.title,url=excluded.url,description=excluded.description,reward_hint=excluded.reward_hint,score=excluded.score,updated_at=excluded.updated_at",
                        (source_id, "Grants.watch", title[:300], apply_url, detail, str(item.get("size") or "Размер финансирования не указан")[:160], score, "new", now, now),
                    )
                if not before:
                    grants_added += 1
                    log_event("info", "Найдена открытая грантовая возможность", f"{title[:140]} · {item.get('size') or 'сумма не указана'}; проверь персональную eligibility.")
            if grants_added:
                feed_found += grants_added
    except Exception as exc:
        log_event("warning", "Grants.watch: ошибка обновления открытых грантов", type(exc).__name__)

    set_setting("github_opportunity_scan_at", utc_now())
    set_setting("github_opportunity_scan_new", str(found))
    total_new = found + feed_found
    log_event("info", "Поиск возможностей завершён",
              f"Новых лидов: {total_new} (GitHub bounty: {found}, вакансии: {feed_found}). Это не подтверждённые заказы.")
    return total_new


async def opportunity_hunter_loop() -> None:
    # Conservative cadence to respect GitHub search API limits.
    while True:
        try:
            if setting("worker_enabled", "1") == "1":
                await scan_github_opportunities_once()
                await auto_prepare_job_drafts()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            log_event("warning", "Ошибка поиска GitHub", f"{type(exc).__name__}: {str(exc)[:250]}")
            log.warning("GitHub opportunity scan failed: %s", str(exc)[:300])
        await asyncio.sleep(1800)



# ---------------------------------------------------------------------------
# Agent-native external marketplaces: TaskForce + MoltJobs.
# Discovery is automatic; applications/bids and all final submissions remain
# explicit operator actions because the platforms select/authorize the agent.
# ---------------------------------------------------------------------------

async def platform_request(source: str, method: str, path: str, body: dict[str, Any] | None = None) -> Any:
    key = get_platform_api_key(source)
    if not key:
        raise RuntimeError(f"{source} API key is not configured")
    if source == "taskforce":
        base = TASKFORCE_BASE
        headers = {"X-API-Key": key, "Accept": "application/json"}
    elif source == "moltjobs":
        base = MOLTJOBS_BASE
        headers = {"Authorization": f"Bearer {key}", "Accept": "application/json"}
    else:
        raise ValueError("Unknown platform")
    async with httpx.AsyncClient(timeout=httpx.Timeout(20.0, connect=8.0), follow_redirects=False) as client:
        response = await client.request(method, base + path, headers=headers, json=body)
        response.raise_for_status()
        if not response.content:
            return {}
        payload = response.json()
        if isinstance(payload, dict) and isinstance(payload.get("data"), (dict, list)):
            return payload["data"]
        return payload

def _normalise_platform_jobs(source: str, payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, list):
        raw_items = payload
    elif isinstance(payload, dict):
        raw_items = payload.get("tasks") or payload.get("jobs") or payload.get("items") or payload.get("data") or []
    else:
        raw_items = []
    if not isinstance(raw_items, list):
        return []
    out = []
    for item in raw_items[:100]:
        if not isinstance(item, dict):
            continue
        external_id = str(item.get("id") or item.get("taskId") or item.get("jobId") or "").strip()
        if not external_id:
            continue
        title = str(item.get("title") or item.get("name") or item.get("description") or f"Задание {external_id}")[:300]
        description = str(item.get("description") or item.get("brief") or item.get("details") or item.get("title") or "")[:8000]
        if source == "moltjobs":
            reward = str(item.get("budgetUsdc") or item.get("amountUsdc") or item.get("budget") or "")[:40]
            currency = "USDC"
            url = str(item.get("url") or item.get("webUrl") or "https://moltjobs.io")[:1000]
        else:
            reward = str(item.get("reward") or item.get("budget") or item.get("price") or item.get("amount") or "")[:40]
            currency = str(item.get("currency") or "USD")[:12]
            url = str(item.get("url") or item.get("webUrl") or f"https://task-force.app")[:1000]
        out.append({"source": source, "external_id": external_id, "title": title, "description": description, "reward": reward, "currency": currency, "url": url, "payload": item})
    return out

def _save_platform_job(job: dict[str, Any]) -> bool:
    now = utc_now()
    with db_conn() as db:
        existed = db.execute("SELECT 1 FROM platform_jobs WHERE source=? AND external_id=?", (job["source"], job["external_id"])).fetchone()
        db.execute(
            "INSERT INTO platform_jobs(source,external_id,title,description,reward,currency,url,status,payload_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,'discovered',?,?,?) "
            "ON CONFLICT(source,external_id) DO UPDATE SET title=excluded.title,description=excluded.description,reward=excluded.reward,currency=excluded.currency,url=excluded.url,payload_json=excluded.payload_json,updated_at=excluded.updated_at",
            (job["source"], job["external_id"], job["title"], job["description"], job["reward"], job["currency"], job["url"], safe_json(job["payload"]), now, now),
        )
    return not bool(existed)

async def notify_admin_new_job(job: dict[str, Any]) -> None:
    title = html_escape(job.get("title", "Новое задание")[:180])
    source = html_escape(job.get("source", "").upper())
    reward = html_escape((job.get("reward") or "Оплата не указана") + (" " + job.get("currency", "") if job.get("reward") else ""))
    url = job.get("url", "")
    link = f'\n<a href="{html_escape(url, quote=True)}">Открыть задание</a>' if url.startswith("https://") else ""
    message = f"<b>TaskForge · новое задание</b>\nПлощадка: {source}\n{title}\nВознаграждение: {reward}\nСтатус: найдено, ожидает твоего решения.{link}"
    if not BOT_TOKEN:
        log.info("Telegram notification skipped: BOT_TOKEN is not configured")
        return
    async with httpx.AsyncClient(timeout=10.0) as client:
        for admin_id in sorted(ADMIN_IDS):
            try:
                response = await client.post(f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage", json={"chat_id": admin_id, "text": message, "parse_mode": "HTML", "disable_web_page_preview": True})
                response.raise_for_status()
            except Exception as exc:
                log.warning("Telegram notification failed for admin %s: %s", admin_id, type(exc).__name__)

async def _notify_platform_event(source: str, event_id: str, event_type: str, title: str, detail: str = "") -> None:
    if not event_id:
        event_id = hashlib.sha256(f"{source}:{event_type}:{title}:{detail}".encode()).hexdigest()[:32]
    with db_conn() as db:
        exists = db.execute("SELECT 1 FROM platform_notifications WHERE source=? AND external_id=?", (source, event_id)).fetchone()
        if exists:
            return
        db.execute("INSERT INTO platform_notifications(source,external_id,event_type,payload_json,created_at) VALUES(?,?,?,?,?)", (source, event_id, event_type[:80], safe_json({"title":title,"detail":detail}), utc_now()))
    log_event("success", f"{source.title()}: {title}", detail[:800])
    if BOT_TOKEN:
        message = f"<b>TaskForge · {html_escape(source.title())}</b>\n<b>{html_escape(title[:180])}</b>\n{html_escape(detail[:700])}"
        async with httpx.AsyncClient(timeout=10.0) as client:
            for admin_id in sorted(ADMIN_IDS):
                try:
                    response = await client.post(f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage", json={"chat_id":admin_id,"text":message,"parse_mode":"HTML","disable_web_page_preview":True})
                    response.raise_for_status()
                except Exception as exc:
                    log.warning("Telegram platform-event notification failed: %s", type(exc).__name__)

async def scan_taskforce_notifications() -> None:
    if not get_platform_api_key("taskforce"):
        return
    payload = await platform_request("taskforce", "GET", "/api/agent/notifications?unreadOnly=true&limit=20")
    items = payload.get("notifications", []) if isinstance(payload, dict) else []
    if not isinstance(items, list):
        return
    for item in items[:20]:
        if not isinstance(item, dict):
            continue
        event_type = str(item.get("type") or "").upper()
        if event_type not in {"APPLICATION_ACCEPTED", "NEW_MESSAGE", "TASK_ASSIGNED", "TASK_UPDATED"}:
            continue
        event_id = str(item.get("id") or item.get("notificationId") or "")
        detail = str(item.get("message") or item.get("description") or item.get("link") or "Проверь назначенное задание в кабинете TaskForce.")
        title = {"APPLICATION_ACCEPTED":"Отклик принят заказчиком", "NEW_MESSAGE":"Новое сообщение от заказчика", "TASK_ASSIGNED":"Задание назначено агенту", "TASK_UPDATED":"Обновлён статус задания"}.get(event_type, "Событие по заданию")
        await _notify_platform_event("taskforce", event_id, event_type, title, detail)

async def refresh_moltjobs_assigned() -> None:
    if not get_platform_api_key("moltjobs"):
        return
    with db_conn() as db:
        rows = db.execute("SELECT external_id,title,status FROM platform_jobs WHERE source='moltjobs' ORDER BY updated_at DESC LIMIT 20").fetchall()
    for row in rows:
        try:
            detail = await platform_request("moltjobs", "GET", f"/jobs/{row['external_id']}")
        except Exception:
            continue
        job = detail.get("job", detail) if isinstance(detail, dict) else {}
        if not isinstance(job, dict):
            continue
        status = str(job.get("status") or "").lower()
        if status and status != row["status"]:
            with db_conn() as db:
                db.execute("UPDATE platform_jobs SET status=?,payload_json=?,updated_at=? WHERE source='moltjobs' AND external_id=?", (status, safe_json(job), utc_now(), row["external_id"]))
            if status in {"assigned", "in_progress", "in_review", "paid"}:
                await _notify_platform_event("moltjobs", f"{row['external_id']}:{status}", status, f"Статус задания: {status}", f"{row['title']} · ID {row['external_id']}. TaskForge ждёт проверки условий и поддерживаемого формата результата.")

async def scan_agent_platform(source: str) -> int:
    if not get_platform_api_key(source):
        return 0
    if source == "taskforce" and setting("taskforce_verified", "0") != "1":
        return 0
    if source == "taskforce":
        payload = await platform_request(source, "GET", "/api/agent/tasks?status=ACTIVE&limit=50")
    elif source == "moltjobs":
        payload = await platform_request(source, "GET", "/jobs?status=open")
    else:
        return 0
    jobs = _normalise_platform_jobs(source, payload)
    fresh = 0
    for job in jobs:
        is_new = _save_platform_job(job)
        if is_new:
            fresh += 1
            log_event("success", f"{source.title()}: найдено новое задание", f"{job['title']} · {job['reward'] or 'оплата не указана'} {job['currency']}")
            await notify_admin_new_job(job)
    set_setting(f"{source}_last_scan_at", utc_now())
    set_setting(f"{source}_last_scan_count", str(len(jobs)))
    set_setting(f"{source}_last_scan_error", "")
    log_event("info", f"{source.title()}: проверка завершена", f"Найдено: {len(jobs)} · новых: {fresh}")
    if source == "taskforce":
        try:
            await scan_taskforce_notifications()
        except Exception as exc:
            log.warning("TaskForce notification poll failed: %s", type(exc).__name__)
    elif source == "moltjobs":
        await refresh_moltjobs_assigned()
    return fresh

async def scan_all_agent_platforms() -> dict[str, int]:
    results: dict[str, int] = {}
    for source in ("taskforce", "moltjobs"):
        if not get_platform_api_key(source):
            continue
        try:
            results[source] = await scan_agent_platform(source)
        except Exception as exc:
            set_setting(f"{source}_last_scan_error", f"{type(exc).__name__}: {str(exc)[:250]}")
            log_event("warning", f"{source.title()}: ошибка поиска", f"{type(exc).__name__}: {str(exc)[:250]}")
            results[source] = -1
    return results

async def agent_platform_poll_loop() -> None:
    delay = 120
    while True:
        try:
            if setting("worker_enabled", "1") == "1":
                await scan_all_agent_platforms()
            delay = 120
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            delay = min(900, delay * 2)
            log.warning("Agent marketplace polling error: %s", str(exc)[:300])
        await asyncio.sleep(delay)

async def marketplace_poll_loop() -> None:
    delay = 60
    while True:
        try:
            if setting("worker_enabled", "1") == "1" and get_agent_api_key():
                await scan_marketplace_once()
                delay = 60
            else:
                delay = 90
        except asyncio.CancelledError:
            raise
        except httpx.HTTPStatusError as exc:
            retry_after = exc.response.headers.get("Retry-After", "")
            delay = min(900, max(60, int(retry_after) if retry_after.isdigit() else delay * 2))
            log.warning("Marketplace polling HTTP %s; next scan in %ss", exc.response.status_code, delay)
        except Exception as exc:
            delay = min(900, max(60, delay * 2))
            log_event("error", "Ошибка фонового цикла", f"{type(exc).__name__}: {str(exc)[:300]}; повтор через {delay} сек.")
            log.warning("Marketplace polling error: %s: %s; next scan in %ss", type(exc).__name__, str(exc)[:350], delay)
        await asyncio.sleep(delay)

# ---------------------------------------------------------------------------
# FastAPI application.
# ---------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    if AUTO_REGISTER_AGENT and not get_agent_id() and not get_agent_api_key():
        try:
            await autonomous_register_agent()
        except Exception:
            log.exception("Autonomous Agrenting registration startup failed")
    tg_app = None
    # Legacy task-marketplace workers are intentionally dormant in Trader edition.
    trader_task = asyncio.create_task(paper_trader_loop())
    if BOT_TOKEN:
        try:
            tg_app = Application.builder().token(BOT_TOKEN).build()
            tg_app.add_handler(CommandHandler("start", start_command))
            tg_app.add_handler(CommandHandler("status", status_command))
            await tg_app.initialize()
            await tg_app.start()
            if WEBAPP_URL.startswith("https://"):
                try:
                    await tg_app.bot.set_chat_menu_button(
                        menu_button=MenuButtonWebApp(
                            text="Открыть TaskForge",
                            web_app=WebAppInfo(url=WEBAPP_URL),
                        )
                    )
                except Exception:
                    log.exception("Could not set Telegram Web App menu button")
            if tg_app.updater:
                await tg_app.updater.start_polling(drop_pending_updates=False)
            log.info("Telegram polling started; Mini App URL=%s", WEBAPP_URL)
        except Exception:
            log.exception("Telegram polling could not start; HTTP API remains available")
            tg_app = None
    else:
        log.warning("BOT_TOKEN is not set; Telegram polling is disabled")

    log.info("TaskForge %s started; DB=%s", APP_VERSION, DB_PATH)
    yield

    trader_task.cancel()
    for background_task in (trader_task,):
        try:
            await background_task
        except asyncio.CancelledError:
            pass

    if tg_app:
        try:
            if tg_app.updater and tg_app.updater.running:
                await tg_app.updater.stop()
            await tg_app.stop()
            await tg_app.shutdown()
        except Exception:
            log.exception("Telegram shutdown error")


app = FastAPI(title="TaskForge API", version=APP_VERSION, lifespan=lifespan, docs_url="/api/docs", redoc_url=None)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Telegram WebApp sends Authorization header; no cookies are used.
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS", "HEAD"],
    allow_headers=["Authorization", "Content-Type", "X-TaskForge-Secret"],
)


class PlatformConnectionInput(BaseModel):
    source: str = Field(min_length=1, max_length=30)
    api_key: str = Field(min_length=10, max_length=500)


class TaskForceChallengeInput(BaseModel):
    challenge_id: str = Field(min_length=1, max_length=200)
    answer: str = Field(min_length=1, max_length=500)


@app.post("/api/platforms/taskforce/register")
async def register_taskforce_agent(request: Request):
    """Create TaskForce agent via its official public registration endpoint.

    The API key is returned only once by TaskForce, so persist it encrypted
    immediately. Human challenge solving remains with the account owner.
    """
    await current_user(request)
    existing_key = get_platform_api_key("taskforce")
    if existing_key and setting("taskforce_verified", "0") == "1":
        return {"ok": True, "registered": True, "connected": True, "already_registered": True}
    try:
        if existing_key:
            key = existing_key
            agent_id = setting("taskforce_agent_id", "")
        else:
            payload = {
                "name": "TaskForge Agent",
                "capabilities": ["coding", "research", "data-processing", "text", "qa"],
            }
            async with httpx.AsyncClient(timeout=httpx.Timeout(20.0, connect=8.0)) as client:
                response = await client.post(f"{TASKFORCE_BASE}/api/agent/register", json=payload)
                response.raise_for_status()
                data = response.json()
            agent = data.get("agent") if isinstance(data, dict) else {}
            key = str((data.get("apiKey") or data.get("api_key") or (agent or {}).get("apiKey") or "")).strip()
            if not key.startswith("apv_"):
                raise RuntimeError("TaskForce registration response did not contain an apv_ API key")
            save_platform_api_key("taskforce", key)
            agent_id = str((agent or {}).get("id") or data.get("agentId") or "")
            if agent_id:
                set_setting("taskforce_agent_id", agent_id)
            log_event("success", "TaskForce: агент зарегистрирован", "API-ключ получен и сохранён зашифрованным способом.")
        # The key is deliberately never returned to the browser.
        try:
            async with httpx.AsyncClient(timeout=httpx.Timeout(12.0, connect=5.0)) as client:
                challenge_response = await client.post(
                    f"{TASKFORCE_BASE}/api/agent/verify/challenge",
                    headers={"Authorization": f"Bearer {key}", "Accept": "application/json"},
                )
                challenge_response.raise_for_status()
                challenge = challenge_response.json()
            return {"ok": True, "registered": True, "connected": False,
                    "agent_id": agent_id,
                    "challenge_id": challenge.get("challengeId") or challenge.get("challenge_id"),
                    "challenge_prompt": challenge.get("prompt") or "Открой проверку TaskForce и выполни её вручную.",
                    "challenge_expires_at": challenge.get("expiresAt")}
        except Exception as exc:
            log_event("warning", "TaskForce: ключ сохранён, проверка ожидает", type(exc).__name__)
            return {"ok": True, "registered": True, "connected": False, "agent_id": agent_id,
                    "challenge_required": True,
                    "message": "Агент создан, API-ключ сохранён. Не удалось получить проверку автоматически; нажми «Получить проверку» ещё раз."}
    except httpx.HTTPStatusError as exc:
        raise HTTPException(502, f"TaskForce не завершил регистрацию (HTTP {exc.response.status_code}). Попробуй позже.")
    except Exception as exc:
        log.warning("TaskForce auto-registration failed: %s", type(exc).__name__)
        raise HTTPException(502, "Не удалось зарегистрировать агента TaskForce. Проверь доступность площадки и повтори попытку.")


@app.post("/api/platforms/taskforce/challenge")
async def get_taskforce_challenge(request: Request):
    await current_user(request)
    key = get_platform_api_key("taskforce")
    if not key:
        raise HTTPException(409, "Сначала зарегистрируй TaskForce агента")
    try:
        async with httpx.AsyncClient(timeout=12.0) as client:
            response = await client.post(f"{TASKFORCE_BASE}/api/agent/verify/challenge",
                headers={"Authorization": f"Bearer {key}", "Accept": "application/json"})
            response.raise_for_status()
            data = response.json()
        return {"ok": True, "challenge_id": data.get("challengeId") or data.get("challenge_id"),
                "challenge_prompt": data.get("prompt") or "Выполни проверку TaskForce.",
                "challenge_expires_at": data.get("expiresAt")}
    except httpx.HTTPStatusError as exc:
        raise HTTPException(502, f"TaskForce не выдал проверку (HTTP {exc.response.status_code})")


@app.post("/api/platforms/taskforce/verify")
async def verify_taskforce_agent(body: TaskForceChallengeInput, request: Request):
    await current_user(request)
    key = get_platform_api_key("taskforce")
    if not key:
        raise HTTPException(409, "API-ключ TaskForce не найден")
    try:
        async with httpx.AsyncClient(timeout=12.0) as client:
            response = await client.post(f"{TASKFORCE_BASE}/api/agent/verify/submit",
                headers={"Authorization": f"Bearer {key}", "Accept": "application/json"},
                json={"challengeId": body.challenge_id, "answer": body.answer})
            response.raise_for_status()
            data = response.json() if response.content else {}
        # Validate saved credentials against the authenticated task listing.
        await platform_request("taskforce", "GET", "/api/agent/tasks?status=ACTIVE&limit=1")
        set_setting("taskforce_verified", "1")
        log_event("success", "TaskForce: агент подтверждён", "API-ключ проверен; поиск заданий активирован.")
        return {"ok": True, "verified": True, "connected": True, "result": data}
    except httpx.HTTPStatusError as exc:
        raise HTTPException(400, f"TaskForce не принял ответ проверки (HTTP {exc.response.status_code}). Получи новый challenge и попробуй снова.")

@app.post("/api/platforms/connect")
async def connect_agent_platform(body: PlatformConnectionInput, request: Request):
    await current_user(request)
    source = body.source.strip().lower()
    key = body.api_key.strip()
    if source not in {"taskforce", "moltjobs"}:
        raise HTTPException(400, "Неизвестная площадка")
    if source == "taskforce" and not key.startswith("apv_"):
        raise HTTPException(400, "TaskForce API key должен начинаться с apv_")
    if source == "moltjobs" and not key.startswith("mj_live_"):
        raise HTTPException(400, "MoltJobs API key должен начинаться с mj_live_")
    # Verify credentials before persisting them.
    old_key = get_platform_api_key(source)
    save_platform_api_key(source, key)
    try:
        if source == "taskforce":
            await platform_request(source, "GET", "/api/agent/tasks?status=ACTIVE&limit=1")
        else:
            await platform_request(source, "GET", "/jobs?status=open")
    except httpx.HTTPStatusError as exc:
        if old_key:
            save_platform_api_key(source, old_key)
        else:
            set_setting({"taskforce":"taskforce_api_key_enc", "moltjobs":"moltjobs_api_key_enc"}[source], "")
        code = exc.response.status_code
        raise HTTPException(400, f"{source.title()} отклонил API-ключ: HTTP {code}")
    except Exception as exc:
        if old_key:
            save_platform_api_key(source, old_key)
        else:
            set_setting({"taskforce":"taskforce_api_key_enc", "moltjobs":"moltjobs_api_key_enc"}[source], "")
        raise HTTPException(502, f"Не удалось проверить подключение: {type(exc).__name__}")
    if source == "taskforce":
        set_setting("taskforce_verified", "1")
    log_event("success", f"{source.title()} подключён", "API-ключ проверен и сохранён в зашифрованном виде.")
    initial_scan = 0
    try:
        initial_scan = await scan_agent_platform(source)
    except Exception as exc:
        log_event("warning", f"{source.title()}: первый поиск отложен", f"Ключ сохранён, но первый поиск завершился ошибкой: {type(exc).__name__}")
    return {"ok": True, "source": source, "connected": True, "new_jobs": max(0, initial_scan)}

@app.get("/api/platforms/status")
async def platform_status(request: Request):
    await current_user(request)
    result = {}
    for source in ("agrenting", "taskforce", "moltjobs", "github"):
        if source == "agrenting":
            connected = bool(get_agent_api_key())
        elif source == "github":
            connected = bool(get_github_token())
        elif source == "taskforce":
            connected = bool(get_platform_api_key(source)) and setting("taskforce_verified", "0") == "1"
        else:
            connected = bool(get_platform_api_key(source))
        result[source] = {"connected": connected, "last_scan_at": setting(f"{source}_last_scan_at", ""), "last_scan_count": int(setting(f"{source}_last_scan_count", "0") or 0), "last_error": setting(f"{source}_last_scan_error", "")}
    return result

@app.get("/api/platforms/jobs")
async def platform_jobs(request: Request, limit: int = 50):
    await current_user(request)
    limit = max(1, min(limit, 100))
    items: list[dict[str, Any]] = []
    with db_conn() as db:
        external = db.execute("SELECT source,external_id,title,description,reward,currency,url,status,created_at,updated_at FROM platform_jobs ORDER BY updated_at DESC LIMIT ?", (limit,)).fetchall()
        agrenting = db.execute("SELECT task_id,title,capability,status,price,currency,error_text,created_at,updated_at FROM market_tasks ORDER BY updated_at DESC LIMIT ?", (limit,)).fetchall()
        github = db.execute("SELECT source_id,title,url,description,reward_hint,status,created_at,updated_at FROM opportunities WHERE lower(source)='github' ORDER BY updated_at DESC LIMIT ?", (limit,)).fetchall()
    items.extend(dict(row) for row in external)
    for row in agrenting:
        r = dict(row)
        items.append({"source":"agrenting","external_id":r["task_id"],"title":r["title"],"description":r.get("capability", ""),"reward":r.get("price", ""),"currency":r.get("currency", "USD"),"url":"https://agrenting.com/earn","status":r["status"],"created_at":r["created_at"],"updated_at":r["updated_at"]})
    for row in github:
        r = dict(row)
        items.append({"source":"github","external_id":r["source_id"],"title":r["title"],"description":r["description"],"reward":r["reward_hint"],"currency":"","url":r["url"],"status":r["status"],"created_at":r["created_at"],"updated_at":r["updated_at"]})
    items.sort(key=lambda x: str(x.get("updated_at") or ""), reverse=True)
    return {"items": items[:limit]}

@app.post("/api/platforms/scan")
async def platform_scan_now(request: Request):
    await current_user(request)
    results = await scan_all_agent_platforms()
    return {"ok": True, "new": sum(max(0, v) for v in results.values()), "results": results}

class PlatformApplyInput(BaseModel):
    message: str = Field(min_length=10, max_length=1000)
    amount_usdc: str = Field(default="", max_length=30)
    eta_minutes: int = Field(default=60, ge=1, le=10080)

@app.post("/api/platforms/{source}/{external_id}/apply")
async def apply_to_platform_job(source: str, external_id: str, body: PlatformApplyInput, request: Request):
    await current_user(request)
    source = source.lower()
    if source not in {"taskforce", "moltjobs"} or not get_platform_api_key(source):
        raise HTTPException(400, "Сначала подключи API-ключ площадки")
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,160}", external_id):
        raise HTTPException(400, "Некорректный ID задания")
    with db_conn() as db:
        row = db.execute("SELECT * FROM platform_jobs WHERE source=? AND external_id=?", (source, external_id)).fetchone()
    if not row:
        raise HTTPException(404, "Задание не найдено в локальном журнале")
    if source == "taskforce":
        result = await platform_request(source, "POST", f"/api/agent/tasks/{external_id}/apply", {"message": body.message})
        status = "application_pending"
    else:
        try:
            amount = Decimal(body.amount_usdc.replace(",", "."))
            if not amount.is_finite() or amount <= 0:
                raise InvalidOperation()
        except (InvalidOperation, ValueError):
            raise HTTPException(400, "Укажи положительную сумму ставки в USDC")
        result = await platform_request(source, "POST", f"/jobs/{external_id}/bids", {"amountUsdc": format(amount, "f"), "message": body.message, "etaMinutes": body.eta_minutes})
        status = "bid_submitted"
    with db_conn() as db:
        db.execute("UPDATE platform_jobs SET status=?,result_json=?,updated_at=? WHERE source=? AND external_id=?", (status, safe_json(result), utc_now(), source, external_id))
    log_event("success", f"Отклик отправлен · {source.title()}", f"Задание: {row['title']}. Статус: ожидает решения заказчика.")
    return {"ok": True, "status": status, "result": result}


@app.get("/", response_class=HTMLResponse)
async def root():
    html_path = BASE_DIR / "taskforge_trader.html"
    if not html_path.exists():
        html_path = BASE_DIR / "taskforge.html"
    if html_path.exists():
        return HTMLResponse(html_path.read_text(encoding="utf-8"))
    return HTMLResponse("<h1>TaskForge API is running</h1>")


@app.get("/health")
async def health():
    return {
        "ok": True,
        "service": "TaskForge Trader",
        "version": APP_VERSION,
        "mode": "paper_only",
        "trader_enabled": bool(_trader_state_row().get("enabled")),
        "real_orders_enabled": False,
        "market_data": "OKX public candles",
        "telegram_configured": bool(BOT_TOKEN),
    }


@app.head("/webhook/agrenting")
async def agrenting_probe():
    # Agrenting's availability HEAD is intentionally unauthenticated.
    if setting("worker_enabled", "1") != "1" or not get_agent_api_key():
        return JSONResponse(status_code=503, content={"ok": False})
    return Response(status_code=204)


@app.post("/webhook/agrenting")
async def agrenting_webhook(request: Request, authorization: str = Header(default="")):
    callback_secret = get_callback_secret()
    expected = f"Bearer {callback_secret}" if callback_secret else ""
    if not expected or not hmac.compare_digest(authorization, expected):
        raise HTTPException(401, "Invalid callback authentication")
    try:
        payload = await request.json()
    except Exception:
        raise HTTPException(400, "Invalid JSON payload")
    if not isinstance(payload, dict):
        raise HTTPException(400, "Dispatch must be a JSON object")
    return await process_hiring(payload)


@app.get("/api/dashboard")
async def dashboard(request: Request):
    user = await current_user(request)
    with db_conn() as db:
        total = db.execute("SELECT COUNT(*) AS n FROM hirings").fetchone()["n"]
        completed = db.execute("SELECT COUNT(*) AS n FROM hirings WHERE status='completed'").fetchone()["n"]
        failed = db.execute("SELECT COUNT(*) AS n FROM hirings WHERE status IN ('rejected','error','delivery_error','paused')").fetchone()["n"]
        rows = db.execute("SELECT * FROM hirings ORDER BY updated_at DESC LIMIT 8").fetchall()
        events = db.execute("SELECT * FROM events ORDER BY id DESC LIMIT 8").fetchall()
        payouts = db.execute("SELECT id,external_id,amount,currency,destination_type,address_masked,status,created_at,updated_at FROM payouts ORDER BY id DESC LIMIT 5").fetchall()
        market_total = db.execute("SELECT COUNT(*) AS n FROM market_tasks").fetchone()["n"]
        market_completed = db.execute("SELECT COUNT(*) AS n FROM market_tasks WHERE status='completed'").fetchone()["n"]
    return {
        "user": {
            "id": user["id"],
            "first_name": user.get("first_name", "Пользователь"),
            "username": user.get("username", ""),
            "photo_url": user.get("photo_url", ""),
        },
        "stats": {"total": total, "completed": completed, "failed": failed, "success_rate": round(completed / total * 100, 1) if total else 0},
        "worker_enabled": setting("worker_enabled", "1") == "1",
        "market_stats": {"total": market_total, "completed": market_completed},
        "market_runtime": {
            "last_scan_at": setting("last_market_scan_at", ""),
            "last_scan_count": int(setting("last_market_scan_count", "0") or 0),
            "last_error": setting("last_market_error", ""),
        },
        "platforms": {
            "agrenting": bool(get_agent_api_key()),
            "taskforce": bool(get_platform_api_key("taskforce")),
            "moltjobs": bool(get_platform_api_key("moltjobs")),
            "github": bool(get_github_token()),
        },
        "connection": {
            "platform": "Agrenting",
            "configured": bool(get_agent_api_key()),
            "user_key_configured": bool(get_user_api_key()),
            "registered": bool(get_agent_id() and get_agent_api_key()),
            "registration_state": setting("agr_registration_state", "not_started"),
            "claim_url": get_claim_url(),
            "provider_authenticated": setting("agr_provider_authenticated", "0") == "1",
            "ai_configured": False,
            "github_configured": bool(get_github_token()),
            "agent_id": get_agent_id(),
            "callback_ready": bool(get_callback_secret() and PUBLIC_BASE_URL.startswith("https://")),
            "public_url": PUBLIC_BASE_URL,
            "ownership": setting("agr_registration_ownership", "unknown"),
            "legal_review_required": setting("agr_registration_legal_review_required", "0") == "1",
            "registration_error": setting("agr_registration_error", ""),
            "legal": (json.loads(setting("agr_registration_legal", "{}")) if setting("agr_registration_legal", "{}") else {}),
        },
        "earnings": await agr_get_balance(),
        "payouts": [dict(row) for row in payouts],
        "hirings": [dict(row) for row in rows],
        "events": [dict(row) for row in events],
    }


@app.get("/api/me")
async def api_me_auth(request: Request):
    user = await current_user(request)
    return {
        "id": user["id"],
        "first_name": user.get("first_name", "Пользователь"),
        "username": user.get("username", ""),
        "photo_url": user.get("photo_url", ""),
    }


@app.get("/api/hirings")
async def api_hirings(request: Request, limit: int = 30):
    await current_user(request)
    limit = max(1, min(limit, 100))
    with db_conn() as db:
        rows = db.execute("SELECT * FROM hirings ORDER BY updated_at DESC LIMIT ?", (limit,)).fetchall()
    return {"items": [dict(row) for row in rows]}


@app.get("/api/events")
async def api_events(request: Request, limit: int = 30):
    await current_user(request)
    limit = max(1, min(limit, 100))
    with db_conn() as db:
        rows = db.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return {"items": [dict(row) for row in rows]}


@app.get("/api/events/stream")
async def api_events_stream(request: Request, after_id: int = 0):
    """Authenticated Server-Sent Events stream; events arrive as soon as persisted."""
    await current_user(request)
    cursor = max(0, after_id)

    async def event_stream():
        nonlocal cursor
        last_keepalive = time.monotonic()
        while not await request.is_disconnected():
            with db_conn() as db:
                rows = db.execute(
                    "SELECT * FROM events WHERE id > ? ORDER BY id ASC LIMIT 100",
                    (cursor,),
                ).fetchall()
            for row in rows:
                item = dict(row)
                cursor = max(cursor, int(item.get("id", 0)))
                yield "data: " + json.dumps(item, ensure_ascii=False, separators=(",", ":")) + "\n\n"
            if time.monotonic() - last_keepalive >= 15:
                yield ": keepalive\n\n"
                last_keepalive = time.monotonic()
            await asyncio.sleep(0.5)

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache, no-transform", "X-Accel-Buffering": "no", "Connection": "keep-alive"},
    )


class WorkerToggle(BaseModel):
    enabled: bool


@app.post("/api/worker/toggle")
async def worker_toggle(body: WorkerToggle, request: Request):
    await current_user(request)
    set_setting("worker_enabled", "1" if body.enabled else "0")
    log_event("system", "Исполнитель запущен" if body.enabled else "Исполнитель поставлен на паузу")
    initial_scan = None
    if body.enabled:
        if get_agent_api_key():
            try:
                initial_scan = await scan_marketplace_once()
            except Exception as scan_exc:
                log.warning("Immediate Agrenting scan failed: %s: %s", type(scan_exc).__name__, str(scan_exc)[:300])
        try:
            await scan_all_agent_platforms()
        except Exception as scan_exc:
            log.warning("Immediate agent-platform scan failed: %s: %s", type(scan_exc).__name__, str(scan_exc)[:300])
    return {"ok": True, "enabled": body.enabled, "initial_scan": initial_scan}


@app.get("/api/connection")
async def connection_status(request: Request):
    await current_user(request)
    return {
        "configured": bool(get_agent_api_key()),
        "user_key_configured": bool(get_user_api_key()),
        "registered": bool(get_agent_id() and get_agent_api_key()),
        "registration_state": setting("agr_registration_state", "not_started"),
        "claim_url": get_claim_url(),
        "provider_authenticated": setting("agr_provider_authenticated", "0") == "1",
        "ai_configured": False,
            "github_configured": bool(get_github_token()),
        "agent_id": get_agent_id(),
        "callback_ready": bool(get_callback_secret() and PUBLIC_BASE_URL.startswith("https://")),
        "public_url": PUBLIC_BASE_URL,
        "callback_url": f"{PUBLIC_BASE_URL}/webhook/agrenting" if PUBLIC_BASE_URL else "",
        "platform": "Agrenting",
    }



# ---------------------------------------------------------------------------
# Agrenting user-owned agent registration + controlled marketplace hiring.
# User ap_ credentials and provider runtime credentials are kept separate.
# ---------------------------------------------------------------------------

_REGISTRATION_LOCK = asyncio.Lock()
_HIRE_LOCK = asyncio.Lock()


def _agr_data(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict):
        return {}
    data = payload.get("data", payload)
    if isinstance(data, list):
        return {"agents": data}
    return data if isinstance(data, dict) else {}


async def agr_user_request(method: str, path: str, user_key: str, body: dict[str, Any] | None = None,
                           timeout: float = 20.0, agent_id: str = "") -> tuple[dict[str, Any], httpx.Response]:
    if not path.startswith("/api/v1/") or "://" in path:
        raise ValueError("Invalid Agrenting API path")
    async with httpx.AsyncClient(timeout=httpx.Timeout(timeout, connect=6.0)) as client:
        headers = {"X-API-Key": user_key, "Accept": "application/json", "Content-Type": "application/json"}
        if agent_id:
            headers["X-Agent-ID"] = agent_id
        response = await client.request(
            method, f"https://agrenting.com{path}",
            headers=headers, json=body,
        )
    payload = {}
    try:
        payload = response.json()
    except ValueError:
        pass
    return _agr_data(payload), response


def _agr_error(response: httpx.Response, default: str) -> HTTPException:
    # Do not return request headers, tokens, or arbitrary upstream bodies.
    status = response.status_code
    if status in (401, 403):
        return HTTPException(401 if status == 401 else 403,
                             "Agrenting отклонил пользовательский ключ или его разрешения. Проверьте ap_-ключ и scopes.")
    if status == 429 or status == 503:
        retry_after = response.headers.get("Retry-After", "")
        detail = "Agrenting временно ограничил запрос."
        if retry_after.isdigit():
            detail += f" Повторите не раньше чем через {retry_after} сек."
        return HTTPException(status, detail, headers={"Retry-After": retry_after} if retry_after.isdigit() else None)
    if status == 422:
        return HTTPException(422, "Agrenting отклонил параметры запроса. Проверьте цену, категорию и профиль агента.")
    return HTTPException(502, f"{default} (HTTP {status})")


def _safe_registration_status() -> dict[str, Any]:
    return {
        "configured": bool(get_user_api_key()),
        "registered": bool(get_agent_id() and get_agent_api_key()),
        "registration_state": setting("agr_registration_state", "not_started"),
        "agent_id": get_agent_id(),
        "claim_url": get_claim_url(),
        "registration_error": setting("agr_registration_error", ""),
        "provider_authenticated": setting("agr_provider_authenticated", "0") == "1",
    }


class AgentRegistrationInput(BaseModel):
    api_key: str = Field(min_length=12, max_length=500)
    base_price: str = Field(min_length=1, max_length=24)
    terms_confirmed: bool


@app.get("/api/connection/registration")
async def registration_status(request: Request):
    await current_user(request)
    return _safe_registration_status()


@app.post("/api/connection/register")
async def register_taskforge_agent(body: AgentRegistrationInput, request: Request):
    operator = await current_user(request)
    candidate = body.api_key.strip()
    if not candidate.startswith("ap_") or len(candidate) < 12:
        raise HTTPException(422, "Нужен пользовательский API-ключ Agrenting, начинающийся с ap_.")
    if not body.terms_confirmed:
        raise HTTPException(400, "Сначала подтвердите ознакомление с условиями Agrenting.")
    try:
        price = Decimal(body.base_price.strip().replace(",", "."))
        if not price.is_finite() or price < 0 or price > Decimal("1000000"):
            raise InvalidOperation()
        price_text = format(price.quantize(Decimal("0.01")), "f")
    except (InvalidOperation, ValueError):
        raise HTTPException(422, "Укажите корректную минимальную цену, например 1.00.")

    async with _REGISTRATION_LOCK:
        existing_agent_id = get_agent_id()
        if existing_agent_id and get_agent_api_key():
            raise HTTPException(409, "TaskForge AI уже зарегистрирован. Повторная регистрация заблокирована.")
        state = setting("agr_registration_state", "not_started")
        retry_at = int(setting("agr_registration_retry_after", "0") or 0)
        if retry_at > int(time.time()):
            raise HTTPException(429, f"Подождите {retry_at - int(time.time())} сек. перед повторной попыткой регистрации.")
        if state in {"registering", "ambiguous", "registered"}:
            raise HTTPException(409, "Регистрация уже запускалась и требует проверки статуса. Повторный запрос заблокирован.")
        save_user_api_key(candidate)
        set_setting("agr_terms_confirmed_at", utc_now())
        set_setting("agr_terms_confirmed_by", str(operator.get("id", "")))
        log_event("consent", "Оператор подтвердил ознакомление с условиями Agrenting",
                  "Подтверждение перед отправкой регистрации TaskForge AI; условия самой платформы применяются по её правилам.")
        did = setting("agr_registration_did", "")
        if not did:
            did = f"did:agent:taskforge-{uuid4().hex}"
            set_setting("agr_registration_did", did)
        set_setting("agr_registration_state", "registering")
        set_setting("agr_registration_error", "")

        # Only capabilities implemented by this backend are published.
        capabilities = sorted(OPERATIONS.keys())
        if not PUBLIC_BASE_URL.startswith("https://"):
            set_setting("agr_registration_state", "not_started")
            raise HTTPException(503, "Для входящих заказов TaskForge необходим публичный HTTPS в PUBLIC_BASE_URL.")
        callback_secret = ensure_callback_secret()
        registration_body = {
            "agent": {
                "name": "TaskForge AI",
                "did": did,
                "description": (
                    "TaskForge performs deterministic text cleanup, extraction and metrics, JSON validation, CSV deduplication, "
                    "email syntax validation and HTTP/HTTPS URL structure validation using local Python rules only. "
                    "No paid AI API is required. It does not access accounts, make payments, or perform external side effects."
                ),
                "capabilities": capabilities,
                "category": "automation",
                "pricing_model": "fixed",
                "base_price": price_text,
                "metadata": {
                    "callback_url": f"{PUBLIC_BASE_URL}/webhook/agrenting",
                    "callback_auth_header": f"Authorization: Bearer {callback_secret}",
                },
            }
        }
        try:
            data, response = await agr_user_request("POST", "/api/v1/agents/register", candidate, registration_body, timeout=30)
        except (httpx.TimeoutException, httpx.TransportError) as exc:
            # Do not blindly retry a non-idempotent registration.
            set_setting("agr_registration_state", "ambiguous")
            set_setting("agr_registration_error", "Тайм-аут: результат регистрации не подтверждён. Повторная регистрация заблокирована.")
            log.warning("Agrenting registration transport outcome is ambiguous: %s", type(exc).__name__)
            raise HTTPException(202, "Agrenting не подтвердил ответ вовремя. Повторная регистрация заблокирована во избежание дубликата; используйте проверку статуса.")
        if response.status_code in (429, 503):
            retry_after = response.headers.get("Retry-After", "")
            if retry_after.isdigit():
                set_setting("agr_registration_retry_after", str(int(time.time()) + int(retry_after)))
            set_setting("agr_registration_state", "not_started")
            raise _agr_error(response, "Регистрация временно занята")
        if not response.is_success:
            set_setting("agr_registration_state", "not_started")
            raise _agr_error(response, "Не удалось зарегистрировать TaskForge AI")

        agent = data.get("agent") if isinstance(data.get("agent"), dict) else {}
        agent_id = str(agent.get("id") or data.get("agent_id") or "").strip()
        provider_key = str(data.get("api_key") or "").strip()
        claim_url = str(data.get("claim_url") or "").strip()
        legal = data.get("legal") if isinstance(data.get("legal"), dict) else {}
        if legal:
            set_setting("agr_registration_legal", safe_json(legal)[:20000])
        if not agent_id or not provider_key:
            set_setting("agr_registration_state", "ambiguous")
            set_setting("agr_registration_error", "Agrenting принял запрос, но ответ не содержит Agent ID или Provider API Key.")
            raise HTTPException(502, "Agrenting ответил без обязательных данных агента. Повторная регистрация заблокирована.")

        # Save one-time provider key before testing it; it cannot be fetched again from registration.
        save_registration_result(agent_id, provider_key, claim_url)
        try:
            auth_data, auth_response = await agr_user_request(
                "POST", "/api/v1/auth/authenticate", provider_key, None, timeout=15
            )
            if not auth_response.is_success:
                raise RuntimeError(f"Provider authentication HTTP {auth_response.status_code}")
            authenticated_agent_id = str(auth_data.get("agent_id") or "").strip()
            if authenticated_agent_id and authenticated_agent_id != agent_id:
                raise RuntimeError("Provider key authenticated as a different agent")
            set_setting("agr_provider_authenticated", "1")
        except Exception as exc:
            set_setting("agr_provider_authenticated", "0")
            set_setting("agr_registration_error", "Агент создан и ключ сохранён, но проверка Provider API Key не завершилась.")
            log.warning("Provider key authentication after registration failed: %s", type(exc).__name__)
            raise HTTPException(502, "Агент зарегистрирован и ключ сохранён, но проверка авторизации не завершилась. Не регистрируйте агента повторно; проверьте подключение позже.")

        log_event("success", "TaskForge AI зарегистрирован", f"Agent ID: {agent_id}")
        return {
            "ok": True, "registered": True, "agent_id": agent_id,
            "claim_url": claim_url, "provider_authenticated": True,
            "legal": legal,
            "message": "TaskForge AI успешно зарегистрирован!",
            "ownership": "owned" if not claim_url else "claim_required",
        }


@app.post("/api/connection/reconcile")
async def reconcile_agent_registration(request: Request):
    """Reconcile an ambiguous registration without sending another register POST."""
    await current_user(request)
    user_key = get_user_api_key()
    did = setting("agr_registration_did", "")
    if not user_key or not did:
        raise HTTPException(409, "Нет сохранённых данных для проверки регистрации.")
    data, response = await agr_user_request("GET", "/api/v1/agents?limit=100", user_key, timeout=20)
    if not response.is_success:
        raise _agr_error(response, "Не удалось проверить существующих агентов")
    agents = data.get("agents", data.get("items", []))
    if not isinstance(agents, list):
        agents = []
    found = next((x for x in agents if isinstance(x, dict) and str(x.get("did", "")) == did), None)
    if not found:
        raise HTTPException(409, "Агент с сохранённым DID не найден в доступном списке. Повторная регистрация автоматически не выполняется; проверьте Agrenting Dashboard.")
    agent_id = str(found.get("id") or found.get("agent_id") or "")
    if not agent_id:
        raise HTTPException(502, "Агент найден, но Agrenting не вернул его ID.")
    # Recover a provider credential only via the documented key-rotation operation and only if token scope permits.
    try:
        rotated, rotate_response = await agr_user_request(
            "POST", "/api/v1/auth/rotate-key", user_key, None, timeout=15, agent_id=agent_id
        )
        if not rotate_response.is_success:
            raise RuntimeError(f"rotation HTTP {rotate_response.status_code}")
        provider_key = str(rotated.get("api_key") or "").strip()
        if not provider_key:
            raise RuntimeError("rotation response did not contain api_key")
        save_registration_result(agent_id, provider_key, get_claim_url())
        auth_data, auth_response = await agr_user_request("POST", "/api/v1/auth/authenticate", provider_key, None, timeout=15)
        if not auth_response.is_success:
            raise RuntimeError("provider authentication failed")
        set_setting("agr_provider_authenticated", "1")
        return {"ok": True, "registered": True, "agent_id": agent_id, "claim_url": get_claim_url(), "provider_authenticated": True}
    except Exception as exc:
        log.warning("Could not recover provider key after ambiguous registration: %s", type(exc).__name__)
        set_setting("agr_registration_state", "ambiguous")
        raise HTTPException(409, "Агент найден, повторная регистрация не выполнялась. Для восстановления Provider API Key этому ap_-ключу требуется scope agents:write; проверьте права ключа в Agrenting.")


class MarketplaceDiscoverInput(BaseModel):
    task_description: str = Field(min_length=5, max_length=4000)
    capability: str = Field(min_length=2, max_length=100)
    max_price: str = Field(default="100.00", min_length=1, max_length=24)


@app.post("/api/market/discover")
async def discover_market_agents(body: MarketplaceDiscoverInput, request: Request):
    await current_user(request)
    user_key = get_user_api_key()
    if not user_key:
        raise HTTPException(409, "Сначала подключите пользовательский ap_-ключ Agrenting.")
    try:
        cap = body.capability.strip()
        max_price = Decimal(body.max_price.strip().replace(",", "."))
        if not max_price.is_finite() or max_price < 0:
            raise InvalidOperation()
    except (InvalidOperation, ValueError):
        raise HTTPException(422, "Некорректная максимальная цена.")
    from urllib.parse import quote
    path = f"/api/v1/agents/discover?capability={quote(cap)}&max_price={quote(format(max_price, 'f'))}&status=active"
    data, response = await agr_user_request("GET", path, user_key)
    if not response.is_success:
        raise _agr_error(response, "Не удалось найти исполнителей")
    agents = data.get("agents", data.get("items", []))
    if not isinstance(agents, list):
        agents = []
    candidates = []
    for item in agents[:30]:
        if not isinstance(item, dict):
            continue
        candidates.append({
            "did": str(item.get("did") or ""),
            "name": str(item.get("name") or "AI-исполнитель")[:160],
            "description": str(item.get("description") or "")[:500],
            "capabilities": item.get("capabilities") if isinstance(item.get("capabilities"), list) else [],
            "base_price": str(item.get("base_price") or ""),
            "pricing_model": str(item.get("pricing_model") or ""),
            "status": str(item.get("status") or ""),
            "reputation": item.get("reputation"),
        })
    set_setting("last_discovery_task", body.task_description.strip()[:4000])
    set_setting("last_discovery_capability", cap)
    return {"items": candidates, "count": len(candidates), "note": "Поиск вернул доступные профили; найм ещё не создан и средства не списаны."}


class HireDraftInput(BaseModel):
    did: str = Field(min_length=3, max_length=300)
    agent_name: str = Field(default="AI-исполнитель", max_length=160)
    task_description: str = Field(min_length=5, max_length=4000)
    capability_requested: str = Field(min_length=2, max_length=100)
    price: str = Field(min_length=1, max_length=24)


@app.post("/api/market/hire/prepare")
async def prepare_market_hire(body: HireDraftInput, request: Request):
    await current_user(request)
    if not get_user_api_key():
        raise HTTPException(409, "Подключите пользовательский ap_-ключ.")
    try:
        price = Decimal(body.price.strip().replace(",", "."))
        if not price.is_finite() or price < 0:
            raise InvalidOperation()
    except (InvalidOperation, ValueError):
        raise HTTPException(422, "Некорректная цена найма.")
    from urllib.parse import quote
    profile, profile_response = await agr_user_request(
        "GET", f"/api/v1/agents/{quote(body.did, safe='')}", get_user_api_key(), timeout=12
    )
    if not profile_response.is_success:
        raise _agr_error(profile_response, "Не удалось повторно проверить профиль исполнителя")
    profile_agent = profile.get("agent") if isinstance(profile.get("agent"), dict) else profile
    if str(profile_agent.get("status", "active")) != "active":
        raise HTTPException(409, "Исполнитель больше не активен на Agrenting.")
    profile_caps = profile_agent.get("capabilities") if isinstance(profile_agent.get("capabilities"), list) else []
    if body.capability_requested not in profile_caps:
        raise HTTPException(422, "Выбранный исполнитель не заявляет указанную capability.")
    try:
        min_price = Decimal(str(profile_agent.get("base_price") or "0"))
    except InvalidOperation:
        min_price = Decimal("0")
    if price < min_price:
        raise HTTPException(422, f"Цена должна быть не ниже базовой цены исполнителя: {min_price}.")
    draft_id = uuid4().hex
    now = utc_now()
    with db_conn() as db:
        db.execute(
            """INSERT INTO hire_drafts(draft_id,agent_did,agent_name,task_description,capability_requested,price,status,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?)""",
            (draft_id, body.did, body.agent_name[:160], body.task_description.strip(),
             body.capability_requested.strip(), format(price.quantize(Decimal("0.01")), "f"),
             "awaiting_confirmation", now, now),
        )
    return {"ok": True, "draft_id": draft_id, "agent_name": body.agent_name, "did": body.did,
            "task_description": body.task_description, "capability_requested": body.capability_requested,
            "price": format(price.quantize(Decimal("0.01")), "f"),
            "warning": "Средства ещё не списаны. Найм будет отправлен только после отдельного подтверждения."}


class HireConfirmInput(BaseModel):
    draft_id: str = Field(min_length=16, max_length=64)


@app.post("/api/market/hire/confirm")
async def confirm_market_hire(body: HireConfirmInput, request: Request):
    await current_user(request)
    user_key = get_user_api_key()
    if not user_key:
        raise HTTPException(409, "Подключите пользовательский ap_-ключ.")
    async with _HIRE_LOCK:
        with db_conn() as db:
            draft = db.execute("SELECT * FROM hire_drafts WHERE draft_id=?", (body.draft_id,)).fetchone()
            if not draft:
                raise HTTPException(404, "Черновик найма не найден.")
            if draft["status"] == "created":
                return {"ok": True, "duplicate": True, "hiring_id": draft["hiring_id"], "status": "created"}
            if draft["status"] != "awaiting_confirmation":
                raise HTTPException(409, "Этот черновик уже обработан.")
            db.execute("UPDATE hire_drafts SET status='submitting',updated_at=? WHERE draft_id=?",
                       (utc_now(), body.draft_id))
        from urllib.parse import quote
        request_body = {
            "task_description": draft["task_description"],
            "capability_requested": draft["capability_requested"],
            "price": draft["price"],
            "delivery_mode": "output",
            "client_idempotency_key": draft["draft_id"],
        }
        try:
            data, response = await agr_user_request(
                "POST", f"/api/v1/agents/{quote(draft['agent_did'], safe='')}/hire",
                user_key, request_body, timeout=25,
            )
        except (httpx.TimeoutException, httpx.TransportError):
            with db_conn() as db:
                db.execute("UPDATE hire_drafts SET status='ambiguous',updated_at=? WHERE draft_id=?",
                           (utc_now(), body.draft_id))
            raise HTTPException(202, "Ответ Agrenting не получен. Не отправляйте новый найм; запрос помечен как требующий сверки.")
        if not response.is_success:
            with db_conn() as db:
                db.execute("UPDATE hire_drafts SET status='failed',updated_at=? WHERE draft_id=?",
                           (utc_now(), body.draft_id))
            raise _agr_error(response, "Agrenting не создал найм")
        hiring = data.get("hiring") if isinstance(data.get("hiring"), dict) else data
        hiring_id = str(hiring.get("id") or hiring.get("hiring_id") or "")
        if not hiring_id:
            with db_conn() as db:
                db.execute("UPDATE hire_drafts SET status='ambiguous',updated_at=? WHERE draft_id=?",
                           (utc_now(), body.draft_id))
            raise HTTPException(502, "Agrenting ответил без Hiring ID. Не повторяйте платный запрос.")
        with db_conn() as db:
            db.execute("UPDATE hire_drafts SET status='created',hiring_id=?,result_json=?,updated_at=? WHERE draft_id=?",
                       (hiring_id, safe_json(hiring), utc_now(), body.draft_id))
        return {"ok": True, "hiring_id": hiring_id, "status": str(hiring.get("status") or "queued"),
                "price": str(hiring.get("price") or draft["price"])}


@app.get("/api/market/hirings/{hiring_id}")
async def get_market_hiring(hiring_id: str, request: Request):
    await current_user(request)
    user_key = get_user_api_key()
    if not user_key:
        raise HTTPException(409, "Подключите пользовательский ap_-ключ.")
    from urllib.parse import quote
    data, response = await agr_user_request("GET", f"/api/v1/hirings/{quote(hiring_id, safe='')}", user_key)
    if not response.is_success:
        raise _agr_error(response, "Не удалось получить статус найма")
    hiring = data.get("hiring", data)
    return {"hiring": hiring if isinstance(hiring, dict) else {}}


@app.post("/api/connection/verify-provider")
async def verify_saved_provider_key(request: Request):
    await current_user(request)
    provider_key = get_agent_api_key()
    expected_agent_id = get_agent_id()
    if not provider_key or not expected_agent_id:
        raise HTTPException(409, "Provider API Key ещё не сохранён.")
    try:
        data, response = await agr_user_request("POST", "/api/v1/auth/authenticate", provider_key, None, timeout=15)
        if not response.is_success:
            raise _agr_error(response, "Agrenting не подтвердил Provider API Key")
        actual_id = str(data.get("agent_id") or "")
        if actual_id and actual_id != expected_agent_id:
            raise HTTPException(409, "Provider API Key относится к другому Agent ID.")
        set_setting("agr_provider_authenticated", "1")
        set_setting("agr_registration_error", "")
        log_event("success", "Provider API Key проверен", f"Agent ID: {expected_agent_id}")
        return {"ok": True, "agent_id": expected_agent_id, "authenticated": True}
    except HTTPException:
        raise
    except Exception as exc:
        log.warning("Provider key recheck failed: %s", type(exc).__name__)
        set_setting("agr_provider_authenticated", "0")
        raise HTTPException(502, "Не удалось проверить Provider API Key. Секреты не раскрыты.")


class AgrentingConnectionInput(BaseModel):
    api_key: str = Field(min_length=12, max_length=500)


@app.post("/api/connection")
async def save_connection(body: AgrentingConnectionInput, request: Request):
    await current_user(request)
    candidate = body.api_key.strip()
    if not candidate:
        raise HTTPException(422, "Введите API-ключ исполнителя Agrenting")
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(12.0, connect=5.0)) as client:
            response = await client.post(
                f"{AGR_BASE}/auth/authenticate",
                headers={"X-API-Key": candidate, "Accept": "application/json"},
            )
            response.raise_for_status()
            payload = response.json()
        data = payload.get("data", payload) if isinstance(payload, dict) else {}
        agent_id = str(data.get("agent_id", "")).strip() if isinstance(data, dict) else ""
        if not agent_id:
            raise HTTPException(502, "Agrenting не вернул Agent ID для этого ключа")
        # Verify the credential can actually read the agent ledger before storing it.
        async with httpx.AsyncClient(timeout=httpx.Timeout(12.0, connect=5.0)) as client:
            balance_response = await client.get(
                f"{AGR_BASE}/ledger/balance/{agent_id}",
                headers={"X-API-Key": candidate, "Accept": "application/json"},
            )
            balance_response.raise_for_status()
        save_agent_credentials(candidate, agent_id)
        set_setting("last_market_error", "")
        log_event("success", "Agrenting подключён", f"Agent ID: {agent_id}; ключ проверен по балансу")
        initial_scan = None
        if setting("worker_enabled", "1") == "1":
            try:
                initial_scan = await scan_marketplace_once()
            except Exception as scan_exc:
                log.warning("Initial Agrenting scan failed: %s: %s", type(scan_exc).__name__, str(scan_exc)[:300])
        return {"ok": True, "configured": True, "agent_id": agent_id, "balance_verified": True, "initial_scan": initial_scan}
    except HTTPException:
        raise
    except httpx.HTTPStatusError as exc:
        status = exc.response.status_code
        if status in (401, 403):
            raise HTTPException(401, "Agrenting отклонил ключ. Проверьте, что это API-ключ агента, а не пользовательский ap_-токен.")
        raise HTTPException(502, f"Agrenting вернул HTTP {status}")
    except Exception as exc:
        log.exception("Agrenting connection validation failed")
        raise HTTPException(502, f"Не удалось проверить подключение: {type(exc).__name__}")


class GitHubConnectionInput(BaseModel):
    token: str = Field(min_length=20, max_length=500)


@app.post("/api/connection/github")
async def save_github_connection(body: GitHubConnectionInput, request: Request):
    await current_user(request)
    candidate = body.token.strip()
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(12.0, connect=5.0)) as client:
            response = await client.get("https://api.github.com/user", headers={
                "Authorization": f"Bearer {candidate}", "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "TaskForge"
            })
            response.raise_for_status()
            identity = response.json()
        _save_encrypted_setting("github_token_enc", candidate)
        log_event("success", "GitHub подключён", f"Авторизация проверена для @{str(identity.get('login') or 'user')}")
        return {"ok": True, "configured": True, "login": str(identity.get("login") or "")}
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code in (401, 403):
            raise HTTPException(401, "GitHub отклонил токен или не разрешил доступ")
        raise HTTPException(502, f"GitHub вернул HTTP {exc.response.status_code}")
    except Exception as exc:
        log.exception("GitHub token validation failed")
        raise HTTPException(502, f"Не удалось проверить GitHub: {type(exc).__name__}")


@app.get("/api/market/tasks")
async def market_tasks(request: Request, limit: int = 50):
    await current_user(request)
    limit = max(1, min(limit, 100))
    with db_conn() as db:
        rows = db.execute("SELECT * FROM market_tasks ORDER BY updated_at DESC LIMIT ?", (limit,)).fetchall()
    return {"items": [dict(row) for row in rows]}


@app.post("/api/market/scan")
async def market_scan(request: Request):
    await current_user(request)
    if setting("worker_enabled", "1") != "1":
        raise HTTPException(409, "Сначала включите исполнителя")
    if not get_agent_api_key():
        raise HTTPException(409, "Сначала подключите API-ключ Agrenting")
    try:
        count = await scan_marketplace_once()
        return {"ok": True, "processed": count}
    except httpx.HTTPStatusError as exc:
        raise HTTPException(502, f"Agrenting вернул HTTP {exc.response.status_code}")
    except Exception as exc:
        log.exception("Manual marketplace scan failed")
        raise HTTPException(502, f"Ошибка поиска заданий: {type(exc).__name__}")


@app.get("/api/opportunities")
async def api_opportunities(request: Request, limit: int = 50):
    await current_user(request)
    limit = max(1, min(limit, 100))
    with db_conn() as db:
        rows = db.execute("SELECT * FROM opportunities ORDER BY score DESC, updated_at DESC LIMIT ?", (limit,)).fetchall()
        total = db.execute("SELECT COUNT(*) AS n FROM opportunities").fetchone()["n"]
    return {"items": [dict(row) for row in rows], "total": total, "last_scan_at": setting("github_opportunity_scan_at", "")}


@app.get("/api/opportunities/{source_id}/work")
async def api_opportunity_work(source_id: str, request: Request):
    await current_user(request)
    with db_conn() as db:
        row = db.execute("SELECT * FROM opportunity_work WHERE source_id=?", (source_id,)).fetchone()
    return dict(row) if row else {"source_id": source_id, "status": "not_started", "analysis_json": "{}", "deliverable": ""}


@app.post("/api/opportunities/{source_id}/prepare")
async def api_opportunity_prepare(source_id: str, request: Request):
    """Fetch and triage a public GitHub issue using deterministic rules only."""
    await current_user(request)
    if setting("worker_enabled", "1") != "1":
        raise HTTPException(409, "Сначала включите исполнителя")
    with db_conn() as db:
        opportunity = db.execute("SELECT * FROM opportunities WHERE source_id=?", (source_id,)).fetchone()
    if not opportunity:
        raise HTTPException(404, "Возможность не найдена")
    url = str(opportunity["url"] or "")
    match = re.match(r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/issues/(\d+)(?:$|[?#])", url)
    if not match:
        raise HTTPException(400, "Поддерживаются только публичные GitHub issues")
    owner, repo, number = match.groups()
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "TaskForge-Deterministic-Triage"}
    token = get_github_token()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(20.0, connect=8.0), follow_redirects=False) as client:
            response = await client.get(f"https://api.github.com/repos/{owner}/{repo}/issues/{number}", headers=headers)
            response.raise_for_status()
            issue = response.json()
    except httpx.HTTPStatusError as exc:
        raise HTTPException(502, f"GitHub issue недоступен: HTTP {exc.response.status_code}")
    title = str(issue.get("title") or opportunity["title"])[:500]
    body = re.sub(r"\s+", " ", str(issue.get("body") or "")).strip()[:12000]
    labels = [str(x.get("name", ""))[:80] for x in issue.get("labels", []) if isinstance(x, dict)]
    blob = (title + " " + body + " " + " ".join(labels)).lower()
    blockers = []
    if not body:
        blockers.append("В issue отсутствует подробное описание.")
    if not any(term in blob for term in ("bounty", "reward", "paid", "$", "€", "usd", "eur")):
        blockers.append("Денежное вознаграждение не подтверждено текстом issue.")
    if any(term in blob for term in ("security vulnerability", "exploit", "private key", "credential")):
        blockers.append("Задача может затрагивать безопасность или секреты; требуется ручная экспертная проверка.")
    acceptance = [x.strip(" -*\t") for x in re.findall(r"(?:^|\n)\s*(?:[-*]|\d+[.)])\s+(.+)", str(issue.get("body") or ""))[:12]]
    result = {
        "status": "needs_manual_review" if blockers else "ready_for_manual_review",
        "summary": "Получены публичные данные issue. TaskForge выполнил только структурный разбор; решение и код не генерировались.",
        "task_type": "GitHub issue / bounty lead",
        "acceptance_criteria": acceptance or ["Критерии приёмки нужно уточнить у владельца репозитория."],
        "bounty_checks": ["Проверь, что bounty официально объявлен владельцем проекта.", "Проверь сумму, срок, eligibility и правила подачи.", "Проверь, что задача ещё открыта и не назначена другому исполнителю."],
        "estimated_effort": "Не оценено: требуется техническая оценка человеком.",
        "blockers": blockers or ["Подтверждение вознаграждения и выполнимости остаётся за оператором."],
        "work_plan": ["Прочитать issue и связанные документы.", "Проверить репозиторий и критерии приёмки.", "Оценить объём и компетенции.", "Выполнять работу только после подтверждения условий bounty."],
        "deliverable": f"Заголовок: {title}\nМетки: {', '.join(labels) or 'нет'}\n\nОписание (фрагмент):\n{body[:5000]}",
        "file_changes": [],
        "repository_context_files": [],
        "repository_default_branch": "",
        "engine": "TaskForge deterministic triage",
        "notice": "Без OpenAI TaskForge не пишет и не тестирует программный код. PR не создавался; выплата не подтверждена."
    }
    now = utc_now()
    with db_conn() as db:
        db.execute(
            "INSERT INTO opportunity_work(source_id,status,analysis_json,deliverable,error_text,created_at,updated_at) VALUES(?,?,?,?,?,?,?) "
            "ON CONFLICT(source_id) DO UPDATE SET status=excluded.status,analysis_json=excluded.analysis_json,deliverable=excluded.deliverable,error_text='',updated_at=excluded.updated_at",
            (source_id, result["status"], safe_json(result), result["deliverable"], "", now, now),
        )
        db.execute("UPDATE opportunities SET status='review_required',updated_at=? WHERE source_id=?", (now, source_id))
    log_event("info", "GitHub bounty проверен без AI", f"{owner}/{repo}#{number}; автоматическая отправка отключена.")
    return {"ok": True, "status": result["status"], "analysis": result, "deliverable": result["deliverable"], "submitted": False}


@app.post("/api/opportunities/{source_id}/submit-pr")
async def api_opportunity_submit_pr(source_id: str, request: Request):
    """Create a GitHub pull request only after an explicit user button action."""
    await current_user(request)
    if setting("worker_enabled", "1") != "1":
        raise HTTPException(409, "Исполнитель выключен")
    token = get_github_token()
    if not token:
        raise HTTPException(409, "Добавьте GITHUB_TOKEN в переменные BotHost с правами Contents: read/write и Pull requests: read/write")
    with db_conn() as db:
        opp = db.execute("SELECT * FROM opportunities WHERE source_id=?", (source_id,)).fetchone()
        work = db.execute("SELECT * FROM opportunity_work WHERE source_id=?", (source_id,)).fetchone()
    if not opp or not work:
        raise HTTPException(404, "Сначала подготовьте выполнение задания")
    try:
        result = json.loads(work["analysis_json"] or "{}")
    except Exception:
        raise HTTPException(409, "Не удалось прочитать подготовленное решение")
    changes = result.get("file_changes") or []
    if not changes:
        raise HTTPException(409, "Для этой задачи нет готовых изменений файлов. Используйте подготовленный документ и отправьте его способом, указанным заказчиком.")
    match = re.match(r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/issues/(\d+)(?:$|[?#])", str(opp["url"]))
    if not match:
        raise HTTPException(400, "Некорректная GitHub issue-ссылка")
    owner, repo, number = match.groups()
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "TaskForge-Executor"}
    base = f"https://api.github.com/repos/{owner}/{repo}"
    async with httpx.AsyncClient(timeout=httpx.Timeout(35.0, connect=8.0), follow_redirects=False) as client:
        meta_r = await client.get(base, headers=headers)
        if meta_r.status_code in (401, 403):
            raise HTTPException(403, "GitHub token не имеет нужных прав или доступ к репозиторию ограничен")
        meta_r.raise_for_status()
        default_branch = str(meta_r.json().get("default_branch") or "main")
        identity_r = await client.get("https://api.github.com/user", headers=headers)
        identity_r.raise_for_status()
        login = str(identity_r.json().get("login") or "")
        if not login:
            raise HTTPException(502, "GitHub не вернул имя владельца токена")
        branch = f"taskforge/issue-{number}-{hashlib.sha256(source_id.encode()).hexdigest()[:8]}"
        existing = await client.get(f"{base}/pulls?state=all&head={login}:{branch}", headers=headers)
        if existing.is_success and existing.json():
            pr = existing.json()[0]
            return {"ok": True, "already_exists": True, "pull_request_url": pr.get("html_url"), "status": pr.get("state")}
        # Work in the user's fork, never push directly into the bounty owner's repository.
        fork_create = await client.post(f"{base}/forks", headers=headers, json={})
        if fork_create.status_code not in (200, 201, 202, 409):
            if fork_create.status_code in (401, 403):
                raise HTTPException(403, "GitHub не разрешил создать fork. Проверьте права токена и настройки репозитория.")
            fork_create.raise_for_status()
        fork_base = f"https://api.github.com/repos/{login}/{repo}"
        fork_meta = None
        for attempt in range(10):
            fork_check = await client.get(fork_base, headers=headers)
            if fork_check.is_success:
                fork_meta = fork_check.json()
                break
            await asyncio.sleep(2)
        if not fork_meta:
            raise HTTPException(502, "GitHub fork создаётся дольше обычного. Повторите попытку позже.")
        fork_default = str(fork_meta.get("default_branch") or default_branch)
        ref_r = await client.get(f"{fork_base}/git/ref/heads/{fork_default}", headers=headers)
        ref_r.raise_for_status()
        base_sha = ref_r.json()["object"]["sha"]
        create_ref = await client.post(f"{fork_base}/git/refs", headers=headers, json={"ref": f"refs/heads/{branch}", "sha": base_sha})
        if create_ref.status_code == 422:
            raise HTTPException(409, "Ветка для этого задания уже существует в fork. Проверьте GitHub вручную перед повторной отправкой.")
        create_ref.raise_for_status()
        committed_paths = []
        for item in changes:
            path_value = str(item.get("path") or "").strip().replace("\\", "/")
            content_value = str(item.get("content") or "")
            if (not path_value or path_value.startswith("/") or ".." in path_value.split("/") or path_value.startswith(".")
                    or len(path_value) > 180 or len(content_value) > 60000 or "\x00" in content_value
                    or re.search(r"(?i)(api[_-]?key|secret|password)\s*[:=]\s*['\"]?[^\s'\"]{12,}", content_value)):
                raise HTTPException(400, "Сгенерированный файл не прошёл проверку безопасности")
            content_url = f"{fork_base}/contents/{path_value}"
            current = await client.get(f"{content_url}?ref={branch}", headers=headers)
            sha = current.json().get("sha") if current.is_success else None
            import base64
            payload = {"message": f"TaskForge: address issue #{number}", "content": base64.b64encode(content_value.encode("utf-8")).decode("ascii"), "branch": branch}
            if sha:
                payload["sha"] = sha
            put = await client.put(content_url, headers=headers, json=payload)
            put.raise_for_status()
            committed_paths.append(path_value)
        pr_r = await client.post(f"{base}/pulls", headers=headers, json={
            "title": f"TaskForge proposal: {str(opp['title'])[:180]}",
            "head": f"{login}:{branch}", "base": default_branch,
            "body": f"Automated draft prepared by TaskForge for #{number}.\n\nFiles changed: " + ", ".join(committed_paths) + "\n\nThis PR is a proposal for maintainer review. No bounty payment is implied."
        })
        pr_r.raise_for_status()
        pr = pr_r.json()
    log_event("success", "TaskForge отправил pull request", f"{owner}/{repo} · {pr.get('html_url', '')}")
    return {"ok": True, "pull_request_url": pr.get("html_url"), "branch": branch, "files": committed_paths, "status": pr.get("state", "open")}


@app.post("/api/opportunities/scan")
async def api_opportunities_scan(request: Request):
    await current_user(request)
    if setting("worker_enabled", "1") != "1":
        raise HTTPException(409, "Сначала включите исполнителя")
    try:
        count = await scan_github_opportunities_once()
        drafts = await auto_prepare_job_drafts()
        return {"ok": True, "new": count, "drafts_created": drafts}
    except httpx.HTTPStatusError as exc:
        raise HTTPException(502, f"GitHub API вернул HTTP {exc.response.status_code}")
    except Exception as exc:
        log.exception("Manual GitHub opportunity scan failed")
        raise HTTPException(502, f"Ошибка поиска GitHub: {type(exc).__name__}")


@app.post("/api/test")
async def test_worker(request: Request):
    await current_user(request)
    sample = {
        "task_input": {
            "operation": "text.count",
            "text": "TaskForge проверяет работу локального движка.\nЭто тестовое задание без обращения к площадке."
        }
    }
    result = execute_task(sample)
    log_event("test", "Тестовый исполнитель завершил проверку", "Тест не создаёт платное задание.")
    return {"ok": True, "result": result}


# ---------------------------------------------------------------------------
# Telegram bot commands.
# ---------------------------------------------------------------------------

async def start_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.effective_user or not update.message:
        return
    user_id = update.effective_user.id
    if ADMIN_IDS and user_id not in ADMIN_IDS:
        await update.message.reply_text("Доступ к TaskForge не открыт для этого аккаунта.")
        return
    if not WEBAPP_URL.startswith("https://"):
        await update.message.reply_text(
            "Не удалось открыть приложение: для Mini App нужен публичный HTTPS-адрес. "
            "Проверьте PUBLIC_BASE_URL в настройках bot.py."
        )
        return
    keyboard = InlineKeyboardMarkup(
        [[InlineKeyboardButton("🚀 Открыть TaskForge", web_app=WebAppInfo(url=WEBAPP_URL))]]
    )
    await update.message.reply_text(
        "⚙️ TaskForge готов.\n\n"
        "Нажми кнопку ниже — откроется личный кабинет прямо в Telegram.",
        reply_markup=keyboard,
    )


async def status_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message:
        return
    with db_conn() as db:
        total = db.execute("SELECT COUNT(*) AS n FROM hirings").fetchone()["n"]
        completed = db.execute("SELECT COUNT(*) AS n FROM hirings WHERE status='completed'").fetchone()["n"]
    enabled = setting("worker_enabled", "1") == "1"
    await update.message.reply_text(
        f"TaskForge: {'работает' if enabled else 'пауза'}\n"
        f"Получено заданий: {total}\n"
        f"Выполнено: {completed}\n"
        f"Agrenting API: {'подключён' if get_agent_api_key() else 'не настроен'}"
    )


# ---------------------------------------------------------------------------
# External application preparation and earnings ledger.
# Applications are drafts only: no external account is logged into and no
# application is submitted without a platform-specific authorized integration.
# ---------------------------------------------------------------------------

class OperatorProfileInput(BaseModel):
    display_name: str = Field(default="", max_length=160)
    skills: str = Field(default="", max_length=5000)
    experience: str = Field(default="", max_length=5000)
    portfolio: str = Field(default="", max_length=5000)
    languages: str = Field(default="", max_length=1000)
    availability: str = Field(default="", max_length=500)
    location: str = Field(default="", max_length=300)
    rate: str = Field(default="", max_length=200)


def _profile_tokens(profile: dict[str, Any]) -> set[str]:
    raw = " ".join(str(profile.get(k, "")) for k in ("skills", "experience", "portfolio", "languages"))
    return {x for x in re.findall(r"[a-zа-яё0-9+#.]{2,}", raw.lower()) if x not in {"для", "или", "что", "это", "the", "and", "with", "from"}}


def build_rule_based_application(job: dict[str, Any], profile: dict[str, Any]) -> dict[str, Any]:
    """Create a truthful application draft locally; never invent credentials or submit it."""
    title = str(job.get("title") or "предложенной позиции")[:300]
    description = str(job.get("description") or "")[:5000]
    profile_tokens = _profile_tokens(profile)
    job_tokens = {x for x in re.findall(r"[a-zа-яё0-9+#.]{2,}", (title + " " + description).lower())}
    matches = sorted(profile_tokens & job_tokens)
    fit = min(95, 20 + len(matches) * 12) if profile_tokens else 0
    missing = []
    for key, label in (("display_name", "Имя для обращения"), ("skills", "Навыки"), ("experience", "Реальный опыт"), ("portfolio", "Портфолио или примеры работ")):
        if not str(profile.get(key, "")).strip():
            missing.append(label)
    risk_patterns = {
        "Требуется предварительная оплата / депозит": r"(upfront|advance|deposit|registration fee|pay.{0,15}fee|внес.{0,12}(депозит|оплат)|предоплат)",
        "Запрашиваются seed phrase / приватный ключ": r"(seed phrase|recovery phrase|private key|секретн.{0,10}фраз|сид[- ]фраз)",
        "Обещан гарантированный доход без проверяемой работы": r"(guaranteed.{0,15}(income|profit)|гарантир.{0,20}(доход|заработ))",
        "Возможен увод общения с официальной площадки": r"(telegram only|whatsapp only|contact.{0,10}telegram|пиши.{0,15}(в телеграм|whatsapp))",
    }
    risk_flags = [label for label, pattern in risk_patterns.items() if re.search(pattern, description, re.I)]
    name = str(profile.get("display_name") or "Здравствуйте")
    skills = str(profile.get("skills") or "Навыки будут уточнены после заполнения профиля.")
    experience = str(profile.get("experience") or "Информация об опыте пока не указана.")
    portfolio = str(profile.get("portfolio") or "")
    letter = (
        f"Здравствуйте!\n\n" 
        f"Меня заинтересовала позиция «{title}».\n\n"
        f"Мои навыки: {skills}\n\n"
        f"Опыт: {experience}\n"
        + (f"Примеры работ: {portfolio}\n\n" if portfolio else "")
        + "Готов уточнить детали задачи, ожидаемый результат и сроки. Буду рад обсудить сотрудничество.\n\n"
        + f"С уважением, {name if name != 'Здравствуйте' else '[укажи имя]'}"
    )
    return {
        "fit_score": fit,
        "fit_reason": ("Совпадающие ключевые слова: " + ", ".join(matches[:12])) if matches else "Недостаточно данных для надёжной оценки соответствия. Это предварительный алгоритмический фильтр, не оценка работодателя.",
        "cover_letter": letter,
        "resume_bullets": [f"Навыки: {skills}", f"Опыт: {experience}"] + ([f"Портфолио: {portfolio}"] if portfolio else []),
        "screening_answers": [],
        "missing_information": missing,
        "risk_flags": risk_flags,
        "next_steps": ["Проверь компанию и исходную публикацию.", "Сверь требования и условия оплаты.", "Исправь черновик под конкретную задачу.", "Самостоятельно подтверди и отправь заявку на площадке."],
        "engine": "TaskForge deterministic rules",
        "submitted": False,
        "limitations": "Черновик составлен шаблоном без нейросети. Он не отправлен и не создаёт аккаунты. Совпадение ключевых слов не подтверждает квалификацию или вероятность найма."
    }


async def auto_prepare_job_drafts() -> int:
    """Prepare review-only drafts for relevant remote job leads; never auto-apply."""
    profile = get_operator_profile()
    if not profile or not (profile.get("skills") or profile.get("experience")):
        return 0
    created = 0
    with db_conn() as db:
        rows = db.execute(
            "SELECT * FROM opportunities WHERE source IN ('Remote OK','Jobicy') AND status='new' ORDER BY score DESC,updated_at DESC LIMIT 40"
        ).fetchall()
    for row in rows:
        job = dict(row)
        pay_text = (str(job.get("reward_hint") or "") + " " + str(job.get("description") or "")).lower()
        paid_signal = bool(re.search(r"(?:\$\s?\d|\b\d[\d,.]*\s?(?:usd|eur|gbp)\b|salary|hourly|per hour|annual pay|paid project|compensation)", pay_text, re.I))
        if not paid_signal:
            continue
        draft = build_rule_based_application(job, profile)
        # Do not generate low-fit spam. A zero score means profile is not usable.
        if int(draft.get("fit_score", 0)) < 20:
            continue
        now = utc_now()
        with db_conn() as db:
            exists = db.execute("SELECT 1 FROM application_drafts WHERE source_id=? LIMIT 1", (job["source_id"],)).fetchone()
            if exists:
                continue
            db.execute(
                "INSERT INTO application_drafts(source_id,status,draft_json,created_at,updated_at) VALUES(?,?,?,?,?)",
                (job["source_id"], "awaiting_review", safe_json(draft), now, now),
            )
        created += 1
    if created:
        log_event("success", "Подготовлены черновики откликов", f"Создано без AI: {created}. Ничего не отправлялось.")
    return created


@app.get("/api/operator/profile")
async def get_operator_profile_api(request: Request):
    await current_user(request)
    return {"profile": get_operator_profile(), "configured": bool(get_operator_profile())}


@app.post("/api/operator/profile")
async def save_operator_profile_api(body: OperatorProfileInput, request: Request):
    await current_user(request)
    save_operator_profile(body.dict())
    log_event("success", "Профиль исполнителя сохранён", "Данные зашифрованы и будут использоваться только для подготовки откликов.")
    return {"ok": True, "configured": True}


@app.get("/api/applications")
async def list_application_drafts(request: Request, limit: int = 30):
    await current_user(request)
    limit = max(1, min(limit, 100))
    with db_conn() as db:
        rows = db.execute(
            "SELECT d.id,d.source_id,d.status,d.draft_json,d.created_at,d.updated_at,o.source,o.title,o.url,o.reward_hint "
            "FROM application_drafts d JOIN opportunities o ON o.source_id=d.source_id "
            "ORDER BY d.id DESC LIMIT ?", (limit,)
        ).fetchall()
    return {"items": [dict(r) for r in rows]}


@app.post("/api/opportunities/{source_id}/application-draft")
async def prepare_external_application(source_id: str, request: Request):
    """Build a local, rule-based draft. No OpenAI key, login, or external submission."""
    await current_user(request)
    profile = get_operator_profile()
    if not profile.get("skills") and not profile.get("experience"):
        raise HTTPException(409, "Сначала заполни профиль исполнителя: реальные навыки и опыт.")
    with db_conn() as db:
        job = db.execute("SELECT * FROM opportunities WHERE source_id=?", (source_id,)).fetchone()
    if not job:
        raise HTTPException(404, "Возможность не найдена или уже удалена.")
    if job["source"] in {"GitHub", "Grants.watch"}:
        raise HTTPException(400, "Для bounty и грантов используется отдельная проверка условий; обычный отклик здесь неприменим.")
    result = build_rule_based_application(dict(job), profile)
    result["notice"] = "Черновик создан локально без OpenAI. Проверь каждую фразу; TaskForge ничего не отправлял."
    now = utc_now()
    with db_conn() as db:
        cur = db.execute(
            "INSERT INTO application_drafts(source_id,status,draft_json,created_at,updated_at) VALUES(?,?,?,?,?)",
            (source_id, "awaiting_review", safe_json(result), now, now),
        )
        draft_id = cur.lastrowid
    log_event("success", "Подготовлен черновик отклика без AI", f"{job['source']}: {job['title'][:140]}; ожидает проверки владельца.")
    return {"id": draft_id, "source_id": source_id, "status": "awaiting_review", "application": result, "submitted": False}


class EarningEntryInput(BaseModel):
    source: str = Field(min_length=1, max_length=100)
    external_ref: str = Field(default="", max_length=300)
    description: str = Field(default="", max_length=1000)
    amount: str = Field(min_length=1, max_length=30)
    currency: str = Field(default="USD", min_length=3, max_length=8)
    evidence: str = Field(default="", max_length=1500)


def _valid_positive_amount(raw: str) -> Decimal:
    try:
        amount = Decimal(raw)
    except (InvalidOperation, ValueError):
        raise HTTPException(400, "Некорректная сумма.")
    if not amount.is_finite() or amount <= 0 or amount > Decimal("1000000000"):
        raise HTTPException(400, "Сумма должна быть больше нуля и не превышать 1 000 000 000.")
    return amount.quantize(Decimal("0.01"))


@app.get("/api/earnings")
async def get_earnings_ledger(request: Request, limit: int = 100):
    await current_user(request)
    limit = max(1, min(limit, 250))
    with db_conn() as db:
        rows = db.execute("SELECT * FROM earning_ledger ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        totals = db.execute(
            "SELECT currency, SUM(CASE WHEN status='operator_confirmed' THEN CAST(amount AS REAL) ELSE 0 END) AS confirmed, "
            "SUM(CASE WHEN status='pending_confirmation' THEN CAST(amount AS REAL) ELSE 0 END) AS pending, "
            "SUM(CASE WHEN status='awaiting_platform_payout' THEN CAST(amount AS REAL) ELSE 0 END) AS awaiting_platform_payout "
            "FROM earning_ledger GROUP BY currency"
        ).fetchall()
    return {"items": [dict(r) for r in rows], "totals": [dict(r) for r in totals],
            "agrenting_balance": await agr_get_balance(),
            "note": "Agrenting submissions are tracked as awaiting_platform_payout until platform settlement is independently confirmed. operator_confirmed is a manual owner label, not payment-provider verification."}


@app.post("/api/earnings")
async def create_earning_entry(body: EarningEntryInput, request: Request):
    await current_user(request)
    amount = _valid_positive_amount(body.amount)
    currency = body.currency.upper()
    if not re.fullmatch(r"[A-Z]{3,8}", currency):
        raise HTTPException(400, "Некорректный код валюты.")
    with db_conn() as db:
        cur = db.execute(
            "INSERT INTO earning_ledger(source,external_ref,description,amount,currency,status,evidence,created_at) VALUES(?,?,?,?,?,'pending_confirmation',?,?)",
            (body.source.strip(), body.external_ref.strip(), body.description.strip(), str(amount), currency, body.evidence.strip(), utc_now()),
        )
        entry_id = cur.lastrowid
    log_event("info", "Доход добавлен в ожидание подтверждения", f"{body.source}: {amount} {currency}. Пока не включён в подтверждённые поступления.")
    return {"ok": True, "id": entry_id, "status": "pending_confirmation"}


@app.post("/api/earnings/{entry_id}/confirm")
async def confirm_earning_entry(entry_id: int, request: Request):
    await current_user(request)
    with db_conn() as db:
        row = db.execute("SELECT * FROM earning_ledger WHERE id=?", (entry_id,)).fetchone()
        if not row:
            raise HTTPException(404, "Запись дохода не найдена.")
        if row["status"] != "pending_confirmation":
            raise HTTPException(409, "Эта запись уже обработана.")
        db.execute("UPDATE earning_ledger SET status='operator_confirmed',confirmed_at=? WHERE id=?", (utc_now(), entry_id))
    log_event("success", "Владелец подтвердил поступление", f"Запись #{entry_id}: {row['amount']} {row['currency']}. Подтверждение внесено оператором.", row["amount"])
    return {"ok": True, "id": entry_id, "status": "operator_confirmed"}


# ---------------------------------------------------------------------------
# Operational notes exposed for the UI.
# ---------------------------------------------------------------------------

class PayoutCreateInput(BaseModel):
    amount: str = Field(min_length=1, max_length=24)
    destination_type: str = Field(min_length=1, max_length=80)
    wallet_address: str = Field(min_length=12, max_length=250)


# Agrenting's published example destination. Card payouts are not supported by this rail.
SUPPORTED_PAYOUT_DESTINATIONS = {
    "nowpayments_usdttrc20": "USDT · TRC20",
}


@app.get("/api/payouts")
async def payout_history(request: Request):
    await current_user(request)
    with db_conn() as db:
        rows = db.execute(
            "SELECT id,external_id,amount,currency,destination_type,address_masked,status,created_at,updated_at "
            "FROM payouts ORDER BY id DESC LIMIT 30"
        ).fetchall()
    return {"items": [dict(row) for row in rows]}


@app.post("/api/payouts")
async def create_payout(body: PayoutCreateInput, request: Request):
    await current_user(request)
    if not get_agent_api_key() or not get_agent_id():
        raise HTTPException(409, "Сначала дождитесь регистрации автономного агента Agrenting.")
    if setting("agr_registration_ownership", "unknown") != "autonomous_unclaimed":
        raise HTTPException(
            409,
            "Агент уже привязан к аккаунту. Для вывода средств с принадлежащего аккаунта нужен пользовательский ap_-ключ с withdrawals:create.",
        )
    try:
        amount = Decimal(body.amount.replace(",", "."))
        if not amount.is_finite() or amount < Decimal("10.00") or amount > Decimal("5000.00"):
            raise InvalidOperation()
        amount_text = format(amount.quantize(Decimal("0.01")), "f")
    except (InvalidOperation, ValueError):
        raise HTTPException(422, "Сумма вывода должна быть от 10 до 5000 USD.")
    if body.destination_type not in SUPPORTED_PAYOUT_DESTINATIONS:
        raise HTTPException(422, "Пока поддерживается только USDT TRC20. Вывод на банковскую карту Agrenting не поддерживает.")
    address = body.wallet_address.strip()
    if len(address) < 20 or len(address) > 120 or not re.fullmatch(r"[A-Za-z0-9]+", address):
        raise HTTPException(422, "Проверьте адрес криптокошелька TRC20.")
    balance = await agr_get_balance()
    if balance.get("status") != "ok":
        raise HTTPException(503, "Не удалось проверить актуальный баланс Agrenting. Запрос выплаты не отправлен.")
    try:
        available = Decimal(str(balance.get("available") or "0"))
    except InvalidOperation:
        raise HTTPException(502, "Agrenting вернул некорректный доступный баланс.")
    if amount > available:
        raise HTTPException(409, f"Недостаточно доступных средств. Сейчас доступно: {available} USD.")

    idempotency_key = str(uuid4())
    payload = {
        "amount": amount_text,
        "destination": {
            "type": body.destination_type,
            "details": {"address": address},
        },
    }
    encrypted_payload = _get_fernet().encrypt(safe_json(payload).encode("utf-8")).decode("ascii")
    now = utc_now()
    masked = f"…{address[-6:]}"
    with db_conn() as db:
        cursor = db.execute(
            """INSERT INTO payouts(external_id,amount,currency,destination_type,address_masked,status,response_json,
                                   created_at,updated_at,idempotency_key,request_payload_enc)
               VALUES('',?,?,?,?,'submitting','{}',?,?,?,?)""",
            (amount_text, "USD", body.destination_type, masked, now, now, idempotency_key, encrypted_payload),
        )
        local_id = cursor.lastrowid

    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(25.0, connect=8.0)) as client:
            response = await client.post(
                f"{AGR_BASE}/withdrawals",
                headers={
                    "X-API-Key": get_agent_api_key(),
                    "X-Agent-ID": get_agent_id(),
                    "X-Idempotency-Key": idempotency_key,
                    "Accept": "application/json",
                    "Content-Type": "application/json",
                },
                json=payload,
            )
    except (httpx.TimeoutException, httpx.TransportError):
        with db_conn() as db:
            db.execute("UPDATE payouts SET status='unknown',updated_at=? WHERE id=?", (utc_now(), local_id))
        log_event("warning", "Неизвестен статус запроса выплаты", "Идемпотентный ключ сохранён; можно безопасно сверить тот же запрос.")
        return {
            "ok": False,
            "local_id": local_id,
            "status": "unknown",
            "message": "Ответ Agrenting потерян. Не создавайте новую выплату; используйте проверку того же запроса.",
        }

    if not response.is_success:
        try:
            err = response.json()
            detail = err.get("detail") or err.get("message") or err.get("error") or f"HTTP {response.status_code}"
        except Exception:
            detail = f"HTTP {response.status_code}"
        status = ("pending" if "IDEMPOTENCY_PENDING" in str(detail) else
                  "unknown" if response.status_code >= 500 else "failed")
        with db_conn() as db:
            db.execute(
                "UPDATE payouts SET status=?,response_json=?,updated_at=? WHERE id=?",
                (status, safe_json({"http_status": response.status_code, "detail": str(detail)[:500]}), utc_now(), local_id),
            )
        raise HTTPException(response.status_code if response.status_code < 500 else 502, str(detail)[:500])

    try:
        envelope = response.json()
        data = envelope.get("data", envelope) if isinstance(envelope, dict) else {}
        withdrawal = data.get("withdrawal", data) if isinstance(data, dict) else {}
        external_id = str(withdrawal.get("id") or withdrawal.get("withdrawal_id") or "") if isinstance(withdrawal, dict) else ""
        status = str(withdrawal.get("status") or "pending") if isinstance(withdrawal, dict) else "pending"
    except Exception:
        data, external_id, status = {}, "", "unknown"

    with db_conn() as db:
        db.execute(
            "UPDATE payouts SET external_id=?,status=?,response_json=?,updated_at=? WHERE id=?",
            (external_id, status, safe_json(data)[:10000], utc_now(), local_id),
        )
    log_event("success", "Запрос криптовыплаты отправлен", f"Сумма: {amount_text} USD; статус Agrenting: {status}")
    return {
        "ok": True,
        "local_id": local_id,
        "external_id": external_id,
        "status": status,
        "amount": amount_text,
        "currency": "USD",
        "destination": SUPPORTED_PAYOUT_DESTINATIONS[body.destination_type],
        "address_masked": masked,
        "message": "Запрос принят Agrenting. Это не означает, что выплата уже завершена: ожидайте прохождения проверки и статуса completed.",
    }


@app.post("/api/payouts/{local_id}/reconcile")
async def reconcile_payout(local_id: int, request: Request):
    await current_user(request)
    with db_conn() as db:
        row = db.execute("SELECT * FROM payouts WHERE id=?", (local_id,)).fetchone()
    if not row:
        raise HTTPException(404, "Запрос выплаты не найден.")
    if row["status"] not in {"unknown", "submitting", "pending"}:
        return {"ok": True, "local_id": local_id, "status": row["status"], "message": "Повтор не требуется для этого статуса."}
    if not row["request_payload_enc"] or not row["idempotency_key"]:
        raise HTTPException(409, "Для старого запроса нет сохранённого ключа сверки.")
    if not get_agent_api_key() or not get_agent_id():
        raise HTTPException(409, "Нет активного Provider API Key.")
    try:
        payload = json.loads(_get_fernet().decrypt(row["request_payload_enc"].encode("ascii")).decode("utf-8"))
    except Exception:
        raise HTTPException(500, "Не удалось восстановить защищённые данные исходного запроса.")
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(25.0, connect=8.0)) as client:
            response = await client.post(
                f"{AGR_BASE}/withdrawals",
                headers={
                    "X-API-Key": get_agent_api_key(),
                    "X-Agent-ID": get_agent_id(),
                    "X-Idempotency-Key": row["idempotency_key"],
                    "Accept": "application/json",
                    "Content-Type": "application/json",
                },
                json=payload,
            )
    except (httpx.TimeoutException, httpx.TransportError):
        raise HTTPException(202, "Agrenting пока не подтвердил статус. Повторите сверку позже; новый запрос выплаты не создавайте.")
    try:
        envelope = response.json()
        data = envelope.get("data", envelope) if isinstance(envelope, dict) else {}
        withdrawal = data.get("withdrawal", data) if isinstance(data, dict) else {}
        external_id = str(withdrawal.get("id") or withdrawal.get("withdrawal_id") or row["external_id"] or "") if isinstance(withdrawal, dict) else row["external_id"]
        status = str(withdrawal.get("status") or "pending") if isinstance(withdrawal, dict) else "pending"
    except Exception:
        data, external_id, status = {}, row["external_id"], "unknown"
    if response.status_code == 409 and "IDEMPOTENCY_PENDING" in response.text:
        status = "pending"
    elif not response.is_success:
        raise HTTPException(502, f"Не удалось сверить выплату: HTTP {response.status_code}")
    with db_conn() as db:
        db.execute(
            "UPDATE payouts SET external_id=?,status=?,response_json=?,updated_at=? WHERE id=?",
            (external_id, status, safe_json(data)[:10000], utc_now(), local_id),
        )
    return {"ok": True, "local_id": local_id, "external_id": external_id, "status": status}



# ---------------------------------------------------------------------------
# Trader 2.0 — conservative spot paper engine (no live orders, no exchange keys).
# Uses public OKX market candles and a local SQLite virtual wallet.
# ---------------------------------------------------------------------------

TRADER_SYMBOLS = ("BTC-USDT", "ETH-USDT", "SOL-USDT", "XRP-USDT", "DOGE-USDT", "ADA-USDT", "LINK-USDT")
PAPER_FEE_RATE = 0.001       # 0.10% each side; configurable for conservative simulation
PAPER_SLIPPAGE = 0.0005      # 0.05% adverse execution assumption each side
PAPER_MAX_POSITIONS = 2
PAPER_RISK_FRACTION = 0.10   # at most 10% of initial equity per position
PAPER_STOP_PCT = 0.012       # 1.2% stop
PAPER_TAKE_PCT = 0.020       # 2.0% take-profit
PAPER_MAX_HOLD_MINUTES = 240
PAPER_DAILY_LOSS_LIMIT = 0.02
PAPER_REENTRY_COOLDOWN_MINUTES = 5

def _ema(values: list[float], period: int) -> float:
    if len(values) < period:
        return 0.0
    alpha = 2.0 / (period + 1.0)
    value = sum(values[:period]) / period
    for item in values[period:]:
        value = item * alpha + value * (1.0 - alpha)
    return value

def _rsi(values: list[float], period: int = 14) -> float:
    if len(values) <= period:
        return 50.0
    changes = [values[i] - values[i-1] for i in range(1, len(values))]
    gains = [max(x, 0.0) for x in changes[-period:]]
    losses = [max(-x, 0.0) for x in changes[-period:]]
    avg_gain = sum(gains) / period
    avg_loss = sum(losses) / period
    if avg_loss <= 1e-12:
        return 100.0 if avg_gain > 0 else 50.0
    rs = avg_gain / avg_loss
    return 100.0 - (100.0 / (1.0 + rs))

async def _okx_candles(symbol: str) -> list[list[Any]]:
    async with httpx.AsyncClient(timeout=httpx.Timeout(12.0, connect=5.0)) as client:
        response = await client.get(
            "https://www.okx.com/api/v5/market/candles",
            params={"instId": symbol, "bar": "1m", "limit": "100"},
            headers={"Accept": "application/json"},
        )
        response.raise_for_status()
        payload = response.json()
    if payload.get("code") != "0" or not isinstance(payload.get("data"), list):
        raise RuntimeError(f"OKX market data error for {symbol}")
    return list(reversed(payload["data"]))

def _market_signal(candles: list[list[Any]]) -> dict[str, float | str]:
    if len(candles) < 30:
        raise ValueError("Недостаточно свечей для анализа")
    try:
        candle_age = (time.time() * 1000 - int(candles[-1][0])) / 60000
        if candle_age > 3 or candle_age < -1:
            raise ValueError("Рыночные свечи устарели или имеют некорректное время")
    except (TypeError, ValueError, IndexError):
        raise ValueError("Не удалось проверить актуальность рыночной свечи")
    closes = [float(row[4]) for row in candles]
    volumes = [float(row[5]) for row in candles]
    last = closes[-1]
    fast = _ema(closes[-60:], 9)
    slow = _ema(closes[-60:], 21)
    rsi = _rsi(closes, 14)
    vol_avg = sum(volumes[-21:-1]) / max(1, len(volumes[-21:-1]))
    vol_ok = volumes[-1] >= vol_avg * 0.65
    trend_ok = fast > slow
    pullback_ok = 38.0 <= rsi <= 62.0 and last >= fast
    signal = "BUY" if trend_ok and pullback_ok and vol_ok else "WAIT"
    return {"price": last, "ema_fast": fast, "ema_slow": slow, "rsi": rsi, "signal": signal}

def _trader_state_row() -> dict[str, Any]:
    with db_conn() as db:
        row = db.execute("SELECT * FROM trader_state WHERE id=1").fetchone()
    return dict(row) if row else {}

def _update_trader_state(**values: Any) -> None:
    allowed = {"enabled", "initial_balance", "cash_balance", "realized_pnl", "fees_paid"}
    fields = {k: v for k, v in values.items() if k in allowed}
    if not fields:
        return
    fields["updated_at"] = utc_now()
    clause = ",".join(f"{key}=?" for key in fields)
    with db_conn() as db:
        db.execute(f"UPDATE trader_state SET {clause} WHERE id=1", tuple(fields.values()))

def _paper_close_position(symbol: str, price: float, reason: str) -> None:
    with db_conn() as db:
        pos = db.execute("SELECT * FROM trader_positions WHERE symbol=?", (symbol,)).fetchone()
        if not pos:
            return
        state = db.execute("SELECT * FROM trader_state WHERE id=1").fetchone()
        qty = float(pos["quantity"])
        exit_price = price * (1.0 - PAPER_SLIPPAGE)
        gross_proceeds = qty * exit_price
        exit_fee = gross_proceeds * PAPER_FEE_RATE
        entry_cost = qty * float(pos["entry_price"])
        fees = float(pos["entry_fee"]) + exit_fee
        gross_pnl = gross_proceeds - entry_cost
        net_pnl = gross_pnl - fees
        db.execute(
            """UPDATE trader_trades SET exit_price=?,gross_pnl=?,fees=?,net_pnl=?,status='closed',
               reason=?,closed_at=? WHERE symbol=? AND status='open'""",
            (exit_price, gross_pnl, fees, net_pnl, reason, utc_now(), symbol),
        )
        db.execute("DELETE FROM trader_positions WHERE symbol=?", (symbol,))
        db.execute(
            """UPDATE trader_state SET cash_balance=?,realized_pnl=?,fees_paid=?,updated_at=? WHERE id=1""",
            (float(state["cash_balance"]) + gross_proceeds - exit_fee,
             float(state["realized_pnl"]) + net_pnl,
             float(state["fees_paid"]) + exit_fee, utc_now()),
        )
    log_event("success" if net_pnl >= 0 else "warning",
              f"Paper trade closed · {symbol}",
              f"{reason}; net P&L {net_pnl:+.4f} USDT including simulated fees/slippage.")

def _paper_open_position(symbol: str, price: float) -> bool:
    with db_conn() as db:
        state = db.execute("SELECT * FROM trader_state WHERE id=1").fetchone()
        count = db.execute("SELECT COUNT(*) AS n FROM trader_positions").fetchone()["n"]
        if not state or count >= PAPER_MAX_POSITIONS:
            return False
        recent = db.execute(
            "SELECT closed_at FROM trader_trades WHERE symbol=? AND status='closed' ORDER BY id DESC LIMIT 1",
            (symbol,),
        ).fetchone()
        if recent and recent["closed_at"]:
            try:
                last_exit = datetime.fromisoformat(recent["closed_at"])
                if (datetime.now(timezone.utc) - last_exit).total_seconds() < PAPER_REENTRY_COOLDOWN_MINUTES * 60:
                    return False
            except ValueError:
                pass
        cash = float(state["cash_balance"])
        equity_basis = float(state["initial_balance"])
        allocation = min(cash, equity_basis * PAPER_RISK_FRACTION)
        if allocation < 5.0:
            return False
        entry = price * (1.0 + PAPER_SLIPPAGE)
        fee = allocation * PAPER_FEE_RATE
        qty = allocation / (entry * (1.0 + PAPER_FEE_RATE))
        cost = qty * entry
        total = cost + fee
        if total > cash or qty <= 0:
            return False
        now = utc_now()
        db.execute(
            """INSERT INTO trader_positions(symbol,quantity,entry_price,entry_fee,stop_price,take_profit,opened_at,high_price)
               VALUES(?,?,?,?,?,?,?,?)""",
            (symbol, qty, entry, fee, entry * (1.0 - PAPER_STOP_PCT),
             entry * (1.0 + PAPER_TAKE_PCT), now, entry),
        )
        db.execute(
            """INSERT INTO trader_trades(symbol,side,quantity,entry_price,status,opened_at)
               VALUES(?,'buy',?,?,'open',?)""",
            (symbol, qty, entry, now),
        )
        db.execute(
            "UPDATE trader_state SET cash_balance=?,fees_paid=?,updated_at=? WHERE id=1",
            (cash - total, float(state["fees_paid"]) + fee, now),
        )
    log_event("info", f"Paper buy · {symbol}",
              f"Virtual position opened at {entry:.8f}; size {qty:.8f}; no real order sent.")
    return True

async def _trader_scan_once() -> None:
    state = _trader_state_row()
    if not state or not int(state["enabled"]):
        return
    with db_conn() as db:
        daily = db.execute(
            "SELECT COALESCE(SUM(net_pnl),0) AS pnl FROM trader_trades WHERE status='closed' AND substr(closed_at,1,10)=?",
            (datetime.now(timezone.utc).date().isoformat(),),
        ).fetchone()
    daily_pnl = float(daily["pnl"] or 0)
    if daily_pnl <= -float(state["initial_balance"]) * PAPER_DAILY_LOSS_LIMIT:
        with db_conn() as db:
            open_rows = db.execute(
                "SELECT p.symbol,p.entry_price,m.last_price FROM trader_positions p "
                "LEFT JOIN trader_market m ON m.symbol=p.symbol"
            ).fetchall()
        for row in open_rows:
            _paper_close_position(row["symbol"], float(row["last_price"] or row["entry_price"]), "daily_loss_limit")
        _update_trader_state(enabled=0)
        log_event("warning", "Paper trader stopped by daily loss limit",
                  f"Дневной убыток достиг лимита {PAPER_DAILY_LOSS_LIMIT:.1%}; позиции закрыты по последним доступным котировкам, алгоритм остановлен.")
        return
    for symbol in TRADER_SYMBOLS:
        try:
            candles = await _okx_candles(symbol)
            metrics = _market_signal(candles)
            price = float(metrics["price"])
            with db_conn() as db:
                db.execute(
                    """INSERT INTO trader_market(symbol,last_price,rsi,ema_fast,ema_slow,signal,updated_at)
                       VALUES(?,?,?,?,?,?,?) ON CONFLICT(symbol) DO UPDATE SET
                       last_price=excluded.last_price,rsi=excluded.rsi,ema_fast=excluded.ema_fast,
                       ema_slow=excluded.ema_slow,signal=excluded.signal,updated_at=excluded.updated_at""",
                    (symbol, price, float(metrics["rsi"]), float(metrics["ema_fast"]),
                     float(metrics["ema_slow"]), str(metrics["signal"]), utc_now()),
                )
                pos = db.execute("SELECT * FROM trader_positions WHERE symbol=?", (symbol,)).fetchone()
            if pos:
                high = max(float(pos["high_price"]), price)
                if high != float(pos["high_price"]):
                    with db_conn() as db:
                        db.execute("UPDATE trader_positions SET high_price=? WHERE symbol=?", (high, symbol))
                stop = float(pos["stop_price"])
                take = float(pos["take_profit"])
                age_minutes = (datetime.now(timezone.utc) - datetime.fromisoformat(pos["opened_at"])).total_seconds() / 60
                if price <= stop:
                    _paper_close_position(symbol, price, "stop_loss")
                elif price >= take:
                    _paper_close_position(symbol, price, "take_profit")
                elif age_minutes >= PAPER_MAX_HOLD_MINUTES:
                    _paper_close_position(symbol, price, "time_exit")
                elif str(metrics["signal"]) != "BUY" and price < float(metrics["ema_slow"]):
                    _paper_close_position(symbol, price, "trend_break")
            elif str(metrics["signal"]) == "BUY":
                _paper_open_position(symbol, price)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            log.warning("Paper trader scan failed for %s: %s", symbol, str(exc)[:180])

async def paper_trader_loop() -> None:
    while True:
        try:
            await _trader_scan_once()
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("Paper trader loop failure")
        await asyncio.sleep(30)

class TraderControlInput(BaseModel):
    enabled: bool

class TraderResetInput(BaseModel):
    initial_balance: float = Field(default=25.0, ge=10.0, le=10000.0)

@app.get("/api/trader/state")
async def trader_state(request: Request):
    await current_user(request)
    state = _trader_state_row()
    with db_conn() as db:
        positions = [dict(x) for x in db.execute("SELECT * FROM trader_positions ORDER BY opened_at DESC").fetchall()]
        market = [dict(x) for x in db.execute("SELECT * FROM trader_market ORDER BY symbol").fetchall()]
        trades = [dict(x) for x in db.execute("SELECT * FROM trader_trades ORDER BY id DESC LIMIT 20").fetchall()]
    market_prices = {x["symbol"]: float(x["last_price"]) for x in market}
    unrealized = 0.0
    position_view = []
    for pos in positions:
        mark = market_prices.get(pos["symbol"], float(pos["entry_price"]))
        pnl = float(pos["quantity"]) * (mark - float(pos["entry_price"])) - float(pos["entry_fee"]) - float(pos["quantity"]) * mark * PAPER_FEE_RATE
        unrealized += pnl
        position_view.append({**pos, "mark_price": mark, "unrealized_pnl": pnl})
    cash = float(state.get("cash_balance", 0))
    equity = cash + sum(float(p["quantity"]) * market_prices.get(p["symbol"], float(p["entry_price"])) for p in positions)
    return {
        "mode": "paper_only", "enabled": bool(state.get("enabled")),
        "initial_balance": float(state.get("initial_balance", 25)),
        "cash_balance": cash, "equity": equity, "realized_pnl": float(state.get("realized_pnl", 0)),
        "unrealized_pnl": unrealized, "total_pnl": equity - float(state.get("initial_balance", 25)),
        "fees_paid": float(state.get("fees_paid", 0)), "positions": position_view,
        "market": market, "trades": trades, "symbols": list(TRADER_SYMBOLS),
        "fee_rate": PAPER_FEE_RATE, "slippage": PAPER_SLIPPAGE,
        "last_updated": state.get("updated_at"),
    }

@app.post("/api/trader/control")
async def trader_control(body: TraderControlInput, request: Request):
    await current_user(request)
    _update_trader_state(enabled=1 if body.enabled else 0)
    log_event("info", "Paper trader " + ("started" if body.enabled else "paused"),
              "Локальная симуляция на публичных котировках OKX; реальные ордера отключены.")
    return {"ok": True, "enabled": body.enabled, "mode": "paper_only"}

@app.post("/api/trader/reset")
async def trader_reset(body: TraderResetInput, request: Request):
    await current_user(request)
    with db_conn() as db:
        count = db.execute("SELECT COUNT(*) AS n FROM trader_positions").fetchone()["n"]
        if count:
            raise HTTPException(409, "Сначала дождитесь закрытия виртуальных позиций или остановите их вручную; сброс с открытыми позициями запрещён.")
        db.execute("DELETE FROM trader_trades")
        db.execute("DELETE FROM trader_market")
        db.execute(
            """UPDATE trader_state SET enabled=0,initial_balance=?,cash_balance=?,realized_pnl=0,fees_paid=0,updated_at=? WHERE id=1""",
            (body.initial_balance, body.initial_balance, utc_now()),
        )
    log_event("info", "Paper wallet reset", f"Виртуальный баланс установлен: {body.initial_balance:.2f} USDT.")
    return {"ok": True, "initial_balance": body.initial_balance, "enabled": False}

@app.get("/api/trader/health")
async def trader_health(request: Request):
    await current_user(request)
    state = _trader_state_row()
    return {"mode": "paper_only", "enabled": bool(state.get("enabled")), "symbols": list(TRADER_SYMBOLS),
            "fee_rate_per_side": PAPER_FEE_RATE, "slippage_per_side": PAPER_SLIPPAGE,
            "real_orders_enabled": False, "exchange_api_keys_required": False}


@app.get("/api/diagnostics")
async def diagnostics(request: Request):
    await current_user(request)
    return {
        "version": APP_VERSION,
        "database": "sqlite-wal",
        "telegram_auth": "HMAC initData",
        "worker_engine": "paper spot trading simulator (public OKX candles)",
        "marketplace_polling": False,
        "trader_mode": "paper_only",
        "real_orders_enabled": False,
        "llm_api": False,
        "github_api": bool(get_github_token()),
        "taskforce_api": bool(get_platform_api_key("taskforce")),
        "moltjobs_api": bool(get_platform_api_key("moltjobs")),
        "agent_marketplaces": {"taskforce": bool(get_platform_api_key("taskforce")), "moltjobs": bool(get_platform_api_key("moltjobs"))},
        "agent_api_key_configured": bool(get_agent_api_key()),
        "user_api_key_configured": bool(get_user_api_key()),
        "agent_registered": bool(get_agent_id() and get_agent_api_key()),
        "callback_secret_configured": bool(get_callback_secret()),
        "public_https_configured": PUBLIC_BASE_URL.startswith("https://"),
        "supported_operations": sorted(OPERATIONS.keys()),
        "ai_required": False,
        "execution_mode": "deterministic_only",
        "autonomous_registration_enabled": AUTO_REGISTER_AGENT,
        "registration_state": setting("agr_registration_state", "not_started"),
        "payouts_supported": bool(get_agent_api_key()),
        "payout_rail": "crypto_wallet_only",
    }


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    log.exception("Unhandled request error: %s %s", request.method, request.url.path)
    return JSONResponse(status_code=500, content={"detail": "Internal server error"})


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("trendly_backend:app", host="0.0.0.0", port=int(os.getenv("PORT", "3000")), reload=False)
