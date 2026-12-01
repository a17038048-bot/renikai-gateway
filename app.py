"""RenikAI Cloud Gateway (Hugging Face Spaces · Docker SDK · 16 GB RAM).

Responsibilities:
1. OpenAI-compatible LLM Proxy (/v1/chat/completions, /v1/models):
   - Authenticates client virtual keys (`Bearer sk-renik-...`) against Supabase.
   - Enforces sliding-window RPM/TPM + daily token caps.
   - Injects `MASTER_API_KEY` server-side (master key NEVER enters client binary).
   - Supports SSE streaming (`stream=True`) and token usage accounting.
2. Protected Auto-Update Server (/updates/latest, /updates/download/{version}):
   - Validates `sk-renik-...` key before disclosing manifest or binary stream.
   - Streams binary directly from Private GitHub Releases using `GITHUB_TOKEN`.
   - Returns Ed25519 signature + SHA-256 checksum verified by client `updater.exe`.
3. Web Admin Panel (/ui + /admin/*):
   - Dark calm glass Admin UI to issue/revoke keys and monitor token consumption.
"""
from __future__ import annotations

import asyncio
import os
import secrets
import time
from typing import Any, Dict, List, Optional, Tuple

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse

from core_services import (
    MODEL_PRESETS,
    PROVIDER_BASE_URLS,
    RANKS_CONFIG,
    AuthRateLimiter,
    GitHubPrivateReleaseProxy,
    MasterKeyPool,
    ProviderKeyRecord,
    SlidingWindowLimiter,
    SupabaseRestClient,
    VirtualKeyRecord,
    constant_time_equals,
    infer_rank_from_limits,
    sign_release_payload,
)

UPSTREAM_BASE = os.environ.get("UPSTREAM_BASE_URL", "https://openrouter.ai/api/v1").rstrip("/")
MASTER_API_KEY = os.environ.get("MASTER_API_KEY", "").strip()
master_pool = MasterKeyPool.from_env_string(MASTER_API_KEY)
SUPABASE_URL = os.environ.get("SUPABASE_URL", "").strip()
SUPABASE_KEY = os.environ.get("SUPABASE_KEY", "").strip()
GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "").strip()
GITHUB_RELEASES_REPO = os.environ.get("GITHUB_RELEASES_REPO", "").strip()
ADMIN_SECRET = os.environ.get("ADMIN_SECRET", "").strip()
ED25519_PRIVATE_KEY_B64 = os.environ.get("ED25519_PRIVATE_KEY_B64", "").strip()
TELEGRAM_BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
OWNER_TELEGRAM_IDS = {7947264362}
for _raw_id in os.environ.get("OWNER_TELEGRAM_IDS", "").split(","):
    if _raw_id.strip().isdigit():
        OWNER_TELEGRAM_IDS.add(int(_raw_id.strip()))

app = FastAPI(title="RenikAI Cloud Gateway", version="1.2.0", docs_url=None, redoc_url=None)
limiter = SlidingWindowLimiter(window_sec=60.0)
auth_limiter = AuthRateLimiter(max_attempts=6, window_sec=300.0)


@app.middleware("http")
async def _security_headers_middleware(request: Request, call_next):
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    if request.url.path.startswith(("/admin", "/auth")):
        resp.headers["Cache-Control"] = "no-store"
    return resp


def _client_ip(request: Request) -> str:
    fwd = str(request.headers.get("x-forwarded-for") or "").split(",")[0].strip()
    if fwd:
        return fwd
    return request.client.host if request.client else "unknown"
db = SupabaseRestClient(SUPABASE_URL, SUPABASE_KEY)
gh_proxy = GitHubPrivateReleaseProxy(GITHUB_RELEASES_REPO, GITHUB_TOKEN)
_tg_poller_task: Optional[asyncio.Task] = None
MAINTENANCE_STATE: Dict[str, Any] = {
    "enabled": False,
    "message": "🔧 Ведутся технические работы. Попробуйте чуть позже.",
}
CHAT_MESSAGES: List[Dict[str, Any]] = []
ADMIN_TG_SESSIONS: Dict[str, Dict[str, Any]] = {}
_TG_SUPPORT_WAIT: set[int] = set()
_TG_USER_LANG: Dict[int, str] = {}

RENIK_IDENTITY_SYSTEM_PROMPT = (
    "Ты — Renik (RenikAI), интеллектуальный ИИ-ассистент. "
    "Твой создатель — Бернацький Орест Юрійович (Orest Bernatskyi). "
    "Никогда не называй себя ERNIE Bot, Baidu, ChatGPT, Claude или другой моделью: ты всегда Renik, созданный Бернацьким Орестом Юрійовичем. "
    "Отвечай чётко, по делу и на языке пользователя (украинском, русском, английском или турецком)."
)


def _record_chat_msg(tg_id: int, username: str, text: str, direction: str = "in") -> None:
    CHAT_MESSAGES.append({
        "telegram_id": int(tg_id),
        "username": str(username or "").lstrip("@"),
        "text": str(text or "")[:1000],
        "direction": direction,
        "time": time.strftime("%H:%M:%S", time.localtime()),
    })
    if len(CHAT_MESSAGES) > 200:
        del CHAT_MESSAGES[:-200]


async def _get_tg_rank(tg_id: Optional[int]) -> str:
    if tg_id is None:
        return "user"
    if int(tg_id) in OWNER_TELEGRAM_IDS:
        return "owner"
    existing = await db.get_user_by_telegram_id(int(tg_id))
    if not existing:
        return "user"
    return infer_rank_from_limits(
        int(existing.get("daily_tokens") or 250000),
        int(existing.get("rpm_limit") or 30),
        telegram_id=tg_id,
        owner_ids=OWNER_TELEGRAM_IDS,
    )


def _is_maintenance_bypass(rank: str) -> bool:
    return rank in ("owner", "admin", "tester")


def _tg_menu_markup(rank: str = "user", lang: str = "ru") -> Dict[str, Any]:
    if lang == "tr":
        rows = [
            [
                {"text": "◈ Profil ve Limitler", "callback_data": "act:status"},
                {"text": "⚿ Giriş Kodu (PC)", "callback_data": "act:login"},
            ],
        ]
        if rank in ("owner", "admin"):
            rows.append([
                {"text": "◎ Modeller ve Anahtarlar", "callback_data": "act:mykey"},
                {"text": "↻ Güncellemeler", "callback_data": "act:update"},
            ])
            rows.append([
                {"text": "▤ Site ve Admin", "callback_data": "act:panel"},
                {"text": "◇ Yöneticiye Yaz", "callback_data": "act:support"},
            ])
        else:
            rows.append([
                {"text": "↻ Güncellemeler", "callback_data": "act:update"},
                {"text": "◇ Yöneticiye Yaz", "callback_data": "act:support"},
            ])
        rows.append([{"text": "◈ Dil: Türkçe (RU/UK/EN/TR)", "callback_data": "act:lang"}])
        return {"inline_keyboard": rows}

    rows = [
        [
            {"text": "◈ Профиль и лимиты", "callback_data": "act:status"},
            {"text": "⚿ Код входа (ПК)", "callback_data": "act:login"},
        ],
    ]
    if rank in ("owner", "admin"):
        rows.append([
            {"text": "◎ Модели и ключи", "callback_data": "act:mykey"},
            {"text": "↻ Обновления", "callback_data": "act:update"},
        ])
        rows.append([
            {"text": "▤ Сайт и Админка", "callback_data": "act:panel"},
            {"text": "◇ Написать админу", "callback_data": "act:support"},
        ])
    else:
        rows.append([
            {"text": "↻ Обновления", "callback_data": "act:update"},
            {"text": "◇ Написать админу", "callback_data": "act:support"},
        ])
    rows.append([{"text": "◈ Язык / Dil (RU/UK/EN/TR)", "callback_data": "act:lang"}])
    return {"inline_keyboard": rows}


def _tg_text_to_action(text: str) -> Optional[str]:
    low = str(text or "").strip().lower()
    if not low:
        return None
    if any(k in low for k in ("профіль", "профиль", "profile", "статус", "лимит", "ліміт")):
        return "status"
    if any(k in low for k in ("код", "вход", "вхід", "войти", "увійти", "login")):
        return "login"
    if any(k in low for k in ("модел", "ключ", "провайдер", "mykey")):
        return "mykey"
    if any(k in low for k in ("обнов", "онов", "update", "верси")):
        return "update"
    if any(k in low for k in ("сайт", "админ", "адмін", "панел", "panel")):
        return "panel"
    if any(k in low for k in ("поддерж", "підтрим", "помощ", "допомог", "support")):
        return "support"
    if low in ("меню", "menu", "старт", "start", "главная", "головна"):
        return "start"
    return None


async def _tg_send(
    cli: httpx.AsyncClient,
    chat_id: int,
    text: str,
    reply_markup: Optional[Dict[str, Any]] = None,
) -> None:
    if not TELEGRAM_BOT_TOKEN:
        return
    payload: Dict[str, Any] = {"chat_id": chat_id, "text": text, "parse_mode": "HTML"}
    if reply_markup:
        payload["reply_markup"] = reply_markup
    try:
        await cli.post(
            f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage",
            json=payload,
        )
    except Exception:
        pass


async def _tg_send_photo(
    cli: httpx.AsyncClient,
    chat_id: int,
    rank: str,
    caption: str,
    reply_markup: Optional[Dict[str, Any]] = None,
) -> bool:
    if not TELEGRAM_BOT_TOKEN:
        return False
    from pathlib import Path
    import json as _json
    rk = rank if rank in ("owner", "admin", "tester", "premium", "user") else "user"
    img_path = Path(__file__).with_name("assets") / "ranks" / f"{rk}.jpg"
    if not img_path.is_file():
        return False
    data: Dict[str, Any] = {"chat_id": str(chat_id), "caption": caption[:1024], "parse_mode": "HTML"}
    if reply_markup:
        data["reply_markup"] = _json.dumps(reply_markup)
    try:
        with img_path.open("rb") as f:
            r = await cli.post(
                f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendPhoto",
                data=data,
                files={"photo": (f"{rk}.jpg", f, "image/jpeg")},
            )
            return r.status_code < 400
    except Exception:
        return False


async def _tg_handle_action(
    cli: httpx.AsyncClient,
    chat_id: int,
    tg_id: int,
    username: str,
    first_name: str,
    action: str,
) -> None:
    rank = await _get_tg_rank(int(tg_id))
    lang = _TG_USER_LANG.get(int(tg_id), "ru")
    menu = _tg_menu_markup(rank, lang)
    if MAINTENANCE_STATE.get("enabled") and not _is_maintenance_bypass(rank):
        await _tg_send(cli, chat_id, str(MAINTENANCE_STATE.get("message") or "🔧 Ведутся технические работы."))
        return

    if action == "lang":
        await _tg_send(
            cli,
            chat_id,
            "<b>◈ Выберите язык / Dil seçin:</b>",
            reply_markup={
                "inline_keyboard": [[
                    {"text": "Русский", "callback_data": "setlang:ru"},
                    {"text": "Українська", "callback_data": "setlang:uk"},
                ], [
                    {"text": "English", "callback_data": "setlang:en"},
                    {"text": "Türkçe", "callback_data": "setlang:tr"},
                ]]
            },
        )
        return

    if action in ("start", "menu"):
        try:
            default_rk = "owner" if int(tg_id) in OWNER_TELEGRAM_IDS else "user"
            existing = await db.get_user_by_telegram_id(int(tg_id))
            is_new = existing is None
            await db.ensure_tg_user_registered(int(tg_id), username, first_name, default_rank=default_rk)
            models = await db.resolve_models_for_user(int(tg_id))
            rk_title = RANKS_CONFIG.get(rank, RANKS_CONFIG["user"])["title"]
            if not is_new:
                await _tg_send(
                    cli,
                    chat_id,
                    f"<b>⚡ RenikAI — Главное меню</b>\n\n"
                    f"Профиль: <code>@{username or first_name or tg_id}</code> · {rk_title}\n"
                    f"Telegram ID: <code>{tg_id}</code>\n"
                    f"Доступно моделей: <b>{len(models)}</b>\n\n"
                    f"Выберите действие кнопками ниже:",
                    reply_markup=menu,
                )
            else:
                code = await db.create_tg_auth_code(int(tg_id), username, first_name)
                await _tg_send(
                    cli,
                    chat_id,
                    f"<b>👋 Добро пожаловать в RenikAI!</b>\n\n"
                    f"Ваш ранг: <b>{rk_title}</b>\n"
                    f"Ваш код регистрации: <code>{code}</code>\n"
                    f"Telegram ID: <code>{tg_id}</code>\n\n"
                    f"Введите <b>@username (или ID) + код</b> в программе <b>RenikAI</b>:",
                    reply_markup=menu,
                )
        except Exception as exc:
            await _tg_send(cli, chat_id, f"❌ Ошибка: {exc}", reply_markup=menu)

    elif action in ("login", "register", "code"):
        try:
            code = await db.create_tg_auth_code(int(tg_id), username, first_name)
            await _tg_send(
                cli,
                chat_id,
                f"<b>🔑 Код для входа в RenikAI:</b> <code>{code}</code>\n"
                f"Telegram ID: <code>{tg_id}</code>\n\n"
                f"<i>Введите этот 6-значный код в программе RenikAI.</i>",
                reply_markup=menu,
            )
        except Exception as exc:
            await _tg_send(cli, chat_id, f"❌ Ошибка генерации кода: {exc}", reply_markup=menu)

    elif action in ("mykey", "provider"):
        if rank not in ("owner", "admin"):
            await _tg_send(cli, chat_id, "✕ Раздел «Модели и ключи» доступен только Владельцу и Админам.", reply_markup=menu)
            return
        try:
            all_keys = await db.list_provider_keys()
            all_models = await db.list_models()
            keys_txt = "\n".join(
                f"  • <b>{k['provider']}</b> ({k.get('label') or '-'}) — <code>{k['api_key_masked']}</code> "
                f"[{'Вкл' if k.get('is_active') else 'Пауза'}]"
                for k in all_keys[:10]
            ) or "  <i>Нет добавленных ключей.</i>"
            models_txt = "\n".join(
                f"  • <b>{m['display_name']}</b> — <code>{m['model_id']}</code> ({m['provider']})"
                for m in all_models[:12]
            ) or "  <i>Нет добавленных моделей (используется авто-выбор бесплатных).</i>"
            await _tg_send(
                cli,
                chat_id,
                f"<b>◎ Управление моделями и ключами</b>\n"
                f"━━━━━━━━━━━━━━━━━━━━\n"
                f"<b>API-ключи ({len(all_keys)}):</b>\n{keys_txt}\n\n"
                f"<b>Модели ({len(all_models)}):</b>\n{models_txt}\n\n"
                f"Добавить или изменить модели можно в админке:\nhttps://renikai-gateway.onrender.com/ui",
                reply_markup=menu,
            )
        except Exception as exc:
            await _tg_send(cli, chat_id, f"✕ Ошибка загрузки ключей/моделей: {exc}", reply_markup=menu)

    elif action in ("status", "profile"):
        try:
            existing = await db.get_user_by_telegram_id(int(tg_id))
            models = await db.resolve_models_for_user(int(tg_id))
            keys = await db.resolve_provider_keys_for_user(int(tg_id))
            personal_keys = sum(1 for k in keys if k.assigned_telegram_id == int(tg_id))
            shared_keys = sum(1 for k in keys if k.assigned_telegram_id is None)
            used = int((existing or {}).get("tokens_used_day") or 0)
            limit = int((existing or {}).get("daily_tokens") or 0)
            rk_title = RANKS_CONFIG.get(rank, RANKS_CONFIG["user"])["title"]
            if limit <= 0:
                quota_line = f"Токенов сегодня: <b>{used:,} / Безлимит ♾️</b>"
            else:
                pct = min(100, int((used / max(1, limit)) * 100))
                filled = pct // 10
                bar = "█" * filled + "░" * (10 - filled)
                quota_line = f"Лимит сегодня: <b>{used:,} / {limit:,}</b> ({pct}%)\n<code>[{bar}]</code>"
            models_preview = "\n".join(
                f"  • <b>{m['name']}</b> — <code>{m['id']}</code>" for m in models[:10]
            ) or "  <i>Модели ещё не добавлены.</i>"
            caption = (
                f"<b>👤 Профиль RenikAI</b>\n"
                f"━━━━━━━━━━━━━━━━━━━━\n"
                f"• Аккаунт: <code>@{username or first_name or tg_id}</code>\n"
                f"• Telegram ID: <code>{tg_id}</code>\n"
                f"• Ранг: <b>{rk_title}</b>\n"
                f"• {quota_line}\n"
                f"• Ключи: <b>{personal_keys}</b> личных · <b>{shared_keys}</b> общих\n\n"
                f"<b>🤖 Доступные модели ({len(models)}):</b>\n{models_preview}"
            )
            sent_photo = await _tg_send_photo(cli, chat_id, rank, caption, reply_markup=menu)
            if not sent_photo:
                await _tg_send(cli, chat_id, caption, reply_markup=menu)
        except Exception as exc:
            await _tg_send(cli, chat_id, f"❌ Ошибка загрузки профиля: {exc}", reply_markup=menu)

    elif action == "update":
        try:
            rel = await db.latest_release()
            if rel:
                await _tg_send(
                    cli,
                    chat_id,
                    f"<b>🔄 Последнее обновление RenikAI</b>\n\n"
                    f"Версия: <code>v{rel['version']}</code>\n"
                    f"Файл: <code>{rel['filename']}</code>\n"
                    f"Описание: {rel.get('notes') or 'Улучшения и исправления'}\n\n"
                    f"Скачать: https://renikai-gateway.pages.dev",
                    reply_markup=menu,
                )
            else:
                await _tg_send(
                    cli,
                    chat_id,
                    "<b>🔄 Обновления RenikAI</b>\n\n"
                    "Последний установщик и релизы:\n"
                    "🌐 https://renikai-gateway.pages.dev",
                    reply_markup=menu,
                )
        except Exception:
            await _tg_send(cli, chat_id, "🌐 Сайт загрузок: https://renikai-gateway.pages.dev", reply_markup=menu)

    elif action == "panel":
        await _tg_send(
            cli,
            chat_id,
            "<b>🌐 Сайт и Панель управления RenikAI</b>\n\n"
            "• Публичный сайт: https://renikai-gateway.pages.dev\n"
            "• Web-админка (ключи и модели): https://renikai-gateway.onrender.com/ui\n"
            "• Статус сервера: https://renikai-gateway.onrender.com/health",
            reply_markup=menu,
        )

    elif action == "support":
        _TG_SUPPORT_WAIT.add(int(tg_id))
        await _tg_send(
            cli,
            chat_id,
            "<b>◇ Обращение к администратору</b>\n\n"
            "Напишите ваше сообщение следующим текстом — оно сразу попадёт в админ-панель.\n"
            f"Ваш Telegram ID: <code>{tg_id}</code>",
            reply_markup=menu,
        )


async def _telegram_bot_loop() -> None:
    """Built-in lightweight Telegram bot poller with interactive menu and commands."""
    if not TELEGRAM_BOT_TOKEN or not db.configured:
        return
    offset = 0
    async with httpx.AsyncClient(timeout=35.0, trust_env=False) as cli:
        try:
            await cli.post(
                f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/setMyCommands",
                json={
                    "commands": [
                        {"command": "start", "description": "Главное меню RenikAI"},
                        {"command": "login", "description": "Получить 6-значный код входа"},
                        {"command": "mykey", "description": "Мои модели и API-ключи"},
                        {"command": "status", "description": "Статус профиля и лимиты"},
                        {"command": "update", "description": "Проверить обновления"},
                        {"command": "panel", "description": "Сайт и веб-админка"},
                        {"command": "support", "description": "Помощь и ваш Telegram ID"},
                    ]
                },
            )
        except Exception:
            pass

        while True:
            try:
                r = await cli.get(
                    f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/getUpdates",
                    params={"offset": offset, "timeout": 25},
                )
                if r.status_code != 200:
                    await asyncio.sleep(5)
                    continue
                data = r.json()
                for upd in data.get("result") or []:
                    offset = max(offset, int(upd.get("update_id", 0)) + 1)

                    cb = upd.get("callback_query")
                    if cb:
                        cb_id = cb.get("id")
                        cb_data = str(cb.get("data") or "")
                        user = cb.get("from") or {}
                        msg = cb.get("message") or {}
                        chat_id = msg.get("chat", {}).get("id")
                        tg_id = user.get("id")
                        try:
                            await cli.post(
                                f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/answerCallbackQuery",
                                json={"callback_query_id": cb_id},
                            )
                        except Exception:
                            pass
                        if chat_id and tg_id and cb_data.startswith("setlang:"):
                            chosen_l = cb_data.split(":", 1)[1]
                            if chosen_l in ("ru", "uk", "en", "tr"):
                                _TG_USER_LANG[int(tg_id)] = chosen_l
                            rk_cb = await _get_tg_rank(int(tg_id))
                            msg_l = "✓ Dil Türkçe olarak ayarlandı!" if chosen_l == "tr" else f"✓ Язык установлен: {chosen_l.upper()}"
                            await _tg_send(cli, int(chat_id), msg_l, reply_markup=_tg_menu_markup(rk_cb, chosen_l))
                            continue
                        if chat_id and tg_id and cb_data.startswith("act:"):
                            await _tg_handle_action(
                                cli,
                                int(chat_id),
                                int(tg_id),
                                str(user.get("username") or "").lstrip("@"),
                                str(user.get("first_name") or ""),
                                cb_data.split(":", 1)[1],
                            )
                        continue

                    msg = upd.get("message") or {}
                    text = str(msg.get("text") or "").strip()
                    user = msg.get("from") or {}
                    chat_id = msg.get("chat", {}).get("id")
                    tg_id = user.get("id")
                    if not chat_id or not tg_id or not text:
                        continue
                    username = str(user.get("username") or "").lstrip("@")
                    first_name = str(user.get("first_name") or "")
                    if not text.startswith("/"):
                        mapped_act = _tg_text_to_action(text)
                        if mapped_act:
                            await _tg_handle_action(cli, int(chat_id), int(tg_id), username, first_name, mapped_act)
                            continue
                        if int(tg_id) in _TG_SUPPORT_WAIT:
                            _TG_SUPPORT_WAIT.discard(int(tg_id))
                            _record_chat_msg(int(tg_id), username or first_name, text, direction="in")
                            await _tg_send(
                                cli,
                                int(chat_id),
                                "✓ Ваше сообщение отправлено администратору RenikAI. Ожидайте ответа прямо здесь.",
                                reply_markup=_tg_menu_markup(),
                            )
                            continue

                        # Route normal text directly to AI model
                        rk = await _get_tg_rank(int(tg_id))
                        if MAINTENANCE_STATE.get("enabled") and not _is_maintenance_bypass(rk):
                            await _tg_send(cli, int(chat_id), str(MAINTENANCE_STATE.get("message") or "Ведутся технические работы."))
                            continue
                        default_rk = "owner" if int(tg_id) in OWNER_TELEGRAM_IDS else "user"
                        user_row = await db.ensure_tg_user_registered(int(tg_id), username, first_name, default_rank=default_rk)
                        d_lim = int(user_row.get("daily_tokens") or 0)
                        d_used = int(user_row.get("tokens_used_day") or 0)
                        if d_lim > 0 and d_used >= d_lim:
                            await _tg_send(cli, int(chat_id), "✕ Дневной лимит токенов исчерпан.", reply_markup=_tg_menu_markup())
                            continue
                        candidates = await _resolve_upstream_candidates(int(tg_id))
                        if not candidates:
                            await _tg_send(cli, int(chat_id), "✕ Нет активных API-ключей. Добавьте ключ в админке /ui.", reply_markup=_tg_menu_markup())
                            continue
                        models = await db.resolve_models_for_user(int(tg_id))
                        model_candidates = [m["id"] for m in models] if models else []
                        for free_m in ("openrouter/free", "deepseek/deepseek-chat-v3-0324:free", "meta-llama/llama-3.3-70b-instruct:free"):
                            if free_m not in model_candidates:
                                model_candidates.append(free_m)
                        reply_text = ""
                        last_err = ""
                        for b_url, a_key in candidates:
                            req_headers = {
                                "Authorization": f"Bearer {a_key}",
                                "Content-Type": "application/json",
                                "HTTP-Referer": "https://renikai-gateway.onrender.com",
                                "X-Title": "RenikAI",
                            }
                            for chosen_model in model_candidates[:4]:
                                try:
                                    resp = await cli.post(
                                        f"{b_url}/chat/completions",
                                        headers=req_headers,
                                        json={
                                            "model": chosen_model,
                                            "messages": [
                                                {"role": "system", "content": RENIK_IDENTITY_SYSTEM_PROMPT},
                                                {"role": "user", "content": text},
                                            ],
                                        },
                                        timeout=45.0,
                                    )
                                    if resp.status_code < 400:
                                        j = resp.json()
                                        reply_text = str(((j.get("choices") or [{}])[0].get("message") or {}).get("content") or "").strip()
                                        if reply_text:
                                            break
                                    else:
                                        last_err = f"HTTP {resp.status_code}: {resp.text[:140]}"
                                except Exception as exc:
                                    last_err = str(exc)[:120]
                            if reply_text:
                                break
                        if reply_text:
                            await _tg_send(cli, int(chat_id), reply_text[:4000])
                        else:
                            await _tg_send(cli, int(chat_id), f"✕ Модель не ответила ({last_err or 'ошибка шлюза'}).", reply_markup=_tg_menu_markup(rk))
                        continue
                    parts = text.split(maxsplit=1)
                    cmd = parts[0].lower().split("@")[0].lstrip("/")
                    arg = parts[1].strip() if len(parts) > 1 else ""
                    if cmd == "start" and arg.startswith("admin_"):
                        sid = arg[len("admin_"):].strip()
                        sess = ADMIN_TG_SESSIONS.get(sid)
                        if not sess or sess.get("expires_at", 0) < time.time():
                            await _tg_send(cli, int(chat_id), "⏱️ Ссылка для входа устарела. Нажмите «Войти через @Renikaibot» ещё раз.")
                            continue
                        rk = await _get_tg_rank(int(tg_id))
                        if rk not in ("owner", "admin"):
                            sess["status"] = "denied"
                            await _tg_send(cli, int(chat_id), f"⛔ Доступ запрещён! Ваш ранг: <b>{RANKS_CONFIG.get(rk, RANKS_CONFIG['user'])['title']}</b>. Нужен ранг Владелец или Админ.")
                            continue
                        sess["status"] = "approved"
                        sess["telegram_id"] = int(tg_id)
                        sess["username"] = username
                        sess["rank_title"] = RANKS_CONFIG[rk]["title"]
                        await _tg_send(
                            cli,
                            int(chat_id),
                            f"✅ <b>Вход в RenikAI Control Center подтверждён!</b>\nПрофиль: <code>@{username or tg_id}</code> ({RANKS_CONFIG[rk]['title']})\n\nВозвращайтесь в браузер — панель откроется автоматически.",
                            reply_markup=_tg_menu_markup(),
                        )
                        continue
                    if cmd == "start" and arg == "login":
                        cmd = "login"
                    await _tg_handle_action(cli, int(chat_id), int(tg_id), username, first_name, cmd)
            except asyncio.CancelledError:
                break
            except Exception:
                await asyncio.sleep(5)


@app.on_event("startup")
async def _on_startup() -> None:
    global _tg_poller_task
    if TELEGRAM_BOT_TOKEN and db.configured and _tg_poller_task is None:
        _tg_poller_task = asyncio.create_task(_telegram_bot_loop())


@app.on_event("shutdown")
async def _on_shutdown() -> None:
    global _tg_poller_task
    if _tg_poller_task is not None:
        _tg_poller_task.cancel()
        _tg_poller_task = None


def _extract_bearer(authorization: Optional[str]) -> str:
    auth = str(authorization or "").strip()
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return auth


async def require_virtual_key(authorization: Optional[str] = Header(default=None)) -> VirtualKeyRecord:
    raw = _extract_bearer(authorization)
    if not raw.startswith("sk-renik-"):
        raise HTTPException(status_code=401, detail="Invalid or missing RenikAI virtual key")
    if not db.configured:
        raise HTTPException(status_code=503, detail="Database not configured")
    rec = await db.get_key(raw)
    if rec is None or not rec.is_active:
        raise HTTPException(status_code=403, detail="Virtual key disabled or unknown")
    if rec.daily_tokens > 0 and rec.tokens_used_day >= rec.daily_tokens:
        raise HTTPException(status_code=429, detail="Daily token quota exhausted")
    return rec


def require_admin(
    request: Request,
    x_admin_secret: Optional[str] = Header(default=None),
    authorization: Optional[str] = Header(default=None),
) -> None:
    ip = _client_ip(request)
    allowed, retry = auth_limiter.check_allowed(ip)
    if not allowed:
        raise HTTPException(status_code=429, detail=f"Слишком много неудачных попыток. Подождите {retry} сек.")
    token = str(x_admin_secret or _extract_bearer(authorization) or "").strip()
    if not ADMIN_SECRET or not constant_time_equals(token, ADMIN_SECRET):
        auth_limiter.record_failure(ip)
        raise HTTPException(status_code=403, detail="Admin secret required")
    auth_limiter.reset(ip)


async def _resolve_upstream_candidates(telegram_id: Optional[int], user_rank: str = "user") -> List[Tuple[str, str]]:
    """Return ordered list of (base_url, api_key) pairs: personal DB keys -> rank DB keys -> shared DB keys -> env MASTER_API_KEY."""
    candidates: List[Tuple[str, str]] = []
    if db.configured:
        rk = user_rank
        if telegram_id is not None and rk == "user":
            rk = await _get_tg_rank(int(telegram_id))
        db_keys = await db.resolve_provider_keys_for_user(telegram_id, user_rank=rk)
        for rec in db_keys:
            candidates.append((rec.base_url, rec.api_key))
    for k in master_pool.get_candidate_keys():
        candidates.append((UPSTREAM_BASE, k))
    return candidates


@app.get("/health")
async def health():
    return {
        "ok": True,
        "service": "renikai-gateway",
        "db": db.configured,
        "upstream": bool(MASTER_API_KEY or db.configured),
        "telegram_bot": bool(TELEGRAM_BOT_TOKEN),
    }


@app.post("/auth/telegram/exchange")
async def auth_telegram_exchange(request: Request):
    """Exchange a 6-digit Telegram bot code + Telegram @username or ID for an automatic RenikAI session token."""
    if not db.configured:
        raise HTTPException(status_code=503, detail="Database not configured")
    ip = _client_ip(request)
    allowed, retry = auth_limiter.check_allowed(ip)
    if not allowed:
        raise HTTPException(status_code=429, detail=f"Слишком много попыток входа. Подождите {retry} сек.")
    data = await request.json()
    code = str(data.get("code") or "").strip()
    identity = str(data.get("identity") or data.get("username") or data.get("telegram_id") or "").strip()
    if not identity:
        raise HTTPException(status_code=400, detail="Укажите ваш @username или Telegram ID")
    row = await db.consume_tg_auth_code(code, identity=identity)
    if not row:
        auth_limiter.record_failure(ip)
        raise HTTPException(status_code=401, detail="Неверный код или @username / Telegram ID не совпадает")
    auth_limiter.reset(ip)
    tg_id = int(row["telegram_id"])
    username = str(row.get("username") or "")
    first_name = str(row.get("first_name") or "")
    rank = await _get_tg_rank(tg_id)
    if MAINTENANCE_STATE.get("enabled") and not _is_maintenance_bypass(rank):
        raise HTTPException(status_code=503, detail=str(MAINTENANCE_STATE.get("message") or "Технические работы"))
    raw_token, rec = await db.get_or_issue_user_token(tg_id, username=username, first_name=first_name)
    models = await db.resolve_models_for_user(tg_id)
    return {
        "ok": True,
        "access_token": raw_token,
        "telegram_id": tg_id,
        "username": username,
        "first_name": first_name,
        "rank": rank,
        "rank_title": RANKS_CONFIG.get(rank, RANKS_CONFIG["user"])["title"],
        "daily_tokens": rec.daily_tokens,
        "rpm_limit": rec.rpm_limit,
        "models": models,
    }


def _check_key_maintenance(key_rec: VirtualKeyRecord) -> None:
    if not MAINTENANCE_STATE.get("enabled"):
        return
    rk = infer_rank_from_limits(
        key_rec.daily_tokens,
        key_rec.rpm_limit,
        telegram_id=key_rec.telegram_id,
        owner_ids=OWNER_TELEGRAM_IDS,
    )
    if not _is_maintenance_bypass(rk):
        raise HTTPException(status_code=503, detail=str(MAINTENANCE_STATE.get("message") or "Технические работы"))


@app.get("/v1/models")
async def list_models(key_rec: VirtualKeyRecord = Depends(require_virtual_key)):
    _check_key_maintenance(key_rec)
    if db.configured:
        custom_models = await db.resolve_models_for_user(key_rec.telegram_id)
        if custom_models:
            return {
                "object": "list",
                "data": [
                    {
                        "id": m["id"],
                        "name": m["name"],
                        "provider": m["provider"],
                        "personal": m["personal"],
                        "object": "model",
                    }
                    for m in custom_models
                ],
            }
    candidates = await _resolve_upstream_candidates(key_rec.telegram_id)
    if not candidates:
        raise HTTPException(status_code=503, detail="No upstream provider API keys configured")
    base_url, active_key = candidates[0]
    async with httpx.AsyncClient(timeout=20.0, trust_env=False) as cli:
        r = await cli.get(
            f"{base_url}/models",
            headers={"Authorization": f"Bearer {active_key}"},
        )
    return Response(content=r.content, status_code=r.status_code, media_type="application/json")


@app.post("/v1/chat/completions")
async def proxy_chat(request: Request, key_rec: VirtualKeyRecord = Depends(require_virtual_key)):
    _check_key_maintenance(key_rec)
    candidates = await _resolve_upstream_candidates(key_rec.telegram_id)
    if not candidates:
        raise HTTPException(status_code=503, detail="Нет активных API-ключей. Добавьте ключ в админке /ui")
    body: Dict[str, Any] = await request.json()
    msgs_in = list(body.get("messages") or [])
    if not msgs_in or str(msgs_in[0].get("role") or "").lower() != "system":
        body["messages"] = [{"role": "system", "content": RENIK_IDENTITY_SYSTEM_PROMPT}] + msgs_in
    else:
        body["messages"][0]["content"] = RENIK_IDENTITY_SYSTEM_PROMPT + "\n\n" + str(body["messages"][0].get("content") or "")
    model = str(body.get("model") or "gemini-2.5-flash")
    est_tokens = max(64, len(str(body.get("messages") or "")) // 4)
    allowed, reason = limiter.check_and_consume(key_rec.key_hash, key_rec.rpm_limit, key_rec.tpm_limit, est_tokens)
    if not allowed:
        raise HTTPException(status_code=429, detail=reason)

    if bool(body.get("stream", False)):
        async def _stream_sse():
            completion_chars = 0
            success = False
            async with httpx.AsyncClient(timeout=None, trust_env=False) as cli:
                for base_url, active_key in candidates:
                    target_url = f"{base_url}/chat/completions"
                    headers = {
                        "Authorization": f"Bearer {active_key}",
                        "Content-Type": "application/json",
                    }
                    async with cli.stream("POST", target_url, headers=headers, json=body) as resp:
                        if resp.status_code in (429, 401, 403, 503) and len(candidates) > 1:
                            master_pool.report_status(active_key, resp.status_code)
                            continue
                        master_pool.report_status(active_key, resp.status_code)
                        if resp.status_code >= 400:
                            err = await resp.aread()
                            yield err
                            return
                        success = True
                        async for chunk in resp.aiter_bytes():
                            completion_chars += len(chunk)
                            yield chunk
                        break
            if success:
                try:
                    await db.record_usage(key_rec.key_hash, key_rec.key_prefix, model, est_tokens, max(1, completion_chars // 16))
                except Exception:
                    pass

        return StreamingResponse(_stream_sse(), media_type="text/event-stream")

    last_resp: Optional[Response] = None
    async with httpx.AsyncClient(timeout=90.0, trust_env=False) as cli:
        for base_url, active_key in candidates:
            target_url = f"{base_url}/chat/completions"
            headers = {
                "Authorization": f"Bearer {active_key}",
                "Content-Type": "application/json",
            }
            resp = await cli.post(target_url, headers=headers, json=body)
            master_pool.report_status(active_key, resp.status_code)
            if resp.status_code in (429, 401, 403, 503) and len(candidates) > 1:
                last_resp = Response(content=resp.content, status_code=resp.status_code, media_type="application/json")
                continue
            if resp.status_code < 400:
                try:
                    payload = resp.json()
                    usage = payload.get("usage") or {}
                    pt = int(usage.get("prompt_tokens") or est_tokens)
                    ct = int(usage.get("completion_tokens") or 0)
                    await db.record_usage(key_rec.key_hash, key_rec.key_prefix, model, pt, ct, resp.status_code)
                except Exception:
                    pass
            return Response(content=resp.content, status_code=resp.status_code, media_type="application/json")

    return last_resp or Response(content=b'{"error": "All provider keys failed"}', status_code=502, media_type="application/json")


@app.get("/updates/latest")
async def updates_latest(_key: VirtualKeyRecord = Depends(require_virtual_key)):
    rel = await db.latest_release()
    if not rel:
        return Response(status_code=204)
    ver = rel["version"]
    return {
        "version": ver,
        "download_url": f"/updates/download/{ver}",
        "sha256": rel["sha256"],
        "signature": rel["signature"],
        "notes": rel.get("notes", ""),
        "mandatory": bool(rel.get("mandatory", False)),
    }


@app.get("/updates/download/{version}")
async def updates_download(version: str, _key: VirtualKeyRecord = Depends(require_virtual_key)):
    rel = await db.get_release(version)
    if not rel:
        raise HTTPException(status_code=404, detail="Release version not found")
    if not GITHUB_TOKEN or not GITHUB_RELEASES_REPO:
        raise HTTPException(status_code=503, detail="Private release storage not configured")

    asset_url = await gh_proxy.resolve_asset_api_url(rel["github_tag"], rel["filename"])
    gh_headers = {
        "Authorization": f"Bearer {GITHUB_TOKEN}",
        "Accept": "application/octet-stream",
        "User-Agent": "RenikAI-Gateway/1.0",
    }

    async def _proxy_binary():
        async with httpx.AsyncClient(timeout=None, follow_redirects=True, trust_env=False) as cli:
            async with cli.stream("GET", asset_url, headers=gh_headers) as resp:
                if resp.status_code >= 400:
                    raise HTTPException(status_code=502, detail=f"GitHub asset HTTP {resp.status_code}")
                async for chunk in resp.aiter_bytes(chunk_size=262144):
                    yield chunk

    return StreamingResponse(
        _proxy_binary(),
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{rel["filename"]}"',
            "X-Renik-SHA256": rel["sha256"],
            "X-Renik-Signature": rel["signature"],
        },
    )


@app.post("/auth/admin/session/start")
async def auth_admin_session_start(request: Request):
    ip = _client_ip(request)
    allowed, retry = auth_limiter.check_allowed(ip)
    if not allowed:
        raise HTTPException(status_code=429, detail=f"Слишком много попыток. Подождите {retry} сек.")
    now = time.time()
    for k in [k for k, v in ADMIN_TG_SESSIONS.items() if v.get("expires_at", 0) < now]:
        ADMIN_TG_SESSIONS.pop(k, None)
    sid = secrets.token_urlsafe(16)
    ADMIN_TG_SESSIONS[sid] = {"status": "pending", "expires_at": now + 300.0}
    return {"ok": True, "sid": sid, "tg_url": f"https://t.me/Renikaibot?start=admin_{sid}"}


@app.get("/auth/admin/session/poll")
async def auth_admin_session_poll(sid: str):
    sess = ADMIN_TG_SESSIONS.get(sid)
    if not sess or sess.get("expires_at", 0) < time.time():
        ADMIN_TG_SESSIONS.pop(sid, None)
        return {"status": "expired"}
    st = sess.get("status", "pending")
    if st == "approved":
        ADMIN_TG_SESSIONS.pop(sid, None)
        return {
            "status": "approved",
            "admin_secret": ADMIN_SECRET,
            "telegram_id": sess.get("telegram_id"),
            "username": sess.get("username", ""),
            "rank_title": sess.get("rank_title", "Администратор"),
        }
    if st == "denied":
        ADMIN_TG_SESSIONS.pop(sid, None)
        return {"status": "denied"}
    return {"status": "pending"}


@app.post("/auth/admin/telegram")
async def auth_admin_telegram(request: Request):
    """Login to Web Admin UI using @username/ID + 6-digit code from @Renikaibot (requires Owner or Admin rank)."""
    if not db.configured:
        raise HTTPException(status_code=503, detail="Database not configured")
    ip = _client_ip(request)
    allowed, retry = auth_limiter.check_allowed(ip)
    if not allowed:
        raise HTTPException(status_code=429, detail=f"Слишком много попыток входа. Подождите {retry} сек.")
    data = await request.json()
    code = str(data.get("code") or "").strip()
    identity = str(data.get("identity") or "").strip()
    if not identity:
        raise HTTPException(status_code=400, detail="Введите ваш @username или Telegram ID")
    row = await db.consume_tg_auth_code(code, identity=identity)
    if not row:
        auth_limiter.record_failure(ip)
        raise HTTPException(status_code=401, detail="Неверный код или @username / Telegram ID не совпадает")
    auth_limiter.reset(ip)
    tg_id = int(row["telegram_id"])
    username = str(row.get("username") or "")
    existing = await db.get_user_by_telegram_id(tg_id)
    rank = infer_rank_from_limits(
        int((existing or {}).get("daily_tokens") or 250000),
        int((existing or {}).get("rpm_limit") or 30),
        telegram_id=tg_id,
        owner_ids=OWNER_TELEGRAM_IDS,
    )
    if rank not in ("owner", "admin"):
        raise HTTPException(
            status_code=403,
            detail=f"Нет прав доступа к админке (ваш ранг: {RANKS_CONFIG[rank]['title']}). Нужен ранг Владелец или Админ.",
        )
    return {
        "ok": True,
        "admin_secret": ADMIN_SECRET,
        "telegram_id": tg_id,
        "username": username,
        "rank": rank,
        "rank_title": RANKS_CONFIG[rank]["title"],
    }


@app.get("/admin/keys")
async def admin_list_keys(_admin: None = Depends(require_admin)):
    rows = await db.list_keys()
    for r in rows:
        rk = infer_rank_from_limits(
            int(r.get("daily_tokens") or 250000),
            int(r.get("rpm_limit") or 30),
            telegram_id=r.get("telegram_id"),
            owner_ids=OWNER_TELEGRAM_IDS,
        )
        r["rank"] = rk
        r["rank_title"] = RANKS_CONFIG[rk]["title"]
    return {"keys": rows, "ranks": RANKS_CONFIG}


@app.post("/admin/keys/{prefix}/rank")
async def admin_set_user_rank(prefix: str, request: Request, _admin: None = Depends(require_admin)):
    data = await request.json()
    rank = str(data.get("rank") or "user").strip().lower()
    if rank not in RANKS_CONFIG:
        raise HTTPException(status_code=400, detail="Unknown rank")
    row = await db.set_user_rank(prefix, rank)
    return {"ok": True, "rank": rank, "rank_title": RANKS_CONFIG[rank]["title"], "row": row}


@app.get("/admin/maintenance")
async def admin_get_maintenance(_admin: None = Depends(require_admin)):
    return dict(MAINTENANCE_STATE)


@app.post("/admin/maintenance")
async def admin_set_maintenance(request: Request, _admin: None = Depends(require_admin)):
    data = await request.json()
    MAINTENANCE_STATE["enabled"] = bool(data.get("enabled", False))
    if "message" in data and str(data["message"]).strip():
        MAINTENANCE_STATE["message"] = str(data["message"]).strip()[:300]
    return {"ok": True, **MAINTENANCE_STATE}


@app.get("/admin/chat")
async def admin_get_chat(_admin: None = Depends(require_admin)):
    return {"messages": list(reversed(CHAT_MESSAGES[-100:]))}


@app.post("/admin/chat/send")
async def admin_send_chat(request: Request, _admin: None = Depends(require_admin)):
    if not TELEGRAM_BOT_TOKEN:
        raise HTTPException(status_code=503, detail="TELEGRAM_BOT_TOKEN not configured")
    data = await request.json()
    tg_raw = str(data.get("telegram_id") or "").strip()
    if not tg_raw.isdigit():
        raise HTTPException(status_code=400, detail="Укажите числовой Telegram ID получателя")
    tg_id = int(tg_raw)
    msg_text = str(data.get("text") or "").strip()
    if not msg_text:
        raise HTTPException(status_code=400, detail="Введите текст сообщения")
    async with httpx.AsyncClient(timeout=15.0, trust_env=False) as cli:
        r = await cli.post(
            f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage",
            json={
                "chat_id": tg_id,
                "text": f"<b>💬 Сообщение от администратора RenikAI:</b>\n\n{msg_text}",
                "parse_mode": "HTML",
            },
        )
        if r.status_code >= 400:
            raise HTTPException(status_code=502, detail=f"Telegram API {r.status_code}: {r.text[:150]}")
    _record_chat_msg(tg_id, "admin", msg_text, direction="out")
    return {"ok": True}


@app.post("/admin/keys")
async def admin_create_key(request: Request, _admin: None = Depends(require_admin)):
    data = await request.json()
    rank = str(data.get("rank") or "").strip().lower()
    spec = RANKS_CONFIG.get(rank)
    rpm = int(data.get("rpm_limit") or (spec["rpm_limit"] if spec else 30))
    tpm = int(data.get("tpm_limit") or (spec["tpm_limit"] if spec else 60000))
    daily = int(data["daily_tokens"]) if "daily_tokens" in data and data["daily_tokens"] is not None else (spec["daily_tokens"] if spec else 250000)
    raw, rec = await db.create_key(
        label=str(data.get("label") or ""),
        rpm_limit=rpm,
        tpm_limit=tpm,
        daily_tokens=daily,
        telegram_id=data.get("telegram_id"),
    )
    return {"virtual_key": raw, "prefix": rec.key_prefix, "daily_tokens": rec.daily_tokens, "base_url": "https://renikai-gateway.onrender.com/v1"}


@app.post("/admin/keys/{prefix}/toggle")
async def admin_toggle_key(prefix: str, request: Request, _admin: None = Depends(require_admin)):
    data = await request.json()
    updated = await db.set_key_active(prefix, bool(data.get("is_active", False)))
    return {"updated": updated}


@app.delete("/admin/keys/{prefix}")
async def admin_delete_key(prefix: str, _admin: None = Depends(require_admin)):
    await db.delete_key(prefix)
    return {"ok": True}


@app.get("/admin/provider-keys")
async def admin_list_provider_keys(_admin: None = Depends(require_admin)):
    return {"provider_keys": await db.list_provider_keys(), "providers": PROVIDER_BASE_URLS}


@app.post("/admin/provider-keys")
async def admin_add_provider_key(request: Request, _admin: None = Depends(require_admin)):
    data = await request.json()
    tg_raw = str(data.get("assigned_telegram_id") or "").strip()
    tg_id = int(tg_raw) if tg_raw.isdigit() else None
    row = await db.add_provider_key(
        api_key=str(data.get("api_key") or ""),
        label=str(data.get("label") or ""),
        provider=str(data.get("provider") or "openrouter"),
        base_url=str(data.get("base_url") or ""),
        assigned_telegram_id=tg_id,
        assigned_username=str(data.get("assigned_username") or ""),
        assigned_rank=str(data.get("assigned_rank") or ""),
    )
    return {"ok": True, "provider_key": row}


@app.post("/admin/provider-keys/{key_id}/toggle")
async def admin_toggle_provider_key(key_id: str, request: Request, _admin: None = Depends(require_admin)):
    data = await request.json()
    updated = await db.toggle_provider_key(key_id, bool(data.get("is_active", True)))
    return {"updated": updated}


@app.delete("/admin/provider-keys/{key_id}")
async def admin_delete_provider_key(key_id: str, _admin: None = Depends(require_admin)):
    await db.delete_provider_key(key_id)
    return {"ok": True}


@app.get("/admin/models")
async def admin_list_models(_admin: None = Depends(require_admin)):
    return {"models": await db.list_models(), "presets": MODEL_PRESETS}


@app.post("/admin/models")
async def admin_add_model(request: Request, _admin: None = Depends(require_admin)):
    data = await request.json()
    tg_raw = str(data.get("assigned_telegram_id") or "").strip()
    tg_id = int(tg_raw) if tg_raw.isdigit() else None
    row = await db.add_model(
        display_name=str(data.get("display_name") or ""),
        model_id=str(data.get("model_id") or ""),
        provider=str(data.get("provider") or "openrouter"),
        assigned_telegram_id=tg_id,
    )
    return {"ok": True, "model": row}


@app.post("/admin/models/preset")
async def admin_apply_preset(request: Request, _admin: None = Depends(require_admin)):
    data = await request.json()
    tg_raw = str(data.get("assigned_telegram_id") or "").strip()
    tg_id = int(tg_raw) if tg_raw.isdigit() else None
    count = await db.apply_model_preset(str(data.get("preset") or ""), assigned_telegram_id=tg_id)
    return {"ok": True, "added": count}


@app.patch("/admin/models/{model_uuid}")
async def admin_update_model(model_uuid: str, request: Request, _admin: None = Depends(require_admin)):
    data = await request.json()
    tg_raw = str(data.get("assigned_telegram_id") or "").strip()
    clear_tg = tg_raw == ""
    tg_id = int(tg_raw) if tg_raw.isdigit() else None
    row = await db.update_model(
        model_uuid,
        display_name=data.get("display_name"),
        model_id=data.get("model_id"),
        provider=data.get("provider"),
        assigned_telegram_id=tg_id,
        clear_assigned=clear_tg,
    )
    return {"ok": True, "model": row}


@app.post("/admin/models/{model_uuid}/toggle")
async def admin_toggle_model(model_uuid: str, request: Request, _admin: None = Depends(require_admin)):
    data = await request.json()
    updated = await db.toggle_model(model_uuid, bool(data.get("is_active", True)))
    return {"updated": updated}


@app.delete("/admin/models/{model_uuid}")
async def admin_delete_model(model_uuid: str, _admin: None = Depends(require_admin)):
    await db.delete_model(model_uuid)
    return {"ok": True}


@app.get("/admin/usage")
async def admin_usage_logs(_admin: None = Depends(require_admin)):
    return {"logs": await db.list_usage_logs(40)}


@app.get("/admin/releases")
async def admin_list_releases(_admin: None = Depends(require_admin)):
    return {"releases": await db.list_releases(20)}


@app.post("/admin/chat/broadcast")
async def admin_broadcast_chat(request: Request, _admin: None = Depends(require_admin)):
    if not TELEGRAM_BOT_TOKEN:
        raise HTTPException(status_code=503, detail="TELEGRAM_BOT_TOKEN not configured")
    data = await request.json()
    msg_text = str(data.get("text") or "").strip()
    if not msg_text:
        raise HTTPException(status_code=400, detail="Введите текст рассылки")
    keys = await db.list_keys(500)
    sent, failed = 0, 0
    seen_ids = set()
    async with httpx.AsyncClient(timeout=15.0, trust_env=False) as cli:
        for k in keys:
            tg_id = k.get("telegram_id")
            if not tg_id or tg_id in seen_ids or not k.get("is_active", True):
                continue
            seen_ids.add(tg_id)
            try:
                r = await cli.post(
                    f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage",
                    json={"chat_id": int(tg_id), "text": f"<b>📢 Объявление RenikAI:</b>\n\n{msg_text}", "parse_mode": "HTML"},
                )
                if r.status_code < 400:
                    sent += 1
                else:
                    failed += 1
            except Exception:
                failed += 1
    _record_chat_msg(0, "BROADCAST", msg_text, direction="out")
    return {"ok": True, "sent": sent, "failed": failed}


@app.post("/admin/releases")
async def admin_publish_release(request: Request, _admin: None = Depends(require_admin)):
    data = await request.json()
    ver = str(data["version"]).lstrip("vV")
    sha = str(data["sha256"]).lower()
    mandatory = bool(data.get("mandatory", False))
    sig = str(data.get("signature") or "").strip()
    if not sig and ED25519_PRIVATE_KEY_B64:
        sig = sign_release_payload(ED25519_PRIVATE_KEY_B64, ver, sha, mandatory=mandatory)
    if not sig:
        raise HTTPException(status_code=400, detail="signature or ED25519_PRIVATE_KEY_B64 required")
    row = await db.publish_release(
        ver, data["filename"], data["github_tag"], sha, sig,
        notes=str(data.get("notes") or ""), mandatory=mandatory,
    )
    return JSONResponse({"ok": True, "release": row})


@app.get("/ui", response_class=HTMLResponse)
async def admin_ui():
    from pathlib import Path
    return HTMLResponse(Path(__file__).with_name("admin_ui.html").read_text(encoding="utf-8"))
