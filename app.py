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
import json
import os
import secrets
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, StreamingResponse

from core_services import (
    MODEL_PRESETS,
    PROVIDER_BASE_URLS,
    RANKS_CONFIG,
    AuthRateLimiter,
    GitHubPrivateReleaseProxy,
    MasterKeyPool,
    ProviderKeyRecord,
    RouteCandidate,
    SlidingWindowLimiter,
    SupabaseRestClient,
    VirtualKeyRecord,
    constant_time_equals,
    infer_rank_from_limits,
    sign_release_payload,
)

UPSTREAM_BASE = os.environ.get("UPSTREAM_BASE_URL", "https://openrouter.ai/api/v1").rstrip("/")
_CUSTOM_PUBLIC_BASE_URL = os.environ.get("PUBLIC_BASE_URL", "").strip().rstrip("/")
DEFAULT_CLEAN_BASE_URL = "https://renikai-gateway.pages.dev"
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
_TG_LANG_FILE = Path(os.environ.get("TEMP", "/tmp")) / "renik_tg_langs.json"


def _norm_tg_lang(code: str) -> str:
    raw = str(code or "").strip().lower().replace("_", "-")
    base = raw.split("-", 1)[0]
    if base in ("uk", "ua"):
        return "uk"
    if base == "en":
        return "en"
    if base == "tr":
        return "tr"
    if base == "ru":
        return "ru"
    return "ru"


def _load_tg_langs() -> None:
    import json as _json
    try:
        if _TG_LANG_FILE.is_file():
            raw = _json.loads(_TG_LANG_FILE.read_text("utf-8"))
            if isinstance(raw, dict):
                for k, v in raw.items():
                    if str(k).lstrip("-").isdigit() and v in ("ru", "uk", "en", "tr"):
                        _TG_USER_LANG[int(k)] = v
    except Exception:
        pass


def _save_tg_lang(tg_id: int, lang: str) -> str:
    import json as _json
    norm = _norm_tg_lang(lang)
    _TG_USER_LANG[int(tg_id)] = norm
    try:
        _TG_LANG_FILE.parent.mkdir(parents=True, exist_ok=True)
        _TG_LANG_FILE.write_text(
            _json.dumps({str(k): v for k, v in _TG_USER_LANG.items()}, ensure_ascii=False),
            encoding="utf-8",
        )
    except Exception:
        pass
    return norm


def _get_tg_lang(tg_id: Optional[int], fallback_code: str = "") -> str:
    if tg_id is not None and int(tg_id) in _TG_USER_LANG:
        return _TG_USER_LANG[int(tg_id)]
    if fallback_code:
        guessed = _norm_tg_lang(fallback_code)
        if tg_id is not None:
            _TG_USER_LANG[int(tg_id)] = guessed
        return guessed
    return "ru"


_load_tg_langs()

_TG_RANK_TITLES: Dict[str, Dict[str, str]] = {
    "owner": {"ru": "👑 Владелец", "uk": "👑 Власник", "en": "👑 Owner", "tr": "👑 Sahip"},
    "admin": {"ru": "🛡️ Админ", "uk": "🛡️ Адмін", "en": "🛡️ Admin", "tr": "🛡️ Yönetici"},
    "tester": {"ru": "🧪 Тестер", "uk": "🧪 Тестер", "en": "🧪 Tester", "tr": "🧪 Test Uzmanı"},
    "premium": {"ru": "💎 Премиум", "uk": "💎 Преміум", "en": "💎 Premium", "tr": "💎 Premium"},
    "user": {"ru": "👤 Пользователь", "uk": "👤 Користувач", "en": "👤 User", "tr": "👤 Kullanıcı"},
}


def _tg_rank_title(rank: str, lang: str = "ru") -> str:
    rk = rank if rank in _TG_RANK_TITLES else "user"
    lc = lang if lang in ("ru", "uk", "en", "tr") else "ru"
    return _TG_RANK_TITLES[rk].get(lc) or RANKS_CONFIG.get(rk, RANKS_CONFIG["user"])["title"]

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


def _public_base_url(request: Optional[Request] = None) -> str:
    if _CUSTOM_PUBLIC_BASE_URL:
        return _CUSTOM_PUBLIC_BASE_URL
    if request is not None:
        fwd_host = str(request.headers.get("x-forwarded-host") or request.headers.get("host") or "").strip()
        fwd_proto = str(request.headers.get("x-forwarded-proto") or request.url.scheme or "https").split(",")[0].strip()
        if fwd_host and "-gateway.onrender.com" not in fwd_host.lower():
            return f"{fwd_proto}://{fwd_host}".rstrip("/")
    return DEFAULT_CLEAN_BASE_URL


def _public_v1_url(request: Optional[Request] = None) -> str:
    base = _public_base_url(request).rstrip("/")
    return base if base.endswith("/v1") else f"{base}/v1"


def _is_maintenance_bypass(rank: str) -> bool:
    return rank in ("owner", "admin", "tester")


_TG_MENU_LABELS: Dict[str, Dict[str, str]] = {
    "ru": {
        "status": "◈ Профиль и лимиты",
        "login": "⚿ Код входа (ПК)",
        "mykey": "◎ Модели и ключи",
        "update": "↻ Обновления",
        "panel": "▤ Сайт и Админка",
        "support": "◇ Написать админу",
        "settings": "⚙ Настройки",
        "lang": "◈ Язык: RU",
    },
    "uk": {
        "status": "◈ Профіль і ліміти",
        "login": "⚿ Код входу (ПК)",
        "mykey": "◎ Моделі та ключі",
        "update": "↻ Оновлення",
        "panel": "▤ Сайт і Адмінка",
        "support": "◇ Написати адміну",
        "settings": "⚙ Налаштування",
        "lang": "◈ Мова: UK",
    },
    "en": {
        "status": "◈ Profile & Limits",
        "login": "⚿ Login Code (PC)",
        "mykey": "◎ Models & Keys",
        "update": "↻ Updates",
        "panel": "▤ Website & Admin",
        "support": "◇ Message Admin",
        "settings": "⚙ Settings",
        "lang": "◈ Language: EN",
    },
    "tr": {
        "status": "◈ Profil ve Limitler",
        "login": "⚿ Giriş Kodu (PC)",
        "mykey": "◎ Modeller ve Anahtarlar",
        "update": "↻ Güncellemeler",
        "panel": "▤ Site ve Admin",
        "support": "◇ Yöneticiye Yaz",
        "settings": "⚙ Ayarlar",
        "lang": "◈ Dil: TR",
    },
}

_TG_TEXTS: Dict[str, Dict[str, str]] = {
    "ru": {
        "maint": "🔧 Ведутся технические работы. Попробуйте чуть позже.",
        "lang_prompt": "<b>◈ Выберите язык / Оберіть мову / Language / Dil:</b>",
        "lang_done": "✓ Язык установлен: <b>Русский</b>",
        "menu_title": "<b>⚡ RenikAI — Главное меню</b>",
        "welcome_title": "<b>👋 Добро пожаловать в RenikAI!</b>",
        "profile_lbl": "Профиль",
        "models_avail": "Доступно моделей",
        "choose_btn": "Выберите действие кнопками ниже:",
        "your_rank": "Ваш ранг",
        "reg_code": "Ваш код регистрации",
        "enter_in_app": "Введите <b>@username (или ID) + код</b> в программе <b>RenikAI</b>:",
        "login_code_title": "<b>🔑 Код для входа в RenikAI:</b>",
        "login_hint": "<i>Введите этот 6-значный код в программе RenikAI.</i>",
        "login_err": "❌ Ошибка генерации кода",
        "admin_only": "✕ Раздел «Модели и ключи» доступен только Владельцу и Админам.",
        "keys_hdr": "<b>◎ Управление моделями и ключами</b>",
        "api_keys_lbl": "API-ключи",
        "no_keys": "  <i>Нет добавленных ключей.</i>",
        "models_lbl": "Модели",
        "no_models_auto": "  <i>Нет добавленных моделей (используется авто-выбор бесплатных).</i>",
        "edit_in_ui": "Добавить или изменить модели можно в админке:",
        "keys_err": "✕ Ошибка загрузки ключей/моделей",
        "profile_hdr": "<b>👤 Профиль RenikAI</b>",
        "account_lbl": "Аккаунт",
        "rank_lbl": "Ранг",
        "tokens_today": "Токенов сегодня",
        "unlimited": "Безлимит ♾️",
        "limit_today": "Лимит сегодня",
        "keys_word": "Ключи",
        "personal_word": "личных",
        "shared_word": "общих",
        "avail_models_hdr": "Доступные модели",
        "no_models_yet": "  <i>Модели ещё не добавлены.</i>",
        "and_more": "  <i>… и ещё {n}</i>",
        "profile_err": "❌ Ошибка загрузки профиля",
        "upd_latest_hdr": "<b>🔄 Последнее обновление RenikAI</b>",
        "upd_ver": "Версия",
        "upd_file": "Файл",
        "upd_desc": "Описание",
        "upd_notes_def": "Улучшения и исправления",
        "upd_dl": "Скачать",
        "upd_hdr": "<b>🔄 Обновления RenikAI</b>",
        "upd_site_txt": "Последний установщик и релизы:",
        "upd_site_short": "🌐 Сайт загрузок:",
        "panel_hdr": "<b>🌐 Сайт и Панель управления RenikAI</b>",
        "panel_site": "Публичный сайт",
        "panel_admin": "Web-админка (ключи и модели)",
        "panel_health": "Статус сервера",
        "sup_hdr": "<b>◇ Обращение к администратору</b>",
        "sup_body": "Напишите ваше сообщение следующим текстом — оно сразу попадёт в админ-панель.\nВаш Telegram ID: <code>{tg_id}</code>",
        "sup_sent": "✓ Ваше сообщение отправлено администратору RenikAI. Ожидайте ответа прямо здесь.",
        "quota_out": "✕ Дневной лимит токенов исчерпан.",
        "no_active_keys": "✕ Нет активных API-ключей. Добавьте ключ в админке /ui.",
        "model_fail": "✕ Модель не ответила",
        "admin_expired": "⏱️ Ссылка для входа устарела. Нажмите «Войти через @Renikaibot» ещё раз.",
        "admin_denied": "⛔ Доступ запрещён! Ваш ранг: <b>{rank}</b>. Нужен ранг Владелец или Админ.",
        "admin_ok": "✅ <b>Вход в RenikAI Control Center подтверждён!</b>\nПрофиль: <code>@{user}</code> ({rank})\n\nВозвращайтесь в браузер — панель откроется автоматически.",
    },
    "uk": {
        "maint": "🔧 Тривають технічні роботи. Спробуйте трохи пізніше.",
        "lang_prompt": "<b>◈ Оберіть мову / Выберите язык / Language / Dil:</b>",
        "lang_done": "✓ Мову встановлено: <b>Українська</b>",
        "menu_title": "<b>⚡ RenikAI — Головне меню</b>",
        "welcome_title": "<b>👋 Ласкаво просимо до RenikAI!</b>",
        "profile_lbl": "Профіль",
        "models_avail": "Доступно моделей",
        "choose_btn": "Оберіть дію кнопками нижче:",
        "your_rank": "Ваш ранг",
        "reg_code": "Ваш код реєстрації",
        "enter_in_app": "Введіть <b>@username (або ID) + код</b> у програмі <b>RenikAI</b>:",
        "login_code_title": "<b>🔑 Код для входу в RenikAI:</b>",
        "login_hint": "<i>Введіть цей 6-значний код у програмі RenikAI.</i>",
        "login_err": "❌ Помилка генерації коду",
        "admin_only": "✕ Розділ «Моделі та ключі» доступний лише Власнику й Адмінам.",
        "keys_hdr": "<b>◎ Керування моделями та ключами</b>",
        "api_keys_lbl": "API-ключі",
        "no_keys": "  <i>Немає доданих ключів.</i>",
        "models_lbl": "Моделі",
        "no_models_auto": "  <i>Немає доданих моделей (використовується автовибір безкоштовних).</i>",
        "edit_in_ui": "Додати або змінити моделі можна в адмінці:",
        "keys_err": "✕ Помилка завантаження ключів/моделей",
        "profile_hdr": "<b>👤 Профіль RenikAI</b>",
        "account_lbl": "Акаунт",
        "rank_lbl": "Ранг",
        "tokens_today": "Токенів сьогодні",
        "unlimited": "Безліміт ♾️",
        "limit_today": "Ліміт сьогодні",
        "keys_word": "Ключі",
        "personal_word": "особистих",
        "shared_word": "спільних",
        "avail_models_hdr": "Доступні моделі",
        "no_models_yet": "  <i>Моделі ще не додані.</i>",
        "and_more": "  <i>… і ще {n}</i>",
        "profile_err": "❌ Помилка завантаження профілю",
        "upd_latest_hdr": "<b>🔄 Останнє оновлення RenikAI</b>",
        "upd_ver": "Версія",
        "upd_file": "Файл",
        "upd_desc": "Опис",
        "upd_notes_def": "Покращення та виправлення",
        "upd_dl": "Завантажити",
        "upd_hdr": "<b>🔄 Оновлення RenikAI</b>",
        "upd_site_txt": "Останній інсталятор і релізи:",
        "upd_site_short": "🌐 Сайт завантажень:",
        "panel_hdr": "<b>🌐 Сайт і Панель керування RenikAI</b>",
        "panel_site": "Публічний сайт",
        "panel_admin": "Web-адмінка (ключі й моделі)",
        "panel_health": "Статус сервера",
        "sup_hdr": "<b>◇ Звернення до адміністратора</b>",
        "sup_body": "Напишіть ваше повідомлення наступним текстом — воно одразу потрапить до адмін-панелі.\nВаш Telegram ID: <code>{tg_id}</code>",
        "sup_sent": "✓ Ваше повідомлення надіслано адміністратору RenikAI. Очікуйте відповідь просто тут.",
        "quota_out": "✕ Денний ліміт токенів вичерпано.",
        "no_active_keys": "✕ Немає активних API-ключів. Додайте ключ в адмінці /ui.",
        "model_fail": "✕ Модель не відповіла",
        "admin_expired": "⏱️ Посилання для входу застаріло. Натисніть «Увійти через @Renikaibot» ще раз.",
        "admin_denied": "⛔ Доступ заборонено! Ваш ранг: <b>{rank}</b>. Потрібен ранг Власник або Адмін.",
        "admin_ok": "✅ <b>Вхід у RenikAI Control Center підтверджено!</b>\nПрофіль: <code>@{user}</code> ({rank})\n\nПовертайтеся до браузера — панель відкриється автоматично.",
    },
    "en": {
        "maint": "🔧 Maintenance is in progress. Please try again later.",
        "lang_prompt": "<b>◈ Choose language / Выберите язык / Оберіть мову / Dil:</b>",
        "lang_done": "✓ Language set to <b>English</b>",
        "menu_title": "<b>⚡ RenikAI — Main Menu</b>",
        "welcome_title": "<b>👋 Welcome to RenikAI!</b>",
        "profile_lbl": "Profile",
        "models_avail": "Available models",
        "choose_btn": "Choose an action below:",
        "your_rank": "Your rank",
        "reg_code": "Registration code",
        "enter_in_app": "Enter <b>@username (or ID) + code</b> in the <b>RenikAI</b> desktop app:",
        "login_code_title": "<b>🔑 RenikAI Login Code:</b>",
        "login_hint": "<i>Enter this 6-digit code in the RenikAI desktop app.</i>",
        "login_err": "❌ Failed to generate code",
        "admin_only": "✕ Models & Keys section is available only for Owner and Admins.",
        "keys_hdr": "<b>◎ Models & Keys Management</b>",
        "api_keys_lbl": "API Keys",
        "no_keys": "  <i>No keys added yet.</i>",
        "models_lbl": "Models",
        "no_models_auto": "  <i>No models added (auto-selecting free models).</i>",
        "edit_in_ui": "Add or manage models in the Web Admin UI:",
        "keys_err": "✕ Failed to load keys/models",
        "profile_hdr": "<b>👤 RenikAI Profile</b>",
        "account_lbl": "Account",
        "rank_lbl": "Rank",
        "tokens_today": "Tokens today",
        "unlimited": "Unlimited ♾️",
        "limit_today": "Daily limit",
        "keys_word": "Keys",
        "personal_word": "personal",
        "shared_word": "shared",
        "avail_models_hdr": "Available models",
        "no_models_yet": "  <i>No models added yet.</i>",
        "and_more": "  <i>… and {n} more</i>",
        "profile_err": "❌ Failed to load profile",
        "upd_latest_hdr": "<b>🔄 Latest RenikAI Update</b>",
        "upd_ver": "Version",
        "upd_file": "File",
        "upd_desc": "Notes",
        "upd_notes_def": "Improvements and bug fixes",
        "upd_dl": "Download",
        "upd_hdr": "<b>🔄 RenikAI Updates</b>",
        "upd_site_txt": "Latest installer and releases:",
        "upd_site_short": "🌐 Downloads:",
        "panel_hdr": "<b>🌐 RenikAI Website & Control Center</b>",
        "panel_site": "Public Website",
        "panel_admin": "Web Admin (Keys & Models)",
        "panel_health": "Server Health",
        "sup_hdr": "<b>◇ Message Administrator</b>",
        "sup_body": "Send your message next — it will go straight to the admin panel.\nYour Telegram ID: <code>{tg_id}</code>",
        "sup_sent": "✓ Your message has been sent to the RenikAI administrator. Wait for a reply here.",
        "quota_out": "✕ Daily token limit reached.",
        "no_active_keys": "✕ No active API keys. Add a key in Web Admin /ui.",
        "model_fail": "✕ Model failed to respond",
        "admin_expired": "⏱️ Login link expired. Click “Sign in via @Renikaibot” again.",
        "admin_denied": "⛔ Access denied! Your rank is <b>{rank}</b>. Owner or Admin is required.",
        "admin_ok": "✅ <b>Signed in to RenikAI Control Center!</b>\nProfile: <code>@{user}</code> ({rank})\n\nReturn to your browser — the panel will open automatically.",
    },
    "tr": {
        "maint": "🔧 Bakım çalışması devam ediyor. Lütfen daha sonra tekrar deneyin.",
        "lang_prompt": "<b>◈ Dil seçin / Выберите язык / Оберіть мову / Language:</b>",
        "lang_done": "✓ Dil ayarlandı: <b>Türkçe</b>",
        "menu_title": "<b>⚡ RenikAI — Ana Menü</b>",
        "welcome_title": "<b>👋 RenikAI'ye Hoş Geldiniz!</b>",
        "profile_lbl": "Profil",
        "models_avail": "Kullanılabilir modeller",
        "choose_btn": "Aşağıdaki butonlardan bir işlem seçin:",
        "your_rank": "Rütbeniz",
        "reg_code": "Kayıt kodunuz",
        "enter_in_app": "<b>RenikAI</b> programında <b>@kullanıcıadı (veya ID) + kodu</b> girin:",
        "login_code_title": "<b>🔑 RenikAI Giriş Kodu:</b>",
        "login_hint": "<i>Bu 6 haneli kodu RenikAI programına girin.</i>",
        "login_err": "❌ Kod oluşturulamadı",
        "admin_only": "✕ Modeller ve Anahtarlar bölümü sadece Sahip ve Yöneticiler içindir.",
        "keys_hdr": "<b>◎ Modeller ve Anahtarlar Yönetimi</b>",
        "api_keys_lbl": "API Anahtarları",
        "no_keys": "  <i>Henüz anahtar eklenmedi.</i>",
        "models_lbl": "Modeller",
        "no_models_auto": "  <i>Model eklenmedi (ücretsiz modeller otomatik seçiliyor).</i>",
        "edit_in_ui": "Modelleri Web Admin panelinden ekleyebilirsiniz:",
        "keys_err": "✕ Anahtarlar/modeller yüklenemedi",
        "profile_hdr": "<b>👤 RenikAI Profili</b>",
        "account_lbl": "Hesap",
        "rank_lbl": "Rütbe",
        "tokens_today": "Bugünkü token",
        "unlimited": "Sınırsız ♾️",
        "limit_today": "Günlük limit",
        "keys_word": "Anahtarlar",
        "personal_word": "kişisel",
        "shared_word": "ortak",
        "avail_models_hdr": "Kullanılabilir modeller",
        "no_models_yet": "  <i>Henüz model eklenmedi.</i>",
        "and_more": "  <i>… ve {n} daha</i>",
        "profile_err": "❌ Profil yüklenemedi",
        "upd_latest_hdr": "<b>🔄 Son RenikAI Güncellemesi</b>",
        "upd_ver": "Sürüm",
        "upd_file": "Dosya",
        "upd_desc": "Açıklama",
        "upd_notes_def": "İyileştirmeler ve hata düzeltmeleri",
        "upd_dl": "İndir",
        "upd_hdr": "<b>🔄 RenikAI Güncellemeleri</b>",
        "upd_site_txt": "Son kurulum dosyası ve sürümler:",
        "upd_site_short": "🌐 İndirme sitesi:",
        "panel_hdr": "<b>🌐 RenikAI Web Sitesi ve Yönetim Paneli</b>",
        "panel_site": "Web Sitesi",
        "panel_admin": "Web Admin (Anahtarlar & Modeller)",
        "panel_health": "Sunucu Durumu",
        "sup_hdr": "<b>◇ Yöneticiye Mesaj</b>",
        "sup_body": "Mesajınızı bir sonraki iletide yazın — doğrudan yönetim paneline iletilir.\nTelegram ID'niz: <code>{tg_id}</code>",
        "sup_sent": "✓ Mesajınız RenikAI yöneticisine iletildi. Yanıtı buradan bekleyin.",
        "quota_out": "✕ Günlük token limiti doldu.",
        "no_active_keys": "✕ Aktif API anahtarı yok. /ui yönetim panelinden anahtar ekleyin.",
        "model_fail": "✕ Model yanıt vermedi",
        "admin_expired": "⏱️ Giriş bağlantısının süresi doldu. Tekrar “@Renikaibot ile Giriş Yap” butonuna basın.",
        "admin_denied": "⛔ Erişim reddedildi! Rütbeniz: <b>{rank}</b>. Sahip veya Yönetici gerekir.",
        "admin_ok": "✅ <b>RenikAI Control Center girişi onaylandı!</b>\nProfil: <code>@{user}</code> ({rank})\n\nTarayıcıya dönün — panel otomatik açılacaktır.",
    },
}


def _tg_t(lang: str, key: str, **fmt: Any) -> str:
    lc = lang if lang in _TG_TEXTS else "ru"
    tpl = _TG_TEXTS[lc].get(key) or _TG_TEXTS["ru"].get(key, key)
    return tpl.format(**fmt) if fmt else tpl


def _tg_menu_markup(rank: str = "user", lang: str = "ru") -> Dict[str, Any]:
    lc = lang if lang in _TG_MENU_LABELS else "ru"
    lbl = _TG_MENU_LABELS[lc]
    rows: List[List[Dict[str, str]]] = [
        [
            {"text": lbl["status"], "callback_data": "act:status"},
            {"text": lbl["login"], "callback_data": "act:login"},
        ],
    ]
    if rank in ("owner", "admin"):
        rows.append([
            {"text": lbl["mykey"], "callback_data": "act:mykey"},
            {"text": lbl["update"], "callback_data": "act:update"},
        ])
        rows.append([
            {"text": lbl["panel"], "callback_data": "act:panel"},
            {"text": lbl["support"], "callback_data": "act:support"},
        ])
    else:
        rows.append([
            {"text": lbl["update"], "callback_data": "act:update"},
            {"text": lbl["support"], "callback_data": "act:support"},
        ])
    rows.append([
        {"text": lbl["settings"], "callback_data": "act:settings"},
        {"text": lbl["lang"], "callback_data": "act:lang"},
    ])
    return {"inline_keyboard": rows}


def _tg_text_to_action(text: str) -> Optional[str]:
    low = str(text or "").strip().lower()
    if not low:
        return None
    if any(k in low for k in ("профіль", "профиль", "profile", "profil", "статус", "лимит", "ліміт", "limit")):
        return "status"
    if any(k in low for k in ("код", "вход", "вхід", "войти", "увійти", "login", "giriş", "kodu")):
        return "login"
    if any(k in low for k in ("модел", "ключ", "провайдер", "mykey", "model", "anahtar", "key")):
        return "mykey"
    if any(k in low for k in ("обнов", "онов", "update", "верси", "güncelleme")):
        return "update"
    if any(k in low for k in ("сайт", "админ", "адмін", "панел", "panel", "website", "site")):
        return "panel"
    if any(k in low for k in ("поддерж", "підтрим", "помощ", "допомог", "support", "message admin", "yönetici", "адміну", "админу")):
        return "support"
    if low in ("язык", "мова", "language", "dil", "lang"):
        return "lang"
    if any(k in low for k in ("настрой", "налаштув", "setting", "ayar")):
        return "settings"
    if low in ("меню", "menu", "старт", "start", "главная", "головна", "ana menü"):
        return "start"
    return None


_TG_USER_SETTINGS: Dict[int, Dict[str, Any]] = {}
_TG_BUSINESS_CONNECTIONS: Dict[str, int] = {}
_STYLE_ORDER = ("balanced", "concise", "detailed", "coder")
_STYLE_LABELS = {
    "ru": {"balanced": "Баланс", "concise": "Коротко", "detailed": "Подробно", "coder": "Кодер"},
    "uk": {"balanced": "Баланс", "concise": "Коротко", "detailed": "Детально", "coder": "Кодер"},
    "en": {"balanced": "Balanced", "concise": "Concise", "detailed": "Detailed", "coder": "Coder"},
    "tr": {"balanced": "Dengeli", "concise": "Kısa", "detailed": "Detaylı", "coder": "Kodlayıcı"},
}
_STYLE_PROMPTS = {
    "balanced": "",
    "concise": "Answer concisely and directly in 2-4 sentences.",
    "detailed": "Provide a thorough, structured, and detailed explanation.",
    "coder": "Focus on clean, production-ready code and technical accuracy.",
}


def _get_tg_settings(tg_id: int) -> Dict[str, Any]:
    return _TG_USER_SETTINGS.setdefault(int(tg_id), {"model": "", "style": "balanced", "biz_auto": True})


def _tg_is_biz_connected(tg_id: int) -> bool:
    uid = int(tg_id)
    return any(owner_id == uid for owner_id in _TG_BUSINESS_CONNECTIONS.values())


async def _tg_check_bot_business_mode(cli: httpx.AsyncClient) -> Tuple[bool, str]:
    """Query Telegram getMe to verify if Business Mode is enabled in @BotFather."""
    if not TELEGRAM_BOT_TOKEN:
        return False, ""
    try:
        r = await cli.get(f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/getMe", timeout=8.0)
        if r.status_code == 200:
            res = (r.json() or {}).get("result") or {}
            return bool(res.get("can_connect_to_business", False)), str(res.get("username") or "Renikaibot")
    except Exception:
        pass
    return False, "Renikaibot"


def _tg_settings_text(tg_id: int, lang: str, models: List[Dict[str, Any]]) -> str:
    cfg = _get_tg_settings(tg_id)
    st_map = _STYLE_LABELS.get(lang, _STYLE_LABELS["ru"])
    st_lbl = st_map.get(cfg.get("style", "balanced"), "Balanced")
    is_conn = _tg_is_biz_connected(tg_id)
    if is_conn:
        biz_lbl = ("🟢 Подключено · " + ("Вкл" if cfg.get("biz_auto", True) else "Пауза"))
    else:
        biz_lbl = "⚪ Не подключено"
    cur_m = cfg.get("model") or ("Авто" if lang in ("ru", "uk") else "Auto")
    hdr = {"ru": "⚙ <b>Настройки RenikAI</b>", "uk": "⚙ <b>Налаштування RenikAI</b>", "en": "⚙ <b>RenikAI Settings</b>", "tr": "⚙ <b>RenikAI Ayarları</b>"}.get(lang, "⚙ <b>Настройки RenikAI</b>")
    return (
        f"{hdr}\n"
        f"━━━━━━━━━━━━━━━━━━━━\n"
        f"• <b>Модель:</b> <code>{cur_m}</code>\n"
        f"• <b>Стиль ответов:</b> {st_lbl}\n"
        f"• <b>Автоматизация чатов (Business):</b> {biz_lbl}\n"
        f"• <b>Доступно моделей:</b> {len(models)}\n\n"
        "Нажмите кнопку ниже для изменения:"
    )


def _tg_settings_markup(tg_id: int, lang: str, models: List[Dict[str, Any]]) -> Dict[str, Any]:
    cfg = _get_tg_settings(tg_id)
    st_map = _STYLE_LABELS.get(lang, _STYLE_LABELS["ru"])
    st_lbl = st_map.get(cfg.get("style", "balanced"), "Balanced")
    biz_on = cfg.get("biz_auto", True)
    biz_btn_txt = (
        f"🤖 Business: {'ON' if biz_on else 'OFF'}"
        if _tg_is_biz_connected(tg_id)
        else "🤖 Business: Подключить / Проверить"
    )
    rows: List[List[Dict[str, str]]] = [
        [
            {"text": biz_btn_txt, "callback_data": "setcfg:biz"},
            {"text": f"🎭 Стиль: {st_lbl}", "callback_data": "setcfg:style"},
        ],
        [
            {"text": "◈ Язык / Language", "callback_data": "act:lang"},
            {"text": "⚡ Модель: Авто", "callback_data": "setcfg:model_auto"},
        ],
    ]
    for idx, m in enumerate(models[:4]):
        mark = "✓ " if cfg.get("model") == m["id"] else ""
        rows.append([{"text": f"{mark}{m['name']} ({m['id']})", "callback_data": f"setcfg:model:{idx}"}])
    rows.append([{"text": "← Назад в меню", "callback_data": "act:start"}])
    return {"inline_keyboard": rows}


async def _tg_send(
    cli: httpx.AsyncClient,
    chat_id: int,
    text: str,
    reply_markup: Optional[Dict[str, Any]] = None,
    business_connection_id: Optional[str] = None,
) -> bool:
    if not TELEGRAM_BOT_TOKEN:
        return False
    payload: Dict[str, Any] = {"chat_id": chat_id, "text": text, "parse_mode": "HTML"}
    if reply_markup:
        payload["reply_markup"] = reply_markup
    if business_connection_id:
        payload["business_connection_id"] = business_connection_id
    try:
        r = await cli.post(
            f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage",
            json=payload,
        )
        return r.status_code < 400
    except Exception:
        return False


def _tg_safe_caption(text: str, limit: int = 980) -> str:
    raw = str(text or "")
    if len(raw) <= limit:
        return raw
    kept: List[str] = []
    cur = 0
    for line in raw.splitlines():
        add = len(line) + (1 if kept else 0)
        if cur + add > limit:
            break
        kept.append(line)
        cur += add
    return "\n".join(kept) if kept else raw[:limit].rsplit("<", 1)[0]


async def _tg_send_photo(
    cli: httpx.AsyncClient,
    chat_id: int,
    rank: str,
    caption: str,
    reply_markup: Optional[Dict[str, Any]] = None,
) -> bool:
    if not TELEGRAM_BOT_TOKEN:
        return False
    import json as _json
    rk = rank if rank in ("owner", "admin", "tester", "premium", "user") else "user"
    img_path = Path(__file__).resolve().with_name("assets") / "ranks" / f"{rk}.jpg"
    if not img_path.is_file():
        return False
    safe_cap = _tg_safe_caption(caption, 980)
    data: Dict[str, Any] = {"chat_id": str(chat_id), "caption": safe_cap, "parse_mode": "HTML"}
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
    lang_hint: str = "",
) -> None:
    rank = await _get_tg_rank(int(tg_id))
    lang = _get_tg_lang(int(tg_id), lang_hint)
    menu = _tg_menu_markup(rank, lang)
    if MAINTENANCE_STATE.get("enabled") and not _is_maintenance_bypass(rank):
        await _tg_send(cli, chat_id, str(MAINTENANCE_STATE.get("message") or _tg_t(lang, "maint")))
        return

    if action == "settings":
        models = await db.resolve_models_for_user(int(tg_id), user_rank=rank)
        await _tg_send(
            cli,
            chat_id,
            _tg_settings_text(int(tg_id), lang, models),
            reply_markup=_tg_settings_markup(int(tg_id), lang, models),
        )
        return

    if action == "lang":
        await _tg_send(
            cli,
            chat_id,
            _tg_t(lang, "lang_prompt"),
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
            models = await db.resolve_models_for_user(int(tg_id), user_rank=rank)
            rk_title = _tg_rank_title(rank, lang)
            if not is_new:
                caption = (
                    f"{_tg_t(lang, 'menu_title')}\n\n"
                    f"{_tg_t(lang, 'profile_lbl')}: <code>@{username or first_name or tg_id}</code> · {rk_title}\n"
                    f"Telegram ID: <code>{tg_id}</code>\n"
                    f"{_tg_t(lang, 'models_avail')}: <b>{len(models)}</b>\n\n"
                    f"{_tg_t(lang, 'choose_btn')}"
                )
            else:
                code = await db.create_tg_auth_code(int(tg_id), username, first_name)
                caption = (
                    f"{_tg_t(lang, 'welcome_title')}\n\n"
                    f"{_tg_t(lang, 'your_rank')}: <b>{rk_title}</b>\n"
                    f"{_tg_t(lang, 'reg_code')}: <code>{code}</code>\n"
                    f"Telegram ID: <code>{tg_id}</code>\n\n"
                    f"{_tg_t(lang, 'enter_in_app')}"
                )
            sent_photo = await _tg_send_photo(cli, chat_id, rank, caption, reply_markup=menu)
            if not sent_photo:
                await _tg_send(cli, chat_id, caption, reply_markup=menu)
        except Exception as exc:
            await _tg_send(cli, chat_id, f"❌ {exc}", reply_markup=menu)

    elif action in ("login", "register", "code"):
        try:
            code = await db.create_tg_auth_code(int(tg_id), username, first_name)
            await _tg_send(
                cli,
                chat_id,
                f"{_tg_t(lang, 'login_code_title')} <code>{code}</code>\n"
                f"Telegram ID: <code>{tg_id}</code>\n\n"
                f"{_tg_t(lang, 'login_hint')}",
                reply_markup=menu,
            )
        except Exception as exc:
            await _tg_send(cli, chat_id, f"{_tg_t(lang, 'login_err')}: {exc}", reply_markup=menu)

    elif action in ("mykey", "provider"):
        if rank not in ("owner", "admin"):
            await _tg_send(cli, chat_id, _tg_t(lang, "admin_only"), reply_markup=menu)
            return
        try:
            all_keys = await db.list_provider_keys()
            all_models = await db.list_models()
            on_txt = {"ru": "Вкл", "uk": "Увімк", "en": "On", "tr": "Açık"}.get(lang, "On")
            off_txt = {"ru": "Пауза", "uk": "Пауза", "en": "Paused", "tr": "Duraklatıldı"}.get(lang, "Paused")
            keys_txt = "\n".join(
                f"  • <b>{k['provider']}</b> ({k.get('label') or '-'}) — <code>{k['api_key_masked']}</code> "
                f"[{on_txt if k.get('is_active') else off_txt}]"
                for k in all_keys[:10]
            ) or _tg_t(lang, "no_keys")
            models_txt = "\n".join(
                f"  • <b>{m['display_name']}</b> — <code>{m['model_id']}</code> ({m['provider']})"
                for m in all_models[:12]
            ) or _tg_t(lang, "no_models_auto")
            await _tg_send(
                cli,
                chat_id,
                f"{_tg_t(lang, 'keys_hdr')}\n"
                f"━━━━━━━━━━━━━━━━━━━━\n"
                f"<b>{_tg_t(lang, 'api_keys_lbl')} ({len(all_keys)}):</b>\n{keys_txt}\n\n"
                f"<b>{_tg_t(lang, 'models_lbl')} ({len(all_models)}):</b>\n{models_txt}\n\n"
                f"{_tg_t(lang, 'edit_in_ui')}\n{_public_base_url()}/ui",
                reply_markup=menu,
            )
        except Exception as exc:
            await _tg_send(cli, chat_id, f"{_tg_t(lang, 'keys_err')}: {exc}", reply_markup=menu)

    elif action in ("status", "profile"):
        try:
            existing = await db.get_user_by_telegram_id(int(tg_id))
            models = await db.resolve_models_for_user(int(tg_id), user_rank=rank)
            keys = await db.resolve_provider_keys_for_user(int(tg_id), user_rank=rank)
            personal_keys = sum(1 for k in keys if k.assigned_telegram_id == int(tg_id))
            shared_keys = sum(1 for k in keys if k.assigned_telegram_id is None)
            used = int((existing or {}).get("tokens_used_day") or 0)
            limit = int((existing or {}).get("daily_tokens") or 0)
            rk_title = _tg_rank_title(rank, lang)
            if limit <= 0:
                quota_line = f"{_tg_t(lang, 'tokens_today')}: <b>{used:,} / {_tg_t(lang, 'unlimited')}</b>"
            else:
                pct = min(100, int((used / max(1, limit)) * 100))
                filled = pct // 10
                bar = "█" * filled + "░" * (10 - filled)
                quota_line = f"{_tg_t(lang, 'limit_today')}: <b>{used:,} / {limit:,}</b> ({pct}%)\n<code>[{bar}]</code>"
            shown_models = models[:6]
            models_preview = "\n".join(
                f"  • <b>{m['name']}</b> — <code>{m['id']}</code>" for m in shown_models
            ) or _tg_t(lang, "no_models_yet")
            if len(models) > len(shown_models):
                models_preview += "\n" + _tg_t(lang, "and_more", n=len(models) - len(shown_models))
            caption = (
                f"{_tg_t(lang, 'profile_hdr')}\n"
                f"━━━━━━━━━━━━━━━━━━━━\n"
                f"• {_tg_t(lang, 'account_lbl')}: <code>@{username or first_name or tg_id}</code>\n"
                f"• Telegram ID: <code>{tg_id}</code>\n"
                f"• {_tg_t(lang, 'rank_lbl')}: <b>{rk_title}</b>\n"
                f"• {quota_line}\n"
                f"• {_tg_t(lang, 'keys_word')}: <b>{personal_keys}</b> {_tg_t(lang, 'personal_word')} · <b>{shared_keys}</b> {_tg_t(lang, 'shared_word')}\n\n"
                f"<b>🤖 {_tg_t(lang, 'avail_models_hdr')} ({len(models)}):</b>\n{models_preview}"
            )
            sent_photo = await _tg_send_photo(cli, chat_id, rank, caption, reply_markup=menu)
            if not sent_photo:
                await _tg_send(cli, chat_id, caption, reply_markup=menu)
        except Exception as exc:
            await _tg_send(cli, chat_id, f"{_tg_t(lang, 'profile_err')}: {exc}", reply_markup=menu)

    elif action == "update":
        try:
            rel = await db.latest_release()
            pub = _public_base_url()
            if rel:
                await _tg_send(
                    cli,
                    chat_id,
                    f"{_tg_t(lang, 'upd_latest_hdr')}\n\n"
                    f"{_tg_t(lang, 'upd_ver')}: <code>v{rel['version']}</code>\n"
                    f"{_tg_t(lang, 'upd_file')}: <code>{rel['filename']}</code>\n"
                    f"{_tg_t(lang, 'upd_desc')}: {rel.get('notes') or _tg_t(lang, 'upd_notes_def')}\n\n"
                    f"{_tg_t(lang, 'upd_dl')}: {pub}",
                    reply_markup=menu,
                )
            else:
                await _tg_send(
                    cli,
                    chat_id,
                    f"{_tg_t(lang, 'upd_hdr')}\n\n"
                    f"{_tg_t(lang, 'upd_site_txt')}\n"
                    f"🌐 {pub}",
                    reply_markup=menu,
                )
        except Exception:
            await _tg_send(cli, chat_id, f"{_tg_t(lang, 'upd_site_short')} {_public_base_url()}", reply_markup=menu)

    elif action == "panel":
        pub = _public_base_url()
        await _tg_send(
            cli,
            chat_id,
            f"{_tg_t(lang, 'panel_hdr')}\n\n"
            f"• {_tg_t(lang, 'panel_site')}: {pub}\n"
            f"• {_tg_t(lang, 'panel_admin')}: {pub}/ui\n"
            f"• API Base URL: {_public_v1_url()}\n"
            f"• {_tg_t(lang, 'panel_health')}: {pub}/health",
            reply_markup=menu,
        )

    elif action == "support":
        _TG_SUPPORT_WAIT.add(int(tg_id))
        await _tg_send(
            cli,
            chat_id,
            f"{_tg_t(lang, 'sup_hdr')}\n\n{_tg_t(lang, 'sup_body', tg_id=tg_id)}",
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
                f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/deleteWebhook",
                json={"drop_pending_updates": False},
            )
            await cli.post(
                f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/setMyCommands",
                json={
                    "commands": [
                        {"command": "start", "description": "Главное меню / Головне меню RenikAI"},
                        {"command": "login", "description": "Код входа / Код входу (ПК)"},
                        {"command": "mykey", "description": "Модели и ключи / Моделі та ключі"},
                        {"command": "status", "description": "Профиль и лимиты / Профіль і ліміти"},
                        {"command": "update", "description": "Обновления / Оновлення"},
                        {"command": "panel", "description": "Сайт и админка / Сайт і адмінка"},
                        {"command": "lang", "description": "Язык / Мова / Language / Dil"},
                        {"command": "support", "description": "Поддержка и ID / Підтримка"},
                    ]
                },
            )
        except Exception:
            pass

        _allowed = json.dumps(["message", "callback_query", "business_connection", "business_message", "edited_business_message"])
        while True:
            try:
                r = await cli.get(
                    f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/getUpdates",
                    params={"offset": offset, "timeout": 25, "allowed_updates": _allowed},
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
                            chosen_l = _save_tg_lang(int(tg_id), cb_data.split(":", 1)[1])
                            rk_cb = await _get_tg_rank(int(tg_id))
                            menu_cb = _tg_menu_markup(rk_cb, chosen_l)
                            uname = str(user.get("username") or "").lstrip("@")
                            fname = str(user.get("first_name") or "")
                            rk_title = _tg_rank_title(rk_cb, chosen_l)
                            caption = (
                                f"{_tg_t(chosen_l, 'lang_done')}\n\n"
                                f"{_tg_t(chosen_l, 'menu_title')}\n"
                                f"{_tg_t(chosen_l, 'profile_lbl')}: <code>@{uname or fname or tg_id}</code> · {rk_title}\n"
                                f"{_tg_t(chosen_l, 'choose_btn')}"
                            )
                            if not await _tg_send_photo(cli, int(chat_id), rk_cb, caption, reply_markup=menu_cb):
                                await _tg_send(cli, int(chat_id), caption, reply_markup=menu_cb)
                            continue
                        if chat_id and tg_id and cb_data.startswith("setcfg:"):
                            rk_cfg = await _get_tg_rank(int(tg_id))
                            lang_cfg = _get_tg_lang(int(tg_id), str(user.get("language_code") or ""))
                            cfg = _get_tg_settings(int(tg_id))
                            models_cfg = await db.resolve_models_for_user(int(tg_id), user_rank=rk_cfg)
                            sub = cb_data.split(":", 1)[1]
                            if sub == "biz":
                                can_biz, bot_uname = await _tg_check_bot_business_mode(cli)
                                if not can_biz:
                                    await _tg_send(
                                        cli,
                                        int(chat_id),
                                        "⚠️ <b>Telegram отклоняет подключение Business!</b>\n\n"
                                        f"У бота <code>@{bot_uname}</code> в <b>@BotFather</b> ещё выключен режим <b>Business Mode</b>.\n\n"
                                        "<b>Как включить (10 секунд):</b>\n"
                                        "1. Откройте @BotFather → <code>/mybots</code>\n"
                                        f"2. Выберите <code>@{bot_uname}</code> → <b>Bot Settings</b>\n"
                                        "3. Нажмите <b>Business Mode</b> → <b>Turn on</b>\n\n"
                                        "После этого нажмите «Проверить ещё раз».",
                                        reply_markup={
                                            "inline_keyboard": [
                                                [{"text": "🔧 Открыть @BotFather", "url": "https://t.me/BotFather"}],
                                                [{"text": "🔄 Проверить ещё раз", "callback_data": "setcfg:biz"}],
                                                [{"text": "← Назад в настройки", "callback_data": "act:settings"}],
                                            ]
                                        },
                                    )
                                    continue
                                if not _tg_is_biz_connected(int(tg_id)):
                                    await _tg_send(
                                        cli,
                                        int(chat_id),
                                        "🔗 <b>Бот готов, но ваш аккаунт ещё не привязан!</b>\n\n"
                                        "1. Откройте в Telegram: <b>Настройки → Telegram Business → Чат-боты (Автоматизация чатов)</b>\n"
                                        f"2. Введите <code>@{bot_uname}</code> и нажмите <b>Добавить</b>\n\n"
                                        "После добавления бот пришлёт уведомление и начнёт отвечать в личных чатах.",
                                        reply_markup={
                                            "inline_keyboard": [
                                                [{"text": "🤖 Открыть @Renikaibot", "url": f"https://t.me/{bot_uname}"}],
                                                [{"text": "🔄 Проверить подключение", "callback_data": "setcfg:biz"}],
                                                [{"text": "← Назад в настройки", "callback_data": "act:settings"}],
                                            ]
                                        },
                                    )
                                    continue
                                cfg["biz_auto"] = not bool(cfg.get("biz_auto", True))
                            elif sub == "style":
                                cur_st = cfg.get("style", "balanced")
                                nxt = (_STYLE_ORDER.index(cur_st) + 1) % len(_STYLE_ORDER) if cur_st in _STYLE_ORDER else 0
                                cfg["style"] = _STYLE_ORDER[nxt]
                            elif sub == "model_auto":
                                cfg["model"] = ""
                            elif sub.startswith("model:"):
                                try:
                                    idx = int(sub.split(":", 1)[1])
                                    if 0 <= idx < len(models_cfg):
                                        cfg["model"] = models_cfg[idx]["id"]
                                except Exception:
                                    pass
                            await _tg_send(
                                cli,
                                int(chat_id),
                                _tg_settings_text(int(tg_id), lang_cfg, models_cfg),
                                reply_markup=_tg_settings_markup(int(tg_id), lang_cfg, models_cfg),
                            )
                            continue
                        if chat_id and tg_id and cb_data.startswith("act:"):
                            await _tg_handle_action(
                                cli,
                                int(chat_id),
                                int(tg_id),
                                str(user.get("username") or "").lstrip("@"),
                                str(user.get("first_name") or ""),
                                cb_data.split(":", 1)[1],
                                lang_hint=str(user.get("language_code") or ""),
                            )
                        continue

                    bc = upd.get("business_connection")
                    if bc:
                        bc_id = str(bc.get("id") or "")
                        bc_uid = (bc.get("user") or {}).get("id")
                        if bc_id and bc_uid:
                            if bc.get("is_enabled", True):
                                _TG_BUSINESS_CONNECTIONS[bc_id] = int(bc_uid)
                                bc_lang = _get_tg_lang(int(bc_uid))
                                await _tg_send(
                                    cli,
                                    int(bc.get("user_chat_id") or bc_uid),
                                    "✅ <b>Автоматизация чатов (Telegram Business) подключена!</b>\nБот будет отвечать от вашего имени. Управлять можно в <b>⚙ Настройки</b>.",
                                )
                            else:
                                _TG_BUSINESS_CONNECTIONS.pop(bc_id, None)
                        continue

                    bmsg = upd.get("business_message")
                    if bmsg:
                        bc_id = str(bmsg.get("business_connection_id") or "")
                        b_text = str(bmsg.get("text") or "").strip()
                        b_chat_id = (bmsg.get("chat") or {}).get("id")
                        b_from_id = (bmsg.get("from") or {}).get("id")
                        owner_uid = _TG_BUSINESS_CONNECTIONS.get(bc_id)
                        if bc_id and b_text and b_chat_id and owner_uid and b_from_id != owner_uid:
                            cfg = _get_tg_settings(owner_uid)
                            if cfg.get("biz_auto", True):
                                rk_b = await _get_tg_rank(owner_uid)
                                models_b = await db.resolve_models_for_user(owner_uid, user_rank=rk_b)
                                m_cands = ([cfg["model"]] if cfg.get("model") else []) + [m["id"] for m in models_b if m["id"] != cfg.get("model")]
                                for fm in ("openrouter/free", "deepseek/deepseek-chat-v3-0324:free"):
                                    if fm not in m_cands:
                                        m_cands.append(fm)
                                st_extra = _STYLE_PROMPTS.get(cfg.get("style", "balanced"), "")
                                sys_p = f"{RENIK_IDENTITY_SYSTEM_PROMPT}\n{st_extra}".strip()
                                b_reply = ""
                                for cm in m_cands[:3]:
                                    r_cands = await db.resolve_route_candidates(
                                        requested_model=cm,
                                        telegram_id=owner_uid,
                                        user_rank=rk_b,
                                        fallback_base=UPSTREAM_BASE,
                                        env_keys=master_pool.get_candidate_keys(),
                                        master_pool=master_pool,
                                    )
                                    for rc in r_cands:
                                        try:
                                            resp = await cli.post(
                                                f"{rc.base_url}/chat/completions",
                                                headers={"Authorization": f"Bearer {rc.api_key}", "Content-Type": "application/json", "HTTP-Referer": _public_base_url(), "X-Title": "RenikAI"},
                                                json={"model": rc.upstream_model, "messages": [{"role": "system", "content": sys_p}, {"role": "user", "content": b_text}]},
                                                timeout=45.0,
                                            )
                                            if resp.status_code < 400:
                                                b_reply = str(((resp.json().get("choices") or [{}])[0].get("message") or {}).get("content") or "").strip()
                                                if b_reply:
                                                    break
                                        except Exception:
                                            pass
                                    if b_reply:
                                        break
                                if b_reply:
                                    await _tg_send(cli, int(b_chat_id), b_reply[:4000], business_connection_id=bc_id)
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
                    user_lang_hint = str(user.get("language_code") or "")
                    lang = _get_tg_lang(int(tg_id), user_lang_hint)
                    if not text.startswith("/"):
                        mapped_act = _tg_text_to_action(text)
                        if mapped_act:
                            await _tg_handle_action(cli, int(chat_id), int(tg_id), username, first_name, mapped_act, lang_hint=user_lang_hint)
                            continue
                        if int(tg_id) in _TG_SUPPORT_WAIT:
                            _TG_SUPPORT_WAIT.discard(int(tg_id))
                            _record_chat_msg(int(tg_id), username or first_name, text, direction="in")
                            rk_sup = await _get_tg_rank(int(tg_id))
                            await _tg_send(
                                cli,
                                int(chat_id),
                                _tg_t(lang, "sup_sent"),
                                reply_markup=_tg_menu_markup(rk_sup, lang),
                            )
                            continue

                        # Route normal text directly to AI model
                        rk = await _get_tg_rank(int(tg_id))
                        menu_cur = _tg_menu_markup(rk, lang)
                        if MAINTENANCE_STATE.get("enabled") and not _is_maintenance_bypass(rk):
                            await _tg_send(cli, int(chat_id), str(MAINTENANCE_STATE.get("message") or _tg_t(lang, "maint")))
                            continue
                        default_rk = "owner" if int(tg_id) in OWNER_TELEGRAM_IDS else "user"
                        user_row = await db.ensure_tg_user_registered(int(tg_id), username, first_name, default_rank=default_rk)
                        d_lim = int(user_row.get("daily_tokens") or 0)
                        d_used = int(user_row.get("tokens_used_day") or 0)
                        if d_lim > 0 and d_used >= d_lim:
                            await _tg_send(cli, int(chat_id), _tg_t(lang, "quota_out"), reply_markup=menu_cur)
                            continue
                        candidates = await _resolve_upstream_candidates(int(tg_id))
                        if not candidates:
                            await _tg_send(cli, int(chat_id), _tg_t(lang, "no_active_keys"), reply_markup=menu_cur)
                            continue
                        models = await db.resolve_models_for_user(int(tg_id), user_rank=rk)
                        cfg_u = _get_tg_settings(int(tg_id))
                        model_candidates = ([cfg_u["model"]] if cfg_u.get("model") else []) + [m["id"] for m in models if m["id"] != cfg_u.get("model")]
                        for free_m in ("openrouter/free", "deepseek/deepseek-chat-v3-0324:free", "meta-llama/llama-3.3-70b-instruct:free"):
                            if free_m not in model_candidates:
                                model_candidates.append(free_m)
                        st_extra = _STYLE_PROMPTS.get(cfg_u.get("style", "balanced"), "")
                        sys_prompt_u = f"{RENIK_IDENTITY_SYSTEM_PROMPT}\n{st_extra}".strip()
                        reply_text = ""
                        last_err = ""
                        for chosen_model in model_candidates[:4]:
                            route_cands = await db.resolve_route_candidates(
                                requested_model=chosen_model,
                                telegram_id=int(tg_id),
                                user_rank=rk,
                                fallback_base=UPSTREAM_BASE,
                                env_keys=master_pool.get_candidate_keys(),
                                master_pool=master_pool,
                            )
                            for rc in route_cands:
                                req_headers = {
                                    "Authorization": f"Bearer {rc.api_key}",
                                    "Content-Type": "application/json",
                                    "HTTP-Referer": _public_base_url(),
                                    "X-Title": "RenikAI",
                                }
                                try:
                                    resp = await cli.post(
                                        f"{rc.base_url}/chat/completions",
                                        headers=req_headers,
                                        json={
                                            "model": rc.upstream_model,
                                            "messages": [
                                                {"role": "system", "content": sys_prompt_u},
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
                            await _tg_send(cli, int(chat_id), f"{_tg_t(lang, 'model_fail')} ({last_err or 'gateway'}).", reply_markup=menu_cur)
                        continue
                    parts = text.split(maxsplit=1)
                    cmd = parts[0].lower().split("@")[0].lstrip("/")
                    arg = parts[1].strip() if len(parts) > 1 else ""
                    if cmd == "start" and arg.startswith("admin_"):
                        sid = arg[len("admin_"):].strip()
                        sess = ADMIN_TG_SESSIONS.get(sid)
                        if not sess or sess.get("expires_at", 0) < time.time():
                            await _tg_send(cli, int(chat_id), _tg_t(lang, "admin_expired"))
                            continue
                        rk = await _get_tg_rank(int(tg_id))
                        rk_label = _tg_rank_title(rk, lang)
                        if rk not in ("owner", "admin"):
                            sess["status"] = "denied"
                            await _tg_send(cli, int(chat_id), _tg_t(lang, "admin_denied", rank=rk_label))
                            continue
                        sess["status"] = "approved"
                        sess["telegram_id"] = int(tg_id)
                        sess["username"] = username
                        sess["rank_title"] = rk_label
                        await _tg_send(
                            cli,
                            int(chat_id),
                            _tg_t(lang, "admin_ok", user=username or tg_id, rank=rk_label),
                            reply_markup=_tg_menu_markup(rk, lang),
                        )
                        continue
                    if cmd == "start" and arg == "login":
                        cmd = "login"
                    await _tg_handle_action(cli, int(chat_id), int(tg_id), username, first_name, cmd, lang_hint=user_lang_hint)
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
        "provider": "RenikAI",
        "access_token": raw_token,
        "telegram_id": tg_id,
        "username": username,
        "first_name": first_name,
        "rank": rank,
        "rank_title": RANKS_CONFIG.get(rank, RANKS_CONFIG["user"])["title"],
        "daily_tokens": rec.daily_tokens,
        "tokens_used_day": rec.tokens_used_day,
        "rpm_limit": rec.rpm_limit,
        "models": models,
    }


@app.get("/auth/status")
async def auth_status(key_rec: VirtualKeyRecord = Depends(require_virtual_key)):
    """Return live account limits, synced models, and safe upstream key metadata for the RenikAI provider."""
    _check_key_maintenance(key_rec)
    user_rank = await _key_effective_rank(key_rec)
    rk_spec = RANKS_CONFIG.get(user_rank, RANKS_CONFIG["user"])
    models = await db.resolve_models_for_user(key_rec.telegram_id, user_rank=user_rank) if db.configured else []
    pkeys = await db.resolve_provider_keys_for_user(key_rec.telegram_id, user_rank=user_rank) if db.configured else []
    safe_keys = [
        {
            "provider": k.provider,
            "label": k.label or k.provider,
            "is_active": bool(k.is_active),
            "personal": bool(k.assigned_telegram_id == key_rec.telegram_id),
        }
        for k in pkeys
    ]
    used = int(key_rec.tokens_used_day or 0)
    daily_lim = int(key_rec.daily_tokens or 0)
    remaining = None if daily_lim <= 0 else max(0, daily_lim - used)
    uname = ""
    if key_rec.telegram_id is not None and db.configured:
        row = await db.get_user_by_telegram_id(int(key_rec.telegram_id))
        if row:
            uname = str(row.get("label") or "").lstrip("@")
    return {
        "ok": True,
        "provider": "RenikAI",
        "telegram_id": key_rec.telegram_id,
        "username": uname,
        "rank": user_rank,
        "rank_title": rk_spec["title"],
        "daily_tokens": daily_lim,
        "tokens_used_day": used,
        "remaining": remaining,
        "rpm_limit": int(key_rec.rpm_limit or rk_spec["rpm_limit"]),
        "tpm_limit": int(key_rec.tpm_limit or rk_spec["tpm_limit"]),
        "api_keys_available": len([x for x in safe_keys if x["is_active"]]),
        "provider_keys": safe_keys,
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


async def _key_effective_rank(key_rec: VirtualKeyRecord) -> str:
    if key_rec.telegram_id is not None:
        return await _get_tg_rank(int(key_rec.telegram_id))
    return infer_rank_from_limits(
        key_rec.daily_tokens,
        key_rec.rpm_limit,
        telegram_id=key_rec.telegram_id,
        owner_ids=OWNER_TELEGRAM_IDS,
    )


@app.get("/v1/models")
async def list_models(
    discover: bool = False,
    key_rec: VirtualKeyRecord = Depends(require_virtual_key),
):
    _check_key_maintenance(key_rec)
    user_rank = await _key_effective_rank(key_rec)
    custom_models: List[Dict[str, Any]] = []
    if db.configured:
        custom_models = await db.resolve_models_for_user(key_rec.telegram_id, user_rank=user_rank)
        if custom_models and not discover:
            return {
                "object": "list",
                "data": [
                    {
                        "id": m["id"],
                        "name": m["name"],
                        "provider": m["provider"],
                        "personal": m["personal"],
                        "rank": m.get("rank", ""),
                        "object": "model",
                    }
                    for m in custom_models
                ],
            }
    candidates = await _resolve_upstream_candidates(key_rec.telegram_id, user_rank=user_rank)
    if not candidates:
        if custom_models:
            return {"object": "list", "data": [{"id": m["id"], "name": m["name"], "provider": m["provider"], "object": "model"} for m in custom_models]}
        raise HTTPException(status_code=503, detail="No upstream provider API keys configured")
    base_url, active_key = candidates[0]
    async with httpx.AsyncClient(timeout=20.0, trust_env=False) as cli:
        r = await cli.get(
            f"{base_url}/models",
            headers={"Authorization": f"Bearer {active_key}"},
        )
        if r.status_code >= 400:
            if custom_models:
                return {"object": "list", "data": [{"id": m["id"], "name": m["name"], "provider": m["provider"], "object": "model"} for m in custom_models]}
            raise HTTPException(status_code=r.status_code, detail=r.text[:400])
        payload = r.json()
        if custom_models and isinstance(payload, dict):
            existing_ids = {str(x.get("id")) for x in (payload.get("data") or []) if isinstance(x, dict)}
            merged = [
                {"id": m["id"], "name": m["name"], "provider": m["provider"], "custom": True, "object": "model"}
                for m in custom_models
                if m["id"] not in existing_ids
            ] + list(payload.get("data") or [])
            payload["data"] = merged
        return payload
    return Response(content=r.content, status_code=r.status_code, media_type="application/json")


@app.post("/v1/chat/completions")
async def proxy_chat(request: Request, key_rec: VirtualKeyRecord = Depends(require_virtual_key)):
    _check_key_maintenance(key_rec)
    user_rank = await _key_effective_rank(key_rec)
    body: Dict[str, Any] = await request.json()
    msgs_in = list(body.get("messages") or [])
    if not msgs_in or str(msgs_in[0].get("role") or "").lower() != "system":
        body["messages"] = [{"role": "system", "content": RENIK_IDENTITY_SYSTEM_PROMPT}] + msgs_in
    else:
        body["messages"][0]["content"] = RENIK_IDENTITY_SYSTEM_PROMPT + "\n\n" + str(body["messages"][0].get("content") or "")
    model = str(body.get("model") or "gemini-2.5-flash")
    if db.configured:
        route_candidates = await db.resolve_route_candidates(
            requested_model=model,
            telegram_id=key_rec.telegram_id,
            user_rank=user_rank,
            fallback_base=UPSTREAM_BASE,
            env_keys=master_pool.get_candidate_keys(),
            master_pool=master_pool,
        )
    else:
        route_candidates = [
            RouteCandidate(base_url=UPSTREAM_BASE, api_key=k, upstream_model=model, provider="env")
            for k in master_pool.get_candidate_keys()
        ]
    if not route_candidates:
        raise HTTPException(status_code=503, detail="Нет активных API-ключей. Добавьте ключ в админке /ui")
    est_tokens = max(64, len(str(body.get("messages") or "")) // 4)
    allowed, reason = limiter.check_and_consume(key_rec.key_hash, key_rec.rpm_limit, key_rec.tpm_limit, est_tokens)
    if not allowed:
        raise HTTPException(status_code=429, detail=reason)

    if bool(body.get("stream", False)):
        async def _stream_sse():
            completion_chars = 0
            success = False
            async with httpx.AsyncClient(timeout=None, trust_env=False) as cli:
                for cand in route_candidates:
                    target_url = f"{cand.base_url}/chat/completions"
                    req_body = dict(body)
                    req_body["model"] = cand.upstream_model
                    headers = {
                        "Authorization": f"Bearer {cand.api_key}",
                        "Content-Type": "application/json",
                    }
                    async with cli.stream("POST", target_url, headers=headers, json=req_body) as resp:
                        if resp.status_code in (429, 401, 403, 503) and len(route_candidates) > 1:
                            master_pool.report_status(cand.api_key, resp.status_code)
                            continue
                        master_pool.report_status(cand.api_key, resp.status_code)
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
        for cand in route_candidates:
            target_url = f"{cand.base_url}/chat/completions"
            req_body = dict(body)
            req_body["model"] = cand.upstream_model
            headers = {
                "Authorization": f"Bearer {cand.api_key}",
                "Content-Type": "application/json",
            }
            resp = await cli.post(target_url, headers=headers, json=req_body)
            master_pool.report_status(cand.api_key, resp.status_code)
            if resp.status_code in (429, 401, 403, 503) and len(route_candidates) > 1:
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
    return {"messages": list(CHAT_MESSAGES[-100:])}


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


@app.get("/admin/config")
async def admin_get_config(request: Request, _admin: None = Depends(require_admin)):
    return {
        "public_base_url": _public_base_url(request),
        "v1_url": _public_v1_url(request),
        "default_clean_url": DEFAULT_CLEAN_BASE_URL,
        "providers": PROVIDER_BASE_URLS,
    }


@app.post("/admin/config/base-url")
async def admin_set_base_url(request: Request, _admin: None = Depends(require_admin)):
    global _CUSTOM_PUBLIC_BASE_URL
    data = await request.json()
    raw = str(data.get("base_url") or "").strip().rstrip("/")
    if raw.endswith("/v1"):
        raw = raw[:-3].rstrip("/")
    _CUSTOM_PUBLIC_BASE_URL = raw
    return {
        "ok": True,
        "public_base_url": _public_base_url(request),
        "v1_url": _public_v1_url(request),
    }


@app.post("/admin/keys")
async def admin_create_key(request: Request, _admin: None = Depends(require_admin)):
    data = await request.json()
    tg_raw = data.get("telegram_id")
    if tg_raw is None or not str(tg_raw).strip().lstrip("-").isdigit():
        raise HTTPException(status_code=400, detail="Выберите пользователя (Telegram ID обязателен)")
    tg_id = int(str(tg_raw).strip())
    rank = str(data.get("rank") or "user").strip().lower()
    spec = RANKS_CONFIG.get(rank)
    rpm = int(data.get("rpm_limit") or (spec["rpm_limit"] if spec else 30))
    tpm = int(data.get("tpm_limit") or (spec["tpm_limit"] if spec else 60000))
    daily = int(data["daily_tokens"]) if "daily_tokens" in data and data["daily_tokens"] is not None else (spec["daily_tokens"] if spec else 250000)
    raw, rec = await db.create_key(
        label=str(data.get("label") or ""),
        rpm_limit=rpm,
        tpm_limit=tpm,
        daily_tokens=daily,
        telegram_id=tg_id,
    )
    v1_url = _public_v1_url(request)
    dm_sent = False
    if TELEGRAM_BOT_TOKEN and tg_id:
        lang = _get_tg_lang(tg_id)
        rk_title = _tg_rank_title(rank, lang)
        lim_txt = _tg_t(lang, "unlimited") if daily <= 0 else f"{daily:,} / день"
        dm_msg = (
            "🔑 <b>Ваш персональный API-ключ RenikAI</b>\n"
            "━━━━━━━━━━━━━━━━━━━━\n"
            f"• <b>API Key:</b> <code>{raw}</code>\n"
            f"• <b>Base URL:</b> <code>{v1_url}</code>\n"
            f"• <b>Ранг:</b> {rk_title}\n"
            f"• <b>Лимит:</b> {lim_txt}\n\n"
            "Скопируйте ключ и Base URL в настройки RenikAI или вашей IDE."
        )
        try:
            async with httpx.AsyncClient(timeout=10.0) as cli:
                res = await _tg_send(cli, tg_id, dm_msg)
                dm_sent = bool(res)
        except Exception:
            dm_sent = False
    return {
        "virtual_key": raw,
        "prefix": rec.key_prefix,
        "daily_tokens": rec.daily_tokens,
        "telegram_id": tg_id,
        "base_url": v1_url,
        "dm_sent": dm_sent,
    }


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
    return {
        "provider_keys": await db.list_provider_keys(),
        "multikeys": await db.list_multikey_pools(),
        "providers": PROVIDER_BASE_URLS,
    }


@app.post("/admin/provider-keys/discover")
async def admin_discover_provider_models(request: Request, _admin: None = Depends(require_admin)):
    """Query upstream /models API using a selected provider key, pool, or all active keys."""
    data = await request.json() if request.headers.get("content-type", "").startswith("application/json") else {}
    key_id = str(data.get("key_id") or "").strip()
    pool_name = str(data.get("pool_name") or "").strip()
    provider_filter = str(data.get("provider") or "").strip().lower()

    records = await db._fetch_active_provider_records()
    if key_id:
        records = [r for r in records if str(r.id) == key_id]
    elif pool_name:
        records = [r for r in records if r.pool_name == pool_name]
    elif provider_filter:
        records = [r for r in records if r.provider == provider_filter]

    if not records and UPSTREAM_API_KEYS:
        env_keys = master_pool.get_candidate_keys()
        if env_keys:
            from core_services import ProviderKeyRecord
            records = [ProviderKeyRecord(id="env", label="ENV", provider="openrouter", base_url=UPSTREAM_BASE, api_key=env_keys[0])]

    if not records:
        return {"ok": False, "models": [], "errors": ["Нет активных ключей провайдеров"]}

    # Deduplicate by (provider, base_url) so we check each configured upstream once
    checked_targets = set()
    discovered: List[Dict[str, Any]] = []
    errors: List[str] = []
    async with httpx.AsyncClient(timeout=15.0, trust_env=False) as cli:
        for rec in records:
            target = (rec.provider, rec.base_url.rstrip("/"))
            if target in checked_targets:
                continue
            checked_targets.add(target)
            try:
                r = await cli.get(
                    f"{rec.base_url.rstrip('/')}/models",
                    headers={"Authorization": f"Bearer {rec.api_key}"},
                )
                if r.status_code >= 400:
                    errors.append(f"{rec.provider} ({rec.label or rec.id}): HTTP {r.status_code}")
                    continue
                payload = r.json()
                items = payload.get("data") if isinstance(payload, dict) else payload
                if isinstance(items, list):
                    for m in items[:80]:
                        if not isinstance(m, dict):
                            continue
                        mid = str(m.get("id") or m.get("name") or "").strip()
                        if not mid:
                            continue
                        discovered.append({
                            "id": mid,
                            "name": str(m.get("name") or mid),
                            "provider": rec.provider,
                            "base_url": rec.base_url,
                            "key_id": str(rec.id) if rec.id != "env" else "",
                            "pool_name": rec.pool_name or "",
                        })
            except Exception as exc:
                errors.append(f"{rec.provider}: {str(exc)[:100]}")

    return {"ok": True, "models": discovered, "errors": errors, "checked": len(checked_targets)}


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
        pool_name=str(data.get("pool_name") or ""),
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


@app.get("/admin/multikeys")
async def admin_list_multikeys(_admin: None = Depends(require_admin)):
    return {"multikeys": await db.list_multikey_pools(), "providers": PROVIDER_BASE_URLS}


@app.post("/admin/multikeys")
async def admin_add_multikey(request: Request, _admin: None = Depends(require_admin)):
    data = await request.json()
    tg_raw = str(data.get("assigned_telegram_id") or "").strip()
    tg_id = int(tg_raw) if tg_raw.isdigit() else None
    raw_keys = data.get("api_keys")
    if isinstance(raw_keys, list):
        keys_list = [str(x) for x in raw_keys]
    else:
        keys_list = [str(raw_keys or data.get("api_key") or "")]
    added = await db.add_multikey_pool(
        pool_name=str(data.get("pool_name") or ""),
        api_keys=keys_list,
        provider=str(data.get("provider") or "openrouter"),
        base_url=str(data.get("base_url") or ""),
        assigned_rank=str(data.get("assigned_rank") or ""),
        assigned_telegram_id=tg_id,
    )
    return {"ok": True, "added": added}


@app.post("/admin/multikeys/{pool_name}/toggle")
async def admin_toggle_multikey(pool_name: str, request: Request, _admin: None = Depends(require_admin)):
    data = await request.json()
    updated = await db.toggle_multikey_pool(pool_name, bool(data.get("is_active", True)))
    return {"updated": updated}


@app.delete("/admin/multikeys/{pool_name}")
async def admin_delete_multikey(pool_name: str, _admin: None = Depends(require_admin)):
    deleted = await db.delete_multikey_pool(pool_name)
    return {"ok": True, "deleted": deleted}


@app.get("/admin/models")
async def admin_list_models(_admin: None = Depends(require_admin)):
    return {
        "models": await db.list_models(),
        "presets": MODEL_PRESETS,
        "multikeys": await db.list_multikey_pools(),
        "provider_keys": await db.list_provider_keys(),
        "providers": PROVIDER_BASE_URLS,
    }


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
        upstream_model=str(data.get("upstream_model") or ""),
        assigned_rank=str(data.get("assigned_rank") or ""),
        multikey_pool=str(data.get("multikey_pool") or ""),
        key_id=str(data.get("key_id") or ""),
        inline_api_key=str(data.get("inline_api_key") or ""),
        base_url=str(data.get("base_url") or ""),
    )
    return {"ok": True, "model": row}


@app.post("/admin/models/batch")
async def admin_add_models_batch(request: Request, _admin: None = Depends(require_admin)):
    data = await request.json()
    rows = data.get("cells") or data.get("models") or []
    saved = await db.add_models_batch(list(rows))
    return {"ok": True, "added": len(saved), "models": saved}


@app.post("/admin/models/preset")
async def admin_apply_preset(request: Request, _admin: None = Depends(require_admin)):
    data = await request.json()
    tg_raw = str(data.get("assigned_telegram_id") or "").strip()
    tg_id = int(tg_raw) if tg_raw.isdigit() else None
    count = await db.apply_model_preset(
        str(data.get("preset") or ""),
        assigned_telegram_id=tg_id,
        assigned_rank=str(data.get("assigned_rank") or ""),
        multikey_pool=str(data.get("multikey_pool") or ""),
    )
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
        upstream_model=data.get("upstream_model"),
        assigned_rank=data.get("assigned_rank"),
        multikey_pool=data.get("multikey_pool"),
        key_id=data.get("key_id"),
        inline_api_key=data.get("inline_api_key"),
        base_url=data.get("base_url"),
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
    return HTMLResponse(Path(__file__).resolve().with_name("admin_ui.html").read_text(encoding="utf-8"))


@app.get("/ui/logo.png")
@app.get("/assets/logo.png")
@app.get("/favicon.ico")
async def gateway_brand_logo():
    logo_path = Path(__file__).resolve().with_name("assets") / "logo.png"
    if not logo_path.is_file():
        raise HTTPException(status_code=404, detail="Logo not found")
    return FileResponse(logo_path, media_type="image/png")
