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
from typing import Any, Dict, List, Optional, Tuple

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse

from core_services import (
    MODEL_PRESETS,
    PROVIDER_BASE_URLS,
    RANKS_CONFIG,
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

app = FastAPI(title="RenikAI Cloud Gateway", version="1.1.0", docs_url=None, redoc_url=None)
limiter = SlidingWindowLimiter(window_sec=60.0)
db = SupabaseRestClient(SUPABASE_URL, SUPABASE_KEY)
gh_proxy = GitHubPrivateReleaseProxy(GITHUB_RELEASES_REPO, GITHUB_TOKEN)
_tg_poller_task: Optional[asyncio.Task] = None


def _tg_menu_markup() -> Dict[str, Any]:
    return {
        "inline_keyboard": [
            [
                {"text": "🔑 Код входа (ПК)", "callback_data": "act:login"},
                {"text": "📊 Статус и лимиты", "callback_data": "act:status"},
            ],
            [
                {"text": "🤖 Модели и ключи", "callback_data": "act:mykey"},
                {"text": "🔄 Обновления", "callback_data": "act:update"},
            ],
            [
                {"text": "🌐 Сайт и Админка", "callback_data": "act:panel"},
                {"text": "💬 Поддержка", "callback_data": "act:support"},
            ],
        ]
    }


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


async def _tg_handle_action(
    cli: httpx.AsyncClient,
    chat_id: int,
    tg_id: int,
    username: str,
    first_name: str,
    action: str,
) -> None:
    menu = _tg_menu_markup()
    if action in ("start", "menu"):
        try:
            existing = await db.get_user_by_telegram_id(int(tg_id))
            models = await db.resolve_models_for_user(int(tg_id))
            if existing:
                await _tg_send(
                    cli,
                    chat_id,
                    f"<b>⚡ RenikAI — Главное меню</b>\n\n"
                    f"Профиль: <code>@{username or first_name or tg_id}</code>\n"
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
                    f"Ваш код регистрации: <code>{code}</code>\n"
                    f"Telegram ID: <code>{tg_id}</code>\n\n"
                    f"Введите код в программе <b>RenikAI</b> или используйте меню ниже:",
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

    elif action in ("status", "mykey", "provider"):
        try:
            existing = await db.get_user_by_telegram_id(int(tg_id))
            models = await db.resolve_models_for_user(int(tg_id))
            keys = await db.resolve_provider_keys_for_user(int(tg_id))
            personal_keys = sum(1 for k in keys if k.assigned_telegram_id == int(tg_id))
            shared_keys = sum(1 for k in keys if k.assigned_telegram_id is None)
            used = int((existing or {}).get("tokens_used_day") or 0)
            limit = int((existing or {}).get("daily_tokens") or 250000)
            models_preview = "\n".join(
                f"• <b>{m['name']}</b> (<code>{m['id']}</code>)" for m in models[:10]
            ) or "<i>Пока нет добавленных моделей. Добавьте их в админке /ui.</i>"
            await _tg_send(
                cli,
                chat_id,
                f"<b>🤖 Профиль, ключи и модели</b>\n\n"
                f"ID: <code>{tg_id}</code> (@{username or first_name or 'нет'})\n"
                f"Токенов сегодня: <b>{used:,} / {limit:,}</b>\n"
                f"Личных ключей: <b>{personal_keys}</b> · Общий пул: <b>{shared_keys}</b>\n\n"
                f"<b>Доступные модели ({len(models)}):</b>\n{models_preview}",
                reply_markup=menu,
            )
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
        await _tg_send(
            cli,
            chat_id,
            "<b>💬 Поддержка RenikAI</b>\n\n"
            "• Для входа в программу на новом ПК нажмите <b>🔑 Код входа (ПК)</b> или отправьте /login\n"
            "• Ваш Telegram ID для выдачи персональных ключей: <code>" + str(tg_id) + "</code>\n"
            "• Сайт проекта: https://renikai-gateway.pages.dev",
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
                    cmd = text.split()[0].lower().split("@")[0].lstrip("/")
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


def require_admin(x_admin_secret: Optional[str] = Header(default=None), authorization: Optional[str] = Header(default=None)) -> None:
    token = str(x_admin_secret or _extract_bearer(authorization) or "").strip()
    if not ADMIN_SECRET or not constant_time_equals(token, ADMIN_SECRET):
        raise HTTPException(status_code=403, detail="Admin secret required")


async def _resolve_upstream_candidates(telegram_id: Optional[int]) -> List[Tuple[str, str]]:
    """Return ordered list of (base_url, api_key) pairs: personal DB keys -> shared DB keys -> env MASTER_API_KEY."""
    candidates: List[Tuple[str, str]] = []
    if db.configured:
        db_keys = await db.resolve_provider_keys_for_user(telegram_id)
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
    """Exchange a 6-digit Telegram bot login code for an automatic RenikAI session token."""
    if not db.configured:
        raise HTTPException(status_code=503, detail="Database not configured")
    data = await request.json()
    code = str(data.get("code") or "").strip()
    row = await db.consume_tg_auth_code(code)
    if not row:
        raise HTTPException(status_code=401, detail="Неверный или устаревший код из Telegram")
    tg_id = int(row["telegram_id"])
    username = str(row.get("username") or "")
    first_name = str(row.get("first_name") or "")
    raw_token, rec = await db.get_or_issue_user_token(tg_id, username=username, first_name=first_name)
    models = await db.resolve_models_for_user(tg_id)
    return {
        "ok": True,
        "access_token": raw_token,
        "telegram_id": tg_id,
        "username": username,
        "first_name": first_name,
        "daily_tokens": rec.daily_tokens,
        "rpm_limit": rec.rpm_limit,
        "models": models,
    }


@app.get("/v1/models")
async def list_models(key_rec: VirtualKeyRecord = Depends(require_virtual_key)):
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
    candidates = await _resolve_upstream_candidates(key_rec.telegram_id)
    if not candidates:
        raise HTTPException(status_code=503, detail="Нет активных API-ключей. Добавьте ключ в админке /ui")
    body: Dict[str, Any] = await request.json()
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


@app.post("/auth/admin/telegram")
async def auth_admin_telegram(request: Request):
    """Login to Web Admin UI using a 6-digit code from @Renikaibot (requires Owner or Admin rank)."""
    if not db.configured:
        raise HTTPException(status_code=503, detail="Database not configured")
    data = await request.json()
    code = str(data.get("code") or "").strip()
    row = await db.consume_tg_auth_code(code)
    if not row:
        raise HTTPException(status_code=401, detail="Неверный или устаревший код из @Renikaibot")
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


@app.post("/admin/keys")
async def admin_create_key(request: Request, _admin: None = Depends(require_admin)):
    data = await request.json()
    raw, rec = await db.create_key(
        label=str(data.get("label") or ""),
        rpm_limit=int(data.get("rpm_limit") or 30),
        tpm_limit=int(data.get("tpm_limit") or 60000),
        daily_tokens=int(data.get("daily_tokens") or 250000),
        telegram_id=data.get("telegram_id"),
    )
    return {"virtual_key": raw, "prefix": rec.key_prefix, "daily_tokens": rec.daily_tokens}


@app.post("/admin/keys/{prefix}/toggle")
async def admin_toggle_key(prefix: str, request: Request, _admin: None = Depends(require_admin)):
    data = await request.json()
    updated = await db.set_key_active(prefix, bool(data.get("is_active", False)))
    return {"updated": updated}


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


@app.post("/admin/models/{model_uuid}/toggle")
async def admin_toggle_model(model_uuid: str, request: Request, _admin: None = Depends(require_admin)):
    data = await request.json()
    updated = await db.toggle_model(model_uuid, bool(data.get("is_active", True)))
    return {"updated": updated}


@app.delete("/admin/models/{model_uuid}")
async def admin_delete_model(model_uuid: str, _admin: None = Depends(require_admin)):
    await db.delete_model(model_uuid)
    return {"ok": True}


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
    return HTMLResponse(
        """<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>RenikAI Cloud Admin</title>
<style>
:root{--bg:#060911;--card:rgba(15,23,42,.82);--border:rgba(148,163,184,.14);--acc:#38bdf8;--txt:#e2e8f0;--mut:#94a3b8}
*{box-sizing:border-box}
body{margin:0;font-family:Inter,Segoe UI,system-ui,sans-serif;background:radial-gradient(circle at top,#0f1c38 0%,var(--bg) 55%);color:var(--txt);padding:24px;min-height:100vh}
.wrap{max-width:1100px;margin:0 auto}
.card{background:var(--card);backdrop-filter:blur(16px);border:1px solid var(--border);border-radius:16px;padding:20px;margin-bottom:16px}
h1{font-size:21px;margin:0 0 6px;color:#f8fafc}
h2{font-size:15px;margin:0 0 12px;color:#cbd5e1}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
input,select,button{background:rgba(15,23,42,.95);color:var(--txt);border:1px solid var(--border);border-radius:10px;padding:9px 12px;font-size:13px;outline:none}
input:focus,select:focus{border-color:var(--acc)}
button{background:rgba(56,189,248,.16);border-color:rgba(56,189,248,.45);cursor:pointer;font-weight:600;transition:.15s}
button:hover{background:rgba(56,189,248,.28)}
button.danger{background:rgba(239,68,68,.15);border-color:rgba(239,68,68,.4);color:#fca5a5}
.tabs{display:flex;gap:8px;margin-bottom:16px}
.tab{padding:9px 16px;border-radius:10px;border:1px solid var(--border);background:rgba(15,23,42,.6);cursor:pointer;font-weight:600;color:var(--mut)}
.tab.active{background:rgba(56,189,248,.2);border-color:var(--acc);color:#f8fafc}
.pane{display:none}.pane.active{display:block}
table{width:100%;border-collapse:collapse;font-size:12.5px}
th,td{text-align:left;padding:10px 8px;border-bottom:1px solid rgba(255,255,255,.06)}
.badge{padding:3px 8px;border-radius:999px;font-size:11px;font-weight:600;background:rgba(56,189,248,.14);color:#7dd3fc}
.badge.ok{background:rgba(34,197,94,.16);color:#86efac}
.badge.off{background:rgba(239,68,68,.16);color:#fca5a5}
</style></head><body><div class="wrap">
<div class="card" id="loginCard">
  <h1>RenikAI Cloud Control Center</h1>
  <p style="color:var(--mut);margin:0 0 14px;font-size:13px">Вход в панель управления (только для Владельца и Админов через <b>@Renikaibot</b> или по секретному ключу)</p>
  <div class="row" style="margin-bottom:10px">
    <a href="https://t.me/Renikaibot" target="_blank" style="text-decoration:none"><button type="button">🤖 Открыть @Renikaibot (/login)</button></a>
    <input id="tgCode" placeholder="6-значный код из @Renikaibot" style="width:220px" maxlength="12">
    <button onclick="loginViaTelegram()">Войти через Telegram</button>
  </div>
  <div class="row">
    <input id="adm" type="password" placeholder="Или ADMIN_SECRET" style="width:220px">
    <button onclick="connectAll()">Войти по секрету</button>
    <span id="status" style="font-size:12.5px;color:#7dd3fc"></span>
  </div>
</div>

<div id="adminBody" style="display:none">
<div class="card" style="padding:12px 18px;display:flex;justify-content:space-between;align-items:center">
  <span id="authInfo" style="font-size:13px;color:#86efac;font-weight:600">✅ Авторизован</span>
  <div style="display:flex;gap:10px;align-items:center">
    <span id="toast" style="font-size:12.5px;color:#7dd3fc"></span>
    <button class="danger" onclick="logoutAdmin()">Выйти</button>
  </div>
</div>

<div class="tabs">
  <div class="tab active" onclick="showTab('keys',this)">API-ключи провайдеров</div>
  <div class="tab" onclick="showTab('models',this)">Модели и шаблоны</div>
  <div class="tab" onclick="showTab('users',this)">Пользователи и ранги</div>
</div>

<div id="pane-keys" class="pane active">
  <div class="card">
    <h2>Добавить API-ключ (в общий пул или лично пользователю)</h2>
    <div class="row">
      <select id="pk_prov" onchange="onProvChange()">
        <option value="openrouter">OpenRouter</option>
        <option value="gemini">Google Gemini</option>
        <option value="openai">OpenAI</option>
        <option value="deepseek">DeepSeek</option>
        <option value="custom">Свой URL</option>
      </select>
      <input id="pk_url" value="https://openrouter.ai/api/v1" placeholder="Base URL" style="width:240px">
      <input id="pk_lbl" placeholder="Метка (напр. OpenRouter #1)" style="width:180px">
      <input id="pk_key" placeholder="API ключ (sk-or-v1-... / AIza...)" style="width:260px">
      <input id="pk_tg" placeholder="Telegram ID (пусто = для всех)" style="width:200px">
      <input id="pk_user" placeholder="@username (опционально)" style="width:160px">
      <button onclick="addProviderKey()">+ Добавить ключ</button>
    </div>
  </div>
  <div class="card">
    <table><thead><tr><th>Провайдер</th><th>Метка</th><th>Ключ</th><th>Кому выдан</th><th>Статус</th><th>Действия</th></tr></thead><tbody id="pk_rows"></tbody></table>
  </div>
</div>

<div id="pane-models" class="pane">
  <div class="card">
    <h2>Быстрые шаблоны моделей</h2>
    <div class="row" style="margin-bottom:14px">
      <select id="pr_name">
        <option value="openrouter_free">OpenRouter Free (Топ бесплатных)</option>
        <option value="openrouter_top">OpenRouter Pro (Топ платных)</option>
        <option value="gemini">Google Gemini (Прямой API)</option>
        <option value="openai">OpenAI GPT</option>
      </select>
      <input id="pr_tg" placeholder="Telegram ID (пусто = всем)" style="width:200px">
      <button onclick="applyPreset()">⚡ Применить шаблон</button>
    </div>
    <h2>Добавить свою модель вручную</h2>
    <div class="row">
      <input id="m_name" placeholder="Название (напр. Claude 3.7)" style="width:200px">
      <input id="m_id" placeholder="ID модели (напр. anthropic/claude-3.7-sonnet)" style="width:280px">
      <select id="m_prov">
        <option value="openrouter">openrouter</option>
        <option value="gemini">gemini</option>
        <option value="openai">openai</option>
        <option value="deepseek">deepseek</option>
      </select>
      <input id="m_tg" placeholder="Telegram ID (пусто = всем)" style="width:190px">
      <button onclick="addModel()">+ Добавить модель</button>
    </div>
  </div>
  <div class="card">
    <table><thead><tr><th>Название</th><th>ID модели</th><th>Провайдер</th><th>Доступ</th><th>Статус</th><th>Действия</th></tr></thead><tbody id="m_rows"></tbody></table>
  </div>
</div>

<div id="pane-users" class="pane">
  <div class="card">
    <h2>Выдать доступ вручную или посмотреть пользователей из Telegram</h2>
    <div class="row">
      <input id="u_lbl" placeholder="Имя / @username">
      <input id="u_tg" placeholder="Telegram ID">
      <input id="u_lim" type="number" value="250000" placeholder="Токенов/день" style="width:140px">
      <button onclick="newUserKey()">+ Выдать доступ</button>
    </div>
    <div id="u_out" style="margin-top:10px;color:#7dd3fc;font-family:monospace"></div>
  </div>
  <div class="card">
    <table><thead><tr><th>Пользователь</th><th>Telegram ID</th><th>Ранг</th><th>Лимит/день</th><th>Статус</th><th>Действие</th></tr></thead><tbody id="u_rows"></tbody></table>
  </div>
</div>

</div><!-- /adminBody -->
</div><script>
const URLS={openrouter:'https://openrouter.ai/api/v1',gemini:'https://generativelanguage.googleapis.com/v1beta/openai',openai:'https://api.openai.com/v1',deepseek:'https://api.deepseek.com/v1',custom:''};
let ADMIN_TOK=sessionStorage.getItem('renik_admin_tok')||'';
const H=()=>({'X-Admin-Secret':ADMIN_TOK||document.getElementById('adm').value,'Content-Type':'application/json'});
function notify(msg,err=false){
  const el=document.getElementById('toast');
  if(el){el.style.color=err?'#fca5a5':'#86efac';el.innerText=msg;}
}
function onProvChange(){document.getElementById('pk_url').value=URLS[document.getElementById('pk_prov').value]||'';}
function showTab(id,el){
  document.querySelectorAll('.pane').forEach(p=>p.classList.remove('active'));
  document.querySelectorAll('.tab').forEach(t=>t.classList.remove('active'));
  document.getElementById('pane-'+id).classList.add('active'); el.classList.add('active');
}
async function enterAdmin(secret,info){
  ADMIN_TOK=secret; sessionStorage.setItem('renik_admin_tok',secret);
  document.getElementById('loginCard').style.display='none';
  document.getElementById('adminBody').style.display='block';
  document.getElementById('authInfo').innerText=info||'✅ Авторизован';
  await Promise.all([loadProviderKeys(),loadModels(),loadUsers()]);
}
function logoutAdmin(){
  ADMIN_TOK=''; sessionStorage.removeItem('renik_admin_tok');
  document.getElementById('adminBody').style.display='none';
  document.getElementById('loginCard').style.display='block';
}
async function loginViaTelegram(){
  const code=document.getElementById('tgCode').value.trim();
  if(!code){document.getElementById('status').innerText='❌ Введите 6-значный код из @Renikaibot';return;}
  const r=await fetch('/auth/admin/telegram',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({code})});
  const d=await r.json().catch(()=>({}));
  if(!r.ok){document.getElementById('status').innerText='❌ '+(d.detail||'Ошибка входа');return;}
  await enterAdmin(d.admin_secret,'✅ '+d.rank_title+': @'+(d.username||d.telegram_id));
}
async function connectAll(){
  const sec=document.getElementById('adm').value.trim();
  const r=await fetch('/admin/keys',{headers:{'X-Admin-Secret':sec,'Content-Type':'application/json'}});
  if(!r.ok){document.getElementById('status').innerText='❌ Неверный ADMIN_SECRET';return;}
  await enterAdmin(sec,'✅ Вход по ADMIN_SECRET');
}
async function loadProviderKeys(){
  const r=await fetch('/admin/provider-keys',{headers:H()}); if(!r.ok)return;
  const d=await r.json();
  document.getElementById('pk_rows').innerHTML=(d.provider_keys||[]).map(k=>`<tr>
    <td><span class="badge">${k.provider}</span></td>
    <td>${k.label||'-'}</td>
    <td><code>${k.api_key_masked}</code></td>
    <td>${k.assigned_telegram_id?('👤 '+k.assigned_telegram_id+' '+k.assigned_username):'🌐 Все (общий пул)'}</td>
    <td><span class="badge ${k.is_active?'ok':'off'}">${k.is_active?'Активен':'Выкл'}</span></td>
    <td><button onclick="togglePK('${k.id}',${!k.is_active})">${k.is_active?'Пауза':'Вкл'}</button> <button class="danger" onclick="delPK('${k.id}')">Удалить</button></td>
  </tr>`).join('');
}
async function addProviderKey(){
  const keyVal=document.getElementById('pk_key').value.trim();
  if(!keyVal){notify('❌ Введите API-ключ провайдера!',true);return;}
  const r=await fetch('/admin/provider-keys',{method:'POST',headers:H(),body:JSON.stringify({
    provider:document.getElementById('pk_prov').value,
    base_url:document.getElementById('pk_url').value,
    label:document.getElementById('pk_lbl').value,
    api_key:keyVal,
    assigned_telegram_id:document.getElementById('pk_tg').value,
    assigned_username:document.getElementById('pk_user').value
  })});
  const d=await r.json().catch(()=>({}));
  if(!r.ok){notify('❌ Ошибка: '+(d.detail||r.status),true);return;}
  document.getElementById('pk_key').value=''; notify('✅ API-ключ добавлен!'); loadProviderKeys();
}
async function togglePK(id,st){const r=await fetch('/admin/provider-keys/'+id+'/toggle',{method:'POST',headers:H(),body:JSON.stringify({is_active:st})}); if(!r.ok){notify('❌ Ошибка',true);return;} loadProviderKeys();}
async function delPK(id){const r=await fetch('/admin/provider-keys/'+id,{method:'DELETE',headers:H()}); if(!r.ok){notify('❌ Ошибка',true);return;} notify('🗑️ Ключ удалён'); loadProviderKeys();}
async function loadModels(){
  const r=await fetch('/admin/models',{headers:H()}); if(!r.ok)return;
  const d=await r.json();
  document.getElementById('m_rows').innerHTML=(d.models||[]).map(m=>`<tr>
    <td><b>${m.display_name}</b></td>
    <td><code>${m.model_id}</code></td>
    <td><span class="badge">${m.provider}</span></td>
    <td>${m.assigned_telegram_id?('👤 '+m.assigned_telegram_id):'🌐 Все'}</td>
    <td><span class="badge ${m.is_active?'ok':'off'}">${m.is_active?'Вкл':'Выкл'}</span></td>
    <td><button onclick="toggleM('${m.id}',${!m.is_active})">${m.is_active?'Выкл':'Вкл'}</button> <button class="danger" onclick="delM('${m.id}')">Удалить</button></td>
  </tr>`).join('');
}
async function applyPreset(){
  const r=await fetch('/admin/models/preset',{method:'POST',headers:H(),body:JSON.stringify({preset:document.getElementById('pr_name').value,assigned_telegram_id:document.getElementById('pr_tg').value})});
  const d=await r.json().catch(()=>({}));
  if(!r.ok){notify('❌ Ошибка: '+(d.detail||r.status),true);return;}
  notify('⚡ Добавлено моделей по шаблону: '+(d.added||0)); loadModels();
}
async function addModel(){
  const mid=document.getElementById('m_id').value.trim();
  if(!mid){notify('❌ Введите ID модели!',true);return;}
  const r=await fetch('/admin/models',{method:'POST',headers:H(),body:JSON.stringify({
    display_name:document.getElementById('m_name').value,
    model_id:mid,
    provider:document.getElementById('m_prov').value,
    assigned_telegram_id:document.getElementById('m_tg').value
  })});
  const d=await r.json().catch(()=>({}));
  if(!r.ok){notify('❌ Ошибка: '+(d.detail||r.status),true);return;}
  document.getElementById('m_name').value=''; document.getElementById('m_id').value=''; notify('✅ Модель добавлена!'); loadModels();
}
async function toggleM(id,st){await fetch('/admin/models/'+id+'/toggle',{method:'POST',headers:H(),body:JSON.stringify({is_active:st})});loadModels();}
async function delM(id){await fetch('/admin/models/'+id,{method:'DELETE',headers:H()}); notify('🗑️ Модель удалена'); loadModels();}
async function loadUsers(){
  const r=await fetch('/admin/keys',{headers:H()}); if(!r.ok)return;
  const d=await r.json();
  document.getElementById('u_rows').innerHTML=(d.keys||[]).map(k=>`<tr>
    <td>${k.label||'-'}</td>
    <td><code>${k.telegram_id||'-'}</code></td>
    <td>
      <select onchange="setUserRank('${encodeURIComponent(k.key_prefix)}',this.value)">
        <option value="owner" ${k.rank==='owner'?'selected':''}>👑 Владелец</option>
        <option value="admin" ${k.rank==='admin'?'selected':''}>🛡️ Админ</option>
        <option value="premium" ${k.rank==='premium'?'selected':''}>💎 Премиум</option>
        <option value="user" ${k.rank==='user'?'selected':''}>👤 Пользователь</option>
      </select>
    </td>
    <td>${k.daily_tokens===0?'Безлимит':(k.tokens_used_day+'/'+k.daily_tokens)}</td>
    <td><span class="badge ${k.is_active?'ok':'off'}">${k.is_active?'OK':'OFF'}</span></td>
    <td><button onclick="toggleUser('${encodeURIComponent(k.key_prefix)}',${!k.is_active})">${k.is_active?'Блок':'Разблок'}</button></td>
  </tr>`).join('');
}
async function setUserRank(prefixEnc,rank){
  const r=await fetch('/admin/keys/'+prefixEnc+'/rank',{method:'POST',headers:H(),body:JSON.stringify({rank})});
  const d=await r.json().catch(()=>({}));
  if(!r.ok){notify('❌ Ошибка смены ранга: '+(d.detail||r.status),true);return;}
  notify('✅ Ранг обновлён: '+d.rank_title); loadUsers();
}
async function newUserKey(){
  const tg=document.getElementById('u_tg').value.trim();
  const r=await fetch('/admin/keys',{method:'POST',headers:H(),body:JSON.stringify({label:document.getElementById('u_lbl').value||'user',telegram_id:tg?parseInt(tg):null,daily_tokens:parseInt(document.getElementById('u_lim').value)||250000})});
  const d=await r.json(); document.getElementById('u_out').innerText='Токен доступа: '+(d.virtual_key||JSON.stringify(d)); loadUsers();
}
async function toggleUser(pEnc,st){await fetch('/admin/keys/'+pEnc+'/toggle',{method:'POST',headers:H(),body:JSON.stringify({is_active:st})});loadUsers();}
if(ADMIN_TOK){enterAdmin(ADMIN_TOK,'✅ Сессия восстановлена');}
</script></body></html>"""
    )
