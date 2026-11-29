"""Koyeb 24/7 Telegram Key & Quota Admin Bot for RenikAI (async httpx, <30 MB RAM).

Env vars required on Koyeb:
- TELEGRAM_BOT_TOKEN
- ADMIN_TELEGRAM_IDS   (comma-separated numeric Telegram user IDs)
- SUPABASE_URL
- SUPABASE_KEY         (service_role key)
- PORT                 (optional, default 8000 for Koyeb HTTP healthcheck)
"""
from __future__ import annotations

import asyncio
import hashlib
import os
import secrets
from typing import Any, Dict, List, Optional, Set, Tuple

import httpx


def _hash_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.strip().encode("utf-8")).hexdigest().lower()


def _parse_admins(raw: str) -> Set[int]:
    out: Set[int] = set()
    for part in str(raw or "").split(","):
        p = part.strip()
        if p.isdigit():
            out.add(int(p))
    return out


class BotSupabaseBridge:
    def __init__(self, url: str, key: str, transport: Optional[httpx.AsyncBaseTransport] = None):
        self.url = str(url or "").strip().rstrip("/")
        self.key = str(key or "").strip()
        self._transport = transport

    def _headers(self, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        h = {
            "apikey": self.key,
            "Authorization": f"Bearer {self.key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if extra:
            h.update(extra)
        return h

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(timeout=15.0, trust_env=False, transport=self._transport)

    async def issue_key(
        self,
        label: str,
        daily_tokens: int = 250000,
        rpm_limit: int = 30,
        telegram_id: Optional[int] = None,
    ) -> Tuple[str, str]:
        raw = "sk-renik-" + secrets.token_urlsafe(24)
        kh = _hash_key(raw)
        prefix = raw[:14] + "..."
        payload = {
            "key_hash": kh,
            "key_prefix": prefix,
            "label": label[:80],
            "telegram_id": telegram_id,
            "is_active": True,
            "rpm_limit": int(rpm_limit),
            "tpm_limit": max(10000, int(rpm_limit) * 2000),
            "daily_tokens": int(daily_tokens),
        }
        async with self._client() as cli:
            r = await cli.post(
                f"{self.url}/rest/v1/virtual_keys",
                headers=self._headers({"Prefer": "return=representation"}),
                json=payload,
            )
            r.raise_for_status()
        return raw, prefix

    async def set_active(self, prefix: str, active: bool) -> int:
        clean = prefix.strip()
        async with self._client() as cli:
            r = await cli.patch(
                f"{self.url}/rest/v1/virtual_keys?key_prefix=eq.{clean}",
                headers=self._headers({"Prefer": "return=representation"}),
                json={"is_active": bool(active)},
            )
            r.raise_for_status()
            rows = r.json() or []
        return len(rows)

    async def user_keys(self, telegram_id: int) -> List[Dict[str, Any]]:
        async with self._client() as cli:
            r = await cli.get(
                f"{self.url}/rest/v1/virtual_keys?telegram_id=eq.{int(telegram_id)}&select=key_prefix,label,is_active,rpm_limit,daily_tokens,tokens_used_day",
                headers=self._headers(),
            )
            r.raise_for_status()
            return list(r.json() or [])

    async def summary_stats(self, limit: int = 15) -> List[Dict[str, Any]]:
        async with self._client() as cli:
            r = await cli.get(
                f"{self.url}/rest/v1/virtual_keys?select=key_prefix,label,is_active,tokens_used_day,daily_tokens,requests_total&order=tokens_used_day.desc&limit={int(limit)}",
                headers=self._headers(),
            )
            r.raise_for_status()
            return list(r.json() or [])


class RenikAdminBotHandler:
    """Pure command router decoupled from Telegram polling loop for effortless testing."""

    def __init__(self, db: BotSupabaseBridge, admin_ids: Set[int]):
        self.db = db
        self.admin_ids = set(admin_ids)

    async def handle_message(self, user_id: int, username: str, text: str) -> str:
        parts = str(text or "").strip().split()
        if not parts:
            return ""
        cmd = parts[0].split("@", 1)[0].lower()
        is_admin = int(user_id) in self.admin_ids

        if cmd in ("/start", "/help"):
            lines = [
                "RenikAI Cloud Bot",
                "/limits - посмотреть ваш дневной лимит токенов",
                "/mykey - статус ваших ключей",
            ]
            if is_admin:
                lines.extend([
                    "",
                    "Команды администратора:",
                    "/newkey <метка> [дневной_лимит] [rpm] [tg_id]",
                    "/ban <key_prefix>",
                    "/unban <key_prefix>",
                    "/stats",
                ])
            return "\n".join(lines)

        if cmd in ("/limits", "/mykey"):
            rows = await self.db.user_keys(user_id)
            if not rows:
                return "За вашим Telegram ID пока не закреплён виртуальный ключ sk-renik-..."
            out = ["Ваши ключи RenikAI:"]
            for row in rows:
                st = "ACTIVE" if row.get("is_active") else "BANNED"
                out.append(
                    f"- {row['key_prefix']} ({row.get('label') or '-'}) [{st}] · "
                    f"{row.get('tokens_used_day', 0)}/{row.get('daily_tokens', 0)} ток/день · {row.get('rpm_limit', 30)} RPM"
                )
            return "\n".join(out)

        if not is_admin:
            return "Недостаточно прав (команда только для администраторов)."

        if cmd == "/newkey":
            label = parts[1] if len(parts) > 1 else (username or f"tg-{user_id}")
            daily = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else 250000
            rpm = int(parts[3]) if len(parts) > 3 and parts[3].isdigit() else 30
            tg_id = int(parts[4]) if len(parts) > 4 and parts[4].lstrip("-").isdigit() else None
            raw, prefix = await self.db.issue_key(label=label, daily_tokens=daily, rpm_limit=rpm, telegram_id=tg_id)
            return (
                f"Создан виртуальный ключ ({prefix}):\n"
                f"{raw}\n"
                f"Метка: {label} · Лимит: {daily} ток/день, {rpm} RPM\n"
                f"Сохраните ключ сейчас — в базе хранится только SHA-256 хеш."
            )

        if cmd in ("/ban", "/unban"):
            if len(parts) < 2:
                return f"Использование: {cmd} <key_prefix>"
            active = cmd == "/unban"
            count = await self.db.set_active(parts[1], active)
            if not count:
                return f"Ключ {parts[1]} не найден."
            return f"Ключ {parts[1]} -> {'АКТИВИРОВАН' if active else 'ЗАБЛОКИРОВАН'}."

        if cmd == "/stats":
            rows = await self.db.summary_stats()
            if not rows:
                return "Ключи пока не созданы."
            lines = ["Топ ключей по расходу за день:"]
            for r in rows:
                st = "ON" if r.get("is_active") else "OFF"
                lines.append(
                    f"- {r['key_prefix']} ({r.get('label') or '-'}) [{st}]: "
                    f"{r.get('tokens_used_day', 0)}/{r.get('daily_tokens', 0)} ток · req={r.get('requests_total', 0)}"
                )
            return "\n".join(lines)

        return "Неизвестная команда. Отправьте /help."


async def _health_server(port: int) -> None:
    async def _client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        try:
            await reader.read(1024)
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
            await writer.drain()
        finally:
            writer.close()

    srv = await asyncio.start_server(_client, "0.0.0.0", port)
    async with srv:
        await srv.serve_forever()


async def _poll_forever() -> None:
    token = os.environ["TELEGRAM_BOT_TOKEN"].strip()
    db = BotSupabaseBridge(os.environ["SUPABASE_URL"], os.environ["SUPABASE_KEY"])
    handler = RenikAdminBotHandler(db, _parse_admins(os.environ.get("ADMIN_TELEGRAM_IDS", "")))
    api_base = f"https://api.telegram.org/bot{token}"
    offset = 0
    port = int(os.environ.get("PORT", "8000"))
    asyncio.create_task(_health_server(port))

    async with httpx.AsyncClient(timeout=40.0, trust_env=False) as cli:
        while True:
            try:
                r = await cli.get(f"{api_base}/getUpdates", params={"timeout": 30, "offset": offset})
                data = r.json()
                for upd in data.get("result") or []:
                    offset = max(offset, int(upd["update_id"]) + 1)
                    msg = upd.get("message") or {}
                    txt = msg.get("text")
                    chat_id = (msg.get("chat") or {}).get("id")
                    frm = msg.get("from") or {}
                    if not txt or not chat_id:
                        continue
                    reply = await handler.handle_message(int(frm.get("id") or 0), str(frm.get("username") or ""), txt)
                    if reply:
                        await cli.post(f"{api_base}/sendMessage", json={"chat_id": chat_id, "text": reply[:4000]})
            except Exception as exc:
                print(f"[koyeb-bot] poll error: {exc}", flush=True)
                await asyncio.sleep(3.0)


if __name__ == "__main__":
    asyncio.run(_poll_forever())
