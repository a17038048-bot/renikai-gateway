"""Pure async/sync backend services for RenikAI Hugging Face Spaces Gateway.

Zero FastAPI dependency at module import time so both the HF Docker server
and local pytest suites can exercise virtual-key auth, sliding-window RPM/TPM
limiting, Supabase persistence, Ed25519 signing, and GitHub private asset
resolution directly.
"""
from __future__ import annotations

import base64
from collections import deque
import hashlib
import hmac
import json
import os
import secrets
import time
from dataclasses import dataclass
from typing import Any, Deque, Dict, List, Optional, Tuple

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519


def hash_virtual_key(raw_key: str) -> str:
    return hashlib.sha256(str(raw_key or "").strip().encode("utf-8")).hexdigest().lower()


def generate_virtual_key(prefix: str = "sk-renik-") -> str:
    return prefix + secrets.token_urlsafe(24)


def key_display_prefix(raw_key: str) -> str:
    s = str(raw_key or "").strip()
    return (s[:14] + "...") if len(s) > 14 else s


def canonical_manifest_bytes(version: str, sha256_hex: str, mandatory: bool = False) -> bytes:
    payload = {
        "mandatory": bool(mandatory),
        "sha256": str(sha256_hex or "").strip().lower(),
        "version": str(version or "").strip().lstrip("vV"),
    }
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")


def sign_release_payload(private_key_b64: str, version: str, sha256_hex: str, mandatory: bool = False) -> str:
    priv = ed25519.Ed25519PrivateKey.from_private_bytes(base64.b64decode(private_key_b64.strip()))
    sig = priv.sign(canonical_manifest_bytes(version, sha256_hex, mandatory=mandatory))
    return base64.b64encode(sig).decode("ascii")


@dataclass
class MasterKeyPool:
    """Round-robin / failover pool of master provider API keys.
    
    Accepts comma-, semicolon-, or newline-separated keys in MASTER_API_KEY.
    Rotates keys across requests to spread quota/rate-limits and automatically
    skips keys experiencing 429 (Rate Limit) or 401/403 errors with a temporary cooldown.
    """
    keys: List[str]
    cooldown_seconds: float = 60.0

    def __post_init__(self):
        self._index: int = 0
        self._disabled_until: Dict[str, float] = {}

    @classmethod
    def from_env_string(cls, raw: str) -> "MasterKeyPool":
        cleaned: List[str] = []
        for line in str(raw or "").replace(";", "\n").replace(",", "\n").splitlines():
            item = line.strip()
            if item and item not in cleaned:
                cleaned.append(item)
        return cls(keys=cleaned)

    def get_candidate_keys(self) -> List[str]:
        if not self.keys:
            return []
        now = time.time()
        # Filter out keys in cooldown
        healthy = [k for k in self.keys if self._disabled_until.get(k, 0.0) <= now]
        if not healthy:
            # If all are cooling down, return all so we still attempt a request
            healthy = list(self.keys)

        # Rotate healthy keys to distribute load
        start = self._index % len(healthy)
        self._index = (self._index + 1) % max(1, len(healthy))
        return healthy[start:] + healthy[:start]

    def report_status(self, key: str, status_code: int):
        now = time.time()
        if status_code in (429, 401, 403, 503):
            # Backoff this key for 60 seconds
            self._disabled_until[key] = now + self.cooldown_seconds
        elif 200 <= status_code < 400:
            self._disabled_until.pop(key, None)


RANKS_CONFIG: Dict[str, Dict[str, Any]] = {
    "owner": {"title": "👑 Владелец", "daily_tokens": 0, "rpm_limit": 120, "tpm_limit": 240000},
    "admin": {"title": "🛡️ Админ", "daily_tokens": 0, "rpm_limit": 90, "tpm_limit": 180000},
    "tester": {"title": "🧪 Тестер", "daily_tokens": 500000, "rpm_limit": 60, "tpm_limit": 120000},
    "premium": {"title": "💎 Премиум", "daily_tokens": 1000000, "rpm_limit": 60, "tpm_limit": 120000},
    "user": {"title": "👤 Пользователь", "daily_tokens": 250000, "rpm_limit": 30, "tpm_limit": 60000},
}


def infer_rank_from_limits(daily_tokens: int, rpm_limit: int, telegram_id: Optional[int] = None, owner_ids: Optional[set] = None) -> str:
    if telegram_id is not None and owner_ids and int(telegram_id) in owner_ids:
        return "owner"
    if int(daily_tokens or 0) == 0:
        return "owner" if int(rpm_limit or 0) >= 120 else "admin"
    if int(daily_tokens or 0) >= 900000:
        return "premium"
    if int(daily_tokens or 0) >= 450000 and int(rpm_limit or 0) >= 55:
        return "tester"
    return "user"


PROVIDER_BASE_URLS: Dict[str, str] = {
    "openrouter": "https://openrouter.ai/api/v1",
    "nvidia": "https://integrate.api.nvidia.com/v1",
    "gemini": "https://generativelanguage.googleapis.com/v1beta/openai",
    "openai": "https://api.openai.com/v1",
    "deepseek": "https://api.deepseek.com/v1",
    "custom": "",
}

MODEL_PRESETS: Dict[str, Dict[str, Any]] = {
    "renik_aliases": {
        "title": "RenikAI Модели (Свои ID -> Провайдеры)",
        "provider": "openrouter",
        "models": [
            {"display_name": "Renik Auto", "model_id": "renik/auto", "provider": "openrouter", "upstream_model": "openrouter/free"},
            {"display_name": "Renik Coder Pro", "model_id": "renik/coder-pro", "provider": "openrouter", "upstream_model": "qwen/qwen-2.5-coder-32b-instruct:free"},
            {"display_name": "Renik Think R1", "model_id": "renik/think-r1", "provider": "openrouter", "upstream_model": "deepseek/deepseek-r1:free"},
            {"display_name": "Renik NVIDIA 70B", "model_id": "renik/nvidia-70b", "provider": "nvidia", "upstream_model": "meta/llama-3.3-70b-instruct"},
            {"display_name": "Renik Gemini Flash", "model_id": "renik/gemini-flash", "provider": "gemini", "upstream_model": "gemini-2.5-flash"},
            {"display_name": "Renik Vision Pro", "model_id": "renik/vision", "provider": "gemini", "upstream_model": "gemini-2.5-pro"},
        ],
    },
    "renik_coding_pack": {
        "title": "Пакет для кодинга (IDE / Antigravity / ZCode)",
        "provider": "openrouter",
        "models": [
            {"display_name": "Renik Code Architect", "model_id": "renik/code-architect", "provider": "openrouter", "upstream_model": "anthropic/claude-3.7-sonnet"},
            {"display_name": "Renik Coder Fast", "model_id": "renik/coder-fast", "provider": "openrouter", "upstream_model": "qwen/qwen-2.5-coder-32b-instruct:free"},
            {"display_name": "Renik DeepSeek Coder", "model_id": "renik/deepseek-code", "provider": "deepseek", "upstream_model": "deepseek-chat"},
            {"display_name": "Renik Reasoning R1", "model_id": "renik/reasoner", "provider": "deepseek", "upstream_model": "deepseek-reasoner"},
        ],
    },
    "renik_fast_chat": {
        "title": "Быстрый чат и Telegram-бот (Low Latency)",
        "provider": "gemini",
        "models": [
            {"display_name": "Renik Chat Flash", "model_id": "renik/chat-fast", "provider": "gemini", "upstream_model": "gemini-2.5-flash"},
            {"display_name": "Renik Chat Lite", "model_id": "renik/chat-lite", "provider": "gemini", "upstream_model": "gemini-2.0-flash"},
            {"display_name": "Renik Chat Free", "model_id": "renik/chat-free", "provider": "openrouter", "upstream_model": "deepseek/deepseek-chat-v3-0324:free"},
        ],
    },
    "deepseek": {
        "title": "DeepSeek Direct (V3 + R1)",
        "provider": "deepseek",
        "models": [
            {"display_name": "DeepSeek V3 (Chat)", "model_id": "deepseek-chat"},
            {"display_name": "DeepSeek R1 (Reasoner)", "model_id": "deepseek-reasoner"},
        ],
    },
    "openrouter_free": {
        "title": "OpenRouter Free (Топ бесплатных)",
        "provider": "openrouter",
        "models": [
            {"display_name": "OpenRouter Free (Auto)", "model_id": "openrouter/free"},
            {"display_name": "DeepSeek R1 (Free)", "model_id": "deepseek/deepseek-r1:free"},
            {"display_name": "DeepSeek V3 (Free)", "model_id": "deepseek/deepseek-chat-v3-0324:free"},
            {"display_name": "Llama 3.3 70B (Free)", "model_id": "meta-llama/llama-3.3-70b-instruct:free"},
            {"display_name": "Qwen 2.5 Coder 32B (Free)", "model_id": "qwen/qwen-2.5-coder-32b-instruct:free"},
        ],
    },
    "nvidia": {
        "title": "NVIDIA NIM (Бесплатные/облачные)",
        "provider": "nvidia",
        "models": [
            {"display_name": "Llama 3.3 70B (NVIDIA)", "model_id": "meta/llama-3.3-70b-instruct"},
            {"display_name": "DeepSeek R1 (NVIDIA)", "model_id": "deepseek-ai/deepseek-r1"},
            {"display_name": "Nemotron 70B (NVIDIA)", "model_id": "nvidia/llama-3.1-nemotron-70b-instruct"},
        ],
    },
    "openrouter_top": {
        "title": "OpenRouter Pro (Топ платных/премиум)",
        "provider": "openrouter",
        "models": [
            {"display_name": "Claude 3.7 Sonnet", "model_id": "anthropic/claude-3.7-sonnet"},
            {"display_name": "GPT-4o", "model_id": "openai/gpt-4o"},
            {"display_name": "Gemini 2.5 Pro", "model_id": "google/gemini-2.5-pro-preview"},
            {"display_name": "Gemini 2.5 Flash", "model_id": "google/gemini-2.5-flash"},
            {"display_name": "DeepSeek V3", "model_id": "deepseek/deepseek-chat"},
        ],
    },
    "gemini": {
        "title": "Google Gemini (Прямой API)",
        "provider": "gemini",
        "models": [
            {"display_name": "Gemini 2.5 Pro", "model_id": "gemini-2.5-pro"},
            {"display_name": "Gemini 2.5 Flash", "model_id": "gemini-2.5-flash"},
            {"display_name": "Gemini 2.0 Flash", "model_id": "gemini-2.0-flash"},
        ],
    },
    "openai": {
        "title": "OpenAI GPT",
        "provider": "openai",
        "models": [
            {"display_name": "GPT-4o", "model_id": "gpt-4o"},
            {"display_name": "GPT-4o Mini", "model_id": "gpt-4o-mini"},
            {"display_name": "o3-mini", "model_id": "o3-mini"},
        ],
    },
}


class AuthRateLimiter:
    """In-memory brute-force protection for login/admin endpoints."""

    def __init__(self, max_attempts: int = 6, window_sec: float = 300.0):
        self.max_attempts = max_attempts
        self.window_sec = window_sec
        self._failures: Dict[str, Deque[float]] = {}

    def check_allowed(self, ip: str) -> Tuple[bool, int]:
        now = time.time()
        q = self._failures.setdefault(ip, deque())
        while q and (now - q[0]) > self.window_sec:
            q.popleft()
        if len(q) >= self.max_attempts:
            retry_after = int(max(1, self.window_sec - (now - q[0])))
            return False, retry_after
        return True, 0

    def record_failure(self, ip: str) -> None:
        now = time.time()
        q = self._failures.setdefault(ip, deque())
        q.append(now)

    def reset(self, ip: str) -> None:
        self._failures.pop(ip, None)


@dataclass
class ProviderKeyRecord:
    id: str
    label: str
    provider: str
    base_url: str
    api_key: str
    assigned_telegram_id: Optional[int] = None
    assigned_username: str = ""
    assigned_rank: str = ""
    is_active: bool = True
    pool_name: str = ""


@dataclass
class RouteCandidate:
    base_url: str
    api_key: str
    upstream_model: str
    provider: str = ""
    source: str = ""


_ROUTE_SEP = " ::rr::"


def _encode_key_assignment(rank: str = "", username: str = "", pool_name: str = "") -> str:
    rk = str(rank or "").strip().lower()
    un = str(username or "").strip().lstrip("@")
    pl = str(pool_name or "").strip().replace("|", "-")
    parts: List[str] = []
    if pl:
        parts.append(f"pool:{pl}")
    if rk:
        parts.append(f"rank:{rk}")
    elif un and pl:
        parts.append(f"user:{un}")
    if parts:
        return "|".join(parts)
    return un


def _decode_key_assignment(raw_username: Any, assigned_telegram_id: Any) -> Tuple[str, str, str]:
    """Return `(pool_name, assigned_rank, clean_username)`."""
    au = str(raw_username or "").strip()
    if "|" in au or au.startswith(("pool:", "rank:", "user:")):
        pool, rk, un = "", "", ""
        for token in au.split("|"):
            if token.startswith("pool:"):
                pool = token[5:].strip()
            elif token.startswith("rank:") and assigned_telegram_id is None:
                rk = token[5:].strip().lower()
            elif token.startswith("user:"):
                un = token[5:].strip()
        return pool, rk, un
    return "", "", au


def _pack_model_display(
    display_name: str,
    upstream_model: str = "",
    assigned_rank: str = "",
    multikey_pool: str = "",
    key_id: str = "",
    base_url: str = "",
) -> str:
    clean_name = str(display_name or "").split(_ROUTE_SEP, 1)[0].strip()[:80]
    meta: Dict[str, str] = {}
    if str(upstream_model or "").strip():
        meta["u"] = str(upstream_model).strip()
    if str(assigned_rank or "").strip():
        meta["rk"] = str(assigned_rank).strip().lower()
    if str(multikey_pool or "").strip():
        meta["mk"] = str(multikey_pool).strip()
    if str(key_id or "").strip():
        meta["pk"] = str(key_id).strip()
    if str(base_url or "").strip():
        meta["bu"] = str(base_url).strip().rstrip("/")
    if not meta:
        return clean_name
    return f"{clean_name}{_ROUTE_SEP}{json.dumps(meta, ensure_ascii=False, separators=(',', ':'))}"


def _unpack_model_row(row: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(row or {})
    raw_disp = str(out.get("display_name") or "")
    meta: Dict[str, Any] = {}
    if _ROUTE_SEP in raw_disp:
        base_disp, raw_meta = raw_disp.split(_ROUTE_SEP, 1)
        out["display_name"] = base_disp.strip() or str(out.get("model_id") or "")
        try:
            meta = json.loads(raw_meta)
            if not isinstance(meta, dict):
                meta = {}
        except Exception:
            meta = {}
    raw_prov = str(out.get("provider") or "openrouter").strip().lower()
    clean_prov = raw_prov.split("#", 1)[0]
    out["provider_slot"] = raw_prov
    out["provider"] = clean_prov
    out["upstream_model"] = str(meta.get("u") or out.get("upstream_model") or "").strip()
    out["assigned_rank"] = str(meta.get("rk") or out.get("assigned_rank") or "").strip().lower()
    out["multikey_pool"] = str(meta.get("mk") or out.get("multikey_pool") or "").strip()
    out["key_id"] = str(meta.get("pk") or out.get("key_id") or "").strip()
    out["base_url"] = str(meta.get("bu") or out.get("base_url") or PROVIDER_BASE_URLS.get(clean_prov) or "").strip().rstrip("/")
    return out


@dataclass
class VirtualKeyRecord:
    key_hash: str
    key_prefix: str
    label: str = ""
    telegram_id: Optional[int] = None
    is_active: bool = True
    rpm_limit: int = 30
    tpm_limit: int = 60000
    daily_tokens: int = 250000
    tokens_used_day: int = 0
    tokens_total: int = 0
    requests_total: int = 0


class SlidingWindowLimiter:
    """Thread-safe / single-process sliding-window RPM & TPM limiter per key hash."""

    def __init__(self, window_sec: float = 60.0):
        self.window_sec = float(window_sec)
        self._reqs: Dict[str, Deque[float]] = {}
        self._toks: Dict[str, Deque[Tuple[float, int]]] = {}

    def check_and_consume(
        self,
        key_hash: str,
        rpm_limit: int,
        tpm_limit: int,
        est_tokens: int = 1,
        now: Optional[float] = None,
    ) -> Tuple[bool, str]:
        ts = float(now if now is not None else time.monotonic())
        cutoff = ts - self.window_sec

        rq = self._reqs.setdefault(key_hash, deque())
        while rq and rq[0] <= cutoff:
            rq.popleft()
        if rpm_limit > 0 and len(rq) >= rpm_limit:
            return False, f"RPM limit exceeded ({len(rq)}/{rpm_limit} per minute)"

        tq = self._toks.setdefault(key_hash, deque())
        while tq and tq[0][0] <= cutoff:
            tq.popleft()
        used_tpm = sum(v for _, v in tq)
        if tpm_limit > 0 and (used_tpm + max(0, est_tokens)) > tpm_limit:
            return False, f"TPM limit exceeded ({used_tpm}/{tpm_limit} tokens/min)"

        rq.append(ts)
        tq.append((ts, max(0, int(est_tokens))))
        return True, ""


class SupabaseRestClient:
    """Lightweight async Supabase PostgREST / RPC client (zero heavy SDK overhead)."""

    def __init__(self, base_url: str, service_role_key: str, transport: Optional[httpx.AsyncBaseTransport] = None):
        self.base_url = str(base_url or "").strip().rstrip("/")
        self.service_key = str(service_role_key or "").strip()
        self._transport = transport

    @property
    def configured(self) -> bool:
        return bool(self.base_url and self.service_key)

    def _headers(self, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        h = {
            "apikey": self.service_key,
            "Authorization": f"Bearer {self.service_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if extra:
            h.update(extra)
        return h

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            timeout=httpx.Timeout(12.0),
            trust_env=False,
            transport=self._transport,
        )

    async def get_key(self, raw_key: str) -> Optional[VirtualKeyRecord]:
        kh = hash_virtual_key(raw_key)
        url = f"{self.base_url}/rest/v1/virtual_keys?key_hash=eq.{kh}&select=*"
        async with self._client() as cli:
            r = await cli.get(url, headers=self._headers())
            r.raise_for_status()
            rows = r.json()
        if not rows:
            return None
        row = rows[0]
        return VirtualKeyRecord(
            key_hash=row["key_hash"],
            key_prefix=row.get("key_prefix", ""),
            label=row.get("label", ""),
            telegram_id=row.get("telegram_id"),
            is_active=bool(row.get("is_active", True)),
            rpm_limit=int(row.get("rpm_limit") or 30),
            tpm_limit=int(row.get("tpm_limit") or 60000),
            daily_tokens=int(row.get("daily_tokens") or 250000),
            tokens_used_day=int(row.get("tokens_used_day") or 0),
            tokens_total=int(row.get("tokens_total") or 0),
            requests_total=int(row.get("requests_total") or 0),
        )

    async def create_key(
        self,
        label: str = "",
        rpm_limit: int = 30,
        tpm_limit: int = 60000,
        daily_tokens: int = 250000,
        telegram_id: Optional[int] = None,
    ) -> Tuple[str, VirtualKeyRecord]:
        raw = generate_virtual_key()
        kh = hash_virtual_key(raw)
        kp = key_display_prefix(raw)
        payload = {
            "key_hash": kh,
            "key_prefix": kp,
            "label": label[:80],
            "telegram_id": telegram_id,
            "is_active": True,
            "rpm_limit": int(rpm_limit),
            "tpm_limit": int(tpm_limit),
            "daily_tokens": int(daily_tokens),
        }
        url = f"{self.base_url}/rest/v1/virtual_keys"
        async with self._client() as cli:
            r = await cli.post(
                url,
                headers=self._headers({"Prefer": "return=representation"}),
                json=payload,
            )
            r.raise_for_status()
        rec = VirtualKeyRecord(
            key_hash=kh,
            key_prefix=kp,
            label=label[:80],
            telegram_id=telegram_id,
            rpm_limit=int(rpm_limit),
            tpm_limit=int(tpm_limit),
            daily_tokens=int(daily_tokens),
        )
        return raw, rec

    async def set_key_active(self, key_prefix_or_hash: str, active: bool) -> int:
        col = "key_hash" if len(key_prefix_or_hash) == 64 else "key_prefix"
        val = key_prefix_or_hash.strip()
        url = f"{self.base_url}/rest/v1/virtual_keys?{col}=eq.{val}"
        async with self._client() as cli:
            r = await cli.patch(
                url,
                headers=self._headers({"Prefer": "return=representation"}),
                json={"is_active": bool(active)},
            )
            r.raise_for_status()
            rows = r.json()
        return len(rows or [])

    async def delete_key(self, key_prefix_or_hash: str) -> None:
        col = "key_hash" if len(key_prefix_or_hash) == 64 else "key_prefix"
        val = key_prefix_or_hash.strip()
        url = f"{self.base_url}/rest/v1/virtual_keys?{col}=eq.{val}"
        async with self._client() as cli:
            r = await cli.delete(url, headers=self._headers())
            r.raise_for_status()

    async def set_user_rank(self, key_prefix_or_hash: str, rank: str) -> Dict[str, Any]:
        spec = RANKS_CONFIG.get(str(rank or "user").lower(), RANKS_CONFIG["user"])
        col = "key_hash" if len(key_prefix_or_hash) == 64 else "key_prefix"
        val = key_prefix_or_hash.strip()
        url = f"{self.base_url}/rest/v1/virtual_keys?{col}=eq.{val}"
        payload = {
            "daily_tokens": int(spec["daily_tokens"]),
            "rpm_limit": int(spec["rpm_limit"]),
            "tpm_limit": int(spec["tpm_limit"]),
        }
        async with self._client() as cli:
            r = await cli.patch(
                url,
                headers=self._headers({"Prefer": "return=representation"}),
                json=payload,
            )
            r.raise_for_status()
            rows = r.json() or []
        return rows[0] if rows else {}

    async def record_usage(
        self,
        key_hash: str,
        key_prefix: str,
        model: str,
        prompt_tokens: int,
        completion_tokens: int,
        status_code: int = 200,
    ) -> None:
        total = max(0, int(prompt_tokens) + int(completion_tokens))
        async with self._client() as cli:
            await cli.post(
                f"{self.base_url}/rest/v1/rpc/record_virtual_key_usage",
                headers=self._headers(),
                json={"p_key_hash": key_hash, "p_delta_tokens": total},
            )
            await cli.post(
                f"{self.base_url}/rest/v1/usage_logs",
                headers=self._headers(),
                json={
                    "key_prefix": key_prefix,
                    "model": str(model or "unknown")[:100],
                    "prompt_tokens": int(prompt_tokens),
                    "completion_tokens": int(completion_tokens),
                    "total_tokens": total,
                    "status_code": int(status_code),
                },
            )

    async def list_keys(self, limit: int = 100) -> List[Dict[str, Any]]:
        url = f"{self.base_url}/rest/v1/virtual_keys?select=key_prefix,label,telegram_id,is_active,rpm_limit,tpm_limit,daily_tokens,tokens_used_day,tokens_total,requests_total,last_used_at&order=created_at.desc&limit={int(limit)}"
        async with self._client() as cli:
            r = await cli.get(url, headers=self._headers())
            r.raise_for_status()
            return list(r.json() or [])

    # ── Provider API Keys & Multi-Key Pools (managed via Web Admin) ──
    async def list_provider_keys(self) -> List[Dict[str, Any]]:
        url = f"{self.base_url}/rest/v1/provider_keys?select=id,label,provider,base_url,api_key,assigned_telegram_id,assigned_username,is_active,requests_count,last_error,created_at&order=created_at.desc"
        async with self._client() as cli:
            r = await cli.get(url, headers=self._headers())
            if r.status_code == 404:
                return []
            r.raise_for_status()
            rows = list(r.json() or [])
        out_rows: List[Dict[str, Any]] = []
        for raw_row in rows:
            row = dict(raw_row or {})
            raw_k = str(row.get("api_key") or "")
            row["api_key_masked"] = (raw_k[:10] + "..." + raw_k[-4:]) if len(raw_k) > 16 else "***"
            row.pop("api_key", None)
            pool, rk, un = _decode_key_assignment(row.get("assigned_username"), row.get("assigned_telegram_id"))
            row["pool_name"] = pool
            row["assigned_rank"] = rk
            row["assigned_username"] = un
            out_rows.append(row)
        return out_rows

    async def list_multikey_pools(self) -> List[Dict[str, Any]]:
        keys = await self.list_provider_keys()
        pools: Dict[str, Dict[str, Any]] = {}
        for k in keys:
            pname = str(k.get("pool_name") or "").strip()
            if not pname:
                continue
            entry = pools.get(pname)
            if entry is None:
                entry = {
                    "pool_name": pname,
                    "provider": k.get("provider") or "openrouter",
                    "base_url": k.get("base_url") or PROVIDER_BASE_URLS.get(str(k.get("provider") or "openrouter"), ""),
                    "assigned_rank": k.get("assigned_rank") or "",
                    "assigned_telegram_id": k.get("assigned_telegram_id"),
                    "total_keys": 0,
                    "active_keys": 0,
                    "is_active": False,
                    "keys": [],
                }
                pools[pname] = entry
            entry["total_keys"] += 1
            if k.get("is_active", True):
                entry["active_keys"] += 1
                entry["is_active"] = True
            entry["keys"].append(k)
        return sorted(pools.values(), key=lambda x: x["pool_name"].lower())

    async def add_provider_key(
        self,
        api_key: str,
        label: str = "",
        provider: str = "openrouter",
        base_url: str = "",
        assigned_telegram_id: Optional[int] = None,
        assigned_username: str = "",
        assigned_rank: str = "",
        pool_name: str = "",
    ) -> Dict[str, Any]:
        prov = str(provider or "openrouter").strip().lower()
        resolved_base = str(base_url or PROVIDER_BASE_URLS.get(prov) or PROVIDER_BASE_URLS["openrouter"]).strip().rstrip("/")
        stored_user = _encode_key_assignment(
            rank=assigned_rank if assigned_telegram_id is None else "",
            username=assigned_username,
            pool_name=pool_name,
        )
        payload = {
            "label": str(label or pool_name or prov)[:80],
            "provider": prov,
            "base_url": resolved_base,
            "api_key": str(api_key).strip(),
            "assigned_telegram_id": assigned_telegram_id,
            "assigned_username": stored_user,
            "is_active": True,
        }
        async with self._client() as cli:
            r = await cli.post(
                f"{self.base_url}/rest/v1/provider_keys",
                headers=self._headers({"Prefer": "return=representation"}),
                json=payload,
            )
            r.raise_for_status()
            rows = r.json() or []
        return rows[0] if rows else {}

    async def add_multikey_pool(
        self,
        pool_name: str,
        api_keys: List[str],
        provider: str = "openrouter",
        base_url: str = "",
        assigned_rank: str = "",
        assigned_telegram_id: Optional[int] = None,
    ) -> int:
        clean_pool = str(pool_name or "").strip().replace("|", "-")
        if not clean_pool:
            clean_pool = f"{provider}-pool"
        cleaned_keys: List[str] = []
        for raw in api_keys:
            for part in str(raw or "").replace(";", "\n").replace(",", "\n").splitlines():
                k = part.strip()
                if k and k not in cleaned_keys:
                    cleaned_keys.append(k)
        added = 0
        for idx, k in enumerate(cleaned_keys, 1):
            await self.add_provider_key(
                api_key=k,
                label=f"{clean_pool} #{idx}",
                provider=provider,
                base_url=base_url,
                assigned_telegram_id=assigned_telegram_id,
                assigned_rank=assigned_rank,
                pool_name=clean_pool,
            )
            added += 1
        return added

    async def toggle_multikey_pool(self, pool_name: str, is_active: bool) -> int:
        keys = await self.list_provider_keys()
        count = 0
        for k in keys:
            if k.get("pool_name") == pool_name:
                count += await self.toggle_provider_key(str(k["id"]), is_active)
        return count

    async def delete_multikey_pool(self, pool_name: str) -> int:
        keys = await self.list_provider_keys()
        count = 0
        for k in keys:
            if k.get("pool_name") == pool_name:
                await self.delete_provider_key(str(k["id"]))
                count += 1
        return count

    async def toggle_provider_key(self, key_id: str, is_active: bool) -> int:
        async with self._client() as cli:
            r = await cli.patch(
                f"{self.base_url}/rest/v1/provider_keys?id=eq.{key_id}",
                headers=self._headers({"Prefer": "return=representation"}),
                json={"is_active": bool(is_active)},
            )
            r.raise_for_status()
            return len(r.json() or [])

    async def delete_provider_key(self, key_id: str) -> None:
        async with self._client() as cli:
            r = await cli.delete(
                f"{self.base_url}/rest/v1/provider_keys?id=eq.{key_id}",
                headers=self._headers(),
            )
            r.raise_for_status()

    async def _fetch_active_provider_records(self) -> List[ProviderKeyRecord]:
        url = f"{self.base_url}/rest/v1/provider_keys?is_active=eq.true&select=*&order=created_at.asc"
        try:
            async with self._client() as cli:
                r = await cli.get(url, headers=self._headers())
                if r.status_code >= 400:
                    return []
                rows = list(r.json() or [])
        except Exception:
            return []
        out: List[ProviderKeyRecord] = []
        for row in rows:
            pool, rk, un = _decode_key_assignment(row.get("assigned_username"), row.get("assigned_telegram_id"))
            rec = ProviderKeyRecord(
                id=str(row["id"]),
                label=str(row.get("label") or ""),
                provider=str(row.get("provider") or "openrouter"),
                base_url=str(row.get("base_url") or PROVIDER_BASE_URLS["openrouter"]).rstrip("/"),
                api_key=str(row.get("api_key") or "").strip(),
                assigned_telegram_id=row.get("assigned_telegram_id"),
                assigned_username=un,
                assigned_rank=rk,
                is_active=bool(row.get("is_active", True)),
                pool_name=pool,
            )
            if rec.api_key:
                out.append(rec)
        return out

    async def resolve_provider_keys_for_user(
        self,
        telegram_id: Optional[int] = None,
        user_rank: str = "user",
    ) -> List[ProviderKeyRecord]:
        """Return active provider keys: personal -> rank-specific -> shared pool."""
        rows = await self._fetch_active_provider_records()
        personal: List[ProviderKeyRecord] = []
        by_rank: List[ProviderKeyRecord] = []
        shared: List[ProviderKeyRecord] = []
        rk_target = str(user_rank or "user").strip().lower()
        for rec in rows:
            if telegram_id is not None and rec.assigned_telegram_id == telegram_id:
                personal.append(rec)
            elif rec.assigned_rank and rec.assigned_rank == rk_target:
                by_rank.append(rec)
            elif rec.assigned_telegram_id is None and not rec.assigned_rank:
                shared.append(rec)
        return personal + by_rank + shared

    # ── Gateway Models, Custom Aliases & Presets ──
    async def list_models(self) -> List[Dict[str, Any]]:
        url = f"{self.base_url}/rest/v1/gateway_models?select=*&order=created_at.desc"
        try:
            async with self._client() as cli:
                r = await cli.get(url, headers=self._headers())
                if r.status_code == 404:
                    return []
                r.raise_for_status()
                raw_rows = list(r.json() or [])
                return [_unpack_model_row(row) for row in raw_rows]
        except Exception:
            return []

    async def add_model(
        self,
        display_name: str,
        model_id: str,
        provider: str = "openrouter",
        assigned_telegram_id: Optional[int] = None,
        upstream_model: str = "",
        assigned_rank: str = "",
        multikey_pool: str = "",
        key_id: str = "",
        inline_api_key: str = "",
        base_url: str = "",
        route_slot: str = "",
    ) -> Dict[str, Any]:
        prov_clean = str(provider or "openrouter").strip().lower().split("#", 1)[0]
        resolved_key_id = str(key_id or "").strip()
        if str(inline_api_key or "").strip():
            added_pk = await self.add_provider_key(
                api_key=str(inline_api_key).strip(),
                label=f"route:{str(model_id).strip()[:32]}",
                provider=prov_clean,
                base_url=base_url,
                assigned_telegram_id=assigned_telegram_id,
                assigned_rank=assigned_rank,
            )
            if added_pk and added_pk.get("id"):
                resolved_key_id = str(added_pk["id"])

        slot_tag = str(route_slot or "").strip()
        if not slot_tag and (assigned_rank or multikey_pool or upstream_model):
            # Preserve Supabase unique(model_id, provider, assigned_telegram_id) per route variant
            raw_sig = f"{upstream_model}|{assigned_rank}|{multikey_pool}|{resolved_key_id}"
            slot_tag = hashlib.sha1(raw_sig.encode("utf-8")).hexdigest()[:6]
        prov_stored = f"{prov_clean}#{slot_tag}" if slot_tag else prov_clean

        packed_disp = _pack_model_display(
            display_name=str(display_name or model_id).strip(),
            upstream_model=upstream_model,
            assigned_rank=assigned_rank,
            multikey_pool=multikey_pool,
            key_id=resolved_key_id,
            base_url=base_url,
        )
        payload = {
            "display_name": packed_disp,
            "model_id": str(model_id).strip(),
            "provider": prov_stored,
            "assigned_telegram_id": assigned_telegram_id,
            "is_active": True,
        }
        async with self._client() as cli:
            r = await cli.post(
                f"{self.base_url}/rest/v1/gateway_models",
                headers=self._headers({"Prefer": "resolution=merge-duplicates,return=representation"}),
                json=payload,
            )
            r.raise_for_status()
            rows = r.json() or []
        return _unpack_model_row(rows[0]) if rows else {}

    async def add_models_batch(self, items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        saved: List[Dict[str, Any]] = []
        for idx, item in enumerate(items or []):
            mid = str(item.get("model_id") or "").strip()
            if not mid:
                continue
            tg_raw = str(item.get("assigned_telegram_id") or "").strip()
            tg_id = int(tg_raw) if tg_raw.isdigit() else None
            row = await self.add_model(
                display_name=str(item.get("display_name") or mid),
                model_id=mid,
                provider=str(item.get("provider") or "openrouter"),
                assigned_telegram_id=tg_id,
                upstream_model=str(item.get("upstream_model") or ""),
                assigned_rank=str(item.get("assigned_rank") or ""),
                multikey_pool=str(item.get("multikey_pool") or ""),
                key_id=str(item.get("key_id") or ""),
                inline_api_key=str(item.get("inline_api_key") or ""),
                base_url=str(item.get("base_url") or ""),
                route_slot=str(item.get("route_slot") or f"c{idx}_{secrets.token_hex(2)}"),
            )
            if row:
                saved.append(row)
        return saved

    async def apply_model_preset(
        self,
        preset_key: str,
        assigned_telegram_id: Optional[int] = None,
        assigned_rank: str = "",
        multikey_pool: str = "",
    ) -> int:
        preset = MODEL_PRESETS.get(preset_key)
        if not preset:
            raise ValueError(f"Unknown preset: {preset_key}")
        count = 0
        default_prov = preset["provider"]
        for m in preset["models"]:
            await self.add_model(
                display_name=m["display_name"],
                model_id=m["model_id"],
                provider=str(m.get("provider") or default_prov),
                assigned_telegram_id=assigned_telegram_id,
                upstream_model=str(m.get("upstream_model") or ""),
                assigned_rank=assigned_rank,
                multikey_pool=multikey_pool,
            )
            count += 1
        return count

    async def toggle_model(self, model_uuid: str, is_active: bool) -> int:
        async with self._client() as cli:
            r = await cli.patch(
                f"{self.base_url}/rest/v1/gateway_models?id=eq.{model_uuid}",
                headers=self._headers({"Prefer": "return=representation"}),
                json={"is_active": bool(is_active)},
            )
            r.raise_for_status()
            return len(r.json() or [])

    async def update_model(
        self,
        model_uuid: str,
        display_name: Optional[str] = None,
        model_id: Optional[str] = None,
        provider: Optional[str] = None,
        assigned_telegram_id: Optional[int] = None,
        clear_assigned: bool = False,
        upstream_model: Optional[str] = None,
        assigned_rank: Optional[str] = None,
        multikey_pool: Optional[str] = None,
        key_id: Optional[str] = None,
        inline_api_key: Optional[str] = None,
        base_url: Optional[str] = None,
    ) -> Dict[str, Any]:
        existing = next((m for m in await self.list_models() if str(m.get("id")) == str(model_uuid)), {})
        payload: Dict[str, Any] = {}
        new_disp = display_name.strip() if display_name is not None and display_name.strip() else str(existing.get("display_name") or model_id or "")
        new_prov = str(provider if provider is not None and provider.strip() else existing.get("provider") or "openrouter").strip().lower().split("#", 1)[0]
        new_up = upstream_model if upstream_model is not None else str(existing.get("upstream_model") or "")
        new_rk = assigned_rank if assigned_rank is not None else str(existing.get("assigned_rank") or "")
        new_mk = multikey_pool if multikey_pool is not None else str(existing.get("multikey_pool") or "")
        new_pk = key_id if key_id is not None else str(existing.get("key_id") or "")
        new_bu = base_url if base_url is not None else str(existing.get("base_url") or "")

        if inline_api_key is not None and inline_api_key.strip():
            added_pk = await self.add_provider_key(
                api_key=inline_api_key.strip(),
                label=f"route:{str(model_id or existing.get('model_id') or 'model')[:32]}",
                provider=new_prov,
                base_url=new_bu,
                assigned_telegram_id=assigned_telegram_id,
                assigned_rank=new_rk,
            )
            if added_pk and added_pk.get("id"):
                new_pk = str(added_pk["id"])

        payload["display_name"] = _pack_model_display(
            new_disp,
            upstream_model=new_up,
            assigned_rank=new_rk,
            multikey_pool=new_mk,
            key_id=new_pk,
            base_url=new_bu,
        )
        if model_id is not None and model_id.strip():
            payload["model_id"] = model_id.strip()
        if provider is not None and provider.strip():
            slot = existing.get("provider_slot", new_prov)
            if "#" in str(slot):
                payload["provider"] = f"{new_prov}#{str(slot).split('#', 1)[1]}"
            else:
                payload["provider"] = new_prov
        if clear_assigned:
            payload["assigned_telegram_id"] = None
        elif assigned_telegram_id is not None:
            payload["assigned_telegram_id"] = int(assigned_telegram_id)
        async with self._client() as cli:
            r = await cli.patch(
                f"{self.base_url}/rest/v1/gateway_models?id=eq.{model_uuid}",
                headers=self._headers({"Prefer": "return=representation"}),
                json=payload,
            )
            r.raise_for_status()
            rows = r.json() or []
        return _unpack_model_row(rows[0]) if rows else {}

    async def delete_model(self, model_uuid: str) -> None:
        async with self._client() as cli:
            r = await cli.delete(
                f"{self.base_url}/rest/v1/gateway_models?id=eq.{model_uuid}",
                headers=self._headers(),
            )
            r.raise_for_status()

    @staticmethod
    def _model_accessible(row: Dict[str, Any], telegram_id: Optional[int], user_rank: str) -> bool:
        target_tg = row.get("assigned_telegram_id")
        target_rk = str(row.get("assigned_rank") or "").strip().lower()
        rk_norm = str(user_rank or "user").strip().lower()
        if target_tg is not None:
            return telegram_id is not None and int(target_tg) == int(telegram_id)
        if target_rk:
            return target_rk == rk_norm
        return True

    async def resolve_models_for_user(
        self,
        telegram_id: Optional[int] = None,
        user_rank: str = "user",
    ) -> List[Dict[str, Any]]:
        all_rows = await self.list_models()
        result: List[Dict[str, Any]] = []
        seen_ids = set()
        for row in all_rows:
            if not row.get("is_active", True):
                continue
            if not self._model_accessible(row, telegram_id, user_rank):
                continue
            mid = str(row["model_id"])
            if mid in seen_ids:
                continue
            seen_ids.add(mid)
            result.append({
                "id": mid,
                "name": row["display_name"],
                "provider": row["provider"],
                "personal": row.get("assigned_telegram_id") is not None,
                "rank": row.get("assigned_rank") or "",
            })
        return result

    async def resolve_route_candidates(
        self,
        requested_model: str,
        telegram_id: Optional[int] = None,
        user_rank: str = "user",
        fallback_base: str = "https://openrouter.ai/api/v1",
        env_keys: Optional[List[str]] = None,
        master_pool: Optional[MasterKeyPool] = None,
    ) -> List[RouteCandidate]:
        """Resolve ordered upstream `(base_url, api_key, upstream_model)` candidates for a request."""
        req_clean = str(requested_model or "").strip()
        req_low = req_clean.lower()
        all_models = await self.list_models()
        all_keys = await self._fetch_active_provider_records()
        rk_norm = str(user_rank or "user").strip().lower()

        matching_rules = [
            m for m in all_models
            if m.get("is_active", True)
            and str(m.get("model_id") or "").strip().lower() == req_low
            and self._model_accessible(m, telegram_id, rk_norm)
        ]

        # Priority: personal TG ID -> specific rank -> shared all
        def _prio(m: Dict[str, Any]) -> Tuple[int, int]:
            has_tg = 0 if m.get("assigned_telegram_id") is not None else 1
            has_rk = 0 if m.get("assigned_rank") else 1
            return (has_tg, has_rk)

        matching_rules.sort(key=_prio)
        out: List[RouteCandidate] = []
        seen_pairs = set()

        def _order_by_health(records: List[ProviderKeyRecord]) -> List[ProviderKeyRecord]:
            if master_pool is None or not records:
                return records
            now = time.time()
            healthy = [r for r in records if master_pool._disabled_until.get(r.api_key, 0.0) <= now]
            unhealthy = [r for r in records if master_pool._disabled_until.get(r.api_key, 0.0) > now]
            if healthy:
                idx = master_pool._index % len(healthy)
                master_pool._index = (master_pool._index + 1) % max(1, len(healthy))
                healthy = healthy[idx:] + healthy[:idx]
            return healthy + unhealthy

        def _append(b_url: str, key: str, up_model: str, prov: str, src: str) -> None:
            pair = (b_url.rstrip("/"), key, up_model)
            if not b_url or not key or pair in seen_pairs:
                return
            seen_pairs.add(pair)
            out.append(RouteCandidate(base_url=b_url.rstrip("/"), api_key=key, upstream_model=up_model, provider=prov, source=src))

        key_by_id = {r.id: r for r in all_keys}

        for rule in matching_rules:
            prov = str(rule.get("provider") or "openrouter").lower()
            up_model = str(rule.get("upstream_model") or req_clean).strip() or req_clean
            rule_base = str(rule.get("base_url") or PROVIDER_BASE_URLS.get(prov) or fallback_base).strip().rstrip("/")
            target_pk = str(rule.get("key_id") or "").strip()
            target_mk = str(rule.get("multikey_pool") or "").strip()

            if target_pk and target_pk in key_by_id:
                rec = key_by_id[target_pk]
                _append(rule.get("base_url") or rec.base_url or rule_base, rec.api_key, up_model, prov, f"key:{rec.label}")

            if target_mk:
                pool_recs = [r for r in all_keys if r.pool_name == target_mk]
                for rec in _order_by_health(pool_recs):
                    _append(rule.get("base_url") or rec.base_url or rule_base, rec.api_key, up_model, prov, f"multikey:{target_mk}")

            if not target_pk and not target_mk:
                # Auto-pick active keys matching provider + user access
                prov_recs = [
                    r for r in all_keys
                    if r.provider.lower() == prov
                    and (
                        (telegram_id is not None and r.assigned_telegram_id == telegram_id)
                        or (r.assigned_rank and r.assigned_rank == rk_norm)
                        or (r.assigned_telegram_id is None and not r.assigned_rank)
                    )
                ]
                prov_recs.sort(key=lambda r: (0 if r.assigned_telegram_id is not None else 1, 0 if r.assigned_rank else 1))
                for rec in _order_by_health(prov_recs):
                    _append(rule.get("base_url") or rec.base_url or rule_base, rec.api_key, up_model, prov, f"prov:{prov}")

        # Fallback: standard provider key pool when no custom route rule matched
        if not out:
            user_keys = await self.resolve_provider_keys_for_user(telegram_id=telegram_id, user_rank=rk_norm)
            for rec in _order_by_health(user_keys):
                _append(rec.base_url or fallback_base, rec.api_key, req_clean, rec.provider, rec.label)
            for ek in (env_keys or []):
                _append(fallback_base, ek, req_clean, "env", "MASTER_API_KEY")

        return out

    # ── Telegram Registration / Login Exchange ──
    async def create_tg_auth_code(self, telegram_id: int, username: str = "", first_name: str = "") -> str:
        code = "".join(str(secrets.randbelow(10)) for _ in range(6))
        payload = {
            "code": code,
            "telegram_id": int(telegram_id),
            "username": str(username or "").lstrip("@"),
            "first_name": str(first_name or "")[:64],
            "used": False,
        }
        async with self._client() as cli:
            r = await cli.post(
                f"{self.base_url}/rest/v1/tg_auth_codes",
                headers=self._headers({"Prefer": "return=representation"}),
                json=payload,
            )
            r.raise_for_status()
        return code

    async def consume_tg_auth_code(self, code: str, identity: str = "") -> Optional[Dict[str, Any]]:
        clean = str(code or "").strip()
        if not clean:
            return None
        async with self._client() as cli:
            r = await cli.get(
                f"{self.base_url}/rest/v1/tg_auth_codes?code=eq.{clean}&used=eq.false&limit=1",
                headers=self._headers(),
            )
            r.raise_for_status()
            rows = r.json() or []
            if not rows:
                return None
            row = rows[0]
            ident = str(identity or "").strip().lstrip("@").lower()
            if not ident:
                return None
            tg_id_str = str(row.get("telegram_id") or "").strip()
            tg_user = str(row.get("username") or "").strip().lstrip("@").lower()
            if ident != tg_id_str and (not tg_user or ident != tg_user):
                return None
            exp_raw = str(row.get("expires_at") or "").strip()
            if exp_raw:
                try:
                    from datetime import datetime, timezone
                    exp_dt = datetime.fromisoformat(exp_raw.replace("Z", "+00:00"))
                    if exp_dt < datetime.now(timezone.utc):
                        return None
                except Exception:
                    pass
            await cli.patch(
                f"{self.base_url}/rest/v1/tg_auth_codes?code=eq.{clean}",
                headers=self._headers(),
                json={"used": True},
            )
        return row

    async def ensure_tg_user_registered(
        self,
        telegram_id: int,
        username: str = "",
        first_name: str = "",
        default_rank: str = "user",
    ) -> Dict[str, Any]:
        """Ensure a Telegram user has a row in virtual_keys so they immediately appear in Admin UI."""
        existing = await self.get_user_by_telegram_id(int(telegram_id))
        if existing:
            return existing
        spec = RANKS_CONFIG.get(default_rank, RANKS_CONFIG["user"])
        label = f"@{username}" if username else (first_name or f"tg_{telegram_id}")
        _, rec = await self.create_key(
            label=label,
            rpm_limit=int(spec["rpm_limit"]),
            tpm_limit=int(spec["tpm_limit"]),
            daily_tokens=int(spec["daily_tokens"]),
            telegram_id=int(telegram_id),
        )
        return {
            "key_prefix": rec.key_prefix,
            "label": rec.label,
            "telegram_id": rec.telegram_id,
            "daily_tokens": rec.daily_tokens,
            "rpm_limit": rec.rpm_limit,
            "is_active": True,
        }

    async def get_user_by_telegram_id(self, telegram_id: int) -> Optional[Dict[str, Any]]:
        url = f"{self.base_url}/rest/v1/virtual_keys?telegram_id=eq.{int(telegram_id)}&is_active=eq.true&limit=1"
        try:
            async with self._client() as cli:
                r = await cli.get(url, headers=self._headers())
                if r.status_code >= 400:
                    return None
                rows = r.json() or []
            return rows[0] if rows else None
        except Exception:
            return None

    async def get_or_issue_user_token(self, telegram_id: int, username: str = "", first_name: str = "") -> Tuple[str, VirtualKeyRecord]:
        """Rotate token in-place for existing Telegram user (preventing duplicate rows), or create if new."""
        existing = await self.get_user_by_telegram_id(int(telegram_id))
        if existing and existing.get("key_prefix"):
            raw = generate_virtual_key()
            kh = hash_virtual_key(raw)
            kp = key_display_prefix(raw)
            label = f"@{username}" if username else (first_name or existing.get("label") or f"tg_{telegram_id}")
            async with self._client() as cli:
                r = await cli.patch(
                    f"{self.base_url}/rest/v1/virtual_keys?telegram_id=eq.{int(telegram_id)}",
                    headers=self._headers({"Prefer": "return=representation"}),
                    json={"key_hash": kh, "key_prefix": kp, "label": label[:80]},
                )
                r.raise_for_status()
            rec = VirtualKeyRecord(
                key_hash=kh,
                key_prefix=kp,
                label=label[:80],
                telegram_id=int(telegram_id),
                rpm_limit=int(existing.get("rpm_limit") or 30),
                tpm_limit=int(existing.get("tpm_limit") or 60000),
                daily_tokens=int(existing.get("daily_tokens") or 250000),
            )
            return raw, rec
        label = f"@{username}" if username else (first_name or f"tg_{telegram_id}")
        return await self.create_key(
            label=label,
            rpm_limit=30,
            tpm_limit=60000,
            daily_tokens=250000,
            telegram_id=int(telegram_id),
        )

    async def list_releases(self, limit: int = 20) -> List[Dict[str, Any]]:
        url = f"{self.base_url}/rest/v1/app_releases?select=*&order=id.desc&limit={int(limit)}"
        try:
            async with self._client() as cli:
                r = await cli.get(url, headers=self._headers())
                if r.status_code >= 400:
                    return []
                return list(r.json() or [])
        except Exception:
            return []

    async def list_usage_logs(self, limit: int = 40) -> List[Dict[str, Any]]:
        url = f"{self.base_url}/rest/v1/usage_logs?select=*&order=id.desc&limit={int(limit)}"
        try:
            async with self._client() as cli:
                r = await cli.get(url, headers=self._headers())
                if r.status_code >= 400:
                    return []
                return list(r.json() or [])
        except Exception:
            return []

    async def latest_release(self) -> Optional[Dict[str, Any]]:
        url = f"{self.base_url}/rest/v1/app_releases?is_latest=eq.true&order=id.desc&limit=1"
        async with self._client() as cli:
            r = await cli.get(url, headers=self._headers())
            r.raise_for_status()
            rows = r.json() or []
        return rows[0] if rows else None

    async def get_release(self, version: str) -> Optional[Dict[str, Any]]:
        ver = str(version or "").strip().lstrip("vV")
        url = f"{self.base_url}/rest/v1/app_releases?version=eq.{ver}&limit=1"
        async with self._client() as cli:
            r = await cli.get(url, headers=self._headers())
            r.raise_for_status()
            rows = r.json() or []
        return rows[0] if rows else None

    async def publish_release(
        self,
        version: str,
        filename: str,
        github_tag: str,
        sha256_hex: str,
        signature_b64: str,
        notes: str = "",
        mandatory: bool = False,
    ) -> Dict[str, Any]:
        ver = str(version or "").strip().lstrip("vV")
        async with self._client() as cli:
            await cli.patch(
                f"{self.base_url}/rest/v1/app_releases?is_latest=eq.true",
                headers=self._headers(),
                json={"is_latest": False},
            )
            r = await cli.post(
                f"{self.base_url}/rest/v1/app_releases",
                headers=self._headers({"Prefer": "return=representation"}),
                json={
                    "version": ver,
                    "filename": filename,
                    "github_tag": github_tag,
                    "sha256": sha256_hex.lower(),
                    "signature": signature_b64,
                    "notes": notes,
                    "mandatory": bool(mandatory),
                    "is_latest": True,
                },
            )
            r.raise_for_status()
            rows = r.json() or []
        return rows[0] if rows else {}


class GitHubPrivateReleaseProxy:
    """Resolves private GitHub release asset download URLs cleanly without leaking GITHUB_TOKEN."""

    def __init__(self, repo_slug: str, github_token: str, transport: Optional[httpx.AsyncBaseTransport] = None):
        self.repo_slug = str(repo_slug or "").strip().strip("/")
        self.github_token = str(github_token or "").strip()
        self._transport = transport

    async def resolve_asset_api_url(self, tag: str, filename: str) -> str:
        url = f"https://api.github.com/repos/{self.repo_slug}/releases/tags/{tag}"
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {self.github_token}",
            "User-Agent": "RenikAI-Gateway/1.0",
        }
        async with httpx.AsyncClient(timeout=20.0, trust_env=False, transport=self._transport) as cli:
            r = await cli.get(url, headers=headers)
            r.raise_for_status()
            data = r.json()
        for asset in data.get("assets") or []:
            if asset.get("name") == filename:
                return str(asset["url"])
        raise FileNotFoundError(f"Asset '{filename}' not found in private release '{tag}'")


def constant_time_equals(a: str, b: str) -> bool:
    return bool(a) and bool(b) and hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))
