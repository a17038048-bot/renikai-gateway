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
