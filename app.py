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

import os
from typing import Any, Dict, Optional

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse

from core_services import (
    GitHubPrivateReleaseProxy,
    MasterKeyPool,
    SlidingWindowLimiter,
    SupabaseRestClient,
    VirtualKeyRecord,
    constant_time_equals,
    sign_release_payload,
)

UPSTREAM_BASE = os.environ.get("UPSTREAM_BASE_URL", "https://generativelanguage.googleapis.com/v1beta/openai").rstrip("/")
MASTER_API_KEY = os.environ.get("MASTER_API_KEY", "").strip()
master_pool = MasterKeyPool.from_env_string(MASTER_API_KEY)
SUPABASE_URL = os.environ.get("SUPABASE_URL", "").strip()
SUPABASE_KEY = os.environ.get("SUPABASE_KEY", "").strip()
GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "").strip()
GITHUB_RELEASES_REPO = os.environ.get("GITHUB_RELEASES_REPO", "").strip()
ADMIN_SECRET = os.environ.get("ADMIN_SECRET", "").strip()
ED25519_PRIVATE_KEY_B64 = os.environ.get("ED25519_PRIVATE_KEY_B64", "").strip()

app = FastAPI(title="RenikAI Cloud Gateway", version="1.0.0", docs_url=None, redoc_url=None)
limiter = SlidingWindowLimiter(window_sec=60.0)
db = SupabaseRestClient(SUPABASE_URL, SUPABASE_KEY)
gh_proxy = GitHubPrivateReleaseProxy(GITHUB_RELEASES_REPO, GITHUB_TOKEN)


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


@app.get("/health")
async def health():
    return {"ok": True, "service": "renikai-gateway", "db": db.configured, "upstream": bool(MASTER_API_KEY)}


@app.get("/v1/models")
async def list_models(_key: VirtualKeyRecord = Depends(require_virtual_key)):
    if not MASTER_API_KEY:
        raise HTTPException(status_code=503, detail="Upstream MASTER_API_KEY missing")
    async with httpx.AsyncClient(timeout=20.0, trust_env=False) as cli:
        r = await cli.get(
            f"{UPSTREAM_BASE}/models",
            headers={"Authorization": f"Bearer {MASTER_API_KEY}"},
        )
    return Response(content=r.content, status_code=r.status_code, media_type="application/json")


@app.post("/v1/chat/completions")
async def proxy_chat(request: Request, key_rec: VirtualKeyRecord = Depends(require_virtual_key)):
    candidate_keys = master_pool.get_candidate_keys()
    if not candidate_keys:
        raise HTTPException(status_code=503, detail="Upstream MASTER_API_KEY missing or pool exhausted")
    body: Dict[str, Any] = await request.json()
    model = str(body.get("model") or "gemini-2.5-flash")
    est_tokens = max(64, len(str(body.get("messages") or "")) // 4)
    allowed, reason = limiter.check_and_consume(key_rec.key_hash, key_rec.rpm_limit, key_rec.tpm_limit, est_tokens)
    if not allowed:
        raise HTTPException(status_code=429, detail=reason)

    target_url = f"{UPSTREAM_BASE}/chat/completions"

    if bool(body.get("stream", False)):
        async def _stream_sse():
            completion_chars = 0
            success = False
            async with httpx.AsyncClient(timeout=None, trust_env=False) as cli:
                for active_key in candidate_keys:
                    headers = {
                        "Authorization": f"Bearer {active_key}",
                        "Content-Type": "application/json",
                    }
                    async with cli.stream("POST", target_url, headers=headers, json=body) as resp:
                        if resp.status_code in (429, 401, 403, 503) and len(candidate_keys) > 1:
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
        for active_key in candidate_keys:
            headers = {
                "Authorization": f"Bearer {active_key}",
                "Content-Type": "application/json",
            }
            resp = await cli.post(target_url, headers=headers, json=body)
            master_pool.report_status(active_key, resp.status_code)
            if resp.status_code in (429, 401, 403, 503) and len(candidate_keys) > 1:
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

    return last_resp or Response(content=b'{"error": "All master keys failed"}', status_code=502, media_type="application/json")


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


@app.get("/admin/keys")
async def admin_list_keys(_admin: None = Depends(require_admin)):
    return {"keys": await db.list_keys()}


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
<title>RenikAI Gateway Admin</title>
<style>
body{margin:0;font-family:Inter,Segoe UI,sans-serif;background:#090c14;color:#e2e8f0;padding:24px}
.wrap{max-width:980px;margin:0 auto}
.card{background:rgba(16,22,36,.92);border:1px solid rgba(255,255,255,.08);border-radius:14px;padding:18px;margin-bottom:16px}
h1{font-size:20px;margin:0 0 6px;color:#f8fafc}
input,button{background:#12192b;color:#e2e8f0;border:1px solid rgba(255,255,255,.12);border-radius:9px;padding:8px 12px;font-size:13px}
button{background:rgba(56,189,248,.18);border-color:rgba(56,189,248,.45);cursor:pointer;font-weight:600}
table{width:100%;border-collapse:collapse;font-size:12.5px}
th,td{text-align:left;padding:8px 6px;border-bottom:1px solid rgba(255,255,255,.06)}
</style></head><body><div class="wrap">
<div class="card"><h1>RenikAI Cloud Gateway</h1><p style="color:#8b9bb4;margin:0 0 12px">Управление виртуальными ключами и лимитами</p>
<input id="adm" type="password" placeholder="ADMIN_SECRET" style="width:240px">
<button onclick="loadKeys()">Подключиться</button>
<input id="lbl" placeholder="Имя / метка" style="margin-left:10px">
<button onclick="newKey()">+ Новый ключ</button>
<div id="out" style="margin-top:10px;color:#7dd3fc;font-family:monospace"></div></div>
<div class="card"><table><thead><tr><th>Префикс</th><th>Метка</th><th>RPM/TPM</th><th>День (ток.)</th><th>Статус</th></tr></thead><tbody id="rows"></tbody></table></div>
</div><script>
const H=()=>({'X-Admin-Secret':document.getElementById('adm').value,'Content-Type':'application/json'});
async function loadKeys(){
  const r=await fetch('/admin/keys',{headers:H()}); if(!r.ok){alert('HTTP '+r.status);return;}
  const d=await r.json(); document.getElementById('rows').innerHTML=d.keys.map(k=>
    `<tr><td><code>${k.key_prefix}</code></td><td>${k.label||'-'}</td><td>${k.rpm_limit}/${k.tpm_limit}</td><td>${k.tokens_used_day}/${k.daily_tokens}</td><td>${k.is_active?'OK':'OFF'}</td></tr>`
  ).join('');
}
async function newKey(){
  const r=await fetch('/admin/keys',{method:'POST',headers:H(),body:JSON.stringify({label:document.getElementById('lbl').value||'user'})});
  const d=await r.json(); document.getElementById('out').innerText='Выдан: '+(d.virtual_key||JSON.stringify(d)); loadKeys();
}
</script></body></html>"""
    )
