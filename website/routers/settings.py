import json
import os
import re
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from services.agent_monitor import AGENTS_BASE_DIR
from services import auth_store
from services import ollama as ollama_svc

router = APIRouter()

ENV_FILE = Path(AGENTS_BASE_DIR) / "agent_01_osint" / ".env"
# Operator config read by Agent-09 / Agent-10 on each run. JSON, never agent source code.
CONFIG_DIR = Path(AGENTS_BASE_DIR) / "runtime" / "config"
WATCHLIST_FILE = CONFIG_DIR / "watchlist.json"
ONION_FILE = CONFIG_DIR / "onion_targets.json"

ENV_KEYS = ["OTX_API_KEY", "FINNHUB_API_KEY", "INTELX_API_KEY", "HIBP_API_KEY", "VT_API_KEY",
            "SHODAN_API_KEY", "GREYNOISE_API_KEY", "CENSYS_ID", "CENSYS_SECRET",
            "VIRUSTOTAL_KEY", "HUNTER_KEY", "URLSCAN_KEY", "SECURITYTRAILS_KEY",
            "IPINFO_TOKEN", "ABUSEIPDB_KEY", "RANSOMWARE_LIVE_API_KEY",
            # Alert config
            "ALERT_WEBHOOK_URL", "SMTP_HOST", "SMTP_PORT",
            "SMTP_USER", "SMTP_PASSWORD", "ALERT_EMAIL_TO"]


def _read_env() -> dict:
    result = {}
    if not ENV_FILE.exists():
        return result
    for line in ENV_FILE.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, _, v = line.partition("=")
        k = k.strip()
        v = v.strip().strip('"').strip("'")
        if k in ENV_KEYS:
            masked = v[:4] + "***" + v[-2:] if len(v) > 6 else "***"
            result[k] = masked
    return result


def _write_env_key(key: str, value: str) -> None:
    if key not in ENV_KEYS:
        raise ValueError(f"Key {key} not in allowed list")
    # Reject characters that could break out of the KEY="value" line and inject
    # additional env vars (loaded verbatim into agent subprocess environments).
    if any(c in value for c in ('\n', '\r', '\x00', '"')):
        raise ValueError("value contains invalid characters")
    if len(value) > 1024:
        raise ValueError("value too long")
    if not ENV_FILE.exists():
        ENV_FILE.parent.mkdir(parents=True, exist_ok=True)
        ENV_FILE.touch()
    lines = ENV_FILE.read_text().splitlines()
    new_line = f'{key}="{value}"'
    found = False
    for i, line in enumerate(lines):
        if line.strip().startswith(f"{key}=") or line.strip().startswith(f"{key} ="):
            lines[i] = new_line
            found = True
            break
    if not found:
        lines.append(new_line)
    ENV_FILE.write_text("\n".join(lines) + "\n")


_TICKER_RE = re.compile(r"^[A-Z0-9.\-^=]{1,12}$")
_SECTOR_RE = re.compile(r"^[A-Za-z0-9_\- ]{1,40}$")
_ONION_KEY_RE = re.compile(r"^[A-Za-z0-9_\-]{1,64}$")
_ONION_VAL_RE = re.compile(r"^[a-z2-7]{56}\.onion(?:/[A-Za-z0-9._~/\-]*)?$")


def _read_json(path: Path) -> dict:
    try:
        data = json.loads(path.read_text())
        return data if isinstance(data, dict) else {}
    except (FileNotFoundError, ValueError):
        return {}


def _write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
    os.replace(tmp, path)


def _read_watchlist() -> dict:
    return _read_json(WATCHLIST_FILE)


def _write_watchlist(data: dict) -> None:
    clean: dict[str, list[str]] = {}
    for sector, tickers in data.items():
        sector = str(sector)
        if not _SECTOR_RE.match(sector):
            raise ValueError(f"invalid sector name: {sector!r}")
        if not isinstance(tickers, list) or len(tickers) > 60:
            raise ValueError(f"sector {sector!r} must be a list of at most 60 tickers")
        up = [str(t).strip().upper() for t in tickers]
        bad = [t for t in up if not _TICKER_RE.match(t)]
        if bad:
            raise ValueError(f"invalid ticker(s) in {sector!r}: {bad[:3]}")
        clean[sector] = up
    if len(clean) > 30:
        raise ValueError("at most 30 sectors")
    _write_json(WATCHLIST_FILE, clean)


def _read_onion_targets() -> dict:
    return _read_json(ONION_FILE)


def _write_onion_targets(data: dict) -> None:
    clean: dict[str, str] = {}
    for k, v in data.items():
        k, v = str(k), str(v).strip().lower()
        if not _ONION_KEY_RE.match(k):
            raise ValueError(f"invalid target name: {k!r}")
        if not _ONION_VAL_RE.match(v):
            raise ValueError(f"invalid v3 .onion address for {k!r}")
        clean[k] = v
    if len(clean) > 200:
        raise ValueError("at most 200 targets")
    _write_json(ONION_FILE, clean)


# Routes

class EnvKeyBody(BaseModel):
    key: str
    value: str


class WatchlistBody(BaseModel):
    watchlist: dict


class OnionBody(BaseModel):
    targets: dict


class ModelBody(BaseModel):
    kind: str = "agent"
    name: str


class WarmBody(BaseModel):
    kind: str = "agent"
    name: str
    force: bool = False


class StopBody(BaseModel):
    kind: str = "agent"


class AlertsBody(BaseModel):
    config: dict


class AccountBody(BaseModel):
    current_password: str
    new_username: str = ""
    new_password: str


@router.get("/settings")
async def get_settings():
    return {
        "env": _read_env(),
        "watchlist": _read_watchlist(),
        "onion_targets": _read_onion_targets(),
        "env_file_exists": ENV_FILE.exists(),
    }


@router.post("/settings/env")
async def update_env(body: EnvKeyBody):
    try:
        _write_env_key(body.key, body.value)
        return {"updated": body.key}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/settings/watchlist")
async def update_watchlist(body: WatchlistBody):
    try:
        _write_watchlist(body.watchlist)
        return {"updated": True}
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/settings/onion")
async def update_onion(body: OnionBody):
    try:
        _write_onion_targets(body.targets)
        return {"updated": True}
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/settings/alerts")
async def get_alerts():
    from services.alerter import get_alert_config_masked, ALERT_KEYS
    cfg = get_alert_config_masked()
    return {k: cfg.get(k, "") for k in ALERT_KEYS}


@router.post("/settings/alerts")
async def save_alerts(body: AlertsBody):
    from services.alerter import ALERT_KEYS as AKEYS
    saved = []
    for key, value in body.config.items():
        if key in AKEYS:
            try:
                _write_env_key(key, str(value))
                saved.append(key)
            except Exception:
                pass
    return {"saved": saved}


@router.get("/settings/account")
async def get_account():
    return {"username": auth_store.current_username()}


@router.post("/settings/account")
async def update_account(request: Request, body: AccountBody):
    try:
        auth_store.change_credentials(body.current_password, body.new_username, body.new_password)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    # Credentials rotated the session secret; re-issue this session's cookie.
    resp = JSONResponse({"updated": True, "username": auth_store.current_username()})
    auth_store.issue_session_cookie(resp, request)
    return resp


@router.post("/alerts/test")
async def test_alert():
    from services.alerter import fire_alerts
    results = fire_alerts("test_report.md", "Test Agent", 1)
    if not results:
        return {"ok": False, "detail": "No alert channels configured"}
    return {"ok": True, "results": results}


@router.get("/settings/models")
async def get_models():
    """Installed models (embedding-only ones marked), what is loaded, memory, and per-kind phase."""
    chosen = ollama_svc.chosen_models()
    try:
        models = ollama_svc.installed_models()
        for m in models:
            caps = ollama_svc.capabilities(m["name"])
            m["capabilities"] = caps
            m["selectable"] = not caps or "completion" in caps
        loaded = ollama_svc.loaded()
        error = None
    except Exception as e:
        models, loaded, error = [], [], f"Ollama not reachable: {e}"
    return {"models": models, "loaded": loaded, "memory": ollama_svc.memory(),
            "agent_model": chosen.get("agent"), "rag_model": chosen.get("rag"),
            "phase": {k: ollama_svc.phase(k) for k in ("agent", "rag")},
            "default_agent_model": ollama_svc.OLLAMA_MODEL, "default_rag_model": ollama_svc.DEFAULT_RAG_MODEL,
            "error": error}


@router.post("/settings/models/warm")
async def warm_model(body: WarmBody):
    """Load the chosen model into memory (stays until Stop). Never called automatically."""
    from services.security import rate_limiter
    if not rate_limiter.allow("model_warm", limit=6, window=60):
        raise HTTPException(status_code=429, detail="Too many warm-up requests, wait a minute")
    try:
        return ollama_svc.warm(body.kind, body.name.strip(), force=body.force)
    except ValueError as e:
        msg = str(e)
        if msg.endswith("|fit"):
            return JSONResponse({"detail": msg[:-4], "needs_force": True}, status_code=409)
        raise HTTPException(status_code=400, detail=msg)
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"Ollama not reachable: {e}")


@router.post("/settings/models/stop")
async def stop_model(body: StopBody):
    """Unload the model to free RAM/VRAM. Agents stay blocked until the next warm-up."""
    try:
        return ollama_svc.stop(body.kind)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"Ollama not reachable: {e}")


@router.post("/settings/models")
async def save_model(body: ModelBody):
    try:
        ollama_svc.set_model(body.kind, body.name.strip())
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"Ollama not reachable: {e}")
    return {"saved": True, "kind": body.kind, "name": body.name.strip()}
