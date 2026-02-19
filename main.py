"""
Token Broker - FastAPI Application

Routes:
  Public (no auth):
    GET  /v1/health                       Broker + all provider health
    GET  /v1/health/{provider}            Single provider health

  Client (X-Client-ID + X-API-Key):
    GET  /v1/credentials/{provider}       Fetch credentials (grant required)
    POST /v1/credentials/{provider}/refresh  Force refresh (write access)

  Admin (X-Admin-Key):
    GET  /v1/admin/providers              All providers with health + endpoint info
    GET  /v1/admin/providers/{p}/endpoints  Current endpoint config for provider
    PATCH /v1/admin/providers/{p}/endpoints  Override endpoint config at runtime

    POST /v1/admin/providers/{p}/cookie   Update manual cookie
    POST /v1/admin/providers/{p}/credentials  Store Playwright login creds
    POST /v1/admin/providers/{p}/tokens   Seed OAuth2 tokens

    # Mazda-specific OAuth2 PKCE flow
    GET  /v1/admin/providers/{p}/auth_url    Start Mazda OAuth flow (get URL)
    POST /v1/admin/providers/{p}/auth_code   Complete Mazda OAuth flow (exchange code)

    # Generic OAuth2 helper — run a one-shot login against any endpoint
    POST /v1/admin/oauth/fetch_tokens      Generic OAuth2 token fetch

    POST /v1/admin/clients                Create client
    GET  /v1/admin/clients                List clients
    DELETE /v1/admin/clients/{id}         Revoke client
    PATCH /v1/admin/clients/{id}/grants   Update grants

    GET  /v1/admin/audit                  Audit log
"""
from __future__ import annotations

import logging
import os
import secrets
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import structlog
import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Header, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from .auth import AuthContext, generate_api_key, generate_client_id, get_auth, require_provider_access, require_write_access
from .config_loader import load_config
from .mqtt import MQTTPublisher
from .providers.registry import load_providers
from .scheduler import BrokerScheduler
from .store import CredentialStore

# ---------------------------------------------------------------------------
# Structured logging setup
# ---------------------------------------------------------------------------

structlog.configure(
    wrapper_class=structlog.make_filtering_bound_logger(
        getattr(logging, os.environ.get("TB_LOG_LEVEL", "info").upper(), logging.INFO)
    )
)
log = structlog.get_logger(__name__)

# ---------------------------------------------------------------------------
# App state (populated during lifespan)
# ---------------------------------------------------------------------------

_store: CredentialStore | None = None
_providers: dict = {}
_mqtt: MQTTPublisher | None = None
_scheduler: BrokerScheduler | None = None
_config = None

# ---------------------------------------------------------------------------
# Lifespan
# ---------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI):
    global _store, _providers, _mqtt, _scheduler, _config

    data_dir = Path(os.environ.get("TB_DATA_DIR", "/data"))
    config_path = Path(os.environ.get("TB_CONFIG_FILE", "/data/broker_config.yaml"))
    data_dir.mkdir(parents=True, exist_ok=True)

    # Load config
    _config = load_config(config_path)

    # Open encrypted store
    _store = CredentialStore(data_dir)
    await _store.open()

    # Seed clients from config
    for cid, client_cfg in _config.clients.items():
        # Only seed if they have a static api_key in config (for bootstrapping)
        if client_cfg.get("api_key"):
            try:
                await _store.create_client(
                    client_id=cid,
                    label=client_cfg.get("label", cid),
                    api_key=client_cfg["api_key"],
                    grants=client_cfg.get("grants", []),
                    read_only=client_cfg.get("read_only", True),
                )
            except Exception:
                pass  # Already exists

    # Load all providers
    _providers = await load_providers(_config.get_all_provider_configs(), _store)

    # Connect MQTT and publish Discovery
    mqtt_host = os.environ.get("TB_MQTT_HOST", "core-mosquitto")
    mqtt_port = int(os.environ.get("TB_MQTT_PORT", "1883"))
    mqtt_user = os.environ.get("TB_MQTT_USERNAME", "")
    mqtt_pass = os.environ.get("TB_MQTT_PASSWORD", "")
    disc_prefix = os.environ.get("TB_MQTT_DISCOVERY_PREFIX", "homeassistant")

    _mqtt = MQTTPublisher(mqtt_host, mqtt_port, mqtt_user, mqtt_pass, disc_prefix)
    connected = await _mqtt.connect()
    if connected:
        for slug in _providers:
            _mqtt.publish_discovery(slug)
    else:
        log.warning("mqtt.not_connected", note="HA entities will not be created")

    # Start background scheduler
    _scheduler = BrokerScheduler(_providers, _mqtt)
    _scheduler.start()

    log.info("broker.ready", providers=list(_providers.keys()))
    yield

    # Shutdown
    if _scheduler:
        _scheduler.stop()
    if _mqtt:
        _mqtt.disconnect()
    if _store:
        await _store.close()
    log.info("broker.stopped")


# ---------------------------------------------------------------------------
# FastAPI app
# ---------------------------------------------------------------------------

app = FastAPI(
    title="Token Broker",
    description="Credential lifecycle manager for Home Assistant integrations",
    version="1.1.0",
    lifespan=lifespan,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# ---------------------------------------------------------------------------
# Admin key dependency
# ---------------------------------------------------------------------------

async def require_admin(x_admin_key: str | None = Header(default=None)) -> None:
    expected = _config.admin_key if _config else ""
    if not x_admin_key or not secrets.compare_digest(x_admin_key, expected):
        raise HTTPException(status_code=403, detail="Invalid admin key")

# ---------------------------------------------------------------------------
# Auth dependency factory (needs store injected)
# ---------------------------------------------------------------------------

async def client_auth(
    x_client_id: str | None = Header(default=None),
    x_api_key: str | None = Header(default=None),
) -> AuthContext:
    if not x_client_id or not x_api_key:
        raise HTTPException(status_code=401, detail="Missing X-Client-ID / X-API-Key")
    client = await _store.verify_client(x_client_id, x_api_key)
    if not client:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    return AuthContext(**client)

# ---------------------------------------------------------------------------
# Public routes
# ---------------------------------------------------------------------------

@app.get("/v1/health")
async def health_all():
    healths = {}
    for slug, provider in _providers.items():
        healths[slug] = await provider.health()
    return {
        "status":    "ok",
        "providers": healths,
        "version":   "1.1.0",
    }


@app.get("/v1/health/{provider_slug}")
async def health_single(provider_slug: str):
    provider = _providers.get(provider_slug)
    if not provider:
        raise HTTPException(status_code=404, detail=f"Unknown provider: {provider_slug}")
    return await provider.health()

# ---------------------------------------------------------------------------
# Client credential routes
# ---------------------------------------------------------------------------

@app.get("/v1/credentials/{provider_slug}")
async def fetch_credentials(
    provider_slug: str,
    auth: AuthContext = Depends(client_auth),
):
    require_provider_access(auth, provider_slug)
    provider = _providers.get(provider_slug)
    if not provider:
        raise HTTPException(status_code=404, detail=f"Unknown provider: {provider_slug}")
    result = await provider.fetch()
    await _store.audit("fetch", True, auth.client_id, provider_slug)
    return result


@app.post("/v1/credentials/{provider_slug}/refresh")
async def force_refresh(
    provider_slug: str,
    auth: AuthContext = Depends(client_auth),
):
    require_provider_access(auth, provider_slug)
    require_write_access(auth)
    provider = _providers.get(provider_slug)
    if not provider:
        raise HTTPException(status_code=404, detail=f"Unknown provider: {provider_slug}")
    result = await provider.refresh()
    await _store.audit("refresh", True, auth.client_id, provider_slug)
    return result

# ---------------------------------------------------------------------------
# Admin: provider management
# ---------------------------------------------------------------------------

@app.get("/v1/admin/providers", dependencies=[Depends(require_admin)])
async def list_providers():
    result = {}
    for slug, provider in _providers.items():
        h = await provider.health()
        # Include endpoint info if available
        if hasattr(provider, "get_endpoint_info"):
            h["endpoints"] = provider.get_endpoint_info()
        result[slug] = h
    return result


@app.get("/v1/admin/providers/{provider_slug}/endpoints", dependencies=[Depends(require_admin)])
async def get_provider_endpoints(provider_slug: str):
    provider = _providers.get(provider_slug)
    if not provider:
        raise HTTPException(status_code=404, detail=f"Unknown provider: {provider_slug}")
    if hasattr(provider, "get_endpoint_info"):
        return provider.get_endpoint_info()
    return {"message": f"Provider '{provider_slug}' does not expose endpoint info"}


class EndpointOverride(BaseModel):
    endpoints: dict[str, str]


@app.patch("/v1/admin/providers/{provider_slug}/endpoints", dependencies=[Depends(require_admin)])
async def override_provider_endpoints(provider_slug: str, body: EndpointOverride):
    """
    Override endpoint config for a provider at runtime without restart.
    Changes are not persisted — restart broker_config.yaml changes to make permanent.
    For Mazda: override app_version, usher_url, oauth_token_url, etc.
    """
    provider = _providers.get(provider_slug)
    if not provider:
        raise HTTPException(status_code=404, detail=f"Unknown provider: {provider_slug}")

    if hasattr(provider, "_endpoints"):
        provider._endpoints.update(body.endpoints)
        # Rebuild client if needed
        if hasattr(provider, "_client") and provider._client:
            from .pymazda.client import Client as MazdaClient
            tokens = provider._client.serialize_tokens()
            provider._client = MazdaClient(
                endpoints=provider._endpoints,
                stored_tokens=tokens,
            )
        log.info("admin.endpoints_overridden", slug=provider_slug, keys=list(body.endpoints.keys()))
        return {"message": f"Endpoints updated for {provider_slug}", "updated": body.endpoints}
    else:
        raise HTTPException(status_code=400, detail=f"Provider '{provider_slug}' has no configurable endpoints")


@app.post("/v1/admin/providers/{provider_slug}/cookie", dependencies=[Depends(require_admin)])
async def update_cookie(provider_slug: str, request: Request):
    provider = _providers.get(provider_slug)
    if not provider:
        raise HTTPException(status_code=404, detail=f"Unknown provider: {provider_slug}")
    body = await request.json()
    raw_cookie = body.get("raw_cookie", "")
    if not raw_cookie:
        raise HTTPException(status_code=400, detail="raw_cookie required")
    if not hasattr(provider, "update_cookie"):
        raise HTTPException(status_code=400, detail="Provider does not support cookie update")
    result = await provider.update_cookie(raw_cookie)
    await _store.audit("update_cookie", True, "admin", provider_slug)
    return result


@app.post("/v1/admin/providers/{provider_slug}/credentials", dependencies=[Depends(require_admin)])
async def store_credentials(provider_slug: str, request: Request):
    """Store username/password for Playwright providers."""
    provider = _providers.get(provider_slug)
    if not provider:
        raise HTTPException(status_code=404, detail=f"Unknown provider: {provider_slug}")
    if not hasattr(provider, "store_credentials"):
        raise HTTPException(status_code=400, detail="Provider does not support credential storage")
    body = await request.form()
    username = body.get("username", "")
    password = body.get("password", "")
    if not username or not password:
        raise HTTPException(status_code=400, detail="username and password required")
    await provider.store_credentials(str(username), str(password))
    await _store.audit("store_credentials", True, "admin", provider_slug)
    return {"message": f"Credentials stored for {provider_slug}, login initiated"}


@app.post("/v1/admin/providers/{provider_slug}/tokens", dependencies=[Depends(require_admin)])
async def seed_tokens(provider_slug: str, request: Request):
    """Seed OAuth2 tokens (from external flow)."""
    provider = _providers.get(provider_slug)
    if not provider:
        raise HTTPException(status_code=404, detail=f"Unknown provider: {provider_slug}")
    if not hasattr(provider, "store_tokens"):
        raise HTTPException(status_code=400, detail="Provider does not support token seeding")
    body = await request.json()
    await provider.store_tokens(body)
    await _store.audit("seed_tokens", True, "admin", provider_slug)
    return {"message": f"Tokens stored for {provider_slug}"}


# Mazda OAuth2 PKCE flow
@app.get("/v1/admin/providers/{provider_slug}/auth_url", dependencies=[Depends(require_admin)])
async def mazda_get_auth_url(provider_slug: str):
    """Start the Mazda OAuth2 PKCE flow. Returns URL for user to visit."""
    provider = _providers.get(provider_slug)
    if not provider:
        raise HTTPException(status_code=404, detail=f"Unknown provider: {provider_slug}")
    if not hasattr(provider, "start_auth_flow"):
        raise HTTPException(status_code=400, detail="Provider does not use OAuth2 browser flow")
    return provider.start_auth_flow()


class AuthCodeBody(BaseModel):
    code: str
    state: str | None = None


@app.post("/v1/admin/providers/{provider_slug}/auth_code", dependencies=[Depends(require_admin)])
async def mazda_complete_auth(provider_slug: str, body: AuthCodeBody):
    """Complete Mazda OAuth2 PKCE flow with the authorization code from browser redirect."""
    provider = _providers.get(provider_slug)
    if not provider:
        raise HTTPException(status_code=404, detail=f"Unknown provider: {provider_slug}")
    if not hasattr(provider, "complete_auth_flow"):
        raise HTTPException(status_code=400, detail="Provider does not use OAuth2 browser flow")
    try:
        result = await provider.complete_auth_flow(body.code, body.state)
        await _store.audit("oauth2_auth_complete", True, "admin", provider_slug)
        return result
    except Exception as exc:
        await _store.audit("oauth2_auth_complete", False, "admin", provider_slug, str(exc))
        raise HTTPException(status_code=400, detail=str(exc))


# ---------------------------------------------------------------------------
# Admin: Generic OAuth2 token fetch (one-shot, no provider required)
# ---------------------------------------------------------------------------

class GenericTokenRequest(BaseModel):
    """
    Generic OAuth2 token request. Specify any endpoint + grant type and get
    back normalized token data. Useful for testing, bootstrapping, or one-off
    token fetches without setting up a full provider.
    """
    token_url: str
    grant_type: str = "authorization_code"
    client_id: str = ""
    client_secret: str = ""
    scope: str = ""
    redirect_uri: str = ""
    auth_method: str = "body"          # "body" or "basic"
    code: str = ""                     # For authorization_code grant
    code_verifier: str = ""            # For PKCE
    refresh_token: str = ""            # For refresh_token grant
    username: str = ""                 # For password grant
    password: str = ""                 # For password grant
    extra_params: dict[str, str] = {}


@app.post("/v1/admin/oauth/fetch_tokens", dependencies=[Depends(require_admin)])
async def generic_oauth_fetch(body: GenericTokenRequest):
    """
    Generic OAuth2 token fetch — works against any compliant OAuth2 endpoint.

    Returns normalized token data:
      access_token, refresh_token, id_token, expires_at, scope, raw

    Use this to:
      - Test a provider's token endpoint before setting it up fully
      - Exchange an auth code captured externally
      - Bootstrap a provider that isn't fully configured yet
      - Diagnose auth issues by seeing the raw response
    """
    from .providers.oauth2_flow import GenericOAuth2Flow

    endpoints = {
        "token_url":     body.token_url,
        "client_id":     body.client_id,
        "client_secret": body.client_secret,
        "scope":         body.scope,
        "redirect_uri":  body.redirect_uri,
        "auth_method":   body.auth_method,
        "extra_params":  body.extra_params,
    }
    flow = GenericOAuth2Flow(endpoints)

    extra: dict[str, str] = {}

    if body.grant_type == "authorization_code":
        extra["code"] = body.code
        if body.redirect_uri:
            extra["redirect_uri"] = body.redirect_uri
        if body.code_verifier:
            extra["code_verifier"] = body.code_verifier

    elif body.grant_type == "refresh_token":
        extra["refresh_token"] = body.refresh_token

    elif body.grant_type == "password":
        extra["username"] = body.username
        extra["password"] = body.password

    try:
        result = await flow.fetch_token_data(body.grant_type, extra)
        await _store.audit("generic_oauth_fetch", True, "admin", None, body.token_url)
        return result
    except Exception as exc:
        await _store.audit("generic_oauth_fetch", False, "admin", None, str(exc))
        raise HTTPException(status_code=400, detail=str(exc))


# ---------------------------------------------------------------------------
# Admin: Client management
# ---------------------------------------------------------------------------

class CreateClientBody(BaseModel):
    label: str
    grants: list[str]
    read_only: bool = True


@app.post("/v1/admin/clients", dependencies=[Depends(require_admin)])
async def create_client(body: CreateClientBody):
    client_id = generate_client_id()
    api_key = generate_api_key()
    await _store.create_client(client_id, body.label, api_key, body.grants, body.read_only)
    await _store.audit("create_client", True, "admin", note=client_id)
    return {
        "client_id": client_id,
        "api_key":   api_key,
        "label":     body.label,
        "grants":    body.grants,
        "read_only": body.read_only,
        "note":      "Save the api_key — it will not be shown again",
    }


@app.get("/v1/admin/clients", dependencies=[Depends(require_admin)])
async def list_clients():
    return await _store.list_clients()


@app.delete("/v1/admin/clients/{client_id}", dependencies=[Depends(require_admin)])
async def revoke_client(client_id: str):
    ok = await _store.delete_client(client_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Client not found")
    await _store.audit("revoke_client", True, "admin", note=client_id)
    return {"message": f"Client {client_id} revoked"}


class UpdateGrantsBody(BaseModel):
    grants: list[str]


@app.patch("/v1/admin/clients/{client_id}/grants", dependencies=[Depends(require_admin)])
async def update_grants(client_id: str, body: UpdateGrantsBody):
    ok = await _store.update_client_grants(client_id, body.grants)
    if not ok:
        raise HTTPException(status_code=404, detail="Client not found")
    return {"message": f"Grants updated for {client_id}", "grants": body.grants}


@app.get("/v1/admin/audit", dependencies=[Depends(require_admin)])
async def audit_log(limit: int = 100, provider: str | None = None):
    return await _store.get_audit_log(limit, provider)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    bind = os.environ.get("TB_API_BIND", "0.0.0.0")
    port = int(os.environ.get("TB_API_PORT", "8765"))
    uvicorn.run(
        "main:app",
        host=bind,
        port=port,
        log_level=os.environ.get("TB_LOG_LEVEL", "info").lower(),
    )
