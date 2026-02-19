# Token Broker — Home Assistant Add-on

A local credential broker that manages OAuth tokens, session cookies, and API keys
for Home Assistant integrations. Runs as an HA add-on (Docker), exposes a unified
HTTP API, and publishes sensor entities via MQTT Discovery.

## Why This Exists

Several HA integrations break repeatedly because they embed API credentials or
endpoints directly in code that ships with HA itself. When the upstream service
changes (new app version required, new OAuth flow, new endpoint URL), the fix
requires updating HA — often waiting weeks for a release. This broker solves that
by keeping all connection logic and configurable constants in a separate service
that you control, update independently, and tune without touching HA.

### The Mazda Problem (case study)

Mazda Connected Services has broken repeatedly:
- **2021, 2022, 2023**: App version spoofing (`"An update to Mazda app is required"`)
  — fixed by bumping a version string constant in `connection.py`
- **2023+**: Old username/password login flow deprecated, replaced with OAuth2 +
  CAPTCHA + custom URI scheme redirect captured via mobile app
- **2025/2026**: New auth flow requires browser-based OAuth2 PKCE flow; EU
  `usher_url` (`rz97suam.mazda.com`) reportedly changed/broken; NA endpoint also
  intermittently broken

The crash0verride11 fork (`github.com/crash0verride11/home-assistant-mazda`) addressed
the new auth flow by using a Chrome extension to capture the OAuth authorization code
from the app's custom URI scheme redirect, then exchanging it for tokens. This broker
implements that same pattern as a reusable, configurable service.

**Key design principle**: every endpoint URL, app version string, client ID, scope,
and region-specific constant is a config option with sensible defaults. When Mazda
changes something, you edit `broker_config.yaml` and restart the broker — not HA.

## Architecture

```
[HA Integration] ──HTTP──> [Token Broker :8765]
                                   │
                          ┌────────┴─────────┐
                          │  Provider Layer   │
                          ├──────────────────┤
                          │  mazda           │  ← OAuth2 PKCE + token store
                          │  duke_energy     │  ← Playwright headless login
                          │  ytmusic         │  ← Manual cookie paste
                          │  generic_oauth2  │  ← Configurable refresh flow
                          └────────┬─────────┘
                                   │
                          ┌────────┴─────────┐
                          │  Encrypted Store  │  ← SQLite + per-provider Fernet
                          │  MQTT Publisher   │  ← HA Discovery entities
                          │  APScheduler      │  ← Proactive refresh
                          └──────────────────┘
```

## Project Layout

```
token-broker/
├── addon/                        # The HA add-on package
│   ├── config.yaml               # HA add-on manifest
│   ├── Dockerfile
│   ├── app/
│   │   ├── main.py               # FastAPI app + all routes
│   │   ├── models.py             # Pydantic data models (standard envelope)
│   │   ├── store.py              # Encrypted SQLite credential store
│   │   ├── auth.py               # Client ID + API key auth + grant checking
│   │   ├── mqtt.py               # HA MQTT Discovery + state publishing
│   │   ├── scheduler.py          # Background refresh + health monitoring
│   │   ├── registry.py           # Provider factory + type registry
│   │   ├── config_loader.py      # broker_config.yaml loader + validator
│   │   ├── requirements.txt
│   │   ├── run.sh                # Add-on entry point
│   │   ├── pymazda/              # Bundled Mazda API library (configurable fork)
│   │   │   ├── __init__.py
│   │   │   ├── connection.py     # All Mazda API comms + OAuth2 PKCE flow
│   │   │   ├── controller.py     # Mazda API methods
│   │   │   └── client.py        # High-level client
│   │   └── providers/
│   │       ├── __init__.py
│   │       ├── base.py           # Abstract base + standard interface
│   │       ├── oauth2.py         # Generic OAuth2 refresh token provider
│   │       ├── manual_cookie.py  # Manual cookie paste (YT Music etc)
│   │       ├── playwright_scrape.py  # Headless browser base class
│   │       ├── mazda.py          # Mazda CS provider (uses bundled pymazda)
│   │       └── duke_energy.py    # Duke Energy Playwright scrape
│   └── rootfs/                   # s6-overlay service scripts
├── docs/
│   ├── MAZDA_AUTH.md             # Detailed Mazda OAuth flow + troubleshooting
│   ├── ADDING_PROVIDERS.md       # How to add a new provider type
│   └── API_REFERENCE.md          # Full HTTP API docs
├── scripts/
│   ├── mazda_auth.py             # Standalone script: complete Mazda OAuth flow
│   └── gen_client_key.py         # Generate client ID + API key pairs
└── README.md
```

## Quick Start

### 1. Install as HA Add-on

Add this repository URL in HA → Settings → Add-ons → Add-on Store → ⋮ → Repositories.

### 2. Configure

Edit `/data/broker_config.yaml` (created on first start with a template).
See `broker_config.example.yaml` for all options.

### 3. Authenticate Each Provider

**Mazda** — Run the OAuth flow script once, tokens stored encrypted:
```bash
python3 scripts/mazda_auth.py --config /data/broker_config.yaml
```

**Duke Energy** — Store login credentials, broker handles headless login:
```bash
curl -X POST http://homeassistant.local:8765/v1/admin/providers/duke_energy/credentials \
  -H "X-Admin-Key: YOUR_ADMIN_KEY" \
  -d "username=you@email.com&password=yourpassword"
```

**YouTube Music** — Paste cookie from browser dev tools:
```bash
curl -X POST http://homeassistant.local:8765/v1/admin/providers/ytmusic/cookie \
  -H "X-Admin-Key: YOUR_ADMIN_KEY" \
  -H "Content-Type: application/json" \
  -d '{"raw_cookie": "YSC=xxx; VISITOR_INFO1_LIVE=xxx; ..."}'
```

### 4. Create Client Keys for HA Integrations

```bash
curl -X POST http://homeassistant.local:8765/v1/admin/clients \
  -H "X-Admin-Key: YOUR_ADMIN_KEY" \
  -H "Content-Type: application/json" \
  -d '{"label": "Mazda Integration", "grants": ["mazda"], "read_only": true}'
# Save the returned client_id and api_key
```

### 5. Use in HA Integrations

```python
async with httpx.AsyncClient() as client:
    resp = await client.get(
        "http://localhost:8765/v1/credentials/mazda",
        headers={"X-Client-ID": "...", "X-API-Key": "..."}
    )
data = resp.json()
if data["status"] in ("valid", "expiring"):
    token = data["data"]["access_token"]
```

## Configuration Reference

See `broker_config.example.yaml` for the full annotated configuration file.

## HA Entities

Each provider creates a sensor in HA via MQTT Discovery:
- `sensor.token_broker_mazda` — state: `valid` / `expiring` / `expired` / `needs_human` / `error`
- Attributes: `expires_at`, `last_refreshed`, `needs_human`, `credential_type`, `error`

Build automations to notify when providers need attention.

## Updating Endpoints Without Reinstalling

The most common maintenance task — Mazda bumps their app version or changes an endpoint.
Edit `/data/broker_config.yaml` under the provider's `endpoints:` block and restart:

```yaml
providers:
  mazda:
    type: mazda
    region: NA
    endpoints:
      # Override any default — leave out to use built-in defaults
      app_version: "9.0.8"          # bumped when Mazda requires "update"
      usher_url: "https://..."       # region-specific, can change
      token_url: "https://..."       # OAuth2 token exchange endpoint
```

No HA update needed. No code change needed.
