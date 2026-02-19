# Token Broker — API Reference

Base URL: `http://homeassistant.local:8765`

## Authentication

| Header | Used by |
|--------|---------|
| `X-Admin-Key` | All `/v1/admin/*` routes |
| `X-Client-ID` + `X-API-Key` | `/v1/credentials/*` routes |

---

## Public Routes

### `GET /v1/health`
Broker health + all provider statuses. No auth required.

**Response:**
```json
{
  "status": "ok",
  "version": "1.1.0",
  "providers": {
    "mazda": {
      "slug": "mazda",
      "status": "valid",
      "needs_human": false,
      "expires_at": "2026-02-20T10:00:00+00:00",
      "last_refreshed": "2026-02-19T10:00:00+00:00",
      "region": "NA",
      "app_version": "9.0.8"
    }
  }
}
```

### `GET /v1/health/{provider}`
Single provider health. No auth required.

---

## Client Routes

### `GET /v1/credentials/{provider}`

Fetch credentials for a provider.

**Headers:** `X-Client-ID`, `X-API-Key`

**Response (standard envelope):**
```json
{
  "provider": "mazda",
  "credential_type": "mazda",
  "status": "valid",
  "expires_at": "2026-02-20T10:00:00+00:00",
  "last_refreshed": "2026-02-19T10:00:00+00:00",
  "needs_human": false,
  "data": {
    "access_token": "eyJ0eX...",
    "id_token": "eyJ0eX...",
    "expires_at": "2026-02-20T10:00:00+00:00",
    "region": "NA",
    "app_version": "9.0.8"
  },
  "error": null
}
```

**Status values:**
- `valid` — token present and not near expiry
- `expiring` — token valid but within `refresh_threshold_minutes`
- `expired` — token is expired
- `needs_human` — requires user action before broker can operate
- `error` — last operation failed
- `unknown` — not yet fetched

### `POST /v1/credentials/{provider}/refresh`

Force a credential refresh. Requires write access (non-read-only client).

---

## Admin Routes

All require `X-Admin-Key` header.

### Provider Management

#### `GET /v1/admin/providers`
List all providers with health info and current endpoint configuration.

#### `GET /v1/admin/providers/{provider}/endpoints`
Get current endpoint config for a provider (URLs, app version, etc.)

**Example response (Mazda):**
```json
{
  "region": "NA",
  "app_version": "9.0.8",
  "usher_url": "https://ptznwbh8.mazda.com/appapi/v1/",
  "base_url": "https://ptznwbh8.mazda.com/appapi/v1/",
  "oauth_auth_url": "https://mazda.b2clogin.com/...",
  "oauth_token_url": "https://mazda.b2clogin.com/.../token",
  "oauth_client_id": "3de8c9a2-...",
  "oauth_redirect": "msauth.com.interrait.mymazda://auth"
}
```

#### `PATCH /v1/admin/providers/{provider}/endpoints`
**Override endpoint config at runtime — no restart needed.**

This is the key endpoint for fixing broken integrations without reinstalling.
Changes take effect immediately but are not persisted — update `broker_config.yaml`
to make permanent.

**Request:**
```json
{
  "endpoints": {
    "app_version": "9.1.0",
    "usher_url": "https://new-endpoint.mazda.com/appapi/v1/"
  }
}
```

#### `POST /v1/admin/providers/{provider}/cookie`
Update manual cookie (for `manual_cookie` type providers like YouTube Music).

**Request:**
```json
{
  "raw_cookie": "YSC=xxx; VISITOR_INFO1_LIVE=xxx; ..."
}
```

#### `POST /v1/admin/providers/{provider}/credentials`
Store username/password for Playwright providers (Duke Energy).

**Request (form data):**
```
username=you@email.com&password=yourpassword
```

#### `POST /v1/admin/providers/{provider}/tokens`
Seed OAuth2 tokens from an external flow.

**Request:**
```json
{
  "access_token": "eyJ...",
  "refresh_token": "...",
  "expires_in": 3600
}
```

### Mazda OAuth2 PKCE Flow

#### `GET /v1/admin/providers/{provider}/auth_url`
Start the OAuth2 PKCE authorization flow. Returns URL for user to visit.

**Response:**
```json
{
  "auth_url": "https://mazda.b2clogin.com/...?code_challenge=...",
  "state": "random_state",
  "instructions": "1. Open auth_url in your browser..."
}
```

#### `POST /v1/admin/providers/{provider}/auth_code`
Complete the OAuth2 PKCE flow with the captured authorization code.

**Request:**
```json
{
  "code": "authorization_code_from_browser_redirect",
  "state": "state_from_auth_url_response"
}
```

### Generic OAuth2 Token Fetch

#### `POST /v1/admin/oauth/fetch_tokens`

One-shot OAuth2 token request against any endpoint. No provider needed.
Returns normalized token data. Useful for testing, bootstrapping, or
one-off tokens.

**Request:**
```json
{
  "token_url": "https://accounts.example.com/oauth/token",
  "grant_type": "authorization_code",
  "client_id": "your_client_id",
  "client_secret": "your_client_secret",
  "scope": "read write",
  "redirect_uri": "https://your-redirect-uri.com/callback",
  "auth_method": "body",
  "code": "authorization_code",
  "code_verifier": "pkce_verifier_if_used"
}
```

Supported `grant_type` values: `authorization_code`, `refresh_token`,
`client_credentials`, `password`

**Response:**
```json
{
  "access_token": "eyJ...",
  "refresh_token": "...",
  "id_token": null,
  "token_type": "Bearer",
  "expires_in": 3600,
  "expires_at": "2026-02-19T23:00:00+00:00",
  "scope": "read write",
  "raw": { "...full provider response..." }
}
```

### Client Management

#### `POST /v1/admin/clients`
Create a new API client.

**Request:**
```json
{
  "label": "Mazda HA Integration",
  "grants": ["mazda"],
  "read_only": true
}
```

**Response:**
```json
{
  "client_id": "tb-xxxxxxxxxxx",
  "api_key": "random_api_key_shown_once",
  "label": "Mazda HA Integration",
  "grants": ["mazda"],
  "read_only": true,
  "note": "Save the api_key — it will not be shown again"
}
```

#### `GET /v1/admin/clients`
List all clients (api_key hashed, not shown).

#### `DELETE /v1/admin/clients/{client_id}`
Revoke a client.

#### `PATCH /v1/admin/clients/{client_id}/grants`
Update a client's provider grants.

**Request:**
```json
{ "grants": ["mazda", "duke_energy"] }
```

#### `GET /v1/admin/audit`
View audit log.

**Query params:**
- `limit` (default 100)
- `provider` (filter by provider slug)
