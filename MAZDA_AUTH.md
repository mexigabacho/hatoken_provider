# Mazda Connected Services — Authentication Guide

## Background

Mazda Connected Services has gone through multiple breaking auth changes:

| Period | Auth method | How it broke |
|--------|-------------|--------------|
| ~2021  | username/password → custom encryption | Mazda bumped `app_version` string |
| ~2022  | Same flow, newer app version | Same — repeated pattern |
| ~2023  | Same flow | Same — "An update to Mazda app is required" |
| 2024/2025 | **OAuth2 PKCE + CAPTCHA** | Old flow completely dead |
| Early 2026 | OAuth2 PKCE (same) | EU `usher_url` reported broken |

The crash0verride11 fork (`github.com/crash0verride11/home-assistant-mazda`)
addressed the 2024/2025 change by implementing the OAuth2 PKCE flow and using
a Chrome extension to capture the auth code from the custom URI scheme redirect.

This broker implements the same approach, bundling the auth logic so endpoints
and constants can be updated without reinstalling HA.

## Current Auth Flow

Mazda now uses **OAuth2 with PKCE** hosted on Azure AD B2C:

```
1. Broker generates authorization URL + PKCE code_verifier/challenge
2. User visits URL in browser → logs in with Mazda credentials
3. Azure AD B2C redirects to: msauth.com.interrait.mymazda://auth?code=<CODE>
4. User captures the code from browser (browser can't open the msauth:// URI)
5. Code POSTed to broker → exchanges for access_token + refresh_token
6. Broker auto-refreshes using refresh_token (~90 day lifetime)
7. Re-auth needed when refresh token expires or Mazda revokes session
```

## Endpoints (All Configurable)

All endpoints have sensible defaults per region but can be overridden in
`broker_config.yaml` without reinstalling:

```yaml
providers:
  mazda:
    type: mazda
    region: NA   # NA, EU, or JP
    endpoints:
      # Update this when you get "app update required" errors:
      app_version: "9.0.8"
      
      # If your region's URL changes:
      # usher_url: "https://ptznwbh8.mazda.com/appapi/v1/"
      # base_url:  "https://ptznwbh8.mazda.com/appapi/v1/"
      
      # If OAuth endpoints change:
      # oauth_auth_url:  "https://..."
      # oauth_token_url: "https://..."
```

### Region-Specific Defaults

| Region | usher_url / base_url |
|--------|---------------------|
| NA     | `https://ptznwbh8.mazda.com/appapi/v1/` |
| EU     | `https://rz97suam.mazda.com/appapi/v1/` ⚠️ reportedly broken Feb 2026 |
| JP     | `https://wcs23lbfa.mazda.com/appapi/v1/` |

**OAuth2 endpoints are the same for all regions** (hosted on Azure AD B2C).

## How to Authenticate

### Option A: Automated Script (Recommended)

```bash
# From your local machine (not HA):
cd /path/to/token-broker
python3 scripts/mazda_auth.py \
  --broker http://homeassistant.local:8765 \
  --admin-key YOUR_ADMIN_KEY

# Or to save tokens to file:
python3 scripts/mazda_auth.py --output mazda_tokens.json
```

The script:
1. Opens your browser to Mazda's login page
2. You log in normally with your Mazda account
3. Browser will try to open `msauth://...` — this will fail or show the URL
4. Copy the `code=` value from the redirect URL
5. Paste it into the script prompt
6. Script exchanges code for tokens and posts them to the broker

### Option B: Via Broker Admin API

```bash
# Step 1: Get the authorization URL
curl http://homeassistant.local:8765/v1/admin/providers/mazda/auth_url \
  -H "X-Admin-Key: YOUR_ADMIN_KEY"

# → Returns:
# {
#   "auth_url": "https://mazda.b2clogin.com/...",
#   "state": "...",
#   "instructions": "..."
# }

# Step 2: Open auth_url in browser, log in, capture the code
# (from the browser redirect URL or error page)

# Step 3: Exchange the code
curl -X POST http://homeassistant.local:8765/v1/admin/providers/mazda/auth_code \
  -H "X-Admin-Key: YOUR_ADMIN_KEY" \
  -H "Content-Type: application/json" \
  -d '{"code": "PASTE_CODE_HERE"}'
```

### Option C: Chrome Extension (crash0verride11 approach)

The crash0verride11 fork includes a Chrome extension that intercepts the
`msauth://` URI scheme and captures the authorization code automatically.
You can:
1. Install the extension from that repo
2. Complete the login flow — extension captures the code
3. Post the code to this broker's admin API (Step 3 above)

## Troubleshooting

### "An update to Mazda app is required"
The `app_version` string in your config is outdated. Check the MyMazda app
version in the App Store or Play Store and update in `broker_config.yaml`:
```yaml
endpoints:
  app_version: "9.0.8"    # Use the current version
```
Then restart the broker. **No HA update needed.**

### EU usher_url not responding (early 2026)
The EU base URL has been reported as changed/broken. Try:
```yaml
region: EU
endpoints:
  # Try alternate EU URLs — check the community forum for latest known working URL
  usher_url: "https://NEW_EU_URL.mazda.com/appapi/v1/"
  base_url:  "https://NEW_EU_URL.mazda.com/appapi/v1/"
```

You can also use the runtime endpoint override API without even restarting:
```bash
curl -X PATCH http://homeassistant.local:8765/v1/admin/providers/mazda/endpoints \
  -H "X-Admin-Key: YOUR_ADMIN_KEY" \
  -H "Content-Type: application/json" \
  -d '{"endpoints": {"usher_url": "https://new-url.mazda.com/appapi/v1/"}}'
```

### Refresh token revoked
Mazda sessions typically last ~90 days. When the refresh token is revoked,
`sensor.token_broker_mazda` will show `needs_human`. Re-run the auth script.

### Rate limiting
Mazda's API rate limits are strict. The broker only fetches when necessary
(respects `refresh_threshold_minutes`). If you hit rate limits, increase that
setting and avoid force-refreshing frequently.
