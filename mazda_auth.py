#!/usr/bin/env python3
"""
scripts/mazda_auth.py — Standalone Mazda OAuth2 PKCE Authorization Script

Automates the Mazda Connected Services OAuth2 PKCE flow:
  1. Reads endpoint config from broker_config.yaml (or uses defaults)
  2. Generates authorization URL + PKCE challenge
  3. Opens browser to Mazda's login page
  4. Starts local HTTP server to catch the mymazda:// redirect
     (the browser will fail to open the URI scheme, but some browsers show
      the redirect URL — we also try to catch it via a protocol handler)
  5. Alternatively, displays instructions for manual code capture
  6. Exchanges authorization code for tokens
  7. Posts tokens to the running broker (or saves to file)

Usage:
  # Full automated flow (posts to running broker):
  python3 scripts/mazda_auth.py --broker http://homeassistant.local:8765 \
                                 --admin-key YOUR_ADMIN_KEY \
                                 --provider mazda

  # Save tokens to file instead (for manual seeding):
  python3 scripts/mazda_auth.py --output mazda_tokens.json

  # Use custom config file:
  python3 scripts/mazda_auth.py --config /path/to/broker_config.yaml

Inspired by the approach in crash0verride11/home-assistant-mazda,
which uses a Chrome extension to capture the authorization code from
the mymazda:// URI scheme redirect. This script provides an alternative
using a local HTTP server.
"""
import argparse
import asyncio
import base64
import hashlib
import json
import os
import secrets
import sys
import urllib.parse
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread

import httpx
import yaml

# ---------------------------------------------------------------------------
# Default Mazda endpoints (same as config_loader.py)
# ---------------------------------------------------------------------------

DEFAULTS = {
    "NA": {
        "oauth_auth_url":  "https://mazda.b2clogin.com/mazda.onmicrosoft.com/B2C_1A_signup_signin/oauth2/v2.0/authorize",
        "oauth_token_url": "https://mazda.b2clogin.com/mazda.onmicrosoft.com/B2C_1A_signup_signin/oauth2/v2.0/token",
        "oauth_client_id": "3de8c9a2-56eb-4e13-a8ba-b4bfd1b57e68",
        "oauth_redirect":  "msauth.com.interrait.mymazda://auth",
        "oauth_scope":     (
            "openid offline_access "
            "https://mazda.onmicrosoft.com/34a272f6-373e-462e-85de-abde3a25d7c1/Vehicle.ReadWrite"
        ),
    },
    "EU": {
        "oauth_auth_url":  "https://mazda.b2clogin.com/mazda.onmicrosoft.com/B2C_1A_signup_signin/oauth2/v2.0/authorize",
        "oauth_token_url": "https://mazda.b2clogin.com/mazda.onmicrosoft.com/B2C_1A_signup_signin/oauth2/v2.0/token",
        "oauth_client_id": "3de8c9a2-56eb-4e13-a8ba-b4bfd1b57e68",
        "oauth_redirect":  "msauth.com.interrait.mymazda://auth",
        "oauth_scope":     (
            "openid offline_access "
            "https://mazda.onmicrosoft.com/34a272f6-373e-462e-85de-abde3a25d7c1/Vehicle.ReadWrite"
        ),
    },
}

# ---------------------------------------------------------------------------
# Local redirect capture server
# We register a temporary local redirect URI that catches the code parameter.
# Note: Mazda uses a custom URI scheme (msauth://...) which browsers can't
# really redirect to a local server. But Azure AD B2C does support 
# localhost redirect URIs in some configs — and some forks work around this.
# The primary capture method is still manual paste with browser instructions.
# ---------------------------------------------------------------------------

_captured_code: str | None = None
_capture_state: str | None = None


class _RedirectHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        global _captured_code
        parsed = urllib.parse.urlparse(self.path)
        params = urllib.parse.parse_qs(parsed.query)
        code = params.get("code", [None])[0]
        if code:
            _captured_code = code
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"""
<html><body style="font-family:sans-serif;padding:40px;text-align:center">
<h2 style="color:green">&#10003; Authorization successful!</h2>
<p>You can close this window. The Token Broker has captured your credentials.</p>
</body></html>""")
        else:
            self.send_response(400)
            self.end_headers()

    def log_message(self, *args):
        pass  # Suppress access logs


def _start_local_server(port: int = 8766) -> HTTPServer:
    server = HTTPServer(("127.0.0.1", port), _RedirectHandler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


# ---------------------------------------------------------------------------
# PKCE helpers
# ---------------------------------------------------------------------------

def build_pkce() -> tuple[str, str]:
    code_verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(code_verifier.encode()).digest()
    code_challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    return code_verifier, code_challenge


def build_auth_url(endpoints: dict, code_challenge: str, state: str) -> str:
    params = {
        "client_id":             endpoints["oauth_client_id"],
        "response_type":         "code",
        "redirect_uri":          endpoints["oauth_redirect"],
        "scope":                 endpoints["oauth_scope"],
        "state":                 state,
        "code_challenge":        code_challenge,
        "code_challenge_method": "S256",
        "prompt":                "login",
    }
    return endpoints["oauth_auth_url"] + "?" + urllib.parse.urlencode(params)


# ---------------------------------------------------------------------------
# Token exchange
# ---------------------------------------------------------------------------

async def exchange_code(endpoints: dict, code: str, code_verifier: str) -> dict:
    payload = {
        "client_id":     endpoints["oauth_client_id"],
        "grant_type":    "authorization_code",
        "code":          code,
        "redirect_uri":  endpoints["oauth_redirect"],
        "code_verifier": code_verifier,
    }
    async with httpx.AsyncClient(timeout=30) as client:
        resp = await client.post(
            endpoints["oauth_token_url"],
            data=payload,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
    if resp.status_code != 200:
        print(f"\n[ERROR] Token exchange failed: {resp.status_code}")
        print(resp.text)
        sys.exit(1)
    return resp.json()


# ---------------------------------------------------------------------------
# Main flow
# ---------------------------------------------------------------------------

async def main():
    parser = argparse.ArgumentParser(description="Mazda OAuth2 PKCE Authorization")
    parser.add_argument("--config", default="/data/broker_config.yaml",
                        help="Path to broker_config.yaml")
    parser.add_argument("--region", default=None,
                        help="Region override: NA, EU, JP (default: from config)")
    parser.add_argument("--provider", default="mazda",
                        help="Provider slug in broker_config.yaml (default: mazda)")
    parser.add_argument("--broker", default=None,
                        help="Broker URL to post tokens to (e.g. http://localhost:8765)")
    parser.add_argument("--admin-key", default=None,
                        help="Admin key for the broker API")
    parser.add_argument("--output", default="mazda_tokens.json",
                        help="Output file for tokens (used if --broker not set)")
    parser.add_argument("--no-browser", action="store_true",
                        help="Print auth URL instead of opening browser")
    args = parser.parse_args()

    # Load endpoints from config
    endpoints = dict(DEFAULTS["NA"])  # start with NA defaults
    config_path = Path(args.config)
    if config_path.exists():
        with open(config_path) as f:
            cfg = yaml.safe_load(f) or {}
        provider_cfg = cfg.get("providers", {}).get(args.provider, {})
        region = args.region or provider_cfg.get("region", "NA")
        endpoints = dict(DEFAULTS.get(region, DEFAULTS["NA"]))
        # Apply any config overrides
        cfg_endpoints = provider_cfg.get("endpoints", {})
        endpoints.update(cfg_endpoints)
        print(f"[+] Loaded config from {config_path} (region: {region})")
    else:
        region = args.region or "NA"
        endpoints = dict(DEFAULTS.get(region, DEFAULTS["NA"]))
        print(f"[!] Config not found at {config_path}, using {region} defaults")

    # Generate PKCE
    code_verifier, code_challenge = build_pkce()
    state = secrets.token_urlsafe(16)
    auth_url = build_auth_url(endpoints, code_challenge, state)

    print("\n" + "=" * 60)
    print("MAZDA CONNECTED SERVICES — OAUTH2 PKCE AUTHORIZATION")
    print("=" * 60)
    print(f"\nRegion:     {region}")
    print(f"Auth URL:   {auth_url[:80]}...")
    print(f"\nEndpoint details:")
    print(f"  oauth_auth_url:  {endpoints['oauth_auth_url']}")
    print(f"  oauth_token_url: {endpoints['oauth_token_url']}")
    print(f"  oauth_client_id: {endpoints['oauth_client_id']}")
    print()

    # Open browser
    if args.no_browser:
        print("[!] Open this URL in your browser:")
        print(f"\n{auth_url}\n")
    else:
        print("[+] Opening browser to Mazda login page...")
        webbrowser.open(auth_url)

    print("\nINSTRUCTIONS:")
    print("  1. Log in with your Mazda account credentials")
    print("  2. After login, the browser will show an error or try to open")
    print("     the MyMazda app via the msauth:// URI scheme")
    print("  3. Look for the redirect URL in the browser address bar or error page")
    print("     It will contain: ...?code=<AUTHORIZATION_CODE>&state=...")
    print("  4. Copy the 'code' value and paste it below\n")
    print("  TIP: In Chrome, the redirect may appear as a failed navigation to")
    print("       'msauth.com.interrait.mymazda://auth?code=...'")
    print("       The code value is between 'code=' and '&state'\n")

    # Get authorization code from user
    print("-" * 60)
    code_input = input("Paste the authorization code (or full redirect URL): ").strip()

    # Extract code from full URL if pasted
    if "code=" in code_input:
        parsed = urllib.parse.urlparse(code_input if "://" in code_input else "x://x?" + code_input.split("?", 1)[-1])
        params = urllib.parse.parse_qs(parsed.query)
        auth_code = params.get("code", [None])[0]
        if not auth_code:
            print("[ERROR] Could not extract code from URL")
            sys.exit(1)
    else:
        auth_code = code_input

    print(f"\n[+] Exchanging authorization code for tokens...")
    token_data = await exchange_code(endpoints, auth_code, code_verifier)

    # Build output
    from datetime import datetime, timedelta, timezone
    expires_in = token_data.get("expires_in", 3600)
    expires_at = (datetime.now(timezone.utc) + timedelta(seconds=expires_in)).isoformat()
    tokens = {
        "access_token":  token_data["access_token"],
        "refresh_token": token_data.get("refresh_token"),
        "id_token":      token_data.get("id_token"),
        "expires_in":    expires_in,
        "expires_at":    expires_at,
        "region":        region,
    }

    print(f"[+] Token exchange successful!")
    print(f"    Access token: {tokens['access_token'][:20]}...")
    print(f"    Has refresh:  {bool(tokens['refresh_token'])}")
    print(f"    Expires at:   {expires_at}")

    # Post to broker or save to file
    if args.broker:
        admin_key = args.admin_key or os.environ.get("TB_ADMIN_KEY", "")
        if not admin_key:
            admin_key = input("\nEnter admin key for broker: ").strip()
        url = f"{args.broker.rstrip('/')}/v1/admin/providers/{args.provider}/tokens"
        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.post(
                url,
                json=tokens,
                headers={"X-Admin-Key": admin_key},
            )
        if resp.status_code == 200:
            print(f"\n[+] Tokens posted to broker at {url}")
            print("[+] Mazda provider is now authenticated!")
        else:
            print(f"\n[ERROR] Failed to post to broker: {resp.status_code} {resp.text}")
            print(f"[!] Saving to {args.output} instead")
            Path(args.output).write_text(json.dumps(tokens, indent=2))
    else:
        Path(args.output).write_text(json.dumps(tokens, indent=2))
        print(f"\n[+] Tokens saved to {args.output}")
        print(f"[!] Post to broker manually:")
        print(f"    curl -X POST {args.broker or 'http://homeassistant.local:8765'}"
              f"/v1/admin/providers/{args.provider}/tokens \\")
        print(f"      -H 'X-Admin-Key: YOUR_ADMIN_KEY' \\")
        print(f"      -H 'Content-Type: application/json' \\")
        print(f"      -d @{args.output}")

    print("\n[+] Done. The broker will auto-refresh tokens using the refresh_token.")


if __name__ == "__main__":
    asyncio.run(main())
