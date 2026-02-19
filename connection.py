"""
pymazda.connection - Mazda Connected Services API connection layer

Handles:
  1. OAuth2 PKCE token exchange (new auth flow as of 2024/2025)
  2. Token refresh using stored refresh_token
  3. Signed API requests to Mazda's backend

All endpoint URLs and constants come from the `endpoints` dict passed at
construction, which is populated from broker_config.yaml with region-specific
defaults from config_loader.py. Update any constant without touching code.

OAuth2 PKCE flow (replaces old username/password):
  - User visits Mazda's OAuth authorization URL in their browser
  - After login, Mazda redirects to msauth.com.interrait.mymazda://auth?code=...
  - The authorization code is extracted (via Chrome extension, manual copy, or
    the broker's built-in mini HTTP server that catches the redirect)
  - Code is exchanged here for access_token + refresh_token
  - Refresh tokens are used for all subsequent token renewal (no re-auth needed
    until Mazda revokes the session or the refresh token expires ~90 days)
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import re
import secrets
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
import structlog

log = structlog.get_logger(__name__)

# ---------------------------------------------------------------------------
# Mazda API request signing constants
# These are embedded in the original pymazda and match what the app sends.
# Overridable via endpoints config.
# ---------------------------------------------------------------------------

_DEFAULT_APP_CODE = "202007270941270111799"
_SIGNING_METHOD = "HMACSHA256"


class MazdaAuthenticationException(Exception):
    """Raised when authentication fails (bad credentials, expired session, etc.)"""

class MazdaTokenExpiredException(Exception):
    """Raised when the access token is expired and needs refresh."""

class MazdaAPIException(Exception):
    """Raised when the Mazda API returns an error response."""

class MazdaAccountLockedException(Exception):
    """Raised when the account is locked (too many failed logins)."""


class MazdaConnection:
    """
    Handles all HTTP communication with the Mazda Connected Services API.

    All tunable constants (URLs, version strings, client IDs) are accepted
    via the `endpoints` dict so they can be updated from broker_config.yaml.
    """

    def __init__(
        self,
        endpoints: dict[str, str],
        stored_tokens: dict[str, Any] | None = None,
    ) -> None:
        """
        Args:
            endpoints: dict from config_loader with all Mazda endpoint URLs
                       and constants. Region-specific defaults already applied.
            stored_tokens: previously persisted tokens dict (access_token,
                           refresh_token, expires_at) or None if not yet authed.
        """
        self.endpoints = endpoints
        self._base_url = endpoints["base_url"]
        self._oauth_token_url = endpoints["oauth_token_url"]
        self._oauth_client_id = endpoints["oauth_client_id"]
        self._oauth_redirect = endpoints["oauth_redirect"]
        self._oauth_scope = endpoints["oauth_scope"]
        self._app_version = endpoints.get("app_version", "9.0.8")
        self._app_os = endpoints.get("app_os", "iOS")
        self._app_os_version = endpoints.get("app_os_version", "17.0")
        self._app_code = endpoints.get("app_code", _DEFAULT_APP_CODE)

        # Device ID — generate once and persist via stored_tokens
        self._device_id = (
            endpoints.get("device_id")
            or (stored_tokens or {}).get("device_id")
            or str(uuid.uuid4())
        )

        # Token state
        self._access_token: str | None = None
        self._refresh_token: str | None = None
        self._id_token: str | None = None
        self._expires_at: datetime | None = None

        if stored_tokens:
            self._load_tokens(stored_tokens)

    # ------------------------------------------------------------------
    # Public token state
    # ------------------------------------------------------------------

    def _load_tokens(self, tokens: dict[str, Any]) -> None:
        self._access_token = tokens.get("access_token")
        self._refresh_token = tokens.get("refresh_token")
        self._id_token = tokens.get("id_token")
        self._device_id = tokens.get("device_id", self._device_id)
        expires_str = tokens.get("expires_at")
        if expires_str:
            self._expires_at = datetime.fromisoformat(expires_str)

    def serialize_tokens(self) -> dict[str, Any]:
        """Serialize current token state for encrypted storage."""
        return {
            "access_token": self._access_token,
            "refresh_token": self._refresh_token,
            "id_token": self._id_token,
            "expires_at": self._expires_at.isoformat() if self._expires_at else None,
            "device_id": self._device_id,
        }

    @property
    def is_authenticated(self) -> bool:
        return bool(self._access_token)

    @property
    def token_expiring(self) -> bool:
        """True if token expires within 10 minutes."""
        if not self._expires_at:
            return False
        return datetime.now(timezone.utc) >= self._expires_at - timedelta(minutes=10)

    @property
    def token_expired(self) -> bool:
        if not self._expires_at:
            return False
        return datetime.now(timezone.utc) >= self._expires_at

    @property
    def has_refresh_token(self) -> bool:
        return bool(self._refresh_token)

    # ------------------------------------------------------------------
    # OAuth2 PKCE flow
    # ------------------------------------------------------------------

    def build_authorization_url(self) -> tuple[str, str, str]:
        """
        Build the OAuth2 PKCE authorization URL for the user to visit.

        Returns:
            (auth_url, code_verifier, state) — code_verifier and state must
            be stored and passed to exchange_authorization_code() later.
        """
        # Generate PKCE code_verifier and code_challenge
        code_verifier = secrets.token_urlsafe(64)
        code_challenge = base64.urlsafe_b64encode(
            hashlib.sha256(code_verifier.encode()).digest()
        ).rstrip(b"=").decode()

        state = secrets.token_urlsafe(16)

        params = {
            "client_id":             self._oauth_client_id,
            "response_type":         "code",
            "redirect_uri":          self._oauth_redirect,
            "scope":                 self._oauth_scope,
            "state":                 state,
            "code_challenge":        code_challenge,
            "code_challenge_method": "S256",
            "prompt":                "login",
        }

        param_str = "&".join(f"{k}={v}" for k, v in params.items())
        auth_url = f"{self.endpoints['oauth_auth_url']}?{param_str}"

        return auth_url, code_verifier, state

    async def exchange_authorization_code(
        self,
        authorization_code: str,
        code_verifier: str,
    ) -> dict[str, Any]:
        """
        Exchange an authorization code (captured from the browser redirect)
        for access_token + refresh_token.

        The authorization code comes from the mymazda:// URI scheme redirect
        after the user logs in via the browser.

        Returns serialized token dict.
        """
        log.info("mazda.exchange_code", redirect=self._oauth_redirect)

        payload = {
            "client_id":     self._oauth_client_id,
            "grant_type":    "authorization_code",
            "code":          authorization_code,
            "redirect_uri":  self._oauth_redirect,
            "code_verifier": code_verifier,
        }

        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.post(
                self._oauth_token_url,
                data=payload,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )

        if resp.status_code != 200:
            raise MazdaAuthenticationException(
                f"Token exchange failed: {resp.status_code} {resp.text[:500]}"
            )

        token_data = resp.json()
        self._store_token_response(token_data)

        log.info(
            "mazda.code_exchange_success",
            expires_at=self._expires_at.isoformat() if self._expires_at else "unknown",
        )
        return self.serialize_tokens()

    async def refresh_access_token(self) -> dict[str, Any]:
        """
        Use the stored refresh_token to get a new access_token.
        Called automatically when token is expiring/expired.

        Returns updated serialized token dict.
        """
        if not self._refresh_token:
            raise MazdaAuthenticationException(
                "No refresh token stored — full re-authentication required. "
                "Run the OAuth flow again via the admin API."
            )

        log.info("mazda.token_refresh")

        payload = {
            "client_id":     self._oauth_client_id,
            "grant_type":    "refresh_token",
            "refresh_token": self._refresh_token,
        }

        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.post(
                self._oauth_token_url,
                data=payload,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )

        if resp.status_code == 400:
            error_data = resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {}
            error = error_data.get("error", "")
            if error in ("invalid_grant", "expired_token"):
                raise MazdaAuthenticationException(
                    f"Refresh token rejected ({error}) — re-authentication required"
                )
            raise MazdaAuthenticationException(
                f"Token refresh failed: {resp.status_code} {resp.text[:500]}"
            )

        if resp.status_code != 200:
            raise MazdaAPIException(
                f"Token refresh HTTP error: {resp.status_code} {resp.text[:200]}"
            )

        token_data = resp.json()
        self._store_token_response(token_data)

        log.info(
            "mazda.token_refresh_success",
            expires_at=self._expires_at.isoformat() if self._expires_at else "unknown",
        )
        return self.serialize_tokens()

    def _store_token_response(self, token_data: dict[str, Any]) -> None:
        """Parse and store token response from OAuth2 token endpoint."""
        self._access_token = token_data["access_token"]
        self._id_token = token_data.get("id_token")

        # Some flows rotate the refresh token; always take the new one if present
        if "refresh_token" in token_data:
            self._refresh_token = token_data["refresh_token"]

        expires_in = token_data.get("expires_in", 3600)
        self._expires_at = datetime.now(timezone.utc) + timedelta(seconds=int(expires_in))

    # ------------------------------------------------------------------
    # Mazda API request layer
    # ------------------------------------------------------------------

    def _build_headers(self) -> dict[str, str]:
        """Build the standard headers Mazda's API expects."""
        return {
            "User-Agent": (
                f"MazdaApp/{self._app_version} "
                f"({self._app_os}; {self._app_os} {self._app_os_version}; Scale/2.00)"
            ),
            "device-id":    self._device_id,
            "app-code":     self._app_code,
            "app-version":  self._app_version,
            "os-type":      self._app_os,
            "os-version":   self._app_os_version,
            "Accept":       "application/json",
            "Content-Type": "application/json; charset=utf-8",
        }

    async def _ensure_valid_token(self) -> None:
        """Refresh token if needed before making an API call."""
        if not self._access_token:
            raise MazdaAuthenticationException(
                "Not authenticated. Complete the OAuth flow first."
            )
        if self.token_expiring or self.token_expired:
            await self.refresh_access_token()

    async def api_request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        retry_on_auth_fail: bool = True,
    ) -> dict[str, Any]:
        """
        Make an authenticated request to the Mazda API.

        Automatically refreshes the access token if needed.
        Retries once after a 401 in case the token expired mid-flight.
        """
        await self._ensure_valid_token()

        url = f"{self._base_url}{path}"
        headers = self._build_headers()
        headers["Authorization"] = f"Bearer {self._access_token}"

        async with httpx.AsyncClient(timeout=30) as client:
            if method.upper() == "GET":
                resp = await client.get(url, headers=headers)
            else:
                resp = await client.post(url, headers=headers, json=body or {})

        if resp.status_code == 401 and retry_on_auth_fail:
            log.info("mazda.api_401_refresh_retry")
            await self.refresh_access_token()
            return await self.api_request(method, path, body, retry_on_auth_fail=False)

        if resp.status_code != 200:
            raise MazdaAPIException(
                f"API request failed: {resp.status_code} {path} — {resp.text[:300]}"
            )

        data = resp.json()

        # Mazda API wraps errors in 200 responses
        result_code = data.get("resultCode", "")
        if result_code == "OVER_RATE_LIMIT":
            raise MazdaAPIException("Rate limit exceeded — try again later")
        if result_code and result_code != "200S":
            message = data.get("message", f"API error: {result_code}")
            if "update" in message.lower() and "required" in message.lower():
                raise MazdaAPIException(
                    f"Mazda requires app update: {message}. "
                    f"Update 'app_version' in broker_config.yaml under "
                    f"providers.mazda.endpoints.app_version"
                )
            raise MazdaAPIException(f"API error {result_code}: {message}")

        return data
