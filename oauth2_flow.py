"""
Token Broker - Generic OAuth2 Flow Helper

Provides a configurable, endpoint-agnostic OAuth2 handler that:
  - Executes standard authorization_code or refresh_token grants
  - Extracts and returns all standard token fields
  - Works for any OAuth2-compliant provider (Spotify, Google, etc.)
  - Configured entirely via the `endpoints` dict from broker_config.yaml

This is the generic building block. Provider-specific classes (mazda.py,
oauth2.py) use or extend this. The key method `fetch_token_data()` returns
a normalized dict regardless of which grant type was used.
"""
from __future__ import annotations

import base64
import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
import structlog

log = structlog.get_logger(__name__)


class GenericOAuth2Flow:
    """
    Generic OAuth2 flow handler usable by any provider.

    Supports:
      - authorization_code grant (with or without PKCE)
      - refresh_token grant
      - client_credentials grant
      - Configurable client auth: body params or HTTP Basic auth

    All URLs and constants come from the `endpoints` dict, which is
    populated from broker_config.yaml — no hardcoded values.
    """

    def __init__(self, endpoints: dict[str, Any]) -> None:
        """
        Args:
            endpoints: Dict with at minimum:
              token_url:    The OAuth2 token endpoint
              client_id:    OAuth2 client ID
              client_secret: OAuth2 client secret (may be empty for PKCE)
            Optional:
              scope:          OAuth2 scope string
              redirect_uri:   Redirect URI for auth code flow
              auth_method:    "body" (default) or "basic" (HTTP Basic auth)
              extra_params:   Additional params to include in every request
        """
        self.endpoints = endpoints
        self._token_url = endpoints["token_url"]
        self._client_id = endpoints.get("client_id", "")
        self._client_secret = endpoints.get("client_secret", "")
        self._scope = endpoints.get("scope", "")
        self._redirect_uri = endpoints.get("redirect_uri", "")
        self._auth_method = endpoints.get("auth_method", "body")
        self._extra_params: dict[str, str] = endpoints.get("extra_params", {})

    def build_pkce_challenge(self) -> tuple[str, str]:
        """Generate PKCE (code_verifier, code_challenge) pair."""
        code_verifier = secrets.token_urlsafe(64)
        digest = hashlib.sha256(code_verifier.encode()).digest()
        code_challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
        return code_verifier, code_challenge

    def build_authorization_url(
        self,
        auth_url: str,
        state: str | None = None,
        pkce: bool = True,
        extra_params: dict[str, str] | None = None,
    ) -> tuple[str, str | None, str]:
        """
        Build an OAuth2 authorization URL.

        Returns:
            (url, code_verifier_or_None, state)
        """
        code_verifier = None
        params: dict[str, str] = {
            "client_id":     self._client_id,
            "response_type": "code",
            "redirect_uri":  self._redirect_uri,
        }
        if self._scope:
            params["scope"] = self._scope

        state = state or secrets.token_urlsafe(16)
        params["state"] = state

        if pkce:
            code_verifier, code_challenge = self.build_pkce_challenge()
            params["code_challenge"] = code_challenge
            params["code_challenge_method"] = "S256"

        if extra_params:
            params.update(extra_params)

        param_str = "&".join(f"{k}={v}" for k, v in params.items())
        return f"{auth_url}?{param_str}", code_verifier, state

    async def fetch_token_data(
        self,
        grant_type: str,
        extra_payload: dict[str, str] | None = None,
        timeout: int = 30,
    ) -> dict[str, Any]:
        """
        Generic token endpoint request. Returns normalized token data dict:

        {
            "access_token":  str,
            "refresh_token": str | None,
            "id_token":      str | None,
            "token_type":    str,              # usually "Bearer"
            "expires_in":    int,              # seconds
            "expires_at":    str,              # ISO8601 UTC datetime
            "scope":         str | None,
            "raw":           dict              # full response for debugging
        }

        Raises httpx.HTTPStatusError on HTTP errors.
        Raises ValueError if access_token missing from response.
        """
        payload: dict[str, str] = {
            "grant_type": grant_type,
            **self._extra_params,
            **(extra_payload or {}),
        }

        headers = {"Content-Type": "application/x-www-form-urlencoded"}

        if self._auth_method == "basic":
            # HTTP Basic auth — client_id:client_secret in Authorization header
            import base64 as b64
            creds = b64.b64encode(
                f"{self._client_id}:{self._client_secret}".encode()
            ).decode()
            headers["Authorization"] = f"Basic {creds}"
        else:
            # Include credentials in request body
            payload["client_id"] = self._client_id
            if self._client_secret:
                payload["client_secret"] = self._client_secret

        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.post(self._token_url, data=payload, headers=headers)

        if resp.status_code >= 400:
            log.error(
                "oauth2.token_request_failed",
                status=resp.status_code,
                grant_type=grant_type,
                body=resp.text[:500],
            )
            resp.raise_for_status()

        raw = resp.json()

        if "access_token" not in raw:
            raise ValueError(f"Token response missing access_token: {raw}")

        expires_in = int(raw.get("expires_in", 3600))
        expires_at = (datetime.now(timezone.utc) + timedelta(seconds=expires_in)).isoformat()

        normalized = {
            "access_token":  raw["access_token"],
            "refresh_token": raw.get("refresh_token"),
            "id_token":      raw.get("id_token"),
            "token_type":    raw.get("token_type", "Bearer"),
            "expires_in":    expires_in,
            "expires_at":    expires_at,
            "scope":         raw.get("scope", self._scope),
            "raw":           raw,
        }

        log.debug(
            "oauth2.token_fetched",
            grant_type=grant_type,
            expires_at=expires_at,
            has_refresh=bool(normalized["refresh_token"]),
        )
        return normalized

    async def exchange_code(
        self,
        code: str,
        code_verifier: str | None = None,
    ) -> dict[str, Any]:
        """Exchange an authorization code for tokens."""
        payload: dict[str, str] = {
            "code":         code,
            "redirect_uri": self._redirect_uri,
        }
        if code_verifier:
            payload["code_verifier"] = code_verifier

        return await self.fetch_token_data(
            grant_type="authorization_code",
            extra_payload=payload,
        )

    async def refresh(self, refresh_token: str) -> dict[str, Any]:
        """Exchange a refresh token for new tokens."""
        return await self.fetch_token_data(
            grant_type="refresh_token",
            extra_payload={"refresh_token": refresh_token},
        )

    async def client_credentials(self) -> dict[str, Any]:
        """Request tokens using client_credentials grant (no user involved)."""
        return await self.fetch_token_data(grant_type="client_credentials")
