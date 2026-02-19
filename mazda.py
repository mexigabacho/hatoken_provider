"""
Token Broker - Mazda Connected Services Provider

Uses the bundled pymazda library with all endpoints and constants sourced
from broker_config.yaml. This means:

  - Mazda bumps required app version → update app_version in YAML, restart
  - EU usher_url changes → update usher_url in YAML, restart
  - New OAuth2 flow → update oauth_token_url / oauth_auth_url in YAML, restart
  - No HA add-on update needed for any of the above

Auth flow (new as of 2024/2025):
  Mazda now uses OAuth2 PKCE with CAPTCHA protection. The old username/password
  flow is dead. The flow requires:
    1. Broker generates authorization URL (GET /v1/admin/providers/mazda/auth_url)
    2. User visits URL in browser, logs in with their Mazda credentials
    3. After login, Mazda redirects to msauth.com.interrait.mymazda://auth?code=...
    4. User (or Chrome extension) captures the `code` from the redirect URL
    5. Code is POSTed to broker (POST /v1/admin/providers/mazda/auth_code)
    6. Broker exchanges it for access_token + refresh_token
    7. Tokens stored encrypted; refresh handled automatically (90-day refresh TTL)

The `scripts/mazda_auth.py` script automates steps 1-5 with a local HTTP
server and browser launch to catch the redirect.

Config example:
  providers:
    mazda:
      type: mazda
      region: NA          # NA, EU, or JP
      endpoints:          # All optional — defaults from config_loader.py
        app_version: "9.0.8"              # Bump this when Mazda demands update
        usher_url: "https://..."          # Override if region URL changes
        oauth_token_url: "https://..."    # Override if token endpoint moves
      refresh_threshold_minutes: 30
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from .base import BaseProvider, CredentialStatus
from ..pymazda.client import Client as MazdaClient
from ..pymazda.connection import MazdaAuthenticationException, MazdaAPIException


class MazdaProvider(BaseProvider):
    """
    Mazda Connected Services credential provider.

    Manages OAuth2 PKCE tokens for Mazda's API. Exposes the authorization
    URL generation and code exchange as admin API operations, then handles
    automatic token refresh using the stored refresh token.
    """

    def __init__(self, slug: str, config: dict[str, Any], store) -> None:
        super().__init__(slug, config, store)
        self._endpoints: dict[str, str] = config.get("endpoints", {})
        self._client: MazdaClient | None = None
        self._needs_human = False
        # PKCE state stored during auth flow (code_verifier, state)
        self._pending_auth: dict[str, str] | None = None

    @property
    def needs_human(self) -> bool:
        return self._needs_human

    @property
    def region(self) -> str:
        return self.config.get("region", "NA").upper()

    async def setup(self) -> None:
        """Load persisted tokens and reconstruct the Mazda client."""
        stored = await self.store.load_credential(self.slug)
        tokens = None
        if stored:
            try:
                tokens = json.loads(stored)
            except Exception as exc:
                self.log.warning("mazda.failed_to_parse_stored_tokens", error=str(exc))

        self._client = MazdaClient(endpoints=self._endpoints, stored_tokens=tokens)

        if self._client.is_authenticated:
            # Restore expiry state from stored tokens
            t = self._client.serialize_tokens()
            if t.get("expires_at"):
                self._expires_at = datetime.fromisoformat(t["expires_at"])
            self._set_ok()
            self.log.info(
                "mazda.loaded_from_store",
                region=self.region,
                has_refresh=self._client.has_refresh_token,
                expiring=self._client.token_expiring,
            )
        else:
            self._set_needs_human(
                "No stored tokens — complete OAuth2 PKCE authorization. "
                "Call GET /v1/admin/providers/mazda/auth_url to start."
            )
            self._needs_human = True

    async def fetch(self) -> dict[str, Any]:
        """Return current Mazda access token, refreshing if needed."""
        if not self._client:
            await self.setup()

        if self._needs_human:
            return self._make_response()

        # Proactively refresh if token is expiring
        if self._status in (CredentialStatus.EXPIRING, CredentialStatus.EXPIRED):
            return await self.refresh()

        tokens = self._client.serialize_tokens()
        return self._make_response(data=self._token_data(tokens))

    async def refresh(self) -> dict[str, Any]:
        """Refresh the Mazda access token using the stored refresh token."""
        if not self._client:
            await self.setup()

        if not self._client.has_refresh_token:
            self._set_needs_human("No refresh token — re-run OAuth2 authorization flow")
            self._needs_human = True
            return self._make_response()

        try:
            updated_tokens = await self._client.refresh_tokens()
            await self._save_tokens(updated_tokens)
            self._needs_human = False
            self.log.info("mazda.refreshed", expires_at=updated_tokens.get("expires_at"))
            return self._make_response(data=self._token_data(updated_tokens))

        except MazdaAuthenticationException as exc:
            # Refresh token revoked — need full re-auth
            self._set_needs_human(f"Re-authentication required: {exc}")
            self._needs_human = True
            return self._make_response()

        except MazdaAPIException as exc:
            err = str(exc)
            if "app_version" in err.lower() or "update" in err.lower():
                self._set_needs_human(
                    f"Mazda requires app update. Set app_version in broker_config.yaml "
                    f"under providers.{self.slug}.endpoints.app_version. Error: {exc}"
                )
                self._needs_human = True
            else:
                self._set_error(err)
            return self._make_response()

        except Exception as exc:
            self._set_error(str(exc))
            return self._make_response()

    async def health(self) -> dict[str, Any]:
        h = self._make_health()
        h["region"] = self.region
        h["app_version"] = self._endpoints.get("app_version", "unknown")
        h["oauth_token_url"] = self._endpoints.get("oauth_token_url", "")
        h["usher_url"] = self._endpoints.get("usher_url", "")
        return h

    # ------------------------------------------------------------------
    # OAuth2 PKCE flow management (called by admin API routes)
    # ------------------------------------------------------------------

    def start_auth_flow(self) -> dict[str, str]:
        """
        Step 1: Generate the authorization URL for the user to visit.

        Returns dict with:
          auth_url:      The URL to open in a browser
          instructions:  Human-readable instructions
          state:         PKCE state (stored internally for verification)
        """
        if not self._client:
            self._client = MazdaClient(endpoints=self._endpoints)

        auth_url, code_verifier, state = self._client.build_authorization_url()

        # Store PKCE state for the exchange step
        self._pending_auth = {"code_verifier": code_verifier, "state": state}

        region_note = ""
        if self.region == "EU":
            region_note = (
                " NOTE: EU endpoints have been reported as unstable in early 2026. "
                "If auth fails, check/update usher_url in broker_config.yaml."
            )

        return {
            "auth_url": auth_url,
            "state": state,
            "instructions": (
                "1. Open auth_url in your browser and log in with your Mazda account.\n"
                "2. After login, the browser will attempt to open a mymazda:// URI.\n"
                "3. Copy the full redirect URL (or just the 'code' parameter) from "
                "   the address bar or browser error page.\n"
                "4. POST the code to: /v1/admin/providers/mazda/auth_code\n"
                "   Body: {\"code\": \"<authorization_code>\"}\n"
                "   Or use scripts/mazda_auth.py for automated capture." + region_note
            ),
        }

    async def complete_auth_flow(self, authorization_code: str, state: str | None = None) -> dict[str, Any]:
        """
        Step 2: Exchange the authorization code for tokens.

        Args:
            authorization_code: The `code` param from the mymazda:// redirect
            state: Optional state for verification (skipped if not provided)

        Returns updated credential envelope.
        """
        if not self._client:
            self._client = MazdaClient(endpoints=self._endpoints)

        if not self._pending_auth:
            # Allow completing without the PKCE verifier if user provides code
            # directly (e.g., from a previous browser session or Chrome extension)
            self.log.warning(
                "mazda.no_pending_auth",
                note="Proceeding without stored code_verifier — PKCE verification skipped",
            )
            code_verifier = ""
        else:
            if state and state != self._pending_auth.get("state"):
                raise ValueError("OAuth2 state mismatch — possible CSRF attempt")
            code_verifier = self._pending_auth["code_verifier"]
            self._pending_auth = None

        try:
            tokens = await self._client.exchange_authorization_code(
                authorization_code, code_verifier
            )
            await self._save_tokens(tokens)
            self._needs_human = False
            self.log.info("mazda.auth_completed", expires_at=tokens.get("expires_at"))
            return self._make_response(data=self._token_data(tokens))

        except MazdaAuthenticationException as exc:
            self._set_needs_human(f"Authorization code exchange failed: {exc}")
            raise

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    async def _save_tokens(self, tokens: dict[str, Any]) -> None:
        """Persist tokens to encrypted store and update internal state."""
        await self.store.store_credential(self.slug, json.dumps(tokens))
        expires_str = tokens.get("expires_at")
        if expires_str:
            self._expires_at = datetime.fromisoformat(expires_str)
        self._set_ok()

    def _token_data(self, tokens: dict[str, Any] | None = None) -> dict[str, Any]:
        t = tokens or (self._client.serialize_tokens() if self._client else {})
        return {
            "access_token":  t.get("access_token"),
            "id_token":      t.get("id_token"),
            "expires_at":    t.get("expires_at"),
            "region":        self.region,
            "app_version":   self._endpoints.get("app_version", ""),
        }

    def get_endpoint_info(self) -> dict[str, Any]:
        """Return current endpoint configuration (for admin UI / debugging)."""
        return {
            "region":          self.region,
            "app_version":     self._endpoints.get("app_version"),
            "usher_url":       self._endpoints.get("usher_url"),
            "base_url":        self._endpoints.get("base_url"),
            "oauth_auth_url":  self._endpoints.get("oauth_auth_url"),
            "oauth_token_url": self._endpoints.get("oauth_token_url"),
            "oauth_client_id": self._endpoints.get("oauth_client_id"),
            "oauth_redirect":  self._endpoints.get("oauth_redirect"),
        }
