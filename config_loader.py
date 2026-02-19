"""
Token Broker - Configuration Loader

Reads broker_config.yaml and provides typed access to all settings.

Design goal: every provider-specific constant (endpoint URL, app version,
client ID, scope, etc.) is configurable without touching code. Each provider
defines its own defaults in code; the config file overrides only what needs
to change. This means fixing a broken Mazda endpoint = edit YAML + restart.

Config file location: /data/broker_config.yaml (HA add-on persistent data dir)
"""
from __future__ import annotations

import os
import secrets
from pathlib import Path
from typing import Any

import structlog
import yaml

log = structlog.get_logger(__name__)

# ---------------------------------------------------------------------------
# Default endpoint tables — override any of these in broker_config.yaml
# under providers.<slug>.endpoints.<key>
# ---------------------------------------------------------------------------

MAZDA_ENDPOINT_DEFAULTS: dict[str, dict[str, str]] = {
    "NA": {
        # North America
        "usher_url":       "https://ptznwbh8.mazda.com/appapi/v1/",
        "app_code":        "202007270941270111799",
        "base_url":        "https://ptznwbh8.mazda.com/appapi/v1/",
        "oauth_auth_url":  "https://mazda.b2clogin.com/mazda.onmicrosoft.com/B2C_1A_signup_signin/oauth2/v2.0/authorize",
        "oauth_token_url": "https://mazda.b2clogin.com/mazda.onmicrosoft.com/B2C_1A_signup_signin/oauth2/v2.0/token",
        "oauth_client_id": "3de8c9a2-56eb-4e13-a8ba-b4bfd1b57e68",
        "oauth_redirect":  "msauth.com.interrait.mymazda://auth",
        "oauth_scope":     "openid offline_access https://mazda.onmicrosoft.com/34a272f6-373e-462e-85de-abde3a25d7c1/Vehicle.ReadWrite",
        "app_version":     "9.0.8",
        "app_os":          "iOS",
        "app_os_version":  "17.0",
        "device_id":       "",       # generated per-install if blank
    },
    "EU": {
        # Europe — usher_url reportedly unstable as of early 2026
        "usher_url":       "https://rz97suam.mazda.com/appapi/v1/",
        "app_code":        "202007270941270111799",
        "base_url":        "https://rz97suam.mazda.com/appapi/v1/",
        "oauth_auth_url":  "https://mazda.b2clogin.com/mazda.onmicrosoft.com/B2C_1A_signup_signin/oauth2/v2.0/authorize",
        "oauth_token_url": "https://mazda.b2clogin.com/mazda.onmicrosoft.com/B2C_1A_signup_signin/oauth2/v2.0/token",
        "oauth_client_id": "3de8c9a2-56eb-4e13-a8ba-b4bfd1b57e68",
        "oauth_redirect":  "msauth.com.interrait.mymazda://auth",
        "oauth_scope":     "openid offline_access https://mazda.onmicrosoft.com/34a272f6-373e-462e-85de-abde3a25d7c1/Vehicle.ReadWrite",
        "app_version":     "9.0.8",
        "app_os":          "iOS",
        "app_os_version":  "17.0",
        "device_id":       "",
    },
    "JP": {
        # Japan
        "usher_url":       "https://wcs23lbfa.mazda.com/appapi/v1/",
        "app_code":        "202007270941270111799",
        "base_url":        "https://wcs23lbfa.mazda.com/appapi/v1/",
        "oauth_auth_url":  "https://mazda.b2clogin.com/mazda.onmicrosoft.com/B2C_1A_signup_signin/oauth2/v2.0/authorize",
        "oauth_token_url": "https://mazda.b2clogin.com/mazda.onmicrosoft.com/B2C_1A_signup_signin/oauth2/v2.0/token",
        "oauth_client_id": "3de8c9a2-56eb-4e13-a8ba-b4bfd1b57e68",
        "oauth_redirect":  "msauth.com.interrait.mymazda://auth",
        "oauth_scope":     "openid offline_access https://mazda.onmicrosoft.com/34a272f6-373e-462e-85de-abde3a25d7c1/Vehicle.ReadWrite",
        "app_version":     "9.0.8",
        "app_os":          "iOS",
        "app_os_version":  "17.0",
        "device_id":       "",
    },
}


TEMPLATE_CONFIG = """\
# Token Broker Configuration
# Location: /data/broker_config.yaml
#
# Edit this file to configure providers and clients.
# Restart the add-on after making changes.
#
# ENDPOINT OVERRIDES: Any provider endpoint URL, app version, client ID, or
# other constant can be overridden here without touching code. This lets you
# fix broken integrations (e.g. Mazda requiring a new app version) by editing
# this file and restarting — no HA update needed.

# Admin key for /v1/admin/* endpoints.
# Also settable via TB_ADMIN_KEY environment variable.
admin_key: "{admin_key}"

# ---------------------------------------------------------------------------
# Providers
# ---------------------------------------------------------------------------
providers: {{}}
  # See broker_config.example.yaml for full provider examples

# ---------------------------------------------------------------------------
# Clients
# ---------------------------------------------------------------------------
clients: {{}}
  # See broker_config.example.yaml for client configuration examples
"""


def _deep_merge(base: dict, override: dict) -> dict:
    """Recursively merge override into base, returning new dict."""
    result = dict(base)
    for k, v in override.items():
        if k in result and isinstance(result[k], dict) and isinstance(v, dict):
            result[k] = _deep_merge(result[k], v)
        else:
            result[k] = v
    return result


class BrokerConfig:
    """
    Parsed and validated broker configuration.

    Provider configs are accessible as dicts with defaults already merged in.
    """

    def __init__(self, raw: dict[str, Any], config_path: Path) -> None:
        self._raw = raw
        self._path = config_path

    @property
    def admin_key(self) -> str:
        return self._raw.get("admin_key", "") or os.environ.get("TB_ADMIN_KEY", "")

    @property
    def providers(self) -> dict[str, dict[str, Any]]:
        return self._raw.get("providers", {}) or {}

    @property
    def clients(self) -> dict[str, dict[str, Any]]:
        return self._raw.get("clients", {}) or {}

    def get_provider_config(self, slug: str) -> dict[str, Any] | None:
        """
        Get provider config with all endpoint defaults merged in.

        For Mazda, defaults are region-specific and merged before any
        per-provider overrides from the config file.
        """
        cfg = self.providers.get(slug)
        if cfg is None:
            return None

        provider_type = cfg.get("type", "oauth2")

        # Merge Mazda region defaults + config-file overrides
        if provider_type == "mazda":
            region = cfg.get("region", "NA").upper()
            region_defaults = MAZDA_ENDPOINT_DEFAULTS.get(
                region, MAZDA_ENDPOINT_DEFAULTS["NA"]
            )
            endpoints_from_cfg = cfg.get("endpoints", {})
            merged_endpoints = _deep_merge(region_defaults, endpoints_from_cfg)
            return {**cfg, "slug": slug, "endpoints": merged_endpoints}

        return {**cfg, "slug": slug}

    def get_all_provider_configs(self) -> dict[str, dict[str, Any]]:
        result = {}
        for slug in self.providers:
            cfg = self.get_provider_config(slug)
            if cfg:
                result[slug] = cfg
        return result

    def save(self) -> None:
        with open(self._path, "w") as f:
            yaml.dump(self._raw, f, default_flow_style=False, sort_keys=True)


def load_config(config_path: Path) -> BrokerConfig:
    """
    Load broker_config.yaml. Creates a template on first run.
    """
    if not config_path.exists():
        admin_key = secrets.token_urlsafe(32)
        template = TEMPLATE_CONFIG.format(admin_key=admin_key)
        config_path.write_text(template)
        log.warning(
            "config.template_created",
            path=str(config_path),
            admin_key=admin_key,
            message="Edit /data/broker_config.yaml to configure providers",
        )

    with open(config_path) as f:
        raw = yaml.safe_load(f) or {}

    config = BrokerConfig(raw, config_path)

    if not config.admin_key:
        generated = secrets.token_urlsafe(32)
        log.warning(
            "config.no_admin_key",
            generated_key=generated,
            message="No admin_key set — using generated one-time key (not persisted)",
        )
        raw["admin_key"] = generated
        config = BrokerConfig(raw, config_path)

    log.info(
        "config.loaded",
        providers=list(config.providers.keys()),
        clients=list(config.clients.keys()),
    )
    return config
