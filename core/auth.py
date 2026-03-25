"""
Authentication module — builds Google credentials from a service account
key file (JSON), falling back to Application Default Credentials (ADC).
"""
from __future__ import annotations

import logging
from pathlib import Path
from typing import Optional

import google.auth
from google.oauth2 import service_account

from core.exceptions import AuthError

logger = logging.getLogger(__name__)

# cloud-platform is a superset that covers all GCP APIs including BigQuery,
# Monitoring, Asset Inventory, etc.  Workspace-only scopes (spreadsheets,
# drive) cannot be granted via the standard JWT service-account flow unless
# domain-wide delegation is configured — so they are omitted here.
_REQUIRED_SCOPES: list[str] = [
    "https://www.googleapis.com/auth/cloud-platform",
]


def build_credentials(
    key_file: Optional[str] = None,
    scopes: Optional[list[str]] = None,
) -> "google.auth.credentials.Credentials":
    """
    Build and return Google credentials.

    Args:
        key_file: Path to a service account JSON key file.
                  If None, Application Default Credentials are used.
        scopes:   OAuth 2.0 scopes. Defaults to _REQUIRED_SCOPES.

    Returns:
        A ``google.auth.credentials.Credentials`` instance.

    Raises:
        AuthError: If credentials cannot be loaded.
    """
    active_scopes = scopes or _REQUIRED_SCOPES

    try:
        if key_file:
            path = Path(key_file)
            if not path.exists():
                raise AuthError(f"Key file not found: {key_file}")
            logger.debug("Loading service account credentials from %s", key_file)
            credentials = service_account.Credentials.from_service_account_file(
                str(path), scopes=active_scopes
            )
            logger.info(
                "  ✓ Credentials loaded from service account: %s",
                credentials.service_account_email,
            )
        else:
            logger.debug("Using Application Default Credentials (ADC).")
            credentials, _ = google.auth.default(scopes=active_scopes)
            logger.info("  ✓ Application Default Credentials loaded.")

        return credentials

    except AuthError:
        raise
    except Exception as exc:
        raise AuthError(f"Failed to build credentials: {exc}") from exc
