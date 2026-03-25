"""
GCP helper utilities: retry decorator, REST API paginator, label/name helpers.
"""
from __future__ import annotations

import logging
from typing import Any, Callable, Generator, Optional, TypeVar

from googleapiclient.errors import HttpError
from tenacity import (
    retry,
    retry_if_exception_type,
    stop_after_attempt,
    wait_exponential,
)

logger = logging.getLogger(__name__)
F = TypeVar("F", bound=Callable[..., Any])


# ─── Retry Decorator ──────────────────────────────────────────────────────────

def _is_transient_error(exc: Exception) -> bool:
    """Return True for HTTP errors that are safe to retry (429, 500, 503)."""
    if isinstance(exc, HttpError):
        return exc.resp.status in (429, 500, 503)
    return False


def gcp_retry(
    max_attempts: int = 3,
    min_wait: float = 1.0,
    max_wait: float = 10.0,
) -> Callable[[F], F]:
    """
    Decorator that retries GCP API calls on transient errors (429, 500, 503)
    using exponential back-off.
    """
    return retry(
        retry=retry_if_exception_type(Exception),
        stop=stop_after_attempt(max_attempts),
        wait=wait_exponential(multiplier=1, min=min_wait, max=max_wait),
        reraise=True,
    )


# ─── Paginator ────────────────────────────────────────────────────────────────

def paginate(
    list_fn: Callable[..., Any],
    items_key: str,
    **kwargs: Any,
) -> Generator[Any, None, None]:
    """
    Generic paginator for GCP REST API list methods (google-api-python-client).

    Args:
        list_fn:   The ``list()`` method of the API resource object.
        items_key: The key in the response dict that holds the item list
                   (e.g. ``"items"``, ``"instances"``, ``"triggers"``).
        **kwargs:  Arguments forwarded to ``list_fn``.

    Yields:
        Individual items from all pages.
    """
    request = list_fn(**kwargs)
    while request is not None:
        response = request.execute()
        yield from response.get(items_key, [])
        next_token = response.get("nextPageToken")
        if next_token:
            request = list_fn(**{**kwargs, "pageToken": next_token})
        else:
            request = None


# ─── Name / Label Helpers ─────────────────────────────────────────────────────

def parse_labels(labels_dict: Optional[dict]) -> dict[str, str]:
    """Safely return a GCP labels dict, defaulting to empty on None."""
    return labels_dict or {}


def extract_resource_id(full_name: str) -> str:
    """
    Extract the final path component from a GCP resource name.
    e.g. ``'projects/my-proj/instances/my-instance'`` → ``'my-instance'``
    """
    return full_name.rsplit("/", 1)[-1] if "/" in full_name else full_name


def extract_location(asset_name: str) -> str:
    """
    Extract region / zone / location from a Cloud Asset Inventory asset name.
    Handles:
      - ``…/locations/us-central1/…``
      - ``…/regions/us-central1/…``
      - ``…/zones/us-central1-a/…``
    Returns ``'global'`` if none found.
    """
    parts = asset_name.split("/")
    for key in ("locations", "regions", "zones"):
        if key in parts:
            idx = parts.index(key)
            if idx + 1 < len(parts):
                return parts[idx + 1]
    return "global"


def zone_to_region(zone: str) -> str:
    """Convert a zone string to its parent region. e.g. 'us-central1-a' → 'us-central1'."""
    parts = zone.rsplit("-", 1)
    return parts[0] if len(parts) == 2 else zone


def console_url(project_id: str, path: str) -> str:
    """Build a GCP Console URL for a resource."""
    return f"https://console.cloud.google.com{path}?project={project_id}"
