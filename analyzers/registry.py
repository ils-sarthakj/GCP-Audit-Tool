"""
Central registry mapping Cloud Asset Inventory asset type strings to their
corresponding analyzer classes.

EXTENSIBILITY CONTRACT
======================
To add support for a new GCP service:
    1. Create a new analyzer file (e.g. ``analyzers/compute/tpu_analyzer.py``).
    2. Subclass ``BaseAnalyzer`` and set ``ASSET_TYPES`` / ``SERVICE_NAME``.
    3. Implement the five abstract methods.
    4. Import the class below and add it to the list passed to
       ``_register_all()``.

That is the ONLY change required. Nothing in the discovery, engine, or
reporting code needs to be touched.
"""
from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from analyzers.base import BaseAnalyzer

logger = logging.getLogger(__name__)

_REGISTRY: dict[str, type["BaseAnalyzer"]] | None = None


def _build_registry() -> dict[str, type["BaseAnalyzer"]]:
    """Lazily import all analyzer classes and build the registry dict."""
    # ── Compute & Container ──────────────────────────────────────────────────
    from analyzers.compute.compute_analyzer import ComputeAnalyzer
    from analyzers.compute.disk_analyzer import DiskAnalyzer
    from analyzers.compute.gke_analyzer import GKEAnalyzer

    # ── Serverless ────────────────────────────────────────────────────────────
    from analyzers.serverless.cloudrun_analyzer import CloudRunAnalyzer
    from analyzers.serverless.functions_analyzer import CloudFunctionsAnalyzer
    from analyzers.serverless.appengine_analyzer import AppEngineAnalyzer

    # ── Databases ─────────────────────────────────────────────────────────────
    from analyzers.databases.cloudsql_analyzer import CloudSQLAnalyzer
    from analyzers.databases.spanner_analyzer import SpannerAnalyzer
    from analyzers.databases.firestore_analyzer import FirestoreAnalyzer
    from analyzers.databases.bigtable_analyzer import BigtableAnalyzer
    from analyzers.databases.memorystore_analyzer import MemorystoreAnalyzer

    # ── Storage & Data ────────────────────────────────────────────────────────
    from analyzers.storage.storage_analyzer import StorageAnalyzer
    from analyzers.storage.bigquery_analyzer import BigQueryAnalyzer
    from analyzers.storage.artifactregistry_analyzer import ArtifactRegistryAnalyzer

    # ── Networking ────────────────────────────────────────────────────────────
    from analyzers.networking.vpc_analyzer import VPCAnalyzer
    from analyzers.networking.firewall_analyzer import FirewallAnalyzer
    from analyzers.networking.dns_analyzer import DNSAnalyzer
    from analyzers.networking.loadbalancing_analyzer import LoadBalancingAnalyzer
    from analyzers.networking.nat_analyzer import NATAnalyzer
    from analyzers.networking.vpn_analyzer import VPNAnalyzer
    from analyzers.networking.armor_analyzer import ArmorAnalyzer

    # ── IAM & Security ────────────────────────────────────────────────────────
    from analyzers.iam_security.iam_analyzer import IAMAnalyzer
    from analyzers.iam_security.secretmanager_analyzer import SecretManagerAnalyzer
    from analyzers.iam_security.kms_analyzer import KMSAnalyzer

    # ── DevOps & Messaging ────────────────────────────────────────────────────
    from analyzers.devops.cloudbuild_analyzer import CloudBuildAnalyzer
    from analyzers.devops.scheduler_analyzer import SchedulerAnalyzer
    from analyzers.devops.tasks_analyzer import CloudTasksAnalyzer
    from analyzers.devops.pubsub_analyzer import PubSubAnalyzer

    all_analyzers: list[type["BaseAnalyzer"]] = [
        ComputeAnalyzer, DiskAnalyzer, GKEAnalyzer,
        CloudRunAnalyzer, CloudFunctionsAnalyzer, AppEngineAnalyzer,
        CloudSQLAnalyzer, SpannerAnalyzer, FirestoreAnalyzer,
        BigtableAnalyzer, MemorystoreAnalyzer,
        StorageAnalyzer, BigQueryAnalyzer, ArtifactRegistryAnalyzer,
        VPCAnalyzer, FirewallAnalyzer, DNSAnalyzer,
        LoadBalancingAnalyzer, NATAnalyzer, VPNAnalyzer, ArmorAnalyzer,
        IAMAnalyzer, SecretManagerAnalyzer, KMSAnalyzer,
        CloudBuildAnalyzer, SchedulerAnalyzer, CloudTasksAnalyzer, PubSubAnalyzer,
    ]

    registry: dict[str, type["BaseAnalyzer"]] = {}
    for cls in all_analyzers:
        for asset_type in cls.ASSET_TYPES:
            if asset_type in registry:
                logger.warning(
                    "Asset type '%s' already registered to %s — overwriting with %s.",
                    asset_type,
                    registry[asset_type].__name__,
                    cls.__name__,
                )
            registry[asset_type] = cls

    logger.debug(
        "Registry built: %d asset types → %d analyzer classes.",
        len(registry),
        len({v for v in registry.values()}),
    )
    return registry


def get_registry() -> dict[str, type["BaseAnalyzer"]]:
    """Return the singleton registry (built lazily on first call)."""
    global _REGISTRY
    if _REGISTRY is None:
        _REGISTRY = _build_registry()
    return _REGISTRY


def get_active_analyzers(
    present_asset_types: set[str],
    credentials: Any,
    project_id: str,
) -> list["BaseAnalyzer"]:
    """
    Return a deduplicated list of instantiated analyzers for every asset type
    that is both *present in the project* AND *registered*.

    Services with no resources in the project are automatically excluded — no
    API calls are wasted on empty services.

    Args:
        present_asset_types: Set of asset type strings returned by Asset Inventory.
        credentials:         GCP credentials.
        project_id:          GCP project ID.

    Returns:
        List of instantiated ``BaseAnalyzer`` objects (one per class).
    """
    registry = get_registry()
    seen: set[type] = set()
    analyzers: list["BaseAnalyzer"] = []

    for asset_type in sorted(present_asset_types):
        cls = registry.get(asset_type)
        if cls and cls not in seen:
            seen.add(cls)
            analyzers.append(cls(credentials=credentials, project_id=project_id))
        elif asset_type not in registry:
            logger.debug(
                "Asset type '%s' has no registered analyzer — skipping.", asset_type
            )

    # Include analyzers that must always run (e.g. Cloud Build queries API directly)
    for cls in {v for v in registry.values()}:
        if getattr(cls, "ALWAYS_RUN", False) and cls not in seen:
            seen.add(cls)
            analyzers.append(cls(credentials=credentials, project_id=project_id))

    logger.info(
        "Active analyzers: %d service(s) will be analysed.",
        len(analyzers),
    )
    return analyzers
