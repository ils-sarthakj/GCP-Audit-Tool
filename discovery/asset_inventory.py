"""
Cloud Asset Inventory discovery module.

Queries the Asset Inventory API to enumerate ALL resources in a project,
then groups them by asset type. Downstream, the registry maps each type
to its registered analyzer — services with no resources are automatically
skipped (no hardcoding required).
"""
from __future__ import annotations

import logging
from typing import Any

from google.cloud import asset_v1

from core.exceptions import DiscoveryError

logger = logging.getLogger(__name__)

# Complete list of asset types OptiCloud knows about.
# The registry further filters to only registered analyzers.
_WATCHED_ASSET_TYPES: list[str] = [
    # Compute Engine
    "compute.googleapis.com/Instance",
    "compute.googleapis.com/Disk",
    "compute.googleapis.com/Network",
    "compute.googleapis.com/Subnetwork",
    "compute.googleapis.com/Firewall",
    "compute.googleapis.com/BackendService",
    "compute.googleapis.com/UrlMap",
    "compute.googleapis.com/ForwardingRule",
    "compute.googleapis.com/Router",
    "compute.googleapis.com/VpnGateway",
    "compute.googleapis.com/VpnTunnel",
    "compute.googleapis.com/SecurityPolicy",
    # GKE
    "container.googleapis.com/Cluster",
    # Cloud Run
    "run.googleapis.com/Service",
    # Cloud Functions
    "cloudfunctions.googleapis.com/CloudFunction",
    "cloudfunctions.googleapis.com/Function",
    # App Engine
    "appengine.googleapis.com/Application",
    "appengine.googleapis.com/Service",
    # Cloud SQL
    "sqladmin.googleapis.com/Instance",
    # Cloud Spanner
    "spanner.googleapis.com/Instance",
    # Firestore
    "firestore.googleapis.com/Database",
    # Bigtable
    "bigtableadmin.googleapis.com/Instance",
    # Memorystore (Redis)
    "redis.googleapis.com/Instance",
    # BigQuery
    "bigquery.googleapis.com/Dataset",
    # Cloud Storage
    "storage.googleapis.com/Bucket",
    # Artifact Registry
    "artifactregistry.googleapis.com/Repository",
    # Cloud DNS
    "dns.googleapis.com/ManagedZone",
    # IAM Service Accounts
    "iam.googleapis.com/ServiceAccount",
    # Secret Manager
    "secretmanager.googleapis.com/Secret",
    # Cloud KMS
    "cloudkms.googleapis.com/KeyRing",
    "cloudkms.googleapis.com/CryptoKey",
    # Cloud Scheduler
    "cloudscheduler.googleapis.com/Job",
    # Cloud Tasks
    "cloudtasks.googleapis.com/Queue",
    # Pub/Sub
    "pubsub.googleapis.com/Topic",
    "pubsub.googleapis.com/Subscription",
]


class AssetInventory:
    """
    Wrapper around the Cloud Asset Inventory v1 API.

    Fetches all assets in a project and returns them grouped by asset type.
    This is the single discovery point — every analyzer reads from this map.
    """

    def __init__(self, credentials: Any, project_id: str) -> None:
        self._client = asset_v1.AssetServiceClient(credentials=credentials)
        self._project_id = project_id
        self._parent = f"projects/{project_id}"

    def discover_all(self) -> dict[str, list[asset_v1.Asset]]:
        """
        List all watched assets in the project grouped by asset_type.

        Returns:
            ``{ asset_type: [Asset, …] }`` — only asset types with at least
            one resource are present in the returned dict.

        Raises:
            DiscoveryError: On API or authentication failure.
        """
        logger.info("Discovering assets in project '%s' …", self._project_id)
        asset_map: dict[str, list[asset_v1.Asset]] = {}

        try:
            request = asset_v1.ListAssetsRequest(
                parent=self._parent,
                asset_types=_WATCHED_ASSET_TYPES,
                content_type=asset_v1.ContentType.RESOURCE,
            )
            for asset in self._client.list_assets(request=request):
                asset_map.setdefault(asset.asset_type, []).append(asset)

        except Exception as exc:
            raise DiscoveryError(
                f"Asset Inventory query failed for project '{self._project_id}': {exc}"
            ) from exc

        total = sum(len(v) for v in asset_map.values())
        logger.info(
            "  ✓ Discovered %d resource(s) across %d asset type(s).",
            total,
            len(asset_map),
        )
        for asset_type, items in sorted(asset_map.items()):
            logger.debug("    • %s: %d", asset_type, len(items))

        return asset_map

    @staticmethod
    def get_present_types(asset_map: dict[str, list]) -> set[str]:
        """Return asset types that have at least one resource."""
        return {k for k, v in asset_map.items() if v}
