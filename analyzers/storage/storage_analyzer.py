"""
Cloud Storage (GCS) bucket analyzer.

Checks for public access, missing lifecycle rules, and storage class optimization.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from google.cloud import storage as gcs

from analyzers.base import (
    BaseAnalyzer, Finding, Priority, Recommendation, Resource,
    ResourceConfig, ResourceMetrics, Severity,
)
from utils.gcp_utils import console_url


class StorageAnalyzer(BaseAnalyzer):
    ASSET_TYPES = ["storage.googleapis.com/Bucket"]
    SERVICE_NAME = "Cloud Storage"

    def __init__(self, credentials, project_id: str) -> None:
        super().__init__(credentials, project_id)
        self._client = gcs.Client(credentials=credentials, project=project_id)

    def discover(self, assets: dict[str, list]) -> list[Resource]:
        resources = []
        for asset in assets.get("storage.googleapis.com/Bucket", []):
            data = _data(asset)
            name = data.get("name", "")
            location = data.get("location", "global").lower()
            resources.append(Resource(
                id=name, name=name,
                asset_type="storage.googleapis.com/Bucket",
                service_name=self.SERVICE_NAME,
                labels=dict(data.get("labels", {})),
                region=location, project_id=self.project_id,
                raw_asset=asset,
                console_url=console_url(self.project_id, f"/storage/browser/{name}"),
            ))
        return resources

    def collect_config(self, resource: Resource) -> ResourceConfig:
        try:
            bucket = self._client.get_bucket(resource.id)
            raw = {
                "name": bucket.name,
                "location": bucket.location,
                "storage_class": bucket.storage_class,
                "versioning_enabled": bucket.versioning_enabled,
                "lifecycle_rules": [str(r) for r in bucket.lifecycle_rules],
                "iam_configuration": {
                    "public_access_prevention": getattr(
                        bucket.iam_configuration, "public_access_prevention", "inherited"
                    ),
                    "uniform_bucket_level_access": getattr(
                        bucket.iam_configuration, "uniform_bucket_level_access_enabled", False
                    ),
                },
                "requester_pays": bucket.requester_pays,
            }
            # Check IAM policy for allUsers
            try:
                policy = bucket.get_iam_policy(requested_policy_version=3)
                raw["iam_bindings"] = [
                    {"role": b["role"], "members": list(b["members"])}
                    for b in policy.bindings
                ]
            except Exception:
                raw["iam_bindings"] = []
        except Exception as exc:
            self.logger.warning("Config fetch failed for bucket '%s': %s", resource.id, exc)
            raw = {}
        return ResourceConfig(resource_id=resource.id, service_name=self.SERVICE_NAME, raw=raw)

    def collect_metrics(
        self, resource: Resource, collector, time_range: tuple[datetime, datetime]
    ) -> ResourceMetrics:
        start, end = time_range
        rm = ResourceMetrics(resource_id=resource.id, service_name=self.SERVICE_NAME)
        labels = {"bucket_name": resource.id}

        for short, mtype in [
            ("total_bytes", "storage.googleapis.com/storage/total_bytes"),
            ("object_count", "storage.googleapis.com/storage/object_count"),
        ]:
            try:
                ts = collector.get_timeseries(mtype, labels, start, end)
                if ts:
                    rm.metrics[short] = ts
            except Exception as exc:
                self.logger.debug("Metric '%s' n/a for bucket %s: %s", short, resource.id, exc)
        return rm

    def analyze(
        self, resource: Resource, config: ResourceConfig,
        metrics: ResourceMetrics, billing_data: dict[str, Any],
    ) -> list[Finding]:
        findings: list[Finding] = []
        raw = config.raw

        # Public access check
        for binding in raw.get("iam_bindings", []):
            members = binding.get("members", [])
            if "allUsers" in members or "allAuthenticatedUsers" in members:
                findings.append(Finding(
                    severity=Severity.CRITICAL,
                    title="GCS Bucket Publicly Accessible",
                    description=(
                        f"Bucket '{resource.name}' has IAM bindings for "
                        "'allUsers' or 'allAuthenticatedUsers' — it is publicly accessible."
                    ),
                    resource_id=resource.id, resource_name=resource.name,
                    resource_type="GCS Bucket", service_name=self.SERVICE_NAME,
                    evidence={"public_members": [m for m in members if "all" in m]},
                ))
                break

        # No lifecycle rules
        if not raw.get("lifecycle_rules"):
            findings.append(Finding(
                severity=Severity.LOW,
                title="GCS Bucket Missing Lifecycle Rules",
                description=(
                    f"Bucket '{resource.name}' has no lifecycle management rules. "
                    "Objects will be retained indefinitely, increasing storage costs."
                ),
                resource_id=resource.id, resource_name=resource.name,
                resource_type="GCS Bucket", service_name=self.SERVICE_NAME,
                evidence={"lifecycle_rules": []},
            ))

        # No uniform bucket-level access
        iam_cfg = raw.get("iam_configuration", {})
        if not iam_cfg.get("uniform_bucket_level_access"):
            findings.append(Finding(
                severity=Severity.LOW,
                title="GCS Bucket Uses Legacy ACLs",
                description=(
                    f"Bucket '{resource.name}' has not enabled uniform bucket-level access. "
                    "This may allow object-level ACLs that bypass bucket policies."
                ),
                resource_id=resource.id, resource_name=resource.name,
                resource_type="GCS Bucket", service_name=self.SERVICE_NAME,
                evidence={"uniform_bucket_level_access": False},
            ))

        # STANDARD storage class for large, archival buckets
        size_ts = metrics.get("total_bytes")
        storage_class = raw.get("storage_class", "STANDARD")
        if (
            storage_class == "STANDARD"
            and size_ts and not size_ts.is_empty
            and size_ts.avg_val > 10 * 1024**3  # > 10 GB
        ):
            findings.append(Finding(
                severity=Severity.LOW,
                title="Large GCS Bucket: Consider Nearline/Coldline Storage",
                description=(
                    f"Bucket '{resource.name}' is STANDARD class with "
                    f"{size_ts.avg_val / 1024**3:.1f} GB of data. "
                    "If access frequency is low, Nearline or Coldline could reduce costs."
                ),
                resource_id=resource.id, resource_name=resource.name,
                resource_type="GCS Bucket", service_name=self.SERVICE_NAME,
                evidence={"storage_class": storage_class,
                          "size_gb": round(size_ts.avg_val / 1024**3, 2)},
            ))

        return findings

    def generate_recommendations(
        self, findings: list[Finding], config: ResourceConfig, metrics: ResourceMetrics
    ) -> list[Recommendation]:
        recs: list[Recommendation] = []
        for f in findings:
            if "Publicly Accessible" in f.title:
                recs.append(Recommendation(
                    priority=Priority.HIGH,
                    title=f"Remove public access from bucket '{config.resource_id}'",
                    description=f.description, resource_id=config.resource_id,
                    resource_name=config.resource_id, resource_type="GCS Bucket",
                    service_name=self.SERVICE_NAME, estimated_savings_usd=0,
                    action_steps=[
                        f"gsutil iam ch -d allUsers:objectViewer gs://{config.resource_id}",
                        f"gsutil iam ch -d allAuthenticatedUsers:objectViewer gs://{config.resource_id}",
                        "Enable Public Access Prevention via bucket settings.",
                    ],
                    finding_refs=[f.finding_id],
                ))
            elif "Missing Lifecycle" in f.title:
                recs.append(Recommendation(
                    priority=Priority.LOW,
                    title=f"Add lifecycle rules to bucket '{config.resource_id}'",
                    description=f.description, resource_id=config.resource_id,
                    resource_name=config.resource_id, resource_type="GCS Bucket",
                    service_name=self.SERVICE_NAME, estimated_savings_usd=0,
                    action_steps=[
                        "Create a lifecycle.json file defining rules (e.g. delete after 365 days).",
                        f"gsutil lifecycle set lifecycle.json gs://{config.resource_id}",
                        "Consider rules for transitioning to Nearline/Coldline before deletion.",
                    ],
                    finding_refs=[f.finding_id],
                ))
        return recs


def _data(asset) -> dict:
    if hasattr(asset, "resource") and asset.resource:
        return dict(asset.resource.data) if asset.resource.data else {}
    return {}
