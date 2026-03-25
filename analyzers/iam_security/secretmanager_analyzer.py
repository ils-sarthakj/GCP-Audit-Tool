"""
Secret Manager analyzer. Checks for secrets without rotation and missing CMEK.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from googleapiclient.discovery import build

from analyzers.base import (
    BaseAnalyzer, Finding, Priority, Recommendation, Resource,
    ResourceConfig, ResourceMetrics, Severity,
)
from utils.gcp_utils import console_url


class SecretManagerAnalyzer(BaseAnalyzer):
    ASSET_TYPES = ["secretmanager.googleapis.com/Secret"]
    SERVICE_NAME = "Secret Manager"

    def __init__(self, credentials, project_id: str) -> None:
        super().__init__(credentials, project_id)
        self._sm = build("secretmanager", "v1", credentials=credentials)

    def discover(self, assets: dict[str, list]) -> list[Resource]:
        resources = []
        for asset in assets.get("secretmanager.googleapis.com/Secret", []):
            data = _data(asset)
            name = data.get("name", "").rsplit("/", 1)[-1]
            resources.append(Resource(
                id=name, name=name,
                asset_type="secretmanager.googleapis.com/Secret",
                service_name=self.SERVICE_NAME,
                labels=dict(data.get("labels", {})),
                region="global", project_id=self.project_id,
                raw_asset=asset,
                console_url=console_url(self.project_id, "/security/secret-manager"),
            ))
        return resources

    def collect_config(self, resource: Resource) -> ResourceConfig:
        try:
            secret = (
                self._sm.projects()
                .secrets()
                .get(name=f"projects/{self.project_id}/secrets/{resource.id}")
                .execute()
            )
        except Exception as exc:
            self.logger.warning("Config fetch failed for secret '%s': %s", resource.id, exc)
            secret = {}
        return ResourceConfig(resource_id=resource.id, service_name=self.SERVICE_NAME, raw=secret)

    def collect_metrics(
        self, resource: Resource, collector, time_range: tuple[datetime, datetime]
    ) -> ResourceMetrics:
        start, end = time_range
        rm = ResourceMetrics(resource_id=resource.id, service_name=self.SERVICE_NAME)
        labels = {"secret_id": resource.id}
        try:
            ts = collector.get_timeseries_sum(
                "secretmanager.googleapis.com/secret/access_count", labels, start, end
            )
            if ts:
                rm.metrics["access_count"] = ts
        except Exception as exc:
            self.logger.debug("Metric n/a for secret %s: %s", resource.id, exc)
        return rm

    def analyze(
        self, resource: Resource, config: ResourceConfig,
        metrics: ResourceMetrics, billing_data: dict[str, Any],
    ) -> list[Finding]:
        findings: list[Finding] = []
        secret = config.raw

        # No rotation configured
        rotation = secret.get("rotation", {})
        if not rotation:
            findings.append(Finding(
                severity=Severity.MEDIUM,
                title="Secret Manager: No Rotation Configured",
                description=(
                    f"Secret '{resource.name}' has no automatic rotation configured. "
                    "Set up a rotation schedule to reduce the risk of stale credentials."
                ),
                resource_id=resource.id, resource_name=resource.name,
                resource_type="Secret", service_name=self.SERVICE_NAME,
                evidence={"rotation_configured": False},
            ))

        # No CMEK
        replication = secret.get("replication", {})
        automatic = replication.get("automatic", {})
        user_managed = replication.get("userManaged", {})
        has_cmek = bool(
            automatic.get("customerManagedEncryption") or
            any(r.get("customerManagedEncryption") for r in user_managed.get("replicas", []))
        )
        if not has_cmek:
            findings.append(Finding(
                severity=Severity.LOW,
                title="Secret Manager: Secret Not Using CMEK",
                description=(
                    f"Secret '{resource.name}' uses Google-managed encryption. "
                    "For highly sensitive secrets, use a customer-managed encryption key (CMEK)."
                ),
                resource_id=resource.id, resource_name=resource.name,
                resource_type="Secret", service_name=self.SERVICE_NAME,
                evidence={"cmek_enabled": False},
            ))

        return findings

    def generate_recommendations(
        self, findings: list[Finding], config: ResourceConfig, metrics: ResourceMetrics
    ) -> list[Recommendation]:
        recs: list[Recommendation] = []
        for f in findings:
            if "No Rotation" in f.title:
                recs.append(Recommendation(
                    priority=Priority.MEDIUM,
                    title=f"Configure rotation for secret '{config.resource_id}'",
                    description=f.description, resource_id=config.resource_id,
                    resource_name=config.resource_id, resource_type="Secret",
                    service_name=self.SERVICE_NAME, estimated_savings_usd=0,
                    action_steps=[
                        "Set up a Cloud Scheduler job or Pub/Sub notification to trigger rotation.",
                        "Use the Secret Manager rotation feature with a Cloud Function rotator.",
                        "Reference: https://cloud.google.com/secret-manager/docs/rotation-recommendations",
                    ],
                    finding_refs=[f.finding_id],
                ))
        return recs


def _data(asset) -> dict:
    if hasattr(asset, "resource") and asset.resource:
        return dict(asset.resource.data) if asset.resource.data else {}
    return {}
