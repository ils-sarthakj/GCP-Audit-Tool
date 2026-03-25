"""
Artifact Registry repository analyzer.

Checks for missing cleanup policies and public access.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from googleapiclient.discovery import build

from analyzers.base import (
    BaseAnalyzer, Finding, Priority, Recommendation, Resource,
    ResourceConfig, ResourceMetrics, Severity,
)
from utils.gcp_utils import extract_location, console_url


class ArtifactRegistryAnalyzer(BaseAnalyzer):
    ASSET_TYPES = ["artifactregistry.googleapis.com/Repository"]
    SERVICE_NAME = "Artifact Registry"

    def __init__(self, credentials, project_id: str) -> None:
        super().__init__(credentials, project_id)
        self._ar = build("artifactregistry", "v1", credentials=credentials)

    def discover(self, assets: dict[str, list]) -> list[Resource]:
        resources = []
        for asset in assets.get("artifactregistry.googleapis.com/Repository", []):
            data = _data(asset)
            name = data.get("name", "").rsplit("/", 1)[-1]
            location = extract_location(asset.name)
            resources.append(Resource(
                id=name, name=name,
                asset_type="artifactregistry.googleapis.com/Repository",
                service_name=self.SERVICE_NAME,
                labels=dict(data.get("labels", {})),
                region=location, project_id=self.project_id,
                raw_asset=asset,
                console_url=console_url(self.project_id, f"/artifacts?tab=packages"),
            ))
        return resources

    def collect_config(self, resource: Resource) -> ResourceConfig:
        try:
            repo = (
                self._ar.projects()
                .locations()
                .repositories()
                .get(
                    name=f"projects/{self.project_id}/locations/{resource.region}/repositories/{resource.id}"
                )
                .execute()
            )
        except Exception as exc:
            self.logger.warning("Config fetch failed for AR '%s': %s", resource.id, exc)
            repo = {}
        return ResourceConfig(resource_id=resource.id, service_name=self.SERVICE_NAME, raw=repo)

    def collect_metrics(
        self, resource: Resource, collector, time_range: tuple[datetime, datetime]
    ) -> ResourceMetrics:
        start, end = time_range
        rm = ResourceMetrics(resource_id=resource.id, service_name=self.SERVICE_NAME)
        labels = {"repository": resource.id, "location": resource.region}

        try:
            ts = collector.get_timeseries(
                "artifactregistry.googleapis.com/repository/used_bytes",
                labels, start, end
            )
            if ts:
                rm.metrics["used_bytes"] = ts
        except Exception as exc:
            self.logger.debug("Metric n/a for AR %s: %s", resource.id, exc)
        return rm

    def analyze(
        self, resource: Resource, config: ResourceConfig,
        metrics: ResourceMetrics, billing_data: dict[str, Any],
    ) -> list[Finding]:
        findings: list[Finding] = []
        repo = config.raw

        # Check IAM for allUsers
        for binding in repo.get("iamBindings", []):
            if "allUsers" in binding.get("members", []):
                findings.append(Finding(
                    severity=Severity.CRITICAL,
                    title="Artifact Registry Repository Publicly Accessible",
                    description=(
                        f"Repository '{resource.name}' grants access to 'allUsers'. "
                        "This allows anyone to pull artifacts — a serious security risk."
                    ),
                    resource_id=resource.id, resource_name=resource.name,
                    resource_type="Artifact Registry Repository",
                    service_name=self.SERVICE_NAME,
                    evidence={"public_access": True},
                ))
                break

        # No cleanup policy
        cleanup_policies = repo.get("cleanupPolicies", {})
        if not cleanup_policies:
            size_ts = metrics.get("used_bytes")
            size_gb = (size_ts.avg_val / 1024**3) if size_ts and not size_ts.is_empty else 0
            if size_gb > 1:
                findings.append(Finding(
                    severity=Severity.LOW,
                    title="Artifact Registry: No Cleanup Policy",
                    description=(
                        f"Repository '{resource.name}' ({size_gb:.1f} GB) has no cleanup policy. "
                        "Old image versions accumulate and increase storage costs."
                    ),
                    resource_id=resource.id, resource_name=resource.name,
                    resource_type="Artifact Registry Repository",
                    service_name=self.SERVICE_NAME,
                    evidence={"size_gb": round(size_gb, 2), "cleanup_policies": []},
                ))

        return findings

    def generate_recommendations(
        self, findings: list[Finding], config: ResourceConfig, metrics: ResourceMetrics
    ) -> list[Recommendation]:
        recs: list[Recommendation] = []
        region = config.raw.get("name", "").split("/")[3] if config.raw.get("name") else ""

        for f in findings:
            if "No Cleanup Policy" in f.title:
                size_gb = f.evidence.get("size_gb", 0)
                # Artifact Registry storage: $0.10/GB/month
                savings = size_gb * 0.10 * 0.30  # rough estimate: 30% reduction
                recs.append(Recommendation(
                    priority=Priority.LOW,
                    title=f"Add cleanup policy to '{config.resource_id}'",
                    description=f.description, resource_id=config.resource_id,
                    resource_name=config.resource_id,
                    resource_type="Artifact Registry Repository",
                    service_name=self.SERVICE_NAME, estimated_savings_usd=savings,
                    action_steps=[
                        "Add a cleanup policy to keep only the latest N versions.",
                        "In the Console: Artifact Registry → Select repo → Cleanup Policies.",
                        "Or via gcloud: gcloud artifacts repositories set-cleanup-policies "
                        f"{config.resource_id} --location={region} "
                        "--policy=keep-latest-versions --keep-count=10",
                    ],
                    finding_refs=[f.finding_id],
                ))
        return recs


def _data(asset) -> dict:
    if hasattr(asset, "resource") and asset.resource:
        return dict(asset.resource.data) if asset.resource.data else {}
    return {}
