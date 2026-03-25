"""
Cloud Spanner analyzer.

Checks instance utilization and recommends reducing processing units (PU)
when CPU is consistently low.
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

_PROCESSING_UNIT_COST_PER_MONTH = 65.0  # USD per 100 PU/month (us-central1)


class SpannerAnalyzer(BaseAnalyzer):
    ASSET_TYPES = ["spanner.googleapis.com/Instance"]
    SERVICE_NAME = "Cloud Spanner"

    def __init__(self, credentials, project_id: str) -> None:
        super().__init__(credentials, project_id)
        self._spanner = build("spanner", "v1", credentials=credentials)

    def discover(self, assets: dict[str, list]) -> list[Resource]:
        resources = []
        for asset in assets.get("spanner.googleapis.com/Instance", []):
            data = _data(asset)
            name = data.get("name", "").rsplit("/", 1)[-1]
            resources.append(Resource(
                id=name, name=name,
                asset_type="spanner.googleapis.com/Instance",
                service_name=self.SERVICE_NAME,
                labels=dict(data.get("labels", {})),
                region="global", project_id=self.project_id,
                raw_asset=asset,
                console_url=console_url(self.project_id, f"/spanner/instances/{name}/details"),
            ))
        return resources

    def collect_config(self, resource: Resource) -> ResourceConfig:
        try:
            instance = (
                self._spanner.projects()
                .instances()
                .get(name=f"projects/{self.project_id}/instances/{resource.id}")
                .execute()
            )
        except Exception as exc:
            self.logger.warning("Config fetch failed for Spanner '%s': %s", resource.id, exc)
            instance = {}
        return ResourceConfig(resource_id=resource.id, service_name=self.SERVICE_NAME, raw=instance)

    def collect_metrics(
        self, resource: Resource, collector, time_range: tuple[datetime, datetime]
    ) -> ResourceMetrics:
        start, end = time_range
        rm = ResourceMetrics(resource_id=resource.id, service_name=self.SERVICE_NAME)
        labels = {"instance_id": resource.id}

        for short, mtype in [
            ("cpu_utilization", "spanner.googleapis.com/instance/cpu/utilization"),
            ("storage_used_bytes", "spanner.googleapis.com/instance/storage/used_bytes"),
            ("session_count", "spanner.googleapis.com/instance/session_count"),
        ]:
            try:
                ts = collector.get_timeseries(mtype, labels, start, end)
                if ts:
                    rm.metrics[short] = ts
            except Exception as exc:
                self.logger.debug("Metric '%s' unavailable for Spanner %s: %s", short, resource.id, exc)
        return rm

    def analyze(
        self, resource: Resource, config: ResourceConfig,
        metrics: ResourceMetrics, billing_data: dict[str, Any],
    ) -> list[Finding]:
        findings: list[Finding] = []
        instance = config.raw
        processing_units = instance.get("processingUnits", 0)
        node_count = instance.get("nodeCount", 0)
        effective_pu = processing_units or (node_count * 1000)

        cpu_ts = metrics.get("cpu_utilization")
        if cpu_ts and not cpu_ts.is_empty and cpu_ts.avg_val < 0.20:
            findings.append(Finding(
                severity=Severity.MEDIUM,
                title="Cloud Spanner Instance Over-Provisioned",
                description=(
                    f"Spanner instance '{resource.name}' ({effective_pu} PU) averages "
                    f"{cpu_ts.avg_val*100:.1f}% CPU — below the 20% threshold."
                ),
                resource_id=resource.id, resource_name=resource.name,
                resource_type="Spanner Instance", service_name=self.SERVICE_NAME,
                evidence={"processing_units": effective_pu,
                          "avg_cpu_pct": round(cpu_ts.avg_val * 100, 2)},
            ))
        return findings

    def generate_recommendations(
        self, findings: list[Finding], config: ResourceConfig, metrics: ResourceMetrics
    ) -> list[Recommendation]:
        recs: list[Recommendation] = []
        instance = config.raw
        processing_units = instance.get("processingUnits", 0) or (instance.get("nodeCount", 0) * 1000)

        for f in findings:
            if "Over-Provisioned" in f.title:
                suggested_pu = max(100, processing_units // 2)
                savings = ((processing_units - suggested_pu) / 100) * _PROCESSING_UNIT_COST_PER_MONTH
                recs.append(Recommendation(
                    priority=Priority.MEDIUM,
                    title=f"Reduce Spanner PUs for '{config.resource_id}' to {suggested_pu}",
                    description=f.description, resource_id=config.resource_id,
                    resource_name=config.resource_id, resource_type="Spanner Instance",
                    service_name=self.SERVICE_NAME, estimated_savings_usd=savings,
                    action_steps=[
                        f"Update processing units: gcloud spanner instances update {config.resource_id} "
                        f"--processing-units={suggested_pu}",
                        "Reduction is non-disruptive for downscaling. Monitor latency afterwards.",
                        "Note: minimum is 100 PU for a single-region instance.",
                    ],
                    finding_refs=[f.finding_id],
                ))
        return recs


def _data(asset) -> dict:
    if hasattr(asset, "resource") and asset.resource:
        return dict(asset.resource.data) if asset.resource.data else {}
    return {}
