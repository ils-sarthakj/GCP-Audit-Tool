"""
Memorystore (Redis / Memcached) analyzer.

Checks memory utilization for right-sizing and authentication configuration.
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

# Approximate hourly costs per tier (us-central1); these are for Redis BASIC
_TIER_HOURLY_COST: dict[str, float] = {
    "BASIC": 0.049,
    "STANDARD_HA": 0.098,
}
# Memory sizes in GB → approximate monthly cost
_GB_MONTHLY_COST = 5.0  # ~$5/GB/month baseline for Redis BASIC


class MemorystoreAnalyzer(BaseAnalyzer):
    ASSET_TYPES = ["redis.googleapis.com/Instance"]
    SERVICE_NAME = "Memorystore"

    def __init__(self, credentials, project_id: str) -> None:
        super().__init__(credentials, project_id)
        self._redis = build("redis", "v1", credentials=credentials)

    def discover(self, assets: dict[str, list]) -> list[Resource]:
        resources = []
        for asset in assets.get("redis.googleapis.com/Instance", []):
            data = _data(asset)
            name = data.get("name", "").rsplit("/", 1)[-1]
            location = extract_location(asset.name)
            resources.append(Resource(
                id=name, name=name,
                asset_type="redis.googleapis.com/Instance",
                service_name=self.SERVICE_NAME,
                labels=dict(data.get("labels", {})),
                region=location, project_id=self.project_id,
                raw_asset=asset,
                console_url=console_url(self.project_id, f"/memorystore/redis/instances/{location}/{name}/details"),
            ))
        return resources

    def collect_config(self, resource: Resource) -> ResourceConfig:
        try:
            instance = (
                self._redis.projects()
                .locations()
                .instances()
                .get(
                    name=f"projects/{self.project_id}/locations/{resource.region}/instances/{resource.id}"
                )
                .execute()
            )
        except Exception as exc:
            self.logger.warning("Config fetch failed for Redis '%s': %s", resource.id, exc)
            instance = {}
        return ResourceConfig(resource_id=resource.id, service_name=self.SERVICE_NAME, raw=instance)

    def collect_metrics(
        self, resource: Resource, collector, time_range: tuple[datetime, datetime]
    ) -> ResourceMetrics:
        start, end = time_range
        rm = ResourceMetrics(resource_id=resource.id, service_name=self.SERVICE_NAME)
        labels = {"instance_id": resource.id}

        for short, mtype in [
            ("memory_usage_ratio", "redis.googleapis.com/stats/memory/usage_ratio"),
            ("connected_clients", "redis.googleapis.com/clients/connected"),
            ("calls", "redis.googleapis.com/commands/calls"),
        ]:
            try:
                ts = collector.get_timeseries(mtype, labels, start, end)
                if ts:
                    rm.metrics[short] = ts
            except Exception as exc:
                self.logger.debug("Metric '%s' n/a for Redis %s: %s", short, resource.id, exc)
        return rm

    def analyze(
        self, resource: Resource, config: ResourceConfig,
        metrics: ResourceMetrics, billing_data: dict[str, Any],
    ) -> list[Finding]:
        findings: list[Finding] = []
        instance = config.raw
        memory_size_gb = instance.get("memorySizeGb", 0)
        tier = instance.get("tier", "BASIC")
        auth_enabled = instance.get("authEnabled", False)

        # Auth check
        if not auth_enabled:
            findings.append(Finding(
                severity=Severity.MEDIUM,
                title="Memorystore Redis AUTH Not Enabled",
                description=(
                    f"Redis instance '{resource.name}' does not have AUTH enabled. "
                    "Enable AUTH to require password authentication for connections."
                ),
                resource_id=resource.id, resource_name=resource.name,
                resource_type="Memorystore Redis", service_name=self.SERVICE_NAME,
                evidence={"auth_enabled": False},
            ))

        # Memory utilization
        mem_ts = metrics.get("memory_usage_ratio")
        if mem_ts and not mem_ts.is_empty and mem_ts.avg_val < 0.30:
            findings.append(Finding(
                severity=Severity.LOW,
                title="Memorystore Instance Over-Provisioned",
                description=(
                    f"Redis instance '{resource.name}' ({memory_size_gb} GB) averages "
                    f"{mem_ts.avg_val*100:.1f}% memory usage — below the 30% threshold."
                ),
                resource_id=resource.id, resource_name=resource.name,
                resource_type="Memorystore Redis", service_name=self.SERVICE_NAME,
                evidence={"memory_gb": memory_size_gb,
                          "avg_memory_pct": round(mem_ts.avg_val * 100, 2)},
            ))

        # In-transit encryption
        transit_enc = instance.get("transitEncryptionMode", "DISABLED")
        if transit_enc == "DISABLED":
            findings.append(Finding(
                severity=Severity.MEDIUM,
                title="Memorystore In-Transit Encryption Disabled",
                description=(
                    f"Redis instance '{resource.name}' does not encrypt data in transit. "
                    "Enable TLS to protect sensitive data."
                ),
                resource_id=resource.id, resource_name=resource.name,
                resource_type="Memorystore Redis", service_name=self.SERVICE_NAME,
                evidence={"transit_encryption": transit_enc},
            ))

        return findings

    def generate_recommendations(
        self, findings: list[Finding], config: ResourceConfig, metrics: ResourceMetrics
    ) -> list[Recommendation]:
        recs: list[Recommendation] = []
        memory_size_gb = config.raw.get("memorySizeGb", 0)
        region = config.raw.get("name", "").split("/")[3] if config.raw.get("name") else ""

        for f in findings:
            if "Over-Provisioned" in f.title:
                suggested_gb = max(1, memory_size_gb // 2)
                savings = (memory_size_gb - suggested_gb) * _GB_MONTHLY_COST
                recs.append(Recommendation(
                    priority=Priority.LOW,
                    title=f"Reduce '{config.resource_id}' memory from {memory_size_gb}GB to {suggested_gb}GB",
                    description=f.description, resource_id=config.resource_id,
                    resource_name=config.resource_id, resource_type="Memorystore Redis",
                    service_name=self.SERVICE_NAME, estimated_savings_usd=savings,
                    action_steps=[
                        "Memorystore Redis does not support in-place resize — "
                        "a new instance must be created.",
                        f"Create a new instance: gcloud redis instances create {config.resource_id}-new "
                        f"--size={suggested_gb} --region={region}",
                        "Migrate data using redis-cli or DUMP/RESTORE commands.",
                        "Update application connection strings and delete the old instance.",
                    ],
                    finding_refs=[f.finding_id],
                ))
            elif f.title == "Memorystore Redis AUTH Not Enabled":
                recs.append(Recommendation(
                    priority=Priority.MEDIUM,
                    title=f"Enable AUTH for '{config.resource_id}'",
                    description=f.description, resource_id=config.resource_id,
                    resource_name=config.resource_id, resource_type="Memorystore Redis",
                    service_name=self.SERVICE_NAME, estimated_savings_usd=0,
                    action_steps=[
                        f"gcloud redis instances update {config.resource_id} "
                        f"--enable-auth --region={region}",
                        "Update your application to use the AUTH string from Secret Manager.",
                    ],
                    finding_refs=[f.finding_id],
                ))
        return recs


def _data(asset) -> dict:
    if hasattr(asset, "resource") and asset.resource:
        return dict(asset.resource.data) if asset.resource.data else {}
    return {}
