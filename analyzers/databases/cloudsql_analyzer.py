"""
Cloud SQL analyzer.

Checks instances for over-provisioning, security misconfigurations
(public IP, no deletion protection, no SSL, open authorized networks),
and backup configuration.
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

# Approximate monthly cost for common Cloud SQL tiers (us-central1)
_TIER_COST: dict[str, float] = {
    "db-f1-micro": 7.67, "db-g1-small": 25.40,
    "db-n1-standard-1": 46.10, "db-n1-standard-2": 92.21,
    "db-n1-standard-4": 184.42, "db-n1-standard-8": 368.84,
    "db-n1-highmem-2": 114.58, "db-n1-highmem-4": 229.16,
    "db-n1-highmem-8": 458.31,
}
_DOWNSIZE_TIER: dict[str, str] = {
    "db-n1-standard-4": "db-n1-standard-2",
    "db-n1-standard-8": "db-n1-standard-4",
    "db-n1-highmem-4": "db-n1-highmem-2",
    "db-n1-highmem-8": "db-n1-highmem-4",
}


class CloudSQLAnalyzer(BaseAnalyzer):
    ASSET_TYPES = ["sqladmin.googleapis.com/Instance"]
    SERVICE_NAME = "Cloud SQL"

    def __init__(self, credentials, project_id: str) -> None:
        super().__init__(credentials, project_id)
        self._sql = build("sqladmin", "v1beta4", credentials=credentials)

    def discover(self, assets: dict[str, list]) -> list[Resource]:
        resources = []
        for asset in assets.get("sqladmin.googleapis.com/Instance", []):
            data = _data(asset)
            name = data.get("name", "")
            region = data.get("region", "global")
            resources.append(Resource(
                id=name, name=name,
                asset_type="sqladmin.googleapis.com/Instance",
                service_name=self.SERVICE_NAME,
                labels=dict(data.get("userLabels", {})),
                region=region, project_id=self.project_id,
                raw_asset=asset,
                console_url=console_url(
                    self.project_id, f"/sql/instances/{name}/overview"
                ),
            ))
        return resources

    def collect_config(self, resource: Resource) -> ResourceConfig:
        try:
            instance = (
                self._sql.instances()
                .get(project=self.project_id, instance=resource.id)
                .execute()
            )
        except Exception as exc:
            self.logger.warning("Config fetch failed for SQL '%s': %s", resource.id, exc)
            instance = {}
        return ResourceConfig(resource_id=resource.id, service_name=self.SERVICE_NAME, raw=instance)

    def collect_metrics(
        self, resource: Resource, collector, time_range: tuple[datetime, datetime]
    ) -> ResourceMetrics:
        start, end = time_range
        rm = ResourceMetrics(resource_id=resource.id, service_name=self.SERVICE_NAME)
        labels = {"database_id": f"{self.project_id}:{resource.id}"}
        # Explicitly scope to cloudsql_database resource type so the Monitoring
        # API doesn't need to search across resource types for the label match.
        rtype_filter = 'resource.type="cloudsql_database"'

        from google.cloud.monitoring_v3 import Aggregation as _Agg

        for short, mtype, aligner, reducer in [
            # CPU and memory are GAUGE/DOUBLE → use ALIGN_MAX within each bucket
            # to capture peaks, then REDUCE_MAX across replicas
            ("cpu_utilization",    "cloudsql.googleapis.com/database/cpu/utilization",
             _Agg.Aligner.ALIGN_MAX, _Agg.Reducer.REDUCE_MAX),
            ("memory_utilization", "cloudsql.googleapis.com/database/memory/utilization",
             _Agg.Aligner.ALIGN_MAX, _Agg.Reducer.REDUCE_MAX),
            # Disk and connections: mean is fine (not spike-sensitive)
            ("disk_utilization",   "cloudsql.googleapis.com/database/disk/utilization",
             _Agg.Aligner.ALIGN_MEAN, _Agg.Reducer.REDUCE_MEAN),
            ("connections",        "cloudsql.googleapis.com/database/network/connections",
             _Agg.Aligner.ALIGN_MEAN, _Agg.Reducer.REDUCE_MEAN),
        ]:
            try:
                ts = collector.get_timeseries(
                    mtype, labels, start, end,
                    aligner=aligner, reducer=reducer,
                    additional_filter=rtype_filter,
                )
                if ts:
                    rm.metrics[short] = ts
                else:
                    self.logger.debug("No data for metric '%s' on SQL %s", short, resource.id)
            except Exception as exc:
                self.logger.warning("Metric '%s' unavailable for SQL %s: %s", short, resource.id, exc)

        if not rm.metrics:
            self.logger.warning(
                "Cloud SQL %s: ALL metrics returned no data. "
                "Filter used: metric.type + resource.labels.database_id=%s:%s + %s — "
                "verify the service account has roles/monitoring.viewer on this project.",
                resource.id, self.project_id, resource.id, rtype_filter,
            )
        return rm

    def analyze(
        self, resource: Resource, config: ResourceConfig,
        metrics: ResourceMetrics, billing_data: dict[str, Any],
    ) -> list[Finding]:
        findings: list[Finding] = []
        instance = config.raw
        settings = instance.get("settings", {})
        tier = settings.get("tier", "")

        # ── Security checks ──────────────────────────────────────────────────

        if not settings.get("deletionProtectionEnabled", False):
            findings.append(Finding(
                severity=Severity.HIGH, title="Cloud SQL Deletion Protection Disabled",
                description=(
                    f"SQL instance '{resource.name}' does not have deletion protection. "
                    "Accidental deletion could cause permanent data loss."
                ),
                resource_id=resource.id, resource_name=resource.name,
                resource_type="Cloud SQL Instance", service_name=self.SERVICE_NAME,
                evidence={"deletion_protection_enabled": False},
            ))

        # Authorized networks with 0.0.0.0/0
        ip_cfg = settings.get("ipConfiguration", {})
        for net in ip_cfg.get("authorizedNetworks", []):
            if net.get("value", "") in ("0.0.0.0/0", "::/0"):
                findings.append(Finding(
                    severity=Severity.CRITICAL,
                    title="Cloud SQL Open to All IPs (0.0.0.0/0)",
                    description=(
                        f"SQL instance '{resource.name}' has an authorized network "
                        "of 0.0.0.0/0 — the database is publicly accessible."
                    ),
                    resource_id=resource.id, resource_name=resource.name,
                    resource_type="Cloud SQL Instance", service_name=self.SERVICE_NAME,
                    evidence={"open_network": "0.0.0.0/0"},
                ))
                break

        # Require SSL
        if not ip_cfg.get("requireSsl", False):
            findings.append(Finding(
                severity=Severity.MEDIUM, title="Cloud SQL SSL Not Required",
                description=(
                    f"SQL instance '{resource.name}' does not require SSL connections. "
                    "Enable SSL enforcement to encrypt data in transit."
                ),
                resource_id=resource.id, resource_name=resource.name,
                resource_type="Cloud SQL Instance", service_name=self.SERVICE_NAME,
                evidence={"require_ssl": False},
            ))

        # Backup disabled
        backup_cfg = settings.get("backupConfiguration", {})
        if not backup_cfg.get("enabled", False):
            findings.append(Finding(
                severity=Severity.HIGH, title="Cloud SQL Automated Backups Disabled",
                description=(
                    f"SQL instance '{resource.name}' has automated backups disabled. "
                    "Enable backups to protect against data loss."
                ),
                resource_id=resource.id, resource_name=resource.name,
                resource_type="Cloud SQL Instance", service_name=self.SERVICE_NAME,
                evidence={"backups_enabled": False},
            ))

        # ── Utilization checks ───────────────────────────────────────────────

        cpu_ts = metrics.get("cpu_utilization")
        mem_ts = metrics.get("memory_utilization")
        if (
            cpu_ts and mem_ts
            and not cpu_ts.is_empty and not mem_ts.is_empty
            and cpu_ts.avg_val < 0.15
            and mem_ts.avg_val < 0.20
        ):
            findings.append(Finding(
                severity=Severity.MEDIUM,
                title="Cloud SQL Instance Over-Provisioned",
                description=(
                    f"SQL instance '{resource.name}' ({tier}) averages "
                    f"{cpu_ts.avg_val*100:.1f}% CPU and {mem_ts.avg_val*100:.1f}% memory — "
                    "both well below thresholds (15% CPU / 20% memory)."
                ),
                resource_id=resource.id, resource_name=resource.name,
                resource_type="Cloud SQL Instance", service_name=self.SERVICE_NAME,
                evidence={"tier": tier,
                          "avg_cpu_pct": round(cpu_ts.avg_val * 100, 2),
                          "avg_mem_pct": round(mem_ts.avg_val * 100, 2)},
            ))

        return findings

    def generate_recommendations(
        self, findings: list[Finding], config: ResourceConfig, metrics: ResourceMetrics
    ) -> list[Recommendation]:
        recs: list[Recommendation] = []
        settings = config.raw.get("settings", {})
        tier = settings.get("tier", "")
        current_cost = _TIER_COST.get(tier, 0)

        for f in findings:
            if f.title == "Cloud SQL Deletion Protection Disabled":
                recs.append(Recommendation(
                    priority=Priority.HIGH,
                    title=f"Enable deletion protection for '{config.resource_id}'",
                    description=f.description, resource_id=config.resource_id,
                    resource_name=config.resource_id, resource_type="Cloud SQL Instance",
                    service_name=self.SERVICE_NAME, estimated_savings_usd=0,
                    action_steps=[
                        f"gcloud sql instances patch {config.resource_id} --deletion-protection",
                    ],
                    finding_refs=[f.finding_id],
                ))
            elif f.title == "Cloud SQL Open to All IPs (0.0.0.0/0)":
                recs.append(Recommendation(
                    priority=Priority.HIGH,
                    title=f"Remove public network access from '{config.resource_id}'",
                    description=f.description, resource_id=config.resource_id,
                    resource_name=config.resource_id, resource_type="Cloud SQL Instance",
                    service_name=self.SERVICE_NAME, estimated_savings_usd=0,
                    action_steps=[
                        "Remove 0.0.0.0/0 from authorized networks.",
                        "Use Private IP + VPC connector for application connectivity.",
                        "Or use Cloud SQL Auth Proxy for secure local development connections.",
                    ],
                    finding_refs=[f.finding_id],
                ))
            elif f.title == "Cloud SQL Instance Over-Provisioned":
                target = _DOWNSIZE_TIER.get(tier)
                target_cost = _TIER_COST.get(target or "", 0)
                savings = max(0, current_cost - target_cost)
                recs.append(Recommendation(
                    priority=Priority.MEDIUM,
                    title=f"Downsize '{config.resource_id}'" + (f" to {target}" if target else ""),
                    description=f.description, resource_id=config.resource_id,
                    resource_name=config.resource_id, resource_type="Cloud SQL Instance",
                    service_name=self.SERVICE_NAME, estimated_savings_usd=savings,
                    action_steps=[
                        "Take a manual backup before resizing.",
                        f"gcloud sql instances patch {config.resource_id} --tier={target or '<smaller-tier>'}",
                        "Resize will cause a brief instance restart — schedule during maintenance window.",
                        "Monitor CPU and memory for at least 7 days after the resize.",
                    ],
                    finding_refs=[f.finding_id],
                ))
            elif f.title == "Cloud SQL SSL Not Required":
                recs.append(Recommendation(
                    priority=Priority.MEDIUM,
                    title=f"Enforce SSL on '{config.resource_id}'",
                    description=f.description, resource_id=config.resource_id,
                    resource_name=config.resource_id, resource_type="Cloud SQL Instance",
                    service_name=self.SERVICE_NAME, estimated_savings_usd=0,
                    action_steps=[
                        f"gcloud sql instances patch {config.resource_id} --require-ssl",
                        "Download the server CA cert and configure your application to use it.",
                    ],
                    finding_refs=[f.finding_id],
                ))
        return recs


def _data(asset) -> dict:
    if hasattr(asset, "resource") and asset.resource:
        return dict(asset.resource.data) if asset.resource.data else {}
    return {}
