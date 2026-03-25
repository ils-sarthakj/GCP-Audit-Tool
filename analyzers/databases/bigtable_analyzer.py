"""
Bigtable analyzer.

Checks cluster CPU load and node count for right-sizing opportunities.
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

_NODE_MONTHLY_COST = 510.0  # Approx USD/node/month for SSD (us-central1)


class BigtableAnalyzer(BaseAnalyzer):
    ASSET_TYPES = ["bigtableadmin.googleapis.com/Instance"]
    SERVICE_NAME = "Bigtable"

    def __init__(self, credentials, project_id: str) -> None:
        super().__init__(credentials, project_id)
        self._bt = build("bigtableadmin", "v2", credentials=credentials)

    def discover(self, assets: dict[str, list]) -> list[Resource]:
        resources = []
        for asset in assets.get("bigtableadmin.googleapis.com/Instance", []):
            data = _data(asset)
            name = data.get("name", "").rsplit("/", 1)[-1]
            resources.append(Resource(
                id=name, name=name,
                asset_type="bigtableadmin.googleapis.com/Instance",
                service_name=self.SERVICE_NAME,
                labels=dict(data.get("labels", {})),
                region="global", project_id=self.project_id,
                raw_asset=asset,
                console_url=console_url(self.project_id, f"/bigtable/instances/{name}/overview"),
            ))
        return resources

    def collect_config(self, resource: Resource) -> ResourceConfig:
        try:
            instance = (
                self._bt.projects()
                .instances()
                .get(name=f"projects/{self.project_id}/instances/{resource.id}")
                .execute()
            )
            clusters_resp = (
                self._bt.projects()
                .instances()
                .clusters()
                .list(parent=f"projects/{self.project_id}/instances/{resource.id}")
                .execute()
            )
            instance["clusters"] = clusters_resp.get("clusters", [])
        except Exception as exc:
            self.logger.warning("Config fetch failed for Bigtable '%s': %s", resource.id, exc)
            instance = {}
        return ResourceConfig(resource_id=resource.id, service_name=self.SERVICE_NAME, raw=instance)

    def collect_metrics(
        self, resource: Resource, collector, time_range: tuple[datetime, datetime]
    ) -> ResourceMetrics:
        start, end = time_range
        rm = ResourceMetrics(resource_id=resource.id, service_name=self.SERVICE_NAME)
        labels = {"instance": resource.id}

        for short, mtype in [
            ("cpu_load", "bigtable.googleapis.com/cluster/cpu_load"),
            ("storage_utilization", "bigtable.googleapis.com/cluster/storage_utilization"),
            ("request_count", "bigtable.googleapis.com/server/request_count"),
        ]:
            try:
                ts = collector.get_timeseries(mtype, labels, start, end)
                if ts:
                    rm.metrics[short] = ts
            except Exception as exc:
                self.logger.debug("Metric '%s' n/a for Bigtable %s: %s", short, resource.id, exc)
        return rm

    def analyze(
        self, resource: Resource, config: ResourceConfig,
        metrics: ResourceMetrics, billing_data: dict[str, Any],
    ) -> list[Finding]:
        findings: list[Finding] = []
        clusters = config.raw.get("clusters", [])
        total_nodes = sum(c.get("serveNodes", 0) for c in clusters)

        cpu_ts = metrics.get("cpu_load")
        if cpu_ts and not cpu_ts.is_empty and cpu_ts.avg_val < 0.20 and total_nodes > 1:
            findings.append(Finding(
                severity=Severity.MEDIUM,
                title="Bigtable Instance Over-Provisioned",
                description=(
                    f"Bigtable instance '{resource.name}' has {total_nodes} nodes "
                    f"but averages only {cpu_ts.avg_val*100:.1f}% CPU load."
                ),
                resource_id=resource.id, resource_name=resource.name,
                resource_type="Bigtable Instance", service_name=self.SERVICE_NAME,
                evidence={"total_nodes": total_nodes,
                          "avg_cpu_pct": round(cpu_ts.avg_val * 100, 2)},
            ))
        return findings

    def generate_recommendations(
        self, findings: list[Finding], config: ResourceConfig, metrics: ResourceMetrics
    ) -> list[Recommendation]:
        recs: list[Recommendation] = []
        for f in findings:
            if "Over-Provisioned" in f.title:
                nodes = f.evidence.get("total_nodes", 3)
                suggested = max(1, nodes - 1)
                savings = (nodes - suggested) * _NODE_MONTHLY_COST
                recs.append(Recommendation(
                    priority=Priority.MEDIUM,
                    title=f"Reduce Bigtable nodes for '{config.resource_id}' to {suggested}",
                    description=f.description, resource_id=config.resource_id,
                    resource_name=config.resource_id, resource_type="Bigtable Instance",
                    service_name=self.SERVICE_NAME, estimated_savings_usd=savings,
                    action_steps=[
                        "Bigtable nodes can be reduced without downtime.",
                        f"gcloud bigtable clusters update <cluster-id> "
                        f"--instance={config.resource_id} --num-nodes={suggested}",
                        "Monitor storage utilization after reducing nodes — "
                        "ensure it stays below 70%.",
                    ],
                    finding_refs=[f.finding_id],
                ))
        return recs


def _data(asset) -> dict:
    if hasattr(asset, "resource") and asset.resource:
        return dict(asset.resource.data) if asset.resource.data else {}
    return {}
