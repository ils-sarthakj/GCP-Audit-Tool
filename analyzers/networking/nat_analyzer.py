"""
Cloud NAT analyzer. Detects packet drops indicating port exhaustion.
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


class NATAnalyzer(BaseAnalyzer):
    ASSET_TYPES = ["compute.googleapis.com/Router"]
    SERVICE_NAME = "Cloud NAT"

    def __init__(self, credentials, project_id: str) -> None:
        super().__init__(credentials, project_id)
        self._compute = build("compute", "v1", credentials=credentials)

    def discover(self, assets: dict[str, list]) -> list[Resource]:
        """Only expose routers that have at least one NAT configuration."""
        resources = []
        for asset in assets.get("compute.googleapis.com/Router", []):
            data = _data(asset)
            nats = data.get("nats", [])
            if not nats:
                continue
            name = data.get("name", "")
            region = extract_location(asset.name)
            resources.append(Resource(
                id=name, name=name, asset_type="compute.googleapis.com/Router",
                service_name=self.SERVICE_NAME,
                labels=dict(data.get("labels", {})),
                region=region, project_id=self.project_id,
                raw_asset=asset,
                console_url=console_url(self.project_id, "/net-services/nat/list"),
            ))
        return resources

    def collect_config(self, resource: Resource) -> ResourceConfig:
        try:
            router = (
                self._compute.routers()
                .get(project=self.project_id, region=resource.region, router=resource.id)
                .execute()
            )
        except Exception as exc:
            self.logger.warning("Config fetch failed for NAT router '%s': %s", resource.id, exc)
            router = {}
        return ResourceConfig(resource_id=resource.id, service_name=self.SERVICE_NAME, raw=router)

    def collect_metrics(
        self, resource: Resource, collector, time_range: tuple[datetime, datetime]
    ) -> ResourceMetrics:
        start, end = time_range
        rm = ResourceMetrics(resource_id=resource.id, service_name=self.SERVICE_NAME)
        labels = {"router_id": resource.id}

        for short, mtype in [
            ("allocated_ports", "router.googleapis.com/nat/allocated_ports"),
            ("dropped_packets", "router.googleapis.com/nat/dropped_sent_packets_count"),
            ("new_connections", "router.googleapis.com/nat/new_connections_count"),
        ]:
            try:
                ts = collector.get_timeseries_sum(mtype, labels, start, end)
                if ts:
                    rm.metrics[short] = ts
            except Exception as exc:
                self.logger.debug("Metric '%s' n/a for NAT %s: %s", short, resource.id, exc)
        return rm

    def analyze(
        self, resource: Resource, config: ResourceConfig,
        metrics: ResourceMetrics, billing_data: dict[str, Any],
    ) -> list[Finding]:
        findings: list[Finding] = []

        dropped = metrics.get("dropped_packets")
        if dropped and not dropped.is_empty and dropped.total > 0:
            findings.append(Finding(
                severity=Severity.HIGH,
                title="Cloud NAT Dropping Packets — Port Exhaustion Likely",
                description=(
                    f"NAT gateway '{resource.name}' dropped {int(dropped.total)} packets "
                    "over the analysis window. This indicates NAT port exhaustion. "
                    "Increase the minimum ports per VM or add NAT IP addresses."
                ),
                resource_id=resource.id, resource_name=resource.name,
                resource_type="Cloud NAT", service_name=self.SERVICE_NAME,
                evidence={"total_dropped_packets": int(dropped.total)},
            ))

        return findings

    def generate_recommendations(
        self, findings: list[Finding], config: ResourceConfig, metrics: ResourceMetrics
    ) -> list[Recommendation]:
        recs: list[Recommendation] = []
        for f in findings:
            if "Dropping Packets" in f.title:
                nats = config.raw.get("nats", [{}])
                current_min_ports = nats[0].get("minPortsPerVm", 64) if nats else 64
                suggested = current_min_ports * 2
                recs.append(Recommendation(
                    priority=Priority.HIGH,
                    title=f"Increase NAT port allocation for '{config.resource_id}'",
                    description=f.description, resource_id=config.resource_id,
                    resource_name=config.resource_id, resource_type="Cloud NAT",
                    service_name=self.SERVICE_NAME, estimated_savings_usd=0,
                    action_steps=[
                        f"Double the min ports per VM from {current_min_ports} to {suggested}.",
                        f"gcloud compute routers nats update --router={config.resource_id} "
                        f"--region={config.raw.get('region','').rsplit('/',1)[-1]} "
                        f"--min-ports-per-vm={suggested}",
                        "Or enable dynamic port allocation: --enable-dynamic-port-allocation",
                    ],
                    finding_refs=[f.finding_id],
                ))
        return recs


def _data(asset) -> dict:
    if hasattr(asset, "resource") and asset.resource:
        return dict(asset.resource.data) if asset.resource.data else {}
    return {}
