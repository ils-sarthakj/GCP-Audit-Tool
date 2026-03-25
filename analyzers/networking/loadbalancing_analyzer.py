"""
Cloud Load Balancing analyzer. Checks backend services for utilization.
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


class LoadBalancingAnalyzer(BaseAnalyzer):
    ASSET_TYPES = [
        "compute.googleapis.com/BackendService",
        "compute.googleapis.com/UrlMap",
    ]
    SERVICE_NAME = "Cloud Load Balancing"

    def __init__(self, credentials, project_id: str) -> None:
        super().__init__(credentials, project_id)
        self._compute = build("compute", "v1", credentials=credentials)

    def discover(self, assets: dict[str, list]) -> list[Resource]:
        resources = []
        seen: set[str] = set()
        for atype in self.ASSET_TYPES:
            for asset in assets.get(atype, []):
                data = _data(asset)
                name = data.get("name", "")
                if name in seen:
                    continue
                seen.add(name)
                resources.append(Resource(
                    id=name, name=name, asset_type=atype,
                    service_name=self.SERVICE_NAME,
                    labels=dict(data.get("labels", {})),
                    region="global", project_id=self.project_id,
                    raw_asset=asset,
                    console_url=console_url(self.project_id, "/net-services/loadbalancing/list"),
                ))
        return resources

    def collect_config(self, resource: Resource) -> ResourceConfig:
        try:
            if resource.asset_type == "compute.googleapis.com/BackendService":
                cfg = (
                    self._compute.backendServices()
                    .get(project=self.project_id, backendService=resource.id)
                    .execute()
                )
            else:
                cfg = (
                    self._compute.urlMaps()
                    .get(project=self.project_id, urlMap=resource.id)
                    .execute()
                )
        except Exception as exc:
            self.logger.warning("Config fetch failed for LB '%s': %s", resource.id, exc)
            cfg = {}
        return ResourceConfig(resource_id=resource.id, service_name=self.SERVICE_NAME, raw=cfg)

    def collect_metrics(
        self, resource: Resource, collector, time_range: tuple[datetime, datetime]
    ) -> ResourceMetrics:
        start, end = time_range
        rm = ResourceMetrics(resource_id=resource.id, service_name=self.SERVICE_NAME)
        labels = {"backend_name": resource.id}

        for short, mtype in [
            ("request_count", "loadbalancing.googleapis.com/https/request_count"),
            ("backend_latencies", "loadbalancing.googleapis.com/https/backend_latencies"),
        ]:
            try:
                ts = collector.get_timeseries_sum(mtype, labels, start, end)
                if ts:
                    rm.metrics[short] = ts
            except Exception as exc:
                self.logger.debug("Metric '%s' n/a for LB %s: %s", short, resource.id, exc)
        return rm

    def analyze(
        self, resource: Resource, config: ResourceConfig,
        metrics: ResourceMetrics, billing_data: dict[str, Any],
    ) -> list[Finding]:
        findings: list[Finding] = []
        req_ts = metrics.get("request_count")

        if req_ts and req_ts.total == 0:
            findings.append(Finding(
                severity=Severity.LOW,
                title="Load Balancer Backend with Zero Traffic",
                description=(
                    f"Backend service '{resource.name}' received zero requests "
                    "over the analysis window. Consider removing unused backends."
                ),
                resource_id=resource.id, resource_name=resource.name,
                resource_type="Load Balancer Backend", service_name=self.SERVICE_NAME,
                evidence={"total_requests": 0},
            ))

        lat_ts = metrics.get("backend_latencies")
        if lat_ts and not lat_ts.is_empty and lat_ts.p95_val > 1000:  # > 1s p95
            findings.append(Finding(
                severity=Severity.LOW,
                title="High Backend Latency Detected",
                description=(
                    f"Backend '{resource.name}' has p95 latency of "
                    f"{lat_ts.p95_val:.0f}ms — above the 1000ms threshold."
                ),
                resource_id=resource.id, resource_name=resource.name,
                resource_type="Load Balancer Backend", service_name=self.SERVICE_NAME,
                evidence={"p95_latency_ms": round(lat_ts.p95_val, 1)},
            ))

        return findings

    def generate_recommendations(
        self, findings: list[Finding], config: ResourceConfig, metrics: ResourceMetrics
    ) -> list[Recommendation]:
        recs: list[Recommendation] = []
        for f in findings:
            if "Zero Traffic" in f.title:
                recs.append(Recommendation(
                    priority=Priority.LOW,
                    title=f"Remove unused backend '{config.resource_id}'",
                    description=f.description, resource_id=config.resource_id,
                    resource_name=config.resource_id,
                    resource_type="Load Balancer Backend",
                    service_name=self.SERVICE_NAME, estimated_savings_usd=0,
                    action_steps=[
                        "Confirm the backend is not used by any URL map or forwarding rule.",
                        f"gcloud compute backend-services delete {config.resource_id} --global",
                    ],
                    finding_refs=[f.finding_id],
                ))
        return recs


def _data(asset) -> dict:
    if hasattr(asset, "resource") and asset.resource:
        return dict(asset.resource.data) if asset.resource.data else {}
    return {}
