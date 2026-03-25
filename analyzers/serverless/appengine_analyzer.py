"""
App Engine analyzer.

Checks App Engine services for utilization, idle traffic, and scaling configuration.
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


class AppEngineAnalyzer(BaseAnalyzer):
    ASSET_TYPES = [
        "appengine.googleapis.com/Application",
        "appengine.googleapis.com/Service",
    ]
    SERVICE_NAME = "App Engine"

    def __init__(self, credentials, project_id: str) -> None:
        super().__init__(credentials, project_id)
        self._ae = build("appengine", "v1", credentials=credentials)

    def discover(self, assets: dict[str, list]) -> list[Resource]:
        """Report only App Engine Services (not the Application wrapper)."""
        resources = []
        seen: set[str] = set()
        for asset in assets.get("appengine.googleapis.com/Service", []):
            data = _data(asset)
            service_id = data.get("id", data.get("name", "").rsplit("/", 1)[-1])
            if service_id in seen:
                continue
            seen.add(service_id)
            resources.append(Resource(
                id=service_id, name=service_id,
                asset_type="appengine.googleapis.com/Service",
                service_name=self.SERVICE_NAME,
                labels=dict(data.get("labels", {})),
                region="global", project_id=self.project_id,
                raw_asset=asset,
                console_url=console_url(self.project_id, "/appengine/services"),
            ))
        return resources

    def collect_config(self, resource: Resource) -> ResourceConfig:
        try:
            svc = (
                self._ae.apps()
                .services()
                .get(appsId=self.project_id, servicesId=resource.id)
                .execute()
            )
        except Exception as exc:
            self.logger.warning("Config fetch failed for App Engine '%s': %s", resource.id, exc)
            svc = {}
        return ResourceConfig(resource_id=resource.id, service_name=self.SERVICE_NAME, raw=svc)

    def collect_metrics(
        self, resource: Resource, collector, time_range: tuple[datetime, datetime]
    ) -> ResourceMetrics:
        start, end = time_range
        rm = ResourceMetrics(resource_id=resource.id, service_name=self.SERVICE_NAME)
        labels = {"module_id": resource.id}

        for short, mtype, use_sum in [
            ("response_count", "appengine.googleapis.com/http/server/response_count", True),
            ("response_latencies", "appengine.googleapis.com/http/server/response_latencies", False),
            ("cpu_usage", "appengine.googleapis.com/system/cpu/usage", False),
            ("memory_usage", "appengine.googleapis.com/system/memory/usage", False),
        ]:
            try:
                ts = (
                    collector.get_timeseries_sum(mtype, labels, start, end)
                    if use_sum
                    else collector.get_timeseries(mtype, labels, start, end)
                )
                if ts:
                    rm.metrics[short] = ts
            except Exception as exc:
                self.logger.debug("Metric '%s' unavailable for AE %s: %s", short, resource.id, exc)
        return rm

    def analyze(
        self, resource: Resource, config: ResourceConfig,
        metrics: ResourceMetrics, billing_data: dict[str, Any],
    ) -> list[Finding]:
        findings: list[Finding] = []

        resp_ts = metrics.get("response_count")
        if resp_ts and resp_ts.total == 0:
            findings.append(Finding(
                severity=Severity.MEDIUM, title="Idle App Engine Service",
                description=(
                    f"App Engine service '{resource.name}' received zero HTTP responses "
                    "over the analysis window. Consider stopping or deleting it."
                ),
                resource_id=resource.id, resource_name=resource.name,
                resource_type="App Engine Service", service_name=self.SERVICE_NAME,
                evidence={"total_responses": 0},
            ))

        # Check manual scaling with too many instances
        scaling = config.raw.get("split", {}) or {}
        manual = config.raw.get("manualScaling", {})
        if manual:
            instances = int(manual.get("instances", 0))
            if instances > 5:
                cpu_ts = metrics.get("cpu_usage")
                low_cpu = cpu_ts and not cpu_ts.is_empty and cpu_ts.avg_val < 0.20
                if low_cpu:
                    findings.append(Finding(
                        severity=Severity.MEDIUM,
                        title="App Engine Over-Provisioned (Manual Scaling)",
                        description=(
                            f"App Engine service '{resource.name}' has {instances} instances "
                            f"in manual scaling but avg CPU is only {cpu_ts.avg_val*100:.1f}%."
                        ),
                        resource_id=resource.id, resource_name=resource.name,
                        resource_type="App Engine Service", service_name=self.SERVICE_NAME,
                        evidence={"instances": instances, "avg_cpu_pct": round(cpu_ts.avg_val * 100, 1)},
                    ))

        return findings

    def generate_recommendations(
        self, findings: list[Finding], config: ResourceConfig, metrics: ResourceMetrics
    ) -> list[Recommendation]:
        recs: list[Recommendation] = []
        for f in findings:
            if f.title == "Idle App Engine Service":
                recs.append(Recommendation(
                    priority=Priority.MEDIUM,
                    title=f"Stop or delete idle App Engine service '{config.resource_id}'",
                    description=f.description, resource_id=config.resource_id,
                    resource_name=config.resource_id, resource_type="App Engine Service",
                    service_name=self.SERVICE_NAME, estimated_savings_usd=0,
                    action_steps=[
                        "If this service is intentionally dormant, consider deleting it.",
                        f"gcloud app services delete {config.resource_id}",
                        "Ensure no Cron Jobs or dispatch rules reference this service.",
                    ],
                    finding_refs=[f.finding_id],
                ))
            elif "Over-Provisioned" in f.title:
                instances = f.evidence.get("instances", 5)
                suggested = max(1, instances // 2)
                recs.append(Recommendation(
                    priority=Priority.MEDIUM,
                    title=f"Reduce App Engine instances for '{config.resource_id}'",
                    description=f.description, resource_id=config.resource_id,
                    resource_name=config.resource_id, resource_type="App Engine Service",
                    service_name=self.SERVICE_NAME, estimated_savings_usd=0,
                    action_steps=[
                        f"Reduce manual_scaling.instances from {instances} to {suggested} in app.yaml.",
                        "Or switch to automatic scaling to let App Engine scale based on traffic.",
                        "Deploy the updated configuration: gcloud app deploy",
                    ],
                    finding_refs=[f.finding_id],
                ))
        return recs


def _data(asset) -> dict:
    if hasattr(asset, "resource") and asset.resource:
        return dict(asset.resource.data) if asset.resource.data else {}
    return {}
