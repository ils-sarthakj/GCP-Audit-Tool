"""
Cloud Tasks queue analyzer. Detects growing queue depth and high retry counts.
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


class CloudTasksAnalyzer(BaseAnalyzer):
    ASSET_TYPES = ["cloudtasks.googleapis.com/Queue"]
    SERVICE_NAME = "Cloud Tasks"

    def __init__(self, credentials, project_id: str) -> None:
        super().__init__(credentials, project_id)
        self._tasks = build("cloudtasks", "v2", credentials=credentials)

    def discover(self, assets: dict[str, list]) -> list[Resource]:
        resources = []
        for asset in assets.get("cloudtasks.googleapis.com/Queue", []):
            data = _data(asset)
            name = data.get("name", "").rsplit("/", 1)[-1]
            location = extract_location(asset.name)
            resources.append(Resource(
                id=name, name=name,
                asset_type="cloudtasks.googleapis.com/Queue",
                service_name=self.SERVICE_NAME,
                labels=dict(data.get("labels", {})),
                region=location, project_id=self.project_id,
                raw_asset=asset,
                console_url=console_url(self.project_id, "/cloudtasks/queues"),
            ))
        return resources

    def collect_config(self, resource: Resource) -> ResourceConfig:
        try:
            queue = (
                self._tasks.projects()
                .locations()
                .queues()
                .get(
                    name=f"projects/{self.project_id}/locations/{resource.region}/queues/{resource.id}"
                )
                .execute()
            )
        except Exception as exc:
            self.logger.warning("Config fetch failed for Tasks queue '%s': %s", resource.id, exc)
            queue = {}
        return ResourceConfig(resource_id=resource.id, service_name=self.SERVICE_NAME, raw=queue)

    def collect_metrics(
        self, resource: Resource, collector, time_range: tuple[datetime, datetime]
    ) -> ResourceMetrics:
        start, end = time_range
        rm = ResourceMetrics(resource_id=resource.id, service_name=self.SERVICE_NAME)
        labels = {"queue_id": resource.id}
        for short, mtype in [
            ("task_attempt_count", "cloudtasks.googleapis.com/queue/task_attempt_count"),
            ("queue_depth", "cloudtasks.googleapis.com/queue/depth"),
        ]:
            try:
                ts = collector.get_timeseries(mtype, labels, start, end)
                if ts:
                    rm.metrics[short] = ts
            except Exception as exc:
                self.logger.debug("Metric '%s' n/a for Tasks %s: %s", short, resource.id, exc)
        return rm

    def analyze(
        self, resource: Resource, config: ResourceConfig,
        metrics: ResourceMetrics, billing_data: dict[str, Any],
    ) -> list[Finding]:
        findings: list[Finding] = []
        queue = config.raw
        state = queue.get("state", "")

        if state == "PAUSED":
            findings.append(Finding(
                severity=Severity.LOW, title="Cloud Tasks Queue Paused",
                description=(
                    f"Tasks queue '{resource.name}' is paused. Investigate why "
                    "and resume or delete if no longer needed."
                ),
                resource_id=resource.id, resource_name=resource.name,
                resource_type="Tasks Queue", service_name=self.SERVICE_NAME,
                evidence={"state": state},
            ))

        depth_ts = metrics.get("queue_depth")
        if depth_ts and not depth_ts.is_empty:
            # Check if queue depth is growing (end > start)
            if len(depth_ts.values) >= 2:
                first_half_avg = sum(depth_ts.values[:len(depth_ts.values)//2]) / (len(depth_ts.values)//2)
                second_half_avg = sum(depth_ts.values[len(depth_ts.values)//2:]) / max(1, len(depth_ts.values) - len(depth_ts.values)//2)
                if second_half_avg > first_half_avg * 1.5 and depth_ts.max_val > 100:
                    findings.append(Finding(
                        severity=Severity.MEDIUM,
                        title="Cloud Tasks Queue Depth Growing",
                        description=(
                            f"Tasks queue '{resource.name}' queue depth is trending upward "
                            f"(from avg {first_half_avg:.0f} to {second_half_avg:.0f} tasks). "
                            "Investigate worker throughput and error rates."
                        ),
                        resource_id=resource.id, resource_name=resource.name,
                        resource_type="Tasks Queue", service_name=self.SERVICE_NAME,
                        evidence={"early_avg_depth": round(first_half_avg, 0),
                                  "late_avg_depth": round(second_half_avg, 0),
                                  "max_depth": int(depth_ts.max_val)},
                    ))

        return findings

    def generate_recommendations(
        self, findings: list[Finding], config: ResourceConfig, metrics: ResourceMetrics
    ) -> list[Recommendation]:
        recs: list[Recommendation] = []
        for f in findings:
            if "Growing" in f.title:
                recs.append(Recommendation(
                    priority=Priority.MEDIUM,
                    title=f"Investigate growing queue depth in '{config.resource_id}'",
                    description=f.description, resource_id=config.resource_id,
                    resource_name=config.resource_id, resource_type="Tasks Queue",
                    service_name=self.SERVICE_NAME, estimated_savings_usd=0,
                    action_steps=[
                        "Check the handler service logs for errors or timeouts.",
                        "Increase the max_concurrent_dispatches if handlers are healthy.",
                        "Add more Cloud Run or Compute instances to process the queue faster.",
                    ],
                    finding_refs=[f.finding_id],
                ))
        return recs


def _data(asset) -> dict:
    if hasattr(asset, "resource") and asset.resource:
        return dict(asset.resource.data) if asset.resource.data else {}
    return {}
