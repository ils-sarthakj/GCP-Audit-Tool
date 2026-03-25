"""
Cloud Scheduler job analyzer. Detects failing jobs.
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


class SchedulerAnalyzer(BaseAnalyzer):
    ASSET_TYPES = ["cloudscheduler.googleapis.com/Job"]
    SERVICE_NAME = "Cloud Scheduler"

    def __init__(self, credentials, project_id: str) -> None:
        super().__init__(credentials, project_id)
        self._scheduler = build("cloudscheduler", "v1", credentials=credentials)

    def discover(self, assets: dict[str, list]) -> list[Resource]:
        resources = []
        for asset in assets.get("cloudscheduler.googleapis.com/Job", []):
            data = _data(asset)
            name = data.get("name", "").rsplit("/", 1)[-1]
            location = extract_location(asset.name)
            resources.append(Resource(
                id=name, name=name,
                asset_type="cloudscheduler.googleapis.com/Job",
                service_name=self.SERVICE_NAME,
                labels=dict(data.get("labels", {})),
                region=location, project_id=self.project_id,
                raw_asset=asset,
                console_url=console_url(self.project_id, "/cloudscheduler"),
            ))
        return resources

    def collect_config(self, resource: Resource) -> ResourceConfig:
        try:
            job = (
                self._scheduler.projects()
                .locations()
                .jobs()
                .get(
                    name=f"projects/{self.project_id}/locations/{resource.region}/jobs/{resource.id}"
                )
                .execute()
            )
        except Exception as exc:
            self.logger.warning("Config fetch failed for Scheduler job '%s': %s", resource.id, exc)
            job = {}
        return ResourceConfig(resource_id=resource.id, service_name=self.SERVICE_NAME, raw=job)

    def collect_metrics(
        self, resource: Resource, collector, time_range: tuple[datetime, datetime]
    ) -> ResourceMetrics:
        start, end = time_range
        rm = ResourceMetrics(resource_id=resource.id, service_name=self.SERVICE_NAME)
        labels = {"job_id": resource.id}
        for short, mtype in [
            ("attempt_count", "cloudscheduler.googleapis.com/job/attempt_count"),
            ("completion_count", "cloudscheduler.googleapis.com/job/completion_count"),
        ]:
            try:
                ts = collector.get_timeseries_sum(mtype, labels, start, end)
                if ts:
                    rm.metrics[short] = ts
            except Exception as exc:
                self.logger.debug("Metric '%s' n/a for Scheduler %s: %s", short, resource.id, exc)
        return rm

    def analyze(
        self, resource: Resource, config: ResourceConfig,
        metrics: ResourceMetrics, billing_data: dict[str, Any],
    ) -> list[Finding]:
        findings: list[Finding] = []
        job = config.raw
        state = job.get("state", "")

        if state == "PAUSED":
            findings.append(Finding(
                severity=Severity.LOW, title="Cloud Scheduler Job Paused",
                description=(
                    f"Scheduler job '{resource.name}' is paused. "
                    "If it is permanently disabled, consider deleting it."
                ),
                resource_id=resource.id, resource_name=resource.name,
                resource_type="Scheduler Job", service_name=self.SERVICE_NAME,
                evidence={"state": state},
            ))

        attempts = metrics.get("attempt_count")
        completions = metrics.get("completion_count")
        if attempts and completions and attempts.total > 0:
            success_rate = completions.total / attempts.total
            if success_rate < 0.80:
                findings.append(Finding(
                    severity=Severity.MEDIUM,
                    title="Cloud Scheduler Job High Failure Rate",
                    description=(
                        f"Scheduler job '{resource.name}' has a {success_rate*100:.0f}% success "
                        f"rate ({int(completions.total)}/{int(attempts.total)} completions). "
                        "Investigate the job target and error logs."
                    ),
                    resource_id=resource.id, resource_name=resource.name,
                    resource_type="Scheduler Job", service_name=self.SERVICE_NAME,
                    evidence={"success_rate_pct": round(success_rate * 100, 1),
                              "attempts": int(attempts.total),
                              "completions": int(completions.total)},
                ))

        return findings

    def generate_recommendations(
        self, findings: list[Finding], config: ResourceConfig, metrics: ResourceMetrics
    ) -> list[Recommendation]:
        recs: list[Recommendation] = []
        for f in findings:
            if "High Failure Rate" in f.title:
                recs.append(Recommendation(
                    priority=Priority.MEDIUM,
                    title=f"Investigate failing Scheduler job '{config.resource_id}'",
                    description=f.description, resource_id=config.resource_id,
                    resource_name=config.resource_id, resource_type="Scheduler Job",
                    service_name=self.SERVICE_NAME, estimated_savings_usd=0,
                    action_steps=[
                        "Check Cloud Logging for job execution errors.",
                        "Verify the HTTP/Pub/Sub target URL responds correctly.",
                        "Review IAM permissions for the job's service account.",
                    ],
                    finding_refs=[f.finding_id],
                ))
        return recs


def _data(asset) -> dict:
    if hasattr(asset, "resource") and asset.resource:
        return dict(asset.resource.data) if asset.resource.data else {}
    return {}
