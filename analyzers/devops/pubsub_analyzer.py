"""
Pub/Sub topics and subscriptions analyzer.
Detects stale subscriptions and push endpoints over HTTP.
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

_STALE_UNACKED_AGE_SECONDS = 7 * 86400  # 7 days


class PubSubAnalyzer(BaseAnalyzer):
    ASSET_TYPES = [
        "pubsub.googleapis.com/Topic",
        "pubsub.googleapis.com/Subscription",
    ]
    SERVICE_NAME = "Pub/Sub"

    def __init__(self, credentials, project_id: str) -> None:
        super().__init__(credentials, project_id)
        self._pubsub = build("pubsub", "v1", credentials=credentials)

    def discover(self, assets: dict[str, list]) -> list[Resource]:
        resources = []
        seen: set[str] = set()
        for atype in self.ASSET_TYPES:
            for asset in assets.get(atype, []):
                data = _data(asset)
                name = data.get("name", "").rsplit("/", 1)[-1]
                if name in seen:
                    continue
                seen.add(name)
                resources.append(Resource(
                    id=name, name=name, asset_type=atype,
                    service_name=self.SERVICE_NAME,
                    labels=dict(data.get("labels", {})),
                    region="global", project_id=self.project_id,
                    raw_asset=asset,
                    console_url=console_url(self.project_id, "/cloudpubsub/topicList"),
                ))
        return resources

    def collect_config(self, resource: Resource) -> ResourceConfig:
        raw = {}
        try:
            if resource.asset_type == "pubsub.googleapis.com/Subscription":
                raw = (
                    self._pubsub.projects()
                    .subscriptions()
                    .get(subscription=f"projects/{self.project_id}/subscriptions/{resource.id}")
                    .execute()
                )
            else:
                raw = (
                    self._pubsub.projects()
                    .topics()
                    .get(topic=f"projects/{self.project_id}/topics/{resource.id}")
                    .execute()
                )
        except Exception as exc:
            self.logger.warning("Config fetch failed for Pub/Sub '%s': %s", resource.id, exc)
        return ResourceConfig(resource_id=resource.id, service_name=self.SERVICE_NAME, raw=raw)

    def collect_metrics(
        self, resource: Resource, collector, time_range: tuple[datetime, datetime]
    ) -> ResourceMetrics:
        start, end = time_range
        rm = ResourceMetrics(resource_id=resource.id, service_name=self.SERVICE_NAME)

        if resource.asset_type == "pubsub.googleapis.com/Subscription":
            labels = {"subscription_id": resource.id}
            for short, mtype in [
                ("undelivered_messages", "pubsub.googleapis.com/subscription/num_undelivered_messages"),
                ("oldest_unacked_age", "pubsub.googleapis.com/subscription/oldest_unacked_message_age"),
            ]:
                try:
                    ts = collector.get_timeseries(mtype, labels, start, end)
                    if ts:
                        rm.metrics[short] = ts
                except Exception as exc:
                    self.logger.debug("Metric '%s' n/a for PubSub %s: %s", short, resource.id, exc)
        else:
            labels = {"topic_id": resource.id}
            try:
                ts = collector.get_timeseries_sum(
                    "pubsub.googleapis.com/topic/send_message_operation_count",
                    labels, start, end
                )
                if ts:
                    rm.metrics["send_count"] = ts
            except Exception as exc:
                self.logger.debug("Metric n/a for topic %s: %s", resource.id, exc)

        return rm

    def analyze(
        self, resource: Resource, config: ResourceConfig,
        metrics: ResourceMetrics, billing_data: dict[str, Any],
    ) -> list[Finding]:
        findings: list[Finding] = []

        if resource.asset_type == "pubsub.googleapis.com/Subscription":
            # Check stale subscription
            age_ts = metrics.get("oldest_unacked_age")
            if age_ts and not age_ts.is_empty and age_ts.max_val > _STALE_UNACKED_AGE_SECONDS:
                age_days = age_ts.max_val / 86400
                findings.append(Finding(
                    severity=Severity.MEDIUM,
                    title="Pub/Sub Subscription Has Stale Unacked Messages",
                    description=(
                        f"Subscription '{resource.name}' has messages unacked for "
                        f"{age_days:.1f} days. This may indicate a stalled consumer."
                    ),
                    resource_id=resource.id, resource_name=resource.name,
                    resource_type="Pub/Sub Subscription", service_name=self.SERVICE_NAME,
                    evidence={"oldest_unacked_days": round(age_days, 1)},
                ))

            # Push over HTTP
            push_config = config.raw.get("pushConfig", {})
            push_endpoint = push_config.get("pushEndpoint", "")
            if push_endpoint.startswith("http://"):
                findings.append(Finding(
                    severity=Severity.MEDIUM,
                    title="Pub/Sub Push Subscription Uses HTTP (Not HTTPS)",
                    description=(
                        f"Subscription '{resource.name}' pushes to '{push_endpoint}' "
                        "over plain HTTP. Use HTTPS to encrypt messages in transit."
                    ),
                    resource_id=resource.id, resource_name=resource.name,
                    resource_type="Pub/Sub Subscription", service_name=self.SERVICE_NAME,
                    evidence={"push_endpoint": push_endpoint},
                ))

        return findings

    def generate_recommendations(
        self, findings: list[Finding], config: ResourceConfig, metrics: ResourceMetrics
    ) -> list[Recommendation]:
        recs: list[Recommendation] = []
        for f in findings:
            if "Stale" in f.title:
                recs.append(Recommendation(
                    priority=Priority.MEDIUM,
                    title=f"Investigate stale subscription '{config.resource_id}'",
                    description=f.description, resource_id=config.resource_id,
                    resource_name=config.resource_id, resource_type="Pub/Sub Subscription",
                    service_name=self.SERVICE_NAME, estimated_savings_usd=0,
                    action_steps=[
                        "Check the subscriber application logs.",
                        "If the subscription is orphaned, delete it: "
                        f"gcloud pubsub subscriptions delete {config.resource_id}",
                        "Stale subscriptions can cause Pub/Sub to hold messages indefinitely.",
                    ],
                    finding_refs=[f.finding_id],
                ))
            elif "HTTP" in f.title:
                recs.append(Recommendation(
                    priority=Priority.MEDIUM,
                    title=f"Switch subscription '{config.resource_id}' push endpoint to HTTPS",
                    description=f.description, resource_id=config.resource_id,
                    resource_name=config.resource_id, resource_type="Pub/Sub Subscription",
                    service_name=self.SERVICE_NAME, estimated_savings_usd=0,
                    action_steps=[
                        "Update the push endpoint URL to use https://.",
                        f"gcloud pubsub subscriptions modify-push-config {config.resource_id} "
                        "--push-endpoint=https://your-endpoint",
                    ],
                    finding_refs=[f.finding_id],
                ))
        return recs


def _data(asset) -> dict:
    if hasattr(asset, "resource") and asset.resource:
        return dict(asset.resource.data) if asset.resource.data else {}
    return {}
