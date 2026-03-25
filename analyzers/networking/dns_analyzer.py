"""
Cloud DNS managed zone analyzer. Checks for DNSSEC and unused zones.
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


class DNSAnalyzer(BaseAnalyzer):
    ASSET_TYPES = ["dns.googleapis.com/ManagedZone"]
    SERVICE_NAME = "Cloud DNS"

    def __init__(self, credentials, project_id: str) -> None:
        super().__init__(credentials, project_id)
        self._dns = build("dns", "v1", credentials=credentials)

    def discover(self, assets: dict[str, list]) -> list[Resource]:
        resources = []
        for asset in assets.get("dns.googleapis.com/ManagedZone", []):
            data = _data(asset)
            name = data.get("name", "")
            resources.append(Resource(
                id=name, name=name,
                asset_type="dns.googleapis.com/ManagedZone",
                service_name=self.SERVICE_NAME,
                labels=dict(data.get("labels", {})),
                region="global", project_id=self.project_id,
                raw_asset=asset,
                console_url=console_url(self.project_id, "/net-services/dns/zones"),
            ))
        return resources

    def collect_config(self, resource: Resource) -> ResourceConfig:
        try:
            zone = (
                self._dns.managedZones()
                .get(project=self.project_id, managedZone=resource.id)
                .execute()
            )
        except Exception as exc:
            self.logger.warning("Config fetch failed for DNS zone '%s': %s", resource.id, exc)
            zone = {}
        return ResourceConfig(resource_id=resource.id, service_name=self.SERVICE_NAME, raw=zone)

    def collect_metrics(
        self, resource: Resource, collector, time_range: tuple[datetime, datetime]
    ) -> ResourceMetrics:
        start, end = time_range
        rm = ResourceMetrics(resource_id=resource.id, service_name=self.SERVICE_NAME)
        labels = {"dns_name": resource.name}
        try:
            ts = collector.get_timeseries_sum(
                "dns.googleapis.com/query/request_count", labels, start, end
            )
            if ts:
                rm.metrics["query_count"] = ts
        except Exception as exc:
            self.logger.debug("Metric n/a for DNS zone %s: %s", resource.id, exc)
        return rm

    def analyze(
        self, resource: Resource, config: ResourceConfig,
        metrics: ResourceMetrics, billing_data: dict[str, Any],
    ) -> list[Finding]:
        findings: list[Finding] = []
        zone = config.raw
        visibility = zone.get("visibility", "public")

        # DNSSEC for public zones
        if visibility == "public":
            dnssec = zone.get("dnssecConfig", {})
            state = dnssec.get("state", "off")
            if state != "on":
                findings.append(Finding(
                    severity=Severity.MEDIUM,
                    title="Cloud DNS DNSSEC Disabled",
                    description=(
                        f"DNS zone '{resource.name}' is a public zone with DNSSEC disabled. "
                        "DNSSEC prevents DNS spoofing and cache poisoning attacks."
                    ),
                    resource_id=resource.id, resource_name=resource.name,
                    resource_type="DNS Managed Zone", service_name=self.SERVICE_NAME,
                    evidence={"dnssec_state": state, "visibility": visibility},
                ))

        # Unused zone (no queries)
        query_ts = metrics.get("query_count")
        if query_ts and query_ts.total == 0:
            findings.append(Finding(
                severity=Severity.LOW,
                title="Unused DNS Zone",
                description=(
                    f"DNS zone '{resource.name}' received zero queries over the analysis window. "
                    "If this zone is no longer needed, consider deleting it."
                ),
                resource_id=resource.id, resource_name=resource.name,
                resource_type="DNS Managed Zone", service_name=self.SERVICE_NAME,
                evidence={"total_queries": 0},
            ))

        return findings

    def generate_recommendations(
        self, findings: list[Finding], config: ResourceConfig, metrics: ResourceMetrics
    ) -> list[Recommendation]:
        recs: list[Recommendation] = []
        for f in findings:
            if "DNSSEC" in f.title:
                recs.append(Recommendation(
                    priority=Priority.MEDIUM,
                    title=f"Enable DNSSEC on DNS zone '{config.resource_id}'",
                    description=f.description, resource_id=config.resource_id,
                    resource_name=config.resource_id, resource_type="DNS Managed Zone",
                    service_name=self.SERVICE_NAME, estimated_savings_usd=0,
                    action_steps=[
                        f"gcloud dns managed-zones update {config.resource_id} --dnssec-state=on",
                        "After enabling, add the DS record to your domain registrar.",
                    ],
                    finding_refs=[f.finding_id],
                ))
            elif "Unused DNS Zone" in f.title:
                recs.append(Recommendation(
                    priority=Priority.LOW,
                    title=f"Delete unused DNS zone '{config.resource_id}'",
                    description=f.description, resource_id=config.resource_id,
                    resource_name=config.resource_id, resource_type="DNS Managed Zone",
                    service_name=self.SERVICE_NAME, estimated_savings_usd=0.20,  # $0.20/zone/month
                    action_steps=[
                        "Verify no applications are using this zone.",
                        f"gcloud dns managed-zones delete {config.resource_id}",
                    ],
                    finding_refs=[f.finding_id],
                ))
        return recs


def _data(asset) -> dict:
    if hasattr(asset, "resource") and asset.resource:
        return dict(asset.resource.data) if asset.resource.data else {}
    return {}
