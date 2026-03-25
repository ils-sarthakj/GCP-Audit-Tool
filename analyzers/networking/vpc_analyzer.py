"""
VPC networks and subnets analyzer.

Checks for flow logs disabled and Private Google Access not enabled on subnets.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from googleapiclient.discovery import build

from analyzers.base import (
    BaseAnalyzer, Finding, Priority, Recommendation, Resource,
    ResourceConfig, ResourceMetrics, Severity,
)
from utils.gcp_utils import paginate, console_url


class VPCAnalyzer(BaseAnalyzer):
    ASSET_TYPES = [
        "compute.googleapis.com/Network",
        "compute.googleapis.com/Subnetwork",
    ]
    SERVICE_NAME = "VPC Networks"

    def __init__(self, credentials, project_id: str) -> None:
        super().__init__(credentials, project_id)
        self._compute = build("compute", "v1", credentials=credentials)

    def discover(self, assets: dict[str, list]) -> list[Resource]:
        """Report only non-default VPC Networks.

        The 'default' network is auto-created by GCP and has no user-managed
        value; it inflates the count without actionable insight.
        """
        resources = []
        seen: set[str] = set()
        for asset in assets.get("compute.googleapis.com/Network", []):
            data = _data(asset)
            name = data.get("name", "")
            if not name or name == "default" or name in seen:
                continue
            seen.add(name)
            resources.append(Resource(
                id=name, name=name,
                asset_type="compute.googleapis.com/Network",
                service_name=self.SERVICE_NAME,
                labels=dict(data.get("labels", {})),
                region="global", project_id=self.project_id,
                raw_asset=asset,
                console_url=console_url(self.project_id, "/networking/networks/list"),
            ))
        return resources

    def collect_config(self, resource: Resource) -> ResourceConfig:
        try:
            if resource.asset_type == "compute.googleapis.com/Subnetwork":
                subnet = (
                    self._compute.subnetworks()
                    .get(project=self.project_id, region=resource.region, subnetwork=resource.id)
                    .execute()
                )
                return ResourceConfig(
                    resource_id=resource.id, service_name=self.SERVICE_NAME, raw=subnet
                )
            else:
                network = (
                    self._compute.networks()
                    .get(project=self.project_id, network=resource.id)
                    .execute()
                )
                return ResourceConfig(
                    resource_id=resource.id, service_name=self.SERVICE_NAME, raw=network
                )
        except Exception as exc:
            self.logger.warning("Config fetch failed for VPC '%s': %s", resource.id, exc)
            return ResourceConfig(
                resource_id=resource.id, service_name=self.SERVICE_NAME, raw={}
            )

    def collect_metrics(
        self, resource: Resource, collector, time_range: tuple[datetime, datetime]
    ) -> ResourceMetrics:
        # Networking resources are config-only — no monitoring metrics collected here
        return ResourceMetrics(resource_id=resource.id, service_name=self.SERVICE_NAME)

    def analyze(
        self, resource: Resource, config: ResourceConfig,
        metrics: ResourceMetrics, billing_data: dict[str, Any],
    ) -> list[Finding]:
        findings: list[Finding] = []
        raw = config.raw

        if resource.asset_type == "compute.googleapis.com/Subnetwork":
            # Flow logs
            log_config = raw.get("logConfig", {})
            if not log_config.get("enable", False):
                findings.append(Finding(
                    severity=Severity.MEDIUM,
                    title="VPC Subnet Flow Logs Disabled",
                    description=(
                        f"Subnet '{resource.name}' (region: {resource.region}) "
                        "does not have VPC Flow Logs enabled. "
                        "Flow logs are critical for network security auditing."
                    ),
                    resource_id=resource.id, resource_name=resource.name,
                    resource_type="VPC Subnet", service_name=self.SERVICE_NAME,
                    evidence={"flow_logs_enabled": False, "region": resource.region},
                ))

            # Private Google Access
            if not raw.get("privateIpGoogleAccess", False):
                findings.append(Finding(
                    severity=Severity.MEDIUM,
                    title="Private Google Access Disabled on Subnet",
                    description=(
                        f"Subnet '{resource.name}' does not have Private Google Access enabled. "
                        "VMs without external IPs on this subnet cannot reach Google APIs."
                    ),
                    resource_id=resource.id, resource_name=resource.name,
                    resource_type="VPC Subnet", service_name=self.SERVICE_NAME,
                    evidence={"private_google_access": False},
                ))

        return findings

    def generate_recommendations(
        self, findings: list[Finding], config: ResourceConfig, metrics: ResourceMetrics
    ) -> list[Recommendation]:
        recs: list[Recommendation] = []
        region = config.raw.get("region", "").rsplit("/", 1)[-1]

        for f in findings:
            if "Flow Logs" in f.title:
                recs.append(Recommendation(
                    priority=Priority.MEDIUM,
                    title=f"Enable flow logs on subnet '{config.resource_id}'",
                    description=f.description, resource_id=config.resource_id,
                    resource_name=config.resource_id, resource_type="VPC Subnet",
                    service_name=self.SERVICE_NAME, estimated_savings_usd=0,
                    action_steps=[
                        f"gcloud compute networks subnets update {config.resource_id} "
                        f"--region={region} --enable-flow-logs",
                        "Note: flow log storage costs ~$0.01/GB — enable only for subnets requiring audit.",
                    ],
                    finding_refs=[f.finding_id],
                ))
            elif "Private Google Access" in f.title:
                recs.append(Recommendation(
                    priority=Priority.MEDIUM,
                    title=f"Enable Private Google Access on '{config.resource_id}'",
                    description=f.description, resource_id=config.resource_id,
                    resource_name=config.resource_id, resource_type="VPC Subnet",
                    service_name=self.SERVICE_NAME, estimated_savings_usd=0,
                    action_steps=[
                        f"gcloud compute networks subnets update {config.resource_id} "
                        f"--region={region} --enable-private-ip-google-access",
                    ],
                    finding_refs=[f.finding_id],
                ))
        return recs


def _data(asset) -> dict:
    if hasattr(asset, "resource") and asset.resource:
        return dict(asset.resource.data) if asset.resource.data else {}
    return {}
