"""
Cloud VPN gateway and tunnel analyzer. Detects tunnels that are down.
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


class VPNAnalyzer(BaseAnalyzer):
    ASSET_TYPES = [
        "compute.googleapis.com/VpnGateway",
        "compute.googleapis.com/VpnTunnel",
    ]
    SERVICE_NAME = "VPN Gateways"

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
                region = extract_location(asset.name)
                resources.append(Resource(
                    id=name, name=name, asset_type=atype,
                    service_name=self.SERVICE_NAME,
                    labels=dict(data.get("labels", {})),
                    region=region, project_id=self.project_id,
                    raw_asset=asset,
                    console_url=console_url(self.project_id, "/hybrid/vpn/list"),
                ))
        return resources

    def collect_config(self, resource: Resource) -> ResourceConfig:
        raw = {}
        try:
            if resource.asset_type == "compute.googleapis.com/VpnTunnel":
                raw = (
                    self._compute.vpnTunnels()
                    .get(project=self.project_id, region=resource.region, vpnTunnel=resource.id)
                    .execute()
                )
            else:
                raw = (
                    self._compute.vpnGateways()
                    .get(project=self.project_id, region=resource.region, vpnGateway=resource.id)
                    .execute()
                )
        except Exception as exc:
            self.logger.warning("Config fetch failed for VPN '%s': %s", resource.id, exc)
        return ResourceConfig(resource_id=resource.id, service_name=self.SERVICE_NAME, raw=raw)

    def collect_metrics(
        self, resource: Resource, collector, time_range: tuple[datetime, datetime]
    ) -> ResourceMetrics:
        start, end = time_range
        rm = ResourceMetrics(resource_id=resource.id, service_name=self.SERVICE_NAME)
        if resource.asset_type != "compute.googleapis.com/VpnTunnel":
            return rm
        labels = {"tunnel_name": resource.id}

        for short, mtype in [
            ("sent_bytes", "vpn.googleapis.com/network/sent_bytes_count"),
            ("received_bytes", "vpn.googleapis.com/network/received_bytes_count"),
            ("tunnel_established", "vpn.googleapis.com/tunnel_established"),
        ]:
            try:
                ts = collector.get_timeseries(mtype, labels, start, end)
                if ts:
                    rm.metrics[short] = ts
            except Exception as exc:
                self.logger.debug("Metric '%s' n/a for VPN %s: %s", short, resource.id, exc)
        return rm

    def analyze(
        self, resource: Resource, config: ResourceConfig,
        metrics: ResourceMetrics, billing_data: dict[str, Any],
    ) -> list[Finding]:
        findings: list[Finding] = []

        if resource.asset_type == "compute.googleapis.com/VpnTunnel":
            status = config.raw.get("status", "")
            if status not in ("ESTABLISHED", ""):
                findings.append(Finding(
                    severity=Severity.HIGH,
                    title=f"VPN Tunnel Not Established (status: {status})",
                    description=(
                        f"VPN tunnel '{resource.name}' has status '{status}'. "
                        "An unhealthy tunnel disrupts connectivity to on-premises networks."
                    ),
                    resource_id=resource.id, resource_name=resource.name,
                    resource_type="VPN Tunnel", service_name=self.SERVICE_NAME,
                    evidence={"tunnel_status": status},
                ))

            # Low/no traffic on an established tunnel may indicate idle resource
            sent_ts = metrics.get("sent_bytes")
            recv_ts = metrics.get("received_bytes")
            if sent_ts and recv_ts:
                total_traffic = sent_ts.total + recv_ts.total
                if total_traffic == 0:
                    findings.append(Finding(
                        severity=Severity.LOW,
                        title="VPN Tunnel With Zero Traffic",
                        description=(
                            f"VPN tunnel '{resource.name}' had no traffic over the analysis window. "
                            "Consider removing this tunnel if the VPN connection is no longer needed."
                        ),
                        resource_id=resource.id, resource_name=resource.name,
                        resource_type="VPN Tunnel", service_name=self.SERVICE_NAME,
                        evidence={"total_bytes": 0},
                    ))

        return findings

    def generate_recommendations(
        self, findings: list[Finding], config: ResourceConfig, metrics: ResourceMetrics
    ) -> list[Recommendation]:
        recs: list[Recommendation] = []
        for f in findings:
            if "Not Established" in f.title:
                recs.append(Recommendation(
                    priority=Priority.HIGH,
                    title=f"Investigate down VPN tunnel '{config.resource_id}'",
                    description=f.description, resource_id=config.resource_id,
                    resource_name=config.resource_id, resource_type="VPN Tunnel",
                    service_name=self.SERVICE_NAME, estimated_savings_usd=0,
                    action_steps=[
                        "Check VPN tunnel logs in Cloud Logging.",
                        "Verify the peer VPN gateway IKE configuration.",
                        "Ensure firewall rules allow UDP 500 and 4500 to the VPN IP.",
                        "Restart the tunnel: gcloud compute vpn-tunnels describe (then recreate if needed).",
                    ],
                    finding_refs=[f.finding_id],
                ))
        return recs


def _data(asset) -> dict:
    if hasattr(asset, "resource") and asset.resource:
        return dict(asset.resource.data) if asset.resource.data else {}
    return {}
