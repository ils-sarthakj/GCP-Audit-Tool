"""
Firewall rules analyzer.

Detects overly permissive ingress rules (0.0.0.0/0) especially on
critical ports (22 SSH, 3389 RDP) and generates remediation steps.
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

_CRITICAL_PORTS = {22, 3389}
_HIGH_RISK_PORTS = {21, 23, 25, 110, 143, 445, 1433, 3306, 5432, 6379, 27017}


class FirewallAnalyzer(BaseAnalyzer):
    ASSET_TYPES = ["compute.googleapis.com/Firewall"]
    SERVICE_NAME = "Firewall Rules"

    def __init__(self, credentials, project_id: str) -> None:
        super().__init__(credentials, project_id)
        self._compute = build("compute", "v1", credentials=credentials)

    def discover(self, assets: dict[str, list]) -> list[Resource]:
        resources = []
        for asset in assets.get("compute.googleapis.com/Firewall", []):
            data = _data(asset)
            name = data.get("name", "")
            resources.append(Resource(
                id=name, name=name,
                asset_type="compute.googleapis.com/Firewall",
                service_name=self.SERVICE_NAME,
                labels=dict(data.get("labels", {})),
                region="global", project_id=self.project_id,
                raw_asset=asset,
                console_url=console_url(self.project_id, "/networking/firewalls/list"),
            ))
        return resources

    def collect_config(self, resource: Resource) -> ResourceConfig:
        try:
            rule = (
                self._compute.firewalls()
                .get(project=self.project_id, firewall=resource.id)
                .execute()
            )
        except Exception as exc:
            self.logger.warning("Config fetch failed for firewall '%s': %s", resource.id, exc)
            rule = {}
        return ResourceConfig(resource_id=resource.id, service_name=self.SERVICE_NAME, raw=rule)

    def collect_metrics(
        self, resource: Resource, collector, time_range: tuple[datetime, datetime]
    ) -> ResourceMetrics:
        return ResourceMetrics(resource_id=resource.id, service_name=self.SERVICE_NAME)

    def analyze(
        self, resource: Resource, config: ResourceConfig,
        metrics: ResourceMetrics, billing_data: dict[str, Any],
    ) -> list[Finding]:
        findings: list[Finding] = []
        rule = config.raw

        direction = rule.get("direction", "")
        if direction != "INGRESS":
            return findings

        source_ranges = rule.get("sourceRanges", [])
        is_open = "0.0.0.0/0" in source_ranges or "::/0" in source_ranges
        if not is_open:
            return findings

        allowed = rule.get("allowed", [])
        exposed_ports: set[int] = set()
        all_ports_open = False

        for allow in allowed:
            ports = allow.get("ports", [])
            if not ports:
                # Protocol only (e.g. tcp with no port spec = all ports)
                all_ports_open = True
            for port_spec in ports:
                if "-" in str(port_spec):
                    lo, hi = port_spec.split("-")
                    exposed_ports.update(range(int(lo), int(hi) + 1))
                else:
                    try:
                        exposed_ports.add(int(port_spec))
                    except ValueError:
                        pass

        critical_exposed = exposed_ports & _CRITICAL_PORTS
        high_risk_exposed = exposed_ports & _HIGH_RISK_PORTS

        if critical_exposed or (all_ports_open and not rule.get("disabled", False)):
            findings.append(Finding(
                severity=Severity.CRITICAL,
                title="Firewall Rule Opens Critical Port(s) to 0.0.0.0/0",
                description=(
                    f"Firewall rule '{resource.name}' allows INGRESS from 0.0.0.0/0 "
                    f"on port(s): {sorted(critical_exposed) or 'ALL'}. "
                    "SSH (22) and RDP (3389) should never be open to the internet."
                ),
                resource_id=resource.id, resource_name=resource.name,
                resource_type="Firewall Rule", service_name=self.SERVICE_NAME,
                evidence={"open_ports": sorted(critical_exposed),
                          "all_ports": all_ports_open,
                          "source_ranges": source_ranges},
            ))
        elif all_ports_open or (exposed_ports and not rule.get("disabled", False)):
            findings.append(Finding(
                severity=Severity.HIGH,
                title="Firewall Rule Open to 0.0.0.0/0",
                description=(
                    f"Firewall rule '{resource.name}' allows INGRESS from 0.0.0.0/0 "
                    f"on port(s): {sorted(exposed_ports)[:10] or 'ALL'}. "
                    "Restrict source ranges to known IP addresses or ranges."
                ),
                resource_id=resource.id, resource_name=resource.name,
                resource_type="Firewall Rule", service_name=self.SERVICE_NAME,
                evidence={"open_ports": sorted(list(exposed_ports))[:20],
                          "all_ports": all_ports_open,
                          "source_ranges": source_ranges},
            ))

        return findings

    def generate_recommendations(
        self, findings: list[Finding], config: ResourceConfig, metrics: ResourceMetrics
    ) -> list[Recommendation]:
        recs: list[Recommendation] = []
        for f in findings:
            severity_priority = Priority.HIGH if f.severity == Severity.CRITICAL else Priority.MEDIUM
            recs.append(Recommendation(
                priority=severity_priority,
                title=f"Restrict firewall rule '{config.resource_id}'",
                description=f.description, resource_id=config.resource_id,
                resource_name=config.resource_id, resource_type="Firewall Rule",
                service_name=self.SERVICE_NAME, estimated_savings_usd=0,
                action_steps=[
                    f"Delete or disable the rule: gcloud compute firewall-rules delete {config.resource_id}",
                    "Re-create with restricted source ranges: --source-ranges=<your-ip>/32",
                    "For SSH/RDP: use IAP (Cloud Identity-Aware Proxy) instead of exposing ports.",
                    "Enable OS Login for Compute Engine instances instead of key-based SSH.",
                ],
                finding_refs=[f.finding_id],
            ))
        return recs


def _data(asset) -> dict:
    if hasattr(asset, "resource") and asset.resource:
        return dict(asset.resource.data) if asset.resource.data else {}
    return {}
