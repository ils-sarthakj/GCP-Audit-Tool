"""
Compute Engine VM analyzer.

Discovers VM instances, collects configuration and monitoring metrics,
then applies rules to identify underutilized or misconfigured instances.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from googleapiclient.discovery import build

from analyzers.base import (
    BaseAnalyzer, Finding, Priority, Recommendation, Resource,
    ResourceConfig, ResourceMetrics, Severity,
)
from utils.gcp_utils import extract_location, zone_to_region, console_url

# ── Machine type monthly cost lookup (us-central1 on-demand, USD/month) ──────
# Refresh periodically or replace with Cloud Billing Catalog API calls.
_MACHINE_COST: dict[str, float] = {
    "e2-micro": 6.11, "e2-small": 12.23, "e2-medium": 24.46,
    "e2-standard-2": 48.91, "e2-standard-4": 97.83, "e2-standard-8": 195.65,
    "e2-standard-16": 391.30, "e2-standard-32": 782.61,
    "e2-highmem-2": 60.68, "e2-highmem-4": 121.37, "e2-highmem-8": 242.74,
    "n2-standard-2": 66.78, "n2-standard-4": 133.57, "n2-standard-8": 267.14,
    "n2-standard-16": 534.27, "n2-standard-32": 1068.54,
    "n2-highmem-2": 83.46, "n2-highmem-4": 166.91, "n2-highmem-8": 333.83,
    "c2-standard-4": 152.73, "c2-standard-8": 305.46, "c2-standard-16": 610.92,
}

_DOWNSIZE_MAP: dict[str, str] = {
    "e2-standard-4": "e2-standard-2", "e2-standard-8": "e2-standard-4",
    "e2-standard-16": "e2-standard-8", "e2-standard-32": "e2-standard-16",
    "n2-standard-4": "n2-standard-2", "n2-standard-8": "n2-standard-4",
    "n2-standard-16": "n2-standard-8", "n2-standard-32": "n2-standard-16",
    "n2-highmem-4": "n2-highmem-2", "n2-highmem-8": "n2-highmem-4",
    "c2-standard-8": "c2-standard-4", "c2-standard-16": "c2-standard-8",
}

_UNDERUTIL_CPU = 0.10   # < 10 % avg CPU → underutilized
_LOWUSE_CPU = 0.20      # < 20 % avg CPU → low-use (CUD candidate)


class ComputeAnalyzer(BaseAnalyzer):
    ASSET_TYPES = ["compute.googleapis.com/Instance"]
    SERVICE_NAME = "Compute Engine"

    def __init__(self, credentials, project_id: str) -> None:
        super().__init__(credentials, project_id)
        self._compute = build("compute", "v1", credentials=credentials)

    # ── Discover ──────────────────────────────────────────────────────────────

    def discover(self, assets: dict[str, list]) -> list[Resource]:
        resources = []
        for asset in assets.get("compute.googleapis.com/Instance", []):
            data = _get_resource_data(asset)
            name = data.get("name", "")
            zone = extract_location(asset.name)
            resources.append(Resource(
                id=name, name=name,
                asset_type="compute.googleapis.com/Instance",
                service_name=self.SERVICE_NAME,
                labels=dict(data.get("labels", {})),
                region=zone, project_id=self.project_id,
                raw_asset=asset,
                console_url=console_url(
                    self.project_id,
                    f"/compute/instancesDetail/zones/{zone}/{name}",
                ),
            ))
        return resources

    # ── Config ────────────────────────────────────────────────────────────────

    def collect_config(self, resource: Resource) -> ResourceConfig:
        try:
            instance = (
                self._compute.instances()
                .get(project=self.project_id, zone=resource.region, instance=resource.id)
                .execute()
            )
        except Exception as exc:
            self.logger.warning("Config fetch failed for VM '%s': %s", resource.id, exc)
            instance = {}
        return ResourceConfig(
            resource_id=resource.id, service_name=self.SERVICE_NAME, raw=instance
        )

    # ── Metrics ───────────────────────────────────────────────────────────────

    def collect_metrics(
        self, resource: Resource, collector, time_range: tuple[datetime, datetime]
    ) -> ResourceMetrics:
        start, end = time_range
        rm = ResourceMetrics(resource_id=resource.id, service_name=self.SERVICE_NAME)
        labels = {"instance_name": resource.id}

        from google.cloud.monitoring_v3 import Aggregation as _Agg

        for short, mtype, aligner, reducer in [
            # CPU: ALIGN_MAX captures the peak within each bucket (GAUGE/DOUBLE metric)
            ("cpu_utilization",   "compute.googleapis.com/instance/cpu/utilization",
             _Agg.Aligner.ALIGN_MAX, _Agg.Reducer.REDUCE_MAX),
            # I/O and networking: rate/sum metrics — keep ALIGN_RATE + REDUCE_SUM
            ("disk_read_bytes",   "compute.googleapis.com/instance/disk/read_bytes_count",
             _Agg.Aligner.ALIGN_RATE, _Agg.Reducer.REDUCE_SUM),
            ("disk_write_bytes",  "compute.googleapis.com/instance/disk/write_bytes_count",
             _Agg.Aligner.ALIGN_RATE, _Agg.Reducer.REDUCE_SUM),
            ("network_in_bytes",  "compute.googleapis.com/instance/network/received_bytes_count",
             _Agg.Aligner.ALIGN_RATE, _Agg.Reducer.REDUCE_SUM),
            ("network_out_bytes", "compute.googleapis.com/instance/network/sent_bytes_count",
             _Agg.Aligner.ALIGN_RATE, _Agg.Reducer.REDUCE_SUM),
        ]:
            try:
                ts = collector.get_timeseries(
                    mtype, labels, start, end,
                    aligner=aligner, reducer=reducer,
                )
                if ts:
                    rm.metrics[short] = ts
            except Exception as exc:
                self.logger.warning("Metric '%s' unavailable for %s: %s", short, resource.id, exc)
        return rm

    # ── Analyze ───────────────────────────────────────────────────────────────

    def analyze(
        self, resource: Resource, config: ResourceConfig,
        metrics: ResourceMetrics, billing_data: dict[str, Any],
    ) -> list[Finding]:
        findings: list[Finding] = []
        machine_type = config.raw.get("machineType", "").rsplit("/", 1)[-1]
        cpu = metrics.get("cpu_utilization")

        if cpu and not cpu.is_empty:
            if cpu.avg_val < _UNDERUTIL_CPU:
                findings.append(Finding(
                    severity=Severity.MEDIUM,
                    title="Underutilized VM",
                    description=(
                        f"VM '{resource.name}' ({machine_type}) averaged "
                        f"{cpu.avg_val*100:.1f}% CPU — below the 10% threshold."
                    ),
                    resource_id=resource.id, resource_name=resource.name,
                    resource_type="Compute Instance", service_name=self.SERVICE_NAME,
                    evidence={"machine_type": machine_type,
                              "avg_cpu_pct": round(cpu.avg_val * 100, 2),
                              "max_cpu_pct": round(cpu.max_val * 100, 2),
                              "p95_cpu_pct": round(cpu.p95_val * 100, 2)},
                ))
            elif cpu.avg_val < _LOWUSE_CPU:
                findings.append(Finding(
                    severity=Severity.LOW,
                    title="Low CPU — CUD Candidate",
                    description=(
                        f"VM '{resource.name}' ({machine_type}) averaged "
                        f"{cpu.avg_val*100:.1f}% CPU. Consider a 1-yr CUD (~30% savings)."
                    ),
                    resource_id=resource.id, resource_name=resource.name,
                    resource_type="Compute Instance", service_name=self.SERVICE_NAME,
                    evidence={"machine_type": machine_type,
                              "avg_cpu_pct": round(cpu.avg_val * 100, 2)},
                ))

        # External IP check
        has_external_ip = any(
            ac.get("natIP")
            for iface in config.raw.get("networkInterfaces", [])
            for ac in iface.get("accessConfigs", [])
        )
        if has_external_ip:
            findings.append(Finding(
                severity=Severity.MEDIUM, title="VM Has External IP",
                description=(
                    f"VM '{resource.name}' has a public IP. "
                    "Use Cloud NAT and private IPs to reduce attack surface."
                ),
                resource_id=resource.id, resource_name=resource.name,
                resource_type="Compute Instance", service_name=self.SERVICE_NAME,
                evidence={"has_external_ip": True},
            ))
        return findings

    # ── Recommendations ───────────────────────────────────────────────────────

    def generate_recommendations(
        self, findings: list[Finding], config: ResourceConfig, metrics: ResourceMetrics
    ) -> list[Recommendation]:
        recs: list[Recommendation] = []
        machine_type = config.raw.get("machineType", "").rsplit("/", 1)[-1]
        zone = config.raw.get("zone", "").rsplit("/", 1)[-1]
        current_cost = _MACHINE_COST.get(machine_type, 0.0)

        for f in findings:
            if f.title == "Underutilized VM":
                target = _DOWNSIZE_MAP.get(machine_type)
                savings = max(0, current_cost - _MACHINE_COST.get(target or "", 0))
                steps = [
                    "Create a snapshot of all instance disks as a rollback point.",
                    f"Stop the instance: gcloud compute instances stop {resource_id_from(config)} --zone={zone}",
                ]
                if target:
                    steps.append(
                        f"Resize to {target}: gcloud compute instances set-machine-type "
                        f"{resource_id_from(config)} --machine-type={target} --zone={zone}"
                    )
                steps.append("Restart and monitor CPU for at least 7 days before finalising.")
                recs.append(Recommendation(
                    priority=Priority.HIGH,
                    title=f"Resize '{config.resource_id}'" + (f" → {target}" if target else ""),
                    description=f.description, resource_id=config.resource_id,
                    resource_name=config.resource_id, resource_type="Compute Instance",
                    service_name=self.SERVICE_NAME, estimated_savings_usd=savings,
                    action_steps=steps, finding_refs=[f.finding_id],
                ))

            elif f.title == "Low CPU — CUD Candidate":
                recs.append(Recommendation(
                    priority=Priority.MEDIUM,
                    title=f"Apply 1-Year CUD to '{config.resource_id}'",
                    description=f.description, resource_id=config.resource_id,
                    resource_name=config.resource_id, resource_type="Compute Instance",
                    service_name=self.SERVICE_NAME,
                    estimated_savings_usd=round(current_cost * 0.30, 2),
                    action_steps=[
                        "Go to Compute Engine → Committed Use Discounts in the Console.",
                        f"Purchase a 1-year CUD for {machine_type} in region "
                        f"{zone_to_region(zone)}.",
                        "CUDs typically save ~30% vs on-demand pricing.",
                    ],
                    finding_refs=[f.finding_id],
                ))
        return recs


def _get_resource_data(asset) -> dict:
    if hasattr(asset, "resource") and asset.resource:
        return dict(asset.resource.data) if asset.resource.data else {}
    return {}


def resource_id_from(config: ResourceConfig) -> str:
    return config.resource_id
