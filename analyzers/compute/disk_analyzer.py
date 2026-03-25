"""
Persistent Disk analyzer.

Identifies idle disks (zero read/write ops), unattached disks, and
disks that could be replaced with a cheaper storage type.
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

# Approximate monthly cost per GB by disk type (us-central1, USD)
_DISK_COST_PER_GB: dict[str, float] = {
    "pd-ssd": 0.17,
    "pd-balanced": 0.10,
    "pd-standard": 0.04,
    "pd-extreme": 0.125,
    "hyperdisk-balanced": 0.12,
    "hyperdisk-throughput": 0.06,
}


class DiskAnalyzer(BaseAnalyzer):
    ASSET_TYPES = ["compute.googleapis.com/Disk"]
    SERVICE_NAME = "Persistent Disks"

    def __init__(self, credentials, project_id: str) -> None:
        super().__init__(credentials, project_id)
        self._compute = build("compute", "v1", credentials=credentials)

    def discover(self, assets: dict[str, list]) -> list[Resource]:
        resources = []
        for asset in assets.get("compute.googleapis.com/Disk", []):
            data = _data(asset)
            name = data.get("name", "")
            zone = extract_location(asset.name)
            resources.append(Resource(
                id=name, name=name,
                asset_type="compute.googleapis.com/Disk",
                service_name=self.SERVICE_NAME,
                labels=dict(data.get("labels", {})),
                region=zone, project_id=self.project_id,
                raw_asset=asset,
                console_url=console_url(
                    self.project_id, f"/compute/disks/details/{zone}/{name}"
                ),
            ))
        return resources

    def collect_config(self, resource: Resource) -> ResourceConfig:
        try:
            disk = (
                self._compute.disks()
                .get(project=self.project_id, zone=resource.region, disk=resource.id)
                .execute()
            )
        except Exception as exc:
            self.logger.warning("Config fetch failed for disk '%s': %s", resource.id, exc)
            disk = {}
        return ResourceConfig(resource_id=resource.id, service_name=self.SERVICE_NAME, raw=disk)

    def collect_metrics(
        self, resource: Resource, collector, time_range: tuple[datetime, datetime]
    ) -> ResourceMetrics:
        start, end = time_range
        rm = ResourceMetrics(resource_id=resource.id, service_name=self.SERVICE_NAME)
        labels = {"device_name": resource.id}
        for short, mtype in [
            ("read_ops", "compute.googleapis.com/instance/disk/read_ops_count"),
            ("write_ops", "compute.googleapis.com/instance/disk/write_ops_count"),
            ("read_bytes", "compute.googleapis.com/instance/disk/read_bytes_count"),
            ("write_bytes", "compute.googleapis.com/instance/disk/write_bytes_count"),
        ]:
            try:
                ts = collector.get_timeseries_sum(mtype, labels, start, end)
                if ts:
                    rm.metrics[short] = ts
            except Exception as exc:
                self.logger.debug("Metric '%s' unavailable for disk %s: %s", short, resource.id, exc)
        return rm

    def analyze(
        self, resource: Resource, config: ResourceConfig,
        metrics: ResourceMetrics, billing_data: dict[str, Any],
    ) -> list[Finding]:
        findings: list[Finding] = []
        disk_type = config.raw.get("type", "").rsplit("/", 1)[-1]
        size_gb = int(config.raw.get("sizeGb", 0))
        users = config.raw.get("users", [])  # attached VM selfLinks

        # Unattached disk
        if not users:
            findings.append(Finding(
                severity=Severity.MEDIUM,
                title="Unattached Disk",
                description=(
                    f"Disk '{resource.name}' ({disk_type}, {size_gb} GB) is not "
                    "attached to any VM. Unattached disks still incur storage costs."
                ),
                resource_id=resource.id, resource_name=resource.name,
                resource_type="Persistent Disk", service_name=self.SERVICE_NAME,
                evidence={"disk_type": disk_type, "size_gb": size_gb, "attached_to": []},
            ))
            return findings  # no metrics-based checks needed for unattached disks

        # Idle disk (zero ops over the entire window)
        read_ops = metrics.get("read_ops")
        write_ops = metrics.get("write_ops")
        total_ops = (read_ops.total if read_ops else 0) + (write_ops.total if write_ops else 0)
        if total_ops == 0 and (read_ops or write_ops):
            findings.append(Finding(
                severity=Severity.MEDIUM,
                title="Idle Disk — Zero I/O",
                description=(
                    f"Disk '{resource.name}' ({disk_type}, {size_gb} GB) had "
                    "zero read/write operations over the analysis window."
                ),
                resource_id=resource.id, resource_name=resource.name,
                resource_type="Persistent Disk", service_name=self.SERVICE_NAME,
                evidence={"disk_type": disk_type, "size_gb": size_gb,
                          "total_read_ops": 0, "total_write_ops": 0},
            ))

        # SSD with no random I/O — could downgrade to balanced/standard
        if disk_type == "pd-ssd":
            read_bytes = metrics.get("read_bytes")
            write_bytes = metrics.get("write_bytes")
            avg_iops = (
                (read_ops.avg_val if read_ops else 0) +
                (write_ops.avg_val if write_ops else 0)
            )
            if avg_iops < 10:  # very low IOPS for an SSD
                findings.append(Finding(
                    severity=Severity.LOW,
                    title="SSD Disk with Minimal IOPS — Downgrade Candidate",
                    description=(
                        f"Disk '{resource.name}' is pd-ssd but averages <10 IOPS. "
                        "Switching to pd-balanced or pd-standard could reduce cost significantly."
                    ),
                    resource_id=resource.id, resource_name=resource.name,
                    resource_type="Persistent Disk", service_name=self.SERVICE_NAME,
                    evidence={"disk_type": disk_type, "size_gb": size_gb,
                              "avg_iops": round(avg_iops, 2)},
                ))
        return findings

    def generate_recommendations(
        self, findings: list[Finding], config: ResourceConfig, metrics: ResourceMetrics
    ) -> list[Recommendation]:
        recs: list[Recommendation] = []
        disk_type = config.raw.get("type", "").rsplit("/", 1)[-1]
        size_gb = int(config.raw.get("sizeGb", 0))
        monthly_cost = size_gb * _DISK_COST_PER_GB.get(disk_type, 0.04)
        zone = config.raw.get("zone", "").rsplit("/", 1)[-1]

        for f in findings:
            if f.title in ("Unattached Disk", "Idle Disk — Zero I/O"):
                recs.append(Recommendation(
                    priority=Priority.HIGH,
                    title=f"Delete or snapshot idle disk '{config.resource_id}'",
                    description=f.description,
                    resource_id=config.resource_id, resource_name=config.resource_id,
                    resource_type="Persistent Disk", service_name=self.SERVICE_NAME,
                    estimated_savings_usd=monthly_cost,
                    action_steps=[
                        f"Create a snapshot first: gcloud compute disks snapshot {config.resource_id} --zone={zone}",
                        f"Delete the disk: gcloud compute disks delete {config.resource_id} --zone={zone}",
                        "Verify no applications depend on this disk before deletion.",
                    ],
                    finding_refs=[f.finding_id],
                ))
            elif "Downgrade" in f.title:
                ssd_cost = size_gb * _DISK_COST_PER_GB["pd-ssd"]
                balanced_cost = size_gb * _DISK_COST_PER_GB["pd-balanced"]
                savings = ssd_cost - balanced_cost
                recs.append(Recommendation(
                    priority=Priority.LOW,
                    title=f"Downgrade '{config.resource_id}' from pd-ssd to pd-balanced",
                    description=f.description,
                    resource_id=config.resource_id, resource_name=config.resource_id,
                    resource_type="Persistent Disk", service_name=self.SERVICE_NAME,
                    estimated_savings_usd=savings,
                    action_steps=[
                        "Create a snapshot of the disk.",
                        "Create a new pd-balanced disk from the snapshot.",
                        "Stop the VM, detach the old disk, attach the new one, and start the VM.",
                        "Delete the old pd-ssd disk after verifying the new one works.",
                    ],
                    finding_refs=[f.finding_id],
                ))
        return recs


def _data(asset) -> dict:
    if hasattr(asset, "resource") and asset.resource:
        return dict(asset.resource.data) if asset.resource.data else {}
    return {}
