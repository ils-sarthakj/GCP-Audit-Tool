"""
GKE (Google Kubernetes Engine) Cluster + Node Pool analyzer.

Checks cluster and node pool configuration, resource utilization,
security posture, and identifies over-provisioned or misconfigured clusters.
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

# Approximate e2-standard-4 node cost/month in us-central1 as baseline
_NODE_MONTHLY_COST = 97.83


class GKEAnalyzer(BaseAnalyzer):
    ASSET_TYPES = ["container.googleapis.com/Cluster"]
    SERVICE_NAME = "GKE"

    def __init__(self, credentials, project_id: str) -> None:
        super().__init__(credentials, project_id)
        self._container = build("container", "v1", credentials=credentials)

    def discover(self, assets: dict[str, list]) -> list[Resource]:
        resources = []
        for asset in assets.get("container.googleapis.com/Cluster", []):
            data = _data(asset)
            name = data.get("name", "")
            location = extract_location(asset.name)
            resources.append(Resource(
                id=name, name=name,
                asset_type="container.googleapis.com/Cluster",
                service_name=self.SERVICE_NAME,
                labels=dict(data.get("resourceLabels", {})),
                region=location, project_id=self.project_id,
                raw_asset=asset,
                console_url=console_url(
                    self.project_id,
                    f"/kubernetes/clusters/details/{location}/{name}",
                ),
            ))
        return resources

    def collect_config(self, resource: Resource) -> ResourceConfig:
        try:
            cluster = (
                self._container.projects()
                .locations()
                .clusters()
                .get(name=f"projects/{self.project_id}/locations/{resource.region}/clusters/{resource.id}")
                .execute()
            )
        except Exception as exc:
            self.logger.warning("Config fetch failed for GKE cluster '%s': %s", resource.id, exc)
            cluster = {}
        return ResourceConfig(resource_id=resource.id, service_name=self.SERVICE_NAME, raw=cluster)

    def collect_metrics(
        self, resource: Resource, collector, time_range: tuple[datetime, datetime]
    ) -> ResourceMetrics:
        start, end = time_range
        rm = ResourceMetrics(resource_id=resource.id, service_name=self.SERVICE_NAME)
        labels = {"cluster_name": resource.id}

        for short, mtype in [
            ("cpu_request_utilization", "kubernetes.io/container/cpu/request_utilization"),
            ("memory_request_utilization", "kubernetes.io/container/memory/request_utilization"),
            ("node_cpu_utilization", "kubernetes.io/node/cpu/allocatable_utilization"),
            ("node_memory_utilization", "kubernetes.io/node/memory/allocatable_utilization"),
        ]:
            try:
                ts = collector.get_timeseries(mtype, labels, start, end)
                if ts:
                    rm.metrics[short] = ts
            except Exception as exc:
                self.logger.debug("Metric '%s' unavailable for GKE %s: %s", short, resource.id, exc)
        return rm

    def analyze(
        self, resource: Resource, config: ResourceConfig,
        metrics: ResourceMetrics, billing_data: dict[str, Any],
    ) -> list[Finding]:
        findings: list[Finding] = []
        cluster = config.raw

        # ── Security checks ──────────────────────────────────────────────────

        # Legacy ABAC
        if cluster.get("legacyAbac", {}).get("enabled", False):
            findings.append(Finding(
                severity=Severity.HIGH, title="GKE Legacy ABAC Enabled",
                description=(
                    f"Cluster '{resource.name}' has Legacy ABAC enabled. "
                    "ABAC bypasses RBAC and can allow unintended access."
                ),
                resource_id=resource.id, resource_name=resource.name,
                resource_type="GKE Cluster", service_name=self.SERVICE_NAME,
                evidence={"legacy_abac_enabled": True},
            ))

        # Master authorized networks
        master_auth = cluster.get("masterAuthorizedNetworksConfig", {})
        if not master_auth.get("enabled", False):
            findings.append(Finding(
                severity=Severity.HIGH, title="GKE Master Authorized Networks Not Configured",
                description=(
                    f"Cluster '{resource.name}' does not restrict access to the Kubernetes "
                    "API server. Enable master authorized networks to limit access."
                ),
                resource_id=resource.id, resource_name=resource.name,
                resource_type="GKE Cluster", service_name=self.SERVICE_NAME,
                evidence={"master_authorized_networks_enabled": False},
            ))

        # Private cluster
        private_cfg = cluster.get("privateClusterConfig", {})
        if not private_cfg.get("enablePrivateNodes", False):
            findings.append(Finding(
                severity=Severity.MEDIUM, title="GKE Cluster Not Private",
                description=(
                    f"Cluster '{resource.name}' uses public nodes. "
                    "Enable private nodes to prevent direct internet exposure."
                ),
                resource_id=resource.id, resource_name=resource.name,
                resource_type="GKE Cluster", service_name=self.SERVICE_NAME,
                evidence={"private_nodes_enabled": False},
            ))

        # Workload Identity
        workload_id = cluster.get("workloadIdentityConfig", {})
        if not workload_id.get("workloadPool"):
            findings.append(Finding(
                severity=Severity.MEDIUM, title="GKE Workload Identity Not Enabled",
                description=(
                    f"Cluster '{resource.name}' does not use Workload Identity. "
                    "Workload Identity is the recommended way to authenticate workloads to GCP."
                ),
                resource_id=resource.id, resource_name=resource.name,
                resource_type="GKE Cluster", service_name=self.SERVICE_NAME,
                evidence={"workload_identity_enabled": False},
            ))

        # Binary Authorization
        binary_auth = cluster.get("binaryAuthorization", {})
        if not binary_auth.get("enabled", False):
            findings.append(Finding(
                severity=Severity.MEDIUM, title="GKE Binary Authorization Disabled",
                description=(
                    f"Cluster '{resource.name}' does not enforce Binary Authorization. "
                    "Enable it to ensure only trusted container images are deployed."
                ),
                resource_id=resource.id, resource_name=resource.name,
                resource_type="GKE Cluster", service_name=self.SERVICE_NAME,
                evidence={"binary_authorization_enabled": False},
            ))

        # ── Utilization checks ───────────────────────────────────────────────

        node_cpu = metrics.get("node_cpu_utilization")
        node_mem = metrics.get("node_memory_utilization")

        if node_cpu and node_mem and not node_cpu.is_empty and not node_mem.is_empty:
            if node_cpu.avg_val < 0.40 and node_mem.avg_val < 0.40:
                node_count = sum(
                    np.get("initialNodeCount", 0)
                    for np in cluster.get("nodePools", [])
                )
                findings.append(Finding(
                    severity=Severity.MEDIUM,
                    title="GKE Cluster Over-Provisioned",
                    description=(
                        f"Cluster '{resource.name}' averages "
                        f"{node_cpu.avg_val*100:.0f}% CPU / {node_mem.avg_val*100:.0f}% memory "
                        "across nodes — both below 40%."
                    ),
                    resource_id=resource.id, resource_name=resource.name,
                    resource_type="GKE Cluster", service_name=self.SERVICE_NAME,
                    evidence={
                        "avg_node_cpu_pct": round(node_cpu.avg_val * 100, 1),
                        "avg_node_mem_pct": round(node_mem.avg_val * 100, 1),
                        "node_count": node_count,
                    },
                ))

        # Autoscaling check
        for pool in cluster.get("nodePools", []):
            autoscaling = pool.get("autoscaling", {})
            if not autoscaling.get("enabled", False):
                findings.append(Finding(
                    severity=Severity.MEDIUM,
                    title=f"Node Pool '{pool.get('name', '')}' Has No Autoscaling",
                    description=(
                        f"Node pool '{pool.get('name', '')}' in cluster '{resource.name}' "
                        "does not have cluster autoscaler enabled."
                    ),
                    resource_id=resource.id, resource_name=resource.name,
                    resource_type="GKE Node Pool", service_name=self.SERVICE_NAME,
                    evidence={"pool_name": pool.get("name"), "autoscaling_enabled": False},
                ))
                break  # report once per cluster

        return findings

    def generate_recommendations(
        self, findings: list[Finding], config: ResourceConfig, metrics: ResourceMetrics
    ) -> list[Recommendation]:
        recs: list[Recommendation] = []
        location = config.raw.get("location", "")

        for f in findings:
            if f.title == "GKE Legacy ABAC Enabled":
                recs.append(Recommendation(
                    priority=Priority.HIGH, title=f"Disable Legacy ABAC on '{config.resource_id}'",
                    description=f.description, resource_id=config.resource_id,
                    resource_name=config.resource_id, resource_type="GKE Cluster",
                    service_name=self.SERVICE_NAME, estimated_savings_usd=0,
                    action_steps=[
                        f"gcloud container clusters update {config.resource_id} "
                        f"--location={location} --no-enable-legacy-authorization",
                    ],
                    finding_refs=[f.finding_id],
                ))
            elif f.title == "GKE Master Authorized Networks Not Configured":
                recs.append(Recommendation(
                    priority=Priority.HIGH,
                    title=f"Enable Master Authorized Networks on '{config.resource_id}'",
                    description=f.description, resource_id=config.resource_id,
                    resource_name=config.resource_id, resource_type="GKE Cluster",
                    service_name=self.SERVICE_NAME, estimated_savings_usd=0,
                    action_steps=[
                        f"gcloud container clusters update {config.resource_id} "
                        f"--location={location} "
                        "--enable-master-authorized-networks "
                        "--master-authorized-networks <your-cidr>",
                    ],
                    finding_refs=[f.finding_id],
                ))
            elif f.title == "GKE Cluster Over-Provisioned":
                node_count = f.evidence.get("node_count", 3)
                suggested = max(1, node_count - 1)
                savings = (node_count - suggested) * _NODE_MONTHLY_COST
                recs.append(Recommendation(
                    priority=Priority.MEDIUM,
                    title=f"Reduce node count in '{config.resource_id}'",
                    description=f.description, resource_id=config.resource_id,
                    resource_name=config.resource_id, resource_type="GKE Cluster",
                    service_name=self.SERVICE_NAME, estimated_savings_usd=savings,
                    action_steps=[
                        "Enable cluster autoscaler to automatically right-size the cluster.",
                        f"gcloud container clusters update {config.resource_id} "
                        f"--location={location} --enable-autoscaling "
                        f"--min-nodes=1 --max-nodes={node_count}",
                        "Monitor cluster resource utilization for 2 weeks post-change.",
                    ],
                    finding_refs=[f.finding_id],
                ))
        return recs


def _data(asset) -> dict:
    if hasattr(asset, "resource") and asset.resource:
        return dict(asset.resource.data) if asset.resource.data else {}
    return {}
