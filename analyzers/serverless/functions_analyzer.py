"""
Cloud Functions (1st-gen and 2nd-gen) analyzer.

Checks for unused functions, EOL runtimes, memory over-provisioning,
and unauthenticated HTTP triggers.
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

# Runtimes that have passed or are approaching End-of-Life
_EOL_RUNTIMES = {
    "nodejs6", "nodejs8", "nodejs10",
    "python37", "python38",
    "go111", "go113",
    "java11",
    "dotnet3",
    "ruby26", "ruby27",
    "php74",
}

# Memory cost factor: Cloud Functions bills on GB-seconds
# Rough monthly cost for a function running continuously at each memory tier
_MEMORY_COST_PER_GB_SECOND = 0.0000025  # USD


class CloudFunctionsAnalyzer(BaseAnalyzer):
    ASSET_TYPES = [
        "cloudfunctions.googleapis.com/CloudFunction",  # 1st gen
        "cloudfunctions.googleapis.com/Function",       # 2nd gen
    ]
    SERVICE_NAME = "Cloud Functions"
    ALWAYS_RUN = True   # also discovers source-deployed Cloud Run "Functions"

    def __init__(self, credentials, project_id: str) -> None:
        super().__init__(credentials, project_id)
        self._cf  = build("cloudfunctions", "v2", credentials=credentials)
        self._run = build("run", "v2", credentials=credentials)

    # ── Helpers ────────────────────────────────────────────────────────────────

    @staticmethod
    def _is_source_deploy(image: str) -> bool:
        """Cloud Run services deployed from source appear as Function type
        in the console; their image is in the 'cloud-run-source-deploy' registry.
        """
        return "cloud-run-source-deploy" in image

    def _source_deploy_functions(self) -> list[Resource]:
        """Return Cloud Run services that are source-deployed (Function type in console)."""
        resources = []
        try:
            # List all services across all regions using the aggregated endpoint
            resp = self._run.projects().locations().services().list(
                parent=f"projects/{self.project_id}/locations/-"
            ).execute()
            svcs = resp.get("services", [])
            while resp.get("nextPageToken"):
                resp = self._run.projects().locations().services().list(
                    parent=f"projects/{self.project_id}/locations/-",
                    pageToken=resp["nextPageToken"],
                ).execute()
                svcs.extend(resp.get("services", []))
        except Exception as exc:
            self.logger.debug("Cloud Run list for source-deploy check failed: %s", exc)
            return []

        for svc in svcs:
            # Full name: projects/P/locations/R/services/N
            full_name = svc.get("name", "")
            parts = full_name.split("/")
            if len(parts) < 6:
                continue
            name     = parts[5]
            location = parts[3]
            containers = svc.get("template", {}).get("containers", [{}])
            image = containers[0].get("image", "") if containers else ""
            if not self._is_source_deploy(image):
                continue
            resources.append(Resource(
                id=name, name=name,
                asset_type="run.googleapis.com/Service",
                service_name=self.SERVICE_NAME,
                labels=dict(svc.get("labels", {})),
                region=location, project_id=self.project_id,
                console_url=console_url(
                    self.project_id,
                    f"/run/detail/{location}/{name}/metrics",
                ),
            ))
        return resources

    def discover(self, assets: dict[str, list]) -> list[Resource]:
        """Return ACTIVE Cloud Functions from the CF API, plus any source-deployed
        Cloud Run services (shown as 'Function' type in the GCP console).
        """
        resources: list[Resource] = []
        seen: set[str] = set()

        # Part 1: ACTIVE functions from the Cloud Functions v2 API
        try:
            resp = self._cf.projects().locations().functions().list(
                parent=f"projects/{self.project_id}/locations/-"
            ).execute()
            api_fns = resp.get("functions", [])
            while resp.get("nextPageToken"):
                resp = self._cf.projects().locations().functions().list(
                    parent=f"projects/{self.project_id}/locations/-",
                    pageToken=resp["nextPageToken"],
                ).execute()
                api_fns.extend(resp.get("functions", []))
        except Exception as exc:
            self.logger.warning("Cloud Functions API list failed: %s", exc)
            api_fns = []

        for fn in api_fns:
            if fn.get("state", "") != "ACTIVE":   # only genuinely active functions
                continue
            full_name = fn.get("name", "")
            name = full_name.rsplit("/", 1)[-1]
            if not name or name in seen:
                continue
            seen.add(name)
            parts = full_name.split("/")
            location = parts[3] if len(parts) >= 4 else "unknown"
            atype = (
                "cloudfunctions.googleapis.com/CloudFunction"
                if fn.get("environment") == "GEN_1"
                else "cloudfunctions.googleapis.com/Function"
            )
            resources.append(Resource(
                id=name, name=name, asset_type=atype,
                service_name=self.SERVICE_NAME,
                labels=dict(fn.get("labels", {})),
                region=location, project_id=self.project_id,
                console_url=console_url(
                    self.project_id, f"/functions/details/{location}/{name}"),
            ))

        # Part 2: Source-deployed Cloud Run services (Function type in console)
        for r in self._source_deploy_functions():
            if r.name not in seen:
                seen.add(r.name)
                resources.append(r)

        return resources

    def collect_config(self, resource: Resource) -> ResourceConfig:
        try:
            fn = (
                self._cf.projects()
                .locations()
                .functions()
                .get(
                    name=f"projects/{self.project_id}/locations/{resource.region}/functions/{resource.id}"
                )
                .execute()
            )
        except Exception as exc:
            self.logger.warning("Config fetch failed for function '%s': %s", resource.id, exc)
            fn = {}
        return ResourceConfig(resource_id=resource.id, service_name=self.SERVICE_NAME, raw=fn)

    def collect_metrics(
        self, resource: Resource, collector, time_range: tuple[datetime, datetime]
    ) -> ResourceMetrics:
        start, end = time_range
        rm = ResourceMetrics(resource_id=resource.id, service_name=self.SERVICE_NAME)
        labels = {"function_name": resource.id, "region": resource.region}

        for short, mtype, use_sum in [
            ("execution_count", "cloudfunctions.googleapis.com/function/execution_count", True),
            ("execution_times", "cloudfunctions.googleapis.com/function/execution_times", False),
            ("user_memory_bytes", "cloudfunctions.googleapis.com/function/user_memory_bytes", False),
        ]:
            try:
                ts = (
                    collector.get_timeseries_sum(mtype, labels, start, end)
                    if use_sum
                    else collector.get_timeseries(mtype, labels, start, end)
                )
                if ts:
                    rm.metrics[short] = ts
            except Exception as exc:
                self.logger.debug("Metric '%s' unavailable for fn %s: %s", short, resource.id, exc)
        return rm

    def analyze(
        self, resource: Resource, config: ResourceConfig,
        metrics: ResourceMetrics, billing_data: dict[str, Any],
    ) -> list[Finding]:
        findings: list[Finding] = []
        fn = config.raw

        # ── Runtime check ────────────────────────────────────────────────────
        build_cfg = fn.get("buildConfig", {})
        runtime = build_cfg.get("runtime", fn.get("runtime", ""))
        if runtime in _EOL_RUNTIMES:
            findings.append(Finding(
                severity=Severity.MEDIUM, title="Cloud Function Uses EOL Runtime",
                description=(
                    f"Function '{resource.name}' uses runtime '{runtime}' "
                    "which has reached End-of-Life. Upgrade to a supported runtime."
                ),
                resource_id=resource.id, resource_name=resource.name,
                resource_type="Cloud Function", service_name=self.SERVICE_NAME,
                evidence={"runtime": runtime},
            ))

        # ── Unauthenticated HTTP trigger ─────────────────────────────────────
        service_cfg = fn.get("serviceConfig", {})
        ingress = service_cfg.get("ingressSettings", "")
        all_traffic = service_cfg.get("allTrafficOnLatestRevision", False)
        # IAM-based check: allUsers present
        for binding in fn.get("iamBindings", []):
            if "allUsers" in binding.get("members", []):
                findings.append(Finding(
                    severity=Severity.HIGH,
                    title="Cloud Function Allows Unauthenticated HTTP Access",
                    description=(
                        f"Function '{resource.name}' IAM policy grants 'allUsers' invocation. "
                        "Restrict to specific service accounts or authenticated callers."
                    ),
                    resource_id=resource.id, resource_name=resource.name,
                    resource_type="Cloud Function", service_name=self.SERVICE_NAME,
                    evidence={"allow_unauthenticated": True},
                ))
                break

        # ── Unused function ───────────────────────────────────────────────────
        exec_ts = metrics.get("execution_count")
        if exec_ts and exec_ts.total == 0:
            findings.append(Finding(
                severity=Severity.MEDIUM, title="Unused Cloud Function",
                description=(
                    f"Function '{resource.name}' had zero executions over "
                    "the analysis window. Consider deleting it."
                ),
                resource_id=resource.id, resource_name=resource.name,
                resource_type="Cloud Function", service_name=self.SERVICE_NAME,
                evidence={"total_executions": 0},
            ))

        # ── Memory over-provision ─────────────────────────────────────────────
        configured_mb = int(service_cfg.get("availableMemory", "256M").replace("M", "").replace("i", "").replace("G", "000"))
        mem_ts = metrics.get("user_memory_bytes")
        if mem_ts and not mem_ts.is_empty:
            peak_mb = mem_ts.max_val / (1024 * 1024)
            if peak_mb < configured_mb * 0.40:
                findings.append(Finding(
                    severity=Severity.LOW,
                    title="Cloud Function Memory Over-Provisioned",
                    description=(
                        f"Function '{resource.name}' is configured with {configured_mb} MB "
                        f"but peak usage was only {peak_mb:.0f} MB ({peak_mb/configured_mb*100:.0f}%)."
                    ),
                    resource_id=resource.id, resource_name=resource.name,
                    resource_type="Cloud Function", service_name=self.SERVICE_NAME,
                    evidence={"configured_mb": configured_mb, "peak_usage_mb": round(peak_mb, 1)},
                ))

        return findings

    def generate_recommendations(
        self, findings: list[Finding], config: ResourceConfig, metrics: ResourceMetrics
    ) -> list[Recommendation]:
        recs: list[Recommendation] = []
        # URI format: https://REGION-PROJECT.cloudfunctions.net/NAME  (gen1)
        # or:          https://NAME-HASH-REGION.a.run.app              (gen2 via serviceConfig)
        # Safely extract region: prefer 'location' field, fall back to URI parsing.
        _uri = (config.raw.get("serviceConfig", {}) or {}).get("uri", "") if config.raw else ""
        _uri_parts = _uri.split("/")
        region = config.raw.get("buildConfig", {}).get("location", "") or \
                 (_uri_parts[4] if len(_uri_parts) > 4 else "us-central1") if config.raw else "us-central1"

        for f in findings:
            if f.title == "Unused Cloud Function":
                recs.append(Recommendation(
                    priority=Priority.MEDIUM,
                    title=f"Delete unused function '{config.resource_id}'",
                    description=f.description, resource_id=config.resource_id,
                    resource_name=config.resource_id, resource_type="Cloud Function",
                    service_name=self.SERVICE_NAME, estimated_savings_usd=0,
                    action_steps=[
                        f"gcloud functions delete {config.resource_id} --region={region}",
                        "Verify no scheduled jobs or event triggers reference this function.",
                    ],
                    finding_refs=[f.finding_id],
                ))
            elif f.title == "Cloud Function Uses EOL Runtime":
                runtime = f.evidence.get("runtime", "")
                recs.append(Recommendation(
                    priority=Priority.MEDIUM,
                    title=f"Upgrade runtime for '{config.resource_id}'",
                    description=f.description, resource_id=config.resource_id,
                    resource_name=config.resource_id, resource_type="Cloud Function",
                    service_name=self.SERVICE_NAME, estimated_savings_usd=0,
                    action_steps=[
                        f"Update the runtime in your function's source (e.g. python311, nodejs20).",
                        f"gcloud functions deploy {config.resource_id} --runtime=python311 --region={region}",
                        "Test the function after upgrading.",
                    ],
                    finding_refs=[f.finding_id],
                ))
            elif f.title == "Cloud Function Memory Over-Provisioned":
                peak_mb = f.evidence.get("peak_usage_mb", 128)
                suggested_mb = 256 if peak_mb > 128 else 128
                recs.append(Recommendation(
                    priority=Priority.LOW,
                    title=f"Reduce memory for '{config.resource_id}' to {suggested_mb}MB",
                    description=f.description, resource_id=config.resource_id,
                    resource_name=config.resource_id, resource_type="Cloud Function",
                    service_name=self.SERVICE_NAME, estimated_savings_usd=0,
                    action_steps=[
                        f"gcloud functions deploy {config.resource_id} "
                        f"--memory={suggested_mb}MB --region={region}",
                        "Monitor function execution for OOM errors after reducing memory.",
                    ],
                    finding_refs=[f.finding_id],
                ))
        return recs


def _data(asset) -> dict:
    if hasattr(asset, "resource") and asset.resource:
        return dict(asset.resource.data) if asset.resource.data else {}
    return {}
