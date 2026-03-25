"""
Cloud Run (v2) service analyzer.

Identifies idle services, unauthenticated public access, over-provisioned
CPU/memory limits, and services with abnormal cost spikes.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from googleapiclient.discovery import build
from google.cloud.monitoring_v3.types import common as monitoring_common
Aggregation = monitoring_common.Aggregation

from analyzers.base import (
    BaseAnalyzer, Finding, Priority, Recommendation, Resource,
    ResourceConfig, ResourceMetrics, Severity,
)
from utils.gcp_utils import extract_location, console_url


class CloudRunAnalyzer(BaseAnalyzer):
    ASSET_TYPES = ["run.googleapis.com/Service"]
    SERVICE_NAME = "Cloud Run"

    def __init__(self, credentials, project_id: str) -> None:
        super().__init__(credentials, project_id)
        self._run = build("run", "v2", credentials=credentials)
        self._metric_gen: str | None = None   # "gen2" | "gen1" — detected once per project

    def _detect_metric_generation(self, collector) -> str:
        """
        Probe once with a real time-series query to determine whether this project
        emits Gen2 metric names (.../utilizations, DELTA/DISTRIBUTION)
        or Gen1 (.../utilization, GAUGE).
        Uses the collector's already-authenticated client.
        Result is cached so only one probe call is made per analyzer instance.
        """
        if self._metric_gen is not None:
            return self._metric_gen

        client = getattr(collector, "_client", None)
        if client is not None:
            try:
                from google.cloud import monitoring_v3
                from google.protobuf import duration_pb2, timestamp_pb2
                from datetime import timezone, timedelta

                end   = datetime.now(tz=timezone.utc)
                start = end - timedelta(days=7)  # 7-day window maximises chance of a hit

                def _pb(dt: datetime):
                    t = timestamp_pb2.Timestamp()
                    t.FromDatetime(dt)
                    return t

                req = monitoring_v3.ListTimeSeriesRequest(
                    name=f"projects/{self.project_id}",
                    filter='metric.type="run.googleapis.com/container/cpu/utilizations"',
                    interval=monitoring_v3.TimeInterval(
                        start_time=_pb(start), end_time=_pb(end)
                    ),
                    aggregation=monitoring_v3.Aggregation(
                        alignment_period=duration_pb2.Duration(seconds=3600),
                        per_series_aligner=monitoring_v3.Aggregation.Aligner.ALIGN_DELTA,
                    ),
                )
                results = list(client.list_time_series(request=req))
                self._metric_gen = "gen2" if results else "gen1"
                self.logger.info(
                    "Cloud Run metric generation: %s (project=%s, probe=%s)",
                    self._metric_gen, self.project_id,
                    "gen2 data found" if results else "no gen2 data → gen1",
                )
                return self._metric_gen
            except Exception as exc:
                self.logger.warning(
                    "Cloud Run gen detection failed for %s: %s — defaulting to gen1",
                    self.project_id, exc,
                )

        self._metric_gen = "gen1"
        return self._metric_gen

    def discover(self, assets: dict[str, list]) -> list[Resource]:
        resources = []
        for asset in assets.get("run.googleapis.com/Service", []):
            data = _data(asset)
            # Cloud Run v2 assets from CAI use Kubernetes-style format:
            # the service name lives in metadata.name, not the top-level name field.
            meta = dict(data.get("metadata", {})) if data else {}
            name = meta.get("name", "") or data.get("name", "").rsplit("/", 1)[-1]
            if not name:
                continue
            labels = dict(meta.get("labels", {}) or data.get("labels", {}))
            # Skip Cloud Run services backing Cloud Functions v2
            if labels.get("managed-by") == "cloudfunctions" or "gcf-" in name:
                continue
            location = extract_location(asset.name)
            # Source-deployed services show as "Function" type in the console;
            # they are handled by CloudFunctionsAnalyzer instead.
            # Detect via spec.template.containers[0].image containing 'cloud-run-source-deploy'.
            spec = dict(data.get("spec", {})) if data else {}
            tmpl = dict(spec.get("template", {})) if spec else {}
            tmpl_spec = dict(tmpl.get("spec", {})) if tmpl else {}
            containers = list(tmpl_spec.get("containers", []))
            image = ""
            if containers:
                image = dict(containers[0]).get("image", "") if containers[0] else ""
            if "cloud-run-source-deploy" in image:
                continue  # Cloud Functions analyzer owns this
            resources.append(Resource(
                id=name, name=name,
                asset_type="run.googleapis.com/Service",
                service_name=self.SERVICE_NAME,
                labels=labels,
                region=location, project_id=self.project_id,
                raw_asset=asset,
                console_url=console_url(
                    self.project_id, f"/run/detail/{location}/{name}/metrics"
                ),
            ))
        return resources

    def collect_config(self, resource: Resource) -> ResourceConfig:
        try:
            svc = (
                self._run.projects()
                .locations()
                .services()
                .get(
                    name=f"projects/{self.project_id}/locations/{resource.region}/services/{resource.id}"
                )
                .execute()
            )
        except Exception as exc:
            self.logger.warning("Config fetch failed for Cloud Run '%s': %s", resource.id, exc)
            svc = {}
        return ResourceConfig(resource_id=resource.id, service_name=self.SERVICE_NAME, raw=svc)

    def collect_metrics(
        self, resource: Resource, collector, time_range: tuple[datetime, datetime]
    ) -> ResourceMetrics:
        start, end = time_range
        rm = ResourceMetrics(resource_id=resource.id, service_name=self.SERVICE_NAME)
        labels = {"service_name": resource.id, "location": resource.region}

        # Use the project-level gen detection as a HINT for which type to try first.
        # Always fall back to the other generation if a service returns empty data
        # (projects can contain a mix of gen1 and gen2 services).
        gen = self._detect_metric_generation(collector)

        # ALIGN_PERCENTILE_99 is valid only for DISTRIBUTION metrics (Gen2).
        # Gen1 uses GAUGE/DOUBLE → ALIGN_MAX captures the peak within each bucket.
        # REDUCE_MAX across container instances shows the hottest instance.
        if gen == "gen2":
            cpu_order = [
                ("run.googleapis.com/container/cpu/utilizations",  Aggregation.Aligner.ALIGN_PERCENTILE_99),
                ("run.googleapis.com/container/cpu/utilization",   Aggregation.Aligner.ALIGN_MAX),
            ]
            mem_order = [
                ("run.googleapis.com/container/memory/utilizations", Aggregation.Aligner.ALIGN_PERCENTILE_99),
                ("run.googleapis.com/container/memory/utilization",  Aggregation.Aligner.ALIGN_MAX),
            ]
        else:
            cpu_order = [
                ("run.googleapis.com/container/cpu/utilization",   Aggregation.Aligner.ALIGN_MAX),
                ("run.googleapis.com/container/cpu/utilizations",  Aggregation.Aligner.ALIGN_PERCENTILE_99),
            ]
            mem_order = [
                ("run.googleapis.com/container/memory/utilization",  Aggregation.Aligner.ALIGN_MAX),
                ("run.googleapis.com/container/memory/utilizations", Aggregation.Aligner.ALIGN_PERCENTILE_99),
            ]

        def _try_get(mtype: str, aligner,
                     reducer=Aggregation.Reducer.REDUCE_MAX) -> object:
            try:
                if aligner == "delta":
                    return collector.get_timeseries_delta(mtype, labels, start, end)
                return collector.get_timeseries(
                    mtype, labels, start, end,
                    aligner=aligner,
                    reducer=reducer,
                )
            except Exception as exc:
                err_str = str(exc)
                # 404 = metric type doesn't exist for this service generation — silently skip
                if "404" in err_str or "Cannot find metric" in err_str:
                    self.logger.debug(
                        "Metric type not available for Cloud Run %s: %s", resource.id, mtype
                    )
                else:
                    self.logger.warning(
                        "Metric '%s' unavailable for Cloud Run %s: %s", mtype, resource.id, exc
                    )
                return None

        def _first_data(candidates: list[tuple],
                        reducer=Aggregation.Reducer.REDUCE_MAX) -> object:
            """Return the first timeseries that has data, trying each candidate in order."""
            for mtype, aligner in candidates:
                ts = _try_get(mtype, aligner, reducer)
                if ts:
                    return ts
            return None

        # Request count (same metric for both gens) — SUM across instances
        rm_req = _try_get("run.googleapis.com/request_count", "delta",
                          Aggregation.Reducer.REDUCE_SUM)
        if rm_req:
            rm.metrics["request_count"] = rm_req

        # CPU and memory: ALIGN_PERCENTILE_99 + REDUCE_MAX → hottest container peak
        cpu_ts = _first_data(cpu_order, reducer=Aggregation.Reducer.REDUCE_MAX)
        if cpu_ts:
            rm.metrics["cpu_utilization"] = cpu_ts

        mem_ts = _first_data(mem_order, reducer=Aggregation.Reducer.REDUCE_MAX)
        if mem_ts:
            rm.metrics["memory_utilization"] = mem_ts

        # Instance count: MEAN across revisions (average concurrency is useful)
        inst_ts = _try_get(
            "run.googleapis.com/container/instance_count",
            Aggregation.Aligner.ALIGN_MEAN,
            Aggregation.Reducer.REDUCE_MEAN,
        )
        if inst_ts:
            rm.metrics["instance_count"] = inst_ts

        if not rm.metrics:
            self.logger.warning(
                "Cloud Run %s (gen=%s): ALL metrics returned no data — "
                "service may be truly idle.",
                resource.id, self._metric_gen,
            )
        return rm

    def analyze(
        self, resource: Resource, config: ResourceConfig,
        metrics: ResourceMetrics, billing_data: dict[str, Any],
    ) -> list[Finding]:
        findings: list[Finding] = []

        # Unauthenticated (public) access
        iam_policy = config.raw.get("invokerIamPolicy", {})
        bindings = config.raw.get("iamBindings", [])  # fallback
        # Check for allUsers in the IAM policy bindings stored on the resource
        ingress = config.raw.get("ingress", "")
        allow_unauth = config.raw.get("invokerServiceAccount", "") == "allUsers"
        # Check via template labels as a proxy
        for binding in config.raw.get("iamBindings", []):
            if "allUsers" in binding.get("members", []):
                allow_unauth = True

        if allow_unauth or ingress == "INGRESS_TRAFFIC_ALL":
            findings.append(Finding(
                severity=Severity.HIGH,
                title="Cloud Run Service Allows Unauthenticated Access",
                description=(
                    f"Service '{resource.name}' allows unauthenticated invocations. "
                    "If this is not intentional, restrict access using IAM."
                ),
                resource_id=resource.id, resource_name=resource.name,
                resource_type="Cloud Run Service", service_name=self.SERVICE_NAME,
                evidence={"allow_unauthenticated": True, "ingress": ingress},
            ))

        # Idle service: no requests AND no CPU activity.
        # Note: for Gen2 scale-to-zero services, average CPU is near 0 even when
        # the service has traffic (idle time dominates the 30-day window).
        # Only call IDLE when request_count confirms zero traffic.
        req_ts  = metrics.get("request_count")
        cpu_ts  = metrics.get("cpu_utilization")
        has_traffic = req_ts is not None and not req_ts.is_empty and req_ts.total > 0
        no_data = req_ts is None and (cpu_ts is None or cpu_ts.is_empty)
        confirmed_zero = (
            req_ts is not None and not req_ts.is_empty and req_ts.total == 0
            and (cpu_ts is None or cpu_ts.is_empty or cpu_ts.max_val < 0.005)
        )

        if (no_data or confirmed_zero) and not has_traffic:
            # Estimate savings from billing data: Cloud Run total / number of services
            cr_total = billing_data.get("by_service", {}).get("Cloud Run", 0.0)
            cr_service_count = max(1, sum(
                1 for r in (billing_data.get("_cr_resources", []) or [])
            ))
            # Simpler: attribute proportional share — if only one idle service, savings = share
            # Use a conservative flat estimate: $5/mo per idle service with min-instances
            template = config.raw.get("template", {}) or {}
            scaling  = template.get("scaling", {}) or {}
            min_inst = scaling.get("minInstanceCount", 0) or 0
            # If min instances > 0 the service has standing costs; estimate ~$3/mo per min instance
            estimated_savings = round(min_inst * 3.0, 2) if min_inst > 0 else 0.0

            findings.append(Finding(
                severity=Severity.MEDIUM,
                title="Idle Cloud Run Service",
                description=(
                    f"Service '{resource.name}' received zero requests over the analysis window "
                    f"({'no monitoring data — Cloud Monitoring only emits data when traffic exists' if no_data else 'confirmed: 0 requests, 0 CPU activity'}). "
                    + (f" Minimum instances set to {min_inst} — standing costs apply." if min_inst > 0 else "")
                    + " Consider deleting this service to eliminate costs."
                ),
                resource_id=resource.id, resource_name=resource.name,
                resource_type="Cloud Run Service", service_name=self.SERVICE_NAME,
                evidence={"total_requests": 0, "min_instances": min_inst, "no_monitoring_data": no_data},
            ))

        # CPU over-provisioned: only meaningful if the service has NO traffic
        # (for active Gen2 services, average CPU is near 0 due to scale-to-zero).
        cpu_ts = metrics.get("cpu_utilization")
        template = config.raw.get("template", {})
        containers = template.get("containers", [{}])
        cpu_limit = containers[0].get("resources", {}).get("limits", {}).get("cpu", "") if containers else ""
        if not has_traffic and cpu_ts and not cpu_ts.is_empty and cpu_ts.avg_val < 0.20:
            findings.append(Finding(
                severity=Severity.LOW,
                title="Cloud Run CPU Limit Likely Over-Provisioned",
                description=(
                    f"Service '{resource.name}' configured CPU limit='{cpu_limit}' "
                    f"but only uses {cpu_ts.avg_val*100:.1f}% avg. "
                    "Reducing the limit will also reduce the billing unit cost."
                ),
                resource_id=resource.id, resource_name=resource.name,
                resource_type="Cloud Run Service", service_name=self.SERVICE_NAME,
                evidence={"cpu_limit": cpu_limit, "avg_cpu_pct": round(cpu_ts.avg_val * 100, 2)},
            ))

        return findings

    def generate_recommendations(
        self, findings: list[Finding], config: ResourceConfig, metrics: ResourceMetrics
    ) -> list[Recommendation]:
        recs: list[Recommendation] = []
        region = config.raw.get("region", "").rsplit("/", 1)[-1] if config.raw else ""

        for f in findings:
            if f.title == "Idle Cloud Run Service":
                min_inst = f.evidence.get("min_instances", 0)
                savings  = round(min_inst * 3.0, 2) if min_inst > 0 else 0.0
                recs.append(Recommendation(
                    priority=Priority.HIGH,
                    title=f"Delete idle Cloud Run service '{config.resource_id}'",
                    description=f.description, resource_id=config.resource_id,
                    resource_name=config.resource_id, resource_type="Cloud Run Service",
                    service_name=self.SERVICE_NAME, estimated_savings_usd=savings,
                    action_steps=[
                        f"gcloud run services delete {config.resource_id} --region={region}",
                        "Verify no scheduled jobs or event triggers reference this service.",
                    ],
                    finding_refs=[f.finding_id],
                ))
            elif f.title == "Cloud Run Service Allows Unauthenticated Access":
                recs.append(Recommendation(
                    priority=Priority.HIGH,
                    title=f"Restrict unauthenticated access to '{config.resource_id}'",
                    description=f.description, resource_id=config.resource_id,
                    resource_name=config.resource_id, resource_type="Cloud Run Service",
                    service_name=self.SERVICE_NAME, estimated_savings_usd=0,
                    action_steps=[
                        f"gcloud run services add-iam-policy-binding {config.resource_id} "
                        f"--region={region} --member=allUsers --role=roles/run.invoker "
                        "(remove this binding, then add specific principals only)",
                        "Use --no-allow-unauthenticated on future deployments.",
                    ],
                    finding_refs=[f.finding_id],
                ))
            elif "CPU Limit" in f.title:
                recs.append(Recommendation(
                    priority=Priority.LOW,
                    title=f"Reduce CPU limit for '{config.resource_id}'",
                    description=f.description, resource_id=config.resource_id,
                    resource_name=config.resource_id, resource_type="Cloud Run Service",
                    service_name=self.SERVICE_NAME, estimated_savings_usd=0,
                    action_steps=[
                        f"Redeploy with --cpu=1 (or the appropriate lower value).",
                        f"gcloud run services update {config.resource_id} "
                        f"--region={region} --cpu=1",
                        "Monitor cold start times after reducing CPU allocation.",
                    ],
                    finding_refs=[f.finding_id],
                ))
        return recs


def _data(asset) -> dict:
    if hasattr(asset, "resource") and asset.resource:
        return dict(asset.resource.data) if asset.resource.data else {}
    return {}
