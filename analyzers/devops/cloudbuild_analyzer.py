"""
Cloud Build triggers analyzer. Checks for overly permissive default SA.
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


class CloudBuildAnalyzer(BaseAnalyzer):
    ASSET_TYPES = ["cloudbuild.googleapis.com/Build"]
    SERVICE_NAME = "Cloud Build"
    ALWAYS_RUN = True   # Cloud Build Triggers don't appear in CAI; query API directly

    def __init__(self, credentials, project_id: str) -> None:
        super().__init__(credentials, project_id)
        self._cb = build("cloudbuild", "v1", credentials=credentials)

    def discover(self, assets: dict[str, list]) -> list[Resource]:
        """Query Cloud Build API directly for triggers across all regions."""
        triggers: list[dict] = []

        # Global triggers (legacy/non-regional)
        try:
            resp = self._cb.projects().triggers().list(
                projectId=self.project_id
            ).execute()
            triggers.extend(resp.get("triggers", []))
            # handle pagination for global
            while resp.get("nextPageToken"):
                resp = self._cb.projects().triggers().list(
                    projectId=self.project_id,
                    pageToken=resp["nextPageToken"],
                ).execute()
                triggers.extend(resp.get("triggers", []))
        except Exception as exc:
            self.logger.debug("Cloud Build global triggers error: %s", exc)

        # Regional triggers (v1 locations API)
        _REGIONS = [
            "us-central1", "us-east1", "us-east4", "us-west1", "us-west2",
            "europe-west1", "europe-west2", "europe-west3", "europe-west6",
            "asia-east1", "asia-east2", "asia-northeast1", "asia-south1",
            "asia-southeast1", "asia-southeast2", "australia-southeast1",
            "northamerica-northeast1", "southamerica-east1",
        ]
        seen_ids: set[str] = {t.get("id", "") for t in triggers}
        for region in _REGIONS:
            try:
                resp = self._cb.projects().locations().triggers().list(
                    parent=f"projects/{self.project_id}/locations/{region}"
                ).execute()
                for t in resp.get("triggers", []):
                    if t.get("id", "") not in seen_ids:
                        seen_ids.add(t["id"])
                        t.setdefault("_region", region)
                        triggers.append(t)
                while resp.get("nextPageToken"):
                    resp = self._cb.projects().locations().triggers().list(
                        parent=f"projects/{self.project_id}/locations/{region}",
                        pageToken=resp["nextPageToken"],
                    ).execute()
                    for t in resp.get("triggers", []):
                        if t.get("id", "") not in seen_ids:
                            seen_ids.add(t["id"])
                            t.setdefault("_region", region)
                            triggers.append(t)
            except Exception:
                pass  # region not enabled or no access - skip silently

        resources = []
        for t in triggers:
            tid    = t.get("id", "")
            tname  = t.get("name") or t.get("description") or tid
            region = t.get("_region", "global")
            resources.append(Resource(
                id=tid, name=tname,
                asset_type="cloudbuild.googleapis.com/Build",
                service_name=self.SERVICE_NAME, labels=t.get("substitutions", {}),
                region=region, project_id=self.project_id,
                console_url=console_url(self.project_id, f"/cloud-build/triggers/edit/{tid}"),
            ))
        return resources

    def collect_config(self, resource: Resource) -> ResourceConfig:
        raw: dict[str, Any] = {}
        try:
            triggers_resp = (
                self._cb.projects()
                .triggers()
                .list(projectId=self.project_id)
                .execute()
            )
            raw["triggers"] = triggers_resp.get("triggers", [])
        except Exception as exc:
            self.logger.warning("Cloud Build config fetch failed: %s", exc)
        return ResourceConfig(resource_id=resource.id, service_name=self.SERVICE_NAME, raw=raw)

    def collect_metrics(
        self, resource: Resource, collector, time_range: tuple[datetime, datetime]
    ) -> ResourceMetrics:
        start, end = time_range
        rm = ResourceMetrics(resource_id=resource.id, service_name=self.SERVICE_NAME)
        labels = {"project_id": self.project_id}
        for short, mtype in [
            ("build_count", "cloudbuild.googleapis.com/build/count"),
            ("build_duration", "cloudbuild.googleapis.com/build/execution_time"),
        ]:
            try:
                ts = collector.get_timeseries_sum(mtype, labels, start, end)
                if ts:
                    rm.metrics[short] = ts
            except Exception as exc:
                self.logger.debug("Metric '%s' n/a for Cloud Build: %s", short, exc)
        return rm

    def analyze(
        self, resource: Resource, config: ResourceConfig,
        metrics: ResourceMetrics, billing_data: dict[str, Any],
    ) -> list[Finding]:
        findings: list[Finding] = []
        triggers = config.raw.get("triggers", [])

        # Check for triggers using the default Cloud Build SA (which has editor role)
        for t in triggers:
            sa = t.get("serviceAccount", "")
            if not sa:
                findings.append(Finding(
                    severity=Severity.HIGH,
                    title="Cloud Build Trigger Uses Default SA (Editor Role)",
                    description=(
                        f"Trigger '{t.get('name', resource.id)}' uses the default Cloud Build "
                        "service account, which has roles/editor. "
                        "Use a custom SA with only the required permissions."
                    ),
                    resource_id=resource.id, resource_name=resource.name,
                    resource_type="Cloud Build Trigger", service_name=self.SERVICE_NAME,
                    evidence={"trigger_name": t.get("name", ""), "default_sa": True},
                ))
                break  # report once

        return findings

    def generate_recommendations(
        self, findings: list[Finding], config: ResourceConfig, metrics: ResourceMetrics
    ) -> list[Recommendation]:
        recs: list[Recommendation] = []
        for f in findings:
            if "Default SA" in f.title:
                recs.append(Recommendation(
                    priority=Priority.HIGH,
                    title="Create a dedicated SA for Cloud Build triggers",
                    description=f.description, resource_id=config.resource_id,
                    resource_name=config.resource_id, resource_type="Cloud Build Trigger",
                    service_name=self.SERVICE_NAME, estimated_savings_usd=0,
                    action_steps=[
                        f"Create a custom SA: gcloud iam service-accounts create cloudbuild-sa "
                        f"--project={self.project_id}",
                        "Grant only the roles the build requires (e.g. roles/storage.objectCreator).",
                        "Update each trigger to use the new SA via Cloud Build settings.",
                    ],
                    finding_refs=[f.finding_id],
                ))
        return recs
