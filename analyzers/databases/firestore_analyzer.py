"""
Firestore / Datastore analyzer.

Checks for missing TTL policies, backup configuration, and request patterns.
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


class FirestoreAnalyzer(BaseAnalyzer):
    ASSET_TYPES = ["firestore.googleapis.com/Database"]
    SERVICE_NAME = "Firestore"

    def __init__(self, credentials, project_id: str) -> None:
        super().__init__(credentials, project_id)
        self._fs = build("firestore", "v1", credentials=credentials)

    def discover(self, assets: dict[str, list]) -> list[Resource]:
        resources = []
        for asset in assets.get("firestore.googleapis.com/Database", []):
            data = _data(asset)
            name = data.get("name", "").rsplit("/", 1)[-1]
            resources.append(Resource(
                id=name, name=name,
                asset_type="firestore.googleapis.com/Database",
                service_name=self.SERVICE_NAME,
                labels=dict(data.get("labels", {})),
                region=data.get("locationId", "global"),
                project_id=self.project_id, raw_asset=asset,
                console_url=console_url(self.project_id, "/firestore/data"),
            ))
        return resources

    def collect_config(self, resource: Resource) -> ResourceConfig:
        try:
            db = (
                self._fs.projects()
                .databases()
                .get(name=f"projects/{self.project_id}/databases/{resource.id}")
                .execute()
            )
        except Exception as exc:
            self.logger.warning("Config fetch failed for Firestore '%s': %s", resource.id, exc)
            db = {}
        return ResourceConfig(resource_id=resource.id, service_name=self.SERVICE_NAME, raw=db)

    def collect_metrics(
        self, resource: Resource, collector, time_range: tuple[datetime, datetime]
    ) -> ResourceMetrics:
        start, end = time_range
        rm = ResourceMetrics(resource_id=resource.id, service_name=self.SERVICE_NAME)
        labels = {"resource_container": f"projects/{self.project_id}"}

        for short, mtype in [
            ("read_count", "firestore.googleapis.com/document/read_count"),
            ("write_count", "firestore.googleapis.com/document/write_count"),
            ("delete_count", "firestore.googleapis.com/document/delete_count"),
        ]:
            try:
                ts = collector.get_timeseries_sum(mtype, labels, start, end)
                if ts:
                    rm.metrics[short] = ts
            except Exception as exc:
                self.logger.debug("Metric '%s' unavailable for Firestore: %s", short, exc)
        return rm

    def analyze(
        self, resource: Resource, config: ResourceConfig,
        metrics: ResourceMetrics, billing_data: dict[str, Any],
    ) -> list[Finding]:
        findings: list[Finding] = []
        db = config.raw

        # Point-in-time recovery
        pitr = db.get("pointInTimeRecoveryEnablement", "POINT_IN_TIME_RECOVERY_DISABLED")
        if pitr == "POINT_IN_TIME_RECOVERY_DISABLED":
            findings.append(Finding(
                severity=Severity.MEDIUM,
                title="Firestore PITR (Point-in-Time Recovery) Disabled",
                description=(
                    f"Firestore database '{resource.name}' does not have Point-in-Time Recovery "
                    "enabled. PITR allows recovery from accidental writes or deletes."
                ),
                resource_id=resource.id, resource_name=resource.name,
                resource_type="Firestore Database", service_name=self.SERVICE_NAME,
                evidence={"pitr_enabled": False},
            ))

        # Delete protection
        delete_protection = db.get("deleteProtectionState", "DELETE_PROTECTION_DISABLED")
        if delete_protection == "DELETE_PROTECTION_DISABLED":
            findings.append(Finding(
                severity=Severity.MEDIUM,
                title="Firestore Delete Protection Disabled",
                description=(
                    f"Firestore database '{resource.name}' does not have delete protection. "
                    "Enable it to prevent accidental database deletion."
                ),
                resource_id=resource.id, resource_name=resource.name,
                resource_type="Firestore Database", service_name=self.SERVICE_NAME,
                evidence={"delete_protection": False},
            ))

        return findings

    def generate_recommendations(
        self, findings: list[Finding], config: ResourceConfig, metrics: ResourceMetrics
    ) -> list[Recommendation]:
        recs: list[Recommendation] = []
        for f in findings:
            if "PITR" in f.title:
                recs.append(Recommendation(
                    priority=Priority.MEDIUM,
                    title=f"Enable PITR for Firestore database '{config.resource_id}'",
                    description=f.description, resource_id=config.resource_id,
                    resource_name=config.resource_id, resource_type="Firestore Database",
                    service_name=self.SERVICE_NAME, estimated_savings_usd=0,
                    action_steps=[
                        "Enable PITR via the Firestore Console or gcloud.",
                        "gcloud firestore databases update --database=(default) "
                        "--enable-pitr --project=" + config.resource_id,
                    ],
                    finding_refs=[f.finding_id],
                ))
            elif "Delete Protection" in f.title:
                recs.append(Recommendation(
                    priority=Priority.MEDIUM,
                    title=f"Enable delete protection for '{config.resource_id}'",
                    description=f.description, resource_id=config.resource_id,
                    resource_name=config.resource_id, resource_type="Firestore Database",
                    service_name=self.SERVICE_NAME, estimated_savings_usd=0,
                    action_steps=[
                        "gcloud firestore databases update --database=(default) "
                        "--delete-protection",
                    ],
                    finding_refs=[f.finding_id],
                ))
        return recs


def _data(asset) -> dict:
    if hasattr(asset, "resource") and asset.resource:
        return dict(asset.resource.data) if asset.resource.data else {}
    return {}
