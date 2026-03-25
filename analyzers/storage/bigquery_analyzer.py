"""
BigQuery datasets and tables analyzer.

Checks for datasets/tables without expiration, unpartitioned large tables,
and storage cost optimization opportunities.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from google.cloud import bigquery

from analyzers.base import (
    BaseAnalyzer, Finding, Priority, Recommendation, Resource,
    ResourceConfig, ResourceMetrics, Severity,
)
from utils.gcp_utils import console_url


class BigQueryAnalyzer(BaseAnalyzer):
    ASSET_TYPES = ["bigquery.googleapis.com/Dataset"]
    SERVICE_NAME = "BigQuery"

    def __init__(self, credentials, project_id: str) -> None:
        super().__init__(credentials, project_id)
        self._bq = bigquery.Client(credentials=credentials, project=project_id)

    def discover(self, assets: dict[str, list]) -> list[Resource]:
        resources = []
        for asset in assets.get("bigquery.googleapis.com/Dataset", []):
            data = _data(asset)
            dataset_id_full = data.get("datasetReference", {}).get("datasetId", "")
            or_name = data.get("id", "").rsplit(":", 1)[-1]
            dataset_id = dataset_id_full or or_name
            if not dataset_id:
                continue
            resources.append(Resource(
                id=dataset_id, name=dataset_id,
                asset_type="bigquery.googleapis.com/Dataset",
                service_name=self.SERVICE_NAME,
                labels=dict(data.get("labels", {})),
                region=data.get("location", "US").lower(),
                project_id=self.project_id, raw_asset=asset,
                console_url=console_url(
                    self.project_id, f"/bigquery?ws=!1m4!1m3!3m2!1s{self.project_id}!2s{dataset_id}"
                ),
            ))
        return resources

    def collect_config(self, resource: Resource) -> ResourceConfig:
        try:
            dataset = self._bq.get_dataset(f"{self.project_id}.{resource.id}")
            tables = list(self._bq.list_tables(dataset))
            raw = {
                "dataset_id": resource.id,
                "location": dataset.location,
                "default_table_expiration_ms": dataset.default_table_expiration_ms,
                "description": dataset.description or "",
                "table_count": len(tables),
                "tables": [
                    {
                        "table_id": t.table_id,
                        "table_type": t.table_type,
                        "created": str(t.created),
                    }
                    for t in tables[:50]  # cap to 50 tables for performance
                ],
            }
        except Exception as exc:
            self.logger.warning("Config fetch failed for BigQuery dataset '%s': %s", resource.id, exc)
            raw = {}
        return ResourceConfig(resource_id=resource.id, service_name=self.SERVICE_NAME, raw=raw)

    def collect_metrics(
        self, resource: Resource, collector, time_range: tuple[datetime, datetime]
    ) -> ResourceMetrics:
        start, end = time_range
        rm = ResourceMetrics(resource_id=resource.id, service_name=self.SERVICE_NAME)
        labels = {"dataset_id": resource.id}

        for short, mtype in [
            ("stored_bytes", "bigquery.googleapis.com/storage/stored_bytes"),
            ("table_count", "bigquery.googleapis.com/storage/table_count"),
        ]:
            try:
                ts = collector.get_timeseries(mtype, labels, start, end)
                if ts:
                    rm.metrics[short] = ts
            except Exception as exc:
                self.logger.debug("Metric '%s' n/a for BQ dataset %s: %s", short, resource.id, exc)
        return rm

    def analyze(
        self, resource: Resource, config: ResourceConfig,
        metrics: ResourceMetrics, billing_data: dict[str, Any],
    ) -> list[Finding]:
        findings: list[Finding] = []
        raw = config.raw

        # No default table expiration
        if not raw.get("default_table_expiration_ms"):
            findings.append(Finding(
                severity=Severity.LOW,
                title="BigQuery Dataset Has No Default Table Expiration",
                description=(
                    f"Dataset '{resource.name}' has no default table expiration set. "
                    "Tables will grow indefinitely, increasing storage costs."
                ),
                resource_id=resource.id, resource_name=resource.name,
                resource_type="BigQuery Dataset", service_name=self.SERVICE_NAME,
                evidence={"default_table_expiration_ms": None},
            ))

        # Very large dataset (>1 TB)
        size_ts = metrics.get("stored_bytes")
        if size_ts and not size_ts.is_empty and size_ts.avg_val > 1024**4:
            findings.append(Finding(
                severity=Severity.LOW,
                title="Large BigQuery Dataset — Review Partitioning",
                description=(
                    f"Dataset '{resource.name}' stores "
                    f"{size_ts.avg_val / 1024**4:.2f} TB. "
                    "Ensure frequently queried tables use partition pruning to reduce query costs."
                ),
                resource_id=resource.id, resource_name=resource.name,
                resource_type="BigQuery Dataset", service_name=self.SERVICE_NAME,
                evidence={"size_tb": round(size_ts.avg_val / 1024**4, 2)},
            ))

        return findings

    def generate_recommendations(
        self, findings: list[Finding], config: ResourceConfig, metrics: ResourceMetrics
    ) -> list[Recommendation]:
        recs: list[Recommendation] = []
        for f in findings:
            if "No Default Table Expiration" in f.title:
                recs.append(Recommendation(
                    priority=Priority.LOW,
                    title=f"Set default table expiration on dataset '{config.resource_id}'",
                    description=f.description, resource_id=config.resource_id,
                    resource_name=config.resource_id, resource_type="BigQuery Dataset",
                    service_name=self.SERVICE_NAME, estimated_savings_usd=0,
                    action_steps=[
                        "Set a default expiration (e.g. 365 days = 31536000000 ms).",
                        f"bq update --default_table_expiration=31536000 {self.project_id}:{config.resource_id}",
                        "Review existing tables and set per-table expiration where appropriate.",
                    ],
                    finding_refs=[f.finding_id],
                ))
            elif "Review Partitioning" in f.title:
                recs.append(Recommendation(
                    priority=Priority.LOW,
                    title=f"Enable partitioning on large tables in '{config.resource_id}'",
                    description=f.description, resource_id=config.resource_id,
                    resource_name=config.resource_id, resource_type="BigQuery Dataset",
                    service_name=self.SERVICE_NAME, estimated_savings_usd=0,
                    action_steps=[
                        "Identify the top 5 largest tables in the dataset.",
                        "Re-create them with partition by ingestion time or a date column.",
                        "Use partition filters in queries to reduce bytes billed.",
                        "Consider table clustering for high-cardinality filter columns.",
                    ],
                    finding_refs=[f.finding_id],
                ))
        return recs


def _data(asset) -> dict:
    if hasattr(asset, "resource") and asset.resource:
        return dict(asset.resource.data) if asset.resource.data else {}
    return {}
