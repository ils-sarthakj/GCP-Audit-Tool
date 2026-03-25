"""
BigQuery billing export collector.

Reads from the GCP Billing Export dataset to produce cost breakdowns,
daily trends, SKU-level analysis, and cost anomaly detection.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

from google.cloud import bigquery

from core.exceptions import BillingQueryError
from utils.date_utils import prior_window

logger = logging.getLogger(__name__)


@dataclass
class SkuCost:
    service_description: str
    sku_description: str
    total_cost: float
    currency: str = "USD"
    sku_id: str = ""


@dataclass
class DailyCost:
    date: str
    total_cost: float
    currency: str = "USD"


@dataclass
class ServiceCost:
    service_description: str
    total_cost: float
    currency: str = "USD"


@dataclass
class CostAnomaly:
    service: str
    sku: str
    baseline_cost: float
    actual_cost: float
    delta_pct: float
    currency: str = "USD"


class BillingCollector:
    """
    Queries the GCP Billing Export dataset stored in BigQuery.

    All methods accept UTC ``datetime`` objects for the query window and
    return typed dataclass instances — no raw BigQuery rows leak upward.
    """

    def __init__(
        self,
        credentials,
        project_id: str,
        dataset_id: str,
        table_id: str,
        audit_project_id: Optional[str] = None,
    ) -> None:
        # project_id is the GCP project that HOSTS the billing BigQuery dataset.
        # audit_project_id is the project whose costs we want to filter for.
        # If they're the same (no --billing-project), both default to project_id.
        self._client = bigquery.Client(credentials=credentials, project=project_id)
        self._project_id = audit_project_id or project_id  # used in SQL WHERE project.id =
        self._table_ref = f"`{project_id}.{dataset_id}.{table_id}`"

    # ─── Public query methods ────────────────────────────────────────────────

    def get_total_cost(self, start: datetime, end: datetime) -> float:
        """Total project cost for the given window (net of credits, matching GCP Console)."""
        sql = f"""
        SELECT COALESCE(
            SUM(cost) + IFNULL(SUM((SELECT SUM(c.amount) FROM UNNEST(credits) AS c)), 0),
            0
        ) AS total_cost
        FROM {self._table_ref}
        WHERE project.id = @project_id
          AND DATE(usage_start_time) BETWEEN @start_date AND @end_date
        """
        rows = self._run_query(sql, self._date_params(start, end))
        return float(rows[0]["total_cost"]) if rows else 0.0

    def get_total_cost_by_invoice(self, invoice_month: str) -> float:
        """Total net cost for an invoice month (YYYYMM), matching GCP Console exactly."""
        sql = f"""
        SELECT COALESCE(
            SUM(cost) + IFNULL(SUM((SELECT SUM(c.amount) FROM UNNEST(credits) AS c)), 0),
            0
        ) AS total_cost
        FROM {self._table_ref}
        WHERE project.id = @project_id
          AND invoice.month = @invoice_month
        """
        params = [
            bigquery.ScalarQueryParameter("project_id", "STRING", self._project_id),
            bigquery.ScalarQueryParameter("invoice_month", "STRING", invoice_month),
        ]
        rows = self._run_query(sql, params)
        return float(rows[0]["total_cost"]) if rows else 0.0

    def get_cost_by_service(
        self, start: datetime, end: datetime
    ) -> list[ServiceCost]:
        """Total cost grouped by GCP service for the given window (net of credits)."""
        sql = f"""
        SELECT
            service.description AS service_description,
            SUM(cost) + IFNULL(SUM((SELECT SUM(c.amount) FROM UNNEST(credits) AS c)), 0)
                                AS total_cost,
            currency
        FROM {self._table_ref}
        WHERE project.id = @project_id
          AND DATE(usage_start_time) BETWEEN @start_date AND @end_date
        GROUP BY service_description, currency
        ORDER BY total_cost DESC
        """
        rows = self._run_query(sql, self._date_params(start, end))
        return [
            ServiceCost(
                service_description=r["service_description"],
                total_cost=float(r["total_cost"] or 0),
                currency=r.get("currency", "USD"),
            )
            for r in rows
        ]

    def get_cost_by_service_invoice(self, invoice_month: str) -> list[ServiceCost]:
        """Cost by service for an invoice month (YYYYMM), matching GCP Console exactly."""
        sql = f"""
        SELECT
            service.description AS service_description,
            SUM(cost) + IFNULL(SUM((SELECT SUM(c.amount) FROM UNNEST(credits) AS c)), 0)
                                AS total_cost,
            currency
        FROM {self._table_ref}
        WHERE project.id = @project_id
          AND invoice.month = @invoice_month
        GROUP BY service_description, currency
        ORDER BY total_cost DESC
        """
        params = [
            bigquery.ScalarQueryParameter("project_id", "STRING", self._project_id),
            bigquery.ScalarQueryParameter("invoice_month", "STRING", invoice_month),
        ]
        rows = self._run_query(sql, params)
        return [
            ServiceCost(
                service_description=r["service_description"],
                total_cost=float(r["total_cost"] or 0),
                currency=r.get("currency", "USD"),
            )
            for r in rows
        ]

    def get_cost_by_sku(
        self, start: datetime, end: datetime, top_n: int = 30
    ) -> list[SkuCost]:
        """Top N cost entries grouped by service + SKU (net of credits)."""
        sql = f"""
        SELECT
            service.description AS service_description,
            sku.id              AS sku_id,
            sku.description     AS sku_description,
            SUM(cost) + IFNULL(SUM((SELECT SUM(c.amount) FROM UNNEST(credits) AS c)), 0)
                                AS total_cost,
            currency
        FROM {self._table_ref}
        WHERE project.id = @project_id
          AND DATE(usage_start_time) BETWEEN @start_date AND @end_date
        GROUP BY service_description, sku_id, sku_description, currency
        ORDER BY total_cost DESC
        LIMIT @top_n
        """
        params = [
            *self._date_params(start, end),
            bigquery.ScalarQueryParameter("top_n", "INT64", top_n),
        ]
        rows = self._run_query(sql, params)
        return [
            SkuCost(
                service_description=r["service_description"],
                sku_description=r["sku_description"],
                total_cost=float(r["total_cost"] or 0),
                currency=r.get("currency", "USD"),
                sku_id=r.get("sku_id") or "",
            )
            for r in rows
        ]

    def get_daily_cost_trend(
        self, start: datetime, end: datetime
    ) -> list[DailyCost]:
        """Daily total cost over the given window (net of credits), ordered ascending."""
        sql = f"""
        SELECT
            DATE(usage_start_time) AS date,
            SUM(cost) + IFNULL(SUM((SELECT SUM(c.amount) FROM UNNEST(credits) AS c)), 0)
                                   AS total_cost,
            currency
        FROM {self._table_ref}
        WHERE project.id = @project_id
          AND DATE(usage_start_time) BETWEEN @start_date AND @end_date
        GROUP BY date, currency
        ORDER BY date ASC
        """
        rows = self._run_query(sql, self._date_params(start, end))
        return [
            DailyCost(
                date=str(r["date"]),
                total_cost=float(r["total_cost"] or 0),
                currency=r.get("currency", "USD"),
            )
            for r in rows
        ]

    def detect_anomalies(
        self,
        start: datetime,
        end: datetime,
        threshold_pct: float = 20.0,
    ) -> list[CostAnomaly]:
        """
        Compare SKU costs in the current window against the equal prior window.
        Returns anomalies where ``delta_pct >= threshold_pct``.

        A SKU that is new (baseline == 0) and costs more than $1.00 is also
        flagged at 100 % delta.
        """
        prior_start, prior_end = prior_window(start, end)

        current = {
            (s.service_description, s.sku_description): s.total_cost
            for s in self.get_cost_by_sku(start, end, top_n=100)
        }
        prior = {
            (s.service_description, s.sku_description): s.total_cost
            for s in self.get_cost_by_sku(prior_start, prior_end, top_n=100)
        }

        anomalies: list[CostAnomaly] = []
        for (service, sku), actual in current.items():
            baseline = prior.get((service, sku), 0.0)
            if baseline == 0.0:
                if actual > 1.0:
                    delta_pct = 100.0
                else:
                    continue
            else:
                delta_pct = ((actual - baseline) / baseline) * 100.0

            if delta_pct >= threshold_pct:
                anomalies.append(
                    CostAnomaly(
                        service=service,
                        sku=sku,
                        baseline_cost=baseline,
                        actual_cost=actual,
                        delta_pct=delta_pct,
                    )
                )

        return sorted(anomalies, key=lambda x: x.delta_pct, reverse=True)

    def get_cost_by_cloud_run_service(
        self, start: datetime, end: datetime
    ) -> dict[str, float]:
        """
        Returns {service_name: net_cost_usd} for Cloud Run services.

        Requires the **Detailed Usage Cost** export (``gcp_billing_export_resource_v1_*``).
        The standard export (``gcp_billing_export_v1_*``) does not carry a ``resource.name``
        column — in that case this method returns an empty dict and the caller falls back to
        showing the total Cloud Run spend as context.
        """
        sql = f"""
        SELECT
            COALESCE(
                REGEXP_EXTRACT(resource.name, r'/services/([^/]+)$'),
                resource.name,
                'unknown'
            ) AS svc_name,
            SUM(cost) + IFNULL(SUM((SELECT SUM(c.amount) FROM UNNEST(credits) AS c)), 0)
                AS net_cost
        FROM {self._table_ref}
        WHERE project.id    = @project_id
          AND service.description = 'Cloud Run'
          AND DATE(usage_start_time) BETWEEN @start_date AND @end_date
        GROUP BY svc_name
        HAVING net_cost > 0
        ORDER BY net_cost DESC
        """
        try:
            rows = self._run_query(sql, self._date_params(start, end))
            return {r["svc_name"]: float(r["net_cost"] or 0) for r in rows}
        except BillingQueryError:
            # Standard billing export lacks the resource.name column — return empty.
            logger.debug(
                "get_cost_by_cloud_run_service: resource.name not available "
                "(standard export). Returning empty — callers use total CR cost as fallback."
            )
            return {}

    def get_monthly_cost_by_service(
        self, year: int, month: int, up_to_day: Optional[int] = None
    ) -> tuple[float, list[ServiceCost]]:
        """Return (total_cost, [ServiceCost]) for a specific calendar month (net of credits)."""
        import calendar as _cal
        last_day = _cal.monthrange(year, month)[1]
        end_day = up_to_day if up_to_day else last_day
        start = datetime(year, month, 1, tzinfo=timezone.utc)
        end = datetime(year, month, end_day, 23, 59, 59, tzinfo=timezone.utc)
        services = self.get_cost_by_service(start, end)
        return sum(s.total_cost for s in services), services

    # ─── private helpers ─────────────────────────────────────────────────────

    def _date_params(self, start: datetime, end: datetime) -> list:
        return [
            bigquery.ScalarQueryParameter("project_id", "STRING", self._project_id),
            bigquery.ScalarQueryParameter("start_date", "DATE", start.strftime("%Y-%m-%d")),
            bigquery.ScalarQueryParameter("end_date", "DATE", end.strftime("%Y-%m-%d")),
        ]

    def _run_query(
        self, sql: str, params: Optional[list] = None
    ) -> list[dict]:
        try:
            job_config = bigquery.QueryJobConfig(
                query_parameters=params or [],
                use_legacy_sql=False,
            )
            job = self._client.query(sql, job_config=job_config)
            return [dict(row) for row in job.result()]
        except Exception as exc:
            raise BillingQueryError(
                f"Billing query failed: {exc}\nSQL (abbreviated): {sql[:200]}"
            ) from exc
