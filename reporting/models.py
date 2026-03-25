"""
Report data models — aggregate data structures that flow from the engine
into the reporters (PDF, Excel, Google Sheets).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

from analyzers.base import Finding, Recommendation, Resource, ResourceConfig, ResourceMetrics, Severity


# ─── Billing Data Classes ─────────────────────────────────────────────────────

@dataclass
class ServiceCost:
    service_description: str
    total_cost: float
    currency: str = "USD"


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
class CostAnomaly:
    service: str
    sku: str
    baseline_cost: float
    actual_cost: float
    delta_pct: float
    currency: str = "USD"


# ─── Period-over-Period Billing Comparison ───────────────────────────────────

@dataclass
class ServiceTrend:
    """Cost change for a service: current analysis window vs. prior equal window."""
    service: str
    cost_prior: float       # prior window (same length, immediately before current)
    cost_current: float     # current analysis window
    delta_usd: float        # cost_current - cost_prior
    delta_pct: float        # (delta_usd / cost_prior) * 100
    is_spike: bool          # increased ≥ 20% and cost_current > $1
    is_drop: bool           # decreased ≥ 20% and cost_prior > $1


@dataclass
class PeriodComparison:
    """Current analysis window vs. prior equal-length window billing comparison."""
    current_label: str      # e.g. "Feb 15 – Mar 16 (30d)"
    prior_label: str        # e.g. "Jan 16 – Feb 14 (30d)"
    total_cost_current: float
    total_cost_prior: float
    delta_usd: float
    delta_pct: float
    service_trends: list[ServiceTrend]   # sorted by cost_current desc
    rising: list[ServiceTrend]           # is_spike, sorted by delta_pct desc
    falling: list[ServiceTrend]          # is_drop, sorted by delta_pct asc


# ─── Security Finding ─────────────────────────────────────────────────────────

@dataclass
class SecurityFinding:
    """A cross-service security finding produced by the SecurityAuditor."""
    severity: Severity
    category: str          # e.g. "Storage", "Cloud SQL", "IAM", "Firewall"
    title: str
    description: str
    resource_id: str
    resource_name: str
    resource_type: str
    service_name: str
    remediation: str       # short one-liner
    remediation_steps: list[str] = field(default_factory=list)
    created_at: datetime = field(default_factory=lambda: datetime.now(tz=timezone.utc))


# ─── Engine Result ────────────────────────────────────────────────────────────

@dataclass
class EngineResult:
    """
    Aggregated output of the RecommendationEngine — all resources, findings,
    and recommendations across every service that was analyzed.
    """
    resources: list[Resource] = field(default_factory=list)
    resources_by_service: dict[str, list[Resource]] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    recommendations: list[Recommendation] = field(default_factory=list)
    configs: dict[str, ResourceConfig] = field(default_factory=dict)     # resource_id → config
    metrics: dict[str, ResourceMetrics] = field(default_factory=dict)    # resource_id → metrics

    @property
    def total_resources(self) -> int:
        return sum(1 for r in self.resources if not r.id.startswith("__"))

    @property
    def total_savings_usd(self) -> float:
        return sum(r.estimated_savings_usd for r in self.recommendations)

    @property
    def critical_findings_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.CRITICAL)

    @property
    def high_findings_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.HIGH)

    def findings_by_severity(self) -> dict[str, int]:
        counts: dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for f in self.findings:
            counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
        return counts

    def top_recommendations(self, n: int = 10) -> list[Recommendation]:
        return sorted(
            self.recommendations,
            key=lambda r: r.estimated_savings_usd,
            reverse=True,
        )[:n]


# ─── Full Report Data ──────────────────────────────────────────────────────────

@dataclass
class ReportData:
    """
    Root object passed to all reporters (PDF, Excel, Sheets).
    Contains every piece of data needed to render a complete report.
    """
    # Project context
    project_id: str
    project_display_name: str
    report_generated_at: datetime
    time_range_start: datetime
    time_range_end: datetime

    # Analysis results
    engine_result: EngineResult

    # Billing data
    total_cost_usd: float
    cost_by_service: list[ServiceCost] = field(default_factory=list)
    cost_by_sku: list[SkuCost] = field(default_factory=list)
    daily_cost_trend: list[DailyCost] = field(default_factory=list)
    cost_anomalies: list[CostAnomaly] = field(default_factory=list)

    # Security audit results
    security_findings: list[SecurityFinding] = field(default_factory=list)

    # 3-month billing comparison (populated when billing data is available)
    three_month_comparison: Optional["PeriodComparison"] = None

    # Optional metadata
    extra: dict[str, Any] = field(default_factory=dict)

    # ── Convenience properties ──────────────────────────────────────────────

    @property
    def total_resources(self) -> int:
        return self.engine_result.total_resources

    @property
    def total_savings_usd(self) -> float:
        return self.engine_result.total_savings_usd

    @property
    def range_days(self) -> int:
        delta = self.time_range_end - self.time_range_start
        return max(1, delta.days)

    @property
    def critical_security_count(self) -> int:
        return sum(1 for f in self.security_findings if f.severity == Severity.CRITICAL)

    @property
    def high_security_count(self) -> int:
        return sum(1 for f in self.security_findings if f.severity == Severity.HIGH)

    def security_findings_by_severity(self) -> dict[str, int]:
        counts: dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for f in self.security_findings:
            counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
        return counts

    def security_findings_by_category(self) -> dict[str, list[SecurityFinding]]:
        result: dict[str, list[SecurityFinding]] = {}
        for f in self.security_findings:
            result.setdefault(f.category, []).append(f)
        return result
