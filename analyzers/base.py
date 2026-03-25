"""
Base analyzer framework — defines the core abstractions that every
service-specific analyzer must implement.

Also contains all shared data model dataclasses used across the system:
Resource, ResourceConfig, TimeSeries, ResourceMetrics, Finding, Recommendation.
"""
from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import TYPE_CHECKING, Any, ClassVar, Optional

if TYPE_CHECKING:
    from collectors.metrics_collector import MetricsCollector


# ─── Enumerations ─────────────────────────────────────────────────────────────

class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def sort_key(self) -> int:
        return {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}[self.value]


class Priority(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


# ─── Core Data Models ─────────────────────────────────────────────────────────

@dataclass
class Asset:
    """Represents a raw Cloud Asset Inventory asset."""
    name: str
    asset_type: str
    resource_data: dict[str, Any]
    project_id: str
    location: str = "global"
    labels: dict[str, str] = field(default_factory=dict)


@dataclass
class Resource:
    """Normalised representation of a single GCP resource."""
    id: str
    name: str
    asset_type: str
    service_name: str
    labels: dict[str, str]
    region: str
    project_id: str
    raw_asset: Optional[Any] = None
    console_url: str = ""


@dataclass
class ResourceConfig:
    """Configuration data collected from the service-specific GCP API."""
    resource_id: str
    service_name: str
    raw: dict[str, Any]
    collected_at: datetime = field(default_factory=lambda: datetime.now(tz=timezone.utc))


@dataclass
class TimeSeries:
    """Aggregated Cloud Monitoring time-series data for one metric."""
    metric_type: str
    values: list[float]
    timestamps: list[datetime]
    min_val: float
    max_val: float
    avg_val: float
    p95_val: float
    peak_time: Optional[datetime] = None

    @property
    def total(self) -> float:
        return sum(self.values)

    @property
    def is_empty(self) -> bool:
        return len(self.values) == 0

    @property
    def current_val(self) -> float:
        """Most recent data point (latest timestamp)."""
        if not self.values:
            return 0.0
        if self.timestamps:
            latest_idx = max(range(len(self.timestamps)), key=lambda i: self.timestamps[i])
            return self.values[latest_idx]
        return self.values[-1]


@dataclass
class ResourceMetrics:
    """All metrics collected for a single resource."""
    resource_id: str
    service_name: str
    collected_at: datetime = field(default_factory=lambda: datetime.now(tz=timezone.utc))
    # short metric name  →  TimeSeries (e.g. "cpu_utilization" → TimeSeries)
    metrics: dict[str, TimeSeries] = field(default_factory=dict)

    def get(self, metric_name: str) -> Optional[TimeSeries]:
        return self.metrics.get(metric_name)


@dataclass
class Finding:
    """A single analysis finding (performance issue, config issue, etc.)."""
    severity: Severity
    title: str
    description: str
    resource_id: str
    resource_name: str
    resource_type: str
    service_name: str
    evidence: dict[str, Any] = field(default_factory=dict)
    created_at: datetime = field(default_factory=lambda: datetime.now(tz=timezone.utc))

    @property
    def finding_id(self) -> str:
        return f"{self.resource_id}::{self.title[:40]}"


@dataclass
class Recommendation:
    """An optimisation or remediation recommendation with cost impact."""
    priority: Priority
    title: str
    description: str
    resource_id: str
    resource_name: str
    resource_type: str
    service_name: str
    estimated_savings_usd: float = 0.0
    action_steps: list[str] = field(default_factory=list)
    finding_refs: list[str] = field(default_factory=list)
    created_at: datetime = field(default_factory=lambda: datetime.now(tz=timezone.utc))


# ─── Base Analyzer ────────────────────────────────────────────────────────────

class BaseAnalyzer(ABC):
    """
    Abstract base class for all GCP service analyzers.

    Each concrete analyzer handles exactly one GCP service (or a tightly
    related set of resources) and implements five core abstract methods.
    The ``run()`` orchestration method calls them in sequence for every
    discovered resource.

    Extending the system:
        1. Create a new file, e.g. ``analyzers/compute/gpu_analyzer.py``.
        2. Subclass ``BaseAnalyzer``, set ``ASSET_TYPES`` and ``SERVICE_NAME``.
        3. Implement the five abstract methods.
        4. Add one line to ``analyzers/registry.py``.
        That is all — zero changes to the rest of the codebase.

    Class-level attributes:
        ASSET_TYPES:  Cloud Asset Inventory type strings this analyzer handles.
        SERVICE_NAME: Human-readable label used in reports and log messages.
    """

    ASSET_TYPES: ClassVar[list[str]] = []
    SERVICE_NAME: ClassVar[str] = ""

    def __init__(self, credentials: Any, project_id: str) -> None:
        self.credentials = credentials
        self.project_id = project_id
        self.logger = logging.getLogger(
            f"opticloud.analyzers.{self.__class__.__name__}"
        )

    # ── Abstract interface ─────────────────────────────────────────────────

    @abstractmethod
    def discover(self, assets: dict[str, list]) -> list[Resource]:
        """
        Filter the asset map to produce Resource objects for this service.

        Args:
            assets: ``{ asset_type_string: [Asset, …] }`` from Asset Inventory.

        Returns:
            List of ``Resource`` objects for this service type.
        """
        ...

    @abstractmethod
    def collect_config(self, resource: Resource) -> ResourceConfig:
        """
        Fetch the full configuration for a resource via the service-specific API.

        Args:
            resource: The ``Resource`` to fetch configuration for.

        Returns:
            ``ResourceConfig`` with all relevant configuration data in ``.raw``.
        """
        ...

    @abstractmethod
    def collect_metrics(
        self,
        resource: Resource,
        collector: "MetricsCollector",
        time_range: tuple[datetime, datetime],
    ) -> ResourceMetrics:
        """
        Collect Cloud Monitoring time-series metrics for the resource.

        Args:
            resource:   The ``Resource`` to collect metrics for.
            collector:  Shared ``MetricsCollector`` instance.
            time_range: ``(start, end)`` UTC datetime tuple.

        Returns:
            ``ResourceMetrics`` containing one ``TimeSeries`` per metric.
        """
        ...

    @abstractmethod
    def analyze(
        self,
        resource: Resource,
        config: ResourceConfig,
        metrics: ResourceMetrics,
        billing_data: dict[str, Any],
    ) -> list[Finding]:
        """
        Correlate config + metrics + billing to produce Findings.

        Args:
            resource:     The analysed ``Resource``.
            config:       Config collected from the service API.
            metrics:      Monitoring metrics.
            billing_data: Billing cost breakdowns keyed by service name.

        Returns:
            List of ``Finding`` objects (may be empty).
        """
        ...

    @abstractmethod
    def generate_recommendations(
        self,
        findings: list[Finding],
        config: ResourceConfig,
        metrics: ResourceMetrics,
    ) -> list[Recommendation]:
        """
        Convert Findings into actionable Recommendations with cost estimates.

        Args:
            findings: ``Finding`` list produced by ``analyze()``.
            config:   Current resource configuration.
            metrics:  Monitoring metrics.

        Returns:
            List of prioritised ``Recommendation`` objects.
        """
        ...

    # ── Orchestration ──────────────────────────────────────────────────────

    def run(
        self,
        assets: dict[str, list],
        collector: "MetricsCollector",
        time_range: tuple[datetime, datetime],
        billing_data: dict[str, Any],
    ) -> tuple[list[Resource], list[Finding], list[Recommendation]]:
        """
        Full pipeline for one GCP service type.

        Calls discover → collect_config → collect_metrics → analyze →
        generate_recommendations for every resource, aggregating results.

        A single resource failure does NOT abort remaining resources.

        Returns:
            ``(resources, findings, recommendations)`` aggregated across
            all discovered resources of this service.
        """
        resources = self.discover(assets)
        if not resources:
            self.logger.debug("%s: no resources found — skipping.", self.SERVICE_NAME)
            return [], [], [], {}, {}

        self.logger.info(
            "%s: found %d resource(s) — analysing…", self.SERVICE_NAME, len(resources)
        )

        all_findings: list[Finding] = []
        all_recommendations: list[Recommendation] = []
        all_configs: dict = {}
        all_metrics: dict = {}

        for resource in resources:
            try:
                config = self.collect_config(resource)
                metrics = self.collect_metrics(resource, collector, time_range)
                findings = self.analyze(resource, config, metrics, billing_data)
                recommendations = self.generate_recommendations(findings, config, metrics)
                all_findings.extend(findings)
                all_recommendations.extend(recommendations)
                all_configs[resource.id] = config
                all_metrics[resource.id] = metrics
            except Exception as exc:
                self.logger.error(
                    "Error analysing %s '%s': %s",
                    self.SERVICE_NAME,
                    resource.id,
                    exc,
                    exc_info=True,
                )

        return resources, all_findings, all_recommendations, all_configs, all_metrics
