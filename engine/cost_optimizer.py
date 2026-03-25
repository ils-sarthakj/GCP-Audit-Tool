"""
Cost optimizer — computes monthly savings estimates, committed-use discount
(CUD) projections, and identifies top cost-saving opportunities.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

from reporting.models import EngineResult, ServiceCost

logger = logging.getLogger(__name__)

# CUD discount rates by machine family
_CUD_DISCOUNT_1Y = 0.20   # 20% for 1-year
_CUD_DISCOUNT_3Y = 0.37   # 37% for 3-year
_CUD_DISCOUNT_SUDs = 0.30  # 30% for sustained-use discounts (already applied)


@dataclass
class SavingsOpportunity:
    """A single cost-saving opportunity identified by the optimizer."""
    category: str          # e.g. "Right-sizing", "CUD", "Idle Resource"
    service: str
    resource_id: str
    current_monthly_usd: float
    optimized_monthly_usd: float
    savings_monthly_usd: float
    savings_pct: float
    action: str
    details: str = ""


@dataclass
class CostSummary:
    """High-level cost summary for the report."""
    total_cost_usd: float
    top_services: list[ServiceCost] = field(default_factory=list)
    opportunities: list[SavingsOpportunity] = field(default_factory=list)
    total_potential_savings_usd: float = 0.0
    cud_savings_1y_usd: float = 0.0
    cud_savings_3y_usd: float = 0.0

    @property
    def savings_pct_of_total(self) -> float:
        if self.total_cost_usd <= 0:
            return 0.0
        return min(100.0, (self.total_potential_savings_usd / self.total_cost_usd) * 100)


class CostOptimizer:
    """
    Analyses the EngineResult and billing data to calculate savings estimates
    and CUD projections.
    """

    def __init__(self, project_id: str) -> None:
        self.project_id = project_id
        self._logger = logging.getLogger(__name__)

    def compute(
        self,
        engine_result: EngineResult,
        total_cost_usd: float,
        cost_by_service: list[ServiceCost],
    ) -> CostSummary:
        """
        Build a CostSummary from engine recommendations and billing data.

        Args:
            engine_result:   Output of RecommendationEngine.run().
            total_cost_usd:  Total project cost for the analysis window.
            cost_by_service: Per-service cost breakdown.

        Returns:
            CostSummary with savings opportunities and CUD projections.
        """
        opportunities = self._extract_opportunities(engine_result)
        total_savings = sum(o.savings_monthly_usd for o in opportunities)

        # Compute CUD projections based on Compute Engine spend
        compute_spend = self._get_service_spend(cost_by_service, "Compute Engine")
        cud_1y = round(compute_spend * _CUD_DISCOUNT_1Y, 2)
        cud_3y = round(compute_spend * _CUD_DISCOUNT_3Y, 2)

        return CostSummary(
            total_cost_usd=total_cost_usd,
            top_services=cost_by_service[:10],
            opportunities=sorted(
                opportunities, key=lambda o: o.savings_monthly_usd, reverse=True
            ),
            total_potential_savings_usd=round(total_savings, 2),
            cud_savings_1y_usd=cud_1y,
            cud_savings_3y_usd=cud_3y,
        )

    # ── Private helpers ────────────────────────────────────────────────────

    def _extract_opportunities(
        self, engine_result: EngineResult
    ) -> list[SavingsOpportunity]:
        """Convert Recommendation objects to SavingsOpportunity objects."""
        opportunities: list[SavingsOpportunity] = []

        for rec in engine_result.recommendations:
            if rec.estimated_savings_usd <= 0:
                continue

            # Determine category from title keywords
            title_lower = rec.title.lower()
            if any(k in title_lower for k in ("resize", "downsize", "right-siz")):
                category = "Right-sizing"
            elif any(k in title_lower for k in ("cud", "committed")):
                category = "Committed Use Discount"
            elif any(k in title_lower for k in ("idle", "unused", "unattached", "delete")):
                category = "Idle Resource"
            elif any(k in title_lower for k in ("tier", "processing unit", "node")):
                category = "Right-sizing"
            elif any(k in title_lower for k in ("lifecycle", "nearline", "coldline")):
                category = "Storage Class Optimization"
            else:
                category = "Optimization"

            opportunities.append(SavingsOpportunity(
                category=category,
                service=rec.service_name,
                resource_id=rec.resource_id,
                current_monthly_usd=rec.estimated_savings_usd,  # savings *is* the difference
                optimized_monthly_usd=0.0,
                savings_monthly_usd=round(rec.estimated_savings_usd, 2),
                savings_pct=0.0,
                action=rec.title,
                details=rec.description[:200] if rec.description else "",
            ))

        return opportunities

    @staticmethod
    def _get_service_spend(
        cost_by_service: list[ServiceCost],
        service_name: str,
    ) -> float:
        for svc in cost_by_service:
            if service_name.lower() in svc.service_description.lower():
                return svc.total_cost
        return 0.0
