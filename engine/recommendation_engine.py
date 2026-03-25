"""
Recommendation Engine — orchestrates all active analyzers, aggregates
results, and computes cost savings across every discovered GCP service.
"""
from __future__ import annotations

import logging
from datetime import datetime
from typing import Any

from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn

from analyzers.registry import get_active_analyzers
from reporting.models import EngineResult

logger = logging.getLogger(__name__)


class RecommendationEngine:
    """
    Main orchestrator: discovers which analyzers apply to the current
    project, runs each one, and returns a consolidated EngineResult.
    """

    def __init__(self, credentials: Any, project_id: str) -> None:
        self.credentials = credentials
        self.project_id = project_id

    def run(
        self,
        asset_map: dict[str, list],
        metrics_collector: Any,
        time_range: tuple[datetime, datetime],
        billing_data: dict[str, Any],
    ) -> EngineResult:
        """
        Run all applicable analyzers and return aggregated results.

        Args:
            asset_map:         Output of ``AssetInventory.discover_all()``.
            metrics_collector: Shared ``MetricsCollector`` instance.
            time_range:        ``(start, end)`` UTC datetime tuple.
            billing_data:      Billing breakdowns from ``BillingCollector``.

        Returns:
            Populated ``EngineResult`` with all resources / findings / recs.
        """
        present_types = set(asset_map.keys())
        analyzers = get_active_analyzers(
            present_asset_types=present_types,
            credentials=self.credentials,
            project_id=self.project_id,
        )

        if not analyzers:
            logger.warning("No analyzers matched discovered asset types. Check permissions.")
            return EngineResult()

        logger.info("Running %d analyzer(s) on project '%s'…", len(analyzers), self.project_id)

        result = EngineResult()

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TaskProgressColumn(),
            transient=True,
        ) as progress:
            task_id = progress.add_task("Analyzing…", total=len(analyzers))

            for analyzer in analyzers:
                progress.update(
                    task_id,
                    description=f"[cyan]{analyzer.SERVICE_NAME}[/cyan]",
                    advance=0,
                )
                try:
                    resources, findings, recommendations, configs, metrics = analyzer.run(
                        assets=asset_map,
                        collector=metrics_collector,
                        time_range=time_range,
                        billing_data=billing_data,
                    )
                    result.resources.extend(resources)
                    result.findings.extend(findings)
                    result.recommendations.extend(recommendations)
                    result.configs.update(configs)
                    result.metrics.update(metrics)
                    if resources:
                        result.resources_by_service[analyzer.SERVICE_NAME] = resources

                except Exception as exc:
                    logger.error(
                        "Analyzer '%s' failed: %s", analyzer.SERVICE_NAME, exc, exc_info=True
                    )
                finally:
                    progress.advance(task_id)

        # Sort recommendations by estimated savings (highest first)
        result.recommendations.sort(
            key=lambda r: r.estimated_savings_usd, reverse=True
        )

        logger.info(
            "Analysis complete: %d resources | %d findings | %d recommendations | "
            "$%.2f potential monthly savings.",
            result.total_resources,
            len(result.findings),
            len(result.recommendations),
            result.total_savings_usd,
        )

        return result
