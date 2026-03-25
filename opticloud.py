#!/usr/bin/env python3
"""
OptiCloud — GCP Audit & Optimisation CLI

Usage:
    python opticloud.py \\
        --project-id my-project \\
        --billing-dataset billing_export \\
        --range 30d \\
        --report pdf,excel

Run ``python opticloud.py --help`` for the full option list.
"""
from __future__ import annotations

import sys
import time
import os
import webbrowser
from datetime import datetime, timedelta, timezone
from pathlib import Path

import click
from rich import print as rprint
from rich.console import Console
from rich.panel import Panel
from rich.rule import Rule
from rich.table import Table

console = Console(legacy_windows=False)


# ─── CLI definition ────────────────────────────────────────────────────────────

@click.command(
    name="opticloud",
    context_settings={"max_content_width": 120, "help_option_names": ["-h", "--help"]},
)
@click.option("--project-id", required=True, help="GCP project ID to audit.")
@click.option(
    "--key-file", default=None, envvar="GOOGLE_APPLICATION_CREDENTIALS",
    help="Path to service account JSON key file. Falls back to ADC if omitted.",
)
@click.option(
    "--range", "time_range", default="30d", show_default=True,
    help="Analysis window: 7d | 14d | 30d | 90d | 4w | YYYY-MM-DD:YYYY-MM-DD",
)
@click.option(
    "--report", "report_formats", default="pdf,excel", show_default=True,
    help="Comma-separated output formats: pdf, excel, sheets",
)
@click.option(
    "--billing-dataset", required=True, envvar="OPTICLOUD_BILLING_DATASET",
    help="BigQuery dataset ID containing the GCP Billing Export table.",
)
@click.option(
    "--billing-project", default=None, envvar="OPTICLOUD_BILLING_PROJECT",
    help="GCP project that owns the billing export dataset. Defaults to --project-id if omitted.",
)
@click.option(
    "--billing-table", default="gcp_billing_export_v1", show_default=True,
    help="BigQuery table name for the billing export.",
)
@click.option(
    "--sheet-id", default=None, envvar="OPTICLOUD_SHEET_ID",
    help="Existing Google Sheets spreadsheet ID. Creates new spreadsheet if omitted.",
)
@click.option(
    "--output-dir", default="./reports", show_default=True,
    help="Directory where PDF and/or Excel reports are saved.",
)
@click.option(
    "--log-level",
    default="INFO", show_default=True,
    type=click.Choice(["DEBUG", "INFO", "WARNING", "ERROR"], case_sensitive=False),
    help="Log verbosity level.",
)
def main(
    project_id: str,
    key_file: str | None,
    time_range: str,
    report_formats: str,
    billing_dataset: str,
    billing_project: str | None,
    billing_table: str,
    sheet_id: str | None,
    output_dir: str,
    log_level: str,
) -> None:
    """
    \b
    OptiCloud — GCP Audit & Optimisation Tool
    ==========================================
    Discovers, analyses, and reports on GCP resource efficiency,
    cost optimisation opportunities, and security posture across 29 services.
    """
    run_start = time.monotonic()

    # ── Bootstrap ──────────────────────────────────────────────────────────
    _setup_logging(log_level)
    _print_banner(project_id, time_range)

    formats = [f.strip().lower() for f in report_formats.split(",") if f.strip()]
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    # ── Build & validate settings ──────────────────────────────────────────
    from config.settings import AppSettings, BillingConfig, ReportConfig
    from core.exceptions import OptiCloudError

    settings = AppSettings(
        project_id=project_id,
        key_file=key_file,
        time_range_str=time_range,
        billing=BillingConfig(dataset_id=billing_dataset, table_id=billing_table),
        report=ReportConfig(formats=formats, output_dir=output_path, sheet_id=sheet_id),
        log_level=log_level,
    )

    try:
        settings.validate()
    except OptiCloudError as exc:
        console.print(f"[bold red]Configuration error:[/bold red] {exc}")
        sys.exit(1)

    # ── Parse time range ───────────────────────────────────────────────────
    from utils.date_utils import parse_range, range_days

    try:
        start_date, end_date = parse_range(time_range)
    except ValueError as exc:
        console.print(f"[bold red]Invalid --range:[/bold red] {exc}")
        sys.exit(1)

    settings.start_date = start_date
    settings.end_date = end_date
    num_days = range_days(start_date, end_date)

    console.print(f"  [dim]Analysis window:[/dim] {start_date.strftime('%Y-%m-%d')} -> "
                  f"{end_date.strftime('%Y-%m-%d')} ({num_days} days)")

    # ── Phase 1: Authenticate ──────────────────────────────────────────────
    console.print(Rule("[bold blue]Phase 1 — Authentication[/bold blue]"))
    from core.auth import build_credentials
    from core.exceptions import AuthError

    try:
        credentials = build_credentials(key_file=key_file)
        console.print("  [green]✓[/green] Credentials loaded successfully.")
    except AuthError as exc:
        console.print(f"[bold red]Authentication failed:[/bold red] {exc}")
        sys.exit(1)

    # ── Phase 2: Validate project ──────────────────────────────────────────
    console.print(Rule("[bold blue]Phase 2 — Project Validation[/bold blue]"))
    from core.project_validator import ProjectValidator
    from core.exceptions import ProjectNotFoundError, BillingNotEnabledError

    try:
        validator = ProjectValidator(credentials=credentials)
        project_info = validator.validate(project_id=project_id)
        display_name = project_info.get("displayName", project_id)
        console.print(f"  [green]✓[/green] Project: [bold]{display_name}[/bold] ({project_id})")
    except ProjectNotFoundError as exc:
        console.print(f"[bold red]Project not found:[/bold red] {exc}")
        sys.exit(1)
    except BillingNotEnabledError as exc:
        console.print(f"[bold red]Billing not enabled:[/bold red] {exc}")
        sys.exit(1)

    # ── Phase 3: Asset Discovery ───────────────────────────────────────────
    console.print(Rule("[bold blue]Phase 3 — Asset Discovery[/bold blue]"))
    from discovery.asset_inventory import AssetInventory
    from core.exceptions import DiscoveryError

    try:
        inventory = AssetInventory(credentials=credentials, project_id=project_id)
        with console.status("Discovering assets via Cloud Asset Inventory…"):
            asset_map = inventory.discover_all()
        total_assets = sum(len(v) for v in asset_map.values())
        console.print(f"  [green]✓[/green] Discovered [bold]{total_assets}[/bold] assets "
                      f"across [bold]{len(asset_map)}[/bold] service type(s).")
    except DiscoveryError as exc:
        console.print(f"[bold red]Discovery failed:[/bold red] {exc}")
        sys.exit(1)

    # ── Phase 4: Collect Billing Data ──────────────────────────────────────
    console.print(Rule("[bold blue]Phase 4 — Billing Data[/bold blue]"))
    from collectors.billing_collector import BillingCollector
    from core.exceptions import BillingQueryError

    billing_data: dict = {}
    total_cost = 0.0
    cost_by_service = []
    cost_by_sku = []
    daily_cost_trend = []
    cost_anomalies = []
    cr_cost_by_service: dict = {}
    three_month_comparison = None

    try:
        billing = BillingCollector(
            credentials=credentials,
            project_id=billing_project or project_id,
            dataset_id=billing_dataset,
            table_id=billing_table,
            audit_project_id=project_id,
        )

        # ── Billing always uses current calendar month MTD ──────────────────
        from utils.date_utils import prior_window, month_windows
        (_cur_start, _cur_end), (_prior_start, _prior_end) = month_windows(end_date)
        _cur_days   = max(1, (_cur_end  - _cur_start).days)
        # Add 1: month_windows sets _prior_end to the last second of the last
        # day so timedelta.days is one shorter than the true calendar count.
        _prior_days = max(1, (_prior_end - _prior_start).days + 1)

        # invoice.month is the closest match to GCP Console for both the
        # current MTD and the completed prior month.  Using usage_start_time
        # date-range misses cross-month adjustments (invoice.month='prior' but
        # usage in current) and gives a larger discrepancy vs Console.
        _cur_inv_month   = _cur_start.strftime("%Y%m")
        _prior_inv_month = _prior_start.strftime("%Y%m")

        with console.status("Querying BigQuery billing export (current month MTD)…"):
            total_cost       = billing.get_total_cost_by_invoice(_cur_inv_month)
            cost_by_service  = billing.get_cost_by_service_invoice(_cur_inv_month)
            cost_by_sku      = billing.get_cost_by_sku(_cur_start, _cur_end, top_n=500)
            daily_cost_trend = billing.get_daily_cost_trend(_cur_start, _cur_end)
            cost_anomalies   = billing.detect_anomalies(
                _cur_start, _cur_end,
                threshold_pct=settings.billing.anomaly_threshold_pct,
            )
            cr_cost_by_service = billing.get_cost_by_cloud_run_service(_cur_start, _cur_end)
        billing_data = {
            "total_cost": total_cost,
            "by_service": {s.service_description: s.total_cost for s in cost_by_service},
        }

        # ── Period-over-period comparison (MTD vs full previous month) ──────
        from reporting.models import ServiceTrend, PeriodComparison
        with console.status("Querying prior-period billing for trend comparison…"):
            _cur_by_svc   = cost_by_service   # already fetched above
            _prior_by_svc = billing.get_cost_by_service_invoice(_prior_inv_month)
            # Use the dedicated total query (not sum-of-by-service) so the
            # prior total is consistent with how we calculate the current total.
            _cur_total    = total_cost
            _prior_total  = billing.get_total_cost_by_invoice(_prior_inv_month)
        _d_cur   = {s.service_description: s.total_cost for s in _cur_by_svc}
        _d_prior = {s.service_description: s.total_cost for s in _prior_by_svc}
        _all_svcs = set(_d_cur) | set(_d_prior)
        _trends: list = []
        for _svc in _all_svcs:
            cc = _d_cur.get(_svc, 0.0)
            cp = _d_prior.get(_svc, 0.0)
            _dusd  = cc - cp
            _dpct  = (_dusd / cp * 100) if cp > 0 else (100.0 if cc > 1.0 else 0.0)
            _trends.append(ServiceTrend(
                service=_svc, cost_prior=cp, cost_current=cc,
                delta_usd=_dusd, delta_pct=_dpct,
                is_spike=(_dpct >= 20.0 and cc > 1.0),
                is_drop=(_dpct <= -20.0 and cp > 1.0),
            ))
        _trends.sort(key=lambda t: t.cost_current, reverse=True)
        _cur_lbl   = (f"{_cur_start.strftime('%b %d')} \u2013 "
                      f"{_cur_end.strftime('%b %d, %Y')} ({_cur_days}d)")
        _prior_lbl = (f"{_prior_start.strftime('%b %Y')} "
                      f"(full month, {_prior_days}d)")
        _delta_usd = _cur_total - _prior_total
        _delta_pct = (_delta_usd / _prior_total * 100) if _prior_total > 0 else 0.0
        three_month_comparison = PeriodComparison(
            current_label=_cur_lbl,
            prior_label=_prior_lbl,
            total_cost_current=_cur_total,
            total_cost_prior=_prior_total,
            delta_usd=_delta_usd,
            delta_pct=_delta_pct,
            service_trends=_trends,
            rising=sorted([t for t in _trends if t.is_spike], key=lambda t: t.delta_pct, reverse=True),
            falling=sorted([t for t in _trends if t.is_drop], key=lambda t: t.delta_pct),
        )
        console.print(
            f"  [green]✓[/green] Billing loaded. "
            f"Total spend: [bold green]{_fmt_usd(total_cost)}[/bold green] | "
            f"{len(cost_anomalies)} anomaly(ies) detected."
        )
    except BillingQueryError as exc:
        console.print(f"  [yellow]⚠[/yellow] Billing query failed — {exc}")
        console.print("  Continuing without billing data.")

    # ── Phase 5: Metrics Collector init ────────────────────────────────────
    from collectors.metrics_collector import MetricsCollector

    metrics_collector = MetricsCollector(credentials=credentials, project_id=project_id)

    # ── Phase 6: Run Analyzers ─────────────────────────────────────────────
    console.print(Rule("[bold blue]Phase 5 — Resource Analysis[/bold blue]"))
    from engine.recommendation_engine import RecommendationEngine

    engine = RecommendationEngine(credentials=credentials, project_id=project_id)
    engine_result = engine.run(
        asset_map=asset_map,
        metrics_collector=metrics_collector,
        time_range=(start_date, end_date),
        billing_data=billing_data,
    )

    sev = engine_result.findings_by_severity()
    console.print(
        f"  [green]✓[/green] Analysis complete. "
        f"[bold]{engine_result.total_resources}[/bold] resources | "
        f"[bold]{len(engine_result.findings)}[/bold] findings "
        f"([red]{sev['CRITICAL']}C[/red] / [yellow]{sev['HIGH']}H[/yellow] / "
        f"{sev['MEDIUM']}M / {sev['LOW']}L) | "
        f"[bold]{len(engine_result.recommendations)}[/bold] recommendations | "
        f"[green bold]{_fmt_usd(engine_result.total_savings_usd)}[/green bold]/mo savings"
    )

    # ── Phase 7: Security Audit ────────────────────────────────────────────
    console.print(Rule("[bold blue]Phase 6 — Security Audit[/bold blue]"))
    from security.security_auditor import SecurityAuditor

    auditor = SecurityAuditor(credentials=credentials, project_id=project_id)
    with console.status("Running security checks…"):
        security_findings = auditor.run(engine_result=engine_result, asset_map=asset_map)

    sec_sev = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in security_findings:
        sec_sev[f.severity.value] = sec_sev.get(f.severity.value, 0) + 1

    console.print(
        f"  [green]✓[/green] Security audit complete. "
        f"[bold]{len(security_findings)}[/bold] issue(s): "
        f"[red]{sec_sev['CRITICAL']}C[/red] / [yellow]{sec_sev['HIGH']}H[/yellow] / "
        f"{sec_sev['MEDIUM']}M / {sec_sev['LOW']}L"
    )

    # ── Phase 8: Assemble Report Data ──────────────────────────────────────
    from reporting.models import ReportData, ServiceCost, SkuCost, DailyCost, CostAnomaly

    report_data = ReportData(
        project_id=project_id,
        project_display_name=display_name,
        report_generated_at=datetime.now(tz=timezone.utc),
        time_range_start=start_date,
        time_range_end=end_date,
        engine_result=engine_result,
        total_cost_usd=total_cost,
        cost_by_service=[
            ServiceCost(s.service_description, s.total_cost, s.currency)
            for s in cost_by_service
        ],
        cost_by_sku=[
            SkuCost(s.service_description, s.sku_description, s.total_cost, s.currency, s.sku_id)
            for s in cost_by_sku
        ],
        daily_cost_trend=[
            DailyCost(d.date, d.total_cost, d.currency)
            for d in daily_cost_trend
        ],
        cost_anomalies=[
            CostAnomaly(a.service, a.sku, a.baseline_cost, a.actual_cost, a.delta_pct, a.currency)
            for a in cost_anomalies
        ],
        security_findings=security_findings,
        three_month_comparison=three_month_comparison,
        extra={"cr_cost_by_service": cr_cost_by_service},
    )

    # ── Phase 9: Generate Reports ──────────────────────────────────────────
    console.print(Rule("[bold blue]Phase 7 — Report Generation[/bold blue]"))
    generated: list[str] = []

    if "pdf" in formats:
        try:
            from reporting.html_reporter import HTMLReporter
            with console.status("Generating report…"):
                html_path = HTMLReporter().generate(report_data)
            console.print(f"  [green]✓[/green] Report opened in browser — use [bold]Print → Save as PDF[/bold] to export")
            generated.append(str(html_path))
        except Exception as exc:
            console.print(f"  [red]✗[/red] Report generation failed: {exc}")

    if "excel" in formats:
        try:
            from reporting.excel_reporter import ExcelReporter
            with console.status("Generating Excel report…"):
                xl_path = ExcelReporter(output_dir=output_path).generate(report_data)
            console.print(f"  [green]✓[/green] Excel: {xl_path}")
            generated.append(str(xl_path))
        except Exception as exc:
            console.print(f"  [red]✗[/red] Excel generation failed: {exc}")

    if "sheets" in formats:
        try:
            from reporting.sheets_reporter import SheetsReporter
            with console.status("Writing to Google Sheets…"):
                reporter = SheetsReporter(credentials=credentials, project_id=project_id)
                sid = reporter.generate(report_data, sheet_id=sheet_id)
            url = f"https://docs.google.com/spreadsheets/d/{sid}"
            console.print(f"  [green]✓[/green] Sheets: {url}")
            generated.append(url)
        except Exception as exc:
            console.print(f"  [red]✗[/red] Google Sheets export failed: {exc}")

    # ── Done — print summary ───────────────────────────────────────────────
    elapsed = time.monotonic() - run_start
    _print_summary(report_data, generated, elapsed)


# ─── Helpers ──────────────────────────────────────────────────────────────────

def _setup_logging(level: str) -> None:
    from config.logging_config import setup_logging
    setup_logging(level=level)


def _print_banner(project_id: str, time_range: str) -> None:
    console.print()
    console.print(Panel.fit(
        f"[bold blue]OptiCloud[/bold blue]  —  GCP Audit & Optimisation\n"
        f"[dim]Project:[/dim] [bold]{project_id}[/bold]   "
        f"[dim]Range:[/dim] [bold]{time_range}[/bold]",
        border_style="blue",
    ))
    console.print()


def _fmt_usd(value: float) -> str:
    return f"${value:,.2f}"


def _print_summary(data: "ReportData", outputs: list[str], elapsed: float) -> None:
    console.print()
    console.print(Rule("[bold green]Audit Complete[/bold green]"))

    sev = data.engine_result.findings_by_severity()
    sec_sev = data.security_findings_by_severity()

    tbl = Table(show_header=True, header_style="bold blue", box=None, padding=(0, 2))
    tbl.add_column("Metric", style="dim")
    tbl.add_column("Value", style="bold")

    tbl.add_row("Resources Audited",        str(data.total_resources))
    tbl.add_row("Analysis Findings",        str(len(data.engine_result.findings)))
    tbl.add_row("  Critical",               f"[red]{sev['CRITICAL']}[/red]")
    tbl.add_row("  High",                   f"[yellow]{sev['HIGH']}[/yellow]")
    tbl.add_row("  Medium / Low",           f"{sev['MEDIUM']} / {sev['LOW']}")
    tbl.add_row("Security Issues",          str(len(data.security_findings)))
    tbl.add_row("  Critical (Security)",    f"[red]{sec_sev['CRITICAL']}[/red]")
    tbl.add_row("  High (Security)",        f"[yellow]{sec_sev['HIGH']}[/yellow]")
    tbl.add_row("Recommendations",          str(len(data.engine_result.recommendations)))
    tbl.add_row("Est. Monthly Savings",     f"[green bold]{_fmt_usd(data.total_savings_usd)}[/green bold]")
    tbl.add_row("Total Spend (Period)",     _fmt_usd(data.total_cost_usd))
    tbl.add_row("Cost Anomalies",           str(len(data.cost_anomalies)))
    tbl.add_row("Duration",                 f"{elapsed:.1f}s")

    console.print(tbl)
    console.print()

    if outputs:
        console.print("[bold]Output files:[/bold]")
        for path in outputs:
            console.print(f"  [cyan]->[/cyan] {path}")
    console.print()


# ─── Entry point ──────────────────────────────────────────────────────────────

if __name__ == "__main__":
    main()
