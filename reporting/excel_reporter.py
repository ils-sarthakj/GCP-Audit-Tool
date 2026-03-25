"""
Excel reporter — generates a structured, colour-coded XLSX workbook using
openpyxl.

Workbook sheets:
    1.  Summary             — key metrics dashboard
    2.  Resources           — full resource inventory grouped by service
    3.  Utilization Metrics — per-resource CPU/memory/traffic stats + trend patterns + deep analysis
    4.  Recommendations     — cost-saving and operational recommendations
    5.  Findings            — all analyzer findings with severity
    6.  Security            — security audit results
    7.  Billing             — service-level breakdown + period comparison + SKU detail
    8.  Analysis & Insights — merged into Utilization & Analysis sheet (sheet 3)
"""
from __future__ import annotations

import logging
from datetime import datetime
from pathlib import Path
from typing import Any

from openpyxl import Workbook
from openpyxl.styles import (
    Alignment, Border, Font, GradientFill, PatternFill, Side,
    Protection,
)
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.worksheet import Worksheet

from reporting.models import ReportData
from analyzers.base import Severity, Priority
from utils.formatting import fmt_currency

logger = logging.getLogger(__name__)

# ─── Colour constants (ARGB hex) ──────────────────────────────────────────────
_C_BLUE       = "FF1A73E8"
_C_DARK       = "FF202124"
_C_LIGHT      = "FFEAF4FE"
_C_WHITE      = "FFFFFFFF"
_C_ALT        = "FFF8F9FA"
_C_GREEN      = "FF34A853"
_C_RED        = "FFDB4437"
_C_ORANGE     = "FFF4B400"
_C_AMBER      = "FFFF8C00"
_C_GRAY       = "FF5F6368"
_C_HEADER_BG  = "FF1A73E8"
_C_HEADER_FG  = "FFFFFFFF"

_SEV_FILL = {
    "CRITICAL": PatternFill("solid", fgColor=_C_RED),
    "HIGH":     PatternFill("solid", fgColor=_C_ORANGE),
    "MEDIUM":   PatternFill("solid", fgColor="FFFFF3CD"),
    "LOW":      PatternFill("solid", fgColor="FFD4EDDA"),
}

_SEV_FONT = {
    "CRITICAL": Font(color=_C_WHITE, bold=True),
    "HIGH":     Font(color=_C_WHITE, bold=True),
    "MEDIUM":   Font(color="FF856404", bold=True),
    "LOW":      Font(color="FF155724", bold=True),
}

_PRI_FILL = {
    "HIGH":   PatternFill("solid", fgColor=_C_RED),
    "MEDIUM": PatternFill("solid", fgColor=_C_ORANGE),
    "LOW":    PatternFill("solid", fgColor=_C_GREEN),
}
_PRI_FONT = {
    "HIGH":   Font(color=_C_WHITE, bold=True),
    "MEDIUM": Font(color=_C_WHITE, bold=True),
    "LOW":    Font(color=_C_WHITE, bold=True),
}


def _hfont(size: int = 10, bold: bool = True, color: str = _C_HEADER_FG) -> Font:
    return Font(name="Calibri", size=size, bold=bold, color=color)


def _bfont(size: int = 10, bold: bool = False, color: str = _C_DARK) -> Font:
    return Font(name="Calibri", size=size, bold=bold, color=color)


def _hfill() -> PatternFill:
    return PatternFill("solid", fgColor=_C_HEADER_BG)


def _altfill(row_idx: int) -> PatternFill | None:
    return PatternFill("solid", fgColor=_C_ALT) if row_idx % 2 == 0 else None


def _thin_border() -> Border:
    s = Side(style="thin", color="FFD0D0D0")
    return Border(left=s, right=s, top=s, bottom=s)


def _set_header_row(ws: Worksheet, row: int, headers: list[str], col_widths: list[float]) -> None:
    for col, header in enumerate(headers, 1):
        cell = ws.cell(row=row, column=col, value=header)
        cell.font = _hfont()
        cell.fill = _hfill()
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        cell.border = _thin_border()
    for col, width in enumerate(col_widths, 1):
        ws.column_dimensions[get_column_letter(col)].width = width
    ws.row_dimensions[row].height = 20


def _write_row(ws: Worksheet, row: int, values: list[Any], alt: bool = False) -> None:
    fill = PatternFill("solid", fgColor=_C_ALT) if alt else None
    for col, val in enumerate(values, 1):
        cell = ws.cell(row=row, column=col, value=val)
        cell.font = _bfont()
        cell.alignment = Alignment(vertical="center", wrap_text=False)
        cell.border = _thin_border()
        if fill:
            cell.fill = fill


# ─── Excel Reporter ───────────────────────────────────────────────────────────

class ExcelReporter:
    """Generates a multi-sheet XLSX workbook audit report."""

    def __init__(self, output_dir: str | Path = "./reports") -> None:
        self._output_dir = Path(output_dir)
        self._output_dir.mkdir(parents=True, exist_ok=True)

    def generate(self, data: ReportData) -> Path:
        ts = data.report_generated_at.strftime("%Y%m%d_%H%M%S")
        filename = f"opticloud_{data.project_id}_{ts}.xlsx"
        output_path = self._output_dir / filename

        wb = Workbook()
        wb.remove(wb.active)  # remove default sheet

        self._build_summary(wb, data)
        self._build_resources(wb, data)
        self._build_utilization(wb, data)
        self._build_recommendations(wb, data)
        self._build_findings(wb, data)
        self._build_security(wb, data)
        self._build_billing(wb, data)
        self._build_cost_recommendations(wb, data)

        wb.save(str(output_path))
        logger.info("Excel report written: %s", output_path)
        return output_path

    # ─────────────────────────────────────────────────────────────────────
    # 1. Summary
    # ─────────────────────────────────────────────────────────────────────

    def _build_summary(self, wb: Workbook, data: ReportData) -> None:
        ws = wb.create_sheet("Summary")
        ws.sheet_view.showGridLines = False

        sev     = data.engine_result.findings_by_severity()
        sec_sev = data.security_findings_by_severity()
        cmp     = getattr(data, "three_month_comparison", None)

        # ── Title banner ──
        ws.merge_cells("A1:E1")
        c = ws["A1"]
        c.value     = f"GCP Audit Report — {data.project_id}"
        c.font      = Font(name="Calibri", size=18, bold=True, color=_C_WHITE)
        c.fill      = PatternFill("solid", fgColor=_C_HEADER_BG)
        c.alignment = Alignment(horizontal="center", vertical="center")
        ws.row_dimensions[1].height = 40

        ws.merge_cells("A2:E2")
        sub = ws["A2"]
        sub.value     = (f"Project: {data.project_id}  |  "
                         f"Period: {data.time_range_start.strftime('%b %d')} – "
                         f"{data.time_range_end.strftime('%b %d, %Y')} ({data.range_days}d)  |  "
                         f"Generated: {data.report_generated_at.strftime('%Y-%m-%d %H:%M UTC')}")
        sub.font      = Font(name="Calibri", size=10, color=_C_WHITE)
        sub.fill      = PatternFill("solid", fgColor="FF1558BA")
        sub.alignment = Alignment(horizontal="center", vertical="center")
        ws.row_dimensions[2].height = 18

        ws.row_dimensions[3].height = 8  # spacer

        # ── Section A: Resource & Finding Counts ──
        _section_title(ws, 4, "A", "Resource & Finding Summary")
        _set_header_row(ws, 5, ["Category", "Count"], [32, 14])
        kpis_a = [
            ("Total Resources Audited",   data.total_resources),
            ("GCP Services Covered",      len(data.engine_result.resources_by_service)),
            ("Total Analysis Findings",   len(data.engine_result.findings)),
            ("  ▸ Critical",              sev.get("CRITICAL", 0)),
            ("  ▸ High",                  sev.get("HIGH", 0)),
            ("  ▸ Medium",                sev.get("MEDIUM", 0)),
            ("  ▸ Low",                   sev.get("LOW", 0)),
            ("Security Issues",           len(data.security_findings)),
            ("  ▸ Critical",              sec_sev.get("CRITICAL", 0)),
            ("  ▸ High",                  sec_sev.get("HIGH", 0)),
            ("Total Recommendations",     len(data.engine_result.recommendations)),
            ("Est. Monthly Savings",      fmt_currency(data.total_savings_usd)),
        ]
        for i, (label, val) in enumerate(kpis_a, 6):
            _write_row(ws, i, [label, val], alt=(i % 2 == 0))

        # ── Section B: Billing Summary (column D/E) ──
        _section_title(ws, 4, "D", "Billing Summary")
        ws.cell(row=5, column=4).value = "Metric"
        ws.cell(row=5, column=5).value = "Value"
        for cell in (ws.cell(row=5, column=4), ws.cell(row=5, column=5)):
            cell.font  = _hfont()
            cell.fill  = _hfill()
            cell.alignment = Alignment(horizontal="center", vertical="center")
            cell.border = _thin_border()
        ws.column_dimensions["D"].width = 30
        ws.column_dimensions["E"].width = 18

        period_cost = fmt_currency(data.total_cost_usd)
        prior_cost  = fmt_currency(cmp.total_cost_prior) if cmp else "N/A"
        delta_str   = (f"{cmp.delta_pct:+.1f}% vs prior" if cmp else "N/A")
        kpis_b = [
            ("Period Spend",      period_cost),
            ("Prior Period Spend", prior_cost),
            ("Period Change",     delta_str),
        ]
        if cmp and cmp.rising:
            kpis_b.append(("Biggest Cost Rise", cmp.rising[0].service))
        if cmp and cmp.falling:
            kpis_b.append(("Biggest Cost Drop", cmp.falling[0].service))
        for i, (label, val) in enumerate(kpis_b, 6):
            alt = i % 2 == 0
            for col, v in ((4, label), (5, val)):
                cell = ws.cell(row=i, column=col, value=v)
                cell.font   = _bfont()
                cell.border = _thin_border()
                if alt:
                    cell.fill = PatternFill("solid", fgColor=_C_ALT)

        # ── Services by resource count ──
        start_row = max(len(kpis_a), len(kpis_b)) + 8
        _section_title(ws, start_row, "A", "Services Overview")
        _set_header_row(ws, start_row + 1,
                        ["GCP Service", "Resource Count", "Findings", "Recommendations"],
                        [28, 16, 12, 18])
        for i, (svc, resources) in enumerate(
                sorted(data.engine_result.resources_by_service.items()), start_row + 2):
            rc    = sum(1 for r in resources if not r.id.startswith("__"))
            fc    = sum(1 for f in data.engine_result.findings if f.service_name == svc)
            recc  = sum(1 for r in data.engine_result.recommendations if r.service_name == svc)
            _write_row(ws, i, [svc, rc, fc, recc], alt=(i % 2 == 0))

    # ─────────────────────────────────────────────────────────────────────
    # 2. Resources
    # ─────────────────────────────────────────────────────────────────────

    def _build_resources(self, wb: Workbook, data: ReportData) -> None:
        ws = wb.create_sheet("Resources")
        ws.freeze_panes = "A2"
        ws.sheet_view.showGridLines = False

        headers = ["Service", "Resource Name", "Resource ID", "Type", "Region", "Labels",
                   "Findings", "Recommendations", "Est. Savings"]
        widths  = [22,        28,               28,           28,     16,       35,
                   10,        16,               14]
        _set_header_row(ws, 1, headers, widths)

        row = 2
        prev_svc = None
        for svc_name in sorted(data.engine_result.resources_by_service):
            resources = data.engine_result.resources_by_service[svc_name]
            # blank separator row between services
            if prev_svc is not None:
                row += 1
            prev_svc = svc_name
            for r in sorted(resources, key=lambda x: x.name):
                if r.id.startswith("__"):
                    continue
                fc    = sum(1 for f in data.engine_result.findings if f.resource_id == r.id)
                recs  = [x for x in data.engine_result.recommendations if x.resource_id == r.id]
                sav   = sum(x.estimated_savings_usd for x in recs)
                labels_str = ", ".join(f"{k}={v}" for k, v in (r.labels or {}).items())[:80]
                _write_row(ws, row, [
                    r.service_name, r.name, r.id,
                    r.asset_type.split("/")[-1] if r.asset_type else "",
                    r.region or "", labels_str, fc, len(recs),
                    sav if sav > 0 else 0,
                ], alt=(row % 2 == 0))
                ws.cell(row=row, column=9).number_format = '"$"#,##0.00'
                # colour finding count cell
                fc_cell = ws.cell(row=row, column=7)
                if fc > 0:
                    fc_cell.font = Font(name="Calibri", size=10, bold=True, color=_C_RED)
                row += 1

    # ─────────────────────────────────────────────────────────────────────
    # 3. Utilization Metrics + Analysis  (Compute Engine, Cloud Run, Cloud SQL)
    # ─────────────────────────────────────────────────────────────────────

    def _build_utilization(self, wb: Workbook, data: ReportData) -> None:
        ws = wb.create_sheet("Utilization & Analysis")
        ws.freeze_panes = "E2"
        ws.sheet_view.showGridLines = False

        TARGET_SERVICES = {"Compute Engine", "Cloud Run", "Cloud SQL"}
        num_days = data.range_days

        total_secs   = max(1, (data.time_range_end - data.time_range_start).total_seconds())
        raw_secs     = max(60, int(total_secs) // 1440)
        interval_sec = next((n for n in (60, 300, 600, 900, 1800, 3600) if n >= raw_secs), 3600)

        # ── Single combined table ─────────────────────────────────────────
        headers = [
            "Service", "Resource", "Region", "Current Config",
            "Finding", "Time Window", "Analysis Detail",
            "Recommended Action", "Cost Impact / Month", "Predicted Monthly Cost"
        ]
        widths = [20, 26, 12, 22, 16, 26, 55, 55, 22, 26]
        _set_header_row(ws, 1, headers, widths)

        resources = sorted(
            [r for r in data.engine_result.resources
             if r.service_name in TARGET_SERVICES and not r.id.startswith("__")],
            key=lambda r: (r.service_name, r.name)
        )

        row = 2
        prev_svc = None
        from collections import OrderedDict
        _cr_total_usd   = next((s.total_cost for s in data.cost_by_service
                                if s.service_description == "Cloud Run"), 0.0)
        # Detailed export lookup (populated only when resource.name billing export is enabled)
        _cr_detailed    = data.extra.get("cr_cost_by_service", {}) if hasattr(data, "extra") else {}
        # Proportional fallback: distribute total CR cost by request-count share
        _cr_proportional = _allocate_cr_costs(resources, data.engine_result, _cr_total_usd)
        for resource in resources:
            if prev_svc is not None and resource.service_name != prev_svc:
                row += 1  # gap between service groups
            prev_svc = resource.service_name

            rm  = data.engine_result.metrics.get(resource.id)
            cfg = data.engine_result.configs.get(resource.id)
            config_label = _excel_config_label(resource.service_name, cfg)

            if resource.service_name == "Cloud Run":
                _actual_cost = (_cr_detailed.get(resource.name)
                                or _cr_proportional.get(resource.name, 0.0))
            else:
                _actual_cost = 0.0
            insights = _generate_resource_insights(
                resource.service_name, resource.name, rm, cfg, num_days, interval_sec,
                actual_cost_usd=_actual_cost,
                cr_total_cost=_cr_total_usd if resource.service_name == "Cloud Run" else 0.0,
            )

            # Group by finding type — one row per type
            grouped: dict = OrderedDict()
            for ins in insights:
                key = ins["type"]
                if key not in grouped:
                    grouped[key] = []
                grouped[key].append(ins)

            first = True
            for itype, group in grouped.items():
                worst = max(group, key=lambda x: x.get("peak_pct", 0))

                # Time Window column
                if len(group) == 1:
                    time_col = group[0].get("time_window", "")
                else:
                    time_col = "\n".join(
                        f"• {g['time_window']}" for g in group if g.get("time_window")
                    )

                # Analysis Detail — short bullets
                detail_lines: list[str] = []
                if itype == "HIGH LOAD":
                    n            = len(group)
                    peak         = worst.get("peak_pct", "?")
                    avg          = worst.get("avg_pct",  "?")
                    longest_ins  = max(group, key=lambda x: x.get("dur_min", 0))
                    longest_str  = longest_ins.get("dur_str", "?")
                    total_min    = sum(x.get("dur_min", 0) for x in group)
                    total_str    = _fmt_duration(total_min)
                    detail_lines = [
                        f"• {n} high-load incident{'s' if n > 1 else ''} detected",
                        f"• CPU peaked at {peak}%, averaged {avg}%",
                        f"• Total time at high load: {total_str} (across all incidents)",
                        "• Impact: slow responses / errors for users",
                    ]
                elif itype == "MEM SATURATED":
                    detail_lines = [
                        "• Memory at 100% — no headroom left",
                        "• Risk: out-of-memory crashes, failed queries",
                    ]
                elif itype == "UNDERUTILIZED":
                    avg_v = worst.get("avg_pct", "?")
                    detail_lines = [
                        f"• CPU avg only {avg_v}% over the window",
                        "• Current plan is larger than needed",
                        "• Safe to downsize and save cost",
                    ]
                elif itype == "OVERPROVISIONED":
                    avg_v = worst.get("avg_pct", "?")
                    detail_lines = [
                        f"• CPU avg only {avg_v}% — over-allocated",
                        "• Reducing allocation directly cuts cost",
                    ]
                else:
                    detail_lines = [worst.get("detail", "").split(".")[0]]

                detail_col = "\n".join(detail_lines)

                # Recommended Action — short bullets
                action_lines: list[str] = []
                if itype == "HIGH LOAD":
                    svc = resource.service_name
                    if svc == "Cloud Run":
                        cpu_f = worst.get("cpu_from")
                        cpu_t = worst.get("cpu_to")
                        if cpu_f is not None and cpu_t is not None:
                            action_lines.append(f"• Increase CPU: {cpu_f:.0f} vCPU → {cpu_t:.0f} vCPU")
                        action_lines.append("• Raise max-instances to auto-scale during spikes")
                    elif svc == "Cloud SQL":
                        tf = worst.get("tier_from")
                        tt = worst.get("tier_to")
                        if tt:
                            action_lines.append(f"• Increase database capacity: {tf} → {tt}")
                        else:
                            action_lines.append("• Optimise slow queries to reduce CPU pressure")
                            action_lines.append("• Consider a higher-spec custom configuration")
                    else:
                        action_lines.append(f"• {worst.get('action', '').split('.')[0]}")
                    action_lines.append("• Ask developer to review slow queries / hot paths")
                elif itype == "MEM SATURATED":
                    action_lines = ["• Upgrade to next plan tier (more RAM)"]
                elif itype in ("UNDERUTILIZED", "OVERPROVISIONED"):
                    action_lines = ["• Downsize to the next smaller plan tier"]
                else:
                    raw = worst.get("action", "")
                    action_lines = [f"• {s.strip()}" for s in raw.split(".") if s.strip()][:2]

                action_col = "\n".join(action_lines)

                _write_row(ws, row, [
                    resource.service_name if first else "",
                    resource.name         if first else "",
                    (resource.region or "") if first else "",
                    config_label          if first else "",
                    itype,
                    time_col,
                    detail_col,
                    action_col,
                    worst.get("cost_impact", ""),
                    worst.get("predicted_monthly", ""),
                ], alt=False)

                _colour_finding_cell(ws.cell(row=row, column=5), itype)
                for col in (6, 7, 8):
                    ws.cell(row=row, column=col).alignment = Alignment(wrap_text=True, vertical="top")
                n_lines = max(len(group), len(detail_lines), len(action_lines))
                ws.row_dimensions[row].height = max(52, 18 * n_lines)
                first = False
                row += 1

            row += 1  # blank line after each resource

        ws.row_dimensions[1].height = 22


    # ─────────────────────────────────────────────────────────────────────
    # 4. Recommendations
    # ─────────────────────────────────────────────────────────────────────

    def _build_recommendations(self, wb: Workbook, data: ReportData) -> None:
        ws = wb.create_sheet("Recommendations")
        ws.freeze_panes = "A2"
        ws.sheet_view.showGridLines = False

        headers = ["#", "Priority", "Service", "Resource", "Title",
                   "Description", "Est. Monthly Savings", "Action Steps"]
        widths  = [5,   11,         20,        24,         42,
                   55,  22,                    55]
        _set_header_row(ws, 1, headers, widths)

        sorted_recs = sorted(
            data.engine_result.recommendations,
            key=lambda r: (-r.estimated_savings_usd, r.priority.value)
        )

        for i, rec in enumerate(sorted_recs, 1):
            row = i + 1
            _write_row(ws, row, [
                i, rec.priority.value, rec.service_name, rec.resource_id,
                rec.title,
                rec.description[:500] if rec.description else "",
                rec.estimated_savings_usd,
                "\n".join(f"• {s}" for s in rec.action_steps),
            ], alt=(row % 2 == 0))

            pri_cell = ws.cell(row=row, column=2)
            pri_cell.fill = _PRI_FILL.get(rec.priority.value, PatternFill())
            pri_cell.font = _PRI_FONT.get(rec.priority.value, _bfont())
            pri_cell.alignment = Alignment(horizontal="center", vertical="center")

            ws.cell(row=row, column=7).number_format = '"$"#,##0.00'
            ws.cell(row=row, column=8).alignment = Alignment(wrap_text=True, vertical="top")
            ws.cell(row=row, column=6).alignment = Alignment(wrap_text=True, vertical="top")
            ws.row_dimensions[row].height = max(18, 15 * max(1, len(rec.action_steps)))

    # ─────────────────────────────────────────────────────────────────────
    # 5. Findings
    # ─────────────────────────────────────────────────────────────────────

    def _build_findings(self, wb: Workbook, data: ReportData) -> None:
        ws = wb.create_sheet("Findings")
        ws.freeze_panes = "A2"
        ws.sheet_view.showGridLines = False

        headers  = ["Severity", "Service", "Resource ID", "Resource Name",
                    "Resource Type", "Title", "Description"]
        widths   = [12,         20,        24,            26,
                    22,         46,        60]
        _set_header_row(ws, 1, headers, widths)

        sorted_findings = sorted(
            data.engine_result.findings,
            key=lambda f: (["CRITICAL","HIGH","MEDIUM","LOW"].index(f.severity.value), f.service_name)
        )

        for i, f in enumerate(sorted_findings, 1):
            row = i + 1
            _write_row(ws, row, [
                f.severity.value, f.service_name, f.resource_id,
                f.resource_name, f.resource_type, f.title,
                f.description[:500] if f.description else "",
            ], alt=(row % 2 == 0))
            sev_cell = ws.cell(row=row, column=1)
            sev_cell.fill = _SEV_FILL.get(f.severity.value, PatternFill())
            sev_cell.font = _SEV_FONT.get(f.severity.value, _bfont())
            sev_cell.alignment = Alignment(horizontal="center", vertical="center")
            ws.cell(row=row, column=7).alignment = Alignment(wrap_text=True, vertical="top")
            ws.row_dimensions[row].height = 18

    # ─────────────────────────────────────────────────────────────────────
    # 6. Security
    # ─────────────────────────────────────────────────────────────────────

    def _build_security(self, wb: Workbook, data: ReportData) -> None:
        ws = wb.create_sheet("Security")
        ws.freeze_panes = "A2"
        ws.sheet_view.showGridLines = False

        headers = ["Severity", "Category", "Title", "Resource",
                   "Type", "Description", "Remediation"]
        widths  = [12,         18,          46,       24,
                   20,         60,           55]
        _set_header_row(ws, 1, headers, widths)

        sorted_sec = sorted(
            data.security_findings,
            key=lambda f: (["CRITICAL","HIGH","MEDIUM","LOW"].index(f.severity.value), f.category)
        )

        for i, f in enumerate(sorted_sec, 1):
            row = i + 1
            _write_row(ws, row, [
                f.severity.value, f.category, f.title,
                f.resource_name, f.resource_type,
                f.description[:500] if f.description else "",
                f.remediation,
            ], alt=(row % 2 == 0))
            sev_cell = ws.cell(row=row, column=1)
            sev_cell.fill = _SEV_FILL.get(f.severity.value, PatternFill())
            sev_cell.font = _SEV_FONT.get(f.severity.value, _bfont())
            sev_cell.alignment = Alignment(horizontal="center", vertical="center")
            ws.cell(row=row, column=6).alignment = Alignment(wrap_text=True, vertical="top")
            ws.cell(row=row, column=7).alignment = Alignment(wrap_text=True, vertical="top")
            ws.row_dimensions[row].height = 18

    # ─────────────────────────────────────────────────────────────────────
    # 7. Cost Recommendations
    # ─────────────────────────────────────────────────────────────────────

    def _build_cost_recommendations(self, wb: Workbook, data: ReportData) -> None:
        """Dedicated Cost Recommendations sheet: grouped one-card-per-service layout."""
        ws = wb.create_sheet("Cost Recommendations")
        ws.sheet_view.showGridLines = False

        TARGET_SERVICES = {"Compute Engine", "Cloud Run", "Cloud SQL"}
        resources = [
            r for r in data.engine_result.resources
            if r.service_name in TARGET_SERVICES and not r.id.startswith("__")
        ]

        num_days = max(1, (data.time_range_end - data.time_range_start).days)
        total_secs   = max(1, (data.time_range_end - data.time_range_start).total_seconds())
        raw_secs     = max(60, int(total_secs) // 1440)
        interval_sec = next((n for n in (60, 300, 600, 900, 1800, 3600) if n >= raw_secs), 3600)

        UPGRADE_TYPES = {"HIGH LOAD", "MEM SATURATED", "OVERLOADED", "SCALE UP"}
        SAVINGS_TYPES = {"IDLE DB", "IDLE SERVICE", "IDLE VM", "IDLE",
                         "UNDERUTILIZED", "OVERPROVISIONED", "LOW TRAFFIC", "LOW USE"}

        # Gather insights and group by (service, name, finding_type)
        from collections import OrderedDict

        def _collect_and_group(type_set: set) -> list:
            """Return list of grouped dicts, one per (service, name, finding_type)."""
            groups: dict = OrderedDict()
            _cr_total_usd    = next((s.total_cost for s in data.cost_by_service
                                     if s.service_description == "Cloud Run"), 0.0)
            _cr_detailed     = data.extra.get("cr_cost_by_service", {}) if hasattr(data, "extra") else {}
            _cr_proportional = _allocate_cr_costs(resources, data.engine_result, _cr_total_usd)
            for resource in resources:
                rm   = data.engine_result.metrics.get(resource.id)
                cfg  = data.engine_result.configs.get(resource.id)
                cfg_label = _excel_config_label(resource.service_name, cfg)
                if resource.service_name == "Cloud Run":
                    _actual_cost = (_cr_detailed.get(resource.name)
                                    or _cr_proportional.get(resource.name, 0.0))
                else:
                    _actual_cost = 0.0
                insights = _generate_resource_insights(
                    resource.service_name, resource.name, rm, cfg, num_days, interval_sec,
                    actual_cost_usd=_actual_cost,
                    cr_total_cost=_cr_total_usd if resource.service_name == "Cloud Run" else 0.0,
                )
                for ins in insights:
                    if not any(ut in ins["type"].upper() for ut in type_set):
                        continue
                    key = (resource.service_name, resource.name, ins["type"])
                    if key not in groups:
                        groups[key] = {
                            "service":   resource.service_name,
                            "name":      resource.name,
                            "region":    resource.region or "",
                            "config":    cfg_label,
                            "finding":   ins["type"],
                            "action":    ins.get("action", ""),
                            "cost_impact":  ins.get("cost_impact", ""),
                            "predicted":    ins.get("predicted_monthly", ""),
                            "incidents": [],   # list of {time_window, peak_pct, dur_str}
                            "worst_detail": ins.get("detail", ""),
                            "worst_peak":   ins.get("peak_pct", 0),
                        }
                    # Accumulate incident periods
                    if ins.get("time_window"):
                        groups[key]["incidents"].append({
                            "time_window": ins["time_window"],
                            "peak_pct":    ins.get("peak_pct", 0),
                            "dur_str":     ins.get("dur_str", ""),
                        })
                    # Track worst incident detail
                    if ins.get("peak_pct", 0) > groups[key]["worst_peak"]:
                        groups[key]["worst_peak"]   = ins["peak_pct"]
                        groups[key]["worst_detail"] = ins.get("detail", "")
            return list(groups.values())

        upgrade_groups = _collect_and_group(UPGRADE_TYPES)
        # Only include savings where there is a real dollar saving (cost_impact starts with "-$")
        savings_groups = [
            g for g in _collect_and_group(SAVINGS_TYPES)
            if g["cost_impact"].lstrip().startswith("-$")
        ]

        # ── Column setup (7 columns — SERVICE first) ─────────────────────
        #  A=Service  B=Resource  C=Region  D=Config  E=Finding
        #  F=High-load periods (bullet list) G=What's happening (detail)
        #  H=Recommended action  I=Cost impact  J=Est. new monthly cost
        COLS = ["Service", "Resource Name", "Region", "Current Config", "Finding",
                "When It Happened", "What Is Happening", "Recommended Action",
                "Cost Impact", "Est. New Monthly Cost"]
        WIDS = [20, 26, 12, 18, 14, 28, 52, 52, 22, 22]
        # Freeze header row (row 3 = first data after title + header)
        ws.freeze_panes = "A4"

        # Apply fixed column widths once
        for col, wid in enumerate(WIDS, 1):
            ws.column_dimensions[get_column_letter(col)].width = wid

        # ── Title banner ─────────────────────────────────────────────────
        ws.merge_cells("A1:J1")
        c = ws["A1"]
        c.value = (
            f"Cost Recommendations  —  {data.project_id}  |  "
            f"{data.time_range_start.strftime('%b %d')} – "
            f"{data.time_range_end.strftime('%b %d, %Y')}  ({num_days}d)"
        )
        c.font      = Font(name="Calibri", size=14, bold=True, color=_C_WHITE)
        c.fill      = PatternFill("solid", fgColor=_C_HEADER_BG)
        c.alignment = Alignment(horizontal="center", vertical="center")
        ws.row_dimensions[1].height = 34

        # ── Summary box ──────────────────────────────────────────────────
        def _parse_cost(ci: str) -> float:
            try:
                return float(ci.replace(",", "").lstrip("+$-").split("/")[0])
            except (ValueError, IndexError):
                return 0.0

        total_upgrade = sum(
            _parse_cost(g["cost_impact"]) for g in upgrade_groups if "+" in g["cost_impact"]
        )
        total_savings = sum(
            _parse_cost(g["cost_impact"]) for g in savings_groups if "-" in g["cost_impact"]
        )
        ws.merge_cells("A2:J2")
        sumcell = ws["A2"]
        sumcell.value = (
            f"Summary:  "
            f"Fix performance ({len(upgrade_groups)} service(s)) — estimated +${total_upgrade:.2f}/month extra.   "
            f"Save money ({len(savings_groups)} service(s)) — estimated savings of ${total_savings:.2f}/month."
        )
        sumcell.font      = Font(name="Calibri", size=10, bold=True, color="FF1A237E")
        sumcell.fill      = PatternFill("solid", fgColor="FFE8EAF6")
        sumcell.alignment = Alignment(horizontal="left", vertical="center", wrap_text=True, indent=1)
        ws.row_dimensions[2].height = 22

        # ── Section writer ────────────────────────────────────────────────
        def _write_section(start_row: int, title: str, colour: str, groups: list) -> int:
            # Section title bar
            ws.merge_cells(f"A{start_row}:J{start_row}")
            tc = ws[f"A{start_row}"]
            tc.value     = title
            tc.font      = Font(name="Calibri", size=11, bold=True, color=_C_WHITE)
            tc.fill      = PatternFill("solid", fgColor=colour)
            tc.alignment = Alignment(horizontal="left", vertical="center", indent=1)
            ws.row_dimensions[start_row].height = 24

            # Column headers
            hrow = start_row + 1
            for col, hdr in enumerate(COLS, 1):
                cell = ws.cell(row=hrow, column=col, value=hdr)
                cell.font      = _hfont()
                cell.fill      = _hfill()
                cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
                cell.border    = _thin_border()
            ws.row_dimensions[hrow].height = 22

            drow = hrow + 1
            if not groups:
                msg = (
                    "No cost-saving opportunities identified for the current analysis window.  "
                    "This can mean: (1) all services are already right-sized and none are idle, "
                    "(2) services that are idle have no fixed monthly cost (Cloud Run scales to zero "
                    "by default, so there is nothing to save), or "
                    "(3) the analysis window is too short to confirm a persistent underutilisation pattern. "
                    "Try running with a longer range (e.g. --range 30d) to surface more opportunities."
                )
                ws.cell(row=drow, column=1).value = msg
                ws.cell(row=drow, column=1).font  = Font(name="Calibri", size=10, italic=True, color=_C_GRAY)
                ws.cell(row=drow, column=1).alignment = Alignment(wrap_text=True, vertical="top")
                ws.merge_cells(f"A{drow}:J{drow}")
                ws.row_dimensions[drow].height = 44
                return drow + 2

            for g in groups:
                incidents = g.get("incidents", [])

                # Build the "When" cell text: bullet list of periods
                if incidents:
                    if len(incidents) == 1:
                        inc = incidents[0]
                        when_text = inc["time_window"]
                        if inc.get("peak_pct"):
                            when_text += f"  (peak {inc['peak_pct']}%"
                            if inc.get("dur_str"):
                                when_text += f", {inc['dur_str']}"
                            when_text += ")"
                    else:
                        def _dt(tw):
                            p = tw.split()
                            return f"{p[0]} {p[1]}" if len(p) >= 2 else tw[:6]
                        first_date = _dt(incidents[0]["time_window"])
                        last_date  = _dt(incidents[-1]["time_window"])
                        worst_peak = max(inc.get("peak_pct", 0) for inc in incidents)
                        date_range = f"{first_date} – {last_date}" if first_date != last_date else first_date
                        when_text  = f"{len(incidents)} incidents  |  {date_range}  |  Peak: {worst_peak}%"
                elif g.get("time_window", ""):
                    when_text = g["time_window"]
                else:
                    when_text = "See detail"

                alt = drow % 2 == 0
                _write_row(ws, drow, [
                    g["service"], g["name"], g["region"], g["config"], g["finding"],
                    when_text,
                    g["worst_detail"],
                    g["action"],
                    g["cost_impact"],
                    g["predicted"],
                ], alt=alt)

                # Finding badge colour on col E
                _colour_finding_cell(ws.cell(row=drow, column=5), g["finding"])

                # Wrap + top-align text columns
                for col in (6, 7, 8):
                    ws.cell(row=drow, column=col).alignment = Alignment(
                        wrap_text=True, vertical="top"
                    )

                # Auto row height — single-line summary now
                ws.row_dimensions[drow].height = 52
                drow += 1

            return drow + 1

        cur_row = 4
        cur_row = _write_section(
            cur_row,
            "SECTION 1 — Performance Issues: Services Under Pressure (Upgrading Will Cost More)",
            "FFC62828",
            upgrade_groups,
        )
        cur_row = _write_section(
            cur_row,
            "SECTION 2 — Cost Savings: Resources You Can Downsize or Remove",
            "FF2E7D32",
            savings_groups,
        )

    # ─────────────────────────────────────────────────────────────────────
    # 8. Billing (Overview + SKU Detail)
    # ─────────────────────────────────────────────────────────────────────

    def _build_billing(self, wb: Workbook, data: ReportData) -> None:
        ws = wb.create_sheet("Billing")
        ws.sheet_view.showGridLines = False
        ws.freeze_panes = "A3"
        cmp = getattr(data, "three_month_comparison", None)

        # ══ TABLE 1: Cost by Service ══════════════════════════════════════
        _section_title(ws, 1, "A", "Cost by Service — Current Period")
        hdrs = ["Service", "Cost", "Prior Period Cost", "Change ($)", "Change (%)", "Trend"]
        wids = [35, 18, 18, 16, 14, 14]
        _set_header_row(ws, 2, hdrs, wids)

        row = 3
        if cmp:
            trends = sorted(cmp.service_trends, key=lambda t: -t.cost_current)
            _SKIP_SVCS = {"Invoice"}
            for t in trends:
                if (t.cost_current < 0.005 and t.cost_prior < 0.005) or t.service in _SKIP_SVCS:
                    continue
                trend_lbl = ("▲ Rising" if t.delta_usd > 0.01
                             else ("▼ Reduced" if t.delta_usd < -0.01 else "— Stable"))
                _write_row(ws, row, [
                    t.service, t.cost_current, t.cost_prior,
                    t.delta_usd, f"{t.delta_pct:+.1f}%", trend_lbl,
                ], alt=(row % 2 == 0))
                for col in (2, 3, 4):
                    ws.cell(row=row, column=col).number_format = '"$"#,##0.00'
                trend_cell = ws.cell(row=row, column=6)
                if t.delta_usd > 0.01:
                    trend_cell.font = Font(name="Calibri", size=10, bold=True, color=_C_RED)
                elif t.delta_usd < -0.01:
                    trend_cell.font = Font(name="Calibri", size=10, bold=True, color=_C_GREEN)
                row += 1
        else:
            for svc in data.cost_by_service:
                _write_row(ws, row, [svc.service_description, svc.total_cost, "N/A", "N/A", "N/A", "N/A"],
                           alt=(row % 2 == 0))
                ws.cell(row=row, column=2).number_format = '"$"#,##0.00'
                row += 1

        # ── Period comparison summary (right side, column H) ──
        if cmp:
            _section_title(ws, 1, "H", "Period-over-Period Summary")
            ws.column_dimensions["H"].width = 28
            ws.column_dimensions["I"].width = 18
            _set_header_row_at(ws, 2, ["Metric", "Value"], [28, 18], start_col=8)
            summary_rows = [
                ("Current Period",           fmt_currency(cmp.total_cost_current)),
                ("* Current Period Note",    "Includes charges up to yesterday — GCP Console display typically lags 1–2 days behind BigQuery"),
                ("Prior Period",             fmt_currency(cmp.total_cost_prior)),
                ("* Prior Period Note",      "BigQuery billing may not yet include all finalized adjustments — may differ from GCP Console"),
                ("Net Change ($)",           fmt_currency(cmp.delta_usd)),
                ("Net Change (%)",           f"{cmp.delta_pct:+.1f}%"),
                ("Current Period Label",     cmp.current_label),
                ("Prior Period Label",       cmp.prior_label),
                ("Rising Services",          len(cmp.rising)),
                ("Falling Services",         len(cmp.falling)),
            ]
            for i, (label, val) in enumerate(summary_rows, 3):
                alt = i % 2 == 0
                is_note = label.startswith("*")
                for col, v in ((8, label), (9, val)):
                    cell = ws.cell(row=i, column=col, value=v)
                    if is_note:
                        cell.font   = Font(size=8, italic=True, color="9E9E9E")
                    else:
                        cell.font   = _bfont()
                    cell.border = _thin_border()
                    if alt and not is_note:
                        cell.fill = PatternFill("solid", fgColor=_C_ALT)

        # ── Cost optimisation recommendations ──
        rec_savings = sorted(
            [r for r in data.engine_result.recommendations if r.estimated_savings_usd > 0],
            key=lambda r: -r.estimated_savings_usd
        )
        if rec_savings:
            rec_start = row + 2
            _section_title(ws, rec_start, "A", "Cost Optimisation Recommendations")
            _set_header_row(ws, rec_start + 1,
                            ["Priority", "Service", "Resource", "Recommendation", "Est. Monthly Savings"],
                            [11, 22, 24, 55, 20])
            for i, rec in enumerate(rec_savings, rec_start + 2):
                _write_row(ws, i, [
                    rec.priority.value, rec.service_name, rec.resource_id,
                    rec.title, rec.estimated_savings_usd
                ], alt=(i % 2 == 0))
                pri_cell = ws.cell(row=i, column=1)
                pri_cell.fill = _PRI_FILL.get(rec.priority.value, PatternFill())
                pri_cell.font = _PRI_FONT.get(rec.priority.value, _bfont())
                pri_cell.alignment = Alignment(horizontal="center", vertical="center")
                ws.cell(row=i, column=5).number_format = '"$"#,##0.00'
                row = i  # track last written row

        # ══ TABLE 2: SKU Detail ═══════════════════════════════════════════
        sku_start = row + 3
        _section_title(ws, sku_start, "A", "Billing Detail by SKU")

        sku_hdrs = ["#", "Service", "SKU ID", "SKU Description", "Cost (Period)", "Currency", "% of Total"]
        sku_wids = [5,   28,        20,        50,                 18,              10,         12]
        # Write header cells manually and only widen columns where SKU table needs more than
        # the Cost by Service table already set — preserves Cost table's own column proportions.
        for col, header in enumerate(sku_hdrs, 1):
            cell = ws.cell(row=sku_start + 1, column=col, value=header)
            cell.font = _hfont()
            cell.fill = _hfill()
            cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
            cell.border = _thin_border()
        for col, sw in enumerate(sku_wids, 1):
            letter = get_column_letter(col)
            current = ws.column_dimensions[letter].width or 0
            if sw > current:
                ws.column_dimensions[letter].width = sw

        total = data.total_cost_usd or 1
        sorted_skus = sorted(data.cost_by_sku, key=lambda s: -s.total_cost)

        for idx, sku in enumerate(sorted_skus, 1):
            sku_row = sku_start + 1 + idx
            pct = (sku.total_cost / total * 100) if total else 0
            _write_row(ws, sku_row, [
                idx,
                sku.service_description,
                sku.sku_id,
                sku.sku_description,
                sku.total_cost,
                sku.currency,
                f"{pct:.2f}%",
            ], alt=(idx % 2 == 0))
            ws.cell(row=sku_row, column=5).number_format = '"$"#,##0.0000'
            cost_cell = ws.cell(row=sku_row, column=5)
            if sku.total_cost > total * 0.15:
                cost_cell.font = Font(name="Calibri", size=10, bold=True, color=_C_RED)
            elif sku.total_cost > total * 0.05:
                cost_cell.font = Font(name="Calibri", size=10, bold=True, color=_C_AMBER)

        # Total row
        total_row = sku_start + 1 + len(sorted_skus) + 1
        ws.cell(row=total_row, column=2).value = "TOTAL"
        ws.cell(row=total_row, column=2).font  = Font(name="Calibri", size=10, bold=True)
        ws.cell(row=total_row, column=5).value = data.total_cost_usd
        ws.cell(row=total_row, column=5).number_format = '"$"#,##0.0000'
        ws.cell(row=total_row, column=5).font  = Font(name="Calibri", size=10, bold=True)
        ws.cell(row=total_row, column=7).value = "100.00%"
        ws.cell(row=total_row, column=7).font  = Font(name="Calibri", size=10, bold=True)


# ─── Deep-analysis helpers ────────────────────────────────────────────────────

# Cloud SQL tier pricing (name, vcpu_quota, ram_gb, approx_monthly_usd, display_cpu, display_ram)
# display_cpu / display_ram match what GCP Console shows.
# db-f1-micro and db-g1-small are shared-core: GCP Console shows "1 vCPU (shared)".
# RAM is shown in MB for sub-1 GB tiers to match Console precision.
_SQL_TIERS_DATA = [
    ("db-f1-micro",        0.2,  0.6,    7.67,  "1 (shared)",  "614 MB"),
    ("db-g1-small",        0.5,  1.7,   25.55,  "1 (shared)",  "1.7 GB"),
    ("db-n1-standard-1",   1,    3.75,  46.96,  "1",           "3.75 GB"),
    ("db-n1-standard-2",   2,    7.5,   93.93,  "2",           "7.5 GB"),
    ("db-n1-standard-4",   4,    15,   187.86,  "4",           "15 GB"),
    ("db-n1-standard-8",   8,    30,   375.71,  "8",           "30 GB"),
    ("db-n1-standard-16",  16,   60,   751.42,  "16",          "60 GB"),
]
_SQL_TIER_MAP = {
    t[0]: {"vcpu": t[1], "ram_gb": t[2], "monthly_usd": t[3],
           "display_cpu": t[4], "display_ram": t[5]}
    for t in _SQL_TIERS_DATA
}
_SQL_TIER_SEQUENCE = [t[0] for t in _SQL_TIERS_DATA]

# Cloud Run per-unit pricing (us-central1 rates)
_CR_CPU_PER_VCPU_SEC = 0.00002400
_CR_MEM_PER_GIB_SEC  = 0.00000250

# Rough Compute Engine monthly cost for common types
_CE_MONTHLY = {
    "e2-micro": 6.11, "e2-small": 12.23, "e2-medium": 24.46,
    "e2-standard-2": 48.91, "e2-standard-4": 97.82, "e2-standard-8": 195.64,
    "n1-standard-1": 24.27, "n1-standard-2": 48.54, "n1-standard-4": 97.09,
    "n2-standard-2": 58.86, "n2-standard-4": 117.73, "n2-standard-8": 235.46,
}


def _fmt_duration(minutes: int) -> str:
    """Convert a minute count to a tidy human-readable string."""
    if minutes < 60:
        return f"~{minutes} min"
    hours = minutes / 60
    if hours == int(hours):
        return f"~{int(hours)} hr"
    return f"~{hours:.1f} hr"


def _buckets(p: dict, interval_min: int) -> int:
    """Number of metric buckets covered by a sustained period."""
    span_min = int((p["end"] - p["start"]).total_seconds() / 60)
    return max(1, span_min // interval_min)


def _find_periods(timestamps, values, threshold: float, min_buckets: int = 2) -> list:
    """Return contiguous runs where value >= threshold, sorted by peak value desc."""
    if not timestamps or not values:
        return []
    # Ensure ascending order — Cloud Monitoring can return newest-first
    pairs = sorted(zip(timestamps, values), key=lambda x: x[0])
    timestamps = [p[0] for p in pairs]
    values     = [p[1] for p in pairs]
    periods, in_period, start = [], False, 0
    for i, (ts, v) in enumerate(zip(timestamps, values)):
        if v >= threshold:
            if not in_period:
                in_period, start = True, i
        else:
            if in_period:
                if i - start >= min_buckets:
                    w = values[start:i]
                    periods.append({"start": timestamps[start], "end": timestamps[i - 1],
                                    "peak": max(w), "avg": sum(w) / len(w)})
                in_period = False
    if in_period and len(timestamps) - start >= min_buckets:
        w = values[start:]
        periods.append({"start": timestamps[start], "end": timestamps[-1],
                        "peak": max(w), "avg": sum(w) / len(w)})
    periods.sort(key=lambda p: -p["peak"])
    return periods


def _fmt_period(p: dict) -> str:
    s, e = p["start"], p["end"]
    if s.date() == e.date():
        return f"{s.strftime('%b %d')} {s.strftime('%H:%M')}–{e.strftime('%H:%M')} UTC"
    return f"{s.strftime('%b %d %H:%M')} – {e.strftime('%b %d %H:%M')} UTC"


def _parse_cr_cpu(cfg) -> float:
    if not cfg:
        return 1.0
    containers = (cfg.raw.get("template") or {}).get("containers") or []
    limits = (containers[0] or {}).get("resources", {}).get("limits", {}) if containers else {}
    s = limits.get("cpu", "1")
    try:
        return float(s[:-1]) / 1000 if s.endswith("m") else float(s)
    except Exception:
        return 1.0


def _parse_cr_mem_gib(cfg) -> float:
    if not cfg:
        return 0.5
    containers = (cfg.raw.get("template") or {}).get("containers") or []
    limits = (containers[0] or {}).get("resources", {}).get("limits", {}) if containers else {}
    s = limits.get("memory", "512Mi")
    try:
        if s.endswith("Gi") or s.endswith("G"): return float(s[:-2])
        if s.endswith("Mi") or s.endswith("M"): return float(s[:-2]) / 1024
    except Exception:
        pass
    return 0.5


def _cr_monthly(vcpu: float, mem_gib: float, req_per_sec: float) -> float:
    """Rough Cloud Run monthly cost based on request rate."""
    if req_per_sec <= 0:
        return 0.0
    # assume avg 200ms request, 80 req/s max per vCPU concurrency
    active_frac = min(1.0, req_per_sec * 0.20 / max(1, vcpu * 80))
    secs_mo = 30 * 86400
    return ((vcpu * active_frac * secs_mo * _CR_CPU_PER_VCPU_SEC) +
            (mem_gib * active_frac * secs_mo * _CR_MEM_PER_GIB_SEC))


def _estimate_custom_sql_monthly(tier: str) -> float:
    """Estimate monthly cost for db-custom-{vcpu}-{ram_mb} tiers (compute only)."""
    # Format: db-custom-1-3840 → 1 vCPU, 3840 MB
    parts = tier.split("-")
    if len(parts) >= 4 and parts[0] == "db" and parts[1] == "custom":
        try:
            vcpu   = int(parts[2])
            ram_gb = int(parts[3]) / 1024
            # Cloud SQL per-second pricing (us-central1): $0.0413/vCPU/hr, $0.0070/GB/hr
            return round(vcpu * 0.0413 * 730 + ram_gb * 0.0070 * 730, 2)
        except (ValueError, IndexError):
            pass
    return 0.0


def _colour_finding_cell(cell, finding_type: str) -> None:
    t = finding_type.upper()
    if "IDLE" in t:
        cell.fill = PatternFill("solid", fgColor="FFF3E5F5")
        cell.font = Font(name="Calibri", size=10, bold=True, color="FF6A1B9A")
    elif "HIGH LOAD" in t or "SCALE UP" in t or "OVERLOAD" in t:
        cell.fill = PatternFill("solid", fgColor="FFFFE0E0")
        cell.font = Font(name="Calibri", size=10, bold=True, color=_C_RED)
    elif "ELEVATED" in t or "UNDERUTIL" in t or "OVERPROV" in t or "LOW UTIL" in t:
        cell.fill = PatternFill("solid", fgColor="FFFFF8E1")
        cell.font = Font(name="Calibri", size=10, bold=True, color=_C_AMBER)
    elif "HEALTHY" in t or "NO ISSUES" in t:
        cell.fill = PatternFill("solid", fgColor="FFE8F5E9")
        cell.font = Font(name="Calibri", size=10, bold=True, color=_C_GREEN)
    else:
        cell.fill = PatternFill("solid", fgColor="FFF5F5F5")
        cell.font = Font(name="Calibri", size=10, color=_C_GRAY)
    cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)


def _allocate_cr_costs(resources, engine_result, cr_total_usd: float) -> dict[str, float]:
    """
    Distribute the total Cloud Run bill proportionally across individual services.

    Weight = total requests served (best proxy for Cloud Run billing since Cloud Run
    bills primarily per-request CPU and memory seconds).  Falls back to avg CPU
    utilisation when no request data exists.  Returns {service_name: estimated_usd}.
    """
    if cr_total_usd <= 0:
        return {}
    weights: dict[str, float] = {}
    for r in resources:
        if r.service_name != "Cloud Run":
            continue
        rm  = engine_result.metrics.get(r.id)
        req = rm.get("request_count") if rm else None
        cpu = rm.get("cpu_utilization") if rm else None
        if req and not req.is_empty and req.total > 0:
            weights[r.name] = float(req.total)
        elif cpu and not cpu.is_empty and cpu.avg_val > 0:
            # No request data — use avg CPU as a relative proxy
            weights[r.name] = float(cpu.avg_val)
        else:
            weights[r.name] = 0.0
    total_w = sum(weights.values())
    if total_w <= 0:
        # No signal at all — distribute equally
        n = len(weights)
        return {name: cr_total_usd / n for name in weights} if n else {}
    return {name: cr_total_usd * (w / total_w) for name, w in weights.items()}


def _generate_resource_insights(svc: str, name: str, rm, cfg, num_days: int,
                                  interval_sec: int,
                                  actual_cost_usd: float = 0.0,
                                  cr_total_cost: float = 0.0) -> list:
    """
    Build a list of insight dicts for one resource. Each dict keys:
    type, time_window, detail, action, cost_impact, predicted_monthly
    """
    interval_min = max(1, interval_sec // 60)
    insights = []

    if not rm:
        return [{"type": "NO DATA",
                 "detail": "No monitoring metrics returned for this resource.",
                 "action": "Verify Cloud Monitoring API is enabled and the resource exists.",
                 "cost_impact": "", "predicted_monthly": ""}]

    cpu  = rm.get("cpu_utilization")
    mem  = rm.get("memory_utilization")
    req  = rm.get("request_count")
    conn = rm.get("connections")

    # ── Cloud SQL ──────────────────────────────────────────────────────────────
    if svc == "Cloud SQL":
        tier     = (cfg.raw.get("settings", {}).get("tier", "") if cfg else "") or ""
        tier_idx = _SQL_TIER_SEQUENCE.index(tier) if tier in _SQL_TIER_SEQUENCE else -1
        cur_info = _SQL_TIER_MAP.get(tier, {})
        cur_mo   = cur_info.get("monthly_usd", 0)
        if cur_mo == 0 and tier:
            cur_mo = _estimate_custom_sql_monthly(tier)  # handle db-custom-N-M tiers

        no_conn = not conn or conn.is_empty or conn.avg_val < 0.5

        # Idle
        if cpu and not cpu.is_empty and cpu.avg_val < 0.02 and no_conn:
            insights.append({
                "type": "IDLE DB",
                "time_window": f"Entire {num_days}-day window",
                "detail": (
                    f"This database ('{name}') has been running for {num_days} days "
                    "but has had almost no activity — the CPU is near zero and there "
                    "are no active connections. It is like leaving a server room light "
                    "on in an empty building: you are paying for it even though nobody is using it."
                ),
                "action": (
                    f"Stop or delete this Cloud SQL instance to stop paying the "
                    f"~${cur_mo:.2f}/month fixed fee. If you might need it later, "
                    "stop it (rather than delete) — your data will be preserved but "
                    "the hourly charge stops."
                ),
                "cost_impact": f"-${cur_mo:.2f}/month if stopped",
                "predicted_monthly": f"${cur_mo:.2f}/month (fixed, regardless of usage)",
            })
            return insights

        # Underutilized — can downgrade tier
        if cpu and not cpu.is_empty and cpu.avg_val < 0.10 and cpu.max_val < 0.40 and tier_idx > 0:
            lower_tier = _SQL_TIER_SEQUENCE[tier_idx - 1]
            lower_info = _SQL_TIER_MAP[lower_tier]
            savings    = cur_mo - lower_info["monthly_usd"]
            conn_avg   = conn.avg_val if conn and not conn.is_empty else 0
            insights.append({
                "type": "UNDERUTILIZED",
                "time_window": f"{num_days}-day average",
                "detail": (
                    f"This database is operating well below its capacity — only using "
                    f"{cpu.avg_val*100:.1f}% CPU on average (max {cpu.max_val*100:.1f}%) "
                    f"with about {conn_avg:.0f} active connections over {num_days} days. "
                    f"The current plan ({tier}) is much larger than what this database needs, "
                    "so you are paying for unused capacity."
                ),
                "action": (
                    f"Switch to a smaller database plan: from {tier} down to {lower_tier} "
                    f"({lower_info['vcpu']} CPU core{'s' if lower_info['vcpu'] != 1 else ''}, "
                    f"{lower_info['ram_gb']} GB memory). "
                    "Schedule the switch during a quiet period (e.g. weekend night) "
                    "and check that database queries still run quickly for a day or two afterwards."
                ),
                "cost_impact": f"-${max(0.0, savings):.2f}/month less for this database",
                "predicted_monthly": f"${lower_info['monthly_usd']:.2f}/month for this database",
            })

        # High CPU — look for sustained periods AND recommend upgrade
        if cpu and not cpu.is_empty:
            high_periods = sorted(
                _find_periods(cpu.timestamps, cpu.values, 0.85, min_buckets=2),
                key=lambda x: x["start"]
            )
            for p in high_periods:
                n_buckets = _buckets(p, interval_min)
                dur_min   = n_buckets * interval_min
                dur_str   = _fmt_duration(dur_min)
                insights.append({
                    "type": "HIGH LOAD",
                    "time_window": _fmt_period(p),
                    "peak_pct": int(p["peak"] * 100),
                    "avg_pct":  int(p["avg"]  * 100),
                    "dur_str":  dur_str,
                    "dur_min":  dur_min,
                    "detail": (
                        f"The database was running under heavy load during this period — "
                        f"CPU peaked at {p['peak']*100:.0f}% and averaged {p['avg']*100:.0f}% "
                        f"for about {dur_str}. "
                        "When the database is this busy, queries slow down and your application "
                        "may show errors or become unresponsive for users."
                    ),
                    "action": (
                        (
                            f"Upgrade from {tier} to {_SQL_TIER_SEQUENCE[tier_idx+1]} "
                            f"(more CPU and RAM: {_SQL_TIER_MAP[_SQL_TIER_SEQUENCE[tier_idx+1]]['vcpu']} cores, "
                            f"{_SQL_TIER_MAP[_SQL_TIER_SEQUENCE[tier_idx+1]]['ram_gb']} GB memory). "
                            f"This will increase the monthly database cost by "
                            f"${_SQL_TIER_MAP[_SQL_TIER_SEQUENCE[tier_idx+1]]['monthly_usd']-cur_mo:.2f}. "
                        ) if 0 <= tier_idx < len(_SQL_TIER_SEQUENCE) - 1 else
                        f"Your database is already running on the largest available standard configuration. "
                        f"The recommended next step is to optimise slow-running database queries — "
                        f"even fixing one or two heavy queries can significantly reduce CPU usage. "
                        f"If query optimisation alone is insufficient, contact GCP support to explore "
                        f"a higher-spec custom instance configuration. "
                    ) +
                    "Ask your developer to review slow-running database queries — "
                    "optimising even one slow query can significantly reduce CPU pressure.",
                    "cost_impact": (
                        f"+${_SQL_TIER_MAP[_SQL_TIER_SEQUENCE[tier_idx+1]]['monthly_usd']-cur_mo:.2f}/month for this database alone"
                        if 0 <= tier_idx < len(_SQL_TIER_SEQUENCE) - 1 else
                        "No added cost — query optimisation is free"
                    ),
                    "predicted_monthly": (
                        f"${_SQL_TIER_MAP[_SQL_TIER_SEQUENCE[tier_idx+1]]['monthly_usd']:.2f}/month for this database"
                        if 0 <= tier_idx < len(_SQL_TIER_SEQUENCE) - 1 else
                        f"${cur_mo:.2f}/month (no change — query optimisation has no added cost)"
                    ),
                    "tier_from": tier,
                    "tier_to": (_SQL_TIER_SEQUENCE[tier_idx+1]
                                if 0 <= tier_idx < len(_SQL_TIER_SEQUENCE) - 1 else None),
                })

        # Memory 100%
        if mem and not mem.is_empty and mem.avg_val >= 0.98:
            if 0 <= tier_idx < len(_SQL_TIER_SEQUENCE) - 1:
                next_tier     = _SQL_TIER_SEQUENCE[tier_idx + 1]
                next_info     = _SQL_TIER_MAP[next_tier]
                next_mo       = next_info["monthly_usd"]
                extra_mo      = next_mo - cur_mo
                ci_text   = f"+${extra_mo:.2f}/month for this database alone"
                pred_text = f"${next_mo:.2f}/month for this database"
            else:
                ci_text   = "No standard upgrade tier available — contact GCP support for custom tier options."
                pred_text = f"${cur_mo:.2f}/month (current, no change)"
            insights.append({
                "type": "MEM SATURATED",
                "time_window": f"{num_days}-day average",
                "detail": (
                    f"The database memory is at {mem.avg_val*100:.0f}% — this is normal "
                    "behaviour for databases (MySQL/PostgreSQL fill all available memory with "
                    "frequently used data to speed up queries). This is NOT a crash warning. "
                    "However on a small plan it means less data can be cached, which can slow "
                    "down queries that work with large amounts of data."
                ),
                "action": (
                    (f"If queries feel slow, consider upgrading to {_SQL_TIER_SEQUENCE[tier_idx+1]} "
                     f"which provides more memory ({_SQL_TIER_MAP[_SQL_TIER_SEQUENCE[tier_idx+1]]['ram_gb']} GB). "
                     f"This will add +${_SQL_TIER_MAP[_SQL_TIER_SEQUENCE[tier_idx+1]]['monthly_usd']-cur_mo:.2f}/month to this database’s bill. ")
                    if 0 <= tier_idx < len(_SQL_TIER_SEQUENCE) - 1 else ""
                ) + "If performance is acceptable, no action is needed — full memory is not a problem.",
                "cost_impact": ci_text,
                "predicted_monthly": pred_text,
            })

        if not insights:
            insights.append({
                "type": "HEALTHY",
                "time_window": f"{num_days}-day window",
                "detail": (
                    f"CPU avg {cpu.avg_val*100:.1f}%, max {cpu.max_val*100:.1f}%, "
                    f"avg {conn.avg_val if (conn and not conn.is_empty) else 0:.0f} connections. "
                    "Database is healthy. No configuration changes required."
                ),
                "action": "No action required.",
                "cost_impact": "—",
                "predicted_monthly": f"${cur_mo:.2f}/month (fixed)",
            })

    # ── Cloud Run ──────────────────────────────────────────────────────────────
    elif svc == "Cloud Run":
        cpu_limit = _parse_cr_cpu(cfg)
        mem_gib   = _parse_cr_mem_gib(cfg)
        req_per_sec = (req.total / (num_days * 86400)) if (req and not req.is_empty) else 0
        # Prefer actual billing cost (requires Detailed Usage Cost export).
        # When unavailable (standard export), fall back to the synthetic estimate.
        # NOTE: The synthetic formula is only a rough guess; the total Cloud Run bill
        #       is the ground truth available from cost_by_service.
        _have_actual = actual_cost_usd > 0
        cur_mo = actual_cost_usd if _have_actual else _cr_monthly(cpu_limit, mem_gib, req_per_sec)
        # Whether the cost figure is from the billing export (exact) or proportional estimate
        _is_est = _have_actual and cr_total_cost > 0  # proportional path
        _cur_pfx = "~" if _is_est else ("~" if not _have_actual else "")

        def _cr_cur_label() -> str:
            if _is_est:
                return f"~${cur_mo:.2f}/month for this service (est. share of ${cr_total_cost:.2f} Cloud Run total)"
            if _have_actual:
                return f"${cur_mo:.2f}/month for this service"
            return f"~${cur_mo:.2f}/month for this service (rough estimate)"
        has_traffic = req and not req.is_empty and req.total > 0
        has_cpu     = cpu and not cpu.is_empty and cpu.max_val > 0.005

        # Idle
        if not has_traffic and not has_cpu:
            insights.append({
                "type": "IDLE SERVICE",
                "time_window": f"Entire {num_days}-day window",
                "detail": (
                    f"Zero requests and zero CPU activity for {num_days} days. "
                    "Cloud Monitoring only emits data when traffic is served — absence of any "
                    "data means this service has had no invocations at all."
                ),
                "action": (
                    "Delete this Cloud Run service. If min-instances > 0, that incurs standby "
                    "charges even without traffic. Deletion eliminates all costs."
                ),
                "cost_impact": "Eliminates standby charges",
                "predicted_monthly": "$0.00 with scale-to-zero; standby charges if min-instances > 0",
            })
            return insights

        # High CPU — sustained periods
        if cpu and not cpu.is_empty and cpu.timestamps:
            high_periods = sorted(
                _find_periods(cpu.timestamps, cpu.values, 0.90, min_buckets=2),
                key=lambda x: x["start"]
            )
            new_cpu = max(cpu_limit * 2, cpu_limit + 1)
            # Estimate upgraded cost. When _have_actual (from billing export or proportional),
            # scale proportionally: doubling CPU ≈ doubles cost.
            # Pure formula fallback (no billing data at all).
            if _have_actual:
                new_mo = cur_mo * (new_cpu / max(cpu_limit, 0.001))
                extra  = max(0.0, new_mo - cur_mo)
                _est_note = " (est.)" if _is_est else ""
                ci_text   = (
                    f"Upgrading from {cpu_limit:.0f} to {new_cpu:.0f} vCPU will add "
                    f"~${extra:.2f}/month to your Cloud Run bill{_est_note}"
                )
                pred_text = f"~${new_mo:.2f}/month total for this service after upgrade{_est_note}"
            else:
                _secs_mo = 30 * 86400
                _cur_af  = min(1.0, req_per_sec * 0.20 / max(1.0, cpu_limit * 80))
                new_mo   = ((new_cpu * _cur_af * _secs_mo * _CR_CPU_PER_VCPU_SEC) +
                            (mem_gib * _cur_af * _secs_mo * _CR_MEM_PER_GIB_SEC))
                extra    = max(0.0, new_mo - cur_mo)
                ci_text   = (
                    f"Upgrading from {cpu_limit:.0f} to {new_cpu:.0f} vCPU will add "
                    f"~${extra:.2f}/month to your Cloud Run bill (formula est.)"
                )
                pred_text = f"~${new_mo:.2f}/month total for this service (formula est.)"
            for p in high_periods:
                n_buckets = _buckets(p, interval_min)
                dur_min   = n_buckets * interval_min
                dur_str   = _fmt_duration(dur_min)
                insights.append({
                    "type": "HIGH LOAD",
                    "time_window": _fmt_period(p),
                    "peak_pct": int(p["peak"] * 100),
                    "avg_pct":  int(p["avg"]  * 100),
                    "dur_str":  dur_str,
                    "dur_min":  dur_min,
                    "detail": (
                        f"The service was running at or near full capacity — CPU peaked at "
                        f"{p['peak']*100:.0f}% and averaged {p['avg']*100:.0f}% during this "
                        f"period (about {dur_str}). The service currently has {cpu_limit:g} CPU "
                        f"core{'s' if cpu_limit != 1 else ''} allocated. When the CPU is maxed out, "
                        "the system cannot keep up with incoming requests — users may experience "
                        "slower responses or intermittent errors during these busy periods."
                    ),
                    "action": (
                        f"Give the service more processing power: increase from {cpu_limit:.0f} to "
                        f"{new_cpu:.0f} CPU cores. Watch performance for a week — if CPU settles "
                        f"below 60%, you can safely scale back to {cpu_limit:.0f} cores to save money. "
                        "Also review the maximum number of allowed instances so the service can "
                        "automatically handle more visitors during busy periods."
                    ),
                    "cost_impact": ci_text,
                    "predicted_monthly": pred_text,
                    "cpu_from": cpu_limit,
                    "cpu_to":   new_cpu,
                })

        # Low traffic + low CPU → overprovisioned
        if (cpu and not cpu.is_empty and cpu.avg_val < 0.05
                and has_traffic and cpu_limit >= 2):
            half_cpu = max(1.0, cpu_limit / 2)
            if _have_actual:
                half_mo  = cur_mo * (half_cpu / max(cpu_limit, 0.001))
                savings  = max(0.0, cur_mo - half_mo)
                _est_note = " (est.)" if _is_est else ""
                _savl    = f"-~${savings:.2f}/month less for this service{_est_note}"
                _predl   = f"~${half_mo:.2f}/month for this service{_est_note}"
            else:
                half_mo = _cr_monthly(half_cpu, mem_gib, req_per_sec)
                savings = max(0.0, cur_mo - half_mo)
                _savl   = f"-~${savings:.2f}/month less for this service (formula est.)"
                _predl  = f"~${half_mo:.2f}/month for this service (formula est.)"
            if savings >= 0.01:
                req_day = req.total / num_days if req and not req.is_empty else 0
                insights.append({
                    "type": "OVERPROVISIONED",
                    "time_window": f"{num_days}-day average",
                    "detail": (
                        f"This service is only using {cpu.avg_val*100:.1f}% of its allocated CPU "
                        f"on average, yet it has {cpu_limit:.0f} CPU cores reserved "
                        f"({int(req.total):,} requests over {num_days} days, {req_day:.0f}/day). "
                        "It is like renting a 10-lane highway for traffic that only uses 1 lane."
                    ),
                    "action": (
                        f"Reduce the CPU allocation from {cpu_limit:.0f} to {half_cpu:.0f} cores. "
                        "Cloud Run only charges for CPU while it is actively handling requests, "
                        "so reducing the allocation directly lowers the cost per request. "
                        "Test normal usage afterwards to confirm performance is still acceptable."
                    ),
                    "cost_impact": _savl,
                    "predicted_monthly": _predl,
                })

        # Low traffic (rarely used)
        if has_traffic and req and not req.is_empty:
            req_day = req.total / num_days
            if req_day < 10:
                _predl_lt = (
                    _cr_cur_label() if _have_actual
                    else (f"Cloud Run total: ${cr_total_cost:.2f}/month (scale-to-zero minimises this service's share)" if cr_total_cost > 0
                    else f"~${cur_mo:.2f}/month (minimal if scale-to-zero)")
                )
                insights.append({
                    "type": "LOW TRAFFIC",
                    "time_window": f"{num_days}-day total",
                    "detail": (
                        f"Service received only {int(req.total):,} requests over {num_days} days "
                        f"({req_day:.1f}/day). Very low usage. "
                        "Consider merging with another service or disabling if no longer needed."
                    ),
                    "action": (
                        "Ensure min-instances = 0 (scale to zero) to avoid standby charges. "
                        "Review if this service can be consolidated with another endpoint."
                    ),
                    "cost_impact": "Near $0 with scale-to-zero",
                    "predicted_monthly": _predl_lt,
                })

        if not insights and has_traffic:
            req_day = (req.total / num_days) if req and not req.is_empty else 0
            insights.append({
                "type": "HEALTHY",
                "time_window": f"{num_days}-day window",
                "detail": (
                    f"CPU avg {cpu.avg_val*100:.1f}%, max {cpu.max_val*100:.1f}%. "
                    f"{int(req.total):,} requests ({req_day:.0f}/day). "
                    "Service is operating within normal parameters."
                ),
                "action": "No action required. Continue monitoring.",
                "cost_impact": "—",
                "predicted_monthly": _cr_cur_label(),
            })

    # ── Compute Engine ─────────────────────────────────────────────────────────
    elif svc == "Compute Engine":
        machine = (cfg.raw.get("machineType", "").rsplit("/", 1)[-1]) if cfg else ""
        cur_mo  = _CE_MONTHLY.get(machine, 0)

        if not cpu or cpu.is_empty:
            insights.append({"type": "NO DATA",
                              "detail": "No CPU metrics found for this VM.",
                              "action": "Verify VM is running and Cloud Monitoring agent is installed.",
                              "cost_impact": "", "predicted_monthly": ""})
        elif cpu.avg_val < 0.02:
            insights.append({
                "type": "IDLE VM",
                "time_window": f"Entire {num_days}-day window",
                "detail": (
                    f"This server ({machine}) has been switched on for {num_days} days "
                    f"but is barely being used — average CPU is {cpu.avg_val*100:.1f}% "
                    f"(max {cpu.max_val*100:.1f}%). You are paying for a running server "
                    "that is doing almost nothing."
                ),
                "action": (
                    f"Stop or delete this server to save ~${cur_mo:.2f}/month. "
                    "Stopping preserves the data on the disk (and avoids data loss) "
                    "but stops the hourly compute charge. Delete only if you are certain "
                    "the server and its data are no longer needed."
                ),
                "cost_impact": f"-${cur_mo:.2f}/month if stopped",
                "predicted_monthly": f"${cur_mo:.2f}/month (current); $0 if stopped",
            })
        elif cpu.avg_val < 0.10:
            insights.append({
                "type": "UNDERUTILIZED",
                "time_window": f"{num_days}-day average",
                "detail": (
                    f"This server ({machine}) is running well below its capacity — "
                    f"average CPU is only {cpu.avg_val*100:.1f}% (max {cpu.max_val*100:.1f}%) "
                    f"over {num_days} days. You are paying for a larger server than you need."
                ),
                "action": (
                    "Switch to a smaller server type with half the CPU cores to reduce cost. "
                    "Alternatively, if this server size is intentional for future growth, "
                    "consider a 1-year commitment discount which gives ~30% off the monthly bill. "
                    "Plan any resize during a low-traffic maintenance window."
                ),
                "cost_impact": "~30–50% reduction depending on target type",
                "predicted_monthly": f"${cur_mo:.2f}/month (current)",
            })
        else:
            # Check for high-load periods
            if cpu.timestamps:
                high_periods = sorted(
                    _find_periods(cpu.timestamps, cpu.values, 0.90, min_buckets=2),
                    key=lambda x: x["start"]
                )
                for p in high_periods:
                    n_buckets = _buckets(p, interval_min)
                    dur_min   = n_buckets * interval_min
                    dur_str   = _fmt_duration(dur_min)
                    insights.append({
                        "type": "HIGH LOAD",
                        "time_window": _fmt_period(p),
                        "peak_pct": int(p["peak"] * 100),
                        "avg_pct":  int(p["avg"]  * 100),
                        "dur_str":  dur_str,
                        "dur_min":  dur_min,
                        "detail": (
                            f"This server ({machine}) was running under heavy CPU load — "
                            f"it peaked at {p['peak']*100:.0f}% and stayed high for about {dur_str}. "
                            "When a server is consistently overloaded, running applications "
                            "can become sluggish or unresponsive for users."
                        ),
                        "action": (
                            "Upgrade to a larger server type with more CPU cores (double the current size). "
                            "After upgrading, if CPU stays below 60% for a week, "
                            "you can consider scaling back down to save on costs."
                        ),
                        "cost_impact": f"~+${cur_mo:.2f}/month for this server (upgrade typically doubles the server cost)",
                        "predicted_monthly": f"~${cur_mo * 2:.2f}/month for this server after upgrade",
                    })
            if not insights:
                insights.append({
                    "type": "HEALTHY",
                    "time_window": f"{num_days}-day window",
                    "detail": (
                        f"VM ({machine}) operating normally. "
                        f"CPU avg {cpu.avg_val*100:.1f}%, max {cpu.max_val*100:.1f}%."
                    ),
                    "action": (
                        "No resize needed. Consider 1-year Committed Use Discount (~30% savings) "
                        f"if this VM will run for 12+ months."
                    ),
                    "cost_impact": f"~-${cur_mo*0.30:.2f}/month with 1-yr CUD",
                    "predicted_monthly": f"${cur_mo:.2f}/month (current)",
                })

    if not insights:
        insights.append({"type": "HEALTHY",
                         "detail": f"No issues detected over the {num_days}-day window.",
                         "action": "No action required.",
                         "cost_impact": "—", "predicted_monthly": ""})
    return insights


def _set_header_row_at(ws, row, headers, col_widths, start_col):
    for col, header in enumerate(headers, start_col):
        cell = ws.cell(row=row, column=col, value=header)
        cell.font  = _hfont()
        cell.fill  = _hfill()
        cell.alignment = Alignment(horizontal="center", vertical="center")
        cell.border = _thin_border()
        ws.column_dimensions[get_column_letter(col)].width = col_widths[col - start_col]


def _write_row_at(ws, row, values, start_col, alt=False):
    fill = PatternFill("solid", fgColor=_C_ALT) if alt else None
    for col, val in enumerate(values, start_col):
        cell = ws.cell(row=row, column=col, value=val)
        cell.font  = _bfont()
        cell.alignment = Alignment(vertical="center")
        cell.border = _thin_border()
        if fill:
            cell.fill = fill


def _section_title(ws, row: int, col: str, title: str) -> None:
    cell = ws[f"{col}{row}"]
    cell.value = title
    cell.font  = Font(name="Calibri", size=11, bold=True, color=_C_BLUE)
    ws.row_dimensions[row].height = 16

def _colour_verdict(cell, verdict: str) -> None:
    mapping = {
        "HIGH LOAD":    (PatternFill("solid", fgColor="FFFFE0E0"), Font(name="Calibri", size=10, bold=True, color=_C_RED)),
        "OVERLOADED":   (PatternFill("solid", fgColor="FFCC0000"), Font(name="Calibri", size=10, bold=True, color=_C_WHITE)),
        "IDLE":         (PatternFill("solid", fgColor="FFF3E5F5"), Font(name="Calibri", size=10, bold=True, color="FF6A1B9A")),
        "UNDERUTILIZED":(PatternFill("solid", fgColor="FFFFF3E0"), Font(name="Calibri", size=10, bold=True, color=_C_AMBER)),
        "LOW USE":      (PatternFill("solid", fgColor="FFFFFDE7"), Font(name="Calibri", size=10, bold=True, color="FFF57F17")),
        "HEALTHY":      (PatternFill("solid", fgColor="FFE8F5E9"), Font(name="Calibri", size=10, bold=True, color=_C_GREEN)),
        "MEM FULL":     (PatternFill("solid", fgColor="FFFFFDE7"), Font(name="Calibri", size=10, bold=True, color="FFF57F17")),
        "NO DATA":      (PatternFill("solid", fgColor="FFF5F5F5"), Font(name="Calibri", size=10, color=_C_GRAY)),
    }
    pair = mapping.get(verdict)
    if pair:
        cell.fill, cell.font = pair
    cell.alignment = Alignment(horizontal="center", vertical="center")

def _fmt_cr_cpu(raw: str) -> str:
    """Convert Kubernetes CPU string to human-readable vCPU label.
    '1000m' → '1 vCPU', '500m' → '0.5 vCPU', '2' → '2 vCPU'
    """
    if not raw:
        return ""
    try:
        if raw.endswith("m"):
            vcpu = float(raw[:-1]) / 1000
        else:
            vcpu = float(raw)
        return f"{vcpu:g} vCPU"
    except ValueError:
        return f"{raw} vCPU"


def _fmt_cr_mem(raw: str) -> str:
    """Convert Kubernetes memory string to human-readable label.
    '256Mi' → '256 MiB', '1Gi' → '1 GiB', '8G' → '8 GiB'
    """
    if not raw:
        return ""
    try:
        if raw.endswith("Gi") or raw.endswith("G"):
            suffix = "Gi" if raw.endswith("Gi") else "G"
            gib = float(raw[: -len(suffix)])
            return f"{gib:g} GiB"
        if raw.endswith("Mi") or raw.endswith("M"):
            suffix = "Mi" if raw.endswith("Mi") else "M"
            mib = float(raw[: -len(suffix)])
            # Show as GiB when ≥ 1024 MiB (cleaner display)
            if mib >= 1024:
                return f"{mib / 1024:g} GiB"
            return f"{mib:g} MiB"
        # plain bytes or unrecognised unit — return as-is
        return raw
    except ValueError:
        return raw


def _excel_config_label(svc: str, cfg) -> str:
    if not cfg:
        return ""
    if svc == "Compute Engine":
        return cfg.raw.get("machineType", "").rsplit("/", 1)[-1]
    if svc == "Cloud Run":
        tmpl = cfg.raw.get("template", {}) or {}
        containers = tmpl.get("containers", []) or []
        limits = (containers[0] or {}).get("resources", {}).get("limits", {}) if containers else {}
        cpu = _fmt_cr_cpu(limits.get("cpu", ""))
        mem = _fmt_cr_mem(limits.get("memory", ""))
        return f"{cpu} / {mem}" if (cpu and mem) else (cpu or mem)
    if svc == "Cloud SQL":
        tier = cfg.raw.get("settings", {}).get("tier", "")
        info = _SQL_TIER_MAP.get(tier)
        if info:
            return f"{tier}\n{info['display_cpu']} vCPU  |  {info['display_ram']}"
        # db-custom-N-M  → N vCPU, M MB RAM
        parts = tier.split("-")
        if len(parts) >= 4 and parts[1] == "custom":
            try:
                vcpu = int(parts[2])
                ram_mb = int(parts[3])
                ram_str = f"{ram_mb} MB" if ram_mb < 1024 else f"{round(ram_mb / 1024, 2)} GB"
                return f"{tier}\n{vcpu} vCPU  |  {ram_str}"
            except ValueError:
                pass
        return tier
    return ""


def _excel_metric_specs(svc: str, rm) -> list:
    """
    Returns list of (label, min_val, avg_val, max_val, current_val, fmt_fn).
    fmt_fn converts a raw float to display string.
    """
    if not rm:
        return []

    def pct(v): return f"{v*100:.1f}%"
    def cnt(v): return f"{v:,.1f}"
    def kbs(v): return f"{v/1024:.1f} KB/s"

    specs = []
    if svc == "Compute Engine":
        for key, label, fn in [
            ("cpu_utilization",  "CPU Utilization",  pct),
            ("network_in_bytes", "Network In",        kbs),
            ("network_out_bytes","Network Out",       kbs),
        ]:
            ts = rm.get(key)
            if ts and not ts.is_empty:
                specs.append((label, ts.min_val, ts.avg_val, ts.max_val, ts.current_val, fn))

    elif svc == "Cloud Run":
        for key, label, fn in [
            ("cpu_utilization",    "CPU Utilization",    pct),
            ("memory_utilization", "Memory Utilization", pct),
            ("instance_count",     "Instance Count",     cnt),
        ]:
            ts = rm.get(key)
            if ts and not ts.is_empty:
                specs.append((label, ts.min_val, ts.avg_val, ts.max_val, ts.current_val, fn))
        req = rm.get("request_count")
        if req and not req.is_empty:
            specs.append(("Total Requests", req.total, req.total, req.total, req.total,
                          lambda v: f"{int(v):,}"))

    elif svc == "Cloud SQL":
        for key, label, fn in [
            ("cpu_utilization",    "CPU Utilization",    pct),
            ("memory_utilization", "Memory Utilization", pct),
            ("disk_utilization",   "Disk Utilization",   pct),
            ("connections",        "Active Connections", cnt),
        ]:
            ts = rm.get(key)
            if ts and not ts.is_empty:
                specs.append((label, ts.min_val, ts.avg_val, ts.max_val, ts.current_val, fn))

    return specs

def _excel_trend_pattern(svc: str, rm, num_days: int, interval_lbl: str) -> str:
    """
    Analyse time-series data for notable patterns and return a human-readable
    trend description. Covers:
    - Sustained high load in the most recent window (e.g. last 12h)
    - Day-of-week pattern (peak day vs trough day)
    - Monotonic increase trend
    - Consistently high (chronic overload)
    """
    from collections import defaultdict

    key_map = {
        "Compute Engine": "cpu_utilization",
        "Cloud Run":      "cpu_utilization",
        "Cloud SQL":      "cpu_utilization",
    }
    ts = rm.get(key_map.get(svc, "cpu_utilization")) if rm else None
    if not ts or ts.is_empty or len(ts.values) < 6:
        return ""

    import numpy as np
    values     = ts.values
    timestamps = ts.timestamps
    n          = len(values)
    patterns   = []

    # 1. Recent sustained load — last 12 data points (last ~12 intervals)
    recent_window = min(12, n)
    recent_vals   = values[-recent_window:]
    recent_avg    = sum(recent_vals) / len(recent_vals)
    recent_high   = sum(1 for v in recent_vals if v >= 0.90)
    if recent_high >= recent_window * 0.75:
        patterns.append(
            f"⚠ Sustained high load: CPU ≥ 90% for {recent_high}/{recent_window} recent "
            f"{interval_lbl} windows (avg {recent_avg*100:.0f}%)"
        )
    elif recent_avg > 0.70:
        patterns.append(
            f"↑ Recent load elevated: avg CPU {recent_avg*100:.0f}% over last "
            f"{recent_window} {interval_lbl} windows"
        )

    # 2. Day-of-week pattern
    by_dow: dict = defaultdict(list)
    for t, v in zip(timestamps, values):
        by_dow[t.strftime("%A")].append(v)
    if len(by_dow) >= 3:
        dow_avgs = {d: sum(vs)/len(vs) for d, vs in by_dow.items()}
        peak_day = max(dow_avgs, key=lambda d: dow_avgs[d])
        low_day  = min(dow_avgs, key=lambda d: dow_avgs[d])
        overall  = sum(values) / n
        if overall > 0.01 and dow_avgs[peak_day] > overall * 1.4:
            patterns.append(
                f"📅 Peak load on {peak_day}s (avg {dow_avgs[peak_day]*100:.0f}%), "
                f"lowest on {low_day}s (avg {dow_avgs[low_day]*100:.0f}%)"
            )

    # 3. Monotonically increasing trend (last third vs first third)
    if n >= 9:
        third  = n // 3
        first  = sum(values[:third]) / third
        last_t = sum(values[-third:]) / third
        if last_t > first * 1.5 and last_t > 0.30:
            patterns.append(
                f"📈 Growing trend: avg CPU went from {first*100:.0f}% → {last_t*100:.0f}% "
                f"over the {num_days}-day window"
            )

    # 4. Chronic overload throughout the window
    high_frac = sum(1 for v in values if v >= 0.80) / n
    if high_frac >= 0.50 and not any("Sustained" in p for p in patterns):
        patterns.append(
            f"🔴 Chronically overloaded: CPU ≥ 80% in {high_frac*100:.0f}% of all "
            f"{interval_lbl} windows over {num_days} days"
        )

    # 5. Peak time
    if ts.peak_time and not patterns:
        patterns.append(
            f"Peak at {ts.peak_time.strftime('%a %b %d, %H:%M UTC')} "
            f"(CPU {ts.max_val*100:.0f}%)"
        )

    return " | ".join(patterns) if patterns else ""
