"""
PDF reporter — professional GCP audit report.

Sections:
  Cover   Title page with key metrics
  1.      Cost Trend Analysis  (current window vs prior equal window)
  2.      Security Issues      (CRITICAL / HIGH only)
  3.      Actionable Recommendations (savings-first, no $0 clutter)
  4.      Service Health & Findings
"""
from __future__ import annotations

import logging
from pathlib import Path
from typing import Optional

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm, mm
from reportlab.platypus import (
    HRFlowable, KeepTogether, PageBreak, Paragraph,
    SimpleDocTemplate, Spacer, Table, TableStyle,
)
from reportlab.graphics.shapes import Drawing, Rect, String, Line
from reportlab.graphics.charts.lineplots import LinePlot
from reportlab.graphics.widgets.markers import makeMarker

from reporting.models import ReportData, PeriodComparison, ServiceTrend
from analyzers.base import Severity, Priority
from utils.formatting import fmt_currency

logger = logging.getLogger(__name__)

# ── Page geometry ──────────────────────────────────────────────────────────────
W, H = A4           # 595.27 x 841.89 pt
ML = MR = 1.8 * cm  # margins
CONTENT_W = W - ML - MR

# ── Brand colours ──────────────────────────────────────────────────────────────
C_BLUE   = colors.HexColor("#1A73E8")
C_NAVY   = colors.HexColor("#0D47A1")
C_DARK   = colors.HexColor("#202124")
C_GRAY   = colors.HexColor("#5F6368")
C_LGRAY  = colors.HexColor("#E8EAED")
C_GREEN  = colors.HexColor("#1E8E3E")
C_RED    = colors.HexColor("#D93025")
C_ORANGE = colors.HexColor("#E37400")
C_AMBER  = colors.HexColor("#F29900")
C_LGREEN = colors.HexColor("#E6F4EA")
C_LRED   = colors.HexColor("#FCE8E6")
C_LYELL  = colors.HexColor("#FEF7E0")
C_LBLUE  = colors.HexColor("#E8F0FE")
C_LBG    = colors.HexColor("#F8F9FA")
C_WHITE  = colors.white

SEV_COLOR = {"CRITICAL": C_RED, "HIGH": C_ORANGE, "MEDIUM": C_AMBER, "LOW": C_GREEN}
SEV_BG    = {"CRITICAL": C_LRED, "HIGH": C_LYELL, "MEDIUM": colors.HexColor("#FFF8E1"), "LOW": C_LGREEN}

# ──────────────────────────────────────────────────────────────────────────────


class PDFReporter:
    """Generates a professional PDF audit report."""

    def __init__(self, output_dir: str | Path = "./reports") -> None:
        self._out = Path(output_dir)
        self._out.mkdir(parents=True, exist_ok=True)

    def generate(self, data: ReportData) -> Path:
        ts = data.report_generated_at.strftime("%Y%m%d_%H%M%S")
        path = self._out / f"opticloud_{data.project_id}_{ts}.pdf"
        s = _build_styles()
        doc = SimpleDocTemplate(
            str(path), pagesize=A4,
            leftMargin=ML, rightMargin=MR,
            topMargin=2.4 * cm, bottomMargin=2.0 * cm,
            title=f"GCP Audit Report — {data.project_id}",
        )
        story: list = []
        story += _cover(data, s)
        story.append(PageBreak())
        story += _section_cost(data, s)
        story.append(PageBreak())
        story += _section_security(data, s)
        story.append(PageBreak())
        story += _section_recommendations(data, s)
        story.append(PageBreak())
        story += _section_findings(data, s)
        doc.build(story, onFirstPage=_page_chrome, onLaterPages=_page_chrome)
        logger.info("PDF written: %s", path)
        return path


# ── Cover page ─────────────────────────────────────────────────────────────────

def _cover(data: ReportData, s: dict) -> list:
    sev  = data.engine_result.findings_by_severity()
    secsev = data.security_findings_by_severity()
    savings = sum(r.estimated_savings_usd
                  for r in data.engine_result.recommendations
                  if r.estimated_savings_usd > 0)
    cmp: Optional[PeriodComparison] = getattr(data, "three_month_comparison", None)

    story = [
        # ── Banner ──────────────────────────────────────────────────────────
        _banner(data),
        Spacer(1, 0.6 * cm),
        # ── Divider ─────────────────────────────────────────────────────────
        HRFlowable(width="100%", thickness=3, color=C_BLUE, spaceAfter=14),
        # ── KPI cards ───────────────────────────────────────────────────────
        _kpi_row(sev, secsev, savings, data, cmp, s),
        Spacer(1, 0.5 * cm),
        HRFlowable(width="100%", thickness=0.5, color=C_LGRAY, spaceAfter=10),
    ]

    # ── Services breakdown table ─────────────────────────────────────────────
    story.append(_section_head("SERVICES OVERVIEW", s))
    rows = [["GCP Service", "Resources", "Findings", "Recs"]]
    for svc in sorted(data.engine_result.resources_by_service):
        res_c   = sum(1 for r in data.engine_result.resources_by_service[svc]
                        if not r.id.startswith("__"))
        find_c  = sum(1 for f in data.engine_result.findings if f.service_name == svc)
        rec_c   = sum(1 for r in data.engine_result.recommendations if r.service_name == svc)
        rows.append([svc, str(res_c), str(find_c), str(rec_c)])
    svc_tbl = Table(rows, colWidths=[CONTENT_W * 0.52, CONTENT_W * 0.16,
                                      CONTENT_W * 0.16, CONTENT_W * 0.16])
    svc_tbl.setStyle(_std_table())
    story.append(svc_tbl)
    return story


def _banner(data: ReportData) -> Table:
    """Full-width dark header with project name and date range."""
    period = (f"{data.time_range_start.strftime('%b %d')} – "
              f"{data.time_range_end.strftime('%b %d, %Y')}")
    generated = data.report_generated_at.strftime("%Y-%m-%d %H:%M UTC")
    inner = Table(
        [[
            Paragraph(
                f'<font color="white" size="20"><b>GCP Audit Report</b></font>',
                ParagraphStyle("_bh", alignment=TA_LEFT, leading=24),
            ),
            Paragraph(
                f'<font color="#8AB4F8" size="9"><b>{data.project_id}</b> — '
                f'{data.project_display_name}<br/>'
                f'Period: {period}<br/>'
                f'Generated: {generated}</font>',
                ParagraphStyle("_bs", alignment=TA_RIGHT, leading=13),
            ),
        ]],
        colWidths=[CONTENT_W * 0.48, CONTENT_W * 0.52],
    )
    inner.setStyle(TableStyle([
        ("BACKGROUND",    (0, 0), (-1, -1), C_NAVY),
        ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING",    (0, 0), (-1, -1), 16),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 16),
        ("LEFTPADDING",   (0, 0), (0,  0),  14),
        ("RIGHTPADDING",  (-1, 0), (-1, 0), 14),
    ]))
    return inner


def _kpi_row(sev, secsev, savings, data, cmp, s) -> Table:
    """5 KPI cards as a single-row flat table — consistent height, no overflow."""
    total_cost = data.total_cost_usd
    prior_cost = cmp.total_cost_prior if cmp else None
    delta_pct  = cmp.delta_pct        if cmp else None

    def _delta_str(dp):
        if dp is None:
            return ""
        col   = "#D93025" if dp > 5 else ("#1E8E3E" if dp < -5 else "#5F6368")
        arrow = "▲" if dp > 0 else "▼"
        return f' <font color="{col}" size="7"><b>{arrow}{abs(dp):.1f}%</b></font>'

    spend_val = fmt_currency(total_cost) + _delta_str(delta_pct)
    spend_sub = (f"prior: {fmt_currency(prior_cost)}" if prior_cost else "No prior data")

    # Each card: 2 rows — label row + value row
    CW = CONTENT_W / 5
    cards = [
        ("RESOURCES",     str(data.total_resources),
         f"{len(data.engine_result.resources_by_service)} services",   C_LBLUE, C_NAVY),
        ("FINDINGS",
         f'<font color="#D93025"><b>{sev["CRITICAL"]}C</b></font>  '
         f'<font color="#E37400"><b>{sev["HIGH"]}H</b></font>  '
         f'{sev["MEDIUM"]}M',
         f'{sev["LOW"]} low',                                           C_LRED,  C_RED),
        ("SECURITY",
         f'<font color="#D93025"><b>{secsev["CRITICAL"]}C</b></font>  '
         f'<font color="#E37400"><b>{secsev["HIGH"]}H</b></font>  '
         f'{secsev["MEDIUM"]}M',
         f'{secsev["LOW"]} low',                                        C_LYELL, C_ORANGE),
        ("PERIOD SPEND",  spend_val,  spend_sub,                        C_LGREEN, C_GREEN),
        ("EST. SAVINGS",
         fmt_currency(savings) if savings > 0 else "—",
         "per month" if savings > 0 else "no direct savings",
         C_LGREEN if savings > 0 else C_LBG, C_GREEN if savings > 0 else C_GRAY),
    ]

    # Build a 3-row table: labels | values | subtitles
    label_cells = []
    value_cells = []
    sub_cells   = []
    for title, val, subtitle, bg, accent in cards:
        label_cells.append(Paragraph(
            f'<font color="{accent.hexval()}" size="7"><b>{title}</b></font>',
            ParagraphStyle(f"_kl", alignment=TA_CENTER, leading=9)))
        value_cells.append(Paragraph(
            f'<font size="12">{val}</font>',
            ParagraphStyle(f"_kv", alignment=TA_CENTER, leading=15)))
        sub_cells.append(Paragraph(
            f'<font color="#5F6368" size="7">{subtitle}</font>',
            ParagraphStyle(f"_ks", alignment=TA_CENTER, leading=9)))

    tbl = Table(
        [label_cells, value_cells, sub_cells],
        colWidths=[CW] * 5,
        rowHeights=[14, None, 14],
    )
    ts = TableStyle([
        ("ALIGN",         (0, 0), (-1, -1), "CENTER"),
        ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING",    (0, 0), (-1,  0), 6),
        ("TOPPADDING",    (0, 1), (-1,  1), 4),
        ("TOPPADDING",    (0, 2), (-1,  2), 2),
        ("BOTTOMPADDING", (0, 2), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1,  0), 0),
        ("LEFTPADDING",   (0, 0), (-1, -1), 4),
        ("RIGHTPADDING",  (0, 0), (-1, -1), 4),
        ("LINEBELOW",     (0, 0), (-1,  0), 0.5, C_LGRAY),
    ])
    for i, (_, _, _, bg, accent) in enumerate(cards):
        ts.add("BACKGROUND", (i, 0), (i, 2), bg)
        ts.add("BOX",        (i, 0), (i, 2), 1.2, accent)
    tbl.setStyle(ts)
    return tbl


# ── Section 1: Cost Trend Analysis ────────────────────────────────────────────

def _section_cost(data: ReportData, s: dict) -> list:
    cmp: Optional[PeriodComparison] = getattr(data, "three_month_comparison", None)
    story = [_section_head("COST TREND ANALYSIS", s),
             Paragraph(
                 f'Billing for project <b>{data.project_id}</b> — '
                 f'current analysis window vs prior equal-length window.',
                 s["Body"],
             ),
             Spacer(1, 0.2 * cm),
             ]

    if cmp is None:
        story.append(Paragraph(
            "Billing data unavailable — run with --billing-dataset and --billing-project.",
            s["Body"]))
        return story

    # ── Period totals comparison row ─────────────────────────────────────────
    delta_col = C_RED if cmp.delta_pct > 5 else (C_GREEN if cmp.delta_pct < -5 else C_DARK)
    dir_arrow = "▲" if cmp.delta_usd > 0 else "▼"
    comparison_tbl = Table([
        [
            _stat_block("ANALYSIS WINDOW", cmp.current_label, fmt_currency(cmp.total_cost_current), s,
                        width=CONTENT_W * 0.33),
            _stat_block("PRIOR WINDOW",    cmp.prior_label,   fmt_currency(cmp.total_cost_prior),   s,
                        width=CONTENT_W * 0.33),
            _stat_block(
                "CHANGE",
                f"{dir_arrow} {abs(cmp.delta_pct):.1f}% period over period",
                f'<font color="{delta_col.hexval()}">{dir_arrow} {fmt_currency(abs(cmp.delta_usd))}</font>',
                s, accent=delta_col, bg=C_LBLUE, width=CONTENT_W * 0.34,
            ),
        ],
    ], colWidths=[CONTENT_W * 0.33, CONTENT_W * 0.33, CONTENT_W * 0.34])
    comparison_tbl.setStyle(TableStyle([
        ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
        ("ALIGN",         (0, 0), (-1, -1), "CENTER"),
        ("TOPPADDING",    (0, 0), (-1, -1), 0),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
        ("LEFTPADDING",   (0, 0), (-1, -1), 0),
        ("RIGHTPADDING",  (0, 0), (-1, -1), 0),
    ]))
    story.append(comparison_tbl)
    story.append(Spacer(1, 0.4 * cm))


    # ── Service-level trend table ─────────────────────────────────────────────
    story.append(Paragraph("Service Cost Breakdown — Period over Period", s["H2"]))
    visible = [t for t in cmp.service_trends
               if t.cost_current > 0.01 or t.cost_prior > 0.01][:18]
    _NUM = ParagraphStyle("_num_r", alignment=TA_RIGHT, fontSize=8, leading=11)
    rows = [["Service", "Current", "Prior", "Change ($)", "Change (%)", "Trend"]]
    for t in visible:
        d_str  = fmt_currency(t.delta_usd)
        dp_str = f"{t.delta_pct:+.1f}%"
        if t.is_spike:
            trend_cell = Paragraph('<font color="#D93025"><b>▲ Rising</b></font>', s["SmallBold"])
        elif t.is_drop:
            trend_cell = Paragraph('<font color="#1E8E3E"><b>▼ Reduced</b></font>', s["SmallBold"])
        else:
            trend_cell = Paragraph('<font color="#5F6368">— Stable</font>', s["SmallBody"])
        rows.append([
            Paragraph(t.service[:30], s["SmallBody"]),
            Paragraph(fmt_currency(t.cost_current), _NUM),
            Paragraph(fmt_currency(t.cost_prior),   _NUM),
            Paragraph(d_str,  _NUM),
            Paragraph(dp_str, _NUM),
            trend_cell,
        ])
    col_w = [CONTENT_W*0.31, CONTENT_W*0.13, CONTENT_W*0.13,
             CONTENT_W*0.13, CONTENT_W*0.12, CONTENT_W*0.18]
    trend_tbl = Table(rows, colWidths=col_w)
    ts_style = _std_table()
    ts_style.add("ALIGN", (1, 0), (4, 0), "RIGHT")  # right-align header row numeric cols
    for i, t in enumerate(visible, 1):
        if t.is_spike:
            ts_style.add("BACKGROUND", (4, i), (5, i), C_LRED)
            ts_style.add("TEXTCOLOR",  (3, i), (4, i), C_RED)
        elif t.is_drop:
            ts_style.add("BACKGROUND", (4, i), (5, i), C_LGREEN)
            ts_style.add("TEXTCOLOR",  (3, i), (4, i), C_GREEN)
    trend_tbl.setStyle(ts_style)
    story.append(trend_tbl)
    story.append(Spacer(1, 0.4 * cm))

    # ── Rising costs callout ─────────────────────────────────────────────────
    if cmp.rising:
        story.append(Paragraph(
            f'<font color="#D93025">▲ Cost Increases ({len(cmp.rising)} services '
            f'with ≥20% growth)</font>', s["H2"]))
        rows2 = [["Service", "Prior", "Current", "Increase", "% Change"]]
        for t in cmp.rising[:8]:
            rows2.append([
                Paragraph(t.service[:30], s["SmallBody"]),
                Paragraph(fmt_currency(t.cost_prior),   _NUM),
                Paragraph(fmt_currency(t.cost_current), _NUM),
                Paragraph(fmt_currency(t.delta_usd),    _NUM),
                Paragraph(f"+{t.delta_pct:.1f}%",       _NUM),
            ])
        rise_tbl = Table(rows2, colWidths=[CONTENT_W*0.38, CONTENT_W*0.155,
                                            CONTENT_W*0.155, CONTENT_W*0.165, CONTENT_W*0.145])
        rs = _std_table()
        for i in range(1, len(rows2)):
            rs.add("BACKGROUND", (3, i), (4, i), C_LRED)
            rs.add("TEXTCOLOR",  (3, i), (4, i), C_RED)
            rs.add("FONTNAME",   (3, i), (4, i), "Helvetica-Bold")
        rise_tbl.setStyle(rs)
        story.append(rise_tbl)
        story.append(Spacer(1, 0.3 * cm))

    # ── Falling costs callout ────────────────────────────────────────────────
    if cmp.falling:
        story.append(Paragraph(
            f'<font color="#1E8E3E">▼ Cost Reductions ({len(cmp.falling)} services '
            f'with ≥20% reduction)</font>', s["H2"]))
        rows3 = [["Service", "Prior", "Current", "Reduction", "% Change"]]
        for t in cmp.falling[:8]:
            rows3.append([
                Paragraph(t.service[:30], s["SmallBody"]),
                Paragraph(fmt_currency(t.cost_prior),          _NUM),
                Paragraph(fmt_currency(t.cost_current),        _NUM),
                Paragraph(fmt_currency(abs(t.delta_usd)),      _NUM),
                Paragraph(f"{t.delta_pct:.1f}%",               _NUM),
            ])
        fall_tbl = Table(rows3, colWidths=[CONTENT_W*0.38, CONTENT_W*0.155,
                                            CONTENT_W*0.155, CONTENT_W*0.165, CONTENT_W*0.145])
        fs = _std_table()
        for i in range(1, len(rows3)):
            fs.add("BACKGROUND", (3, i), (4, i), C_LGREEN)
            fs.add("TEXTCOLOR",  (3, i), (4, i), C_GREEN)
            fs.add("FONTNAME",   (3, i), (4, i), "Helvetica-Bold")
        fall_tbl.setStyle(fs)
        story.append(fall_tbl)

    # ── Underutilisation cross-reference ────────────────────────────────────
    _cost_utilisation_note(data, cmp, s, story)
    return story


def _cost_utilisation_note(data: ReportData, cmp, s: dict, story: list):
    """Cross-reference cost reductions with utilisation-related recommendations."""
    util_recs = [r for r in data.engine_result.recommendations
                 if any(kw in r.title.lower() for kw in
                        ("idle", "underutil", "unused", "low cpu", "low memory",
                         "rightsiz", "resize", "scale down", "delete"))]
    if not util_recs:
        return
    story.append(Spacer(1, 0.3 * cm))
    story.append(Paragraph("Utilisation-Driven Savings Opportunities", s["H2"]))
    story.append(Paragraph(
        f"The following <b>{len(util_recs)}</b> resources show low CPU/memory utilisation "
        f"within the analysis window. Costs for these services can be reduced directly.",
        s["Body"],
    ))
    rows = [["Service", "Resource", "Issue", "Action", "Est. Saving/mo"]]
    for r in util_recs[:12]:
        rows.append([
            Paragraph(r.service_name[:22], s["SmallBody"]),
            Paragraph(r.resource_id[:30], s["SmallBody"]),
            Paragraph(r.title[:40], s["SmallBody"]),
            Paragraph(r.action_steps[0][:50] if r.action_steps else "See recommendations", s["SmallBody"]),
            fmt_currency(r.estimated_savings_usd) if r.estimated_savings_usd > 0 else "—",
        ])
    util_tbl = Table(rows, colWidths=[CONTENT_W*0.16, CONTENT_W*0.20,
                                       CONTENT_W*0.25, CONTENT_W*0.28, CONTENT_W*0.11])
    util_tbl.setStyle(_std_table())
    story.append(util_tbl)


# ── Section 2: Security ────────────────────────────────────────────────────────

def _section_security(data: ReportData, s: dict) -> list:
    secsev  = data.security_findings_by_severity()
    ch_sec  = [f for f in data.security_findings if f.severity.value in ("CRITICAL", "HIGH")]
    ch_ana  = [f for f in data.engine_result.findings if f.severity.value in ("CRITICAL", "HIGH")]
    story   = [_section_head("SECURITY ISSUES", s)]

    # ── Summary bar ─────────────────────────────────────────────────────────
    summary = Table([[
        _stat_block("CRITICAL", "", str(secsev["CRITICAL"]), s, accent=C_RED,    bg=C_LRED,   width=CONTENT_W/4),
        _stat_block("HIGH",     "", str(secsev["HIGH"]),     s, accent=C_ORANGE, bg=C_LYELL,  width=CONTENT_W/4),
        _stat_block("MEDIUM",   "", str(secsev["MEDIUM"]),   s, accent=C_AMBER,              width=CONTENT_W/4),
        _stat_block("LOW",      "", str(secsev["LOW"]),      s, accent=C_GREEN,  bg=C_LGREEN, width=CONTENT_W/4),
    ]], colWidths=[CONTENT_W/4] * 4)
    summary.setStyle(TableStyle([
        ("LEFTPADDING",  (0, 0), (-1, -1), 0),
        ("RIGHTPADDING", (0, 0), (-1, -1), 0),
        ("TOPPADDING",   (0, 0), (-1, -1), 0),
        ("BOTTOMPADDING",(0, 0), (-1, -1), 0),
    ]))
    story.append(summary)
    story.append(Spacer(1, 0.35 * cm))

    if not ch_sec:
        story.append(Paragraph(
            "✓  No CRITICAL or HIGH security issues found in this analysis window.", s["Body"]))
    else:
        story.append(Paragraph(
            f"Critical & High Security Issues ({len(ch_sec)})", s["H2"]))
        rows = [["SEV", "Category", "Issue", "Resource", "Remediation"]]
        for f in ch_sec[:30]:
            sc = SEV_COLOR.get(f.severity.value, C_DARK)
            sev_para = Paragraph(
                f'<font color="{sc.hexval()}"><b>{f.severity.value}</b></font>',
                s["SmallBold"])
            rows.append([
                sev_para,
                Paragraph(f.category[:18], s["SmallBody"]),
                Paragraph(f.title[:48],    s["SmallBody"]),
                Paragraph(f.resource_name[:26], s["SmallBody"]),
                Paragraph(f.remediation[:60],   s["SmallBody"]),
            ])
        col_w = [CONTENT_W*0.10, CONTENT_W*0.14, CONTENT_W*0.30,
                 CONTENT_W*0.18, CONTENT_W*0.28]
        sec_tbl = _std_table()
        for i, f in enumerate(ch_sec[:30], 1):
            sec_tbl.add("BACKGROUND", (0, i), (0, i), SEV_BG.get(f.severity.value, C_LBG))
        story.append(Table(rows, colWidths=col_w, style=sec_tbl))

    if ch_ana:
        story.append(Spacer(1, 0.5 * cm))
        story.append(Paragraph(
            f"Analysis Findings — Critical & High ({len(ch_ana)})", s["H2"]))
        rows2 = [["SEV", "Service", "Finding", "Resource"]]
        for f in ch_ana[:25]:
            sc = SEV_COLOR.get(f.severity.value, C_DARK)
            rows2.append([
                Paragraph(f'<font color="{sc.hexval()}"><b>{f.severity.value}</b></font>',
                           s["SmallBold"]),
                Paragraph(f.service_name[:18], s["SmallBody"]),
                Paragraph(f.title[:52],        s["SmallBody"]),
                Paragraph(f.resource_name[:32], s["SmallBody"]),
            ])
        col_w2 = [CONTENT_W*0.10, CONTENT_W*0.18, CONTENT_W*0.38, CONTENT_W*0.34]
        ana_tbl = _std_table()
        for i, f in enumerate(ch_ana[:25], 1):
            ana_tbl.add("BACKGROUND", (0, i), (0, i), SEV_BG.get(f.severity.value, C_LBG))
        story.append(Table(rows2, colWidths=col_w2, style=ana_tbl))
    return story


# ── Section 3: Recommendations ────────────────────────────────────────────────

def _section_recommendations(data: ReportData, s: dict) -> list:
    story = [_section_head("ACTIONABLE RECOMMENDATIONS", s)]

    recs_sav  = sorted([r for r in data.engine_result.recommendations
                         if r.estimated_savings_usd > 0],
                        key=lambda r: r.estimated_savings_usd, reverse=True)
    recs_high = [r for r in data.engine_result.recommendations
                  if r.estimated_savings_usd == 0 and r.priority.value == "HIGH"]
    display   = recs_sav[:20] + recs_high[:10]

    if not display:
        story.append(Paragraph("No high-priority recommendations in this analysis window.", s["Body"]))
        return story

    total_sav = sum(r.estimated_savings_usd for r in recs_sav)
    if total_sav > 0:
        story.append(Table([[
            Paragraph(
                f'<font color="#1E8E3E" size="11"><b>Estimated Monthly Savings: '
                f'{fmt_currency(total_sav)}</b></font>  '
                f'<font color="#5F6368" size="9">across {len(recs_sav)} recommendations</font>',
                ParagraphStyle("_sav", alignment=TA_CENTER, leading=14),
            )
        ]], colWidths=[CONTENT_W]))
        story[-1].setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), C_LGREEN),
            ("BOX",        (0, 0), (-1, -1), 1.0, C_GREEN),
            ("TOPPADDING", (0, 0), (-1, -1), 8),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ]))
        story.append(Spacer(1, 0.3 * cm))

    for rec in display:
        pc = {"HIGH": "#D93025", "MEDIUM": "#E37400", "LOW": "#5F6368"}.get(
            rec.priority.value, "#5F6368")
        sav_str = (
            f'  <font color="#1E8E3E"><b>save {fmt_currency(rec.estimated_savings_usd)}/mo</b></font>'
            if rec.estimated_savings_usd > 0 else "")
        steps = rec.action_steps[:3] if rec.action_steps else []
        block_els = [
            Paragraph(
                f'<font color="{pc}"><b>[{rec.priority.value}]</b></font> '
                f'<b>{rec.title}</b>{sav_str}',
                s["RecTitle"],
            ),
            Paragraph(
                f'<font color="#5F6368">{rec.service_name}  ·  {rec.resource_id}</font>',
                s["SmallGray"],
            ),
        ]
        if rec.description:
            block_els.append(Paragraph(rec.description[:200], s["SmallBody"]))
        for step in steps:
            block_els.append(Paragraph(f"  • {step}", s["Bullet"]))
        block_els.append(Spacer(1, 0.2 * cm))
        block_els.append(HRFlowable(width="100%", thickness=0.3, color=C_LGRAY))
        story.append(KeepTogether(block_els))

    return story


# ── Section 4: Service findings ──────────────────────────────────────────────

def _section_findings(data: ReportData, s: dict) -> list:
    story = [_section_head("SERVICE HEALTH & FINDINGS", s)]
    sev_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    for sev_val in sev_order:
        group = [f for f in data.engine_result.findings if f.severity.value == sev_val]
        if not group:
            continue
        sc   = SEV_COLOR.get(sev_val, C_DARK)
        rows = [["Service", "Resource", "Finding", "Detail"]]
        for f in group[:25]:
            rows.append([
                Paragraph(f.service_name[:20],   s["SmallBody"]),
                Paragraph(f.resource_name[:28],  s["SmallBody"]),
                Paragraph(f.title[:48],          s["SmallBody"]),
                Paragraph(f.description[:80] if hasattr(f, "description") and f.description
                          else f.resource_type[:30], s["SmallBody"]),
            ])
        col_w = [CONTENT_W*0.18, CONTENT_W*0.22, CONTENT_W*0.32, CONTENT_W*0.28]
        tbl   = Table(rows, colWidths=col_w)
        ts    = _std_table()
        for i in range(1, len(rows)):
            ts.add("LEFTBORDER_COLOR", (0, i), (0, i), sc)  # visual accent
        tbl.setStyle(ts)
        story.append(Paragraph(
            f'<font color="{sc.hexval()}"><b>● {sev_val}</b></font>'
            f'<font color="#5F6368"> — {len(group)} finding(s)</font>', s["H2"]))
        story.append(tbl)
        story.append(Spacer(1, 0.3 * cm))
    return story



# ── Shared UI helpers ─────────────────────────────────────────────────────────

def _section_head(title: str, s: dict) -> Table:
    """Full-width section header with coloured left bar."""
    # Draw a solid left-accent bar via a tiny Drawing
    accent_bar = Drawing(6, 26)
    accent_bar.add(Rect(0, 0, 6, 26, fillColor=C_NAVY, strokeColor=None))
    tbl = Table(
        [[
            accent_bar,
            Paragraph(f'<font color="#FFFFFF"><b>{title}</b></font>',
                      ParagraphStyle("_sh", fontSize=11, fontName="Helvetica-Bold",
                                     textColor=C_WHITE, leading=14)),
        ]],
        colWidths=[6, CONTENT_W - 6],
    )
    tbl.setStyle(TableStyle([
        ("BACKGROUND",    (0, 0), (-1, -1), C_BLUE),
        ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING",    (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
        ("LEFTPADDING",   (1, 0), (1, 0), 10),
        ("LEFTPADDING",   (0, 0), (0, 0), 0),
        ("RIGHTPADDING",  (0, 0), (-1, -1), 0),
    ]))
    return KeepTogether([tbl, Spacer(1, 0.25 * cm)])


def _stat_block(label: str, sublabel: str, value: str, s: dict,
                accent=None, bg=None, width=None) -> Table:
    accent = accent or C_BLUE
    bg     = bg or C_LBG
    col_w  = width if width is not None else CONTENT_W * 0.33
    tbl = Table(
        [[Paragraph(f'<font size="7" color="{accent.hexval()}"><b>{label}</b></font>',
                    ParagraphStyle("_sbl", alignment=TA_CENTER, leading=10))],
         [Paragraph(f'<font size="16"><b>{value}</b></font>',
                    ParagraphStyle("_sbv", alignment=TA_CENTER, leading=20))],
         [Paragraph(f'<font size="7" color="#5F6368">{sublabel}</font>',
                    ParagraphStyle("_sbs", alignment=TA_CENTER, leading=10))]],
        colWidths=[col_w],
    )
    tbl.setStyle(TableStyle([
        ("BACKGROUND",    (0, 0), (-1, -1), bg),
        ("BOX",           (0, 0), (-1, -1), 1.0, accent),
        ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
        ("ALIGN",         (0, 0), (-1, -1), "CENTER"),
        ("TOPPADDING",    (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
    ]))
    return tbl


def _std_table() -> TableStyle:
    return TableStyle([
        ("FONTNAME",       (0, 0), (-1,  0), "Helvetica-Bold"),
        ("FONTNAME",       (0, 1), (-1, -1), "Helvetica"),
        ("FONTSIZE",       (0, 0), (-1, -1), 8),
        ("BACKGROUND",     (0, 0), (-1,  0), C_LBLUE),
        ("TEXTCOLOR",      (0, 0), (-1,  0), C_NAVY),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [C_WHITE, C_LBG]),
        ("GRID",           (0, 0), (-1, -1), 0.35, C_LGRAY),
        ("VALIGN",         (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING",     (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING",  (0, 0), (-1, -1), 4),
        ("LEFTPADDING",    (0, 0), (-1, -1), 5),
        ("RIGHTPADDING",   (0, 0), (-1, -1), 5),
        ("LINEBELOW",      (0, 0), (-1,  0), 1.2, C_BLUE),
    ])


def _build_styles() -> dict:
    base = getSampleStyleSheet()
    s: dict = {}

    def add(name, **kw):
        s[name] = ParagraphStyle(name=name, parent=base["Normal"], **kw)

    add("Body",      fontSize=9.5, textColor=C_DARK,  spaceAfter=4,  leading=14)
    add("H2",        fontSize=10,  textColor=C_NAVY,  spaceBefore=8, spaceAfter=4,
        fontName="Helvetica-Bold")
    add("SmallBody", fontSize=8,   textColor=C_DARK,  leading=11)
    add("SmallBold", fontSize=8,   textColor=C_DARK,  leading=11, fontName="Helvetica-Bold")
    add("SmallGray", fontSize=7.5, textColor=C_GRAY,  spaceAfter=2)
    add("KpiLabel",  fontSize=7,   textColor=C_GRAY,  alignment=TA_CENTER, leading=10,
        fontName="Helvetica-Bold")
    add("Legend",    fontSize=8,   textColor=C_GRAY,  spaceAfter=4)
    add("RecTitle",  fontSize=9.5, textColor=C_DARK,  fontName="Helvetica-Bold",
        spaceBefore=6, spaceAfter=2)
    add("Bullet",    fontSize=8,   textColor=C_DARK,  leftIndent=14, spaceAfter=1)
    return s


def _page_chrome(canvas, doc) -> None:
    canvas.saveState()
    # Top rule + label
    canvas.setStrokeColor(C_BLUE)
    canvas.setLineWidth(1.5)
    canvas.line(ML, H - 1.5 * cm, W - MR, H - 1.5 * cm)
    canvas.setFont("Helvetica-Bold", 7)
    canvas.setFillColor(C_NAVY)
    canvas.drawString(ML, H - 1.2 * cm, "OPTICLOUD")
    canvas.setFont("Helvetica", 7)
    canvas.setFillColor(C_GRAY)
    canvas.drawRightString(W - MR, H - 1.2 * cm, f"GCP Audit Report — Confidential")
    # Bottom rule + page number
    canvas.setStrokeColor(C_LGRAY)
    canvas.setLineWidth(0.5)
    canvas.line(ML, 1.5 * cm, W - MR, 1.5 * cm)
    canvas.setFont("Helvetica", 7)
    canvas.setFillColor(C_GRAY)
    canvas.drawCentredString(W / 2, 1.0 * cm, f"Page {doc.page}")
    canvas.restoreState()
