"""
HTML reporter — renders the full GCP audit report as a self-contained HTML page.

The file is written to a system temp directory and opened in the default browser.
Users can save it as PDF via the browser's built-in Print → Save as PDF option.

All multi-column layouts use <table> instead of CSS Grid/Flexbox so the
print engine (Chromium/Edge/Firefox) renders them identically to screen.
"""
from __future__ import annotations

import tempfile
import webbrowser
from pathlib import Path
from typing import Optional

from reporting.models import ReportData, PeriodComparison
from utils.formatting import fmt_currency

# Lazy import of deep analysis helpers (excel_reporter) to avoid circular deps
def _get_resource_insights():
    from reporting.excel_reporter import (
        _generate_resource_insights, _excel_config_label, _allocate_cr_costs  # noqa: PLC0415
    )
    return _generate_resource_insights, _excel_config_label, _allocate_cr_costs


_SEV_FG = {"CRITICAL": "#B71C1C", "HIGH": "#BF360C", "MEDIUM": "#E65100", "LOW": "#1B5E20"}
_SEV_BG = {"CRITICAL": "#FFEBEE", "HIGH": "#FFF3E0", "MEDIUM": "#FFFDE7", "LOW": "#E8F5E9"}
_PRI_FG = {"HIGH": "#B71C1C", "MEDIUM": "#E65100", "LOW": "#37474F"}


# ── Entry point ───────────────────────────────────────────────────────────────

class HTMLReporter:
    """Generates a self-contained HTML audit report and opens it in the browser."""

    def generate(self, data: ReportData) -> Path:
        html = _render(data)
        tmp = Path(tempfile.mkdtemp()) / f"opticloud_{data.project_id}.html"
        tmp.write_text(html, encoding="utf-8")
        webbrowser.open(tmp.as_uri())
        return tmp


# ── Top-level renderer ────────────────────────────────────────────────────────

def _render(data: ReportData) -> str:
    cmp: Optional[PeriodComparison] = getattr(data, "three_month_comparison", None)
    sev    = data.engine_result.findings_by_severity()
    secsev = data.security_findings_by_severity()
    savings = sum(r.estimated_savings_usd for r in data.engine_result.recommendations
                  if r.estimated_savings_usd > 0)
    period    = (f"{data.time_range_start.strftime('%b %d')} \u2013 "
                 f"{data.time_range_end.strftime('%b %d, %Y')}")
    generated = data.report_generated_at.strftime("%Y-%m-%d %H:%M UTC")

    sections = [
        _cover(data, sev, secsev, savings, period, generated),
        _cost_section(data, cmp),
        _security_section(data, secsev),
        _recommendations_section(data, savings),
        _findings_section(data),
    ]
    return _page(data.project_id, period, "\n".join(sections))


# ═══════════════════════════════════════════════════════════════════════════════
# HTML / CSS shell
# ═══════════════════════════════════════════════════════════════════════════════

def _page(project_id: str, period: str, body: str) -> str:
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>OptiCloud GCP Audit \u2014 {_esc(project_id)}</title>
<style>
/* ===== RESET ===== */
*,*::before,*::after{{box-sizing:border-box;margin:0;padding:0}}
html,*{{-webkit-print-color-adjust:exact;print-color-adjust:exact}}
body{{
  font-family:"Segoe UI",Roboto,Arial,sans-serif;
  font-size:12px;color:#202124;background:#ECEFF1;
}}

/* ===== PRINT BAR (screen only) ===== */
#pbar{{
  position:sticky;top:0;z-index:200;
  background:#1565C0;color:#fff;
  display:table;width:100%;border-collapse:collapse;
}}
#pbar td{{padding:9px 28px;vertical-align:middle}}
#pbar td:last-child{{text-align:right;width:1%}}
#pbar .ptitle{{font-size:13px;font-weight:600;letter-spacing:.2px}}
#pbar .psub{{font-size:11px;opacity:.8;margin-top:1px}}
#pbtn{{
  background:#fff;color:#1565C0;border:none;border-radius:4px;
  padding:7px 18px;font-size:12px;font-weight:700;
  cursor:pointer;white-space:nowrap;letter-spacing:.2px;
}}
#pbtn:hover{{background:#E3F2FD}}

/* ===== PAGE WRAPPER ===== */
.wrap{{
  max-width:960px;margin:20px auto 40px;
  background:#fff;border-radius:6px;
  box-shadow:0 2px 10px rgba(0,0,0,.13);
  overflow:hidden;
}}

/* ===== BANNER ===== */
.banner{{
  background:linear-gradient(135deg,#0D47A1 0%,#1565C0 60%,#1976D2 100%);
  padding:0;
}}
.banner-inner{{
  width:100%;border-collapse:collapse;
}}
.banner-inner td{{padding:22px 28px;vertical-align:middle}}
.banner-inner td:last-child{{text-align:right}}
.b-logo{{color:#90CAF9;font-size:11px;font-weight:700;letter-spacing:1.5px;text-transform:uppercase}}
.b-title{{color:#fff;font-size:22px;font-weight:700;margin-top:2px;letter-spacing:-.2px}}
.b-pid{{color:#BBDEFB;font-size:13px;font-weight:600;margin-bottom:4px}}
.b-meta{{color:#90CAF9;font-size:10.5px;line-height:1.7}}

/* ===== SECTION HEADER ===== */
.sec{{
  background:#1565C0;color:#fff;
  font-size:10px;font-weight:700;letter-spacing:1.2px;
  padding:7px 20px;text-transform:uppercase;margin-top:0;
}}
.sec-wrap{{padding:18px 24px 4px}}

/* ===== KPI CARDS (5-col table) ===== */
.kpi-tbl{{width:100%;border-collapse:collapse;border:1px solid #DEDEDE;border-radius:4px;overflow:hidden;margin-bottom:18px}}
.kpi-tbl td{{width:20%;padding:10px 8px;text-align:center;border-right:1px solid #E0E0E0;vertical-align:top}}
.kpi-tbl td:last-child{{border-right:none}}
.kpi-lbl{{font-size:8.5px;font-weight:700;letter-spacing:.8px;text-transform:uppercase;margin-bottom:4px}}
.kpi-val{{font-size:15px;font-weight:700;line-height:1.2;margin-bottom:3px}}
.kpi-sub{{font-size:8.5px;color:#546E7A}}

/* ===== STAT BOXES (3-col cost / 4-col security) ===== */
.stat-tbl{{width:100%;border-collapse:collapse;margin-bottom:16px}}
.stat-tbl td{{vertical-align:middle;padding:0}}
.stat-box{{
  display:block;padding:16px 14px;text-align:center;
  border:1.5px solid #BDBDBD;border-radius:4px;
  margin:0 4px;
}}
.stat-box:first-child{{margin-left:0}}
.stat-box:last-child{{margin-right:0}}
.sb-lbl{{font-size:9px;font-weight:700;letter-spacing:.9px;text-transform:uppercase;margin-bottom:5px}}
.sb-val{{font-size:24px;font-weight:700;line-height:1;margin-bottom:5px}}
.sb-sub{{font-size:10px;color:#546E7A}}

/* ===== DATA TABLES ===== */
.dtbl{{width:100%;border-collapse:collapse;font-size:11.5px;margin-bottom:14px}}
.dtbl th{{
  background:#E3F2FD;color:#0D47A1;
  font-size:10.5px;font-weight:700;
  padding:7px 10px;text-align:left;
  border-bottom:2px solid #1565C0;
  white-space:nowrap;
}}
.dtbl th.r,.dtbl td.r{{text-align:right;white-space:nowrap}}
.dtbl td{{padding:6px 10px;border-bottom:1px solid #EEEEEE;vertical-align:top}}
.dtbl tr:nth-child(even) td{{background:#FAFAFA}}
.dtbl tr:hover td{{background:#E8F4FD}}
.dtbl .row-rise td{{background:#FFF8F8}}
.dtbl .row-fall td{{background:#F1FFF6}}
.dtbl .row-crit td{{background:#FFF8F8}}
.dtbl .row-high td{{background:#FFFAF5}}

/* ===== SEVERITY TAGS ===== */
.tag{{display:inline-block;padding:1px 7px;border-radius:10px;font-size:9.5px;font-weight:700;white-space:nowrap}}
.t-crit{{color:#B71C1C;background:#FFEBEE}}
.t-high{{color:#BF360C;background:#FFF3E0}}
.t-med{{color:#E65100;background:#FFFDE7}}
.t-low{{color:#1B5E20;background:#E8F5E9}}
.rise{{color:#C62828;font-weight:700}} .fall{{color:#1B5E20;font-weight:700}} .stbl{{color:#607D8B}}

/* ===== SECTION SUBHEADING ===== */
h3{{font-size:11.5px;color:#0D47A1;font-weight:700;margin:14px 0 8px;
   padding-bottom:4px;border-bottom:1px solid #E0E0E0}}
.note{{font-size:11.5px;color:#546E7A;margin-bottom:12px;line-height:1.5}}

/* ===== RECOMMENDATION CARDS ===== */
.rec-card{{
  border:1px solid #E0E0E0;border-radius:5px;
  padding:12px 16px;margin-bottom:8px;
  border-left:4px solid #1565C0;
}}
.rec-card.p-high{{border-left-color:#B71C1C}}
.rec-card.p-med{{border-left-color:#E65100}}
.rec-title{{font-size:12.5px;font-weight:700;margin-bottom:3px}}
.rec-meta{{font-size:10.5px;color:#607D8B;margin-bottom:6px}}
.rec-desc{{font-size:11.5px;color:#37474F;margin-bottom:6px;line-height:1.5}}
.rec-steps{{font-size:11px;color:#37474F;padding-left:18px;margin:0}}
.rec-steps li{{margin-bottom:2px}}
.sav-banner{{
  background:#E8F5E9;border:1.5px solid #2E7D32;border-radius:5px;
  padding:10px 18px;text-align:center;font-size:13px;
  color:#1B5E20;font-weight:700;margin-bottom:14px;
}}

/* ===== DIVIDER ===== */
.hr{{height:1px;background:#E0E0E0;margin:10px 0 16px}}

/* ===== PRINT ===== */
@media print{{
  @page{{size:A4 portrait;margin:12mm 13mm}}
  body{{background:#fff;font-size:10.5px}}
  #pbar{{display:none!important}}
  .wrap{{max-width:100%;margin:0;box-shadow:none;border-radius:0}}
  .sec{{margin-top:0}}
  .rec-card,.dtbl tr{{break-inside:avoid}}
  .break{{break-before:page}}
  a{{color:#000;text-decoration:none}}
  .kpi-tbl,.stat-tbl,.dtbl,.banner-inner{{page-break-inside:avoid}}
  /* Force Chrome to preserve all background colours when printing */
  .sec,
  .banner,
  .dtbl th,
  .tag,
  .t-crit,.t-high,.t-med,.t-low,
  .rec-card,
  .sav-banner,
  #pbar
  {{
    -webkit-print-color-adjust:exact!important;
    print-color-adjust:exact!important;
  }}
}}
</style>
</head>
<body>

<table id="pbar" cellpadding="0" cellspacing="0">
<tr>
  <td><div class="ptitle">OptiCloud &#8212; GCP Audit Report</div>
      <div class="psub">{_esc(period)} &nbsp;|&nbsp; {_esc(project_id)}</div></td>
  <td><button id="pbtn" onclick="window.print()">&#128438;&nbsp; Save as PDF</button></td>
</tr></table>

<div class="wrap">
{body}
</div>
</body></html>"""


# ═══════════════════════════════════════════════════════════════════════════════
# Sections
# ═══════════════════════════════════════════════════════════════════════════════

def _cover(data: ReportData, sev: dict, secsev: dict,
           savings: float, period: str, generated: str) -> str:
    cmp: Optional[PeriodComparison] = getattr(data, "three_month_comparison", None)
    delta_html = ""
    if cmp:
        arrow = "&#9650;" if cmp.delta_pct > 0 else "&#9660;"
        col   = "#C62828" if cmp.delta_pct > 5 else ("#1B5E20" if cmp.delta_pct < -5 else "#546E7A")
        delta_html = f' <span style="color:{col};font-size:10px">{arrow}&nbsp;{abs(cmp.delta_pct):.1f}%</span>'

    prior_sub = f"prior: {fmt_currency(cmp.total_cost_prior)}" if cmp else "no prior data"
    svc_count = len(data.engine_result.resources_by_service)

    # KPI cards — build as table cells
    kpis = [
        ("Resources",    str(data.total_resources),
         f"{svc_count} services",                          "#1565C0", "#E3F2FD"),
        ("Findings",
         f'<span style="color:#B71C1C">{sev["CRITICAL"]}C</span>&nbsp;'
         f'<span style="color:#BF360C">{sev["HIGH"]}H</span>&nbsp;'
         f'<span style="color:#E65100">{sev["MEDIUM"]}M</span>',
         f'{sev["LOW"]} low',                              "#C62828", "#FFEBEE"),
        ("Security",
         f'<span style="color:#B71C1C">{secsev["CRITICAL"]}C</span>&nbsp;'
         f'<span style="color:#BF360C">{secsev["HIGH"]}H</span>&nbsp;'
         f'<span style="color:#E65100">{secsev["MEDIUM"]}M</span>',
         f'{secsev["LOW"]} low',                           "#E65100", "#FFF3E0"),
        ("Period Spend",
         f"{fmt_currency(data.total_cost_usd)}{delta_html}",
         prior_sub,                                        "#2E7D32", "#E8F5E9"),
        ("Est. Savings",
         fmt_currency(savings) if savings > 0 else "&#8212;",
         "per month" if savings > 0 else "no direct savings",
         "#2E7D32" if savings > 0 else "#607D8B",
         "#E8F5E9" if savings > 0 else "#FAFAFA"),
    ]
    kpi_cells = "".join(
        f'<td style="background:{bg};width:20%">'
        f'<div class="kpi-lbl" style="color:{fg}">{lbl}</div>'
        f'<div class="kpi-val">{val}</div>'
        f'<div class="kpi-sub">{sub}</div></td>'
        for lbl, val, sub, fg, bg in kpis
    )

    # Services overview table
    svc_rows = ""
    for svc in sorted(data.engine_result.resources_by_service):
        rc = sum(1 for r in data.engine_result.resources_by_service[svc]
                 if not r.id.startswith("__"))
        svc_rows += (f'<tr><td style="font-weight:500">{_esc(svc)}</td>'
                     f'<td class="r">{rc}</td></tr>')

    return f"""
<table class="banner-inner">
<tr>
  <td><div class="b-logo">OptiCloud</div>
      <div class="b-title">GCP Audit Report</div></td>
  <td><div class="b-pid">{_esc(data.project_id)} &mdash; {_esc(data.project_display_name)}</div>
      <div class="b-meta">Period: {_esc(period)}<br>Generated: {_esc(generated)}</div></td>
</tr></table>

<div class="sec">Summary</div>
<div class="sec-wrap">
  <table class="kpi-tbl"><tr>{kpi_cells}</tr></table>

  <h3>Services Overview</h3>
  <table class="dtbl">
    <tr><th>GCP Service</th><th class="r">Resources</th></tr>
    {svc_rows}
  </table>
</div>"""


def _cost_section(data: ReportData, cmp: Optional[PeriodComparison]) -> str:
    out = ['<div class="sec break">Cost Trend Analysis</div><div class="sec-wrap">']
    out.append(f'<p class="note">Billing for project <b>{_esc(data.project_id)}</b> '
               f'\u2014 current analysis window vs prior equal-length window.</p>')

    if cmp is None:
        out.append('<p class="note">Billing data unavailable.</p></div>')
        return "".join(out)

    arrow = "&#9650;" if cmp.delta_usd > 0 else "&#9660;"
    col   = "#C62828" if cmp.delta_pct > 5 else ("#1B5E20" if cmp.delta_pct < -5 else "#546E7A")
    pct   = f"{arrow}&nbsp;{abs(cmp.delta_pct):.1f}% period over period"

    # Three stat boxes as a table row
    out.append(f"""
<table class="stat-tbl"><tr>
  <td style="width:33.3%;padding-right:4px">
    <div class="stat-box" style="background:#F5F5F5;border-color:#BDBDBD">
      <div class="sb-lbl" style="color:#1565C0">Analysis Window</div>
      <div class="sb-val">{fmt_currency(cmp.total_cost_current)}</div>
      <div class="sb-sub">{_esc(cmp.current_label)}</div>
      <div style="font-size:9px;color:#9E9E9E;margin-top:3px">* Includes charges up to yesterday &mdash; GCP Console display typically lags 1&ndash;2 days behind BigQuery</div>
    </div>
  </td>
  <td style="width:33.3%;padding:0 4px">
    <div class="stat-box" style="background:#F5F5F5;border-color:#BDBDBD">
      <div class="sb-lbl" style="color:#1565C0">Prior Window</div>
      <div class="sb-val">{fmt_currency(cmp.total_cost_prior)}</div>
      <div class="sb-sub">{_esc(cmp.prior_label)}</div>
      <div style="font-size:9px;color:#9E9E9E;margin-top:3px">* BigQuery billing may not yet reflect all adjustments &mdash; can differ from GCP Console</div>
    </div>
  </td>
  <td style="width:33.3%;padding-left:4px">
    <div class="stat-box" style="background:#E3F2FD;border-color:#1565C0;border-width:2px">
      <div class="sb-lbl" style="color:{col}">Change</div>
      <div class="sb-val" style="color:{col}">{arrow}&nbsp;{fmt_currency(abs(cmp.delta_usd))}</div>
      <div class="sb-sub" style="color:{col}">{pct}</div>
    </div>
  </td>
</tr></table>""")

    # Service trend table
    _SKIP_SVCS = {"Invoice"}
    visible = [t for t in cmp.service_trends
               if (t.cost_current >= 0.005 or t.cost_prior >= 0.005)
               and t.service not in _SKIP_SVCS][:22]
    if visible:
        out.append('<h3>Service Cost Breakdown &mdash; Period over Period</h3>')
        out.append('<table class="dtbl">'
                   '<tr><th>Service</th><th class="r">Current</th>'
                   '<th class="r">Prior</th><th class="r">Change ($)</th>'
                   '<th class="r">Change (%)</th><th>Trend</th></tr>')
        for t in visible:
            if t.delta_usd > 0:
                trend = '<span class="rise">&#9650; Rising</span>'
            elif t.delta_usd < 0:
                trend = '<span class="fall">&#9660; Reduced</span>'
            else:
                trend = '<span class="stbl">&#8212; Stable</span>'
            out.append(
                f'<tr><td style="font-weight:500">{_esc(t.service[:40])}</td>'
                f'<td class="r">{fmt_currency(t.cost_current)}</td>'
                f'<td class="r">{fmt_currency(t.cost_prior)}</td>'
                f'<td class="r">{fmt_currency(t.delta_usd)}</td>'
                f'<td class="r">{t.delta_pct:+.1f}%</td>'
                f'<td>{trend}</td></tr>'
            )
        out.append('</table>')

    out.append('</div>')
    return "".join(out)


def _security_section(data: ReportData, secsev: dict) -> str:
    out = ['<div class="sec break">Security Issues</div><div class="sec-wrap">']

    boxes = [
        ("Critical", secsev["CRITICAL"], "#B71C1C", "#FFEBEE", "#EF9A9A"),
        ("High",     secsev["HIGH"],     "#BF360C", "#FFF3E0", "#FFCC80"),
    ]
    cells = "".join(
        f'<td style="width:50%;padding:{"0 4px 0 0" if i==0 else "0 0 0 4px"}">'
        f'<div class="stat-box" style="background:{bg};border-color:{border};">'
        f'<div class="sb-lbl" style="color:{fg}">{lbl}</div>'
        f'<div class="sb-val" style="color:{fg}">{val}</div>'
        f'<div class="sb-sub">&nbsp;</div></div></td>'
        for i, (lbl, val, fg, bg, border) in enumerate(boxes)
    )
    out.append(f'<table class="stat-tbl"><tr>{cells}</tr></table>')

    ch_sec = [f for f in data.security_findings if f.severity.value in ("CRITICAL", "HIGH")]
    if not ch_sec:
        out.append('<p class="note" style="color:#2E7D32">&#10003; No CRITICAL or HIGH security issues found.</p>')
    else:
        out.append(f'<h3>Critical &amp; High Security Issues ({len(ch_sec)})</h3>')
        out.append('<table class="dtbl">'
                   '<tr><th style="width:72px">Severity</th><th>Category</th>'
                   '<th>Issue</th><th>Resource</th><th>Remediation</th></tr>')
        for f in ch_sec[:30]:
            sev_val = f.severity.value
            cls   = "row-crit" if sev_val == "CRITICAL" else "row-high"
            ttag  = f'<span class="tag t-crit">{sev_val}</span>' if sev_val == "CRITICAL" \
                    else f'<span class="tag t-high">{sev_val}</span>'
            out.append(
                f'<tr class="{cls}"><td>{ttag}</td>'
                f'<td>{_esc(f.category[:22])}</td>'
                f'<td>{_esc(f.title[:55])}</td>'
                f'<td>{_esc(f.resource_name[:30])}</td>'
                f'<td>{_esc(f.remediation[:68])}</td></tr>'
            )
        out.append('</table>')

    ch_ana = [f for f in data.engine_result.findings if f.severity.value in ("CRITICAL", "HIGH")]
    if ch_ana:
        out.append(f'<h3>Analysis Findings &mdash; Critical &amp; High ({len(ch_ana)})</h3>')
        out.append('<table class="dtbl">'
                   '<tr><th style="width:72px">Severity</th><th>Service</th>'
                   '<th>Finding</th><th>Resource</th></tr>')
        for f in ch_ana[:25]:
            sev_val = f.severity.value
            cls   = "row-crit" if sev_val == "CRITICAL" else "row-high"
            ttag  = (f'<span class="tag t-crit">{sev_val}</span>' if sev_val == "CRITICAL"
                     else f'<span class="tag t-high">{sev_val}</span>')
            out.append(
                f'<tr class="{cls}"><td>{ttag}</td>'
                f'<td>{_esc(f.service_name[:22])}</td>'
                f'<td>{_esc(f.title[:55])}</td>'
                f'<td>{_esc(f.resource_name[:34])}</td></tr>'
            )
        out.append('</table>')

    out.append('</div>')
    return "".join(out)


def _recommendations_section(data: ReportData, savings: float) -> str:
    # Only show HIGH priority recommendations (skip MEDIUM/LOW — too noisy in PDF)
    recs_high = sorted(
        [r for r in data.engine_result.recommendations if r.priority.value in ("HIGH", "CRITICAL")],
        key=lambda r: (-r.estimated_savings_usd, r.priority.value)
    )
    display = recs_high[:25]

    out = ['<div class="sec break">Actionable Recommendations</div><div class="sec-wrap">']

    if not display:
        out.append('<p class="note">No high-priority recommendations in this analysis window.</p>')
        out.append('</div>')
        return "".join(out)

    total_sav = sum(r.estimated_savings_usd for r in display if r.estimated_savings_usd > 0)
    if total_sav > 0:
        out.append(f'<div class="sav-banner">&#10004;&nbsp; Estimated Monthly Savings: '
                   f'{fmt_currency(total_sav)} &nbsp;&middot;&nbsp; '
                   f'across {sum(1 for r in display if r.estimated_savings_usd > 0)} recommendations</div>')

    for rec in display:
        pri    = rec.priority.value
        pc     = _PRI_FG.get(pri, "#546E7A")
        pclass = {"HIGH": "p-high", "CRITICAL": "p-high"}.get(pri, "")
        sav    = (f'&nbsp;<span style="color:#1B5E20;font-weight:700">'
                  f'save {fmt_currency(rec.estimated_savings_usd)}/mo</span>'
                  if rec.estimated_savings_usd > 0 else "")
        # Description — single clean sentence (up to first period or 200 chars)
        raw_desc = (rec.description or "").strip()
        short_desc = raw_desc[:200].rsplit(".", 1)[0] + "." if "." in raw_desc[:200] else raw_desc[:200]
        desc = f'<p class="rec-desc">{_esc(short_desc)}</p>' if short_desc else ""
        # Action steps — show up to 3, each as a clean list item (no truncation)
        steps_html = "".join(f"<li>{_esc(s)}</li>" for s in rec.action_steps[:3])
        steps_block = f'<ol class="rec-steps">{steps_html}</ol>' if steps_html else ""
        out.append(
            f'<div class="rec-card {pclass}">'
            f'<div class="rec-title"><span style="color:{pc}">[{pri}]</span> {_esc(rec.title)}{sav}</div>'
            f'<div class="rec-meta">{_esc(rec.service_name)} &nbsp;&middot;&nbsp; {_esc(rec.resource_id)}</div>'
            f'{desc}'
            f'{steps_block}'
            f'</div>'
        )

    out.append('</div>')
    return "".join(out)


def _findings_section(data: ReportData) -> str:
    out = ['<div class="sec break">Service Health &amp; Findings</div><div class="sec-wrap">']

    sev_order  = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    tag_cls    = {"CRITICAL": "t-crit", "HIGH": "t-high", "MEDIUM": "t-med", "LOW": "t-low"}
    row_cls    = {"CRITICAL": "row-crit", "HIGH": "row-high", "MEDIUM": "", "LOW": ""}

    for sev_val in sev_order:
        group = [f for f in data.engine_result.findings if f.severity.value == sev_val]
        if not group:
            continue
        tc = tag_cls.get(sev_val, "")
        rc = row_cls.get(sev_val, "")
        out.append(
            f'<h3><span class="tag {tc}">{sev_val}</span>'
            f'<span style="color:#546E7A;font-weight:400"> &mdash; {len(group)} finding(s)</span></h3>'
        )
        out.append('<table class="dtbl">'
                   '<tr><th>Service</th><th>Resource</th>'
                   '<th>Finding</th><th>Detail</th></tr>')
        for f in group[:30]:
            desc = (f.description[:95] if hasattr(f, "description") and f.description
                    else f.resource_type[:40])
            cls_attr = f'class="{rc}"' if rc else ""
            out.append(
                f'<tr {cls_attr}>'
                f'<td style="font-weight:500">{_esc(f.service_name[:22])}</td>'
                f'<td>{_esc(f.resource_name[:30])}</td>'
                f'<td>{_esc(f.title[:54])}</td>'
                f'<td style="color:#546E7A">{_esc(desc)}</td></tr>'
            )
        out.append('</table>')

    out.append('</div>')
    return "".join(out)


# ── Util ──────────────────────────────────────────────────────────────────────

def _esc(text: str) -> str:
    return (str(text)
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;"))


import tempfile
import webbrowser
from pathlib import Path
from typing import Optional

from reporting.models import ReportData, PeriodComparison
from analyzers.base import Severity
from utils.formatting import fmt_currency


# ── Severity colours ──────────────────────────────────────────────────────────
_SEV_COLOR = {
    "CRITICAL": ("#B71C1C", "#FFEBEE"),
    "HIGH":     ("#E65100", "#FFF3E0"),
    "MEDIUM":   ("#F57F17", "#FFFDE7"),
    "LOW":      ("#1B5E20", "#E8F5E9"),
}

_PRIORITY_COLOR = {
    "HIGH":   "#B71C1C",
    "MEDIUM": "#E65100",
    "LOW":    "#5F6368",
}


# ── Entry point ───────────────────────────────────────────────────────────────

class HTMLReporter:
    """Generates a self-contained HTML audit report and opens it in the browser."""

    def generate(self, data: ReportData) -> Path:
        html = _render(data)
        tmp = Path(tempfile.mkdtemp()) / f"opticloud_{data.project_id}.html"
        tmp.write_text(html, encoding="utf-8")
        webbrowser.open(tmp.as_uri())
        return tmp


# ── Renderer ──────────────────────────────────────────────────────────────────

def _render(data: ReportData) -> str:
    cmp: Optional[PeriodComparison] = getattr(data, "three_month_comparison", None)
    sev    = data.engine_result.findings_by_severity()
    secsev = data.security_findings_by_severity()
    savings = sum(r.estimated_savings_usd for r in data.engine_result.recommendations
                  if r.estimated_savings_usd > 0)
    period = (f"{data.time_range_start.strftime('%b %d')} – "
              f"{data.time_range_end.strftime('%b %d, %Y')}")
    generated = data.report_generated_at.strftime("%Y-%m-%d %H:%M UTC")

    body = "".join([
        _section_cover(data, sev, secsev, savings, period, generated),
        _section_cost(data, cmp),
        _section_utilization(data),
        _section_cost_recs(data),
        _section_security(data, secsev, sev),
        _section_recommendations(data),
    ])

    return _html_page(data.project_id, period, body)


# ── CSS + page shell ──────────────────────────────────────────────────────────

def _html_page(project_id: str, period: str, body: str) -> str:
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>GCP Audit Report — {_esc(project_id)}</title>
<style>
/* ── Reset & base ─────────────────────────── */
*, *::before, *::after {{ box-sizing: border-box; margin: 0; padding: 0; }}
body {{
  font-family: "Segoe UI", Arial, sans-serif;
  font-size: 13px;
  color: #202124;
  background: #f8f9fa;
  padding: 0 0 40px;
}}
a {{ color: #1A73E8; }}

/* ── Print button ─────────────────────────── */
#print-bar {{
  position: sticky; top: 0; z-index: 100;
  background: #1A73E8; color: #fff;
  display: flex; align-items: center; justify-content: space-between;
  padding: 10px 32px;
  box-shadow: 0 2px 6px rgba(0,0,0,.2);
}}
#print-bar span {{ font-size: 13px; opacity: .85; }}
#print-btn {{
  background: #fff; color: #1A73E8;
  border: none; border-radius: 4px;
  padding: 7px 20px; font-size: 13px; font-weight: 700;
  cursor: pointer; letter-spacing: .3px;
}}
#print-btn:hover {{ background: #E8F0FE; }}

/* ── Page wrapper ─────────────────────────── */
.page {{
  max-width: 900px; margin: 24px auto;
  background: #fff; border-radius: 8px;
  box-shadow: 0 1px 6px rgba(0,0,0,.12);
  overflow: hidden;
}}

/* ── Banner ───────────────────────────────── */
.banner {{
  background: #0D47A1;
  display: flex; justify-content: space-between; align-items: center;
  padding: 20px 28px;
}}
.banner-title {{ color: #fff; font-size: 20px; font-weight: 700; }}
.banner-meta  {{ color: #8AB4F8; font-size: 11px; line-height: 1.6; text-align: right; }}

/* ── Section header ───────────────────────── */
.sec-head {{
  background: #1A73E8; color: #fff;
  padding: 8px 18px; font-size: 11px; font-weight: 700;
  letter-spacing: .8px; margin: 24px 0 14px;
}}
.content {{ padding: 0 24px; }}

/* ── KPI cards ────────────────────────────── */
.kpi-row {{
  display: grid; grid-template-columns: repeat(5, 1fr);
  gap: 0; border: 1px solid #E8EAED; border-radius: 6px; overflow: hidden;
  margin-bottom: 18px;
}}
.kpi-card {{
  padding: 10px 8px; text-align: center;
  border-right: 1px solid #E8EAED;
}}
.kpi-card:last-child {{ border-right: none; }}
.kpi-label  {{ font-size: 9px; font-weight: 700; letter-spacing: .6px; margin-bottom: 4px; }}
.kpi-value  {{ font-size: 16px; font-weight: 700; line-height: 1.2; }}
.kpi-sub    {{ font-size: 9px; color: #5F6368; margin-top: 3px; }}

/* ── Stat row (3-box cost / 4-box security) ── */
.stat-row {{
  display: grid; gap: 0;
  border: 1px solid #E8EAED; border-radius: 6px; overflow: hidden;
  margin-bottom: 18px;
}}
.stat-row.cols-3 {{ grid-template-columns: repeat(3, 1fr); }}
.stat-row.cols-4 {{ grid-template-columns: repeat(4, 1fr); }}
.stat-card {{
  padding: 16px 12px; text-align: center;
  border-right: 1px solid #E8EAED;
}}
.stat-card:last-child {{ border-right: none; }}
.stat-card .s-label {{ font-size: 9px; font-weight: 700; letter-spacing: .7px; margin-bottom: 6px; }}
.stat-card .s-value {{ font-size: 22px; font-weight: 700; line-height: 1; }}
.stat-card .s-sub   {{ font-size: 10px; color: #5F6368; margin-top: 6px; }}

/* ── Tables ───────────────────────────────── */
table {{
  width: 100%; border-collapse: collapse;
  font-size: 12px; margin-bottom: 16px;
}}
th {{
  background: #E8F0FE; color: #0D47A1;
  font-weight: 700; padding: 6px 8px;
  text-align: left; border-bottom: 2px solid #1A73E8;
  white-space: nowrap;
}}
th.num, td.num {{ text-align: right; white-space: nowrap; }}
td {{
  padding: 5px 8px; border-bottom: 1px solid #E8EAED;
  vertical-align: top;
}}
tr:nth-child(even) td {{ background: #F8F9FA; }}
tr:hover td {{ background: #EEF2FF; }}
.tag-crit {{ color: #B71C1C; font-weight: 700; }}
.tag-high {{ color: #E65100; font-weight: 700; }}
.tag-med  {{ color: #F57F17; font-weight: 700; }}
.tag-low  {{ color: #1B5E20; font-weight: 700; }}
.rising  {{ color: #B71C1C; font-weight: 700; }}
.falling {{ color: #1B5E20; font-weight: 700; }}
.stable  {{ color: #5F6368; }}

/* ── Recommendation blocks ────────────────── */
.rec {{
  border: 1px solid #E8EAED; border-radius: 6px;
  padding: 12px 16px; margin-bottom: 10px;
}}
.rec-title {{ font-size: 13px; font-weight: 700; margin-bottom: 4px; }}
.rec-meta  {{ font-size: 11px; color: #5F6368; margin-bottom: 6px; }}
.rec-desc  {{ font-size: 12px; margin-bottom: 6px; }}
.rec-steps {{ font-size: 11px; color: #444; padding-left: 16px; }}
.rec-steps li {{ margin-bottom: 2px; }}
.savings-banner {{
  background: #E8F5E9; border: 1px solid #1B5E20;
  border-radius: 6px; padding: 10px 16px;
  text-align: center; font-size: 13px;
  color: #1B5E20; font-weight: 700; margin-bottom: 14px;
}}

/* ── Services overview table ──────────────── */
.svc-wrap {{ margin-bottom: 20px; }}

/* ── H2 sub-heading ───────────────────────── */
h2 {{
  font-size: 12px; color: #0D47A1; font-weight: 700;
  margin: 16px 0 8px; border-bottom: 1px solid #E8EAED; padding-bottom: 4px;
}}

/* ── Print styles ─────────────────────────── */
html, * {{ -webkit-print-color-adjust: exact; print-color-adjust: exact; }}
@media print {{
  @page {{ size: A4; margin: 12mm 14mm; }}
  body    {{ background: #fff; padding: 0; font-size: 11px; }}
  #print-bar {{ display: none !important; }}
  .page   {{ max-width: 100%; box-shadow: none; border-radius: 0; margin: 0; }}
  .sec-head {{ margin-top: 0; }}
  .rec    {{ break-inside: avoid; }}
  table   {{ font-size: 10px; }}
  th, td  {{ padding: 4px 6px; }}
  /* Force page breaks between major sections */
  .break-before {{ break-before: page; }}
  tr      {{ break-inside: avoid; }}
  .util-card {{ break-inside: avoid; }}
  /* Force Chrome to preserve all background colours when printing */
  .banner, .sec-head, th,
  .tag-crit, .tag-high, .tag-med, .tag-low,
  .savings-banner, .rec
  {{
    -webkit-print-color-adjust: exact !important;
    print-color-adjust: exact !important;
  }}
}}

/* ── Utilization cards ─────────────────── */
.util-card {{
  border: 1px solid #E8EAED; border-radius: 6px;
  padding: 14px 16px; margin-bottom: 12px;
}}
.util-hdr {{
  display: flex; justify-content: space-between; align-items: flex-start;
  margin-bottom: 10px;
}}
.util-info {{ display: flex; flex-wrap: wrap; gap: 6px; align-items: baseline; }}
.util-name {{ font-weight: 700; font-size: 13px; }}
.util-region {{ font-size: 11px; color: #5F6368; }}
.util-config {{
  font-size: 10px; background: #E8F0FE; color: #1A73E8;
  border-radius: 3px; padding: 1px 5px; font-weight: 600;
}}
.util-badge {{
  font-size: 10px; font-weight: 700; border-radius: 3px;
  padding: 3px 9px; white-space: nowrap; margin-left: 8px; flex-shrink: 0;
}}
.badge-ok     {{ background: #E8F5E9; color: #1B5E20; }}
.badge-idle   {{ background: #F3E5F5; color: #6A1B9A; }}
.badge-under  {{ background: #FFF3E0; color: #E65100; }}
.badge-lowuse {{ background: #FFFDE7; color: #F57F17; }}
.badge-high   {{ background: #FFEBEE; color: #B71C1C; }}
.badge-over   {{ background: #B71C1C; color: #fff; }}
.badge-nodata {{ background: #F5F5F5; color: #9E9E9E; }}
.util-tbl {{ margin-bottom: 8px; width: 100%; }}
.util-tbl th {{ font-size: 10px; padding: 4px 6px; }}
.util-tbl td {{ font-size: 11px; padding: 4px 6px; }}
.util-tbl td.r {{ text-align: right; white-space: nowrap; }}
.util-pattern {{
  font-size: 11px; color: #0D47A1; margin-bottom: 7px;
  background: #E8F0FE; padding: 5px 10px; border-radius: 4px;
  border-left: 3px solid #1A73E8;
}}
.util-action {{
  font-size: 11px; color: #202124;
  background: #F8F9FA; padding: 6px 10px; border-radius: 4px;
  border-left: 3px solid #5F6368;
}}
.util-savings {{ font-weight: 700; color: #1B5E20; margin-left: 6px; }}
.util-nodata  {{ font-size: 11px; color: #9E9E9E; font-style: italic; margin-bottom: 4px; }}

/* ── Cost Recommendations ─────────────── */
.cr-summary {{
  background: #E8EAF6; border-left: 4px solid #3F51B5; border-radius: 4px;
  padding: 10px 14px; margin-bottom: 16px; font-size: 12px; color: #1A237E;
  line-height: 1.7;
}}
.cr-section-bar {{
  padding: 9px 14px; border-radius: 5px 5px 0 0;
  font-size: 12px; font-weight: 700; color: #fff;
  margin-top: 20px; margin-bottom: 0;
}}
/* One card per service */
.cr-card {{
  border: 1px solid #E0E0E0; border-radius: 0 0 5px 5px;
  margin-bottom: 12px; overflow: hidden;
}}
.cr-card + .cr-card {{ border-radius: 4px; }}
.cr-card-hdr {{
  display: flex; align-items: center; flex-wrap: wrap; gap: 6px;
  padding: 9px 14px; background: #F5F5F5;
  border-bottom: 1px solid #E0E0E0;
}}
.cr-card-left {{ display: flex; align-items: center; flex-wrap: wrap; gap: 6px; flex: 1; }}
.cr-rsrc {{ font-weight: 700; font-size: 13px; color: #202124; }}
.cr-svc-tag {{
  font-size: 10px; background: #ECEFF1; color: #37474F;
  padding: 1px 7px; border-radius: 10px; font-weight: 600;
}}
.cr-reg-tag {{ font-size: 10px; color: #9E9E9E; }}
.cr-cfg-tag {{
  font-size: 10px; background: #E8F0FE; color: #1A73E8;
  padding: 1px 7px; border-radius: 10px; font-weight: 600;
}}
.cr-card-body {{ padding: 12px 16px; }}
.cr-row-label {{
  font-size: 11px; font-weight: 700; color: #37474F;
  margin: 10px 0 3px; padding: 0;
}}
.cr-row-label:first-child {{ margin-top: 0; }}
.cr-body {{ font-size: 11px; color: #202124; margin: 0 0 4px 0; line-height: 1.5; }}
.cr-bullets {{
  margin: 2px 0 6px 18px; padding: 0;
  font-size: 11px; color: #202124; line-height: 1.7;
}}
.cr-bullets.cr-action-box {{
  background: #F8F9FA; border-left: 3px solid #1A73E8;
  padding: 6px 10px 6px 28px; border-radius: 0 4px 4px 0;
  margin-left: 0;
}}
.cr-action-box {{
  background: #F8F9FA; border-left: 3px solid #1A73E8;
  padding: 6px 10px; border-radius: 0 4px 4px 0; font-size: 11px;
  color: #202124; line-height: 1.5;
}}
.cr-periods {{
  margin: 3px 0 6px 18px; padding: 0;
  font-size: 11px; color: #202124; line-height: 1.6;
}}
.cr-periods li {{ margin-bottom: 1px; }}
.cr-cost-footer {{
  display: flex; flex-wrap: wrap; gap: 16px;
  margin-top: 10px; padding-top: 8px;
  border-top: 1px solid #EEEEEE; font-size: 11px;
}}
.cr-pred {{ color: #5F6368; }}
.cr-badge-upgrade {{
  font-size: 10px; font-weight: 700; background: #FFEBEE; color: #B71C1C;
  border-radius: 3px; padding: 2px 8px; white-space: nowrap; flex-shrink: 0;
}}
.cr-badge-savings {{
  font-size: 10px; font-weight: 700; background: #E8F5E9; color: #1B5E20;
  border-radius: 3px; padding: 2px 8px; white-space: nowrap; flex-shrink: 0;
}}
</style>
</head>
<body>
<div id="print-bar">
  <span>OptiCloud — GCP Audit Report &nbsp;|&nbsp; {_esc(period)}</span>
  <button id="print-btn" onclick="window.print()">&#x1F4BE; Save as PDF / Print</button>
</div>
<div class="page">
{body}
</div>
</body>
</html>"""


# ── Cover ─────────────────────────────────────────────────────────────────────

def _section_cover(data: ReportData, sev: dict, secsev: dict,
                   savings: float, period: str, generated: str) -> str:
    cmp: Optional[PeriodComparison] = getattr(data, "three_month_comparison", None)
    delta_str = ""
    if cmp:
        arrow = "▲" if cmp.delta_pct > 0 else "▼"
        col   = "#B71C1C" if cmp.delta_pct > 5 else ("#1B5E20" if cmp.delta_pct < -5 else "#5F6368")
        delta_str = f' <span style="color:{col};font-size:10px">{arrow}{abs(cmp.delta_pct):.1f}%</span>'

    prior_str = f"prior: {fmt_currency(cmp.total_cost_prior)}" if cmp else "No prior data"
    svc_count = len(data.engine_result.resources_by_service)

    kpi_cards = [
        ("RESOURCES",    str(data.total_resources),
         f"{svc_count} services",         "#1A73E8", "#E8F0FE"),
        ("FINDINGS",
         f'<span style="color:#B71C1C">{sev["CRITICAL"]}C</span>&nbsp;'
         f'<span style="color:#E65100">{sev["HIGH"]}H</span>&nbsp;'
         f'{sev["MEDIUM"]}M',
         f'{sev["LOW"]} low',             "#D93025", "#FCE8E6"),
        ("SECURITY",
         f'<span style="color:#B71C1C">{secsev["CRITICAL"]}C</span>&nbsp;'
         f'<span style="color:#E65100">{secsev["HIGH"]}H</span>&nbsp;'
         f'{secsev["MEDIUM"]}M',
         f'{secsev["LOW"]} low',          "#E37400", "#FEF7E0"),
        ("PERIOD SPEND",
         f'{fmt_currency(data.total_cost_usd)}{delta_str}',
         prior_str,                       "#1E8E3E", "#E6F4EA"),
        ("EST. SAVINGS",
         fmt_currency(savings),
         "per month" if savings > 0 else "no savings identified",
         "#1E8E3E" if savings > 0 else "#5F6368",
         "#E6F4EA" if savings > 0 else "#F8F9FA"),
    ]

    cards_html = ""
    for label, val, sub, accent, bg in kpi_cards:
        cards_html += (
            f'<div class="kpi-card" style="background:{bg}">'
            f'<div class="kpi-label" style="color:{accent}">{label}</div>'
            f'<div class="kpi-value">{val}</div>'
            f'<div class="kpi-sub">{sub}</div>'
            f'</div>'
        )

    # Services table
    svc_rows = ""
    for svc in sorted(data.engine_result.resources_by_service):
        res_c  = sum(1 for r in data.engine_result.resources_by_service[svc]
                     if not r.id.startswith("__"))
        svc_rows += (
            f'<tr><td>{_esc(svc)}</td>'
            f'<td class="num">{res_c}</td></tr>'
        )

    return f"""
<div class="banner">
  <div class="banner-title">GCP Audit Report</div>
  <div class="banner-meta">
    <b>{_esc(data.project_id)}</b> — {_esc(data.project_display_name)}<br>
    Period: {_esc(period)}<br>
    Generated: {_esc(generated)}
  </div>
</div>

<div class="sec-head">SUMMARY</div>
<div class="content">
  <div class="kpi-row">{cards_html}</div>

  <h2>Services Overview</h2>
  <div class="svc-wrap">
    <table>
      <tr><th>GCP Service</th><th class="num">Resources</th></tr>
      {svc_rows}
    </table>
  </div>
</div>"""


# ── Cost Trend ────────────────────────────────────────────────────────────────

def _section_cost(data: ReportData, cmp: Optional[PeriodComparison]) -> str:
    out = ['<div class="sec-head break-before">COST TREND ANALYSIS</div><div class="content">']
    out.append(f'<p style="margin-bottom:12px">Billing for project <b>{_esc(data.project_id)}</b>'
               f' — current analysis window vs prior equal-length window.</p>')

    if cmp is None:
        out.append('<p style="color:#5F6368">Billing data unavailable.</p></div>')
        return "".join(out)

    arrow   = "▲" if cmp.delta_usd > 0 else "▼"
    col     = "#B71C1C" if cmp.delta_pct > 5 else ("#1B5E20" if cmp.delta_pct < -5 else "#5F6368")
    out.append(f"""
<div class="stat-row cols-3">
  <div class="stat-card" style="background:#F8F9FA">
    <div class="s-label" style="color:#1A73E8">ANALYSIS WINDOW</div>
    <div class="s-value">{fmt_currency(cmp.total_cost_current)}</div>
    <div class="s-sub">{_esc(cmp.current_label)}</div>
    <div style="font-size:9px;color:#9E9E9E;margin-top:3px">* Includes charges up to yesterday &mdash; GCP Console display typically lags 1&ndash;2 days behind BigQuery</div>
  </div>
  <div class="stat-card" style="background:#F8F9FA">
    <div class="s-label" style="color:#1A73E8">PRIOR WINDOW</div>
    <div class="s-value">{fmt_currency(cmp.total_cost_prior)}</div>
    <div class="s-sub">{_esc(cmp.prior_label)}</div>
    <div style="font-size:9px;color:#9E9E9E;margin-top:3px">* BigQuery billing may not yet reflect all adjustments &mdash; can differ from GCP Console</div>
  </div>
  <div class="stat-card" style="background:#E8F0FE;border:2px solid #1A73E8">
    <div class="s-label" style="color:{col}">CHANGE</div>
    <div class="s-value" style="color:{col}">{arrow} {fmt_currency(abs(cmp.delta_usd))}</div>
    <div class="s-sub" style="color:{col}">{arrow} {abs(cmp.delta_pct):.1f}% period over period</div>
  </div>
</div>""")

    # Service trend table
    _SKIP_SVCS = {"Invoice"}
    visible = [t for t in cmp.service_trends
               if (t.cost_current >= 0.005 or t.cost_prior >= 0.005)
               and t.service not in _SKIP_SVCS][:20]
    if visible:
        out.append('<h2>Service Cost Breakdown — Period over Period</h2>')
        out.append('<table><tr><th>Service</th><th class="num">Current</th>'
                   '<th class="num">Prior</th><th class="num">Change ($)</th>'
                   '<th class="num">Change (%)</th><th>Trend</th></tr>')
        for t in visible:
            if t.delta_usd > 0:
                trend = '<span class="rising">▲ Rising</span>'
            elif t.delta_usd < 0:
                trend = '<span class="falling">▼ Reduced</span>'
            else:
                trend = '<span class="stable">— Stable</span>'
            out.append(
                f'<tr>'
                f'<td>{_esc(t.service[:45])}</td>'
                f'<td class="num">{fmt_currency(t.cost_current)}</td>'
                f'<td class="num">{fmt_currency(t.cost_prior)}</td>'
                f'<td class="num">{fmt_currency(t.delta_usd)}</td>'
                f'<td class="num">{t.delta_pct:+.1f}%</td>'
                f'<td>{trend}</td></tr>'
            )
        out.append('</table>')

    out.append('</div>')
    return "".join(out)


# ── Utilisation Analysis ──────────────────────────────────────────────────────

def _section_utilization(data: ReportData) -> str:
    """Per-resource utilisation cards for Compute Engine, Cloud Run, and Cloud SQL."""
    from collections import defaultdict

    TARGET_SERVICES = {"Compute Engine", "Cloud Run", "Cloud SQL"}
    resources = [
        r for r in data.engine_result.resources
        if r.service_name in TARGET_SERVICES and not r.id.startswith("__")
    ]
    if not resources:
        return ""

    num_days = max(1, (data.time_range_end - data.time_range_start).days)
    window_label = (
        f"{data.time_range_start.strftime('%b %d')} – "
        f"{data.time_range_end.strftime('%b %d, %Y')} ({num_days}d)"
    )
    # Compute the display interval (matches auto-alignment in metrics_collector)
    # Target ~1440 buckets; 30d → 1800s (30 min), 7d → 600s (10 min), etc.
    total_secs = max(1, (data.time_range_end - data.time_range_start).total_seconds())
    raw_secs   = max(60, int(total_secs) // 1440)
    interval_sec = next((n for n in (60, 300, 600, 900, 1800, 3600) if n >= raw_secs), 3600)
    interval_label = (
        f"{interval_sec // 60}-min" if interval_sec < 3600 else "1-hr"
    )
    out = [
        '<div class="sec-head break-before">UTILIZATION ANALYSIS</div>'
        '<div class="content">'
        f'<p style="margin-bottom:14px;color:#5F6368">Per-resource CPU, memory, and traffic '
        f'metrics analysed over <b>{num_days} days</b> ({window_label}). '
        f'Values shown are the peak within each {interval_label} window (worst container/instance). '
        f'<b>Current</b> = most recent {interval_label} reading.</p>'
    ]

    order = ["Compute Engine", "Cloud Run", "Cloud SQL"]
    resources.sort(key=lambda r: (order.index(r.service_name) if r.service_name in order else 99, r.name))

    current_svc = None
    for resource in resources:
        if resource.service_name != current_svc:
            current_svc = resource.service_name
            out.append(f'<h2>{_esc(current_svc)}</h2>')

        rm   = data.engine_result.metrics.get(resource.id)
        cfg  = data.engine_result.configs.get(resource.id)
        recs = [r for r in data.engine_result.recommendations if r.resource_id == resource.id]

        verdict, badge_cls, action, savings_usd = _util_verdict(resource.service_name, rm, cfg, recs, num_days, interval_sec)
        config_label = _util_config_label(resource.service_name, cfg)
        pattern_note = _util_pattern(resource.service_name, rm)

        out.append('<div class="util-card">')

        # Header
        out.append(
            f'<div class="util-hdr">'
            f'<div class="util-info">'
            f'<span class="util-name">{_esc(resource.name)}</span>'
            + (f'<span class="util-region">{_esc(resource.region)}</span>' if resource.region else '')
            + (f'<span class="util-config">{_esc(config_label)}</span>' if config_label else '')
            + f'</div>'
            f'<span class="util-badge {badge_cls}">{verdict}</span>'
            f'</div>'
        )

        # Metrics table
        if rm:
            rows = _util_metric_rows(resource.service_name, rm)
            if rows:
                out.append(
                    '<table class="util-tbl">'
                    '<tr>'
                    '<th style="text-align:left">Metric</th>'
                    '<th style="text-align:right;width:70px">Min</th>'
                    '<th style="text-align:right;width:70px">Avg</th>'
                    '<th style="text-align:right;width:70px">Max</th>'
                    '<th style="text-align:right;width:70px">Current</th>'
                    '</tr>'
                )
                out.extend(rows)
                out.append('</table>')
        else:
            out.append('<p class="util-nodata">No monitoring data available for this resource.</p>')

        # Pattern note
        if pattern_note:
            out.append(f'<p class="util-pattern">&#128200;&nbsp;{_esc(pattern_note)}</p>')

        # Action + savings
        if action:
            sav_html = (
                f' <span class="util-savings">Est. savings: {fmt_currency(savings_usd)}/mo</span>'
                if savings_usd > 0 else ''
            )
            out.append(f'<div class="util-action">{_esc(action)}{sav_html}</div>')

        out.append('</div>')  # close util-card

    out.append('</div>')
    return ''.join(out)


def _util_config_label(svc: str, cfg) -> str:
    if not cfg:
        return ""
    if svc == "Compute Engine":
        return cfg.raw.get("machineType", "").rsplit("/", 1)[-1]
    if svc == "Cloud Run":
        tmpl = cfg.raw.get("template", {}) or {}
        spec = tmpl.get("spec", {}) or {}
        containers = spec.get("containers", []) or []
        limits = (containers[0] or {}).get("resources", {}).get("limits", {}) if containers else {}
        cpu = limits.get("cpu", "")
        mem = limits.get("memory", "")
        if cpu or mem:
            return f"{cpu} CPU / {mem}" if cpu and mem else (cpu or mem)
        return ""
    if svc == "Cloud SQL":
        tier = cfg.raw.get("settings", {}).get("tier", "")
        # Try known tier map first for exact CPU/RAM
        from reporting.excel_reporter import _SQL_TIER_MAP
        info = _SQL_TIER_MAP.get(tier)
        if info:
            return f"{tier} ({info['display_cpu']} vCPU, {info['display_ram']})"
        # db-custom-N-M  → N vCPU, M MB RAM
        parts = tier.split("-")
        if len(parts) >= 4 and parts[1] == "custom":
            try:
                vcpu = int(parts[2])
                ram_mb = int(parts[3])
                ram_str = f"{ram_mb} MB" if ram_mb < 1024 else f"{round(ram_mb / 1024, 2)} GB"
                return f"{tier} ({vcpu} vCPU, {ram_str})"
            except ValueError:
                pass
        return tier
    return ""


def _util_verdict(svc: str, rm, cfg, recs: list, num_days: int = 30, interval_sec: int = 1800) -> tuple:
    """Returns (verdict_label, badge_css_class, action_text, savings_usd)."""
    cpu  = rm.get("cpu_utilization")   if rm else None
    mem  = rm.get("memory_utilization") if rm else None
    req  = rm.get("request_count")     if rm else None
    conn = rm.get("connections")        if rm else None

    savings = sum(r.estimated_savings_usd for r in recs if r.estimated_savings_usd > 0)

    if svc == "Cloud Run":
        has_req_data    = req is not None and not req.is_empty
        has_traffic     = has_req_data and req.total > 0
        has_cpu_data    = cpu is not None and not cpu.is_empty
        inst            = rm.get("instance_count") if rm else None
        peak_instances  = inst.max_val if (inst and not inst.is_empty) else 0.0
        # Cloud Run Gen2 scales to zero: average CPU over the full window is near 0
        # even for busy services (idle time dominates). Use request_count and
        # instance_count as the primary activity signal, not average CPU.
        no_cpu_activity = not has_cpu_data or cpu.max_val < 0.005

        # No metrics at all → Cloud Monitoring only emits data when traffic exists → IDLE
        if not has_req_data and not has_cpu_data:
            return (
                "IDLE", "badge-idle",
                f"No monitoring data returned for this service over the last {num_days} days. "
                "Cloud Monitoring only emits metrics when a service receives traffic or runs — "
                "the absence of any data confirms this service is idle. "
                "Consider deleting it to eliminate any standby or minimum-instance costs.",
                savings,
            )

        # Have request data and it confirms zero traffic → IDLE
        if has_req_data and not has_traffic and no_cpu_activity:
            evidence = [f"0 requests recorded over {num_days} days"]
            if has_cpu_data: evidence.append(f"max CPU {cpu.max_val*100:.2f}%")
            return (
                "IDLE", "badge-idle",
                f"Confirmed idle ({'; '.join(evidence)}). "
                "This service appears completely unused. "
                "Consider deleting it to eliminate any standby or minimum-instance costs.",
                savings,
            )

        # Service has traffic — assess load.
        # HIGH LOAD: many concurrent instances at peak (sustained load),
        # or p95 CPU > 60% (meaningful for services that don't scale to zero).
        if peak_instances >= 5:
            return (
                "HIGH LOAD", "badge-high",
                f"Peak concurrent instances: {peak_instances:.0f} (hourly avg) over {num_days} days. "
                f"Total requests: {int(req.total):,}. "
                "The service is handling significant sustained load. "
                "Review max instance count and CPU allocation to avoid throttling.",
                0.0,
            )
        # Now working with P99 peak values (ALIGN_PERCENTILE_99 + REDUCE_MAX).
        # avg_val = typical peak CPU across the window; p95_val = worst 95th pct bucket.
        if has_cpu_data and cpu.p95_val > 0.70:
            return (
                "HIGH LOAD", "badge-high",
                f"P95 peak CPU is {cpu.p95_val*100:.0f}% over {num_days} days — the service is frequently "
                "near its CPU limit and may throttle requests. "
                "Consider increasing the CPU limit or max instance count.",
                0.0,
            )

        # Service has traffic but low CPU average — expected for scale-to-zero services.
        if has_traffic:
            req_per_day = req.total / max(1, num_days)
            if req_per_day < 10:
                return (
                    "UNDERUTILIZED", "badge-under",
                    f"Service received {int(req.total):,} requests over {num_days} days "
                    f"({req_per_day:.1f}/day) — very low traffic. "
                    "Consider merging with another service or reducing minimum instance count.",
                    savings,
                )
            return (
                "HEALTHY", "badge-ok",
                f"Service is active: {int(req.total):,} requests over {num_days} days "
                f"({req_per_day:.0f}/day avg). No action needed.",
                0.0,
            )

        return ("HEALTHY", "badge-ok", "Resource is operating within normal parameters. No action needed.", 0.0)

    if svc == "Compute Engine":
        if not cpu or cpu.is_empty:
            return ("NO DATA", "badge-nodata", "No CPU metrics found for this VM in the analysis window.", 0.0)
        if cpu.avg_val < 0.02:
            cfg_label = _util_config_label(svc, cfg)
            return (
                "IDLE", "badge-idle",
                f"Average CPU is {cpu.avg_val*100:.1f}% over the last {num_days} days — effectively idle. "
                + (f"A {cfg_label} instance " if cfg_label else "This instance ")
                + "is running with no meaningful workload. "
                "Consider stopping or deleting it to eliminate compute charges.",
                savings,
            )
        if cpu.avg_val < 0.10:
            cfg_label = _util_config_label(svc, cfg)
            return (
                "UNDERUTILIZED", "badge-under",
                f"Average CPU is {cpu.avg_val*100:.1f}% (p95: {cpu.p95_val*100:.1f}%) over {num_days} days. "
                + (f"Consider downsizing from {cfg_label} to a smaller machine type. " if cfg_label else "Consider downsizing. ")
                + "This is likely to reduce your monthly compute costs.",
                savings,
            )
        if 0.10 <= cpu.avg_val < 0.20:
            return (
                "LOW USE", "badge-lowuse",
                f"Average CPU is {cpu.avg_val*100:.1f}% over {num_days} days. Usage is consistent but low. "
                "This VM is a good candidate for a 1-year Committed Use Discount (~30% savings). "
                "No right-sizing needed.",
                savings if savings > 0 else 0.0,
            )
        if cpu.p95_val > 0.90:
            return (
                "OVERLOADED", "badge-over",
                f"P95 CPU is {cpu.p95_val*100:.0f}% and average is {cpu.avg_val*100:.0f}% over {num_days} days. "
                "The VM is consistently under heavy load — performance is likely degraded. "
                "Strongly recommend upscaling to a larger machine type. Note: this will increase cost.",
                0.0,
            )
        if cpu.p95_val > 0.75:
            return (
                "HIGH LOAD", "badge-high",
                f"P95 CPU is {cpu.p95_val*100:.0f}% over {num_days} days. The VM is frequently near capacity. "
                "Monitor for performance issues. If load persists, upscaling is recommended — "
                "note that upscaling will increase costs.",
                0.0,
            )
        return ("HEALTHY", "badge-ok", "VM is operating within normal CPU parameters. No action needed.", 0.0)

    if svc == "Cloud SQL":
        if not cpu or cpu.is_empty:
            return ("NO DATA", "badge-nodata", "No CPU metrics found for this instance in the analysis window.", 0.0)

        # Detect burst high-load periods (same logic as Cost Recommendations)
        from reporting.excel_reporter import _find_periods  # noqa: PLC0415
        interval_min = max(1, interval_sec // 60)
        high_periods = _find_periods(cpu.timestamps, cpu.values, 0.85, min_buckets=2)
        if high_periods:
            n    = len(high_periods)
            peak = max(p["peak"] for p in high_periods)
            return (
                "HIGH LOAD", "badge-high",
                f"{n} high-load incident{'s' if n > 1 else ''} detected — CPU peaked at "
                f"{peak*100:.0f}% during these periods. Database is under pressure; queries may "
                "slow down or your application may return errors. "
                "See Cost Recommendations for suggested action steps.",
                0.0,
            )

        no_conn = not conn or conn.is_empty or conn.avg_val < 0.5
        mem_high = mem and not mem.is_empty and mem.avg_val >= 0.95
        mem_note = (
            " Memory shows 100% — this is normal for Cloud SQL: MySQL/PostgreSQL use all "
            "available RAM as a database buffer cache and do not release it. It does NOT indicate "
            "out-of-memory errors. If you experience slow queries or OOM crashes, upgrading to a "
            "larger tier will provide more cache headroom."
        ) if mem_high else ""

        if cpu.avg_val < 0.02 and no_conn:
            tier = cfg.raw.get("settings", {}).get("tier", "") if cfg else ""
            action = (
                f"CPU is effectively zero and connection count is near zero over the last {num_days} days. "
                + (f"The {tier} instance " if tier else "This instance ")
                + "is running but receiving no workload. "
                "Consider stopping or downgrading it to reduce the fixed instance cost."
                + mem_note
            )
            return ("IDLE", "badge-idle", action, savings)
        if cpu.avg_val < 0.10:
            action = (
                f"Average CPU is {cpu.avg_val*100:.1f}% over {num_days} days with "
                + (f"avg {conn.avg_val:.0f} connections. " if conn and not conn.is_empty else "few connections. ")
                + "The database is lightly loaded. Consider downgrading to a smaller tier to reduce costs."
                + mem_note
            )
            return ("UNDERUTILIZED", "badge-under", action, savings)
        # Thresholds applied to peak values (ALIGN_MAX + REDUCE_MAX)
        if cpu.avg_val > 0.70 or cpu.p95_val > 0.80:
            action = (
                f"Average peak CPU is {cpu.avg_val*100:.0f}% (max: {cpu.max_val*100:.0f}%) over {num_days} days — "
                "the database is consistently CPU-bound. "
                "Consider upgrading to a higher tier or optimising slow queries. "
                "Note: upgrading will increase the instance cost."
                + mem_note
            )
            return ("HIGH LOAD", "badge-high", action, 0.0)
        if mem_high:
            return (
                "MEM FULL", "badge-lowuse",
                "CPU is healthy but memory is at 100%. Cloud SQL databases (MySQL/PostgreSQL) "
                "use all available RAM as a buffer cache — this is normal and does not mean the "
                "instance is crashing. However on a small tier the cache is very limited, which can "
                "slow down queries that read large datasets. Consider upgrading the tier if you "
                "experience slow queries or OOM errors.",
                savings,
            )
        return ("HEALTHY", "badge-ok", "Database is operating within normal parameters. No action needed.", 0.0)

    return ("NO DATA", "badge-nodata", "", 0.0)


def _util_metric_rows(svc: str, rm) -> list:
    def pct_row(label: str, ts) -> str:
        if not ts or ts.is_empty:
            return ""
        cur = ts.current_val
        cur_style = ""
        if cur >= 0.90:
            cur_style = ' style="color:#B71C1C;font-weight:700"'
        elif cur >= 0.70:
            cur_style = ' style="color:#E65100;font-weight:700"'
        return (
            f'<tr>'
            f'<td>{label}</td>'
            f'<td class="r">{ts.min_val*100:.1f}%</td>'
            f'<td class="r" style="font-weight:700">{ts.avg_val*100:.1f}%</td>'
            f'<td class="r">{ts.max_val*100:.1f}%</td>'
            f'<td class="r"{cur_style}>{cur*100:.1f}%</td>'
            f'</tr>'
        )

    def count_row(label: str, ts) -> str:
        if not ts or ts.is_empty:
            return ""
        return (
            f'<tr>'
            f'<td>{label}</td>'
            f'<td class="r">{ts.min_val:,.1f}</td>'
            f'<td class="r" style="font-weight:700">{ts.avg_val:,.1f}</td>'
            f'<td class="r">{ts.max_val:,.1f}</td>'
            f'<td class="r">{ts.current_val:,.1f}</td>'
            f'</tr>'
        )

    rows = []
    if svc == "Compute Engine":
        rows.append(pct_row("CPU Utilization", rm.get("cpu_utilization")))
        net_in = rm.get("network_in_bytes")
        if net_in and not net_in.is_empty and net_in.avg_val > 0:
            rows.append(
                f'<tr><td>Network In</td>'
                f'<td class="r">{net_in.min_val/1024:.1f} KB/s</td>'
                f'<td class="r" style="font-weight:700">{net_in.avg_val/1024:.1f} KB/s</td>'
                f'<td class="r">{net_in.max_val/1024:.1f} KB/s</td>'
                f'<td class="r">{net_in.current_val/1024:.1f} KB/s</td></tr>'
            )
        net_out = rm.get("network_out_bytes")
        if net_out and not net_out.is_empty and net_out.avg_val > 0:
            rows.append(
                f'<tr><td>Network Out</td>'
                f'<td class="r">{net_out.min_val/1024:.1f} KB/s</td>'
                f'<td class="r" style="font-weight:700">{net_out.avg_val/1024:.1f} KB/s</td>'
                f'<td class="r">{net_out.max_val/1024:.1f} KB/s</td>'
                f'<td class="r">{net_out.current_val/1024:.1f} KB/s</td></tr>'
            )
    elif svc == "Cloud Run":
        rows.append(pct_row("CPU Utilization", rm.get("cpu_utilization")))
        rows.append(pct_row("Memory Utilization", rm.get("memory_utilization")))
        rows.append(count_row("Instance Count", rm.get("instance_count")))
        req = rm.get("request_count")
        if req and not req.is_empty:
            rows.append(
                f'<tr><td>Total Requests</td>'
                f'<td class="r" colspan="4" style="text-align:right;font-weight:700">{int(req.total):,}</td></tr>'
            )
    elif svc == "Cloud SQL":
        rows.append(pct_row("CPU Utilization", rm.get("cpu_utilization")))
        rows.append(pct_row("Memory Utilization", rm.get("memory_utilization")))
        rows.append(pct_row("Disk Utilization", rm.get("disk_utilization")))
        rows.append(count_row("Active Connections", rm.get("connections")))

    return [r for r in rows if r]


def _util_pattern(svc: str, rm) -> str:
    """Detect day-of-week patterns and peak times from metric time series."""
    from collections import defaultdict

    key_map = {"Compute Engine": "cpu_utilization", "Cloud Run": "cpu_utilization", "Cloud SQL": "cpu_utilization"}
    ts = rm.get(key_map.get(svc, "cpu_utilization")) if rm else None
    if not ts or ts.is_empty or len(ts.values) < 12:
        return ""

    # Day-of-week analysis
    by_dow: dict = defaultdict(list)
    for t, v in zip(ts.timestamps, ts.values):
        by_dow[t.strftime("%A")].append(v)

    if len(by_dow) >= 3:
        dow_avgs = {day: sum(vals) / len(vals) for day, vals in by_dow.items()}
        peak_day = max(dow_avgs, key=lambda d: dow_avgs[d])
        low_day  = min(dow_avgs, key=lambda d: dow_avgs[d])
        peak_avg = dow_avgs[peak_day]
        overall  = ts.avg_val
        if overall > 0.001 and peak_avg > overall * 1.5:
            pct_peak = peak_avg * 100
            pct_low  = dow_avgs[low_day] * 100
            return (
                f"Load pattern detected: CPU is notably higher on {peak_day}s "
                f"(avg {pct_peak:.0f}%) vs lowest on {low_day}s (avg {pct_low:.0f}%). "
                f"Overall avg: {overall*100:.0f}%. "
                f"Consider scheduling maintenance windows or scaling policies around this pattern."
            )

    # Fallback: peak time
    if ts.peak_time:
        day_name = ts.peak_time.strftime("%A, %b %d")
        hour     = ts.peak_time.strftime("%H:00 UTC")
        return f"Highest activity observed on {day_name} at {hour} (CPU {ts.max_val*100:.0f}%)."

    return ""


# ── Security ──────────────────────────────────────────────────────────────────

def _section_security(data: ReportData, secsev: dict, sev: dict) -> str:
    out = ['<div class="sec-head break-before">SECURITY ISSUES</div><div class="content">']

    boxes = [
        ("CRITICAL", str(secsev["CRITICAL"]), "", "#B71C1C", "#FFEBEE"),
        ("HIGH",     str(secsev["HIGH"]),     "", "#E65100", "#FFF3E0"),
        ("MEDIUM",   str(secsev["MEDIUM"]),   "", "#F57F17", "#FFFDE7"),
        ("LOW",      str(secsev["LOW"]),       "", "#1B5E20", "#E8F5E9"),
    ]
    cards_html = ""
    for label, val, sub, accent, bg in boxes:
        cards_html += (
            f'<div class="stat-card" style="background:{bg};border:1.5px solid {accent}">'
            f'<div class="s-label" style="color:{accent}">{label}</div>'
            f'<div class="s-value" style="color:{accent}">{val}</div>'
            f'<div class="s-sub">{sub}</div>'
            f'</div>'
        )
    out.append(f'<div class="stat-row cols-4">{cards_html}</div>')

    # Critical & High security findings
    ch_sec = [f for f in data.security_findings if f.severity.value in ("CRITICAL", "HIGH")]
    if not ch_sec:
        out.append('<p style="color:#1B5E20;margin-bottom:12px">'
                   '✓ No CRITICAL or HIGH security issues found.</p>')
    else:
        out.append(f'<h2>Critical &amp; High Security Issues ({len(ch_sec)})</h2>')
        out.append('<table><tr><th>Severity</th><th>Category</th><th>Issue</th>'
                   '<th>Resource</th><th>Remediation</th></tr>')
        for f in ch_sec[:30]:
            sev_val = f.severity.value
            cls = {"CRITICAL": "tag-crit", "HIGH": "tag-high", "MEDIUM": "tag-med", "LOW": "tag-low"}.get(sev_val, "")
            out.append(
                f'<tr>'
                f'<td><span class="{cls}">{_esc(sev_val)}</span></td>'
                f'<td>{_esc(f.category[:20])}</td>'
                f'<td>{_esc(f.title[:55])}</td>'
                f'<td>{_esc(f.resource_name[:28])}</td>'
                f'<td>{_esc(f.remediation[:65])}</td></tr>'
            )
        out.append('</table>')

    # Analysis critical & high findings — grouped to avoid repetition
    ch_ana = [f for f in data.engine_result.findings if f.severity.value in ("CRITICAL", "HIGH")]
    if ch_ana:
        # Deduplicate: group by (severity, service, title), collect affected resources
        from collections import defaultdict
        grouped: dict = defaultdict(list)
        for f in ch_ana:
            grouped[(f.severity.value, f.service_name, f.title)].append(f.resource_name)
        out.append(f'<h2>Analysis Findings — Critical &amp; High ({len(grouped)} issue type(s) across {len(ch_ana)} resource(s))</h2>')
        out.append('<table><tr><th>Severity</th><th>Service</th>'
                   '<th>Finding</th><th>Affected Resources</th></tr>')
        for (sev_val, svc, title), resources in sorted(grouped.items(),
                key=lambda x: (0 if x[0][0]=="CRITICAL" else 1, x[0][1])):
            _, bg = _SEV_COLOR.get(sev_val, ("#202124", "#fff"))
            cls = {"CRITICAL": "tag-crit", "HIGH": "tag-high"}.get(sev_val, "")
            if len(resources) == 1:
                res_text = resources[0][:40]
            else:
                res_text = f"{resources[0][:25]}… (+{len(resources)-1} more)"
            out.append(
                f'<tr>'
                f'<td><span class="{cls}">{_esc(sev_val)}</span></td>'
                f'<td>{_esc(svc[:20])}</td>'
                f'<td>{_esc(title[:60])}</td>'
                f'<td>{_esc(res_text)}</td></tr>'
            )
        out.append('</table>')

    out.append('</div>')
    return "".join(out)


# ── Recommendations ────────────────────────────────────────────────────────────

def _section_recommendations(data: ReportData) -> str:
    recs_sav  = sorted([r for r in data.engine_result.recommendations
                         if r.estimated_savings_usd > 0],
                        key=lambda r: r.estimated_savings_usd, reverse=True)
    recs_high = [r for r in data.engine_result.recommendations
                  if r.estimated_savings_usd == 0 and r.priority.value == "HIGH"]
    display   = recs_sav[:20] + recs_high[:10]

    out = ['<div class="sec-head break-before">ACTIONABLE RECOMMENDATIONS</div><div class="content">']

    if not display:
        out.append('<p>No high-priority recommendations in this analysis window.</p></div>')
        return "".join(out)

    total_sav = sum(r.estimated_savings_usd for r in recs_sav)
    if total_sav > 0:
        out.append(f'<div class="savings-banner">'
                   f'Estimated Monthly Savings: {fmt_currency(total_sav)}'
                   f' &nbsp;·&nbsp; across {len(recs_sav)} recommendations'
                   f'</div>')

    # Deduplicate recommendations with the same title — show once with count
    seen_titles: dict = {}
    deduped_display = []
    for rec in display:
        key = rec.title
        if key not in seen_titles:
            seen_titles[key] = 0
            deduped_display.append(rec)
        seen_titles[key] += 1

    for rec in deduped_display:
        extra = seen_titles.get(rec.title, 1)
        extra_note = (f' <span style="color:#5F6368;font-size:11px">(+{extra-1} similar)</span>'
                      if extra > 1 else "")
        pc  = _PRIORITY_COLOR.get(rec.priority.value, "#5F6368")
        sav = (f'&nbsp;<span style="color:#1B5E20;font-weight:700">'
               f'save {fmt_currency(rec.estimated_savings_usd)}/mo</span>'
               if rec.estimated_savings_usd > 0 else "")
        steps = "".join(f"<li>{_esc(s)}</li>" for s in rec.action_steps[:3])
        desc  = f'<p class="rec-desc">{_esc(rec.description[:220])}</p>' if rec.description else ""
        out.append(
            f'<div class="rec">'
            f'<p class="rec-title">'
            f'<span style="color:{pc}">[{rec.priority.value}]</span> '
            f'{_esc(rec.title)}{sav}{extra_note}</p>'
            f'<p class="rec-meta">{_esc(rec.service_name)} &nbsp;·&nbsp; {_esc(rec.resource_id)}</p>'
            f'{desc}'
            f'{"<ul class=rec-steps>" + steps + "</ul>" if steps else ""}'
            f'</div>'
        )

    out.append('</div>')
    return "".join(out)


# ── Cost Recommendations ──────────────────────────────────────────────────────

def _section_cost_recs(data: ReportData) -> str:
    """Plain-English cost recommendations using grouped service cards."""
    _generate_resource_insights, _excel_config_label, _allocate_cr_costs = _get_resource_insights()
    from collections import OrderedDict

    TARGET_SERVICES = {"Compute Engine", "Cloud Run", "Cloud SQL"}
    resources = [
        r for r in data.engine_result.resources
        if r.service_name in TARGET_SERVICES and not r.id.startswith("__")
    ]
    if not resources:
        return ""

    num_days     = max(1, (data.time_range_end - data.time_range_start).days)
    total_secs   = max(1, (data.time_range_end - data.time_range_start).total_seconds())
    raw_secs     = max(60, int(total_secs) // 1440)
    interval_sec = next((n for n in (60, 300, 600, 900, 1800, 3600) if n >= raw_secs), 3600)

    UPGRADE_TYPES = {"HIGH LOAD", "MEM SATURATED", "OVERLOADED", "SCALE UP"}
    SAVINGS_TYPES = {"IDLE DB", "IDLE SERVICE", "IDLE VM", "IDLE",
                     "UNDERUTILIZED", "OVERPROVISIONED", "LOW TRAFFIC", "LOW USE"}

    def _collect_groups(type_set: set) -> list:
        groups: dict = OrderedDict()
        _cr_total_usd    = next((s.total_cost for s in data.cost_by_service
                                  if s.service_description == "Cloud Run"), 0.0)
        _cr_detailed     = data.extra.get("cr_cost_by_service", {}) if hasattr(data, "extra") else {}
        _cr_proportional = _allocate_cr_costs(resources, data.engine_result, _cr_total_usd)
        for resource in resources:
            rm  = data.engine_result.metrics.get(resource.id)
            cfg = data.engine_result.configs.get(resource.id)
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
                        "service":       resource.service_name,
                        "name":          resource.name,
                        "region":        resource.region or "",
                        "config":        cfg_label,
                        "finding":       ins["type"],
                        "action":        ins.get("action", ""),
                        "cost_impact":   ins.get("cost_impact", ""),
                        "predicted":     ins.get("predicted_monthly", ""),
                        "worst_detail":  ins.get("detail", ""),
                        "worst_peak":    ins.get("peak_pct", 0),
                        "worst_avg":     ins.get("avg_pct", 0),
                        "cpu_from":      ins.get("cpu_from"),
                        "cpu_to":        ins.get("cpu_to"),
                        "tier_from":     ins.get("tier_from"),
                        "tier_to":       ins.get("tier_to"),
                        "incidents":     [],
                    }
                g = groups[key]
                if ins.get("time_window"):
                    g["incidents"].append({
                        "time_window": ins["time_window"],
                        "peak_pct":    ins.get("peak_pct", 0),
                        "avg_pct":     ins.get("avg_pct", 0),
                        "dur_str":     ins.get("dur_str", ""),
                        "dur_min":     ins.get("dur_min", 0),
                    })
                if ins.get("peak_pct", 0) > g["worst_peak"]:
                    g["worst_peak"]  = ins["peak_pct"]
                    g["worst_avg"]   = ins.get("avg_pct", 0)
                    g["worst_detail"] = ins.get("detail", "")
        return list(groups.values())

    upgrade_groups = _collect_groups(UPGRADE_TYPES)
    # Only include groups where there is a real dollar saving
    savings_groups = [
        g for g in _collect_groups(SAVINGS_TYPES)
        if g["cost_impact"].lstrip().startswith("-$")
    ]

    if not upgrade_groups and not savings_groups:
        return ""

    # ── Helpers ───────────────────────────────────────────────────────────
    def _parse_cost(ci: str) -> float:
        try:
            return float(ci.replace(",", "").lstrip("+$-").split("/")[0])
        except (ValueError, IndexError):
            return 0.0

    total_upgrade = sum(_parse_cost(g["cost_impact"]) for g in upgrade_groups if "+" in g["cost_impact"])
    total_savings = sum(_parse_cost(g["cost_impact"]) for g in savings_groups if "-" in g["cost_impact"])

    def _ci_html(ci: str) -> str:
        esc = _esc(ci)
        if ci.lstrip().startswith("+"):
            return f'<span style="color:#B71C1C;font-weight:700">{esc}</span>'
        if ci.lstrip().startswith("-"):
            return f'<span style="color:#1B5E20;font-weight:700">{esc}</span>'
        return esc

    def _render_cards(groups: list, badge_cls: str, section_colour: str, section_title: str) -> str:
        html = [
            f'<div class="cr-section-bar" style="background:{section_colour}">'
            f'{section_title}</div>'
        ]
        if not groups:
            html.append(
                '<div style="padding:12px 14px;color:#5F6368;font-size:11px;background:#FAFAFA;'
                'border:1px solid #E0E0E0;border-radius:0 0 5px 5px">'
                '<b>No cost-saving opportunities identified for this analysis window.</b><br>'
                'This can mean one of the following:<br>'
                '<ul style="margin:6px 0 0 18px;padding:0">'
                '<li>All services are already right-sized and none are idle.</li>'
                '<li>Idle services (like Cloud Run) already scale to zero — there is no fixed monthly charge to eliminate.</li>'
                '<li>The analysis window may be too short to confirm a persistent pattern. '
                'Try a longer range (e.g. 30 days) for more opportunities.</li>'
                '</ul>'
                '</div>'
            )
            return "".join(html)

        for g in groups:
            incidents = g.get("incidents", [])
            html.append('<div class="cr-card">')

            # ── Card header: service name + badges ────────────────────
            html.append(
                f'<div class="cr-card-hdr">'
                f'<div class="cr-card-left">'
                f'<span class="cr-rsrc">{_esc(g["name"])}</span>'
                f'<span class="cr-svc-tag">{_esc(g["service"])}</span>'
                + (f'<span class="cr-reg-tag">{_esc(g["region"])}</span>' if g["region"] else "")
                + (f'<span class="cr-cfg-tag">{_esc(g["config"])}</span>' if g["config"] else "")
                + f'</div>'
                f'<span class="{badge_cls}">{_esc(g["finding"])}</span>'
                f'</div>'
            )

            # ── Card body ─────────────────────────────────────────────
            html.append('<div class="cr-card-body">')

            # 1. When it happened
            if incidents:
                if len(incidents) == 1:
                    inc = incidents[0]
                    tw  = _esc(inc["time_window"])
                    pk  = inc.get("peak_pct", 0)
                    dur = _esc(inc.get("dur_str", ""))
                    suffix = ""
                    if pk:
                        suffix = f'  (peak <b>{pk}%</b>'
                        if dur: suffix += f', {dur}'
                        suffix += ')'
                    html.append(
                        f'<p class="cr-row-label">&#x1F4C5; When it happened: '
                        f'<span style="font-weight:normal">{tw}{suffix}</span></p>'
                    )
                else:
                    def _dpart(tw):
                        p = tw.split()
                        return f"{p[0]} {p[1]}" if len(p) >= 2 else tw[:6]
                    first_date = _dpart(incidents[0]["time_window"])
                    last_date  = _dpart(incidents[-1]["time_window"])
                    worst_peak = max(inc.get("peak_pct", 0) for inc in incidents)
                    date_range = f"{first_date} &ndash; {last_date}" if first_date != last_date else first_date
                    html.append(
                        f'<p class="cr-row-label">&#x1F4C5; When it happened: '
                        f'<span style="font-weight:normal">{len(incidents)} incidents &nbsp;|&nbsp; '
                        f'{date_range} &nbsp;|&nbsp; Peak: <b>{worst_peak}%</b></span></p>'
                    )
            elif g.get("time_window"):
                html.append(
                    f'<p class="cr-row-label">&#x1F4C5; Period: '
                    f'<span style="font-weight:normal">{_esc(g["time_window"])}</span></p>'
                )

            # 2. What is happening — bullet points
            finding = g["finding"]
            incidents = g.get("incidents", [])
            n = len(incidents)
            worst_peak = g.get("worst_peak", 0)
            worst_avg  = g.get("worst_avg", 0)

            if "HIGH LOAD" in finding and incidents:
                longest = max(incidents, key=lambda x: x.get("dur_min", 0))
                total_min = sum(x.get("dur_min", 0) for x in incidents)
                # import _fmt_duration from excel_reporter via the already-imported insights helper
                from reporting.excel_reporter import _fmt_duration
                detail_bullets = [
                    f"{n} high-load incident{'s' if n > 1 else ''} detected",
                    f"CPU peaked at {worst_peak}%, averaged {worst_avg}%",
                    f"Total time at high load: {_fmt_duration(total_min)} (across all incidents)",
                    "Impact: slow responses / errors for users",
                ]
            elif "MEM SATURATED" in finding:
                detail_bullets = [
                    "Memory at 100% — no headroom left",
                    "Risk: out-of-memory crashes, failed queries",
                ]
            elif "UNDERUTILIZED" in finding:
                detail_bullets = [
                    f"CPU avg only {worst_avg}% over the window",
                    "Current plan is larger than needed",
                    "Safe to downsize and save cost",
                ]
            elif "OVERPROVISIONED" in finding:
                detail_bullets = [
                    f"CPU avg only {worst_avg}% — over-allocated",
                    "Reducing allocation directly cuts cost",
                ]
            else:
                raw = g.get("worst_detail", "")
                detail_bullets = [s.strip() for s in raw.split(".") if s.strip()][:3]

            bullets_html = "".join(f"<li>{_esc(b)}</li>" for b in detail_bullets)
            html.append(
                f'<p class="cr-row-label">&#x1F4CA; What is happening:</p>'
                f'<ul class="cr-bullets">{bullets_html}</ul>'
            )

            # 3. Recommended action — bullet points
            svc = g["service"]
            if "HIGH LOAD" in finding:
                action_bullets = []
                if svc == "Cloud Run":
                    cpu_f = g.get("cpu_from")
                    cpu_t = g.get("cpu_to")
                    if cpu_f is not None and cpu_t is not None:
                        action_bullets.append(f"Increase CPU: {cpu_f:.0f} vCPU → {cpu_t:.0f} vCPU")
                    action_bullets.append("Raise max-instances to auto-scale during spikes")
                elif svc == "Cloud SQL":
                    tf = g.get("tier_from")
                    tt = g.get("tier_to")
                    if tt:
                        action_bullets.append(f"Increase database capacity: {tf} → {tt}")
                    else:
                        action_bullets.append("Optimise slow queries to reduce CPU pressure")
                        action_bullets.append("Consider a higher-spec custom configuration")
                else:
                    raw_a = g.get("action", "")
                    action_bullets.append(raw_a.split(".")[0].strip())
                action_bullets.append("Ask developer to review slow queries / hot paths")
            elif "MEM SATURATED" in finding:
                action_bullets = ["Upgrade to next plan tier (more RAM)"]
            elif finding in ("UNDERUTILIZED", "OVERPROVISIONED"):
                action_bullets = ["Downsize to the next smaller plan tier"]
            else:
                raw_a = g.get("action", "")
                action_bullets = [s.strip() for s in raw_a.split(".") if s.strip()][:3]

            act_html = "".join(f"<li>{_esc(b)}</li>" for b in action_bullets)
            html.append(
                f'<p class="cr-row-label">&#x2705; Recommended action:</p>'
                f'<ul class="cr-bullets cr-action-box">{act_html}</ul>'
            )

            # 4. Cost impact footer
            ci   = g["cost_impact"]
            pred = g["predicted"]
            if ci or pred:
                svc_g = g["service"]
                if "HIGH LOAD" in finding and svc_g == "Cloud Run":
                    html.append(
                        f'<div class="cr-cost-footer">'
                        f'<span>&#x1F4B0; <b>Cost impact:</b> {_ci_html(ci)}</span>'
                        + (f'<span class="cr-pred">&#x2192; <b>Estimated total monthly cost after upgrade: {_esc(pred)}</b></span>'
                           if pred else "")
                        + '</div>'
                    )
                else:
                    html.append(
                        f'<div class="cr-cost-footer">'
                        f'<span>&#x1F4B0; <b>Cost impact:</b> {_ci_html(ci)}</span>'
                        + (f'<span class="cr-pred">&#x2192; Est. new monthly cost: <b>{_esc(pred)}</b></span>'
                           if pred else "")
                        + '</div>'
                    )

            html.append('</div>')  # cr-card-body
            html.append('</div>')  # cr-card

        return "".join(html)

    n_up  = len(upgrade_groups)
    n_sav = len(savings_groups)
    out = [
        '<div class="sec-head break-before">COST RECOMMENDATIONS</div>'
        '<div class="content">'
        '<div class="cr-summary">'
        '<b>Two types of recommended action:</b><br>'
        f'&#x26A0;&#xFE0F;&nbsp;<b>Upgrade to fix performance</b> &mdash; '
        f'{n_up} service{"s" if n_up!=1 else ""} need attention; '
        f'estimated additional cost: <span style="color:#B71C1C;font-weight:700">+{fmt_currency(total_upgrade)}/month</span><br>'
        f'&#x1F4B0;&nbsp;<b>Save money by rightsizing</b> &mdash; '
        f'{n_sav} service{"s" if n_sav!=1 else ""} can be reduced/removed; '
        f'estimated savings: <span style="color:#1B5E20;font-weight:700">{fmt_currency(total_savings)}/month</span>'
        '</div>',

        _render_cards(
            upgrade_groups, "cr-badge-upgrade", "#C62828",
            "&#x26A0;&#xFE0F;&nbsp; SECTION 1 — Performance Issues: Services Under Pressure"
        ),

        _render_cards(
            savings_groups, "cr-badge-savings", "#2E7D32",
            "&#x1F4B0;&nbsp; SECTION 2 — Cost Savings: Resources to Downsize or Remove"
        ),

        '</div>',
    ]
    return "".join(out)
    return "".join(out)


# ── Service findings ──────────────────────────────────────────────────────────

def _section_findings(data: ReportData) -> str:
    out = ['<div class="sec-head break-before">SERVICE HEALTH &amp; FINDINGS</div><div class="content">']
    sev_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    for sev_val in sev_order:
        group = [f for f in data.engine_result.findings if f.severity.value == sev_val]
        if not group:
            continue
        col, bg = _SEV_COLOR.get(sev_val, ("#202124", "#fff"))
        cls = {"CRITICAL": "tag-crit", "HIGH": "tag-high",
               "MEDIUM": "tag-med", "LOW": "tag-low"}.get(sev_val, "")
        out.append(
            f'<h2><span class="{cls}">● {sev_val}</span>'
            f'<span style="color:#5F6368;font-weight:400"> — {len(group)} finding(s)</span></h2>'
        )
        out.append('<table><tr><th>Service</th><th>Resource</th>'
                   '<th>Finding</th><th>Detail</th></tr>')
        for f in group[:30]:
            desc = (f.description[:90] if hasattr(f, "description") and f.description
                    else f.resource_type[:35])
            out.append(
                f'<tr>'
                f'<td>{_esc(f.service_name[:22])}</td>'
                f'<td>{_esc(f.resource_name[:30])}</td>'
                f'<td>{_esc(f.title[:52])}</td>'
                f'<td>{_esc(desc)}</td></tr>'
            )
        out.append('</table>')
    out.append('</div>')
    return "".join(out)


# ── Util ──────────────────────────────────────────────────────────────────────

def _esc(text: str) -> str:
    """HTML-escape a string."""
    return (str(text)
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;"))
