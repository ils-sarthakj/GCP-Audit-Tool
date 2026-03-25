"""
Google Sheets reporter — writes audit results to a Google Spreadsheet.

Behaviour:
  - If ``sheet_id`` is provided, updates the existing spreadsheet (clears
    existing content and rewrites all sheets).
  - If ``sheet_id`` is None, creates a new spreadsheet and returns its ID.

Authentication requires the ``spreadsheets`` and ``drive`` OAuth scopes,
which are included in the default scopes in ``core/auth.py``.
"""
from __future__ import annotations

import logging
import time
from datetime import datetime
from typing import Any, Optional

from googleapiclient.discovery import build
from googleapiclient.errors import HttpError

from reporting.models import ReportData
from utils.formatting import fmt_currency

logger = logging.getLogger(__name__)

# ─── Colour helpers ───────────────────────────────────────────────────────────
def _rgb(hex_str: str) -> dict:
    """Convert a 6-char hex colour to a Sheets API RGB dict (0.0-1.0 range)."""
    h = hex_str.lstrip("#")
    r, g, b = int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)
    return {"red": r / 255, "green": g / 255, "blue": b / 255}


_COLOR_BLUE    = _rgb("1A73E8")
_COLOR_WHITE   = _rgb("FFFFFF")
_COLOR_ALT     = _rgb("F8F9FA")
_COLOR_RED_BG  = _rgb("FCDFE2")
_COLOR_RED_FG  = _rgb("DB4437")
_COLOR_ORG_BG  = _rgb("FFF3CD")
_COLOR_ORG_FG  = _rgb("FF8C00")
_COLOR_GRN_BG  = _rgb("D4EDDA")
_COLOR_GRN_FG  = _rgb("34A853")
_COLOR_AMBER   = _rgb("F4B400")

_SEV_BG = {
    "CRITICAL": _rgb("FCDFE2"),
    "HIGH":     _rgb("FFF3CD"),
    "MEDIUM":   _rgb("FFF8E1"),
    "LOW":      _rgb("D4EDDA"),
}
_SEV_FG = {
    "CRITICAL": _COLOR_RED_FG,
    "HIGH":     _rgb("E65100"),
    "MEDIUM":   _rgb("E65100"),
    "LOW":      _rgb("1B5E20"),
}


def _cell_fmt(
    value: Any,
    bold: bool = False,
    bg: Optional[dict] = None,
    fg: Optional[dict] = None,
    h_align: str = "LEFT",
    number_format: Optional[str] = None,
) -> dict:
    """Build a Sheets API CellData dict."""
    cell: dict = {}
    if isinstance(value, (int, float)):
        cell["userEnteredValue"] = {"numberValue": value}
    else:
        cell["userEnteredValue"] = {"stringValue": str(value) if value is not None else ""}

    fmt: dict = {}
    text_fmt: dict = {}
    if bold:
        text_fmt["bold"] = True
    if fg:
        text_fmt["foregroundColor"] = fg
    if text_fmt:
        fmt["textFormat"] = text_fmt
    if bg:
        fmt["backgroundColor"] = bg
    if h_align != "LEFT":
        fmt["horizontalAlignment"] = h_align
    if number_format:
        fmt["numberFormat"] = {"type": "CURRENCY", "pattern": number_format}
    if fmt:
        cell["userEnteredFormat"] = fmt
    return cell


def _header_row(values: list[str]) -> list[dict]:
    return [_cell_fmt(v, bold=True, bg=_COLOR_BLUE, fg=_COLOR_WHITE, h_align="CENTER") for v in values]


def _data_row(values: list[Any], alt: bool = False) -> list[dict]:
    bg = _COLOR_ALT if alt else None
    return [_cell_fmt(v, bg=bg) for v in values]


# ─── Sheets Reporter ──────────────────────────────────────────────────────────

_SHEETS_SCOPES = [
    "https://www.googleapis.com/auth/spreadsheets",
    "https://www.googleapis.com/auth/drive",
]


class SheetsReporter:
    """
    Writes the audit results to a Google Spreadsheet.

    Sheets and Drive scopes cannot be included in the default service account
    JWT grant alongside GCP scopes.  We create a separate scoped credential
    here so only this reporter requests those Workspace scopes.
    """

    def __init__(self, credentials, project_id: str) -> None:
        # If the credentials object supports with_scopes (SA creds), re-scope
        # it specifically for Sheets/Drive.  ADC credentials are used as-is.
        try:
            sheets_creds = credentials.with_scopes(_SHEETS_SCOPES)
        except AttributeError:
            sheets_creds = credentials  # ADC or already-scoped token

        self._service = build("sheets", "v4", credentials=sheets_creds)
        self._project_id = project_id
        self._spread = self._service.spreadsheets()

    def generate(self, data: ReportData, sheet_id: Optional[str] = None) -> str:
        """
        Write report to Google Sheets.

        Args:
            data:     Populated ``ReportData`` instance.
            sheet_id: Existing spreadsheet ID to update, or None to create new.

        Returns:
            Spreadsheet ID (useful when a new sheet was created).
        """
        ts = data.report_generated_at.strftime("%Y-%m-%d %H:%M UTC")
        title = f"GCP Audit — {data.project_id} — {ts}"

        if sheet_id:
            logger.info("Updating existing spreadsheet: %s", sheet_id)
            sid = sheet_id
            self._clear_all_sheets(sid)
        else:
            logger.info("Creating new spreadsheet: %s", title)
            sid = self._create_spreadsheet(title)

        # Build all sheet data
        sheets_data = {
            "Summary":        self._build_summary(data),
            "Recommendations":self._build_recommendations(data),
            "Findings":       self._build_findings(data),
            "Security":       self._build_security(data),
            "Billing":        self._build_billing(data),
            "Resources":      self._build_resources(data),
            "Cost Anomalies": self._build_anomalies(data),
        }

        # Ensure sheets exist
        self._ensure_sheets(sid, list(sheets_data.keys()))

        # Write data to each sheet
        for sheet_name, rows in sheets_data.items():
            self._write_rows(sid, sheet_name, rows)

        url = f"https://docs.google.com/spreadsheets/d/{sid}"
        logger.info("Google Sheets report available: %s", url)
        return sid

    # ── Sheet content builders ─────────────────────────────────────────────

    def _build_summary(self, data: ReportData) -> list[list[dict]]:
        sev = data.engine_result.findings_by_severity()
        sec_sev = data.security_findings_by_severity()
        rows = [
            _header_row(["Metric", "Value"]),
            _data_row(["Project ID", data.project_id]),
            _data_row(["Analysis Period",
                        f"{data.time_range_start.strftime('%Y-%m-%d')} → "
                        f"{data.time_range_end.strftime('%Y-%m-%d')}"]),
            _data_row(["Report Generated", data.report_generated_at.strftime("%Y-%m-%d %H:%M UTC")]),
            _data_row([""]),
            _header_row(["Metric", "Value"]),
            _data_row(["Total Resources Audited", data.total_resources]),
            _data_row(["Total Analysis Findings", len(data.engine_result.findings)]),
            _data_row(["Critical Findings", sev.get("CRITICAL", 0)]),
            _data_row(["High Findings",     sev.get("HIGH", 0)]),
            _data_row(["Medium Findings",   sev.get("MEDIUM", 0)]),
            _data_row(["Low Findings",      sev.get("LOW", 0)]),
            _data_row(["Security Issues",   len(data.security_findings)]),
            _data_row(["Critical Security Issues", sec_sev.get("CRITICAL", 0)]),
            _data_row(["Total Recommendations", len(data.engine_result.recommendations)]),
            _data_row(["Est. Monthly Savings (USD)", data.total_savings_usd]),
            _data_row(["Total Spend — Period (USD)",  data.total_cost_usd]),
        ]
        return rows

    def _build_recommendations(self, data: ReportData) -> list[list[dict]]:
        rows = [_header_row(["#", "Priority", "Service", "Resource ID", "Title",
                              "Description", "Est. Monthly Savings (USD)", "Action Steps"])]
        for i, rec in enumerate(data.engine_result.recommendations, 1):
            bg = _SEV_BG.get(rec.priority.value, None)
            rows.append([
                _cell_fmt(i, bg=bg),
                _cell_fmt(rec.priority.value, bold=True, bg=bg, h_align="CENTER"),
                _cell_fmt(rec.service_name, bg=bg),
                _cell_fmt(rec.resource_id, bg=bg),
                _cell_fmt(rec.title, bg=bg),
                _cell_fmt(rec.description[:500] if rec.description else "", bg=bg),
                _cell_fmt(rec.estimated_savings_usd, bg=bg, number_format='"$"#,##0.00'),
                _cell_fmt("\n".join(f"• {s}" for s in rec.action_steps), bg=bg),
            ])
        return rows

    def _build_findings(self, data: ReportData) -> list[list[dict]]:
        rows = [_header_row(["Severity", "Service", "Resource ID", "Resource Name",
                              "Resource Type", "Title", "Description"])]
        for f in data.engine_result.findings:
            bg = _SEV_BG.get(f.severity.value)
            fg = _SEV_FG.get(f.severity.value)
            rows.append([
                _cell_fmt(f.severity.value, bold=True, bg=bg, fg=fg, h_align="CENTER"),
                _cell_fmt(f.service_name, bg=bg),
                _cell_fmt(f.resource_id, bg=bg),
                _cell_fmt(f.resource_name, bg=bg),
                _cell_fmt(f.resource_type, bg=bg),
                _cell_fmt(f.title, bg=bg),
                _cell_fmt(f.description[:500] if f.description else "", bg=bg),
            ])
        return rows

    def _build_security(self, data: ReportData) -> list[list[dict]]:
        rows = [_header_row(["Severity", "Category", "Title", "Resource",
                              "Type", "Description", "Remediation"])]
        for f in data.security_findings:
            bg = _SEV_BG.get(f.severity.value)
            fg = _SEV_FG.get(f.severity.value)
            rows.append([
                _cell_fmt(f.severity.value, bold=True, bg=bg, fg=fg, h_align="CENTER"),
                _cell_fmt(f.category, bg=bg),
                _cell_fmt(f.title, bg=bg),
                _cell_fmt(f.resource_name, bg=bg),
                _cell_fmt(f.resource_type, bg=bg),
                _cell_fmt(f.description[:500] if f.description else "", bg=bg),
                _cell_fmt(f.remediation, bg=bg),
            ])
        return rows

    def _build_billing(self, data: ReportData) -> list[list[dict]]:
        rows = [_header_row(["Service", "SKU", "Cost (USD)", "Currency"])]
        for sku in data.cost_by_sku:
            rows.append(_data_row([
                sku.service_description, sku.sku_description,
                sku.total_cost, sku.currency,
            ]))
        return rows

    def _build_resources(self, data: ReportData) -> list[list[dict]]:
        rows = [_header_row(["Service", "Resource ID", "Name", "Asset Type", "Region", "Labels"])]
        for svc_name, resources in sorted(data.engine_result.resources_by_service.items()):
            for r in resources:
                if r.id.startswith("__"):
                    continue
                labels_str = ", ".join(f"{k}={v}" for k, v in (r.labels or {}).items())[:100]
                rows.append(_data_row([r.service_name, r.id, r.name, r.asset_type, r.region, labels_str]))
        return rows

    def _build_anomalies(self, data: ReportData) -> list[list[dict]]:
        if not data.cost_anomalies:
            return [_data_row(["No cost anomalies detected for this period."])]
        rows = [_header_row(["Service", "SKU", "Prior Cost (USD)", "Current Cost (USD)", "% Change", "Currency"])]
        for a in data.cost_anomalies:
            rows.append(_data_row([
                a.service, a.sku, a.baseline_cost, a.actual_cost,
                f"+{a.delta_pct:.1f}%", a.currency,
            ]))
        return rows

    # ── Sheets API helpers ────────────────────────────────────────────────

    def _create_spreadsheet(self, title: str) -> str:
        resp = self._spread.create(body={
            "properties": {"title": title},
            "sheets": [{"properties": {"title": "Summary"}}],
        }).execute()
        return resp["spreadsheetId"]

    def _clear_all_sheets(self, sid: str) -> None:
        meta = self._spread.get(spreadsheetId=sid).execute()
        for sheet in meta.get("sheets", []):
            sheet_title = sheet["properties"]["title"]
            try:
                self._spread.values().clear(
                    spreadsheetId=sid,
                    range=f"'{sheet_title}'!A1:Z10000",
                    body={},
                ).execute()
            except HttpError:
                self.logger.debug("Could not clear sheet '%s'", sheet_title)

    def _ensure_sheets(self, sid: str, sheet_names: list[str]) -> None:
        meta = self._spread.get(spreadsheetId=sid).execute()
        existing = {s["properties"]["title"] for s in meta.get("sheets", [])}
        requests = []
        for name in sheet_names:
            if name not in existing:
                requests.append({"addSheet": {"properties": {"title": name}}})
        if requests:
            self._spread.batchUpdate(
                spreadsheetId=sid,
                body={"requests": requests},
            ).execute()
            time.sleep(0.5)

    def _write_rows(self, sid: str, sheet_name: str, rows: list[list[dict]]) -> None:
        if not rows:
            return
        body = {
            "data": [{
                "range": f"'{sheet_name}'!A1",
                "rowData": [
                    {"values": row_cells}
                    for row_cells in rows
                ],
            }],
            "includeValuesInResponse": False,
            "responseValueRenderOption": "UNFORMATTED_VALUE",
        }
        try:
            self._spread.batchUpdate(
                spreadsheetId=sid,
                body={"requests": [{
                    "updateCells": {
                        "range": {
                            "sheetId": self._get_sheet_id(sid, sheet_name),
                            "startRowIndex": 0,
                            "startColumnIndex": 0,
                        },
                        "rows": [
                            {"values": row_cells}
                            for row_cells in rows
                        ],
                        "fields": "userEnteredValue,userEnteredFormat",
                    }
                }]},
            ).execute()
        except HttpError as exc:
            logger.error("Failed to write to Sheets tab '%s': %s", sheet_name, exc)
            raise

    def _get_sheet_id(self, sid: str, sheet_name: str) -> int:
        meta = self._spread.get(spreadsheetId=sid).execute()
        for sheet in meta.get("sheets", []):
            if sheet["properties"]["title"] == sheet_name:
                return sheet["properties"]["sheetId"]
        raise ValueError(f"Sheet '{sheet_name}' not found in spreadsheet {sid}")
