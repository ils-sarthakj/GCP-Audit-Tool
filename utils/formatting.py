"""
Output formatting helpers — currency, percentages, bytes, severity labels.
"""
from __future__ import annotations

import math
from typing import Optional


def fmt_currency(value: Optional[float], symbol: str = "$") -> str:
    """Format a float as a currency string — e.g. $1,234.56"""
    if value is None or (isinstance(value, float) and math.isnan(value)):
        return "N/A"
    if value < 0:
        return f"-{symbol}{abs(value):,.2f}"
    return f"{symbol}{value:,.2f}"


def fmt_pct(value: Optional[float], digits: int = 1) -> str:
    """Format a 0–1 fraction as a percentage string — e.g. 0.1234 → '12.3%'"""
    if value is None:
        return "N/A"
    return f"{value * 100:.{digits}f}%"


def fmt_pct_delta(value: Optional[float], digits: int = 1) -> str:
    """Format a percentage change — e.g. 23.5 → '+23.5%', -10.2 → '-10.2%'"""
    if value is None:
        return "N/A"
    sign = "+" if value >= 0 else ""
    return f"{sign}{value:.{digits}f}%"


def fmt_bytes(value: Optional[float]) -> str:
    """Human-readable byte count — e.g. 1536.0 → '1.5 KB'"""
    if value is None:
        return "N/A"
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if abs(value) < 1024:
            return f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} EB"


def fmt_count(value: Optional[float]) -> str:
    """Format a large count with K/M suffix — e.g. 1500000 → '1.5M'"""
    if value is None:
        return "N/A"
    if value >= 1_000_000:
        return f"{value / 1_000_000:.1f}M"
    if value >= 1_000:
        return f"{value / 1_000:.1f}K"
    return str(int(value))


def fmt_duration_ms(ms: Optional[float]) -> str:
    """Format a duration in milliseconds — e.g. 2500.0 → '2.50s'"""
    if ms is None:
        return "N/A"
    if ms >= 1000:
        return f"{ms / 1000:.2f}s"
    return f"{ms:.0f}ms"


def severity_color(severity: str) -> str:
    """Return a Rich markup colour string for the given severity level."""
    return {
        "CRITICAL": "bold red",
        "HIGH": "bold orange1",
        "MEDIUM": "bold yellow",
        "LOW": "bold green",
    }.get(severity.upper(), "white")


def priority_badge(priority: str) -> str:
    """Return a compact badge string for a recommendation priority."""
    return {
        "HIGH": "[HIGH] ",
        "MEDIUM": "[MED]  ",
        "LOW": "[LOW]  ",
    }.get(priority.upper(), "       ")
