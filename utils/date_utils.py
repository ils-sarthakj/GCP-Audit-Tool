"""
Date and time utilities — parsing time range strings for the CLI.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Optional

_RANGE_RE = re.compile(r"^(\d+)(d|h|w)$")
_DATE_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}):(\d{4}-\d{2}-\d{2})$")


def parse_range(range_str: str) -> tuple[datetime, datetime]:
    """
    Parse a time range string and return (start, end) as UTC datetimes.

    Supported formats:
    - ``7d``  → last 7 days
    - ``15d`` → last 15 days
    - ``30d`` → last 30 days
    - ``4w``  → last 4 weeks
    - ``YYYY-MM-DD:YYYY-MM-DD`` → explicit range (end is end-of-day UTC)

    Raises:
        ValueError: If the format is unrecognised or start >= end.
    """
    now = datetime.now(tz=timezone.utc)

    match = _RANGE_RE.match(range_str)
    if match:
        value = int(match.group(1))
        unit = match.group(2)
        if unit == "d":
            delta = timedelta(days=value)
        elif unit == "h":
            delta = timedelta(hours=value)
        else:  # w
            delta = timedelta(weeks=value)
        return now - delta, now

    date_match = _DATE_RE.match(range_str)
    if date_match:
        start = datetime.strptime(date_match.group(1), "%Y-%m-%d").replace(
            tzinfo=timezone.utc
        )
        end = datetime.strptime(date_match.group(2), "%Y-%m-%d").replace(
            hour=23, minute=59, second=59, tzinfo=timezone.utc
        )
        if start >= end:
            raise ValueError("Start date must be before end date.")
        return start, end

    raise ValueError(
        f"Invalid range format: '{range_str}'. "
        "Use '7d', '30d', '4w', or 'YYYY-MM-DD:YYYY-MM-DD'."
    )


def range_days(start: datetime, end: datetime) -> int:
    """Return the number of whole days in the window (minimum 1)."""
    return max(1, (end - start).days)


def prior_window(
    start: datetime, end: datetime
) -> tuple[datetime, datetime]:
    """
    Return the equal-length window immediately preceding [start, end].
    Used for billing anomaly detection (current vs baseline comparison).
    """
    duration = end - start
    return start - duration, start


def month_windows(
    now: datetime,
) -> tuple[tuple[datetime, datetime], tuple[datetime, datetime]]:
    """
    Return two billing windows aligned to calendar months:

    * **current**: first day of *this* month  →  now  (month-to-date)
    * **prior**:   first day of *last* month  →  last second of last month
      (the complete previous calendar month, regardless of how many days
      the current period spans)

    This gives a fair comparison: e.g. if today is Mar 18 you compare
    "Mar 1 – Mar 18" against the *full* February, not just 18 days of it.
    """
    first_this = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    last_prior  = first_this - timedelta(seconds=1)
    first_prior = last_prior.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    return (first_this, now), (first_prior, last_prior)


def format_datetime(dt: Optional[datetime], fmt: str = "%Y-%m-%d %H:%M UTC") -> str:
    if dt is None:
        return "N/A"
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.strftime(fmt)
