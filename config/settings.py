"""
Application settings — maps CLI arguments and environment variables
into a single configuration object consumed throughout the application.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Optional


@dataclass
class BillingConfig:
    """BigQuery billing export configuration."""
    dataset_id: str = ""
    table_id: str = "gcp_billing_export_v1"
    anomaly_threshold_pct: float = 20.0


@dataclass
class ReportConfig:
    """Output report configuration."""
    formats: list[str] = field(default_factory=lambda: ["pdf"])
    output_dir: Path = field(default_factory=lambda: Path("./reports"))
    sheet_id: Optional[str] = None


@dataclass
class AppSettings:
    """Root configuration object for a single OptiCloud run."""

    project_id: str = ""
    key_file: Optional[str] = None

    # Time range (raw string + parsed datetimes set during setup)
    time_range_str: str = "30d"
    start_date: Optional[datetime] = None
    end_date: Optional[datetime] = None

    billing: BillingConfig = field(default_factory=BillingConfig)
    report: ReportConfig = field(default_factory=ReportConfig)
    log_level: str = "INFO"

    def validate(self) -> None:
        """Raise ConfigurationError for invalid settings."""
        from core.exceptions import ConfigurationError

        if not self.project_id:
            raise ConfigurationError("--project-id is required.")
        if not self.billing.dataset_id:
            raise ConfigurationError("--billing-dataset is required.")

        valid_formats = {"pdf", "excel", "sheets"}
        bad = set(self.report.formats) - valid_formats
        if bad:
            raise ConfigurationError(
                f"Unknown report format(s): {bad}. Valid: {valid_formats}"
            )
        if "sheets" in self.report.formats and not self.key_file:
            raise ConfigurationError(
                "--key-file is required for Google Sheets export."
            )
