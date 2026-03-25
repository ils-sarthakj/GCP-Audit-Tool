"""
Configures structured logging with Rich for coloured console output.
"""
from __future__ import annotations

import logging


def setup_logging(level: str = "INFO") -> None:
    """
    Configure the root logger with a RichHandler.

    All ``opticloud.*`` loggers inherit this configuration.
    Third-party library chattiness is suppressed to WARNING.
    """
    from rich.logging import RichHandler

    numeric_level = getattr(logging, level.upper(), logging.INFO)

    logging.basicConfig(
        level=numeric_level,
        format="%(message)s",
        datefmt="[%X]",
        handlers=[
            RichHandler(
                rich_tracebacks=True,
                show_path=False,
                markup=True,
                log_time_format="[%X]",
            )
        ],
        force=True,
    )

    # Silence noisy third-party loggers
    for lib in (
        "googleapiclient.discovery",
        "urllib3",
        "google.auth.transport",
        "google.api_core",
        "google.cloud.bigquery",
    ):
        logging.getLogger(lib).setLevel(logging.WARNING)
