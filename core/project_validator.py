"""
Validates that a GCP project exists and billing is enabled before the audit.
Uses Cloud Resource Manager v3 and Cloud Billing API.
"""
from __future__ import annotations

import logging

from googleapiclient.discovery import build
from googleapiclient.errors import HttpError

from core.exceptions import BillingNotEnabledError, ProjectNotFoundError

logger = logging.getLogger(__name__)


class ProjectValidator:
    """
    Validates project existence and billing status.
    Called once at the start of every OptiCloud run.
    """

    def __init__(self, credentials) -> None:
        self._crm = build("cloudresourcemanager", "v3", credentials=credentials)
        self._billing = build("cloudbilling", "v1", credentials=credentials)

    def validate(self, project_id: str) -> dict:
        """
        Perform full validation: existence + billing enabled.

        Returns:
            The project resource dict (displayName, state, labels, etc.)

        Raises:
            ProjectNotFoundError: Project not found or no access.
            BillingNotEnabledError: Billing is not enabled.
        """
        project = self._check_project_exists(project_id)
        self._check_billing_enabled(project_id)
        return project

    # ─── private ────────────────────────────────────────────────────────────

    def _check_project_exists(self, project_id: str) -> dict:
        logger.info("Validating project '%s' …", project_id)
        try:
            project = (
                self._crm.projects()
                .get(name=f"projects/{project_id}")
                .execute()
            )
            state = project.get("state", "UNKNOWN")
            display_name = project.get("displayName", project_id)
            logger.info("  ✓ Project found: %s  (state: %s)", display_name, state)
            if state != "ACTIVE":
                logger.warning(
                    "  ⚠ Project '%s' is in state '%s' — results may be incomplete.",
                    project_id,
                    state,
                )
            return project
        except HttpError as exc:
            if exc.resp.status in (403, 404):
                raise ProjectNotFoundError(project_id) from exc
            raise

    def _check_billing_enabled(self, project_id: str) -> None:
        logger.info("Checking billing status …")
        try:
            info = (
                self._billing.projects()
                .getBillingInfo(name=f"projects/{project_id}")
                .execute()
            )
            if not info.get("billingEnabled", False):
                raise BillingNotEnabledError(project_id)
            logger.info(
                "  ✓ Billing enabled — account: %s",
                info.get("billingAccountName", "unknown"),
            )
        except HttpError as exc:
            if exc.resp.status in (403, 404):
                raise BillingNotEnabledError(project_id) from exc
            raise
