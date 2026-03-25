"""Custom exception hierarchy for OptiCloud."""
from __future__ import annotations


class OptiCloudError(Exception):
    """Base exception for all OptiCloud errors."""


class AuthError(OptiCloudError):
    """Raised when authentication fails."""


class ProjectNotFoundError(OptiCloudError):
    """Raised when the GCP project does not exist or is not accessible."""

    def __init__(self, project_id: str) -> None:
        super().__init__(
            f"Project '{project_id}' not found or not accessible. "
            "Ensure the service account has roles/viewer or resourcemanager.projects.get."
        )
        self.project_id = project_id


class BillingNotEnabledError(OptiCloudError):
    """Raised when billing is not enabled for the project."""

    def __init__(self, project_id: str) -> None:
        super().__init__(
            f"Billing is not enabled for project '{project_id}'. "
            "Enable billing at https://console.cloud.google.com/billing."
        )
        self.project_id = project_id


class DiscoveryError(OptiCloudError):
    """Raised when Cloud Asset Inventory discovery fails."""


class MetricFetchError(OptiCloudError):
    """Raised when fetching Cloud Monitoring metrics fails."""

    def __init__(self, metric_type: str, resource_id: str, cause: Exception) -> None:
        super().__init__(
            f"Failed to fetch metric '{metric_type}' for resource '{resource_id}': {cause}"
        )
        self.metric_type = metric_type
        self.resource_id = resource_id
        self.cause = cause


class BillingQueryError(OptiCloudError):
    """Raised when a BigQuery billing export query fails."""


class AnalyzerError(OptiCloudError):
    """Raised when a resource analyzer encounters an unrecoverable error."""


class ReportGenerationError(OptiCloudError):
    """Raised when report generation fails."""

    def __init__(self, format_name: str, cause: Exception) -> None:
        super().__init__(f"Failed to generate {format_name} report: {cause}")
        self.format_name = format_name
        self.cause = cause


class ConfigurationError(OptiCloudError):
    """Raised for invalid configuration or missing required parameters."""
