"""
IAM analyzer.

Checks project IAM policy for overly permissive roles, service account
key age, and external user bindings on powerful roles.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from googleapiclient.discovery import build

from analyzers.base import (
    BaseAnalyzer, Finding, Priority, Recommendation, Resource,
    ResourceConfig, ResourceMetrics, Severity,
)
from utils.gcp_utils import console_url

_OVERPERMISSIVE_ROLES = {
    "roles/owner",
    "roles/editor",
    "roles/iam.securityAdmin",
    "roles/resourcemanager.projectIamAdmin",
}

_KEY_UNUSED_DAYS = 90
_KEY_OLD_DAYS = 365


def _data(asset) -> dict:
    if hasattr(asset, "resource") and asset.resource:
        return dict(asset.resource.data) if asset.resource.data else {}
    return {}


class IAMAnalyzer(BaseAnalyzer):
    ASSET_TYPES = ["iam.googleapis.com/ServiceAccount"]
    SERVICE_NAME = "Service Accounts"

    # Synthetic resource ID that carries project-level IAM policy analysis
    _POLICY_RESOURCE_ID = "__iam_policy__"

    def __init__(self, credentials, project_id: str) -> None:
        super().__init__(credentials, project_id)
        self._iam = build("iam", "v1", credentials=credentials)
        self._crm = build("cloudresourcemanager", "v3", credentials=credentials)

    def discover(self, assets: dict[str, list]) -> list[Resource]:
        """One resource per service account, plus one synthetic policy resource."""
        resources = []
        for asset in assets.get("iam.googleapis.com/ServiceAccount", []):
            data = _data(asset)
            email = data.get("email", asset.name.split("/")[-1])
            name  = data.get("displayName", "") or email.split("@")[0]
            resources.append(Resource(
                id=email, name=name,
                asset_type="iam.googleapis.com/ServiceAccount",
                service_name=self.SERVICE_NAME, labels={},
                region="global", project_id=self.project_id,
                console_url=console_url(self.project_id, "/iam-admin/serviceaccounts"),
            ))
        # Insert synthetic policy resource first — carries all IAM findings
        resources.insert(0, Resource(
            id=self._POLICY_RESOURCE_ID,
            name=f"Project IAM Policy ({self.project_id})",
            asset_type="iam.googleapis.com/ServiceAccount",
            service_name=self.SERVICE_NAME, labels={},
            region="global", project_id=self.project_id,
            console_url=console_url(self.project_id, "/iam-admin/iam"),
        ))
        return resources

    def collect_config(self, resource: Resource) -> ResourceConfig:
        raw: dict[str, Any] = {}
        if resource.id != self._POLICY_RESOURCE_ID:
            # Individual SA resources carry no config — findings come from policy resource
            return ResourceConfig(resource_id=resource.id, service_name=self.SERVICE_NAME, raw=raw)
        try:
            # Project IAM policy
            policy = (
                self._crm.projects()
                .getIamPolicy(resource=f"projects/{self.project_id}", body={})
                .execute()
            )
            raw["project_iam_policy"] = policy

            # Service accounts + their keys
            sa_resp = (
                self._iam.projects()
                .serviceAccounts()
                .list(name=f"projects/{self.project_id}")
                .execute()
            )
            service_accounts = sa_resp.get("accounts", [])
            sa_keys = {}
            for sa in service_accounts:
                sa_name = sa["name"]
                try:
                    keys_resp = (
                        self._iam.projects()
                        .serviceAccounts()
                        .keys()
                        .list(name=sa_name, keyTypes=["USER_MANAGED"])
                        .execute()
                    )
                    sa_keys[sa_name] = keys_resp.get("keys", [])
                except Exception:
                    sa_keys[sa_name] = []
            raw["service_accounts"] = service_accounts
            raw["sa_keys"] = sa_keys

        except Exception as exc:
            self.logger.warning("IAM config fetch failed: %s", exc)
        return ResourceConfig(resource_id=resource.id, service_name=self.SERVICE_NAME, raw=raw)

    def collect_metrics(
        self, resource: Resource, collector, time_range: tuple[datetime, datetime]
    ) -> ResourceMetrics:
        return ResourceMetrics(resource_id=resource.id, service_name=self.SERVICE_NAME)

    def analyze(
        self, resource: Resource, config: ResourceConfig,
        metrics: ResourceMetrics, billing_data: dict[str, Any],
    ) -> list[Finding]:
        findings: list[Finding] = []
        raw = config.raw
        policy = raw.get("project_iam_policy", {})
        now = datetime.now(tz=timezone.utc)

        # Check for overly permissive role bindings to external/human accounts
        for binding in policy.get("bindings", []):
            role = binding.get("role", "")
            if role not in _OVERPERMISSIVE_ROLES:
                continue
            for member in binding.get("members", []):
                if member.startswith("user:") or member.startswith("group:"):
                    findings.append(Finding(
                        severity=Severity.HIGH,
                        title=f"Overly Permissive IAM Role: {role}",
                        description=(
                            f"Member '{member}' has role '{role}' on project "
                            f"'{self.project_id}'. Prefer granular roles over"
                            " primitive owner/editor roles."
                        ),
                        resource_id=resource.id, resource_name=resource.name,
                        resource_type="IAM Policy", service_name=self.SERVICE_NAME,
                        evidence={"role": role, "member": member},
                    ))

        # Service account key age checks
        for sa_name, keys in raw.get("sa_keys", {}).items():
            sa_short = sa_name.rsplit("/", 1)[-1]
            for key in keys:
                created_str = key.get("validAfterTime", "")
                if not created_str:
                    continue
                try:
                    created = datetime.fromisoformat(created_str.replace("Z", "+00:00"))
                    key_age_days = (now - created).days
                    if key_age_days > _KEY_OLD_DAYS:
                        findings.append(Finding(
                            severity=Severity.HIGH,
                            title=f"Service Account Key Older Than {_KEY_OLD_DAYS} Days",
                            description=(
                                f"SA key for '{sa_short}' is {key_age_days} days old. "
                                "Rotate keys regularly to reduce risk of compromised credentials."
                            ),
                            resource_id=resource.id, resource_name=resource.name,
                            resource_type="Service Account Key", service_name=self.SERVICE_NAME,
                            evidence={"sa": sa_short, "key_age_days": key_age_days,
                                      "key_id": key.get("name", "").rsplit("/", 1)[-1]},
                        ))
                    elif key_age_days > _KEY_UNUSED_DAYS:
                        findings.append(Finding(
                            severity=Severity.MEDIUM,
                            title=f"Service Account Key Older Than {_KEY_UNUSED_DAYS} Days",
                            description=(
                                f"SA key for '{sa_short}' is {key_age_days} days old. "
                                "Review if this key is still needed."
                            ),
                            resource_id=resource.id, resource_name=resource.name,
                            resource_type="Service Account Key", service_name=self.SERVICE_NAME,
                            evidence={"sa": sa_short, "key_age_days": key_age_days},
                        ))
                except Exception:
                    continue

        return findings

    def generate_recommendations(
        self, findings: list[Finding], config: ResourceConfig, metrics: ResourceMetrics
    ) -> list[Recommendation]:
        recs: list[Recommendation] = []
        for f in findings:
            if "Overly Permissive" in f.title:
                member = f.evidence.get("member", "")
                role = f.evidence.get("role", "")
                recs.append(Recommendation(
                    priority=Priority.HIGH,
                    title=f"Replace primitive role '{role}' for '{member}'",
                    description=f.description, resource_id=config.resource_id,
                    resource_name=config.resource_id, resource_type="IAM Policy",
                    service_name=self.SERVICE_NAME, estimated_savings_usd=0,
                    action_steps=[
                        f"Remove the binding: gcloud projects remove-iam-policy-binding "
                        f"{self.project_id} --member={member} --role={role}",
                        "Identify the specific actions this member requires.",
                        "Grant only the predefined or custom role that covers those actions.",
                        "Reference: https://cloud.google.com/iam/docs/understanding-roles",
                    ],
                    finding_refs=[f.finding_id],
                ))
            elif "Key Older Than" in f.title:
                sa = f.evidence.get("sa", "")
                recs.append(Recommendation(
                    priority=Priority.MEDIUM,
                    title=f"Rotate service account key for '{sa}'",
                    description=f.description, resource_id=config.resource_id,
                    resource_name=config.resource_id, resource_type="Service Account Key",
                    service_name=self.SERVICE_NAME, estimated_savings_usd=0,
                    action_steps=[
                        f"Create a new key: gcloud iam service-accounts keys create new-key.json "
                        f"--iam-account={sa}@{self.project_id}.iam.gserviceaccount.com",
                        "Update all applications using this key.",
                        f"Delete the old key: gcloud iam service-accounts keys delete <key-id> "
                        f"--iam-account={sa}@{self.project_id}.iam.gserviceaccount.com",
                        "Consider using Workload Identity Federation instead of key files.",
                    ],
                    finding_refs=[f.finding_id],
                ))
        return recs
