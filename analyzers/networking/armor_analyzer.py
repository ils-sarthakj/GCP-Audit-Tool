"""
Cloud Armor security policy analyzer. Checks for preview-only policies and no rules.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from googleapiclient.discovery import build

from analyzers.base import (
    BaseAnalyzer, Finding, Priority, Recommendation, Resource,
    ResourceConfig, ResourceMetrics, Severity,
)
from utils.gcp_utils import console_url


class ArmorAnalyzer(BaseAnalyzer):
    ASSET_TYPES = ["compute.googleapis.com/SecurityPolicy"]
    SERVICE_NAME = "Cloud Armor"

    def __init__(self, credentials, project_id: str) -> None:
        super().__init__(credentials, project_id)
        self._compute = build("compute", "v1", credentials=credentials)

    def discover(self, assets: dict[str, list]) -> list[Resource]:
        resources = []
        for asset in assets.get("compute.googleapis.com/SecurityPolicy", []):
            data = _data(asset)
            name = data.get("name", "")
            resources.append(Resource(
                id=name, name=name,
                asset_type="compute.googleapis.com/SecurityPolicy",
                service_name=self.SERVICE_NAME,
                labels=dict(data.get("labels", {})),
                region="global", project_id=self.project_id,
                raw_asset=asset,
                console_url=console_url(self.project_id, "/net-security/security-policies/list"),
            ))
        return resources

    def collect_config(self, resource: Resource) -> ResourceConfig:
        try:
            policy = (
                self._compute.securityPolicies()
                .get(project=self.project_id, securityPolicy=resource.id)
                .execute()
            )
        except Exception as exc:
            self.logger.warning("Config fetch failed for Armor '%s': %s", resource.id, exc)
            policy = {}
        return ResourceConfig(resource_id=resource.id, service_name=self.SERVICE_NAME, raw=policy)

    def collect_metrics(
        self, resource: Resource, collector, time_range: tuple[datetime, datetime]
    ) -> ResourceMetrics:
        return ResourceMetrics(resource_id=resource.id, service_name=self.SERVICE_NAME)

    def analyze(
        self, resource: Resource, config: ResourceConfig,
        metrics: ResourceMetrics, billing_data: dict[str, Any],
    ) -> list[Finding]:
        findings: list[Finding] = []
        policy = config.raw
        rules = policy.get("rules", [])

        # Only default allow rule (no real protection)
        non_default = [r for r in rules if r.get("priority", 2147483647) != 2147483647]
        if not non_default:
            findings.append(Finding(
                severity=Severity.MEDIUM,
                title="Cloud Armor Policy Has No Custom Rules",
                description=(
                    f"Security policy '{resource.name}' has only the default allow-all rule. "
                    "Add rate limiting, preconfigured WAF rules, or geo-based rules."
                ),
                resource_id=resource.id, resource_name=resource.name,
                resource_type="Cloud Armor Policy", service_name=self.SERVICE_NAME,
                evidence={"custom_rules_count": 0},
            ))
        else:
            # All non-default rules in preview mode
            all_preview = all(r.get("preview", False) for r in non_default)
            if all_preview:
                findings.append(Finding(
                    severity=Severity.MEDIUM,
                    title="All Cloud Armor Rules in Preview Mode (Not Enforced)",
                    description=(
                        f"All {len(non_default)} custom rule(s) in policy '{resource.name}' "
                        "are in preview mode. They log but do NOT block traffic."
                    ),
                    resource_id=resource.id, resource_name=resource.name,
                    resource_type="Cloud Armor Policy", service_name=self.SERVICE_NAME,
                    evidence={"preview_rules": len(non_default)},
                ))

        return findings

    def generate_recommendations(
        self, findings: list[Finding], config: ResourceConfig, metrics: ResourceMetrics
    ) -> list[Recommendation]:
        recs: list[Recommendation] = []
        for f in findings:
            if "No Custom Rules" in f.title:
                recs.append(Recommendation(
                    priority=Priority.MEDIUM,
                    title=f"Add WAF rules to Cloud Armor policy '{config.resource_id}'",
                    description=f.description, resource_id=config.resource_id,
                    resource_name=config.resource_id, resource_type="Cloud Armor Policy",
                    service_name=self.SERVICE_NAME, estimated_savings_usd=0,
                    action_steps=[
                        "Add preconfigured WAF rules (OWASP Top 10): "
                        f"gcloud compute security-policies rules create 1000 "
                        f"--security-policy={config.resource_id} "
                        "--expression='evaluatePreconfiguredExpr(\"xss-stable\")' "
                        "--action=deny-403",
                        "Add a rate-limiting rule to prevent abuse.",
                    ],
                    finding_refs=[f.finding_id],
                ))
            elif "Preview Mode" in f.title:
                recs.append(Recommendation(
                    priority=Priority.MEDIUM,
                    title=f"Enforce Cloud Armor rules (remove preview) on '{config.resource_id}'",
                    description=f.description, resource_id=config.resource_id,
                    resource_name=config.resource_id, resource_type="Cloud Armor Policy",
                    service_name=self.SERVICE_NAME, estimated_savings_usd=0,
                    action_steps=[
                        "Review Cloud Logging for preview rule hits before enforcing.",
                        "Remove --preview flag from each rule to make them active.",
                        "Update via Console: Cloud Armor → Policy → Edit each rule → uncheck Preview.",
                    ],
                    finding_refs=[f.finding_id],
                ))
        return recs


def _data(asset) -> dict:
    if hasattr(asset, "resource") and asset.resource:
        return dict(asset.resource.data) if asset.resource.data else {}
    return {}
