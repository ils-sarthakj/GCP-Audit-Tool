"""
Cloud KMS key ring and crypto key analyzer.
Checks rotation period and protection level for critical keys.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from googleapiclient.discovery import build

from analyzers.base import (
    BaseAnalyzer, Finding, Priority, Recommendation, Resource,
    ResourceConfig, ResourceMetrics, Severity,
)
from utils.gcp_utils import extract_location, console_url

_MAX_ROTATION_DAYS = 365


class KMSAnalyzer(BaseAnalyzer):
    ASSET_TYPES = [
        "cloudkms.googleapis.com/KeyRing",
        "cloudkms.googleapis.com/CryptoKey",
    ]
    SERVICE_NAME = "Cloud KMS"

    def __init__(self, credentials, project_id: str) -> None:
        super().__init__(credentials, project_id)
        self._kms = build("cloudkms", "v1", credentials=credentials)

    def discover(self, assets: dict[str, list]) -> list[Resource]:
        """Report only Key Rings (not individual CryptoKeys).

        Key Rings are the management unit visible in the GCP console;
        CryptoKeys are children and inflate the count if listed separately.
        """
        resources = []
        seen: set[str] = set()
        for asset in assets.get("cloudkms.googleapis.com/KeyRing", []):
            full_path = asset.name.replace("//cloudkms.googleapis.com/", "")
            if full_path in seen:
                continue
            seen.add(full_path)
            data = _data(asset)
            name = data.get("name", "").rsplit("/", 1)[-1] or full_path.rsplit("/", 1)[-1]
            location = extract_location(asset.name)
            resources.append(Resource(
                id=full_path, name=name,
                asset_type="cloudkms.googleapis.com/KeyRing",
                service_name=self.SERVICE_NAME,
                labels=dict(data.get("labels", {})),
                region=location, project_id=self.project_id,
                raw_asset=asset,
                console_url=console_url(self.project_id, "/security/kms/keyrings"),
            ))
        return resources

    def collect_config(self, resource: Resource) -> ResourceConfig:
        raw = {}
        try:
            if resource.asset_type == "cloudkms.googleapis.com/CryptoKey":
                # Build the full key resource name from asset name
                full_name = resource.raw_asset.name.replace(
                    "//cloudkms.googleapis.com/", ""
                ) if resource.raw_asset else ""
                if full_name:
                    raw = self._kms.projects().locations().keyRings().cryptoKeys().get(
                        name=full_name
                    ).execute()
        except Exception as exc:
            self.logger.warning("Config fetch failed for KMS key '%s': %s", resource.id, exc)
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
        key = config.raw

        if resource.asset_type != "cloudkms.googleapis.com/CryptoKey":
            return findings

        # Rotation period
        rotation_period_str = key.get("rotationPeriod", "")
        if rotation_period_str:
            # Format: "31536000s" (in seconds)
            seconds = int(rotation_period_str.replace("s", ""))
            days = seconds // 86400
            if days > _MAX_ROTATION_DAYS:
                findings.append(Finding(
                    severity=Severity.MEDIUM,
                    title=f"KMS Key Rotation Period Exceeds {_MAX_ROTATION_DAYS} Days",
                    description=(
                        f"KMS key '{resource.name}' has a rotation period of {days} days. "
                        f"Reduce to {_MAX_ROTATION_DAYS} days or less for better security."
                    ),
                    resource_id=resource.id, resource_name=resource.name,
                    resource_type="KMS CryptoKey", service_name=self.SERVICE_NAME,
                    evidence={"rotation_days": days},
                ))
        else:
            findings.append(Finding(
                severity=Severity.MEDIUM,
                title="KMS Key Has No Automatic Rotation",
                description=(
                    f"KMS key '{resource.name}' does not have automatic rotation configured. "
                    "Enable rotation to limit the blast radius of key compromise."
                ),
                resource_id=resource.id, resource_name=resource.name,
                resource_type="KMS CryptoKey", service_name=self.SERVICE_NAME,
                evidence={"rotation_configured": False},
            ))

        # Protection level: SOFTWARE instead of HSM for important keys
        version_template = key.get("versionTemplate", {})
        protection_level = version_template.get("protectionLevel", "SOFTWARE")
        if protection_level == "SOFTWARE":
            purpose = key.get("purpose", "")
            if purpose in ("ENCRYPT_DECRYPT", "ASYMMETRIC_SIGN"):
                findings.append(Finding(
                    severity=Severity.LOW,
                    title="KMS Key Uses Software Protection (Not HSM)",
                    description=(
                        f"KMS key '{resource.name}' uses SOFTWARE protection. "
                        "Use HSM protection for keys protecting critical data."
                    ),
                    resource_id=resource.id, resource_name=resource.name,
                    resource_type="KMS CryptoKey", service_name=self.SERVICE_NAME,
                    evidence={"protection_level": protection_level, "purpose": purpose},
                ))

        return findings

    def generate_recommendations(
        self, findings: list[Finding], config: ResourceConfig, metrics: ResourceMetrics
    ) -> list[Recommendation]:
        recs: list[Recommendation] = []
        for f in findings:
            if "Rotation" in f.title:
                recs.append(Recommendation(
                    priority=Priority.MEDIUM,
                    title=f"Configure rotation for KMS key '{config.resource_id}'",
                    description=f.description, resource_id=config.resource_id,
                    resource_name=config.resource_id, resource_type="KMS CryptoKey",
                    service_name=self.SERVICE_NAME, estimated_savings_usd=0,
                    action_steps=[
                        "Set rotation period via Cloud Console: KMS → Key → Edit → Rotation.",
                        "Or: gcloud kms keys update <key> --keyring=<ring> --location=<loc> "
                        "--rotation-period=7776000s --next-rotation-time=$(date -d '+90 days' --iso-8601)",
                    ],
                    finding_refs=[f.finding_id],
                ))
        return recs


def _data(asset) -> dict:
    if hasattr(asset, "resource") and asset.resource:
        return dict(asset.resource.data) if asset.resource.data else {}
    return {}
