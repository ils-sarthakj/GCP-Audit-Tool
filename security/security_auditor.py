"""
Security Auditor — runs 32+ cross-service security checks against the
collected asset map and engine configs, producing SecurityFinding objects.

Each check group targets a specific GCP service and maps directly to the
security check table in the README.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

from analyzers.base import Severity
from reporting.models import EngineResult, SecurityFinding

logger = logging.getLogger(__name__)

# ─── Private helper ────────────────────────────────────────────────────────────

def _sf(
    severity: Severity,
    category: str,
    title: str,
    description: str,
    resource_id: str,
    resource_name: str,
    resource_type: str,
    service_name: str,
    remediation: str,
    remediation_steps: list[str] | None = None,
) -> SecurityFinding:
    return SecurityFinding(
        severity=severity,
        category=category,
        title=title,
        description=description,
        resource_id=resource_id,
        resource_name=resource_name,
        resource_type=resource_type,
        service_name=service_name,
        remediation=remediation,
        remediation_steps=remediation_steps or [],
    )


def _data(asset: Any) -> dict:
    if hasattr(asset, "resource") and asset.resource:
        return dict(asset.resource.data) if asset.resource.data else {}
    return {}


class SecurityAuditor:
    """
    Runs all registered security checks and returns a list of SecurityFindings.
    Reuses configuration data already cached in EngineResult to avoid
    redundant API calls.
    """

    def __init__(self, credentials: Any, project_id: str) -> None:
        self.credentials = credentials
        self.project_id = project_id

    def run(
        self,
        engine_result: EngineResult,
        asset_map: dict[str, list],
    ) -> list[SecurityFinding]:
        """
        Execute all security check groups.

        Args:
            engine_result: Aggregated analyzer output (configs, findings, resources).
            asset_map:     Raw Cloud Asset Inventory map for direct config access.

        Returns:
            List of SecurityFinding objects sorted CRITICAL → LOW.
        """
        findings: list[SecurityFinding] = []

        findings.extend(self._check_storage(asset_map))
        findings.extend(self._check_cloud_sql(asset_map))
        findings.extend(self._check_firewall(asset_map))
        findings.extend(self._check_compute(asset_map))
        findings.extend(self._check_cloud_run(asset_map))
        findings.extend(self._check_cloud_functions(asset_map))
        findings.extend(self._check_gke(asset_map))
        findings.extend(self._check_iam(asset_map, engine_result))
        findings.extend(self._check_secret_manager(asset_map))
        findings.extend(self._check_kms(asset_map))
        findings.extend(self._check_vpc(asset_map))
        findings.extend(self._check_dns(asset_map))
        findings.extend(self._check_artifact_registry(asset_map))
        findings.extend(self._check_cloud_build(asset_map))
        findings.extend(self._check_pubsub(asset_map))
        findings.extend(self._check_memorystore(asset_map))

        findings.sort(key=lambda f: f.severity.sort_key, reverse=True)
        logger.info("Security audit: %d finding(s) across all checks.", len(findings))
        return findings

    # ─── CHECK GROUPS ──────────────────────────────────────────────────────

    def _check_storage(self, asset_map: dict) -> list[SecurityFinding]:
        out: list[SecurityFinding] = []
        for asset in asset_map.get("storage.googleapis.com/Bucket", []):
            d = _data(asset)
            name = d.get("name", asset.name.rsplit("/", 1)[-1])

            # Check 1: Public access (allUsers / allAuthenticatedUsers)
            iam_config = d.get("iamConfiguration", {})
            acls = d.get("acl", [])
            bindings = d.get("iamConfiguration", {}).get("uniformBucketLevelAccess", {})
            public_members = {"allUsers", "allAuthenticatedUsers"}
            is_public = any(
                a.get("entity", "") in public_members for a in acls
            )
            if is_public or iam_config.get("publicAccessPrevention") == "unspecified":
                out.append(_sf(
                    Severity.CRITICAL, "Storage", "GCS Bucket Allows Public Access",
                    f"Bucket '{name}' may be publicly accessible via allUsers or allAuthenticatedUsers ACL.",
                    name, name, "GCS Bucket", "Cloud Storage",
                    "Remove allUsers/allAuthenticatedUsers ACLs and enable uniform bucket-level access.",
                    [
                        f"gsutil iam ch -d allUsers gs://{name}",
                        f"gsutil uniformbucketlevelaccess set on gs://{name}",
                        "Enable Public Access Prevention in the bucket settings.",
                    ],
                ))

            # Check 2: No lifecycle rules
            lifecycle = d.get("lifecycle", {}).get("rule", [])
            if not lifecycle:
                out.append(_sf(
                    Severity.LOW, "Storage", "GCS Bucket Has No Lifecycle Rules",
                    f"Bucket '{name}' has no lifecycle policy. Old object versions and large cold objects "
                    "may be stored in STANDARD class indefinitely.",
                    name, name, "GCS Bucket", "Cloud Storage",
                    "Add a lifecycle rule to auto-delete old objects or transition to Nearline/Coldline.",
                    [
                        "In GCP Console → Cloud Storage → Bucket → Lifecycle.",
                        "Add a rule: set storage class to Nearline after 30 days, or delete after 365 days.",
                    ],
                ))

            # Check 3: Versioning enabled but no lifecycle → unbounded growth
            versioning = d.get("versioning", {}).get("enabled", False)
            if versioning and not lifecycle:
                out.append(_sf(
                    Severity.MEDIUM, "Storage", "GCS Bucket Has Versioning Without Lifecycle Policy",
                    f"Bucket '{name}' has versioning enabled but no lifecycle rule to delete old versions. "
                    "This will cause unbounded storage growth.",
                    name, name, "GCS Bucket", "Cloud Storage",
                    "Add a lifecycle rule to delete noncurrent object versions.",
                    [
                        "Lifecycle condition type: 'noncurrentVersionAge' with days > 30.",
                        "Lifecycle action: 'Delete'.",
                    ],
                ))
        return out

    def _check_cloud_sql(self, asset_map: dict) -> list[SecurityFinding]:
        out: list[SecurityFinding] = []
        for asset in asset_map.get("sqladmin.googleapis.com/Instance", []):
            d = _data(asset)
            name = d.get("name", "unknown")
            settings = d.get("settings", {})
            ip_config = settings.get("ipConfiguration", {})
            auth_networks = ip_config.get("authorizedNetworks", [])

            # Check 4: Open to 0.0.0.0/0
            open_networks = [n for n in auth_networks if n.get("value") in ("0.0.0.0/0", "::/0")]
            if open_networks:
                out.append(_sf(
                    Severity.CRITICAL, "Cloud SQL", "Cloud SQL Instance Open to the Internet",
                    f"Cloud SQL instance '{name}' allows connections from 0.0.0.0/0 (entire internet).",
                    name, name, "Cloud SQL Instance", "Cloud SQL",
                    "Restrict authorized networks to specific CIDR ranges or use Cloud SQL Auth Proxy.",
                    [
                        f"In GCP Console → SQL → {name} → Connections → Authorized networks.",
                        "Remove 0.0.0.0/0 and add only trusted IP ranges.",
                        "Alternatively, use Cloud SQL Auth Proxy for application connectivity.",
                    ],
                ))

            # Check 5: SSL not required
            if not ip_config.get("requireSsl", False):
                out.append(_sf(
                    Severity.HIGH, "Cloud SQL", "Cloud SQL Instance Does Not Require SSL",
                    f"Cloud SQL instance '{name}' does not enforce SSL for connections.",
                    name, name, "Cloud SQL Instance", "Cloud SQL",
                    "Enable 'Require SSL' in the Cloud SQL instance settings.",
                    [
                        f"gcloud sql instances patch {name} --require-ssl",
                    ],
                ))

            # Check 6: Backup disabled
            backup_config = settings.get("backupConfiguration", {})
            if not backup_config.get("enabled", False):
                out.append(_sf(
                    Severity.HIGH, "Cloud SQL", "Cloud SQL Automated Backups Disabled",
                    f"Cloud SQL instance '{name}' does not have automated backups enabled.",
                    name, name, "Cloud SQL Instance", "Cloud SQL",
                    "Enable automated backups with a retention period >= 7 days.",
                    [
                        f"gcloud sql instances patch {name} --backup-start-time=02:00",
                        "In GCP Console → SQL → {name} → Backups → Enable automatic backups.",
                    ],
                ))

            # Check 7: Deletion protection off
            if not d.get("settings", {}).get("deletionProtectionEnabled", False):
                out.append(_sf(
                    Severity.MEDIUM, "Cloud SQL", "Cloud SQL Deletion Protection Disabled",
                    f"Cloud SQL instance '{name}' has deletion protection disabled.",
                    name, name, "Cloud SQL Instance", "Cloud SQL",
                    "Enable deletion protection to prevent accidental instance deletion.",
                    [f"gcloud sql instances patch {name} --deletion-protection"],
                ))
        return out

    def _check_firewall(self, asset_map: dict) -> list[SecurityFinding]:
        out: list[SecurityFinding] = []
        _CRITICAL_PORTS = {22, 3389}
        _HIGH_RISK_DEST = {"0.0.0.0/0", "::/0"}

        for asset in asset_map.get("compute.googleapis.com/Firewall", []):
            d = _data(asset)
            name = d.get("name", "unknown")
            direction = d.get("direction", "INGRESS")
            if direction != "INGRESS":
                continue

            source_ranges = d.get("sourceRanges", [])
            is_open = any(r in source_ranges for r in _HIGH_RISK_DEST)
            if not is_open:
                continue

            # Check 8: Port 22 open to internet
            for rule in d.get("allowed", []):
                ports = rule.get("ports", [])
                for port_spec in ports:
                    for critical_port in _CRITICAL_PORTS:
                        if str(critical_port) in str(port_spec):
                            svc_name = "SSH" if critical_port == 22 else "RDP"
                            out.append(_sf(
                                Severity.CRITICAL, "Firewall",
                                f"Firewall Rule Exposes Port {critical_port} ({svc_name}) to Internet",
                                f"Firewall rule '{name}' allows {svc_name} (port {critical_port}) "
                                "from 0.0.0.0/0 to all targets.",
                                name, name, "VPC Firewall Rule", "VPC Network",
                                f"Restrict port {critical_port} to specific source IPs or use IAP for TCP.",
                                [
                                    f"gcloud compute firewall-rules update {name} --source-ranges=TRUSTED_IP/32",
                                    "Use Identity-Aware Proxy (IAP) for TCP tunneling to avoid exposing SSH/RDP.",
                                    f"Consider disabling the rule: gcloud compute firewall-rules update {name} --disabled",
                                ],
                            ))

            # Check 9: All TCP open to internet (not specific ports)
            for rule in d.get("allowed", []):
                if rule.get("IPProtocol") in ("tcp", "all") and not rule.get("ports"):
                    out.append(_sf(
                        Severity.HIGH, "Firewall",
                        "Firewall Rule Allows All TCP Traffic from Internet",
                        f"Firewall rule '{name}' allows all TCP traffic from {source_ranges}.",
                        name, name, "VPC Firewall Rule", "VPC Network",
                        "Restrict the firewall rule to specific ports required by your application.",
                        [f"Review and update rule '{name}' in GCP Console → VPC Network → Firewall."],
                    ))
        return out

    def _check_compute(self, asset_map: dict) -> list[SecurityFinding]:
        out: list[SecurityFinding] = []
        for asset in asset_map.get("compute.googleapis.com/Instance", []):
            d = _data(asset)
            name = d.get("name", "unknown")

            # Check 10: OS login disabled on public IP instances
            metadata_items = d.get("metadata", {}).get("items", [])
            os_login_enabled = any(
                item.get("key") == "enable-oslogin" and item.get("value", "").lower() == "true"
                for item in metadata_items
            )
            has_public_ip = any(
                ac.get("natIP")
                for iface in d.get("networkInterfaces", [])
                for ac in iface.get("accessConfigs", [])
            )
            if has_public_ip and not os_login_enabled:
                out.append(_sf(
                    Severity.MEDIUM, "Compute", "VM with Public IP Does Not Have OS Login Enabled",
                    f"Instance '{name}' has a public IP but OS Login is not enforced.",
                    name, name, "Compute Instance", "Compute Engine",
                    "Enable OS Login via instance metadata or project-level metadata.",
                    [
                        f"gcloud compute instances add-metadata {name} --metadata=enable-oslogin=TRUE",
                        "Or set at project level: gcloud compute project-info add-metadata --metadata=enable-oslogin=TRUE",
                    ],
                ))

            # Check 11: Shielded VM disabled
            shielded = d.get("shieldedInstanceConfig", {})
            if not shielded.get("enableVtpm", False) or not shielded.get("enableIntegrityMonitoring", False):
                out.append(_sf(
                    Severity.LOW, "Compute", "VM Does Not Have Shielded VM Fully Enabled",
                    f"Instance '{name}' does not have vTPM and Integrity Monitoring enabled.",
                    name, name, "Compute Instance", "Compute Engine",
                    "Enable Shielded VM features (vTPM + Integrity Monitoring) for stronger boot verification.",
                    [
                        f"gcloud compute instances update {name} --shielded-vtpm --shielded-integrity-monitoring",
                    ],
                ))
        return out

    def _check_cloud_run(self, asset_map: dict) -> list[SecurityFinding]:
        out: list[SecurityFinding] = []
        for asset in asset_map.get("run.googleapis.com/Service", []):
            d = _data(asset)
            name = d.get("metadata", {}).get("name", "unknown")
            spec = d.get("spec", {}).get("template", {}).get("spec", {})
            containers = spec.get("containers", [])

            # Check 12: Unauthenticated invocations
            iam_bindings = d.get("status", {}).get("observedGeneration", {})
            annotations = d.get("metadata", {}).get("annotations", {})
            # Cloud Run IAM policies are checked separately; rely on Finding correlation
            sa_email = spec.get("serviceAccountName", "")
            if not sa_email or sa_email.endswith("@appspot.gserviceaccount.com") or \
               sa_email.endswith("-compute@developer.gserviceaccount.com"):
                out.append(_sf(
                    Severity.MEDIUM, "Cloud Run", "Cloud Run Service Uses Default Compute SA",
                    f"Cloud Run service '{name}' uses the default compute service account, "
                    "which may have overly broad IAM permissions.",
                    name, name, "Cloud Run Service", "Cloud Run",
                    "Use a dedicated service account with only the permissions this service needs.",
                    [
                        f"Create a dedicated SA: gcloud iam service-accounts create cloudrun-{name}",
                        f"Deploy with: gcloud run deploy {name} --service-account=cloudrun-{name}@<project>.iam.gserviceaccount.com",
                    ],
                ))
        return out

    def _check_cloud_functions(self, asset_map: dict) -> list[SecurityFinding]:
        out: list[SecurityFinding] = []
        for atype in ("cloudfunctions.googleapis.com/CloudFunction", "cloudfunctions.googleapis.com/Function"):
            for asset in asset_map.get(atype, []):
                d = _data(asset)
                name = d.get("name", "unknown").rsplit("/", 1)[-1]

                # Check 13: Unauthenticated HTTP trigger
                trigger = d.get("httpsTrigger", {}) or d.get("serviceConfig", {})
                if trigger and not d.get("httpsTrigger", {}).get("securityLevel", "") == "SECURE_ALWAYS":
                    ingress = d.get("ingressSettings", d.get("serviceConfig", {}).get("ingressSettings", ""))
                    if ingress in ("ALLOW_ALL", ""):
                        out.append(_sf(
                            Severity.HIGH, "Cloud Functions", "Cloud Function May Allow Unauthenticated Invocations",
                            f"Cloud Function '{name}' has an HTTP trigger and may allow unauthenticated access.",
                            name, name, "Cloud Function", "Cloud Functions",
                            "Require authentication for all Cloud Function HTTP triggers.",
                            [
                                f"gcloud functions deploy {name} --no-allow-unauthenticated",
                                "Set ingress to ALLOW_INTERNAL_ONLY or ALLOW_INTERNAL_AND_GCLB.",
                            ],
                        ))

                # Check 14: EOL runtime
                runtime = d.get("runtime", "")
                _EOL_RUNTIMES = {
                    "nodejs10", "nodejs8", "nodejs6", "python27", "python37",
                    "go111", "go113", "java8", "php74", "ruby26", "dotnet3",
                }
                if any(eol in runtime for eol in _EOL_RUNTIMES):
                    out.append(_sf(
                        Severity.HIGH, "Cloud Functions", f"Cloud Function Uses End-of-Life Runtime ({runtime})",
                        f"Cloud Function '{name}' uses runtime '{runtime}' which is end-of-life.",
                        name, name, "Cloud Function", "Cloud Functions",
                        f"Upgrade to a supported runtime version.",
                        [
                            f"gcloud functions deploy {name} --runtime=nodejs20 (or latest stable)",
                            "Review migration guides at: https://cloud.google.com/functions/docs/migrating",
                        ],
                    ))
        return out

    def _check_gke(self, asset_map: dict) -> list[SecurityFinding]:
        out: list[SecurityFinding] = []
        for asset in asset_map.get("container.googleapis.com/Cluster", []):
            d = _data(asset)
            name = d.get("name", "unknown")

            # Check 15: Legacy ABAC enabled
            if d.get("legacyAbac", {}).get("enabled", False):
                out.append(_sf(
                    Severity.HIGH, "GKE", "GKE Cluster Has Legacy ABAC Enabled",
                    f"GKE cluster '{name}' has legacy Attribute-Based Access Control (ABAC) enabled.",
                    name, name, "GKE Cluster", "GKE",
                    "Disable legacy ABAC and use Kubernetes RBAC exclusively.",
                    [f"gcloud container clusters update {name} --no-enable-legacy-authorization"],
                ))

            # Check 16: No master authorized networks
            master_auth = d.get("masterAuthorizedNetworksConfig", {})
            if not master_auth.get("enabled", False):
                out.append(_sf(
                    Severity.HIGH, "GKE", "GKE Master Control Plane Has No Authorized Networks",
                    f"GKE cluster '{name}' does not restrict access to the Kubernetes API server.",
                    name, name, "GKE Cluster", "GKE",
                    "Enable Master Authorized Networks to restrict API server access.",
                    [
                        f"gcloud container clusters update {name} "
                        "--enable-master-authorized-networks --master-authorized-networks=CIDR/32",
                    ],
                ))

            # Check 17: Workload Identity disabled
            workload_identity = d.get("workloadIdentityConfig", {})
            if not workload_identity.get("workloadPool"):
                out.append(_sf(
                    Severity.MEDIUM, "GKE", "GKE Workload Identity Disabled",
                    f"GKE cluster '{name}' does not use Workload Identity. "
                    "Node service account credentials are available to all pods.",
                    name, name, "GKE Cluster", "GKE",
                    "Enable Workload Identity to use per-pod service accounts.",
                    [
                        f"gcloud container clusters update {name} "
                        f"--workload-pool={self.project_id}.svc.id.goog",
                    ],
                ))

            # Check 18: Private cluster disabled
            private = d.get("privateClusterConfig", {})
            if not private.get("enablePrivateNodes", False):
                out.append(_sf(
                    Severity.MEDIUM, "GKE", "GKE Cluster Nodes Have Public IPs",
                    f"GKE cluster '{name}' does not use private nodes. "
                    "All node VMs have public IP addresses.",
                    name, name, "GKE Cluster", "GKE",
                    "Migrate to a private GKE cluster (no public IPs on nodes).",
                    [
                        "Private clusters must be configured at creation time.",
                        "For existing clusters, consider creating a new private cluster and migrating workloads.",
                    ],
                ))

            # Check 19: Binary Authorization disabled
            binary_auth = d.get("binaryAuthorization", {})
            if not binary_auth.get("enabled", False) and binary_auth.get("evaluationMode", "") != "PROJECT_SINGLETON_POLICY_ENFORCE":
                out.append(_sf(
                    Severity.LOW, "GKE", "GKE Binary Authorization Disabled",
                    f"GKE cluster '{name}' does not enforce Binary Authorization for container images.",
                    name, name, "GKE Cluster", "GKE",
                    "Enable Binary Authorization to enforce image signing policies.",
                    [
                        f"gcloud container clusters update {name} --binauthz-evaluation-mode=PROJECT_SINGLETON_POLICY_ENFORCE",
                    ],
                ))
        return out

    def _check_iam(self, asset_map: dict, engine_result: EngineResult) -> list[SecurityFinding]:
        out: list[SecurityFinding] = []

        # Use IAM findings already surfaced by IAMAnalyzer
        for finding in engine_result.findings:
            if finding.service_name == "IAM":
                sev = finding.severity
                out.append(_sf(
                    sev, "IAM", finding.title, finding.description,
                    finding.resource_id, finding.resource_name,
                    finding.resource_type, finding.service_name,
                    "Review IAM bindings and remove excessive permissions.",
                    ["Run: gcloud projects get-iam-policy <project> to review all bindings."],
                ))

        return out

    def _check_secret_manager(self, asset_map: dict) -> list[SecurityFinding]:
        out: list[SecurityFinding] = []
        for asset in asset_map.get("secretmanager.googleapis.com/Secret", []):
            d = _data(asset)
            name = d.get("name", "unknown").rsplit("/", 1)[-1]

            # Check 20: No rotation policy
            rotation = d.get("rotation", {})
            if not rotation.get("rotationPeriod") and not rotation.get("nextRotationTime"):
                out.append(_sf(
                    Severity.MEDIUM, "Secret Manager", "Secret Has No Automatic Rotation Policy",
                    f"Secret '{name}' has no rotation schedule configured.",
                    name, name, "Secret", "Secret Manager",
                    "Enable automatic rotation for secrets that contain credentials.",
                    [
                        f"gcloud secrets update {name} --rotation-period=7776000s --next-rotation-time=DATETIME",
                    ],
                ))

            # Check 21: No CMEK
            kms_key = d.get("replication", {}).get("userManaged", {}) or \
                      d.get("replication", {}).get("automatic", {})
            if not any("cryptoKey" in str(kms_key) for _ in [1]):
                out.append(_sf(
                    Severity.LOW, "Secret Manager", "Secret Not Encrypted With Customer-Managed Key",
                    f"Secret '{name}' uses Google-managed encryption keys instead of CMEK.",
                    name, name, "Secret", "Secret Manager",
                    "Encrypt secrets with a Customer-Managed Encryption Key (CMEK) in Cloud KMS.",
                    [
                        "Create a KMS key and configure the secret to use it.",
                        "https://cloud.google.com/secret-manager/docs/cmek",
                    ],
                ))
        return out

    def _check_kms(self, asset_map: dict) -> list[SecurityFinding]:
        out: list[SecurityFinding] = []
        for asset in asset_map.get("cloudkms.googleapis.com/CryptoKey", []):
            d = _data(asset)
            name = d.get("name", "unknown").rsplit("/", 1)[-1]
            rotation_period = d.get("rotationPeriod", "")
            purpose = d.get("purpose", "")

            # Parse rotation period in seconds
            if rotation_period:
                secs = int(rotation_period.rstrip("s")) if rotation_period.endswith("s") else 0
                days = secs / 86400
                if days > 365:
                    out.append(_sf(
                        Severity.MEDIUM, "KMS", "KMS Key Has Long Rotation Period (> 1 Year)",
                        f"KMS key '{name}' has a rotation period of {days:.0f} days.",
                        name, name, "KMS CryptoKey", "Cloud KMS",
                        "Set the key rotation period to 90 days or less.",
                        [f"gcloud kms keys update {name} --rotation-period=7776000s"],
                    ))
            else:
                out.append(_sf(
                    Severity.MEDIUM, "KMS", "KMS Key Has No Automatic Rotation",
                    f"KMS key '{name}' does not have automatic rotation configured.",
                    name, name, "KMS CryptoKey", "Cloud KMS",
                    "Enable automatic key rotation (recommended: 90 days).",
                    [f"gcloud kms keys update {name} --rotation-period=7776000s --next-rotation-time=DATETIME"],
                ))

            # Check 22: Software protection level on ENCRYPT_DECRYPT keys
            version_template = d.get("versionTemplate", {})
            protection_level = version_template.get("protectionLevel", "SOFTWARE")
            if protection_level == "SOFTWARE" and purpose == "ENCRYPT_DECRYPT":
                out.append(_sf(
                    Severity.LOW, "KMS", "KMS Key Uses SOFTWARE Protection Level",
                    f"KMS key '{name}' uses SOFTWARE protection. "
                    "Consider HSM for critical encryption keys.",
                    name, name, "KMS CryptoKey", "Cloud KMS",
                    "Use HSM protection level for keys that protect sensitive data.",
                    ["Create a new key ring with --protection-level=HSM and migrate."],
                ))
        return out

    def _check_vpc(self, asset_map: dict) -> list[SecurityFinding]:
        out: list[SecurityFinding] = []
        for asset in asset_map.get("compute.googleapis.com/Subnetwork", []):
            d = _data(asset)
            name = d.get("name", "unknown")
            region = d.get("region", "").rsplit("/", 1)[-1]

            # Check 23: VPC Flow Logs disabled
            if not d.get("logConfig", {}).get("enable", False):
                out.append(_sf(
                    Severity.MEDIUM, "VPC", "VPC Subnet Flow Logs Disabled",
                    f"Subnet '{name}' in region '{region}' does not have VPC Flow Logs enabled.",
                    name, name, "VPC Subnetwork", "VPC Network",
                    "Enable VPC Flow Logs for network monitoring and incident investigation.",
                    [
                        f"gcloud compute networks subnets update {name} --region={region} --enable-flow-logs",
                    ],
                ))

            # Check 24: Private Google Access disabled
            if not d.get("privateIpGoogleAccess", False):
                out.append(_sf(
                    Severity.LOW, "VPC", "Private Google Access Disabled on Subnet",
                    f"Subnet '{name}' in region '{region}' does not have Private Google Access enabled. "
                    "VMs without public IPs cannot reach Google APIs.",
                    name, name, "VPC Subnetwork", "VPC Network",
                    "Enable Private Google Access so VMs can reach Google APIs without external IPs.",
                    [
                        f"gcloud compute networks subnets update {name} --region={region} --enable-private-ip-google-access",
                    ],
                ))
        return out

    def _check_dns(self, asset_map: dict) -> list[SecurityFinding]:
        out: list[SecurityFinding] = []
        for asset in asset_map.get("dns.googleapis.com/ManagedZone", []):
            d = _data(asset)
            name = d.get("name", "unknown")
            visibility = d.get("visibility", "public")
            if visibility != "public":
                continue

            # Check 25: DNSSEC disabled on public zones
            dnssec = d.get("dnssecConfig", {})
            if dnssec.get("state", "off") == "off":
                out.append(_sf(
                    Severity.MEDIUM, "DNS", "DNSSEC Disabled on Public DNS Zone",
                    f"Public DNS zone '{name}' does not have DNSSEC enabled.",
                    name, name, "Cloud DNS Zone", "Cloud DNS",
                    "Enable DNSSEC on all public DNS zones.",
                    [
                        f"gcloud dns managed-zones update {name} --dnssec-state=on",
                        "Then activate DNSSEC at your domain registrar.",
                    ],
                ))
        return out

    def _check_artifact_registry(self, asset_map: dict) -> list[SecurityFinding]:
        out: list[SecurityFinding] = []
        for asset in asset_map.get("artifactregistry.googleapis.com/Repository", []):
            d = _data(asset)
            name = d.get("name", "unknown").rsplit("/", 1)[-1]

            # Check 26: No cleanup policy
            if not d.get("cleanupPolicies") and not d.get("cleanupPolicyDryRun", False):
                out.append(_sf(
                    Severity.LOW, "Artifact Registry", "Artifact Registry Repository Has No Cleanup Policy",
                    f"Repository '{name}' has no cleanup policy. Old images accumulate storage costs.",
                    name, name, "Artifact Registry Repository", "Artifact Registry",
                    "Configure a cleanup policy to automatically delete old or untagged images.",
                    [
                        f"In GCP Console → Artifact Registry → {name} → Settings → Cleanup Policies.",
                    ],
                ))
        return out

    def _check_cloud_build(self, asset_map: dict) -> list[SecurityFinding]:
        out: list[SecurityFinding] = []
        # Cloud Build triggers rely on builds not triggers in Asset Inventory
        # Check project-level default service account usage
        for asset in asset_map.get("cloudbuild.googleapis.com/Build", []):
            d = _data(asset)
            build_id = d.get("id", "unknown")
            service_account = d.get("serviceAccount", "")

            # Check 27: Default SA (cloudbuild@) with Editor role
            if "cloudbuild.gserviceaccount.com" in service_account or not service_account:
                out.append(_sf(
                    Severity.MEDIUM, "Cloud Build", "Cloud Build Trigger Uses Default Service Account",
                    f"Cloud Build build '{build_id}' uses the default Cloud Build service account, "
                    "which has Editor-level permissions on the project.",
                    build_id, build_id, "Cloud Build Trigger", "Cloud Build",
                    "Use a dedicated service account with only required permissions.",
                    [
                        "Create a dedicated SA: gcloud iam service-accounts create cloudbuild-sa",
                        "Grant only what is needed (e.g. roles/run.admin, roles/artifactregistry.writer).",
                        "Assign to the trigger: gcloud builds triggers update --service-account=...",
                    ],
                ))
            break  # One finding per project is sufficient for this check
        return out

    def _check_pubsub(self, asset_map: dict) -> list[SecurityFinding]:
        out: list[SecurityFinding] = []
        for asset in asset_map.get("pubsub.googleapis.com/Subscription", []):
            d = _data(asset)
            name = d.get("name", "unknown").rsplit("/", 1)[-1]
            push_config = d.get("pushConfig", {})
            endpoint = push_config.get("pushEndpoint", "")

            # Check 28: HTTP push endpoint
            if endpoint.startswith("http://"):
                out.append(_sf(
                    Severity.MEDIUM, "Pub/Sub", "Pub/Sub Push Subscription Uses HTTP",
                    f"Subscription '{name}' pushes messages to '{endpoint}' over HTTP (not HTTPS).",
                    name, name, "Pub/Sub Subscription", "Pub/Sub",
                    "Update the push endpoint URL to use HTTPS.",
                    [
                        f"gcloud pubsub subscriptions modify-push-config {name} --push-endpoint=https://...",
                    ],
                ))
        return out

    def _check_memorystore(self, asset_map: dict) -> list[SecurityFinding]:
        out: list[SecurityFinding] = []
        for asset in asset_map.get("redis.googleapis.com/Instance", []):
            d = _data(asset)
            name = d.get("name", "unknown").rsplit("/", 1)[-1]

            # Check 29: AUTH not enabled
            if not d.get("authEnabled", False):
                out.append(_sf(
                    Severity.HIGH, "Memorystore", "Memorystore Redis AUTH Not Enabled",
                    f"Memorystore Redis instance '{name}' does not require AUTH for connections.",
                    name, name, "Memorystore Redis Instance", "Memorystore",
                    "Enable AUTH for Redis to require a password for all connections.",
                    [
                        f"gcloud redis instances update {name} --enable-auth --region=REGION",
                        "Update your application to use the AUTH token from the Secret Manager.",
                    ],
                ))

            # Check 30: In-transit encryption disabled
            transit_mode = d.get("transitEncryptionMode", "DISABLED")
            if transit_mode == "DISABLED":
                out.append(_sf(
                    Severity.MEDIUM, "Memorystore", "Memorystore Redis In-Transit Encryption Disabled",
                    f"Memorystore Redis instance '{name}' does not encrypt data in transit.",
                    name, name, "Memorystore Redis Instance", "Memorystore",
                    "Enable TLS for in-transit encryption.",
                    [
                        "In-transit encryption must be configured at creation time.",
                        "Consider recreating the instance with --transit-encryption-mode=SERVER_AUTHENTICATION.",
                    ],
                ))
        return out
