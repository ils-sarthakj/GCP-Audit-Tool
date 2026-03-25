# OptiCloud — GCP Audit & Optimisation CLI

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://python.org)
[![GCP](https://img.shields.io/badge/platform-Google%20Cloud-4285F4.svg)](https://cloud.google.com)

**OptiCloud** is a production-ready Python CLI that audits a Google Cloud Platform project across **29 services**, identifies performace, cost, and security issues, produces ranked recommendations with estimated monthly savings, and generates PDF, Excel, and Google Sheets reports — in a single command.

```bash
python opticloud.py \
  --project-id my-project \
  --billing-dataset billing_export \
  --range 30d \
  --report pdf,excel,sheets
```

---

## Table of Contents

1. [Architecture](#architecture)
2. [Prerequisites](#prerequisites)
3. [Installation](#installation)
4. [Service Account Permissions](#service-account-permissions)
5. [CLI Reference](#cli-reference)
6. [Supported Services](#supported-services)
7. [Metrics Collected](#metrics-collected)
8. [Recommendation Rules](#recommendation-rules)
9. [Security Checks](#security-checks)
10. [Report Structure](#report-structure)
11. [Adding a New Analyzer](#adding-a-new-analyzer)
12. [Billing Query Structure](#billing-query-structure)
13. [Architecture Details](#architecture-details)
14. [Troubleshooting](#troubleshooting)

---

## Architecture

```
opticloud.py (Click CLI)
    │
    ├── Phase 1: core/auth.py           — build Google credentials
    ├── Phase 2: core/project_validator — verify project + billing
    ├── Phase 3: discovery/             — Cloud Asset Inventory → asset_map
    ├── Phase 4: collectors/billing_*   — BigQuery billing export queries
    │
    ├── Phase 5: engine/
    │     └── RecommendationEngine.run()
    │           └── analyzers/registry.py  → get_active_analyzers()
    │                 └── [1..29 BaseAnalyzer.run() per service]
    │                       ├── discover()          – filter asset_map
    │                       ├── collect_config()    – service-specific API
    │                       ├── collect_metrics()   – Cloud Monitoring
    │                       ├── analyze()           – apply rules → Findings
    │                       └── generate_recommendations() → Recommendations
    │
    ├── Phase 6: security/security_auditor.py  → SecurityFindings
    │
    └── Phase 7: reporting/
          ├── PDFReporter      → reports/opticloud_<project>_<ts>.pdf
          ├── ExcelReporter    → reports/opticloud_<project>_<ts>.xlsx
          └── SheetsReporter   → https://docs.google.com/spreadsheets/d/<id>
```

**Key design principles:**

- **Auto-discovery first**: only services that actually have resources in the project are analysed.
- **Analyzer registry pattern**: adding a new GCP service requires touching exactly one file (`analyzers/registry.py`).
- **Fail-soft**: one analyzer failing does not abort the others.
- **Stateless**: every run produces a fresh `ReportData` snapshot — no database, no state file.

---

## Prerequisites

- Python **3.11+**
- GCP project with **Cloud Billing Export** enabled and stored in a BigQuery dataset
- Service account (or ADC) with the required permissions (see below)
- `pip install -r requirements.txt`

---

## Installation

```bash
# Clone / copy the repository
git clone https://github.com/your-org/opticloud.git
cd opticloud

# Create a virtual environment
python -m venv .venv
.venv\Scripts\activate        # Windows
# source .venv/bin/activate   # Linux / macOS

# Install dependencies
pip install -r requirements.txt
```

Copy `.env.example` to `.env` and fill in your project-specific values:

```bash
cp .env.example .env
```

---

## Service Account Permissions

Create a service account with the following IAM roles (or equivalent custom role):

| Role | Purpose |
|------|---------|
| `roles/cloudasset.viewer` | Cloud Asset Inventory discovery |
| `roles/monitoring.viewer` | Cloud Monitoring metrics |
| `roles/billing.viewer` | Billing API (project billing status) |
| `roles/bigquery.dataViewer` | Read billing export dataset |
| `roles/bigquery.jobUser` | Run BigQuery queries |
| `roles/compute.viewer` | Compute Engine config inspection |
| `roles/container.viewer` | GKE cluster inspection |
| `roles/run.viewer` | Cloud Run service inspection |
| `roles/cloudfunctions.viewer` | Cloud Functions inspection |
| `roles/appengine.appViewer` | App Engine inspection |
| `roles/cloudsql.viewer` | Cloud SQL inspection |
| `roles/spanner.viewer` | Cloud Spanner inspection |
| `roles/datastore.viewer` | Firestore inspection |
| `roles/bigtable.viewer` | Bigtable inspection |
| `roles/redis.viewer` | Memorystore inspection |
| `roles/storage.objectViewer` | GCS bucket inspection |
| `roles/artifactregistry.reader` | Artifact Registry inspection |
| `roles/dns.reader` | Cloud DNS inspection |
| `roles/cloudtasks.viewer` | Cloud Tasks inspection |
| `roles/cloudscheduler.viewer` | Cloud Scheduler inspection |
| `roles/pubsub.viewer` | Pub/Sub inspection |
| `roles/cloudkms.viewer` | Cloud KMS inspection |
| `roles/secretmanager.viewer` | Secret Manager inspection |
| `roles/cloudbuild.builds.viewer` | Cloud Build inspection |
| `roles/iam.securityReviewer` | IAM policy inspection |
| `roles/resourcemanager.projectViewer` | Project metadata |
| `roles/spreadsheets` (OAuth scope) | Google Sheets output |

For Sheets output, ensure the service account has access to the target spreadsheet (or shares Google Drive with the SA email).

---

## CLI Reference

```
Usage: python opticloud.py [OPTIONS]

  OptiCloud — GCP Audit & Optimisation Tool

Options:
  --project-id TEXT          GCP project ID to audit.  [required]
  --key-file TEXT            Path to service account JSON key file.
                             Falls back to ADC (GOOGLE_APPLICATION_CREDENTIALS).
  --range TEXT               Analysis window: 7d | 14d | 30d | 90d | 4w |
                             YYYY-MM-DD:YYYY-MM-DD  [default: 30d]
  --report TEXT              Comma-separated output formats: pdf, excel, sheets
                             [default: pdf,excel]
  --billing-dataset TEXT     BigQuery dataset ID with GCP Billing Export.
                             [required] [env: OPTICLOUD_BILLING_DATASET]
  --billing-table TEXT       BigQuery billing export table name.
                             [default: gcp_billing_export_v1]
  --sheet-id TEXT            Existing Google Sheets ID. Creates a new
                             spreadsheet if omitted.
                             [env: OPTICLOUD_SHEET_ID]
  --output-dir TEXT          Directory for PDF/Excel output.  [default: ./reports]
  --log-level [DEBUG|INFO|WARNING|ERROR]
                             Log verbosity.  [default: INFO]
  -h, --help                 Show this message and exit.
```

### Examples

```bash
# 30-day PDF + Excel audit
python opticloud.py \
  --project-id acme-prod \
  --key-file sa-key.json \
  --billing-dataset billing_export \
  --range 30d \
  --report pdf,excel

# 7-day analysis written to a specific Google Sheet
python opticloud.py \
  --project-id acme-staging \
  --range 7d \
  --billing-dataset billing_export \
  --report sheets \
  --sheet-id 1BxiMVs0XRA5nFMdKvBdBZjgmUUqptlbs74OgVE2upms

# Custom date range, all three output formats
python opticloud.py \
  --project-id acme-prod \
  --billing-dataset billing_export \
  --range 2024-01-01:2024-01-31 \
  --report pdf,excel,sheets

# Use Application Default Credentials (gcloud auth application-default login)
python opticloud.py \
  --project-id acme-dev \
  --billing-dataset billing_export
```

---

## Supported Services

OptiCloud dynamically detects which services are active in your project and only analyses those:

| # | Service | Sub-package | Asset Type(s) |
|---|---------|-------------|---------------|
| 1 | Compute Engine (VMs) | `compute` | `compute.googleapis.com/Instance` |
| 2 | Persistent Disks | `compute` | `compute.googleapis.com/Disk` |
| 3 | Google Kubernetes Engine | `compute` | `container.googleapis.com/Cluster` |
| 4 | Cloud Run | `serverless` | `run.googleapis.com/Service` |
| 5 | Cloud Functions | `serverless` | `cloudfunctions.googleapis.com/CloudFunction` (v1+v2) |
| 6 | App Engine | `serverless` | `appengine.googleapis.com/Application` |
| 7 | Cloud SQL | `databases` | `sqladmin.googleapis.com/Instance` |
| 8 | Cloud Spanner | `databases` | `spanner.googleapis.com/Instance` |
| 9 | Firestore | `databases` | `firestore.googleapis.com/Database` |
| 10 | Bigtable | `databases` | `bigtableadmin.googleapis.com/Instance` |
| 11 | Memorystore Redis | `databases` | `redis.googleapis.com/Instance` |
| 12 | Cloud Storage | `storage` | `storage.googleapis.com/Bucket` |
| 13 | BigQuery | `storage` | `bigquery.googleapis.com/Dataset` |
| 14 | Artifact Registry | `storage` | `artifactregistry.googleapis.com/Repository` |
| 15 | VPC Networks & Subnets | `networking` | `compute.googleapis.com/Network`, `Subnetwork` |
| 16 | VPC Firewall Rules | `networking` | `compute.googleapis.com/Firewall` |
| 17 | Cloud DNS | `networking` | `dns.googleapis.com/ManagedZone` |
| 18 | Load Balancing | `networking` | `compute.googleapis.com/BackendService`, `UrlMap` |
| 19 | Cloud NAT | `networking` | `compute.googleapis.com/Router` |
| 20 | Cloud VPN | `networking` | `compute.googleapis.com/VpnTunnel`, `VpnGateway` |
| 21 | Cloud Armor | `networking` | `compute.googleapis.com/SecurityPolicy` |
| 22 | IAM | `iam_security` | `iam.googleapis.com/ServiceAccount` |
| 23 | Secret Manager | `iam_security` | `secretmanager.googleapis.com/Secret` |
| 24 | Cloud KMS | `iam_security` | `cloudkms.googleapis.com/CryptoKey`, `KeyRing` |
| 25 | Cloud Build | `devops` | `cloudbuild.googleapis.com/Build` |
| 26 | Cloud Scheduler | `devops` | `cloudscheduler.googleapis.com/Job` |
| 27 | Cloud Tasks | `devops` | `cloudtasks.googleapis.com/Queue` |
| 28 | Pub/Sub | `devops` | `pubsub.googleapis.com/Topic`, `Subscription` |

---

## Metrics Collected

| Service | Metric | Aggregation | Description |
|---------|--------|-------------|-------------|
| Compute Engine | `compute.googleapis.com/instance/cpu/utilization` | avg / p95 | CPU utilisation ratio (0–1) |
| Compute Engine | `compute.googleapis.com/instance/disk/read_bytes_count` | sum | Disk read throughput |
| Compute Engine | `compute.googleapis.com/instance/disk/write_bytes_count` | sum | Disk write throughput |
| Compute Engine | `compute.googleapis.com/instance/network/received_bytes_count` | sum | Network ingress |
| Persistent Disk | `compute.googleapis.com/instance/disk/read_ops_count` | sum | Read IOPS |
| Persistent Disk | `compute.googleapis.com/instance/disk/write_ops_count` | sum | Write IOPS |
| GKE | `kubernetes.io/container/cpu/request_utilization` | avg | CPU request utilisation |
| GKE | `kubernetes.io/container/memory/request_utilization` | avg | Memory request utilisation |
| Cloud Run | `run.googleapis.com/request_count` | sum | Request count |
| Cloud Run | `run.googleapis.com/container/cpu/allocation_time` | avg | CPU allocation |
| Cloud Run | `run.googleapis.com/container/instance_count` | avg | Active instance count |
| Cloud Functions | `cloudfunctions.googleapis.com/function/execution_count` | sum | Execution count |
| Cloud Functions | `cloudfunctions.googleapis.com/function/execution_times` | avg / p95 | Execution latency |
| Cloud SQL | `cloudsql.googleapis.com/database/cpu/utilization` | avg | CPU utilisation |
| Cloud SQL | `cloudsql.googleapis.com/database/memory/utilization` | avg | Memory utilisation |
| Cloud SQL | `cloudsql.googleapis.com/database/disk/utilization` | avg | Disk utilisation |
| Cloud SQL | `cloudsql.googleapis.com/database/postgresql/num_backends` | avg | Active connections |
| Cloud Spanner | `spanner.googleapis.com/instance/cpu/utilization` | avg | CPU utilisation |
| Cloud Spanner | `spanner.googleapis.com/instance/storage/used_bytes` | avg | Bytes stored |
| Bigtable | `bigtable.googleapis.com/cluster/cpu_load` | avg | CPU load |
| Bigtable | `bigtable.googleapis.com/cluster/storage_utilization` | avg | Storage utilisation |
| Memorystore | `redis.googleapis.com/stats/memory/usage_ratio` | avg | Memory usage ratio |
| Memorystore | `redis.googleapis.com/stats/connected_clients` | avg | Connected clients |
| Cloud DNS | `dns.googleapis.com/query/request_count` | sum | DNS queries |
| Load Balancing | `loadbalancing.googleapis.com/https/request_count` | sum | Request count |
| Load Balancing | `loadbalancing.googleapis.com/https/backend_latencies` | p95 | Backend latency |
| Cloud NAT | `compute.googleapis.com/nat/dropped_received_packets_count` | sum | Dropped packets |
| Cloud NAT | `compute.googleapis.com/nat/allocated_ports` | avg | Port usage |
| VPN | `compute.googleapis.com/vpn/tunnel_established` | max | Tunnel status (0/1) |
| VPN | `compute.googleapis.com/vpn/sent_bytes_count` | sum | Bytes sent |
| Cloud Armor | *(config-only, no Monitoring metrics)* | — | Policy rule analysis |
| Secret Manager | `secretmanager.googleapis.com/secret/access_count` | sum | Access frequency |
| Cloud Build | `cloudbuild.googleapis.com/build/count` | sum | Build count |
| Cloud Scheduler | `cloudscheduler.googleapis.com/job/attempt_count` | sum | Attempt count |
| Cloud Scheduler | `cloudscheduler.googleapis.com/job/completion_count` | sum | Completion count |
| Cloud Tasks | `cloudtasks.googleapis.com/queue/task_attempt_count` | sum | Task attempts |
| Cloud Tasks | `cloudtasks.googleapis.com/queue/depth` | avg | Queue depth |
| Pub/Sub | `pubsub.googleapis.com/subscription/num_undelivered_messages` | avg | Backlog |
| Pub/Sub | `pubsub.googleapis.com/subscription/oldest_unacked_message_age` | max | Oldest unacked age (s) |
| Pub/Sub | `pubsub.googleapis.com/topic/send_message_operation_count` | sum | Messages published |

---

## Recommendation Rules

| # | Service | Rule | Condition | Savings Formula |
|---|---------|------|-----------|-----------------|
| 1 | Compute Engine | Underutilized VM | avg CPU < 10% | `current_type_cost − target_type_cost` per month |
| 2 | Compute Engine | CUD Candidate | avg CPU < 20% | `current_type_cost × 0.30` per month |
| 3 | Compute Engine | External IP | VM has natIP assigned | Security improvement (no $ model) |
| 4 | Persistent Disk | Idle Disk | avg read + write IOPS = 0 | `disk_size_GB × 0.04` per month |
| 5 | Persistent Disk | SSD → Standard | Low IOPS on SSD disk | `size × ($0.04 − $0.017)` per month |
| 6 | GKE | Node over-provisioning | CPU/memory utilisation < 40% | Estimated reduction in N × node_cost |
| 7 | Cloud Run | Idle service | request_count = 0 in window | Service cost (from billing) |
| 8 | Cloud Run | CPU over-provisioned | avg allocation < 20% CPU | Proportional reduction |
| 9 | Cloud Functions | Unused Function | execution_count = 0 | Minimal (compute cost avoided) |
| 10 | Cloud Functions | Memory over-provisioned | avg memory < 30% of limit | `(current − recommended) × rate` |
| 11 | Cloud SQL | Tier over-provisioned | CPU < 10% and memory < 20% | `current_tier_cost − target_tier_cost` |
| 12 | Cloud Spanner | PU over-provisioned | CPU < 15% | Reduce processing units |
| 13 | Bigtable | Node over-provisioned | CPU < 20% | Reduce cluster nodes × cost/node |
| 14 | Cloud Storage | No lifecycle rules | Standard class + size > 100 GB | Transition to Nearline/Coldline |
| 15 | Artifact Registry | No cleanup policy | Old images present | Storage reclaim value |
| 16 | Cloud NAT | Port exhaustion | dropped packets > 0 | Higher min-ports-per-VM |
| 17 | Pub/Sub | Stale subscription | oldest unacked age > 7 days | Backlog storage reduction |

---

## Security Checks

| # | Category | Severity | Title | Condition |
|---|----------|----------|-------|-----------|
| 1 | Storage | CRITICAL | GCS Bucket Allows Public Access | `allUsers` or `allAuthenticatedUsers` in ACL |
| 2 | Storage | LOW | GCS Bucket Has No Lifecycle Rules | No lifecycle.rule entries |
| 3 | Storage | MEDIUM | Versioning Without Lifecycle | Versioning enabled, no lifecycle for noncurrent versions |
| 4 | Cloud SQL | CRITICAL | Cloud SQL Open to Internet | `authorizedNetworks` contains 0.0.0.0/0 |
| 5 | Cloud SQL | HIGH | SSL Not Required | `requireSsl: false` |
| 6 | Cloud SQL | HIGH | Automated Backups Disabled | `backupConfiguration.enabled: false` |
| 7 | Cloud SQL | MEDIUM | Deletion Protection Disabled | `deletionProtectionEnabled: false` |
| 8 | Firewall | CRITICAL | SSH (22) Open to Internet | Port 22 in INGRESS rule with 0.0.0.0/0 |
| 9 | Firewall | CRITICAL | RDP (3389) Open to Internet | Port 3389 in INGRESS rule with 0.0.0.0/0 |
| 10 | Firewall | HIGH | All TCP Open to Internet | `IPProtocol: tcp`, no ports restriction, 0.0.0.0/0 |
| 11 | Compute | MEDIUM | Public VM Without OS Login | Public IP + `enable-oslogin` not set |
| 12 | Compute | LOW | Shielded VM Not Fully Enabled | vTPM or Integrity Monitoring disabled |
| 13 | Cloud Run | MEDIUM | Uses Default Compute SA | No custom service account configured |
| 14 | Cloud Functions | HIGH | May Allow Unauthenticated Access | HTTP trigger + `ALLOW_ALL` ingress |
| 15 | Cloud Functions | HIGH | End-of-Life Runtime | Runtime matches known EOL list |
| 16 | GKE | HIGH | Legacy ABAC Enabled | `legacyAbac.enabled: true` |
| 17 | GKE | HIGH | No Master Authorized Networks | `masterAuthorizedNetworksConfig.enabled: false` |
| 18 | GKE | MEDIUM | Workload Identity Disabled | No `workloadIdentityConfig.workloadPool` |
| 19 | GKE | MEDIUM | Nodes Have Public IPs | `privateClusterConfig.enablePrivateNodes: false` |
| 20 | GKE | LOW | Binary Authorization Disabled | `binaryAuthorization.enabled: false` |
| 21 | IAM | CRITICAL/HIGH | Overly Permissive Role Binding | `roles/owner` or `roles/editor` on any principal |
| 22 | IAM | HIGH | Old Service Account Keys | SA key age > 90 days |
| 23 | IAM | CRITICAL | Very Old SA Keys | SA key age > 365 days |
| 24 | Secret Manager | MEDIUM | No Rotation Policy | No `rotation.rotationPeriod` configured |
| 25 | Secret Manager | LOW | No CMEK Encryption | Encrypted with Google-managed key, not CMEK |
| 26 | KMS | MEDIUM | Key Has No Auto-Rotation | No `rotationPeriod` set on CryptoKey |
| 27 | KMS | MEDIUM | Rotation Period > 1 Year | `rotationPeriod` > 365 days |
| 28 | KMS | LOW | SOFTWARE Protection Level | `protectionLevel: SOFTWARE` on ENCRYPT_DECRYPT key |
| 29 | VPC | MEDIUM | VPC Flow Logs Disabled | `logConfig.enable: false` on Subnetwork |
| 30 | VPC | LOW | Private Google Access Disabled | `privateIpGoogleAccess: false` on Subnetwork |
| 31 | DNS | MEDIUM | DNSSEC Disabled | `dnssecConfig.state: off` on public zone |
| 32 | Artifact Registry | LOW | No Cleanup Policy | No `cleanupPolicies` configured |
| 33 | Cloud Build | MEDIUM | Default Service Account | Uses `cloudbuild.gserviceaccount.com` SA |
| 34 | Pub/Sub | MEDIUM | Push Subscription Uses HTTP | `pushEndpoint` starts with `http://` |
| 35 | Memorystore | HIGH | AUTH Not Enabled | `authEnabled: false` on Redis instance |
| 36 | Memorystore | MEDIUM | In-Transit Encryption Disabled | `transitEncryptionMode: DISABLED` |

---

## Report Structure

### PDF Report Sections

| Section | Content |
|---------|---------|
| 1. Title Page | Project info, key metrics dashboard table |
| 2. Executive Summary | Written summary, top-5 recommendations table |
| 3. Resource Inventory | Per-service resource counts, findings, savings |
| 4. Billing Summary | Cost by service, top SKUs, cost anomaly table |
| 5. Recommendations | All recommendations sorted by savings (max 50) |
| 6. Findings by Severity | Colour-coded findings grouped CRITICAL → LOW |
| 7. Security Audit | Security findings by category |

### Excel Workbook Sheets

| Sheet | Content |
|-------|---------|
| Summary | Key metrics dashboard with colour-coded cells |
| Recommendations | All recommendations with savings and action steps |
| Findings | All analyzer findings with severity colour codes |
| Security | Security issue list with remediation steps |
| Billing | Top-50 SKU costs + daily trend (side-by-side grid) |
| Resources | Full resource inventory across all services |
| Cost Anomalies | SKU-level cost spikes vs prior equal window |

### Google Sheets Export

Same structure as Excel sheets with bold/colour header rows, CRITICAL findings highlighted red, etc. The spreadsheet title includes the project ID and timestamp. Existing spreadsheets can be updated using `--sheet-id`.

---

## Adding a New Analyzer

Adding support for a new GCP service requires **exactly 4 steps** and no changes to any other file:

### Step 1 — Create the file

```
analyzers/<subpackage>/<service>_analyzer.py
```

### Step 2 — Implement the class

```python
from analyzers.base import (
    BaseAnalyzer, Finding, Priority, Recommendation,
    Resource, ResourceConfig, ResourceMetrics, Severity,
)

class MyServiceAnalyzer(BaseAnalyzer):
    ASSET_TYPES = ["myservice.googleapis.com/Resource"]
    SERVICE_NAME = "My Service"

    def discover(self, assets):
        """Extract Resource objects from the asset map."""
        return [
            Resource(id=..., name=..., asset_type=self.ASSET_TYPES[0], ...)
            for asset in assets.get(self.ASSET_TYPES[0], [])
        ]

    def collect_config(self, resource):
        """Call the service API and return ResourceConfig."""
        # raw = api_client.get(resource.id).execute()
        return ResourceConfig(resource_id=resource.id,
                              service_name=self.SERVICE_NAME, raw=raw)

    def collect_metrics(self, resource, collector, time_range):
        """Fetch Cloud Monitoring time series."""
        start, end = time_range
        rm = ResourceMetrics(resource_id=resource.id, service_name=self.SERVICE_NAME)
        ts = collector.get_timeseries("myservice.googleapis.com/metric",
                                      {"resource_label": resource.id}, start, end)
        if ts:
            rm.metrics["my_metric"] = ts
        return rm

    def analyze(self, resource, config, metrics, billing_data):
        """Apply rules and produce Findings."""
        findings = []
        if some_condition(config.raw):
            findings.append(Finding(
                severity=Severity.HIGH, title="Issue Title",
                description="...", resource_id=resource.id,
                resource_name=resource.name, resource_type="My Resource",
                service_name=self.SERVICE_NAME,
            ))
        return findings

    def generate_recommendations(self, findings, config, metrics):
        """Convert Findings to Recommendations."""
        recs = []
        for f in findings:
            recs.append(Recommendation(
                priority=Priority.HIGH, title="Fix This",
                description=f.description, resource_id=config.resource_id,
                resource_name=config.resource_id, resource_type="My Resource",
                service_name=self.SERVICE_NAME, estimated_savings_usd=0.0,
                action_steps=["Step 1", "Step 2"],
                finding_refs=[f.finding_id],
            ))
        return recs
```

### Step 3 — Register the asset type

In `analyzers/registry.py`, import the class and add it to `all_analyzers`:

```python
from analyzers.<subpackage>.<service>_analyzer import MyServiceAnalyzer

all_analyzers: list[type["BaseAnalyzer"]] = [
    ...
    MyServiceAnalyzer,   # ← add here
]
```

### Step 4 — Add the asset type to the discovery watch list

In `discovery/asset_inventory.py`, add the asset type string to `_WATCHED_ASSET_TYPES`:

```python
_WATCHED_ASSET_TYPES: list[str] = [
    ...
    "myservice.googleapis.com/Resource",  # ← add here
]
```

**That is all.** No changes to the engine, reporters, or CLI are needed.

---

## Billing Query Structure

OptiCloud queries the GCP Billing Export BigQuery table with parametrised queries:

```sql
-- Total spend for the analysis window
SELECT SUM(cost) AS total_cost
FROM `project.dataset.gcp_billing_export_v1`
WHERE project.id = @project_id
  AND DATE(usage_start_time) BETWEEN @start_date AND @end_date

-- SKU-level breakdown
SELECT
  service.description AS service_description,
  sku.description AS sku_description,
  SUM(cost) AS total_cost,
  currency
FROM `project.dataset.gcp_billing_export_v1`
WHERE project.id = @project_id
  AND DATE(usage_start_time) BETWEEN @start_date AND @end_date
GROUP BY service_description, sku_description, currency
ORDER BY total_cost DESC
LIMIT 50
```

Anomaly detection compares the current window against the equal-length prior window:

```
Current: start → end
Prior:   (start − duration) → start
```

---

## Architecture Details

### Data Flow

```
Asset (Cloud Asset Inventory)
    ↓ discover()
Resource (id, name, asset_type, region, labels, project_id)
    ↓ collect_config()
ResourceConfig (resource_id, service_name, raw: dict)
    ↓ collect_metrics()
ResourceMetrics (resource_id, metrics: {name → TimeSeries})
    ↓ analyze()
Finding (severity, title, description, resource_id, evidence)
    ↓ generate_recommendations()
Recommendation (priority, title, description, estimated_savings_usd, action_steps)
```

### File Layout

```
opticloud.py               ← CLI entry point
requirements.txt
pyproject.toml
.env.example

config/
├── settings.py            ← AppSettings, BillingConfig, ReportConfig
└── logging_config.py      ← Rich logging setup

core/
├── auth.py                ← build_credentials() (SA key or ADC)
├── exceptions.py          ← OptiCloudError hierarchy
└── project_validator.py   ← CRM + billing check

utils/
├── date_utils.py          ← parse_range(), prior_window(), range_days()
├── gcp_utils.py           ← gcp_retry(), paginate(), extract_location()
└── formatting.py          ← fmt_currency(), fmt_bytes(), fmt_pct()

discovery/
└── asset_inventory.py     ← AssetInventory.discover_all()

collectors/
├── metrics_collector.py   ← MetricsCollector (Cloud Monitoring)
└── billing_collector.py   ← BillingCollector (BigQuery)

analyzers/
├── base.py                ← BaseAnalyzer ABC + all dataclasses
├── registry.py            ← REGISTRY dict + get_active_analyzers()
├── compute/               ← ComputeAnalyzer, DiskAnalyzer, GKEAnalyzer
├── serverless/            ← CloudRunAnalyzer, FunctionsAnalyzer, AppEngineAnalyzer
├── databases/             ← CloudSQLAnalyzer, SpannerAnalyzer, FirestoreAnalyzer,
│                             BigtableAnalyzer, MemorystoreAnalyzer
├── storage/               ← StorageAnalyzer, BigQueryAnalyzer, ArtifactRegistryAnalyzer
├── networking/            ← VPCAnalyzer, FirewallAnalyzer, DNSAnalyzer,
│                             LoadBalancingAnalyzer, NATAnalyzer, VPNAnalyzer, ArmorAnalyzer
├── iam_security/          ← IAMAnalyzer, SecretManagerAnalyzer, KMSAnalyzer
└── devops/                ← CloudBuildAnalyzer, SchedulerAnalyzer,
                              TasksAnalyzer, PubSubAnalyzer

engine/
├── recommendation_engine.py  ← RecommendationEngine.run()
└── cost_optimizer.py         ← CostOptimizer, SavingsOpportunity, CostSummary

security/
└── security_auditor.py    ← SecurityAuditor — 36 cross-service checks

reporting/
├── models.py              ← ReportData, EngineResult, SecurityFinding, …
├── pdf_reporter.py        ← PDFReporter (ReportLab)
├── excel_reporter.py      ← ExcelReporter (openpyxl)
└── sheets_reporter.py     ← SheetsReporter (Google Sheets API)
```

---

## Troubleshooting

### `Permission denied` on Cloud Asset Inventory

Ensure the SA has `roles/cloudasset.viewer`. The API must also be enabled:
```bash
gcloud services enable cloudasset.googleapis.com
```

### No billing data returned

- Verify the BigQuery billing export is configured: GCP Console → Billing → Billing export.
- Check `--billing-dataset` matches the BigQuery dataset name exactly.
- Ensure the SA has `roles/bigquery.dataViewer` on the billing dataset and `roles/bigquery.jobUser` on the project.

### Empty analysis results

If very few resources appear, check that Cloud Asset Inventory has the asset types indexed. Some APIs need to be enabled before assets are visible:
```bash
gcloud services enable cloudasset.googleapis.com monitoring.googleapis.com
```

### Google Sheets auth failure

- The service account must have the `spreadsheets` and `drive` OAuth scopes.
- These are included by default in `core/auth.py`.
- For existing sheets, share the spreadsheet with the SA email as Editor.

### Slow metric collection

Cloud Monitoring queries can be slow for large time ranges. Reduce `--range` to `7d` for faster runs during testing.

### `BillingQueryError` on anomaly detection

Anomaly detection requires at least 2× the `--range` days of billing data to exist in BigQuery (current window + prior window). Use a shorter range if your export is new.

---

## Contributing

1. Fork the repository.
2. Add your analyzer following the [Adding a New Analyzer](#adding-a-new-analyzer) guide.
3. Ensure your analyzer has unit tests in `tests/`.
4. Submit a pull request.

---

## License

MIT License. See `LICENSE` for details.
