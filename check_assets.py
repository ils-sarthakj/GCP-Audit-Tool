"""Check actual CAI asset counts for App Engine, KMS, VPC, Service Accounts."""
from core.auth import build_credentials
from googleapiclient.discovery import build
from discovery.asset_inventory import AssetInventory

creds = build_credentials("D:/opti-sa-key.json")
assets = AssetInventory(credentials=creds, project_id="sureel-test").discover_all()

from analyzers.networking.vpc_analyzer import VPCAnalyzer
vpc_res = VPCAnalyzer(credentials=creds, project_id="sureel-test").discover(assets)
print(f"\nVPC resources: {len(vpc_res)}")
for x in vpc_res:
    print(f"  {x.asset_type.split('/')[-1]}: {x.name}  region={x.region}")

from analyzers.iam_security.kms_analyzer import KMSAnalyzer
kms_res = KMSAnalyzer(credentials=creds, project_id="sureel-test").discover(assets)
print(f"\nKMS resources: {len(kms_res)}")
for x in kms_res:
    print(f"  {x.asset_type.split('/')[-1]}: {x.name}")

from analyzers.iam_security.iam_analyzer import IAMAnalyzer
iam_res = IAMAnalyzer(credentials=creds, project_id="sureel-test").discover(assets)
print(f"\nIAM resources: {len(iam_res)}")
for x in iam_res:
    print(f"  {x.name}")

from analyzers.serverless.appengine_analyzer import AppEngineAnalyzer
ae_res = AppEngineAnalyzer(credentials=creds, project_id="sureel-test").discover(assets)
print(f"\nApp Engine resources: {len(ae_res)}")
for x in ae_res:
    print(f"  {x.asset_type.split('/')[-1]}: {x.name}")

# Service accounts via CAI
sa_cai = assets.get("iam.googleapis.com/ServiceAccount", [])
print(f"\nService Accounts (CAI): {len(sa_cai)}")
for a in sa_cai:
    print(f"  {a.name.split('/')[-1]}")

from analyzers.networking.vpc_analyzer import VPCAnalyzer
vpc_res = VPCAnalyzer(credentials=creds, project_id="sureel-test").discover(assets)
print(f"\nVPC resources: {len(vpc_res)}")
for x in vpc_res:
    print(f"  {x.asset_type.split('/')[-1]}: {x.name}  region={x.region}")

from analyzers.iam_security.kms_analyzer import KMSAnalyzer
kms_res = KMSAnalyzer(credentials=creds, project_id="sureel-test").discover(assets)
print(f"\nKMS resources: {len(kms_res)}")
for x in kms_res:
    print(f"  {x.asset_type.split('/')[-1]}: {x.name}")

from analyzers.iam_security.iam_analyzer import IAMAnalyzer
iam_res = IAMAnalyzer(credentials=creds, project_id="sureel-test").discover(assets)
print(f"\nIAM resources: {len(iam_res)}")
for x in iam_res:
    print(f"  {x.name}")

from analyzers.serverless.appengine_analyzer import AppEngineAnalyzer
ae_res = AppEngineAnalyzer(credentials=creds, project_id="sureel-test").discover(assets)
print(f"\nApp Engine resources: {len(ae_res)}")
for x in ae_res:
    print(f"  {x.asset_type.split('/')[-1]}: {x.name}")

# App Engine
print("\n=== App Engine ===")
for t in sorted(k for k in assets if "appengine" in k):
    print(f"  {t}: {len(assets[t])}")
    for a in assets[t]:
        print(f"    {a.name}")

# KMS
print("\n=== Cloud KMS ===")
for t in sorted(k for k in assets if "kms" in k):
    print(f"  {t}: {len(assets[t])}")
    for a in assets[t]:
        short = a.name.split("/")[-1]
        print(f"    {short}")

# Compute Networks and Subnetworks
print("\n=== Compute Networks ===")
for t in sorted(k for k in assets if "compute" in k and ("Network" in k or "Subnetwork" in k)):
    print(f"  {t}: {len(assets[t])}")
    for a in assets[t]:
        print(f"    {a.name}")

# Service Accounts
print("\n=== Service Accounts ===")
for t in sorted(k for k in assets if "ServiceAccount" in t):
    print(f"  {t}: {len(assets[t])}")
    for a in assets[t]:
        parts = a.name.split("/")
        print(f"    {parts[-1]}")
