"""Create the e2e bucket and its operator-managed M8 staging lifecycle rule."""

import time
import urllib.request

import boto3
from botocore.exceptions import ClientError

# The pinned MinIO mirror has no curl. Readiness is established here before
# the backend is allowed to start.
deadline = time.monotonic() + 60
while True:
    try:
        with urllib.request.urlopen("http://minio:9000/minio/health/live", timeout=2) as response:
            if response.status == 200:
                break
    except Exception:
        pass
    if time.monotonic() >= deadline:
        raise RuntimeError("MinIO did not become healthy within 60 seconds")
    time.sleep(0.25)

BUCKET = "e2e-test-bucket"
RULE_ID = "m8-staging-cleanup"

s3 = boto3.client(
    "s3",
    endpoint_url="http://minio:9000",
    aws_access_key_id="minioadmin",
    aws_secret_access_key="minioadmin",
    region_name="us-east-1",
)

try:
    s3.head_bucket(Bucket=BUCKET)
except ClientError as exc:
    if exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode") != 404:
        raise
    s3.create_bucket(Bucket=BUCKET)

try:
    response = s3.get_bucket_lifecycle_configuration(Bucket=BUCKET)
    rules = response.get("Rules", [])
except ClientError as exc:
    if exc.response.get("Error", {}).get("Code") != "NoSuchLifecycleConfiguration":
        raise
    rules = []

rules = [rule for rule in rules if rule.get("ID") != RULE_ID]
rules.append(
    {
        "ID": RULE_ID,
        "Status": "Enabled",
        "Filter": {"Prefix": "staging/"},
        "Expiration": {"Days": 1},
    }
)
s3.put_bucket_lifecycle_configuration(
    Bucket=BUCKET,
    LifecycleConfiguration={"Rules": rules},
)
print(f"Configured {BUCKET} with {RULE_ID} for staging/")
