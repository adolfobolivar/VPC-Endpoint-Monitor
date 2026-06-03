"""
Shared pytest fixtures for end-to-end verification tests.

Prerequisites (run from the repo root):
    terraform apply   # inside terraform/
    pytest verification/ -v

AWS credentials must be exported:
    export AWS_ACCESS_KEY_ID=...
    export AWS_SECRET_ACCESS_KEY=...
    export AWS_DEFAULT_REGION=us-east-1
"""
import json
import os
import subprocess
import time
from datetime import datetime, timezone
import pytest
import boto3

TF_DIR = os.path.join(os.path.dirname(__file__), "..", "terraform")

LAMBDA_LOG_GROUP = "/aws/lambda/vpce-remediate"
SFN_LOG_GROUP = "/aws/states/vpce-auto-remediation"


def _tf(key: str, *, raw: bool = True) -> str | dict:
    flag = "-raw" if raw else "-json"
    result = subprocess.run(
        ["terraform", "output", flag, key],
        cwd=TF_DIR,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"terraform output failed for key '{key}'. "
            "Make sure 'terraform apply' has been run and credentials are exported.\n"
            f"{result.stderr.strip()}"
        )
    return result.stdout.strip() if raw else json.loads(result.stdout)


@pytest.fixture(scope="session")
def tf():
    """All terraform outputs resolved once per test session."""
    return {
        "vpc_id": _tf("vpc_id"),
        "remediation_sg_id": _tf("remediation_sg_id"),
        "flawed_test_sg_id": _tf("flawed_test_sg_id"),
        "sfn_arn": _tf("step_functions_arn"),
        "subnet_ids": _tf("team_subnet_ids", raw=False),
    }


@pytest.fixture(scope="session")
def region():
    return os.environ.get("AWS_DEFAULT_REGION", "us-east-1")


@pytest.fixture(scope="session")
def ec2(region):
    return boto3.client("ec2", region_name=region)


@pytest.fixture(scope="session")
def sfn(region):
    return boto3.client("stepfunctions", region_name=region)


@pytest.fixture(scope="session")
def logs(region):
    return boto3.client("logs", region_name=region)


def get_sg_ids(ec2_client, endpoint_id: str) -> set[str]:
    """Return the set of Security Group IDs currently attached to an endpoint."""
    resp = ec2_client.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])
    return {g["GroupId"] for g in resp["VpcEndpoints"][0].get("Groups", [])}


def find_sfn_execution(sfn_client, sfn_arn: str, endpoint_id: str,
                       after: datetime, timeout: int = 30) -> dict | None:
    """
    Poll Step Functions until an execution that processed `endpoint_id`
    appears (started after `after`). Returns the full execution description
    of the FIRST matching execution found, or None if not found within `timeout`.
    """
    deadline = time.time() + timeout
    attempt = 0
    while time.time() < deadline:
        attempt += 1
        execs = sfn_client.list_executions(
            stateMachineArn=sfn_arn, maxResults=10
        )["executions"]
        candidates = [e for e in execs if e["startDate"] >= after]
        print(f"  [sfn] poll #{attempt}: {len(candidates)} execution(s) since start", flush=True)
        for e in candidates:
            detail = sfn_client.describe_execution(executionArn=e["executionArn"])
            inp = json.loads(detail.get("input", "{}"))
            if endpoint_id in json.dumps(inp):
                print(f"  [sfn] found execution {detail['name']}  status={detail['status']}", flush=True)
                return detail
        time.sleep(2)
    print(f"  [sfn] timed out after {timeout}s — no matching execution found", flush=True)
    return None


def find_all_sfn_executions(sfn_client, sfn_arn: str, endpoint_id: str,
                             after: datetime, settle_seconds: int = 20) -> list[dict]:
    """
    Wait `settle_seconds` for any in-flight / feedback-loop executions to finish,
    then return ALL execution descriptions that reference `endpoint_id` and
    started after `after`. Used to detect unexpected extra executions or failures.
    """
    print(f"  [sfn] waiting {settle_seconds}s for feedback-loop executions to settle...", flush=True)
    for remaining in range(settle_seconds, 0, -5):
        print(f"  [sfn] settle: {remaining}s remaining...", end="\r", flush=True)
        time.sleep(min(5, remaining))
    print(flush=True)
    execs = sfn_client.list_executions(stateMachineArn=sfn_arn, maxResults=20)["executions"]
    matched = []
    for e in execs:
        if e["startDate"] < after:
            break
        detail = sfn_client.describe_execution(executionArn=e["executionArn"])
        inp = json.loads(detail.get("input", "{}"))
        if endpoint_id in json.dumps(inp):
            matched.append(detail)
    statuses = [m["status"] for m in matched]
    print(f"  [sfn] total executions for endpoint: {len(matched)}  statuses={statuses}", flush=True)
    return matched


def get_lambda_log_events(logs_client, endpoint_id: str,
                          after_ms: int, max_events: int = 100,
                          timeout: int = 30) -> list[str]:
    """
    Return log message lines from the Lambda log group written after
    `after_ms` (epoch milliseconds).  Polls until at least one event
    arrives or `timeout` seconds elapse — CloudWatch log ingestion can
    lag several seconds after a Lambda invocation completes.
    """
    print(f"  [logs] polling CW Logs for Lambda output (up to {timeout}s)...", flush=True)
    deadline = time.time() + timeout
    attempt = 0
    while True:
        attempt += 1
        try:
            response = logs_client.filter_log_events(
                logGroupName=LAMBDA_LOG_GROUP,
                startTime=after_ms,
                limit=max_events,
            )
            lines = [e["message"].rstrip() for e in response["events"]]
            print(f"  [logs] attempt #{attempt}: {len(lines)} line(s) found", flush=True)
            if lines or time.time() >= deadline:
                return lines
        except Exception as exc:
            print(f"  [logs] attempt #{attempt}: error — {exc}", flush=True)
            if time.time() >= deadline:
                return []
        time.sleep(3)
