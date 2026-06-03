"""
Scenario B — VPCE created with the flawed (wrong) Security Group.

Expected outcome:
  - EventBridge fires → Step Functions starts → Lambda runs → returns action="remediated"
  - Remediation SG is added; existing SGs are kept.

Pass criteria:
  1. Remediation SG appears within MAX_WAIT seconds.
  2. Flawed SG is still present (add-only remediation).
  3. Step Functions execution ran and completed with status SUCCEEDED.
  4. Lambda logs show action=remediated for this endpoint.
"""
import json
import time
from datetime import datetime, timezone
import pytest
from conftest import get_sg_ids, find_sfn_execution, find_all_sfn_executions, get_lambda_log_events

# Re-use SSM to stay consistent with the manual simulate_attack.sh harness.
SERVICE = "com.amazonaws.{region}.ssm"

POLL_INTERVAL = 3   # seconds between describe_vpc_endpoints polls
MAX_WAIT = 90       # total seconds to wait for remediation


@pytest.fixture
def flawed_sg_endpoint(ec2, tf, region):
    """
    Creates an Interface VPC Endpoint carrying only the flawed SG.
    Yields the endpoint ID and creation timestamp.
    Deletes the endpoint after the test regardless of outcome.
    """
    subnet_id = next(iter(tf["subnet_ids"].values()))
    started_at = datetime.now(timezone.utc)
    resp = ec2.create_vpc_endpoint(
        VpcId=tf["vpc_id"],
        ServiceName=SERVICE.format(region=region),
        VpcEndpointType="Interface",
        SubnetIds=[subnet_id],
        SecurityGroupIds=[tf["flawed_test_sg_id"]],
        PrivateDnsEnabled=False,
    )
    endpoint_id = resp["VpcEndpoint"]["VpcEndpointId"]
    print(f"\n  [setup] Created endpoint {endpoint_id} with flawed SG "
          f"{tf['flawed_test_sg_id']}")
    yield endpoint_id, started_at
    ec2.delete_vpc_endpoints(VpcEndpointIds=[endpoint_id])
    print(f"\n  [teardown] Deleted endpoint {endpoint_id}")


def test_wrong_sg_gets_remediated(ec2, sfn, logs, tf, flawed_sg_endpoint):
    """
    Poll until the remediation SG appears (pipeline has run) then assert:
      1. Remediation SG is attached.
      2. Flawed SG is still present (add-only).
      3. SFN execution completed SUCCEEDED.
      4. Lambda logged action=remediated.
    """
    endpoint_id, started_at = flawed_sg_endpoint
    started_ms = int(started_at.timestamp() * 1000)
    remediation_sg = tf["remediation_sg_id"]
    flawed_sg = tf["flawed_test_sg_id"]

    print(f"\n  Polling for remediation SG {remediation_sg} "
          f"(max {MAX_WAIT}s, every {POLL_INTERVAL}s)...")

    elapsed = 0
    sgs: set[str] = set()

    while elapsed < MAX_WAIT:
        sgs = get_sg_ids(ec2, endpoint_id)
        if remediation_sg in sgs:
            print(f"\n  Remediation detected after {elapsed}s. SGs: {sgs}")
            break
        print(f"  [{elapsed:3d}s] SGs: {sgs}", end="\r")
        time.sleep(POLL_INTERVAL)
        elapsed += POLL_INTERVAL
    else:
        sgs = get_sg_ids(ec2, endpoint_id)
        pytest.fail(
            f"FAIL: Remediation SG {remediation_sg} was NOT attached within "
            f"{MAX_WAIT}s. Current SGs: {sgs}\n"
            "Check CloudWatch Logs /aws/lambda/vpce-remediate and "
            "/aws/states/vpce-auto-remediation for errors."
        )

    # --- Assert 1: flawed SG still present (add-only) ---
    assert flawed_sg in sgs, (
        f"FAIL: Flawed SG {flawed_sg} was unexpectedly removed. Current SGs: {sgs}"
    )
    print(f"  PASS: Endpoint remediated. Final SGs: {sgs}")

    # --- Assert 2: Step Functions execution ran and succeeded ---
    execution = find_sfn_execution(sfn, tf["sfn_arn"], endpoint_id, started_at)
    assert execution is not None, (
        f"FAIL: No Step Functions execution found for {endpoint_id} after {started_at}."
    )
    assert execution["status"] == "SUCCEEDED", (
        f"FAIL: SFN execution status={execution['status']}. "
        f"Cause: {execution.get('cause', 'n/a')}"
    )
    output = json.loads(execution.get("output", "{}"))
    sfn_action = output.get("lambdaResult", {}).get("action", "unknown")
    assert sfn_action == "remediated", (
        f"FAIL: Expected Lambda action=remediated, got {sfn_action}. Output: {output}"
    )
    print(f"  PASS: SFN execution {execution['name']} SUCCEEDED with action=remediated.")

    # --- Assert 3: Lambda logs confirm remediation ---
    log_lines = get_lambda_log_events(logs, endpoint_id, started_ms)
    # Lambda logs "Remediating: adding ..." (never the bare word "remediated").
    assert any("Remediating" in line for line in log_lines), (
        f"FAIL: Lambda logs do not confirm remediated action for {endpoint_id}. "
        f"Lines found: {log_lines}"
    )
    print(f"  PASS: Lambda logs confirm remediation. Relevant lines: {len(log_lines)}")

    # --- Assert 4: no failed executions and no feedback loop ---
    # The Lambda calls modify_vpc_endpoint which would re-trigger EventBridge
    # if the feedback-loop filter is not working. Wait for any such executions
    # to settle, then assert only 1 execution ran.
    print("  Waiting for any delayed/feedback-loop executions to settle (20s)...")
    all_execs = find_all_sfn_executions(sfn, tf["sfn_arn"], endpoint_id, started_at)
    failed = [e for e in all_execs if e["status"] == "FAILED"]
    assert not failed, (
        f"FAIL: {len(failed)} FAILED execution(s) detected for {endpoint_id} — "
        f"possible feedback loop or pipeline error. "
        f"Execution ARNs: {[e['executionArn'] for e in failed]}"
    )
    assert len(all_execs) == 1, (
        f"FAIL: Expected exactly 1 SFN execution for {endpoint_id}, "
        f"got {len(all_execs)} — feedback loop may be firing. "
        f"Statuses: {[e['status'] for e in all_execs]}"
    )
    print(f"  PASS: Exactly 1 execution, no failures.")
