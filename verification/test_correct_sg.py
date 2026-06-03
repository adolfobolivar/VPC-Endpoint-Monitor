"""
Scenario A — VPCE created with the correct (remediation) Security Group already attached.

Expected outcome:
  - EventBridge fires → Step Functions starts → Lambda runs → returns action="skipped"
  - The endpoint SGs are NOT modified; remediation SG remains the only SG present.

Pass criteria:
  1. Remediation SG is still attached after the pipeline has had time to run.
  2. No unexpected SGs were added.
  3. A Step Functions execution ran and completed with status SUCCEEDED.
  4. Lambda logs show action=skipped for this endpoint.
"""
import json
import time
from datetime import datetime, timezone
import pytest
from conftest import get_sg_ids, find_sfn_execution, find_all_sfn_executions, get_lambda_log_events

# Use secretsmanager to avoid clashing with the simulate_attack.sh SSM endpoint.
SERVICE = "com.amazonaws.{region}.secretsmanager"

# Time (seconds) to wait for the pipeline to complete before asserting.
# EventBridge → SFN → Lambda round-trip is typically < 10s; 40s provides headroom.
PIPELINE_TIMEOUT = 40


@pytest.fixture
def correct_sg_endpoint(ec2, tf, region):
    """
    Creates an Interface VPC Endpoint already carrying the remediation SG.
    Yields the endpoint ID and the creation timestamp.
    Deletes the endpoint after the test regardless of outcome.
    """
    subnet_id = next(iter(tf["subnet_ids"].values()))
    started_at = datetime.now(timezone.utc)
    resp = ec2.create_vpc_endpoint(
        VpcId=tf["vpc_id"],
        ServiceName=SERVICE.format(region=region),
        VpcEndpointType="Interface",
        SubnetIds=[subnet_id],
        SecurityGroupIds=[tf["remediation_sg_id"]],
        PrivateDnsEnabled=False,
    )
    endpoint_id = resp["VpcEndpoint"]["VpcEndpointId"]
    print(f"\n  [setup] Created endpoint {endpoint_id} with remediation SG "
          f"{tf['remediation_sg_id']}")
    yield endpoint_id, started_at
    ec2.delete_vpc_endpoints(VpcEndpointIds=[endpoint_id])
    print(f"\n  [teardown] Deleted endpoint {endpoint_id}")


def test_compliant_endpoint_is_not_modified(ec2, sfn, logs, tf, correct_sg_endpoint):
    """
    After the pipeline has had time to run the endpoint SGs must be unchanged:
      - Remediation SG is still present (was not removed).
      - No extra SGs were added.
      - Step Functions execution completed with SUCCEEDED status.
      - Lambda logged action=skipped.
    """
    endpoint_id, started_at = correct_sg_endpoint
    started_ms = int(started_at.timestamp() * 1000)

    print(f"\n  Waiting {PIPELINE_TIMEOUT}s for pipeline to run (expecting 'skipped')...")
    time.sleep(PIPELINE_TIMEOUT)

    # --- Assert 1: SGs unchanged ---
    sgs = get_sg_ids(ec2, endpoint_id)
    remediation_sg = tf["remediation_sg_id"]

    assert remediation_sg in sgs, (
        f"FAIL: Remediation SG {remediation_sg} was unexpectedly removed. "
        f"Remaining SGs: {sgs}"
    )
    unexpected = sgs - {remediation_sg}
    assert not unexpected, (
        f"FAIL: Unexpected SGs were added to a compliant endpoint: {unexpected}"
    )
    print(f"  PASS: Endpoint SGs unchanged after pipeline run. SGs: {sgs}")

    # --- Assert 2: Step Functions execution ran and succeeded ---
    execution = find_sfn_execution(sfn, tf["sfn_arn"], endpoint_id, started_at)
    assert execution is not None, (
        f"FAIL: No Step Functions execution found for {endpoint_id} after {started_at}. "
        "Check EventBridge rule and CloudTrail trail."
    )
    assert execution["status"] == "SUCCEEDED", (
        f"FAIL: SFN execution status={execution['status']}. "
        f"Cause: {execution.get('cause', 'n/a')}"
    )
    output = json.loads(execution.get("output", "{}"))
    sfn_action = output.get("lambdaResult", {}).get("action", "unknown")
    assert sfn_action == "skipped", (
        f"FAIL: Expected Lambda action=skipped, got {sfn_action}. Output: {output}"
    )
    print(f"  PASS: SFN execution {execution['name']} SUCCEEDED with action=skipped.")

    # --- Assert 3: Lambda logs confirm skipped ---
    log_lines = get_lambda_log_events(logs, endpoint_id, started_ms)
    # Lambda logs "Endpoint already compliant" (never the word "skipped").
    assert any("already compliant" in line for line in log_lines), (
        f"FAIL: Lambda logs do not confirm skipped action for {endpoint_id}. "
        f"Lines found: {log_lines}"
    )
    print(f"  PASS: Lambda logs confirm skipped. Relevant lines: {len(log_lines)}")

    # --- Assert 4: no failed executions and no feedback loop ---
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
