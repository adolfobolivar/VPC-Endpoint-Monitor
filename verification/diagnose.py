"""
Diagnostic script — shows pipeline health, recent actions, and MTTR.

Usage:
    python verification/diagnose.py            # execution summary + MTTR
    python verification/diagnose.py --full     # also checks CloudTrail / EventBridge
"""
import boto3
import json
import os
import sys
from datetime import datetime, timezone, timedelta

REGION  = os.environ.get("AWS_DEFAULT_REGION", "us-east-1")
SFN_ARN = "arn:aws:states:us-east-1:302294933419:stateMachine:vpce-auto-remediation"

OK    = "\033[32mOK\033[0m"
FAIL  = "\033[31mFAIL\033[0m"
WARN  = "\033[33mWARN\033[0m"
BOLD  = "\033[1m"
RESET = "\033[0m"


def show_executions(hours: int = 1, max_rows: int = 15):
    sfn = boto3.client("stepfunctions", region_name=REGION)
    try:
        execs = sfn.list_executions(stateMachineArn=SFN_ARN, maxResults=50)["executions"]
    except Exception as e:
        print(f"  {FAIL}: Could not list executions: {e}")
        return

    since  = datetime.now(timezone.utc) - timedelta(hours=hours)
    recent = [e for e in execs if e["startDate"] >= since]

    if not recent:
        print(f"  {WARN}: No executions in the last {hours}h.")
        return

    succeeded = sum(1 for e in recent if e["status"] == "SUCCEEDED")
    failed    = sum(1 for e in recent if e["status"] == "FAILED")
    running   = sum(1 for e in recent if e["status"] == "RUNNING")
    print(f"  Last {hours}h  |  total={len(recent)}  "
          f"\033[32msucceeded={succeeded}\033[0m  "
          f"\033[31mfailed={failed}\033[0m  running={running}\n")

    mttr_values = []
    print(f"  {'TIME':8}  {'STATUS':11}  {'MTTR':7}  {'ACTION':11}  ENDPOINT")
    print(f"  {'-'*8}  {'-'*11}  {'-'*7}  {'-'*11}  {'-'*26}")

    for e in recent[:max_rows]:
        detail = sfn.describe_execution(executionArn=e["executionArn"])
        start  = detail["startDate"]
        stop   = detail.get("stopDate")
        mttr_s = round((stop - start).total_seconds(), 1) if stop else None

        out    = json.loads(detail.get("output", "{}"))
        action = out.get("lambdaResult", {}).get("action", "—")
        ep_id  = out.get("vpcEndpointId", "—")

        if mttr_s is not None and detail["status"] == "SUCCEEDED":
            mttr_values.append(mttr_s)

        if detail["status"] == "SUCCEEDED":
            status_str = f"\033[32mSUCCEEDED\033[0m "
        elif detail["status"] == "FAILED":
            status_str = f"\033[31mFAILED\033[0m     "
        else:
            status_str = f"\033[33m{detail['status']}\033[0m"

        mttr_str = f"{mttr_s}s" if mttr_s is not None else "running"
        print(f"  {start.strftime('%H:%M:%S')}  {status_str}  {mttr_str:7}  {action:11}  {ep_id}")

        if detail["status"] == "FAILED":
            cause = detail.get("cause", "")[:120]
            print(f"           \033[31m{cause}\033[0m")

    if mttr_values:
        avg   = round(sum(mttr_values) / len(mttr_values), 1)
        best  = min(mttr_values)
        worst = max(mttr_values)
        print(f"\n  {BOLD}MTTR (succeeded){RESET}  "
              f"avg={avg}s   min={best}s   max={worst}s   n={len(mttr_values)}")


def check_infrastructure():
    issues = []

    ct = boto3.client("cloudtrail", region_name=REGION)
    trails = ct.describe_trails(includeShadowTrails=False)["trailList"]
    if not trails:
        issues.append("CloudTrail: no trail found")
    else:
        logging = ct.get_trail_status(Name=trails[0]["TrailARN"]).get("IsLogging", False)
        status  = OK if logging else FAIL
        print(f"  CloudTrail  {status}  ({trails[0]['Name']})")
        if not logging:
            issues.append("CloudTrail trail exists but is not logging")

    eb = boto3.client("events", region_name=REGION)
    try:
        state = eb.describe_rule(Name="vpce-endpoint-mutations")["State"]
        print(f"  EventBridge {OK if state == 'ENABLED' else FAIL}  rule={state}")
        if state != "ENABLED":
            issues.append(f"EventBridge rule is {state}")
    except Exception as e:
        issues.append(f"EventBridge rule not found: {e}")
        print(f"  EventBridge {FAIL}")

    return issues


if __name__ == "__main__":
    full = "--full" in sys.argv
    print(f"\n{BOLD}vpce-monitor  |  region={REGION}{RESET}")

    if full:
        print(f"\n--- Infrastructure ---")
        issues = check_infrastructure()
        if issues:
            for i in issues:
                print(f"  {FAIL}: {i}")
            print("\n  Run 'terraform apply' to fix infrastructure issues.")
            sys.exit(1)

    print(f"\n--- Executions (last 1h) ---")
    show_executions(hours=1)
    print()
