# VPC Endpoint Monitor

Automated security remediation pipeline for AWS Interface VPC Endpoints. When a team member creates or modifies a VPC Endpoint with a non-compliant security group configuration, this pipeline detects the event and adds the pre-approved remediation SG within seconds — without removing existing SGs.

## Table of Contents

- [Architecture](#architecture)
- [How It Works](#how-it-works)
- [Step Functions State Machine](#step-functions-state-machine)
- [Remediation Lambda](#remediation-lambda)
- [Infrastructure](#infrastructure)
- [Repository Layout](#repository-layout)
- [Prerequisites](#prerequisites)
- [Deployment](#deployment)
- [Tests](#tests)
  - [Unit Tests](#unit-tests)
  - [End-to-End Verification](#end-to-end-verification)
- [Observability](#observability)
- [Configuration Reference](#configuration-reference)

---

## Architecture

```
CloudTrail (WriteOnly management events)
        │
        ▼
EventBridge Rule  ──── filters out Lambda-originated calls (feedback-loop guard)
        │
        ▼
Step Functions State Machine  (STANDARD, X-Ray tracing, ALL-level CW logging)
        │
        ├── ExtractFromCreate / CheckModifyStructure / ExtractFromModifyNested / ExtractFromModifyFlat
        │         (Pass states — normalise CloudTrail payload shape)
        │
        ├── InvokeRemediationLambda  (Task — with retry + catch)
        │
        ├── EvaluateResult  (Choice — branch on action returned by Lambda)
        │
        ├── RemediationSucceeded / RemediationSkipped  (Succeed)
        │
        └── NotifyOnFailure  (SNS publish) → RemediationFailed (Fail)

Lambda:  Python 3.12  |  add-only SG remediation  |  private DNS enforcement
SNS:     alert topic  |  optional email subscription for pipeline failures
```

---

## How It Works

1. **Detection** — CloudTrail captures every `CreateVpcEndpoint` and `ModifyVpcEndpoint` API call and forwards matching events to an EventBridge rule.
2. **Feedback-loop guard** — The EventBridge rule uses an `anything-but prefix` filter on the caller's ARN to silently drop events that originated from the remediation Lambda itself, preventing an infinite loop.
3. **Normalisation** — Step Functions Pass states extract the endpoint ID regardless of which CloudTrail payload shape was used by the caller's SDK:
   - `CreateVpcEndpoint` → endpoint ID is in `responseElements`
   - `ModifyVpcEndpoint` (SDK v2 / boto3) → flat `requestParameters.vpcEndpointId`
   - `ModifyVpcEndpoint` (SDK v1 / Java query) → nested `requestParameters.ModifyVpcEndpointRequest.VpcEndpointId`
4. **Remediation** — Lambda receives the pre-extracted endpoint ID plus the full CloudTrail `detail` object. It describes the endpoint's current state, decides whether action is needed, and issues at most one `modify_vpc_endpoint` call covering both SG and DNS fixes.
5. **Outcome routing** — Step Functions branches on the Lambda's `action` field (`remediated` vs `skipped`), producing distinct success states for clean audit trails.
6. **Alerting** — Any unhandled Lambda exception is caught by Step Functions and published to an SNS topic with the endpoint ID, error code, and cause.

---

## Step Functions State Machine

State machine name: `vpce-auto-remediation`

| State | Type | Purpose |
|---|---|---|
| `DetermineEndpointId` | Choice | Routes on `detail.eventName` — Create vs Modify vs unknown |
| `ExtractFromCreate` | Pass | Extracts endpoint ID from `responseElements.CreateVpcEndpointResponse.vpcEndpoint.vpcEndpointId`; forwards full `detail` |
| `CheckModifyStructure` | Choice | Detects which Modify payload shape arrived (nested `ModifyVpcEndpointRequest` vs flat) |
| `ExtractFromModifyNested` | Pass | Extracts `ModifyVpcEndpointRequest.VpcEndpointId`; forwards full `detail` |
| `ExtractFromModifyFlat` | Pass | Extracts flat `requestParameters.vpcEndpointId`; forwards full `detail` |
| `InvokeRemediationLambda` | Task | Calls Lambda with `{vpcEndpointId, eventName, detail}`; retries on transient Lambda errors (3 attempts, exponential back-off + jitter); routes errors to `NotifyOnFailure` |
| `EvaluateResult` | Choice | Branches on `lambdaResult.action` |
| `RemediationSucceeded` | Succeed | Terminal — pipeline ran and changed something |
| `RemediationSkipped` | Succeed | Terminal — endpoint was already compliant |
| `NotifyOnFailure` | Task | Publishes to SNS with endpoint ID + error details |
| `UnknownEventNotify` | Task | Catches unexpected event names; publishes warning to SNS |
| `RemediationFailed` | Fail | Terminal failure state |

**Logging**: ALL level (`include_execution_data = true`) → `/aws/states/vpce-auto-remediation`. Every state transition, input, and output is recorded. Switch to `ERROR` in production to reduce cost.

**Tracing**: X-Ray enabled — traces link EventBridge trigger → SFN execution → Lambda invocation into a single service map.

---

## Remediation Lambda

Runtime: Python 3.12 | Timeout: 30 s | Memory: 128 MB | Tracing: Active (X-Ray)

### Security Group Remediation

Add-only policy: the pre-approved remediation SG (`REMEDIATION_SG_ID`) is attached to any non-compliant endpoint. No existing SGs are ever removed. This ensures teams can debug connectivity issues while the endpoint is still protected.

### Private DNS Enforcement

When `ENFORCE_PRIVATE_DNS_DISABLED=true` (default), the Lambda checks whether the CloudTrail event that triggered the pipeline **explicitly set** `privateDnsEnabled=True` in its request parameters. If so, it resets the flag to `False` in the same `modify_vpc_endpoint` call.

Precision matters here: checking the **event's requestParameters** rather than the endpoint's current described state ensures that an SG-only modification never inadvertently disables DNS that was already enabled by a separate legitimate operation.

CloudTrail encodes boolean fields differently depending on the caller's SDK version. The Lambda handles all known shapes:

| Shape | Example |
|---|---|
| Flat raw bool | `requestParameters.privateDnsEnabled = true` |
| Flat CloudTrail-wrapped | `requestParameters.privateDnsEnabled = {"value": true}` |
| Nested PascalCase | `requestParameters.ModifyVpcEndpointRequest.PrivateDnsEnabled = {"value": true}` |
| Nested camelCase | `requestParameters.CreateVpcEndpointRequest.privateDnsEnabled = true` |

### Lambda Return Value

```json
{
  "vpcEndpointId": "vpce-0abc123",
  "action": "remediated",
  "addedSgs": ["sg-remediation"],
  "removedSgs": [],
  "previousSgs": ["sg-flawed"],
  "dnsRemediated": false
}
```

`action` is either `"remediated"` or `"skipped"`. Step Functions reads this field to route to the correct terminal state.

---

## Infrastructure

All resources are created by Terraform (>= 1.13.0, AWS provider ~> 5.0). No resources are created manually.

| File | Resources |
|---|---|
| `vpc.tf` | VPC, 3 team subnets (one per AZ), Internet Gateway |
| `security_groups.tf` | `remediation` SG (RFC 1918 → 443 ingress); `flawed_test` SG (Team A subnet only — used by the verification harness) |
| `endpoints.tf` | STS and KMS Interface VPC Endpoints (pre-configured with the remediation SG) |
| `iam.tf` | Lambda execution role; Step Functions execution role; EventBridge invocation role |
| `lambda.tf` | `archive_file` data source; CloudWatch log group; Lambda function with env vars |
| `step_functions.tf` | `vpce-auto-remediation` state machine with all states, logging, and X-Ray config |
| `eventbridge.tf` | EventBridge rule (CloudTrail source, anything-but filter); SFN target |
| `cloudtrail.tf` | CloudTrail trail (WriteOnly management events); S3 sink; CW Logs delivery role |
| `sns.tf` | `vpce-monitor-alerts` topic; optional email subscription |
| `outputs.tf` | All IDs/ARNs exported for use by the verification suite |

---

## Repository Layout

```
vpce-monitor/
├── lambdas/
│   └── remediate_vpce/
│       ├── __init__.py
│       └── handler.py          # Remediation Lambda
├── terraform/
│   ├── providers.tf
│   ├── variables.tf
│   ├── vpc.tf
│   ├── security_groups.tf
│   ├── endpoints.tf
│   ├── iam.tf
│   ├── lambda.tf
│   ├── step_functions.tf
│   ├── eventbridge.tf
│   ├── cloudtrail.tf
│   ├── sns.tf
│   ├── outputs.tf
│   └── terraform.tfvars.example
├── tests/
│   └── unit/
│       └── test_handler.py     # 20 unit tests — no AWS calls required
├── verification/
│   ├── conftest.py             # Session-scoped boto3 fixtures, polling helpers
│   ├── test_correct_sg.py      # Scenario A — compliant endpoint
│   └── test_wrong_sg.py        # Scenario B — non-compliant endpoint
└── verification/diagnose.py    # CLI MTTR dashboard
```

---

## Prerequisites

- **Terraform** >= 1.13.0
- **Python** >= 3.12 with `boto3` and `pytest` installed
- **AWS credentials** with permissions to create VPC, EC2, Lambda, Step Functions, EventBridge, CloudTrail, IAM, SNS, S3, and CloudWatch resources

```bash
export AWS_ACCESS_KEY_ID="..."
export AWS_SECRET_ACCESS_KEY="..."
export AWS_DEFAULT_REGION="us-east-1"
```

---

## Deployment

```bash
# 1. Clone
git clone https://github.com/adolfobolivar/VPC-Endpoint-Monitor.git
cd VPC-Endpoint-Monitor

# 2. Configure (optional overrides)
cp terraform/terraform.tfvars.example terraform/terraform.tfvars
# edit terraform.tfvars — set alert_email if you want SNS email notifications

# 3. Deploy (≈ 2–3 minutes, creates ~28 resources)
terraform -chdir=terraform init
terraform -chdir=terraform apply

# 4. Re-deploy after Lambda or state machine changes
terraform -chdir=terraform apply -auto-approve
```

To destroy all resources:
```bash
terraform -chdir=terraform destroy
```

---

## Tests

### Unit Tests

Located in `tests/unit/test_handler.py`. Run with no AWS credentials required — all boto3 calls are mocked.

```bash
python -m pytest tests/unit/test_handler.py -v
```

**20 tests across 4 classes:**

| Class | Tests | What is covered |
|---|---|---|
| `TestDnsDetection` | 6 | `_dns_was_enabled_in_event` helper: flat raw bool, CloudTrail-wrapped bool, nested PascalCase, nested camelCase, absent field, value=False |
| `TestExtractEndpointId` | 3 | `_extract_endpoint_id`: Create event, Modify event, unknown event raises `ValueError` |
| `TestComplianceLogic` | 2 | `_is_compliant`: remediation SG present → True; absent → False |
| `TestHandler` | 9 | Full handler: SG remediation, already-compliant skip, full EB envelope (Create + Modify), `ClientError` bubbles as `RuntimeError`, DNS-only remediation (SFN event path), DNS + SG combined, DNS enforcement disabled, **DNS not touched when not in event** |

The last test (`test_dns_not_remediated_when_not_in_event`) is the key precision regression: an endpoint whose DNS is already enabled but whose triggering event did not set `privateDnsEnabled` (e.g., an SG-only modification) must NOT have its DNS changed.

### End-to-End Verification

Located in `verification/`. Requires a live AWS deployment and exported credentials.

```bash
pytest verification/ -v -s
```

Both tests run against real AWS resources provisioned by the verification fixtures. Total runtime is approximately 105 seconds (dominated by EventBridge propagation latency and settle timers).

#### Scenario A — `test_correct_sg.py`

Creates a Secretsmanager Interface VPC Endpoint with the remediation SG already attached. Waits 40 seconds for the pipeline to run, then asserts:

1. **SGs unchanged** — remediation SG is still the only SG; nothing was added or removed.
2. **Step Functions SUCCEEDED** with `action=skipped`.
3. **Lambda logs** contain `already compliant`.
4. **Exactly 1 execution** — no feedback loop triggered a second execution.

#### Scenario B — `test_wrong_sg.py`

Creates an SSM Interface VPC Endpoint with only the intentionally flawed SG attached. Polls every 3 seconds (up to 90 seconds) for the remediation SG to appear, then asserts:

1. **Remediation SG added** — pipeline detected and fixed the non-compliant endpoint.
2. **Flawed SG still present** — add-only policy; original SG not removed.
3. **Step Functions SUCCEEDED** with `action=remediated`.
4. **Lambda logs** contain `Remediating`.
5. **Exactly 1 execution** — EventBridge feedback-loop guard is working.

Both tests clean up the endpoint in their `teardown` phase regardless of test outcome.

### Diagnose / MTTR Dashboard

```bash
# Summary table with per-execution MTTR and aggregates
python verification/diagnose.py

# Full check including CloudTrail and EventBridge rule health (exits 1 on issues)
python verification/diagnose.py --full
```

Sample output:

```
TIME                STATUS     MTTR    ACTION      ENDPOINT
2026-06-02 12:34:01 SUCCEEDED  1.2s    remediated  vpce-0d7bfc5e9ce4afe54
2026-06-02 12:31:18 SUCCEEDED  1.4s    skipped     vpce-05129b19557dafcd4

Executions: 2  |  Avg MTTR: 1.3s  |  Min: 1.2s  |  Max: 1.4s
```

---

## Observability

| Signal | Location | Notes |
|---|---|---|
| Lambda logs | `/aws/lambda/vpce-remediate` | Structured JSON at configurable `LOG_LEVEL`; 30-day retention |
| SFN execution history | `/aws/states/vpce-auto-remediation` | ALL level — every state transition with full input/output |
| X-Ray traces | AWS X-Ray service map | Links EventBridge → SFN → Lambda into one trace |
| SNS alerts | `vpce-monitor-alerts` | Fires on any unhandled Lambda exception or unknown event type |

---

## Configuration Reference

| Variable | Default | Description |
|---|---|---|
| `aws_region` | `us-east-1` | AWS region for all resources |
| `vpc_cidr` | `10.0.0.0/16` | VPC CIDR block |
| `team_subnets` | `team_a/b/c` across 3 AZs | Map of team name → subnet CIDR + AZ |
| `alert_email` | `""` | Email for SNS failure notifications; leave empty to skip |
| `lambda_log_retention_days` | `30` | CloudWatch log retention for Lambda |
| `lambda_log_level` | `DEBUG` | Lambda Python log level (`DEBUG`/`INFO`/`WARNING`/`ERROR`) |

Lambda environment variables (set by Terraform, not manually):

| Variable | Description |
|---|---|
| `REMEDIATION_SG_ID` | ID of the pre-approved remediation Security Group |
| `ENFORCE_PRIVATE_DNS_DISABLED` | `"true"` to reset `privateDnsEnabled=True` on any endpoint; `"false"` to skip DNS enforcement |
| `LOG_LEVEL` | Mirrors `var.lambda_log_level` |
