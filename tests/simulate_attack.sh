#!/usr/bin/env bash
# =============================================================================
# VPCE Remediation Simulation Harness
# =============================================================================
# Creates an Interface VPC Endpoint using the *flawed* Security Group to
# simulate a mis-configured endpoint. The EventBridge rule should detect the
# CreateVpcEndpoint API call within seconds and trigger the Step Functions
# state machine to attach the remediation Security Group.
#
# Prerequisites:
#   - AWS CLI v2 configured (env vars or named profile)
#   - jq  (brew install jq)
#   - Terraform infrastructure deployed (cd terraform && terraform apply)
#
# Usage (from the repo root):
#   bash tests/simulate_attack.sh
#
# Or with explicit overrides:
#   VPC_ID=vpc-xxx FLAWED_SG=sg-xxx SUBNET_ID=subnet-xxx bash tests/simulate_attack.sh
# =============================================================================
set -euo pipefail

REGION="${AWS_DEFAULT_REGION:-us-east-1}"
TF_DIR="$(cd "$(dirname "$0")/../terraform" && pwd)"

# ---------------------------------------------------------------------------
# Resolve values from Terraform outputs when not supplied via env vars.
# ---------------------------------------------------------------------------
VPC_ID="${VPC_ID:-$(cd "$TF_DIR" && terraform output -raw vpc_id 2>/dev/null)}"
FLAWED_SG="${FLAWED_SG:-$(cd "$TF_DIR" && terraform output -raw flawed_test_sg_id 2>/dev/null)}"
SUBNET_ID="${SUBNET_ID:-$(cd "$TF_DIR" && terraform output -json team_subnet_ids 2>/dev/null | jq -r '.team_a')}"
REMEDIATION_SG="${REMEDIATION_SG:-$(cd "$TF_DIR" && terraform output -raw remediation_sg_id 2>/dev/null)}"

if [[ -z "$VPC_ID" || -z "$FLAWED_SG" || -z "$SUBNET_ID" || -z "$REMEDIATION_SG" ]]; then
  echo "ERROR: Could not resolve required values. Ensure 'terraform apply' has been run."
  echo "  VPC_ID=$VPC_ID"
  echo "  FLAWED_SG=$FLAWED_SG"
  echo "  SUBNET_ID=$SUBNET_ID"
  echo "  REMEDIATION_SG=$REMEDIATION_SG"
  exit 1
fi

echo "======================================================"
echo " VPCE Remediation Simulation"
echo "======================================================"
echo "  Region          : $REGION"
echo "  VPC             : $VPC_ID"
echo "  Flawed SG       : $FLAWED_SG"
echo "  Subnet          : $SUBNET_ID"
echo "  Remediation SG  : $REMEDIATION_SG"
echo "======================================================"
echo ""

# ---------------------------------------------------------------------------
# Step 1 — Deploy the flawed endpoint (triggers EventBridge → Step Functions).
# ---------------------------------------------------------------------------
START_EPOCH=$(date +%s)
echo "[$(date '+%H:%M:%S')] Creating flawed VPC Endpoint (SSM)..."

ENDPOINT_ID=$(aws ec2 create-vpc-endpoint \
  --region "$REGION" \
  --vpc-id "$VPC_ID" \
  --service-name "com.amazonaws.${REGION}.ssm" \
  --vpc-endpoint-type Interface \
  --subnet-ids "$SUBNET_ID" \
  --security-group-ids "$FLAWED_SG" \
  --private-dns-enabled \
  --query 'VpcEndpoint.VpcEndpointId' \
  --output text)

echo "[$(date '+%H:%M:%S')] Flawed endpoint deployed: $ENDPOINT_ID"
echo "[$(date '+%H:%M:%S')] Polling for remediation SG attachment (target MTTR < 30s)..."
echo ""

REMEDIATED=false

for i in $(seq 1 60); do
  sleep 1

  SG_LIST=$(aws ec2 describe-vpc-endpoints \
    --region "$REGION" \
    --vpc-endpoint-ids "$ENDPOINT_ID" \
    --query 'VpcEndpoints[0].Groups[*].GroupId' \
    --output text 2>/dev/null || true)

  if echo "$SG_LIST" | grep -q "$REMEDIATION_SG"; then
    END_EPOCH=$(date +%s)
    MTTR=$((END_EPOCH - START_EPOCH))
    echo ""
    echo "======================================================"
    echo " REMEDIATION SUCCESSFUL"
    echo "======================================================"
    echo "  MTTR            : ${MTTR}s  (target < 30s)"
    echo "  Endpoint SGs    : $SG_LIST"
    REMEDIATED=true
    break
  fi

  printf "\r  [%3ds] Attached SGs: %-60s" "$i" "$SG_LIST"
done

echo ""

# ---------------------------------------------------------------------------
# Step 2 — Clean up the simulation endpoint.
# ---------------------------------------------------------------------------
echo "[$(date '+%H:%M:%S')] Deleting simulation endpoint $ENDPOINT_ID..."
aws ec2 delete-vpc-endpoints \
  --region "$REGION" \
  --vpc-endpoint-ids "$ENDPOINT_ID" > /dev/null

echo "[$(date '+%H:%M:%S')] Cleanup complete."

if [[ "$REMEDIATED" == false ]]; then
  echo ""
  echo "WARNING: Remediation SG was NOT attached within 60 seconds."
  echo "  Check the Step Functions console and CloudWatch logs for execution details."
  exit 2
fi
