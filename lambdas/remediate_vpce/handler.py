"""
VPCE Remediation Lambda
=======================
Called by the Step Functions state machine after a CreateVpcEndpoint or
ModifyVpcEndpoint CloudTrail event.

Responsibilities
----------------
1. Resolve the endpoint ID from whichever CloudTrail path applies.
2. Describe the current security groups attached to the endpoint.
3. Skip if the remediation SG is already attached.
4. Add the pre-provisioned remediation Security Group (existing SGs are kept).
5. Return a structured result consumed by subsequent SFN states.

Environment variables (injected by Terraform)
----------------------------------------------
REMEDIATION_SG_ID   : ID of the universal RFC-1918 remediation Security Group.
"""
from __future__ import annotations

import json
import logging
import os
from typing import Any

import boto3
from botocore.exceptions import ClientError

logger = logging.getLogger()
logger.setLevel(os.environ.get("LOG_LEVEL", "INFO").upper())

ec2 = boto3.client("ec2", region_name=os.environ.get("AWS_REGION", "us-east-1"))

# ---------------------------------------------------------------------------
# Configuration (injected by Terraform as env vars)
# ---------------------------------------------------------------------------
REMEDIATION_SG_ID: str = os.environ["REMEDIATION_SG_ID"]
# When True, any endpoint with PrivateDnsEnabled=True will have it set back to
# False during remediation. Disable only if private DNS is intentionally allowed.
ENFORCE_PRIVATE_DNS_DISABLED: bool = (
    os.environ.get("ENFORCE_PRIVATE_DNS_DISABLED", "true").lower() == "true"
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _extract_endpoint_id(event: dict) -> str:
    """Extract the VPC Endpoint ID from the CloudTrail detail payload."""
    detail = event.get("detail", {})
    event_name = detail.get("eventName", "")

    if event_name == "CreateVpcEndpoint":
        try:
            return (
                detail["responseElements"]
                ["CreateVpcEndpointResponse"]
                ["vpcEndpoint"]
                ["vpcEndpointId"]
            )
        except KeyError as exc:
            raise ValueError(
                f"Cannot extract endpoint ID from CreateVpcEndpoint event: {exc}"
            ) from exc

    if event_name == "ModifyVpcEndpoint":
        try:
            return detail["requestParameters"]["vpcEndpointId"]
        except KeyError as exc:
            raise ValueError(
                f"Cannot extract endpoint ID from ModifyVpcEndpoint event: {exc}"
            ) from exc

    raise ValueError(f"Unsupported eventName: '{event_name}'")


def _describe_endpoint(endpoint_id: str) -> dict:
    """Return the full endpoint description dict."""
    response = ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])
    endpoints = response.get("VpcEndpoints", [])
    if not endpoints:
        raise ValueError(f"Endpoint {endpoint_id} not found.")
    return endpoints[0]


def _current_sg_ids(endpoint: dict) -> list[str]:
    return [g["GroupId"] for g in endpoint.get("Groups", [])]


def _is_compliant(current_sgs: list[str]) -> bool:
    """True if the remediation SG is already attached."""
    return REMEDIATION_SG_ID in current_sgs


def _private_dns_needs_fix(endpoint: dict) -> bool:
    """Fallback for direct/re-drive invocations: check described endpoint state."""
    return ENFORCE_PRIVATE_DNS_DISABLED and endpoint.get("PrivateDnsEnabled", False)


def _get_dns_flag(container: dict) -> bool | None:
    """Extract privateDnsEnabled from a CloudTrail requestParameters container.
    Handles PascalCase / camelCase keys and both raw-bool and {"value": bool} formats.
    """
    for key in ("privateDnsEnabled", "PrivateDnsEnabled"):
        val = container.get(key)
        if val is not None:
            return bool(val.get("value", False)) if isinstance(val, dict) else bool(val)
    return None


def _dns_was_enabled_in_event(event: dict) -> bool:
    """Return True if the CloudTrail event explicitly requested privateDnsEnabled=True.

    Checked paths (first match wins):
      1. requestParameters.ModifyVpcEndpointRequest.{P|p}rivateDnsEnabled
      2. requestParameters.CreateVpcEndpointRequest.{P|p}rivateDnsEnabled
      3. requestParameters.{P|p}rivateDnsEnabled  (flat shape)

    Handles both raw-bool (true) and CloudTrail-wrapped ({"value": true}) formats.
    """
    params = event.get("detail", {}).get("requestParameters", {})
    for container in (
        params.get("ModifyVpcEndpointRequest", {}),
        params.get("CreateVpcEndpointRequest", {}),
        params,
    ):
        val = _get_dns_flag(container)
        if val is not None:
            return val
    return False


# ---------------------------------------------------------------------------
# Lambda handler
# ---------------------------------------------------------------------------

def handler(event: dict, context: Any) -> dict:  # noqa: ANN401
    """
    Parameters
    ----------
    event : dict
        Either the raw EventBridge / CloudTrail detail envelope (when called
        directly from SFN with the full EB payload), or a dict with a
        pre-extracted ``vpcEndpointId`` key (for unit tests / re-drives).
    """
    logger.info("Received event: %s", json.dumps(event))

    # Support both full EB envelope and pre-extracted endpoint ID
    if "vpcEndpointId" in event:
        endpoint_id: str = event["vpcEndpointId"]
        event_name: str = event.get("eventName", "direct")
    else:
        endpoint_id = _extract_endpoint_id(event)
        event_name = event.get("detail", {}).get("eventName", "unknown")

    logger.info("Processing endpoint: %s (event: %s)", endpoint_id, event_name)

    endpoint = _describe_endpoint(endpoint_id)
    current_sgs = _current_sg_ids(endpoint)
    logger.info("Current SGs: %s", current_sgs)

    sg_needs_fix = not _is_compliant(current_sgs)

    # DNS remediation — only trigger if THIS CloudTrail event explicitly set
    # privateDnsEnabled=True (event-driven precision: avoids touching DNS on
    # endpoints that already had it enabled before this API call).
    # Fallback to described endpoint state for direct / re-drive invocations.
    if "detail" in event:
        dns_needs_fix = ENFORCE_PRIVATE_DNS_DISABLED and _dns_was_enabled_in_event(event)
        if dns_needs_fix:
            logger.info("Event requested privateDnsEnabled=True on %s — will remediate",
                        endpoint_id)
    else:
        dns_needs_fix = _private_dns_needs_fix(endpoint)
        if dns_needs_fix:
            logger.info("Endpoint %s has PrivateDnsEnabled=True — will remediate",
                        endpoint_id)

    if not sg_needs_fix and not dns_needs_fix:
        logger.info("Endpoint already compliant — no action needed.")
        return {
            "vpcEndpointId": endpoint_id,
            "action": "skipped",
            "reason": "already_compliant",
            "currentSgs": current_sgs,
            "addedSgs": [],
            "removedSgs": [],
            "dnsRemediated": False,
        }

    # Build a single modify call covering all required fixes.
    modify_kwargs: dict = {"VpcEndpointId": endpoint_id}
    added_sgs: list[str] = []

    if sg_needs_fix:
        modify_kwargs["AddSecurityGroupIds"] = [REMEDIATION_SG_ID]
        added_sgs = [REMEDIATION_SG_ID]
        logger.info("Remediating: adding %s to %s", REMEDIATION_SG_ID, current_sgs)

    if dns_needs_fix:
        modify_kwargs["PrivateDnsEnabled"] = False
        logger.info("Remediating: disabling private DNS on %s", endpoint_id)

    try:
        ec2.modify_vpc_endpoint(**modify_kwargs)
    except ClientError as exc:
        error_code = exc.response["Error"]["Code"]
        logger.error("modify_vpc_endpoint failed: %s", exc)
        raise RuntimeError(
            f"Failed to remediate {endpoint_id}: [{error_code}] {exc}"
        ) from exc

    logger.info("Remediation successful for %s (addedSgs=%s, dnsFixed=%s)",
                endpoint_id, added_sgs, dns_needs_fix)

    return {
        "vpcEndpointId": endpoint_id,
        "action": "remediated",
        "addedSgs": added_sgs,
        "removedSgs": [],
        "previousSgs": current_sgs,
        "dnsRemediated": dns_needs_fix,
    }
