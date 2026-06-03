"""
Unit tests for the VPCE Remediation Lambda handler.

Run with:
    pip install pytest boto3 moto[ec2]
    pytest tests/unit/test_handler.py -v
"""
from __future__ import annotations

import importlib
import json
import os
import sys
from types import ModuleType
from unittest.mock import MagicMock, patch

import pytest

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
REMEDIATION_SG = "sg-remediation000"
FLAWED_SG = "sg-flawed222"
ENDPOINT_ID = "vpce-0a1b2c3d4e5f"


def _load_handler(remediation_sg: str = REMEDIATION_SG) -> ModuleType:
    """Reload the handler module with the given env vars."""
    env = {
        "REMEDIATION_SG_ID": remediation_sg,
        "AWS_REGION": "us-east-1",
    }
    with patch.dict(os.environ, env):
        # Force reimport to pick up fresh env vars
        mod_name = "lambdas.remediate_vpce.handler"
        if mod_name in sys.modules:
            del sys.modules[mod_name]
        return importlib.import_module(mod_name)


def _make_eb_event(event_name: str, endpoint_id: str,
                   private_dns_enabled: bool | None = None) -> dict:
    """Raw EventBridge event shape (before SFN Pass states)."""
    if event_name == "CreateVpcEndpoint":
        params: dict = {}
        if private_dns_enabled is not None:
            params["CreateVpcEndpointRequest"] = {"privateDnsEnabled": private_dns_enabled}
        return {
            "detail": {
                "eventName": event_name,
                "requestParameters": params,
                "responseElements": {
                    "CreateVpcEndpointResponse": {
                        "vpcEndpoint": {"vpcEndpointId": endpoint_id}
                    }
                },
            }
        }
    # ModifyVpcEndpoint — flat shape; CloudTrail wraps booleans as {"value": ...}
    params = {"vpcEndpointId": endpoint_id}
    if private_dns_enabled is not None:
        params["privateDnsEnabled"] = {"value": private_dns_enabled}
    return {
        "detail": {
            "eventName": event_name,
            "requestParameters": params,
        }
    }


def _make_sfn_event(endpoint_id: str, event_name: str = "ModifyVpcEndpoint",
                    private_dns_enabled: bool | None = None) -> dict:
    """SFN-style event: vpcEndpointId pre-extracted AND detail preserved.
    Mirrors what the Pass states (ExtractFromModifyFlat / ExtractFromCreate)
    produce before calling InvokeRemediationLambda.
    """
    detail = _make_eb_event(event_name, endpoint_id, private_dns_enabled)["detail"]
    return {
        "vpcEndpointId": endpoint_id,
        "eventName": event_name,
        "detail": detail,
    }


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

class TestDnsDetection:
    """Unit tests for _dns_was_enabled_in_event helper."""

    def test_flat_raw_bool_true(self):
        mod = _load_handler()
        event = _make_eb_event("ModifyVpcEndpoint", ENDPOINT_ID, private_dns_enabled=True)
        # _make_eb_event wraps as {"value": True} — also test raw True here
        event["detail"]["requestParameters"]["privateDnsEnabled"] = True
        assert mod._dns_was_enabled_in_event(event) is True

    def test_flat_wrapped_true(self):
        mod = _load_handler()
        event = _make_eb_event("ModifyVpcEndpoint", ENDPOINT_ID, private_dns_enabled=True)
        assert mod._dns_was_enabled_in_event(event) is True

    def test_flat_wrapped_false(self):
        mod = _load_handler()
        event = _make_eb_event("ModifyVpcEndpoint", ENDPOINT_ID, private_dns_enabled=False)
        assert mod._dns_was_enabled_in_event(event) is False

    def test_flat_absent(self):
        """No privateDnsEnabled in requestParameters \u2014 field was not part of the API call."""
        mod = _load_handler()
        event = _make_eb_event("ModifyVpcEndpoint", ENDPOINT_ID)
        assert mod._dns_was_enabled_in_event(event) is False

    def test_nested_modify_pascal_case(self):
        """XML SDK uses ModifyVpcEndpointRequest.PrivateDnsEnabled (PascalCase)."""
        mod = _load_handler()
        event = {
            "detail": {
                "eventName": "ModifyVpcEndpoint",
                "requestParameters": {
                    "ModifyVpcEndpointRequest": {
                        "VpcEndpointId": ENDPOINT_ID,
                        "PrivateDnsEnabled": {"value": True},
                    }
                },
            }
        }
        assert mod._dns_was_enabled_in_event(event) is True

    def test_create_nested(self):
        mod = _load_handler()
        event = _make_eb_event("CreateVpcEndpoint", ENDPOINT_ID, private_dns_enabled=True)
        assert mod._dns_was_enabled_in_event(event) is True


class TestExtractEndpointId:
    def test_create_event(self):
        mod = _load_handler()
        event = _make_eb_event("CreateVpcEndpoint", ENDPOINT_ID)
        assert mod._extract_endpoint_id(event) == ENDPOINT_ID

    def test_modify_event(self):
        mod = _load_handler()
        event = _make_eb_event("ModifyVpcEndpoint", ENDPOINT_ID)
        assert mod._extract_endpoint_id(event) == ENDPOINT_ID

    def test_unknown_event_raises(self):
        mod = _load_handler()
        with pytest.raises(ValueError, match="Unsupported eventName"):
            mod._extract_endpoint_id({"detail": {"eventName": "DeleteVpcEndpoint"}})


class TestComplianceLogic:
    def test_already_compliant(self):
        mod = _load_handler()
        assert mod._is_compliant([REMEDIATION_SG, FLAWED_SG]) is True

    def test_not_compliant(self):
        mod = _load_handler()
        assert mod._is_compliant([FLAWED_SG]) is False


class TestHandler:
    def _mock_ec2(self, module: ModuleType, current_sgs: list[str],
                  private_dns_enabled: bool = False) -> MagicMock:
        mock = MagicMock()
        mock.describe_vpc_endpoints.return_value = {
            "VpcEndpoints": [
                {
                    "VpcEndpointId": ENDPOINT_ID,
                    "Groups": [{"GroupId": sg} for sg in current_sgs],
                    "PrivateDnsEnabled": private_dns_enabled,
                }
            ]
        }
        module.ec2 = mock
        return mock

    def test_remediation_applied(self):
        mod = _load_handler()
        mock_ec2 = self._mock_ec2(mod, [FLAWED_SG])
        result = mod.handler({"vpcEndpointId": ENDPOINT_ID}, None)
        assert result["action"] == "remediated"
        assert REMEDIATION_SG in result["addedSgs"]
        assert result["removedSgs"] == []
        assert FLAWED_SG in result["previousSgs"]
        call_kwargs = mock_ec2.modify_vpc_endpoint.call_args[1]
        assert "RemoveSecurityGroupIds" not in call_kwargs
        mock_ec2.modify_vpc_endpoint.assert_called_once()

    def test_already_compliant_skipped(self):
        mod = _load_handler()
        mock_ec2 = self._mock_ec2(mod, [REMEDIATION_SG])
        result = mod.handler({"vpcEndpointId": ENDPOINT_ID}, None)
        assert result["action"] == "skipped"
        mock_ec2.modify_vpc_endpoint.assert_not_called()

    def test_full_eb_envelope_create(self):
        mod = _load_handler()
        self._mock_ec2(mod, [FLAWED_SG])
        event = _make_eb_event("CreateVpcEndpoint", ENDPOINT_ID)
        result = mod.handler(event, None)
        assert result["vpcEndpointId"] == ENDPOINT_ID
        assert result["action"] == "remediated"

    def test_full_eb_envelope_modify(self):
        mod = _load_handler()
        self._mock_ec2(mod, [FLAWED_SG])
        event = _make_eb_event("ModifyVpcEndpoint", ENDPOINT_ID)
        result = mod.handler(event, None)
        assert result["vpcEndpointId"] == ENDPOINT_ID

    def test_ec2_client_error_raises_runtime_error(self):
        from botocore.exceptions import ClientError

        mod = _load_handler()
        mock_ec2 = self._mock_ec2(mod, [FLAWED_SG])
        mock_ec2.modify_vpc_endpoint.side_effect = ClientError(
            {"Error": {"Code": "UnauthorizedOperation", "Message": "denied"}},
            "ModifyVpcEndpoint",
        )
        with pytest.raises(RuntimeError, match="Failed to remediate"):
            mod.handler({"vpcEndpointId": ENDPOINT_ID}, None)

    def test_private_dns_enabled_remediated(self):
        """SFN event sets privateDnsEnabled=True — handler must reset it to False."""
        mod = _load_handler()
        mock_ec2 = self._mock_ec2(mod, [REMEDIATION_SG], private_dns_enabled=True)
        event = _make_sfn_event(ENDPOINT_ID, private_dns_enabled=True)
        result = mod.handler(event, None)
        assert result["action"] == "remediated"
        assert result["addedSgs"] == []          # no SG change needed
        assert result["dnsRemediated"] is True
        call_kwargs = mock_ec2.modify_vpc_endpoint.call_args[1]
        assert call_kwargs["PrivateDnsEnabled"] is False
        assert "AddSecurityGroupIds" not in call_kwargs

    def test_private_dns_and_sg_both_remediated(self):
        """SFN event: wrong SG + privateDnsEnabled=True — single modify call fixes both."""
        mod = _load_handler()
        mock_ec2 = self._mock_ec2(mod, [FLAWED_SG], private_dns_enabled=True)
        event = _make_sfn_event(ENDPOINT_ID, private_dns_enabled=True)
        result = mod.handler(event, None)
        assert result["action"] == "remediated"
        assert REMEDIATION_SG in result["addedSgs"]
        assert result["dnsRemediated"] is True
        call_kwargs = mock_ec2.modify_vpc_endpoint.call_args[1]
        assert call_kwargs["PrivateDnsEnabled"] is False
        assert REMEDIATION_SG in call_kwargs["AddSecurityGroupIds"]
        mock_ec2.modify_vpc_endpoint.assert_called_once()  # single API call

    def test_private_dns_enforcement_disabled(self):
        """ENFORCE_PRIVATE_DNS_DISABLED=false — privateDnsEnabled in event is ignored."""
        env = {
            "REMEDIATION_SG_ID": REMEDIATION_SG,
            "AWS_REGION": "us-east-1",
            "ENFORCE_PRIVATE_DNS_DISABLED": "false",
        }
        with patch.dict(os.environ, env):
            mod_name = "lambdas.remediate_vpce.handler"
            if mod_name in sys.modules:
                del sys.modules[mod_name]
            mod = importlib.import_module(mod_name)
        mock_ec2 = self._mock_ec2(mod, [REMEDIATION_SG], private_dns_enabled=True)
        event = _make_sfn_event(ENDPOINT_ID, private_dns_enabled=True)
        result = mod.handler(event, None)
        assert result["action"] == "skipped"     # DNS ignored, SG already compliant
        mock_ec2.modify_vpc_endpoint.assert_not_called()

    def test_dns_not_remediated_when_not_in_event(self):
        """Endpoint already has PrivateDnsEnabled=True but THIS event didn't touch DNS
        (e.g. an SG-only modify). DNS must NOT be changed — only the SG is fixed.
        """
        mod = _load_handler()
        # SG is flawed; endpoint already has DNS enabled from a previous operation
        mock_ec2 = self._mock_ec2(mod, [FLAWED_SG], private_dns_enabled=True)
        # SFN event without privateDnsEnabled in requestParameters
        event = _make_sfn_event(ENDPOINT_ID, private_dns_enabled=None)
        result = mod.handler(event, None)
        assert result["action"] == "remediated"
        assert REMEDIATION_SG in result["addedSgs"]
        assert result["dnsRemediated"] is False   # DNS not touched
        call_kwargs = mock_ec2.modify_vpc_endpoint.call_args[1]
        assert "PrivateDnsEnabled" not in call_kwargs  # DNS param absent from API call
        assert REMEDIATION_SG in call_kwargs["AddSecurityGroupIds"]
