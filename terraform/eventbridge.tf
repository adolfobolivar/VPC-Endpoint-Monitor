# ---------------------------------------------------------------------------
# EventBridge Rule
# Intercepts CreateVpcEndpoint and ModifyVpcEndpoint API calls forwarded
# from CloudTrail in real-time (no polling lag).
# NOTE: AWS automatically delivers CloudTrail management events to EventBridge.
#       No explicit CloudTrail trail configuration is required for this rule.
# ---------------------------------------------------------------------------
resource "aws_cloudwatch_event_rule" "vpce_mutations" {
  name        = "vpce-endpoint-mutations"
  description = "Intercepts CreateVpcEndpoint and ModifyVpcEndpoint CloudTrail events and triggers the VPCE remediation Step Functions workflow."

  event_pattern = jsonencode({
    source        = ["aws.ec2"]
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource = ["ec2.amazonaws.com"]
      eventName   = ["CreateVpcEndpoint", "ModifyVpcEndpoint"]
      # Exclude API calls made by the remediation Lambda's execution role.
      # When Lambda assumes its role, CloudTrail records the caller as:
      #   arn:aws:sts::<account>:assumed-role/<lambda-role-name>/<function-name>
      # We match on the prefix so any session name (function alias, version) is covered.
      userIdentity = {
        arn = [{
          "anything-but" = {
            prefix = "arn:aws:sts::${data.aws_caller_identity.current.account_id}:assumed-role/${aws_iam_role.lambda_remediate.name}/"
          }
        }]
      }
    }
  })

  tags = {
    Name = "vpce-endpoint-mutations"
  }
}

# ---------------------------------------------------------------------------
# EventBridge Target — routes matched events to the Step Functions machine.
# ---------------------------------------------------------------------------
resource "aws_cloudwatch_event_target" "sfn_remediation" {
  rule      = aws_cloudwatch_event_rule.vpce_mutations.name
  target_id = "VpceRemediationStateMachine"
  arn       = aws_sfn_state_machine.vpce_remediation.arn
  role_arn  = aws_iam_role.eventbridge.arn
}
