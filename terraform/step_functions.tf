# ---------------------------------------------------------------------------
# CloudWatch Log Group — captures Step Functions execution errors.
# ---------------------------------------------------------------------------
resource "aws_cloudwatch_log_group" "sfn_logs" {
  name              = "/aws/states/vpce-auto-remediation"
  retention_in_days = 30
}

# ---------------------------------------------------------------------------
# Step Functions State Machine — VPCE Auto-Remediation
#
# Flow:
#   1. Receive EventBridge event (CreateVpcEndpoint | ModifyVpcEndpoint).
#   2. Extract the VPC Endpoint ID from the CloudTrail payload.
#   3. Invoke the remediation Lambda which:
#        a. Describes current SGs on the endpoint.
#        b. Skips if remediation SG is already present.
#        c. Removes non-compliant SGs and attaches the remediation SG.
#        d. Returns a structured result.
#   4. Branch on Lambda result: Skipped | Remediated → Succeed.
#   5. Any failure → SNS alert → Fail state.
# ---------------------------------------------------------------------------
resource "aws_sfn_state_machine" "vpce_remediation" {
  name     = "vpce-auto-remediation"
  role_arn = aws_iam_role.step_functions.arn

  definition = jsonencode({
    Comment = "VPCE Auto-Remediation: delegates remediation logic to a Lambda function that intelligently inspects and repairs misconfigured Interface VPC Endpoint Security Groups."
    StartAt = "DetermineEndpointId"

    States = {
      # Route based on the CloudTrail event name so we know where to find the endpoint ID.
      DetermineEndpointId = {
        Type = "Choice"
        Choices = [
          {
            Variable     = "$.detail.eventName"
            StringEquals = "CreateVpcEndpoint"
            Next         = "ExtractFromCreate"
          },
          {
            Variable     = "$.detail.eventName"
            StringEquals = "ModifyVpcEndpoint"
            Next         = "CheckModifyStructure"
          }
        ]
        Default = "UnknownEventNotify"
      }

      # CreateVpcEndpoint — endpoint ID lives in responseElements.
      ExtractFromCreate = {
        Type = "Pass"
        Parameters = {
          "vpcEndpointId.$" = "$.detail.responseElements.CreateVpcEndpointResponse.vpcEndpoint.vpcEndpointId"
          "eventName.$"     = "$.detail.eventName"
          "detail.$"        = "$.detail"
        }
        Next = "InvokeRemediationLambda"
      }

      # ModifyVpcEndpoint — CloudTrail uses two different shapes depending on
      # the caller SDK version:
      #   Nested: requestParameters.ModifyVpcEndpointRequest.VpcEndpointId
      #   Flat:   requestParameters.vpcEndpointId
      # Use IsPresent to route without risking a States.Runtime JSONPath error.
      CheckModifyStructure = {
        Type = "Choice"
        Choices = [
          {
            Variable  = "$.detail.requestParameters.ModifyVpcEndpointRequest"
            IsPresent = true
            Next      = "ExtractFromModifyNested"
          }
        ]
        Default = "ExtractFromModifyFlat"
      }

      ExtractFromModifyNested = {
        Type = "Pass"
        Parameters = {
          "vpcEndpointId.$" = "$.detail.requestParameters.ModifyVpcEndpointRequest.VpcEndpointId"
          "eventName.$"     = "$.detail.eventName"
          "detail.$"        = "$.detail"
        }
        Next = "InvokeRemediationLambda"
      }

      ExtractFromModifyFlat = {
        Type = "Pass"
        Parameters = {
          "vpcEndpointId.$" = "$.detail.requestParameters.vpcEndpointId"
          "eventName.$"     = "$.detail.eventName"
          "detail.$"        = "$.detail"
        }
        Next = "InvokeRemediationLambda"
      }

      # Invoke the Lambda. The full state input is forwarded so the Lambda
      # has access to both the extracted endpoint ID and the raw event context.
      InvokeRemediationLambda = {
        Type     = "Task"
        Resource = "arn:aws:states:::lambda:invoke"
        Parameters = {
          FunctionName = aws_lambda_function.remediate_vpce.arn
          "Payload.$"  = "$"
        }
        ResultSelector = {
          "action.$"      = "$.Payload.action"
          "endpointId.$"  = "$.Payload.vpcEndpointId"
          "addedSgs.$"    = "$.Payload.addedSgs"
          "removedSgs.$"  = "$.Payload.removedSgs"
        }
        ResultPath = "$.lambdaResult"
        Retry = [
          {
            ErrorEquals     = ["Lambda.ServiceException", "Lambda.AWSLambdaException", "Lambda.TooManyRequestsException", "Lambda.SdkClientException"]
            IntervalSeconds = 5
            MaxAttempts     = 3
            BackoffRate     = 2.0
            JitterStrategy  = "FULL"
          }
        ]
        Catch = [
          {
            ErrorEquals = ["States.ALL"]
            Next        = "NotifyOnFailure"
            ResultPath  = "$.error"
          }
        ]
        Next = "EvaluateResult"
      }

      # Branch on the Lambda's reported action for clear audit trails.
      EvaluateResult = {
        Type = "Choice"
        Choices = [
          {
            Variable     = "$.lambdaResult.action"
            StringEquals = "remediated"
            Next         = "RemediationSucceeded"
          },
          {
            Variable     = "$.lambdaResult.action"
            StringEquals = "skipped"
            Next         = "RemediationSkipped"
          }
        ]
        Default = "RemediationSucceeded"
      }

      RemediationSucceeded = {
        Type = "Succeed"
      }

      RemediationSkipped = {
        Type = "Succeed"
      }

      # Catch-all failure handler — pages the platform engineering team via SNS.
      NotifyOnFailure = {
        Type     = "Task"
        Resource = "arn:aws:states:::sns:publish"
        Parameters = {
          TopicArn    = aws_sns_topic.alerts.arn
          Subject     = "[CRITICAL] VPCE Auto-Remediation FAILED"
          "Message.$" = "States.Format('Remediation pipeline failed. Endpoint: {} Error: {} Cause: {}', $.vpcEndpointId, $.error.Error, $.error.Cause)"
        }
        Next = "RemediationFailed"
      }

      # Handler for unexpected CloudTrail event types reaching the state machine.
      UnknownEventNotify = {
        Type     = "Task"
        Resource = "arn:aws:states:::sns:publish"
        Parameters = {
          TopicArn    = aws_sns_topic.alerts.arn
          Subject     = "[WARN] VPCE Monitor: Unhandled Event Type"
          "Message.$" = "States.Format('Unhandled event type received: {}. Review EventBridge rule configuration.', $.detail.eventName)"
        }
        Next = "RemediationFailed"
      }

      RemediationFailed = {
        Type  = "Fail"
        Error = "RemediationFailed"
        Cause = "VPCE remediation pipeline encountered an unrecoverable error. Check SNS topic for details."
      }
    }
  })

  logging_configuration {
    log_destination        = "${aws_cloudwatch_log_group.sfn_logs.arn}:*"
    include_execution_data = true
    # ALL logs every state entry/exit and input/output — essential for debugging.
    # Switch to ERROR in production to reduce cost.
    level                  = "ALL"
  }

  tracing_configuration {
    enabled = true
  }

  tags = {
    Name = "vpce-auto-remediation"
  }
}
