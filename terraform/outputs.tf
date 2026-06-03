output "vpc_id" {
  description = "ID of the shared multi-team VPC."
  value       = aws_vpc.main.id
}

output "team_subnet_ids" {
  description = "Map of team name → subnet ID."
  value       = { for k, v in aws_subnet.teams : k => v.id }
}

output "remediation_sg_id" {
  description = "ID of the pre-provisioned remediation Security Group (RFC 1918 full coverage)."
  value       = aws_security_group.remediation.id
}

output "flawed_test_sg_id" {
  description = "ID of the intentionally flawed Security Group used by the simulation harness."
  value       = aws_security_group.flawed_test.id
}

output "sts_endpoint_id" {
  description = "ID of the STS Interface VPC Endpoint."
  value       = aws_vpc_endpoint.sts.id
}

output "kms_endpoint_id" {
  description = "ID of the KMS Interface VPC Endpoint."
  value       = aws_vpc_endpoint.kms.id
}

output "lambda_remediate_arn" {
  description = "ARN of the VPCE remediation Lambda function."
  value       = aws_lambda_function.remediate_vpce.arn
}

output "step_functions_arn" {
  description = "ARN of the VPCE Auto-Remediation Step Functions State Machine."
  value       = aws_sfn_state_machine.vpce_remediation.arn
}

output "sns_topic_arn" {
  description = "ARN of the SNS topic that receives remediation failure alerts."
  value       = aws_sns_topic.alerts.arn
}

output "eventbridge_rule_arn" {
  description = "ARN of the EventBridge rule that monitors VPCE mutations."
  value       = aws_cloudwatch_event_rule.vpce_mutations.arn
}

output "sfn_log_group" {
  description = "CloudWatch Log Group capturing Step Functions execution errors."
  value       = aws_cloudwatch_log_group.sfn_logs.name
}

output "cloudtrail_name" {
  description = "Name of the CloudTrail trail delivering EC2 API call events to EventBridge."
  value       = aws_cloudtrail.vpce_monitor.name
}
