# ---------------------------------------------------------------------------
# Package the Lambda source into a zip.
# Terraform re-zips only when the source file changes (based on hash).
# ---------------------------------------------------------------------------
data "archive_file" "remediate_vpce" {
  type        = "zip"
  source_file = "${path.module}/../lambdas/remediate_vpce/handler.py"
  output_path = "${path.module}/../lambdas/remediate_vpce/handler.zip"
}

# ---------------------------------------------------------------------------
# CloudWatch Log Group for the Lambda (explicit so retention is enforced).
# ---------------------------------------------------------------------------
resource "aws_cloudwatch_log_group" "lambda_remediate" {
  name              = "/aws/lambda/vpce-remediate"
  retention_in_days = var.lambda_log_retention_days
}

# ---------------------------------------------------------------------------
# Lambda Function — VPCE Remediation
# ---------------------------------------------------------------------------
resource "aws_lambda_function" "remediate_vpce" {
  function_name    = "vpce-remediate"
  description      = "Inspects and remediates misconfigured Interface VPC Endpoint Security Groups."
  filename         = data.archive_file.remediate_vpce.output_path
  source_code_hash = data.archive_file.remediate_vpce.output_base64sha256
  handler          = "handler.handler"
  runtime          = "python3.12"
  role             = aws_iam_role.lambda_remediate.arn
  timeout          = 30

  environment {
    variables = {
      REMEDIATION_SG_ID           = aws_security_group.remediation.id
      # Set to true to revert PrivateDnsEnabled=true back to false automatically.
      ENFORCE_PRIVATE_DNS_DISABLED = "true"
      # Set to DEBUG to get per-call detail in CloudWatch Logs.
      # Switch to WARNING in production.
      LOG_LEVEL = var.lambda_log_level
    }
  }

  tracing_config {
    mode = "Active"
  }

  depends_on = [aws_cloudwatch_log_group.lambda_remediate]

  tags = {
    Name = "vpce-remediate"
  }
}
