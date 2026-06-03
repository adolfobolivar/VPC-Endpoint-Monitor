# ---------------------------------------------------------------------------
# Interface VPC Endpoints used to validate the remediation pipeline.
# Both are deployed with the remediation SG as their initial security group.
# The simulation harness (tests/) will later attach the flawed SG to one of
# these (or create a new endpoint) to trigger the EventBridge → Step Functions
# remediation flow.
# ---------------------------------------------------------------------------

resource "aws_vpc_endpoint" "sts" {
  vpc_id              = aws_vpc.main.id
  service_name        = "com.amazonaws.${var.aws_region}.sts"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = [for s in aws_subnet.teams : s.id]
  security_group_ids  = [aws_security_group.remediation.id]
  private_dns_enabled = true

  tags = {
    Name    = "vpce-sts"
    Purpose = "test"
  }
}

resource "aws_vpc_endpoint" "kms" {
  vpc_id              = aws_vpc.main.id
  service_name        = "com.amazonaws.${var.aws_region}.kms"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = [for s in aws_subnet.teams : s.id]
  security_group_ids  = [aws_security_group.remediation.id]
  private_dns_enabled = true

  tags = {
    Name    = "vpce-kms"
    Purpose = "test"
  }
}
