# ---------------------------------------------------------------------------
# Remediation Security Group
# Pre-provisioned before automation runs.
# Allows HTTPS (443) ingress from the full RFC 1918 private address space,
# ensuring every team's CIDR block is covered regardless of which team
# owns the endpoint.
# ---------------------------------------------------------------------------
resource "aws_security_group" "remediation" {
  name        = "vpce-remediation-sg"
  description = "Remediation SG for Interface VPC Endpoints - allows HTTPS from all RFC 1918 space (10/8, 172.16/12, 192.168/16)"
  vpc_id      = aws_vpc.main.id

  ingress {
    description = "HTTPS from RFC 1918 Class A (10.0.0.0/8)"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }

  ingress {
    description = "HTTPS from RFC 1918 Class B (172.16.0.0/12)"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["172.16.0.0/12"]
  }

  ingress {
    description = "HTTPS from RFC 1918 Class C (192.168.0.0/16)"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["192.168.0.0/16"]
  }

  egress {
    description = "Allow all outbound"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name = "vpce-remediation-sg"
    Role = "remediation"
  }
}

# ---------------------------------------------------------------------------
# Flawed Test Security Group  (simulation only)
# Intentionally only whitelists Team A's subnet to simulate a mis-configured
# endpoint that blocks traffic from Teams B and C, triggering the pipeline.
# ---------------------------------------------------------------------------
resource "aws_security_group" "flawed_test" {
  name        = "vpce-flawed-test-sg"
  description = "Simulation: Incomplete SG - only whitelists Team A subnet. Triggers the remediation pipeline."
  vpc_id      = aws_vpc.main.id

  ingress {
    description = "HTTPS from Team A only (intentionally incomplete)"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = [var.team_subnets["team_a"].cidr]
  }

  egress {
    description = "Allow all outbound"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name = "vpce-flawed-test-sg"
    Role = "simulation"
  }
}
