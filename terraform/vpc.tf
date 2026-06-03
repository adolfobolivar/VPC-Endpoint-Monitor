# ---------------------------------------------------------------------------
# VPC — shared multi-CIDR network used by all engineering teams.
# DNS support + hostnames are required for Interface VPC Endpoints
# with private DNS enabled.
# ---------------------------------------------------------------------------
resource "aws_vpc" "main" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = {
    Name = "vpce-monitor-vpc"
  }
}

# ---------------------------------------------------------------------------
# One subnet per team, spread across distinct availability zones.
# ---------------------------------------------------------------------------
resource "aws_subnet" "teams" {
  for_each = var.team_subnets

  vpc_id            = aws_vpc.main.id
  cidr_block        = each.value.cidr
  availability_zone = each.value.az

  tags = {
    Name = "vpce-monitor-subnet-${each.key}"
    Team = each.key
  }
}

# ---------------------------------------------------------------------------
# Internet Gateway — attached to the VPC to allow outbound management traffic.
# ---------------------------------------------------------------------------
resource "aws_internet_gateway" "main" {
  vpc_id = aws_vpc.main.id

  tags = {
    Name = "vpce-monitor-igw"
  }
}
