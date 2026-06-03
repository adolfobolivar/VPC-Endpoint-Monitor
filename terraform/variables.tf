variable "aws_region" {
  description = "AWS region where all resources will be deployed."
  type        = string
  default     = "us-east-1"
}

variable "vpc_cidr" {
  description = "Primary CIDR block for the shared multi-team VPC."
  type        = string
  default     = "10.0.0.0/16"
}

variable "team_subnets" {
  description = "Map of team name → subnet CIDR / availability zone. Each entry represents a distinct engineering team sharing the VPC."
  type = map(object({
    cidr = string
    az   = string
  }))
  default = {
    team_a = { cidr = "10.0.1.0/24", az = "us-east-1a" }
    team_b = { cidr = "10.0.2.0/24", az = "us-east-1b" }
    team_c = { cidr = "10.0.3.0/24", az = "us-east-1c" }
  }
}

variable "alert_email" {
  description = "Email address that receives SNS notifications when the remediation pipeline fails. Leave empty to skip the email subscription."
  type        = string
  default     = ""
}

variable "lambda_log_retention_days" {
  description = "CloudWatch log retention in days for the remediation Lambda."
  type        = number
  default     = 30
}

variable "lambda_log_level" {
  description = "Python log level for the remediation Lambda. Use DEBUG for experiments, WARNING for production."
  type        = string
  default     = "DEBUG"
  validation {
    condition     = contains(["DEBUG", "INFO", "WARNING", "ERROR"], var.lambda_log_level)
    error_message = "lambda_log_level must be DEBUG, INFO, WARNING, or ERROR."
  }
}
