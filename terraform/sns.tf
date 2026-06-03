resource "aws_sns_topic" "alerts" {
  name = "vpce-monitor-alerts"

  tags = {
    Name = "vpce-monitor-alerts"
  }
}

# Email subscription is optional — only created when alert_email is non-empty.
resource "aws_sns_topic_subscription" "email_alert" {
  count = var.alert_email != "" ? 1 : 0

  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}
