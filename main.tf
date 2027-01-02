# Poseidon's Trident on one EC2 instance. Nothing is open to the internet: you reach
# the dashboard through AWS Session Manager, which checks your AWS sign-in first.

# --- Network ---

resource "aws_vpc" "trident" {
  cidr_block           = "10.20.0.0/24"
  enable_dns_hostnames = true

  tags = { Name = "poseidons-trident" }
}

resource "aws_subnet" "trident" {
  vpc_id                  = aws_vpc.trident.id
  cidr_block              = aws_vpc.trident.cidr_block
  map_public_ip_on_launch = true # Only for going out. Nothing can come in.

  tags = { Name = "poseidons-trident" }
}

resource "aws_internet_gateway" "trident" {
  vpc_id = aws_vpc.trident.id
}

resource "aws_route_table" "trident" {
  vpc_id = aws_vpc.trident.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.trident.id
  }
}

resource "aws_route_table_association" "trident" {
  subnet_id      = aws_subnet.trident.id
  route_table_id = aws_route_table.trident.id
}

# Without rules, the group that AWS creates by itself lets nothing through.
resource "aws_default_security_group" "unused" {
  vpc_id = aws_vpc.trident.id
}

resource "aws_security_group" "trident" {
  name        = "poseidons-trident"
  description = "No way in. Out only for updates, threat feeds and AWS."
  vpc_id      = aws_vpc.trident.id
}

resource "aws_vpc_security_group_egress_rule" "https" {
  security_group_id = aws_security_group.trident.id
  description       = "Packages, threat feeds and AWS"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

# Debian's package servers, which the image build uses, answer on port 80. apt checks
# the signature of everything it downloads.
resource "aws_vpc_security_group_egress_rule" "http" {
  security_group_id = aws_security_group.trident.id
  description       = "Signed Debian packages"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 80
  to_port           = 80
}

# --- What the machine may do in AWS ---

data "aws_iam_policy_document" "ec2" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "trident" {
  name               = "poseidons-trident"
  assume_role_policy = data.aws_iam_policy_document.ec2.json
}

resource "aws_iam_role_policy_attachment" "session_manager" {
  role       = aws_iam_role.trident.name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

data "aws_partition" "current" {}

resource "aws_cloudwatch_log_group" "events" {
  name              = "/poseidons-trident"
  retention_in_days = 90
}

data "aws_iam_policy_document" "events" {
  statement {
    actions   = ["logs:CreateLogStream", "logs:DescribeLogStreams", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.events.arn}:*"]
  }
}

resource "aws_iam_role_policy" "events" {
  name   = "write-events"
  role   = aws_iam_role.trident.id
  policy = data.aws_iam_policy_document.events.json
}

resource "aws_iam_instance_profile" "trident" {
  name = "poseidons-trident"
  role = aws_iam_role.trident.name
}

# --- The machine ---

data "aws_ec2_instance_type" "trident" {
  instance_type = var.instance_type
}

locals {
  architecture = contains(data.aws_ec2_instance_type.trident.supported_architectures, "arm64") ? "arm64" : "x86_64"
}

data "aws_ssm_parameter" "amazon_linux" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-${local.architecture}"
}

resource "aws_instance" "trident" {
  ami                    = data.aws_ssm_parameter.amazon_linux.insecure_value
  instance_type          = var.instance_type
  subnet_id              = aws_subnet.trident.id
  vpc_security_group_ids = [aws_security_group.trident.id]
  iam_instance_profile   = aws_iam_instance_profile.trident.name

  user_data = templatefile("${path.module}/install.sh.tftpl", {
    version   = var.trident_version
    log_group = aws_cloudwatch_log_group.events.name
    region    = var.region
  })

  root_block_device {
    volume_type = "gp3"
    volume_size = 20
    encrypted   = true
  }

  metadata_options {
    http_tokens                 = "required"
    http_put_response_hop_limit = 2 # The container is one step further away.
  }

  lifecycle {
    # Trident's data is on this machine, so a newer Amazon Linux must not replace it.
    ignore_changes = [ami, user_data]
  }

  depends_on = [aws_route_table_association.trident]

  tags = { Name = "poseidons-trident" }
}

# --- Alerts ---

# CloudWatch can't send to a topic that uses Amazon's standard key, so this one is only
# encrypted on its way. The messages hold no secrets.
resource "aws_sns_topic" "alerts" {
  name = "poseidons-trident-alerts"
}

resource "aws_sns_topic_subscription" "email" {
  count     = var.alert_email == "" ? 0 : 1
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

resource "aws_cloudwatch_metric_alarm" "down" {
  alarm_name          = "poseidons-trident-down"
  alarm_description   = "The machine that runs Poseidon's Trident failed its health check."
  namespace           = "AWS/EC2"
  metric_name         = "StatusCheckFailed"
  dimensions          = { InstanceId = aws_instance.trident.id }
  statistic           = "Maximum"
  period              = 60
  evaluation_periods  = 3
  comparison_operator = "GreaterThanThreshold"
  threshold           = 0
  treat_missing_data  = "breaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}

resource "aws_cloudwatch_metric_alarm" "busy" {
  alarm_name          = "poseidons-trident-busy"
  alarm_description   = "The machine that runs Poseidon's Trident has been busy for 15 minutes."
  namespace           = "AWS/EC2"
  metric_name         = "CPUUtilization"
  dimensions          = { InstanceId = aws_instance.trident.id }
  statistic           = "Average"
  period              = 300
  evaluation_periods  = 3
  comparison_operator = "GreaterThanOrEqualToThreshold"
  threshold           = 80
  alarm_actions       = [aws_sns_topic.alerts.arn]
}

# --- GuardDuty findings, sent on by guardduty_handler.py ---

resource "aws_guardduty_detector" "this" {
  count  = var.turn_on_guardduty ? 1 : 0
  enable = true
}

data "archive_file" "guardduty" {
  type        = "zip"
  source_file = "${path.module}/guardduty_handler.py"
  output_path = "${path.module}/build/guardduty.zip"
}

data "aws_iam_policy_document" "lambda" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "guardduty" {
  name               = "poseidons-trident-guardduty"
  assume_role_policy = data.aws_iam_policy_document.lambda.json
}

resource "aws_cloudwatch_log_group" "guardduty" {
  name              = "/aws/lambda/poseidons-trident-guardduty"
  retention_in_days = 90
}

data "aws_iam_policy_document" "guardduty" {
  statement {
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.guardduty.arn}:*"]
  }

  statement {
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]
  }
}

resource "aws_iam_role_policy" "guardduty" {
  name   = "log-and-alert"
  role   = aws_iam_role.guardduty.id
  policy = data.aws_iam_policy_document.guardduty.json
}

resource "aws_lambda_function" "guardduty" {
  function_name    = "poseidons-trident-guardduty"
  role             = aws_iam_role.guardduty.arn
  runtime          = "python3.13"
  handler          = "guardduty_handler.lambda_handler"
  filename         = data.archive_file.guardduty.output_path
  source_code_hash = data.archive_file.guardduty.output_base64sha256
  timeout          = 30

  environment {
    variables = {
      ALERT_TOPIC_ARN = aws_sns_topic.alerts.arn
    }
  }

  depends_on = [aws_cloudwatch_log_group.guardduty, aws_iam_role_policy.guardduty]
}

resource "aws_cloudwatch_event_rule" "guardduty" {
  name        = "poseidons-trident-guardduty"
  description = "Every new GuardDuty finding"

  event_pattern = jsonencode({
    source      = ["aws.guardduty"]
    detail-type = ["GuardDuty Finding"]
  })
}

resource "aws_cloudwatch_event_target" "guardduty" {
  rule = aws_cloudwatch_event_rule.guardduty.name
  arn  = aws_lambda_function.guardduty.arn
}

resource "aws_lambda_permission" "guardduty" {
  statement_id  = "AllowEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.guardduty.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.guardduty.arn
}
