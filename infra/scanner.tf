locals {
  name              = "aws-auditor-scanner"
  webhook_parameter = "/auditor/discord-webhook"
  account_id        = data.aws_caller_identity.current.account_id
  webhook_arn       = "arn:aws:ssm:${data.aws_region.current.region}:${local.account_id}:parameter${local.webhook_parameter}"
}

resource "aws_dynamodb_table" "findings" {
  name     = "aws-auditor-findings"
  hash_key = "id"

  # AWS's always-free allowance covers fixed capacity up to 25, but not on-demand.
  billing_mode   = "PROVISIONED"
  read_capacity  = 5
  write_capacity = 5

  attribute {
    name = "id"
    type = "S"
  }

  depends_on = [aws_budgets_budget.monthly]
}

resource "aws_cloudwatch_log_group" "scanner" {
  name              = "/aws/lambda/${local.name}"
  retention_in_days = 14

  depends_on = [aws_budgets_budget.monthly]
}

# Both Lambdas use the same code, but each has its own permissions.
data "archive_file" "code" {
  type        = "zip"
  source_dir  = "${path.module}/../src"
  output_path = "${path.module}/build/auditor.zip"
  excludes    = ["**/__pycache__/**"]
}

# boto3 is already part of the Lambda runtime, so the zip holds only our own code.
resource "aws_lambda_function" "scanner" {
  function_name    = local.name
  description      = "Daily read-only scan for AWS waste and risk"
  role             = aws_iam_role.scanner.arn
  runtime          = "python3.13"
  architectures    = ["arm64"]
  handler          = "auditor.lambda_handler.handler"
  filename         = data.archive_file.code.output_path
  source_code_hash = data.archive_file.code.output_base64sha256
  memory_size      = 512
  timeout          = 300

  environment {
    variables = {
      TABLE_NAME        = aws_dynamodb_table.findings.name
      WEBHOOK_PARAMETER = local.webhook_parameter
      REGIONS           = join(",", var.scan_regions)
      MIN_DISK_AGE_DAYS = var.min_disk_age_days
    }
  }

  # Without its permissions or log group, the first run would fail or create its own log group.
  depends_on = [aws_iam_role_policy.scanner, aws_cloudwatch_log_group.scanner]
}

# If a scan crashes, try once more.
resource "aws_lambda_function_event_invoke_config" "scanner" {
  function_name          = aws_lambda_function.scanner.function_name
  maximum_retry_attempts = 1
}

resource "aws_iam_role" "scanner" {
  name = local.name

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "lambda.amazonaws.com" }
    }]
  })

  depends_on = [aws_budgets_budget.monthly]
}

resource "aws_iam_role_policy" "scanner" {
  name = "scan"
  role = aws_iam_role.scanner.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # Read settings only. Nothing here can read files in a bucket or change a resource.
        Sid    = "ReadAuditedServices"
        Effect = "Allow"
        Action = [
          "cloudwatch:GetMetricStatistics",
          "ec2:DescribeInstances",
          "ec2:DescribeSecurityGroupRules",
          "ec2:DescribeVolumes",
          "iam:ListAccessKeys",
          "iam:ListUsers",
          "s3:GetAccountPublicAccessBlock",
          "s3:GetBucketAcl",
          "s3:GetBucketPolicyStatus",
          "s3:GetBucketPublicAccessBlock",
          "s3:GetBucketTagging",
          "s3:ListAllMyBuckets",
        ]
        Resource = "*"
      },
      {
        Sid      = "SaveFindings"
        Effect   = "Allow"
        Action   = ["dynamodb:PutItem", "dynamodb:Scan", "dynamodb:UpdateItem"]
        Resource = aws_dynamodb_table.findings.arn
      },
      {
        # You save the webhook yourself, so it never appears in code or Terraform state.
        Sid      = "ReadWebhook"
        Effect   = "Allow"
        Action   = "ssm:GetParameter"
        Resource = local.webhook_arn
      },
      {
        Sid      = "WriteLogs"
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.scanner.arn}:*"
      },
    ]
  })
}
