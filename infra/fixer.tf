locals {
  fixer_name = "aws-auditor-fixer"
  # AWS itself refuses to change a resource without this tag, even if the code had a bug.
  allow_tag = { StringEquals = { "aws:ResourceTag/auditor-allow-fix" = "true" } }
}

# One entry for each step of each approved fix.
resource "aws_dynamodb_table" "actions" {
  name           = "aws-auditor-actions"
  hash_key       = "finding_id"
  range_key      = "entry"
  billing_mode   = "PROVISIONED"
  read_capacity  = 5
  write_capacity = 5

  # This is the record of what was changed, so it should be hard to lose by accident.
  deletion_protection_enabled = true

  attribute {
    name = "finding_id"
    type = "S"
  }

  attribute {
    name = "entry"
    type = "S"
  }

  depends_on = [aws_budgets_budget.monthly]
}

resource "aws_cloudwatch_log_group" "fixer" {
  name              = "/aws/lambda/${local.fixer_name}"
  retention_in_days = 14

  depends_on = [aws_budgets_budget.monthly]
}

# Nothing starts this automatically. It runs only when someone uses `auditor approve`.
resource "aws_lambda_function" "fixer" {
  function_name    = local.fixer_name
  description      = "Applies one approved fix"
  role             = aws_iam_role.fixer.arn
  runtime          = "python3.13"
  architectures    = ["arm64"]
  handler          = "auditor.fixer_handler.handler"
  filename         = data.archive_file.code.output_path
  source_code_hash = data.archive_file.code.output_base64sha256
  memory_size      = 512
  timeout          = 300

  environment {
    variables = {
      TABLE_NAME         = aws_dynamodb_table.findings.name
      ACTIONS_TABLE_NAME = aws_dynamodb_table.actions.name
      WEBHOOK_PARAMETER  = local.webhook_parameter
    }
  }

  depends_on = [aws_iam_role_policy.fixer, aws_cloudwatch_log_group.fixer]
}

resource "aws_iam_role" "fixer" {
  name               = local.fixer_name
  assume_role_policy = aws_iam_role.scanner.assume_role_policy

  depends_on = [aws_budgets_budget.monthly]
}

resource "aws_iam_role_policy" "fixer" {
  name = "fix"
  role = aws_iam_role.fixer.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "RecheckBeforeChanging"
        Effect = "Allow"
        Action = [
          "ec2:DescribeSecurityGroupRules",
          "ec2:DescribeSecurityGroups",
          "ec2:DescribeSnapshots",
          "ec2:DescribeVolumes",
        ]
        Resource = "*"
      },
      {
        Sid       = "SnapshotAndDeleteTaggedDisks"
        Effect    = "Allow"
        Action    = ["ec2:CreateSnapshot", "ec2:DeleteVolume"]
        Resource  = "arn:aws:ec2:*:${local.account_id}:volume/*"
        Condition = local.allow_tag
      },
      {
        Sid       = "RemoveRulesFromTaggedGroups"
        Effect    = "Allow"
        Action    = "ec2:RevokeSecurityGroupIngress"
        Resource  = "arn:aws:ec2:*:${local.account_id}:security-group/*"
        Condition = local.allow_tag
      },
      {
        # Making a snapshot needs permission on the disk (above) and on the new snapshot.
        Sid      = "CreateSnapshots"
        Effect   = "Allow"
        Action   = "ec2:CreateSnapshot"
        Resource = "arn:aws:ec2:*::snapshot/*"
      },
      {
        # Only while creating a snapshot. Otherwise the fixer could add the allow tag to anything.
        Sid       = "TagNewSnapshots"
        Effect    = "Allow"
        Action    = "ec2:CreateTags"
        Resource  = "arn:aws:ec2:*::snapshot/*"
        Condition = { StringEquals = { "ec2:CreateAction" = "CreateSnapshot" } }
      },
      {
        Sid      = "UpdateFindings"
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:UpdateItem"]
        Resource = aws_dynamodb_table.findings.arn
      },
      {
        Sid      = "AddLogEntries"
        Effect   = "Allow"
        Action   = "dynamodb:PutItem"
        Resource = aws_dynamodb_table.actions.arn
      },
      {
        Sid      = "ReadWebhook"
        Effect   = "Allow"
        Action   = "ssm:GetParameter"
        Resource = local.webhook_arn
      },
      {
        Sid      = "WriteLogs"
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.fixer.arn}:*"
      },
    ]
  })
}
