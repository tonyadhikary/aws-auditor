# Everything else waits for this, so nothing can cost money before the warning exists.
resource "aws_budgets_budget" "monthly" {
  name         = "aws-auditor-monthly"
  budget_type  = "COST"
  limit_amount = tostring(var.monthly_budget_usd)
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  # Count spending before credits, or credits would hide it until they run out.
  cost_types {
    include_credit = false
    include_refund = false
  }

  # Warn at 20% and 100% of the budget, and when the month is heading past it.
  dynamic "notification" {
    for_each = {
      early    = { type = "ACTUAL", percent = 20 }
      reached  = { type = "ACTUAL", percent = 100 }
      expected = { type = "FORECASTED", percent = 100 }
    }

    content {
      comparison_operator        = "GREATER_THAN"
      notification_type          = notification.value.type
      threshold                  = notification.value.percent
      threshold_type             = "PERCENTAGE"
      subscriber_email_addresses = [var.alert_email]
    }
  }
}
