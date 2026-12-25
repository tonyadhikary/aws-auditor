variable "alert_email" {
  description = "Where AWS sends budget alerts. Set it in terraform.tfvars, which Git ignores."
  type        = string
  sensitive   = true

  validation {
    condition     = can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", var.alert_email))
    error_message = "Enter a full email address."
  }
}

variable "monthly_budget_usd" {
  description = "AWS spending, before credits, that you want to be warned about."
  type        = number
  default     = 5
}

variable "scan_regions" {
  description = "Regions the daily scan looks at."
  type        = list(string)
  default     = ["us-east-1", "ap-south-1"]
}

variable "min_disk_age_days" {
  description = "Report unattached disks at least this old. Set to 0 only while using the demo."
  type        = number
  default     = 7
}

variable "scan_schedule" {
  description = "When the scan runs, in India time."
  type        = string
  default     = "cron(0 9 * * ? *)"
}
