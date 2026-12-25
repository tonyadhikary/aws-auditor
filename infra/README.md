# Deploying the daily scan

Creates a budget alert, the scanner Lambda, its daily schedule and the table of findings, all in `us-east-1`.

1. Save the Discord webhook. Use your own PowerShell window, and treat the webhook like a password:

   ```powershell
   aws ssm put-parameter --region us-east-1 --name /auditor/discord-webhook --type SecureString --value (Read-Host "Paste the webhook")
   ```

2. Copy `terraform.tfvars.example` to `terraform.tfvars` and fill in your email address.
3. Run `terraform init`, then `terraform apply`. Read the plan before you type `yes`.
4. Run the first scan without waiting for the schedule:

   ```powershell
   aws lambda invoke --region us-east-1 --function-name aws-auditor-scanner scan-result.json
   ```

`auditor list` shows what was saved. `terraform destroy` removes everything except the webhook, which you
delete with `aws ssm delete-parameter --region us-east-1 --name /auditor/discord-webhook`.

Terraform state stays on your computer in `terraform.tfstate`. It contains your email address and account
ID, so Git ignores it. Do not delete it while the scanner is deployed.
