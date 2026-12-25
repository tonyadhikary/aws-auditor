# Deploying the daily scan

Creates a budget alert, the daily scanner, the fixer and their tables, all in `us-east-1`.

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

`auditor list` shows what was saved.

## Fixing a finding

1. Add the tag `auditor-allow-fix` = `true` to the disk or security group. AWS blocks the fix without it.
2. Run `auditor approve <id>`, read what will change, and type `yes`.
3. `auditor history` shows each step and how to undo it.

The [demo](demo) folder creates two disks and a security group to practise on.

## Removing everything

The action log is protected from deletion. Set `deletion_protection_enabled` to `false` in `fixer.tf` and apply,
then run `terraform destroy`. That removes everything except snapshots made by fixes and the webhook, which you
delete with `aws ssm delete-parameter --region us-east-1 --name /auditor/discord-webhook`.

Terraform state stays on your computer in `terraform.tfstate`. It contains your email address and account
ID, so Git ignores it. Do not delete it while the scanner is deployed.
