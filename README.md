# AWS auditor

Scans an AWS account every day for wasted money and risky settings, sends new problems to Discord, and fixes the
simple ones after a person approves.

![Dashboard with open problems by severity, estimated monthly waste and a table of findings](docs/images/dashboard.png)

*Screenshots use made-up sample data. The real dashboard runs only on your own computer.*

## What it finds

| Problem | Severity | Fix |
|---|---|---|
| SSH open to the whole internet | High | Removes the rule, if it covers only port 22 |
| Public S3 bucket | High | By hand |
| Disk not attached to any server | Medium | Takes a snapshot, then deletes the disk |
| Idle server | Medium | By hand |
| Access key older than 90 days | Medium, or High after a year | By hand |
| Missing `Project` or `Owner` tag | Low | By hand |

## How it works

- **Scanner:** a Lambda that runs daily. It cannot change the resources it checks.
- **Findings:** saved in DynamoDB, so each problem is alerted once. A problem counts as solved only when its check
  finished and no longer found it.
- **Fixer:** a separate Lambda that runs only when someone approves a fix. AWS permissions stop it from changing
  anything without the tag `auditor-allow-fix=true`.
- **Action log:** every approval, change and undo step is recorded.

<img src="docs/images/approve.png" alt="Approval box explaining that the disk will get a snapshot and then be deleted" width="800">

## Try it

You need Python 3.13 and an AWS login. Scanning from your computer only reads from the account:

```powershell
python -m venv .venv
.venv\Scripts\pip install -e ".[dev]"
.venv\Scripts\auditor scan
```

| Command | Does |
|---|---|
| `auditor scan` | Scans now and prints what it finds |
| `auditor list` | Shows the findings saved by the daily scan |
| `auditor approve <id>` | Explains a fix, then applies it if you type `yes` |
| `auditor history` | Shows every approved fix and how to undo it |
| `auditor dashboard` | Opens the local dashboard |

Every command except `scan` needs the AWS part, which Terraform creates: see [infra](infra/README.md). The dashboard
page also has to be built once: see [dashboard](dashboard/README.md). [The design](docs/design.md) explains the
choices behind all of it.

Run the tests with `.venv\Scripts\pytest`. They use a fake AWS, so they need no account.
