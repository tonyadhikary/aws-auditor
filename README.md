# AWS auditor

[![Tests](https://github.com/tonyadhikary/aws-auditor/actions/workflows/tests.yml/badge.svg)](https://github.com/tonyadhikary/aws-auditor/actions/workflows/tests.yml)

Scans an AWS account every day for wasted money and risky settings, sends new problems to Discord, and fixes the
simple ones after a person approves.

![Recording: open the dashboard, review the fix for an unused disk, approve it, and see each step in the fix history](docs/images/demo.gif)

*Recorded with made-up sample data and a simulated fix. The real dashboard runs only on your own computer.*
([Still picture](docs/images/dashboard.png))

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

```mermaid
flowchart TB
    subgraph aws["AWS account"]
        schedule["EventBridge Scheduler<br>every day at 9:00 am"] --> scanner["Scanner Lambda<br>cannot change what it checks"]
        scanner -->|reads| resources["EC2, EBS, S3, IAM,<br>security groups"]
        scanner -->|saves| findings[("DynamoDB<br>findings")]
        fixer["Fixer Lambda<br>only tagged resources"] -->|rechecks, then fixes| resources
        fixer -->|updates| findings
        fixer -->|adds each step| log[("DynamoDB<br>action log")]
    end
    subgraph laptop["Your computer"]
        person(["You"]) --> tool["Command line or<br>local dashboard"]
    end
    tool -->|sends an approved finding ID| fixer
    findings -->|shown in| tool
    log -->|shown in| tool
    scanner -->|new problems, failed checks| discord["Discord"]
    fixer -->|result| discord
```

- **Scanner:** a Lambda that runs daily. It cannot change the resources it checks.
- **Findings:** saved in DynamoDB, so each problem is alerted once. A problem counts as solved only when its check
  finished and no longer found it.
- **Fixer:** a separate Lambda that runs only when someone approves a fix. AWS permissions stop it from changing
  anything without the tag `auditor-allow-fix=true`.
- **Action log:** every approval, change and undo step is recorded.

<img src="docs/images/approve.png" alt="Approval box explaining that the disk will get a snapshot and then be deleted" width="800">

## Measured results

Measured on one small, real AWS account on 25 and 26 December 2026:

| What | Result |
|---|---|
| Full scan, 6 checks in 2 regions | 7.8 seconds on average (5 scans, 6.9 to 8.5) |
| Memory used by a scan | 191 MB at most, of 512 MB |
| Closing an open SSH rule, after approval | 0.9 seconds |
| Snapshot and delete of an empty 1 GB disk, after approval | 47 seconds, nearly all of it waiting for the snapshot |
| Disk without the allow tag | Refused, and left untouched |
| Lambda compute for a month of daily scans | About 120 GB-seconds, or 0.03% of the monthly free allowance |
| AWS spending reported after the first day | $0.00 |

The account had very few resources, so a bigger one will take longer to scan. The two fixes were tested on resources
made for the purpose. The public bucket, idle server and missing tag checks have been tested only against a fake AWS.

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
GitHub runs them on every push, along with the dashboard tests and Terraform checks.
