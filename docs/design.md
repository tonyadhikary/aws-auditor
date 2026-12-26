# AWS cost and security auditor: design

Status: built. Date: 2026-12-25. Not built yet: publishing the demo, and deploying from GitHub Actions.

## Why
AWS accounts collect forgotten resources and risky settings. This tool finds them daily, and fixes the
simple ones only after a person approves.

## Goals
- Scan one AWS account daily for six kinds of waste or risk.
- Alert on Discord about new problems only.
- Apply two kinds of fix, only after a human approves, and log every attempt.
- Show findings, estimated waste and fix history on a web dashboard.
- Run at close to zero cost.

## Not included
Multiple AWS accounts, a hosted dashboard of real findings, Slack, SNS, Discord buttons, and automatic fixes without approval.
Discord buttons can be added later by calling the same fixer.

## What would make it a failure
- It deletes or changes something nobody approved.
- It reports a problem as solved because a check crashed.
- It exposes real findings about the account to the public.
- It leaves test resources running and costing money.

## Approaches considered
| Approach | Trade-off |
|---|---|
| A. Laptop applies fixes | Simplest, but the laptop needs permission to change resources |
| **B. Separate fixer Lambda (chosen)** | One more Lambda and role, but scanning and fixing have separate permissions |
| C. Discord buttons | Best demo, but needs a bot and a verified public endpoint |

Low cost is a requirement. Running costs for A and B are practically the same at this size, so B was chosen.

## How it works
```text
EventBridge Scheduler (daily)
        |
        v
Scanner Lambda (read-only on audited resources)
        |---> DynamoDB: findings
        '---> Discord: new findings, failed checks

You: auditor approve <id>, or Approve on the local dashboard
        |
        v
Fixer Lambda (two narrow fixes only)
        |---> recheck, fix, verify
        |---> DynamoDB: action log
        '---> Discord: result
```

## Checks
| Check | Rule | Severity | Fix |
|---|---|---|---|
| Unattached disk | EBS volume is `available` and at least 7 days old | Medium | Snapshot, then delete |
| Open SSH | Inbound rule covers TCP 22 from `0.0.0.0/0` or `::/0` | High | Remove the rule, only if it covers port 22 alone |
| Public S3 bucket | Policy or ACL is public after Block Public Access is considered | High | Report only |
| Idle EC2 | Running 7+ days, with average CPU under 5% and low network use | Medium | Report only |
| Old access key | Active IAM key older than 90 days | Medium (High after 365 days) | Report only |
| Missing tags | EC2, EBS or S3 resource lacks `Project` or `Owner` | Low | Report only |

- Thresholds, required tags and regions are configuration. Default regions: `us-east-1`, `ap-south-1`.
- AWS does not report when a disk was detached, so disk age is measured from creation.
- Savings are estimates from a small price table and are always labelled as estimates.

## Findings
- Each finding has a stable ID built from account, region, check and resource, so repeat scans update it
  instead of creating a duplicate.
- States: `OPEN`, `FIXING`, `FIXED`, `FAILED`, `RESOLVED` (the problem went away by itself).
- A finding becomes `RESOLVED` only if its check succeeded in that region and no longer found it.
- One failed check does not stop the others. The failure is reported.
- A finding that returns after being solved is reopened and alerted again.

## Commands
| Command | Does |
|---|---|
| `auditor scan` | Scans from the laptop and prints findings |
| `auditor list` | Lists saved findings |
| `auditor approve <id>` | Shows the exact change, asks for confirmation, then calls the fixer |
| `auditor history` | Shows the action log |
| `auditor dashboard` | Opens the local dashboard |

## Dashboard
One React frontend (Vite and TypeScript), used in two ways:

| | Local dashboard | Public demo |
|---|---|---|
| Opened with | `auditor dashboard` | A GitHub Pages link (not published yet; the README has screenshots) |
| Data | Real findings from DynamoDB | Made-up sample data, clearly labelled |
| Approve button | Calls the fixer after confirmation | Simulated, changes nothing |
| Cost | Free | Free on a public repository |

- Shows open findings by severity, estimated monthly waste, filters by check and region, the exact change
  a fix would make, fix history, and when the last scan ran or failed.
- Browser code cannot safely hold AWS credentials, so React never talks to AWS. A small Python server on the
  same machine reads DynamoDB, calls the fixer and serves the built React app.
- Real findings are never published: they would show strangers where the account is weak.
- The local server listens only on `127.0.0.1` and requires a random per-session token for approvals, so
  other websites open in the browser cannot trigger a fix.
- The public demo contains no AWS access of any kind.

Alternatives: a hosted dashboard with login (needs an API and user accounts, more cost and more to secure),
or local only (nothing a recruiter can open).

## Fix safety
1. The fixer accepts only a finding ID. It loads the details itself.
2. The resource must be tagged `auditor-allow-fix=true`. IAM enforces this as well as the code.
3. It rechecks the problem immediately before changing anything.
4. A conditional database write stops two fixes running at once.
5. A disk is deleted only after its snapshot completes. If that outlasts the Lambda, the finding stays
   `FIXING` and approving again resumes it.
6. The removed security group rule is saved in the log so it can be restored.
7. The fixer can add log entries but has no permission to update or delete them. AWS uses the same permission
   for adding an entry and replacing one, so the code also refuses to write to an entry that exists.
8. If a paused fix is resumed more than a day later, it takes a new snapshot, because the disk may have been
   used since the first one.

Known limit: the approver name is supplied by the command line tool or local dashboard. IAM controls who can call the fixer,
but the name in the log is not independent proof.

## Permissions
- **Scanner role:** read the audited services, write findings, read the Discord webhook.
- **Fixer role:** the two fixes on tagged resources, update findings, add log entries, read the webhook.
- **Deploy user:** a separate IAM identity, used only for deployment and approvals.
- Later, GitHub Actions deploys through OIDC with no stored AWS keys.

## Cost
- The design relies only on AWS's "Always Free" allowances, which do not expire with account age.
- Lambda, EventBridge Scheduler and DynamoDB usage is tiny and should fit those allowances. Current limits get
  checked before deployment.
- EC2, EBS and S3 are treated as paid from the first use. This affects only demo resources, snapshots and
  Terraform state, which are kept very small.
- The webhook goes in SSM Parameter Store (standard tier), not Secrets Manager, which charges per secret.
  The owner enters it, so it never appears in code or Terraform state.
- No NAT gateway, load balancer, VPC for the Lambdas, or customer-managed KMS key.
- Logs are deleted after 14 days.
- A budget alert is created before anything else is deployed.
- Snapshots made by fixes cost a little until deleted. The Discord result says so.

## Testing
- Unit tests use `moto`, a fake AWS, so they cost nothing and need no credentials. Every check gets a
  problem case, a clean case and an error case.
- Fixer tests cover missing tag, already solved, double approval, snapshot failure and resume.
- A separate `demo` Terraform folder creates a 1 GB unattached disk and an unused security group with open SSH,
  with the disk age limit set to 0 for the demo. It is destroyed after each session.
- Dashboard tests cover approval without a valid token, and confirm that the public build contains only sample data.
- Idle EC2 is tested with fake data only, because a real test needs a server running for a week.

## Phases
| Phase | Done when |
|---|---|
| 0. Repository | GitHub repository exists, with the design, `.gitignore` and licence committed |
| 1. Local scanner | `auditor scan` reports unattached disks and open SSH, tests pass |
| 2. All checks | All six checks work with severity and estimated waste |
| 3. Runs on AWS | Budget alert, daily scan, saved findings and Discord alerts work from Terraform |
| 4. Approved fixes | Both fixes work on demo resources, with logs |
| 5. Dashboard | Local dashboard works on real findings, and the public demo is built with sample data, with screenshots in the README until it is published |
| 6. Finish | GitHub Actions tests, README, architecture diagram, measured results and demo recording |

Phases 1 to 4 target three weeks. The dashboard adds about one more, then phase 6 finishes the project.

## Git
- Commit after every major change, with tests passing.
- Never commit credentials, the webhook, Terraform state, `.tfvars` files, the account ID or real scan output.

## Left to the builder
File layout, libraries beyond `boto3`, `moto` and `pytest`, message wording, frontend component libraries, and table key design.

## Needed from the owner
- Before phase 0: an empty GitHub repository, public by default.
- Before phase 3: approval to deploy, a Discord webhook, and an email address for budget alerts.
- Before phase 5: approval to publish the demo page.
