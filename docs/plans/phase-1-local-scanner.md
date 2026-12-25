# Phase 1 plan: local scanner

**Goal:** `auditor scan` reports unattached EBS disks and security group rules that open SSH to the internet.

**Spec:** [design.md](../design.md)

## Rules
- Only AWS read calls. Nothing is created, changed or deleted.
- Tests use `moto` with fake credentials and never reach a real account.
- Default regions are `us-east-1` and `ap-south-1`. Default minimum disk age is 7 days.
- Output never includes the account ID.

## Files
| File | Job |
|---|---|
| `src/auditor/models.py` | `Finding`, `CheckFailure`, `ScanContext`, `ScanResult` |
| `src/auditor/checks/ebs.py` | Unattached disk check |
| `src/auditor/checks/security_groups.py` | Open SSH check |
| `src/auditor/scanner.py` | Runs every check in every region and records failures |
| `src/auditor/cli.py` | Command line options and printed output |

Every check has the same shape: `check(context: ScanContext) -> list[Finding]`.

## Tasks
1. **Disk check.** Report `available` volumes at least 7 days old. Ignore attached and newer ones.
2. **SSH check.** Report inbound rules covering TCP 22 from `0.0.0.0/0` or `::/0`, including port ranges and
   all-traffic rules. Only a rule for port 22 alone is fixable.
3. **Scanner.** One failed check is recorded and the others still run.
4. **Command.** Print findings by severity. Exit 0 when the scan completes, 2 when any check fails or
   credentials do not work.
5. **Real run.** Run against a real account and compare the result with the AWS CLI.

## Edge cases that need a test
- More results than fit on one AWS page.
- The same rule open on both IPv4 and IPv6 gives two findings with different IDs.
- An outbound rule to `0.0.0.0/0` is normal and is not reported.
- A region that cannot be read is reported as failed, never as clean.
- Missing credentials give a clear message, not a stack trace.
