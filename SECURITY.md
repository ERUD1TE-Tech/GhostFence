# Security policy

GhostFence is an early-preview security tool, so reports are welcome.

## Reporting a vulnerability

Please do **not** open a public issue for a vulnerability. Use GitHub's private
vulnerability reporting for this repository (Security tab, "Report a vulnerability").
Include what you found, how to reproduce it, and which version or commit.

You can expect an acknowledgement and an honest assessment. There is no bug bounty.

## Scope

In scope: the service, the named-pipe interfaces (read-only and control), the installer
scripts, the database and ledger handling, and the desktop app and CLI.

Of particular interest: any way for a non-administrator to write to the database, use the
control pipe, or make the service run something; any way to make an alert disappear or a
tampered ledger verify cleanly.
