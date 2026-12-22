<div align="center">

<img src="assets/emblem.png" alt="GhostFence" width="150">

# GhostFence

**Designed to keep out Digital Ghosts.**

### Nothing slips in unseen. Nothing cries wolf.

A local-first host monitor that compares your machine against its own baseline and turns weak signals into a few plain-language alerts. No cloud. No account. No telemetry.

[![Windows](https://img.shields.io/badge/Windows-10%20%7C%2011-0A6F94?style=flat-square)](#install)
[![Local only](https://img.shields.io/badge/data-never%20leaves%20your%20PC-2FD4FF?style=flat-square)](#trust-model)
[![Tests](https://img.shields.io/badge/tests-425%20passing-4CC38A?style=flat-square)](#development)
[![License: MIT](https://img.shields.io/badge/license-MIT-6B7785?style=flat-square)](LICENSE)
[![Status](https://img.shields.io/badge/status-early%20preview-E5A83B?style=flat-square)](#honest-status)

</div>

<p align="center">
  <img src="assets/now.png" alt="GhostFence: Monitoring Active. Nothing to alert at the moment." width="880">
</p>

## The problem

Security tools tend to fail in one of two ways. They **shout** about everything until you stop reading, or they **hide** everything in a cloud dashboard you do not control.

GhostFence does neither. It keeps a quiet record, and when several small signals add up to something real, it raises **one alert that explains itself**.

## What you get

| | |
|---|---|
| **Few, explained alerts** | Related signals are grouped into one incident with the evidence and a traceable score. Weak signals stay in *Minor events* and never interrupt you. |
| **A baseline of your own PC** | New programs, services, scheduled tasks and startup entries are judged against what your machine looked like when GhostFence first looked. |
| **Sign-in and tamper awareness** | Remote logons, bursts of failed sign-ins, a success right after failures, new accounts, admin-group changes, cleared logs, weakened audit policy. |
| **All the Windows logs that matter** | About 160 security-relevant event types across 27 logs, recorded as minor events with a per-hour cap. |
| **Honest coverage** | If a source cannot be read, it says so. It never claims to watch what it cannot see. |

## Install

Requires Windows 10 or 11, the [.NET 10 SDK](https://dotnet.microsoft.com/download) and an administrator account.

```powershell
git clone https://github.com/ERUD1TE-Tech/GhostFence.git
cd GhostFence
.\deploy\install-app.ps1
```

One Windows permission prompt, then GhostFence runs as a background service and lives in your tray. `deploy\uninstall.ps1` removes it.

<details>
<summary><b>Command line</b></summary>

```text
ghostfence status                     what is watched and how healthy it is
ghostfence incidents                  open alerts, grouped and scored
ghostfence incident <id>              the full explanation for one alert
ghostfence trust | untrust            bind a decision to one exact item
ghostfence audit on | off | status    Windows process-start auditing (reversible)
ghostfence logs  on | off | status    make sure the Windows logs it reads are recording (reversible)
ghostfence diag                       a plain-text health report for reviewing a week of running
```

Every Windows setting GhostFence changes is written to its ledger with the previous value, so `off` restores exactly what it changed and nothing else.

</details>

## How it works

```mermaid
flowchart LR
    W[Windows: logs, registry,<br/>programs, services, tasks] -->|hints and re-scans| S
    subgraph S[Service, one writer]
        direction TB
        M[Monitor loop] --> D[(SQLite<br/>hash-chained ledger)]
        M --> R[Scoring: rules as data]
    end
    D --> P{{Read-only pipe}}
    P --> A[Desktop app]
    P --> C[ghostfence CLI]
```

**State is truth, events are hints.** Windows events only say *when* to look. What GhostFence reports comes from re-reading the real state. Only the service writes the database; the app and CLI read through a read-only pipe and never compute a verdict themselves.

## Trust model

- **Local only.** No cloud, no account, no telemetry. The source contains no outbound network code.
- **You stay in control.** There is no "run a program" action. Suggested steps are yours to take.
- **Exact trust.** Trusting something binds to that exact item and fingerprint, so a changed file is not silently trusted.
- **Tamper-evident.** Decisions and events go into a hash-chained ledger.
- **Reversible.** Anything it changes in Windows can be put back.

## Honest status

GhostFence is an **early preview**, built as a personal security tool and now shared for feedback.

- 425 automated tests pass. Detections are tested on recorded fixtures, not yet against live attacks.
- The goal is under 1-2% of one CPU core and about 150 MB of memory. That is a **target, not a measurement**; `ghostfence diag` exists to measure it.
- Not built yet: listening-port and remote-tool awareness, reviewing items already present at install, WMI, COM, driver and browser-extension persistence, DNS, proxy, hosts and certificate checks, ransomware canaries.

Feedback, false positives and detection ideas are the most useful contributions. Report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

## Development

```powershell
dotnet build GhostFence.sln -c Release
dotnet test  GhostFence.sln -c Release
```

`Engine` (sensors, scoring, ledger) · `Host` (Windows service) · `Client` (shared pipe client) · `App` (WPF) · `Cli` (`ghostfence`).

## Credits

The list of recorded Windows log events was derived from rule metadata in [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) (Detection Rule License 1.1); no rule logic is copied. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## License

[MIT](LICENSE).

<div align="center">

<sub>Designed by <b>Donovan van Vuuren</b></sub>

</div>
