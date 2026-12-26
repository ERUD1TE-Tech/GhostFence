# Replay scenarios

Each file is what the monitor says over time, for `src/GhostFence.Replay` (and for tests): `steps[]`, each with `at_ms` and
`results` (method name -> the `result` object the real server returns). `status.revision` drives `events.wait`. Faults:
`delay_ms` (slow replies), `drop_after_ms` (connection closed with no answer), `reject_version` (always `unsupported_version`).
Run one by hand: `GhostFence.Replay tests\fixtures\scenarios\one-alert.json --pipe ghostfence-replay`.

These are **synthetic**, shaped like real `ipc` output (see `tests/fixtures/ipc/` for recordings from a live Host, with the user
name replaced). `details-executable`, `details-persistence` and `details-event` hold one alert each, with the `incidents.get` evidence sheet (see
`docs/rnd/DETAILS_SHEET.md`); `deploy/bench/details-shots.ps1` screenshots them. Their data is invented (a made-up user, program and hash).

Not covered by a file: service down (no server), access denied (the client's connector is faked in a test),
"no baseline yet" (the contract has no field for it yet: a gap to close before F6 shows that state).
