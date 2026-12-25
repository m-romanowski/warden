---
title: on Linux an accepted launch can end with exit code 1 although its payload never ran
area: linux
kind: limit
target: later
breaking: no
size: M
needs: []
checked: v5.0.0
---

## Fact

`launch()` returns once warden let the payload go. A little work is left then: bwrap prepares its command process, the bridge
waits up to 10 s for its listeners, and the loader takes the environment over. When one of these fails, the session ends with an exit code
and the payload never ran. bwrap and the bridge give 1, which many programs give too. The loader gives 64, 70, 72 to 78 or 126. So a
caller who acts on the exit code can take a failed start for a failed payload. The log file says what happened, for a person.
Read in the code and stated in [linux-apparmor.md](../docs/linux-apparmor.md#the-session-policy-and-its-store), held by no test. No
user reported it.

## Where

- `BwrapArgvGenerator`, `BwrapNetworkBridgeScript` (the readiness checks), `payload-loader.c` (`enum load_status`)
- `BwrapSandboxedProcess.exitCode`, `SandboxedProcess` for what a caller can ask

## Task

1. Find a sign that the payload's own program started. Measured on Ubuntu 26.04: `bwrap --json-status-fd` reports an `exit-code` only when
   the command ran, in 50 of 50 runs for each case, idle and under load. That covers bwrap's own setup. The bridge and the loader run
   inside that command, so they need a sign of their own, for one the loader closing a descriptor at its last exec.
2. The descriptor of the status reaches the payload unless it is closed on the way. A payload can write to it, so take
   bwrap's own last line only, or a sign the payload cannot give.
3. Tell the caller. **The maintainer decides how**, we recommend a line in the diagnostics and a `default` method of
   `SandboxedProcess` that answers whether the payload ran. An exception from `waitFor` would break callers.

## Done when

- Rows in the Linux guest for each of the three failures, and one for a payload that itself ends with 1, tell them apart by what
  the API answers. Or no sign held, and `linux-apparmor.md` says beside the present sentence what was tried.
