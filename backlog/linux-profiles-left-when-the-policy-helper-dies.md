---
title: it is not known whether profiles stay in the kernel when the policy helper dies while it loads them
area: linux
kind: question
target: later
breaking: no
size: M
needs: []
checked: v5.0.0
---

## Fact

The policy helper holds a lock for the session while it loads its profiles. The load is a child, `apparmor_parser`, and the
lock's descriptor closes at its start. When the helper is killed and the parser lives on, an unload can take the lock, see
no profile and answer that all is clean, and the parser then puts the profiles into the kernel. *Read* in the script, not
measured.

No payload runs under them, because that launch has failed. They cost kernel memory until the machine restarts, and after
the unload no session directory is left that would lead a later sweep to them. The helper runs as root, so it is killed only
by the system, for lack of memory for example, or by an administrator.

A small fault in the same lock: when `/var/lib/warden/policy/locks` alone is missing, `take_lock` tries again until its deadline,
almost three minutes with the defaults, and answers 77 as if another process held the lock. *Read*, it fails closed.

## Where

- The policy helper in `scripts/install-apparmor-policy.sh`: `take_lock`, `run_parser`, `load`, `unload`, `step0`
- `PolicyHelperDecisionEnforcementTest`, `GeneratedPolicyHelper`: rows that run a helper made from the script
- [linux-apparmor-policy.md](../docs/linux-apparmor-policy.md)

## Task

1. Measure it with a generated helper whose parser is a stub that waits 5 s before the real load. Kill the helper during the
   wait, unload at once, wait for the parser, then list the loaded profiles. Control: the same without the kill, where the
   unload waits for the lock and nothing is left.
2. If profiles are left, let the parser inherit the lock, so that an unload waits until it has ended. A canary process must
   not inherit it, `helperKilledDuringItsScanFreesTheLockAtOnceWhileItsCanaryLives` holds that.
3. In the same change let `open_lock` tell an error that waiting does not heal, such as `ENOENT` of the directory, from a held
   lock. End at once, name the directory and the install step, and let an unload still keep the session.
4. A changed helper reaches a machine only when its install step runs again, and only a new contract number makes warden ask
   for that. Do it together with another change of the helper.

## Done when

- The row shows that nothing is left after an unload that answered 0, or the page says what is left and how to remove it.
- If the helper was changed: `load` and `unload` without `locks` answer in less than a second and name it, and a held lock still
  waits until the deadline.
