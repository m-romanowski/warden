---
title: some refusals of a launch carry no reason that a program can read
area: api
kind: gap
target: later
breaking: no
size: M
needs: []
checked: v5.0.0
---

## Fact

Two exceptions say to a program what has to be done: `SandboxHostNotReadyException` and `SandboxRuleRejectedException`, each with a
`reason()`. The rest is a plain `SandboxEstablishmentException`, and an embedding program can only show its text. *Read* in the code:

**The machine or the JVM has to be changed, and nothing says so.**

- no native access for warden (`SessionEndsEstablishment`, `WildcardHolds`, `ProcessUid`)
- the JVM runs as root on Linux (`LinuxHostToolChecks`), or on an architecture without a loader (`PayloadLoader`)
- the kernel's list of AppArmor profiles cannot be read, or a profile is not enforced (`LoadedProfiles`)
- the proxy cannot tell this machine's own addresses (`OwnAddressCheck`), or cannot open its port on IPv6 (`ProxyPortHold`)
- the temporary or the session directory of macOS has a wrong owner, mode or access list (`SeatbeltPlaceCheck`,
  `LauncherSessionDirectory`)

**Another request or a later moment helps, and nothing says so.** The budget for all sessions is spent (`ProxyBudgetLedger`).

A rule list above the bound of the policy helper is the task `rules-refusals-that-name-the-wrong-cause`.

**What was refused is not named.** `SandboxRuleRejectedException` gives the pattern and not whether it was a deny, an ask, an allow,
an exception, a mount or the root. The caller looks the pattern up in his rules, and several can carry it. The difference matters:
an allow can be left out safely, a deny never.

## Where

The classes above, the two enums and the table of refusals in [major-version-notes.md](../docs/major-version-notes.md).

## Task

1. Add an accessor for what was refused to `SandboxRuleRejectedException`. The constructor is public, so keep the present one.
2. Go through the list and give each cause that an administrator or the embedder repairs a value of `SandboxHostNotReadyReason`, one
   value for each different thing to do. `path()` is required today, some of these have no path.
3. Give the spent budget a subclass of its own, as `SandboxControlPlanePortHeldException` is one: close a session or lower the limits.
4. Leave a plain exception where the only advice would be to report it.
5. A row for each new value and the subclass, and the table in the notes of that release.

Both enums say that a later release may add a value and that an unknown one means do not launch, so this breaks nobody who followed it.

## Done when

An embedder can tell "ask your administrator", "change the request" and "the budget is spent" apart by type and reason, for every cause
above. What stays plain can only be reported.
