---
title: two refusals of a rule list do not tell the caller what to change
area: rules
kind: gap
target: next
breaking: no
size: S
needs: []
checked: v5.0.0
---

## Fact

**Too many rules on Linux.** The policy helper takes at most 1 MiB of text. A longer one is refused by the helper itself,
after `sudo` ran and the text was sent. The caller gets a plain `SandboxEstablishmentException` that names a privileged
command with exit 64 and holds `session profile body is too large`. It has no `reason()`, does not say that the rules are
the cause and gives no size. An embedding application *reported* it with 3003 exact denies, refused after 4 s, where 2753
started. [limits.md](../docs/limits.md#too-many-rules) states the bound.

**A deny over `/`.** It is refused, rightly, because it would cover every path. The message says that "some component of it
is a symbolic link climbing to /" and that the payload may have written it. For a rule that names `/` itself there is no
link, and the caller looks for an attack that did not happen. *Read* in the code.

## Where

- `MAXIMUM_BODY_BYTES` in `scripts/install-apparmor-policy.sh`, `AppArmorSessionPolicy`, `PrivilegedProcesses`
- `SandboxRuleRejectedReason`. A caller treats an unknown value as "do not launch", so a new one is no break
- `ResolvedDenySpellings.refusingTheWholeFilesystem`
- `HostNotReadyEnforcementTest.policyAboveTheBoundOfTheHelperIsRefusedWithTheHelpersOwnWords`

## Task

1. Measure the text in Java before `sudo` is asked and refuse with `SandboxRuleRejectedException` and a reason of its own,
   with the size, the bound, the number of rules, and the way out: one pattern in place of many exact paths. The helper
   keeps its own check, it is the one that counts.
2. Hold the two numbers together by a test that reads the script.
3. Give the deny over `/` a message of its own when the rule names `/` as written, or `/System/Volumes/Data` on macOS.

## Done when

A row for each: a list above the bound is refused with the new reason and no privileged command runs, and a literal deny
over `/` is refused without the word "link".
