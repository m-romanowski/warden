---
title: more than seventy claims in the pages have no test, and the lists hold other things too
area: docs
kind: cleanup
target: later
breaking: no
size: L
needs: [tests-read-deny-on-the-kernel, tests-refusals-without-a-control, tests-execute-grants-on-the-kernel, tests-system-files-a-payload-needs]
checked: v5.0.0
---

## Fact

Most pages have a section "Claims with no test behind them": macos-seatbelt 19 points, network-egress 15, linux-apparmor 11,
rule-model 8, limits 7, comment-policy and macos-session-ownership 4 each, linux-apparmor-policy 3, deny-spellings 2, decisions and
major-version-notes one paragraph each. The four tasks in `needs` take out those that a user relies on. A reader of the rest cannot
tell an open question from a limit, a measurement or a guard that no test can see.

## Task

Take one page at a time, and give each point one of these ends:

1. **Held meanwhile.** Search the rows first. Quote the row and delete the point.
2. **A row is possible with what the guests have.** Write it. Good next ones: a writable descriptor on a file that no rule names
   (macOS), a `PathMount` under `/usr/lib` that changes nothing on macOS, a reason with a brace or `include` that is refused (Linux), the
   modes of the session's copies and its script (Linux), Java that gets its temporary directory from `TMPDIR` alone (macOS).
3. **A row needs something that the guests lack:** an origin off the machine, a name server, a user's consent to automation, SIP, a
   second JDK, sudo-rs with another wording. Collect these in one list, so that one change to the guests serves many of them.
4. **A limit.** That a macOS child can outlive its close is one. limits.md states it, so it goes from the lists of missing tests.
5. **A measurement.** docs/README.md allows none in a page. The cohort timings of macos-session-ownership.md and "Terminal mutation
   checks" of macos-seatbelt.md with its table of old mutations belong to `docs/measurements/` or go.
6. **A guard whose absence nobody can see.** "Code no test tells apart from its alternative" in network-egress.md holds about twenty.
   Take the guard out of the code where the reasoning says it decides nothing, or keep one sentence for each that has a reason.

Do not write a row only to empty a list. A row that cannot fail is worse than the claim.

## Done when

Each point left names what a test would need and why it is not there, and the sections hold nothing else.
