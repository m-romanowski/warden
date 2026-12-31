# Backlog

Work that is known and not done, one file for each task. A file holds what a worker needs who has never talked to
anybody about it: the fact, where to look, what to do and when it is done. What warden does today is in
[docs/](../docs/README.md), and a limit a user has to know stands in [docs/limits.md](../docs/limits.md) whether or
not a task here would lift it.

## Find a task

```
grep -l '^target: 5.1' backlog/*.md          # the scope of a release
grep -l '^area: linux' backlog/*.md          # one area
grep -L '^needs: \[\]' backlog/*-*.md        # what waits for another task
```

## Release 5.1

What comes first after 5.0.0, in this order. Faults that lose a session or its end stand before what a program cannot do. Each task says
whether its fact is measured or read.

1. [sessions-exec-during-the-look-hides-a-member](sessions-exec-during-the-look-hides-a-member.md): the end of a session has to be sure
2. [linux-egress-relay-ends-after-one-failed-fork](linux-egress-relay-ends-after-one-failed-fork.md): a session loses its network for good
3. [api-launch-lost-when-a-thread-cannot-start](api-launch-lost-when-a-thread-cannot-start.md): a running payload can be lost
4. [macos-idle-session-costs-processor-time](macos-idle-session-costs-processor-time.md): every open session costs battery all day
5. [macos-what-build-tools-need-on-loopback](macos-what-build-tools-need-on-loopback.md): says what the next one has to meet
6. [macos-payload-listens-on-no-port-of-its-own](macos-payload-listens-on-no-port-of-its-own.md): Gradle and tests with a local server run on a Mac
7. [macos-jvm-payload-needs-ipv4-option](macos-jvm-payload-needs-ipv4-option.md): a JVM reaches the network on a Mac as it is
8. [macos-directories-above-the-profiles-own-grants](macos-directories-above-the-profiles-own-grants.md): programs that fail or slow down without a word
9. [linux-payload-can-take-a-caller-of-the-control-plane](linux-payload-can-take-a-caller-of-the-control-plane.md): a grant that nobody seems to need
10. [broker-never-ran-against-a-real-service](broker-never-ran-against-a-real-service.md): a new feature has to hold outside our stand-ins
11. [linux-git-stops-on-a-system-configuration](linux-git-stops-on-a-system-configuration.md): git is in every coding agent
12. [build-release-has-no-dependency-metadata](build-release-has-no-dependency-metadata.md): every caller meets it on the first day
13. [macos-rows-never-ran-with-sip-on](macos-rows-never-ran-with-sip-on.md): the Macs of users have it on
14. [tests-macos-egress-rows-depend-on-the-state-of-the-guest](tests-macos-egress-rows-depend-on-the-state-of-the-guest.md): a red gate has to mean something
15. [tests-guest-kernel-tools-are-not-all-provisioned](tests-guest-kernel-tools-are-not-all-provisioned.md): a fresh guest needs every required payload

A task joins or leaves this list together with its `target`, the build compares both. `6.0` holds the session accounts on macOS.

## Write a task

Copy [TEMPLATE.md](TEMPLATE.md) to `<area>-<what-it-is-about>.md`, lower case with hyphens. The name is the task's
identity, other tasks refer to it in `needs`, so it does not change. A file has at most 60 lines.
Look first whether a file has the same cause. If so, extend it. Two files with one cause are joined under the older name.

| field | values |
| --- | --- |
| `title` | one line that says what is wrong or missing, not what to do |
| `area` | `api` `rules` `egress` `broker` `sessions` `terminal` `linux` `macos` `build` `tests` `docs` |
| `kind` | `bug` it does something else than it says, a wrong page too, `gap` something is missing, `limit` a known limit that could be lifted, `test` a claim or a row that does not hold what it should, `cleanup` nothing a user sees, `question` it has to be found out first |
| `target` | the release it belongs to, such as `5.1` or `6.0`, `next` for a candidate that has no release yet, no promise, or `later` |
| `breaking` | `yes` when a caller has to change something. A new component of a public record with the present constructor kept is `no`. The task then says that a record pattern of a caller has to be changed and that the release notes name it |
| `size` | `S` up to a day, `M` some days, `L` more, split it if that is possible |
| `needs` | every task that has to come first, `[]` for none, never in a circle |
| `checked` | the tag or commit of every tree the facts come from, such as `v5.0.0`, or `v5.0.0, <branch>@<commit>` once that branch is public |

- **Say how a fact is known.** *Measured* with the system and version, what was run and what was seen, *read* in the
  code, or *reported*. A worker checks a read fact first.
- **Name classes, methods, test rows and pages, not line numbers.** The build reads the links and every test class, alone or
  as `Class.row`, so a rename turns it red. It reads the fields too, `BacklogTasksTest` holds the allowed values.
- **A choice about public behaviour, support or a security boundary** says "The maintainer decides" at the step it blocks, with
  the way we recommend.
- **"Done when" covers each end that the task allows**, also that it stays as it is and the page says so, or that it was not
  reproduced in so many runs and which page says what was tried.
- **Say what was tried and rejected, with the reason**, so that nobody tries it again.
- **No history.** Who found it and when stays in the commit.
- **A way out of the sandbox that is not public yet is no task here.** See [A weakness](#a-weakness).

## Take and finish a task

Check the facts against the present code first. When one no longer holds, correct or delete the file. The commit that
finishes a task deletes its file, and a plan over several tasks goes with the last of them. What a user has to know
about the result goes into `docs/` in the same commit.

## A weakness

This repository is public. A task that would show an unfixed way out of the sandbox is reported in private, as
[SECURITY.md](../SECURITY.md) says, and gets no file here before it is fixed or stated in `docs/limits.md`.
