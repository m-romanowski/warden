# Backlog

Work that is known and not done, one file for each task. A file holds what a worker needs who has never talked to
anybody about it: the fact, where to look, what to do and when it is done. What warden does today is in
[docs/](../docs/README.md), and a limit a user has to know stands in [docs/limits.md](../docs/limits.md) whether or
not a task here would lift it.

## Find a task

```
grep -l '^target: 6.0' backlog/*.md          # the scope of a release
grep -l '^area: linux' backlog/*.md          # one area
grep -L '^needs: \[\]' backlog/*-*.md        # what waits for another task
```

## Write a task

Copy [TEMPLATE.md](TEMPLATE.md) to `<area>-<what-it-is-about>.md`, lower case with hyphens. The name is the task's
identity, other tasks refer to it in `needs`, so it does not change. A file has at most 60 lines.
Look first whether a file has the same cause. If so, extend it. Two files with one cause are joined under the older name.

| field | values |
| --- | --- |
| `title` | one line that says what is wrong or missing, not what to do |
| `area` | `api` `rules` `egress` `broker` `sessions` `terminal` `linux` `macos` `build` `tests` `docs` |
| `kind` | `bug` it does something else than it says, a wrong page too, `gap` something is missing, `limit` a known limit that could be lifted, `test` a claim or a row that does not hold what it should, `cleanup` nothing a user sees, `question` it has to be found out first |
| `target` | the release it belongs to, such as `6.0`, `next` for a candidate of the release after the present one, no promise, or `later` |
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
