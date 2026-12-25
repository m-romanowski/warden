---
title: on macOS an allow written through /tmp, /var or another link opens nothing, and nobody tells the caller
area: rules
kind: gap
target: next
breaking: no
size: S
needs: []
checked: v5.0.0
---

## Fact

On macOS Seatbelt matches the resolved name of a file, and warden does not resolve an allow. An allow over `/tmp/work`,
`/var/folders/...`, `/etc/...`, `/System/Volumes/Data/...` or any other path through a link is taken and grants neither a read nor a
write. The launch succeeds, no line of the diagnostics mentions it, and the payload is refused at a path that the rule list
seems to open. The JDK's own `java.io.tmpdir` is a `/var/folders/...` spelling on macOS, so a caller who grants it meets this
at once.

Measured on macOS 26, and held by
`SeatbeltAncestorMetadataEnforcementTest.allowSpelledThroughAnAliasGrantsNothingWhileItsCanonicalSpellingGrantsBoth` and two
rows of `SeatbeltResolvedSpellingEnforcementTest`. The limit and its reason stand in
[limits.md](../docs/limits.md#an-allow-is-not-resolved-so-one-written-through-a-link-is-dead-on-macos).

## Where

- `SeatbeltProfileGenerator.expansionOf`, `ResolvedDenySpellings` (`DATA_VOLUME` and the resolving of a literal prefix)
- `OsSandboxedProcessLauncher`, where the lines of `ExceptionAncestorDiagnostics` are handed to the caller before the launch, as the
  model for how such a line is made, grouped and bounded

## Task

1. For each ordinary allow, compare its literal prefix with the name the machine resolves it to, the data volume prefix
   included. Where they differ, write one line that names the rule and the resolved path and says that the rule opens nothing.
   Give the resolved path as a fact and not as advice. Only for the system's own links, `/tmp`, `/var`, `/etc` and the data
   volume, is it safe to tell the caller to write the other spelling. A path that cannot be resolved, a loop or an unreadable
   directory, gives no line: the resolving code throws there, and an allow launches today.
2. Bound the number of lines as `ExceptionAncestorDiagnostics` does.
3. Keep the profile as it is. The line must come from the check and change no clause.
4. Do not report the case where another allow of the list already names the resolved path.
5. A line and not a refusal, because a list that serves both systems can carry a spelling that works on Linux.

## Done when

- A row on macOS launches with an allow over a `/var/folders` spelling and finds the line, and one with the resolved
  spelling finds none.
- The section of `docs/limits.md` says that the launch reports it.

## Rejected

- **Resolving the allow for the caller.** A grant that follows a link goes wherever the link points at the launch, and a payload
  of an earlier session can have written a link inside its workspace.
