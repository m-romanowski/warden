---
title: rules can only be written in code, so changing one means building the program again
area: rules
kind: gap
target: next
breaking: no
size: M
needs: []
checked: v5.0.0
---

## Fact

A launch gets its rules through `SandboxLaunchRequestBuilder` alone, as `FilesystemRule`, `NetworkRule` and `PathMount`. warden reads
no file. A caller who wants a policy that is reviewed, shared or changed without a build writes his own format and parser. That
parser has to avoid by itself what opens a path, such as a mistyped deny that it skips. *Read.*

## Where

- `FilesystemRule`, `RulePath`, `PatternDirectories`, `NetworkRule`, `PathMount`, `SandboxLaunchRequestBuilder`
- [rule-model.md](../docs/rule-model.md), and [limits.md](../docs/limits.md#what-the-host-runs-later) for what a payload may not write
- `warden-api/build.gradle.kts`, which has ICU4J alone and no JSON parser. A new module also needs `settings.gradle.kts`, the
  upload in `release.yml` and `fixture.documentation.rows` in `build-logic/build.gradle.kts`

## Task

1. Read a JSON file into rules and mounts that a caller adds to his request: a version, and for each rule its decision, access kinds
   or port, reason, `PatternDirectories` when it is not `HELD`, and whether the target is a `glob`, a `literal` or a `tree`.
2. Refuse the whole file and name the entry for: an unknown, missing, null or doubled field, a value of the wrong type, a version it does
   not know, bytes that are no UTF-8, anything after the document, a rule its constructor refuses. Nothing is skipped. A network rule
   for every port says so with a word, since a missing port means every port in `NetworkRule`.
3. Network rules keep their order, the first match decides. So the caller chooses whether the file's rules come before or after his own.
   An `ALLOW_EXCEPTION` beats a deny written in code too, so a file may hold one only when the caller says so. An `ASK` for a file is a
   deny, for a host a refusal unless the caller sets a `NetworkAskHandler`.
4. Offer names for paths that differ between machines, such as the home. The caller gives the values, and an empty, relative or `/`
   value is refused, or `<home>/**` becomes `/**`. A name stands at the start of a path alone, is replaced once, and its value is a
   literal. Refuse an unknown name, a target that starts with neither `/` nor `**`, and a mount that is not absolute.
5. Leave out handlers, a `BrokeredUpstream`, values of environment variables, the sandbox root, the working directory, host tools and
   `allowOwnPtyReadingUsersTerminals`. The names of `inheritEnvironment` may be in it.
6. A payload that can write the file chooses the rules of the next launch. **The maintainer decides** between a refusal of a grant, mount or
   root that covers the file, and a `WRITE` deny on its exact path, which also locks the directories above it. We recommend the refusal.
   Either sees one launch alone, so the page says that the file belongs outside every tree a payload may write.
7. **The maintainer decides** where the reader lives. We recommend a module of its own, so that who writes rules in code gets no
   JSON parser. Other formats stay out until somebody needs them.

## Done when

- One file and the same rules in code give equal requests, and a row on each system shows a deny and an allowed host from a file.
- Rows hold each refusal of the steps 2 to 4 with the entry it names, a `*` in a value and an exception over a deny in code. A schema of
  the file is in the repository, held against the reader.
- `rule-model.md` describes the file, or it says that rules stay in code and why.
