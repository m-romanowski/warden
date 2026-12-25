---
title: a functional test of the build logic can miss a file it just deleted, because its inner Gradle build watches files
area: build
kind: test
target: next
breaking: no
size: S
needs: []
checked: v5.0.0
---

## Fact

The functional tests of `build-logic` write a small project, run Gradle in it, change a file and run Gradle again. A
build that starts within about 100 ms of a change can miss that change while Gradle watches the file system. Measured on
macOS 26, December 2026, on a plain project: 31 of 1800 builds with watching, 0 of 1800 without.

`KernelTestsPluginFunctionalTest`, "fails a test task whose recordings are empty or unreadable, and forgets them on the
next run", was red once in a whole check: the second run still saw what the first had left. A missed deletion gives
exactly that output. That it was the cause is not proved.

## Where

`GradleRunner.create()` in `KernelTestsPluginFunctionalTest` (`inProcess`, `forked`),
`AssertionDescriptionScriptFunctionalTest` and `CommentPolicyPluginFunctionalTest`.

## Task

Pass `--no-watch-fs` to every inner build, one more argument in each of the four places. Put it where all three classes
use it, so that a new class cannot forget it. If the branch `fix/functional-test-file-watching` is there, it does this for
two of the classes.

## Done when

No functional test starts an inner build with file watching, and the named test is green 50 times on a busy machine.
