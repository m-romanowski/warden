---
title: no gate runs the first program of the README, the samples as a user starts them, or the OpenCode sample at all
area: tests
kind: test
target: next
breaking: no
size: M
needs: []
checked: v5.0.0
---

## Fact

A new user copies the build file and `FirstLaunch` out of the README, or runs `./gradlew :examples:<name>:run`. *Read* in the build:

- `FirstLaunch` and the Gradle blocks of the README are compiled by nothing. `DocumentedVersionsTest` holds the versions alone. A
  changed name in the API leaves the README wrong without a red row.
- `WardenExampleSimpleTest` launches a request of its own and takes only the host tools from the sample. The request in the `Main` of
  the simple sample is run by no row.
- `warden-example-opencode` has no test sources.
- `WardenExampleBrokerTest` runs the code of its sample, but not the `run` task with its JVM arguments.

## Where

[README.md](../README.md) from "Get it" to "A first launch", `examples/*/src`, `build-logic/.../DocumentedVersionsTest.kt`, the
`enforcementGate` of the examples.

## Task

1. **Take the program out of the README, do not copy it.** A row reads the one `java` block with `class FirstLaunch`, compiles it against
   the two modules and runs it in a JVM of its own with the flag that the README gives. It expects `readable` and the refusal of the
   system it runs on. It is a kernel row, so it belongs to the gate.
2. Let the row of each sample start its `Main` in a JVM of its own with the arguments of the `run` task, which the build hands over.
3. A row for the OpenCode sample that needs no OpenCode: a small program in its place, given with `--opencode-path`, and on Linux from a
   tree that exists inside the sandbox.
4. The Gradle block of "Get it" needs a released version and the network, so check only that it names the artifacts that `release.yml`
   attaches.

## Done when

A renamed method of the builder makes a row red that names the README, and each sample's own request ran on both systems with the
arguments of its `run` task.
