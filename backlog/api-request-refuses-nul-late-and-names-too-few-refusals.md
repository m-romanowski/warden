---
title: a NUL in a command or variable is refused only after the policy is loaded, and the message can hold the value
area: api
kind: bug
target: next
breaking: no
size: S
needs: []
checked: v5.0.0
---

## Fact

`SandboxLaunchRequestBuilder.build()` takes a NUL character in the command, in the name of a variable and in its value.
The JDK refuses it later, when warden fills the `ProcessBuilder` or starts the process (read in the code). By then a launch
on Linux has opened its session, loaded its AppArmor policy through `sudo` and started its proxy, and all of that is
released again. No payload runs.

The JDK's text for a variable is `Invalid environment variable value: "<value>"` (read in JDK 25,
`java.lang.ProcessEnvironment`). So a credential read from a file with a stray NUL behind it stands in the exception, and
from there in the log of the caller. warden's own refusals never show a value.

The Javadoc of `build()` leaves out refusals that exist: an empty command, `EMBEDDED` without a starter or a starter without
`EMBEDDED`, a blank name or value, and on macOS a `DYLD_` or `MallocStackLogging` name in the caller's own map. It names
`DYLD_` only for a name to inherit.

## Where

- `SandboxLaunchRequest.normalizedEnvironment` and the compact constructor, for every way to build a request
- `SandboxLaunchRequestBuilder.build()` for the Javadoc
- `PayloadEnvironment.given`, where the JDK refuses today
- `GlobPattern`, which already refuses a NUL in a rule, as the model for the wording
- `SandboxLaunchRequestEnvironmentTest`, `SandboxLaunchRequestHostRefusalTest`

## Task

1. Refuse a NUL in each argument of the command, in each variable name and in each value, with an
   `IllegalArgumentException` when the request is built. Name the argument by its index and a variable by its name.
   Never show the value. A name that holds the NUL is not shown either.
2. Complete the `@throws` of `build()`, and say on `environment(...)` that a blank value is refused.

## Done when

- A row for each of the three places turns red without the check, and one of them asserts that the message does not hold
  the value.
- The Javadoc of `build()` names every refusal the constructor can throw.
