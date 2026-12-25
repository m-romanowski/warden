# warden-example-simple

Minimal end-to-end usage: sandbox a plain shell command with a broad workspace
allow and one narrower deny, print the result.

## Run it

```
./gradlew :examples:warden-example-simple:run
```

First place the zig archive the build needs, as [the root README](../../README.md#building-from-the-source) says, and on Linux
[set the machine up](../../README.md#set-up-a-linux-machine). A launch without the second one is refused with a message that
names it.

The `run` task starts the JVM with `--enable-native-access=ALL-UNNAMED`, which warden's Linux launcher and macOS proxy
need.

## What the sample does and why

- the workspace goes through `toRealPath()` before any rule is built, because on macOS an `ALLOW`
  built from a path that runs through a symbolic link grants nothing. The six `linked root` rows of
  `SeatbeltDenyEnforcementMatrixTest` hold that, by failing on their control leg
- the sample writes its log file into the workspace. On Linux
  `deniesCredentialPatternWhilePermittingOtherWorkspaceReadsThroughTheFullBwrapAppArmorChain` holds
  that the output reaches a log file in the host's temp directory, outside the sandbox root and every
  rule, and no macOS test holds the same
- the order of the rules decides nothing. A deny wins over every allow it overlaps, and only
  `Decision.ALLOW_EXCEPTION` out-ranks one
- `WardenExampleSimpleTest` launches the same rule list through `OsSandboxedProcessLauncher` and
  asserts that the allowed file is read and the denied one is not. Its command and file contents
  are its own, and it runs twice, under a JUnit temp directory and under a subdirectory of it whose
  name contains a space. It starts a real sandbox, so it is a kernel class and runs only in
  `:examples:warden-example-simple:enforcementGate`, in a guest or on CI.
  `./gradlew :examples:warden-example-simple:test` on a development machine leaves it out, and the
  `run` task above launches the sample there by design
