# warden-example-opencode

Sandboxes a real [OpenCode](https://opencode.ai) install instead of a toy shell command, to show warden
wrapping a real, non-trivial third-party CLI with a realistic filesystem+network rule
set (workspace read/write, credential-glob denies, one LLM-provider host allowed).

## Prerequisites

- The zig archive the build needs, as [the root README](../../README.md#building-from-the-source) says, and on Linux
  [the set-up of the machine](../../README.md#set-up-a-linux-machine).
- A real `opencode` executable, either on your `PATH` or passed explicitly:
  ```
  ./gradlew :examples:warden-example-opencode:run --args="--opencode-path /path/to/opencode"
  ```
- To see it do more than print its version, real OpenCode configuration and provider API
  credentials of your own - this example only demonstrates warden's own sandboxing
  wiring, not OpenCode's own setup.

## Run it

```
./gradlew :examples:warden-example-opencode:run
```

The `run` task starts the JVM with `--enable-native-access=ALL-UNNAMED`, which warden's Linux launcher and macOS proxy
need.

## What the sample does and why

- the executable carries its own `READ` and `EXECUTE` allow, built from its path after `toRealPath()`
  like the workspace. A binary runs without one only from the system trees each platform's bootstrap
  names, so an executable from anywhere else fails to start
- **on Linux the sample starts OpenCode only from `/usr/bin` or another tree warden binds.** Anywhere else, a home
  directory for example, the executable does not exist inside the sandbox, because a path outside the sandbox root is absent
  there unless a `PathMount` declares it and this sample declares none. Add `mountReadOnly` for the directory it lies in to
  a copy of the sample. `pathOutsideTheSandboxRootIsAbsentWhenNoMountDeclaresIt` holds the absence
- the workspace goes through `toRealPath()` before any rule is built, because on macOS an `ALLOW`
  built from a path that runs through a symbolic link grants nothing. The six `linked root` rows of
  `SeatbeltDenyEnforcementMatrixTest` hold that, by failing on their control leg
- the order of the rules decides nothing. A deny wins over every allow it overlaps, and only
  `Decision.ALLOW_EXCEPTION` out-ranks one
