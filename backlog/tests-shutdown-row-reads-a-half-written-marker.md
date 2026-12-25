---
title: the row on an exit inside a diagnostics line fails when its marker file is still empty
area: tests
kind: test
target: next
breaking: no
size: S
needs: []
checked: v5.0.0
---

## Fact

`MacOsLaunchKeeperEnforcementTest.k12SystemExitFromaSinkOraConsumerProcessDuringTheCloseOrTheHookStillEndsTheJvmWithinTheShutdownWait`
fails now and then with `StringIndexOutOfBoundsException`, before it asserts anything. *Measured* on macOS 26, December: 1
of 20 runs in a loop, and once in a full run.

The holder JVM makes the file `sink-reached` and writes its line in a second step. The JVM of this row ends on purpose at
that moment, so the file can stay empty. The row reads it and cuts off a prefix that is not there. This cause is *read*,
nobody has shown it.

## Where

- `MacOsLaunchHolderMain.write`: `Files.writeString` with `CREATE_NEW`. Every protocol file of the holder goes through it
- `shutdownExit` and `sinceExiting` of `MacOsLaunchKeeperEnforcementTest`, the readers

## Task

1. Write to a second name and move it into place, for every file the holder writes. A reader then sees the whole line or
   no file. Move without `REPLACE_EXISTING`, a second write of one file has to fail as it does with `CREATE_NEW`.
2. Leave the assertions as they are. The readers accept a missing file already, which the leg `SINK_EXITS_ON_A_HOOK_LINE`
   needs, because that JVM may end before the write. `inaClose` asserts the marker and has to keep it.
3. Run the row 40 times in a loop before and after.

## Done when

40 of 40 runs are green, and an empty protocol file cannot come into being.
