package dev.marcinromanowski.warden.core;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.invoke.MethodHandle;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@KernelTest
@EnabledOnOs(OS.MAC)
class MacOsSessionLeaseFlockEnforcementTest {

  private static final MethodHandle OPEN = link("open", FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT));
  private static final MethodHandle FLOCK = link("flock", FunctionDescriptor.of(JAVA_INT, JAVA_INT, JAVA_INT));
  private static final MethodHandle CLOSE = link("close", FunctionDescriptor.of(JAVA_INT, JAVA_INT));
  private static final MethodHandle RENAME = link("rename", FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS));
  private static final int O_RDWR = 0x2;
  private static final int O_NOFOLLOW = 0x100;
  private static final int O_CLOEXEC = 0x1000000;
  private static final int LOCK_EX = 2;
  private static final int LOCK_NB = 4;
  private static final int LOCK_UN = 8;
  private static final String OTHER_PROCESS_LOCK =
      "open(F,'+<',$ARGV[0]) or die; print flock(F,LOCK_EX|LOCK_NB) ? 'GOT' : 'BUSY '.($!+0)";

  @TempDir
  private Path temporary;

  @Test
  void secondDescriptionInTheSameProcessIsBusyAndItsCloseKeepsTheFirstLock() throws IOException {
    Path lease = Files.createFile(temporary.toRealPath()
        .resolve("lease"), PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
    List<Integer> open = new ArrayList<>();
    List<String> outcomes = new ArrayList<>();
    try (Arena arena = Arena.ofConfined()) {
      int first = open(arena, lease, open);
      outcomes.add("first " + flock(arena, first, LOCK_EX | LOCK_NB));
      int second = open(arena, lease, open);
      outcomes.add("second " + flock(arena, second, LOCK_EX | LOCK_NB));
      outcomes.add("close second " + close(arena, second, open));
      int third = open(arena, lease, open);
      outcomes.add("third after the second's close " + flock(arena, third, LOCK_EX | LOCK_NB));
      outcomes.add("close third " + close(arena, third, open));
      outcomes.add("other process " + otherProcess(lease));
      outcomes.add("first again " + flock(arena, first, LOCK_EX | LOCK_NB));
      outcomes.add("unlock first " + flock(arena, first, LOCK_UN));
      outcomes.add("other process after the unlock " + otherProcess(lease));
      int fresh = open(arena, lease, open);
      outcomes.add("fresh after the unlock " + flock(arena, fresh, LOCK_EX | LOCK_NB));
      outcomes.add("unlock fresh " + flock(arena, fresh, LOCK_UN));
      outcomes.add("close fresh " + close(arena, fresh, open));
      outcomes.add("close first " + close(arena, first, open));
    } finally {
      closeLeft(open);
    }
    System.out.println("K23A " + outcomes);

    assertThat(outcomes)
        .containsExactly("first 0", "second -35", "close second 0", "third after the second's close -35", "close third 0",
            "other process BUSY 35", "first again 0", "unlock first 0", "other process after the unlock GOT",
            "fresh after the unlock 0", "unlock fresh 0", "close fresh 0", "close first 0");
  }

  @Test
  void flockHeldOnaFileSurvivesItsRename() throws IOException {
    Path directory = temporary.toRealPath();
    Path staged = Files.createFile(directory.resolve("x-staged"), PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString(
        "rw-------")));
    Path published = directory.resolve("x");
    List<Integer> open = new ArrayList<>();
    List<String> outcomes = new ArrayList<>();
    try (Arena arena = Arena.ofConfined()) {
      int holder = open(arena, staged, open);
      outcomes.add("hold x-staged " + flock(arena, holder, LOCK_EX | LOCK_NB));
      outcomes.add("rename x-staged to x " + ErrnoCalls.call(RENAME, arena, () -> {}, arena.allocateFrom(staged.toString()),
          arena.allocateFrom(published.toString())));
      outcomes.add("x-staged exists " + Files.exists(staged, LinkOption.NOFOLLOW_LINKS));
      outcomes.add("x is a regular file " + Files.isRegularFile(published, LinkOption.NOFOLLOW_LINKS));
      int second = open(arena, published, open);
      outcomes.add("second on x " + flock(arena, second, LOCK_EX | LOCK_NB));
      outcomes.add("close second " + close(arena, second, open));
      outcomes.add("other process on x " + otherProcess(published));
      outcomes.add("unlock holder " + flock(arena, holder, LOCK_UN));
      int fresh = open(arena, published, open);
      outcomes.add("second on x after the unlock " + flock(arena, fresh, LOCK_EX | LOCK_NB));
      outcomes.add("unlock second " + flock(arena, fresh, LOCK_UN));
      outcomes.add("close second after the unlock " + close(arena, fresh, open));
      outcomes.add("other process on x after the unlock " + otherProcess(published));
      outcomes.add("close holder " + close(arena, holder, open));
    } finally {
      closeLeft(open);
    }
    System.out.println("K24R " + outcomes);

    assertThat(outcomes)
        .containsExactly("hold x-staged 0", "rename x-staged to x 0", "x-staged exists false", "x is a regular file true",
            "second on x -35", "close second 0", "other process on x BUSY 35", "unlock holder 0", "second on x after the unlock 0",
            "unlock second 0", "close second after the unlock 0", "other process on x after the unlock GOT", "close holder 0");
  }

  private static int open(Arena arena, Path path, List<Integer> open) {
    int descriptor = ErrnoCalls.call(OPEN, arena, () -> {}, arena.allocateFrom(path.toString()), O_RDWR | O_NOFOLLOW | O_CLOEXEC);
    assertThat(descriptor)
        .isGreaterThanOrEqualTo(0);
    open.add(descriptor);
    return descriptor;
  }

  private static int flock(Arena arena, int descriptor, int operation) {
    return ErrnoCalls.call(FLOCK, arena, () -> {}, descriptor, operation);
  }

  private static int close(Arena arena, int descriptor, List<Integer> open) {
    open.remove(Integer.valueOf(descriptor));
    return ErrnoCalls.call(CLOSE, arena, () -> {}, descriptor);
  }

  private static void closeLeft(List<Integer> open) {
    try (Arena arena = Arena.ofConfined()) {
      for (int descriptor : List.copyOf(open)) {
        close(arena, descriptor, open);
      }
    }
  }

  private static String otherProcess(Path lease) throws IOException {
    SandboxExecResult run = TestProcesses.run(List.of("/usr/bin/perl", "-MFcntl=:flock", "-e", OTHER_PROCESS_LOCK,
        lease.toString()));
    return run.exitCode() == 0 ? run.output()
        .strip() : "exit " + run.exitCode() + ", printed " + run.output();
  }

  private static MethodHandle link(String name, FunctionDescriptor descriptor) {
    return ErrnoCalls.link(name, descriptor, () -> new IllegalStateException(name + " is not a symbol of this JVM's C library"));
  }
}
