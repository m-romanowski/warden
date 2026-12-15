package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

final class ShellWithChild implements AutoCloseable {

  private final Process shell;
  private final ProcessHandle child;

  private ShellWithChild(Process shell, ProcessHandle child) {
    this.shell = shell;
    this.child = child;
  }

  static ShellWithChild start() throws IOException, InterruptedException {
    Process shell = TestProcesses.start(List.of("/bin/sh", "-c", "sleep 60 & wait"));
    try {
      return new ShellWithChild(shell, awaitChild(shell));
    } catch (IOException | InterruptedException | RuntimeException failure) {
      shell.destroyForcibly();
      shell.waitFor();
      throw failure;
    }
  }

  private static ProcessHandle awaitChild(Process shell) throws IOException, InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
    while (true) {
      Optional<ProcessHandle> child = shell.children()
          .findFirst();
      if (!shell.isAlive()) {
        throw new IOException("the shell pid " + shell.pid() + " ended before its child was read");
      }
      if (child.isPresent()) {
        return child.get();
      }
      if (System.nanoTime() > deadline) {
        throw new IOException("the shell pid " + shell.pid() + " started no child");
      }
      Thread.sleep(5);
    }
  }

  int pid() {
    return Math.toIntExact(shell.pid());
  }

  ProcessHandle child() {
    return child;
  }

  @Override
  public void close() throws InterruptedException {
    child.destroyForcibly();
    shell.destroyForcibly();
    shell.waitFor();
  }
}
