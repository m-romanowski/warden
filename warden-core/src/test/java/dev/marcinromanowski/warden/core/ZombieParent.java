package dev.marcinromanowski.warden.core;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.List;

final class ZombieParent implements AutoCloseable {

  private static final String NEVER_REAPS = "$| = 1; my $c = fork(); die $! unless defined $c;"
      + " if (!$c) { $SIG{TERM} = sub { exit 0 }; sleep 60; exit 0 } print qq($c\\n); sleep 60;";

  private final Process parent;
  private final long child;

  private ZombieParent(Process parent, long child) {
    this.parent = parent;
    this.child = child;
  }

  static ZombieParent start() throws IOException {
    Process parent = TestProcesses.start(List.of("/usr/bin/perl", "-e", NEVER_REAPS));
    BufferedReader reader = new BufferedReader(new InputStreamReader(parent.getInputStream(), StandardCharsets.US_ASCII));
    String line = reader.readLine();
    if (line == null) {
      parent.destroyForcibly();
      throw new IOException("the parent that never reaps printed no child pid");
    }
    long child = Long.parseLong(line.strip());
    if (child <= 1) {
      parent.destroyForcibly();
      throw new IOException("the parent that never reaps printed pid " + child);
    }
    return new ZombieParent(parent, child);
  }

  long child() {
    return child;
  }

  Process childProcess() {
    return new ProcessUnderAnotherPid(parent, child);
  }

  @Override
  public void close() {
    parent.destroyForcibly();
  }
}
