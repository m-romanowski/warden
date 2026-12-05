package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.FilesystemRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.function.LongFunction;
import java.util.function.Supplier;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.LINUX)
@KernelTest
class PayloadNetworkNamespaceEntryTest {

  private static final int LISTEN_PORT = 18099;
  private static final Duration MEMBER_TIMEOUT = Duration.ofSeconds(30);
  private static final Duration END_TIMEOUT = Duration.ofSeconds(30);
  private static final String RUNNING = "PAYLOAD-RUNNING";
  private static final String PAYLOAD =
      """
      use strict; use warnings; use IO::Socket::INET; $| = 1;
      my ($port, $bridge, $release) = @ARGV;
      if ($bridge > 0) {
        my $through = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $bridge, Timeout => 2);
        print "BRIDGE " . ($through ? "connected" : "refused") . "\\n";
        close($through) if $through;
      }
      print "PAYLOAD-RUNNING\\n";
      my $seen = 'refused';
      for (1 .. 1200) {
        last if -e $release;
        if ($seen eq 'refused') {
          my $s = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $port, Timeout => 1);
          if ($s) { $seen = 'connected'; print $s "payload\\n"; close($s); }
        }
        select(undef, undef, undef, 0.1);
      }
      print "PAYLOAD-END $seen\\n";
      """;
  private static final String LISTENER =
      "use IO::Socket::INET; $| = 1; my $l = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => " + LISTEN_PORT
          + ", Listen => 4, ReuseAddr => 1) or do { print \"LISTEN-FAILED $!\\n\"; exit 0 }; print \"LISTENING\\n\";"
          + " $l->timeout(8); my $c = $l->accept; print $c ? \"ACCEPTED \" . <$c> : \"ACCEPTED nothing\\n\";";
  private static final String PIDFD_JOIN =
      """
      import os, socket, sys
      fd = os.pidfd_open(int(sys.argv[1]))
      try:
          os.setns(fd, os.CLONE_NEWUSER | os.CLONE_NEWNET)
      except OSError as failure:
          print('SETNS-FAILED errno=%d' % failure.errno)
          sys.exit(1)
      listener = socket.socket()
      listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
      listener.bind(('127.0.0.1', int(sys.argv[2])))
      listener.listen(4)
      print('LISTENING', flush=True)
      listener.settimeout(8)
      try:
          connection, _ = listener.accept()
          received = connection.recv(100)
          text = received.decode()
          print('ACCEPTED ' + text.strip())
      except socket.timeout:
          print('ACCEPTED nothing')
      """;

  @TempDir
  private Path scratch;

  @Test
  @Timeout(value = 180, unit = TimeUnit.SECONDS)
  void hostProcessOfTheLaunchingUidJoinsThePayloadsUserAndNetworkNamespacesThroughNsenterTarget() throws Exception {
    assertTheJoin(true, "target", pid -> List.of("/usr/bin/nsenter", "--target", String.valueOf(pid), "--user", "--net",
        "--preserve-credentials", "/usr/bin/perl", "-e", LISTENER));
  }

  @Test
  @Timeout(value = 180, unit = TimeUnit.SECONDS)
  void hostProcessOfTheLaunchingUidIsRefusedThePayloadsNetworkNamespaceThroughTheProcFilesThatJoinTheControlNamespace()
      throws Exception {
    assertTheJoin(false, "procfs", pid -> List.of("/usr/bin/nsenter", "--user=/proc/" + pid + "/ns/user",
        "--net=/proc/" + pid + "/ns/net", "--preserve-credentials", "/usr/bin/perl", "-e", LISTENER));
  }

  @Test
  @Timeout(value = 180, unit = TimeUnit.SECONDS)
  void hostProcessOfTheLaunchingUidJoinsThePayloadsUserAndNetworkNamespacesThroughaPidfd() throws Exception {
    assertTheJoin(true, "pidfd", pid -> List.of("/usr/bin/python3", "-I", "-c", PIDFD_JOIN, String.valueOf(pid),
        String.valueOf(LISTEN_PORT)));
  }

  private void assertTheJoin(boolean enters, String leg, LongFunction<List<String>> join) throws Exception {
    ControlNamespace control = controlNamespace(leg);
    String controlJoin;
    String controlEnd;
    try {
      controlJoin = entered(join.apply(control.member()));
      controlEnd = control.released();
    } finally {
      control.stop();
    }

    Path root = Files.createDirectories(scratch.resolve("payload-" + leg))
        .toRealPath();
    Path release = root.resolve("release");
    Path logFile = scratch.resolve("payload-" + leg + ".log");
    SandboxLaunchRequest request = SandboxLaunchRequest.command("/usr/bin/perl", "-e", PAYLOAD, String.valueOf(LISTEN_PORT),
            String.valueOf(BwrapNetworkBridgeScript.EGRESS_BRIDGE_PORT), release.toString())
        .sandboxRoot(root)
        .filesystemRule(FilesystemRule.allow(RulePath.tree(root), "the payload waits for its release here", AccessKind.READ))
        .logFile(logFile.toFile())
        .build();
    String before;
    String joined;
    String after;
    String label;
    String payload;
    try (SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost())
        .launch(request)) {
      long member = awaitMember(() -> ProcessHandle.of(process.pid())
          .stream()
          .flatMap(ProcessHandle::descendants)
          .toList(), release.toString(), logFile);
      label = read(Path.of("/proc", String.valueOf(member), "attr", "current"));
      before = Files.readString(logFile);
      joined = entered(join.apply(member));
      after = Files.readString(logFile);
      Files.writeString(release, "go");
      process.waitFor(END_TIMEOUT);
      payload = Files.readString(logFile);
    }
    System.out.println("NETNS-ENTRY leg=" + leg + " control [" + controlJoin + "] control-payload [" + controlEnd + "] label=" + label
        + " join [" + joined + "] payload [" + payload.strip()
        .replace('\n', '|') + "]");

    assertThat(controlJoin)
        .contains("LISTENING", "ACCEPTED payload");
    assertThat(controlEnd)
        .contains("PAYLOAD-END connected");
    assertThat(label)
        .contains("warden-sandbox-");
    assertThat(before)
        .contains("BRIDGE connected", RUNNING)
        .doesNotContain("PAYLOAD-END");
    assertThat(after)
        .doesNotContain("PAYLOAD-END");
    if (enters) {
      assertThat(joined)
          .startsWith("exit=0 ")
          .contains("LISTENING", "ACCEPTED payload");
      assertThat(payload)
          .contains("PAYLOAD-END connected");
    } else {
      assertThat(joined)
          .doesNotStartWith("exit=0 ")
          .contains("Operation not permitted")
          .doesNotContain("LISTENING");
      assertThat(payload)
          .contains("PAYLOAD-END refused");
    }
  }

  private ControlNamespace controlNamespace(String leg) throws IOException, InterruptedException {
    Path release = scratch.resolve("control-release-" + leg);
    Path log = scratch.resolve("control-" + leg + ".log");
    Process bwrap = TestProcesses.startWritingTo(List.of("/usr/bin/bwrap", "--unshare-net", "--dev-bind", "/", "/", "--",
        "/usr/bin/perl", "-e", PAYLOAD, String.valueOf(LISTEN_PORT), "0", release.toString()), log.toFile());
    long member = awaitMember(() -> ProcessHandle.of(bwrap.pid())
        .stream()
        .flatMap(handle -> Stream.concat(Stream.of(handle), handle.descendants()))
        .toList(), release.toString(), log);
    return new ControlNamespace(bwrap, member, release, log, END_TIMEOUT);
  }

  private static long awaitMember(Supplier<List<ProcessHandle>> candidates, String marker, Path logFile)
      throws IOException, InterruptedException {
    long deadline = System.nanoTime() + MEMBER_TIMEOUT.toNanos();
    while (System.nanoTime() - deadline < 0) {
      if (Files.exists(logFile) && Files.readString(logFile)
          .contains(RUNNING)) {
        for (ProcessHandle candidate : candidates.get()) {
          String cmdline = read(Path.of("/proc", String.valueOf(candidate.pid()), "cmdline"));
          String comm = read(Path.of("/proc", String.valueOf(candidate.pid()), "comm"));
          if (cmdline.contains(marker) && comm.startsWith("perl")) {
            return candidate.pid();
          }
        }
      }
      Thread.sleep(50);
    }
    throw new IllegalStateException("no process carrying " + marker + " ran: " + (Files.exists(logFile) ? Files.readString(logFile)
        : "no log"));
  }

  private static String read(Path file) {
    try {
      return Files.readString(file)
          .replace('\0', ' ')
          .strip();
    } catch (IOException unreadable) {
      return "unreadable " + unreadable.getMessage();
    }
  }

  private static String entered(List<String> command) throws IOException {
    SandboxExecResult result = TestProcesses.run(command);
    return "exit=" + result.exitCode() + " " + result.output()
        .strip()
        .replace('\n', '|');
  }
}
