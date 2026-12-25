package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.SandboxTimeouts;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;

@EnabledOnOs(OS.MAC)
class SandboxControlPlaneBindGuardRealQueryTest {

  private static final SandboxTimeouts DEFAULTS = SandboxTimeouts.defaults();

  static final String HOLD_IT_ONLY_IN_A_MESSAGE =
      """
      use Socket; use IO::Socket::INET;
      $| = 1;
      sub ptr { return unpack("Q", pack("p", $_[0])) }
      sub send_fd {
        my ($via, $fd) = @_;
        my $byte = "x";
        my $iov = pack("QQ", ptr($byte), 1);
        my $ctl = pack("LllL", 16, 0xffff, 1, $fd);
        my $msg = pack("QLLQllQLl", 0, 0, 0, ptr($iov), 1, 0, ptr($ctl), 16, 0);
        my $sent = syscall(28, fileno($via), $msg, 0);
        die "sendmsg: $!" if $sent < 0;
      }
      my $server = IO::Socket::INET->new(LocalAddr => "0.0.0.0", LocalPort => $ARGV[0], Listen => 5, ReuseAddr => 1) or die "bind: $!";
      socketpair(my $a, my $b, AF_UNIX, SOCK_STREAM, 0) or die "socketpair: $!";
      send_fd($a, fileno($server));
      close($server);
      print "listening\n";
      sleep 60;
      """;
  private static final String HOLD_IT_BEHIND_MANY_DESCRIPTORS =
      """
      use IO::Socket::INET; use POSIX;
      $| = 1;
      my $server = IO::Socket::INET->new(LocalAddr => $ARGV[1], LocalPort => $ARGV[0], Listen => 5, ReuseAddr => 1) or die "bind: $!";
      my @kept;
      for (1 .. 6000) { push @kept, POSIX::dup(fileno($server)) // die "dup: $!"; }
      print "listening\n";
      sleep 60;
      """;

  private static final String HOLD_THOUSANDS_OF_SOCKETS =
      """
      use IO::Socket::INET; use Socket;
      $| = 1;
      my $server = IO::Socket::INET->new(LocalAddr => "0.0.0.0", LocalPort => $ARGV[0], Listen => 5, ReuseAddr => 1) or die "bind: $!";
      my @kept;
      for (1 .. 6000) { socket(my $s, AF_INET, SOCK_STREAM, 0) or die "socket: $!"; push @kept, $s; }
      print "listening\n";
      sleep 60;
      """;

  private Process holder;

  @AfterEach
  void stopTheHolder() throws InterruptedException {
    if (holder != null) {
      holder.destroyForcibly();
      holder.waitFor(10, TimeUnit.SECONDS);
    }
  }

  @Test
  void wildcardListenerHeldOnlyInUnixSocketMessageCostsTheProcess() throws Exception {
    int port = freePort();
    holder = holding(HOLD_IT_ONLY_IN_A_MESSAGE, String.valueOf(port));
    List<String> reported = new CopyOnWriteArrayList<>();

    try (SessionBindGuard guard = SessionBindGuard.start(holder, port, holder::destroyForcibly, reported::add,
        TestHostTools.netstat(DEFAULTS),
        DEFAULTS)) {
      assertThat(holder.waitFor(10, TimeUnit.SECONDS))
          .isTrue();
    }
  }

  @Test
  void wildcardListenerBehindManyDescriptorsCostsTheProcessWithinPolls() throws Exception {
    int port = freePort();
    holder = holding(HOLD_IT_BEHIND_MANY_DESCRIPTORS, String.valueOf(port), "0.0.0.0");
    List<String> reported = new CopyOnWriteArrayList<>();

    try (SessionBindGuard guard = SessionBindGuard.start(holder, port, holder::destroyForcibly, reported::add,
        TestHostTools.netstat(DEFAULTS),
        DEFAULTS)) {
      assertThat(holder.waitFor(10, TimeUnit.SECONDS))
          .isTrue();
    }
  }

  @Test
  void loopbackListenerBehindManyDescriptorsRunsOn() throws Exception {
    int port = freePort();
    holder = holding(HOLD_IT_BEHIND_MANY_DESCRIPTORS, String.valueOf(port), "127.0.0.1");
    List<String> reported = new CopyOnWriteArrayList<>();

    try (SessionBindGuard guard = SessionBindGuard.start(holder, port, holder::destroyForcibly, reported::add,
        TestHostTools.netstat(DEFAULTS),
        DEFAULTS)) {
      assertThat(holder.waitFor(8, TimeUnit.SECONDS))
          .isFalse();
    }

    assertThat(reported)
        .isEmpty();
  }

  @Test
  @Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
  void consumerBlockedOnTheFirstFailureReportHoldsTheSessionsCloseWhileTheGuardStillDestroysAtItsBlindLimit() throws Exception {
    int port = freePort();
    holder = TestProcesses.start(List.of("/bin/sleep", "60"));
    CountDownLatch release = new CountDownLatch(1);

    SessionBindGuard guard = SessionBindGuard.start(holder, port, holder::destroyForcibly, message -> {
      try {
        release.await();
      } catch (InterruptedException _) {
        Thread.currentThread()
            .interrupt();
      }
    }, askedPort -> {
      throw new IOException("no query can run");
    }, Duration.ofMillis(50), Duration.ofMillis(500));
    try {
      assertThat(holder.waitFor(10, TimeUnit.SECONDS))
          .isTrue();
      Thread close = Thread.ofPlatform()
          .daemon()
          .start(guard::close);

      assertThat(close.join(Duration.ofMillis(500)))
          .isFalse();

      release.countDown();
      assertThat(close.join(Duration.ofSeconds(5)))
          .isTrue();
    } finally {
      release.countDown();
      guard.close();
    }
  }

  @Test
  void queryOverThousandsOfSocketsAnswersInsideItsTimeoutAndStillSeesTheListener() throws Exception {
    int port = freePort();
    holder = holding(HOLD_THOUSANDS_OF_SOCKETS, String.valueOf(port));

    assertThat(TestHostTools.netstat(DEFAULTS).listeningOn(port))
        .containsExactly(new PortListener("*"));
  }

  private static int freePort() throws IOException {
    try (ServerSocket probe = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
      return probe.getLocalPort();
    }
  }

  private static Process holding(String script, String... arguments) throws IOException {
    List<String> command = new ArrayList<>(List.of("/bin/sh", "-c", "ulimit -n 8000; exec /usr/bin/perl -e \"$0\" \"$@\"", script));
    command.addAll(List.of(arguments));
    Process process = TestProcesses.start(command);
    assertThat(new BufferedReader(new InputStreamReader(process.getInputStream(), StandardCharsets.US_ASCII))
        .readLine())
        .isEqualTo("listening");
    return process;
  }
}
