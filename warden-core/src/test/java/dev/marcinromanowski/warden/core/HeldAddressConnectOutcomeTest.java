package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.NetworkRule;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.net.ConnectException;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@KernelTest
class HeldAddressConnectOutcomeTest {

  private static final int CONNECT_MILLIS = 3_000;
  private static final Duration HOST_BOUND = Duration.ofSeconds(3);
  private static final int CHILD_CONNECT_SECONDS = 5;
  private static final Duration CHILD_TIMEOUT = Duration.ofSeconds(120);
  private static final List<NetworkRule> EVERY_HOST = List.of(NetworkRule.allowHost("*", "every host"));
  private static final String REFUSED = EveryAddressAttempts.REFUSED;
  private static final String TIMED_OUT = EveryAddressAttempts.TIMED_OUT;
  private static final String HELD_OUTCOME = CurrentPlatform.current()
      .startsWith("darwin") ? TIMED_OUT : REFUSED;
  private static final int UNCONFIGURED_FIRST = 250;
  private static final int UNCONFIGURED_LAST = 254;

  @Test
  @Timeout(value = 120, unit = TimeUnit.SECONDS)
  void meetsTheKernelsAnswerFromTheHostAtEveryAddressTheProxyHolds() throws Exception {
    InetAddress primary = InetAddress.getLoopbackAddress();
    List<InetAddress> held = new ArrayList<>();
    for (InetAddress address : everyBindableAddress()) {
      if (!address.equals(primary)) {
        held.add(address);
      }
    }
    List<String> outcomes = new ArrayList<>();
    String primaryOutcome;
    String closedOutcome;
    int heldAddresses;
    try (SandboxProxyServer proxy = SandboxProxyServer.startOnLoopback(primary, EVERY_HOST, Optional.empty(), "held-connect",
        line -> Thread.onSpinWait(), NowhereResolver.resolver(), SandboxProxyServer.newServer())) {
      heldAddresses = proxy.heldAddresses();
      closedOutcome = connect(primary, closedPortOn(primary));
      List<InetSocketAddress> targets = new ArrayList<>(List.of(new InetSocketAddress(primary, proxy.port())));
      held.forEach(each -> targets.add(new InetSocketAddress(each, proxy.port())));
      try (HostAttempts attempts = EveryAddressAttempts.connectAll(targets, HOST_BOUND)) {
        primaryOutcome = attempts.outcomes()
            .getFirst();
        for (int each = 0; each < held.size(); each++) {
          outcomes.add(held.get(each)
              .getHostAddress() + " " + attempts.outcomes()
              .get(each + 1));
        }
      }
    }
    outcomes.forEach(line -> System.out.println("HELD-CONNECT " + line));
    System.out.println("HELD-CONNECT primary " + primaryOutcome + " closed port " + closedOutcome + " held " + heldAddresses);

    assertThat(heldAddresses)
        .isEqualTo(held.size() + HeldWildcards.ON_THIS_PLATFORM);
    assertThat(primaryOutcome)
        .startsWith("connected");
    assertThat(closedOutcome)
        .startsWith(REFUSED);
    assertThat(outcomes)
        .isNotEmpty()
        .allMatch(line -> line.contains(" " + HELD_OUTCOME + " "));
  }

  @Test
  @EnabledOnOs(OS.MAC)
  @Timeout(value = 300, unit = TimeUnit.SECONDS)
  void meetsaDropFromaSandboxedChildAtEveryAddressTheProxyHolds(@TempDir Path tempDirParameter) throws Exception {
    Path root = tempDirParameter.toRealPath();
    final Path workspaceRoot = Files.createDirectory(root.resolve("workspace"));
    final Path logFile = root.resolve("launch.log");
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    InetAddress primary = InetAddress.getLoopbackAddress();
    List<String> heldTargets = new ArrayList<>();
    for (InetAddress address : everyBindableAddress()) {
      if (!address.equals(primary)) {
        heldTargets.add(authority(address));
      }
    }
    List<String> spellings = spellingsMappedOntoHeldAddresses();
    List<String> targets = new ArrayList<>(List.of(authority(primary)));
    targets.addAll(heldTargets);
    targets.addAll(spellings);
    SandboxLaunchRequest request = SandboxLaunchRequest.command(
        "/bin/sh", "-c",
        "P=${http_proxy##*:}; P=${P%%/*}; " + EveryAddressAttempts.concurrentCurls("CHILD", targets, CHILD_CONNECT_SECONDS)
    )
        .sandboxRoot(workspaceRoot)
        .allowFilesystem(RulePath.tree(workspaceRoot), "the child's own workspace", AccessKind.READ)
        .logFile(logFile.toFile())
        .build();
    String output;
    try (SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), diagnostics::add)
        .launch(request)) {
      boolean finished = process.waitFor(CHILD_TIMEOUT);
      output = Files.readString(logFile);
      assertThat(new LaunchCompletion(finished, output))
          .hasFieldOrPropertyWithValue("finished", true);
    }
    List<ChildAttempt> attempts = EveryAddressAttempts.childAttempts(output);
    attempts.forEach(attempt -> System.out.println("CHILD-CONNECT " + attempt));

    assertThat(attempts)
        .extracting(ChildAttempt::target)
        .containsExactlyInAnyOrderElementsOf(targets);
    assertThat(attempts)
        .filteredOn(attempt -> attempt.target()
            .equals(authority(primary)))
        .singleElement()
        .matches(ChildAttempt::answered);
    assertThat(attempts)
        .filteredOn(attempt -> heldTargets.contains(attempt.target()))
        .hasSize(heldTargets.size())
        .isNotEmpty()
        .allMatch(ChildAttempt::dropped);
    assertThat(attempts)
        .filteredOn(attempt -> spellings.contains(attempt.target()))
        .allMatch(attempt -> attempt.answered() || attempt.neverConnected());
  }

  static List<String> spellingsMappedOntoHeldAddresses() throws IOException {
    List<String> spellings = new ArrayList<>(List.of("[::]", "0.0.0.0", "[::ffff:127.0.0.1]"));
    for (int last = UNCONFIGURED_FIRST; last <= UNCONFIGURED_LAST; last++) {
      InetAddress candidate = InetAddress.ofLiteral("127.0.0." + last);
      if (NetworkInterface.getByInetAddress(candidate) == null) {
        spellings.add(candidate.getHostAddress());
        break;
      }
    }
    return spellings;
  }

  private static String connect(InetAddress address, int port) {
    long started = System.nanoTime();
    try (Socket socket = new Socket()) {
      socket.connect(new InetSocketAddress(address, port), CONNECT_MILLIS);
      return "connected " + elapsed(started);
    } catch (ConnectException refused) {
      return REFUSED + " " + elapsed(started);
    } catch (SocketTimeoutException timedOut) {
      return TIMED_OUT + " " + elapsed(started);
    } catch (IOException other) {
      return other.getClass()
          .getSimpleName() + " " + other.getMessage() + " " + elapsed(started);
    }
  }

  private static String elapsed(long started) {
    return TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started) + "ms";
  }

  private static int closedPortOn(InetAddress address) throws IOException {
    try (ServerSocket probe = new ServerSocket(0, 1, address)) {
      return probe.getLocalPort();
    }
  }

  private static List<InetAddress> everyBindableAddress() throws IOException {
    List<InetAddress> every = new ArrayList<>();
    for (NetworkInterface each : NetworkInterface.networkInterfaces()
        .toList()) {
      if (each.isUp()) {
        for (InetAddress address : each.inetAddresses()
            .toList()) {
          if (bindsAtAll(address)) {
            every.add(address);
          }
        }
      }
    }
    return every;
  }

  private static boolean bindsAtAll(InetAddress address) {
    try (ServerSocket probe = new ServerSocket()) {
      probe.bind(new InetSocketAddress(address, 0));
      return true;
    } catch (IOException unbindable) {
      return false;
    }
  }

  private static String authority(InetAddress address) {
    String spelled = address.getHostAddress()
        .replace("%", "%25");
    return address instanceof Inet6Address ? "[" + spelled + "]" : spelled;
  }
}
