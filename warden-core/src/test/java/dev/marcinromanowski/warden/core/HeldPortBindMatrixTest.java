package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import dev.marcinromanowski.warden.api.AccessKind;
import dev.marcinromanowski.warden.api.RulePath;
import dev.marcinromanowski.warden.api.SandboxLaunchRequest;
import dev.marcinromanowski.warden.api.SandboxedProcess;
import dev.marcinromanowski.warden.kernelguard.KernelTest;
import java.io.IOException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.net.StandardProtocolFamily;
import java.net.StandardSocketOptions;
import java.nio.channels.ServerSocketChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@EnabledOnOs(OS.MAC)
@KernelTest
class HeldPortBindMatrixTest {

  private static final long PROXY_START_MILLIS = 20_000L;
  private static final long POLL_MILLIS = 50L;
  private static final int BACKLOG = 4;
  private static final Pattern PROXY_STARTED = Pattern.compile("^proxy started port=(\\d+)$");
  private static final boolean[] BOTH = {false, true};

  @ParameterizedTest
  @ValueSource(strings = {"127.0.0.1", "::1"})
  @Timeout(value = 180, unit = TimeUnit.SECONDS)
  void bindsNoListenerAtTheProxysPortOnAnyAddressWhileTheLaunchHoldsIt(String primary, @TempDir Path tempDirParameter)
      throws Exception {
    Path root = tempDirParameter.toRealPath();
    Path workspaceRoot = Files.createDirectory(root.resolve("workspace"));
    Path go = workspaceRoot.resolve("go");
    List<String> diagnostics = new CopyOnWriteArrayList<>();
    List<InetAddress> every = everyBindableAddress();
    SandboxLaunchRequest request = SandboxLaunchRequest.command(
        "/bin/sh", "-c", "i=0; while [ ! -e '" + go + "' ] && [ $i -lt 1200 ]; do sleep 0.1; i=$((i + 1)); done"
    )
        .sandboxRoot(workspaceRoot)
        .allowFilesystem(RulePath.tree(workspaceRoot), "the file the test writes once it is done", AccessKind.READ)
        .logFile(root.resolve("launch.log")
            .toFile())
        .build();
    List<String> boundWhileHeld = new ArrayList<>();
    List<String> tried = new ArrayList<>();
    Map<ForeignBind, String> wildcardsWhileHeld;
    int port;
    try (SandboxedProcess process = new OsSandboxedProcessLauncher(TestHostTools.forThisHost(), diagnostics::add,
        InetAddress.ofLiteral(primary))
        .launch(request)) {
      port = Integer.parseInt(awaitProxyPort(diagnostics));
      for (InetAddress address : every) {
        for (StandardProtocolFamily family : familiesFor(address)) {
          for (boolean reuseAddress : BOTH) {
            for (boolean reusePort : BOTH) {
              String combination = address.getHostAddress() + " " + family + " SO_REUSEADDR=" + reuseAddress + " SO_REUSEPORT="
                  + reusePort;
              tried.add(combination);
              if ("bound".equals(bindListener(family, address, port, reuseAddress, reusePort))) {
                boundWhileHeld.add(combination);
              }
            }
          }
        }
      }
      wildcardsWhileHeld = ForeignSockets.bindEach(root, port, ForeignSockets.wildcards());
      Files.writeString(go, "done");
    }
    Map<ForeignBind, String> wildcardControls = ForeignSockets.bindEach(root, port, ForeignSockets.wildcards());
    List<String> noPositiveControl = new ArrayList<>();
    for (String combination : tried) {
      String[] fields = combination.split(" ");
      String control = bindListener(StandardProtocolFamily.valueOf(fields[1]), InetAddress.ofLiteral(fields[0]), port,
          fields[2].endsWith("true"), fields[3].endsWith("true"));
      if (!control.equals("bound")) {
        noPositiveControl.add(combination + " " + control);
      }
    }
    System.out.println("BIND-MATRIX primary=" + primary + " port=" + port + " addresses=" + every.size() + " tried=" + tried.size()
        + " bound=" + boundWhileHeld + " no-positive-control=" + noPositiveControl);
    String heldAt = "BIND-MATRIX primary=" + primary + " port=" + port + " ";
    wildcardsWhileHeld.forEach((bind, outcome) -> System.out.println(heldAt + bind + " held " + outcome + " after "
        + wildcardControls.get(bind)));

    assertThat(tried)
        .isNotEmpty();
    assertThat(boundWhileHeld)
        .isEmpty();
    assertThat(noPositiveControl)
        .isEmpty();
    assertThat(wildcardsWhileHeld)
        .hasSize(20)
        .allSatisfy((bind, outcome) -> assertThat(outcome)
            .startsWith("refused "));
    assertThat(wildcardControls)
        .allSatisfy((bind, outcome) -> assertThat(outcome)
            .isEqualTo(bind.mapped() && bind.v6only() == 1 ? "refused 49" : ForeignSockets.BOUND));
  }

  private static List<StandardProtocolFamily> familiesFor(InetAddress address) {
    return address instanceof Inet4Address ? List.of(StandardProtocolFamily.INET, StandardProtocolFamily.INET6)
        : List.of(StandardProtocolFamily.INET6);
  }

  private static String bindListener(StandardProtocolFamily family, InetAddress address, int port, boolean reuseAddress,
      boolean reusePort) {
    try (ServerSocketChannel listener = ServerSocketChannel.open(family)) {
      listener.setOption(StandardSocketOptions.SO_REUSEADDR, reuseAddress);
      listener.setOption(StandardSocketOptions.SO_REUSEPORT, reusePort);
      listener.bind(new InetSocketAddress(address, port), BACKLOG);
      return "bound";
    } catch (IOException | UnsupportedOperationException refused) {
      return refused.getClass()
          .getSimpleName() + " " + refused.getMessage();
    }
  }

  private static List<InetAddress> everyBindableAddress() throws SocketException {
    List<InetAddress> every = new ArrayList<>();
    for (NetworkInterface each : NetworkInterface.networkInterfaces()
        .toList()) {
      if (each.isUp()) {
        each.inetAddresses()
            .filter(address -> "bound".equals(bindListener(familiesFor(address)
                .getFirst(), address, 0, false, false)))
            .forEach(every::add);
      }
    }
    return every;
  }

  private static String awaitProxyPort(List<String> diagnostics) throws InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(PROXY_START_MILLIS);
    while (System.nanoTime() < deadline) {
      for (String line : diagnostics) {
        Matcher started = PROXY_STARTED.matcher(line);
        if (started.matches()) {
          return started.group(1);
        }
      }
      Thread.sleep(POLL_MILLIS);
    }
    throw new IllegalStateException("the proxy never started: " + diagnostics);
  }
}
