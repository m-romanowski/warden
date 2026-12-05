package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class EndedConnectionsHeapTest {

  private static final int HELD_BYTES_PER_ENDED_CONNECTION = 1024;
  private static final int HELD_BYTES_PER_SILENT_CLIENT = 64 * 1024;
  private static final int HELD_BYTES_BY_ITS_CLIENT_SOCKET = 4 * 1024;
  private static final int FIN_SHARE_STILL_IN_TIME_WAIT = 10;
  private static final String LINUX_TIME_WAIT = "06";

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void holdsNoMoreThanaKilobyteForaConnectionThatHasEnded(ProxyConnector connector) throws Exception {
    String[] words = words("ended", connector);

    assertThat(words[0])
        .isEqualTo("held");
    assertThat(Long.parseLong(words[1]))
        .isLessThan(HELD_BYTES_PER_ENDED_CONNECTION);
  }

  @Test
  void endsItsTcpClientsWithaFinThatLeavesTheProxysSideInTimeWait() throws Exception {
    String[] words = words("ended", ProxyConnector.TCP);

    assertThat(timeWaitsOn(Integer.parseInt(words[5])))
        .isGreaterThanOrEqualTo(Integer.parseInt(words[3]) / FIN_SHARE_STILL_IN_TIME_WAIT);
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void keepsAnsweringInaBoundedHeapWhileConnectionsOpenAndEndAtFullSpeed(ProxyConnector connector) throws Exception {
    assertThat(launched("churn", connector))
        .startsWith("answered ")
        .endsWith(" failure null");
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  void givesUpWhatItHoldsForaSilentClientAtTheTimeBoundThoughTheClientStays(ProxyConnector connector) throws Exception {
    String[] words = words("silent", connector);

    assertThat(words[0])
        .isEqualTo("silent");
    assertThat(Long.parseLong(words[1]))
        .isLessThan(HELD_BYTES_PER_SILENT_CLIENT);
    assertThat(Long.parseLong(words[3]))
        .isLessThan(HELD_BYTES_BY_ITS_CLIENT_SOCKET);
  }

  private static long timeWaitsOn(int port) throws IOException, InterruptedException {
    if (System.getProperty("os.name")
        .startsWith("Linux")) {
      String local = String.format(":%04X", port);
      try (Stream<String> lines = Stream.concat(Files.lines(Path.of("/proc/net/tcp")), Files.lines(Path.of("/proc/net/tcp6")))) {
        return lines.filter(line -> inTimeWaitOn(line, local))
            .count();
      }
    }
    String local = "127.0.0.1." + port + " ";
    Process netstat = TestProcesses.start(List.of("netstat", "-an", "-p", "tcp"));
    String states = new String(netstat.getInputStream()
        .readAllBytes(), StandardCharsets.UTF_8);
    assertThat(netstat.waitFor())
        .isZero();
    return states.lines()
        .map(String::strip)
        .filter(line -> line.contains(local) && line.endsWith("TIME_WAIT"))
        .count();
  }

  private static boolean inTimeWaitOn(String procNetLine, String localPortSuffix) {
    String[] fields = procNetLine.trim()
        .split("\\s+");
    return fields.length > 3 && fields[1].endsWith(localPortSuffix) && LINUX_TIME_WAIT.equals(fields[3]);
  }

  private static String[] words(String measure, ProxyConnector connector) throws IOException, InterruptedException {
    String line = launched(measure, connector);
    return line.split(" ");
  }

  private static String launched(String measure, ProxyConnector connector) throws IOException, InterruptedException {
    Process launch = TestProcesses.start(List.of(
        ProcessHandle.current()
            .info()
            .command()
            .orElseThrow(),
        "-Xmx128m", "-XX:+ExitOnOutOfMemoryError", "--enable-native-access=ALL-UNNAMED",
        "-Djava.io.tmpdir=" + System.getProperty("java.io.tmpdir"),
        "-cp", System.getProperty("java.class.path"), EndedConnectionsLaunch.class.getName(), measure, connector.name()
    ));
    String output = new String(launch.getInputStream()
        .readAllBytes(), StandardCharsets.UTF_8);
    assertThat(launch.waitFor() + " " + output)
        .startsWith("0 ");
    return output.lines()
        .reduce((first, last) -> last)
        .orElse("");
  }
}
