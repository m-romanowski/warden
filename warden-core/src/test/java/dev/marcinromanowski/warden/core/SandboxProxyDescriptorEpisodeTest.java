package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class SandboxProxyDescriptorEpisodeTest {

  private static final int DESCRIPTOR_LIMIT = 256;
  private static final int UNBOUNDED_LIMIT = 10_240;
  private static final String WARDEN_PACKAGE = "dev.marcinromanowski.warden.";
  private static final Pattern CLASS_LOAD = Pattern.compile("^\\[(\\d+)ms] (\\S+) source: (.*)$");
  private static final Map<String, String> ANSWERS = answers();
  private static final int MARGIN = SessionBudget.REFUSING;
  private static final String ENDED_INSIDE = "end inside a head";
  private static final Map<String, String> ENDED_INSIDE_LINES = Map.of(
      "no answer", "HTTP GET http://allowed.example/ failed-without-answer the client's connection ended",
      "HTTP/1.1 400 Bad Request", "HTTP GET http://allowed.example/ refused=400 Early EOF"
  );
  private static final List<String> PATH_LINES = List.of(
      "HTTP GET http://denied.example/ decision=DENY",
      "HTTP GET http://allowed.example/ decision=ALLOW",
      "CONNECT allowed.example:443 decision=ALLOW",
      "HTTP GET http://bad.example:99999/ refused=400 Bad port",
      "HTTP GET http://dead.example/ decision=ALLOW",
      "HTTP GET http://dead.example/ refused=502 connection refused",
      "HTTP GET http://ask-yes.example/ decision=ALLOW",
      "HTTP GET http://ask-never.example/ decision=DENY",
      "HTTP GET http://error.example/ decision=ALLOW",
      "HTTP GET http://error.example/ refused=502 the exchange failed"
  );

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  @Timeout(value = 5, unit = TimeUnit.MINUTES)
  void answersEveryConnectionPathWithItsLineAfterTheProxyRanOutOfDescriptors(ProxyConnector connector, @TempDir Path directory)
      throws Exception {
    try (ProxyEpisode episode = ProxyEpisode.start(connector, directory, javaOptions(directory, false), DESCRIPTOR_LIMIT)) {
      boolean reachedTheLimit = episode.runOutOfDescriptors(DESCRIPTOR_LIMIT);
      Map<String, String> answered = driveEveryPath(episode);
      String endedInside = answered.remove(ENDED_INSIDE);
      List<String> expectedLines = lines(ENDED_INSIDE_LINES.getOrDefault(endedInside, "no line for " + endedInside));

      assertThat(episode.failures())
          .isEmpty();
      assertThat(reachedTheLimit)
          .isTrue();
      assertThat(answered)
          .containsExactlyEntriesOf(ANSWERS);
      assertThat(ENDED_INSIDE_LINES)
          .containsKey(endedInside);
      assertThat(withoutStartAndStop(episode.awaitLines(expectedLines)))
          .containsExactlyInAnyOrderElementsOf(expectedLines);
    }
  }

  @ParameterizedTest
  @EnumSource(ProxyConnector.class)
  @Timeout(value = 5, unit = TimeUnit.MINUTES)
  void loadsNoWardenClassFromItsFileOnceTheProxyStarted(ProxyConnector connector, @TempDir Path directory) throws Exception {
    long proxyStarted;
    try (ProxyEpisode episode = ProxyEpisode.start(connector, directory, javaOptions(directory, true), UNBOUNDED_LIMIT)) {
      proxyStarted = episode.proxyStartedUptimeMillis();
      Map<String, String> answered = driveEveryPath(episode);
      episode.awaitLines(lines(ENDED_INSIDE_LINES.getOrDefault(answered.get(ENDED_INSIDE), "")));
    }

    assertThat(wardenClassesFromTheirFilesAfter(directory.resolve("class-load.log"), proxyStarted))
        .isEmpty();
  }

  private static List<String> javaOptions(Path directory, boolean logsClassLoads) {
    List<String> options = new ArrayList<>(List.of(
        "-XX:-MaxFDLimit",
        "-Xlog:exceptions=info:stdout",
        "-Djava.io.tmpdir=" + System.getProperty("java.io.tmpdir"),
        "-D" + SandboxNetworkAskTimeoutConfiguration.TIMEOUT_SECONDS_PROPERTY + "=1"
    ));
    if (logsClassLoads) {
      options.add("-Xlog:class+load=info:file=" + directory.resolve("class-load.log") + ":uptimemillis");
    }
    return options;
  }

  private static Map<String, String> driveEveryPath(ProxyEpisode episode) {
    Map<String, String> answered = new LinkedHashMap<>();
    answered.put("denied forward", episode.answer(forward("denied.example"), false));
    answered.put("allowed forward", episode.answer(forward("allowed.example"), false));
    answered.put("tunnel", episode.tunnel("CONNECT allowed.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\n\r\n"));
    answered.put("head refused", episode.answer(forward("bad.example:99999"), false));
    answered.put(ENDED_INSIDE, episode.answer("GET http://allowed.example/ HTTP/1.1\r\nHost: allo", true));
    answered.put("dead upstream", episode.answer(forward("dead.example"), false));
    answered.put("answered ask", episode.answer(forward("ask-yes.example"), false));
    answered.put("timed-out ask", episode.answer(forward("ask-never.example"), false));
    answered.put("lookup error", episode.answer(forward("error.example"), false));
    answered.put("past the bound", String.join(", ", episode.refusedPastTheBound(MARGIN)));
    return answered;
  }

  private static Map<String, String> answers() {
    Map<String, String> answers = new LinkedHashMap<>();
    answers.put("denied forward", "HTTP/1.1 403 Forbidden");
    answers.put("allowed forward", "HTTP/1.1 200 OK");
    answers.put("tunnel", "HTTP/1.1 200 OK then the end");
    answers.put("head refused", "HTTP/1.1 400 Bad Request");
    answers.put("dead upstream", "HTTP/1.1 502 Bad Gateway");
    answers.put("answered ask", "HTTP/1.1 200 OK");
    answers.put("timed-out ask", "HTTP/1.1 403 Forbidden");
    answers.put("lookup error", "HTTP/1.1 502 Bad Gateway");
    List<String> pastTheBound = new ArrayList<>(List.of("HTTP/1.1 200 OK"));
    pastTheBound.addAll(Collections.nCopies(1 + MARGIN, "HTTP/1.1 503 Service Unavailable"));
    pastTheBound.add("no answer");
    answers.put("past the bound", String.join(", ", pastTheBound));
    return answers;
  }

  private static List<String> lines(String endedInsideLine) {
    List<String> lines = new ArrayList<>(PATH_LINES);
    lines.add(endedInsideLine);
    lines.add("HTTP GET http://allowed.example/ decision=ALLOW");
    lines.add("refused=connection-cap served=1 refusing=1");
    for (int refusing = 1; refusing <= MARGIN; refusing++) {
      lines.add("refused=connection-cap served=1 refusing=" + refusing);
    }
    lines.add("closed-at-accept=1");
    return List.copyOf(lines);
  }

  private static String forward(String authority) {
    return "GET http://" + authority + "/ HTTP/1.1\r\nHost: " + authority + "\r\nConnection: close\r\n\r\n";
  }

  private static List<String> withoutStartAndStop(List<String> lines) {
    return lines.stream()
        .filter(line -> !line.startsWith("proxy started ") && !line.startsWith("proxy stopped "))
        .toList();
  }

  private static List<String> wardenClassesFromTheirFilesAfter(Path log, long proxyStartedMillis) throws IOException {
    try (Stream<String> loads = Files.lines(log)) {
      return loads.map(CLASS_LOAD::matcher)
          .filter(Matcher::matches)
          .filter(load -> Long.parseLong(load.group(1)) >= proxyStartedMillis)
          .filter(load -> load.group(2)
              .startsWith(WARDEN_PACKAGE))
          .filter(load -> load.group(3)
              .startsWith("file:") || load.group(3)
              .startsWith("jar:"))
          .filter(load -> !load.group(3)
              .contains("/classes/java/test/"))
          .map(load -> load.group(2) + " " + load.group(3))
          .toList();
    }
  }
}
