package dev.marcinromanowski.warden.core;

import java.io.BufferedReader;
import java.io.Closeable;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.function.LongPredicate;
import java.util.function.Predicate;
import java.util.regex.Pattern;
import java.util.stream.Stream;

final class ProxyEpisode implements Closeable {

  private static final long WAIT_MILLIS = 20_000;
  private static final int READ_MILLIS = 10_000;
  private static final int CONNECT_MILLIS = 2_000;
  private static final long FLOOD_MILLIS = 90_000;
  private static final long POLL_MILLIS = 20;
  private static final long SETTLE_MILLIS = 1_000;
  private static final int FLOOD_SPARE = 64;
  private static final String WARDEN_API_JAR = "warden-api-";
  private static final String SERVED_REQUEST = "GET http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\n\r\n";
  private static final Pattern FAILURE = Pattern.compile("NoClassDefFoundError|LinkageError|ExceptionInInitializerError");

  private final ProxyConnector connector;
  private final Process child;
  private final List<String> output = new CopyOnWriteArrayList<>();
  private final String at;
  private final String boundedAt;
  private final long proxyStartedUptimeMillis;
  private final long baseDescriptors;

  private ProxyEpisode(ProxyConnector connector, Process child) throws InterruptedException {
    this.connector = connector;
    this.child = child;
    Thread.ofPlatform()
        .daemon()
        .start(this::read);
    String[] started = fields(await(line -> line.startsWith("started ")));
    this.at = started[1];
    this.boundedAt = started[2];
    this.baseDescriptors = Long.parseLong(started[3]);
    this.proxyStartedUptimeMillis = Long.parseLong(fields(await(line -> line.startsWith("proxy-started ")))[1]);
  }

  static ProxyEpisode start(ProxyConnector connector, Path directory, List<String> javaOptions, int descriptorLimit)
      throws IOException, InterruptedException {
    List<String> command = new ArrayList<>(List.of("/bin/sh", "-c", "ulimit -n " + descriptorLimit + " && exec \"$0\" \"$@\""));
    command.add(ProcessHandle.current()
        .info()
        .command()
        .orElseThrow());
    command.add("--enable-native-access=ALL-UNNAMED");
    command.addAll(javaOptions);
    command.addAll(List.of("-cp", everyWardenModuleFromItsDirectories(), ProxyEpisodeLaunch.class.getName(), connector.name(),
        directory.toString()));
    return new ProxyEpisode(connector, TestProcesses.start(command));
  }

  long proxyStartedUptimeMillis() {
    return proxyStartedUptimeMillis;
  }

  List<String> lines() {
    return output.stream()
        .filter(line -> line.startsWith("LINE "))
        .map(line -> line.substring("LINE ".length()))
        .toList();
  }

  boolean runOutOfDescriptors(int descriptorLimit) throws IOException, InterruptedException {
    List<Closeable> flood = new ArrayList<>();
    long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(FLOOD_MILLIS);
    boolean reached;
    try {
      while (flood.size() < descriptorLimit + FLOOD_SPARE && System.nanoTime() < deadline
          && !descriptorsReach(count -> count >= descriptorLimit, SETTLE_MILLIS)) {
        long missing = Math.max(1, descriptorLimit - lastCount());
        for (long each = 0; each < missing && System.nanoTime() < deadline; each++) {
          try {
            flood.add(open());
          } catch (IOException refused) {
            Thread.sleep(POLL_MILLIS);
          }
        }
      }
      reached = descriptorsReach(count -> count >= descriptorLimit, SETTLE_MILLIS);
    } finally {
      for (Closeable each : flood) {
        each.close();
      }
    }
    descriptorsReach(count -> count <= baseDescriptors + 8, WAIT_MILLIS);
    return reached;
  }

  List<String> failures() {
    return output.stream()
        .filter(line -> FAILURE.matcher(line)
            .find())
        .toList();
  }

  String answer(String request, boolean endsItsOutput) {
    try (EpisodeConversation conversation = open()) {
      conversation.send(request);
      if (endsItsOutput) {
        conversation.halfClose()
            .close();
      }
      return statusLine(conversation.input());
    } catch (IOException failed) {
      return failed.getClass()
          .getSimpleName();
    }
  }

  String tunnel(String request) {
    try (EpisodeConversation conversation = open()) {
      conversation.send(request);
      final String status = statusLine(conversation.input());
      conversation.send("ping");
      conversation.halfClose()
          .close();
      while (conversation.input()
          .read() >= 0) {
        Thread.onSpinWait();
      }
      return status + " then the end";
    } catch (IOException failed) {
      return failed.getClass()
          .getSimpleName();
    }
  }

  List<String> refusedPastTheBound(int margin) {
    List<String> answers = new ArrayList<>();
    try (EpisodeConversation served = open(boundedAt)) {
      served.send(SERVED_REQUEST);
      answers.add(statusLine(served.input()));
      answers.add(refusal());
      Thread.sleep(SETTLE_MILLIS / 2);
      List<EpisodeConversation> refusing = new ArrayList<>();
      try {
        for (int each = 0; each < margin; each++) {
          EpisodeConversation held = open(boundedAt);
          refusing.add(held);
          answers.add(statusLine(held.input()));
        }
        try (EpisodeConversation past = open(boundedAt)) {
          answers.add(endOf(past.input()));
        }
      } finally {
        for (EpisodeConversation each : refusing) {
          each.close();
        }
      }
    } catch (IOException failed) {
      answers.add(failed.getClass()
          .getSimpleName());
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
      answers.add("interrupted");
    }
    return answers;
  }

  private static String endOf(InputStream input) {
    try {
      return statusLine(input);
    } catch (IOException reset) {
      return "no answer";
    }
  }

  private String refusal() throws IOException {
    try (EpisodeConversation past = open(boundedAt)) {
      return statusLine(past.input());
    }
  }

  List<String> awaitLines(List<String> expected) throws InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(WAIT_MILLIS);
    while (!lines()
        .containsAll(expected) && System.nanoTime() < deadline) {
      Thread.sleep(POLL_MILLIS);
    }
    return lines();
  }

  private EpisodeConversation open() throws IOException {
    return open(at);
  }

  private EpisodeConversation open(String listener) throws IOException {
    if (connector == ProxyConnector.TCP) {
      Socket socket = new Socket();
      try {
        socket.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(), Integer.parseInt(listener)), CONNECT_MILLIS);
        socket.setSoTimeout(READ_MILLIS);
      } catch (IOException unconnected) {
        socket.close();
        throw unconnected;
      }
      return new EpisodeConversation(socket.getInputStream(), socket.getOutputStream(), socket::shutdownOutput, socket);
    }
    SelectingUnixSocket socket = SelectingUnixSocket.connectWithin(Path.of(listener), Duration.ofMillis(CONNECT_MILLIS),
        Duration.ofMillis(READ_MILLIS));
    return new EpisodeConversation(socket.input(), socket.output(), socket::shutdownOutput, socket);
  }

  private static String[] fields(String line) {
    return line.split(" ");
  }

  private static String everyWardenModuleFromItsDirectories() {
    String classPath = System.getProperty("java.class.path");
    return Stream.of(classPath.split(File.pathSeparator))
        .flatMap(ProxyEpisode::asDirectories)
        .reduce((first, next) -> first + File.pathSeparator + next)
        .orElseThrow();
  }

  private static Stream<String> asDirectories(String entry) {
    Path path = Path.of(entry);
    if (!path.getFileName()
        .toString()
        .startsWith(WARDEN_API_JAR)) {
      return Stream.of(entry);
    }
    Path build = path.getParent()
        .getParent();
    return Stream.of(build.resolve("classes/java/main"), build.resolve("resources/main"), build.resolve("generated/class-index"))
        .filter(Files::isDirectory)
        .map(Path::toString);
  }

  private static String statusLine(InputStream input) throws IOException {
    StringBuilder line = new StringBuilder();
    int next;
    while ((next = input.read()) >= 0 && next != '\r' && next != '\n') {
      line.append((char) next);
    }
    return line.isEmpty() ? "no answer" : line.toString();
  }

  private boolean descriptorsReach(LongPredicate reached, long waitMillis) throws InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(waitMillis);
    while (System.nanoTime() < deadline) {
      String sample = lastSample();
      if (!sample.isEmpty() && reached.test(Long.parseLong(sample))) {
        return true;
      }
      Thread.sleep(POLL_MILLIS);
    }
    return false;
  }

  private long lastCount() {
    String sample = lastSample();
    return sample.isEmpty() ? baseDescriptors : Long.parseLong(sample);
  }

  private String lastSample() {
    return output.stream()
        .filter(line -> line.startsWith("fds "))
        .reduce((first, last) -> last)
        .map(line -> line.substring("fds ".length()))
        .orElse("");
  }

  private String await(Predicate<String> wanted) throws InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(WAIT_MILLIS);
    while (System.nanoTime() < deadline) {
      for (String line : output) {
        if (wanted.test(line)) {
          return line;
        }
      }
      Thread.sleep(POLL_MILLIS);
    }
    throw new IllegalStateException("the proxy child never started: " + output);
  }

  private void read() {
    try (BufferedReader reader = new BufferedReader(new InputStreamReader(child.getInputStream(), StandardCharsets.UTF_8))) {
      String line;
      while ((line = reader.readLine()) != null) {
        output.add(line);
      }
    } catch (IOException ended) {
      Thread.onSpinWait();
    }
  }

  @Override
  public void close() throws IOException {
    try (OutputStream stop = child.getOutputStream()) {
      stop.write('\n');
    } catch (IOException gone) {
      Thread.onSpinWait();
    }
    try {
      if (!child.waitFor(WAIT_MILLIS, TimeUnit.MILLISECONDS)) {
        child.destroyForcibly();
      }
    } catch (InterruptedException interrupted) {
      child.destroyForcibly();
      Thread.currentThread()
          .interrupt();
    }
  }
}
