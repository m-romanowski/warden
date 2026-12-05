package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.function.Predicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

final class NetstatPortListeners implements PortListeners {

  static final List<String> VERDICT_ARGUMENTS = List.of("-an", "-p", "tcp");
  static final List<String> REPORT_ARGUMENTS = List.of("-anv", "-p", "tcp");

  private static final String LISTEN = "LISTEN";
  private static final String TCP_ROW = "tcp";
  private static final int LOCAL_ADDRESS = 3;
  private static final int STATE = 5;
  private static final Pattern LAST_USER = Pattern.compile(":(\\d+)\\s+\\d{5}\\s+[0-9a-f]{8}\\s");
  private static final int STDERR_KEPT_BYTES = 4096;

  private final Path netstat;
  private final Duration timeout;
  private final GuardActs threads;

  NetstatPortListeners(Path netstat, Duration timeout) {
    this(netstat, timeout, GuardActs.SYSTEM);
  }

  NetstatPortListeners(Path netstat, Duration timeout, GuardActs threads) {
    this.netstat = netstat;
    this.timeout = timeout;
    this.threads = threads;
  }

  @Override
  public List<PortListener> listeningOn(int port) throws IOException, InterruptedException {
    return parse(rowsOf(VERDICT_ARGUMENTS, row -> row.startsWith(TCP_ROW)), port);
  }

  @Override
  public List<Long> lastUsersOf(int port) throws IOException, InterruptedException {
    return parseLastUsers(rowsOf(REPORT_ARGUMENTS, row -> row.startsWith(TCP_ROW)), port);
  }

  static List<PortListener> parse(List<String> rows, int port) throws IOException {
    List<PortListener> listeners = new ArrayList<>();
    for (String row : rows) {
      String[] columns = row.trim()
          .split("\\s+");
      if (columns.length <= STATE) {
        throw new IOException("netstat printed a row it should not: " + row);
      }
      if (columns[STATE].equals(LISTEN)) {
        addIfOnThePort(listeners, columns[LOCAL_ADDRESS], port);
      }
    }
    return List.copyOf(listeners);
  }

  private static void addIfOnThePort(List<PortListener> listeners, String localAddress, int port) {
    int lastDot = localAddress.lastIndexOf('.');
    if (lastDot < 0) {
      listeners.add(new PortListener(localAddress));
    } else if (localAddress.substring(lastDot + 1)
        .equals(String.valueOf(port))) {
      listeners.add(new PortListener(localAddress.substring(0, lastDot)));
    }
  }

  private static boolean outsideLoopbackOnThePort(String localAddress, int port) {
    List<PortListener> onThePort = new ArrayList<>();
    addIfOnThePort(onThePort, localAddress, port);
    return onThePort.stream()
        .anyMatch(listener -> !listener.check()
            .safe());
  }

  static List<Long> parseLastUsers(List<String> rows, int port) {
    List<Long> users = new ArrayList<>();
    for (String row : rows) {
      String[] columns = row.trim()
          .split("\\s+");
      Matcher lastUser = LAST_USER.matcher(row + " ");
      if (columns.length > STATE && columns[STATE].equals(LISTEN) && outsideLoopbackOnThePort(columns[LOCAL_ADDRESS], port)
          && lastUser.find()) {
        users.add(Long.parseLong(lastUser.group(1)));
      }
    }
    return List.copyOf(users);
  }

  private List<String> rowsOf(List<String> arguments, Predicate<String> wanted) throws IOException, InterruptedException {
    List<String> command = new ArrayList<>();
    command.add(netstat.toString());
    command.addAll(arguments);
    long deadline = QueryDeadline.fixedOr(System.nanoTime(), timeout.toNanos());
    Process query = EmptyEnvironment.builderFor(command)
        .start();
    NetstatOutput answer = new NetstatOutput();
    StringBuilder errors = new StringBuilder();
    try {
      Thread output = threads.thread("warden-sandbox-netstat-output",
          () -> answer.readFrom(query.getInputStream(), wanted));
      Thread error = threads.thread("warden-sandbox-netstat-errors",
          () -> NetstatOutput.readErrors(query.getErrorStream(), errors, STDERR_KEPT_BYTES));
      output.start();
      error.start();
      long leftNanos = left(deadline)
          .toNanos();
      if (!query.waitFor(leftNanos, TimeUnit.NANOSECONDS)) {
        throw new IOException(netstat + " did not answer within " + timeout);
      }
      if (!output.join(left(deadline)) || !error.join(left(deadline))) {
        throw new IOException(netstat + " exited with its output still held open past its " + timeout + " deadline");
      }
    } finally {
      query.destroyForcibly();
      awaitExit(query, deadline);
    }
    requireClean(query.exitValue(), errors);
    try {
      return answer.rows();
    } catch (IOException noAnswer) {
      throw new IOException(netstat + " gave no answer: " + noAnswer.getMessage(), noAnswer);
    }
  }

  private static void awaitExit(Process query, long deadlineNanos) {
    boolean interrupted = false;
    while (true) {
      try {
        Duration left = left(deadlineNanos);
        query.waitFor(left.toNanos(), TimeUnit.NANOSECONDS);
        break;
      } catch (InterruptedException _) {
        interrupted = true;
      }
    }
    if (interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }

  private static Duration left(long deadlineNanos) {
    return Duration.ofNanos(Math.max(0, deadlineNanos - System.nanoTime()));
  }

  private void requireClean(int exit, StringBuilder errors) throws IOException {
    if (exit != 0) {
      throw new IOException(netstat + " exited " + exit + ": " + errors.toString()
          .strip());
    }
    if (!errors.isEmpty()) {
      throw new IOException(netstat + " wrote to stderr: " + errors.toString()
          .strip());
    }
  }
}
