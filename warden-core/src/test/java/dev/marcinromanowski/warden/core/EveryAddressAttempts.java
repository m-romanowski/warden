package dev.marcinromanowski.warden.core;

import java.io.IOException;
import java.net.ConnectException;
import java.net.Inet6Address;
import java.net.InetSocketAddress;
import java.net.StandardProtocolFamily;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.SocketChannel;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

final class EveryAddressAttempts {

  static final String CONNECTED = "connected";
  static final String REFUSED = "refused";
  static final String TIMED_OUT = "timed out";
  static final String CURL_TIMED_OUT = "28";
  private static final Pattern CHILD_LINE = Pattern.compile("^(\\S+) (\\S+) EXIT:(\\d+) CODE:(\\d{3}) CONNECT:([0-9.]+)$");

  private EveryAddressAttempts() {
  }

  static String concurrentCurls(String prefix, List<String> targets, int seconds) {
    return "for a in " + String.join(" ", targets) + "; do (out=$(curl -g -s -o /dev/null -m " + seconds + " --noproxy '*'"
        + " -w 'CODE:%{http_code} CONNECT:%{time_connect}' \"http://$a:$P/\"); echo \"" + prefix + " $a EXIT:$? $out\") & done; wait";
  }

  static List<ChildAttempt> childAttempts(String output) {
    List<ChildAttempt> attempts = new ArrayList<>();
    output.lines()
        .map(CHILD_LINE::matcher)
        .filter(Matcher::matches)
        .forEach(line -> attempts.add(new ChildAttempt(line.group(1), line.group(2), line.group(3), line.group(4),
            Double.parseDouble(line.group(5)))));
    return attempts;
  }

  static HostAttempts connectAll(List<InetSocketAddress> targets, Duration bound) throws IOException {
    long started = System.nanoTime();
    long deadline = started + bound.toNanos();
    String[] outcomes = new String[targets.size()];
    SocketChannel[] channels = new SocketChannel[targets.size()];
    List<SocketChannel> connected = new ArrayList<>();
    try (Selector selector = Selector.open()) {
      for (int each = 0; each < targets.size(); each++) {
        InetSocketAddress target = targets.get(each);
        SocketChannel channel = SocketChannel.open(target.getAddress() instanceof Inet6Address ? StandardProtocolFamily.INET6
            : StandardProtocolFamily.INET);
        channels[each] = channel;
        channel.configureBlocking(false);
        try {
          if (channel.connect(target)) {
            outcomes[each] = outcome(CONNECTED, started);
            connected.add(channel);
          } else {
            channel.register(selector, SelectionKey.OP_CONNECT, each);
          }
        } catch (IOException notConnected) {
          outcomes[each] = outcome(failure(notConnected), started);
          channel.close();
        }
      }
      while (!selector.keys()
          .isEmpty()) {
        long remaining = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime());
        if (remaining <= 0) {
          break;
        }
        selector.select(remaining);
        for (SelectionKey ready : selector.selectedKeys()) {
          int each = (Integer) ready.attachment();
          ready.cancel();
          try {
            channels[each].finishConnect();
            outcomes[each] = outcome(CONNECTED, started);
            connected.add(channels[each]);
          } catch (IOException notConnected) {
            outcomes[each] = outcome(failure(notConnected), started);
            channels[each].close();
          }
        }
        selector.selectedKeys()
            .clear();
        selector.selectNow();
      }
    }
    for (int each = 0; each < targets.size(); each++) {
      if (outcomes[each] == null) {
        outcomes[each] = outcome(TIMED_OUT, started);
        channels[each].close();
      }
    }
    return new HostAttempts(Arrays.asList(outcomes), connected);
  }

  private static String failure(IOException notConnected) {
    return notConnected instanceof ConnectException ? REFUSED : notConnected.getClass()
        .getSimpleName() + " " + notConnected.getMessage();
  }

  private static String outcome(String what, long started) {
    return what + " " + TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started) + "ms";
  }
}
