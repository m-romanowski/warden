package dev.marcinromanowski.warden.core;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.StandardProtocolFamily;
import java.net.StandardSocketOptions;
import java.nio.channels.ServerSocketChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

final class ForeignSockets {

  static final String BOUND = "bound";
  private static final long STEP_SECONDS = 120;
  private static final int FREE_PORT_CANDIDATES = 50;
  private static final String SCRIPT =
      """
      use strict; use warnings; use Socket qw(:all); use IO::Select; use Fcntl;
      $| = 1;
      sub opened {
        my ($family, $v6only, $ra, $rp) = @_;
        my $domain = $family eq 'inet6' ? AF_INET6 : AF_INET;
        socket(my $s, $domain, SOCK_STREAM, 0) or return (undef, "socket " . ($! + 0));
        if ($domain == AF_INET6) {
          setsockopt($s, IPPROTO_IPV6, IPV6_V6ONLY, pack('i', $v6only)) or return (undef, "v6only " . ($! + 0));
        }
        setsockopt($s, SOL_SOCKET, SO_REUSEADDR, pack('i', $ra)) or return (undef, "reuseaddr " . ($! + 0));
        setsockopt($s, SOL_SOCKET, SO_REUSEPORT, pack('i', $rp)) or return (undef, "reuseport " . ($! + 0));
        return ($s, undef);
      }
      sub address {
        my ($family, $host, $port) = @_;
        return $family eq 'inet6' ? pack_sockaddr_in6($port, inet_pton(AF_INET6, $host)) : pack_sockaddr_in($port, inet_aton($host));
      }
      sub bound {
        my ($spec, $port) = @_;
        my ($family, $v6only, $host, $ra, $rp) = split /,/, $spec;
        my ($s, $failed) = opened($family, $v6only, $ra, $rp);
        return (undef, "setup $failed") unless $s;
        bind($s, address($family, $host, $port)) or return (undef, "refused " . ($! + 0));
        return ($s, undef);
      }
      sub finished {
        my ($s, $seconds) = @_;
        my $select = IO::Select->new($s);
        return "pending" unless $select->can_write($seconds);
        my $error = unpack('i', getsockopt($s, SOL_SOCKET, SO_ERROR));
        return $error == 0 ? "connected" : "error $error";
      }
      my $mode = shift @ARGV;
      if ($mode eq 'bind') {
        my $port = shift @ARGV;
        for my $spec (@ARGV) {
          my ($s, $failed) = bound($spec, $port);
          print "BIND $spec " . ($s ? "bound" : $failed) . "\\n";
          close($s) if $s;
        }
      } elsif ($mode eq 'squat') {
        my ($port, $spec, $listen) = @ARGV;
        my ($s, $failed) = bound($spec, $port);
        if (!$s) { print "SQUAT $failed\\n"; exit 0; }
        if ($listen) { listen($s, 64) or do { print "SQUAT listen " . ($! + 0) . "\\n"; exit 0 }; }
        print "SQUAT bound\\n";
        my $go = <STDIN>;
      } elsif ($mode eq 'dial') {
        my ($port, $spec, $family, $host, $target, $seconds) = @ARGV;
        my ($s, $failed) = bound($spec, $port);
        if (!$s) { print "DIAL bind $failed\\n"; exit 0; }
        fcntl($s, F_SETFL, fcntl($s, F_GETFL, 0) | O_NONBLOCK);
        connect($s, address($family, $host, $target));
        print "DIAL " . finished($s, $seconds) . "\\n";
      } elsif ($mode eq 'step') {
        my ($held, $host, $target, $ra, $rp, $first, $last, $seconds) = @ARGV;
        my $range = $last - $first + 1;
        my $previous;
        for my $attempt (1 .. $range + 1024) {
          my ($s, $failed) = opened('inet6', 0, $ra, $rp);
          if (!$s) { print "STEP setup $failed\\n"; exit 0; }
          fcntl($s, F_SETFL, fcntl($s, F_GETFL, 0) | O_NONBLOCK);
          connect($s, pack_sockaddr_in6($target, inet_pton(AF_INET6, $host)));
          my ($port) = unpack_sockaddr_in6(getsockname($s));
          if ($port == $held) { print "STEP landed attempt=$attempt " . finished($s, $seconds) . "\\n"; exit 0; }
          close($s);
          if (defined $previous) {
            my $toHeld = ($held - $previous) % $range;
            my $toPort = ($port - $previous) % $range;
            if ($toHeld < $toPort && $toPort <= 64) { print "STEP passed attempt=$attempt from=$previous to=$port\\n"; exit 0; }
          }
          $previous = $port;
        }
        print "STEP never-passed attempts=" . ($range + 1024) . " last=$previous\\n";
      }
      """;

  private ForeignSockets() {
  }

  static List<ForeignBind> wildcards() {
    List<ForeignBind> every = new ArrayList<>();
    for (int[] flags : List.of(new int[] {0, 0}, new int[] {1, 0}, new int[] {0, 1}, new int[] {1, 1})) {
      every.add(new ForeignBind("inet", 0, "0.0.0.0", flags[0] == 1, flags[1] == 1));
      for (int v6only = 0; v6only <= 1; v6only++) {
        every.add(new ForeignBind("inet6", v6only, "::", flags[0] == 1, flags[1] == 1));
        every.add(new ForeignBind("inet6", v6only, "::ffff:0.0.0.0", flags[0] == 1, flags[1] == 1));
      }
    }
    return List.copyOf(every);
  }

  static Map<ForeignBind, String> bindEach(Path directory, int port, List<ForeignBind> binds) throws IOException {
    String perl = scriptPath(directory);
    List<String> command = new ArrayList<>(List.of("/usr/bin/perl", perl, "bind", String.valueOf(port)));
    binds.forEach(each -> command.add(each.spec()));
    SandboxExecResult result = TestProcesses.run(command);
    Map<ForeignBind, String> outcomes = new LinkedHashMap<>();
    for (ForeignBind each : binds) {
      String prefix = "BIND " + each.spec() + " ";
      outcomes.put(each, result.output()
          .lines()
          .filter(line -> line.startsWith(prefix))
          .map(line -> line.substring(prefix.length()))
          .findFirst()
          .orElse("missing " + result.output()));
    }
    return outcomes;
  }

  static Squatter squat(Path directory, int port, ForeignBind bind, boolean listening) throws IOException {
    String perl = scriptPath(directory);
    Process process = TestProcesses.start(List.of("/usr/bin/perl", perl, "squat", String.valueOf(port),
        bind.spec(), listening ? "1" : "0"));
    BufferedReader output = new BufferedReader(new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8));
    String line = output.readLine();
    return new Squatter(process, line == null ? "SQUAT ended" : line);
  }

  static String dial(Path directory, int port, ForeignBind bind, String targetFamily, String targetHost, int target, int seconds)
      throws IOException {
    String perl = scriptPath(directory);
    SandboxExecResult result = TestProcesses.run(List.of("/usr/bin/perl", perl, "dial",
        String.valueOf(port), bind.spec(), targetFamily, targetHost, String.valueOf(target), String.valueOf(seconds)));
    return result.output()
        .strip();
  }

  static String stepWithoutBinding(Path directory, int held, String host, int target, boolean reuseAddress, boolean reusePort,
      int seconds) throws IOException, InterruptedException {
    String perl = scriptPath(directory);
    List<String> command = List.of("/usr/bin/perl", perl, "step", String.valueOf(held), host,
        String.valueOf(target), reuseAddress ? "1" : "0", reusePort ? "1" : "0", String.valueOf(portRange("first")),
        String.valueOf(portRange("last")), String.valueOf(seconds));
    Process process = TestProcesses.start(command);
    String output = new String(process.getInputStream()
        .readAllBytes(), StandardCharsets.UTF_8);
    if (!process.waitFor(STEP_SECONDS, TimeUnit.SECONDS)) {
      process.destroyForcibly();
      return "STEP still running after " + STEP_SECONDS + " s";
    }
    return output.strip();
  }

  static int freePort() throws IOException {
    for (int candidate = 0; candidate < FREE_PORT_CANDIDATES; candidate++) {
      int port;
      try (ServerSocket offered = new ServerSocket(0)) {
        port = offered.getLocalPort();
      }
      if (bindsWithoutReuse(StandardProtocolFamily.INET, "0.0.0.0", port) && bindsWithoutReuse(StandardProtocolFamily.INET6, "::",
          port)) {
        return port;
      }
    }
    throw new IOException("Found no port free on both wildcards in " + FREE_PORT_CANDIDATES + " candidates");
  }

  private static boolean bindsWithoutReuse(StandardProtocolFamily family, String wildcard, int port) {
    try (ServerSocketChannel probe = ServerSocketChannel.open(family)) {
      probe.setOption(StandardSocketOptions.SO_REUSEADDR, false);
      probe.bind(new InetSocketAddress(InetAddress.ofLiteral(wildcard), port));
      return true;
    } catch (IOException taken) {
      return false;
    }
  }

  static String randomizedPorts() throws IOException {
    return TestProcesses.run(List.of("/usr/sbin/sysctl", "-n", "net.inet.tcp.randomize_ports"))
        .output()
        .strip();
  }

  private static int portRange(String end) throws IOException {
    return Integer.parseInt(TestProcesses.run(List.of("/usr/sbin/sysctl", "-n", "net.inet.ip.portrange." + end))
        .output()
        .strip());
  }

  private static String scriptPath(Path directory) throws IOException {
    Path script = script(directory);
    return script.toString();
  }

  private static Path script(Path directory) throws IOException {
    Path script = directory.resolve("foreign-sockets.pl");
    if (!Files.exists(script)) {
      Files.writeString(script, SCRIPT);
    }
    return script;
  }
}
