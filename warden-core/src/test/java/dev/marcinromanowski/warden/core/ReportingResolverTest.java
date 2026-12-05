package dev.marcinromanowski.warden.core;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.ExecutionException;
import java.util.function.Predicate;
import org.eclipse.jetty.util.Promise;
import org.junit.jupiter.api.Test;

class ReportingResolverTest {

  private static final int PORT = 443;
  private static final InetSocketAddress FIRST = new InetSocketAddress(InetAddress.ofLiteral("192.0.2.1"), PORT);
  private static final InetSocketAddress SECOND = new InetSocketAddress(InetAddress.ofLiteral("2001:db8::1"), PORT);

  @Test
  void answersOnlyTheJudgedCandidatesItsRoutingKeeps() {
    Promise.Completable<List<InetSocketAddress>> answered = new Promise.Completable<>();

    keeping(SECOND.getAddress()::equals)
        .resolve("pair.example", PORT, RecordedCandidates.context(), answered);

    assertThat(answered.join())
        .containsExactly(SECOND);
  }

  @Test
  void failsaLookupWhoseRoutingKeepsNoCandidate() {
    Promise.Completable<List<InetSocketAddress>> answered = new Promise.Completable<>();

    keeping(address -> false)
        .resolve("pair.example", PORT, RecordedCandidates.context(), answered);

    assertThat(answered)
        .failsWithin(Duration.ZERO)
        .withThrowableThat()
        .isInstanceOf(ExecutionException.class)
        .havingCause()
        .isInstanceOf(UnknownHostException.class)
        .withMessage("no candidate of pair.example is left to connect to");
  }

  private static ReportingResolver keeping(Predicate<InetAddress> kept) {
    return new ReportingResolver() {
      @Override
      void candidates(String host, int port, Promise<ReportedCandidates> found) {
        found.succeeded(new ReportedCandidates(host, List.of(FIRST, SECOND)));
      }

      @Override
      Predicate<InetAddress> routed(String host, int port, List<InetAddress> judged, CandidateReport report) {
        return kept;
      }
    };
  }
}
