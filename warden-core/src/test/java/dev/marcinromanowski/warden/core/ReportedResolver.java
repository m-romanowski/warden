package dev.marcinromanowski.warden.core;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import java.util.function.Predicate;
import org.eclipse.jetty.util.Promise;
import org.eclipse.jetty.util.SocketAddressResolver;

final class ReportedResolver {

  private ReportedResolver() {
  }

  static ReportingResolver of(SocketAddressResolver lookup) {
    if (lookup instanceof ReportingResolver reporting) {
      return reporting;
    }
    return new ReportingResolver() {
      @Override
      void candidates(String host, int port, Promise<ReportedCandidates> found) {
        lookup.resolve(host, port, Map.of(CandidateReport.CONTEXT_KEY, new RecordedCandidates()),
            Promise.from(sockets -> found.succeeded(new ReportedCandidates(host, sockets)), found::failed));
      }
    };
  }

  static ReportingResolver selectingNothingAfter(ReportingResolver inner, Consumer<List<InetSocketAddress>> selected) {
    return new ReportingResolver() {
      @Override
      void candidates(String host, int port, Promise<ReportedCandidates> found) {
        inner.candidates(host, port, found);
      }

      @Override
      Predicate<InetAddress> routed(String host, int port, List<InetAddress> judged, CandidateReport report) {
        selected.accept(judged.stream()
            .filter(inner.routed(host, port, judged, report))
            .map(address -> new InetSocketAddress(address, port))
            .toList());
        return address -> false;
      }
    };
  }

  static ReportingResolver answering(List<InetSocketAddress> addresses) {
    return of((host, port, context, promise) -> promise.succeeded(addresses));
  }

  static ReportingResolver answeringOnThePortAsked(InetAddress address) {
    return of((host, port, context, promise) -> promise.succeeded(List.of(new InetSocketAddress(address, port))));
  }

  static List<InetAddress> resolved(SandboxSocketAddressResolver resolver, String host, int port, CandidateReport report) {
    Promise.Completable<List<InetSocketAddress>> resolved = new Promise.Completable<>();
    resolver.resolve(host, port, Map.of(CandidateReport.CONTEXT_KEY, report), resolved);
    try {
      return resolved.join()
          .stream()
          .map(InetSocketAddress::getAddress)
          .toList();
    } catch (java.util.concurrent.CompletionException failed) {
      if (failed.getCause() instanceof RuntimeException cause) {
        throw cause;
      }
      throw failed;
    }
  }
}
