package dev.marcinromanowski.warden.core;

import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.util.List;
import java.util.Map;
import java.util.function.Predicate;
import org.eclipse.jetty.util.Promise;
import org.eclipse.jetty.util.SocketAddressResolver;

abstract class ReportingResolver implements SocketAddressResolver {

  @Override
  public final void resolve(String host, int port, Map<String, Object> context, Promise<List<InetSocketAddress>> promise) {
    CandidateReport report;
    try {
      report = reportIn(context);
    } catch (IllegalStateException unreported) {
      promise.failed(unreported);
      return;
    }
    candidates(host, port, Promise.from(found -> judged(found, port, report, promise), promise::failed));
  }

  abstract void candidates(String host, int port, Promise<ReportedCandidates> found);

  Predicate<InetAddress> routed(String host, int port, List<InetAddress> judged, CandidateReport report) {
    return judged::contains;
  }

  private static CandidateReport reportIn(Map<String, Object> context) {
    if (context.get(CandidateReport.CONTEXT_KEY) instanceof CandidateReport report) {
      return report;
    }
    throw new IllegalStateException("the lookup context carries no " + CandidateReport.CONTEXT_KEY + ", so no address rule judged"
        + " the candidates before any was dropped");
  }

  private void judged(ReportedCandidates found, int port, CandidateReport report, Promise<List<InetSocketAddress>> promise) {
    List<InetAddress> judged = found.sockets()
        .stream()
        .map(InetSocketAddress::getAddress)
        .toList();
    List<InetSocketAddress> selected;
    try {
      report.refuseWhenaRuleDenies(port, judged);
      Predicate<InetAddress> routes = routed(found.host(), port, judged, report);
      selected = found.sockets()
          .stream()
          .filter(socket -> routes.test(socket.getAddress()))
          .toList();
    } catch (UncheckedIOException | SecurityException | IllegalArgumentException | IllegalStateException | AddressRuleRefusal e) {
      promise.failed(e);
      return;
    }
    if (selected.isEmpty()) {
      promise.failed(new UnknownHostException("no candidate of " + found.host() + " is left to connect to"));
      return;
    }
    promise.succeeded(selected);
  }
}
