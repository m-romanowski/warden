package dev.marcinromanowski.warden.core;

import java.util.List;
import java.util.OptionalLong;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;
import java.util.function.Supplier;
import org.eclipse.jetty.io.EndPoint;
import org.eclipse.jetty.server.Request;

final class ExchangeLines {

  private final Consumer<String> diagnostics;
  private final Supplier<OptionalLong> closingSince;
  private final Set<ClientExchange> unsettled = ConcurrentHashMap.newKeySet();

  ExchangeLines(Consumer<String> diagnostics, Supplier<OptionalLong> closingSince) {
    this.diagnostics = Preconditions.nonNull(diagnostics, "diagnostics");
    this.closingSince = Preconditions.nonNull(closingSince, "closingSince");
  }

  ClientExchange of(Request request) {
    EndPoint endPoint = request.getConnectionMetaData()
        .getConnection()
        .getEndPoint();
    if (!(endPoint instanceof Utf8HostEndPoint raw)) {
      throw new IllegalStateException("The sandbox proxy reads every connection through its raw host layer");
    }
    return raw.writes()
        .sight(request, this);
  }

  void decided(String line) {
    write(line);
  }

  void brokered(String subject) {
    write(subject + " brokered");
  }

  void write(String line) {
    diagnostics.accept(DiagnosticsTarget.unseenEscaped(line));
  }

  boolean closing() {
    return closingSince()
        .isPresent();
  }

  OptionalLong closingSince() {
    return closingSince.get();
  }

  void opened(ClientExchange exchange) {
    unsettled.add(exchange);
  }

  void settled(ClientExchange exchange) {
    unsettled.remove(exchange);
  }

  int unsettledCount() {
    return unsettled.size();
  }

  void endEveryUnsettled() {
    List.copyOf(unsettled)
        .forEach(ClientExchange::ended);
  }
}
