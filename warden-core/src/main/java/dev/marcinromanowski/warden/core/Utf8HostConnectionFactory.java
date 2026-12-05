package dev.marcinromanowski.warden.core;

import java.util.Optional;
import java.util.function.Function;
import org.eclipse.jetty.io.Connection;
import org.eclipse.jetty.io.EndPoint;
import org.eclipse.jetty.server.Connector;
import org.eclipse.jetty.server.HttpConfiguration;
import org.eclipse.jetty.server.HttpConnectionFactory;

final class Utf8HostConnectionFactory extends HttpConnectionFactory {

  private final Function<HttpConfiguration, Utf8HostRequestStream> streams;
  private final SessionBudget budget;

  Utf8HostConnectionFactory(HttpConfiguration configuration) {
    this(configuration, new SessionBudget(Integer.MAX_VALUE));
  }

  Utf8HostConnectionFactory(HttpConfiguration configuration, SessionBudget budget) {
    this(configuration, read -> new Utf8HostRequestStream(read.getRequestHeaderSize(), read.getHttpCompliance()), budget);
  }

  Utf8HostConnectionFactory(HttpConfiguration configuration, Function<HttpConfiguration, Utf8HostRequestStream> streams) {
    this(configuration, streams, new SessionBudget(Integer.MAX_VALUE));
  }

  Utf8HostConnectionFactory(
      HttpConfiguration configuration,
      Function<HttpConfiguration, Utf8HostRequestStream> streams,
      SessionBudget budget
  ) {
    super(configuration);
    this.streams = Preconditions.nonNull(streams, "streams");
    this.budget = Preconditions.nonNull(budget, "budget");
  }

  @Override
  public Connection newConnection(Connector connector, EndPoint endPoint) {
    Optional<String> refusal = budget.refusal(endPoint);
    if (refusal.isPresent()) {
      return new RefusingConnection(endPoint, connector.getExecutor(), connector.getScheduler(), budget, refusal.get());
    }
    Utf8HostRequestStream stream = streams.apply(getHttpConfiguration());
    return super.newConnection(connector, new Utf8HostEndPoint(endPoint, connector.getExecutor(), connector.getScheduler(), stream));
  }
}
