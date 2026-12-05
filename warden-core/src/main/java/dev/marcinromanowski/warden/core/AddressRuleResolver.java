package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.NetworkRule;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.Lock;
import java.util.concurrent.locks.ReadWriteLock;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.util.function.Consumer;
import org.eclipse.jetty.util.Promise;
import org.eclipse.jetty.util.SocketAddressResolver;

final class AddressRuleResolver implements SocketAddressResolver, AutoCloseable {

  private static final Duration LOOKUP_DRAIN = Duration.ofSeconds(5);

  private final ExecutorService lookups = Executors.newThreadPerTaskExecutor(
      Thread.ofVirtual()
          .name("warden-proxy-lookup-", 0)
          .factory()
  );
  private final ReadWriteLock lifetime = new ReentrantReadWriteLock();
  private final ReportingResolver delegate;
  private final CandidateReport report;
  private boolean closed;

  AddressRuleResolver(ReportingResolver delegate, List<NetworkRule> networkRules, Consumer<String> diagnostics) {
    this.delegate = Preconditions.nonNull(delegate, "delegate");
    this.report = new RuledCandidateReport(new AddressRules(networkRules), diagnostics);
  }

  @Override
  public void resolve(String host, int port, Map<String, Object> context, Promise<List<InetSocketAddress>> promise) {
    try {
      lookups.execute(() -> {
        try {
          lookUp(host, port, context, promise);
        } catch (Throwable failure) {
          promise.failed(failure);
          if (failure instanceof VirtualMachineError fatal) {
            throw fatal;
          }
        }
      });
    } catch (RejectedExecutionException closing) {
      promise.failed(closedFailure());
    }
  }

  private void lookUp(String host, int port, Map<String, Object> context, Promise<List<InetSocketAddress>> promise) {
    Map<String, Object> reported = new HashMap<>(context);
    reported.put(CandidateReport.CONTEXT_KEY, report);
    delegate.resolve(host, port, reported, new Promise<>() {
      @Override
      public void succeeded(List<InetSocketAddress> addresses) {
        Lock open = lifetime.readLock();
        open.lock();
        try {
          if (closed) {
            promise.failed(closedFailure());
          } else {
            promise.succeeded(addresses);
          }
        } finally {
          open.unlock();
        }
      }

      @Override
      public void failed(Throwable failure) {
        promise.failed(failure);
      }
    });
  }

  @Override
  public void close() {
    Lock closing = lifetime.writeLock();
    closing.lock();
    try {
      closed = true;
    } finally {
      closing.unlock();
    }
    lookups.shutdownNow();
    try {
      lookups.awaitTermination(LOOKUP_DRAIN.toMillis(), TimeUnit.MILLISECONDS);
    } catch (InterruptedException interrupted) {
      Thread.currentThread()
          .interrupt();
    }
  }

  private static SandboxProxyClosedException closedFailure() {
    return new SandboxProxyClosedException();
  }
}
