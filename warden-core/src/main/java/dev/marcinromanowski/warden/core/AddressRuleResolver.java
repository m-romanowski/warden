package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.CanonicalHost;
import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.NetworkRule;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.Lock;
import java.util.concurrent.locks.ReadWriteLock;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import org.eclipse.jetty.util.Promise;
import org.eclipse.jetty.util.SocketAddressResolver;

final class AddressRuleResolver implements SocketAddressResolver, AutoCloseable {

  private static final String ANY_HOST = "*";
  private static final String WILDCARD_PREFIX = "*.";
  private static final Duration LOOKUP_DRAIN = Duration.ofSeconds(5);

  private final ExecutorService lookups = Executors.newThreadPerTaskExecutor(
      Thread.ofVirtual()
          .name("warden-proxy-lookup-", 0)
          .factory()
  );
  private final ReadWriteLock lifetime = new ReentrantReadWriteLock();
  private final SocketAddressResolver delegate;
  private final List<NetworkRule> addressRules;
  private boolean closed;

  AddressRuleResolver(SocketAddressResolver delegate, List<NetworkRule> networkRules) {
    this.delegate = Preconditions.nonNull(delegate, "delegate");
    this.addressRules = Preconditions.nonNull(networkRules, "networkRules")
        .stream()
        .filter(AddressRuleResolver::namesAnAddress)
        .toList();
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
    delegate.resolve(host, port, context, new Promise<>() {
      @Override
      public void succeeded(List<InetSocketAddress> addresses) {
        Optional<InetSocketAddress> denied = addresses.stream()
            .filter(address -> deniedByAnAddressRule(address, port))
            .findFirst();
        Lock open = lifetime.readLock();
        open.lock();
        try {
          if (closed) {
            promise.failed(closedFailure());
          } else if (denied.isPresent()) {
            promise.failed(new AddressRuleRefusal(denied.get()
                .getAddress()));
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

  private boolean deniedByAnAddressRule(InetSocketAddress address, int port) {
    InetAddress resolved = address.getAddress();
    List<NetworkRule> onThePort = addressRules.stream()
        .filter(rule -> rule.port()
            .map(rulePort -> rulePort == port)
            .orElse(true))
        .toList();
    return onThePort.stream()
        .filter(rule -> Arrays.equals(ruleAddress(rule), resolved.getAddress()))
        .findFirst()
        .or(() -> onThePort.stream()
            .filter(rule -> SandboxDnsResolution.sameIpv4Address(resolved, InetAddress.ofLiteral(rule.hostPattern())))
            .findFirst())
        .map(rule -> rule.decision() == Decision.DENY)
        .orElse(false);
  }

  private static byte[] ruleAddress(NetworkRule rule) {
    return InetAddress.ofLiteral(rule.hostPattern())
        .getAddress();
  }

  private static boolean namesAnAddress(NetworkRule rule) {
    String pattern = rule.hostPattern();
    return !ANY_HOST.equals(pattern) && !pattern.startsWith(WILDCARD_PREFIX) && CanonicalHost.of(pattern)
        .isAddressLiteral();
  }
}
