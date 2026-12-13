package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.CanonicalHost;
import dev.marcinromanowski.warden.api.Decision;
import dev.marcinromanowski.warden.api.NetworkAskHandler;
import dev.marcinromanowski.warden.api.NetworkAskRequest;
import dev.marcinromanowski.warden.api.NetworkRule;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.function.LongSupplier;

final class NetworkDecisions implements AutoCloseable {

  private final List<NetworkRule> rules;
  private final Optional<NetworkAskHandler> askHandler;
  private final String attributionHint;
  private final LongSupplier order;
  private final ExecutorService askThreads = Executors.newVirtualThreadPerTaskExecutor();
  private final Executor onAskThreads = this::onAnAskThread;
  private final Set<CompletableFuture<Decision>> pendingDecisions = ConcurrentHashMap.newKeySet();
  private final Set<CompletableFuture<Decision>> pendingAnswers = ConcurrentHashMap.newKeySet();
  private volatile boolean closed;
  private OptionalLong closedAt = OptionalLong.empty();

  NetworkDecisions(List<NetworkRule> rules, Optional<NetworkAskHandler> askHandler, String attributionHint) {
    this(rules, askHandler, attributionHint, EventOrder::next);
  }

  NetworkDecisions(List<NetworkRule> rules, Optional<NetworkAskHandler> askHandler, String attributionHint, LongSupplier order) {
    this.rules = List.copyOf(Preconditions.nonNull(rules, "rules"));
    this.askHandler = Preconditions.nonNull(askHandler, "askHandler");
    this.attributionHint = Preconditions.nonNull(attributionHint, "attributionHint");
    this.order = Preconditions.nonNull(order, "order");
  }

  List<NetworkRule> rules() {
    return rules;
  }

  boolean closed() {
    return closed;
  }

  synchronized OptionalLong closedAt() {
    return closedAt;
  }

  int pendingCount() {
    return pendingDecisions.size() + pendingAnswers.size();
  }

  CompletableFuture<Decision> decide(CanonicalHost host, int port) {
    Decision ruleDecision = NetworkRuleResolver.resolve(rules, host, port);
    if (ruleDecision == Decision.ALLOW) {
      return CompletableFuture.completedFuture(Decision.ALLOW);
    }
    if (ruleDecision == Decision.DENY || askHandler.isEmpty()) {
      return CompletableFuture.completedFuture(Decision.DENY);
    }
    NetworkAskRequest request = new NetworkAskRequest(host.text(), port, attributionHint);
    Duration timeout = SandboxNetworkAskTimeoutConfiguration.load()
        .timeout();
    CompletableFuture<Decision> decision = pending(pendingDecisions, new CompletableFuture<>(), NetworkDecisions::deny);
    try {
      askThreads.execute(() -> ask(askHandler.get(), request, decision));
    } catch (RejectedExecutionException closing) {
      decision.complete(Decision.DENY);
    }
    return decision.orTimeout(timeout.toSeconds(), TimeUnit.SECONDS)
        .exceptionally(throwable -> Decision.DENY);
  }

  private void ask(NetworkAskHandler handler, NetworkAskRequest request, CompletableFuture<Decision> decision) {
    Thread asking = Thread.currentThread();
    decision.whenComplete((decided, failure) -> asking.interrupt());
    if (decision.isDone()) {
      return;
    }
    CompletableFuture<Decision> answer;
    try {
      answer = handler.ask(request);
    } catch (Throwable failure) {
      decision.complete(Decision.DENY);
      if (failure instanceof VirtualMachineError fatal) {
        throw fatal;
      }
      return;
    }
    if (answer == null) {
      decision.complete(Decision.DENY);
      return;
    }
    pending(pendingAnswers, answer, NetworkDecisions::cancel)
        .whenComplete((answered, failure) -> decision.complete(failure == null && answered != null ? answered : Decision.DENY));
    decision.whenCompleteAsync((decided, failure) -> cancel(answer), onAskThreads);
  }

  private void onAnAskThread(Runnable step) {
    try {
      askThreads.execute(step);
    } catch (RejectedExecutionException closed) {
      Thread.ofVirtual()
          .start(step);
    }
  }

  private CompletableFuture<Decision> pending(
      Set<CompletableFuture<Decision>> pending,
      CompletableFuture<Decision> future,
      Consumer<CompletableFuture<Decision>> end
  ) {
    pending.add(future);
    future.whenComplete((answered, failure) -> pending.remove(future));
    if (closed) {
      end.accept(future);
    }
    return future;
  }

  private static void deny(CompletableFuture<Decision> decision) {
    decision.complete(Decision.DENY);
  }

  private static void cancel(CompletableFuture<Decision> answer) {
    answer.cancel(true);
  }

  @Override
  public void close() {
    synchronized (this) {
      if (closedAt.isEmpty()) {
        closedAt = OptionalLong.of(order.getAsLong());
      }
    }
    closed = true;
    onAnAskThread(() -> {
      try {
        pendingAnswers.forEach(NetworkDecisions::cancel);
        pendingDecisions.forEach(NetworkDecisions::deny);
      } finally {
        askThreads.shutdownNow();
      }
    });
  }
}
