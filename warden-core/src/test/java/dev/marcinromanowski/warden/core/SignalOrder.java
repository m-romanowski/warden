package dev.marcinromanowski.warden.core;

import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.BooleanSupplier;
import java.util.function.IntFunction;
import java.util.stream.Collectors;
import java.util.stream.Stream;

final class SignalOrder {

  static final int KILL_WALK = -1;

  final List<String> events = new CopyOnWriteArrayList<>();

  List<String> termsAfterTheFirstKill() {
    List<String> after = new ArrayList<>();
    boolean killing = false;
    for (String event : events) {
      killing |= event.startsWith("KILL") || event.equals("WALK kill");
      if (killing && event.startsWith("TERM")) {
        after.add(event);
      }
    }
    return after;
  }

  Map<String, Long> termsPerTarget() {
    return events.stream()
        .filter(event -> event.startsWith("TERM"))
        .collect(Collectors.groupingBy(event -> event, Collectors.counting()));
  }

  boolean termedMoreThanOnceOr(String target) {
    Map<String, Long> terms = termsPerTarget();
    return terms.containsKey("TERM " + target) || terms.values()
        .stream()
        .anyMatch(count -> count > 1);
  }

  OrderedProcess direct(BooleanSupplier alive, IntFunction<Stream<ProcessHandle>> walk) {
    return new OrderedProcess(events, alive, walk);
  }

  ProcessHandle handle(String name, BooleanSupplier alive) {
    return (ProcessHandle) Proxy.newProxyInstance(ProcessHandle.class.getClassLoader(), new Class<?>[] {ProcessHandle.class},
        (proxy, method, arguments) -> switch (method.getName()) {
          case "destroy" -> {
            events.add("TERM " + name);
            yield true;
          }
          case "destroyForcibly" -> {
            events.add("KILL " + name);
            yield true;
          }
          case "isAlive" -> alive.getAsBoolean();
          case "pid" -> 0L;
          case "hashCode" -> System.identityHashCode(proxy);
          case "equals" -> proxy == arguments[0];
          case "toString" -> name;
          default -> throw new UnsupportedOperationException(method.getName());
        });
  }
}
