package dev.marcinromanowski.warden.core;

import java.io.Closeable;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.Inet6Address;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.stream.Stream;

final class SessionHolds {

  private final List<HeldAddress> addresses;
  private final List<HeldAddress> wildcards;
  private final List<HeldDescriptor> listenerCopy;
  private boolean closed;

  SessionHolds() {
    this(List.of(), List.of(), List.of());
  }

  SessionHolds(List<HeldAddress> addresses, List<HeldAddress> wildcards, List<HeldDescriptor> listenerCopy) {
    this.addresses = List.copyOf(addresses);
    this.wildcards = List.copyOf(wildcards);
    this.listenerCopy = List.copyOf(listenerCopy);
  }

  synchronized int[] descriptors() {
    requireOpen();
    return Stream.of(addresses.stream()
            .mapToInt(HeldAddress::descriptor), wildcards.stream()
            .mapToInt(HeldAddress::descriptor), listenerCopy.stream()
            .mapToInt(HeldDescriptor::descriptor))
        .flatMapToInt(numbers -> numbers)
        .toArray();
  }

  static void close(EndConfirmed proof) {
    Objects.requireNonNull(proof, "proof")
        .target()
        .holds()
        .closeEvery();
  }

  synchronized List<HoldSnapshot> snapshot() {
    requireOpen();
    List<HoldSnapshot> snapshots = new ArrayList<>();
    addresses.forEach(held -> snapshots.add(snapshotOf(HoldKind.ADDRESS, held)));
    wildcards.forEach(held -> snapshots.add(snapshotOf(HoldKind.WILDCARD, held)));
    listenerCopy.forEach(_ -> snapshots.add(new HoldSnapshot(HoldKind.LISTENER_COPY, Optional.empty(), Map.of())));
    return List.copyOf(snapshots);
  }

  private static HoldSnapshot snapshotOf(HoldKind kind, HeldAddress held) {
    Map<HoldSocketOption, Boolean> options = new EnumMap<>(HoldSocketOption.class);
    for (HoldSocketOption option : HoldSocketOption.values()) {
      if (option != HoldSocketOption.IPV6_V6ONLY || held.address() instanceof Inet6Address) {
        options.put(option, held.read(option) != 0);
      }
    }
    return new HoldSnapshot(kind, Optional.of(held.address()), options);
  }

  private synchronized void closeEvery() {
    if (closed) {
      return;
    }
    closed = true;
    IOException first = null;
    for (Closeable each : every()) {
      try {
        each.close();
      } catch (IOException unclosed) {
        first = (IOException) LaunchCleanup.carried(first, unclosed);
      }
    }
    if (first != null) {
      throw new UncheckedIOException("Cannot close the session's port holds", first);
    }
  }

  private List<Closeable> every() {
    List<Closeable> every = new ArrayList<>(addresses);
    every.addAll(wildcards);
    every.addAll(listenerCopy);
    return every;
  }

  private void requireOpen() {
    if (closed) {
      throw new IllegalStateException("the session's port holds are closed");
    }
  }
}
