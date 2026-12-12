package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.io.IOException;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;

final class ListenerDiscovery {

  static final int SOCKET_DESCRIPTOR = 2;
  static final int ENTRY_BYTES = 8;
  static final int TCP_KIND = 2;
  static final int ACCEPTING = 0x0002;
  static final int IPV4_FLAG = 0x1;
  static final int IPV6_FLAG = 0x2;
  static final int SOCKET_FILE = 0140000;
  static final int EBADF = 9;
  private static final int EXTRA_ENTRIES = 32;
  private static final int LISTINGS = 16;
  private static final int RUNS = 2;
  private static final List<HeldDescriptor> PARKED = new CopyOnWriteArrayList<>();

  private ListenerDiscovery() {
  }

  static HeldDescriptor copyOf(HoldSocketBinding calls, long pid, InetAddress primary, int port) {
    for (int run = 0; run < RUNS; run++) {
      Optional<HeldDescriptor> copy = attempt(calls, pid, primary, port);
      if (copy.isPresent()) {
        return copy.get();
      }
    }
    throw refused(primary, port, "the copy of its listener named another socket on " + RUNS + " runs");
  }

  static int parked() {
    return PARKED.size();
  }

  private static Optional<HeldDescriptor> attempt(HoldSocketBinding calls, long pid, InetAddress primary, int port) {
    List<ListedDescriptor> matches = new ArrayList<>();
    List<Long> handles = new ArrayList<>();
    for (ListedDescriptor listed : listed(calls, pid, primary, port)) {
      if (listed.type() != SOCKET_DESCRIPTOR) {
        continue;
      }
      SocketAnswer answer = calls.socketOf(pid, listed.descriptor());
      if (answer.errno() == EBADF || answer.errno() != 0 && calls.fileType(listed.descriptor()) != SOCKET_FILE) {
        continue;
      }
      SocketFacts facts = factsOf(answer, primary, port, "descriptor " + listed.descriptor());
      if (facts.listensAt(primary, port)) {
        matches.add(listed);
        handles.add(facts.socket());
      }
    }
    if (matches.size() != 1) {
      throw refused(primary, port, "it found " + matches.size() + " listeners there, not one");
    }
    int copy = calls.duplicate(matches.getFirst()
        .descriptor());
    if (copy < 0) {
      throw refused(primary, port, "copying its listener failed with errno " + -copy);
    }
    HeldDescriptor held = new HeldDescriptor(calls::close, copy, "the copy of the proxy's listener at " + primary.getHostAddress()
        + ":" + port);
    int type = calls.fileType(copy);
    if (type != SOCKET_FILE) {
      PARKED.add(held);
      throw refused(primary, port, "its copy is descriptor " + copy + ", which " + (type < 0 ? "fstat could not read, errno " + -type
          : "is no socket") + ", and warden keeps it open for as long as this loader lives");
    }
    SocketAnswer again = calls.socketOf(pid, copy);
    if (again.errno() == 0 && again.facts()
        .filter(facts -> facts.listensAt(primary, port) && facts.socket() == handles.getFirst())
        .isPresent()) {
      return Optional.of(held);
    }
    try {
      held.close();
    } catch (IOException unclosed) {
      throw refused(primary, port, unclosed.getMessage());
    }
    return Optional.empty();
  }

  private static List<ListedDescriptor> listed(HoldSocketBinding calls, long pid, InetAddress primary, int port) {
    DescriptorListing sizing = calls.listDescriptors(pid, 0);
    if (sizing.result() < 0) {
      throw refused(primary, port, "listing its descriptors failed with errno " + -sizing.result());
    }
    int capacity = sizing.result() / ENTRY_BYTES + EXTRA_ENTRIES;
    for (int listing = 0; listing < LISTINGS; listing++) {
      DescriptorListing answer = calls.listDescriptors(pid, capacity);
      if (answer.result() < 0) {
        throw refused(primary, port, "listing its descriptors failed with errno " + -answer.result());
      }
      if (answer.result() < capacity * ENTRY_BYTES) {
        return answer.descriptors();
      }
      capacity = Math.multiplyExact(capacity, 2);
    }
    throw refused(primary, port, "its descriptor listing filled the buffer " + LISTINGS + " times");
  }

  private static SocketFacts factsOf(SocketAnswer answer, InetAddress primary, int port, String which) {
    if (answer.errno() != 0) {
      throw refused(primary, port, "reading " + which + " failed with errno " + answer.errno());
    }
    return answer.facts()
        .orElseThrow(() -> refused(primary, port, "the kernel's answer for " + which + " was short"));
  }

  private static SandboxEstablishmentException refused(InetAddress primary, int port, String why) {
    return new SandboxEstablishmentException("The proxy cannot keep a copy of its listener at " + primary.getHostAddress() + ":" + port
        + ", because " + why);
  }
}
