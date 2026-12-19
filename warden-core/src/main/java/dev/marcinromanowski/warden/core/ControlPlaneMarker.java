package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.net.UnknownHostException;
import java.util.List;
import java.util.Objects;
import java.util.function.Function;
import java.util.function.IntFunction;

final class ControlPlaneMarker {

  static final String LOOPBACK_INTERFACE = "lo0";
  private static final byte[] LINK_LOCAL_ONE = {(byte) 0xfe, (byte) 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
  private static final List<InetAddress> BACKSTOP = List.of(InetAddress.ofLiteral("127.0.0.1"), InetAddress.ofLiteral("::1"));
  private static final int ADDRESS_IN_USE = 48;
  private static final int ADDRESS_NOT_AVAILABLE = 49;

  private final HeldAddress held;
  private final int port;

  private ControlPlaneMarker(HeldAddress held, int port) {
    this.held = held;
    this.port = port;
  }

  static ControlPlaneMarker hold(HoldSocketBinding binding, int port, IntFunction<SandboxEstablishmentException> heldBy) {
    return hold(binding, port, heldBy, ControlPlaneMarker::interfaceNamed);
  }

  static ControlPlaneMarker hold(HoldSocketBinding binding, int port, IntFunction<SandboxEstablishmentException> heldBy,
      Function<String, NetworkInterface> interfaces) {
    Preconditions.nonNull(binding, "binding");
    Preconditions.nonNull(heldBy, "heldBy");
    Preconditions.nonNull(interfaces, "interfaces");
    Inet6Address address = linkLocalLoopback(interfaces);
    HeldAddress held = opened(binding, address);
    try {
      set(binding, held, HoldSocketOption.SO_REUSEADDR, false);
      set(binding, held, HoldSocketOption.SO_REUSEPORT, false);
      int bound = binding.bindAddress(held.descriptor(), address, port);
      if (bound == -ADDRESS_IN_USE) {
        throw heldBy.apply(port);
      }
      if (bound < 0) {
        throw new SandboxEstablishmentException("warden marks a hinted control-plane port on fe80::1 on lo0, and binding port " + port
            + " there failed with errno " + -bound + ", so this host refuses hinted launches");
      }
      for (InetAddress backstop : BACKSTOP) {
        probe(binding, backstop, port, heldBy);
      }
      return new ControlPlaneMarker(held, port);
    } catch (RuntimeException | Error failure) {
      closeOnFailure(held, failure);
      throw failure;
    }
  }

  int port() {
    return port;
  }

  int descriptor() {
    return held.descriptor();
  }

  static void close(EndConfirmed proof) {
    Objects.requireNonNull(proof, "proof")
        .target()
        .marker()
        .ifPresent(ControlPlaneMarker::closeTheHold);
  }

  private static Inet6Address linkLocalLoopback(Function<String, NetworkInterface> interfaces) {
    try {
      NetworkInterface loopback = interfaces.apply(LOOPBACK_INTERFACE);
      if (loopback == null) {
        throw new SandboxEstablishmentException("warden marks a hinted control-plane port on fe80::1 on lo0, and this host has no "
            + LOOPBACK_INTERFACE + ", so it refuses hinted launches");
      }
      return Inet6Address.getByAddress(null, LINK_LOCAL_ONE, loopback);
    } catch (UnknownHostException unreadable) {
      throw unnamed(unreadable);
    } catch (UncheckedIOException unreadable) {
      throw unnamed(unreadable.getCause());
    }
  }

  private static NetworkInterface interfaceNamed(String name) {
    try {
      return NetworkInterface.getByName(name);
    } catch (SocketException unreadable) {
      throw new UncheckedIOException(unreadable);
    }
  }

  private static SandboxEstablishmentException unnamed(IOException unreadable) {
    return new SandboxEstablishmentException("warden cannot name fe80::1 on lo0 for a hinted control-plane port", unreadable);
  }

  private void closeTheHold() {
    try {
      held.close();
    } catch (IOException unclosed) {
      throw new UncheckedIOException("Cannot close the control-plane marker on port " + port, unclosed);
    }
  }

  private static HeldAddress opened(HoldSocketBinding binding, InetAddress address) {
    int descriptor = binding.open(address instanceof Inet6Address);
    if (descriptor < 0) {
      throw new SandboxEstablishmentException("warden cannot open a socket on " + address.getHostAddress()
          + " for the control-plane port, errno " + -descriptor);
    }
    return new HeldAddress(binding, address, descriptor);
  }

  private static void probe(HoldSocketBinding binding, InetAddress backstop, int port,
      IntFunction<SandboxEstablishmentException> heldBy) {
    HeldAddress probe = opened(binding, backstop);
    int bound;
    try {
      set(binding, probe, HoldSocketOption.SO_REUSEADDR, true);
      set(binding, probe, HoldSocketOption.SO_REUSEPORT, false);
      bound = binding.bindAddress(probe.descriptor(), backstop, port);
    } finally {
      closeTheProbe(probe);
    }
    if (bound == -ADDRESS_IN_USE) {
      throw heldBy.apply(port);
    }
    if (bound < 0 && bound != -ADDRESS_NOT_AVAILABLE) {
      throw new SandboxEstablishmentException("warden probes a hinted control-plane port on " + backstop.getHostAddress()
          + ", and binding port " + port + " there failed with errno " + -bound + ", so this host refuses hinted launches");
    }
  }

  private static void set(HoldSocketBinding binding, HeldAddress held, HoldSocketOption option, boolean on) {
    int set = binding.set(held.descriptor(), option, on);
    int read = held.read(option);
    if (set < 0 || read < 0 || (read != 0) != on) {
      throw new SandboxEstablishmentException("The control-plane socket on " + held.address()
          .getHostAddress() + " needs " + option + " " + (on ? "on" : "off") + ", and setting it returned " + set
          + " and reading it back returned " + read);
    }
  }

  private static void closeTheProbe(HeldAddress probe) {
    try {
      probe.close();
    } catch (IOException unclosed) {
      throw new UncheckedIOException("Cannot close the control-plane backstop probe", unclosed);
    }
  }

  private static void closeOnFailure(HeldAddress held, Throwable failure) {
    try {
      held.close();
    } catch (IOException unclosed) {
      failure.addSuppressed(unclosed);
    }
  }
}
