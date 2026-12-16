package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.SandboxEstablishmentException;
import java.io.IOException;
import java.net.BindException;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.List;
import java.util.function.Supplier;

final class WildcardHolds {

  static final List<InetAddress> MAC_OS = List.of(InetAddress.ofLiteral("::"), InetAddress.ofLiteral("0.0.0.0"));
  private static final WildcardHolds NONE = new WildcardHolds(List.of(), WildcardHolds::unlinked);
  private static final WildcardHolds ON_MAC_OS = new WildcardHolds(MAC_OS, WildcardHolds::linkedOnThisJvm, true);
  private static final String HOLDS_THE_WILDCARDS = "warden holds the proxy's port on macOS's wildcard addresses through the "
      + "foreign function API, because the JDK cannot set IPV6_V6ONLY,";
  private static HoldSocketBinding linked;

  private final List<InetAddress> addresses;
  private final Supplier<HoldSocketBinding> linking;
  private final boolean everyHold;
  private HoldSocketBinding binding;

  WildcardHolds(List<InetAddress> addresses, Supplier<HoldSocketBinding> linking) {
    this(addresses, linking, false);
  }

  WildcardHolds(List<InetAddress> addresses, Supplier<HoldSocketBinding> linking, boolean everyHold) {
    this.addresses = List.copyOf(addresses);
    this.linking = Preconditions.nonNull(linking, "linking");
    this.everyHold = everyHold;
  }

  static WildcardHolds forThisPlatform() {
    return CurrentPlatform.current()
        .startsWith("darwin") ? ON_MAC_OS : NONE;
  }

  static WildcardHolds none() {
    return NONE;
  }

  List<InetAddress> addresses() {
    return addresses;
  }

  int count() {
    return addresses.size() + (everyHold ? 1 : 0);
  }

  synchronized void link() {
    if (binding == null && !addresses.isEmpty()) {
      binding = linking.get();
    }
  }

  synchronized HoldSocketBinding linkedBinding() {
    link();
    if (binding == null) {
      throw new SandboxEstablishmentException("warden marks a hinted control-plane port through its native port holds, which this"
          + " launcher does not use");
    }
    return binding;
  }

  boolean holdsEveryAddress() {
    return everyHold;
  }

  HeldAddress holdAddress(InetAddress address, int port) throws IOException {
    link();
    HeldAddress held = opened(address);
    try {
      setAndReadBack(held, HoldSocketOption.SO_REUSEADDR, false);
      setAndReadBack(held, HoldSocketOption.SO_REUSEPORT, false);
      int bound = binding.bindAddress(held.descriptor(), address, port);
      if (bound < 0) {
        throw new BindException("Cannot hold port " + port + " on " + address.getHostAddress() + ", errno " + -bound);
      }
      return held;
    } catch (IOException | RuntimeException failure) {
      held.close();
      throw failure;
    }
  }

  HeldDescriptor copyOfListener(InetAddress primary, int port) {
    link();
    return ListenerDiscovery.copyOf(binding, ProcessHandle.current()
        .pid(), primary, port);
  }

  private HeldAddress opened(InetAddress address) {
    int descriptor = binding.open(address instanceof Inet6Address);
    if (descriptor < 0) {
      throw new SandboxEstablishmentException("The proxy cannot open a socket to hold its port on " + address.getHostAddress()
          + ", errno " + -descriptor);
    }
    return new HeldAddress(binding, address, descriptor);
  }

  HeldAddress hold(InetAddress wildcard, int port) throws IOException {
    link();
    boolean ipv6 = wildcard instanceof Inet6Address;
    HeldAddress held = opened(wildcard);
    int descriptor = held.descriptor();
    try {
      if (ipv6) {
        setAndReadBack(held, HoldSocketOption.IPV6_V6ONLY, true);
      }
      setAndReadBack(held, HoldSocketOption.SO_REUSEADDR, true);
      setAndReadBack(held, HoldSocketOption.SO_REUSEPORT, false);
      int bound = binding.bindWildcard(descriptor, ipv6, port);
      if (bound < 0) {
        throw new BindException("Cannot hold port " + port + " on " + wildcard.getHostAddress() + ", errno " + -bound);
      }
      return held;
    } catch (IOException | RuntimeException failure) {
      held.close();
      throw failure;
    }
  }

  private void setAndReadBack(HeldAddress held, HoldSocketOption option, boolean on) {
    int set = binding.set(held.descriptor(), option, on);
    int read = held.read(option);
    if (set < 0 || read < 0 || (read != 0) != on) {
      throw new SandboxEstablishmentException("The proxy's hold on " + held.address()
          .getHostAddress() + " needs " + option + " " + (on ? "on" : "off") + ", and setting it returned " + set
          + " and reading it back returned " + read + ", so the proxy does not start");
    }
  }

  private static synchronized HoldSocketBinding linkedOnThisJvm() {
    if (linked != null) {
      return linked;
    }
    Module core = WildcardHolds.class.getModule();
    if (!core.isNativeAccessEnabled()) {
      String target = core.isNamed() ? core.getName() : "ALL-UNNAMED";
      throw new SandboxEstablishmentException(HOLDS_THE_WILDCARDS + " and needs native access, which this JVM does not grant it."
          + " Start the JVM with --enable-native-access=" + target + ". It is needed under --illegal-native-access=allow too,"
          + " which grants no access warden can see. An executable jar may declare Enable-Native-Access: ALL-UNNAMED in its"
          + " manifest instead, and a module layer you create can grant it with ModuleLayer.Controller.enableNativeAccess.");
    }
    linked = FfmHoldSocketBinding.link();
    return linked;
  }

  private static HoldSocketBinding unlinked() {
    throw new IllegalStateException("No wildcard is held on this platform");
  }
}
