package dev.marcinromanowski.warden.core;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.net.spi.InetAddressResolver;
import java.net.spi.InetAddressResolverProvider;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Stream;

public final class InJvmResolverProvider extends InetAddressResolverProvider {

  private static final Set<String> LOOPBACK_NAMES = Set.of("localhost", "localhost.");
  private static final Map<String, List<InetAddress>> ANSWERED = new ConcurrentHashMap<>();

  static void answer(String name, List<InetAddress> addresses) {
    ANSWERED.put(name, List.copyOf(addresses));
  }

  static void forget(String name) {
    ANSWERED.remove(name);
  }

  @Override
  public InetAddressResolver get(Configuration configuration) {
    InetAddressResolver builtin = configuration.builtinResolver();
    return new InetAddressResolver() {
      @Override
      public Stream<InetAddress> lookupByName(String host, LookupPolicy lookupPolicy) throws UnknownHostException {
        if (LOOPBACK_NAMES.contains(host.toLowerCase(Locale.ROOT))) {
          return builtin.lookupByName(host, lookupPolicy);
        }
        List<InetAddress> answered = ANSWERED.get(host);
        if (answered != null) {
          return answered.stream();
        }
        throw new UnknownHostException("a test resolves no name outside its own JVM: " + host);
      }

      @Override
      public String lookupByAddress(byte[] address) throws UnknownHostException {
        throw new UnknownHostException("a test resolves no address outside its own JVM");
      }
    };
  }

  @Override
  public String name() {
    return "in-jvm";
  }
}
