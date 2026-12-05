package dev.marcinromanowski.warden.core;

import dev.marcinromanowski.warden.api.CanonicalHost;
import java.io.UncheckedIOException;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

final class SandboxDnsResolution {

  private static final int CGNAT_FIRST_OCTET = 100;
  private static final int CGNAT_SECOND_OCTET_BASE = 64;
  private static final int CGNAT_SECOND_OCTET_MASK = 0xC0;
  private static final int BENCHMARK_FIRST_OCTET = 198;
  private static final int BENCHMARK_SECOND_OCTET_BASE = 18;
  private static final int BENCHMARK_SECOND_OCTET_MASK = 0xFE;
  private static final int ULA_PREFIX = 0xFC;
  private static final int ULA_PREFIX_MASK = 0xFE;
  private static final int IPV4_ADDRESS_LENGTH = 4;
  private static final int IPV6_ADDRESS_LENGTH = 16;
  private static final int EMBEDDING_PREFIX_LENGTH = 12;
  private static final byte[] IPV4_COMPATIBLE_PREFIX = new byte[EMBEDDING_PREFIX_LENGTH];
  private static final byte[] IPV4_MAPPED_PREFIX = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, (byte) 0xff, (byte) 0xff};
  private static final byte[] NAT64_WELL_KNOWN_PREFIX = {0, 0x64, (byte) 0xff, (byte) 0x9b, 0, 0, 0, 0, 0, 0, 0, 0};
  private static final byte[] NAT64_LOCAL_USE_PREFIX = {0, 0x64, (byte) 0xff, (byte) 0x9b, 0, 1};
  private static final byte[] SIX_TO_FOUR_PREFIX = {0x20, 0x02};
  private static final byte[] TEREDO_PREFIX = {0x20, 0x01, 0, 0};

  private SandboxDnsResolution() {
  }

  static List<InetAddress> classChecked(CanonicalHost host, HostLookup lookup) {
    String requiredHost = Preconditions.nonNull(host, "host")
        .text();
    InetAddress[] resolved;
    try {
      resolved = lookup.lookUp(requiredHost);
    } catch (UnknownHostException e) {
      throw new UncheckedIOException("Cannot resolve sandbox proxy target host: " + host, e);
    }
    for (InetAddress candidate : resolved) {
      if (isPrivateOrLocal(candidate)) {
        throw new PrivateAddressRefusal(requiredHost, candidate);
      }
    }
    return List.of(resolved);
  }

  static List<InetAddress> embeddedForms(InetAddress address) {
    byte[] bytes = address.getAddress();
    return bytes.length == IPV6_ADDRESS_LENGTH ? embeddedIpv4(bytes) : List.of();
  }

  static List<InetAddress> forms(InetAddress address) {
    List<InetAddress> forms = new ArrayList<>();
    forms.add(address);
    byte[] bytes = address.getAddress();
    if (bytes.length == IPV6_ADDRESS_LENGTH) {
      forms.addAll(embeddedIpv4(bytes));
    }
    return List.copyOf(forms);
  }

  static boolean isPrivateOrLocal(InetAddress address) {
    if (address.isLoopbackAddress()
        || address.isSiteLocalAddress()
        || address.isLinkLocalAddress()
        || address.isAnyLocalAddress()
        || address.isMulticastAddress()) {
      return true;
    }
    byte[] bytes = address.getAddress();
    if (bytes.length == IPV4_ADDRESS_LENGTH) {
      return isCgnatOrBenchmark(bytes);
    }
    if (bytes.length == IPV6_ADDRESS_LENGTH) {
      return isIpv6UniqueLocal(bytes) || startsWith(bytes, NAT64_LOCAL_USE_PREFIX) || embeddedIpv4(bytes)
          .stream()
          .anyMatch(SandboxDnsResolution::isPrivateOrLocal);
    }
    return false;
  }

  static boolean sameIpv4Address(InetAddress first, InetAddress second) {
    return embeds(first, second) || embeds(second, first);
  }

  private static boolean embeds(InetAddress ipv6, InetAddress ipv4) {
    return ipv6 instanceof Inet6Address && embeddedIpv4(ipv6.getAddress())
        .contains(ipv4);
  }

  private static boolean isCgnatOrBenchmark(byte[] ipv4) {
    int firstOctet = Byte.toUnsignedInt(ipv4[0]);
    int secondOctet = Byte.toUnsignedInt(ipv4[1]);
    boolean isCgnat = firstOctet == CGNAT_FIRST_OCTET
        && (secondOctet & CGNAT_SECOND_OCTET_MASK) == CGNAT_SECOND_OCTET_BASE;
    boolean isBenchmark = firstOctet == BENCHMARK_FIRST_OCTET
        && (secondOctet & BENCHMARK_SECOND_OCTET_MASK) == BENCHMARK_SECOND_OCTET_BASE;
    return isCgnat || isBenchmark;
  }

  private static List<InetAddress> embeddedIpv4(byte[] ipv6) {
    if (startsWith(ipv6, IPV4_COMPATIBLE_PREFIX) || startsWith(ipv6, IPV4_MAPPED_PREFIX)
        || startsWith(ipv6, NAT64_WELL_KNOWN_PREFIX)) {
      return List.of(ipv4(Arrays.copyOfRange(ipv6, EMBEDDING_PREFIX_LENGTH, IPV6_ADDRESS_LENGTH)));
    }
    if (startsWith(ipv6, SIX_TO_FOUR_PREFIX)) {
      return List.of(ipv4(Arrays.copyOfRange(ipv6, SIX_TO_FOUR_PREFIX.length, SIX_TO_FOUR_PREFIX.length + IPV4_ADDRESS_LENGTH)));
    }
    if (startsWith(ipv6, TEREDO_PREFIX)) {
      byte[] client = Arrays.copyOfRange(ipv6, IPV6_ADDRESS_LENGTH - IPV4_ADDRESS_LENGTH, IPV6_ADDRESS_LENGTH);
      for (int index = 0; index < client.length; index++) {
        client[index] = (byte) ~client[index];
      }
      byte[] server = Arrays.copyOfRange(ipv6, TEREDO_PREFIX.length, TEREDO_PREFIX.length + IPV4_ADDRESS_LENGTH);
      return List.of(ipv4(server), ipv4(client));
    }
    return List.of();
  }

  private static boolean startsWith(byte[] ipv6, byte[] prefix) {
    return Arrays.equals(ipv6, 0, prefix.length, prefix, 0, prefix.length);
  }

  private static InetAddress ipv4(byte[] fourBytes) {
    try {
      return InetAddress.getByAddress(fourBytes);
    } catch (UnknownHostException impossible) {
      throw new IllegalStateException("four bytes always form an IPv4 address", impossible);
    }
  }

  private static boolean isIpv6UniqueLocal(byte[] ipv6) {
    int firstByte = Byte.toUnsignedInt(ipv6[0]);
    return (firstByte & ULA_PREFIX_MASK) == ULA_PREFIX;
  }
}
