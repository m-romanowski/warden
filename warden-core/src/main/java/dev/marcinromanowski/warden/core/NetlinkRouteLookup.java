package dev.marcinromanowski.warden.core;

import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;
import static java.lang.foreign.ValueLayout.JAVA_SHORT;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.util.concurrent.atomic.AtomicInteger;

final class NetlinkRouteLookup implements RouteLookup {

  static final int AF_INET = 2;
  static final int AF_INET6 = 10;
  static final int AF_NETLINK = 16;
  static final int SOCK_RAW = 3;
  static final int SOCK_CLOEXEC = 0x80000;
  static final int NETLINK_ROUTE = 0;
  static final int SOL_SOCKET = 1;
  static final int SO_RCVTIMEO = 20;
  static final int TIMEVAL_SIZE = 16;
  static final int SOCKADDR_NL_SIZE = 12;
  static final int NLMSGHDR_SIZE = 16;
  static final int RTMSG_SIZE = 12;
  static final int RTATTR_SIZE = 4;
  static final int NLMSG_ERROR = 2;
  static final int RTM_NEWROUTE = 24;
  static final int RTM_GETROUTE = 26;
  static final int NLM_F_REQUEST = 1;
  static final int RTA_DST = 1;
  static final int RTA_IP_PROTO = 27;
  static final int RTA_DPORT = 29;
  static final int IPPROTO_TCP = 6;
  static final int EACCES = 13;
  static final int EAGAIN = 11;
  static final int EINVAL = 22;
  static final int ENETUNREACH = 101;
  static final int EHOSTUNREACH = 113;
  static final int RTM_TYPE_OFFSET = NLMSGHDR_SIZE + 7;
  static final int RECEIVE_BUFFER = 8192;
  static final int ALIGNMENT = 4;
  static final long RECEIVE_TIMEOUT_SECONDS = 2;

  private static final AtomicInteger SEQUENCE = new AtomicInteger();
  private static final int BYTE_MASK = 0xFF;
  private static final int BYTE_BITS = 8;
  private static final int IPV4_BITS = 32;
  private static final int IPV6_BITS = 128;

  private static volatile NetlinkCalls linked;

  @Override
  public RouteAnswer answerFor(InetAddress destination, int port) {
    NetlinkCalls calls = calls();
    try (Arena arena = Arena.ofConfined()) {
      int socket = (int) calls.call(calls.socket(), arena, AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
      if (socket < 0) {
        throw new AddressCheckFailure("route-socket-refused-errno-" + -socket, "the route socket could not be opened, errno "
            + -socket);
      }
      try {
        return lookUp(calls, arena, socket, destination, port);
      } finally {
        calls.call(calls.close(), arena, socket);
      }
    }
  }

  private static RouteAnswer lookUp(NetlinkCalls calls, Arena arena, int socket, InetAddress destination, int port) {
    MemorySegment timeout = arena.allocate(TIMEVAL_SIZE, Long.BYTES);
    timeout.set(JAVA_LONG, 0L, RECEIVE_TIMEOUT_SECONDS);
    timeout.set(JAVA_LONG, Long.BYTES, 0L);
    long set = calls.call(calls.setsockopt(), arena, socket, SOL_SOCKET, SO_RCVTIMEO, timeout, TIMEVAL_SIZE);
    if (set < 0) {
      throw new AddressCheckFailure("route-socket-option-errno-" + -set, "the route socket's receive timeout could not be set, errno "
          + -set);
    }
    MemorySegment local = kernelAddress(arena);
    long bound = calls.call(calls.bind(), arena, socket, local, SOCKADDR_NL_SIZE);
    if (bound < 0) {
      throw new AddressCheckFailure("route-socket-bind-errno-" + -bound, "the route socket could not be bound, errno " + -bound);
    }
    MemorySegment localLength = arena.allocate(JAVA_INT);
    localLength.set(JAVA_INT, 0L, SOCKADDR_NL_SIZE);
    long named = calls.call(calls.getsockname(), arena, socket, local, localLength);
    if (named < 0) {
      throw new AddressCheckFailure("route-socket-name-errno-" + -named, "the route socket's port id could not be read, errno "
          + -named);
    }
    final int portId = local.get(JAVA_INT, 4L);
    int sequence = SEQUENCE.incrementAndGet();
    MemorySegment request = request(arena, destination, port, sequence);
    long sent = calls.call(calls.sendto(), arena, socket, request, request.byteSize(), 0, kernelAddress(arena), SOCKADDR_NL_SIZE);
    if (sent < 0) {
      throw new AddressCheckFailure("route-send-errno-" + -sent, "the route request could not be sent, errno " + -sent);
    }
    if (sent != request.byteSize()) {
      throw new AddressCheckFailure("route-send-short", "the route request went out " + sent + " of " + request.byteSize() + " bytes");
    }
    MemorySegment reply = arena.allocate(RECEIVE_BUFFER, Long.BYTES);
    MemorySegment sender = arena.allocate(SOCKADDR_NL_SIZE, Integer.BYTES);
    MemorySegment senderLength = arena.allocate(JAVA_INT);
    senderLength.set(JAVA_INT, 0L, SOCKADDR_NL_SIZE);
    long received = calls.call(calls.recvfrom(), arena, socket, reply, (long) RECEIVE_BUFFER, 0, sender, senderLength);
    if (received == -EAGAIN) {
      throw new AddressCheckFailure("route-lookup-timeout", "the kernel answered no route request within " + RECEIVE_TIMEOUT_SECONDS
          + " s");
    }
    if (received < 0) {
      throw new AddressCheckFailure("route-receive-errno-" + -received, "the route reply could not be read, errno " + -received);
    }
    return answer(reply, received, sender.get(JAVA_INT, 4L), sequence, portId);
  }

  static RouteAnswer answer(MemorySegment reply, long received, int senderPortId, int sequence, int portId) {
    if (received < NLMSGHDR_SIZE) {
      throw new AddressCheckFailure("route-reply-truncated", "the route reply held " + received + " bytes, less than its header");
    }
    int length = reply.get(JAVA_INT, 0L);
    int type = Short.toUnsignedInt(reply.get(JAVA_SHORT, 4L));
    int replySequence = reply.get(JAVA_INT, 8L);
    int replyPortId = reply.get(JAVA_INT, 12L);
    if (length < NLMSGHDR_SIZE || length > received) {
      throw new AddressCheckFailure("route-reply-truncated", "the route reply claims " + length + " bytes of " + received + " read");
    }
    if (senderPortId != 0 || replySequence != sequence || replyPortId != portId) {
      throw new AddressCheckFailure("route-reply-not-ours", "the route reply came from port id " + senderPortId + " with sequence "
          + replySequence + " for port id " + replyPortId + ", not the kernel's answer to sequence " + sequence + " for " + portId);
    }
    if (type == NLMSG_ERROR) {
      return refused(reply, length);
    }
    if (type != RTM_NEWROUTE) {
      throw new AddressCheckFailure("route-reply-type-" + type, "the kernel answered message type " + type + ", not a route");
    }
    if (length < NLMSGHDR_SIZE + RTMSG_SIZE) {
      throw new AddressCheckFailure("route-reply-truncated", "the route reply holds no route message");
    }
    return new RouteFound(RouteType.ofKernelType(Byte.toUnsignedInt(reply.get(JAVA_BYTE, RTM_TYPE_OFFSET))));
  }

  private static RouteAnswer refused(MemorySegment reply, int length) {
    if (length < NLMSGHDR_SIZE + Integer.BYTES) {
      throw new AddressCheckFailure("route-reply-truncated", "the route error reply holds no error code");
    }
    int error = -reply.get(JAVA_INT, NLMSGHDR_SIZE);
    return switch (error) {
      case EINVAL -> new RouteRefused("einval");
      case EACCES -> new RouteRefused("eacces");
      case EHOSTUNREACH -> new RouteRefused("ehostunreach");
      case ENETUNREACH -> new RouteRefused("enetunreach");
      default -> throw new AddressCheckFailure("route-error-errno-" + error, "the kernel refused the route request, errno " + error);
    };
  }

  static MemorySegment request(Arena arena, InetAddress destination, int port, int sequence) {
    byte[] address = destination.getAddress();
    int destinationAttribute = aligned(RTATTR_SIZE + address.length);
    int protocolAttribute = aligned(RTATTR_SIZE + 1);
    int portAttribute = aligned(RTATTR_SIZE + Short.BYTES);
    int length = NLMSGHDR_SIZE + RTMSG_SIZE + destinationAttribute + protocolAttribute + portAttribute;
    MemorySegment request = arena.allocate(length, Long.BYTES);
    request.set(JAVA_INT, 0L, length);
    request.set(JAVA_SHORT, 4L, (short) RTM_GETROUTE);
    request.set(JAVA_SHORT, 6L, (short) NLM_F_REQUEST);
    request.set(JAVA_INT, 8L, sequence);
    request.set(JAVA_INT, 12L, 0);
    boolean ipv6 = destination instanceof Inet6Address;
    request.set(JAVA_BYTE, NLMSGHDR_SIZE, (byte) (ipv6 ? AF_INET6 : AF_INET));
    request.set(JAVA_BYTE, NLMSGHDR_SIZE + 1L, (byte) (ipv6 ? IPV6_BITS : IPV4_BITS));
    long destinationAt = NLMSGHDR_SIZE + RTMSG_SIZE;
    long at = attribute(request, destinationAt, RTA_DST, RTATTR_SIZE + address.length);
    MemorySegment.copy(address, 0, request, JAVA_BYTE, destinationAt + RTATTR_SIZE, address.length);
    long protocolAt = at;
    at = attribute(request, at, RTA_IP_PROTO, RTATTR_SIZE + 1);
    request.set(JAVA_BYTE, protocolAt + RTATTR_SIZE, (byte) IPPROTO_TCP);
    long portAt = at;
    attribute(request, at, RTA_DPORT, RTATTR_SIZE + Short.BYTES);
    request.set(JAVA_BYTE, portAt + RTATTR_SIZE, (byte) ((port >>> BYTE_BITS) & BYTE_MASK));
    request.set(JAVA_BYTE, portAt + RTATTR_SIZE + 1, (byte) (port & BYTE_MASK));
    return request;
  }

  private static long attribute(MemorySegment request, long at, int type, int length) {
    request.set(JAVA_SHORT, at, (short) length);
    request.set(JAVA_SHORT, at + 2, (short) type);
    return at + aligned(length);
  }

  private static int aligned(int length) {
    return (length + ALIGNMENT - 1) & -ALIGNMENT;
  }

  private static MemorySegment kernelAddress(Arena arena) {
    MemorySegment address = arena.allocate(SOCKADDR_NL_SIZE, Integer.BYTES);
    address.set(JAVA_SHORT, 0L, (short) AF_NETLINK);
    return address;
  }

  private static NetlinkCalls calls() {
    NetlinkCalls calls = linked;
    if (calls != null) {
      return calls;
    }
    synchronized (NetlinkRouteLookup.class) {
      if (linked == null) {
        linked = NetlinkCalls.link();
      }
      return linked;
    }
  }
}
