package dev.marcinromanowski.warden.core;

import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_SHORT;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;

final class KernelRouteReplies {

  static final int SEQUENCE = 7;
  static final int PORT_ID = 4242;
  static final int ROUTE_REPLY_LENGTH = 28;
  static final int ERROR_REPLY_LENGTH = 36;

  private KernelRouteReplies() {
  }

  static RouteAnswer refused(int errno) {
    try (Arena arena = Arena.ofConfined()) {
      return NetlinkRouteLookup.answer(error(arena, -errno), ERROR_REPLY_LENGTH, 0, SEQUENCE, PORT_ID);
    }
  }

  static RouteAnswer found(RouteType type) {
    try (Arena arena = Arena.ofConfined()) {
      MemorySegment reply = reply(arena, ROUTE_REPLY_LENGTH, NetlinkRouteLookup.RTM_NEWROUTE, SEQUENCE, PORT_ID);
      reply.set(JAVA_BYTE, NetlinkRouteLookup.RTM_TYPE_OFFSET, (byte) type.ordinal());
      return NetlinkRouteLookup.answer(reply, ROUTE_REPLY_LENGTH, 0, SEQUENCE, PORT_ID);
    }
  }

  static MemorySegment error(Arena arena, int error) {
    MemorySegment reply = reply(arena, ERROR_REPLY_LENGTH, NetlinkRouteLookup.NLMSG_ERROR, SEQUENCE, PORT_ID);
    reply.set(JAVA_INT, 16L, error);
    return reply;
  }

  static MemorySegment reply(Arena arena, int length, int type, int sequence, int portId) {
    MemorySegment reply = arena.allocate(64, Long.BYTES);
    reply.set(JAVA_INT, 0L, length);
    reply.set(JAVA_SHORT, 4L, (short) type);
    reply.set(JAVA_INT, 8L, sequence);
    reply.set(JAVA_INT, 12L, portId);
    reply.set(JAVA_BYTE, NetlinkRouteLookup.RTM_TYPE_OFFSET, (byte) RouteType.UNICAST.ordinal());
    return reply;
  }
}
