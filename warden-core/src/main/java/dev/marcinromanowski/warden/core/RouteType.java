package dev.marcinromanowski.warden.core;

enum RouteType {
  UNSPEC,
  UNICAST,
  LOCAL,
  BROADCAST,
  ANYCAST,
  MULTICAST,
  BLACKHOLE,
  UNREACHABLE,
  PROHIBIT,
  THROW,
  NAT,
  XRESOLVE;

  static RouteType ofKernelType(int type) {
    RouteType[] types = values();
    if (type < 0 || type >= types.length) {
      throw new AddressCheckFailure("route-type-unknown", "the kernel answered route type " + type + ", which warden does not know");
    }
    return types[type];
  }
}
