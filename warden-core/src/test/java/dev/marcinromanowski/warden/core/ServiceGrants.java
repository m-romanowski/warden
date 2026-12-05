package dev.marcinromanowski.warden.core;

import java.util.ArrayList;
import java.util.List;

final class ServiceGrants {

  static final List<String> PROTOTYPE_SERVICES = List.of(
      "com.apple.logd",
      "com.apple.system.notification_center",
      SeatbeltServiceGrants.DIRECTORY_LOOKUP,
      "com.apple.cfprefsd.daemon",
      "com.apple.cfprefsd.agent",
      "com.apple.SystemConfiguration.configd"
  );
  static final SeatbeltServiceGrants BEFORE_THE_ALLOWLIST =
      new SeatbeltServiceGrants(SeatbeltServiceScope.EVERY_SERVICE, List.of(), SeatbeltSignalTarget.SELF);
  static final SeatbeltServiceGrants PROTOTYPE =
      new SeatbeltServiceGrants(SeatbeltServiceScope.NAMED_SERVICES, PROTOTYPE_SERVICES, SeatbeltSignalTarget.SELF);

  private ServiceGrants() {
  }

  static SeatbeltServiceGrants plus(SeatbeltServiceGrants base, List<String> services) {
    List<String> granted = new ArrayList<>(base.machServices());
    granted.addAll(services);
    return new SeatbeltServiceGrants(base.scope(), granted, base.signalTarget());
  }

  static SeatbeltServiceGrants without(SeatbeltServiceGrants base, List<String> services) {
    List<String> granted = new ArrayList<>(base.machServices());
    granted.removeAll(services);
    return new SeatbeltServiceGrants(base.scope(), granted, base.signalTarget());
  }

  static SeatbeltServiceGrants signalling(SeatbeltServiceGrants base, SeatbeltSignalTarget target) {
    return new SeatbeltServiceGrants(base.scope(), base.machServices(), target);
  }
}
