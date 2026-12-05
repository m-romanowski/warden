package dev.marcinromanowski.warden.core;

import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

record SeatbeltServiceGrants(
    SeatbeltServiceScope scope,
    List<String> machServices,
    SeatbeltSignalTarget signalTarget
) {

  private static final Pattern REVERSE_DNS_NAME = Pattern.compile("[A-Za-z0-9_-]+(?:\\.[A-Za-z0-9_-]+)+");

  static final String DIRECTORY_LOOKUP = "com.apple.system.opendirectoryd.libinfo";
  static final SeatbeltServiceGrants DECIDED = new SeatbeltServiceGrants(
      SeatbeltServiceScope.NAMED_SERVICES,
      List.of(DIRECTORY_LOOKUP),
      SeatbeltSignalTarget.SAME_SANDBOX
  );

  SeatbeltServiceGrants {
    Preconditions.nonNull(scope, "scope");
    machServices = List.copyOf(Preconditions.nonNull(machServices, "machServices"));
    Preconditions.nonNull(signalTarget, "signalTarget");
    if (scope != SeatbeltServiceScope.NAMED_SERVICES && !machServices.isEmpty()) {
      throw new IllegalArgumentException("A " + scope + " grant reaches every service and names none: " + machServices);
    }
    Set<String> seen = new HashSet<>();
    for (String service : machServices) {
      requireReverseDnsName(service);
      if (!seen.add(service)) {
        throw new IllegalArgumentException("Mach service " + service + " is named twice");
      }
    }
  }

  private static void requireReverseDnsName(String service) {
    if (!REVERSE_DNS_NAME.matcher(service)
        .matches()) {
      throw new IllegalArgumentException(
          "Mach service name must be reverse-DNS: dot-separated labels of letters and digits and '-' and '_': " + service
      );
    }
  }
}
