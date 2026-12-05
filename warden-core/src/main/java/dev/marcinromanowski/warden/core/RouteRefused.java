package dev.marcinromanowski.warden.core;

record RouteRefused(String errnoName) implements RouteAnswer {

  RouteRefused {
    Preconditions.nonNull(errnoName, "errnoName");
  }

  String dropReason() {
    return "route-" + errnoName;
  }
}
