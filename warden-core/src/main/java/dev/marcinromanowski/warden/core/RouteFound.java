package dev.marcinromanowski.warden.core;

record RouteFound(RouteType type) implements RouteAnswer {

  RouteFound {
    Preconditions.nonNull(type, "type");
  }
}
