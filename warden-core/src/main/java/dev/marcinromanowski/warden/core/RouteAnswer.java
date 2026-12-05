package dev.marcinromanowski.warden.core;

sealed interface RouteAnswer permits RouteFound, RouteRefused {
}
