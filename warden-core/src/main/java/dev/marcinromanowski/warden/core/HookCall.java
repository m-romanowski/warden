package dev.marcinromanowski.warden.core;

@FunctionalInterface
interface HookCall<T> {

  T call() throws Exception;

}
