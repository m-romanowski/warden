package dev.marcinromanowski.warden.core;

@FunctionalInterface
interface ClassLoading {

  void load(String name, ClassLoader loader) throws ClassNotFoundException;
}
