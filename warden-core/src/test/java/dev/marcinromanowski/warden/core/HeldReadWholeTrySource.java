package dev.marcinromanowski.warden.core;

@FunctionalInterface
interface HeldReadWholeTrySource {

  HeldReadWholeTry run(int tried) throws Exception;
}
