package dev.marcinromanowski.warden.core;

final class OutboxLine {

  final long seq;
  final LineClass lineClass;
  final OutboxLineKind kind;
  String text;
  CallScope attendance;
  int dropped;
  Thread deliverer;
  long started;
  Throwable unattendedFailure;

  OutboxLine(long seq, LineClass lineClass, String text, CallScope attendance, OutboxLineKind kind) {
    this.seq = seq;
    this.lineClass = lineClass;
    this.text = text;
    this.attendance = attendance;
    this.kind = kind;
  }

  boolean slot() {
    return kind == OutboxLineKind.SLOT;
  }
}
