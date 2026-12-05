package dev.marcinromanowski.warden.core;

import java.util.List;
import java.util.Optional;

enum BodyCount {
  COUNTED,
  LOST,
  MISREAD,
  REFUSED_BY_JETTY;

  static BodyCount of(List<String> jettysHeads, Optional<SentTarget> layersSecond) {
    if (jettysHeads.size() < 2) {
      return REFUSED_BY_JETTY;
    }
    return layersSecond.map(sent -> sent.method() + " " + sent.target())
        .map(read -> read.equals(jettysHeads.get(1)) ? COUNTED : MISREAD)
        .orElse(LOST);
  }
}
